//! Bridge between the Rust owner gate and the native owner prompt.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::broker::approvals::{
    LocalAuthenticator, OwnerAction, OwnerAuthError, OwnerCheck, OwnerGate, OwnerProof,
    owner_window::sleep_inclusive_now,
};
use crate::companion::crypto::{constant_time_eq, hex};
use crate::native::{AuthCancel, HelperErrorCode, NativeError};

const CHECK_LIMIT: Duration = Duration::from_secs(180);
const CANCEL_TICK: Duration = Duration::from_millis(100);

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OwnerPromptEvent<'a> {
    Check {
        check_id: &'a str,
        attempt: u64,
        subject: &'static str,
        question: Option<u64>,
        item: Option<u64>,
        method: &'static str,
        title: &'a str,
        reason: &'a str,
        fresh: bool,
        allow_passphrase: bool,
        error: Option<&'static str>,
    },
    Cancel {
        check_id: &'a str,
    },
}

pub enum PromptOutcome {
    Passed,
    Cancelled,
    Failed,
    UsePassphrase,
    Unavailable,
    NotEnrolled,
    LockedOut,
    Passphrase(Zeroizing<String>),
}

type Emit = Arc<dyn Fn(OwnerPromptEvent<'_>) + Send + Sync>;

struct Pending {
    id: String,
    attempt: u64,
    subject: &'static str,
    passphrase: bool,
    automatic: bool,
    reply: Option<mpsc::Sender<PromptOutcome>>,
}

struct State {
    emit: Option<Emit>,
    pending: Option<Pending>,
}

pub struct OwnerPrompt {
    // Serialize callbacks so shutdown cannot cancel a check before it is shown.
    emission: Mutex<()>,
    state: Mutex<State>,
    now: Box<dyn Fn() -> Duration + Send + Sync>,
}

impl OwnerPrompt {
    pub fn new(emit: Option<impl Fn(OwnerPromptEvent<'_>) + Send + Sync + 'static>) -> Self {
        Self {
            emission: Mutex::new(()),
            state: Mutex::new(State {
                emit: emit.map(|emit| Arc::new(emit) as Emit),
                pending: None,
            }),
            now: Box::new(|| sleep_inclusive_now().expect("nonnegative monotonic boot clock")),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn busy(&self) -> bool {
        self.state().pending.is_some()
    }

    pub(crate) fn busy_after_click(&self) -> bool {
        self.state()
            .pending
            .as_ref()
            .is_some_and(|check| !check.automatic)
    }

    pub(super) fn mark_engaged(
        &self,
        id: &str,
        attempt: u64,
        subjects: &[&str],
        passphrase: bool,
    ) -> bool {
        let mut state = self.state();
        let Some(pending) = state.pending.as_mut().filter(|pending| {
            pending.attempt == attempt
                && subjects.contains(&pending.subject)
                && pending.passphrase == passphrase
                && pending.reply.is_some()
                && constant_time_eq(id.as_bytes(), pending.id.as_bytes())
        }) else {
            return false;
        };
        pending.automatic = false;
        true
    }

    /// Take the reply channel once. A reply for another check or method cannot use it.
    pub fn finish(&self, id: &str, outcome: PromptOutcome) -> bool {
        let reply = {
            let mut state = self.state();
            state.pending.as_mut().and_then(|pending| {
                let matches_id = constant_time_eq(id.as_bytes(), pending.id.as_bytes());
                let matches_method = match outcome {
                    PromptOutcome::Cancelled => true,
                    PromptOutcome::Passphrase(_) => pending.passphrase,
                    _ => !pending.passphrase,
                };
                if matches_id && matches_method {
                    pending.reply.take()
                } else {
                    None
                }
            })
        };
        reply.is_some_and(|reply| reply.send(outcome).is_ok())
    }

    /// Refuse new checks and wake any thread that still waits for a reply.
    pub fn shutdown(&self) {
        let _emission = self.emission.lock().unwrap_or_else(PoisonError::into_inner);
        let (emit, pending) = {
            let mut state = self.state();
            (state.emit.take(), state.pending.take())
        };
        if let (Some(emit), Some(pending)) = (emit, pending) {
            emit(OwnerPromptEvent::Cancel {
                check_id: &pending.id,
            });
        }
    }

    pub(crate) fn deadline(&self) -> Duration {
        (self.now)() + CHECK_LIMIT
    }

    fn request(
        &self,
        context: &PromptContext,
        presentation: Presentation<'_>,
        cancel: &AuthCancel,
    ) -> Result<PromptOutcome, NativeError> {
        let cancelled = || cancel.is_cancelled() || !(context.still_shown)();
        if cancelled() {
            return Err(NativeError::Cancelled);
        }
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| NativeError::Io("Could not make an owner check ID.".into()))?;
        let id = hex(&bytes);
        let (reply, responses) = mpsc::channel();
        let mut guard = PendingGuard {
            prompt: self,
            id: &id,
            cancel_event: false,
        };
        {
            let _emission = self.emission.lock().unwrap_or_else(PoisonError::into_inner);
            if cancelled() {
                return Err(NativeError::Cancelled);
            }
            if (self.now)() >= context.deadline {
                return Err(NativeError::Timeout(CHECK_LIMIT));
            }
            let emit = {
                let mut state = self.state();
                let emit = state
                    .emit
                    .clone()
                    .ok_or_else(|| helper_error(HelperErrorCode::NotAvailable))?;
                if state.pending.is_some() {
                    return Err(NativeError::Protocol("An owner check is active.".into()));
                }
                state.pending = Some(Pending {
                    id: id.clone(),
                    attempt: context.attempt,
                    subject: context.subject,
                    passphrase: presentation.passphrase,
                    automatic: presentation.automatic,
                    reply: Some(reply),
                });
                emit
            };
            guard.cancel_event = true;
            emit(OwnerPromptEvent::Check {
                check_id: &id,
                attempt: context.attempt,
                subject: context.subject,
                question: context.question,
                item: context.item,
                method: if presentation.passphrase {
                    "passphrase"
                } else {
                    "touch_id"
                },
                title: presentation.title,
                reason: presentation.reason,
                fresh: true,
                allow_passphrase: true,
                error: presentation.error,
            });
        }

        let mut response = None;
        loop {
            if cancelled() {
                return Err(NativeError::Cancelled);
            }
            let left = context.deadline.saturating_sub((self.now)());
            if left.is_zero() {
                return Err(NativeError::Timeout(CHECK_LIMIT));
            }
            if let Some(response) = response {
                guard.cancel_event = false;
                return Ok(response);
            }
            match responses.recv_timeout(left.min(CANCEL_TICK)) {
                Ok(outcome) => response = Some(outcome),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(NativeError::Cancelled),
            }
        }
    }

    fn passphrase(
        &self,
        context: &PromptContext,
        title: &str,
        reason: &str,
        error: Option<&'static str>,
        automatic: bool,
        cancel: &AuthCancel,
    ) -> Result<Zeroizing<String>, NativeError> {
        match self.request(
            context,
            Presentation {
                title,
                reason,
                error,
                passphrase: true,
                automatic,
            },
            cancel,
        )? {
            PromptOutcome::Passphrase(passphrase) => Ok(passphrase),
            _ => Err(NativeError::Cancelled),
        }
    }
}

struct PendingGuard<'a> {
    prompt: &'a OwnerPrompt,
    id: &'a str,
    cancel_event: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        let _emission = self
            .prompt
            .emission
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let emit = {
            let mut state = self.prompt.state();
            if state
                .pending
                .as_ref()
                .is_some_and(|pending| pending.id == self.id)
            {
                state.pending = None;
                state.emit.clone().filter(|_| self.cancel_event)
            } else {
                None
            }
        };
        if let Some(emit) = emit {
            emit(OwnerPromptEvent::Cancel { check_id: self.id });
        }
    }
}

struct Presentation<'a> {
    title: &'a str,
    reason: &'a str,
    error: Option<&'static str>,
    passphrase: bool,
    automatic: bool,
}

pub(crate) struct PromptContext {
    pub attempt: u64,
    pub subject: &'static str,
    pub question: Option<u64>,
    pub item: Option<u64>,
    pub deadline: Duration,
    pub still_shown: Box<dyn Fn() -> bool + Send + Sync>,
}

/// Ask the owner gate for fresh proof through the native prompt. The caller handles
/// proof reuse and can update its attempt when the owner selects Use Passphrase.
pub(crate) fn authorize_prompted(
    prompt: &Arc<OwnerPrompt>,
    gate: &OwnerGate,
    action: &OwnerAction,
    context: Arc<PromptContext>,
    mut automatic: bool,
    cancel: &AuthCancel,
    passphrase_requested: impl FnOnce() -> Result<(), OwnerAuthError>,
) -> Result<OwnerProof, OwnerAuthError> {
    let mut error = None;
    for failures in 0..3 {
        let authenticator = PromptAuthenticator::for_attempt(
            Arc::clone(prompt),
            Arc::clone(&context),
            error,
            automatic,
        );
        let gate = gate
            .clone()
            .with_local_authenticator(Arc::new(authenticator));
        match gate.authorize_deferred(action.clone(), OwnerCheck::TouchId, cancel) {
            Err(OwnerAuthError::TouchIdFailed) if !automatic => {
                error = Some("touch_id_failed");
                if failures < 2 {
                    continue;
                }
                break;
            }
            Err(OwnerAuthError::PassphraseRequested) => {
                passphrase_requested()?;
                automatic = false;
                break;
            }
            Err(OwnerAuthError::TouchIdUnavailable { .. }) => break,
            result => return result,
        }
    }

    loop {
        let passphrase = prompt
            .passphrase(
                &context,
                action.touch_id_title(),
                &action.touch_id_reason(),
                error,
                automatic,
                cancel,
            )
            .map_err(|error| match error {
                NativeError::Cancelled | NativeError::Timeout(_) => OwnerAuthError::Cancelled,
                _ => OwnerAuthError::Other(error.to_string()),
            })?;
        match gate.authorize_deferred(action.clone(), OwnerCheck::Passphrase(passphrase), cancel) {
            Err(OwnerAuthError::WrongPassphrase | OwnerAuthError::EmptyPassphrase) => {
                error = Some("wrong_passphrase");
                // A submitted passphrase is an owner action: the next prompt is the owner's.
                automatic = false;
            }
            result => return result,
        }
    }
}

struct PromptAuthenticator {
    prompt: Arc<OwnerPrompt>,
    context: Arc<PromptContext>,
    error: Option<&'static str>,
    automatic: bool,
}

impl PromptAuthenticator {
    fn for_attempt(
        prompt: Arc<OwnerPrompt>,
        context: Arc<PromptContext>,
        error: Option<&'static str>,
        automatic: bool,
    ) -> Self {
        Self {
            prompt,
            context,
            error,
            automatic,
        }
    }
}

impl LocalAuthenticator for PromptAuthenticator {
    fn authenticate(
        &self,
        reason: &str,
        title: &str,
        cancel: &AuthCancel,
    ) -> Result<(), NativeError> {
        let result = self.prompt.request(
            &self.context,
            Presentation {
                title,
                reason,
                error: self.error,
                passphrase: false,
                automatic: self.automatic,
            },
            cancel,
        )?;
        let code = match result {
            PromptOutcome::Passed => return Ok(()),
            PromptOutcome::Cancelled => HelperErrorCode::Cancelled,
            PromptOutcome::Failed => HelperErrorCode::Failed,
            PromptOutcome::UsePassphrase => HelperErrorCode::Fallback,
            PromptOutcome::Unavailable => HelperErrorCode::NotAvailable,
            PromptOutcome::NotEnrolled => HelperErrorCode::NotEnrolled,
            PromptOutcome::LockedOut => HelperErrorCode::LockedOut,
            PromptOutcome::Passphrase(_) => unreachable!("the reply must match the method"),
        };
        Err(helper_error(code))
    }
}

fn helper_error(code: HelperErrorCode) -> NativeError {
    NativeError::Helper {
        code,
        message: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    #[test]
    fn sends_the_subject_and_item_without_a_question() {
        let (send, events) = mpsc::channel();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            move |event: OwnerPromptEvent<'_>| {
                send.send(serde_json::to_value(event).unwrap()).unwrap();
            },
        )));
        let context = Arc::new(PromptContext {
            attempt: 1,
            subject: "history",
            question: None,
            item: Some(42),
            deadline: prompt.deadline(),
            still_shown: Box::new(|| true),
        });
        let authenticator =
            PromptAuthenticator::for_attempt(Arc::clone(&prompt), context, None, false);
        let worker = thread::spawn(move || {
            authenticator.authenticate("Test reason", "Test title", &AuthCancel::new())
        });
        let check = events.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(check["subject"], "history");
        assert_eq!(check.get("question"), Some(&serde_json::Value::Null));
        assert_eq!(check["item"], 42);
        assert!(prompt.finish(check["check_id"].as_str().unwrap(), PromptOutcome::Passed));
        assert_eq!(worker.join().unwrap(), Ok(()));
    }

    #[test]
    fn timeout_and_cancel_clear_pending_and_reject_late_replies() {
        let clock = Arc::new(AtomicU64::new(0));
        let (send, events) = mpsc::channel();
        let mut prompt = OwnerPrompt::new(Some(move |event: OwnerPromptEvent<'_>| {
            send.send(serde_json::to_value(event).unwrap()).unwrap();
        }));
        let tick = Arc::clone(&clock);
        prompt.now = Box::new(move || Duration::from_secs(tick.load(Ordering::SeqCst)));
        let prompt = Arc::new(prompt);

        for (elapsed, expected) in [
            (180, NativeError::Timeout(CHECK_LIMIT)),
            (0, NativeError::Cancelled),
        ] {
            let context = Arc::new(PromptContext {
                attempt: 1,
                subject: "question",
                question: Some(42),
                item: None,
                deadline: prompt.deadline(),
                still_shown: Box::new(|| true),
            });
            let authenticator =
                PromptAuthenticator::for_attempt(Arc::clone(&prompt), context, None, false);
            let cancel = AuthCancel::new();
            let worker_cancel = cancel.clone();
            let worker = thread::spawn(move || {
                authenticator.authenticate("Test reason", "Test title", &worker_cancel)
            });
            let check = events.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(check["question"], 42);
            let id = check["check_id"].as_str().unwrap();
            assert_eq!(id.len(), 32);
            assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert!(!prompt.finish("0123456789abcdef0123456789abcdef", PromptOutcome::Passed));
            if elapsed == 0 {
                cancel.cancel();
            } else {
                clock.fetch_add(elapsed, Ordering::SeqCst);
            }
            assert_eq!(worker.join().unwrap(), Err(expected));
            assert_eq!(
                events.recv_timeout(Duration::from_secs(2)).unwrap(),
                serde_json::json!({"type": "cancel", "check_id": id}),
            );
            assert!(!prompt.busy());
            assert!(!prompt.finish(id, PromptOutcome::Passed));
        }
    }
}
