//! Account flows for the native app. The worker owns protocol work. The UI reads
//! snapshots and takes secrets without waiting for the account slot or the worker.

mod view;
mod work;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::broker::approvals::{OwnerAuthError, ProofRefusal};
use crate::connect::{AccountSession, ConnectError, PendingJoin, SessionState};
use crate::host::{Host, Topic, Waker, owner_prompt::OwnerPrompt};
use crate::native::AuthCancel;

use super::{AccountFlow, AccountSnapshot, AccountSyncError};
use view::{FileState, View};

const CODE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const CHECKOUT_LIMIT: Duration = Duration::from_secs(30 * 60);
// A quit waits at most this long for a running poll of a pending join.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(2);

type Result<T> = std::result::Result<T, DeskError>;

pub struct DeskError {
    pub code: &'static str,
    pub text: String,
}

impl DeskError {
    fn new(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }

    fn busy() -> Self {
        Self::new("busy", "An account operation is in progress.")
    }

    fn locking() -> Self {
        Self::new("busy", "Apassy is locking. Try again in a moment.")
    }

    fn changed() -> Self {
        Self::new("changed", "The account or vault changed. Try again.")
    }

    fn locked() -> Self {
        Self::new("locked", "Unlock a vault first.")
    }

    fn cancelled() -> Self {
        Self::new("cancelled", "The account operation was cancelled.")
    }

    fn expired() -> Self {
        Self::new("expired", "The time limit expired. Try again.")
    }

    fn missing() -> Self {
        Self::new(
            "not_found",
            "This account operation is no longer available.",
        )
    }
}

impl From<ConnectError> for DeskError {
    fn from(error: ConnectError) -> Self {
        let code = match &error {
            ConnectError::Invalid | ConnectError::WordsMismatch | ConnectError::LinkMismatch => {
                "invalid_input"
            }
            ConnectError::Offline | ConnectError::Broken => "network",
            ConnectError::Refused { status, .. } if *status >= 500 => "network",
            ConnectError::Revoked | ConnectError::KeyLost => "removed",
            ConnectError::Unauthenticated | ConnectError::SignedOut | ConnectError::NoDeviceKey => {
                "signed_out"
            }
            ConnectError::PlanRequired => "plan_needed",
            ConnectError::AccountLimit | ConnectError::SeatLimit | ConnectError::RateLimited(_) => {
                "limit"
            }
            ConnectError::JoinPending => "not_ready",
            ConnectError::Cancelled | ConnectError::JoinRefused => "cancelled",
            ConnectError::NotFound | ConnectError::NoAccount => "not_found",
            ConnectError::AccountExists => "exists",
            ConnectError::NotVerified | ConnectError::Conflict => "changed",
            ConnectError::OwnerCheck(ProofRefusal::Stale) => "expired",
            ConnectError::OwnerCheck(_) => "changed",
            ConnectError::Local | ConnectError::AccountFileUnreadable => "io",
            _ => "unavailable",
        };
        // Refusal codes come from the server. They can contain arbitrary input.
        let text = match &error {
            ConnectError::Refused { status, .. } if *status >= 500 => {
                "Apassy Connect cannot be reached. Try again later.".to_owned()
            }
            ConnectError::Refused { .. } => "Apassy Connect refused this operation.".to_owned(),
            _ => error.to_string(),
        };
        Self::new(code, text)
    }
}

impl From<OwnerAuthError> for DeskError {
    fn from(error: OwnerAuthError) -> Self {
        let code = match error {
            OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => "cancelled",
            OwnerAuthError::VaultLocked => "locked",
            OwnerAuthError::SessionChanged => "changed",
            OwnerAuthError::WrongPassphrase | OwnerAuthError::EmptyPassphrase => "wrong_passphrase",
            _ => "owner_check_failed",
        };
        Self::new(code, error.message())
    }
}

pub enum Action {
    Create {
        name: String,
        device: String,
    },
    Join {
        code: Zeroizing<String>,
        device: String,
    },
    Recover {
        account_id: String,
        code: Zeroizing<String>,
        device: String,
    },
    Plans,
    Checkout {
        plan: String,
        interval: String,
    },
    Portal,
    Link,
    Remove {
        device: String,
    },
    SignOut,
    NewCode,
    Delete,
    Forget,
}

impl Action {
    fn kind(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Join { .. } => "join",
            Self::Recover { .. } => "recover",
            Self::Plans => "plans",
            Self::Checkout { .. } => "checkout",
            Self::Portal => "portal",
            Self::Link => "link",
            Self::Remove { .. } => "remove",
            Self::SignOut => "sign_out",
            Self::NewCode => "new_code",
            Self::Delete => "delete",
            Self::Forget => "forget",
        }
    }

    fn permits_first_run(&self) -> bool {
        matches!(self, Self::Create { .. } | Self::Join { .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    Recovery,
    Link,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    FirstRun,
    Locked,
    Vault([u8; 32]),
}

impl Scope {
    fn of(host: &Host) -> Self {
        match host.session.epoch() {
            Some(epoch) => Self::Vault(epoch),
            // A lock click that pushes the last change has the vault out of the slot:
            // the vault is locking, not absent. First-run steps must not start then.
            None if host.session.has_file() || host.lock_is_pushing() => Self::Locked,
            None => Self::FirstRun,
        }
    }

    fn epoch(self) -> Result<[u8; 32]> {
        match self {
            Self::Vault(epoch) => Ok(epoch),
            _ => Err(DeskError::locked()),
        }
    }
}

struct Secret {
    kind: SecretKind,
    deadline: Instant,
    code: Zeroizing<String>,
}

struct Flow {
    wire: AccountFlow,
    cancel: AuthCancel,
    secret: Option<Secret>,
    read_recovery: bool,
    checkout: Option<(String, String)>,
    pending: Option<PendingJoin>,
    // Once a mutation starts, its answer must be settled. A cancel at this point
    // returns busy. A vault lock still clears the visible flow and all its secrets.
    committing: bool,
    url_observed: bool,
}

impl Flow {
    fn new(attempt: u64, kind: &str) -> Self {
        Self {
            wire: AccountFlow {
                attempt,
                kind: kind.to_owned(),
                step: "working".to_owned(),
                words: None,
                join: None,
                url: None,
                expires_at: None,
                plans: None,
                deleted_copies: None,
                has_remote_vaults: None,
                waiting_change_vault: None,
                waiting_change_count: None,
                error: None,
            },
            cancel: AuthCancel::new(),
            secret: None,
            read_recovery: false,
            checkout: None,
            pending: None,
            committing: false,
            url_observed: false,
        }
    }

    fn terminal(&self) -> bool {
        matches!(self.wire.step.as_str(), "done" | "failed" | "choose")
            || (self.wire.kind == "portal" && self.wire.step == "open_url")
    }

    fn step(&mut self, step: &str) {
        self.wire.step = step.to_owned();
    }

    fn finish(&mut self, result: Result<()>) {
        self.committing = false;
        self.secret = None;
        self.read_recovery = false;
        self.pending = None;
        self.wire.words = None;
        self.wire.join = None;
        self.wire.url = None;
        self.wire.expires_at = None;
        self.wire.waiting_change_vault = None;
        self.wire.waiting_change_count = None;
        self.wire.error = match result {
            Ok(()) => {
                self.step("done");
                None
            }
            Err(error) => {
                self.step("failed");
                Some(AccountSyncError {
                    code: error.code.to_owned(),
                    text: error.text,
                })
            }
        };
    }
}

struct State {
    scope: Scope,
    generation: u64,
    sequence: u64,
    stopped: bool,
    auxiliary_pending: bool,
    file: FileState,
    view: Option<View>,
    unreachable: bool,
    /// Without an account file: a creation or a recovery waits for a key in another vault.
    step_elsewhere: bool,
    flow: Option<Flow>,
}

impl State {
    fn reserve(&mut self, kind: &str) -> u64 {
        self.sequence = self
            .sequence
            .checked_add(1)
            .expect("account attempt exhausted");
        self.flow = Some(Flow::new(self.sequence, kind));
        self.sequence
    }

    fn expire_secret(&mut self) -> bool {
        let Some(flow) = self.flow.as_mut() else {
            return false;
        };
        if flow
            .secret
            .as_ref()
            .is_some_and(|secret| Instant::now() >= secret.deadline)
            || (flow.wire.step == "show_code"
                && flow.wire.expires_at.is_some_and(|at| unix_now() >= at))
        {
            flow.secret = None;
            if flow.wire.step == "show_code" {
                flow.finish(Err(DeskError::expired()));
            }
            return true;
        }
        false
    }

    fn clear_flow(&mut self) {
        if let Some(flow) = self.flow.take() {
            flow.cancel.cancel();
        }
    }
}

struct Shared {
    state: Mutex<State>,
    session: Arc<AccountSession>,
    prompt: Arc<OwnerPrompt>,
    wake: Waker,
    vault: crate::broker::SharedVault,
    origin: Option<String>,
    host: Mutex<std::sync::Weak<Mutex<Host>>>,
    // The worker polls a pending join. A quit does not wait for its answer.
    polling_join: std::sync::atomic::AtomicBool,
    // The relay of the push before a sign-out. A quit ends its calls before the join.
    running: crate::host::sync::controls::RelayWatch,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn changed(&self) {
        (self.wake)(Topic::Connect);
    }
}

struct Job {
    host: Arc<Mutex<Host>>,
    generation: u64,
    scope: Scope,
    command: Command,
}

enum Command {
    Begin(u64, Action),
    Decide {
        attempt: u64,
        join: PendingJoin,
        confirm: bool,
    },
    Seen(Option<u64>),
    Refresh {
        sign_in: bool,
    },
}

enum Message {
    Work(Box<Job>),
    Wake,
    Stop,
}

/// One worker and one visible attempt for the Mac core.
pub struct AccountDesk {
    shared: Arc<Shared>,
    sender: mpsc::Sender<Message>,
    worker: Mutex<Option<(JoinHandle<()>, mpsc::Receiver<()>)>>,
}

impl AccountDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                scope: Scope::of(host),
                generation: 0,
                sequence: 0,
                stopped: false,
                auxiliary_pending: false,
                file: FileState::Unknown,
                view: None,
                unreachable: false,
                step_elsewhere: false,
                flow: None,
            }),
            session: host.connect_session(),
            prompt,
            wake: host.waker.clone(),
            vault: host.session.shared_vault(),
            origin: host.connect_origin.clone(),
            host: Mutex::new(std::sync::Weak::new()),
            polling_join: std::sync::atomic::AtomicBool::new(false),
            running: Default::default(),
        });
        let (sender, receiver) = mpsc::channel();
        let worker_state = Arc::clone(&shared);
        // The worker drops `ended` when it returns.
        let (ended, end) = mpsc::channel::<()>();
        let worker = thread::Builder::new()
            .name("apassy-account".to_owned())
            .spawn(move || {
                let _ended = ended;
                work::run(worker_state, receiver);
            })
            .ok()
            .map(|worker| (worker, end));
        Self {
            shared,
            sender,
            worker: Mutex::new(worker),
        }
    }

    /// Called under the Host lock. Only copy session state and clear old UI state.
    pub fn tick(&self, host: &Host) {
        let scope = Scope::of(host);
        let mut state = self.shared.state();
        let expired = state.expire_secret();
        if state.scope == scope || state.stopped {
            drop(state);
            if expired {
                self.shared.changed();
            }
            return;
        }
        state.scope = scope;
        state.generation += 1;
        state.clear_flow();
        // Keep a pending join on disk. The worker can resume it for the next
        // unlocked epoch, and it cannot use the old account key in the meantime.
        drop(state);
        let _ = self.sender.send(Message::Wake);
        self.shared.changed();
    }

    pub fn snapshot(&self, host: &Arc<Mutex<Host>>) -> AccountSnapshot {
        *lock(&self.shared.host) = Arc::downgrade(host);
        let host = lock(host);
        self.tick(&host);
        let mut state = self.shared.state();
        let snapshot = state.snapshot(&host, &self.shared.session);
        if let Some(flow) = state.flow.as_mut()
            && flow.wire.kind == "checkout"
            && flow.wire.step == "open_url"
        {
            flow.url_observed = true;
        }
        snapshot
    }

    pub fn begin(&self, host: &Arc<Mutex<Host>>, action: Action) -> Result<u64> {
        let pushing = {
            let host = lock(host);
            self.tick(&host);
            host.lock_is_pushing()
        };
        let mut state = self.shared.state();
        self.check_ready(&state)?;
        // The push of a lock click needs the account session: no account work starts
        // before the vault is locked.
        if pushing {
            return Err(DeskError::locking());
        }
        if state.scope == Scope::Locked
            || (state.scope == Scope::FirstRun && !action.permits_first_run())
        {
            return Err(DeskError::locked());
        }
        if let Action::Remove { device } = &action
            && state
                .file
                .local()
                .is_some_and(|file| file.device_id == *device)
        {
            return Err(ConnectError::Invalid.into());
        }
        if let Action::Checkout { plan, interval } = &action {
            if plan != "personal" || !matches!(interval.as_str(), "month" | "year") {
                return Err(ConnectError::Invalid.into());
            }
            if let Some(flow) = state.flow.as_ref().filter(|flow| !flow.terminal())
                && let Some((old_plan, old_interval)) = &flow.checkout
            {
                return if old_plan == plan && old_interval == interval {
                    Ok(flow.wire.attempt)
                } else {
                    Err(DeskError::busy())
                };
            }
        }
        if state.auxiliary_pending || state.flow.as_ref().is_some_and(|flow| !flow.terminal()) {
            return Err(DeskError::busy());
        }
        let attempt = state.reserve(action.kind());
        if let Action::Checkout { plan, interval } = &action {
            state.flow.as_mut().expect("reserved").checkout =
                Some((plan.clone(), interval.clone()));
        }
        self.send(host, &state, Command::Begin(attempt, action))?;
        drop(state);
        self.shared.changed();
        Ok(attempt)
    }

    pub fn decide(
        &self,
        host: &Arc<Mutex<Host>>,
        attempt: u64,
        join: u64,
        confirm: bool,
    ) -> Result<()> {
        self.tick(&lock(host));
        let mut state = self.shared.state();
        self.check_ready(&state)?;
        let flow = state
            .flow
            .as_mut()
            .filter(|flow| flow.wire.attempt == attempt)
            .ok_or_else(DeskError::missing)?;
        if flow.wire.step != "compare" || flow.wire.kind != "link" {
            return Err(DeskError::busy());
        }
        let join = flow
            .pending
            .clone()
            .filter(|pending| pending.join_id == join)
            .ok_or_else(DeskError::changed)?;
        flow.secret = None;
        flow.step("working");
        self.send(
            host,
            &state,
            Command::Decide {
                attempt,
                join,
                confirm,
            },
        )?;
        drop(state);
        self.shared.changed();
        Ok(())
    }

    pub fn take_secret(
        &self,
        host: &Host,
        attempt: u64,
        kind: SecretKind,
    ) -> Result<Zeroizing<String>> {
        self.tick(host);
        let mut state = self.shared.state();
        self.check_ready(&state)?;
        let flow = state
            .flow
            .as_mut()
            .filter(|flow| flow.wire.attempt == attempt)
            .ok_or_else(DeskError::missing)?;
        if flow
            .secret
            .as_ref()
            .is_none_or(|secret| secret.kind != kind)
        {
            return Err(DeskError::missing());
        }
        let secret = flow.secret.take().expect("matched");
        flow.read_recovery = kind == SecretKind::Recovery;
        Ok(secret.code)
    }

    pub fn acknowledge(&self, host: &Arc<Mutex<Host>>, attempt: Option<u64>) -> Result<()> {
        self.tick(&lock(host));
        let mut state = self.shared.state();
        self.check_ready(&state)?;
        if state.auxiliary_pending {
            return Err(DeskError::busy());
        }
        if let Some(attempt) = attempt {
            let flow = state
                .flow
                .as_mut()
                .filter(|flow| {
                    flow.wire.attempt == attempt
                        && flow.wire.step == "show_code"
                        && flow.read_recovery
                })
                .ok_or_else(DeskError::missing)?;
            flow.secret = None;
            flow.step("working");
        } else if state.flow.as_ref().is_some_and(|flow| !flow.terminal()) {
            return Err(DeskError::busy());
        }
        self.send(host, &state, Command::Seen(attempt))?;
        state.auxiliary_pending = true;
        drop(state);
        self.shared.changed();
        Ok(())
    }

    pub fn refresh(&self, host: &Arc<Mutex<Host>>, sign_in: bool) -> Result<()> {
        self.tick(&lock(host));
        let mut state = self.shared.state();
        self.check_ready(&state)?;
        state.scope.epoch()?;
        if state.auxiliary_pending {
            return Err(DeskError::busy());
        }
        self.send(host, &state, Command::Refresh { sign_in })?;
        state.auxiliary_pending = true;
        Ok(())
    }

    pub fn cancel(&self, attempt: u64) -> Result<()> {
        let mut state = self.shared.state();
        let Some(flow) = state
            .flow
            .as_ref()
            .filter(|flow| flow.wire.attempt == attempt)
        else {
            // A lock or an earlier cancel may already have cleared this attempt.
            return Ok(());
        };
        if flow.committing {
            return Err(DeskError::busy());
        }
        state.clear_flow();
        drop(state);
        let _ = self.sender.send(Message::Wake);
        self.shared.changed();
        Ok(())
    }

    /// Set flags and end the relay calls of a running push; no join, no I/O.
    pub fn stop(&self) {
        let mut state = self.shared.state();
        state.stopped = true;
        state.clear_flow();
        drop(state);
        // After the cancel: a push that starts later sees it and does not run.
        self.shared.running.forget();
        let _ = self.sender.send(Message::Stop);
    }

    /// Stop, then wait for the worker without the Host lock. A poll of a pending
    /// join gets at most `SHUTDOWN_LIMIT`: the join stays on disk and resumes at the
    /// next start, and the stopped desk refuses the poll's late answer.
    pub fn shutdown(&self) {
        self.stop();
        let Some((worker, end)) = lock(&self.worker).take() else {
            return;
        };
        let ended = !matches!(
            end.recv_timeout(SHUTDOWN_LIMIT),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        if ended
            || !self
                .shared
                .polling_join
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = worker.join();
        }
    }

    fn check_ready(&self, state: &State) -> Result<()> {
        if state.stopped {
            return Err(DeskError::cancelled());
        }
        if self.shared.session.store().is_none() {
            return Err(ConnectError::KeychainUnavailable.into());
        }
        Ok(())
    }

    fn send(&self, host: &Arc<Mutex<Host>>, state: &State, command: Command) -> Result<()> {
        let job = Job {
            host: Arc::clone(host),
            generation: state.generation,
            scope: state.scope,
            command,
        };
        self.sender
            .send(Message::Work(Box::new(job)))
            .map_err(|_| DeskError::new("unavailable", "The account worker is unavailable."))
    }
}

impl Drop for AccountDesk {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Shorten the owner checks of account flows in a debug build. Tests use it to
/// reach the time limit of a check. Each test runs in its own process.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn limit_owner_checks_for_tests(limit: Option<Duration>) {
    *lock(&CHECK_LIMIT_FOR_TESTS) = limit;
}

#[cfg(debug_assertions)]
static CHECK_LIMIT_FOR_TESTS: Mutex<Option<Duration>> = Mutex::new(None);

fn check_deadline(prompt: &OwnerPrompt) -> Duration {
    let deadline = prompt.deadline();
    #[cfg(debug_assertions)]
    if let Some(limit) = *lock(&CHECK_LIMIT_FOR_TESTS)
        && let Some(now) = crate::broker::approvals::owner_window::sleep_inclusive_now()
    {
        return deadline.min(now + limit);
    }
    deadline
}

#[cfg(feature = "desktop")]
pub(crate) use work::{confirm_join, create, delete_account, revoke_device, start_join};
