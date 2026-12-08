//! Credential forms and actions for the native owner shell.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::broker::approvals::{
    LocalWindowSource, OwnerAction, OwnerAuthError, OwnerGate, OwnerProof,
};
use crate::clipboard::{self, CodeClipboard};
use crate::history::act::{self, Loosen};
use crate::native::{AuthCancel, NativeError};
use crate::owner::model::{ItemDraft, ModelError, ModelResult};
use crate::owner::owner_store::{
    OwnerDetails, OwnerSession, OwnerSummary, REVEAL_TIME, SecretForm, field_label, is_setup_key,
};
use crate::vault::{
    DeclarationSource, Environment, Vault, VaultErrorKind, VaultResult,
    answers::{AnswerExpiry, OwnerAnswer},
    exceptions::{AgentException, ExceptionKind},
};
use zeroize::Zeroize;

use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::{Host, Topic, Waker};

pub struct ItemDesk {
    prompt: Arc<OwnerPrompt>,
    state: Arc<Mutex<Attempts>>,
    clipboard: Arc<Mutex<CodeClipboard>>,
    wake: Waker,
}

#[derive(Default)]
struct Attempts {
    next: u64,
    current: Option<Attempt>,
    workers: Vec<JoinHandle<()>>,
    stopped: bool,
}

struct Attempt {
    number: u64,
    item: u64,
    action: &'static str,
    revision: u64,
    epoch: [u8; 32],
    cancel: AuthCancel,
    result: Option<ModelResult<Completed>>,
    reveal_until: Option<Instant>,
}

struct Completed {
    outcome: &'static str,
    clear_in: Option<u64>,
}

pub struct AttemptView {
    pub attempt: u64,
    pub id: u64,
    pub action: &'static str,
    pub state: &'static str,
    pub outcome: Option<&'static str>,
    pub clear_in: Option<u64>,
    pub message: Option<String>,
    pub code: Option<&'static str>,
}

impl Attempt {
    fn view(&self) -> AttemptView {
        let (state, outcome, clear_in, message, code) = match &self.result {
            None => ("checking", None, None, None, None),
            Some(Ok(done)) => ("done", Some(done.outcome), done.clear_in, None, None),
            Some(Err(error)) => (
                "failed",
                None,
                None,
                Some(error.message.clone()),
                Some(error.code),
            ),
        };
        AttemptView {
            attempt: self.number,
            id: self.item,
            action: self.action,
            state,
            outcome,
            clear_in,
            message,
            code,
        }
    }

    fn cancel(&mut self) {
        self.cancel.cancel();
        if self.result.is_none() {
            self.result = Some(Err(cancelled()));
        }
    }

    fn discard_reveal(&mut self, host: &mut Host) {
        if self.reveal_until.take().is_some() && host.session.epoch() == Some(self.epoch) {
            let _ = host.session.hide(self.item);
        }
    }
}

pub enum ItemAction {
    Environment(Environment),
    Reveal,
    Copy {
        field: String,
        session: Option<String>,
    },
    CodeCopy(String),
    Unarchive,
    Delete,
    RemoveAnswer(u64),
    AlwaysAsk(bool),
    RemoveException {
        agent: u64,
        kind: ExceptionKind,
    },
    ConfirmReview(String),
}

impl ItemAction {
    fn name(&self) -> &'static str {
        match self {
            Self::Environment(_) => "environment",
            Self::Reveal => "reveal",
            Self::Copy { .. } => "copy",
            Self::CodeCopy(_) => "code_copy",
            Self::Unarchive => "unarchive",
            Self::Delete => "delete",
            Self::RemoveAnswer(_) => "remove_answer",
            Self::AlwaysAsk(_) => "always_ask",
            Self::RemoveException { .. } => "remove_exception",
            Self::ConfirmReview(_) => "confirm_review",
        }
    }

    fn owner_action(&self, item_id: u64, revision: u64) -> OwnerAction {
        match self {
            Self::Environment(_) | Self::Unarchive => OwnerAction::ChangeItemRules { item_id },
            Self::Reveal => OwnerAction::Reveal { item_id },
            Self::Copy { field, .. } => OwnerAction::CopyField {
                item_id,
                field: field.clone(),
                revision,
            },
            Self::CodeCopy(field) => OwnerAction::CopyCode {
                item_id,
                field: field.clone(),
            },
            Self::Delete => OwnerAction::DeleteItem { item_id, revision },
            Self::AlwaysAsk(false) | Self::ConfirmReview(_) => {
                OwnerAction::ChangeItemRules { item_id }
            }
            Self::RemoveException { agent, kind } => OwnerAction::RemoveAgentException {
                agent_id: *agent,
                item_id,
                kind: *kind,
            },
            Self::AlwaysAsk(true) | Self::RemoveAnswer(_) => {
                unreachable!("tightening needs no proof")
            }
        }
    }

    fn tightening(&self) -> bool {
        matches!(
            self,
            Self::Environment(Environment::Production)
                | Self::AlwaysAsk(true)
                | Self::RemoveAnswer(_)
                | Self::RemoveException {
                    kind: ExceptionKind::Only,
                    ..
                }
        )
    }

    fn announce(&self, wake: &Waker) {
        wake(Topic::Items);
        match self {
            Self::RemoveException { .. } => wake(Topic::Agents),
            Self::ConfirmReview(_) => wake(Topic::Review),
            _ => {}
        }
    }
}

pub struct Started {
    pub attempt: u64,
    pub state: &'static str,
}

pub struct RevealedField<'a> {
    pub field: &'a str,
    pub label: String,
    pub value: &'a str,
}

impl ItemDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>) -> Self {
        Self {
            prompt,
            state: Arc::new(Mutex::new(Attempts::default())),
            clipboard: Arc::new(Mutex::new(CodeClipboard::default())),
            wake: Arc::clone(&host.waker),
        }
    }

    pub fn tick(&self, host: &Host) {
        let epoch = host.session.epoch();
        guard(&self.clipboard).tick(Instant::now(), epoch);
        let mut state = guard(&self.state);
        if let Some(attempt) = &mut state.current
            && epoch != Some(attempt.epoch)
        {
            attempt.cancel();
            attempt.reveal_until = None;
        }
    }

    pub fn shutdown(&self) {
        let workers = {
            let mut state = guard(&self.state);
            state.stopped = true;
            if let Some(attempt) = &mut state.current {
                attempt.cancel();
            }
            std::mem::take(&mut state.workers)
        };
        for worker in workers {
            let _ = worker.join();
        }
        guard(&self.clipboard).end_session();
    }

    pub fn start(
        &self,
        host: &Arc<Mutex<Host>>,
        item: u64,
        revision: Option<u64>,
        action: ItemAction,
    ) -> ModelResult<Started> {
        let (send, receive) = mpsc::channel();
        let number = {
            let mut locked = host.lock().map_err(|_| internal())?;
            let details = locked.edit_item(item, revision)?;
            let epoch = locked.session.epoch().ok_or_else(locked_error)?;
            if let ItemAction::Copy {
                session: Some(expected),
                ..
            } = &action
                && *expected != crate::companion::crypto::sha256_hex(&epoch)
            {
                return Err(fail("conflict", "The vault session changed. Search again."));
            }
            let gate = locked.owner_gate();
            locked.check_item_action(&details, &action)?;
            let tightening = action.tightening();
            let original = locked.item_action_state(&details, &action)?;

            let mut state = guard(&self.state);
            if state.stopped {
                return Err(cancelled());
            }
            if (!tightening && self.prompt.busy())
                || state.current.as_ref().is_some_and(|a| a.result.is_none())
            {
                return Err(fail("busy", "An owner check is active."));
            }
            if let Some(attempt) = &mut state.current {
                attempt.discard_reveal(&mut locked);
            }
            state.workers.retain(|worker| !worker.is_finished());
            state.next = state.next.checked_add(1).ok_or_else(internal)?;
            let number = state.next;
            let cancel = AuthCancel::new();
            let mut attempt = Attempt {
                number,
                item,
                action: action.name(),
                revision: details.revision,
                epoch,
                cancel: cancel.clone(),
                result: None,
                reveal_until: None,
            };
            if tightening {
                locked.tighten_item(item, &action)?;
                attempt.result = Some(Ok(Completed {
                    outcome: "saved",
                    clear_in: None,
                }));
                state.current = Some(attempt);
                action.announce(&self.wake);
                return Ok(Started {
                    attempt: number,
                    state: "done",
                });
            }
            state.current = Some(attempt);
            let work = ItemWork {
                number,
                id: item,
                revision: details.revision,
                original,
                epoch,
                action,
                cancel,
                gate,
                host: Arc::clone(host),
                state: Arc::clone(&self.state),
                clipboard: Arc::clone(&self.clipboard),
                prompt: Arc::clone(&self.prompt),
                wake: Arc::clone(&self.wake),
            };
            match thread::Builder::new()
                .name("apassy-item-action".to_owned())
                .spawn(move || {
                    work.run(send);
                }) {
                Ok(worker) => state.workers.push(worker),
                Err(_) => {
                    state.current = None;
                    return Err(internal());
                }
            }
            number
        };
        // The worker reports immediately before it asks the owner. If the
        // global window supplies proof, return the actual action result.
        let state = receive.recv().map_err(|_| internal())??;
        Ok(Started {
            attempt: number,
            state,
        })
    }

    pub fn attempt(&self, host: &Host, number: u64) -> ModelResult<AttemptView> {
        unlocked(&host.session)?;
        guard(&self.state)
            .current
            .as_ref()
            .filter(|attempt| {
                attempt.number == number && host.session.epoch() == Some(attempt.epoch)
            })
            .map(Attempt::view)
            .ok_or_else(not_found)
    }

    pub fn cancel(&self, host: &mut Host, number: u64) {
        let mut state = guard(&self.state);
        if let Some(attempt) = &mut state.current
            && attempt.number == number
        {
            attempt.cancel();
            attempt.discard_reveal(host);
            (self.wake)(Topic::Items);
        }
    }

    pub fn revealed<T>(
        &self,
        host: &mut Host,
        number: u64,
        reply: impl FnOnce(u64, u64, &[RevealedField<'_>]) -> T,
    ) -> ModelResult<T> {
        unlocked(&host.session)?;
        let mut state = guard(&self.state);
        let attempt = state
            .current
            .as_mut()
            .filter(|attempt| {
                attempt.number == number && host.session.epoch() == Some(attempt.epoch)
            })
            .ok_or_else(not_found)?;
        let until = attempt.reveal_until.take().ok_or_else(not_found)?;
        let id = attempt.item;
        let result = (|| {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(not_found());
            }
            let details = host.edit_item(id, Some(attempt.revision))?;
            let fields: Vec<_> = details
                .secret_lines
                .iter()
                .filter(|line| {
                    host.session
                        .can_copy_field(id, &line.name, details.revision)
                })
                .filter_map(|line| {
                    let value = host.session.revealed_value(id, &line.name)?;
                    Some(RevealedField {
                        field: &line.name,
                        label: if line.name == "secret" {
                            "Secret".to_owned()
                        } else {
                            field_label(&line.name)
                        },
                        value,
                    })
                })
                .collect();
            if fields.is_empty() {
                return Err(not_found());
            }
            let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
            Ok(reply(id, seconds, &fields))
        })();
        // Both failure and success end the one-shot reveal.
        let _ = host.session.hide(id);
        result
    }
}

struct ItemWork {
    number: u64,
    id: u64,
    revision: u64,
    original: ActionState,
    epoch: [u8; 32],
    action: ItemAction,
    cancel: AuthCancel,
    gate: OwnerGate,
    host: Arc<Mutex<Host>>,
    state: Arc<Mutex<Attempts>>,
    clipboard: Arc<Mutex<CodeClipboard>>,
    prompt: Arc<OwnerPrompt>,
    wake: Waker,
}

impl ItemWork {
    fn run(&self, start: mpsc::Sender<ModelResult<&'static str>>) {
        let mut reported = false;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let action = self.action.owner_action(self.id, self.revision);
            let proof = if !matches!(self.action, ItemAction::ConfirmReview(_))
                && let Some(proof) = self
                    .gate
                    .reuse_local(action.clone(), LocalWindowSource::LocalOwner)
            {
                proof
            } else {
                let _ = start.send(Ok("checking"));
                reported = true;
                (self.wake)(Topic::Items);
                self.check(&action)?
            };
            self.apply(proof)
        }))
        .unwrap_or_else(|_| Err(internal()));
        let status = result.as_ref().map(|_| "done").map_err(Clone::clone);
        // Commit records success while the host is still locked. An error
        // never replaces a cancellation or a newer attempt.
        if let Err(error) = result {
            let mut state = guard(&self.state);
            if let Some(attempt) = &mut state.current
                && attempt.number == self.number
                && attempt.result.is_none()
            {
                attempt.result = Some(Err(error));
            }
        }
        self.action.announce(&self.wake);
        if !reported {
            let _ = start.send(status);
        }
    }

    fn check(&self, action: &OwnerAction) -> ModelResult<OwnerProof> {
        let host = Arc::clone(&self.host);
        let epoch = self.epoch;
        let context = Arc::new(PromptContext {
            attempt: self.number,
            subject: "item",
            question: None,
            item: Some(self.id),
            deadline: self.prompt.deadline(),
            still_shown: Box::new(move || {
                host.lock()
                    .is_ok_and(|host| host.session.epoch() == Some(epoch))
            }),
        });
        authorize_prompted(
            &self.prompt,
            &self.gate,
            action,
            context,
            false,
            &self.cancel,
            || Ok(()),
        )
        .map_err(|error| match error {
            OwnerAuthError::Cancelled
            | OwnerAuthError::TouchIdCancelled
            | OwnerAuthError::SessionChanged => cancelled(),
            OwnerAuthError::VaultLocked => locked_error(),
            OwnerAuthError::Other(detail)
                if detail
                    == NativeError::Protocol("An owner check is active.".into()).to_string() =>
            {
                fail("busy", "An owner check is active.")
            }
            _ => fail("internal", "The owner check failed. Try again."),
        })
    }

    fn apply(&self, mut proof: OwnerProof) -> ModelResult<()> {
        let mut host = self.host.lock().map_err(|_| internal())?;
        let mut state = guard(&self.state);
        let attempt = state
            .current
            .as_mut()
            .filter(|attempt| attempt.number == self.number && !self.cancel.is_cancelled())
            .ok_or_else(cancelled)?;
        if host.session.epoch() != Some(self.epoch) {
            return Err(cancelled());
        }
        let details = host.edit_item(self.id, Some(self.revision))?;
        host.check_item_action(&details, &self.action)?;
        if !matches!(self.action, ItemAction::ConfirmReview(_))
            && host.item_action_state(&details, &self.action)? != self.original
        {
            return Err(fail(
                "conflict",
                "The agent settings changed. Open the credential again.",
            ));
        }
        let seed = proof.take_window_seed();
        let (outcome, clear_in) = match &self.action {
            ItemAction::Environment(environment) => {
                host.item_set_environment(self.id, *environment, Some(proof))?;
                ("saved", None)
            }
            ItemAction::Reveal => {
                // Starting the time here can only shorten the owner-store
                // reveal. The two timers must never extend one another.
                let until = Instant::now() + REVEAL_TIME;
                if let Err(error) = host.session.reveal(self.id, proof) {
                    let _ = host.session.hide(self.id);
                    return Err(error);
                }
                attempt.reveal_until = Some(until);
                ("revealed", None)
            }
            ItemAction::Copy { field, .. } => {
                let secret = host
                    .session
                    .copy_field(self.id, field, self.revision, proof)?;
                let clear = guard(&self.clipboard)
                    .copy_secret(secret, self.epoch, Instant::now())
                    .map_err(clipboard_error)?;
                ("copied", Some(clear.as_secs()))
            }
            ItemAction::CodeCopy(field) => {
                let code = host.session.copy_code(self.id, field, proof)?;
                let clear = guard(&self.clipboard)
                    .copy(code.digits, code.left, self.epoch, Instant::now())
                    .map_err(clipboard_error)?;
                ("copied", Some(clear.as_secs()))
            }
            ItemAction::Unarchive => {
                host.session.unarchive(self.id, proof)?;
                ("restored", None)
            }
            ItemAction::Delete => {
                host.session.delete_checked(self.id, self.revision, proof)?;
                ("deleted", None)
            }
            ItemAction::AlwaysAsk(false) => {
                host.loosen_rule(
                    Loosen::AlwaysAskOff {
                        item_id: self.id,
                        name: details.name,
                    },
                    proof,
                )?;
                ("saved", None)
            }
            ItemAction::RemoveException { agent, kind } => {
                let ActionState::Exception(agent_name, _) = &self.original else {
                    return Err(internal());
                };
                host.loosen_rule(
                    Loosen::RemoveAgentException {
                        agent_id: *agent,
                        agent_name: agent_name.clone(),
                        item_id: self.id,
                        kind: *kind,
                    },
                    proof,
                )?;
                ("saved", None)
            }
            ItemAction::ConfirmReview(digest) => {
                host.confirm_shown_review(self.id, self.revision, digest, proof)?;
                ("saved", None)
            }
            ItemAction::AlwaysAsk(true) | ItemAction::RemoveAnswer(_) => return Err(internal()),
        };
        if let Some(seed) = seed {
            seed.apply();
        }
        attempt.result = Some(Ok(Completed { outcome, clear_in }));
        Ok(())
    }
}

fn guard<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

fn clipboard_error(error: clipboard::PasteboardError) -> ModelError {
    fail("clipboard_unavailable", error.message())
}

fn internal() -> ModelError {
    fail(
        "internal",
        "Apassy could not complete the credential action.",
    )
}

fn not_found() -> ModelError {
    fail("not_found", "The credential action ended.")
}

fn cancelled() -> ModelError {
    fail("cancelled", "The credential action stopped.")
}

fn locked_error() -> ModelError {
    fail("vault_locked", "Unlock the vault first.")
}

fn fail(code: &'static str, message: &'static str) -> ModelError {
    ModelError {
        code,
        message: message.to_owned(),
    }
}

fn unlocked(session: &OwnerSession) -> ModelResult<()> {
    if !session.has_file() {
        return Err(fail("no_vault", "Open a vault first."));
    }
    if session.is_locked() {
        return Err(locked_error());
    }
    Ok(())
}

pub struct EditForm {
    pub item: OwnerDetails,
    pub draft: ItemDraft,
    pub environment: Environment,
}

pub struct ItemActions {
    pub revision: u64,
    pub production: bool,
    pub archived: bool,
    pub copyable: Vec<String>,
    pub codes: Vec<(String, String)>,
    pub clipboard_note: Option<&'static str>,
}

#[derive(PartialEq, Eq)]
enum ActionState {
    None,
    Environment(Option<crate::vault::Declaration>),
    Exception(String, AgentException),
}

pub fn answer_duration(expiry: AnswerExpiry) -> &'static str {
    match expiry {
        AnswerExpiry::UntilLock => "until_lock",
        AnswerExpiry::At(_) => "for_24_hours",
        AnswerExpiry::Always => "always",
    }
}

impl Host {
    fn edit_item(&self, id: u64, revision: Option<u64>) -> ModelResult<OwnerDetails> {
        unlocked(&self.session)?;
        let mut details = self.session.details(id)?;
        // Some imported credentials can have secrets in reserved metadata
        // fields. Erase any such value before this view leaves the host.
        for (field, value) in [
            ("service", &mut details.service),
            ("project", &mut details.project),
            ("username", &mut details.username),
            ("website", &mut details.website),
            ("host", &mut details.host),
            ("database", &mut details.database_name),
            ("public_key", &mut details.public_label),
        ] {
            if details.secret_lines.iter().any(|line| line.name == field) {
                value.zeroize();
            }
        }
        if revision.is_some_and(|revision| revision != details.revision) {
            return Err(fail("conflict", "The credential changed. Open it again."));
        }
        Ok(details)
    }

    fn item_edit_environment(&self, id: u64) -> ModelResult<Environment> {
        let Some(declaration) = self.session.declaration(id)? else {
            // An unset environment displays as Off. The vault retains its
            // conservative policy until the owner sets an environment.
            return Ok(Environment::Development);
        };
        let source = self
            .session
            .with_vault(|vault| vault.declaration_sources(id))
            .and_then(Result::ok)
            .map_or(DeclarationSource::Owner, |sources| sources.environment);
        Ok(match source {
            DeclarationSource::Default | DeclarationSource::Usage => Environment::Development,
            _ => declaration.environment,
        })
    }

    fn check_item_action(&self, item: &OwnerDetails, action: &ItemAction) -> ModelResult<()> {
        let copyable = |field: &str| self.session.can_copy_field(item.id, field, item.revision);
        let offered = match action {
            ItemAction::Reveal => item.secret_lines.iter().any(|line| copyable(&line.name)),
            ItemAction::Copy { field, .. } => !item.archived && copyable(field),
            ItemAction::CodeCopy(field) => {
                !item.archived
                    && item
                        .details
                        .iter()
                        .any(|line| line.totp && line.name == *field)
            }
            ItemAction::Unarchive => item.archived,
            ItemAction::Environment(_) | ItemAction::Delete => true,
            ItemAction::RemoveAnswer(_)
            | ItemAction::AlwaysAsk(_)
            | ItemAction::RemoveException { .. }
            | ItemAction::ConfirmReview(_) => true,
        };
        if !offered {
            return Err(fail(
                "unsupported_field",
                "This credential action is not available.",
            ));
        }
        if matches!(action, ItemAction::Copy { .. } | ItemAction::CodeCopy(_))
            && let Err(note) = clipboard::availability()
        {
            return Err(fail("clipboard_unavailable", note));
        }
        Ok(())
    }

    pub fn item_rules(&self, id: u64) -> ModelResult<(bool, Vec<OwnerAnswer>)> {
        self.edit_item(id, None)?;
        self.vault_rule(|vault| Ok((vault.always_ask(id)?, vault.answers_for_item(id)?)))
    }

    pub(super) fn vault_rule<T>(
        &self,
        edit: impl FnOnce(&mut Vault) -> VaultResult<T>,
    ) -> ModelResult<T> {
        unlocked(&self.session)?;
        self.session
            .with_vault(edit)
            .ok_or_else(locked_error)?
            .map_err(|error| match error.kind() {
                VaultErrorKind::Locked => locked_error(),
                VaultErrorKind::NotFound => fail(
                    "not_found",
                    "The credential or agent is no longer available.",
                ),
                VaultErrorKind::InvalidInput => {
                    fail("invalid_input", "The agent setting is not valid.")
                }
                VaultErrorKind::Busy => fail("busy", "The vault is busy. Try again."),
                _ => fail(
                    "internal",
                    "Apassy could not read or change the agent settings.",
                ),
            })
    }

    fn item_action_state(
        &self,
        item: &OwnerDetails,
        action: &ItemAction,
    ) -> ModelResult<ActionState> {
        let id = item.id;
        let unavailable = || fail("not_found", "The agent setting is no longer available.");
        Ok(match *action {
            ItemAction::Environment(environment) => {
                let current = self.item_edit_environment(id)?;
                if (current == Environment::Production) == (environment == Environment::Production)
                {
                    return Err(fail(
                        "invalid_input",
                        "The Production setting is unchanged.",
                    ));
                }
                ActionState::Environment(self.session.declaration(id)?)
            }
            ItemAction::AlwaysAsk(on) => {
                if self.vault_rule(|vault| vault.always_ask(id))? == on {
                    return Err(unavailable());
                }
                ActionState::None
            }
            ItemAction::RemoveException { agent, kind } => {
                let (name, exception) = self.vault_rule(|vault| {
                    let name = vault
                        .list_agents()?
                        .into_iter()
                        .find(|row| row.id == agent && !row.revoked)
                        .map(|row| row.name);
                    let exception = vault
                        .agent_exceptions(agent)?
                        .into_iter()
                        .find(|row| row.item_id == id && row.kind == kind);
                    Ok((name, exception))
                })?;
                let (name, exception) = name.zip(exception).ok_or_else(unavailable)?;
                ActionState::Exception(name, exception)
            }
            ItemAction::ConfirmReview(ref expected) => {
                self.review_settings(id)?
                    .filter(|review| &review.digest == expected)
                    .ok_or_else(super::review::review_conflict)?;
                ActionState::None
            }
            _ => ActionState::None,
        })
    }

    fn tighten_item(&mut self, id: u64, action: &ItemAction) -> ModelResult<()> {
        match *action {
            ItemAction::Environment(Environment::Production) => {
                self.item_set_environment(id, Environment::Production, None)
            }
            ItemAction::AlwaysAsk(true) => self.vault_rule(|vault| vault.set_always_ask(id, true)),
            ItemAction::RemoveAnswer(answer) => {
                let removed = self.vault_rule(|vault| {
                    if vault
                        .answers_for_item(id)?
                        .iter()
                        .any(|row| row.id == answer)
                    {
                        vault.remove_answer(answer)
                    } else {
                        Ok(false)
                    }
                })?;
                if !removed {
                    return Err(fail("not_found", "The answer is no longer available."));
                }
                Ok(())
            }
            ItemAction::RemoveException {
                agent,
                kind: ExceptionKind::Only,
            } => {
                self.vault_rule(|vault| {
                    vault.remove_agent_exception(agent, id, ExceptionKind::Only)
                })?;
                Ok(())
            }
            _ => Err(internal()),
        }
    }

    fn loosen_rule(&mut self, rule: Loosen, proof: OwnerProof) -> ModelResult<()> {
        self.session
            .with_vault(|vault| act::apply(vault, &rule, proof))
            .ok_or_else(locked_error)?
            .map(|_| ())
            .map_err(|message| ModelError {
                code: "conflict",
                message,
            })
    }

    fn item_set_environment(
        &mut self,
        id: u64,
        environment: Environment,
        proof: Option<OwnerProof>,
    ) -> ModelResult<()> {
        // This edits just the environment and its source. In particular, it
        // preserves the project and any other owner or signal declarations.
        self.session
            .with_vault(|vault| {
                if environment != Environment::Production {
                    proof
                        .ok_or_else(internal)?
                        .check(
                            &OwnerAction::ChangeItemRules { item_id: id },
                            &vault.epoch(),
                        )
                        .map_err(|_| cancelled())?;
                }
                vault
                    .set_declaration_environment(id, environment)
                    .map_err(|_| internal())
            })
            .ok_or_else(locked_error)?
    }

    pub fn item_actions(&self, id: u64) -> ModelResult<ItemActions> {
        let item = self.edit_item(id, None)?;
        let copyable = item
            .secret_lines
            .iter()
            .filter(|field| {
                !item.archived && self.session.can_copy_field(id, &field.name, item.revision)
            })
            .map(|field| field.name.clone())
            .collect();
        let codes = item
            .details
            .into_iter()
            .filter(|detail| detail.totp && !item.archived)
            .map(|detail| (detail.name, detail.label))
            .collect();

        Ok(ItemActions {
            revision: item.revision,
            production: self.item_edit_environment(id)? == Environment::Production,
            archived: item.archived,
            copyable,
            codes,
            clipboard_note: clipboard::availability().err(),
        })
    }

    pub fn item_form(&self, id: u64) -> ModelResult<EditForm> {
        let item = self.edit_item(id, None)?;
        let draft = item.to_draft();
        let environment = self.item_edit_environment(id)?;
        Ok(EditForm {
            item,
            draft,
            environment,
        })
    }

    pub fn item_create(
        &mut self,
        draft: &ItemDraft,
        secrets: &SecretForm,
    ) -> ModelResult<OwnerSummary> {
        unlocked(&self.session)?;
        validate_details(None, draft, secrets)?;
        let saved = self.session.add(draft, secrets)?;
        (self.waker)(Topic::Items);
        Ok(saved)
    }

    pub fn item_update(
        &mut self,
        id: u64,
        revision: u64,
        draft: &ItemDraft,
        secrets: &SecretForm,
    ) -> ModelResult<OwnerSummary> {
        let current = self.edit_item(id, Some(revision))?;
        validate_details(Some(&current), draft, secrets)?;
        if draft.kind == crate::contracts::CredentialKind::Custom
            && current.kind == draft.kind
            && current.field_name != draft.field_name.trim()
            && secrets.custom_value.is_empty()
        {
            return Err(fail("invalid_input", "Enter the custom secret."));
        }
        let saved = self.session.update(id, revision, draft, secrets)?;
        (self.waker)(Topic::Items);
        Ok(saved)
    }

    pub fn item_archive(&mut self, id: u64, revision: u64) -> ModelResult<()> {
        self.edit_item(id, Some(revision))?;
        self.session.archive(id)?;
        (self.waker)(Topic::Items);
        Ok(())
    }
}

fn validate_details(
    current: Option<&OwnerDetails>,
    draft: &ItemDraft,
    secrets: &SecretForm,
) -> ModelResult<()> {
    if draft.details.len() > secrets.details.len() {
        return Err(fail("invalid_input", "Use ten custom details or fewer."));
    }
    for (detail, typed) in draft.details.iter().zip(&secrets.details) {
        if let Some(stored) = &detail.stored
            && (!detail.hidden
                || !current.is_some_and(|item| {
                    item.details
                        .iter()
                        .any(|old| old.hidden && old.name == *stored)
                }))
        {
            return Err(fail(
                "invalid_input",
                "The stored custom detail is invalid.",
            ));
        }
        let setup_key = is_setup_key(&detail.label, typed);
        if (!detail.value.is_empty()
            && (detail.hidden || is_setup_key(&detail.label, &detail.value)))
            || (!typed.is_empty() && !detail.hidden && !setup_key)
        {
            return Err(fail(
                "invalid_input",
                "Use the secret input for a hidden detail.",
            ));
        }
        if setup_key && !typed.is_empty() && crate::otp::Totp::parse(typed).is_err() {
            return Err(fail(
                "invalid_input",
                "Enter a valid one-time password setup key.",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::Value;
    use zeroize::Zeroizing;

    use crate::clipboard::memory::MemoryBoard;
    use crate::host::owner_prompt::{OwnerPromptEvent, PromptOutcome};

    use super::*;

    const PASS: &str = "synthetic S6 passphrase";
    const TOKEN: &str = "synthetic S6 token";
    const WAIT: Duration = Duration::from_secs(8);

    struct Fixture {
        desk: ItemDesk,
        host: Arc<Mutex<Host>>,
        checks: mpsc::Receiver<Value>,
        events: mpsc::Receiver<Topic>,
        item: OwnerSummary,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut host = Host::idle();
            let (send, events) = mpsc::channel();
            host.set_waker(Arc::new(move |topic| {
                let _ = send.send(topic);
            }));
            host.session
                .create_file(&dir.path().join("vault.apassy"), PASS)
                .unwrap();
            host.session.unlock(PASS).unwrap();
            let mut secrets = SecretForm::default();
            secrets.token.push_str(TOKEN);
            let item = host
                .item_create(
                    &ItemDraft {
                        name: "Synthetic credential".to_owned(),
                        ..ItemDraft::default()
                    },
                    &secrets,
                )
                .unwrap();
            let (send, checks) = mpsc::channel();
            let prompt = Arc::new(OwnerPrompt::new(Some(
                move |event: OwnerPromptEvent<'_>| {
                    let _ = send.send(serde_json::to_value(event).unwrap());
                },
            )));
            let desk = ItemDesk::new(&host, prompt);
            Self {
                desk,
                host: Arc::new(Mutex::new(host)),
                checks,
                events,
                item,
                _dir: dir,
            }
        }

        fn start(&self, action: ItemAction) -> ModelResult<Started> {
            self.desk
                .start(&self.host, self.item.id, Some(self.item.revision), action)
        }

        fn check(&self) -> String {
            let event = self.checks.recv_timeout(WAIT).unwrap();
            assert_eq!(event["type"], "check");
            event["check_id"].as_str().unwrap().to_owned()
        }

        fn wait(&self, number: u64) -> AttemptView {
            let until = Instant::now() + WAIT;
            loop {
                let view = self.desk.attempt(&guard(&self.host), number).unwrap();
                if view.state != "checking" {
                    return view;
                }
                self.events
                    .recv_timeout(until.saturating_duration_since(Instant::now()))
                    .unwrap();
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.desk.shutdown();
        }
    }

    #[test]
    fn review_refuses_settings_that_change_during_the_owner_check() {
        let fixture = Fixture::new();
        let id = fixture.item.id;
        let backup = fixture._dir.path().join("backup.apassy");
        let restored = fixture._dir.path().join("restored.apassy");
        let digest = {
            let mut host = guard(&fixture.host);
            host.session
                .with_vault(|vault| {
                    vault.set_env_binding(id, "FIRST_KEY", "token").unwrap();
                    vault.backup(&backup).unwrap();
                })
                .unwrap();
            drop(crate::vault::Vault::restore(&backup, &restored, PASS).unwrap());
            host.session.open_file(&restored).unwrap();
            host.session.unlock(PASS).unwrap();
            host.review_settings(id).unwrap().unwrap().digest
        };
        let started = fixture.start(ItemAction::ConfirmReview(digest)).unwrap();
        let check = fixture.check();
        guard(&fixture.host)
            .session
            .with_vault(|vault| {
                vault.set_env_binding(id, "SECOND_KEY", "token").unwrap();
            })
            .unwrap();
        assert!(fixture.desk.prompt.finish(&check, PromptOutcome::Passed));
        let refused = fixture.wait(started.attempt);
        assert_eq!(refused.code, Some("conflict"));
        assert!(guard(&fixture.host).session.needs_review(id).unwrap());
    }

    #[test]
    fn unavailable_clipboard_blocks_copy_before_an_owner_check() {
        let fixture = Fixture::new();
        let note = "The clipboard helper is unavailable.";
        let _unavailable = clipboard::test_session::unavailable(note);
        let actions = guard(&fixture.host).item_actions(fixture.item.id).unwrap();
        assert_eq!(actions.clipboard_note, Some(note));
        assert_eq!(actions.copyable, ["token"]);
        let Err(error) = fixture.start(ItemAction::Copy {
            field: "token".into(),
            session: None,
        }) else {
            panic!("copy started with no clipboard");
        };
        assert_eq!(error.code, "clipboard_unavailable");
        assert_eq!(error.message, note);
        assert!(fixture.checks.try_recv().is_err());
    }

    #[test]
    fn copied_secrets_clear_after_thirty_seconds_and_on_epoch_change() {
        let board = MemoryBoard::default();
        let mut clipboard = CodeClipboard::with_board(Box::new(board.clone()));
        let start = Instant::now();
        let epoch = [1; 32];
        let value = || Zeroizing::new(TOKEN.to_owned());

        let delay = clipboard.copy_secret(value(), epoch, start).unwrap();
        assert_eq!(delay, Duration::from_secs(30));
        assert!(board.with(|board| board.concealed && board.transient && board.local_only));
        assert!(
            clipboard
                .tick(start + Duration::from_secs(29), Some(epoch))
                .is_some()
        );
        assert_eq!(clipboard.tick(start + delay, Some(epoch)), None);
        assert!(board.with(|board| board.text.is_none()));

        clipboard.copy_secret(value(), epoch, start).unwrap();
        assert_eq!(clipboard.tick(start, Some([2; 32])), None);
        assert!(board.with(|board| board.text.is_none()));

        for (left, seconds) in [(1, 10), (15, 15), (90, 30)] {
            let delay = clipboard.copy(value(), left, epoch, start).unwrap();
            assert_eq!(delay, Duration::from_secs(seconds));
        }
    }

    #[test]
    fn taking_a_reveal_disposes_of_the_owner_store_value() {
        let fixture = Fixture::new();
        let started = fixture.start(ItemAction::Reveal).unwrap();
        assert!(
            fixture
                .desk
                .prompt
                .finish(&fixture.check(), PromptOutcome::Passed)
        );
        assert_eq!(fixture.wait(started.attempt).outcome, Some("revealed"));

        let mut host = guard(&fixture.host);
        let id = fixture.item.id;
        assert!(host.session.revealed_value(id, "token").is_some());
        assert!(
            fixture
                .desk
                .revealed(&mut host, started.attempt, |item, seconds, fields| {
                    assert_eq!(item, id);
                    assert!((1..=30).contains(&seconds));
                    assert_eq!(fields.len(), 1);
                    fields[0].value == TOKEN
                })
                .unwrap()
        );
        assert!(host.session.revealed_value(id, "token").is_none());
        assert_eq!(
            fixture
                .desk
                .revealed(&mut host, started.attempt, |_, _, _| ())
                .unwrap_err()
                .code,
            "not_found"
        );
    }

    #[test]
    fn a_cancelled_check_cannot_delete_the_credential() {
        let fixture = Fixture::new();
        let started = fixture.start(ItemAction::Delete).unwrap();
        let check = fixture.check();
        fixture
            .desk
            .cancel(&mut guard(&fixture.host), started.attempt);
        fixture.desk.prompt.finish(&check, PromptOutcome::Passed);
        fixture.desk.shutdown();
        assert_eq!(fixture.wait(started.attempt).state, "failed");
        assert!(
            guard(&fixture.host)
                .session
                .details(fixture.item.id)
                .is_ok()
        );
    }

    #[test]
    fn a_question_check_makes_item_checks_busy() {
        let fixture = Fixture::new();
        let gate = guard(&fixture.host).owner_gate();
        let prompt = Arc::clone(&fixture.desk.prompt);
        let id = fixture.item.id;
        let worker = thread::spawn(move || {
            let context = Arc::new(PromptContext {
                attempt: 96,
                subject: "question",
                question: Some(31),
                item: None,
                deadline: prompt.deadline(),
                still_shown: Box::new(|| true),
            });
            // Use an action with a local owner check to occupy the same callback
            // channel that the question desk uses. No proof is applied.
            authorize_prompted(
                &prompt,
                &gate,
                &OwnerAction::Reveal { item_id: id },
                context,
                false,
                &AuthCancel::new(),
                || Ok(()),
            )
        });
        let check = fixture.check();
        assert_eq!(
            fixture.start(ItemAction::Reveal).err().unwrap().code,
            "busy"
        );
        assert!(fixture.desk.prompt.finish(&check, PromptOutcome::Cancelled));
        assert!(worker.join().unwrap().is_err());
    }
}
