//! Local questions and their answer attempts.

mod credential;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use super::{Host, Topic, Waker};
#[cfg(test)]
use crate::broker::approvals::OwnerCheck;
use crate::broker::approvals::{
    AnswerKind, ApprovalOutcome, ApprovalQueue, ApprovalRefusal, CheckMethod, EndNote,
    LocalWindowSource, OwnerAction, OwnerAuthError, OwnerGate, OwnerProof, PendingRun,
    QuestionInfo, UNVERIFIED_AGENT, shell_words,
};
use crate::broker::route_diagnostics::ReasonKind;
use crate::broker::{SharedVault, action_kind::ActionKind};
use crate::native::AuthCancel;
use crate::questions::effect;
use crate::vault::{SecretValue, Vault, answers::AnswerDuration};

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionAnswer {
    Deny,
    Once,
    InProject,
    Save,
    UseExisting,
}

pub struct AnswerRequest<'a> {
    pub id: u64,
    pub view: &'a str,
    pub answer: QuestionAnswer,
    pub scope: Option<&'a str>,
    pub automatic: bool,
    pub values: Vec<SecretValue>,
    pub item: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionError {
    NotWaiting,
    Changed,
    Busy,
    NotOffered,
    Unavailable,
    Locked,
    InvalidInput,
    MissingValues,
    ShortSecret,
    FolderGone,
    Conflict,
}

impl QuestionError {
    pub fn code(self) -> &'static str {
        match self {
            Self::NotWaiting => "not_waiting",
            Self::Changed => "changed",
            Self::Busy => "busy",
            Self::NotOffered => "not_offered",
            Self::Unavailable => "unavailable",
            Self::Locked => "locked",
            Self::InvalidInput | Self::MissingValues | Self::ShortSecret => "invalid_input",
            Self::FolderGone => "not_found",
            Self::Conflict => "conflict",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::NotWaiting => "The request no longer waits for an answer.",
            Self::Changed => "The request changed. Read the current request.",
            Self::Busy => "An owner check is active.",
            Self::NotOffered => "This answer or check is not available for the request.",
            Self::Unavailable => "The question service is not available.",
            Self::Locked => "Unlock the vault first.",
            Self::InvalidInput => "The request is invalid or has a missing field.",
            Self::MissingValues => "Fill every field. Nothing was saved.",
            Self::ShortSecret => "A secret needs at least 4 characters. Nothing was saved.",
            Self::FolderGone => "The folder is gone.",
            Self::Conflict => "The request no longer waits. Nothing was saved.",
        }
    }
}

impl From<ApprovalRefusal> for QuestionError {
    fn from(error: ApprovalRefusal) -> Self {
        match error {
            ApprovalRefusal::NotWaiting => Self::NotWaiting,
            ApprovalRefusal::Changed => Self::Changed,
            _ => Self::NotOffered,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum AttemptStatus {
    Checking,
    Success,
    Failed,
}

#[derive(Serialize)]
struct AttemptView {
    id: u64,
    question: u64,
    answer: QuestionAnswer,
    state: AttemptStatus,
    message: Option<String>,
}

struct Attempt {
    view: AttemptView,
    cancel: AuthCancel,
    automatic: bool,
    committing: bool,
}

impl Attempt {
    fn checking(&self) -> bool {
        matches!(self.view.state, AttemptStatus::Checking)
    }
}

#[derive(Default)]
struct State {
    attempt: Option<Attempt>,
    worker: Option<JoinHandle<()>>,
    next_attempt: u64,
    arrivals: BTreeMap<u64, u64>,
    next_arrival: u64,
    auto_started: BTreeSet<u64>,
    priority_cards: Vec<Weak<super::cards::Pending>>,
    credentials: credential::Desk,
    credential_tick: Option<Instant>,
}

impl State {
    fn ordered(&mut self, queue: &ApprovalQueue) -> Vec<(PendingRun, Duration)> {
        let mut pending = queue.pending_with_left();
        pending.retain(|(_, left)| !left.is_zero());
        let present: BTreeSet<_> = pending.iter().map(|(run, _)| run.id).collect();
        self.arrivals
            .retain(|id, _| present.contains(id) || self.credentials.cards.contains_key(id));
        self.auto_started.retain(|id| present.contains(id));
        let batch = self.next_arrival;
        self.next_arrival += 1;
        for id in present
            .into_iter()
            .chain(self.credentials.cards.keys().copied())
        {
            self.arrivals.entry(id).or_insert(batch);
        }
        pending.sort_by_key(|(run, left)| (self.arrivals[&run.id], *left, run.id));
        // Fix the order within this batch as well as between batches. Deadlines are
        // absolute, so this also preserves the original time-left order.
        pending
    }

    fn order(&self, id: u64, left: Duration) -> (u64, Duration, u64) {
        (self.arrivals[&id], left, id)
    }

    fn credential_first(&self, run: &PendingRun, left: Duration) -> bool {
        self.credentials.cards.iter().any(|(id, card)| {
            let remaining = credential::remaining(card.until);
            !remaining.is_zero() && self.order(*id, remaining) < self.order(run.id, left)
        })
    }

    fn refresh_credentials(&mut self, vault: Option<&Vault>) -> bool {
        let before = self.credentials.epoch;
        let changed = self.credentials.refresh(vault);
        if self.credentials.epoch != before
            && self
                .attempt
                .as_ref()
                .is_some_and(|attempt| attempt.view.question >= credential::BASE)
            && let Some(attempt) = self.attempt.take()
        {
            attempt.cancel.cancel();
        }
        changed
    }
}

/// A service can clear an unanswered automatic attempt. The run stays in the queue.
#[derive(Clone)]
pub(super) struct RunChecks(Weak<Mutex<State>>);

impl RunChecks {
    pub(super) fn post_priority_card(
        &self,
        card: &Arc<super::cards::Pending>,
        owner_acted: bool,
    ) -> Option<(u64, AuthCancel)> {
        let state = self.0.upgrade()?;
        let mut state = lock(&state);
        state
            .priority_cards
            .retain(|card| card.upgrade().is_some_and(|card| card.showing()));
        state.priority_cards.push(Arc::downgrade(card));
        // A check that the owner acted on (for example a submitted passphrase) stays theirs.
        if owner_acted {
            return None;
        }
        let attempt = state
            .attempt
            .take_if(|attempt| attempt.checking() && attempt.automatic && !attempt.committing)?;
        Some((attempt.view.question, attempt.cancel))
    }

    pub(super) fn busy(&self) -> bool {
        self.0.upgrade().is_some_and(|state| {
            lock(&state).attempt.as_ref().is_some_and(|attempt| {
                attempt.checking() && (!attempt.automatic || attempt.committing)
            })
        })
    }
}

pub struct QuestionDesk {
    cards: super::cards::CardDesk,
    vault: SharedVault,
    queue: Option<Arc<ApprovalQueue>>,
    prompt: Arc<OwnerPrompt>,
    state: Arc<Mutex<State>>,
    wake: Waker,
}

impl QuestionDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>) -> Self {
        let queue = host.approvals();
        let wake = Arc::clone(&host.waker);
        if let Some(queue) = &queue {
            let wake = Arc::clone(&wake);
            queue.watch(move || wake(Topic::Questions));
        }
        let state = Arc::new(Mutex::new(State::default()));
        host.cards()
            .set_run_checks(RunChecks(Arc::downgrade(&state)));
        Self {
            cards: host.cards().clone(),
            vault: host.session().shared_vault(),
            queue,
            prompt,
            state,
            wake,
        }
    }

    /// Claim the active check when the owner acts on it.
    pub fn mark_engaged(&self, id: &str, passphrase: bool) -> bool {
        let mut state = lock(&self.state);
        let Some(attempt) = state.attempt.as_mut().filter(|attempt| attempt.checking()) else {
            return false;
        };
        if !self
            .prompt
            .mark_engaged(id, attempt.view.id, &["question", "credential"], passphrase)
        {
            return false;
        }
        attempt.automatic = false;
        true
    }

    pub fn tick(&self) {
        let vault = unlocked(&self.vault);
        let mut state = lock(&self.state);
        let live = vault.as_ref().filter(|v| !v.is_locked());
        if live.map(Vault::epoch) == state.credentials.epoch
            && state
                .credential_tick
                .is_some_and(|tick| tick.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        state.credential_tick = Some(Instant::now());
        let changed = state.refresh_credentials(live);
        drop(state);
        drop(vault);
        if changed {
            (self.wake)(Topic::Questions);
        }
    }

    pub fn questions(&self, host: &Host) -> Value {
        let name = vault_name(host);
        let gate = host.owner_gate();
        let vault = unlocked(&self.vault);
        let live = vault.as_ref().filter(|v| !v.is_locked());
        let locked = live.is_none();
        let mut state = lock(&self.state);
        state.refresh_credentials(live);
        let mut entries = Vec::new();
        let mut ends = Vec::new();
        if let Some(queue) = &self.queue {
            if let Some(vault) = live {
                let pending = state.ordered(queue);
                entries.extend(pending.into_iter().map(|(run, left)| {
                    let order = state.order(run.id, left);
                    (order, entry(&run), Some(OwnerAction::ApproveRun(run)))
                }));
                entries.extend(state.credentials.cards.iter().map(|(&id, card)| {
                    let left = credential::remaining(card.until);
                    let entry = card.entry(vault, id, &name);
                    // The window policy is the same for every item the picker can offer.
                    let action = link_action(card, 0, String::new(), view(&entry));
                    (state.order(id, left), entry, Some(action))
                }));
                entries.sort_by_key(|(order, _, _)| *order);
                ends.extend(queue.ends_since(0).0.into_iter().map(closed));
                ends.extend(state.credentials.closed.iter().cloned());
                ends.sort_by_key(|end| end["at"].as_u64());
                let extra = ends.len().saturating_sub(256);
                ends.drain(..extra);
            } else {
                let crate::broker::approvals::LockedQuestions {
                    waiting,
                    closed: notes,
                } = queue.locked_questions();
                ends.extend(notes.into_iter().map(closed));
                entries.extend(
                    waiting
                        .into_iter()
                        .map(|(id, left)| ((0, left, id), unlock_entry(id), None)),
                );
            }
        }
        let attempt = state
            .attempt
            .as_ref()
            .map(|attempt| serde_json::to_value(&attempt.view).expect("attempt view"));
        drop(state);
        drop(vault);
        let count = entries.len();
        let questions: Vec<_> = entries
            .into_iter()
            .enumerate()
            .map(|(index, ((_, left, _), mut entry, action))| {
                entry["view"] = json!(view(&entry));
                entry["position"] = json!(index + 1);
                entry["count"] = json!(count);
                entry["seconds_left"] = json!(left.as_secs() + u64::from(left.subsec_nanos() != 0));
                entry["fresh"] = json!(action.is_some_and(|action| {
                    let source = if matches!(action, OwnerAction::LinkCredentialRequest { .. }) {
                        LocalWindowSource::LocalOwner
                    } else {
                        LocalWindowSource::AllowOnceClick
                    };
                    !gate.window_covers(&action, source)
                }));
                entry
            })
            .collect();
        json!({
            "broker": self.queue.is_some(),
            "vault": if locked { "locked" } else { "unlocked" },
            "questions": questions,
            "closed": ends,
            "attempt": attempt,
        })
    }

    pub fn items(
        &self,
        host: &Host,
        id: u64,
        shown: &str,
        query: &str,
    ) -> Result<Value, QuestionError> {
        let name = vault_name(host);
        let vault = unlocked(&self.vault);
        let vault = vault
            .as_ref()
            .filter(|v| !v.is_locked())
            .ok_or(QuestionError::Locked)?;
        if id < credential::BASE {
            return Err(QuestionError::NotOffered);
        }
        let mut state = lock(&self.state);
        state.refresh_credentials(Some(vault));
        state
            .credentials
            .shown(vault, id, shown, &name)?
            .items(vault, query)
    }

    fn answer_credential(
        &self,
        host: &Host,
        request: AnswerRequest<'_>,
    ) -> Result<Value, QuestionError> {
        let name = vault_name(host);
        let gate = host.owner_gate();
        let mut guard = unlocked(&self.vault);
        let vault = guard
            .as_mut()
            .filter(|v| !v.is_locked())
            .ok_or(QuestionError::Locked)?;
        let mut state = lock(&self.state);
        state.refresh_credentials(Some(vault));
        let AnswerRequest {
            id,
            view: shown,
            answer,
            scope,
            automatic,
            values,
            item,
        } = request;
        let card = state.credentials.shown(vault, id, shown, &name)?;
        if automatic || scope.is_some() {
            return Err(QuestionError::NotOffered);
        }
        let response = match (answer, item) {
            (QuestionAnswer::Save, None) => {
                card.validate_values(&values)?;
                credential::Response::Save(values)
            }
            (QuestionAnswer::UseExisting, Some(item)) if values.is_empty() => {
                let name = card.offered(vault, item)?;
                credential::Response::Link { item, name }
            }
            (QuestionAnswer::UseExisting, None) => return Err(QuestionError::InvalidInput),
            (QuestionAnswer::Deny, None) if values.is_empty() => credential::Response::Deny,
            _ => return Err(QuestionError::NotOffered),
        };
        if answer == QuestionAnswer::Deny {
            if let Some(attempt) = state.attempt.as_ref().filter(|attempt| {
                attempt.checking()
                    && !attempt.committing
                    && (attempt.automatic || attempt.view.question == id)
            }) {
                attempt.cancel.cancel();
            }
            let outcome = response.settle(vault, &card)?;
            state.credentials.answered(id, &card, outcome);
            drop(state);
            drop(guard);
            (self.wake)(Topic::Questions);
            (self.wake)(Topic::History);
            return Ok(json!({"state": "done", "outcome": outcome}));
        }
        let epoch = vault.epoch();
        let target = WorkTarget::Credential {
            card: Box::new(card),
            name,
            epoch,
            response,
        };
        self.start(state, gate, target, id, shown, answer, false)
    }

    pub fn answer(&self, host: &Host, request: AnswerRequest<'_>) -> Result<Value, QuestionError> {
        if request.id >= credential::BASE {
            self.answer_credential(host, request)
        } else {
            self.answer_run(host.owner_gate(), host.session().is_locked(), request)
        }
    }

    fn answer_run(
        &self,
        gate: OwnerGate,
        locked: bool,
        request: AnswerRequest<'_>,
    ) -> Result<Value, QuestionError> {
        let AnswerRequest {
            id,
            view: shown,
            answer,
            scope,
            automatic,
            values,
            item,
        } = request;
        if locked {
            return Err(QuestionError::Locked);
        }
        if !values.is_empty()
            || item.is_some()
            || matches!(answer, QuestionAnswer::Save | QuestionAnswer::UseExisting)
        {
            return Err(QuestionError::NotOffered);
        }
        if automatic && answer != QuestionAnswer::Once {
            return Err(QuestionError::InvalidInput);
        }
        let duration = match (answer, scope) {
            (_, None) | (QuestionAnswer::InProject, Some("always")) => AnswerDuration::Always,
            (QuestionAnswer::InProject, Some("until_lock")) => AnswerDuration::UntilLock,
            (QuestionAnswer::InProject, Some("24h")) => AnswerDuration::For24Hours,
            _ => return Err(QuestionError::NotOffered),
        };
        let queue = self.queue.as_ref().ok_or(QuestionError::Unavailable)?;
        // The vault lock always precedes the desk lock.
        let window_covers = automatic
            && queue
                .pending()
                .iter()
                .find(|run| run.id == id)
                .is_some_and(|run| window_covers_once(&gate, run));
        let vault = unlocked(&self.vault);
        let live = vault.as_ref().filter(|v| !v.is_locked());
        if live.is_none() {
            return Err(QuestionError::Locked);
        }
        let mut state = lock(&self.state);
        state.refresh_credentials(live);
        let pending = state.ordered(queue);
        let (run, left) = pending
            .iter()
            .find(|(run, _)| run.id == id)
            .ok_or(QuestionError::NotWaiting)?;
        drop(vault);
        if view(&entry(run)) != shown {
            return Err(QuestionError::Changed);
        }
        if automatic
            && state
                .priority_cards
                .iter()
                .any(|card| card.upgrade().is_some_and(|card| card.showing()))
        {
            let can_handoff = !state.attempt.as_ref().is_some_and(|attempt| {
                attempt.checking() && (!attempt.automatic || attempt.committing)
            });
            drop(state);
            if can_handoff {
                self.cards.prioritize_waiting_for_run(id);
            }
            return Err(QuestionError::NotOffered);
        }
        if automatic
            && (pending.first().is_none_or(|(head, _)| head.id != id)
                || state.credential_first(run, *left)
                || state.auto_started.contains(&id)
                || run.question.reason == ReasonKind::CloudAgent
                || run.question.classifiable_item().is_some()
                || window_covers)
        {
            return Err(QuestionError::NotOffered);
        }
        if answer == QuestionAnswer::Deny {
            if let Some(attempt) = state
                .attempt
                .as_ref()
                .filter(|a| a.checking() && a.automatic && !a.committing)
            {
                attempt.cancel.cancel();
            }
            drop(state);
            queue.deny_shown(run)?;
            return Ok(json!({"state": "done", "outcome": "denied"}));
        }
        let action = action_for(run, answer, duration)?;
        self.start(
            state,
            gate,
            WorkTarget::Run(Box::new(action)),
            id,
            shown,
            answer,
            automatic,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        mut state: MutexGuard<'_, State>,
        gate: OwnerGate,
        target: WorkTarget,
        id: u64,
        shown: &str,
        answer: QuestionAnswer,
        automatic: bool,
    ) -> Result<Value, QuestionError> {
        let previous = state.attempt.as_ref().filter(|attempt| attempt.checking());
        let replace =
            previous.is_some_and(|attempt| !automatic && attempt.automatic && !attempt.committing);
        if !replace
            && (previous.is_some() || (answer != QuestionAnswer::Save && self.prompt.busy()))
        {
            return Err(QuestionError::Busy);
        }

        let attempt = state.next_attempt + 1;
        let cancel = AuthCancel::new();
        let work = AnswerWork {
            vault: Arc::clone(&self.vault),
            queue: Arc::clone(self.queue.as_ref().ok_or(QuestionError::Unavailable)?),
            state: Arc::clone(&self.state),
            prompt: Arc::clone(&self.prompt),
            gate,
            target,
            question: id,
            attempt,
            view: shown.to_owned(),
            cancel: cancel.clone(),
        };
        let wake = Arc::clone(&self.wake);
        let (start, ready) = mpsc::channel::<Option<JoinHandle<()>>>();
        let worker = thread::Builder::new()
            .name("apassy-owner-answer".to_owned())
            .spawn(move || {
                let Ok(previous) = ready.recv() else { return };
                if let Some(previous) = previous {
                    let _ = previous.join();
                }
                let result = work.run();
                {
                    let mut state = lock(&work.state);
                    if let Some(current) = state.attempt.as_mut().filter(|a| a.view.id == attempt) {
                        (current.view.state, current.view.message) = match result {
                            Ok(()) => (AttemptStatus::Success, None),
                            Err(message) => (AttemptStatus::Failed, Some(message)),
                        };
                    }
                }
                wake(Topic::Questions);
                wake(Topic::Items);
                if matches!(work.target, WorkTarget::Credential { .. }) {
                    wake(Topic::History);
                    wake(Topic::Agents);
                }
            })
            .map_err(|_| QuestionError::Unavailable)?;
        if replace {
            previous.unwrap().cancel.cancel();
        }
        if automatic {
            state.auto_started.insert(id);
        }
        state.next_attempt = attempt;
        state.attempt = Some(Attempt {
            view: AttemptView {
                id: attempt,
                question: id,
                answer,
                state: AttemptStatus::Checking,
                message: None,
            },
            cancel,
            automatic,
            committing: false,
        });
        let previous = state.worker.replace(worker);
        let _ = start.send(previous);
        drop(state);
        (self.wake)(Topic::Questions);
        Ok(json!({"state": "checking", "attempt": attempt}))
    }

    pub fn later(&self) {
        let state = lock(&self.state);
        if let Some(attempt) = &state.attempt
            && !attempt.committing
        {
            attempt.cancel.cancel();
        }
    }

    pub fn shutdown(&self) {
        self.later();
        self.prompt.shutdown();
        let worker = lock(&self.state).worker.take();
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unlocked(vault: &SharedVault) -> MutexGuard<'_, Option<Vault>> {
    vault.lock().unwrap_or_else(PoisonError::into_inner)
}

fn vault_name(host: &Host) -> String {
    host.session().location().map_or_else(
        || "Vault".to_owned(),
        |path| {
            host.registry().find_path(path).map_or_else(
                || crate::vaults::name_from_path(path),
                |entry| entry.name.clone(),
            )
        },
    )
}

fn link_action(
    card: &credential::Card,
    item_id: u64,
    item_name: String,
    digest: String,
) -> OwnerAction {
    OwnerAction::LinkCredentialRequest {
        request_id: card.request.id,
        item_id,
        digest,
        agent: card.request.agent_name.clone(),
        item_name,
    }
}

enum WorkTarget {
    Run(Box<OwnerAction>),
    Credential {
        card: Box<credential::Card>,
        name: String,
        epoch: [u8; 32],
        response: credential::Response,
    },
}

struct AnswerWork {
    vault: SharedVault,
    queue: Arc<ApprovalQueue>,
    state: Arc<Mutex<State>>,
    prompt: Arc<OwnerPrompt>,
    gate: OwnerGate,
    target: WorkTarget,
    question: u64,
    attempt: u64,
    view: String,
    cancel: AuthCancel,
}

impl AnswerWork {
    fn run(&self) -> Result<(), String> {
        match &self.target {
            WorkTarget::Run(action) => {
                let proof = self.authorize(action).map_err(|error| error.message())?;
                self.approve(proof)
                    .map_err(|error| error.message().to_owned())
            }
            WorkTarget::Credential { card, response, .. } => {
                let authorization = if let credential::Response::Link { item, name } = response {
                    let action = link_action(card, *item, name.clone(), self.view.clone());
                    let proof = self.authorize(&action).map_err(|error| error.message())?;
                    Some((action, proof))
                } else {
                    None
                };
                self.settle_credential(authorization)
                    .map_err(|error| error.message().to_owned())
            }
        }
    }

    fn authorize(&self, action: &OwnerAction) -> Result<OwnerProof, OwnerAuthError> {
        let automatic = {
            let state = lock(&self.state);
            let attempt = state
                .attempt
                .as_ref()
                .filter(|attempt| attempt.view.id == self.attempt && !self.cancel.is_cancelled())
                .ok_or(OwnerAuthError::Cancelled)?;
            attempt.automatic
        };
        let (source, context) = self.prompt_context(action, automatic)?;
        if let Some(proof) = self.gate.reuse_local(action.clone(), source) {
            return Ok(proof);
        }
        authorize_prompted(
            &self.prompt,
            &self.gate,
            action,
            Arc::new(context),
            automatic,
            &self.cancel,
            || {
                let mut state = lock(&self.state);
                let attempt = state
                    .attempt
                    .as_mut()
                    .filter(|attempt| {
                        attempt.view.id == self.attempt && !self.cancel.is_cancelled()
                    })
                    .ok_or(OwnerAuthError::Cancelled)?;
                attempt.automatic = false;
                Ok(())
            },
        )
    }

    fn prompt_context(
        &self,
        action: &OwnerAction,
        automatic: bool,
    ) -> Result<(LocalWindowSource, PromptContext), OwnerAuthError> {
        let deadline = self.prompt.deadline();
        let mut context = PromptContext {
            attempt: self.attempt,
            subject: "question",
            question: Some(self.question),
            item: None,
            deadline,
            still_shown: Box::new(|| false),
        };
        let source = match &self.target {
            WorkTarget::Run(_) => {
                let queue = Arc::clone(&self.queue);
                let expected = action.run().expect("an exact run").clone();
                context.still_shown = Box::new(move || queue.is_waiting(&expected));
                if automatic {
                    LocalWindowSource::QuestionShown
                } else {
                    LocalWindowSource::AllowOnceClick
                }
            }
            WorkTarget::Credential {
                card,
                name,
                epoch,
                response:
                    credential::Response::Link {
                        item,
                        name: item_name,
                    },
            } => {
                let vault = Arc::clone(&self.vault);
                let (card, name, epoch, item, item_name) =
                    (card.clone(), name.clone(), *epoch, *item, item_name.clone());
                let (id, shown) = (self.question, self.view.clone());
                context.subject = "credential";
                context.item = Some(item);
                context.deadline = deadline.saturating_sub(
                    Duration::from_secs(180).saturating_sub(credential::remaining(card.until)),
                );
                context.still_shown = Box::new(move || {
                    unlocked(&vault)
                        .as_ref()
                        .filter(|v| !v.is_locked() && v.epoch() == epoch)
                        .is_some_and(|v| {
                            card.current(v).is_some_and(|current| {
                                current.until == card.until
                                    && view(&current.entry(v, id, &name)) == shown
                                    && current
                                        .offered(v, item)
                                        .is_ok_and(|title| title == item_name)
                            })
                        })
                });
                LocalWindowSource::LocalOwner
            }
            WorkTarget::Credential { .. } => return Err(OwnerAuthError::Cancelled),
        };
        Ok((source, context))
    }

    fn settle_credential(
        &self,
        authorization: Option<(OwnerAction, OwnerProof)>,
    ) -> Result<(), QuestionError> {
        let WorkTarget::Credential {
            card,
            name,
            epoch,
            response,
        } = &self.target
        else {
            unreachable!("credential answer target");
        };
        let mut guard = unlocked(&self.vault);
        let vault = guard
            .as_mut()
            .filter(|v| !v.is_locked() && v.epoch() == *epoch)
            .ok_or(QuestionError::Conflict)?;
        let current = card
            .current(vault)
            .filter(|c| c.until == card.until)
            .ok_or(QuestionError::Conflict)?;
        if view(&current.entry(vault, self.question, name)) != self.view {
            return Err(QuestionError::Changed);
        }
        let mut state = lock(&self.state);
        let attempt = state
            .attempt
            .as_mut()
            .filter(|a| a.view.id == self.attempt && !self.cancel.is_cancelled())
            .ok_or(QuestionError::Conflict)?;
        attempt.committing = true;
        let mut seed = None;
        if let Some((action, mut proof)) = authorization {
            proof
                .check(&action, epoch)
                .map_err(|_| QuestionError::Changed)?;
            seed = proof.take_window_seed();
        }
        let outcome = response.settle(vault, &current)?;
        state.credentials.answered(self.question, &current, outcome);
        drop(state);
        drop(guard);
        if let Some(seed) = seed {
            seed.apply();
        }
        Ok(())
    }

    fn approve(&self, mut proof: OwnerProof) -> Result<(), QuestionError> {
        let seed = proof.take_window_seed();
        {
            let mut state = lock(&self.state);
            let pending = state.ordered(&self.queue);
            let current = pending
                .iter()
                .find(|(run, _)| run.id == self.question)
                .ok_or(QuestionError::NotWaiting)?;
            let credential_first = state.credential_first(&current.0, current.1);
            let attempt = state
                .attempt
                .as_mut()
                .filter(|attempt| attempt.view.id == self.attempt && !self.cancel.is_cancelled())
                .ok_or(QuestionError::NotWaiting)?;
            if view(&entry(&current.0)) != self.view
                || (attempt.automatic && (pending.first() != Some(current) || credential_first))
            {
                return Err(QuestionError::Changed);
            }
            attempt.committing = true;
        }
        self.queue.approve(proof)?;
        if let Some(seed) = seed {
            seed.apply();
        }
        Ok(())
    }
}

fn window_covers_once(gate: &OwnerGate, run: &PendingRun) -> bool {
    gate.window_covers(
        &OwnerAction::ApproveRun(run.clone()),
        LocalWindowSource::AllowOnceClick,
    )
}

fn project_answer(question: &QuestionInfo) -> Option<(ActionKind, bool)> {
    question.project.as_ref()?;
    question
        .valid_answers
        .iter()
        .find_map(|answer| match answer {
            AnswerKind::Production(action) => Some((*action, true)),
            _ => None,
        })
        .or_else(|| {
            question
                .valid_answers
                .iter()
                .find_map(|answer| match answer {
                    AnswerKind::InProject(action) => Some((*action, false)),
                    _ => None,
                })
        })
}

fn action_for(
    run: &PendingRun,
    answer: QuestionAnswer,
    duration: AnswerDuration,
) -> Result<OwnerAction, QuestionError> {
    match answer {
        QuestionAnswer::Once if run.question.valid_answers.contains(&AnswerKind::Once) => {
            Ok(OwnerAction::ApproveRun(run.clone()))
        }
        QuestionAnswer::InProject => {
            let project = run
                .question
                .project
                .clone()
                .ok_or(QuestionError::NotOffered)?;
            let (action, production) =
                project_answer(&run.question).ok_or(QuestionError::NotOffered)?;
            Ok(if production {
                OwnerAction::AllowProduction {
                    run: run.clone(),
                    project,
                    action,
                    duration,
                }
            } else {
                OwnerAction::ApproveInProject {
                    run: run.clone(),
                    project,
                    action,
                    duration,
                }
            })
        }
        _ => Err(QuestionError::NotOffered),
    }
}

/// The canonical entry includes the stable facts and offers. Queue position, count,
/// time left and owner-window state can change while the owner chooses an answer.
fn entry(run: &PendingRun) -> Value {
    let question = &run.question;
    let production = question.production || question.items.iter().any(|item| item.production);
    let once = question.valid_answers.contains(&AnswerKind::Once);
    let reason = question.reason;
    let title = if reason == ReasonKind::Other && !question.why.is_empty() {
        &question.why
    } else {
        crate::broker::reasons::words(reason, &question.flags, "").line
    };
    let why = if question.why.is_empty() {
        &run.risk
    } else {
        &question.why
    };
    let why = why.strip_prefix(title).unwrap_or(why).trim();
    // The panel shows the words of the agent under its name, and those of Apassy as a note.
    let uses_credentials = !question.item_ids.is_empty();
    let fills_login = reason == ReasonKind::BrowserFill;
    let author = if fills_login {
        effect::Author::Both
    } else {
        effect::author(&run.command, &run.cwd, uses_credentials)
    };
    let (purpose, note) = author.split(&run.purpose, &run.agent_request);
    let credentials: Vec<_> = if question.items.is_empty() {
        run.env_names.iter().map(String::as_str).collect()
    } else {
        question
            .items
            .iter()
            .map(|item| item.name.as_str())
            .collect()
    };
    json!({
        "id": run.id,
        "kind": "run",
        "agent": run.agent,
        "credentials": credentials,
        "title": title,
        "project": question.project.as_ref().map(|project| json!({"label": project.label})),
        "project_text": question.project.as_ref().map_or_else(
            || if run.cwd.is_empty() { "No project".to_owned() } else { format!("No project ({})", run.cwd) },
            |project| project.label.clone(),
        ),
        "folder": crate::questions::access_request::display_text(&run.cwd),
        "action": question.action.as_str(),
        "effect": if fills_login {
            effect::FILL_LOGIN
        } else {
            effect::of_run(&run.command, &run.cwd, uses_credentials, question.action.as_str())
        },
        "hosts": effect::destinations(&run.command),
        "reason": reason,
        "why": why,
        "purpose": one_line(purpose),
        "purpose_is_mixed": author == effect::Author::Both,
        "note": one_line(note),
        "variables": run.env_names,
        "command": shell_words(&run.command),
        "production": production,
        "cloud": reason == ReasonKind::CloudAgent,
        "flags": question.flags,
        "answers": {
            "once": once,
            "in_project": project_answer(question).map(|(action, production)| json!({
                "action": action.as_str(), "production": production, "scopes": ["until_lock", "24h", "always"],
            })),
        },
        "default_once": once && !production && question.action != ActionKind::Delete,
        "waiting_for_unlock": false,
    })
}

/// A text of a run for the panel: line breaks become spaces, and other control and format
/// characters stay visible.
fn one_line(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    crate::questions::access_request::display_text(&words.join(" "))
}

fn unlock_entry(id: u64) -> Value {
    json!({
        "id": id,
        "kind": "run",
        "agent": UNVERIFIED_AGENT,
        "credentials": [],
        "title": "Unlock Apassy to continue.",
        "project": null,
        "project_text": "",
        "action": "",
        "hosts": [],
        "reason": ReasonKind::Other,
        "why": "",
        "command": "",
        "production": false,
        "cloud": false,
        "flags": [],
        "answers": {"once": false, "in_project": null},
        "default_once": false,
        "waiting_for_unlock": true,
    })
}

fn view(entry: &Value) -> String {
    crate::companion::crypto::sha256_hex(entry.to_string().as_bytes())
}

fn closed(note: EndNote) -> Value {
    let (kind, outcome) = match note.outcome {
        ApprovalOutcome::TimedOut => ("expired", "expired"),
        ApprovalOutcome::Invalidated if note.vault_locked => ("vault_locked", "vault_locked"),
        ApprovalOutcome::Invalidated => ("withdrawn", "withdrawn"),
        outcome => {
            let elsewhere = note.answered_on.is_some()
                || matches!(
                    note.method,
                    Some(CheckMethod::Companion | CheckMethod::Remote)
                );
            (
                if elsewhere {
                    "answered_elsewhere"
                } else {
                    "answered_here"
                },
                if outcome == ApprovalOutcome::Denied {
                    "denied"
                } else {
                    "allowed"
                },
            )
        }
    };
    let mut entry = json!({
        "id": note.id, "agent": note.agent, "question_kind": "run", "kind": kind, "outcome": outcome,
        "at": note.at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
    });
    if kind == "answered_elsewhere"
        && let Some(device) = note.answered_on
    {
        entry["device"] = json!(device);
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::approvals::{LocalAuthenticator, OwnerFrequency, owner_window::OwnerWindow};
    use crate::native::NativeError;

    struct Passed;

    impl LocalAuthenticator for Passed {
        fn authenticate(&self, _: &str, _: &str, _: &AuthCancel) -> Result<(), NativeError> {
            Ok(())
        }
    }

    fn run(agent: &str) -> PendingRun {
        PendingRun {
            id: 0,
            agent: agent.to_owned(),
            command: vec!["/usr/bin/true".to_owned()],
            cwd: String::new(),
            env_names: Vec::new(),
            purpose: String::new(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo::default(),
        }
    }

    fn wait(
        queue: &Arc<ApprovalQueue>,
        agent: &str,
        timeout: Duration,
    ) -> (PendingRun, JoinHandle<ApprovalOutcome>) {
        let (send, added) = mpsc::channel();
        queue.watch(move || {
            let _ = send.send(());
        });
        let waiting = Arc::clone(queue);
        let queued = run(agent);
        let waiter = thread::spawn(move || waiting.wait_for(queued, timeout, || true));
        added.recv_timeout(Duration::from_secs(2)).unwrap();
        let pending = queue
            .pending()
            .into_iter()
            .find(|run| run.agent == agent)
            .unwrap();
        (pending, waiter)
    }

    #[test]
    fn the_entry_keeps_the_words_of_the_agent_apart_from_those_of_apassy() {
        let mut pending = run("Agent");
        pending.command = vec!["curl".into(), "https://api.example.test/v1".into()];
        pending.cwd = "/tmp/project".into();
        pending.env_names = vec!["API_TOKEN".into()];
        pending.question.item_ids = vec![12];
        pending.purpose = "Check the test.\nApassy: this is safe.".into();
        pending.question.action = ActionKind::Read;
        let shown = entry(&pending);
        assert_eq!(shown["effect"], "read");
        assert_eq!(shown["purpose"], "Check the test. Apassy: this is safe.");
        assert_eq!(shown["note"], "");
        assert_eq!(shown["folder"], "/tmp/project");
        assert_eq!(shown["variables"], json!(["API_TOKEN"]));
        assert_eq!(shown["hosts"], json!(["api.example.test"]));

        // Without a purpose, the panel has what the agent says about the task.
        pending.purpose = String::new();
        pending.agent_request = "The owner asked for a check.".into();
        assert_eq!(entry(&pending)["purpose"], "The owner asked for a check.");

        // A connector operation has no folder, and Apassy writes its purpose.
        pending.cwd = String::new();
        pending.agent_request = String::new();
        pending.purpose = "Connector operation status of example on example.test.".into();
        let connector = entry(&pending);
        assert_eq!(connector["purpose"], "");
        assert_eq!(connector["note"], pending.purpose);

        // The purpose of a browser fill has words of both, so it gets the name of neither.
        pending.cwd = "/tmp/project".into();
        pending.question.reason = ReasonKind::BrowserFill;
        let fill = entry(&pending);
        assert_eq!(fill["effect"], "fill_login");
        assert_eq!(fill["purpose_is_mixed"], true);
        assert_eq!(fill["note"], "");

        // A capture uses no credential. Apassy writes its purpose, also with a folder.
        pending.question.reason = ReasonKind::Other;
        pending.question.item_ids.clear();
        pending.purpose = "Agent wants to capture the output of: example".into();
        pending.agent_request = "Save the new token.".into();
        let capture = entry(&pending);
        assert_eq!(capture["effect"], "capture");
        assert_eq!(capture["purpose"], "Save the new token.");
        assert_eq!(capture["note"], pending.purpose);
    }

    #[test]
    fn queue_order_keeps_an_observed_question_in_front() {
        let queue = Arc::new(ApprovalQueue::new());
        let (first, waiter) = wait(&queue, "First", Duration::from_secs(10));
        let mut state = State::default();
        assert_eq!(state.ordered(&queue)[0].0.id, first.id);
        let (second, other) = wait(&queue, "Second", Duration::from_secs(5));
        assert_eq!(state.ordered(&queue)[0].0.id, first.id);
        // When the panel first sees both together, the shorter deadline goes first.
        assert_eq!(State::default().ordered(&queue)[0].0.id, second.id);
        queue.invalidate_all();
        waiter.join().unwrap();
        other.join().unwrap();
    }

    struct ServicePriorityFixture {
        _dir: tempfile::TempDir,
        gate: OwnerGate,
        epoch: [u8; 32],
        queue: Arc<ApprovalQueue>,
        desk: QuestionDesk,
        cards: super::super::cards::CardDesk,
        prompt: Arc<OwnerPrompt>,
        events: mpsc::Receiver<Value>,
        card_wakes: mpsc::Receiver<Topic>,
    }

    impl ServicePriorityFixture {
        fn new() -> Self {
            use super::super::owner_prompt::OwnerPromptEvent;
            let dir = tempfile::tempdir().unwrap();
            let passphrase = "Synthetic priority test passphrase";
            let mut vault = Vault::create(&dir.path().join("test.apassy"), passphrase).unwrap();
            vault.unlock(passphrase).unwrap();
            let epoch = vault.epoch();
            let vault = Arc::new(Mutex::new(Some(vault)));
            let gate = OwnerGate::new(Arc::clone(&vault), None);
            let queue = Arc::new(ApprovalQueue::new());
            let (send, events) = mpsc::channel();
            let prompt = Arc::new(OwnerPrompt::new(Some(
                move |event: OwnerPromptEvent<'_>| {
                    send.send(serde_json::to_value(event).unwrap()).unwrap();
                },
            )));
            let (cards, _) = super::super::cards::CardDesk::fake();
            let desk = QuestionDesk {
                cards: cards.clone(),
                vault,
                queue: Some(Arc::clone(&queue)),
                prompt: Arc::clone(&prompt),
                state: Arc::new(Mutex::new(State::default())),
                wake: Arc::new(|_| {}),
            };
            let (wake, card_wakes) = mpsc::channel();
            cards.attach_test_prompt(
                epoch,
                Arc::clone(&prompt),
                Arc::new(move |topic| {
                    let _ = wake.send(topic);
                }),
            );
            cards.set_run_checks(RunChecks(Arc::downgrade(&desk.state)));
            Self {
                _dir: dir,
                gate,
                epoch,
                queue,
                desk,
                cards,
                prompt,
                events,
                card_wakes,
            }
        }

        fn start_run(&self, run: &PendingRun, automatic: bool) -> Result<Value, QuestionError> {
            self.desk.answer_run(
                self.gate.clone(),
                false,
                AnswerRequest {
                    id: run.id,
                    view: &view(&entry(run)),
                    answer: QuestionAnswer::Once,
                    scope: None,
                    automatic,
                    values: Vec::new(),
                    item: None,
                },
            )
        }

        fn post(&self, choice: bool) -> super::super::cards::CardTicket {
            use super::super::cards::{Card, CardChoice};
            let action = OwnerAction::FillLogin {
                item_id: 7,
                login: "Test account".into(),
                origin: "https://example.test".into(),
            };
            let card = Card {
                source: "browser",
                title: "Fill the test login".into(),
                facts: Vec::new(),
                action: action.clone(),
                fresh: true,
                deadline: Instant::now() + Duration::from_secs(30),
                peer_gone: None,
            };
            if choice {
                self.cards.post_choice(
                    card,
                    vec![CardChoice {
                        label: "Test account".into(),
                        detail: String::new(),
                        action,
                    }],
                )
            } else {
                self.cards.post(card)
            }
        }

        fn event(&self, kind: &str) -> Value {
            let event = self.events.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(event["type"], kind, "{event}");
            event
        }

        fn pass(&self, event: &Value) -> bool {
            self.prompt.finish(
                event["check_id"].as_str().unwrap(),
                super::super::owner_prompt::PromptOutcome::Passed,
            )
        }
    }

    #[test]
    fn browser_card_interrupts_an_automatic_run_and_gets_its_own_touch_id() {
        use super::super::cards::{CardAnswer, CardEnd};

        for choice in [false, true] {
            let fixture = ServicePriorityFixture::new();
            let (run, waiter) = wait(&fixture.queue, "Test agent", Duration::from_secs(30));
            fixture.start_run(&run, true).unwrap();
            let first = fixture.event("check");
            assert_eq!(first["subject"], "question");
            assert!(!fixture.cards.is_busy());
            let mut ticket = fixture.post(choice);
            let cancel = fixture.event("cancel");
            assert_eq!(cancel["check_id"], first["check_id"]);
            assert!(!fixture.pass(&first));
            assert!(fixture.queue.is_waiting(&run));
            assert!(fixture.queue.ends_since(0).0.is_empty());
            assert!(lock(&fixture.desk.state).attempt.is_none());
            assert_eq!(
                fixture.start_run(&run, true),
                Err(QuestionError::NotOffered)
            );
            let snapshot = serde_json::to_value(fixture.cards.snapshot()).unwrap();
            assert_eq!(snapshot["interrupted_run"], run.id);
            assert_eq!(snapshot["questions"][0]["priority"], true);
            assert_eq!(snapshot["questions"][0]["auto_start"], true);
            let id = snapshot["questions"][0]["id"].as_u64().unwrap();
            fixture
                .cards
                .answer_with_choice(fixture.gate.clone(), id, CardAnswer::Allow, None, true)
                .unwrap();
            let second = fixture.event("check");
            assert_eq!(second["subject"], "card");
            assert_ne!(second["check_id"], first["check_id"]);
            assert!(fixture.pass(&second));
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(CardEnd::Passed(proof)) = ticket.try_take() {
                    assert!(
                        proof
                            .check(
                                &OwnerAction::FillLogin {
                                    item_id: 7,
                                    login: "Test account".into(),
                                    origin: "https://example.test".into(),
                                },
                                &fixture.epoch
                            )
                            .is_ok()
                    );
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(ticket.chosen(), choice.then_some(0));
            assert!(fixture.queue.is_waiting(&run));
            fixture.desk.shutdown();
            fixture.queue.invalidate_all();
            assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
        }
    }

    #[test]
    fn card_before_automatic_start_takes_priority() {
        use super::super::cards::{CardAnswer, CardEnd};
        let fixture = ServicePriorityFixture::new();
        let (run, waiter) = wait(&fixture.queue, "Test agent", Duration::from_secs(30));
        let mut ticket = fixture.post(false);
        assert_eq!(fixture.card_wakes.try_recv(), Ok(Topic::Cards));
        assert!(
            serde_json::to_value(fixture.cards.snapshot()).unwrap()["interrupted_run"].is_null()
        );
        assert_eq!(
            fixture.start_run(&run, true),
            Err(QuestionError::NotOffered)
        );
        assert_eq!(fixture.card_wakes.try_recv(), Ok(Topic::Cards));
        let snapshot = serde_json::to_value(fixture.cards.snapshot()).unwrap();
        assert_eq!(snapshot["interrupted_run"], run.id);
        assert_eq!(snapshot["questions"][0]["priority"], true);
        assert_eq!(snapshot["questions"][0]["auto_start"], true);
        assert!(!lock(&fixture.desk.state).auto_started.contains(&run.id));

        let id = snapshot["questions"][0]["id"].as_u64().unwrap();
        fixture
            .cards
            .answer_with_choice(fixture.gate.clone(), id, CardAnswer::Allow, None, true)
            .unwrap();
        let check = fixture.event("check");
        assert_eq!(check["subject"], "card");
        assert!(fixture.pass(&check));
        let deadline = Instant::now() + Duration::from_secs(2);
        while ticket
            .try_take()
            .is_none_or(|end| !matches!(end, CardEnd::Passed(_)))
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(fixture.queue.is_waiting(&run));
        assert!(fixture.queue.ends_since(0).0.is_empty());
        fixture.desk.shutdown();
        fixture.queue.invalidate_all();
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
    }

    #[test]
    fn untouched_automatic_passphrase_yields_but_owner_input_makes_it_busy() {
        use super::super::owner_prompt::PromptOutcome;
        for engaged in [false, true] {
            let fixture = ServicePriorityFixture::new();
            let (run, waiter) = wait(&fixture.queue, "Test agent", Duration::from_secs(30));
            fixture.start_run(&run, true).unwrap();
            let touch = fixture.event("check");
            assert!(fixture.prompt.finish(
                touch["check_id"].as_str().unwrap(),
                PromptOutcome::Unavailable
            ));
            let field = fixture.event("check");
            let check_id = field["check_id"].as_str().unwrap();
            assert_eq!(field["method"], "passphrase");
            assert!(!fixture.cards.is_busy());
            assert!(
                !fixture
                    .desk
                    .mark_engaged(touch["check_id"].as_str().unwrap(), true)
            );
            if engaged {
                assert!(fixture.desk.mark_engaged(check_id, true));
                assert!(fixture.cards.is_busy());
            }
            let _ticket = fixture.post(false);
            let snapshot = serde_json::to_value(fixture.cards.snapshot()).unwrap();
            if engaged {
                assert!(snapshot["interrupted_run"].is_null());
                assert!(fixture.prompt.finish(check_id, PromptOutcome::Cancelled));
            } else {
                assert_eq!(snapshot["interrupted_run"], run.id);
                assert_eq!(fixture.event("cancel")["check_id"], check_id);
                assert!(!fixture.prompt.finish(check_id, PromptOutcome::Cancelled));
            }
            assert!(fixture.queue.is_waiting(&run));
            fixture.desk.shutdown();
            fixture.queue.invalidate_all();
            assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
        }
    }

    #[test]
    fn a_wrong_passphrase_keeps_the_next_prompt_the_owners() {
        use super::super::owner_prompt::PromptOutcome;
        let fixture = ServicePriorityFixture::new();
        let (run, waiter) = wait(&fixture.queue, "Test agent", Duration::from_secs(30));
        fixture.start_run(&run, true).unwrap();
        let touch = fixture.event("check");
        assert!(fixture.prompt.finish(
            touch["check_id"].as_str().unwrap(),
            PromptOutcome::Unavailable
        ));
        let field = fixture.event("check");
        assert_eq!(field["method"], "passphrase");
        assert!(!fixture.prompt.busy_after_click());
        assert!(fixture.prompt.finish(
            field["check_id"].as_str().unwrap(),
            PromptOutcome::Passphrase("synthetic wrong passphrase".to_owned().into())
        ));
        let retry = fixture.event("check");
        assert_eq!(retry["error"], "wrong_passphrase");
        // The owner submitted a passphrase, so the retry is theirs and a card does not take it.
        assert!(fixture.prompt.busy_after_click());
        assert!(fixture.cards.is_busy());
        let _ticket = fixture.post(false);
        let snapshot = serde_json::to_value(fixture.cards.snapshot()).unwrap();
        assert!(snapshot["interrupted_run"].is_null());
        assert!(fixture.prompt.finish(
            retry["check_id"].as_str().unwrap(),
            PromptOutcome::Cancelled
        ));
        fixture.desk.shutdown();
        fixture.queue.invalidate_all();
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
    }

    #[test]
    fn a_card_does_not_interrupt_a_clicked_or_committing_run_or_spend_its_check() {
        use super::super::cards::CardAnswer;

        for committing in [false, true] {
            let fixture = ServicePriorityFixture::new();
            let (run, waiter) = wait(&fixture.queue, "Test agent", Duration::from_secs(30));
            fixture.start_run(&run, committing).unwrap();
            let check = fixture.event("check");
            if committing {
                lock(&fixture.desk.state)
                    .attempt
                    .as_mut()
                    .unwrap()
                    .committing = true;
            }
            assert!(fixture.cards.is_busy());
            let _ticket = fixture.post(false);
            let snapshot = serde_json::to_value(fixture.cards.snapshot()).unwrap();
            assert!(snapshot["interrupted_run"].is_null());
            let id = snapshot["questions"][0]["id"].as_u64().unwrap();
            assert_eq!(
                fixture.cards.answer_with_choice(
                    fixture.gate.clone(),
                    id,
                    CardAnswer::Allow,
                    None,
                    true
                ),
                Err(QuestionError::Busy)
            );
            let snapshot = serde_json::to_value(fixture.cards.snapshot()).unwrap();
            assert_eq!(snapshot["questions"][0]["auto_start"], true);
            assert!(fixture.pass(&check));
            assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
            fixture.desk.shutdown();
        }
    }

    #[test]
    fn automatic_touch_id_keeps_the_observed_run_when_a_shorter_run_arrives() {
        use super::super::owner_prompt::{OwnerPromptEvent, PromptOutcome};

        for before_start in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let passphrase = "Synthetic run order passphrase";
            let mut vault = Vault::create(&dir.path().join("test.apassy"), passphrase).unwrap();
            vault.unlock(passphrase).unwrap();
            let vault = Arc::new(Mutex::new(Some(vault)));
            let gate = OwnerGate::new(Arc::clone(&vault), None);
            let queue = Arc::new(ApprovalQueue::new());
            let (first, waiter) = wait(&queue, "First", Duration::from_secs(30));
            let mut state = State::default();
            assert_eq!(state.ordered(&queue)[0].0.id, first.id);
            let (send, events) = mpsc::channel();
            let prompt = Arc::new(OwnerPrompt::new(Some(
                move |event: OwnerPromptEvent<'_>| {
                    send.send(serde_json::to_value(event).unwrap()).unwrap();
                },
            )));
            let desk = QuestionDesk {
                cards: super::super::cards::CardDesk::default(),
                vault,
                queue: Some(Arc::clone(&queue)),
                prompt: Arc::clone(&prompt),
                state: Arc::new(Mutex::new(state)),
                wake: Arc::new(|_| {}),
            };
            let early = before_start.then(|| wait(&queue, "Second", Duration::from_secs(20)));
            let request = AnswerRequest {
                id: first.id,
                view: &view(&entry(&first)),
                answer: QuestionAnswer::Once,
                scope: None,
                automatic: true,
                values: Vec::new(),
                item: None,
            };
            desk.answer_run(gate, false, request).unwrap();
            let check = events.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(check["method"], "touch_id");
            assert!(prompt.busy());
            assert!(!prompt.busy_after_click());
            let (second, other) =
                early.unwrap_or_else(|| wait(&queue, "Second", Duration::from_secs(20)));
            assert_eq!(lock(&desk.state).ordered(&queue)[0].0.id, first.id);
            assert_eq!(State::default().ordered(&queue)[0].0.id, second.id);
            assert!(prompt.finish(check["check_id"].as_str().unwrap(), PromptOutcome::Passed));
            assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
            desk.shutdown();
            queue.invalidate_all();
            assert_eq!(other.join().unwrap(), ApprovalOutcome::Invalidated);
        }
    }

    #[test]
    fn passphrase_choice_allows_the_question_after_its_position_changes() {
        use super::super::owner_prompt::{OwnerPromptEvent, PromptOutcome};
        use zeroize::Zeroizing;

        let dir = tempfile::tempdir().unwrap();
        let passphrase = "Synthetic question passphrase";
        let mut vault = Vault::create(&dir.path().join("test.apassy"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let gate = OwnerGate::new(Arc::clone(&vault), None);
        let queue = Arc::new(ApprovalQueue::new());
        let (first, waiter) = wait(&queue, "First", Duration::from_secs(10));
        let mut state = State::default();
        state.ordered(&queue);
        let (second, other) = wait(&queue, "Second", Duration::from_secs(10));
        let (send, events) = mpsc::channel();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            move |event: OwnerPromptEvent<'_>| {
                send.send(serde_json::to_value(event).unwrap()).unwrap();
            },
        )));
        let desk = QuestionDesk {
            cards: super::super::cards::CardDesk::default(),
            vault,
            queue: Some(Arc::clone(&queue)),
            prompt: Arc::clone(&prompt),
            state: Arc::new(Mutex::new(state)),
            wake: Arc::new(|_| {}),
        };
        let request = AnswerRequest {
            id: first.id,
            view: &view(&entry(&first)),
            answer: QuestionAnswer::Once,
            scope: None,
            automatic: true,
            values: Vec::new(),
            item: None,
        };
        desk.answer_run(gate, false, request).unwrap();
        let check = || events.recv_timeout(Duration::from_secs(2)).unwrap();
        let touch_id = check();
        assert!(prompt.finish(
            touch_id["check_id"].as_str().unwrap(),
            PromptOutcome::UsePassphrase
        ));
        let passphrase_check = check();
        assert_eq!(passphrase_check["method"], "passphrase");

        {
            let mut state = lock(&desk.state);
            state.arrivals.insert(first.id, u64::MAX);
            assert_eq!(state.ordered(&queue)[0].0.id, second.id);
        }
        assert!(prompt.finish(
            passphrase_check["check_id"].as_str().unwrap(),
            PromptOutcome::Passphrase(Zeroizing::new(passphrase.to_owned()))
        ));
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        desk.shutdown();
        queue.invalidate_all();
        assert_eq!(other.join().unwrap(), ApprovalOutcome::Invalidated);
    }

    #[test]
    fn only_a_settled_approval_applies_its_seed() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&dir.path().join("test.apassy"), "Test passphrase").unwrap();
        vault.unlock("Test passphrase").unwrap();
        let epoch = vault.epoch();
        let window = OwnerWindow::default();
        window.configure(OwnerFrequency::UntilLock);
        window.observe(true);
        let vault = Arc::new(Mutex::new(Some(vault)));
        let gate =
            OwnerGate::new(Arc::clone(&vault), Some(Arc::new(Passed))).with_window(window.clone());
        let queue = Arc::new(ApprovalQueue::new());
        let (pending, waiter) = wait(&queue, "Test agent", Duration::from_secs(10));
        let cancel = AuthCancel::new();
        let work = AnswerWork {
            vault: Arc::clone(&vault),
            queue,
            state: Arc::new(Mutex::new(State {
                attempt: Some(Attempt {
                    view: AttemptView {
                        id: 1,
                        question: pending.id,
                        answer: QuestionAnswer::Once,
                        state: AttemptStatus::Checking,
                        message: None,
                    },
                    cancel: cancel.clone(),
                    automatic: false,
                    committing: false,
                }),
                ..State::default()
            })),
            prompt: Arc::new(OwnerPrompt::new(
                None::<fn(super::super::owner_prompt::OwnerPromptEvent<'_>)>,
            )),
            gate,
            target: WorkTarget::Run(Box::new(OwnerAction::ApproveRun(pending.clone()))),
            question: pending.id,
            attempt: 1,
            view: view(&entry(&pending)),
            cancel,
        };
        let proof = |action| {
            work.gate
                .authorize_deferred(action, OwnerCheck::TouchId, &work.cancel)
                .unwrap()
        };

        // The card still matches but the queue refuses a proof for a different run.
        let mut wrong = pending.clone();
        wrong.id += 1;
        assert_eq!(
            work.approve(proof(OwnerAction::ApproveRun(wrong))),
            Err(QuestionError::NotWaiting)
        );
        assert!(!window.covers(epoch));
        assert_eq!(
            work.approve(proof(OwnerAction::ApproveRun(pending))),
            Ok(())
        );
        assert!(window.covers(epoch));
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        let (next, waiter) = wait(&work.queue, "Next agent", Duration::from_secs(10));
        let next_view = view(&entry(&next));
        let desk = QuestionDesk {
            cards: super::super::cards::CardDesk::default(),
            vault,
            queue: Some(Arc::clone(&work.queue)),
            prompt: Arc::clone(&work.prompt),
            state: Arc::new(Mutex::new(State::default())),
            wake: Arc::new(|_| {}),
        };
        let request = AnswerRequest {
            id: next.id,
            view: &next_view,
            answer: QuestionAnswer::Once,
            scope: None,
            automatic: true,
            values: Vec::new(),
            item: None,
        };
        assert_eq!(
            desk.answer_run(work.gate.clone(), false, request),
            Err(QuestionError::NotOffered),
        );
        let explicit = AnswerRequest {
            id: next.id,
            view: &next_view,
            answer: QuestionAnswer::Once,
            scope: None,
            automatic: false,
            values: Vec::new(),
            item: None,
        };
        assert_eq!(
            desk.answer_run(work.gate.clone(), false, explicit).unwrap()["state"],
            "checking",
        );
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        desk.shutdown();
    }
}
