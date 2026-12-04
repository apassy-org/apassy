//! Local run questions and their owner-check attempts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::owner_prompt::{OwnerPrompt, PromptAuthenticator, PromptContext};
use super::{Host, Topic, Waker};
use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{
    AnswerKind, ApprovalOutcome, ApprovalQueue, ApprovalRefusal, CheckMethod, EndNote,
    LocalWindowSource, OwnerAction, OwnerAuthError, OwnerCheck, OwnerGate, OwnerProof, PendingRun,
    QuestionInfo, UNVERIFIED_AGENT, shell_words,
};
use crate::broker::route_diagnostics::ReasonKind;
use crate::native::AuthCancel;
use crate::vault::answers::AnswerDuration;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionAnswer {
    Deny,
    Once,
    InProject,
}

pub struct AnswerRequest<'a> {
    pub id: u64,
    pub view: &'a str,
    pub answer: QuestionAnswer,
    pub scope: Option<&'a str>,
    pub automatic: bool,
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
            Self::InvalidInput => "invalid_input",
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
}

impl State {
    fn ordered(&mut self, queue: &ApprovalQueue) -> Vec<(PendingRun, Duration)> {
        let mut pending = queue.pending_with_left();
        pending.retain(|(_, left)| !left.is_zero());
        let present: BTreeSet<_> = pending.iter().map(|(run, _)| run.id).collect();
        self.arrivals.retain(|id, _| present.contains(id));
        self.auto_started.retain(|id| present.contains(id));
        let batch = self.next_arrival;
        self.next_arrival += 1;
        for (run, _) in &pending {
            self.arrivals.entry(run.id).or_insert(batch);
        }
        pending.sort_by_key(|(run, left)| (self.arrivals[&run.id], *left, run.id));
        // Fix the order within this batch as well as between batches. Deadlines are
        // absolute, so this also preserves the original time-left order.
        pending
    }
}

pub struct QuestionDesk {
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
        Self {
            queue,
            prompt,
            state: Arc::new(Mutex::new(State::default())),
            wake,
        }
    }

    pub fn questions(&self, locked: bool, gate: &OwnerGate) -> Value {
        let mut state = lock(&self.state);
        let (questions, closed) = self.queue.as_ref().map_or_else(
            || (Vec::new(), Vec::new()),
            |queue| {
                if locked {
                    let crate::broker::approvals::LockedQuestions {
                        waiting,
                        closed: ends,
                    } = queue.locked_questions();
                    let count = waiting.len();
                    let questions = waiting
                        .into_iter()
                        .enumerate()
                        .map(|(index, (id, left))| unlock_entry(id, index + 1, count, left))
                        .collect();
                    return (questions, ends.into_iter().map(closed).collect());
                }
                let pending = state.ordered(queue);
                let count = pending.len();
                let questions = pending
                    .into_iter()
                    .enumerate()
                    .map(|(index, (run, left))| {
                        let mut entry = entry(&run);
                        entry["view"] = json!(view(&entry));
                        entry["position"] = json!(index + 1);
                        entry["count"] = json!(count);
                        entry["seconds_left"] =
                            json!(left.as_secs() + u64::from(left.subsec_nanos() != 0));
                        entry["fresh"] = json!(!window_covers_once(gate, &run));
                        entry
                    })
                    .collect();
                let closed = queue.ends_since(0).0.into_iter().map(closed).collect();
                (questions, closed)
            },
        );
        json!({
            "broker": self.queue.is_some(),
            "vault": if locked { "locked" } else { "unlocked" },
            "questions": questions,
            "closed": closed,
            "attempt": state.attempt.as_ref().map(|attempt| &attempt.view),
        })
    }

    pub fn answer(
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
        } = request;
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
        if locked {
            return Err(QuestionError::Locked);
        }
        let mut state = lock(&self.state);
        let pending = state.ordered(queue);
        let run = pending
            .iter()
            .find(|(run, _)| run.id == id)
            .map(|(run, _)| run)
            .ok_or(QuestionError::NotWaiting)?;
        if view(&entry(run)) != shown {
            return Err(QuestionError::Changed);
        }
        if automatic
            && (pending.first().is_none_or(|(head, _)| head.id != id)
                || state.auto_started.contains(&id)
                || run.question.reason == ReasonKind::CloudAgent
                || run.question.classifiable_item().is_some()
                || window_covers_once(&gate, run))
        {
            return Err(QuestionError::NotOffered);
        }
        let previous = state.attempt.as_ref().filter(|attempt| attempt.checking());
        let replace =
            previous.is_some_and(|attempt| !automatic && attempt.automatic && !attempt.committing);
        if answer == QuestionAnswer::Deny {
            if replace {
                previous.unwrap().cancel.cancel();
            }
            drop(state);
            queue.deny_shown(run)?;
            return Ok(json!({"state": "done", "outcome": "denied"}));
        }
        let action = action_for(run, answer, duration)?;
        if !replace && (previous.is_some() || self.prompt.busy()) {
            return Err(QuestionError::Busy);
        }

        let attempt = state.next_attempt + 1;
        let cancel = AuthCancel::new();
        let work = AnswerWork {
            queue: Arc::clone(queue),
            state: Arc::clone(&self.state),
            prompt: Arc::clone(&self.prompt),
            gate,
            action,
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

struct AnswerWork {
    queue: Arc<ApprovalQueue>,
    state: Arc<Mutex<State>>,
    prompt: Arc<OwnerPrompt>,
    gate: OwnerGate,
    action: OwnerAction,
    question: u64,
    attempt: u64,
    view: String,
    cancel: AuthCancel,
}

impl AnswerWork {
    fn run(&self) -> Result<(), String> {
        let proof = self.authorize().map_err(|error| error.message())?;
        self.approve(proof)
            .map_err(|error| error.message().to_owned())
    }

    fn authorize(&self) -> Result<OwnerProof, OwnerAuthError> {
        let automatic = {
            let state = lock(&self.state);
            let attempt = state
                .attempt
                .as_ref()
                .filter(|attempt| attempt.view.id == self.attempt && !self.cancel.is_cancelled())
                .ok_or(OwnerAuthError::Cancelled)?;
            attempt.automatic
        };
        let source = if automatic {
            LocalWindowSource::QuestionShown
        } else {
            LocalWindowSource::AllowOnceClick
        };
        if let Some(proof) = self.gate.reuse_local(self.action.clone(), source) {
            return Ok(proof);
        }

        let queue = Arc::clone(&self.queue);
        let expected = self.action.run().expect("an exact run").clone();
        let context = Arc::new(PromptContext {
            attempt: self.attempt,
            question: self.question,
            deadline: self.prompt.deadline(),
            still_shown: Box::new(move || queue.is_waiting(&expected)),
        });
        let mut error = None;
        for failures in 0..3 {
            let authenticator = PromptAuthenticator::for_attempt(
                Arc::clone(&self.prompt),
                Arc::clone(&context),
                error,
            );
            let gate = self
                .gate
                .clone()
                .with_local_authenticator(Arc::new(authenticator));
            match gate.authorize_deferred(self.action.clone(), OwnerCheck::TouchId, &self.cancel) {
                Err(OwnerAuthError::TouchIdFailed) if !automatic => {
                    error = Some("touch_id_failed");
                    if failures < 2 {
                        continue;
                    }
                    break;
                }
                Err(OwnerAuthError::PassphraseRequested) => {
                    let mut state = lock(&self.state);
                    let attempt = state
                        .attempt
                        .as_mut()
                        .filter(|attempt| {
                            attempt.view.id == self.attempt && !self.cancel.is_cancelled()
                        })
                        .ok_or(OwnerAuthError::Cancelled)?;
                    attempt.automatic = false;
                    break;
                }
                Err(OwnerAuthError::TouchIdUnavailable { .. }) => break,
                result => return result,
            }
        }

        loop {
            let passphrase = self
                .prompt
                .passphrase(
                    &context,
                    self.action.touch_id_title(),
                    &self.action.touch_id_reason(),
                    error,
                    &self.cancel,
                )
                .map_err(|error| match error {
                    crate::native::NativeError::Cancelled
                    | crate::native::NativeError::Timeout(_) => OwnerAuthError::Cancelled,
                    _ => OwnerAuthError::Other(error.to_string()),
                })?;
            match self.gate.authorize_deferred(
                self.action.clone(),
                OwnerCheck::Passphrase(passphrase),
                &self.cancel,
            ) {
                Err(OwnerAuthError::WrongPassphrase | OwnerAuthError::EmptyPassphrase) => {
                    error = Some("wrong_passphrase");
                }
                result => return result,
            }
        }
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
            let attempt = state
                .attempt
                .as_mut()
                .filter(|attempt| attempt.view.id == self.attempt && !self.cancel.is_cancelled())
                .ok_or(QuestionError::NotWaiting)?;
            if view(&entry(&current.0)) != self.view
                || (attempt.automatic && pending.first() != Some(current))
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
    let mut hosts: Vec<_> = crate::broker::shell_risk::command_hosts(&run.command)
        .iter()
        .filter_map(|host| crate::vault::answers::normal_host(host))
        .collect();
    hosts.sort();
    hosts.dedup();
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
        "agent": run.agent,
        "credentials": credentials,
        "title": title,
        "project": question.project.as_ref().map(|project| json!({"label": project.label})),
        "project_text": question.project.as_ref().map_or_else(
            || if run.cwd.is_empty() { "No project".to_owned() } else { format!("No project ({})", run.cwd) },
            |project| project.label.clone(),
        ),
        "action": question.action.as_str(),
        "hosts": hosts,
        "reason": reason,
        "why": why,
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

fn unlock_entry(id: u64, position: usize, count: usize, left: Duration) -> Value {
    let mut entry = json!({
        "id": id,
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
    });
    entry["view"] = json!(view(&entry));
    entry["position"] = json!(position);
    entry["count"] = json!(count);
    entry["seconds_left"] = json!(left.as_secs() + u64::from(left.subsec_nanos() != 0));
    entry["fresh"] = json!(false);
    entry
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
        "id": note.id, "agent": note.agent, "kind": kind, "outcome": outcome,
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
    use crate::vault::Vault;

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

    #[test]
    fn passphrase_choice_allows_the_question_after_its_position_changes() {
        use super::super::owner_prompt::{OwnerPromptEvent, PromptOutcome};
        use zeroize::Zeroizing;

        let dir = tempfile::tempdir().unwrap();
        let passphrase = "Synthetic question passphrase";
        let mut vault = Vault::create(&dir.path().join("test.apassy"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        let gate = OwnerGate::new(Arc::new(Mutex::new(Some(vault))), None);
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
        };
        desk.answer(gate, false, request).unwrap();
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
        let gate = OwnerGate::new(Arc::new(Mutex::new(Some(vault))), Some(Arc::new(Passed)))
            .with_window(window.clone());
        let queue = Arc::new(ApprovalQueue::new());
        let (pending, waiter) = wait(&queue, "Test agent", Duration::from_secs(10));
        let cancel = AuthCancel::new();
        let work = AnswerWork {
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
            action: OwnerAction::ApproveRun(pending.clone()),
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
        let mut wrong = pending;
        wrong.id += 1;
        assert_eq!(
            work.approve(proof(OwnerAction::ApproveRun(wrong))),
            Err(QuestionError::NotWaiting)
        );
        assert!(!window.covers(epoch));
        assert_eq!(work.approve(proof(work.action.clone())), Ok(()));
        assert!(window.covers(epoch));
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        let (next, waiter) = wait(&work.queue, "Next agent", Duration::from_secs(10));
        let next_view = view(&entry(&next));
        let desk = QuestionDesk {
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
        };
        assert_eq!(
            desk.answer(work.gate.clone(), false, request),
            Err(QuestionError::NotOffered),
        );
        let explicit = AnswerRequest {
            id: next.id,
            view: &next_view,
            answer: QuestionAnswer::Once,
            scope: None,
            automatic: false,
        };
        assert_eq!(
            desk.answer(work.gate.clone(), false, explicit).unwrap()["state"],
            "checking",
        );
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        desk.shutdown();
    }
}
