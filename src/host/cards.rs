//! Owner checks for requests from host services.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::owner_prompt::{OwnerPrompt, PromptContext, PromptOutcome, authorize_prompted};
use super::{Host, Topic, Waker};
use crate::broker::approvals::{LocalWindowSource, OwnerGate};
use crate::native::AuthCancel;

#[path = "questions/cards.rs"]
mod local;

use crate::broker::approvals::{OwnerAction, OwnerProof};
pub use crate::owner::socket::PeerGone;

/// The facts shown to the owner and the exact action for the proof. Only the
/// service ticket holds values such as passwords, tokens, and passkey keys.
#[derive(Clone)]
pub struct Card {
    pub source: &'static str,
    pub title: String,
    pub facts: Vec<String>,
    pub action: OwnerAction,
    pub fresh: bool,
    pub deadline: Instant,
    pub peer_gone: Option<PeerGone>,
}

/// One account that the owner can choose on a card.
#[derive(Clone)]
pub struct CardChoice {
    pub label: String,
    pub detail: String,
    pub action: OwnerAction,
}

impl Card {
    fn end_if_stale(&self) -> Option<CardEnd> {
        if self.peer_gone.as_ref().is_some_and(PeerGone::is_set) {
            Some(CardEnd::PeerGone)
        } else if Instant::now() >= self.deadline {
            Some(CardEnd::Expired)
        } else {
            None
        }
    }
}

// A successful ticket transfers its proof by value. There is only one active check.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum CardEnd {
    Passed(OwnerProof),
    Denied,
    Expired,
    PeerGone,
    Locked,
    Busy,
}

/// An exclusive, nonblocking reader of the result. Take a terminal result once.
#[must_use]
pub struct CardTicket(Ticket, Option<usize>);

#[allow(clippy::large_enum_variant)]
enum Ticket {
    Immediate(Option<CardEnd>),
    Pending(Arc<Pending>),
}

impl CardTicket {
    pub fn try_take(&mut self) -> Option<CardEnd> {
        self.1 = None;
        match &mut self.0 {
            Ticket::Immediate(end) => end.take(),
            Ticket::Pending(pending) => {
                let mut status = pending.status();
                pending.expire(&mut status);
                match &*status {
                    Status::Ready(..) => {
                        let Status::Ready(end, chosen) =
                            std::mem::replace(&mut *status, Status::Taken)
                        else {
                            unreachable!()
                        };
                        self.1 = chosen;
                        Some(end)
                    }
                    Status::Waiting | Status::Taken => None,
                }
            }
        }
    }

    /// The chosen index after this ticket gives its passed result.
    pub fn chosen(&self) -> Option<usize> {
        self.1
    }
}

impl Drop for CardTicket {
    fn drop(&mut self) {
        if let Ticket::Pending(pending) = &self.0 {
            *pending.status() = Status::Taken;
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Status {
    Waiting,
    Ready(CardEnd, Option<usize>),
    Taken,
}

struct Pending {
    card: Card,
    choices: Vec<CardChoice>,
    local: Option<local::Target>,
    epoch: [u8; 32],
    status: Mutex<Status>,
}

impl Pending {
    fn status(&self) -> MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn expire(&self, status: &mut Status) {
        if matches!(
            status,
            Status::Waiting | Status::Ready(CardEnd::Passed(_), _)
        ) && let Some(end) = self.card.end_if_stale()
        {
            *status = Status::Ready(end, None);
        }
    }

    fn lock(&self) {
        let mut status = self.status();
        self.expire(&mut status);
        if matches!(
            *status,
            Status::Waiting | Status::Ready(CardEnd::Passed(_), _)
        ) {
            *status = Status::Ready(CardEnd::Locked, None);
        }
    }

    fn waiting(&self) -> bool {
        let mut status = self.status();
        self.expire(&mut status);
        matches!(
            *status,
            Status::Waiting | Status::Ready(CardEnd::Passed(_), _)
        )
    }

    fn resolve_choice(&self, choice: Option<usize>) -> Option<(Option<usize>, &OwnerAction)> {
        match (self.choices.as_slice(), choice) {
            ([], None) => Some((None, &self.card.action)),
            ([only], None) => Some((Some(0), &only.action)),
            (choices, Some(index)) => choices.get(index).map(|entry| (Some(index), &entry.action)),
            _ => None,
        }
    }

    fn finish(&self, end: CardEnd, choice: Option<usize>) -> bool {
        let mut status = self.status();
        self.expire(&mut status);
        if !matches!(*status, Status::Waiting) {
            return false;
        }
        let chosen = if let CardEnd::Passed(proof) = &end {
            let Some((index, action)) = self.resolve_choice(choice) else {
                return false;
            };
            if proof.check(action, &self.epoch).is_err() {
                return false;
            }
            index
        } else {
            None
        };
        *status = Status::Ready(end, chosen);
        true
    }

    fn auto_start(&self) -> bool {
        self.local.is_none()
            && self.choices.len() < 2
            && !matches!(self.card.action, OwnerAction::BrowserDebugging { .. })
    }

    fn reuse_source(&self, action: &OwnerAction) -> LocalWindowSource {
        if matches!(action, OwnerAction::BrowserDebugging { .. }) {
            return LocalWindowSource::BrowserDebuggingClick;
        }
        match self.card.source {
            "browser" => LocalWindowSource::BrowserGesture,
            "autofill" => LocalWindowSource::AutoFill,
            _ => LocalWindowSource::LocalOwner,
        }
    }
}

// IDs in this range cannot be sent to question_answer as run or credential IDs.
const BASE: u64 = 1 << 53;

#[derive(Default)]
struct State {
    epoch: Option<[u8; 32]>,
    stopped: bool,
    panel: Option<Panel>,
    next_id: u64,
    next_attempt: u64,
    waiting: BTreeMap<u64, Arc<Pending>>,
    attempt: Option<Attempt>,
    local_read: Option<Instant>,
    local_read_pending: bool,
}

#[derive(Clone)]
struct Panel {
    prompt: Arc<OwnerPrompt>,
    wake: Waker,
}

struct Attempt {
    view: AttemptView,
    passphrases: u8,
}

#[derive(Clone, Serialize)]
struct AttemptView {
    id: u64,
    question: u64,
    answer: &'static str,
    state: &'static str,
    message: Option<&'static str>,
}

#[derive(Serialize)]
pub struct CardSnapshot {
    questions: Vec<CardView>,
    attempt: Option<AttemptView>,
}

#[derive(Serialize)]
struct CardView {
    id: u64,
    title: String,
    source: &'static str,
    facts: Vec<String>,
    seconds_left: u64,
    read_only: bool,
    can_allow: bool,
    auto_start: bool,
    choices: Vec<ChoiceView>,
    device: Option<String>,
    notification_key: Option<u64>,
}

#[derive(Serialize)]
struct ChoiceView {
    label: String,
    detail: String,
}

struct AnswerWork {
    id: u64,
    attempt: u64,
    answer: CardAnswer,
    choice: Option<usize>,
    automatic: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardAnswer {
    Allow,
    Deny,
}

#[derive(Clone, Default)]
pub struct CardDesk {
    state: Arc<Mutex<State>>,
    fake: bool,
}

impl State {
    fn insert(&mut self, pending: Pending) -> Arc<Pending> {
        self.next_id += 1;
        let pending = Arc::new(pending);
        self.waiting
            .insert(BASE + self.next_id, Arc::clone(&pending));
        pending
    }

    fn prune(&mut self) -> bool {
        let count = self.waiting.len();
        self.waiting.retain(|_, pending| pending.waiting());
        self.waiting.len() != count
    }

    fn end(&mut self) {
        for (_, pending) in std::mem::take(&mut self.waiting) {
            pending.lock();
        }
        self.local_read = None;
        self.local_read_pending = false;
    }
}

impl CardDesk {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn attach_panel(host: &Host, prompt: Arc<OwnerPrompt>) -> Self {
        let desk = host.cards().clone();
        desk.state().panel = Some(Panel {
            prompt,
            wake: Arc::clone(&host.waker),
        });
        desk
    }

    pub fn post(&self, card: Card) -> CardTicket {
        self.post_inner(card, Vec::new())
    }

    /// Post a card whose proof must match one exact account.
    pub fn post_choice(&self, mut card: Card, choices: Vec<CardChoice>) -> CardTicket {
        let Some(first) = choices.first() else {
            return CardTicket(Ticket::Immediate(Some(CardEnd::Denied)), None);
        };
        card.action = first.action.clone();
        self.post_inner(card, choices)
    }

    /// Service cards and active checks occupy the desk. Local rows that wait do not.
    pub fn is_busy(&self) -> bool {
        let state = self.state();
        state
            .waiting
            .values()
            .any(|pending| pending.local.is_none() && pending.showing())
            || state.attempt.as_ref().is_some_and(|active| {
                active.view.state == "checking" && active.view.answer == "once"
            })
            || state
                .panel
                .as_ref()
                .is_some_and(|panel| panel.prompt.busy())
    }

    fn post_inner(&self, card: Card, choices: Vec<CardChoice>) -> CardTicket {
        let immediate = |end| CardTicket(Ticket::Immediate(Some(end)), None);
        if let Some(end) = card.end_if_stale() {
            return immediate(end);
        }
        let mut state = self.state();
        let Some(epoch) = state.epoch.filter(|_| !state.stopped) else {
            return immediate(CardEnd::Locked);
        };
        let panel = state.panel.clone();
        if panel.is_none() && !self.fake {
            return immediate(CardEnd::Denied);
        }
        state.prune();
        if panel.is_none() && !state.waiting.is_empty() {
            return immediate(CardEnd::Busy);
        }
        let pending = state.insert(Pending {
            card,
            choices,
            local: None,
            epoch,
            status: Mutex::new(Status::Waiting),
        });
        drop(state);
        if let Some(panel) = panel {
            (panel.wake)(Topic::Cards);
        }
        CardTicket(Ticket::Pending(pending), None)
    }

    pub(crate) fn set_epoch(&self, epoch: Option<[u8; 32]>) {
        let mut state = self.state();
        if state.epoch != epoch {
            state.end();
            state.epoch = epoch;
        }
    }

    pub fn shutdown(&self) {
        let panel = {
            let mut state = self.state();
            state.stopped = true;
            state.end();
            state.panel.take()
        };
        if let Some(panel) = panel {
            if self.fake {
                panel.prompt.shutdown();
            }
            (panel.wake)(Topic::Cards);
        }
    }

    pub fn fake() -> (Self, FakeCardDesk) {
        let desk = Self {
            fake: true,
            ..Self::default()
        };
        let fake = FakeCardDesk(desk.clone());
        (desk, fake)
    }

    pub fn tick(&self, host: &Host) {
        let mut state = self.state();
        let changed = state.prune();
        let Some(panel) = state.panel.clone() else {
            return;
        };
        let refresh = state.epoch.filter(|_| !state.stopped).and_then(|epoch| {
            if state.local_read_pending
                || state
                    .local_read
                    .is_some_and(|read| read.elapsed() < Duration::from_secs(1))
            {
                return None;
            }
            let read = Instant::now();
            state.local_read = Some(read);
            state.local_read_pending = true;
            Some((epoch, read))
        });
        drop(state);
        if changed {
            (panel.wake)(Topic::Cards);
        }
        if let Some((epoch, read)) = refresh {
            let inputs = local::Inputs::new(host);
            let desk = self.clone();
            let reader = std::thread::Builder::new()
                .name("apassy-card-list".into())
                .spawn(move || {
                    let fresh = inputs.collect(epoch);
                    let mut state = desk.state();
                    if state.stopped || state.epoch != Some(epoch) || state.local_read != Some(read)
                    {
                        return;
                    }
                    state.local_read_pending = false;
                    let mut changed = false;
                    let existing: Vec<_> = state
                        .waiting
                        .iter()
                        .filter_map(|(&id, pending)| {
                            pending.local.as_ref().map(|target| (id, target))
                        })
                        .collect();
                    let mut removed = Vec::new();
                    let mut added = Vec::new();
                    for (id, target) in &existing {
                        if !fresh.iter().any(|(_, incoming)| incoming.same(target)) {
                            removed.push(*id);
                        }
                    }
                    for (card, target) in fresh {
                        if !existing.iter().any(|(_, current)| current.same(&target)) {
                            added.push((card, target));
                        }
                    }
                    for id in removed {
                        if let Some(pending) = state.waiting.remove(&id) {
                            pending.finish(CardEnd::Denied, None);
                            changed = true;
                        }
                    }
                    for (card, target) in added {
                        state.insert(Pending {
                            card,
                            choices: Vec::new(),
                            local: Some(target),
                            epoch,
                            status: Mutex::new(Status::Waiting),
                        });
                        changed = true;
                    }
                    drop(state);
                    if changed {
                        (panel.wake)(Topic::Cards);
                    }
                });
            if reader.is_err() {
                self.state().local_read_pending = false;
            }
        }
    }

    pub fn snapshot(&self) -> CardSnapshot {
        let (waiting, attempt) = {
            let state = self.state();
            let waiting: Vec<_> = state
                .waiting
                .iter()
                .map(|(&id, pending)| (id, Arc::clone(pending)))
                .collect();
            (
                waiting,
                state.attempt.as_ref().map(|active| active.view.clone()),
            )
        };
        let questions = waiting.into_iter().filter_map(|(id, pending)| {
            if !pending.showing() {
                return None;
            }
            let card = &pending.card;
            let left = card.deadline.saturating_duration_since(Instant::now());
            let literal = card.source == "mail";
            let mut facts: Vec<_> = card.facts.iter().take(if literal { usize::MAX } else { 64 })
                .map(|fact| display(fact, literal)).collect();
            if card.source == "browser" {
                facts.push("Your browser asked for this (the Apassy extension). If you did not ask for it in your browser just now, click Deny.".into());
            }
            let device = pending.local.as_ref().and_then(local::Target::device);
            Some(CardView {
                id,
                title: display(&card.title, false),
                source: card.source,
                facts,
                seconds_left: left.as_secs() + u64::from(left.subsec_nanos() != 0),
                read_only: device.is_some(),
                can_allow: pending.local.as_ref().is_none_or(local::Target::can_allow),
                auto_start: pending.auto_start(),
                choices: pending.choices.iter().map(|choice| ChoiceView {
                    label: display(&choice.label, false),
                    detail: display(&choice.detail, false),
                }).collect(),
                device: device.map(|name| display(name, false)),
                notification_key: pending.local.as_ref().and_then(local::Target::notification_key),
            })
        }).collect();
        CardSnapshot { questions, attempt }
    }

    pub fn answer(
        &self,
        gate: OwnerGate,
        id: u64,
        answer: CardAnswer,
    ) -> Result<u64, super::questions::QuestionError> {
        self.answer_with_choice(gate, id, answer, None, false)
    }

    pub fn answer_with_choice(
        &self,
        gate: OwnerGate,
        id: u64,
        answer: CardAnswer,
        choice: Option<usize>,
        automatic: bool,
    ) -> Result<u64, super::questions::QuestionError> {
        use super::questions::QuestionError;
        let mut state = self.state();
        let panel = state.panel.clone().ok_or(QuestionError::Unavailable)?;
        let pending = state
            .waiting
            .get(&id)
            .filter(|pending| pending.showing())
            .cloned()
            .ok_or(QuestionError::NotWaiting)?;
        if automatic && (answer != CardAnswer::Allow || !pending.auto_start() || choice.is_some()) {
            return Err(QuestionError::NotOffered);
        }
        if (answer == CardAnswer::Allow && pending.resolve_choice(choice).is_none())
            || (answer == CardAnswer::Deny && choice.is_some())
        {
            return Err(QuestionError::InvalidInput);
        }
        if pending.local.as_ref().is_some_and(|target| {
            target.device().is_some() || (answer == CardAnswer::Allow && !target.can_allow())
        }) {
            return Err(QuestionError::NotOffered);
        }
        if state
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.view.state == "checking")
            || (answer == CardAnswer::Allow && panel.prompt.busy())
        {
            return Err(QuestionError::Busy);
        }
        state.next_attempt += 1;
        let attempt = BASE + state.next_attempt;
        state.attempt = Some(Attempt {
            view: AttemptView {
                id: attempt,
                question: id,
                answer: if answer == CardAnswer::Allow {
                    "once"
                } else {
                    "deny"
                },
                state: "checking",
                message: None,
            },
            passphrases: 0,
        });
        drop(state);
        let desk = self.clone();
        let work = AnswerWork {
            id,
            attempt,
            answer,
            choice,
            automatic,
        };
        let result = std::thread::Builder::new()
            .name("apassy-card-answer".into())
            .spawn(move || {
                let result = pending.answer(&desk, &panel.prompt, &gate, work);
                let mut state = desk.state();
                if let Some(current) = state
                    .attempt
                    .as_mut()
                    .filter(|current| current.view.id == attempt)
                {
                    current.view.state = if result.is_ok() { "success" } else { "failed" };
                    current.view.message = result.err();
                }
                drop(state);
                (panel.wake)(Topic::Cards);
                (panel.wake)(Topic::History);
                if pending.card.source == "connect" {
                    (panel.wake)(Topic::Agents);
                }
            });
        if result.is_err() {
            self.state().attempt = None;
            return Err(QuestionError::Unavailable);
        }
        Ok(attempt)
    }

    /// The prompt accepts each check ID only once. Limit accepted passphrase
    /// replies for the active card, including a client outside the Swift panel.
    pub fn finish_prompt(&self, prompt: &OwnerPrompt, id: &str, outcome: PromptOutcome) -> bool {
        let mut state = self.state();
        // An installed fake may supply a callback for Rust integration tests.
        let panel = self.fake.then(|| state.panel.clone()).flatten();
        let prompt = panel.as_ref().map_or(prompt, |panel| &panel.prompt);
        let Some(attempt) = state
            .attempt
            .as_mut()
            .filter(|attempt| attempt.view.state == "checking")
        else {
            return prompt.finish(id, outcome);
        };
        if !matches!(outcome, PromptOutcome::Passphrase(_)) {
            return prompt.finish(id, outcome);
        }
        let accepted = prompt.finish(id, outcome);
        if accepted {
            attempt.passphrases += 1;
        }
        accepted
    }

    fn can_prompt(&self, attempt: u64, prompt: &OwnerPrompt) -> bool {
        self.state().attempt.as_ref().is_some_and(|active| {
            // The current prompt remains busy until its accepted reply is read.
            // A new prompt after the third passphrase means that check failed.
            active.view.id == attempt && (active.passphrases < 3 || prompt.busy())
        })
    }
}

impl Pending {
    fn showing(&self) -> bool {
        let mut status = self.status();
        self.expire(&mut status);
        matches!(*status, Status::Waiting)
    }

    fn answer(
        self: &Arc<Self>,
        desk: &CardDesk,
        prompt: &Arc<OwnerPrompt>,
        gate: &OwnerGate,
        work: AnswerWork,
    ) -> Result<(), &'static str> {
        let AnswerWork {
            id,
            attempt,
            answer,
            choice,
            mut automatic,
        } = work;
        let no_longer_waiting = "The request no longer waits for an answer.";
        if !self.showing() {
            return Err(no_longer_waiting);
        }
        let mut proof = None;
        if answer == CardAnswer::Allow {
            let (_, action) = self.resolve_choice(choice).ok_or("Select an account.")?;
            if !self.card.fresh {
                let source = self.reuse_source(action);
                if automatic {
                    // As with run questions, leave the explicit click available when
                    // the window would cover it. This probe cannot issue a proof.
                    if gate.window_covers(action, source) {
                        return Err("Select Allow to use the open owner window.");
                    }
                } else {
                    proof = gate.reuse_local(action.clone(), source);
                }
            }
            if proof.is_none() {
                let pending = Arc::clone(self);
                let desk = desk.clone();
                let active_prompt = Arc::clone(prompt);
                let deadline = crate::broker::approvals::owner_window::sleep_inclusive_now()
                    .unwrap_or_default()
                    + self.card.deadline.saturating_duration_since(Instant::now());
                let context = PromptContext {
                    attempt,
                    subject: "card",
                    question: Some(id),
                    item: None,
                    deadline: deadline.min(prompt.deadline()),
                    still_shown: Box::new(move || {
                        pending.showing() && desk.can_prompt(attempt, &active_prompt)
                    }),
                };
                match authorize_prompted(
                    prompt,
                    gate,
                    action,
                    Arc::new(context),
                    automatic,
                    &AuthCancel::new(),
                    || {
                        automatic = false;
                        Ok(())
                    },
                ) {
                    Ok(value) => proof = Some(value),
                    Err(_) if automatic => return Err("The owner check did not pass."),
                    Err(crate::broker::approvals::OwnerAuthError::Cancelled)
                        if self.local.is_some() =>
                    {
                        return Err("The owner check ended.");
                    }
                    Err(_) => {
                        if self.local.is_none() {
                            self.finish(CardEnd::Denied, None);
                        }
                        return Err("The owner check did not pass.");
                    }
                }
            }
        }
        if !self.showing() {
            return Err(no_longer_waiting);
        }
        if let Some(target) = &self.local {
            target.apply(&self.card.action, self.epoch, proof)?;
            self.finish(CardEnd::Denied, None);
            Ok(())
        } else if self.finish(proof.map_or(CardEnd::Denied, CardEnd::Passed), choice) {
            Ok(())
        } else {
            Err(no_longer_waiting)
        }
    }
}

fn display(value: &str, full: bool) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    for (index, ch) in value.chars().enumerate() {
        if !full && index == 2_000 {
            result.push('…');
            break;
        }
        if crate::browser::wire::hides_text(ch) && ch != '\n' && ch != '\t' {
            let _ = write!(result, "\\u{{{:04x}}}", ch as u32);
        } else {
            result.push(ch);
        }
    }
    result
}

/// A Rust test driver. It cannot issue proofs.
pub struct FakeCardDesk(CardDesk);

impl FakeCardDesk {
    pub fn post(&self, card: Card) -> CardTicket {
        self.0.post(card)
    }

    pub fn post_choice(&self, card: Card, choices: Vec<CardChoice>) -> CardTicket {
        self.0.post_choice(card, choices)
    }

    #[cfg(debug_assertions)]
    pub fn capture_checks(
        &self,
        emit: impl Fn(super::owner_prompt::OwnerPromptEvent<'_>) + Send + Sync + 'static,
    ) {
        if let Some(panel) = &mut self.0.state().panel {
            panel.prompt = Arc::new(OwnerPrompt::new(Some(emit)));
        }
    }

    pub fn pending(&self) -> Option<FakeCard> {
        self.0
            .state()
            .waiting
            .values()
            .find(|pending| pending.showing())
            .cloned()
            .map(FakeCard)
    }
}

/// A fake answer stays bound to its original card, even after a new card opens.
pub struct FakeCard(Arc<Pending>);

impl FakeCard {
    pub fn card(&self) -> &Card {
        &self.0.card
    }

    pub fn finish(self, end: CardEnd) -> bool {
        self.0.finish(end, None)
    }

    pub fn choices(&self) -> &[CardChoice] {
        &self.0.choices
    }

    pub fn finish_choice(self, choice: usize, end: CardEnd) -> bool {
        self.0.choices.get(choice).is_some() && self.0.finish(end, Some(choice))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    const EPOCH: [u8; 32] = [1; 32];

    fn card() -> Card {
        Card {
            source: "cli",
            title: "Show code".into(),
            facts: vec!["Test account".into()],
            action: OwnerAction::CliCode {
                item_id: 1,
                field: "OTP".into(),
                copy: false,
            },
            fresh: false,
            deadline: Instant::now() + Duration::from_secs(30),
            peer_gone: Some(PeerGone::default()),
        }
    }

    fn proof(card: &Card) -> CardEnd {
        CardEnd::Passed(OwnerProof::issue_for_test(
            card.action.clone(),
            EPOCH,
            Instant::now(),
        ))
    }

    #[test]
    fn one_card_gets_one_proof() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let card = card();
        let mut ticket = desk.post(card.clone());
        assert!(matches!(
            desk.post(card.clone()).try_take(),
            Some(CardEnd::Busy)
        ));
        assert!(ticket.try_take().is_none());
        assert!(fake.pending().unwrap().finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Passed(_))));
        assert!(ticket.try_take().is_none());

        let mut ticket = desk.post(card);
        assert!(fake.pending().unwrap().finish(CardEnd::Denied));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Denied)));
    }

    #[test]
    fn a_late_proof_cannot_complete_a_card() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let mut card = card();

        let mut ticket = desk.post(card.clone());
        let reply = fake.pending().unwrap();
        card.peer_gone.as_ref().unwrap().set();
        assert!(!reply.finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::PeerGone)));

        card.peer_gone = None;
        card.deadline = Instant::now() + Duration::from_millis(100);
        let mut ticket = desk.post(card.clone());
        let reply = fake.pending().unwrap();
        thread::sleep(card.deadline.saturating_duration_since(Instant::now()));
        assert!(!reply.finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Expired)));

        card.deadline = Instant::now() + Duration::from_secs(30);
        let mut ticket = desk.post(card.clone());
        let reply = fake.pending().unwrap();
        desk.set_epoch(None);
        assert!(!reply.finish(proof(&card)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Locked)));
    }

    #[test]
    fn only_a_click_reuses_the_open_owner_window() {
        use crate::broker::approvals::CheckMethod;
        use crate::broker::approvals::owner_window::{OwnerFrequency, OwnerWindow};
        use crate::vault::Vault;

        let dir = tempfile::tempdir().unwrap();
        let passphrase = "synthetic cards window passphrase";
        let mut vault = Vault::create(&dir.path().join("cards.apassy"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        let epoch = vault.epoch();
        let window = OwnerWindow::default();
        window.configure(OwnerFrequency::UntilLock);
        window.observe(true);
        window.seed(epoch, CheckMethod::TouchId, window.generation());
        let gate = OwnerGate::new(Arc::new(Mutex::new(Some(vault))), None).with_window(window);
        let prompt = Arc::new(OwnerPrompt::new(
            None::<fn(super::super::owner_prompt::OwnerPromptEvent<'_>)>,
        ));
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(epoch));
        let action = OwnerAction::FillLogin {
            item_id: 7,
            login: "Account".into(),
            origin: "https://example.test".into(),
        };
        let mut ticket = desk.post(Card {
            source: "browser",
            action: action.clone(),
            ..card()
        });
        let pending = fake.pending().unwrap().0;
        assert!(desk.is_busy());
        assert!(ticket.try_take().is_none());
        assert!(
            pending
                .answer(
                    &desk,
                    &prompt,
                    &gate,
                    AnswerWork {
                        id: 1,
                        attempt: 1,
                        answer: CardAnswer::Allow,
                        choice: None,
                        automatic: true,
                    }
                )
                .is_err()
        );
        assert!(ticket.try_take().is_none());
        pending
            .answer(
                &desk,
                &prompt,
                &gate,
                AnswerWork {
                    id: 1,
                    attempt: 2,
                    answer: CardAnswer::Allow,
                    choice: None,
                    automatic: false,
                },
            )
            .unwrap();
        let Some(CardEnd::Passed(proof)) = ticket.try_take() else {
            panic!("Expected a reusable proof")
        };
        assert_eq!(proof.check(&action, &epoch), Ok(()));
        assert!(!desk.is_busy());
    }

    #[test]
    fn fake_choice_checks_the_index_and_the_action() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let first = card();
        let second = Card {
            action: OwnerAction::OpenCliSession,
            ..first.clone()
        };
        let choices = vec![
            CardChoice {
                label: "Account".into(),
                detail: "First".into(),
                action: first.action.clone(),
            },
            CardChoice {
                label: "Account".into(),
                detail: "Second".into(),
                action: second.action.clone(),
            },
        ];
        assert!(matches!(
            desk.post_choice(first.clone(), Vec::new()).try_take(),
            Some(CardEnd::Denied)
        ));
        let mut ticket = desk.post_choice(first.clone(), choices.clone());
        assert!(!fake.pending().unwrap().finish_choice(2, proof(&second)));
        assert!(!fake.pending().unwrap().finish_choice(1, proof(&first)));
        assert!(!fake.pending().unwrap().finish(proof(&first)));
        assert!(ticket.chosen().is_none());
        assert!(fake.pending().unwrap().finish_choice(1, proof(&second)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Passed(_))));
        assert_eq!(ticket.chosen(), Some(1));

        let mut ticket = desk.post_choice(first, vec![choices[1].clone()]);
        assert!(fake.pending().unwrap().finish(proof(&second)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Passed(_))));
        assert_eq!(ticket.chosen(), Some(0));
    }

    #[test]
    fn shutdown_discards_an_unclaimed_proof_and_refuses_new_cards() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let card = card();
        let mut ticket = desk.post(card.clone());
        assert!(fake.pending().unwrap().finish(proof(&card)));
        desk.shutdown();
        assert!(matches!(ticket.try_take(), Some(CardEnd::Locked)));
        assert!(matches!(desk.post(card).try_take(), Some(CardEnd::Locked)));
    }
}
