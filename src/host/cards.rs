//! Owner checks for requests from host services.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::owner_prompt::{OwnerPrompt, PromptContext, PromptOutcome, authorize_prompted};
use super::questions::RunChecks;
use super::{Host, Topic, Waker};
use crate::broker::approvals::{LocalWindowSource, OwnerGate};
use crate::native::AuthCancel;

#[path = "questions/cards.rs"]
mod local;

use crate::broker::approvals::{OwnerAction, OwnerProof};
pub use crate::owner::socket::PeerGone;

const MAX_FACTS: usize = 256;
const MAX_AUTOMATIC_FACTS: usize = 8;
/// The destinations of an access request that the panel shows without a click.
const MAX_AUTOMATIC_HOSTS: usize = 4;
const MAX_DISPLAY_CHARS: usize = 2_000;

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

pub(super) struct Pending {
    card: Card,
    choices: Vec<CardChoice>,
    local: Option<local::Target>,
    content: CardContent,
    auto_started: AtomicBool,
    epoch: [u8; 32],
    status: Mutex<Status>,
}

impl Host {
    pub fn scoped_access_grants(
        &self,
        item: u64,
    ) -> crate::vault::VaultResult<Vec<crate::vault::access_once::ScopedGrant>> {
        let shared = self.session.shared_vault();
        let guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .filter(|v| !v.is_locked())
            .ok_or_else(|| crate::vault::VaultError::new(crate::vault::VaultErrorKind::Locked))?
            .scoped_grants_for_item(item)
    }

    pub fn revoke_scoped_access_grant(
        &self,
        item: u64,
        id: u64,
        digest: &str,
    ) -> crate::vault::VaultResult<()> {
        let shared = self.session.shared_vault();
        let mut guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let result = guard
            .as_mut()
            .filter(|v| !v.is_locked())
            .ok_or_else(|| crate::vault::VaultError::new(crate::vault::VaultErrorKind::Locked))?
            .revoke_scoped_grant(id, item, digest);
        drop(guard);
        if result.is_ok() {
            (self.waker)(Topic::Questions);
        }
        result
    }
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
            if !self.can_allow() {
                return false;
            }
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

    fn can_interrupt_run(&self) -> bool {
        self.local.is_none() && matches!(self.card.source, "browser" | "autofill" | "platform")
    }

    fn can_allow(&self) -> bool {
        self.local.as_ref().is_none_or(local::Target::can_allow)
            // Services can supply untyped facts. Any of them could name a target.
            && self.card.facts.iter().all(|fact| fits_display(fact))
            && fits_display(&self.card.title)
            && action_targets_fit(&self.card.action)
            && self
                .content
                .request
                .as_ref()
                .is_none_or(|request| request.targets().all(|value| fits_display(value)))
            && self.content.rows.iter().all(|row| {
                !matches!(
                    row.kind,
                    RowKind::Origin | RowKind::Recipient | RowKind::Target
                ) || fits_display(&row.value)
            })
            && self.content.credential_fields.iter().all(|field| fits_display(&field.name)
                && crate::questions::access_request::display_text(&field.name) == field.name)
            && self.choices.iter().all(|choice| {
                fits_display(&choice.label)
                    && fits_display(&choice.detail)
                    && action_targets_fit(&choice.action)
            })
    }

    /// The one-time answer among the answers of an access request or of a run of another
    /// computer.
    fn default_choice(&self) -> Option<usize> {
        self.local.as_ref()?;
        self.choices
            .iter()
            .position(|choice| local::allows_once(&choice.action))
    }

    /// Whether the panel shows every destination of an access request at once. It folds a
    /// longer list, and the owner must open it before Allow.
    fn shows_every_host(&self) -> bool {
        self.content.request.as_ref().is_none_or(|request| {
            request.limited_to_hosts.is_none() || request.hosts.len() <= MAX_AUTOMATIC_HOSTS
        })
    }

    /// A service card, the run card of another computer that is not a cloud run, or an
    /// access request (`local::Target::starts_automatically`) starts its owner check by
    /// itself. The check of an access request allows once. Other local cards (mail, connect,
    /// credential) keep their buttons.
    fn auto_start(&self) -> bool {
        self.local
            .as_ref()
            .is_none_or(local::Target::starts_automatically)
            && self.card.facts.len() <= MAX_AUTOMATIC_FACTS
            && self.can_allow()
            && !self.auto_started.load(Ordering::Relaxed)
            && (self.choices.len() < 2 || self.default_choice().is_some())
            && self.shows_every_host()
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
    /// The runs of other computers (asker, digest) whose automatic check started in this
    /// vault session. Memory only: a lock or a new session forgets them.
    automatic_runs: std::collections::BTreeSet<(String, String)>,
    epoch: Option<[u8; 32]>,
    stopped: bool,
    panel: Option<Panel>,
    next_id: u64,
    next_attempt: u64,
    waiting: BTreeMap<u64, Arc<Pending>>,
    attempt: Option<Attempt>,
    local_read: Option<Instant>,
    local_read_pending: bool,
    run_checks: Option<RunChecks>,
    interrupted_run: Option<u64>,
    /// Grows with each recorded interruption, so the panel can tell two apart.
    interruption: u64,
}

#[derive(Clone)]
struct Panel {
    prompt: Arc<OwnerPrompt>,
    wake: Waker,
}

struct Attempt {
    view: AttemptView,
    passphrases: u8,
    automatic: bool,
    /// A browser, AutoFill or platform card arrived during this automatic check of a card
    /// of another computer: its prompt ends, so a touch meant for the new card cannot
    /// answer this one.
    preempted: bool,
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
    interrupted_run: Option<u64>,
    interruption: Option<u64>,
}

#[derive(Serialize)]
struct CardView {
    id: u64,
    title: String,
    source: &'static str,
    facts: Vec<String>,
    #[serde(flatten)]
    content: CardContent,
    seconds_left: u64,
    read_only: bool,
    can_allow: bool,
    auto_start: bool,
    priority: bool,
    choices: Vec<ChoiceView>,
    /// The choice that Allow means without another selection: the one-time answer of an
    /// access request or of a run of another computer. A list of accounts has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    default_choice: Option<usize>,
    device: Option<String>,
    notification_key: Option<u64>,
}

#[derive(Clone, Default, Serialize)]
struct CardContent {
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<RequestView>,
    rows: Vec<CardRow>,
    warnings: Vec<String>,
    mail_body: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    credential_fields: Vec<crate::questions::credential_request::CardField>,
}

/// What an access request, or a run of another computer, asks for: the fields that the
/// panel puts first. The rows of such a card have only the rest, for its Details.
#[derive(Clone, Default, Serialize)]
struct RequestView {
    agent: String,
    /// A cloud agent, as far as this computer can tell.
    cloud: bool,
    credentials: Vec<String>,
    project: Option<String>,
    folder: String,
    /// `read`, `change`, `deploy`, `delete`, `send_mail`, `capture`, or empty when the request
    /// names none.
    effect: String,
    production: bool,
    /// `Development`, `Staging`, `Production`, or `Unconfirmed`. Empty: not reported.
    environment: &'static str,
    hosts: Vec<String>,
    /// Whether Apassy gives the credential to `hosts` only. `None`: a run, where a command
    /// names its hosts and nothing limits it to them.
    limited_to_hosts: Option<bool>,
    /// Why the owner is asked, in the words of Apassy.
    why: String,
    /// What the agent says that it needs this for.
    purpose: String,
    /// `purpose` is a sentence of Apassy with the words of the agent in it.
    purpose_is_mixed: bool,
    /// What the run does, in the words of Apassy, when no agent wrote a purpose.
    note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<String>,
}

impl RequestView {
    /// Every value that names who gets what and where. The panel shows each one in full.
    fn targets(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.agent)
            .chain(&self.credentials)
            .chain(&self.project)
            .chain(&self.hosts)
    }

    /// `command` stays as it is: [`escaped_command`] says why.
    fn render(&mut self) {
        for value in [
            &mut self.agent,
            &mut self.folder,
            &mut self.effect,
            &mut self.why,
            &mut self.purpose,
            &mut self.note,
        ]
        .into_iter()
        .chain(&mut self.credentials)
        .chain(&mut self.project)
        .chain(&mut self.hosts)
        {
            *value = display(value);
        }
    }
}

#[derive(Clone, Serialize)]
struct CardRow {
    label: &'static str,
    value: String,
    kind: RowKind,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum RowKind {
    Value,
    Origin,
    Recipient,
    Target,
    Detail,
}

impl CardRow {
    fn new(label: &'static str, value: impl Into<String>, kind: RowKind) -> Self {
        let value = value.into();
        Self { label, value, kind }
    }

    fn render(&mut self) {
        self.value = display(&self.value);
    }
}

/// Every argument of a remote command, as a shell line. An argument with other characters than
/// those of a plain word is quoted, and a hidden character in it is escaped. Nothing cuts the
/// line, so the display limit cannot hide a part of it: `Card::parse` bounds its size
/// (`MAX_CARD_BYTES`).
fn escaped_command(argv: &[String]) -> String {
    let words: Vec<String> = argv
        .iter()
        .map(|arg| {
            let plain = !arg.is_empty()
                && arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c));
            if plain {
                arg.clone()
            } else {
                format!("{arg:?}")
            }
        })
        .collect();
    words.join(" ")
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
    values: Vec<crate::vault::SecretValue>,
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

    /// `run` is the ID of a run, or of a card of another computer whose automatic check a
    /// service card ended ([`Self::preempt_automatic_remote_check`]).
    fn interrupt(&mut self, run: u64) {
        self.interrupted_run = Some(run);
        self.interruption += 1;
    }

    /// End the automatic check of a card of another computer that the owner has not
    /// engaged, as `RunChecks::post_priority_card` ends the one of a local run. Returns the
    /// ID of that card.
    fn preempt_automatic_remote_check(&mut self) -> Option<u64> {
        let waiting = &self.waiting;
        let active = self.attempt.as_mut().filter(|active| {
            active.automatic
                && !active.preempted
                && active.view.state == "checking"
                && waiting
                    .get(&active.view.question)
                    .is_some_and(|card| card.local.is_some() && card.showing())
        })?;
        active.preempted = true;
        Some(active.view.question)
    }

    /// Whether the run of this card of another computer already had its automatic check,
    /// maybe under another relay `qid`.
    fn ran_automatically(&self, pending: &Pending) -> bool {
        pending
            .local
            .as_ref()
            .and_then(local::Target::automatic_run)
            .is_some_and(|(asker, digest)| {
                self.automatic_runs
                    .contains(&(asker.to_owned(), digest.to_owned()))
            })
    }

    fn end(&mut self) {
        for (_, pending) in std::mem::take(&mut self.waiting) {
            pending.lock();
        }
        self.automatic_runs.clear();
        self.interrupted_run = None;
        self.local_read = None;
        self.local_read_pending = false;
    }
}

struct LocalRead {
    desk: CardDesk,
    read: Instant,
}

impl Drop for LocalRead {
    fn drop(&mut self) {
        let mut state = self.desk.state();
        if state.local_read == Some(self.read) {
            state.local_read_pending = false;
        }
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

    pub(super) fn set_run_checks(&self, checks: RunChecks) {
        self.state().run_checks = Some(checks);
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

    /// Busy for a waiting service card, an owner-engaged check, or a run commit.
    pub fn is_busy(&self) -> bool {
        let state = self.state();
        state
            .waiting
            .values()
            .any(|pending| pending.local.is_none() && pending.showing())
            || state.attempt.as_ref().is_some_and(|active| {
                active.view.state == "checking" && active.view.answer == "once" && !active.automatic
            })
            || state.run_checks.as_ref().is_some_and(RunChecks::busy)
            || state
                .panel
                .as_ref()
                .is_some_and(|panel| panel.prompt.busy_after_click())
    }

    fn post_inner(&self, card: Card, choices: Vec<CardChoice>) -> CardTicket {
        let immediate = |end| CardTicket(Ticket::Immediate(Some(end)), None);
        if card.facts.len() > MAX_FACTS {
            return immediate(CardEnd::Denied);
        }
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
        if state.interrupted_run.is_some()
            && !state
                .waiting
                .values()
                .any(|pending| pending.can_interrupt_run() && pending.showing())
        {
            state.interrupted_run = None;
        }
        let pending = state.insert(Pending {
            card,
            choices,
            local: None,
            content: CardContent::default(),
            auto_started: AtomicBool::new(false),
            epoch,
            status: Mutex::new(Status::Waiting),
        });
        let owner_acted = panel
            .as_ref()
            .is_some_and(|panel| panel.prompt.busy_after_click());
        let interruption = pending
            .can_interrupt_run()
            .then(|| {
                state
                    .run_checks
                    .as_ref()?
                    .post_priority_card(&pending, owner_acted)
            })
            .flatten();
        if let Some((id, _)) = &interruption {
            state.interrupt(*id);
        } else if pending.can_interrupt_run()
            && let Some(card) = state.preempt_automatic_remote_check()
        {
            state.interrupt(card);
        }
        drop(state);
        if let Some((_, cancel)) = interruption {
            cancel.cancel();
        }
        if let Some(panel) = panel {
            (panel.wake)(Topic::Cards);
        }
        CardTicket(Ticket::Pending(pending), None)
    }

    pub(super) fn prioritize_waiting_for_run(&self, id: u64) {
        let mut state = self.state();
        if state.interrupted_run == Some(id)
            || !state
                .waiting
                .values()
                .any(|card| card.can_interrupt_run() && card.showing())
        {
            return;
        }
        state.interrupt(id);
        let panel = state.panel.clone();
        drop(state);
        if let Some(panel) = panel {
            (panel.wake)(Topic::Cards);
        }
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

    #[cfg(test)]
    pub(super) fn attach_test_prompt(
        &self,
        epoch: [u8; 32],
        prompt: Arc<OwnerPrompt>,
        wake: Waker,
    ) {
        self.set_epoch(Some(epoch));
        self.state().panel = Some(Panel { prompt, wake });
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
            let read_guard = LocalRead {
                desk: self.clone(),
                read,
            };
            let inputs = local::Inputs::new(host);
            let _reader = std::thread::Builder::new()
                .name("apassy-card-list".into())
                .spawn(move || {
                    let read_guard = read_guard;
                    let fresh = inputs.collect(epoch);
                    let mut state = read_guard.desk.state();
                    if state.stopped || state.epoch != Some(epoch) || state.local_read != Some(read)
                    {
                        return;
                    }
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
                        if !fresh.iter().any(|(_, incoming, _)| incoming.same(target)) {
                            removed.push(*id);
                        }
                    }
                    for (card, target, content) in fresh {
                        if !existing.iter().any(|(_, current)| current.same(&target)) {
                            added.push((card, target, content));
                        }
                    }
                    for id in removed {
                        if let Some(pending) = state.waiting.remove(&id) {
                            pending.finish(CardEnd::Denied, None);
                            changed = true;
                        }
                    }
                    for (card, target, content) in added {
                        state.insert(Pending {
                            card,
                            choices: target.choices(),
                            local: Some(target),
                            content,
                            auto_started: AtomicBool::new(false),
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
        }
    }

    pub fn snapshot(&self) -> CardSnapshot {
        let (waiting, repeated, attempt, interrupted_run, interruption, prompt_busy) = {
            let state = self.state();
            let waiting: Vec<_> = state
                .waiting
                .iter()
                .map(|(&id, pending)| (id, Arc::clone(pending)))
                .collect();
            let repeated: std::collections::BTreeSet<u64> = state
                .waiting
                .iter()
                .filter(|(_, pending)| state.ran_automatically(pending))
                .map(|(&id, _)| id)
                .collect();
            (
                waiting,
                repeated,
                state.attempt.as_ref().map(|active| active.view.clone()),
                state.interrupted_run,
                state.interruption,
                state
                    .panel
                    .as_ref()
                    .is_some_and(|panel| panel.prompt.busy()),
            )
        };
        let questions: Vec<_> = waiting
            .into_iter()
            .filter_map(|(id, pending)| {
                if !pending.showing() {
                    return None;
                }
                let card = &pending.card;
                let left = card.deadline.saturating_duration_since(Instant::now());
                let mut content = pending.content.clone();
                let remote_warning = crate::host::browser::REMOTE_CONTROL_NOTE;
                let facts = card
                    .facts
                    .iter()
                    .filter(|fact| card.source != "browser" || fact.as_str() != remote_warning)
                    .filter_map(|fact| {
                        if let Some(account) = fact.strip_prefix("Account: ") {
                            content
                                .rows
                                .push(CardRow::new("Account", account, RowKind::Target));
                            None
                        } else {
                            Some(display(fact))
                        }
                    })
                    .collect();
                if card.source == "browser" {
                    if card.facts.iter().any(|fact| fact == remote_warning) {
                        content.warnings.push(remote_warning.into());
                    }
                    content.warnings.push(
                        "If you did not ask for it in your browser just now, click Deny.".into(),
                    );
                }
                if let Some(origin) = action_origin(&card.action) {
                    content
                        .rows
                        .insert(0, CardRow::new("Origin", origin, RowKind::Origin));
                }
                for row in &mut content.rows {
                    row.render();
                }
                if let Some(request) = &mut content.request {
                    request.render();
                }
                let device = pending.local.as_ref().and_then(local::Target::device);
                let priority = interrupted_run.is_some() && pending.can_interrupt_run();
                Some(CardView {
                    id,
                    title: display(&card.title),
                    source: card.source,
                    facts,
                    content,
                    seconds_left: left.as_secs() + u64::from(left.subsec_nanos() != 0),
                    read_only: pending.local.as_ref().is_some_and(local::Target::read_only),
                    can_allow: pending.can_allow(),
                    auto_start: pending.auto_start()
                        && !(priority && prompt_busy)
                        && !repeated.contains(&id),
                    priority,
                    choices: pending
                        .choices
                        .iter()
                        .map(|choice| ChoiceView {
                            label: display(&choice.label),
                            detail: display(&choice.detail),
                        })
                        .collect(),
                    default_choice: pending.default_choice(),
                    device: device.map(display),
                    notification_key: pending
                        .local
                        .as_ref()
                        .and_then(local::Target::notification_key),
                })
            })
            .collect();
        let interrupted_run =
            interrupted_run.filter(|_| questions.iter().any(|card| card.priority));
        CardSnapshot {
            questions,
            attempt,
            interrupted_run,
            interruption: interrupted_run.map(|_| interruption),
        }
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
        self.answer_with_values(gate, id, answer, choice, automatic, Vec::new())
    }

    pub fn answer_with_values(
        &self,
        gate: OwnerGate,
        id: u64,
        answer: CardAnswer,
        choice: Option<usize>,
        automatic: bool,
        values: Vec<crate::vault::SecretValue>,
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
        if automatic
            && (answer != CardAnswer::Allow
                || !pending.auto_start()
                || choice != pending.default_choice()
                || state.ran_automatically(&pending))
        {
            return Err(QuestionError::NotOffered);
        }
        if (answer == CardAnswer::Allow && pending.resolve_choice(choice).is_none())
            || (answer == CardAnswer::Deny && choice.is_some())
        {
            return Err(QuestionError::InvalidInput);
        }
        if pending.local.as_ref().is_some_and(local::Target::read_only)
            || (answer == CardAnswer::Allow && !pending.can_allow())
            || !pending.local.as_ref().map_or_else(
                || values.is_empty(),
                |target| target.accepts_values(&values, answer == CardAnswer::Allow),
            )
        {
            return Err(QuestionError::NotOffered);
        }
        if state
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.view.state == "checking")
            || (answer == CardAnswer::Allow
                && (panel.prompt.busy() || state.run_checks.as_ref().is_some_and(RunChecks::busy)))
        {
            return Err(QuestionError::Busy);
        }
        if automatic {
            pending.auto_started.store(true, Ordering::Relaxed);
            if let Some((asker, digest)) = pending
                .local
                .as_ref()
                .and_then(local::Target::automatic_run)
            {
                state
                    .automatic_runs
                    .insert((asker.to_owned(), digest.to_owned()));
            }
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
            automatic,
            preempted: false,
        });
        drop(state);
        let desk = self.clone();
        let work = AnswerWork {
            id,
            attempt,
            answer,
            choice,
            automatic,
            values,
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

    /// Claim the active card check when the owner acts on it.
    pub fn mark_engaged(&self, prompt: &OwnerPrompt, id: &str, passphrase: bool) -> bool {
        let mut state = self.state();
        let panel = self.fake.then(|| state.panel.clone()).flatten();
        let prompt = panel.as_ref().map_or(prompt, |panel| &panel.prompt);
        let Some(attempt) = state
            .attempt
            .as_mut()
            .filter(|attempt| attempt.view.state == "checking")
        else {
            return false;
        };
        if !prompt.mark_engaged(id, attempt.view.id, &["card"], passphrase) {
            return false;
        }
        attempt.automatic = false;
        true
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
            active.view.id == attempt
                && !active.preempted
                && (active.passphrases < 3 || prompt.busy())
        })
    }
}

impl Pending {
    pub(super) fn showing(&self) -> bool {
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
            values,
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
                let active_desk = desk.clone();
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
                        pending.showing() && active_desk.can_prompt(attempt, &active_prompt)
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
                        if let Some(active) = desk
                            .state()
                            .attempt
                            .as_mut()
                            .filter(|a| a.view.id == attempt)
                        {
                            active.automatic = false;
                        }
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
        let seed = proof.as_mut().and_then(OwnerProof::take_window_seed);
        if let Some(target) = &self.local {
            let action = self
                .resolve_choice(choice)
                .map_or(&self.card.action, |(_, action)| action);
            target.apply_answer(action, self.epoch, proof, values)?;
            if let Some(seed) = seed {
                seed.apply();
            }
            self.finish(CardEnd::Denied, None);
            Ok(())
        } else {
            if let Some(seed) = seed {
                seed.apply();
            }
            self.finish(proof.map_or(CardEnd::Denied, CardEnd::Passed), choice)
                .then_some(())
                .ok_or(no_longer_waiting)
        }
    }
}

fn action_origin(action: &OwnerAction) -> Option<&str> {
    match action {
        OwnerAction::FillLogin { origin, .. }
        | OwnerAction::FillCode { origin, .. }
        | OwnerAction::SaveLogin { origin, .. }
        | OwnerAction::UpdateLogin { origin, .. }
        | OwnerAction::CreateLogin { origin, .. } => Some(origin),
        OwnerAction::SignPasskey { origin, rp_id, .. }
        | OwnerAction::CreatePasskey { origin, rp_id, .. } => {
            Some(origin.as_deref().unwrap_or(rp_id))
        }
        _ => None,
    }
}

fn action_targets_fit(action: &OwnerAction) -> bool {
    use OwnerAction::*;
    let target = match action {
        FillLogin { login, .. } | FillSystemLogin { login, .. } => Some(login),
        UpdateLogin {
            login, username, ..
        } => {
            if !fits_display(login) {
                return false;
            }
            Some(username)
        }
        SaveLogin {
            title, username, ..
        }
        | CreateLogin {
            title, username, ..
        } => {
            if !fits_display(title) {
                return false;
            }
            Some(username)
        }
        FillCode { field, .. } | FillSystemCode { field, .. } => Some(field),
        _ => None,
    };
    target.is_none_or(|value| fits_display(value)) && action_origin(action).is_none_or(fits_display)
}

fn fits_display(value: &str) -> bool {
    value.chars().nth(MAX_DISPLAY_CHARS).is_none()
}

fn display(value: &str) -> String {
    let mut chars = value.chars();
    let text: String = chars.by_ref().take(MAX_DISPLAY_CHARS).collect();
    let mut text = crate::questions::access_request::display_text(&text);
    if chars.next().is_some() {
        text.push('…');
    }
    text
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

    /// The one-time answer to a run of another computer.
    fn once() -> local::RunAnswer {
        local::RunAnswer {
            choice: crate::questions::Choice::ApproveOnce,
            card: CardChoice {
                label: "Allow Once".into(),
                detail: String::new(),
                action: card().action,
            },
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
    fn facts_escape_forged_lines_and_warnings_stay_separate() {
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let spoof = "demo\nAction: Read\t\u{202e}\u{2028}host:443";
        let _ticket = desk.post(Card {
            source: "browser",
            title: spoof.into(),
            facts: vec![
                spoof.into(),
                crate::host::browser::REMOTE_CONTROL_NOTE.into(),
            ],
            ..card()
        });
        let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
        let card = &snapshot["questions"][0];
        let literal = r"demo\u{a}Action: Read\u{9}\u{202e}\u{2028}host:443";
        assert_eq!(card["facts"][0], literal);
        assert_eq!(card["title"], literal);
        assert_eq!(card["facts"].as_array().unwrap().len(), 1);
        assert_eq!(card["warnings"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn each_interruption_of_one_run_has_its_own_generation() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../docs/contracts/mac-core-v1/fixtures/cards.json"
        ))
        .unwrap();
        let expected = &fixture["interrupted"]["reply"]["result"];
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let _ticket = desk.post(Card {
            source: "browser",
            title: "Fill a login".into(),
            facts: vec!["Account: owner@example.test".into()],
            action: OwnerAction::FillLogin {
                item_id: 1,
                login: "Login".into(),
                origin: "https://example.test".into(),
            },
            ..card()
        });
        let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
        assert!(snapshot["interrupted_run"].is_null());
        assert!(snapshot["interruption"].is_null());

        // Card C1 ends and C2 arrives between two reads: the run is the same, the generation is not.
        desk.state().interrupt(7);
        let first = serde_json::to_value(desk.snapshot()).unwrap();
        desk.state().interrupt(7);
        let mut second = serde_json::to_value(desk.snapshot()).unwrap();
        assert_eq!(first["interrupted_run"], 7);
        assert_eq!(second["interrupted_run"], 7);
        assert_ne!(first["interruption"], second["interruption"]);

        // The shape matches the shared contract fixture.
        second["questions"][0]["id"] = expected["questions"][0]["id"].clone();
        second["questions"][0]["seconds_left"] = expected["questions"][0]["seconds_left"].clone();
        assert_eq!(&second, expected);
    }

    #[test]
    fn fact_limits_refuse_overflow_and_require_a_click_for_long_lists() {
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        for count in [8, 9, MAX_FACTS, MAX_FACTS + 1] {
            let mut ticket = desk.post(Card {
                facts: (0..count).map(|i| format!("Target {i}")).collect(),
                ..card()
            });
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            let cards = snapshot["questions"].as_array().unwrap();
            if count > MAX_FACTS {
                assert!(matches!(ticket.try_take(), Some(CardEnd::Denied)));
                assert!(cards.is_empty());
            } else {
                assert_eq!(cards[0]["facts"].as_array().unwrap().len(), count);
                assert_eq!(cards[0]["auto_start"], count == 8);
                assert_eq!(cards[0]["can_allow"], true);
            }
        }
    }

    #[test]
    fn cut_targets_cannot_receive_an_allow_proof() {
        let (desk, fake) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let long = "x".repeat(MAX_DISPLAY_CHARS + 1);
        for case in ["account fact", "choice", "origin"] {
            let mut card = card();
            let mut choice = None;
            match case {
                "account fact" => card.facts = vec![format!("Account: {long}")],
                "choice" => {
                    choice = Some(CardChoice {
                        label: "Account".into(),
                        detail: long.clone(),
                        action: card.action.clone(),
                    });
                }
                "origin" => {
                    card.action = OwnerAction::FillLogin {
                        item_id: 1,
                        login: "Account".into(),
                        origin: format!("https://{long}.example.test"),
                    };
                }
                _ => unreachable!(),
            }
            let mut ticket = if let Some(choice) = choice {
                desk.post_choice(card.clone(), vec![choice])
            } else {
                desk.post(card.clone())
            };
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            assert_eq!(snapshot["questions"][0]["can_allow"], false, "{case}");
            assert_eq!(snapshot["questions"][0]["auto_start"], false, "{case}");
            assert!(!fake.pending().unwrap().finish(proof(&card)), "{case}");
            assert!(fake.pending().unwrap().finish(CardEnd::Denied));
            assert!(matches!(ticket.try_take(), Some(CardEnd::Denied)));
        }
    }

    #[test]
    fn only_an_eligible_remote_run_card_starts_by_itself() {
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        for (case, answers, automatic, expected) in [
            ("eligible run", vec![once()], true, true),
            ("not eligible", vec![once()], false, false),
            ("no Allow", Vec::new(), true, false),
        ] {
            let card = card();
            let pending = desk.state().insert(Pending {
                card,
                choices: Vec::new(),
                local: Some(local::Target::Remote {
                    source: crate::questions::worker::AnswerSource::gone(),
                    id: 7,
                    qid: "qid".into(),
                    digest: "digest".into(),
                    device: "Mac mini".into(),
                    kind: local::RemoteKind::Run(answers),
                    automatic,
                }),
                content: CardContent::default(),
                auto_started: AtomicBool::new(false),
                epoch: EPOCH,
                status: Mutex::new(Status::Waiting),
            });
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            assert_eq!(snapshot["questions"][0]["auto_start"], expected, "{case}");
            assert!(pending.finish(CardEnd::Denied, None), "{case}");
        }
    }

    #[test]
    fn an_access_request_starts_with_allow_once_and_never_with_a_longer_answer() {
        use crate::questions::access_request::Choice;
        let action = |choice| OwnerAction::AnswerRemoteAccess {
            qid: "qid".into(),
            digest: "digest".into(),
            asker: "Mac mini".into(),
            choice,
        };
        let durations = [
            Choice::AllowOnce,
            Choice::UntilLock,
            Choice::Today,
            Choice::For24Hours,
            Choice::Always,
        ];
        for (case, offered, hosts, expected) in [
            ("durations", &durations[..], 4, true),
            ("folded destinations", &durations[..], 5, false),
            ("no one-time answer", &durations[1..], 1, false),
            ("cannot allow", &[][..], 1, false),
        ] {
            let (desk, _) = CardDesk::fake();
            let prompt = Arc::new(OwnerPrompt::new(Some(
                |_: super::super::owner_prompt::OwnerPromptEvent<'_>| {},
            )));
            desk.attach_test_prompt(EPOCH, prompt, Arc::new(|_| {}));
            let target = local::Target::Remote {
                source: crate::questions::worker::AnswerSource::gone(),
                id: 7,
                qid: "qid".into(),
                digest: "digest".into(),
                device: "Mac mini".into(),
                kind: local::RemoteKind::Access(
                    offered.to_vec(),
                    crate::questions::worker::RemoteAccessAnswerState::Open,
                ),
                automatic: false,
            };
            let choices = target.choices();
            desk.state().insert(Pending {
                card: Card {
                    source: "access",
                    action: action(Choice::AllowOnce),
                    fresh: true,
                    ..card()
                },
                choices,
                local: Some(target),
                content: CardContent {
                    request: Some(RequestView {
                        hosts: (0..hosts).map(|n| format!("h{n}.example.test")).collect(),
                        limited_to_hosts: Some(true),
                        ..RequestView::default()
                    }),
                    ..CardContent::default()
                },
                auto_started: AtomicBool::new(false),
                epoch: EPOCH,
                status: Mutex::new(Status::Waiting),
            });
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            let shown = &snapshot["questions"][0];
            assert_eq!(shown["auto_start"], expected, "{case}");
            let id = shown["id"].as_u64().unwrap();
            let gate = || OwnerGate::new(Arc::new(Mutex::new(None)), None);
            // A longer answer always needs a click.
            for choice in [None, Some(1), Some(4)] {
                assert_eq!(
                    desk.answer_with_choice(gate(), id, CardAnswer::Allow, choice, true),
                    Err(crate::host::questions::QuestionError::NotOffered),
                    "{case} {choice:?}"
                );
            }
            if expected {
                assert_eq!(shown["default_choice"], 0, "{case}");
                assert!(
                    desk.answer_with_choice(gate(), id, CardAnswer::Allow, Some(0), true)
                        .is_ok(),
                    "{case}"
                );
            }
        }
    }

    /// A run of another computer with several answers: Allow and the automatic check mean once,
    /// and a label or a lasting answer needs a click of its own.
    #[test]
    fn a_remote_run_with_several_answers_starts_only_with_allow_once() {
        use crate::broker::approvals::PendingRun;
        use crate::questions::Choice as RunChoice;
        let run = PendingRun {
            id: 7,
            agent: "Synthetic agent".into(),
            command: vec!["true".into()],
            cwd: "/tmp/shop".into(),
            env_names: Vec::new(),
            purpose: String::new(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: Default::default(),
        };
        let answer = |choice, label: &str, action| local::RunAnswer {
            choice,
            card: CardChoice {
                label: label.into(),
                detail: String::new(),
                action: OwnerAction::AnswerRemoteQuestion {
                    qid: "qid".into(),
                    asker: "Mac mini".into(),
                    answer: Box::new(action),
                },
            },
        };
        let (desk, _) = CardDesk::fake();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            |_: super::super::owner_prompt::OwnerPromptEvent<'_>| {},
        )));
        desk.attach_test_prompt(EPOCH, prompt, Arc::new(|_| {}));
        let answers = vec![
            answer(
                RunChoice::ApproveOnce,
                "Allow Once",
                OwnerAction::ApproveRun(run.clone()),
            ),
            answer(
                RunChoice::ApproveAsDevelopment,
                "As Development",
                OwnerAction::ClassifyRemoteRun {
                    run,
                    environment: crate::vault::Environment::Development,
                },
            ),
        ];
        let action = answers[0].card.action.clone();
        let target = local::Target::Remote {
            source: crate::questions::worker::AnswerSource::gone(),
            id: 7,
            qid: "qid".into(),
            digest: "digest".into(),
            device: "Mac mini".into(),
            kind: local::RemoteKind::Run(answers),
            automatic: true,
        };
        desk.state().insert(Pending {
            card: Card {
                source: "remote",
                action,
                fresh: true,
                ..card()
            },
            choices: target.choices(),
            local: Some(target),
            content: CardContent::default(),
            auto_started: AtomicBool::new(false),
            epoch: EPOCH,
            status: Mutex::new(Status::Waiting),
        });
        let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
        let shown = &snapshot["questions"][0];
        assert_eq!(shown["choices"].as_array().unwrap().len(), 2);
        assert_eq!(shown["default_choice"], 0);
        assert_eq!(shown["auto_start"], true);
        let id = shown["id"].as_u64().unwrap();
        let allow = |choice, automatic| {
            let gate = OwnerGate::new(Arc::new(Mutex::new(None)), None);
            desk.answer_with_choice(gate, id, CardAnswer::Allow, choice, automatic)
        };
        use crate::host::questions::QuestionError;
        assert_eq!(allow(Some(1), true), Err(QuestionError::NotOffered));
        assert_eq!(allow(None, false), Err(QuestionError::InvalidInput));
        assert_eq!(allow(Some(2), false), Err(QuestionError::InvalidInput));
        assert!(allow(Some(0), true).is_ok());
    }

    #[test]
    fn a_remote_run_starts_by_itself_once_also_under_a_new_qid() {
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        desk.state()
            .automatic_runs
            .insert(("Mac mini".into(), "digest".into()));
        for (qid, digest, expected) in [("second", "digest", false), ("third", "other", true)] {
            let pending = desk.state().insert(Pending {
                card: card(),
                choices: Vec::new(),
                local: Some(local::Target::Remote {
                    source: crate::questions::worker::AnswerSource::gone(),
                    id: 7,
                    qid: qid.into(),
                    digest: digest.into(),
                    device: "Mac mini".into(),
                    kind: local::RemoteKind::Run(vec![once()]),
                    automatic: true,
                }),
                content: CardContent::default(),
                auto_started: AtomicBool::new(false),
                epoch: EPOCH,
                status: Mutex::new(Status::Waiting),
            });
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            assert_eq!(snapshot["questions"][0]["auto_start"], expected, "{qid}");
            assert!(pending.finish(CardEnd::Denied, None), "{qid}");
        }
        // A lock or a new vault session forgets the runs.
        desk.set_epoch(None);
        assert!(desk.state().automatic_runs.is_empty());
    }

    #[test]
    fn a_browser_card_ends_the_automatic_check_of_a_remote_card() {
        for automatic in [true, false] {
            let (desk, _) = CardDesk::fake();
            // A panel is attached, as in the app: a desk without one refuses a second card.
            let prompt = Arc::new(OwnerPrompt::new(Some(
                |_: super::super::owner_prompt::OwnerPromptEvent<'_>| {},
            )));
            desk.attach_test_prompt(EPOCH, prompt, Arc::new(|_| {}));
            let remote = desk.state().insert(Pending {
                card: card(),
                choices: Vec::new(),
                local: Some(local::Target::Remote {
                    source: crate::questions::worker::AnswerSource::gone(),
                    id: 7,
                    qid: "qid".into(),
                    digest: "digest".into(),
                    device: "Mac mini".into(),
                    kind: local::RemoteKind::Run(vec![once()]),
                    automatic: true,
                }),
                content: CardContent::default(),
                auto_started: AtomicBool::new(true),
                epoch: EPOCH,
                status: Mutex::new(Status::Waiting),
            });
            let remote_id = BASE + 1;
            // The automatic check of the remote card waits for a touch; a click on Allow
            // makes it the owner's.
            desk.state().attempt = Some(Attempt {
                view: AttemptView {
                    id: BASE + 1,
                    question: remote_id,
                    answer: "once",
                    state: "checking",
                    message: None,
                },
                passphrases: 0,
                automatic,
                preempted: false,
            });
            let _ticket = desk.post(Card {
                source: "browser",
                title: "Fill a login".into(),
                facts: vec!["Account: owner@example.test".into()],
                action: OwnerAction::FillLogin {
                    item_id: 1,
                    login: "Login".into(),
                    origin: "https://example.test".into(),
                },
                ..card()
            });
            let preempted = desk.state().attempt.as_ref().unwrap().preempted;
            assert_eq!(preempted, automatic, "automatic: {automatic}");
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            let browser = snapshot["questions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|card| card["source"] == "browser")
                .unwrap();
            if automatic {
                assert_eq!(snapshot["interrupted_run"], remote_id);
                assert_eq!(browser["priority"], true);
            } else {
                assert!(snapshot["interrupted_run"].is_null());
                assert_eq!(browser["priority"], false);
            }
            assert!(remote.finish(CardEnd::Denied, None));
        }
    }

    #[test]
    fn a_whole_long_remote_command_can_receive_an_allow_proof() {
        let (desk, _) = CardDesk::fake();
        desk.set_epoch(Some(EPOCH));
        let long = "x".repeat(MAX_DISPLAY_CHARS + 1);
        let command = RequestView {
            command: Some(escaped_command(&[long.clone(), "last".into()])),
            ..RequestView::default()
        };
        let row = CardRow::new("Credential", long.clone(), RowKind::Target);
        for (case, request, rows, allowed) in [
            ("command", Some(command), Vec::new(), true),
            ("target", None, vec![row], false),
        ] {
            let card = card();
            let pending = desk.state().insert(Pending {
                card: card.clone(),
                choices: Vec::new(),
                local: None,
                content: CardContent {
                    request,
                    rows,
                    ..CardContent::default()
                },
                auto_started: AtomicBool::new(false),
                epoch: EPOCH,
                status: Mutex::new(Status::Waiting),
            });
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            let shown = &snapshot["questions"][0];
            assert_eq!(shown["can_allow"], allowed, "{case}");
            if allowed {
                assert_eq!(shown["request"]["command"], format!("{long} last"));
            }
            assert_eq!(pending.finish(proof(&card), None), allowed, "{case}");
            if !allowed {
                assert!(pending.finish(CardEnd::Denied, None), "{case}");
            }
        }
    }

    #[test]
    fn a_panicking_reader_releases_its_refresh_slot() {
        let (desk, _) = CardDesk::fake();
        let read = Instant::now();
        {
            let mut state = desk.state();
            state.local_read = Some(read);
            state.local_read_pending = true;
        }
        let guard = LocalRead {
            desk: desk.clone(),
            read,
        };
        assert!(
            thread::spawn(move || {
                let _guard = guard;
                panic!("synthetic reader panic");
            })
            .join()
            .is_err()
        );
        assert!(!desk.state().local_read_pending);
    }

    #[test]
    fn touch_id_on_a_service_card_seeds_the_owner_window_for_the_next_click() {
        use crate::broker::approvals::owner_window::{OwnerFrequency, OwnerWindow};
        use crate::vault::Vault;
        use std::sync::mpsc;

        let dir = tempfile::tempdir().unwrap();
        let passphrase = "Synthetic owner window test passphrase";
        let mut vault = Vault::create(&dir.path().join("card.apassy"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        let epoch = vault.epoch();
        let window = OwnerWindow::default();
        window.configure(OwnerFrequency::FiveMinutes);
        window.observe(true);
        let gate =
            OwnerGate::new(Arc::new(Mutex::new(Some(vault))), None).with_window(window.clone());
        let (send, receive) = mpsc::channel();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            move |event: super::super::owner_prompt::OwnerPromptEvent<'_>| {
                send.send(serde_json::to_value(event).unwrap()).unwrap();
            },
        )));
        let (desk, _) = CardDesk::fake();
        desk.attach_test_prompt(epoch, Arc::clone(&prompt), Arc::new(|_| {}));
        let first = Card {
            source: "browser",
            action: OwnerAction::FillLogin {
                item_id: 7,
                login: "Test login".into(),
                origin: "https://example.test".into(),
            },
            fresh: false,
            ..card()
        };
        let mut ticket = desk.post(first.clone());
        assert!(!window.covers(epoch));
        let id = desk.snapshot().questions[0].id;
        desk.answer_with_choice(gate.clone(), id, CardAnswer::Allow, None, true)
            .unwrap();
        let check = receive.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(check["method"], "touch_id");
        assert!(prompt.finish(check["check_id"].as_str().unwrap(), PromptOutcome::Passed));
        let wait_for = |ticket: &mut CardTicket| {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(end) = ticket.try_take() {
                    return end;
                }
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(5));
            }
        };
        assert!(matches!(wait_for(&mut ticket), CardEnd::Passed(_)));
        assert!(window.covers(epoch));
        let mut ticket = desk.post(first);
        let id = desk.snapshot().questions[0].id;
        while desk
            .state()
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.view.state == "checking")
        {
            thread::yield_now();
        }
        desk.answer(gate, id, CardAnswer::Allow).unwrap();
        assert!(matches!(wait_for(&mut ticket), CardEnd::Passed(_)));
        assert!(receive.try_recv().is_err());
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
                        values: Vec::new(),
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
                    values: Vec::new(),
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
