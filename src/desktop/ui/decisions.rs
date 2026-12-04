//! Decisions (ADR 0026 §2, ADR 0025 §3): what waits for the owner.
//!
//! The list has three sections, each only when it has a row:
//!
//! - **Waiting**: the questions that wait, with the agent, the credential, the project, a
//!   red dot for production, and the time left of the 5-minute wait.
//! - **Requests**: the open credential requests of agents (ADR 0025 §6).
//! - **Suggestions**: the open corrections from the use log (ADR 0025 §5).
//!
//! The line under the title counts the owner interactions and the automatic decisions of
//! the week (ADR 0025 §1), of this Mac and of the feeds of the other Macs in the device
//! scope. The scope bar under it chooses the devices and the project. When macOS cannot
//! show a notification, one small line at the bottom of the list says so, once for the
//! place, not in each detail.
//!
//! With nothing waiting, the list says so in one line and shows the recent decisions of
//! the vault, and the detail shows the week ([`super::decisions_activity`]).
//!
//! Each row and each header has the round avatar of the agent ([`kit::avatar`]); a
//! suggestion has the tile of its credential.
//!
//! The detail of a question has its facts, its command, why the owner is asked, and a bar
//! at the bottom: Deny, Allow Once, and the remembered answer that the question offers
//! ([`QuestionInfo::valid_answers`]). The "⋯" menu makes the agent stricter. Each answer
//! that gives authority passes the owner check; a stricter answer needs none.
//!
//! The detail of a request says what the agent asks for, why, where the owner gets it
//! (the domain as plain text: Apassy opens no link that an agent wrote), and where it is
//! saved. The owner pastes the key in a masked field and sees what Apassy found, as in
//! New Credential. Save adds the item with the origin of the request and needs no owner
//! check: a new item moves no authority. Not Now dismisses the request. The paste is
//! erased after each answer, on another selection, and on lock, and no value shows. A
//! request whose agent named its fields (ADR 0049) has one input for each field instead,
//! and a request of another Mac of the vault waits here too
//! ([`super::decisions_credential`]).
//!
//! The detail of a suggestion has its question, the facts of the use log, and Ignore and
//! the two choices. An answer that leaves the credential at an environment other than
//! production passes the owner check; production and a project need none.
//!
//! After each answer, the next decision is selected.
//!
//! With "Send questions through the relay" on, a question that another device answered
//! leaves the list, and the detail says "Answered on DEVICE" for a few minutes
//! ([`answered_lines`]). A question that stays on this Mac says why.
//!
//! The Bouncer section (implementation-plan-bouncer-section §6, mockup frames 5, 5b, 9c,
//! 10a): a connect request of a remote agent waits first ("<name> wants to connect", its
//! code, Deny and Allow with Touch ID); a run of a remote agent has its own card with
//! "Not verified" on the request and only Deny and Allow Once; History under Waiting has
//! the runs of this Mac and of the other Macs from the Bouncer cache (never a vault read
//! per frame), with All / Asked You / Automatic / Denied and one agent
//! ([`super::decisions_bouncer`]). The scope bar is the bar of the Bouncer pages.
//!
//! The questions of the other Macs of the vault (relay-questions-v1 section 13) wait in
//! the same section, "from MAC", after the questions of this Mac. They have the same
//! detail and bar. An answer that gives authority passes the owner check on this Mac for
//! `OwnerAction::AnswerRemoteQuestion`; a stricter one needs none. This Mac signs the
//! answer with its relay key and sends it on a thread of its own; the asking Mac checks
//! it and decides. The question shows "Sent. The Mac checks it; …" until it settles: the
//! protocol has no receipts yet, so a refused answer shows as a run that does not go on.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{
    self, Align, Frame, Label, Layout, Margin, Pos2, Rect, RichText, Sense, TextEdit, Vec2,
    WidgetInfo, WidgetType,
};
use serde_json::Value;

use super::bouncer::ConnectLine;
use super::columns::{self, Group};
use super::decisions_bouncer::{
    self as cards, CardAnswer, DecisionRow, HistoryAction, HistoryView, Mark, decision_row,
    timer_text,
};
use super::folders::FolderTree;
use super::kit::{self, Font, Icon, Style, Tone};
use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{
    AnswerKind, ApprovalQueue, CheckMethod, EvaluationOffer, LocalWindowSource, PendingRun,
    QuestionInfo, QuestionItem, StricterAnswer, shown_path,
};
use crate::contracts::CredentialKind;
use crate::desktop::owner_check::{OwnerRequest, QuestionTarget, Task, TaskPoll, WindowQuestion};
use crate::desktop::owner_store::{OwnerSession, OwnerSummary};
use crate::desktop::{BrokerState, DesktopApp};
use crate::questions::{
    AnswerError, AnswerReceipt, Choice, RemoteEnvironment, RemoteQuestion, remote_owner_action,
};
use crate::vault::Environment;
use crate::vault::agent_items::{
    Correction, CorrectionAnswer, CorrectionKind, CredentialRequest, RAISED_FROM_FACT,
};
use crate::vault::bouncer_scopes::EvaluationConfirmation;
use crate::vault::detect::{self, Detected};

/// The longest project name in a button. A longer name ends with "…".
const SHORT_PROJECT: usize = 28;
/// The longest folder path in the facts.
const SHOWN_PATH: usize = 80;
/// The salt of the paste field of a request.
pub(super) const REQUEST_FIELD: &str = "decision-request";
/// The note when the paste of a request has no credential.
const NOTHING_FOUND: &str = "Apassy found no credential in the text. Paste the secret, a KEY=value line, or a URL with a password.";

/// One decision of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    LegacyAccess(u64),
    Access(u64),
    /// A waiting question, by run ID.
    Run(u64),
    /// An open credential request, by request ID.
    Request(u64),
    /// An open correction, by correction ID.
    Suggestion(u64),
    /// A question of another Mac of the vault, by its number in the questions waiter.
    Remote(u64),
    /// A credential request of another Mac of the vault, by its number in the questions
    /// waiter (ADR 0049).
    RemoteCredential(u64),
    /// A connect request of a remote agent, by the stamp of its id ([`connect_key`]).
    Connect(u64),
}

/// The key of a connect request: a stamp of its id, so that [`Key`] stays `Copy`.
pub(super) fn connect_key(id: &str) -> u64 {
    super::bouncer::stamp(("connect", id))
}

/// The answers of this Mac to questions of other Macs, while the relay takes them: the
/// name of the asking Mac, and the answer of the relay.
#[derive(Default)]
struct Sending {
    tasks: Vec<Task<(String, Result<AnswerReceipt, AnswerError>)>>,
    repaint: Option<egui::Context>,
}

impl std::fmt::Debug for Sending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sending")
            .field("tasks", &self.tasks.len())
            .finish_non_exhaustive()
    }
}

/// The paste of a request. It is a secret: Debug shows no value, and a drop erases it.
/// A lock resets the state of the view, so it erases the paste too.
#[derive(Default)]
struct Paste(String);

impl Paste {
    fn erase(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Paste {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Paste(..)")
    }
}

impl Drop for Paste {
    fn drop(&mut self) {
        self.erase();
    }
}

/// The state of the view.
#[derive(Debug, Default)]
pub(crate) struct State {
    /// The selected decision.
    selected: Option<Key>,
    /// The question that the small window showed in the main window, where a platform
    /// has no second window: once per question.
    floating_fallback: Option<Key>,
    /// Notification navigation never substitutes a newer request.
    routed: bool,
    /// The run of History that the detail shows, read-only, by its key
    /// ([`super::bouncer::LogEvent::key`]).
    past: Option<u64>,
    /// Its place in the list in the last frame. When it goes (an answer, a time-out), the
    /// decision that takes its place is selected.
    index: usize,
    /// "Disconnect AGENT…" waits for its confirmation: the question and the agent name.
    disconnect: Option<(Key, String)>,
    /// The request of the paste and its folder: the request ID and the folder UUID
    /// (`None`: the top level).
    form: Option<(u64, Option<String>)>,
    /// The paste of the selected request.
    paste: Paste,
    /// The values of the fields of the selected request (ADR 0049).
    pub(crate) fields: super::decisions_credential::Form,
    /// The answers to questions of other Macs that go to the relay now.
    sending: Sending,
    /// An immutable offer snapshot with only the owner's classification edits.
    evaluation: Option<EvaluationDraft>,
    /// The past decision whose "Details" are open, by its key (ADR 0046).
    past_details: Option<u64>,
    /// The screenshot tour draws the floating question window inside the main window.
    tour_window: bool,
    /// The detail of the past decision that shows, read once per key (ADR 0046).
    past_detail: Option<(
        super::decisions_past::CacheKey,
        Option<super::decisions_past::Past>,
    )>,
    /// "Also on: …" of the question that shows, read once per question (FLOW-20).
    also_on: Option<(Key, Option<String>)>,
    /// The questions of the floating window whose owner check started by itself, or
    /// that the owner answered there: the check never starts by itself again for them
    /// (ADR 0030, amendment 2026-12-02). Only questions that still wait stay here. The
    /// app keeps them in memory: a restart or a new vault session forgets them.
    started: std::collections::HashSet<Attempt>,
    /// The order in which the floating window first saw each question that waits.
    arrivals: Arrivals,
}

/// A question as the window remembers that its check began: a run of this computer by
/// its number, a question of another computer by the asking computer and the digest of
/// its run, so that the same run posted again under a new relay `qid` is the same
/// question.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Attempt {
    Run(u64),
    Remote { asker: String, digest: String },
}

/// The order in which the floating window first saw each question that waits (ADR 0030,
/// amendment 2026-12-02). The window shows the oldest first, and a question keeps its
/// place while it waits: a question of another computer, whose time left counts in whole
/// seconds, never swaps places with one of this computer.
#[derive(Debug, Default)]
struct Arrivals {
    seen: std::collections::HashMap<Key, u64>,
    next: u64,
}

impl Arrivals {
    /// Number the questions not seen before, the least time left first, and forget the
    /// ones that went.
    fn note(&mut self, waiting: &[Waiting], remote: &[RemoteWaiting]) {
        let mut new: Vec<((Duration, u8, u64), Key)> = waiting
            .iter()
            .map(|waiting| ((waiting.left, 0, waiting.run.id), Key::Run(waiting.run.id)))
            .chain(remote.iter().map(|remote| {
                (
                    (remote.left, 1, remote.question.id),
                    Key::Remote(remote.question.id),
                )
            }))
            .filter(|(_, key)| !self.seen.contains_key(key))
            .collect();
        new.sort_by_key(|(order, _)| *order);
        for (_, key) in new {
            self.seen.insert(key, self.next);
            self.next += 1;
        }
        self.seen.retain(|key, _| match key {
            Key::Run(id) => waiting.iter().any(|waiting| waiting.run.id == *id),
            Key::Remote(id) => remote.iter().any(|remote| remote.question.id == *id),
            _ => false,
        });
    }

    /// The place of `key`; a question not seen yet comes after every other one.
    fn order(&self, key: Key) -> u64 {
        self.seen.get(&key).copied().unwrap_or(u64::MAX)
    }
}

impl State {
    pub(crate) fn forget_evaluation(&mut self) {
        self.evaluation = None;
    }
}

#[derive(Debug)]
struct EvaluationDraft {
    run_id: u64,
    offer: EvaluationOffer,
    #[cfg(test)]
    confirmations: Vec<EvaluationConfirmation>,
}

impl EvaluationDraft {
    fn new(run_id: u64, offer: EvaluationOffer) -> Self {
        Self {
            run_id,
            #[cfg(test)]
            confirmations: offer
                .items
                .iter()
                .map(|item| item.confirmation.clone())
                .collect(),
            offer,
        }
    }
}

/// What waits for the owner, in the order of the list.
pub(crate) struct Open {
    /// The connect requests of remote agents, first.
    pub(crate) connects: Vec<ConnectLine>,
    pub(crate) legacy_access: Vec<crate::vault::AccessRequest>,
    pub(crate) access: Vec<crate::vault::access_once::AccessRecord>,
    pub(crate) waiting: Vec<Waiting>,
    /// The questions of other Macs, after the questions of this Mac.
    pub(crate) remote: Vec<RemoteWaiting>,
    pub(crate) requests: Vec<CredentialRequest>,
    /// The credential requests of other Macs, after the requests of this Mac (ADR 0049).
    pub(crate) remote_credentials: Vec<crate::questions::RemoteCredential>,
    pub(crate) suggestions: Vec<(Correction, OwnerSummary)>,
}

impl Open {
    fn keys(&self) -> Vec<Key> {
        self.connects
            .iter()
            .map(|connect| Key::Connect(connect_key(&connect.id)))
            .chain(self.waiting.iter().map(|waiting| Key::Run(waiting.run.id)))
            .chain(
                self.remote
                    .iter()
                    .map(|remote| Key::Remote(remote.question.id)),
            )
            .chain(self.access.iter().map(|r| Key::Access(r.id)))
            .chain(self.legacy_access.iter().map(|r| Key::LegacyAccess(r.id)))
            .chain(self.requests.iter().map(|request| Key::Request(request.id)))
            .chain(
                self.remote_credentials
                    .iter()
                    .map(|request| Key::RemoteCredential(request.id)),
            )
            .chain(
                self.suggestions
                    .iter()
                    .map(|(correction, _)| Key::Suggestion(correction.id)),
            )
            .collect()
    }
}

/// An answer to a credential request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestAnswer {
    /// Save the paste for the request.
    Save,
    /// Dismiss the request.
    NotNow,
}

/// An answer to a suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SuggestionAnswer {
    Ignore,
    /// Accept the proposal (a project).
    Accept,
    /// The credential is in this environment: the proposal or the other choice.
    Environment(Environment),
}

/// One question that waits, with the time left of its wait.
#[derive(Debug, Clone)]
pub(crate) struct Waiting {
    pub(crate) run: PendingRun,
    pub(crate) left: Duration,
}

/// One question of another Mac, with the time left until it ends on the relay.
#[derive(Debug, Clone)]
pub(crate) struct RemoteWaiting {
    pub(crate) question: RemoteQuestion,
    pub(crate) left: Duration,
}

impl RemoteWaiting {
    fn run(&self) -> &PendingRun {
        &self.question.question.run
    }
}

/// The remembered answer that the bottom bar offers as its main button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Primary {
    /// "Allow ACTION in PROJECT".
    InProject(ActionKind),
    /// "Allow production: ACTION in PROJECT".
    Production(ActionKind),
    /// "Development" (and "Production") for a credential that is production only by
    /// default.
    Correct,
}

/// The answer of Dismiss: with the comment of the field when it holds one.
pub(crate) fn dismiss_answer(comment: &str) -> Answer {
    if comment.trim().is_empty() {
        Answer::Deny
    } else {
        Answer::DenyWithComment(comment.to_owned())
    }
}

/// An answer of the owner on the card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answer {
    Deny,
    DenyWithComment(String),
    Once,
    /// Allow this run once and separately authorize later model evaluation.
    #[allow(dead_code)]
    // Retained for existing owner evaluation requests; the prompt offers run answers.
    Evaluate {
        offer: EvaluationOffer,
        confirmations: Vec<EvaluationConfirmation>,
    },
    InProject(ActionKind),
    Production(ActionKind),
    /// Mark the credential as development: the owner check first.
    Development {
        item_id: u64,
        name: String,
    },
    /// Mark the credential as production: stricter, no check.
    MarkProduction {
        item_id: u64,
        name: String,
    },
    Never,
    AlwaysAsk,
    Disconnect,
    /// "Allow This Program": allow the capture and keep its program (owner decision D2).
    Program,
}

// ---- Pure parts, for the tests. ----

/// The question offers "Allow This Program" next to "Allow Once".
pub(crate) fn offers_program(question: &QuestionInfo) -> bool {
    question.valid_answers.contains(&AnswerKind::AllowProgram)
}

/// The time left of a wait of `timeout` that started `age` ago.
#[cfg(test)]
pub(super) fn time_left(timeout: Duration, age: Duration) -> Duration {
    timeout.saturating_sub(age)
}

/// "4:52": minutes and seconds, rounded up, so a wait shows "0:00" only at its end.
pub(super) fn clock(left: Duration) -> String {
    let seconds = left.as_millis().div_ceil(1000);
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

/// The kind of action in a button: "Read", "Change", "Deploy", "Delete".
pub(crate) fn action_label(action: ActionKind) -> &'static str {
    match action {
        ActionKind::Read => "Read",
        ActionKind::Change => "Change",
        ActionKind::Deploy => "Deploy",
        ActionKind::Delete => "Delete",
    }
}

/// The main answer of a question from the answers that can take effect: production
/// first, then the project answer, then the correction of a default production value.
pub(crate) fn primary(question: &QuestionInfo) -> Option<Primary> {
    let offered =
        |wanted: fn(&AnswerKind) -> Option<Primary>| question.valid_answers.iter().find_map(wanted);
    let in_project = question.project.is_some();
    offered(|answer| match answer {
        AnswerKind::Production(action) => Some(Primary::Production(*action)),
        _ => None,
    })
    .filter(|_| in_project)
    .or_else(|| {
        offered(|answer| match answer {
            AnswerKind::InProject(action) => Some(Primary::InProject(*action)),
            _ => None,
        })
        .filter(|_| in_project)
    })
    .or_else(|| {
        offered(|answer| match answer {
            AnswerKind::CorrectEnvironment => Some(Primary::Correct),
            _ => None,
        })
        .filter(|_| question.classifiable_item().is_some())
    })
}

/// A project name for a button, at most [`SHORT_PROJECT`] characters.
fn short(text: &str) -> String {
    let mut cut: String = text.chars().take(SHORT_PROJECT).collect();
    if cut.len() < text.len() {
        cut.pop();
        cut.push('…');
    }
    cut
}

/// The label of the main button, or `None` when the question offers no remembered
/// answer.
pub(crate) fn primary_label(question: &QuestionInfo) -> Option<String> {
    let project = question
        .project
        .as_ref()
        .map(|project| short(&project.label));
    Some(match (primary(question)?, project) {
        (Primary::InProject(action), Some(project)) => {
            format!("Allow {} in {project}", action_label(action))
        }
        (Primary::Production(action), Some(project)) => {
            format!("Allow production: {} in {project}", action_label(action))
        }
        (Primary::Correct, _) => "Development".to_owned(),
        _ => return None,
    })
}

/// The decision to select: the selected one while it waits, else the one at its place,
/// else the last one.
pub(super) fn next_selection<T: Copy + PartialEq>(
    ids: &[T],
    selected: Option<T>,
    index: usize,
) -> Option<T> {
    if selected.is_some_and(|id| ids.contains(&id)) {
        return selected;
    }
    ids.get(index.min(ids.len().saturating_sub(1))).copied()
}

// A command as a shell would read it, as the Touch ID text of Allow once shows it too.
pub(crate) use crate::broker::approvals::shell_words;

/// The hosts that the command names, as the broker compares them.
pub(crate) fn command_hosts(command: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = crate::broker::shell_risk::command_hosts(command)
        .iter()
        .filter_map(|host| crate::vault::answers::normal_host(host))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// The credentials of a question: "Stripe live", "A and B", or "A and 2 more".
pub(crate) fn item_names(run: &PendingRun) -> String {
    let names: Vec<&str> = if run.question.items.is_empty() {
        run.env_names.iter().map(String::as_str).collect()
    } else {
        run.question
            .items
            .iter()
            .map(|item| item.name.as_str())
            .collect()
    };
    match names.as_slice() {
        [] => "a credential".to_owned(),
        [one] => (*one).to_owned(),
        [one, two] => format!("{one} and {two}"),
        [one, rest @ ..] => format!("{one} and {} more", rest.len()),
    }
}

/// The project of a question for the facts and the list.
pub(crate) fn project_text(run: &PendingRun) -> String {
    match (&run.question.project, run.cwd.is_empty()) {
        (Some(project), _) => project.label.clone(),
        (None, true) => "No project".to_owned(),
        (None, false) => format!("No project ({})", shown_path(&run.cwd, SHOWN_PATH)),
    }
}

pub(crate) fn production(run: &PendingRun) -> bool {
    run.question.production || run.question.items.iter().any(|item| item.production)
}

/// "Codex asks for a Stripe test key".
pub(crate) fn request_title(request: &CredentialRequest) -> String {
    format!("{} asks for a {}", request.agent_name, request.name)
}

/// The project of a request, or "No project".
pub(crate) fn request_project(request: &CredentialRequest) -> String {
    if request.project_label.is_empty() {
        "No project".to_owned()
    } else {
        request.project_label.clone()
    }
}

/// The domains of "where to get it", as the owner must read them: the hosts of the URLs
/// in the text (after user info such as `stripe.com@`), else the hosts of bare words such
/// as `dashboard.stripe.com/apikeys`. A host that is not plain ASCII is left out, so a
/// look-alike name never shows as a domain. Apassy shows them as text and opens no link
/// (ADR 0025 §6: an agent wrote the text).
pub(crate) fn where_domains(text: &str) -> Vec<String> {
    use crate::vault::providers::url_hosts;
    let mut hosts = url_hosts(text);
    if hosts.is_empty() {
        hosts = text
            .split_whitespace()
            .filter(|word| word.contains('.') && !word.contains("://"))
            .flat_map(|word| {
                let word = word.trim_matches(|c: char| ",;:()<>\"'`".contains(c));
                url_hosts(&format!("https://{word}"))
            })
            .filter(|host| {
                // A domain ends with a word of letters: "e.g." and "v1.2" are none.
                host.contains('.')
                    && host.rsplit('.').next().is_some_and(|tld| {
                        tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
                    })
            })
            .collect();
    }
    let mut unique: Vec<String> = Vec::new();
    for host in hosts {
        if !unique.contains(&host) {
            unique.push(host);
        }
    }
    unique
}

/// The name of an environment for a button: "Development".
fn environment_label(environment: Environment) -> &'static str {
    match environment {
        Environment::Production => "Production",
        Environment::Staging => "Staging",
        Environment::Development => "Development",
        Environment::Local => "Local",
    }
}

/// The environment before a raise to production, from the facts of a correction.
fn raised_from(correction: &Correction) -> Option<Environment> {
    correction
        .facts
        .get(RAISED_FROM_FACT)
        .and_then(Value::as_str)
        .and_then(|text| Environment::parse(text).ok())
}

/// The question of a suggestion: "Is OpenAI API a development key?" (a key, as in the
/// mockup; another kind is a credential) or "Limit Stripe key to acme-billing?".
pub(crate) fn suggestion_question(
    correction: &Correction,
    name: &str,
    kind: CredentialKind,
) -> String {
    let noun = match kind {
        CredentialKind::ApiKey | CredentialKind::SshKey => "key",
        CredentialKind::Database => "database",
        CredentialKind::Login | CredentialKind::Custom => "credential",
    };
    match correction.kind {
        CorrectionKind::Environment => {
            format!("Is {name} a {} {noun}?", correction.proposed)
        }
        CorrectionKind::Project => format!("Limit {name} to {}?", correction.proposed),
    }
}

/// The line under a suggestion in the list.
pub(crate) fn suggestion_subtitle(correction: &Correction) -> String {
    match correction.kind {
        CorrectionKind::Environment => "Development or production?".to_owned(),
        CorrectionKind::Project => format!("Only in {}?", correction.proposed),
    }
}

/// The choices of a suggestion besides Ignore, the proposal first: the proposed
/// environment and the other one (production, or the environment before a raise), or
/// the project.
pub(crate) fn suggestion_choices(correction: &Correction) -> Vec<(String, SuggestionAnswer)> {
    match correction.kind {
        CorrectionKind::Project => vec![(
            format!("Only in {}", short(&correction.proposed)),
            SuggestionAnswer::Accept,
        )],
        CorrectionKind::Environment => {
            let Ok(proposed) = Environment::parse(&correction.proposed) else {
                return Vec::new();
            };
            let other = if proposed == Environment::Production {
                raised_from(correction).unwrap_or(Environment::Development)
            } else {
                Environment::Production
            };
            [proposed, other]
                .into_iter()
                .map(|environment| {
                    (
                        environment_label(environment).to_owned(),
                        SuggestionAnswer::Environment(environment),
                    )
                })
                .collect()
        }
    }
}

/// What an answer to a suggestion does: the answer to the correction, the environment
/// that the owner chose instead of the proposal, and the environment that the
/// credential gets. The owner check is [`suggestion_needs_check`].
pub(super) fn suggestion_outcome(
    correction: &Correction,
    answer: SuggestionAnswer,
) -> (CorrectionAnswer, Option<Environment>, Option<Environment>) {
    let (answer, chosen) = match answer {
        SuggestionAnswer::Ignore => (CorrectionAnswer::Ignored, None),
        SuggestionAnswer::Accept => (CorrectionAnswer::Accepted, None),
        SuggestionAnswer::Environment(environment)
            if correction.kind == CorrectionKind::Environment
                && correction.proposed == environment.as_str() =>
        {
            (CorrectionAnswer::Accepted, None)
        }
        SuggestionAnswer::Environment(environment) => {
            (CorrectionAnswer::Ignored, Some(environment))
        }
    };
    let result = chosen.or_else(|| OwnerSession::suggestion_environment(correction, answer));
    (answer, chosen, result)
}

/// True when the answer passes the owner check first: the bouncer is then less careful.
/// The vault decides (`Vault::needs_owner_check_for_correction`).
pub(crate) fn suggestion_needs_check(
    app: &DesktopApp,
    correction: &Correction,
    answer: SuggestionAnswer,
) -> bool {
    let (settle, chosen, _) = suggestion_outcome(correction, answer);
    app.owner_ui
        .session
        .answer_needs_check(correction.id, settle, chosen)
}

/// The facts of a correction as rows for the owner, in the order of the mockup: the
/// uses, the project, where it sends, the provider, then the signal. Lists are joined,
/// a provider shows its name, and a folder its short path. The bookkeeping of the
/// correction (whether it applied, the environment before) shows no row: "Before"
/// names the environment that Ignore gives back.
pub(crate) fn fact_rows(facts: &Value) -> Vec<(String, String)> {
    use crate::broker::corrections::{APPLIED_FACT, PREVIOUS_ENVIRONMENT_FACT};
    const ORDER: [&str; 8] = [
        "uses",
        "project_label",
        "project_key",
        "hosts",
        "provider",
        "agents",
        "signal",
        RAISED_FROM_FACT,
    ];
    let Some(map) = facts.as_object() else {
        return match facts {
            Value::Null => Vec::new(),
            other => vec![("Facts".to_owned(), other.to_string())],
        };
    };
    let mut keys: Vec<&String> = map
        .keys()
        .filter(|key| *key != APPLIED_FACT && *key != PREVIOUS_ENVIRONMENT_FACT)
        .collect();
    keys.sort_by_key(|key| {
        (
            ORDER
                .iter()
                .position(|known| known == key)
                .unwrap_or(ORDER.len()),
            (*key).clone(),
        )
    });
    keys.into_iter()
        .filter(|key| !map[*key].is_null())
        .map(|key| (fact_label(key), fact_value(key, &map[key])))
        .collect()
}

fn fact_label(key: &str) -> String {
    match key {
        "signal" => "Seen".to_owned(),
        "provider" => "Provider".to_owned(),
        "hosts" => "Sends to".to_owned(),
        "uses" => "Uses".to_owned(),
        "project_label" => "Project".to_owned(),
        "project_key" => "Folder".to_owned(),
        "agents" => "Agents".to_owned(),
        RAISED_FROM_FACT => "Before".to_owned(),
        other => {
            let words = other.replace('_', " ");
            let mut chars = words.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_uppercase().chain(chars).collect()
            })
        }
    }
}

fn fact_value(key: &str, value: &Value) -> String {
    let text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "Yes".to_owned(),
        Value::Bool(false) => "No".to_owned(),
        other => other.to_string(),
    };
    match (key, value) {
        ("provider", Value::String(id)) => crate::vault::providers::find(id)
            .map_or_else(|| id.clone(), |provider| provider.label.clone()),
        ("project_key", Value::String(path)) => shown_path(path, SHOWN_PATH),
        // The use log has no other host for the item (`development_hosts`).
        ("hosts", Value::Array(values)) if !values.is_empty() => {
            format!(
                "only {}",
                values.iter().map(text).collect::<Vec<_>>().join(", ")
            )
        }
        (_, Value::Array(values)) => values.iter().map(text).collect::<Vec<_>>().join(", "),
        (_, value) => text(value),
    }
}

// ---- The queue. ----

fn queue(app: &DesktopApp) -> Option<(Arc<ApprovalQueue>, Duration)> {
    match &app.broker {
        BrokerState::Running(handle) => {
            Some((Arc::clone(handle.approvals()), handle.approval_timeout()))
        }
        _ => None,
    }
}

/// The questions that wait, the least time left first. The time left is each run's own
/// deadline in the queue, which can be shorter than the broker's wait (a mail send ends
/// with its task); a run that no longer waits there has none left.
pub(crate) fn waiting(app: &DesktopApp, pending: &[PendingRun]) -> Vec<Waiting> {
    let left: BTreeMap<u64, Duration> = queue(app)
        .map(|(queue, _)| {
            queue
                .pending_with_left()
                .into_iter()
                .map(|(run, left)| (run.id, left))
                .collect()
        })
        .unwrap_or_default();
    let mut waiting: Vec<Waiting> = pending
        .iter()
        .map(|run| Waiting {
            left: left.get(&run.id).copied().unwrap_or_default(),
            run: run.clone(),
        })
        .collect();
    waiting.sort_by_key(|waiting| waiting.left);
    waiting
}

/// The open credential requests of agents (ADR 0025 §6).
fn open_requests(app: &DesktopApp) -> usize {
    app.owner_ui
        .session
        .open_credential_requests()
        .map_or(0, |requests| requests.len())
}

/// The number in the window of the question of another computer whose `qid` has the
/// notification key `key` ([`crate::desktop::question_alerts::remote_key`]).
pub(crate) fn remote_by_key(app: &DesktopApp, key: u64) -> Option<u64> {
    remote_waiting(app)
        .into_iter()
        .find(|remote| {
            crate::desktop::question_alerts::remote_key(&remote.question.question.record.qid) == key
        })
        .map(|remote| remote.question.id)
}

/// The questions of other Macs of the vault that still wait, the soonest end first.
pub(crate) fn remote_waiting(app: &DesktopApp) -> Vec<RemoteWaiting> {
    let Some(questions) = &app.owner.questions else {
        return Vec::new();
    };
    let now = unix_now();
    questions
        .view()
        .remote
        .into_iter()
        .filter(|question| question.expires_at() > now)
        .map(|question| RemoteWaiting {
            left: Duration::from_secs(question.expires_at().saturating_sub(now)),
            question,
        })
        .collect()
}

/// The red count of Decisions in the sidebar: what blocks an agent, the waiting
/// questions (also those of other Macs) and the open credential requests. Suggestions
/// do not count.
pub(crate) fn badge_count(app: &DesktopApp, pending: &[PendingRun]) -> usize {
    let access = app
        .owner_ui
        .session
        .with_vault(|v| {
            v.scoped_access_requests()
                .map(|rows| {
                    rows.iter()
                        .filter(|r| r.state == "open" && v.access_record_live(r))
                        .count()
                })
                .unwrap_or(0)
        })
        .unwrap_or(0);
    pending.len()
        + remote_waiting(app).len()
        + open_requests(app)
        + access
        + super::mail_tasks::pending_count(app)
}

/// Everything that waits for the owner, in the order of the list.
pub(crate) fn open(app: &DesktopApp, pending: &[PendingRun]) -> Open {
    let session = &app.owner_ui.session;
    Open {
        connects: super::bouncer_load::pending_connects(app),
        legacy_access: session
            .with_vault(|v| {
                v.access_requests(true, 1000)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|r| v.scoped_access_request(r.id).is_err())
                    .collect()
            })
            .unwrap_or_default(),
        access: session
            .with_vault(|v| v.scoped_access_requests().unwrap_or_default())
            .unwrap_or_default(),
        waiting: waiting(app, pending),
        remote: remote_waiting(app),
        requests: session.open_credential_requests().unwrap_or_default(),
        remote_credentials: super::decisions_credential::remote_requests(app),
        suggestions: session.open_suggestions().unwrap_or_default(),
    }
}

/// The selected question, by run ID.
#[cfg(test)]
pub(super) fn selected(app: &DesktopApp) -> Option<u64> {
    match app.ui.decisions.selected {
        Some(Key::Run(run_id)) => Some(run_id),
        _ => None,
    }
}

/// The selected decision.
#[cfg(test)]
pub(super) fn selected_key(app: &DesktopApp) -> Option<Key> {
    app.ui.decisions.selected
}

/// Select a decision, as a click on its row does.
#[cfg(test)]
pub(super) fn select_key(app: &mut DesktopApp, key: Key) {
    app.ui.decisions.forget_evaluation();
    app.ui.decisions.routed = false;
    app.ui.decisions.past = None;
    app.ui.decisions.selected = Some(key);
    app.ui.decisions.disconnect = None;
}

/// Select a past decision of the recent list, as a click on its row does.
#[cfg(test)]
pub(super) fn select_past(app: &mut DesktopApp, id: u64) {
    choose_past(&mut app.ui.decisions, id);
}

/// The past decision that the detail shows.
#[cfg(test)]
pub(super) fn selected_past(app: &DesktopApp) -> Option<u64> {
    app.ui.decisions.past
}

/// Show a past decision of the recent list in the detail.
fn choose_past(state: &mut State, id: u64) {
    state.forget_evaluation();
    state.routed = false;
    state.selected = None;
    state.disconnect = None;
    state.past = Some(id);
    // "Details" of a past decision opens per selection, closed by default.
    state.past_details = None;
}

/// Type into the paste field of the selected request.
#[cfg(test)]
pub(super) fn set_paste(app: &mut DesktopApp, text: &str) {
    let paste = &mut app.ui.decisions.paste;
    paste.erase();
    paste.0.push_str(text);
}

/// The paste of the selected request is empty.
#[cfg(test)]
pub(crate) fn paste_is_empty(app: &DesktopApp) -> bool {
    app.ui.decisions.paste.0.is_empty()
}

/// "Disconnect AGENT…" waits for its confirmation.
#[cfg(test)]
pub(super) fn disconnecting(app: &DesktopApp) -> bool {
    app.ui.decisions.disconnect.is_some()
}

#[cfg(test)]
pub(super) fn evaluation_confirmations(app: &DesktopApp) -> Option<Vec<EvaluationConfirmation>> {
    app.ui
        .decisions
        .evaluation
        .as_ref()
        .map(|draft| draft.confirmations.clone())
}

/// Select a question, for example from the banner of another view.
pub(super) fn select(app: &mut DesktopApp, run_id: u64) {
    app.ui.decisions.forget_evaluation();
    app.ui.decisions.routed = false;
    app.ui.decisions.past = None;
    app.ui.decisions.selected = Some(Key::Run(run_id));
    app.ui.decisions.disconnect = None;
}

impl DesktopApp {
    /// The screenshot tour: show the newest past decision of this computer about
    /// `credential` in Decisions, with its "Details" open when `details`. False when
    /// History has none.
    #[doc(hidden)]
    pub fn tour_past(&mut self, credential: &str, details: bool) -> bool {
        let Some(key) = self
            .ui
            .bouncer
            .data
            .events
            .iter()
            .filter(|event| matches!(event.source, super::bouncer::LogSource::Decision(_)))
            .find(|event| event.credential.as_deref() == Some(credential))
            .map(super::bouncer::LogEvent::key)
        else {
            return false;
        };
        self.place = crate::desktop::Place::Decisions;
        choose_past(&mut self.ui.decisions, key);
        self.ui.decisions.past_details = details.then_some(key);
        true
    }

    /// The screenshot tour: select the question of `agent` that waits. False when none
    /// waits.
    #[doc(hidden)]
    pub fn tour_question(&mut self, agent: &str) -> bool {
        let Some(run) = queue(self)
            .and_then(|(queue, _)| queue.pending().into_iter().find(|run| run.agent == agent))
        else {
            return false;
        };
        self.place = crate::desktop::Place::Decisions;
        select(self, run.id);
        true
    }

    /// The screenshot tour: draw the floating question window inside the main window
    /// (with embedded viewports), so the tour can capture it.
    #[doc(hidden)]
    pub fn tour_question_window(&mut self, on: bool) {
        self.ui.decisions.tour_window = on;
    }
}

/// A notification is a hint to one exact request, never an approval or a next-item action.
pub(super) fn route_notification(
    app: &mut DesktopApp,
    destination: crate::desktop::notify::NotificationDestination,
) {
    use crate::desktop::inbox::EventKey;
    use crate::desktop::notify::NotificationDestination;
    if matches!(destination, NotificationDestination::Update(_)) {
        app.place = crate::desktop::Place::Settings;
        app.ui.settings_section = super::SettingsSection::Updates;
        return;
    }
    // "Apassy is locked": the click brought the app forward, at its lock screen.
    if matches!(destination, NotificationDestination::Unlock) {
        return;
    }
    app.ui.decisions.paste.erase();
    app.ui.decisions.fields.erase();
    app.ui.decisions.forget_evaluation();
    app.ui.decisions.disconnect = None;
    app.ui.decisions.form = None;
    app.ui.decisions.routed = true;
    app.ui.decisions.past = None;
    app.ui.decisions.selected = match destination {
        NotificationDestination::Event {
            key: EventKey::Run(id),
            ..
        } => Some(Key::Run(id)),
        NotificationDestination::Event {
            key: EventKey::Request(id),
            ..
        } => Some(Key::Request(id)),
        NotificationDestination::Event {
            key: EventKey::Correction(id),
            ..
        } => Some(Key::Suggestion(id)),
        NotificationDestination::Event {
            key: EventKey::Activity(id),
            ..
        } => {
            // What happened is in Logs: it opens with the row selected.
            app.ui.decisions.routed = false;
            super::logs::open_activity(app, id);
            return;
        }
        NotificationDestination::Event {
            key: EventKey::Remote(key),
            ..
        } => match remote_by_key(app, key).map(Key::Remote).or_else(|| {
            super::decisions_credential::remote_by_key(app, key).map(Key::RemoteCredential)
        }) {
            Some(key) => Some(key),
            None => {
                app.set_note("This request is no longer waiting. Review current requests or Logs.");
                None
            }
        },
        // "N questions expired": Decisions as the owner left it, with its history.
        NotificationDestination::Missed => {
            app.ui.decisions.routed = false;
            None
        }
        NotificationDestination::Update(_) | NotificationDestination::Unlock => None,
        NotificationDestination::Requests => {
            app.set_note("This request is no longer waiting. Review current requests or Logs.");
            None
        }
    };
    app.place = crate::desktop::Place::Decisions;
    app.ui.sidebar_float = false;
}

fn sync_selection(state: &mut State, open: &Open) {
    let keys = open.keys();
    state.selected = if state.routed {
        state.selected.filter(|key| keys.contains(key))
    } else if state.past.is_some() {
        // A past decision that the owner chose stays in the detail: what waits comes
        // first only when nothing is chosen, and a new question does not take its place.
        None
    } else {
        next_selection(&keys, state.selected, state.index)
    };
    if state
        .evaluation
        .as_ref()
        .is_some_and(|draft| state.selected != Some(Key::Run(draft.run_id)))
    {
        state.forget_evaluation();
    }
    if let Some(selected) = state.selected {
        state.index = keys.iter().position(|key| *key == selected).unwrap_or(0);
        state.past = None;
    }
    if state
        .disconnect
        .as_ref()
        .is_some_and(|(key, _)| !keys.contains(key))
    {
        state.disconnect = None;
    }
    // The paste belongs to one request: another selection erases it.
    let request = match state.selected {
        Some(Key::Request(id)) => open.requests.iter().find(|request| request.id == id),
        _ => None,
    };
    if state.form.as_ref().map(|(id, _)| *id) != request.map(|request| request.id) {
        state.paste.erase();
        state.form = request.map(|request| (request.id, request.folder.clone()));
    }
    // The values of the fields belong to one request too (ADR 0049).
    state.fields.keep_only(match state.selected {
        Some(Key::Request(id)) => Some(super::decisions_credential::Owner::Local(id)),
        Some(Key::RemoteCredential(id)) => Some(super::decisions_credential::Owner::Remote(id)),
        _ => None,
    });
}

/// Erase the paste of a request and the undo history of its field.
fn erase_paste(app: &mut DesktopApp, ctx: &egui::Context) {
    app.ui.decisions.paste.erase();
    super::forget_secret_field(ctx, REQUEST_FIELD);
}

// ---- The list column. ----

/// One row of the list, with its key.
struct ListRow {
    key: Key,
    mark: Mark,
    /// A remote agent: the cloud badge on its avatar.
    remote: bool,
    title: String,
    subtitle: String,
    production: bool,
    left: Option<String>,
}

/// A run of a remote agent (an MCP client on the internet): its own card.
pub(crate) fn is_cloud(run: &PendingRun) -> bool {
    run.question.reason == crate::broker::route_diagnostics::ReasonKind::CloudAgent
}

fn list_rows(open: Open, this_mac: &str) -> Vec<Group<ListRow>> {
    let mut groups = Vec::new();
    let now = unix_now();
    let connects = open.connects.into_iter().map(|connect| ListRow {
        key: Key::Connect(connect_key(&connect.id)),
        mark: Mark::Agent(connect.name.clone()),
        remote: true,
        title: format!("{} wants to connect", connect.name),
        subtitle: this_mac.to_owned(),
        production: false,
        left: Some(cards::left_text(connect.expires_at, now)),
    });
    let waiting: Vec<ListRow> = connects
        .chain(open.waiting.into_iter().map(|waiting| {
            let run = &waiting.run;
            let cloud = is_cloud(run);
            ListRow {
                key: Key::Run(run.id),
                mark: Mark::Agent(run.agent.clone()),
                remote: cloud,
                title: item_names(run),
                subtitle: if cloud {
                    format!("{} · {this_mac}", run.agent)
                } else {
                    format!("{} · {}", run.agent, project_text(run))
                },
                production: production(run),
                left: Some(clock(waiting.left)),
            }
        }))
        .chain(open.remote.into_iter().map(|remote| {
            let run = remote.run();
            ListRow {
                key: Key::Remote(remote.question.id),
                mark: Mark::Agent(run.agent.clone()),
                remote: false,
                title: item_names(run),
                subtitle: remote_subtitle(&remote.question),
                production: production(run),
                left: Some(clock(remote.left)),
            }
        }))
        .collect();
    let access: Vec<ListRow> = open
        .access
        .into_iter()
        .map(|r| ListRow {
            key: Key::Access(r.id),
            mark: Mark::Agent(r.card.card.agent.name.clone()),
            remote: false,
            title: r.card.card.item.name.clone(),
            subtitle: format!(
                "{} (id {}) · {}",
                r.card.card.agent.name, r.card.card.agent.id, r.state
            ),
            production: r.card.card.item.environment
                == crate::questions::access_request::Environment::Production,
            left: (r.state == "open").then(|| {
                clock(Duration::from_secs(
                    r.card.card.expires_at.saturating_sub(unix_now()),
                ))
            }),
        })
        .collect();
    let legacy_access: Vec<ListRow> = open
        .legacy_access
        .into_iter()
        .map(|r| ListRow {
            key: Key::LegacyAccess(r.id),
            mark: Mark::Agent(r.agent_name.clone()),
            remote: false,
            title: r.item_name,
            subtitle: format!(
                concat!("{} · ", crate::desktop_app!(), " review"),
                r.agent_name
            ),
            production: false,
            left: None,
        })
        .collect();
    let requests: Vec<ListRow> = open
        .requests
        .into_iter()
        .map(|request| ListRow {
            key: Key::Request(request.id),
            mark: Mark::Agent(request.agent_name.clone()),
            remote: false,
            subtitle: format!("{} · {}", request.agent_name, request_project(&request)),
            title: request.name,
            production: false,
            left: None,
        })
        .chain(open.remote_credentials.into_iter().map(|request| ListRow {
            key: Key::RemoteCredential(request.id),
            mark: Mark::Agent(request.card.card.agent.name.clone()),
            remote: false,
            subtitle: super::decisions_credential::remote_subtitle(&request),
            title: request.card.card.name.clone(),
            production: false,
            left: Some(clock(Duration::from_secs(
                request.expires_at().saturating_sub(now),
            ))),
        }))
        .collect();
    let suggestions: Vec<ListRow> = open
        .suggestions
        .into_iter()
        .map(|(correction, item)| ListRow {
            key: Key::Suggestion(correction.id),
            mark: Mark::Tile(super::credential_tile(item.kind, &item.service, &item.name)),
            remote: false,
            title: item.name,
            subtitle: suggestion_subtitle(&correction),
            production: false,
            left: None,
        })
        .collect();
    for (title, rows) in [
        ("Waiting", waiting),
        ("Access requests", access),
        ("Legacy access notes", legacy_access),
        ("Requests", requests),
        ("Suggestions", suggestions),
    ] {
        if !rows.is_empty() {
            groups.push(Group {
                title: title.to_owned(),
                rows,
            });
        }
    }
    groups
}

pub(super) fn list_column(app: &mut DesktopApp, ui: &mut egui::Ui, pending: &[PendingRun]) {
    let ctx = ui.ctx().clone();
    // ALERT-01: the owner looks at Decisions, so the questions that expired are seen:
    // the count in the sidebar and a shown "N questions expired" go.
    if ctx.input(|i| i.viewport().focused) == Some(true)
        && let Some(center) = &app.owner.notifications
    {
        center.decisions_seen();
    }
    // History reads the Bouncer cache: at most one read of the vault per 2 seconds.
    super::bouncer_load::refresh(app, &ctx, pending);
    let open = open(app, pending);
    let receive_problem = app
        .owner
        .questions
        .as_ref()
        .and_then(|questions| questions.view().receive_problem);
    forget_missing_past(app);
    sync_selection(&mut app.ui.decisions, &open);
    // The whole vault: this Mac and the feeds of the other Macs, in the scope.
    let activity = super::decisions_activity::load(app);
    let subtitle = activity
        .week(&app.ui.activity_scope.device)
        .map(|counts| counts.line())
        .unwrap_or_default();
    columns::list_toolbar(ui, "Decisions", &subtitle, |_| {});
    let now = unix_now();
    let offset = super::bouncer::local_offset(now);
    let scope_changed = columns::list_inset(ui, |ui| {
        super::scope_bar::bouncer_bar(
            ui,
            &mut app.ui.activity_scope,
            &app.ui.bouncer.data.environments,
            &app.ui.bouncer.data.projects,
            now,
            offset,
        )
    });
    if scope_changed {
        app.ui.decisions.past = None;
    }
    super::owner_check_view::browser_question(app, ui);
    super::mail_tasks::show(app, ui);
    if app.ui.decisions.routed && app.ui.decisions.selected.is_none() {
        columns::list_note(
            ui,
            "This request is no longer waiting. Review current requests or Logs.",
        );
    }
    if let Some(problem) = receive_problem.as_deref() {
        columns::list_note(ui, problem);
    }
    // The rows come first in the layout, so ⌘2 and Tab reach them before the footer.
    let notice = notifications_off(app);
    let area = ui.available_rect_before_wrap();
    let footer_top = area.bottom() - if notice.is_some() { FOOTER } else { 0.0 };
    let rows_rect = Rect::from_min_max(area.min, Pos2::new(area.right(), footer_top));
    let this_mac = this_mac_name(app);
    if !open.connects.is_empty() {
        // The time left of a connect request counts down.
        ctx.request_repaint_after(Duration::from_secs(1));
    }
    let groups = list_rows(open, &this_mac);
    let empty = groups.is_empty();
    let selected = app.ui.decisions.selected;
    let history_state = cards::State {
        filter: app.ui.decision_history.filter,
        agent: app.ui.decision_history.agent.clone(),
        selected: app.ui.decisions.past,
    };
    let history = HistoryView::of(
        &app.ui.bouncer.data,
        &app.ui.activity_scope,
        &history_state,
        now,
        offset,
    );
    let notes = activity.feed_notes(&app.ui.activity_scope.device);
    let mut chosen = None;
    let mut history_action = None;
    let mut rows_ui = ui.new_child(egui::UiBuilder::new().max_rect(rows_rect));
    // What waits comes first; History under it. With nothing waiting, the detail shows
    // the week.
    columns::grouped_rows(
        &mut rows_ui,
        "decisions-list",
        &groups,
        true,
        |ui, row| {
            let response = ui
                .push_id(("decision-row", row.key), |ui| {
                    decision_row(
                        ui,
                        &DecisionRow {
                            mark: &row.mark,
                            remote: row.remote,
                            title: &row.title,
                            subtitle: &row.subtitle,
                            production: row.production,
                            left: row.left.as_deref(),
                            selected: selected == Some(row.key),
                        },
                    )
                })
                .inner;
            if response.clicked() {
                chosen = Some(row.key);
            }
        },
        |ui| {
            history_action = cards::draw_history(
                ui,
                &history,
                &history_state,
                empty && receive_problem.is_none(),
                &notes,
            );
        },
    );
    if let Some(summary) = notice {
        let footer = Rect::from_min_max(Pos2::new(area.left(), footer_top), area.max);
        notifications_footer(app, ui, footer, &summary);
    }
    ui.allocate_rect(area, Sense::hover());
    if let Some(key) = chosen {
        app.ui.decisions.forget_evaluation();
        app.ui.decisions.routed = false;
        app.ui.decisions.past = None;
        app.ui.decisions.selected = Some(key);
        app.ui.decisions.disconnect = None;
    }
    match history_action {
        Some(HistoryAction::Select(id)) => choose_past(&mut app.ui.decisions, id),
        Some(HistoryAction::Filter(filter)) => {
            app.ui.decision_history.filter = filter;
            app.ui.decisions.past = None;
        }
        Some(HistoryAction::Agent(agent)) => {
            app.ui.decision_history.agent = agent;
            app.ui.decisions.past = None;
        }
        None => {}
    }
}

/// A past decision that is no longer in History (another scope, a pruned log) leaves the
/// detail, so what waits comes first again.
fn forget_missing_past(app: &mut DesktopApp) {
    if let Some(key) = app.ui.decisions.past
        && cards::find(&app.ui.bouncer.data, &app.ui.activity_scope, key).is_none()
    {
        app.ui.decisions.past = None;
    }
}

/// The button of a past decision's detail that goes back to what waits: "2 Waiting".
pub(super) fn waiting_label(count: usize) -> String {
    format!("{count} Waiting")
}

/// The name of this Mac, as the Bouncer pages show it.
fn this_mac_name(app: &DesktopApp) -> String {
    app.ui
        .bouncer
        .data
        .environment(&super::bouncer::DeviceScope::ThisMac)
        .map_or_else(
            || concat!("This ", crate::computer!()).to_owned(),
            |env| env.name.clone(),
        )
}

// ---- The detail column. ----

pub(super) fn detail_column(app: &mut DesktopApp, ui: &mut egui::Ui, pending: &[PendingRun]) {
    let mut open = open(app, pending);
    forget_missing_past(app);
    sync_selection(&mut app.ui.decisions, &open);
    let waiting = open.keys().len();
    match app.ui.decisions.selected {
        Some(Key::Connect(key)) => {
            if let Some(connect) = open
                .connects
                .iter()
                .find(|connect| connect_key(&connect.id) == key)
                .cloned()
            {
                return connect_detail(app, ui, pending, &connect);
            }
        }
        Some(Key::LegacyAccess(id)) => {
            if let Some(note) = open.legacy_access.into_iter().find(|r| r.id == id) {
                columns::detail_toolbar(ui, |ui| {
                    ui.heading("Legacy access note");
                });
                columns::detail_body(ui, ("legacy-access", id), |ui| {
                    ui.heading(format!("{} asks for {}", note.agent_name, note.item_name));
                    ui.label(format!(
                        "Original note: {}",
                        crate::vault::format_utc(note.created_at)
                    ));
                    ui.strong("The agent says");
                    ui.label(crate::questions::access_request::display_text(&note.reason));
                    ui.label("This old note has no complete scope. It cannot allow access from an iPhone.");
                    if ui.button("Send a new Deny-only card to iPhone").clicked() {
                        let response = app
                            .owner_ui
                            .session
                            .with_vault(|v| crate::broker::access_once::dispatch_legacy(v, id));
                        match response {
                            Some(r) if r.ok => {
                                if let Some(id) =
                                    r.result.as_ref().and_then(|r| r["request_id"].as_u64())
                                {
                                    app.ui.decisions.selected = Some(Key::Access(id));
                                }
                            }
                            _ => app.set_err(concat!(
                                "The note could not be dispatched. Review on this ",
                                crate::computer!(),
                                "."
                            )),
                        }
                    }
                });
                return;
            }
        }
        Some(Key::Access(id)) => {
            if let Some(r) = open.access.into_iter().find(|r| r.id == id) {
                return access_detail(app, ui, &r);
            }
        }
        Some(Key::Run(id)) => {
            if let Some(current) = open.waiting.into_iter().find(|w| w.run.id == id) {
                return question_detail(app, ui, pending, current);
            }
        }
        Some(Key::Request(id)) => {
            if let Some(request) = open.requests.into_iter().find(|r| r.id == id) {
                return request_detail(app, ui, pending, &request);
            }
        }
        Some(Key::RemoteCredential(id)) => {
            if let Some(remote) = open.remote_credentials.into_iter().find(|r| r.id == id) {
                let answer = super::decisions_credential::remote_detail(app, ui, pending, &remote);
                if let Some(answer) = answer {
                    super::decisions_credential::apply_remote(app, ui.ctx(), &remote, answer);
                }
                return;
            }
        }
        Some(Key::Suggestion(id)) => {
            if let Some(index) = open.suggestions.iter().position(|(c, _)| c.id == id) {
                let (correction, item) = open.suggestions.swap_remove(index);
                return suggestion_detail(app, ui, pending, &correction, &item);
            }
        }
        Some(Key::Remote(id)) => {
            if let Some(remote) = open.remote.into_iter().find(|r| r.question.id == id) {
                return remote_detail(app, ui, pending, remote);
            }
        }
        None => {}
    }
    let activity = super::decisions_activity::load(app);
    let past = app
        .ui
        .decisions
        .past
        .filter(|_| !app.ui.decisions.routed)
        .and_then(|key| cards::find(&app.ui.bouncer.data, &app.ui.activity_scope, key).cloned());
    if let Some(event) = past {
        // A decision of this Mac says why it went as it did, and what can change next
        // time. The vault is read once per key, not each frame.
        let detail = match &event.source {
            super::bouncer::LogSource::Decision(id) => {
                let key = super::decisions_past::cache_key(app, event.key(), unix_now());
                let fresh = app
                    .ui
                    .decisions
                    .past_detail
                    .as_ref()
                    .is_some_and(|(cached, _)| *cached == key);
                if !fresh {
                    let read = super::decisions_past::read(app, *id);
                    app.ui.decisions.past_detail = Some((key, read));
                }
                app.ui
                    .decisions
                    .past_detail
                    .as_ref()
                    .and_then(|(_, detail)| detail.clone())
            }
            _ => None,
        };
        let mut details_open = app.ui.decisions.past_details == Some(event.key());
        let mut pressed = None;
        let mut week = false;
        columns::detail_toolbar(ui, |ui| {
            // With something waiting, the way back goes to it; else to the week.
            let back = if waiting == 0 {
                "This Week".to_owned()
            } else {
                waiting_label(waiting)
            };
            week = kit::small_button(ui, &back, Style::Bordered).clicked();
        });
        columns::detail_body(ui, ("past-decision", event.key()), |ui| {
            super::shell::banners(app, ui, pending);
            // A decision of this Mac keeps its "Decision" table inside "Details".
            let now = unix_now();
            cards::history_detail(
                ui,
                &event,
                now,
                detail.is_some(),
                |ui| {
                    if let Some(detail) = &detail {
                        pressed = super::decisions_past::draw_top(ui, detail);
                    }
                },
                |ui| {
                    if let Some(detail) = &detail {
                        super::decisions_past::draw_details(ui, detail, &mut details_open, |ui| {
                            cards::decision_facts(ui, &event, now);
                        });
                    }
                },
            );
        });
        app.ui.decisions.past_details = details_open.then_some(event.key());
        if let Some(act) = pressed {
            let ctx = ui.ctx().clone();
            super::decisions_past::act(app, &ctx, act);
        }
        if week {
            app.ui.decisions.past = None;
        }
        return;
    }
    columns::detail_toolbar(ui, |_| {});
    columns::detail_body(ui, ("decision", None::<u64>), |ui| {
        super::shell::banners(app, ui, pending);
        let answered = app
            .owner
            .questions
            .as_ref()
            .map(|questions| answered_lines(&questions.view(), unix_now()))
            .unwrap_or_default();
        for line in &answered {
            kit::tone_note(ui, line, Tone::Accent);
        }
        // The list carries the receiving error; do not claim that all requests are clear.
        let clear = !app
            .owner
            .questions
            .as_ref()
            .is_some_and(|questions| questions.view().receive_problem.is_some());
        if app.ui.decisions.routed {
            if clear {
                columns::nothing_selected(
                    ui,
                    Icon::CheckCircle,
                    "Select a Request",
                    "Review a current request from the list. Logs keeps completed outcomes.",
                );
            }
            return;
        }
        super::decisions_activity::week_summary(
            ui,
            &activity,
            &app.ui.activity_scope.device,
            clear,
            !app.ui.bouncer.data.has_agents,
        );
    });
}

/// How long "Answered on DEVICE" stays in Decisions.
const ANSWERED_SHOWN_FOR: u64 = 10 * 60;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The questions that another device answered through the relay in the last minutes,
/// newest first: "AGENT: Answered on DEVICE".
pub(crate) fn answered_lines(view: &crate::questions::QuestionsView, now: u64) -> Vec<String> {
    view.answered
        .iter()
        .rev()
        .filter(|answered| answered.at.saturating_add(ANSWERED_SHOWN_FOR) >= now)
        .map(|answered| {
            let agent = shown_path(&answered.agent, 40);
            let device = shown_path(&answered.device_name, 40);
            format!("{agent}: Answered on {device}")
        })
        .collect()
}

/// The questions that ended with no answer since the owner last looked at Decisions
/// (ALERT-01): the sidebar shows the count while nothing waits.
pub(crate) fn missed_count(app: &DesktopApp) -> usize {
    app.owner
        .notifications
        .as_ref()
        .map_or(0, |center| center.missed() as usize)
}

/// The team of the relay when the waiting question `run_id` of this Mac went to the relay.
pub(crate) fn posted_team(app: &DesktopApp, run_id: u64) -> Option<String> {
    let view = app.owner.questions.as_ref()?.view();
    view.posted
        .contains_key(&run_id)
        .then_some(view.team_id)
        .flatten()
}

/// FLOW-20: "Also on: …", the other devices that the question reaches through the relay,
/// by name. A question of this Mac reaches the trusted devices of the vault but this
/// Mac; a question of another Mac reaches them but this Mac and the asker (`asker`, its
/// device UUID). Read from the vault once per question.
pub(crate) fn also_on(
    app: &mut DesktopApp,
    key: Key,
    team_id: &str,
    asker: Option<&str>,
) -> Option<String> {
    if let Some((cached, line)) = &app.ui.decisions.also_on
        && *cached == key
    {
        return line.clone();
    }
    let names: Vec<String> = app
        .owner_ui
        .session
        .with_vault(|vault| {
            let Some(membership) = vault
                .relay_memberships()
                .unwrap_or_default()
                .into_iter()
                .find(|membership| membership.team_id == team_id)
            else {
                return Vec::new();
            };
            let me = crate::relay::membership::this_device(vault, &membership)
                .ok()
                .flatten()
                .map(|device| device.uuid);
            vault
                .trusted_devices()
                .unwrap_or_default()
                .into_iter()
                .filter(|device| {
                    Some(&device.uuid) != me.as_ref()
                        && Some(device.uuid.as_str()) != asker
                        && answers_questions(device, team_id)
                })
                .map(|device| device_label(&device.name, device.kind))
                .collect()
        })
        .unwrap_or_default();
    let line = also_on_line(&names);
    app.ui.decisions.also_on = Some((key, line.clone()));
    line
}

/// Whether `device` can answer a run question of the team `team_id`: an iPhone of the
/// team (or an older row without device numbers), or a Mac with a device number in the
/// team. An Apple Watch answers access requests only (ADR 0039).
fn answers_questions(device: &crate::vault::TrustedDevice, team_id: &str) -> bool {
    use crate::vault::TrustedDeviceKind;
    match device.kind {
        TrustedDeviceKind::Iphone => {
            device.relay_devices.contains_key(team_id) || device.relay_devices.is_empty()
        }
        TrustedDeviceKind::Mac => device.relay_devices.contains_key(team_id),
        TrustedDeviceKind::Watch => false,
    }
}

/// The name of a device for "Also on": its name, or its kind without one.
fn device_label(name: &str, kind: crate::vault::TrustedDeviceKind) -> String {
    use crate::vault::TrustedDeviceKind;
    let name = shown_path(name.trim(), 40);
    if !name.is_empty() {
        return name;
    }
    match kind {
        TrustedDeviceKind::Iphone => "iPhone",
        TrustedDeviceKind::Watch => "Apple Watch",
        TrustedDeviceKind::Mac => crate::computer!(),
    }
    .to_owned()
}

/// "Also on: A, B, C" with at most three names, then "and N more". `None` without names.
pub(super) fn also_on_line(names: &[String]) -> Option<String> {
    let (first, rest) = names.split_at(names.len().min(3));
    if first.is_empty() {
        return None;
    }
    let mut line = format!("Also on: {}", first.join(", "));
    if !rest.is_empty() {
        line.push_str(&format!(" and {} more", rest.len()));
    }
    Some(line)
}

/// Why a waiting question stays on this Mac, when it does.
pub(crate) fn local_only_note(app: &DesktopApp, run_id: u64) -> Option<String> {
    app.owner
        .questions
        .as_ref()
        .and_then(|questions| questions.view().local_only.get(&run_id).cloned())
}

/// The detail of a waiting question.
fn question_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    current: Waiting,
) {
    if is_cloud(&current.run) {
        return cloud_detail(app, ui, pending, current);
    }
    prepare_evaluation(app, current.run.id);
    let mut answer = None;
    columns::detail_toolbar(ui, |ui| more_menu(ui, &current.run, &mut answer));
    bottom_bar(ui, ("decision-bar", current.run.id), |ui| {
        action_bar(ui, &current.run, &mut answer);
    });
    decision_body(ui, ("decision", Some(current.run.id)), |ui| {
        super::shell::banners(app, ui, pending);
        draw_question(app, ui, &current, None);
    });
    if let Some(answer) = answer {
        apply(app, ui.ctx(), &current.run, answer);
    }
    disconnect_sheet(app, ui.ctx());
}

/// The card of a connect request (frame 5): Deny needs nothing; Allow opens the owner
/// check "Connect <name> to this Mac" for exactly this request and code.
fn connect_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    connect: &ConnectLine,
) {
    let card = cards::ConnectCard {
        name: connect.name.clone(),
        mac: this_mac_name(app),
        left: cards::left_text(connect.expires_at, unix_now()),
        code: connect.code.clone(),
        returns_to: connect.returns_to.clone(),
        local: connect.local,
    };
    columns::detail_toolbar(ui, |_| {});
    let answer = cards::card_bar(ui, ("connect", &connect.id), "Allow", true);
    decision_body(ui, ("connect", connect_key(&connect.id)), |ui| {
        super::shell::banners(app, ui, pending);
        cards::connect_card(ui, &card);
    });
    // The time left counts down.
    ui.ctx().request_repaint_after(Duration::from_secs(1));
    match answer {
        Some(CardAnswer::Allow) => {
            let ctx = ui.ctx().clone();
            match app
                .pending_connects()
                .into_iter()
                .find(|pending| pending.id == connect.id && pending.code == connect.code)
            {
                Some(pending) => app.ask_allow_connect(&pending, Some(&ctx)),
                None => app
                    .set_err("This connect request does not wait any more. Nothing was connected."),
            }
        }
        Some(CardAnswer::Deny) => app.deny_connect(&connect.id),
        None => {}
    }
}

/// The card of a run of a remote agent (frame 5b): the request is what the agent says,
/// not verified; Deny or Allow Once, nothing remembered.
fn cloud_detail(app: &mut DesktopApp, ui: &mut egui::Ui, pending: &[PendingRun], current: Waiting) {
    app.ui.decisions.forget_evaluation();
    let run = &current.run;
    let item = run.question.items.first();
    let card = cards::CloudCard {
        agent: run.agent.clone(),
        credential: item.map_or_else(|| item_names(run), |item| item.name.clone()),
        environment: item.and_then(|item| {
            if item.production {
                Some(("Production".to_owned(), true))
            } else if item.unconfirmed {
                None
            } else {
                Some(("Development".to_owned(), false))
            }
        }),
        mac: this_mac_name(app),
        left: clock(current.left),
        sends_to: command_hosts(&run.command).join(", "),
        request: if run.user_request.is_empty() {
            run.agent_request.clone()
        } else {
            run.user_request.clone()
        },
        command: shell_words(&run.command),
    };
    columns::detail_toolbar(ui, |_| {});
    let answer = cards::card_bar(ui, ("cloud-run", run.id), "Allow Once", true);
    decision_body(ui, ("decision", Some(run.id)), |ui| {
        super::shell::banners(app, ui, pending);
        cards::cloud_card(ui, &card);
    });
    let answer = match answer {
        Some(CardAnswer::Allow) => Answer::Once,
        Some(CardAnswer::Deny) => Answer::Deny,
        None => return,
    };
    apply(app, ui.ctx(), &current.run, answer);
}

/// "AGENT · PROJECT · from MAC": the subtitle of a question of another Mac.
pub(crate) fn remote_subtitle(question: &RemoteQuestion) -> String {
    let run = &question.question.run;
    format!(
        "{} · {} · from {}",
        run.agent,
        project_text(run),
        shown_path(question.asker(), 40)
    )
}

/// The detail of a question of another Mac: the same facts and bar as a question of this
/// Mac, with the asking Mac.
fn remote_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    remote: RemoteWaiting,
) {
    app.ui.decisions.forget_evaluation();
    let run = remote.run().clone();
    let mut answer = None;
    columns::detail_toolbar(ui, |ui| more_menu(ui, &run, &mut answer));
    bottom_bar(ui, ("decision-remote-bar", remote.question.id), |ui| {
        action_bar(ui, &run, &mut answer);
    });
    let current = Waiting {
        run,
        left: remote.left,
    };
    decision_body(ui, ("decision-remote", Some(remote.question.id)), |ui| {
        super::shell::banners(app, ui, pending);
        draw_question(app, ui, &current, Some(&remote.question));
    });
    if let Some(answer) = answer {
        apply_remote(app, ui.ctx(), &remote.question, answer);
    }
    disconnect_sheet(app, ui.ctx());
}

/// The height of the footer of the list.
const FOOTER: f32 = 36.0;

/// Why macOS cannot show a notification, or `None` when it can (or no notifier runs).
fn notifications_off(app: &DesktopApp) -> Option<String> {
    let view = app.owner.notifications.as_ref()?.view();
    (!view.channel.can_deliver()).then(|| view.channel.summary())
}

/// One small line at the bottom of the list when macOS cannot show a notification:
/// questions still wait here, so it says so once, not on each decision. The reason is
/// its tooltip; the controls are in Settings.
fn notifications_footer(app: &mut DesktopApp, ui: &mut egui::Ui, rect: Rect, summary: &str) {
    ui.painter().hline(
        rect.x_range(),
        rect.top() + 0.5,
        egui::Stroke::new(1.0, kit::palette().separator),
    );
    let inner = Rect::from_min_max(
        Pos2::new(rect.left() + 16.0, rect.top() + 1.0),
        Pos2::new(rect.right() - 8.0, rect.bottom()),
    );
    let mut open = false;
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(inner)
            .layout(Layout::left_to_right(Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            kit::paint_icon_in(ui, Icon::Warning, 12.0, Tone::Warning.mark());
            ui.add(
                Label::new(
                    kit::text("macOS notifications are off", Font::Footnote)
                        .color(kit::palette().secondary),
                )
                .truncate(),
            )
            .on_hover_text(summary);
            open = kit::small_button(ui, "Open Settings", Style::Link)
                .on_hover_text(summary)
                .clicked();
        },
    );
    if open {
        super::settings_view::open(app, super::SettingsSection::Devices);
    }
}

/// The header of a detail as in the mockup: the mark at 56 points, the title at 20
/// points bold, and the line under it.
pub(super) fn detail_header(
    ui: &mut egui::Ui,
    mark: &Mark,
    title: &str,
    line: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 14.0;
        match mark {
            Mark::Agent(name) => kit::avatar(ui, name, 56.0),
            Mark::Tile(tile) => kit::tile(ui, tile, 56.0),
        };
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            // Centered on the mark when the title has one line, as in the mockup.
            let one_line: f32 = 24.0 + 2.0 + 18.0;
            let title_rich = kit::text(title, Font::Title)
                .size(20.0)
                .color(kit::palette().label);
            let lines = kit::galley(ui, title_rich.clone()).size().x > ui.available_width();
            if !lines {
                ui.add_space(((56.0 - one_line) / 2.0).max(0.0));
            }
            ui.add(Label::new(title_rich).wrap());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                line(ui);
            });
        });
    });
    ui.add_space(22.0);
}

/// The label of a group in a detail: 12 points, semibold, secondary, as in the mockup.
fn group_label(ui: &mut egui::Ui, label: &str) {
    // A section leaves 20 points under it; the mockup has 18 above a label and 6 under.
    ui.add_space(-8.0);
    ui.horizontal(|ui| {
        ui.add_space(2.0);
        ui.label(
            kit::text(label, Font::Callout)
                .variation(b"wght", 600.0)
                .color(kit::palette().secondary),
        );
    });
    ui.add_space(-2.0);
}

/// The body of a detail: the reading column of the mockup, 584 points wide.
pub(super) fn decision_body(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    add: impl FnOnce(&mut egui::Ui),
) {
    columns::detail_body(ui, salt, |ui| {
        Frame::NONE
            .inner_margin(Margin::symmetric(12, 0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                add(ui);
            });
    });
}

/// The kinds of buttons in the bars at the bottom of a detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bar {
    /// White with a hairline border.
    Plain,
    /// White with a hairline border and red text: Deny.
    Deny,
    /// The main answer, in the accent color.
    Main,
}

/// A button of a bar at the bottom of a detail, as in the mockup: 28 points high, 7
/// round, 14 at each side, the label at weight 500.
fn bar_button(ui: &mut egui::Ui, label: &str, kind: Bar) -> egui::Response {
    let galley = kit::galley(ui, kit::text(label, Font::Body).variation(b"wght", 500.0));
    let size = Vec2::new(galley.size().x + 28.0, 28.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, enabled, label));
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let pressed = response.is_pointer_button_down_on();
    let hovered = response.hovered();
    let (fill, text, border) = match kind {
        Bar::Plain | Bar::Deny => (
            if pressed {
                kit::palette().fill_pressed
            } else if hovered {
                kit::palette().button_hover
            } else {
                kit::palette().button
            },
            if kind == Bar::Deny {
                kit::palette().production
            } else {
                kit::palette().label
            },
            Some(kit::palette().bar_button_edge),
        ),
        Bar::Main => (
            if pressed || hovered {
                kit::palette().primary_bar_pressed
            } else {
                kit::palette().primary_bar
            },
            kit::palette().on_accent,
            None,
        ),
    };
    let (fill, text) = if enabled {
        (fill, text)
    } else {
        (fill.gamma_multiply(0.4), text.gamma_multiply(0.6))
    };
    let painter = ui.painter();
    painter.rect_filled(rect, 7, fill);
    if let Some(border) = border {
        painter.rect_stroke(
            rect,
            7,
            egui::Stroke::new(1.0, border),
            egui::StrokeKind::Inside,
        );
    }
    if response.has_focus() {
        kit::focus_ring(painter, rect, 7);
    }
    painter.galley(rect.center() - galley.size() / 2.0, galley, text);
    response
}

/// A bar at the bottom of a detail: a hairline on top, the light fill of the mockup.
pub(super) fn bottom_bar(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    add: impl FnOnce(&mut egui::Ui),
) {
    egui::Panel::bottom(egui::Id::new(id))
        .resizable(false)
        .show_separator_line(true)
        .frame(
            Frame::NONE
                .fill(kit::palette().detail)
                .inner_margin(Margin::symmetric(16, 10)),
        )
        .show(ui, add);
}

/// The caption of a bar: 11.5 points, secondary, left-aligned in the space between the
/// buttons, on at most two lines.
fn bar_caption(ui: &mut egui::Ui, caption: &str) {
    if caption.is_empty() {
        return;
    }
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        Vec2::new(width, 28.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_max_width(width);
            ui.add(
                Label::new(
                    kit::text(caption, Font::Footnote)
                        .size(11.5)
                        .color(kit::palette().secondary),
                )
                .wrap(),
            );
        },
    );
}

/// "⋯": the stricter answers that the question offers (ADR 0025 §3f).
fn more_menu(ui: &mut egui::Ui, run: &PendingRun, answer: &mut Option<Answer>) {
    let valid = &run.question.valid_answers;
    let offers = |kind: AnswerKind| valid.contains(&kind);
    if !offers(AnswerKind::NeverForAgent)
        && !offers(AnswerKind::AlwaysAskForAgent)
        && !offers(AnswerKind::Disconnect)
    {
        return;
    }
    let more = kit::toolbar_button(ui, Some(Icon::More), "", "More answers for this question");
    egui::Popup::menu(&more).show(|ui| {
        ui.set_min_width(200.0);
        if offers(AnswerKind::NeverForAgent)
            && ui
                .selectable_label(false, format!("Never for {}", run.agent))
                .clicked()
        {
            *answer = Some(Answer::Never);
        }
        if offers(AnswerKind::AlwaysAskForAgent)
            && ui
                .selectable_label(false, format!("Always Ask for {}", run.agent))
                .clicked()
        {
            *answer = Some(Answer::AlwaysAsk);
        }
        if offers(AnswerKind::Disconnect) {
            ui.separator();
            if ui
                .selectable_label(false, format!("Disconnect {}…", run.agent))
                .clicked()
            {
                *answer = Some(Answer::Disconnect);
            }
        }
    });
}

/// A queued offer is a snapshot. Changed scope details require an explicit review;
/// they never replace classification edits while the owner is reading the question.
fn prepare_evaluation(app: &mut DesktopApp, run_id: u64) {
    // ADR 0031: keep compatibility code and stored scopes, hide obsolete setup.
    const EVALUATION_SETUP_VISIBLE: bool = false;
    let offer = (EVALUATION_SETUP_VISIBLE && !app.owner_ui.session.is_locked())
        .then(|| queue(app).and_then(|(queue, _)| queue.evaluation_offer(run_id)))
        .flatten();
    let Some(offer) = offer else {
        app.ui.decisions.forget_evaluation();
        return;
    };
    match app.ui.decisions.evaluation.as_mut() {
        Some(draft) if draft.run_id == run_id && draft.offer == offer => {}
        _ => app.ui.decisions.evaluation = Some(EvaluationDraft::new(run_id, offer)),
    }
}

/// Which credential "Allow as dev" and "Allow as prod" label when a run has several
/// without a label. The same text as `AnswerBar.make` of the iPhone app.
pub(crate) fn classification_note(name: &str, others: usize) -> String {
    let rest = if others == 1 {
        "The other credential asks"
    } else {
        "The other credentials ask"
    };
    format!("\"Allow as dev\" and \"Allow as prod\" label \"{name}\". {rest} next time.")
}

/// The bar at the bottom: Deny on the left; a caption; Allow Once; the main answer.
fn action_bar(ui: &mut egui::Ui, run: &PendingRun, answer: &mut Option<Answer>) {
    // "Allow as dev/prod" label one item, the first unconfirmed item of the run (review
    // of 0.5.16, finding 1). With more of them the bar also has "Allow once", which
    // labels nothing, and it says which item the label goes to.
    let unknown = run.question.classifiable_item();
    let others = run.question.unconfirmed_after_classification();
    ui.horizontal_wrapped(|ui| {
        if let Some(item) = unknown {
            if bar_button(ui, "Allow as dev", Bar::Main).clicked() {
                *answer = Some(Answer::Development {
                    item_id: item.item_id,
                    name: item.name.clone(),
                });
            }
            if bar_button(ui, "Allow as prod", Bar::Main).clicked() {
                *answer = Some(Answer::MarkProduction {
                    item_id: item.item_id,
                    name: item.name.clone(),
                });
            }
            if others > 0 && bar_button(ui, "Allow once", Bar::Plain).clicked() {
                *answer = Some(Answer::Once);
            }
        } else if offers_program(&run.question) {
            if bar_button(ui, "Allow Once", Bar::Plain).clicked() {
                *answer = Some(Answer::Once);
            }
            if bar_button(ui, "Allow This Program", Bar::Main).clicked() {
                *answer = Some(Answer::Program);
            }
        } else {
            let key = egui::Id::new(("remember-project", run.id));
            let remember = ui
                .ctx()
                .data_mut(|d| d.get_temp::<bool>(key).unwrap_or(false));
            if bar_button(ui, "Allow", Bar::Main).clicked() {
                *answer = Some(if remember {
                    match primary(&run.question) {
                        Some(Primary::InProject(a)) => Answer::InProject(a),
                        Some(Primary::Production(a)) => Answer::Production(a),
                        _ => Answer::Once,
                    }
                } else {
                    Answer::Once
                });
            }
        }
        dismiss_with_comment(ui, run, answer);
    });
    if let Some(item) = unknown.filter(|_| others > 0) {
        ui.add(
            Label::new(
                kit::text(classification_note(&item.name, others), Font::Footnote)
                    .color(kit::palette().secondary),
            )
            .wrap(),
        );
    }
    if unknown.is_none()
        && matches!(
            primary(&run.question),
            Some(Primary::InProject(_) | Primary::Production(_))
        )
    {
        let key = egui::Id::new(("remember-project", run.id));
        let mut remember = ui
            .ctx()
            .data_mut(|d| d.get_temp::<bool>(key).unwrap_or(false));
        ui.checkbox(&mut remember, "Remember for this project")
            .on_hover_text(primary_label(&run.question).unwrap_or_default());
        ui.ctx().data_mut(|d| d.insert_temp(key, remember));
    }
}

/// One Dismiss: it sends the comment of the field when the field holds one.
fn dismiss_with_comment(ui: &mut egui::Ui, run: &PendingRun, answer: &mut Option<Answer>) {
    let key = egui::Id::new(("refusal-comment", run.id));
    let mut comment = ui
        .ctx()
        .data_mut(|d| d.get_temp::<String>(key).unwrap_or_default());
    if bar_button(ui, "Dismiss", Bar::Deny).clicked() {
        *answer = Some(dismiss_answer(&comment));
    }
    let field = ui
        .add(
            TextEdit::singleline(&mut comment)
                .char_limit(500)
                .desired_width(170.0)
                .hint_text("Comment"),
        )
        .on_hover_text("Sent to the agent with Dismiss. Optional.");
    ui.ctx().accesskit_node_builder(field.id, |node| {
        node.set_label("Comment for the agent, sent with Dismiss");
    });
    ui.ctx().data_mut(|d| d.insert_temp(key, comment));
}

/// A credential of the question with its provider tile and its production cap.
fn credential_row(app: &DesktopApp, section: &mut kit::Section<'_>, item: &QuestionItem) {
    let tile = item_tile(app, item.item_id, &item.name);
    section.row(|ui| {
        ui.horizontal(|ui| {
            ui.label(kit::text("Credential", Font::Body).color(kit::palette().label));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if item.production {
                    kit::cap(ui, "Production", true);
                } else if item.unconfirmed {
                    kit::cap(ui, "Environment unknown", false);
                }
                if item.always_ask {
                    kit::cap(ui, "Always ask", false);
                }
                ui.add(
                    Label::new(kit::text(&item.name, Font::Body).color(kit::palette().label))
                        .truncate(),
                );
                kit::tile(ui, &tile, 20.0);
            });
        });
    });
}

/// The provider tile of a credential, or the tile of its kind.
fn item_tile(app: &DesktopApp, item_id: u64, name: &str) -> kit::Tile {
    let session = &app.owner_ui.session;
    let provider = session
        .with_vault(|vault| vault.declaration_provider(item_id))
        .and_then(Result::ok)
        .flatten()
        .and_then(|id| crate::vault::providers::find(&id))
        .map(|provider| provider.label.clone());
    let (kind, service) = session
        .details(item_id)
        .map_or((CredentialKind::Custom, String::new()), |details| {
            (details.kind, details.service)
        });
    super::credential_tile(kind, provider.as_deref().unwrap_or(&service), name)
}

/// Broker-owned enum takes precedence over credential classification and agent prose:
/// the one sentence of the reason, and of the first rule flag of a flagged run (ADR 0046).
pub(crate) fn question_headline(question: &QuestionInfo) -> &str {
    if question.reason == crate::broker::route_diagnostics::ReasonKind::Other
        && !question.why.is_empty()
    {
        &question.why
    } else {
        crate::broker::reasons::words(question.reason, &question.flags, "").line
    }
}

/// How long a question like this keeps asking, when no answer can change it (ADR 0046).
/// Only the owner's window says it: it is not part of the why text. A production
/// credential, a folder outside a project, and a run without a task already say it in
/// their why text, so the question does not repeat it (History does).
pub(crate) fn asks_every_time(question: &QuestionInfo) -> Option<&'static str> {
    use crate::broker::route_diagnostics::ReasonKind;
    if question.flags.is_empty()
        && matches!(
            question.reason,
            ReasonKind::Production | ReasonKind::NotProject | ReasonKind::MissingTask
        )
    {
        return None;
    }
    crate::broker::reasons::every_time(question.reason, &question.flags)
}

/// The why text of a question without what the title says: the card's why, else the
/// risk note, without the title sentence at its start (the first flag of a flagged run).
/// `None` when nothing is left.
pub(crate) fn why_beyond_title(run: &PendingRun) -> Option<&str> {
    let why = if run.question.why.is_empty() {
        run.risk.as_str()
    } else {
        run.question.why.as_str()
    };
    let title = question_headline(&run.question);
    let rest = why.strip_prefix(title).unwrap_or(why).trim();
    (!rest.is_empty()).then_some(rest)
}

fn draw_question(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    waiting: &Waiting,
    remote: Option<&RemoteQuestion>,
) {
    let run = &waiting.run;
    let question = &run.question;
    detail_header(
        ui,
        &Mark::Agent(run.agent.clone()),
        question_headline(question),
        |ui| {
            ui.label(
                kit::text(format!("{} · ", project_text(run)), Font::Body)
                    .color(kit::palette().secondary),
            );
            ui.label(timer_text(clock(waiting.left), Font::Body).color(kit::palette().countdown));
            ui.label(kit::text(" left to answer", Font::Body).color(kit::palette().secondary));
        },
    );
    kit::paragraph(
        ui,
        format!("{} wants to use {}", run.agent, item_names(run)),
        Font::Body,
        kit::palette().secondary,
    );
    let mut notes = false;
    match remote {
        Some(remote) => {
            notes = true;
            kit::tone_note(
                ui,
                format!(
                    "Asked on {}. The answer goes there through the relay, end-to-end encrypted.",
                    shown_path(remote.asker(), 40)
                ),
                Tone::Accent,
            );
            if let Some(line) = also_on(
                app,
                Key::Remote(remote.id),
                &remote.question.team_id,
                Some(remote.question.asker.uuid.as_str()),
            ) {
                kit::paragraph(ui, line, Font::Callout, kit::palette().secondary);
            }
            if let Some(sent) = &remote.sent {
                kit::tone_note(ui, sent, Tone::Good);
            }
        }
        None => {
            if let Some(note) = local_only_note(app, run.id) {
                notes = true;
                kit::tone_note(ui, &note, Tone::Warning);
            } else if let Some(team) = posted_team(app, run.id)
                && let Some(line) = also_on(app, Key::Run(run.id), &team, None)
            {
                notes = true;
                kit::paragraph(ui, line, Font::Callout, kit::palette().secondary);
            }
        }
    }
    if notes {
        ui.add_space(12.0);
    }
    let hosts = command_hosts(&run.command);
    kit::section(ui, None, None, |s| {
        for item in &question.items {
            credential_row(app, s, item);
        }
        if question.items.is_empty() && !run.env_names.is_empty() {
            s.labeled(
                "Variables",
                kit::text(run.env_names.join(", "), Font::Mono).color(kit::palette().label),
            );
        }
        s.labeled(
            "Action",
            kit::text(action_label(question.action), Font::Body).color(kit::palette().secondary),
        );
        s.labeled(
            "Project",
            kit::text(project_text(run), Font::Body).color(kit::palette().secondary),
        );
        // A command without a host (a command line tool) has no row, as in the mockup.
        if !hosts.is_empty() {
            s.labeled(
                "Sends to",
                kit::text(hosts.join(", "), Font::Body).color(kit::palette().secondary),
            );
        }
    });
    // The request of the user shows only when the agent sent a different one (goal item
    // B6): the owner then compares the two. Else the mockup has no request group.
    if !run.user_request.is_empty() {
        let source = if run.request_source.is_empty() {
            "from the agent"
        } else {
            run.request_source.as_str()
        };
        group_label(ui, "What the agent says you asked");
        kit::section(ui, None, None, |s| {
            s.row(|ui| {
                kit::paragraph(
                    ui,
                    format!("\"{}\" ({source})", run.user_request),
                    Font::Body,
                    kit::palette().label,
                );
                // Goal item B6: the hook request replaced a different text of the agent.
                if !run.agent_request.is_empty() {
                    kit::tone_note(
                        ui,
                        format!(
                            "The agent sent a different request: \"{}\"",
                            run.agent_request
                        ),
                        Tone::Warning,
                    );
                }
            });
        });
    }
    group_label(ui, "Command");
    kit::section(ui, None, None, |s| {
        s.row(|ui| {
            Frame::NONE
                .fill(kit::palette().code)
                .corner_radius(6)
                .inner_margin(Margin::symmetric(10, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        Label::new(
                            kit::text(shell_words(&run.command), Font::Mono)
                                .color(kit::palette().label),
                        )
                        .wrap(),
                    );
                });
        });
    });
    // "Why you are asked" says only what the title does not: the why text when it
    // differs from the title, and how long a question like this keeps asking.
    let why = why_beyond_title(run);
    let every = asks_every_time(question);
    if why.is_some() || every.is_some() {
        group_label(ui, "Why you are asked");
        kit::section(ui, None, None, |s| {
            if let Some(why) = why {
                s.row(|ui| kit::paragraph(ui, why, Font::Body, kit::palette().label));
            }
            if let Some(every) = every {
                s.row(|ui| kit::paragraph(ui, every, Font::Body, kit::palette().secondary));
            }
        });
    }
    // The quiet line at the foot of a detail of the mockup (`.meta-foot`).
    ui.add_space(2.0);
    ui.vertical_centered(|ui| {
        ui.add(
            Label::new(
                kit::text(
                    concat!(
                        "The process can read these secrets. An allow needs ",
                        crate::owner_check!(),
                        " now. A notification is not an approval."
                    ),
                    Font::Footnote,
                )
                .color(kit::palette().tertiary),
            )
            .wrap()
            .halign(Align::Center),
        );
    });
}

/// Do the answer of the owner. An answer that gives authority opens the owner check;
/// the run stays in the queue until it passes. A stricter answer acts at once.
pub(crate) fn apply(app: &mut DesktopApp, ctx: &egui::Context, run: &PendingRun, answer: Answer) {
    let Some((queue, _)) = queue(app) else {
        app.set_err("The broker is not running. Nothing changed.");
        return;
    };
    let names = item_names(run);
    match answer {
        Answer::DenyWithComment(comment) => {
            if !queue.deny_with_comment(run.id, &comment) {
                app.set_err("The question no longer waits.");
            }
        }
        Answer::Deny => {
            if queue.deny(run.id) {
                app.set_ok(format!("Denied. {} gets a refusal.", run.agent));
            } else {
                app.set_err("The question no longer waits.");
            }
        }
        Answer::Once => app.allow_once_clicked(OwnerRequest::ApproveRun(run.clone()), ctx),
        Answer::Program => {
            if !offers_program(&run.question) {
                app.set_err("The question no longer offers this answer.");
                return;
            }
            app.ask_owner(OwnerRequest::ApproveProgram(run.clone()), Some(ctx));
        }
        Answer::Evaluate {
            offer,
            confirmations,
        } => {
            let same_offer = queue.evaluation_offer(run.id).as_ref() == Some(&offer);
            let same_bindings = offer.items.len() == confirmations.len()
                && offer
                    .items
                    .iter()
                    .zip(&confirmations)
                    .all(|(item, chosen)| {
                        item.confirmation.item_id == chosen.item_id
                            && item.confirmation.revision == chosen.revision
                            && item.confirmation.hosts == chosen.hosts
                    });
            if !same_offer || !same_bindings {
                app.set_err(
                    "The bouncer permission is no longer offered. Review the question again.",
                );
                return;
            }
            app.ask_owner(
                OwnerRequest::ApproveAndEvaluate {
                    run: run.clone(),
                    offer,
                    confirmations,
                },
                Some(ctx),
            );
        }
        Answer::InProject(action) | Answer::Production(action) => {
            let Some(project) = run.question.project.clone() else {
                app.set_err("This question has no project. Use Allow Once.");
                return;
            };
            let request = if matches!(answer, Answer::Production(_)) {
                OwnerRequest::AllowProduction {
                    run: run.clone(),
                    project,
                    action,
                }
            } else {
                OwnerRequest::ApproveInProject {
                    run: run.clone(),
                    project,
                    action,
                }
            };
            app.ask_owner(request, Some(ctx));
        }
        Answer::Development { item_id, name } => {
            if !queue.pending().iter().any(|r| r == run)
                || !(Choice::CorrectEnvironment {
                    item_id,
                    environment: RemoteEnvironment::Development,
                })
                .valid_for(&run.question)
            {
                app.set_err("The question no longer offers this correction.");
                return;
            }
            app.development_clicked(
                OwnerRequest::CorrectEnvironment {
                    run: run.clone(),
                    agent: run.agent.clone(),
                    item_id,
                    name,
                    environment: Environment::Development,
                },
                ctx,
            );
        }
        Answer::MarkProduction { item_id, name } => {
            if !queue.pending().iter().any(|r| r == run)
                || !(Choice::CorrectEnvironment {
                    item_id,
                    environment: RemoteEnvironment::Production,
                })
                .valid_for(&run.question)
            {
                app.set_err("The question no longer offers this correction.");
                return;
            }
            app.development_clicked(
                OwnerRequest::CorrectEnvironment {
                    run: run.clone(),
                    agent: run.agent.clone(),
                    item_id,
                    name,
                    environment: Environment::Production,
                },
                ctx,
            );
        }
        Answer::Never | Answer::AlwaysAsk => {
            let (stricter, message) = if answer == Answer::Never {
                (
                    StricterAnswer::NeverForAgent,
                    format!("Denied. {} never gets {names}.", run.agent),
                )
            } else {
                (
                    StricterAnswer::AlwaysAskForAgent,
                    format!("Denied. Each use of {names} by {} asks you.", run.agent),
                )
            };
            stricter_answer(app, &queue, run.id, stricter, &message);
        }
        Answer::Disconnect => {
            app.ui.decisions.disconnect = Some((Key::Run(run.id), run.agent.clone()));
        }
    }
}

/// The answer to a question of another Mac as its card names it (section 9.1). `None`
/// when the question has no project for a project answer.
pub(super) fn remote_choice(run: &PendingRun, answer: &Answer) -> Option<Choice> {
    let project_key = || {
        run.question
            .project
            .as_ref()
            .map(|project| project.key.clone())
    };
    Some(match answer {
        Answer::Deny => Choice::Deny,
        Answer::Once => Choice::ApproveOnce,
        // Only on this Mac: a card never offers it.
        Answer::Evaluate { .. } | Answer::Program => return None,
        Answer::DenyWithComment(comment) => Choice::DenyWithComment {
            comment: crate::broker::approvals::refusal_comment(comment),
        },
        Answer::InProject(action) => Choice::ApproveInProject {
            action: *action,
            project_key: project_key()?,
        },
        Answer::Production(action) => Choice::AllowProduction {
            action: *action,
            project_key: project_key()?,
        },
        Answer::Development { .. } => Choice::ApproveAsDevelopment,
        Answer::MarkProduction { .. } => Choice::ApproveAsProduction,
        Answer::Never => Choice::NeverForAgent,
        Answer::AlwaysAsk => Choice::AlwaysAskForAgent,
        Answer::Disconnect => Choice::Disconnect,
    })
}

/// Do the answer of the owner to a question of another Mac. An answer that gives
/// authority opens the owner check for `OwnerAction::AnswerRemoteQuestion`; a stricter
/// one goes at once. "Disconnect" asks once, as on this Mac.
pub(crate) fn apply_remote(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    remote: &RemoteQuestion,
    answer: Answer,
) {
    let run = &remote.question.run;
    if answer == Answer::Disconnect {
        app.ui.decisions.disconnect = Some((Key::Remote(remote.id), run.agent.clone()));
        return;
    }
    let Some(choice) = remote_choice(run, &answer) else {
        app.set_err("This question has no project. Use Allow Once.");
        return;
    };
    if !choice.valid_for(&run.question)
        || remote.question.record.expires_at
            <= std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |time| time.as_secs())
    {
        app.set_err("This question no longer offers this answer.");
        return;
    }
    if choice.needs_owner_check() {
        let Some(action) = remote_owner_action(&remote.question, &choice) else {
            app.set_err("This question does not offer this answer.");
            return;
        };
        app.ask_owner(
            OwnerRequest::AnswerRemoteQuestion {
                remote_id: remote.id,
                choice,
                action,
            },
            Some(ctx),
        );
    } else {
        app.answer_remote_question(remote.id, choice, None);
    }
}

impl DesktopApp {
    /// Send `choice` to the question `remote_id` of another Mac on a thread of its own:
    /// signed with the relay key of this Mac, with `proof` for an approving answer.
    pub(crate) fn answer_remote_question(
        &mut self,
        remote_id: u64,
        choice: Choice,
        proof: Option<crate::broker::approvals::OwnerProof>,
    ) {
        let Some(questions) = &self.owner.questions else {
            self.set_err("Questions through the relay are not running. Nothing was sent.");
            return;
        };
        let answering = match questions.answering(remote_id) {
            Ok(answering) => answering,
            Err(error) => {
                self.set_err(error.message());
                return;
            }
        };
        let asker = answering.question().card.asker.name.clone();
        let sending = &mut self.ui.decisions.sending;
        sending
            .tasks
            .push(Task::spawn(sending.repaint.clone(), move || {
                let result = answering.send(choice, proof);
                (asker, result)
            }));
    }

    /// Send an answer to a credential request of another Mac on a thread of its own
    /// (ADR 0049); [`Self::poll_remote_answers`] shows how the relay took it.
    pub(super) fn spawn_credential_answer(
        &mut self,
        send: impl FnOnce() -> Result<AnswerReceipt, AnswerError> + Send + 'static,
    ) {
        let sending = &mut self.ui.decisions.sending;
        sending
            .tasks
            .push(Task::spawn(sending.repaint.clone(), move || {
                (crate::questions::SENT_CREDENTIAL.to_owned(), send())
            }));
    }

    /// Each frame: the answers of the relay to the answers of this Mac.
    pub(crate) fn poll_remote_answers(&mut self, ctx: &egui::Context) {
        let sending = &mut self.ui.decisions.sending;
        sending.repaint = Some(ctx.clone());
        let mut done = Vec::new();
        sending.tasks.retain(|task| match task.poll() {
            TaskPoll::Waiting => true,
            TaskPoll::Done(result) => {
                done.push(Some(result));
                false
            }
            TaskPoll::Lost => {
                done.push(None);
                false
            }
        });
        if !sending.tasks.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        for result in done {
            match result {
                Some((label, Ok(_))) if label == crate::questions::SENT_CREDENTIAL => {
                    self.set_ok(crate::questions::SENT_CREDENTIAL);
                }
                Some((_, Ok(_))) => self.set_ok(crate::questions::worker::SENT),
                Some((_, Err(error))) => self.set_err(error.message()),
                None => self.set_err("The answer did not go to the relay. Try again."),
            }
        }
    }

    /// Wait until the answers of this Mac went to the relay, for a test.
    #[cfg(test)]
    pub(crate) fn settle_remote_answers_for_test(&mut self) {
        let ctx = egui::Context::default();
        let start = std::time::Instant::now();
        while !self.ui.decisions.sending.tasks.is_empty() {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "the answer hangs"
            );
            std::thread::sleep(Duration::from_millis(10));
            self.poll_remote_answers(&ctx);
        }
    }
}

fn stricter_answer(
    app: &mut DesktopApp,
    queue: &ApprovalQueue,
    run_id: u64,
    stricter: StricterAnswer,
    message: &str,
) {
    match app.owner_ui.session.deny_stricter(queue, run_id, stricter) {
        Ok(true) => app.set_ok(message),
        Ok(false) => app.set_err("The question no longer waits. Nothing changed."),
        Err(err) => app.set_err(err.message),
    }
}

/// "Disconnect AGENT…" asks once. It denies the question and revokes the agent: it
/// takes authority away, so it needs no owner check.
fn disconnect_sheet(app: &mut DesktopApp, ctx: &egui::Context) {
    let Some((key, agent)) = app.ui.decisions.disconnect.clone() else {
        return;
    };
    let mut confirm = false;
    let mut cancel = false;
    let response = kit::sheet(ctx, "disconnect-agent", 400.0, |ui| {
        kit::sheet_title(
            ui,
            &format!("Disconnect {agent}?"),
            Some(
                "Apassy denies this question, and the token of the agent stops working at once. You can connect it again later in Agents.",
            ),
        );
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                confirm = kit::button(ui, "Disconnect", Style::DestructiveProminent).clicked();
                cancel = kit::alert_cancel(ui).clicked();
            },
        );
    });
    if cancel || response.escape {
        app.ui.decisions.disconnect = None;
    }
    if confirm {
        app.ui.decisions.disconnect = None;
        confirm_disconnect(app, key, &agent);
    }
}

/// The confirmed "Disconnect AGENT…" of the question `key` (also of the native window,
/// ADR 0050): it denies the question and revokes the agent.
pub(crate) fn confirm_disconnect(app: &mut DesktopApp, key: Key, agent: &str) {
    let run_id = match key {
        Key::Run(run_id) => run_id,
        Key::Remote(remote_id) => {
            app.answer_remote_question(remote_id, Choice::Disconnect, None);
            return;
        }
        _ => return,
    };
    let Some((queue, _)) = queue(app) else {
        app.set_err("The broker is not running. Nothing changed.");
        return;
    };
    stricter_answer(
        app,
        &queue,
        run_id,
        StricterAnswer::Disconnect,
        &format!("{agent} is disconnected. Its token does not work."),
    );
}

// ---- Requests (ADR 0025 §6). ----

/// The detail of a credential request.
fn request_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    request: &CredentialRequest,
) {
    columns::detail_toolbar(ui, |_| {});
    let tree = FolderTree::load(app);
    let mut folder = app
        .ui
        .decisions
        .form
        .as_ref()
        .filter(|(id, _)| *id == request.id)
        .and_then(|(_, folder)| folder.clone());
    // A folder that is gone gives way to the top level.
    if folder
        .as_deref()
        .is_some_and(|uuid| tree.get(uuid).is_none())
    {
        folder = None;
    }
    // ADR 0049: the fields that the agent named. Without them (an open request after a
    // restart, before the agent asks again), one paste field as before.
    let fields = app
        .owner_ui
        .session
        .with_vault(|vault| vault.request_fields(request.id))
        .flatten();
    if let Some(fields) = fields {
        let answer = super::decisions_credential::local_detail(
            app,
            ui,
            pending,
            request,
            &fields,
            &tree,
            &mut folder,
        );
        app.ui.decisions.form = Some((request.id, folder.clone()));
        if let Some(answer) = answer {
            super::decisions_credential::apply_local(
                app,
                ui.ctx(),
                request,
                &fields,
                answer,
                folder.as_deref(),
            );
        }
        return;
    }
    let detected = detect::detect(&app.ui.decisions.paste.0);
    let ready = detected.len() == 1;
    let mut answer = None;
    bottom_bar(ui, ("request-bar", request.id), |ui| {
        request_bar(ui, ready, &mut answer);
    });
    decision_body(ui, ("request", request.id), |ui| {
        super::shell::banners(app, ui, pending);
        request_header(ui, request);
        kit::section(ui, None, None, |s| {
            s.labeled(
                "For",
                kit::text(&request.purpose, Font::Body).color(kit::palette().secondary),
            );
            s.row(|ui| get_it_at(ui, &request.where_to_get));
            s.row(|ui| saves_to(ui, request.id, &tree, &mut folder));
        });
        group_label(ui, "Key");
        paste_field(ui, &mut app.ui.decisions.paste.0);
        ui.add_space(-2.0);
        let typed = !app.ui.decisions.paste.0.trim().is_empty();
        match detected.as_slice() {
            [] if typed => kit::tone_note(ui, NOTHING_FOUND, Tone::Warning),
            [] => {}
            [found] => detected_row(ui, found, &request.name),
            many => kit::tone_note(
                ui,
                format!(
                    "The text has {} credentials. Paste one for this request.",
                    many.len()
                ),
                Tone::Warning,
            ),
        }
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            kit::paragraph(
                ui,
                format!(
                    "{} never sees the value. The bouncer decides each use of it.",
                    request.agent_name
                ),
                Font::Callout,
                kit::palette().secondary,
            );
        });
    });
    drop(detected);
    app.ui.decisions.form = Some((request.id, folder));
    // The field keeps no undo history: Cmd+Z never brings a paste back.
    super::forget_secret_field(ui.ctx(), REQUEST_FIELD);
    if let Some(answer) = answer {
        apply_request(app, ui.ctx(), request, answer);
    }
}

pub(super) fn request_header(ui: &mut egui::Ui, request: &CredentialRequest) {
    detail_header(
        ui,
        &Mark::Agent(request.agent_name.clone()),
        &request_title(request),
        |ui| {
            ui.label(
                kit::text(request_project(request), Font::Body).color(kit::palette().secondary),
            );
        },
    );
}

/// "Saves to": the folder as a plain value, as in the mockup, and "Change" with a menu
/// of the folders.
pub(super) fn saves_to(ui: &mut egui::Ui, id: u64, tree: &FolderTree, folder: &mut Option<String>) {
    let label = tree.path_label(folder.as_deref());
    egui::Sides::new().shrink_left().show(
        ui,
        |ui| ui.label(kit::text("Saves to", Font::Body).color(kit::palette().label)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let change = kit::small_button(ui, "Change", Style::Link);
            ui.ctx().accesskit_node_builder(change.id, |node| {
                node.set_label(format!("Change the folder, now {label}"));
            });
            egui::Popup::menu(&change)
                .id(egui::Id::new(("request-folder", id)))
                .show(|ui| {
                    ui.set_min_width(180.0);
                    for (choice, name) in tree.choices() {
                        if ui.selectable_label(*folder == choice, name).clicked() {
                            *folder = choice;
                            ui.close();
                        }
                    }
                });
            ui.add(
                Label::new(kit::text(&label, Font::Body).color(kit::palette().secondary))
                    .truncate(),
            );
        },
    );
}

/// "Get it at" on one line, as in the mockup: the text of the agent with its domain in
/// medium weight. When the text does not start with its real domain (user info such as
/// `stripe.com@`, or no domain), the domain in bold comes first and the whole text under
/// it. Not a link: the text came from an agent, and a link can hide where it goes.
pub(super) fn get_it_at(ui: &mut egui::Ui, where_to_get: &str) {
    let domains = where_domains(where_to_get);
    let plain = where_to_get
        .strip_prefix("https://")
        .or_else(|| where_to_get.strip_prefix("http://"))
        .unwrap_or(where_to_get);
    if let [domain] = domains.as_slice()
        && !plain.contains(char::is_whitespace)
        && plain.len() <= 80
        && let Some(rest) = plain.strip_prefix(domain.as_str())
        && (rest.is_empty() || rest.starts_with('/'))
    {
        egui::Sides::new().shrink_right().show(
            ui,
            |ui| ui.label(kit::text("Get it at", Font::Body).color(kit::palette().label)),
            |ui| {
                let mut job = egui::text::LayoutJob::default();
                kit::medium(domain, Font::Body)
                    .color(kit::palette().label)
                    .append_to(
                        &mut job,
                        ui.style(),
                        egui::FontSelection::Default,
                        Align::Center,
                    );
                kit::text(rest, Font::Body)
                    .color(kit::palette().secondary)
                    .append_to(
                        &mut job,
                        ui.style(),
                        egui::FontSelection::Default,
                        Align::Center,
                    );
                ui.add(Label::new(job).truncate())
                    .on_hover_text("Apassy opens no link. Check the domain before you sign in.")
            },
        );
        return;
    }
    egui::Sides::new().shrink_right().show(
        ui,
        |ui| ui.label(kit::text("Get it at", Font::Body).color(kit::palette().label)),
        |ui| {
            let shown = if domains.is_empty() {
                kit::text(
                    if where_to_get.is_empty() {
                        "The agent did not say"
                    } else {
                        "No domain in the text"
                    },
                    Font::Body,
                )
                .color(kit::palette().secondary)
            } else {
                kit::medium(domains.join(", "), Font::Body).color(kit::palette().label)
            };
            ui.add(Label::new(shown).truncate())
        },
    );
    if !where_to_get.is_empty() && domains.first().map(String::as_str) != Some(where_to_get) {
        ui.add(
            Label::new(kit::text(where_to_get, Font::Callout).color(kit::palette().secondary))
                .wrap()
                .selectable(false),
        );
    }
    if !domains.is_empty() {
        ui.add(
            Label::new(
                kit::text(
                    "Apassy opens no link. Check the domain before you sign in.",
                    Font::Callout,
                )
                .color(kit::palette().tertiary),
            )
            .wrap(),
        );
    }
}

/// The masked paste field of a request.
fn paste_field(ui: &mut egui::Ui, value: &mut String) {
    super::presize(value, super::SECRET_VALUE_CAPACITY);
    let response = ui.add(
        TextEdit::multiline(value)
            .password(true)
            .id(super::secret_field_id(REQUEST_FIELD))
            .char_limit(super::SECRET_VALUE_CAPACITY / 4)
            .font(egui::TextStyle::Monospace)
            .hint_text(kit::text("Paste the key", Font::Mono).color(kit::palette().tertiary))
            .margin(kit::FIELD_MARGIN)
            .desired_rows(3)
            .desired_width(f32::INFINITY),
    );
    ui.ctx().accesskit_node_builder(response.id, |node| {
        node.set_label("Paste the requested credential");
    });
}

/// What Apassy found in the paste, as New Credential shows it: the provider tile, the
/// name of the request, the provider, the variable, the host, and the environment.
fn detected_row(ui: &mut egui::Ui, found: &Detected, name: &str) {
    let provider = found
        .provider
        .as_deref()
        .and_then(crate::vault::providers::find)
        .map_or_else(|| found.kind.label().to_owned(), |p| p.label.clone());
    let (cap, red) =
        super::new_credential::row_cap(found).unwrap_or(("Production by default", false));
    kit::section(ui, None, None, |s| {
        s.row(|ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                kit::tile(
                    ui,
                    &super::credential_tile(found.kind, &provider, name),
                    32.0,
                );
                ui.vertical(|ui| {
                    ui.set_width((ui.available_width() - 150.0).max(80.0));
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.add(
                        Label::new(kit::medium(name, Font::Body).color(kit::palette().label))
                            .truncate(),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(super::new_credential::row_line(found))
                                .font(egui::FontId::monospace(11.5))
                                .color(kit::palette().secondary),
                        )
                        .truncate(),
                    );
                });
                kit::cap(ui, cap, red);
            });
        });
    });
}

/// The bar of a request: Not Now and Save.
pub(super) fn request_bar(ui: &mut egui::Ui, ready: bool, answer: &mut Option<RequestAnswer>) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let save = ui
            .add_enabled_ui(ready, |ui| bar_button(ui, "Save", Bar::Main))
            .inner
            .on_disabled_hover_text("Paste the key to save it.")
            .on_hover_text("Save adds a new credential. Apassy shows no value.");
        if save.clicked() {
            *answer = Some(RequestAnswer::Save);
        }
        if bar_button(ui, "Not Now", Bar::Plain).clicked() {
            *answer = Some(RequestAnswer::NotNow);
        }
    });
}

/// Answer a credential request. Save adds the pasted credential with the origin of the
/// request and settles the request with it; Not Now dismisses it. Neither needs the
/// owner check: no authority moves. The paste is erased after either.
pub(crate) fn apply_request(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    request: &CredentialRequest,
    answer: RequestAnswer,
) {
    match answer {
        RequestAnswer::NotNow => {
            erase_paste(app, ctx);
            let result = app.owner_ui.session.dismiss_credential_request(request.id);
            let _ = app.apply(
                result,
                &format!("Not now. {} gets no {}.", request.agent_name, request.name),
            );
        }
        RequestAnswer::Save => {
            let mut detected = detect::detect(&app.ui.decisions.paste.0);
            if detected.len() != 1 {
                drop(detected);
                app.set_err("Paste one credential for this request. Nothing was saved.");
                return;
            }
            let mut found = detected.remove(0);
            drop(detected);
            found.title.clone_from(&request.name);
            let tree = FolderTree::load(app);
            let folder = app
                .ui
                .decisions
                .form
                .as_ref()
                .filter(|(id, _)| *id == request.id)
                .and_then(|(_, folder)| folder.clone())
                .filter(|uuid| tree.get(uuid).is_some());
            let result =
                app.owner_ui
                    .session
                    .save_credential_request(request.id, &found, folder.as_deref());
            drop(found);
            match result {
                Ok(item) => {
                    erase_paste(app, ctx);
                    app.set_ok(format!(
                        "Saved {}{} for {}. The bouncer decides each use.",
                        item.title,
                        tree.in_folder(folder.as_deref()),
                        request.agent_name
                    ));
                }
                // The paste stays, so the owner can choose another folder.
                Err(err) => app.set_err(err.message),
            }
        }
    }
}

// ---- Suggestions (ADR 0025 §5). ----

/// The detail of a suggestion.
fn suggestion_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[PendingRun],
    correction: &Correction,
    item: &OwnerSummary,
) {
    columns::detail_toolbar(ui, |_| {});
    let mut answer = None;
    bottom_bar(ui, ("suggestion-bar", correction.id), |ui| {
        suggestion_bar(ui, app, correction, &mut answer);
    });
    decision_body(ui, ("suggestion", correction.id), |ui| {
        super::shell::banners(app, ui, pending);
        let tile = item_tile(app, item.id, &item.name);
        detail_header(
            ui,
            &Mark::Tile(tile),
            &suggestion_question(correction, &item.name, item.kind),
            |ui| {
                ui.label(
                    kit::text("Apassy noticed this from how agents use it.", Font::Body)
                        .color(kit::palette().secondary),
                );
            },
        );
        let facts = fact_rows(&correction.facts);
        if !facts.is_empty() {
            kit::section(ui, None, None, |s| {
                for (label, value) in &facts {
                    s.labeled(
                        label,
                        kit::text(value, Font::Body).color(kit::palette().secondary),
                    );
                }
            });
            ui.add_space(-18.0);
        }
        ui.horizontal(|ui| {
            ui.add_space(6.0);
            kit::paragraph(
                ui,
                suggestion_note(correction),
                Font::Callout,
                kit::palette().secondary,
            );
        });
    });
    if let Some(answer) = answer {
        apply_suggestion(app, ui.ctx(), correction, &item.name, answer);
    }
}

/// The note under the facts: what holds until the owner answers.
pub(crate) fn suggestion_note(correction: &Correction) -> String {
    match (correction.kind, correction.proposed.as_str()) {
        (CorrectionKind::Project, project) => {
            format!("With the project {project}, a use in another project asks you.")
        }
        (CorrectionKind::Environment, "production") => match raised_from(correction) {
            Some(before) => format!(
                "Apassy treats it as production until you answer. Ignore makes it {} again.",
                before.as_str()
            ),
            None => "Production makes the bouncer more careful with it.".to_owned(),
        },
        (CorrectionKind::Environment, _) => {
            "Until you answer, the bouncer treats it as production and asks more often.".to_owned()
        }
    }
}

/// The bar of a suggestion: Ignore on the left; a caption; the choices, the proposal as
/// the main button.
fn suggestion_bar(
    ui: &mut egui::Ui,
    app: &DesktopApp,
    correction: &Correction,
    answer: &mut Option<SuggestionAnswer>,
) {
    let choices = suggestion_choices(correction);
    let mut checked: Vec<&str> = choices
        .iter()
        .filter(|(_, choice)| suggestion_needs_check(app, correction, *choice))
        .map(|(label, _)| label.as_str())
        .collect();
    if suggestion_needs_check(app, correction, SuggestionAnswer::Ignore) {
        checked.push("Ignore");
    }
    let caption = match checked.as_slice() {
        [] => String::new(),
        [one] => format!(concat!("{} needs ", crate::owner_check!(), "."), one),
        [first, second, ..] => format!(
            concat!("{} and {} need ", crate::owner_check!(), "."),
            first, second
        ),
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if bar_button(ui, "Ignore", Bar::Plain).clicked() {
            *answer = Some(SuggestionAnswer::Ignore);
        }
        ui.add_space(4.0);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            for (index, (label, choice)) in choices.iter().enumerate() {
                let kind = if index == 0 { Bar::Main } else { Bar::Plain };
                if bar_button(ui, label, kind).clicked() {
                    *answer = Some(*choice);
                }
            }
            ui.add_space(8.0);
            bar_caption(ui, &caption);
        });
    });
}

/// Answer a suggestion. An answer that leaves the credential at an environment other
/// the vault finds too loose opens the owner check; the others act at once.
pub(crate) fn apply_suggestion(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    correction: &Correction,
    name: &str,
    answer: SuggestionAnswer,
) {
    let (settle, chosen, result) = suggestion_outcome(correction, answer);
    if suggestion_needs_check(app, correction, answer)
        && let Some(environment) = result
    {
        app.ask_owner(
            OwnerRequest::AnswerSuggestion {
                correction_id: correction.id,
                item_id: correction.item_id,
                name: name.to_owned(),
                answer: settle,
                chosen,
                environment,
            },
            Some(ctx),
        );
        return;
    }
    let outcome = app.owner_ui.session.answer_correction(
        correction.id,
        correction.item_id,
        settle,
        chosen,
        None,
    );
    match outcome {
        Ok(Some(environment)) => app.set_ok(format!("{name} is {}.", environment.as_str())),
        Ok(None) if settle == CorrectionAnswer::Accepted => app.set_ok(format!(
            "{name} is limited to {}. A use in another project asks you.",
            correction.proposed
        )),
        Ok(None) => app.set_ok("Ignored. Apassy does not suggest this again."),
        Err(err) => app.set_err(err.message),
    }
}

fn access_detail(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    r: &crate::vault::access_once::AccessRecord,
) {
    use crate::questions::access_request::{Choice, Delivery, HostSource};
    let c = &r.card.card;
    columns::detail_toolbar(ui, |ui| {
        ui.heading("Access request");
    });
    columns::detail_body(ui, ("access-request", r.id), |ui| {
        ui.ctx().request_repaint_after(Duration::from_secs(1));
        let export_note = app.owner.questions.as_ref().and_then(|q| {
            let view = q.view();
            view.access_local_only
                .get(&r.id)
                .cloned()
                .or_else(|| {
                    view.problem.map(|p| {
                        format!(
                            concat!(
                                "Review on this ",
                                crate::computer!(),
                                ". Remote publication is unavailable: {p}"
                            ),
                            p = p
                        )
                    })
                })
                .or_else(|| {
                    (!view.on).then(|| {
                        concat!(
                            "Review on this ",
                            crate::computer!(),
                            ". The relay connection is not ready."
                        )
                        .into()
                    })
                })
        });
        if let Some(note) = export_note {
            ui.label(note);
        }
        if c.team_id == "local" {
            ui.label(concat!(
                "Review on this ",
                crate::computer!(),
                ". Connect an iPhone before creating a request to send there."
            ));
        }
        ui.heading(format!(
            "{} (id {}) asks for {}",
            c.agent.name, c.agent.id, c.item.name
        ));
        ui.label(format!("{} · Asked on {}", c.vault_name, c.asker.name));
        ui.strong(concat!(crate::desktop_app!(), "-verified fields"));
        ui.label(format!(
            "Agent id {} · Item {} / {} · revision {}",
            c.agent.id, c.item.local_id, c.item.uuid, c.item.revision
        ));
        ui.label(format!(
            concat!(crate::computer_cap!(), " {} · Vault {}"),
            c.asker.device, c.vault_id
        ));
        if c.agent.host.is_none() {
            ui.label("Agent host: unknown");
        }
        if let Some(host) = &c.agent.host {
            ui.label(format!(
                "{}: {}",
                if c.agent.host_source == HostSource::AgentClaimed {
                    "Agent-reported host (not verified)"
                } else {
                    "Connection label (not executable attestation)"
                },
                host
            ));
        }
        ui.label(format!("Environment: {:?}", c.item.environment));
        // ADR 0049: every variable that the run gets.
        ui.label(format!(
            "Variables: {}",
            crate::questions::access_request::display_text(&c.item.binding_name)
        ));
        if c.item.delivery == Delivery::RealValue {
            ui.label("Real value reaches the process. Reviewed destinations do not confine its networking.");
        } else {
            ui.label("Placeholder restricted to these exact hosts and ports before expiry.");
        }
        ui.label(format!(
            "Project: {}",
            c.project
                .as_ref()
                .map_or("Incomplete", |p| p.label.as_str())
        ));
        if let Some(project) = &c.project {
            ui.label(format!(
                "Project identity: {}",
                crate::questions::access_request::display_text(&project.key)
            ));
        }
        ui.label(format!(
            "Folder: {}",
            crate::questions::access_request::display_text(&c.cwd)
        ));
        ui.strong(concat!(
            "Requested scope; checked against ",
            crate::desktop_app!(),
            " policy"
        ));
        ui.label(format!(
            "Action: {}",
            c.action.map_or("Incomplete", |a| match a {
                crate::questions::access_request::Action::Read => "Read",
                crate::questions::access_request::Action::Change => "Change",
                crate::questions::access_request::Action::Deploy => "Deploy",
                crate::questions::access_request::Action::Delete => "Delete",
            })
        ));
        for host in &c.hosts {
            ui.label(host);
        }
        ui.separator();
        ui.strong("The agent says");
        ui.label(&c.reason);
        ui.separator();
        ui.label(format!(
            "Expires: {}",
            crate::vault::format_utc(c.expires_at)
        ));
        ui.label(
            "Allows one scoped use attempt. The bouncer still checks the command and may ask you.",
        );
        ui.label("One attempt can make multiple network calls. No durable grant, remembered answer, production allowance or evaluation permission is saved.");
        if let Some(reason) = &c.local_review_reason {
            ui.label(format!("Review access on {}: {}", c.asker.name, reason));
        }
        let status = app
            .owner_ui
            .session
            .with_vault(|v| v.access_status(c.agent.id.parse().unwrap_or(0), r.id).ok())
            .flatten();
        if let Some(receipt) = &r.receipt {
            if let Some(line) = receipt_answered_line(receipt) {
                ui.strong(line);
            } else {
                ui.strong("Access request ended without an answer");
            }
            ui.label(format!(
                "{:?} · Consent history; live permit: {}",
                receipt.outcome,
                status.as_ref().map_or("unavailable", |s| s.permit.as_str())
            ));
        }
        let live = status.as_ref().is_some_and(|s| s.state == "open") && unix_now() < c.expires_at;
        if ui
            .add_enabled(
                live && c.valid_answers.contains(&Choice::AllowOnce),
                egui::Button::new("Allow once"),
            )
            .clicked()
        {
            app.ask_owner(
                OwnerRequest::AllowAccessOnce {
                    request_id: r.id,
                    digest: r.card.digest.clone(),
                },
                Some(ui.ctx()),
            );
        }
        ui.add_space(12.0);
        if ui.add_enabled(live, egui::Button::new("Deny")).clicked() {
            match app.owner_ui.session.deny_access_request(r.id) {
                Ok(()) => app.set_ok("Denied."),
                Err(e) => app.set_err(e.message),
            }
        }
        if ui
            .add_enabled(
                live,
                egui::Button::new(concat!("Grant access on this ", crate::computer!(), "…")),
            )
            .clicked()
        {
            app.ask_owner(
                OwnerRequest::GrantRequest {
                    request_id: r.id,
                    agent_id: c.agent.id.parse().unwrap_or(0),
                    item_id: c.item.local_id.parse().unwrap_or(0),
                    agent_name: c.agent.name.clone(),
                    item_name: c.item.name.clone(),
                    place: crate::vault::GrantPlace::Folder(c.cwd.clone()),
                    mode: crate::vault::ExecMode::Bouncer,
                },
                Some(ui.ctx()),
            );
        }
    });
}

/// "Answered on DEVICE" of the receipt of an access request, with "(Apple Watch)" after
/// the name of a watch (ADR 0039). `None`: the request ended without an answer.
fn receipt_answered_line(receipt: &crate::questions::access_request::Receipt) -> Option<String> {
    let device = receipt.device_name.as_ref()?;
    Some(
        if receipt.device_kind == Some(crate::questions::access_request::DeviceKind::Watch) {
            format!(
                "Answered on {}",
                crate::questions::device_link::watch_label(device)
            )
        } else {
            format!("Answered on {device}")
        },
    )
}

#[cfg(test)]
mod answered_tests {
    use super::*;
    use crate::questions::{QuestionsView, RemoteAnswered};
    use crate::vault::TrustedDeviceKind;

    #[test]
    fn a_remote_answer_shows_answered_on_its_device_for_ten_minutes() {
        let answered = |run_id, device: &str, at| RemoteAnswered {
            run_id,
            agent: "claude-code".to_owned(),
            device_name: device.to_owned(),
            device_kind: TrustedDeviceKind::Iphone,
            kind: "approve_once".to_owned(),
            at,
        };
        let view = QuestionsView {
            answered: vec![
                answered(1, "Old iPhone", 1_000),
                answered(2, "Test iPhone", 2_000),
                answered(3, "Mac\u{202E}mini", 2_100),
            ],
            ..QuestionsView::default()
        };
        assert_eq!(
            answered_lines(&view, 2_200),
            [
                "claude-code: Answered on Mac?mini",
                "claude-code: Answered on Test iPhone"
            ]
        );
        assert!(answered_lines(&view, 2_100 + ANSWERED_SHOWN_FOR + 1).is_empty());
        assert_eq!(
            answered(2, "Test iPhone", 0).line(),
            "Answered on Test iPhone"
        );
    }

    #[test]
    fn an_access_answer_from_a_watch_names_the_watch() {
        use crate::questions::access_request::{DeviceKind, Outcome, Receipt, ReceiptChoice};
        let receipt = |kind: Option<DeviceKind>, name: Option<&str>| Receipt {
            vault_id: "6f1c2d3e-4a5b-4c6d-8e7f-0123456789ab".to_owned(),
            team_id: "t_7k2m5q4x3c".to_owned(),
            qid: "q_synthetic".to_owned(),
            request_id: "1".to_owned(),
            asker: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d".to_owned(),
            digest: "synthetic".to_owned(),
            outcome: Outcome::AllowedOnce,
            answered_by: Some("6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b".to_owned()),
            device_name: name.map(str::to_owned),
            device_kind: kind,
            kind: Some(ReceiptChoice::AllowOnce),
            at: 1,
            expires_at: 2,
        };
        assert_eq!(
            receipt_answered_line(&receipt(Some(DeviceKind::Watch), Some("Test Watch"))).as_deref(),
            Some("Answered on Test Watch (Apple Watch)")
        );
        assert_eq!(
            receipt_answered_line(&receipt(Some(DeviceKind::Iphone), Some("Test iPhone")))
                .as_deref(),
            Some("Answered on Test iPhone")
        );
        assert_eq!(receipt_answered_line(&receipt(None, None)), None);
    }
}

/// One question of the small window: of this computer, or of another computer of the
/// account (ALERT-01).
#[derive(Debug, Clone)]
enum Prompt {
    /// Boxed, like `Remote`: a question of this computer is a large value too.
    Local(Box<Waiting>),
    /// Boxed: the card of another computer is much larger than a question of this one.
    Remote(Box<RemoteWaiting>),
}

impl Prompt {
    /// The question as the window draws it, with its time left.
    fn waiting(&self) -> Waiting {
        match self {
            Self::Local(waiting) => (**waiting).clone(),
            Self::Remote(remote) => Waiting {
                run: remote.run().clone(),
                left: remote.left,
            },
        }
    }

    /// The decision of the main window that the question is.
    fn key(&self) -> Key {
        match self {
            Self::Local(waiting) => Key::Run(waiting.run.id),
            Self::Remote(remote) => Key::Remote(remote.question.id),
        }
    }

    /// "from MAC" for a question of another computer.
    fn subtitle(&self) -> Option<String> {
        match self {
            Self::Local(_) => None,
            Self::Remote(remote) => Some(remote_subtitle(&remote.question)),
        }
    }

    /// The question as the window remembers its check ([`Attempt`]).
    fn attempt(&self) -> Attempt {
        match self {
            Self::Local(waiting) => Attempt::Run(waiting.run.id),
            Self::Remote(remote) => remote_attempt(remote),
        }
    }

    /// The question as an owner check names it.
    fn target(&self) -> QuestionTarget {
        match self {
            Self::Local(waiting) => QuestionTarget::Run(waiting.run.id),
            Self::Remote(remote) => QuestionTarget::Remote(remote.question.id),
        }
    }

    fn run(&self) -> &PendingRun {
        match self {
            Self::Local(waiting) => &waiting.run,
            Self::Remote(remote) => remote.run(),
        }
    }

    /// The owner check of Allow once that the window starts by itself, with the source
    /// whose click the global window would cover. `None` for a question that keeps its
    /// buttons only: a cloud run, a question that labels an unknown credential (its
    /// answers are "Allow as dev" and "Allow as prod"), a question without Allow once,
    /// and a question of another computer whose card does not name an eligible reason.
    fn automatic_check(&self) -> Option<(OwnerRequest, LocalWindowSource)> {
        let run = self.run();
        if is_cloud(run) || run.question.classifiable_item().is_some() {
            return None;
        }
        match self {
            Self::Local(waiting) => {
                run.question
                    .valid_answers
                    .contains(&AnswerKind::Once)
                    .then(|| {
                        (
                            OwnerRequest::ApproveRun(waiting.run.clone()),
                            LocalWindowSource::AllowOnceClick,
                        )
                    })
            }
            Self::Remote(remote) => {
                // The run that a card names has no reason: the receiving computer cannot
                // tell a cloud run from it. Only a card whose asker names an eligible
                // kind of reason starts by itself; a card without one (v1) keeps its
                // buttons.
                let reason = remote.question.question.card.reason_kind();
                if reason.is_none_or(|kind| {
                    kind == crate::broker::route_diagnostics::ReasonKind::CloudAgent
                }) {
                    return None;
                }
                let choice = Choice::ApproveOnce;
                if !choice.valid_for(&run.question) || !choice.needs_owner_check() {
                    return None;
                }
                let action = remote_owner_action(&remote.question.question, &choice)?;
                Some((
                    OwnerRequest::AnswerRemoteQuestion {
                        remote_id: remote.question.id,
                        choice,
                        action,
                    },
                    LocalWindowSource::LocalOwner,
                ))
            }
        }
    }
}

/// The [`Attempt`] of a question of another computer.
fn remote_attempt(remote: &RemoteWaiting) -> Attempt {
    let card = &remote.question.question.card;
    Attempt::Remote {
        asker: card.asker.device.clone(),
        digest: card.digest.clone(),
    }
}

/// The question that an owner request answers, for a request that an answer of the
/// floating window opens.
fn request_target(request: &OwnerRequest) -> Option<QuestionTarget> {
    match request {
        OwnerRequest::ApproveRun(run)
        | OwnerRequest::ApproveAndRemember(run)
        | OwnerRequest::ApproveProgram(run)
        | OwnerRequest::ApproveAndEvaluate { run, .. }
        | OwnerRequest::ApproveInProject { run, .. }
        | OwnerRequest::AllowProduction { run, .. }
        | OwnerRequest::CorrectEnvironment { run, .. } => Some(QuestionTarget::Run(run.id)),
        OwnerRequest::AnswerRemoteQuestion { remote_id, .. } => {
            Some(QuestionTarget::Remote(*remote_id))
        }
        _ => None,
    }
}

/// The owner check of the shown question, as the floating window draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Checking {
    /// Touch ID or system authentication runs, or Apassy asks the helper whether Touch
    /// ID can. `action`: the answer that the check gives ([`pending_answer`]).
    Waiting { action: String },
    /// The passphrase field. `working`: Apassy checks the passphrase now. `message`: the
    /// result of the last try. `touch_id`: "Use Touch ID" can start it again.
    Passphrase {
        action: String,
        working: bool,
        message: Option<String>,
        touch_id: bool,
    },
}

/// The answer that an owner check of the floating window gives, in a few words: "Allow
/// once", "Allow Read in acme-billing", "Allow as dev: Stripe key" (the credential that
/// it labels).
fn pending_answer(request: &OwnerRequest, run: &PendingRun) -> String {
    let label = |production: bool, name: &str| {
        let answer = if production {
            "Allow as prod"
        } else {
            "Allow as dev"
        };
        if name.is_empty() {
            answer.to_owned()
        } else {
            format!("{answer}: {name}")
        }
    };
    let project = || {
        run.question
            .project
            .as_ref()
            .map_or_else(String::new, |project| short(&project.label))
    };
    let in_project =
        |action: ActionKind| format!("Allow {} in {}", action_label(action), project());
    let production = |action: ActionKind| {
        format!(
            "Allow production: {} in {}",
            action_label(action),
            project()
        )
    };
    match request {
        OwnerRequest::ApproveProgram(_) => "Allow This Program".to_owned(),
        OwnerRequest::ApproveInProject { action, .. } => in_project(*action),
        OwnerRequest::AllowProduction { action, .. } => production(*action),
        OwnerRequest::CorrectEnvironment {
            environment, name, ..
        } => label(*environment == Environment::Production, name),
        OwnerRequest::AnswerRemoteQuestion { choice, .. } => match choice {
            Choice::ApproveInProject { action, .. } => in_project(*action),
            Choice::AllowProduction { action, .. } => production(*action),
            Choice::ApproveAsDevelopment | Choice::ApproveAsProduction => label(
                matches!(choice, Choice::ApproveAsProduction),
                run.question
                    .classifiable_item()
                    .map_or("", |item| item.name.as_str()),
            ),
            _ => "Allow once".to_owned(),
        },
        _ => "Allow once".to_owned(),
    }
}

/// What the owner did in the check of the floating window.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct CheckInput {
    /// Cancel: the check ends, and nothing is answered.
    cancel: bool,
    /// Enter or Allow in the passphrase field.
    confirm: bool,
    /// "Use Touch ID", or "Use system authentication" on Linux.
    system: bool,
    /// The owner typed in the passphrase field.
    typed: bool,
}

/// The owner check of `prompt` that the window shows: a check whose question is this
/// one, as it waits now.
fn window_check(app: &DesktopApp, prompt: &Prompt) -> Option<Checking> {
    let dialog = app.owner.check.as_ref()?;
    let question = dialog.question.as_ref()?;
    if !shows(prompt, question) {
        return None;
    }
    let action = pending_answer(&dialog.request, &question.run);
    let running = dialog.running.as_ref().map(|(method, _, _)| *method);
    let touch_id = app.owner.helper.is_some();
    Some(match running {
        Some(CheckMethod::Passphrase) => Checking::Passphrase {
            action,
            working: true,
            message: None,
            touch_id,
        },
        Some(_) => Checking::Waiting { action },
        None if app.owner.check_probe.is_some() => Checking::Waiting { action },
        None => Checking::Passphrase {
            action,
            working: false,
            message: dialog.message.clone(),
            touch_id,
        },
    })
}

/// Each frame, before the window shows a question: forget the questions that went, and
/// end the check of a question that the window no longer shows as it was (answered on
/// another device, expired, or replaced under the same number). Ending it stops Touch ID
/// through its `AuthCancel`, and its proof is never used.
fn follow_window_check(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    waiting: &[Waiting],
    remote: &[RemoteWaiting],
    shown: Option<&Prompt>,
) {
    let present: std::collections::HashSet<Attempt> = waiting
        .iter()
        .map(|waiting| Attempt::Run(waiting.run.id))
        .chain(remote.iter().map(remote_attempt))
        .collect();
    app.ui
        .decisions
        .started
        .retain(|attempt| present.contains(attempt));
    let Some(question) = app
        .owner
        .check
        .as_ref()
        .and_then(|dialog| dialog.question.as_ref())
    else {
        return;
    };
    if shown.is_some_and(|prompt| shows(prompt, question)) {
        return;
    }
    // The question keeps its place in `started`: its check never starts by itself again.
    app.close_owner_check(Some(ctx));
}

/// True when the floating window shows `question` now, as the check began: first in
/// the window, unexpired and unchanged. The owner check of the window counts its passed
/// check only then ([`DesktopApp::poll_owner_flows`], before the window draws).
pub(super) fn window_shows_question(app: &DesktopApp, question: &WindowQuestion) -> bool {
    let pending = queue(app)
        .map(|(queue, _)| queue.pending())
        .unwrap_or_default();
    let waiting = waiting(app, &pending);
    let remote = remote_waiting(app);
    prompt_queue(&waiting, &remote, &app.ui.decisions.arrivals)
        .is_some_and(|(prompt, _)| shows(&prompt, question))
}

/// `prompt` is the question of `question`, unchanged.
fn shows(prompt: &Prompt, question: &WindowQuestion) -> bool {
    prompt.target() == question.target && *prompt.run() == question.run
}

/// Another owner check, a Touch ID unlock or setup, or "Disconnect AGENT…" is open.
fn owner_busy(app: &DesktopApp) -> bool {
    app.owner.check.is_some()
        || app.owner.check_probe.is_some()
        || app.owner.unlock.unlocking.is_some()
        || app.owner.unlock.changing.is_some()
        || app.ui.decisions.disconnect.is_some()
}

/// The window shows `prompt`: start its owner check of Allow once, once per question,
/// when nothing else checks the owner (ADR 0030, amendment 2026-12-02). Touch ID starts
/// at once; without it the window shows a passphrase field. While the global window
/// would cover a click on Allow, nothing starts: no approval ever comes without an owner
/// action, and one click answers.
fn start_window_check(app: &mut DesktopApp, ctx: &egui::Context, prompt: &Prompt) {
    let attempt = prompt.attempt();
    if app.ui.decisions.started.contains(&attempt) || owner_busy(app) {
        return;
    }
    let Some((request, click)) = prompt.automatic_check() else {
        app.ui.decisions.started.insert(attempt);
        return;
    };
    if app.owner_gate().window_covers(&request.action(), click) {
        return;
    }
    app.ui.decisions.started.insert(attempt);
    app.prepare_owner(request, Some(ctx), false);
    if let Some(dialog) = app.owner.check.as_mut() {
        dialog.question = Some(WindowQuestion {
            target: prompt.target(),
            run: prompt.run().clone(),
            automatic: true,
        });
    }
    // Never the global window: this source covers nothing.
    app.start_local_owner(LocalWindowSource::QuestionShown, false, ctx);
    ctx.request_repaint();
}

/// Stable oldest-first selection of the questions of this computer and of the other
/// computers, in the order the window first saw them ([`Arrivals`]); answered, expired,
/// and replaced entries disappear, and so does a question of another computer that this
/// computer answered already.
fn prompt_queue(
    waiting: &[Waiting],
    remote: &[RemoteWaiting],
    arrivals: &Arrivals,
) -> Option<(Prompt, usize)> {
    let local = waiting.iter().filter(|w| !w.left.is_zero()).map(|w| {
        (
            (arrivals.order(Key::Run(w.run.id)), w.left, 0u8, w.run.id),
            Prompt::Local(Box::new(w.clone())),
        )
    });
    let other = remote
        .iter()
        .filter(|r| !r.left.is_zero() && r.question.sent.is_none())
        .map(|r| {
            (
                (
                    arrivals.order(Key::Remote(r.question.id)),
                    r.left,
                    1u8,
                    r.question.id,
                ),
                Prompt::Remote(Box::new(r.clone())),
            )
        });
    let all: Vec<_> = local.chain(other).collect();
    let count = all.len();
    all.into_iter()
        .min_by_key(|(order, _)| *order)
        .map(|(_, first)| (first, count))
}

pub(super) fn floating_prompt(app: &mut DesktopApp, ctx: &egui::Context, pending: &[PendingRun]) {
    if let Some(dialog) = app.owner.check.as_ref()
        && matches!(dialog.request, OwnerRequest::BrowserDebugging { .. })
    {
        let identity = dialog.identity;
        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of(("browser-owner-question", identity)),
            egui::ViewportBuilder::default()
                .with_title("Apassy")
                .with_inner_size(PROMPT_SIZE)
                .with_always_on_top()
                .with_active(false),
            |ui, class| {
                if class == egui::ViewportClass::EmbeddedWindow {
                    return; // The main owner sheet already shows this question.
                }
                prompt_frame(ui, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        super::owner_check_view::browser_question(app, ui);
                    });
                });
            },
        );
        // Unit tests draw the window without AppKit.
        #[cfg(all(target_os = "macos", not(test)))]
        crate::desktop::question_window::lift();
        return;
    }
    let waiting = waiting(app, pending);
    let remote = remote_waiting(app);
    app.ui.decisions.arrivals.note(&waiting, &remote);
    let head = prompt_queue(&waiting, &remote, &app.ui.decisions.arrivals);
    follow_window_check(
        app,
        ctx,
        &waiting,
        &remote,
        head.as_ref().map(|(prompt, _)| prompt),
    );
    let Some((prompt, count)) = head else {
        return;
    };
    let first = prompt.waiting();
    let run = &first.run;
    let key = prompt.key();
    let subtitle = prompt.subtitle();
    let position = ctx
        .input(|i| i.viewport().monitor_size)
        .map(|size| egui::pos2((size.x - 440.0).max(0.0) / 2.0, 32.0))
        .unwrap_or(egui::pos2(100.0, 32.0));
    let checking = window_check(app, &prompt);
    let mut answer = None;
    let mut input = CheckInput::default();
    // A window of its own shows the question: not the fallback in the main window, and
    // not the screenshot tour.
    let mut native = false;
    ctx.show_viewport_immediate(
        egui::ViewportId::from_hash_of(("owner-question", key)),
        egui::ViewportBuilder::default()
            .with_title("Apassy")
            .with_inner_size(PROMPT_SIZE)
            .with_position(position)
            .with_resizable(false)
            .with_always_on_top()
            .with_active(false),
        |ui, class| {
            // The screenshot tour draws the window inside the main one.
            if class == egui::ViewportClass::EmbeddedWindow && !app.ui.decisions.tour_window {
                if app.ui.decisions.floating_fallback != Some(key) {
                    app.ui.decisions.floating_fallback = Some(key);
                    match key {
                        Key::Run(id) => select(app, id),
                        other => {
                            app.ui.decisions.forget_evaluation();
                            app.ui.decisions.routed = false;
                            app.ui.decisions.past = None;
                            app.ui.decisions.selected = Some(other);
                            app.ui.decisions.disconnect = None;
                        }
                    }
                    app.place = crate::desktop::Place::Decisions;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                return;
            }
            native = class != egui::ViewportClass::EmbeddedWindow;
            // The close button of the window ends its check as Cancel does.
            if ui.input(|input| input.viewport().close_requested()) {
                input.cancel = true;
            }
            ui.ctx().request_repaint_after(Duration::from_secs(1));
            prompt_frame(ui, |ui| {
                prompt_body(
                    app,
                    ui,
                    &first,
                    count,
                    subtitle.as_deref(),
                    checking.as_ref(),
                    &mut answer,
                    &mut input,
                );
            });
        },
    );
    #[cfg(all(target_os = "macos", not(test)))]
    if native {
        crate::desktop::question_window::lift();
    }
    if checking.is_some() {
        // The owner acted on the check: it is theirs now, and a browser request no longer
        // ends it.
        if input.typed || input.confirm || input.system {
            app.mark_window_check_manual();
        }
        if input.cancel {
            app.close_owner_check(Some(ctx));
        } else if input.confirm {
            app.start_passphrase_check(ctx);
        } else if input.system {
            #[cfg(target_os = "linux")]
            app.start_owner_check(
                crate::broker::approvals::OwnerCheck::Polkit,
                Some(ctx.clone()),
            );
            #[cfg(not(target_os = "linux"))]
            app.start_owner_check(
                crate::broker::approvals::OwnerCheck::TouchId,
                Some(ctx.clone()),
            );
        }
    }
    if let Some(answer) = answer {
        // An answer of the window ends the check that runs for its question first, and
        // the check never starts by itself again for it.
        if checking.is_some() {
            app.close_owner_check(Some(ctx));
        }
        app.ui.decisions.started.insert(prompt.attempt());
        let before = app.owner.check.as_ref().map(|dialog| dialog.identity);
        match &prompt {
            Prompt::Local(_) => apply(app, ctx, run, answer),
            Prompt::Remote(remote) => apply_remote(app, ctx, &remote.question, answer),
        }
        // The owner check that the answer opened shows in this window too.
        if let Some(dialog) = app.owner.check.as_mut()
            && Some(dialog.identity) != before
            && request_target(&dialog.request) == Some(prompt.target())
        {
            dialog.question = Some(WindowQuestion {
                target: prompt.target(),
                run: prompt.run().clone(),
                automatic: false,
            });
            ctx.request_repaint();
        }
    } else if native {
        start_window_check(app, ctx, &prompt);
    }
}

// ---- The native window (ADR 0050): the parts of the floating window that do not draw. ----

/// The questions that wait and the one the floating window shows first, with how many
/// wait.
fn window_queue(app: &DesktopApp) -> (Vec<Waiting>, Vec<RemoteWaiting>) {
    let pending = queue(app)
        .map(|(queue, _)| queue.pending())
        .unwrap_or_default();
    (waiting(app, &pending), remote_waiting(app))
}

/// The question that the floating window shows now: its decision, how many wait, and
/// the answer of the owner check that runs for it ([`pending_answer`]).
pub(crate) fn window_head(app: &DesktopApp) -> Option<(Key, usize, Option<String>)> {
    let (waiting, remote) = window_queue(app);
    let (prompt, count) = prompt_queue(&waiting, &remote, &app.ui.decisions.arrivals)?;
    let check = window_check(app, &prompt).map(|checking| match checking {
        Checking::Waiting { action } | Checking::Passphrase { action, .. } => action,
    });
    Some((prompt.key(), count, check))
}

/// What [`floating_prompt`] does around its drawing, for a window of the native app that
/// shows the question: the order of arrival, the end of a check whose question went, and
/// the owner check of Allow once that starts by itself once per question.
pub(crate) fn window_tick(app: &mut DesktopApp, ctx: &egui::Context) {
    let (waiting, remote) = window_queue(app);
    app.ui.decisions.arrivals.note(&waiting, &remote);
    let head = prompt_queue(&waiting, &remote, &app.ui.decisions.arrivals);
    let shown = head.as_ref().map(|(prompt, _)| prompt);
    follow_window_check(app, ctx, &waiting, &remote, shown);
    if let Some((prompt, _)) = head {
        start_window_check(app, ctx, &prompt);
    }
}

/// An answer in the floating window to the question `key`, as [`floating_prompt`] takes
/// it: the check that runs for it ends, and an owner check that the answer opens shows in
/// the window. False when the window no longer shows `key`.
pub(crate) fn answer_in_window(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    key: Key,
    answer: Answer,
) -> bool {
    let (waiting, remote) = window_queue(app);
    let Some((prompt, _)) = prompt_queue(&waiting, &remote, &app.ui.decisions.arrivals) else {
        return false;
    };
    if prompt.key() != key {
        return false;
    }
    if window_check(app, &prompt).is_some() {
        app.close_owner_check(Some(ctx));
    }
    app.ui.decisions.started.insert(prompt.attempt());
    let before = app.owner.check.as_ref().map(|dialog| dialog.identity);
    match &prompt {
        Prompt::Local(waiting) => apply(app, ctx, &waiting.run, answer),
        Prompt::Remote(remote) => apply_remote(app, ctx, &remote.question, answer),
    }
    if let Some(dialog) = app.owner.check.as_mut()
        && Some(dialog.identity) != before
        && request_target(&dialog.request) == Some(prompt.target())
    {
        dialog.question = Some(WindowQuestion {
            target: prompt.target(),
            run: prompt.run().clone(),
            automatic: false,
        });
    }
    true
}

/// The paste of the request `id` and its folder, as the owner typed them in the native
/// window, before [`apply_request`]. [`erase_typed`] erases them after.
pub(crate) fn fill_request(app: &mut DesktopApp, id: u64, folder: Option<String>, paste: &str) {
    let state = &mut app.ui.decisions;
    state.paste.erase();
    state.paste.0.push_str(paste);
    state.form = Some((id, folder));
}

/// Erase what the owner typed for a request: the paste and the values of its fields.
pub(crate) fn erase_typed(app: &mut DesktopApp) {
    app.ui.decisions.paste.erase();
    app.ui.decisions.fields.erase();
}

/// The size of the floating question windows. They do not resize.
pub(super) const PROMPT_SIZE: Vec2 = Vec2::new(440.0, 320.0);
/// The margin of the floating question windows: the content keeps clear of the edges.
pub(super) const PROMPT_MARGIN: Margin = Margin::symmetric(16, 12);

/// The background and the margin of a floating question window. eframe clears a window
/// of its own (an immediate viewport) to transparent black, and the window color of the
/// app (`clear_color`) applies to the main window only: without this fill, the content
/// draws on black. The screenshot tour draws the window embedded, inside the main one,
/// through the same frame, so a tour screenshot shows what the real window shows.
fn prompt_frame<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    // The tour's egui window sizes itself to its content: give the frame the size of
    // the real window, so both lay out the question the same way.
    ui.set_min_size(PROMPT_SIZE);
    ui.set_max_size(PROMPT_SIZE);
    egui::CentralPanel::default()
        .frame(
            Frame::NONE
                .fill(kit::palette().window)
                .inner_margin(PROMPT_MARGIN),
        )
        .show(ui, add)
        .inner
}

/// The floating question window's content: the agent and the project with the time
/// left (and "from MAC" for a question of another computer: `subtitle`), the title and
/// why it asks, the credentials, the request lines that have text, the command, and the
/// answer bar, or the bar of its owner check (`checking`). `count`: how many questions
/// wait.
#[allow(clippy::too_many_arguments)]
fn prompt_body(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    first: &Waiting,
    count: usize,
    subtitle: Option<&str>,
    checking: Option<&Checking>,
    answer: &mut Option<Answer>,
    input: &mut CheckInput,
) {
    let run = &first.run;
    let header = subtitle.map_or_else(
        || format!("{} · {}", run.agent, project_text(run)),
        str::to_owned,
    );
    egui::Sides::new().shrink_left().show(
        ui,
        |ui| {
            ui.add(Label::new(kit::medium(header, Font::Body)).truncate());
        },
        |ui| {
            ui.label(
                timer_text(format!("{} left", clock(first.left)), Font::Body)
                    .color(kit::palette().countdown),
            );
            if count > 1 {
                ui.label(
                    kit::text(format!("1 of {count} \u{b7}"), Font::Callout)
                        .color(kit::palette().secondary),
                );
            }
        },
    );
    kit::paragraph(
        ui,
        question_headline(&run.question),
        Font::Headline,
        kit::palette().label,
    );
    // The window is 440 by 320 points and does not grow: the scroll area takes what the
    // answer bar leaves, with the bar's height of the last frame.
    let bar_id = egui::Id::new(("prompt-bar-height", run.id));
    let bar = ui
        .ctx()
        .data(|d| d.get_temp::<f32>(bar_id))
        .unwrap_or(PROMPT_BAR_HEIGHT);
    let room = (ui.available_height() - bar - ui.spacing().item_spacing.y).max(40.0);
    egui::ScrollArea::vertical()
        .max_height(room)
        .show(ui, |ui| {
            if let Some(why) = why_beyond_title(run) {
                kit::paragraph(ui, why, Font::Callout, kit::palette().secondary);
            }
            if let Some(every) = asks_every_time(&run.question) {
                kit::paragraph(ui, every, Font::Callout, kit::palette().secondary);
            }
            for item in &run.question.items {
                let environment = if item.unconfirmed {
                    "Unknown".to_owned()
                } else {
                    app.owner_ui
                        .session
                        .declaration(item.item_id)
                        .ok()
                        .flatten()
                        .map(|d| environment_label(d.environment).to_owned())
                        .unwrap_or_else(|| {
                            if item.production {
                                "Production".to_owned()
                            } else {
                                "Unknown".to_owned()
                            }
                        })
                };
                ui.horizontal(|ui| {
                    ui.label(&item.name);
                    kit::cap(ui, &environment, item.production);
                });
            }
            // The request lines of the Decisions detail; the source in brackets says
            // where the request came from.
            if !run.user_request.is_empty() {
                let source = if run.request_source.is_empty() {
                    "from the agent"
                } else {
                    run.request_source.as_str()
                };
                kit::paragraph(
                    ui,
                    format!("\"{}\" ({source})", run.user_request),
                    Font::Body,
                    kit::palette().label,
                );
                if !run.agent_request.is_empty() {
                    kit::tone_note(
                        ui,
                        format!(
                            "The agent sent a different request: \"{}\"",
                            run.agent_request
                        ),
                        Tone::Warning,
                    );
                }
            }
            if !run.purpose.is_empty() {
                kit::paragraph(ui, &run.purpose, Font::Callout, kit::palette().secondary);
            }
            let command = shell_words(&run.command);
            ui.add(Label::new(kit::text(&command, Font::Mono)).truncate())
                .on_hover_text(command);
        });
    let top = ui.cursor().top();
    match checking {
        Some(checking) => check_bar(app, ui, run, checking, answer, input),
        None => action_bar(ui, run, answer),
    }
    let height = ui.cursor().top() - top;
    ui.ctx().data_mut(|d| d.insert_temp(bar_id, height));
}

/// The line of the floating window while the system checks the owner.
pub(super) const CHECK_WAITING: &str = if cfg!(target_os = "linux") {
    "System authentication"
} else {
    "Touch ID"
};

/// The bar of the floating window while the owner check of its question runs: "Touch
/// ID" with a spinner, or the passphrase field with Allow (Enter confirms too); then
/// Cancel, which ends the check and answers nothing, Dismiss and the comment.
fn check_bar(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    run: &PendingRun,
    checking: &Checking,
    answer: &mut Option<Answer>,
    input: &mut CheckInput,
) {
    let action = match checking {
        Checking::Waiting { action } | Checking::Passphrase { action, .. } => action,
    };
    ui.add(Label::new(kit::medium(action, Font::Body)).truncate());
    let mut system = false;
    match checking {
        Checking::Waiting { .. } => {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(16.0));
                ui.label(kit::text(CHECK_WAITING, Font::Body).color(kit::palette().secondary));
            });
        }
        Checking::Passphrase {
            working,
            message,
            touch_id,
            ..
        } => {
            // The other ways to confirm of the owner check sheet.
            system = !working && (cfg!(target_os = "linux") || *touch_id);
            ui.horizontal(|ui| {
                let Some(dialog) = app.owner.check.as_mut() else {
                    return;
                };
                let width = (ui.available_width() - 90.0).max(120.0);
                let field = ui
                    .allocate_ui(Vec2::new(width, 28.0), |ui| {
                        ui.add_enabled_ui(!working, |ui| {
                            super::secure_input(
                                ui,
                                super::OWNER_CHECK_FIELD,
                                &mut dialog.passphrase,
                                super::PASSPHRASE_CAPACITY,
                                "Passphrase",
                            )
                        })
                        .inner
                    })
                    .inner;
                // The field has the focus of the window while nothing else in it has, as
                // after a wrong passphrase. The window itself stays inactive until the
                // owner clicks it.
                if !working
                    && !field.has_focus()
                    && !field.lost_focus()
                    && ui.memory(|memory| memory.focused()).is_none()
                {
                    field.request_focus();
                }
                if field.changed() {
                    input.typed = true;
                }
                if field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter)) {
                    input.confirm = true;
                }
                if ui
                    .add_enabled_ui(!working, |ui| bar_button(ui, "Allow", Bar::Main))
                    .inner
                    .clicked()
                {
                    input.confirm = true;
                }
            });
            if let Some(message) = message {
                ui.add(
                    Label::new(kit::text(message, Font::Footnote).color(kit::palette().production))
                        .wrap(),
                );
            }
        }
    }
    ui.horizontal_wrapped(|ui| {
        if system && bar_button(ui, CHECK_SYSTEM, Bar::Plain).clicked() {
            input.system = true;
        }
        if bar_button(ui, "Cancel", Bar::Plain).clicked() {
            input.cancel = true;
        }
        dismiss_with_comment(ui, run, answer);
    });
}

/// The button of the floating window that starts the system check again.
pub(super) const CHECK_SYSTEM: &str = if cfg!(target_os = "linux") {
    "Use system authentication"
} else {
    "Use Touch ID"
};

/// The height that the answer bar of the floating window takes before it was drawn
/// once: two rows of buttons and a note.
const PROMPT_BAR_HEIGHT: f32 = 110.0;

#[cfg(test)]
mod prompt_tests {
    use super::*;
    #[test]
    fn queue_skips_expired_and_advances_after_answer_elsewhere() {
        let make = |id, seconds| Waiting {
            run: PendingRun {
                id,
                agent: "Synthetic".into(),
                command: vec![],
                cwd: String::new(),
                env_names: vec![],
                purpose: String::new(),
                risk: String::new(),
                user_request: String::new(),
                request_source: String::new(),
                agent_request: String::new(),
                remember: None,
                question: QuestionInfo::default(),
            },
            left: Duration::from_secs(seconds),
        };
        assert!(prompt_queue(&[], &[], &Arrivals::default()).is_none());
        let mut queue = vec![make(3, 20), make(2, 10), make(1, 0)];
        let (first, count) = prompt_queue(&queue, &[], &Arrivals::default()).unwrap();
        assert_eq!((first.key(), count), (Key::Run(2), 2));
        queue.retain(|w| w.run.id != 2);
        assert_eq!(
            prompt_queue(&queue, &[], &Arrivals::default())
                .unwrap()
                .0
                .key(),
            Key::Run(3)
        );
    }

    fn synthetic(id: u64, millis: u64) -> Waiting {
        Waiting {
            run: PendingRun {
                id,
                agent: "Synthetic".into(),
                command: vec!["true".into()],
                cwd: String::new(),
                env_names: vec![],
                purpose: String::new(),
                risk: String::new(),
                user_request: String::new(),
                request_source: String::new(),
                agent_request: String::new(),
                remember: None,
                question: QuestionInfo::default(),
            },
            left: Duration::from_millis(millis),
        }
    }

    fn remote(id: u64, seconds: u64) -> RemoteWaiting {
        RemoteWaiting {
            question: RemoteQuestion {
                id,
                question: super::super::decisions_tests::remote_opened(&synthetic(41, 0).run),
                sent: None,
            },
            left: Duration::from_secs(seconds),
        }
    }

    fn first(waiting: &[Waiting], remote: &[RemoteWaiting], arrivals: &Arrivals) -> Key {
        prompt_queue(waiting, remote, arrivals)
            .expect("a question")
            .0
            .key()
    }

    /// A question of another computer counts its time left in whole seconds, one of
    /// this computer in fractions: by time left alone they swap places as the seconds
    /// pass. The window keeps the order in which it first saw them, and a newer
    /// question never comes first.
    #[test]
    fn the_window_keeps_the_order_in_which_it_saw_the_questions() {
        let mut arrivals = Arrivals::default();
        let (local, other) = ([synthetic(1, 299_600)], [remote(9, 300)]);
        arrivals.note(&local, &other);
        assert_eq!(first(&local, &other, &arrivals), Key::Run(1));
        // A second later, by time left alone, the other computer's question is first.
        let (local, other) = ([synthetic(1, 298_600)], [remote(9, 298)]);
        assert_eq!(first(&local, &other, &Arrivals::default()), Key::Remote(9));
        arrivals.note(&local, &other);
        assert_eq!(first(&local, &other, &arrivals), Key::Run(1));
        // A newer question with less time left comes after both.
        let newer = [synthetic(1, 298_000), synthetic(2, 10_000)];
        arrivals.note(&newer, &other);
        assert_eq!(first(&newer, &other, &arrivals), Key::Run(1));
        // When the first goes, the next one it saw.
        let rest = [synthetic(2, 9_000)];
        arrivals.note(&rest, &other);
        assert_eq!(first(&rest, &other, &arrivals), Key::Remote(9));
        assert_eq!(arrivals.order(Key::Run(1)), u64::MAX, "it is forgotten");
    }

    /// A question replaced under the same number is another question: the window does
    /// not show the question that a check began for, and the check does not count.
    #[test]
    fn a_question_replaced_under_the_same_number_is_not_the_one_shown() {
        let arrivals = Arrivals::default();
        let local = [synthetic(1, 200_000)];
        let question = WindowQuestion {
            target: QuestionTarget::Run(1),
            run: local[0].run.clone(),
            automatic: true,
        };
        let (prompt, _) = prompt_queue(&local, &[], &arrivals).unwrap();
        assert!(shows(&prompt, &question));
        let mut replaced = local.clone();
        replaced[0].run.command = vec!["rm".into(), "-rf".into(), "build".into()];
        let (prompt, _) = prompt_queue(&replaced, &[], &arrivals).unwrap();
        assert!(!shows(&prompt, &question));
        // The same for a question of another computer.
        let other = [remote(9, 200)];
        let question = WindowQuestion {
            target: QuestionTarget::Remote(9),
            run: other[0].run().clone(),
            automatic: true,
        };
        let (prompt, _) = prompt_queue(&[], &other, &arrivals).unwrap();
        assert!(shows(&prompt, &question));
        let mut replaced = other.clone();
        replaced[0].question.question.run.agent = "Another agent".into();
        let (prompt, _) = prompt_queue(&[], &replaced, &arrivals).unwrap();
        assert!(!shows(&prompt, &question));
    }

    /// The words of one frame of the window's content.
    fn window_text(waiting: &Waiting, count: usize) -> String {
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(text) => {
                    out.push_str(text.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| collect(shape, out)),
                _ => {}
            }
        }
        let mut app = DesktopApp::new();
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(440.0, 600.0),
            )),
            ..Default::default()
        };
        let mut answer = None;
        let mut check = CheckInput::default();
        let mut output = ctx.run_ui(input, |ui| {
            prompt_body(
                &mut app,
                ui,
                waiting,
                count,
                None,
                None,
                &mut answer,
                &mut check,
            );
        });
        output.textures_delta.clear();
        let mut text = String::new();
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut text);
        }
        output.drop_without_applying_deltas();
        text
    }

    /// The painted texts with their rectangles, after three frames of the window's
    /// content at 440 by 320 points (the bar's height settles after the first).
    fn window_at_size(waiting: &Waiting, count: usize) -> Vec<(String, egui::Rect)> {
        fn collect(shape: &egui::Shape, out: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(text) => out.push((
                    text.galley.text().to_owned(),
                    egui::Rect::from_min_size(text.pos, text.galley.size()),
                )),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| collect(shape, out)),
                _ => {}
            }
        }
        let mut app = DesktopApp::new();
        let ctx = egui::Context::default();
        let mut placed = Vec::new();
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(440.0, 320.0),
                )),
                ..Default::default()
            };
            let mut answer = None;
            let mut check = CheckInput::default();
            let mut output = ctx.run_ui(input, |ui| {
                prompt_body(
                    &mut app,
                    ui,
                    waiting,
                    count,
                    None,
                    None,
                    &mut answer,
                    &mut check,
                );
            });
            output.textures_delta.clear();
            placed.clear();
            for clipped in &output.shapes {
                collect(&clipped.shape, &mut placed);
            }
            output.drop_without_applying_deltas();
        }
        placed
    }

    /// The window is 440 by 320 points and does not grow: with a long request, a
    /// two-line why and the note of two unknown credentials, every answer button is
    /// still inside it.
    #[test]
    fn the_question_window_keeps_its_answers_inside_its_size() {
        let unknown = |item_id, name: &str| crate::broker::approvals::QuestionItem {
            item_id,
            name: name.to_owned(),
            unconfirmed: true,
            ..Default::default()
        };
        let waiting = Waiting {
            run: PendingRun {
                id: 7,
                agent: "Codex".into(),
                command: vec!["sh".into(), "-c".into(), "make deploy ".repeat(12)],
                cwd: "/synthetic/acme-billing".into(),
                env_names: vec![],
                purpose: "Deploy the billing service to the staging cluster.".into(),
                risk: String::new(),
                user_request: "Deploy the billing service to staging and check that the payout jobs still run after the migration of last week. ".repeat(3),
                request_source: "from the agent".into(),
                agent_request: String::new(),
                remember: None,
                question: QuestionInfo {
                    project: Some(crate::broker::project::Project {
                        key: "/synthetic/acme-billing/.git".into(),
                        label: "acme-billing".into(),
                        root: "/synthetic/acme-billing".into(),
                    }),
                    why: "Synthetic billing key is declared for the project platform, not for acme-billing, and Synthetic queue key has no environment set yet.".into(),
                    items: vec![unknown(1, "Synthetic billing key"), unknown(2, "Synthetic queue key")],
                    valid_answers: vec![AnswerKind::Once, AnswerKind::CorrectEnvironment],
                    ..QuestionInfo::default()
                },
            },
            left: Duration::from_secs(200),
        };
        let placed = window_at_size(&waiting, 3);
        let window = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(440.0, 320.0));
        for label in ["Allow as dev", "Allow as prod", "Allow once", "Dismiss"] {
            let (_, rect) = placed
                .iter()
                .find(|(text, _)| text == label)
                .unwrap_or_else(|| panic!("{label} is not painted: {placed:?}"));
            assert!(window.contains_rect(*rect), "{label} at {rect:?}");
        }
    }

    #[test]
    fn the_question_window_draws_no_empty_request_lines() {
        let mut waiting = Waiting {
            run: PendingRun {
                id: 1,
                agent: "Codex".into(),
                command: vec!["true".into()],
                cwd: "/synthetic/acme-billing".into(),
                env_names: vec![],
                purpose: String::new(),
                risk: String::new(),
                user_request: String::new(),
                request_source: String::new(),
                agent_request: String::new(),
                remember: None,
                question: QuestionInfo {
                    project: Some(crate::broker::project::Project {
                        key: "/synthetic/acme-billing/.git".into(),
                        label: "acme-billing".into(),
                        root: "/synthetic/acme-billing".into(),
                    }),
                    ..QuestionInfo::default()
                },
            },
            left: Duration::from_secs(271),
        };
        let text = window_text(&waiting, 1);
        assert!(text.contains("Codex · acme-billing"), "{text}");
        assert!(text.contains("4:31 left"), "{text}");
        for absent in ["What the agent says you asked", "1 of 1", "on this"] {
            assert!(!text.contains(absent), "{absent}: {text}");
        }
        waiting.run.user_request = "Show the last payouts.".into();
        waiting.run.agent_request = "Show every payout.".into();
        waiting.run.purpose = "Report the payouts.".into();
        let text = window_text(&waiting, 2);
        assert!(
            text.contains("\"Show the last payouts.\" (from the agent)"),
            "{text}"
        );
        assert!(
            text.contains("The agent sent a different request: \"Show every payout.\""),
            "{text}"
        );
        assert!(text.contains("Report the payouts."), "{text}");
        assert!(text.contains("1 of 2"), "{text}");
    }
}
