//! Owner approvals for process runs (ADR 0006).
//!
//! A broker thread puts a pending run in the queue and waits. The desktop app
//! shows the queue and records the owner decision. A pending run has no secret
//! value, only environment variable names.
//!
//! An approval is valid only in the queue and the vault session where the run
//! started to wait (goal item V3). [`ApprovalQueue::invalidate_all`] ends every
//! waiting run and every decision that a run did not use yet. The waiting thread
//! also checks the vault, so a lock ends the wait even when nobody calls
//! `invalidate_all`. Run IDs start at a random value, so an ID from an earlier
//! queue does not match a run in a new queue.
//!
//! An approval needs a fresh owner check (goal item A4). [`ApprovalQueue::approve`]
//! takes an [`OwnerProof`] from [`OwnerGate::authorize`] for exactly the run that
//! waits. Each approval path, also "Approve and remember", goes through it. A denial
//! needs no check, because it only takes authority away.
//!
//! A run with a first use (ADR 0024) also has a [`FirstUseOffer`] in the queue. The
//! offer stays out of [`PendingRun`], so the digest that an iPhone signs does not
//! change, and a phone can approve such a run only once. "Allow in this folder"
//! ([`OwnerAction::ApproveAndGrant`]) names the run and the offer exactly as the owner
//! saw them. The broker saves the grant after its second check.
//!
//! ADR 0025: each waiting run is a question with a [`QuestionInfo`] for the card ("Why you
//! are asked"). An agent has at most one waiting question
//! ([`ApprovalQueue::wait_for_question`]). The same request of the same agent again, in
//! the same vault session, joins the waiting question instead: the newest call gets the
//! answer, and an older call ends at once, so one answer starts one run. A call never
//! joins the question of another agent. "Allow ACTION in PROJECT"
//! ([`OwnerAction::ApproveInProject`]) and "Allow production for PROJECT: ACTION"
//! ([`OwnerAction::AllowProduction`]) approve the run and give the broker an
//! [`AnswerChoice`] that it remembers after its second check. The stricter answers
//! ("Not for this agent", "Always ask for this agent", "Disconnect the agent") deny the
//! run and need no owner check ([`ApprovalQueue::deny_stricter`]).
//!
//! A question names the answers that can take effect ([`QuestionInfo::valid_answers`]).
//! The queue refuses a remembered answer that the question does not offer, for example
//! "Allow ACTION in PROJECT" without a running bouncer or for a kind of action that the
//! rules are not sure of. A call joins a waiting question when its run is the same
//! except for the IDs, the bouncer text (`risk`, `question.why`), and the pattern offer,
//! and when its credentials are as they were at the first check of the call that asked
//! ([`baseline_of`]). The broker checks each credential again after the answer, against
//! the first check of the call that takes the answer. So when a credential changed (an
//! edit, or a merge of a sync) the new call does not join: the old question ends, and
//! the new call asks again. An answer never covers a version of a credential that came
//! after its question showed.
//!
//! Local evaluation offers stay outside the relay card. An authenticated
//! [`OwnerAction::ApproveAndEvaluate`] approves this run once and returns an exact
//! [`EvaluationChoice`] for the broker's second check. It permits future model
//! evaluation, and never preapproves future execution. A changed offer replaces the
//! waiting question even when its credential baseline has not changed.

mod owner_auth;
pub(crate) mod owner_window;
pub use owner_window::OwnerFrequency;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use super::action_kind::ActionKind;
use super::project::Project;
use crate::vault::answers::AnswerDuration;
use crate::vault::bouncer_scopes::EvaluationConfirmation;
use crate::vault::exceptions::ExceptionKind;
use crate::vault::{
    Declaration, SuggestedDeclaration, Vault, VaultError, VaultErrorKind, VaultResult,
};

#[cfg(feature = "host")]
pub(crate) use owner_auth::LocalWindowSource;
#[cfg(feature = "host")]
pub(crate) use owner_auth::OwnerDeliveryFence;
#[cfg(feature = "host")]
pub(crate) use owner_auth::PasskeyExtras;
pub use owner_auth::{
    CheckMethod, ConnectGroupChange, LocalAuthenticator, OwnerAction, OwnerAuthError, OwnerCheck,
    OwnerGate, OwnerProof, PROOF_LIFETIME, ProofRefusal, ShareEntry, action_words,
    grant_declarations, grant_has_production, link_lasts, remote_key, touch_id_detail,
    verify_remote_action, verify_remote_answer, verify_watch_answer,
};

/// How often a waiting run checks that its vault session is still valid.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// A run that waits for the owner. It has no secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRun {
    pub id: u64,
    pub agent: String,
    pub command: Vec<String>,
    pub cwd: String,
    pub env_names: Vec<String>,
    pub purpose: String,
    /// Bouncer result and heuristic flags. It has no secret value.
    pub risk: String,
    /// The user request: from the host hook when there is one, else from the agent.
    /// Empty when there is none.
    pub user_request: String,
    /// Where the user request comes from, for example "from the agent" (goal item B6).
    pub request_source: String,
    /// The agent text when a hook request replaced it and the two differ. Else empty.
    pub agent_request: String,
    /// The pattern that "Approve and remember" teaches (ADR 0010). `None` when the run
    /// cannot teach a pattern, for example a production run or a run with a rule flag.
    pub remember: Option<RememberOffer>,
    /// What the question is about and why the owner is asked (ADR 0025). It is not in
    /// the digest that an iPhone signs, so a phone approves the run once only.
    pub question: QuestionInfo,
}

/// The question of a waiting run (ADR 0025 §3): the items, the project, the kind of
/// action, and why the owner is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionInfo {
    pub reason: crate::broker::route_diagnostics::ReasonKind,
    /// The ID of the waiting run. The queue sets it.
    pub id: u64,
    pub item_ids: Vec<u64>,
    /// The project of the working directory. `None`: the folder is too wide to be a
    /// project, and no answer can be remembered.
    pub project: Option<Project>,
    pub action: ActionKind,
    /// An item of the run has a production declaration from a real signal without an
    /// allowance: only "Allow production" can be remembered.
    pub production: bool,
    /// Why the owner is asked, for the card. No secret value.
    pub why: String,
    /// Each item of the run, in the order of `item_ids`.
    pub items: Vec<QuestionItem>,
    /// The answers that can take effect now. The card offers only these, and the queue
    /// refuses a remembered answer that is not here.
    pub valid_answers: Vec<AnswerKind>,
    /// The rule flags of the run, for the title of the card (ADR 0046). Not in the
    /// digest that an iPhone signs, and not on the relay card.
    pub flags: Vec<String>,
    /// The certainty of the command alone, with no flags: true exactly when
    /// `classify_certain(command, &Analysis::default())` is `Some`
    /// ([`crate::broker::action_kind::action_known`]; relay-questions-v1 section 22.3).
    /// `false` for an unknown or unclear command. A file read, a connector operation
    /// with a declared action, and mail are `true`. It is a warning of the Apple Watch
    /// only: it never changes the watch policy, and it is not in the digest. A call that
    /// joins the waiting run never changes it (`template_of` clears it).
    pub action_known: bool,
    /// A mail question (`apassy_send_task_mail`, `src/broker/mail_policy.rs`): it sends
    /// one message to real people, so the watch policy of the question adds
    /// `real_recipient` to its flags (relay-questions-v1 section 22.4). The flags of the
    /// run itself do not change. Not in the digest.
    pub mail: bool,
    /// A capture question (`ask_first` in `src/broker/agent_items.rs`, ADR 0025 §6): its
    /// rule flags come from the classification of its argv and feed only the watch
    /// policy (relay-questions-v1 section 22.4). The capture asks by its own rules, not
    /// by those flags, and "Allow This Program" can end its questions, so the owner's
    /// window never says that a command like it asks every time. Not in the digest.
    pub capture: bool,
}

impl QuestionInfo {
    /// The one item that "Allow as dev" or "Allow as prod" labels: the first unconfirmed
    /// item of the run, which both devices name. `None` with no unconfirmed item. An
    /// answer labels one item, so each other unconfirmed item asks at a later run, and
    /// the questions about unknown items end (ADR 0031, amended 2026-11-06).
    pub fn classifiable_item(&self) -> Option<&QuestionItem> {
        self.items.iter().find(|item| item.unconfirmed)
    }

    /// The unconfirmed items that a classification of this run leaves unlabeled.
    pub fn unconfirmed_after_classification(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.unconfirmed)
            .count()
            .saturating_sub(1)
    }
}

impl Default for QuestionInfo {
    fn default() -> Self {
        Self {
            reason: Default::default(),
            id: 0,
            item_ids: Vec::new(),
            project: None,
            action: ActionKind::Change,
            production: false,
            why: String::new(),
            items: Vec::new(),
            valid_answers: vec![AnswerKind::Once],
            flags: Vec::new(),
            action_known: false,
            mail: false,
            capture: false,
        }
    }
}

/// One item of a question (ADR 0025 §3, §5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuestionItem {
    pub item_id: u64,
    pub name: String,
    /// Production from a real signal (the owner, a value signal, or usage): a run with
    /// write or admin scope waits until the owner allowed production for the project and
    /// the kind of action; then the bouncer judges it with the production bar (ADR 0048).
    pub production: bool,
    /// Production only by default, without a signal. The first use in a project with a
    /// kind of action asks, and the owner can correct the environment
    /// ([`AnswerKind::CorrectEnvironment`]).
    pub unconfirmed: bool,
    /// "Always ask me" of the item, or "Always ask for this agent": nothing is
    /// remembered for it.
    pub always_ask: bool,
}

/// An answer that a question can offer (ADR 0025 §3, §3b, §3f, §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerKind {
    /// "Allow once".
    Once,
    /// "Allow ACTION in PROJECT".
    InProject(ActionKind),
    /// "Allow production for PROJECT: ACTION".
    Production(ActionKind),
    /// "Not for this agent".
    NeverForAgent,
    /// "Always ask for this agent".
    AlwaysAskForAgent,
    /// "Disconnect the agent".
    Disconnect,
    /// "Development" or "Production": the owner corrects the environment of an item whose
    /// production value is only a default (`QuestionItem::unconfirmed`).
    CorrectEnvironment,
    /// "Allow This Program": a capture of a known token command of a program of the user
    /// runs once, and its program is kept by its content for the agent in the project
    /// (owner decision D2). Only on this Mac: a card never names it
    /// ([`AnswerKind::remote`]).
    AllowProgram,
}

impl AnswerKind {
    /// The answer can be on a card for an iPhone, a Watch, or another Mac.
    pub fn remote(self) -> bool {
        self != Self::AllowProgram
    }
}

/// What "Allow ACTION in PROJECT" or "Allow production for PROJECT: ACTION" remembers
/// after the broker checks the run again (ADR 0025 §3, §3b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerChoice {
    pub project: Project,
    pub action: ActionKind,
    /// "Allow production": the production items get a production allowance.
    pub production: bool,
    pub duration: AnswerDuration,
}

/// One credential whose confirmed metadata can authorize future model evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationItem {
    pub name: String,
    pub confirmation: EvaluationConfirmation,
}

/// An exact offer for this agent, project, action and credential revisions. Kept out
/// of the relay card: an old remote answer can only approve the current run once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationOffer {
    pub agent_id: u64,
    pub project: Project,
    pub action: ActionKind,
    pub items: Vec<EvaluationItem>,
    pub command_binding: Option<String>,
}

/// Approves the current run once and permits future model evaluation. Each later
/// request must still pass its own evaluation and all credential checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationChoice {
    pub offer: EvaluationOffer,
    pub confirmations: Vec<EvaluationConfirmation>,
}

/// A pattern that the owner can teach with "Approve and remember".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RememberOffer {
    /// The generalized command, for example `git log -n <number>`.
    pub pattern: String,
    /// Approvals that the pattern has now.
    pub approvals: u32,
    /// Approvals that the pattern needs to run without a prompt.
    pub needed: u32,
}

/// True when `folder` is too wide for a lasting grant (ADR 0024): the root, the home
/// folder, a parent of the home folder, or a filesystem alias of one of them. Such
/// a folder gets "Allow once" only. The
/// card, the queue, and the broker all ask this one function. Without a usable `HOME`,
/// only the root is known to be broad.
pub fn folder_is_broad(folder: &str) -> bool {
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .and_then(|home| std::fs::canonicalize(home).ok());
    folder_is_broad_with(Path::new(folder), home.as_deref())
}

/// A command as a shell would read it: an argument with a space or a quote is quoted.
/// The question window and the Touch ID text of Allow once show it this way.
pub fn shell_words(command: &[String]) -> String {
    command
        .iter()
        .map(|arg| {
            let plain = !arg.is_empty()
                && arg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c));
            if plain {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A path for a card or a dialog: control and direction characters become `?`, and a
/// path longer than `max` characters keeps its start and its end around `…`. Only the
/// text on screen changes. A proof always names the exact path.
pub fn shown_path(path: &str, max: usize) -> String {
    let clean: Vec<char> = path
        .chars()
        .map(|c| {
            // Foundation's controlCharacters also contains Unicode format (Cf)
            // scalars. Keep display text acceptable to the native owner prompt.
            // Unicode 17: ucd/extracted/DerivedGeneralCategory.txt, category Cf.
            // Line and paragraph separators (Zl, Zp) would break the one line too.
            let hidden = c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{0600}'..='\u{0605}'
                        | '\u{061C}'
                        | '\u{06DD}'
                        | '\u{070F}'
                        | '\u{0890}'..='\u{0891}'
                        | '\u{08E2}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{FEFF}'
                        | '\u{FFF9}'..='\u{FFFB}'
                        | '\u{110BD}'
                        | '\u{110CD}'
                        | '\u{13430}'..='\u{1343F}'
                        | '\u{1BCA0}'..='\u{1BCA3}'
                        | '\u{1D173}'..='\u{1D17A}'
                        | '\u{E0001}'
                        | '\u{E0020}'..='\u{E007F}'
                );
            if hidden { '?' } else { c }
        })
        .collect();
    if clean.len() <= max {
        return clean.into_iter().collect();
    }
    let keep = max.saturating_sub(1);
    let (head, tail) = (keep / 2, keep - keep / 2);
    let mut out: String = clean[..head].iter().collect();
    out.push('…');
    out.extend(&clean[clean.len() - tail..]);
    out
}

pub(crate) fn folder_is_broad_with(folder: &Path, home: Option<&Path>) -> bool {
    let canonical = std::fs::canonicalize(folder).ok();
    if [Some(folder), canonical.as_deref()]
        .into_iter()
        .flatten()
        .any(|folder| {
            folder.parent().is_none() || home.is_some_and(|home| home.starts_with(folder))
        })
    {
        return true;
    }
    let Some((home, home_metadata)) = home.and_then(|home| {
        std::fs::metadata(home)
            .ok()
            .map(|metadata| (home, metadata))
    }) else {
        return false;
    };
    // realpath does not resolve all filesystem aliases (for example macOS firmlinks
    // and /.nofollow). A folder aliases HOME or an ancestor if appending that
    // ancestor's relative path to HOME reaches the same directory identity.
    home.ancestors().any(|ancestor| {
        let relative_home = home.strip_prefix(ancestor).expect("ancestor of home");
        std::fs::metadata(folder.join(relative_home)).is_ok_and(|metadata| {
            metadata.dev() == home_metadata.dev() && metadata.ino() == home_metadata.ino()
        })
    })
}

/// A first use (ADR 0024): the items of a waiting run that the agent has no process
/// grant for. "Allow in this folder" gives a grant for each of them in `folder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUseOffer {
    pub agent_id: u64,
    /// The folder of the grant: the nearest parent of the working directory with
    /// `.git`, or the working directory.
    pub folder: String,
    pub items: Vec<FirstUseItem>,
}

/// One item of a first use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUseItem {
    pub item_id: u64,
    pub name: String,
    /// The declaration of the item. `None`: the grant saves the declaration that the
    /// owner accepts on the card.
    pub declaration: Option<Declaration>,
}

/// A declaration that the owner accepted on the first-use card, for an item without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstUseDeclaration {
    pub item_id: u64,
    pub declaration: Declaration,
    pub provider: Option<String>,
    /// The form that Apassy suggested. The vault records whether the owner changed it.
    pub suggested: Option<SuggestedDeclaration>,
}

/// What "Allow in this folder" saves after the broker checks the run again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantChoice {
    pub folder: String,
    pub declarations: Vec<FirstUseDeclaration>,
}

/// The end of a wait: the outcome, the check that the owner did for an approval, and
/// for "Allow in this folder" or a remembered answer what the broker saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    pub refusal_comment: Option<String>,
    /// "Allow as dev" or "Allow as prod": the environment of [`Self::classified_item`].
    pub classification: Option<crate::vault::Environment>,
    /// The one item that the classification labels
    /// ([`QuestionInfo::classifiable_item`]). No other item of the run changes. Set
    /// exactly when `classification` is set.
    pub classified_item: Option<u64>,
    pub outcome: ApprovalOutcome,
    pub method: Option<CheckMethod>,
    pub grant: Option<GrantChoice>,
    /// The answer to remember (ADR 0025).
    pub answer: Option<AnswerChoice>,
    /// A local owner authorization for future evaluation, never automatic execution.
    pub evaluation: Option<EvaluationChoice>,
    /// The call joined a question that already waited.
    pub attached: bool,
    /// The device that answered through the relay, as the activity names it ("iPhone",
    /// "Apple Watch", or the name of another Mac): the [`AnswerBy::label`] that the
    /// winning answer carried. `None` for an answer on this Mac, by the paired iPhone
    /// ([`CheckMethod::Companion`]), and for no answer.
    pub answered_on: Option<String>,
}

impl Settled {
    fn ended(outcome: ApprovalOutcome) -> Self {
        Self {
            answered_on: None,
            outcome,
            refusal_comment: None,
            classification: None,
            classified_item: None,
            method: None,
            grant: None,
            answer: None,
            evaluation: None,
            attached: false,
        }
    }
}

/// How a waiting run ended, for a watcher of the queue: the questions through the relay
/// settle their copy on the relay with it ([`ApprovalQueue::take_ended`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEnd {
    pub id: u64,
    pub outcome: ApprovalOutcome,
    /// The check of an approval: Touch ID, the passphrase, the iPhone, or a device
    /// through the relay.
    pub method: Option<CheckMethod>,
    /// The device through the relay whose answer ended the run, recorded with the
    /// answer under the queue lock. `None` for an answer on this Mac or through the
    /// local companion, and for an end without an answer.
    pub by: Option<AnswerBy>,
}

/// The device of an answer through the relay, which the questions worker hands to the
/// queue with the answer itself. The queue records it under its lock with the answer
/// that wins (relay-questions-v1 section 22.6 step 10): a later answer of any device,
/// the Touch ID of this Mac included, finds the run settled and has no effect, and no
/// other answer can take this attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerBy {
    /// The `trusted_device.uuid` of the device.
    pub uuid: String,
    /// Its name, for "Answered on …".
    pub name: String,
    pub kind: crate::vault::TrustedDeviceKind,
    /// How the decision log and the uses name it ([`Settled::answered_on`]).
    pub label: String,
    /// The answer kind of the settle, for example `approve_once` or, for a watch, `approve`.
    pub answer: &'static str,
}

/// An end visible to independent readers of the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndNote {
    pub id: u64,
    pub agent: String,
    pub outcome: ApprovalOutcome,
    pub method: Option<CheckMethod>,
    pub answered_on: Option<String>,
    pub at: SystemTime,
    /// The vault session ended, as opposed to a caller withdrawing a run.
    pub vault_locked: bool,
    /// An expired unlock wait, with no identity from the vault.
    pub unlock_wait: bool,
}

/// The most ends that wait for [`ApprovalQueue::take_ended`]. Older ones go.
const MAX_ENDED: usize = 256;
pub(crate) const UNVERIFIED_AGENT: &str = "Unverified agent";

#[cfg(feature = "host")]
pub(crate) struct LockedQuestions {
    pub waiting: Vec<(u64, Duration)>,
    pub closed: Vec<EndNote>,
}

/// [`ApprovalQueue::wait_for_first_use`] refused the wait: a question of the same
/// agent already waits (ADR 0024, ADR 0025).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstUseBusy;

/// Why [`ApprovalQueue::wait_for_question`] gave no answer to this call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestionRefusal {
    /// Another question of the same agent waits.
    Busy,
    /// A newer identical call of the same agent joined the question and gets the answer,
    /// or replaced it with a new question because a credential changed.
    Superseded,
}

/// A stricter answer to a question (ADR 0025 §3f). It denies the run and needs no owner
/// check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StricterAnswer {
    /// "Not for this agent": each item of the question.
    NeverForAgent,
    /// "Always ask for this agent": each item of the question.
    AlwaysAskForAgent,
    /// "Disconnect the agent".
    Disconnect,
}

/// The owner answer that a waiting run gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Approve,
    /// Approve the run and add one approval to its pattern.
    ApproveAndRemember,
    /// Approve the run and give the agent access at first use (ADR 0024).
    ApproveAndGrant,
    /// Approve the run and remember a project answer (ADR 0025).
    ApproveInProject,
    /// Approve the run and allow production (ADR 0025 §3b).
    AllowProduction,
    /// Approve the capture and keep its program ("Allow This Program").
    ApproveProgram,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved,
    /// The owner approved with "Approve and remember", or a capture with "Allow This
    /// Program".
    ApprovedAndRemembered,
    /// The owner approved a first use with "Allow in this folder" (ADR 0024).
    ApprovedAndGranted,
    Denied,
    TimedOut,
    /// The vault was locked or replaced, or the broker stopped, before the run used a
    /// decision. An approval from before that event is not valid.
    Invalidated,
}

/// Why [`ApprovalQueue::approve`] refused an approval. The run did not get it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalRefusal {
    /// The proof is not for an approval.
    NotAnApproval,
    /// The owner check is older than [`PROOF_LIFETIME`].
    Stale,
    /// No run with this ID waits: it ended, timed out, or belongs to an older queue.
    NotWaiting,
    /// The waiting run is not the run that the owner confirmed.
    Changed,
    /// "Approve and remember" for a run that cannot teach a pattern.
    NothingToRemember,
    /// No matching evaluation offer was available for this run.
    NothingToEvaluate,
    /// "Allow in this folder" for a run without a first use, or for a folder that is too
    /// wide for a lasting grant (the root, the home folder, or a parent of it).
    NothingToGrant,
    /// The declarations of "Allow in this folder" do not match the first use: each
    /// item without a declaration needs exactly one.
    DeclarationsDoNotMatch,
    /// A remembered answer for a run without a project, for another project or kind of
    /// action than the question names, or one that the question does not offer because
    /// it could not take effect ([`QuestionInfo::valid_answers`]: no bouncer runs, the
    /// rules are not certain of the kind of action, an item always asks, or a rule flag
    /// asks at each run).
    NoProject,
    /// "Allow production" for a question without a production item.
    NotProduction,
    /// "Allow ACTION in PROJECT" for a question with a production item: production
    /// needs its own allowance.
    ProductionNeedsAllowance,
}

impl ApprovalRefusal {
    pub fn message(self) -> &'static str {
        match self {
            Self::NotAnApproval => "The owner check was for another action. Nothing was approved.",
            Self::Stale => "The owner check is too old. Confirm again. Nothing was approved.",
            Self::NotWaiting => "The run no longer waits. Nothing was approved.",
            Self::Changed => {
                "The request changed after you saw it. Nothing was approved. Review the request again."
            }
            Self::NothingToRemember => {
                "This run cannot teach a pattern. Nothing was approved. Use \"Approve once\"."
            }
            Self::NothingToEvaluate => {
                "This run cannot authorize future evaluation. Nothing was approved. Use \"Allow once\"."
            }
            Self::NothingToGrant => {
                "This run cannot get access in a folder. Nothing was approved. Use \"Allow once\"."
            }
            Self::DeclarationsDoNotMatch => {
                "Each new credential needs one declaration. Nothing was approved. Review the request again."
            }
            Self::NoProject => {
                "Apassy cannot remember this answer for this run. Nothing was approved. Use \"Allow once\"."
            }
            Self::NotProduction => {
                "This run uses no production credential. Nothing was approved. Review the request again."
            }
            Self::ProductionNeedsAllowance => {
                "A production credential needs \"Allow production\". Nothing was approved."
            }
        }
    }
}

/// An answer with the check that the owner did for it. A denial has no check.
#[derive(Debug, Clone)]
struct Decision {
    refusal_comment: Option<String>,
    classification: Option<(crate::vault::Environment, u64)>,
    answer: Answer,
    method: Option<CheckMethod>,
    grant: Option<GrantChoice>,
    remember: Option<AnswerChoice>,
    evaluation: Option<EvaluationChoice>,
    /// The device that answered through the relay ([`Settled::answered_on`]).
    answered_on: Option<String>,
}

/// What an answer adds to its decision, apart from the answer and the check.
#[derive(Debug, Default)]
struct Extras {
    grant: Option<GrantChoice>,
    remember: Option<AnswerChoice>,
    evaluation: Option<EvaluationChoice>,
    /// The device of an answer through the relay.
    by: Option<AnswerBy>,
}

/// The question of one waiting run (ADR 0025).
#[derive(Debug, Clone)]
struct Question {
    agent_id: u64,
    /// The vault session of the question. A call from another session never joins it.
    session: [u8; 32],
    /// The run as it waits, with its IDs set to 0. An identical call joins it.
    template: PendingRun,
    /// The credentials at the first check of the call that asked ([`baseline_of`]). A
    /// call with another baseline does not join: it replaces the question.
    baseline: Baseline,
    deadline: Instant,
    /// Grows with each call that joins. Only the newest call takes the answer.
    turn: u64,
}

/// The agent of a call that waits as a question, its vault session, and its
/// [`Baseline`].
#[derive(Debug, Clone, Copy)]
struct Asker {
    agent_id: u64,
    session: [u8; 32],
    baseline: Baseline,
}

/// The run with its IDs at 0 and without the text of the bouncer and the pattern offer,
/// to compare two calls. The same request again can get another model text or another
/// approval count; it is still the same request.
fn template_of(run: &PendingRun) -> PendingRun {
    let mut template = run.clone();
    template.id = 0;
    template.question.id = 0;
    template.risk.clear();
    template.remember = None;
    template.question.why.clear();
    template.question.reason = Default::default();
    // The flags and the certainty of the command are fixed with the first run: they feed
    // the watch policy that was published with the question (relay-questions-v1 section
    // 22.3), so a joined call compares without them and keeps the first run.
    template.question.flags.clear();
    template.question.action_known = false;
    template
}

/// A digest of what the broker checks again after the answer of a question: the
/// credentials of the call and their access ([`ApprovalQueue::wait_for_question`]).
pub type Baseline = [u8; 32];

/// The [`Baseline`] of `state`: SHA-256 of its debug text. `state` is plain data (no
/// hash map), so equal state gives equal text.
pub fn baseline_of(state: &impl std::fmt::Debug) -> Baseline {
    let text = format!("{state:?}");
    let digest = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
    let mut baseline = [0; 32];
    baseline.copy_from_slice(digest.as_ref());
    baseline
}

#[derive(Debug, Default)]
struct QueueState {
    next_id: u64,
    /// Changes when [`ApprovalQueue::invalidate_all`] runs. A run that started to wait
    /// in an earlier generation cannot use a decision.
    generation: u64,
    /// The broker stopped. A new run does not wait.
    closed: bool,
    pending: Vec<PendingRun>,
    /// Socket runs that arrived before authentication, with no raw request or vault data.
    unlock_waits: BTreeMap<u64, UnlockWaitEntry>,
    /// The first-use offer of a waiting run (ADR 0024).
    offers: BTreeMap<u64, FirstUseOffer>,
    /// Local evaluation offers; excluded from PendingRun and remote signed digests.
    evaluation_offers: BTreeMap<u64, EvaluationOffer>,
    /// The question of each waiting run of a known agent (ADR 0025).
    questions: BTreeMap<u64, Question>,
    /// A caller checked before revocation can still arrive at the queue.
    revoked_agents: BTreeSet<([u8; 32], u64)>,
    /// Questions that a call with another baseline replaced. The call that waits on one
    /// ends with [`QuestionRefusal::Superseded`].
    replaced: BTreeSet<u64>,
    decisions: BTreeMap<u64, Decision>,
    /// When each waiting run started to wait. It is not part of the run, so the
    /// equality of two runs (and an owner proof for one) does not depend on it.
    waiting_since: BTreeMap<u64, Instant>,
    /// When each waiting run stops waiting. [`ApprovalQueue::approve`] refuses a run past
    /// it under the queue lock, so a decision that its waiter finds was taken in time.
    deadlines: BTreeMap<u64, Instant>,
    /// How the latest runs ended, oldest first ([`ApprovalQueue::take_ended`]).
    ended: std::collections::VecDeque<RunEnd>,
    end_notes: std::collections::VecDeque<EndNote>,
    end_seq: u64,
    /// How many waiting runs timed out since the queue started
    /// ([`ApprovalQueue::timed_out_total`]).
    timed_out: u64,
    /// How many requests found the vault locked since the queue started
    /// ([`ApprovalQueue::note_locked_request`]).
    locked_requests: u64,
}

type Notifier = Arc<dyn Fn() + Send + Sync>;

pub struct ApprovalQueue {
    state: Mutex<QueueState>,
    changed: Condvar,
    mail_tasks: super::mail_tasks::MailTaskRegistry,
    /// Called when a run starts to wait. The desktop app uses it to repaint at once.
    notifier: Mutex<Option<Notifier>>,
    watchers: Mutex<Vec<Notifier>>,
}

/// One slot in the pre-authentication queue. Dropping it withdraws the panel entry.
pub(super) struct UnlockWait<'a> {
    queue: &'a ApprovalQueue,
    id: u64,
    pub deadline: Instant,
    cancelled: Arc<AtomicBool>,
    removed: bool,
}

pub(super) enum UnlockRefusal {
    Full,
    TokenLimit,
    Closed,
}

#[derive(Debug)]
struct UnlockWaitEntry {
    deadline: Instant,
    status_key: [u8; 32],
    token_key: [u8; 32],
    vault: Arc<()>,
    cancelled: Arc<AtomicBool>,
}

impl UnlockWaitEntry {
    fn matches(&self, now: Instant, status_key: [u8; 32], vault: &Arc<()>) -> bool {
        self.deadline > now && self.status_key == status_key && Arc::ptr_eq(&self.vault, vault)
    }
}

impl UnlockWait<'_> {
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn pending(&self) -> bool {
        self.queue.state().unlock_waits.contains_key(&self.id)
    }

    pub fn pause(&self) {
        let state = self.queue.state();
        if state.unlock_waits.contains_key(&self.id) {
            let delay = self.deadline.saturating_duration_since(Instant::now());
            drop(
                self.queue
                    .changed
                    .wait_timeout(state, delay.min(WATCH_INTERVAL)),
            );
        }
    }

    /// Remove the wait under the vault lock. Notify observers when the guard
    /// drops outside that lock.
    pub fn finish(&mut self, expired: bool) {
        let mut state = self.queue.state();
        self.removed = state.unlock_waits.remove(&self.id).is_some();
        if expired && self.removed {
            ApprovalQueue::push_end_note(
                &mut state,
                EndNote {
                    id: self.id,
                    agent: UNVERIFIED_AGENT.to_owned(),
                    outcome: ApprovalOutcome::TimedOut,
                    method: None,
                    answered_on: None,
                    at: SystemTime::now(),
                    vault_locked: false,
                    unlock_wait: true,
                },
            );
        }
    }
}

impl Drop for UnlockWait<'_> {
    fn drop(&mut self) {
        let removed = self.queue.state().unlock_waits.remove(&self.id);
        if removed.is_some() || self.removed {
            self.queue.notify_watchers();
        }
    }
}

impl std::fmt::Debug for ApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalQueue").finish_non_exhaustive()
    }
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalQueue {
    pub fn new() -> Self {
        // A random start keeps IDs of one queue apart from the IDs of a later queue,
        // for example after a restart. 48 bits leave room to count up.
        let mut seed = [0u8; 8];
        let start = if getrandom::fill(&mut seed).is_ok() {
            u64::from_le_bytes(seed) >> 16
        } else {
            0
        };
        Self {
            state: Mutex::new(QueueState {
                next_id: start,
                ..QueueState::default()
            }),
            changed: Condvar::new(),
            mail_tasks: super::mail_tasks::MailTaskRegistry::new(),
            notifier: Mutex::new(None),
            watchers: Mutex::new(Vec::new()),
        }
    }

    fn state(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn mail_tasks(&self) -> &super::mail_tasks::MailTaskRegistry {
        &self.mail_tasks
    }

    /// Set the function that runs when a new run waits.
    pub fn set_notifier(&self, notifier: impl Fn() + Send + Sync + 'static) {
        *self.notifier.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(notifier));
    }

    /// Register a queue observer. Observers run after the queue releases its lock.
    pub fn watch(&self, observer: impl Fn() + Send + Sync + 'static) {
        self.watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::new(observer));
    }

    pub(super) fn notify_watchers(&self) {
        let watchers = self
            .watchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for observer in watchers {
            observer();
        }
    }

    /// Ask the desktop app to repaint: a run waits, or an agent asked for access.
    pub(crate) fn notify_owner(&self) {
        let notifier = self
            .notifier
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(notifier) = notifier {
            notifier();
        }
    }

    /// Deterministically cross the deadline without sleeping in desktop regressions.
    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn expire_question_for_test(&self, id: u64) {
        self.state()
            .questions
            .get_mut(&id)
            .expect("waiting question")
            .deadline = Instant::now();
    }

    /// Run a local Development correction while its exact question still waits.
    /// The caller must already hold the vault lock (vault before queue). Keep this
    /// guard through proof validation and persistence; never call UI or biometry here.
    pub(crate) fn with_pending_development<T>(
        &self,
        confirmed: &PendingRun,
        item_id: u64,
        correct: impl FnOnce() -> T,
    ) -> Option<T> {
        let state = self.state();
        let waiting = state.pending.iter().find(|run| run.id == confirmed.id)?;
        if waiting != confirmed
            || !waiting.question.item_ids.contains(&item_id)
            || !waiting
                .question
                .valid_answers
                .contains(&AnswerKind::CorrectEnvironment)
            || waiting
                .question
                .classifiable_item()
                .is_none_or(|item| item.item_id != item_id)
            || !state
                .questions
                .get(&confirmed.id)
                .is_some_and(|q| Instant::now() < q.deadline)
        {
            return None;
        }
        let result = correct();
        drop(state);
        Some(result)
    }

    /// Runs that wait for a decision, oldest first.
    pub fn pending(&self) -> Vec<PendingRun> {
        self.state().pending.clone()
    }

    /// How many waiting runs timed out with no answer since the queue started. The
    /// notification center counts the questions that nobody answered (ALERT-01).
    pub fn timed_out_total(&self) -> u64 {
        self.state().timed_out
    }

    /// A request found the vault locked (FLOW-07).
    /// The notification center tells the owner. The broker cannot name the agent without
    /// the vault, so this counts only.
    pub fn note_locked_request(&self) {
        {
            let mut state = self.state();
            state.locked_requests = state.locked_requests.saturating_add(1);
        }
        self.notify_owner();
    }

    /// Reserve a slot while the caller still holds the vault mutex. The caller
    /// signals the owner after releasing that mutex.
    pub(super) fn admit_unlock_wait(
        &self,
        timeout: Duration,
        status_key: [u8; 32],
        token_key: [u8; 32],
        vault: Arc<()>,
    ) -> Result<UnlockWait<'_>, UnlockRefusal> {
        let mut state = self.state();
        if state.closed {
            return Err(UnlockRefusal::Closed);
        }
        if state
            .unlock_waits
            .values()
            .filter(|entry| entry.token_key == token_key)
            .count()
            >= super::operations::MAX_AGENT_ACTIVE
        {
            return Err(UnlockRefusal::TokenLimit);
        }
        // Keep half the socket slots free, including for operation status.
        if state.unlock_waits.len() >= super::operations::MAX_ACTIVE {
            return Err(UnlockRefusal::Full);
        }
        let deadline = Instant::now() + timeout;
        state.next_id = state.next_id.wrapping_add(1);
        let id = state.next_id;
        let cancelled = Arc::new(AtomicBool::new(false));
        state.unlock_waits.insert(
            id,
            UnlockWaitEntry {
                deadline,
                status_key,
                token_key,
                vault,
                cancelled: Arc::clone(&cancelled),
            },
        );
        Ok(UnlockWait {
            queue: self,
            id,
            deadline,
            cancelled,
            removed: false,
        })
    }

    pub(super) fn announce_unlock_wait(&self) {
        self.note_locked_request();
        self.notify_watchers();
    }

    pub(super) fn has_unlock_wait(&self, status_key: [u8; 32], vault: &Arc<()>) -> bool {
        let now = Instant::now();
        self.state()
            .unlock_waits
            .values()
            .any(|entry| entry.matches(now, status_key, vault))
    }

    /// The caller can hold the vault lock. Notify observers after it releases that lock.
    pub(super) fn cancel_unlock_wait(&self, status_key: [u8; 32], vault: &Arc<()>) -> bool {
        let now = Instant::now();
        let mut state = self.state();
        let before = state.unlock_waits.len();
        state.unlock_waits.retain(|_, entry| {
            if entry.matches(now, status_key, vault) {
                entry.cancelled.store(true, Ordering::Relaxed);
                false
            } else {
                true
            }
        });
        let removed = before != state.unlock_waits.len();
        if removed {
            self.changed.notify_all();
        }
        removed
    }

    #[cfg(feature = "host")]
    pub(crate) fn locked_questions(&self) -> LockedQuestions {
        let state = self.state();
        let now = Instant::now();
        let waiting = state
            .unlock_waits
            .iter()
            .map(|(id, entry)| (*id, entry.deadline.saturating_duration_since(now)))
            .collect();
        let closed = state
            .end_notes
            .iter()
            .filter(|note| note.unlock_wait)
            .cloned()
            .collect();
        LockedQuestions { waiting, closed }
    }

    /// How many requests found the vault locked since the queue started.
    pub fn locked_requests_total(&self) -> u64 {
        self.state().locked_requests
    }

    /// Runs that wait for a decision, oldest first, with the time since each one started
    /// to wait. The iPhone inbox shows it as `waiting_seconds`.
    pub fn pending_with_age(&self) -> Vec<(PendingRun, Duration)> {
        let state = self.state();
        let now = Instant::now();
        state
            .pending
            .iter()
            .map(|run| {
                let age = state
                    .waiting_since
                    .get(&run.id)
                    .map_or(Duration::ZERO, |since| {
                        now.saturating_duration_since(*since)
                    });
                (run.clone(), age)
            })
            .collect()
    }

    /// Runs that wait for a decision, oldest first, with the time left until each one
    /// stops waiting: its own deadline, which can be shorter than the broker's wait (a
    /// mail send ends with its task). The question window shows this time.
    pub fn pending_with_left(&self) -> Vec<(PendingRun, Duration)> {
        let state = self.state();
        let now = Instant::now();
        state
            .pending
            .iter()
            .map(|run| {
                let left = state
                    .deadlines
                    .get(&run.id)
                    .map_or(Duration::ZERO, |deadline| {
                        deadline.saturating_duration_since(now)
                    });
                (run.clone(), left)
            })
            .collect()
    }

    #[cfg(feature = "host")]
    pub(crate) fn is_waiting(&self, run: &PendingRun) -> bool {
        let state = self.state();
        !Self::past_deadline(&state, run.id) && state.pending.contains(run)
    }

    /// Approve a waiting run (goal item A4). `proof` must come from
    /// [`OwnerGate::authorize`] for [`OwnerAction::ApproveRun`] or
    /// [`OwnerAction::ApproveAndRemember`], with the run exactly as it waits now. A
    /// notification or an acknowledgment cannot make a proof, so it is never an
    /// approval (goal item N4). "Approve and remember" needs a run with a pattern
    /// offer. Its run ends with [`ApprovalOutcome::ApprovedAndRemembered`], and the
    /// broker then adds one approval to the pattern (ADR 0010).
    pub fn approve(&self, proof: OwnerProof) -> Result<(), ApprovalRefusal> {
        self.approve_from(proof, None)
    }

    /// [`Self::approve`] of an answer through the relay: `by` is recorded with the
    /// approval under the queue lock, only when this approval ends the run.
    pub fn approve_from(
        &self,
        proof: OwnerProof,
        by: Option<AnswerBy>,
    ) -> Result<(), ApprovalRefusal> {
        let Some(confirmed) = proof.action().run() else {
            return Err(ApprovalRefusal::NotAnApproval);
        };
        let answer = match proof.action() {
            OwnerAction::ApproveAndRemember(_) => Answer::ApproveAndRemember,
            OwnerAction::ApproveAndGrant { .. } => Answer::ApproveAndGrant,
            OwnerAction::ApproveInProject { .. } => Answer::ApproveInProject,
            OwnerAction::AllowProduction { .. } => Answer::AllowProduction,
            OwnerAction::ApproveProgram(_) => Answer::ApproveProgram,
            _ => Answer::Approve,
        };
        let method = proof.method();
        let mut state = self.state();
        // Waiting for the queue mutex must not preserve expired/revoked authority.
        if !proof.is_fresh() {
            return Err(ApprovalRefusal::Stale);
        }
        // A run past its deadline no longer waits, also before its waiter wakes to end it.
        if Self::past_deadline(&state, confirmed.id) {
            return Err(ApprovalRefusal::NotWaiting);
        }
        if let Some(question) = state.questions.get(&confirmed.id) {
            proof
                .check(proof.action(), &question.session)
                .map_err(|_| ApprovalRefusal::Changed)?;
        }
        match state.pending.iter().find(|run| run.id == confirmed.id) {
            None => Err(ApprovalRefusal::NotWaiting),
            Some(waiting) if waiting != confirmed => Err(ApprovalRefusal::Changed),
            Some(waiting) if answer == Answer::ApproveAndRemember && waiting.remember.is_none() => {
                Err(ApprovalRefusal::NothingToRemember)
            }
            Some(waiting)
                if answer == Answer::ApproveProgram
                    && !waiting
                        .question
                        .valid_answers
                        .contains(&AnswerKind::AllowProgram) =>
            {
                Err(ApprovalRefusal::NothingToRemember)
            }
            Some(waiting) => {
                let remember = match proof.action() {
                    OwnerAction::ApproveInProject {
                        project,
                        action,
                        duration,
                        ..
                    } => Some(Self::answer_choice(
                        waiting, project, *action, false, *duration,
                    )?),
                    OwnerAction::AllowProduction {
                        project,
                        action,
                        duration,
                        ..
                    } => Some(Self::answer_choice(
                        waiting, project, *action, true, *duration,
                    )?),
                    _ => None,
                };
                let grant = match proof.action() {
                    OwnerAction::ApproveAndGrant {
                        offer,
                        declarations,
                        ..
                    } => Some(Self::grant_choice(
                        state.offers.get(&confirmed.id),
                        offer,
                        declarations,
                    )?),
                    _ => None,
                };
                let evaluation = match proof.action() {
                    OwnerAction::ApproveAndEvaluate {
                        offer,
                        confirmations,
                        ..
                    } => {
                        let question = state
                            .questions
                            .get(&confirmed.id)
                            .ok_or(ApprovalRefusal::NothingToEvaluate)?;
                        proof
                            .check(proof.action(), &question.session)
                            .map_err(|_| ApprovalRefusal::Changed)?;
                        Some(Self::evaluation_choice(
                            waiting,
                            question.agent_id,
                            state.evaluation_offers.get(&confirmed.id),
                            offer,
                            confirmations,
                        )?)
                    }
                    _ => None,
                };
                // Checking the proof can wait on the owner window's lifecycle probe:
                // the deadline is checked again just before the decision, under the lock.
                if Self::past_deadline(&state, confirmed.id) {
                    return Err(ApprovalRefusal::NotWaiting);
                }
                Self::settle(
                    &mut state,
                    confirmed.id,
                    answer,
                    Some(method),
                    Extras {
                        grant,
                        remember,
                        evaluation,
                        by,
                    },
                );
                self.changed.notify_all();
                drop(state);
                self.notify_watchers();
                Ok(())
            }
        }
    }

    /// True when the run `id` is past its deadline now.
    fn past_deadline(state: &QueueState, id: u64) -> bool {
        state
            .deadlines
            .get(&id)
            .is_some_and(|deadline| Instant::now() >= *deadline)
    }

    fn evaluation_choice(
        run: &PendingRun,
        agent_id: u64,
        waiting: Option<&EvaluationOffer>,
        confirmed: &EvaluationOffer,
        confirmations: &[EvaluationConfirmation],
    ) -> Result<EvaluationChoice, ApprovalRefusal> {
        let waiting = waiting.ok_or(ApprovalRefusal::NothingToEvaluate)?;
        if waiting != confirmed
            || waiting.agent_id != agent_id
            || run.question.project.as_ref() != Some(&waiting.project)
            || run.question.action != waiting.action
            || waiting.items.is_empty()
        {
            return Err(ApprovalRefusal::Changed);
        }
        let expected: BTreeMap<_, _> = waiting
            .items
            .iter()
            .map(|item| (item.confirmation.item_id, &item.confirmation))
            .collect();
        let requested: BTreeSet<_> = run.question.item_ids.iter().copied().collect();
        if expected.len() != waiting.items.len()
            || requested.len() != run.question.item_ids.len()
            || expected.keys().copied().collect::<BTreeSet<_>>() != requested
            || confirmations.len() != expected.len()
        {
            return Err(ApprovalRefusal::Changed);
        }
        let mut seen = BTreeSet::new();
        for confirmation in confirmations {
            let Some(offered) = expected.get(&confirmation.item_id) else {
                return Err(ApprovalRefusal::Changed);
            };
            // Only the environment and risk fields can be corrected by the owner.
            if !seen.insert(confirmation.item_id)
                || confirmation.revision != offered.revision
                || confirmation.hosts != offered.hosts
            {
                return Err(ApprovalRefusal::Changed);
            }
        }
        Ok(EvaluationChoice {
            offer: waiting.clone(),
            confirmations: confirmations.to_vec(),
        })
    }

    /// The answer of "Allow ACTION in PROJECT" or "Allow production": the project and
    /// the kind of action must be those of the waiting question, and production needs
    /// its own answer (ADR 0025 §3b).
    fn answer_choice(
        waiting: &PendingRun,
        project: &Project,
        action: ActionKind,
        production: bool,
        duration: AnswerDuration,
    ) -> Result<AnswerChoice, ApprovalRefusal> {
        let question = &waiting.question;
        if question.item_ids.is_empty()
            || question.project.as_ref() != Some(project)
            || question.action != action
        {
            return Err(ApprovalRefusal::NoProject);
        }
        let offered = if production {
            AnswerKind::Production(action)
        } else {
            AnswerKind::InProject(action)
        };
        match (production, question.production) {
            (true, false) => Err(ApprovalRefusal::NotProduction),
            (false, true) => Err(ApprovalRefusal::ProductionNeedsAllowance),
            _ if !question.valid_answers.contains(&offered) => Err(ApprovalRefusal::NoProject),
            _ => Ok(AnswerChoice {
                project: project.clone(),
                action,
                production,
                duration,
            }),
        }
    }

    /// The grant of "Allow in this folder": the offer must be the waiting offer, and each
    /// item without a declaration needs exactly one declaration (ADR 0024).
    fn grant_choice(
        waiting: Option<&FirstUseOffer>,
        confirmed: &FirstUseOffer,
        declarations: &[FirstUseDeclaration],
    ) -> Result<GrantChoice, ApprovalRefusal> {
        let Some(waiting) = waiting else {
            return Err(ApprovalRefusal::NothingToGrant);
        };
        if waiting != confirmed {
            return Err(ApprovalRefusal::Changed);
        }
        // A crafted request cannot save a lasting grant for the root or the home folder.
        if folder_is_broad(&waiting.folder) {
            return Err(ApprovalRefusal::NothingToGrant);
        }
        let undeclared: Vec<u64> = waiting
            .items
            .iter()
            .filter(|item| item.declaration.is_none())
            .map(|item| item.item_id)
            .collect();
        let mut named: Vec<u64> = declarations.iter().map(|d| d.item_id).collect();
        named.sort_unstable();
        let mut expected = undeclared;
        expected.sort_unstable();
        if named != expected {
            return Err(ApprovalRefusal::DeclarationsDoNotMatch);
        }
        Ok(GrantChoice {
            folder: waiting.folder.clone(),
            declarations: declarations.to_vec(),
        })
    }

    /// The first-use offer of a waiting run, or `None` (ADR 0024).
    pub fn first_use(&self, id: u64) -> Option<FirstUseOffer> {
        self.state().offers.get(&id).cloned()
    }

    /// The exact evaluation offer currently shown for a waiting run.
    pub fn evaluation_offer(&self, id: u64) -> Option<EvaluationOffer> {
        self.state().evaluation_offers.get(&id).cloned()
    }

    /// Deny a waiting run. A denial needs no owner check. Returns false when the run
    /// no longer waits.
    pub fn deny(&self, id: u64) -> bool {
        let mut state = self.state();
        if !state.pending.iter().any(|run| run.id == id) {
            return false;
        }
        Self::settle(&mut state, id, Answer::Deny, None, Extras::default());
        self.changed.notify_all();
        drop(state);
        self.notify_watchers();
        true
    }

    /// Deny this agent's questions in the revoked vault session.
    #[cfg(feature = "host")]
    pub(crate) fn deny_agent(&self, agent_id: u64, session: [u8; 32]) -> usize {
        let mut state = self.state();
        state.revoked_agents.insert((session, agent_id));
        let ids: Vec<_> = state
            .questions
            .iter()
            .filter(|(_, question)| question.agent_id == agent_id && question.session == session)
            .map(|(&id, _)| id)
            .collect();
        for id in &ids {
            Self::settle(&mut state, *id, Answer::Deny, None, Extras::default());
        }
        if !ids.is_empty() {
            self.changed.notify_all();
            drop(state);
            self.notify_watchers();
        }
        ids.len()
    }

    /// Deny the exact run shown by the native request panel.
    #[cfg(feature = "host")]
    pub(crate) fn deny_shown(&self, run: &PendingRun) -> Result<(), ApprovalRefusal> {
        self.deny_run(run, None, None)
    }

    /// Deny exactly `run`, as it waits now: `NotWaiting` when no run with its ID waits or
    /// its deadline passed, `Changed` when the waiting run differs. `comment` is the
    /// owner's refusal text ("Deny with a comment"). `by` is the device of an answer
    /// through the relay, recorded with the denial under the queue lock.
    pub fn deny_run(
        &self,
        run: &PendingRun,
        comment: Option<&str>,
        by: Option<AnswerBy>,
    ) -> Result<(), ApprovalRefusal> {
        let mut state = self.state();
        if Self::past_deadline(&state, run.id) {
            return Err(ApprovalRefusal::NotWaiting);
        }
        let current = state.pending.iter().find(|current| current.id == run.id);
        match current {
            None => return Err(ApprovalRefusal::NotWaiting),
            Some(current) if current != run => return Err(ApprovalRefusal::Changed),
            Some(_) => {}
        }
        Self::settle(
            &mut state,
            run.id,
            Answer::Deny,
            None,
            Extras {
                by,
                ..Extras::default()
            },
        );
        if let Some(comment) = comment
            && let Some(decision) = state.decisions.get_mut(&run.id)
        {
            decision.refusal_comment = Some(refusal_comment(comment));
        }
        self.changed.notify_all();
        drop(state);
        self.notify_watchers();
        Ok(())
    }

    /// Refusal text is data returned only on the denied path, never an approval.
    pub fn deny_with_comment(&self, id: u64, comment: &str) -> bool {
        let mut state = self.state();
        if !state.pending.iter().any(|run| run.id == id) {
            return false;
        }
        Self::settle(&mut state, id, Answer::Deny, None, Extras::default());
        state.decisions.get_mut(&id).unwrap().refusal_comment = Some(refusal_comment(comment));
        self.changed.notify_all();
        drop(state);
        self.notify_watchers();
        true
    }

    /// Approve `run` with the classification of its one unconfirmed item. `by` is the
    /// device of an answer through the relay, recorded under the queue lock.
    pub(crate) fn classify_and_approve(
        &self,
        run: &PendingRun,
        environment: crate::vault::Environment,
        item_id: u64,
        proof: OwnerProof,
        by: Option<AnswerBy>,
    ) -> bool {
        let mut state = self.state();
        let expected = if matches!(proof.action(), OwnerAction::ClassifyRemoteRun { .. }) {
            OwnerAction::ClassifyRemoteRun {
                run: run.clone(),
                environment,
            }
        } else {
            OwnerAction::QuestionDevelopment {
                run_id: run.id,
                item_id,
            }
        };
        if !state
            .questions
            .get(&run.id)
            .is_some_and(|q| proof.check(&expected, &q.session).is_ok())
            || run
                .question
                .classifiable_item()
                .is_none_or(|item| item.item_id != item_id)
            || !matches!(
                environment,
                crate::vault::Environment::Development | crate::vault::Environment::Production
            )
            || !state.pending.iter().any(|r| r == run)
            || !state
                .questions
                .get(&run.id)
                .is_some_and(|q| Instant::now() < q.deadline)
        {
            return false;
        }
        Self::settle(
            &mut state,
            run.id,
            Answer::Approve,
            Some(proof.method()),
            Extras {
                by,
                ..Extras::default()
            },
        );
        state.decisions.get_mut(&run.id).unwrap().classification = Some((environment, item_id));
        self.changed.notify_all();
        drop(state);
        self.notify_watchers();
        true
    }

    /// Deny a waiting question and make the agent stricter (ADR 0025 §3f): "Not for this
    /// agent" or "Always ask for this agent" for each item of the question, or
    /// "Disconnect the agent". It takes authority away and needs no owner check.
    ///
    /// The caller holds the vault (the owner thread takes the vault lock, then the queue
    /// lock). `Ok(false)`: the run no longer waits, and nothing changed. A run without a
    /// known agent is not denied (`InvalidInput`): use [`Self::deny`]. When the vault
    /// change fails, the run is still denied and the error is returned.
    pub fn deny_stricter(
        &self,
        id: u64,
        stricter: StricterAnswer,
        vault: &mut Vault,
    ) -> VaultResult<bool> {
        self.deny_stricter_with(id, None, stricter, vault, None)
    }

    /// [`Self::deny_stricter`] of exactly `run` as it waits now (`Ok(false)` when it
    /// changed or no longer waits), for an answer through the relay: `by` is recorded
    /// with the denial under the queue lock.
    pub fn deny_stricter_from(
        &self,
        run: &PendingRun,
        stricter: StricterAnswer,
        vault: &mut Vault,
        by: Option<AnswerBy>,
    ) -> VaultResult<bool> {
        self.deny_stricter_with(run.id, Some(run), stricter, vault, by)
    }

    fn deny_stricter_with(
        &self,
        id: u64,
        expected: Option<&PendingRun>,
        stricter: StricterAnswer,
        vault: &mut Vault,
        by: Option<AnswerBy>,
    ) -> VaultResult<bool> {
        let mut state = self.state();
        let Some(run) = state.pending.iter().find(|run| run.id == id).cloned() else {
            return Ok(false);
        };
        if expected.is_some_and(|expected| *expected != run)
            || (expected.is_some() && Self::past_deadline(&state, id))
        {
            return Ok(false);
        }
        let Some(agent) = state.questions.get(&id).map(|question| question.agent_id) else {
            return Err(VaultError::new(VaultErrorKind::InvalidInput));
        };
        let changed = match stricter {
            StricterAnswer::NeverForAgent | StricterAnswer::AlwaysAskForAgent => {
                let kind = if stricter == StricterAnswer::NeverForAgent {
                    ExceptionKind::Never
                } else {
                    ExceptionKind::AlwaysAsk
                };
                run.question
                    .item_ids
                    .iter()
                    .try_for_each(|item| vault.add_agent_exception(agent, *item, kind))
            }
            StricterAnswer::Disconnect => vault.revoke_agent(agent),
        };
        Self::settle(
            &mut state,
            id,
            Answer::Deny,
            None,
            Extras {
                by,
                ..Extras::default()
            },
        );
        self.changed.notify_all();
        drop(state);
        self.notify_watchers();
        changed.map(|()| true)
    }

    /// "Deny, and not for this agent".
    pub fn deny_and_never(&self, id: u64, vault: &mut Vault) -> VaultResult<bool> {
        self.deny_stricter(id, StricterAnswer::NeverForAgent, vault)
    }

    /// "Deny, and always ask for this agent".
    pub fn deny_and_always_ask(&self, id: u64, vault: &mut Vault) -> VaultResult<bool> {
        self.deny_stricter(id, StricterAnswer::AlwaysAskForAgent, vault)
    }

    /// "Deny, and disconnect the agent".
    pub fn deny_and_disconnect(&self, id: u64, vault: &mut Vault) -> VaultResult<bool> {
        self.deny_stricter(id, StricterAnswer::Disconnect, vault)
    }

    /// The ends of waiting runs since the last call, oldest first: an answer, a timeout,
    /// or an invalid session. At most the last 256 are kept.
    pub fn take_ended(&self) -> Vec<RunEnd> {
        self.state().ended.drain(..).collect()
    }

    /// Read ends after `seq`, oldest first, and return the new cursor. A zero cursor
    /// reads all retained ends. At most the last 256 are kept independently of `take_ended`.
    pub fn ends_since(&self, seq: u64) -> (Vec<EndNote>, u64) {
        let state = self.state();
        let count = state.end_seq.saturating_sub(seq).min(MAX_ENDED as u64) as usize;
        let skip = state.end_notes.len().saturating_sub(count);
        (
            state.end_notes.iter().skip(skip).cloned().collect(),
            state.end_seq,
        )
    }

    /// Note how the waiting run `id` ends, when it waits.
    fn note_end(
        state: &mut QueueState,
        id: u64,
        outcome: ApprovalOutcome,
        method: Option<CheckMethod>,
        by: Option<&AnswerBy>,
        vault_locked: bool,
    ) {
        if let Some(run) = state.pending.iter().find(|run| run.id == id) {
            if outcome == ApprovalOutcome::TimedOut {
                state.timed_out = state.timed_out.saturating_add(1);
            }
            if state.ended.len() >= MAX_ENDED {
                state.ended.pop_front();
            }
            let note = EndNote {
                id,
                agent: run.agent.clone(),
                outcome,
                method,
                answered_on: by.map(|by| by.label.clone()),
                at: SystemTime::now(),
                vault_locked,
                unlock_wait: false,
            };
            Self::push_end_note(state, note);
            state.ended.push_back(RunEnd {
                id,
                outcome,
                method,
                by: by.cloned(),
            });
        }
    }

    fn push_end_note(state: &mut QueueState, note: EndNote) {
        if state.end_notes.len() >= MAX_ENDED {
            state.end_notes.pop_front();
        }
        state.end_seq += 1;
        state.end_notes.push_back(note);
    }

    /// Record the answer that ends the waiting run `id`, under the queue lock that the
    /// caller holds: its end, its decision, and the device of an answer through the relay
    /// with it ([`AnswerBy`]).
    fn settle(
        state: &mut QueueState,
        id: u64,
        answer: Answer,
        method: Option<CheckMethod>,
        extras: Extras,
    ) {
        let Extras {
            grant,
            remember,
            evaluation,
            by,
        } = extras;
        Self::note_end(
            state,
            id,
            Self::outcome_of(answer),
            method,
            by.as_ref(),
            false,
        );
        let answered_on = by.map(|by| by.label);
        state.pending.retain(|run| run.id != id);
        state.waiting_since.remove(&id);
        state.deadlines.remove(&id);
        state.offers.remove(&id);
        state.evaluation_offers.remove(&id);
        state.questions.remove(&id);
        state.decisions.insert(
            id,
            Decision {
                refusal_comment: None,
                classification: None,
                answer,
                method,
                grant,
                remember,
                evaluation,
                answered_on,
            },
        );
    }

    fn outcome_of(answer: Answer) -> ApprovalOutcome {
        match answer {
            Answer::Approve | Answer::ApproveInProject | Answer::AllowProduction => {
                ApprovalOutcome::Approved
            }
            Answer::ApproveAndRemember | Answer::ApproveProgram => {
                ApprovalOutcome::ApprovedAndRemembered
            }
            Answer::ApproveAndGrant => ApprovalOutcome::ApprovedAndGranted,
            Answer::Deny => ApprovalOutcome::Denied,
        }
    }

    /// Remove a run that ended without a decision: a timeout, or an invalid session.
    fn forget(state: &mut QueueState, id: u64, outcome: ApprovalOutcome, vault_locked: bool) {
        Self::note_end(state, id, outcome, None, None, vault_locked);
        state.pending.retain(|pending| pending.id != id);
        state.waiting_since.remove(&id);
        state.deadlines.remove(&id);
        state.offers.remove(&id);
        state.evaluation_offers.remove(&id);
        state.questions.remove(&id);
    }

    /// End every waiting run and every decision that a run did not use yet.
    pub fn invalidate_all(&self) {
        self.invalidate(false);
    }

    /// End every waiting run and clear the panel history when the vault locks.
    pub(crate) fn invalidate_for_vault_lock(&self) {
        self.invalidate(true);
    }

    fn invalidate(&self, vault_locked: bool) {
        let _ = self.mail_tasks.invalidate_all();
        let mut state = self.state();
        state.generation = state.generation.wrapping_add(1);
        let ids: Vec<u64> = state.pending.iter().map(|run| run.id).collect();
        for id in ids {
            Self::note_end(
                &mut state,
                id,
                ApprovalOutcome::Invalidated,
                None,
                None,
                vault_locked,
            );
        }
        state.pending.clear();
        state.unlock_waits.clear();
        state.waiting_since.clear();
        state.deadlines.clear();
        state.offers.clear();
        state.evaluation_offers.clear();
        state.questions.clear();
        state.revoked_agents.clear();
        state.decisions.clear();
        if vault_locked {
            state.end_notes.clear();
        }
        self.changed.notify_all();
        drop(state);
        self.notify_watchers();
    }

    /// End every waiting run and refuse new waits. The broker calls this when it stops.
    pub fn close(&self) {
        self.state().closed = true;
        self.invalidate(false);
    }

    /// Put a run in the queue and wait for the owner or the timeout.
    ///
    /// `still_valid` checks the vault session of the run. It runs without the queue
    /// lock, about every 100 ms. When it returns false, the wait ends with
    /// [`ApprovalOutcome::Invalidated`], also after an approval that the run did not use.
    pub fn wait_for(
        &self,
        run: PendingRun,
        timeout: Duration,
        still_valid: impl Fn() -> bool,
    ) -> ApprovalOutcome {
        self.wait_for_decision(run, timeout, still_valid).0
    }

    /// Like [`Self::wait_for`], and also the check that the owner did for an approval:
    /// Touch ID, the passphrase, or the iPhone. The check is `None` for every other
    /// outcome. The activity log names it.
    pub fn wait_for_decision(
        &self,
        run: PendingRun,
        timeout: Duration,
        still_valid: impl Fn() -> bool,
    ) -> (ApprovalOutcome, Option<CheckMethod>) {
        let settled = match self.wait(run, None, None, None, timeout, still_valid) {
            Ok(settled) => settled,
            Err(_) => Settled::ended(ApprovalOutcome::Invalidated),
        };
        (settled.outcome, settled.method)
    }

    /// Put the question of `agent_id` in the queue and wait for the owner or the timeout
    /// (ADR 0025). `session` is the vault epoch of the run.
    ///
    /// An agent has at most one waiting question: another question of the agent gives
    /// [`QuestionRefusal::Busy`]. The same run again (equal except for its IDs), from the
    /// same agent in the same session, with the same `baseline`, joins the waiting
    /// question and keeps its time limit; the older call then ends with
    /// [`QuestionRefusal::Superseded`], so only the newest call gets the answer and one
    /// answer starts one run.
    ///
    /// `baseline` is the digest of what the broker checks again after the answer
    /// ([`baseline_of`]). The same run with another baseline (a credential changed after
    /// the question showed) does not join: the waiting question ends, its call ends with
    /// [`QuestionRefusal::Superseded`], and this call asks again with a new question and
    /// a new time limit. So an answer always covers the credentials as they were when its
    /// question showed.
    pub fn wait_for_question(
        &self,
        run: PendingRun,
        agent_id: u64,
        session: [u8; 32],
        baseline: Baseline,
        timeout: Duration,
        still_valid: impl Fn() -> bool,
    ) -> Result<Settled, QuestionRefusal> {
        self.wait_for_evaluation_question(
            run,
            agent_id,
            session,
            baseline,
            None,
            timeout,
            still_valid,
        )
    }

    /// Like [`Self::wait_for_question`], with a local authenticated offer for future
    /// model evaluation. A changed offer replaces the waiting question, even when the
    /// credential baseline is unchanged. Remote answers never authorize evaluation.
    #[allow(clippy::too_many_arguments)]
    pub fn wait_for_evaluation_question(
        &self,
        run: PendingRun,
        agent_id: u64,
        session: [u8; 32],
        baseline: Baseline,
        offer: Option<EvaluationOffer>,
        timeout: Duration,
        still_valid: impl Fn() -> bool,
    ) -> Result<Settled, QuestionRefusal> {
        let asker = Asker {
            agent_id,
            session,
            baseline,
        };
        self.wait(run, None, offer, Some(asker), timeout, still_valid)
    }

    /// Like [`Self::wait_for_decision`], for a run with a first use (ADR 0024). The
    /// owner can answer with "Allow in this folder"; then [`Settled::grant`] has what
    /// the broker saves. A first use of the same agent that already waits refuses the
    /// wait, so one agent cannot fill the queue with first uses.
    pub fn wait_for_first_use(
        &self,
        run: PendingRun,
        offer: FirstUseOffer,
        timeout: Duration,
        still_valid: impl Fn() -> bool,
    ) -> Result<Settled, FirstUseBusy> {
        let asker = Asker {
            agent_id: offer.agent_id,
            session: [0; 32],
            baseline: [0; 32],
        };
        self.wait(run, Some(offer), None, Some(asker), timeout, still_valid)
            .map_err(|_| FirstUseBusy)
    }

    fn wait(
        &self,
        mut run: PendingRun,
        offer: Option<FirstUseOffer>,
        evaluation: Option<EvaluationOffer>,
        agent: Option<Asker>,
        timeout: Duration,
        still_valid: impl Fn() -> bool,
    ) -> Result<Settled, QuestionRefusal> {
        let _waiting = super::operations::waiting();
        let mut state = self.state();
        if state.closed || super::operations::cancelled() {
            return Ok(Settled::ended(ApprovalOutcome::Invalidated));
        }
        if agent.is_some_and(|asker| {
            state
                .revoked_agents
                .contains(&(asker.session, asker.agent_id))
        }) {
            return Ok(Settled::ended(ApprovalOutcome::Denied));
        }
        let generation = state.generation;
        let template = template_of(&run);
        let mut replaced = None;
        let joined = match agent {
            Some(asker) => {
                match state
                    .questions
                    .iter()
                    .find(|(_, question)| question.agent_id == asker.agent_id)
                {
                    Some((id, question))
                        if offer.is_none()
                            && question.session == asker.session
                            && question.template == template =>
                    {
                        if question.baseline == asker.baseline
                            && state.evaluation_offers.get(id) == evaluation.as_ref()
                        {
                            let id = *id;
                            let question = state.questions.get_mut(&id).expect("waiting question");
                            question.turn = question.turn.wrapping_add(1);
                            if let Some(deadline) = super::operations::unlock_deadline() {
                                question.deadline = question.deadline.min(deadline);
                            }
                            let turn = question.turn;
                            let deadline = question.deadline;
                            state.deadlines.insert(id, deadline);
                            Some((id, turn, deadline))
                        } else {
                            replaced = Some(*id);
                            None
                        }
                    }
                    Some(_) => return Err(QuestionRefusal::Busy),
                    None => None,
                }
            }
            None => None,
        };
        if let Some(old) = replaced {
            // A credential or evaluation offer changed after the old question showed.
            // Ask again so the owner authorizes only the current credential and scope.
            Self::forget(&mut state, old, ApprovalOutcome::Invalidated, false);
            state.replaced.insert(old);
        }
        let attached = joined.is_some();
        let (id, turn, deadline) = match joined {
            Some(joined) => joined,
            None => {
                let deadline = Instant::now() + timeout;
                let deadline = super::operations::unlock_deadline()
                    .map_or(deadline, |unlock_deadline| deadline.min(unlock_deadline));
                state.next_id = state.next_id.wrapping_add(1);
                let id = state.next_id;
                run.id = id;
                run.question.id = id;
                state.pending.push(run);
                state.waiting_since.insert(id, Instant::now());
                state.deadlines.insert(id, deadline);
                if let Some(offer) = offer {
                    state.offers.insert(id, offer);
                }
                if let Some(offer) = evaluation {
                    state.evaluation_offers.insert(id, offer);
                }
                if let Some(asker) = agent {
                    state.questions.insert(
                        id,
                        Question {
                            agent_id: asker.agent_id,
                            session: asker.session,
                            template,
                            baseline: asker.baseline,
                            deadline,
                            turn: 0,
                        },
                    );
                }
                (id, 0, deadline)
            }
        };
        self.changed.notify_all();
        drop(state);
        if !attached {
            self.notify_watchers();
            self.notify_owner();
        }
        // The newest call that joined the question takes the answer.
        let superseded = |state: &QueueState| {
            agent.is_some()
                && state
                    .questions
                    .get(&id)
                    .is_some_and(|question| question.turn != turn)
        };
        loop {
            let mut state = self.state();
            if state.replaced.remove(&id) {
                return Err(QuestionRefusal::Superseded);
            }
            if state.generation != generation || super::operations::cancelled() {
                Self::forget(&mut state, id, ApprovalOutcome::Invalidated, false);
                state.decisions.remove(&id);
                drop(state);
                self.notify_watchers();
                return Ok(Settled::ended(ApprovalOutcome::Invalidated));
            }
            if superseded(&state) {
                return Err(QuestionRefusal::Superseded);
            }
            // An approval is only recorded before the deadline, under this lock
            // ([`Self::approve`]): a decision found here came in time.
            if let Some(decision) = state.decisions.remove(&id) {
                let outcome = Self::outcome_of(decision.answer);
                return Ok(Settled {
                    outcome,
                    refusal_comment: decision.refusal_comment,
                    classification: decision.classification.map(|(environment, _)| environment),
                    classified_item: decision.classification.map(|(_, item_id)| item_id),
                    method: decision.method,
                    grant: decision.grant,
                    answer: decision.remember,
                    evaluation: decision.evaluation,
                    attached,
                    answered_on: decision.answered_on,
                });
            }
            if !state.pending.iter().any(|pending| pending.id == id) {
                // The question ended without an answer for this call: the call that
                // owned it saw an invalid session.
                return Ok(Settled::ended(ApprovalOutcome::Invalidated));
            }
            let now = Instant::now();
            if now >= deadline {
                Self::forget(&mut state, id, ApprovalOutcome::TimedOut, false);
                drop(state);
                self.notify_watchers();
                return Ok(Settled {
                    attached,
                    ..Settled::ended(ApprovalOutcome::TimedOut)
                });
            }
            let wait = (deadline - now).min(WATCH_INTERVAL);
            drop(
                self.changed
                    .wait_timeout(state, wait)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0,
            );
            // The check can take the vault lock. The owner thread takes the vault lock
            // and then the queue lock, so do not hold the queue lock here.
            if !still_valid() {
                let mut state = self.state();
                if state.replaced.remove(&id) || superseded(&state) {
                    return Err(QuestionRefusal::Superseded);
                }
                Self::forget(&mut state, id, ApprovalOutcome::Invalidated, true);
                state.decisions.remove(&id);
                drop(state);
                self.notify_watchers();
                return Ok(Settled::ended(ApprovalOutcome::Invalidated));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;

    use super::*;

    #[cfg(feature = "host")]
    #[test]
    fn expired_unlock_wait_is_replaced_by_a_generic_close() {
        let queue = ApprovalQueue::new();
        let mut wait = queue
            .admit_unlock_wait(Duration::ZERO, [1; 32], [2; 32], Arc::new(()))
            .ok()
            .unwrap();
        let waiting = queue.locked_questions();
        assert_eq!(waiting.waiting, [(wait.id, Duration::ZERO)]);
        assert!(waiting.closed.is_empty());
        wait.finish(true);
        drop(wait);
        let closed = queue.locked_questions();
        assert!(closed.waiting.is_empty());
        assert_eq!(closed.closed.len(), 1);
        assert_eq!(closed.closed[0].id, waiting.waiting[0].0);
        assert_eq!(closed.closed[0].agent, UNVERIFIED_AGENT);
        assert_eq!(closed.closed[0].outcome, ApprovalOutcome::TimedOut);
        queue.invalidate_for_vault_lock();
        assert!(queue.locked_questions().closed.is_empty());
    }

    #[test]
    fn classification_requires_the_exact_live_pending_question() {
        for environment in [
            crate::vault::Environment::Development,
            crate::vault::Environment::Production,
        ] {
            for end in [
                "happy",
                "remote-wrong-environment",
                "remote-wrong-run",
                "changed",
                "expired",
                "removed",
                "wrong-item",
                "wrong-epoch",
            ] {
                let queue = Arc::new(ApprovalQueue::new());
                let mut template = run();
                template.question.items.push(QuestionItem {
                    item_id: 7,
                    unconfirmed: true,
                    ..Default::default()
                });
                let q = Arc::clone(&queue);
                let waiter = std::thread::spawn(move || {
                    q.wait_for_question(
                        template,
                        1,
                        [1; 32],
                        [0; 32],
                        Duration::from_secs(5),
                        || true,
                    )
                });
                let id = wait_until_pending(&queue);
                let pending = queue.pending()[0].clone();
                let item_id = if end == "wrong-item" { 8 } else { 7 };
                let action = match end {
                    "remote-wrong-environment" => OwnerAction::ClassifyRemoteRun {
                        run: pending.clone(),
                        environment: if environment == crate::vault::Environment::Development {
                            crate::vault::Environment::Production
                        } else {
                            crate::vault::Environment::Development
                        },
                    },
                    "remote-wrong-run" => {
                        let mut changed = pending.clone();
                        changed.purpose.push_str("changed");
                        OwnerAction::ClassifyRemoteRun {
                            run: changed,
                            environment,
                        }
                    }
                    _ => OwnerAction::QuestionDevelopment {
                        run_id: id,
                        item_id,
                    },
                };
                let proof = OwnerProof::issue_for_test(
                    action,
                    if end == "wrong-epoch" {
                        [2; 32]
                    } else {
                        [1; 32]
                    },
                    Instant::now(),
                );
                match end {
                    "changed" => queue.state().pending[0].purpose.push_str("changed"),
                    "expired" => {
                        queue.state().questions.get_mut(&id).unwrap().deadline = Instant::now()
                    }
                    "removed" => {
                        queue.deny(id);
                    }
                    _ => {}
                }
                assert_eq!(
                    queue.classify_and_approve(&pending, environment, item_id, proof, None),
                    end == "happy",
                    "{end}"
                );
                if end != "happy" {
                    queue.deny(id);
                }
                let settled = waiter.join().unwrap().unwrap();
                assert_eq!(
                    settled.classification,
                    (end == "happy").then_some(environment)
                );
                assert_eq!(settled.classified_item, (end == "happy").then_some(7));
            }
        }
    }

    /// Finding 1 of the 0.5.16 review: "Allow as dev" named one item but labeled every
    /// unconfirmed item. An answer labels only the first one, which the devices name (ADR
    /// 0031, amended 2026-11-06), and no answer can label the second one of the same run.
    #[test]
    fn classification_labels_only_the_first_unconfirmed_item() {
        let item = |item_id, unconfirmed| QuestionItem {
            item_id,
            unconfirmed,
            ..Default::default()
        };
        assert!(QuestionInfo::default().classifiable_item().is_none());
        let mut question = QuestionInfo {
            items: vec![item(7, false), item(8, true)],
            ..QuestionInfo::default()
        };
        assert_eq!(question.classifiable_item().map(|i| i.item_id), Some(8));
        assert_eq!(question.unconfirmed_after_classification(), 0);
        question.items = vec![item(7, true), item(8, true)];
        assert_eq!(question.classifiable_item().map(|i| i.item_id), Some(7));
        assert_eq!(question.unconfirmed_after_classification(), 1);

        for (case, environment) in [
            ("local", crate::vault::Environment::Development),
            ("remote", crate::vault::Environment::Development),
            ("remote", crate::vault::Environment::Production),
        ] {
            let queue = Arc::new(ApprovalQueue::new());
            let mut template = run();
            template.question.items = vec![item(7, true), item(8, true)];
            let q = Arc::clone(&queue);
            let waiter = std::thread::spawn(move || {
                q.wait_for_question(
                    template,
                    1,
                    [1; 32],
                    [0; 32],
                    Duration::from_secs(5),
                    || true,
                )
            });
            let id = wait_until_pending(&queue);
            let pending = queue.pending()[0].clone();
            let proof = |item_id| {
                let action = if case == "local" {
                    OwnerAction::QuestionDevelopment {
                        run_id: id,
                        item_id,
                    }
                } else {
                    OwnerAction::ClassifyRemoteRun {
                        run: pending.clone(),
                        environment,
                    }
                };
                OwnerProof::issue_for_test(action, [1; 32], Instant::now())
            };
            // The second unconfirmed item is not the one that the devices name.
            assert!(
                !queue.classify_and_approve(&pending, environment, 8, proof(8), None),
                "{case}"
            );
            assert!(
                queue.classify_and_approve(&pending, environment, 7, proof(7), None),
                "{case}"
            );
            let settled = waiter.join().unwrap().unwrap();
            assert_eq!(settled.outcome, ApprovalOutcome::Approved);
            assert_eq!(settled.classification, Some(environment));
            assert_eq!(settled.classified_item, Some(7));
        }
    }

    #[test]
    fn dismissal_comment_is_bounded_plain_text_and_only_a_denial() {
        let queue = ApprovalQueue::new();
        let mut pending = run();
        pending.id = 17;
        queue.state().pending.push(pending);
        assert!(queue.deny_with_comment(17, &format!("No\n\r{}", "é".repeat(600))));
        let mut state = queue.state();
        let decision = state.decisions.remove(&17).unwrap();
        assert_eq!(
            ApprovalQueue::outcome_of(decision.answer),
            ApprovalOutcome::Denied
        );
        assert_eq!(owner_refusal(None), "The owner denied this run.");
        assert_eq!(
            owner_refusal(Some("Stop here".into())),
            "The owner refused and wrote: \"Stop here\"."
        );
        let comment = decision.refusal_comment.unwrap();
        assert_eq!(comment.chars().count(), 500);
        assert!(!comment.chars().any(char::is_control));
        assert!(decision.classification.is_none());
        drop(state);
        assert!(!queue.deny_with_comment(999, "wrong run"));
    }

    fn run() -> PendingRun {
        PendingRun {
            id: 0,
            agent: "Agent".to_owned(),
            command: vec!["true".to_owned()],
            cwd: "/tmp".to_owned(),
            env_names: vec!["X".to_owned()],
            purpose: "test".to_owned(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo::default(),
        }
    }

    fn wait_until_pending(queue: &ApprovalQueue) -> u64 {
        loop {
            if let Some(run) = queue.pending().first() {
                return run.id;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A proof for the waiting run `id`, as the gate makes it after an owner check.
    fn proof_for(queue: &ApprovalQueue, id: u64) -> OwnerProof {
        let run = queue
            .pending()
            .into_iter()
            .find(|run| run.id == id)
            .expect("the run waits");
        let epoch = queue
            .state()
            .questions
            .get(&id)
            .map_or([0; 32], |question| question.session);
        OwnerProof::issue_for_test(OwnerAction::ApproveRun(run), epoch, Instant::now())
    }

    /// A proof that passed just after the deadline of its run approves nothing, also
    /// while the waiter of the run has not woken yet to end it; before the deadline the
    /// same proof approves.
    #[test]
    fn an_approval_past_the_deadline_is_refused_under_the_queue_lock() {
        let queue = Arc::new(ApprovalQueue::new());
        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        let deadline = queue
            .state()
            .deadlines
            .get(&id)
            .copied()
            .expect("a deadline");
        assert!(deadline > Instant::now());
        // The waiter sleeps until its own deadline: only the queue's copy moves.
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("a past instant");
        queue.state().deadlines.insert(id, past);
        assert_eq!(
            queue.approve(proof_for(&queue, id)),
            Err(ApprovalRefusal::NotWaiting)
        );
        assert!(queue.state().decisions.is_empty(), "nothing was decided");
        assert!(queue.pending().iter().any(|run| run.id == id));
        queue.state().deadlines.insert(id, deadline);
        assert_eq!(queue.approve(proof_for(&queue, id)), Ok(()));
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        assert!(
            queue.state().deadlines.is_empty(),
            "the deadline goes with the run"
        );
    }

    /// The time left of a waiting run is its own deadline, also when its wait is
    /// shorter than another run's (a mail send ends with its task).
    #[test]
    fn the_time_left_of_a_run_is_its_own_deadline() {
        let queue = Arc::new(ApprovalQueue::new());
        let long = start_waiter(&queue);
        let first = wait_until_pending(&queue);
        let short = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(2), || true))
        };
        let second = loop {
            if let Some(run) = queue.pending().into_iter().find(|run| run.id != first) {
                break run.id;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let left: BTreeMap<u64, Duration> = queue
            .pending_with_left()
            .into_iter()
            .map(|(run, left)| (run.id, left))
            .collect();
        assert!(left[&first] > Duration::from_secs(3), "{left:?}");
        assert!(left[&second] <= Duration::from_secs(2), "{left:?}");
        assert_eq!(short.join().unwrap(), ApprovalOutcome::TimedOut);
        assert!(queue.deny(first));
        assert_eq!(long.join().unwrap(), ApprovalOutcome::Denied);
    }

    /// Checking a proof that reuses the owner window can wait on the window's lifecycle
    /// probe. The deadline passes during that wait, after the first check of the
    /// deadline: the approval is still refused, because the queue checks the deadline
    /// again just before the decision. The probe is the seam: it waits past the deadline
    /// on the second proof check of `approve`.
    #[test]
    fn a_deadline_that_passes_while_the_proof_is_checked_refuses_the_approval() {
        use super::owner_window::{LifecycleProbe, OwnerFrequency, OwnerWindow};
        let queue = Arc::new(ApprovalQueue::new());
        // A question of a known agent: `approve` checks its proof a second time.
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                queue
                    .wait_for_question(run(), 7, [0; 32], [0; 32], Duration::from_secs(30), || true)
            })
        };
        let id = wait_until_pending(&queue);
        let deadline = Instant::now() + Duration::from_millis(400);
        let calls = Arc::new(AtomicUsize::new(0));
        let armed = Arc::new(AtomicBool::new(false));
        let window = OwnerWindow::default();
        {
            let (calls, armed) = (Arc::clone(&calls), Arc::clone(&armed));
            window.set_probe(LifecycleProbe(Arc::new(move || {
                if armed.load(Ordering::SeqCst) && calls.fetch_add(1, Ordering::SeqCst) >= 1 {
                    while Instant::now() <= deadline + Duration::from_millis(5) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                true
            })));
        }
        window.observe(true);
        window.configure(OwnerFrequency::UntilLock);
        window.seed([0; 32], CheckMethod::TouchId, window.generation());
        let (window_proof, _) = window.ticket([0; 32]).expect("the window is open");
        let proof = proof_for(&queue, id).with_window_for_test(window_proof);
        queue.state().deadlines.insert(id, deadline);
        armed.store(true, Ordering::SeqCst);
        assert_eq!(queue.approve(proof), Err(ApprovalRefusal::NotWaiting));
        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "the proof was checked twice"
        );
        assert!(queue.state().decisions.is_empty(), "nothing was decided");
        assert!(queue.deny(id));
        assert_eq!(
            waiter.join().unwrap().unwrap().outcome,
            ApprovalOutcome::Denied
        );
    }

    fn start_waiter(queue: &Arc<ApprovalQueue>) -> std::thread::JoinHandle<ApprovalOutcome> {
        let queue = Arc::clone(queue);
        std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(5), || true))
    }

    fn evaluation_case() -> (PendingRun, EvaluationOffer) {
        let project = Project {
            key: "/tmp/apassy-evaluation-test".to_owned(),
            label: "evaluation-test".to_owned(),
            root: "/tmp/apassy-evaluation-test".into(),
        };
        let mut run = run();
        run.question.project = Some(project.clone());
        run.question.action = ActionKind::Read;
        run.question.item_ids = vec![11, 12];
        let offer = EvaluationOffer {
            agent_id: 7,
            project,
            action: ActionKind::Read,
            items: [11, 12]
                .map(|item_id| EvaluationItem {
                    name: format!("Item {item_id}"),
                    confirmation: EvaluationConfirmation {
                        item_id,
                        revision: 3,
                        environment: crate::vault::Environment::Production,
                        risk: crate::vault::RiskLevel::High,
                        hosts: vec!["example.invalid".to_owned()],
                    },
                })
                .to_vec(),
            command_binding: Some("synthetic-command-binding".to_owned()),
        };
        (run, offer)
    }

    fn start_evaluation_waiter(
        queue: &Arc<ApprovalQueue>,
        run: PendingRun,
        offer: Option<EvaluationOffer>,
    ) -> std::thread::JoinHandle<Result<Settled, QuestionRefusal>> {
        let queue = Arc::clone(queue);
        std::thread::spawn(move || {
            queue.wait_for_evaluation_question(
                run,
                7,
                [1; 32],
                [2; 32],
                offer,
                Duration::from_secs(5),
                || true,
            )
        })
    }

    fn evaluation_action(run: PendingRun, offer: &EvaluationOffer) -> OwnerAction {
        OwnerAction::ApproveAndEvaluate {
            run,
            offer: offer.clone(),
            confirmations: offer
                .items
                .iter()
                .map(|item| item.confirmation.clone())
                .collect(),
        }
    }

    fn evaluation_proof(action: OwnerAction) -> OwnerProof {
        OwnerProof::issue_for_test(action, [1; 32], Instant::now())
    }

    #[test]
    fn evaluation_approval_binds_the_offer_and_allows_only_metadata_corrections() {
        for evaluate in [true, false] {
            let queue = Arc::new(ApprovalQueue::new());
            let (run, offer) = evaluation_case();
            let waiter = start_evaluation_waiter(&queue, run, Some(offer.clone()));
            let id = wait_until_pending(&queue);
            assert_eq!(queue.evaluation_offer(id), Some(offer.clone()));
            let waiting = queue.pending()[0].clone();
            let action = if evaluate {
                let mut action = evaluation_action(waiting, &offer);
                let OwnerAction::ApproveAndEvaluate { confirmations, .. } = &mut action else {
                    unreachable!()
                };
                confirmations[0].environment = crate::vault::Environment::Development;
                confirmations[0].risk = crate::vault::RiskLevel::Low;
                action
            } else {
                OwnerAction::ApproveRun(waiting)
            };
            queue.approve(evaluation_proof(action)).expect("approve");
            let settled = waiter.join().expect("join").expect("answer");
            assert_eq!(settled.outcome, ApprovalOutcome::Approved);
            assert!(settled.answer.is_none());
            assert!(settled.grant.is_none());
            assert_eq!(settled.evaluation.is_some(), evaluate);
            if let Some(choice) = settled.evaluation {
                assert_eq!(choice.offer, offer);
                assert_eq!(choice.confirmations.len(), 2);
                assert_eq!(
                    choice.confirmations[0].environment,
                    crate::vault::Environment::Development
                );
                assert_eq!(choice.confirmations[0].risk, crate::vault::RiskLevel::Low);
            }
            assert!(queue.evaluation_offer(id).is_none());
        }
    }

    #[test]
    fn evaluation_approval_refuses_altered_incomplete_or_stale_proofs() {
        let queue = Arc::new(ApprovalQueue::new());
        let (run, offer) = evaluation_case();
        let waiter = start_evaluation_waiter(&queue, run, Some(offer.clone()));
        let id = wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();
        let action = evaluation_action(waiting.clone(), &offer);
        let original_offer = offer.clone();
        let old = Instant::now() - PROOF_LIFETIME - Duration::from_millis(1);
        assert_eq!(
            queue.approve(OwnerProof::issue_for_test(action.clone(), [1; 32], old)),
            Err(ApprovalRefusal::Stale)
        );
        assert_eq!(
            queue.approve(OwnerProof::issue_for_test(
                action.clone(),
                [9; 32],
                Instant::now()
            )),
            Err(ApprovalRefusal::Changed)
        );
        let mut wrong_run = waiting.clone();
        wrong_run.command.push("another-argument".to_owned());
        assert_eq!(
            queue.approve(evaluation_proof(evaluation_action(wrong_run, &offer))),
            Err(ApprovalRefusal::Changed)
        );
        let mut wrong_id = waiting.clone();
        wrong_id.id = id.wrapping_add(1);
        assert_eq!(
            queue.approve(evaluation_proof(evaluation_action(wrong_id, &offer))),
            Err(ApprovalRefusal::NotWaiting)
        );
        for alteration in 0..15 {
            let mut altered = action.clone();
            let OwnerAction::ApproveAndEvaluate {
                offer,
                confirmations,
                ..
            } = &mut altered
            else {
                unreachable!()
            };
            match alteration {
                0 => offer.agent_id += 1,
                1 => offer.project.key.push_str("-other"),
                2 => offer.action = ActionKind::Change,
                3 => offer.command_binding = None,
                4 => offer.items[0].confirmation.hosts.clear(),
                5 => offer.items[0].confirmation.revision += 1,
                6 => offer.items[0].name.push_str("-other"),
                7 => confirmations[0].hosts.push("other.invalid".to_owned()),
                8 => confirmations[0].revision += 1,
                9 => {
                    confirmations.pop();
                }
                10 => confirmations.push(confirmations[0].clone()),
                11 => confirmations[1] = confirmations[0].clone(),
                12 => confirmations[0].item_id = 99,
                13 => {
                    offer.items[0].confirmation.environment = crate::vault::Environment::Development
                }
                14 => offer.items[0].confirmation.risk = crate::vault::RiskLevel::Low,
                _ => unreachable!(),
            }
            assert_eq!(
                queue.approve(evaluation_proof(altered)),
                Err(ApprovalRefusal::Changed),
                "alteration {alteration}"
            );
            assert_eq!(queue.evaluation_offer(id), Some(original_offer.clone()));
        }
        queue.deny(id);
        assert_eq!(
            waiter.join().expect("join").expect("answer").outcome,
            ApprovalOutcome::Denied
        );
        assert!(queue.evaluation_offer(id).is_none());
    }

    #[test]
    fn evaluation_requires_an_offer_for_the_current_question_and_agent() {
        let (run, offer) = evaluation_case();
        let confirmations: Vec<_> = offer
            .items
            .iter()
            .map(|item| item.confirmation.clone())
            .collect();
        assert_eq!(
            ApprovalQueue::evaluation_choice(&run, 7, None, &offer, &confirmations),
            Err(ApprovalRefusal::NothingToEvaluate)
        );
        assert_eq!(
            ApprovalQueue::evaluation_choice(&run, 8, Some(&offer), &offer, &confirmations),
            Err(ApprovalRefusal::Changed)
        );
        let mut duplicate = offer.clone();
        duplicate.items[1] = duplicate.items[0].clone();
        assert_eq!(
            ApprovalQueue::evaluation_choice(&run, 7, Some(&duplicate), &duplicate, &confirmations),
            Err(ApprovalRefusal::Changed)
        );
        for mismatched_run in [
            {
                let mut run = run.clone();
                run.question.project = None;
                run
            },
            {
                let mut run = run.clone();
                run.question.action = ActionKind::Change;
                run
            },
            {
                let mut run = run.clone();
                run.question.item_ids.pop();
                run
            },
            {
                let mut run = run.clone();
                run.question.item_ids = vec![11, 11];
                run
            },
        ] {
            assert_eq!(
                ApprovalQueue::evaluation_choice(
                    &mismatched_run,
                    7,
                    Some(&offer),
                    &offer,
                    &confirmations
                ),
                Err(ApprovalRefusal::Changed)
            );
        }
        let queue = Arc::new(ApprovalQueue::new());
        let waiter = start_evaluation_waiter(&queue, run, None);
        let id = wait_until_pending(&queue);
        assert_eq!(
            queue.approve(evaluation_proof(evaluation_action(
                queue.pending()[0].clone(),
                &offer
            ))),
            Err(ApprovalRefusal::NothingToEvaluate)
        );
        queue.deny(id);
        waiter.join().expect("join").expect("answer");
    }

    #[test]
    fn changed_evaluation_offer_replaces_instead_of_reusing_the_question() {
        let queue = Arc::new(ApprovalQueue::new());
        let (run, offer) = evaluation_case();
        let first = start_evaluation_waiter(&queue, run.clone(), Some(offer.clone()));
        let old = wait_until_pending(&queue);
        let old_proof = evaluation_proof(evaluation_action(queue.pending()[0].clone(), &offer));
        let second = start_evaluation_waiter(&queue, run.clone(), Some(offer.clone()));
        assert_eq!(
            first.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        assert_eq!(queue.pending()[0].id, old, "identical offer joins");
        let mut changed = offer;
        changed.command_binding = Some("different-command-binding".to_owned());
        let third = start_evaluation_waiter(&queue, run, Some(changed.clone()));
        assert_eq!(
            second.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        let new = wait_until_pending(&queue);
        assert_ne!(new, old);
        assert!(queue.evaluation_offer(old).is_none());
        assert_eq!(queue.evaluation_offer(new), Some(changed));
        assert_eq!(queue.approve(old_proof), Err(ApprovalRefusal::NotWaiting));
        queue.invalidate_all();
        assert_eq!(
            third.join().expect("join").expect("answer").outcome,
            ApprovalOutcome::Invalidated
        );
        assert!(queue.evaluation_offer(new).is_none());
    }

    #[test]
    fn evaluation_offers_are_removed_on_timeout_invalid_session_and_close() {
        for end in ["timeout", "invalid-session", "close"] {
            let queue = Arc::new(ApprovalQueue::new());
            let (run, offer) = evaluation_case();
            let q = Arc::clone(&queue);
            let waiter = std::thread::spawn(move || {
                q.wait_for_evaluation_question(
                    run,
                    7,
                    [1; 32],
                    [2; 32],
                    Some(offer),
                    if end == "timeout" {
                        Duration::from_millis(150)
                    } else {
                        Duration::from_secs(5)
                    },
                    || end != "invalid-session",
                )
            });
            let id = wait_until_pending(&queue);
            if end == "close" {
                queue.close();
            }
            let settled = waiter.join().expect("join").expect("answer");
            assert_eq!(
                settled.outcome,
                if end == "timeout" {
                    ApprovalOutcome::TimedOut
                } else {
                    ApprovalOutcome::Invalidated
                }
            );
            assert!(settled.evaluation.is_none());
            assert!(queue.evaluation_offer(id).is_none());
        }
    }

    /// ADR 0024: the root, the home folder, and its parents are broad. A project below
    /// the home folder, a sibling, and a folder elsewhere are not.
    #[test]
    fn a_lasting_grant_is_refused_for_the_root_the_home_folder_and_its_parents() {
        let home = Path::new("/Users/synthetic");
        for broad in ["/", "/Users", "/Users/synthetic"] {
            assert!(
                folder_is_broad_with(Path::new(broad), Some(home)),
                "{broad}"
            );
        }
        for narrow in [
            "/Users/synthetic/shop",
            "/Users/synthetic/shop/api",
            "/Users/other",
            "/tmp/shop",
        ] {
            assert!(
                !folder_is_broad_with(Path::new(narrow), Some(home)),
                "{narrow}"
            );
        }
        // Without a home folder only the root is known to be broad.
        assert!(folder_is_broad_with(Path::new("/"), None));
        assert!(!folder_is_broad_with(Path::new("/Users"), None));
        assert!(!folder_is_broad("/tmp/synthetic-not-the-home-folder"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_filesystem_aliases_of_home_and_its_ancestors_are_broad() {
        let Some(home) = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .and_then(|home| std::fs::canonicalize(home).ok())
        else {
            return;
        };
        let home_metadata = std::fs::metadata(&home).expect("home metadata");
        let relative_home = home.strip_prefix("/").expect("absolute home");
        for prefix in [Path::new("/.nofollow"), Path::new("/System/Volumes/Data")] {
            // Only exercise aliases present on this host. Read metadata alone; never
            // read or modify the real home directory's contents.
            let aliases_home =
                std::fs::metadata(prefix.join(relative_home)).is_ok_and(|metadata| {
                    metadata.dev() == home_metadata.dev() && metadata.ino() == home_metadata.ino()
                });
            if !aliases_home {
                continue;
            }
            for ancestor in home.ancestors() {
                let alias = prefix.join(ancestor.strip_prefix("/").expect("absolute ancestor"));
                assert!(
                    folder_is_broad_with(&alias, Some(&home)),
                    "{}",
                    alias.display()
                );
            }
        }
        let dir = tempfile::tempdir().expect("temp dir");
        let project = dir.path().join("project");
        std::fs::create_dir(&project).expect("project dir");
        let linked_project = dir.path().join("linked-project");
        std::os::unix::fs::symlink(&project, &linked_project).expect("project symlink");
        assert!(!folder_is_broad_with(&project, Some(&home)));
        assert!(!folder_is_broad_with(&linked_project, Some(&home)));
    }

    /// Goal item A4: an approval needs a fresh proof for exactly the waiting run.
    #[test]
    fn approve_refuses_without_a_matching_fresh_proof() {
        let queue = Arc::new(ApprovalQueue::new());
        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();

        // A proof for another action is not an approval.
        let reveal =
            OwnerProof::issue_for_test(OwnerAction::Reveal { item_id: 1 }, [0; 32], Instant::now());
        assert_eq!(queue.approve(reveal), Err(ApprovalRefusal::NotAnApproval));

        // An old owner check is not an approval.
        let old = Instant::now()
            .checked_sub(PROOF_LIFETIME + Duration::from_secs(1))
            .expect("old instant");
        let stale =
            OwnerProof::issue_for_test(OwnerAction::ApproveRun(waiting.clone()), [0; 32], old);
        assert_eq!(queue.approve(stale), Err(ApprovalRefusal::Stale));

        // The owner confirmed another command than the one that waits.
        let mut changed = waiting.clone();
        changed.command = vec!["rm".to_owned(), "-rf".to_owned(), "/tmp/x".to_owned()];
        let proof =
            OwnerProof::issue_for_test(OwnerAction::ApproveRun(changed), [0; 32], Instant::now());
        assert_eq!(queue.approve(proof), Err(ApprovalRefusal::Changed));

        // Another waiting run with the same content but another ID.
        let mut other = waiting.clone();
        other.id = id.wrapping_add(1000);
        let proof =
            OwnerProof::issue_for_test(OwnerAction::ApproveRun(other), [0; 32], Instant::now());
        assert_eq!(queue.approve(proof), Err(ApprovalRefusal::NotWaiting));

        // "Approve and remember" uses the same path. This run has no pattern offer.
        let remember = OwnerProof::issue_for_test(
            OwnerAction::ApproveAndRemember(waiting.clone()),
            [0; 32],
            Instant::now(),
        );
        assert_eq!(
            queue.approve(remember),
            Err(ApprovalRefusal::NothingToRemember)
        );

        // Each refusal left the run waiting.
        assert_eq!(queue.pending(), vec![waiting.clone()]);
        let once = OwnerProof::issue_for_test(
            OwnerAction::ApproveRun(waiting.clone()),
            [0; 32],
            Instant::now(),
        );
        assert_eq!(queue.approve(once), Ok(()));
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Approved);

        // The run ended. The same approval again finds no run.
        let again =
            OwnerProof::issue_for_test(OwnerAction::ApproveRun(waiting), [0; 32], Instant::now());
        assert_eq!(queue.approve(again), Err(ApprovalRefusal::NotWaiting));
    }

    #[test]
    fn allow_once_refuses_a_proof_from_another_vault_session() {
        let queue = Arc::new(ApprovalQueue::new());
        let waiting = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                queue
                    .wait_for_question(run(), 7, [17; 32], [0; 32], Duration::from_secs(5), || true)
            })
        };
        let id = wait_until_pending(&queue);
        let run = queue.pending()[0].clone();
        let proof = OwnerProof::issue_for_test(
            OwnerAction::ApproveRun(run.clone()),
            [18; 32],
            Instant::now(),
        );
        let result = queue.approve(proof);
        // Always release the waiter, including when this regression fails.
        queue.deny(id);
        waiting.join().unwrap().unwrap();
        assert_eq!(result, Err(ApprovalRefusal::Changed));
    }

    #[test]
    fn approve_deny_and_timeout() {
        let queue = Arc::new(ApprovalQueue::new());
        let signals = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&signals);
        queue.set_notifier(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(5), || true))
        };
        let id = wait_until_pending(&queue);
        assert_eq!(queue.approve(proof_for(&queue, id)), Ok(()));
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Approved);
        assert_eq!(signals.load(Ordering::SeqCst), 1);
        assert!(!queue.deny(id));

        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        assert!(queue.deny(id));
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Denied);
        // Every way that a wait ends drops its start time.
        assert!(queue.state().waiting_since.is_empty(), "denied");

        assert_eq!(
            queue.wait_for(run(), Duration::from_millis(20), || true),
            ApprovalOutcome::TimedOut
        );
        assert!(queue.state().waiting_since.is_empty(), "timed out");
        assert!(queue.pending().is_empty());
    }

    /// "Approve and remember" with a proof for a run with a pattern offer ends the wait
    /// with its own outcome, so the broker adds one approval to the pattern.
    #[test]
    fn approve_and_remember_with_an_offer() {
        let queue = Arc::new(ApprovalQueue::new());
        let offered = PendingRun {
            remember: Some(RememberOffer {
                pattern: "git log -n <number>".to_owned(),
                approvals: 1,
                needed: 3,
            }),
            ..run()
        };
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(offered, Duration::from_secs(5), || true))
        };
        let id = wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();
        let proof = OwnerProof::issue_for_test(
            OwnerAction::ApproveAndRemember(waiting),
            [0; 32],
            Instant::now(),
        );
        assert_eq!(queue.approve(proof), Ok(()));
        assert!(!queue.deny(id), "the run no longer waits");
        assert_eq!(
            waiter.join().expect("join"),
            ApprovalOutcome::ApprovedAndRemembered
        );
    }

    #[test]
    fn watchers_see_settlement_outside_the_lock_and_ends_are_independent() {
        let queue = Arc::new(ApprovalQueue::new());
        let (send, receive) = std::sync::mpsc::channel();
        for observer in 0..2 {
            let weak = Arc::downgrade(&queue);
            let send = send.clone();
            queue.watch(move || {
                let queue = weak.upgrade().unwrap();
                send.send((observer, queue.pending().len(), queue.ends_since(0).0.len()))
                    .unwrap();
            });
        }
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(5), || true))
        };
        let observed = || receive.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(observed(), (0, 1, 0));
        assert_eq!(observed(), (1, 1, 0));
        let id = queue.pending()[0].id;
        assert!(queue.deny(id));
        assert_eq!(observed(), (0, 0, 1));
        assert_eq!(observed(), (1, 0, 1));
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Denied);
        let (ends, next) = queue.ends_since(0);
        assert_eq!(ends[0].id, id);
        assert_eq!(ends[0].agent, "Agent");
        assert_eq!(ends[0].outcome, ApprovalOutcome::Denied);
        assert_eq!(queue.take_ended()[0].id, id);
        assert!(queue.take_ended().is_empty());
        assert_eq!(queue.ends_since(0), (ends, next));
        assert_eq!(queue.ends_since(next), (vec![], next));
    }

    #[test]
    fn invalidate_all_ends_waiting_runs() {
        let queue = Arc::new(ApprovalQueue::new());
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(5), || true))
        };
        let id = wait_until_pending(&queue);
        let proof = proof_for(&queue, id);
        assert_eq!(queue.pending_with_age().len(), 1);
        queue.invalidate_all();
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Invalidated);
        // The invalidation drops the start time of the wait.
        assert!(queue.state().waiting_since.is_empty(), "invalidated");
        assert!(queue.pending_with_age().is_empty());
        assert!(queue.pending().is_empty());
        assert_eq!(
            queue.approve(proof),
            Err(ApprovalRefusal::NotWaiting),
            "the run no longer waits"
        );

        // An invalidated queue still takes new runs. A closed queue does not.
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(5), || true))
        };
        wait_until_pending(&queue);
        queue.close();
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Invalidated);
        assert_eq!(
            queue.wait_for(run(), Duration::from_secs(5), || true),
            ApprovalOutcome::Invalidated
        );
        assert!(queue.pending().is_empty());
    }

    #[test]
    fn vault_lock_clears_panel_history_and_preserves_run_ends() {
        let queue = Arc::new(ApprovalQueue::new());
        let wait = || {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || queue.wait_for(run(), Duration::from_secs(5), || true))
        };

        let before_lock = wait();
        let withdrawn = wait_until_pending(&queue);
        queue.invalidate_all();
        assert_eq!(before_lock.join().unwrap(), ApprovalOutcome::Invalidated);
        let (notes, cursor) = queue.ends_since(0);
        assert_eq!(notes[0].id, withdrawn);
        assert!(!notes[0].vault_locked);

        let at_lock = wait();
        let locked = wait_until_pending(&queue);
        queue.invalidate_for_vault_lock();
        assert_eq!(at_lock.join().unwrap(), ApprovalOutcome::Invalidated);
        assert_eq!(queue.ends_since(0), (vec![], cursor + 1));
        assert_eq!(
            queue
                .take_ended()
                .iter()
                .map(|end| end.id)
                .collect::<Vec<_>>(),
            [withdrawn, locked]
        );
    }

    /// An approval that the run did not use yet is not valid after `invalidate_all`.
    #[test]
    fn invalidate_all_voids_an_unused_approval() {
        let queue = Arc::new(ApprovalQueue::new());
        let (entered, in_check) = mpsc::channel();
        let (release, go) = mpsc::channel::<()>();
        let waiter = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                // Hold the waiter in its first vault check. The owner approves, and then
                // the queue is invalidated, before the waiter reads the decision.
                let first = AtomicBool::new(true);
                queue.wait_for(run(), Duration::from_secs(5), || {
                    if first.swap(false, Ordering::SeqCst) {
                        entered.send(()).expect("signal");
                        go.recv().expect("release");
                    }
                    true
                })
            })
        };
        in_check.recv().expect("waiter in check");
        let id = queue.pending()[0].id;
        assert_eq!(queue.approve(proof_for(&queue, id)), Ok(()));
        queue.invalidate_all();
        release.send(()).expect("release");
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Invalidated);
    }

    /// A lock of the vault ends the wait, also after an approval that the run did not use.
    #[test]
    fn invalid_session_ends_the_wait() {
        let queue = Arc::new(ApprovalQueue::new());
        let valid = Arc::new(AtomicBool::new(true));
        let (entered, in_check) = mpsc::channel();
        let (release, go) = mpsc::channel::<()>();
        let waiter = {
            let queue = Arc::clone(&queue);
            let valid = Arc::clone(&valid);
            std::thread::spawn(move || {
                let first = AtomicBool::new(true);
                queue.wait_for(run(), Duration::from_secs(5), || {
                    if first.swap(false, Ordering::SeqCst) {
                        entered.send(()).expect("signal");
                        go.recv().expect("release");
                    }
                    valid.load(Ordering::SeqCst)
                })
            })
        };
        in_check.recv().expect("waiter in check");
        let id = queue.pending()[0].id;
        assert_eq!(queue.approve(proof_for(&queue, id)), Ok(()));
        valid.store(false, Ordering::SeqCst);
        release.send(()).expect("release");
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Invalidated);

        // Without a decision, the check ends the wait in about one interval.
        let started = Instant::now();
        assert_eq!(
            queue.wait_for(run(), Duration::from_secs(5), || false),
            ApprovalOutcome::Invalidated
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        // The invalid session drops the start time of the wait.
        assert!(queue.state().waiting_since.is_empty(), "invalid session");
        assert!(queue.pending().is_empty());
    }

    /// A waiting run has an age, and the age is not part of the run: two reads of the
    /// same run are equal, and a proof for the run stays valid as the age grows.
    #[test]
    fn pending_with_age_reports_how_long_a_run_waits() {
        let queue = Arc::new(ApprovalQueue::new());
        assert!(queue.pending_with_age().is_empty());
        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        let first = queue.pending_with_age();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].0.id, id);
        assert!(first[0].1 < Duration::from_secs(5));
        // A run that started to wait 90 seconds ago.
        let since = Instant::now()
            .checked_sub(Duration::from_secs(90))
            .expect("old instant");
        queue.state().waiting_since.insert(id, since);
        let aged = queue.pending_with_age();
        assert!(aged[0].1 >= Duration::from_secs(90));
        assert!(aged[0].1 < Duration::from_secs(95));
        assert_eq!(aged[0].0, first[0].0, "the age is not part of the run");
        assert_eq!(queue.pending(), vec![first[0].0.clone()]);
        // The proof for the run works after it aged.
        assert_eq!(queue.approve(proof_for(&queue, id)), Ok(()));
        assert_eq!(waiter.join().expect("join"), ApprovalOutcome::Approved);
        assert!(queue.pending_with_age().is_empty());
        assert!(
            queue.state().waiting_since.is_empty(),
            "the age is dropped when the run settles"
        );
    }

    /// ADR 0025: one waiting question per agent. Only the same run of the same agent in
    /// the same vault session joins it, and then only the newest call gets the answer.
    #[test]
    fn a_question_is_joined_only_by_the_same_run_of_the_same_agent_and_session() {
        let queue = Arc::new(ApprovalQueue::new());
        let ask = |agent: u64, session: u8, run: PendingRun| {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                queue.wait_for_question(
                    run,
                    agent,
                    [session; 32],
                    [0; 32],
                    Duration::from_secs(5),
                    || true,
                )
            })
        };
        let first = ask(7, 1, run());
        let id = wait_until_pending(&queue);
        assert_eq!(queue.pending()[0].question.id, id);
        let mut other = run();
        other.command = vec!["false".to_owned()];
        let wait = Duration::from_secs(5);
        assert_eq!(
            queue.wait_for_question(other, 7, [1; 32], [0; 32], wait, || true),
            Err(QuestionRefusal::Busy)
        );
        assert_eq!(
            queue.wait_for_question(run(), 7, [2; 32], [0; 32], wait, || true),
            Err(QuestionRefusal::Busy),
            "another vault session never joins"
        );
        let foreign = ask(8, 1, run());
        while queue.pending().len() < 2 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let joined = ask(7, 1, run());
        assert_eq!(
            first.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        assert_eq!(queue.pending().len(), 2);
        assert!(queue.deny(id));
        let settled = joined.join().expect("join").expect("an answer");
        assert_eq!(settled.outcome, ApprovalOutcome::Denied);
        assert!(settled.attached);
        let waiting = queue.pending();
        assert_eq!(waiting.len(), 1, "the other agent still waits");
        assert!(queue.deny(waiting[0].id));
        let settled = foreign.join().expect("join").expect("an answer");
        assert!(!settled.attached);
    }

    /// Gate 1 (C-F7): the same request again joins its question also when the bouncer
    /// text or the pattern offer changed.
    #[test]
    fn a_question_is_joined_without_the_bouncer_text_and_the_pattern_offer() {
        let queue = Arc::new(ApprovalQueue::new());
        let first = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                let mut run = run();
                run.risk = "The model was not sure.".to_owned();
                run.question.why = run.risk.clone();
                queue.wait_for_question(run, 7, [1; 32], [0; 32], Duration::from_secs(5), || true)
            })
        };
        let id = wait_until_pending(&queue);
        let joined = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                let mut run = run();
                run.risk = "Another model text.".to_owned();
                run.question.why = run.risk.clone();
                run.remember = Some(RememberOffer {
                    pattern: "true".to_owned(),
                    approvals: 1,
                    needed: 3,
                });
                queue.wait_for_question(run, 7, [1; 32], [0; 32], Duration::from_secs(5), || true)
            })
        };
        assert_eq!(
            first.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        assert_eq!(queue.pending().len(), 1);
        assert!(queue.deny(id));
        let settled = joined.join().expect("join").expect("an answer");
        assert!(settled.attached);
        assert_eq!(settled.outcome, ApprovalOutcome::Denied);
    }

    /// The same request with other rule flags (a prompt hook that now confirms the
    /// task, for example) joins its question: the flags only word the title (ADR 0046).
    #[test]
    fn the_same_request_with_other_flags_joins_the_waiting_question() {
        let queue = Arc::new(ApprovalQueue::new());
        let first = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                let mut run = run();
                run.question.flags = vec!["injection_phrase".to_owned()];
                queue.wait_for_question(run, 7, [1; 32], [0; 32], Duration::from_secs(5), || true)
            })
        };
        let id = wait_until_pending(&queue);
        assert_eq!(
            queue.pending()[0].question.flags,
            vec!["injection_phrase".to_owned()]
        );
        let joined = {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                let mut run = run();
                run.question.flags = vec!["hook_unverified".to_owned()];
                queue.wait_for_question(run, 7, [1; 32], [0; 32], Duration::from_secs(5), || true)
            })
        };
        assert_eq!(
            first.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        assert_eq!(queue.pending().len(), 1);
        assert!(queue.deny(id));
        let settled = joined.join().expect("join").expect("an answer");
        assert!(settled.attached);
        assert_eq!(settled.outcome, ApprovalOutcome::Denied);
    }

    /// The same request after a change of a credential (another baseline) does not
    /// join: the old question ends, and an approval of its card does nothing. The new
    /// call asks again, and only an answer to the new card counts.
    #[test]
    fn a_question_is_asked_again_when_the_credentials_changed() {
        let queue = Arc::new(ApprovalQueue::new());
        let ask = |baseline: u8| {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                queue.wait_for_question(
                    run(),
                    7,
                    [1; 32],
                    [baseline; 32],
                    Duration::from_secs(5),
                    || true,
                )
            })
        };
        let first = ask(1);
        let old = wait_until_pending(&queue);
        let old_card = proof_for(&queue, old);
        let _ = queue.take_ended();

        let second = ask(2);
        assert_eq!(
            first.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        let new = loop {
            if let Some(run) = queue.pending().into_iter().find(|run| run.id != old) {
                break run.id;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(queue.pending().len(), 1, "the old question ended");
        assert_eq!(
            queue.take_ended(),
            vec![RunEnd {
                id: old,
                outcome: ApprovalOutcome::Invalidated,
                method: None,
                by: None,
            }]
        );
        assert!(queue.state().replaced.is_empty());
        assert_eq!(queue.approve(old_card), Err(ApprovalRefusal::NotWaiting));

        // The same request with the new baseline joins the new question.
        let third = ask(2);
        assert_eq!(
            second.join().expect("join"),
            Err(QuestionRefusal::Superseded)
        );
        assert_eq!(queue.pending().len(), 1);
        assert_eq!(queue.pending()[0].id, new);
        queue.approve(proof_for(&queue, new)).expect("approve");
        let settled = third.join().expect("join").expect("an answer");
        assert_eq!(settled.outcome, ApprovalOutcome::Approved);
        assert!(settled.attached);
    }

    #[test]
    fn a_new_queue_does_not_reuse_ids() {
        let first = ApprovalQueue::new();
        let second = ApprovalQueue::new();
        let old = {
            let _ = first.wait_for(run(), Duration::from_millis(1), || true);
            first.state().next_id
        };
        let new = {
            let _ = second.wait_for(run(), Duration::from_millis(1), || true);
            second.state().next_id
        };
        assert_ne!(old, new, "run IDs start at a random value");
    }

    fn device_by(kind: crate::vault::TrustedDeviceKind, answer: &'static str) -> AnswerBy {
        let (uuid, name, label) = match kind {
            crate::vault::TrustedDeviceKind::Watch => (
                "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d",
                "Test Watch",
                "Apple Watch",
            ),
            crate::vault::TrustedDeviceKind::Iphone => (
                "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
                "Test iPhone",
                "iPhone",
            ),
            crate::vault::TrustedDeviceKind::Mac => (
                "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d",
                "Synthetic Mac mini",
                "Synthetic Mac mini",
            ),
        };
        AnswerBy {
            uuid: uuid.to_owned(),
            name: name.to_owned(),
            kind,
            label: label.to_owned(),
            answer,
        }
    }

    /// The first terminal answer of any device wins (relay-questions-v1 section 22.6
    /// step 10), and the queue records its device with it under its lock: a late Touch
    /// ID, a losing deny, and a stale approval have no effect and take no attribution;
    /// an answer without a device (on this Mac, or the local companion) names none.
    #[test]
    fn the_first_answer_wins_with_its_device_recorded_under_the_lock() {
        use crate::vault::TrustedDeviceKind::{Iphone, Watch};
        let queue = Arc::new(ApprovalQueue::new());
        // A watch approval wins; a late Touch ID and a late deny change nothing.
        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();
        let late_touch_id = proof_for(&queue, id);
        assert_eq!(
            queue.approve_from(proof_for(&queue, id), Some(device_by(Watch, "approve"))),
            Ok(())
        );
        assert_eq!(
            queue.approve(late_touch_id),
            Err(ApprovalRefusal::NotWaiting)
        );
        assert_eq!(
            queue.deny_run(&waiting, None, Some(device_by(Iphone, "deny"))),
            Err(ApprovalRefusal::NotWaiting)
        );
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        let ended = queue.take_ended();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].by, Some(device_by(Watch, "approve")));
        let (notes, _) = queue.ends_since(0);
        assert_eq!(
            notes.last().unwrap().answered_on.as_deref(),
            Some("Apple Watch")
        );

        // A local approval wins: the losing watch deny takes no attribution.
        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();
        assert_eq!(queue.approve(proof_for(&queue, id)), Ok(()));
        assert_eq!(
            queue.deny_run(&waiting, None, Some(device_by(Watch, "deny"))),
            Err(ApprovalRefusal::NotWaiting)
        );
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Approved);
        let ended = queue.take_ended();
        assert_eq!(ended[0].by, None);
        assert_eq!(ended[0].method, Some(CheckMethod::Passphrase));

        // The exact-run deny: another run under the same ID is `Changed`, and the run
        // waits on; the exact run is denied with its device and its comment.
        let waiter = start_waiter(&queue);
        wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();
        let mut changed = waiting.clone();
        changed.cwd = "/tmp/other".to_owned();
        assert_eq!(
            queue.deny_run(&changed, None, Some(device_by(Watch, "deny"))),
            Err(ApprovalRefusal::Changed)
        );
        assert_eq!(queue.pending().len(), 1);
        assert_eq!(
            queue.deny_run(&waiting, Some("not now"), Some(device_by(Watch, "deny"))),
            Ok(())
        );
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Denied);
        assert_eq!(queue.take_ended()[0].by, Some(device_by(Watch, "deny")));

        // Past the deadline the exact-run deny is refused under the lock.
        let waiter = start_waiter(&queue);
        let id = wait_until_pending(&queue);
        let waiting = queue.pending()[0].clone();
        let deadline = queue.state().deadlines.get(&id).copied().unwrap();
        let past = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .expect("a past instant");
        queue.state().deadlines.insert(id, past);
        assert_eq!(
            queue.deny_run(&waiting, None, Some(device_by(Watch, "deny"))),
            Err(ApprovalRefusal::NotWaiting)
        );
        queue.state().deadlines.insert(id, deadline);
        assert!(queue.deny(id));
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Denied);
        assert_eq!(queue.take_ended()[0].by, None);

        // A timeout and an invalidation name no device.
        assert_eq!(
            queue.wait_for(run(), Duration::from_millis(20), || true),
            ApprovalOutcome::TimedOut
        );
        let waiter = start_waiter(&queue);
        wait_until_pending(&queue);
        queue.invalidate_all();
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
        let ended = queue.take_ended();
        assert_eq!(ended.len(), 2);
        assert!(ended.iter().all(|end| end.by.is_none()), "{ended:?}");
    }

    /// The Mac, a watch, and an iPhone answer one run at the same moment: exactly one
    /// answer takes effect, and the recorded device is the device of that answer.
    #[test]
    fn concurrent_answers_of_the_mac_a_watch_and_an_iphone_have_one_winner() {
        use crate::vault::TrustedDeviceKind::{Iphone, Watch};
        let queue = Arc::new(ApprovalQueue::new());
        for _ in 0..20 {
            let waiter = start_waiter(&queue);
            let id = wait_until_pending(&queue);
            let waiting = queue.pending()[0].clone();
            let barrier = Arc::new(std::sync::Barrier::new(3));
            // Each answer makes its proof on its own thread, then all three go at once.
            let touch_id = {
                let (queue, barrier) = (Arc::clone(&queue), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let proof = proof_for(&queue, id);
                    barrier.wait();
                    queue.approve(proof).ok().map(|()| None)
                })
            };
            let watch = {
                let (queue, barrier) = (Arc::clone(&queue), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    let proof = proof_for(&queue, id);
                    barrier.wait();
                    queue
                        .approve_from(proof, Some(device_by(Watch, "approve")))
                        .ok()
                        .map(|()| Some(device_by(Watch, "approve")))
                })
            };
            let iphone = {
                let (queue, barrier) = (Arc::clone(&queue), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    queue
                        .deny_run(&waiting, None, Some(device_by(Iphone, "deny")))
                        .ok()
                        .map(|()| Some(device_by(Iphone, "deny")))
                })
            };
            let answers = [touch_id, watch, iphone];
            let winners: Vec<Option<AnswerBy>> = answers
                .into_iter()
                .filter_map(|answer| answer.join().unwrap())
                .collect();
            assert_eq!(winners.len(), 1, "one answer takes effect");
            let outcome = waiter.join().unwrap();
            let ended = queue.take_ended();
            assert_eq!(ended.len(), 1);
            assert_eq!(ended[0].by, winners[0]);
            assert_eq!(ended[0].outcome, outcome);
        }
    }

    /// A call that joins the waiting run is compared without its flags and without the
    /// certainty of its command: the first run keeps both, and so the watch policy that
    /// was published with it (relay-questions-v1 section 22.3).
    #[test]
    fn a_joined_call_compares_without_its_flags_and_the_certainty_of_its_command() {
        let mut first = run();
        first.question.flags = vec!["secret_output".to_owned()];
        first.question.action_known = true;
        let mut joined = first.clone();
        joined.question.flags = vec!["hook_unverified".to_owned()];
        joined.question.action_known = false;
        assert_eq!(template_of(&first), template_of(&joined));
        assert!(template_of(&first).question.flags.is_empty());
        assert!(!template_of(&first).question.action_known);
        // The mail mark is part of the request: another request does not join.
        let mut mail = first.clone();
        mail.question.mail = true;
        assert_ne!(template_of(&first), template_of(&mail));
        let mut other = first.clone();
        other.command = vec!["false".to_owned()];
        assert_ne!(template_of(&first), template_of(&other));
    }

    /// The queue keeps the first run of a joined question: its flags and its certainty
    /// stay those of the first call.
    #[test]
    fn a_joined_call_keeps_the_flags_and_the_certainty_of_the_first_run() {
        let queue = Arc::new(ApprovalQueue::new());
        let mut first = run();
        first.question.flags = vec!["secret_output".to_owned()];
        first.question.action_known = true;
        let mut joined = first.clone();
        joined.question.flags = vec!["hook_unverified".to_owned()];
        joined.question.action_known = false;
        let ask = |run: PendingRun| {
            let queue = Arc::clone(&queue);
            std::thread::spawn(move || {
                queue.wait_for_question(run, 7, [1; 32], [2; 32], Duration::from_secs(5), || true)
            })
        };
        let waiting = ask(first);
        let id = wait_until_pending(&queue);
        let second = ask(joined);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while queue
            .state()
            .questions
            .get(&id)
            .is_none_or(|question| question.turn == 0)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the second call did not join"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let pending = queue.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].question.flags, vec!["secret_output".to_owned()]);
        assert!(pending[0].question.action_known);
        assert!(queue.deny(id));
        let _ = waiting.join();
        let _ = second.join();
    }
}
#[test]
fn shown_paths_hide_format_characters_and_keep_printable_unicode() {
    assert_eq!(
        shown_path("/tmp/a\u{00AD}b\u{E0041}\u{206A}/界é🦀", usize::MAX),
        "/tmp/a?b??/界é🦀"
    );
    assert_eq!(
        shown_path("\u{0600}\u{0891}\u{180E}\u{1343F}\u{FFF9}", usize::MAX),
        "?????"
    );
}

/// A bounded plain single line; control characters cannot impersonate UI/protocol lines.
pub(crate) fn refusal_comment(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{2028}' | '\u{2029}'))
        .take(500)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Used exclusively by the denied response, never by an authorization path.
pub(crate) fn owner_refusal(comment: Option<String>) -> String {
    comment.map_or_else(
        || "The owner denied this run.".to_owned(),
        // Quoted and closed, so the comment does not run into the text after it.
        |text| format!("The owner refused and wrote: \"{text}\"."),
    )
}
