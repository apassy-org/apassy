//! The asker (contract relay-questions-v1, section 12): the questions waiter of this Mac.
//!
//! Three threads for the questions, apart from the sync waiter:
//!
//! - The poster watches the approval queue (a wake from the queue notifier, and every
//!   [`QuestionsConfig::tick`]). When the open vault is unlocked and has a membership
//!   with the purpose `questions`, it seals each new waiting question with the current
//!   question key and posts it ([`QuestionsClient::post_question`]); a failure that can
//!   pass is tried again after 2, 4, 8, 16, 30, 30… seconds while the question waits.
//!   When a question ends on this Mac (an answer on the card or through the companion,
//!   the timeout, a lock, the broker stopping), it posts the settle, best effort.
//! - The reader long-polls the answers of the open questions and takes them in `id`
//!   order. It checks each answer (section 12.3); the first one that passes takes effect
//!   through the queue with a [`CheckMethod::Remote`] proof from the owner gate, or as a
//!   stricter answer, and the question settles. An answer that does not count gets a
//!   line in Activity, with the device and the reason and no value.
//! - The lister long-polls the questions of the other devices of the vault (section 13,
//!   `GET /v1/questions`), opens and checks each card ([`open_question`]), and keeps the
//!   open ones in the view ([`QuestionsView::remote`]): Decisions lists them next to the
//!   questions of this Mac. [`QuestionsWorker::answering`] gives what it takes to answer
//!   one from this Mac ([`RemoteAnswering::send`], signed with the relay key of this Mac,
//!   an approving answer only with a fresh owner check).
//!
//! Three more threads carry the feeds of the agents (contract relay-feed-v1): the
//! publisher (`super::feed`), which puts the sealed feed of this Mac on the relay after a
//! change and at the beat; the action handler, which long-polls the removals of
//! exceptions that an iPhone sends and applies the ones that pass; and the reader
//! (`super::feed_reader`), which long-polls the feeds of the other Macs of the vault and
//! keeps the good ones for the window ([`QuestionsWorker::with_other_macs`]). A Mac sends
//! no action of the feed.
//!
//! The local card and the local-network companion are unchanged: the card shows at once,
//! and whichever answer the queue takes first counts. A lock drops the relay token and
//! ends the long poll; the open questions then expire on the relay. Each question keeps
//! the key that sealed it until it ends, so a rotation does not lose its answers.
//!
//! Lock order: the vault mutex, then the queue lock (as the owner thread). The worker
//! never holds its own state lock while it takes the vault, calls the gate, or calls
//! the relay.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::answer::{AnswerError, OpenedQuestion, Unreadable, answer_from_mac, open_question};
use super::client::{
    AnswerReceipt, AnswerRecord, MAX_WAIT, QuestionList, QuestionRecord, QuestionsClient,
    QuestionsError,
};
use super::connect::{
    ConnectAnswer, ConnectApplied, ConnectAuthority, ConnectEnd, ConnectLane, ConnectPostError,
    PendingConnectCard, is_connect_record,
};
use super::envelope::{
    AnswerBody, Card, CardError, Choice, MAX_CARD_BYTES, RemoteEnvironment, Sealed, SettleBody,
    SettleOutcome, TO_APPROVERS, TO_MEMBER, VERSION, answer_aad, card_aad, new_qid, settle_aad,
    valid_key_id, valid_qid,
};
use super::feed::FeedState;
use super::feed_reader::{OtherMac, OtherMacs, Reader as FeedReader};
use crate::broker::SharedVault;
use crate::broker::approvals::{
    ApprovalOutcome, ApprovalQueue, ApprovalRefusal, CheckMethod, OwnerAction, OwnerAuthError,
    OwnerCheck, OwnerGate, OwnerProof, PendingRun, RunEnd, StricterAnswer, verify_remote_answer,
};
use crate::companion::digest::question_digest_v2_hex;
use crate::relay::membership::{
    FREE_RELAY_PATHS_END_VERSION, PathEnded, primary_membership, questions_membership, this_device,
    this_device_removed,
};
use crate::relay::requests::{Account, mac_queues, own_queue};
use crate::sync::decode_b64u;
use crate::sync::relay_http::Cancel;
use crate::vault::ItemEventKind;
use crate::vault::access_answer_guard::AccessPostStatus;
#[cfg(feature = "host")]
use crate::vault::access_answer_guard::MAX_ATTEMPTS as MAX_ACCESS_POSTS;
use crate::vault::usage::InteractionKind;
use crate::vault::{
    ActivityDecision, Environment, MembershipPurpose, NewActivity, QuestionKey, RelayMembership,
    TrustedDevice, TrustedDeviceKind, Vault, VaultErrorKind, VaultResult,
};

/// How long a question waits for the owner (`QUESTION_WAIT` of the broker).
pub const QUESTION_WAIT: Duration = Duration::from_secs(300);
/// The waits between two posts of a question that failed for a reason that can pass.
const RETRY_WAITS: [u64; 5] = [2, 4, 8, 16, 30];
/// With more than one open question, the reader asks for the answers of each this often.
const SHORT_POLL_EVERY: Duration = Duration::from_secs(2);
/// How often the poster reads the membership of the open vault again.
const MEMBERSHIP_EVERY: Duration = Duration::from_secs(2);
/// The most answered and refused lines that the view keeps.
const MAX_VIEW_LINES: usize = 20;
/// The operation of an Activity line about an answer through the relay.
pub const ACTIVITY_OPERATION: &str = "answer through the relay";
/// Why a checked answer was not applied: its device went off or left in the meantime.
pub(super) const NO_LONGER_ANSWERS: &str = "the device may not answer requests any more";
/// The relay lists at most this many questions in one answer (section 10.4).
const LIST_PAGE: usize = 100;
/// Bound encrypted cards retained while their key or trusted-device row catches up.
const MAX_PENDING: usize = LIST_PAGE;
const RECEIVE_NETWORK: &str = concat!(
    "Requests from other ",
    crate::computers!(),
    " could not be refreshed. Apassy will try again."
);
const RECEIVE_SYNC: &str = concat!(
    "Sync this vault to read a request from another ",
    crate::computer!(),
    "."
);
const RECEIVE_UNREADABLE: &str = concat!(
    "A request from another ",
    crate::computer!(),
    " could not be read. Sync this vault or update Apassy."
);
/// The owner removed this Mac from the questions (its key is in a removed row).
pub const REMOVED: &str = "This device was removed from questions. To answer and ask through the relay again, turn “Send questions through the relay” on again: it needs your confirmation and a new key.";
/// The vault has a questions membership on this Mac but no row of this Mac.
pub const NOT_REGISTERED: &str = concat!(
    "This ",
    crate::computer!(),
    " is not a device of the questions of this vault. Turn “Send questions through the relay” off and on again."
);
/// `POST /v1/questions` or `GET /v1/questions` answered `404`: the relay predates the
/// questions (contract section 10).
pub const UNSUPPORTED: &str = "The relay does not support questions yet — update the relay.";
/// After a `404` of the questions routes, the loops ask the relay again this much later.
const UNSUPPORTED_WAIT: Duration = Duration::from_secs(5 * 60);

/// What Settings and Activity say once the hosted relay ended the questions of the team
/// for good (`410`, plan s7 unit M5). The questions wait on this Mac, as before the
/// questions were on; the window offers the choices of the notice.
pub fn ended_text(why: PathEnded) -> String {
    match why {
        PathEnded::FreeEnded => format!(
            concat!(
                "Free approvals through the old hosted server ended with Apassy {}. Questions wait on this ",
                crate::computer!(),
                ". Keep them free over Tailscale with this ",
                crate::computer!(),
                " as the node, or use Apassy Connect."
            ),
            FREE_RELAY_PATHS_END_VERSION
        ),
        PathEnded::Retired => concat!(
            "The old hosted server no longer carries these approvals. Questions wait on this ",
            crate::computer!(),
            ". Keep them free over Tailscale with this ",
            crate::computer!(),
            " as the node, or use Apassy Connect."
        )
        .to_owned(),
    }
}
/// What the answering device shows after the relay took its answer: the protocol has no
/// receipts yet, so a refusal shows only as a run that does not go on.
pub const SENT: &str = concat!(
    "Sent. The ",
    crate::computer!(),
    " checks it; if the run does not continue within a minute, the answer was refused."
);
/// The local note of a production question about a team credential (integrator
/// decision 1).
pub const TEAM_PRODUCTION: &str = concat!(
    "Remote answers for team production come with shared vaults; answer on this ",
    crate::computer!(),
    "."
);

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How the decision log and the uses of a run name the device of an answer through the
/// relay: "iPhone" (as an answer of the paired iPhone), "Apple Watch", or the name of the
/// other Mac, cut to the 64 bytes of `item_use.answered_on`.
pub(crate) fn answered_on_label(device: &TrustedDevice) -> String {
    match device.kind {
        TrustedDeviceKind::Iphone => "iPhone".to_owned(),
        TrustedDeviceKind::Watch => "Apple Watch".to_owned(),
        TrustedDeviceKind::Mac => match crate::vault::usage::clean(&device.name, 64) {
            name if name.is_empty() => concat!("another ", crate::computer!()).to_owned(),
            name => name,
        },
    }
}

/// Whether `device`, as an earlier step read it, may still answer the questions of `vault`:
/// it is live with its requests on (connect-requests-v1 section 9), and it has the same kind,
/// keys, and number in the team `team_id`. An answer calls it again in the step that applies
/// it. A read error is a no.
pub(super) fn still_answers(vault: &Vault, team_id: &str, device: &TrustedDevice) -> bool {
    vault
        .answering_device(&device.uuid)
        .ok()
        .flatten()
        .is_some_and(|now| {
            now.kind == device.kind
                && now.sign_key == device.sign_key
                && now.answer_key == device.answer_key
                && now.relay_devices.get(team_id) == device.relay_devices.get(team_id)
        })
}

/// The live devices with their requests on that can answer in the team of `active`. In the own
/// queue of this Mac only a device with a number there counts: a row without one is a device
/// that this Mac did not add, and not an old row without numbers.
pub(super) fn answering_in(vault: &Vault, active: &Active) -> VaultResult<Vec<TrustedDevice>> {
    let mut devices = vault.answering_devices()?;
    if active.queue == Queue::Own {
        devices.retain(|device| device.relay_devices.contains_key(&active.team_id));
    }
    Ok(devices)
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The settings of the questions waiter.
#[derive(Debug, Clone)]
pub struct QuestionsConfig {
    /// How long a question waits: its `expires_at` is this long after it started to wait.
    pub question_wait: Duration,
    /// How often the poster looks at the queue without a wake.
    pub tick: Duration,
    /// The name of this Mac for its trusted device row.
    pub device_name: String,
    /// The feeds of the agents (relay-feed-v1): publish the feed of this Mac for the other
    /// devices of the vault and take the actions of an iPhone ("Show agents on my other
    /// devices" turns the publishing off at run time), and read the feeds of the other
    /// Macs. On by default.
    pub feed: bool,
    /// The shortest time between two feeds (relay-feed-v1 section 8): 10 s.
    pub feed_every: Duration,
    /// A new feed this often while nothing changes: 15 minutes.
    pub feed_beat: Duration,
    /// The shortest cycle of the lister and the reader with more than one open question:
    /// 2 s.
    pub short_poll_every: Duration,
    /// How long the access transport waits before it checks an access request again: 2 s.
    pub access_every: Duration,
    /// After a `403 feed_rate` of the read-back the feed waits this long: 60 s, a whole
    /// minute of the relay's clock.
    pub feed_rate_wait: Duration,
    /// The first wait after an early empty answer of the action long poll: 5 s, doubling
    /// to 60 s.
    pub feed_early_wait: Duration,
}

impl Default for QuestionsConfig {
    fn default() -> Self {
        Self {
            question_wait: QUESTION_WAIT,
            tick: Duration::from_millis(250),
            device_name: crate::sync::device_name(),
            feed: true,
            feed_every: Duration::from_secs(10),
            feed_beat: Duration::from_secs(15 * 60),
            short_poll_every: SHORT_POLL_EVERY,
            access_every: super::access_worker::ACCESS_EVERY,
            feed_rate_wait: super::feed::FEED_RATE_WAIT,
            feed_early_wait: super::feed::EARLY_WAIT_FIRST,
        }
    }
}

/// An answer through the relay that took effect: for "Answered on DEVICE".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAnswered {
    pub run_id: u64,
    pub agent: String,
    pub device_name: String,
    pub device_kind: TrustedDeviceKind,
    /// The answer kind (section 9.1), for example `approve_once`.
    pub kind: String,
    pub at: u64,
}

impl RemoteAnswered {
    /// "Answered on DEVICE".
    pub fn line(&self) -> String {
        format!("Answered on {}", self.device_name)
    }
}

/// An answer through the relay that did not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRefused {
    pub run_id: u64,
    pub device: String,
    pub reason: String,
    pub at: u64,
}

/// What the window shows of the questions through the relay.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuestionsView {
    /// The open vault sends its questions through the relay.
    pub on: bool,
    pub team_id: Option<String>,
    /// The waiting runs that are on the relay, with their `qid`.
    pub posted: BTreeMap<u64, String>,
    /// The waiting runs that stay on this Mac, with the reason.
    pub local_only: BTreeMap<u64, String>,
    /// Access cards use a distinct id namespace from run questions.
    pub access_local_only: BTreeMap<u64, String>,
    /// The credential requests of this Mac that stay here, by request ID, with the reason
    /// (ADR 0049).
    pub credential_local_only: BTreeMap<u64, String>,
    /// The credential requests of this Mac on the relay, by request ID, with their `qid`.
    pub credential_posted: BTreeMap<u64, String>,
    /// The open credential requests of the other Macs of the vault, opened and checked,
    /// the soonest end first (ADR 0049).
    pub remote_credentials: Vec<RemoteCredential>,
    pub remote_access: Vec<RemoteAccess>,
    /// The latest answers through the relay that took effect, oldest first.
    pub answered: Vec<RemoteAnswered>,
    /// The latest answers that did not count, oldest first.
    pub refused: Vec<RemoteRefused>,
    /// A problem of the relay for the window, in words.
    pub problem: Option<String>,
    /// A receiving problem, independent of posting the questions of this Mac.
    pub receive_problem: Option<String>,
    /// The open questions of the other devices of the vault, opened and checked, the
    /// soonest end first.
    pub remote: Vec<RemoteQuestion>,
    /// The relay answered a list of the questions of the other devices in this vault
    /// session: until then, an empty `remote` says nothing about what waits.
    pub remote_listed: bool,
    /// The owner removed this Mac from the questions ([`REMOVED`]).
    pub removed: bool,
    /// The relay answered `404` to the questions routes ([`UNSUPPORTED`]); the loops
    /// wait some minutes before they ask it again.
    pub unsupported: bool,
    /// The `seq` of the last feed of the agents that the relay took (relay-feed-v1).
    pub feed_seq: Option<u64>,
    /// A problem of the feed for Settings > Devices, in words.
    pub feed_problem: Option<String>,
    /// The connect requests of this Mac on the relay (card v2 `kind = connect`), by the
    /// connect request ID of the node, with their `qid`.
    pub connect_posted: BTreeMap<String, String>,
    /// The connect requests that stay on this Mac, with the reason.
    pub connect_local_only: BTreeMap<String, String>,
    /// The hosted relay ended the questions of the team of the vault for good (`410
    /// free_connect_ended` or `410 hosted_retired`): the waiter asks it nothing more
    /// until the questions go another way ([`ended_text`]).
    pub ended: Option<PathEnded>,
    /// The team and the Unix time of the last answer through the relay that took effect:
    /// the first round trip of "Move Approvals to Connect" (plan s7 unit M5).
    pub last_answer: Option<(String, u64)>,
}

/// A question of another device of the vault, opened and checked (section 13): it shows
/// in Decisions next to the questions of this Mac, "from ASKER".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteQuestion {
    /// The number of the question on this Mac, for the window.
    pub id: u64,
    pub question: OpenedQuestion,
    /// After an answer of this Mac: [`SENT`].
    pub sent: Option<String>,
}

impl RemoteQuestion {
    /// The name of the asking Mac, as its card names it.
    pub fn asker(&self) -> &str {
        &self.question.card.asker.name
    }

    /// When the question ends on the relay (Unix seconds).
    pub fn expires_at(&self) -> u64 {
        self.question.record.expires_at
    }
}

/// A credential request of another Mac of the vault, opened and checked (ADR 0049): it
/// shows in Decisions › Requests with the same form as a request of this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCredential {
    asking_key: Vec<u8>,
    /// The number of the request in the view of this Mac.
    pub id: u64,
    pub team_id: String,
    pub card: super::credential_request::VerifiedCard,
    /// After an answer of this Mac: [`SENT_CREDENTIAL`].
    pub sent: Option<String>,
}

impl RemoteCredential {
    /// The name of the asking Mac, as its card names it.
    pub fn asker(&self) -> &str {
        &self.card.card.asker.name
    }

    /// When the card ends on the relay (Unix seconds).
    pub fn expires_at(&self) -> u64 {
        self.card.card.expires_at
    }

    pub(crate) fn owner_action(&self) -> OwnerAction {
        OwnerAction::SaveRemoteCredential {
            qid: self.card.card.qid.clone(),
            digest: self.card.digest.clone(),
            asker: self.card.card.asker.name.clone(),
            name: self.card.card.name.clone(),
        }
    }

    pub fn qid(&self) -> &str {
        &self.card.card.qid
    }
}

/// A signed scoped access request opened from another trusted Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAccess {
    asking_key: Vec<u8>,
    pub id: u64,
    pub card: super::access_request::VerifiedCard,
    pub answer_state: RemoteAccessAnswerState,
    relay_closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAccessAnswerState {
    Open,
    #[cfg(feature = "host")]
    Submitting,
    Sent,
    LocalReview,
}

#[cfg(feature = "host")]
impl RemoteAccess {
    pub(crate) fn owner_action(&self, choice: super::access_request::Choice) -> OwnerAction {
        OwnerAction::AnswerRemoteAccess {
            qid: self.card.card.qid.clone(),
            digest: self.card.digest.clone(),
            asker: self.card.card.asker.name.clone(),
            choice,
        }
    }
}

/// What this Mac shows after the relay took its answer to a credential request.
pub const SENT_CREDENTIAL: &str = "Sent. The other computer checks it and saves the credential.";

/// The questions of the other devices, as the lister keeps them.
#[derive(Default)]
struct Remote {
    /// A list and its retained envelopes belong to one unlocked vault session.
    session: Option<RemoteSession>,
    /// Invalidates an in-flight list even if the same session is enabled again.
    generation: u64,
    /// The last question sequence seen (section 10.4).
    since: u64,
    /// The number of the next new question.
    next_id: u64,
    /// The open questions, by `qid`.
    open: BTreeMap<String, RemoteQuestion>,
    /// The relay answered a list in this session ([`QuestionsView::remote_listed`]).
    listed: bool,
    /// Only sealed cards are retained until the vault data needed to verify them arrives.
    pending: BTreeMap<String, PendingRemote>,
    receive_problem: Option<String>,
    /// The open credential requests of the other Macs, by `qid` (ADR 0049).
    credentials: BTreeMap<String, RemoteCredential>,
    access: BTreeMap<String, RemoteAccess>,
    /// The sync identity of the vault of the session and this Mac's trusted device UUID:
    /// a credential card names both.
    vault_id: Option<String>,
    me: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
struct RemoteSession {
    path: PathBuf,
    epoch: [u8; 32],
    team_id: String,
}

impl RemoteSession {
    fn of(active: &Active) -> Self {
        Self {
            path: active.path.clone(),
            epoch: active.epoch,
            team_id: active.team_id.clone(),
        }
    }
}

struct PendingRemote {
    record: QuestionRecord,
    reason: Unreadable,
}

impl Remote {
    fn retry_pending(
        &mut self,
        team_id: &str,
        keys: &[QuestionKey],
        devices: &[TrustedDevice],
        now: u64,
    ) {
        self.pending
            .retain(|_, pending| pending.record.expires_at > now);
        self.open.retain(|_, question| question.expires_at() > now);
        self.credentials
            .retain(|_, request| request.expires_at() > now);
        self.access.retain(|_, request| {
            let card = &request.card.card;
            let mut mapped = devices
                .iter()
                .filter(|d| d.relay_devices.get(team_id) == Some(&card.asker.relay_device_id));
            card.expires_at > now
                && super::answer::key_named(keys, &card.key_id).is_some()
                && mapped.next().is_some_and(|d| {
                    d.uuid == card.asker.device
                        && d.kind == TrustedDeviceKind::Mac
                        && d.sign_key == request.asking_key
                })
                && mapped.next().is_none()
        });
        let retry: Vec<_> = self.pending.keys().cloned().collect();
        for qid in retry {
            let Some(mut pending) = self.pending.remove(&qid) else {
                continue;
            };
            // ADR 0049: a credential card goes to its own parser, never to the run one.
            if let (Some(vault_id), Some(me)) = (self.vault_id.clone(), self.me.clone())
                && let Some(opened) =
                    open_credential(&pending.record, team_id, &vault_id, &me, keys, devices, now)
            {
                match opened {
                    Ok((card, asking_key)) => {
                        if self
                            .credentials
                            .get(&qid)
                            .is_none_or(|old| old.card != card || old.asking_key != asking_key)
                        {
                            self.next_id += 1;
                            self.credentials.insert(
                                qid,
                                RemoteCredential {
                                    id: self.next_id,
                                    team_id: team_id.to_owned(),
                                    card,
                                    asking_key,
                                    sent: None,
                                },
                            );
                        }
                    }
                    Err(Unreadable::Expired) => {
                        self.credentials.remove(&qid);
                    }
                    Err(reason) => {
                        self.credentials.remove(&qid);
                        pending.reason = reason;
                        self.pending.insert(qid, pending);
                    }
                }
                continue;
            }
            if let (Some(vault_id), Some(me)) = (&self.vault_id, &self.me)
                && let Some(opened) =
                    open_access(&pending.record, team_id, vault_id, me, keys, devices, now)
            {
                if let Ok((card, asking_key)) = opened {
                    if self.access.get(&qid).is_none_or(|old| old.card != card) {
                        self.next_id += 1;
                        self.access.insert(
                            qid,
                            RemoteAccess {
                                id: self.next_id,
                                card,
                                asking_key,
                                answer_state: RemoteAccessAnswerState::Open,
                                relay_closed: false,
                            },
                        );
                    }
                } else {
                    self.access.remove(&qid);
                    pending.reason = Unreadable::CouldNotRead;
                    self.pending.insert(qid, pending);
                }
                continue;
            }
            match open_question(&pending.record, team_id, keys, devices, now) {
                Ok(question) => {
                    if let Some(known) = self.open.get_mut(&qid) {
                        known.question = question;
                    } else {
                        self.next_id += 1;
                        let id = self.next_id;
                        self.open.insert(
                            qid,
                            RemoteQuestion {
                                id,
                                question,
                                sent: None,
                            },
                        );
                    }
                }
                Err(Unreadable::Expired) => {
                    self.open.remove(&qid);
                }
                // ADR 0053: only an iPhone answers a declaration request, so this Mac leaves
                // the card of another Mac out, with no problem in the view.
                Err(_)
                    if super::declaration_worker::is_declaration_record(
                        &pending.record,
                        team_id,
                        keys,
                    ) =>
                {
                    self.open.remove(&qid);
                }
                // A connect card (card v2) of another Mac: only iPhones answer it, so this
                // Mac leaves it out, with no problem in the view.
                Err(Unreadable::Update) if is_connect_record(&pending.record, team_id, keys) => {
                    self.open.remove(&qid);
                }
                Err(reason) => {
                    // No card or answer becomes visible before all original checks pass.
                    self.open.remove(&qid);
                    pending.reason = reason;
                    self.pending.insert(qid, pending);
                }
            }
        }
    }

    /// Process terminal records before retrying; leave deferred envelopes behind the
    /// cursor so a full bounded cache cannot permanently discard later questions.
    fn receive_list(
        &mut self,
        list: &QuestionList,
        since: u64,
        team_id: &str,
        keys: &[QuestionKey],
        devices: &[TrustedDevice],
        now: u64,
    ) -> bool {
        if list.seq < since {
            self.since = 0;
            self.retry_pending(team_id, keys, devices, now);
            return false;
        }
        for record in &list.questions {
            if record.state != "open" || record.expires_at <= now {
                self.pending.remove(&record.qid);
                self.open.remove(&record.qid);
                self.credentials.remove(&record.qid);
                if let Some(request) = self.access.get_mut(&record.qid) {
                    if request.verified_settle(record, keys, devices) {
                        self.access.remove(&record.qid);
                    } else {
                        request.relay_closed = true;
                        request.answer_state = RemoteAccessAnswerState::LocalReview;
                    }
                }
            }
        }
        // Key/trust sync or terminal updates can release slots before admitting a page.
        self.retry_pending(team_id, keys, devices, now);
        let mut invalid = false;
        let mut deferred: Option<u64> = None;
        for record in &list.questions {
            if record.key_id == crate::relay::pairing::HANDOFF_KEY_ID
                || record.state != "open"
                || record.expires_at <= now
            {
                continue;
            }
            if !bounded_remote(record, now) {
                invalid = true;
                self.pending.remove(&record.qid);
                self.open.remove(&record.qid);
                continue;
            }
            if self.pending.contains_key(&record.qid) || self.pending.len() < MAX_PENDING {
                self.pending.insert(
                    record.qid.clone(),
                    PendingRemote {
                        record: record.clone(),
                        reason: Unreadable::CouldNotRead,
                    },
                );
            } else {
                deferred = Some(deferred.map_or(record.seq, |seq| seq.min(record.seq)));
            }
        }
        let last = list.questions.iter().map(|record| record.seq).max();
        let next = match last {
            Some(last) if list.questions.len() >= LIST_PAGE => last,
            Some(last) => last.max(list.seq),
            None => list.seq.max(since),
        };
        self.since = deferred.map_or(next, |seq| next.min(seq.saturating_sub(1)).max(since));
        self.retry_pending(team_id, keys, devices, now);
        invalid || deferred.is_some()
    }
}

impl RemoteAccess {
    fn verified_settle(
        &self,
        record: &QuestionRecord,
        keys: &[QuestionKey],
        devices: &[TrustedDevice],
    ) -> bool {
        let card = &self.card.card;
        if record.from_device_id != card.asker.relay_device_id
            || record.expires_at != card.expires_at
        {
            return false;
        }
        let mut mapped = devices.iter().filter(|device| {
            device.relay_devices.get(&card.team_id) == Some(&card.asker.relay_device_id)
        });
        if !mapped.next().is_some_and(|device| {
            device.uuid == card.asker.device
                && device.kind == TrustedDeviceKind::Mac
                && device.sign_key == self.asking_key
        }) || mapped.next().is_some()
        {
            return false;
        }
        let Some(sealed) = record.settle.as_ref().map(|settle| settle.sealed()) else {
            return false;
        };
        if sealed.key_id != card.key_id || sealed.ciphertext_len() > 1040 {
            return false;
        }
        super::answer::key_named(keys, &sealed.key_id)
            .and_then(|key| sealed.open(key, &settle_aad(&card.team_id, &card.qid, &card.key_id)))
            .is_some_and(|body| {
                super::access_request::verify_receipt(&body, &self.asking_key, &self.card).is_ok()
            })
    }

    fn update_post_status(&mut self, status: AccessPostStatus, now: u64) {
        self.answer_state = if self.relay_closed {
            RemoteAccessAnswerState::LocalReview
        } else {
            match status {
                AccessPostStatus::Ready => RemoteAccessAnswerState::Open,
                AccessPostStatus::Sent(at) if now < at.saturating_add(60) => {
                    RemoteAccessAnswerState::Sent
                }
                _ => RemoteAccessAnswerState::LocalReview,
            }
        };
    }
}

/// Open and check a credential card of another Mac (ADR 0049, relay-credential-request-v1
/// section 4): `None` when the record is not one (the run parser takes it), else the
/// verified card or why it shows no form. The asker must be a live trusted Mac with the
/// exact relay number of the record in this team, and never this Mac.
fn open_credential(
    record: &QuestionRecord,
    team_id: &str,
    vault_id: &str,
    me: &str,
    keys: &[QuestionKey],
    devices: &[TrustedDevice],
    now: u64,
) -> Option<Result<(super::credential_request::VerifiedCard, Vec<u8>), Unreadable>> {
    use super::credential_request as protocol;
    let key = super::answer::key_named(keys, &record.key_id)?;
    let aad = card_aad(
        team_id,
        &record.qid,
        &record.key_id,
        &record.to,
        record.expires_at,
    );
    let plaintext = record.card().open(key, &aad)?;
    if !protocol::is_credential_card(&plaintext) {
        return None;
    }
    if record.to != TO_MEMBER {
        return Some(Err(Unreadable::CouldNotRead));
    }
    let mut mapped = devices
        .iter()
        .filter(|d| d.relay_devices.get(team_id) == Some(&record.from_device_id));
    if let Some(mac) = mapped.next()
        && mapped.next().is_none()
        && mac.kind == TrustedDeviceKind::Mac
        && mac.uuid != me
    {
        let context = protocol::Context {
            vault_id,
            team_id,
            qid: &record.qid,
            key_id: &record.key_id,
            asker: &mac.uuid,
            relay_device_id: record.from_device_id,
            expires_at: record.expires_at,
        };
        match protocol::verify_card(&plaintext, &mac.sign_key, &context, now) {
            Ok(card) => return Some(Ok((card, mac.sign_key.clone()))),
            Err(protocol::Error::Expired) => return Some(Err(Unreadable::Expired)),
            Err(_) => {}
        }
    }
    Some(Err(Unreadable::CouldNotRead))
}

fn open_access(
    record: &QuestionRecord,
    team_id: &str,
    vault_id: &str,
    me: &str,
    keys: &[QuestionKey],
    devices: &[TrustedDevice],
    now: u64,
) -> Option<Result<(super::access_request::VerifiedCard, Vec<u8>), Unreadable>> {
    use super::access_request as protocol;
    let key = super::answer::key_named(keys, &record.key_id)?;
    let plaintext = record.card().open(
        key,
        &card_aad(
            team_id,
            &record.qid,
            &record.key_id,
            &record.to,
            record.expires_at,
        ),
    )?;
    if !protocol::is_access_card(&plaintext) {
        return None;
    }
    let verify = || {
        let mut matches = devices
            .iter()
            .filter(|d| d.relay_devices.get(team_id) == Some(&record.from_device_id));
        let mac = matches.next()?;
        if matches.next().is_some()
            || mac.kind != TrustedDeviceKind::Mac
            || mac.uuid == me
            || record.to != TO_MEMBER
        {
            return None;
        }
        let context = protocol::Context {
            vault_id,
            team_id,
            qid: &record.qid,
            key_id: &record.key_id,
            asker: &mac.uuid,
            relay_device_id: record.from_device_id,
            expires_at: record.expires_at,
        };
        protocol::verify_card(&plaintext, &mac.sign_key, &context, now)
            .ok()
            .map(|card| (card, mac.sign_key.clone()))
    };
    Some(verify().ok_or(Unreadable::CouldNotRead))
}

/// Keeps the answer path tied to the same worker without keeping a retired worker alive.
#[cfg(feature = "host")]
#[derive(Clone)]
pub(crate) struct AnswerSource(Weak<Shared>);

#[cfg(all(feature = "host", test))]
impl AnswerSource {
    /// A source without a worker, for card tests: every answer fails as `Gone`.
    pub(crate) fn gone() -> Self {
        Self(Weak::new())
    }
}

#[cfg(feature = "host")]
impl AnswerSource {
    pub(crate) fn run(&self, id: u64) -> Result<RemoteAnswering, AnswerError> {
        let shared = self.0.upgrade().ok_or(AnswerError::Gone)?.holder(id);
        shared.answering(&shared, id)
    }

    pub(crate) fn credential(&self, id: u64) -> Result<CredentialAnswering, AnswerError> {
        let shared = self.0.upgrade().ok_or(AnswerError::Gone)?.holder(id);
        shared.credential_answering(&shared, id)
    }

    pub(crate) fn access(
        &self,
        id: u64,
        choice: super::access_request::Choice,
        proof: Option<OwnerProof>,
        epoch: [u8; 32],
    ) -> Result<AnswerReceipt, AnswerError> {
        use super::access_request::Choice;
        let shared = self.0.upgrade().ok_or(AnswerError::Gone)?.holder(id);
        let active = lock(&shared.state)
            .active
            .clone()
            .filter(|active| active.epoch == epoch)
            .ok_or(AnswerError::Gone)?;
        let remote = lock(&shared.remote)
            .access
            .values()
            .find(|r| r.id == id && r.answer_state == RemoteAccessAnswerState::Open)
            .cloned()
            .ok_or(AnswerError::Gone)?;
        let card = &remote.card;
        if !card.card.supports_mac_answers() || card.card.team_id != active.team_id {
            return Err(AnswerError::NotOffered);
        }
        if choice != Choice::Deny {
            proof
                .ok_or(AnswerError::NeedsOwnerCheck)?
                .check(&remote.owner_action(choice), &epoch)
                .map_err(|_| AnswerError::NeedsOwnerCheck)?;
        }

        let device = active.client.device_id().ok_or(AnswerError::Gone)?;
        let (post, attempt, sealed) = {
            let mut guard = lock(&shared.vault);
            let vault = Shared::vault_of(&mut guard, &active).ok_or(AnswerError::Gone)?;
            let key = remote.live_key(&shared, vault, &active)?;
            let mut view = lock(&shared.remote);
            let current = remote.open_for_post(&mut view, RemoteAccessAnswerState::Open)?;
            let status = vault.access_post_status(&active.me.uuid, card);
            if !matches!(status, Ok(AccessPostStatus::Ready)) {
                current.update_post_status(
                    status.unwrap_or(AccessPostStatus::LocalReview),
                    unix_now(),
                );
                drop(view);
                shared.publish_remote();
                return Err(AnswerError::AccessLocalReview);
            }
            let post =
                PreparedAccessPost::sign(&active.client, &active.me.uuid, card, key, choice)?;
            let sealed = post.seal(card, device)?;
            let attempt = match post.reserve(vault, card, &active.me.uuid, None) {
                Ok(attempt) => attempt,
                Err(error) => {
                    if error == AnswerError::AccessLocalReview {
                        current.update_post_status(AccessPostStatus::LocalReview, unix_now());
                        drop(view);
                        shared.publish_remote();
                    }
                    return Err(error);
                }
            };
            current.answer_state = RemoteAccessAnswerState::Submitting;
            (post, attempt, sealed)
        };
        let (attempt, mut final_status, result) = post.submit(
            attempt,
            sealed,
            |sealed, deadline| {
                active
                    .client
                    .post_access_answer(&card.card.qid, sealed, deadline, || {
                        let mut guard = lock(&shared.vault);
                        let Some(vault) = Shared::vault_of(&mut guard, &active) else {
                            return false;
                        };
                        remote.live_key(&shared, vault, &active).is_ok()
                            && remote
                                .open_for_post(
                                    &mut lock(&shared.remote),
                                    RemoteAccessAnswerState::Submitting,
                                )
                                .is_ok()
                            && post.remaining().is_some()
                    })
            },
            |previous, delay| {
                std::thread::sleep(delay);
                let mut guard = lock(&shared.vault);
                let vault = Shared::vault_of(&mut guard, &active).ok_or(AnswerError::Gone)?;
                remote.live_key(&shared, vault, &active)?;
                let mut view = lock(&shared.remote);
                remote.open_for_post(&mut view, RemoteAccessAnswerState::Submitting)?;
                let sealed = post.seal(card, device)?;
                let attempt = post.reserve(vault, card, &active.me.uuid, Some(previous))?;
                Ok((attempt, sealed))
            },
        );

        let mut guard = lock(&shared.vault);
        let persisted = Shared::vault_of(&mut guard, &active).is_some_and(|vault| {
            vault
                .finish_access_post(&active.me.uuid, card, attempt, final_status)
                .is_ok()
        });
        if !persisted {
            final_status = AccessPostStatus::LocalReview;
        }
        if let Some(current) = lock(&shared.remote)
            .access
            .get_mut(&card.card.qid)
            .filter(|r| r.id == id)
        {
            current.update_post_status(final_status, unix_now());
        }
        drop(guard);
        shared.publish_remote();
        if !persisted || final_status == AccessPostStatus::LocalReview {
            return Err(AnswerError::AccessLocalReview);
        }
        result
    }
}

#[cfg(feature = "host")]
impl RemoteAccess {
    fn live_key(
        &self,
        shared: &Shared,
        vault: &Vault,
        active: &Active,
    ) -> Result<QuestionKey, AnswerError> {
        let card = &self.card.card;
        let device = active.client.device_id().ok_or(AnswerError::Gone)?;
        if shared
            .place(vault, active)
            .as_ref()
            .and_then(|place| place.device(&active.team_id, device))
            != Some(&active.me)
        {
            return Err(AnswerError::Gone);
        }
        shared.check_answer_live(
            vault,
            active,
            &card.key_id,
            card.asker.relay_device_id,
            &card.asker.device,
            &self.asking_key,
        )
    }

    fn open_for_post<'a>(
        &self,
        remote: &'a mut Remote,
        state: RemoteAccessAnswerState,
    ) -> Result<&'a mut Self, AnswerError> {
        remote
            .access
            .get_mut(&self.card.card.qid)
            .filter(|current| {
                current.id == self.id && !current.relay_closed && current.answer_state == state
            })
            .ok_or(AnswerError::Gone)
    }
}

/// This object only lives through one owner-initiated submission. Each attempt seals
/// the same signed bytes with a fresh nonce.
#[cfg(feature = "host")]
struct PreparedAccessPost {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    key: QuestionKey,
    signed_at: u64,
    retry_before: u64,
    monotonic_end: Duration,
}

#[cfg(feature = "host")]
impl PreparedAccessPost {
    fn sign(
        client: &QuestionsClient,
        by: &str,
        card: &super::access_request::VerifiedCard,
        key: QuestionKey,
        choice: super::access_request::Choice,
    ) -> Result<Self, AnswerError> {
        let boot = crate::broker::approvals::owner_window::sleep_inclusive_now()
            .ok_or(AnswerError::Gone)?;
        let wall = UNIX_EPOCH.elapsed().map_err(|_| AnswerError::Gone)?;
        let mut answer = super::access_request::Answer::prepare(card, by, choice, wall.as_secs())
            .map_err(|_| AnswerError::NotOffered)?;
        let retry_before = answer.retry_before();
        let monotonic_end = boot + Duration::from_secs(retry_before).saturating_sub(wall);
        answer.signature = crate::sync::encode_b64u(
            &client
                .sign(&answer.message(card).map_err(|_| AnswerError::Unbuildable)?)
                .map_err(|_| AnswerError::Sign)?,
        );
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(&answer).map_err(|_| AnswerError::Unbuildable)?,
        );
        Ok(Self {
            bytes,
            key,
            signed_at: answer.time,
            retry_before,
            monotonic_end,
        })
    }

    fn remaining(&self) -> Option<Duration> {
        let wall = UNIX_EPOCH.elapsed().ok()?;
        let boot = crate::broker::approvals::owner_window::sleep_inclusive_now()?;
        if wall.as_secs() < self.signed_at {
            return None;
        }
        let wall_remaining = Duration::from_secs(self.retry_before).checked_sub(wall)?;
        let boot_remaining = self.monotonic_end.checked_sub(boot)?;
        let remaining = wall_remaining.min(boot_remaining);
        (!remaining.is_zero()).then_some(remaining)
    }

    fn seal(
        &self,
        card: &super::access_request::VerifiedCard,
        from: u64,
    ) -> Result<Sealed, AnswerError> {
        let card = &card.card;
        Sealed::new(
            &self.key,
            &answer_aad(&card.team_id, &card.qid, &card.key_id, from),
            &self.bytes,
        )
        .ok_or(AnswerError::Unbuildable)
    }

    fn reserve(
        &self,
        vault: &mut Vault,
        card: &super::access_request::VerifiedCard,
        device: &str,
        previous: Option<u8>,
    ) -> Result<u8, AnswerError> {
        self.remaining().ok_or(AnswerError::Expired)?;
        vault
            .reserve_access_post(device, card, previous, unix_now(), self.retry_before)
            .map_err(|_| AnswerError::AccessLocalReview)
    }

    fn submit(
        &self,
        mut attempt: u8,
        mut sealed: Sealed,
        mut post: impl FnMut(&Sealed, Instant) -> Result<AnswerReceipt, QuestionsError>,
        mut retry: impl FnMut(u8, Duration) -> Result<(u8, Sealed), AnswerError>,
    ) -> (u8, AccessPostStatus, Result<AnswerReceipt, AnswerError>) {
        let mut status = AccessPostStatus::LocalReview;
        let result = (|| {
            let mut retried = false;
            loop {
                let deadline = Instant::now() + self.remaining().ok_or(AnswerError::Expired)?;
                match post(&sealed, deadline) {
                    Ok(receipt) => {
                        status = AccessPostStatus::Sent(unix_now());
                        return Ok(receipt);
                    }
                    // A first, explicit rate-limit refusal did not insert an answer.
                    // Another owner-initiated choice still shares this attempt budget.
                    Err(error)
                        if !retried
                            && error.status() == Some(429)
                            && attempt < MAX_ACCESS_POSTS =>
                    {
                        status = AccessPostStatus::Ready;
                        return Err(AnswerError::Relay(error));
                    }
                    Err(error)
                        if access_post_is_uncertain(&error) && attempt < MAX_ACCESS_POSTS => {}
                    Err(_) => return Err(AnswerError::AccessLocalReview),
                }
                let delay = Duration::from_secs(RETRY_WAITS[usize::from(attempt - 1)]);
                if self.remaining().is_none_or(|left| left <= delay) {
                    return Err(AnswerError::AccessLocalReview);
                }
                (attempt, sealed) = retry(attempt, delay)?;
                retried = true;
            }
        })();
        (attempt, status, result)
    }
}

#[cfg(feature = "host")]
fn access_post_is_uncertain(error: &QuestionsError) -> bool {
    matches!(error, QuestionsError::Unreachable)
        || error.status().is_some_and(|status| status >= 500)
}

/// The relay is untrusted: bound every variable-size field before retaining a record.
fn bounded_remote(record: &QuestionRecord, now: u64) -> bool {
    valid_qid(&record.qid)
        && valid_key_id(&record.key_id)
        && matches!(record.to.as_str(), TO_MEMBER | TO_APPROVERS)
        && record.nonce.len() == 16
        && record.ciphertext.len() <= (MAX_CARD_BYTES + 16).div_ceil(3) * 4
        && record.from_device_name.len() <= 256
        && record.state == "open"
        && record.settle.is_none()
        && record.expires_at > now
        && record.expires_at <= now.saturating_add(600)
}

/// An answer of this Mac to a question of another device, ready to send on a thread of
/// its own ([`QuestionsWorker::answering`]). It holds the relay key of this Mac in memory
/// while it lives.
pub struct RemoteAnswering {
    id: u64,
    client: QuestionsClient,
    question: OpenedQuestion,
    /// The trusted device UUID of this Mac.
    by: String,
    keys: Vec<QuestionKey>,
    epoch: [u8; 32],
    shared: Weak<Shared>,
}

impl std::fmt::Debug for RemoteAnswering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteAnswering")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl RemoteAnswering {
    /// The question as this Mac opened and checked it.
    pub fn question(&self) -> &OpenedQuestion {
        &self.question
    }

    /// Sign, seal, and post `choice` (section 13 step 3). An approving choice needs
    /// `proof` for `remote_owner_action` of this question and choice, in the vault
    /// session of this Mac; a stricter one needs none. It calls the relay: run it on a
    /// thread of its own. Success shows [`SENT`] on the question until
    /// the settle takes it from the list; "Already answered", "Expired", and "cannot
    /// answer" take it at once.
    pub fn send(
        &self,
        choice: Choice,
        proof: Option<OwnerProof>,
    ) -> Result<AnswerReceipt, AnswerError> {
        let shared = self.shared.upgrade().ok_or(AnswerError::Gone)?;
        shared.ensure_answer_live(
            self.epoch,
            &self.by,
            &self.question.team_id,
            &self.question.record.key_id,
            self.question.record.from_device_id,
            &self.question.asker.uuid,
            &self.question.asker.sign_key,
        )?;
        let current = lock(&shared.remote)
            .open
            .get(&self.question.record.qid)
            .is_some_and(|question| {
                question.id == self.id
                    && question.sent.is_none()
                    && question.question == self.question
            });
        if !current {
            return Err(AnswerError::Gone);
        }
        let result = answer_from_mac(
            &self.client,
            &self.question,
            &self.by,
            choice,
            unix_now(),
            &self.keys,
            proof,
            &self.epoch,
        );
        if let Some(shared) = self.shared.upgrade() {
            match &result {
                // No receipt yet: the asking Mac checks the answer, and only the run going
                // on (the settle) says that it counted.
                Ok(_) => shared.remote_sent(&self.question.record.qid, SENT.to_owned()),
                Err(
                    AnswerError::AlreadyAnswered | AnswerError::Expired | AnswerError::NotRouted,
                ) => {
                    shared.remote_gone(&self.question.record.qid);
                }
                Err(_) => {}
            }
        }
        result
    }
}

/// An answer of this Mac to a credential request of another Mac (ADR 0049), ready to
/// send on a thread of its own ([`QuestionsWorker::credential_answering`]).
pub struct CredentialAnswering {
    client: QuestionsClient,
    remote: RemoteCredential,
    /// The trusted device UUID of this Mac.
    by: String,
    keys: Vec<QuestionKey>,
    epoch: [u8; 32],
    shared: Weak<Shared>,
}

impl std::fmt::Debug for CredentialAnswering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialAnswering")
            .field("id", &self.remote.id)
            .finish_non_exhaustive()
    }
}

impl CredentialAnswering {
    /// The request as this Mac opened and checked it.
    pub fn request(&self) -> &RemoteCredential {
        &self.remote
    }

    /// The owner check that a save needs on this Mac: the card exactly as shown.
    pub fn owner_action(&self) -> OwnerAction {
        self.remote.owner_action()
    }

    /// Sign, seal, and post the answer. A save carries `values` (one for each field of the
    /// card, in its order) and needs `proof` for [`Self::owner_action`] in the vault session
    /// of this Mac; a dismissal needs none. The values live only in the sealed answer and
    /// are erased when this returns. It calls the relay: run it on a thread of its own.
    pub fn send(
        &self,
        choice: super::credential_request::Choice,
        values: Vec<super::credential_request::AnswerValue>,
        proof: Option<OwnerProof>,
    ) -> Result<AnswerReceipt, AnswerError> {
        use super::credential_request::{Answer, Choice, Error};
        if choice == Choice::Save {
            proof
                .ok_or(AnswerError::NeedsOwnerCheck)?
                .check(&self.owner_action(), &self.epoch)
                .map_err(|_| AnswerError::NeedsOwnerCheck)?;
        }
        let shared = self.shared.upgrade().ok_or(AnswerError::Gone)?;
        let card = &self.remote.card;
        shared.ensure_answer_live(
            self.epoch,
            &self.by,
            &self.remote.team_id,
            &card.card.key_id,
            card.card.asker.relay_device_id,
            &card.card.asker.device,
            &self.remote.asking_key,
        )?;
        let current = lock(&shared.remote)
            .credentials
            .get(&card.card.qid)
            .is_some_and(|request| request == &self.remote && request.sent.is_none());
        if !current {
            return Err(AnswerError::Gone);
        }
        let mut answer = Answer::prepare(card, &self.by, choice, values, unix_now()).map_err(
            |error| match error {
                Error::Expired => AnswerError::Expired,
                Error::Bounds | Error::Short => AnswerError::Unbuildable,
                _ => AnswerError::NotOffered,
            },
        )?;
        let message = answer.message(card).map_err(|_| AnswerError::Unbuildable)?;
        let signature = self.client.sign(&message).map_err(|_| AnswerError::Sign)?;
        answer.signature = crate::sync::encode_b64u(&signature);
        let key = super::answer::key_named(&self.keys, &card.card.key_id)
            .ok_or(AnswerError::Unbuildable)?;
        let device_id = self.client.device_id().ok_or(AnswerError::Unbuildable)?;
        let json = zeroize::Zeroizing::new(
            serde_json::to_vec(&answer).map_err(|_| AnswerError::Unbuildable)?,
        );
        drop(answer);
        // One size for a dismissal and a small save (contract section 4).
        let plaintext =
            super::credential_request::padded(&json).map_err(|_| AnswerError::Unbuildable)?;
        drop(json);
        let sealed = Sealed::new(
            key,
            &answer_aad(
                &card.card.team_id,
                &card.card.qid,
                &card.card.key_id,
                device_id,
            ),
            &plaintext,
        )
        .ok_or(AnswerError::Unbuildable)?;
        drop(plaintext);
        let result = self
            .client
            .post_answer(&card.card.qid, &sealed)
            .map_err(|error| match error.code() {
                Some("question_settled") => AnswerError::AlreadyAnswered,
                Some("question_expired") => AnswerError::Expired,
                Some("not_routed") => AnswerError::NotRouted,
                Some("too_many_answers") => AnswerError::TooManyAnswers,
                _ => AnswerError::Relay(error),
            });
        if let Some(shared) = self.shared.upgrade() {
            match &result {
                Ok(_) => shared.credential_sent(&card.card.qid),
                Err(
                    AnswerError::AlreadyAnswered | AnswerError::Expired | AnswerError::NotRouted,
                ) => shared.credential_gone(&card.card.qid),
                Err(_) => {}
            }
        }
        result
    }
}

/// The session of the open vault: its relay client, its team, and this Mac.
#[derive(Clone)]
pub(super) struct Active {
    pub(super) client: QuestionsClient,
    pub(super) team_id: String,
    pub(super) path: PathBuf,
    pub(super) epoch: [u8; 32],
    /// The trusted device of this Mac.
    pub(super) me: TrustedDevice,
    pub(super) queue: Queue,
}

/// Whose requests go through the team of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Queue {
    /// The questions team of the vault, through which this Mac asks.
    Shared,
    /// The own queue of this Mac on its own node (connect-requests-v1).
    Own,
    /// The questions team of the vault, while this Mac asks through its own queue: it only
    /// reads and answers here.
    Primary,
    /// The own queue of another Mac: it only reads and answers here.
    Mac,
}

/// Gives the Connect account of this Mac as its verified file has it now.
type AccountSource = Arc<dyn Fn() -> Option<Account> + Send + Sync>;

/// A reader of the requests of one more Mac beside the main session: a slow or missing Mac
/// holds up only its own reader.
struct Peer {
    shared: Arc<Shared>,
    /// The way to the Mac. Another one needs a new client.
    way: String,
}

/// This Mac in the team of a session, as the vault has it now.
struct Place {
    device_id: u64,
    me: TrustedDevice,
    devices: Vec<TrustedDevice>,
}

impl Place {
    /// The one device with the number `number` in `team`; `None` also when two have it.
    fn device(&self, team: &str, number: u64) -> Option<&TrustedDevice> {
        let mut found = self
            .devices
            .iter()
            .filter(|device| device.relay_devices.get(team) == Some(&number));
        found.next().filter(|_| found.next().is_none())
    }
}

/// The numbers of the requests that one reader shows begin with its number, so an answer goes
/// back to the reader that has the request. JavaScript and JSON keep these numbers exactly.
const READER_BITS: u32 = 40;
/// How often this Mac looks for the queues of the other Macs.
const PEERS_EVERY: Duration = Duration::from_secs(2);

/// A waiting run that this Mac asks through the relay.
struct Asked {
    run_id: u64,
    agent: String,
    qid: String,
    /// The key that sealed the card. It stays until the question ends.
    key: QuestionKey,
    digest: String,
    to: &'static str,
    expires_at: u64,
    card: Sealed,
    posted: bool,
    next_try: Instant,
    tries: usize,
    last_answer: u64,
    /// The reader applies an answer of this question now.
    applying: bool,
    /// The queue ended the run while the reader applied an answer.
    ended: Option<RunEnd>,
    /// The relay says that the question is settled or expired: nothing more to read.
    finished: bool,
    /// The answers of this question that took effect: by device UUID, the `time` of
    /// each, in order. A device's next answer must have a later `time`, so a replayed or
    /// reordered answer never applies twice.
    applied: BTreeMap<String, Vec<(u64, &'static str)>>,
}

impl Asked {
    /// The `time` of the last answer of `device` that took effect.
    fn last_time(&self, device: &str) -> Option<u64> {
        self.applied
            .get(device)
            .and_then(|times| times.last())
            .map(|(time, _)| *time)
    }
}

/// The last change of the environment of a credential through the relay: the newest
/// declaration event of the credential after it, and the answer `time` that made it.
#[derive(Debug, Clone, Copy)]
struct EnvironmentMark {
    event_id: u64,
    time: u64,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) active: Option<Active>,
    checked_at: Option<Instant>,
    asked: BTreeMap<u64, Asked>,
    local_only: BTreeMap<u64, String>,
    /// By credential: the last environment correction through the relay.
    environment: BTreeMap<u64, EnvironmentMark>,
    /// The relay answered `404` to the questions routes: no call before this time.
    unsupported_until: Option<Instant>,
    /// The Activity line of [`UNSUPPORTED`] was written for this team.
    unsupported_logged: Option<String>,
    /// The hosted relay ended the questions of this team for good (`410`): no call to it
    /// while the vault asks through it.
    ended: Option<(String, PathEnded)>,
}

pub(super) struct Shared {
    pub(super) queue: Arc<ApprovalQueue>,
    pub(super) vault: SharedVault,
    pub(super) gate: OwnerGate,
    pub(super) config: QuestionsConfig,
    pub(super) stop: AtomicBool,
    /// Counts the wakes of the poster and the changes of the open questions.
    wakes: Mutex<u64>,
    woken: Condvar,
    pub(super) state: Mutex<State>,
    /// Ends the long poll of the reader: a new question, a question that ended, a lock.
    poll: Mutex<Option<Arc<Cancel>>>,
    pub(super) view: Mutex<QuestionsView>,
    on_change: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// The questions of the other devices.
    remote: Mutex<Remote>,
    /// The feed of the agents of this Mac and its actions (relay-feed-v1).
    pub(super) feed: Mutex<FeedState>,
    /// Ends the long poll of the actions: a lock, a stop.
    pub(super) feed_poll: Mutex<Option<Arc<Cancel>>>,
    /// One feed goes to the relay at a time.
    pub(super) publishing: Mutex<()>,
    /// "Show agents on my other devices" at run time ([`QuestionsWorker::set_feed`]).
    pub(super) feed_on: AtomicBool,
    /// The feeds of the other Macs of the vault (`super::feed_reader`).
    pub(super) feed_reader: Mutex<FeedReader>,
    /// What the reader shows of them, apart from the view: the window reads it each frame
    /// without a copy of every feed.
    pub(super) other_macs: Mutex<OtherMacs>,
    /// The connect requests of the node and the handler of their answers
    /// (`super::connect`).
    pub(super) connects: Mutex<ConnectLane>,
    /// The number of this reader; the main session has 0.
    reader: u64,
    /// The number of the last reader that this session started.
    last_reader: AtomicU64,
    /// The readers of the other queues, by team. Only the main session has some.
    peers: Mutex<BTreeMap<String, Peer>>,
    account: Mutex<Option<AccountSource>>,
}

/// The questions waiter of the app. It stops when dropped.
pub struct QuestionsWorker {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for QuestionsWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuestionsWorker").finish_non_exhaustive()
    }
}

impl Shared {
    /// The state of a worker before its first step. No thread runs yet.
    fn new(
        queue: Arc<ApprovalQueue>,
        vault: SharedVault,
        gate: OwnerGate,
        config: QuestionsConfig,
    ) -> Self {
        Self {
            queue,
            vault,
            gate,
            config,
            stop: AtomicBool::new(false),
            wakes: Mutex::new(0),
            woken: Condvar::new(),
            state: Mutex::new(State::default()),
            poll: Mutex::new(None),
            view: Mutex::new(QuestionsView::default()),
            on_change: Mutex::new(None),
            remote: Mutex::new(Remote::default()),
            feed: Mutex::new(FeedState::default()),
            feed_poll: Mutex::new(None),
            publishing: Mutex::new(()),
            feed_on: AtomicBool::new(true),
            feed_reader: Mutex::new(FeedReader::default()),
            other_macs: Mutex::new(OtherMacs::default()),
            connects: Mutex::new(ConnectLane::default()),
            reader: 0,
            last_reader: AtomicU64::new(0),
            peers: Mutex::new(BTreeMap::new()),
            account: Mutex::new(None),
        }
    }
}

impl QuestionsWorker {
    /// Start the poster and the reader for the open vault in `vault` and the questions of
    /// `queue`. `gate` makes the proofs of the answers.
    pub fn start(
        queue: Arc<ApprovalQueue>,
        vault: SharedVault,
        gate: OwnerGate,
        config: QuestionsConfig,
    ) -> Self {
        let shared = Arc::new(Shared::new(queue, vault, gate, config));
        let mut threads = Vec::new();
        for (name, body) in [
            ("apassy-questions-post", poster as fn(&Shared)),
            ("apassy-questions-read", reader as fn(&Shared)),
            ("apassy-questions-list", lister as fn(&Shared)),
            (
                "apassy-access-requests",
                super::access_worker::run as fn(&Shared),
            ),
            (
                "apassy-credential-requests",
                super::credential_worker::run as fn(&Shared),
            ),
            (
                "apassy-declaration-requests",
                super::declaration_worker::run as fn(&Shared),
            ),
            ("apassy-feed-publish", feed_publisher as fn(&Shared)),
            ("apassy-feed-actions", feed_actions as fn(&Shared)),
            ("apassy-feed-read", feed_reading as fn(&Shared)),
            ("apassy-connect-cards", super::connect::run as fn(&Shared)),
            ("apassy-questions-peers", peers as fn(&Shared)),
        ] {
            let worker = Arc::clone(&shared);
            if let Ok(handle) = std::thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || body(&worker))
            {
                threads.push(handle);
            }
        }
        Self { shared, threads }
    }

    /// Look at the queue now: a run started to wait. The notification center calls it.
    pub fn wake(&self) {
        self.shared.wake();
    }

    /// A function that wakes the poster, for the notifier of the queue.
    pub fn waker(&self) -> impl Fn() + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            if let Some(shared) = shared.upgrade() {
                shared.wake();
            }
        }
    }

    /// A function that lists the open questions of the other devices for the notification
    /// center of the app (ALERT-01): `None` while this Mac has no questions session (the
    /// vault is locked, or the questions are off) or the relay has not answered a list in
    /// it yet. It reads the view only.
    pub fn remote_source(
        &self,
    ) -> impl Fn() -> Option<Vec<RemoteQuestion>> + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            let view = shared.upgrade()?.whole_view();
            (view.on && view.remote_listed).then_some(view.remote)
        }
    }

    /// [`Self::remote_source`] for the credential requests of the other Macs (ADR 0049):
    /// `None` without a questions session or a list.
    pub fn remote_credential_source(
        &self,
    ) -> impl Fn() -> Option<Vec<RemoteCredential>> + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            let view = shared.upgrade()?.whole_view();
            (view.on && view.remote_listed).then_some(view.remote_credentials)
        }
    }

    #[cfg(feature = "host")]
    pub(crate) fn remote_access_source(
        &self,
    ) -> impl Fn() -> Option<Vec<RemoteAccess>> + Send + Sync + 'static {
        let shared = Arc::downgrade(&self.shared);
        move || {
            let view = shared.upgrade()?.whole_view();
            (view.on && view.remote_listed).then_some(view.remote_access)
        }
    }

    #[cfg(feature = "host")]
    pub(crate) fn answer_source(&self) -> AnswerSource {
        AnswerSource(Arc::downgrade(&self.shared))
    }

    /// What it takes to answer the credential request `id` of another Mac from this Mac
    /// (ADR 0049). It reads the vault for a moment, with no network.
    pub fn credential_answering(&self, id: u64) -> Result<CredentialAnswering, AnswerError> {
        let holder = self.shared.holder(id);
        holder.credential_answering(&holder, id)
    }

    /// Run `on_change` when the view changes, so the window can repaint.
    pub fn set_on_change(&self, on_change: impl Fn() + Send + Sync + 'static) {
        *lock(&self.shared.on_change) = Some(Arc::new(on_change));
    }

    /// A copy of what the window shows.
    pub fn view(&self) -> QuestionsView {
        self.shared.whole_view()
    }

    /// Read the requests of the other Macs that serve their own queue (connect-requests-v1)
    /// with the account that `account` gives. Without it only the questions team of the vault
    /// counts. It is asked again for each check, so a device that left the account counts no
    /// more.
    pub fn set_account(&self, account: impl Fn() -> Option<Account> + Send + Sync + 'static) {
        *lock(&self.shared.account) = Some(Arc::new(account));
        self.shared.wake();
    }

    /// Drop the relay token and end the long poll now: the vault locked. The worker
    /// signs in again after the next unlock.
    pub fn forget(&self) {
        self.shared.forget();
    }

    /// "Show agents on my other devices" (relay-feed-v1 section 8): off removes the feed
    /// of this Mac from the relay (`DELETE /v1/feed`) and stops the actions; on publishes
    /// again. The publisher thread calls the relay, so the caller never waits. The feeds
    /// of the other Macs are read either way.
    pub fn set_feed(&self, on: bool) {
        let was = self.shared.feed_on.swap(on, Ordering::SeqCst);
        if was != on {
            if !on {
                self.shared.end_feed_poll();
            }
            self.shared.feed_switched(on);
        }
        self.shared.wake();
    }

    /// Whether "Show agents on my other devices" is on.
    pub fn feed_on(&self) -> bool {
        self.shared.feed_on.load(Ordering::SeqCst)
    }

    /// Run `f` with the vault session that read the feeds of the other Macs (`None`: no
    /// session) and the other Macs with their last feeds (relay-feed-v1 section 7.4, a Mac
    /// as a reader), by name. The window compares them with what it shows each frame,
    /// without a copy.
    pub fn with_other_macs<T>(&self, f: impl FnOnce(Option<[u8; 32]>, &[OtherMac]) -> T) -> T {
        let shown = lock(&self.shared.other_macs);
        let peers = self.shared.peer_macs(shown.epoch);
        if peers.is_empty() {
            return f(shown.epoch, &shown.macs);
        }
        // The queue of a Mac has its newest feed: it wins over a feed that the Mac left in the
        // questions team before.
        let mut macs: BTreeMap<String, OtherMac> = shown
            .macs
            .iter()
            .map(|mac| (mac.device.clone(), mac.clone()))
            .collect();
        macs.extend(peers.into_iter().map(|mac| (mac.device.clone(), mac)));
        let mut macs: Vec<_> = macs.into_values().collect();
        macs.sort_by(|a, b| (&a.name, &a.device).cmp(&(&b.name, &b.device)));
        f(shown.epoch, &macs)
    }

    /// What it takes to answer the remote question `id` of the view from this Mac: the
    /// relay client of the session, this Mac's trusted device, the question key, and the
    /// vault session. It reads the vault for a moment, with no network; the answer goes
    /// with [`RemoteAnswering::send`] on a thread of its own.
    pub fn answering(&self, id: u64) -> Result<RemoteAnswering, AnswerError> {
        let holder = self.shared.holder(id);
        holder.answering(&holder, id)
    }

    /// Ask the iPhones of the vault about the connect request `connect` of the node: the
    /// lane seals it as a connect card (card v2) and posts it while the questions are on
    /// and the vault is unlocked. Without them it stays on this Mac (the view says why
    /// in [`QuestionsView::connect_local_only`]). The same ID again is ignored. It never
    /// calls the relay on the caller's thread.
    pub fn post_connect(&self, connect: PendingConnectCard) -> Result<(), ConnectPostError> {
        lock(&self.shared.connects).post(connect)?;
        self.shared.wake();
        Ok(())
    }

    /// The connect request `id` ended on this Mac (allowed or denied with Touch ID, expired,
    /// or dropped by the node): the lane settles its question once, so the iPhones show
    /// "Allowed on <Mac>" or "Expired". An unknown ID, or one that an iPhone already
    /// decided, is ignored.
    pub fn end_connect(&self, id: &str, end: ConnectEnd) {
        lock(&self.shared.connects).end(id, end);
        self.shared.wake();
    }

    /// Run `handler` for each answer of an iPhone to a connect card that passed every
    /// check (contract section 12.7), once per connect request, on the lane's thread, with
    /// no lock of the worker held. It decides the connect request on the node and says
    /// whether it did ([`ConnectApplied`]); the lane then settles the question. The handler
    /// must check the [`ConnectAuthority`] in the step that decides, with the vault locked.
    pub fn set_on_connect_answer(
        &self,
        handler: impl Fn(&ConnectAnswer, &ConnectAuthority) -> ConnectApplied + Send + Sync + 'static,
    ) {
        lock(&self.shared.connects).handler = Some(Arc::new(handler));
    }

    /// Put a remote question in the view as the lister does, for a test of the window.
    #[cfg(test)]
    pub(crate) fn insert_remote_for_test(&self, question: OpenedQuestion) -> u64 {
        let id = {
            let mut remote = lock(&self.shared.remote);
            remote.next_id += 1;
            let id = remote.next_id;
            remote.open.insert(
                question.record.qid.clone(),
                RemoteQuestion {
                    id,
                    question,
                    sent: None,
                },
            );
            id
        };
        self.shared.publish_remote();
        id
    }

    /// Take a remote question out of the view as the lister does when it settles, for a
    /// test of the window.
    #[cfg(test)]
    pub(crate) fn remove_remote_for_test(&self, qid: &str) {
        lock(&self.shared.remote).open.remove(qid);
        self.shared.publish_remote();
    }

    /// Stop the threads and wait for them.
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.forget();
        self.shared.end_feed_poll();
        self.shared.wake();
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for QuestionsWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The parts of an open question that the reader needs, copied out of the state.
struct Reading {
    run_id: u64,
    agent: String,
    qid: String,
    key: QuestionKey,
    to: &'static str,
    expires_at: u64,
    last_answer: u64,
}

/// What became of one answer.
enum Verdict {
    /// It did not count, with the reason for Activity.
    Refused { device: String, reason: String },
    /// It took effect and ends the question.
    Settled {
        outcome: SettleOutcome,
        device: TrustedDevice,
        kind: &'static str,
    },
    /// It took effect and the question still waits (a correction).
    Corrected,
    /// The run no longer waits: an answer on this Mac or through the companion came
    /// first. The processing of the question ends.
    Ended,
}

impl Shared {
    fn wake(&self) {
        *lock(&self.wakes) += 1;
        self.woken.notify_all();
    }

    /// Sleep up to `wait` or until a wake. False when the worker stops.
    pub(super) fn sleep(&self, wait: Duration) -> bool {
        let wakes = lock(&self.wakes);
        let seen = *wakes;
        let _ = self
            .woken
            .wait_timeout_while(wakes, wait, |wakes| {
                *wakes == seen && !self.stop.load(Ordering::SeqCst)
            })
            .unwrap_or_else(PoisonError::into_inner);
        !self.stop.load(Ordering::SeqCst)
    }

    pub(super) fn changed(&self) {
        let on_change = lock(&self.on_change).clone();
        if let Some(on_change) = on_change {
            on_change();
        }
    }

    /// End the long poll of the reader, so it plans again.
    fn end_poll(&self) {
        if let Some(cancel) = lock(&self.poll).take() {
            cancel.close();
        }
        self.wake();
    }

    /// The vault locked or changed: drop the client, the token, and the open questions, and
    /// end the readers of the other queues.
    fn forget(&self) {
        self.close_peers();
        let active = {
            let mut state = lock(&self.state);
            state.asked.clear();
            state.local_only.clear();
            state.environment.clear();
            state.checked_at = None;
            state.active.take()
        };
        if let Some(active) = active {
            active.client.close();
        }
        self.end_poll();
        self.end_feed_poll();
        self.forget_remote();
        self.forget_feeds();
        let mut view = lock(&self.view);
        if view.on || !view.posted.is_empty() || !view.local_only.is_empty() {
            view.on = false;
            view.team_id = None;
            view.posted.clear();
            view.local_only.clear();
            drop(view);
            self.changed();
        }
    }

    /// The unlocked open vault, when it is the vault of `active`.
    pub(super) fn vault_of<'a>(
        guard: &'a mut MutexGuard<'_, Option<Vault>>,
        active: &Active,
    ) -> Option<&'a mut Vault> {
        guard.as_mut().filter(|vault| {
            !vault.is_locked() && vault.path() == active.path && vault.epoch() == active.epoch
        })
    }

    // ---- The poster. ----

    /// Find the session of the open vault: `None` when it is locked or has no membership
    /// with the purpose `questions`. Reads the vault only every [`MEMBERSHIP_EVERY`] or
    /// after a lock, an unlock, or another vault.
    fn session(&self) -> Option<Active> {
        let (path, epoch) = {
            let guard = lock(&self.vault);
            match guard.as_ref() {
                Some(vault) if !vault.is_locked() => (vault.path().to_path_buf(), vault.epoch()),
                _ => return None,
            }
        };
        {
            let state = lock(&self.state);
            if let Some(active) = &state.active
                && active.path == path
                && active.epoch == epoch
                && state
                    .checked_at
                    .is_some_and(|at| at.elapsed() < MEMBERSHIP_EVERY)
            {
                return Some(active.clone());
            }
        }
        // The row of this Mac is written only when the owner turns the questions on
        // (`EnableRelayQuestions`); the waiter never writes one. A Mac without a live row
        // asks nothing through the relay, and a Mac whose key is in a removed row says so.
        let found = {
            let mut guard = lock(&self.vault);
            let vault = guard
                .as_mut()
                .filter(|vault| !vault.is_locked() && vault.path() == path)?;
            match questions_membership(vault).ok()? {
                None => Err(None),
                Some(membership) => match this_device(vault, &membership).ok()? {
                    Some(me) => {
                        if vault.question_key().ok()?.is_none() {
                            vault.ensure_question_key().ok()?;
                        }
                        let own = membership
                            .purposes
                            .contains(&MembershipPurpose::RequestsMac);
                        Ok((membership, me, if own { Queue::Own } else { Queue::Shared }))
                    }
                    None if this_device_removed(vault, &membership).unwrap_or(false) => {
                        Err(Some(REMOVED))
                    }
                    None => Err(Some(NOT_REGISTERED)),
                },
            }
        };
        let (membership, me, queue) = match found {
            Ok(found) => found,
            Err(problem) => {
                self.stand_down(problem);
                return None;
            }
        };
        let ended = lock(&self.state)
            .ended
            .as_ref()
            .filter(|(team, _)| *team == membership.team_id)
            .map(|(_, why)| *why);
        if let Some(why) = ended {
            // The hosted relay ended this path: nothing goes to it, and the questions
            // wait on this Mac. Another team (a move) asks again.
            if lock(&self.state).active.is_some() {
                self.forget();
            }
            let mut view = lock(&self.view);
            if view.ended != Some(why) {
                view.ended = Some(why);
                view.problem = Some(ended_text(why));
                drop(view);
                self.changed();
            }
            return None;
        }
        let mut state = lock(&self.state);
        state.checked_at = Some(Instant::now());
        if let Some(active) = &mut state.active
            && active.path == path
            && active.epoch == epoch
            && active.team_id == membership.team_id
        {
            active.me = me;
            return Some(active.clone());
        }
        drop(state);
        let client = QuestionsClient::from_membership(&membership).ok()?;
        let active = Active {
            client,
            team_id: membership.team_id.clone(),
            path,
            epoch,
            me,
            queue,
        };
        let (old, asked) = {
            let mut state = lock(&self.state);
            state.local_only.clear();
            (
                state.active.replace(active.clone()),
                std::mem::take(&mut state.asked),
            )
        };
        if let Some(old) = old {
            self.leave_team(old, &active, asked);
        }
        let mut view = lock(&self.view);
        view.on = true;
        view.team_id = Some(active.team_id.clone());
        view.posted.clear();
        view.local_only.clear();
        view.problem = None;
        view.removed = false;
        view.unsupported = false;
        view.ended = None;
        drop(view);
        self.changed();
        Some(active)
    }

    /// The questions of this vault session go through the team of `new` now, and not through
    /// `old`. The posted cards of the old team settle, so another device does not show each
    /// question twice. The Mac of the old team can be away: a thread of its own does the calls.
    fn leave_team(&self, old: Active, new: &Active, asked: BTreeMap<u64, Asked>) {
        let settles: Vec<(String, Sealed)> = asked
            .into_values()
            .filter(|asked| asked.posted && old.epoch == new.epoch && old.path == new.path)
            .filter_map(|asked| {
                let sealed = Self::sealed_settle(
                    &old,
                    &asked,
                    SettleOutcome::Invalidated,
                    None,
                    None,
                    None,
                )?;
                Some((asked.qid, sealed))
            })
            .collect();
        if settles.is_empty() {
            old.client.close();
            return;
        }
        let client = old.client.clone();
        let started = std::thread::Builder::new()
            .name("apassy-questions-leave".to_owned())
            .spawn(move || {
                for (qid, sealed) in settles {
                    let _ = old.client.settle(&qid, &sealed);
                }
                old.client.close();
            });
        if started.is_err() {
            client.close();
        }
    }

    /// The vault has a questions membership but this Mac may not ask through it: it was
    /// removed, or it has no row. The session goes, and the view says why.
    /// `None`: the questions are off for the vault.
    fn stand_down(&self, problem: Option<&str>) {
        let active = lock(&self.state).active.clone();
        if let Some(active) = active {
            // The feed of this Mac leaves the relay with the questions (relay-feed-v1
            // section 10.5).
            self.feed_stand_down(&active);
            self.forget();
        }
        let mut view = lock(&self.view);
        let removed = problem == Some(REMOVED);
        let known = [Some(REMOVED), Some(NOT_REGISTERED)].contains(&view.problem.as_deref());
        let problem = match problem {
            Some(problem) => Some(problem.to_owned()),
            // Off: a problem of this kind goes; another one (of the relay) stays.
            None if known => None,
            None => view.problem.clone(),
        };
        if view.problem != problem || view.removed != removed {
            view.problem = problem;
            view.removed = removed;
            drop(view);
            self.changed();
        }
    }

    /// One step of the poster.
    fn post_step(&self) {
        // The waiting runs first, then the ends: a run that ends between the two calls
        // is in both, and its end wins.
        let pending = self.queue.pending_with_age();
        let ended = self.queue.take_ended();
        let Some(active) = self.session() else {
            if lock(&self.state).active.is_some() {
                self.forget();
            }
            return;
        };
        let ended_ids: Vec<u64> = ended.iter().map(|end| end.id).collect();
        let pending: Vec<(PendingRun, Duration)> = pending
            .into_iter()
            .filter(|(run, _)| !ended_ids.contains(&run.id))
            .collect();
        // Questions that ended on this Mac: settle them on the relay.
        for end in ended {
            let asked = {
                let mut state = lock(&self.state);
                state.local_only.remove(&end.id);
                match state.asked.get_mut(&end.id) {
                    Some(asked) if asked.applying => {
                        asked.ended = Some(end);
                        None
                    }
                    Some(_) => state.asked.remove(&end.id),
                    None => None,
                }
            };
            if let Some(asked) = asked {
                self.end_poll();
                if asked.posted {
                    self.settle_local(&active, &asked, end);
                }
            }
        }
        // A question that left the queue without an end that this worker saw.
        let gone: Vec<Asked> = {
            let mut state = lock(&self.state);
            let ids: Vec<u64> = state
                .asked
                .iter()
                .filter(|(id, asked)| {
                    !asked.applying && !pending.iter().any(|(run, _)| run.id == **id)
                })
                .map(|(id, _)| *id)
                .collect();
            state
                .local_only
                .retain(|id, _| pending.iter().any(|(run, _)| run.id == *id));
            ids.iter().filter_map(|id| state.asked.remove(id)).collect()
        };
        for asked in gone {
            self.end_poll();
            if asked.posted {
                self.settle(&active, &asked, SettleOutcome::Invalidated, None, None);
            }
        }
        for (run, age) in pending {
            enum Next {
                Ask,
                Retry,
                Replace,
                Nothing,
            }
            let next = {
                let state = lock(&self.state);
                if state.local_only.contains_key(&run.id) {
                    Next::Nothing
                } else {
                    match state.asked.get(&run.id) {
                        None => Next::Ask,
                        Some(asked) if asked.applying => Next::Nothing,
                        Some(asked)
                            if asked.posted && asked.digest != question_digest_v2_hex(&run) =>
                        {
                            Next::Replace
                        }
                        Some(asked) if !asked.posted && Instant::now() >= asked.next_try => {
                            Next::Retry
                        }
                        Some(_) => Next::Nothing,
                    }
                }
            };
            match next {
                Next::Nothing => {}
                // The run ended after the snapshot above, here or with an answer that the
                // reader took. It must not go out; the next step settles what is posted.
                _ if !self.still_waits(run.id) => {}
                Next::Ask => self.ask(&active, &run, age, None),
                Next::Retry => self.post(&active, run.id),
                Next::Replace => {
                    let old = lock(&self.state).asked.remove(&run.id);
                    if let Some(old) = old {
                        self.ask(&active, &run, age, Some(old));
                    }
                }
            }
        }
        self.publish();
    }

    fn still_waits(&self, run_id: u64) -> bool {
        self.queue.pending().iter().any(|run| run.id == run_id)
    }

    /// Copy the open questions to the view.
    fn publish(&self) {
        let (posted, local_only) = {
            let state = lock(&self.state);
            (
                state
                    .asked
                    .iter()
                    .filter(|(_, asked)| asked.posted)
                    .map(|(id, asked)| (*id, asked.qid.clone()))
                    .collect::<BTreeMap<_, _>>(),
                state.local_only.clone(),
            )
        };
        let mut view = lock(&self.view);
        if view.posted != posted || view.local_only != local_only {
            view.posted = posted;
            view.local_only = local_only;
            drop(view);
            self.changed();
        }
    }

    /// Keep `run` on this Mac only, with `why` in Activity and on the card.
    fn keep_local(&self, active: &Active, run: &PendingRun, why: &str) {
        lock(&self.state).local_only.insert(run.id, why.to_owned());
        self.activity(active, &run.agent, why);
    }

    /// Ask `run` through the relay (section 12.1): build and seal its card, then post it.
    /// `replaces` is the question of the same run with another digest: it settles as
    /// `replaced`, and the new one keeps the rest of its expiry.
    fn ask(&self, active: &Active, run: &PendingRun, age: Duration, replaces: Option<Asked>) {
        let now = unix_now();
        let expires_at = match &replaces {
            Some(old) => old.expires_at,
            None => now
                .saturating_sub(age.as_secs())
                .saturating_add(self.config.question_wait.as_secs()),
        };
        // The relay takes an expiry in (now + 10, now + 600].
        if expires_at <= now + 10 {
            lock(&self.state).local_only.insert(
                run.id,
                "The question ends too soon for your other devices.".to_owned(),
            );
            return;
        }
        let (key, team_item) = {
            let mut guard = lock(&self.vault);
            let Some(vault) = Self::vault_of(&mut guard, active) else {
                return;
            };
            let key = vault.question_key().ok().flatten();
            let team_item = run
                .question
                .item_ids
                .iter()
                .any(|item| vault.item_home(*item).is_ok_and(|home| home.is_some()));
            (key, team_item)
        };
        let Some(key) = key else {
            return;
        };
        // Until shared vaults give the approvers the key (integrator decision 1), a
        // production question about a team item stays on this Mac.
        if team_item && run.question.production {
            self.keep_local(active, run, TEAM_PRODUCTION);
            return;
        }
        // A relay without the questions routes: the question stays here until the wait
        // after the `404` ends.
        if self.unsupported_now() {
            lock(&self.state)
                .local_only
                .insert(run.id, UNSUPPORTED.to_owned());
            return;
        }
        let Some(qid) = new_qid() else {
            return;
        };
        let card = Card::from_run(&qid, &active.me.uuid, &active.me.name, now, run);
        let plaintext = match card.to_plaintext() {
            Ok(plaintext) => plaintext,
            Err(CardError::TooLong | CardError::Unreadable) => {
                self.keep_local(
                    active,
                    run,
                    concat!(
                        "This question is too long for your other devices. Answer it on this ",
                        crate::computer!(),
                        "."
                    ),
                );
                return;
            }
        };
        let to = TO_MEMBER;
        let aad = card_aad(&active.team_id, &qid, &key.key_id(), to, expires_at);
        let Some(sealed) = Sealed::new(&key, &aad, &plaintext) else {
            return;
        };
        if let Some(old) = &replaces {
            self.settle(active, old, SettleOutcome::Replaced, None, Some(&qid));
        }
        lock(&self.state).asked.insert(
            run.id,
            Asked {
                run_id: run.id,
                agent: run.agent.clone(),
                qid,
                key,
                digest: card.digest,
                to,
                expires_at,
                card: sealed,
                posted: false,
                next_try: Instant::now(),
                tries: 0,
                last_answer: 0,
                applying: false,
                ended: None,
                finished: false,
                applied: BTreeMap::new(),
            },
        );
        self.post(active, run.id);
    }

    /// Post the card of the question of `run_id`, or plan the next try.
    fn post(&self, active: &Active, run_id: u64) {
        let Some((qid, expires_at, card, to, agent)) =
            lock(&self.state).asked.get(&run_id).map(|asked| {
                (
                    asked.qid.clone(),
                    asked.expires_at,
                    asked.card.clone(),
                    asked.to,
                    asked.agent.clone(),
                )
            })
        else {
            return;
        };
        let result = active.client.post_question(&qid, to, expires_at, &card);
        // A retry of a post that landed gets `409 conflict`: the question is posted.
        let posted = match &result {
            Ok(_) => true,
            Err(error) => error.code() == Some("conflict"),
        };
        let mut state = lock(&self.state);
        let Some(asked) = state.asked.get_mut(&run_id) else {
            return;
        };
        if posted {
            asked.posted = true;
            state.unsupported_until = None;
            drop(state);
            {
                let mut view = lock(&self.view);
                view.problem = None;
                view.unsupported = false;
            }
            self.end_poll();
            return;
        }
        let Err(error) = result else {
            return;
        };
        if error.status() == Some(404) {
            state.asked.remove(&run_id);
            state.local_only.insert(run_id, UNSUPPORTED.to_owned());
            drop(state);
            self.mark_unsupported(active, &agent);
            return;
        }
        if let Some(why) = error.path_ended() {
            state.asked.remove(&run_id);
            drop(state);
            self.mark_ended(active, &agent, why);
            return;
        }
        if error.can_pass() {
            let wait = RETRY_WAITS[asked.tries.min(RETRY_WAITS.len() - 1)];
            asked.tries += 1;
            asked.next_try = Instant::now() + Duration::from_secs(wait);
            drop(state);
            lock(&self.view).problem = Some(
                concat!(
                    "The relay does not answer. Questions wait on this ",
                    crate::computer!(),
                    "."
                )
                .to_owned(),
            );
            return;
        }
        state.asked.remove(&run_id);
        let why = match error.code() {
            // The relay counts the open questions of the team, of this Mac, and of the
            // member, and the questions of the last hour; its message names the limit.
            Some("too_many_questions") => {
                concat!(
                    "The relay has too many open questions of this ",
                    crate::computer!(),
                    " or this vault. Answer it on this ",
                    crate::computer!(),
                    "."
                )
            }
            Some("payload_too_large") => {
                concat!(
                    "This question is too long for your other devices. Answer it on this ",
                    crate::computer!(),
                    "."
                )
            }
            _ if matches!(error, QuestionsError::Removed) => {
                concat!(
                    "The relay refused this ",
                    crate::computer!(),
                    ". Answer the question on this ",
                    crate::computer!(),
                    "."
                )
            }
            _ => concat!(
                "The relay did not take this question. Answer it on this ",
                crate::computer!(),
                "."
            ),
        };
        state.local_only.insert(run_id, why.to_owned());
        drop(state);
        self.activity(active, &agent, why);
    }

    /// Whether the loops wait after a `404` of the questions routes.
    fn unsupported_now(&self) -> bool {
        lock(&self.state)
            .unsupported_until
            .is_some_and(|until| Instant::now() < until)
    }

    /// The relay answered `404` to `POST` or `GET /v1/questions`: it predates the
    /// questions. The loops wait [`UNSUPPORTED_WAIT`], Settings says so, and Activity says
    /// it once for the team.
    fn mark_unsupported(&self, active: &Active, agent: &str) {
        let first = {
            let mut state = lock(&self.state);
            state.unsupported_until = Some(Instant::now() + UNSUPPORTED_WAIT);
            let first = state.unsupported_logged.as_deref() != Some(active.team_id.as_str());
            state.unsupported_logged = Some(active.team_id.clone());
            first
        };
        {
            let mut view = lock(&self.view);
            view.unsupported = true;
            view.problem = Some(UNSUPPORTED.to_owned());
        }
        if first {
            self.activity(active, agent, UNSUPPORTED);
        }
        self.changed();
    }

    /// The hosted relay answered `410 free_connect_ended` or `410 hosted_retired`: the
    /// path of this team ended for good. The session goes (no call is in a loop after
    /// it), the questions stay on this Mac, Settings shows [`ended_text`], and Activity
    /// says it once. The vault keeps its membership: nothing local is lost, and a move
    /// to the node or to Connect starts from it.
    pub(super) fn mark_ended(&self, active: &Active, agent: &str, why: PathEnded) {
        let first = {
            let mut state = lock(&self.state);
            let first = state
                .ended
                .as_ref()
                .is_none_or(|(team, _)| *team != active.team_id);
            state.ended = Some((active.team_id.clone(), why));
            first
        };
        {
            let mut view = lock(&self.view);
            view.ended = Some(why);
            view.problem = Some(ended_text(why));
        }
        if first {
            self.activity(active, agent, &ended_text(why));
        }
        self.forget();
        self.changed();
    }

    /// Settle a question that ended on this Mac with `end`.
    fn settle_local(&self, active: &Active, asked: &Asked, end: RunEnd) {
        let outcome = match end.outcome {
            ApprovalOutcome::Approved
            | ApprovalOutcome::ApprovedAndRemembered
            | ApprovalOutcome::ApprovedAndGranted => SettleOutcome::Approved,
            ApprovalOutcome::Denied => SettleOutcome::Denied,
            ApprovalOutcome::TimedOut => SettleOutcome::TimedOut,
            ApprovalOutcome::Invalidated => SettleOutcome::Invalidated,
        };
        let by = match outcome {
            SettleOutcome::Approved | SettleOutcome::Denied => {
                let kind = if end.method == Some(CheckMethod::Companion) {
                    "iphone"
                } else {
                    "mac"
                };
                Some((&active.me, kind))
            }
            _ => None,
        };
        self.settle(active, asked, outcome, by, None);
    }

    /// Post the settle of `asked`, best effort.
    fn settle(
        &self,
        active: &Active,
        asked: &Asked,
        outcome: SettleOutcome,
        by: Option<(&TrustedDevice, &str)>,
        replaced_by: Option<&str>,
    ) {
        self.settle_with(active, asked, outcome, by, None, replaced_by);
    }

    fn settle_with(
        &self,
        active: &Active,
        asked: &Asked,
        outcome: SettleOutcome,
        by: Option<(&TrustedDevice, &str)>,
        kind: Option<&str>,
        replaced_by: Option<&str>,
    ) {
        if let Some(sealed) = Self::sealed_settle(active, asked, outcome, by, kind, replaced_by) {
            let _ = active.client.settle(&asked.qid, &sealed);
        }
    }

    fn sealed_settle(
        active: &Active,
        asked: &Asked,
        outcome: SettleOutcome,
        by: Option<(&TrustedDevice, &str)>,
        kind: Option<&str>,
        replaced_by: Option<&str>,
    ) -> Option<Sealed> {
        let body = SettleBody {
            v: VERSION,
            qid: asked.qid.clone(),
            outcome: outcome.as_str().to_owned(),
            answered_by: by.map(|(device, _)| device.uuid.clone()),
            device_name: by.map(|(device, _)| device.name.clone()),
            device_kind: by.map(|(_, kind)| kind.to_owned()),
            kind: kind.map(str::to_owned),
            at: unix_now(),
            replaced_by: replaced_by.map(str::to_owned),
        };
        let plaintext = body.to_plaintext()?;
        let aad = settle_aad(&active.team_id, &asked.qid, &asked.key.key_id());
        Sealed::new(&asked.key, &aad, &plaintext)
    }

    /// An Activity line without values: the agent and the reason.
    fn activity(&self, active: &Active, agent: &str, reason: &str) {
        let mut guard = lock(&self.vault);
        if let Some(vault) = Self::vault_of(&mut guard, active) {
            let _ = vault.record_activity(&NewActivity {
                agent_id: None,
                agent_name: agent.to_owned(),
                item_id: None,
                operation: ACTIVITY_OPERATION.to_owned(),
                decision: ActivityDecision::Error,
                reason: reason.to_owned(),
            });
        }
    }

    // ---- The reader. ----

    /// The open questions on the relay, and the session.
    fn readings(&self) -> Option<(Active, Vec<Reading>)> {
        let state = lock(&self.state);
        let active = state.active.clone()?;
        let readings = state
            .asked
            .values()
            .filter(|asked| asked.posted && !asked.applying && !asked.finished)
            .map(|asked| Reading {
                run_id: asked.run_id,
                agent: asked.agent.clone(),
                qid: asked.qid.clone(),
                key: asked.key.clone(),
                to: asked.to,
                expires_at: asked.expires_at,
                last_answer: asked.last_answer,
            })
            .collect();
        Some((active, readings))
    }

    /// One step of the reader.
    fn read_step(&self) {
        let Some((active, readings)) = self.readings() else {
            self.sleep(Duration::from_secs(1));
            return;
        };
        match readings.as_slice() {
            [] => {
                self.sleep(Duration::from_secs(1));
            }
            [one] => {
                let cancel = Arc::new(Cancel::default());
                *lock(&self.poll) = Some(Arc::clone(&cancel));
                let left = one.expires_at.saturating_sub(unix_now()).max(1);
                let wait = Duration::from_secs(left).min(super::client::MAX_WAIT);
                let result =
                    active
                        .client
                        .answers_with(&one.qid, one.last_answer, wait, Some(&cancel));
                {
                    let mut poll = lock(&self.poll);
                    if poll.as_ref().is_some_and(|held| Arc::ptr_eq(held, &cancel)) {
                        *poll = None;
                    }
                }
                // A poll that the poster ended: plan again at once.
                if result.is_err() && cancel.is_closed() {
                    return;
                }
                self.take_answers(&active, one, result);
            }
            many => {
                for reading in many {
                    let result =
                        active
                            .client
                            .answers(&reading.qid, reading.last_answer, Duration::ZERO);
                    self.take_answers(&active, reading, result);
                }
                self.sleep(self.config.short_poll_every);
            }
        }
    }

    fn take_answers(
        &self,
        active: &Active,
        reading: &Reading,
        result: Result<super::client::AnswerList, QuestionsError>,
    ) {
        let list = match result {
            Ok(list) => list,
            // The relay forgot the question (it ended long ago): an end, not a failure.
            Err(error) if error.status() == Some(404) => {
                let mut state = lock(&self.state);
                if let Some(asked) = state.asked.get_mut(&reading.run_id)
                    && asked.qid == reading.qid
                {
                    asked.finished = true;
                }
                return;
            }
            Err(error) if error.path_ended().is_some() => {
                if let Some(why) = error.path_ended() {
                    self.mark_ended(active, &reading.agent, why);
                }
                return;
            }
            Err(error) => {
                if !matches!(error, QuestionsError::Closed) && !self.stop.load(Ordering::SeqCst) {
                    self.sleep(Duration::from_secs(2));
                }
                return;
            }
        };
        let mut answers = list.answers;
        answers.sort_by_key(|answer| answer.id);
        for answer in answers
            .iter()
            .filter(|answer| answer.id > reading.last_answer)
        {
            {
                let mut state = lock(&self.state);
                match state.asked.get_mut(&reading.run_id) {
                    Some(asked) if asked.qid == reading.qid => {
                        asked.last_answer = answer.id;
                        asked.applying = true;
                    }
                    _ => return,
                }
            }
            let verdict = self.judge(active, reading, answer);
            if self.after_verdict(active, reading, verdict) {
                return;
            }
        }
        if list.state != "open" {
            // Expired or settled on the relay: nothing more to read.
            let mut state = lock(&self.state);
            if let Some(asked) = state.asked.get_mut(&reading.run_id)
                && asked.qid == reading.qid
            {
                asked.finished = true;
            }
        }
    }

    /// Act on a verdict. True when the question ended.
    fn after_verdict(&self, active: &Active, reading: &Reading, verdict: Verdict) -> bool {
        match verdict {
            Verdict::Refused { device, reason } => {
                self.done_applying(reading);
                self.activity(
                    active,
                    &reading.agent,
                    &format!("An answer from {device} did not count: {reason}."),
                );
                let mut view = lock(&self.view);
                push_line(
                    &mut view.refused,
                    RemoteRefused {
                        run_id: reading.run_id,
                        device,
                        reason,
                        at: unix_now(),
                    },
                );
                drop(view);
                self.changed();
                false
            }
            Verdict::Corrected => {
                self.done_applying(reading);
                false
            }
            Verdict::Settled {
                outcome,
                device,
                kind,
            } => {
                let asked = lock(&self.state).asked.remove(&reading.run_id);
                if let Some(asked) = asked {
                    self.settle_with(
                        active,
                        &asked,
                        outcome,
                        Some((&device, device.kind.as_str())),
                        Some(kind),
                        None,
                    );
                }
                let mut view = lock(&self.view);
                push_line(
                    &mut view.answered,
                    RemoteAnswered {
                        run_id: reading.run_id,
                        agent: reading.agent.clone(),
                        device_name: device.name.clone(),
                        device_kind: device.kind,
                        kind: kind.to_owned(),
                        at: unix_now(),
                    },
                );
                view.posted.remove(&reading.run_id);
                view.last_answer = Some((active.team_id.clone(), unix_now()));
                drop(view);
                self.changed();
                true
            }
            Verdict::Ended => {
                // The queue ended the run another way. Settle with that end when the
                // poster gave it; else the poster settles when it sees it.
                let ended = {
                    let mut state = lock(&self.state);
                    match state.asked.get_mut(&reading.run_id) {
                        Some(asked) if asked.ended.is_some() => {
                            let end = asked.ended;
                            state.asked.remove(&reading.run_id).zip(end)
                        }
                        Some(asked) => {
                            asked.applying = false;
                            None
                        }
                        None => None,
                    }
                };
                if let Some((asked, end)) = ended {
                    self.settle_local(active, &asked, end);
                }
                true
            }
        }
    }

    /// The reader is done with an answer that did not end the question. When the queue
    /// ended the run meanwhile, settle it with that end.
    fn done_applying(&self, reading: &Reading) {
        let ended = {
            let mut state = lock(&self.state);
            match state.asked.get_mut(&reading.run_id) {
                Some(asked) => {
                    asked.applying = false;
                    if asked.ended.is_some() {
                        let end = asked.ended;
                        state.asked.remove(&reading.run_id).zip(end)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        if let Some((asked, end)) = ended {
            let active = lock(&self.state).active.clone();
            if let Some(active) = active {
                self.settle_local(&active, &asked, end);
            }
        }
    }

    /// Check one answer (section 12.3) and apply it when it passes.
    fn judge(&self, active: &Active, reading: &Reading, record: &AnswerRecord) -> Verdict {
        let unknown = format!("device {}", record.device_id);
        let refuse = |device: &str, reason: &str| Verdict::Refused {
            device: device.to_owned(),
            reason: reason.to_owned(),
        };
        // 1. It opens with the key of the question and the stamped device number.
        let aad = answer_aad(
            &active.team_id,
            &reading.qid,
            &reading.key.key_id(),
            record.device_id,
        );
        let Some(plaintext) = record.sealed().open(&reading.key, &aad) else {
            return refuse(&unknown, "it could not be read");
        };
        // 2. The fields of its kind, `v` 1, and this `qid`.
        let parsed = AnswerBody::parse(&plaintext).and_then(|body| {
            let choice = Choice::from_body(&body)?;
            let signature = decode_b64u(&body.signature)?;
            (body.qid == reading.qid).then_some((body, choice, signature))
        });
        let Some((body, choice, signature)) = parsed else {
            return refuse(&unknown, "it has a bad form");
        };
        // 3. A live trusted device with the stamped number; the run as it waits now.
        let (device, run) = {
            let mut guard = lock(&self.vault);
            let Some(vault) = Self::vault_of(&mut guard, active) else {
                return Verdict::Ended;
            };
            let device = vault.answering_device(&body.by).ok().flatten();
            let run = self
                .queue
                .pending()
                .into_iter()
                .find(|run| run.id == reading.run_id);
            (device, run)
        };
        let Some(run) = run else {
            return Verdict::Ended;
        };
        // An Apple Watch answers access requests only (ADR 0039 §3): for a run question
        // it is no device of this vault, whatever it answers.
        let Some(device) = device.filter(|device| {
            device.kind != TrustedDeviceKind::Watch
                && match device.relay_devices.get(&active.team_id) {
                    Some(id) => *id == record.device_id,
                    // In the own queue every device has a number (`answering_in`).
                    None => active.queue != Queue::Own,
                }
        }) else {
            return refuse(&unknown, "the device is not a device of this vault");
        };
        let name = device.name.clone();
        // 4. The question offers it, with matching fields.
        if !choice.valid_for(&run.question) {
            return refuse(&name, "the question does not offer this answer");
        }
        // 5. The digest of the run as it waits now.
        if body.digest != question_digest_v2_hex(&run) {
            return refuse(&name, "the request changed");
        }
        // 6. A team production question counts an approval of an approver only.
        let approving = matches!(
            choice,
            Choice::Approve
                | Choice::ApproveAsDevelopment
                | Choice::ApproveAsProduction
                | Choice::ApproveOnce
                | Choice::ApproveInProject { .. }
                | Choice::AllowProduction { .. }
        );
        if reading.to == TO_APPROVERS
            && approving
            && !matches!(record.role.as_str(), "owner" | "manager")
        {
            return refuse(&name, "an owner or a manager of the team must answer");
        }
        // 7. The owner check, or the signature of a stricter answer.
        let proof = if choice.needs_owner_check() {
            let Some(action) = super::answer::local_action(&run, &choice) else {
                return refuse(&name, "the question does not offer this answer");
            };
            let correction_of =
                matches!(choice, Choice::CorrectEnvironment { .. }).then(|| Box::new(run.clone()));
            let check = if matches!(
                choice,
                Choice::Approve | Choice::ApproveAsDevelopment | Choice::ApproveAsProduction
            ) {
                OwnerCheck::RemoteChoice {
                    device_uuid: body.by.clone(),
                    team_id: active.team_id.clone(),
                    qid: reading.qid.clone(),
                    time: body.time,
                    signature,
                    run: Box::new(run.clone()),
                    choice: choice.clone(),
                }
            } else {
                OwnerCheck::Remote {
                    device_uuid: body.by.clone(),
                    team_id: active.team_id.clone(),
                    qid: reading.qid.clone(),
                    time: body.time,
                    signature,
                    correction_of,
                }
            };
            match self.gate.authorize(action, check) {
                Ok(proof) => Some(proof),
                Err(error) => return refuse(&name, remote_reason(&error)),
            }
        } else {
            if let Err(error) = verify_remote_answer(
                &device,
                &active.team_id,
                &reading.qid,
                &choice,
                &body.digest,
                body.time,
                &signature,
                unix_now(),
            ) {
                return refuse(&name, remote_reason(&error));
            }
            None
        };
        // A replayed or reordered answer: the answers of one device to one question take
        // effect in the order of their signed `time`, each once.
        let last = lock(&self.state)
            .asked
            .get(&reading.run_id)
            .filter(|asked| asked.qid == reading.qid)
            .and_then(|asked| asked.last_time(&body.by));
        if last.is_some_and(|last| body.time <= last) {
            return refuse(
                &name,
                "it is not newer than an answer of this device that counted",
            );
        }
        // 8. The queue takes it.
        let kind = choice.kind();
        // The decision log and the uses name the device that answered (schema 27).
        self.queue
            .note_answer_device(run.id, &answered_on_label(&device));
        let verdict = self.apply(active, &run, choice, proof, device, body.time);
        self.queue.forget_answer_device(run.id);
        if matches!(verdict, Verdict::Settled { .. } | Verdict::Corrected) {
            let mut state = lock(&self.state);
            if let Some(asked) = state
                .asked
                .get_mut(&reading.run_id)
                .filter(|asked| asked.qid == reading.qid)
            {
                asked
                    .applied
                    .entry(body.by.clone())
                    .or_default()
                    .push((body.time, kind));
            }
        }
        verdict
    }

    /// Apply a checked answer. The device is checked once more, and the vault stays locked
    /// from that check until the queue took the answer (the lock order: vault, then queue):
    /// an Off or a removal comes before it and refuses it, or after it. This is so for a
    /// Deny too.
    fn apply(
        &self,
        active: &Active,
        run: &PendingRun,
        choice: Choice,
        proof: Option<crate::broker::approvals::OwnerProof>,
        device: TrustedDevice,
        time: u64,
    ) -> Verdict {
        let name = device.name.clone();
        let kind = choice.kind();
        let settled = |outcome| Verdict::Settled {
            outcome,
            device: device.clone(),
            kind,
        };
        // The state lock is never held while the vault is taken.
        let mark = match &choice {
            Choice::CorrectEnvironment { item_id, .. } => {
                lock(&self.state).environment.get(item_id).copied()
            }
            _ => None,
        };
        let mut guard = lock(&self.vault);
        let Some(vault) = Self::vault_of(&mut guard, active) else {
            return Verdict::Ended;
        };
        if !still_answers(vault, &active.team_id, &device) {
            return Verdict::Refused {
                device: name,
                reason: NO_LONGER_ANSWERS.to_owned(),
            };
        }
        match choice {
            Choice::ApproveAsDevelopment | Choice::ApproveAsProduction => {
                let environment = if matches!(choice, Choice::ApproveAsDevelopment) {
                    Environment::Development
                } else {
                    Environment::Production
                };
                let Some(item) = run.question.items.iter().find(|item| item.unconfirmed) else {
                    return Verdict::Ended;
                };
                let Some(proof) = proof else {
                    return Verdict::Ended;
                };
                // Same exact-run, item, epoch and deadline guard as the Mac buttons.
                // The broker persists only after checking the original authorization baseline.
                if self
                    .queue
                    .classify_and_approve(run, environment, item.item_id, proof)
                {
                    settled(SettleOutcome::Approved)
                } else {
                    Verdict::Ended
                }
            }
            Choice::DenyWithComment { ref comment } => {
                if self.queue.deny_with_comment(run.id, comment) {
                    settled(SettleOutcome::Denied)
                } else {
                    Verdict::Ended
                }
            }
            Choice::Approve
            | Choice::ApproveOnce
            | Choice::ApproveInProject { .. }
            | Choice::AllowProduction { .. } => {
                let Some(proof) = proof else {
                    return Verdict::Refused {
                        device: name,
                        reason: "the owner check did not pass".to_owned(),
                    };
                };
                match self.queue.approve(proof) {
                    Ok(()) => settled(SettleOutcome::Approved),
                    Err(ApprovalRefusal::NotWaiting | ApprovalRefusal::Changed) => Verdict::Ended,
                    Err(refusal) => Verdict::Refused {
                        device: name,
                        reason: refusal.message().trim_end_matches('.').to_owned(),
                    },
                }
            }
            Choice::Deny => {
                if self.queue.deny(run.id) {
                    settled(SettleOutcome::Denied)
                } else {
                    Verdict::Ended
                }
            }
            Choice::NeverForAgent | Choice::AlwaysAskForAgent | Choice::Disconnect => {
                let stricter = match choice {
                    Choice::NeverForAgent => StricterAnswer::NeverForAgent,
                    Choice::AlwaysAskForAgent => StricterAnswer::AlwaysAskForAgent,
                    _ => StricterAnswer::Disconnect,
                };
                match self.queue.deny_stricter(run.id, stricter, vault) {
                    Ok(true) => settled(SettleOutcome::Denied),
                    Ok(false) => Verdict::Ended,
                    Err(error) if error.kind() == VaultErrorKind::InvalidInput => {
                        if self.queue.deny(run.id) {
                            settled(SettleOutcome::Denied)
                        } else {
                            Verdict::Ended
                        }
                    }
                    // The run is denied; the vault change failed.
                    Err(_) => settled(SettleOutcome::Denied),
                }
            }
            Choice::CorrectEnvironment {
                item_id,
                environment,
            } => {
                // A correction counts only when it is newer than the last change of the
                // environment of the credential: after a correction through the relay,
                // newer than the answer that made it; after any other change, newer
                // than the change on this Mac's clock.
                let newest = newest_declaration(vault, item_id);
                let stale = match (newest, mark) {
                    (Some((id, _)), Some(mark)) if id == mark.event_id => time <= mark.time,
                    (Some((_, at)), _) => time < at,
                    (None, Some(mark)) => time <= mark.time,
                    (None, None) => false,
                };
                if stale {
                    return Verdict::Refused {
                        device: name,
                        reason: "the environment of the credential changed after this answer"
                            .to_owned(),
                    };
                }
                let done = match environment {
                    RemoteEnvironment::Production => vault
                        .set_declaration_environment(item_id, Environment::Production)
                        .map(|_| {
                            let _ = vault.record_interaction(
                                InteractionKind::Correction,
                                "production",
                                &[item_id],
                            );
                        }),
                    RemoteEnvironment::Development => {
                        let expected = OwnerAction::ChangeItemRules { item_id };
                        match proof.map(|proof| proof.check(&expected, &vault.epoch())) {
                            Some(Ok(())) => vault
                                .set_declaration_environment(item_id, Environment::Development)
                                .map(|_| ()),
                            _ => {
                                return Verdict::Refused {
                                    device: name,
                                    reason: "the owner check did not pass".to_owned(),
                                };
                            }
                        }
                    }
                };
                match done {
                    Ok(()) => {
                        if let Some((event_id, _)) = newest_declaration(vault, item_id) {
                            drop(guard);
                            lock(&self.state)
                                .environment
                                .insert(item_id, EnvironmentMark { event_id, time });
                        }
                        Verdict::Corrected
                    }
                    Err(_) => Verdict::Refused {
                        device: name,
                        reason: "the credential could not be changed".to_owned(),
                    },
                }
            }
        }
    }
}

// ---- The lister: the questions of the other devices. ----

impl Shared {
    #[allow(clippy::too_many_arguments)]
    fn ensure_answer_live(
        &self,
        epoch: [u8; 32],
        by: &str,
        team: &str,
        key_id: &str,
        from: u64,
        asker: &str,
        asking_key: &[u8],
    ) -> Result<(), AnswerError> {
        let active = lock(&self.state)
            .active
            .clone()
            .filter(|active| {
                active.epoch == epoch && active.team_id == team && active.me.uuid == by
            })
            .ok_or(AnswerError::Gone)?;
        let mut guard = lock(&self.vault);
        let vault = Self::vault_of(&mut guard, &active).ok_or(AnswerError::Gone)?;
        self.check_answer_live(vault, &active, key_id, from, asker, asking_key)
            .map(drop)
    }

    fn check_answer_live(
        &self,
        vault: &Vault,
        active: &Active,
        key_id: &str,
        from: u64,
        asker: &str,
        asking_key: &[u8],
    ) -> Result<QuestionKey, AnswerError> {
        let team = active.team_id.as_str();
        let place = self
            .place(vault, active)
            .filter(|place| Some(place.device_id) == active.client.device_id())
            .ok_or(AnswerError::Gone)?;
        if place.me != active.me
            || !place.device(team, from).is_some_and(|device| {
                device.uuid == asker
                    && device.uuid != active.me.uuid
                    && device.kind == TrustedDeviceKind::Mac
                    && device.sign_key == asking_key
            })
        {
            return Err(AnswerError::Gone);
        }
        vault
            .question_key()
            .ok()
            .flatten()
            .filter(|key| key.key_id() == key_id)
            .ok_or(AnswerError::Gone)
    }

    /// The questions of the other devices go: the vault locked, changed, or the
    /// questions went off.
    fn forget_remote(&self) {
        {
            let mut remote = lock(&self.remote);
            let next_id = remote.next_id;
            let generation = remote.generation.wrapping_add(1);
            *remote = Remote {
                next_id,
                generation,
                ..Remote::default()
            };
        }
        self.publish_remote();
    }

    /// Copy the open questions of the other devices to the view.
    fn publish_remote(&self) {
        // Keep the remote lock until the view is updated: a concurrent forget must not
        // clear the list and then have an older snapshot published over it.
        let remote = lock(&self.remote);
        let mut list: Vec<RemoteQuestion> = remote.open.values().cloned().collect();
        list.sort_by_key(|question| (question.expires_at(), question.id));
        let mut credentials: Vec<RemoteCredential> = remote.credentials.values().cloned().collect();
        credentials.sort_by_key(|request| (request.expires_at(), request.id));
        let mut access: Vec<_> = remote.access.values().cloned().collect();
        access.sort_by_key(|r| (r.card.card.expires_at, r.id));
        let mut view = lock(&self.view);
        let listed = remote.listed && remote.session.is_some();
        let changed = view.remote != list
            || view.remote_credentials != credentials
            || view.remote_access != access
            || view.receive_problem != remote.receive_problem
            || view.remote_listed != listed;
        view.remote = list;
        view.remote_credentials = credentials;
        view.remote_access = access;
        view.remote_listed = listed;
        view.receive_problem = remote.receive_problem.clone();
        drop(view);
        drop(remote);
        if changed {
            self.changed();
        }
    }

    /// An answer of this Mac to `qid` went to the relay.
    fn remote_sent(&self, qid: &str, text: String) {
        if let Some(question) = lock(&self.remote).open.get_mut(qid) {
            question.sent = Some(text);
        }
        self.publish_remote();
    }

    /// An answer of this Mac to the credential request `qid` went to the relay.
    fn credential_sent(&self, qid: &str) {
        if let Some(request) = lock(&self.remote).credentials.get_mut(qid) {
            request.sent = Some(SENT_CREDENTIAL.to_owned());
        }
        self.publish_remote();
    }

    /// The relay says that the credential request `qid` takes no more answers.
    fn credential_gone(&self, qid: &str) {
        lock(&self.remote).credentials.remove(qid);
        self.publish_remote();
    }

    /// See [`QuestionsWorker::credential_answering`].
    fn credential_answering(
        &self,
        me: &Arc<Self>,
        id: u64,
    ) -> Result<CredentialAnswering, AnswerError> {
        let active = lock(&self.state).active.clone().ok_or(AnswerError::Gone)?;
        let remote = lock(&self.remote)
            .credentials
            .values()
            .find(|request| request.id == id)
            .cloned()
            .filter(|request| request.team_id == active.team_id)
            .ok_or(AnswerError::Gone)?;
        let key = {
            let mut guard = lock(&self.vault);
            let vault = Self::vault_of(&mut guard, &active).ok_or(AnswerError::Gone)?;
            vault.question_key().ok().flatten()
        };
        Ok(CredentialAnswering {
            client: active.client.clone(),
            remote,
            by: active.me.uuid.clone(),
            keys: key.into_iter().collect(),
            epoch: active.epoch,
            shared: Arc::downgrade(me),
        })
    }

    /// The relay says that `qid` takes no more answers.
    fn remote_gone(&self, qid: &str) {
        {
            let mut remote = lock(&self.remote);
            remote.open.remove(qid);
            remote.pending.remove(qid);
        }
        self.publish_remote();
    }

    /// See [`QuestionsWorker::answering`].
    fn answering(&self, me: &Arc<Self>, id: u64) -> Result<RemoteAnswering, AnswerError> {
        let active = lock(&self.state).active.clone().ok_or(AnswerError::Gone)?;
        let question = lock(&self.remote)
            .open
            .values()
            .find(|question| question.id == id)
            .map(|question| question.question.clone())
            .filter(|question| question.team_id == active.team_id)
            .ok_or(AnswerError::Gone)?;
        let key = {
            let mut guard = lock(&self.vault);
            let vault = Self::vault_of(&mut guard, &active).ok_or(AnswerError::Gone)?;
            vault.question_key().ok().flatten()
        };
        Ok(RemoteAnswering {
            id,
            client: active.client.clone(),
            question,
            by: active.me.uuid.clone(),
            keys: key.into_iter().collect(),
            epoch: active.epoch,
            shared: Arc::downgrade(me),
        })
    }

    /// One step of the lister: one long poll of `GET /v1/questions`, then each question
    /// that changed is opened and checked again (section 7.3), or leaves the list.
    fn list_step(&self) {
        let active = lock(&self.state).active.clone();
        let Some(active) = active else {
            if lock(&self.remote).session.is_some() {
                self.forget_remote();
            }
            self.sleep(Duration::from_secs(1));
            return;
        };
        let session = RemoteSession::of(&active);
        let (since, generation, wait) = {
            // Validate before starting a new receiving session, including after a lock.
            let mut guard = lock(&self.vault);
            let Some(vault) = Self::vault_of(&mut guard, &active) else {
                return;
            };
            if self.devices_of(vault, &active).is_none() {
                // Nothing to receive now: no long poll.
                drop(guard);
                if lock(&self.remote).session.is_some() {
                    self.forget_remote();
                }
                self.sleep(Duration::from_secs(1));
                return;
            }
            let mut remote = lock(&self.remote);
            if remote.session.as_ref() != Some(&session) {
                let next_id = remote.next_id;
                let generation = remote.generation.wrapping_add(1);
                *remote = Remote {
                    session: Some(session.clone()),
                    next_id,
                    generation,
                    ..Remote::default()
                };
            }
            let wait = if remote.pending.is_empty() {
                MAX_WAIT
            } else {
                self.config.short_poll_every
            };
            (remote.since, remote.generation, wait)
        };
        if self.unsupported_now() {
            self.sleep(Duration::from_secs(5));
            return;
        }
        let started = Instant::now();
        let fetched = active.client.list(since, wait);
        if matches!(&fetched, Err(error) if error.status() == Some(404)) {
            self.mark_unsupported(&active, "Apassy");
            return;
        }
        if let Err(error) = &fetched
            && let Some(why) = error.path_ended()
        {
            self.mark_ended(&active, "Apassy", why);
            return;
        }
        if matches!(&fetched, Err(QuestionsError::Closed)) || self.stop.load(Ordering::SeqCst) {
            return;
        }
        // Retry with current vault data even if the relay returned an empty delta or
        // failed. Hold the vault through the commit so a lock cannot publish stale cards.
        {
            let mut guard = lock(&self.vault);
            let Some(vault) = Self::vault_of(&mut guard, &active) else {
                return;
            };
            let keys: Vec<_> = vault.question_key().ok().flatten().into_iter().collect();
            let Some(devices) = self.devices_of(vault, &active) else {
                // The queue of the other Mac does not hold any more, or the requests of this
                // Mac are off: nothing of it stays.
                drop(guard);
                self.forget_remote();
                self.sleep(Duration::from_secs(1));
                return;
            };
            let vault_id = vault.sync_identity().ok().map(|identity| identity.vault_id);
            let now = unix_now();
            let mut remote = lock(&self.remote);
            if remote.session.as_ref() != Some(&session) || remote.generation != generation {
                return;
            }
            remote.vault_id = vault_id;
            remote.me = Some(active.me.uuid.clone());
            if fetched.is_ok() {
                remote.listed = true;
            }
            let invalid = match &fetched {
                Ok(list) => remote.receive_list(list, since, &active.team_id, &keys, &devices, now),
                Err(_) => {
                    remote.retry_pending(&active.team_id, &keys, &devices, now);
                    false
                }
            };
            for request in remote.access.values_mut() {
                #[cfg(feature = "host")]
                if request.answer_state == RemoteAccessAnswerState::Submitting {
                    continue;
                }
                let status = vault
                    .access_post_status(&active.me.uuid, &request.card)
                    .unwrap_or(AccessPostStatus::LocalReview);
                request.update_post_status(status, now);
            }
            remote.receive_problem = if fetched.is_err() {
                Some(RECEIVE_NETWORK.to_owned())
            } else if remote
                .pending
                .values()
                .any(|pending| pending.reason == Unreadable::NoKey)
            {
                Some(RECEIVE_SYNC.to_owned())
            } else if invalid || !remote.pending.is_empty() {
                Some(RECEIVE_UNREADABLE.to_owned())
            } else {
                None
            };
            drop(remote);
            self.publish_remote();
        }
        // A relay may return immediately even for a long poll. Bound retry frequency.
        let every = self.config.short_poll_every;
        if started.elapsed() < every {
            self.sleep(every.saturating_sub(started.elapsed()));
        }
    }
}

// ---- The readers of the other queues (connect-requests-v1). ----

impl Shared {
    fn account_now(&self) -> Option<Account> {
        let source = lock(&self.account).clone();
        source.and_then(|source| source())
    }

    /// The devices whose cards and feeds can count in the team of `active`. `None`: the queue
    /// of the other Mac does not hold now, with the account and the vault of now, or the
    /// requests of this Mac are off.
    pub(super) fn devices_of(&self, vault: &Vault, active: &Active) -> Option<Vec<TrustedDevice>> {
        if active.queue == Queue::Mac {
            return self.place(vault, active).map(|place| place.devices);
        }
        if !vault.requests_on(&active.me.uuid).unwrap_or(false) {
            return None;
        }
        Some(vault.trusted_devices().unwrap_or_default())
    }

    /// This Mac in the team of `active` as the vault, and for the queue of another Mac also the
    /// account, have it now. `None`: it may not answer there any more, or its requests are off.
    /// The poster does not ask this: the requests of this Mac itself still go out.
    fn place(&self, vault: &Vault, active: &Active) -> Option<Place> {
        let membership = match active.queue {
            Queue::Shared | Queue::Own => questions_membership(vault).ok().flatten(),
            Queue::Primary => primary_membership(vault).ok().flatten(),
            Queue::Mac => {
                let account = self.account_now()?;
                let queue = mac_queues(vault, &account, unix_now())
                    .ok()?
                    .into_iter()
                    .find(|queue| queue.membership.team_id == active.team_id)?;
                return Some(Place {
                    device_id: queue.membership.device_id,
                    me: queue
                        .devices
                        .iter()
                        .find(|device| device.sign_key == queue.membership.public_key)?
                        .clone(),
                    devices: queue.devices,
                });
            }
        }
        .filter(|membership| membership.team_id == active.team_id)?;
        let me = this_device(vault, &membership).ok().flatten()?;
        // An asking Mac of version 0.5.31 or earlier would accept the answer.
        if !vault.requests_on(&me.uuid).unwrap_or(false) {
            return None;
        }
        Some(Place {
            device_id: membership.device_id,
            me,
            devices: vault.trusted_devices().ok()?,
        })
    }

    /// The teams beside the one that this Mac asks through, with this Mac in each: the
    /// questions team while this Mac has its own queue, and the queues of the other Macs.
    fn other_queues(
        vault: &Vault,
        account: Option<&Account>,
    ) -> VaultResult<Vec<(Queue, RelayMembership, TrustedDevice)>> {
        let mut out = Vec::new();
        if own_queue(vault)?.is_some()
            && let Some(primary) = primary_membership(vault)?
            && let Some(me) = this_device(vault, &primary)?
            // Off shows no requests, as in the queue of another Mac (`mac_queues`).
            && vault.requests_on(&me.uuid)?
        {
            out.push((Queue::Primary, primary, me));
        }
        if let Some(account) = account {
            for queue in mac_queues(vault, account, unix_now())? {
                let me = queue
                    .devices
                    .into_iter()
                    .find(|device| device.sign_key == queue.membership.public_key);
                if let Some(me) = me {
                    out.push((Queue::Mac, queue.membership, me));
                }
            }
        }
        Ok(out)
    }

    /// The requests and the feeds of the other devices leave this session when the requests of
    /// this Mac went off: its long polls would see that only when they end.
    fn forget_when_off(&self) {
        let Some(active) = lock(&self.state).active.clone() else {
            return;
        };
        let off = {
            let mut guard = lock(&self.vault);
            Self::vault_of(&mut guard, &active)
                .is_some_and(|vault| self.devices_of(vault, &active).is_none())
        };
        if !off {
            return;
        }
        if lock(&self.remote).session.is_some() {
            self.forget_remote();
        }
        self.forget_feeds();
    }

    /// Start a reader for each other queue, and end the ones that do not hold any more.
    fn peers_step(&self) {
        self.forget_when_off();
        let account = self.account_now();
        let found = {
            let guard = lock(&self.vault);
            guard
                .as_ref()
                .filter(|vault| !vault.is_locked())
                .map(|vault| {
                    (
                        vault.path().to_path_buf(),
                        vault.epoch(),
                        Self::other_queues(vault, account.as_ref()),
                    )
                })
        };
        let (path, epoch, queues) = match found {
            Some((path, epoch, Ok(queues))) => (path, epoch, queues),
            // A read error: each reader checks its own place at each step.
            Some((_, _, Err(_))) => return,
            None => return self.close_peers(),
        };
        let wanted: Vec<_> = queues
            .into_iter()
            .map(|(queue, membership, me)| {
                let way = format!(
                    "{queue:?} {} {} {:?} {:?} {} {}",
                    membership.relay_url,
                    membership.device_id,
                    membership.pin,
                    membership.alt,
                    me.uuid,
                    crate::sync::encode_b64u(&membership.public_key),
                );
                (queue, membership, me, way)
            })
            .collect();
        let mut gone = Vec::new();
        let mut started = false;
        {
            let mut peers = lock(&self.peers);
            // A stop closes the readers after it set the flag, under this lock.
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            let same_vault = |peer: &Peer| {
                lock(&peer.shared.state)
                    .active
                    .as_ref()
                    .is_some_and(|active| active.path == path && active.epoch == epoch)
            };
            let ends: Vec<String> = peers
                .iter()
                .filter(|(team, peer)| {
                    !same_vault(peer)
                        || !wanted.iter().any(|(_, membership, _, way)| {
                            membership.team_id == **team && *way == peer.way
                        })
                })
                .map(|(team, _)| team.clone())
                .collect();
            gone.extend(ends.iter().filter_map(|team| peers.remove(team)));
            for (queue, membership, me, way) in wanted {
                if let Some(peer) = peers.get(&membership.team_id) {
                    // A new name of this Mac, for example.
                    if let Some(active) = &mut lock(&peer.shared.state).active {
                        active.me = me;
                    }
                    continue;
                }
                let Ok(client) = QuestionsClient::from_membership(&membership) else {
                    continue;
                };
                let active = Active {
                    client,
                    team_id: membership.team_id.clone(),
                    path: path.clone(),
                    epoch,
                    me,
                    queue,
                };
                peers.insert(
                    membership.team_id,
                    Peer {
                        shared: self.start_reader(active),
                        way,
                    },
                );
                started = true;
            }
        }
        let ended = !gone.is_empty();
        gone.into_iter().for_each(Peer::end);
        if started || ended {
            self.changed();
        }
    }

    /// A reader for the team of `active`: it lists the requests and reads the feeds, and it
    /// asks nothing. Its threads end by themselves after [`Peer::end`].
    fn start_reader(&self, active: Active) -> Arc<Self> {
        let mut shared = Self::new(
            Arc::clone(&self.queue),
            Arc::clone(&self.vault),
            self.gate.clone(),
            self.config.clone(),
        );
        shared.reader = self.last_reader.fetch_add(1, Ordering::SeqCst) + 1;
        *lock(&shared.account) = lock(&self.account).clone();
        *lock(&shared.on_change) = lock(&self.on_change).clone();
        lock(&shared.remote).next_id = shared.reader << READER_BITS;
        {
            let mut view = lock(&shared.view);
            view.on = true;
            view.team_id = Some(active.team_id.clone());
        }
        lock(&shared.state).active = Some(active);
        let shared = Arc::new(shared);
        for (name, body) in [
            ("apassy-peer-list", lister as fn(&Shared)),
            ("apassy-peer-feed", feed_reading as fn(&Shared)),
        ] {
            let reader = Arc::clone(&shared);
            let _ = std::thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || body(&reader));
        }
        shared
    }

    /// End every reader of another queue: the vault locked, or the worker stops.
    fn close_peers(&self) {
        let gone = std::mem::take(&mut *lock(&self.peers));
        let any = !gone.is_empty();
        gone.into_values().for_each(Peer::end);
        if any {
            self.changed();
        }
    }

    fn readers(&self) -> Vec<Arc<Self>> {
        lock(&self.peers)
            .values()
            .map(|peer| Arc::clone(&peer.shared))
            .collect()
    }

    /// The session that shows the request `id`: this one, or the reader with its number.
    fn holder(self: &Arc<Self>, id: u64) -> Arc<Self> {
        self.readers()
            .into_iter()
            .find(|reader| reader.reader == id >> READER_BITS)
            .unwrap_or_else(|| Arc::clone(self))
    }

    /// The view of this session with the requests of the other queues.
    fn whole_view(&self) -> QuestionsView {
        let mut view = lock(&self.view).clone();
        let readers = self.readers();
        if readers.is_empty() {
            return view;
        }
        for reader in readers {
            let primary = lock(&reader.state)
                .active
                .as_ref()
                .is_some_and(|active| active.queue == Queue::Primary);
            let other = lock(&reader.view);
            view.remote.extend(other.remote.iter().cloned());
            view.remote_credentials
                .extend(other.remote_credentials.iter().cloned());
            view.remote_access
                .extend(other.remote_access.iter().cloned());
            // Another Mac that sleeps is no problem of the requests here.
            let away = other.receive_problem.as_deref() == Some(RECEIVE_NETWORK);
            if view.receive_problem.is_none() && (primary || !away) {
                view.receive_problem.clone_from(&other.receive_problem);
            }
        }
        view.remote
            .sort_by_key(|question| (question.expires_at(), question.id));
        view.remote_credentials
            .sort_by_key(|request| (request.expires_at(), request.id));
        view.remote_access
            .sort_by_key(|request| (request.card.card.expires_at, request.id));
        view
    }

    /// The feeds that the readers have for the vault session `epoch`; the own queue of a Mac
    /// comes last, so it wins.
    fn peer_macs(&self, epoch: Option<[u8; 32]>) -> Vec<OtherMac> {
        let mut found: Vec<(bool, OtherMac)> = Vec::new();
        for reader in self.readers() {
            let of_mac = lock(&reader.state)
                .active
                .as_ref()
                .is_some_and(|active| active.queue == Queue::Mac);
            let shown = lock(&reader.other_macs);
            if epoch.is_none() || shown.epoch == epoch {
                found.extend(shown.macs.iter().map(|mac| (of_mac, mac.clone())));
            }
        }
        found.sort_by_key(|(of_mac, _)| *of_mac);
        found.into_iter().map(|(_, mac)| mac).collect()
    }
}

impl Peer {
    /// Its calls end now, and its threads after them.
    fn end(self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.forget();
        self.shared.wake();
    }
}

/// The newest declaration event of the credential `item_id`: its ID and time.
fn newest_declaration(vault: &Vault, item_id: u64) -> Option<(u64, u64)> {
    vault
        .item_events(item_id, crate::vault::MAX_ITEM_EVENTS)
        .ok()?
        .into_iter()
        .find(|event| event.kind == ItemEventKind::Declaration)
        .map(|event| (event.id, event.at))
}

/// The reason of a failed check for Activity.
fn remote_reason(error: &OwnerAuthError) -> &'static str {
    match error {
        OwnerAuthError::RemoteStale => "the answer is too old",
        OwnerAuthError::RemoteRejected => "its signature does not verify",
        OwnerAuthError::RemoteUnsupported => "the question does not offer this answer",
        OwnerAuthError::SessionChanged | OwnerAuthError::VaultLocked => {
            "the vault was locked during the check"
        }
        _ => "the owner check did not pass",
    }
}

fn push_line<T>(lines: &mut Vec<T>, line: T) {
    if lines.len() >= MAX_VIEW_LINES {
        lines.remove(0);
    }
    lines.push(line);
}

fn poster(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.post_step();
        if !shared.sleep(shared.config.tick) {
            break;
        }
    }
}

fn reader(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.read_step();
    }
}

fn lister(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.list_step();
    }
}

fn peers(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.peers_step();
        let until = Instant::now() + PEERS_EVERY;
        // A wake of the poster is no reason to read the account and the vault again.
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            if !shared.sleep(left) {
                break;
            }
        }
    }
}

fn feed_publisher(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.feed_step();
    }
}

fn feed_actions(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.actions_step();
    }
}

fn feed_reading(shared: &Shared) {
    while !shared.stop.load(Ordering::SeqCst) {
        shared.feed_read_step();
    }
}

#[cfg(test)]
mod receive_tests {
    use super::*;

    #[test]
    fn the_default_cadences_are_the_production_ones() {
        let config = QuestionsConfig::default();
        assert_eq!(config.question_wait, Duration::from_secs(300));
        assert_eq!(config.tick, Duration::from_millis(250));
        assert_eq!(config.feed_every, Duration::from_secs(10));
        assert_eq!(config.feed_beat, Duration::from_secs(15 * 60));
        assert_eq!(config.short_poll_every, Duration::from_secs(2));
        assert_eq!(config.access_every, Duration::from_secs(2));
        assert_eq!(config.feed_rate_wait, Duration::from_secs(60));
        assert_eq!(config.feed_early_wait, Duration::from_secs(5));
    }

    fn sealed_record(seq: u64, now: u64) -> QuestionRecord {
        QuestionRecord {
            qid: crate::sync::encode_b64u(&seq.to_le_bytes().repeat(2)),
            seq,
            to: TO_MEMBER.to_owned(),
            from_device_id: 1,
            from_device_name: "Synthetic Mac".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            nonce: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            created_at: now,
            expires_at: now + 60,
            state: "open".to_owned(),
            settled_at: None,
            settle: None,
        }
    }

    #[test]
    #[cfg(feature = "host")]
    fn remote_access_retries_one_signature_and_stops_at_success_or_three_posts() {
        use super::super::access_request::{self, Answer, Choice, VerifiedCard};
        let signing_key = crate::sync::DeviceKey::generate().unwrap();
        let key = QuestionKey::from_bytes([7; 32]);
        let by = "01c0a3b6-d181-439f-aeb4-58fda2cbd111";
        let mut card: access_request::Card = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/access-request-v1/card-body.json"
        ))
        .unwrap();
        card.key_id = key.key_id();
        card.created_at = unix_now();
        card.expires_at = card.created_at + 300;
        let body = serde_json::to_vec(&card).unwrap();
        let digest = access_request::hex(&access_request::body_digest("card", &body).unwrap());
        let card = VerifiedCard { card, body, digest };
        let client = QuestionsClient::new(
            "https://relay.example.test",
            &card.card.team_id,
            3,
            signing_key.pkcs8().unwrap().clone(),
        )
        .unwrap();
        let aad = answer_aad(&card.card.team_id, &card.card.qid, &card.card.key_id, 3);

        for succeeds in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("sender.apassy");
            let passphrase = "Synthetic remote access sender";
            let mut vault = Vault::create(&path, passphrase).unwrap();
            vault.unlock(passphrase).unwrap();
            let post = PreparedAccessPost::sign(&client, by, &card, key.clone(), Choice::AllowOnce)
                .unwrap();
            let mut posts = Vec::new();
            let mut delays = Vec::new();
            let attempt = post.reserve(&mut vault, &card, by, None).unwrap();
            let (attempt, status, result) = post.submit(
                attempt,
                post.seal(&card, 3).unwrap(),
                |sealed, _| {
                    posts.push(sealed.clone());
                    if succeeds && posts.len() == 2 {
                        Ok(AnswerReceipt {
                            id: 2,
                            at: unix_now(),
                        })
                    } else {
                        Err(QuestionsError::Unreachable)
                    }
                },
                |attempt, delay| {
                    delays.push(delay.as_secs());
                    let sealed = post.seal(&card, 3)?;
                    let next = post.reserve(&mut vault, &card, by, Some(attempt))?;
                    Ok((next, sealed))
                },
            );
            assert_eq!(usize::from(attempt), posts.len());
            if succeeds {
                assert_eq!(posts.len(), 2);
                assert_eq!(delays, [2]);
                assert_eq!(result.unwrap().id, 2);
                assert!(matches!(status, AccessPostStatus::Sent(_)));
            } else {
                assert_eq!(posts.len(), 3);
                assert_eq!(delays, [2, 4]);
                assert_eq!(result, Err(AnswerError::AccessLocalReview));
                assert_eq!(status, AccessPostStatus::LocalReview);
            }
            let signed = posts[0].open(&key, &aad).unwrap();
            let answer = Answer::parse(&signed).unwrap();
            answer
                .verify(&card, signing_key.public_key(), answer.time)
                .unwrap();
            for (index, envelope) in posts.iter().enumerate() {
                assert_eq!(
                    envelope.open(&key, &aad).unwrap().as_slice(),
                    signed.as_slice()
                );
                assert!(
                    posts[..index]
                        .iter()
                        .all(|other| other.nonce != envelope.nonce)
                );
            }
            vault
                .finish_access_post(by, &card, attempt, status)
                .unwrap();
            drop(vault);
            let mut vault = Vault::open(&path).unwrap();
            vault.unlock(passphrase).unwrap();
            assert_eq!(vault.access_post_status(by, &card).unwrap(), status);
            assert!(
                vault
                    .reserve_access_post(by, &card, None, unix_now(), post.retry_before)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_remote_access_post_waits_for_a_verified_settle() {
        let key = QuestionKey::from_bytes(std::array::from_fn(|i| i as u8));
        let card: super::super::access_request::Card = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/access-request-v1/card-body.json"
        ))
        .unwrap();
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/access-request-v1/vectors.json"
        ))
        .unwrap();
        let asking = TrustedDevice {
            uuid: card.asker.device.clone(),
            name: card.asker.name.clone(),
            kind: TrustedDeviceKind::Mac,
            relay_devices: BTreeMap::from([(card.team_id.clone(), card.asker.relay_device_id)]),
            sign_key: decode_b64u(vectors["public_key"].as_str().unwrap()).unwrap(),
            answer_key: None,
            created_at: 0,
            updated_at: 0,
            updated_by: String::new(),
        };
        let mut remote = Remote {
            vault_id: Some(card.vault_id.clone()),
            me: Some("01c0a3b6-d181-439f-aeb4-58fda2cbd111".into()),
            ..Remote::default()
        };
        let mut record = sealed_record(1, card.created_at);
        let sealed = Sealed::new(
            &key,
            &card_aad(
                &card.team_id,
                &card.qid,
                &card.key_id,
                TO_MEMBER,
                card.expires_at,
            ),
            include_bytes!("../../tests/fixtures/access-request-v1/card.json"),
        )
        .unwrap();
        record.qid.clone_from(&card.qid);
        record.key_id = sealed.key_id;
        record.nonce = sealed.nonce;
        record.ciphertext = sealed.ciphertext;
        record.expires_at = card.expires_at;
        record.from_device_id = card.asker.relay_device_id;
        let keys = [key];
        let devices = [asking];
        let now = card.created_at + 30;
        let mut list = QuestionList {
            seq: 1,
            questions: vec![record],
        };
        assert!(!remote.receive_list(&list, 0, &card.team_id, &keys, &devices, now));
        // The original signer and the new holder of the relay ID must not
        // satisfy separate halves of the identity check on an empty refresh.
        let mut moved = Remote {
            access: remote.access.clone(),
            ..Remote::default()
        };
        let mut original = devices[0].clone();
        original.relay_devices.clear();
        let mut replacement = devices[0].clone();
        replacement.uuid = "579ad551-45e8-4547-a2d5-140cd55df212".into();
        moved.retry_pending(&card.team_id, &keys, &[original, replacement], now);
        assert!(!moved.access.contains_key(&card.qid));

        let opened = remote.access.get_mut(&card.qid).unwrap();
        opened.update_post_status(AccessPostStatus::Sent(now), now);
        assert_eq!(opened.answer_state, RemoteAccessAnswerState::Sent);
        opened.update_post_status(AccessPostStatus::Sent(now), now + 60);
        assert_eq!(opened.answer_state, RemoteAccessAnswerState::LocalReview);
        list.questions[0].state = "settled".into();
        assert!(!remote.receive_list(&list, 1, &card.team_id, &keys, &devices, now));
        assert_eq!(
            remote.access[&card.qid].answer_state,
            RemoteAccessAnswerState::LocalReview
        );
        let sealed = Sealed::new(
            &keys[0],
            &settle_aad(&card.team_id, &card.qid, &card.key_id),
            include_bytes!("../../tests/fixtures/access-request-v1/settle.json"),
        )
        .unwrap();
        list.questions[0].settle = Some(super::super::client::WireSealed {
            key_id: sealed.key_id,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext,
        });
        assert!(!remote.receive_list(&list, 1, &card.team_id, &keys, &devices, now));
        assert!(!remote.access.contains_key(&card.qid));
    }

    #[test]
    fn a_full_receive_cache_defers_the_cursor_and_admits_the_next_page_after_expiry() {
        let now = 1_790_000_000;
        let mut remote = Remote::default();
        let first = QuestionList {
            seq: 200,
            questions: (1..=100).map(|seq| sealed_record(seq, now)).collect(),
        };
        assert!(!remote.receive_list(&first, 0, "t_synthetic1", &[], &[], now));
        assert_eq!(remote.since, 100);
        assert_eq!(remote.pending.len(), MAX_PENDING);
        let next = QuestionList {
            seq: 200,
            questions: (101..=200).map(|seq| sealed_record(seq, now + 1)).collect(),
        };
        assert!(remote.receive_list(&next, 100, "t_synthetic1", &[], &[], now + 1));
        assert_eq!(
            remote.since, 100,
            "no deferred envelope is behind the cursor"
        );
        assert_eq!(remote.pending.len(), MAX_PENDING);
        // The first page expires; the deferred page is still live and can be admitted.
        assert!(!remote.receive_list(&next, 100, "t_synthetic1", &[], &[], now + 60));
        assert_eq!(remote.since, 200);
        assert_eq!(remote.pending.len(), MAX_PENDING);
        assert!(
            next.questions
                .iter()
                .all(|record| remote.pending.contains_key(&record.qid))
        );
    }
}

/// A questions session without threads and without a relay, for the tests of the answers.
#[cfg(test)]
pub(super) mod test_session {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::relay::membership::new_device_uuid;
    use crate::sync::DeviceKey;
    use crate::vault::{AgentSummary, Field, ItemDraft, SecretValue};

    pub(in crate::questions) const TEAM: &str = "t_7k2m5q4x3c";
    const PASS: &str = "Synthetic questions session pass";

    pub(in crate::questions) struct Session {
        pub(in crate::questions) shared: Shared,
        pub(in crate::questions) active: Active,
        pub(in crate::questions) key: QuestionKey,
        _dir: tempfile::TempDir,
    }

    /// Another device of the vault with its private keys.
    pub(in crate::questions) struct Device {
        pub(in crate::questions) row: TrustedDevice,
        pub(in crate::questions) relay: DeviceKey,
        pub(in crate::questions) answer: DeviceKey,
    }

    impl Session {
        pub(in crate::questions) fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut vault = Vault::create(&dir.path().join("mac.apassy"), PASS).unwrap();
            vault.unlock(PASS).unwrap();
            let mac = DeviceKey::generate().unwrap();
            let me = new_device_uuid().unwrap();
            vault
                .register_trusted_device(
                    &me,
                    "Synthetic Mac",
                    TrustedDeviceKind::Mac,
                    mac.public_key(),
                    None,
                )
                .unwrap();
            vault.set_trusted_device_relay_id(&me, TEAM, 1).unwrap();
            let client = QuestionsClient::new(
                "https://relay.example.test",
                TEAM,
                1,
                mac.pkcs8().unwrap().clone(),
            )
            .unwrap();
            // Every relay call ends at once: these tests never use the network.
            client.close();
            let active = Active {
                client,
                team_id: TEAM.to_owned(),
                path: vault.path().to_path_buf(),
                epoch: vault.epoch(),
                me: vault.trusted_device(&me).unwrap().unwrap(),
                queue: Queue::Shared,
            };
            let key = vault.ensure_question_key().unwrap();
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault)));
            let gate = OwnerGate::new(Arc::clone(&vault), None);
            let queue = Arc::new(ApprovalQueue::new());
            Self {
                shared: Shared::new(queue, vault, gate, QuestionsConfig::default()),
                active,
                key,
                _dir: dir,
            }
        }

        pub(in crate::questions) fn vault<T>(&self, run: impl FnOnce(&mut Vault) -> T) -> T {
            run(lock(&self.shared.vault).as_mut().expect("the open vault"))
        }

        /// A trusted device of `kind` with the number `number` in the team. Its requests are on.
        pub(in crate::questions) fn device(&self, kind: TrustedDeviceKind, number: u64) -> Device {
            let (relay, answer) = (
                DeviceKey::generate().unwrap(),
                DeviceKey::generate().unwrap(),
            );
            let uuid = new_device_uuid().unwrap();
            let row = self.vault(|vault| {
                vault
                    .register_trusted_device(
                        &uuid,
                        "Synthetic device",
                        kind,
                        relay.public_key(),
                        (kind != TrustedDeviceKind::Mac).then(|| answer.public_key()),
                    )
                    .unwrap();
                vault
                    .set_trusted_device_relay_id(&uuid, TEAM, number)
                    .unwrap();
                vault.trusted_device(&uuid).unwrap().unwrap()
            });
            Device { row, relay, answer }
        }

        pub(in crate::questions) fn turn(&self, device: &Device, on: bool) {
            self.vault(|vault| vault.set_requests_on(&device.row.uuid, on).unwrap());
        }

        /// An agent and a credential of this Mac.
        pub(in crate::questions) fn agent_and_item(&self) -> (AgentSummary, u64) {
            self.vault(|vault| {
                let agent = vault.register_agent("Synthetic agent").unwrap().0;
                let item = vault
                    .add(ItemDraft {
                        title: "Synthetic token".to_owned(),
                        kind: CredentialKind::ApiKey,
                        notes: String::new(),
                        tags: Vec::new(),
                        fields: vec![Field {
                            name: "token".to_owned(),
                            value: SecretValue::new("SYNTH-questions-session".to_owned()),
                            secret: true,
                        }],
                    })
                    .unwrap()
                    .id;
                (agent, item)
            })
        }
    }
}

/// The switch of one device for run questions (connect-requests-v1 section 9).
#[cfg(test)]
mod requests_off_tests {
    use super::test_session::{Device, Session, TEAM};
    use super::*;
    use crate::broker::approvals::{AnswerKind, QuestionInfo, QuestionItem};
    use crate::questions::answer::local_action;
    use crate::questions::envelope::answer_string;
    use crate::sync::DeviceKey;

    const NUMBER: u64 = 7;

    /// A run of a known agent that waits for the owner, and what an answer must not change.
    struct Waiting {
        session: Session,
        run: PendingRun,
        reading: Reading,
        agent: u64,
        item: u64,
        declared: Option<(u64, u64)>,
        waiter: JoinHandle<ApprovalOutcome>,
    }

    impl Waiting {
        fn new() -> Self {
            let session = Session::new();
            let (agent, item) = session.agent_and_item();
            let agent = agent.id;
            let run = PendingRun {
                id: 0,
                agent: "Synthetic agent".to_owned(),
                command: vec!["true".to_owned()],
                cwd: "/tmp".to_owned(),
                env_names: vec!["SYNTHETIC_TOKEN".to_owned()],
                purpose: "Synthetic test".to_owned(),
                risk: String::new(),
                user_request: String::new(),
                request_source: String::new(),
                agent_request: String::new(),
                remember: None,
                question: QuestionInfo {
                    item_ids: vec![item],
                    items: vec![QuestionItem {
                        item_id: item,
                        name: "Synthetic token".to_owned(),
                        unconfirmed: true,
                        ..QuestionItem::default()
                    }],
                    valid_answers: vec![
                        AnswerKind::Once,
                        AnswerKind::NeverForAgent,
                        AnswerKind::AlwaysAskForAgent,
                        AnswerKind::Disconnect,
                        AnswerKind::CorrectEnvironment,
                    ],
                    ..QuestionInfo::default()
                },
            };
            let queue = Arc::clone(&session.shared.queue);
            let epoch = session.active.epoch;
            let waiter = std::thread::spawn(move || {
                queue
                    .wait_for_question(run, agent, epoch, [0; 32], Duration::from_secs(60), || true)
                    .unwrap()
                    .outcome
            });
            let run = loop {
                if let Some(run) = session.shared.queue.pending().pop() {
                    break run;
                }
                assert!(!waiter.is_finished(), "The run does not wait.");
                std::thread::sleep(Duration::from_millis(5));
            };
            let reading = Reading {
                run_id: run.id,
                agent: run.agent.clone(),
                qid: new_qid().unwrap(),
                key: session.key.clone(),
                to: TO_MEMBER,
                expires_at: unix_now() + 60,
                last_answer: 0,
            };
            let declared = session.vault(|vault| newest_declaration(vault, item));
            Self {
                session,
                run,
                reading,
                agent,
                item,
                declared,
                waiter,
            }
        }

        fn choices(&self) -> Vec<Choice> {
            vec![
                Choice::Deny,
                Choice::DenyWithComment {
                    comment: "Not now".to_owned(),
                },
                Choice::NeverForAgent,
                Choice::AlwaysAskForAgent,
                Choice::Disconnect,
                Choice::ApproveOnce,
                Choice::ApproveAsDevelopment,
                Choice::CorrectEnvironment {
                    item_id: self.item,
                    environment: RemoteEnvironment::Production,
                },
                Choice::CorrectEnvironment {
                    item_id: self.item,
                    environment: RemoteEnvironment::Development,
                },
            ]
        }

        /// The answer `choice` of `device`, signed with `key`, as the relay returns it.
        fn record(&self, device: &Device, key: &DeviceKey, choice: &Choice) -> AnswerRecord {
            let (by, qid) = (&device.row.uuid, &self.reading.qid);
            let (digest, time) = (question_digest_v2_hex(&self.run), unix_now());
            let text = answer_string(by, TEAM, qid, choice, &digest, time).unwrap();
            let signature = key.sign(text.as_bytes()).unwrap();
            let sealed = Sealed::new(
                &self.reading.key,
                &answer_aad(TEAM, qid, &self.reading.key.key_id(), NUMBER),
                &AnswerBody::new(qid, by, choice, &digest, time, &signature)
                    .to_plaintext()
                    .unwrap(),
            )
            .unwrap();
            AnswerRecord {
                id: 1,
                device_id: NUMBER,
                member_id: 1,
                role: "owner".to_owned(),
                key_id: sealed.key_id,
                nonce: sealed.nonce,
                ciphertext: sealed.ciphertext,
                at: time,
            }
        }

        /// The question of the run after a post that did not reach the relay.
        fn unposted(&self) -> Asked {
            Asked {
                run_id: self.run.id,
                agent: self.run.agent.clone(),
                qid: self.reading.qid.clone(),
                key: self.reading.key.clone(),
                digest: question_digest_v2_hex(&self.run),
                to: TO_MEMBER,
                expires_at: self.reading.expires_at,
                card: Sealed::new(&self.reading.key, b"synthetic", b"synthetic").unwrap(),
                posted: false,
                next_try: Instant::now(),
                tries: 0,
                last_answer: 0,
                applying: false,
                ended: None,
                finished: false,
                applied: BTreeMap::new(),
            }
        }

        /// Check and apply the answer `choice` with the right key of `device`.
        fn judge(&self, device: &Device, choice: &Choice) -> Verdict {
            let phone = device.row.kind == TrustedDeviceKind::Iphone;
            let key = if phone && choice.needs_owner_check() {
                &device.answer
            } else {
                &device.relay
            };
            self.judge_with(device, key, choice)
        }

        fn judge_with(&self, device: &Device, key: &DeviceKey, choice: &Choice) -> Verdict {
            let record = self.record(device, key, choice);
            self.session
                .shared
                .judge(&self.session.active, &self.reading, &record)
        }

        /// Apply `choice` of the device row `row` that an earlier step checked.
        fn apply(&self, row: &TrustedDevice, choice: &Choice) -> Verdict {
            let proof = local_action(&self.run, choice).map(|action| {
                OwnerProof::issue_for_test(action, self.session.active.epoch, Instant::now())
            });
            self.session.shared.apply(
                &self.session.active,
                &self.run,
                choice.clone(),
                proof,
                row.clone(),
                unix_now(),
            )
        }

        /// The run still waits, and the agent and the credential are as they were.
        fn assert_untouched(&self, what: &str) {
            assert_eq!(
                self.session.shared.queue.pending(),
                std::slice::from_ref(&self.run),
                "{what}"
            );
            self.session.vault(|vault| {
                assert!(
                    vault.agent_exceptions(self.agent).unwrap().is_empty(),
                    "{what}"
                );
                let agents = vault.list_agents().unwrap();
                let agent = agents.iter().find(|agent| agent.id == self.agent);
                assert!(agent.is_some_and(|agent| !agent.revoked), "{what}");
                assert_eq!(
                    newest_declaration(vault, self.item),
                    self.declared,
                    "{what}"
                );
            });
        }

        fn end(self) -> ApprovalOutcome {
            self.session.shared.queue.deny(self.run.id);
            self.waiter.join().unwrap()
        }
    }

    fn refusal(verdict: Verdict, what: &str) -> String {
        match verdict {
            Verdict::Refused { reason, .. } => reason,
            _ => panic!("The answer was not refused: {what}"),
        }
    }

    /// Off refuses every signed answer when the Mac reads it, a Deny too. On takes the same
    /// keys again.
    #[test]
    fn an_answer_of_a_device_that_is_off_does_not_count() {
        for kind in [TrustedDeviceKind::Iphone, TrustedDeviceKind::Mac] {
            let waiting = Waiting::new();
            let device = waiting.session.device(kind, NUMBER);
            waiting.session.turn(&device, false);
            for choice in waiting.choices() {
                let what = format!("{kind:?} {choice:?}");
                assert_eq!(
                    refusal(waiting.judge(&device, &choice), &what),
                    "the device is not a device of this vault",
                    "{what}"
                );
                waiting.assert_untouched(&what);
            }
            waiting.session.turn(&device, true);
            assert!(matches!(
                waiting.judge(&device, &Choice::Deny),
                Verdict::Settled {
                    outcome: SettleOutcome::Denied,
                    ..
                }
            ));
            assert_eq!(waiting.waiter.join().unwrap(), ApprovalOutcome::Denied);
        }
    }

    /// The owner turns a device off after its answer was checked and before the queue takes
    /// it. Nothing is applied, neither an approval nor a Deny.
    #[test]
    fn an_off_between_the_check_and_the_decision_refuses_the_answer() {
        for kind in [TrustedDeviceKind::Iphone, TrustedDeviceKind::Mac] {
            let waiting = Waiting::new();
            let device = waiting.session.device(kind, NUMBER);
            waiting.session.turn(&device, false);
            for choice in waiting.choices() {
                let what = format!("{kind:?} {choice:?}");
                assert_eq!(
                    refusal(waiting.apply(&device.row, &choice), &what),
                    NO_LONGER_ANSWERS,
                    "{what}"
                );
                waiting.assert_untouched(&what);
            }
            waiting.session.turn(&device, true);
            assert!(matches!(
                waiting.apply(&device.row, &Choice::Deny),
                Verdict::Settled {
                    outcome: SettleOutcome::Denied,
                    ..
                }
            ));
            assert_eq!(waiting.waiter.join().unwrap(), ApprovalOutcome::Denied);
        }
    }

    /// The run ends while the poster waits for the vault with an older snapshot of the queue.
    /// The poster does not post its question, neither anew nor as the next try of a post that
    /// failed: another device would show an ended run.
    #[test]
    fn a_run_that_ended_after_the_snapshot_is_not_posted() {
        for tried in [false, true] {
            let waiting = Waiting::new();
            let shared = &waiting.session.shared;
            {
                let mut state = lock(&shared.state);
                state.active = Some(waiting.session.active.clone());
                // The session counts as fresh for the whole test.
                state.checked_at = Some(Instant::now() + Duration::from_secs(60));
                if tried {
                    state.asked.insert(waiting.run.id, waiting.unposted());
                }
            }
            std::thread::scope(|scope| {
                let vault = lock(&shared.vault);
                let step = scope.spawn(|| shared.post_step());
                // Time for the snapshot; the step then waits for the vault.
                std::thread::sleep(Duration::from_millis(200));
                assert!(!step.is_finished());
                assert!(shared.queue.deny(waiting.run.id));
                drop(vault);
            });
            let state = lock(&shared.state);
            assert!(state.active.is_some());
            // The next step takes the end of the run and drops the unposted question.
            assert_eq!(state.asked.len(), usize::from(tried), "tried: {tried}");
            assert!(state.asked.values().all(|asked| asked.tries == 0));
            assert!(state.local_only.is_empty(), "tried: {tried}");
            drop(state);
            assert_eq!(waiting.waiter.join().unwrap(), ApprovalOutcome::Denied);
        }
    }

    /// The same step refuses a device whose number, keys, or trust changed after the check, and
    /// a locked vault takes no answer.
    #[test]
    fn a_device_that_changed_after_the_check_decides_nothing() {
        let waiting = Waiting::new();
        let device = waiting.session.device(TrustedDeviceKind::Iphone, NUMBER);
        let uuid = device.row.uuid.as_str();
        let other = DeviceKey::generate().unwrap();
        type DeviceChange<'a> = (&'a str, &'a dyn Fn(&mut Vault));
        let changes: [DeviceChange<'_>; 3] = [
            ("another number", &|vault| {
                vault
                    .set_trusted_device_relay_id(uuid, TEAM, NUMBER + 1)
                    .unwrap();
            }),
            ("another key", &|vault| {
                vault
                    .set_trusted_device_relay_id(uuid, TEAM, NUMBER)
                    .unwrap();
                vault
                    .register_trusted_device(
                        uuid,
                        &device.row.name,
                        device.row.kind,
                        other.public_key(),
                        device.row.answer_key.as_deref(),
                    )
                    .unwrap();
            }),
            ("removed", &|vault| {
                assert!(vault.remove_trusted_device(uuid).unwrap());
            }),
        ];
        for (what, change) in changes {
            waiting.session.vault(change);
            assert_eq!(
                refusal(waiting.apply(&device.row, &Choice::Deny), what),
                NO_LONGER_ANSWERS,
                "{what}"
            );
            waiting.assert_untouched(what);
        }
        *lock(&waiting.session.shared.vault) = None;
        assert!(matches!(
            waiting.apply(&device.row, &Choice::Deny),
            Verdict::Ended
        ));
        assert_eq!(waiting.session.shared.queue.pending().len(), 1);
        assert_eq!(waiting.end(), ApprovalOutcome::Denied);
    }

    /// An Apple Watch decides no run, on or off, with either of its keys (ADR 0039 section 3).
    #[test]
    fn a_watch_decides_no_run_whatever_its_switch_says() {
        let waiting = Waiting::new();
        let watch = waiting.session.device(TrustedDeviceKind::Watch, NUMBER);
        for on in [true, false] {
            waiting.session.turn(&watch, on);
            for choice in [Choice::Deny, Choice::ApproveOnce] {
                for key in [&watch.relay, &watch.answer] {
                    let what = format!("{on} {choice:?}");
                    refusal(waiting.judge_with(&watch, key, &choice), &what);
                    waiting.assert_untouched(&what);
                }
            }
        }
        assert_eq!(waiting.end(), ApprovalOutcome::Denied);
    }
}

#[cfg(test)]
mod peer_tests {
    use super::test_session::Session;
    use super::*;

    /// In the own queue of a Mac every device has a number: a row without one is a device that
    /// this Mac did not add. The questions team keeps its old rows without numbers.
    #[test]
    fn an_own_queue_counts_only_devices_with_a_number() {
        let mut session = Session::new();
        let phone = session.device(TrustedDeviceKind::Iphone, 2);
        let counts = |session: &Session| {
            session.vault(|vault| {
                answering_in(vault, &session.active)
                    .unwrap()
                    .iter()
                    .any(|device| device.uuid == phone.row.uuid)
            })
        };
        session.active.queue = Queue::Own;
        assert!(counts(&session));
        session.active.team_id = "t_ownqueue22".to_owned();
        assert!(!counts(&session));
        session.active.queue = Queue::Shared;
        assert!(counts(&session));
    }

    /// The requests of one more Mac show beside those of this session, and an answer goes back
    /// to the reader that has the request.
    #[test]
    fn the_view_joins_the_readers_and_finds_the_one_of_a_request() {
        let session = Session::new();
        let mut reader = Session::new().shared;
        reader.reader = 1;
        lock(&reader.remote).next_id = 1 << READER_BITS;
        lock(&reader.view).receive_problem = Some(RECEIVE_NETWORK.to_owned());
        let reader = Arc::new(reader);
        let main = Arc::new(session.shared);
        lock(&main.peers).insert(
            "t_ownqueue22".to_owned(),
            Peer {
                shared: Arc::clone(&reader),
                way: String::new(),
            },
        );
        assert!(Arc::ptr_eq(&main.holder(7), &main));
        assert!(Arc::ptr_eq(&main.holder((1 << READER_BITS) + 7), &reader));
        // A Mac that sleeps is no problem here; one whose card cannot be read is.
        assert_eq!(main.whole_view().receive_problem, None);
        lock(&reader.view).receive_problem = Some(RECEIVE_SYNC.to_owned());
        assert_eq!(
            main.whole_view().receive_problem.as_deref(),
            Some(RECEIVE_SYNC)
        );
        // A lock ends the reader.
        main.forget();
        assert!(reader.stop.load(Ordering::SeqCst));
        assert!(lock(&main.peers).is_empty());
        assert!(Arc::ptr_eq(&main.holder((1 << READER_BITS) + 7), &main));
    }
}
