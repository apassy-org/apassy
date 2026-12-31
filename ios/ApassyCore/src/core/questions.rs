//! Questions through the relay, the iPhone side (contract relay-questions-v1, sections
//! 5, 7, 9, 10, and 13; contract ios-core-v1 section 5.10).
//!
//! The iPhone is an answering device. It reads the open questions of the questions team
//! of each vault it holds, opens each card with the question key of that vault, checks
//! it, and posts the owner's answer, sealed with the same key and signed:
//!
//! - an answer that gives authority (approve once, in the project, production, and
//!   "Development") is signed in Swift by the Secure Enclave answer key after Face ID
//!   for this answer; the core builds the exact string first (`question_answer_string`)
//!   and checks the signature with the registered answer key before it posts;
//! - an answer that takes authority away is signed here with the relay key of the
//!   membership, without Face ID.
//!
//! Every call reaches the relay through the transport of the core (`transport.rs`,
//! ios-core-v1 section 5.15): the member of each vault comes from `Transport::member`, so
//! a team on a node with a Connect route is reached through the dial when the tailnet is
//! not there, with the same requests and digests. The questions team is the membership of
//! the vault with the purpose `questions`, else the relay sync membership. An iCloud vault gets a membership of its own with
//! `join_attach`: the iPhone joins a notifications-only team that a Mac made (plan §A7),
//! confirmed with the safety words and Touch ID on the Mac, and downloads nothing.
//!
//! One iPhone answers for several Macs with several vaults. The core holds one unlocked
//! vault, so it keeps a **context** for each vault that was unlocked in this session
//! (an `unlock`, or `questions_unlock`): the relay device of its questions team with its
//! key, the question key, the trusted devices, this iPhone's row, and the questions the
//! relay returned. A context holds no item and no passphrase. A selection keeps every
//! context; a `lock`, a `suspend`, `remove_vault`, and the end of the process drop them
//! all. The context of the selected vault is read again from the vault while it is
//! unlocked; the context of another vault keeps what its vault held when it was open.
//!
//! The iPhone never writes its own `trusted_device` row. It sends its answer key with the
//! link (in the device name, `apassy::questions::device_link`), and the Mac that confirms
//! the link writes the row during its owner check. The row reaches the iPhone with the
//! sync of the vault; until then the iPhone reads questions but cannot answer, and
//! `answer_key_register` only checks that the row holds this answer key. A removed row
//! (the owner removed this iPhone on a Mac) is final: the iPhone says so and needs a new
//! `join_attach` with a new relay key, confirmed on a Mac.
//!
//! The relay calls run without the vault mutex. A lock ends them ([`Core::close`]).

#[path = "access_requests.rs"]
mod access_requests;
#[path = "credential_requests.rs"]
mod credential_requests;
#[path = "declaration_requests.rs"]
mod declaration_requests;
pub(super) mod envelope;
#[path = "mac_queues.rs"]
mod mac_queues;
mod push_gateway;
#[path = "requests.rs"]
mod requests;
#[path = "watch.rs"]
mod watch;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use apassy::questions::effect;
use apassy::sync::{
    Cancel, DEFAULT_RELAY_URL, PendingJoin, RelayCallError, RelayMember, SyncError, decode_b64u,
    encode_b64u, verify_signature,
};
use apassy::vault::{
    MembershipPurpose, RelayMembership, TrustedDevice, TrustedDeviceKind, Vault, VaultErrorKind,
};

use envelope::{AnyCard, CardRefusal, Choice, ConnectCard, ConnectChoice};
use mac_queues::{queue_team, route_gone, valid_slot, vault_of};

use super::config::write_private;
use super::errors::{CoreError, CoreResult};
use super::wire::{Empty, Secret, ok, params};
use super::{Core, Role, guard, now};

/// The bundle ID of the app, the relay's push topic (integrator decision 6).
const BUNDLE_ID: &str = "com.wydrox.apassy.companion";
/// A retry of an answer keeps its signature while its time is younger than this
/// (section 13, step 4).
const ANSWER_RETRY_SECONDS: u64 = 55;
/// A settled or expired question leaves the list this long after it ended.
const KEEP_ENDED_SECONDS: u64 = 600;
/// A list call reads at most this many pages of 100 questions.
const MAX_PAGES: usize = 10;
/// How often a long poll without a team looks whether a lock ended it.
const IDLE_STEP: Duration = Duration::from_millis(50);
/// After one Mac answered a read without a long poll, the others get this much longer: a Mac that
/// is away never holds back the requests of one that works.
const SLOW_MAC: Duration = Duration::from_secs(3);
/// A leftover of the queue of a Mac that is away is tried again after this.
const LEFTOVER_PAUSE: Duration = Duration::from_secs(300);
/// Display limits of a path and of a name.
const SHOWN_PATH: usize = 80;
const SHOWN_NAME: usize = 64;
/// The vaults whose questions team may still hold the push token of this iPhone after
/// `push_token_clear`: vault IDs only, no secret. The token is cleared there when the
/// vault opens.
const PUSH_FILE: &str = "questions-push.json";

const READ_FAILED: &str = "This question could not be read.";
const UPDATE: &str = "Update Apassy to read this question.";
const SYNC_FIRST: &str = "Sync this vault to read this question.";

/// The questions of this process: a context for each vault unlocked in this session.
#[derive(Default)]
pub struct State {
    access_prepared: BTreeMap<(String, String), access_requests::PreparedAccess>,
    /// The prepared credential answers, with their values: dropped with `access_prepared`.
    credential_prepared: BTreeMap<(String, String), credential_requests::PreparedCredential>,
    /// The answer POSTs of each credential card in this process: no secret, kept over a
    /// lock (`credential_requests.rs`).
    credential_sends: BTreeMap<(String, String), credential_requests::Sends>,
    /// The prepared declaration answers (ADR 0053), dropped with `access_prepared`, and the
    /// answer POSTs of each card in this process, kept over a lock.
    declaration_prepared: BTreeMap<(String, String), declaration_requests::PreparedDeclaration>,
    declaration_sends: BTreeMap<(String, String), declaration_requests::Sends>,
    /// By slot (`mac_queues.rs`): the vault ID for the primary route of a vault, and the vault ID
    /// with the team ID for the queue of another Mac.
    pub(super) contexts: BTreeMap<String, Context>,
    /// A join of a notifications-only team that waits for the Mac.
    attach: Option<Attaching>,
    /// The connection of an Apple Watch that waits for the Mac (`watch.rs`).
    watch_connect: Option<watch::Connecting>,
    /// The long polls of `questions_wait` over several contexts: a drop ends them.
    pub(super) waits: Vec<Arc<Cancel>>,
    /// Counts each drop of every context. A `questions_unlock` keeps its context only when
    /// no drop came during its key derivation.
    pub(super) drops: u64,
    /// The push token of `push_token_set` in this process: a context made later gets it.
    push: Option<PushToken>,
    /// The slots of [`PUSH_FILE`].
    push_clear: BTreeSet<String>,
    /// The push handles of the questions teams on a node, by slot (push-gateway-v1
    /// section 6), also in [`PUSH_FILE`]: no token.
    push_handles: BTreeMap<String, push_gateway::StoredHandle>,
    /// The highest feed `seq` accepted of each Mac (relay-feed-v1 section 8): no secret,
    /// kept on disk, and not dropped with the contexts.
    pub(super) feed_marks: super::feed::Marks,
    /// The teams of removed vaults that still hold the push token or the device of this
    /// iPhone: each read tries again while the app runs. A lock or a suspend drops them
    /// with their keys.
    leftovers: Vec<Leftover>,
    /// The teams, by relay origin and team ID, whose questions, feed, or push the hosted
    /// relay ended (410 `free_connect_ended` or `hosted_retired`, section 5.10): no call
    /// goes to them again in this process. No secret; not dropped with the contexts, so a
    /// lock and an unlock make no new call.
    ended: BTreeSet<(String, String)>,
    /// By vault: when this iPhone passed the last answer of a Mac on to the Apple Watch
    /// (`watch_switch.rs`). No secret, and not kept on disk.
    watch_contacts: BTreeMap<String, u64>,
}

/// What a removed vault's team still holds of this iPhone, with the device that can take
/// it away.
pub(super) struct Leftover {
    member: Arc<RelayMember>,
    /// The push token (or the push handle) is still in the team.
    token: bool,
    /// The team takes push handles (push-gateway-v1 section 10), not tokens.
    handle: bool,
    /// The device number of this iPhone in a notifications-only team that it did not
    /// leave yet.
    leave: Option<u64>,
    /// The team is the queue of another Mac: a failure waits [`LEFTOVER_PAUSE`].
    queue: bool,
    /// No try before this.
    again: Option<Instant>,
}

impl Leftover {
    fn done(&self) -> bool {
        !self.token && self.leave.is_none()
    }
}

/// What the questions of one vault need, kept while the app runs.
pub(super) struct Context {
    /// The device of the questions team, with its key in memory.
    pub(super) member: Arc<RelayMember>,
    /// What the checks of the cards need, read from the vault.
    pub(super) keys: Arc<Keys>,
    /// The last question sequence seen (section 10.4).
    since: u64,
    /// The questions that the relay returned, by `qid`.
    records: BTreeMap<String, Record>,
    /// A push token change that this team still needs.
    push_due: Option<PushDue>,
    /// The code of the last failed relay call, until one works.
    error: Option<&'static str>,
    /// The agent feeds of the Macs of this team (relay-feed-v1, `feed.rs`).
    pub(super) feed: super::feed::Mirror,
    history_error: bool,
    // At most one old key, solely for retrying a v1 journal migration. NEVER used
    // by Keys::open, signing, registration, or authority checks. Dropped on lock.
    history_migration_key: Option<(String, Zeroizing<Vec<u8>>)>,
    /// The address of the team as the vault has it. None until the vault was read.
    way: Option<Way>,
    /// Only for the queue of another Mac.
    queue: Option<mac_queues::Queue>,
}

impl Context {
    /// The queue of another Mac, not the primary route of the vault.
    pub(super) fn is_queue(&self) -> bool {
        self.queue.is_some()
    }
}

/// The address of a team with its trust: another one is another connection.
#[derive(PartialEq, Eq)]
struct Way {
    relay_url: String,
    pin: Option<String>,
    alt: Vec<String>,
}

impl Way {
    fn of(membership: &RelayMembership) -> Self {
        Self {
            relay_url: membership.relay_url.clone(),
            pin: membership.pin.clone(),
            alt: membership.alt.clone(),
        }
    }
}

#[derive(Clone)]
struct PushToken {
    token: String,
    environment: String,
    bundle_id: String,
    /// The kind of this device at the push gateway: `watch` for the watch core.
    kind: push_gateway::Kind,
    /// The origin of the push gateway of the node teams.
    gateway: String,
    /// The app named the gateway (else [`push_gateway::DEFAULT_GATEWAY`]).
    explicit_gateway: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PushDue {
    Set,
    Clear,
}

/// [`PUSH_FILE`]. `handles` is new in this version of the app; an older app ignores it,
/// and an older file has none.
#[derive(Serialize, Deserialize)]
struct PushFile {
    version: u32,
    clear: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    handles: BTreeMap<String, push_gateway::StoredHandle>,
}

impl State {
    /// The state of a new process, with the vaults and the handles of [`PUSH_FILE`].
    pub(super) fn load(data_dir: &Path) -> Self {
        let file = std::fs::read(data_dir.join(PUSH_FILE))
            .ok()
            .and_then(|text| serde_json::from_slice::<PushFile>(&text).ok())
            .filter(|file| file.version == 1);
        let (clear, handles) = match file {
            Some(file) => (
                file.clear
                    .into_iter()
                    .filter(|slot| valid_slot(slot))
                    .collect(),
                file.handles
                    .into_iter()
                    .filter(|(slot, handle)| valid_slot(slot) && handle.is_valid())
                    .take(push_gateway::MAX_HANDLES)
                    .collect(),
            ),
            None => Default::default(),
        };
        Self {
            push_clear: clear,
            push_handles: handles,
            feed_marks: super::feed::Marks::load(data_dir),
            ..Self::default()
        }
    }

    /// How the push of the team of `vault_id` on `member` goes.
    fn push_route(
        &self,
        vault_id: &str,
        member: &RelayMember,
        kind: push_gateway::Kind,
    ) -> push_gateway::Route {
        let stored = self
            .push_handles
            .get(vault_id)
            .is_some_and(|handle| handle.team_id == member.team_id());
        let explicit = self.push.as_ref().is_some_and(|push| push.explicit_gateway);
        // A pinned origin is a node (node-pairing-v1).
        let pinned = member.url().pin().is_some();
        push_gateway::route(member.relay_url(), kind, pinned, stored, explicit)
    }

    /// The context of `vault_id` while it still has the device `member`: a drop or a new
    /// membership in between ends the call that used it.
    pub(super) fn context_mut(
        &mut self,
        vault_id: &str,
        member: &Arc<RelayMember>,
    ) -> CoreResult<&mut Context> {
        self.contexts
            .get_mut(vault_id)
            .filter(|context| Arc::ptr_eq(&context.member, member))
            .ok_or_else(CoreError::locked)
    }

    /// Keep the context of the slot `vault_id` with new `keys`. Another device of the
    /// questions team (another membership), or another address of it, starts a new context.
    fn keep(
        &mut self,
        vault_id: &str,
        keys: Keys,
        membership: &RelayMembership,
        history_migration_key: Option<(String, Zeroizing<Vec<u8>>)>,
        member: impl FnOnce() -> CoreResult<RelayMember>,
    ) -> CoreResult<()> {
        if let Some(context) = self.contexts.get_mut(vault_id)
            && context.keys.team_id == keys.team_id
            && context.keys.device_id == keys.device_id
            && context.member.public_key() == membership.public_key
            && context
                .way
                .as_ref()
                .is_none_or(|way| *way == Way::of(membership))
        {
            context.keys = Arc::new(keys);
            context.way = Some(Way::of(membership));
            context.history_migration_key = history_migration_key;
            return Ok(());
        }
        self.put(vault_id, Arc::new(member()?), keys);
        if let Some(context) = self.contexts.get_mut(vault_id) {
            context.way = Some(Way::of(membership));
            context.history_migration_key = history_migration_key;
        }
        Ok(())
    }

    /// A new context of `vault_id` with the device `member`.
    fn put(&mut self, vault_id: &str, member: Arc<RelayMember>, keys: Keys) {
        let push_due = if self.push.is_some() {
            Some(PushDue::Set)
        } else if self.push_clear.contains(vault_id) {
            Some(PushDue::Clear)
        } else {
            None
        };
        let context = Context {
            member,
            keys: Arc::new(keys),
            since: 0,
            records: BTreeMap::new(),
            push_due,
            error: None,
            feed: super::feed::Mirror::default(),
            history_error: false,
            history_migration_key: None,
            way: None,
            queue: None,
        };
        // The requests are on again: a push that this team still held is not taken away now.
        let (back, leftovers) =
            std::mem::take(&mut self.leftovers)
                .into_iter()
                .partition(|old: &Leftover| {
                    old.leave.is_none()
                        && old.member.team_id() == context.member.team_id()
                        && old.member.relay_url() == context.member.relay_url()
                });
        self.leftovers = leftovers;
        for old in back {
            old.member.close();
        }
        if let Some(old) = self.contexts.insert(vault_id.to_owned(), context) {
            old.member.close();
        }
    }

    /// Every slot of `vault_id` that something is kept for: the primary route first.
    fn slots_of(&self, vault_id: &str) -> BTreeSet<String> {
        self.contexts
            .keys()
            .chain(self.push_handles.keys())
            .chain(&self.push_clear)
            .filter(|slot| vault_of(slot) == vault_id)
            .cloned()
            .collect()
    }

    /// Forget every context of `vault_id`: its vault has no questions team now. Returns
    /// whether [`PUSH_FILE`] changed.
    fn forget(&mut self, vault_id: &str) -> bool {
        let mut changed = false;
        for slot in self.slots_of(vault_id) {
            changed |= self.forget_slot(&slot);
        }
        changed
    }

    /// Forget one route: its context, its prepared answers, and its push handle. Returns
    /// whether [`PUSH_FILE`] changed.
    fn forget_slot(&mut self, slot: &str) -> bool {
        if let Some(old) = self.contexts.remove(slot) {
            old.member.close();
        }
        self.access_prepared.retain(|(held, _), _| held != slot);
        self.credential_prepared.retain(|(held, _), _| held != slot);
        self.declaration_prepared
            .retain(|(held, _), _| held != slot);
        let handle = self.push_handles.remove(slot).is_some();
        self.push_clear.remove(slot) || handle
    }

    /// Whether the hosted relay ended the free paths of the team of `member`.
    pub(super) fn is_ended(&self, member: &RelayMember) -> bool {
        self.ended
            .contains(&(member.relay_url().to_owned(), member.team_id().to_owned()))
    }

    /// Note that the hosted relay ended the team of `member`, when `error` says so.
    /// Returns whether it did.
    pub(super) fn note_ended(&mut self, member: &RelayMember, error: &CoreError) -> bool {
        if error.code != RELAY_ENDED {
            return false;
        }
        self.ended
            .insert((member.relay_url().to_owned(), member.team_id().to_owned()));
        true
    }

    /// Whether a context of a device that was not removed is of an ended team.
    pub(super) fn any_ended(&self) -> bool {
        self.contexts
            .values()
            .any(|context| !context.keys.is_removed() && self.is_ended(&context.member))
    }

    /// The slots whose context holds `qid`.
    fn owners(&self, qid: &str) -> Vec<String> {
        self.contexts
            .iter()
            .filter(|(_, context)| context.records.contains_key(qid))
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// What a close took out of the questions, ended after the locks are released.
#[must_use]
pub(super) struct Ended {
    members: Vec<Arc<RelayMember>>,
    waits: Vec<Arc<Cancel>>,
    attach: Option<Attaching>,
    watch_connect: Option<watch::Connecting>,
}

impl Ended {
    pub(super) fn finish(self) {
        for member in self.members {
            member.close();
        }
        for wait in self.waits {
            wait.close();
        }
        if let Some(attach) = self.attach {
            let _ = attach.pending.cancel();
        }
        if let Some(connecting) = self.watch_connect {
            connecting.cancel();
        }
    }
}

/// The selected vault, as the questions calls see it.
pub(super) enum Selected {
    Unlocked(String),
    Locked(String),
    None,
}

impl Selected {
    pub(super) fn id(&self) -> Option<&str> {
        match self {
            Self::Unlocked(id) | Self::Locked(id) => Some(id),
            Self::None => None,
        }
    }

    /// Why a call that needs a context of the selected vault has none.
    pub(super) fn missing(&self) -> CoreError {
        match self {
            Self::Unlocked(_) => no_questions(),
            Self::Locked(_) => CoreError::locked(),
            Self::None => CoreError::no_vault(),
        }
    }
}

/// The device, the keys, and the vault of one context, for one call.
struct Using {
    /// The slot of the context.
    slot: String,
    vault_id: String,
    member: Arc<RelayMember>,
    keys: Arc<Keys>,
}

/// A question as the relay returned it.
#[derive(Debug, Clone, Deserialize)]
struct Record {
    qid: String,
    seq: u64,
    to: String,
    from_device_id: u64,
    #[serde(default)]
    from_device_name: String,
    key_id: String,
    nonce: String,
    ciphertext: String,
    created_at: u64,
    expires_at: u64,
    state: String,
    #[serde(default)]
    settled_at: Option<u64>,
    #[serde(default)]
    settle: Option<Sealed>,
    /// The kind of the answer this iPhone posted, for "Sent. Waiting for …".
    #[serde(skip)]
    answered: Option<&'static str>,
}

#[derive(Debug, Clone, Deserialize)]
struct Sealed {
    key_id: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Deserialize)]
struct ListAnswer {
    seq: u64,
    #[serde(default)]
    questions: Vec<Record>,
}

/// A join of a notifications-only team.
struct Attaching {
    pending: PendingJoin,
    channel: Option<apassy::relay::pairing::PairingChannel>,
    answer_key: Option<Vec<u8>>,
    device_name: String,
    /// The device key of the removed membership of this iPhone that the new key replaces.
    replaces: Option<Vec<u8>>,
    vault_id: String,
    team: String,
    words: Vec<String>,
    expires_at: u64,
}

impl Attaching {
    fn view(&self, state: &'static str) -> AttachOut {
        AttachOut {
            state,
            team: self.team.clone(),
            words: self.words.clone(),
            expires_at: self.expires_at,
        }
    }
}

// ---- Answers of the calls. ----

#[derive(Serialize)]
struct AttachOut {
    /// `waiting` until the Mac confirms, then `attached`.
    state: &'static str,
    team: String,
    words: Vec<String>,
    expires_at: u64,
}

#[derive(Serialize)]
struct StatusOut {
    /// Whether the vault has a questions team.
    enabled: bool,
    team_id: Option<String>,
    relay_device_id: Option<u64>,
    /// This iPhone's `trusted_device` row.
    device_uuid: Option<String>,
    /// The registered answer key, b64u, when there is one.
    answer_key: Option<String>,
    /// Whether the vault holds a question key.
    has_key: bool,
    /// Whether the vault holds the row of this iPhone (written by the Mac that confirmed
    /// it). Without it the iPhone cannot answer yet.
    registered: bool,
    /// The owner removed this iPhone on a Mac: it needs a new `join_attach`.
    removed: bool,
    /// The hosted relay ended the questions of this team (410 `free_connect_ended` or
    /// `hosted_retired`): no call goes to it again; the iPhone pairs again from the Mac.
    /// Absent otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    relay_ended: bool,
    /// The questions team is on a node (a pinned origin, node-pairing-v1): its origin, for
    /// "via your Mac". Absent for a hosted relay.
    #[serde(skip_serializing_if = "Option::is_none")]
    node: Option<NodeOut>,
}

/// The node of a questions team, as the app shows it.
#[derive(Serialize)]
struct NodeOut {
    /// The origin that this iPhone stores and signs: `https://<Tailscale IPv4>:<port>`.
    origin: String,
    /// The six node words of the pin (node-pairing-v1 section 4a), for a visual check.
    /// Absent when the stored pin text is not a canonical pin.
    #[serde(skip_serializing_if = "Option::is_none")]
    node_words: Option<String>,
}

impl StatusOut {
    fn off() -> Self {
        Self {
            enabled: false,
            team_id: None,
            relay_device_id: None,
            device_uuid: None,
            answer_key: None,
            has_key: false,
            registered: false,
            removed: false,
            relay_ended: false,
            node: None,
        }
    }

    fn of(keys: &Keys, relay_ended: bool) -> Self {
        Self {
            enabled: true,
            team_id: Some(keys.team_id.clone()),
            relay_device_id: Some(keys.device_id),
            device_uuid: keys.own.as_ref().map(|own| own.uuid.clone()),
            answer_key: keys
                .own
                .as_ref()
                .and_then(|own| own.answer_key.as_deref())
                .map(encode_b64u),
            has_key: keys.key.is_some(),
            registered: keys.own.is_some(),
            removed: keys.is_removed(),
            relay_ended: relay_ended && !keys.is_removed(),
            node: keys.node_origin.clone().map(|origin| NodeOut {
                origin,
                node_words: keys.node_words.clone(),
            }),
        }
    }
}

#[derive(Serialize)]
struct ListOut {
    /// The selected vault, as before several vaults (an older app reads only this).
    status: StatusOut,
    /// One entry for each context.
    vaults: Vec<VaultOut>,
    /// The questions of every context, newest first.
    questions: Vec<QuestionOut>,
}

#[derive(Serialize)]
struct VaultOut {
    vault_id: String,
    vault_name: String,
    selected: bool,
    /// The vault is open now: its keys are read from it at each call. Else they are
    /// those of its last unlock in this session.
    unlocked: bool,
    status: StatusOut,
    /// The code of the last failed relay call of this vault, until one works.
    error: Option<&'static str>,
    /// The other Macs that serve their own requests. Absent without one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    macs: Vec<QueueOut>,
}

/// The queue of another Mac, beside the primary route of its vault.
#[derive(Serialize)]
struct QueueOut {
    team_id: String,
    mac_name: String,
    /// The code of the last failed call to this Mac, until one works.
    error: Option<&'static str>,
}

#[derive(Serialize)]
struct QuestionOut {
    qid: String,
    /// The vault whose questions team carries the question; an answer goes to it.
    vault_id: String,
    vault_name: String,
    /// The team that carries it: an answer names it, because two Macs of one vault can have a
    /// question with this ID.
    team_id: String,
    /// The team is the own queue of the asking Mac, not the primary route of the vault.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    own_queue: bool,
    /// `open`, `settled`, or `expired`.
    state: &'static str,
    /// The asking Mac: the card's name when the card opens, else the relay's.
    asker_name: String,
    created_at: u64,
    expires_at: u64,
    /// The text for the owner when the card cannot be shown.
    problem: Option<&'static str>,
    /// The card of a run (card v1).
    card: Option<CardOut>,
    /// The card of a connect request (card v2 `kind = connect`, contract section 7.4).
    /// A question has a `card` or a `connect`, never both.
    connect: Option<ConnectOut>,
    settle: Option<SettleOut>,
    /// The kind of the answer this iPhone sent.
    answered: Option<&'static str>,
}

#[derive(Serialize)]
struct CardOut {
    asker_device: String,
    created_at: u64,
    run: RunOut,
    question: QuestionInfoOut,
    digest: String,
}

/// A connect request: a remote agent asks to connect to the asking Mac.
#[derive(Serialize)]
struct ConnectOut {
    asker_device: String,
    created_at: u64,
    /// The connect request ID of the node.
    id: String,
    client_name: String,
    mac_name: String,
    code: String,
    expires_at: u64,
    digest: String,
    /// Where the code goes back: the host of the redirect URI (review 0.5.16). `None`
    /// for a card of a Mac before 0.5.16.
    redirect_host: Option<String>,
    /// The line of the card: "Returns to <host>", or "Returns to a program on a computer
    /// (localhost)" for a loopback host. `None` without a host.
    returns_to: Option<String>,
    /// True when the code goes back to a program on a computer (`localhost`): the card
    /// shows the line as a warning.
    local_redirect: bool,
}

#[derive(Serialize)]
struct RunOut {
    id: String,
    agent: String,
    command: Vec<String>,
    cwd: String,
    env_names: Vec<String>,
    purpose: String,
    risk: String,
    user_request: String,
    request_source: String,
    agent_request: String,
    remember: Option<RememberOut>,
    /// The hosts that the command names. Nothing limits the run to them.
    hosts: Vec<String>,
    /// Who wrote `purpose`: `agent`, `apassy`, or `both`.
    purpose_author: &'static str,
}

#[derive(Serialize)]
struct RememberOut {
    pattern: String,
    approvals: u32,
    needed: u32,
}

#[derive(Serialize)]
struct QuestionInfoOut {
    items: Vec<ItemOut>,
    project: Option<ProjectOut>,
    action: String,
    /// `action`, `send_mail` for one mail of an approved mail task, or `capture`.
    effect: String,
    production: bool,
    why: String,
    valid_answers: Vec<String>,
}

#[derive(Serialize)]
struct ItemOut {
    item_id: String,
    name: String,
    production: bool,
    unconfirmed: bool,
    always_ask: bool,
}

#[derive(Serialize)]
struct ProjectOut {
    /// The key for display (shortened): the core fills in the exact key of an answer.
    key: String,
    label: String,
}

#[derive(Serialize)]
struct SettleOut {
    outcome: String,
    device_name: Option<String>,
    device_kind: Option<String>,
    kind: Option<String>,
    at: u64,
    replaced_by: Option<String>,
}

#[derive(Serialize)]
struct Waited {
    changed: bool,
}

#[derive(Serialize)]
struct Prepared {
    time: u64,
    answer_string: String,
    needs_face_id: bool,
}

#[derive(Serialize)]
struct Sent {
    id: u64,
    at: u64,
    kind: &'static str,
}

#[derive(Serialize)]
struct Registered {
    device_uuid: String,
    team_id: String,
    relay_device_id: u64,
}

#[derive(Serialize)]
struct TokenSet {
    /// Of the selected vault when its team took the token, else of the first that did.
    device_id: u64,
    updated_at: u64,
    vaults: Vec<PushOut>,
}

#[derive(Serialize)]
struct PushOut {
    vault_id: String,
    device_id: Option<u64>,
    updated_at: Option<u64>,
    /// The code of the failure; the core tries again at the next relay call of the vault.
    error: Option<&'static str>,
}

#[derive(Serialize)]
struct TokenCleared {
    /// The vaults whose team dropped the token now.
    cleared: Vec<String>,
    /// The vaults whose team may still hold it: cleared when the vault opens.
    pending: Vec<String>,
}

#[derive(Serialize)]
struct VaultOpened {
    vault_id: String,
    status: StatusOut,
}

// ---- Requests. ----

#[derive(Deserialize)]
struct Qid {
    qid: String,
    #[serde(default)]
    vault_id: Option<String>,
    #[serde(default)]
    team_id: Option<String>,
}

#[derive(Deserialize)]
struct AnswerIn {
    #[serde(default)]
    comment: Option<String>,
    qid: String,
    /// The vault of the question (`Question.vault_id`). Without it, the vault whose
    /// context holds `qid`.
    #[serde(default)]
    vault_id: Option<String>,
    /// The team of the question (`Question.team_id`). Without it, the one route that holds
    /// `qid`; two of them are an error.
    #[serde(default)]
    team_id: Option<String>,
    kind: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    project_key: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    time: Option<u64>,
    /// b64u DER, by the answer key (Swift, after Face ID).
    #[serde(default)]
    signature: Option<String>,
}

// ---- Errors. ----

/// The code of [`relay_ended`].
pub(super) const RELAY_ENDED: &str = "relay_ended";

/// The hosted relay ended the free questions, feed, and push of this team (410
/// `free_connect_ended` or `hosted_retired`): the iPhone pairs again from the Mac. No
/// plan, price, or purchase (plan s7 section 6).
pub(super) fn relay_ended() -> CoreError {
    CoreError::new(
        RELAY_ENDED,
        "Approvals through this relay have ended. Pair this iPhone again from Apassy on your Mac.",
    )
}

/// Whether a relay answer is the end of the free paths of the hosted relay.
pub(super) fn ended_answer(status: u16, code: &str) -> bool {
    status == 410 && matches!(code, "free_connect_ended" | "hosted_retired")
}

fn no_questions() -> CoreError {
    CoreError::new(
        "no_questions",
        "Requests are off for this vault on this device. Turn them on in Settings > Devices.",
    )
}

fn not_registered() -> CoreError {
    CoreError::new(
        "not_registered",
        "This iPhone cannot answer yet: the Mac that confirmed it writes its keys into the vault, and the vault must sync to this iPhone first.",
    )
}

fn removed() -> CoreError {
    CoreError::new(
        "removed",
        "This device was removed from questions. To answer again, connect it again with a new link from a Mac.",
    )
}

/// `join_attach` for a vault whose relay still accepts this iPhone. On the Mac, the row
/// "Syncs vaults" is the Connect account: the text names the other row.
fn still_connected() -> CoreError {
    CoreError::invalid(
        "This iPhone is still connected. On the Mac, open Settings > Devices, remove the iPhone in the row “Answers requests”, then make a new code.",
    )
}

fn answer_key_changed() -> CoreError {
    CoreError::new(
        "answer_key_changed",
        "The answer key of this iPhone changed. On a Mac, remove this iPhone in Settings > Devices, then connect it again.",
    )
}

/// [`answer_key_changed`] for the device of `role`.
fn answer_key_changed_for(role: Role) -> CoreError {
    match role {
        Role::Watch => CoreError::new(
            "answer_key_changed",
            "The key of this watch changed, or a Mac registered it as another device. On a Mac, remove this watch in Settings > Devices, then connect it again.",
        ),
        Role::App | Role::Autofill => answer_key_changed(),
    }
}

/// The kind of the own `trusted_device` row of the device of `role`: `watch` for the
/// Apple Watch core, else `iphone` (ADR 0039 section 2).
fn own_kind(role: Role) -> TrustedDeviceKind {
    match role {
        Role::Watch => TrustedDeviceKind::Watch,
        Role::App | Role::Autofill => TrustedDeviceKind::Iphone,
    }
}

/// The error of a join request (`PendingJoin::request`) for the owner.
fn join_link_error(error: SyncError) -> CoreError {
    match CoreError::from(error) {
        error if matches!(error.code, "removed" | "not_found") => CoreError::new(
            "link_invalid",
            "This link does not work: it was used, it expired, or it is not valid. Make a new link on the Mac.",
        ),
        error => error,
    }
}

/// The `device_name` of a link that carries the answer key `answer_key` (b64u, X9.63):
/// the confirming Mac writes the row of this iPhone from it.
pub(super) fn link_name_with_key(name: &str, answer_key: &str) -> CoreResult<String> {
    decode_b64u(answer_key)
        .and_then(|key| apassy::questions::device_link::link_device_name(name, &key))
        .ok_or_else(|| CoreError::invalid("The answer key is not a P-256 public key."))
}

fn unreadable(message: &'static str) -> CoreError {
    CoreError::new("unreadable", message)
}

/// The error of a relay call for the owner (section 13, step 4).
fn call_error(error: RelayCallError) -> CoreError {
    match error {
        RelayCallError::Unreachable => SyncError::RelayUnreachable.into(),
        RelayCallError::Sync(error) => error.into(),
        RelayCallError::Relay { status, code } if ended_answer(status, &code) => relay_ended(),
        RelayCallError::Relay { status, code } => match (status, code.as_str()) {
            (409, "question_settled") => {
                CoreError::new("already_answered", "Already answered on another device.")
            }
            (409, "question_expired") | (404, _) => {
                CoreError::new("expired", "This question expired.")
            }
            (403, "not_routed") => {
                CoreError::new("not_routed", "This device cannot answer this question.")
            }
            (403, "too_many_answers") => CoreError::new(
                "too_many_answers",
                "This iPhone answered this question three times. Answer on the Mac.",
            ),
            (409, "push_unavailable") => CoreError::new(
                "push_unavailable",
                "This relay sends no notifications. Questions show while Apassy is open.",
            ),
            (401, _) => SyncError::RemovedFromRelay.into(),
            (413, _) => CoreError::new("too_large", "The answer is too large for the relay."),
            (429, _) => CoreError::new(
                "rate_limited",
                "The relay asks Apassy to wait. Try again later.",
            ),
            (503, _) | (500..=599, _) => SyncError::RelayUnreachable.into(),
            _ => CoreError::internal("The relay refused the request."),
        },
    }
}

/// The error of an answer that `member` could not deliver. A pinned address is the node of a Mac,
/// reached directly or through Apassy Connect: its texts name no relay. A hosted relay keeps its
/// own words. The code is the same for both.
fn answer_error(member: &RelayMember, error: CoreError) -> CoreError {
    if member.url().pin().is_some() {
        requests::without_relay(error)
    } else {
        error
    }
}

/// The membership that carries the questions of `vault`: the one with the purpose
/// `questions`, else the relay sync membership. A sync row without a private key is a vault
/// store of an Apassy Connect account (`key_source=account`): it carries no questions.
fn questions_membership(vault: &Vault) -> CoreResult<Option<RelayMembership>> {
    let mut memberships = vault.relay_memberships()?;
    let at = memberships
        .iter()
        .position(|m| m.purposes.contains(&MembershipPurpose::Questions))
        .or_else(|| {
            memberships.iter().position(|m| {
                m.purposes.contains(&MembershipPurpose::Sync) && !m.key_pkcs8.is_empty()
            })
        });
    Ok(at.map(|at| memberships.swap_remove(at)))
}

/// This iPhone's row: the live trusted device whose `sign_key` is the key of the
/// membership.
fn own_device(vault: &Vault, sign_key: &[u8]) -> CoreResult<Option<TrustedDevice>> {
    Ok(vault
        .trusted_devices()?
        .into_iter()
        .find(|device| device.sign_key == sign_key))
}

/// The question key of the vault with its `key_id` (`Vault::question_key`, the one API
/// of the key). A row of another length is no key here: the iPhone never makes one.
fn question_key(vault: &Vault) -> CoreResult<Option<(String, Zeroizing<Vec<u8>>)>> {
    match vault.question_key() {
        Ok(key) => Ok(key.map(|key| (key.key_id(), Zeroizing::new(key.bytes().to_vec())))),
        Err(error) if error.kind() == apassy::vault::VaultErrorKind::Storage => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// What a check of the cards needs from the vault, read under the vault mutex and kept
/// in the context of the vault.
pub(super) struct Keys {
    vault_identity: String,
    pub(super) team_id: String,
    /// The device number of this iPhone in the questions team.
    pub(super) device_id: u64,
    pub(super) key: Option<(String, Zeroizing<Vec<u8>>)>,
    pub(super) devices: Vec<TrustedDevice>,
    pub(super) own: Option<TrustedDevice>,
    /// The key of the membership is the key of a removed device.
    removed: bool,
    /// The team is a notifications-only team (plan §A7): it carries no relay sync.
    questions_only: bool,
    /// The origin of the team when it is on a node (the membership has a pin).
    node_origin: Option<String>,
    /// The node words of the pin of that membership (`apassy::net::pin::Pin::words`).
    node_words: Option<String>,
}

impl Keys {
    /// The key of the membership belongs to a removed row: the owner took this iPhone
    /// out, and it asks the relay nothing.
    pub(super) fn is_removed(&self) -> bool {
        self.own.is_none() && self.removed
    }

    /// This iPhone's row, or why it cannot answer.
    pub(super) fn own_row(&self) -> CoreResult<TrustedDevice> {
        match &self.own {
            Some(own) => Ok(own.clone()),
            None if self.removed => Err(removed()),
            None => Err(not_registered()),
        }
    }

    /// [`Self::own_row`] of the kind of the device of `role`. A row of another kind (the
    /// relay changed the marker of the link, or the row is of another device) cannot
    /// answer here: `answer_key_changed`.
    pub(super) fn own_row_as(&self, role: Role) -> CoreResult<TrustedDevice> {
        let own = self.own_row()?;
        if own.kind != own_kind(role) {
            return Err(answer_key_changed_for(role));
        }
        Ok(own)
    }
}

impl Keys {
    /// Open and check the run card of `record` (section 7.3). A connect card is not one:
    /// the request history and the run answers never take it.
    fn open(&self, record: &Record) -> Result<envelope::Card, &'static str> {
        match self.open_any(record)? {
            AnyCard::Run(card) => Ok(*card),
            AnyCard::Connect(_) => Err(UPDATE),
        }
    }

    /// Open and check the card of `record` of either kind: a run (section 7.3) or a
    /// connect request (section 7.4).
    fn open_any(&self, record: &Record) -> Result<AnyCard, &'static str> {
        let Some((key_id, key)) = &self.key else {
            return Err(SYNC_FIRST);
        };
        if *key_id != record.key_id {
            return Err(SYNC_FIRST);
        }
        let (Some(nonce), Some(ciphertext)) =
            (decode_b64u(&record.nonce), decode_b64u(&record.ciphertext))
        else {
            return Err(READ_FAILED);
        };
        let aad = envelope::card_aad(
            &self.team_id,
            &record.qid,
            &record.key_id,
            &record.to,
            record.expires_at,
        );
        let plaintext = envelope::open(key, &nonce, &aad, &ciphertext).ok_or(READ_FAILED)?;
        let card =
            envelope::parse_any_card(&plaintext, &record.qid).map_err(|refusal| match refusal {
                CardRefusal::Update => UPDATE,
                CardRefusal::Unreadable => READ_FAILED,
            })?;
        // Check 5: the asker is a live trusted device of this vault, with the relay
        // device id of the record when its row has one for this team. A connect request
        // comes from a Mac only (section 7.4, check 4).
        let (asker, connect) = match &card {
            AnyCard::Run(card) => (&card.asker.device, false),
            AnyCard::Connect(card) => (&card.asker.device, true),
        };
        let asker_ok = self.devices.iter().any(|device| {
            device.uuid == *asker
                && (!connect || device.kind == TrustedDeviceKind::Mac)
                && device
                    .relay_devices
                    .get(&self.team_id)
                    .is_none_or(|id| *id == record.from_device_id)
        });
        if !asker_ok {
            return Err(READ_FAILED);
        }
        Ok(card)
    }

    /// The settle of `record`, when it opens.
    fn settle(&self, record: &Record) -> Option<envelope::Settle> {
        let sealed = record.settle.as_ref()?;
        let (key_id, key) = self.key.as_ref()?;
        if *key_id != sealed.key_id {
            return None;
        }
        let aad = envelope::settle_aad(&self.team_id, &record.qid, &sealed.key_id);
        let plaintext = envelope::open(
            key,
            &decode_b64u(&sealed.nonce)?,
            &aad,
            &decode_b64u(&sealed.ciphertext)?,
        )?;
        envelope::parse_settle(&plaintext, &record.qid)
    }
}

fn card_out(card: &envelope::Card) -> CardOut {
    let text = |value: &str| envelope::shown(value, usize::MAX);
    CardOut {
        asker_device: card.asker.device.clone(),
        created_at: card.created_at,
        run: RunOut {
            id: card.run.id.to_string(),
            agent: envelope::shown(&card.run.agent, SHOWN_NAME),
            command: card.run.command.iter().map(|arg| text(arg)).collect(),
            cwd: envelope::shown(&card.run.cwd, SHOWN_PATH),
            env_names: card.run.env_names.iter().map(|name| text(name)).collect(),
            purpose: text(&card.run.purpose),
            risk: text(&card.run.risk),
            user_request: text(&card.run.user_request),
            request_source: text(&card.run.request_source),
            agent_request: text(&card.run.agent_request),
            remember: card.run.remember.as_ref().map(|offer| RememberOut {
                pattern: text(&offer.pattern),
                approvals: offer.approvals,
                needed: offer.needed,
            }),
            hosts: effect::destinations(&card.run.command)
                .iter()
                .map(|host| text(host))
                .collect(),
            purpose_author: effect::author(
                &card.run.command,
                &card.run.cwd,
                !card.question.item_ids.is_empty(),
            )
            .as_str(),
        },
        question: QuestionInfoOut {
            items: card
                .question
                .items
                .iter()
                .map(|item| ItemOut {
                    item_id: item.item_id.to_string(),
                    name: envelope::shown(&item.name, SHOWN_NAME),
                    production: item.production,
                    unconfirmed: item.unconfirmed,
                    always_ask: item.always_ask,
                })
                .collect(),
            project: card.question.project.as_ref().map(|project| ProjectOut {
                key: envelope::shown(&project.key, SHOWN_PATH),
                label: envelope::shown(&project.label, SHOWN_NAME),
            }),
            action: card.question.action.clone(),
            effect: effect::of_run(
                &card.run.command,
                &card.run.cwd,
                !card.question.item_ids.is_empty(),
                &card.question.action,
            )
            .to_owned(),
            production: card.question.production,
            why: text(&card.question.why),
            valid_answers: card.question.valid_answers.clone(),
        },
        digest: card.digest.clone(),
    }
}

fn connect_out(card: &ConnectCard) -> ConnectOut {
    ConnectOut {
        asker_device: card.asker.device.clone(),
        created_at: card.created_at,
        id: card.connect.id.clone(),
        client_name: envelope::shown(&card.connect.client_name, SHOWN_NAME),
        mac_name: envelope::shown(&card.connect.mac_name, SHOWN_NAME),
        code: envelope::shown(&card.connect.code, SHOWN_NAME),
        expires_at: card.connect.expires_at,
        digest: card.digest.clone(),
        redirect_host: card
            .connect
            .redirect_host
            .as_deref()
            .map(|host| envelope::shown(host, SHOWN_PATH)),
        returns_to: card.connect.redirect_host.as_deref().map(|host| {
            envelope::shown(
                &apassy::questions::envelope::connect_returns_to(host),
                SHOWN_PATH,
            )
        }),
        local_redirect: card
            .connect
            .redirect_host
            .as_deref()
            .is_some_and(apassy::questions::envelope::is_local_redirect_host),
    }
}

/// The asking Mac's name of `card`.
fn asker_name(card: &AnyCard) -> &str {
    match card {
        AnyCard::Run(card) => &card.asker.name,
        AnyCard::Connect(card) => &card.asker.name,
    }
}

/// The state of `record` on this iPhone's clock: an open question past its expiry is
/// expired.
fn state_of(record: &Record, at: u64) -> &'static str {
    match record.state.as_str() {
        "settled" => "settled",
        "open" if at < record.expires_at => "open",
        _ => "expired",
    }
}

fn wrong_vault() -> CoreError {
    CoreError::new(
        "wrong_vault",
        "This question is of another vault. Answer it from the list of questions.",
    )
}

/// A vault on this iPhone without a context: it was not unlocked in this session.
pub(super) fn not_open(known: bool) -> CoreError {
    if known {
        CoreError::new(
            "locked",
            "Unlock this vault on this iPhone to read its questions.",
        )
    } else {
        CoreError::new("no_vault", "This vault is not on this iPhone.")
    }
}

/// The membership of the questions team of `vault` and what the checks need, or None
/// when the vault has no questions team. `role`: a watch knows only the devices of its last
/// handoff.
fn read_keys(vault: &Vault, role: Role) -> CoreResult<Option<(RelayMembership, Keys)>> {
    let Some(membership) = questions_membership(vault)? else {
        return Ok(None);
    };
    let own = own_device(vault, &membership.public_key)?;
    // The owner turned the requests of this device off (connect-requests-v1 section 9): the
    // vault keeps its keys and its row, and this device asks the relay nothing.
    if requests::turned_off(vault, own.as_ref())? {
        return Ok(None);
    }
    let mut devices = vault.trusted_devices()?;
    if role == Role::Watch {
        mac_queues::only_handed(vault, &mut devices)?;
    }
    let keys = Keys {
        vault_identity: vault.sync_identity()?.vault_id,
        own,
        removed: vault.trusted_key_removed(&membership.public_key)?,
        devices,
        key: question_key(vault)?,
        team_id: membership.team_id.clone(),
        device_id: membership.device_id,
        node_origin: membership
            .pin
            .as_ref()
            .map(|_| membership.relay_url.clone()),
        node_words: membership
            .pin
            .as_deref()
            .and_then(apassy::net::pin::parse)
            .map(|pin| pin.words()),
        questions_only: membership
            .purposes
            .iter()
            .all(|purpose| *purpose == MembershipPurpose::Questions),
    };
    Ok(Some((membership, keys)))
}

fn settle_out(settle: envelope::Settle) -> SettleOut {
    SettleOut {
        outcome: settle.outcome,
        device_name: settle
            .device_name
            .map(|name| envelope::shown(&name, SHOWN_NAME)),
        device_kind: settle.device_kind,
        kind: settle.kind,
        at: settle.at,
        replaced_by: settle.replaced_by,
    }
}

/// The question of `record` in the list, with its card when every check passed.
fn question_out(
    slot: &str,
    vault_name: &str,
    keys: &Keys,
    record: &Record,
    at: u64,
) -> QuestionOut {
    let (card, problem) = match keys.open_any(record) {
        Ok(card) => (Some(card), None),
        Err(problem) => (None, Some(problem)),
    };
    QuestionOut {
        qid: record.qid.clone(),
        vault_id: vault_of(slot).to_owned(),
        vault_name: vault_name.to_owned(),
        team_id: keys.team_id.clone(),
        own_queue: queue_team(slot).is_some(),
        state: state_of(record, at),
        asker_name: card.as_ref().map_or_else(
            || envelope::shown(&record.from_device_name, SHOWN_NAME),
            |card| envelope::shown(asker_name(card), SHOWN_NAME),
        ),
        created_at: record.created_at,
        expires_at: record.expires_at,
        problem,
        card: match &card {
            Some(AnyCard::Run(card)) => Some(card_out(card)),
            _ => None,
        },
        connect: match &card {
            Some(AnyCard::Connect(card)) => Some(connect_out(card)),
            _ => None,
        },
        settle: keys.settle(record).map(settle_out),
        answered: record.answered,
    }
}

/// Wait for the `open` reads that run. Once one worked, the others get [`SLOW_MAC`] more, and
/// then `cancel` ends them.
fn leave_the_slow(finished: &std::sync::mpsc::Receiver<bool>, mut open: usize, cancel: &Cancel) {
    use std::sync::mpsc::RecvTimeoutError;
    let mut end: Option<Instant> = None;
    while open > 0 {
        let next = match end {
            None => finished.recv().map_err(RecvTimeoutError::from),
            Some(end) => finished.recv_timeout(end.saturating_duration_since(Instant::now())),
        };
        match next {
            Ok(worked) => {
                open -= 1;
                if worked && end.is_none() {
                    end = Some(Instant::now() + SLOW_MAC);
                }
            }
            Err(RecvTimeoutError::Timeout) => return cancel.close(),
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

impl Core {
    fn history_provider(&self) -> CoreResult<&dyn super::request_history::HistoryKeyProvider> {
        if !self.request_history_enabled {
            return Err(CoreError::new(
                "history_storage_unavailable",
                "Local history storage is unavailable. Retry when storage is ready.",
            ));
        }
        self.history_key_provider.as_deref().ok_or_else(|| {
            CoreError::new(
                "history_storage_unavailable",
                "The device's history key provider is unavailable.",
            )
        })
    }

    // All callers hold the questions mutex and a live, authorized context. Provider
    // output lives only for this operation; no local key survives lock or suspension.
    fn history_load(
        &self,
        vault_id: &str,
        key_id: &str,
        key: &[u8],
        at: u64,
    ) -> CoreResult<super::request_history::Journal> {
        super::request_history::load_local(
            &self.paths.data_dir,
            vault_id,
            Some((key_id, key)),
            self.history_provider()?,
            at,
        )
    }

    fn history_save(
        &self,
        vault_id: &str,
        _key_id: &str,
        _key: &[u8],
        journal: &super::request_history::Journal,
    ) -> CoreResult<()> {
        super::request_history::save_local(
            &self.paths.data_dir,
            vault_id,
            self.history_provider()?,
            journal,
        )
    }

    fn history_load_context(
        &self,
        vault_id: &str,
        context: &Context,
        at: u64,
    ) -> CoreResult<super::request_history::Journal> {
        let key = context
            .history_migration_key
            .as_ref()
            .or(context.keys.key.as_ref())
            .ok_or_else(CoreError::locked)?;
        let result = self.history_load(vault_id, &key.0, &key.1, at);
        if result
            .as_ref()
            .is_err_and(|error| error.code == "history_migration_blocked")
            && let Some(current) = &context.keys.key
            && current.0 != key.0
        {
            return self.history_load(vault_id, &current.0, &current.1, at);
        }
        result
    }

    fn migrate_history_before_capture(
        &self,
        state: &mut State,
        vault_id: &str,
        new: &Keys,
    ) -> Option<(String, Zeroizing<Vec<u8>>)> {
        if !(self.request_history_enabled || self.request_history_required) || new.is_removed() {
            return None;
        }
        // Retain only the journal migration key through transient errors. The new
        // Keys always replaces relay authority, even while this migration is pending.
        let context = state.contexts.get(vault_id);
        let mut candidate = context
            .and_then(|context| context.history_migration_key.as_ref())
            .or_else(|| {
                context
                    .filter(|context| !context.keys.is_removed())
                    .and_then(|context| context.keys.key.as_ref())
            })
            .or(new.key.as_ref())?
            .clone();
        let mut result = self.history_load(vault_id, &candidate.0, &candidate.1, now());
        if result
            .as_ref()
            .is_err_and(|error| error.code == "history_migration_blocked")
            && let Some(current) = &new.key
            && current.0 != candidate.0
        {
            candidate = current.clone();
            result = self.history_load(vault_id, &candidate.0, &candidate.1, now());
        }
        let may_need_legacy =
            match super::request_history::legacy_key_id(&self.paths.data_dir, vault_id) {
                Ok(Some(key_id)) => key_id == candidate.0,
                Ok(None) => false,
                Err(_) => true, // Do not discard the only candidate during transient I/O.
            };
        let retained = (result.is_err() && may_need_legacy).then_some(candidate);
        if let Some(context) = state.contexts.get_mut(vault_id) {
            context.history_error = result.is_err();
        }
        retained
    }

    pub(super) fn questions_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "questions_list" => Ok(ok(&self.questions_list()?)),
            "request_history" => self.request_history(),
            "clear_request_history" => {
                #[derive(Deserialize)]
                struct Clear {
                    vault_id: String,
                }
                let Clear { vault_id } = params(request)?;
                self.questions_refresh()?;
                let mut state = guard(&self.questions);
                let context = state
                    .contexts
                    .get(&vault_id)
                    .filter(|context| !context.keys.is_removed())
                    .ok_or_else(CoreError::locked)?;
                let journal = self.history_load_context(&vault_id, context, now())?;
                if journal.entries.iter().any(|entry| {
                    entry.attempted_at.is_some()
                        && entry.outcome.is_none()
                        && entry.expires_at > now()
                }) {
                    return Err(CoreError::new(
                        "history_pending",
                        "Wait for the pending request to finish before clearing this vault's history.",
                    ));
                }
                self.clear_access_history(&vault_id)?;
                super::request_history::remove(&self.paths.data_dir, &vault_id)?;
                for (slot, context) in &mut state.contexts {
                    if vault_of(slot) == vault_id {
                        context.history_error = false;
                    }
                }
                Ok(ok(&Empty {}))
            }
            "questions_wait" => {
                #[derive(Deserialize)]
                struct Wait {
                    timeout: u64,
                }
                let Wait { timeout } = params(request)?;
                let changed = self.questions_wait(Duration::from_secs(timeout.clamp(1, 25)))?;
                Ok(ok(&Waited { changed }))
            }
            "questions_unlock" => {
                #[derive(Deserialize)]
                struct Unlock {
                    vault_id: String,
                    passphrase: Secret,
                }
                let Unlock {
                    vault_id,
                    passphrase,
                } = params(request)?;
                Ok(ok(&self.questions_unlock(&vault_id, passphrase.expose())?))
            }
            "question_open" => {
                let Qid {
                    qid,
                    vault_id,
                    team_id,
                } = params(request)?;
                Ok(ok(&self.question_open(
                    &qid,
                    vault_id.as_deref(),
                    team_id.as_deref(),
                )?))
            }
            "question_answer_string" => {
                let answer: AnswerIn = params(request)?;
                let (prepared, _) =
                    self.prepare_answer(&answer, answer.time.unwrap_or_else(now))?;
                Ok(ok(&prepared))
            }
            "question_answer" => {
                let answer: AnswerIn = params(request)?;
                Ok(ok(&self.question_answer(&answer)?))
            }
            "answer_key_register" => {
                #[derive(Deserialize)]
                struct Register {
                    public_key: String,
                    #[serde(default)]
                    vault_id: Option<String>,
                }
                let Register {
                    public_key,
                    vault_id,
                } = params(request)?;
                Ok(ok(
                    &self.answer_key_register(&public_key, vault_id.as_deref())?
                ))
            }
            "push_token_set" => {
                #[derive(Deserialize)]
                struct Token {
                    token: Secret,
                    environment: String,
                    #[serde(default)]
                    bundle_id: Option<String>,
                    /// The push gateway of the node teams (push-gateway-v1), an origin.
                    /// Default: the Apassy project's gateway.
                    #[serde(default)]
                    gateway: Option<String>,
                }
                let Token {
                    token,
                    environment,
                    bundle_id,
                    gateway,
                } = params(request)?;
                let kind = if self.role == Role::Watch {
                    push_gateway::Kind::Watch
                } else {
                    push_gateway::Kind::Iphone
                };
                let default_bundle = match kind {
                    push_gateway::Kind::Iphone => BUNDLE_ID,
                    push_gateway::Kind::Watch => push_gateway::WATCH_BUNDLE_ID,
                };
                Ok(ok(&self.push_token_set(
                    token.expose(),
                    &environment,
                    bundle_id.as_deref().unwrap_or(default_bundle),
                    kind,
                    gateway.as_deref(),
                )?))
            }
            "push_token_clear" => Ok(ok(&self.push_token_clear()?)),
            "push_summary_keys" => Ok(ok(&self.push_summary_keys())),
            "join_attach" => {
                #[derive(Deserialize)]
                struct Start {
                    link: Secret,
                    #[serde(default)]
                    device_name: Option<String>,
                    /// The answer key (b64u, X9.63). It goes with the link: the Mac
                    /// that confirms writes the row of this iPhone from it.
                    #[serde(default)]
                    answer_key: Option<String>,
                }
                let Start {
                    link,
                    device_name,
                    answer_key,
                } = params(request)?;
                let name = device_name
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| self.device_name.clone());
                let answer_key = answer_key.ok_or_else(|| {
                    CoreError::invalid("Connecting this iPhone needs its answer key.")
                })?;
                let name = link_name_with_key(&name, &answer_key)?;
                Ok(ok(&self.attach_start(link.expose(), &name)?))
            }
            "join_attach_poll" => Ok(ok(&self.attach_poll()?)),
            "join_attach_cancel" => {
                let attaching = guard(&self.questions).attach.take();
                if let Some(attaching) = attaching {
                    let _ = attaching.pending.cancel();
                }
                Ok(ok(&Empty {}))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    // ---- The contexts. ----

    /// A lock, a suspend, a removal, or the end of the process: drop the context of
    /// every vault. Called under the vault mutex, so no context of the vault that closes
    /// comes back; the caller ends the relay calls with [`Ended::finish`] after it.
    pub(super) fn questions_drop_all(&self) -> Ended {
        let mut state = guard(&self.questions);
        state.drops += 1;
        state.access_prepared.clear();
        state.credential_prepared.clear();
        state.declaration_prepared.clear();
        let leftovers = std::mem::take(&mut state.leftovers);
        let members = std::mem::take(&mut state.contexts)
            .into_values()
            .map(|context| context.member)
            .chain(leftovers.into_iter().map(|leftover| leftover.member))
            .collect();
        Ended {
            members,
            waits: std::mem::take(&mut state.waits),
            attach: state.attach.take(),
            watch_connect: state.watch_connect.take(),
        }
    }

    /// A removed vault: its context goes, if one came back (`remove_vault`).
    pub(super) fn questions_forget(&self, vault_id: &str) {
        let mut state = guard(&self.questions);
        if state.forget(vault_id) {
            self.save_push(&state);
        }
    }

    /// Another vault is selected or opens: the contexts stay, a join that waits is given
    /// up (it is of the selected vault).
    pub(super) fn questions_switch(&self) -> Ended {
        {
            let mut state = guard(&self.questions);
            state.access_prepared.clear();
            state.credential_prepared.clear();
            state.declaration_prepared.clear();
        }
        Ended {
            members: Vec::new(),
            waits: Vec::new(),
            attach: guard(&self.questions).attach.take(),
            watch_connect: None,
        }
    }

    /// Keep the context of the selected vault from `vault`, open and unlocked. Called
    /// under the vault mutex (lock order: the vault, the list, then the questions).
    pub(super) fn questions_capture(&self, vault: &Vault) -> CoreResult<()> {
        if self.role == Role::Autofill {
            return Ok(());
        }
        let Some(vault_id) = guard(&self.list).selected.clone() else {
            return Ok(());
        };
        let read = read_keys(vault, self.role)?;
        // Before the mutex of the questions: the account is a file.
        let queues = match &read {
            Some((_, keys)) => self.read_queues(vault, keys),
            None => Vec::new(),
        };
        let mut state = guard(&self.questions);
        match read {
            Some((membership, keys)) => {
                let migration = self.migrate_history_before_capture(&mut state, &vault_id, &keys);
                state.keep(&vault_id, keys, &membership, migration.clone(), || {
                    Ok(self.transport.member(&membership)?)
                })?;
                if self.keep_queues(&mut state, &vault_id, queues, migration.as_ref()) {
                    self.save_push(&state);
                }
                Ok(())
            }
            None => {
                // The requests went off, or the team went: a team that this device is still in
                // drops its push at the next read (`retry_leftovers`), and so do the queues of
                // the other Macs.
                let still_in = questions_membership(vault)?.is_some_and(|member| {
                    state
                        .contexts
                        .get(&vault_id)
                        .is_some_and(|context| context.member.team_id() == member.team_id)
                });
                if still_in {
                    for slot in state.slots_of(&vault_id) {
                        let Some(context) = state.contexts.remove(&slot) else {
                            continue;
                        };
                        let handle = state.push_route(&slot, &context.member, self.push_kind())
                            == push_gateway::Route::Handle;
                        state.leftovers.push(Leftover {
                            member: context.member,
                            token: true,
                            handle,
                            leave: None,
                            queue: queue_team(&slot).is_some(),
                            again: None,
                        });
                    }
                }
                if state.forget(&vault_id) {
                    self.save_push(&state);
                }
                Ok(())
            }
        }
    }

    /// The selected vault, with its context read again from it while it is unlocked.
    fn questions_refresh(&self) -> CoreResult<Selected> {
        self.end_queues_of_another_account();
        let slot = guard(&self.vault);
        let selected = guard(&self.list).selected.clone();
        let Some(id) = selected else {
            return Ok(Selected::None);
        };
        match slot.as_ref() {
            Some(vault) if !vault.is_locked() => {
                self.questions_capture(vault)?;
                Ok(Selected::Unlocked(id))
            }
            _ => Ok(Selected::Locked(id)),
        }
    }

    /// The context of `vault_id`, else of the selected vault.
    fn context_of(&self, vault_id: Option<&str>, selected: &Selected) -> CoreResult<Using> {
        let id = match vault_id {
            Some(id) => id,
            None => selected.id().ok_or_else(CoreError::no_vault)?,
        };
        let found = guard(&self.questions)
            .contexts
            .get(id)
            .map(|context| Using {
                slot: id.to_owned(),
                vault_id: id.to_owned(),
                member: Arc::clone(&context.member),
                keys: Arc::clone(&context.keys),
            });
        match found {
            Some(using) => Ok(using),
            None if vault_id.is_none() || selected.id() == Some(id) => Err(selected.missing()),
            None => Err(not_open(guard(&self.list).get(id).is_some())),
        }
    }

    /// The context at `slot`.
    fn context_at(&self, slot: &str) -> CoreResult<Using> {
        guard(&self.questions)
            .contexts
            .get(slot)
            .map(|context| Using {
                slot: slot.to_owned(),
                vault_id: vault_of(slot).to_owned(),
                member: Arc::clone(&context.member),
                keys: Arc::clone(&context.keys),
            })
            .ok_or_else(route_gone)
    }

    /// The context that answers `qid`: the one that holds it. `vault_id` and `team_id`, when
    /// given, must name that context: an answer never goes out with the keys of another vault,
    /// or to another Mac. Without `team_id` two routes with this `qid` are an error, never a
    /// guess.
    fn context_for(
        &self,
        qid: &str,
        vault_id: Option<&str>,
        team_id: Option<&str>,
    ) -> CoreResult<Using> {
        if let Some(id) = vault_id
            && guard(&self.list).get(id).is_none()
        {
            return Err(not_open(false));
        }
        let selected = self.questions_refresh()?;
        if let Some(team) = team_id {
            return self.context_in(qid, vault_id, team, &selected);
        }
        let mut owners = guard(&self.questions).owners(qid);
        if owners.is_empty() && envelope::valid_qid(qid) {
            let any = !guard(&self.questions).contexts.is_empty();
            if any {
                self.questions_fetch(Duration::ZERO, false)?;
                owners = guard(&self.questions).owners(qid);
            }
        }
        if let Some(id) = vault_id {
            let known = !owners.is_empty();
            owners.retain(|slot| vault_of(slot) == id);
            if known && owners.is_empty() {
                return Err(wrong_vault());
            }
        }
        match (vault_id, owners.as_slice()) {
            (_, [owner]) => self.context_at(owner),
            (Some(id), []) => self.context_of(Some(id), &selected),
            (None, []) => {
                // A question that no context holds: the context of the selected vault
                // says why (it expired, or this iPhone was removed), else any context.
                let first = guard(&self.questions).contexts.keys().next().cloned();
                match (self.context_of(None, &selected), first) {
                    (Err(_), Some(first)) => self.context_at(&first),
                    (found, _) => found,
                }
            }
            (None, [first, others @ ..])
                if others.iter().any(|slot| vault_of(slot) != vault_of(first)) =>
            {
                Err(CoreError::invalid(
                    "Two vaults have a question with this ID. Name the vault of the answer.",
                ))
            }
            _ => Err(CoreError::invalid(
                "Two Macs have a question with this ID. Name the Mac of the answer.",
            )),
        }
    }

    /// The context of `team`, with `qid` read from it when it is not there yet. Only that Mac is
    /// asked: another one with the same `qid`, or one that is away, has no part in it.
    fn context_in(
        &self,
        qid: &str,
        vault_id: Option<&str>,
        team: &str,
        selected: &Selected,
    ) -> CoreResult<Using> {
        let slots: Vec<String> = guard(&self.questions)
            .contexts
            .iter()
            .filter(|(slot, context)| {
                context.keys.team_id == team && vault_id.is_none_or(|id| vault_of(slot) == id)
            })
            .map(|(slot, _)| slot.clone())
            .collect();
        let using = match slots.as_slice() {
            [slot] => self.context_at(slot)?,
            [] => {
                // Why the vault has no context, else the route is gone.
                self.context_of(vault_id, selected)?;
                return Err(route_gone());
            }
            _ => {
                return Err(CoreError::invalid(
                    "Two vaults have a question with this ID. Name the vault of the answer.",
                ));
            }
        };
        let known = guard(&self.questions)
            .contexts
            .get(&using.slot)
            .is_some_and(|context| context.records.contains_key(qid));
        if !known && envelope::valid_qid(qid) && !using.keys.is_removed() {
            self.fetch_one(&using.slot, &using.member, Duration::ZERO, None)?;
        }
        Ok(using)
    }

    /// Write [`PUSH_FILE`]. The app and the watch; a failure leaves the old list (the core tries
    /// again at the next change).
    fn save_push(&self, state: &State) {
        // The AutoFill extension pushes nothing; the watch keeps its own handle.
        if self.role == Role::Autofill {
            return;
        }
        let file = PushFile {
            version: 1,
            clear: state.push_clear.clone(),
            handles: state.push_handles.clone(),
        };
        if let Ok(text) = serde_json::to_vec(&file) {
            let _ = write_private(&self.paths.data_dir, PUSH_FILE, &text);
        }
    }

    /// A context of the vault `vault_id` from its passphrase, without selecting or
    /// opening it for the other calls: the vault opens for the reads and closes again.
    ///
    /// The vault file is open (with its exclusive `.lock`) only under the `opening` mutex,
    /// which `lock`, `suspend`, and `remove_vault` take too: a suspend waits for the key
    /// derivation, so no file lock outlives it (iOS ends a suspended app that holds one).
    fn questions_unlock(&self, vault_id: &str, passphrase: &str) -> CoreResult<VaultOpened> {
        if guard(&self.list).get(vault_id).is_none() {
            return Err(not_open(false));
        }
        let selected = self.questions_refresh()?;
        let status = |state: &State| {
            state
                .contexts
                .get(vault_id)
                .map_or_else(StatusOut::off, |context| {
                    StatusOut::of(&context.keys, state.is_ended(&context.member))
                })
        };
        if matches!(&selected, Selected::Unlocked(id) if id == vault_id) {
            // The open vault has its context already, but the app may keep this
            // passphrase behind Face ID: it must open the vault.
            match Vault::verify_passphrase_at(&self.paths.vault_file(vault_id), passphrase) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        VaultErrorKind::WrongKeyOrCorrupt | VaultErrorKind::InvalidInput
                    ) =>
                {
                    return Err(VaultErrorKind::WrongKeyOrCorrupt.into());
                }
                Err(error) => return Err(error.into()),
            }
            return Ok(VaultOpened {
                vault_id: vault_id.to_owned(),
                status: status(&guard(&self.questions)),
            });
        }
        let drops = guard(&self.questions).drops;
        let (read, queues, titles) = {
            let _opening = guard(&self.opening);
            // A removal in between deleted the file.
            if guard(&self.list).get(vault_id).is_none() {
                return Err(not_open(false));
            }
            let mut vault = Vault::open(&self.paths.vault_file(vault_id))?;
            // The titles by item UUID go to the agent feeds of the vault (`feed.rs`).
            let read = vault
                .unlock(passphrase)
                .map_err(CoreError::from)
                .and_then(|()| {
                    let read = read_keys(&vault, self.role)?;
                    let queues = match &read {
                        Some((_, keys)) => self.read_queues(&vault, keys),
                        None => Vec::new(),
                    };
                    Ok((read, queues, super::feed::item_titles(&vault).ok()))
                });
            let _ = vault.lock();
            drop(vault);
            read?
        };
        let member = match &read {
            Some((membership, _)) => Some(self.transport.member(membership)?),
            None => None,
        };
        // Lock order: the list, then the questions. A removal of this vault in between
        // removed its entry first, and drops its context again after.
        let list = guard(&self.list);
        let mut state = guard(&self.questions);
        let refused = if state.drops != drops {
            // A lock came during the key derivation.
            Some(CoreError::locked())
        } else if list.get(vault_id).is_none() {
            Some(not_open(false))
        } else {
            None
        };
        drop(list);
        if let Some(error) = refused {
            drop(state);
            if let Some(member) = member {
                member.close();
            }
            return Err(error);
        }
        match (read, member) {
            (Some((membership, keys)), Some(member)) => {
                let migration = self.migrate_history_before_capture(&mut state, vault_id, &keys);
                let mut member = Some(member);
                state.keep(vault_id, keys, &membership, migration.clone(), || {
                    member
                        .take()
                        .ok_or_else(|| CoreError::internal("The device is missing."))
                })?;
                if self.keep_queues(&mut state, vault_id, queues, migration.as_ref()) {
                    self.save_push(&state);
                }
                if let Some(unused) = member {
                    unused.close();
                }
                if let Some(context) = state.contexts.get_mut(vault_id) {
                    context.feed.titles = titles;
                }
            }
            _ => {
                if state.forget(vault_id) {
                    self.save_push(&state);
                }
            }
        }
        Ok(VaultOpened {
            vault_id: vault_id.to_owned(),
            status: status(&state),
        })
    }

    // ---- A removed vault. ----

    /// `remove_vault` of `vault_id`, before the drop of every context: the questions team
    /// of the vault drops the push token of this iPhone, and a notifications-only team
    /// drops this device, with the relay key of its context while it is in memory (the
    /// vault was open in this session). The queues of the other Macs drop this device too.
    /// `left_team`: the team that this device left already (the relay sync team). Returns
    /// what failed, for [`Self::questions_park`].
    pub(super) fn questions_leave(&self, vault_id: &str, left_team: Option<&str>) -> Vec<Leftover> {
        // The selected vault, open: its context as the vault holds it now.
        let _ = self.questions_refresh();
        let mut leaving = Vec::new();
        {
            // Out of the contexts, so the drop of the removal does not end their devices.
            let mut state = guard(&self.questions);
            for slot in state.slots_of(vault_id) {
                let Some(context) = state.contexts.remove(&slot) else {
                    continue;
                };
                let keys = context.keys;
                // A removed iPhone is no device of that team any more, and a device that left
                // gets no push.
                if keys.is_removed() || left_team == Some(keys.team_id.as_str()) {
                    context.member.close();
                    continue;
                }
                let handle = state.push_route(&slot, &context.member, self.push_kind())
                    == push_gateway::Route::Handle;
                leaving.push(Leftover {
                    member: context.member,
                    token: true,
                    handle,
                    leave: keys.questions_only.then_some(keys.device_id),
                    queue: queue_team(&slot).is_some(),
                    again: None,
                });
            }
        }
        Self::leave_teams(&mut leaving);
        let (done, open): (Vec<_>, Vec<_>) = leaving.into_iter().partition(Leftover::done);
        for leftover in done {
            leftover.member.close();
        }
        open
    }

    /// Keep what a removal could not take away, until a lock or a suspend. Called after
    /// the drop of the removal.
    pub(super) fn questions_park(&self, leftovers: Vec<Leftover>) {
        guard(&self.questions).leftovers.extend(leftovers);
    }

    /// [`Self::leave_team`] of each at the same time: a Mac that is away holds back no other.
    fn leave_teams(leftovers: &mut [Leftover]) {
        let at = Instant::now();
        let mut due: Vec<&mut Leftover> = leftovers
            .iter_mut()
            .filter(|leftover| leftover.again.is_none_or(|again| again <= at))
            .collect();
        if let [leftover] = due.as_mut_slice() {
            Self::leave_team(leftover);
            return;
        }
        std::thread::scope(|scope| {
            for leftover in due {
                scope.spawn(move || Self::leave_team(leftover));
            }
        });
    }

    /// `DELETE /v1/push/token` (or `/v1/push/handle`), then `DELETE /v1/devices/{id}` of a notifications-only
    /// team. A failure stays for the next try.
    fn leave_team(leftover: &mut Leftover) {
        leftover.again = leftover.queue.then(|| Instant::now() + LEFTOVER_PAUSE);
        // A team that the hosted relay ended sends no push any more: nothing to take off.
        if leftover.token
            && match Self::delete_push(&leftover.member, leftover.handle) {
                Ok(()) => true,
                Err(error) => error.code == RELAY_ENDED,
            }
        {
            leftover.token = false;
        }
        if leftover.token {
            return;
        }
        if let Some(device_id) = leftover.leave {
            let path = format!("/v1/devices/{device_id}");
            match leftover.member.call("DELETE", &path, None, Duration::ZERO) {
                // `401`: the device is no member any more.
                Ok(_) | Err(RelayCallError::Relay { status: 401, .. }) => leftover.leave = None,
                Err(_) => {}
            }
        }
    }

    /// Try the leftovers of removed vaults again (before each read).
    fn retry_leftovers(&self) {
        let (mut leftovers, drops) = {
            let mut state = guard(&self.questions);
            (std::mem::take(&mut state.leftovers), state.drops)
        };
        if leftovers.is_empty() {
            return;
        }
        Self::leave_teams(&mut leftovers);
        let (done, open): (Vec<_>, Vec<_>) = leftovers.into_iter().partition(Leftover::done);
        let mut state = guard(&self.questions);
        // A lock in between took no leftover: they end here.
        let ended = if state.drops == drops {
            state.leftovers.extend(open);
            done
        } else {
            done.into_iter().chain(open).collect()
        };
        drop(state);
        for leftover in ended {
            leftover.member.close();
        }
    }

    // ---- Reading the questions. ----

    /// [`Self::fetch_targets`] without the queues of the other Macs.
    pub(super) fn primary_targets(&self) -> Vec<(String, Arc<RelayMember>)> {
        let mut targets = self.fetch_targets();
        targets.retain(|(slot, _)| queue_team(slot).is_none());
        targets
    }

    /// The contexts that ask the relay, by slot: all but those of a removed iPhone.
    pub(super) fn fetch_targets(&self) -> Vec<(String, Arc<RelayMember>)> {
        let state = guard(&self.questions);
        state
            .contexts
            .iter()
            .filter(|(_, context)| !context.keys.is_removed() && !state.is_ended(&context.member))
            .map(|(id, context)| (id.clone(), Arc::clone(&context.member)))
            .collect()
    }

    /// `questions_wait`: one long poll for each context at the same time; the first
    /// that brings news ends the others.
    fn questions_wait(&self, wait: Duration) -> CoreResult<bool> {
        let selected = self.questions_refresh()?;
        if guard(&self.questions).contexts.is_empty() {
            return match selected {
                Selected::Unlocked(_) => Ok(false),
                other => Err(other.missing()),
            };
        }
        self.questions_fetch(wait, true)
    }

    /// Read the questions of every context: `GET /v1/questions` from its last sequence,
    /// with a long poll of `wait`. With `early`, the first context with news ends the
    /// long polls of the others. Without a long poll, a Mac that does not answer
    /// [`SLOW_MAC`] after another one did is left out of this read. Returns whether any
    /// came; an error only when every context failed.
    fn questions_fetch(&self, wait: Duration, early: bool) -> CoreResult<bool> {
        self.retry_leftovers();
        let targets = self.fetch_targets();
        let drops = guard(&self.questions).drops;
        let results: Vec<(String, Arc<RelayMember>, CoreResult<bool>)> = match targets.as_slice() {
            // Every context is of a removed iPhone: nothing to ask the relay.
            [] => return self.wait_idle(wait, drops),
            // One context: a lock ends its call through the device.
            [(id, member)] => {
                let result = self.fetch_one(id, member, wait, None);
                vec![(id.clone(), Arc::clone(member), result)]
            }
            _ => {
                let cancel = Arc::new(Cancel::default());
                guard(&self.questions).waits.push(Arc::clone(&cancel));
                let results = std::thread::scope(|scope| {
                    let (done, finished) = std::sync::mpsc::channel();
                    let running: Vec<_> = targets
                        .iter()
                        .map(|(id, member)| {
                            let cancel = &cancel;
                            let done = done.clone();
                            scope.spawn(move || {
                                let result = self.fetch_one(id, member, wait, Some(cancel));
                                let _ = done.send(result.is_ok());
                                if early && matches!(result, Ok(true)) {
                                    cancel.close();
                                }
                                match result {
                                    // Ended by the news of another context.
                                    Err(_) if early && cancel.is_closed() => Ok(false),
                                    // Too slow beside another Mac. (A lock closes it too: the
                                    // caller sees that by the drops.)
                                    Err(_) if cancel.is_closed() => {
                                        Err(SyncError::RelayUnreachable.into())
                                    }
                                    other => other,
                                }
                            })
                        })
                        .collect();
                    drop(done);
                    if wait.is_zero() {
                        leave_the_slow(&finished, running.len(), &cancel);
                    }
                    running
                        .into_iter()
                        .zip(&targets)
                        .map(|(running, (id, member))| {
                            let result = running.join().unwrap_or_else(|_| {
                                Err(CoreError::internal("The questions could not be read."))
                            });
                            (id.clone(), Arc::clone(member), result)
                        })
                        .collect()
                });
                guard(&self.questions)
                    .waits
                    .retain(|held| !Arc::ptr_eq(held, &cancel));
                results
            }
        };
        let mut state = guard(&self.questions);
        if state.drops != drops {
            return Err(CoreError::locked());
        }
        let mut changed = false;
        let mut worked = false;
        let mut failed = None;
        for (id, member, result) in results {
            let error = match result {
                Ok(news) => {
                    changed |= news;
                    worked = true;
                    None
                }
                // The hosted relay ended this team: its state, not a failure of the
                // read (the list shows it, and no call goes there again).
                Err(error) if state.note_ended(&member, &error) => Some(RELAY_ENDED),
                Err(error) => {
                    let code = error.code;
                    failed.get_or_insert(error);
                    Some(code)
                }
            };
            if let Ok(context) = state.context_mut(&id, &member) {
                context.error = error;
            }
        }
        match failed {
            Some(error) if !worked => Err(error),
            _ => Ok(changed),
        }
    }

    /// A long poll with nothing to ask: wait out `wait`, as the relay would, so a caller
    /// that waits again never spins. A lock ends it.
    pub(super) fn wait_idle(&self, wait: Duration, drops: u64) -> CoreResult<bool> {
        if wait.is_zero() {
            return Ok(false);
        }
        let cancel = Arc::new(Cancel::default());
        {
            let mut state = guard(&self.questions);
            if state.drops != drops {
                return Err(CoreError::locked());
            }
            state.waits.push(Arc::clone(&cancel));
        }
        let end = Instant::now() + wait;
        while !cancel.is_closed() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(IDLE_STEP));
        }
        let mut state = guard(&self.questions);
        state.waits.retain(|held| !Arc::ptr_eq(held, &cancel));
        if state.drops != drops {
            return Err(CoreError::locked());
        }
        Ok(false)
    }

    /// The questions of the context at `slot`, as [`Self::questions_fetch`]. A push token
    /// change that the team still needs goes first. Beside other contexts it goes after a read
    /// that worked: `cancel` does not end it, so a Mac that is away would hold back the others.
    fn fetch_one(
        &self,
        slot: &str,
        member: &Arc<RelayMember>,
        wait: Duration,
        cancel: Option<&Cancel>,
    ) -> CoreResult<bool> {
        let mut read = false;
        let read_first = cancel.is_some() || queue_team(slot).is_some();
        if read_first {
            let due = guard(&self.questions)
                .context_mut(slot, member)?
                .push_due
                .is_some();
            if !due {
                return self.read_one(slot, member, wait, cancel);
            }
            read = self.read_one(slot, member, Duration::ZERO, cancel)?;
        }
        self.push_due(slot, member);
        // The push change found the end of the free paths: no read follows it.
        if guard(&self.questions).is_ended(member) {
            return Err(relay_ended());
        }
        if read_first && (read || wait.is_zero()) {
            return Ok(read);
        }
        self.read_one(slot, member, wait, cancel)
    }

    fn read_one(
        &self,
        slot: &str,
        member: &Arc<RelayMember>,
        wait: Duration,
        cancel: Option<&Cancel>,
    ) -> CoreResult<bool> {
        let (vault_id, team) = (vault_of(slot), queue_team(slot));
        let mut changed = false;
        let mut wait = wait;
        for _ in 0..MAX_PAGES {
            let since = guard(&self.questions).context_mut(slot, member)?.since;
            let seconds = wait.as_secs();
            let path = if seconds > 0 {
                format!("/v1/questions?since={since}&wait={seconds}")
            } else {
                format!("/v1/questions?since={since}")
            };
            let answer = member
                .call_until("GET", &path, None, wait, cancel)
                .map_err(call_error)?;
            let answer: ListAnswer = serde_json::from_value(answer)
                .map_err(|_| CoreError::from(SyncError::RelayUnreachable))?;
            let more = answer.questions.len() >= 100;
            let mut state = guard(&self.questions);
            // A close or another membership in between: this answer is of the old one.
            let context = state.context_mut(slot, member)?;
            if answer.seq < since {
                // A relay restored from a backup: read everything again.
                context.since = 0;
                context.records.clear();
                changed = true;
                wait = Duration::ZERO;
                continue;
            }
            let mut last = since;
            let mut observed = Vec::new();
            for mut record in answer.questions {
                if !envelope::valid_qid(&record.qid) || !envelope::valid_key_id(&record.key_id) {
                    continue;
                }
                last = last.max(record.seq);
                if record.key_id == apassy::relay::pairing::HANDOFF_KEY_ID {
                    continue;
                }
                if let Some(old) = context.records.get(&record.qid) {
                    // A call that ran at the same time brought a newer state.
                    if old.seq > record.seq {
                        continue;
                    }
                    record.answered = old.answered;
                }
                // Verify and journal before the 10-minute live-cache pruning below. The
                // Apple Watch never journals a run question: it never shows one.
                if self.role != Role::Watch
                    && !context.keys.is_removed()
                    && let Ok(card) = context.keys.open(&record)
                {
                    observed.push((
                        super::request_history::Entry::observed(
                            vault_id,
                            &card,
                            record.expires_at,
                            now(),
                        )
                        .of_queue(team),
                        context.keys.settle(&record),
                    ));
                }
                context.records.insert(record.qid.clone(), record);
                changed = true;
            }
            if (self.request_history_enabled || self.request_history_required)
                && !observed.is_empty()
            {
                let saved = (|| -> CoreResult<()> {
                    let (key_id, key) = context.keys.key.as_ref().ok_or_else(CoreError::locked)?;
                    let mut journal = self.history_load_context(vault_id, context, now())?;
                    for (entry, settle) in observed {
                        journal.observe(entry, settle);
                    }
                    journal.prune(now());
                    // Delivery survives a lock/restart, but only for the same verified digest.
                    for record in context.records.values_mut() {
                        if let Ok(card) = context.keys.open(record)
                            && let Some(kind) =
                                journal.answered((team, record.qid.as_str()), &card.digest)
                        {
                            record.answered = Some(kind);
                        }
                    }
                    self.history_save(vault_id, key_id, key, &journal)
                })();
                context.history_error = saved.is_err();
            }
            let next = if more { last } else { answer.seq.max(last) };
            context.since = context.since.max(next);
            let at = now();
            context.records.retain(|_, record| {
                let ended = record.settled_at.unwrap_or(record.expires_at);
                record.state == "open" && at < record.expires_at + KEEP_ENDED_SECONDS
                    || ended + KEEP_ENDED_SECONDS > at
            });
            if !more {
                break;
            }
            wait = Duration::ZERO;
        }
        Ok(changed)
    }

    fn questions_list(&self) -> CoreResult<ListOut> {
        let selected = self.questions_refresh()?;
        if guard(&self.questions).contexts.is_empty() {
            return match selected {
                Selected::Unlocked(_) => Ok(ListOut {
                    status: StatusOut::off(),
                    vaults: Vec::new(),
                    questions: Vec::new(),
                }),
                other => Err(other.missing()),
            };
        }
        self.questions_fetch(Duration::ZERO, false)?;
        let names: BTreeMap<String, String> = guard(&self.list)
            .vaults
            .iter()
            .map(|entry| (entry.id.clone(), entry.name.clone()))
            .collect();
        // The cards open without the mutex.
        type Snapshot = (
            String,
            Arc<Keys>,
            Vec<Record>,
            Option<&'static str>,
            bool,
            Option<String>,
        );
        let copies: Vec<Snapshot> = {
            let state = guard(&self.questions);
            state
                .contexts
                .iter()
                .map(|(id, context)| {
                    let ended = state.is_ended(&context.member);
                    (
                        id.clone(),
                        Arc::clone(&context.keys),
                        context.records.values().cloned().collect(),
                        if ended {
                            Some(RELAY_ENDED)
                        } else {
                            context.error
                        },
                        ended,
                        context.queue.as_ref().map(|queue| queue.mac_name.clone()),
                    )
                })
                .collect()
        };
        let at = now();
        let mut status = StatusOut::off();
        let mut vaults: Vec<VaultOut> = Vec::new();
        let mut questions = Vec::new();
        for (id, keys, records, error, ended, mac_name) in copies {
            let name = names.get(vault_of(&id)).cloned().unwrap_or_default();
            // The queue of another Mac is no vault of its own.
            if let Some(mac_name) = mac_name {
                questions.extend(
                    records
                        .iter()
                        .map(|record| question_out(&id, &name, &keys, record, at)),
                );
                if let Some(vault) = vaults
                    .iter_mut()
                    .find(|vault| vault.vault_id == vault_of(&id))
                {
                    vault.macs.push(QueueOut {
                        team_id: keys.team_id.clone(),
                        mac_name: envelope::shown(&mac_name, SHOWN_NAME),
                        error,
                    });
                }
                continue;
            }
            let is_selected = selected.id() == Some(id.as_str());
            if is_selected {
                status = StatusOut::of(&keys, ended);
            }
            // A removed iPhone shows no question of that vault.
            if !keys.is_removed() {
                questions.extend(
                    records
                        .iter()
                        .map(|record| question_out(&id, &name, &keys, record, at)),
                );
            }
            vaults.push(VaultOut {
                unlocked: is_selected && matches!(selected, Selected::Unlocked(_)),
                selected: is_selected,
                status: StatusOut::of(&keys, ended),
                error,
                macs: Vec::new(),
                vault_name: name,
                vault_id: id,
            });
        }
        questions.sort_by(|a, b| (b.created_at, &b.qid).cmp(&(a.created_at, &a.qid)));
        Ok(ListOut {
            status,
            vaults,
            questions,
        })
    }

    /// No relay call: only vault scopes already authorized in this session are decrypted.
    fn request_history(&self) -> CoreResult<String> {
        let selected = self.questions_refresh()?;
        let vaults = guard(&self.list).vaults.clone();
        let state = guard(&self.questions);
        let mut output = Vec::new();
        for vault in vaults {
            // No context: the vault is locked, or it is open and has no questions team on
            // this iPhone (requests are off). Never call an open vault locked.
            let mut availability = match &selected {
                Selected::Unlocked(id) if *id == vault.id => "off",
                _ => "locked",
            };
            let mut entries = Vec::new();
            let mut error: Option<&str> = None;
            if let Some(context) = state.contexts.get(&vault.id) {
                availability = "unavailable";
                if !self.request_history_enabled {
                    error = Some("history_storage_unavailable");
                } else if !context.keys.is_removed() {
                    if let Some((key_id, key)) = &context.keys.key {
                        let failed = state.contexts.iter().any(|(slot, context)| {
                            vault_of(slot) == vault.id && context.history_error
                        });
                        match self.history_load_context(&vault.id, context, now()) {
                            Ok(journal) if !failed => {
                                // Persist pruning so expired ciphertext is removed as well.
                                if self.history_save(&vault.id, key_id, key, &journal).is_ok() {
                                    availability = "available";
                                    entries = journal.entries;
                                } else {
                                    error = Some("history_unavailable");
                                }
                            }
                            Err(failure) => error = Some(failure.code),
                            Ok(_) => error = Some("history_unavailable"),
                        }
                    } else {
                        error = Some("sync_first");
                    }
                } else {
                    error = Some("removed");
                }
            }
            output.push(json!({ "vault_id": vault.id, "vault_name": vault.name, "availability": availability, "entries": entries, "error": error }));
        }
        Ok(ok(
            &json!({ "vaults": output, "retention_days": super::request_history::RETENTION_DAYS, "max_entries_per_vault": super::request_history::MAX_ENTRIES }),
        ))
    }

    /// An open question of the context `using` of either kind that passed every check of
    /// section 7.3 (a run) or 7.4 (a connect request), from its records, or from the relay
    /// when it is not there yet.
    fn opened_any(&self, qid: &str, using: &Using) -> CoreResult<(Record, AnyCard)> {
        if !envelope::valid_qid(qid) {
            return Err(CoreError::invalid("This question is not known."));
        }
        let record = |core: &Self| {
            guard(&core.questions)
                .contexts
                .get(&using.slot)
                .filter(|context| Arc::ptr_eq(&context.member, &using.member))
                .and_then(|context| context.records.get(qid).cloned())
        };
        let mut found = record(self);
        if found.is_none() && !using.keys.is_removed() {
            self.fetch_one(&using.slot, &using.member, Duration::ZERO, None)?;
            found = record(self);
        }
        let record = found.ok_or_else(|| CoreError::new("expired", "This question expired."))?;
        match state_of(&record, now()) {
            "open" => {}
            "settled" => {
                return Err(CoreError::new(
                    "already_answered",
                    "Already answered on another device.",
                ));
            }
            _ => return Err(CoreError::new("expired", "This question expired.")),
        }
        let card = using.keys.open_any(&record).map_err(unreadable)?;
        Ok((record, card))
    }

    fn question_open(
        &self,
        qid: &str,
        vault_id: Option<&str>,
        team_id: Option<&str>,
    ) -> CoreResult<QuestionOut> {
        let using = self.context_for(qid, vault_id, team_id)?;
        let (record, card) = self.opened_any(qid, &using)?;
        let vault_name = guard(&self.list)
            .get(&using.vault_id)
            .map(|entry| entry.name.clone())
            .unwrap_or_default();
        Ok(QuestionOut {
            qid: record.qid.clone(),
            team_id: using.keys.team_id.clone(),
            own_queue: queue_team(&using.slot).is_some(),
            vault_id: using.vault_id,
            vault_name,
            state: "open",
            asker_name: envelope::shown(asker_name(&card), SHOWN_NAME),
            created_at: record.created_at,
            expires_at: record.expires_at,
            problem: None,
            card: match &card {
                AnyCard::Run(card) => Some(card_out(card)),
                AnyCard::Connect(_) => None,
            },
            connect: match &card {
                AnyCard::Connect(card) => Some(connect_out(card)),
                AnyCard::Run(_) => None,
            },
            settle: None,
            answered: record.answered,
        })
    }

    // ---- Answers. ----

    /// The answer string of `answer` at `time`, checked against the card.
    fn prepare_answer(&self, answer: &AnswerIn, time: u64) -> CoreResult<(Prepared, Readied)> {
        let using = self.context_for(
            &answer.qid,
            answer.vault_id.as_deref(),
            answer.team_id.as_deref(),
        )?;
        let own = using.keys.own_row_as(self.role)?;
        let (record, card) = match self.opened_any(&answer.qid, &using)? {
            (record, AnyCard::Run(card)) => (record, *card),
            (record, AnyCard::Connect(card)) => {
                return self
                    .prepare_connect(answer, time, using, own, record, card)
                    .map(|(prepared, ready)| (prepared, Readied::Connect(ready)));
            }
        };
        let choice = Choice::for_card_with_comment(
            &answer.kind,
            answer.action.as_deref(),
            answer.project_key.as_deref(),
            answer.item_id.as_deref(),
            answer.environment.as_deref(),
            answer.comment.as_deref(),
            &card,
        )
        .map_err(CoreError::invalid)?;
        if self.request_history_enabled || self.request_history_required {
            let mut state = guard(&self.questions);
            let context = state.context_mut(&using.slot, &using.member)?;
            if context.keys.is_removed() {
                return Err(removed());
            }
            let journal = self.history_load_context(&using.vault_id, context, now())?;
            let place = (queue_team(&using.slot), record.qid.as_str());
            if !journal.permits_answer(place, &card.digest, &choice, time) {
                return Err(CoreError::new(
                    "already_answered",
                    "An answer was already sent. Wait for confirmation from the Mac.",
                ));
            }
        }
        let text = envelope::answer_string(
            &own.uuid,
            &using.keys.team_id,
            &record.qid,
            &choice,
            &card.digest,
            time,
        )
        .ok_or_else(|| CoreError::invalid("This answer cannot be sent from this iPhone."))?;
        let prepared = Prepared {
            time,
            answer_string: text,
            needs_face_id: choice.needs_face_id(),
        };
        Ok((
            prepared,
            Readied::Run(Ready {
                using,
                own,
                record,
                digest: card.digest,
                choice,
            }),
        ))
    }

    /// The answer string of an answer to a connect card (section 7.4): `allow_connect`
    /// (Face ID) or `deny`, with no other field.
    fn prepare_connect(
        &self,
        answer: &AnswerIn,
        time: u64,
        using: Using,
        own: TrustedDevice,
        record: Record,
        card: ConnectCard,
    ) -> CoreResult<(Prepared, ConnectReady)> {
        // Only the iPhone answers a connect request; the Apple Watch gets nothing new.
        if self.role != Role::App {
            return Err(CoreError::not_allowed());
        }
        if answer.comment.is_some()
            || answer.action.is_some()
            || answer.project_key.is_some()
            || answer.item_id.is_some()
            || answer.environment.is_some()
        {
            return Err(CoreError::invalid("This answer takes no other fields."));
        }
        let choice = ConnectChoice::parse(&answer.kind)
            .ok_or_else(|| CoreError::invalid("This question does not offer this answer."))?;
        if record.answered.is_some() {
            return Err(CoreError::new(
                "already_answered",
                "An answer was already sent. Wait for confirmation from the Mac.",
            ));
        }
        let text = envelope::connect_answer_string(
            &own.uuid,
            &using.keys.team_id,
            &record.qid,
            choice,
            &card.digest,
            time,
        )
        .ok_or_else(|| CoreError::invalid("This answer cannot be sent from this iPhone."))?;
        Ok((
            Prepared {
                time,
                answer_string: text,
                needs_face_id: choice.needs_face_id(),
            },
            ConnectReady {
                using,
                own,
                record,
                digest: card.digest,
                choice,
            },
        ))
    }

    /// Sign (or check the Face ID signature), seal, and post an answer to a connect card.
    /// Only the settle of the asking Mac says whether it counted.
    fn send_connect(
        &self,
        answer: &AnswerIn,
        time: u64,
        prepared: Prepared,
        ready: ConnectReady,
    ) -> CoreResult<Sent> {
        let member = &ready.using.member;
        let keys = &ready.using.keys;
        let signature = if prepared.needs_face_id {
            let answer_key = ready.own.answer_key.as_deref().ok_or_else(not_registered)?;
            let signature = answer
                .signature
                .as_deref()
                .and_then(decode_b64u)
                .ok_or_else(|| CoreError::invalid("This answer needs Face ID."))?;
            if !verify_signature(answer_key, prepared.answer_string.as_bytes(), &signature) {
                return Err(CoreError::new(
                    "not_registered",
                    "The answer key of this iPhone changed. Turn answers off and on again on this iPhone.",
                ));
            }
            signature
        } else {
            if answer.signature.is_some() {
                return Err(CoreError::invalid("This answer is signed by the core."));
            }
            if member.public_key() != ready.own.sign_key.as_slice() {
                return Err(not_registered());
            }
            member.sign(prepared.answer_string.as_bytes())?
        };
        let (key_id, key) = keys.key.as_ref().ok_or_else(|| unreadable(SYNC_FIRST))?;
        if *key_id != ready.record.key_id {
            return Err(unreadable(SYNC_FIRST));
        }
        let plaintext = Zeroizing::new(envelope::connect_answer_plaintext(
            &ready.record.qid,
            &ready.own.uuid,
            ready.choice,
            &ready.digest,
            time,
            &encode_b64u(&signature),
        ));
        if plaintext.len() > envelope::MAX_ANSWER_BYTES {
            return Err(CoreError::new(
                "too_large",
                "The answer is too large to send.",
            ));
        }
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| CoreError::io())?;
        let aad = envelope::answer_aad(&keys.team_id, &ready.record.qid, key_id, keys.device_id);
        let sealed = envelope::seal(key, &nonce, &aad, &plaintext)
            .ok_or_else(|| CoreError::internal("The answer cannot be sealed."))?;
        let body = json!({
            "v": 1,
            "key_id": key_id,
            "nonce": encode_b64u(&nonce),
            "ciphertext": encode_b64u(&sealed),
        });
        self.still_holds(&ready.using)?;
        // One answer per connect card from this iPhone: the first one goes to the node.
        {
            let mut state = guard(&self.questions);
            let context = state.context_mut(&ready.using.slot, member)?;
            if context.keys.is_removed() {
                return Err(removed());
            }
            if context
                .records
                .get(&ready.record.qid)
                .is_some_and(|record| record.answered.is_some())
            {
                return Err(CoreError::new(
                    "already_answered",
                    "An answer was already sent. Wait for confirmation from the Mac.",
                ));
            }
        }
        let path = format!("/v1/questions/{}/answers", ready.record.qid);
        let result = member
            .call_answer_once(&path, &body)
            .map_err(|error| answer_error(member, call_error(error)))?;
        #[derive(Deserialize)]
        struct Posted {
            id: u64,
            at: u64,
        }
        let posted: Posted = serde_json::from_value(result)
            .map_err(|_| answer_error(member, SyncError::RelayUnreachable.into()))?;
        let kind = ready.choice.kind();
        if let Ok(context) = guard(&self.questions).context_mut(&ready.using.slot, member)
            && let Some(record) = context.records.get_mut(&ready.record.qid)
        {
            record.answered = Some(kind);
        }
        Ok(Sent {
            id: posted.id,
            at: posted.at,
            kind,
        })
    }

    fn question_answer(&self, answer: &AnswerIn) -> CoreResult<Sent> {
        let using = self.context_for(
            &answer.qid,
            answer.vault_id.as_deref(),
            answer.team_id.as_deref(),
        )?;
        let (bound_vault_id, bound_slot) = (using.vault_id, using.slot);
        let sending = {
            let mut active = guard(&self.question_sending);
            active.retain(|_, value| value.strong_count() > 0);
            let slot = active
                .entry((bound_vault_id.clone(), answer.qid.clone()))
                .or_default();
            match slot.upgrade() {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(std::sync::Mutex::new(()));
                    *slot = Arc::downgrade(&lock);
                    lock
                }
            }
        };
        // Preparation below revalidates the live context after waiting. Lock/removal
        // never acquire this mutex and can still cancel a POST immediately.
        let _sending = guard(&sending);
        let at = now();
        let time = answer
            .time
            .ok_or_else(|| CoreError::invalid("The answer needs its time."))?;
        if time + ANSWER_RETRY_SECONDS < at {
            return Err(CoreError::new(
                "stale_answer",
                "This answer is too old to send. Answer again.",
            ));
        }
        if time > at + 60 {
            return Err(CoreError::invalid("The answer has a time in the future."));
        }
        let (prepared, ready) = self.prepare_answer(answer, time)?;
        let ready = match ready {
            Readied::Run(ready) => ready,
            Readied::Connect(ready) => {
                if ready.using.slot != bound_slot {
                    return Err(wrong_vault());
                }
                return self.send_connect(answer, time, prepared, ready);
            }
        };
        if ready.using.slot != bound_slot {
            return Err(wrong_vault());
        }
        let member = &ready.using.member;
        let keys = &ready.using.keys;
        let signature = if prepared.needs_face_id {
            let answer_key = ready.own.answer_key.as_deref().ok_or_else(not_registered)?;
            let signature = answer
                .signature
                .as_deref()
                .and_then(decode_b64u)
                .ok_or_else(|| CoreError::invalid("This answer needs Face ID."))?;
            if !verify_signature(answer_key, prepared.answer_string.as_bytes(), &signature) {
                return Err(CoreError::new(
                    "not_registered",
                    "The answer key of this iPhone changed. Turn answers off and on again on this iPhone.",
                ));
            }
            signature
        } else {
            if answer.signature.is_some() {
                return Err(CoreError::invalid("This answer is signed by the core."));
            }
            if member.public_key() != ready.own.sign_key.as_slice() {
                return Err(not_registered());
            }
            member.sign(prepared.answer_string.as_bytes())?
        };
        let (key_id, key) = keys.key.as_ref().ok_or_else(|| unreadable(SYNC_FIRST))?;
        if *key_id != ready.record.key_id {
            return Err(unreadable(SYNC_FIRST));
        }
        let plaintext = Zeroizing::new(envelope::answer_plaintext(
            &ready.record.qid,
            &ready.own.uuid,
            &ready.choice,
            &ready.digest,
            time,
            &encode_b64u(&signature),
        ));
        if plaintext.len() > envelope::MAX_ANSWER_BYTES {
            return Err(CoreError::new(
                "too_large",
                "The answer is too large to send.",
            ));
        }
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| CoreError::io())?;
        let aad = envelope::answer_aad(&keys.team_id, &ready.record.qid, key_id, keys.device_id);
        let sealed = envelope::seal(key, &nonce, &aad, &plaintext)
            .ok_or_else(|| CoreError::internal("The answer cannot be sealed."))?;
        let body = json!({
            "v": 1,
            "key_id": key_id,
            "nonce": encode_b64u(&nonce),
            "ciphertext": encode_b64u(&sealed),
        });
        // The trust, the switch, and the address of now, not those of the preparation.
        self.still_holds(&ready.using)?;
        let team = queue_team(&ready.using.slot);
        let place = (team, ready.record.qid.as_str());
        let path = format!("/v1/questions/{}/answers", ready.record.qid);
        let mut fresh_intent = false;
        if self.request_history_enabled || self.request_history_required {
            // Persist intent before POST. A lock during the network call cannot erase the
            // duplicate-answer guard, and a late success never recreates a removed journal.
            let mut state = guard(&self.questions);
            let context = state.context_mut(&ready.using.slot, member)?;
            if context.keys.is_removed() {
                return Err(removed());
            }
            let mut journal = self.history_load_context(&ready.using.vault_id, context, now())?;
            // Another concurrent answer may have persisted its intent after preparation.
            if !journal.permits_answer(place, &ready.digest, &ready.choice, time) {
                return Err(CoreError::new(
                    "already_answered",
                    "An answer was already sent. Wait for confirmation from the Mac.",
                ));
            }
            fresh_intent = journal.answered(place, &ready.digest).is_none();
            let card = keys.open(&ready.record).map_err(unreadable)?;
            journal.observe(
                super::request_history::Entry::observed(
                    &ready.using.vault_id,
                    &card,
                    ready.record.expires_at,
                    now(),
                )
                .of_queue(team),
                None,
            );
            if !journal.attempt(place, &ready.digest, &ready.choice, now(), time) {
                return Err(CoreError::new(
                    "history_full",
                    "Wait for pending requests to finish before answering another request.",
                ));
            }
            journal.prune(now());
            if journal.answered(place, &ready.digest).is_none() {
                return Err(CoreError::new(
                    "history_full",
                    "This answer could not be saved safely. Refresh the request.",
                ));
            }
            self.history_save(&ready.using.vault_id, key_id, key, &journal)?;
            if let Some(record) = context.records.get_mut(&ready.record.qid) {
                record.answered = Some(ready.choice.kind());
            }
        }
        let result = match member.call_answer_once(&path, &body) {
            Ok(result) => result,
            Err(error) => {
                // A fresh 429 means this single POST was not accepted. A rejected
                // retry must never erase an earlier accepted/lost-response intent.
                if fresh_intent && matches!(&error, RelayCallError::Relay { status: 429, .. }) {
                    let mut state = guard(&self.questions);
                    if let Ok(context) = state.context_mut(&ready.using.slot, member)
                        && !context.keys.is_removed()
                    {
                        let mut journal =
                            self.history_load_context(&ready.using.vault_id, context, now())?;
                        if journal.reject_fresh_attempt(place, &ready.digest, &ready.choice, time) {
                            self.history_save(&ready.using.vault_id, key_id, key, &journal)?;
                            if let Some(record) = context.records.get_mut(&ready.record.qid) {
                                record.answered = None;
                            }
                        }
                    }
                }
                return Err(answer_error(member, call_error(error)));
            }
        };
        #[derive(Deserialize)]
        struct Posted {
            id: u64,
            at: u64,
        }
        let posted: Posted = serde_json::from_value(result)
            .map_err(|_| answer_error(member, SyncError::RelayUnreachable.into()))?;
        let kind = ready.choice.kind();
        if let Ok(context) = guard(&self.questions).context_mut(&ready.using.slot, member) {
            if let Some(record) = context.records.get_mut(&ready.record.qid) {
                record.answered = Some(kind);
            }
            // POST acceptance only records delivery. It never creates an outcome.
            if (self.request_history_enabled || self.request_history_required)
                && !context.keys.is_removed()
            {
                let saved = (|| -> CoreResult<()> {
                    let mut journal =
                        self.history_load_context(&ready.using.vault_id, context, now())?;
                    if let Ok(card) = keys.open(&ready.record) {
                        journal.observe(
                            super::request_history::Entry::observed(
                                &ready.using.vault_id,
                                &card,
                                ready.record.expires_at,
                                now(),
                            )
                            .of_queue(team),
                            None,
                        );
                    }
                    journal.sent(place, &ready.digest, posted.at);
                    journal.prune(now());
                    self.history_save(&ready.using.vault_id, key_id, key, &journal)
                })();
                context.history_error = saved.is_err();
            }
        }
        Ok(Sent {
            id: posted.id,
            at: posted.at,
            kind,
        })
    }

    /// Check that the vault holds this iPhone's row with the answer key `public_key`
    /// (section 5.2), in the context of `vault_id`, else of the selected vault. It
    /// writes nothing: the Mac that confirmed the link of this iPhone wrote the row from
    /// the keys of the link. `not_registered`: the row has not synced here yet.
    /// `removed`: the owner removed this iPhone. `answer_key_changed`: the row holds
    /// another answer key (a new Face ID enrollment made a new one, or the relay changed
    /// the link): the owner removes this iPhone and connects it again.
    fn answer_key_register(
        &self,
        public_key: &str,
        vault_id: Option<&str>,
    ) -> CoreResult<Registered> {
        self.require_app()?;
        let answer_key = decode_b64u(public_key)
            .filter(|key| key.len() == 65 && key[0] == 0x04)
            .ok_or_else(|| CoreError::invalid("The answer key is not a P-256 public key."))?;
        let selected = self.questions_refresh()?;
        let using = self.context_of(vault_id, &selected)?;
        let own = using.keys.own_row_as(self.role)?;
        if own.answer_key.as_deref() != Some(answer_key.as_slice()) {
            return Err(answer_key_changed());
        }
        Ok(Registered {
            device_uuid: own.uuid,
            team_id: using.keys.team_id.clone(),
            relay_device_id: using.keys.device_id,
        })
    }

    // ---- The push token (relay-questions-v1 section 14) and the push handle of a node
    // team (push-gateway-v1 sections 6 and 10). ----

    /// The kind of this device at the push gateway.
    fn push_kind(&self) -> push_gateway::Kind {
        if self.role == Role::Watch {
            push_gateway::Kind::Watch
        } else {
            push_gateway::Kind::Iphone
        }
    }

    fn put_token(member: &RelayMember, token: &PushToken) -> CoreResult<TokenSetWire> {
        let body = json!({
            "token": token.token,
            "environment": token.environment,
            "bundle_id": token.bundle_id,
        });
        let result = member
            .call("PUT", "/v1/push/token", Some(&body), Duration::ZERO)
            .map_err(call_error)?;
        serde_json::from_value::<TokenSetWire>(result)
            .map_err(|_| SyncError::RelayUnreachable.into())
    }

    fn delete_token(member: &RelayMember) -> CoreResult<()> {
        member
            .call("DELETE", "/v1/push/token", None, Duration::ZERO)
            .map(|_| ())
            .map_err(call_error)
    }

    /// Give the team of `vault_id` this device's push: the token on the hosted relay, a
    /// handle of the gateway on a node. The token goes to a node never: only to the
    /// gateway, and to an unpinned relay that has no handle route (404, a relay before team
    /// schema 8, which is no node). A pinned origin is a node: never a token.
    fn put_push(
        &self,
        vault_id: &str,
        member: &RelayMember,
        token: &PushToken,
    ) -> CoreResult<TokenSetWire> {
        let route = guard(&self.questions).push_route(vault_id, member, token.kind);
        match route {
            push_gateway::Route::Token => Self::put_token(member, token),
            push_gateway::Route::Unavailable => Err(no_push_here()),
            push_gateway::Route::Handle => match self.put_handle(vault_id, member, token) {
                Err(HandleFailure::NoRoute)
                    if token.kind == push_gateway::Kind::Iphone && member.url().pin().is_none() =>
                {
                    Self::put_token(member, token)
                }
                Err(HandleFailure::NoRoute) => Err(no_push_here()),
                Err(HandleFailure::Core(error)) => Err(error),
                Ok(wire) => Ok(wire),
            },
        }
    }

    /// `PUT /v1/push/handle` with the kept handle of `vault_id` when it still serves this
    /// token, else with a new one from the gateway (kept before the relay call, so a
    /// failed call reuses it).
    fn put_handle(
        &self,
        vault_id: &str,
        member: &RelayMember,
        token: &PushToken,
    ) -> Result<TokenSetWire, HandleFailure> {
        let at = now();
        let digest = push_gateway::token_digest(&token.environment, &token.token);
        let kept = guard(&self.questions)
            .push_handles
            .get(vault_id)
            .filter(|handle| {
                handle.serves(
                    member.team_id(),
                    member.relay_url(),
                    &token.gateway,
                    &digest,
                    at,
                )
            })
            .cloned();
        let handle = match kept {
            Some(handle) => handle,
            None => {
                let made = push_gateway::make_handle(
                    &token.gateway,
                    token.kind,
                    &token.token,
                    &token.environment,
                    &token.bundle_id,
                    at,
                )
                .map_err(HandleFailure::Core)?;
                let handle = push_gateway::StoredHandle {
                    team_id: member.team_id().to_owned(),
                    relay_url: member.relay_url().to_owned(),
                    gateway: token.gateway.clone(),
                    handle: made.handle,
                    secret: made.secret.to_string(),
                    expires_at: made.expires_at,
                    token_digest: digest,
                };
                let mut state = guard(&self.questions);
                // The old handle is forgotten; it ends at its expiry or with the token.
                state
                    .push_handles
                    .insert(vault_id.to_owned(), handle.clone());
                self.save_push(&state);
                handle
            }
        };
        let body = json!({
            "v": 1,
            "gateway": handle.gateway,
            "handle": handle.handle,
            "secret": handle.secret,
        });
        match member.call("PUT", "/v1/push/handle", Some(&body), Duration::ZERO) {
            Ok(result) => serde_json::from_value::<TokenSetWire>(result)
                .map_err(|_| HandleFailure::Core(SyncError::RelayUnreachable.into())),
            Err(RelayCallError::Relay { status: 404, .. }) => Err(HandleFailure::NoRoute),
            Err(RelayCallError::Relay { status: 409, code }) if code == "push_gateway_refused" => {
                Err(HandleFailure::Core(CoreError::new(
                    "push_gateway_refused",
                    "Your Mac does not use this push service. Questions show while Apassy is open.",
                )))
            }
            Err(error) => Err(HandleFailure::Core(call_error(error))),
        }
    }

    /// Take this device's push off a team: `DELETE /v1/push/handle` on a team of handles
    /// (a relay without the route, 404: the token instead; 409 `push_unavailable`: it
    /// holds nothing), else `DELETE /v1/push/token`.
    fn delete_push(member: &RelayMember, handle: bool) -> CoreResult<()> {
        if !handle {
            return Self::delete_token(member);
        }
        match member.call("DELETE", "/v1/push/handle", None, Duration::ZERO) {
            Ok(_) => Ok(()),
            // A node never held a token.
            Err(RelayCallError::Relay { status: 404, .. }) if member.url().pin().is_some() => {
                Ok(())
            }
            Err(RelayCallError::Relay { status: 404, .. }) => Self::delete_token(member),
            Err(RelayCallError::Relay { status: 409, code }) if code == "push_unavailable" => {
                Ok(())
            }
            Err(error) => Err(call_error(error)),
        }
    }

    /// Whether the team of `vault_id` takes handles: its route, or a handle kept for it.
    fn handle_team(&self, vault_id: &str, member: &RelayMember) -> bool {
        let state = guard(&self.questions);
        state.push_route(vault_id, member, self.push_kind()) != push_gateway::Route::Token
    }

    /// The push token change that the team of `vault_id` still needs, before its next
    /// read. A failure waits for the next one.
    fn push_due(&self, vault_id: &str, member: &Arc<RelayMember>) {
        let (due, token) = {
            let mut state = guard(&self.questions);
            let token = state.push.clone();
            let Ok(context) = state.context_mut(vault_id, member) else {
                return;
            };
            (context.push_due.take(), token)
        };
        let result = match (due, token) {
            (None, _) => return,
            (Some(PushDue::Set), Some(token)) => {
                self.put_push(vault_id, member, &token).map(|_| ())
            }
            // Notifications went off after the context was made.
            (Some(PushDue::Set), None) => Ok(()),
            (Some(PushDue::Clear), _) => {
                let handle = self.handle_team(vault_id, member);
                Self::delete_push(member, handle)
            }
        };
        let mut state = guard(&self.questions);
        // The hosted relay ended this team: the push goes there never again.
        let done = match result {
            Ok(()) => true,
            Err(error) => state.note_ended(member, &error),
        };
        if done {
            if due == Some(PushDue::Clear) {
                let cleared = state.push_clear.remove(vault_id);
                let forgot = state.push_handles.remove(vault_id).is_some();
                if cleared || forgot {
                    self.save_push(&state);
                }
            }
        } else if let Ok(context) = state.context_mut(vault_id, member) {
            // A newer change (`push_token_set` or `_clear`) in between wins.
            if context.push_due.is_none() {
                context.push_due = due;
            }
        }
    }

    /// `push_token_set`: the token goes to the questions team of every context (a node
    /// team gets a handle of the gateway instead), and to the team of each vault that
    /// opens later in this process.
    fn push_token_set(
        &self,
        token: &str,
        environment: &str,
        bundle_id: &str,
        kind: push_gateway::Kind,
        gateway: Option<&str>,
    ) -> CoreResult<TokenSet> {
        let valid_token = (32..=200).contains(&token.len())
            && token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_token {
            return Err(CoreError::invalid("The push token is not valid."));
        }
        if !matches!(environment, "development" | "production") {
            return Err(CoreError::invalid("The push environment is not valid."));
        }
        let explicit_gateway = gateway.is_some();
        let gateway =
            push_gateway::gateway_origin(gateway.unwrap_or(push_gateway::DEFAULT_GATEWAY))?;
        let selected = self.questions_refresh()?;
        let token = PushToken {
            token: token.to_owned(),
            environment: environment.to_owned(),
            bundle_id: bundle_id.to_owned(),
            kind,
            gateway,
            explicit_gateway,
        };
        {
            let mut state = guard(&self.questions);
            state.push = Some(token.clone());
            // Notifications are on again: no team needs a clear.
            if !state.push_clear.is_empty() {
                state.push_clear.clear();
                self.save_push(&state);
            }
            for context in state.contexts.values_mut() {
                // The queue of another Mac gets it with its next read: one that is away does
                // not hold back this call.
                context.push_due = context.queue.is_some().then_some(PushDue::Set);
            }
        }
        let mut targets = self.fetch_targets();
        targets.retain(|(slot, _)| queue_team(slot).is_none());
        if targets.is_empty() {
            if guard(&self.questions).any_ended() {
                return Err(relay_ended());
            }
            return Err(selected.missing());
        }
        // The selected vault first: its device number is the one of the answer.
        targets.sort_by_key(|(id, _)| selected.id() != Some(id.as_str()));
        let mut vaults = Vec::new();
        let mut first: Option<(u64, u64)> = None;
        let mut failed = None;
        for (id, member) in targets {
            let out = match self.put_push(&id, &member, &token) {
                Ok(wire) => {
                    first.get_or_insert((wire.device_id, wire.updated_at));
                    PushOut {
                        vault_id: id,
                        device_id: Some(wire.device_id),
                        updated_at: Some(wire.updated_at),
                        error: None,
                    }
                }
                Err(error) => {
                    let mut state = guard(&self.questions);
                    // An ended team gets the token never again (no retry at each read).
                    if !state.note_ended(&member, &error)
                        && let Ok(context) = state.context_mut(&id, &member)
                    {
                        context.push_due = Some(PushDue::Set);
                    }
                    drop(state);
                    let code = error.code;
                    failed.get_or_insert(error);
                    PushOut {
                        vault_id: id,
                        device_id: None,
                        updated_at: None,
                        error: Some(code),
                    }
                }
            };
            vaults.push(out);
        }
        match (first, failed) {
            (Some((device_id, updated_at)), _) => Ok(TokenSet {
                device_id,
                updated_at,
                vaults,
            }),
            (None, Some(error)) => Err(error),
            (None, None) => Err(CoreError::internal("The push token went nowhere.")),
        }
    }

    /// `push_token_clear`: the token (or the handle) leaves the questions team of every
    /// context, and the kept handle is forgotten. Each other vault on this iPhone, and a
    /// team that failed, goes into [`PUSH_FILE`]: its push is cleared when the vault opens.
    /// The answer names vaults: one is `pending` until each of its Macs dropped the push.
    fn push_token_clear(&self) -> CoreResult<TokenCleared> {
        self.questions_refresh()?;
        let vault_ids: Vec<String> = guard(&self.list)
            .vaults
            .iter()
            .map(|entry| entry.id.clone())
            .collect();
        let kind = self.push_kind();
        let mut cleared = Vec::new();
        let targets = {
            let mut state = guard(&self.questions);
            for context in state.contexts.values_mut() {
                context.push_due = None;
            }
            // The queues of a vault that is not open are known by their handles.
            let without: Vec<String> = vault_ids
                .into_iter()
                .chain(
                    state
                        .push_handles
                        .keys()
                        .filter(|slot| queue_team(slot).is_some())
                        .cloned(),
                )
                .filter(|slot| !state.contexts.contains_key(slot))
                .collect();
            state.push_clear.extend(without);
            // A removed iPhone is no device of that team any more, and a team that the
            // hosted relay ended pushes nothing: nothing to clear.
            let ended: Vec<String> = state
                .contexts
                .iter()
                .filter(|(_, context)| {
                    !context.keys.is_removed() && state.is_ended(&context.member)
                })
                .map(|(id, _)| id.clone())
                .collect();
            cleared.extend(ended);
            let targets = state
                .contexts
                .iter()
                .filter(|(_, context)| {
                    !context.keys.is_removed() && !state.is_ended(&context.member)
                })
                .map(|(id, context)| {
                    let handle =
                        state.push_route(id, &context.member, kind) != push_gateway::Route::Token;
                    (id.clone(), Arc::clone(&context.member), handle)
                })
                .collect::<Vec<_>>();
            // After the routes: they read whether the app named a gateway.
            state.push = None;
            targets
        };
        // At the same time: a Mac that is away holds back no other.
        let results: Vec<CoreResult<()>> = std::thread::scope(|scope| {
            let running: Vec<_> = targets
                .iter()
                .map(|(_, member, handle)| scope.spawn(move || Self::delete_push(member, *handle)))
                .collect();
            running
                .into_iter()
                .map(|running| {
                    running.join().unwrap_or_else(|_| {
                        Err(CoreError::internal(
                            "The notifications could not be turned off.",
                        ))
                    })
                })
                .collect()
        });
        for ((id, member, _), result) in targets.into_iter().zip(results) {
            match result {
                Ok(()) => cleared.push(id),
                // The hosted relay ended this team: it pushes nothing any more.
                Err(error) if guard(&self.questions).note_ended(&member, &error) => {
                    cleared.push(id);
                }
                Err(_) => {
                    let mut state = guard(&self.questions);
                    if let Ok(context) = state.context_mut(&id, &member) {
                        context.push_due = Some(PushDue::Clear);
                    }
                    state.push_clear.insert(id);
                }
            }
        }
        let mut state = guard(&self.questions);
        for id in &cleared {
            state.push_clear.remove(id);
            state.push_handles.remove(id);
        }
        self.save_push(&state);
        fn vaults<'a>(slots: impl Iterator<Item = &'a String>) -> BTreeSet<String> {
            slots.map(|slot| vault_of(slot).to_owned()).collect()
        }
        let pending = vaults(state.push_clear.iter());
        Ok(TokenCleared {
            cleared: vaults(cleared.iter())
                .into_iter()
                .filter(|id| !pending.contains(id))
                .collect(),
            pending: pending.into_iter().collect(),
        })
    }

    /// `push_summary_keys`: the summary key of the questions team of each context
    /// (push-gateway-v1 section 12), for the Keychain group of the Notification Service
    /// Extension. A context without a question key, or of a removed device, has none.
    fn push_summary_keys(&self) -> SummaryKeys {
        let state = guard(&self.questions);
        let mut keys: Vec<SummaryKeyOut> = state
            .contexts
            .values()
            .filter(|context| !context.keys.is_removed())
            .filter_map(|context| {
                let (_, question_key) = context.keys.key.as_ref()?;
                let key = push_gateway::summary_key(question_key)?;
                Some(SummaryKeyOut {
                    team_id: context.keys.team_id.clone(),
                    key: key.to_string(),
                })
            })
            .collect();
        keys.sort_by(|a, b| a.team_id.cmp(&b.team_id));
        keys.dedup_by(|a, b| a.team_id == b.team_id);
        // The extension tries at most 16 keys (section 12).
        keys.truncate(16);
        SummaryKeys { keys }
    }

    // ---- A notifications-only team (plan §A7). ----

    /// The device key of the questions-only membership that a new pairing of the selected
    /// vault `vault_id` replaces; None when the vault has no questions team.
    ///
    /// A membership goes only after the owner removed this iPhone. The tombstone of its key
    /// says so, else its relay does: this vault may never get the tombstone (the Mac syncs
    /// it on a way that this iPhone does not). A new pairing with the answer key of an
    /// earlier row ends with that row: `removed`, and the app sends the link again with a
    /// new key.
    fn removed_membership(
        &self,
        vault_id: &str,
        answer_key: Option<&[u8]>,
    ) -> CoreResult<Option<Vec<u8>>> {
        let read = || {
            self.with_vault(|vault| {
                let membership = questions_membership(vault)?;
                let removed = match &membership {
                    Some(membership) => vault.trusted_key_removed(&membership.public_key)?,
                    None => false,
                };
                // A row of an earlier pairing holds it, of this team or of another one.
                let old_answer_key = match answer_key {
                    Some(key) => {
                        vault.trusted_key_removed(key)?
                            || vault
                                .trusted_devices()?
                                .iter()
                                .any(|device| device.answer_key.as_deref() == Some(key))
                    }
                    None => false,
                };
                Ok((membership, removed, old_answer_key))
            })
        };
        let (membership, tombstone, old_answer_key) = read()?;
        if let Some(membership) = &membership {
            let questions_only = membership
                .purposes
                .iter()
                .all(|purpose| *purpose == MembershipPurpose::Questions);
            match (tombstone, questions_only) {
                (true, true) => {}
                (true, false) => {
                    return Err(CoreError::invalid(
                        "This iPhone was removed, and it syncs the vault through the relay: to answer again, turn sync through the relay off on this iPhone and join the vault again from a Mac.",
                    ));
                }
                (false, false) => {
                    return Err(CoreError::invalid(
                        "This vault gets questions through the relay already.",
                    ));
                }
                (false, true) => {
                    if !self.relay_removed(membership)? {
                        return Err(still_connected());
                    }
                    // The call ran without the vault mutex: the proof is of this key only.
                    let same = read()?
                        .0
                        .is_some_and(|now| now.public_key == membership.public_key);
                    if !same || self.selected()?.id != vault_id {
                        return Err(CoreError::invalid(
                            "The vault changed. Scan the code of the Mac again.",
                        ));
                    }
                }
            }
        }
        if old_answer_key {
            return Err(removed());
        }
        Ok(membership.map(|membership| membership.public_key))
    }

    /// Ask the relay of `membership` with its key, once and without a wait, whether it
    /// removed this device. The caller holds no mutex. Only the relay's `401` says yes; no
    /// answer, the end of the hosted paths, and a wrong pin are errors.
    fn relay_removed(&self, membership: &RelayMembership) -> CoreResult<bool> {
        // A device of its own: a session of the context may remember an older refusal.
        let member = self.transport.member(membership)?;
        // A lock ends this call as it ends the long polls.
        let cancel = Arc::new(Cancel::default());
        guard(&self.questions).waits.push(Arc::clone(&cancel));
        let answer = member.call_until(
            "GET",
            "/v1/questions?since=0",
            None,
            Duration::ZERO,
            Some(&cancel),
        );
        guard(&self.questions)
            .waits
            .retain(|held| !Arc::ptr_eq(held, &cancel));
        member.close();
        match answer {
            Ok(_) => Ok(false),
            Err(
                RelayCallError::Relay { status: 401, .. }
                | RelayCallError::Sync(SyncError::RemovedFromRelay),
            ) => Ok(true),
            Err(error) => Err(call_error(error)),
        }
    }

    fn attach_start(&self, link: &str, device_name: &str) -> CoreResult<AttachOut> {
        self.require_app()?;
        let entry = self.selected()?;
        let parsed = apassy::relay::pairing::PairingChannel::parse(link);
        if link.contains("&handoff=") && parsed.is_none() {
            return Err(CoreError::invalid(
                "This pairing code is damaged. Make a new code on the Mac.",
            ));
        }
        let channel = parsed.map(|(_, channel)| channel);
        let answer_key = apassy::questions::device_link::split_link_device_name(device_name).1;
        // Before the link is used: a refusal leaves the code and the vault as they are.
        let replaces = self.removed_membership(&entry.id, answer_key.as_deref())?;
        let previous = guard(&self.questions).attach.take();
        if let Some(previous) = previous {
            let _ = previous.pending.cancel();
        }
        // A pinned link with a Connect route joins through the dial when the tailnet does
        // not answer (node-pairing-v1 section 7a): the transport of this core.
        let key = apassy::sync::DeviceKey::generate().map_err(join_link_error)?;
        let pending = PendingJoin::request_via(
            link,
            DEFAULT_RELAY_URL,
            device_name,
            key,
            self.transport.dialer(),
        )
        .map_err(join_link_error)?;
        let attaching = Attaching {
            device_name: device_name.to_owned(),
            answer_key,
            channel,
            replaces,
            vault_id: entry.id,
            team: pending.team.clone(),
            words: pending
                .safety
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
            expires_at: pending.expires_at,
            pending,
        };
        let view = attaching.view("waiting");
        guard(&self.questions).attach = Some(attaching);
        Ok(view)
    }

    /// Start the context of `vault_id` with the new device `member`. What the context of a
    /// replaced team leaves goes: its push handle. A history journal that still needs the
    /// earlier question key keeps it, as at a rotation ([`Self::questions_capture`]).
    fn attached(&self, vault_id: &str, member: RelayMember, keys: Keys) {
        let mut state = guard(&self.questions);
        if state
            .push_handles
            .get(vault_id)
            .is_some_and(|handle| handle.team_id != keys.team_id)
        {
            state.push_handles.remove(vault_id);
            self.save_push(&state);
        }
        let migration = self.migrate_history_before_capture(&mut state, vault_id, &keys);
        state.put(vault_id, Arc::new(member), keys);
        if let Some(context) = state.contexts.get_mut(vault_id) {
            context.history_migration_key = migration;
        }
    }

    fn attach_poll(&self) -> CoreResult<AttachOut> {
        self.require_app()?;
        // The relay call runs with the join taken out, as `join_poll` does.
        let attaching = guard(&self.questions).attach.take().ok_or_else(|| {
            CoreError::invalid("No connection waits. Scan the code of the Mac again.")
        })?;
        if attaching.expires_at <= now() {
            let _ = attaching.pending.cancel();
            return Err(CoreError::new(
                "link_invalid",
                "This pairing code expired. Make a new code in Settings > Devices on the Mac.",
            ));
        }
        let joined = match attaching.pending.poll() {
            Ok(None) => {
                let view = attaching.view("waiting");
                let mut state = guard(&self.questions);
                if state.attach.is_none() {
                    state.attach = Some(attaching);
                } else {
                    drop(state);
                    let _ = attaching.pending.cancel();
                }
                return Ok(view);
            }
            Ok(Some(joined)) => joined,
            Err(error) => {
                let error = CoreError::from(error);
                if matches!(error.code, "join_refused" | "link_invalid") {
                    let _ = attaching.pending.cancel();
                } else {
                    guard(&self.questions).attach.get_or_insert(attaching);
                }
                return Err(error);
            }
        };
        let handoff = if let Some(channel) = &attaching.channel {
            let member = joined.member();
            let client = apassy::questions::QuestionsClient::from_member(member);
            match channel.receive(
                &client,
                joined.member().team_id(),
                &apassy::sync::DeviceKey::from_pkcs8(
                    joined
                        .key_pkcs8()
                        .ok_or_else(|| CoreError::invalid("Missing pairing private key"))?,
                )?,
                &attaching.device_name,
            ) {
                Ok(Some(handoff)) => Some(handoff),
                result => {
                    let view = attaching.view("waiting");
                    guard(&self.questions).attach.get_or_insert(attaching);
                    return match result {
                        Ok(None) => Ok(view),
                        Err(_) => Err(CoreError::new(
                            "relay_unreachable",
                            "Waiting for the Mac to transfer the connection keys. Check your internet connection and keep the pairing screen open on the Mac.",
                        )),
                        _ => unreachable!(),
                    };
                }
            }
        } else {
            None
        };
        let member = joined.member();
        let stored = (|| -> CoreResult<()> {
            if self.selected()?.id != attaching.vault_id {
                return Err(CoreError::invalid("Another vault is selected now."));
            }
            let key_pkcs8 = joined
                .key_pkcs8()
                .ok_or_else(|| CoreError::internal("The device key is missing."))?;
            let device_id = member
                .device_id()
                .ok_or_else(|| CoreError::internal("The relay gave no device number."))?;
            let replaces = attaching.replaces.clone();
            self.with_vault_mut(|vault| {
                // The removed key goes; the row of this iPhone comes from the Mac that
                // confirmed it, through the sync of the vault.
                let membership = RelayMembership {
                    team_id: member.team_id().to_owned(),
                    relay_url: member.relay_url().to_owned(),
                    device_id,
                    public_key: member.public_key().to_vec(),
                    key_pkcs8,
                    purposes: BTreeSet::from([MembershipPurpose::Questions]),
                    created_at: 0,
                    pin: member.url().pin().map(|pin| pin.text()),
                    alt: member.url().alternative_list(),
                };
                if let Some(handoff) = &handoff {
                    let answer_key = attaching
                        .answer_key
                        .as_deref()
                        .ok_or_else(|| CoreError::invalid("The answer key is missing."))?;
                    vault.adopt_question_handoff(
                        handoff,
                        &membership,
                        answer_key,
                        replaces.as_deref(),
                    )?;
                } else if let Some(removed_key) = &replaces {
                    vault.replace_removed_membership(removed_key, &membership)?;
                } else {
                    vault.add_relay_membership(&membership)?;
                }
                // The new device starts the context of this vault, with its session. The
                // vault holds the pairing now: a failed read is left to the next one.
                if let Ok(Some((_, keys))) = read_keys(vault, self.role) {
                    self.attached(&attaching.vault_id, member, keys);
                }
                Ok(())
            })
        })();
        if let Err(error) = stored {
            // The vault does not hold the key: the device leaves the team again.
            joined.cancel();
            return Err(error);
        }
        Ok(attaching.view("attached"))
    }
}

#[derive(Deserialize)]
struct TokenSetWire {
    device_id: u64,
    updated_at: u64,
}

/// Why a push handle did not reach a team.
enum HandleFailure {
    /// The relay has no handle route (404): a relay before team schema 8, so no node.
    NoRoute,
    Core(CoreError),
}

/// 409 `push_unavailable` of a relay that sends this device no notifications.
fn no_push_here() -> CoreError {
    CoreError::new(
        "push_unavailable",
        "This relay sends no notifications. Questions show while Apassy is open.",
    )
}

#[derive(Serialize)]
struct SummaryKeys {
    keys: Vec<SummaryKeyOut>,
}

/// The summary key of one questions team (push-gateway-v1 section 12), b64u.
#[derive(Serialize)]
struct SummaryKeyOut {
    team_id: String,
    key: String,
}

impl Drop for SummaryKeyOut {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

/// An answer that passed the checks, ready to sign and seal.
struct Ready {
    using: Using,
    own: TrustedDevice,
    record: Record,
    digest: String,
    choice: Choice,
}

/// An answer to a connect card that passed the checks, ready to sign and seal.
struct ConnectReady {
    using: Using,
    own: TrustedDevice,
    record: Record,
    digest: String,
    choice: ConnectChoice,
}

/// A prepared answer of either kind of card.
enum Readied {
    Run(Ready),
    Connect(ConnectReady),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_migration_material_never_restores_old_authority_and_drops_with_context() {
        let directory = tempfile::tempdir().unwrap();
        let core =
            Core::new(&json!({"data_dir": directory.path(), "role": "app"}).to_string()).unwrap();
        let device = apassy::sync::DeviceKey::generate().unwrap();
        let member = RelayMember::new(
            "https://relay.example",
            "t_7k2m5q4x3c",
            1,
            device.pkcs8().unwrap().clone(),
        )
        .unwrap();
        let vault_id = "11111111111111111111111111111111";
        let keys = |byte| Keys {
            vault_identity: "d070dc14-a3ac-42c2-95aa-cc85d6d58900".into(),
            team_id: "t_7k2m5q4x3c".into(),
            device_id: 1,
            key: Some((format!("key-{byte}"), Zeroizing::new(vec![byte; 32]))),
            devices: Vec::new(),
            own: None,
            removed: false,
            node_origin: None,
            node_words: None,
            questions_only: true,
        };
        {
            let mut state = guard(&core.questions);
            state.put(vault_id, Arc::new(member), keys(7));
            let membership = RelayMembership {
                team_id: "t_7k2m5q4x3c".to_owned(),
                relay_url: "https://relay.example".to_owned(),
                device_id: 1,
                public_key: device.public_key().to_vec(),
                key_pkcs8: device.pkcs8().unwrap().clone(),
                purposes: [MembershipPurpose::Questions].into_iter().collect(),
                created_at: 0,
                pin: None,
                alt: Vec::new(),
            };
            state
                .keep(
                    vault_id,
                    keys(8),
                    &membership,
                    Some(("key-7".into(), Zeroizing::new(vec![7; 32]))),
                    || Err(CoreError::internal("Unexpected new membership.")),
                )
                .unwrap();
            let context = state.contexts.get(vault_id).unwrap();
            assert_eq!(context.keys.key.as_ref().unwrap().0, "key-8");
            assert_eq!(context.keys.key.as_ref().unwrap().1.as_slice(), &[8; 32]);
            assert_eq!(context.history_migration_key.as_ref().unwrap().0, "key-7");
            assert_eq!(context.keys.own_row().unwrap_err().code, "not_registered");
        }
        // The lock/suspend path drops Context, including its Zeroizing migration key.
        core.questions_drop_all().finish();
        assert!(guard(&core.questions).contexts.is_empty());
    }

    #[test]
    fn relay_refusals_have_their_codes() {
        let code = |status, code: &str| {
            call_error(RelayCallError::Relay {
                status,
                code: code.to_owned(),
            })
            .code
        };
        assert_eq!(code(409, "question_settled"), "already_answered");
        assert_eq!(code(409, "question_expired"), "expired");
        assert_eq!(code(403, "not_routed"), "not_routed");
        assert_eq!(code(403, "too_many_answers"), "too_many_answers");
        assert_eq!(code(409, "push_unavailable"), "push_unavailable");
        assert_eq!(code(503, "busy"), "relay_unreachable");
        assert_eq!(
            call_error(RelayCallError::Unreachable).code,
            "relay_unreachable"
        );
    }

    /// An answer to the node of a Mac fails without a word about a relay, and with the code that
    /// the app decides by. An answer through a hosted relay keeps the words of the relay.
    #[test]
    fn an_answer_to_a_mac_names_no_relay() {
        let device = apassy::sync::DeviceKey::generate().unwrap();
        let member = |pin: Option<String>| {
            RelayMember::from_membership(&RelayMembership {
                team_id: "t_7k2m5q4x3c".to_owned(),
                relay_url: "https://127.0.0.1:9444".to_owned(),
                device_id: 1,
                public_key: device.public_key().to_vec(),
                key_pkcs8: device.pkcs8().unwrap().clone(),
                purposes: [MembershipPurpose::Questions].into_iter().collect(),
                created_at: 0,
                pin,
                alt: Vec::new(),
            })
            .unwrap()
        };
        let node = member(Some(
            apassy::sync::Pin::of_certificate(b"synthetic node").text(),
        ));
        let hosted = member(None);
        let refusal = |status, code: &str| {
            call_error(RelayCallError::Relay {
                status,
                code: code.to_owned(),
            })
        };
        for error in [
            call_error(RelayCallError::Unreachable),
            refusal(400, "invalid_request"),
            refusal(401, "unauthorized"),
            refusal(409, "question_settled"),
            refusal(413, "too_large"),
            refusal(429, "rate_limited"),
            refusal(503, "busy"),
        ] {
            let shown = answer_error(&node, error.clone());
            assert_eq!(shown.code, error.code);
            assert!(
                !shown.message.to_ascii_lowercase().contains("relay"),
                "{shown}"
            );
            assert_eq!(answer_error(&hosted, error.clone()), error);
        }
        assert!(!no_questions().message.contains("relay"));
    }

    /// The keys of a context of team `t_7k2m5q4x3c` with the contract question key and the
    /// asking Mac of the vectors as a trusted device of `asker_kind`.
    fn connect_keys(asker_kind: TrustedDeviceKind) -> (Keys, apassy::vault::QuestionKey) {
        let mut bytes = [0u8; 32];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = at as u8;
        }
        let key = apassy::vault::QuestionKey::from_bytes(bytes);
        let asker = TrustedDevice {
            uuid: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d".into(),
            name: "Synthetic Mac mini".into(),
            kind: asker_kind,
            relay_devices: [("t_7k2m5q4x3c".to_owned(), 1)].into_iter().collect(),
            sign_key: vec![4; 65],
            answer_key: None,
            created_at: 1,
            updated_at: 1,
            updated_by: "synthetic".into(),
        };
        let keys = Keys {
            vault_identity: "vault".into(),
            team_id: "t_7k2m5q4x3c".into(),
            device_id: 3,
            key: Some((key.key_id(), Zeroizing::new(key.bytes().to_vec()))),
            devices: vec![asker],
            own: None,
            removed: false,
            node_origin: None,
            node_words: None,
            questions_only: true,
        };
        (keys, key)
    }

    /// The relay record of `plaintext`, sealed as a card of `qid` that ends at `expires_at`.
    fn sealed_record(
        key: &apassy::vault::QuestionKey,
        qid: &str,
        expires_at: u64,
        plaintext: &[u8],
    ) -> Record {
        let sealed = apassy::questions::envelope::Sealed::new(
            key,
            &envelope::card_aad("t_7k2m5q4x3c", qid, &key.key_id(), "member", expires_at),
            plaintext,
        )
        .unwrap();
        Record {
            qid: qid.into(),
            seq: 1,
            to: "member".into(),
            from_device_id: 1,
            from_device_name: "Synthetic Mac mini".into(),
            key_id: sealed.key_id,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext,
            created_at: expires_at - 300,
            expires_at,
            state: "open".into(),
            settled_at: None,
            settle: None,
            answered: None,
        }
    }

    #[test]
    fn a_connect_card_lists_as_a_connect_request_and_never_as_a_run() {
        use apassy::questions::envelope::{CardConnect, ConnectCard as MacCard};
        let (keys, key) = connect_keys(TrustedDeviceKind::Mac);
        let qid = "oKGio6SlpqeoqaqrrK2urw";
        let expires_at = now() + 300;
        let card = MacCard::new(
            qid,
            "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d",
            "Synthetic Mac mini",
            expires_at - 300,
            &CardConnect {
                id: "cr_7Hq2xN".into(),
                client_name: "Grok Bot".into(),
                mac_name: "Synthetic Mac mini".into(),
                code: "482 913".into(),
                expires_at,
                redirect_host: Some("127.0.0.1".into()),
            },
        );
        let record = sealed_record(&key, qid, expires_at, &card.to_plaintext().unwrap());
        let out =
            serde_json::to_value(question_out("vault", "Personal", &keys, &record, now())).unwrap();
        assert_eq!(out["problem"], serde_json::Value::Null);
        assert_eq!(out["card"], serde_json::Value::Null);
        assert_eq!(out["asker_name"], "Synthetic Mac mini");
        assert_eq!(out["connect"]["client_name"], "Grok Bot");
        assert_eq!(out["connect"]["mac_name"], "Synthetic Mac mini");
        assert_eq!(out["connect"]["code"], "482 913");
        assert_eq!(out["connect"]["id"], "cr_7Hq2xN");
        assert_eq!(out["connect"]["expires_at"], expires_at);
        assert_eq!(out["connect"]["digest"], card.digest.as_str());
        // Where the code goes back (review 0.5.16): a loopback host is a warning.
        assert_eq!(out["connect"]["redirect_host"], "127.0.0.1");
        assert_eq!(
            out["connect"]["returns_to"],
            "Returns to a program on a computer (localhost)"
        );
        assert_eq!(out["connect"]["local_redirect"], true);
        for (host, line, local) in [
            (Some("grok.example"), Some("Returns to grok.example"), false),
            (None, None, false),
        ] {
            let other = MacCard::new(
                qid,
                "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d",
                "Synthetic Mac mini",
                expires_at - 300,
                &CardConnect {
                    id: "cr_7Hq2xN".into(),
                    client_name: "Grok Bot".into(),
                    mac_name: "Synthetic Mac mini".into(),
                    code: "482 913".into(),
                    expires_at,
                    redirect_host: host.map(str::to_owned),
                },
            );
            let sealed = sealed_record(&key, qid, expires_at, &other.to_plaintext().unwrap());
            let shown =
                serde_json::to_value(question_out("vault", "Personal", &keys, &sealed, now()))
                    .unwrap();
            assert_eq!(shown["connect"]["returns_to"].as_str(), line, "{host:?}");
            assert_eq!(shown["connect"]["local_redirect"], local, "{host:?}");
        }
        // The request history and the run answers never take it as a run.
        assert_eq!(keys.open(&record).unwrap_err(), UPDATE);
        // A connect card comes from a Mac of the vault only.
        let (phone_keys, _) = connect_keys(TrustedDeviceKind::Iphone);
        let out = serde_json::to_value(question_out(
            "vault",
            "Personal",
            &phone_keys,
            &record,
            now(),
        ))
        .unwrap();
        assert_eq!(out["problem"], READ_FAILED);
        assert_eq!(out["connect"], serde_json::Value::Null);
        // A run card still lists as a run, without `connect`.
        let run = sealed_record(&key, qid, expires_at, envelope::tests::CARD.as_bytes());
        let out =
            serde_json::to_value(question_out("vault", "Personal", &keys, &run, now())).unwrap();
        assert_eq!(out["connect"], serde_json::Value::Null);
        assert_eq!(out["problem"], serde_json::Value::Null);
        assert_eq!(out["card"]["run"]["agent"], "claude-code");
        assert_eq!(out["card"]["run"]["hosts"], serde_json::json!([]));
        assert_eq!(out["card"]["run"]["purpose_author"], "agent");
        assert_eq!(out["card"]["question"]["effect"], "deploy");
    }
}
