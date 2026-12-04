//! "Send questions through the relay" in Settings > Devices (ADR 0025 §3e, stage 5 plan
//! §A6 and §A7, contract relay-questions-v1).
//!
//! On opens a new channel that can approve runs, so it passes the owner check
//! (`OwnerAction::EnableRelayQuestions`) before anything changes:
//!
//! - A vault that syncs through the relay: the sync membership gets the purpose
//!   `questions` ([`enable_questions`]), with no relay call.
//! - Any other vault: "Get approvals on your iPhone" prepares and persists a Connect
//!   key after the owner check, then signed `POST /v1/connect` runs on its own thread.
//!   The operator-code API stays available for existing callers. Then the vault
//!   keeps the membership ([`adopt_questions_team`]). The team never gets a snapshot;
//!   iCloud Drive stays the sync. A vault that has a questions team already (another Mac
//!   made it) never gets a second one: the sheet joins that team with a device link from
//!   a Mac in it ([`join_questions_team`]), confirmed there with the safety words and
//!   that Mac's owner check, after the owner check of this Mac.
//!
//! Either way the vault gets its question key when it has none, and this Mac registers
//! as a trusted device. Only these steps write the row of this Mac. Off needs no check:
//! it takes authority away. It removes the purpose `questions` and never touches relay
//! sync.
//!
//! "Add an iPhone or a Mac…" links a device to the questions team: the "Add a Device…"
//! sheet in questions mode ([`SyncSheet::AddIphone`]), also for a team that syncs the vault,
//! so its code carries the handoff a watch needs. The confirmation writes the row of an
//! iPhone or an Apple Watch (ADR 0039) from its link (`register_linked_device`); a Mac writes its
//! own. Devices lists each trusted device of the vault, with the push state of an iPhone
//! when the relay tells it (`GET /v1/devices`, every 30 seconds while the tab shows), and
//! "Remove…" for each other device ([`SyncSheet::RemoveQuestionsDevice`]): no owner
//! check, it takes authority away. The removal keeps the row with `deleted_at`, writes a
//! new question key, and revokes the device on the relay when this Mac can.
//!
//! **Relay revocations** (`crate::vault::questions`): the removed row keeps the device
//! number of the questions team until the relay confirms the revocation. A round
//! ([`revoke_round`]) reads `GET /v1/devices` first and sends `DELETE /v1/devices/{id}`
//! only for a device that the relay lists with the relay key of the removed device: a
//! `2xx` confirms. A `404` never confirms by itself, because the relay says `404` also
//! to a member that may not revoke another member's device. A device that the relay no
//! longer lists is confirmed only when `GET /v1/me` shows the owner token of this Mac
//! (an owner sees every live device); when it shows another token, the revocation waits
//! for an owner Mac. A `GET /v1/me` that fails proves nothing: it ends the try as that
//! failure of any other call does (a wait, or a refusal of the sign-in).
//! This Mac's own number, and a number or key of a live trusted device, is never sent.
//! A failure that can pass goes again after a wait that doubles from
//! [`REVOKE_RETRY_EVERY`], with a random part; a refusal (sign-in, conflict, another
//! device, no owner authority) waits for Try Again or the next unlock. A revoke says
//! "revoked" only after the relay confirmed every device of it (an iPhone and its
//! watches are one revoke), and never after a device of it could not be removed; until
//! then Devices lists each device that waits.
//!
//! The team code and a pasted link stay in memory only from "Turn On…" or "Join…" to the
//! relay call. A lock, another sync sheet, and the end of the try erase them.
//!
//! **The node path** (ADR 0037 stage 2; plan S2–S3, unit N4, decision D6): while the
//! Mac's node runs on the tailnet (`Node::node_origin`), "Get approvals on your iPhone"
//! makes the questions team on the node instead of a Connect team on the hosted relay
//! ([`DesktopApp::questions_turn_on`] asks the owner check with the node origin, then
//! `Node::ensure_questions_team`), and "Add an iPhone or a Mac…" shows the pinned device
//! link of the node: the node origin, the pin, the alternatives, and the node name
//! ([`DesktopApp::questions_node_advertise`]). "Move approvals to this Mac"
//! ([`DesktopApp::questions_move_to_node`]) makes a team on the node while the questions
//! still go through the hosted relay, opens the same sheet with the node team's client,
//! and after the confirmation of a device in it moves the questions there and takes the
//! old devices off the hosted relay (`Node::finish_move`). Without Tailscale the hosted
//! Connect path stays (ADR 0037 D14, until stage 7).
//!
//! **Apassy Connect** (plan s7 unit M5): while the node runs with the owner's "Apassy
//! Connect" route on an account that Connect named, every pairing code of the node
//! carries the Connect route beside its tailnet address (node-pairing-v1 section 7a,
//! [`DesktopApp::questions_connect_route`]); otherwise the code is the code of today. A
//! node with only the Connect route (no Tailscale) pairs with its own origin, and its
//! devices reach it through the Connect dial. "Move Approvals to Connect"
//! ([`DesktopApp::questions_move_to_connect`]) is the move to this Mac's node through a
//! code with the Connect route, with one difference: after the confirmation the hosted
//! membership stays in the vault ([`move_questions_keeping_hosted`]), so the old path
//! still works, also after a quit. Its devices leave the hosted relay only after the
//! first question went round through the node team (the questions waiter's
//! `last_answer`); "Undo" puts the hosted team back before that.
//!
//! When the hosted relay ends the free path (`410 free_connect_ended`, later `410
//! hosted_retired`), the questions waiter stops calling it and keeps the questions on
//! this Mac ([`DesktopApp::questions_ended`]); Settings › Devices shows one state with the
//! choices of the notice. Nothing local is lost.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::Zeroizing;

use super::super::kit::{self, Style, Tone};
use super::SyncSheet;
use super::relay::call_error;
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::desktop::DesktopApp;
use crate::desktop::owner_check::{OwnerRequest, Task, TaskPoll};
use crate::node::{MoveDone, MoveStart};
use crate::questions::{QuestionsClient, TeamDevice};
use crate::relay::membership::{
    PathEnded, QuestionsAvailability, adopt_questions_team, disable_questions, enable_questions,
    finish_move_to_connect, join_questions_team, leave_hosted_team, new_questions_team,
    on_hosted_relay, questions_availability, questions_membership, questions_only,
    retiring_questions_membership, this_device, undo_move_to_connect,
};
use crate::sync::{
    DEFAULT_RELAY_URL, DeviceKey, JoinedDevice, PendingJoin, RelayRefusal, RelayUrl, SyncError,
    TunnelRoute, device_name, link_code_team, valid_team_code,
};
use crate::vault::questions::PendingRelayRevocation;
use crate::vault::{
    MembershipPurpose, RelayMembership, TrustedDevice, TrustedDeviceKind, VaultErrorKind,
};
use crate::vaults::VaultEntry;

/// How often Devices asks the relay for the push state of the devices.
// Unused since Settings > Devices lists every device itself (plan S2–S3, unit N7).
#[allow(dead_code)]
const DEVICES_EVERY: Duration = Duration::from_secs(30);
/// How often a Mac that joins the questions team asks whether the other Mac confirmed.
const JOIN_POLL_EVERY: Duration = Duration::from_secs(2);
/// The note of a Mac whose relay sync key was removed from the questions.
pub(crate) const REMOVED_SYNC: &str = concat!(
    "This ",
    crate::computer!(),
    " was removed from the requests of this vault. To get them again, turn sync off and join the vault again from another ",
    crate::computer!(),
    ": that gives this ",
    crate::computer!(),
    " a new key."
);

/// The title of the sheet of a team on a server that the owner runs.
pub(crate) const OWN_SERVER_TITLE: &str = "Use Your Own Server";

/// The note after the confirmation of "Move Approvals to Connect": the old path stays
/// until the first approval went through the new route (plan s7 unit M5).
pub(crate) const CONNECT_MOVE_WAITS: &str = "Approvals now go through Apassy Connect.";

/// The notice of ADR 0037 D14 (plan s7 unit N1): the free approvals through the hosted
/// relay ended with [`crate::relay::membership::FREE_RELAY_PATHS_END_VERSION`], so they
/// need Apassy Connect.
/// Settings > Devices shows it under "Get approvals on your iPhone" while the questions
/// of the vault go through the hosted relay, and the sheet of that link shows it before a
/// new Connect team. A relay that the owner runs gets no notice.
pub(crate) fn free_approvals_notice(relay_url: &str) -> Option<String> {
    on_hosted_relay(relay_url).then(|| {
        "Approvals through this server need Apassy Connect (paid). Or use the direct connection (Tailscale), free."
            .to_owned()
    })
}

impl DesktopApp {
    /// A failure of the questions team, said once (FLOW-25): in "Get approvals on your
    /// iPhone" while that sheet is open, else in the message of the window.
    pub(crate) fn questions_failed(&mut self, text: String) {
        let in_sheet = matches!(
            &self.ui.sheet,
            Some(super::super::Sheet::Vault(
                super::super::vaults::VaultSheet::Sync(SyncSheet::QuestionsTeam { .. })
            ))
        );
        self.sync.relay.questions.error = Some(text.clone());
        if !in_sheet {
            self.set_err(text);
        }
    }
}

/// A join of the questions team that waits for the owner check. Debug shows no link.
struct JoinRequest {
    vault: String,
    team_id: String,
    url: String,
    link: Zeroizing<String>,
    device: String,
}

/// A Mac that joins the questions team of the vault.
enum JoinPhase {
    /// `POST /v1/devices/link` with a new key.
    Requesting(Task<Result<PendingJoin, SyncError>>),
    /// The other Mac shows the same words; it confirms there.
    Waiting {
        pending: Arc<PendingJoin>,
        poll: Option<Task<Result<Option<JoinedDevice>, SyncError>>>,
        next: Instant,
    },
}

struct Joining {
    vault: String,
    team_id: String,
    device: String,
    phase: JoinPhase,
}

/// The first wait before a relay revocation that failed goes again by itself. Each
/// further failure doubles it, up to [`REVOKE_RETRY_MOST`], plus up to a quarter at
/// random, so the Macs of a team do not call the relay together.
pub(crate) const REVOKE_RETRY_EVERY: Duration = Duration::from_secs(30);
/// The longest wait between two automatic tries of one relay revocation.
const REVOKE_RETRY_MOST: Duration = Duration::from_secs(30 * 60);
/// How long the pending relay revocations read from the vault serve the frames.
const REVOKE_READ_EVERY: Duration = Duration::from_secs(5);

/// A pending relay revocation: the removed trusted device (UUID), the team, and the
/// device number there.
type RevokeKey = (String, String, u64);

/// The relay revocations of one round on their way ([`revoke_round`]): one thread reads
/// the live devices of the team, then revokes each device that it can.
struct Revoking {
    /// The vault (list ID) whose removed rows record the revocations.
    vault: String,
    keys: Vec<RevokeKey>,
    task: Task<Vec<(RevokeKey, RevokeOutcome)>>,
}

/// How the relay answered for one pending relay revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevokeOutcome {
    /// The relay revoked the device at this call (a `2xx`), or this Mac, signed in as an
    /// owner of the team, which sees every live device, sees it no more. A `404` is never
    /// a confirmation: the relay says `404` also to a member that may not revoke the
    /// device.
    Confirmed,
    /// Not confirmed, for a reason that can pass (the network, the relay): it goes
    /// again after a wait.
    Retry(String),
    /// Not confirmed, for an answer that does not change by itself (the sign-in, a
    /// conflict, another device with that number, no owner authority): no automatic
    /// try in this vault session. Try Again or the next unlock sends it again.
    Stop(String),
}

/// The failed tries of one pending relay revocation in this vault session.
struct RevokeTry {
    failures: u32,
    /// When it goes again by itself; `None` after [`RevokeOutcome::Stop`].
    next: Option<Instant>,
    /// The relay confirmed the revocation in this session, but the vault did not record
    /// it: the next try writes the vault again and calls no relay.
    relay_confirmed: bool,
}

/// The pending relay revocations of the open vault as the vault said last: the frames
/// read them here, and the poll reads the vault again after [`REVOKE_READ_EVERY`].
struct RevokeRead {
    vault: String,
    epoch: [u8; 32],
    at: Instant,
    pending: Vec<PendingRelayRevocation>,
    /// How many removed devices cannot be read: their revocation is skipped.
    unreadable: usize,
}

/// Why a revocation was not sent or not confirmed, in the words of the end of a revoke.
const REVOKE_OWN: &str = concat!(
    "The relay uses that number for this ",
    crate::computer!(),
    ". Nothing was revoked."
);
const REVOKE_OTHER: &str = "The relay has another device with that number. Nothing was revoked.";
const REVOKE_NEEDS_OWNER: &str = concat!(
    "The relay does not show that device to this ",
    crate::computer!(),
    ". An owner ",
    crate::computer!(),
    " of the team can finish the revocation."
);
const REVOKE_UNCONFIRMED: &str = "The relay did not confirm the revocation.";
const REVOKE_NOT_OPEN: &str = "The vault of the device is not open.";
const REVOKE_SIGN_IN: &str = concat!("The relay refused this ", crate::computer!(), ".");
const REVOKE_CONFLICT: &str = "The relay refused: the team still needs that device.";
const REVOKE_UNREADABLE: &str = "The answer of the relay could not be read.";
const REVOKE_LOST: &str = "The relay did not answer.";
const REVOKE_CANNOT: &str = concat!(
    "This ",
    crate::computer!(),
    " cannot revoke it on the relay: it is not in the questions team, or a live device has its number."
);

/// How a revoke says that it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevokeWords {
    /// "Remove…" of the questions: “Name” is removed…
    Questions,
    /// Revoke… of Settings > Devices: Name revoked.
    Devices,
}

/// A revoke that the owner asked for (an iPhone with its watches is one): it ends when
/// the relay answered for each of its devices, and says "revoked" only when the relay
/// confirmed each.
struct RevokeGroup {
    name: String,
    words: RevokeWords,
    waiting: BTreeSet<RevokeKey>,
    /// Why the relay did not confirm a device of it.
    failed: Option<String>,
    /// Why the vault did not record a revocation that the relay confirmed.
    unsaved: Option<String>,
    /// The same device in the Apassy Connect account (its account device ID): its
    /// removal is due only when the relay confirmed each device of this revoke.
    then_account: Option<String>,
}

/// How one pending revocation of a revoke ended without its record in the vault.
enum RevokeMiss {
    /// The relay did not confirm it, for this reason.
    Relay(String),
    /// The relay confirmed it, but the vault did not take the number out, for this
    /// reason: it stays pending.
    Unsaved(String),
}

/// Why a local removal of a trusted device did not happen.
enum RemoveRefused {
    /// The device is this Mac: turning the questions off stops it.
    ThisMac,
    /// No live trusted device has this UUID.
    NotFound,
    Locked,
    /// Removed before, but its relay number is one that this Mac never revokes: its own,
    /// or one that a live trusted device holds.
    CannotRevoke,
    Other(SyncError),
}

impl RemoveRefused {
    fn words(self) -> String {
        match self {
            Self::ThisMac => concat!(
                "To stop this ",
                crate::computer!(),
                ", turn “Send questions through the relay” off."
            )
            .to_owned(),
            Self::NotFound => {
                "This device is not in the questions of this vault any more.".to_owned()
            }
            Self::Locked => "Unlock the vault first. Nothing changed.".to_owned(),
            Self::CannotRevoke => REVOKE_CANNOT.to_owned(),
            Self::Other(error) => format!("Nothing changed. {}", call_error(error)),
        }
    }

    /// The end of a revoke of several devices that stopped at this refusal. When another
    /// device of it was removed already, the words say so and never "Nothing changed".
    fn words_after(self, removed: bool) -> String {
        if !removed {
            return self.words();
        }
        let words = match self {
            Self::Locked => "Unlock the vault first.".to_owned(),
            Self::Other(error) => call_error(error),
            other => other.words(),
        };
        format!("{REVOKE_PARTLY} {words}")
    }
}

/// The lead of a revoke of several devices that removed some but stopped at a refusal.
const REVOKE_PARTLY: &str = "Some devices were removed, but not all.";

/// The notice of Settings > Devices for `count` removed devices that cannot be read.
fn unreadable_note(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some("A removed device cannot be read. Its relay revocation is skipped.".to_owned()),
        count => Some(format!(
            "{count} removed devices cannot be read. Their relay revocations are skipped."
        )),
    }
}

fn revoke_key(pending: &PendingRelayRevocation) -> RevokeKey {
    (
        pending.uuid.clone(),
        pending.team_id.clone(),
        pending.relay_device_id,
    )
}

/// The wait before the automatic try after `failures` failed tries: [`REVOKE_RETRY_EVERY`]
/// doubled for each failure after the first, at most [`REVOKE_RETRY_MOST`], plus up to a
/// quarter of it at random.
fn revoke_wait(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(16);
    let base = REVOKE_RETRY_EVERY
        .saturating_mul(1u32 << doublings)
        .min(REVOKE_RETRY_MOST);
    let mut byte = [0u8; 1];
    let spread = if getrandom::fill(&mut byte).is_ok() {
        u32::from(byte[0])
    } else {
        0
    };
    base + base / 4 * spread / 255
}

/// What `GET /v1/me` says of the token of this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RelayMe {
    owner: bool,
    /// A member token (not an agent token).
    member: bool,
    team_id: Option<String>,
    device_id: Option<u64>,
}

/// The token of a `GET /v1/me` answer (`MeView`), or `None` for an answer without its
/// `role` and `kind`: such an answer proves nothing of the authority of this Mac.
fn relay_me(value: &serde_json::Value) -> Option<RelayMe> {
    Some(RelayMe {
        owner: value["role"].as_str()? == "owner",
        member: value["kind"].as_str()? == "member",
        team_id: value["team_id"].as_str().map(str::to_owned),
        device_id: value["device_id"].as_u64(),
    })
}

/// What a round learned from `GET /v1/me`: the token, or, for a call that failed or an
/// answer that could not be read, how that ends the revocation (as any other relay call:
/// [`revoke_call_outcome`]). Only a token that the relay showed can prove that this Mac
/// has no owner authority.
type MeAnswer = Result<RelayMe, RevokeOutcome>;

/// One live device of `GET /v1/devices` (`DeviceView`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveDevice {
    id: u64,
    member_id: Option<u64>,
    public_key: Option<Vec<u8>>,
    current: bool,
}

/// The live devices of `GET /v1/devices`, or `None` for an answer of another shape.
fn live_devices(value: &serde_json::Value) -> Option<Vec<LiveDevice>> {
    value
        .as_array()?
        .iter()
        .map(|device| {
            Some(LiveDevice {
                id: device["id"].as_u64()?,
                member_id: device["member_id"].as_u64(),
                public_key: device["public_key"]
                    .as_str()
                    .and_then(crate::sync::decode_b64u),
                current: device["current"].as_bool().unwrap_or(false),
            })
        })
        .collect()
}

/// The relay lists every live device of the team only to an owner; a member sees the
/// devices of its own member. So a device that the relay does not list is not live only
/// when this Mac's token is the member token of an owner of this team, signed in as this
/// Mac's device (`own`).
fn sees_every_device(me: Option<&RelayMe>, team_id: &str, own: u64) -> bool {
    me.is_some_and(|me| {
        me.owner && me.member && me.device_id == Some(own) && me.team_id.as_deref() == Some(team_id)
    })
}

/// What a round does for the pending revocation of the device `target` with the relay key
/// `sign_key`, from the live devices `live` that the relay listed to this Mac (`own`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum RevokeStep {
    /// The relay lists the device with its key: `DELETE /v1/devices/{target}`.
    Delete,
    /// Decided without a call.
    Done(RevokeOutcome),
}

fn revoke_step(
    me: Option<&MeAnswer>,
    team_id: &str,
    own: u64,
    live: &[LiveDevice],
    target: u64,
    sign_key: &[u8],
) -> RevokeStep {
    if target == own
        || live
            .iter()
            .any(|device| device.current && device.id == target)
    {
        return RevokeStep::Done(RevokeOutcome::Stop(REVOKE_OWN.to_owned()));
    }
    if let Some(device) = live.iter().find(|device| device.id == target) {
        // The number names the removed device only with its key: another key is another
        // device, which this revocation must never touch.
        return if device.public_key.as_deref() == Some(sign_key) {
            RevokeStep::Delete
        } else {
            RevokeStep::Done(RevokeOutcome::Stop(REVOKE_OTHER.to_owned()))
        };
    }
    RevokeStep::Done(match me {
        Some(Ok(me)) if sees_every_device(Some(me), team_id, own) => RevokeOutcome::Confirmed,
        // The relay showed the token of this Mac, and it is no owner of this team as this
        // device: it cannot see whether the device is live.
        Some(Ok(_)) => RevokeOutcome::Stop(REVOKE_NEEDS_OWNER.to_owned()),
        // `GET /v1/me` failed: nothing is known of the authority of this Mac.
        Some(Err(outcome)) => outcome.clone(),
        None => RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()),
    })
}

/// The `DELETE` of a device that the relay listed answered `404`: no confirmation by
/// itself. The device is revoked only when the relay no longer lists it (`again`) to a
/// Mac that sees it either way: an owner, or a device of the same member.
fn after_not_found(
    me: Option<&MeAnswer>,
    team_id: &str,
    own: u64,
    before: &LiveDevice,
    own_member: Option<u64>,
    again: Option<&[LiveDevice]>,
) -> RevokeOutcome {
    let gone = again.is_some_and(|live| !live.iter().any(|device| device.id == before.id));
    let same_member = before.member_id.is_some() && before.member_id == own_member;
    let token = me.and_then(|me| me.as_ref().ok());
    if gone && (same_member || sees_every_device(token, team_id, own)) {
        return RevokeOutcome::Confirmed;
    }
    match me {
        // The device is gone, but whether this Mac would see it is not known: the
        // failure of `GET /v1/me` decides when it goes again.
        Some(Err(outcome)) if gone => outcome.clone(),
        _ => RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()),
    }
}

fn revoke_call_outcome(error: crate::sync::RelayCallError) -> RevokeOutcome {
    use crate::sync::RelayCallError;
    match error {
        RelayCallError::Unreachable => RevokeOutcome::Retry(REVOKE_LOST.to_owned()),
        RelayCallError::Relay {
            status: 401 | 403, ..
        } => RevokeOutcome::Stop(REVOKE_SIGN_IN.to_owned()),
        RelayCallError::Relay { status: 409, .. } => {
            RevokeOutcome::Stop(REVOKE_CONFLICT.to_owned())
        }
        RelayCallError::Relay { status: 429, .. } => {
            RevokeOutcome::Retry(call_error(SyncError::Relay(RelayRefusal::RateLimited)))
        }
        RelayCallError::Relay { status, .. } => {
            RevokeOutcome::Retry(format!("The relay answered {status}."))
        }
        RelayCallError::Sync(error) => RevokeOutcome::Retry(call_error(error)),
    }
}

/// One round of relay revocations as the device `own` of `member`, on a worker thread:
/// `GET /v1/devices` first, `GET /v1/me` when a device is not listed, then
/// `DELETE /v1/devices/{id}` only for a device that the relay lists with the relay key of
/// the removed device. Each pending revocation gets its answer.
fn revoke_round(
    member: &crate::sync::RelayMember,
    own: u64,
    work: Vec<(RevokeKey, Vec<u8>)>,
) -> Vec<(RevokeKey, RevokeOutcome)> {
    let team_id = member.team_id().to_owned();
    let list = || -> Result<Vec<LiveDevice>, RevokeOutcome> {
        let value = member
            .call("GET", "/v1/devices", None, Duration::ZERO)
            .map_err(revoke_call_outcome)?;
        live_devices(&value).ok_or_else(|| RevokeOutcome::Retry(REVOKE_UNREADABLE.to_owned()))
    };
    let me = || -> MeAnswer {
        let value = member
            .call("GET", "/v1/me", None, Duration::ZERO)
            .map_err(revoke_call_outcome)?;
        relay_me(&value).ok_or_else(|| RevokeOutcome::Retry(REVOKE_UNREADABLE.to_owned()))
    };
    let live = match list() {
        Ok(live) => live,
        Err(outcome) => {
            return work
                .into_iter()
                .map(|(key, _)| (key, outcome.clone()))
                .collect();
        }
    };
    let own_member = live
        .iter()
        .find(|device| device.current)
        .and_then(|device| device.member_id);
    // One `GET /v1/me` a round at most, also when it failed.
    let mut asked: Option<MeAnswer> = None;
    let mut out = Vec::new();
    for (key, sign_key) in work {
        let listed = live.iter().find(|device| device.id == key.2);
        if listed.is_none() && asked.is_none() {
            asked = Some(me());
        }
        let step = revoke_step(asked.as_ref(), &team_id, own, &live, key.2, &sign_key);
        let outcome = match (step, listed) {
            (RevokeStep::Done(outcome), _) => outcome,
            (RevokeStep::Delete, Some(listed)) => {
                let path = format!("/v1/devices/{}", key.2);
                match member.call("DELETE", &path, None, Duration::ZERO) {
                    Ok(_) => RevokeOutcome::Confirmed,
                    Err(crate::sync::RelayCallError::Relay { status: 404, .. }) => {
                        if asked.is_none() {
                            asked = Some(me());
                        }
                        match list() {
                            Ok(again) => after_not_found(
                                asked.as_ref(),
                                &team_id,
                                own,
                                listed,
                                own_member,
                                Some(again.as_slice()),
                            ),
                            // The listing failed: that failure decides when it goes again.
                            Err(outcome) => outcome,
                        }
                    }
                    Err(error) => revoke_call_outcome(error),
                }
            }
            (RevokeStep::Delete, None) => RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()),
        };
        out.push((key, outcome));
    }
    out
}

/// A notifications-only team that waits for the owner check. Debug shows no code.
struct NewTeam {
    /// The vault (list ID) and its name, the name of the team.
    vault: String,
    name: String,
    url: String,
    code: Zeroizing<String>,
    device: String,
}

/// The relay call that makes a notifications-only team.
struct Creating {
    vault: String,
    device: String,
    task: Task<Result<RelayMembership, String>>,
    connect: bool,
}

/// What a call of the Mac's node for the questions gave.
enum NodeDone {
    /// The questions team of the vault is on the node.
    Team,
    /// A move started: the node team waits for a device.
    MoveStarted(Box<MoveStart>),
    /// The move ended.
    Moved(MoveDone),
    /// "Move Approvals to Connect" switched the vault to the node team and kept the
    /// hosted membership until the first round trip.
    MovedKeeping,
}

/// A call of the Mac's node for the questions of the vault `vault`, on its own thread.
struct NodeCall {
    vault: String,
    task: Task<Result<NodeDone, String>>,
}

/// "Move approvals to this Mac" between its start and the confirmation of a device in the
/// node team: the client of this Mac's device in that team, the address that its links
/// name, and the node name. Debug shows no key.
struct NodeMove {
    vault: String,
    team_id: String,
    client: QuestionsClient,
    url: RelayUrl,
    name: String,
    /// The questions went through a notifications-only team: its devices leave the
    /// hosted relay at the end (a relay sync team keeps its devices).
    questions_only: bool,
    /// The Apple Watches of the vault before the move: each pairs again from its iPhone.
    watches: Vec<String>,
    /// The devices that joined the node team, in order.
    joined: Vec<String>,
    /// "Move Approvals to Connect": the code carries the Connect route, and the hosted
    /// membership stays until the first round trip.
    via_connect: bool,
}

/// A move of the approvals that ended, for frames 4c and 4d of the sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Moved {
    pub(crate) vault: String,
    pub(crate) joined: Vec<String>,
    /// The old devices left the hosted relay (`MoveDone::hosted_removed`).
    pub(crate) removed: bool,
    /// A notifications-only team whose devices did not all leave the hosted relay: 4d.
    pub(crate) failed: bool,
    pub(crate) watches: Vec<String>,
}

/// The state of "Send questions through the relay" in the window.
#[derive(Default)]
pub(crate) struct QuestionsUi {
    /// A call of the Mac's node: the questions team, or a step of a move.
    node_call: Option<NodeCall>,
    /// A move that waits for a device in the node team.
    node_move: Option<NodeMove>,
    /// The last move that ended, until its sheet closes.
    moved: Option<Moved>,
    /// The vaults (list IDs) whose move left an old entry on the hosted relay ("Later"
    /// of frame 4d), for the row of the This Mac group. In memory only.
    old_hosted: BTreeSet<String>,
    pending: Option<NewTeam>,
    creating: Option<Creating>,
    /// Why the last try of the team sheet failed.
    pub(crate) error: Option<String>,
    /// The devices of the questions team on the relay, while the relay answers.
    devices: Option<Task<Result<Vec<TeamDevice>, SyncError>>>,
    devices_read: Option<Instant>,
    /// The push state of each device of the team `push_team`, by relay device number,
    /// as the relay said last.
    push: BTreeMap<u64, bool>,
    push_team: Option<String>,
    repaint: Option<egui::Context>,
    /// A pasted link of the questions team that waits for the owner check.
    join_request: Option<JoinRequest>,
    /// This Mac joins the questions team: the safety words, then the confirmation.
    joining: Option<Joining>,
    /// The safety words of the join, for the sheet.
    pub(crate) join_words: Option<String>,
    /// The rounds of relay revocations on their way.
    revoking: Vec<Revoking>,
    /// The revokes that the owner asked for, until the relay answered for each device.
    revoke_groups: Vec<RevokeGroup>,
    /// The failed tries of the pending relay revocations in the vault session
    /// `revoke_epoch`: a new session tries each again.
    revoke_tries: BTreeMap<RevokeKey, RevokeTry>,
    revoke_epoch: Option<[u8; 32]>,
    /// The pending relay revocations as the vault said last.
    revoke_read: Option<RevokeRead>,
    /// The count of removed devices that could not be read, as the log said last.
    unreadable_logged: usize,
    /// Test only: how many writes of a relay confirmation to the vault fail next.
    #[cfg(test)]
    revoke_save_fails_for_test: u32,
    /// The owner chose "Move Approvals to Connect": the owner check that follows starts
    /// that move.
    connect_move: bool,
    /// The end of "Move Approvals to Connect" after the first round trip: the devices of
    /// the kept hosted team leave its relay, then the membership goes. Its result: whether
    /// every other device left.
    retiring: Option<Task<Result<bool, String>>>,
    /// `POST /v1/connect` answered `410` (plan s7 unit M5): the sheet shows the choices.
    pub(crate) connect_ended: Option<PathEnded>,
    /// The last answer of the questions waiter that the retire check looked at: a frame
    /// reads the vault only after a new answer.
    retire_seen: Option<(String, u64)>,
}

impl QuestionsUi {
    /// Erase the team code and the link that wait for the owner check, and give up a
    /// join of the questions team: its key never reaches a vault.
    pub(crate) fn forget_codes(&mut self) {
        self.pending = None;
        self.join_request = None;
        // The key of a move goes from the window; the node drops its own at a stop.
        self.node_move = None;
        self.join_words = None;
        if let Some(joining) = self.joining.take() {
            cancel_join(joining);
        }
    }

    /// Cancel of the team sheet: the team code that waits for the owner check goes.
    pub(crate) fn forget_pending(&mut self) {
        self.pending = None;
    }

    /// Whether this Mac joins the questions team of the vault `id` now.
    pub(crate) fn joining(&self, id: &str) -> bool {
        self.joining
            .as_ref()
            .is_some_and(|joining| joining.vault == id)
    }

    /// Whether the relay makes the team of the vault `id` now.
    pub(crate) fn creating(&self, id: &str) -> bool {
        self.creating
            .as_ref()
            .is_some_and(|creating| creating.vault == id)
    }
}

/// What Devices shows of one trusted device of the vault: its kind, how it answers, and
/// its push state when the relay tells it.
// Unused since Settings > Devices lists every device itself (plan S2–S3, unit N7).
#[allow(dead_code)]
pub(crate) fn device_words(device: &TrustedDevice, this_mac: bool, push: Option<bool>) -> String {
    let mut words = match (device.kind, this_mac) {
        (TrustedDeviceKind::Mac, true) => concat!("This ", crate::computer!()).to_owned(),
        (TrustedDeviceKind::Mac, false) => concat!(
            crate::computer_cap!(),
            " · answers after ",
            crate::touch_id!()
        )
        .to_owned(),
        (TrustedDeviceKind::Iphone, _) if device.answer_key.is_some() => {
            "iPhone · answers with Face ID".to_owned()
        }
        (TrustedDeviceKind::Iphone, _) => "iPhone · its Face ID key has not synced yet".to_owned(),
        // A watch registers no push token in v1 (ADR 0039 §7): no push state.
        (TrustedDeviceKind::Watch, _) if device.answer_key.is_some() => {
            return "Apple Watch · allows access requests once, on a wrist".to_owned();
        }
        (TrustedDeviceKind::Watch, _) => {
            return "Apple Watch · its answer key is missing; connect it again".to_owned();
        }
    };
    match push {
        Some(true) => words.push_str(" · Push on"),
        Some(false) => words.push_str(" · Push off"),
        None => {}
    }
    words
}

/// The name of a trusted device in a list: "<name> (Apple Watch)" for a watch (ADR 0039).
pub(crate) fn device_label(device: &TrustedDevice) -> String {
    match device.kind {
        TrustedDeviceKind::Watch => crate::questions::device_link::watch_label(&device.name),
        TrustedDeviceKind::Mac | TrustedDeviceKind::Iphone => device.name.clone(),
    }
}

/// One row of the devices of the questions.
// Unused since Settings > Devices lists every device itself (plan S2–S3, unit N7).
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceRow {
    pub(crate) name: String,
    pub(crate) words: String,
    /// The trusted device UUID, for "Remove…".
    pub(crate) uuid: String,
    /// Every device but this Mac can be removed here; this Mac turns the questions off.
    pub(crate) removable: bool,
}

/// What the removal of a trusted device means, for its confirmation.
pub(crate) fn removal_words(kind: TrustedDeviceKind, icloud: bool) -> String {
    let device = match kind {
        TrustedDeviceKind::Mac => concat!("this ", crate::computer!()),
        TrustedDeviceKind::Iphone => "this iPhone",
        TrustedDeviceKind::Watch => "this Apple Watch",
    };
    let mut words = format!(
        concat!(
            "It can no longer answer the questions of this vault, and Apassy makes a new question key, so {device} cannot read the next questions. Apassy also removes it from the relay when this ",
            crate::computer!(),
            " can, so it gets no more notifications. To answer again it needs a new link and your confirmation."
        ),
        device = device
    );
    if icloud {
        words.push_str(
            " This vault syncs through iCloud Drive (a folder): the device keeps its copy of the vault until you remove the vault from it or from iCloud Drive. It can no longer answer.",
        );
    }
    words
}

impl DesktopApp {
    pub(crate) fn wake_questions(&self) {
        if let Some(questions) = &self.owner.questions {
            questions.wake();
        }
    }

    /// "Send questions through the relay" goes on: the owner check for the relay sync
    /// team of the vault, or the sheet of a notifications-only team. Nothing changes
    /// before the check passes.
    pub(crate) fn questions_turn_on(&mut self, ctx: Option<&egui::Context>) {
        let node_origin = self.questions_node_origin();
        let state = self.owner_ui.session.with_vault(|vault| {
            if vault.is_locked() {
                return None;
            }
            let availability = questions_availability(vault).ok()?;
            let url = vault
                .relay_device()
                .ok()
                .flatten()
                .map(|device| device.relay_url);
            Some((availability, url))
        });
        match state.flatten() {
            None => self.set_err("Unlock the vault first."),
            Some((QuestionsAvailability::On { .. }, _)) => {}
            Some((QuestionsAvailability::Removed { sync: true, .. }, _)) => {
                self.set_err(REMOVED_SYNC);
            }
            Some((QuestionsAvailability::Removed { sync: false, .. }, _)) => {
                // The removed key goes; this Mac joins the team again with a new one.
                let dropped = self
                    .owner_ui
                    .session
                    .with_vault(|vault| disable_questions(vault).is_ok());
                if dropped != Some(true) {
                    return self.set_err("Unlock the vault first.");
                }
                self.wake_questions();
                self.questions_open_team_sheet(ctx);
            }
            Some((QuestionsAvailability::CanTurnOn { team_id }, Some(relay_url))) => self
                .ask_owner(
                    OwnerRequest::EnableRelayQuestions {
                        relay_url,
                        team_id: Some(team_id),
                    },
                    ctx,
                ),
            // The Mac's node on the tailnet carries them: no hosted team.
            Some((QuestionsAvailability::NeedsTeam, _)) if node_origin.is_some() => self.ask_owner(
                OwnerRequest::EnableRelayQuestions {
                    relay_url: node_origin.unwrap_or_default(),
                    team_id: None,
                },
                ctx,
            ),
            Some(_) => self.questions_open_team_sheet(ctx),
        }
    }

    /// The node origin of the Mac's node while it runs on the tailnet: the questions can
    /// go there (plan S2–S3, D6). `None`: the hosted Connect path.
    pub(crate) fn questions_node_origin(&self) -> Option<String> {
        self.cloud_node().and_then(|node| node.pairing_origin())
    }

    /// The Connect route that the pairing codes of this Mac's node carry now
    /// (`crate::relay::pairing::pairing_route`): `Some` only while the node runs with the
    /// "Apassy Connect" route on an account that Connect named. It reads the node's
    /// memory and one small file: call it when a code is made, not in every frame.
    pub(crate) fn questions_connect_route(&self) -> Option<TunnelRoute> {
        let node = self.cloud_node()?;
        crate::relay::pairing::pairing_route(
            &node.connect_status(),
            &crate::connect::configured_origin(),
        )
    }

    /// Whether "Move Approvals to Connect" can run for the open vault: the questions go
    /// through another relay, and this Mac's node runs on Apassy Connect.
    pub(crate) fn questions_can_move_to_connect(&self) -> bool {
        self.questions_can_move()
            && self.cloud_node().is_some_and(|node| {
                let status = node.connect_status();
                status.available && status.on && status.running && status.public_name.is_some()
            })
    }

    /// "Move Approvals to Connect": the owner check with the origin of the node, then a
    /// team on the node and the pairing sheet with a code that carries the Connect route
    /// ([`Self::questions_enable_with`]). Nothing changes before the check passes.
    pub(crate) fn questions_move_to_connect(&mut self, ctx: Option<&egui::Context>) {
        if !self.questions_can_move_to_connect() {
            return self.set_err(concat!(
                "Turn on Apassy Connect for this ",
                crate::computer!(),
                " first. The approvals of this vault then move to Apassy Connect."
            ));
        }
        let origin = self.questions_node_origin().unwrap_or_default();
        self.sync.relay.questions.connect_move = true;
        self.ask_owner(
            OwnerRequest::EnableRelayQuestions {
                relay_url: origin,
                team_id: None,
            },
            ctx,
        );
    }

    /// The hosted relay ended the questions of the open vault for good (`410`): the
    /// questions wait on this Mac, and Settings › Devices shows the choices.
    pub(crate) fn questions_ended(&self) -> Option<PathEnded> {
        let ended = self
            .owner
            .questions
            .as_ref()
            .and_then(|questions| questions.view().ended);
        ended.or(self.sync.relay.questions.connect_ended)
    }

    /// The relay of the hosted membership that "Move Approvals to Connect" keeps until the
    /// first round trip, while it waits; `None` otherwise.
    pub(crate) fn questions_connect_pending(&self) -> Option<String> {
        self.owner_ui
            .session
            .with_vault(|vault| retiring_questions_membership(vault).ok().flatten())
            .flatten()
            .map(|membership| membership.relay_url)
    }

    /// "Undo" of a waiting "Move Approvals to Connect": the hosted team carries the
    /// questions again; the node team stays unused. No owner check: the hosted team had
    /// the approvals before, and nothing new can approve.
    pub(crate) fn questions_undo_connect_move(&mut self) {
        let undone = self
            .owner_ui
            .session
            .with_vault(|vault| undo_move_to_connect(vault).map_err(|error| error.to_string()));
        match undone {
            Some(Ok(Some(_))) => {
                self.wake_questions();
                self.set_ok("Approvals go through the old server again. Nothing else changed.");
            }
            Some(Ok(None)) => {}
            Some(Err(text)) => self.set_err(format!("Nothing changed. {text}")),
            None => self.set_err("Unlock the vault first. Nothing changed."),
        }
    }

    /// Each frame while "Move Approvals to Connect" waits: once an answer through the node
    /// team took effect (the first round trip), the devices of the kept hosted team leave
    /// its relay and the membership goes, on its own thread. A failure keeps the
    /// membership: the next answer tries again.
    fn questions_retire_poll(&mut self, ctx: &egui::Context) {
        if let Some(task) = self.sync.relay.questions.retiring.as_ref() {
            let done = match task.poll() {
                TaskPoll::Waiting => {
                    ctx.request_repaint_after(Duration::from_millis(200));
                    return;
                }
                TaskPoll::Done(result) => Some(result),
                TaskPoll::Lost => None,
            };
            self.sync.relay.questions.retiring = None;
            match done {
                Some(Ok(true)) => self.set_ok(
                    "The first approval went through Apassy Connect. The old devices are removed from the old server.",
                ),
                Some(Ok(false)) => self.set_ok(
                    "The first approval went through Apassy Connect. The old server may still list the old devices; it carries nothing.",
                ),
                Some(Err(text)) => self.set_note(format!(
                    "Approvals go through Apassy Connect. The old path stays for now: {text}"
                )),
                None => {}
            }
            self.wake_questions();
            return;
        }
        let Some(view) = self
            .owner
            .questions
            .as_ref()
            .map(|questions| questions.view())
        else {
            return;
        };
        let Some((answered_team, at)) = view.last_answer else {
            return;
        };
        let seen = Some((answered_team.clone(), at));
        if self.sync.relay.questions.retire_seen == seen {
            return;
        }
        self.sync.relay.questions.retire_seen = seen;
        let found = self.owner_ui.session.with_vault(|vault| {
            let hosted = retiring_questions_membership(vault).ok().flatten()?;
            let team = vault.questions_team().ok().flatten()?;
            (team == answered_team).then_some(hosted)
        });
        let Some(Some(hosted)) = found else {
            return;
        };
        let vault = self.owner_ui.session.shared_vault();
        self.sync.relay.questions.retiring = Some(Task::spawn(Some(ctx.clone()), move || {
            let all = leave_hosted_team(&hosted);
            let mut guard = vault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let open = guard
                .as_mut()
                .filter(|open| !open.is_locked())
                .ok_or_else(|| "the vault is locked".to_owned())?;
            finish_move_to_connect(open).map_err(|error| error.to_string())?;
            Ok(all)
        }));
    }

    /// Whether "Move approvals to this Mac" can run for the open vault: the node runs on
    /// the tailnet and the questions go through another relay.
    pub(crate) fn questions_can_move(&self) -> bool {
        let Some(origin) = self.questions_node_origin() else {
            return false;
        };
        self.owner_ui
            .session
            .with_vault(|vault| questions_membership(vault).ok().flatten())
            .flatten()
            .is_some_and(|membership| !crate::node::questions_team::on_node(&membership, &origin))
    }

    /// "Move approvals to this Mac": the owner check with the node origin, then a team on
    /// the node and the pairing sheet ([`Self::questions_enable_with`]). Nothing changes
    /// before the check passes.
    pub(crate) fn questions_move_to_node(&mut self, ctx: Option<&egui::Context>) {
        if !self.questions_can_move() {
            return self.set_err(
                concat!("Turn on the direct connection (Tailscale) first. The approvals of this vault then move to this ", crate::computer!(), "."),
            );
        }
        let origin = self.questions_node_origin().unwrap_or_default();
        self.ask_owner(
            OwnerRequest::EnableRelayQuestions {
                relay_url: origin,
                team_id: None,
            },
            ctx,
        );
    }

    /// The address and the node name that a device link of the questions team of the open
    /// vault `id` names: the pinned node origin with its alternatives (node-pairing-v1
    /// section 6). `None` for a hosted team: today's link.
    pub(crate) fn questions_node_advertise(&self, id: &str) -> Option<(RelayUrl, String)> {
        if self.vault_list.current.as_deref() != Some(id) {
            return None;
        }
        let membership = self
            .owner_ui
            .session
            .with_vault(|vault| questions_membership(vault).ok().flatten())
            .flatten()?;
        membership.pin.as_ref()?;
        let url = crate::sync::membership_relay_url(&membership).ok()?;
        Some((url, device_name()))
    }

    /// The client of a move of the vault `id` and what its links name, while it waits for
    /// a device.
    pub(crate) fn questions_move_client(
        &self,
        id: &str,
    ) -> Option<(QuestionsClient, RelayUrl, String)> {
        self.sync
            .relay
            .questions
            .node_move
            .as_ref()
            .filter(|moving| moving.vault == id)
            .map(|moving| {
                (
                    moving.client.clone(),
                    moving.url.clone(),
                    moving.name.clone(),
                )
            })
    }

    /// The move sheet of the vault `id` (frame 4b): the iPhone that pairs again, and
    /// whether the old devices leave Apassy relay now (step 3, no Cancel). `None` without
    /// a move.
    pub(crate) fn questions_move_sheet(&self, id: &str) -> Option<(String, bool)> {
        let questions = &self.sync.relay.questions;
        let moving = questions
            .node_move
            .as_ref()
            .filter(|moving| moving.vault == id)?;
        let removing = questions
            .node_call
            .as_ref()
            .is_some_and(|call| call.vault == id);
        let iphone = self
            .owner_ui
            .session
            .with_vault(|vault| {
                vault
                    .trusted_devices()
                    .unwrap_or_default()
                    .into_iter()
                    .find(|device| device.kind == TrustedDeviceKind::Iphone)
                    .map(|device| device.name)
            })
            .flatten()
            .or_else(|| moving.joined.first().cloned())
            .unwrap_or_else(|| "your iPhone".to_owned());
        Some((iphone, removing))
    }

    /// The move of the vault `id` that ended, while its sheet shows (frames 4c and 4d).
    pub(crate) fn questions_moved(&self, id: &str) -> Option<&Moved> {
        self.sync
            .relay
            .questions
            .moved
            .as_ref()
            .filter(|moved| moved.vault == id)
    }

    /// The sheet of an ended move closes. `later` ("Later" of frame 4d) keeps the row
    /// "Old entry still on Apassy relay" in the This Mac group.
    pub(crate) fn questions_move_seen(&mut self, later: bool) {
        let questions = &mut self.sync.relay.questions;
        if let Some(moved) = questions.moved.take()
            && later
            && moved.failed
        {
            questions.old_hosted.insert(moved.vault);
        }
    }

    /// Whether a move of the open vault left an old entry on the hosted relay.
    pub(crate) fn questions_old_hosted_entry(&self) -> bool {
        self.vault_list
            .current
            .as_deref()
            .is_some_and(|id| self.sync.relay.questions.old_hosted.contains(id))
    }

    /// Cancel of the move sheet before the join: the node forgets the move
    /// (`Node::cancel_move`), and the questions stay on the hosted team. After the join there is no cancel: the end of
    /// the move runs.
    pub(crate) fn questions_cancel_move(&mut self, id: &str) {
        let questions = &mut self.sync.relay.questions;
        let waiting = questions
            .node_move
            .as_ref()
            .is_some_and(|moving| moving.vault == id && moving.joined.is_empty());
        if !waiting || questions.node_call.is_some() {
            return;
        }
        questions.node_move = None;
        if let Some(node) = self.cloud_node() {
            node.cancel_move();
        }
    }

    /// The device `name` joined the team `team_id` of the vault `id` (its confirmation
    /// wrote its row): when it is the node team of a move, the move ends now, on its own
    /// thread.
    pub(crate) fn questions_device_joined(&mut self, id: &str, team_id: &str, name: &str) {
        let moving = self
            .sync
            .relay
            .questions
            .node_move
            .as_mut()
            .filter(|moving| moving.vault == id && moving.team_id == team_id);
        let Some(moving) = moving else {
            return;
        };
        moving.joined.push(name.to_owned());
        let via_connect = moving.via_connect;
        if self.sync.relay.questions.node_call.is_some() {
            return;
        }
        let Some(node) = self.cloud_node() else {
            return;
        };
        let vault = self.owner_ui.session.shared_vault();
        let task = Task::spawn(self.sync.relay.questions.repaint.clone(), move || {
            if via_connect {
                // The hosted membership stays until the first round trip.
                node.finish_move_keeping_hosted(&vault, &device_name())
                    .map(|_| NodeDone::MovedKeeping)
                    .map_err(|error| error.message)
            } else {
                node.finish_move(&vault, &device_name())
                    .map(NodeDone::Moved)
                    .map_err(|error| error.message)
            }
        });
        self.sync.relay.questions.node_call = Some(NodeCall {
            vault: id.to_owned(),
            task,
        });
    }

    /// After the owner check with the node origin: the questions team on the node, or the
    /// first step of a move when the questions go through another relay, on its own
    /// thread.
    fn questions_node_start(&mut self) {
        let Some(id) = self.vault_list.current.clone() else {
            return self.set_err("Open a vault of the list first.");
        };
        let Some(node) = self.cloud_node() else {
            return self.set_err("This build has no node. Nothing changed.");
        };
        if self.sync.relay.questions.node_call.is_some() {
            return;
        }
        let elsewhere = self.questions_can_move();
        let vault = self.owner_ui.session.shared_vault();
        if !elsewhere {
            self.sync.relay.questions.connect_move = false;
        }
        let task = Task::spawn(self.sync.relay.questions.repaint.clone(), move || {
            let device = device_name();
            let done = if elsewhere {
                node.move_approvals(&vault, &device)
                    .map(|start| NodeDone::MoveStarted(Box::new(start)))
            } else {
                node.ensure_questions_team(&vault, &device)
                    .map(|_| NodeDone::Team)
            };
            done.map_err(|error| error.message)
        });
        self.sync.relay.questions.node_call = Some(NodeCall { vault: id, task });
    }

    /// The answer of a call of the node.
    fn questions_node_poll(&mut self, ctx: &egui::Context) {
        let done = match self
            .sync
            .relay
            .questions
            .node_call
            .as_ref()
            .map(|call| call.task.poll())
        {
            Some(TaskPoll::Waiting) => {
                ctx.request_repaint_after(Duration::from_millis(200));
                return;
            }
            Some(TaskPoll::Done(result)) => Some(result),
            Some(TaskPoll::Lost) => None,
            None => return,
        };
        let Some(call) = self.sync.relay.questions.node_call.take() else {
            return;
        };
        let open = self.vault_list.current.as_deref() == Some(call.vault.as_str());
        match done {
            Some(Ok(NodeDone::Team)) => {
                self.wake_questions();
                self.set_ok(concat!(
                    "Approvals now go through this ",
                    crate::computer!(),
                    ". Scan the code with Apassy on your iPhone."
                ));
                if open {
                    self.questions_add_iphone(Some(ctx));
                }
            }
            Some(Ok(NodeDone::MoveStarted(start))) if open => {
                let start = *start;
                // The questions still go through the hosted team here.
                let (questions_only, watches) = self
                    .owner_ui
                    .session
                    .with_vault(|vault| {
                        let only = questions_membership(vault)
                            .ok()
                            .flatten()
                            .is_some_and(|membership| questions_only(&membership));
                        let watches = vault
                            .trusted_devices()
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|device| device.kind == TrustedDeviceKind::Watch)
                            .map(|device| device.name)
                            .collect();
                        (only, watches)
                    })
                    .unwrap_or_default();
                self.sync.relay.questions.moved = None;
                let via_connect = std::mem::take(&mut self.sync.relay.questions.connect_move);
                self.sync.relay.questions.node_move = Some(NodeMove {
                    vault: call.vault.clone(),
                    team_id: start.team_id.clone(),
                    client: start.client,
                    url: start.url,
                    name: start.name,
                    questions_only,
                    watches,
                    joined: Vec::new(),
                    via_connect,
                });
                self.set_note(concat!(
                    "Scan the pairing code with Apassy on your iPhone. The approvals move to this ",
                    crate::computer!(),
                    " when you confirm it here."
                ));
                self.sync_open_sheet(SyncSheet::AddIphone { id: call.vault }, Some(ctx));
            }
            Some(Ok(NodeDone::MovedKeeping)) => {
                let moving = self.sync.relay.questions.node_move.take();
                if let Some(moving) = moving
                    && self.sync.relay.add_open_for(&call.vault)
                {
                    self.sync.relay.questions.moved = Some(Moved {
                        vault: call.vault.clone(),
                        joined: moving.joined,
                        removed: false,
                        failed: false,
                        watches: moving.watches,
                    });
                }
                self.wake_questions();
                let questions = &mut self.sync.relay.questions;
                questions.push.clear();
                questions.push_team = None;
                questions.devices_read = None;
                self.set_ok(CONNECT_MOVE_WAITS);
            }
            Some(Ok(NodeDone::MoveStarted(_))) => {
                self.sync.relay.questions.connect_move = false;
                if let Some(node) = self.cloud_node() {
                    node.cancel_move();
                }
                self.set_err("The open vault changed. The approvals stay where they are.");
            }
            Some(Ok(NodeDone::Moved(done))) => {
                let moving = self.sync.relay.questions.node_move.take();
                let (questions_only, watches, joined) = moving
                    .map(|moving| (moving.questions_only, moving.watches, moving.joined))
                    .unwrap_or_default();
                let moved = Moved {
                    vault: call.vault.clone(),
                    joined,
                    removed: done.hosted_removed,
                    failed: questions_only && !done.hosted_removed,
                    watches,
                };
                // Frames 4c and 4d show in the sheet; a closed sheet keeps only the row
                // of an old entry.
                let shown = self.sync.relay.add_open_for(&call.vault);
                if shown {
                    self.sync.relay.questions.moved = Some(moved);
                } else if moved.failed {
                    self.sync.relay.questions.old_hosted.insert(moved.vault);
                }
                self.wake_questions();
                let questions = &mut self.sync.relay.questions;
                questions.push.clear();
                questions.push_team = None;
                questions.devices_read = None;
                if done.hosted_removed {
                    self.set_ok(concat!(
                        "Approvals now go through this ",
                        crate::computer!(),
                        ". The old devices are removed from the old server."
                    ));
                } else {
                    self.set_ok(concat!(
                        "Approvals now go through this ",
                        crate::computer!(),
                        "."
                    ));
                }
            }
            Some(Err(text)) => {
                self.sync.relay.questions.node_move = None;
                self.sync.relay.questions.connect_move = false;
                self.sync.relay.questions.error = Some(text.clone());
                self.set_err(format!("Nothing changed. {text}"));
            }
            None => {
                self.sync.relay.questions.node_move = None;
                self.sync.relay.questions.connect_move = false;
                self.set_err("The node did not answer. Nothing changed.");
            }
        }
    }

    /// The sheet of a notifications-only team: a new team, or a join of the team that
    /// the vault has.
    fn questions_open_team_sheet(&mut self, ctx: Option<&egui::Context>) {
        match self.vault_list.current.clone() {
            Some(id) => self.sync_open_sheet(SyncSheet::QuestionsTeam { id }, ctx),
            None => self.set_err("Open a vault of the list first."),
        }
    }

    /// "Set Up…" of your own server in Settings › Devices: the sheet of a team on a server
    /// that the owner runs (or the join of the vault's team), never this Mac's node.
    pub(crate) fn questions_own_server(&mut self, ctx: Option<&egui::Context>) {
        self.questions_open_team_sheet(ctx);
    }

    /// "Send questions through the relay" goes off: no check, it takes authority away.
    /// Relay sync never changes.
    pub(crate) fn questions_turn_off(&mut self) {
        let result = self.owner_ui.session.with_vault(|vault| {
            if vault.is_locked() {
                return Err("Unlock the vault first.".to_owned());
            }
            disable_questions(vault)
                .map(|_| ())
                .map_err(|error| format!("Apassy could not turn it off: {error}"))
        });
        match result.unwrap_or_else(|| Err("Unlock the vault first.".to_owned())) {
            Ok(()) => {
                self.wake_questions();
                let questions = &mut self.sync.relay.questions;
                questions.push.clear();
                questions.push_team = None;
                questions.devices_read = None;
                self.set_note(concat!(
                    "Questions stay on this ",
                    crate::computer!(),
                    " and the paired iPhones on this network."
                ));
            }
            Err(message) => self.set_err(message),
        }
    }

    /// Wait for the relay call of a new team and take its answer, for a test.
    #[cfg(test)]
    pub(crate) fn questions_settle_for_test(&mut self) {
        let ctx = egui::Context::default();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            self.questions_poll(&ctx);
            let busy = self.sync.relay.questions.creating.is_some()
                || self.sync.relay.questions.devices.is_some()
                || !self.sync.relay.questions.revoking.is_empty();
            if !busy || Instant::now() > deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// "Turn On…" of the team sheet: the fields are checked, then the owner check. The
    /// team code waits in memory for the check only.
    pub(crate) fn questions_ask_new_team(
        &mut self,
        entry: &VaultEntry,
        url: &str,
        code: Zeroizing<String>,
        device: &str,
        ctx: Option<&egui::Context>,
    ) -> Result<(), String> {
        let url = match url.trim() {
            "" => DEFAULT_RELAY_URL.to_owned(),
            typed => RelayUrl::parse(typed)
                .map_err(|error| format!("{error}."))?
                .as_str()
                .to_owned(),
        };
        let code = Zeroizing::new(code.trim().to_owned());
        if !code.is_empty() && !valid_team_code(&code) {
            return Err(
                "Type the team code from the operator of the relay. It starts with apassy_tcd_."
                    .to_owned(),
            );
        }
        let device = match device.trim() {
            "" => device_name(),
            typed => typed.to_owned(),
        };
        self.sync.relay.questions.error = None;
        self.sync.relay.questions.pending = Some(NewTeam {
            vault: entry.id.clone(),
            name: entry.name.clone(),
            url: url.clone(),
            code,
            device,
        });
        self.ask_owner(
            OwnerRequest::EnableRelayQuestions {
                relay_url: url,
                team_id: None,
            },
            ctx,
        );
        Ok(())
    }

    /// After the owner check of "Send questions through the relay": `proof` must name
    /// exactly this relay and team, in this vault session.
    pub(crate) fn questions_enable_with(
        &mut self,
        relay_url: String,
        team_id: Option<String>,
        proof: OwnerProof,
    ) {
        let expected = OwnerAction::EnableRelayQuestions {
            relay_url: relay_url.clone(),
            team_id: team_id.clone(),
        };
        let checked = self
            .owner_ui
            .session
            .with_vault(|vault| proof.check(&expected, &vault.epoch()));
        match checked {
            Some(Ok(())) => {}
            Some(Err(refusal)) => {
                self.sync.relay.questions.pending = None;
                return self.set_err(refusal.message());
            }
            None => {
                self.sync.relay.questions.pending = None;
                self.sync.relay.questions.join_request = None;
                return self.set_err("Unlock the vault first. Nothing changed.");
            }
        }
        // The Mac's node on the tailnet: its team of devices, or a move to it.
        if team_id.is_none() && self.questions_node_origin().as_deref() == Some(relay_url.as_str())
        {
            self.sync.relay.questions.pending = None;
            return self.questions_node_start();
        }
        let join = self
            .sync
            .relay
            .questions
            .join_request
            .as_ref()
            .is_some_and(|join| Some(&join.team_id) == team_id.as_ref() && join.url == relay_url);
        match team_id {
            Some(_) if join => self.questions_join_start(),
            Some(team_id) => self.questions_enable_sync_team(&relay_url, &team_id),
            None => self.questions_create_team(&relay_url),
        }
    }

    /// "Join…" of the team sheet: the pasted link must be of the questions team of the
    /// vault; then the owner check names the relay and that team. The link waits in
    /// memory for the check only.
    pub(crate) fn questions_ask_join(
        &mut self,
        entry: &VaultEntry,
        team_id: &str,
        link: Zeroizing<String>,
        device: &str,
        ctx: Option<&egui::Context>,
    ) -> Result<(), String> {
        let link = Zeroizing::new(link.trim().to_owned());
        if link.is_empty() {
            return Err(concat!(
                "Paste the link from a ",
                crate::computer!(),
                " that has the questions on."
            )
            .to_owned());
        }
        let (url, code) = PendingJoin::parse_link(&link, DEFAULT_RELAY_URL)
            .map_err(|_| "This is not a device link of this vault.".to_owned())?;
        if link_code_team(&code) != Some(team_id) {
            return Err(concat!(
                "This link is of another team. Make the link on a ",
                crate::computer!(),
                " that has the questions of this vault on."
            )
            .to_owned());
        }
        let device = match device.trim() {
            "" => device_name(),
            typed => typed.to_owned(),
        };
        let questions = &mut self.sync.relay.questions;
        questions.error = None;
        questions.join_request = Some(JoinRequest {
            vault: entry.id.clone(),
            team_id: team_id.to_owned(),
            url: url.as_str().to_owned(),
            link,
            device,
        });
        self.ask_owner(
            OwnerRequest::EnableRelayQuestions {
                relay_url: url.as_str().to_owned(),
                team_id: Some(team_id.to_owned()),
            },
            ctx,
        );
        Ok(())
    }

    /// After the owner check: send the link with a new key of this Mac, on its own
    /// thread.
    fn questions_join_start(&mut self) {
        let Some(request) = self.sync.relay.questions.join_request.take() else {
            return self.set_err("The sheet is closed. Nothing changed.");
        };
        if self.vault_list.current.as_deref() != Some(request.vault.as_str()) {
            return self.set_err("The open vault changed. Nothing changed.");
        }
        if let Some(old) = self.sync.relay.questions.joining.take() {
            cancel_join(old);
        }
        let JoinRequest {
            vault,
            team_id,
            url,
            link,
            device,
        } = request;
        let name = device.clone();
        let task = Task::spawn(self.sync.relay.questions.repaint.clone(), move || {
            PendingJoin::request_with_key(&link, &url, &name, DeviceKey::generate()?)
        });
        self.sync.relay.questions.joining = Some(Joining {
            vault,
            team_id,
            device,
            phase: JoinPhase::Requesting(task),
        });
    }

    /// "Cancel" of a join: the other Mac no longer lists this Mac.
    pub(crate) fn questions_join_cancel(&mut self) {
        let questions = &mut self.sync.relay.questions;
        questions.join_request = None;
        questions.join_words = None;
        if let Some(joining) = questions.joining.take() {
            cancel_join(joining);
        }
    }

    /// Each frame: the steps of a join of the questions team.
    fn questions_join_poll(&mut self, ctx: &egui::Context) {
        let Some(joining) = self.sync.relay.questions.joining.take() else {
            return;
        };
        let Joining {
            vault,
            team_id,
            device,
            phase,
        } = joining;
        let fail = |app: &mut Self, text: String| {
            app.sync.relay.questions.join_words = None;
            app.questions_failed(text);
        };
        let phase = match phase {
            JoinPhase::Requesting(task) => match task.poll() {
                TaskPoll::Waiting => JoinPhase::Requesting(task),
                TaskPoll::Lost => {
                    return fail(
                        self,
                        "The relay call ended without an answer. Try again.".to_owned(),
                    );
                }
                TaskPoll::Done(Err(error)) => {
                    return fail(self, format!("Nothing changed. {}", call_error(error)));
                }
                TaskPoll::Done(Ok(pending)) => {
                    self.sync.relay.questions.join_words = Some(pending.safety.clone());
                    JoinPhase::Waiting {
                        pending: Arc::new(pending),
                        poll: None,
                        next: Instant::now(),
                    }
                }
            },
            JoinPhase::Waiting {
                pending,
                poll,
                next,
            } => match poll.as_ref().map(Task::poll) {
                None if Instant::now() >= next => {
                    let asking = Arc::clone(&pending);
                    let task = Task::spawn(Some(ctx.clone()), move || asking.poll());
                    JoinPhase::Waiting {
                        pending,
                        poll: Some(task),
                        next,
                    }
                }
                None | Some(TaskPoll::Waiting) => JoinPhase::Waiting {
                    pending,
                    poll,
                    next,
                },
                Some(TaskPoll::Lost) | Some(TaskPoll::Done(Ok(None))) => JoinPhase::Waiting {
                    pending,
                    poll: None,
                    next: Instant::now() + JOIN_POLL_EVERY,
                },
                Some(TaskPoll::Done(Err(error))) => {
                    let text = match error {
                        SyncError::Relay(RelayRefusal::JoinRefused) => concat!(
                            "The other ",
                            crate::computer!(),
                            " refused this ",
                            crate::computer!(),
                            ", or the link expired. Nothing changed."
                        )
                        .to_owned(),
                        other => format!("Nothing changed. {}", call_error(other)),
                    };
                    return fail(self, text);
                }
                Some(TaskPoll::Done(Ok(Some(joined)))) => {
                    return self.questions_joined(&vault, &device, joined);
                }
            },
        };
        ctx.request_repaint_after(Duration::from_millis(200));
        self.sync.relay.questions.joining = Some(Joining {
            vault,
            team_id,
            device,
            phase,
        });
    }

    /// The other Mac confirmed: the vault keeps the new key for the questions only, and
    /// this Mac registers. A vault that does not keep it leaves the team again.
    fn questions_joined(&mut self, vault_id: &str, device: &str, joined: JoinedDevice) {
        self.sync.relay.questions.join_words = None;
        let member = joined.member();
        let membership = match (member.device_id(), joined.key_pkcs8()) {
            (Some(device_id), Some(key_pkcs8)) => RelayMembership {
                team_id: member.team_id().to_owned(),
                relay_url: member.relay_url().to_owned(),
                device_id,
                public_key: member.public_key().to_vec(),
                key_pkcs8,
                purposes: BTreeSet::from([MembershipPurpose::Questions]),
                created_at: 0,
                pin: member.url().pin().map(|pin| pin.text()),
                alt: member.url().alternative_list(),
            },
            _ => {
                std::thread::spawn(move || joined.cancel());
                return self.set_err("The relay gave no device number. Nothing changed.");
            }
        };
        let open = self.vault_list.current.as_deref() == Some(vault_id);
        let kept = if open {
            self.owner_ui
                .session
                .with_vault(|vault| join_questions_team(vault, &membership, device))
                .unwrap_or(Err(SyncError::Vault(VaultErrorKind::Locked)))
        } else {
            Err(SyncError::Vault(VaultErrorKind::Locked))
        };
        match kept {
            Ok(_) => {
                drop(joined);
                self.wake_questions();
                if let Some(super::super::Sheet::Vault(super::super::vaults::VaultSheet::Sync(
                    SyncSheet::QuestionsTeam { id },
                ))) = &self.ui.sheet
                    && id == vault_id
                {
                    self.ui.sheet = None;
                }
                self.set_ok("Questions now also go to your other devices through the relay.");
            }
            Err(error) => {
                std::thread::spawn(move || joined.cancel());
                let text = format!(
                    concat!(
                        "The other ",
                        crate::computer!(),
                        " confirmed this ",
                        crate::computer!(),
                        ", but the vault did not keep the key: {}"
                    ),
                    call_error(error)
                );
                self.questions_failed(text);
            }
        }
    }

    /// On through the relay sync team `team_id` of the vault: no relay call.
    fn questions_enable_sync_team(&mut self, relay_url: &str, team_id: &str) {
        let name = device_name();
        let result = self.owner_ui.session.with_vault(|vault| {
            let sync = vault
                .relay_device()?
                .filter(|device| device.team_id == team_id && device.relay_url == relay_url);
            if sync.is_none() {
                return Err(SyncError::NotEnabled);
            }
            enable_questions(vault, &name)
        });
        match result {
            Some(Ok(_)) => {
                self.wake_questions();
                self.set_ok("Questions now also go to your other devices through the relay.");
            }
            Some(Err(SyncError::NotEnabled)) => self.set_err(
                "This vault no longer syncs through the same relay team. Nothing changed.",
            ),
            Some(Err(error)) => self.set_err(format!("Nothing changed. {}", call_error(error))),
            None => self.set_err("Unlock the vault first. Nothing changed."),
        }
    }

    /// On through a new notifications-only team: `POST /v1/teams` on its own thread with
    /// the team code of the sheet, which leaves the memory with the call.
    fn questions_create_team(&mut self, relay_url: &str) {
        let Some(new) = self.sync.relay.questions.pending.take() else {
            return self.set_err("The sheet is closed. Nothing changed.");
        };
        if new.url != relay_url || self.vault_list.current.as_deref() != Some(new.vault.as_str()) {
            return self.set_err("The open vault changed. Nothing changed.");
        }
        if self.sync.relay.questions.creating.is_some() {
            return;
        }
        let NewTeam {
            vault,
            name,
            url,
            code,
            device,
        } = new;
        let connect = code.is_empty();
        let staged = if connect {
            match self.owner_ui.session.with_vault(|open| {
                crate::relay::connect::prepare_connect(open, &url, &name, &device)
            }) {
                Some(Ok(pending)) => Some(pending),
                Some(Err(error)) => return self.questions_failed(error.to_string()),
                None => return self.set_err("Unlock the vault first. Nothing changed."),
            }
        } else {
            None
        };
        let team_device = device.clone();
        let task = Task::spawn(
            self.sync.relay.questions.repaint.clone(),
            move || match staged {
                Some(pending) => crate::relay::connect::create_connect(&pending).map_err(|e| {
                    match e {
                        // `410` (plan s7 unit M5): the free path ended; the sheet shows the
                        // choices.
                        crate::relay::connect::ConnectError::Sync(error) => {
                            match PathEnded::of_sync(error) {
                                Some(why) => crate::questions::worker::ended_text(why),
                                None => e.to_string(),
                            }
                        }
                        other => other.to_string(),
                    }
                }),
                None => new_questions_team(&url, &code, &name, &team_device).map_err(call_error),
            },
        );
        self.sync.relay.questions.creating = Some(Creating {
            vault,
            device,
            task,
            connect,
        });
    }

    /// Each frame: the answer of the relay for a new team, and the device list.
    pub(crate) fn questions_poll(&mut self, ctx: &egui::Context) {
        self.sync.relay.questions.repaint = Some(ctx.clone());
        self.questions_join_poll(ctx);
        self.questions_node_poll(ctx);
        self.questions_retire_poll(ctx);
        self.questions_revocations_poll(ctx);
        let done = match self
            .sync
            .relay
            .questions
            .creating
            .as_ref()
            .map(|c| c.task.poll())
        {
            Some(TaskPoll::Waiting) => {
                ctx.request_repaint_after(Duration::from_millis(200));
                None
            }
            Some(TaskPoll::Done(result)) => Some(Some(result)),
            Some(TaskPoll::Lost) => Some(None),
            None => None,
        };
        if let Some(result) = done
            && let Some(creating) = self.sync.relay.questions.creating.take()
        {
            self.questions_team_made(&creating, result);
        }
        let devices = match self.sync.relay.questions.devices.as_ref().map(Task::poll) {
            Some(TaskPoll::Done(result)) => Some(result.ok()),
            Some(TaskPoll::Lost) => Some(None),
            _ => None,
        };
        if let Some(devices) = devices {
            let questions = &mut self.sync.relay.questions;
            questions.devices = None;
            if let Some(devices) = devices {
                questions.push = devices
                    .into_iter()
                    .filter_map(|device| device.push.map(|push| (device.id, push)))
                    .collect();
            }
        }
    }

    /// The relay made the team, or did not: keep the membership in the open vault.
    fn questions_team_made(
        &mut self,
        creating: &Creating,
        result: Option<Result<RelayMembership, String>>,
    ) {
        let open = self.vault_list.current.as_deref() == Some(creating.vault.as_str());
        let outcome = match result {
            None => Err("The relay call ended without an answer. Try again.".to_owned()),
            Some(Err(error)) => Err(error),
            Some(Ok(membership)) if open => self
                .owner_ui
                .session
                .with_vault(|vault| {
                    if creating.connect {
                        vault.keep_connect_result(&membership)?;
                    }
                    adopt_questions_team(vault, &membership, &creating.device)
                })
                .unwrap_or(Err(SyncError::Vault(VaultErrorKind::Locked)))
                .map(|_| ())
                .map_err(|error| match error {
                    SyncError::AlreadyEnabled => {
                        "This vault sends its questions through the relay already.".to_owned()
                    }
                    other => format!(
                        "The relay made the team, but the vault did not keep it: {}",
                        call_error(other)
                    ),
                }),
            Some(Ok(_)) => Err("The open vault changed. The questions stay off.".to_owned()),
        };
        match outcome {
            Ok(()) => {
                self.wake_questions();
                if let Some(super::super::Sheet::Vault(super::super::vaults::VaultSheet::Sync(
                    SyncSheet::QuestionsTeam { id },
                ))) = &self.ui.sheet
                    && *id == creating.vault
                {
                    self.ui.sheet = None;
                }
                if creating.connect {
                    self.set_ok("Connected. Scan the pairing code with Apassy on your iPhone.");
                    self.questions_add_iphone(None);
                } else {
                    self.set_ok("Questions now also go to your other devices through the relay. Add an iPhone in Devices to answer them there.");
                }
            }
            Err(text) => {
                self.sync.relay.questions.connect_ended =
                    [PathEnded::FreeEnded, PathEnded::Retired]
                        .into_iter()
                        .find(|why| crate::questions::worker::ended_text(*why) == text);
                self.questions_failed(text);
            }
        }
    }

    /// The devices of the questions of the open vault, for Devices: each trusted device
    /// with its words. Asks the relay for the push state every 30 seconds while it shows.
    // Unused since Settings > Devices lists every device itself (plan S2–S3, unit N7).
    #[allow(dead_code)]
    pub(crate) fn questions_devices(&mut self) -> Vec<DeviceRow> {
        let found = self.owner_ui.session.with_vault(|vault| {
            if vault.is_locked() {
                return None;
            }
            let membership = questions_membership(vault).ok()??;
            let me = this_device(vault, &membership).ok().flatten();
            let devices = vault.trusted_devices().ok()?;
            Some((membership, me, devices))
        });
        let Some((membership, me, devices)) = found.flatten() else {
            return Vec::new();
        };
        let questions = &mut self.sync.relay.questions;
        if questions.push_team.as_deref() != Some(membership.team_id.as_str()) {
            questions.push.clear();
            questions.push_team = Some(membership.team_id.clone());
            questions.devices_read = None;
        }
        let due = questions.devices.is_none()
            && questions
                .devices_read
                .is_none_or(|at| at.elapsed() >= DEVICES_EVERY);
        if due && let Ok(client) = QuestionsClient::from_membership(&membership) {
            questions.devices_read = Some(Instant::now());
            questions.devices = Some(Task::spawn(questions.repaint.clone(), move || {
                client.devices()
            }));
        }
        devices
            .iter()
            .map(|device| {
                let this_mac = me.as_ref().is_some_and(|me| me.uuid == device.uuid);
                let push = device
                    .relay_devices
                    .get(&membership.team_id)
                    .and_then(|id| questions.push.get(id).copied());
                DeviceRow {
                    name: device_label(device),
                    words: device_words(device, this_mac, push),
                    uuid: device.uuid.clone(),
                    removable: !this_mac,
                }
            })
            .collect()
    }

    /// "Remove…" of a device in Devices: its confirmation first.
    // Unused since Settings > Devices lists every device itself (plan S2–S3, unit N7).
    #[allow(dead_code)]
    pub(crate) fn questions_ask_remove(&mut self, uuid: &str, ctx: Option<&egui::Context>) {
        match self.vault_list.current.clone() {
            Some(id) => self.sync_open_sheet(
                SyncSheet::RemoveQuestionsDevice {
                    id,
                    uuid: uuid.to_owned(),
                },
                ctx,
            ),
            None => self.set_err("Open a vault of the list first."),
        }
    }

    /// Remove the trusted device `uuid` after its confirmation. No owner check: it takes
    /// authority away. The row stays with `deleted_at` (the removal syncs and wins), the
    /// vault gets a new question key, and the relay revokes the device on a thread of
    /// its own when this Mac is in the team.
    pub(crate) fn questions_remove_device(&mut self, uuid: &str) {
        self.questions_remove_device_checked(uuid, None);
    }
    pub(crate) fn questions_remove_older_device(
        &mut self,
        uuid: &str,
        team: &str,
        proof: OwnerProof,
    ) {
        self.questions_remove_device_checked(uuid, Some((team.to_owned(), proof)));
    }
    fn questions_remove_device_checked(&mut self, uuid: &str, check: Option<(String, OwnerProof)>) {
        let (name, pending) = match self.questions_remove_local(uuid, check) {
            Ok(removed) => removed,
            Err(refused) => return self.set_err(refused.words()),
        };
        self.wake_questions();
        self.sync.relay.questions.devices_read = None;
        let Some(key) = pending else {
            return self.set_ok(format!("“{name}” is removed. It can no longer answer."));
        };
        let waiting = BTreeSet::from([key]);
        self.questions_restart_revocations(&waiting);
        self.questions_track_revoke(name, RevokeWords::Questions, waiting.clone());
        self.questions_send_revocations(Some(&waiting));
    }

    /// Remove the live trusted device `uuid` in the vault, with a new question key in the
    /// same commit. Returns its name and, when the questions team of the vault has a
    /// device number of it, the relay revocation that its removed row now records.
    fn questions_remove_local(
        &mut self,
        uuid: &str,
        check: Option<(String, OwnerProof)>,
    ) -> Result<(String, Option<RevokeKey>), RemoveRefused> {
        let found = self.owner_ui.session.with_vault(|vault| {
            if vault.is_locked() {
                return Err(RemoveRefused::Locked);
            }
            let other = |error: crate::vault::VaultError| {
                RemoveRefused::Other(SyncError::Vault(error.kind()))
            };
            let device = vault
                .trusted_device(uuid)
                .map_err(other)?
                .ok_or(RemoveRefused::NotFound)?;
            let membership = questions_membership(vault).map_err(other)?;
            if let Some((team, proof)) = check {
                let conflict = || RemoveRefused::Other(SyncError::Vault(VaultErrorKind::Conflict));
                proof
                    .check(
                        &OwnerAction::RemoveOlderIphone {
                            device: device.clone(),
                            team: team.clone(),
                        },
                        &vault.epoch(),
                    )
                    .map_err(|_| conflict())?;
                // The older device of a new iPhone or a new watch (ADR 0039).
                if !matches!(
                    device.kind,
                    TrustedDeviceKind::Iphone | TrustedDeviceKind::Watch
                ) || membership.as_ref().is_none_or(|m| m.team_id != team)
                {
                    return Err(conflict());
                }
            }
            if membership.as_ref().is_some_and(|membership| {
                device.sign_key == membership.public_key
                    || device.relay_devices.get(&membership.team_id) == Some(&membership.device_id)
            }) {
                // This Mac turns the questions off instead.
                return Err(RemoveRefused::ThisMac);
            }
            match vault.remove_trusted_device_and_rotate(uuid) {
                Ok(true) => {}
                Ok(false) => return Err(RemoveRefused::NotFound),
                Err(error) => return Err(other(error)),
            }
            let pending = membership.and_then(|membership| {
                let id = *device.relay_devices.get(&membership.team_id)?;
                Some((device.uuid.clone(), membership.team_id, id))
            });
            Ok((device.name, pending))
        });
        found.unwrap_or(Err(RemoveRefused::Locked))
    }

    /// Revoke… of Settings > Devices for trusted devices of another relay (an iPhone and
    /// the watches that go with it): each live one is removed with a new question key,
    /// and the relay revokes each device that it knows. A device removed before whose
    /// relay revocation waits goes to the relay again at once (Try Again), also after a
    /// [`RevokeOutcome::Stop`]. Says "{name} revoked" only when the relay confirmed each
    /// device; otherwise that it waits, and the end of the revoke says the rest. When a
    /// device could not be removed, the revoke ends with that refusal and never says
    /// "revoked" later: the removals that happened still go to the relay, and Devices
    /// lists each until the relay confirms it. Returns false then. `then_account`, the
    /// same device in the Apassy Connect account, is due only after "revoked".
    pub(crate) fn questions_revoke_devices(
        &mut self,
        name: &str,
        uuids: &[String],
        then_account: Option<String>,
    ) -> bool {
        let mut waiting = BTreeSet::new();
        let mut refused = None;
        let mut removed = false;
        for uuid in uuids {
            match self.questions_remove_local(uuid, None) {
                Ok((_, pending)) => {
                    removed = true;
                    waiting.extend(pending);
                }
                // Removed before: its relay revocation goes again, if it waits and this
                // Mac may send it.
                Err(RemoveRefused::NotFound) => match self.questions_pending_key(uuid) {
                    Some(key) => {
                        waiting.insert(key);
                    }
                    None if self.questions_removed_number(uuid).is_some() => {
                        refused.get_or_insert(RemoveRefused::CannotRevoke);
                    }
                    None => {}
                },
                Err(other) => {
                    refused.get_or_insert(other);
                }
            }
        }
        if removed {
            self.wake_questions();
            self.sync.relay.questions.devices_read = None;
        }
        self.questions_restart_revocations(&waiting);
        if let Some(refused) = refused {
            if !waiting.is_empty() {
                self.questions_send_revocations(Some(&waiting));
            }
            self.set_err(refused.words_after(removed));
            return false;
        }
        if waiting.is_empty() {
            self.set_ok(format!("{name} revoked"));
            self.ui.devices.accounts_due.extend(then_account);
            return true;
        }
        self.questions_track_revoke(name.to_owned(), RevokeWords::Devices, waiting.clone());
        if let Some(group) = self.sync.relay.questions.revoke_groups.last_mut() {
            group.then_account = then_account;
        }
        self.set_note(format!(
            "{name} can no longer answer. Revoking it on the relay…"
        ));
        // A revocation that cannot go ends the revoke at once, with its words.
        self.questions_send_revocations(Some(&waiting));
        true
    }

    /// The owner asked for the revocations `keys` (a removal or Try Again): they go at
    /// once, also after a [`RevokeOutcome::Stop`], and the vault is read again. One that
    /// the relay confirmed in this session keeps that ([`RevokeTry::relay_confirmed`]):
    /// its try writes the vault again and calls no relay.
    fn questions_restart_revocations(&mut self, keys: &BTreeSet<RevokeKey>) {
        let questions = &mut self.sync.relay.questions;
        questions.revoke_read = None;
        questions
            .revoke_tries
            .retain(|key, tried| !keys.contains(key) || tried.relay_confirmed);
    }

    /// The pending relay revocation of the removed trusted device `uuid` in the
    /// questions team of the open vault, if one waits that this Mac may send.
    fn questions_pending_key(&self, uuid: &str) -> Option<RevokeKey> {
        let (_, _, pending) = self.questions_pending_revocations()?;
        pending
            .into_iter()
            .find(|pending| pending.uuid == uuid)
            .map(|pending| revoke_key(&pending))
    }

    /// The number in the questions team that the removed trusted device `uuid` still
    /// names, whether or not this Mac may send its revocation.
    fn questions_removed_number(&self, uuid: &str) -> Option<u64> {
        self.owner_ui
            .session
            .with_vault(|vault| {
                if vault.is_locked() {
                    return None;
                }
                let membership = questions_membership(vault).ok().flatten()?;
                vault
                    .removed_relay_number(uuid, &membership.team_id)
                    .ok()
                    .flatten()
            })
            .flatten()
    }

    /// The pending relay revocations of the open vault that this Mac sends, read from the
    /// vault: those of its questions team, never this Mac's own device (by its relay key
    /// or its device number; another Mac revokes that one). The vault already leaves out
    /// a number or a key of a live trusted device.
    fn questions_pending_revocations(
        &self,
    ) -> Option<(String, RelayMembership, Vec<PendingRelayRevocation>)> {
        let vault_id = self.vault_list.current.clone()?;
        self.owner_ui
            .session
            .with_vault(|vault| {
                if vault.is_locked() {
                    return None;
                }
                let membership = questions_membership(vault).ok().flatten()?;
                let pending = vault
                    .pending_relay_revocations(&membership.team_id)
                    .ok()?
                    .into_iter()
                    .filter(|pending| {
                        pending.sign_key != membership.public_key
                            && pending.relay_device_id != membership.device_id
                            && pending.team_id == membership.team_id
                    })
                    .collect();
                Some((vault_id, membership, pending))
            })
            .flatten()
    }

    /// How many removed devices of the open vault cannot be read: their relay revocation
    /// is skipped, and the others still go
    /// ([`crate::vault::Vault::unreadable_removed_devices`]). 0 when the vault is locked
    /// or the questions are off.
    fn questions_read_unreadable(&self) -> usize {
        self.owner_ui
            .session
            .with_vault(|vault| {
                if vault.is_locked() || !matches!(questions_membership(vault), Ok(Some(_))) {
                    return 0;
                }
                vault.unreadable_removed_devices().unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// The words of Settings > Devices when removed devices cannot be read, from the copy
    /// of the last poll (a frame of a new session, before its first poll, reads the vault).
    pub(crate) fn questions_unreadable_note(&self) -> Option<String> {
        let questions = &self.sync.relay.questions;
        let epoch = self.owner_ui.session.epoch();
        let current = self.vault_list.current.as_deref();
        let count = questions
            .revoke_read
            .as_ref()
            .filter(|read| Some(read.vault.as_str()) == current && Some(read.epoch) == epoch)
            .map_or_else(|| self.questions_read_unreadable(), |read| read.unreadable);
        unreadable_note(count)
    }

    /// The removed devices of the open vault whose relay revocation no relay confirmed
    /// yet, each with whether a try of it failed in this vault session, for the rows of
    /// Settings > Devices. The frames read the copy of the last poll; only a frame of a
    /// new session, before its first poll, reads the vault.
    pub(crate) fn questions_unconfirmed_revocations(&self) -> Vec<(PendingRelayRevocation, bool)> {
        let questions = &self.sync.relay.questions;
        let epoch = self.owner_ui.session.epoch();
        let current = self.vault_list.current.as_deref();
        let cached = questions
            .revoke_read
            .as_ref()
            .filter(|read| Some(read.vault.as_str()) == current && Some(read.epoch) == epoch)
            .map(|read| read.pending.clone());
        let pending = match cached {
            Some(pending) => pending,
            None => self
                .questions_pending_revocations()
                .map(|(_, _, pending)| pending)
                .unwrap_or_default(),
        };
        pending
            .into_iter()
            .map(|pending| {
                let failed = questions.revoke_tries.contains_key(&revoke_key(&pending));
                (pending, failed)
            })
            .collect()
    }

    /// Read the pending relay revocations of the open vault again when the copy is of
    /// another vault or session, or older than [`REVOKE_READ_EVERY`] (another Mac may
    /// have confirmed one).
    fn questions_read_revocations(&mut self) {
        let epoch = self.owner_ui.session.epoch();
        let current = self.vault_list.current.clone();
        let now = Instant::now();
        let fresh = self
            .sync
            .relay
            .questions
            .revoke_read
            .as_ref()
            .is_some_and(|read| {
                Some(&read.vault) == current.as_ref()
                    && Some(read.epoch) == epoch
                    && now.saturating_duration_since(read.at) < REVOKE_READ_EVERY
            });
        if fresh {
            return;
        }
        let read = match (current, epoch) {
            (Some(vault), Some(epoch)) => Some(RevokeRead {
                vault,
                epoch,
                at: now,
                pending: self
                    .questions_pending_revocations()
                    .map(|(_, _, pending)| pending)
                    .unwrap_or_default(),
                unreadable: self.questions_read_unreadable(),
            }),
            _ => None,
        };
        let questions = &mut self.sync.relay.questions;
        if let Some(read) = &read
            && read.unreadable != questions.unreadable_logged
        {
            // The count only: no UUID, name, key, or value of a row.
            if read.unreadable > 0 {
                tracing::warn!(
                    rows = read.unreadable,
                    "removed trusted devices skipped: their rows cannot be read"
                );
            }
            questions.unreadable_logged = read.unreadable;
        }
        questions.revoke_read = read;
    }

    fn questions_track_revoke(
        &mut self,
        name: String,
        words: RevokeWords,
        waiting: BTreeSet<RevokeKey>,
    ) {
        self.sync.relay.questions.revoke_groups.push(RevokeGroup {
            name,
            words,
            waiting,
            failed: None,
            unsaved: None,
            then_account: None,
        });
    }

    /// Send a round of relay revocations of the open vault on one thread
    /// ([`revoke_round`]): with `wanted`, those that the owner asked for; without, each
    /// pending one that is due (no failed try in this session, or its wait is over). A
    /// revocation on its way is not sent twice. A wanted one that this Mac cannot send
    /// ends at once, without a confirmation.
    fn questions_send_revocations(&mut self, wanted: Option<&BTreeSet<RevokeKey>>) {
        let now = Instant::now();
        let read = self.questions_pending_revocations();
        let questions = &self.sync.relay.questions;
        let on_way = |key: &RevokeKey| questions.revoking.iter().any(|on| on.keys.contains(key));
        let (vault_id, membership, pending) = match read {
            Some((vault_id, membership, pending)) => (vault_id, Some(membership), pending),
            None => (String::new(), None, Vec::new()),
        };
        let mut work = Vec::new();
        let mut record = Vec::new();
        for pending in pending {
            let key = revoke_key(&pending);
            let tried = questions.revoke_tries.get(&key);
            let due = match wanted {
                Some(wanted) => wanted.contains(&key),
                None => tried.is_none_or(|tried| tried.next.is_some_and(|at| now >= at)),
            };
            if !due || on_way(&key) {
                continue;
            }
            if tried.is_some_and(|tried| tried.relay_confirmed) {
                record.push(key);
            } else {
                work.push((key, pending.sign_key));
            }
        }
        let cannot: Vec<RevokeKey> = wanted
            .into_iter()
            .flatten()
            .filter(|key| {
                !on_way(key) && !work.iter().any(|(sent, _)| sent == *key) && !record.contains(key)
            })
            .cloned()
            .collect();
        // The relay already confirmed these in this session: only the vault write goes
        // again.
        for key in record {
            self.questions_revocation_answered(&vault_id, key, RevokeOutcome::Confirmed);
        }
        for key in cannot {
            self.questions_revocation_answered(
                &vault_id,
                key,
                RevokeOutcome::Stop(REVOKE_CANNOT.to_owned()),
            );
        }
        let Some(membership) = membership.filter(|_| !work.is_empty()) else {
            return;
        };
        let member = crate::sync::RelayMember::from_membership(&membership).and_then(|member| {
            if member.public_key() == membership.public_key.as_slice() {
                Ok(member)
            } else {
                Err(SyncError::Damaged)
            }
        });
        let member = match member {
            Ok(member) => member,
            Err(error) => {
                let words = call_error(error);
                for (key, _) in work {
                    self.questions_revocation_answered(
                        &vault_id,
                        key,
                        RevokeOutcome::Stop(words.clone()),
                    );
                }
                return;
            }
        };
        let keys = work.iter().map(|(key, _)| key.clone()).collect();
        let own = membership.device_id;
        let questions = &mut self.sync.relay.questions;
        let task = Task::spawn(questions.repaint.clone(), move || {
            let results = revoke_round(&member, own, work);
            member.close();
            results
        });
        questions.revoking.push(Revoking {
            vault: vault_id,
            keys,
            task,
        });
    }

    /// Each frame: the end of each round of relay revocations, the pending ones read from
    /// the vault again now and then, and each one that is due sent: at the first frame of
    /// a vault session (also after a quit), and after a failure that can pass, after its
    /// wait ([`revoke_wait`]). A [`RevokeOutcome::Stop`] waits for Try Again or the next
    /// session. A confirmation ends the pending revocation in the vault.
    fn questions_revocations_poll(&mut self, ctx: &egui::Context) {
        let mut ended = Vec::new();
        self.sync
            .relay
            .questions
            .revoking
            .retain(|on| match on.task.poll() {
                TaskPoll::Waiting => true,
                TaskPoll::Done(results) => {
                    ended.push((on.vault.clone(), results));
                    false
                }
                TaskPoll::Lost => {
                    let lost = on
                        .keys
                        .iter()
                        .map(|key| (key.clone(), RevokeOutcome::Retry(REVOKE_LOST.to_owned())))
                        .collect();
                    ended.push((on.vault.clone(), lost));
                    false
                }
            });
        if !self.sync.relay.questions.revoking.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        for (vault_id, results) in ended {
            for (key, outcome) in results {
                self.questions_revocation_answered(&vault_id, key, outcome);
            }
        }
        let epoch = self.owner_ui.session.epoch();
        let questions = &mut self.sync.relay.questions;
        if questions.revoke_epoch != epoch {
            // A new vault session (or a lock): each revocation is tried again.
            questions.revoke_epoch = epoch;
            questions.revoke_tries.clear();
            questions.revoke_read = None;
        }
        if epoch.is_none() {
            return;
        }
        self.questions_read_revocations();
        let now = Instant::now();
        let questions = &self.sync.relay.questions;
        let due = questions.revoke_read.as_ref().is_some_and(|read| {
            read.pending.iter().any(|pending| {
                let key = revoke_key(pending);
                !questions.revoking.iter().any(|on| on.keys.contains(&key))
                    && questions
                        .revoke_tries
                        .get(&key)
                        .is_none_or(|tried| tried.next.is_some_and(|at| now >= at))
            })
        });
        if due {
            self.questions_send_revocations(None);
        }
        if let Some(at) = self
            .sync
            .relay
            .questions
            .revoke_tries
            .values()
            .filter_map(|tried| tried.next)
            .min()
        {
            ctx.request_repaint_after(at.saturating_duration_since(now));
        }
    }

    /// The relay answered `outcome` for the pending revocation `key` of the vault
    /// `vault_id`. A confirmation takes the number out of the removed row of that vault,
    /// which must be open. When the vault cannot record it, the revocation stays pending
    /// and failed: its next try, after the wait of a failure, writes the vault again
    /// without a relay call ([`RevokeTry::relay_confirmed`]); a new session asks the relay
    /// again.
    fn questions_revocation_answered(
        &mut self,
        vault_id: &str,
        key: RevokeKey,
        outcome: RevokeOutcome,
    ) {
        self.sync.relay.questions.revoke_read = None;
        fn failure<'a>(
            questions: &'a mut QuestionsUi,
            key: &RevokeKey,
            again: bool,
        ) -> &'a mut RevokeTry {
            let tried = questions
                .revoke_tries
                .entry(key.clone())
                .or_insert(RevokeTry {
                    failures: 0,
                    next: None,
                    relay_confirmed: false,
                });
            tried.failures = tried.failures.saturating_add(1);
            tried.next = again.then(|| Instant::now() + revoke_wait(tried.failures));
            tried
        }
        match outcome {
            RevokeOutcome::Confirmed => match self.questions_record_revocation(vault_id, &key) {
                Ok(()) => {
                    self.sync.relay.questions.revoke_tries.remove(&key);
                    self.questions_revocation_ended(&key, None);
                }
                Err(words) => {
                    failure(&mut self.sync.relay.questions, &key, true).relay_confirmed = true;
                    self.questions_revocation_ended(&key, Some(RevokeMiss::Unsaved(words)));
                }
            },
            RevokeOutcome::Retry(words) => {
                failure(&mut self.sync.relay.questions, &key, true);
                self.questions_revocation_ended(&key, Some(RevokeMiss::Relay(words)));
            }
            RevokeOutcome::Stop(words) => {
                failure(&mut self.sync.relay.questions, &key, false);
                self.questions_revocation_ended(&key, Some(RevokeMiss::Relay(words)));
            }
        }
    }

    /// Take the number of the pending revocation `key` out of the removed row of the vault
    /// `vault_id`, which the relay confirmed revoked. `Err`: the words of why the vault did
    /// not record it (not open, locked, a failed write). A row that no longer has that
    /// number (another Mac confirmed it first) is recorded.
    fn questions_record_revocation(
        &mut self,
        vault_id: &str,
        key: &RevokeKey,
    ) -> Result<(), String> {
        if self.vault_list.current.as_deref() != Some(vault_id) {
            return Err(REVOKE_NOT_OPEN.to_owned());
        }
        #[cfg(test)]
        {
            let fails = &mut self.sync.relay.questions.revoke_save_fails_for_test;
            if *fails > 0 {
                *fails -= 1;
                return Err(call_error(SyncError::Vault(VaultErrorKind::Storage)));
            }
        }
        self.owner_ui
            .session
            .with_vault(|vault| {
                if vault.is_locked() {
                    return Err(SyncError::Vault(VaultErrorKind::Locked));
                }
                vault
                    .confirm_relay_revocation(&key.0, &key.1, key.2)
                    .map(|_| ())
                    .map_err(|error| SyncError::Vault(error.kind()))
            })
            .unwrap_or(Err(SyncError::Vault(VaultErrorKind::Locked)))
            .map_err(call_error)
    }

    /// Test only: the next `count` writes of a relay confirmation to the vault fail, as a
    /// failed write of the vault file does.
    #[cfg(test)]
    pub(crate) fn questions_fail_revocation_saves_for_test(&mut self, count: u32) {
        self.sync.relay.questions.revoke_save_fails_for_test = count;
    }

    /// Test only: each revocation that waits after a failure that can pass is due now.
    #[cfg(test)]
    pub(crate) fn questions_revocations_due_for_test(&mut self) {
        let now = Instant::now();
        for tried in self.sync.relay.questions.revoke_tries.values_mut() {
            if tried.next.is_some() {
                tried.next = Some(now);
            }
        }
    }

    /// Test only: the waits of the failed revocations, by relay device number (`None`:
    /// stopped until Try Again).
    #[cfg(test)]
    pub(crate) fn questions_revocation_waits_for_test(&self) -> Vec<(u64, Option<Duration>)> {
        let now = Instant::now();
        self.sync
            .relay
            .questions
            .revoke_tries
            .iter()
            .map(|(key, tried)| {
                (
                    key.2,
                    tried.next.map(|at| at.saturating_duration_since(now)),
                )
            })
            .collect()
    }

    /// The relay answered for the pending revocation `key`: `missed` says why the
    /// vault does not record it as confirmed. A revoke of the owner whose devices all have
    /// an answer says how it ended: "revoked" only when the relay confirmed each device
    /// and the vault recorded each.
    fn questions_revocation_ended(&mut self, key: &RevokeKey, missed: Option<RevokeMiss>) {
        let groups = std::mem::take(&mut self.sync.relay.questions.revoke_groups);
        let mut open = Vec::new();
        for mut group in groups {
            if group.waiting.remove(key) {
                match &missed {
                    Some(RevokeMiss::Relay(words)) => {
                        group.failed.get_or_insert_with(|| words.clone());
                    }
                    Some(RevokeMiss::Unsaved(words)) => {
                        group.unsaved.get_or_insert_with(|| words.clone());
                    }
                    None => {}
                }
            }
            if !group.waiting.is_empty() {
                open.push(group);
                continue;
            }
            let then_account = group.then_account.take();
            let name = &group.name;
            let mac = crate::computer!();
            match (group.words, &group.failed, &group.unsaved) {
                (RevokeWords::Questions, None, None) => self.set_ok(format!(
                    "“{name}” is removed. It can no longer answer, and the relay removed its device."
                )),
                (RevokeWords::Questions, Some(words), _) => self.set_err(format!(
                    "“{name}” can no longer answer, but the relay did not remove its device yet. {words}"
                )),
                (RevokeWords::Questions, None, Some(words)) => self.set_err(format!(
                    "The relay removed the device of “{name}”, but this {mac} could not record it. {words}"
                )),
                (RevokeWords::Devices, None, None) => {
                    self.set_ok(format!("{name} revoked"));
                    self.ui.devices.accounts_due.extend(then_account);
                }
                (RevokeWords::Devices, Some(words), _) => self.set_err(format!(
                    "{name} can no longer answer, but the relay did not revoke it yet. {words}"
                )),
                (RevokeWords::Devices, None, Some(words)) => self.set_err(format!(
                    "The relay revoked {name}, but this {mac} could not record it. {words}"
                )),
            }
        }
        self.sync.relay.questions.revoke_groups.extend(open);
    }

    /// "Remove" in "Devices…" of relay sync took the device `device_id` out of the sync
    /// team: its trusted device of that team goes too, with a new question key. Returns
    /// the name of the removed trusted device.
    pub(crate) fn questions_forget_relay_device(&mut self, device_id: u64) -> Option<String> {
        self.owner_ui
            .session
            .with_vault(|vault| {
                if vault.is_locked() {
                    return None;
                }
                let team = vault.relay_device().ok()??.team_id;
                let device = vault.trusted_device_by_relay_id(&team, device_id).ok()??;
                vault
                    .remove_trusted_device_and_rotate(&device.uuid)
                    .ok()
                    .filter(|removed| *removed)
                    .map(|_| device.name)
            })
            .flatten()
    }

    /// "Add an iPhone…": the link of the questions team as a QR code. A notifications-only
    /// team links through its own sheet; a sync team through "Add a Device…".
    pub(crate) fn questions_add_iphone(&mut self, ctx: Option<&egui::Context>) {
        let Some(id) = self.vault_list.current.clone() else {
            return self.set_err("Open a vault of the list first.");
        };
        let connected = self
            .owner_ui
            .session
            .with_vault(|vault| questions_membership(vault).ok().flatten())
            .flatten()
            .is_some();
        // Devices adds an approving device even when the questions team also syncs
        // this vault. Its code needs the handoff for the watch's replica keys. The
        // separate Vault > Sync > Add Mac path still offers the vault-sync link.
        if connected {
            self.sync_open_sheet(SyncSheet::AddIphone { id }, ctx);
        } else {
            self.questions_turn_on(ctx);
        }
    }

    /// The D14 notice of Settings > Devices ([`free_approvals_notice`]) while the
    /// questions of the open vault go through the hosted relay, or `None`.
    pub(crate) fn questions_free_notice(&self) -> Option<String> {
        self.owner_ui
            .session
            .with_vault(|vault| questions_membership(vault).ok().flatten())
            .flatten()
            .and_then(|membership| free_approvals_notice(&membership.relay_url))
    }
}

/// Account-free Connect setup for a vault that does not use relay sync. The owner
/// check precedes durable staging and creation. Returns true on Escape.
pub(super) fn team_sheet(app: &mut DesktopApp, ctx: &egui::Context, entry: &VaultEntry) -> bool {
    // A vault with a questions team never gets a second one: this Mac joins it.
    let join =
        app.owner_ui
            .session
            .with_vault(|vault| match questions_availability(vault).ok()? {
                QuestionsAvailability::JoinTeam { team_id } => Some(team_id),
                _ => None,
            });
    if let Some(Some(team_id)) = join {
        return join_sheet(app, ctx, entry, &team_id);
    }
    let busy = app.sync.relay.questions.creating(&entry.id);
    let mut turn_on = false;
    let mut cancel = false;
    let response = kit::sheet(ctx, "questions-relay-team", 520.0, |ui| {
        kit::sheet_title(
            ui,
            OWN_SERVER_TITLE,
            Some("Requests of this vault go through a server that you run."),
        );
        kit::section(
            ui,
            None,
            Some(concat!("Connecting needs ", crate::owner_check!(), ".")),
            |s| {
                s.field("Server address", |ui| {
                    kit::text_input(
                        ui,
                        &mut app.sync.relay.url_input,
                        "questions-relay-url",
                        "https://relay.example.com",
                    )
                });
                s.field(concat!("Name of this ", crate::computer!()), |ui| {
                    kit::text_input(
                        ui,
                        &mut app.sync.relay.device_input,
                        "questions-relay-device",
                        "MacBook Pro",
                    )
                });
            },
        );
        let typed = app.sync.relay.url_input.trim();
        if let Some(notice) = free_approvals_notice(typed) {
            kit::tone_note(ui, notice, Tone::Neutral);
        }
        if busy {
            kit::tone_note(ui, "Connecting…", Tone::Accent);
        }
        if let Some(error) = app.sync.relay.questions.error.clone() {
            kit::tone_note(ui, error, Tone::Critical);
        }
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                ui.add_enabled_ui(!busy && !app.sync.relay.url_input.trim().is_empty(), |ui| {
                    turn_on = kit::button(ui, "Connect…", Style::Prominent).clicked();
                });
                cancel = kit::button(ui, "Cancel", Style::Bordered).clicked();
            },
        );
    });
    if !busy && app.owner.check.is_none() && super::super::save_pressed(app, ctx) {
        turn_on = true;
    }
    if turn_on && !busy && !app.sync.relay.url_input.trim().is_empty() {
        let (url, device) = (
            app.sync.relay.url_input.clone(),
            app.sync.relay.device_input.clone(),
        );
        let code = Zeroizing::new(String::new());
        if let Err(text) = app.questions_ask_new_team(entry, &url, code, &device, Some(ctx)) {
            app.questions_failed(text);
        }
    }
    if cancel {
        app.sync.relay.questions.forget_pending();
        super::cancel_sheet(app, ctx);
    }
    response.escape
}

/// Give up a join of the questions team: the other Mac no longer lists this Mac. Best
/// effort, on a thread of its own; a link that is still on its way just expires.
fn cancel_join(joining: Joining) {
    if let JoinPhase::Waiting { pending, poll, .. } = joining.phase {
        drop(poll);
        std::thread::spawn(move || {
            if let Ok(pending) = Arc::try_unwrap(pending) {
                let _ = pending.cancel();
            }
        });
    }
}

/// "Send questions through the relay" for a vault that has a questions team that this Mac
/// is not in: a link from a Mac in the team and the name of this Mac. "Join…" runs the
/// owner check, then sends the link; the other Mac confirms with the safety words and its
/// own owner check. Returns true on Escape.
fn join_sheet(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    entry: &VaultEntry,
    team_id: &str,
) -> bool {
    let joining = app.sync.relay.questions.joining(&entry.id);
    let words = app.sync.relay.questions.join_words.clone();
    let mut join = false;
    let mut cancel = false;
    let response = kit::sheet(ctx, "questions-relay-join", 520.0, |ui| {
        kit::sheet_title(
            ui,
            &format!("Join the questions of “{}”", entry.name),
            Some(concat!(
                "Paste the link of Add a Device… from a ",
                crate::computer!(),
                " of this vault."
            )),
        );
        if !joining {
            kit::section(ui, None, None, |s| {
                if super::relay::link_fields(app, s, false) {
                    join = true;
                }
            });
        }
        match &words {
            Some(words) => super::relay::safety_lines(
                ui,
                super::super::devices::WORDS_LEAD,
                words,
                concat!("Then confirm on the other ", crate::computer!(), "."),
            ),
            None if joining => {
                kit::tone_note(ui, "Apassy sends the link to the relay…", Tone::Accent);
            }
            None => {}
        }
        if let Some(error) = app.sync.relay.questions.error.clone() {
            kit::tone_note(ui, error, Tone::Critical);
        }
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                ui.add_enabled_ui(!joining, |ui| {
                    join |= kit::button(ui, "Join…", Style::Prominent).clicked();
                });
                cancel = kit::button(ui, "Cancel", Style::Bordered).clicked();
            },
        );
    });
    if join && !joining {
        let device = app.sync.relay.device_input.clone();
        let link = Zeroizing::new(std::mem::take(&mut app.sync.relay.link_input));
        if let Err(text) = app.questions_ask_join(entry, team_id, link, &device, Some(ctx)) {
            app.questions_failed(text);
        }
    }
    if cancel {
        app.questions_join_cancel();
        super::cancel_sheet(app, ctx);
    }
    response.escape
}

/// The confirmation of "Remove…" of a device in Devices. Returns true on Escape.
pub(super) fn remove_device_sheet(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    entry: &VaultEntry,
    uuid: &str,
) -> bool {
    let device = app
        .owner_ui
        .session
        .with_vault(|vault| vault.trusted_device(uuid).ok().flatten())
        .flatten();
    let Some(device) = device else {
        super::cancel_sheet(app, ctx);
        return false;
    };
    let icloud = entry.sync_relay().is_none() && entry.sync_file().is_some();
    let mut remove = false;
    let mut keep = false;
    let response = kit::sheet(ctx, "questions-remove-device", 440.0, |ui| {
        kit::sheet_title(
            ui,
            &format!(
                "Remove “{}” from the questions of “{}”?",
                device_label(&device),
                entry.name
            ),
            Some(&removal_words(device.kind, icloud)),
        );
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                remove = kit::button(ui, "Remove", Style::DestructiveProminent).clicked();
                keep = kit::alert_cancel(ui).clicked();
            },
        );
    });
    if remove {
        app.questions_remove_device(uuid);
        super::cancel_sheet(app, ctx);
    } else if keep {
        super::cancel_sheet(app, ctx);
    }
    response.escape
}

#[cfg(test)]
mod revoke_tests {
    use super::*;

    /// A revoke of several devices that removed one and then stopped never says
    /// "Nothing changed": it says that some were removed, and why the rest were not.
    #[test]
    fn a_partial_revoke_never_says_nothing_changed() {
        let refusals: [fn() -> RemoveRefused; 2] = [
            || RemoveRefused::Other(SyncError::Vault(VaultErrorKind::Conflict)),
            || RemoveRefused::Locked,
        ];
        for refused in refusals {
            assert!(refused().words_after(false).contains("Nothing changed."));
            let words = refused().words_after(true);
            assert!(words.starts_with(REVOKE_PARTLY), "{words}");
            assert!(!words.contains("Nothing changed"), "{words}");
            assert!(!words.contains("revoked"), "{words}");
        }
        let words = RemoveRefused::ThisMac.words_after(true);
        assert!(words.starts_with(REVOKE_PARTLY), "{words}");
        assert!(words.contains("turn “Send questions through the relay” off"));
        assert_eq!(
            RemoveRefused::CannotRevoke.words_after(false),
            REVOKE_CANNOT,
            "a refusal with no removal keeps its words"
        );
    }

    const TEAM: &str = "t_7k2m5q4x3c";
    const OWN: u64 = 1;

    fn key(fill: u8) -> Vec<u8> {
        let mut point = vec![0x04];
        point.extend_from_slice(&[fill; 64]);
        point
    }

    fn live(id: u64, member: u64, fill: u8) -> LiveDevice {
        LiveDevice {
            id,
            member_id: Some(member),
            public_key: Some(key(fill)),
            current: id == OWN,
        }
    }

    fn owner() -> RelayMe {
        relay_me(&serde_json::json!({
            "team": "T", "team_id": TEAM, "kind": "member", "member_id": 1,
            "member_name": "owner", "role": "owner", "device_id": OWN
        }))
        .expect("a token")
    }

    fn shown(me: &RelayMe) -> MeAnswer {
        Ok(me.clone())
    }

    fn stop(words: &str) -> RevokeStep {
        RevokeStep::Done(RevokeOutcome::Stop(words.to_owned()))
    }

    /// A device that the relay does not list is revoked only for an owner token of this
    /// team and this device: a member sees only its own member's devices, so to a member
    /// the same absence, like the `404` of its `DELETE`, says nothing.
    #[test]
    fn an_unlisted_device_is_confirmed_only_for_an_owner() {
        let devices = [live(OWN, 1, 1), live(7, 1, 7)];
        let owner = owner();
        assert_eq!(
            revoke_step(Some(&shown(&owner)), TEAM, OWN, &devices, 9, &key(9)),
            RevokeStep::Done(RevokeOutcome::Confirmed)
        );
        for me in [
            Some(RelayMe {
                owner: false,
                ..owner.clone()
            }),
            Some(RelayMe {
                member: false,
                ..owner.clone()
            }),
            Some(RelayMe {
                device_id: Some(5),
                ..owner.clone()
            }),
            Some(RelayMe {
                team_id: Some("t_aaaaaaaaaa".to_owned()),
                ..owner.clone()
            }),
            Some(RelayMe {
                team_id: None,
                ..owner.clone()
            }),
        ] {
            let me = me.expect("a token");
            assert_eq!(
                revoke_step(Some(&shown(&me)), TEAM, OWN, &devices, 9, &key(9)),
                stop(REVOKE_NEEDS_OWNER),
                "{me:?}"
            );
        }
        let member = relay_me(&serde_json::json!({"role": "member", "kind": "member",
            "team_id": TEAM, "device_id": OWN}))
        .expect("a token");
        assert!(!sees_every_device(Some(&member), TEAM, OWN));
        assert!(sees_every_device(Some(&owner), TEAM, OWN));
    }

    /// Only a `GET /v1/me` that showed the token can stop a revocation for want of owner
    /// authority. A failed call (the network, `429`, `5xx`) goes again after the wait, a
    /// refused sign-in stops as for any call, an answer without the token is unreadable,
    /// and no answer at all confirms nothing.
    #[test]
    fn a_failed_me_call_is_no_proof_of_missing_owner_authority() {
        use crate::sync::RelayCallError;
        let devices = [live(OWN, 1, 1), live(7, 1, 7)];
        let relay = |status| RelayCallError::Relay {
            status,
            code: "x".to_owned(),
        };
        for error in [
            RelayCallError::Unreachable,
            relay(429),
            relay(500),
            relay(502),
            relay(503),
            relay(404),
        ] {
            let failed: MeAnswer = Err(revoke_call_outcome(error));
            let step = revoke_step(Some(&failed), TEAM, OWN, &devices, 9, &key(9));
            assert!(
                matches!(&step, RevokeStep::Done(RevokeOutcome::Retry(words))
                    if words != REVOKE_NEEDS_OWNER),
                "{step:?}"
            );
        }
        for status in [401, 403] {
            let refused: MeAnswer = Err(revoke_call_outcome(relay(status)));
            assert_eq!(
                revoke_step(Some(&refused), TEAM, OWN, &devices, 9, &key(9)),
                stop(REVOKE_SIGN_IN)
            );
        }
        // An answer of another shape is no token.
        for value in [
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!({"role": "owner"}),
            serde_json::json!({"kind": "member", "role": 1}),
        ] {
            assert_eq!(relay_me(&value), None, "{value}");
        }
        // Not asked: nothing is known, nothing stops.
        assert_eq!(
            revoke_step(None, TEAM, OWN, &devices, 9, &key(9)),
            RevokeStep::Done(RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned()))
        );
        // A listed device never needs `GET /v1/me`: its failure changes nothing there.
        let failed: MeAnswer = Err(revoke_call_outcome(RelayCallError::Unreachable));
        assert_eq!(
            revoke_step(Some(&failed), TEAM, OWN, &devices, 7, &key(7)),
            RevokeStep::Delete
        );
        // After the `404` of a `DELETE`, a gone device with a failed `GET /v1/me` keeps the
        // failure; a device of this Mac's member needs no `GET /v1/me`.
        let gone = [live(OWN, 1, 1)];
        assert_eq!(
            after_not_found(
                Some(&failed),
                TEAM,
                OWN,
                &live(7, 2, 7),
                Some(1),
                Some(&gone)
            ),
            RevokeOutcome::Retry(REVOKE_LOST.to_owned())
        );
        assert_eq!(
            after_not_found(
                Some(&failed),
                TEAM,
                OWN,
                &live(7, 1, 7),
                Some(1),
                Some(&gone)
            ),
            RevokeOutcome::Confirmed
        );
    }

    /// A listed device is revoked only with the key of the removed device; this Mac's own
    /// number never.
    #[test]
    fn a_delete_needs_the_number_and_the_key_of_the_removed_device() {
        let devices = [live(OWN, 1, 1), live(7, 1, 7)];
        let owner = owner();
        assert_eq!(
            revoke_step(Some(&shown(&owner)), TEAM, OWN, &devices, 7, &key(7)),
            RevokeStep::Delete
        );
        assert_eq!(
            revoke_step(Some(&shown(&owner)), TEAM, OWN, &devices, 7, &key(8)),
            stop(REVOKE_OTHER)
        );
        assert_eq!(
            revoke_step(Some(&shown(&owner)), TEAM, OWN, &devices, OWN, &key(1)),
            stop(REVOKE_OWN)
        );
        // The current device of the listing is this Mac too, whatever the stored number.
        assert_eq!(
            revoke_step(Some(&shown(&owner)), TEAM, 3, &devices, OWN, &key(1)),
            stop(REVOKE_OWN)
        );
        let keyless = [LiveDevice {
            public_key: None,
            ..live(7, 1, 7)
        }];
        assert_eq!(
            revoke_step(Some(&shown(&owner)), TEAM, OWN, &keyless, 7, &key(7)),
            stop(REVOKE_OTHER)
        );
    }

    /// The `404` of a `DELETE` of a listed device confirms only when a new listing no
    /// longer has it, to a Mac that would see it: an owner, or a device of its member.
    #[test]
    fn a_404_after_a_listing_confirms_only_what_this_mac_would_see() {
        let before = live(7, 2, 7);
        let gone = [live(OWN, 1, 1)];
        let still = [live(OWN, 1, 1), live(7, 2, 7)];
        let owner = owner();
        let unconfirmed = RevokeOutcome::Retry(REVOKE_UNCONFIRMED.to_owned());
        assert_eq!(
            after_not_found(
                Some(&shown(&owner)),
                TEAM,
                OWN,
                &before,
                Some(1),
                Some(&gone)
            ),
            RevokeOutcome::Confirmed
        );
        assert_eq!(
            after_not_found(
                Some(&shown(&owner)),
                TEAM,
                OWN,
                &before,
                Some(1),
                Some(&still)
            ),
            unconfirmed
        );
        assert_eq!(
            after_not_found(Some(&shown(&owner)), TEAM, OWN, &before, Some(1), None),
            unconfirmed
        );
        // Another member's device, to a member: no confirmation.
        assert_eq!(
            after_not_found(None, TEAM, OWN, &before, Some(1), Some(&gone)),
            unconfirmed
        );
        // A device of this Mac's member is visible to it either way.
        assert_eq!(
            after_not_found(None, TEAM, OWN, &live(7, 1, 7), Some(1), Some(&gone)),
            RevokeOutcome::Confirmed
        );
        assert_eq!(
            after_not_found(
                None,
                TEAM,
                OWN,
                &LiveDevice {
                    member_id: None,
                    ..before
                },
                None,
                Some(&gone)
            ),
            unconfirmed
        );
    }

    #[test]
    fn auth_and_conflict_answers_stop_and_the_rest_retries() {
        use crate::sync::RelayCallError;
        let relay = |status| RelayCallError::Relay {
            status,
            code: "x".to_owned(),
        };
        for status in [401, 403] {
            assert_eq!(
                revoke_call_outcome(relay(status)),
                RevokeOutcome::Stop(REVOKE_SIGN_IN.to_owned())
            );
        }
        assert_eq!(
            revoke_call_outcome(relay(409)),
            RevokeOutcome::Stop(REVOKE_CONFLICT.to_owned())
        );
        for error in [
            relay(500),
            relay(503),
            relay(429),
            RelayCallError::Unreachable,
        ] {
            assert!(matches!(
                revoke_call_outcome(error),
                RevokeOutcome::Retry(_)
            ));
        }
    }

    #[test]
    fn the_wait_doubles_with_a_random_part_up_to_the_most() {
        for (failures, base) in [(1, 30), (2, 60), (3, 120), (7, 1800), (40, 1800)] {
            let base = Duration::from_secs(base);
            let wait = revoke_wait(failures);
            assert!(
                wait >= base && wait <= base + base / 4,
                "{failures}: {wait:?}"
            );
        }
    }

    #[test]
    fn the_live_devices_of_the_relay_answer() {
        let value = serde_json::json!([
            {"id": 1, "member_id": 1, "public_key": crate::sync::encode_b64u(&key(1)), "current": true},
            {"id": 7, "member_id": 2, "public_key": "not base64url!"}
        ]);
        let devices = live_devices(&value).expect("a list");
        assert_eq!(devices[0], live(1, 1, 1));
        assert_eq!(devices[1].public_key, None);
        assert!(!devices[1].current);
        assert!(live_devices(&serde_json::json!({"id": 1})).is_none());
        assert!(live_devices(&serde_json::json!([{"name": "no id"}])).is_none());
    }
}
