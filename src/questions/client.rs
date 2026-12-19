//! The relay client of the questions (contract relay-questions-v1, section 10).
//!
//! A [`QuestionsClient`] is one device of the questions team on top of a
//! [`RelayMember`]: its key and, while it lasts, its access token, with the same sign-in,
//! transport, retries of `503`, and hold after a `429` as relay sync (relay-sync-v1
//! sections 3 and 5). It sends and reads sealed envelopes only; the relay never gets a
//! question, an answer, or the question key.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use zeroize::Zeroizing;

use super::envelope::{Sealed, VERSION, valid_qid};
use crate::sync::relay::{ApiError, sync_error};
use crate::sync::relay_http::Cancel;
use crate::sync::{
    LinkCode, PendingLink, RelayCallError, RelayMember, RelayRefusal, SyncError, decode_b64u,
    link_code_team, safety_words,
};
use crate::vault::{RelayMembership, VaultErrorKind};

/// `v` of `POST /v1/questions` with a card extension (relay-questions-v1 section 22.2).
pub const CARD_EXT_BODY_VERSION: u64 = 2;

/// The longest long poll that the relay holds (section 10.4).
pub const MAX_WAIT: Duration = Duration::from_secs(25);
/// A link code works this long after the relay made it (relay-sync-v1 section 7.1).
const LINK_CODE_SECONDS: u64 = 10 * 60;

/// Why a call of the questions failed. No variant holds a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionsError {
    /// No relay answered, the connection broke, or something that is not the relay
    /// answered. It can pass.
    Unreachable,
    /// The relay answered with an error envelope: `status` and `code`.
    Relay { status: u16, code: String },
    /// The relay refused this device (`401` after a new sign-in): it is not a live device
    /// of the team.
    Removed,
    /// The vault locked, or the client closed: the call did not start or ended.
    Closed,
    /// Another failure on this Mac.
    Local(SyncError),
}

impl QuestionsError {
    /// Whether the failure can pass by itself: the network, a busy relay, a relay error,
    /// a `429`.
    pub fn can_pass(&self) -> bool {
        match self {
            Self::Unreachable => true,
            Self::Relay { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }

    /// The HTTP status of the relay, when it answered with an error envelope.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Relay { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The error code of the relay, when it answered with one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Relay { code, .. } => Some(code),
            _ => None,
        }
    }

    /// The hosted relay ended this path for good (`410 free_connect_ended` or `410
    /// hosted_retired`, plan s7 unit M5): the caller stops calling it.
    pub fn path_ended(&self) -> Option<crate::relay::membership::PathEnded> {
        match self {
            Self::Relay { status, code } => {
                crate::relay::membership::PathEnded::of_answer(*status, code)
            }
            _ => None,
        }
    }

    fn from_call(error: RelayCallError) -> Self {
        match error {
            RelayCallError::Unreachable => Self::Unreachable,
            RelayCallError::Relay { status: 401, .. } => Self::Removed,
            RelayCallError::Relay { status, code } => Self::Relay { status, code },
            RelayCallError::Sync(SyncError::Vault(VaultErrorKind::Locked)) => Self::Closed,
            RelayCallError::Sync(SyncError::RemovedFromRelay) => Self::Removed,
            RelayCallError::Sync(error) => Self::Local(error),
        }
    }
}

/// The answer of `POST /v1/questions`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Posted {
    pub qid: String,
    pub seq: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

/// A sealed part as the relay returns it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WireSealed {
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl WireSealed {
    pub fn sealed(&self) -> Sealed {
        Sealed {
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// One question of `GET /v1/questions`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct QuestionRecord {
    pub qid: String,
    pub seq: u64,
    pub to: String,
    pub from_device_id: u64,
    #[serde(default)]
    pub from_device_name: String,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// `open`, `settled`, or `expired`.
    pub state: String,
    #[serde(default)]
    pub settled_at: Option<u64>,
    #[serde(default)]
    pub settle: Option<WireSealed>,
    /// The sealed card extension of the asking Mac (relay-questions-v1 section 22.2),
    /// when the question was posted with body v2 and is not purged. A reader that does
    /// not verify it reads the record as one without it.
    #[serde(default)]
    pub card_ext: Option<WireSealed>,
}

impl QuestionRecord {
    /// The sealed card.
    pub fn card(&self) -> Sealed {
        Sealed {
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// The answer of `GET /v1/questions`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct QuestionList {
    /// The team's current question sequence.
    pub seq: u64,
    /// The relay's capability of the card extension (relay-questions-v1 section 22.2):
    /// `1` on a relay with team schema 9; absent on an older relay, read as `0`.
    #[serde(default)]
    pub card_ext_v: u64,
    pub questions: Vec<QuestionRecord>,
}

/// One answer of `GET /v1/questions/{qid}/answers`, with what the relay stamped on it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AnswerRecord {
    pub id: u64,
    /// The relay device number of the answering device.
    pub device_id: u64,
    pub member_id: u64,
    /// The member role: `owner`, `manager`, or `member`.
    pub role: String,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub at: u64,
}

impl AnswerRecord {
    pub fn sealed(&self) -> Sealed {
        Sealed {
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// The answer of `GET /v1/questions/{qid}/answers`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AnswerList {
    /// `open`, `settled`, or `expired`.
    pub state: String,
    pub expires_at: u64,
    pub answers: Vec<AnswerRecord>,
}

/// The answer of `POST /v1/questions/{qid}/answers`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AnswerReceipt {
    pub id: u64,
    pub at: u64,
}

/// One device of the questions team on one relay. A clone shares the key and the token.
#[derive(Debug, Clone)]
pub struct QuestionsClient {
    member: Arc<RelayMember>,
}

impl QuestionsClient {
    /// The device `device_id` of `team_id` on `relay_url` with its PKCS#8 key.
    pub fn new(
        relay_url: &str,
        team_id: &str,
        device_id: u64,
        key_pkcs8: Zeroizing<Vec<u8>>,
    ) -> Result<Self, SyncError> {
        Ok(Self::from_member(RelayMember::new(
            relay_url, team_id, device_id, key_pkcs8,
        )?))
    }

    /// A device that already holds its key in memory, for example the device of a join
    /// (`JoinedDevice::member`).
    pub fn from_member(member: RelayMember) -> Self {
        Self {
            member: Arc::new(member),
        }
    }

    /// The device of this Mac in the team of `membership`. A membership of a node keeps
    /// its pin and its alternatives (vault schema 28): the client then connects only with
    /// that pin, never with the system trust store (contract node-pairing-v1 section 9).
    pub fn from_membership(membership: &RelayMembership) -> Result<Self, SyncError> {
        let client = Self::from_member(RelayMember::from_membership(membership)?);
        if client.public_key() != membership.public_key.as_slice() {
            return Err(SyncError::Damaged);
        }
        Ok(client)
    }

    pub fn team_id(&self) -> &str {
        self.member.team_id()
    }

    /// The device number of this device in the team, once known.
    pub fn device_id(&self) -> Option<u64> {
        self.member.device_id()
    }

    /// The public key of the device (X9.63): its `sign_key` in the vault.
    pub fn public_key(&self) -> &[u8] {
        self.member.public_key()
    }

    /// A signature with the relay key of this device (DER): the `sign_key` of a Mac.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SyncError> {
        self.member.sign(message)
    }

    /// End the calls in flight and refuse every later one: the vault locked. The key
    /// goes with the last clone.
    pub fn close(&self) {
        self.member.close();
    }

    /// `POST /v1/questions` with the sealed card.
    pub fn post_question(
        &self,
        qid: &str,
        to: &str,
        expires_at: u64,
        card: &Sealed,
    ) -> Result<Posted, QuestionsError> {
        let body = serde_json::json!({
            "v": VERSION,
            "qid": qid,
            "to": to,
            "expires_at": expires_at,
            "key_id": card.key_id,
            "nonce": card.nonce,
            "ciphertext": card.ciphertext,
        });
        self.call("POST", "/v1/questions", Some(&body), Duration::ZERO, None)
    }

    /// `POST /v1/questions` body v2 (relay-questions-v1 section 22.2): the sealed card and
    /// its sealed card extension, under the same question key. Only for a relay that
    /// announced `card_ext_v: 1`; a relay without it answers `400`.
    pub fn post_question_with_ext(
        &self,
        qid: &str,
        to: &str,
        expires_at: u64,
        card: &Sealed,
        card_ext: &Sealed,
    ) -> Result<Posted, QuestionsError> {
        let body = serde_json::json!({
            "v": CARD_EXT_BODY_VERSION,
            "qid": qid,
            "to": to,
            "expires_at": expires_at,
            "key_id": card.key_id,
            "nonce": card.nonce,
            "ciphertext": card.ciphertext,
            "card_ext": {
                "key_id": card_ext.key_id,
                "nonce": card_ext.nonce,
                "ciphertext": card_ext.ciphertext,
            },
        });
        self.call("POST", "/v1/questions", Some(&body), Duration::ZERO, None)
    }

    /// `GET /v1/questions?since=N&wait=S`: the questions for this device after `since`.
    pub fn list(&self, since: u64, wait: Duration) -> Result<QuestionList, QuestionsError> {
        let seconds = wait.min(MAX_WAIT).as_secs();
        let path = format!("/v1/questions?since={since}&wait={seconds}");
        self.call("GET", &path, None, Duration::from_secs(seconds), None)
    }

    /// `POST /v1/questions/{qid}/answers` with a sealed answer.
    pub fn post_answer(&self, qid: &str, answer: &Sealed) -> Result<AnswerReceipt, QuestionsError> {
        let path = question_path(qid, "answers")?;
        self.call(
            "POST",
            &path,
            Some(&sealed_body(answer)),
            Duration::ZERO,
            None,
        )
    }

    #[cfg(feature = "host")]
    pub(super) fn post_access_answer(
        &self,
        qid: &str,
        answer: &Sealed,
        deadline: std::time::Instant,
        still_fresh: impl Fn() -> bool,
    ) -> Result<AnswerReceipt, QuestionsError> {
        let path = question_path(qid, "answers")?;
        let result = self
            .member
            .call_answer_once_before(&path, &sealed_body(answer), deadline, still_fresh)
            .map_err(QuestionsError::from_call)?;
        serde_json::from_value(result).map_err(|_| QuestionsError::Unreachable)
    }

    /// `GET /v1/questions/{qid}/answers?after=N&wait=S`: the asker only.
    pub fn answers(
        &self,
        qid: &str,
        after: u64,
        wait: Duration,
    ) -> Result<AnswerList, QuestionsError> {
        self.answers_with(qid, after, wait, None)
    }

    /// [`Self::answers`] that `cancel` ends ([`RelayMember::call_until`]).
    pub(crate) fn answers_with(
        &self,
        qid: &str,
        after: u64,
        wait: Duration,
        cancel: Option<&Cancel>,
    ) -> Result<AnswerList, QuestionsError> {
        let seconds = wait.min(MAX_WAIT).as_secs();
        let path = format!(
            "{}?after={after}&wait={seconds}",
            question_path(qid, "answers")?
        );
        self.call("GET", &path, None, Duration::from_secs(seconds), cancel)
    }

    /// `POST /v1/questions/{qid}/settle` with a sealed settle: the asker only. The same
    /// body again answers the same.
    pub fn settle(&self, qid: &str, settle: &Sealed) -> Result<(), QuestionsError> {
        let path = question_path(qid, "settle")?;
        self.call::<serde::de::IgnoredAny>(
            "POST",
            &path,
            Some(&sealed_body(settle)),
            Duration::ZERO,
            None,
        )
        .map(|_| ())
    }

    fn call<T: DeserializeOwned>(
        &self,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
        wait: Duration,
        cancel: Option<&Cancel>,
    ) -> Result<T, QuestionsError> {
        let result = self
            .member
            .call_until(method, path, body, wait, cancel)
            .map_err(QuestionsError::from_call)?;
        // A result that does not have the shape of the contract is not the relay's.
        serde_json::from_value(result).map_err(|_| QuestionsError::Unreachable)
    }
}

// ---- The feed of the agents (contract relay-feed-v1, section 10). ----

/// The answer of `PUT /v1/feed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedReceipt {
    pub device_id: u64,
    pub seq: u64,
    pub change: u64,
    pub updated_at: u64,
}

/// One feed of `GET /v1/feed`, as the relay keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedRecord {
    pub device_id: u64,
    /// The relay's name of the device, for a log only.
    #[serde(default)]
    pub device_name: String,
    pub seq: u64,
    pub change: u64,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub updated_at: u64,
}

impl FeedRecord {
    pub fn sealed(&self) -> Sealed {
        Sealed {
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// The answer of `GET /v1/feed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedList {
    /// The team's current feed counter.
    pub change: u64,
    #[serde(default)]
    pub more: bool,
    /// Every device of the member that has a feed now.
    #[serde(default)]
    pub present: Vec<u64>,
    pub feeds: Vec<FeedRecord>,
}

/// The answer of `POST /v1/feed/actions`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedActionPosted {
    pub action_id: String,
    pub seq: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

/// One open action of `GET /v1/feed/actions`, with the sender that the relay stamped.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedActionRecord {
    pub action_id: String,
    pub seq: u64,
    pub from_device_id: u64,
    pub key_id: String,
    pub nonce: String,
    pub ciphertext: String,
    pub created_at: u64,
    pub expires_at: u64,
}

impl FeedActionRecord {
    pub fn sealed(&self) -> Sealed {
        Sealed {
            key_id: self.key_id.clone(),
            nonce: self.nonce.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// The answer of `GET /v1/feed/actions`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedActionList {
    /// The team's current action sequence.
    pub seq: u64,
    pub actions: Vec<FeedActionRecord>,
}

/// The answer of `GET /v1/feed/actions/{action_id}`: the sender only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FeedActionStatus {
    pub action_id: String,
    pub to_device: u64,
    /// `open`, `settled`, or `expired`.
    pub state: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub settled_at: Option<u64>,
    #[serde(default)]
    pub settle: Option<WireSealed>,
}

impl QuestionsClient {
    /// `PUT /v1/feed` with the sealed feed `seq` of this device.
    pub fn put_feed(&self, seq: u64, feed: &Sealed) -> Result<FeedReceipt, QuestionsError> {
        let body = serde_json::json!({
            "v": VERSION,
            "seq": seq,
            "key_id": feed.key_id,
            "nonce": feed.nonce,
            "ciphertext": feed.ciphertext,
        });
        self.call("PUT", "/v1/feed", Some(&body), Duration::ZERO, None)
    }

    /// `GET /v1/feed?since=N&wait=S`: the feeds of the member after the change `since`.
    pub fn feeds(&self, since: u64, wait: Duration) -> Result<FeedList, QuestionsError> {
        let seconds = wait.min(MAX_WAIT).as_secs();
        let path = format!("/v1/feed?since={since}&wait={seconds}");
        self.call("GET", &path, None, Duration::from_secs(seconds), None)
    }

    /// `DELETE /v1/feed`: the feed of this device goes.
    pub fn delete_feed(&self) -> Result<(), QuestionsError> {
        self.call::<serde::de::IgnoredAny>("DELETE", "/v1/feed", None, Duration::ZERO, None)
            .map(|_| ())
    }

    /// `POST /v1/feed/actions`: a sealed action to the device `to_device`.
    pub fn post_feed_action(
        &self,
        action_id: &str,
        to_device: u64,
        action: &Sealed,
    ) -> Result<FeedActionPosted, QuestionsError> {
        feed_action_path(action_id, "")?;
        let body = serde_json::json!({
            "v": VERSION,
            "action_id": action_id,
            "to_device": to_device,
            "key_id": action.key_id,
            "nonce": action.nonce,
            "ciphertext": action.ciphertext,
        });
        self.call(
            "POST",
            "/v1/feed/actions",
            Some(&body),
            Duration::ZERO,
            None,
        )
    }

    /// `GET /v1/feed/actions?after=N&wait=S`: the open actions to this device.
    pub fn feed_actions(
        &self,
        after: u64,
        wait: Duration,
    ) -> Result<FeedActionList, QuestionsError> {
        self.feed_actions_with(after, wait, None)
    }

    /// [`Self::feed_actions`] that `cancel` ends.
    pub(crate) fn feed_actions_with(
        &self,
        after: u64,
        wait: Duration,
        cancel: Option<&Cancel>,
    ) -> Result<FeedActionList, QuestionsError> {
        let seconds = wait.min(MAX_WAIT).as_secs();
        let path = format!("/v1/feed/actions?after={after}&wait={seconds}");
        self.call("GET", &path, None, Duration::from_secs(seconds), cancel)
    }

    /// `POST /v1/feed/actions/{action_id}/settle`: the target only. The same body again
    /// answers the same.
    pub fn settle_feed_action(
        &self,
        action_id: &str,
        outcome: &str,
        settle: &Sealed,
    ) -> Result<(), QuestionsError> {
        let path = feed_action_path(action_id, "/settle")?;
        let body = serde_json::json!({
            "v": VERSION,
            "outcome": outcome,
            "key_id": settle.key_id,
            "nonce": settle.nonce,
            "ciphertext": settle.ciphertext,
        });
        self.call::<serde::de::IgnoredAny>("POST", &path, Some(&body), Duration::ZERO, None)
            .map(|_| ())
    }

    /// `GET /v1/feed/actions/{action_id}?wait=S`: the sender only.
    pub fn feed_action_status(
        &self,
        action_id: &str,
        wait: Duration,
    ) -> Result<FeedActionStatus, QuestionsError> {
        let seconds = wait.min(MAX_WAIT).as_secs();
        let path = format!("{}?wait={seconds}", feed_action_path(action_id, "")?);
        self.call("GET", &path, None, Duration::from_secs(seconds), None)
    }
}

/// A live device of the questions team (`GET /v1/devices`), with the push state when the
/// relay tells it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TeamDevice {
    pub id: u64,
    pub name: String,
    /// Whether the relay holds a push token of the device that did not fail. `None`:
    /// the relay does not say.
    #[serde(default)]
    pub push: Option<bool>,
    #[serde(default)]
    pub last_seen_at: Option<u64>,
    #[serde(default)]
    pub current: bool,
}

/// A link of a device that asks to join (`LinkView`, relay-sync-v1 section 7.1).
#[derive(Deserialize)]
struct LinkView {
    id: u64,
    device_name: String,
    public_key: String,
    #[serde(default)]
    created_at: u64,
    #[serde(default)]
    expires_at: u64,
}

/// The device calls of a notifications-only team on the Mac that made it (plan §A7):
/// "Add an iPhone…" makes a link, shows the iPhones that ask with their safety words,
/// and confirms one after the owner check (`OwnerAction::ConfirmSyncDevice`), as relay
/// sync does for its own team (`RelaySync::create_link`). The iPhone joins with
/// `join_attach` and downloads nothing: the team carries no snapshot.
impl QuestionsClient {
    /// `POST /v1/devices/links`: a new link code for an iPhone.
    pub fn create_link(&self) -> Result<LinkCode, SyncError> {
        #[derive(Deserialize)]
        struct Created {
            secret: String,
            expires_at: u64,
        }
        let created: Created =
            self.device_call("POST", "/v1/devices/links", Some(&serde_json::json!({})))?;
        let code = Zeroizing::new(created.secret);
        if link_code_team(&code) != Some(self.team_id()) {
            return Err(SyncError::RelayUnreachable);
        }
        let link = Zeroizing::new(format!(
            "{}/link#{}",
            self.member.relay_url(),
            code.as_str()
        ));
        Ok(LinkCode {
            code,
            link,
            expires_at: created.expires_at.min(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
                    .saturating_add(600),
            ),
        })
    }

    /// `GET /v1/devices/links`: the devices that wait for a confirmation. With the code
    /// that this Mac holds, each link that the relay made after that code gets its
    /// safety words; an older link is of an older code and can only be refused.
    pub fn pending_links(&self, held: Option<&LinkCode>) -> Result<Vec<PendingLink>, SyncError> {
        let views: Vec<LinkView> = self.device_call("GET", "/v1/devices/links", None)?;
        let team = self.team_id().to_owned();
        Ok(views
            .into_iter()
            .filter_map(|view| {
                let public_key = decode_b64u(&view.public_key)
                    .filter(|key| key.len() == 65 && key[0] == 0x04)?;
                let safety = held
                    .filter(|code| {
                        view.created_at >= code.expires_at.saturating_sub(LINK_CODE_SECONDS)
                    })
                    .map(|code| safety_words(&team, &code.code, &public_key));
                Some(PendingLink {
                    id: view.id,
                    device_name: view.device_name,
                    public_key,
                    created_at: view.created_at,
                    expires_at: view.expires_at,
                    safety,
                })
            })
            .collect())
    }

    /// `POST /v1/devices/links/{id}/confirm` with the words that this Mac computed. The
    /// caller ran the owner check first. A `409` means that the relay's record of the
    /// device differs: nothing is added.
    pub fn confirm_link(&self, link: &PendingLink) -> Result<TeamDevice, SyncError> {
        let safety = link
            .safety
            .as_deref()
            .ok_or(SyncError::Relay(RelayRefusal::Conflict))?;
        let path = format!("/v1/devices/links/{}/confirm", link.id);
        self.device_call("POST", &path, Some(&serde_json::json!({"safety": safety})))
    }

    /// `POST /v1/devices/links/{id}/refuse`.
    pub fn refuse_link(&self, link_id: u64) -> Result<(), SyncError> {
        let path = format!("/v1/devices/links/{link_id}/refuse");
        self.device_call::<serde::de::IgnoredAny>("POST", &path, Some(&serde_json::json!({})))
            .map(|_| ())
    }

    /// `GET /v1/devices`: the live devices of the team.
    pub fn devices(&self) -> Result<Vec<TeamDevice>, SyncError> {
        self.device_call("GET", "/v1/devices", None)
    }

    /// `DELETE /v1/devices/{id}`: revoke a device of the team (relay-sync-v1 section 9),
    /// after Settings > Devices removed its trusted device. The relay then routes it no
    /// question and sends it no push: a revoked device is out of every routing set. The
    /// relay has no call to clear the push token of another device (`DELETE
    /// /v1/push/token` clears the caller's own); a token of a revoked device stays unused.
    pub fn remove_device(&self, device_id: u64) -> Result<(), SyncError> {
        let path = format!("/v1/devices/{device_id}");
        self.device_call::<serde::de::IgnoredAny>("DELETE", &path, None)
            .map(|_| ())
    }

    /// One device call, with the errors of relay sync.
    fn device_call<T: DeserializeOwned>(
        &self,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, SyncError> {
        let result = self
            .member
            .call(method, path, body, Duration::ZERO)
            .map_err(|error| {
                sync_error(match error {
                    RelayCallError::Unreachable => ApiError::Unreachable,
                    RelayCallError::Relay { status, code } => ApiError::Relay {
                        status,
                        code,
                        retry_after: None,
                    },
                    RelayCallError::Sync(error) => ApiError::Sync(error),
                })
            })?;
        serde_json::from_value(result).map_err(|_| SyncError::RelayUnreachable)
    }
}

fn sealed_body(sealed: &Sealed) -> Value {
    serde_json::json!({
        "v": VERSION,
        "key_id": sealed.key_id,
        "nonce": sealed.nonce,
        "ciphertext": sealed.ciphertext,
    })
}

/// `/v1/questions/{qid}/{part}` for a `qid` of the contract form.
fn question_path(qid: &str, part: &str) -> Result<String, QuestionsError> {
    if !valid_qid(qid) {
        return Err(QuestionsError::Local(SyncError::Relay(
            crate::sync::RelayRefusal::InvalidRequest,
        )));
    }
    Ok(format!("/v1/questions/{qid}/{part}"))
}

/// `/v1/feed/actions/{action_id}{rest}` for an `action_id` of the contract form.
fn feed_action_path(action_id: &str, rest: &str) -> Result<String, QuestionsError> {
    if !valid_qid(action_id) {
        return Err(QuestionsError::Local(SyncError::Relay(
            crate::sync::RelayRefusal::InvalidRequest,
        )));
    }
    Ok(format!("/v1/feed/actions/{action_id}{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list of a relay before team schema 9 reads as `card_ext_v` 0 with no extension;
    /// a list of team schema 9 carries both (relay-questions-v1 section 22.2). Unknown
    /// fields of a newer relay are ignored, as section 17 asks.
    #[test]
    fn a_list_reads_the_card_extension_and_its_capability_when_present() {
        let record = serde_json::json!({
            "qid": "oKGio6SlpqeoqaqrrK2urw", "seq": 42, "to": "member",
            "from_device_id": 2, "from_device_name": "MacBook Pro",
            "key_id": "630dcd2966c43366", "nonce": "AAECAwQFBgcICQoL", "ciphertext": "AAAA",
            "created_at": 1790000001, "expires_at": 1790000300, "state": "open",
        });
        let old: QuestionList =
            serde_json::from_value(serde_json::json!({"seq": 42, "questions": [record]})).unwrap();
        assert_eq!(old.card_ext_v, 0);
        assert!(old.questions[0].card_ext.is_none());
        let mut with_ext = record.clone();
        with_ext["card_ext"] = serde_json::json!({
            "key_id": "630dcd2966c43366", "nonce": "MDEyMzQ1Njc4OTo7", "ciphertext": "BBBB",
        });
        let new: QuestionList = serde_json::from_value(serde_json::json!({
            "seq": 42, "card_ext_v": 1, "questions": [with_ext, record], "later": true,
        }))
        .unwrap();
        assert_eq!(new.card_ext_v, 1);
        assert_eq!(
            new.questions[0].card_ext.as_ref().map(WireSealed::sealed),
            Some(Sealed {
                key_id: "630dcd2966c43366".to_owned(),
                nonce: "MDEyMzQ1Njc4OTo7".to_owned(),
                ciphertext: "BBBB".to_owned(),
            })
        );
        assert!(new.questions[1].card_ext.is_none());
        // The card is the same with or without an extension.
        assert_eq!(new.questions[0].card(), old.questions[0].card());
    }
}
