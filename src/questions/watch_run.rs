//! Run questions on the Apple Watch (ADR 0051; contract relay-questions-v1 section 22):
//! the watch policy of a waiting run, the sealed card extension that carries it, the
//! watch answer v2, and the signed settle v2.
//!
//! - [`watch_run_policy`]: the Mac-side predicate, `deny_only` or `allow_once`
//!   (section 22.4). It is narrower than the answers an iPhone may give.
//! - [`RunPolicy`]: the policy with the certainty of the command and the policy flags
//!   (sorted, without duplicates, within the limits of section 22.3, or no policy).
//! - [`ExtensionPlaintext`], [`WatchAnswerV2`], [`SettleV2`]: the strict JSON of
//!   sections 22.3, 22.5, and 22.7.
//! - [`ext_aad`], [`policy_message`], [`answer_message`], [`settle_message`]: the exact
//!   bytes of section 22, which the receivers rebuild from their own values and never
//!   parse.
//!
//! This module holds the shapes and the bytes only. The questions worker
//! (`super::worker`) publishes the policy, checks the watch answers, and signs the
//! settle; `super::answer` verifies the extension and the settle of a question of
//! another Mac.

use std::fmt;

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Deserializer, Serialize};

use super::envelope::{valid_key_id, valid_qid};
use super::feed::valid_uuid;
use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{AnswerKind, QuestionInfo};
use crate::sync::{decode_b64u, encode_b64u};

/// The tag of the AAD of a card extension (section 22.3).
pub const EXT_AAD_TAG: &[u8] = b"apassy-question-ext-v1\0";
/// The tag of `policy_message` (section 22.3).
pub const POLICY_TAG: &[u8] = b"apassy-watch-run-policy-v1\0";
/// The tag of `answer_message`, the watch answer v2 (section 22.5).
pub const ANSWER_V2_TAG: &[u8] = b"apassy-question-answer-v2\0";
/// The tag of `settle_message`, the signed settle v2 (section 22.7).
pub const SETTLE_V2_TAG: &[u8] = b"apassy-question-settle-v2\0";

/// `v` of the extension plaintext.
pub const EXTENSION_VERSION: u64 = 1;
/// `v` of a watch answer.
pub const ANSWER_VERSION: u64 = 2;
/// `v` of a signed settle.
pub const SETTLE_VERSION: u64 = 2;
/// The relay capability of the card extension (`card_ext_v`, section 22.2).
pub const CARD_EXT_V: u64 = 1;

/// Every extension plaintext is padded with spaces to exactly this size (section 22.3).
pub const EXTENSION_BYTES: usize = 1024;
/// The sealed extension: the plaintext and the 16-byte tag (section 22.9).
pub const EXTENSION_CIPHERTEXT_BYTES: usize = EXTENSION_BYTES + 16;
/// At most this many policy flags; more: no policy, never a cut list.
pub const MAX_POLICY_FLAGS: usize = 24;
/// Each policy flag is 1 to this many bytes of `a-z0-9_`.
pub const MAX_FLAG_BYTES: usize = 24;
/// An ECDSA P-256 signature in ASN.1 DER is at most this long.
pub const MAX_SIGNATURE_BYTES: usize = 72;
/// The answer limit of section 6.3, for answer v2 too.
pub const MAX_ANSWER_BYTES: usize = 8192;
/// The settle limit (section 22.9).
pub const MAX_SETTLE_BYTES: usize = 1024;
/// The asker shortens `device_name` to this many bytes before it signs a settle v2.
pub const MAX_SETTLE_DEVICE_NAME_BYTES: usize = 64;

/// The flag of the policy of every mail question (section 22.4).
pub const REAL_RECIPIENT: &str = "real_recipient";
/// The two flags that make a run `delete`, and so Deny-only (`DELETE_FLAGS` of the
/// classifier; the predicate checks them too).
pub const DENY_ONLY_FLAGS: [&str; 2] = ["data_loss", "irreversible"];

/// The `kind` values of a settle v2: the kinds of an answer v1 (`Choice::kind`) and of a
/// watch answer v2 (`approve`, `deny`), section 22.7.
pub const SETTLE_KINDS: [&str; 12] = [
    "allow_production",
    "always_ask_for_agent",
    "approve",
    "approve_as_development",
    "approve_as_production",
    "approve_in_project",
    "approve_once",
    "correct_environment",
    "deny",
    "deny_with_comment",
    "disconnect",
    "never_for_agent",
];

// ---- The policy (section 22.4). ----

/// What the watch may answer for a run question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchPolicy {
    /// Deny and Open on iPhone.
    DenyOnly,
    /// Deny, Allow Once (one run), and Open on iPhone.
    AllowOnce,
}

impl WatchPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DenyOnly => "deny_only",
            Self::AllowOnce => "allow_once",
        }
    }
}

/// The watch policy of a waiting run (section 22.4, ADR 0051 "Eligibility on the Mac"):
/// `deny_only` when `valid_answers` has no `once`, when the action is `delete`, when a
/// flag is `data_loss` or `irreversible`, when an item is unconfirmed, or when
/// `valid_answers` has `correct_environment`; else `allow_once`. Production (the run or
/// an item), every other flag, and `action_known: false` do not change it.
pub fn watch_run_policy(question: &QuestionInfo) -> WatchPolicy {
    let deny_only = !question.valid_answers.contains(&AnswerKind::Once)
        || question.action == ActionKind::Delete
        || question
            .flags
            .iter()
            .any(|flag| DENY_ONLY_FLAGS.contains(&flag.as_str()))
        || question.items.iter().any(|item| item.unconfirmed)
        || question
            .valid_answers
            .contains(&AnswerKind::CorrectEnvironment);
    if deny_only {
        WatchPolicy::DenyOnly
    } else {
        WatchPolicy::AllowOnce
    }
}

/// A policy flag in its form: 1 to 24 bytes of `a-z0-9_`.
pub fn valid_flag(flag: &str) -> bool {
    (1..=MAX_FLAG_BYTES).contains(&flag.len())
        && flag
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The policy flags of a waiting run (section 22.3): the rule flags of the run, and
/// `real_recipient` for a mail question, sorted by their bytes, without duplicates.
/// `None` when they do not fit (more than 24, or a flag out of its form): the question
/// then has no policy and is posted as body v1. The list is never cut.
pub fn policy_flags(question: &QuestionInfo) -> Option<Vec<String>> {
    let mut flags = question.flags.clone();
    if question.mail {
        flags.push(REAL_RECIPIENT.to_owned());
    }
    // `str` orders by its bytes.
    flags.sort_unstable();
    flags.dedup();
    let fits = flags.len() <= MAX_POLICY_FLAGS && flags.iter().all(|flag| valid_flag(flag));
    fits.then_some(flags)
}

/// The signed part of a policy that the waiting run decides: what the watch may answer,
/// the certainty of the command, and the policy flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPolicy {
    pub watch_policy: WatchPolicy,
    pub action_known: bool,
    pub flags: Vec<String>,
}

impl RunPolicy {
    /// The policy of a waiting run, or `None` when its flags do not fit (no policy).
    /// The asker builds it when it posts the question and again when a watch answer
    /// arrives, from the run as it waits; the vault is not read for it.
    pub fn of(question: &QuestionInfo) -> Option<Self> {
        Some(Self {
            watch_policy: watch_run_policy(question),
            action_known: question.action_known,
            flags: policy_flags(question)?,
        })
    }
}

// ---- Encodings (section 22.1). ----

/// `F(x)`: the u32 big-endian byte length, then the bytes.
fn field(out: &mut Vec<u8>, text: &str) {
    let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

/// `N(x)`: `00` for null, or `01 || F(x)`.
fn nullable(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        None => out.push(0),
        Some(text) => {
            out.push(1);
            field(out, text);
        }
    }
}

/// The values of a posted question that its extension, its policy, and its answers
/// bind: those the relay returned with the record, the asker, and the digest v2 of the
/// card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostedQuestion<'a> {
    pub team_id: &'a str,
    pub qid: &'a str,
    pub key_id: &'a str,
    /// `member` or `approvers`.
    pub to: &'a str,
    /// The asker's `trusted_device.uuid`.
    pub asker: &'a str,
    /// The 32 bytes of the digest v2.
    pub digest: &'a [u8; 32],
    pub expires_at: u64,
}

/// The AAD of a card extension:
/// `"apassy-question-ext-v1\0" || F(team_id) || F(qid) || F(key_id) || F(to) || U64(expires_at)`.
pub fn ext_aad(team_id: &str, qid: &str, key_id: &str, to: &str, expires_at: u64) -> Vec<u8> {
    let mut out = EXT_AAD_TAG.to_vec();
    field(&mut out, team_id);
    field(&mut out, qid);
    field(&mut out, key_id);
    field(&mut out, to);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out
}

/// The bytes that the asker signs for the policy of a question:
/// `"apassy-watch-run-policy-v1\0" || F(team_id) || F(qid) || F(key_id) || F(to) ||
/// F(asker) || D || U64(expires_at) || F(watch_policy) || B(action_known) || L(flags)`.
pub fn policy_message(posted: &PostedQuestion<'_>, policy: &RunPolicy) -> Vec<u8> {
    let mut out = POLICY_TAG.to_vec();
    field(&mut out, posted.team_id);
    field(&mut out, posted.qid);
    field(&mut out, posted.key_id);
    field(&mut out, posted.to);
    field(&mut out, posted.asker);
    out.extend_from_slice(posted.digest);
    out.extend_from_slice(&posted.expires_at.to_be_bytes());
    field(&mut out, policy.watch_policy.as_str());
    out.push(u8::from(policy.action_known));
    let count = u32::try_from(policy.flags.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for flag in &policy.flags {
        field(&mut out, flag);
    }
    out
}

/// `H`: the SHA-256 of `policy_message`.
pub fn policy_hash(policy_message: &[u8]) -> [u8; 32] {
    let mut hash = [0; 32];
    hash.copy_from_slice(digest(&SHA256, policy_message).as_ref());
    hash
}

/// The kind of a watch answer v2 (section 22.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchAnswerKind {
    /// `ApprovalQueue::deny`, signed with the watch's `sign_key`.
    Deny,
    /// `OwnerAction::ApproveRun`, one run, signed with the watch's `answer_key` after a
    /// fresh wrist check; only under an `allow_once` policy.
    Approve,
}

impl WatchAnswerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Approve => "approve",
        }
    }
}

/// The fields of a watch answer v2 that its signature covers, besides [`PostedQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerSigned<'a> {
    /// The watch's `trusted_device.uuid`.
    pub by: &'a str,
    pub kind: WatchAnswerKind,
    pub watch_policy: WatchPolicy,
    pub policy_hash: &'a [u8; 32],
    /// The watch's clock when it prepared the answer.
    pub time: u64,
}

/// The bytes that the watch signs for an answer v2:
/// `"apassy-question-answer-v2\0" || F(team_id) || F(qid) || F(key_id) || F(asker) ||
/// F(by) || F(kind) || D || F(watch_policy) || H || U64(expires_at) || U64(time)`.
/// `to` of [`PostedQuestion`] is not in it.
pub fn answer_message(posted: &PostedQuestion<'_>, answer: &AnswerSigned<'_>) -> Vec<u8> {
    let mut out = ANSWER_V2_TAG.to_vec();
    field(&mut out, posted.team_id);
    field(&mut out, posted.qid);
    field(&mut out, posted.key_id);
    field(&mut out, posted.asker);
    field(&mut out, answer.by);
    field(&mut out, answer.kind.as_str());
    out.extend_from_slice(posted.digest);
    field(&mut out, answer.watch_policy.as_str());
    out.extend_from_slice(answer.policy_hash);
    out.extend_from_slice(&posted.expires_at.to_be_bytes());
    out.extend_from_slice(&answer.time.to_be_bytes());
    out
}

/// The outcome of a settle (section 9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettleOutcome {
    Approved,
    Denied,
    TimedOut,
    Invalidated,
    Replaced,
}

impl SettleOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::TimedOut => "timed_out",
            Self::Invalidated => "invalidated",
            Self::Replaced => "replaced",
        }
    }

    /// An outcome that a device's answer made: it names the device.
    pub fn answered(self) -> bool {
        matches!(self, Self::Approved | Self::Denied)
    }
}

/// The kind of the device that answered (section 22.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Mac,
    Iphone,
    Watch,
}

impl DeviceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mac => "mac",
            Self::Iphone => "iphone",
            Self::Watch => "watch",
        }
    }
}

/// The fields of a settle v2 that its signature covers, besides the team, the
/// `key_id`, and the question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettleSigned<'a> {
    /// `None` is reserved (`P(H)` = `00`): no sender uses it in this version.
    pub policy_hash: Option<&'a [u8; 32]>,
    pub outcome: SettleOutcome,
    pub answered_by: Option<&'a str>,
    pub device_name: Option<&'a str>,
    pub device_kind: Option<DeviceKind>,
    pub kind: Option<&'a str>,
    pub at: u64,
    pub replaced_by: Option<&'a str>,
}

/// The bytes that the asker signs for a settle v2:
/// `"apassy-question-settle-v2\0" || F(team_id) || F(qid) || F(key_id) || F(asker) || D
/// || P(H) || U64(expires_at) || F(outcome) || N(answered_by) || N(device_name) ||
/// N(device_kind) || N(kind) || U64(at) || N(replaced_by)`. `to` of [`PostedQuestion`] is not in
/// it.
pub fn settle_message(posted: &PostedQuestion<'_>, settle: &SettleSigned<'_>) -> Vec<u8> {
    let mut out = SETTLE_V2_TAG.to_vec();
    field(&mut out, posted.team_id);
    field(&mut out, posted.qid);
    field(&mut out, posted.key_id);
    field(&mut out, posted.asker);
    out.extend_from_slice(posted.digest);
    match settle.policy_hash {
        None => out.push(0),
        Some(hash) => {
            out.push(1);
            out.extend_from_slice(hash);
        }
    }
    out.extend_from_slice(&posted.expires_at.to_be_bytes());
    field(&mut out, settle.outcome.as_str());
    nullable(&mut out, settle.answered_by);
    nullable(&mut out, settle.device_name);
    nullable(&mut out, settle.device_kind.map(DeviceKind::as_str));
    nullable(&mut out, settle.kind);
    out.extend_from_slice(&settle.at.to_be_bytes());
    nullable(&mut out, settle.replaced_by);
    out
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

/// The 32 bytes of 64 lowercase hex characters (a digest v2 or a policy hash); `None`
/// for anything else, also uppercase hex.
pub fn hash_of_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut out = [0; 32];
    for (at, pair) in bytes.chunks_exact(2).enumerate() {
        out[at] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// A signature in its form: canonical unpadded b64u of 1 to 72 bytes (DER). Its
/// verification is the caller's, over the rebuilt bytes.
pub fn valid_signature(text: &str) -> bool {
    decode_b64u(text).is_some_and(|bytes| {
        (1..=MAX_SIGNATURE_BYTES).contains(&bytes.len()) && encode_b64u(&bytes) == text
    })
}

/// Shortens a device name to at most `max` bytes, on a UTF-8 boundary (section 22.7).
pub fn shorten_device_name(name: &str, max: usize) -> &str {
    if name.len() <= max {
        return name;
    }
    let mut end = max;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

// ---- The strict JSON (sections 22.3, 22.5, 22.7). ----

/// Why a plaintext of this module was refused, or could not be made. No variant holds a
/// value of the plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchRunError {
    /// Not exactly 1024 bytes, a byte other than a space after the object, or over a
    /// size limit.
    Size,
    /// Not the JSON of its shape: a duplicate, unknown, or missing field, or an unknown
    /// value.
    Shape,
    /// Another `v`.
    Version,
    /// A value out of its form (a `qid`, a UUID, a digest, a hash, a flag, a
    /// signature), or values that do not go together.
    Form,
}

impl fmt::Display for WatchRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Size => "the plaintext has the wrong size",
            Self::Shape => "the plaintext is not of its shape",
            Self::Version => "the plaintext has another version",
            Self::Form => "a value of the plaintext is out of its form",
        })
    }
}

impl std::error::Error for WatchRunError {}

fn check(ok: bool) -> Result<(), WatchRunError> {
    if ok { Ok(()) } else { Err(WatchRunError::Form) }
}

/// A nullable field that must be present: `null` or a value, never missing.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// The extension plaintext (section 22.3), without its padding. The field order is the
/// order of the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPlaintext {
    pub v: u64,
    pub qid: String,
    pub asker: String,
    pub digest: String,
    pub expires_at: u64,
    pub watch_policy: WatchPolicy,
    pub action_known: bool,
    pub flags: Vec<String>,
    pub signature: String,
}

impl ExtensionPlaintext {
    /// The extension of a policy with its signature over `policy_message`.
    pub fn new(posted: &PostedQuestion<'_>, policy: &RunPolicy, signature: &[u8]) -> Self {
        Self {
            v: EXTENSION_VERSION,
            qid: posted.qid.to_owned(),
            asker: posted.asker.to_owned(),
            digest: hex(posted.digest),
            expires_at: posted.expires_at,
            watch_policy: policy.watch_policy,
            action_known: policy.action_known,
            flags: policy.flags.clone(),
            signature: encode_b64u(signature),
        }
    }

    /// The policy that the extension carries.
    pub fn policy(&self) -> RunPolicy {
        RunPolicy {
            watch_policy: self.watch_policy,
            action_known: self.action_known,
            flags: self.flags.clone(),
        }
    }

    /// The checks of the fields that need no record: `v`, the forms, and the flags
    /// (at most 24, each in its form, sorted by their bytes, none repeated).
    pub fn validate(&self) -> Result<(), WatchRunError> {
        if self.v != EXTENSION_VERSION {
            return Err(WatchRunError::Version);
        }
        check(valid_qid(&self.qid))?;
        check(valid_uuid(&self.asker))?;
        check(hash_of_hex(&self.digest).is_some())?;
        check(self.flags.len() <= MAX_POLICY_FLAGS)?;
        check(self.flags.iter().all(|flag| valid_flag(flag)))?;
        check(
            self.flags
                .windows(2)
                .all(|pair| pair[0].as_bytes() < pair[1].as_bytes()),
        )?;
        check(valid_signature(&self.signature))
    }

    /// The plaintext: the object without whitespace, then spaces to exactly 1024 bytes.
    pub fn to_padded(&self) -> Result<Vec<u8>, WatchRunError> {
        self.validate()?;
        let mut bytes = serde_json::to_vec(self).map_err(|_| WatchRunError::Shape)?;
        if bytes.len() > EXTENSION_BYTES {
            return Err(WatchRunError::Size);
        }
        bytes.resize(EXTENSION_BYTES, b' ');
        Ok(bytes)
    }

    /// Parses an opened extension: exactly 1024 bytes, one JSON object from the first
    /// byte, then only spaces; exactly the fields of section 22.3, none twice; and the
    /// checks of [`Self::validate`]. The values that the card and the record give are the
    /// caller's to compare ([`Self::matches`]).
    pub fn parse_padded(plaintext: &[u8]) -> Result<Self, WatchRunError> {
        if plaintext.len() != EXTENSION_BYTES {
            return Err(WatchRunError::Size);
        }
        let end = plaintext
            .iter()
            .rposition(|byte| *byte != b' ')
            .ok_or(WatchRunError::Shape)?;
        let object = &plaintext[..=end];
        if object.first() != Some(&b'{') || object.last() != Some(&b'}') {
            return Err(WatchRunError::Shape);
        }
        let parsed: Self = serde_json::from_slice(object).map_err(|_| WatchRunError::Shape)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Whether the extension names this posted question: its `qid`, asker, digest, and
    /// `expires_at`.
    pub fn matches(&self, posted: &PostedQuestion<'_>) -> bool {
        self.qid == posted.qid
            && self.asker == posted.asker
            && hash_of_hex(&self.digest).as_ref() == Some(posted.digest)
            && self.expires_at == posted.expires_at
    }
}

/// The watch answer v2 (section 22.5): the sealed plaintext of an answer post of a
/// `watch` device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchAnswerV2 {
    pub v: u64,
    pub qid: String,
    pub asker: String,
    pub by: String,
    pub kind: WatchAnswerKind,
    pub digest: String,
    pub watch_policy: WatchPolicy,
    pub policy_hash: String,
    pub expires_at: u64,
    pub time: u64,
    pub signature: String,
}

impl WatchAnswerV2 {
    /// The checks that need no question: `v`, the forms, and an `approve` only under an
    /// `allow_once` policy.
    pub fn validate(&self) -> Result<(), WatchRunError> {
        if self.v != ANSWER_VERSION {
            return Err(WatchRunError::Version);
        }
        check(valid_qid(&self.qid))?;
        check(valid_uuid(&self.asker))?;
        check(valid_uuid(&self.by))?;
        check(hash_of_hex(&self.digest).is_some())?;
        check(hash_of_hex(&self.policy_hash).is_some())?;
        check(valid_signature(&self.signature))?;
        check(self.kind == WatchAnswerKind::Deny || self.watch_policy == WatchPolicy::AllowOnce)
    }

    pub fn to_plaintext(&self) -> Result<Vec<u8>, WatchRunError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| WatchRunError::Shape)?;
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(WatchRunError::Size);
        }
        Ok(bytes)
    }

    /// Parses an opened answer: at most 8192 bytes, exactly the fields of section 22.5,
    /// none twice, a known `kind` and `watch_policy`, and [`Self::validate`]. An answer v1
    /// (`v` 1, other fields) is refused here.
    pub fn parse(plaintext: &[u8]) -> Result<Self, WatchRunError> {
        if plaintext.len() > MAX_ANSWER_BYTES {
            return Err(WatchRunError::Size);
        }
        let parsed: Self = serde_json::from_slice(plaintext).map_err(|_| WatchRunError::Shape)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// The signed fields of this answer, with its policy hash decoded.
    pub fn signed<'a>(&'a self, policy_hash: &'a [u8; 32]) -> AnswerSigned<'a> {
        AnswerSigned {
            by: &self.by,
            kind: self.kind,
            watch_policy: self.watch_policy,
            policy_hash,
            time: self.time,
        }
    }
}

/// The signed settle v2 (section 22.7). Every nullable field is present, `null` or a
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettleV2 {
    pub v: u64,
    pub qid: String,
    pub asker: String,
    pub digest: String,
    #[serde(deserialize_with = "present")]
    pub policy_hash: Option<String>,
    pub expires_at: u64,
    pub outcome: SettleOutcome,
    #[serde(deserialize_with = "present")]
    pub answered_by: Option<String>,
    #[serde(deserialize_with = "present")]
    pub device_name: Option<String>,
    #[serde(deserialize_with = "present")]
    pub device_kind: Option<DeviceKind>,
    #[serde(deserialize_with = "present")]
    pub kind: Option<String>,
    pub at: u64,
    #[serde(deserialize_with = "present")]
    pub replaced_by: Option<String>,
    pub signature: String,
}

impl SettleV2 {
    /// The checks that need no question: `v`, the forms, a known `kind`, and the fields
    /// that go with the outcome (a device for `approved` and `denied`, with a `kind` or
    /// none; no device and no `kind` otherwise; `replaced_by` exactly with `replaced`).
    pub fn validate(&self) -> Result<(), WatchRunError> {
        if self.v != SETTLE_VERSION {
            return Err(WatchRunError::Version);
        }
        check(valid_qid(&self.qid))?;
        check(valid_uuid(&self.asker))?;
        check(hash_of_hex(&self.digest).is_some())?;
        check(
            self.policy_hash
                .as_deref()
                .is_none_or(|hash| hash_of_hex(hash).is_some()),
        )?;
        check(self.answered_by.as_deref().is_none_or(valid_uuid))?;
        check(
            self.device_name
                .as_deref()
                .is_none_or(|name| name.len() <= MAX_SETTLE_DEVICE_NAME_BYTES),
        )?;
        check(
            self.kind
                .as_deref()
                .is_none_or(|kind| SETTLE_KINDS.contains(&kind)),
        )?;
        check(self.replaced_by.as_deref().is_none_or(valid_qid))?;
        // `kind` may be null with a device: an answer on the asker's own card has no
        // answer kind of section 9.1 (sections 9.4 and 22.7: "or `null`").
        let device =
            self.answered_by.is_some() && self.device_name.is_some() && self.device_kind.is_some();
        let no_device = self.answered_by.is_none()
            && self.device_name.is_none()
            && self.device_kind.is_none()
            && self.kind.is_none();
        check(if self.outcome.answered() {
            device
        } else {
            no_device
        })?;
        check((self.outcome == SettleOutcome::Replaced) == self.replaced_by.is_some())?;
        check(valid_signature(&self.signature))
    }

    pub fn to_plaintext(&self) -> Result<Vec<u8>, WatchRunError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| WatchRunError::Shape)?;
        if bytes.len() > MAX_SETTLE_BYTES {
            return Err(WatchRunError::Size);
        }
        Ok(bytes)
    }

    /// Parses an opened settle: at most 1024 bytes, exactly the fields of section 22.7
    /// with each nullable field present, none twice, and [`Self::validate`]. A settle v1
    /// is refused here.
    pub fn parse(plaintext: &[u8]) -> Result<Self, WatchRunError> {
        if plaintext.len() > MAX_SETTLE_BYTES {
            return Err(WatchRunError::Size);
        }
        let parsed: Self = serde_json::from_slice(plaintext).map_err(|_| WatchRunError::Shape)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// The signed fields of this settle, with its policy hash decoded.
    pub fn signed<'a>(&'a self, policy_hash: Option<&'a [u8; 32]>) -> SettleSigned<'a> {
        SettleSigned {
            policy_hash,
            outcome: self.outcome,
            answered_by: self.answered_by.as_deref(),
            device_name: self.device_name.as_deref(),
            device_kind: self.device_kind,
            kind: self.kind.as_deref(),
            at: self.at,
            replaced_by: self.replaced_by.as_deref(),
        }
    }
}

/// Whether the values of a [`PostedQuestion`] that come from a record are in their
/// forms: the `qid`, the `key_id`, `to`, and the asker's UUID.
pub fn valid_posted(posted: &PostedQuestion<'_>) -> bool {
    valid_qid(posted.qid)
        && valid_key_id(posted.key_id)
        && matches!(posted.to, "member" | "approvers")
        && valid_uuid(posted.asker)
}

#[cfg(test)]
#[path = "watch_run_tests.rs"]
mod tests;
