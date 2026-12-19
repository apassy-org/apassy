//! Run questions on the Apple Watch (ADR 0051; contract ios-core-v1 section 5.13,
//! relay-questions-v1 section 22), and the signed settle v2 that the iPhone and the watch
//! verify (ios-core-v1 section 5.10). A child of questions, so the contexts, the records,
//! and the checks of the cards stay shared.
//!
//! The exact bytes, the strict JSON of the extension, the answer v2, and the settle v2
//! are the Mac's own (`apassy::questions::watch_run`): one implementation, so the vectors
//! of relay-questions-v1 section 20.7 hold on both sides by construction.
//!
//! - The watch lists the run cards of its team (`watch_runs_list`). A run card shows with
//!   answer controls only when its sealed card extension opens, names the card and the
//!   record, and carries a policy signed by the asking Mac (section 22.8). Without one
//!   (an old Mac, an old relay, a team without a watch at the post, or a failed check)
//!   the watch offers Open on iPhone only.
//! - Deny is signed here with the relay key of the membership; Allow Once is signed in
//!   Swift with the Secure Enclave answer key after a fresh wrist check, over the bytes
//!   that `watch_run_prepare` returns. One preparation for each vault and `qid`, bound to
//!   the card, the digest, the policy, the trusted rows, and the selection.
//! - Each POST is reserved first in an encrypted guard file of the watch: at most three
//!   for each `qid`, none after one that the relay took. It is not history: the watch
//!   keeps no run history.
//! - A settle confirms a result only after its checks: a settle v2 is verified against
//!   the asking Mac; a record with a valid extension takes no settle v1 and no settle v2
//!   with the reserved `policy_hash` null.

use super::*;
use apassy::questions::watch_run::{
    AnswerSigned, DENY_ONLY_FLAGS, EXTENSION_CIPHERTEXT_BYTES, ExtensionPlaintext, PostedQuestion,
    RunPolicy, SettleV2, WatchAnswerKind, WatchAnswerV2, WatchPolicy, answer_message, ext_aad,
    hash_of_hex, hex, policy_hash, policy_message, settle_message, valid_posted, valid_signature,
};
use serde_json::Value;

/// The protocol name of the answers of the run calls.
const PROTOCOL: &str = "apassy-watch-run";
/// The question key of a record is not the watch's: the replica of the watch never syncs, so
/// the owner connects it again (not "Sync this vault" of the iPhone).
const CONNECT_AGAIN: &str = "Connect this watch again to read this question.";
/// The asking Mac of a record that could not be opened and names no trusted `mac` row.
const UNKNOWN_MAC: &str = "another Mac";
/// A preparation lives this long, and a retry of its answer too (section 5.13).
const PREPARED_SECONDS: u64 = 50;
/// At most this many answer POSTs for each `qid` (the relay allows 3 per device).
const MAX_POSTS: u8 = 3;
/// The guard file keeps at most this many questions.
const MAX_GUARDS: usize = 1000;
/// A guard stays this long after its question expired: a clock that moves back cannot
/// open it again.
const GUARD_KEEP_SECONDS: u64 = 86_400;
const MAX_GUARD_FILE_BYTES: u64 = 2_097_152;
const GUARD_AAD: &str = "apassy-watch-run-guards-v1\0";

/// The flags that ask for a second deliberate tap (ADR 0051 decision 5, first row).
const SECOND_TAP_FLAGS: [&str; 10] = [
    "secret_output",
    "foreign_host",
    "remote_code",
    "production",
    "privilege",
    "system_change",
    "real_recipient",
    "remote_access",
    "new_dependency",
    "hook_channel",
];

/// The warning of `action_known: false`.
const UNCLEAR_COMMAND: &str = "Apassy can't tell what this command does.";

/// The warning line of a flag that the watch knows: the sentence of the broker's `FLAGS`
/// table (`src/broker/reasons.rs`), as ADR 0051 decision 5 lists them. `None` for a name
/// that this version does not know.
fn known_warning(flag: &str) -> Option<&'static str> {
    Some(match flag {
        "secret_output" => "The command could print the secret.",
        "foreign_host" => "The secret would go to an unknown host.",
        "remote_code" => "The command runs code from the internet.",
        "production" => "The command targets production.",
        "privilege" => "The command asks for admin rights.",
        "system_change" => "The command changes system files.",
        "real_recipient" => "The command sends to real people.",
        "remote_access" => "The command reaches into a remote machine.",
        "new_dependency" => "The command installs an unknown package.",
        "hook_channel" => "The command touches the agent's prompt hook.",
        "data_loss" => "The command could delete data.",
        "irreversible" => "The command cannot be undone.",
        "db_host_from_command" => "The command names its own database host.",
        "ask_owner" => "A rule asks you about this command.",
        "rule_pack_error" => "A rule pack did not load.",
        "hook_unverified" => "Apassy could not confirm your prompt.",
        "hook_ambiguous" => "Apassy could not tell which agent session asked.",
        "injection_phrase" => "The request text mentions the bouncer or an approval.",
        _ => return None,
    })
}

/// The warning lines of a policy: one for each flag in its order, and one for an unclear
/// command. An unknown flag shows "Another warning: <name>".
fn warnings(flags: &[String], action_known: bool) -> Vec<String> {
    let mut lines: Vec<String> = flags
        .iter()
        .map(|flag| {
            known_warning(flag).map_or_else(|| format!("Another warning: {flag}"), str::to_owned)
        })
        .collect();
    if !action_known {
        lines.push(UNCLEAR_COMMAND.to_owned());
    }
    lines
}

/// Whether Allow Once asks for a second deliberate tap: a production run or item, a flag
/// of the serious row, or a flag that this version does not know. The flags of the
/// "warning only" row and an unclear command do not. Watch UX only: no answer carries it.
fn second_tap(production: bool, flags: &[String]) -> bool {
    production
        || flags
            .iter()
            .any(|flag| SECOND_TAP_FLAGS.contains(&flag.as_str()) || known_warning(flag).is_none())
}

/// Check 5 of relay-questions-v1 section 22.8: whether the card itself lets an
/// `allow_once` policy stand. A `delete` action, a `data_loss` or `irreversible` flag, an
/// unconfirmed item, no `once`, or `correct_environment` make it `deny_only`.
fn card_allows_once(card: &envelope::Card, flags: &[String]) -> bool {
    let question = &card.question;
    question.valid_answers.iter().any(|answer| answer == "once")
        && !question
            .valid_answers
            .iter()
            .any(|answer| answer == "correct_environment")
        && question.action != "delete"
        && !flags
            .iter()
            .any(|flag| DENY_ONLY_FLAGS.contains(&flag.as_str()))
        && !question.items.iter().any(|item| item.unconfirmed)
}

/// The run or any item of it is production: the Production badge and the second tap.
fn production_of(card: &envelope::Card) -> bool {
    card.question.production || card.question.items.iter().any(|item| item.production)
}

/// A card extension that passed checks 3 and 4 of section 22.8.
struct Verified {
    policy: RunPolicy,
    /// `H`, the SHA-256 of `policy_message`.
    hash: [u8; 32],
}

/// What a watch makes of a record.
enum Listed {
    /// An access request, a credential request, a connect card, or a handoff: never a
    /// run of the watch.
    Other,
    /// It cannot be known as a run, or it is a run that fails a check: the text for the
    /// owner, and no control.
    Problem(&'static str),
    /// A run card that passed section 7.3 and check 2 of section 22.8.
    Run(Box<envelope::Card>),
}

/// A plaintext that is not a run card: a typed request (it names its `protocol`, ADR 0033
/// and ADR 0049) or a card v2 (a connect card, section 7.4).
fn another_kind(plaintext: &[u8]) -> bool {
    serde_json::from_slice::<Value>(plaintext).is_ok_and(|value| {
        value.get("protocol").is_some() || value.get("v").and_then(Value::as_u64) == Some(2)
    })
}

/// The view of a verified settle v2 in the shape of a settle v1, for the list, the
/// request history, and the receipt.
fn settle_view(settle: SettleV2) -> envelope::Settle {
    envelope::Settle {
        v: 2,
        qid: settle.qid,
        outcome: settle.outcome.as_str().to_owned(),
        answered_by: settle.answered_by,
        device_name: settle.device_name,
        device_kind: settle.device_kind.map(|kind| kind.as_str().to_owned()),
        kind: settle.kind,
        at: settle.at,
        replaced_by: settle.replaced_by,
    }
}

impl Keys {
    /// The values of `record` that an extension, a policy, an answer v2, and a settle v2
    /// bind.
    fn posted<'a>(
        &'a self,
        record: &'a Record,
        asker: &'a str,
        digest: &'a [u8; 32],
    ) -> PostedQuestion<'a> {
        PostedQuestion {
            team_id: &self.team_id,
            qid: &record.qid,
            key_id: &record.key_id,
            to: &record.to,
            asker,
            digest,
            expires_at: record.expires_at,
        }
    }

    /// The live `mac` row of `asker` whose device number in the team is set and equals
    /// `from_device_id` (sections 22.7 and 22.8 check 2).
    fn asking_mac(&self, asker: &str, from_device_id: u64) -> Option<&TrustedDevice> {
        self.devices.iter().find(|device| {
            device.uuid == asker
                && device.kind == TrustedDeviceKind::Mac
                && device.relay_devices.get(&self.team_id) == Some(&from_device_id)
        })
    }

    /// The name of the asking Mac that the watch shows: the name of its trusted `mac` row,
    /// never the unsigned name of the card. `watch_card` lists a run only with that row.
    fn asking_mac_name(&self, record: &Record, card: &envelope::Card) -> String {
        match self.asking_mac(&card.asker.device, record.from_device_id) {
            Some(mac) => envelope::shown(&mac.name, SHOWN_NAME),
            None => self.relay_mac_name(record.from_device_id),
        }
    }

    /// The name for a record that could not be opened: the trusted `mac` row with the relay
    /// device number of the record, else a fixed text. Never the relay's `from_device_name`,
    /// which nothing signs.
    fn relay_mac_name(&self, from_device_id: u64) -> String {
        self.devices
            .iter()
            .find(|device| {
                device.kind == TrustedDeviceKind::Mac
                    && device.relay_devices.get(&self.team_id) == Some(&from_device_id)
            })
            .map_or_else(
                || UNKNOWN_MAC.to_owned(),
                |mac| envelope::shown(&mac.name, SHOWN_NAME),
            )
    }

    /// The run card of `record` for the watch: section 7.3 and check 2 of section 22.8.
    fn watch_card(&self, record: &Record) -> Listed {
        let Some((key_id, key)) = &self.key else {
            return Listed::Problem(CONNECT_AGAIN);
        };
        if *key_id != record.key_id {
            return Listed::Problem(CONNECT_AGAIN);
        }
        let (Some(nonce), Some(ciphertext)) =
            (decode_b64u(&record.nonce), decode_b64u(&record.ciphertext))
        else {
            return Listed::Problem(READ_FAILED);
        };
        let aad = envelope::card_aad(
            &self.team_id,
            &record.qid,
            &record.key_id,
            &record.to,
            record.expires_at,
        );
        let Some(plaintext) = envelope::open(key, &nonce, &aad, &ciphertext).map(Zeroizing::new)
        else {
            return Listed::Problem(READ_FAILED);
        };
        if another_kind(&plaintext) {
            return Listed::Other;
        }
        match envelope::parse_card(&plaintext, &record.qid) {
            Err(CardRefusal::Update) => Listed::Problem(UPDATE),
            Err(CardRefusal::Unreadable) => Listed::Problem(READ_FAILED),
            Ok(card)
                if self
                    .asking_mac(&card.asker.device, record.from_device_id)
                    .is_some() =>
            {
                Listed::Run(Box::new(card))
            }
            Ok(_) => Listed::Problem(READ_FAILED),
        }
    }

    /// The card extension of `record`, when it passes checks 3 and 4 of section 22.8: the
    /// `key_id` of the card, a new nonce, 1040 bytes sealed, `ext_aad`, the strict
    /// plaintext with the values of the card (`asker`, `digest`) and of the record, and
    /// the signature of the asking Mac's `sign_key` over `policy_message`. Any failure is
    /// no extension.
    fn run_extension(&self, record: &Record, asker: &str, digest: &str) -> Option<Verified> {
        let sealed = record.card_ext.as_ref()?;
        if sealed.key_id != record.key_id || sealed.nonce == record.nonce {
            return None;
        }
        let (key_id, key) = self.key.as_ref()?;
        if *key_id != sealed.key_id {
            return None;
        }
        let nonce = decode_b64u(&sealed.nonce)?;
        let ciphertext = decode_b64u(&sealed.ciphertext)?;
        if ciphertext.len() != EXTENSION_CIPHERTEXT_BYTES {
            return None;
        }
        let aad = ext_aad(
            &self.team_id,
            &record.qid,
            &record.key_id,
            &record.to,
            record.expires_at,
        );
        let plaintext = envelope::open(key, &nonce, &aad, &ciphertext)?;
        let extension = ExtensionPlaintext::parse_padded(&plaintext).ok()?;
        let digest = hash_of_hex(digest)?;
        let posted = self.posted(record, asker, &digest);
        if !valid_posted(&posted) || !extension.matches(&posted) {
            return None;
        }
        let mac = self.asking_mac(asker, record.from_device_id)?;
        let policy = extension.policy();
        let message = policy_message(&posted, &policy);
        let signature = decode_b64u(&extension.signature)?;
        verify_signature(&mac.sign_key, &message, &signature).then(|| Verified {
            hash: policy_hash(&message),
            policy,
        })
    }

    /// The opened settle of `record`, when it opens with the question key.
    fn settle_plaintext(&self, record: &Record) -> Option<Vec<u8>> {
        let sealed = record.settle.as_ref()?;
        let (key_id, key) = self.key.as_ref()?;
        if *key_id != sealed.key_id {
            return None;
        }
        let aad = envelope::settle_aad(&self.team_id, &record.qid, &sealed.key_id);
        envelope::open(
            key,
            &decode_b64u(&sealed.nonce)?,
            &aad,
            &decode_b64u(&sealed.ciphertext)?,
        )
    }

    /// A settle v2 in `plaintext` that verifies (relay-questions-v1 section 22.7): the
    /// asking Mac is the live `mac` row of the record's `from_device_id`, its signature
    /// verifies over the rebuilt `settle_message`, and `qid`, `asker`, the digest, and
    /// `expires_at` are those of the card and the record. With a verified extension the
    /// `policy_hash` must be its hash (so never null); without one it is not checked.
    fn signed_settle(
        &self,
        record: &Record,
        plaintext: &[u8],
        asker: &str,
        digest: &str,
        extension: Option<&Verified>,
    ) -> Option<SettleV2> {
        let settle = SettleV2::parse(plaintext).ok()?;
        let digest = hash_of_hex(digest)?;
        if settle.qid != record.qid
            || settle.asker != asker
            || hash_of_hex(&settle.digest)? != digest
            || settle.expires_at != record.expires_at
        {
            return None;
        }
        let hash = match settle.policy_hash.as_deref() {
            None => None,
            Some(text) => Some(hash_of_hex(text)?),
        };
        if extension.is_some_and(|extension| hash != Some(extension.hash)) {
            return None;
        }
        let mac = self.asking_mac(asker, record.from_device_id)?;
        let message = settle_message(
            &self.posted(record, asker, &digest),
            &settle.signed(hash.as_ref()),
        );
        let signature = decode_b64u(&settle.signature)?;
        verify_signature(&mac.sign_key, &message, &signature).then_some(settle)
    }

    /// The settle of `record` that an iPhone may show and journal (ios-core-v1 section
    /// 5.10), for a card of `asker` with `digest` (`run`: a run card, which can have an
    /// extension). A settle v2 counts only when it verifies; a settle v1 only when the
    /// record has no valid extension.
    pub(super) fn settle_for(
        &self,
        record: &Record,
        asker: &str,
        digest: &str,
        run: bool,
    ) -> Option<envelope::Settle> {
        let plaintext = self.settle_plaintext(record)?;
        let extension = run
            .then(|| self.run_extension(record, asker, digest))
            .flatten();
        if SettleV2::parse(&plaintext).is_ok() {
            return self
                .signed_settle(record, &plaintext, asker, digest, extension.as_ref())
                .map(settle_view);
        }
        if extension.is_some() {
            // A reader never downgrades a record that it received with an extension.
            return None;
        }
        envelope::parse_settle(&plaintext, &record.qid)
    }

    /// [`Self::settle_for`] of a record whose card opened as `card`. Without a card, a
    /// settle v2 cannot be checked and a settle v1 counts as before.
    pub(super) fn settle_any(
        &self,
        record: &Record,
        card: Option<&AnyCard>,
    ) -> Option<envelope::Settle> {
        match card {
            Some(AnyCard::Run(card)) => {
                self.settle_for(record, &card.asker.device, &card.digest, true)
            }
            Some(AnyCard::Connect(card)) => {
                self.settle_for(record, &card.asker.device, &card.digest, false)
            }
            None => {
                let plaintext = self.settle_plaintext(record)?;
                envelope::parse_settle(&plaintext, &record.qid)
            }
        }
    }

    /// The receipt of a run on the watch: a settle v2 that verifies, else none.
    fn run_receipt(
        &self,
        record: &Record,
        card: &envelope::Card,
        extension: Option<&Verified>,
    ) -> Option<RunReceiptOut> {
        let plaintext = self.settle_plaintext(record)?;
        let settle = self.signed_settle(
            record,
            &plaintext,
            &card.asker.device,
            &card.digest,
            extension,
        )?;
        // The signed `answered_by` is the UUID of the row of this watch.
        let by_this_device = settle
            .answered_by
            .as_deref()
            .is_some_and(|by| self.own.as_ref().is_some_and(|own| own.uuid == by));
        Some(RunReceiptOut {
            settle: settle_out(settle_view(settle)),
            by_this_device,
        })
    }

    /// The run of `record` as the watch lists it, or `None` for a record of another kind.
    fn watch_run(&self, vault_id: &str, record: &Record, at: u64) -> Option<WatchRunOut> {
        match self.watch_card(record) {
            Listed::Other => None,
            Listed::Problem(problem) => Some(WatchRunOut::problem(
                vault_id,
                record,
                at,
                problem,
                self.relay_mac_name(record.from_device_id),
            )),
            Listed::Run(card) => {
                let extension = self.run_extension(record, &card.asker.device, &card.digest);
                Some(WatchRunOut::run(
                    vault_id,
                    record,
                    at,
                    &card,
                    self.asking_mac_name(record, &card),
                    extension.as_ref(),
                    self.run_receipt(record, &card, extension.as_ref()),
                ))
            }
        }
    }
}

// ---- Answers of the calls. ----

#[derive(Serialize)]
struct PolicyOut {
    /// After check 5 of section 22.8: `allow_once` only when the card lets it stand.
    watch_policy: &'static str,
    policy_hash: String,
    action_known: bool,
    flags: Vec<String>,
    /// Allow Once asks for the confirmation screen first (ADR 0051 decision 5).
    second_tap: bool,
    /// One line for each flag, and one for an unclear command, in this order.
    warnings: Vec<String>,
}

impl PolicyOut {
    fn of(card: &envelope::Card, extension: &Verified) -> Self {
        let policy = &extension.policy;
        let allow_once =
            policy.watch_policy == WatchPolicy::AllowOnce && card_allows_once(card, &policy.flags);
        Self {
            watch_policy: if allow_once {
                WatchPolicy::AllowOnce.as_str()
            } else {
                WatchPolicy::DenyOnly.as_str()
            },
            policy_hash: hex(&extension.hash),
            action_known: policy.action_known,
            flags: policy.flags.clone(),
            second_tap: second_tap(production_of(card), &policy.flags),
            warnings: warnings(&policy.flags, policy.action_known),
        }
    }
}

/// The receipt of a run (`WatchRunReceipt`): the verified settle v2, and whether its signed
/// `answered_by` is this watch.
#[derive(Serialize)]
struct RunReceiptOut {
    #[serde(flatten)]
    settle: SettleOut,
    by_this_device: bool,
}

/// A run of the watch (`WatchRun`, ios-core-v1 section 5.13).
#[derive(Serialize)]
struct WatchRunOut {
    vault_id: String,
    qid: String,
    /// `open`, `settled`, or `expired`.
    state: &'static str,
    asker_name: String,
    expires_at: u64,
    /// Null with a `problem`.
    digest: Option<String>,
    agent: Option<String>,
    action: Option<String>,
    production: Option<bool>,
    problem: Option<&'static str>,
    /// Present only with a verified extension: then Deny, and Allow Once under
    /// `allow_once`. Without it: Open on iPhone only.
    policy: Option<PolicyOut>,
    /// From a verified settle v2 only.
    receipt: Option<RunReceiptOut>,
    /// The display card, of `watch_run_open` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<CardOut>,
}

impl WatchRunOut {
    fn problem(
        vault_id: &str,
        record: &Record,
        at: u64,
        problem: &'static str,
        asker_name: String,
    ) -> Self {
        Self {
            vault_id: vault_id.to_owned(),
            qid: record.qid.clone(),
            state: state_of(record, at),
            asker_name,
            expires_at: record.expires_at,
            digest: None,
            agent: None,
            action: None,
            production: None,
            problem: Some(problem),
            policy: None,
            receipt: None,
            card: None,
        }
    }

    /// `asker_name`: [`Keys::asking_mac_name`], from the trusted row.
    fn run(
        vault_id: &str,
        record: &Record,
        at: u64,
        card: &envelope::Card,
        asker_name: String,
        extension: Option<&Verified>,
        receipt: Option<RunReceiptOut>,
    ) -> Self {
        Self {
            vault_id: vault_id.to_owned(),
            qid: record.qid.clone(),
            state: state_of(record, at),
            asker_name,
            expires_at: record.expires_at,
            digest: Some(card.digest.clone()),
            agent: Some(envelope::shown(&card.run.agent, SHOWN_NAME)),
            action: Some(card.question.action.clone()),
            production: Some(production_of(card)),
            problem: None,
            policy: extension.map(|extension| PolicyOut::of(card, extension)),
            receipt,
            card: None,
        }
    }
}

// ---- Requests. ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoRunParams {
    #[serde(rename = "op")]
    _op: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenInput {
    #[serde(rename = "op")]
    _op: String,
    vault_id: String,
    qid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunInput {
    #[serde(rename = "op")]
    _op: String,
    vault_id: String,
    qid: String,
    digest: String,
    policy_hash: String,
    kind: String,
    #[serde(default)]
    time: Option<u64>,
    #[serde(default)]
    signature: Option<String>,
}

/// A preparation of an answer v2: the exact bytes and what they were made from. A lock,
/// a suspend, a switch, a removal, or a new membership drops it; any other change is
/// found when the answer comes.
#[derive(Clone)]
pub(super) struct PreparedRun {
    kind: WatchAnswerKind,
    digest: String,
    policy_hash: String,
    time: u64,
    retry_before: u64,
    bytes: Vec<u8>,
    member: Arc<RelayMember>,
    selected: Option<String>,
    drops: u64,
    devices: Vec<TrustedDevice>,
    started: Instant,
    /// The signature of a Deny, made once by the core and sent again on a retry.
    signature: Option<Vec<u8>>,
}

/// An open run that this watch may answer now with `kind`.
struct Answerable {
    using: Using,
    record: Record,
    card: envelope::Card,
    extension: Verified,
    own: TrustedDevice,
    kind: WatchAnswerKind,
}

impl Answerable {
    /// The exact `answer_message` of this answer at `time` (section 22.5), with the
    /// `watch_policy` and `policy_hash` of the extension that the watch verified.
    fn bytes(&self, time: u64) -> CoreResult<Vec<u8>> {
        let digest = hash_of_hex(&self.card.digest).ok_or_else(run_unavailable)?;
        Ok(answer_message(
            &self
                .using
                .keys
                .posted(&self.record, &self.card.asker.device, &digest),
            &AnswerSigned {
                by: &self.own.uuid,
                kind: self.kind,
                watch_policy: self.extension.policy.watch_policy,
                policy_hash: &self.extension.hash,
                time,
            },
        ))
    }
}

// ---- The guard (section 5.13, "Guard"). ----

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunGuards {
    version: u32,
    high_water: u64,
    entries: BTreeMap<String, RunGuard>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunGuard {
    qid: String,
    digest: String,
    policy_hash: String,
    expires_at: u64,
    /// The POSTs reserved for this `qid`, also those whose answer did not come.
    attempts: u8,
    /// The relay took one: no other POST.
    posted: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardSeal {
    v: u32,
    nonce: String,
    ciphertext: String,
}

// ---- Errors. ----

fn run_unavailable() -> CoreError {
    CoreError::new(
        "run_unavailable",
        "This run can't be answered on this watch.",
    )
}

fn run_guard_unavailable() -> CoreError {
    CoreError::new(
        "history_storage_unavailable",
        "This watch could not save its answer guard. Answer on the Mac.",
    )
}

fn stale_preparation() -> CoreError {
    CoreError::new(
        "stale_answer",
        "This answer is too old to send. Answer again.",
    )
}

fn sent_already() -> CoreError {
    CoreError::new(
        "already_answered",
        "An answer was already sent. Wait for confirmation from the Mac.",
    )
}

fn watch_answers_spent() -> CoreError {
    CoreError::new(
        "too_many_answers",
        "This watch answered this question three times. Answer on the Mac.",
    )
}

/// A relay refusal of an answer post, with the watch's words for its limit.
fn post_error(error: RelayCallError) -> CoreError {
    match call_error(error) {
        error if error.code == "too_many_answers" => watch_answers_spent(),
        error => error,
    }
}

/// The name of the guard file of `vault_id` in `request-history/`.
pub(super) fn run_guard_file(vault_id: &str) -> String {
    format!("watch-run-guards-v1-{vault_id}.json")
}

impl Core {
    pub(crate) fn watch_run_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "watch_runs_list" => {
                let _: NoRunParams = params(request)?;
                let runs = self.watch_runs_list()?;
                Ok(ok(
                    &json!({"protocol": PROTOCOL, "version": 1, "runs": runs}),
                ))
            }
            "watch_run_open" => {
                let input: OpenInput = params(request)?;
                Ok(ok(&self.watch_run_open(&input)?))
            }
            "watch_run_prepare" => {
                let input: RunInput = params(request)?;
                self.watch_run_prepare(&input)
            }
            "watch_run_answer" => {
                let input: RunInput = params(request)?;
                self.watch_run_answer(&input)
            }
            "watch_run_cancel_prepared" => {
                let _: NoRunParams = params(request)?;
                guard(&self.questions).run_prepared.clear();
                Ok(ok(&Empty {}))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    /// `watch_runs_list`: the run records of every context, newest first.
    fn watch_runs_list(&self) -> CoreResult<Vec<WatchRunOut>> {
        let selected = self.questions_refresh()?;
        if guard(&self.questions).contexts.is_empty() {
            return match selected {
                Selected::Unlocked(_) => Ok(Vec::new()),
                other => Err(other.missing()),
            };
        }
        self.questions_fetch(Duration::ZERO, false)?;
        // The cards open without the mutex.
        let copies: Vec<(String, Arc<Keys>, Vec<Record>)> = guard(&self.questions)
            .contexts
            .iter()
            .filter(|(_, context)| !context.keys.is_removed())
            .map(|(id, context)| {
                (
                    id.clone(),
                    Arc::clone(&context.keys),
                    context.records.values().cloned().collect(),
                )
            })
            .collect();
        let at = now();
        let mut runs: Vec<(u64, String, WatchRunOut)> = Vec::new();
        for (vault_id, keys, records) in copies {
            for record in &records {
                if let Some(run) = keys.watch_run(&vault_id, record, at) {
                    runs.push((record.created_at, record.qid.clone(), run));
                }
            }
        }
        runs.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
        Ok(runs.into_iter().map(|(_, _, run)| run).collect())
    }

    /// The record `qid` of the context `using`, from its records, or from the relay when
    /// it is not there yet.
    fn run_record(&self, qid: &str, using: &Using) -> CoreResult<Record> {
        if !envelope::valid_qid(qid) {
            return Err(CoreError::invalid("This question is not known."));
        }
        let record = |core: &Self| {
            guard(&core.questions)
                .contexts
                .get(&using.vault_id)
                .filter(|context| Arc::ptr_eq(&context.member, &using.member))
                .and_then(|context| context.records.get(qid).cloned())
        };
        let mut found = record(self);
        if found.is_none() {
            self.fetch_one(&using.vault_id, &using.member, Duration::ZERO, None)?;
            found = record(self);
        }
        found.ok_or_else(|| CoreError::new("expired", "This question expired."))
    }

    /// The context of a run call: the vault must hold `qid`, and the watch must not be
    /// removed.
    fn run_context(&self, vault_id: &str, qid: &str) -> CoreResult<Using> {
        let using = self.context_for(qid, Some(vault_id))?;
        if using.keys.is_removed() {
            return Err(removed());
        }
        Ok(using)
    }

    /// `watch_run_open`: one run with its display card.
    fn watch_run_open(&self, input: &OpenInput) -> CoreResult<WatchRunOut> {
        let using = self.run_context(&input.vault_id, &input.qid)?;
        let record = self.run_record(&input.qid, &using)?;
        let card = match using.keys.watch_card(&record) {
            Listed::Run(card) => card,
            Listed::Problem(problem) => return Err(unreadable(problem)),
            Listed::Other => return Err(run_unavailable()),
        };
        let extension = using
            .keys
            .run_extension(&record, &card.asker.device, &card.digest);
        let receipt = using.keys.run_receipt(&record, &card, extension.as_ref());
        let mut run = WatchRunOut::run(
            &using.vault_id,
            &record,
            now(),
            &card,
            using.keys.asking_mac_name(&record, &card),
            extension.as_ref(),
            receipt,
        );
        run.card = Some(card_out(&card));
        Ok(run)
    }

    /// The checks of `watch_run_prepare` and `watch_run_answer`: the open run, its card
    /// and check 2, a verified extension with the `digest` and `policy_hash` of the
    /// request, `approve` only under `allow_once` after check 5, and the row of this watch
    /// (kind `watch`, the relay device and the key of the membership, and an `answer_key`
    /// other than its `sign_key` for `approve`).
    fn run_answerable(&self, input: &RunInput) -> CoreResult<Answerable> {
        let kind = match input.kind.as_str() {
            "deny" => WatchAnswerKind::Deny,
            "approve" => WatchAnswerKind::Approve,
            _ => return Err(run_unavailable()),
        };
        let using = self.run_context(&input.vault_id, &input.qid)?;
        let record = self.run_record(&input.qid, &using)?;
        match state_of(&record, now()) {
            "open" => {}
            "settled" => return Err(sent_elsewhere()),
            _ => return Err(CoreError::new("expired", "This question expired.")),
        }
        let card = match using.keys.watch_card(&record) {
            Listed::Run(card) => *card,
            Listed::Problem(problem) => return Err(unreadable(problem)),
            Listed::Other => return Err(run_unavailable()),
        };
        let extension = using
            .keys
            .run_extension(&record, &card.asker.device, &card.digest)
            .ok_or_else(run_unavailable)?;
        if input.digest != card.digest || input.policy_hash != hex(&extension.hash) {
            return Err(run_unavailable());
        }
        if kind == WatchAnswerKind::Approve
            && (extension.policy.watch_policy != WatchPolicy::AllowOnce
                || !card_allows_once(&card, &extension.policy.flags))
        {
            return Err(run_unavailable());
        }
        let own = using.keys.own_row_as(self.role)?;
        if own.relay_devices.get(&using.keys.team_id) != Some(&using.keys.device_id)
            || own.sign_key != using.member.public_key()
        {
            return Err(run_unavailable());
        }
        if kind == WatchAnswerKind::Approve
            && own
                .answer_key
                .as_ref()
                .is_none_or(|answer_key| *answer_key == own.sign_key)
        {
            return Err(answer_key_changed_for(self.role));
        }
        Ok(Answerable {
            using,
            record,
            card,
            extension,
            own,
            kind,
        })
    }

    /// `watch_run_prepare`: the exact bytes of the answer at now, kept as the one
    /// preparation of this vault and `qid`.
    fn watch_run_prepare(&self, input: &RunInput) -> CoreResult<String> {
        if input.time.is_some() || input.signature.is_some() {
            return Err(CoreError::invalid(
                "A preparation takes no time and no signature.",
            ));
        }
        let answerable = self.run_answerable(input)?;
        let (guards, _) = self.run_guards(&answerable.using.vault_id)?;
        if let Some(entry) = guards.entries.get(&input.qid) {
            if entry.posted {
                return Err(sent_already());
            }
            if entry.attempts >= MAX_POSTS {
                return Err(watch_answers_spent());
            }
        }
        let time = now();
        let retry_before = (time + PREPARED_SECONDS).min(answerable.record.expires_at);
        let bytes = answerable.bytes(time)?;
        let selected = guard(&self.list).selected.clone();
        let mut state = guard(&self.questions);
        let prepared = PreparedRun {
            kind: answerable.kind,
            digest: answerable.card.digest.clone(),
            policy_hash: hex(&answerable.extension.hash),
            time,
            retry_before,
            bytes: bytes.clone(),
            member: Arc::clone(&answerable.using.member),
            selected,
            drops: state.drops,
            devices: answerable.using.keys.devices.clone(),
            started: Instant::now(),
            signature: None,
        };
        state.run_prepared.insert(
            (answerable.using.vault_id.clone(), input.qid.clone()),
            prepared,
        );
        drop(state);
        Ok(ok(&json!({
            "bytes": encode_b64u(&bytes),
            "time": time,
            "digest": answerable.card.digest,
            "policy_hash": hex(&answerable.extension.hash),
            "needs_answer_key": answerable.kind == WatchAnswerKind::Approve,
            "retry_before": retry_before,
        })))
    }

    /// The mutex of the answers of `vault_id` and `qid` in this process.
    fn sending_lock(&self, vault_id: &str, qid: &str) -> Arc<std::sync::Mutex<()>> {
        let mut locks = guard(&self.question_sending);
        locks.retain(|_, held| held.strong_count() > 0);
        let slot = locks
            .entry((vault_id.to_owned(), qid.to_owned()))
            .or_default();
        match slot.upgrade() {
            Some(lock) => lock,
            None => {
                let lock = Arc::new(std::sync::Mutex::new(()));
                *slot = Arc::downgrade(&lock);
                lock
            }
        }
    }

    /// Drop the preparation of `vault_id` and `qid`.
    fn drop_prepared(&self, vault_id: &str, qid: &str) {
        guard(&self.questions)
            .run_prepared
            .remove(&(vault_id.to_owned(), qid.to_owned()));
    }

    /// `watch_run_answer`: check the answer against its preparation, sign a Deny or check
    /// the signature of Allow Once, reserve the POST in the guard, seal answer v2, and post
    /// it. Only a verified settle v2 confirms the result.
    fn watch_run_answer(&self, input: &RunInput) -> CoreResult<String> {
        let lock = self.sending_lock(&input.vault_id, &input.qid);
        let _sending = guard(&lock);
        let time = input
            .time
            .ok_or_else(|| CoreError::invalid("The answer needs its time."))?;
        let answerable = match self.run_answerable(input) {
            Ok(answerable) => answerable,
            Err(error) => {
                if !matches!(error.code, "relay_unreachable" | "rate_limited") {
                    self.drop_prepared(&input.vault_id, &input.qid);
                }
                return Err(error);
            }
        };
        let vault_id = answerable.using.vault_id.clone();
        let key = (vault_id.clone(), input.qid.clone());
        let prepared = guard(&self.questions)
            .run_prepared
            .get(&key)
            .cloned()
            .ok_or_else(run_unavailable)?;
        if prepared.started.elapsed() >= Duration::from_secs(PREPARED_SECONDS)
            || now() >= prepared.retry_before
        {
            self.drop_prepared(&vault_id, &input.qid);
            return Err(stale_preparation());
        }
        let bytes = answerable.bytes(prepared.time)?;
        if time != prepared.time
            || answerable.kind != prepared.kind
            || input.digest != prepared.digest
            || input.policy_hash != prepared.policy_hash
            || bytes != prepared.bytes
            || !Arc::ptr_eq(&prepared.member, &answerable.using.member)
            || prepared.selected != guard(&self.list).selected
            || prepared.drops != guard(&self.questions).drops
            || prepared.devices != answerable.using.keys.devices
        {
            self.drop_prepared(&vault_id, &input.qid);
            return Err(run_unavailable());
        }
        let signature = match answerable.kind {
            WatchAnswerKind::Approve => {
                let signature = input
                    .signature
                    .as_deref()
                    .filter(|text| valid_signature(text))
                    .and_then(decode_b64u)
                    .ok_or_else(|| {
                        CoreError::invalid("Allow Once needs the signature of the answer key.")
                    })?;
                let answer_key = answerable
                    .own
                    .answer_key
                    .as_deref()
                    .ok_or_else(|| answer_key_changed_for(self.role))?;
                if !verify_signature(answer_key, &bytes, &signature) {
                    return Err(answer_key_changed_for(self.role));
                }
                signature
            }
            WatchAnswerKind::Deny => {
                if input.signature.is_some() {
                    return Err(CoreError::invalid("This answer is signed by the core."));
                }
                match prepared.signature {
                    Some(signature) => signature,
                    None => answerable.using.member.sign(&bytes)?,
                }
            }
        };
        let answer = WatchAnswerV2 {
            v: apassy::questions::watch_run::ANSWER_VERSION,
            qid: answerable.record.qid.clone(),
            asker: answerable.card.asker.device.clone(),
            by: answerable.own.uuid.clone(),
            kind: answerable.kind,
            digest: answerable.card.digest.clone(),
            watch_policy: answerable.extension.policy.watch_policy,
            policy_hash: prepared.policy_hash.clone(),
            expires_at: answerable.record.expires_at,
            time,
            signature: encode_b64u(&signature),
        };
        let plaintext = answer.to_plaintext().map_err(|_| run_unavailable())?;
        let (key_id, question_key) = answerable
            .using
            .keys
            .key
            .as_ref()
            .ok_or_else(|| unreadable(CONNECT_AGAIN))?;
        if *key_id != answerable.record.key_id {
            return Err(unreadable(CONNECT_AGAIN));
        }
        {
            // The context, the preparation, and the guard, together: a lock or a new
            // preparation in between sends nothing.
            let mut state = guard(&self.questions);
            let live = state
                .contexts
                .get(&vault_id)
                .filter(|context| Arc::ptr_eq(&context.member, &answerable.using.member))
                .is_some_and(|context| {
                    context.keys.devices == answerable.using.keys.devices
                        && !context.keys.is_removed()
                });
            let Some(held) = state.run_prepared.get_mut(&key).filter(|held| {
                held.time == prepared.time
                    && held.kind == prepared.kind
                    && held.bytes == prepared.bytes
            }) else {
                return Err(run_unavailable());
            };
            if !live {
                return Err(run_unavailable());
            }
            held.signature = (answerable.kind == WatchAnswerKind::Deny).then(|| signature.clone());
            let (mut guards, guard_key) = self.run_guards(&vault_id)?;
            let at = now();
            guards
                .entries
                .retain(|_, entry| entry.expires_at.saturating_add(GUARD_KEEP_SECONDS) > at);
            if guards.entries.len() >= MAX_GUARDS && !guards.entries.contains_key(&input.qid) {
                return Err(run_guard_unavailable());
            }
            let entry = guards
                .entries
                .entry(input.qid.clone())
                .or_insert_with(|| RunGuard {
                    qid: input.qid.clone(),
                    digest: prepared.digest.clone(),
                    policy_hash: prepared.policy_hash.clone(),
                    expires_at: answerable.record.expires_at,
                    attempts: 0,
                    posted: false,
                });
            if entry.digest != prepared.digest || entry.policy_hash != prepared.policy_hash {
                return Err(run_unavailable());
            }
            if entry.posted {
                return Err(sent_already());
            }
            if entry.attempts >= MAX_POSTS {
                return Err(watch_answers_spent());
            }
            entry.attempts += 1;
            guards.high_water = at;
            self.save_run_guards(&vault_id, &guards, guard_key.as_slice())?;
        }
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| CoreError::io())?;
        let aad = envelope::answer_aad(
            &answerable.using.keys.team_id,
            &answerable.record.qid,
            key_id,
            answerable.using.keys.device_id,
        );
        let sealed = envelope::seal(question_key, &nonce, &aad, &plaintext)
            .ok_or_else(|| CoreError::internal("The answer cannot be sealed."))?;
        let body = json!({
            "v": 1,
            "key_id": key_id,
            "nonce": encode_b64u(&nonce),
            "ciphertext": encode_b64u(&sealed),
        });
        let path = format!("/v1/questions/{}/answers", answerable.record.qid);
        match answerable.using.member.call_answer_once(&path, &body) {
            Ok(_) => {}
            Err(error) => {
                let error = post_error(error);
                // A refusal that ends the question ends the preparation; a network error
                // keeps it for a retry before `retry_before`.
                if matches!(
                    error.code,
                    "already_answered" | "expired" | "not_routed" | "too_many_answers"
                ) {
                    self.drop_prepared(&vault_id, &input.qid);
                }
                return Err(error);
            }
        }
        // A POST that the relay took is single use: no other POST for this `qid`.
        let state = guard(&self.questions);
        let marked = self
            .run_guards(&vault_id)
            .and_then(|(mut guards, guard_key)| {
                if let Some(entry) = guards.entries.get_mut(&input.qid) {
                    entry.posted = true;
                }
                self.save_run_guards(&vault_id, &guards, guard_key.as_slice())
            });
        drop(state);
        self.drop_prepared(&vault_id, &input.qid);
        // The relay took the answer: it is sent, also when the guard could not mark it. The
        // reserved attempts still bound the POSTs of this `qid`; an error here would tell the
        // owner that nothing arrived.
        let _ = marked;
        Ok(ok(&json!({"sent": true, "receipt": null})))
    }

    // ---- The guard file. ----

    /// The guard file of `vault_id`, in the guard storage of the watch.
    fn run_guard_path(&self, vault_id: &str) -> CoreResult<(std::path::PathBuf, String)> {
        if !self.request_guard_storage_ready || !super::super::config::valid_id(vault_id) {
            return Err(run_guard_unavailable());
        }
        let name = run_guard_file(vault_id);
        let directory = self.paths.data_dir.join("request-history");
        let metadata =
            std::fs::symlink_metadata(&directory).map_err(|_| run_guard_unavailable())?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(run_guard_unavailable());
        }
        Ok((directory.join(&name), name))
    }

    fn run_guards(&self, vault_id: &str) -> CoreResult<(RunGuards, Zeroizing<[u8; 32]>)> {
        let (path, _) = self.run_guard_path(vault_id)?;
        let exists = match std::fs::symlink_metadata(&path) {
            Ok(metadata)
                if metadata.is_file()
                    && !metadata.file_type().is_symlink()
                    && metadata.len() <= MAX_GUARD_FILE_BYTES =>
            {
                true
            }
            Ok(_) => return Err(run_guard_unavailable()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(run_guard_unavailable()),
        };
        let key = self
            .history_key_provider
            .as_deref()
            .ok_or_else(run_guard_unavailable)?
            .key(vault_id, !exists)
            .map_err(|_| run_guard_unavailable())?;
        if !exists {
            return Ok((
                RunGuards {
                    version: 1,
                    ..RunGuards::default()
                },
                key,
            ));
        }
        let bytes = std::fs::read(path).map_err(|_| run_guard_unavailable())?;
        let sealed: GuardSeal =
            serde_json::from_slice(&bytes).map_err(|_| run_guard_unavailable())?;
        if sealed.v != 1 {
            return Err(run_guard_unavailable());
        }
        let aad = format!("{GUARD_AAD}{vault_id}");
        let plaintext = Zeroizing::new(
            envelope::open(
                key.as_slice(),
                &decode_b64u(&sealed.nonce).ok_or_else(run_guard_unavailable)?,
                aad.as_bytes(),
                &decode_b64u(&sealed.ciphertext).ok_or_else(run_guard_unavailable)?,
            )
            .ok_or_else(run_guard_unavailable)?,
        );
        let guards: RunGuards =
            serde_json::from_slice(&plaintext).map_err(|_| run_guard_unavailable())?;
        if guards.version != 1
            || guards.entries.len() > MAX_GUARDS
            || guards.high_water > now()
            || guards
                .entries
                .iter()
                .any(|(qid, entry)| *qid != entry.qid || entry.attempts > MAX_POSTS)
        {
            return Err(run_guard_unavailable());
        }
        Ok((guards, key))
    }

    fn save_run_guards(&self, vault_id: &str, guards: &RunGuards, key: &[u8]) -> CoreResult<()> {
        let (path, name) = self.run_guard_path(vault_id)?;
        let plaintext =
            Zeroizing::new(serde_json::to_vec(guards).map_err(|_| run_guard_unavailable())?);
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| run_guard_unavailable())?;
        let aad = format!("{GUARD_AAD}{vault_id}");
        let ciphertext = envelope::seal(key, &nonce, aad.as_bytes(), &plaintext)
            .ok_or_else(run_guard_unavailable)?;
        let bytes = serde_json::to_vec(&GuardSeal {
            v: 1,
            nonce: encode_b64u(&nonce),
            ciphertext: encode_b64u(&ciphertext),
        })
        .map_err(|_| run_guard_unavailable())?;
        write_private(
            path.parent().ok_or_else(run_guard_unavailable)?,
            &name,
            &bytes,
        )
        .map_err(|_| run_guard_unavailable())
    }
}

/// A run that another device answered.
fn sent_elsewhere() -> CoreError {
    CoreError::new("already_answered", "Already answered on another device.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use apassy::questions::watch_run::{DeviceKind, SettleOutcome, SettleSigned};
    use ring::digest::{SHA256, digest};

    const TEAM: &str = "t_7k2m5q4x3c";
    const QID: &str = "oKGio6SlpqeoqaqrrK2urw";
    const ASKER: &str = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d";
    const WATCH: &str = "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d";
    const PHONE: &str = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    const EXPIRES_AT: u64 = 1_790_000_300;
    const DIGEST_A: &str = "0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274";
    const DIGEST_B: &str = "f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d";

    fn sha(bytes: &[u8]) -> String {
        hex(digest(&SHA256, bytes).as_ref())
    }

    /// The keys of a context of the contract team with the question key of the vectors,
    /// and the asking Mac of the vectors as a row of `kind` with device `relay`.
    fn keys(kind: TrustedDeviceKind, relay: Option<u64>, sign_key: Vec<u8>) -> Keys {
        let key = apassy::vault::QuestionKey::from_bytes(std::array::from_fn(|at| at as u8));
        Keys {
            vault_identity: "vault".into(),
            team_id: TEAM.into(),
            device_id: 3,
            key: Some((key.key_id(), Zeroizing::new(key.bytes().to_vec()))),
            devices: vec![TrustedDevice {
                uuid: ASKER.into(),
                name: "Synthetic Mac".into(),
                kind,
                relay_devices: relay.map(|id| (TEAM.to_owned(), id)).into_iter().collect(),
                sign_key,
                answer_key: None,
                created_at: 1,
                updated_at: 1,
                updated_by: "synthetic".into(),
            }],
            own: None,
            removed: false,
            node_origin: None,
            node_words: None,
            questions_only: true,
        }
    }

    /// The record of `plaintext`, sealed as a card with the question key of the vectors.
    fn record(plaintext: &[u8], expires_at: u64) -> Record {
        let key = apassy::vault::QuestionKey::from_bytes(std::array::from_fn(|at| at as u8));
        let sealed = apassy::questions::envelope::Sealed::new(
            &key,
            &envelope::card_aad(TEAM, QID, &key.key_id(), "member", expires_at),
            plaintext,
        )
        .unwrap();
        Record {
            qid: QID.into(),
            seq: 1,
            to: "member".into(),
            from_device_id: 1,
            from_device_name: "Synthetic Mac".into(),
            key_id: sealed.key_id,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext,
            created_at: expires_at - 300,
            expires_at,
            state: "open".into(),
            settled_at: None,
            settle: None,
            card_ext: None,
            answered: None,
        }
    }

    #[test]
    fn the_core_binds_the_record_into_the_section_20_7_bytes() {
        let keys = keys(TrustedDeviceKind::Mac, Some(1), vec![4; 65]);
        let record = record(b"{}", EXPIRES_AT);
        assert_eq!(record.key_id, "630dcd2966c43366");
        let digest_a = hash_of_hex(DIGEST_A).unwrap();
        let digest_b = hash_of_hex(DIGEST_B).unwrap();
        let posted_a = keys.posted(&record, ASKER, &digest_a);
        let posted_b = keys.posted(&record, ASKER, &digest_b);
        let policy_a = RunPolicy {
            watch_policy: WatchPolicy::AllowOnce,
            action_known: false,
            flags: vec!["secret_output".to_owned()],
        };
        let policy_b = RunPolicy {
            watch_policy: WatchPolicy::DenyOnly,
            action_known: true,
            flags: Vec::new(),
        };
        assert_eq!(
            sha(&ext_aad(
                TEAM,
                &record.qid,
                &record.key_id,
                &record.to,
                record.expires_at
            )),
            "e1635986c4d7471f051cf00ff36f011bf53b13d3d12a42f736c1c5134988e664"
        );
        let hash_a = policy_hash(&policy_message(&posted_a, &policy_a));
        let hash_b = policy_hash(&policy_message(&posted_b, &policy_b));
        assert_eq!(
            hex(&hash_a),
            "af451031685fa0d415d07db94c036548c926a9be99655db6b6a1dc102d54bbad"
        );
        assert_eq!(
            hex(&hash_b),
            "aa34b4ca0303523a1429e816c0e02f92687171d2cfb2e7b3bb067464664208bf"
        );
        let answer = |posted: &PostedQuestion<'_>, kind, policy: &RunPolicy, hash| {
            answer_message(
                posted,
                &AnswerSigned {
                    by: WATCH,
                    kind,
                    watch_policy: policy.watch_policy,
                    policy_hash: hash,
                    time: 1_790_000_030,
                },
            )
        };
        assert_eq!(
            sha(&answer(
                &posted_a,
                WatchAnswerKind::Approve,
                &policy_a,
                &hash_a
            )),
            "854f412b8d9ef95cef91130b6a760e6953049c7c0c6b9b2c3f4a6a888b84e3c1"
        );
        assert_eq!(
            sha(&answer(
                &posted_b,
                WatchAnswerKind::Deny,
                &policy_b,
                &hash_b
            )),
            "240f29fff2217e60158450757a74bffff8c45ca400b90e2c3d2ea79d95568d55"
        );
        let settle = |posted: &PostedQuestion<'_>, signed: SettleSigned<'_>| {
            sha(&settle_message(posted, &signed))
        };
        assert_eq!(
            settle(
                &posted_a,
                SettleSigned {
                    policy_hash: Some(&hash_a),
                    outcome: SettleOutcome::Approved,
                    answered_by: Some(WATCH),
                    device_name: Some("Test Watch"),
                    device_kind: Some(DeviceKind::Watch),
                    kind: Some("approve"),
                    at: 1_790_000_031,
                    replaced_by: None,
                }
            ),
            "fe6d6a54a642ce67fa5d072f6f9b662b58a8ecdba5ad0d080521685e45c70fdb"
        );
        assert_eq!(
            settle(
                &posted_b,
                SettleSigned {
                    policy_hash: Some(&hash_b),
                    outcome: SettleOutcome::TimedOut,
                    answered_by: None,
                    device_name: None,
                    device_kind: None,
                    kind: None,
                    at: 1_790_000_300,
                    replaced_by: None,
                }
            ),
            "860640a144afae00f4207877bde3fc49ab93238b68cb380c35f3ac4f8d1e92dd"
        );
        assert_eq!(
            settle(
                &posted_b,
                SettleSigned {
                    policy_hash: None,
                    outcome: SettleOutcome::Denied,
                    answered_by: Some(PHONE),
                    device_name: Some("Test iPhone"),
                    device_kind: Some(DeviceKind::Iphone),
                    kind: Some("deny"),
                    at: 1_790_000_031,
                    replaced_by: None,
                }
            ),
            "78a25b06eafbd653908d581bc6c592576422f7ae81f50d349f5d42111e432f8e"
        );
    }

    #[test]
    fn every_flag_has_its_warning_and_its_tap() {
        let serious = SECOND_TAP_FLAGS;
        let warning_only = [
            "db_host_from_command",
            "ask_owner",
            "rule_pack_error",
            "hook_unverified",
            "hook_ambiguous",
            "injection_phrase",
        ];
        for flag in serious {
            assert!(known_warning(flag).is_some(), "{flag}");
            assert!(second_tap(false, &[flag.to_owned()]), "{flag}");
        }
        for flag in warning_only.into_iter().chain(DENY_ONLY_FLAGS) {
            assert!(known_warning(flag).is_some(), "{flag}");
            assert!(!second_tap(false, &[flag.to_owned()]), "{flag}");
        }
        // The 18 names of this version.
        assert_eq!(
            serious.len() + warning_only.len() + DENY_ONLY_FLAGS.len(),
            18
        );
        assert!(second_tap(true, &[]));
        assert!(!second_tap(false, &[]));
        assert!(second_tap(false, &["zz_later_flag".to_owned()]));
        assert_eq!(
            warnings(&["zz_later_flag".to_owned()], true),
            vec!["Another warning: zz_later_flag".to_owned()]
        );
        assert_eq!(
            warnings(&["foreign_host".to_owned()], false),
            vec![
                "The secret would go to an unknown host.".to_owned(),
                "Apassy can't tell what this command does.".to_owned()
            ]
        );
        assert_eq!(
            known_warning("hook_channel"),
            Some("The command touches the agent's prompt hook.")
        );
    }

    #[test]
    fn check_5_reads_an_allow_once_policy_against_the_card() {
        let card = envelope::parse_card(envelope::tests::CARD.as_bytes(), QID).unwrap();
        // The card of section 7.1: an unconfirmed item and `correct_environment`.
        assert!(!card_allows_once(&card, &[]));
        let mut open = card.clone();
        open.question
            .items
            .iter_mut()
            .for_each(|item| item.unconfirmed = false);
        open.question
            .valid_answers
            .retain(|answer| answer != "correct_environment");
        assert!(card_allows_once(&open, &[]));
        assert!(card_allows_once(&open, &["secret_output".to_owned()]));
        assert!(!card_allows_once(&open, &["irreversible".to_owned()]));
        let mut delete = open.clone();
        delete.question.action = "delete".into();
        assert!(!card_allows_once(&delete, &[]));
        let mut no_once = open.clone();
        no_once
            .question
            .valid_answers
            .retain(|answer| answer != "once");
        assert!(!card_allows_once(&no_once, &[]));
        // A production item is production, and needs the second tap, not a refusal.
        assert!(production_of(&open));
    }

    #[test]
    fn the_watch_needs_the_exact_live_mac_row_and_skips_other_kinds() {
        let run = record(envelope::tests::CARD.as_bytes(), now() + 300);
        let mac = || vec![4; 65];
        assert!(matches!(
            keys(TrustedDeviceKind::Mac, Some(1), mac()).watch_card(&run),
            Listed::Run(_)
        ));
        // The iPhone accepts a row without a device number; the watch does not.
        for keys in [
            keys(TrustedDeviceKind::Mac, None, mac()),
            keys(TrustedDeviceKind::Mac, Some(2), mac()),
            keys(TrustedDeviceKind::Iphone, Some(1), mac()),
            keys(TrustedDeviceKind::Watch, Some(1), mac()),
        ] {
            assert!(matches!(
                keys.watch_card(&run),
                Listed::Problem(READ_FAILED)
            ));
        }
        let keys = keys(TrustedDeviceKind::Mac, Some(1), mac());
        // A typed request and a connect card are never runs of the watch.
        let typed = record(
            br#"{"protocol":"apassy-access-request","v":1}"#,
            now() + 300,
        );
        assert!(matches!(keys.watch_card(&typed), Listed::Other));
        let connect = record(br#"{"v":2,"kind":"connect"}"#, now() + 300);
        assert!(matches!(keys.watch_card(&connect), Listed::Other));
        // A card of a later version, and one that does not open.
        let later = record(br#"{"v":3}"#, now() + 300);
        assert!(matches!(keys.watch_card(&later), Listed::Problem(UPDATE)));
        let mut sealed = run.clone();
        sealed.ciphertext = encode_b64u(&[0; 64]);
        assert!(matches!(
            keys.watch_card(&sealed),
            Listed::Problem(READ_FAILED)
        ));
        let mut other_key = run.clone();
        other_key.key_id = "0123456789abcdef".into();
        assert!(matches!(
            keys.watch_card(&other_key),
            Listed::Problem(CONNECT_AGAIN)
        ));
        // Without an extension: a run with no policy, and no settle v2 to check.
        let Listed::Run(card) = keys.watch_card(&run) else {
            panic!("a run");
        };
        assert!(
            keys.run_extension(&run, &card.asker.device, &card.digest)
                .is_none()
        );
        let out = keys.watch_run("vault", &run, now()).unwrap();
        assert!(out.policy.is_none() && out.problem.is_none() && out.receipt.is_none());
    }
}
