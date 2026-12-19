//! The answering device (contract relay-questions-v1, section 13): open and check a card,
//! build the answer string, and seal and post a signed answer.
//!
//! The signature comes from the caller: an iPhone signs an approving answer with its Face
//! ID answer key and every other answer with its relay key; a Mac signs every answer with
//! its relay key, an approving one only after a local Touch ID for
//! [`OwnerAction::AnswerRemoteQuestion`] ([`answer_from_mac`]). The relay accepting an
//! answer does not mean that it counted: only the settle says what happened.

use super::client::{AnswerReceipt, QuestionRecord, QuestionsClient, QuestionsError};
use super::envelope::{
    AnswerBody, Card, CardError, Choice, RemoteEnvironment, Sealed, SettleBody, VERSION,
    answer_aad, answer_string, card_aad, settle_aad,
};
use super::watch_run::{
    EXTENSION_CIPHERTEXT_BYTES, ExtensionPlaintext, PostedQuestion, RunPolicy, SettleV2, ext_aad,
    hash_of_hex, hex, policy_hash, policy_message, settle_message,
};
use crate::broker::approvals::{OwnerAction, OwnerProof, PendingRun};
use crate::companion::crypto::verify_ecdsa;
use crate::companion::digest::question_digest_v2_hex;
use crate::sync::decode_b64u;
use crate::vault::answers::AnswerDuration;
use crate::vault::{QuestionKey, TrustedDevice, TrustedDeviceKind};

/// Why a card is not shown (section 7.3). Each offers no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// No key with the `key_id` of the envelope: "Sync this vault to read this question".
    NoKey,
    /// A card of another version or with other fields: "Update Apassy to read this
    /// question".
    Update,
    /// Any other failure: "This question could not be read".
    CouldNotRead,
    /// The question expired on this device's clock.
    Expired,
}

impl Unreadable {
    pub fn message(self) -> &'static str {
        match self {
            Self::NoKey => "Sync this vault to read this question.",
            Self::Update => "Update Apassy to read this question.",
            Self::CouldNotRead => "This question could not be read.",
            Self::Expired => "Expired.",
        }
    }
}

/// A card that opened and passed the checks of section 7.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedQuestion {
    pub team_id: String,
    pub record: QuestionRecord,
    pub card: Card,
    /// The run as the card names it, for the digest and the local action.
    pub run: PendingRun,
    /// The trusted device of the asking Mac.
    pub asker: TrustedDevice,
    /// The card extension of the record, when it opened and verified (relay-questions-v1
    /// sections 22.3 and 22.7): the watch policy that the asking Mac signed. `None` for
    /// a record without one, or with one that failed a check: it then reads as a record
    /// without an extension. A reader never drops an extension that it verified once.
    pub extension: Option<VerifiedExtension>,
}

/// A card extension that opened, parsed, matched the card and the record, and whose
/// signature verified with the `sign_key` of the asking Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExtension {
    pub policy: RunPolicy,
    /// The policy hash `H` of section 22.3.
    pub hash: [u8; 32],
}

/// The live `mac` row of `asker` whose device number in `team_id` is `from_device_id`
/// (sections 22.7 and 22.8 step 2).
fn asking_mac<'a>(
    devices: &'a [TrustedDevice],
    team_id: &str,
    asker: &str,
    from_device_id: u64,
) -> Option<&'a TrustedDevice> {
    devices.iter().find(|device| {
        device.uuid == asker
            && device.kind == TrustedDeviceKind::Mac
            && device.relay_devices.get(team_id) == Some(&from_device_id)
    })
}

/// The values of `record` and its card that an extension and a settle v2 bind.
fn posted_of<'a>(
    record: &'a QuestionRecord,
    team_id: &'a str,
    card: &'a Card,
    digest: &'a [u8; 32],
) -> PostedQuestion<'a> {
    PostedQuestion {
        team_id,
        qid: &record.qid,
        key_id: &record.key_id,
        to: &record.to,
        asker: &card.asker.device,
        digest,
        expires_at: record.expires_at,
    }
}

/// Open and verify the card extension of `record` (section 22.3, and the checks of
/// section 22.8 that a Mac can make): the same `key_id` as the card, 1040 bytes sealed,
/// the AAD of an extension, exactly the fields of the plaintext, the `qid`, the asker,
/// the digest, and `expires_at` of the card and the record, the asker as the live `mac`
/// row of the record's `from_device_id`, and the signature of its `sign_key` over
/// `policy_message`. `None` for any failure.
pub fn open_extension(
    record: &QuestionRecord,
    team_id: &str,
    keys: &[QuestionKey],
    card: &Card,
    devices: &[TrustedDevice],
) -> Option<VerifiedExtension> {
    let sealed = record.card_ext.as_ref()?.sealed();
    if sealed.key_id != record.key_id
        || sealed.nonce == record.nonce
        || sealed.ciphertext_len() != EXTENSION_CIPHERTEXT_BYTES
    {
        return None;
    }
    let key = key_named(keys, &sealed.key_id)?;
    let aad = ext_aad(
        team_id,
        &record.qid,
        &record.key_id,
        &record.to,
        record.expires_at,
    );
    let plaintext = sealed.open(key, &aad)?;
    let extension = ExtensionPlaintext::parse_padded(&plaintext).ok()?;
    let digest = hash_of_hex(&card.digest)?;
    let posted = posted_of(record, team_id, card, &digest);
    if !extension.matches(&posted) {
        return None;
    }
    let asker = asking_mac(devices, team_id, &card.asker.device, record.from_device_id)?;
    let policy = extension.policy();
    let message = policy_message(&posted, &policy);
    let signature = decode_b64u(&extension.signature)?;
    verify_ecdsa(&asker.sign_key, &message, &signature).then(|| VerifiedExtension {
        hash: policy_hash(&message),
        policy,
    })
}

/// The key of `keys` named `key_id`.
pub fn key_named<'a>(keys: &'a [QuestionKey], key_id: &str) -> Option<&'a QuestionKey> {
    keys.iter().find(|key| key.key_id() == key_id)
}

/// Open and check the card of `record` (section 7.3), in order: the envelope opens with
/// the key named, the JSON has exactly the fields within the limits, `v` is 1 and the
/// `qid` is the relay's, the digest v2 of the card's fields is its `digest`, the asker is a
/// live trusted device whose relay number in `team_id`, when set, is the relay's
/// `from_device_id`, and the question has not expired at `now`.
pub fn open_question(
    record: &QuestionRecord,
    team_id: &str,
    keys: &[QuestionKey],
    devices: &[TrustedDevice],
    now: u64,
) -> Result<OpenedQuestion, Unreadable> {
    let key = key_named(keys, &record.key_id).ok_or(Unreadable::NoKey)?;
    let aad = card_aad(
        team_id,
        &record.qid,
        &record.key_id,
        &record.to,
        record.expires_at,
    );
    let plaintext = record
        .card()
        .open(key, &aad)
        .ok_or(Unreadable::CouldNotRead)?;
    // A JSON object with an unknown or a missing field is a card of another version
    // (section 7.1); anything else could not be read.
    let card = Card::parse(&plaintext).map_err(|_: CardError| {
        if serde_json::from_slice::<serde_json::Value>(&plaintext)
            .is_ok_and(|value| value.is_object())
        {
            Unreadable::Update
        } else {
            Unreadable::CouldNotRead
        }
    })?;
    if !matches!(card.v, VERSION | 2) || (card.v == 2 && card.owner_prompt.is_none()) {
        return Err(Unreadable::Update);
    }
    if card.qid != record.qid {
        return Err(Unreadable::CouldNotRead);
    }
    let run = card.to_run().ok_or(Unreadable::CouldNotRead)?;
    if question_digest_v2_hex(&run) != card.digest {
        return Err(Unreadable::CouldNotRead);
    }
    let asker = devices
        .iter()
        .find(|device| device.uuid == card.asker.device)
        .filter(|device| {
            device
                .relay_devices
                .get(team_id)
                .is_none_or(|id| *id == record.from_device_id)
        })
        .cloned()
        .ok_or(Unreadable::CouldNotRead)?;
    if record.expires_at <= now {
        return Err(Unreadable::Expired);
    }
    let extension = open_extension(record, team_id, keys, &card, devices);
    Ok(OpenedQuestion {
        team_id: team_id.to_owned(),
        record: record.clone(),
        card,
        run,
        asker,
        extension,
    })
}

/// The settle of a settled question, when this device holds its key: for "Answered on
/// NAME".
pub fn open_settle(
    record: &QuestionRecord,
    team_id: &str,
    keys: &[QuestionKey],
) -> Option<SettleBody> {
    let settle = record.settle.as_ref()?.sealed();
    let key = key_named(keys, &settle.key_id)?;
    let plaintext = settle.open(key, &settle_aad(team_id, &record.qid, &settle.key_id))?;
    SettleBody::parse(&plaintext).filter(|body| body.qid == record.qid)
}

/// What a reader on another device may show of a settled question (sections 9.4 and
/// 22.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettleReading {
    /// The unsigned settle v1 of a question that this reader received without an
    /// extension: display only, as before the watch.
    Unsigned(SettleBody),
    /// A settle v2 whose signature verified against the asking Mac.
    Signed(SettleV2),
    /// "Not confirmed": no settle, one that does not open, a settle v1 of a question
    /// received with a valid extension, or a settle v2 that does not verify.
    NotConfirmed,
}

/// Read the settle of `record`, a question that this device opened as `opened`
/// (section 22.7). A settle v2 counts only when the asker is the live `mac` row of the
/// record's `from_device_id`, its signature verifies with that row's `sign_key` over the
/// rebuilt `settle_message`, and its `qid`, digest, and `expires_at` are those of the
/// card and the record. On a question received with a valid extension, its
/// `policy_hash` must be the hash of that extension, and a settle v1 is not confirmed;
/// on one without, the hash is not checked (`null` or not), and a settle v1 reads as
/// before.
pub fn read_settle(
    opened: &OpenedQuestion,
    record: &QuestionRecord,
    keys: &[QuestionKey],
    devices: &[TrustedDevice],
) -> SettleReading {
    let Some(sealed) = record
        .settle
        .as_ref()
        .map(super::client::WireSealed::sealed)
    else {
        return SettleReading::NotConfirmed;
    };
    if record.qid != opened.record.qid
        || sealed.key_id != record.key_id
        || sealed.ciphertext_len() > super::watch_run::MAX_SETTLE_BYTES + 16
    {
        return SettleReading::NotConfirmed;
    }
    let Some(plaintext) = key_named(keys, &sealed.key_id).and_then(|key| {
        sealed.open(
            key,
            &settle_aad(&opened.team_id, &record.qid, &sealed.key_id),
        )
    }) else {
        return SettleReading::NotConfirmed;
    };
    if let Ok(settle) = SettleV2::parse(&plaintext) {
        return if signed_settle_verifies(opened, record, devices, &settle) {
            SettleReading::Signed(settle)
        } else {
            SettleReading::NotConfirmed
        };
    }
    match SettleBody::parse(&plaintext) {
        // A reader never downgrades a question that it received with an extension.
        Some(body) if body.qid == record.qid && opened.extension.is_none() => {
            SettleReading::Unsigned(body)
        }
        _ => SettleReading::NotConfirmed,
    }
}

fn signed_settle_verifies(
    opened: &OpenedQuestion,
    record: &QuestionRecord,
    devices: &[TrustedDevice],
    settle: &SettleV2,
) -> bool {
    let card = &opened.card;
    let Some(digest) = hash_of_hex(&card.digest) else {
        return false;
    };
    if settle.qid != record.qid
        || settle.asker != card.asker.device
        || settle.digest != card.digest
        || settle.expires_at != record.expires_at
        || record.expires_at != opened.record.expires_at
    {
        return false;
    }
    // With a verified extension the hash must be its hash; without one it is not
    // checked (a relay downgraded after the post lists the record without it).
    if let Some(extension) = &opened.extension
        && settle.policy_hash.as_deref() != Some(hex(&extension.hash).as_str())
    {
        return false;
    }
    let hash = match settle.policy_hash.as_deref().map(hash_of_hex) {
        None => None,
        Some(Some(hash)) => Some(hash),
        Some(None) => return false,
    };
    let Some(asker) = asking_mac(
        devices,
        &opened.team_id,
        &card.asker.device,
        record.from_device_id,
    ) else {
        return false;
    };
    let Some(signature) = decode_b64u(&settle.signature) else {
        return false;
    };
    let posted = posted_of(record, &opened.team_id, card, &digest);
    let message = settle_message(&posted, &settle.signed(hash.as_ref()));
    verify_ecdsa(&asker.sign_key, &message, &signature)
}

/// Why an answer was not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerError {
    /// The question does not offer this answer, or its fields do not match the question.
    NotOffered,
    /// The answer string cannot be built (a control character).
    Unbuildable,
    /// An approving answer of a Mac needs a fresh owner check for exactly this answer.
    NeedsOwnerCheck,
    /// The signature could not be made.
    Sign,
    /// `409 question_settled`: "Already answered".
    AlreadyAnswered,
    /// `409 question_expired`: "Expired".
    Expired,
    /// `403 not_routed`: "This device cannot answer this question".
    NotRouted,
    /// `403 too_many_answers`: the relay counts the answers of a device and of a
    /// question, and the bytes of the team.
    TooManyAnswers,
    /// The question is not in the list of this Mac any more, or the questions through
    /// the relay are off or locked.
    Gone,
    /// An access answer cannot safely be submitted again from this device.
    AccessLocalReview,
    /// Another failure of the relay call.
    Relay(QuestionsError),
}

impl AnswerError {
    pub fn message(&self) -> String {
        match self {
            Self::NotOffered => "This question does not offer this answer.".to_owned(),
            Self::Unbuildable => "Apassy cannot send this answer from another device.".to_owned(),
            Self::NeedsOwnerCheck => {
                concat!("Confirm with ", crate::touch_id!(), " to send this answer.").to_owned()
            }
            Self::Sign => "Apassy could not sign the answer.".to_owned(),
            Self::AlreadyAnswered => "Already answered.".to_owned(),
            Self::Expired => "Expired.".to_owned(),
            Self::NotRouted => "This device cannot answer this question.".to_owned(),
            Self::TooManyAnswers => "The relay refused the answer: too many answers.".to_owned(),
            Self::Gone => concat!(
                "This question no longer waits on this ",
                crate::computer!(),
                "."
            )
            .to_owned(),
            Self::AccessLocalReview => "Not confirmed. Check on the requesting Mac.".to_owned(),
            Self::Relay(QuestionsError::Unreachable) => {
                "The relay did not answer. Try again.".to_owned()
            }
            Self::Relay(QuestionsError::Closed) => {
                "The vault locked. The answer was not sent.".to_owned()
            }
            Self::Relay(error) => format!("The relay did not take the answer: {error:?}."),
        }
    }
}

/// An answer that waits for its signature: the choice, the time, and the signed text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAnswer {
    pub qid: String,
    pub by: String,
    pub choice: Choice,
    pub digest: String,
    pub time: u64,
    /// The answer string to sign (section 9.3).
    pub text: String,
}

/// Prepare `choice` by the device `by` at `time` (the clock before the Face ID or Touch ID
/// prompt): it must be offered by the question (`deny` always is).
pub fn prepare_answer(
    opened: &OpenedQuestion,
    by: &str,
    choice: Choice,
    time: u64,
) -> Result<PreparedAnswer, AnswerError> {
    if !choice.valid_for(&opened.run.question) {
        return Err(AnswerError::NotOffered);
    }
    let text = answer_string(
        by,
        &opened.team_id,
        &opened.record.qid,
        &choice,
        &opened.card.digest,
        time,
    )
    .ok_or(AnswerError::Unbuildable)?;
    Ok(PreparedAnswer {
        qid: opened.record.qid.clone(),
        by: by.to_owned(),
        choice,
        digest: opened.card.digest.clone(),
        time,
        text,
    })
}

/// Seal the answer with its DER `signature` for the relay device number `device_id` of
/// this device (the relay stamps it, and the asker opens with it).
pub fn seal_answer(
    prepared: &PreparedAnswer,
    signature: &[u8],
    key: &QuestionKey,
    team_id: &str,
    device_id: u64,
) -> Option<Sealed> {
    let body = AnswerBody::new(
        &prepared.qid,
        &prepared.by,
        &prepared.choice,
        &prepared.digest,
        prepared.time,
        signature,
    );
    let plaintext = body.to_plaintext()?;
    Sealed::new(
        key,
        &answer_aad(team_id, &prepared.qid, &key.key_id(), device_id),
        &plaintext,
    )
}

/// Seal and post the answer with its signature. `409` and `403 not_routed` are the
/// answers of section 13 step 4.
pub fn send_answer(
    client: &QuestionsClient,
    opened: &OpenedQuestion,
    prepared: &PreparedAnswer,
    signature: &[u8],
    keys: &[QuestionKey],
) -> Result<AnswerReceipt, AnswerError> {
    let key = key_named(keys, &opened.record.key_id).ok_or(AnswerError::Unbuildable)?;
    let device_id = client.device_id().ok_or(AnswerError::Unbuildable)?;
    let sealed = seal_answer(prepared, signature, key, &opened.team_id, device_id)
        .ok_or(AnswerError::Unbuildable)?;
    client
        .post_answer(&opened.record.qid, &sealed)
        .map_err(|error| match (&error, error.code()) {
            (_, Some("question_settled")) => AnswerError::AlreadyAnswered,
            (_, Some("question_expired")) => AnswerError::Expired,
            (_, Some("not_routed")) => AnswerError::NotRouted,
            (_, Some("too_many_answers")) => AnswerError::TooManyAnswers,
            _ => AnswerError::Relay(error),
        })
}

/// The action of the local answer that matches `choice` on the asking Mac, for the
/// Touch ID reason of a Mac. `None` for an answer that needs no owner check.
pub fn local_action(run: &PendingRun, choice: &Choice) -> Option<OwnerAction> {
    let project = || run.question.project.clone();
    match choice {
        Choice::Approve => Some(OwnerAction::ApproveRun(run.clone())),
        Choice::ApproveAsDevelopment | Choice::ApproveAsProduction => {
            Some(OwnerAction::ClassifyRemoteRun {
                run: run.clone(),
                environment: if matches!(choice, Choice::ApproveAsDevelopment) {
                    crate::vault::Environment::Development
                } else {
                    crate::vault::Environment::Production
                },
            })
        }
        Choice::ApproveOnce => Some(OwnerAction::ApproveRun(run.clone())),
        Choice::ApproveInProject { action, .. } => Some(OwnerAction::ApproveInProject {
            duration: AnswerDuration::Always,
            run: run.clone(),
            project: project()?,
            action: *action,
        }),
        Choice::AllowProduction { action, .. } => Some(OwnerAction::AllowProduction {
            duration: AnswerDuration::Always,
            run: run.clone(),
            project: project()?,
            action: *action,
        }),
        Choice::CorrectEnvironment {
            item_id,
            environment: RemoteEnvironment::Development,
        } => Some(OwnerAction::ChangeItemRules { item_id: *item_id }),
        _ => None,
    }
}

/// The owner action that a Mac confirms with Touch ID before it signs an approving
/// answer to `opened` (section 5.3). `None` for an answer that needs no check.
pub fn remote_owner_action(opened: &OpenedQuestion, choice: &Choice) -> Option<OwnerAction> {
    Some(OwnerAction::AnswerRemoteQuestion {
        qid: opened.record.qid.clone(),
        asker: opened.card.asker.name.clone(),
        answer: Box::new(local_action(&opened.run, choice)?),
    })
}

/// Answer `opened` from this Mac (`by`, its trusted device UUID): an approving answer
/// needs `proof` for [`remote_owner_action`] in the vault session `epoch`; every answer is
/// signed with the relay key of `client` (the `sign_key` of this Mac).
#[allow(clippy::too_many_arguments)]
pub fn answer_from_mac(
    client: &QuestionsClient,
    opened: &OpenedQuestion,
    by: &str,
    choice: Choice,
    time: u64,
    keys: &[QuestionKey],
    proof: Option<OwnerProof>,
    epoch: &[u8; 32],
) -> Result<AnswerReceipt, AnswerError> {
    let prepared = prepare_answer(opened, by, choice, time)?;
    if prepared.choice.needs_owner_check() {
        let expected =
            remote_owner_action(opened, &prepared.choice).ok_or(AnswerError::NotOffered)?;
        let proof = proof.ok_or(AnswerError::NeedsOwnerCheck)?;
        proof
            .check(&expected, epoch)
            .map_err(|_| AnswerError::NeedsOwnerCheck)?;
    }
    let signature = client
        .sign(prepared.text.as_bytes())
        .map_err(|_| AnswerError::Sign)?;
    send_answer(client, opened, &prepared, &signature, keys)
}
