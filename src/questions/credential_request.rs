//! ADR 0049's inner protocol: a credential request of an agent on the relay questions
//! carrier (contract `docs/contracts/relay-credential-request-v1.md`).
//!
//! The asking Mac posts a signed card for an open credential request: who asks, what,
//! why, where to get it, and the fields to fill. It has no value. An iPhone or another
//! Mac of the vault answers with every value inside the sealed, signed answer; the asking
//! Mac checks the sender, the signature, and the digests, and saves the values as a local
//! paste would. A signed settle says how the request ended.
//!
//! Signatures cover exact bytes, never reserialized JSON. Every object rejects unknown,
//! duplicate, and missing fields. No function here saves, grants, or logs a value; the
//! values of an answer are erased on drop and redacted in Debug.

use std::fmt;

use ring::digest::{Context as DigestContext, SHA256};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::agent::wire::{RequestFieldKind, RequestFieldSpec};
use crate::companion::crypto::verify_ecdsa;
use crate::sync::{decode_b64u, encode_b64u};
use crate::vault::request_fields::{
    MAX_FIELD_LABEL_BYTES, MAX_REQUEST_FIELDS, RequestField, normalize_fields,
};

/// The `protocol` of every part.
pub const PROTOCOL: &str = "apassy-credential-request";
/// A card lives this long: within the relay's 600 seconds, with room for clock skew.
pub const LIFETIME: u64 = 540;
pub const MAX_TIME: u64 = (1 << 53) - 1;
/// The longest value of one field in an answer, in bytes.
pub const MAX_VALUE_BYTES: usize = 4096;
/// Original data/metadata budget including a maximum classical signature.
const MAX_LEGACY_ANSWER_BYTES: usize = 8192;
/// PQ proof overhead requires the next existing power-of-two privacy bucket.
pub const MAX_ANSWER_BYTES: usize = 16384;
const MAX_CARD_BODY: usize = 10_000;
const MAX_CARD_WRAPPER: usize = 14_000;
const MAX_SETTLE_BODY: usize = 512;
const MAX_SETTLE_WRAPPER: usize = 1024;
/// A DER ECDSA P-256 signature has at most 72 bytes.
const MAX_SIGNATURE: usize = 72;

fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// The answer of the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    /// The values of every field.
    Save,
    /// No credential: the agent gets `dismissed`.
    Dismiss,
}

impl Choice {
    pub fn text(self) -> &'static str {
        match self {
            Self::Save => "save",
            Self::Dismiss => "dismiss",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Saved,
    Dismissed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Mac,
    Iphone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asker {
    pub device: String,
    pub relay_device_id: u64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub id: String,
    pub name: String,
}

/// One field to fill, as the card names it. No value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardField {
    pub name: String,
    #[serde(deserialize_with = "required")]
    pub env_name: Option<String>,
    pub secret: bool,
    pub kind: RequestFieldKind,
}

impl CardField {
    pub fn of(field: &RequestField) -> Self {
        Self {
            name: field.name.clone(),
            env_name: field.env_name.clone(),
            secret: field.secret,
            kind: field.kind,
        }
    }

    fn spec(&self) -> RequestFieldSpec {
        RequestFieldSpec {
            name: self.name.clone(),
            env_name: self.env_name.clone(),
            secret: self.secret,
            kind: Some(self.kind),
        }
    }
}

/// The decoded body of a card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub vault_id: String,
    pub team_id: String,
    pub qid: String,
    pub key_id: String,
    pub to: String,
    pub request_id: String,
    pub asker: Asker,
    pub vault_name: String,
    pub agent: Agent,
    /// The name of the credential, and of the item that a save makes.
    pub name: String,
    pub purpose: String,
    /// Plain text of the agent: never a link.
    pub where_to_get: String,
    #[serde(deserialize_with = "required")]
    pub where_domain: Option<String>,
    /// The project label; empty when the request has none.
    pub project: String,
    pub fields: Vec<CardField>,
    pub created_at: u64,
    pub expires_at: u64,
}

/// The signed wrapper of a card or a settle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBody {
    pub protocol: String,
    pub v: u32,
    pub part: String,
    pub body: String,
    pub digest: String,
    pub signature: String,
}

/// Secret text in an answer: erased on drop, redacted in Debug.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([redacted])")
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// The value of one field of an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerValue {
    pub name: String,
    pub value: SecretText,
}

/// The decrypted answer of a device. Debug shows no value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub protocol: String,
    pub v: u32,
    pub part: String,
    pub qid: String,
    pub request_id: String,
    pub asker: String,
    pub by: String,
    pub kind: Choice,
    pub digest: String,
    pub item_name: String,
    pub values: Vec<AnswerValue>,
    pub values_digest: String,
    pub expires_at: u64,
    pub time: u64,
    pub signature: String,
}

/// The decoded body of a settle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub vault_id: String,
    pub team_id: String,
    pub qid: String,
    pub request_id: String,
    pub asker: String,
    pub digest: String,
    pub outcome: Outcome,
    pub answered_by: String,
    pub device_name: String,
    pub device_kind: DeviceKind,
    pub at: u64,
    pub expires_at: u64,
}

/// An immutable, verified card. Keep `body` for retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCard {
    pub card: Card,
    pub body: Vec<u8>,
    pub digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Bounds,
    /// A secret value under the floor of a run (`MIN_SECRET_BYTES`).
    Short,
    Identity,
    Signature,
    Expired,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(text: &str) -> Result<[u8; 32], Error> {
    if !super::access_request::is_hex(text, 64) {
        return Err(Error::Malformed);
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .map_err(|_| Error::Malformed)?;
    }
    Ok(out)
}

fn positive(text: &str) -> bool {
    super::envelope::parse_decimal(text).is_some_and(|n| n > 0)
}

fn canonical_b64(text: &str) -> Option<Vec<u8>> {
    let bytes = decode_b64u(text)?;
    (encode_b64u(&bytes) == text).then_some(bytes)
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let n = u32::try_from(bytes.len()).map_err(|_| Error::Bounds)?;
    out.extend(n.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut context = DigestContext::new(&SHA256);
    context.update(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

fn tags(part: &str) -> Result<(&'static [u8], &'static [u8]), Error> {
    match part {
        "card" => Ok((
            b"apassy-credential-request-card-v1\0".as_slice(),
            b"apassy-credential-request-card-sign-v1\0".as_slice(),
        )),
        "settle" => Ok((
            b"apassy-credential-request-settle-v1\0".as_slice(),
            b"apassy-credential-request-settle-sign-v1\0".as_slice(),
        )),
        _ => Err(Error::Malformed),
    }
}

/// `H(tag || F(body))` of a card or a settle body.
pub fn body_digest(part: &str, body: &[u8]) -> Result<[u8; 32], Error> {
    let mut bytes = tags(part)?.0.to_vec();
    field(&mut bytes, body)?;
    Ok(sha256(&bytes))
}

/// The bytes that the asking Mac signs for a card or a settle body.
pub fn body_signature_message(part: &str, body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = tags(part)?.1.to_vec();
    out.extend(body_digest(part, body)?);
    Ok(out)
}

fn caps(part: &str) -> (usize, usize) {
    if part == "card" {
        (MAX_CARD_BODY, MAX_CARD_WRAPPER)
    } else {
        (MAX_SETTLE_BODY, MAX_SETTLE_WRAPPER)
    }
}

impl SignedBody {
    pub fn new(part: &str, body: &[u8], signature: &[u8]) -> Result<Self, Error> {
        let wrapper = Self {
            protocol: PROTOCOL.into(),
            v: 1,
            part: part.into(),
            body: encode_b64u(body),
            digest: hex(&body_digest(part, body)?),
            signature: encode_b64u(signature),
        };
        wrapper.check_bounds()?;
        Ok(wrapper)
    }

    /// Parse the wrapper of `part` (`card` or `settle`): its protocol, version, part,
    /// bounds, and the digest of the body. Not the signature.
    pub fn parse(bytes: &[u8], part: &str) -> Result<Self, Error> {
        if !matches!(part, "card" | "settle") {
            return Err(Error::Malformed);
        }
        if bytes.len() > caps(part).1 {
            return Err(Error::Bounds);
        }
        let wrapper: Self = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        if wrapper.part != part {
            return Err(Error::Malformed);
        }
        wrapper.check_bounds()?;
        Ok(wrapper)
    }

    fn check_bounds(&self) -> Result<(), Error> {
        if self.protocol != PROTOCOL
            || self.v != 1
            || !matches!(self.part.as_str(), "card" | "settle")
        {
            return Err(Error::Malformed);
        }
        let body = canonical_b64(&self.body).ok_or(Error::Malformed)?;
        let signature = canonical_b64(&self.signature).ok_or(Error::Malformed)?;
        let (body_cap, cap) = caps(&self.part);
        if body.len() > body_cap
            || signature.is_empty()
            || signature.len() > MAX_SIGNATURE
            || serde_json::to_vec(self)
                .map_err(|_| Error::Malformed)?
                .len()
                > cap
        {
            return Err(Error::Bounds);
        }
        if hex(&body_digest(&self.part, &body)?) != self.digest {
            return Err(Error::Signature);
        }
        Ok(())
    }

    /// The body bytes, when `key` signed them.
    pub fn verify(&self, key: &[u8]) -> Result<Vec<u8>, Error> {
        self.check_bounds()?;
        let body = canonical_b64(&self.body).ok_or(Error::Malformed)?;
        let signature = canonical_b64(&self.signature).ok_or(Error::Malformed)?;
        if !verify_ecdsa(key, &body_signature_message(&self.part, &body)?, &signature) {
            return Err(Error::Signature);
        }
        Ok(body)
    }
}

/// The smallest padded answer or settle plaintext: a dismissal, a settle, and a save of a
/// few short values all have this size.
pub const PAD_MIN: usize = 1024;

/// Pad an answer or a settle plaintext with ASCII spaces after its JSON (whitespace that
/// every parser skips) to the next bucket: [`PAD_MIN`], then powers of two up to
/// [`MAX_ANSWER_BYTES`]. So the relay learns neither the choice nor the length of the
/// values, only the bucket of a long save. `Bounds`: longer than the largest bucket.
pub fn padded(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let bucket = plaintext.len().max(PAD_MIN).next_power_of_two();
    if bucket > MAX_ANSWER_BYTES {
        return Err(Error::Bounds);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bucket));
    out.extend_from_slice(plaintext);
    out.resize(bucket, b' ');
    Ok(out)
}

/// Whether a decrypted card plaintext names this protocol: the dispatch before any
/// parser. A run or access parser never gets such a card, and this parser no other.
pub fn is_credential_card(plaintext: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(plaintext).is_ok_and(|value| {
        value.get("protocol").and_then(serde_json::Value::as_str) == Some(PROTOCOL)
    })
}

impl Card {
    /// The fields as the vault saves them.
    pub fn request_fields(&self) -> Result<Vec<RequestField>, Error> {
        let spec: Vec<RequestFieldSpec> = self.fields.iter().map(CardField::spec).collect();
        let fields = normalize_fields(&spec).map_err(|_| Error::Malformed)?;
        // The card names the canonical list, as the asking Mac checked it.
        if fields.iter().map(CardField::of).collect::<Vec<_>>() != self.fields {
            return Err(Error::Malformed);
        }
        Ok(fields)
    }

    pub fn validate(&self) -> Result<(), Error> {
        use super::access_request::uuid;
        if !uuid(&self.vault_id)
            || !uuid(&self.asker.device)
            || !positive(&self.request_id)
            || !positive(&self.agent.id)
            || !super::envelope::valid_qid(&self.qid)
            || !super::envelope::valid_key_id(&self.key_id)
            || canonical_b64(&self.qid).is_none()
            || self.to != "member"
            || self.team_id.is_empty()
            || self.team_id.len() > 128
            || self.asker.relay_device_id == 0
            || self.expires_at > MAX_TIME
            || self.created_at.checked_add(LIFETIME) != Some(self.expires_at)
        {
            return Err(Error::Malformed);
        }
        for (text, min, max) in [
            (&self.asker.name, 0, 64),
            (&self.vault_name, 0, 128),
            (&self.agent.name, 1, 64),
            (&self.name, 1, 128),
            (&self.purpose, 1, 500),
            (&self.where_to_get, 0, 500),
            (&self.project, 0, 256),
        ] {
            if text.len() < min || text.len() > max {
                return Err(Error::Bounds);
            }
        }
        if self
            .where_domain
            .as_ref()
            .is_some_and(|domain| domain.is_empty() || domain.len() > 253)
            || self.fields.is_empty()
            || self.fields.len() > MAX_REQUEST_FIELDS
            || self
                .fields
                .iter()
                .any(|field| field.name.len() > MAX_FIELD_LABEL_BYTES)
        {
            return Err(Error::Bounds);
        }
        self.request_fields()?;
        Ok(())
    }
}

/// The outer identity of a card: from the relay record and the vault, never the card.
pub struct Context<'a> {
    pub vault_id: &'a str,
    pub team_id: &'a str,
    pub qid: &'a str,
    pub key_id: &'a str,
    pub asker: &'a str,
    pub relay_device_id: u64,
    pub expires_at: u64,
}

/// Verify a card with the live `sign_key` of the asking Mac: the wrapper, the digest, the
/// signature, the strict body, the outer identity, and the time.
pub fn verify_card(
    bytes: &[u8],
    key: &[u8],
    context: &Context<'_>,
    now: u64,
) -> Result<VerifiedCard, Error> {
    let wrapper = SignedBody::parse(bytes, "card")?;
    let body = wrapper.verify(key)?;
    let card: Card = serde_json::from_slice(&body).map_err(|_| Error::Malformed)?;
    card.validate()?;
    if card.vault_id != context.vault_id
        || card.team_id != context.team_id
        || card.qid != context.qid
        || card.key_id != context.key_id
        || card.asker.device != context.asker
        || card.asker.relay_device_id != context.relay_device_id
        || card.expires_at != context.expires_at
    {
        return Err(Error::Identity);
    }
    if now < card.created_at.saturating_sub(5) || now >= card.expires_at {
        return Err(Error::Expired);
    }
    Ok(VerifiedCard {
        card,
        body,
        digest: wrapper.digest,
    })
}

/// `V`: every field name and the SHA-256 of its value, in the order of the card.
pub fn values_digest(values: &[AnswerValue]) -> Result<[u8; 32], Error> {
    let mut bytes = b"apassy-credential-request-values-v1\0".to_vec();
    let count = u32::try_from(values.len()).map_err(|_| Error::Bounds)?;
    bytes.extend(count.to_be_bytes());
    for value in values {
        field(&mut bytes, value.name.as_bytes())?;
        bytes.extend(sha256(value.value.expose().as_bytes()));
    }
    Ok(sha256(&bytes))
}

impl Answer {
    /// The answer `kind` of the device `by` at `time`, before its signature. A save has
    /// one value for each field of the card, in its order; a dismissal has none.
    pub fn prepare(
        card: &VerifiedCard,
        by: &str,
        kind: Choice,
        values: Vec<AnswerValue>,
        time: u64,
    ) -> Result<Self, Error> {
        if !super::access_request::uuid(by) {
            return Err(Error::Identity);
        }
        let c = &card.card;
        let answer = Self {
            protocol: PROTOCOL.into(),
            v: 1,
            part: "answer".into(),
            qid: c.qid.clone(),
            request_id: c.request_id.clone(),
            asker: c.asker.device.clone(),
            by: by.into(),
            kind,
            digest: card.digest.clone(),
            item_name: c.name.clone(),
            values_digest: hex(&values_digest(&values)?),
            values,
            expires_at: c.expires_at,
            time,
            // A DER signature in b64u has at most 96 characters: count them now.
            signature: "A".repeat(96),
        };
        answer.check(card, time)?;
        if Zeroizing::new(serde_json::to_vec(&answer).map_err(|_| Error::Malformed)?).len()
            > MAX_LEGACY_ANSWER_BYTES
        {
            return Err(Error::Bounds);
        }
        Ok(Self {
            signature: String::new(),
            ..answer
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(Error::Bounds);
        }
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed)
    }

    /// The exact bytes that the device signs.
    pub fn message(&self, card: &VerifiedCard) -> Result<Vec<u8>, Error> {
        let mut out = b"apassy-credential-request-answer-v1\0".to_vec();
        for text in [
            &card.card.vault_id,
            &card.card.team_id,
            &self.qid,
            &self.request_id,
            &self.asker,
            &self.by,
            self.kind.text(),
            &self.item_name,
        ] {
            field(&mut out, text.as_bytes())?;
        }
        out.extend(unhex32(&self.digest)?);
        out.extend(unhex32(&self.values_digest)?);
        out.extend(self.expires_at.to_be_bytes());
        out.extend(self.time.to_be_bytes());
        Ok(out)
    }

    /// Everything but the signature: the identity, the values against the fields of the
    /// card, and the time at `now`.
    pub fn check(&self, card: &VerifiedCard, now: u64) -> Result<(), Error> {
        let c = &card.card;
        // Keep the original value/metadata budget; the extra carrier space belongs only
        // to the typed PQ proof and its privacy padding, never to additional secrets.
        let encoded = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Malformed)?);
        if encoded
            .len()
            .saturating_sub(self.signature.len())
            .saturating_add(96)
            > MAX_LEGACY_ANSWER_BYTES
            || self.signature.len()
                > (crate::questions::mac_credential_proof::MAX_PROOF_BYTES * 4).div_ceil(3)
        {
            return Err(Error::Bounds);
        }
        if self.protocol != PROTOCOL
            || !matches!((self.v, self.kind), (1, _) | (2 | 3, Choice::Save))
            || self.part != "answer"
            || self.qid != c.qid
            || self.request_id != c.request_id
            || self.asker != c.asker.device
            || self.digest != card.digest
            || self.item_name != c.name
            || self.expires_at != c.expires_at
            || !super::access_request::uuid(&self.by)
        {
            return Err(Error::Identity);
        }
        match self.kind {
            Choice::Dismiss if !self.values.is_empty() => return Err(Error::Malformed),
            Choice::Dismiss => {}
            Choice::Save => {
                if self.values.len() != c.fields.len()
                    || self
                        .values
                        .iter()
                        .zip(&c.fields)
                        .any(|(value, field)| value.name != field.name)
                {
                    return Err(Error::Identity);
                }
                if self.values.iter().any(|value| {
                    value.value.expose().trim().is_empty()
                        || value.value.expose().len() > MAX_VALUE_BYTES
                }) {
                    return Err(Error::Bounds);
                }
                if self.values.iter().zip(&c.fields).any(|(value, field)| {
                    field.secret
                        && value.value.expose().trim().len()
                            < crate::vault::request_fields::MIN_SECRET_BYTES
                }) {
                    return Err(Error::Short);
                }
            }
        }
        if hex(&values_digest(&self.values)?) != self.values_digest {
            return Err(Error::Signature);
        }
        if self.time > MAX_TIME
            || self.time < c.created_at
            || self.time >= c.expires_at
            || now >= c.expires_at
            || self.time < now.saturating_sub(55)
            || self.time > now.saturating_add(5)
        {
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// Historical v1 cryptography and non-authority dismissals only. This check is not
    /// permission to apply a save: live saves must use `verify_owner_save` and enrollment.
    pub fn verify(&self, card: &VerifiedCard, key: &[u8], now: u64) -> Result<(), Error> {
        if self.v != 1 {
            return Err(Error::Identity);
        }
        self.check(card, now)?;
        let signature = canonical_b64(&self.signature).ok_or(Error::Malformed)?;
        if signature.is_empty()
            || signature.len() > MAX_SIGNATURE
            || !verify_ecdsa(key, &self.message(card)?, &signature)
        {
            return Err(Error::Signature);
        }
        Ok(())
    }

    /// Select authority from the authenticated registry, never from signature bytes.
    pub fn verify_owner_save(
        &self,
        card: &VerifiedCard,
        device: &crate::vault::TrustedDevice,
        enrollment: Option<&crate::vault::OwnerApprovalEnrollment>,
        now: u64,
    ) -> Result<(), Error> {
        self.check(card, now)?;
        if self.kind != Choice::Save
            || device.kind != crate::vault::TrustedDeviceKind::Iphone
            || device.uuid != self.by
        {
            return Err(Error::Identity);
        }
        let enrollment = enrollment.ok_or(Error::Identity)?;
        if self.v != 2 {
            return Err(Error::Identity);
        }
        if enrollment.vault != card.card.vault_id {
            return Err(Error::Identity);
        }
        let proof = canonical_b64(&self.signature).ok_or(Error::Malformed)?;
        super::owner_approval_v2::verify_authority(
            enrollment,
            device,
            super::owner_approval_v2::Purpose::CredentialSave,
            &card.card.team_id,
            &self.message(card)?,
            self.expires_at,
            &proof,
            now,
        )
        .map_err(|_| Error::Signature)
    }

    /// The same signed answer may be posted again until this time.
    pub fn retry_before(&self) -> u64 {
        self.time.saturating_add(50).min(self.expires_at)
    }
}

/// Verify a settle with the `sign_key` of the asking Mac, for `card`.
pub fn verify_receipt(bytes: &[u8], key: &[u8], card: &VerifiedCard) -> Result<Receipt, Error> {
    let wrapper = SignedBody::parse(bytes, "settle")?;
    let receipt: Receipt =
        serde_json::from_slice(&wrapper.verify(key)?).map_err(|_| Error::Malformed)?;
    let c = &card.card;
    if receipt.vault_id != c.vault_id
        || receipt.team_id != c.team_id
        || receipt.qid != c.qid
        || receipt.request_id != c.request_id
        || receipt.asker != c.asker.device
        || receipt.digest != card.digest
        || receipt.expires_at != c.expires_at
    {
        return Err(Error::Identity);
    }
    if receipt.at > MAX_TIME
        || !super::access_request::uuid(&receipt.answered_by)
        || receipt.device_name.len() > 64
    {
        return Err(Error::Malformed);
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::DeviceKey;

    const DIR: &str = "tests/fixtures/credential-request-v1";
    const BODY: &[u8] = include_bytes!("../../tests/fixtures/credential-request-v1/card-body.json");
    const WIRE: &[u8] = include_bytes!("../../tests/fixtures/credential-request-v1/card.json");
    const SAVE: &[u8] = include_bytes!("../../tests/fixtures/credential-request-v1/save.json");
    const DISMISS: &[u8] =
        include_bytes!("../../tests/fixtures/credential-request-v1/dismiss.json");
    const SETTLE: &[u8] = include_bytes!("../../tests/fixtures/credential-request-v1/settle.json");

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/credential-request-v1/vectors.json"
        ))
        .unwrap()
    }

    fn key(name: &str) -> Vec<u8> {
        decode_b64u(vectors()[name].as_str().unwrap()).unwrap()
    }

    fn vector() -> VerifiedCard {
        let c: Card = serde_json::from_slice(BODY).unwrap();
        let context = Context {
            vault_id: &c.vault_id,
            team_id: &c.team_id,
            qid: &c.qid,
            key_id: &c.key_id,
            asker: &c.asker.device,
            relay_device_id: c.asker.relay_device_id,
            expires_at: c.expires_at,
        };
        verify_card(WIRE, &key("mac_public_key"), &context, c.created_at + 30).unwrap()
    }

    #[test]
    fn enrolled_credential_save_binds_values_epoch_and_phone_role() {
        use crate::questions::owner_approval_v2 as pq;
        use crate::vault::{OwnerApprovalEnrollment, TrustedDevice, TrustedDeviceKind};
        use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
        let card = vector();
        let mut answer = Answer::parse(SAVE).unwrap();
        answer.v = 2;
        let relay = DeviceKey::generate().unwrap();
        let legacy = DeviceKey::generate().unwrap();
        let mut phone = TrustedDevice {
            uuid: answer.by.clone(),
            name: "Synthetic phone".into(),
            kind: TrustedDeviceKind::Iphone,
            relay_devices: [(card.card.team_id.clone(), 3)].into(),
            sign_key: relay.public_key().to_vec(),
            answer_key: Some(legacy.public_key().to_vec()),
            created_at: 1,
            updated_at: 1,
            updated_by: String::new(),
        };
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[11; 32]).unwrap();
        let enrollment = OwnerApprovalEnrollment {
            v: 2,
            account: format!("questions-vault:{}", card.card.vault_id),
            team: card.card.team_id.clone(),
            vault: card.card.vault_id.clone(),
            device: phone.uuid.clone(),
            relay_device_id: 3,
            epoch: 1,
            key_id: "00000000-0000-4000-8000-000000000001".into(),
            public_key: key.public_key().as_ref().to_vec(),
        };
        let message = answer.message(&card).unwrap();
        let transcript = pq::Context {
            account: &enrollment.account,
            team: &enrollment.team,
            vault: &enrollment.vault,
            device: &phone.uuid,
            role: pq::Role::Phone,
            purpose: pq::Purpose::CredentialSave,
            epoch: 1,
            expires: answer.expires_at,
            prepared_message: &message,
        }
        .transcript(&enrollment.public_key)
        .unwrap();
        let mut signature = vec![0; pq::SIGNATURE_BYTES];
        key.sign(&transcript, &mut signature).unwrap();
        answer.signature = crate::sync::encode_b64u(&pq::proof(&signature).unwrap());
        let now = answer.time;
        assert_eq!(
            answer.verify_owner_save(&card, &phone, Some(&enrollment), now),
            Ok(())
        );
        assert!(answer.verify_owner_save(&card, &phone, None, now).is_err());
        let mut changed = enrollment.clone();
        changed.epoch += 1;
        assert!(
            answer
                .verify_owner_save(&card, &phone, Some(&changed), now)
                .is_err()
        );
        phone.kind = TrustedDeviceKind::Watch;
        assert!(
            answer
                .verify_owner_save(&card, &phone, Some(&enrollment), now)
                .is_err()
        );
        phone.kind = TrustedDeviceKind::Iphone;
        phone.relay_devices.insert(enrollment.team.clone(), 4);
        assert!(
            answer
                .verify_owner_save(&card, &phone, Some(&enrollment), now)
                .is_err()
        );
        phone.relay_devices.insert(enrollment.team.clone(), 3);
        let mut changed = Answer::parse(&serde_json::to_vec(&answer).unwrap()).unwrap();
        changed.values[0].value = SecretText::new("changed synthetic value".into());
        changed.values_digest = hex(&values_digest(&changed.values).unwrap());
        assert!(
            changed
                .verify_owner_save(&card, &phone, Some(&enrollment), now)
                .is_err()
        );
        answer.signature = crate::sync::encode_b64u(&legacy.sign(&message).unwrap());
        assert!(
            answer
                .verify_owner_save(&card, &phone, Some(&enrollment), now)
                .is_err()
        );
        assert!(answer.verify_owner_save(&card, &phone, None, now).is_err());
        answer.v = 1;
        assert!(answer.verify_owner_save(&card, &phone, None, now).is_err());
        // Historical data remains decodable/verifiable; it grants no live authority.
        assert_eq!(answer.verify(&card, legacy.public_key(), now), Ok(()));
    }

    #[test]
    fn pq_carrier_preserves_legacy_value_budget_without_expanding_it() {
        let card = vector();
        let mut answer = Answer::parse(SAVE).unwrap();
        answer.signature = "A".repeat(96);
        let remaining = MAX_LEGACY_ANSWER_BYTES - serde_json::to_vec(&answer).unwrap().len();
        let add = remaining.min(MAX_VALUE_BYTES - answer.values[0].value.expose().len());
        let value = format!("{}{}", answer.values[0].value.expose(), "x".repeat(add));
        answer.values[0].value = SecretText::new(value);
        answer.values_digest = hex(&values_digest(&answer.values).unwrap());
        assert_eq!(answer.check(&card, answer.time), Ok(()));
        answer.signature =
            "A".repeat((crate::questions::mac_credential_proof::MAX_PROOF_BYTES * 4).div_ceil(3));
        assert_eq!(answer.check(&card, answer.time), Ok(()));
        assert!(padded(&serde_json::to_vec(&answer).unwrap()).is_ok());
        answer.signature.push('A');
        assert_eq!(answer.check(&card, answer.time), Err(Error::Bounds));
    }

    #[test]
    fn the_fixtures_are_where_the_contract_says() {
        assert!(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(DIR)
                .is_dir()
        );
    }

    #[test]
    fn independently_generated_card_answer_and_settle_vectors() {
        let card = vector();
        assert_eq!(card.body, BODY);
        let v = vectors();
        assert_eq!(card.digest, v["card_digest"].as_str().unwrap());
        // The field list survives the round trip: labels, variables, secrecy, kinds.
        let fields = card.card.request_fields().unwrap();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0].name, "Client ID");
        assert_eq!(fields[0].env_name.as_deref(), Some("SYNTH_CLIENT_ID"));
        assert!(!fields[0].secret);
        assert_eq!(fields[2].env_name, None);
        assert!(fields[1].secret && fields[2].secret);
        for (bytes, name, signer) in [
            (SAVE, "save", "iphone_answer_key"),
            (DISMISS, "dismiss", "iphone_sign_key"),
        ] {
            let answer = Answer::parse(bytes).unwrap();
            assert_eq!(
                hex(&answer.message(&card).unwrap()),
                v[format!("{name}_message_hex")].as_str().unwrap()
            );
            assert_eq!(
                answer.values_digest,
                v[format!("{name}_values_digest")].as_str().unwrap()
            );
            answer.verify(&card, &key(signer), answer.time).unwrap();
            // Another key, also the other key of the same iPhone, fails.
            let other = if signer == "iphone_answer_key" {
                "iphone_sign_key"
            } else {
                "iphone_answer_key"
            };
            assert_eq!(
                answer.verify(&card, &key(other), answer.time),
                Err(Error::Signature)
            );
            assert!(
                answer
                    .verify(
                        &card,
                        DeviceKey::generate().unwrap().public_key(),
                        answer.time
                    )
                    .is_err()
            );
        }
        let save = Answer::parse(SAVE).unwrap();
        assert_eq!(save.kind, Choice::Save);
        assert_eq!(save.values.len(), 3);
        assert!(!format!("{save:?}").contains(save.values[1].value.expose()));
        let receipt = verify_receipt(SETTLE, &key("mac_public_key"), &card).unwrap();
        assert_eq!(receipt.outcome, Outcome::Saved);
        assert_eq!(receipt.device_kind, DeviceKind::Iphone);
        assert!(verify_receipt(SETTLE, &key("iphone_sign_key"), &card).is_err());
    }

    #[test]
    fn unchanged_outer_carrier_vectors() {
        let card = vector();
        let carrier: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/credential-request-v1/carrier.json"
        ))
        .unwrap();
        let question_key = crate::vault::QuestionKey::from_bytes(std::array::from_fn(|i| i as u8));
        let c = &card.card;
        for (name, plaintext) in [
            ("card", WIRE.to_vec()),
            // The answers and the settle are padded with spaces to 1024 bytes.
            ("save", padded(SAVE).unwrap().to_vec()),
            ("dismiss", padded(DISMISS).unwrap().to_vec()),
            ("settle", padded(SETTLE).unwrap().to_vec()),
        ] {
            let row = &carrier[name];
            let sealed = super::super::envelope::Sealed {
                key_id: row["key_id"].as_str().unwrap().into(),
                nonce: row["nonce"].as_str().unwrap().into(),
                ciphertext: row["ciphertext"].as_str().unwrap().into(),
            };
            let aad = match name {
                "card" => super::super::envelope::card_aad(
                    &c.team_id,
                    &c.qid,
                    &c.key_id,
                    "member",
                    c.expires_at,
                ),
                "settle" => super::super::envelope::settle_aad(&c.team_id, &c.qid, &c.key_id),
                _ => super::super::envelope::answer_aad(&c.team_id, &c.qid, &c.key_id, 3),
            };
            assert_eq!(hex(&aad), row["aad_hex"].as_str().unwrap());
            let opened = sealed.open(&question_key, &aad).unwrap();
            assert_eq!(opened.as_slice(), plaintext.as_slice());
            if name != "card" {
                assert_eq!(opened.len(), PAD_MIN, "{name}: one size for each part");
            }
            let mut wrong = aad.clone();
            wrong.push(0);
            assert!(sealed.open(&question_key, &wrong).is_none());
        }
        // A padded answer and a padded settle still parse.
        assert_eq!(
            Answer::parse(&padded(SAVE).unwrap()).unwrap(),
            Answer::parse(SAVE).unwrap()
        );
        assert!(verify_receipt(&padded(SETTLE).unwrap(), &key("mac_public_key"), &card).is_ok());
        assert_eq!(padded(&[b'{'; 1025]).unwrap().len(), 2048);
        assert_eq!(
            padded(&[b'{'; MAX_ANSWER_BYTES]).unwrap().len(),
            MAX_ANSWER_BYTES
        );
        assert_eq!(padded(&[b'{'; MAX_ANSWER_BYTES + 1]), Err(Error::Bounds));
        assert!(is_credential_card(WIRE));
        assert!(!is_credential_card(include_bytes!(
            "../../tests/fixtures/access-request-v1/card.json"
        )));
    }

    #[test]
    fn every_body_byte_is_authenticated() {
        let wrapper = SignedBody::parse(WIRE, "card").unwrap();
        let key = key("mac_public_key");
        for index in 0..BODY.len() {
            let mut bytes = BODY.to_vec();
            bytes[index] ^= 1;
            let mut changed = wrapper.clone();
            changed.body = encode_b64u(&bytes);
            assert!(changed.verify(&key).is_err(), "byte {index}");
            changed.digest = hex(&body_digest("card", &bytes).unwrap());
            assert!(changed.verify(&key).is_err(), "rehashed byte {index}");
        }
    }

    #[test]
    fn strict_json_and_protocol_separation() {
        let body = String::from_utf8(BODY.to_vec()).unwrap();
        // Duplicate, unknown, and missing fields.
        for changed in [
            body.replacen('{', "{\"vault_id\":\"duplicate\",", 1),
            body.replacen('{', "{\"unknown\":0,", 1),
            body.replace("\"where_domain\":\"example.test\",", ""),
            body.replace("\"kind\":\"text\"", "\"kind\":\"password\""),
            body.replace("\"env_name\":null", "\"env\":null"),
        ] {
            assert_ne!(changed, body);
            assert!(serde_json::from_str::<Card>(&changed).is_err(), "{changed}");
        }
        assert!(serde_json::from_slice::<Card>(b"\xff").is_err());
        // Never a run card, an access card, or another part.
        assert!(serde_json::from_slice::<super::super::envelope::Card>(WIRE).is_err());
        assert!(super::super::access_request::SignedBody::parse(WIRE, "card").is_err());
        assert!(SignedBody::parse(WIRE, "settle").is_err());
        assert!(SignedBody::parse(WIRE, "answer").is_err());
        for (field, value) in [
            ("protocol", serde_json::json!("apassy-access-request")),
            ("v", serde_json::json!(2)),
            ("part", serde_json::json!("answer")),
        ] {
            let mut w: serde_json::Value = serde_json::from_slice(WIRE).unwrap();
            w[field] = value;
            assert!(SignedBody::parse(&serde_json::to_vec(&w).unwrap(), "card").is_err());
        }
        let save = String::from_utf8(SAVE.to_vec()).unwrap();
        for changed in [
            save.replacen('{', "{\"qid\":\"x\",", 1),
            save.replacen('{', "{\"extra\":1,", 1),
            save.replace("\"item_name\"", "\"name\""),
            save.replace("\"kind\":\"save\"", "\"kind\":\"allow_once\""),
            save.replace("\"part\":\"answer\"", "\"part\":\"card\""),
        ] {
            let parsed = Answer::parse(changed.as_bytes());
            let card = vector();
            assert!(
                parsed.is_err()
                    || parsed
                        .unwrap()
                        .check(&card, card.card.created_at + 31)
                        .is_err(),
                "{changed}"
            );
        }
    }

    #[test]
    fn an_answer_cannot_change_values_names_or_context() {
        let card = vector();
        let key = key("iphone_answer_key");
        let answer = Answer::parse(SAVE).unwrap();
        let now = answer.time;
        answer.verify(&card, &key, now).unwrap();
        // A changed value: the digest no longer matches.
        let mut changed = answer.clone();
        changed.values[1].value = SecretText::new("FAKE-another-value".into());
        assert_eq!(changed.verify(&card, &key, now), Err(Error::Signature));
        // A recomputed digest: the signature no longer matches.
        changed.values_digest = hex(&values_digest(&changed.values).unwrap());
        assert_eq!(changed.verify(&card, &key, now), Err(Error::Signature));
        // Fields reordered, missing, or renamed.
        let mut changed = answer.clone();
        changed.values.swap(0, 1);
        assert!(changed.verify(&card, &key, now).is_err());
        let mut changed = answer.clone();
        changed.values.pop();
        assert!(changed.verify(&card, &key, now).is_err());
        let mut changed = answer.clone();
        changed.values[0].name = "Client Id".into();
        assert!(changed.verify(&card, &key, now).is_err());
        // An empty value.
        let mut changed = answer.clone();
        changed.values[0].value = SecretText::new("  ".into());
        assert!(changed.verify(&card, &key, now).is_err());
        // Another vault, team, request, item name, sender, or choice.
        let mut other = card.clone();
        other.card.vault_id = "e070dc14-a3ac-42c2-95aa-cc85d6d58900".into();
        assert!(answer.verify(&other, &key, now).is_err());
        let mut other = card.clone();
        other.card.team_id.push('x');
        assert!(answer.verify(&other, &key, now).is_err());
        let mut other = card.clone();
        other.card.request_id = "13".into();
        assert!(answer.verify(&other, &key, now).is_err());
        let mut changed = answer.clone();
        changed.item_name = "Another name".into();
        assert!(changed.verify(&card, &key, now).is_err());
        let mut changed = answer.clone();
        changed.by = "7f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b".into();
        assert!(changed.verify(&card, &key, now).is_err());
        let mut changed = answer.clone();
        changed.kind = Choice::Dismiss;
        assert!(changed.verify(&card, &key, now).is_err());
    }

    #[test]
    fn freshness_edges_and_expiry() {
        let card = vector();
        let mut answer = Answer::parse(DISMISS).unwrap();
        let now = card.card.created_at + 200;
        for (delta, accepted) in [(-56i64, false), (-55, true), (5, true), (6, false)] {
            answer.time = now.checked_add_signed(delta).unwrap();
            assert_eq!(answer.check(&card, now).is_ok(), accepted, "{delta}");
        }
        answer.time = card.card.expires_at - 1;
        assert!(
            answer.check(&card, card.card.expires_at).is_err(),
            "expired card"
        );
        answer.time = card.card.created_at - 1;
        assert!(answer.check(&card, card.card.created_at).is_err());
        let c = &card.card;
        let context = Context {
            vault_id: &c.vault_id,
            team_id: &c.team_id,
            qid: &c.qid,
            key_id: &c.key_id,
            asker: &c.asker.device,
            relay_device_id: c.asker.relay_device_id,
            expires_at: c.expires_at,
        };
        assert_eq!(
            verify_card(WIRE, &key("mac_public_key"), &context, c.expires_at),
            Err(Error::Expired)
        );
        let wrong = Context {
            relay_device_id: 9,
            ..context
        };
        assert_eq!(
            verify_card(WIRE, &key("mac_public_key"), &wrong, c.created_at),
            Err(Error::Identity)
        );
    }

    #[test]
    fn prepare_builds_the_bytes_of_the_vector() {
        let card = vector();
        let saved = Answer::parse(SAVE).unwrap();
        let prepared = Answer::prepare(
            &card,
            &saved.by,
            Choice::Save,
            saved.values.clone(),
            saved.time,
        )
        .unwrap();
        assert_eq!(prepared.message(&card), saved.message(&card));
        assert!(prepared.signature.is_empty());
        // A value over the bound is refused before any signature.
        let mut long = saved.values.clone();
        long[2].value = SecretText::new("x".repeat(MAX_VALUE_BYTES + 1));
        assert_eq!(
            Answer::prepare(&card, &saved.by, Choice::Save, long, saved.time),
            Err(Error::Bounds)
        );
        // A secret under four bytes would break the masking of a run; a short value of a
        // field that is not secret is fine.
        let mut short = saved.values.clone();
        short[1].value = SecretText::new("abc".into());
        assert_eq!(
            Answer::prepare(&card, &saved.by, Choice::Save, short, saved.time),
            Err(Error::Short)
        );
        let mut plain = saved.values.clone();
        plain[0].value = SecretText::new("587".into());
        assert!(Answer::prepare(&card, &saved.by, Choice::Save, plain, saved.time).is_ok());
        // A dismissal has no values; a save has all of them.
        assert!(
            Answer::prepare(
                &card,
                &saved.by,
                Choice::Dismiss,
                saved.values.clone(),
                saved.time
            )
            .is_err()
        );
        assert!(Answer::prepare(&card, &saved.by, Choice::Save, Vec::new(), saved.time).is_err());
    }
}
