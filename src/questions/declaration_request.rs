//! ADR 0053's inner protocol: a declaration request of an agent on the relay questions
//! carrier (contract `docs/contracts/relay-declaration-request-v1.md`).
//!
//! The asking Mac posts a signed card with one exact change: the credential by its
//! immutable ID and revision, the declaration before, and the declaration after. An iPhone
//! of the vault approves it with its Face ID answer key, or denies it with its relay key.
//! The signature covers the digest of every byte of the card. A signed settle says how the
//! request ended.
//!
//! No part has a secret value, a session, a proof, or a permission. No function here
//! changes a vault.

use serde::{Deserialize, Serialize};

pub use super::credential_request::{Agent, Asker, DeviceKind, Error, MAX_TIME, padded};
use super::credential_request::{
    MAX_SIGNATURE, canonical_b64, field, hex, positive, required, sha256, unhex32,
};
use crate::companion::crypto::verify_ecdsa;
use crate::sync::encode_b64u;
use crate::vault::declaration_request::{DeclarationState, MAX_REASON_BYTES, weakens_owner};
use crate::vault::{
    Declaration, DeclarationSource, DeclarationSources, Environment, Reversibility, RiskLevel,
    Scope,
};

/// The `protocol` of every part.
pub const PROTOCOL: &str = "apassy-declaration-request";
/// A card lives this long. No renewal.
pub const LIFETIME: u64 = 300;
/// The longest answer plaintext, before padding.
pub const MAX_ANSWER_BYTES: usize = 1024;
const MAX_CARD_BODY: usize = 6_000;
const MAX_CARD_WRAPPER: usize = 9_000;
const MAX_SETTLE_BODY: usize = 512;
const MAX_SETTLE_WRAPPER: usize = 1024;
const MAX_LABEL: usize = 64;

/// The answer of the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    /// Store exactly the values of the card.
    Approve,
    Deny,
}

impl Choice {
    pub fn text(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Denied,
    /// Nothing was stored: the credential changed, or the agent stopped waiting.
    Ended,
}

/// The credential: its immutable ID, the revision, and the name for the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub uuid: String,
    pub revision: u64,
    /// The last declaration event of the credential on the asking Mac; 0 for none.
    pub event: u64,
    pub name: String,
}

/// The values of a declaration, in the words of ADR 0008.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Values {
    pub project: String,
    pub provider: String,
    pub environment: String,
    pub risk: String,
    pub scope: String,
    pub reversibility: String,
}

impl Values {
    pub fn of(state: &DeclarationState) -> Self {
        let d = &state.declaration;
        Self {
            project: d.project.clone(),
            provider: state.provider.clone(),
            environment: d.environment.as_str().to_owned(),
            risk: d.risk.as_str().to_owned(),
            scope: d.scope.as_str().to_owned(),
            reversibility: d.reversibility.as_str().to_owned(),
        }
    }

    fn state(&self) -> Result<DeclarationState, Error> {
        let bad = |_| Error::Malformed;
        if self.project.len() > MAX_LABEL || self.provider.len() > MAX_LABEL {
            return Err(Error::Bounds);
        }
        Ok(DeclarationState {
            declaration: Declaration {
                project: self.project.clone(),
                environment: Environment::parse(&self.environment).map_err(bad)?,
                risk: RiskLevel::parse(&self.risk).map_err(bad)?,
                scope: Scope::parse(&self.scope).map_err(bad)?,
                reversibility: Reversibility::parse(&self.reversibility).map_err(bad)?,
            },
            provider: self.provider.clone(),
        })
    }
}

/// Where each value came from: `owner`, `signal`, `usage`, or `default`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sources {
    pub environment: String,
    pub risk: String,
    pub scope: String,
    pub reversibility: String,
}

impl Sources {
    fn parsed(&self) -> Result<DeclarationSources, Error> {
        let parse = |text: &str| DeclarationSource::parse(text).ok_or(Error::Malformed);
        Ok(DeclarationSources {
            environment: parse(&self.environment)?,
            risk: parse(&self.risk)?,
            scope: parse(&self.scope)?,
            reversibility: parse(&self.reversibility)?,
        })
    }
}

/// The declaration before the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Before {
    pub values: Values,
    pub sources: Sources,
}

impl Before {
    pub fn of(state: &DeclarationState, sources: &DeclarationSources) -> Self {
        Self {
            values: Values::of(state),
            sources: Sources {
                environment: sources.environment.as_str().to_owned(),
                risk: sources.risk.as_str().to_owned(),
                scope: sources.scope.as_str().to_owned(),
                reversibility: sources.reversibility.as_str().to_owned(),
            },
        }
    }
}

/// What Apassy found in the credential on the asking Mac.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    #[serde(deserialize_with = "required")]
    pub environment: Option<String>,
    #[serde(deserialize_with = "required")]
    pub risk: Option<String>,
    #[serde(deserialize_with = "required")]
    pub scope: Option<String>,
    #[serde(deserialize_with = "required")]
    pub reversibility: Option<String>,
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
    /// The label of the project of the agent; empty when there is none.
    pub project: String,
    pub reason: String,
    pub item: Item,
    #[serde(deserialize_with = "required")]
    pub before: Option<Before>,
    pub after: Values,
    pub found: Found,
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

/// The decrypted answer of a device.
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
    pub item_uuid: String,
    pub item_revision: u64,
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

/// An immutable, verified card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCard {
    pub card: Card,
    pub body: Vec<u8>,
    pub digest: String,
}

type Tags = (&'static [u8], &'static [u8]);

fn tags(part: &str) -> Result<Tags, Error> {
    match part {
        "card" => Ok((
            b"apassy-declaration-request-card-v1\0",
            b"apassy-declaration-request-card-sign-v1\0",
        )),
        "settle" => Ok((
            b"apassy-declaration-request-settle-v1\0",
            b"apassy-declaration-request-settle-sign-v1\0",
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
        let size = serde_json::to_vec(&wrapper)
            .map_err(|_| Error::Malformed)?
            .len();
        if body.len() > caps(part).0 || size > caps(part).1 {
            return Err(Error::Bounds);
        }
        Ok(wrapper)
    }

    /// The body bytes of a wrapper of `part` that `key` signed.
    pub fn open(bytes: &[u8], part: &str, key: &[u8]) -> Result<(Vec<u8>, String), Error> {
        let (body_cap, cap) = caps(part);
        if bytes.len() > cap {
            return Err(Error::Bounds);
        }
        let wrapper: Self = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        if wrapper.protocol != PROTOCOL || wrapper.v != 1 || wrapper.part != part {
            return Err(Error::Malformed);
        }
        let body = canonical_b64(&wrapper.body).ok_or(Error::Malformed)?;
        if body.len() > body_cap {
            return Err(Error::Bounds);
        }
        if hex(&body_digest(part, &body)?) != wrapper.digest {
            return Err(Error::Signature);
        }
        verify_signature(
            key,
            &body_signature_message(part, &body)?,
            &wrapper.signature,
        )?;
        Ok((body, wrapper.digest))
    }
}

fn verify_signature(key: &[u8], message: &[u8], signature: &str) -> Result<(), Error> {
    let signature = canonical_b64(signature).ok_or(Error::Malformed)?;
    if signature.is_empty()
        || signature.len() > MAX_SIGNATURE
        || !verify_ecdsa(key, message, &signature)
    {
        return Err(Error::Signature);
    }
    Ok(())
}

/// Whether a decrypted card plaintext names this protocol: the dispatch before any parser.
pub fn is_declaration_card(plaintext: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(plaintext).is_ok_and(|value| {
        value.get("protocol").and_then(serde_json::Value::as_str) == Some(PROTOCOL)
    })
}

/// What the change does, for the owner, computed from the values of the card and never
/// from the text of the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effect {
    /// The change takes protection away.
    pub weaker: bool,
    pub text: String,
}

/// The approval makes values that Apassy guessed into values of the owner.
pub const CONFIRMS_GUESSES: &str =
    "Guessed values become confirmed, so the bouncer checks uses less strictly.";
/// The line that is in every card.
pub const NO_PERMISSION: &str =
    "This gives no permission to use the credential. Apassy still checks each use.";

/// The immutable ID of a credential: 32 lowercase hex digits, as the vault stores it.
fn item_id(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Card {
    pub fn validate(&self) -> Result<(), Error> {
        use super::access_request::uuid;
        if !uuid(&self.vault_id)
            || !uuid(&self.asker.device)
            || !item_id(&self.item.uuid)
            || self.item.revision == 0
            || self.item.revision > MAX_TIME
            || !positive(&self.request_id)
            || !positive(&self.agent.id)
            || !super::envelope::valid_qid(&self.qid)
            || canonical_b64(&self.qid).is_none()
            || !super::envelope::valid_key_id(&self.key_id)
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
            (&self.project, 0, 256),
            (&self.reason, 1, MAX_REASON_BYTES),
            (&self.item.name, 1, 256),
            (&self.after.project, 1, MAX_LABEL),
        ] {
            if text.len() < min || text.len() > max {
                return Err(Error::Bounds);
            }
        }
        let after = self.after.state()?;
        let provider = self
            .before
            .as_ref()
            .map_or("", |before| before.values.provider.as_str());
        if self.after.provider != provider || self.item.event > MAX_TIME {
            return Err(Error::Malformed);
        }
        if let Some(before) = &self.before {
            let state = before.values.state()?;
            let sources = before.sources.parsed()?;
            // The asking Mac never offers these, so no iPhone signs one.
            if weakens_owner(&state.declaration, &sources, &after.declaration)
                || (state == after && sources == DeclarationSources::default())
            {
                return Err(Error::Malformed);
            }
        }
        let bad = |_| Error::Malformed;
        for (value, check) in [
            (
                &self.found.environment,
                (|t: &str| Environment::parse(t).map(drop)) as fn(&str) -> _,
            ),
            (&self.found.risk, |t| RiskLevel::parse(t).map(drop)),
            (&self.found.scope, |t| Scope::parse(t).map(drop)),
            (&self.found.reversibility, |t| {
                Reversibility::parse(t).map(drop)
            }),
        ] {
            if let Some(value) = value {
                check(value).map_err(bad)?;
            }
        }
        Ok(())
    }

    /// The effects of the change, the weaker ones first. Without a declaration, Apassy
    /// treats a credential as production, high risk, admin, and irreversible, so the
    /// comparison starts there.
    pub fn effects(&self) -> Result<Vec<Effect>, Error> {
        let after = self.after.state()?.declaration;
        let before = match &self.before {
            Some(before) => before.values.state()?.declaration,
            None => Declaration {
                project: String::new(),
                environment: crate::vault::providers::DEFAULT_ENVIRONMENT,
                risk: crate::vault::providers::DEFAULT_RISK,
                scope: crate::vault::providers::DEFAULT_SCOPE,
                reversibility: crate::vault::providers::DEFAULT_REVERSIBILITY,
            },
        };
        let mut out = Vec::new();
        let mut add = |weaker: bool, text: &str| {
            out.push(Effect {
                weaker,
                text: text.to_owned(),
            });
        };
        let weaker = after.environment < before.environment
            || after.risk < before.risk
            || after.scope < before.scope
            || after.reversibility < before.reversibility;
        if before.is_production() && !after.is_production() {
            add(true, "The production checks no longer apply.");
        }
        if weaker {
            add(true, "The bouncer can allow more uses without asking you.");
        }
        // The bouncer asks for a better match while a value is only a guess.
        let guessed = match &self.before {
            Some(before) => before.sources.parsed()? != DeclarationSources::default(),
            None => true,
        };
        if guessed {
            add(true, CONFIRMS_GUESSES);
        }
        let below = |found: &Option<String>, rank: &dyn Fn(&str) -> bool| {
            found.as_deref().is_some_and(rank)
        };
        if below(&self.found.environment, &|t| {
            Environment::parse(t).is_ok_and(|v| after.environment < v)
        }) || below(&self.found.risk, &|t| {
            RiskLevel::parse(t).is_ok_and(|v| after.risk < v)
        }) || below(&self.found.scope, &|t| {
            Scope::parse(t).is_ok_and(|v| after.scope < v)
        }) || below(&self.found.reversibility, &|t| {
            Reversibility::parse(t).is_ok_and(|v| after.reversibility < v)
        }) {
            add(true, "Apassy found signs of a stricter value.");
        }
        if after.is_production()
            && after.scope == Scope::ReadOnly
            && before.scope != Scope::ReadOnly
        {
            add(
                true,
                "Production with read-only access does not ask for the first use.",
            );
        } else if after.is_production() {
            add(false, "Production checks apply to this credential.");
        }
        add(false, "Answers you saved for this credential are removed.");
        add(false, NO_PERMISSION);
        Ok(out)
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

/// Verify a card with the live `sign_key` of the asking Mac.
pub fn verify_card(
    bytes: &[u8],
    key: &[u8],
    context: &Context<'_>,
    now: u64,
) -> Result<VerifiedCard, Error> {
    let (body, digest) = SignedBody::open(bytes, "card", key)?;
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
    Ok(VerifiedCard { card, body, digest })
}

impl Answer {
    /// The answer `kind` of the device `by` at `time`, before its signature.
    pub fn prepare(card: &VerifiedCard, by: &str, kind: Choice, time: u64) -> Result<Self, Error> {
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
            item_uuid: c.item.uuid.clone(),
            item_revision: c.item.revision,
            expires_at: c.expires_at,
            time,
            signature: String::new(),
        };
        answer.check(card, time)?;
        Ok(answer)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ANSWER_BYTES {
            return Err(Error::Bounds);
        }
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed)
    }

    /// The exact bytes that the device signs.
    pub fn message(&self, card: &VerifiedCard) -> Result<Vec<u8>, Error> {
        let mut out = b"apassy-declaration-request-answer-v1\0".to_vec();
        for text in [
            &card.card.vault_id,
            &card.card.team_id,
            &self.qid,
            &self.request_id,
            &self.asker,
            &self.by,
            self.kind.text(),
            &self.item_uuid,
        ] {
            field(&mut out, text.as_bytes())?;
        }
        out.extend(self.item_revision.to_be_bytes());
        out.extend(unhex32(&self.digest)?);
        out.extend(self.expires_at.to_be_bytes());
        out.extend(self.time.to_be_bytes());
        Ok(out)
    }

    /// Everything but the signature: the identity and the time at `now`.
    pub fn check(&self, card: &VerifiedCard, now: u64) -> Result<(), Error> {
        let c = &card.card;
        if self.protocol != PROTOCOL
            || self.v != 1
            || self.part != "answer"
            || self.qid != c.qid
            || self.request_id != c.request_id
            || self.asker != c.asker.device
            || self.digest != card.digest
            || self.item_uuid != c.item.uuid
            || self.item_revision != c.item.revision
            || self.expires_at != c.expires_at
            || !super::access_request::uuid(&self.by)
        {
            return Err(Error::Identity);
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

    /// Check the answer and its signature with the key of the answering device.
    pub fn verify(&self, card: &VerifiedCard, key: &[u8], now: u64) -> Result<(), Error> {
        self.check(card, now)?;
        verify_signature(key, &self.message(card)?, &self.signature)
    }

    /// The same signed answer may be posted again until this time.
    pub fn retry_before(&self) -> u64 {
        self.time.saturating_add(50).min(self.expires_at)
    }
}

/// Verify a settle with the `sign_key` of the asking Mac, for `card`.
pub fn verify_receipt(bytes: &[u8], key: &[u8], card: &VerifiedCard) -> Result<Receipt, Error> {
    let (body, _) = SignedBody::open(bytes, "settle", key)?;
    let receipt: Receipt = serde_json::from_slice(&body).map_err(|_| Error::Malformed)?;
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
    use crate::sync::{DeviceKey, decode_b64u};

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../tests/fixtures/declaration-request-v1/",
                $name
            ))
            .as_slice()
        };
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_slice(fixture!("vectors.json")).unwrap()
    }

    fn key(name: &str) -> Vec<u8> {
        decode_b64u(vectors()[name].as_str().unwrap()).unwrap()
    }

    fn body() -> Card {
        serde_json::from_slice(fixture!("card-body.json")).unwrap()
    }

    fn context(c: &Card) -> Context<'_> {
        Context {
            vault_id: &c.vault_id,
            team_id: &c.team_id,
            qid: &c.qid,
            key_id: &c.key_id,
            asker: &c.asker.device,
            relay_device_id: c.asker.relay_device_id,
            expires_at: c.expires_at,
        }
    }

    fn vector() -> VerifiedCard {
        let c = body();
        verify_card(
            fixture!("card.json"),
            &key("mac_public_key"),
            &context(&c),
            c.created_at + 30,
        )
        .unwrap()
    }

    #[test]
    fn independently_generated_vectors_verify() {
        let card = vector();
        assert_eq!(card.body, fixture!("card-body.json"));
        assert_eq!(card.digest, vectors()["card_digest"].as_str().unwrap());
        for (bytes, name, signer, other) in [
            (
                fixture!("approve.json"),
                "approve",
                "iphone_answer_key",
                "iphone_sign_key",
            ),
            (
                fixture!("deny.json"),
                "deny",
                "iphone_sign_key",
                "iphone_answer_key",
            ),
        ] {
            let answer = Answer::parse(bytes).unwrap();
            assert_eq!(
                hex(&answer.message(&card).unwrap()),
                vectors()[format!("{name}_message_hex")].as_str().unwrap()
            );
            answer.verify(&card, &key(signer), answer.time).unwrap();
            assert_eq!(
                answer.verify(&card, &key(other), answer.time),
                Err(Error::Signature)
            );
            let mut again = Answer::prepare(&card, &answer.by, answer.kind, answer.time).unwrap();
            again.signature.clone_from(&answer.signature);
            assert_eq!(again, answer);
        }
        let receipt =
            verify_receipt(fixture!("settle.json"), &key("mac_public_key"), &card).unwrap();
        assert_eq!(receipt.outcome, Outcome::Applied);
        assert!(verify_receipt(fixture!("settle.json"), &key("iphone_sign_key"), &card).is_err());
    }

    #[test]
    fn every_body_byte_is_authenticated() {
        let wrapper: SignedBody = serde_json::from_slice(fixture!("card.json")).unwrap();
        let mac = key("mac_public_key");
        let bytes = fixture!("card-body.json");
        for index in 0..bytes.len() {
            let mut changed = bytes.to_vec();
            changed[index] ^= 1;
            let mut wrapper = wrapper.clone();
            wrapper.body = encode_b64u(&changed);
            for rehash in [false, true] {
                if rehash {
                    wrapper.digest = hex(&body_digest("card", &changed).unwrap());
                }
                let wire = serde_json::to_vec(&wrapper).unwrap();
                assert!(
                    SignedBody::open(&wire, "card", &mac).is_err(),
                    "byte {index}"
                );
            }
        }
    }

    #[test]
    fn an_answer_binds_the_change_the_credential_and_the_device() {
        let card = vector();
        let answer_key = key("iphone_answer_key");
        let good = Answer::parse(fixture!("approve.json")).unwrap();
        let now = good.time;
        type Change = fn(&mut Answer);
        let changes: [Change; 9] = [
            |a| a.kind = Choice::Deny,
            |a| a.by = "7f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5c".into(),
            |a| a.item_revision += 1,
            |a| a.item_uuid = "8f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b".into(),
            |a| a.digest = "0".repeat(64),
            |a| a.request_id = "13".into(),
            |a| a.asker = "7f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5c".into(),
            |a| a.time += 1,
            |a| a.v = 2,
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let mut answer = good.clone();
            change(&mut answer);
            assert!(answer.verify(&card, &answer_key, now).is_err(), "{index}");
        }
        // The same answer for another vault, team, or value never verifies.
        type Other = fn(&mut Card);
        let others: [Other; 3] = [
            |c| c.vault_id = "e070dc14-a3ac-42c2-95aa-cc85d6d58900".into(),
            |c| c.team_id.push('x'),
            |c| c.item.uuid = "8f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b".into(),
        ];
        for (index, change) in others.into_iter().enumerate() {
            let mut other = card.clone();
            change(&mut other.card);
            assert!(good.verify(&other, &answer_key, now).is_err(), "{index}");
        }
    }

    #[test]
    fn freshness_and_expiry_edges() {
        let card = vector();
        let mut answer = Answer::parse(fixture!("approve.json")).unwrap();
        let now = card.card.created_at + 200;
        for (delta, accepted) in [(-56i64, false), (-55, true), (5, true), (6, false)] {
            answer.time = now.checked_add_signed(delta).unwrap();
            assert_eq!(answer.check(&card, now).is_ok(), accepted, "{delta}");
        }
        answer.time = card.card.expires_at - 1;
        assert!(answer.check(&card, card.card.expires_at).is_err());
        let c = body();
        let mac = key("mac_public_key");
        assert_eq!(
            verify_card(fixture!("card.json"), &mac, &context(&c), c.expires_at),
            Err(Error::Expired)
        );
        for wrong in [
            Context {
                relay_device_id: 9,
                ..context(&c)
            },
            Context {
                vault_id: "e070dc14-a3ac-42c2-95aa-cc85d6d58900",
                ..context(&c)
            },
            Context {
                qid: "oKGio6SlpqeoqaqrrK2urw",
                ..context(&c)
            },
        ] {
            assert_eq!(
                verify_card(fixture!("card.json"), &mac, &wrong, c.created_at),
                Err(Error::Identity)
            );
        }
    }

    #[test]
    fn strict_json_and_protocol_separation() {
        let text = String::from_utf8(fixture!("card-body.json").to_vec()).unwrap();
        for changed in [
            text.replacen('{', "{\"vault_id\":\"duplicate\",", 1),
            text.replacen('{', "{\"grant\":true,", 1),
            text.replace("\"scope\":null,", ""),
            text.replace("\"event\":9,", ""),
        ] {
            assert_ne!(changed, text);
            assert!(serde_json::from_str::<Card>(&changed).is_err(), "{changed}");
        }
        let wire = fixture!("card.json");
        assert!(is_declaration_card(wire));
        assert!(!super::super::credential_request::is_credential_card(wire));
        assert!(super::super::credential_request::SignedBody::parse(wire, "card").is_err());
        assert!(super::super::access_request::SignedBody::parse(wire, "card").is_err());
        assert!(serde_json::from_slice::<super::super::envelope::Card>(wire).is_err());
        assert!(!is_declaration_card(include_bytes!(
            "../../tests/fixtures/credential-request-v1/card.json"
        )));
        assert!(SignedBody::open(wire, "settle", &key("mac_public_key")).is_err());
        for (field, value) in [
            ("protocol", serde_json::json!("apassy-credential-request")),
            ("v", serde_json::json!(2)),
            ("part", serde_json::json!("settle")),
        ] {
            let mut w: serde_json::Value = serde_json::from_slice(wire).unwrap();
            w[field] = value;
            let bytes = serde_json::to_vec(&w).unwrap();
            assert!(SignedBody::open(&bytes, "card", &key("mac_public_key")).is_err());
        }
        let answer = String::from_utf8(fixture!("approve.json").to_vec()).unwrap();
        for changed in [
            answer.replacen('{', "{\"project_wide\":true,", 1),
            answer.replace("\"approve\"", "\"approve_once\""),
        ] {
            assert!(Answer::parse(changed.as_bytes()).is_err());
        }
    }

    /// A signed card of the right Mac with a change that the Mac never offers.
    #[test]
    fn a_card_that_undoes_an_owner_choice_is_not_valid() {
        type Change = fn(&mut Card);
        let changes: [Change; 9] = [
            |c| c.before.as_mut().unwrap().sources.environment = "owner".into(),
            |c| c.before.as_mut().unwrap().sources.reversibility = "owner".into(),
            |c| c.before.as_mut().unwrap().values.project = "another-shop".into(),
            |c| c.after.provider = "stripe".into(),
            |c| {
                c.before = None;
                c.after.provider = "stripe".into();
            },
            |c| c.after.project = String::new(),
            |c| c.item.uuid = "7f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b".into(),
            |c| c.after.environment = "dev".into(),
            |c| c.found.risk = Some("none".into()),
        ];
        assert!(body().validate().is_ok());
        for (index, change) in changes.into_iter().enumerate() {
            let mut card = body();
            change(&mut card);
            assert!(card.validate().is_err(), "{index}");
        }
    }

    #[test]
    fn the_effects_come_from_the_values() {
        let texts = |card: &Card| -> Vec<(bool, String)> {
            card.effects()
                .unwrap()
                .into_iter()
                .map(|e| (e.weaker, e.text))
                .collect()
        };
        let has = |list: &[(bool, String)], weaker, part: &str| {
            list.iter().any(|(w, t)| *w == weaker && t.contains(part))
        };
        let mut card = body();
        let lower = texts(&card);
        assert!(has(&lower, true, "production checks no longer apply"));
        assert!(has(&lower, true, "without asking you"));
        assert!(has(&lower, false, "gives no permission"));
        assert!(has(&lower, false, "are removed"));
        // Without a declaration the credential counts as the most sensitive one.
        card.before = None;
        assert_eq!(texts(&card), lower);
        // What Apassy found counts, whatever the agent says.
        card.found.environment = Some("staging".into());
        assert!(has(&texts(&card), true, "signs of a stricter value"));
        // Read-only production has a lower bar than other production: that is a warning.
        let mut card = body();
        card.after = card.before.as_ref().unwrap().values.clone();
        card.after.scope = "read-only".into();
        assert!(has(&texts(&card), true, "read-only access"));
        // The same values: the approval still confirms what was a guess.
        card.after.scope = "admin".into();
        assert!(has(&texts(&card), true, "Guessed values become confirmed"));
        // Nothing gets weaker: no warning.
        let owner = || "owner".to_owned();
        card.before.as_mut().unwrap().sources = Sources {
            environment: owner(),
            risk: owner(),
            scope: owner(),
            reversibility: owner(),
        };
        assert!(texts(&card).iter().all(|(weaker, _)| !weaker));
    }

    #[test]
    fn another_device_key_never_verifies() {
        let card = vector();
        let answer = Answer::parse(fixture!("approve.json")).unwrap();
        let other = DeviceKey::generate().unwrap();
        assert_eq!(
            answer.verify(&card, other.public_key(), answer.time),
            Err(Error::Signature)
        );
    }
}
