//! Owner-pinned authority for ordinary self-hosted vault sync.
//!
//! A relay transports these records but cannot choose the root. The full root hash
//! must come from an independently owner-approved QR, local node action or protected
//! operator enrollment. Neither a successful bearer login nor a TLS peer is that
//! approval. P-256 identities and historical vault/head bytes remain unchanged.

use std::fmt;

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::relay_crypto::{
    HeadFields, SignedHead, decode_b64u, encode_b64u, is_hash_hex, sha256_hex, valid_team_id,
    valid_vault_id,
};
use super::{SignerPolicy, SyncSignerKey};

pub const VERSION: u16 = 2;
pub const PUBLIC_KEY_BYTES: usize = 1952;
pub const SIGNATURE_BYTES: usize = 3309;
pub const MAX_PRIVATE_KEY_BYTES: usize = 4096;
pub const MAX_RECORD_BYTES: usize = 8192;
pub const MAX_RECORDS: usize = 128;
pub const MAX_LOG_BYTES: usize = 1024 * 1024;
pub const MAX_WRITERS: usize = 64;
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const RECORD_DOMAIN: &[u8] = b"apassy.standalone-sync.authority.v2.mldsa65\0";
const LOGIN_DOMAIN: &[u8] = b"apassy.standalone-sync.login.v2.mldsa65\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityError {
    Invalid,
    Limit,
    RootMismatch,
    ScopeMismatch,
    InvalidSignature,
    RollbackOrFork,
    WriterConflict,
    KeyUnavailable,
}
impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "Invalid standalone sync authority data.",
            Self::Limit => "Standalone sync authority exceeds its bounded capacity.",
            Self::RootMismatch => "Standalone sync owner root does not match the approved pin.",
            Self::ScopeMismatch => "Standalone sync authority belongs to another scope or epoch.",
            Self::InvalidSignature => "Standalone sync authority signature does not verify.",
            Self::RollbackOrFork => "Standalone sync authority rolled back or forked.",
            Self::WriterConflict => {
                "Standalone sync writer identity conflicts with enrolled authority."
            }
            Self::KeyUnavailable => "Standalone sync private key is unavailable.",
        })
    }
}
impl std::error::Error for AuthorityError {}
pub type Result<T> = std::result::Result<T, AuthorityError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub origin: String,
    pub team_id: String,
}
impl Scope {
    pub fn new(origin: &str, team_id: &str) -> Result<Self> {
        let scope = Self {
            origin: origin.to_owned(),
            team_id: team_id.to_owned(),
        };
        scope.validate()?;
        Ok(scope)
    }
    pub fn validate(&self) -> Result<()> {
        if self.origin.len() > 2048
            || !valid_team_id(&self.team_id)
            || !super::RelayUrl::parse(&self.origin).is_ok_and(|url| url.as_str() == self.origin)
        {
            return Err(AuthorityError::Invalid);
        }
        Ok(())
    }
}

/// The independently approved root and its exact scope. Constructing/deserializing
/// this value validates syntax only; it is NEVER evidence of owner approval itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootPin {
    pub scope: Scope,
    pub epoch: u64,
    pub root_sha256: String,
}
impl RootPin {
    pub fn new(scope: Scope, epoch: u64, root_sha256: &str) -> Result<Self> {
        let pin = Self {
            scope,
            epoch,
            root_sha256: root_sha256.to_owned(),
        };
        pin.validate()?;
        Ok(pin)
    }
    pub fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        if self.epoch == 0 || self.epoch > i64::MAX as u64 || !is_hash_hex(&self.root_sha256) {
            return Err(AuthorityError::Invalid);
        }
        Ok(())
    }
}

fn public_key(text: &str) -> Result<Vec<u8>> {
    if text.len() != 2603 {
        return Err(AuthorityError::Invalid);
    }
    decode_b64u(text)
        .filter(|bytes| bytes.len() == PUBLIC_KEY_BYTES)
        .ok_or(AuthorityError::Invalid)
}
fn identity(text: &str) -> Result<Vec<u8>> {
    if text.len() != 87 {
        return Err(AuthorityError::Invalid);
    }
    let bytes = decode_b64u(text).ok_or(AuthorityError::Invalid)?;
    if bytes.len() != 65 || bytes[0] != 4 || p256::PublicKey::from_sec1_bytes(&bytes).is_err() {
        return Err(AuthorityError::Invalid);
    }
    Ok(bytes)
}
/// Full SHA-256 of raw ML-DSA-65 public key bytes, for independent QR/bootstrap pins.
pub fn root_fingerprint(root_public_key: &str) -> Result<String> {
    Ok(sha256_hex(&public_key(root_public_key)?))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Writer {
    pub device_id: u64,
    /// Original immutable P-256 public identity, canonical base64url.
    pub identity: String,
    /// Device-only ML-DSA-65 co-key, canonical base64url.
    pub public_key: String,
}
impl Writer {
    pub fn validate(&self) -> Result<()> {
        if self.device_id == 0 || self.device_id > i64::MAX as u64 {
            return Err(AuthorityError::Invalid);
        }
        identity(&self.identity)?;
        public_key(&self.public_key)?;
        Ok(())
    }
}

/// The owner-approved exact historical head. It authenticates existing bytes;
/// it does not claim that their original P-256 signature was post-quantum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub vault_id: String,
    pub version: u64,
    pub head_sha256: String,
}
impl Checkpoint {
    pub fn validate(&self) -> Result<()> {
        if !valid_vault_id(&self.vault_id)
            || self.version == 0
            || self.version > i64::MAX as u64
            || !is_hash_hex(&self.head_sha256)
        {
            return Err(AuthorityError::Invalid);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Bootstrap {
        writer: Writer,
        checkpoint: Option<Checkpoint>,
    },
    Add {
        writer: Writer,
    },
    Revoke {
        device_id: u64,
    },
    Checkpoint {
        checkpoint: Checkpoint,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u16,
    pub scope: Scope,
    pub epoch: u64,
    pub sequence: u64,
    pub previous: String,
    pub action: Action,
}
impl Record {
    pub fn bootstrap(
        pin: &RootPin,
        writer: Writer,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self> {
        pin.validate()?;
        let record = Self {
            version: VERSION,
            scope: pin.scope.clone(),
            epoch: pin.epoch,
            sequence: 1,
            previous: ZERO_HASH.to_owned(),
            action: Action::Bootstrap { writer, checkpoint },
        };
        record.validate()?;
        Ok(record)
    }
    pub fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        if self.version != VERSION
            || self.epoch == 0
            || self.epoch > i64::MAX as u64
            || self.sequence == 0
            || self.sequence > i64::MAX as u64
            || !is_hash_hex(&self.previous)
        {
            return Err(AuthorityError::Invalid);
        }
        match &self.action {
            Action::Bootstrap { writer, checkpoint } => {
                if self.sequence != 1 || self.previous != ZERO_HASH {
                    return Err(AuthorityError::Invalid);
                }
                writer.validate()?;
                if let Some(checkpoint) = checkpoint {
                    checkpoint.validate()?;
                }
            }
            Action::Add { writer } => writer.validate()?,
            Action::Revoke { device_id } if *device_id == 0 || *device_id > i64::MAX as u64 => {
                return Err(AuthorityError::Invalid);
            }
            Action::Revoke { .. } => {}
            Action::Checkpoint { checkpoint } => checkpoint.validate()?,
        }
        if self.sequence == 1 && !matches!(self.action, Action::Bootstrap { .. }) {
            return Err(AuthorityError::Invalid);
        }
        Ok(())
    }
    /// Fixed field order, explicit action tag, no optional unrecognized fields.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|_| AuthorityError::Invalid)?;
        if json.len() > MAX_RECORD_BYTES {
            return Err(AuthorityError::Limit);
        }
        let mut bytes = RECORD_DOMAIN.to_vec();
        bytes.extend_from_slice(&json);
        Ok(bytes)
    }
    pub fn hash(&self) -> Result<String> {
        Ok(sha256_hex(&self.signing_bytes()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRecord {
    pub record: Record,
    pub signature: String,
}
impl SignedRecord {
    /// Exact canonical JSON only: whitespace, duplicate/unknown fields, alternate
    /// field order, padding and noncanonical numbers are not a second wire encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(AuthorityError::Limit);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| AuthorityError::Invalid)?;
        if value.encode()? != bytes {
            return Err(AuthorityError::Invalid);
        }
        Ok(value)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.record.validate()?;
        signature(&self.signature)?;
        let bytes = serde_json::to_vec(self).map_err(|_| AuthorityError::Invalid)?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(AuthorityError::Limit);
        }
        Ok(bytes)
    }
    pub fn hash(&self) -> Result<String> {
        self.record.hash()
    }
    fn verify(&self, root: &[u8]) -> Result<()> {
        self.encode()?;
        verify(root, &self.record.signing_bytes()?, &self.signature)
    }
}
fn signature(text: &str) -> Result<Vec<u8>> {
    if text.len() != 4412 {
        return Err(AuthorityError::Invalid);
    }
    decode_b64u(text)
        .filter(|bytes| bytes.len() == SIGNATURE_BYTES)
        .ok_or(AuthorityError::Invalid)
}
fn verify(public: &[u8], message: &[u8], proof: &str) -> Result<()> {
    if public.len() != PUBLIC_KEY_BYTES {
        return Err(AuthorityError::Invalid);
    }
    UnparsedPublicKey::new(&ML_DSA_65, public)
        .verify(message, &signature(proof)?)
        .map_err(|_| AuthorityError::InvalidSignature)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnrolledWriter {
    writer: Writer,
    revoked: bool,
}

/// Verified state is deliberately not Deserialize: reopen reconstructs it from a
/// locally pinned root and its validated signed log, not a relay's asserted roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pin: RootPin,
    root_public_key: String,
    records: Vec<SignedRecord>,
    writers: Vec<EnrolledWriter>,
    checkpoint: Option<Checkpoint>,
    sequence: u64,
    head_hash: String,
}
impl Authority {
    pub fn bootstrap(
        pin: RootPin,
        root_public_key: &str,
        records: &[SignedRecord],
    ) -> Result<Self> {
        pin.validate()?;
        if root_fingerprint(root_public_key)? != pin.root_sha256 {
            return Err(AuthorityError::RootMismatch);
        }
        if records.is_empty() {
            return Err(AuthorityError::Invalid);
        }
        let mut authority = Self {
            pin,
            root_public_key: root_public_key.to_owned(),
            records: Vec::new(),
            writers: Vec::new(),
            checkpoint: None,
            sequence: 0,
            head_hash: ZERO_HASH.to_owned(),
        };
        authority.apply(records)?;
        Ok(authority)
    }
    pub fn pin(&self) -> &RootPin {
        &self.pin
    }
    pub fn root_pin(&self) -> &RootPin {
        &self.pin
    }
    pub fn root_public_key(&self) -> &str {
        &self.root_public_key
    }
    pub fn records(&self) -> &[SignedRecord] {
        &self.records
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }
    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref()
    }
    pub fn writer(&self, device_id: u64) -> Option<&Writer> {
        self.writers
            .iter()
            .find(|w| w.writer.device_id == device_id)
            .map(|w| &w.writer)
    }
    pub fn live_writer(&self, device_id: u64) -> Option<&Writer> {
        self.writers
            .iter()
            .find(|w| w.writer.device_id == device_id && !w.revoked)
            .map(|w| &w.writer)
    }
    pub fn authorizes_writer(&self, device_id: u64, legacy: &[u8], pq: &str) -> bool {
        self.live_writer(device_id)
            .is_some_and(|writer| writer.identity == encode_b64u(legacy) && writer.public_key == pq)
    }
    /// An isolated owner signature may only retire this exact known immutable
    /// writer. It conveys no roster, sequence, checkpoint or authorization update.
    pub(crate) fn verify_retirement_receipt(
        &self,
        signed: &SignedRecord,
        device_id: u64,
    ) -> Result<()> {
        if self.writer(device_id).is_none()
            || signed.record.action != (Action::Revoke { device_id })
        {
            return Err(AuthorityError::WriterConflict);
        }
        if signed.record.scope != self.pin.scope || signed.record.epoch != self.pin.epoch {
            return Err(AuthorityError::ScopeMismatch);
        }
        signed.verify(&public_key(&self.root_public_key)?)?;
        let enrollment = self
            .records
            .iter()
            .find(|signed| match &signed.record.action {
                Action::Bootstrap { writer, .. } | Action::Add { writer } => {
                    writer.device_id == device_id
                }
                _ => false,
            });
        if !enrollment.is_some_and(|entry| signed.record.sequence > entry.record.sequence) {
            return Err(AuthorityError::RollbackOrFork);
        }
        if signed.record.sequence <= self.sequence {
            let known = self
                .records
                .get((signed.record.sequence - 1) as usize)
                .ok_or(AuthorityError::RollbackOrFork)?;
            if known.hash()? != signed.hash()? {
                return Err(AuthorityError::RollbackOrFork);
            }
        }
        Ok(())
    }
    pub fn next_record(&self, action: Action) -> Result<Record> {
        let record = Record {
            version: VERSION,
            scope: self.pin.scope.clone(),
            epoch: self.pin.epoch,
            sequence: self.sequence.checked_add(1).ok_or(AuthorityError::Limit)?,
            previous: self.head_hash.clone(),
            action,
        };
        record.validate()?;
        Ok(record)
    }
    /// Apply a complete log prefix plus successors, or just consecutive successors.
    /// Every supplied record is verified; exact accepted retries are harmless. A
    /// failed batch changes no authority, checkpoint, revocation or persisted log.
    pub fn apply(&mut self, records: &[SignedRecord]) -> Result<()> {
        if records.len() > MAX_RECORDS {
            return Err(AuthorityError::Limit);
        }
        if records
            .last()
            .is_some_and(|last| last.record.sequence < self.sequence)
        {
            return Err(AuthorityError::RollbackOrFork);
        }
        let root = public_key(&self.root_public_key)?;
        let mut candidate = self.clone();
        let mut input_bytes = 0usize;
        let mut previous_input: Option<u64> = None;
        for signed in records {
            let bytes = signed.encode()?;
            input_bytes = input_bytes
                .checked_add(bytes.len())
                .ok_or(AuthorityError::Limit)?;
            if input_bytes > MAX_LOG_BYTES {
                return Err(AuthorityError::Limit);
            }
            signed.verify(&root)?;
            let record = &signed.record;
            if record.scope != candidate.pin.scope || record.epoch != candidate.pin.epoch {
                return Err(AuthorityError::ScopeMismatch);
            }
            if previous_input.is_some_and(|sequence| record.sequence != sequence + 1) {
                return Err(AuthorityError::RollbackOrFork);
            }
            previous_input = Some(record.sequence);
            let hash = record.hash()?;
            if record.sequence <= candidate.sequence {
                let known = candidate
                    .records
                    .get((record.sequence - 1) as usize)
                    .ok_or(AuthorityError::RollbackOrFork)?;
                if known.hash()? != hash {
                    return Err(AuthorityError::RollbackOrFork);
                }
                continue;
            }
            if record.sequence != candidate.sequence + 1 || record.previous != candidate.head_hash {
                return Err(AuthorityError::RollbackOrFork);
            }
            if candidate.records.len() >= MAX_RECORDS {
                return Err(AuthorityError::Limit);
            }
            match &record.action {
                Action::Bootstrap { writer, checkpoint } => {
                    if candidate.sequence != 0 {
                        return Err(AuthorityError::RollbackOrFork);
                    }
                    candidate.add(writer)?;
                    candidate.checkpoint = checkpoint.clone();
                }
                Action::Add { writer } => candidate.add(writer)?,
                Action::Revoke { device_id } => {
                    let enrolled = candidate
                        .writers
                        .iter_mut()
                        .find(|w| w.writer.device_id == *device_id)
                        .ok_or(AuthorityError::WriterConflict)?;
                    if enrolled.revoked {
                        return Err(AuthorityError::WriterConflict);
                    }
                    enrolled.revoked = true;
                }
                Action::Checkpoint { checkpoint } => {
                    if candidate.checkpoint.as_ref().is_some_and(|old| {
                        old.vault_id != checkpoint.vault_id
                            || checkpoint.version < old.version
                            || (checkpoint.version == old.version
                                && checkpoint.head_sha256 != old.head_sha256)
                    }) {
                        return Err(AuthorityError::RollbackOrFork);
                    }
                    candidate.checkpoint = Some(checkpoint.clone());
                }
            }
            candidate.sequence = record.sequence;
            candidate.head_hash = hash;
            candidate.records.push(signed.clone());
            candidate.check_revocation_capacity(MAX_RECORDS, MAX_LOG_BYTES)?;
        }
        // Retrying the current exact record is idempotent; an older advertised
        // head was refused before processing and cannot reduce local knowledge.
        let size = serde_json::to_vec(&candidate.records)
            .map_err(|_| AuthorityError::Invalid)?
            .len();
        if size > MAX_LOG_BYTES {
            return Err(AuthorityError::Limit);
        }
        *self = candidate;
        Ok(())
    }
    /// Every accepted prefix retains room to revoke all its live writers. Use the
    /// widest permitted sequence so decimal growth cannot consume the byte reserve.
    fn check_revocation_capacity(&self, record_limit: usize, byte_limit: usize) -> Result<()> {
        let mut count = self.records.len();
        let mut bytes = serde_json::to_vec(&self.records)
            .map_err(|_| AuthorityError::Invalid)?
            .len();
        let signature = encode_b64u(&[0; SIGNATURE_BYTES]);
        for enrolled in self.writers.iter().filter(|writer| !writer.revoked) {
            let revocation = SignedRecord {
                record: Record {
                    version: VERSION,
                    scope: self.pin.scope.clone(),
                    epoch: self.pin.epoch,
                    sequence: i64::MAX as u64,
                    previous: ZERO_HASH.to_owned(),
                    action: Action::Revoke {
                        device_id: enrolled.writer.device_id,
                    },
                },
                signature: signature.clone(),
            };
            count = count.checked_add(1).ok_or(AuthorityError::Limit)?;
            // The existing serialized array includes its brackets; each appended
            // signed revocation needs its own bytes and one separating comma.
            bytes = bytes
                .checked_add(revocation.encode()?.len() + 1)
                .ok_or(AuthorityError::Limit)?;
        }
        if count > record_limit || bytes > byte_limit {
            return Err(AuthorityError::Limit);
        }
        Ok(())
    }
    fn add(&mut self, writer: &Writer) -> Result<()> {
        writer.validate()?;
        if self.writers.len() >= MAX_WRITERS {
            return Err(AuthorityError::Limit);
        }
        if self.writers.iter().any(|w| {
            w.writer.device_id == writer.device_id
                || w.writer.identity == writer.identity
                || w.writer.public_key == writer.public_key
        }) {
            return Err(AuthorityError::WriterConflict);
        }
        self.writers.push(EnrolledWriter {
            writer: writer.clone(),
            revoked: false,
        });
        Ok(())
    }
    pub fn signer_policy(&self) -> SignerPolicy {
        let mut policy = SignerPolicy::default();
        for enrolled in &self.writers {
            // Every entry passed shape validation before it entered this state.
            let legacy = identity(&enrolled.writer.identity).expect("validated writer identity");
            let pq = public_key(&enrolled.writer.public_key).expect("validated writer co-key");
            if enrolled.revoked {
                policy.left.push(legacy.clone());
            } else {
                policy.accepted.push(legacy.clone());
            }
            policy.pq.push(SyncSignerKey {
                identity: legacy,
                public_key: pq,
            });
        }
        policy
    }
    /// Verify a private retirement request only for a terminally revoked writer
    /// and a prefix that included its enrollment but no post-retirement history.
    pub fn verify_retirement_request(
        &self,
        device_id: u64,
        authority_head: &str,
        nonce: &str,
        proof: &str,
    ) -> bool {
        let Some(writer) = self.writer(device_id) else {
            return false;
        };
        let enrolled = self
            .records
            .iter()
            .find_map(|record| match &record.record.action {
                Action::Bootstrap { writer, .. } | Action::Add { writer }
                    if writer.device_id == device_id =>
                {
                    Some(record.record.sequence)
                }
                _ => None,
            });
        let revoked = self
            .records
            .iter()
            .find_map(|record| match record.record.action {
                Action::Revoke { device_id: target } if target == device_id => {
                    Some(record.record.sequence)
                }
                _ => None,
            });
        let known = self.records.iter().find_map(|record| {
            record
                .hash()
                .is_ok_and(|hash| hash == authority_head)
                .then_some(record.record.sequence)
        });
        let (Some(enrolled), Some(revoked), Some(known)) = (enrolled, revoked, known) else {
            return false;
        };
        if known < enrolled || known > revoked {
            return false;
        }
        let Ok(message) = retirement_message(&self.pin, writer, authority_head, nonce) else {
            return false;
        };
        let Ok(public) = public_key(&writer.public_key) else {
            return false;
        };
        verify(&public, &message, proof).is_ok()
    }

    pub fn verify_login(
        &self,
        device_id: u64,
        nonce: &str,
        authority_head: &str,
        proof: &str,
    ) -> bool {
        if authority_head != self.head_hash {
            return false;
        }
        let Some(writer) = self.live_writer(device_id) else {
            return false;
        };
        let Ok(message) = login_message(&self.pin.scope, device_id, nonce, authority_head) else {
            return false;
        };
        public_key(&writer.public_key).is_ok_and(|key| verify(&key, &message, proof).is_ok())
    }
    pub fn verify_head(&self, head: &SignedHead) -> bool {
        self.live_writer(head.fields.device_id)
            .is_some_and(|writer| self.verify_writer_head(writer, head))
    }
    /// Only for a hash-linked historical entry under an independently accepted head.
    /// Revoked writers never pass `verify_head` or `verify_login`.
    pub fn verify_historical_head(&self, head: &SignedHead) -> bool {
        self.writer(head.fields.device_id)
            .is_some_and(|writer| self.verify_writer_head(writer, head))
    }
    fn verify_writer_head(&self, writer: &Writer, head: &SignedHead) -> bool {
        head.fields.team_id == self.pin.scope.team_id
            && public_key(&writer.public_key).is_ok_and(|key| head.verify_pq(&key))
    }
    pub fn is_checkpoint(&self, head: &SignedHead) -> bool {
        let canonical = HeadFields::parse_v2(&head.text).or_else(|| HeadFields::parse(&head.text));
        canonical.as_ref() == Some(&head.fields)
            && head.fields.team_id == self.pin.scope.team_id
            && self.checkpoint.as_ref().is_some_and(|checkpoint| {
                checkpoint.vault_id == head.fields.vault_id
                    && checkpoint.version == head.fields.version
                    && checkpoint.head_sha256 == head.hash()
            })
    }
}

/// Length-prefixed fields make an unambiguous exact origin/team/device/nonce/current
/// authority binding. The authority hash already commits to its epoch and root log.
/// Typed, role-specific possession proof for a private terminal retirement receipt.
/// No part of this message authorizes login, roster access, or a vault operation.
pub fn retirement_message(
    pin: &RootPin,
    writer: &Writer,
    authority_head: &str,
    nonce: &str,
) -> Result<Vec<u8>> {
    pin.validate()?;
    writer.validate()?;
    if !is_hash_hex(authority_head)
        || nonce.len() != 43
        || decode_b64u(nonce).is_none_or(|bytes| bytes.len() != 32 || encode_b64u(&bytes) != nonce)
    {
        return Err(AuthorityError::Invalid);
    }
    let mut bytes = b"apassy.standalone-sync.retirement.v2.mldsa65\0".to_vec();
    for field in [
        pin.scope.origin.as_bytes(),
        pin.scope.team_id.as_bytes(),
        pin.root_sha256.as_bytes(),
        writer.identity.as_bytes(),
        writer.public_key.as_bytes(),
        authority_head.as_bytes(),
        nonce.as_bytes(),
    ] {
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes.extend_from_slice(&pin.epoch.to_be_bytes());
    bytes.extend_from_slice(&writer.device_id.to_be_bytes());
    if bytes.len() > 8192 {
        return Err(AuthorityError::Limit);
    }
    Ok(bytes)
}

pub fn login_message(
    scope: &Scope,
    device_id: u64,
    nonce: &str,
    authority_head: &str,
) -> Result<Vec<u8>> {
    scope.validate()?;
    if device_id == 0
        || device_id > i64::MAX as u64
        || !is_hash_hex(authority_head)
        || nonce.is_empty()
        || nonce.len() > 128
        || decode_b64u(nonce).is_none_or(|bytes| bytes.len() != 32)
    {
        return Err(AuthorityError::Invalid);
    }
    let mut bytes = LOGIN_DOMAIN.to_vec();
    for field in [
        scope.origin.as_bytes(),
        scope.team_id.as_bytes(),
        nonce.as_bytes(),
        authority_head.as_bytes(),
    ] {
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes.extend_from_slice(&device_id.to_be_bytes());
    Ok(bytes)
}

/// Protected device-local software co-key. It never replaces the historical P-256
/// membership key and is never placed in a synced snapshot or a public registry.
pub struct SigningKey(PqdsaKeyPair);
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey([redacted])")
    }
}
impl SigningKey {
    pub fn generate() -> Result<Self> {
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map(Self)
            .map_err(|_| AuthorityError::KeyUnavailable)
    }
    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PRIVATE_KEY_BYTES {
            return Err(AuthorityError::Invalid);
        }
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, bytes)
            .map(Self)
            .map_err(|_| AuthorityError::KeyUnavailable)
    }
    pub fn pkcs8(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = self
            .0
            .to_pkcs8v1()
            .map_err(|_| AuthorityError::KeyUnavailable)?;
        if bytes.as_ref().len() > MAX_PRIVATE_KEY_BYTES {
            return Err(AuthorityError::Limit);
        }
        Ok(Zeroizing::new(bytes.as_ref().to_vec()))
    }
    pub fn public_key(&self) -> String {
        encode_b64u(self.public_key_bytes())
    }
    pub fn public_key_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }
    fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut proof = vec![0; SIGNATURE_BYTES];
        let written = self
            .0
            .sign(message, &mut proof)
            .map_err(|_| AuthorityError::KeyUnavailable)?;
        if written != SIGNATURE_BYTES {
            return Err(AuthorityError::KeyUnavailable);
        }
        Ok(proof)
    }
    /// A remote Mac run grant, after the Questions caller checked its fresh local
    /// owner proof. The typed transcript binds the separate Mac-run role and target.
    pub(crate) fn sign_mac_run(
        &self,
        message: &crate::questions::mac_run_proof::MacRunTranscript,
    ) -> Result<Vec<u8>> {
        self.sign_bytes(message.as_bytes())
    }

    /// Credential-only typed co-signature; no arbitrary bytes or other approval role.
    pub(crate) fn sign_mac_credential(
        &self,
        message: &crate::questions::mac_credential_proof::MacCredentialTranscript,
    ) -> Result<Vec<u8>> {
        self.sign_bytes(message.as_bytes())
    }

    pub fn sign_record(&self, record: Record) -> Result<SignedRecord> {
        let signature = encode_b64u(&self.sign_bytes(&record.signing_bytes()?)?);
        let signed = SignedRecord { record, signature };
        signed.encode()?;
        Ok(signed)
    }
    pub fn sign_login(
        &self,
        scope: &Scope,
        device_id: u64,
        nonce: &str,
        authority_head: &str,
    ) -> Result<String> {
        Ok(encode_b64u(&self.sign_bytes(&login_message(
            scope,
            device_id,
            nonce,
            authority_head,
        )?)?))
    }
    /// Sign only the bounded standalone QR enrollment transcript. Callers must
    /// construct and independently compare the complete pairing transcript.
    pub(crate) fn sign_standalone_pairing(&self, message: &[u8]) -> Result<String> {
        const DOMAIN: &[u8] = b"apassy.standalone-sync.pairing.v2\0";
        if !message.starts_with(DOMAIN) || message.len() <= DOMAIN.len() {
            return Err(AuthorityError::Invalid);
        }
        if message.len() > 8192 {
            return Err(AuthorityError::Limit);
        }
        Ok(encode_b64u(&self.sign_bytes(message)?))
    }

    /// Sign a bounded standalone creation transcript with its distinct role domain.
    pub(crate) fn sign_bootstrap_request(&self, message: &[u8]) -> Result<String> {
        const DOMAIN: &[u8] = b"apassy.standalone-connect.v2\0";
        if !message.starts_with(DOMAIN) || message.len() <= DOMAIN.len() {
            return Err(AuthorityError::Invalid);
        }
        if message.len() > 8192 {
            return Err(AuthorityError::Limit);
        }
        Ok(encode_b64u(&self.sign_bytes(message)?))
    }

    /// Sign a typed private retirement request with this enrolled co-key only.
    pub fn sign_retirement(
        &self,
        pin: &RootPin,
        writer: &Writer,
        authority_head: &str,
        nonce: &str,
    ) -> Result<String> {
        if self.public_key() != writer.public_key {
            return Err(AuthorityError::WriterConflict);
        }
        let message = retirement_message(pin, writer, authority_head, nonce)?;
        Ok(encode_b64u(&self.sign_bytes(&message)?))
    }

    pub fn sign_head(&self, fields: HeadFields) -> Result<SignedHead> {
        if !fields.is_valid() {
            return Err(AuthorityError::Invalid);
        }
        let text = fields.text_v2();
        let signature = self.sign_bytes(text.as_bytes())?;
        Ok(SignedHead {
            fields,
            text,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{DeviceKey, NO_PREVIOUS};

    const TEAM: &str = "t_abcdefgh23";
    const VAULT: &str = "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77";
    fn key(seed: u8) -> SigningKey {
        SigningKey(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[seed; 32]).unwrap())
    }
    struct Fixture {
        owner: SigningKey,
        key: SigningKey,
        legacy: DeviceKey,
        authority: Authority,
    }
    fn fixture(checkpoint: Option<Checkpoint>) -> Fixture {
        let owner = key(1);
        let co_key = key(2);
        let legacy = DeviceKey::generate().unwrap();
        let scope = Scope::new("https://node.example.test:8444", TEAM).unwrap();
        let pin = RootPin::new(scope, 1, &root_fingerprint(&owner.public_key()).unwrap()).unwrap();
        let writer = Writer {
            device_id: 7,
            identity: legacy.public_key_b64u(),
            public_key: co_key.public_key(),
        };
        let record = owner
            .sign_record(Record::bootstrap(&pin, writer, checkpoint).unwrap())
            .unwrap();
        let authority = Authority::bootstrap(pin, &owner.public_key(), &[record]).unwrap();
        Fixture {
            owner,
            key: co_key,
            legacy,
            authority,
        }
    }
    fn fields() -> HeadFields {
        HeadFields {
            vault_id: VAULT.into(),
            version: 1,
            snapshot_sha256: sha256_hex(b"synthetic snapshot"),
            size: 18,
            previous: NO_PREVIOUS.into(),
            team_id: TEAM.into(),
            device_id: 7,
            time: 1_790_000_000,
        }
    }

    #[test]
    fn retirement_proof_is_private_scoped_and_limited_to_own_enrolled_prefix() {
        let mut f = fixture(None);
        let writer = f.authority.writer(7).unwrap().clone();
        let enrolled_head = f.authority.head_hash().to_owned();
        let nonce = encode_b64u(&[9; 32]);
        let proof = f
            .key
            .sign_retirement(f.authority.pin(), &writer, &enrolled_head, &nonce)
            .unwrap();
        assert!(
            !f.authority
                .verify_retirement_request(7, &enrolled_head, &nonce, &proof),
            "live writer has no retirement capability"
        );
        assert!(
            key(9)
                .sign_retirement(f.authority.pin(), &writer, &enrolled_head, &nonce)
                .is_err()
        );
        let revoke = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Revoke { device_id: 7 })
                    .unwrap(),
            )
            .unwrap();
        f.authority.apply(&[revoke]).unwrap();
        assert!(
            f.authority
                .verify_retirement_request(7, &enrolled_head, &nonce, &proof)
        );
        assert!(
            !f.authority
                .verify_retirement_request(8, &enrolled_head, &nonce, &proof)
        );
        assert!(!f.authority.verify_retirement_request(
            7,
            &enrolled_head,
            &encode_b64u(&[8; 32]),
            &proof
        ));
        assert!(
            !f.authority
                .verify_retirement_request(7, ZERO_HASH, &nonce, &proof)
        );
        let mut pin = f.authority.pin().clone();
        pin.scope.origin = "https://substituted.example".into();
        let swapped = f
            .key
            .sign_retirement(&pin, &writer, &enrolled_head, &nonce)
            .unwrap();
        assert!(
            !f.authority
                .verify_retirement_request(7, &enrolled_head, &nonce, &swapped)
        );
        pin = f.authority.pin().clone();
        pin.epoch += 1;
        let swapped = f
            .key
            .sign_retirement(&pin, &writer, &enrolled_head, &nonce)
            .unwrap();
        assert!(
            !f.authority
                .verify_retirement_request(7, &enrolled_head, &nonce, &swapped)
        );
        assert!(
            retirement_message(
                f.authority.pin(),
                &writer,
                &enrolled_head,
                &format!("{nonce}=")
            )
            .is_err()
        );
        let later = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Checkpoint {
                        checkpoint: Checkpoint {
                            vault_id: VAULT.into(),
                            version: 1,
                            head_sha256: sha256_hex(b"synthetic checkpoint"),
                        },
                    })
                    .unwrap(),
            )
            .unwrap();
        f.authority.apply(&[later]).unwrap();
        let post = f
            .key
            .sign_retirement(f.authority.pin(), &writer, f.authority.head_hash(), &nonce)
            .unwrap();
        assert!(
            !f.authority
                .verify_retirement_request(7, f.authority.head_hash(), &nonce, &post),
            "revoked keys cannot query later registry states"
        );
        assert!(
            f.authority
                .verify_retirement_request(7, &enrolled_head, &nonce, &proof)
        );
    }

    #[test]
    fn role_signers_refuse_cross_role_empty_and_oversized_messages() {
        let signer = key(6);
        let pairing = b"apassy.standalone-sync.pairing.v2\0synthetic transcript";
        let bootstrap = b"apassy.standalone-connect.v2\0synthetic transcript";
        assert!(signer.sign_standalone_pairing(pairing).is_ok());
        assert!(signer.sign_bootstrap_request(bootstrap).is_ok());
        assert_eq!(
            signer.sign_standalone_pairing(bootstrap),
            Err(AuthorityError::Invalid)
        );
        assert_eq!(
            signer.sign_bootstrap_request(pairing),
            Err(AuthorityError::Invalid)
        );
        assert_eq!(
            signer.sign_standalone_pairing(b"apassy.standalone-sync.pairing.v2\0"),
            Err(AuthorityError::Invalid)
        );
        assert_eq!(
            signer.sign_bootstrap_request(b"apassy.standalone-connect.v2\0"),
            Err(AuthorityError::Invalid)
        );
        let mut oversized = pairing.to_vec();
        oversized.resize(8193, b'x');
        assert_eq!(
            signer.sign_standalone_pairing(&oversized),
            Err(AuthorityError::Limit)
        );
        let mut oversized = bootstrap.to_vec();
        oversized.resize(8193, b'x');
        assert_eq!(
            signer.sign_bootstrap_request(&oversized),
            Err(AuthorityError::Limit)
        );
    }

    #[test]
    fn standalone_authority_rejects_root_key_scope_and_message_substitution() {
        let f = fixture(None);
        let signed = f.authority.records()[0].clone();
        let other = key(3);
        assert_eq!(
            Authority::bootstrap(
                f.authority.pin().clone(),
                &other.public_key(),
                std::slice::from_ref(&signed)
            ),
            Err(AuthorityError::RootMismatch)
        );
        let mut tampered = signed.clone();
        if let Action::Bootstrap { writer, .. } = &mut tampered.record.action {
            writer.public_key = other.public_key();
        }
        assert_eq!(
            Authority::bootstrap(
                f.authority.pin().clone(),
                &f.owner.public_key(),
                &[tampered]
            ),
            Err(AuthorityError::InvalidSignature)
        );
        for (origin, team, epoch) in [
            ("https://other.example.test:8444", TEAM, 1),
            ("https://node.example.test:8444", "t_bcdefghi23", 1),
            ("https://node.example.test:8444", TEAM, 2),
        ] {
            let mut changed = signed.record.clone();
            changed.scope = Scope::new(origin, team).unwrap();
            changed.epoch = epoch;
            // Even another correctly root-signed record cannot change the approved scope.
            let proof = f.owner.sign_record(changed).unwrap();
            assert_eq!(
                Authority::bootstrap(f.authority.pin().clone(), &f.owner.public_key(), &[proof]),
                Err(AuthorityError::ScopeMismatch)
            );
        }
        let restored = SigningKey::from_pkcs8(&f.key.pkcs8().unwrap()).unwrap();
        assert_eq!(restored.public_key(), f.key.public_key());
        assert!(!format!("{:?}", restored).contains(&f.key.public_key()));
    }

    #[test]
    fn standalone_authority_revocation_is_terminal_and_failed_batches_are_atomic() {
        let mut f = fixture(None);
        let other_legacy = DeviceKey::generate().unwrap();
        let other = key(4);
        let writer = Writer {
            device_id: 8,
            identity: other_legacy.public_key_b64u(),
            public_key: other.public_key(),
        };
        let add = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Add {
                        writer: writer.clone(),
                    })
                    .unwrap(),
            )
            .unwrap();
        let before = f.authority.clone();
        let mut forged = add.clone();
        forged.record.sequence += 1;
        assert!(f.authority.apply(&[add.clone(), forged]).is_err());
        assert_eq!(f.authority, before);
        f.authority.apply(std::slice::from_ref(&add)).unwrap();
        let accepted = f.authority.clone();
        f.authority.apply(&[add]).unwrap();
        assert_eq!(f.authority, accepted, "exact accepted retry is harmless");
        assert_eq!(
            f.authority.apply(before.records()),
            Err(AuthorityError::RollbackOrFork)
        );
        let revoke = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Revoke { device_id: 8 })
                    .unwrap(),
            )
            .unwrap();
        f.authority.apply(&[revoke]).unwrap();
        assert!(f.authority.live_writer(8).is_none());
        assert_eq!(f.authority.writer(8), Some(&writer));
        let resurrect = f
            .owner
            .sign_record(f.authority.next_record(Action::Add { writer }).unwrap())
            .unwrap();
        assert_eq!(
            f.authority.apply(&[resurrect]),
            Err(AuthorityError::WriterConflict)
        );
        let policy = f.authority.signer_policy();
        assert_eq!(policy.accepted, vec![f.legacy.public_key().to_vec()]);
        assert_eq!(policy.left, vec![other_legacy.public_key().to_vec()]);
        assert_eq!(policy.pq.len(), 2);
        let mut fork = f
            .authority
            .next_record(Action::Revoke { device_id: 7 })
            .unwrap();
        fork.previous = ZERO_HASH.into();
        let fork = f.owner.sign_record(fork).unwrap();
        assert_eq!(
            f.authority.apply(&[fork]),
            Err(AuthorityError::RollbackOrFork)
        );
    }

    #[test]
    fn standalone_authority_binds_login_and_heads_to_live_exact_writer() {
        let mut f = fixture(None);
        let nonce = encode_b64u(&[8; 32]);
        let head_hash = f.authority.head_hash().to_owned();
        let signature = f
            .key
            .sign_login(&f.authority.pin().scope, 7, &nonce, &head_hash)
            .unwrap();
        assert!(f.authority.verify_login(7, &nonce, &head_hash, &signature));
        assert!(!f.authority.verify_login(8, &nonce, &head_hash, &signature));
        assert!(
            !f.authority
                .verify_login(7, &encode_b64u(&[9; 32]), &head_hash, &signature)
        );
        assert!(!f.authority.verify_login(7, &nonce, ZERO_HASH, &signature));
        let other_scope = Scope::new("https://other.example.test:8444", TEAM).unwrap();
        let other_signature = f
            .key
            .sign_login(&other_scope, 7, &nonce, &head_hash)
            .unwrap();
        assert!(
            !f.authority
                .verify_login(7, &nonce, &head_hash, &other_signature)
        );
        assert!(
            f.authority
                .authorizes_writer(7, f.legacy.public_key(), &f.key.public_key())
        );
        let head = f.key.sign_head(fields()).unwrap();
        assert!(f.authority.verify_head(&head));
        let reassigned = f
            .key
            .sign_head(HeadFields {
                device_id: 8,
                ..fields()
            })
            .unwrap();
        assert!(!f.authority.verify_head(&reassigned));
        let another_team = f
            .key
            .sign_head(HeadFields {
                team_id: "t_bcdefghi23".into(),
                ..fields()
            })
            .unwrap();
        assert!(!f.authority.verify_head(&another_team));
        let classical = SignedHead::sign(fields(), &f.legacy).unwrap();
        assert!(!f.authority.verify_head(&classical));
        assert!(!f.authority.verify_historical_head(&classical));
        let revoke = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Revoke { device_id: 7 })
                    .unwrap(),
            )
            .unwrap();
        f.authority.apply(&[revoke]).unwrap();
        assert!(!f.authority.verify_login(7, &nonce, &head_hash, &signature));
        assert!(!f.authority.verify_head(&head));
        assert!(f.authority.verify_historical_head(&head));
        assert!(
            !f.authority
                .authorizes_writer(7, f.legacy.public_key(), &f.key.public_key())
        );
    }

    #[test]
    fn standalone_authority_checkpoints_preserve_exact_historical_bytes() {
        let f = fixture(None);
        let historical = SignedHead::sign(fields(), &f.legacy).unwrap();
        let checkpoint = Checkpoint {
            vault_id: VAULT.into(),
            version: 1,
            head_sha256: historical.hash(),
        };
        let mut authority = f.authority;
        assert!(!authority.is_checkpoint(&historical));
        let proof = f
            .owner
            .sign_record(
                authority
                    .next_record(Action::Checkpoint {
                        checkpoint: checkpoint.clone(),
                    })
                    .unwrap(),
            )
            .unwrap();
        authority.apply(&[proof]).unwrap();
        assert!(authority.is_checkpoint(&historical));
        let changed = SignedHead::sign(
            HeadFields {
                snapshot_sha256: sha256_hex(b"changed"),
                ..fields()
            },
            &f.legacy,
        )
        .unwrap();
        assert!(!authority.is_checkpoint(&changed));
        let mut lying_fields = historical.clone();
        lying_fields.fields.version += 1;
        assert!(!authority.is_checkpoint(&lying_fields));
        let mut changed = checkpoint;
        changed.head_sha256 = ZERO_HASH.into();
        let fork = f
            .owner
            .sign_record(
                authority
                    .next_record(Action::Checkpoint {
                        checkpoint: changed,
                    })
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            authority.apply(&[fork]),
            Err(AuthorityError::RollbackOrFork)
        );
        let other_vault = Checkpoint {
            vault_id: "1f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77".into(),
            version: 2,
            head_sha256: ZERO_HASH.into(),
        };
        let mixed = f
            .owner
            .sign_record(
                authority
                    .next_record(Action::Checkpoint {
                        checkpoint: other_vault,
                    })
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            authority.apply(&[mixed]),
            Err(AuthorityError::RollbackOrFork)
        );
    }

    #[test]
    fn standalone_authority_reserves_exact_capacity_to_revoke_every_live_writer() {
        let mut f = fixture(None);
        let second_identity = DeviceKey::generate().unwrap();
        let second_key = key(3);
        let add = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Add {
                        writer: Writer {
                            device_id: 8,
                            identity: second_identity.public_key_b64u(),
                            public_key: second_key.public_key(),
                        },
                    })
                    .unwrap(),
            )
            .unwrap();
        f.authority.apply(&[add]).unwrap();
        let checkpoint = Checkpoint {
            vault_id: VAULT.into(),
            version: 1,
            head_sha256: ZERO_HASH.into(),
        };
        while f.authority.records().len() < MAX_RECORDS - 2 {
            let signed = f
                .owner
                .sign_record(
                    f.authority
                        .next_record(Action::Checkpoint {
                            checkpoint: checkpoint.clone(),
                        })
                        .unwrap(),
                )
                .unwrap();
            f.authority.apply(&[signed]).unwrap();
        }
        // Compute the exact reserved JSON-array byte boundary independently by
        // appending the two widest permitted signed revocations to a fixture copy.
        let mut reserved_log = f.authority.records().to_vec();
        for device_id in [7, 8] {
            let mut record = f
                .authority
                .next_record(Action::Revoke { device_id })
                .unwrap();
            record.sequence = i64::MAX as u64;
            reserved_log.push(SignedRecord {
                record,
                signature: encode_b64u(&[0; SIGNATURE_BYTES]),
            });
        }
        let exact_bytes = serde_json::to_vec(&reserved_log).unwrap().len();
        assert!(exact_bytes < MAX_LOG_BYTES);
        assert_eq!(
            f.authority
                .check_revocation_capacity(MAX_RECORDS, exact_bytes),
            Ok(())
        );
        assert_eq!(
            f.authority
                .check_revocation_capacity(MAX_RECORDS, exact_bytes - 1),
            Err(AuthorityError::Limit)
        );
        assert_eq!(
            f.authority
                .check_revocation_capacity(MAX_RECORDS - 1, MAX_LOG_BYTES),
            Err(AuthorityError::Limit)
        );

        let before = f.authority.clone();
        let overflow = f
            .owner
            .sign_record(
                f.authority
                    .next_record(Action::Checkpoint { checkpoint })
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(f.authority.apply(&[overflow]), Err(AuthorityError::Limit));
        assert_eq!(f.authority, before);
        let retry = f.authority.records().last().unwrap().clone();
        f.authority.apply(&[retry]).unwrap();
        assert_eq!(f.authority, before);
        for device_id in [7, 8] {
            let revoke = f
                .owner
                .sign_record(
                    f.authority
                        .next_record(Action::Revoke { device_id })
                        .unwrap(),
                )
                .unwrap();
            f.authority.apply(std::slice::from_ref(&revoke)).unwrap();
            assert!(f.authority.live_writer(device_id).is_none());
            let revoked = f.authority.clone();
            f.authority.apply(&[revoke]).unwrap();
            assert_eq!(f.authority, revoked);
        }
        assert_eq!(f.authority.records().len(), MAX_RECORDS);
        let reopened = Authority::bootstrap(
            f.authority.pin().clone(),
            &f.owner.public_key(),
            f.authority.records(),
        )
        .unwrap();
        assert_eq!(reopened, f.authority);
    }

    #[test]
    fn standalone_authority_canonical_decoding_and_resource_bounds_are_strict() {
        let f = fixture(None);
        let signed = &f.authority.records()[0];
        let bytes = signed.encode().unwrap();
        assert_eq!(SignedRecord::decode(&bytes).unwrap(), *signed);
        let mut spaced = b" ".to_vec();
        spaced.extend_from_slice(&bytes);
        assert_eq!(SignedRecord::decode(&spaced), Err(AuthorityError::Invalid));
        let mut extra = serde_json::to_value(signed).unwrap();
        extra["verifying_key"] = serde_json::json!("unexpected field");
        assert_eq!(
            SignedRecord::decode(&serde_json::to_vec(&extra).unwrap()),
            Err(AuthorityError::Invalid)
        );
        let mut padded = signed.clone();
        padded.signature.push('=');
        assert_eq!(padded.encode(), Err(AuthorityError::Invalid));
        assert_eq!(
            SignedRecord::decode(&vec![b' '; MAX_RECORD_BYTES + 1]),
            Err(AuthorityError::Limit)
        );
        let mut authority = f.authority.clone();
        assert_eq!(
            authority.apply(&vec![signed.clone(); MAX_RECORDS + 1]),
            Err(AuthorityError::Limit)
        );
        assert_eq!(authority, f.authority);
        assert!(Scope::new("https://node.example.test:8444/", TEAM).is_err());
        assert!(RootPin::new(f.authority.pin().scope.clone(), 0, ZERO_HASH).is_err());
    }
}
