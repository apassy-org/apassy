//! Credential-only remote Mac grants by the existing protected standalone writer.
//! No generic membership, phone approval or Mac-run proof can enter this scope.
use super::answer::AnswerError;
use super::client::QuestionsClient;
use super::credential_request::{Answer, AnswerValue, Choice, VerifiedCard};
use super::mac_run_proof::{Error, load_local_authority, with_fresh_authority};
use crate::broker::SharedVault;
use crate::broker::approvals::{CheckMethod, OwnerAction, OwnerProof};
use crate::companion::crypto::verify_ecdsa;
use crate::sync::standalone_authority::Authority;
use crate::sync::{decode_b64u, encode_b64u, sha256_hex};
use crate::vault::{TrustedDevice, TrustedDeviceKind, Vault};

const MAGIC: &[u8] = b"AMC2";
const DOMAIN: &[u8] = b"apassy.owner.mac-credential-save.v2.mldsa65\0";
const SIGNATURE_BYTES: usize = 3309;
pub const MAX_PROOF_BYTES: usize = 4 + 1 + 72 + SIGNATURE_BYTES;
pub(crate) struct MacCredentialTranscript(Vec<u8>);
impl MacCredentialTranscript {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

fn target(vault: &Vault, card: &VerifiedCard) -> Result<TrustedDevice, Error> {
    let target = vault
        .trusted_device(&card.card.asker.device)
        .map_err(|_| Error::Context)?
        .ok_or(Error::Context)?;
    if target.kind != TrustedDeviceKind::Mac
        || target.relay_devices.get(&card.card.team_id) != Some(&card.card.asker.relay_device_id)
        || vault.sync_identity().map_err(|_| Error::Context)?.vault_id != card.card.vault_id
    {
        return Err(Error::Context);
    }
    Ok(target)
}

/// The exact form consent: card identity, target key, value digests and expiry, never values.
pub fn owner_action(
    vault: &Vault,
    card: &VerifiedCard,
    answer: &Answer,
) -> Result<OwnerAction, AnswerError> {
    let target = target(vault, card).map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    Ok(OwnerAction::SaveRemoteCredential {
        qid: card.card.qid.clone(),
        digest: card.digest.clone(),
        asker: card.card.asker.name.clone(),
        name: card.card.name.clone(),
        values_digest: answer.values_digest.clone(),
        expires_at: card.card.expires_at,
        target_key: target.sign_key,
    })
}

fn transcript(
    authority: &Authority,
    vault: &Vault,
    sender: &TrustedDevice,
    receiver: &TrustedDevice,
    card: &VerifiedCard,
    answer: &Answer,
) -> Result<(MacCredentialTranscript, Vec<u8>), Error> {
    let team = &card.card.team_id;
    if sender.kind != TrustedDeviceKind::Mac
        || receiver.kind != TrustedDeviceKind::Mac
        || sender.uuid == receiver.uuid
        || sender.uuid != answer.by
        || answer.v != 3
        || answer.kind != Choice::Save
        || target(vault, card)? != *receiver
        || authority.pin().scope.team_id != *team
        || vault
            .trusted_device(&sender.uuid)
            .map_err(|_| Error::Context)?
            .as_ref()
            != Some(sender)
    {
        return Err(Error::Context);
    }
    let sender_id = *sender.relay_devices.get(team).ok_or(Error::Context)?;
    let receiver_id = *receiver.relay_devices.get(team).ok_or(Error::Context)?;
    let writer = authority.live_writer(sender_id).ok_or(Error::Enrollment)?;
    if writer.identity != encode_b64u(&sender.sign_key)
        || !authority
            .live_writer(receiver_id)
            .is_some_and(|w| w.identity == encode_b64u(&receiver.sign_key))
    {
        return Err(Error::Enrollment);
    }
    let public = decode_b64u(&writer.public_key).ok_or(Error::Enrollment)?;
    let message = answer.message(card).map_err(|_| Error::Context)?;
    let pin = authority.pin();
    let fields = [
        pin.scope.origin.as_bytes(),
        team.as_bytes(),
        pin.root_sha256.as_bytes(),
        card.card.vault_id.as_bytes(),
        sender.uuid.as_bytes(),
        sender.sign_key.as_slice(),
        public.as_slice(),
        receiver.uuid.as_bytes(),
        receiver.sign_key.as_slice(),
        message.as_slice(),
    ];
    let mut bytes = DOMAIN.to_vec();
    for field in fields {
        if field.is_empty() || field.len() > 65_536 {
            return Err(Error::Context);
        }
        bytes.extend_from_slice(&(field.len() as u32).to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes.extend_from_slice(&pin.epoch.to_be_bytes());
    bytes.extend_from_slice(&sender_id.to_be_bytes());
    bytes.extend_from_slice(&receiver_id.to_be_bytes());
    Ok((MacCredentialTranscript(bytes), public))
}

pub fn can_save(
    vault: &Vault,
    card: &VerifiedCard,
    by: &str,
    values: Vec<AnswerValue>,
    now: u64,
) -> Result<OwnerAction, AnswerError> {
    let mut answer = Answer::prepare(card, by, Choice::Save, values, now)
        .map_err(|_| AnswerError::Unbuildable)?;
    answer.v = 3;
    let (held, sender) = load_local_authority(vault, &card.card.team_id)
        .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    if sender.uuid != by {
        return Err(AnswerError::PostQuantumEnrollmentRequired);
    }
    let receiver = target(vault, card).map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    transcript(&held.authority, vault, &sender, &receiver, card, &answer)
        .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    owner_action(vault, card, &answer)
}

pub fn prepare_live(
    shared: &SharedVault,
    epoch: &[u8; 32],
    client: &QuestionsClient,
    card: &VerifiedCard,
    by: &str,
    values: Vec<AnswerValue>,
    proof: Option<OwnerProof>,
) -> Result<Answer, AnswerError> {
    let proof = proof.ok_or(AnswerError::NeedsOwnerCheck)?;
    with_fresh_authority(
        shared,
        epoch,
        by,
        &card.card.team_id,
        |vault, authority, sender, local| {
            Ok((|| {
                let now = super::worker::unix_now();
                let mut answer = Answer::prepare(card, by, Choice::Save, values, now)
                    .map_err(|_| AnswerError::Unbuildable)?;
                answer.v = 3;
                let expected = owner_action(vault, card, &answer)?;
                if !matches!(
                    proof.method(),
                    CheckMethod::TouchId | CheckMethod::Passphrase | CheckMethod::Polkit
                ) {
                    return Err(AnswerError::NeedsOwnerCheck);
                }
                proof
                    .check(&expected, epoch)
                    .map_err(|_| AnswerError::NeedsOwnerCheck)?;
                if sender != local
                    || client.team_id() != card.card.team_id
                    || client.origin() != authority.pin().scope.origin
                    || client.public_key() != sender.sign_key
                    || client.device_id() != sender.relay_devices.get(&card.card.team_id).copied()
                {
                    return Err(AnswerError::PostQuantumEnrollmentRequired);
                }
                let receiver =
                    target(vault, card).map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
                let (message, public) =
                    transcript(authority, vault, sender, &receiver, card, &answer)
                        .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
                let (held, current) = load_local_authority(vault, &card.card.team_id)
                    .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
                if current != *sender || held.writer.public_key_bytes() != public {
                    return Err(AnswerError::PostQuantumEnrollmentRequired);
                }
                let legacy = client
                    .sign(&answer.message(card).map_err(|_| AnswerError::Unbuildable)?)
                    .map_err(|_| AnswerError::Sign)?;
                let pq = held
                    .writer
                    .sign_mac_credential(&message)
                    .map_err(|_| AnswerError::Sign)?;
                answer.signature = encode_b64u(&combine(&legacy, &pq).ok_or(AnswerError::Sign)?);
                proof
                    .check(&expected, epoch)
                    .map_err(|_| AnswerError::NeedsOwnerCheck)?;
                answer
                    .check(card, super::worker::unix_now())
                    .map_err(|_| AnswerError::Expired)?;
                Ok(answer)
            })())
        },
    )
    .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?
}

fn combine(legacy: &[u8], pq: &[u8]) -> Option<Vec<u8>> {
    if !(8..=72).contains(&legacy.len()) || pq.len() != SIGNATURE_BYTES {
        return None;
    }
    let mut proof = MAGIC.to_vec();
    proof.push(legacy.len() as u8);
    proof.extend_from_slice(legacy);
    proof.extend_from_slice(pq);
    Some(proof)
}

fn verify_with(
    authority: &Authority,
    vault: &Vault,
    sender: &TrustedDevice,
    receiver: &TrustedDevice,
    card: &VerifiedCard,
    answer: &Answer,
    now: u64,
) -> Result<(), Error> {
    answer.check(card, now).map_err(|_| Error::Stale)?;
    let (message, public) = transcript(authority, vault, sender, receiver, card, answer)?;
    let proof = decode_b64u(&answer.signature).ok_or(Error::Signature)?;
    if encode_b64u(&proof) != answer.signature {
        return Err(Error::Signature);
    }
    let bytes = proof.strip_prefix(MAGIC).ok_or(Error::Signature)?;
    let (&n, bytes) = bytes.split_first().ok_or(Error::Signature)?;
    let n = usize::from(n);
    if !(8..=72).contains(&n) || bytes.len() != n + SIGNATURE_BYTES {
        return Err(Error::Signature);
    }
    let (legacy, pq) = bytes.split_at(n);
    if !verify_ecdsa(
        &sender.sign_key,
        &answer.message(card).map_err(|_| Error::Context)?,
        legacy,
    ) {
        return Err(Error::Signature);
    }
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, public)
        .verify(message.as_bytes(), pq)
        .map_err(|_| Error::Signature)
}

/// A nonforgeable in-process result of fresh network readback. Apply rechecks the
/// current protected authority and the exact message while holding the vault lock.
pub(crate) struct VerifiedMacCredential {
    epoch: [u8; 32],
    message_digest: String,
    signature: String,
}
pub(crate) fn verify_live(
    shared: &SharedVault,
    epoch: &[u8; 32],
    card: &VerifiedCard,
    answer: &Answer,
    relay_device: u64,
) -> Result<VerifiedMacCredential, Error> {
    with_fresh_authority(
        shared,
        epoch,
        &answer.by,
        &card.card.team_id,
        |vault, authority, sender, receiver| {
            if sender.relay_devices.get(&card.card.team_id) != Some(&relay_device) {
                return Err(Error::Context);
            }
            verify_with(
                authority,
                vault,
                sender,
                receiver,
                card,
                answer,
                super::worker::unix_now(),
            )?;
            Ok(VerifiedMacCredential {
                epoch: *epoch,
                message_digest: sha256_hex(&answer.message(card).map_err(|_| Error::Context)?),
                signature: answer.signature.clone(),
            })
        },
    )
}
impl VerifiedMacCredential {
    pub(crate) fn check(
        &self,
        vault: &Vault,
        card: &VerifiedCard,
        answer: &Answer,
        sender: &TrustedDevice,
    ) -> Result<(), Error> {
        if vault.epoch() != self.epoch
            || self.signature != answer.signature
            || self.message_digest != sha256_hex(&answer.message(card).map_err(|_| Error::Context)?)
        {
            return Err(Error::Context);
        }
        let (held, receiver) = load_local_authority(vault, &card.card.team_id)?;
        verify_with(
            &held.authority,
            vault,
            sender,
            &receiver,
            card,
            answer,
            super::worker::unix_now(),
        )
    }
}
