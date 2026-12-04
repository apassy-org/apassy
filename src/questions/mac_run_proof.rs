//! Remote Mac run grants reuse only an already owner-pinned standalone writer.
//!
//! A generic Questions membership, mutable trusted-device row, or relay response is
//! never enrollment. Each operation reloads the device-local protected authority;
//! unsupported memberships must answer on the requesting Mac or an enrolled phone.

use crate::broker::approvals::{CheckMethod, OwnerProof};
use crate::companion::crypto::verify_ecdsa;
use crate::relay::membership::{questions_membership, this_device};
use crate::sync::standalone_authority::Authority;
use crate::sync::standalone_store::{StoredCredentials, platform_load_authenticated};
use crate::sync::{decode_b64u, encode_b64u};
use crate::vault::{TrustedDevice, TrustedDeviceKind, Vault};

use super::answer::{
    AnswerError, OpenedQuestion, PreparedAnswer, prepare_answer, remote_owner_action,
};
use super::client::QuestionsClient;
use super::envelope::{Choice, answer_string};

const MAGIC: &[u8] = b"AMR2";
const SIGNATURE_BYTES: usize = 3309;
const DOMAIN: &[u8] = b"apassy.owner.mac-run.v2.mldsa65\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Enrollment,
    Context,
    Signature,
    Stale,
}

/// The fields are private: the protected co-key cannot sign arbitrary messages or
/// another approval role through this API.
pub(crate) struct MacRunTranscript(Vec<u8>);
impl MacRunTranscript {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) fn load_local_authority(
    vault: &Vault,
    team: &str,
) -> Result<(StoredCredentials, TrustedDevice), Error> {
    if vault
        .standalone_sync_requires_enrollment()
        .map_err(|_| Error::Enrollment)?
    {
        return Err(Error::Enrollment);
    }
    let membership = questions_membership(vault)
        .map_err(|_| Error::Enrollment)?
        .filter(|membership| membership.team_id == team)
        .ok_or(Error::Enrollment)?;
    let me = this_device(vault, &membership)
        .map_err(|_| Error::Enrollment)?
        .ok_or(Error::Enrollment)?;
    if me.relay_devices.get(team) != Some(&membership.device_id) {
        return Err(Error::Enrollment);
    }
    let held = platform_load_authenticated(
        &membership.relay_url,
        team,
        membership.device_id,
        &membership.public_key,
    )
    .map_err(|_| Error::Enrollment)?
    .ok_or(Error::Enrollment)?;
    if held.authority.pin().scope.origin != membership.relay_url
        || held.authority.pin().scope.team_id != team
        || !held.authority.authorizes_writer(
            membership.device_id,
            &membership.public_key,
            &held.writer.public_key(),
        )
    {
        return Err(Error::Enrollment);
    }
    Ok((held, me))
}

#[allow(clippy::too_many_arguments)]
fn transcript(
    authority: &Authority,
    vault: &Vault,
    device: &TrustedDevice,
    target: &TrustedDevice,
    team: &str,
    qid: &str,
    choice: &Choice,
    digest: &str,
    time: u64,
) -> Result<(MacRunTranscript, Vec<u8>), Error> {
    if device.kind != TrustedDeviceKind::Mac
        || !choice.needs_owner_check()
        || authority.pin().scope.team_id != team
        || vault
            .trusted_device(&device.uuid)
            .map_err(|_| Error::Context)?
            .as_ref()
            != Some(device)
    {
        return Err(Error::Context);
    }
    if target.kind != TrustedDeviceKind::Mac
        || vault
            .trusted_device(&target.uuid)
            .map_err(|_| Error::Context)?
            .as_ref()
            != Some(target)
    {
        return Err(Error::Context);
    }
    let target_id = *target.relay_devices.get(team).ok_or(Error::Context)?;
    if !authority
        .live_writer(target_id)
        .is_some_and(|writer| writer.identity == encode_b64u(&target.sign_key))
    {
        return Err(Error::Enrollment);
    }
    let id = *device.relay_devices.get(team).ok_or(Error::Context)?;
    let writer = authority.live_writer(id).ok_or(Error::Enrollment)?;
    if writer.identity != encode_b64u(&device.sign_key) {
        return Err(Error::Context);
    }
    let public = decode_b64u(&writer.public_key).ok_or(Error::Enrollment)?;
    let text =
        answer_string(&device.uuid, team, qid, choice, digest, time).ok_or(Error::Context)?;
    let vault_id = vault.sync_identity().map_err(|_| Error::Context)?.vault_id;
    let pin = authority.pin();
    let fields = [
        pin.scope.origin.as_bytes(),
        team.as_bytes(),
        pin.root_sha256.as_bytes(),
        vault_id.as_bytes(),
        device.uuid.as_bytes(),
        device.sign_key.as_slice(),
        public.as_slice(),
        target.uuid.as_bytes(),
        target.sign_key.as_slice(),
        text.as_bytes(),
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
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&target_id.to_be_bytes());
    Ok((MacRunTranscript(bytes), public))
}

/// Capability preflight for the owner UI. This grants no authority; signing repeats
/// the live protected-store and routing checks after the exact local owner check.
pub fn can_approve(
    vault: &Vault,
    opened: &OpenedQuestion,
    choice: &Choice,
) -> Result<(), AnswerError> {
    let (held, me) = load_local_authority(vault, &opened.team_id)
        .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    transcript(
        &held.authority,
        vault,
        &me,
        &opened.asker,
        &opened.team_id,
        &opened.record.qid,
        choice,
        &opened.card.digest,
        opened.record.created_at,
    )
    .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    Ok(())
}

/// Called under the live vault guard after a fresh LOCAL owner proof for this exact
/// displayed card and action. The signature combines the existing request signature
/// with a separately domain-bound proof by the independently enrolled writer co-key.
#[allow(clippy::too_many_arguments)]
pub fn prepare_mac_run(
    vault: &Vault,
    client: &QuestionsClient,
    opened: &OpenedQuestion,
    by: &str,
    choice: Choice,
    time: u64,
    proof: Option<OwnerProof>,
    epoch: &[u8; 32],
) -> Result<(PreparedAnswer, Vec<u8>), AnswerError> {
    let prepared = prepare_answer(opened, by, choice, time)?;
    let expected = remote_owner_action(opened, &prepared.choice).ok_or(AnswerError::NotOffered)?;
    let proof = proof.ok_or(AnswerError::NeedsOwnerCheck)?;
    if !matches!(
        proof.method(),
        CheckMethod::TouchId | CheckMethod::Passphrase | CheckMethod::Polkit
    ) || vault.is_locked()
        || &vault.epoch() != epoch
    {
        return Err(AnswerError::NeedsOwnerCheck);
    }
    proof
        .check(&expected, epoch)
        .map_err(|_| AnswerError::NeedsOwnerCheck)?;
    if opened.record.expires_at <= time || client.team_id() != opened.team_id {
        return Err(AnswerError::Expired);
    }
    let device = vault
        .trusted_device(by)
        .map_err(|_| AnswerError::Gone)?
        .ok_or(AnswerError::Gone)?;
    if device.sign_key != client.public_key()
        || device.relay_devices.get(&opened.team_id).copied() != client.device_id()
    {
        return Err(AnswerError::PostQuantumEnrollmentRequired);
    }
    let (held, me) = load_local_authority(vault, &opened.team_id)
        .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    if me != device || held.authority.pin().scope.origin != client.origin() {
        return Err(AnswerError::PostQuantumEnrollmentRequired);
    }
    let (message, public) = transcript(
        &held.authority,
        vault,
        &device,
        &opened.asker,
        &opened.team_id,
        &prepared.qid,
        &prepared.choice,
        &prepared.digest,
        time,
    )
    .map_err(|_| AnswerError::PostQuantumEnrollmentRequired)?;
    if held.writer.public_key_bytes() != public {
        return Err(AnswerError::PostQuantumEnrollmentRequired);
    }
    let legacy = client
        .sign(prepared.text.as_bytes())
        .map_err(|_| AnswerError::Sign)?;
    let pq = held
        .writer
        .sign_mac_run(&message)
        .map_err(|_| AnswerError::Sign)?;
    let signature = combine(&legacy, &pq).ok_or(AnswerError::Sign)?;
    // Recheck the proof after protected storage access, before returning sendable bytes.
    proof
        .check(&expected, epoch)
        .map_err(|_| AnswerError::NeedsOwnerCheck)?;
    Ok((prepared, signature))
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

/// Refresh the exact existing standalone enrollment through a new authenticated
/// challenge/sign-in. Never reuse a cached bearer as evidence of current authority.
/// The caller must not hold the vault mutex while this performs network I/O.
fn refresh(membership: &crate::vault::RelayMembership) -> Result<(), Error> {
    crate::sync::RelayMember::from_membership(membership)
        .map_err(|_| Error::Enrollment)?
        .refresh_standalone_authority()
        .map_err(|_| Error::Enrollment)
}

/// The authority gate's two-phase receiver check. Snapshot the live route, refresh
/// its signed writer registry over authenticated transport without the vault mutex,
/// then recheck the epoch and exact snapshot before verifying the queued answer.
#[allow(clippy::too_many_arguments)]
pub fn verify_mac_run_live(
    shared: &crate::broker::SharedVault,
    epoch: &[u8; 32],
    device_uuid: &str,
    team: &str,
    qid: &str,
    choice: &Choice,
    digest: &str,
    time: u64,
    signature: &[u8],
) -> Result<(), Error> {
    with_fresh_authority(
        shared,
        epoch,
        device_uuid,
        team,
        |vault, authority, device, target| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |time| time.as_secs());
            if time.saturating_add(60) < now || time > now.saturating_add(60) {
                return Err(Error::Stale);
            }
            verify_with(
                authority, vault, device, target, team, qid, choice, digest, time, signature,
            )
        },
    )
}

/// Shared freshness mechanism, not a proof codec. The callback runs under the live
/// vault guard with the freshly read, independently rooted registry and unchanged
/// sender/local-target rows. Each role must reconstruct and verify its own transcript.
pub(crate) fn with_fresh_authority<T>(
    shared: &crate::broker::SharedVault,
    epoch: &[u8; 32],
    device_uuid: &str,
    team: &str,
    verify: impl FnOnce(&Vault, &Authority, &TrustedDevice, &TrustedDevice) -> Result<T, Error>,
) -> Result<T, Error> {
    let (membership, device, local) = {
        let guard = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let vault = guard
            .as_ref()
            .filter(|v| !v.is_locked() && &v.epoch() == epoch)
            .ok_or(Error::Context)?;
        let (_, local) = load_local_authority(vault, team)?;
        let membership = questions_membership(vault)
            .map_err(|_| Error::Enrollment)?
            .filter(|m| m.team_id == team)
            .ok_or(Error::Enrollment)?;
        let device = vault
            .trusted_device(device_uuid)
            .map_err(|_| Error::Context)?
            .ok_or(Error::Context)?;
        (membership, device, local)
    };
    refresh(&membership)?;
    let guard = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let vault = guard
        .as_ref()
        .filter(|v| !v.is_locked() && &v.epoch() == epoch)
        .ok_or(Error::Context)?;
    let current = questions_membership(vault)
        .map_err(|_| Error::Enrollment)?
        .ok_or(Error::Enrollment)?;
    if current.team_id != membership.team_id
        || current.relay_url != membership.relay_url
        || current.device_id != membership.device_id
        || current.public_key != membership.public_key
        || current.pin != membership.pin
        || current.alt != membership.alt
        || this_device(vault, &current)
            .map_err(|_| Error::Context)?
            .as_ref()
            != Some(&local)
    {
        return Err(Error::Context);
    }
    if vault
        .trusted_device(device_uuid)
        .map_err(|_| Error::Context)?
        .as_ref()
        != Some(&device)
    {
        return Err(Error::Context);
    }
    let (held, current_local) = load_local_authority(vault, team)?;
    if current_local != local {
        return Err(Error::Context);
    }
    verify(vault, &held.authority, &device, &local)
}

#[allow(clippy::too_many_arguments)]
fn verify_with(
    authority: &Authority,
    vault: &Vault,
    device: &TrustedDevice,
    target: &TrustedDevice,
    team: &str,
    qid: &str,
    choice: &Choice,
    digest: &str,
    time: u64,
    signature: &[u8],
) -> Result<(), Error> {
    let (message, public) = transcript(
        authority, vault, device, target, team, qid, choice, digest, time,
    )?;
    let bytes = signature.strip_prefix(MAGIC).ok_or(Error::Signature)?;
    let (&length, bytes) = bytes.split_first().ok_or(Error::Signature)?;
    let length = usize::from(length);
    if !(8..=72).contains(&length) || bytes.len() != length + SIGNATURE_BYTES {
        return Err(Error::Signature);
    }
    let (legacy, pq) = bytes.split_at(length);
    let text =
        answer_string(&device.uuid, team, qid, choice, digest, time).ok_or(Error::Context)?;
    if !verify_ecdsa(&device.sign_key, text.as_bytes(), legacy) {
        return Err(Error::Signature);
    }
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, public)
        .verify(message.as_bytes(), pq)
        .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::DeviceKey;
    use crate::sync::standalone_authority::{
        Action, Record, RootPin, Scope, SigningKey, Writer, root_fingerprint,
    };

    const TEAM: &str = "t_abcdefgh23";
    const QID: &str = "00112233445566778899aabbccddeeff";
    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_790_000_000;

    struct Fixture {
        _dir: tempfile::TempDir,
        vault: Vault,
        root: SigningKey,
        signer: SigningKey,
        identity: DeviceKey,
        authority: Authority,
        sender: TrustedDevice,
        target: TrustedDevice,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut vault =
                Vault::create(&dir.path().join("vault.db"), "synthetic-mac-run-pass").unwrap();
            vault.unlock("synthetic-mac-run-pass").unwrap();
            let root = SigningKey::generate().unwrap();
            let signer = SigningKey::generate().unwrap();
            let receiver_signer = SigningKey::generate().unwrap();
            let identity = DeviceKey::generate().unwrap();
            let receiver_identity = DeviceKey::generate().unwrap();
            let pin = RootPin::new(
                Scope::new("https://standalone.example", TEAM).unwrap(),
                1,
                &root_fingerprint(&root.public_key()).unwrap(),
            )
            .unwrap();
            let first = root
                .sign_record(
                    Record::bootstrap(
                        &pin,
                        Writer {
                            device_id: 7,
                            identity: encode_b64u(identity.public_key()),
                            public_key: signer.public_key(),
                        },
                        None,
                    )
                    .unwrap(),
                )
                .unwrap();
            let mut authority = Authority::bootstrap(pin, &root.public_key(), &[first]).unwrap();
            let add = root
                .sign_record(
                    authority
                        .next_record(Action::Add {
                            writer: Writer {
                                device_id: 8,
                                identity: encode_b64u(receiver_identity.public_key()),
                                public_key: receiver_signer.public_key(),
                            },
                        })
                        .unwrap(),
                )
                .unwrap();
            authority.apply(&[add]).unwrap();
            let sender_id = "00000000-0000-4000-8000-000000000001";
            let target_id = "00000000-0000-4000-8000-000000000002";
            vault
                .register_trusted_device(
                    sender_id,
                    "Sender",
                    TrustedDeviceKind::Mac,
                    identity.public_key(),
                    None,
                )
                .unwrap();
            vault
                .set_trusted_device_relay_id(sender_id, TEAM, 7)
                .unwrap();
            vault
                .register_trusted_device(
                    target_id,
                    "Receiver",
                    TrustedDeviceKind::Mac,
                    receiver_identity.public_key(),
                    None,
                )
                .unwrap();
            vault
                .set_trusted_device_relay_id(target_id, TEAM, 8)
                .unwrap();
            let sender = vault.trusted_device(sender_id).unwrap().unwrap();
            let target = vault.trusted_device(target_id).unwrap().unwrap();
            Self {
                _dir: dir,
                vault,
                root,
                signer,
                identity,
                authority,
                sender,
                target,
            }
        }
        fn proof(&self) -> Vec<u8> {
            let (message, _) = transcript(
                &self.authority,
                &self.vault,
                &self.sender,
                &self.target,
                TEAM,
                QID,
                &Choice::ApproveOnce,
                DIGEST,
                NOW,
            )
            .unwrap();
            let text = answer_string(
                &self.sender.uuid,
                TEAM,
                QID,
                &Choice::ApproveOnce,
                DIGEST,
                NOW,
            )
            .unwrap();
            combine(
                &self.identity.sign(text.as_bytes()).unwrap(),
                &self.signer.sign_mac_run(&message).unwrap(),
            )
            .unwrap()
        }
        fn verify(&self, proof: &[u8]) -> Result<(), Error> {
            verify_with(
                &self.authority,
                &self.vault,
                &self.sender,
                &self.target,
                TEAM,
                QID,
                &Choice::ApproveOnce,
                DIGEST,
                NOW,
                proof,
            )
        }
    }

    #[test]
    fn current_writer_proof_binds_mac_run_role_target_action_and_current_mapping() {
        let mut f = Fixture::new();
        let proof = f.proof();
        f.verify(&proof).unwrap();
        let text =
            answer_string(&f.sender.uuid, TEAM, QID, &Choice::ApproveOnce, DIGEST, NOW).unwrap();
        assert_eq!(
            f.verify(&f.identity.sign(text.as_bytes()).unwrap()),
            Err(Error::Signature)
        );
        let mut other_role = proof.clone();
        other_role[..4].copy_from_slice(b"APQ2");
        assert_eq!(f.verify(&other_role), Err(Error::Signature));
        assert!(
            verify_with(
                &f.authority,
                &f.vault,
                &f.sender,
                &f.target,
                TEAM,
                QID,
                &Choice::ApproveAsProduction,
                DIGEST,
                NOW,
                &proof
            )
            .is_err()
        );
        assert!(
            verify_with(
                &f.authority,
                &f.vault,
                &f.sender,
                &f.target,
                TEAM,
                "other-qid",
                &Choice::ApproveOnce,
                DIGEST,
                NOW,
                &proof
            )
            .is_err()
        );
        assert!(
            verify_with(
                &f.authority,
                &f.vault,
                &f.sender,
                &f.sender,
                TEAM,
                QID,
                &Choice::ApproveOnce,
                DIGEST,
                NOW,
                &proof
            )
            .is_err()
        );
        assert!(
            verify_with(
                &f.authority,
                &f.vault,
                &f.sender,
                &f.target,
                TEAM,
                QID,
                &Choice::Deny,
                DIGEST,
                NOW,
                &proof
            )
            .is_err()
        );
        // A live vault remap must not keep accepting an old cached device row.
        f.vault
            .set_trusted_device_relay_id(&f.sender.uuid, TEAM, 9)
            .unwrap();
        assert_eq!(f.verify(&proof), Err(Error::Context));
    }

    #[test]
    fn ordinary_preparation_rechecks_target_after_preflight_and_fresh_owner_check() {
        use crate::broker::approvals::{
            AnswerKind, OwnerCheck, OwnerGate, PendingRun, QuestionInfo,
        };
        use crate::questions::{Card, QuestionRecord};
        use crate::vault::{MembershipPurpose, RelayMembership};
        use std::collections::BTreeSet;
        use std::sync::{Arc, Mutex};

        let mut f = Fixture::new();
        test_support::install();
        crate::sync::standalone_store::platform_store_authenticated(
            "https://standalone.example",
            TEAM,
            7,
            f.identity.public_key(),
            f.authority.pin(),
            f.authority.root_public_key(),
            f.authority.records(),
            &f.signer,
            Some(&f.root),
        )
        .unwrap();
        let membership = RelayMembership {
            team_id: TEAM.into(),
            relay_url: "https://standalone.example".into(),
            device_id: 7,
            public_key: f.identity.public_key().to_vec(),
            key_pkcs8: f.identity.pkcs8().unwrap().clone(),
            purposes: BTreeSet::from([MembershipPurpose::Questions]),
            created_at: NOW,
            pin: None,
            alt: vec![],
        };
        f.vault.add_relay_membership(&membership).unwrap();
        f.vault.set_questions_team(TEAM).unwrap();
        let client = QuestionsClient::from_membership(&membership).unwrap();
        let run = PendingRun {
            id: 1,
            agent: "Synthetic agent".into(),
            command: vec!["synthetic".into()],
            cwd: "/tmp".into(),
            env_names: vec!["SYNTHETIC_KEY".into()],
            purpose: "Synthetic operation".into(),
            risk: "owner check".into(),
            user_request: "Run the synthetic operation".into(),
            request_source: "synthetic fixture".into(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo {
                valid_answers: vec![AnswerKind::Once],
                ..Default::default()
            },
        };
        let card = Card::from_run(QID, &f.target.uuid, &f.target.name, NOW, &run);
        let opened = OpenedQuestion {
            team_id: TEAM.into(),
            record: QuestionRecord {
                qid: QID.into(),
                seq: 1,
                to: "member".into(),
                from_device_id: 8,
                from_device_name: f.target.name.clone(),
                key_id: String::new(),
                nonce: String::new(),
                ciphertext: String::new(),
                created_at: NOW,
                expires_at: NOW + 300,
                state: "open".into(),
                settled_at: None,
                settle: None,
            },
            card,
            run,
            asker: f.target.clone(),
        };
        can_approve(&f.vault, &opened, &Choice::ApproveOnce).unwrap();
        let shared = Arc::new(Mutex::new(Some(f.vault)));
        let gate = OwnerGate::new(Arc::clone(&shared), None);
        let action = remote_owner_action(&opened, &Choice::ApproveOnce).unwrap();
        let proof = gate
            .authorize(
                action.clone(),
                OwnerCheck::passphrase("synthetic-mac-run-pass"),
            )
            .unwrap();
        {
            let guard = shared.lock().unwrap();
            let vault = guard.as_ref().unwrap();
            let (prepared, signature) = prepare_mac_run(
                vault,
                &client,
                &opened,
                &f.sender.uuid,
                Choice::ApproveOnce,
                NOW,
                Some(proof),
                &vault.epoch(),
            )
            .unwrap();
            verify_with(
                &f.authority,
                vault,
                &f.sender,
                &f.target,
                TEAM,
                QID,
                &prepared.choice,
                &prepared.digest,
                NOW,
                &signature,
            )
            .unwrap();
        }
        let proof = gate
            .authorize(
                action.clone(),
                OwnerCheck::passphrase("synthetic-mac-run-pass"),
            )
            .unwrap();
        {
            let guard = shared.lock().unwrap();
            let vault = guard.as_ref().unwrap();
            let mut substituted = opened.clone();
            // Same displayed asker name, qid and run; a different authenticated target.
            substituted.asker = f.sender.clone();
            assert_eq!(
                prepare_mac_run(
                    vault,
                    &client,
                    &substituted,
                    &f.sender.uuid,
                    Choice::ApproveOnce,
                    NOW,
                    Some(proof),
                    &vault.epoch()
                )
                .unwrap_err(),
                AnswerError::NeedsOwnerCheck
            );
        }
        let proof = gate
            .authorize(action, OwnerCheck::passphrase("synthetic-mac-run-pass"))
            .unwrap();
        let mut guard = shared.lock().unwrap();
        let vault = guard.as_mut().unwrap();
        // The target changed after the UI preflight and after the local owner check.
        vault
            .set_trusted_device_relay_id(&f.target.uuid, TEAM, 9)
            .unwrap();
        assert_eq!(
            prepare_mac_run(
                vault,
                &client,
                &opened,
                &f.sender.uuid,
                Choice::ApproveOnce,
                NOW,
                Some(proof),
                &vault.epoch()
            )
            .unwrap_err(),
            AnswerError::PostQuantumEnrollmentRequired
        );
    }

    #[test]
    fn a_live_registry_revocation_ends_previously_valid_mac_run_authority() {
        let mut f = Fixture::new();
        let proof = f.proof();
        f.verify(&proof).unwrap();
        let revoke = f
            .root
            .sign_record(
                f.authority
                    .next_record(Action::Revoke { device_id: 7 })
                    .unwrap(),
            )
            .unwrap();
        f.authority.apply(&[revoke]).unwrap();
        assert_eq!(f.verify(&proof), Err(Error::Enrollment));
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Synthetic standalone enrollment through the real owner-check and protected-store APIs.
    use crate::{
        broker::{
            SharedVault,
            approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof},
        },
        connect::{DeviceKeyError, DeviceKeyStore, MemoryKeyStore},
        sync::{
            RelayEnableReport, RelaySync, SyncError,
            standalone_bootstrap::PendingBootstrap,
            standalone_store::{ScopedDeviceKeyStore, register_platform_store},
        },
        vault::Vault,
    };
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex, OnceLock},
    };

    #[derive(Default)]
    struct Keys(Mutex<BTreeMap<String, Arc<MemoryKeyStore>>>);
    impl ScopedDeviceKeyStore for Keys {
        fn for_key(&self, account: &str) -> Result<Arc<dyn DeviceKeyStore>, DeviceKeyError> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .entry(account.into())
                .or_default()
                .clone())
        }
    }
    struct Fixture {
        _dir: tempfile::TempDir,
        _keys: Arc<Keys>,
    }
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    pub fn install() {
        FIXTURE.get_or_init(|| {
            let dir = tempfile::TempDir::new().unwrap();
            let keys = Arc::new(Keys::default());
            // The store requires 0700 and creates this private child itself; tempfile's
            // outer directory mode is platform/umask dependent.
            register_platform_store(dir.path().join("protected"), keys.clone()).unwrap();
            Fixture {
                _dir: dir,
                _keys: keys,
            }
        });
    }
    /// Move the same unlocked vault instance through the app owner gate, retaining its epoch.
    pub fn with_owner<T>(
        vault: &mut Vault,
        pass: &str,
        action: OwnerAction,
        f: impl FnOnce(&SharedVault, &OwnerProof) -> T,
    ) -> T {
        // Vault holds an exclusive sidecar lock for its whole lifetime. A placeholder
        // must use another disposable file, never reopen the already-held real vault.
        let scratch = tempfile::TempDir::new().unwrap();
        let placeholder = Vault::create(&scratch.path().join("placeholder.db"), pass).unwrap();
        let held = std::mem::replace(vault, placeholder);
        let shared: SharedVault = Arc::new(Mutex::new(Some(held)));
        let gate = OwnerGate::new(shared.clone(), None);
        let proof = gate
            .authorize(action, OwnerCheck::passphrase(pass))
            .unwrap();
        let result = f(&shared, &proof);
        *vault = shared.lock().unwrap().take().unwrap();
        result
    }
    pub fn create_team(
        sync: &RelaySync,
        vault: &mut Vault,
        pass: &str,
        name: &str,
        code: &str,
        device: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        install();
        let scope = crate::sync::sha256_hex(
            format!("{}:{}:{code}", sync.config().url, vault.path().display()).as_bytes(),
        );
        let pending = PendingBootstrap::load_or_new(&sync.config().relay_url()?, &scope)?;
        with_owner(vault, pass, pending.action(), |shared, proof| {
            sync.create_team_standalone_shared(
                shared,
                |_| true,
                name,
                code,
                device,
                &pending,
                proof,
            )
        })
    }
}
