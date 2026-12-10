//! Owner-authorized standalone device pairing over the existing QR capability.
//! No owner secret is serialized. The relay carries proofs and encrypted public logs.
use super::*;
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::questions::{QuestionsClient, envelope::Sealed};
use crate::relay::pairing::PairingChannel;
use crate::sync::encode_b64u;
use crate::sync::standalone_authority::{
    Action, Authority, RootPin, SignedRecord, SigningKey, Writer,
};
use crate::sync::standalone_store;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub public_key: String,
    pub proof: String,
}
impl Enrollment {
    pub fn valid_shape(&self) -> bool {
        decode_b64u(&self.public_key)
            .is_some_and(|k| k.len() == 1952 && encode_b64u(&k) == self.public_key)
            && decode_b64u(&self.proof)
                .is_some_and(|p| p.len() == 3309 && encode_b64u(&p) == self.proof)
    }
    pub fn digest(&self) -> Option<String> {
        self.valid_shape().then(|| {
            sha256_hex(
                format!("apassy.standalone-sync.enrollment.v2\0{}", self.public_key).as_bytes(),
            )
        })
    }
    pub(crate) fn new(
        channel: &PairingChannel,
        recipient: &DeviceKey,
        name: &str,
        writer: &SigningKey,
    ) -> Result<Self, SyncError> {
        let public_key = writer.public_key();
        let message = channel
            .standalone_transcript(recipient.public_key(), name, &public_key)
            .ok_or(SyncError::SafetyMismatch)?;
        let proof = writer.sign_standalone_pairing(&message).map_err(invalid)?;
        Ok(Self { public_key, proof })
    }
    pub(crate) fn verifies(&self, channel: &PairingChannel, recipient: &[u8], name: &str) -> bool {
        if !self.valid_shape() {
            return false;
        }
        let Some(message) = channel.standalone_transcript(recipient, name, &self.public_key) else {
            return false;
        };
        aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::ML_DSA_65,
            decode_b64u(&self.public_key).unwrap(),
        )
        .verify(&message, &decode_b64u(&self.proof).unwrap())
        .is_ok()
    }
}
fn invalid(_: impl std::fmt::Debug) -> SyncError {
    SyncError::StandaloneEnrollmentRequired
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    pin: RootPin,
    root_public_key: String,
    records: Vec<SignedRecord>,
    head: String,
    device_id: u64,
    recipient: String,
    writer: String,
}
impl Handoff {
    fn verify(
        &self,
        origin: &str,
        team: &str,
        id: u64,
        identity: &[u8],
        writer: &SigningKey,
    ) -> Result<Authority, SyncError> {
        if self.pin.scope.origin != origin
            || self.pin.scope.team_id != team
            || self.device_id != id
            || self.recipient != encode_b64u(identity)
            || self.writer != writer.public_key()
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        let authority =
            Authority::bootstrap(self.pin.clone(), &self.root_public_key, &self.records)
                .map_err(invalid)?;
        if !authority
            .records()
            .iter()
            .any(|r| r.hash().is_ok_and(|h| h == self.head))
            || !authority.authorizes_writer(id, identity, &writer.public_key())
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        Ok(authority)
    }
}
const CHUNK: usize = 20 * 1024;
const MAX_PARTS: usize = 53;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    index: usize,
    total: usize,
    hash: String,
    bytes: String,
}
fn questions(session: &Arc<Session>) -> Result<QuestionsClient, SyncError> {
    Ok(QuestionsClient::from_member(
        super::RelayMember::from_session(Arc::clone(session)),
    ))
}
fn send(
    channel: &PairingChannel,
    session: &Arc<Session>,
    link: &PendingLink,
    package: &Handoff,
) -> Result<(), SyncError> {
    // Only the root and authoritative head need the secret channel. Fetching the
    // signed log separately stays authenticated by this exact approved head and
    // avoids consuming one open question per registry page.
    let mut capsule = package.clone();
    capsule.records.clear();
    let bytes = serde_json::to_vec(&capsule).map_err(invalid)?;
    if bytes.len() > 1024 * 1024 {
        return Err(SyncError::StandaloneEnrollmentRequired);
    }
    let total = bytes.len().div_ceil(CHUNK);
    let hash = sha256_hex(&bytes);
    let client = questions(session)?;
    for (index, chunk) in bytes.chunks(CHUNK).enumerate() {
        let part = serde_json::to_vec(&Part {
            index,
            total,
            hash: hash.clone(),
            bytes: encode_b64u(chunk),
        })
        .map_err(invalid)?;
        if part.len() > crate::questions::envelope::MAX_CARD_BYTES {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        let sealed = channel
            .standalone_seal(
                &link.public_key,
                &link.device_name,
                &package.writer,
                index,
                &part,
            )
            .ok_or(SyncError::SafetyMismatch)?;
        match client.post_question(
            &channel.standalone_qid(index),
            "member",
            link.expires_at,
            &sealed,
        ) {
            Ok(_) => {}
            Err(crate::questions::QuestionsError::Relay { status: 409, code })
                if code == "conflict" => {}
            Err(_) => return Err(SyncError::RelayUnreachable),
        }
        // Existing relay policy: only this asking device can settle. Settled
        // ciphertext remains readable for 600 seconds, covering this QR window.
        let published = channel
            .standalone_published(&link.public_key, &link.device_name, &package.writer, index)
            .ok_or(SyncError::SafetyMismatch)?;
        client
            .settle(&channel.standalone_qid(index), &published)
            .map_err(|_| SyncError::RelayUnreachable)?;
    }
    Ok(())
}
pub(super) struct PendingEnrollment {
    pub channel: PairingChannel,
    pub writer: Arc<SigningKey>,
    pub enrollment: Enrollment,
    pub name: String,
}
impl PendingEnrollment {
    pub(super) fn receive(&self, session: &Arc<Session>) -> Result<bool, SyncError> {
        let SessionKey::Own(key) = &session.key else {
            return Err(SyncError::SafetyMismatch);
        };
        let client = questions(session)?;
        let mut since = 0;
        let mut parts = std::collections::BTreeMap::new();
        let qids: Vec<_> = (0..MAX_PARTS)
            .map(|i| self.channel.standalone_qid(i))
            .collect();
        for _ in 0..8 {
            let list = client
                .list(since, Duration::ZERO)
                .map_err(|_| SyncError::RelayUnreachable)?;
            for row in &list.questions {
                since = since.max(row.seq);
                let Some(index) = qids.iter().position(|q| q == &row.qid) else {
                    continue;
                };
                if !matches!(row.state.as_str(), "open" | "settled") || row.expires_at <= unix_now()
                {
                    continue;
                }
                let sealed = Sealed {
                    key_id: row.key_id.clone(),
                    nonce: row.nonce.clone(),
                    ciphertext: row.ciphertext.clone(),
                };
                let Some(plain) = self.channel.standalone_open(
                    key,
                    &self.name,
                    &self.enrollment.public_key,
                    index,
                    &sealed,
                ) else {
                    continue;
                };
                let part: Part = serde_json::from_slice(&plain).map_err(invalid)?;
                if part.index != index || part.total == 0 || part.total > MAX_PARTS {
                    return Err(SyncError::SafetyMismatch);
                }
                parts.insert(index, part);
            }
            if list.questions.len() < 100 {
                break;
            }
        }
        let Some(first) = parts.get(&0) else {
            return Ok(false);
        };
        if parts.len() != first.total {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        for index in 0..first.total {
            let part = parts.get(&index).ok_or(SyncError::SafetyMismatch)?;
            if part.total != first.total || part.hash != first.hash {
                return Err(SyncError::SafetyMismatch);
            }
            let chunk = decode_b64u(&part.bytes)
                .filter(|v| v.len() <= CHUNK)
                .ok_or(SyncError::SafetyMismatch)?;
            bytes.extend_from_slice(&chunk);
            if bytes.len() > 1024 * 1024 {
                return Err(SyncError::SafetyMismatch);
            }
        }
        if sha256_hex(&bytes) != first.hash {
            return Err(SyncError::SafetyMismatch);
        }
        let mut package: Handoff = serde_json::from_slice(&bytes).map_err(invalid)?;
        if package.records.is_empty() {
            let mut request = json_request(
                "POST",
                "/v1/auth/challenge",
                None,
                &serde_json::json!({"team_id":session.team_id,"public_key":key.public_key_b64u(),"standalone_sync":true}),
            );
            session.bind(&mut request, None);
            let challenge: Challenge = call(&session.url, &request).map_err(sync_error)?;
            if challenge.origin.trim_end_matches('/') != session.url.as_str()
                || challenge.device_id != Some(package.device_id)
            {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
            let envelope = challenge
                .standalone_authority
                .ok_or(SyncError::StandaloneEnrollmentRequired)?;
            if envelope.pin != package.pin || envelope.root_public_key != package.root_public_key {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
            package.records = envelope.records;
        }
        let id = session.device_id().ok_or(SyncError::NotEnabled)?;
        package.verify(
            session.url.as_str(),
            &session.team_id,
            id,
            key.public_key(),
            &self.writer,
        )?;
        if session.cancel.is_closed() {
            return Err(SyncError::Vault(crate::vault::VaultErrorKind::Locked));
        }
        let saved = standalone_store::platform_store_authenticated(
            session.url.as_str(),
            &session.team_id,
            id,
            key.public_key(),
            &package.pin,
            &package.root_public_key,
            &package.records,
            &self.writer,
            None,
        )
        .map_err(invalid)?;
        session.install_standalone_authority(id, saved.authority, saved.writer)?;
        session.require_standalone_sync()?;
        session
            .fresh_standalone_enrollment
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(true)
    }
}

impl Session {
    fn owner_credentials(&self) -> Result<standalone_store::StoredCredentials, SyncError> {
        if self.cancel.is_closed() {
            return Err(SyncError::Vault(crate::vault::VaultErrorKind::Locked));
        }
        self.require_standalone_sync()?;
        let id = self.device_id().ok_or(SyncError::NotEnabled)?;
        let saved = standalone_store::platform_load_authenticated(
            self.url.as_str(),
            &self.team_id,
            id,
            self.key.public_key(),
        )
        .map_err(invalid)?
        .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        if saved.owner.is_none()
            || !saved.authority.authorizes_writer(
                id,
                self.key.public_key(),
                &saved.writer.public_key(),
            )
        {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        Ok(saved)
    }
    pub(super) fn publish_authority(&self, authority: &Authority) -> Result<(), SyncError> {
        let mut request = json_request(
            "POST",
            "/v1/standalone/authority",
            None,
            &serde_json::json!({"team_id":self.team_id,"records":authority.records().last().into_iter().collect::<Vec<_>>()}),
        );
        self.bind(&mut request, None);
        let _: serde_json::Value = call(&self.url, &request).map_err(sync_error)?;
        *lock(&self.token) = None;
        self.ask_again();
        Ok(())
    }
}
impl RelaySync {
    pub fn confirm_standalone_link(
        &self,
        key: KeySource<'_>,
        link: &PendingLink,
        channel: &PairingChannel,
        proof: &OwnerProof,
        epoch: &[u8; 32],
    ) -> Result<DeviceView, SyncError> {
        let expected = OwnerAction::ConfirmSyncDevice {
            link_id: link.id,
            device_name: link.device_name.clone(),
            public_key: link.public_key.clone(),
            approval_enrollment_digest: link.enrollment_digest(),
        };
        proof.check(&expected, epoch).map_err(invalid)?;
        let enrollment = link
            .standalone_enrollment
            .as_ref()
            .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        if link.expires_at <= unix_now()
            || !enrollment.verifies(channel, &link.public_key, &link.device_name)
        {
            return Err(SyncError::SafetyMismatch);
        }
        let session = self.session_from(key)?;
        let saved = session.owner_credentials()?;
        let owner = saved
            .owner
            .as_ref()
            .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        // Complete any durable signed publication before a new membership mutation.
        session.publish_authority(&saved.authority)?;
        let mut wire_link = link.clone();
        wire_link.safety = channel.standalone_legacy_safety(&link.public_key);
        let device = self.confirm_link_inner(key, &wire_link)?;
        if device.public_key_bytes().as_deref() != Some(link.public_key.as_slice()) {
            return Err(SyncError::SafetyMismatch);
        }
        let mut authority = saved.authority;
        let writer = Writer {
            device_id: device.id,
            identity: encode_b64u(&link.public_key),
            public_key: enrollment.public_key.clone(),
        };
        if let Some(existing) = authority.live_writer(device.id) {
            if existing != &writer {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
        } else {
            let record = owner
                .sign_record(
                    authority
                        .next_record(Action::Add { writer })
                        .map_err(invalid)?,
                )
                .map_err(invalid)?;
            authority.apply(&[record]).map_err(invalid)?;
        }
        if session.cancel.is_closed() {
            return Err(SyncError::Vault(crate::vault::VaultErrorKind::Locked));
        }
        let own = session.device_id().ok_or(SyncError::NotEnabled)?;
        let durable = standalone_store::platform_apply_authenticated_records(
            session.url.as_str(),
            &session.team_id,
            own,
            session.key.public_key(),
            authority.records(),
        )
        .map_err(invalid)?;
        session.install_standalone_authority(own, durable.authority.clone(), durable.writer)?;
        session.publish_authority(&durable.authority)?;
        let package = Handoff {
            pin: authority.pin().clone(),
            root_public_key: authority.root_public_key().into(),
            records: authority.records().to_vec(),
            head: authority.head_hash().into(),
            device_id: device.id,
            recipient: encode_b64u(&link.public_key),
            writer: enrollment.public_key.clone(),
        };
        send(channel, &session, link, &package)?;
        Ok(device)
    }
}
impl RelaySync {
    pub fn is_standalone_sync(&self) -> bool {
        lock(&self.session)
            .as_ref()
            .is_some_and(|s| !s.key.is_account())
    }
    pub fn standalone_revoke_action(
        &self,
        key: KeySource<'_>,
        device_id: u64,
        name: &str,
    ) -> Result<OwnerAction, SyncError> {
        let session = self.session_from(key)?;
        let saved = session.owner_credentials()?;
        if session.device_id() == Some(device_id) {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        let writer = saved
            .authority
            .writer(device_id)
            .ok_or(SyncError::StandaloneAuthorityChanged)?;
        Ok(OwnerAction::RevokeStandaloneSync {
            device_id,
            device_name: name.into(),
            identity: writer.identity.clone(),
            root_fingerprint: saved.authority.pin().root_sha256.clone(),
            authority_head: saved.authority.head_hash().into(),
        })
    }
    pub fn revoke_standalone_device(
        &self,
        key: KeySource<'_>,
        device_id: u64,
        name: &str,
        proof: &OwnerProof,
        epoch: &[u8; 32],
    ) -> Result<(), SyncError> {
        let expected = self.standalone_revoke_action(key, device_id, name)?;
        proof.check(&expected, epoch).map_err(invalid)?;
        let session = self.session_from(key)?;
        let saved = session.owner_credentials()?;
        let OwnerAction::RevokeStandaloneSync { authority_head, .. } = &expected else {
            return Err(SyncError::StandaloneAuthorityChanged);
        };
        if saved.authority.head_hash() != authority_head {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        session.publish_authority(&saved.authority)?;
        let mut authority = saved.authority;
        if authority.live_writer(device_id).is_some() {
            let record = saved
                .owner
                .as_ref()
                .ok_or(SyncError::StandaloneEnrollmentRequired)?
                .sign_record(
                    authority
                        .next_record(Action::Revoke { device_id })
                        .map_err(invalid)?,
                )
                .map_err(invalid)?;
            authority.apply(&[record]).map_err(invalid)?;
        }
        if session.cancel.is_closed() {
            return Err(SyncError::Vault(crate::vault::VaultErrorKind::Locked));
        }
        let own = session.device_id().ok_or(SyncError::NotEnabled)?;
        let durable = standalone_store::platform_apply_authenticated_records(
            session.url.as_str(),
            &session.team_id,
            own,
            session.key.public_key(),
            authority.records(),
        )
        .map_err(invalid)?;
        session.install_standalone_authority(own, durable.authority.clone(), durable.writer)?;
        session.publish_authority(&durable.authority)?;
        let path = format!("/v1/devices/{device_id}");
        session
            .authed(|bearer| {
                let mut request = Request::new("DELETE", path.clone(), Some(bearer));
                session.bind(&mut request, None);
                call::<serde::de::IgnoredAny>(&session.url, &request)
            })
            .map_err(sync_error)?;
        *lock(&session.devices) = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::standalone_authority::{Checkpoint, Record, Scope, root_fingerprint};
    const ORIGIN: &str = "https://standalone.example";
    const TEAM: &str = "t_abcdef2345";
    fn fields(device_id: u64) -> HeadFields {
        HeadFields {
            vault_id: "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77".into(),
            version: 1,
            snapshot_sha256: sha256_hex(b"synthetic snapshot"),
            size: 18,
            previous: crate::sync::NO_PREVIOUS.into(),
            team_id: TEAM.into(),
            device_id,
            time: 1_790_000_000,
        }
    }
    #[test]
    fn standalone_qr_join_persists_scoped_writer_then_terminal_revoke() {
        let owner = SigningKey::generate().unwrap();
        let first_key = DeviceKey::generate().unwrap();
        let first_writer = SigningKey::generate().unwrap();
        let recipient = DeviceKey::generate().unwrap();
        let writer = SigningKey::generate().unwrap();
        let pin = RootPin::new(
            Scope::new(ORIGIN, TEAM).unwrap(),
            1,
            &root_fingerprint(&owner.public_key()).unwrap(),
        )
        .unwrap();
        let old = SignedHead::sign(fields(1), &first_key).unwrap();
        let checkpoint = Checkpoint {
            vault_id: old.fields.vault_id.clone(),
            version: 1,
            head_sha256: old.hash(),
        };
        let bootstrap = owner
            .sign_record(
                Record::bootstrap(
                    &pin,
                    Writer {
                        device_id: 1,
                        identity: encode_b64u(first_key.public_key()),
                        public_key: first_writer.public_key(),
                    },
                    Some(checkpoint),
                )
                .unwrap(),
            )
            .unwrap();
        let mut authority =
            Authority::bootstrap(pin.clone(), &owner.public_key(), &[bootstrap]).unwrap();
        let raw = format!("{ORIGIN}/link#apassy_lnk_{TEAM}_{}", "ab".repeat(32));
        let channel = PairingChannel::generate(&raw).unwrap();
        let link = channel.link(&raw);
        let (_, joined_channel) = PairingChannel::parse(&link).unwrap();
        let enrollment =
            Enrollment::new(&joined_channel, &recipient, "Second Mac", &writer).unwrap();
        assert!(enrollment.verifies(&channel, recipient.public_key(), "Second Mac"));
        let add = owner
            .sign_record(
                authority
                    .next_record(Action::Add {
                        writer: Writer {
                            device_id: 2,
                            identity: encode_b64u(recipient.public_key()),
                            public_key: writer.public_key(),
                        },
                    })
                    .unwrap(),
            )
            .unwrap();
        authority.apply(&[add.clone()]).unwrap();
        authority.apply(&[add]).unwrap(); // lost publication response: exact retry
        let package = Handoff {
            pin: pin.clone(),
            root_public_key: owner.public_key(),
            records: authority.records().to_vec(),
            head: authority.head_hash().into(),
            device_id: 2,
            recipient: encode_b64u(recipient.public_key()),
            writer: writer.public_key(),
        };
        let plain = serde_json::to_vec(&package).unwrap();
        let sealed = channel
            .standalone_seal(
                recipient.public_key(),
                "Second Mac",
                &writer.public_key(),
                0,
                &plain,
            )
            .unwrap();
        let received = joined_channel
            .standalone_open(&recipient, "Second Mac", &writer.public_key(), 0, &sealed)
            .unwrap();
        let received: Handoff = serde_json::from_slice(&received).unwrap();
        let verified = received
            .verify(ORIGIN, TEAM, 2, recipient.public_key(), &writer)
            .unwrap();
        assert!(verified.is_checkpoint(&old));
        let mut wrong_head = received.clone();
        wrong_head.head = "f".repeat(64);
        assert!(
            wrong_head
                .verify(ORIGIN, TEAM, 2, recipient.public_key(), &writer)
                .is_err()
        );
        let mut wrong_pin = received.clone();
        wrong_pin.pin.epoch += 1;
        assert!(
            wrong_pin
                .verify(ORIGIN, TEAM, 2, recipient.public_key(), &writer)
                .is_err()
        );
        assert!(
            received
                .verify(
                    "https://other.example",
                    TEAM,
                    2,
                    recipient.public_key(),
                    &writer
                )
                .is_err()
        );
        assert!(
            received
                .verify(ORIGIN, TEAM, 3, recipient.public_key(), &writer)
                .is_err()
        );

        let dir = tempfile::tempdir().unwrap();
        let store = standalone_store::Store::in_directory(
            dir.path(),
            ORIGIN,
            TEAM,
            2,
            recipient.public_key(),
            Arc::new(crate::connect::MemoryKeyStore::new()),
        )
        .unwrap();
        let saved = store
            .store_authenticated(
                &pin,
                &received.root_public_key,
                &received.records,
                &writer,
                None,
            )
            .unwrap();
        assert!(saved.owner.is_none());
        let resumed = store.load_authenticated().unwrap().unwrap();
        assert_eq!(resumed.authority.head_hash(), authority.head_hash());
        let head = writer
            .sign_head(HeadFields {
                version: 2,
                previous: old.hash(),
                ..fields(2)
            })
            .unwrap();
        assert!(resumed.authority.verify_head(&head));
        assert!(
            !resumed
                .authority
                .verify_head(&SignedHead::sign(head.fields.clone(), &recipient).unwrap())
        );
        let unauthorized = writer
            .sign_record(
                authority
                    .next_record(Action::Revoke { device_id: 1 })
                    .unwrap(),
            )
            .unwrap();
        assert!(authority.apply(&[unauthorized]).is_err());
        let revoke = owner
            .sign_record(
                authority
                    .next_record(Action::Revoke { device_id: 2 })
                    .unwrap(),
            )
            .unwrap();
        authority.apply(&[revoke.clone()]).unwrap();
        authority.apply(&[revoke]).unwrap();
        assert!(!authority.verify_head(&head));
        assert!(authority.verify_historical_head(&head));
        let readd = owner
            .sign_record(
                authority
                    .next_record(Action::Add {
                        writer: Writer {
                            device_id: 2,
                            identity: encode_b64u(recipient.public_key()),
                            public_key: writer.public_key(),
                        },
                    })
                    .unwrap(),
            )
            .unwrap();
        assert!(authority.apply(&[readd]).is_err());
        // Revocation is durable evidence, including on the revoked device itself.
        // Refusing to store it would leave the previous live-writer checkpoint.
        let saved_revocation = store
            .store_authenticated(
                &pin,
                &received.root_public_key,
                authority.records(),
                &writer,
                None,
            )
            .unwrap();
        assert_eq!(
            saved_revocation.authority.head_hash(),
            authority.head_hash()
        );
        let revoked = store.load_authenticated().unwrap().unwrap();
        assert!(!revoked.authority.authorizes_writer(
            2,
            recipient.public_key(),
            &writer.public_key()
        ));
        assert!(!revoked.authority.verify_head(&head));
        assert!(revoked.authority.verify_historical_head(&head));
        assert!(revoked.authority.is_checkpoint(&old));
        let nonce = encode_b64u(&[7; 32]);
        let proof = writer
            .sign_login(&pin.scope, 2, &nonce, revoked.authority.head_hash())
            .unwrap();
        assert!(
            !revoked
                .authority
                .verify_login(2, &nonce, revoked.authority.head_hash(), &proof)
        );

        let session = Session::new(
            RelayUrl::parse(ORIGIN).unwrap(),
            TEAM,
            DeviceKey::from_pkcs8(recipient.pkcs8().unwrap().clone()).unwrap(),
            Some(2),
        )
        .with_standalone_authority(resumed.authority, Arc::clone(&resumed.writer))
        .unwrap();
        assert!(session.sign_head(head.fields.clone()).is_ok());
        *lock(&session.token) = Some(Token {
            value: Zeroizing::new("synthetic-token".into()),
            until: Instant::now() + Duration::from_secs(60),
        });
        assert_eq!(
            session.install_standalone_authority(
                2,
                revoked.authority.clone(),
                Arc::clone(&revoked.writer)
            ),
            Err(SyncError::StandaloneEnrollmentRequired)
        );
        assert!(lock(&session.standalone).is_none());
        assert!(lock(&session.token).is_none());
        assert_eq!(
            session.sign_head(head.fields.clone()),
            Err(SyncError::StandaloneEnrollmentRequired)
        );
        let reopened = Session::new(
            RelayUrl::parse(ORIGIN).unwrap(),
            TEAM,
            DeviceKey::from_pkcs8(recipient.pkcs8().unwrap().clone()).unwrap(),
            Some(2),
        );
        assert!(
            reopened
                .with_standalone_authority(revoked.authority, revoked.writer)
                .is_err()
        );
        assert!(
            store
                .store_authenticated(
                    &pin,
                    &received.root_public_key,
                    &received.records,
                    &writer,
                    None
                )
                .is_err()
        );
        assert_eq!(
            store
                .load_authenticated()
                .unwrap()
                .unwrap()
                .authority
                .head_hash(),
            authority.head_hash()
        );
    }
    #[test]
    fn standalone_qr_enrollment_refuses_recipient_route_key_and_part_substitution() {
        let raw = format!("{ORIGIN}/link#apassy_lnk_{TEAM}_{}", "cd".repeat(32));
        let channel = PairingChannel::generate(&raw).unwrap();
        let link = channel.link(&raw);
        let (_, joined) = PairingChannel::parse(&link).unwrap();
        let recipient = DeviceKey::generate().unwrap();
        let attacker = DeviceKey::generate().unwrap();
        let writer = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let enrollment = Enrollment::new(&joined, &recipient, "Second Mac", &writer).unwrap();
        assert!(!enrollment.verifies(&channel, attacker.public_key(), "Second Mac"));
        assert!(!enrollment.verifies(&channel, recipient.public_key(), "Other Mac"));
        assert!(!enrollment.verifies(
            &PairingChannel::generate(&raw).unwrap(),
            recipient.public_key(),
            "Second Mac"
        ));
        let mut substituted = enrollment.clone();
        substituted.public_key = other.public_key();
        assert!(!substituted.verifies(&channel, recipient.public_key(), "Second Mac"));
        let sealed = channel
            .standalone_seal(
                recipient.public_key(),
                "Second Mac",
                &writer.public_key(),
                0,
                b"synthetic registry",
            )
            .unwrap();
        let published = channel
            .standalone_published(
                recipient.public_key(),
                "Second Mac",
                &writer.public_key(),
                0,
            )
            .unwrap();
        let retried = channel
            .standalone_published(
                recipient.public_key(),
                "Second Mac",
                &writer.public_key(),
                0,
            )
            .unwrap();
        assert_eq!(published.nonce, retried.nonce);
        assert_eq!(published.ciphertext, retried.ciphertext);
        assert!(
            joined
                .standalone_open(
                    &recipient,
                    "Second Mac",
                    &writer.public_key(),
                    0,
                    &published
                )
                .is_none(),
            "publication metadata cannot be substituted for an authorized handoff"
        );
        let another_part = channel
            .standalone_published(
                recipient.public_key(),
                "Second Mac",
                &writer.public_key(),
                1,
            )
            .unwrap();
        assert_ne!(published.ciphertext, another_part.ciphertext);

        assert!(
            joined
                .standalone_open(&attacker, "Second Mac", &writer.public_key(), 0, &sealed)
                .is_none()
        );
        assert!(
            joined
                .standalone_open(&recipient, "Second Mac", &other.public_key(), 0, &sealed)
                .is_none()
        );
        assert!(
            joined
                .standalone_open(&recipient, "Second Mac", &writer.public_key(), 1, &sealed)
                .is_none()
        );
    }
}

/// A removal plan contains only this device's membership identity. It does not
/// install writer authority, including when a revoked device cannot open sync.
pub struct DeviceRemoval {
    session: Arc<Session>,
    cached: Option<Arc<Session>>,
}
impl DeviceRemoval {
    pub(super) fn new(session: Arc<Session>) -> Self {
        Self {
            session,
            cached: None,
        }
    }
    pub(super) fn with_cached(session: Arc<Session>, cached: Option<Arc<Session>>) -> Self {
        Self { session, cached }
    }
    pub fn is_standalone(&self) -> bool {
        !self.session.key.is_account()
    }
    fn cancelled(&self) -> bool {
        self.session.cancel.is_closed()
            || self.cached.as_ref().is_some_and(|s| s.cancel.is_closed())
    }
    fn deny_local_writer(&self) {
        let deny = |session: &Session| {
            *lock(&session.standalone) = None;
            if let Some(SignerSource::Shared(slot)) = &session.signer_keys {
                *lock(slot) = None;
            }
            session.close();
        };
        deny(&self.session);
        if let Some(cached) = &self.cached {
            if cached.url.as_str() == self.session.url.as_str()
                && cached.team_id == self.session.team_id
                && cached.device_id() == self.session.device_id()
                && cached.key.public_key() == self.session.key.public_key()
            {
                deny(cached);
            }
        }
    }
    /// A successful own removal is backed by a protected root-signed retirement
    /// receipt. A generic refusal or an old classical token can never establish it.
    pub fn execute(self, device_id: u64) -> Result<(), SyncError> {
        if self.session.key.is_account() {
            return super::devices::remove_device_on(&self.session, device_id);
        }
        let own = self.session.device_id().ok_or(SyncError::NotEnabled)?;
        let loaded = standalone_store::platform_load_authenticated(
            self.session.url.as_str(),
            &self.session.team_id,
            own,
            self.session.key.public_key(),
        );
        let saved = match loaded {
            Err(standalone_store::StoreError::Retired) if device_id == own => {
                self.deny_local_writer();
                return Ok(());
            }
            Ok(Some(saved)) => saved,
            _ => return Err(SyncError::StandaloneEnrollmentRequired),
        };
        if self.cancelled() {
            return Err(SyncError::Vault(crate::vault::VaultErrorKind::Locked));
        }
        if device_id != own {
            if saved.authority.writer(device_id).is_none()
                || saved.authority.live_writer(device_id).is_some()
            {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
            return super::devices::remove_device_on(&self.session, device_id);
        }
        let writer = saved
            .authority
            .writer(own)
            .ok_or(SyncError::StandaloneAuthorityChanged)?;
        if writer.identity != self.session.key.public_key_b64u()
            || writer.public_key != saved.writer.public_key()
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RetirementChallenge {
            nonce: String,
            expires_at: u64,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RetirementReceipt {
            record: SignedRecord,
        }
        let mut body = serde_json::json!({"team_id":self.session.team_id,"device_id":own,
            "public_key":self.session.key.public_key_b64u(),"authority_head":saved.authority.head_hash()});
        let mut request = json_request("POST", "/v1/standalone/retirement/challenge", None, &body);
        self.session.bind(&mut request, None);
        let challenge: RetirementChallenge =
            call(&self.session.url, &request).map_err(|error| match error {
                ApiError::Relay {
                    status: 401 | 403, ..
                } => SyncError::StandaloneAuthorityChanged,
                error => sync_error(error),
            })?;
        if challenge.expires_at <= unix_now()
            || challenge.expires_at > unix_now().saturating_add(60)
            || decode_b64u(&challenge.nonce)
                .is_none_or(|n| n.len() != 32 || encode_b64u(&n) != challenge.nonce)
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        let signature = saved
            .writer
            .sign_retirement(
                saved.authority.pin(),
                writer,
                saved.authority.head_hash(),
                &challenge.nonce,
            )
            .map_err(invalid)?;
        body["nonce"] = challenge.nonce.into();
        body["signature"] = signature.into();
        let mut request = json_request("POST", "/v1/standalone/retirement", None, &body);
        self.session.bind(&mut request, None);
        let receipt: RetirementReceipt =
            call(&self.session.url, &request).map_err(|error| match error {
                ApiError::Relay {
                    status: 401 | 403 | 409,
                    ..
                } => SyncError::StandaloneAuthorityChanged,
                error => sync_error(error),
            })?;
        saved
            .authority
            .verify_retirement_receipt(&receipt.record, own)
            .map_err(invalid)?;
        if self.cancelled() {
            return Err(SyncError::Vault(crate::vault::VaultErrorKind::Locked));
        }
        standalone_store::platform_persist_own_denial(
            self.session.url.as_str(),
            &self.session.team_id,
            own,
            self.session.key.public_key(),
            &receipt.record,
        )
        .map_err(invalid)?;
        self.deny_local_writer();
        Ok(())
    }
}
