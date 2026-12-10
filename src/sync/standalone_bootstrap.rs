//! Explicit owner ceremonies for standalone sync. Root and writer secrets remain
//! device-local; the operator package contains only public, signed material.
use super::standalone_authority::{
    Authority, Checkpoint, Record, RootPin, Scope, SignedRecord, SigningKey, Writer,
    root_fingerprint,
};
use super::{DeviceKey, RelayUrl, SyncError};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootProposal {
    pub origin: String,
    pub epoch: u64,
    pub root_sha256: String,
    pub root_public_key: String,
}

/// PQ possession proof for the codeless creation/recovery request. The legacy
/// creation proof and nonce remain mandatory; this proof additionally binds the
/// owner-selected full root, names and intended origin before server provisioning.
pub fn codeless_bootstrap_message(
    root: &RootProposal,
    identity: &str,
    team: &str,
    device: &str,
    recovery_nonce: Option<&str>,
) -> Result<Vec<u8>, SyncError> {
    if root.epoch == 0
        || root_fingerprint(&root.root_public_key).map_err(invalid)? != root.root_sha256
        || !RelayUrl::parse(&root.origin).is_ok_and(|url| url.as_str() == root.origin)
        || team.is_empty()
        || team.len() > 64
        || team.chars().any(char::is_control)
        || device.is_empty()
        || device.len() > 64
        || device.chars().any(char::is_control)
    {
        return Err(SyncError::StandaloneEnrollmentRequired);
    }
    let identity_bytes = super::decode_b64u(identity).ok_or(SyncError::Damaged)?;
    if identity_bytes.len() != 65
        || super::encode_b64u(&identity_bytes) != identity
        || p256::PublicKey::from_sec1_bytes(&identity_bytes).is_err()
    {
        return Err(SyncError::Damaged);
    }
    if let Some(nonce) = recovery_nonce {
        let bytes = super::decode_b64u(nonce).ok_or(SyncError::Damaged)?;
        if bytes.len() != 32 || super::encode_b64u(&bytes) != nonce {
            return Err(SyncError::Damaged);
        }
    }
    let mut message = b"apassy.standalone-connect.v2\0".to_vec();
    let epoch = root.epoch.to_be_bytes();
    for field in [
        root.origin.as_bytes(),
        epoch.as_slice(),
        root.root_sha256.as_bytes(),
        root.root_public_key.as_bytes(),
        identity.as_bytes(),
        team.as_bytes(),
        device.as_bytes(),
        recovery_nonce.unwrap_or("").as_bytes(),
    ] {
        message.extend_from_slice(&(field.len() as u32).to_be_bytes());
        message.extend_from_slice(field);
    }
    if message.len() > 8192 {
        return Err(SyncError::Damaged);
    }
    Ok(message)
}

pub fn verify_codeless_bootstrap(
    root: &RootProposal,
    identity: &str,
    team: &str,
    device: &str,
    recovery_nonce: Option<&str>,
    signature: &str,
) -> bool {
    let Ok(message) = codeless_bootstrap_message(root, identity, team, device, recovery_nonce)
    else {
        return false;
    };
    let (Some(key), Some(signature)) = (
        super::decode_b64u(&root.root_public_key),
        super::decode_b64u(signature),
    ) else {
        return false;
    };
    if signature.len() != super::standalone_authority::SIGNATURE_BYTES {
        return false;
    }
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, key)
        .verify(&message, &signature)
        .is_ok()
}

/// Transfer this public package to the node operator, then compare its full root
/// fingerprint with the owner screen on the originating device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorEnrollment {
    pub pin: RootPin,
    pub root_public_key: String,
    pub records: Vec<SignedRecord>,
}
impl OperatorEnrollment {
    pub fn verify(&self, confirmed_fingerprint: &str) -> Result<Authority, SyncError> {
        if confirmed_fingerprint != self.pin.root_sha256
            || root_fingerprint(&self.root_public_key).map_err(invalid)? != confirmed_fingerprint
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        Authority::bootstrap(self.pin.clone(), &self.root_public_key, &self.records)
            .map_err(invalid)
    }
}
fn invalid(_: impl std::fmt::Debug) -> SyncError {
    SyncError::StandaloneEnrollmentRequired
}

/// Kept by the owner screen across network retries. It never adopts a root or a
/// writer secret from a server response. Dropping the screen drops these secrets.
pub struct PendingBootstrap {
    url: RelayUrl,
    key: DeviceKey,
    owner: Arc<SigningKey>,
    writer: Arc<SigningKey>,
    proposal: RootProposal,
    /// Existing team/device/checkpoint only for an explicitly selected migration.
    existing: Option<(String, u64, Checkpoint)>,
    authorized: Mutex<bool>,
    package: Mutex<Option<OperatorEnrollment>>,
    pending_scope: Option<String>,
}
impl PendingBootstrap {
    pub fn new(url: &RelayUrl) -> Result<Self, SyncError> {
        Self::with_key(url, DeviceKey::generate()?, None)
    }
    fn with_key(
        url: &RelayUrl,
        key: DeviceKey,
        existing: Option<(String, u64, Checkpoint)>,
    ) -> Result<Self, SyncError> {
        let owner = Arc::new(SigningKey::generate().map_err(invalid)?);
        let writer = Arc::new(SigningKey::generate().map_err(invalid)?);
        let root_public_key = owner.public_key();
        let proposal = RootProposal {
            origin: url.as_str().to_owned(),
            epoch: 1,
            root_sha256: root_fingerprint(&root_public_key).map_err(invalid)?,
            root_public_key,
        };
        Ok(Self {
            url: url.clone(),
            key,
            owner,
            writer,
            proposal,
            existing,
            authorized: Mutex::new(false),
            package: Mutex::new(None),
            pending_scope: None,
        })
    }
    /// Durable fresh setup context. Only an opaque digest of the one-use code is
    /// used as its protected local account; neither the code nor private keys are
    /// placed in a synced vault or public package.
    pub fn load_or_new(url: &RelayUrl, scope_digest: &str) -> Result<Self, SyncError> {
        if let Some(bytes) =
            super::standalone_store::platform_pending_read(scope_digest).map_err(invalid)?
        {
            return Self::decode_pending(url, scope_digest, &bytes);
        }
        let pending = Self::new(url)?;
        let bytes = pending.encode_pending(scope_digest)?;
        super::standalone_store::platform_pending_store(scope_digest, &bytes).map_err(invalid)?;
        let stored = super::standalone_store::platform_pending_read(scope_digest)
            .map_err(invalid)?
            .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        if stored.as_slice() != bytes.as_slice() {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        Self::decode_pending(url, scope_digest, &stored)
    }
    fn encode_pending(&self, scope_digest: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, SyncError> {
        let owner = self.owner.pkcs8().map_err(invalid)?;
        let writer = self.writer.pkcs8().map_err(invalid)?;
        let mut bytes = zeroize::Zeroizing::new(b"apassy-pending-sync-v1\0".to_vec());
        for field in [
            scope_digest.as_bytes(),
            self.url.as_str().as_bytes(),
            self.key.pkcs8().ok_or(SyncError::Damaged)?.as_slice(),
            owner.as_slice(),
            writer.as_slice(),
        ] {
            let len = u32::try_from(field.len()).map_err(invalid)?;
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(field);
        }
        Ok(bytes)
    }
    fn decode_pending(url: &RelayUrl, scope_digest: &str, bytes: &[u8]) -> Result<Self, SyncError> {
        let mut rest = bytes
            .strip_prefix(b"apassy-pending-sync-v1\0")
            .ok_or(SyncError::Damaged)?;
        fn field<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], SyncError> {
            let len = u32::from_be_bytes(
                rest.get(..4)
                    .ok_or(SyncError::Damaged)?
                    .try_into()
                    .map_err(invalid)?,
            ) as usize;
            let value = rest
                .get(4..4usize.checked_add(len).ok_or(SyncError::Damaged)?)
                .ok_or(SyncError::Damaged)?;
            *rest = &rest[4 + len..];
            Ok(value)
        }
        if field(&mut rest)? != scope_digest.as_bytes()
            || field(&mut rest)? != url.as_str().as_bytes()
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        let key = DeviceKey::from_pkcs8(zeroize::Zeroizing::new(field(&mut rest)?.to_vec()))?;
        let owner = Arc::new(SigningKey::from_pkcs8(field(&mut rest)?).map_err(invalid)?);
        let writer = Arc::new(SigningKey::from_pkcs8(field(&mut rest)?).map_err(invalid)?);
        if !rest.is_empty() {
            return Err(SyncError::Damaged);
        }
        let root_public_key = owner.public_key();
        let proposal = RootProposal {
            origin: url.as_str().to_owned(),
            epoch: 1,
            root_sha256: root_fingerprint(&root_public_key).map_err(invalid)?,
            root_public_key,
        };
        Ok(Self {
            url: url.clone(),
            key,
            owner,
            writer,
            proposal,
            existing: None,
            authorized: Mutex::new(false),
            package: Mutex::new(None),
            pending_scope: Some(scope_digest.to_owned()),
        })
    }
    pub fn forget_pending(&self) -> Result<(), SyncError> {
        if let Some(scope) = self.pending_scope.as_deref() {
            super::standalone_store::platform_pending_delete(scope).map_err(invalid)?;
        }
        Ok(())
    }

    /// Requires the local previously verified head. Missing state after a restore
    /// is not a migration checkpoint and must use fresh device enrollment instead.
    pub fn migration(
        url: &RelayUrl,
        vault: &crate::vault::Vault,
        state: &super::SyncState,
    ) -> Result<Self, SyncError> {
        let device = vault.relay_device()?.ok_or(SyncError::NotEnabled)?;
        let identity = vault.sync_identity()?;
        if device.uses_account_key()
            || state.store_account.is_some()
            || device.relay_url != url.as_str()
            || state.relay_url.as_deref() != Some(url.as_str())
            || state.team_id.as_deref() != Some(device.team_id.as_str())
            || state.device_id != Some(device.device_id)
            || state.vault_id != identity.vault_id
            || state.last_remote_version == 0
        {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        let checkpoint = Checkpoint {
            vault_id: state.vault_id.clone(),
            version: state.last_remote_version,
            head_sha256: state
                .last_head_sha256
                .clone()
                .ok_or(SyncError::StandaloneEnrollmentRequired)?,
        };
        checkpoint.validate().map_err(invalid)?;
        let key = DeviceKey::from_pkcs8(device.key_pkcs8.clone())?;
        if key.public_key() != device.public_key.as_slice() {
            return Err(SyncError::Damaged);
        }
        if let Some(saved) = super::standalone_store::platform_load_authenticated(
            url.as_str(),
            &device.team_id,
            device.device_id,
            key.public_key(),
        )
        .map_err(invalid)?
        {
            let owner = saved.owner.ok_or(SyncError::StandaloneEnrollmentRequired)?;
            if saved.authority.checkpoint() != Some(&checkpoint) {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
            let package = OperatorEnrollment {
                pin: saved.authority.pin().clone(),
                root_public_key: saved.authority.root_public_key().to_owned(),
                records: saved.authority.records().to_vec(),
            };
            let proposal = RootProposal {
                origin: url.as_str().to_owned(),
                epoch: package.pin.epoch,
                root_sha256: package.pin.root_sha256.clone(),
                root_public_key: package.root_public_key.clone(),
            };
            return Ok(Self {
                url: url.clone(),
                key,
                owner,
                writer: saved.writer,
                proposal,
                existing: Some((device.team_id, device.device_id, checkpoint)),
                authorized: Mutex::new(false),
                package: Mutex::new(Some(package)),
                pending_scope: None,
            });
        }
        Self::with_key(
            url,
            key,
            Some((device.team_id, device.device_id, checkpoint)),
        )
    }
    pub fn action(&self) -> OwnerAction {
        OwnerAction::AuthorizeStandaloneSync {
            origin: self.url.as_str().to_owned(),
            transport_pin: self.url.pin().map(|pin| pin.text()),
            team_id: self
                .existing
                .as_ref()
                .map(|x| x.0.clone())
                .unwrap_or_else(|| "new team".into()),
            device_id: self.existing.as_ref().map(|x| x.1).unwrap_or(0),
            identity: self.key.public_key_b64u(),
            writer_fingerprint: super::sha256_hex(self.writer.public_key_bytes()),
            root_fingerprint: self.proposal.root_sha256.clone(),
            epoch: self.proposal.epoch,
            checkpoint: self
                .existing
                .as_ref()
                .map(|x| (x.2.vault_id.clone(), x.2.version, x.2.head_sha256.clone())),
        }
    }
    pub fn authorize(&self, proof: &OwnerProof, epoch: &[u8; 32]) -> Result<(), SyncError> {
        proof.check(&self.action(), epoch).map_err(invalid)?;
        *self.authorized.lock().map_err(invalid)? = true;
        Ok(())
    }
    fn enrollment(
        &self,
        team_id: &str,
        device_id: u64,
        checkpoint: Option<Checkpoint>,
    ) -> Result<OperatorEnrollment, SyncError> {
        if !*self.authorized.lock().map_err(invalid)? {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        let mut cached = self.package.lock().map_err(invalid)?;
        if let Some(package) = cached.as_ref() {
            let authority = package.verify(&self.proposal.root_sha256)?;
            if package.pin.scope.team_id != team_id
                || !authority.authorizes_writer(
                    device_id,
                    self.key.public_key(),
                    &self.writer.public_key(),
                )
                || authority.checkpoint() != checkpoint.as_ref()
            {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
            return Ok(package.clone());
        }
        let pin = RootPin::new(
            Scope::new(self.url.as_str(), team_id).map_err(invalid)?,
            self.proposal.epoch,
            &self.proposal.root_sha256,
        )
        .map_err(invalid)?;
        let writer = Writer {
            device_id,
            identity: self.key.public_key_b64u(),
            public_key: self.writer.public_key(),
        };
        let record = self
            .owner
            .sign_record(Record::bootstrap(&pin, writer, checkpoint).map_err(invalid)?)
            .map_err(invalid)?;
        let package = OperatorEnrollment {
            pin,
            root_public_key: self.proposal.root_public_key.clone(),
            records: vec![record],
        };
        *cached = Some(package.clone());
        Ok(package)
    }
    fn persist(
        &self,
        package: &OperatorEnrollment,
        device_id: u64,
    ) -> Result<Authority, SyncError> {
        let saved = super::standalone_store::platform_store_authenticated(
            self.url.as_str(),
            &package.pin.scope.team_id,
            device_id,
            self.key.public_key(),
            &package.pin,
            &package.root_public_key,
            &package.records,
            &self.writer,
            Some(&self.owner),
        )
        .map_err(invalid)?;
        Ok(saved.authority)
    }
    pub(crate) fn create(
        &self,
        url: &RelayUrl,
        team_code: &str,
        team: &str,
        device: &str,
    ) -> Result<(crate::relay::membership::CreatedTeam, super::relay::Session), SyncError> {
        if self.pending_scope.is_none()
            || self.existing.is_some()
            || url.as_str() != self.url.as_str()
            || url.trust() != self.url.trust()
            || !*self.authorized.lock().map_err(invalid)?
        {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        let created = crate::relay::membership::create_team_on_relay_with_root(
            url,
            team_code,
            team,
            device,
            &self.key,
            Some(&self.proposal),
        )?;
        self.finish_created(url, created)
    }

    pub(crate) fn create_codeless(
        &self,
        url: &RelayUrl,
    ) -> Result<
        (crate::relay::membership::CreatedTeam, super::relay::Session),
        crate::relay::connect::ConnectError,
    > {
        if self.pending_scope.is_none()
            || self.existing.is_some()
            || url.as_str() != self.url.as_str()
            || url.trust() != self.url.trust()
            || !*self.authorized.lock().map_err(invalid)?
        {
            return Err(SyncError::StandaloneEnrollmentRequired.into());
        }
        let created = crate::relay::connect::create_connect_with_root(
            url,
            &self.key,
            &self.proposal,
            &self.owner,
        )?;
        self.finish_created(url, created).map_err(Into::into)
    }

    fn finish_created(
        &self,
        url: &RelayUrl,
        created: crate::relay::membership::CreatedTeam,
    ) -> Result<(crate::relay::membership::CreatedTeam, super::relay::Session), SyncError> {
        if let Some(saved) = super::standalone_store::platform_load_authenticated(
            url.as_str(),
            &created.team_id,
            created.device_id,
            self.key.public_key(),
        )
        .map_err(invalid)?
        {
            if saved.authority.pin().root_sha256 != self.proposal.root_sha256
                || saved.writer.public_key() != self.writer.public_key()
                || saved.owner.as_ref().map(|key| key.public_key()).as_deref()
                    != Some(self.proposal.root_public_key.as_str())
            {
                return Err(SyncError::StandaloneAuthorityChanged);
            }
            *self.package.lock().map_err(invalid)? = Some(OperatorEnrollment {
                pin: saved.authority.pin().clone(),
                root_public_key: saved.authority.root_public_key().to_owned(),
                records: saved.authority.records().to_vec(),
            });
        }
        let package = self.enrollment(&created.team_id, created.device_id, None)?;
        // Commit locally before the network install. An unanswered install retries
        // the identical signed bootstrap and does not create another authority.
        self.persist(&package, created.device_id)?;
        let received: OperatorEnrollment = super::relay::call(
            url,
            &super::relay::json_request(
                "POST",
                "/v1/standalone/authority",
                None,
                &serde_json::json!({"team_id":created.team_id,"records":package.records}),
            ),
        )
        .map_err(super::relay::sync_error)?;
        let verified = received.verify(&self.proposal.root_sha256)?;
        if received.pin != package.pin
            || !received.records.starts_with(&package.records)
            || !verified.authorizes_writer(
                created.device_id,
                self.key.public_key(),
                &self.writer.public_key(),
            )
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        let authority = self.persist(&received, created.device_id)?;
        let key = DeviceKey::from_pkcs8(self.key.pkcs8().ok_or(SyncError::Damaged)?.clone())?;
        let session =
            super::relay::Session::new(url.clone(), &created.team_id, key, Some(created.device_id))
                .with_standalone_authority(authority, Arc::clone(&self.writer))?;
        Ok((created, session))
    }
    /// The local operator has provisioned this root. Reinstalling the signed
    /// package is idempotent and verifies the returned full authority before the
    /// caller may clear its restore/re-enrollment barrier.
    #[cfg(feature = "desktop")]
    pub(crate) fn activate_migration(&self, package: &OperatorEnrollment) -> Result<(), SyncError> {
        let (team_id, device_id, checkpoint) =
            self.existing.as_ref().ok_or(SyncError::NotEnabled)?;
        let proposed = package.verify(&self.proposal.root_sha256)?;
        if package.pin.scope.origin != self.url.as_str()
            || package.pin.scope.team_id != *team_id
            || proposed.checkpoint() != Some(checkpoint)
            || !proposed.authorizes_writer(
                *device_id,
                self.key.public_key(),
                &self.writer.public_key(),
            )
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        let received: OperatorEnrollment = super::relay::call(
            &self.url,
            &super::relay::json_request("POST", "/v1/standalone/authority", None,
                &serde_json::json!({"team_id": package.pin.scope.team_id, "records": package.records})),
        ).map_err(super::relay::sync_error)?;
        let authority = received.verify(&package.pin.root_sha256)?;
        if received.pin != package.pin
            || !received.records.starts_with(&package.records)
            || !authority.authorizes_writer(
                *device_id,
                self.key.public_key(),
                &self.writer.public_key(),
            )
        {
            return Err(SyncError::StandaloneAuthorityChanged);
        }
        self.persist(&received, *device_id)?;
        Ok(())
    }

    /// Authorized migration exports a signed public package and stores the keys
    /// outside the vault. Installing it still needs the node's local operator.
    pub fn prepare_migration(
        &self,
        proof: &OwnerProof,
        epoch: &[u8; 32],
    ) -> Result<OperatorEnrollment, SyncError> {
        self.authorize(proof, epoch)?;
        let (team, id, checkpoint) = self.existing.as_ref().ok_or(SyncError::NotEnabled)?;
        let package = self.enrollment(team, *id, Some(checkpoint.clone()))?;
        self.persist(&package, *id)?;
        Ok(package)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pending() -> PendingBootstrap {
        PendingBootstrap::new(&RelayUrl::parse("https://node.example").unwrap()).unwrap()
    }
    fn proof(action: OwnerAction) -> OwnerProof {
        OwnerProof::issue_for_test(action, [7; 32], std::time::Instant::now())
    }
    #[test]
    fn synthetic_codeless_root_proof_binds_origin_identity_labels_and_recovery_nonce() {
        let pending = pending();
        let public = pending.key.public_key_b64u();
        let nonce = super::super::encode_b64u(&[9; 32]);
        let message =
            codeless_bootstrap_message(&pending.proposal, &public, "Vault", "Mac", Some(&nonce))
                .unwrap();
        let signature = pending.owner.sign_bootstrap_request(&message).unwrap();
        assert!(verify_codeless_bootstrap(
            &pending.proposal,
            &public,
            "Vault",
            "Mac",
            Some(&nonce),
            &signature
        ));
        assert!(!verify_codeless_bootstrap(
            &pending.proposal,
            &public,
            "Vault",
            "Mac",
            None,
            &signature
        ));
        assert!(!verify_codeless_bootstrap(
            &pending.proposal,
            &public,
            "Changed",
            "Mac",
            Some(&nonce),
            &signature
        ));
        assert!(!verify_codeless_bootstrap(
            &pending.proposal,
            &public,
            "Vault",
            "Changed",
            Some(&nonce),
            &signature
        ));
        assert!(!verify_codeless_bootstrap(
            &pending.proposal,
            &DeviceKey::generate().unwrap().public_key_b64u(),
            "Vault",
            "Mac",
            Some(&nonce),
            &signature
        ));
        let mut replaced = pending.proposal.clone();
        replaced.origin = "https://other.example".into();
        assert!(!verify_codeless_bootstrap(
            &replaced,
            &public,
            "Vault",
            "Mac",
            Some(&nonce),
            &signature
        ));
        replaced = pending.proposal.clone();
        replaced.epoch += 1;
        assert!(!verify_codeless_bootstrap(
            &replaced,
            &public,
            "Vault",
            "Mac",
            Some(&nonce),
            &signature
        ));
        replaced = pending.proposal.clone();
        replaced.root_sha256 = "aa".repeat(32);
        assert!(
            codeless_bootstrap_message(&replaced, &public, "Vault", "Mac", Some(&nonce)).is_err()
        );
    }
    #[test]
    fn synthetic_durable_pending_preserves_keys_but_requires_fresh_consent() {
        let pending = pending();
        let scope = "cd".repeat(32);
        let bytes = pending.encode_pending(&scope).unwrap();
        assert!(bytes.len() <= super::super::standalone_store::MAX_PENDING_BYTES);
        let restored = PendingBootstrap::decode_pending(&pending.url, &scope, &bytes).unwrap();
        assert_eq!(restored.action(), pending.action());
        assert!(restored.enrollment("t_abcdefgh23", 1, None).is_err());
        assert!(PendingBootstrap::decode_pending(&pending.url, &"ef".repeat(32), &bytes).is_err());
        assert!(
            PendingBootstrap::decode_pending(
                &RelayUrl::parse("https://other.example").unwrap(),
                &scope,
                &bytes
            )
            .is_err()
        );
        let mut trailing = bytes;
        trailing.push(0);
        assert!(PendingBootstrap::decode_pending(&pending.url, &scope, &trailing).is_err());
    }
    #[test]
    fn synthetic_owner_consent_binds_root_writer_route_and_session() {
        let pending = pending();
        let action = pending.action();
        assert!(action.needs_fresh_local_check());
        assert!(pending.enrollment("t_abcdefgh23", 1, None).is_err());
        assert!(pending.authorize(&proof(action.clone()), &[8; 32]).is_err());
        let mut changed = action.clone();
        if let OwnerAction::AuthorizeStandaloneSync { origin, .. } = &mut changed {
            *origin = "https://other.example".into();
        }
        assert!(pending.authorize(&proof(changed), &[7; 32]).is_err());
        pending.authorize(&proof(action), &[7; 32]).unwrap();
        let first = pending.enrollment("t_abcdefgh23", 1, None).unwrap();
        assert_eq!(first, pending.enrollment("t_abcdefgh23", 1, None).unwrap());
        assert!(pending.enrollment("t_otherteam2", 1, None).is_err());
        assert!(pending.enrollment("t_abcdefgh23", 2, None).is_err());
        assert!(first.verify(&first.pin.root_sha256).is_ok());
        assert!(first.verify(&first.pin.root_sha256[..12]).is_err());
        let mut replaced = first.clone();
        replaced.root_public_key = SigningKey::generate().unwrap().public_key();
        assert!(replaced.verify(&first.pin.root_sha256).is_err());
    }
    #[test]
    fn synthetic_migration_checkpoint_and_public_package_preserve_scope() {
        let pending = pending();
        pending
            .authorize(&proof(pending.action()), &[7; 32])
            .unwrap();
        let checkpoint = Checkpoint {
            vault_id: "00000000-0000-0000-0000-000000000001".into(),
            version: 7,
            head_sha256: "ab".repeat(32),
        };
        let package = pending
            .enrollment("t_abcdefgh23", 1, Some(checkpoint.clone()))
            .unwrap();
        let authority = package.verify(&package.pin.root_sha256).unwrap();
        assert_eq!(authority.checkpoint(), Some(&checkpoint));
        let public = serde_json::to_string(&package).unwrap();
        assert!(!public.contains("pkcs8"));
        let mut changed = checkpoint;
        changed.version += 1;
        assert!(
            pending
                .enrollment("t_abcdefgh23", 1, Some(changed))
                .is_err()
        );
    }
}
