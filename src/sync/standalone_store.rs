//! Device-local standalone sync authority, outside every vault and exported copy.
//!
//! The signed public log is content addressed. A protected, atomic record holds its
//! hash, the writer co-key, and (on an owner device only) the root key. Commit the
//! public file first, then replace that protected record: interruption leaves either
//! the complete old state or the complete new state. Unreferenced public files grant
//! no authority. A missing protected record never enrolls a restored membership.
//!
//! macOS uses a separate device-only, noninteractive Keychain service through the
//! signed helper. It needs no biometric hardware and never reads Connect items.
//! Linux uses Connect's owned 0600 key file in an owned 0700 directory; programs of
//! the same Unix user can read that file. No vault table, backup, merge, or membership
//! serialization ever contains this module's private material. iOS must inject its
//! device-only Keychain backend; there is deliberately no plaintext Apple fallback.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rustix::fs::{FlockOperation, OFlags, flock};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::standalone_authority::{Authority, RootPin, SignedRecord, SigningKey};
use crate::connect::{DeviceKeyError, DeviceKeyStore};

const MAGIC: &[u8] = b"apassy-standalone-sync-v1\n";
const MAX_SECRET: usize = 3900;
const MAX_PUBLIC: u64 = 2 * 1024 * 1024;
const PENDING_MAGIC: &[u8] = b"apassy-standalone-pending-v1\n";
/// Maximum caller payload; the protected envelope also authenticates its context.
pub const MAX_PENDING_BYTES: usize = MAX_SECRET - PENDING_MAGIC.len() - 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    Unavailable,
    Cancelled,
    Busy,
    Invalid,
    Lost,
    Io,
    Conflict,
    Retired,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "the protected standalone sync key store is unavailable",
            Self::Cancelled => "the owner cancelled the standalone sync key check",
            Self::Busy => "another standalone sync enrollment is running; retry",
            Self::Invalid => "the standalone sync enrollment is invalid",
            Self::Lost => "the standalone sync key is missing or damaged; enroll this device with the owner again",
            Self::Io => "the standalone sync device store cannot be read or written",
            Self::Conflict => "the standalone sync authority conflicts with this device's checkpoint",
            Self::Retired => "the owner retired this standalone sync device; enroll a new device to reconnect",
        })
    }
}

impl std::error::Error for StoreError {}

/// A device-only platform Keychain adapter, keyed by an opaque scoped account.
/// Implementations must not synchronize or export the private item through backups.
/// Each returned store must replace its entire value atomically: a failed replacement
/// retains the old value. Deleting the old item before adding the new one is invalid.
pub trait ScopedDeviceKeyStore: Send + Sync {
    fn for_key(&self, account: &str) -> Result<Arc<dyn DeviceKeyStore>, DeviceKeyError>;
}

static PLATFORM: OnceLock<(PathBuf, Arc<dyn ScopedDeviceKeyStore>)> = OnceLock::new();

/// Install the native application's device-only Keychain adapter and local data
/// directory once per process. No keys are read. In-flight authority cannot switch
/// to another store; the native callback/context must live for the process lifetime.
pub fn register_platform_store(
    data_dir: PathBuf,
    factory: Arc<dyn ScopedDeviceKeyStore>,
) -> Result<(), StoreError> {
    if !data_dir.is_absolute() {
        return Err(StoreError::Invalid);
    }
    private_dir(&data_dir)?;
    PLATFORM
        .set((data_dir, factory))
        .map_err(|_| StoreError::Conflict)
}

/// An opaque Keychain account, bounded by the native helper's 64-character contract.
pub fn protected_account(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
) -> Result<String, StoreError> {
    let binding = binding(origin, team, device_id, identity)?;
    Ok(format!(
        "standalone-v1.{}",
        super::encode_b64u(
            ring::digest::digest(&ring::digest::SHA256, binding.as_bytes()).as_ref()
        )
    ))
}

fn platform(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
) -> Result<Store, StoreError> {
    let account = protected_account(origin, team, device_id, identity)?;
    if let Some((dir, factory)) = PLATFORM.get() {
        return Store::in_directory(
            dir,
            origin,
            team,
            device_id,
            identity,
            factory.for_key(&account).map_err(key_error)?,
        );
    }
    // Unit tests must opt into an injected disposable backend. A normal session
    // constructor must never open the user's Keychain or data directory in tests.
    #[cfg(test)]
    {
        return Err(StoreError::Unavailable);
    }
    #[cfg(not(test))]
    platform_default(origin, team, device_id, identity, account)
}

#[cfg(not(test))]
fn platform_default(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
    account: String,
) -> Result<Store, StoreError> {
    let dir = crate::paths::data_dir();
    #[cfg(target_os = "macos")]
    let protected: Arc<dyn DeviceKeyStore> = Arc::new(KeychainStore {
        helper: crate::native::NativeHelper::locate().map_err(|_| StoreError::Unavailable)?,
        account,
    });
    #[cfg(target_os = "linux")]
    let protected: Arc<dyn DeviceKeyStore> = {
        let binding = binding(origin, team, device_id, identity)?;
        let _ = account;
        Arc::new(crate::connect::FileKeyStore::new(
            dir.join("standalone-sync").join(binding).join("device-key"),
        ))
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (dir, account);
        return Err(StoreError::Unavailable);
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Store::in_directory(&dir, origin, team, device_id, identity, protected)
}

pub(crate) fn platform_load_authenticated(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
) -> Result<Option<StoredCredentials>, StoreError> {
    platform(origin, team, device_id, identity)?.load_authenticated()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn platform_store_authenticated(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
    pin: &RootPin,
    root_public_key: &str,
    records: &[SignedRecord],
    writer: &SigningKey,
    owner: Option<&SigningKey>,
) -> Result<StoredCredentials, StoreError> {
    platform(origin, team, device_id, identity)?.store_authenticated(
        pin,
        root_public_key,
        records,
        writer,
        owner,
    )
}

/// Apply relay-carried signed records using only the already protected root pin.
/// An envelope's root/pin is never an input to this operation.
pub(crate) fn platform_apply_authenticated_records(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
    records: &[SignedRecord],
) -> Result<StoredCredentials, StoreError> {
    let store = platform(origin, team, device_id, identity)?;
    let (public, credentials) = {
        let _lock = store.lock()?;
        store.load_unlocked()?.ok_or(StoreError::Lost)?
    };
    store.store_authenticated(
        &public.pin,
        &public.root_public_key,
        records,
        &credentials.writer,
        credentials.owner.as_deref(),
    )
}

/// Persist only this device's terminal retirement from an isolated owner-signed
/// proof. This cannot install another writer or advance the trusted registry.
pub(crate) fn platform_persist_own_denial(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
    proof: &SignedRecord,
) -> Result<(), StoreError> {
    platform(origin, team, device_id, identity)?.persist_own_denial(proof)
}

/// Read a pending enrollment's exact private proposal. The digest must bind its
/// purpose, canonical origin, trusted link/context, and intended local identity.
/// Missing drafts are never created by a read, lock, cancellation, or failed HTTP call.
pub fn platform_pending_read(scope_digest: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
    pending_platform(scope_digest)?.read()
}

/// Stage before the first network mutation. Existing identical bytes are an exact
/// retry; different keys for the same context are a conflict and never replace them.
pub fn platform_pending_store(scope_digest: &str, bytes: &[u8]) -> Result<(), StoreError> {
    pending_platform(scope_digest)?.store(bytes)
}

/// Call only after durable successful enrollment or explicit safe cancellation.
/// An uncertain response, process lock, or ordinary Drop must retain the proposal.
pub fn platform_pending_delete(scope_digest: &str) -> Result<bool, StoreError> {
    pending_platform(scope_digest)?.delete()
}

struct PendingDraft {
    dir: PathBuf,
    digest: String,
    protected: Arc<dyn DeviceKeyStore>,
}

fn pending_account(digest: &str) -> Result<String, StoreError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(StoreError::Invalid);
    }
    let input = format!("apassy-standalone-pending-scope-v1\0{digest}");
    Ok(format!(
        "standalone-v1.{}",
        super::encode_b64u(ring::digest::digest(&ring::digest::SHA256, input.as_bytes()).as_ref())
    ))
}

fn pending_platform(digest: &str) -> Result<PendingDraft, StoreError> {
    let account = pending_account(digest)?;
    if let Some((dir, factory)) = PLATFORM.get() {
        return Ok(PendingDraft::in_directory(
            dir,
            digest,
            factory.for_key(&account).map_err(key_error)?,
        ));
    }
    #[cfg(test)]
    {
        return Err(StoreError::Unavailable);
    }
    #[cfg(not(test))]
    {
        let dir = crate::paths::data_dir();
        #[cfg(target_os = "macos")]
        let protected: Arc<dyn DeviceKeyStore> = Arc::new(KeychainStore {
            helper: crate::native::NativeHelper::locate().map_err(|_| StoreError::Unavailable)?,
            account,
        });
        #[cfg(target_os = "linux")]
        let protected: Arc<dyn DeviceKeyStore> = {
            let _ = account;
            Arc::new(crate::connect::FileKeyStore::new(
                dir.join("standalone-sync")
                    .join("pending")
                    .join(digest)
                    .join("device-key"),
            ))
        };
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (dir, account);
            return Err(StoreError::Unavailable);
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Ok(PendingDraft::in_directory(&dir, digest, protected))
    }
}

impl PendingDraft {
    fn in_directory(data_dir: &Path, digest: &str, protected: Arc<dyn DeviceKeyStore>) -> Self {
        Self {
            dir: data_dir
                .join("standalone-sync")
                .join("pending")
                .join(digest),
            digest: digest.to_owned(),
            protected,
        }
    }

    fn lock(&self) -> Result<File, StoreError> {
        let pending = self.dir.parent().ok_or(StoreError::Invalid)?;
        private_dir(pending.parent().ok_or(StoreError::Invalid)?)?;
        private_dir(pending)?;
        private_dir(&self.dir)?;
        lock_at(&self.dir)
    }

    fn decode(&self, bytes: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        if bytes.len() > MAX_SECRET {
            return Err(StoreError::Lost);
        }
        let payload = bytes.strip_prefix(PENDING_MAGIC).ok_or(StoreError::Lost)?;
        if payload.len() <= 64 || &payload[..64] != self.digest.as_bytes() {
            return Err(StoreError::Lost);
        }
        Ok(Zeroizing::new(payload[64..].to_vec()))
    }

    fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        if !self.dir.exists() {
            return self
                .protected
                .read()
                .map_err(key_error)?
                .map(|bytes| self.decode(bytes))
                .transpose();
        }
        let _lock = self.lock()?;
        self.protected
            .read()
            .map_err(key_error)?
            .map(|bytes| self.decode(bytes))
            .transpose()
    }

    fn store(&self, payload: &[u8]) -> Result<(), StoreError> {
        if payload.is_empty() || payload.len() > MAX_PENDING_BYTES {
            return Err(StoreError::Invalid);
        }
        let _lock = self.lock()?;
        if let Some(existing) = self.protected.read().map_err(key_error)? {
            return if self.decode(existing)?.as_slice() == payload {
                Ok(())
            } else {
                Err(StoreError::Conflict)
            };
        }
        let mut bytes =
            Zeroizing::new(Vec::with_capacity(PENDING_MAGIC.len() + 64 + payload.len()));
        bytes.extend_from_slice(PENDING_MAGIC);
        bytes.extend_from_slice(self.digest.as_bytes());
        bytes.extend_from_slice(payload);
        self.protected.store(&bytes).map_err(key_error)?;
        let saved = self
            .protected
            .read()
            .map_err(key_error)?
            .ok_or(StoreError::Lost)?;
        if saved.as_slice() != bytes.as_slice() {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    fn delete(&self) -> Result<bool, StoreError> {
        let _lock = self.lock()?;
        let deleted = self.protected.delete().map_err(key_error)?;
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| StoreError::Io)?;
        Ok(deleted)
    }
}

#[cfg(all(target_os = "macos", not(test)))]
struct KeychainStore {
    helper: crate::native::NativeHelper,
    account: String,
}

#[cfg(all(target_os = "macos", not(test)))]
impl DeviceKeyStore for KeychainStore {
    fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>, DeviceKeyError> {
        self.helper
            .standalone_keychain_read(&self.account)
            .map(|secret| secret.map(|secret| Zeroizing::new(secret.expose().to_vec())))
            .map_err(native_error)
    }
    fn store(&self, bytes: &[u8]) -> Result<(), DeviceKeyError> {
        let secret = crate::native::KeychainSecret::new(bytes.to_vec())
            .map_err(|error| DeviceKeyError::Failed(error.to_string()))?;
        self.helper
            .standalone_keychain_store(&self.account, &secret)
            .map_err(native_error)
    }
    fn delete(&self) -> Result<bool, DeviceKeyError> {
        self.helper
            .standalone_keychain_delete(&self.account)
            .map_err(native_error)
    }
}

#[cfg(all(target_os = "macos", not(test)))]
fn native_error(error: crate::native::NativeError) -> DeviceKeyError {
    use crate::native::HelperErrorCode;
    match error.code() {
        Some(HelperErrorCode::KeychainUnavailable) => DeviceKeyError::Unavailable,
        Some(HelperErrorCode::Cancelled | HelperErrorCode::Fallback) => DeviceKeyError::Cancelled,
        _ => DeviceKeyError::Failed(error.to_string()),
    }
}

fn key_error(error: DeviceKeyError) -> StoreError {
    match error {
        DeviceKeyError::Unavailable => StoreError::Unavailable,
        DeviceKeyError::Cancelled => StoreError::Cancelled,
        DeviceKeyError::Lost => StoreError::Lost,
        DeviceKeyError::Failed(_) => StoreError::Io,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicRecord {
    format: u8,
    binding: String,
    pin: RootPin,
    root_public_key: String,
    records: Vec<SignedRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    terminal_denial: Option<SignedRecord>,
}

/// No serializer or private-key export: callers sign using these live handles.
pub(crate) struct StoredCredentials {
    pub authority: Authority,
    pub writer: Arc<SigningKey>,
    pub owner: Option<Arc<SigningKey>>,
}

impl std::fmt::Debug for StoredCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredCredentials([protected])")
    }
}

/// A separate store per origin, team, relay number and existing P-256 identity.
/// Its constructor has no side effects; absent credentials are never generated.
pub(crate) struct Store {
    dir: PathBuf,
    binding: String,
    origin: String,
    team_id: String,
    device_id: u64,
    identity: Vec<u8>,
    protected: Arc<dyn DeviceKeyStore>,
}

fn binding(
    origin: &str,
    team: &str,
    device_id: u64,
    identity: &[u8],
) -> Result<String, StoreError> {
    if origin.is_empty()
        || origin.len() > 2048
        || team.is_empty()
        || team.len() > 256
        || device_id == 0
        || identity.len() != 65
        || identity[0] != 4
    {
        return Err(StoreError::Invalid);
    }
    let bytes = serde_json::to_vec(&(origin.trim_end_matches('/'), team, device_id, identity))
        .map_err(|_| StoreError::Invalid)?;
    Ok(super::sha256_hex(&bytes))
}

impl Store {
    /// Injectable protected storage, for a platform adapter or disposable fixtures.
    pub(crate) fn in_directory(
        data_dir: &Path,
        origin: &str,
        team_id: &str,
        device_id: u64,
        identity: &[u8],
        protected: Arc<dyn DeviceKeyStore>,
    ) -> Result<Self, StoreError> {
        let binding = binding(origin, team_id, device_id, identity)?;
        Ok(Self {
            dir: data_dir.join("standalone-sync").join(&binding),
            binding,
            origin: origin.trim_end_matches('/').to_owned(),
            team_id: team_id.to_owned(),
            device_id,
            identity: identity.to_vec(),
            protected,
        })
    }

    fn lock(&self) -> Result<File, StoreError> {
        // Check each created component, so a link in `standalone-sync` is refused.
        let parent = self.dir.parent().ok_or(StoreError::Invalid)?;
        private_dir(parent)?;
        private_dir(&self.dir)?;
        lock_at(&self.dir)
    }

    /// Only the protected pin can select a public log. Relay bytes cannot create it.
    pub(crate) fn load_authenticated(&self) -> Result<Option<StoredCredentials>, StoreError> {
        match fs::symlink_metadata(&self.dir) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // A mere lookup of an unenrolled membership creates no directory or
                // lock. A surviving key whose public checkpoint was lost is damaged.
                return match self.protected.read().map_err(key_error)? {
                    None => Ok(None),
                    Some(_) => Err(StoreError::Lost),
                };
            }
            Err(_) => return Err(StoreError::Io),
            Ok(_) => {}
        }
        let _lock = self.lock()?;
        self.load_unlocked().and_then(|value| match value {
            Some((public, _)) if public.terminal_denial.is_some() => Err(StoreError::Retired),
            value => Ok(value.map(|(_, credentials)| credentials)),
        })
    }

    fn load_unlocked(&self) -> Result<Option<(PublicRecord, StoredCredentials)>, StoreError> {
        let Some(secret) = self.protected.read().map_err(key_error)? else {
            return Ok(None);
        };
        let (hash, writer, owner) = decode_secret(&secret)?;
        let bytes = read_private(&self.dir.join(format!("{hash}.json")), MAX_PUBLIC)?;
        if super::sha256_hex(&bytes) != hash {
            return Err(StoreError::Lost);
        }
        let record: PublicRecord = serde_json::from_slice(&bytes).map_err(|_| StoreError::Lost)?;
        let authority = self.authenticate(&record, &writer, owner.as_ref())?;
        Ok(Some((
            record,
            StoredCredentials {
                authority,
                writer: Arc::new(writer),
                owner: owner.map(Arc::new),
            },
        )))
    }

    fn authenticate(
        &self,
        record: &PublicRecord,
        writer: &SigningKey,
        owner: Option<&SigningKey>,
    ) -> Result<Authority, StoreError> {
        if record.format != 1
            || record.binding != self.binding
            || record.pin.scope.origin != self.origin
            || record.pin.scope.team_id != self.team_id
            || owner.is_some_and(|key| key.public_key() != record.root_public_key)
        {
            return Err(StoreError::Invalid);
        }
        let authority =
            Authority::bootstrap(record.pin.clone(), &record.root_public_key, &record.records)
                .map_err(|_| StoreError::Invalid)?;
        // A signed revocation is still durable evidence. Retain the historical
        // binding here; the session's live-writer check denies further signing.
        if !authority.writer(self.device_id).is_some_and(|entry| {
            entry.identity == super::encode_b64u(&self.identity)
                && entry.public_key == writer.public_key()
        }) {
            return Err(StoreError::Invalid);
        }
        if record.terminal_denial.as_ref().is_some_and(|proof| {
            authority
                .verify_retirement_receipt(proof, self.device_id)
                .is_err()
        }) {
            return Err(StoreError::Invalid);
        }
        Ok(authority)
    }

    /// Call only after explicit owner enrollment. The verified registry must name
    /// this exact writer. Retry may append records, never replace an existing pin,
    /// rewrite history, remove the owner key, or silently mint another writer key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_authenticated(
        &self,
        pin: &RootPin,
        root_public_key: &str,
        records: &[SignedRecord],
        writer: &SigningKey,
        owner: Option<&SigningKey>,
    ) -> Result<StoredCredentials, StoreError> {
        let _lock = self.lock()?;
        let record = PublicRecord {
            format: 1,
            binding: self.binding.clone(),
            pin: pin.clone(),
            root_public_key: root_public_key.to_owned(),
            records: records.to_vec(),
            terminal_denial: None,
        };
        self.authenticate(&record, writer, owner)?;
        if let Some((old, credentials)) = self.load_unlocked()? {
            if old.terminal_denial.is_some() {
                return Err(StoreError::Retired);
            }
            let old_records =
                serde_json::to_value(&old.records).map_err(|_| StoreError::Invalid)?;
            let new_records =
                serde_json::to_value(&record.records).map_err(|_| StoreError::Invalid)?;
            let prefix = old_records
                .as_array()
                .zip(new_records.as_array())
                .is_some_and(|(old, new)| new.starts_with(old));
            if serde_json::to_value(&old.pin).ok() != serde_json::to_value(&record.pin).ok()
                || old.root_public_key != record.root_public_key
                || !prefix
                || credentials.writer.public_key() != writer.public_key()
                || credentials.owner.as_ref().map(|key| key.public_key())
                    != owner.map(|key| key.public_key())
            {
                return Err(StoreError::Conflict);
            }
        }
        let bytes = serde_json::to_vec(&record).map_err(|_| StoreError::Invalid)?;
        if bytes.len() as u64 > MAX_PUBLIC {
            return Err(StoreError::Invalid);
        }
        let hash = super::sha256_hex(&bytes);
        let secret = encode_secret(&hash, writer, owner)?;
        atomic_write(&self.dir, &format!("{hash}.json"), &bytes)?;
        // Sole commit point. Failed/lost commits are safe to retry with the same keys.
        self.protected.store(&secret).map_err(key_error)?;
        let (_, stored) = self.load_unlocked()?.ok_or(StoreError::Lost)?;
        Ok(stored)
    }

    /// Keeps the signed log and checkpoint exactly as previously authenticated.
    /// A missing suffix can delay roster knowledge, but cannot undo this own denial.
    fn persist_own_denial(&self, proof: &SignedRecord) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let (mut public, credentials) = self.load_unlocked()?.ok_or(StoreError::Lost)?;
        credentials
            .authority
            .verify_retirement_receipt(proof, self.device_id)
            .map_err(|_| StoreError::Invalid)?;
        if public.terminal_denial.is_some() {
            return Ok(());
        }
        public.terminal_denial = Some(proof.clone());
        let bytes = serde_json::to_vec(&public).map_err(|_| StoreError::Invalid)?;
        if bytes.len() as u64 > MAX_PUBLIC {
            return Err(StoreError::Invalid);
        }
        let hash = super::sha256_hex(&bytes);
        let secret = encode_secret(&hash, &credentials.writer, credentials.owner.as_deref())?;
        atomic_write(&self.dir, &format!("{hash}.json"), &bytes)?;
        self.protected.store(&secret).map_err(key_error)?;
        let (saved, _) = self.load_unlocked()?.ok_or(StoreError::Lost)?;
        if saved.terminal_denial.is_none() {
            return Err(StoreError::Lost);
        }
        Ok(())
    }
}

fn lock_at(dir: &Path) -> Result<File, StoreError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(dir.join("operation.lock"))
        .map_err(|_| StoreError::Io)?;
    private_file(&file, 0)?;
    flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
        if error == rustix::io::Errno::WOULDBLOCK {
            StoreError::Busy
        } else {
            StoreError::Io
        }
    })?;
    Ok(file)
}

fn private_dir(path: &Path) -> Result<(), StoreError> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return Err(StoreError::Io),
    }
    let meta = fs::symlink_metadata(path).map_err(|_| StoreError::Io)?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(StoreError::Lost);
    }
    Ok(())
}

fn private_file(file: &File, max: u64) -> Result<(), StoreError> {
    let meta = file.metadata().map_err(|_| StoreError::Io)?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || (max != 0 && meta.len() > max)
    {
        return Err(StoreError::Lost);
    }
    Ok(())
}

fn read_private(path: &Path, max: u64) -> Result<Vec<u8>, StoreError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|_| StoreError::Lost)?;
    private_file(&file, max)?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| StoreError::Io)?;
    if bytes.len() as u64 > max {
        return Err(StoreError::Lost);
    }
    Ok(bytes)
}

fn atomic_write(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
    // Unique private temporary files allow retries even after an interrupted process
    // left a temporary file. NamedTempFile removes only its own file on failure.
    let mut file = tempfile::Builder::new()
        .prefix(".registry.")
        .tempfile_in(dir)
        .map_err(|_| StoreError::Io)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| StoreError::Io)?;
    file.write_all(bytes).map_err(|_| StoreError::Io)?;
    file.as_file().sync_all().map_err(|_| StoreError::Io)?;
    file.persist(dir.join(name)).map_err(|_| StoreError::Io)?;
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|_| StoreError::Io)
}

fn encode_secret(
    hash: &str,
    writer: &SigningKey,
    owner: Option<&SigningKey>,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let writer = writer.pkcs8().map_err(|_| StoreError::Invalid)?;
    let owner = owner
        .map(SigningKey::pkcs8)
        .transpose()
        .map_err(|_| StoreError::Invalid)?;
    let owner = owner
        .as_ref()
        .map(|bytes| bytes.as_slice())
        .unwrap_or_default();
    if writer.is_empty()
        || writer.len() > u16::MAX as usize
        || owner.len() > u16::MAX as usize
        || hash.len() != 64
    {
        return Err(StoreError::Invalid);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        MAGIC.len() + 68 + writer.len() + owner.len(),
    ));
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(hash.as_bytes());
    bytes.extend_from_slice(&(writer.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&(owner.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&writer);
    bytes.extend_from_slice(owner);
    if bytes.len() > MAX_SECRET {
        return Err(StoreError::Invalid);
    }
    Ok(bytes)
}

fn decode_secret(bytes: &[u8]) -> Result<(String, SigningKey, Option<SigningKey>), StoreError> {
    if bytes.len() > MAX_SECRET {
        return Err(StoreError::Lost);
    }
    let bytes = bytes.strip_prefix(MAGIC).ok_or(StoreError::Lost)?;
    if bytes.len() < 68 {
        return Err(StoreError::Lost);
    }
    let hash = std::str::from_utf8(&bytes[..64]).map_err(|_| StoreError::Lost)?;
    if !hash
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(StoreError::Lost);
    }
    let writer_len = usize::from(u16::from_be_bytes([bytes[64], bytes[65]]));
    let owner_len = usize::from(u16::from_be_bytes([bytes[66], bytes[67]]));
    if writer_len == 0 || bytes.len() != 68 + writer_len + owner_len {
        return Err(StoreError::Lost);
    }
    let writer =
        SigningKey::from_pkcs8(&bytes[68..68 + writer_len]).map_err(|_| StoreError::Lost)?;
    let owner = if owner_len == 0 {
        None
    } else {
        Some(SigningKey::from_pkcs8(&bytes[68 + writer_len..]).map_err(|_| StoreError::Lost)?)
    };
    Ok((hash.to_owned(), writer, owner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::MemoryKeyStore;
    use crate::sync::standalone_authority::{Action, Record, Scope, Writer, root_fingerprint};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    const ORIGIN: &str = "https://standalone.example";
    const TEAM: &str = "t_abcdefgh23";

    struct Fixture {
        dir: tempfile::TempDir,
        store: Store,
        protected: Arc<MemoryKeyStore>,
        identity: Vec<u8>,
        writer: SigningKey,
        root: SigningKey,
        pin: RootPin,
        records: Vec<SignedRecord>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let identity = crate::sync::DeviceKey::generate()
                .unwrap()
                .public_key()
                .to_vec();
            let root = SigningKey::generate().unwrap();
            let writer = SigningKey::generate().unwrap();
            let pin = RootPin::new(
                Scope::new(ORIGIN, TEAM).unwrap(),
                1,
                &root_fingerprint(&root.public_key()).unwrap(),
            )
            .unwrap();
            let record = Record::bootstrap(
                &pin,
                Writer {
                    device_id: 7,
                    identity: crate::sync::encode_b64u(&identity),
                    public_key: writer.public_key(),
                },
                None,
            )
            .unwrap();
            let records = vec![root.sign_record(record).unwrap()];
            let protected = Arc::new(MemoryKeyStore::new());
            let store =
                Store::in_directory(dir.path(), ORIGIN, TEAM, 7, &identity, protected.clone())
                    .unwrap();
            Self {
                dir,
                store,
                protected,
                identity,
                writer,
                root,
                pin,
                records,
            }
        }
        fn save(&self) -> Result<StoredCredentials, StoreError> {
            self.store.store_authenticated(
                &self.pin,
                &self.root.public_key(),
                &self.records,
                &self.writer,
                Some(&self.root),
            )
        }
    }

    #[test]
    fn co_key_owner_key_and_authenticated_checkpoint_round_trip_outside_vault() {
        let fixture = Fixture::new();
        assert!(fixture.store.load_authenticated().unwrap().is_none());
        let first = fixture.save().unwrap();
        let loaded = fixture.store.load_authenticated().unwrap().unwrap();
        assert_eq!(loaded.writer.public_key(), first.writer.public_key());
        assert_eq!(
            loaded.owner.unwrap().public_key(),
            fixture.root.public_key()
        );
        assert_eq!(loaded.authority.pin(), &fixture.pin);
        assert_eq!(loaded.authority.records(), fixture.records);
        let protected = fixture.protected.read().unwrap().unwrap();
        assert!(protected.len() <= MAX_SECRET);
        // Public log alone has no private seed or PKCS#8 material.
        let (hash, _, _) = decode_secret(&protected).unwrap();
        let public = fs::read(fixture.store.dir.join(format!("{hash}.json"))).unwrap();
        let writer = fixture.writer.pkcs8().unwrap();
        let root = fixture.root.pkcs8().unwrap();
        assert!(
            !public
                .windows(writer.len())
                .any(|part| part == writer.as_slice())
        );
        assert!(
            !public
                .windows(root.len())
                .any(|part| part == root.as_slice())
        );
        assert_eq!(
            fs::metadata(&fixture.store.dir).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(fixture.store.dir.join(format!("{hash}.json")))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn restored_public_log_or_copied_membership_cannot_authorize_a_writer() {
        let fixture = Fixture::new();
        fixture.save().unwrap();
        fixture.protected.delete().unwrap();
        assert!(fixture.store.load_authenticated().unwrap().is_none());
        // Even reinstalling a valid old protected record under another identity's
        // namespace cannot make the copied key a writer for that identity.
        fixture.save().unwrap();
        let other = crate::sync::DeviceKey::generate().unwrap();
        let copied = Store::in_directory(
            fixture.dir.path(),
            ORIGIN,
            TEAM,
            7,
            other.public_key(),
            fixture.protected.clone(),
        )
        .unwrap();
        assert!(matches!(copied.load_authenticated(), Err(StoreError::Lost)));
        assert_eq!(
            copied
                .store_authenticated(
                    &fixture.pin,
                    &fixture.root.public_key(),
                    &fixture.records,
                    &fixture.writer,
                    Some(&fixture.root)
                )
                .unwrap_err(),
            StoreError::Invalid
        );
    }

    #[test]
    fn altered_public_file_and_rollback_are_refused_but_owner_revocation_is_durable() {
        let mut fixture = Fixture::new();
        let initial = fixture.save().unwrap();
        let revoke = initial
            .authority
            .next_record(Action::Revoke { device_id: 7 })
            .unwrap();
        fixture
            .records
            .push(fixture.root.sign_record(revoke).unwrap());
        let revoked = fixture.save().unwrap();
        assert!(!revoked.authority.authorizes_writer(
            7,
            &fixture.identity,
            &fixture.writer.public_key()
        ));
        assert!(fixture.store.load_authenticated().unwrap().is_some());
        assert_eq!(
            fixture
                .store
                .store_authenticated(
                    &fixture.pin,
                    &fixture.root.public_key(),
                    &fixture.records[..1],
                    &fixture.writer,
                    Some(&fixture.root)
                )
                .unwrap_err(),
            StoreError::Conflict
        );
        let secret = fixture.protected.read().unwrap().unwrap();
        let (hash, _, _) = decode_secret(&secret).unwrap();
        let path = fixture.store.dir.join(format!("{hash}.json"));
        fs::write(&path, b"{}").unwrap();
        assert_eq!(
            fixture.store.load_authenticated().unwrap_err(),
            StoreError::Lost
        );
    }

    #[test]
    fn binding_lock_links_open_files_and_size_limits_fail_closed() {
        let fixture = Fixture::new();
        fixture.save().unwrap();
        let lock = fixture.store.lock().unwrap();
        assert_eq!(
            fixture.store.load_authenticated().unwrap_err(),
            StoreError::Busy
        );
        drop(lock);
        let secret = fixture.protected.read().unwrap().unwrap();
        let (hash, _, _) = decode_secret(&secret).unwrap();
        let path = fixture.store.dir.join(format!("{hash}.json"));
        let target = fixture.dir.path().join("public-copy");
        fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(
            fixture.store.load_authenticated().unwrap_err(),
            StoreError::Lost
        );
        fs::remove_file(&path).unwrap();
        fs::rename(&target, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            fixture.store.load_authenticated().unwrap_err(),
            StoreError::Lost
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_PUBLIC + 1)
            .unwrap();
        assert_eq!(
            fixture.store.load_authenticated().unwrap_err(),
            StoreError::Lost
        );
        assert!(decode_secret(&vec![0; MAX_SECRET + 1]).is_err());
    }

    struct FailingStore {
        key: MemoryKeyStore,
        fail: AtomicBool,
    }
    impl DeviceKeyStore for FailingStore {
        fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>, DeviceKeyError> {
            self.key.read()
        }
        fn store(&self, bytes: &[u8]) -> Result<(), DeviceKeyError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(DeviceKeyError::Failed("synthetic failure".into()));
            }
            self.key.store(bytes)
        }
        fn delete(&self) -> Result<bool, DeviceKeyError> {
            self.key.delete()
        }
    }

    #[test]
    fn failed_commit_keeps_old_checkpoint_and_exact_retry_completes() {
        let fixture = Fixture::new();
        let protected = Arc::new(FailingStore {
            key: MemoryKeyStore::new(),
            fail: AtomicBool::new(false),
        });
        let store = Store::in_directory(
            fixture.dir.path(),
            ORIGIN,
            TEAM,
            7,
            &fixture.identity,
            protected.clone(),
        )
        .unwrap();
        let initial = store
            .store_authenticated(
                &fixture.pin,
                &fixture.root.public_key(),
                &fixture.records,
                &fixture.writer,
                None,
            )
            .unwrap();
        let next = initial
            .authority
            .next_record(Action::Revoke { device_id: 7 })
            .unwrap();
        let mut records = fixture.records.clone();
        records.push(fixture.root.sign_record(next).unwrap());
        protected.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            store
                .store_authenticated(
                    &fixture.pin,
                    &fixture.root.public_key(),
                    &records,
                    &fixture.writer,
                    None
                )
                .unwrap_err(),
            StoreError::Io
        );
        assert_eq!(
            store
                .load_authenticated()
                .unwrap()
                .unwrap()
                .authority
                .sequence(),
            1
        );
        protected.fail.store(false, Ordering::SeqCst);
        assert_eq!(
            store
                .store_authenticated(
                    &fixture.pin,
                    &fixture.root.public_key(),
                    &records,
                    &fixture.writer,
                    None
                )
                .unwrap()
                .authority
                .sequence(),
            2
        );
    }

    #[test]
    fn linux_protected_file_preserves_keys_and_rejects_open_permissions() {
        let fixture = Fixture::new();
        let protected = Arc::new(crate::connect::FileKeyStore::new(
            fixture.store.dir.join("device-key"),
        ));
        let store = Store::in_directory(
            fixture.dir.path(),
            ORIGIN,
            TEAM,
            7,
            &fixture.identity,
            protected.clone(),
        )
        .unwrap();
        store
            .store_authenticated(
                &fixture.pin,
                &fixture.root.public_key(),
                &fixture.records,
                &fixture.writer,
                Some(&fixture.root),
            )
            .unwrap();
        assert_eq!(
            fs::metadata(protected.path()).unwrap().mode() & 0o777,
            0o600
        );
        assert!(store.load_authenticated().unwrap().is_some());
        fs::set_permissions(protected.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(store.load_authenticated().unwrap_err(), StoreError::Lost);
        let account = protected_account(ORIGIN, TEAM, 7, &fixture.identity).unwrap();
        assert!(account.len() <= 64 && account.starts_with("standalone-v1."));
        assert_ne!(
            account,
            protected_account(ORIGIN, TEAM, 8, &fixture.identity).unwrap()
        );
    }

    #[test]
    fn pending_proposal_survives_reopen_conflicts_and_uncertain_retry_until_explicit_delete() {
        let dir = tempfile::tempdir().unwrap();
        let protected = Arc::new(MemoryKeyStore::new());
        let digest = super::super::sha256_hex(b"synthetic-create-team-context");
        let first = PendingDraft::in_directory(dir.path(), &digest, protected.clone());
        assert!(first.read().unwrap().is_none());
        assert!(!first.dir.exists());
        first.store(b"synthetic-private-proposal").unwrap();
        // A process ending or an uncertain HTTP response retains the exact proposal.
        drop(first);
        let reopened = PendingDraft::in_directory(dir.path(), &digest, protected.clone());
        assert_eq!(
            reopened.read().unwrap().unwrap().as_slice(),
            b"synthetic-private-proposal"
        );
        reopened.store(b"synthetic-private-proposal").unwrap();
        assert_eq!(
            reopened.store(b"different-proposal").unwrap_err(),
            StoreError::Conflict
        );
        assert_eq!(
            reopened.read().unwrap().unwrap().as_slice(),
            b"synthetic-private-proposal"
        );
        let held = reopened.lock().unwrap();
        assert_eq!(
            reopened.store(b"synthetic-private-proposal").unwrap_err(),
            StoreError::Busy
        );
        drop(held);
        let different_context = PendingDraft::in_directory(
            dir.path(),
            &super::super::sha256_hex(b"other-link"),
            protected,
        );
        assert_eq!(different_context.read().unwrap_err(), StoreError::Lost);
        assert!(reopened.delete().unwrap());
        assert!(reopened.read().unwrap().is_none());
        assert!(!reopened.delete().unwrap());
    }

    #[test]
    fn pending_envelope_is_bounded_and_namespace_is_separate_from_writer() {
        let fixture = Fixture::new();
        let digest = super::super::sha256_hex(b"synthetic-pair-context");
        let draft =
            PendingDraft::in_directory(fixture.dir.path(), &digest, fixture.protected.clone());
        assert_eq!(draft.store(&[]).unwrap_err(), StoreError::Invalid);
        assert_eq!(
            draft.store(&vec![1; MAX_PENDING_BYTES + 1]).unwrap_err(),
            StoreError::Invalid
        );
        let payload = vec![2; MAX_PENDING_BYTES];
        draft.store(&payload).unwrap();
        assert_eq!(fixture.protected.read().unwrap().unwrap().len(), MAX_SECRET);
        assert_eq!(draft.read().unwrap().unwrap().as_slice(), payload);
        assert_eq!(
            pending_account("../../invalid").unwrap_err(),
            StoreError::Invalid
        );
        let account = pending_account(&digest).unwrap();
        assert_eq!(account.len(), 57);
        assert_ne!(
            account,
            protected_account(ORIGIN, TEAM, 7, &fixture.identity).unwrap()
        );
    }

    #[test]
    fn own_retirement_receipt_is_terminal_on_reopen_without_advancing_missing_roster() {
        let mut fixture = Fixture::new();
        let initial = fixture.save().unwrap();
        let checkpoint = crate::sync::standalone_authority::Checkpoint {
            vault_id: "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77".into(),
            version: 1,
            head_sha256: "1".repeat(64),
        };
        let local_checkpoint = fixture
            .root
            .sign_record(
                initial
                    .authority
                    .next_record(Action::Checkpoint {
                        checkpoint: checkpoint.clone(),
                    })
                    .unwrap(),
            )
            .unwrap();
        fixture.records.push(local_checkpoint);
        let local = fixture.save().unwrap();
        let mut remote = local.authority.clone();
        let unseen = fixture
            .root
            .sign_record(
                remote
                    .next_record(Action::Checkpoint { checkpoint })
                    .unwrap(),
            )
            .unwrap();
        remote.apply(&[unseen]).unwrap();
        let receipt = fixture
            .root
            .sign_record(remote.next_record(Action::Revoke { device_id: 7 }).unwrap())
            .unwrap();

        // A valid owner signature cannot target another device, scope, epoch or
        // conflicting already accepted sequence, and another root cannot retire us.
        let mut wrong = receipt.record.clone();
        wrong.action = Action::Revoke { device_id: 8 };
        assert_eq!(
            fixture
                .store
                .persist_own_denial(&fixture.root.sign_record(wrong).unwrap())
                .unwrap_err(),
            StoreError::Invalid
        );
        let mut wrong = receipt.record.clone();
        wrong.scope.origin = "https://other.example".into();
        assert_eq!(
            fixture
                .store
                .persist_own_denial(&fixture.root.sign_record(wrong).unwrap())
                .unwrap_err(),
            StoreError::Invalid
        );
        let mut wrong = receipt.record.clone();
        wrong.epoch += 1;
        assert_eq!(
            fixture
                .store
                .persist_own_denial(&fixture.root.sign_record(wrong).unwrap())
                .unwrap_err(),
            StoreError::Invalid
        );
        let mut wrong = receipt.record.clone();
        wrong.sequence = 2;
        assert_eq!(
            fixture
                .store
                .persist_own_denial(&fixture.root.sign_record(wrong).unwrap())
                .unwrap_err(),
            StoreError::Invalid
        );
        let other_root = SigningKey::generate().unwrap();
        assert_eq!(
            fixture
                .store
                .persist_own_denial(&other_root.sign_record(receipt.record.clone()).unwrap())
                .unwrap_err(),
            StoreError::Invalid
        );
        assert_eq!(
            fixture
                .store
                .load_authenticated()
                .unwrap()
                .unwrap()
                .authority,
            local.authority
        );

        fixture.store.persist_own_denial(&receipt).unwrap();
        fixture.store.persist_own_denial(&receipt).unwrap();
        assert_eq!(
            fixture.store.load_authenticated().unwrap_err(),
            StoreError::Retired
        );
        let reopened = Store::in_directory(
            fixture.dir.path(),
            ORIGIN,
            TEAM,
            7,
            &fixture.identity,
            fixture.protected.clone(),
        )
        .unwrap();
        assert_eq!(
            reopened.load_authenticated().unwrap_err(),
            StoreError::Retired
        );
        let (public, preserved) = reopened.load_unlocked().unwrap().unwrap();
        assert_eq!(public.terminal_denial, Some(receipt));
        assert_eq!(public.records, fixture.records);
        assert_eq!(preserved.authority, local.authority);
        assert_eq!(preserved.authority.sequence(), 2);
        assert_eq!(fixture.save().unwrap_err(), StoreError::Retired);
        assert_eq!(
            reopened.load_authenticated().unwrap_err(),
            StoreError::Retired
        );
    }
}
