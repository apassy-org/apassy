//! The node certificate of the TLS front (plan D2).
//!
//! rcgen, ML-DSA-65, self-signed, 10 years, subject `Apassy node <machine name>`. It is
//! made at the first start. The DER is in `<dir>/cert.der`; the PKCS#8 key is sealed
//! (`super::sealed_key`, info `apassy-node-front-v1`, the SHA-256 of the DER as the
//! associated data) in `<dir>/key.sealed`, mode 0600. `<dir>` is `node/front` and has
//! mode 0700.
//!
//! The pin is `b64u(SHA-256(DER))`. The clients ignore the name and the dates; only the
//! pin counts. A pin that pairings know must not change silently: when both files are
//! there and the key does not open (another master key), loading fails and the caller
//! decides ([`NodeCertificate::replace`] makes a new pin, so every device pairs again).
//! Existing P-256 certificates remain readable and keep their pin. They require
//! explicit replacement and owner-verified pairing before the strict TLS front
//! can serve them; loading a certificate never upgrades its identity implicitly.
//! An explicit headless migration atomically writes `identity-v2.json` (0600),
//! containing the certificate and sealed key. Its authenticated predecessor pin
//! identifies retries after a lost response. Every loader prefers this record;
//! malformed or unreadable records never fall back to the retained legacy files.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use rustix::fs::{FlockOperation, OFlags, flock};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use super::pin::Pin;
use super::sealed_key::{self, FRONT_INFO, SealError};

/// The file of the certificate DER.
pub const CERT_FILE: &str = "cert.der";
/// The file of the sealed private key.
pub const KEY_FILE: &str = "key.sealed";
/// A committed migration: certificate, sealed key and authenticated predecessor pin.
/// Legacy files stay intact; every loader gives this atomic record precedence.
pub const MIGRATED_FILE: &str = "identity-v2.json";
/// A file of the front is at most this long.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The machine name in the subject has at most this many characters.
const MAX_NAME_CHARS: usize = 40;
const VALID_DAYS: i64 = 3650;

/// Excludes a headless server and local identity migration for the entire operation.
/// The persistent lock file must never be unlinked; the kernel releases the lock.
#[derive(Debug)]
pub struct NodeIdentityLease {
    _file: File,
    node_dir: PathBuf,
}

impl NodeIdentityLease {
    pub fn acquire(node_dir: &Path) -> Result<Self, CertificateError> {
        ensure_private_dir(node_dir)?;
        Ok(Self {
            _file: lock_file(node_dir, "identity-operation.lock")?,
            node_dir: node_dir.to_owned(),
        })
    }
}

fn lock_file(dir: &Path, name: &str) -> Result<File, CertificateError> {
    let path = dir.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(&path)
        .map_err(|_| files_error("cannot open the identity lock", &path))?;
    let meta = file
        .metadata()
        .map_err(|_| files_error("cannot inspect the identity lock", &path))?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err(files_error(
            "the identity lock is not private and owned by this user",
            &path,
        ));
    }
    flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| {
        files_error(
            "the node or an identity operation is running; stop it and retry",
            &path,
        )
    })?;
    Ok(file)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MigratedIdentity {
    version: u8,
    predecessor_pin: String,
    der: Vec<u8>,
    sealed: Vec<u8>,
}

impl MigratedIdentity {
    fn read(dir: &Path) -> Result<Option<Self>, CertificateError> {
        let Some(bytes) = read_file(&dir.join(MIGRATED_FILE), true)? else {
            return Ok(None);
        };
        let stored: Self = serde_json::from_slice(&bytes).map_err(|_| {
            files_error(
                "invalid migrated identity; no legacy fallback is allowed",
                dir,
            )
        })?;
        if stored.version != 2
            || super::pin::parse(&stored.predecessor_pin).is_none()
            || stored.der.is_empty()
        {
            return Err(files_error("unsupported migrated identity", dir));
        }
        Ok(Some(stored))
    }

    fn context(&self) -> Vec<u8> {
        let mut context = b"apassy-node-identity-v2\0".to_vec();
        context.extend_from_slice(Pin::of_certificate(&self.der).as_bytes());
        context.extend_from_slice(self.predecessor_pin.as_bytes());
        context
    }

    fn open(self, master_key: &[u8]) -> Result<NodeCertificate, CertificateError> {
        let key = sealed_key::open(master_key, FRONT_INFO, &self.context(), &self.sealed)?;
        super::tls_front::server_config(&self.der, &key)
            .map_err(|_| CertificateError::Unreadable)?;
        Ok(NodeCertificate {
            pin: Pin::of_certificate(&self.der),
            der: self.der,
            key,
        })
    }

    fn save(
        certificate: &NodeCertificate,
        dir: &Path,
        master_key: &[u8],
        predecessor: Pin,
    ) -> Result<(), CertificateError> {
        let mut stored = Self {
            version: 2,
            predecessor_pin: predecessor.text(),
            der: certificate.der.clone(),
            sealed: Vec::new(),
        };
        stored.sealed =
            sealed_key::seal(master_key, FRONT_INFO, &stored.context(), &certificate.key)?;
        let bytes = serde_json::to_vec(&stored)
            .map_err(|_| CertificateError::Make("cannot encode the identity".into()))?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(CertificateError::Make(
                "identity exceeds the storage limit".into(),
            ));
        }
        write_replacing(&dir.join(MIGRATED_FILE), &bytes)?;
        File::open(dir)
            .and_then(|file| file.sync_all())
            .map_err(|_| {
                files_error(
                    "identity committed but directory sync failed; retry with the same old pin",
                    dir,
                )
            })
    }
}

/// Why the certificate is not there.
#[derive(Debug)]
pub enum CertificateError {
    /// A file or the directory cannot be read or written, or is not private.
    Files(String),
    /// Both files are there and the key does not open with this master key, or does
    /// not belong to the certificate.
    Unreadable,
    /// The master key is too short.
    WeakKey,
    /// rcgen failed to make a certificate.
    Make(String),
}

impl std::fmt::Display for CertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Files(why) => write!(f, "the node certificate files: {why}"),
            Self::Unreadable => f.write_str(
                "the node certificate is incomplete, does not match, or cannot open with this node key; restore the matching identity/key or explicitly replace it before pairing again",
            ),
            Self::WeakKey => f.write_str("the node master key is too short"),
            Self::Make(why) => write!(f, "the node certificate cannot be made: {why}"),
        }
    }
}

impl std::error::Error for CertificateError {}

impl From<SealError> for CertificateError {
    fn from(error: SealError) -> Self {
        match error {
            SealError::WeakKey => Self::WeakKey,
            SealError::Random => Self::Make("no randomness".to_owned()),
            SealError::Open => Self::Unreadable,
        }
    }
}

/// The certificate of the front and its private key.
pub struct NodeCertificate {
    /// The certificate, DER.
    pub der: Vec<u8>,
    /// `SHA-256(der)`.
    pub pin: Pin,
    /// The private key, PKCS#8. It is erased on drop.
    pub key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for NodeCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeCertificate")
            .field("pin", &self.pin)
            .field("der_bytes", &self.der.len())
            .field("key", &"[redacted]")
            .finish()
    }
}

/// The subject name: `Apassy node <name>`, no control character, at most 40
/// characters of the name, `Apassy node` alone when nothing is left.
pub fn subject_name(machine_name: &str) -> String {
    let clean: String = machine_name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        "Apassy node".to_owned()
    } else {
        format!("Apassy node {clean}")
    }
}

/// The associated data of the sealed key: it binds the key to its certificate.
fn seal_context(der: &[u8]) -> Vec<u8> {
    let mut context = b"apassy-node-front-cert\0".to_vec();
    context.extend_from_slice(Pin::of_certificate(der).as_bytes());
    context
}

impl NodeCertificate {
    /// Make a new certificate in memory. Nothing is written.
    pub fn generate(machine_name: &str) -> Result<Self, CertificateError> {
        let fail = |error: rcgen::Error| CertificateError::Make(error.to_string());
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(fail)?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, subject_name(machine_name));
        name.push(DnType::OrganizationName, "Apassy");
        params.distinguished_name = name;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(VALID_DAYS);
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).map_err(fail)?;
        let cert = params.self_signed(&key).map_err(fail)?;
        let der = cert.der().to_vec();
        Ok(Self {
            pin: Pin::of_certificate(&der),
            der,
            key: Zeroizing::new(key.serialize_der()),
        })
    }

    /// Load the certificate of `dir`, or make and write one when both legacy files are
    /// missing. Both files there and a key that does not open: [`CertificateError::Unreadable`].
    pub fn load_or_make(
        dir: &Path,
        master_key: &[u8],
        machine_name: &str,
    ) -> Result<Self, CertificateError> {
        ensure_private_dir(dir)?;
        let _lock = lock_file(dir, "identity-storage.lock")?;
        Self::load_or_make_locked(dir, master_key, machine_name)
    }

    fn load_or_make_locked(
        dir: &Path,
        master_key: &[u8],
        machine_name: &str,
    ) -> Result<Self, CertificateError> {
        if let Some(stored) = MigratedIdentity::read(dir)? {
            return stored.open(master_key);
        }
        let der = read_file(&dir.join(CERT_FILE), false)?;
        let sealed = read_file(&dir.join(KEY_FILE), true)?;
        match (der, sealed) {
            (Some(der), Some(sealed)) => {
                let key = sealed_key::open(master_key, FRONT_INFO, &seal_context(&der), &sealed)?;
                let certificate = Self {
                    pin: Pin::of_certificate(&der),
                    der,
                    key,
                };
                // Validate storage independently of the current transport minimum:
                // a legacy identity must stay readable, never silently replaced.
                super::tls_front::validate_identity(&certificate.der, &certificate.key)
                    .map_err(|_| CertificateError::Unreadable)?;
                Ok(certificate)
            }
            (None, None) => Self::replace_locked(dir, master_key, machine_name),
            // A missing file might belong to a previously paired identity. Never
            // turn loss or an interrupted write into an implicit pin rotation.
            _ => Err(CertificateError::Unreadable),
        }
    }

    /// Read the active public fingerprint without opening its key. A malformed
    /// committed migration is an error, never a reason to return the legacy pin.
    pub fn stored_pin(dir: &Path) -> Result<Option<Pin>, CertificateError> {
        Ok(Self::stored_identity(dir)?.map(|(pin, _)| pin))
    }

    /// One public status snapshot: never combine a legacy pin read before commit
    /// with a migration flag read after it.
    pub fn stored_identity(dir: &Path) -> Result<Option<(Pin, Option<Pin>)>, CertificateError> {
        if let Some(stored) = MigratedIdentity::read(dir)? {
            return Ok(Some((
                Pin::of_certificate(&stored.der),
                super::pin::parse(&stored.predecessor_pin),
            )));
        }
        Ok(read_file(&dir.join(CERT_FILE), false)?.map(|der| (Pin::of_certificate(&der), None)))
    }

    /// Public migration receipt hint for settings/retry selection. The migration
    /// operation still authenticates this value before accepting a completed retry.
    pub fn migration_predecessor(dir: &Path) -> Result<Option<Pin>, CertificateError> {
        Ok(Self::stored_identity(dir)?.and_then(|(_, predecessor)| predecessor))
    }

    /// Explicit local-owner migration, after stopping all users of this identity.
    /// `expected` must be the full old fingerprint the owner confirmed. A retry of
    /// that same committed migration returns its existing identity. Other pins fail.
    /// The caller holds [`NodeIdentityLease`] across the operation and key loading.
    pub fn migrate_legacy(
        lease: &NodeIdentityLease,
        master_key: &[u8],
        machine_name: &str,
        expected: Pin,
    ) -> Result<(Self, bool), CertificateError> {
        let front = lease.node_dir.join("front");
        let dir = front.as_path();
        ensure_private_dir(dir)?;
        let _lock = lock_file(dir, "identity-storage.lock")?;
        if let Some(stored) = MigratedIdentity::read(dir)? {
            if stored.predecessor_pin != expected.text() {
                return Err(files_error(
                    "the confirmed pin does not identify this migration",
                    dir,
                ));
            }
            let certificate = stored.open(master_key)?;
            // A previous attempt may have committed the rename but reported a
            // directory-sync failure. A successful retry must make it durable.
            File::open(dir)
                .and_then(|file| file.sync_all())
                .map_err(|_| {
                    files_error(
                        "cannot make the committed identity durable; retry with the same old pin",
                        dir,
                    )
                })?;
            return Ok((certificate, false));
        }
        let Some(pin) = Self::stored_pin(dir)? else {
            return Err(files_error("there is no existing identity to migrate", dir));
        };
        if pin != expected {
            return Err(files_error(
                "the confirmed pin does not match the stored identity",
                dir,
            ));
        }
        let current = Self::load_or_make_locked(dir, master_key, machine_name)?;
        if super::tls_front::server_config(&current.der, &current.key).is_ok() {
            return Err(files_error(
                "the identity already meets the post-quantum policy; no migration was committed",
                dir,
            ));
        }
        let replacement = Self::generate(machine_name)?;
        super::tls_front::server_config(&replacement.der, &replacement.key)
            .map_err(|error| CertificateError::Make(error.to_string()))?;
        MigratedIdentity::save(&replacement, dir, master_key, expected)?;
        Ok((replacement, true))
    }

    /// Make a new certificate and write it over the files of `dir`. The pin changes:
    /// every paired device pairs again.
    pub fn replace(
        dir: &Path,
        master_key: &[u8],
        machine_name: &str,
    ) -> Result<Self, CertificateError> {
        ensure_private_dir(dir)?;
        let _lock = lock_file(dir, "identity-storage.lock")?;
        Self::replace_locked(dir, master_key, machine_name)
    }

    fn replace_locked(
        dir: &Path,
        master_key: &[u8],
        machine_name: &str,
    ) -> Result<Self, CertificateError> {
        let certificate = Self::generate(machine_name)?;
        if let Some(stored) = MigratedIdentity::read(dir)? {
            MigratedIdentity::save(
                &certificate,
                dir,
                master_key,
                Pin::of_certificate(&stored.der),
            )?;
            return Ok(certificate);
        }
        let sealed = sealed_key::seal(
            master_key,
            FRONT_INFO,
            &seal_context(&certificate.der),
            &certificate.key,
        )?;
        // The key first: a stop between the two renames leaves an identity that
        // refuses to load. Startup never guesses whether the old pin was paired.
        write_replacing(&dir.join(KEY_FILE), &sealed)?;
        write_replacing(&dir.join(CERT_FILE), &certificate.der)?;
        Ok(certificate)
    }
}

fn files_error(why: &str, path: &Path) -> CertificateError {
    CertificateError::Files(format!("{why}: {}", path.display()))
}

/// Make `dir` a real directory of this user with mode 0700.
fn ensure_private_dir(dir: &Path) -> Result<(), CertificateError> {
    match fs::symlink_metadata(dir) {
        Ok(meta)
            if meta.is_dir()
                && !meta.file_type().is_symlink()
                && meta.uid() == rustix::process::geteuid().as_raw() =>
        {
            if meta.permissions().mode() & 0o077 != 0 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| files_error("the directory cannot be made private", dir))?;
            }
            Ok(())
        }
        Ok(_) => Err(files_error("not a directory", dir)),
        Err(error) if error.kind() == ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|_| files_error("the directory cannot be made", dir)),
        Err(_) => Err(files_error("the directory cannot be read", dir)),
    }
}

/// A plain file of at most [`MAX_FILE_BYTES`], or `None` when it is missing. A link, a
/// file that is too long, and (for a `private` file) a file that others can read are
/// refused.
fn read_file(path: &Path, private: bool) -> Result<Option<Vec<u8>>, CertificateError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(files_error("cannot be read", path)),
    };
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.nlink() != 1
    {
        return Err(files_error("not a plain file", path));
    }
    if private && meta.mode() & 0o077 != 0 {
        return Err(files_error("other users can read it", path));
    }
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| files_error("cannot be read", path))?;
    if u64::try_from(bytes.len()).is_ok_and(|length| length > MAX_FILE_BYTES) || bytes.is_empty() {
        return Err(files_error("has a wrong length", path));
    }
    Ok(Some(bytes))
}

/// Write `bytes` to a new temporary file of mode 0600 next to `path` and rename it over
/// `path`.
fn write_replacing(path: &Path, bytes: &[u8]) -> Result<(), CertificateError> {
    let temporary: PathBuf = path.with_extension("tmp");
    let _ = fs::remove_file(&temporary);
    let result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(files_error("cannot be written", path));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SignatureScheme;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    const MASTER: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn legacy_identity(dir: &Path) -> NodeCertificate {
        ensure_private_dir(dir).expect("private front");
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("legacy key");
        let cert = CertificateParams::new(Vec::<String>::new())
            .expect("params")
            .self_signed(&key)
            .expect("legacy certificate");
        let der = cert.der().to_vec();
        let key = Zeroizing::new(key.serialize_der());
        let sealed =
            sealed_key::seal(MASTER, FRONT_INFO, &seal_context(&der), &key).expect("sealed key");
        write_replacing(&dir.join(KEY_FILE), &sealed).expect("key file");
        write_replacing(&dir.join(CERT_FILE), &der).expect("certificate file");
        NodeCertificate {
            pin: Pin::of_certificate(&der),
            der,
            key,
        }
    }

    #[test]
    fn migration_requires_the_old_pin_and_retries_the_same_atomic_commit() {
        let node = tempfile::tempdir().expect("node");
        let front = node.path().join("front");
        let old = legacy_identity(&front);
        let old_sealed = fs::read(front.join(KEY_FILE)).expect("legacy sealed key");
        let lease = NodeIdentityLease::acquire(node.path()).expect("stopped node lease");
        let unknown = Pin::of_certificate(b"unknown identity");
        assert!(NodeCertificate::migrate_legacy(&lease, MASTER, "node", unknown).is_err());
        assert!(!front.join(MIGRATED_FILE).exists());
        assert!(NodeCertificate::migrate_legacy(&lease, &[9; 32], "node", old.pin).is_err());
        assert!(!front.join(MIGRATED_FILE).exists());

        // A crash before rename leaves an uncommitted temporary record. Loading
        // still yields the original complete identity; retry can safely replace it.
        fs::write(front.join("identity-v2.tmp"), b"incomplete pending write").expect("stage");
        let untouched =
            NodeCertificate::load_or_make(&front, MASTER, "node").expect("old identity");
        assert_eq!(untouched.pin, old.pin);
        let (first, changed) =
            NodeCertificate::migrate_legacy(&lease, MASTER, "node", old.pin).expect("migration");
        assert!(changed);
        assert_ne!(first.pin, old.pin);
        assert_eq!(
            fs::read(front.join(CERT_FILE)).expect("old cert retained"),
            old.der
        );
        assert_eq!(
            fs::read(front.join(KEY_FILE)).expect("old key retained"),
            old_sealed
        );
        assert_eq!(
            fs::metadata(front.join(MIGRATED_FILE))
                .expect("record")
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            NodeCertificate::stored_pin(&front).expect("active pin"),
            Some(first.pin)
        );

        // A lost response after commit must not create another key/pin. The receipt
        // authenticates the exact old pin under the existing node master key.
        let committed = fs::read(front.join(MIGRATED_FILE)).expect("committed record");
        let (retry, changed) =
            NodeCertificate::migrate_legacy(&lease, MASTER, "node", old.pin).expect("retry");
        assert!(!changed);
        assert_eq!(retry.pin, first.pin);
        assert_eq!(
            fs::read(front.join(MIGRATED_FILE)).expect("unchanged record"),
            committed
        );
        assert!(NodeCertificate::migrate_legacy(&lease, MASTER, "node", first.pin).is_err());
        let reopened = NodeCertificate::load_or_make(&front, MASTER, "node").expect("reopen");
        assert_eq!(reopened.pin, first.pin);

        let mut tampered: MigratedIdentity = serde_json::from_slice(&committed).expect("record");
        tampered.predecessor_pin = unknown.text();
        write_replacing(
            &front.join(MIGRATED_FILE),
            &serde_json::to_vec(&tampered).expect("json"),
        )
        .expect("tamper receipt");
        assert!(NodeCertificate::migrate_legacy(&lease, MASTER, "node", unknown).is_err());
        assert!(
            NodeCertificate::load_or_make(&front, MASTER, "node").is_err(),
            "never fall back to the old cert"
        );
    }

    #[test]
    fn identity_leases_and_storage_locks_refuse_concurrent_writers() {
        let node = tempfile::tempdir().expect("node");
        let front = node.path().join("front");
        let old = legacy_identity(&front);
        let lease = NodeIdentityLease::acquire(node.path()).expect("first lease");
        assert!(NodeIdentityLease::acquire(node.path()).is_err());
        let storage = lock_file(&front, "identity-storage.lock").expect("storage writer");
        assert!(NodeCertificate::migrate_legacy(&lease, MASTER, "node", old.pin).is_err());
        assert!(NodeCertificate::load_or_make(&front, MASTER, "node").is_err());
        drop(storage);
        drop(lease);
        assert!(NodeIdentityLease::acquire(node.path()).is_ok());
        assert_eq!(
            NodeCertificate::load_or_make(&front, MASTER, "node")
                .expect("unchanged")
                .pin,
            old.pin
        );
    }

    #[test]
    fn malformed_or_public_migration_records_never_fall_back_to_legacy_identity() {
        let node = tempfile::tempdir().expect("node");
        let front = node.path().join("front");
        let old = legacy_identity(&front);
        let lease = NodeIdentityLease::acquire(node.path()).expect("lease");
        let (new, _) =
            NodeCertificate::migrate_legacy(&lease, MASTER, "node", old.pin).expect("migration");
        fs::set_permissions(front.join(MIGRATED_FILE), fs::Permissions::from_mode(0o644))
            .expect("public");
        assert!(NodeCertificate::load_or_make(&front, MASTER, "node").is_err());
        assert!(NodeCertificate::stored_pin(&front).is_err());
        fs::set_permissions(front.join(MIGRATED_FILE), fs::Permissions::from_mode(0o600))
            .expect("private");
        assert_eq!(
            NodeCertificate::load_or_make(&front, MASTER, "node")
                .expect("reopen")
                .pin,
            new.pin
        );
        write_replacing(&front.join(MIGRATED_FILE), b"{}").expect("incomplete committed record");
        assert!(NodeCertificate::load_or_make(&front, MASTER, "node").is_err());
    }

    #[test]
    fn new_certificates_use_the_maintained_ml_dsa_65_tls_signer() {
        let certificate = NodeCertificate::generate("PQ node").expect("generate");
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(&certificate.key[..]));
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .expect("AWS-LC parses the rcgen ML-DSA PKCS#8 key");
        let signer = signing_key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .expect("ML-DSA-65 signer");
        assert_eq!(signer.scheme(), SignatureScheme::ML_DSA_65);
        assert!(
            signing_key
                .choose_scheme(&[
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ED25519,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::ML_DSA_44,
                    SignatureScheme::ML_DSA_87,
                ])
                .is_none()
        );
        super::super::tls_front::server_config(&certificate.der, &certificate.key)
            .expect("the certificate and key match and meet the strict server policy");
    }

    #[test]
    fn legacy_identity_keeps_its_pin_until_explicit_replacement_and_pairing() {
        let dir = tempfile::tempdir().expect("dir");
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("legacy key");
        let cert = CertificateParams::new(Vec::<String>::new())
            .expect("params")
            .self_signed(&key)
            .expect("legacy certificate");
        let der = cert.der().to_vec();
        let old_pin = Pin::of_certificate(&der);
        let sealed = sealed_key::seal(
            MASTER,
            FRONT_INFO,
            &seal_context(&der),
            &key.serialize_der(),
        )
        .expect("seal legacy key");
        write_replacing(&dir.path().join(KEY_FILE), &sealed).expect("write key");
        write_replacing(&dir.path().join(CERT_FILE), &der).expect("write certificate");

        let loaded = NodeCertificate::load_or_make(dir.path(), MASTER, "PQ node")
            .expect("loading must not rotate a legacy identity");
        assert_eq!(loaded.pin, old_pin);
        assert_eq!(loaded.der, der);
        assert_eq!(
            fs::read(dir.path().join(KEY_FILE)).expect("key file"),
            sealed
        );
        assert!(super::super::tls_front::server_config(&loaded.der, &loaded.key).is_err());

        // This is the explicit re-pair primitive. It is never called just because
        // the existing identity uses an older signature algorithm.
        let replaced = NodeCertificate::replace(dir.path(), MASTER, "PQ node").expect("replace");
        assert_ne!(replaced.pin, old_pin);
        super::super::tls_front::server_config(&replaced.der, &replaced.key)
            .expect("new identity meets the server policy");
        let reloaded = NodeCertificate::load_or_make(dir.path(), MASTER, "PQ node")
            .expect("reopen the new identity");
        assert_eq!(reloaded.pin, replaced.pin);
    }

    #[test]
    fn an_openable_key_must_still_match_its_certificate() {
        let dir = tempfile::tempdir().expect("dir");
        let certificate =
            NodeCertificate::load_or_make(dir.path(), MASTER, "PQ node").expect("make certificate");
        let other = NodeCertificate::generate("other node").expect("other key");
        let sealed = sealed_key::seal(
            MASTER,
            FRONT_INFO,
            &seal_context(&certificate.der),
            &other.key,
        )
        .expect("seal mismatched key with the correct certificate context");
        write_replacing(&dir.path().join(KEY_FILE), &sealed).expect("write key");

        assert!(matches!(
            NodeCertificate::load_or_make(dir.path(), MASTER, "PQ node"),
            Err(CertificateError::Unreadable)
        ));
        assert_eq!(
            fs::read(dir.path().join(CERT_FILE)).expect("certificate file"),
            certificate.der
        );
        assert_eq!(
            fs::read(dir.path().join(KEY_FILE)).expect("key file"),
            sealed
        );
    }

    #[test]
    fn the_subject_names_the_machine_cleanly() {
        assert_eq!(subject_name("Mac mini"), "Apassy node Mac mini");
        assert_eq!(subject_name("Mac\nmini"), "Apassy node Macmini");
        assert_eq!(subject_name(""), "Apassy node");
        assert_eq!(subject_name(" \n"), "Apassy node");
        assert_eq!(
            subject_name(&"m".repeat(60)),
            format!("Apassy node {}", "m".repeat(40))
        );
    }

    #[test]
    fn the_first_start_makes_the_files_and_the_next_start_loads_the_same_pin() {
        let dir = tempfile::tempdir().expect("dir");
        let front = dir.path().join("node").join("front");
        let first = NodeCertificate::load_or_make(&front, MASTER, "Mac mini").expect("make");
        assert_eq!(first.pin, Pin::of_certificate(&first.der));
        let key_meta = fs::metadata(front.join(KEY_FILE)).expect("key file");
        assert_eq!(key_meta.mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&front).expect("dir").mode() & 0o777, 0o700);
        let sealed = fs::read(front.join(KEY_FILE)).expect("sealed");
        assert!(
            !sealed
                .windows(first.key.len())
                .any(|window| window == &first.key[..]),
            "the key is not in the file in plain"
        );
        let second = NodeCertificate::load_or_make(&front, MASTER, "Other name").expect("load");
        assert_eq!(second.pin, first.pin);
        assert_eq!(second.der, first.der);
        assert_eq!(&second.key[..], &first.key[..]);
    }

    #[test]
    fn another_master_key_does_not_open_the_key_and_does_not_change_the_pin() {
        let dir = tempfile::tempdir().expect("dir");
        let first = NodeCertificate::load_or_make(dir.path(), MASTER, "Mac").expect("make");
        let mut other = MASTER.to_vec();
        other[5] ^= 1;
        assert!(matches!(
            NodeCertificate::load_or_make(dir.path(), &other, "Mac"),
            Err(CertificateError::Unreadable)
        ));
        // The files are unchanged: the right key still opens them.
        let again = NodeCertificate::load_or_make(dir.path(), MASTER, "Mac").expect("load");
        assert_eq!(again.pin, first.pin);
        let replaced = NodeCertificate::replace(dir.path(), &other, "Mac").expect("replace");
        assert_ne!(replaced.pin, first.pin);
        assert!(NodeCertificate::load_or_make(dir.path(), &other, "Mac").is_ok());
    }

    #[test]
    fn a_key_next_to_another_certificate_does_not_open() {
        let dir = tempfile::tempdir().expect("dir");
        NodeCertificate::load_or_make(dir.path(), MASTER, "Mac").expect("make");
        let other = NodeCertificate::generate("Mac").expect("other");
        fs::write(dir.path().join(CERT_FILE), &other.der).expect("swap the certificate");
        assert!(matches!(
            NodeCertificate::load_or_make(dir.path(), MASTER, "Mac"),
            Err(CertificateError::Unreadable)
        ));
    }

    #[test]
    fn a_missing_half_preserves_the_identity_and_a_readable_key_file_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let first = NodeCertificate::load_or_make(dir.path(), MASTER, "Mac").expect("make");
        fs::remove_file(dir.path().join(CERT_FILE)).expect("remove");
        assert!(matches!(
            NodeCertificate::load_or_make(dir.path(), MASTER, "Mac"),
            Err(CertificateError::Unreadable)
        ));
        fs::write(dir.path().join(CERT_FILE), &first.der).expect("restore certificate");
        fs::set_permissions(dir.path().join(KEY_FILE), fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert!(matches!(
            NodeCertificate::load_or_make(dir.path(), MASTER, "Mac"),
            Err(CertificateError::Files(_))
        ));
    }
}
