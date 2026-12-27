//! The backup versions of the vaults of the account, and the restore of one of them on
//! this device (connect-account-v1 section 17).
//!
//! The steps, each on a worker thread except the last:
//!
//! 1. [`ConnectAccount::backup_vaults`] and [`ConnectAccount::backup_versions`]: what
//!    Connect keeps. Each version is checked before it is shown: its signed head parses,
//!    names the vault, and verifies, and the fields next to it are those of the head.
//! 2. [`ConnectAccount::start_backup_download`], then [`BackupDownload::run`], which does
//!    not hold the account: the bytes must have the size and the SHA-256 of the head.
//! 3. [`DownloadedBackup::open`]: the passphrase of the vault at the time of the version
//!    opens the copy here, and a new vault is made from it in a private work folder, with
//!    a new vault ID and without the devices, shares, keys, and links of the old one.
//! 4. [`StagedRestore::install`]: the finished vault moves to its new path in one step.
//!    It never replaces a file.
//!
//! **The signature is no proof of who pushed.** After a recovery the verified device list
//! does not hold the lost devices, so the signing key is only what Connect says
//! ([`ClaimedSigner`]): the check finds damage, not a lying Connect. SQLCipher and the
//! passphrase protect the contents.
//!
//! Nothing here turns on sync. The team of the head is checked and dropped: a restored
//! vault syncs only through a new store that the owner turns on.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::words::{valid_account_id, valid_backup_id, valid_device_id};
use super::{ConnectAccount, ConnectClient, ConnectError};
use crate::sync::relay::clean_name;
use crate::sync::relay_crypto::{hash_from_hex, valid_team_id, valid_vault_id};
use crate::sync::{Cancel, SignedHead, decode_b64u};
use crate::vault::{Vault, VaultError, VaultErrorKind};

/// Why a step of a backup failed. No value holds a token or a passphrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// This Connect has no routes for backup versions (a server before section 17).
    NotSupported,
    /// Connect does not keep this version, or this vault, any more.
    Gone,
    /// `503`: too many downloads.
    Busy,
    /// `403 plan_required`: the plan allows no pulls.
    PlanRequired,
    /// `500`: Connect cannot read its file of this version.
    Unreadable,
    /// The version fails a check of this device.
    Damaged,
    /// The passphrase does not open the version.
    WrongPassphrase,
    /// A newer version of Apassy made the copy.
    NewerApp,
    /// A file is at the destination.
    AlreadyExists,
    /// The owner, or a lock, ended the download.
    Cancelled,
    /// A failure on this device: the disk, randomness.
    Local,
    /// Another failure of a Connect call.
    Connect(ConnectError),
}

impl BackupError {
    /// The stable code of the error for a host interface.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotSupported => "not_supported",
            Self::Gone => "gone",
            Self::Busy => "busy",
            Self::PlanRequired => "plan_required",
            Self::Unreadable => "unreadable",
            Self::Damaged => "damaged",
            Self::WrongPassphrase => "wrong_passphrase",
            Self::NewerApp => "newer_app",
            Self::AlreadyExists => "already_exists",
            Self::Cancelled => "cancelled",
            Self::Local => "local",
            Self::Connect(_) => "connect",
        }
    }
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotSupported => "This Apassy Connect server keeps no backups yet.",
            Self::Gone => "Apassy Connect no longer keeps this backup.",
            Self::Busy => "Apassy Connect is busy. Try again in a minute.",
            Self::PlanRequired => "Backups need an Apassy Connect plan.",
            Self::Unreadable => "Apassy Connect cannot read this backup. Choose another one.",
            Self::Damaged => "This backup is damaged. Nothing was restored. Choose another one.",
            Self::WrongPassphrase => {
                "The passphrase does not open this backup. Use the passphrase that the vault had then."
            }
            Self::NewerApp => {
                "A newer version of Apassy made this backup. Update Apassy, then try again."
            }
            Self::AlreadyExists => "A vault file with this name exists already. Nothing was changed.",
            Self::Cancelled => "The restore was cancelled.",
            Self::Local => concat!(
                "Apassy could not restore the backup on this ",
                crate::computer!(),
                ". Check the free disk space and try again."
            ),
            Self::Connect(error) => return fmt::Display::fmt(error, f),
        })
    }
}

impl std::error::Error for BackupError {}

impl From<ConnectError> for BackupError {
    fn from(error: ConnectError) -> Self {
        match error {
            ConnectError::NotFound => Self::Gone,
            ConnectError::PlanRequired => Self::PlanRequired,
            ConnectError::Refused { status: 503, .. } => Self::Busy,
            other => Self::Connect(other),
        }
    }
}

/// The error of a vault step that opens a verified copy or makes a vault from it.
fn vault_error(error: &VaultError) -> BackupError {
    match error.kind() {
        VaultErrorKind::WrongKeyOrCorrupt => BackupError::WrongPassphrase,
        VaultErrorKind::Damaged | VaultErrorKind::OtherVault => BackupError::Damaged,
        VaultErrorKind::UnsupportedSchema => BackupError::NewerApp,
        VaultErrorKind::AlreadyExists => BackupError::AlreadyExists,
        _ => BackupError::Local,
    }
}

// ---- What Connect keeps. ----

/// A vault of the account that has backup versions, as Connect says it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVault {
    pub vault_id: String,
    /// The vault name of the newest version.
    pub name: String,
    /// The vault store that syncs the vault now; `None` after a recovery.
    #[serde(default)]
    pub store: Option<String>,
    pub versions: u64,
    pub bytes: u64,
    /// Unix seconds.
    pub newest_at: u64,
}

/// Who signed a version **according to Connect**. No device list of this device vouches
/// for it, so never show it as a verified device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedSigner {
    /// b64u of the X9.63 public key. The head verifies with it.
    pub public_key: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
}

/// A backup version as Connect answers it. Nothing of it is checked yet.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct VersionBody {
    backup_id: String,
    vault_id: String,
    name: String,
    team_id: String,
    version: u64,
    size: u64,
    snapshot_sha256: String,
    pushed_at: u64,
    head: String,
    signature: String,
    signer: ClaimedSigner,
}

/// A backup version whose head verified (see the module documentation for what that
/// means). `vault_id`, `version`, `size`, and `signed_at` are those of the head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupVersion {
    pub backup_id: String,
    pub vault_id: String,
    /// The vault name at the push, as Connect says it.
    pub name: String,
    /// The version in the store of the push. It can repeat in a history.
    pub version: u64,
    pub size: u64,
    /// Unix seconds of the push, as Connect says it.
    pub pushed_at: u64,
    /// Unix seconds, by the clock of the device that pushed.
    pub signed_at: u64,
    pub claimed_signer: ClaimedSigner,
    #[serde(skip)]
    head: SignedHead,
}

/// The versions of one vault, newest first, in the order of Connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupHistory {
    pub versions: Vec<BackupVersion>,
    /// How many versions of the answer failed a check and are left out.
    pub refused: usize,
}

impl BackupVersion {
    /// The hash of the signed head: it names one push of one store, with the vault, the
    /// version and the bytes. The sync state keeps the same hash of the version that it
    /// pushed or merged last (`SyncState::last_head_sha256`).
    pub fn head_sha256(&self) -> String {
        self.head.hash()
    }
}

impl VersionBody {
    /// The version when its head names `vault_id`, verifies with the claimed key, and
    /// agrees with every field next to it.
    fn check(self, vault_id: &str) -> Option<BackupVersion> {
        let head = SignedHead::from_wire(&self.head, &self.signature)?;
        let key = decode_b64u(&self.signer.public_key)?;
        let fields = &head.fields;
        let agrees = fields.vault_id == vault_id
            && self.vault_id == vault_id
            && fields.version == self.version
            && fields.size == self.size
            && fields.snapshot_sha256 == self.snapshot_sha256
            && fields.team_id == self.team_id;
        let signer = &self.signer;
        let shaped = valid_backup_id(&self.backup_id)
            && signer.device_id.as_deref().is_none_or(valid_device_id)
            && signer.account_id.as_deref().is_none_or(valid_account_id);
        if !agrees || !shaped || !head.verify(&key) {
            return None;
        }
        Some(BackupVersion {
            backup_id: self.backup_id,
            vault_id: self.vault_id,
            name: clean_name(&self.name, "Vault"),
            version: self.version,
            size: self.size,
            pushed_at: self.pushed_at,
            signed_at: fields.time,
            claimed_signer: self.signer,
            head,
        })
    }
}

fn checked_history(bodies: Vec<VersionBody>, vault_id: &str) -> BackupHistory {
    let all = bodies.len();
    let versions: Vec<BackupVersion> = bodies
        .into_iter()
        .filter_map(|body| body.check(vault_id))
        .collect();
    BackupHistory {
        refused: all - versions.len(),
        versions,
    }
}

impl ConnectAccount {
    /// `GET /v1/account/backups`: the vaults of the account with backup versions, also
    /// those without a store. A server without the route is [`BackupError::NotSupported`].
    pub fn backup_vaults(&mut self) -> Result<Vec<BackupVault>, BackupError> {
        let vaults = self
            .with_token(|client, token| client.backup_vaults(token))
            .map_err(|error| match error {
                ConnectError::NotFound => BackupError::NotSupported,
                other => other.into(),
            })?;
        let valid = |vault: &BackupVault| {
            valid_vault_id(&vault.vault_id) && vault.store.as_deref().is_none_or(valid_team_id)
        };
        if !vaults.iter().all(valid) {
            return Err(ConnectError::BadAnswer.into());
        }
        Ok(vaults
            .into_iter()
            .map(|vault| BackupVault {
                name: clean_name(&vault.name, "Vault"),
                ..vault
            })
            .collect())
    }

    /// `GET /v1/account/backups/{vault_id}`: the checked versions of a vault.
    pub fn backup_versions(&mut self, vault_id: &str) -> Result<BackupHistory, BackupError> {
        let bodies = self.with_token(|client, token| client.backup_versions(token, vault_id))?;
        Ok(checked_history(bodies, vault_id))
    }

    /// Prepare the download of one version: read and check the history again, so the
    /// download starts from a head that this call verified and a token that Connect just
    /// took. The result does not hold the account: run it after the account is free.
    pub fn start_backup_download(
        &mut self,
        vault_id: &str,
        backup_id: &str,
    ) -> Result<BackupDownload, BackupError> {
        let (bodies, client, token) = self.with_token(|client, token| {
            Ok((
                client.backup_versions(token, vault_id)?,
                client.clone(),
                Zeroizing::new(token.to_owned()),
            ))
        })?;
        let body = bodies
            .into_iter()
            .find(|body| body.backup_id == backup_id)
            .ok_or(BackupError::Gone)?;
        let version = body.check(vault_id).ok_or(BackupError::Damaged)?;
        Ok(BackupDownload {
            client,
            token,
            version,
        })
    }
}

// ---- The download. ----

/// A checked version that is ready to download.
pub struct BackupDownload {
    client: ConnectClient,
    token: Zeroizing<String>,
    version: BackupVersion,
}

impl fmt::Debug for BackupDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupDownload")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl BackupDownload {
    pub fn version(&self) -> &BackupVersion {
        &self.version
    }

    /// Download the version into a private work folder of `data_dir` and check its size
    /// and its SHA-256 against the signed head. `cancel` ends it from another thread:
    /// close it at a lock, too. After an error no file stays.
    pub fn run(self, data_dir: &Path, cancel: &Cancel) -> Result<DownloadedBackup, BackupError> {
        let work = WorkDir::create(data_dir)?;
        let copy = work.path.join("copy.db");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy)
            .map_err(|_| BackupError::Local)?;
        let result = self.client.download_backup(
            self.token.as_str(),
            (
                self.version.vault_id.as_str(),
                self.version.backup_id.as_str(),
            ),
            &mut file,
            cancel,
        );
        if cancel.is_closed() {
            return Err(BackupError::Cancelled);
        }
        let (got, served_head) = result.map_err(|error| match error {
            ConnectError::Refused { status: 500, .. } => BackupError::Unreadable,
            other => other.into(),
        })?;
        let head = &self.version.head;
        if got.size != head.fields.size
            || hash_from_hex(&head.fields.snapshot_sha256) != Some(got.sha256)
            || served_head.is_some_and(|served| served != head.head_b64u())
        {
            return Err(BackupError::Damaged);
        }
        Ok(DownloadedBackup {
            work: Arc::new(work),
            copy,
            version: self.version,
            attempts: AtomicU64::new(0),
        })
    }
}

/// The verified ciphertext of a version on this device. Its file goes when this value and
/// every [`StagedRestore`] of it are gone.
#[derive(Debug)]
pub struct DownloadedBackup {
    work: Arc<WorkDir>,
    copy: PathBuf,
    version: BackupVersion,
    attempts: AtomicU64,
}

impl DownloadedBackup {
    pub fn version(&self) -> &BackupVersion {
        &self.version
    }

    /// Open the copy on this device with `passphrase`, the passphrase of the vault at the
    /// time of the version, check it, and make the new vault from it in the work folder.
    /// After [`BackupError::WrongPassphrase`] call it again with another one.
    ///
    /// The new vault keeps that passphrase. The key derivation takes a moment: run it on
    /// a worker thread.
    pub fn open(&self, passphrase: &str) -> Result<StagedRestore, BackupError> {
        let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
        let dir = self.work.path.join(format!("vault-{attempt}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| BackupError::Local)?;
        let staged = dir.join("staged.db");
        match Vault::stage_backup(&self.copy, &staged, passphrase, &self.version.vault_id) {
            Ok(vault_id) => Ok(StagedRestore {
                _work: Arc::clone(&self.work),
                dir,
                staged,
                vault_id,
                source_vault_id: self.version.vault_id.clone(),
            }),
            Err(error) => {
                let _ = fs::remove_dir_all(&dir);
                // An empty or a too long passphrase opens nothing either.
                Err(if error.kind() == VaultErrorKind::InvalidInput {
                    BackupError::WrongPassphrase
                } else {
                    vault_error(&error)
                })
            }
        }
    }
}

// ---- The new vault. ----

/// The finished new vault in the work folder. Dropped, it leaves nothing.
#[derive(Debug)]
pub struct StagedRestore {
    /// Keeps the work folder until the vault has moved.
    _work: Arc<WorkDir>,
    dir: PathBuf,
    staged: PathBuf,
    vault_id: String,
    source_vault_id: String,
}

impl StagedRestore {
    /// The ID of the new vault.
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Move the vault to `destination`, a new path on the file system of the data
    /// directory (`Registry::new_vault_path`), in one step. It is quick, and it never
    /// replaces a file. The caller adds the vault to its list without a sync link, and
    /// calls [`RestoredVault::discard`] when that fails.
    pub fn install(self, destination: &Path) -> Result<RestoredVault, BackupError> {
        let vault = Vault::install_staged(&self.staged, destination)
            .map_err(|error| vault_error(&error))?;
        Ok(RestoredVault {
            vault,
            vault_id: self.vault_id.clone(),
            source_vault_id: self.source_vault_id.clone(),
        })
    }
}

impl Drop for StagedRestore {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The restored vault at its destination.
#[derive(Debug)]
pub struct RestoredVault {
    /// Locked. The passphrase of the version opens it.
    pub vault: Vault,
    /// The new ID of the vault.
    pub vault_id: String,
    /// The ID of the vault that the version is a copy of.
    pub source_vault_id: String,
}

impl RestoredVault {
    /// Remove the new vault again: the vault list could not take it.
    pub fn discard(self) -> Result<(), BackupError> {
        self.vault
            .remove_installed()
            .map_err(|error| vault_error(&error))
    }
}

// ---- The work folder. ----

/// One creation or sweep at a time, so a sweep never takes a folder that is not locked yet.
static WORK_TURN: Mutex<()> = Mutex::new(());

/// A private folder of one restore, `<data_dir>/connect/restore/<random>`. A lock on it
/// says that it is in use; it goes with this value.
#[derive(Debug)]
struct WorkDir {
    path: PathBuf,
    _lock: File,
}

fn work_root(data_dir: &Path) -> PathBuf {
    data_dir.join("connect").join("restore")
}

impl WorkDir {
    fn create(data_dir: &Path) -> Result<Self, BackupError> {
        let _turn = WORK_TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let root = work_root(data_dir);
        sweep(&root);
        Self::create_in(&root).ok_or(BackupError::Local)
    }

    fn create_in(root: &Path) -> Option<Self> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)
            .ok()?;
        let meta = fs::symlink_metadata(root).ok()?;
        if !meta.is_dir() {
            return None;
        }
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).ok()?;
        }
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).ok()?;
        let path = root.join(format!("{:032x}", u128::from_be_bytes(random)));
        DirBuilder::new().mode(0o700).create(&path).ok()?;
        let locked = File::open(&path)
            .ok()
            .filter(|folder| folder.try_lock().is_ok());
        let Some(lock) = locked else {
            let _ = fs::remove_dir(&path);
            return None;
        };
        Some(Self { path, _lock: lock })
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Remove the folders of `root` that no restore uses: a crash or a kill left them.
fn sweep(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        // The type of the entry itself: a symbolic link is never followed.
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let path = entry.path();
        if let Ok(folder) = File::open(&path)
            && folder.try_lock().is_ok()
        {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Remove what a crash in a restore left in `data_dir`: copies of a vault under the
/// passphrase of that time. Call it at the start of the app. A restore that runs keeps its
/// folder.
pub fn clear_backup_work(data_dir: &Path) {
    let _turn = WORK_TURN.lock().unwrap_or_else(PoisonError::into_inner);
    sweep(&work_root(data_dir));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sweep_takes_only_folders_that_nothing_uses() {
        let dir = tempfile::tempdir().unwrap();
        let used = WorkDir::create(dir.path()).unwrap();
        fs::write(used.path.join("copy.db"), b"synthetic").unwrap();
        let left = work_root(dir.path()).join("left");
        fs::create_dir(&left).unwrap();
        fs::write(left.join("copy.db"), b"synthetic").unwrap();
        clear_backup_work(dir.path());
        assert!(!left.exists());
        assert!(used.path.join("copy.db").exists());
        let mode = fs::metadata(&used.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let path = used.path.clone();
        drop(used);
        assert!(!path.exists());
    }

    #[test]
    fn each_error_has_its_own_code() {
        let errors = [
            BackupError::NotSupported,
            BackupError::Gone,
            BackupError::Busy,
            BackupError::PlanRequired,
            BackupError::Unreadable,
            BackupError::Damaged,
            BackupError::WrongPassphrase,
            BackupError::NewerApp,
            BackupError::AlreadyExists,
            BackupError::Cancelled,
            BackupError::Local,
            BackupError::Connect(ConnectError::Offline),
        ];
        let codes: std::collections::BTreeSet<_> = errors.iter().map(BackupError::code).collect();
        assert_eq!(codes.len(), errors.len());
        assert_eq!(
            BackupError::Connect(ConnectError::Offline).to_string(),
            ConnectError::Offline.to_string()
        );
    }
}
