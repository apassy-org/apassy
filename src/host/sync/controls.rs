//! Operations on the sync link of the unlocked vault.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use crate::broker::SharedVault;
use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerProof};
use crate::connect::{AccountSession, BackupError, ConnectAccount, ConnectError};
use crate::host::devices::{self, Error, Result, lock};
use crate::host::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use crate::host::sync_worker::{BEFORE_LOCK_LIMIT, UiStatus};
use crate::host::{Host, Topic, Waker};
use crate::native::AuthCancel;
use crate::sync::{
    FileStatus, FolderSync, KeySource, RelayConfig, RelayEnableReport, RelayRefusal, RelaySync,
    StoreError, StorePlan, SyncConfig, SyncError, SyncFolder, SyncOutcome, VaultSync,
    try_detect_folders,
};
use crate::vault::{Vault, VaultErrorKind};
use crate::vaults::{RelayLink, SyncLink, VaultEntry};

use super::{SyncConflict, SyncConflictOriginal, SyncConflicts, SyncOptions, SyncPlace};

pub(crate) fn changed() -> Error {
    Error::new(
        "changed",
        "The vault or its synced copy changed. Try again.",
    )
}

pub(super) fn shared() -> Error {
    Error::new(
        "unavailable",
        "This vault is shared. You cannot change this here yet.",
    )
}

pub(super) fn connect_error(error: ConnectError) -> Error {
    let code = match error {
        ConnectError::Offline | ConnectError::Broken => "network",
        ConnectError::PlanRequired => "plan_needed",
        ConnectError::SignedOut
        | ConnectError::NoAccount
        | ConnectError::NoDeviceKey
        | ConnectError::Unauthenticated => "signed_out",
        ConnectError::Revoked | ConnectError::KeyLost => "removed",
        ConnectError::AccountLimit | ConnectError::SeatLimit => "limit",
        ConnectError::Conflict => "changed",
        ConnectError::Cancelled => "cancelled",
        ConnectError::Invalid => "invalid_input",
        _ => "unavailable",
    };
    Error::new(code, error.to_string())
}

pub(super) fn store_error(error: StoreError) -> Error {
    match error {
        StoreError::Sync(SyncError::Relay(RelayRefusal::PlanRequired)) => {
            connect_error(ConnectError::PlanRequired)
        }
        StoreError::Sync(error) => error.into(),
        StoreError::Connect(error) => connect_error(error),
        StoreError::NotInStore | StoreError::NotInSharedStore => Error::new(
            "not_ready",
            "Open this vault on your other Mac once. Then try again.",
        ),
        other => Error::new("unavailable", other.to_string()),
    }
}

fn unconfirmed() -> Error {
    Error::new(
        "backup_unconfirmed",
        "Apassy Connect did not confirm a backup of this vault yet. The vault syncs as before. Try again later.",
    )
}

fn backup_error(error: BackupError) -> Error {
    match error {
        BackupError::NotSupported => Error::new(
            "backup_unsupported",
            "This Apassy Connect server keeps no backups yet. The vault syncs as before.",
        ),
        BackupError::PlanRequired => connect_error(ConnectError::PlanRequired),
        BackupError::Connect(error) => connect_error(error),
        _ => unconfirmed(),
    }
}

/// Why Apassy cannot say that this vault has every change of the synced folder. The vault
/// keeps the folder.
fn folder_error(error: SyncError) -> Error {
    let text = match error {
        SyncError::Vault(VaultErrorKind::Locked) => return changed(),
        SyncError::Running => return error.into(),
        SyncError::NotDownloaded => concat!(
            "The newest copy in the synced folder is not on this ",
            crate::computer!(),
            " yet. Wait for the download, then try again."
        )
        .to_owned(),
        SyncError::FolderUnavailable | SyncError::TimedOut => concat!(
            "The synced folder is not available, so Apassy cannot check it for changes of your other ",
            crate::computers!(),
            ". Try again when it is back. To go on without it, turn sync off first."
        )
        .to_owned(),
        SyncError::NeedsPassphrase => concat!(
            "The passphrase of the synced file changed on another ",
            crate::computer!(),
            ". Type the new passphrase in the sync settings of this vault, then try again."
        )
        .to_owned(),
        other => format!(
            "Apassy could not read the changes in the synced folder: {other}. To go on without them, turn sync off first."
        ),
    };
    Error::new(
        "not_ready",
        format!("{text} The vault still syncs through the folder."),
    )
}

/// The synced file was there after the last sync and is gone now.
fn file_gone() -> Error {
    Error::new(
        "not_ready",
        concat!(
            "The synced file is gone from its folder, so Apassy cannot check it for changes of your other ",
            crate::computers!(),
            ". Put it back, or select Sync Now to write it again from this ",
            crate::computer!(),
            ", then try again. To go on without it, turn sync off first. The vault still syncs through the folder."
        ),
    )
}

/// The synced file is not the one that the vault took before its copy to Connect.
fn file_changed() -> Error {
    Error::new(
        "changed",
        "The synced file changed in the meantime. The vault still syncs through the folder. Try again.",
    )
}

pub(super) fn lock_host(host: &Mutex<Host>) -> Result<MutexGuard<'_, Host>> {
    host.lock()
        .map_err(|_| Error::new("internal", "The Mac core failed."))
}

pub fn detect_folders() -> (Option<PathBuf>, Result<Vec<SyncFolder>, SyncError>) {
    (crate::sync::icloud_folder(), try_detect_folders())
}

fn folder_id(path: &Path) -> String {
    format!(
        "folder-{}",
        crate::sync::sha256_hex(path.as_os_str().as_encoded_bytes())
    )
}

pub fn clean_label(value: &str) -> String {
    value
        .chars()
        .filter(|ch| {
            !ch.is_control()
                && !matches!(ch, '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(120)
        .collect()
}

/// How long a check waits for the account key of a Connect link.
const DEVICES_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a step waits for a running sync round of the worker.
const OP_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

/// How often a change from a folder to Apassy Connect asks for the backup of its push, and
/// how long it waits between two tries. Connect stores the version before it answers the
/// push, so the first try normally finds it.
const BACKUP_TRIES: usize = 4;
const BACKUP_PAUSE: std::time::Duration = std::time::Duration::from_millis(1500);

const RELAY_CHANGE_TEXT: &str =
    "This vault syncs through your own server. Turn sync off first, then turn on Apassy Connect.";

#[derive(Default, PartialEq, Eq)]
pub struct Places {
    pub icloud: Option<PathBuf>,
    pub folders: Vec<SyncFolder>,
    pub connect_reason: Option<&'static str>,
}

/// How long a plan read from Apassy Connect is used for the sync places.
const PLAN_FRESH: std::time::Duration = std::time::Duration::from_secs(60);

/// The plan of the open account, read at most once a minute for the same session.
#[derive(Default)]
pub struct PlanCache(Option<([u8; 32], String, std::time::Instant, Option<&'static str>)>);

impl Places {
    pub fn read(host: &Mutex<Host>, plan: &mut PlanCache) -> Result<Self> {
        let (account, installed, helper, epoch) = {
            let host = lock_host(host)?;
            (
                host.connect_session(),
                host.vault_list.data_dir == crate::paths::data_dir(),
                host.connect_session().store().is_some(),
                host.session.epoch(),
            )
        };
        // Isolated cores can receive a test account or an explicit folder.
        let (icloud, folders) = if installed && epoch.is_some() {
            let (icloud, folders) = detect_folders();
            (icloud, folders.unwrap_or_default())
        } else {
            (None, Vec::new())
        };
        let connect_reason = if !helper {
            Some("helper")
        } else if epoch.is_none() || account.epoch() != epoch || !account.is_open() {
            Some("account")
        } else {
            let key = epoch.zip(account.account_state().map(|state| state.account_id));
            match (&plan.0, &key) {
                (Some((cached_epoch, cached_id, at, reason)), Some((epoch, id)))
                    if cached_epoch == epoch && cached_id == id && at.elapsed() < PLAN_FRESH =>
                {
                    *reason
                }
                _ => {
                    let reason = match account.with_account(|account| account.plan()) {
                        Ok(plan) if StorePlan::from_view(&plan).entitled() => None,
                        Ok(_) | Err(ConnectError::PlanRequired) => Some("plan"),
                        Err(_) => Some("account"),
                    };
                    // A failed read is not kept: the next refresh asks again.
                    plan.0 = key
                        .filter(|_| reason != Some("account"))
                        .map(|(epoch, id)| (epoch, id, std::time::Instant::now(), reason));
                    reason
                }
            }
        };
        Ok(Self {
            icloud,
            folders,
            connect_reason,
        })
    }

    pub fn options(&self, host: &Host, id: &str) -> Result<SyncOptions> {
        let entry = host
            .registry()
            .get(id)
            .ok_or_else(|| Error::new("not_found", "This vault is not in the list."))?;
        let is_shared = shared_link(host, entry);
        let reason = if is_plain_relay(host, entry) {
            Some("relay")
        } else {
            self.connect_reason
                .or_else(|| (!host.connect_session().is_open()).then_some("account"))
        };
        let icloud_available = self
            .folders
            .iter()
            .any(|folder| self.icloud.as_ref() == Some(&folder.path));
        let mut places = vec![SyncPlace {
            id: "icloud".to_owned(),
            kind: "icloud".to_owned(),
            name: "iCloud Drive".to_owned(),
            available: icloud_available,
            reason: None,
        }];
        places.extend(
            self.folders
                .iter()
                .filter(|folder| Some(&folder.path) != self.icloud.as_ref())
                .map(|folder| SyncPlace {
                    id: folder_id(&folder.path),
                    kind: "folder".to_owned(),
                    name: clean_label(&folder.label),
                    available: true,
                    reason: None,
                }),
        );
        let current = entry.sync.as_ref().map(|link| {
            if link.is_relay() {
                if is_plain_relay(host, entry) {
                    "relay"
                } else {
                    "connect"
                }
                .to_owned()
            } else if self.icloud.as_ref() == Some(&link.folder) {
                "icloud".to_owned()
            } else {
                let id = folder_id(&link.folder);
                if !places.iter().any(|place| place.id == id) {
                    places.push(SyncPlace {
                        id: id.clone(),
                        kind: "folder".to_owned(),
                        name: clean_label(&link.folder.display().to_string()),
                        available: true,
                        reason: None,
                    });
                }
                id
            }
        });
        places.push(SyncPlace {
            id: "connect".to_owned(),
            kind: "connect".to_owned(),
            name: "Apassy Connect".to_owned(),
            available: reason.is_none(),
            reason: reason.map(str::to_owned),
        });
        Ok(SyncOptions {
            places,
            current,
            can_change: host.vault_list.current.as_deref() == Some(id)
                && host.session.epoch().is_some()
                && !is_shared,
            shared: is_shared,
        })
    }

    pub fn destination(&self, place: Option<&str>, folder: Option<PathBuf>) -> Result<Destination> {
        let invalid = || Error::new("invalid_input", "Select one place for sync.");
        match (place, folder) {
            (Some("connect"), None) => Ok(Destination::Connect),
            (Some("icloud"), None) => self
                .folders
                .iter()
                .find(|folder| Some(&folder.path) == self.icloud.as_ref())
                .map(|folder| Destination::Folder(folder.path.clone()))
                .ok_or_else(|| {
                    Error::new("not_ready", "iCloud Drive is not available on this Mac.")
                }),
            (Some(id), None) => self
                .folders
                .iter()
                .find(|folder| folder_id(&folder.path) == id)
                .map(|folder| Destination::Folder(folder.path.clone()))
                .ok_or_else(invalid),
            (None, Some(folder))
                if folder.is_absolute() && !folder.as_os_str().as_encoded_bytes().contains(&0) =>
            {
                Ok(Destination::Folder(folder))
            }
            _ => Err(invalid()),
        }
    }
}

pub enum Destination {
    Folder(PathBuf),
    Connect,
}

fn is_plain_relay(host: &Host, entry: &VaultEntry) -> bool {
    entry.sync_relay().is_some_and(|link| {
        !link.connect
            && !host
                .relay_of(&entry.id)
                .is_some_and(|relay| relay.uses_account_key())
    })
}

/// The vault syncs with another account: its relay has the signers of a shared store,
/// or the feed marked it as shared (also while it still checks who shares it).
fn shared_link(host: &Host, entry: &VaultEntry) -> bool {
    entry.sync_relay().is_some_and(|link| {
        host.relay_of(&entry.id)
            .is_some_and(|relay| relay.shares_between_accounts(&link.team_id))
            || host
                .sync_notices()
                .get(&entry.id)
                .and_then(|notice| notice.share)
                .is_some_and(|share| share != super::notices::ShareNotice::Ended)
    })
}

/// The relay sessions that a cancel, a lock or a quit ends at once. The relay is put
/// here before its network work and taken out after it. A cancel takes the relays out
/// of the mutex first and forgets them without it. Several works may watch at the same
/// time: each takes out only its own entry.
#[derive(Clone, Default)]
pub struct RelayWatch(Arc<Mutex<Watched>>);

#[derive(Default)]
struct Watched {
    next: u64,
    relays: Vec<(u64, RelaySync)>,
}

impl RelayWatch {
    /// End the session of each watched relay.
    pub fn forget(&self) {
        let relays = std::mem::take(&mut lock(&self.0).relays);
        for (_, relay) in relays {
            relay.forget();
        }
    }

    /// Run `work` with `relay` watched. `None` when `cancelled` is already true once the
    /// relay is watched: a cancel that came before saw no relay to end.
    pub fn watching<T>(
        &self,
        relay: &RelaySync,
        cancelled: impl Fn() -> bool,
        work: impl FnOnce() -> T,
    ) -> Option<T> {
        let id = {
            let mut watched = lock(&self.0);
            let id = watched.next;
            watched.next = watched.next.wrapping_add(1);
            watched.relays.push((id, relay.clone()));
            id
        };
        if cancelled() {
            if let Some(own) = self.take(id) {
                own.forget();
            }
            return None;
        }
        let result = work();
        self.take(id);
        Some(result)
    }

    /// Take the entry `id` out (`None`: a cancel took it already).
    fn take(&self, id: u64) -> Option<RelaySync> {
        let mut watched = lock(&self.0);
        let at = watched.relays.iter().position(|(own, _)| *own == id)?;
        Some(watched.relays.swap_remove(at).1)
    }
}

/// Cancellation ends at the first irreversible step. A lock invalidates the
/// owner proof separately, including after this point.
#[derive(Clone, Default)]
pub struct ActionCancel {
    phase: Arc<AtomicU8>,
    auth: AuthCancel,
    /// The relay of an upload that runs now: a cancel, a lock or a quit ends its
    /// session, so its relay calls end at once and a quit does not wait for them.
    relays: RelayWatch,
}

impl ActionCancel {
    pub fn cancel(&self) {
        if self
            .phase
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.auth.cancel();
            self.relays.forget();
        }
    }

    pub fn invalidate(&self) {
        self.auth.cancel();
        self.relays.forget();
    }

    /// Run `work` with `relay` watched: a cancel during the work ends its relay calls.
    pub(super) fn watching<T>(
        &self,
        relay: &RelaySync,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.relays
            .watching(relay, || self.is_cancelled(), work)
            .unwrap_or_else(|| Err(Error::new("cancelled", "Sync setup was cancelled.")))
    }

    pub fn cancelled(&self) -> bool {
        self.phase.load(Ordering::Acquire) == 1
    }

    pub fn is_cancelled(&self) -> bool {
        self.auth.is_cancelled() || self.cancelled()
    }

    pub(super) fn enter_final_step(&self) -> Result<()> {
        match self
            .phase
            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
        {
            Err(1) => Err(Error::new("cancelled", "Sync setup was cancelled.")),
            _ => Ok(()),
        }
    }
}

/// The exact unlocked session and configuration that the caller saw.
#[derive(Clone)]
pub struct Target {
    pub(super) entry: VaultEntry,
    pub(super) data: PathBuf,
    pub(super) slot: SharedVault,
    pub(super) epoch: [u8; 32],
    pub(super) sync: Option<VaultSync>,
    pub(super) account: Arc<AccountSession>,
    pub(super) wake: Waker,
    pub(super) op: Arc<Mutex<()>>,
    pub(super) status: Option<UiStatus>,
    pub(super) shared: bool,
    /// The account key that made the new link. While it is set, the target matches only
    /// with this account open, so another account or a sign-out stops the commit.
    account_key: Option<String>,
}

impl Target {
    pub fn read(host: &Host, id: &str) -> Result<Self> {
        if host.vault_list.current.as_deref() != Some(id) {
            return Err(changed());
        }
        let epoch = host
            .session
            .epoch()
            .ok_or_else(|| Error::new("locked", "Unlock the vault first."))?;
        let entry = host.registry().get(id).ok_or_else(changed)?.clone();
        Ok(Self {
            sync: host.vault_sync_of(id),
            shared: shared_link(host, &entry),
            entry,
            data: host.vault_list.data_dir.clone(),
            slot: host.session.shared_vault(),
            epoch,
            account: host.connect_session(),
            wake: host.waker.clone(),
            op: host.sync.worker.op_lock(),
            status: host.sync.worker.statuses().remove(id),
            account_key: None,
        })
    }

    pub fn matches(&self, host: &Host) -> bool {
        host.vault_list.current.as_deref() == Some(&self.entry.id)
            && host.session.epoch() == Some(self.epoch)
            && self.same_entry(host)
            && self.same_account()
    }

    /// This target, only while the account of `key` ([`ConnectCopy::account_key`]) is open.
    pub(crate) fn with_account_key(self, key: String) -> Self {
        Self {
            account_key: Some(key),
            ..self
        }
    }

    /// The folder that the vault syncs through now. An error when its setting names a
    /// folder that Apassy cannot read: its changes would stay behind.
    pub(crate) fn old_folder(&self) -> Result<Option<&FolderSync>> {
        match (&self.entry.sync, &self.sync) {
            (Some(link), Some(VaultSync::Folder(folder))) if !link.is_relay() => Ok(Some(folder)),
            (Some(link), _) if !link.is_relay() => Err(folder_error(SyncError::State)),
            _ => Ok(None),
        }
    }

    fn same_account(&self) -> bool {
        self.account_key.as_ref().is_none_or(|key| {
            self.account.epoch() == Some(self.epoch)
                && self
                    .account
                    .signer()
                    .is_some_and(|signer| signer.public_key_b64u() == *key)
        })
    }

    /// The list entry still has the path and sync setting that the caller saw.
    fn same_entry(&self, host: &Host) -> bool {
        host.registry()
            .get(&self.entry.id)
            .is_some_and(|entry| entry.path == self.entry.path && entry.sync == self.entry.sync)
    }

    pub fn id(&self) -> &str {
        &self.entry.id
    }

    pub fn epoch(&self) -> [u8; 32] {
        self.epoch
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn slot(&self) -> &SharedVault {
        &self.slot
    }

    pub fn same_session(&self, other: &Self) -> bool {
        self.entry.id == other.entry.id
            && self.epoch == other.epoch
            && self.entry.sync == other.entry.sync
    }

    pub(super) fn require(&self, host: &Mutex<Host>, cancel: &ActionCancel) -> Result<()> {
        if cancel.is_cancelled() || !self.matches(&*lock_host(host)?) {
            return Err(changed());
        }
        Ok(())
    }

    pub(super) fn with_vault<T>(&self, work: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        let mut slot = lock(&self.slot);
        work(
            slot.as_mut()
                .filter(|vault| self.accept(vault))
                .ok_or_else(changed)?,
        )
    }

    pub(crate) fn accept(&self, vault: &Vault) -> bool {
        !vault.is_locked() && vault.epoch() == self.epoch
    }

    pub(super) fn require_sync(&self) -> Result<&VaultSync> {
        self.sync
            .as_ref()
            .ok_or_else(|| Error::new("unavailable", "Sync is off for this vault."))
    }

    pub(super) fn require_not_shared(&self, host: &Mutex<Host>) -> Result<()> {
        if self.shared || shared_link(&*lock_host(host)?, &self.entry) {
            return Err(shared());
        }
        if let Some(relay) = self.entry.sync_relay()
            && let Some(account) = self.account.account_state()
            && crate::connect::store_signer_policy(&account, &relay.team_id).is_some()
        {
            return Err(shared());
        }
        Ok(())
    }

    pub fn wake(&self) {
        (self.wake)(Topic::Sync);
    }

    /// The sync op lock. A round of the worker can hold it for a while; wait for it
    /// on the desk worker, but end at a cancel or after `OP_WAIT`.
    pub(super) fn op_lock(&self, cancel: &ActionCancel) -> Result<MutexGuard<'_, ()>> {
        let until = std::time::Instant::now() + OP_WAIT;
        loop {
            match self.op.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
                Err(TryLockError::WouldBlock)
                    if !cancel.is_cancelled() && std::time::Instant::now() < until =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(TryLockError::WouldBlock) => return Err(SyncError::Running.into()),
            }
        }
    }

    pub(super) fn sync_result(
        &self,
        host: &Mutex<Host>,
        result: Result<SyncOutcome, SyncError>,
    ) -> Result<()> {
        let sync = self.require_sync()?;
        let at = result.as_ref().ok().and_then(|_| {
            sync.state()
                .ok()
                .flatten()
                .and_then(|state| state.last_sync_at)
        });
        let status = match &result {
            Ok(_) => UiStatus::UpToDate(at),
            Err(error) => UiStatus::from_error(*error),
        };
        let record = {
            let host = lock_host(host)?;
            if !self.matches(&host) {
                return Err(changed());
            }
            host.sync.worker.reset();
            host.sync.worker.set_status(&self.entry.id, status);
            host.sync.worker.result_recorder()
        };
        record(&self.entry.id, sync, &result);
        self.wake();
        if result.as_ref().is_ok_and(|outcome| outcome.merge.is_some()) {
            (self.wake)(Topic::Items);
        }
        result.map(|_| ()).map_err(Into::into)
    }

    pub(super) fn relay_devices(&self, relay: &RelaySync) -> Result<Vec<crate::sync::DeviceView>> {
        self.with_vault(|vault| relay.session(vault).map(|_| ()).map_err(Into::into))?;
        relay.devices(KeySource::Memory).map_err(Into::into)
    }

    /// The device list of the copy. A Connect link right after its set-up or an unlock
    /// waits for the account key and the device list of the feed: give it the key of the
    /// session as the worker does, and wait a short time instead of answering "not the
    /// last device" while the key is missing.
    pub(super) fn relay_devices_ready(
        &self,
        relay: &RelaySync,
        cancel: &ActionCancel,
    ) -> Result<Vec<crate::sync::DeviceView>> {
        let until = std::time::Instant::now() + DEVICES_WAIT;
        loop {
            if relay.uses_account_key() && self.account.epoch() == Some(self.epoch) {
                relay.set_account_signer(self.account.signer());
            }
            match self.relay_devices(relay) {
                Err(error)
                    if error.code == "locked"
                        && !cancel.is_cancelled()
                        && std::time::Instant::now() < until =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                result => return result,
            }
        }
    }

    pub(super) fn owner_proof(
        &self,
        host: &Mutex<Host>,
        prompt: &Arc<OwnerPrompt>,
        attempt: u64,
        action: &OwnerAction,
        cancel: &ActionCancel,
    ) -> Result<OwnerProof> {
        self.require(host, cancel)?;
        let gate = lock_host(host)?.owner_gate();
        let slot = Arc::clone(&self.slot);
        let epoch = self.epoch;
        let cancel_check = cancel.clone();
        let context = Arc::new(PromptContext {
            attempt,
            subject: "sync",
            question: None,
            item: None,
            deadline: prompt.deadline(),
            still_shown: Box::new(move || {
                !cancel_check.is_cancelled()
                    && lock(&slot)
                        .as_ref()
                        .is_some_and(|vault| !vault.is_locked() && vault.epoch() == epoch)
            }),
        });
        authorize_prompted(prompt, &gate, action, context, false, &cancel.auth, || {
            Ok(())
        })
        .map_err(|error| {
            let code = match error {
                OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => "cancelled",
                OwnerAuthError::VaultLocked | OwnerAuthError::SessionChanged => "changed",
                OwnerAuthError::WrongPassphrase | OwnerAuthError::EmptyPassphrase => {
                    "wrong_passphrase"
                }
                _ => "owner_check_failed",
            };
            Error::new(code, error.message())
        })
    }
}

/// A state file that does not take the name of the active sync state.
pub(crate) struct Stage {
    pub(super) name: String,
    path: PathBuf,
    keep: bool,
}

impl Stage {
    pub(crate) fn new(target: &Target) -> Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| Error::new("internal", "Apassy could not prepare sync."))?;
        let name = format!("mac-{}", crate::vault::to_hex(&random));
        Ok(Self {
            path: target.data.join("sync").join(format!("{name}.relay-new")),
            name,
            keep: false,
        })
    }

    pub(super) fn folder(&self, target: &Target, folder: &Path) -> FolderSync {
        let mut config =
            SyncConfig::in_data_dir(&target.data, &target.entry.path, folder, &self.name);
        config.state_path.clone_from(&self.path);
        FolderSync::new(config)
    }

    pub(crate) fn relay(&self, target: &Target, origin: &str) -> RelaySync {
        let mut config =
            RelayConfig::in_data_dir(&target.data, &target.entry.path, origin, &self.name);
        config.state_path.clone_from(&self.path);
        RelaySync::new(config)
    }

    pub(super) fn publish(&mut self) -> Result<()> {
        // A rebuilt registry must never adopt an uncommitted state file. The
        // worker restores vault_path on its next successful sync after commit.
        let mut state = crate::sync::read_state(&self.path)?.ok_or(SyncError::State)?;
        state.vault_path = None;
        let bytes = serde_json::to_vec(&state).map_err(|_| SyncError::State)?;
        let mut file = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|_| SyncError::Io)?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| SyncError::Io)?;
        let final_path = self.path.with_extension("json");
        fs::rename(&self.path, &final_path).map_err(|_| SyncError::Io)?;
        self.path = final_path;
        fs::File::open(self.path.parent().ok_or(SyncError::Io)?)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| SyncError::Io)?;
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn clean_staged(host: &Mutex<Host>) -> Result<()> {
    let (dir, linked, ids) = {
        let host = lock_host(host)?;
        let entries = host.registry().entries();
        (
            host.vault_list.data_dir.join("sync"),
            entries
                .iter()
                .filter_map(|entry| entry.sync_state().map(str::to_owned))
                .collect::<std::collections::BTreeSet<_>>(),
            entries
                .iter()
                .map(|entry| entry.id.clone())
                .collect::<Vec<_>>(),
        )
    };
    let Ok(files) = fs::read_dir(dir) else {
        return Ok(());
    };
    for file in files.flatten() {
        let path = file.path();
        let Some(name) = file.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if linked.contains(stem) {
            continue;
        }
        let native = name
            .strip_prefix("mac-")
            .and_then(|name| name.split_once('.'))
            .is_some_and(|(id, ext)| {
                id.len() == 32
                    && id.bytes().all(|b| b.is_ascii_hexdigit())
                    && matches!(ext, "relay-new" | "relay-new.tmp" | "json")
            });
        let legacy = ids
            .iter()
            .any(|id| name == format!("{id}.relay-new.json") || name == format!("{id}.relay-new"));
        if native || legacy {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

/// When the registry may change.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Commit {
    /// Only for the session that the caller saw, and only before a cancel.
    Session,
    /// After an irreversible request (the copy was deleted): the link goes even if
    /// the vault locked or switched since, as long as the entry did not change.
    AfterFinal,
}

pub(super) fn commit(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    next: Option<SyncLink>,
    stage: Option<&mut Stage>,
) -> Result<()> {
    commit_with(host, target, cancel, next, stage, Commit::Session)
}

pub(super) fn commit_with(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    next: Option<SyncLink>,
    mut stage: Option<&mut Stage>,
    mode: Commit,
) -> Result<()> {
    if let Some(stage) = &mut stage {
        stage.publish()?;
    }
    let old_relay = target.sync.as_ref().and_then(VaultSync::as_relay);
    // End a relay round of the old link and keep new ones out, so no round writes the
    // old state file after it is removed. A folder round cannot run: the caller holds
    // the sync op lock. Nothing in the native host takes the op lock while it holds a
    // relay run guard, so taking the guard here, under the op lock, cannot deadlock.
    let runs = old_relay.map(RelaySync::stop_runs);
    let result = write_registry(host, target, cancel, next.clone(), stage, mode);
    let Some(relay) = old_relay else {
        return result.map(|()| finish_commit(target, None, next.as_ref()));
    };
    match result {
        Ok(()) => {
            finish_commit(target, Some(relay), next.as_ref());
            drop(runs);
            Ok(())
        }
        Err(error) => {
            drop(runs);
            relay.resume();
            Err(error)
        }
    }
}

fn write_registry(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    next: Option<SyncLink>,
    stage: Option<&mut Stage>,
    mode: Commit,
) -> Result<()> {
    let removal = next.is_none() && stage.is_none();
    let allowed = |host: &Host| match mode {
        Commit::Session => !cancel.is_cancelled() && target.matches(host),
        Commit::AfterFinal => removal && target.same_entry(host),
    };
    let save_error = |_| Error::new("io", "Apassy could not save the sync setting.");
    // After the copy was deleted, a write of another entry in the meantime does not
    // stop the removal of this link: read the list again and try once more.
    let tries = if mode == Commit::AfterFinal { 5 } else { 1 };
    for _ in 0..tries {
        let before = {
            let host = lock_host(host)?;
            if !allowed(&host) {
                return Err(changed());
            }
            host.registry().clone()
        };
        let mut registry = before.clone();
        registry
            .entry_mut(&target.entry.id)
            .ok_or_else(changed)?
            .sync = next.clone();
        let dir = tempfile::tempdir_in(&target.data).map_err(save_error)?;
        registry
            .save(dir.path())
            .map_err(|_| Error::new("io", "Apassy could not save the sync setting."))?;
        let mut host = lock_host(host)?;
        if !allowed(&host) {
            return Err(changed());
        }
        if before.to_json() != host.registry().to_json() {
            continue;
        }
        // Only the final registry rename needs to be ordered against a vault
        // switch. Old state remains valid until after this commit point.
        cancel.enter_final_step()?;
        fs::rename(
            crate::vaults::registry_path(dir.path()),
            crate::vaults::registry_path(&target.data),
        )
        .map_err(save_error)?;
        if let Some(stage) = stage {
            stage.keep = true;
        }
        take_registry(&mut host, registry, &target.entry.id);
        return Ok(());
    }
    Err(changed())
}

/// The saved `registry` is the list of the host now: the entry `id` has a new link.
fn take_registry(host: &mut Host, registry: crate::vaults::Registry, id: &str) {
    host.vault_list.registry = registry;
    lock(&host.sync.relay_cache).remove(id);
    host.sync.worker.remove_status(id);
    host.sync_track_open_vault();
    // The feed reads the new link at its next poll; refresh the account now.
    if let Some(feed) = host.account_feed() {
        feed.wake();
    }
}

/// [`commit`] for the window, which owns its [`Host`]: a vault that syncs through a folder
/// gets the Connect link of `stage`. The last look at the folder
/// ([`require_folder_taken`]) and the save run under one hold of the sync op lock, so no
/// folder sync of this app comes between them. The caller must not hold that lock; the
/// call waits for it once, at most [`OP_WAIT`]. After an error the folder link and its
/// state file are as before, and the text of the error is complete.
#[cfg(feature = "desktop")]
pub(crate) fn commit_from_folder(
    host: &mut Host,
    target: &Target,
    taken: &FolderTaken,
    mut link: RelayLink,
    mut stage: Stage,
) -> Result<()> {
    // Another session, vault, setting or account: leave its folder alone.
    if !target.matches(host) {
        return Err(changed());
    }
    let folder = target.old_folder()?.ok_or_else(changed)?;
    let _op = target.op_lock(&ActionCancel::default()).map_err(|_| {
        Error::new(
            "busy",
            "Another sync of this vault runs now. The vault still syncs through the folder. Try again.",
        )
    })?;
    require_folder_taken(folder, taken)?;
    // The wait and the look take time: a lock or a sign-out can come on another thread.
    if !target.matches(host) {
        return Err(changed());
    }
    let not_saved = || {
        Error::new(
            "io",
            "Apassy could not save the sync setting. The vault still syncs through the folder.",
        )
    };
    stage.publish().map_err(|_| not_saved())?;
    link.connect = true;
    let next = SyncLink::relay(&stage.name, link);
    let mut registry = host.registry().clone();
    registry
        .entry_mut(&target.entry.id)
        .ok_or_else(changed)?
        .sync = Some(next.clone());
    if host.vault_list.persist {
        registry.save(&target.data).map_err(|_| not_saved())?;
    }
    stage.keep = true;
    take_registry(host, registry, &target.entry.id);
    finish_commit(target, None, Some(&next));
    Ok(())
}

/// After the registry commit: the old relay stays paused, its vault row and the old
/// state file go. The caller still holds the run guard of the old relay.
fn finish_commit(target: &Target, old_relay: Option<&RelaySync>, next: Option<&SyncLink>) {
    let _ = fs::File::open(&target.data).and_then(|dir| dir.sync_all());
    if let Some(relay) = old_relay {
        relay.pause();
        if !next.is_some_and(SyncLink::is_relay) {
            // The registry is already Off or a folder. A lock may have ended the
            // session since the commit, in which case leave the unused row alone.
            let _ = target.with_vault(|vault| {
                if vault.relay_device()?.is_some_and(|row| {
                    target.entry.sync_relay().is_some_and(|link| {
                        row.team_id == link.team_id && row.relay_url == link.url
                    })
                }) {
                    vault.remove_relay_device()?;
                }
                Ok(())
            });
        }
    }
    if let Some(name) = target.entry.sync_state() {
        let _ = fs::remove_file(target.data.join("sync").join(format!("{name}.json")));
    }
    (target.wake)(Topic::Settings);
    target.wake();
}

pub fn turn_on(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    destination: Destination,
) -> Result<()> {
    target.require(host, cancel)?;
    let _op = target.op_lock(cancel)?;
    if target.entry.sync.is_some() {
        target.require_not_shared(host)?;
    }
    match destination {
        Destination::Folder(folder) => {
            if target
                .entry
                .sync
                .as_ref()
                .is_some_and(|link| !link.is_relay() && link.folder == folder)
            {
                return Ok(());
            }
            let mut stage = Stage::new(target)?;
            let sync = stage.folder(target, &folder);
            let report = sync
                .enable_shared(
                    &target.slot,
                    |vault| target.accept(vault) && !cancel.is_cancelled(),
                    &target.entry.name,
                )
                .map_err(|error| {
                    if error == SyncError::Vault(VaultErrorKind::Locked) {
                        changed()
                    } else {
                        error.into()
                    }
                })?;
            let link = SyncLink::new(&stage.name, &folder, &report.file_name);
            commit(host, target, cancel, Some(link), Some(&mut stage))?;
            if report.outcome.merge.is_some() {
                (target.wake)(Topic::Items);
            }
            Ok(())
        }
        Destination::Connect => {
            if target.entry.sync_relay().is_some() {
                if target
                    .sync
                    .as_ref()
                    .and_then(VaultSync::as_relay)
                    .is_some_and(|relay| relay.store_deleted().is_some())
                {
                    return enable_connect(host, target, cancel, None);
                }
                if is_plain_relay(&*lock_host(host)?, &target.entry) {
                    return Err(Error::new("unavailable", RELAY_CHANGE_TEXT));
                }
                return Ok(());
            }
            enable_connect(host, target, cancel, None)
        }
    }
}

/// Why a change to Apassy Connect stopped before the new place was saved.
pub(crate) enum CopyError {
    /// A step of the copy at Connect.
    Store(StoreError),
    /// The old folder has changes that this vault does not have, or Connect did not confirm
    /// the backup.
    Unsafe(Error),
}

impl From<StoreError> for CopyError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<ConnectError> for CopyError {
    fn from(error: ConnectError) -> Self {
        Self::Store(error.into())
    }
}

/// The copy of a vault at Connect, before the new place is saved.
pub(crate) struct ConnectCopy {
    pub(crate) enable: RelayEnableReport,
    /// The account key that signed it ([`Target::with_account_key`]).
    pub(crate) account_key: String,
}

/// The synced file as the vault took it before its copy to Connect: its SHA-256.
#[derive(Debug)]
pub(crate) struct FolderTaken(String);

/// Before a change from `folder` to Connect: one normal sync with the folder. The vault
/// gets the changes that this computer did not read yet, and the computers that stay on
/// the folder get the changes of this one. The caller holds the sync op lock.
///
/// A normal sync writes a missing file again. Here a file that an earlier sync confirmed
/// and that is gone stops the change instead: it can have had changes that this computer
/// never read. Only a folder whose state never confirmed a file gets its first one.
pub(crate) fn take_folder_changes(
    folder: &FolderSync,
    slot: &SharedVault,
    accept: impl Fn(&Vault) -> bool,
    done: &mut Vec<SyncOutcome>,
) -> Result<FolderTaken> {
    let before = folder.status().map_err(folder_error)?;
    if before.status == FileStatus::Missing && before.last_file_sha256.is_some() {
        return Err(file_gone());
    }
    let outcome = folder.sync_shared(slot, accept).map_err(folder_error)?;
    let merged = outcome.merge.is_some();
    done.push(outcome);
    // The changed file went away before the sync could read it.
    if before.status == FileStatus::Changed && !merged {
        return Err(file_changed());
    }
    folder
        .state()
        .map_err(folder_error)?
        .and_then(|state| state.last_file_sha256)
        .map(FolderTaken)
        .ok_or_else(|| folder_error(SyncError::State))
}

/// Just before the new place is saved: the file in `folder` is still the one of
/// [`take_folder_changes`]. "Up to date" alone is not enough: a folder sync of this app in
/// the meantime can have merged a newer file, or written a missing one again, and the
/// confirmed copy at Connect has none of that. The caller holds the sync op lock from here
/// until the new place is saved.
pub(crate) fn require_folder_taken(folder: &FolderSync, taken: &FolderTaken) -> Result<()> {
    let report = folder.status().map_err(folder_error)?;
    match report.status {
        FileStatus::UpToDate if report.file_sha256.as_ref() == Some(&taken.0) => Ok(()),
        FileStatus::UpToDate | FileStatus::Changed => Err(file_changed()),
        FileStatus::Missing => Err(file_gone()),
        FileStatus::NotDownloaded => {
            let _ = folder.request_download();
            Err(folder_error(SyncError::NotDownloaded))
        }
        FileStatus::FolderUnavailable => Err(folder_error(SyncError::FolderUnavailable)),
    }
}

/// Push the vault to its store at Connect, or merge the copy there. Both apps use it. With
/// `confirm` (the vault leaves a folder) a server without backups gets no copy, and the
/// result comes only after Connect confirmed the backup of this push. `done` gets the
/// outcome of the push, also when the confirmation fails after it.
pub(crate) fn enable_connect_copy(
    relay: &RelaySync,
    slot: &SharedVault,
    accept: impl Fn(&Vault) -> bool,
    account: Option<&mut ConnectAccount>,
    name: &str,
    confirm: bool,
    done: &mut Vec<SyncOutcome>,
) -> Result<ConnectCopy, CopyError> {
    let account = account.ok_or(ConnectError::SignedOut)?;
    if confirm {
        account
            .backup_vaults()
            .map_err(|error| CopyError::Unsafe(backup_error(error)))?;
    }
    let enable = relay
        .enable_on_connect_shared(slot, &accept, account, name)?
        .enable;
    done.push(enable.outcome.clone());
    let account_key = account.signer()?.public_key_b64u();
    if confirm {
        // A cancel, a lock or another vault ends the wait.
        let stopped = || {
            !lock(slot)
                .as_ref()
                .is_some_and(|vault| !vault.is_locked() && accept(vault))
        };
        confirm_backup(account, relay, &stopped).map_err(CopyError::Unsafe)?;
    }
    Ok(ConnectCopy {
        enable,
        account_key,
    })
}

/// Wait until Connect lists a backup version of exactly the state that `relay` pushed or
/// merged last: the head hash names the store, the vault, the version and the bytes. A
/// version of another push is no confirmation.
fn confirm_backup(
    account: &mut ConnectAccount,
    relay: &RelaySync,
    stopped: &dyn Fn() -> bool,
) -> Result<()> {
    let state = relay.state()?.ok_or_else(unconfirmed)?;
    let head = state.last_head_sha256.ok_or_else(unconfirmed)?;
    for attempt in 0..BACKUP_TRIES {
        if attempt > 0 {
            let until = std::time::Instant::now() + BACKUP_PAUSE;
            while !stopped() && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        if stopped() {
            return Err(changed());
        }
        match account.backup_versions(&state.vault_id) {
            Ok(history)
                if history
                    .versions
                    .iter()
                    .any(|version| version.head_sha256() == head) =>
            {
                return Ok(());
            }
            // The version is not there yet.
            Ok(_) | Err(BackupError::Gone | BackupError::Busy) => {}
            Err(error) => return Err(backup_error(error)),
        }
    }
    Err(unconfirmed())
}

/// A try that did not end keeps no store row in a vault that syncs another way. The store
/// at Connect stays: the next try takes it and merges its copy.
fn drop_unused_store_row(host: &Mutex<Host>, target: &Target) {
    if lock_host(host).is_ok_and(|host| store_row_unused(&host, target)) {
        drop_store_row(target);
    }
}

/// [`drop_unused_store_row`] for the window, which owns its [`Host`].
#[cfg(feature = "desktop")]
pub(crate) fn drop_unused_store_row_in(host: &Host, target: &Target) {
    if store_row_unused(host, target) {
        drop_store_row(target);
    }
}

fn store_row_unused(host: &Host, target: &Target) -> bool {
    target.entry.sync_relay().is_none() && target.same_entry(host)
}

fn drop_store_row(target: &Target) {
    let _ = target.with_vault(|vault| {
        if vault
            .relay_device()?
            .is_some_and(|row| row.uses_account_key())
        {
            vault.remove_relay_device()?;
        }
        Ok(())
    });
}

/// Turn on the sync through Apassy Connect. A vault that syncs through a folder changes
/// its place only after it took the changes in the folder ([`take_folder_changes`]) and
/// Connect confirmed a backup version of the state that this call pushed
/// ([`confirm_backup`]). After any error the old place and its state stay, the folder syncs
/// as before, and the call can run again. The caller holds the sync op lock.
pub(super) fn enable_connect(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    expected_store: Option<(&str, &str)>,
) -> Result<()> {
    let mut done = Vec::new();
    let result = enable_connect_steps(host, target, cancel, expected_store, &mut done);
    if result.is_err() {
        drop_unused_store_row(host, target);
    }
    // A merge changed the vault, also when a later step failed. A folder sync that failed
    // can have merged before its push.
    let from_folder = !matches!(target.old_folder(), Ok(None));
    if (from_folder && result.is_err()) || done.iter().any(|outcome| outcome.merge.is_some()) {
        (target.wake)(Topic::Items);
    }
    result
}

fn enable_connect_steps(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    expected_store: Option<(&str, &str)>,
    done: &mut Vec<SyncOutcome>,
) -> Result<()> {
    target.require(host, cancel)?;
    let folder = target.old_folder()?;
    let accept = |vault: &Vault| target.accept(vault) && !cancel.is_cancelled();
    let mut stage = Stage::new(target)?;
    let mut taken = None;
    let copy = target
        .account
        .with_account(|account| {
            // StoreError also includes relay errors. Return them through the inner result.
            Ok((|| {
                if cancel.is_cancelled() || target.account.epoch() != Some(target.epoch) {
                    return Err(changed());
                }
                let plan = account.plan().map_err(connect_error)?;
                if !StorePlan::from_view(&plan).entitled() {
                    return Err(connect_error(ConnectError::PlanRequired));
                }
                let origin = account.client().origin().to_owned();
                let vault_id = target.with_vault(|vault| Ok(vault.sync_identity()?.vault_id))?;
                let stores = account.vault_stores().map_err(connect_error)?;
                if stores
                    .iter()
                    .any(|store| store.vault_id == vault_id && store.shared)
                {
                    return Err(shared());
                }
                if let Some((expected_origin, team)) = expected_store
                    && (origin != expected_origin
                        || !stores
                            .iter()
                            .any(|store| store.vault_id == vault_id && store.team_id == team))
                {
                    return Err(changed());
                }
                if let Some(folder) = folder {
                    taken = Some(take_folder_changes(folder, &target.slot, accept, done)?);
                }
                let relay = stage.relay(target, &origin);
                // A cancel, a lock or a quit ends the upload at once.
                let copy = cancel.watching(&relay, || {
                    enable_connect_copy(
                        &relay,
                        &target.slot,
                        accept,
                        Some(account),
                        &target.entry.name,
                        folder.is_some(),
                        done,
                    )
                    .map_err(|error| {
                        if cancel.cancelled() {
                            return Error::new("cancelled", "Sync setup was cancelled.");
                        }
                        match error {
                            CopyError::Unsafe(error) => error,
                            CopyError::Store(StoreError::Sync(SyncError::Vault(
                                VaultErrorKind::Locked,
                            ))) => changed(),
                            CopyError::Store(_) if cancel.is_cancelled() => changed(),
                            CopyError::Store(error) => store_error(error),
                        }
                    })
                })?;
                relay.forget();
                Ok(copy)
            })())
        })
        .map_err(connect_error)??;
    // The caller holds the sync op lock from the first look at the folder to the commit.
    if let Some(folder) = folder {
        require_folder_taken(folder, taken.as_ref().ok_or_else(changed)?)?;
    }
    let mut link = copy.enable.link;
    link.connect = true;
    let next = SyncLink::relay(&stage.name, link);
    let target = target.clone().with_account_key(copy.account_key);
    commit(host, &target, cancel, Some(next), Some(&mut stage))
}

#[derive(Clone, Copy)]
pub struct OffCheck {
    pub last_device: bool,
    pub waiting_change: bool,
    pub can_delete: bool,
}

fn only_this_device(relay: &RelayLink, devices: &[crate::sync::DeviceView]) -> bool {
    matches!(devices, [device] if device.id == relay.device_id)
}

pub fn off_check(host: &Mutex<Host>, target: &Target, cancel: &ActionCancel) -> Result<OffCheck> {
    let sync = target.require_sync()?;
    let waiting_change =
        target.with_vault(|vault| Ok(sync.local_changed(vault).unwrap_or(true)))?;
    let last_device =
        if let (Some(link), Some(relay)) = (target.entry.sync_relay(), sync.as_relay()) {
            relay.store_deleted().is_none()
                && target
                    .relay_devices_ready(relay, cancel)
                    .is_ok_and(|devices| only_this_device(link, &devices))
        } else {
            false
        };
    target.require(host, cancel)?;
    Ok(OffCheck {
        last_device,
        waiting_change,
        can_delete: last_device && target.require_not_shared(host).is_ok(),
    })
}

pub fn turn_off(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    proof: Option<(OwnerAction, OwnerProof)>,
) -> Result<()> {
    target.require(host, cancel)?;
    let _op = target.op_lock(cancel)?;
    let sync = target.require_sync()?;
    if let Some((action, proof)) = proof {
        target.require_not_shared(host)?;
        let (Some(link), Some(relay)) = (target.entry.sync_relay(), sync.as_relay()) else {
            return Err(changed());
        };
        let devices = target.relay_devices_ready(relay, cancel)?;
        if !only_this_device(link, &devices) {
            return Err(changed());
        }
        // The owner allowed the deletion at exactly this place.
        if action != delete_action(target)? {
            return Err(changed());
        }
        target.require(host, cancel)?;
        if at_connect(link, relay) {
            delete_connect_store(target, cancel, link, &action, proof)?;
        } else {
            target
                .with_vault(|vault| proof.check(&action, &vault.epoch()).map_err(|_| changed()))?;
            cancel.enter_final_step()?;
            relay.delete_relay_copy(KeySource::Memory)?;
        }
        // The copy is gone: the link goes too, even after a lock in the meantime.
        return commit_with(host, target, cancel, None, None, Commit::AfterFinal);
    }
    // Stop local sync first. An optional device removal never runs before the
    // registry commits, since losing its reply must not keep sync on locally.
    commit(host, target, cancel, None, None)
}

/// Delete the vault store of `link` at Apassy Connect: the live copy and every backup version
/// of the vault. `DELETE /v1/sync` would keep the versions (connect-account-v1 section 17.4).
fn delete_connect_store(
    target: &Target,
    cancel: &ActionCancel,
    link: &RelayLink,
    action: &OwnerAction,
    proof: OwnerProof,
) -> Result<()> {
    target
        .account
        .with_account(|account| {
            Ok((|| {
                if cancel.is_cancelled()
                    || target.account.epoch() != Some(target.epoch)
                    || account.client().origin() != link.url.trim_end_matches('/')
                {
                    return Err(changed());
                }
                target.with_vault(|vault| {
                    proof.check(action, &vault.epoch()).map_err(|_| changed())
                })?;
                cancel.enter_final_step()?;
                match account.delete_vault_store(&link.team_id, proof, &target.epoch) {
                    // The store went after the last look at its devices.
                    Ok(()) | Err(ConnectError::NotFound) => Ok(()),
                    Err(error) => Err(connect_error(error)),
                }
            })())
        })
        .map_err(connect_error)?
}

/// Whether the copy is a vault store of Apassy Connect. `connect` is only a label, and a rebuilt
/// vault list loses it: the key decides too.
fn at_connect(link: &RelayLink, relay: &RelaySync) -> bool {
    link.connect || relay.uses_account_key()
}

/// What the owner allows with "Also delete the copy".
pub fn delete_action(target: &Target) -> Result<OwnerAction> {
    let link = target.entry.sync_relay().ok_or_else(changed)?;
    let relay = target.require_sync()?.as_relay().ok_or_else(changed)?;
    let team_id = link.team_id.clone();
    Ok(if at_connect(link, relay) {
        OwnerAction::DeleteVaultStore { team_id }
    } else {
        OwnerAction::DeleteRelayCopy { team_id }
    })
}

/// The vault that is open in the app, also while it is locked.
pub fn current_vault_id(host: &Host) -> Option<&str> {
    host.vault_list.current.as_deref()
}

pub fn open_vault_id(host: &Host) -> Option<&str> {
    host.vault_list
        .current
        .as_deref()
        .filter(|_| host.session.epoch().is_some())
}

pub fn wake(host: &Mutex<Host>) {
    if let Ok(host) = lock_host(host) {
        (host.waker)(Topic::Sync);
    }
}

pub fn epoch(host: &Host) -> Option<[u8; 32]> {
    host.session.epoch()
}

pub fn retry(host: &mut Host, target: &Target) -> Result<()> {
    target.require_sync()?;
    host.sync.worker.reset();
    if let Some(feed) = host.account_feed() {
        feed.wake();
    }
    target.wake();
    Ok(())
}

pub fn sync_now(host: &Mutex<Host>, id: &str) -> Result<()> {
    let target = Target::read(&*lock_host(host)?, id)?;
    let sync = target.require_sync()?;
    if matches!(sync, VaultSync::Folder(_)) {
        return devices::sync_now(|| lock_host(host), id);
    }
    let relay = sync.as_relay().ok_or_else(changed)?;
    if relay.store_deleted().is_some() {
        return Err(Error::new(
            "unavailable",
            "The copy was deleted when the account was recovered.",
        ));
    }
    // The sync worker runs the relay round: it holds the vault only for its local steps,
    // and it applies a result only to the vault session that it started with. This call
    // only starts the schedule again, so it never waits for the network.
    let host = lock_host(host)?;
    if !target.matches(&host) {
        return Err(changed());
    }
    host.sync.worker.reset();
    Ok(())
}

/// The state of a relay or Connect row that the engine tells only through its error.
pub(crate) fn relay_state(status: &UiStatus) -> Option<&'static str> {
    let UiStatus::Problem(text) = status else {
        return None;
    };
    Some(match devices::sync_words::problem(text)? {
        SyncError::RelayUnreachable => "offline",
        SyncError::RemovedFromRelay => "removed",
        SyncError::ChecksDeviceList => "checking_devices",
        SyncError::WaitsForAccountDevice => "waiting_for_device",
        SyncError::StaleCopy | SyncError::ForkedCopy | SyncError::UnknownSigner => "refused",
        _ => return None,
    })
}

/// The states of [`relay_state`] by vault ID, from the statuses of the sync worker.
pub fn relay_states(host: &Host) -> std::collections::BTreeMap<String, &'static str> {
    host.sync
        .worker
        .statuses()
        .into_iter()
        .filter_map(|(id, status)| Some((id, relay_state(&status)?)))
        .collect()
}

pub fn sync_passphrase(host: &Mutex<Host>, id: &str, passphrase: &str) -> Result<()> {
    // The existing operation also handles the local rekey and worker epoch.
    devices::sync_passphrase(|| lock_host(host), id, passphrase)
}

/// The conflict copies of the open vault. The vault is read after the Host lock ends.
pub fn conflicts(host: &Mutex<Host>) -> Result<SyncConflicts> {
    let target = {
        let host = lock_host(host)?;
        let Some(id) = open_vault_id(&host) else {
            return Ok(SyncConflicts { copies: Vec::new() });
        };
        Target::read(&host, id)?
    };
    target.with_vault(|vault| {
        let copies = vault.conflict_copies()?;
        if copies.is_empty() {
            return Ok(SyncConflicts { copies: Vec::new() });
        }
        let items = vault.item_refs()?;
        let copies = copies
            .into_iter()
            .filter_map(|(id, original)| {
                Some(SyncConflict {
                    id,
                    name: items.get(&id)?.title.clone(),
                    original: original.and_then(|id| {
                        Some(SyncConflictOriginal {
                            id,
                            name: items.get(&id)?.title.clone(),
                        })
                    }),
                })
            })
            .collect();
        Ok(SyncConflicts { copies })
    })
}

/// Try one last sync before a sign-out. Locked vaults remain locked. List the
/// vaults whose last status cannot confirm that their changes reached Connect.
/// Push the waiting change of the open Connect vault before a sign-out, and name each
/// Connect vault whose change still waits. The push ends within [`BEFORE_LOCK_LIMIT`],
/// is skipped for a relay that failed a moment ago or that removed this Mac, and a quit
/// ends it at once through `running` ([`RelayWatch::forget`]).
pub fn sync_before_sign_out(
    host: &Mutex<Host>,
    account_id: &str,
    cancel: &AuthCancel,
    running: &RelayWatch,
) -> Result<Vec<String>> {
    let h = lock_host(host)?;
    let backoff = h.sync.worker.relay_backoff_flag();
    let account = h.connect_session();
    let open = h
        .vault_list
        .current
        .as_ref()
        .and_then(|id| Target::read(&h, id).ok());
    let statuses = h.sync.worker.statuses();
    let vaults = h
        .registry()
        .entries()
        .iter()
        .filter(|entry| entry.sync_relay().is_some_and(|link| link.connect))
        .map(|entry| (entry.id.clone(), entry.name.clone()))
        .collect::<Vec<_>>();
    drop(h);
    let same_account = || {
        account
            .account_state()
            .is_some_and(|account| account.account_id == account_id)
    };
    let cancelled = || Error::new("cancelled", "Sign out was cancelled.");
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    if !same_account() {
        return Err(changed());
    }
    let mut waiting = Vec::new();
    for (id, name) in vaults {
        if let Some(target) = open.as_ref().filter(|target| target.entry.id == id)
            && let Some(relay) = target.sync.as_ref().and_then(VaultSync::as_relay)
        {
            let up_to_date = || {
                target
                    .with_vault(|vault| Ok(relay.local_changed(vault).unwrap_or(true)))
                    .is_ok_and(|changed| !changed)
            };
            if up_to_date() {
                continue;
            }
            if !target.matches(&*lock_host(host)?) {
                return Err(changed());
            }
            if !backoff.load(Ordering::SeqCst)
                && !relay.is_removed()
                && relay.store_deleted().is_none()
            {
                // A failed or refused push leaves the change waiting: it is named below.
                let _ = running.watching(
                    relay,
                    || cancel.is_cancelled(),
                    || {
                        relay.sync_shared_within(
                            &target.slot,
                            |vault| target.accept(vault) && !cancel.is_cancelled(),
                            BEFORE_LOCK_LIMIT,
                        )
                    },
                );
            }
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            if up_to_date() {
                continue;
            }
        } else if matches!(statuses.get(&id), Some(UiStatus::UpToDate(_))) {
            continue;
        }
        waiting.push(name);
    }
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    if !same_account() {
        return Err(changed());
    }
    Ok(waiting)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_watch_that_ends_keeps_the_relay_of_another_watch() {
        let dir = tempfile::tempdir().unwrap();
        let relay = |name: &str| {
            RelaySync::new(RelayConfig::in_data_dir(
                dir.path(),
                &dir.path().join(format!("{name}.vault")),
                "https://relay.invalid",
                name,
            ))
        };
        let (first, second) = (relay("first"), relay("second"));
        let watch = RelayWatch::default();
        let outer = watch.watching(
            &first,
            || false,
            || watch.watching(&second, || false, || lock(&watch.0).relays.len()),
        );
        assert_eq!(outer, Some(Some(2)));
        assert!(lock(&watch.0).relays.is_empty());

        let inner_left = watch.watching(
            &first,
            || false,
            || {
                watch.watching(&second, || false, || ());
                lock(&watch.0).relays.len()
            },
        );
        assert_eq!(inner_left, Some(1));
        assert_eq!(watch.watching(&second, || true, || ()), None);
        assert!(lock(&watch.0).relays.is_empty());
    }

    #[test]
    fn each_relay_error_with_a_state_of_its_own_has_that_state() {
        let state = |error: SyncError| relay_state(&UiStatus::Problem(error.to_string()));
        assert_eq!(state(SyncError::RelayUnreachable), Some("offline"));
        assert_eq!(state(SyncError::RemovedFromRelay), Some("removed"));
        assert_eq!(state(SyncError::ChecksDeviceList), Some("checking_devices"));
        assert_eq!(
            state(SyncError::WaitsForAccountDevice),
            Some("waiting_for_device")
        );
        for refused in [
            SyncError::StaleCopy,
            SyncError::ForkedCopy,
            SyncError::UnknownSigner,
        ] {
            assert_eq!(state(refused), Some("refused"));
        }
        assert_eq!(state(SyncError::RelayBusy), None);
        assert_eq!(relay_state(&UiStatus::Damaged), None);
        assert_eq!(relay_state(&UiStatus::Problem("other".to_owned())), None);
    }

    #[test]
    fn the_state_fixture_uses_the_tags_and_words_of_each_state() {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/contracts/mac-core-v1/fixtures/sync-open.json"
        ))
        .unwrap();
        let rows = fixtures["sync_states"]["response"]["result"]["vaults"]
            .as_array()
            .unwrap();
        let mut seen = 0;
        for row in rows {
            let error = match row["status"].as_str().unwrap() {
                "offline" => SyncError::RelayUnreachable,
                "removed" => SyncError::RemovedFromRelay,
                "checking_devices" => SyncError::ChecksDeviceList,
                "waiting_for_device" => SyncError::WaitsForAccountDevice,
                "refused" => SyncError::StaleCopy,
                _ => continue,
            };
            let status = UiStatus::Problem(error.to_string());
            let connect = row["kind"] == "connect";
            assert_eq!(relay_state(&status), row["status"].as_str(), "{row}");
            assert_eq!(
                devices::sync_words::tag_of(&status, connect).0,
                row["tag"],
                "{row}"
            );
            // The fixture is the Mac contract; on Linux the same words name the computer.
            let text = row["text"]
                .as_str()
                .unwrap()
                .replace("Mac", crate::computer!());
            assert_eq!(
                devices::sync_words::words_of(&status, None, connect),
                text,
                "{row}"
            );
            seen += 1;
        }
        assert_eq!(seen, 5);
    }

    #[test]
    fn sign_out_sync_is_an_error_without_the_same_account_or_after_a_cancel() {
        let host = Mutex::new(Host::idle());
        let cancel = AuthCancel::new();
        let other = sync_before_sign_out(&host, "acct_synthetic", &cancel, &RelayWatch::default())
            .unwrap_err();
        assert_eq!(other.code, "changed");
        cancel.cancel();
        let cancelled =
            sync_before_sign_out(&host, "acct_synthetic", &cancel, &RelayWatch::default())
                .unwrap_err();
        assert_eq!(cancelled.code, "cancelled");
    }

    #[test]
    fn a_vault_that_the_feed_marks_as_shared_cannot_change_its_place() {
        use super::super::notices::ShareNotice;
        let mut host = Host::idle();
        let dir = tempfile::tempdir().unwrap();
        let id = host
            .vault_list
            .registry
            .add("Work", &dir.path().join("work.db"), crate::vaults::now())
            .unwrap();
        let link: RelayLink = serde_json::from_value(serde_json::json!({
            "url": "https://connect.example.invalid", "team_id": "t_synthetic",
            "device_id": 1, "connect": true
        }))
        .unwrap();
        host.vault_list.registry.entry_mut(&id).unwrap().sync =
            Some(SyncLink::relay("synthetic", link));
        let entry = host.registry().get(&id).unwrap().clone();
        assert!(!shared_link(&host, &entry));
        assert!(!Places::default().options(&host, &id).unwrap().shared);

        for share in [
            ShareNotice::Checking,
            ShareNotice::Waiting,
            ShareNotice::Shared,
        ] {
            host.sync.notices.set_share(&id, Some(share));
            assert!(shared_link(&host, &entry));
            let options = Places::default().options(&host, &id).unwrap();
            assert!(options.shared);
            assert!(!options.can_change);
        }
        host.sync.notices.set_share(&id, Some(ShareNotice::Ended));
        assert!(!shared_link(&host, &entry));
    }

    /// An unlocked vault that syncs through `<root>/volume/folder`, and its synced file.
    fn folder_vault(root: &Path) -> (FolderSync, SharedVault, PathBuf) {
        let phrase = "synthetic folder change phrase";
        let path = root.join("vault.db");
        let mut vault = Vault::create(&path, phrase).unwrap();
        vault.unlock(phrase).unwrap();
        let slot: SharedVault = Arc::new(Mutex::new(Some(vault)));
        let folder = root.join("volume").join("folder");
        fs::create_dir_all(&folder).unwrap();
        let sync = FolderSync::new(SyncConfig::in_data_dir(root, &path, &folder, "test"));
        let report = sync.enable_shared(&slot, |_| true, "Example").unwrap();
        (sync, slot, folder.join(report.file_name))
    }

    fn take(sync: &FolderSync, slot: &SharedVault) -> Result<FolderTaken> {
        take_folder_changes(sync, slot, |_| true, &mut Vec::new())
    }

    #[test]
    fn a_synced_file_that_is_gone_stops_the_change_and_is_not_written_again() {
        let root = tempfile::tempdir().unwrap();
        let (sync, slot, file) = folder_vault(root.path());
        let taken = take(&sync, &slot).unwrap();
        require_folder_taken(&sync, &taken).unwrap();
        fs::remove_file(&file).unwrap();
        assert_eq!(take(&sync, &slot).unwrap_err().code, "not_ready");
        assert!(!file.exists());
        let error = require_folder_taken(&sync, &taken).unwrap_err();
        assert_eq!(error.code, "not_ready");
        // The whole folder is gone, but its parent is there.
        fs::remove_dir(file.parent().unwrap()).unwrap();
        assert_eq!(take(&sync, &slot).unwrap_err().code, "not_ready");
        let error = require_folder_taken(&sync, &taken).unwrap_err();
        assert_eq!(error.code, "not_ready");
        // The drive is away.
        fs::remove_dir(root.path().join("volume")).unwrap();
        let error = require_folder_taken(&sync, &taken).unwrap_err();
        assert_eq!(error.code, "not_ready");
    }

    #[test]
    fn an_empty_folder_that_never_had_a_confirmed_file_gets_one() {
        let root = tempfile::tempdir().unwrap();
        let (sync, slot, file) = folder_vault(root.path());
        fs::remove_file(&file).unwrap();
        let mut state = sync.state().unwrap().unwrap();
        state.last_file_sha256 = None;
        state.last_content = None;
        let bytes = serde_json::to_vec(&state).unwrap();
        fs::write(&sync.config().state_path, bytes).unwrap();
        let taken = take(&sync, &slot).unwrap();
        assert!(file.is_file());
        require_folder_taken(&sync, &taken).unwrap();
    }

    /// Regression: a folder sync of this app between the two looks makes the file "up to
    /// date" again, but the copy at Connect is older than it.
    #[test]
    fn a_folder_sync_after_the_changes_were_taken_stops_the_change() {
        let root = tempfile::tempdir().unwrap();
        let (sync, slot, file) = folder_vault(root.path());
        let taken = take(&sync, &slot).unwrap();
        sync.replace_synced_file_shared(&slot, |_| true).unwrap();
        // Whatever bytes that push wrote, another hash is another file.
        let other = FolderTaken("0".repeat(64));
        assert_eq!(sync.status().unwrap().status, FileStatus::UpToDate);
        let error = require_folder_taken(&sync, &other).unwrap_err();
        assert_eq!(error.code, "changed");
        fs::write(&file, b"synthetic other file").unwrap();
        let error = require_folder_taken(&sync, &taken).unwrap_err();
        assert_eq!(error.code, "changed");
    }

    #[test]
    fn a_file_that_is_not_the_newest_here_stops_the_change() {
        use crate::sync::{CloudDownload, CloudFileStatus, CloudProbe};

        /// iCloud has a newer version than the file on this computer.
        #[derive(Debug)]
        struct NewerInCloud;
        impl CloudProbe for NewerInCloud {
            fn status(&self, _path: &Path) -> Option<CloudFileStatus> {
                Some(CloudFileStatus {
                    download: CloudDownload::Downloaded,
                    downloading: false,
                    download_error: false,
                })
            }
            fn request_download(&self, _path: &Path) -> bool {
                true
            }
        }

        let root = tempfile::tempdir().unwrap();
        let (sync, slot, file) = folder_vault(root.path());
        let taken = take(&sync, &slot).unwrap();
        let old = sync.clone().with_cloud(Arc::new(NewerInCloud));
        assert_eq!(take(&old, &slot).unwrap_err().code, "not_ready");
        let error = require_folder_taken(&old, &taken).unwrap_err();
        assert_eq!(error.code, "not_ready");
        // The placeholder of a file that is only in iCloud.
        let name = file.file_name().unwrap().to_str().unwrap();
        let placeholder = file.with_file_name(format!(".{name}.icloud"));
        fs::rename(&file, placeholder).unwrap();
        assert_eq!(take(&sync, &slot).unwrap_err().code, "not_ready");
        let error = require_folder_taken(&sync, &taken).unwrap_err();
        assert_eq!(error.code, "not_ready");
        assert!(!file.exists());
    }

    #[test]
    fn a_cancel_after_the_final_step_is_too_late() {
        let cancel = ActionCancel::default();
        cancel.enter_final_step().unwrap();
        cancel.cancel();
        assert!(!cancel.cancelled());
        let early = ActionCancel::default();
        early.cancel();
        assert!(early.cancelled());
        assert_eq!(early.enter_final_step().unwrap_err().code, "cancelled");
    }
}
