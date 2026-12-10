//! Operations on the sync link of the unlocked vault.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use crate::broker::SharedVault;
use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerProof};
use crate::connect::{AccountSession, ConnectError};
use crate::host::devices::{self, Error, Result, lock};
use crate::host::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use crate::host::sync_worker::{BEFORE_LOCK_LIMIT, UiStatus};
use crate::host::{Host, Topic, Waker};
use crate::native::AuthCancel;
use crate::sync::{
    FolderSync, KeySource, RelayConfig, RelayRefusal, RelaySync, StoreError, StorePlan, SyncConfig,
    SyncError, SyncFolder, SyncOutcome, VaultSync, try_detect_folders,
};
use crate::vault::{Vault, VaultErrorKind};
use crate::vaults::{RelayLink, SyncLink, VaultEntry};

use super::{SyncConflict, SyncConflictOriginal, SyncConflicts, SyncOptions, SyncPlace};

pub(super) fn changed() -> Error {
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
        })
    }

    pub fn matches(&self, host: &Host) -> bool {
        host.vault_list.current.as_deref() == Some(&self.entry.id)
            && host.session.epoch() == Some(self.epoch)
            && self.same_entry(host)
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

    pub(super) fn accept(&self, vault: &Vault) -> bool {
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
pub(super) struct Stage {
    pub(super) name: String,
    path: PathBuf,
    keep: bool,
}

impl Stage {
    pub(super) fn new(target: &Target) -> Result<Self> {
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

    pub(super) fn relay(&self, target: &Target, origin: &str) -> RelaySync {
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
        host.vault_list.registry = registry;
        lock(&host.sync.relay_cache).remove(&target.entry.id);
        host.sync.worker.remove_status(&target.entry.id);
        host.sync_track_open_vault();
        // The feed reads the new link at its next poll; refresh the account now.
        if let Some(feed) = host.account_feed() {
            feed.wake();
        }
        return Ok(());
    }
    Err(changed())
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

pub(crate) fn enable_connect_copy(
    relay: &RelaySync,
    slot: &SharedVault,
    accept: impl Fn(&Vault) -> bool,
    account: Option<&mut crate::connect::ConnectAccount>,
    name: &str,
) -> Result<crate::sync::ConnectEnableReport, StoreError> {
    let account = account.ok_or(ConnectError::SignedOut)?;
    relay.enable_on_connect_shared(slot, accept, account, name)
}

pub(super) fn enable_connect(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    expected_store: Option<(&str, &str)>,
) -> Result<()> {
    target.require(host, cancel)?;
    let mut stage = Stage::new(target)?;
    let (mut link, outcome) = target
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
                let relay = stage.relay(target, &origin);
                // A cancel, a lock or a quit ends the upload at once.
                let report = cancel.watching(&relay, || {
                    enable_connect_copy(
                        &relay,
                        &target.slot,
                        |vault| target.accept(vault) && !cancel.is_cancelled(),
                        Some(account),
                        &target.entry.name,
                    )
                    .map_err(|error| {
                        if cancel.cancelled() {
                            Error::new("cancelled", "Sync setup was cancelled.")
                        } else if matches!(
                            error,
                            StoreError::Sync(SyncError::Vault(VaultErrorKind::Locked))
                        ) || cancel.is_cancelled()
                        {
                            changed()
                        } else {
                            store_error(error)
                        }
                    })
                })?;
                relay.forget();
                Ok((report.enable.link, report.enable.outcome))
            })())
        })
        .map_err(connect_error)??;
    link.connect = true;
    let next = SyncLink::relay(&stage.name, link);
    commit(host, target, cancel, Some(next), Some(&mut stage))?;
    if outcome.merge.is_some() {
        (target.wake)(Topic::Items);
    }
    Ok(())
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
    proof: Option<(&OwnerAction, &OwnerProof)>,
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
        target.require(host, cancel)?;
        target.with_vault(|vault| proof.check(action, &vault.epoch()).map_err(|_| changed()))?;
        cancel.enter_final_step()?;
        relay.delete_relay_copy(KeySource::Memory)?;
        // The copy is gone: the link goes too, even after a lock in the meantime.
        return commit_with(host, target, cancel, None, None, Commit::AfterFinal);
    }
    // Stop local sync first. An optional device removal never runs before the
    // registry commits, since losing its reply must not keep sync on locally.
    commit(host, target, cancel, None, None)
}

pub fn delete_action(target: &Target) -> Result<OwnerAction> {
    let link = target.entry.sync_relay().ok_or_else(changed)?;
    Ok(OwnerAction::DeleteVaultStore {
        team_id: link.team_id.clone(),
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
