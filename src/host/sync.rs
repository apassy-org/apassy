//! Sync configuration and the step before a vault locks (ADR 0014 and ADR 0022).
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use super::{
    Host,
    sync_worker::{BEFORE_LOCK_LIMIT, SyncWorker},
};
use crate::sync::{
    FolderSync, RelayConfig, RelaySync, SyncConfig, SyncError, SyncOutcome, TransportKind,
    VaultSync, read_state,
};
use crate::vault::Vault;
use crate::vaults::{Registry, RelayLink, SyncLink, VaultEntry};

const STATE_DIR: &str = "sync";

#[derive(Default)]
pub(crate) struct SyncFlows {
    pub(crate) services: bool,
    pub(crate) feed: Option<super::connect_account::feed::Feed>,
    pub(crate) notices: notices::SyncNotices,
    pub(crate) hook: Arc<Mutex<HookShared>>,
    hook_installed: bool,
    pub(crate) worker: SyncWorker,
    /// One relay session per vault, shared by the shell, worker and before-lock step.
    pub(crate) relay_cache: Mutex<BTreeMap<String, RelaySync>>,
    /// The lock click whose push runs now ([`Host::begin_lock_push`]).
    locking: Option<Locking>,
    lock_pushes: u64,
    /// Transfers whose destination did not sync yet, with the list ID of the source. No
    /// sync of that source runs meanwhile ([`Host::hold_transfer`]).
    pub(crate) transfer_holds: BTreeMap<u64, String>,
}

/// A lock click whose push runs without the Host lock. The vault is out of the shared
/// slot meanwhile, so every reader finds it locked.
struct Locking {
    ticket: u64,
    epoch: [u8; 32],
    path: PathBuf,
    /// The slot of the push: a lock takes the vault from here at once
    /// ([`Host::end_lock_push`]).
    vault: crate::broker::SharedVault,
    relay: RelaySync,
    /// Dead when the push was dropped without step 3, for example after a panic. The
    /// next lock, unlock or poll of the Host then ends it.
    alive: Weak<()>,
}

impl Locking {
    fn is_alive(&self) -> bool {
        self.alive.strong_count() > 0
    }
}

/// What the step before a lock shares with the window.
#[derive(Default)]
pub(crate) struct HookShared {
    /// The sync of the open vault. `None` when sync is off.
    pub(crate) sync: Option<(String, VaultSync)>,
    pub(crate) result_id: Option<String>,
    /// A failed sync, for a note.
    pub(crate) failure: Option<String>,
    /// What the sync did.
    pub(crate) outcome: Option<SyncOutcome>,
    /// A host with services (the SwiftUI app) pushes to a relay only at a lock click,
    /// without the Host lock ([`Host::begin_lock_push`]); egui pushes in the step.
    pub(crate) skip_relay: bool,
}

impl HookShared {
    fn note(&mut self, id: String, result: Result<SyncOutcome, SyncError>) {
        if self.result_id.as_ref() != Some(&id) {
            self.failure = None;
            self.outcome = None;
        }
        self.result_id = Some(id);
        match result {
            Ok(outcome) => {
                self.failure = None;
                self.outcome = Some(outcome);
            }
            Err(err) => self.failure = Some(lock_failure(err)),
        }
    }
}

/// The push of a lock click (S10-12 risk 3). Step 1 ([`Host::begin_lock_push`]) takes the
/// unlocked vault out of the shared slot under the Host lock, so the broker, the app and
/// every other reader find the vault locked at once. Step 2 ([`Self::push`]) runs without
/// the Host lock: each relay call ends within [`BEFORE_LOCK_LIMIT`]. Step 3
/// ([`Host::finish_lock_push`]) locks the vault under the Host lock. Any other lock
/// meanwhile (the timer, the sleep of the Mac, the CLI, a quit) takes the vault from the
/// push and locks it at once (`Host::end_lock_push`). A vault that is still here when
/// the push is dropped is locked in place.
pub struct LockPush {
    ticket: u64,
    id: String,
    epoch: [u8; 32],
    relay: RelaySync,
    backoff: Arc<AtomicBool>,
    /// The vault during the push. The sync worker follows this slot meanwhile, so it does
    /// not take the empty shared slot for a lock and end the relay session.
    vault: crate::broker::SharedVault,
    /// [`Locking::alive`].
    _alive: Arc<()>,
}

impl LockPush {
    /// Step 2: push a change that waits. `None` when nothing was sent: no change, a relay
    /// that failed a moment ago, a removed Mac, or a sync that runs already (the worker;
    /// the change then goes up after the next unlock).
    pub fn push(&self) -> Option<Result<SyncOutcome, SyncError>> {
        if self.backoff.load(Ordering::SeqCst)
            || self.relay.is_removed()
            || self.relay.store_deleted().is_some()
        {
            return None;
        }
        let changed = self
            .vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|vault| self.relay.local_changed(vault).unwrap_or(false));
        if !changed {
            return None;
        }
        let epoch = self.epoch;
        match self.relay.sync_shared_within(
            &self.vault,
            |vault| vault.epoch() == epoch,
            BEFORE_LOCK_LIMIT,
        ) {
            Err(SyncError::Running) => None,
            other => Some(other),
        }
    }

    /// The vault of the push is still here and unlocked. For tests.
    #[doc(hidden)]
    pub fn holds_unlocked_vault(&self) -> bool {
        self.vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|vault| !vault.is_locked())
    }

    /// The relay of the push has a session. For tests.
    #[doc(hidden)]
    pub fn relay_has_session(&self) -> bool {
        self.relay.has_session()
    }
}

impl Drop for LockPush {
    fn drop(&mut self) {
        // Without step 3 (a panic in step 2) the vault locks in its slot here, and the
        // Host puts it back at its next lock, unlock or poll ([`Host::settle_lock_push`]).
        let mut slot = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(vault) = slot.as_mut()
            && !vault.is_locked()
        {
            let _ = vault.end_waits(crate::owner::owner_store::ENDED_BY_LOCK);
            let _ = vault.lock();
        }
    }
}

impl std::fmt::Debug for LockPush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockPush")
            .field("ticket", &self.ticket)
            .finish()
    }
}

/// The words of a status ([`UiStatus`] lives with the worker).
/// Link each synced vault of a rebuilt list to its sync state again: the state names the
/// vault file of an entry, and its synced folder and file. Each sync then checks the
/// vault ID of the state, so a different vault file at that path never syncs. Returns a
/// line for the note of the list.
pub(crate) fn relink_states(data_dir: &Path, registry: &mut Registry) -> Option<String> {
    let read = std::fs::read_dir(data_dir.join(STATE_DIR)).ok()?;
    let linked: BTreeSet<String> = registry
        .entries()
        .iter()
        .filter_map(|entry| entry.sync_state().map(str::to_owned))
        .collect();
    let mut files: Vec<PathBuf> = read
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    let (mut relinked, mut lost) = (Vec::new(), 0usize);
    for path in files {
        let Some(state_name) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if SyncLink::new(state_name, Path::new("/"), "x")
            .state_name()
            .is_none()
            || linked.contains(state_name)
        {
            continue;
        }
        let Ok(Some(state)) = read_state(&path) else {
            lost += 1;
            continue;
        };
        let target = state.vault_path.as_deref().and_then(|vault_path| {
            registry
                .find_path(vault_path)
                .filter(|entry| entry.sync.is_none())
                .map(|entry| (entry.id.clone(), entry.name.clone()))
        });
        // A relay state names the relay, the team, and the device instead of a folder.
        let relay = (state.transport == TransportKind::Relay)
            .then(|| {
                Some(RelayLink::new(
                    state.relay_url.as_deref()?,
                    state.team_id.as_deref()?,
                    state.device_id?,
                ))
            })
            .flatten();
        let link = match (relay, state.folder) {
            (Some(relay), _) => Some(SyncLink::relay(state_name, relay)),
            (None, Some(folder)) if state.transport == TransportKind::Folder => {
                Some(SyncLink::new(state_name, &folder, &state.file_name))
            }
            _ => None,
        };
        match (target, link) {
            (Some((id, name)), Some(link)) => {
                if let Some(entry) = registry.entry_mut(&id) {
                    entry.sync = Some(link);
                }
                relinked.push(name);
            }
            _ => lost += 1,
        }
    }
    if relinked.is_empty() && lost == 0 {
        return None;
    }
    let mut line = String::new();
    if !relinked.is_empty() {
        let names: Vec<String> = relinked.iter().map(|name| format!("“{name}”")).collect();
        line.push_str(&format!("Sync is on again for {}.", names.join(", ")));
    }
    if lost > 0 {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(
            "Apassy could not link the sync of a vault in another folder. Open that vault, then choose its synced folder again in Settings > Vault > Sync; Apassy then merges with the same file.",
        );
    }
    Some(line)
}

/// The note text of a sync that failed in the step before a lock.
fn lock_failure(err: SyncError) -> String {
    match err {
        SyncError::NeedsPassphrase => concat!(
            "Sync: the passphrase changed on another ",
            crate::computer!(),
            ". Unlock the vault, then type the new passphrase."
        )
        .to_owned(),
        SyncError::FolderUnavailable => concat!(
            "Sync: the synced folder is not available. The changes stay on this ",
            crate::computer!(),
            " and sync when it is back."
        )
        .to_owned(),
        SyncError::NotDownloaded => concat!(
            "Sync: iCloud has not downloaded the synced file yet. The changes stay on this ",
            crate::computer!(),
            "."
        )
        .to_owned(),
        other => format!(
            concat!(
                "Sync: {other}. The changes stay on this ",
                crate::computer!(),
                "."
            ),
            other = other
        ),
    }
}

impl Host {
    fn sync_config(&self, entry: &VaultEntry) -> Option<SyncConfig> {
        let link = entry.sync.as_ref()?;
        let state = link.state_name()?;
        link.file_path()?;
        Some(SyncConfig::in_data_dir(
            &self.vault_list.data_dir,
            &entry.path,
            &link.folder,
            state,
        ))
    }

    /// The sync of the listed vault `id`, through a folder or through the relay, when
    /// sync is on for it.
    pub(crate) fn vault_sync_of(&self, id: &str) -> Option<VaultSync> {
        let entry = self.vault_list.registry.get(id)?;
        if entry.sync_relay().is_some() {
            return self.relay_of(id).map(VaultSync::Relay);
        }
        self.sync_config(entry)
            .map(|config| VaultSync::Folder(FolderSync::new(config)))
    }

    /// The list ID and the sync of the open vault, when sync is on for it.
    pub(crate) fn sync_current(&self) -> Option<(String, VaultSync)> {
        let id = self
            .vault_list
            .current
            .as_deref()
            .and_then(|id| self.vault_list.registry.get(id))?
            .id
            .clone();
        let sync = self.vault_sync_of(&id)?;
        Some((id, sync))
    }

    pub(crate) fn relay_of(&self, id: &str) -> Option<RelaySync> {
        let entry = self.vault_list.registry.get(id)?;
        let link = entry.sync_relay()?;
        let state = entry.sync_state()?;
        let config =
            RelayConfig::for_link(&self.vault_list.data_dir, &entry.path, link, state).ok()?;
        let mut cache = self
            .sync
            .relay_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(sync) = cache.get(id).filter(|sync| *sync.config() == config) {
            return Some(sync.clone());
        }
        let sync = RelaySync::new(config);
        cache.insert(id.to_owned(), sync.clone());
        Some(sync)
    }

    /// The synced vaults of the list, for the worker. No file I/O.
    fn sync_synced_list(&self) -> Vec<(String, VaultSync)> {
        self.vault_list
            .registry
            .entries()
            .iter()
            .filter(|entry| entry.sync_state().is_some())
            .filter_map(|entry| {
                self.vault_sync_of(&entry.id)
                    .map(|sync| (entry.id.clone(), sync))
            })
            .collect()
    }

    /// Hand the synced vaults of the list to the worker, and the names of the vaults
    /// for a notification. It keeps them when they did not change.
    pub(crate) fn sync_send_list(&self) {
        self.sync.worker.set_synced_all(self.sync_synced_list());
        self.sync.worker.set_names(
            self.vault_list
                .registry
                .entries()
                .iter()
                .map(|entry| (entry.id.clone(), entry.name.clone()))
                .collect(),
        );
    }

    /// Start the worker after the vault list and notifications are ready.
    pub(crate) fn start_sync_worker(&mut self) {
        // No relay call runs yet: the work files of a crash can go.
        crate::sync::clear_relay_work(&self.vault_list.data_dir);
        // The same for a restore of a backup: its folder has a copy of a vault.
        crate::connect::clear_backup_work(&self.vault_list.data_dir);
        self.sync
            .worker
            .set_log(Some(super::sync_health::sync_log_path(
                &self.vault_list.data_dir,
            )));
        if let Some(center) = &self.notifications {
            self.sync.worker.set_stuck_notifier(center.sync_notifier());
        }
        self.sync_send_list();
        self.sync.worker.start(self.waker.clone());
    }

    pub(crate) fn stop_sync_worker(&mut self) {
        self.sync.worker.stop();
    }

    /// The step before a lock and the worker sync the open vault from now on. Call it
    /// when the open vault or its setting changes. The engine refuses a vault at another
    /// path or with another vault ID, so a sync never reaches the file of another vault.
    pub(crate) fn sync_track_open_vault(&mut self) {
        if !self.sync.hook_installed {
            // The step runs with the vault mutex held, so it does not take the sync op
            // lock (see the lock order in `crate::host::sync_worker`).
            let shared = Arc::clone(&self.sync.hook);
            let backoff = self.sync.worker.relay_backoff_flag();
            self.session
                .set_before_lock(Some(Box::new(move |vault: &mut Vault| {
                    let mut shared = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    let Some((id, sync)) = shared.sync.clone() else {
                        return;
                    };
                    let result = match &sync {
                        // The relay is pushed only when a change waits and the relay did
                        // not fail a moment ago, so a lock does not wait for a relay that
                        // is away. A relay sync that runs (the worker) is not waited for:
                        // the change goes up after the next unlock. A removed Mac does
                        // not ask the relay at all. A host with services never sends here:
                        // the step runs under the Host lock.
                        VaultSync::Relay(relay) => {
                            if shared.skip_relay
                                || backoff.load(Ordering::SeqCst)
                                || relay.is_removed()
                                || relay.store_deleted().is_some()
                                || !relay.local_changed(vault).unwrap_or(false)
                            {
                                return;
                            }
                            match relay.sync_within(vault, BEFORE_LOCK_LIMIT) {
                                Err(SyncError::Running) => return,
                                other => other,
                            }
                        }
                        VaultSync::Folder(_) => sync.sync(vault),
                    };
                    shared.note(id, result);
                })));
            self.sync.hook_installed = true;
        }
        let current = self.sync_current();
        if let Some((id, VaultSync::Relay(relay))) = &current {
            if self.transfer_is_held(id) {
                relay.pause();
            } else {
                // The end of a pause of "Turn off".
                relay.resume();
            }
        }
        {
            let mut hook = self
                .sync
                .hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            hook.sync = current.clone();
            hook.skip_relay = self.sync.services;
        }
        self.sync_send_list();
        self.sync
            .worker
            .track_sync(current, self.session.shared_vault());
    }

    /// A relay sync of the open vault runs now (a lock click does not wait for it).
    pub fn sync_is_running(&self) -> bool {
        matches!(self.sync_current(), Some((_, VaultSync::Relay(relay))) if relay.is_running())
    }

    /// Grows each time the sync schedule starts again. For tests.
    #[doc(hidden)]
    pub fn sync_generation(&self) -> u64 {
        self.sync.worker.generation()
    }

    /// A lock click whose push runs now: the vault is out of the shared slot.
    pub fn lock_is_pushing(&self) -> bool {
        self.sync.locking.as_ref().is_some_and(Locking::is_alive)
    }

    /// The epoch of the unlocked vault, also while a lock click pushes the last change.
    /// The account session and the feed keep the signers for that push.
    pub(crate) fn sync_epoch(&self) -> Option<[u8; 32]> {
        self.session.epoch().or_else(|| {
            let locking = self.sync.locking.as_ref().filter(|l| l.is_alive())?;
            Some(locking.epoch)
        })
    }

    /// Step 1 of a lock click, under the Host lock ([`LockPush`]). `None` when the open
    /// vault does not sync with a relay, the host has no services (egui pushes in its
    /// step before the lock), or another lock click pushes already: then lock at once.
    pub fn begin_lock_push(&mut self) -> Option<LockPush> {
        if !self.sync.services || self.sync.locking.is_some() {
            return None;
        }
        let epoch = self.session.epoch()?;
        let path = self.session.location()?.to_path_buf();
        let Some((id, VaultSync::Relay(relay))) = self.sync_current() else {
            return None;
        };
        if self.transfer_is_held(&id) {
            // The deletion of a moved credential waits for its copy to sync.
            return None;
        }
        // The node records the end of its sessions while the vault is still open.
        self.stop_node();
        self.session.owner_window.invalidate();
        // A value shown in the window goes now, not after the push.
        self.session
            .expire_reveals_at(Instant::now() + Duration::from_secs(24 * 60 * 60));
        // The worker follows the slot of the push from the same step, so it never takes
        // the empty shared slot for a lock and ends the relay session of the push.
        let vault = self.sync.worker.move_vault(&self.session.shared_vault())?;
        self.sync.lock_pushes += 1;
        let ticket = self.sync.lock_pushes;
        let alive = Arc::new(());
        self.sync.locking = Some(Locking {
            ticket,
            epoch,
            path,
            vault: Arc::clone(&vault),
            relay: relay.clone(),
            alive: Arc::downgrade(&alive),
        });
        (self.waker)(super::Topic::Session);
        Some(LockPush {
            ticket,
            id,
            epoch,
            relay,
            backoff: self.sync.worker.relay_backoff_flag(),
            vault,
            _alive: alive,
        })
    }

    /// Step 3 of a lock click, under the Host lock: note the result and lock the vault.
    /// When a lock, a quit or another vault came during the push, that change locked the
    /// vault of the push already and nothing is left to do.
    pub fn finish_lock_push(
        &mut self,
        push: LockPush,
        result: Option<Result<SyncOutcome, SyncError>>,
    ) -> crate::owner::model::ModelResult<()> {
        let current = self
            .sync
            .locking
            .as_ref()
            .is_some_and(|locking| locking.ticket == push.ticket);
        if !current {
            return Ok(());
        }
        // A turn-off with deletion can commit during the push (after the copy is
        // deleted, even after a lock): its vault then has no relay sync, and the result
        // of the push is not noted for it.
        let still_syncs = self
            .registry()
            .get(&push.id)
            .is_some_and(|entry| entry.sync_relay().is_some());
        if let Some(result) = result.filter(|_| still_syncs) {
            self.sync
                .hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .note(push.id.clone(), result);
        }
        self.lock_ending_runs(crate::owner::owner_store::ENDED_BY_LOCK)
    }

    /// End the push of a lock click before any lock, quit or switch, under the Host lock
    /// and without a network call: take the vault from the push, end its waits with
    /// `reason`, lock it, and put it back locked when the session still has its file. The
    /// relay session of the push closes for every kind of key, so its calls end at once,
    /// and the worker follows the shared slot again. The result of the push does not
    /// apply.
    pub(crate) fn end_lock_push(&mut self, reason: &str) {
        let Some(locking) = self.sync.locking.take() else {
            return;
        };
        let taken = locking
            .vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut vault) = taken {
            let _ = vault.end_waits(reason);
            let _ = vault.lock();
            let shared = self.session.shared_vault();
            let mut slot = shared.lock().unwrap_or_else(PoisonError::into_inner);
            if slot.is_none() && self.session.location() == Some(locking.path.as_path()) {
                *slot = Some(vault);
            }
        }
        locking.relay.forget();
        self.sync.worker.follow_vault(self.session.shared_vault());
        (self.waker)(super::Topic::Session);
    }

    /// A push dropped without step 3 (a panic in step 2) left its vault locked in its
    /// own slot. Lock as step 3 would, so the vault is back in the shared slot.
    pub(crate) fn settle_lock_push(&mut self) {
        if self
            .sync
            .locking
            .as_ref()
            .is_some_and(|locking| !locking.is_alive())
        {
            let _ = self.lock_ending_runs(crate::owner::owner_store::ENDED_BY_LOCK);
        }
    }
}

pub mod controls;
pub mod notices;
pub mod open;
pub mod refused;

use super::connect_account::AccountSyncError;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncOptions {
    pub places: Vec<SyncPlace>,
    pub current: Option<String>,
    pub can_change: bool,
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncPlace {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub available: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncFlow {
    pub attempt: u64,
    pub vault: String,
    pub kind: String,
    pub step: String,
    pub text: Option<String>,
    pub error: Option<AccountSyncError>,
    pub last_device: Option<bool>,
    pub waiting_change: Option<bool>,
    pub can_delete: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncChoice {
    pub kind: String,
    pub device: Option<String>,
    pub at: Option<u64>,
    pub token: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncConflicts {
    pub copies: Vec<SyncConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncConflict {
    pub id: u64,
    pub name: String,
    pub original: Option<SyncConflictOriginal>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncConflictOriginal {
    pub id: u64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OpenVaultStatus {
    pub attempt: u64,
    pub step: String,
    pub places: Vec<OpenVaultPlace>,
    pub account: String,
    pub text: Option<String>,
    pub error: Option<AccountSyncError>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OpenVaultPlace {
    pub id: String,
    pub name: String,
    pub place: String,
    pub at: Option<u64>,
    pub state: String,
}
