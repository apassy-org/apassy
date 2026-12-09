//! Sync configuration and the step before a vault locks (ADR 0014 and ADR 0022).
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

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
                        // not ask the relay at all.
                        VaultSync::Relay(relay) => {
                            if backoff.load(Ordering::SeqCst)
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
                    if shared.result_id.as_ref() != Some(&id) {
                        shared.failure = None;
                        shared.outcome = None;
                    }
                    shared.result_id = Some(id);
                    match result {
                        Ok(outcome) => {
                            shared.failure = None;
                            shared.outcome = Some(outcome);
                        }
                        Err(err) => shared.failure = Some(lock_failure(err)),
                    }
                })));
            self.sync.hook_installed = true;
        }
        let current = self.sync_current();
        if let Some((_, VaultSync::Relay(relay))) = &current {
            // The end of a pause of "Turn off".
            relay.resume();
        }
        self.sync
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sync = current.clone();
        self.sync_send_list();
        self.sync
            .worker
            .track_sync(current, self.session.shared_vault());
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
