//! Relay sync of the selected vault (contract section 5.5) and removing a vault from
//! this iPhone (section 5.6). The engine is the Mac's (`apassy::sync::RelaySync`): the
//! same merge, the same signed heads, the same checks of the chain. Its layout takes the
//! transport of the core (`Transport::config`, section 5.15), so a vault on a node with a
//! Connect route syncs through the dial when the tailnet is not there.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use apassy::sync::{KeySource, RelayRefusal, RelaySync, SyncError, SyncOutcome};
use apassy::vault::{Vault, VaultErrorKind};

use super::config::{PhoneList, VaultEntry, Written};
use super::errors::{CoreError, CoreResult};
use super::local_vault::{Marker, MarkerKind, Recovery, recover_unfinished};
use super::wire::{Secret, ok, params};
use super::{Core, guard, now};

/// What the last sync of this process did.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    pub(super) version: u64,
    pub(super) state: Option<&'static str>,
    pub(super) message: Option<String>,
    pub(super) last_sync_at: Option<u64>,
    pub(super) pushed: bool,
    pub(super) merged: Option<Merged>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Merged {
    pub(super) inserted: usize,
    pub(super) updated: usize,
    pub(super) deleted: usize,
    pub(super) conflicts: usize,
}

#[derive(Debug, Serialize)]
pub struct Status {
    enabled: bool,
    state: &'static str,
    message: String,
    version: u64,
    last_sync_at: Option<u64>,
    pushed: bool,
    merged: Option<Merged>,
}

#[derive(Serialize)]
pub struct StatusAnswer {
    pub status: Status,
}

#[derive(Serialize)]
pub struct VaultAnswer<'a> {
    pub vault: &'a VaultEntry,
}

#[derive(Serialize)]
struct Device {
    id: u64,
    name: String,
    this: bool,
    last_seen_at: Option<u64>,
}

#[derive(Serialize)]
struct Devices {
    devices: Vec<Device>,
}

#[derive(Serialize)]
struct Taken {
    status: Status,
    rekeyed: bool,
}

#[derive(Serialize)]
struct Waited {
    changed: bool,
}

#[derive(Serialize)]
struct Removed {
    left_relay: bool,
    /// A file of the vault could not go yet: the next start of the app removes it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    files_left: bool,
}

/// The state code of a sync error, for the status.
fn state_of(error: &CoreError) -> &'static str {
    match error.code {
        "relay_unreachable" | "rate_limited" => "offline",
        "needs_passphrase" => "needs_passphrase",
        "removed" => "removed",
        "damaged" => "damaged",
        "stale_copy" => "stale_copy",
        "forked_copy" => "forked_copy",
        // A vault store of Apassy Connect waits for another device of the account: a
        // plain state of the sync, not an error.
        "waits_for_device" => "waits_for_device",
        "busy" => "busy",
        _ => "error",
    }
}

impl Core {
    fn relay(&self) -> Option<RelaySync> {
        guard(&self.relay).clone()
    }

    /// The canonical path of the selected vault, to tell that the vault in the slot is
    /// still the one of this sync.
    fn selected_path(&self) -> CoreResult<PathBuf> {
        let entry = self.selected()?;
        fs::canonicalize(self.paths.vault_file(&entry.id)).map_err(|_| CoreError::io())
    }

    pub(super) fn status(&self) -> Status {
        let selected = guard(&self.list).selected_entry().cloned();
        if selected.as_ref().is_some_and(VaultEntry::is_icloud) {
            let memory = guard(&self.status).clone();
            return Status {
                enabled: true,
                state: memory.state.unwrap_or("never"),
                message: memory.message.unwrap_or_else(|| {
                    "Apassy syncs this vault through iCloud Drive when it is unlocked.".to_owned()
                }),
                version: memory.version,
                last_sync_at: memory.last_sync_at,
                pushed: memory.pushed,
                merged: memory.merged,
            };
        }
        let Some(relay) = self.relay() else {
            return Status {
                enabled: false,
                state: "off",
                message: if selected.is_some() {
                    "This vault is only on this iPhone.".to_owned()
                } else {
                    String::new()
                },
                version: 0,
                last_sync_at: None,
                pushed: false,
                merged: None,
            };
        };
        let stored = relay.state().ok().flatten();
        let memory = guard(&self.status).clone();
        let mut state = memory.state.unwrap_or("never");
        if relay.is_removed() {
            state = "removed";
        }
        let message = memory.message.clone().unwrap_or_else(|| match state {
            "never" => "Apassy syncs this vault when it is unlocked.".to_owned(),
            "removed" => {
                "A Mac removed this iPhone from the vault. The vault on this iPhone stays as it is."
                    .to_owned()
            }
            _ => String::new(),
        });
        Status {
            enabled: true,
            state,
            message,
            version: stored
                .as_ref()
                .map_or(0, |stored| stored.last_remote_version),
            last_sync_at: memory
                .last_sync_at
                .or(stored.and_then(|stored| stored.last_sync_at)),
            pushed: memory.pushed,
            merged: memory.merged,
        }
    }

    /// Keep what a sync did, for the status. A locked vault is an error of the call.
    fn record(&self, result: Result<SyncOutcome, SyncError>) -> CoreResult<StatusAnswer> {
        match result {
            Ok(outcome) => {
                let mut memory = guard(&self.status);
                memory.state = Some("ok");
                memory.last_sync_at = Some(now());
                memory.pushed = outcome.pushed;
                if let Some(merge) = outcome.merge.filter(|merge| merge.changed_local()) {
                    memory.merged = Some(Merged {
                        inserted: merge.inserted,
                        updated: merge.updated,
                        deleted: merge.deleted,
                        conflicts: merge.conflicts.len(),
                    });
                }
                memory.message = Some(if outcome.pushed {
                    "Saved to the relay.".to_owned()
                } else {
                    "Up to date.".to_owned()
                });
            }
            Err(SyncError::Vault(VaultErrorKind::Locked)) => return Err(CoreError::locked()),
            Err(error) => {
                let error = CoreError::from(error);
                let mut memory = guard(&self.status);
                memory.state = Some(state_of(&error));
                memory.message = Some(error.message);
            }
        }
        Ok(StatusAnswer {
            status: self.status(),
        })
    }

    pub(super) fn sync_call(&self, op: &str, request: &str) -> CoreResult<String> {
        if self.selected().is_ok_and(|entry| entry.is_icloud()) {
            return Err(CoreError::new(
                "coordination_required",
                "Use the iCloud Drive connection to sync this vault.",
            ));
        }
        let Some(relay) = self.relay() else {
            return match op {
                "sync" | "use_relay_copy" => Ok(ok(&StatusAnswer {
                    status: self.status(),
                })),
                "sync_wait" => Ok(ok(&Waited { changed: false })),
                "devices" => Ok(ok(&Devices {
                    devices: Vec::new(),
                })),
                _ => Err(CoreError::invalid("This vault does not sync.")),
            };
        };
        let path = self.selected_path()?;
        let accept = |vault: &Vault| vault.path() == path;
        match op {
            "sync" => Ok(ok(&self.record(relay.sync_shared(&self.vault, accept))?)),
            "use_relay_copy" => Ok(ok(
                &self.record(relay.use_relay_copy_shared(&self.vault, accept))?
            )),
            "take_new_passphrase" => {
                #[derive(Deserialize)]
                struct Take {
                    passphrase: Secret,
                }
                let Take { passphrase } = params(request)?;
                // Without an anchor the typed passphrase only opens the copy for the merge,
                // and the vault keeps its own (ADR 0022, "Use the relay copy").
                let rekeyed = !relay.keeps_passphrase();
                let inner =
                    relay.take_new_passphrase_shared(&self.vault, accept, passphrase.expose())?;
                if rekeyed {
                    // The vault opens with the new passphrase now.
                    let mut kept = guard(&self.kept);
                    if kept.is_some() {
                        *kept = Some(passphrase.into_inner());
                    }
                }
                let StatusAnswer { status } = self.record(inner)?;
                Ok(ok(&Taken { status, rekeyed }))
            }
            "sync_wait" => {
                #[derive(Deserialize)]
                struct Wait {
                    timeout: u64,
                }
                let Wait { timeout } = params(request)?;
                let timeout = Duration::from_secs(timeout.clamp(1, 25));
                match relay.wait_for_change(timeout) {
                    Ok(changed) => Ok(ok(&Waited { changed })),
                    Err(error) => Err(error.into()),
                }
            }
            "devices" => {
                // The key comes from the vault into memory without a network call; the
                // call itself runs without the vault mutex.
                self.with_vault(|vault| Ok(relay.relay_transport(vault).map(|_| ())?))?;
                let devices = relay.devices(KeySource::Memory)?;
                let this = self.selected()?.device_id;
                Ok(ok(&Devices {
                    devices: devices
                        .into_iter()
                        .map(|device| Device {
                            this: device.current || Some(device.id) == this,
                            id: device.id,
                            name: device.name,
                            last_seen_at: device.last_seen_at,
                        })
                        .collect(),
                }))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    /// Remove a vault from this iPhone (contract section 5.6).
    pub(super) fn remove_vault(&self, id: &str, force: bool) -> CoreResult<String> {
        let entry = guard(&self.list)
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::new("no_vault", "This vault is not on this iPhone."))?;
        let selected = guard(&self.list).selected.as_deref() == Some(id);
        // What an earlier try left behind must not stand in the way of this one.
        recover_unfinished(&self.paths, Recovery::Running);
        // First the durable note of the removal: without it nothing changes, also not on the
        // relay. A restart finishes the removal, or drops the note while the vault is whole.
        let removal = Marker::new(
            &self.paths,
            MarkerKind::Remove,
            id,
            &self.paths.vault_file(id),
        )?;
        if let Err(error) = self.step("removal-marked") {
            removal.end();
            return Err(error);
        }
        let mut left_relay = entry.relay_url.is_none();
        if let (Some(device), true) = (entry.device_id, entry.relay_url.is_some()) {
            enum Leave {
                Left,
                /// `409`: the relay keeps the last device of a team, and the copy stays.
                Last,
                Failed(CoreError),
            }
            let relay = if selected { self.relay() } else { None };
            let leave = match relay {
                // The key comes into memory under the vault mutex; the call runs
                // without it.
                Some(relay) => {
                    match self.with_vault(|vault| Ok(relay.relay_transport(vault).map(|_| ())?)) {
                        Ok(()) => match relay.remove_device(KeySource::Memory, device) {
                            // Another device removed this one already.
                            Ok(()) | Err(SyncError::RemovedFromRelay) => Leave::Left,
                            Err(SyncError::Relay(RelayRefusal::Conflict)) => Leave::Last,
                            Err(error) => Leave::Failed(error.into()),
                        },
                        Err(error) => Leave::Failed(error),
                    }
                }
                None => Leave::Failed(CoreError::locked()),
            };
            match leave {
                Leave::Left => left_relay = true,
                Leave::Last => {}
                Leave::Failed(_) if force => {}
                Leave::Failed(error) => {
                    removal.end();
                    return Err(error);
                }
            }
        }
        // The questions team of the vault drops the push token of this iPhone (and a
        // notifications-only team this device) while its relay key is in memory. The
        // relay sync team that this device left needs nothing more.
        let left_team = entry
            .team_id
            .as_deref()
            .filter(|_| entry.relay_url.is_some() && left_relay);
        let leftover = self.questions_leave(id, left_team);
        if selected {
            self.close(super::Closing::Lock);
        } else {
            // A removal drops the questions of every vault, as a lock does (section 5.10).
            let ended = {
                let _opening = guard(&self.opening);
                let _slot = guard(&self.vault);
                self.questions_drop_all()
            };
            ended.finish();
        }
        // What failed is tried again at the next read, until a lock or a suspend.
        self.questions_park(leftover);
        // No `questions_unlock` has the file open while it goes (lock order: the opening,
        // then the list, then the questions).
        let opening = guard(&self.opening);
        let written = {
            // Lock order: the vault, the open vaults beside it, then the list. The slot keeps a
            // selection from writing the list in between.
            let _slot = guard(&self.vault);
            let mut next = self.list_for_file();
            next.remove(id);
            let written = match self.commit_list(&next) {
                Ok(written) => written,
                // The list still names the vault, and its files are all there.
                Err(error) => {
                    removal.end();
                    return Err(error);
                }
            };
            if written == Written::Unsure
                && !PhoneList::load(&self.paths.data_dir).is_ok_and(|list| list.get(id).is_none())
            {
                // The note stays: the next start reads the list and finishes, or keeps all.
                return Err(CoreError::io());
            }
            guard(&self.list).remove(id);
            written
        };
        // The vault is out of the list from here on: what cannot go now goes at the next start.
        let files_left = self.step("unlisted").is_err()
            || !removal.delete_vault(&self.paths)
            || self.step("deleted").is_err();
        // While a power loss can bring the earlier list back, the note stays: the next start
        // takes the entry without a file out of it.
        let is_durable =
            written == Written::Durable || super::config::sync_dir(&self.paths.data_dir).is_ok();
        if !files_left && is_durable {
            removal.end();
        }
        // A `questions_unlock` that read the vault before the files went: its context goes
        // too (it checks the list after this).
        self.questions_forget(id);
        drop(opening);
        if selected {
            self.select_relay()?;
        }
        Ok(ok(&Removed {
            left_relay,
            files_left,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vault store of Apassy Connect that waits for another device of the account to
    /// sync has its own state, so the app shows it as a plain line and not as an error.
    #[test]
    fn a_sync_that_waits_for_a_device_of_the_account_has_its_own_state() {
        let error = CoreError::from(SyncError::WaitsForAccountDevice);
        assert_eq!(error.code, "waits_for_device");
        assert_eq!(state_of(&error), "waits_for_device");
        assert_eq!(
            error.message,
            "Waiting for another device of this account to sync. Nothing was changed."
        );
        // The other states stay as they were.
        assert_eq!(state_of(&CoreError::from(SyncError::Damaged)), "damaged");
        assert_eq!(
            state_of(&CoreError::from(SyncError::RelayUnreachable)),
            "offline"
        );
    }
}
