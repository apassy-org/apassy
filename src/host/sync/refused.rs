//! Owner choices for a copy that the normal sync round does not take.

use std::sync::{Arc, Mutex};

use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::host::devices::{Error, Result, sync_words};
use crate::host::sync_worker::UiStatus;
use crate::host::{Host, owner_prompt::OwnerPrompt};
use crate::sync::{
    DEFAULT_RELAY_URL, DepartedHead, MoveRecord, MoveStep, RelayConfig, RelaySync, Remote,
    StoreDeleted, SyncError, SyncTransport, VaultSync,
};
use crate::vault::{SyncScope, VaultErrorKind};

use super::SyncChoice;
use super::controls::{self, ActionCancel, Stage, Target, changed, clean_label};

#[derive(Clone, PartialEq, Eq)]
enum Copy {
    Departed { team: String, head: DepartedHead },
    Refused { team: String, head: DepartedHead },
    Damaged { hash: String, version: u64 },
    Deleted(StoreDeleted),
    Move(MoveRecord),
}

/// A choice stays bound to its original target even if Swift keeps an old sheet.
#[derive(Clone)]
pub struct Choice {
    copy: Copy,
    device: Option<String>,
    token: String,
}

impl Choice {
    pub fn same_copy(&self, other: &Self) -> bool {
        self.copy == other.copy && self.device == other.device
    }

    pub fn matches_token(&self, token: &str) -> bool {
        self.token == token
    }

    fn options(&self) -> &'static [&'static str] {
        match &self.copy {
            Copy::Departed { .. } | Copy::Refused { .. } => &["merge"],
            Copy::Damaged { .. } => &["replace"],
            Copy::Deleted(_) => &["again"],
            Copy::Move(record) if record.step == MoveStep::Pushed => &["finish", "undo"],
            Copy::Move(_) => &["finish"],
        }
    }

    pub fn snapshot(&self) -> SyncChoice {
        let (kind, at) = match &self.copy {
            Copy::Departed { head, .. } => ("departed", Some(head.time)),
            Copy::Refused { head, .. } => ("refused", Some(head.time)),
            Copy::Damaged { .. } => ("damaged", None),
            Copy::Deleted(_) => ("deleted", None),
            Copy::Move(_) => ("move", None),
        };
        SyncChoice {
            kind: kind.to_owned(),
            device: self.device.clone(),
            at,
            token: self.token.clone(),
            options: self
                .options()
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }

    fn action(&self, option: &str) -> Option<OwnerAction> {
        match &self.copy {
            Copy::Departed { team, head } => Some(OwnerAction::TakeDepartedCopy {
                team_id: team.clone(),
                version: head.version,
                head: head.head_hash.clone(),
                replace: false,
            }),
            Copy::Refused { team, head } => Some(OwnerAction::UseRelayCopy {
                team_id: team.clone(),
                version: head.version,
                head: head.head_hash.clone(),
            }),
            Copy::Move(record) if option == "undo" => Some(OwnerAction::DeleteVaultStore {
                team_id: record.team_id.clone(),
            }),
            _ => None,
        }
    }
}

fn old_relay(target: &Target) -> RelaySync {
    target
        .sync
        .as_ref()
        .and_then(VaultSync::as_relay)
        .cloned()
        .unwrap_or_else(|| {
            RelaySync::new(RelayConfig::in_data_dir(
                &target.data,
                &target.entry.path,
                DEFAULT_RELAY_URL,
                &target.entry.id,
            ))
        })
}

/// The last checked damaged copy: a copy is downloaded and checked once for each
/// head, not at every refresh of the choice.
#[derive(Default)]
pub struct CopyCache(Option<(String, u64, String, bool)>);

/// The vaults of the list with a move to Apassy Connect that did not finish. The list
/// is read under the Host lock; the move records are read after it ends.
pub fn pending_moves(host: &Mutex<Host>) -> Result<std::collections::BTreeSet<String>> {
    let vaults: Vec<_> = {
        let host = controls::lock_host(host)?;
        host.registry()
            .entries()
            .iter()
            .map(|entry| {
                let relay = host
                    .vault_sync_of(&entry.id)
                    .as_ref()
                    .and_then(VaultSync::as_relay)
                    .cloned();
                (
                    entry.id.clone(),
                    entry.path.clone(),
                    relay,
                    host.vault_list.data_dir.clone(),
                )
            })
            .collect()
    };
    Ok(vaults
        .into_iter()
        .filter(|(id, path, relay, data)| {
            relay
                .clone()
                .unwrap_or_else(|| {
                    RelaySync::new(RelayConfig::in_data_dir(data, path, DEFAULT_RELAY_URL, id))
                })
                .pending_move()
                .is_some()
        })
        .map(|(id, ..)| id)
        .collect())
}

/// Read data for the choice on the sync desk worker. The read op uses its cache.
pub fn discover(target: &Target, cache: &mut CopyCache) -> Result<Option<Choice>> {
    let copy = describe(target, Some(cache))?;
    let Some(copy) = copy else { return Ok(None) };
    let device = match &copy {
        Copy::Departed { head, .. } | Copy::Refused { head, .. } => target
            .account
            .with_account(|account| {
                Ok(account.verified_list().and_then(|list| {
                    list.removed
                        .iter()
                        .zip(&list.removed_names)
                        .find(|(key, _)| key.as_slice() == head.key)
                        .map(|(_, name)| clean_label(name))
                }))
            })
            .ok()
            .flatten()
            .filter(|name| !name.is_empty()),
        _ => None,
    };
    let mut random = [0; 24];
    getrandom::fill(&mut random)
        .map_err(|_| Error::new("internal", "Apassy could not prepare the choice."))?;
    Ok(Some(Choice {
        copy,
        device,
        token: crate::vault::to_hex(&random),
    }))
}

fn describe(target: &Target, cache: Option<&mut CopyCache>) -> Result<Option<Copy>> {
    if let Some(record) = old_relay(target).pending_move() {
        return Ok(Some(Copy::Move(record)));
    }
    let Some(sync) = target.sync.as_ref() else {
        return Ok(None);
    };
    if let Some(relay) = sync.as_relay() {
        if let Some(deleted) = relay.store_deleted() {
            return Ok(Some(Copy::Deleted(deleted)));
        }
        if let (Some(link), Some(UiStatus::Problem(text))) =
            (target.entry.sync_relay(), &target.status)
        {
            let team = link.team_id.clone();
            return Ok(match sync_words::problem(text) {
                Some(SyncError::WaitsForAccountDevice) => relay
                    .waiting_head()
                    .map(|head| Copy::Departed { team, head }),
                Some(SyncError::StaleCopy | SyncError::ForkedCopy | SyncError::UnknownSigner) => {
                    relay.served_head().map(|head| Copy::Refused { team, head })
                }
                _ => None,
            });
        }
    }
    if matches!(target.status, Some(UiStatus::Damaged)) {
        return damaged_copy(target, sync, cache);
    }
    Ok(None)
}

/// Read a candidate without invoking a sync, which could push or merge when the
/// copy becomes readable. Keep the download in a private local directory.
fn damaged_copy(
    target: &Target,
    sync: &VaultSync,
    mut cache: Option<&mut CopyCache>,
) -> Result<Option<Copy>> {
    let cached = |version: u64, hash: &str, cache: &Option<&mut CopyCache>| {
        cache.as_ref().and_then(|cache| {
            cache
                .0
                .as_ref()
                .filter(|(id, v, h, _)| id == target.id() && *v == version && h == hash)
                .map(|(_, _, _, damaged)| {
                    damaged.then(|| Copy::Damaged {
                        version,
                        hash: hash.to_owned(),
                    })
                })
        })
    };
    let temp = tempfile::tempdir_in(&target.data).map_err(|_| SyncError::Io)?;
    let path = temp.path().join("copy");
    let (version, hash) = match sync {
        VaultSync::Folder(folder) => {
            let state = folder.state()?.ok_or(SyncError::NotEnabled)?;
            let transport = folder.transport(&state.file_name);
            let Remote::Head(head) = transport.head()? else {
                return Ok(None);
            };
            let expected = crate::vault::to_hex(&head.sha256);
            if let Some(copy) = cached(0, &expected, &cache) {
                return Ok(copy);
            }
            let (_, hash) = transport.fetch(&head, &path)?;
            if hash != crate::vault::to_hex(&head.sha256) {
                return Err(changed());
            }
            (0, hash)
        }
        VaultSync::Relay(relay) => {
            let transport =
                target.with_vault(|vault| relay.relay_transport(vault).map_err(Into::into))?;
            let Remote::Head(head) = transport.head()? else {
                return Ok(None);
            };
            let hash = head.signed.as_ref().ok_or(SyncError::Damaged)?.hash();
            if let Some(copy) = cached(head.version, &hash, &cache) {
                return Ok(copy);
            }
            match transport.fetch(&head, &path) {
                Ok(_) => {}
                Err(SyncError::Damaged) => {
                    if let Some(cache) = cache.as_mut() {
                        cache.0 = Some((target.id().to_owned(), head.version, hash.clone(), true));
                    }
                    return Ok(Some(Copy::Damaged {
                        version: head.version,
                        hash,
                    }));
                }
                Err(error) => return Err(error.into()),
            }
            (head.version, hash)
        }
    };
    // The check reads the copy through the vault's own connection and key, so it needs
    // the vault slot; it runs once for each head.
    let damaged = target.with_vault(|vault| {
        Ok(vault
            .check_sync_copy(&path, &SyncScope::vault())
            .is_err_and(|error| error.kind() == VaultErrorKind::Damaged))
    })?;
    if let Some(cache) = cache {
        cache.0 = Some((target.id().to_owned(), version, hash.clone(), damaged));
    }
    Ok(damaged.then_some(Copy::Damaged { version, hash }))
}

pub fn resolve(
    host: &Mutex<Host>,
    target: &Target,
    choice: &Choice,
    option: &str,
    cancel: &ActionCancel,
    authorize: impl FnOnce(&OwnerAction) -> Result<OwnerProof>,
) -> Result<()> {
    if !choice.options().contains(&option) {
        return Err(Error::new(
            "invalid_input",
            "This choice is not available for the copy.",
        ));
    }
    target.require(host, cancel)?;
    let proof = choice
        .action(option)
        .map(|action| {
            let proof = authorize(&action)?;
            Ok::<_, Error>((action, proof))
        })
        .transpose()?;
    let _op = target.op_lock(cancel)?;
    let current = Target::read(&*controls::lock_host(host)?, &target.entry.id)?;
    if !target.same_session(&current) {
        return Err(changed());
    }
    // A verified live signer can supersede an approved departed head. The
    // transport checks the new head as it would during a normal sync.
    if !matches!(choice.copy, Copy::Departed { .. })
        && describe(&current, None)? != Some(choice.copy.clone())
    {
        return Err(changed());
    }
    target.require(host, cancel)?;
    if let Some((action, proof)) = &proof {
        target.with_vault(|vault| proof.check(action, &vault.epoch()).map_err(|_| changed()))?;
    }
    if !matches!(
        choice.copy,
        Copy::Deleted(_)
            | Copy::Move(MoveRecord {
                step: MoveStep::OldDeleted,
                ..
            })
    ) {
        cancel.enter_final_step()?;
    }
    match &choice.copy {
        Copy::Departed { head, .. } | Copy::Refused { head, .. } => {
            let relay = target.require_sync()?.as_relay().ok_or_else(changed)?;
            let accept =
                |vault: &crate::vault::Vault| target.accept(vault) && !cancel.is_cancelled();
            let result = if matches!(choice.copy, Copy::Departed { .. }) {
                let transport =
                    target.with_vault(|vault| relay.relay_transport(vault).map_err(Into::into))?;
                match transport.with_departed(head.clone()).head() {
                    Ok(Remote::Head(current))
                        if current.signed.as_ref().is_some_and(|signed| {
                            current.version == head.version && signed.hash() == head.head_hash
                        }) =>
                    {
                        relay.use_departed_copy_shared(&target.slot, accept, head)
                    }
                    Ok(Remote::Head(_)) => relay.sync_shared(&target.slot, accept),
                    Ok(_) => return Err(changed()),
                    Err(error) => Err(error),
                }
            } else {
                relay.use_relay_copy_approved(&target.slot, accept, head)
            };
            // A changed head is refused by the engine before a merge or push.
            if matches!(
                result,
                Err(SyncError::StaleCopy
                    | SyncError::WaitsForAccountDevice
                    | SyncError::ForkedCopy
                    | SyncError::PreconditionFailed)
            ) {
                return Err(changed());
            }
            target.sync_result(host, result)
        }
        Copy::Damaged { .. } => {
            let sync = target.require_sync()?;
            let result = match sync {
                VaultSync::Folder(folder) => folder
                    .replace_synced_file_shared(&target.slot, |vault| {
                        target.accept(vault) && !cancel.is_cancelled()
                    }),
                VaultSync::Relay(relay) => relay.replace_relay_copy_shared(&target.slot, |vault| {
                    target.accept(vault) && !cancel.is_cancelled()
                }),
            };
            target.sync_result(host, result)
        }
        Copy::Deleted(_) => {
            target.require_not_shared(host)?;
            controls::enable_connect(host, target, cancel, None)
        }
        Copy::Move(record) => {
            target.require_not_shared(host)?;
            let old = old_relay(target);
            if let Some((action, proof)) = proof {
                target
                    .account
                    .with_account(|account| {
                        Ok((|| {
                            if cancel.is_cancelled()
                                || account.client().origin() != record.connect_url
                                || old.pending_move().as_ref() != Some(record)
                            {
                                return Err(changed());
                            }
                            target.with_vault(|vault| {
                                proof.check(&action, &vault.epoch()).map_err(|_| changed())
                            })?;
                            old.undo_move(account, proof, &target.epoch)
                                .map_err(controls::store_error)
                        })())
                    })
                    .map_err(controls::connect_error)??;
                return Ok(());
            }
            finish_move(host, target, cancel, &old, record)
        }
    }
}

fn finish_move(
    host: &Mutex<Host>,
    target: &Target,
    cancel: &ActionCancel,
    old: &RelaySync,
    record: &MoveRecord,
) -> Result<()> {
    if record.step == MoveStep::OldDeleted {
        controls::enable_connect(
            host,
            target,
            cancel,
            Some((&record.connect_url, &record.team_id)),
        )?;
        let _ = std::fs::remove_file(old.move_record_path());
        return Ok(());
    }

    let mut stage = Stage::new(target)?;
    let connect = stage.relay(target, &record.connect_url);
    let mut link = target
        .account
        .with_account(|account| {
            Ok((|| {
                if cancel.is_cancelled()
                    || account.client().origin() != record.connect_url
                    || old.pending_move().as_ref() != Some(record)
                {
                    return Err(changed());
                }
                let plan = account.plan().map_err(controls::connect_error)?;
                if !crate::sync::StorePlan::from_view(&plan).entitled() {
                    return Err(controls::connect_error(
                        crate::connect::ConnectError::PlanRequired,
                    ));
                }
                let stores = account.vault_stores().map_err(controls::connect_error)?;
                if !stores.iter().any(|store| {
                    store.team_id == record.team_id
                        && store.vault_id == record.vault_id
                        && !store.shared
                }) {
                    return Err(changed());
                }
                let report = old
                    .move_to_connect_shared(
                        &connect,
                        &target.slot,
                        |vault| target.accept(vault) && !cancel.is_cancelled(),
                        account,
                        &target.entry.name,
                    )
                    .map_err(|failure| controls::store_error(failure.error))?;
                if report.team_id != record.team_id {
                    return Err(changed());
                }
                Ok(report.enable.link)
            })())
        })
        .map_err(controls::connect_error)??;
    connect.forget();
    link.connect = true;
    controls::commit(
        host,
        target,
        cancel,
        Some(crate::vaults::SyncLink::relay(&stage.name, link)),
        Some(&mut stage),
    )
}

pub fn check_owner(
    target: &Target,
    host: &Mutex<Host>,
    prompt: &Arc<OwnerPrompt>,
    attempt: u64,
    action: &OwnerAction,
    cancel: &ActionCancel,
) -> Result<OwnerProof> {
    target.owner_proof(host, prompt, attempt, action, cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 1_764_875_000;

    fn head() -> DepartedHead {
        DepartedHead {
            key: vec![4; 65],
            device_id: 2,
            version: 3,
            head_hash: "synthetic-head".to_owned(),
            time: AT,
        }
    }

    fn choice(kind: &str) -> Choice {
        let team = "synthetic-team".to_owned();
        let copy = match kind {
            "departed" => Copy::Departed { team, head: head() },
            "refused" => Copy::Refused { team, head: head() },
            "damaged" => Copy::Damaged {
                hash: "synthetic-hash".to_owned(),
                version: 3,
            },
            "deleted" => Copy::Deleted(StoreDeleted::Recovered),
            "move" => Copy::Move(MoveRecord {
                step: MoveStep::Pushed,
                vault_id: "synthetic-vault".to_owned(),
                connect_url: "https://connect.invalid".to_owned(),
                team_id: team,
                old_url: "https://relay.invalid".to_owned(),
                old_team_id: "synthetic-old-team".to_owned(),
            }),
            other => panic!("no choice {other}"),
        };
        Choice {
            copy,
            device: None,
            token: "example-token".to_owned(),
        }
    }

    /// Each `sync_choice` fixture has the keys, the JSON types and the options of the
    /// real choice: a departed or refused copy offers only Merge (the engine has no
    /// owner action that replaces it).
    #[test]
    fn the_choice_fixtures_have_the_shape_of_real_choices() {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/contracts/mac-core-v1/fixtures/sync-open.json"
        ))
        .unwrap();
        let mut seen = 0;
        for kind in ["departed", "refused", "damaged", "deleted", "move"] {
            let expected = &fixtures[format!("sync_choice_{kind}")]["response"]["result"];
            let actual = serde_json::to_value(choice(kind).snapshot()).unwrap();
            let keys = |value: &serde_json::Value| {
                let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
                keys.sort();
                keys
            };
            assert_eq!(keys(&actual), keys(expected), "{kind}");
            for (field, value) in expected.as_object().unwrap() {
                assert_eq!(
                    std::mem::discriminant(&actual[field.as_str()]),
                    std::mem::discriminant(value),
                    "{kind}.{field}: Rust sends {}",
                    actual[field.as_str()]
                );
            }
            assert_eq!(actual["kind"], expected["kind"], "{kind}");
            assert_eq!(actual["options"], expected["options"], "{kind}");
            seen += 1;
        }
        assert_eq!(seen, 5);
    }
}
