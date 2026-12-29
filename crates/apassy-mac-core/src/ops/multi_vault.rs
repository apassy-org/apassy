//! Additional unlocked vaults for the combined list of the owner (design R9).
//!
//! The host keeps one active vault. The broker, the owner checks, sync, the node, and every
//! operation that changes or reveals a credential use only that vault (ADR 0013). This domain
//! adds vaults that the owner unlocks for reading: names, folders, and the details without
//! secret values. No agent can reach them, and no operation here returns a secret value.
//!
//! An additional vault belongs to the active vault session in which the owner unlocked it. When
//! that session ends for any reason (the owner, the timer, sleep, the CLI, a switch, a panic, or
//! quit), every additional vault locks. The passphrase opens one file and is then erased.
//!
//! `multi_vault_activate` is the one exception: the owner makes an additional vault the active
//! one, for the actions that need it. The host ends the active session as a lock does, and the
//! earlier vault goes on as an additional one in a new session. There is always exactly one
//! active vault, and nothing changes the active vault without this explicit operation.
//!
//! Item IDs and folder UUIDs can repeat between vaults, for example in a restored copy. Every
//! record here has the ID of its vault in the vault list, and a detail read also names the
//! unlock that its list came from.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use apassy::contracts::CredentialKind;
use apassy::host::Host;
use apassy::owner::model::ModelError;
use apassy::owner::owner_store::{OwnerSession, OwnerSummary, field_label};
use apassy::vault::{Folder, FolderIndex, VaultErrorKind};
use apassy::vaults::VaultEntry;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};

use crate::lock_host;

use super::session::unlock_id;
use super::{Error, Passphrase, Reply, Result, parse};

pub(super) mod transfer;

type Epoch = [u8; 32];

pub(super) const OPS: &[&str] = &[
    "multi_vault_status",
    "multi_vault_unlock",
    "multi_vault_activate",
    "multi_vault_lock",
    "multi_vault_items",
    "multi_vault_item",
];

/// Operations that lock or replace the active vault. The additional vaults lock before them:
/// none stays open after the active vault, and none holds the lock of a file that the
/// operation opens. All other ways to end the active session reach [`State::tick`].
pub(super) const LOCK_ALL_BEFORE: &[&str] =
    &["lock", "vault_open", "open_choose", "open_passphrase"];

/// Operations that write to the active vault, or show one of its secrets, by an ID that another
/// vault can also have. A request can name the unlock that it was made for, see [`State::admit`].
/// Each one is short: an owner check of a credential action runs in a worker, which compares the
/// vault epoch itself. Do not add an operation that waits for the owner or for the network.
const FENCED: &[&str] = &[
    "agent_add",
    "agent_remove",
    "remote_credentials",
    "device_remove",
    "history_act",
    "item_create",
    "item_update",
    "item_archive",
    "item_environment",
    "item_answer_remove",
    "item_always_ask",
    "item_exception_remove",
    "item_confirm_review",
    "item_reveal",
    "item_reveal_field",
    "item_copy",
    "item_code_copy",
    "item_unarchive",
    "item_delete",
    "scoped_access_revoke",
    "folder_create",
    "folder_rename",
    "folder_move",
    "folder_delete",
    "folder_items_change",
    "folder_undo",
    "link_create",
    "link_retry",
    "link_revoke",
    "link_copy",
    "people_share",
    "people_stop",
    "people_accept",
    "people_join",
];

/// Operations that put another vault in the place of the active one.
const SWITCHES: &[&str] = &["multi_vault_activate", "vault_open", "vault_create"];

const FENCE: &str = r#"{"in_vault":""#;

/// Take the fence off a request: `{"in_vault":"<unlock_id>"}{"op":…}`. It comes before the
/// request, so no operation needs a field for it and no secret of the request is copied.
pub(super) fn split_fence(input: &str) -> Result<(Option<&str>, &str)> {
    let Some(rest) = input.strip_prefix(FENCE) else {
        return Ok((None, input));
    };
    let (unlock, request) = rest.split_once("\"}").ok_or_else(Error::invalid_input)?;
    if unlock.is_empty() || !unlock.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::invalid_input());
    }
    Ok((Some(unlock), request))
}

/// Keep it until the operation returns.
#[derive(Default)]
pub(super) struct Admission<'a> {
    _write: Option<RwLockReadGuard<'a, ()>>,
    _switch: Option<RwLockWriteGuard<'a, ()>>,
}

#[derive(Default)]
pub(super) struct State {
    /// Fenced operations share it and a switch of the active vault takes it alone, so none comes
    /// between the check of a fence and its write. Take it before the Host lock, never with it.
    /// `lock` does not take it.
    switch: RwLock<()>,
    stopped: AtomicBool,
    /// One unlock runs at a time.
    unlocking: AtomicBool,
    latest_search: AtomicU64,
    /// Take the Host lock first.
    vaults: Mutex<Vaults>,
}

#[derive(Default)]
struct Vaults {
    /// The active vault session that every open entry belongs to. [`activate`] is the only
    /// change that takes the entries to another one.
    owner: Option<Epoch>,
    /// Changes to refuse an unlock that is still running.
    generation: u64,
    /// By the ID in the vault list.
    open: BTreeMap<String, Additional>,
}

struct Additional {
    path: PathBuf,
    session: OwnerSession,
}

impl Vaults {
    fn lock_all(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.owner = None;
        for mut vault in std::mem::take(&mut self.open).into_values() {
            // A failed close also drops the connection with its key.
            let _ = vault.session.lock();
        }
    }

    /// Lock the vaults of an earlier active session, and those that left the vault list.
    /// Returns the epoch of the active session, `None` when it is locked.
    fn follow(&mut self, host: &Host) -> Option<Epoch> {
        let active = host.session().epoch();
        if self.owner.is_some() && self.owner != active {
            self.lock_all();
        }
        self.open.retain(|id, vault| {
            host.registry()
                .get(id)
                .is_some_and(|entry| entry.path == vault.path)
        });
        active
    }
}

impl State {
    pub(super) fn new(_context: &super::Context<'_>) -> Self {
        Self::default()
    }

    pub(super) fn tick(&self, host: &Host) {
        self.guard().follow(host);
    }

    /// Refuse new unlocks and the result of a running one. No I/O.
    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    pub(super) fn shutdown(&self) {
        self.stop();
        self.lock_all();
    }

    pub(super) fn lock_all(&self) {
        self.guard().lock_all();
    }

    /// Let an operation start. `unlock` is the unlock of the active vault that the request was
    /// made for. A request can wait in a queue, or for the Host, while the active vault changes:
    /// the same ID and revision can then name another record, so the request is refused.
    pub(super) fn admit(
        &self,
        host: &Mutex<Host>,
        op: &str,
        unlock: Option<&str>,
    ) -> Result<Admission<'_>> {
        if SWITCHES.contains(&op) {
            return Ok(Admission {
                _switch: Some(self.switch.write().unwrap_or_else(PoisonError::into_inner)),
                ..Admission::default()
            });
        }
        let Some(unlock) = unlock.filter(|_| FENCED.contains(&op)) else {
            return Ok(Admission::default());
        };
        let write = self.switch.read().unwrap_or_else(PoisonError::into_inner);
        let host = lock_host(host)?;
        // Refuse here also when the vault is locked: another one could unlock before the write.
        let epoch = host.session().epoch().ok_or_else(|| not_unlocked(&host))?;
        if unlock_id(epoch) != unlock {
            return Err(Error::new(
                "changed",
                "The active vault changed. Nothing was done. Open the credential again.",
            ));
        }
        Ok(Admission {
            _write: Some(write),
            ..Admission::default()
        })
    }

    fn guard(&self) -> MutexGuard<'_, Vaults> {
        self.vaults.lock().unwrap_or_else(|poisoned| {
            // A panic may have interrupted an operation on an unlocked vault.
            let mut vaults = PoisonError::into_inner(poisoned);
            vaults.lock_all();
            self.vaults.clear_poison();
            vaults
        })
    }

    fn claim(&self) -> Result<Claim<'_>> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        if self.unlocking.swap(true, Ordering::AcqRel) {
            return Err(Error::new("busy", "Another vault is unlocking."));
        }
        Ok(Claim(&self.unlocking))
    }

    fn check_search(&self, generation: Option<u64>) -> Result<()> {
        if generation.is_some_and(|asked| self.latest_search.load(Ordering::Relaxed) != asked) {
            return Err(Error::new(
                "cancelled",
                "A newer credential search is active.",
            ));
        }
        Ok(())
    }
}

struct Claim<'a>(&'a AtomicBool);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {
    #[serde(rename = "op")]
    _op: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unlock {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    vault: String,
    passphrase: Passphrase,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activate {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    vault: String,
    /// The unlock that the owner saw in the list. A later one needs a new choice.
    unlock_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    vault: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Items {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    query: String,
    kind: Option<CredentialKind>,
    /// Only this vault. Without it: every unlocked vault.
    vault: Option<String>,
    /// A folder of `vault`, with its subfolders.
    folder: Option<String>,
    search_generation: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    vault: String,
    id: u64,
    unlock_id: String,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let reply = match op {
        "multi_vault_status" => {
            parse::<Empty>(input)?;
            let host = lock_host(host)?;
            let mut vaults = state.guard();
            vaults.follow(&host);
            status(&host, &vaults)
        }
        "multi_vault_unlock" => unlock(state, host, parse(input)?)?,
        "multi_vault_activate" => activate(state, host, &parse(input)?)?,
        "multi_vault_lock" => lock(state, host, &parse::<Lock>(input)?.vault)?,
        "multi_vault_items" => items(state, host, &parse(input)?)?,
        "multi_vault_item" => item(state, host, &parse(input)?)?,
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(reply))
}

/// An unlock that the owner started, bound to the active vault session of that moment.
struct Pending<'a> {
    id: String,
    path: PathBuf,
    active: Epoch,
    generation: u64,
    _claim: Claim<'a>,
}

fn unlock(state: &State, host: &Mutex<Host>, request: Unlock) -> Result<Value> {
    let pending = begin_unlock(state, host, request.vault)?;
    // The key derivation takes time. It runs without the Host lock, so a lock of the active
    // vault does not wait for it.
    let mut session = OwnerSession::new();
    session.open_file(&pending.path).map_err(vault_error)?;
    session.unlock(&request.passphrase.0).map_err(vault_error)?;
    drop(request.passphrase);
    finish_unlock(state, host, pending, session)
}

fn begin_unlock<'a>(state: &'a State, host: &Mutex<Host>, id: String) -> Result<Pending<'a>> {
    let mut host = lock_host(host)?;
    host.refuse_while_locking().map_err(vault_error)?;
    let mut vaults = state.guard();
    let active = vaults.follow(&host).ok_or_else(|| not_unlocked(&host))?;
    let entry = host.registry().get(&id).ok_or_else(not_listed)?;
    if vaults.open.contains_key(&id) || active_id(&host) == Some(id.as_str()) {
        return Err(Error::new("changed", "This vault is already unlocked."));
    }
    refuse_synced_copy(&host, &entry.path)?;
    Ok(Pending {
        path: entry.path.clone(),
        active,
        generation: vaults.generation,
        _claim: state.claim()?,
        id,
    })
}

/// Keep the vault only in the active vault session that started the unlock. In every other
/// case the session drops here, which locks the vault and releases its file.
fn finish_unlock(
    state: &State,
    host: &Mutex<Host>,
    pending: Pending<'_>,
    session: OwnerSession,
) -> Result<Value> {
    let host = lock_host(host)?;
    let mut vaults = state.guard();
    let active = vaults.follow(&host);
    if state.stopped.load(Ordering::Acquire)
        || active != Some(pending.active)
        || vaults.generation != pending.generation
    {
        return Err(cancelled());
    }
    if host
        .registry()
        .get(&pending.id)
        .is_none_or(|entry| entry.path != pending.path)
    {
        return Err(not_listed());
    }
    vaults.owner = active;
    vaults.open.insert(
        pending.id.clone(),
        Additional {
            path: pending.path.clone(),
            session,
        },
    );
    Ok(status(&host, &vaults))
}

/// Make an additional vault the active one without its passphrase. The Host and the vaults stay
/// locked for the whole change, so every lock, tick, and read comes before or after it.
fn activate(state: &State, host: &Mutex<Host>, request: &Activate) -> Result<Value> {
    let mut host = lock_host(host)?;
    let mut vaults = state.guard();
    if state.stopped.load(Ordering::Acquire) {
        return Err(cancelled());
    }
    vaults.follow(&host).ok_or_else(|| not_unlocked(&host))?;
    let earlier = active_id(&host)
        .and_then(|id| host.registry().get(id))
        .map(|entry| (entry.id.clone(), entry.path.clone()));
    let next = vaults
        .open
        .get_mut(&request.vault)
        .filter(|vault| vault.session.epoch().map(unlock_id).as_ref() == Some(&request.unlock_id))
        .ok_or_else(changed)?;
    let released = match host.activate_unlocked_vault(&request.vault, &mut next.session) {
        Ok(released) => released,
        Err(error) => {
            // The active session did not change, unless its time ended just now.
            vaults.follow(&host);
            return Err(vault_error(error));
        }
    };
    vaults.open.remove(&request.vault);
    // An unlock that still runs belongs to the session that ended.
    vaults.generation = vaults.generation.wrapping_add(1);
    vaults.owner = host.session().epoch();
    if vaults.owner.is_none() {
        // The time of auto-lock ended during the change.
        vaults.lock_all();
        return Err(Error::locked());
    }
    // The earlier vault follows the rules of an additional one. Otherwise it locks here.
    if let Some((session, (id, path))) = released.zip(earlier)
        && refuse_synced_copy(&host, &path).is_ok()
    {
        vaults.open.insert(id, Additional { path, session });
    }
    Ok(status(&host, &vaults))
}

fn lock(state: &State, host: &Mutex<Host>, id: &str) -> Result<Value> {
    let host = lock_host(host)?;
    let mut vaults = state.guard();
    vaults.follow(&host);
    if active_id(&host) == Some(id) {
        return Err(Error::new(
            "invalid_input",
            "This is the active vault. Lock Apassy to lock it.",
        ));
    }
    match vaults.open.remove(id) {
        Some(mut vault) => vault.session.lock().map_err(vault_error)?,
        // The unlock of this vault can still be running. Refuse its result.
        None => vaults.generation = vaults.generation.wrapping_add(1),
    }
    Ok(status(&host, &vaults))
}

fn status(host: &Host, vaults: &Vaults) -> Value {
    let active = active_id(host);
    let mut scope = Vec::new();
    let rows: Vec<_> = host
        .registry()
        .entries()
        .iter()
        .map(|entry| {
            let is_active = active == Some(entry.id.as_str());
            let epoch = session_of(host, vaults, &entry.id).and_then(OwnerSession::epoch);
            let unlock = epoch.map(unlock_id);
            if let Some(unlock) = &unlock {
                scope.push(format!("{}:{unlock}", entry.id));
            }
            json!({
                "id": entry.id, "name": entry.name, "path": entry.path, "active": is_active,
                "state": if unlock.is_some() { "unlocked" } else { "locked" },
                "unlock_id": unlock,
            })
        })
        .collect();
    // The set of unlocked vaults. It changes at each unlock and lock of one of them.
    json!({"scope": scope.join(","), "vaults": rows})
}

/// One credential of the combined list.
struct Row<'a> {
    vault: &'a str,
    summary: OwnerSummary,
    folders: Vec<String>,
}

fn items(state: &State, host: &Mutex<Host>, request: &Items) -> Result<Value> {
    if request.folder.is_some() && request.vault.is_none() {
        // A folder UUID alone does not name one folder.
        return Err(Error::invalid_input());
    }
    if let Some(generation) = request.search_generation {
        state.latest_search.fetch_max(generation, Ordering::Relaxed);
    }
    state.check_search(request.search_generation)?;
    let host = lock_host(host)?;
    let mut vaults = state.guard();
    // A newer search can arrive while this request waits for the host.
    state.check_search(request.search_generation)?;
    vaults.follow(&host).ok_or_else(|| not_unlocked(&host))?;

    let mut rows = Vec::new();
    let mut folders = Vec::new();
    let mut failures = Vec::new();
    let mut found = false;
    let mut expired = false;
    for entry in host.registry().entries() {
        if request.vault.as_ref().is_some_and(|id| *id != entry.id) {
            continue;
        }
        let Some(session) = session_of(&host, &vaults, &entry.id) else {
            continue;
        };
        found = true;
        match read(session, entry, request) {
            Ok(read) => {
                rows.extend(read.rows);
                folders.extend(read.folders);
            }
            Err(error) if error.code == "locked" => {
                expired = true;
                break;
            }
            // The owner chose this folder, and it is gone.
            Err(error) if error.code == "not_found" => return Err(error),
            // Do not hide a vault that cannot be read: its credentials are missing.
            Err(error) => failures.push(json!({
                "vault": entry.id, "code": error.code, "message": error.message,
            })),
        }
    }
    if expired {
        // The active session ended during the read. Give no part of the list.
        vaults.lock_all();
        return Err(Error::locked());
    }
    if !found {
        return Err(changed());
    }
    rows.sort_by_cached_key(|row| (row.summary.name.to_lowercase(), row.vault, row.summary.id));
    let rows: Vec<_> = rows
        .into_iter()
        .map(|row| {
            json!({
                "vault": row.vault, "id": row.summary.id, "name": row.summary.name,
                "kind": row.summary.kind, "service": row.summary.service,
                "project": row.summary.project, "revision": row.summary.revision,
                "folders": row.folders,
            })
        })
        .collect();
    let mut reply = status(&host, &vaults);
    reply["items"] = json!(rows);
    reply["folders"] = json!(folders);
    reply["failures"] = json!(failures);
    Ok(reply)
}

struct VaultRows<'a> {
    rows: Vec<Row<'a>>,
    folders: Vec<Value>,
}

fn read<'a>(
    session: &OwnerSession,
    entry: &'a VaultEntry,
    request: &Items,
) -> Result<VaultRows<'a>> {
    let found = session.search(&request.query).map_err(vault_error)?;
    let (tree, index, members) = session
        .with_vault(|vault| {
            // The connection stays open for a moment after the access time ends.
            if vault.is_locked() {
                return Err(Error::locked());
            }
            let tree = vault.folders().map_err(|_| unreadable())?;
            let index = vault.folder_index().map_err(|_| unreadable())?;
            let members = match &request.folder {
                None => None,
                Some(folder) => match vault.items_in_folder(Some(folder), true) {
                    Ok(ids) => Some(ids.into_iter().collect::<BTreeSet<_>>()),
                    Err(error) if error.kind() == VaultErrorKind::NotFound => {
                        return Err(Error::new("not_found", "This folder does not exist."));
                    }
                    Err(_) => return Err(unreadable()),
                },
            };
            Ok((tree, index, members))
        })
        .ok_or_else(Error::locked)??;
    let rows = found
        .into_iter()
        .filter(|row| request.kind.is_none_or(|kind| row.kind == kind))
        .filter(|row| members.as_ref().is_none_or(|ids| ids.contains(&row.id)))
        .map(|summary| Row {
            vault: &entry.id,
            folders: index.folders(summary.id).to_vec(),
            summary,
        })
        .collect();
    Ok(VaultRows {
        rows,
        folders: folder_rows(&entry.id, tree, &index),
    })
}

/// Every folder of one vault, also an empty one. `count` has the credentials of the subfolders
/// and does not depend on the search, as in the `folders` operation.
fn folder_rows(vault: &str, tree: Vec<Folder>, index: &FolderIndex) -> Vec<Value> {
    let parents: BTreeMap<_, _> = tree
        .iter()
        .map(|folder| (folder.uuid.as_str(), folder.parent.as_deref()))
        .collect();
    let mut counts = BTreeMap::<&str, usize>::new();
    for placements in index.credentials().values() {
        let mut ancestors = BTreeSet::new();
        for placement in placements {
            let mut current = Some(placement.as_str());
            while let Some(uuid) = current {
                if !ancestors.insert(uuid) {
                    break;
                }
                current = parents.get(uuid).copied().flatten();
            }
        }
        for uuid in ancestors {
            *counts.entry(uuid).or_default() += 1;
        }
    }
    tree.iter()
        .map(|folder| {
            json!({
                "vault": vault, "uuid": folder.uuid, "parent": folder.parent,
                "name": folder.name, "position": folder.position,
                "path": index.path(&folder.uuid),
                "count": counts.get(folder.uuid.as_str()).copied().unwrap_or_default(),
            })
        })
        .collect()
}

fn item(state: &State, host: &Mutex<Host>, request: &Item) -> Result<Value> {
    let host = lock_host(host)?;
    let mut vaults = state.guard();
    vaults.follow(&host).ok_or_else(|| not_unlocked(&host))?;
    let session = session_of(&host, &vaults, &request.vault)
        .filter(|session| session.epoch().map(unlock_id).as_ref() == Some(&request.unlock_id))
        .ok_or_else(changed)?;
    let mut reply = details(session, request.id)?;
    reply["vault"] = json!(request.vault);
    reply["unlock_id"] = json!(request.unlock_id);
    Ok(reply)
}

/// The reply of the `item` operation (`items.rs`): no secret value, and no value of a hidden
/// detail. Keep the two equal.
fn details(session: &OwnerSession, id: u64) -> Result<Value> {
    let item = session.details(id).map_err(vault_error)?;
    if item.hidden {
        return Err(Error::locked());
    }
    let secret_fields: Vec<_> = item
        .secret_lines
        .into_iter()
        .map(|field| {
            let label = if field.name == "secret" {
                "Secret".to_owned()
            } else {
                field_label(&field.name)
            };
            json!({"name": field.name, "label": label})
        })
        .collect();
    let details: Vec<_> = item
        .details
        .into_iter()
        .map(|detail| {
            let value = if detail.hidden { None } else { detail.value };
            json!({
                "name": detail.name, "label": detail.label, "value": value,
                "hidden": detail.hidden, "totp": detail.totp,
            })
        })
        .collect();
    Ok(json!({
        "id": item.id, "name": item.name, "kind": item.kind,
        "service": item.service, "project": item.project, "notes": item.notes,
        "username": item.username, "website": item.website, "host": item.host,
        "revision": item.revision, "archived": item.archived,
        "secret_fields": secret_fields, "details": details,
    }))
}

/// The active vault in the vault list.
fn active_id(host: &Host) -> Option<&str> {
    let path = host.session().location()?;
    host.registry()
        .find_path(path)
        .map(|entry| entry.id.as_str())
}

/// The unlocked session of one vault. The active vault always answers from the host.
fn session_of<'a>(host: &'a Host, vaults: &'a Vaults, id: &str) -> Option<&'a OwnerSession> {
    if active_id(host) == Some(id) {
        return Some(host.session()).filter(|session| !session.is_locked());
    }
    vaults.open.get(id).map(|vault| &vault.session)
}

/// The rule of `Host::open_vault` for a listed vault: a file in a folder that sync uses is a
/// copy, and only the sync flow opens it.
fn refuse_synced_copy(host: &Host, path: &Path) -> Result<()> {
    let real = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let synced = host
        .registry()
        .entries()
        .iter()
        .filter_map(|entry| entry.sync.as_ref())
        .filter(|link| !link.is_relay() && link.folder.is_absolute())
        .any(|link| {
            path.starts_with(&link.folder)
                || real.starts_with(&link.folder)
                || link
                    .folder
                    .canonicalize()
                    .is_ok_and(|folder| real.starts_with(folder))
        });
    if synced {
        return Err(Error::new(
            "synced_copy",
            "Use a Vault from Another Mac to open this synced copy.",
        ));
    }
    Ok(())
}

fn vault_error(error: ModelError) -> Error {
    match error.code {
        "busy" => Error::new("busy", error.message),
        _ => error.into(),
    }
}

fn not_unlocked(host: &Host) -> Error {
    if host.session().has_file() {
        Error::locked()
    } else {
        Error::no_vault()
    }
}

fn not_listed() -> Error {
    Error::new("not_found", "This vault is not in the vault list.")
}

fn changed() -> Error {
    Error::new("changed", "The vault session changed. Try again.")
}

fn cancelled() -> Error {
    Error::new("cancelled", "The vault session ended before the unlock.")
}

fn unreadable() -> Error {
    Error::new(
        "internal",
        "Apassy could not read the folders of this vault.",
    )
}

#[cfg(test)]
#[path = "multi_vault_tests.rs"]
mod tests;
