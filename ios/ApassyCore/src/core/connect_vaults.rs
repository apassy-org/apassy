//! Opening a vault of this iPhone's own Apassy Connect account from the account itself, with
//! no link and no Mac beside it, and the sync of that vault after it (contract
//! connect-account-v1 section 8; the Mac does the same in `src/host/sync/open.rs`).
//!
//! - `connect_vaults` lists the vault stores that the account made. `connect_vault_download`
//!   takes the checked copy of one, `connect_vault_open` opens it with its passphrase, and
//!   `connect_vault_cancel` gives the copy up.
//! - **The checks** are those of the shared engine: the signed device list must verify from
//!   the pinned root first, the head and its chain must be signed by devices of that list,
//!   and the vault in the copy must be the vault that the store names. The core offers no
//!   exception to them: a copy that needs a choice of the owner is opened on a Mac.
//! - **Nothing is replaced.** A vault that is on this iPhone already, from any source, keeps
//!   its file, its state, and its pairing. A store shared with other people is listed only.
//! - **Stale sessions.** Each start, cancel, lock, and suspend counts in [`State::turn`]. A
//!   step that ran meanwhile gives its result up, and the commit checks the count under the
//!   `opening` mutex, which a lock takes too.
//! - **The sync.** The vault keeps no key of its own for the store: its sessions sign with the
//!   account device key. A close of the vault takes that key out of its [`RelaySync`], so
//!   [`Core::sync_with_account`] gives it back before a sync, with the signers of the device
//!   list. The engine (`RelaySync`) and the calls of `sync.rs` stay the same.
//!
//! The entry of such a vault has the source [`SOURCE`] and names no team and no device: the
//! store belongs to the account, so the vault brings no questions team, and removing it from
//! this iPhone leaves the store and its devices as they are.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use apassy::connect::{ConnectError, VaultStoreView, signer_policy};
use apassy::questions::access_request::display_text;
use apassy::sync::{
    JoinedDevice, RelayConfig, RelayDownload, RelayRefusal, RelaySync, StoreError, SyncError,
};

use super::config::{VaultEntry, valid_id};
use super::errors::{CoreError, CoreResult};
use super::sync::StatusAnswer;
use super::wire::{Empty, Secret, ok, params};
use super::{Closing, Core, VaultId, guard, now, sidecar};

/// `sync_source` of a vault that was opened from the Connect account.
const SOURCE: &str = "connect";
/// The folder of one download, under `sync/`.
const WORK_PREFIX: &str = ".connect-open-";
/// How old the device list may be when a sync starts, before it is read again.
const LIST_AGE: Duration = Duration::from_secs(300);

/// The Connect vaults of one process.
#[derive(Default)]
pub struct State {
    /// Counts each start, cancel, and end of an opening, and each lock and suspend.
    turn: u64,
    /// Counts each lock and suspend, and each time the account left this iPhone.
    ends: u64,
    ready: Option<Ready>,
    /// The relay sync of each Connect vault, as `Core::relay_of` made it last. Its clones
    /// share the account key and the signers.
    relays: BTreeMap<String, RelaySync>,
    /// When the device list was last read and verified for a sync.
    listed: Option<Instant>,
}

/// A checked copy that waits for its passphrase.
struct Ready {
    team_id: String,
    vault_id: String,
    name: String,
    origin: String,
    account_id: String,
    /// The account key that the store lists for this iPhone.
    public_key: String,
    joined: JoinedDevice,
    // Before its folder, so the file goes first.
    download: RelayDownload,
    _work: WorkDir,
}

/// A private folder of one download. It goes with this value.
struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The files of an adoption before they have the name of their vault.
struct Staged {
    file: PathBuf,
    state: PathBuf,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
        let _ = fs::remove_file(sidecar(&self.file));
        let _ = fs::remove_file(&self.state);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum StoreState {
    /// This iPhone can take the copy.
    Ready,
    /// The vault is on this iPhone already.
    Here,
    /// A device that syncs the vault must add this iPhone to its store first.
    Waiting,
    /// The vault is shared with other people.
    Shared,
}

#[derive(Serialize)]
struct Row {
    team_id: String,
    vault_id: String,
    name: String,
    state: StoreState,
}

#[derive(Serialize)]
struct Rows {
    /// Whether this iPhone is a device of an account.
    signed_in: bool,
    vaults: Vec<Row>,
}

#[derive(Serialize)]
struct Downloaded {
    team_id: String,
    vault_id: String,
    name: String,
}

#[derive(Serialize)]
struct Opened {
    vault: VaultEntry,
    /// False when the app locked or left the screen meanwhile: the vault is here, closed.
    unlocked: bool,
}

#[derive(Deserialize)]
struct Choice {
    team_id: String,
}

#[derive(Deserialize)]
struct Open {
    team_id: String,
    passphrase: Secret,
}

pub(super) fn is_connect(entry: &VaultEntry) -> bool {
    entry.sync_source.as_deref() == Some(SOURCE)
}

fn cancelled() -> CoreError {
    CoreError::new("cancelled", "Opening the vault was cancelled.")
}

fn choose_again() -> CoreError {
    CoreError::invalid("Choose the vault again.")
}

fn already_here() -> CoreError {
    CoreError::new("exists", "This vault is on this iPhone already.")
}

fn not_on_account() -> CoreError {
    CoreError::new(
        "removed",
        "This iPhone is not on an Apassy Connect account. The vault on this iPhone stays as it is.",
    )
}

/// The core error of an account call. No message names a token or a key.
fn account_error(error: ConnectError) -> CoreError {
    match error {
        ConnectError::Offline | ConnectError::Broken => CoreError::new(
            "relay_unreachable",
            "Apassy Connect could not be reached. Check the internet connection and try again.",
        ),
        ConnectError::RateLimited(seconds) => CoreError::new(
            "rate_limited",
            format!("Apassy Connect asks to wait {seconds} seconds."),
        ),
        ConnectError::Revoked => CoreError::new(
            "removed",
            "This iPhone was removed from its Apassy Connect account. Vaults on this iPhone stay as they are.",
        ),
        ConnectError::KeyLost | ConnectError::OldAccountFile => CoreError::new(
            "removed",
            "This iPhone must join its Apassy Connect account again. Vaults on this iPhone stay as they are.",
        ),
        ConnectError::NoAccount => not_on_account(),
        ConnectError::KeychainUnavailable | ConnectError::NoDeviceKey | ConnectError::SignedOut => {
            CoreError::new(
                "not_allowed",
                "The Keychain of this iPhone is not available to Apassy now. Unlock the iPhone and try again.",
            )
        }
        ConnectError::PlanRequired => plan_refused(),
        ConnectError::OriginMismatch | ConnectError::BadAnswer => CoreError::new(
            "damaged",
            "Apassy could not verify the answer of Apassy Connect. Nothing was changed.",
        ),
        _ => CoreError::internal("Apassy Connect refused the request."),
    }
}

/// Never a purchase hint (App Store Review Guideline 3.1).
fn plan_refused() -> CoreError {
    CoreError::new(
        "not_allowed",
        "Apassy Connect takes no changes from this account now. Your changes stay on this iPhone.",
    )
}

fn store_error(error: StoreError) -> CoreError {
    match error {
        StoreError::Sync(error) => copy_error(error),
        StoreError::Connect(error) => account_error(error),
        StoreError::NotInStore | StoreError::NotInSharedStore => not_added(),
        StoreError::OtherAccount => shared(),
        StoreError::OtherConnect | StoreError::NothingToMove => {
            CoreError::internal("Apassy Connect does not offer this vault.")
        }
    }
}

fn not_added() -> CoreError {
    CoreError::new(
        "waits_for_device",
        "Open this vault on your Mac once. Then you can open it here.",
    )
}

fn shared() -> CoreError {
    CoreError::new(
        "not_allowed",
        "This vault is shared. You cannot open it from the account on this iPhone yet.",
    )
}

/// The error of the first download of a copy.
fn copy_error(error: SyncError) -> CoreError {
    match error {
        SyncError::WaitsForAccountDevice => CoreError::new(
            "waits_for_device",
            "A device that left your account saved this copy last. Open the vault on your Mac once, then try again.",
        ),
        SyncError::RelayEmpty => CoreError::new(
            "relay_empty",
            "This vault has no copy at Apassy Connect yet. Open it on your Mac first.",
        ),
        SyncError::Relay(RelayRefusal::PlanRequired) => CoreError::new(
            "not_allowed",
            "Apassy Connect does not give out the copies of this account now.",
        ),
        SyncError::Relay(
            RelayRefusal::NotFound | RelayRefusal::Forbidden | RelayRefusal::Conflict,
        ) => CoreError::new(
            "not_found",
            "Apassy Connect does not offer this vault any more. Choose the vault again.",
        ),
        other => other.into(),
    }
}

/// Whether `account_id` made the store. A Connect that does not name the maker counts only
/// for a store that no other account is in.
fn is_own(store: &VaultStoreView, account_id: &str) -> bool {
    store.account_id == account_id || (store.account_id.is_empty() && !store.shared)
}

fn holds(store: &VaultStoreView, device_id: &str) -> bool {
    store
        .devices
        .iter()
        .any(|device| device.device_id == device_id && device.store_device_id > 0)
}

fn shown_name(name: &str) -> String {
    let name = display_text(name.trim());
    if name.is_empty() {
        "Vault".to_owned()
    } else {
        name
    }
}

/// `name`, or `name 2`, `name 3`, … when a vault of the list has it.
fn free_name(vaults: &[VaultEntry], name: &str) -> String {
    let taken = |name: &str| {
        vaults
            .iter()
            .any(|vault| vault.name.to_lowercase() == name.to_lowercase())
    };
    if !taken(name) {
        return name.to_owned();
    }
    (2u32..)
        .map(|number| format!("{name} {number}"))
        .find(|name| !taken(name))
        .unwrap_or_else(|| name.to_owned())
}

/// Whether something is at `path`. A path that cannot be read counts as taken.
fn is_taken(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

impl Core {
    // ---- Opening a vault of the account. ----

    pub(super) fn connect_vaults_call(&self, op: &str, request: &str) -> CoreResult<String> {
        self.require_app()?;
        match op {
            "connect_vaults" => Ok(ok(&self.connect_vault_rows()?)),
            "connect_vault_download" => {
                let Choice { team_id } = params(request)?;
                Ok(ok(&self.connect_vault_download(&team_id)?))
            }
            "connect_vault_open" => {
                let Open {
                    team_id,
                    passphrase,
                } = params(request)?;
                Ok(ok(&self.connect_vault_open(&team_id, &passphrase)?))
            }
            "connect_vault_cancel" => {
                self.new_turn();
                Ok(ok(&Empty {}))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    /// Give up the copy that waits and every step that runs. Returns the new turn.
    fn new_turn(&self) -> u64 {
        let (turn, ready) = {
            let mut state = guard(&self.connect_vaults);
            state.turn += 1;
            (state.turn, state.ready.take())
        };
        // Its files go without the mutex.
        drop(ready);
        turn
    }

    /// A lock or a suspend, before the vaults close; or the account left this iPhone. The
    /// copy that waits goes, and no step that runs keeps its result.
    pub(super) fn connect_vaults_end(&self) {
        let ready = {
            let mut state = guard(&self.connect_vaults);
            state.turn += 1;
            state.ends += 1;
            state.listed = None;
            state.ready.take()
        };
        drop(ready);
    }

    /// The account left this iPhone: the open vaults stop to sign with its key.
    pub(super) fn connect_vaults_forget_account(&self) {
        self.connect_vaults_end();
        let relays: Vec<RelaySync> = guard(&self.connect_vaults)
            .relays
            .values()
            .cloned()
            .collect();
        for relay in relays {
            relay.forget();
        }
    }

    /// Remember the relay sync that the core made for `entry`.
    pub(super) fn keep_connect_relay(&self, entry: &VaultEntry, relay: &RelaySync) {
        if is_connect(entry) {
            guard(&self.connect_vaults)
                .relays
                .insert(entry.id.clone(), relay.clone());
        }
    }

    /// The downloads that a crash left. The app only, at start.
    pub(super) fn clear_unfinished_connect_downloads(&self) {
        let Ok(entries) = fs::read_dir(self.paths.data_dir.join("sync")) else {
            return;
        };
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(WORK_PREFIX))
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    fn connect_vault_rows(&self) -> CoreResult<Rows> {
        let found = self
            .connect
            .with_account(|account| {
                let stores = account.vault_stores()?;
                let state = account.state();
                Ok((state.account_id.clone(), state.device_id.clone(), stores))
            })
            .map_err(account_error)?;
        let Some((account_id, device_id, stores)) = found else {
            return Ok(Rows {
                signed_in: false,
                vaults: Vec::new(),
            });
        };
        let list = guard(&self.list);
        let vaults = stores
            .into_iter()
            .filter(|store| is_own(store, &account_id) && valid_id(&store.vault_id))
            .map(|store| Row {
                state: if list.get(&store.vault_id).is_some() {
                    StoreState::Here
                } else if store.shared {
                    StoreState::Shared
                } else if holds(&store, &device_id) {
                    StoreState::Ready
                } else {
                    StoreState::Waiting
                },
                name: shown_name(&store.name),
                team_id: store.team_id,
                vault_id: store.vault_id,
            })
            .collect();
        Ok(Rows {
            signed_in: true,
            vaults,
        })
    }

    /// Download and check the copy of the store `team_id`. It replaces a copy that waits.
    fn connect_vault_download(&self, team_id: &str) -> CoreResult<Downloaded> {
        let turn = self.new_turn();
        let found = self
            .connect
            .with_account(|account| {
                // The signers of the copy come from this list alone.
                if !account.view()?.list_verified {
                    return Err(ConnectError::BadAnswer);
                }
                let store = account
                    .vault_stores()?
                    .into_iter()
                    .find(|store| store.team_id == team_id);
                let account_id = account.state().account_id.clone();
                let public_key = account.state().public_key.clone();
                let origin = account.client().origin().to_owned();
                let joined = match &store {
                    Some(store) if is_own(store, &account_id) && valid_id(&store.vault_id) => {
                        if store.shared {
                            Err(shared())
                        } else {
                            RelaySync::joined_from_store(account, store).map_err(store_error)
                        }
                    }
                    _ => Err(choose_again()),
                };
                Ok(joined.map(|joined| (joined, store, account_id, public_key, origin)))
            })
            .map_err(account_error)?
            .ok_or_else(not_on_account)??;
        let (joined, Some(store), account_id, public_key, origin) = found else {
            return Err(choose_again());
        };
        if guard(&self.list).get(&store.vault_id).is_some() {
            return Err(already_here());
        }
        // Do not start a transfer for a session that ended during the account calls.
        if guard(&self.connect_vaults).turn != turn {
            return Err(cancelled());
        }
        let work = WorkDir(
            self.paths
                .data_dir
                .join("sync")
                .join(format!("{WORK_PREFIX}{turn}-{}", now())),
        );
        let mut download = joined.download(&work.0);
        if download.as_ref().err() == Some(&SyncError::ChecksDeviceList)
            && self.learn_signers_for(&joined, &account_id)
        {
            download = joined.download(&work.0);
        }
        let ready = Ready {
            team_id: store.team_id,
            vault_id: store.vault_id,
            name: shown_name(&store.name),
            origin,
            account_id,
            public_key,
            joined,
            download: download.map_err(copy_error)?,
            _work: work,
        };
        let answer = Downloaded {
            team_id: ready.team_id.clone(),
            vault_id: ready.vault_id.clone(),
            name: ready.name.clone(),
        };
        self.keep_ready(ready, turn)?;
        Ok(answer)
    }

    /// Read the device list again for a download that met a signer it does not know. True
    /// when a newer list verified.
    fn learn_signers_for(&self, joined: &JoinedDevice, account_id: &str) -> bool {
        let asked = Instant::now();
        let policy = self.connect.with_account(|account| {
            let verified = account.view()?.list_verified;
            Ok((verified && account.state().account_id == account_id)
                .then(|| signer_policy(account.state())))
        });
        match policy {
            Ok(Some(Some(policy))) => {
                joined.set_signers(Some(policy));
                joined.note_device_list(asked);
                true
            }
            _ => false,
        }
    }

    /// Let `ready` wait for a passphrase, unless its turn ended.
    fn keep_ready(&self, ready: Ready, turn: u64) -> CoreResult<()> {
        let late = {
            let mut state = guard(&self.connect_vaults);
            if state.turn == turn && state.ready.is_none() {
                state.ready = Some(ready);
                None
            } else {
                Some(ready)
            }
        };
        match late {
            None => Ok(()),
            Some(late) => {
                drop(late);
                Err(cancelled())
            }
        }
    }

    /// Open the copy that waits. After a failure the copy stays for another try.
    fn connect_vault_open(&self, team_id: &str, passphrase: &Secret) -> CoreResult<Opened> {
        let (ready, turn, ends) = {
            let mut state = guard(&self.connect_vaults);
            let ready = state
                .ready
                .take_if(|ready| ready.team_id == team_id)
                .ok_or_else(choose_again)?;
            (ready, state.turn, state.ends)
        };
        match self.adopt_from_account(&ready, passphrase.expose(), turn) {
            Ok(vault) => {
                drop(ready);
                Ok(Opened {
                    vault,
                    unlocked: self.unlock_opened(passphrase.expose(), ends),
                })
            }
            Err(error) => {
                // A cancel or a lock in between: the copy goes here.
                let _ = self.keep_ready(ready, turn);
                Err(error)
            }
        }
    }

    /// Make the vault from the checked copy, then give it its name and its entry. Until the
    /// commit nothing of this iPhone changed.
    fn adopt_from_account(
        &self,
        ready: &Ready,
        passphrase: &str,
        turn: u64,
    ) -> CoreResult<VaultEntry> {
        // The account of the download, with the same key.
        let same = self
            .connect
            .with_account(|account| {
                let state = account.state();
                Ok(!account.is_removed()
                    && state.account_id == ready.account_id
                    && state.public_key == ready.public_key)
            })
            .map_err(account_error)?;
        if same != Some(true) {
            return Err(not_on_account());
        }
        if guard(&self.list).get(&ready.vault_id).is_some() {
            return Err(already_here());
        }

        let sync_dir = self.paths.data_dir.join("sync");
        // Names that `clear_unfinished_joins` takes away after a crash.
        let token = format!("connect-{turn}-{}", now());
        let state_name = format!("new-{token}");
        let staged = Staged {
            file: self.paths.new_vault_file(&token),
            state: sync_dir.join(format!("{state_name}.json")),
        };
        let relay = RelaySync::new(self.transport.config(RelayConfig::in_data_dir(
            &self.paths.data_dir,
            &staged.file,
            &ready.origin,
            &state_name,
        )));
        let adopted = relay.adopt(&ready.joined, &ready.download, passphrase);
        // The session of the adoption holds the account key. The vault gets its own later.
        relay.forget();
        let (vault, report) = adopted.map_err(|error| match CoreError::from(error) {
            // A passphrase that no vault can have.
            error if error.code == "invalid_input" => {
                apassy::vault::VaultErrorKind::WrongKeyOrCorrupt.into()
            }
            error => error,
        })?;
        drop(vault);
        if report.identity.vault_id != ready.vault_id
            || report.link.team_id != ready.team_id
            || report.link.url != ready.origin
        {
            return Err(CoreError::new(
                "damaged",
                "The copy holds another vault than the one that you chose. Nothing was added.",
            ));
        }

        // A lock or a suspend waits here, or it came first and the turn ended.
        let _opening = guard(&self.opening);
        if guard(&self.connect_vaults).turn != turn {
            return Err(cancelled());
        }
        let file = self.paths.vault_file(&ready.vault_id);
        let state_file = sync_dir.join(format!("{}.json", ready.vault_id));
        if guard(&self.list).get(&ready.vault_id).is_some() {
            return Err(already_here());
        }
        if is_taken(&file) || is_taken(&state_file) {
            return Err(CoreError::new(
                "io",
                "A file of this vault is on this iPhone already. Apassy did not replace it.",
            ));
        }
        self.close(Closing::Switch);
        let undo = || {
            let _ = fs::remove_file(&file);
            let _ = fs::remove_file(&state_file);
        };
        if fs::rename(&staged.file, &file)
            .and_then(|()| fs::rename(&staged.state, &state_file))
            .is_err()
        {
            undo();
            return Err(CoreError::io());
        }
        let mut list = guard(&self.list);
        let entry = VaultEntry {
            id: ready.vault_id.clone(),
            name: free_name(&list.vaults, &ready.name),
            sync_source: Some(SOURCE.to_owned()),
            relay_url: Some(report.link.url),
            // Not a relay team of this vault: see the module documentation. The sync state
            // names the store.
            team_id: None,
            device_id: None,
            added_at: now() as i64,
            pin: None,
            alt: Vec::new(),
            node_name: None,
        };
        let mut next = list.clone();
        next.put(entry.clone());
        if let Err(error) = next.save(&self.paths.data_dir) {
            drop(list);
            undo();
            return Err(error);
        }
        *list = next;
        Ok(entry)
    }

    /// Select and unlock the vault that was just added. It is on this iPhone whatever happens
    /// here, so a lock or a failure only leaves it closed.
    fn unlock_opened(&self, passphrase: &str, ends: u64) -> bool {
        let _ = self.select_relay();
        let ended = || guard(&self.connect_vaults).ends != ends;
        if ended() || self.unlock(passphrase, false).is_err() {
            return false;
        }
        if ended() {
            self.close(Closing::Lock);
            return false;
        }
        true
    }

    // ---- The sync of a vault of the account. ----

    /// A sync call of the active vault. A Connect vault gets the account key and the signers
    /// first; every other vault goes to `sync_call` as it is.
    pub(super) fn sync_with_account(&self, op: &str, request: &str) -> CoreResult<String> {
        let entry = guard(&self.list).selected_entry().cloned();
        let relay = guard(&self.relay).clone();
        let (Some(entry), Some(relay)) = (entry.filter(is_connect), relay) else {
            return self.sync_call(op, request);
        };
        // A closed vault asks for no account key.
        self.with_vault(|_| Ok(()))?;
        if op == "sync_wait" {
            if !relay.has_session() {
                // The last sync got no account key. `locked` would end the sync of the app.
                return Err(CoreError::new(
                    "relay_unreachable",
                    "Apassy Connect is not ready. Apassy tries again.",
                ));
            }
            return self.sync_call(op, request);
        }
        if let Err(error) = self.give_account_key(&relay, false) {
            return match op {
                "sync" | "use_relay_copy" => Ok(ok(&self.note_refusal(&entry, error))),
                _ => Err(error),
            };
        }
        let mut answer = self.sync_call(op, request)?;
        // A head of a device that this iPhone does not know yet: the list decides.
        if op == "sync"
            && relay.checking_since().is_some()
            && self.give_account_key(&relay, true).is_ok()
        {
            answer = self.sync_call(op, request)?;
        }
        if matches!(op, "sync" | "use_relay_copy") {
            let refused = CoreError::from(RelayRefusal::PlanRequired).message;
            let by_plan = guard(&self.status).message.as_deref() == Some(refused.as_str());
            if by_plan {
                return Ok(ok(&self.note_refusal(&entry, plan_refused())));
            }
        }
        Ok(answer)
    }

    /// `multi_vault_sync`: as [`Self::sync_with_account`], for an open vault beside the
    /// active one.
    pub(super) fn sync_beside_with_account(&self, request: &str) -> CoreResult<String> {
        const OP: &str = "multi_vault_sync";
        self.require_app()?;
        let VaultId { vault_id } = params(request)?;
        let connect = guard(&self.list).get(&vault_id).is_some_and(is_connect);
        let relay = guard(&self.connect_vaults).relays.get(&vault_id).cloned();
        let Some(relay) = relay.filter(|_| connect) else {
            return self.multi_vault_call(OP, request);
        };
        self.with_open(&vault_id, |_| Ok(()))?;
        self.give_account_key(&relay, false)?;
        let answer = self.multi_vault_call(OP, request);
        if answer.is_err()
            && relay.checking_since().is_some()
            && self.give_account_key(&relay, true).is_ok()
        {
            return self.multi_vault_call(OP, request);
        }
        answer
    }

    /// Give `relay` the account device key and the signers of the device list. The list is
    /// read again when it is old, or with `fresh`; without an answer of Connect the list that
    /// this iPhone verified last decides. After an error `relay` holds no account key.
    fn give_account_key(&self, relay: &RelaySync, fresh: bool) -> CoreResult<()> {
        let given = self.try_account_key(relay, fresh);
        if given.is_err() {
            relay.forget();
        }
        given
    }

    fn try_account_key(&self, relay: &RelaySync, fresh: bool) -> CoreResult<()> {
        let (ends, read) = {
            let state = guard(&self.connect_vaults);
            let old = state.listed.is_none_or(|at| at.elapsed() >= LIST_AGE);
            (state.ends, fresh || old)
        };
        let asked = Instant::now();
        let (state, signer, listed) = self
            .connect
            .with_account(|account| {
                let listed = if read {
                    match account.view() {
                        Ok(view) => view.list_verified,
                        Err(error @ (ConnectError::Revoked | ConnectError::KeyLost)) => {
                            return Err(error);
                        }
                        Err(_) => false,
                    }
                } else {
                    false
                };
                Ok((account.state().clone(), account.signer()?, listed))
            })
            .map_err(account_error)?
            .ok_or_else(not_on_account)?;
        let stored = relay.state()?.ok_or(SyncError::NotEnabled)?;
        // The store took the key that this iPhone had when it opened the vault.
        if stored.relay_url.as_deref() != Some(state.origin.as_str())
            || stored.store_account.as_deref() != Some(state.account_id.as_str())
            || stored.store_key.as_deref() != Some(state.public_key.as_str())
        {
            return Err(CoreError::new(
                "removed",
                "This iPhone joined an Apassy Connect account again after it opened this vault, so the vault does not sync here. It stays on this iPhone as it is.",
            ));
        }
        relay.set_account_signers(Some(signer_policy(&state)));
        relay.set_account_signer(Some(signer));
        if listed {
            relay.note_device_list(asked);
        }
        let mut vaults = guard(&self.connect_vaults);
        if vaults.ends != ends {
            // A lock came meanwhile and ended the relay calls first: no key stays in memory.
            return Err(CoreError::locked());
        }
        if listed {
            vaults.listed = Some(asked);
        }
        Ok(())
    }

    /// Show why the active vault `entry` did not sync.
    fn note_refusal(&self, entry: &VaultEntry, error: CoreError) -> StatusAnswer {
        if guard(&self.list).selected.as_deref() == Some(entry.id.as_str()) {
            let mut memory = guard(&self.status);
            memory.state = Some(match error.code {
                "relay_unreachable" | "rate_limited" => "offline",
                "removed" => "removed",
                "damaged" => "damaged",
                _ => "error",
            });
            memory.message = Some(error.message);
        }
        StatusAnswer {
            status: self.status(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> VaultEntry {
        VaultEntry {
            id: "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c".into(),
            name: name.into(),
            sync_source: None,
            relay_url: None,
            team_id: None,
            device_id: None,
            added_at: 1,
            pin: None,
            alt: Vec::new(),
            node_name: None,
        }
    }

    fn store(account_id: &str, shared: bool) -> VaultStoreView {
        VaultStoreView {
            team_id: "t_7k2m5q4x3c".into(),
            vault_id: "4f1c0a2b-9d8e-4f6a-9b4c-3d2e1f0a9b8c".into(),
            name: "Personal".into(),
            account_id: account_id.into(),
            created_at: 1,
            shared,
            devices: Vec::new(),
            void: Vec::new(),
        }
    }

    #[test]
    fn only_a_store_that_the_account_made_is_its_own() {
        assert!(is_own(&store("acc_a", false), "acc_a"));
        assert!(is_own(&store("acc_a", true), "acc_a"));
        assert!(!is_own(&store("acc_b", false), "acc_a"));
        assert!(!is_own(&store("acc_b", true), "acc_a"));
        // A Connect that does not name the maker.
        assert!(is_own(&store("", false), "acc_a"));
        assert!(!is_own(&store("", true), "acc_a"));
    }

    #[test]
    fn a_name_that_is_taken_gets_a_number() {
        let vaults = [entry("Personal"), entry("personal 2")];
        assert_eq!(free_name(&vaults, "Work"), "Work");
        assert_eq!(free_name(&vaults, "Personal"), "Personal 3");
        assert_eq!(shown_name("  "), "Vault");
    }
}
