//! Several open vaults at a time (design R9): the **active** vault of the core, and the
//! **additional** vaults that the owner opened beside it, each with its own passphrase.
//!
//! - **Home and active.** The home vault is the one of `phone.json`: the owner selected it,
//!   `unlock` opens it, and AutoFill reads it. `multi_vault_activate` makes another open
//!   vault the active one in memory only, so opening a credential of another vault never
//!   changes the vault of AutoFill. Relay sync, iCloud, the join for questions, and the kept
//!   passphrase are of the active vault.
//! - **No stale routing.** An item ID is a number of its vault: item 5 is in each of them. An
//!   item call names its vault with `in_vault`, and runs on that vault under the mutex that
//!   holds it, whichever vault is active by then ([`Core::with_open`]). A call that started
//!   before a switch ends in the vault it was made for. A call of the active vault
//!   ([`ACTIVE_OPS`]) that names another one is refused with `wrong_vault`.
//! - **Everything closes together.** Each close of the core (`lock`, `suspend`, `select`,
//!   `unlock`, a new vault, a removal, the end of the process) closes every additional vault
//!   with its file lock and selects the home vault again. `resume` opens the home vault only.
//! - **No kept passphrase.** The passphrase of an additional vault opens its file and is
//!   erased. Only `unlock` with `keep` keeps one, for the home vault; it moves aside with
//!   that vault while another one is active.
//!
//! Lock order: `opening`, `switching`, the vault, `beside`, [`Open::vault`], then the list
//! and the questions as everywhere. Nothing that holds [`Open::vault`] takes an earlier one.
//! So a call on two vaults uses [`Core::with_two_open`], never one `with_open` in another.

pub(super) mod transfer;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLockReadGuard, RwLockWriteGuard, TryLockError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use apassy::sync::RelaySync;
use apassy::vault::{Vault, VaultErrorKind};

use super::config::{PhoneList, VaultEntry};
use super::errors::{CoreError, CoreResult};
use super::sync::{Memory, Merged};
use super::wire::{Empty, Secret, ok, params};
use super::{Core, guard, now};

/// The calls on the items and folders of one vault. With `in_vault` they run on that vault,
/// active or not; without it on the active one. A new call that reads or changes items only
/// through `with_vault` or `with_vault_mut` belongs here.
const ITEM_OPS: &[&str] = &[
    "items",
    "item",
    "reveal",
    "totp",
    "history",
    "save",
    "archive",
    "delete",
    "duplicates",
    "duplicates_merge",
    "watchtower",
    "autofill_list",
    "autofill_credential",
    "credential_export",
    "credential_identities",
    "passkey_list",
    "passkey_assert",
    "passkey_register",
    "passkey_import",
    "passkey_remove",
    "folders",
    "folder_create",
    "folder_rename",
    "folder_move",
    "folder_delete",
    "item_folder_set",
    "item_folder_move",
    "item_folder_add",
    "item_folder_remove",
    "detect",
    "add_pasted",
    "item_options_set",
    "sharing",
    "link_revoke",
    "item_move_review",
    "item_move_apply",
];

/// The calls on the state that only the active vault has. With `in_vault` they are refused
/// when another vault is active.
const ACTIVE_OPS: &[&str] = &[
    "unlock",
    "sync",
    "sync_wait",
    "sync_status",
    "take_new_passphrase",
    "use_relay_copy",
    "devices",
    "requests_state",
    "requests_ask",
    "requests_ask_cancel",
    "requests_set",
    "requests_watch_ask",
    "requests_watch_cancel",
    "requests_watch_handoff",
    "requests_watch_grant",
    "requests_watch_on",
    "requests_watch_off",
    "requests_watch_leave",
    "requests_watch_seen",
    "requests_watch_state",
];

/// The calls that use the relay sync, the status, or the kept passphrase of the active vault
/// after a part that runs without the vault mutex: no other vault gets active meanwhile.
const HOLDING_OPS: &[&str] = &[
    "sync",
    "take_new_passphrase",
    "use_relay_copy",
    "devices",
    "icloud_sync_prepare",
    "icloud_sync_complete",
    "icloud_publish_prepare",
    "icloud_publish_attach",
    "icloud_publish_complete",
];

/// How long a switch waits for the calls of [`HOLDING_OPS`], whose relay calls it ends.
const SWITCH_LIMIT: Duration = Duration::from_secs(10);
/// How long a call waits for a vault whose file `questions_unlock` reads again.
const REOPEN_LIMIT: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(5);

thread_local! {
    /// The vault that the item call of this thread names. The core runs a call on one
    /// thread, and the modules of the item calls reach their vault through `with_vault`.
    static ROUTE: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Ends the route of an item call, also when the call panics.
#[must_use]
pub(super) struct Route(());

impl Route {
    fn to(id: &str) -> Self {
        ROUTE.with_borrow_mut(|route| *route = Some(id.to_owned()));
        Self(())
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        ROUTE.with_borrow_mut(|route| *route = None);
    }
}

/// The vault that the item call of this thread names.
pub(super) fn route() -> Option<String> {
    ROUTE.with_borrow(Clone::clone)
}

/// A vault that is open while another one is active, with the state that it had, or gets,
/// as the active one.
struct Open {
    /// None while its file is read again (`reopening`), and once it left `beside`.
    vault: Mutex<Option<Vault>>,
    relay: Option<RelaySync>,
    status: Mutex<Memory>,
    /// The passphrase that `unlock` kept: of the home vault only.
    kept: Mutex<Option<Zeroizing<String>>>,
    reopening: AtomicBool,
}

impl Open {
    fn new(vault: Option<Vault>, relay: Option<RelaySync>) -> Self {
        Self {
            vault: Mutex::new(vault),
            relay,
            status: Mutex::new(Memory::default()),
            kept: Mutex::new(None),
            reopening: AtomicBool::new(false),
        }
    }

    /// End its relay calls and close its file.
    fn close(&self) {
        if let Some(relay) = &self.relay {
            relay.forget();
        }
        if let Some(mut vault) = guard(&self.vault).take() {
            let _ = vault.lock();
        }
    }
}

/// The file of an open vault is free again, also after an error.
struct Reopening<'a>(&'a Open);

impl Drop for Reopening<'_> {
    fn drop(&mut self) {
        self.0.reopening.store(false, Ordering::SeqCst);
    }
}

/// An additional vault is active: which vault is the home one.
struct Away {
    home: String,
    /// The active vault that this is about. A new selection makes it void.
    active: String,
}

/// The open vaults that are not the active one, by vault ID. Empty while the active vault is
/// closed.
#[derive(Default)]
pub(super) struct Beside {
    open: BTreeMap<String, Arc<Open>>,
    away: Option<Away>,
    /// Counts the closes that can meet an unlock. An unlock keeps its vault only when none
    /// came during its key derivation; a switch of the active vault is no close.
    closings: u64,
}

impl Beside {
    fn home_of(&self, active: &str) -> String {
        self.away
            .as_ref()
            .filter(|away| away.active == active)
            .map_or_else(|| active.to_owned(), |away| away.home.clone())
    }
}

#[derive(Deserialize)]
struct Unlock {
    vault_id: String,
    passphrase: Secret,
}

#[derive(Deserialize)]
struct Named {
    vault_id: String,
}

#[derive(Deserialize)]
struct MaybeNamed {
    #[serde(default)]
    vault_id: Option<String>,
}

#[derive(Serialize)]
struct Status {
    home: Option<String>,
    active: Option<String>,
    /// Every open vault, the active one too.
    open: Vec<String>,
}

#[derive(Serialize)]
struct Synced {
    /// False for a vault without a relay: iCloud Drive syncs the active vault only.
    synced: bool,
    /// The sync changed the vault on this iPhone.
    changed: bool,
}

fn not_here() -> CoreError {
    CoreError::new("no_vault", "This vault is not on this iPhone.")
}

fn wrong_vault() -> CoreError {
    CoreError::new("wrong_vault", "Another vault is active now. Try again.")
}

fn busy() -> CoreError {
    CoreError::new(
        "busy",
        "Apassy still uses this vault. Try again in a moment.",
    )
}

/// Whether `vault` is the vault `id`: the core names each file by the ID of its vault.
fn is_vault(vault: &Vault, id: &str) -> bool {
    file_id(vault) == Some(id)
}

/// The vault of an additional one, while the caller holds the vault mutex.
fn held<'a>(open: &Open, slot: &'a mut Option<Vault>) -> CoreResult<&'a mut Vault> {
    match slot {
        Some(vault) if !vault.is_locked() => Ok(vault),
        _ if open.reopening.load(Ordering::SeqCst) => Err(busy()),
        _ => Err(CoreError::locked()),
    }
}

fn file_id(vault: &Vault) -> Option<&str> {
    vault.path().file_stem().and_then(OsStr::to_str)
}

/// Whether the active vault must stay the same for the whole call `op`.
pub(super) fn holds_active(op: &str) -> bool {
    HOLDING_OPS.contains(&op)
}

impl Core {
    // ---- The vault of a call. ----

    /// Take `in_vault` of the call `op`: a route for an item call, a check for a call of the
    /// active vault. The other calls name their vault themselves, or need none.
    pub(super) fn enter_vault(
        &self,
        op: &str,
        in_vault: Option<&str>,
    ) -> CoreResult<Option<Route>> {
        let Some(id) = in_vault else {
            return Ok(None);
        };
        if ITEM_OPS.contains(&op) {
            return Ok(Some(Route::to(id)));
        }
        if ACTIVE_OPS.contains(&op) && guard(&self.list).selected.as_deref() != Some(id) {
            return Err(wrong_vault());
        }
        Ok(None)
    }

    /// The vault `in_vault`, else the active one, open or not.
    pub(super) fn named_vault(&self, in_vault: Option<&str>) -> CoreResult<VaultEntry> {
        match in_vault {
            Some(id) => guard(&self.list).get(id).cloned().ok_or_else(not_here),
            None => self.selected(),
        }
    }

    /// No other vault gets active until this is dropped.
    pub(super) fn hold_active(&self) -> RwLockReadGuard<'_, ()> {
        // A switch only tries the write lock, so a reader never waits behind a waiting one.
        self.switching
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `run` on the open vault `id`, under the mutex that holds it.
    pub(super) fn with_open<T>(
        &self,
        id: &str,
        run: impl FnOnce(&mut Vault) -> CoreResult<T>,
    ) -> CoreResult<T> {
        let deadline = Instant::now() + REOPEN_LIMIT;
        let mut moves = 0;
        loop {
            let open = {
                let mut slot = guard(&self.vault);
                if let Some(vault) = slot
                    .as_mut()
                    .filter(|vault| !vault.is_locked() && is_vault(vault, id))
                {
                    return run(vault);
                }
                guard(&self.beside).open.get(id).cloned()
            };
            let Some(open) = open else {
                return Err(self.not_open(id));
            };
            {
                let mut slot = guard(&open.vault);
                if let Some(vault) = slot.as_mut().filter(|vault| !vault.is_locked()) {
                    return run(vault);
                }
            }
            // Between the two mutexes it became the active vault or closed: look again.
            if open.reopening.load(Ordering::SeqCst) {
                if Instant::now() >= deadline {
                    return Err(busy());
                }
                std::thread::sleep(PAUSE);
            } else if moves == 3 {
                return Err(self.not_open(id));
            } else {
                moves += 1;
            }
        }
    }

    /// Run `run` on the open vaults `first` and `second`, in this order. Both stay open and
    /// neither gets active or inactive meanwhile: the vault mutex is held for the whole call,
    /// so `run` must make no relay call and no other call of `with_open` or `with_vault`.
    /// `busy` while one of them is read again; nothing ran then.
    fn with_two_open<T>(
        &self,
        first: &str,
        second: &str,
        run: impl FnOnce(&mut Vault, &mut Vault) -> T,
    ) -> CoreResult<T> {
        if first == second {
            return Err(CoreError::invalid("Choose another vault."));
        }
        let mut slot = guard(&self.vault);
        let Some(active) = slot.as_mut().filter(|vault| !vault.is_locked()) else {
            return Err(CoreError::locked());
        };
        if is_vault(active, first) {
            let other = self.open_beside(second)?;
            let mut other_slot = guard(&other.vault);
            return Ok(run(active, held(&other, &mut other_slot)?));
        }
        if is_vault(active, second) {
            let other = self.open_beside(first)?;
            let mut other_slot = guard(&other.vault);
            return Ok(run(held(&other, &mut other_slot)?, active));
        }
        // Only a holder of the vault mutex takes two of these, so their order is free.
        let (one, two) = (self.open_beside(first)?, self.open_beside(second)?);
        let (mut one_slot, mut two_slot) = (guard(&one.vault), guard(&two.vault));
        Ok(run(held(&one, &mut one_slot)?, held(&two, &mut two_slot)?))
    }

    fn open_beside(&self, id: &str) -> CoreResult<Arc<Open>> {
        let open = guard(&self.beside).open.get(id).cloned();
        open.ok_or_else(|| self.not_open(id))
    }

    fn not_open(&self, id: &str) -> CoreError {
        if guard(&self.list).get(id).is_some() {
            CoreError::locked()
        } else {
            not_here()
        }
    }

    // ---- The calls. ----

    pub(super) fn multi_vault_call(&self, op: &str, request: &str) -> CoreResult<String> {
        self.require_app()?;
        match op {
            "multi_vault_status" => Ok(ok(&self.open_vaults())),
            "multi_vault_unlock" => {
                self.unlock_beside(request)?;
                Ok(ok(&Empty {}))
            }
            "multi_vault_activate" => {
                let Named { vault_id } = params(request)?;
                self.activate(&vault_id)?;
                Ok(ok(&Empty {}))
            }
            "multi_vault_lock" => {
                let MaybeNamed { vault_id } = params(request)?;
                self.lock_beside(vault_id.as_deref())?;
                Ok(ok(&Empty {}))
            }
            "multi_vault_sync" => {
                let Named { vault_id } = params(request)?;
                Ok(ok(&self.sync_beside(&vault_id)?))
            }
            _ => Err(CoreError::invalid("This call is not known.")),
        }
    }

    fn open_vaults(&self) -> Status {
        // Under the vault mutex, so no switch comes between the parts.
        let slot = guard(&self.vault);
        let beside = guard(&self.beside);
        let active = guard(&self.list).selected.clone();
        let mut open: Vec<String> = beside.open.keys().cloned().collect();
        if slot.as_ref().is_some_and(|vault| !vault.is_locked()) {
            open.extend(active.clone());
        }
        open.sort();
        Status {
            home: active.as_deref().map(|active| beside.home_of(active)),
            active,
            open,
        }
    }

    fn check_passphrase_of(&self, id: &str, passphrase: &str) -> CoreResult<()> {
        Vault::verify_passphrase_at(&self.paths.vault_file(id), passphrase)
            .map_err(|error| opening_error(error.kind()))
    }

    /// Open a vault beside the active one with its passphrase. For a vault that is open
    /// already the passphrase must still be the right one. Its questions get their context,
    /// as with `unlock`.
    fn unlock_beside(&self, request: &str) -> CoreResult<()> {
        let Unlock {
            vault_id: id,
            passphrase,
        } = params(request)?;
        let entry = self.named_vault(Some(&id))?;
        let (is_open, closings) = {
            let slot = guard(&self.vault);
            let Some(active) = slot.as_ref().filter(|vault| !vault.is_locked()) else {
                return Err(CoreError::locked());
            };
            let beside = guard(&self.beside);
            (
                is_vault(active, &id) || beside.open.contains_key(&id),
                beside.closings,
            )
        };
        if is_open {
            return self.check_passphrase_of(&id, passphrase.expose());
        }
        let relay = self.relay_of(&entry)?;
        // The context first: `questions_unlock` needs the file, and this vault will hold it.
        // As in `unlock`, a vault opens also when its questions cannot be read.
        if let Err(error) = self.questions_call("questions_unlock", request)
            && matches!(
                error.code,
                "wrong_passphrase" | "busy" | "locked" | "no_vault"
            )
        {
            return Err(error);
        }
        let open = Arc::new(Open::new(None, relay));
        self.open_file(&id, &open, passphrase.expose(), |beside, known| {
            if beside.closings != closings || !known || beside.open.contains_key(&id) {
                return false;
            }
            beside.open.insert(id.clone(), Arc::clone(&open));
            true
        })
    }

    /// Open the file of `id` for `open`. `keep` runs under the vault mutex, with whether the
    /// vault is still on this iPhone while the active one is open; when it refuses, the file
    /// closes again. A lock or a suspend waits for the key derivation, as with `unlock`.
    fn open_file(
        &self,
        id: &str,
        open: &Open,
        passphrase: &str,
        keep: impl FnOnce(&mut Beside, bool) -> bool,
    ) -> CoreResult<()> {
        let _opening = guard(&self.opening);
        let mut vault = Vault::open(&self.paths.vault_file(id))?;
        vault
            .unlock(passphrase)
            .map_err(|error| opening_error(error.kind()))?;
        let slot = guard(&self.vault);
        let mut beside = guard(&self.beside);
        let known = slot.as_ref().is_some_and(|vault| !vault.is_locked())
            && guard(&self.list).get(id).is_some();
        if keep(&mut beside, known) {
            *guard(&open.vault) = Some(vault);
            return Ok(());
        }
        drop(beside);
        drop(slot);
        let _ = vault.lock();
        Err(CoreError::locked())
    }

    /// `questions_unlock` of any vault. It reads the file of the vault, which an additional
    /// vault holds: that one closes for the read and opens again with the same passphrase.
    /// Its item calls wait meanwhile. A wrong passphrase leaves it open.
    pub(super) fn questions_unlock_any(&self, request: &str) -> CoreResult<String> {
        let Unlock {
            vault_id: id,
            passphrase,
        } = params(request)?;
        let open = guard(&self.beside).open.get(&id).cloned();
        let Some(open) = open else {
            return self.questions_call("questions_unlock", request);
        };
        self.check_passphrase_of(&id, passphrase.expose())?;
        if open.reopening.swap(true, Ordering::SeqCst) {
            return Err(busy());
        }
        let _reopening = Reopening(&open);
        let Some(mut held) = guard(&open.vault).take() else {
            // It became the active vault, or a lock closed it.
            return self.questions_call("questions_unlock", request);
        };
        let _ = held.lock();
        drop(held);
        let answer = self.questions_call("questions_unlock", request);
        // When it does not open again it stays listed without its vault: its next call
        // answers `locked`, and the app locks. Nothing shows as open that is not.
        let _ = self.open_file(&id, &open, passphrase.expose(), |beside, known| {
            known
                && beside
                    .open
                    .get(&id)
                    .is_some_and(|listed| Arc::ptr_eq(listed, &open))
        });
        answer
    }

    /// End the relay sync calls of the active vault, and wait for the calls that hold it.
    pub(super) fn switch_active(&self) -> CoreResult<RwLockWriteGuard<'_, ()>> {
        let deadline = Instant::now() + SWITCH_LIMIT;
        loop {
            let relay = guard(&self.relay).clone();
            if let Some(relay) = relay {
                relay.forget();
            }
            match self.switching.try_write() {
                Ok(held) => return Ok(held),
                Err(TryLockError::Poisoned(held)) => return Ok(held.into_inner()),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => return Err(busy()),
                Err(TryLockError::WouldBlock) => std::thread::sleep(PAUSE),
            }
        }
    }

    /// Make the open vault `id` the active one. The one that was active stays open beside it.
    /// `phone.json` keeps the home vault.
    fn activate(&self, id: &str) -> CoreResult<()> {
        if guard(&self.list).get(id).is_none() {
            return Err(not_here());
        }
        // Also waits while its file is read again; nothing to end when it is active already.
        self.with_open(id, |_| Ok(()))?;
        if guard(&self.list).selected.as_deref() == Some(id) {
            return Ok(());
        }
        let _switching = self.switch_active()?;
        let mut slot = guard(&self.vault);
        let mut beside = guard(&self.beside);
        let Some(active) = slot.as_ref().filter(|vault| !vault.is_locked()) else {
            return Err(CoreError::locked());
        };
        let Some(active_id) = file_id(active).map(str::to_owned) else {
            return Err(CoreError::internal("The open vault has no ID."));
        };
        if active_id == id {
            return Ok(());
        }
        let Some(next) = beside.open.get(id).cloned() else {
            return Err(CoreError::locked());
        };
        if let Some(relay) = &next.relay {
            relay.forget();
        }
        let mut incoming = guard(&next.vault);
        if incoming.as_ref().is_none_or(Vault::is_locked) {
            return Err(busy());
        }

        // The last state of the vault stays in its context, and a prepared answer goes, as
        // with every other vault that gets active.
        let _ = self.questions_capture(active);
        self.feed_capture(active);
        let ended = self.questions_switch();

        let home = beside.home_of(&active_id);
        let outgoing = Open::new(slot.take(), guard(&self.relay).take());
        *guard(&outgoing.status) = std::mem::take(&mut *guard(&self.status));
        *guard(&outgoing.kept) = guard(&self.kept).take();
        *slot = incoming.take();
        drop(incoming);
        guard(&self.relay).clone_from(&next.relay);
        *guard(&self.status) = std::mem::take(&mut *guard(&next.status));
        *guard(&self.kept) = guard(&next.kept).take();
        *guard(&self.icloud_pending) = None;
        // An iCloud merge or an import that began before the switch is refused.
        self.closes.fetch_add(1, Ordering::SeqCst);
        guard(&self.list).selected = Some(id.to_owned());
        beside.open.remove(id);
        beside.open.insert(active_id, Arc::new(outgoing));
        beside.away = (home != id).then(|| Away {
            home,
            active: id.to_owned(),
        });
        drop(beside);
        if let Some(vault) = slot.as_ref() {
            let _ = self.questions_capture(vault);
            self.feed_capture(vault);
        }
        drop(slot);
        ended.finish();
        Ok(())
    }

    /// Close the additional vault `id`, else every one. The home vault is active then when
    /// the vault that closes was; it closes with a lock only. The questions of the vault stay
    /// until the next lock, as after a switch.
    fn lock_beside(&self, id: Option<&str>) -> CoreResult<()> {
        let status = self.open_vaults();
        let (Some(home), Some(active)) = (status.home, status.active) else {
            return Err(CoreError::no_vault());
        };
        if let Some(id) = id {
            self.named_vault(Some(id))?;
            if id == home {
                return Err(CoreError::invalid(
                    "This vault stays open until Apassy locks.",
                ));
            }
        }
        if active != home && id.is_none_or(|id| id == active) {
            self.activate(&home)?;
        }
        let ending: Vec<Arc<Open>> = {
            let _slot = guard(&self.vault);
            let mut beside = guard(&self.beside);
            let ids: Vec<String> = beside
                .open
                .keys()
                .filter(|key| **key != home && id.is_none_or(|id| id == key.as_str()))
                .cloned()
                .collect();
            if id.is_none() || ids.is_empty() {
                // An unlock that still runs must not open its vault after this.
                beside.closings += 1;
            }
            *guard(&self.transfer) = None;
            ids.iter()
                .filter_map(|key| beside.open.remove(key))
                .collect()
        };
        for open in ending {
            open.close();
        }
        Ok(())
    }

    /// Sync an additional vault through its relay, without making it active.
    fn sync_beside(&self, id: &str) -> CoreResult<Synced> {
        let open = guard(&self.beside).open.get(id).cloned();
        let Some(open) = open else {
            return Err(if guard(&self.list).selected.as_deref() == Some(id) {
                CoreError::invalid("This is the active vault. Sync it as such.")
            } else {
                self.not_open(id)
            });
        };
        let Some(relay) = &open.relay else {
            return Ok(Synced {
                synced: false,
                changed: false,
            });
        };
        let outcome = relay.sync_shared(&open.vault, |vault| is_vault(vault, id))?;
        let merge = outcome.merge.filter(|merge| merge.changed_local());
        let changed = merge.is_some();
        let mut memory = guard(&open.status);
        memory.state = Some("ok");
        memory.message = Some(
            if outcome.pushed {
                "Saved to the relay."
            } else {
                "Up to date."
            }
            .to_owned(),
        );
        memory.last_sync_at = Some(now());
        memory.pushed = outcome.pushed;
        if let Some(merge) = merge {
            memory.merged = Some(Merged {
                inserted: merge.inserted,
                updated: merge.updated,
                deleted: merge.deleted,
                conflicts: merge.conflicts.len(),
            });
        }
        Ok(Synced {
            synced: true,
            changed,
        })
    }

    // ---- The end of the open vaults. ----

    /// End the relay calls of the additional vaults, before a close waits for anything.
    pub(super) fn forget_beside(&self) {
        let open: Vec<Arc<Open>> = guard(&self.beside).open.values().cloned().collect();
        for open in open {
            if let Some(relay) = &open.relay {
                relay.forget();
            }
        }
    }

    /// Close every additional vault. The caller holds the vault mutex and closed the active
    /// vault. When that was an additional one, the home vault is the selected one again, with
    /// its relay sync, its status, and the passphrase that `unlock` kept.
    pub(super) fn close_beside(&self) {
        *guard(&self.transfer) = None;
        let (open, away) = {
            let mut beside = guard(&self.beside);
            beside.closings += 1;
            (std::mem::take(&mut beside.open), beside.away.take())
        };
        for open in open.values() {
            open.close();
        }
        let Some(away) = away else {
            return;
        };
        let Some(home) = open.get(&away.home) else {
            return;
        };
        {
            let mut list = guard(&self.list);
            // A new vault was selected meanwhile (an import): it stays.
            if list.selected.as_deref() != Some(&away.active) {
                return;
            }
            list.selected = Some(away.home);
        }
        guard(&self.relay).clone_from(&home.relay);
        *guard(&self.status) = std::mem::take(&mut *guard(&home.status));
        *guard(&self.kept) = guard(&home.kept).take();
    }

    /// `remove_vault` of any vault. An additional vault gets active for it: its relay key
    /// takes this iPhone out of the team, and its file closes before it goes. A removal that
    /// fails changes nothing; one that works closes every vault that was open with it.
    ///
    /// The only copy of a vault goes only with `delete_only_copy`: `force` is about a relay
    /// that does not answer. The check comes before an additional vault gets active.
    pub(super) fn remove_any_vault(
        &self,
        id: &str,
        force: bool,
        delete_only_copy: bool,
    ) -> CoreResult<String> {
        if !delete_only_copy
            && guard(&self.list)
                .get(id)
                .is_some_and(VaultEntry::is_only_copy)
        {
            return Err(CoreError::new(
                "only_copy",
                "This iPhone has the only copy of this vault.",
            ));
        }
        let active = guard(&self.list).selected.clone();
        let was_beside = guard(&self.beside).open.contains_key(id);
        if was_beside {
            self.activate(id)?;
        }
        let removed = {
            let _active = self.hold_active();
            if guard(&self.beside).open.contains_key(id) {
                Err(busy())
            } else {
                self.remove_vault(id, force)
            }
        };
        if let (Err(_), Some(active)) = (&removed, active)
            && was_beside
        {
            let _ = self.activate(&active);
        }
        removed
    }

    /// The list as `phone.json` must have it: AutoFill reads the file, so it names the home
    /// vault as the selected one, also while an additional vault is active.
    pub(super) fn list_for_file(&self) -> PhoneList {
        let beside = guard(&self.beside);
        let mut list = guard(&self.list).clone();
        list.selected = list.selected.map(|active| beside.home_of(&active));
        list
    }
}

/// The error of an opening: a passphrase that no vault can have is a wrong one.
fn opening_error(kind: VaultErrorKind) -> CoreError {
    match kind {
        VaultErrorKind::InvalidInput => VaultErrorKind::WrongKeyOrCorrupt.into(),
        kind => kind.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_ends_with_its_call_also_after_a_panic() {
        assert_eq!(route(), None);
        {
            let _route = Route::to("a");
            assert_eq!(route().as_deref(), Some("a"));
        }
        assert_eq!(route(), None);
        let ended = std::panic::catch_unwind(|| {
            let _route = Route::to("b");
            panic!("synthetic");
        });
        assert!(ended.is_err());
        assert_eq!(route(), None);
    }

    #[test]
    fn every_call_has_one_kind_of_vault() {
        for op in ITEM_OPS {
            assert!(
                !ACTIVE_OPS.contains(op) && !HOLDING_OPS.contains(op),
                "{op}"
            );
        }
    }

    #[test]
    fn a_new_selection_makes_the_home_of_an_earlier_one_void() {
        let beside = Beside {
            away: Some(Away {
                home: "home".to_owned(),
                active: "work".to_owned(),
            }),
            ..Beside::default()
        };
        assert_eq!(beside.home_of("work"), "home");
        assert_eq!(beside.home_of("new"), "new");
    }
}
