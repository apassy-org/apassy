//! Vault selection and unlock for the native Mac host.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;

use zeroize::Zeroizing;

use super::task::{Task, TaskPoll};
use super::unlock::{self, SetupError, TouchIdUnlockError, UnlockKeys, UnlockMethod};
use super::{Host, Topic};
use crate::broker::approvals::CheckMethod;
use crate::native::{AuthCancel, Biometry, NativeHelper};
use crate::owner::model::{ModelError, ModelResult};
use crate::owner::owner_store::{ENDED_BY_SWITCH, OwnerSession, require_new_passphrase};
use crate::sync::VaultSync;
use crate::vault::Vault;
use crate::vaults::{self, Registry, RegistryError};

/// Folder sync opens a local copy. Resolve aliases before testing the file
/// suffix and any linked folder, including those on removable drives. A registered
/// vault in a cloud folder (egui could add one) opens as before: the start opens it too.
fn is_synced_copy(
    registry: &Registry,
    path: &Path,
    real: &Path,
    registered: bool,
    home: Option<&Path>,
) -> bool {
    let suffix = crate::sync::SYNC_FILE_EXTENSION.trim_start_matches('.');
    let copy_extension = |path: &Path| {
        path.extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|ext| ext.eq_ignore_ascii_case(suffix))
    };
    if !registered && (copy_extension(path) || copy_extension(real)) {
        return true;
    }
    let in_folder = |folder: &Path| {
        path.starts_with(folder)
            || real.starts_with(folder)
            || folder
                .canonicalize()
                .is_ok_and(|folder| real.starts_with(folder))
    };
    if registry
        .entries()
        .iter()
        .filter_map(|entry| entry.sync.as_ref())
        .any(|link| !link.is_relay() && link.folder.is_absolute() && in_folder(&link.folder))
    {
        return true;
    }
    // These are the roots inspected by sync's folder detection. A path
    // comparison is enough even when the provider is offline.
    !registered
        && home.is_some_and(|home| {
            [
                "Library/Mobile Documents",
                "Library/CloudStorage",
                "Dropbox",
            ]
            .iter()
            .any(|folder| {
                path.starts_with(home.join(folder)) || real.starts_with(home.join(folder))
            })
        })
}

#[derive(Default)]
pub(super) struct TouchIdState {
    keychain_ready: bool,
    probe: Option<Task<bool>>,
    setting: Option<CachedSetting>,
}

struct CachedSetting {
    path: PathBuf,
    enabled: bool,
    refresh: Option<Task<bool>>,
}

/// A Touch ID prompt bound to the vault session that requested it.
pub struct TouchIdUnlock {
    helper: NativeHelper,
    path: PathBuf,
    generation: u64,
    account: Option<&'static str>,
}

impl TouchIdUnlock {
    /// Read the keys. Call this without a lock on the host.
    pub fn read(&self, cancel: &AuthCancel) -> Result<UnlockKeys, TouchIdUnlockError> {
        unlock::read_unlock_key_cancellable(&self.helper, &self.path, self.account, Some(cancel))
    }

    /// Remove a key that failed to unlock this vault. Call without the host lock.
    pub fn forget_stale_key(&self, cancel: &AuthCancel) -> ModelError {
        touch_id_error(unlock::forget_stale_key_with(
            &self.helper,
            &self.path,
            Some(cancel),
        ))
    }
}

impl Host {
    /// Open a registered vault or add an external vault to the registry.
    pub fn open_vault(&mut self, path: &Path) -> ModelResult<()> {
        if !path.is_absolute() {
            return Err(error(
                "invalid_input",
                "Enter the absolute path of the vault.",
            ));
        }
        let mut registry = self.registry().clone();
        let real_path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        let registered = registry.find_path(&real_path);
        let home = std::env::home_dir();
        if is_synced_copy(
            &registry,
            path,
            &real_path,
            registered.is_some(),
            home.as_deref(),
        ) {
            return Err(error(
                "synced_copy",
                "Use a Vault from Another Mac to open this synced copy.",
            ));
        }
        let id = match registered {
            Some(entry) => entry.id.clone(),
            None => {
                let name = registry.free_name(&vaults::name_from_path(path));
                registry
                    .add(&name, path, vaults::now())
                    .map_err(registry_error)?
            }
        };
        if self.vault_list.current.as_deref() == Some(&id) {
            // Opening the current file must use its existing file lock.
            self.lock()?;
        } else {
            self.leave_vault()?;
            self.session.open_file(&real_path)?;
        }
        self.refresh_touch_id_setting();
        self.finish_vault_selection(registry, &id)
    }

    /// Create a vault at the registry's default path and unlock it.
    pub fn create_vault(
        &mut self,
        name: &str,
        passphrase: Zeroizing<String>,
        touch_id: bool,
    ) -> ModelResult<()> {
        let mut registry = self.registry().clone();
        let path = registry.new_vault_path(&self.vault_list.data_dir, name);
        let id = registry
            .add(name, &path, vaults::now())
            .map_err(registry_error)?;
        let helper = if touch_id {
            if !self.touch_id_available() {
                return Err(error("unavailable", "Touch ID unlock is unavailable."));
            }
            Some(self.unlock_helper()?.clone())
        } else {
            None
        };
        require_new_passphrase(&passphrase)?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(vaults::vaults_dir(&self.vault_list.data_dir))
            .map_err(|_| error("internal", "Apassy cannot create the vault folder."))?;
        self.leave_vault()?;
        self.session.create_file(&path, &passphrase)?;
        self.touch_id.setting = None;
        self.finish_vault_selection(registry, &id)?;
        let Some(helper) = helper else {
            return self.unlock_vault(&passphrase);
        };
        // Wait until the store completes before a setting read can see the new item.
        self.session.unlock(&passphrase)?;
        self.notices().set_epoch(self.session.epoch());
        (self.waker)(Topic::Session);
        let setup =
            unlock::turn_on(&helper, &self.session.shared_vault(), passphrase).map_err(|err| {
                let code = match err {
                    SetupError::WrongPassphrase => "wrong_key",
                    SetupError::EmptyPassphrase => "invalid_input",
                    SetupError::VaultLocked => "vault_locked",
                    SetupError::Failed(_)
                    | SetupError::KeychainUnavailable
                    | SetupError::TouchIdUnavailable(_) => "unavailable",
                };
                error(code, err.message())
            });
        if setup.is_ok() {
            self.touch_id.setting = Some(CachedSetting {
                path: self.session.vault_path().unwrap_or(path),
                enabled: true,
                refresh: None,
            });
        }
        self.refresh_touch_id_setting();
        setup
    }

    /// Make the listed vault `id` the active one without its passphrase (design R9). `next`
    /// has it unlocked: the owner opened it beside the active vault, where no agent could
    /// reach it. Only an explicit choice of the owner may call this, because the agents of
    /// that vault can use it from now on.
    ///
    /// For everything that follows the active vault, this is a lock and an unlock: owner
    /// checks, waiting requests, runs, the node, the browser, the account, and shown values
    /// of the earlier vault end. The owner window does not go on, and the time of auto-lock
    /// does. The Host lock is held for the whole switch, so a lock comes before or after it.
    ///
    /// Returns the earlier vault, still unlocked, in a session that no part of the host
    /// uses. `None`: it could not start a new session, so it locked. After an error, `next`
    /// still has its vault and the active vault did not change.
    pub fn activate_unlocked_vault(
        &mut self,
        id: &str,
        next: &mut OwnerSession,
    ) -> ModelResult<Option<OwnerSession>> {
        self.refuse_while_locking()?;
        if self.session.is_locked() {
            return Err(error("vault_locked", "Unlock the vault first."));
        }
        if next.is_locked() {
            return Err(error("vault_locked", "This vault is locked."));
        }
        let mut registry = self.registry().clone();
        let listed = registry.get(id).map(|entry| entry.path.clone());
        let (Some(listed), Some(path)) = (listed, next.vault_path()) else {
            return Err(not_listed());
        };
        if listed.canonicalize().ok().as_ref() != Some(&path) {
            return Err(not_listed());
        }
        if is_synced_copy(&registry, &listed, &path, true, None) {
            return Err(error(
                "synced_copy",
                "Use a Vault from Another Mac to open this synced copy.",
            ));
        }
        // The last step that can fail comes before the first one that changes the session.
        registry
            .mark_opened(id, vaults::now())
            .map_err(registry_error)?;
        registry
            .save(&self.vault_list.data_dir)
            .map_err(registry_error)?;
        let Some(mut vault) = take_vault(next) else {
            return Err(error("vault_locked", "This vault is locked."));
        };
        // The broker never sees the vault without the end of the access time. The next poll
        // replaces it.
        let expiry = self.session.with_vault(|open| open.access_expiry());
        vault.set_access_expiry(expiry.flatten());

        // The node records the end of its sessions while the vault is open.
        self.record_remote_sessions_before_lock();
        self.stop_node();
        self.connect_session().carry_key();
        let released = self.release_active_vault();
        // The slot is empty now, so this ends the services and has no vault to lock.
        let _ = self.lock_ending_runs(ENDED_BY_SWITCH);

        // The path of the vault list, as at the start: the shells compare the two.
        self.session.install(vault, listed);
        self.vault_list.registry = registry;
        self.mark_vault_opened(id);
        self.sync_track_open_vault();
        self.refresh_touch_id_setting();
        self.notices().set_epoch(self.session.epoch());
        (self.waker)(Topic::Session);
        Ok(released)
    }

    /// Take the unlocked active vault out of the slot that the broker and every service
    /// share, and give it a new session of its own. `None` when it locked instead.
    fn release_active_vault(&mut self) -> Option<OwnerSession> {
        let path = self.session.location()?.to_path_buf();
        let mut vault = take_vault(&self.session)?;
        let _ = vault.end_waits(ENDED_BY_SWITCH);
        // As the step before a lock: a relay gets the change after the next activation.
        if let Some((id, sync @ VaultSync::Folder(_))) = self.sync_current() {
            let result = sync.sync(&mut vault);
            self.sync.worker.record(&id, &sync, &result);
        }
        // A vault that failed is locked, and the drop releases its file.
        vault.renew_session().ok()?;
        let mut released = OwnerSession::new();
        released.install(vault, path);
        Some(released)
    }

    fn leave_vault(&mut self) -> ModelResult<()> {
        if self.session.has_file() {
            // The node records the end of its sessions while the vault is open.
            self.record_remote_sessions_before_lock();
            self.stop_node();
        }
        self.connect_session().carry_key();
        self.lock_ending_runs(ENDED_BY_SWITCH)
    }

    fn finish_vault_selection(&mut self, registry: Registry, id: &str) -> ModelResult<()> {
        self.vault_list.registry = registry;
        self.mark_vault_opened(id);
        self.sync_track_open_vault();
        (self.waker)(Topic::Session);
        self.registry()
            .save(&self.vault_list.data_dir)
            .map_err(registry_error)
    }

    /// A lock click pushes the last change: an unlock waits for the lock. The vault of
    /// a push that ended without its last step goes back first.
    pub fn refuse_while_locking(&mut self) -> ModelResult<()> {
        self.settle_lock_push();
        self.locking_refusal()
    }

    fn locking_refusal(&self) -> ModelResult<()> {
        if self.lock_is_pushing() {
            return Err(error("busy", "Apassy is locking. Try again in a moment."));
        }
        Ok(())
    }

    /// Unlock the selected vault with a passphrase.
    pub fn unlock_vault(&mut self, passphrase: &str) -> ModelResult<()> {
        self.refuse_while_locking()?;
        let was_locked = self.session.is_locked();
        self.notices().set_epoch(None);
        let result = self.session.unlock(passphrase);
        self.notices().set_epoch(self.session.epoch());
        if result.is_ok() {
            self.refresh_touch_id_setting();
        }
        if result.is_ok() || was_locked != self.session.is_locked() {
            (self.waker)(Topic::Session);
        }
        result
    }

    /// The helper can use Touch ID and has the entitlements to store an unlock key.
    pub fn touch_id_available(&self) -> bool {
        self.touch_id.keychain_ready
            && self.native_state().and_then(|state| state.biometry) == Some(Biometry::Available)
    }

    /// The selected vault has a Touch ID unlock key.
    pub fn touch_id_unlock_enabled(&self) -> bool {
        self.touch_id
            .setting
            .as_ref()
            .is_some_and(|setting| setting.enabled)
    }

    pub(super) fn probe_touch_id_keychain(&mut self) {
        if let Some(helper) = self.helper.clone() {
            self.touch_id.probe = Some(Task::spawn_waking(
                &self.waker,
                Topic::Settings,
                move || {
                    helper
                        .ping_keychain()
                        .is_ok_and(|info| info.keychain_access_group.is_some())
                },
            ));
        }
    }

    /// Record a successful explicit keychain write, superseding an older read.
    pub(super) fn note_touch_id_setting(&mut self, enabled: bool) {
        self.touch_id.setting = self.session.vault_path().map(|path| CachedSetting {
            path,
            enabled,
            refresh: None,
        });
        (self.waker)(Topic::Session);
    }

    pub(super) fn refresh_touch_id_setting(&mut self) {
        let Some((helper, path)) = self.helper.clone().zip(self.session.vault_path()) else {
            self.touch_id.setting = None;
            return;
        };
        let setting = self.touch_id.setting.get_or_insert_with(|| CachedSetting {
            path: path.clone(),
            enabled: false,
            refresh: None,
        });
        if setting.path != path {
            *setting = CachedSetting {
                path: path.clone(),
                enabled: false,
                refresh: None,
            };
        }
        if setting.refresh.is_none() {
            setting.refresh = Some(Task::spawn_waking(&self.waker, Topic::Session, move || {
                unlock::read_setting(&helper, &path).method == UnlockMethod::TouchId
            }));
        }
    }

    pub(super) fn poll_touch_id(&mut self) {
        if let Some(probe) = &self.touch_id.probe {
            match probe.poll() {
                TaskPoll::Waiting => {}
                TaskPoll::Done(ready) => {
                    self.touch_id.keychain_ready = ready;
                    self.touch_id.probe = None;
                }
                TaskPoll::Lost => self.touch_id.probe = None,
            }
        }
        if let Some(setting) = &mut self.touch_id.setting
            && let Some(refresh) = &setting.refresh
        {
            match refresh.poll() {
                TaskPoll::Waiting => {}
                TaskPoll::Done(enabled) => {
                    setting.enabled = enabled;
                    setting.refresh = None;
                }
                TaskPoll::Lost => setting.refresh = None,
            }
        }
    }

    /// Take the data for a Touch ID prompt. An unlocked vault needs no prompt.
    pub fn begin_touch_id_unlock(&self) -> ModelResult<Option<TouchIdUnlock>> {
        self.locking_refusal()?;
        let path = self
            .session
            .vault_path()
            .ok_or_else(|| error("no_vault", "No vault is open."))?;
        if !self.session.is_locked() {
            return Ok(None);
        }
        let helper = self.unlock_helper()?.clone();
        let generation = self.session.owner_window.generation();
        let connect = self.connect_session();
        let account = connect
            .store()
            .and_then(|store| store.keychain_account())
            .filter(|_| connect.has_account());
        connect.drop_offered();
        Ok(Some(TouchIdUnlock {
            helper,
            path,
            generation,
            account,
        }))
    }

    /// Apply the prompt result only to the vault session that requested it.
    pub fn finish_touch_id_unlock(
        &mut self,
        ticket: &TouchIdUnlock,
        keys: Result<UnlockKeys, TouchIdUnlockError>,
    ) -> ModelResult<()> {
        self.refuse_while_locking()?;
        if self.session.owner_window.generation() != ticket.generation {
            return Err(error(
                "owner_check_changed",
                "The vault session changed during unlock. Confirm again.",
            ));
        }
        let (key, account_key) = match keys {
            Ok(keys) => keys,
            Err(err) => {
                if matches!(
                    err,
                    TouchIdUnlockError::BiometryChanged
                        | TouchIdUnlockError::NotSetUp
                        | TouchIdUnlockError::StaleKey
                ) {
                    self.disable_cached_touch_id();
                }
                return Err(touch_id_error(err));
            }
        };
        let result =
            self.session
                .unlock_checked(&key, Some(ticket.generation), CheckMethod::TouchId);
        drop(key);
        match result {
            Ok(()) => {
                self.notices().set_epoch(self.session.epoch());
                if let Some((account_key, epoch)) = account_key.zip(self.session.epoch()) {
                    let connect = self.connect_session();
                    connect.offer_key(account_key);
                    connect.open_offered(epoch);
                }
                self.refresh_touch_id_setting();
                (self.waker)(Topic::Session);
                Ok(())
            }
            Err(err) => {
                if err.code == "wrong_key" {
                    self.disable_cached_touch_id();
                }
                Err(err)
            }
        }
    }

    fn disable_cached_touch_id(&mut self) {
        self.touch_id.setting = None;
        (self.waker)(Topic::Session);
    }

    fn unlock_helper(&self) -> ModelResult<&NativeHelper> {
        self.helper
            .as_ref()
            .ok_or_else(|| error("unavailable", unlock::HELPER_MISSING_NOTE))
    }
}

/// Empty the slot of `session`.
fn take_vault(session: &OwnerSession) -> Option<Vault> {
    let slot = session.shared_vault();
    let mut vault = slot.lock().unwrap_or_else(PoisonError::into_inner);
    vault.take()
}

fn not_listed() -> ModelError {
    error("not_found", "This vault is not in the vault list.")
}

fn error(code: &'static str, message: impl Into<String>) -> ModelError {
    ModelError {
        code,
        message: message.into(),
    }
}

fn registry_error(err: RegistryError) -> ModelError {
    let code = match err {
        RegistryError::InvalidName | RegistryError::InvalidPath | RegistryError::Full => {
            "invalid_input"
        }
        RegistryError::NameTaken(_) | RegistryError::AlreadyListed(_) => "already_exists",
        RegistryError::NotFound => "not_found",
        _ => "internal",
    };
    error(code, err.to_string())
}

fn touch_id_error(err: TouchIdUnlockError) -> ModelError {
    let code = match err {
        TouchIdUnlockError::Cancelled => "cancelled",
        TouchIdUnlockError::BiometryChanged
        | TouchIdUnlockError::NotSetUp
        | TouchIdUnlockError::UsePassphrase
        | TouchIdUnlockError::StaleKey => "needs_passphrase",
        TouchIdUnlockError::Unavailable(_) | TouchIdUnlockError::Failed(_) => "unavailable",
    };
    error(code, err.message())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::NativeState;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    #[test]
    fn host_touch_id_availability_uses_the_keychain_helpers_entitlement() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("helper");
        let keychain = dir.path().join("keychain");
        for (path, group) in [(&main, "null"), (&keychain, "\"test.apassy\"")] {
            std::fs::write(
                path,
                format!(
                    "#!/bin/sh\nread -r request\n[ \"$request\" = '{{\"cmd\":\"ping\"}}' ] || exit 1\necho '{{\"ok\":true,\"protocol\":1,\"helper_version\":\"test\",\"biometry\":\"available\",\"keychain_access_group\":{group}}}'\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let helper = NativeHelper::with_paths(main, keychain);
        let info = helper.ping().unwrap();
        assert!(info.keychain_access_group.is_none());

        let mut host = Host::idle();
        host.set_native_state(NativeState {
            biometry: Some(info.biometry),
            problem: None,
        });
        host.helper = Some(helper);
        let (send, topics) = mpsc::channel();
        host.set_waker(Arc::new(move |topic| send.send(topic).unwrap()));
        assert!(!host.touch_id_available());
        host.probe_touch_id_keychain();
        assert_eq!(
            topics.recv_timeout(Duration::from_secs(5)).unwrap(),
            Topic::Settings
        );
        host.poll_touch_id();
        assert!(host.touch_id_available());
        host.set_native_state(NativeState::default());
        assert!(!host.touch_id_available());
    }

    #[test]
    fn host_touch_id_result_cannot_unlock_a_different_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        host.load_vault_list(dir.path().to_path_buf(), false);
        let passphrase = "synthetic-passphrase";
        host.create_vault("A", passphrase.to_owned().into(), false)
            .unwrap();
        host.lock().unwrap();
        host.helper = Some(NativeHelper::with_paths(
            dir.path().join("missing"),
            dir.path().join("missing"),
        ));
        let ticket = host.begin_touch_id_unlock().unwrap().unwrap();

        host.create_vault("B", passphrase.to_owned().into(), false)
            .unwrap();
        host.lock().unwrap();
        let err = host
            .finish_touch_id_unlock(&ticket, Ok((passphrase.to_owned().into(), None)))
            .unwrap_err();
        assert_eq!(err.code, "owner_check_changed");
        assert!(host.session.is_locked());
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;
    use crate::broker::approvals::OwnerFrequency;
    use crate::vault::{ActivityDecision, NewActivity};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const PASS: &str = "synthetic-passphrase";

    /// "B" is active and unlocked. The session has "A" unlocked beside it.
    fn two_vaults(dir: &Path) -> (Host, String, OwnerSession) {
        let mut host = Host::idle();
        host.load_vault_list(dir.to_path_buf(), false);
        host.session
            .owner_window
            .configure(OwnerFrequency::UntilLock);
        host.session.owner_window.observe(true);
        for name in ["A", "B"] {
            host.create_vault(name, PASS.to_owned().into(), false)
                .unwrap();
        }
        let (id, path) = listed(&host, "A");
        let mut beside = OwnerSession::new();
        beside.open_file(&path).unwrap();
        beside.unlock(PASS).unwrap();
        (host, id, beside)
    }

    fn listed(host: &Host, name: &str) -> (String, PathBuf) {
        let entry = host
            .registry()
            .entries()
            .iter()
            .find(|entry| entry.name == name)
            .unwrap();
        (entry.id.clone(), entry.path.clone())
    }

    #[test]
    fn an_unlocked_vault_becomes_active_and_the_earlier_session_ends() {
        let dir = tempfile::tempdir().unwrap();
        let (mut host, id, mut beside) = two_vaults(dir.path());
        let slot = host.session.shared_vault();
        let earlier = host.session.epoch().unwrap();
        let beside_epoch = beside.epoch();
        let (ticket, _) = host.session.owner_window.ticket(earlier).unwrap();
        let worker = host.session.worker().unwrap();
        let delivery = host.session.with_vault(|v| v.delivery_fence()).unwrap();
        host.session
            .with_vault(|vault| {
                vault.start_wait(&NewActivity {
                    agent_id: None,
                    agent_name: "Synthetic agent".into(),
                    item_id: None,
                    operation: "run".into(),
                    decision: ActivityDecision::Deny,
                    reason: "Synthetic purpose".into(),
                })
            })
            .unwrap()
            .unwrap();
        assert!(ticket.valid());

        let released = host
            .activate_unlocked_vault(&id, &mut beside)
            .unwrap()
            .expect("the earlier vault stays unlocked");
        // One active vault, in the slot that the broker has.
        assert!(Arc::ptr_eq(&slot, &host.session.shared_vault()));
        assert_eq!(host.session.epoch(), beside_epoch);
        assert_eq!(host.registry().last_used_id(), Some(id.as_str()));
        assert_eq!(host.vault_list.current.as_deref(), Some(id.as_str()));
        assert!(beside.is_locked(), "one session has the vault");

        assert!(!ticket.valid());
        assert!(host.session.owner_window.ticket(earlier).is_none());
        assert!(
            host.session
                .owner_window
                .ticket(beside_epoch.unwrap())
                .is_none(),
            "the switch is no owner check"
        );
        assert_eq!(delivery.deliver(|| ()), None);
        assert!(worker.with_vault(|_| ()).is_err());

        assert!(!released.is_locked());
        assert_ne!(released.epoch(), Some(earlier));
        let rows = released
            .with_vault(|vault| vault.recent_activity(5))
            .unwrap()
            .unwrap();
        assert!(rows.iter().any(|row| row.reason.contains(ENDED_BY_SWITCH)));
    }

    #[test]
    fn a_switch_takes_the_connect_key_along_and_a_lock_ends_that() {
        use crate::connect::{AccountSigner, DeviceKeyStore, account_file, vault_key};

        let dir = tempfile::tempdir().unwrap();
        let (mut host, a, mut beside) = two_vaults(dir.path());
        let store = Arc::new(vault_key::VaultKeyStore::new(
            host.session.shared_vault(),
            dir.path(),
            None,
        ));
        host.configure_connect(Some(store.clone()), Some(dir.path().to_path_buf()));
        let signer = AccountSigner::open_or_create(store.as_ref()).unwrap();
        let pending = account_file(dir.path()).with_file_name("pending-recovery.json");
        std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
        std::fs::write(
            &pending,
            serde_json::json!({ "public_key": signer.public_key_b64u() }).to_string(),
        )
        .unwrap();

        // To a vault that is open beside, and to one that opens in place of the active one.
        host.activate_unlocked_vault(&a, &mut beside).unwrap();
        assert!(store.read().unwrap().is_some());
        host.create_vault("C", PASS.to_owned().into(), false)
            .unwrap();
        assert!(store.read().unwrap().is_some());

        // The key waits at the unlock screen of A, and the lock ends the wait.
        let (_, path) = listed(&host, "A");
        host.open_vault(&path).unwrap();
        host.lock().unwrap();
        host.create_vault("D", PASS.to_owned().into(), false)
            .unwrap();
        assert!(store.read().unwrap().is_none());
    }

    #[test]
    fn a_vault_can_go_back_and_forth_and_no_earlier_session_returns() {
        let dir = tempfile::tempdir().unwrap();
        let (mut host, a, mut beside) = two_vaults(dir.path());
        let (b, _) = listed(&host, "B");
        let first = host.session.epoch().unwrap();
        let worker = host.session.worker().unwrap();
        let mut released = host
            .activate_unlocked_vault(&a, &mut beside)
            .unwrap()
            .unwrap();
        host.activate_unlocked_vault(&b, &mut released)
            .unwrap()
            .unwrap();
        assert_eq!(host.vault_list.current.as_deref(), Some(b.as_str()));
        assert_ne!(host.session.epoch(), Some(first));
        assert!(worker.with_vault(|_| ()).is_err());
    }

    #[test]
    fn the_time_of_auto_lock_goes_on_in_the_new_active_vault() {
        let dir = tempfile::tempdir().unwrap();
        let (mut host, id, mut beside) = two_vaults(dir.path());
        let ended = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&ended);
        host.session.with_vault(|vault| {
            vault.set_access_expiry(Some(Arc::new(move || signal.load(Ordering::SeqCst))));
        });
        let released = host
            .activate_unlocked_vault(&id, &mut beside)
            .unwrap()
            .unwrap();
        assert!(!host.session.is_locked());
        ended.store(true, Ordering::SeqCst);
        assert!(host.session.is_locked());
        host.poll();
        assert!(host.session.is_locked());
        // The owner of this session locks it (`multi_vault.rs`).
        assert!(!released.is_locked());
    }

    #[test]
    fn a_refused_activation_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut host, id, mut beside) = two_vaults(dir.path());
        let (b, _) = listed(&host, "B");
        let active = host.session.epoch();
        // The ID of another vault, and an ID that is not in the list.
        for wrong in [b.as_str(), "unknown"] {
            let refused = host.activate_unlocked_vault(wrong, &mut beside);
            assert_eq!(refused.unwrap_err().code, "not_found");
            assert_eq!(host.session.epoch(), active);
            assert!(!beside.is_locked());
        }

        // The access time ended, and the poll did not lock the vault yet.
        host.session
            .with_vault(|vault| vault.set_access_expiry(Some(Arc::new(|| true))));
        let refused = host.activate_unlocked_vault(&id, &mut beside);
        assert_eq!(refused.unwrap_err().code, "vault_locked");
        assert!(!beside.is_locked());
        host.lock().unwrap();
        let refused = host.activate_unlocked_vault(&id, &mut beside);
        assert_eq!(refused.unwrap_err().code, "vault_locked");
        host.unlock_vault(PASS).unwrap();
        beside.lock().unwrap();
        let refused = host.activate_unlocked_vault(&id, &mut beside);
        assert_eq!(refused.unwrap_err().code, "vault_locked");
        assert_eq!(host.vault_list.current.as_deref(), Some(b.as_str()));
        assert!(!host.session.is_locked());
    }
}

#[cfg(test)]
mod synced_copy_tests {
    use super::*;

    #[test]
    fn a_registered_vault_in_a_cloud_folder_is_not_a_synced_copy() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("Dropbox/Work.db");
        let mut registry = Registry::default();
        assert!(is_synced_copy(
            &registry,
            &path,
            &path,
            false,
            Some(home.path())
        ));
        registry.add("Work", &path, vaults::now()).unwrap();
        assert!(!is_synced_copy(
            &registry,
            &path,
            &path,
            true,
            Some(home.path())
        ));
        // An unregistered file in another cloud folder stays refused.
        let icloud = home
            .path()
            .join("Library/Mobile Documents/com~apple~CloudDocs/Other.db");
        assert!(is_synced_copy(
            &registry,
            &icloud,
            &icloud,
            false,
            Some(home.path())
        ));
    }
}
