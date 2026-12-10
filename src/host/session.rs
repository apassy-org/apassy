//! Vault selection and unlock for the native Mac host.

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::task::{Task, TaskPoll};
use super::unlock::{self, SetupError, TouchIdUnlockError, UnlockKeys, UnlockMethod};
use super::{Host, Topic};
use crate::broker::approvals::CheckMethod;
use crate::native::{AuthCancel, Biometry, NativeHelper};
use crate::owner::model::{ModelError, ModelResult};
use crate::owner::owner_store::{ENDED_BY_SWITCH, require_new_passphrase};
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

    fn leave_vault(&mut self) -> ModelResult<()> {
        if self.session.has_file() {
            // The node records the end of its sessions while the vault is open.
            self.record_remote_sessions_before_lock();
            self.stop_node();
        }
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
