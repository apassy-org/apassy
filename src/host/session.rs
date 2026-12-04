//! Vault selection and unlock for the native Mac host.

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use zeroize::Zeroizing;

use super::unlock::{self, SetupError, TouchIdUnlockError, UnlockMethod};
use super::{Host, Topic};
use crate::broker::approvals::CheckMethod;
use crate::native::{Biometry, NativeHelper};
use crate::owner::model::{ModelError, ModelResult};
use crate::vaults::{self, Registry, RegistryError};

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
        let id = match registry.find_path(path) {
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
            self.session.open_file(path)?;
        }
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
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(vaults::vaults_dir(&self.vault_list.data_dir))
            .map_err(|_| error("internal", "Apassy cannot create the vault folder."))?;
        self.session.create_file(&path, &passphrase)?;
        self.finish_vault_selection(registry, &id)?;
        self.unlock_vault(&passphrase)?;
        if let Some(helper) = helper {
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
            })?;
        }
        Ok(())
    }

    fn finish_vault_selection(&mut self, registry: Registry, id: &str) -> ModelResult<()> {
        self.end_waiting_runs();
        self.invalidate_browser_bypass();
        self.stop_companion();
        if let Some(questions) = &self.questions {
            questions.forget();
        }
        self.connect_session().close();
        self.vault_list.registry = registry;
        self.mark_vault_opened(id);
        self.sync_track_open_vault();
        (self.waker)(Topic::Session);
        self.registry()
            .save(&self.vault_list.data_dir)
            .map_err(registry_error)
    }

    /// Unlock the selected vault with a passphrase.
    pub fn unlock_vault(&mut self, passphrase: &str) -> ModelResult<()> {
        let was_locked = self.session.is_locked();
        let result = self.session.unlock(passphrase);
        if result.is_ok() || was_locked != self.session.is_locked() {
            (self.waker)(Topic::Session);
        }
        result
    }

    /// The helper can use Touch ID and has the entitlements to store an unlock key.
    pub fn touch_id_available(&self) -> bool {
        self.helper
            .as_ref()
            .and_then(|helper| helper.ping().ok())
            .is_some_and(|info| {
                info.biometry == Biometry::Available && info.keychain_access_group.is_some()
            })
    }

    /// The selected vault has a Touch ID unlock key.
    pub fn touch_id_unlock_enabled(&self) -> bool {
        self.helper
            .as_ref()
            .zip(self.session.vault_path())
            .is_some_and(|(helper, path)| {
                unlock::read_setting(helper, &path).method == UnlockMethod::TouchId
            })
    }

    /// Read the unlock key through the existing helper and bind the check to the session.
    pub fn unlock_vault_with_touch_id(&mut self) -> ModelResult<()> {
        let path = self
            .session
            .vault_path()
            .ok_or_else(|| error("no_vault", "No vault is open."))?;
        if !self.session.is_locked() {
            return Ok(());
        }
        let helper = self.unlock_helper()?.clone();
        let generation = self.session.owner_window.generation();
        let connect = self.connect_session();
        let also = connect
            .store()
            .and_then(|store| store.keychain_account())
            .filter(|_| connect.has_account());
        connect.drop_offered();
        let (key, account_key) =
            unlock::read_unlock_key_with(&helper, &path, also).map_err(touch_id_error)?;
        let result = self
            .session
            .unlock_checked(&key, Some(generation), CheckMethod::TouchId);
        drop(key);
        match result {
            Ok(()) => {
                if let Some((account_key, epoch)) = account_key.zip(self.session.epoch()) {
                    connect.offer_key(account_key);
                    connect.open_offered(epoch);
                }
                (self.waker)(Topic::Session);
                Ok(())
            }
            Err(err) if err.code == "wrong_key" => {
                Err(touch_id_error(unlock::forget_stale_key(&helper, &path)))
            }
            Err(err) => Err(err),
        }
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
