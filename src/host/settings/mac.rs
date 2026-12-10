use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError, Weak};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::broker::approvals::{
    CheckMethod, LocalWindowSource, OwnerAction, OwnerAuthError, OwnerFrequency, OwnerProof,
};
use crate::broker::model_server::{InstallState, ModelServer, ServerState};
use crate::broker::{learning, route_diagnostics};
use crate::host::auto_lock::LockPolicy;
use crate::host::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use crate::host::unlock::{self, SetupError};
use crate::host::{Host, Topic};
use crate::native::{AuthCancel, NativeError, NativeHelper};
use crate::owner::{
    model::{ModelError, ModelResult},
    owner_store::OwnerSession,
};
use crate::vault::PatternState;
use crate::vaults::{self, RegistryError};

use super::{local_day_bounds, remove_touch_id_key};

/// The local CLI only opens a sheet. The vault does not change until the
/// owner submits the sheet with the backup passphrase.
pub struct RestoreInbox(Arc<Mutex<Option<PathBuf>>>);

type SharedVaultSlot = std::sync::Mutex<Option<crate::vault::Vault>>;
type RestoreRoutes = Vec<(Weak<SharedVaultSlot>, Weak<Mutex<Option<PathBuf>>>)>;
static RESTORE_ROUTES: Mutex<RestoreRoutes> = Mutex::new(Vec::new());

impl RestoreInbox {
    pub fn register(host: &Host) -> Self {
        let route = Arc::new(Mutex::new(None));
        let slot = Arc::downgrade(&host.session.shared_vault());
        let mut routes = RESTORE_ROUTES
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        routes.retain(|(vault, inbox)| !vault.ptr_eq(&slot) && inbox.strong_count() != 0);
        routes.push((slot, Arc::downgrade(&route)));
        Self(route)
    }

    pub fn take(&self) -> Option<PathBuf> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

impl Host {
    /// Queue the path for the native Settings window after the CLI validates its caller.
    pub fn request_restore_sheet(&self, path: PathBuf) -> ModelResult<()> {
        require_absolute(&path)?;
        if path.to_str().is_none() {
            return Err(error("invalid_input", "The backup path must use UTF-8."));
        }
        let vault = Arc::downgrade(&self.session.shared_vault());
        let route = {
            let routes = RESTORE_ROUTES
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            routes
                .iter()
                .find(|(slot, _)| slot.ptr_eq(&vault))
                .and_then(|(_, inbox)| inbox.upgrade())
        }
        .ok_or_else(|| error("unavailable", "The Restore sheet is unavailable."))?;
        *route.lock().unwrap_or_else(PoisonError::into_inner) = Some(path);
        (self.waker)(Topic::Tools);
        Ok(())
    }
}

const ALWAYS_ASKS: &str = "Production asks the first time in each project, then Apassy checks each run. Deleting asks every time.";

#[derive(Default)]
struct Watch {
    next: Option<Instant>,
    status: Option<(ApprovalStatus, InstallState, bool)>,
}

pub struct SettingsDesk {
    prompt: Arc<OwnerPrompt>,
    watch: Mutex<Watch>,
    mutation: Mutex<()>,
}

impl SettingsDesk {
    pub fn new(prompt: Arc<OwnerPrompt>) -> Self {
        Self {
            prompt,
            watch: Mutex::default(),
            mutation: Mutex::new(()),
        }
    }

    pub fn set_visible(&self, visible: bool) {
        let mut watch = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
        watch.next = visible.then(Instant::now);
        watch.status = None;
    }

    pub fn tick(&self, host: &Host) {
        let mut watch = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if watch.next.is_some_and(|next| now >= next) {
            watch.next = Some(now + Duration::from_secs(2));
            let (install, cancelling) = install_state(host);
            let status = (approval_status(host), install, cancelling);
            if watch.status.replace(status.clone()).as_ref() != Some(&status) {
                drop(watch);
                (host.waker)(Topic::Settings);
            }
        }
    }

    pub fn snapshot(&self, host: &Host) -> Value {
        let status = approval_status(host);
        let (install, cancelling) = install_state(host);
        let now = learning::now();
        let day = local_day_bounds(now);
        let (today, reasons, patterns, vault) = if host.session.epoch().is_some() {
            let shared = host.session.shared_vault();
            let guard = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let vault = guard.as_ref().filter(|vault| !vault.is_locked());
            let today = vault.zip(day).and_then(|(vault, (start, end))| vault.bouncer_counts(start, end).ok()).map(|counts| {
                json!({"by_apassy": counts.by_model, "asked": counts.asked, "failed": counts.failed})
            });
            let patterns = vault
                .and_then(|vault| vault.patterns().ok())
                .map(|patterns| {
                    let mut active = 0;
                    let mut learning = 0;
                    for pattern in patterns {
                        match pattern.state(now) {
                            PatternState::Active => active += 1,
                            PatternState::Learning { .. } => learning += 1,
                            PatternState::Blocked | PatternState::Expired => {}
                        }
                    }
                    json!({"active": active, "learning": learning})
                });
            let reasons = vault.map(|_| {
                route_diagnostics::snapshot()
                    .top_reasons()
                    .iter()
                    .map(|(reason, count)| json!({"text": reason.headline(), "count": count}))
                    .collect::<Vec<_>>()
            });
            let selected = vault
                .and(host.vault_list.current.as_deref())
                .and_then(|id| host.registry().get(id))
                .map(|entry| json!({"name": entry.name, "can_back_up": true}));
            (today, reasons, patterns, selected)
        } else {
            (None, None, None, None)
        };
        let storable = policy_helper(host).is_ok();
        json!({
            "security": {
                "touch_id_unlock": {
                    "available": host.touch_id_available(),
                    "on": host.touch_id_unlock_enabled(),
                },
                "lock_after": {
                    "value": host.auto_lock.policy.code(),
                    "storable": storable,
                    "options": LockPolicy::ALL.map(|value| json!({"code": value.code(), "label": value.label()})),
                },
                "ask_touch_id": {
                    "value": host.session.owner_window.policy().code(),
                    "storable": storable,
                    "options": OwnerFrequency::ALL.map(|value| json!({"code": value.code(), "label": value.label()})),
                }
            },
            "approvals": {
                "state": status.state, "text": status.text,
                "can_start": status.can_start && !matches!(install, InstallState::Installing { .. }) && !cancelling,
                "can_stop": status.can_stop,
                "install": install_view(&install, cancelling),
                "today": today, "reasons": reasons, "learning": patterns, "always_asks": ALWAYS_ASKS,
            },
            "vault": vault,
            "notifications": notifications(host),
        })
    }

    // Keep settings writes ordered without blocking snapshots or other Host callers.
    fn begin_mutation(&self) -> ModelResult<MutexGuard<'_, ()>> {
        match self.mutation.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(err)) => Ok(err.into_inner()),
            Err(TryLockError::WouldBlock) => Err(busy()),
        }
    }

    pub fn set_lock_after(&self, host: &Mutex<Host>, value: &str) -> ModelResult<()> {
        let policy = LockPolicy::parse(value).ok_or_else(invalid_policy)?;
        let _mutation = self.begin_mutation()?;
        let (helper, old) = {
            let host = lock(host)?;
            if host.auto_lock.busy() {
                return Err(busy());
            }
            (policy_helper(&host)?.clone(), host.auto_lock.policy)
        };
        helper.auto_lock_write(policy).map_err(|_| {
            error(
                "unavailable",
                "Apassy could not save the auto-lock setting.",
            )
        })?;
        let mut host = lock(host)?;
        if host.auto_lock.policy != old {
            let current = host.auto_lock.policy;
            drop(host);
            if helper.auto_lock_write(current).is_err() {
                tracing::warn!("Could not restore the previous auto-lock policy.");
            }
            return Err(changed());
        }
        host.auto_lock.policy = policy;
        (host.waker)(Topic::Settings);
        Ok(())
    }

    pub fn set_owner_frequency(
        &self,
        host: &Mutex<Host>,
        old: &str,
        value: &str,
    ) -> ModelResult<&'static str> {
        let old = OwnerFrequency::parse(old).ok_or_else(invalid_policy)?;
        let new = OwnerFrequency::parse(value).ok_or_else(invalid_policy)?;
        let _mutation = self.begin_mutation()?;
        {
            let host = lock(host)?;
            if host.frequency_read.is_some() {
                return Err(busy());
            }
            if host.session.owner_window.policy() != old {
                return Err(changed());
            }
            if policy_helper(&host).is_err() {
                host.session
                    .owner_window
                    .configure(OwnerFrequency::EveryTime);
                (host.waker)(Topic::Settings);
                return Err(error(
                    "unavailable",
                    "Apassy cannot save this setting. Every time is active.",
                ));
            }
        }
        let action = OwnerAction::ChangeOwnerFrequency { old, new };
        let (epoch, mut proof) = self.authorize(host, &action)?;
        let helper = {
            let host = lock(host)?;
            if host.session.epoch() != Some(epoch) || host.session.owner_window.policy() != old {
                return Err(changed());
            }
            policy_helper(&host)?.clone()
        };
        let seed = proof.take_window_seed();
        proof.check(&action, &epoch).map_err(|_| changed())?;
        helper
            .owner_policy_write(new)
            .map_err(|_| owner_policy_unavailable())?;
        let host = lock(host)?;
        let window = &host.session.owner_window;
        if host.session.epoch() != Some(epoch) || window.policy() != old {
            let current = window.policy();
            drop(host);
            if helper.owner_policy_write(current).is_err() {
                tracing::warn!("Could not restore the previous owner-check policy.");
            }
            return Err(changed());
        }
        window.configure(new);
        if let Some(seed) = seed {
            seed.apply();
        }
        (host.waker)(Topic::Settings);
        Ok(new.code())
    }

    fn authorize(
        &self,
        host: &Mutex<Host>,
        action: &OwnerAction,
    ) -> ModelResult<([u8; 32], OwnerProof)> {
        let (gate, epoch, slot) = {
            let host = lock(host)?;
            (
                host.owner_gate(),
                unlocked_epoch(&host)?,
                host.session.shared_vault(),
            )
        };
        if let Some(proof) = gate.reuse_local(action.clone(), LocalWindowSource::LocalOwner) {
            return Ok((epoch, proof));
        }
        if self.prompt.busy() {
            return Err(busy());
        }
        let same_vault = move || {
            slot.lock().is_ok_and(|slot| {
                slot.as_ref()
                    .is_some_and(|vault| !vault.is_locked() && vault.epoch() == epoch)
            })
        };
        let context = Arc::new(PromptContext {
            attempt: 0,
            subject: "settings",
            question: None,
            item: None,
            deadline: self.prompt.deadline(),
            still_shown: Box::new(same_vault.clone()),
        });
        let proof = authorize_prompted(
            &self.prompt,
            &gate,
            action,
            context,
            false,
            &AuthCancel::default(),
            || Ok(()),
        )
        .map_err(|err| {
            if same_vault() {
                auth_error(err)
            } else {
                changed()
            }
        })?;
        Ok((epoch, proof))
    }

    pub fn backup(&self, host: &Mutex<Host>, path: &Path) -> ModelResult<()> {
        require_absolute(path)?;
        let _mutation = self.begin_mutation()?;
        let action = OwnerAction::BackupVault { path: path.into() };
        let (epoch, proof) = self.authorize(host, &action)?;
        let mut host = lock(host)?;
        if host.session.epoch() != Some(epoch) {
            return Err(changed());
        }
        let result = host.complete_checked_backup(path, proof);
        if host.session.is_locked() {
            if let Err(err) = host.lock() {
                tracing::warn!(code = err.code, "Could not finish the lock after a backup.");
            }
            (host.waker)(Topic::Settings);
        }
        result
    }

    pub fn restore(
        &self,
        host: &Mutex<Host>,
        backup: &Path,
        name: &str,
        passphrase: &str,
    ) -> ModelResult<Value> {
        require_absolute(backup)?;
        let _mutation = self.begin_mutation()?;
        let (data_dir, registry, old_path, epoch) = {
            let host = lock(host)?;
            (
                host.vault_list.data_dir.clone(),
                host.registry().clone(),
                host.session.vault_path(),
                host.session.epoch(),
            )
        };
        let path = registry.new_vault_path(&data_dir, name);
        registry.check_new(name, &path).map_err(registry_error)?;
        let now = vaults::now();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(vaults::vaults_dir(&data_dir))
            .map_err(|_| error("io", "Apassy could not create the vault folder."))?;
        let vault = OwnerSession::prepare_restore(backup, &path, passphrase).map_err(|err| {
            match err.code {
                "damaged" | "unsupported_schema" => {
                    error("not_a_backup", "Select an Apassy backup file.")
                }
                _ => err,
            }
        })?;
        let register = || {
            let host = lock(host)?;
            if host.session.vault_path() != old_path || host.session.epoch() != epoch {
                return Err(changed());
            }
            let mut registry = host.registry().clone();
            let id = registry.add(name, &path, now).map_err(registry_error)?;
            registry.mark_opened(&id, now).map_err(registry_error)?;
            registry.save(&data_dir).map_err(registry_error)?;
            Ok((host, registry, id))
        };
        let (mut host, registry, id) = match register() {
            Ok(registered) => registered,
            Err(err) => {
                // This restore created the destination and still holds its file lock.
                if std::fs::remove_file(vault.path()).is_err() {
                    tracing::warn!("Could not remove the unregistered restore file.");
                }
                return Err(err);
            }
        };
        host.session.install_restored(vault, path);
        host.cli.sessions.clear();
        host.vault_list.registry = registry;
        host.vault_list.current = Some(id.clone());
        host.vault_list.missing = None;
        if let Err(err) = host.lock() {
            tracing::warn!(
                code = err.code,
                "Could not finish the lock after a restore."
            );
        }
        host.refresh_touch_id_setting();
        host.sync_track_open_vault();
        (host.waker)(Topic::Settings);
        let name = &host.registry().get(&id).expect("registered vault").name;
        Ok(json!({"vault": {"id": id, "name": name}, "state": "locked"}))
    }

    pub fn touch_id_on(
        &self,
        host: &Mutex<Host>,
        passphrase: Zeroizing<String>,
    ) -> ModelResult<()> {
        let _mutation = self.begin_mutation()?;
        let (helper, path, vault, epoch, window, generation) = {
            let host = lock(host)?;
            let epoch = unlocked_epoch(&host)?;
            if !host.touch_id_available() {
                return Err(error("unavailable", "Touch ID unlock is unavailable."));
            }
            let window = host.session.owner_window.clone();
            let generation = window.generation();
            (
                host.helper.clone().ok_or_else(helper_unavailable)?,
                host.session.vault_path().ok_or_else(no_vault)?,
                host.session.shared_vault(),
                epoch,
                window,
                generation,
            )
        };
        unlock::turn_on_at(&helper, &path, passphrase, || {
            let slot = vault.lock().unwrap_or_else(PoisonError::into_inner);
            if slot
                .as_ref()
                .is_none_or(|vault| vault.is_locked() || vault.epoch() != epoch)
            {
                return Err(SetupError::VaultLocked);
            }
            window.seed(epoch, CheckMethod::Passphrase, generation);
            Ok(())
        })
        .map_err(|err| {
            let code = match err {
                SetupError::VaultLocked => return changed(),
                SetupError::WrongPassphrase => "wrong_key",
                SetupError::EmptyPassphrase => "invalid_input",
                _ => "unavailable",
            };
            let message = if matches!(err, SetupError::Failed(_)) {
                "Apassy could not turn on Touch ID unlock.".to_owned()
            } else {
                err.message()
            };
            error(code, message)
        })?;
        publish_touch_id(host, &path, Some(epoch), true)
    }

    pub fn touch_id_off(&self, host: &Mutex<Host>) -> ModelResult<()> {
        let _mutation = self.begin_mutation()?;
        let (helper, path, epoch) = {
            let host = lock(host)?;
            (
                host.helper.clone().ok_or_else(helper_unavailable)?,
                host.session.vault_path().ok_or_else(no_vault)?,
                host.session.epoch(),
            )
        };
        remove_touch_id_key(&helper, &path).map_err(|message| error("unavailable", message))?;
        publish_touch_id(host, &path, epoch, false)
    }

    pub fn change_passphrase(
        &self,
        host: &Mutex<Host>,
        current: &str,
        new: &str,
        repeat: &str,
    ) -> ModelResult<()> {
        let _mutation = self.begin_mutation()?;
        let (path, epoch) = {
            let host = lock(host)?;
            let path = host.session.vault_path().ok_or_else(no_vault)?;
            host.session.owner_window.invalidate();
            OwnerSession::validate_passphrase_change(current, new, repeat)?;
            (path, unlocked_epoch(&host)?)
        };
        OwnerSession::verify_change_passphrase(&path, current)?;
        let (helper, enabled, new_epoch) = {
            let mut host = lock(host)?;
            if host.session.epoch() != Some(epoch) {
                return Err(changed());
            }
            host.session.owner_window.invalidate();
            let result = host.session.rekey_verified(current, new);
            if host.session.is_locked() {
                host.lock()?;
            }
            result?;
            host.finish_passphrase_change();
            (
                host.helper.clone(),
                host.touch_id_unlock_enabled(),
                host.session.epoch(),
            )
        };
        if let Some(helper) = helper
            && (enabled
                || unlock::read_setting(&helper, &path).method == unlock::UnlockMethod::TouchId)
        {
            remove_touch_id_key(&helper, &path).map_err(|_| {
                error(
                    "unavailable",
                    "The passphrase changed. Apassy could not remove the old Touch ID unlock key.",
                )
            })?;
            match publish_touch_id(host, &path, new_epoch, false) {
                Err(err) if err.code == "changed" => {}
                result => result?,
            }
        }
        Ok(())
    }

    pub fn bouncer(&self, host: &Mutex<Host>, start: bool) -> ModelResult<()> {
        let (server, wake) = {
            let host = lock(host)?;
            let status = approval_status(&host);
            let (install, cancelling) = install_state(&host);
            let allowed = if start {
                status.can_start
                    && !matches!(install, InstallState::Installing { .. })
                    && !cancelling
            } else {
                status.can_stop
            };
            if !allowed {
                return Err(error(
                    "unavailable",
                    "This action is unavailable for the current model server.",
                ));
            }
            (model_server(&host)?, Arc::clone(&host.waker))
        };
        if start {
            server.start_now();
        } else {
            server.stop();
        }
        wake(Topic::Settings);
        Ok(())
    }

    pub fn model_install_info(&self, host: &Mutex<Host>) -> ModelResult<Value> {
        let server = {
            let host = lock(host)?;
            model_server(&host)?
        };
        let status = server.status();
        let log = &status.install_log;
        let has_log = server.model_log_exists();
        let space_problem = server.space_problem();
        Ok(json!({
            "can_install": can_install(&status) && space_problem.is_none(),
            "download_bytes": 800_000_000u64,
            "needed_bytes": server.install_needed_bytes(),
            // A retry after a failed weights download fetches only the weights.
            "weights_only": status.venv_ready,
            "available_bytes": server.disk_available(),
            "space_problem": space_problem,
            "installed": server.installed_model().map(|(name, bytes)| json!({"name": name, "bytes": bytes})),
            "log": has_log.then_some(log),
            "detail": if !status.settings.start.managed() || status.remote { None }
                else if status.script_dir.is_none() { Some("The app package does not include the model installer.") }
                else if status.uv.is_none() && !status.venv_ready { Some(crate::broker::model_server::UV_MISSING) }
                else { None },
        }))
    }

    pub fn model_install(&self, host: &Mutex<Host>, cancel: bool) -> ModelResult<()> {
        // Cancel only asks the install thread to stop. It also works while a backup or
        // a restore runs.
        let _mutation = if cancel {
            None
        } else {
            Some(self.begin_mutation()?)
        };
        let (server, wake) = {
            let host = lock(host)?;
            (model_server(&host)?, Arc::clone(&host.waker))
        };
        if cancel {
            server.cancel_install();
        } else {
            let status = server.status();
            if !can_install(&status) {
                return Err(error(
                    "unavailable",
                    "Apassy cannot install the local model in its current state.",
                ));
            }
            server
                .install()
                .map_err(|reason| error("unavailable", reason))?;
        }
        wake(Topic::Settings);
        Ok(())
    }

    pub fn notify(&self, host: &Host, action: &str) -> ModelResult<()> {
        let center = host
            .notifications
            .as_ref()
            .ok_or_else(|| error("unavailable", "Notifications are unavailable."))?;
        match action {
            "allow" => center.request_permission(),
            "refresh" => center.refresh_status(),
            "open" => {
                crate::host::notify::open_notification_settings()
                    .map_err(|_| error("io", "Apassy could not open System Settings."))?;
                center.refresh_status();
            }
            _ => {
                return Err(error(
                    "invalid_input",
                    "This notification action is invalid.",
                ));
            }
        }
        (host.waker)(Topic::Settings);
        Ok(())
    }
}

fn lock(host: &Mutex<Host>) -> ModelResult<MutexGuard<'_, Host>> {
    host.lock()
        .map_err(|_| error("internal", "The Mac core failed."))
}

fn publish_touch_id(
    host: &Mutex<Host>,
    path: &Path,
    epoch: Option<[u8; 32]>,
    enabled: bool,
) -> ModelResult<()> {
    let mut host = lock(host)?;
    if host.session.vault_path().as_deref() != Some(path) || host.session.epoch() != epoch {
        host.refresh_touch_id_setting();
        return Err(changed());
    }
    host.note_touch_id_setting(enabled);
    (host.waker)(Topic::Settings);
    Ok(())
}

fn unlocked_epoch(host: &Host) -> ModelResult<[u8; 32]> {
    host.session.epoch().ok_or_else(|| {
        if host.session.has_file() {
            error("vault_locked", "Unlock the vault first.")
        } else {
            no_vault()
        }
    })
}

fn policy_helper(host: &Host) -> ModelResult<&NativeHelper> {
    host.helper
        .as_ref()
        .filter(|_| {
            host.native_state()
                .is_some_and(|state| state.problem.is_none())
        })
        .ok_or_else(helper_unavailable)
}

fn auth_error(err: OwnerAuthError) -> ModelError {
    match err {
        OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => {
            error("cancelled", err.message())
        }
        OwnerAuthError::SessionChanged => changed(),
        OwnerAuthError::VaultLocked => error("vault_locked", err.message()),
        OwnerAuthError::Other(ref detail)
            if *detail == NativeError::Protocol("An owner check is active.".into()).to_string() =>
        {
            busy()
        }
        _ => error("owner_check_failed", "The owner check failed. Try again."),
    }
}

fn require_absolute(path: &Path) -> ModelResult<()> {
    if path.is_absolute() && !path.as_os_str().as_encoded_bytes().contains(&0) {
        Ok(())
    } else {
        Err(error("invalid_input", "Select an absolute file path."))
    }
}

fn registry_error(err: RegistryError) -> ModelError {
    let code = match err {
        RegistryError::InvalidName | RegistryError::InvalidPath | RegistryError::Full => {
            "invalid_input"
        }
        RegistryError::NameTaken(_) | RegistryError::AlreadyListed(_) => "already_exists",
        _ => "io",
    };
    error(code, err.to_string())
}

fn error(code: &'static str, message: impl Into<String>) -> ModelError {
    ModelError {
        code,
        message: message.into(),
    }
}

fn busy() -> ModelError {
    error("busy", "Apassy is busy. Try again.")
}

fn changed() -> ModelError {
    error("changed", "The vault or setting changed. Try again.")
}

fn no_vault() -> ModelError {
    error("no_vault", "No vault is open.")
}

fn invalid_policy() -> ModelError {
    error("invalid_input", "The policy value is invalid.")
}

fn helper_unavailable() -> ModelError {
    error("unavailable", "The native helper is unavailable.")
}

fn owner_policy_unavailable() -> ModelError {
    error(
        "unavailable",
        "Apassy could not save the owner-check setting.",
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ApprovalStatus {
    state: &'static str,
    text: &'static str,
    can_start: bool,
    can_stop: bool,
}

fn model_server(host: &Host) -> ModelResult<Arc<ModelServer>> {
    host.model_server
        .clone()
        .ok_or_else(|| error("unavailable", "The model server is unavailable."))
}

fn install_state(host: &Host) -> (InstallState, bool) {
    host.model_server
        .as_ref()
        .map_or_else(Default::default, |server| server.install_status())
}

fn install_view(state: &InstallState, cancelling: bool) -> Value {
    if cancelling {
        return json!({"state": "cancelling"});
    }
    match state {
        InstallState::Idle => json!({"state": "idle"}),
        InstallState::Installing {
            step, of, label, ..
        } => {
            json!({"state": "installing", "step": step, "total": of, "label": step_text(label)})
        }
        InstallState::Done => json!({"state": "done"}),
        InstallState::Failed { reason, .. } => json!({"state": "failed", "reason": reason}),
    }
}

/// The words of an install step in the Mac app.
fn step_text(label: &str) -> &'static str {
    match label {
        "Create the Python environment" => "Preparing Python",
        "Install Laya" => "Installing the model server",
        "Install the base-model packages" => "Installing the model packages",
        crate::broker::model_server::FETCH_LABEL => "Downloading the model weights",
        _ => "Preparing",
    }
}

fn can_install(status: &crate::broker::model_server::Status) -> bool {
    status.settings.start.managed()
        && !status.remote
        && !status.owned
        && !matches!(
            status.state,
            ServerState::Starting { .. } | ServerState::Running { .. }
        )
        && status.script_dir.is_some()
        && status.uv.is_some()
        && (!status.venv_ready || matches!(status.install, InstallState::Failed { .. }))
        && !matches!(status.install, InstallState::Installing { .. })
}

fn approval_status(host: &Host) -> ApprovalStatus {
    let Some(server) = &host.model_server else {
        return ApprovalStatus {
            state: "none",
            text: "Unavailable",
            can_start: false,
            can_stop: false,
        };
    };
    let (state, managed, remote, owned, ready) = server.runtime_status();
    let managed = managed && !remote;
    let active = matches!(
        state,
        ServerState::Running { .. } | ServerState::Starting { .. }
    );
    let (state, text) = match state {
        ServerState::Off => ("none", "Off"),
        ServerState::Running { .. } | ServerState::External { up: Some(true), .. } => {
            ("ready", "Ready")
        }
        ServerState::Starting { .. } | ServerState::External { up: None, .. } => {
            ("starting", "Starting")
        }
        ServerState::Stopped if managed && !ready => ("not_installed", "Cannot start"),
        ServerState::Stopped => ("stopped", "Not running"),
        ServerState::Failed { .. }
        | ServerState::External {
            up: Some(false), ..
        } => ("failed", "Not ready"),
    };
    ApprovalStatus {
        state,
        text,
        can_stop: managed && owned,
        can_start: managed && !owned && !active && ready,
    }
}

fn notifications(host: &Host) -> Value {
    let Some(center) = &host.notifications else {
        return json!({"text": "Unavailable", "detail": null, "can_allow": false, "can_open": false, "can_refresh": false});
    };
    let channel = center.view().channel;
    let text = if channel.can_deliver() {
        "On"
    } else if channel.needs_permission() {
        "Permission required"
    } else {
        "Off"
    };
    json!({
        "text": text,
        "detail": (!channel.can_deliver()).then(|| channel.summary()),
        "can_allow": channel.needs_permission(),
        "can_open": channel.needs_settings(),
        "can_refresh": !channel.can_deliver(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_restore_requests_are_scoped_to_the_host_and_only_offer_a_sheet() {
        let mut host = Host::idle();
        let other = Host::idle();
        let (send, receive) = std::sync::mpsc::channel();
        host.set_waker(Arc::new(move |topic| send.send(topic).unwrap()));
        let route = RestoreInbox::register(&host);
        let other_route = RestoreInbox::register(&other);

        assert!(
            host.request_restore_sheet("relative.backup".into())
                .is_err()
        );
        assert!(receive.try_recv().is_err());
        let path = PathBuf::from("/tmp/[Backup](example).backup");
        host.request_restore_sheet(path.clone()).unwrap();
        assert_eq!(receive.try_recv().unwrap(), Topic::Tools);
        assert_eq!(route.take(), Some(path));
        assert_eq!(route.take(), None);
        assert_eq!(other_route.take(), None);
        assert!(host.session.epoch().is_none());
    }
}
