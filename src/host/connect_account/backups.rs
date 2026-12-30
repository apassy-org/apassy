//! The backup history of the account and the restore of one version as a new local vault,
//! for the native app (connect-account-v1 section 17, [`crate::connect::backups`]).
//!
//! Every step runs on a thread of its own, so a long download holds neither the Host, nor
//! the account, nor the worker of the account flows ([`super::desk`]). Each step belongs to
//! an attempt, and each attempt to one unlock of one account ([`Session`]). A lock, a
//! switch of the vault, a sign-out, and a cancel end the attempt: its download stops, its
//! files go, and a late result is dropped.
//!
//! The new vault comes into the vault list in one step under the Host lock, which checks
//! the attempt again. It has no sync link, it is not opened, and no other vault changes.
//!
//! Who signed a version is only what Connect says ([`crate::connect::ClaimedSigner`]), so
//! the snapshot does not carry it: nothing here can show it as a verified device.

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::AccountSyncError;
use super::desk::DeskError;
use crate::connect::{
    AccountSession, BackupError, BackupHistory, BackupVault, ConnectAccount, ConnectError,
    DownloadedBackup, StagedRestore,
};
use crate::host::{Host, Topic, Waker};
use crate::sync::Cancel;
use crate::vaults::{self, RegistryError};

/// Steps that a cancel ended can still wait for an answer of Connect. No more than this
/// many threads run at the same time.
const MAX_WORKERS: usize = 4;
/// A quit waits at most this long. A step that still runs then changes nothing: the
/// stopped desk refuses its result, and the next start removes its files.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(2);
/// The name of the new vault, as "Restore Backup" from a file names it.
const RESTORED: &str = " (restored)";

type Result<T> = std::result::Result<T, DeskError>;

// ---- What the app shows. ----

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupSnapshot {
    /// `ready`, `locked`, or `signed_out`: the account key is not in memory.
    pub state: String,
    pub load: Option<BackupLoad>,
    pub restore: Option<BackupRestore>,
}

/// The last list that the app asked for: the vaults, or the history of one vault.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupLoad {
    pub attempt: u64,
    /// `working`, `done`, or `failed`.
    pub step: String,
    pub vaults: Option<Vec<BackupVaultRow>>,
    pub history: Option<BackupHistoryView>,
    pub error: Option<AccountSyncError>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupVaultRow {
    pub vault_id: String,
    pub name: String,
    pub versions: u64,
    pub bytes: u64,
    pub newest_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupHistoryView {
    pub vault_id: String,
    /// Newest first.
    pub versions: Vec<BackupVersionRow>,
    /// How many versions failed a check of this device and are left out.
    pub refused: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupVersionRow {
    pub backup_id: String,
    pub name: String,
    pub size: u64,
    /// When Connect took the version, as Connect says it.
    pub pushed_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupRestore {
    pub attempt: u64,
    pub vault_id: String,
    pub backup_id: String,
    /// `downloading`, `passphrase`, `opening`, `done`, or `failed`. An error in the step
    /// `passphrase` is one that another try can solve without a new download.
    pub step: String,
    pub restored: Option<RestoredRow>,
    pub error: Option<AccountSyncError>,
}

/// The new vault in the vault list.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RestoredRow {
    pub id: String,
    pub name: String,
}

// ---- Errors. ----

fn refuse(code: &'static str, text: &str) -> DeskError {
    DeskError {
        code,
        text: text.to_owned(),
    }
}

fn busy() -> DeskError {
    refuse("busy", "A backup operation is in progress.")
}

fn changed() -> DeskError {
    refuse("changed", "The account or vault changed. Try again.")
}

fn missing() -> DeskError {
    refuse("not_found", "This backup operation is no longer available.")
}

/// Why a step ended without its result.
struct Failure {
    error: AccountSyncError,
    /// The downloaded copy is good: the owner can try again with it.
    keeps_copy: bool,
}

impl From<BackupError> for Failure {
    fn from(error: BackupError) -> Self {
        let keeps_copy = matches!(
            error,
            BackupError::WrongPassphrase | BackupError::AlreadyExists | BackupError::Local
        );
        let (code, text) = match error {
            // The words of the account flows: no text of the server gets through.
            BackupError::Connect(error) => {
                let error = DeskError::from(error);
                (error.code, error.text)
            }
            error => (error.code(), error.to_string()),
        };
        Self {
            error: AccountSyncError {
                code: code.to_owned(),
                text,
            },
            keeps_copy,
        }
    }
}

impl From<RegistryError> for Failure {
    fn from(error: RegistryError) -> Self {
        let (code, text) = match error {
            RegistryError::Full => ("vaults_full", error.to_string()),
            _ => (
                "io",
                "Apassy could not add the vault to the vault list. Nothing was changed.".to_owned(),
            ),
        };
        Self {
            error: AccountSyncError {
                code: code.to_owned(),
                text,
            },
            keeps_copy: true,
        }
    }
}

/// The result of `work`. A panic in it is a failure on this device, not an attempt that
/// never ends.
fn caught<T>(
    work: impl FnOnce() -> std::result::Result<T, BackupError>,
) -> std::result::Result<T, BackupError> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or(Err(BackupError::Local))
}

// ---- State. ----

/// One unlock of one account. A sign-out, another account, a lock, and a new unlock of the
/// same vault each end it.
#[derive(Clone, PartialEq, Eq)]
struct Session {
    epoch: [u8; 32],
    key: String,
}

impl Session {
    fn of(host: &Host, account: &AccountSession) -> Option<Self> {
        let session = Self {
            epoch: host.session.epoch()?,
            key: account.signer()?.public_key_b64u(),
        };
        session.is_current(account).then_some(session)
    }

    fn is_current(&self, account: &AccountSession) -> bool {
        account.epoch() == Some(self.epoch)
            && account
                .signer()
                .is_some_and(|signer| signer.public_key_b64u() == self.key)
    }
}

struct Restore {
    wire: BackupRestore,
    /// Ends the download from another thread.
    cancel: Arc<Cancel>,
    /// The checked ciphertext. Its file goes with the last holder.
    copy: Option<Arc<DownloadedBackup>>,
}

impl Restore {
    fn ended(&self) -> bool {
        matches!(self.wire.step.as_str(), "done" | "failed")
    }

    fn step(&mut self, step: &str) {
        self.wire.step = step.to_owned();
        self.wire.error = None;
    }

    fn fail(&mut self, failure: Failure) {
        if failure.keeps_copy && self.copy.is_some() {
            self.step("passphrase");
        } else {
            self.step("failed");
            self.copy = None;
        }
        self.wire.error = Some(failure.error);
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        self.cancel.close();
    }
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    stopped: bool,
    sequence: u64,
    load: Option<BackupLoad>,
    restore: Option<Restore>,
}

impl State {
    /// Refuse a step that the owner started in another session.
    fn check(&self, session: &Session) -> Result<()> {
        if self.stopped {
            return Err(refuse("cancelled", "Apassy is closing."));
        }
        if self.session.as_ref() != Some(session) {
            return Err(changed());
        }
        Ok(())
    }

    fn next(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }

    fn load_of(&mut self, session: &Session, attempt: u64) -> Option<&mut BackupLoad> {
        self.check(session).ok()?;
        self.load.as_mut().filter(|load| load.attempt == attempt)
    }

    fn restore_of(&mut self, session: &Session, attempt: u64) -> Option<&mut Restore> {
        self.check(session).ok()?;
        self.restore
            .as_mut()
            .filter(|restore| restore.wire.attempt == attempt)
    }
}

struct Shared {
    /// Take the Host lock first when both are held.
    state: Mutex<State>,
    session: Arc<AccountSession>,
    wake: Waker,
    data_dir: PathBuf,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn changed(&self) {
        (self.wake)(Topic::Connect);
    }

    /// End everything of an earlier session. Called under the Host lock.
    fn follow(&self, host: &Host) {
        let now = Session::of(host, &self.session);
        let mut state = self.state();
        if state.session == now {
            return;
        }
        state.session = now;
        let ended = (state.load.take(), state.restore.take());
        drop(state);
        if ended.0.is_some() || ended.1.is_some() {
            self.changed();
        }
    }

    /// Run `work` with the account of `session`. It waits for another call on the account.
    fn account<T>(
        &self,
        session: &Session,
        work: impl FnOnce(&mut ConnectAccount) -> std::result::Result<T, BackupError>,
    ) -> std::result::Result<T, BackupError> {
        let result = self.session.with_account(|account| {
            // The wait can be longer than the session: do not ask for another account.
            if !session.is_current(&self.session) {
                return Err(ConnectError::Cancelled);
            }
            Ok(work(account))
        })?;
        if let Err(BackupError::Connect(error)) = &result
            && session.is_current(&self.session)
        {
            self.session.note(error);
        }
        result
    }

    fn finish_load(
        &self,
        session: &Session,
        attempt: u64,
        result: std::result::Result<Answer, BackupError>,
    ) {
        let mut state = self.state();
        let Some(load) = state.load_of(session, attempt) else {
            return;
        };
        load.step = "done".to_owned();
        match result {
            Ok(Answer::Vaults(vaults)) => {
                load.vaults = Some(vaults.into_iter().map(vault_row).collect());
            }
            Ok(Answer::History(vault_id, history)) => {
                load.history = Some(history_view(vault_id, history));
            }
            Err(error) => {
                load.step = "failed".to_owned();
                load.error = Some(Failure::from(error).error);
            }
        }
        drop(state);
        self.changed();
    }

    fn finish_download(
        &self,
        session: &Session,
        attempt: u64,
        result: std::result::Result<DownloadedBackup, BackupError>,
    ) {
        let mut state = self.state();
        let Some(restore) = state.restore_of(session, attempt) else {
            // Cancelled or locked meanwhile: the copy goes with `result`.
            return;
        };
        match result {
            Ok(copy) => {
                restore.copy = Some(Arc::new(copy));
                restore.step("passphrase");
            }
            Err(error) => restore.fail(error.into()),
        }
        drop(state);
        self.changed();
    }

    /// Put the opened copy into the vault list when its attempt is still the one of the
    /// owner. The Host and the state stay locked for the check and the change, so a lock or
    /// a cancel comes before both or after both.
    fn finish_open(
        &self,
        host: &Weak<Mutex<Host>>,
        session: &Session,
        attempt: u64,
        staged: std::result::Result<StagedRestore, BackupError>,
        name: &str,
    ) {
        let Some(host) = host.upgrade() else {
            return;
        };
        let mut host = lock(&host);
        self.follow(&host);
        let mut state = self.state();
        let Some(restore) = state.restore_of(session, attempt) else {
            return;
        };
        let added = staged
            .map_err(Failure::from)
            .and_then(|staged| add_restored(&mut host, staged, name));
        let done = added.is_ok();
        match added {
            Ok(row) => {
                restore.step("done");
                restore.wire.restored = Some(row);
                restore.copy = None;
            }
            Err(failure) => restore.fail(failure),
        }
        drop(state);
        drop(host);
        if done {
            // The vault list of the app follows this topic.
            (self.wake)(Topic::Settings);
        }
        self.changed();
    }
}

enum Answer {
    Vaults(Vec<BackupVault>),
    History(String, BackupHistory),
}

fn vault_row(vault: BackupVault) -> BackupVaultRow {
    BackupVaultRow {
        name: shown_name(&vault.name),
        vault_id: vault.vault_id,
        versions: vault.versions,
        bytes: vault.bytes,
        newest_at: vault.newest_at,
    }
}

fn history_view(vault_id: String, history: BackupHistory) -> BackupHistoryView {
    BackupHistoryView {
        vault_id,
        refused: history.refused as u64,
        versions: history
            .versions
            .into_iter()
            .map(|version| BackupVersionRow {
                name: shown_name(&version.name),
                backup_id: version.backup_id,
                size: version.size,
                pushed_at: version.pushed_at,
            })
            .collect(),
    }
}

/// A vault name of Connect without characters that hide or turn text.
fn shown_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|character| !crate::browser::wire::hides_text(*character))
        .collect();
    match name.trim() {
        "" => "Vault".to_owned(),
        name => name.to_owned(),
    }
}

/// Move the new vault to its path and add it to the vault list, locked and without a sync
/// link. After an error neither the file nor the entry is there. The open vault and the
/// vault that opens at the next start stay as they are.
fn add_restored(
    host: &mut Host,
    staged: StagedRestore,
    name: &str,
) -> std::result::Result<RestoredRow, Failure> {
    let data_dir = host.vault_list.data_dir.clone();
    let mut registry = host.registry().clone();
    let kept: String = shown_name(name)
        .chars()
        .take(vaults::MAX_NAME_CHARS - RESTORED.chars().count())
        .collect();
    let name = registry.free_name(&format!("{}{RESTORED}", kept.trim_end()));
    let path = registry.new_vault_path(&data_dir, &name);
    // A full list refuses the vault before its file moves.
    registry.check_new(&name, &path)?;
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(vaults::vaults_dir(&data_dir))
        .map_err(|_| BackupError::Local)?;
    let restored = staged.install(&path)?;
    let saved = registry
        .add(&name, &path, vaults::now())
        .and_then(|id| registry.save(&data_dir).map(|()| id));
    let id = match saved {
        Ok(id) => id,
        Err(error) => {
            if restored.discard().is_err() {
                tracing::warn!("Could not remove the vault file of a failed restore.");
            }
            return Err(error.into());
        }
    };
    host.vault_list.registry = registry;
    host.sync_send_list();
    Ok(RestoredRow { id, name })
}

// ---- The desk. ----

/// The backup operations of the Mac core: one list and one restore at a time.
pub struct BackupDesk {
    shared: Arc<Shared>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl BackupDesk {
    pub fn new(host: &Host) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::default(),
                session: host.connect_session(),
                wake: host.waker.clone(),
                data_dir: host.vault_list.data_dir.clone(),
            }),
            workers: Mutex::default(),
        }
    }

    /// Called under the Host lock at each poll: a lock, a switch, or a sign-out ends the
    /// attempts.
    pub fn tick(&self, host: &Host) {
        self.shared.follow(host);
    }

    pub fn snapshot(&self, host: &Mutex<Host>) -> BackupSnapshot {
        let host = lock(host);
        self.tick(&host);
        let unlocked = host.session.epoch().is_some();
        let state = self.shared.state();
        BackupSnapshot {
            state: match (&state.session, unlocked) {
                (_, false) => "locked",
                (None, true) => "signed_out",
                (Some(_), true) => "ready",
            }
            .to_owned(),
            load: state.load.clone(),
            restore: state.restore.as_ref().map(|restore| restore.wire.clone()),
        }
    }

    /// Read the vaults that have backups, or the history of `vault_id`. A new list takes
    /// the place of the one before.
    pub fn load(&self, host: &Mutex<Host>, vault_id: Option<String>) -> Result<u64> {
        let session = self.enter(host)?;
        let attempt = {
            let mut state = self.shared.state();
            state.check(&session)?;
            let attempt = state.next();
            state.load = Some(BackupLoad {
                attempt,
                step: "working".to_owned(),
                vaults: None,
                history: None,
                error: None,
            });
            attempt
        };
        let started = self.spawn(move |shared| {
            let result = caught(|| {
                shared.account(&session, |account| match vault_id {
                    None => account.backup_vaults().map(Answer::Vaults),
                    Some(id) => account
                        .backup_versions(&id)
                        .map(|history| Answer::History(id, history)),
                })
            });
            shared.finish_load(&session, attempt, result);
        });
        if started.is_err() {
            let mut state = self.shared.state();
            state.load.take_if(|load| load.attempt == attempt);
        }
        started.map(|()| attempt)
    }

    /// Download the version `backup_id` of `vault_id` and check it. Then the attempt waits
    /// for the passphrase ([`Self::open`]).
    pub fn restore(&self, host: &Mutex<Host>, vault_id: String, backup_id: String) -> Result<u64> {
        let session = self.enter(host)?;
        let cancel = Arc::new(Cancel::default());
        let (attempt, before) = {
            let mut state = self.shared.state();
            state.check(&session)?;
            if state
                .restore
                .as_ref()
                .is_some_and(|restore| !restore.ended())
            {
                return Err(busy());
            }
            let attempt = state.next();
            let before = state.restore.replace(Restore {
                wire: BackupRestore {
                    attempt,
                    vault_id: vault_id.clone(),
                    backup_id: backup_id.clone(),
                    step: "downloading".to_owned(),
                    restored: None,
                    error: None,
                },
                cancel: Arc::clone(&cancel),
                copy: None,
            });
            (attempt, before)
        };
        drop(before);
        let started = self.spawn(move |shared| {
            let result = caught(|| {
                let download = shared.account(&session, |account| {
                    account.start_backup_download(&vault_id, &backup_id)
                })?;
                // The account is free again: the download does not hold it.
                download.run(&shared.data_dir, &cancel)
            });
            shared.finish_download(&session, attempt, result);
        });
        if started.is_err() {
            self.cancel(attempt);
        }
        started.map(|()| attempt)
    }

    /// Open the downloaded copy with the passphrase that the vault had at that time, and
    /// add the new vault to the list. The passphrase is erased when the copy opened or did
    /// not. After a wrong one the attempt waits for another.
    pub fn open(
        &self,
        host: &Arc<Mutex<Host>>,
        attempt: u64,
        passphrase: Zeroizing<String>,
    ) -> Result<()> {
        let session = self.enter(host)?;
        let copy = {
            let mut state = self.shared.state();
            state.check(&session)?;
            let restore = state.restore_of(&session, attempt).ok_or_else(missing)?;
            if restore.wire.step != "passphrase" {
                return Err(busy());
            }
            let copy = restore.copy.clone().ok_or_else(missing)?;
            restore.step("opening");
            copy
        };
        let weak = Arc::downgrade(host);
        let in_worker = session.clone();
        let started = self.spawn(move |shared| {
            // The key derivation takes a moment. No lock is held meanwhile.
            let staged = caught(|| copy.open(&passphrase));
            drop(passphrase);
            shared.finish_open(&weak, &in_worker, attempt, staged, &copy.version().name);
        });
        if started.is_err()
            && let Some(restore) = self.shared.state().restore_of(&session, attempt)
        {
            restore.step("passphrase");
        }
        started?;
        self.shared.changed();
        Ok(())
    }

    /// End an attempt. The answer names the new vault when the restore was done already:
    /// then the cancel came too late, and the vault stays.
    pub fn cancel(&self, attempt: u64) -> Option<RestoredRow> {
        let ended = {
            let mut state = self.shared.state();
            state.load.take_if(|load| load.attempt == attempt);
            state
                .restore
                .take_if(|restore| restore.wire.attempt == attempt)
        };
        let ended = ended?;
        let restored = ended.wire.restored.clone();
        // Stops the download and removes the copy.
        drop(ended);
        self.shared.changed();
        restored
    }

    /// Refuse new steps and the results of running ones. No join.
    pub fn stop(&self) {
        let mut state = self.shared.state();
        state.stopped = true;
        let ended = (state.load.take(), state.restore.take());
        drop(state);
        drop(ended);
    }

    /// Stop, then wait a moment for the threads without the Host lock.
    pub fn shutdown(&self) {
        self.stop();
        let workers = std::mem::take(&mut *lock(&self.workers));
        let deadline = Instant::now() + SHUTDOWN_LIMIT;
        for worker in workers {
            while !worker.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if worker.is_finished() {
                let _ = worker.join();
            }
        }
    }

    /// The session that a new step belongs to.
    fn enter(&self, host: &Mutex<Host>) -> Result<Session> {
        let host = lock(host);
        self.tick(&host);
        if host.session.epoch().is_none() {
            return Err(refuse("locked", "Unlock a vault first."));
        }
        Session::of(&host, &self.shared.session)
            .ok_or_else(|| refuse("signed_out", "This Mac could not open the account key."))
    }

    fn spawn(&self, work: impl FnOnce(&Shared) + Send + 'static) -> Result<()> {
        let mut workers = lock(&self.workers);
        workers.retain(|worker| !worker.is_finished());
        if workers.len() >= MAX_WORKERS {
            return Err(busy());
        }
        let shared = Arc::clone(&self.shared);
        let worker = thread::Builder::new()
            .name("apassy-backups".to_owned())
            .spawn(move || work(&shared))
            .map_err(|_| {
                refuse(
                    "unavailable",
                    "Apassy could not start this step. Try again.",
                )
            })?;
        workers.push(worker);
        Ok(())
    }
}

impl Drop for BackupDesk {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_failure_that_another_try_can_solve_keeps_the_copy() {
        for (error, code, keeps) in [
            (BackupError::WrongPassphrase, "wrong_passphrase", true),
            (BackupError::Local, "local", true),
            (BackupError::AlreadyExists, "already_exists", true),
            (BackupError::Damaged, "damaged", false),
            (BackupError::NewerApp, "newer_app", false),
            (BackupError::Gone, "gone", false),
            (BackupError::PlanRequired, "plan_required", false),
            (
                BackupError::Connect(ConnectError::Offline),
                "network",
                false,
            ),
        ] {
            let failure = Failure::from(error);
            assert_eq!(failure.error.code, code);
            assert_eq!(failure.keeps_copy, keeps, "{code}");
        }
        let failure = Failure::from(RegistryError::Full);
        assert_eq!(failure.error.code, "vaults_full");
        assert!(failure.keeps_copy);
    }

    #[test]
    fn a_panic_ends_the_attempt_as_a_local_failure() {
        let result = caught::<()>(|| panic!("synthetic"));
        assert_eq!(result.unwrap_err(), BackupError::Local);
    }

    #[test]
    fn a_name_of_connect_cannot_hide_text() {
        assert_eq!(shown_name("Per\u{202e}sonal "), "Personal");
        assert_eq!(shown_name("\u{200b}"), "Vault");
    }

    #[test]
    fn a_locked_host_starts_nothing() {
        let host = Mutex::new(Host::idle());
        let desk = BackupDesk::new(&lock(&host));
        assert_eq!(desk.snapshot(&host).state, "locked");
        assert_eq!(desk.load(&host, None).err().unwrap().code, "locked");
        assert!(desk.snapshot(&host).load.is_none());
        assert_eq!(desk.cancel(1), None);
    }
}
