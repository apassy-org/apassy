//! Adopt a copy without opening SQLite in a synced folder.
#![cfg(target_os = "macos")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use tempfile::TempDir;
use zeroize::Zeroizing;

use crate::broker::approvals::{CheckMethod, OwnerAction, OwnerAuthError};
use crate::connect::{AccountSession, ConnectError, Follow, SessionState, VaultStoreView};
use crate::host::owner_prompt::{
    OwnerPrompt, PromptContext, authorize_prompted, authorize_touch_id_prompted,
};
use crate::host::{Host, Topic, Waker};
use crate::native::AuthCancel;
use crate::questions::access_request::display_text;
use crate::sync::{
    DepartedHead, FolderSync, JoinedDevice, RelayConfig, RelayDownload, RelayRefusal, RelaySync,
    SYNC_FILE_EXTENSION, SignerPolicy, StoreError, SyncConfig, SyncError, copy_cloud_to_new,
    list_folder_vaults, read_state, start_download,
};
use crate::vault::{Vault, VaultErrorKind};
use crate::vaults::{self, Registry, RegistryError, SyncLink};

const POLL: Duration = Duration::from_secs(2);
const RECEIPT_LIMIT: Duration = Duration::from_secs(5);
/// The marker of a staging directory that the open flow made and has not committed.
const STAGING_MARKER: &str = ".staging";
const EMPTY: &str = "No synced vaults found. Turn on sync on your other Mac first.";
const WAIT_DEVICE: &str = "Open this vault on your other Mac once. Then it appears here.";

#[derive(Clone, Debug, Serialize)]
pub struct Error {
    pub code: &'static str,
    pub text: String,
}

impl Error {
    fn new(code: &'static str, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }

    fn changed() -> Self {
        Self::new(
            "changed",
            "The vault or the open attempt changed. Try again.",
        )
    }

    fn not_ready() -> Self {
        Self::new("not_ready", "The copy is not ready.")
    }

    fn cancelled() -> Self {
        Self::new("cancelled", "The open attempt ended.")
    }

    fn io() -> Self {
        Self::new("io", "Apassy cannot prepare the vault file on this Mac.")
    }
}

impl From<ConnectError> for Error {
    fn from(error: ConnectError) -> Self {
        let code = match error {
            ConnectError::Offline | ConnectError::Broken => "network",
            ConnectError::SignedOut | ConnectError::NoDeviceKey | ConnectError::Unauthenticated => {
                "signed_out"
            }
            ConnectError::Revoked | ConnectError::KeyLost => "removed",
            ConnectError::PlanRequired => "plan_needed",
            ConnectError::AccountLimit | ConnectError::SeatLimit => "limit",
            ConnectError::Cancelled => "cancelled",
            _ => "unavailable",
        };
        Self::new(code, display_text(&error.to_string()))
    }
}

impl From<SyncError> for Error {
    fn from(error: SyncError) -> Self {
        let code = match error {
            SyncError::Vault(VaultErrorKind::WrongKeyOrCorrupt) => {
                return Self::new(
                    "wrong_passphrase",
                    "The passphrase does not open this copy.",
                );
            }
            SyncError::Vault(VaultErrorKind::NotFound) => "not_found",
            SyncError::Vault(VaultErrorKind::AlreadyExists) => "exists",
            SyncError::Relay(RelayRefusal::PlanRequired) => "plan_needed",
            SyncError::RemovedFromRelay => "removed",
            SyncError::ChecksDeviceList | SyncError::NotDownloaded | SyncError::RelayEmpty => {
                "not_ready"
            }
            SyncError::RelayUnreachable => "network",
            SyncError::Io | SyncError::TimedOut => "io",
            _ => "unavailable",
        };
        Self::new(code, error.to_string())
    }
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Sync(error) => error.into(),
            StoreError::Connect(error) => error.into(),
            StoreError::NotInStore | StoreError::NotInSharedStore => Self::not_ready(),
            error => Self::new("unavailable", error.to_string()),
        }
    }
}

impl From<RegistryError> for Error {
    fn from(error: RegistryError) -> Self {
        let code = match error {
            RegistryError::Full => "limit",
            RegistryError::NameTaken(_) | RegistryError::AlreadyListed(_) => "exists",
            RegistryError::NotFound => "not_found",
            _ => "io",
        };
        Self::new(code, error.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Step {
    Listing,
    Choose,
    Downloading,
    Waiting,
    Confirm,
    Passphrase,
    Opening,
    Done,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum PlaceState {
    Ready,
    Here,
    Waiting,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Account {
    None,
    NeedsKey,
    Open,
}

#[derive(Clone, Serialize)]
struct Place {
    id: String,
    name: String,
    place: String,
    at: Option<u64>,
    state: PlaceState,
}

#[derive(Clone, Serialize)]
pub struct Snapshot {
    attempt: u64,
    step: Step,
    places: Vec<Place>,
    account: Account,
    text: Option<String>,
    error: Option<Error>,
}

#[derive(PartialEq, Eq)]
struct Fence {
    path: Option<PathBuf>,
    epoch: Option<[u8; 32]>,
    generation: u64,
    /// A lock click pushes the last change: the vault is out of the slot, so it looks
    /// absent, but it is locking ([`Host::lock_is_pushing`]).
    locking: bool,
}

impl Fence {
    fn of(host: &Host) -> Self {
        Self {
            path: host.session.vault_path(),
            epoch: host.session.epoch(),
            generation: host.session.owner_window.generation(),
            locking: host.lock_is_pushing(),
        }
    }
}

fn locking() -> Error {
    Error::new("busy", "Apassy is locking. Try again in a moment.")
}

struct Attempt {
    fence: Fence,
    account: Arc<AccountSession>,
    start: Mutex<Option<[u8; 32]>>,
    watching: Mutex<bool>,
    changed: Condvar,
    cancelled: AtomicBool,
    /// The epoch of the vault that this attempt opened. A later lock or switch ends the
    /// work that still follows the commit (the relay receipt).
    committed: Mutex<Option<[u8; 32]>>,
}

impl Attempt {
    fn check(&self, host: &Host) -> Result<()> {
        self.check_cancel()?;
        if self.fence != Fence::of(host)
            || lock(&self.start).is_some_and(|epoch| self.account.start_epoch() != Some(epoch))
        {
            return Err(Error::changed());
        }
        Ok(())
    }

    fn check_cancel(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::cancelled());
        }
        Ok(())
    }

    fn end_start(&self) {
        if let Some(epoch) = lock(&self.start).take()
            && self.account.start_epoch() == Some(epoch)
        {
            self.account.end_start();
        }
    }

    fn cancel(&self) {
        let _watching = lock(&self.watching);
        self.cancelled.store(true, Ordering::Release);
        self.changed.notify_all();
    }
}

struct Flow {
    attempt: Arc<Attempt>,
    snapshot: Snapshot,
    busy: bool,
}

impl Flow {
    fn active(&self) -> bool {
        !matches!(self.snapshot.step, Step::Done | Step::Failed)
    }
}

#[derive(Default)]
struct State {
    flow: Option<Flow>,
    stopped: bool,
    sequence: u64,
}

struct Shared {
    state: Mutex<State>,
    waker: Waker,
    prompt: Arc<OwnerPrompt>,
}

impl Shared {
    fn update(&self, attempt: &Arc<Attempt>, edit: impl FnOnce(&mut Flow)) {
        let mut state = lock(&self.state);
        if let Some(flow) = state.flow.as_mut()
            && Arc::ptr_eq(attempt, &flow.attempt)
            && !attempt.cancelled.load(Ordering::Acquire)
        {
            edit(flow);
            (self.waker)(Topic::Sync);
        }
    }
}

enum Action {
    Begin(Option<PathBuf>),
    Account,
    Choose(String),
    Confirm,
    Passphrase(Zeroizing<String>, mpsc::SyncSender<Result<()>>),
}

struct Work {
    attempt: Arc<Attempt>,
    host: Arc<Mutex<Host>>,
    action: Action,
}

enum Message {
    Work(Work),
    Clear(Arc<Attempt>),
    Stop,
}

/// One open attempt and one worker per core. Only the worker owns the temporary files.
pub struct OpenDesk {
    shared: Arc<Shared>,
    sender: mpsc::Sender<Message>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// The configured home folder of a test or debug host, beside the user's own.
    home: Option<PathBuf>,
}

impl OpenDesk {
    pub fn new(host: &Host, prompt: Arc<OwnerPrompt>, home: Option<&Path>) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            waker: host.waker.clone(),
            prompt,
        });
        let (sender, receiver) = mpsc::channel();
        let data = host.vault_list.data_dir.clone();
        let work = Worker {
            home: home.map(Path::to_owned),
            discover_platform: data == crate::paths::data_dir(),
            downloads: data.join("sync/open-vault-downloads"),
            shared: shared.clone(),
        };
        let thread = thread::Builder::new()
            .name("apassy-open-vault".to_owned())
            .spawn(move || work.run(receiver))
            .ok();
        Self {
            shared,
            sender,
            thread: Mutex::new(thread),
            home: home.map(Path::to_owned),
        }
    }

    pub fn status(&self) -> Option<Snapshot> {
        lock(&self.shared.state)
            .flow
            .as_ref()
            .map(|flow| flow.snapshot.clone())
    }

    pub fn begin(&self, host: &Arc<Mutex<Host>>, file: Option<PathBuf>) -> Result<u64> {
        // Resolve aliases before the Host lock: it is file work.
        let real = file
            .as_ref()
            .map(|path| path.canonicalize().unwrap_or_else(|_| path.clone()));
        let host_guard = lock(host);
        // The push of a lock click needs the account session that a start step closes.
        if host_guard.lock_is_pushing() {
            return Err(locking());
        }
        if let Some((path, real)) = file.as_ref().zip(real.as_ref()) {
            let homes: Vec<PathBuf> = self
                .home
                .iter()
                .cloned()
                .chain(std::env::home_dir())
                .collect();
            check_file(
                path,
                in_synced_folder(host_guard.registry(), path, real, &homes),
            )?;
        }
        let mut state = lock(&self.shared.state);
        if state.stopped {
            return Err(Error::cancelled());
        }
        if state.flow.as_ref().is_some_and(Flow::active) {
            return Err(Error::new("busy", "An open attempt is active."));
        }
        if let Some(old) = state.flow.take() {
            // A finished attempt may still send its receipt. Its watcher ends it, so the
            // new attempt does not wait for that request.
            old.attempt.cancel();
        }
        let attempt = Arc::new(Attempt {
            fence: Fence::of(&host_guard),
            account: host_guard.connect_session(),
            start: Mutex::new(None),
            watching: Mutex::new(false),
            changed: Condvar::new(),
            cancelled: AtomicBool::new(false),
            committed: Mutex::new(None),
        });
        state.sequence = state.sequence.checked_add(1).ok_or_else(Error::cancelled)?;
        let id = state.sequence;
        let step = if file.is_some() {
            Step::Downloading
        } else {
            Step::Listing
        };
        state.flow = Some(Flow {
            attempt: attempt.clone(),
            snapshot: Snapshot {
                attempt: id,
                step,
                places: Vec::new(),
                account: Account::None,
                text: None,
                error: None,
            },
            busy: true,
        });
        if let Err(error) = self.send(attempt, host, Action::Begin(file)) {
            state.flow = None;
            return Err(error);
        }
        (self.shared.waker)(Topic::Sync);
        Ok(id)
    }

    pub fn open_account(&self, host: &Arc<Mutex<Host>>, attempt: u64) -> Result<()> {
        self.start(host, attempt, Step::Choose, Step::Listing, Action::Account)
    }

    pub fn choose(&self, host: &Arc<Mutex<Host>>, attempt: u64, id: String) -> Result<()> {
        self.start(
            host,
            attempt,
            Step::Choose,
            Step::Downloading,
            Action::Choose(id),
        )
    }

    pub fn confirm(&self, host: &Arc<Mutex<Host>>, attempt: u64) -> Result<()> {
        self.start(host, attempt, Step::Confirm, Step::Confirm, Action::Confirm)
    }

    pub fn passphrase(
        &self,
        host: &Arc<Mutex<Host>>,
        attempt: u64,
        passphrase: Zeroizing<String>,
    ) -> Result<()> {
        if passphrase.is_empty() {
            return Err(Error::new(
                "invalid_input",
                "Enter the passphrase of the vault.",
            ));
        }
        let (send, receive) = mpsc::sync_channel(1);
        self.start(
            host,
            attempt,
            Step::Passphrase,
            Step::Opening,
            Action::Passphrase(passphrase, send),
        )?;
        receive.recv().unwrap_or_else(|_| Err(Error::cancelled()))
    }

    fn start(
        &self,
        host: &Arc<Mutex<Host>>,
        id: u64,
        expect: Step,
        next: Step,
        action: Action,
    ) -> Result<()> {
        let host_guard = lock(host);
        if host_guard.lock_is_pushing() {
            return Err(locking());
        }
        let mut state = lock(&self.shared.state);
        if state.stopped {
            return Err(Error::cancelled());
        }
        let flow = state
            .flow
            .as_mut()
            .filter(|flow| flow.snapshot.attempt == id)
            .ok_or_else(Error::changed)?;
        flow.attempt.check(&host_guard)?;
        if flow.busy {
            return Err(Error::new("busy", "The open attempt is in progress."));
        }
        if flow.snapshot.step != expect {
            return Err(Error::not_ready());
        }
        if let Action::Choose(id) = &action {
            let item = flow
                .snapshot
                .places
                .iter()
                .find(|row| row.id == *id)
                .ok_or_else(|| Error::new("not_found", "The copy is no longer in the list."))?;
            if item.state == PlaceState::Waiting && item.id.starts_with("connect-") {
                return Err(Error::new("not_ready", WAIT_DEVICE));
            }
        }
        self.send(flow.attempt.clone(), host, action)?;
        flow.busy = true;
        flow.snapshot.step = next;
        flow.snapshot.error = None;
        (self.shared.waker)(Topic::Sync);
        Ok(())
    }

    fn send(&self, attempt: Arc<Attempt>, host: &Arc<Mutex<Host>>, action: Action) -> Result<()> {
        self.sender
            .send(Message::Work(Work {
                attempt,
                host: host.clone(),
                action,
            }))
            .map_err(|_| Error::new("unavailable", "The open worker is unavailable."))
    }

    pub fn cancel_attempt(&self, id: u64) {
        self.clear(|flow| flow.snapshot.attempt == id);
    }

    pub fn tick(&self, host: &Host) {
        self.clear(|flow| flow.active() && flow.attempt.check(host).is_err());
        // A finished Connect adoption can still send its receipt with the account key.
        // A lock or a switch ends it: set the flag and wake the watcher, no I/O here.
        let state = lock(&self.shared.state);
        if let Some(flow) = state.flow.as_ref()
            && !flow.active()
            && lock(&flow.attempt.committed)
                .is_some_and(|epoch| host.session.epoch() != Some(epoch))
        {
            flow.attempt.cancel();
        }
    }

    fn clear(&self, test: impl FnOnce(&Flow) -> bool) {
        let mut state = lock(&self.shared.state);
        let Some(flow) = state.flow.as_ref().filter(|flow| test(flow)) else {
            return;
        };
        let attempt = flow.attempt.clone();
        attempt.cancel();
        attempt.end_start();
        state.flow = None;
        let _ = self.sender.send(Message::Clear(attempt.clone()));
        if let Some(thread) = lock(&self.thread).as_ref() {
            thread.thread().unpark();
        }
        (self.shared.waker)(Topic::Sync);
    }

    /// The prepare-shutdown hook sets flags. The shutdown hook joins the worker.
    pub fn cancel(&self) {
        let mut state = lock(&self.shared.state);
        state.stopped = true;
        if let Some(flow) = state.flow.as_ref() {
            flow.attempt.cancel();
            flow.attempt.end_start();
        }
        if let Some(thread) = lock(&self.thread).as_ref() {
            thread.thread().unpark();
        }
    }

    pub fn shutdown(&self) {
        self.cancel();
        self.clear(|_| true);
        let _ = self.sender.send(Message::Stop);
        // Take the handle out first: the join runs without the mutex.
        let thread = lock(&self.thread).take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

impl Drop for OpenDesk {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct Worker {
    home: Option<PathBuf>,
    discover_platform: bool,
    downloads: PathBuf,
    shared: Arc<Shared>,
}

#[derive(Default)]
struct Local {
    sources: BTreeMap<String, Source>,
    ready: Option<Ready>,
    confirmation: Option<Confirmation>,
    work_dir: Option<TempDir>,
    download_watch: Option<DownloadWatch>,
}

struct DownloadWatch {
    attempt: Arc<Attempt>,
    thread: Option<JoinHandle<()>>,
}

impl DownloadWatch {
    fn new(attempt: &Arc<Attempt>, joined: Arc<JoinedDevice>) -> Result<Self> {
        *lock(&attempt.watching) = true;
        let watching = attempt.clone();
        let thread = thread::Builder::new()
            .name("apassy-open-cancel".to_owned())
            .spawn(move || {
                let guard = lock(&watching.watching);
                let held = watching
                    .changed
                    .wait_while(guard, |active| {
                        *active && !watching.cancelled.load(Ordering::Acquire)
                    })
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(held);
                joined.stop_download();
            })
            .map_err(|_| Error::new("unavailable", "Apassy cannot start the download."))?;
        Ok(Self {
            attempt: attempt.clone(),
            thread: Some(thread),
        })
    }
}

impl Drop for DownloadWatch {
    fn drop(&mut self) {
        {
            *lock(&self.attempt.watching) = false;
            self.attempt.changed.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

enum Source {
    Folder(PathBuf),
    Connect {
        account: String,
        store: VaultStoreView,
    },
    Here(String),
}

struct Ready {
    /// The name as the owner reads it in the sheet.
    name: String,
    /// The name for the vault list, without hidden characters.
    plain: String,
    copy: Copy,
}

enum Copy {
    Folder {
        source: PathBuf,
        snapshot: PathBuf,
        hash: String,
    },
    Connect {
        joined: Arc<JoinedDevice>,
        download: RelayDownload,
        origin: String,
    },
}

#[derive(Clone, Copy)]
enum Exception {
    Departed,
    WithoutHistory,
}

struct Confirmation {
    joined: Arc<JoinedDevice>,
    name: String,
    plain: String,
    origin: String,
    head: DepartedHead,
    exception: Exception,
    policy: SignerPolicy,
    device: Option<String>,
}

impl Confirmation {
    fn action(&self) -> OwnerAction {
        let team_id = self.joined.team_id().to_owned();
        let version = self.head.version;
        let head = self.head.head_hash.clone();
        match self.exception {
            Exception::Departed => OwnerAction::TakeDepartedCopy {
                team_id,
                version,
                head,
                replace: false,
            },
            Exception::WithoutHistory => OwnerAction::TakeCopyWithoutHistory {
                team_id,
                version,
                head,
            },
        }
    }

    fn text(&self) -> String {
        match self.exception {
            Exception::Departed => {
                let device = self.device.as_deref().unwrap_or("A removed device");
                format!(
                    "{device} left the copy of “{}”. Do not use the copy if the device was lost or stolen.",
                    self.name
                )
            }
            Exception::WithoutHistory => format!(
                "Apassy cannot verify the earlier history of “{}”.",
                self.name
            ),
        }
    }
}

struct Known {
    registry: Registry,
    data: PathBuf,
    identities: BTreeMap<String, String>,
}

impl Known {
    fn read(host: &Mutex<Host>, attempt: &Attempt) -> Result<Self> {
        let (registry, data, current) = {
            let host = lock(host);
            attempt.check(&host)?;
            let current = host.vault_list.current.as_ref().and_then(|id| {
                let identity = host
                    .session
                    .with_vault(|vault| vault.sync_identity().ok())
                    .flatten()?;
                Some((identity.vault_id, id.clone()))
            });
            (
                host.registry().clone(),
                host.vault_list.data_dir.clone(),
                current,
            )
        };
        let mut identities: BTreeMap<_, _> = current.into_iter().collect();
        for entry in registry.entries() {
            if let Some(state) = entry.sync_state()
                && let Ok(Some(state)) =
                    read_state(&data.join("sync").join(format!("{state}.json")))
            {
                identities
                    .entry(state.vault_id)
                    .or_insert_with(|| entry.id.clone());
            }
        }
        Ok(Self {
            registry,
            data,
            identities,
        })
    }

    /// A quit or crash between the staging of an adopted vault and the registry save
    /// leaves an `adopted-` directory with its staging marker. Only such a directory is
    /// removed: a directory without the marker was committed, and a vault that the owner
    /// removed from the list keeps its file. A marker that another instance holds, or a
    /// directory that a registry lists, stays; so do all of them when the registry on
    /// disk cannot be read.
    fn remove_stale_staging(&self) {
        let Ok(on_disk) = Registry::read(&self.data) else {
            return;
        };
        let Ok(entries) = fs::read_dir(vaults::vaults_dir(&self.data)) else {
            return;
        };
        let listed: Vec<&Path> = self
            .registry
            .entries()
            .iter()
            .chain(on_disk.as_ref().map(Registry::entries).unwrap_or_default())
            .map(|entry| entry.path.as_path())
            .collect();
        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with("adopted-")
                || !entry.file_type().is_ok_and(|kind| kind.is_dir())
            {
                continue;
            }
            let dir = entry.path();
            let marker = dir.join(STAGING_MARKER);
            if !fs::symlink_metadata(&marker).is_ok_and(|meta| meta.is_file()) {
                continue;
            }
            let Ok(held) = fs::File::open(&marker) else {
                continue;
            };
            if held.try_lock().is_err() {
                continue;
            }
            let real = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if listed
                .iter()
                .any(|path| path.starts_with(&dir) || path.starts_with(&real))
            {
                // A quit after the registry save: the vault is committed.
                let _ = fs::remove_file(&marker);
                continue;
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn linked_file(&self, file: &Path) -> Option<String> {
        self.registry
            .entries()
            .iter()
            .find(|entry| entry.sync_file().as_deref() == Some(file))
            .map(|entry| entry.id.clone())
    }
}

impl Worker {
    fn run(&self, receiver: mpsc::Receiver<Message>) {
        // Only this worker creates files in the download directory. An interrupted
        // process may leave one of its private directories here.
        for entry in fs::read_dir(&self.downloads)
            .into_iter()
            .flatten()
            .flatten()
        {
            if entry.file_name().to_string_lossy().starts_with("attempt-") {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        let mut local = None;
        while let Ok(message) = receiver.recv() {
            match message {
                Message::Stop => break,
                Message::Clear(attempt) => {
                    if local
                        .as_ref()
                        .is_some_and(|(held, _)| Arc::ptr_eq(held, &attempt))
                    {
                        local = None;
                    }
                }
                Message::Work(work) => {
                    if matches!(work.action, Action::Begin(_)) {
                        local = Some((work.attempt.clone(), Local::default()));
                    }
                    if let Some((held, current)) = local.as_mut()
                        && Arc::ptr_eq(held, &work.attempt)
                    {
                        self.run_work(work, current);
                        if held.check_cancel().is_err() {
                            local = None;
                        }
                    }
                }
            }
        }
    }

    fn run_work(&self, work: Work, local: &mut Local) {
        let Work {
            attempt,
            host,
            action,
        } = work;
        if let Action::Passphrase(passphrase, reply) = action {
            match self.adopt(&host, &attempt, local, passphrase) {
                Ok(receipt) => {
                    // Remove the download before the reply. Keep the watcher until the
                    // receipt ends, so a cancel or quit still ends that request.
                    let watch = local.download_watch.take();
                    *local = Local::default();
                    let _ = reply.send(Ok(()));
                    if let Some((joined, version)) = receipt {
                        joined.send_adoption_receipt(version, RECEIPT_LIMIT);
                    }
                    drop(watch);
                }
                Err(error) => {
                    let step = if error.code == "wrong_passphrase" {
                        Step::Passphrase
                    } else {
                        Step::Failed
                    };
                    self.failure(&attempt, step, error.clone());
                    if step == Step::Failed {
                        *local = Local::default();
                    }
                    let _ = reply.send(Err(error));
                }
            }
            return;
        }

        let (retry, result) = match action {
            Action::Begin(file) => {
                let result = self.begin(&host, &attempt, local, file);
                (Step::Failed, result)
            }
            Action::Account => (Step::Choose, self.open_account(&host, &attempt, local)),
            Action::Choose(id) => (Step::Failed, self.choose(&host, &attempt, local, &id)),
            Action::Confirm => (Step::Confirm, self.confirm(&host, &attempt, local)),
            Action::Passphrase(..) => unreachable!(),
        };
        if let Err(error) = result {
            let step = if error.code == "changed" {
                Step::Failed
            } else {
                retry
            };
            self.failure(&attempt, step, error);
            if step == Step::Failed {
                *local = Local::default();
            }
        }
    }

    fn failure(&self, attempt: &Arc<Attempt>, step: Step, error: Error) {
        if step == Step::Failed {
            attempt.end_start();
        }
        self.shared.update(attempt, |flow| {
            flow.busy = false;
            flow.snapshot.step = step;
            flow.snapshot.error = Some(error);
            if step == Step::Choose {
                flow.snapshot.account = Account::NeedsKey;
            }
        });
    }

    fn begin(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
        file: Option<PathBuf>,
    ) -> Result<()> {
        let known = Known::read(host, attempt)?;
        known.remove_stale_staging();
        if let Some(file) = file {
            if let Some(id) = known.linked_file(&file) {
                return self.open_here(host, attempt, known, id);
            }
            return self.folder(host, attempt, local, &known.data, file);
        }
        let mut folders = match &self.home {
            Some(home) => crate::sync::detect_folders_in(home),
            None if self.discover_platform => crate::sync::try_detect_folders().unwrap_or_default(),
            None => Vec::new(),
        };
        let mut paths: BTreeSet<_> = folders.iter().map(|folder| folder.path.clone()).collect();
        for path in known
            .registry
            .entries()
            .iter()
            .filter_map(|entry| entry.sync_file())
            .filter_map(|path| path.parent().map(Path::to_owned))
        {
            if paths.insert(path.clone()) {
                let label = path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                folders.push(crate::sync::SyncFolder { label, path });
            }
        }

        let mut places = Vec::new();
        for folder in folders {
            attempt.check_cancel()?;
            for entry in list_folder_vaults(&folder.path).unwrap_or_default() {
                let id = format!("folder-{}", places.len());
                let (source, state) = if let Some(id) = known.linked_file(&entry.path) {
                    (Source::Here(id), PlaceState::Here)
                } else {
                    let state = if entry.downloaded {
                        PlaceState::Ready
                    } else {
                        PlaceState::Waiting
                    };
                    (Source::Folder(entry.path.clone()), state)
                };
                local.sources.insert(id.clone(), source);
                places.push(Place {
                    id,
                    name: folder_name(&entry.path),
                    place: display_text(&folder.label),
                    at: file_time(&entry.path),
                    state,
                });
            }
        }
        let account = if attempt.account.has_account() {
            Account::NeedsKey
        } else {
            Account::None
        };
        let list_connect = attempt.fence.epoch.is_some() && self.account_current(attempt);
        self.finish_list(attempt, places, account, list_connect);
        if list_connect && let Err(error) = self.add_connect(host, attempt, local) {
            self.failure(attempt, Step::Choose, error);
        }
        Ok(())
    }

    fn account_current(&self, attempt: &Attempt) -> bool {
        let epoch = attempt.fence.epoch.or(*lock(&attempt.start));
        epoch.is_some() && attempt.account.epoch() == epoch && attempt.account.is_open()
    }

    fn finish_list(
        &self,
        attempt: &Arc<Attempt>,
        places: Vec<Place>,
        account: Account,
        listing_connect: bool,
    ) {
        self.shared.update(attempt, |flow| {
            flow.busy = listing_connect;
            flow.snapshot.step = if listing_connect {
                Step::Listing
            } else {
                Step::Choose
            };
            flow.snapshot.text = places.is_empty().then(|| EMPTY.to_owned());
            flow.snapshot.places = places;
            flow.snapshot.account = account;
        });
    }

    fn open_account(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
    ) -> Result<()> {
        {
            let host = lock(host);
            if host.lock_is_pushing() {
                return Err(locking());
            }
            attempt.check(&host)?;
        }
        let account = &attempt.account;
        if !account.has_account() {
            return Err(ConnectError::NoAccount.into());
        }
        if account.store().is_none() {
            return Err(ConnectError::KeychainUnavailable.into());
        }
        if attempt.fence.epoch.is_none() && lock(&attempt.start).is_none() {
            // Do the account file check outside the Host lock. Check the original
            // selection again before the ticket can read any key.
            let follow = account.open_for_start();
            {
                let host = lock(host);
                let mut start = lock(&attempt.start);
                *start = account.start_epoch();
                // A vault unlocked (or a lock click begun) meanwhile changes the fence:
                // the start step ends and the next poll follows that vault again.
                if attempt.check_cancel().is_err() || attempt.fence != Fence::of(&host) {
                    drop(start);
                    attempt.end_start();
                    return Err(Error::changed());
                }
            }
            if let Follow::Read(ticket) = follow {
                account.open_now(ticket);
            }
        } else if let Some(ticket) = account.retry() {
            attempt.check(&lock(host))?;
            account.open_now(ticket);
        }
        attempt.check(&lock(host))?;
        match account.state() {
            SessionState::Removed(error) | SessionState::SignedOut(error) => Err(error.into()),
            _ if self.account_current(attempt) => self.add_connect(host, attempt, local),
            _ => Err(ConnectError::SignedOut.into()),
        }
    }

    fn add_connect(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
    ) -> Result<()> {
        let known = Known::read(host, attempt)?;
        let stores = attempt.account.with_account(|account| {
            if attempt.check_cancel().is_err() {
                return Err(ConnectError::Cancelled);
            }
            let id = account.state().account_id.clone();
            let device = account.state().device_id.clone();
            let stores = account
                .vault_stores()?
                .into_iter()
                .filter(|store| !store.shared || account.shares_store(&store.team_id))
                .collect::<Vec<_>>();
            Ok((id, device, stores))
        })?;
        attempt.check(&lock(host))?;

        local.sources.retain(|id, _| !id.starts_with("connect-"));
        self.shared.update(attempt, |flow| {
            let (account, device, stores) = stores;
            let places = &mut flow.snapshot.places;
            places.retain(|row| !row.id.starts_with("connect-"));
            for store in stores {
                let id = format!("connect-{}", places.len());
                let (source, state) = if let Some(local) = known.identities.get(&store.vault_id) {
                    (Source::Here(local.clone()), PlaceState::Here)
                } else {
                    let state = if belongs_to(&store, &device) {
                        PlaceState::Ready
                    } else {
                        PlaceState::Waiting
                    };
                    let source = Source::Connect {
                        account: account.clone(),
                        store: store.clone(),
                    };
                    (source, state)
                };
                places.push(Place {
                    id: id.clone(),
                    name: display_text(&store.name),
                    place: "Apassy Connect".to_owned(),
                    at: Some(store.created_at),
                    state,
                });
                local.sources.insert(id, source);
            }
            flow.busy = false;
            flow.snapshot.step = Step::Choose;
            flow.snapshot.account = Account::Open;
            flow.snapshot.text = places.is_empty().then(|| EMPTY.to_owned());
        });
        Ok(())
    }

    fn choose(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
        id: &str,
    ) -> Result<()> {
        let known = Known::read(host, attempt)?;
        match local.sources.get(id).ok_or_else(Error::changed)? {
            Source::Here(id) => {
                let id = id.clone();
                self.open_here(host, attempt, known, id)
            }
            Source::Folder(path) => {
                let path = path.clone();
                self.folder(host, attempt, local, &known.data, path)
            }
            Source::Connect { account, store } => {
                let (account, store) = (account.clone(), store.clone());
                self.connect(host, attempt, local, account, store)
            }
        }
    }

    fn work_dir<'a>(&self, local: &'a mut Local) -> Result<&'a Path> {
        if local.work_dir.is_none() {
            private_dir(&self.downloads)?;
            local.work_dir = Some(
                tempfile::Builder::new()
                    .prefix("attempt-")
                    .tempdir_in(&self.downloads)
                    .map_err(|_| Error::io())?,
            );
        }
        Ok(local
            .work_dir
            .as_ref()
            .expect("work directory exists")
            .path())
    }

    fn folder(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
        data: &Path,
        path: PathBuf,
    ) -> Result<()> {
        let name = folder_name(&path);
        let folder = path.parent().ok_or_else(Error::io)?;
        // Do not create a work directory or a local vault alongside the source.
        let resolved = fs::canonicalize(folder).map_err(|_| Error::io())?;
        let data = fs::canonicalize(data).map_err(|_| Error::io())?;
        if data.starts_with(&resolved) {
            return Err(Error::new(
                "invalid_input",
                "This folder holds Apassy’s own data. Move the synced copy into a folder of its own, then choose it again.",
            ));
        }
        if resolved.starts_with(&data) {
            return Err(Error::new(
                "invalid_input",
                "Choose a synced file outside Apassy’s local data folder.",
            ));
        }
        let snapshot = self.work_dir(local)?.join("folder-copy");
        let text = format!("Downloading “{name}”…");
        self.step(attempt, Step::Downloading, Some(text.clone()), true);
        let mut waiting = false;
        let hash = loop {
            attempt.check(&lock(host))?;
            let entry = list_folder_vaults(folder)?
                .into_iter()
                .find(|entry| entry.path == path)
                .ok_or_else(|| Error::new("not_found", "Apassy cannot find the synced copy."))?;
            if entry.downloaded {
                if waiting {
                    self.step(attempt, Step::Downloading, Some(text.clone()), true);
                }
                let (_, hash) = copy_cloud_to_new(&path, &snapshot)?;
                break hash;
            }
            if !waiting {
                if self.discover_platform {
                    start_download(&path);
                }
                self.step(
                    attempt,
                    Step::Waiting,
                    Some("Waiting for iCloud Drive…".to_owned()),
                    true,
                );
                waiting = true;
            }
            thread::park_timeout(POLL);
        };
        attempt.check(&lock(host))?;
        local.ready = Some(Ready {
            name,
            plain: plain_name(&vaults::name_from_path(&path)),
            copy: Copy::Folder {
                source: path,
                snapshot,
                hash,
            },
        });
        self.passphrase_step(attempt, local);
        Ok(())
    }

    fn connect(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
        account_id: String,
        store: VaultStoreView,
    ) -> Result<()> {
        let name = display_text(&store.name);
        self.step(
            attempt,
            Step::Downloading,
            Some(format!("Downloading “{name}”…")),
            true,
        );
        if !self.account_current(attempt) {
            return Err(ConnectError::SignedOut.into());
        }
        let mut failure = None;
        let joined = attempt.account.with_account(|account| {
            if attempt.check_cancel().is_err() {
                return Err(ConnectError::Cancelled);
            }
            if account.state().account_id != account_id {
                failure = Some(Error::changed());
                return Ok(None);
            }
            let fresh = account
                .vault_stores()?
                .into_iter()
                .find(|item| item.team_id == store.team_id);
            let Some(fresh) = fresh.filter(|fresh| fresh.vault_id == store.vault_id) else {
                failure = Some(Error::changed());
                return Ok(None);
            };
            account.signer_policy()?;
            if attempt.check_cancel().is_err() {
                return Err(ConnectError::Cancelled);
            }
            let origin = account.client().origin().to_owned();
            match RelaySync::joined_from_store(account, &fresh) {
                Ok(joined) => Ok(Some((Arc::new(joined), origin))),
                Err(StoreError::Connect(error)) => Err(error),
                Err(error) => {
                    failure = Some(error.into());
                    Ok(None)
                }
            }
        })?;
        let Some((joined, origin)) = joined else {
            return Err(failure.unwrap_or_else(Error::changed));
        };
        // End an earlier watcher first: its end closes the session that it watches.
        local.download_watch = None;
        local.download_watch = Some(DownloadWatch::new(attempt, joined.clone())?);
        attempt.check(&lock(host))?;
        let dir = self.work_dir(local)?;
        match self.download(host, attempt, &joined, dir) {
            Ok(download) if download.vault_id() == store.vault_id => {
                local.ready = Some(Ready {
                    name,
                    plain: plain_name(&store.name),
                    copy: Copy::Connect {
                        joined,
                        download,
                        origin,
                    },
                });
                self.passphrase_step(attempt, local);
            }
            Ok(_) => return Err(Error::changed()),
            Err(error @ (SyncError::WaitsForAccountDevice | SyncError::HistoryUnverified)) => {
                let (head, exception) = if error == SyncError::WaitsForAccountDevice {
                    (joined.waiting_head(), Exception::Departed)
                } else {
                    (joined.unverified_history_head(), Exception::WithoutHistory)
                };
                let head = head.ok_or_else(Error::changed)?;
                let (policy, device) = attempt.account.with_account(|account| {
                    let device = account
                        .verified_list()
                        .and_then(|list| list.removed_name(&head.key))
                        .map(display_text);
                    Ok((crate::connect::signer_policy(account.state()), device))
                })?;
                let confirmation = Confirmation {
                    joined,
                    name,
                    plain: plain_name(&store.name),
                    origin,
                    head,
                    exception,
                    policy,
                    device,
                };
                self.step(attempt, Step::Confirm, Some(confirmation.text()), false);
                local.confirmation = Some(confirmation);
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn download(
        &self,
        host: &Mutex<Host>,
        attempt: &Attempt,
        joined: &JoinedDevice,
        dir: &Path,
    ) -> std::result::Result<RelayDownload, SyncError> {
        let result = joined.download(dir);
        if matches!(result, Err(SyncError::ChecksDeviceList)) {
            if attempt.check(&lock(host)).is_err() || !self.account_current(attempt) {
                return Err(SyncError::Vault(VaultErrorKind::Locked));
            }
            let updated = attempt.account.with_account(|account| {
                if attempt.check_cancel().is_err() {
                    return Err(ConnectError::Cancelled);
                }
                let status = account.refresh_shares(&[])?;
                let team = joined.team_id();
                let asked = if joined.follows_shared_signers()
                    || status.stores.iter().any(|store| store.team_id == team)
                {
                    status.asked_for(team)
                } else {
                    status.own_read
                };
                Ok(asked.map(|asked| (crate::connect::signer_policy(account.state()), asked)))
            });
            if let Ok(Some((policy, asked))) = updated {
                joined.set_signers(Some(policy));
                joined.note_device_list(asked);
                if attempt.check(&lock(host)).is_ok() && self.account_current(attempt) {
                    return joined.download(dir);
                }
            }
        }
        result
    }

    fn confirm(&self, host: &Mutex<Host>, attempt: &Arc<Attempt>, local: &mut Local) -> Result<()> {
        let id = {
            let state = lock(&self.shared.state);
            state
                .flow
                .as_ref()
                .filter(|flow| Arc::ptr_eq(attempt, &flow.attempt))
                .map(|flow| flow.snapshot.attempt)
                .ok_or_else(Error::changed)?
        };
        let Confirmation {
            joined,
            name,
            plain,
            origin,
            head,
            exception,
            policy,
            device,
        } = local.confirmation.as_ref().ok_or_else(Error::changed)?;
        let action = local
            .confirmation
            .as_ref()
            .ok_or_else(Error::changed)?
            .action();
        let (gate, epoch, has_vault) = {
            let host = lock(host);
            attempt.check(&host)?;
            let has_vault = attempt.fence.epoch.is_some();
            let epoch = attempt
                .fence
                .epoch
                .or(*lock(&attempt.start))
                .ok_or_else(Error::changed)?;
            (host.owner_gate(), epoch, has_vault)
        };
        if !self.account_current(attempt) {
            return Err(ConnectError::SignedOut.into());
        }
        let visible = attempt.clone();
        let prompt = &self.shared.prompt;
        let context = Arc::new(PromptContext {
            attempt: id,
            subject: "open",
            item: None,
            question: None,
            deadline: prompt.deadline(),
            still_shown: Box::new(move || visible.check_cancel().is_ok()),
        });
        // Without a vault there is no passphrase to check: the prompt shows no
        // passphrase field and has no passphrase fallback (fail closed).
        let proof = if has_vault {
            authorize_prompted(
                prompt,
                &gate,
                &action,
                context,
                false,
                &AuthCancel::new(),
                || Ok(()),
            )
        } else {
            authorize_touch_id_prompted(prompt, &gate, &action, context, &AuthCancel::new())
        }
        .map_err(|error| {
            let code = match error {
                OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => "cancelled",
                OwnerAuthError::SessionChanged => "changed",
                _ => "owner_check_failed",
            };
            Error::new(code, "The owner check did not pass.")
        })?;

        let (joined, name, plain, origin, head, exception) = (
            joined.clone(),
            name.clone(),
            plain.clone(),
            origin.clone(),
            head.clone(),
            *exception,
        );
        let policy = policy.clone();
        let device = device.clone();
        attempt.check(&lock(host))?;
        if !self.account_current(attempt) {
            return Err(Error::changed());
        }
        // A signed device list or name can change during the prompt. Refuse the
        // proof if it no longer covers the facts shown in the sheet.
        let (current_policy, current_device, current_name) =
            attempt.account.with_account(|account| {
                if attempt.check_cancel().is_err() {
                    return Err(ConnectError::Cancelled);
                }
                if joined.follows_shared_signers() {
                    account.refresh_shares(&[])?;
                }
                let policy = account.signer_policy()?;
                let device = account
                    .verified_list()
                    .and_then(|list| list.removed_name(&head.key))
                    .map(display_text);
                // The sheet named the store: the proof covers that name only.
                let store = account
                    .vault_stores()?
                    .into_iter()
                    .find(|store| store.team_id == joined.team_id())
                    .map(|store| display_text(&store.name));
                Ok((policy, device, store))
            })?;
        if current_policy != policy
            || current_device != device
            || current_name.as_ref() != Some(&name)
        {
            return Err(Error::changed());
        }
        attempt.check(&lock(host))?;
        let rechecked = match joined.check_adoption_head() {
            Err(SyncError::WaitsForAccountDevice) if matches!(exception, Exception::Departed) => {
                joined.waiting_head()
            }
            Err(SyncError::HistoryUnverified) if matches!(exception, Exception::WithoutHistory) => {
                joined.unverified_history_head()
            }
            _ => None,
        };
        if rechecked.as_ref() != Some(&head) {
            return Err(Error::changed());
        }
        attempt.check(&lock(host))?;
        proof.check(&action, &epoch).map_err(|_| Error::changed())?;
        self.step(
            attempt,
            Step::Downloading,
            Some(format!("Downloading “{name}”…")),
            true,
        );
        let dir = self.work_dir(local)?;
        let download = joined
            .download_approved(dir, &head, matches!(exception, Exception::Departed))
            .map_err(|error| {
                if error == SyncError::PreconditionFailed {
                    Error::changed()
                } else {
                    error.into()
                }
            })?;
        attempt.check(&lock(host))?;
        // The proof and any deferred window seed are consumed by this one check.
        local.confirmation = None;
        local.ready = Some(Ready {
            name,
            plain,
            copy: Copy::Connect {
                joined,
                download,
                origin,
            },
        });
        self.passphrase_step(attempt, local);
        Ok(())
    }

    fn passphrase_step(&self, attempt: &Arc<Attempt>, local: &Local) {
        if let Some(ready) = local.ready.as_ref() {
            self.step(
                attempt,
                Step::Passphrase,
                Some(format!("Enter the passphrase of “{}”.", ready.name)),
                false,
            );
        }
    }

    fn step(&self, attempt: &Arc<Attempt>, step: Step, text: Option<String>, busy: bool) {
        self.shared.update(attempt, |flow| {
            flow.busy = busy;
            flow.snapshot.step = step;
            flow.snapshot.text = text;
            flow.snapshot.error = None;
        });
    }

    fn open_here(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        known: Known,
        id: String,
    ) -> Result<()> {
        let path = known
            .registry
            .get(&id)
            .ok_or_else(Error::changed)?
            .path
            .clone();
        let existing = attempt.fence.path.as_deref() == Some(&path);
        let vault = if existing {
            None
        } else {
            attempt.check(&lock(host))?;
            Some(Selection {
                vault: Vault::open(&path).map_err(SyncError::from)?,
                staged: None,
            })
        };
        self.commit(
            host,
            attempt,
            &known.registry,
            known.registry.clone(),
            &id,
            vault,
        )
    }

    fn adopt(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        local: &mut Local,
        passphrase: Zeroizing<String>,
    ) -> Result<Option<(Arc<JoinedDevice>, u64)>> {
        let ready = local.ready.as_ref().ok_or_else(Error::not_ready)?;
        let known = Known::read(host, attempt)?;
        // The vault ID of a Connect copy is in its checked head. A folder copy tells it
        // only with the passphrase: the staging below reads it, without an extra KDF.
        if let Copy::Connect { download, .. } = &ready.copy {
            if !self.account_current(attempt) {
                return Err(Error::changed());
            }
            if let Some(id) = known.identities.get(download.vault_id()).cloned() {
                return self.open_here(host, attempt, known, id).map(|()| None);
            }
        }

        let mut registry = known.registry.clone();
        let name = registry.free_name(&ready.plain);
        let vaults = vaults::vaults_dir(&known.data);
        private_dir(&vaults)?;
        // Reserve a private directory by exclusive creation. Cleanup can remove
        // every SQLite companion in it without touching another vault or attempt.
        let dir = tempfile::Builder::new()
            .prefix("adopted-")
            .tempdir_in(vaults)
            .map_err(|_| Error::io())?;
        // The marker says "not committed" to a later start after a crash. It stays
        // locked while this attempt stages, so another instance leaves it alone.
        let marker = dir.path().join(STAGING_MARKER);
        let held = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker)
            .map_err(|_| Error::io())?;
        held.try_lock().map_err(|_| Error::io())?;
        let file_name = registry.new_vault_path(&known.data, &name);
        let path = dir
            .path()
            .canonicalize()
            .map_err(|_| Error::io())?
            .join(file_name.file_name().ok_or_else(Error::io)?);
        let id = registry.add(&name, &path, vaults::now())?;
        let mut staged = Staged {
            dir: Some(dir),
            marker: Some((marker, held)),
            state: known.data.join("sync").join(format!("{id}.json")),
            wrote_state: false,
        };

        attempt.check(&lock(host))?;
        let (mut vault, link, vault_id) = match &ready.copy {
            Copy::Folder {
                source,
                snapshot,
                hash,
            } => {
                let folder = source.parent().ok_or_else(Error::io)?;
                let file = source
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(Error::io)?;
                let sync =
                    FolderSync::new(SyncConfig::in_data_dir(&known.data, &path, folder, &id));
                let (vault, report) =
                    sync.adopt_snapshot(file, snapshot, hash.clone(), &passphrase)?;
                (
                    vault,
                    SyncLink::new(&id, folder, file),
                    report.identity.vault_id,
                )
            }
            Copy::Connect {
                joined,
                download,
                origin,
            } => {
                let relay =
                    RelaySync::new(RelayConfig::in_data_dir(&known.data, &path, origin, &id));
                // Unlocked by the staging itself: no further KDF.
                let (vault, report) = relay.stage_adoption(joined, download, &passphrase, true)?;
                let mut link = report.link;
                link.connect = true;
                (vault, SyncLink::relay(&id, link), report.identity.vault_id)
            }
        };
        staged.wrote_state = true;
        if let Some(existing) = known.identities.get(&vault_id).cloned() {
            // The same vault is already on this Mac: drop the staged file, then open
            // the local one. The database closes before its directory goes.
            drop(vault);
            drop(staged);
            return self
                .open_here(host, attempt, known, existing)
                .map(|()| None);
        }
        attempt.check(&lock(host))?;
        if vault.is_locked() {
            vault.unlock(&passphrase).map_err(SyncError::from)?;
        }
        drop(passphrase);
        let _ = vault.prune_previous_values();
        registry.entry_mut(&id).ok_or_else(Error::changed)?.sync = Some(link);
        self.commit(
            host,
            attempt,
            &known.registry,
            registry,
            &id,
            Some(Selection {
                vault,
                staged: Some(staged),
            }),
        )?;
        Ok(match &ready.copy {
            Copy::Connect {
                joined, download, ..
            } => Some((joined.clone(), download.version())),
            Copy::Folder { .. } => None,
        })
    }

    fn commit(
        &self,
        host: &Mutex<Host>,
        attempt: &Arc<Attempt>,
        original: &Registry,
        mut registry: Registry,
        id: &str,
        selection: Option<Selection>,
    ) -> Result<()> {
        if selection.is_some() {
            // The node records the end of its sessions while the old vault is still
            // selected, as `Host::open_vault`. Its stop joins threads, so it runs
            // outside the Host lock. The switch below finds it stopped; if the commit
            // fails, the host starts it again at its next poll.
            let node = {
                let host = lock(host);
                attempt.check(&host)?;
                host.node.node.clone().filter(|_| host.session.has_file())
            };
            if let Some(node) = node {
                node.stop();
            }
            #[cfg(debug_assertions)]
            test_hooks::node_stopped();
        }
        let mut host = lock(host);
        attempt.check(&host)?;
        if !lock(&self.shared.state)
            .flow
            .as_ref()
            .is_some_and(|flow| Arc::ptr_eq(attempt, &flow.attempt))
        {
            return Err(Error::changed());
        }
        if host.registry() != original {
            return Err(Error::changed());
        }
        let (seed, epoch) = if let Some(Selection { vault, mut staged }) = selection {
            // The marker goes first, while its lock is still held: a crash before the
            // save then leaves an unlisted folder, never a listed vault with a marker
            // that a later cleanup could take for an abandoned staging.
            let saved = registry.mark_opened(id, vaults::now()).and_then(|()| {
                if let Some(staged) = staged.as_mut() {
                    staged.release_marker();
                }
                registry.save(&host.vault_list.data_dir)
            });
            if let Err(error) = saved {
                // The database closes before its staging directory goes.
                drop(vault);
                drop(staged);
                return Err(error.into());
            }
            if let Some(mut staged) = staged {
                staged.keep();
            }

            // The new file is ready. Retire the old vault now. Pending sync
            // changes will go up on the next unlock, without a network call here.
            host.session.set_before_lock(None);
            host.sync.hook_installed = false;
            if host.session.has_file() {
                host.stop_node();
            }
            let _ = host.lock_ending_runs(crate::owner::owner_store::ENDED_BY_SWITCH);
            let path = vault.path().to_owned();
            let epoch = (!vault.is_locked()).then(|| vault.epoch());
            host.session.install(vault, path);
            host.vault_list.registry = registry;
            host.mark_vault_opened(id);
            host.refresh_touch_id_setting();
            host.sync_track_open_vault();
            (self.shared.waker)(Topic::Session);
            let seed = epoch.map(|epoch| {
                let window = host.session.owner_window.clone();
                let generation = window.generation();
                (window, epoch, generation)
            });
            (seed, epoch)
        } else {
            (None, None)
        };
        attempt.end_start();
        *lock(&attempt.committed) = epoch;
        self.shared.update(attempt, |flow| {
            flow.busy = false;
            flow.snapshot.step = Step::Done;
            flow.snapshot.text = None;
            flow.snapshot.error = None;
        });
        drop(host);
        if let Some((window, epoch, generation)) = seed {
            window.seed(epoch, CheckMethod::Passphrase, generation);
        }
        Ok(())
    }
}

struct Selection {
    // Drop the database before its staging directory on any refusal.
    vault: Vault,
    staged: Option<Staged>,
}

struct Staged {
    dir: Option<TempDir>,
    /// The staging marker and its open, locked file.
    marker: Option<(PathBuf, fs::File)>,
    state: PathBuf,
    wrote_state: bool,
}

impl Staged {
    /// Remove the marker file just before the registry save. Its lock stays held until
    /// [`Self::keep`] or the drop, so no other instance acts on the folder meanwhile.
    fn release_marker(&mut self) {
        if let Some((marker, _)) = self.marker.as_ref() {
            let _ = fs::remove_file(marker);
        }
    }

    /// The registry lists the vault now: keep its directory and release the marker.
    fn keep(&mut self) {
        self.wrote_state = false;
        if let Some(dir) = self.dir.take() {
            let _ = dir.keep();
        }
        if let Some((marker, held)) = self.marker.take() {
            let _ = fs::remove_file(&marker);
            drop(held);
        }
    }
}

/// Test seams of the open flow. Debug builds only.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod test_hooks {
    use std::sync::{Arc, Mutex, PoisonError};

    type Hook = Arc<dyn Fn() + Send + Sync>;

    static NODE_STOPPED: Mutex<Option<Hook>> = Mutex::new(None);

    /// Run `hook` where a commit stops the node, outside the Host lock. A test can hold
    /// the commit there as a slow node stop.
    pub fn on_node_stop(hook: Option<Hook>) {
        *NODE_STOPPED.lock().unwrap_or_else(PoisonError::into_inner) = hook;
    }

    pub(super) fn node_stopped() {
        let hook = NODE_STOPPED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if self.wrote_state {
            let _ = fs::remove_file(&self.state);
        }
    }
}

fn belongs_to(store: &VaultStoreView, device: &str) -> bool {
    store
        .devices
        .iter()
        .any(|item| item.device_id == device && item.store_device_id > 0)
}

fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
        .map_err(|_| Error::io())?;
    if !path.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
        return Err(Error::io());
    }
    Ok(())
}

/// Check a file that the app passes to `open_begin`. A synced copy ends in exactly
/// [`SYNC_FILE_EXTENSION`]: folder sync links that exact name, so a copy whose extension
/// differs only in case gets a clear request to rename it, not a second copy beside it
/// later. Any other file in a synced folder (`synced`) is not a synced copy: `vault_open`
/// sends it here, and this flow cannot adopt it, so the answer says what to do at once.
fn check_file(path: &Path, synced: bool) -> Result<()> {
    if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(Error::new(
            "invalid_input",
            "Choose an absolute path to a synced vault.",
        ));
    }
    let suffix = SYNC_FILE_EXTENSION.trim_start_matches('.');
    let extension = path.extension().and_then(|ext| ext.to_str());
    if extension == Some(suffix) {
        return Ok(());
    }
    if extension.is_some_and(|ext| ext.eq_ignore_ascii_case(suffix)) {
        return Err(Error::new(
            "invalid_input",
            "Rename the file so that it ends in “.apassy”, then choose it again.",
        ));
    }
    if synced {
        return Err(Error::new(
            "synced_folder",
            "This file is in a synced folder. To open it as a vault, move it to a folder on this Mac. To use a synced vault, choose its file that ends in “.apassy”.",
        ));
    }
    Err(Error::new(
        "invalid_input",
        "Choose a synced vault file that ends in “.apassy”.",
    ))
}

/// Whether `path` (`real` with aliases resolved) is in a folder that sync uses: the
/// folder of a registered folder sync link, or iCloud Drive, a CloudStorage provider or
/// Dropbox in one of `homes`. These are the roots of the guard of `vault_open`.
fn in_synced_folder(registry: &Registry, path: &Path, real: &Path, homes: &[PathBuf]) -> bool {
    let inside = |folder: &Path| path.starts_with(folder) || real.starts_with(folder);
    registry
        .entries()
        .iter()
        .filter_map(|entry| entry.sync.as_ref())
        .any(|link| !link.is_relay() && link.folder.is_absolute() && inside(&link.folder))
        || homes.iter().any(|home| {
            [
                "Library/Mobile Documents",
                "Library/CloudStorage",
                "Dropbox",
            ]
            .iter()
            .any(|folder| inside(&home.join(folder)))
        })
}

/// A name for the vault list: without control, format and other hidden characters, at
/// most the length that the registry accepts. An empty result gets the registry's
/// default name.
fn plain_name(text: &str) -> String {
    crate::text::strip_hidden(text)
        .trim()
        .chars()
        .take(vaults::MAX_NAME_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn folder_name(path: &Path) -> String {
    display_text(&vaults::name_from_path(path))
}

fn file_time(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::owner_prompt::OwnerPromptEvent;

    /// Each `open_status` fixture has the keys and the JSON types of a real snapshot of
    /// its step, and each `sync_flow` fixture those of a real flow.
    #[test]
    fn the_open_and_flow_fixtures_have_the_shape_of_real_snapshots() {
        fn same_shape(actual: &serde_json::Value, expected: &serde_json::Value, key: &str) {
            use serde_json::Value;
            match (actual, expected) {
                (Value::Object(actual), Value::Object(expected)) => {
                    let mut have: Vec<_> = actual.keys().collect();
                    let mut want: Vec<_> = expected.keys().collect();
                    have.sort();
                    want.sort();
                    assert_eq!(have, want, "{key}");
                    for (field, shape) in expected {
                        same_shape(&actual[field.as_str()], shape, &format!("{key}.{field}"));
                    }
                }
                (Value::Array(actual), Value::Array(expected)) => {
                    assert_eq!(actual.len(), expected.len(), "{key}");
                    for (value, shape) in actual.iter().zip(expected) {
                        same_shape(value, shape, key);
                    }
                }
                _ => assert_eq!(
                    std::mem::discriminant(actual),
                    std::mem::discriminant(expected),
                    "{key}: the fixture has {expected}, Rust sends {actual}"
                ),
            }
        }
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/contracts/mac-core-v1/fixtures/sync-open.json"
        ))
        .unwrap();
        let steps = [
            ("listing", Step::Listing),
            ("choose", Step::Choose),
            ("downloading", Step::Downloading),
            ("waiting", Step::Waiting),
            ("confirm", Step::Confirm),
            ("passphrase", Step::Passphrase),
            ("opening", Step::Opening),
            ("done", Step::Done),
            ("failed", Step::Failed),
        ];
        for (name, step) in steps {
            let key = format!("open_status_{name}");
            let expected = &fixtures[key.as_str()]["response"]["result"];
            let places = if step == Step::Choose {
                [PlaceState::Ready, PlaceState::Here, PlaceState::Waiting]
                    .into_iter()
                    .map(|state| Place {
                        id: "ready".to_owned(),
                        name: "Example".to_owned(),
                        place: "Test Folder".to_owned(),
                        at: Some(1_764_875_000),
                        state,
                    })
                    .collect()
            } else {
                Vec::new()
            };
            let snapshot = Snapshot {
                attempt: 1,
                step,
                places,
                account: match expected["account"].as_str() {
                    Some("none") => Account::None,
                    Some("needs_key") => Account::NeedsKey,
                    _ => Account::Open,
                },
                text: None,
                error: (step == Step::Failed).then(|| Error::new("unavailable", "Try again.")),
            };
            let actual = serde_json::to_value(&snapshot).unwrap();
            same_shape(&actual, expected, &key);
            assert_eq!(actual["step"], expected["step"], "{key}");
            assert_eq!(actual["account"], expected["account"], "{key}");
        }

        for step in ["working", "owner_check", "done", "failed"] {
            let key = format!("sync_flow_{step}");
            let expected = &fixtures[key.as_str()]["response"]["result"];
            // As the sync desk of the Mac core makes it, then ends it.
            let mut flow = crate::host::sync::SyncFlow {
                attempt: 1,
                vault: "work".to_owned(),
                kind: "off_check".to_owned(),
                step: step.to_owned(),
                text: None,
                error: None,
                last_device: None,
                waiting_change: None,
                can_delete: None,
            };
            if step == "done" {
                flow.last_device = Some(true);
                flow.waiting_change = Some(true);
                flow.can_delete = Some(true);
            }
            if step == "failed" {
                flow.error = Some(crate::host::connect_account::AccountSyncError {
                    code: "unavailable".to_owned(),
                    text: "Try again.".to_owned(),
                });
            }
            same_shape(&serde_json::to_value(&flow).unwrap(), expected, &key);
        }
    }

    fn finished(host: &Host, committed: Option<[u8; 32]>) -> Arc<Attempt> {
        Arc::new(Attempt {
            fence: Fence::of(host),
            account: host.connect_session(),
            start: Mutex::new(None),
            watching: Mutex::new(false),
            changed: Condvar::new(),
            cancelled: AtomicBool::new(false),
            committed: Mutex::new(committed),
        })
    }

    #[test]
    fn a_lock_after_the_commit_ends_the_receipt_of_the_attempt() {
        let data = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        host.vault_list.data_dir = data.path().to_owned();
        let desk = OpenDesk::new(
            &host,
            Arc::new(OwnerPrompt::new(None::<fn(OwnerPromptEvent<'_>)>)),
            Some(data.path()),
        );
        // The host has no unlocked vault: its epoch differs from the committed one.
        for (committed, ended) in [(Some([7; 32]), true), (None, false)] {
            let attempt = finished(&host, committed);
            lock(&desk.shared.state).flow = Some(Flow {
                attempt: attempt.clone(),
                snapshot: Snapshot {
                    attempt: 1,
                    step: Step::Done,
                    places: Vec::new(),
                    account: Account::None,
                    text: None,
                    error: None,
                },
                busy: false,
            });
            desk.tick(&host);
            assert_eq!(attempt.cancelled.load(Ordering::Acquire), ended);
            // A finished attempt keeps its snapshot.
            assert!(desk.status().is_some());
        }
    }

    #[test]
    fn a_plain_name_has_no_hidden_characters() {
        assert_eq!(plain_name(" Wo\u{202e}rk\u{200b}\n "), "Work");
        assert_eq!(plain_name("\u{202e}"), "");
        assert_eq!(
            plain_name(&"a".repeat(60)).chars().count(),
            vaults::MAX_NAME_CHARS
        );
    }

    #[test]
    fn open_begin_names_each_file_that_it_cannot_take() {
        assert!(check_file(Path::new("/tmp/Work.apassy"), true).is_ok());
        let upper = check_file(Path::new("/tmp/Work.APASSY"), true).unwrap_err();
        assert_eq!(upper.code, "invalid_input");
        assert!(upper.text.contains("Rename"));
        for file in ["/tmp/Work.db", "/tmp/Work.txt"] {
            assert_eq!(
                check_file(Path::new(file), true).unwrap_err().code,
                "synced_folder"
            );
            let outside = check_file(Path::new(file), false).unwrap_err();
            assert_eq!(outside.code, "invalid_input");
            assert!(!outside.text.contains("synced folder"));
        }
        assert_eq!(
            check_file(Path::new("Work.apassy"), true).unwrap_err().code,
            "invalid_input"
        );
    }

    #[test]
    fn synced_folders_are_linked_folders_and_the_known_roots() {
        let home = PathBuf::from("/Users/synthetic");
        let mut registry = Registry::new();
        let id = registry.add("Work", Path::new("/data/work.db"), 1).unwrap();
        registry.entry_mut(&id).unwrap().sync = Some(SyncLink::new(
            &id,
            Path::new("/Volumes/Shared/Apassy"),
            "Work.apassy",
        ));
        let synced = |path: &str| {
            in_synced_folder(
                &registry,
                Path::new(path),
                Path::new(path),
                std::slice::from_ref(&home),
            )
        };
        assert!(synced("/Volumes/Shared/Apassy/Other.db"));
        assert!(synced("/Users/synthetic/Dropbox/Apassy/Work.db"));
        assert!(synced(
            "/Users/synthetic/Library/Mobile Documents/com~apple~CloudDocs/Work.db"
        ));
        assert!(!synced("/Users/synthetic/Documents/Work.db"));
    }
}
