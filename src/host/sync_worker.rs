//! Folder and relay sync in the background (ADR 0014 and ADR 0022,
//! docs/operations/sync.md section 4).
//!
//! One worker thread owns the schedule of the sync of the open vault. It runs also when
//! the window is hidden, minimized, or covered, or when the display sleeps: the window
//! draws no frame then, so the schedule must not depend on one.
//!
//! What it does, in each step ([`SyncWorker::tick`]):
//!
//! - every [`LOCAL_EVERY`] it looks for a change of a credential in the open, unlocked
//!   vault, and pushes it [`SETTLE`] after it first saw it;
//! - every [`CHECK_EVERY`] (every [`DOWNLOAD_EVERY`] while iCloud downloads the file of
//!   the open vault) it reads the status of each synced vault of the list, asks iCloud
//!   for a download (again every [`DOWNLOAD_AGAIN`] while the file stays in iCloud: a
//!   change from another device leaves it there, and iCloud can drop a request; a
//!   request that did not end yet is not started again, [`crate::sync::start_download`]),
//!   and merges the synced file of the open vault when it changed.
//!
//! A vault that syncs through the relay has no file to look at. The worker pulls it at
//! the first step after an unlock, every [`RELAY_PULL_EVERY`] as a fallback, at the
//! retry time after a failed pull, and at once when the waiter thread hears of a new
//! version: the waiter holds a long poll on the
//! relay (`GET /v1/sync/head?wait=25`) while the open vault is unlocked and its device
//! key is in memory. A lock drops the key and the access token and ends the relay calls
//! in flight, the long poll and a download or an upload of the worker
//! ([`crate::sync::RelaySync::forget`]): the window does it at the lock, and the worker
//! looks at the lock every [`LOCK_CHECK_EVERY`] while the key is in memory.
//!
//! Nothing spins on the relay. A relay sync that fails waits 5 seconds, then 10, 20,
//! 40, and 60 (at least 60 after a `429`), whatever asks for it; a command of the window
//! starts again at once. The waiter signals one version once: when the relay still
//! answers at once with the same versions (the pull failed or backs off, or the relay
//! answers every poll at once), it waits 5 seconds, then doubles up to 60.
//!
//! A Mac that another Mac removed from the relay stops at once
//! ([`crate::sync::RelaySync::is_removed`]): the first refusal, of the waiter or of a
//! sync, shows "Removed from the relay" for that vault, and the waiter asks the relay
//! about it no more. The worker asks once more only at
//! [`crate::sync::RelaySync::removed_until`] (every 15 minutes), since a suspended relay
//! refuses the same way; a sync that works then clears the status and the waiter goes
//! on. Turning relay sync off or joining again ends it too. Folder sync and the other
//! vaults go on.
//! The relay steps of a sync run without the vault mutex
//! ([`crate::sync::RelaySync::sync_shared`]): the window and the agent broker keep the
//! vault during a download or an upload.
//!
//! It syncs only the open vault that the window tracks, and only while that vault is
//! unlocked. A run that waits for the owner does not hold it: the broker checks each
//! credential of the run again after the answer (its revision, variable, declaration,
//! and hosts) against the first check of the call that takes the answer, and a merge
//! that takes another version of a credential raises its revision. The same request
//! again joins the waiting question only with the credentials as they were when it
//! showed; otherwise that question ends and the call asks again
//! ([`crate::broker::approvals::ApprovalQueue::wait_for_question`]). So an answer starts
//! a run only with the credentials as they were when its question showed. The
//! window reads the statuses and takes the events ([`SyncEvent`]) in each frame; it
//! shows them, and it does no sync I/O for the schedule.
//!
//! Lock order. A folder sync takes the sync op lock ([`SyncWorker::op_lock`]) first and
//! the vault mutex second, here and in the window (`sync_quietly`, `sync_enable`,
//! `sync_disable`, `sync_take_passphrase`, `sync_replace_damaged`, `sync_open_vault`).
//! A relay sync never takes the op lock, so the window never waits for the network: it
//! takes the guard of its own vault ([`crate::sync::RelaySync`], one relay sync of a
//! vault at a time) and then the vault mutex, only for each local step. "Turn off"
//! takes that guard with [`crate::sync::RelaySync::stop_runs`], which ends the relay
//! calls of the sync that runs, then the op lock, then the vault mutex. The step before
//! a lock ([`crate::owner::owner_store::BeforeLock`]) runs with the vault mutex held:
//! it never takes the op lock, it does not wait for a relay sync that runs (it skips its
//! push, and the change goes up after the next unlock), and its relay calls end within
//! [`BEFORE_LOCK_LIMIT`]. The worker holds its schedule mutex for a whole step, outside
//! all of them; the window never takes it. The plan, output, and wake mutexes are taken
//! last, one at a time, and only for a copy.
//!
//! The native Mac app (`crate::host::sync::controls`) takes them in the other order:
//! the op lock first, then the relay run guard of the old link
//! ([`crate::sync::RelaySync::stop_runs`]) for a change of place or Turn Off, then the
//! Host mutex and the vault mutex, each only for a short local step. This cannot
//! deadlock with the worker: a relay round of the worker takes only that run guard and
//! never the op lock, and no native code takes the op lock while it holds a run guard.
//! A folder round of the worker takes the op lock, so it never runs during such a
//! change. The egui window, whose "Turn off" takes the run guard before the op lock,
//! does not run in the native app, so the two orders never meet in one process. The
//! native op lock waits at most 15 seconds and then answers `busy`.
//!
//! The health mutex (the sync log and the stuck notice, [`SyncHealth`]) and the hook
//! mutex are taken last, alone; the notice hook runs with no lock held.
//!
//! Each failed sync of the open vault, and each status of it that says it waits or
//! fails, goes to [`SyncHealth`]: a line in the sync log, and after some minutes one
//! notification through the hook of the app ([`SyncWorker::set_stuck_notifier`]). A
//! sync that works ends the streak (docs/operations/sync.md, section 7).
//!
//! A vault store of Apassy Connect (plan s7 unit M3) has the plan states of its account
//! ([`ConnectState`]): "Connect: past due" while the grace lasts (sync works), and
//! "Connect: read-only until <date>" once Connect refuses pushes with `403
//! plan_required`. Then the pulls go on (the waiter's new versions and every
//! [`RELAY_PULL_EVERY`]), each merge is kept, a change of this Mac stays on this Mac and
//! does not ask the relay every few seconds, and the next sync that pushes ends the
//! state. A store whose account is signed out on this Mac waits with "Connect: signed
//! out" until Settings › Connect signs in.
//!
//! A relay copy on the hosted relay whose free path ended (`410 free_connect_ended`, or
//! `410 hosted_retired` once the hosted relay serves Apassy Connect only; plan s7 unit
//! M5) stops at the first refusal: the worker and the waiter ask that relay nothing more
//! for this sync ([`ConnectState::HostedEnded`]), the vault on this Mac stays as it is,
//! and the window offers the choices of the notice (your own node, or Apassy Connect).
//! Another sync of the vault (a move) starts again.
//!
//! A vault store that Apassy Connect deleted when an account was recovered
//! ([`crate::sync::RelaySync::store_deleted`], which the window sets from the account file)
//! stops the same way: the worker and the waiter ask Connect nothing more for it, its row
//! shows [`ConnectState::StoreDeleted`] for every vault of the list, and the window says it
//! once ([`deleted_copy_words`]). The vault on this Mac stays as it is.
//!
//! The waiter thread never takes the op lock or the schedule mutex. It takes the plan
//! mutex for a copy, then the vault mutex alone and only to see whether the vault is
//! unlocked. It waits on the relay with no lock held, then sets the pull flag and takes
//! the wake mutex, or takes the output mutex alone to show a removal. Its own sleep uses
//! the waiter mutex, which nothing else holds with another lock.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::host::{Topic, Waker};

use crate::broker::SharedVault;
use crate::host::sync_health::{LogDetails, StuckNotice, SyncHealth, SyncKind};
use crate::native::SyncStuckReason;
use crate::relay::membership::PathEnded;
use crate::sync::{
    FileStatus, FolderSync, RelayPoll, RelayRefusal, RelaySync, StoreDeleted, StorePlan, SyncError,
    SyncOutcome, VaultSync, is_plan_refusal, waits_for_account,
};
use crate::vault::{Vault, VaultErrorKind};

/// How often the worker looks at the synced file of each vault.
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(30);
/// How often it looks again while iCloud downloads the file of the open vault.
pub(crate) const DOWNLOAD_EVERY: Duration = Duration::from_secs(2);
/// How long it waits for a download that it asked iCloud for before it asks again:
/// iCloud can drop a request (a failed or a cancelled download).
pub(crate) const DOWNLOAD_AGAIN: Duration = Duration::from_secs(30);
/// How often it looks for a change of a credential in the open vault.
pub(crate) const LOCAL_EVERY: Duration = Duration::from_secs(3);
/// A change of a credential syncs this long after the worker first saw it: 5 to 8
/// seconds after the change.
pub(crate) const SETTLE: Duration = Duration::from_secs(5);
/// How often the worker pulls the open vault from the relay when the waiter hears
/// nothing: a fallback for a long poll that missed a push.
pub(crate) const RELAY_PULL_EVERY: Duration = Duration::from_secs(5 * 60);
/// The long poll of the waiter (the relay holds at most 25 seconds).
const RELAY_WAIT: Duration = Duration::from_secs(25);
/// The first wait after a failed relay sync, or of the waiter after an error or an
/// answer that brought nothing new. It doubles up to [`RELAY_RETRY_MAX`].
const RELAY_RETRY_FIRST: Duration = Duration::from_secs(5);
const RELAY_RETRY_MAX: Duration = Duration::from_secs(60);
/// The shortest wait after a `429` of the relay (`Retry-After: 60`).
const RELAY_RATE_WAIT: Duration = Duration::from_secs(60);
/// How often the worker looks at the lock while the device key is in memory, so that a
/// lock drops the key and ends the long poll soon.
pub(crate) const LOCK_CHECK_EVERY: Duration = Duration::from_secs(1);
/// How long the waiter sleeps while there is nothing to wait for.
const RELAY_IDLE: Duration = Duration::from_secs(2);
/// The shortest wait of the thread between two steps.
const MIN_WAIT: Duration = Duration::from_millis(200);
/// The longest wait of a stop for a step that runs. A relay transfer ends at once at the
/// stop; a step that still runs after this ends on its own.
const STOP_WAIT: Duration = Duration::from_secs(5);
/// The relay calls of the step before a lock end within this time.
pub(crate) const BEFORE_LOCK_LIMIT: Duration = Duration::from_secs(10);
/// The most events that wait for a frame. A hidden window can draw none for hours.
const MAX_EVENTS: usize = 32;
/// How often the worker adds the newer verified devices of the Connect account to the
/// vault stores of the list (plan s7 unit M5; connect-account-v1 sections 7.5 and 8).
pub(crate) const REGISTER_EVERY: Duration = Duration::from_secs(5 * 60);

/// The Connect account of this Mac as the window hands it to the worker: the account in
/// memory, which the worker locks only for its Connect calls.
pub(crate) type AccountSlot = crate::connect::AccountSlot;

/// The lock around each sync operation that changes files. Take it before the vault
/// mutex.
pub(crate) type SyncOpLock = Arc<Mutex<()>>;

/// Posts the notification of a vault that does not sync: the list ID, the vault name,
/// and the reason. It runs on the thread that saw it, with no lock of the worker held.
pub(crate) type StuckHook = Arc<dyn Fn(&str, &str, SyncStuckReason) + Send + Sync>;

/// The status of a synced vault in plain words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UiStatus {
    /// Up to date. The time of the last sync, in Unix seconds.
    UpToDate(Option<u64>),
    /// A change waits to sync, on this Mac or in the folder.
    Syncing,
    /// iCloud has not downloaded the synced file to this Mac yet.
    Waiting,
    /// The synced file has a new passphrase from another Mac.
    NeedsPassphrase,
    /// The synced folder is not there.
    FolderUnavailable,
    /// The synced file is damaged.
    Damaged,
    /// Another problem, in words.
    Problem(String),
    /// A vault store of Apassy Connect in a plan state of its account.
    Connect(ConnectState),
}

/// The plan state of a vault store of Apassy Connect, for its status (plan s7 unit M3,
/// connect-billing-v1 section 8). Times are Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectState {
    /// `past_due` within its grace: the sync works until `grace_until`. `last` is the
    /// time of the last sync.
    PastDue {
        last: Option<u64>,
        grace_until: Option<u64>,
    },
    /// Connect refuses pushes; pulls work until `until`.
    ReadOnly { until: Option<u64> },
    /// Connect refuses pulls too; the copy goes at `delete_at`.
    Suspended { delete_at: Option<u64> },
    /// The account of this Mac is signed out: the sync waits for "Sign In…".
    SignedOut,
    /// The hosted relay ended this free relay copy (`410`, plan s7 unit M5): Apassy asks
    /// it nothing more, and the vault on this Mac is safe. The choices: your own node, or
    /// Apassy Connect.
    HostedEnded(PathEnded),
    /// Apassy Connect deleted the vault store of this vault when an account was recovered
    /// (connect-account-v1 section 9): Apassy asks it nothing more, and the vault on this
    /// Mac is safe. The choice: a new vault store for the vault.
    StoreDeleted(StoreDeleted),
}

/// The state of a vault store that Apassy Connect deleted at a recovery, in a sentence.
pub(crate) fn deleted_copy_words(why: StoreDeleted) -> &'static str {
    match why {
        StoreDeleted::Recovered => {
            "The copy at Apassy Connect was deleted by the account recovery."
        }
        StoreDeleted::OwnerRecovered => {
            "The copy at Apassy Connect was deleted: its owner recovered their account."
        }
    }
}

/// The state of a free relay copy whose path the hosted relay ended, in a sentence: why,
/// that the vault stays on this Mac, and the two choices of the notice (plan s7 unit M5; plans
/// section 5: relay sync is not the paid feature, Apassy Connect is).
pub(crate) fn ended_copy_words(why: PathEnded) -> String {
    let head = match why {
        PathEnded::FreeEnded => format!(
            "Relay sync on the old hosted server ended with Apassy {}.",
            crate::relay::membership::FREE_RELAY_PATHS_END_VERSION
        ),
        PathEnded::Retired => "The old hosted server no longer keeps relay copies.".to_owned(),
    };
    format!(
        concat!(
            "{} The vault stays on this ",
            crate::computer!(),
            ". Sync through your own ",
            crate::computer!(),
            " or Linux node (free), or move the copy to Apassy Connect."
        ),
        head
    )
}

impl ConnectState {
    /// The state after a refused push of a store, from the plan the window read last.
    pub(crate) fn refused(plan: Option<StorePlan>) -> Self {
        match plan {
            Some(StorePlan::Suspended { delete_at }) => Self::Suspended { delete_at },
            Some(StorePlan::ReadOnly { until }) => Self::ReadOnly { until },
            _ => Self::ReadOnly { until: None },
        }
    }
}

impl UiStatus {
    pub(crate) fn from_error(err: SyncError) -> Self {
        match err {
            SyncError::NotDownloaded => Self::Waiting,
            SyncError::NeedsPassphrase => Self::NeedsPassphrase,
            SyncError::FolderUnavailable => Self::FolderUnavailable,
            SyncError::Damaged => Self::Damaged,
            other => Self::Problem(other.to_string()),
        }
    }

    pub(crate) fn from_file(status: FileStatus, last: Option<u64>) -> Self {
        match status {
            FileStatus::UpToDate => Self::UpToDate(last),
            FileStatus::Changed | FileStatus::Missing => Self::Syncing,
            FileStatus::NotDownloaded => Self::Waiting,
            FileStatus::FolderUnavailable => Self::FolderUnavailable,
        }
    }
}

/// What a sync of the worker means for the window. Each event names the vault (its list
/// ID); the window drops an event about a vault that is not open any more.
#[derive(Debug, Clone, PartialEq, Eq)]
// The outcome holds the merge report (with the link notes of schema 35); a few events a
// sync, so the size of the largest variant costs nothing worth a box.
#[allow(clippy::large_enum_variant)]
pub(crate) enum SyncEvent {
    /// A sync finished. Its merge can have kept conflict copies or skipped variables.
    Synced { id: String, outcome: SyncOutcome },
    /// A failure for a note. The window shows the same text once.
    Failure { id: String, text: String },
    /// The passphrase changed on another Mac.
    NeedsPassphrase(String),
    /// The synced file is damaged.
    Damaged(String),
}

/// What the window hands to the worker.
#[derive(Default)]
struct Plan {
    /// Grows with each change of the open vault, and after a sync of the window. The
    /// next step starts its schedule again.
    generation: u64,
    /// The list ID and the sync of the open vault, when sync is on for it.
    open: Option<(String, VaultSync)>,
    /// Each synced vault of the list.
    synced: Vec<(String, VaultSync)>,
    /// The name of each vault of the list, by list ID, for a notification.
    names: BTreeMap<String, String>,
    /// The vault slot of the session.
    vault: Option<SharedVault>,
    /// Grows twice at each [`SyncWorker::move_vault`]: it is odd while the vault is out of
    /// both slots.
    vault_moves: u64,
    /// The Connect account of this Mac while the app has an account session
    /// ([`SyncWorker::set_account`]).
    account: Option<AccountSlot>,
    /// Set when `account` goes (a lock, another session): a step that holds the account
    /// sends no further Connect request ([`crate::connect::ConnectAccount::set_stop`]).
    account_stop: Arc<AtomicBool>,
}

/// The schedule. Only a step holds it.
#[derive(Default)]
struct Schedule {
    wake_sync: bool,
    wake_items: bool,
    generation: u64,
    next_check: Option<Instant>,
    next_local_check: Option<Instant>,
    /// A change of a credential that waits to sync, and when the worker saw it.
    changed_since: Option<Instant>,
    /// List IDs of vaults for which the worker asked iCloud for a download, and when.
    downloads: BTreeMap<String, Instant>,
    /// When the worker pulls the open vault from the relay next. `None`: at once.
    next_relay_pull: Option<Instant>,
    /// Relay syncs that failed in a row, and when the next one may run.
    relay_failures: u32,
    relay_retry_at: Option<Instant>,
    /// Connect refuses the pushes of the open vault store (read-only): a change of this
    /// Mac waits for a pull, which tries the push once more, instead of its own sync.
    read_only: bool,
    /// When the worker adds the newer devices of the account to the vault stores next.
    /// `None`: at the first step with an account.
    next_register: Option<Instant>,
}

/// What the window reads.
#[derive(Default)]
struct Output {
    /// The status of each synced vault of the list, by list ID.
    statuses: BTreeMap<String, UiStatus>,
    /// A change of a credential in the open vault waits to sync.
    change_waits: bool,
    events: Vec<SyncEvent>,
}

impl Output {
    /// Queue an event for the window. The oldest goes when the queue is full.
    fn push(&mut self, event: SyncEvent) {
        if self.events.len() >= MAX_EVENTS {
            self.events.remove(0);
        }
        self.events.push(event);
    }

    /// The status of a vault store that was deleted at a recovery for `id`, with its note
    /// when the status is new. Returns whether it changed.
    fn show_deleted(&mut self, id: &str, why: StoreDeleted) -> bool {
        let status = UiStatus::Connect(ConnectState::StoreDeleted(why));
        let changed = self.statuses.insert(id.to_owned(), status.clone()) != Some(status);
        if changed {
            self.push(SyncEvent::Failure {
                id: id.to_owned(),
                text: deleted_copy_words(why).to_owned(),
            });
        }
        changed
    }
}

#[derive(Default)]
struct Shared {
    op: SyncOpLock,
    plan: Mutex<Plan>,
    schedule: Mutex<Schedule>,
    out: Mutex<Output>,
    /// Set by a command of the window. The thread resets it.
    wake: Mutex<bool>,
    woken: Condvar,
    stop: AtomicBool,
    repaint: Mutex<Option<Waker>>,
    /// Set by the waiter: the relay has a new version of the open vault.
    pull: AtomicBool,
    /// The last relay sync of the open vault failed, and the next waits
    /// ([`relay_backoff`]). The step before a lock then does not push.
    relay_backoff: Arc<AtomicBool>,
    /// Wakes the waiter: a stop, or another open vault. The waiter resets it.
    waiter_wake: Mutex<bool>,
    waiter_woken: Condvar,
    /// The relay syncs whose hosted relay ended their free path (`410`), by the state
    /// path of their [`crate::sync::RelayConfig`]: the worker and the waiter call them no
    /// more. Another relay sync of the same vault has another state path.
    ended: Mutex<BTreeMap<PathBuf, PathEnded>>,
    /// The sync log and the streaks of failures.
    health: Mutex<SyncHealth>,
    /// The notification of a vault that does not sync.
    stuck_hook: Mutex<Option<StuckHook>>,
    /// The download requests of the worker, for the tests.
    #[cfg(test)]
    downloads_asked: std::sync::atomic::AtomicUsize,
    /// The account devices that the worker added to vault stores, for the tests.
    #[cfg(test)]
    registered: std::sync::atomic::AtomicUsize,
    /// The one Apassy Connect account session of the app (plan s7 unit M5b): a vault
    /// store signs with its key, and with none while it is closed or removed.
    connect: Mutex<Option<Arc<crate::connect::AccountSession>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the hosted relay ended the free path of `relay` (`410`).
fn ended_of(shared: &Shared, relay: &RelaySync) -> Option<PathEnded> {
    lock(&shared.ended).get(&relay.config().state_path).copied()
}

fn is_unlocked(vault: &SharedVault) -> bool {
    lock(vault).as_ref().is_some_and(|open| !open.is_locked())
}

/// The vault in the slot is the one of `sync`. A switch can change the slot just
/// before the window tracks the new vault.
fn same_vault(sync: &VaultSync, vault: &Vault) -> bool {
    std::fs::canonicalize(sync.vault_path()).is_ok_and(|path| path == vault.path())
}

/// How the vault of `sync` syncs, for the log.
fn kind_of(sync: &VaultSync) -> SyncKind {
    match sync {
        VaultSync::Folder(_) => SyncKind::Folder,
        VaultSync::Relay(relay) if relay.uses_account_key() => SyncKind::Connect,
        VaultSync::Relay(_) => SyncKind::Relay,
    }
}

/// What a line of the sync log says about the synced file of `sync`. A folder reads the
/// status of its file (no key); a relay has the hash of its last copy only.
fn log_details(sync: &VaultSync) -> LogDetails {
    let last = || {
        sync.state()
            .ok()
            .flatten()
            .and_then(|state| state.last_file_sha256)
    };
    match sync {
        VaultSync::Folder(folder) => match folder.status() {
            Ok(report) => LogDetails {
                file_status: Some(report.status),
                file_sha256: report.file_sha256,
                last_sha256: report.last_file_sha256,
            },
            Err(_) => LogDetails {
                last_sha256: last(),
                ..LogDetails::default()
            },
        },
        VaultSync::Relay(_) => LogDetails {
            last_sha256: last(),
            ..LogDetails::default()
        },
    }
}

/// What a status of the open vault means for [`SyncHealth`].
enum Observed {
    /// Up to date.
    Synced,
    /// It waits or fails.
    Failed(SyncError, LogDetails),
}

/// The wait after `failures` failed relay syncs in a row: 5 seconds, doubling up to 60.
fn relay_backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(4);
    (RELAY_RETRY_FIRST * 2u32.pow(doublings)).min(RELAY_RETRY_MAX)
}

impl Shared {
    fn wake(&self) {
        *lock(&self.wake) = true;
        self.woken.notify_all();
    }

    fn wake_waiter(&self) {
        *lock(&self.waiter_wake) = true;
        self.waiter_woken.notify_all();
    }

    /// The waiter waits for a wake or `interval`. Returns false after `stop`.
    fn waiter_sleep(&self, interval: Duration) -> bool {
        let guard = lock(&self.waiter_wake);
        let (mut guard, _) = self
            .waiter_woken
            .wait_timeout_while(guard, interval, |woken| {
                !*woken && !self.stop.load(Ordering::SeqCst)
            })
            .unwrap_or_else(PoisonError::into_inner);
        *guard = false;
        !self.stop.load(Ordering::SeqCst)
    }

    /// Wait for a command or `interval`. Returns false after `stop`.
    fn sleep(&self, interval: Duration) -> bool {
        let guard = lock(&self.wake);
        let (mut guard, _) = self
            .woken
            .wait_timeout_while(guard, interval, |woken| {
                !*woken && !self.stop.load(Ordering::SeqCst)
            })
            .unwrap_or_else(PoisonError::into_inner);
        *guard = false;
        !self.stop.load(Ordering::SeqCst)
    }

    fn repaint(&self, topic: Topic) {
        let wake = lock(&self.repaint).clone();
        if let Some(wake) = wake {
            wake(topic);
        }
    }

    /// Start the schedule again after a command of the window.
    fn catch_up(&self, schedule: &mut Schedule, generation: u64) {
        if schedule.generation != generation {
            *schedule = Schedule {
                generation,
                downloads: std::mem::take(&mut schedule.downloads),
                next_register: schedule.next_register,
                ..Schedule::default()
            };
            self.relay_backoff.store(false, Ordering::SeqCst);
            lock(&self.out).change_waits = false;
        }
    }

    /// One step: see [`SyncWorker::tick`].
    fn tick(&self, now: Instant) -> Option<Instant> {
        let mut schedule = lock(&self.schedule);
        let (generation, open, vault, moves) = {
            let plan = lock(&self.plan);
            (
                plan.generation,
                plan.open.clone(),
                plan.vault.clone(),
                plan.vault_moves,
            )
        };
        self.catch_up(&mut schedule, generation);
        lock(&self.health).retain(open.as_ref().map(|(id, _)| id.as_str()));
        let unlocked = vault.as_ref().is_some_and(is_unlocked);
        let relay = open.as_ref().and_then(|(_, sync)| sync.as_relay());
        // A vault that moved to the slot of a lock click meanwhile is not locked: the next
        // step sees its new slot.
        let moved = || {
            let now_moves = lock(&self.plan).vault_moves;
            now_moves != moves || !moves.is_multiple_of(2)
        };
        if let Some(relay) = relay
            && !unlocked
            && !moved()
        {
            // A lock ends the waiter and drops the token (contract section 5).
            relay.forget();
            self.pull.store(false, Ordering::SeqCst);
        }
        // A removed Mac asks the relay only at its next try (contract section 13).
        let removed_until = relay.and_then(RelaySync::removed_until);
        let removed = removed_until.is_some_and(|until| now < until);
        if removed_until.is_some()
            && let Some((id, _)) = &open
        {
            schedule.wake_sync |= self.show_removed(id);
        }
        // A relay copy whose free path ended asks nothing more (plan s7 unit M5), nor does
        // a vault store that Connect deleted at a recovery.
        let ended = relay.and_then(|relay| ended_of(self, relay));
        let deleted = relay.and_then(RelaySync::store_deleted);
        if let (Some(why), Some((id, _))) = (deleted, &open) {
            schedule.wake_sync |= self.show_deleted(id, why);
        }
        let removed = removed || ended.is_some() || deleted.is_some();
        if removed {
            self.pull.store(false, Ordering::SeqCst);
        }
        // A failed relay sync waits for its time, whatever asks for it.
        let relay_due =
            relay.is_none() || (!removed && schedule.relay_retry_at.is_none_or(|at| now >= at));
        // A relay pull: the waiter heard of a new version, or its time came (the first
        // step after an unlock, the retry after a failure, or RELAY_PULL_EVERY). The pull
        // flag stays set while the relay sync backs off.
        if unlocked
            && relay.is_some()
            && relay_due
            && (self.pull.swap(false, Ordering::SeqCst)
                || schedule.next_relay_pull.is_none_or(|at| now >= at))
            && let (Some((id, sync)), Some(vault)) = (&open, &vault)
        {
            self.sync_open(now, &mut schedule, id, sync, vault);
        }
        if unlocked
            && let (Some((_, sync)), Some(vault)) = (&open, &vault)
            && schedule.next_local_check.is_none_or(|at| now >= at)
        {
            schedule.next_local_check = Some(now + LOCAL_EVERY);
            let changed = {
                let slot = lock(vault);
                slot.as_ref()
                    .filter(|open| !open.is_locked() && same_vault(sync, open))
                    .and_then(|open| sync.local_changed(open).ok())
                    .unwrap_or(false)
            };
            match (changed, schedule.changed_since) {
                (true, None) => schedule.changed_since = Some(now),
                (false, Some(_)) => schedule.changed_since = None,
                _ => {}
            }
            let waits = schedule.changed_since.is_some();
            let before = std::mem::replace(&mut lock(&self.out).change_waits, waits);
            schedule.wake_sync |= before != waits;
        }
        let settled = schedule
            .changed_since
            .is_some_and(|since| now.saturating_duration_since(since) >= SETTLE);
        let relay_due =
            relay.is_none() || (!removed && schedule.relay_retry_at.is_none_or(|at| now >= at));
        if settled
            && unlocked
            && relay_due
            && !schedule.read_only
            && let (Some((id, sync)), Some(vault)) = (&open, &vault)
        {
            self.sync_open(now, &mut schedule, id, sync, vault);
        }
        if schedule.next_check.is_none_or(|at| now >= at) {
            self.check(now, &mut schedule, open.as_ref(), vault.as_ref());
        }
        let register = self.register_step(now, &mut schedule);
        let unlocked = vault.as_ref().is_some_and(is_unlocked);
        let local = schedule
            .next_local_check
            .filter(|_| open.is_some() && unlocked);
        // A pull time that passed (the vault locked or changed during the pull) asks for
        // no step: the next step comes from the other times, not every MIN_WAIT.
        let relay_pull = schedule
            .next_relay_pull
            .filter(|at| relay.is_some() && !removed && unlocked && *at > now);
        // The next try of a removed Mac.
        let removed_try = removed_until.filter(|at| unlocked && *at > now);
        // While the key is in memory, a lock must drop it soon.
        let lock_check = relay
            .filter(|relay| relay.has_session())
            .map(|_| now + LOCK_CHECK_EVERY);
        let next = [
            schedule.next_check,
            local,
            relay_pull,
            removed_try,
            lock_check,
            register,
        ]
        .into_iter()
        .flatten()
        .min();
        let wake_sync = std::mem::take(&mut schedule.wake_sync);
        let wake_items = std::mem::take(&mut schedule.wake_items);
        drop(schedule);
        if wake_sync {
            self.repaint(Topic::Sync);
        }
        if wake_items {
            self.repaint(Topic::Items);
        }
        next
    }

    /// One look at the synced files: the statuses, a download request, and a sync of
    /// the open vault when its file changed.
    fn check(
        &self,
        now: Instant,
        schedule: &mut Schedule,
        open: Option<&(String, VaultSync)>,
        vault: Option<&SharedVault>,
    ) {
        self.refresh(now);
        // "Synced 2 minutes ago" changes with the time.
        schedule.wake_sync = true;
        let status = open.and_then(|(id, _)| lock(&self.out).statuses.get(id).cloned());
        schedule.next_check = Some(
            now + if status == Some(UiStatus::Waiting) {
                DOWNLOAD_EVERY
            } else {
                CHECK_EVERY
            },
        );
        self.ask_icloud_for_others(now, schedule, open.map(|(id, _)| id.as_str()));
        let (Some((id, any_sync)), Some(vault)) = (open, vault) else {
            return;
        };
        let sync = match any_sync {
            VaultSync::Folder(sync) => sync,
            // No file to look at: the step pulls it at its own times (`tick`).
            VaultSync::Relay(_) => return,
        };
        if status != Some(UiStatus::Waiting) {
            schedule.downloads.remove(id);
        } else if schedule
            .downloads
            .get(id)
            .is_none_or(|asked| now.saturating_duration_since(*asked) >= DOWNLOAD_AGAIN)
        {
            schedule.downloads.insert(id.clone(), now);
            let _ = sync.request_download();
            #[cfg(test)]
            self.downloads_asked.fetch_add(1, Ordering::SeqCst);
        }
        let unlocked = is_unlocked(vault);
        let file_moved = matches!(
            sync.status().map(|report| report.status),
            Ok(FileStatus::Changed | FileStatus::Missing)
        );
        if unlocked && file_moved {
            self.sync_open(now, schedule, id, any_sync, vault);
        }
    }

    /// Ask iCloud for the synced file of each other folder vault of the list that waits
    /// for it (a newer version than the copy on this Mac, or no copy), so it is ready at
    /// its unlock. Again every [`DOWNLOAD_AGAIN`] while it waits.
    fn ask_icloud_for_others(&self, now: Instant, schedule: &mut Schedule, open: Option<&str>) {
        let synced = lock(&self.plan).synced.clone();
        let statuses = lock(&self.out).statuses.clone();
        for (id, any_sync) in &synced {
            let VaultSync::Folder(sync) = any_sync else {
                continue;
            };
            if Some(id.as_str()) == open {
                continue;
            }
            if statuses.get(id) != Some(&UiStatus::Waiting) {
                schedule.downloads.remove(id);
            } else if schedule
                .downloads
                .get(id)
                .is_none_or(|asked| now.saturating_duration_since(*asked) >= DOWNLOAD_AGAIN)
            {
                schedule.downloads.insert(id.clone(), now);
                let _ = sync.request_download();
            }
        }
    }

    /// Sync the open vault, when it is unlocked. A result for the owner becomes an
    /// event. A relay sync holds the vault mutex only for its local steps and never the
    /// op lock; a failed one waits before the next ([`relay_backoff`]), and the same
    /// failure again makes no new event.
    fn sync_open(
        &self,
        now: Instant,
        schedule: &mut Schedule,
        id: &str,
        sync: &VaultSync,
        vault: &SharedVault,
    ) {
        // A vault store takes the account key of the session now (plan s7 unit M5b).
        if let (Some(relay), Some(session)) = (sync.as_relay(), lock(&self.connect).clone())
            && relay.uses_account_key()
            && session.store().is_some()
        {
            relay.set_account_signer(session.signer());
        }
        let result = match sync {
            VaultSync::Relay(_) => sync.sync_shared(vault, |open| same_vault(sync, open)),
            VaultSync::Folder(_) => {
                let _op = lock(&self.op);
                sync.sync_shared(vault, |open| same_vault(sync, open))
            }
        };
        if let (Err(err), Some(relay)) = (&result, sync.as_relay())
            && waits_for_account(relay, *err)
        {
            // A vault store whose account is signed out on this Mac: it waits for
            // "Sign In…" in Settings › Connect, and says so once.
            schedule.next_relay_pull = Some(now + RELAY_PULL_EVERY);
            let status = UiStatus::Connect(ConnectState::SignedOut);
            let changed = lock(&self.out)
                .statuses
                .insert(id.to_owned(), status.clone())
                != Some(status);
            schedule.wake_sync |= changed;
            return;
        }
        if result == Err(SyncError::Vault(VaultErrorKind::Locked)) {
            // The vault locked or changed: nothing to tell.
            return;
        }
        if let (Err(SyncError::StoreDeleted), Some(relay)) = (&result, sync.as_relay())
            && let Some(why) = relay.store_deleted()
        {
            // The vault store went at a recovery: as an ended copy, one state and one note,
            // no retry.
            self.relay_backoff.store(true, Ordering::SeqCst);
            schedule.relay_failures = 0;
            schedule.relay_retry_at = None;
            schedule.next_relay_pull = None;
            schedule.changed_since = None;
            lock(&self.out).change_waits = false;
            schedule.wake_sync |= self.show_deleted(id, why);
            return;
        }
        if let (Err(err), Some(relay)) = (&result, sync.as_relay())
            && let Some(why) = PathEnded::of_sync(*err)
        {
            // The hosted relay ended this free relay copy: no back-off and no retry, one
            // state and one note. The vault on this Mac does not change.
            self.relay_backoff.store(true, Ordering::SeqCst);
            schedule.relay_failures = 0;
            schedule.relay_retry_at = None;
            schedule.next_relay_pull = None;
            schedule.changed_since = None;
            lock(&self.out).change_waits = false;
            schedule.wake_sync |= self.show_ended(id, relay, why);
            return;
        }
        let relay = sync.as_relay().is_some();
        let store = sync.as_relay().filter(|relay| relay.uses_account_key());
        let read_only = matches!(result, Err(err) if is_plan_refusal(err)) && store.is_some();
        schedule.read_only = read_only;
        if relay {
            match result {
                Ok(_) => {
                    schedule.relay_failures = 0;
                    schedule.relay_retry_at = None;
                    schedule.next_relay_pull = Some(now + RELAY_PULL_EVERY);
                    self.relay_backoff.store(false, Ordering::SeqCst);
                }
                Err(_) if read_only => {
                    // Read-only: the pulls keep their times, and the step before a lock
                    // does not push. Nothing waits for a back-off.
                    self.relay_backoff.store(true, Ordering::SeqCst);
                    schedule.relay_failures = 0;
                    schedule.relay_retry_at = None;
                    schedule.next_relay_pull = Some(now + RELAY_PULL_EVERY);
                }
                Err(SyncError::RemovedFromRelay)
                    if sync.as_relay().is_some_and(RelaySync::is_removed) =>
                {
                    // The next try of a removed Mac has a time of its own
                    // (`RelaySync::removed_until`).
                    self.relay_backoff.store(true, Ordering::SeqCst);
                    schedule.relay_failures = 0;
                    schedule.relay_retry_at = None;
                    schedule.next_relay_pull = None;
                }
                Err(err) => {
                    self.relay_backoff.store(true, Ordering::SeqCst);
                    schedule.relay_failures = schedule.relay_failures.saturating_add(1);
                    let mut wait = relay_backoff(schedule.relay_failures);
                    if err == SyncError::Relay(RelayRefusal::RateLimited) {
                        wait = wait.max(RELAY_RATE_WAIT);
                    }
                    schedule.relay_retry_at = Some(now + wait);
                    schedule.next_relay_pull = Some(now + wait);
                }
            }
        }
        schedule.changed_since = None;
        schedule.next_local_check = None;
        let last = result.is_ok().then(|| {
            sync.state()
                .ok()
                .flatten()
                .and_then(|state| state.last_sync_at)
        });
        if !read_only {
            // A read-only plan is a state of the account, not a sync that is stuck.
            self.record(now, id, sync, &result);
        }
        let id = id.to_owned();
        {
            let mut out = lock(&self.out);
            out.change_waits = false;
            match result {
                Ok(outcome) => {
                    schedule.wake_items |= outcome
                        .merge
                        .as_ref()
                        .is_some_and(|merge| merge.changed_local());
                    let status = match store.and_then(RelaySync::store_plan) {
                        Some(StorePlan::PastDue { grace_until }) => {
                            UiStatus::Connect(ConnectState::PastDue {
                                last: last.flatten(),
                                grace_until,
                            })
                        }
                        _ => UiStatus::UpToDate(last.flatten()),
                    };
                    out.statuses.insert(id.clone(), status);
                    out.push(SyncEvent::Synced { id, outcome });
                }
                Err(_) if read_only => {
                    let plan = store.and_then(RelaySync::store_plan);
                    let status = UiStatus::Connect(ConnectState::refused(plan));
                    let before = out.statuses.insert(id.clone(), status.clone());
                    if before.as_ref() != Some(&status) {
                        out.push(SyncEvent::Failure {
                            id,
                            text: "Sync: Apassy Connect takes no changes from this account now. Apassy still downloads the changes of your other devices, and keeps the changes of this Mac here until the plan is active again.".to_owned(),
                        });
                    }
                }
                Err(err) => {
                    let status = UiStatus::from_error(err);
                    let before = out.statuses.insert(id.clone(), status.clone());
                    if relay && before.as_ref() == Some(&status) {
                        // The same failure again: the window has said it.
                    } else {
                        match err {
                            SyncError::NeedsPassphrase => {
                                out.push(SyncEvent::NeedsPassphrase(id));
                            }
                            SyncError::Damaged => out.push(SyncEvent::Damaged(id)),
                            // A head whose signer is not verified yet: the window
                            // reads the lists again, and its status line says so.
                            SyncError::FolderUnavailable
                            | SyncError::NotDownloaded
                            | SyncError::RelayUnreachable
                            | SyncError::RelayBusy
                            | SyncError::ChecksDeviceList => {}
                            other => out.push(SyncEvent::Failure {
                                id,
                                text: format!("Sync: {other}."),
                            }),
                        }
                    }
                }
            }
        }
        schedule.wake_sync = true;
    }

    /// Every [`REGISTER_EVERY`] while the app has a Connect account session: the newer
    /// devices of the account join each vault store of the list
    /// (`RelaySync::register_account_devices`; only verified devices, connect-account-v1
    /// section 7.5, `ConnectAccount::register_own_store_device`), without the owner
    /// opening Settings. No owner check, as at the start of a store. An account that a
    /// call of the window holds waits for the next round. Returns the next time.
    fn register_step(&self, now: Instant, schedule: &mut Schedule) -> Option<Instant> {
        let (account, stores, stop) = {
            let plan = lock(&self.plan);
            let stores: Vec<RelaySync> = plan
                .synced
                .iter()
                .filter_map(|(_, sync)| sync.as_relay())
                .filter(|relay| relay.uses_account_key())
                .cloned()
                .collect();
            (plan.account.clone(), stores, Arc::clone(&plan.account_stop))
        };
        let account = account?;
        if stores.is_empty() {
            return None;
        }
        if schedule.next_register.is_some_and(|at| now < at) {
            return schedule.next_register;
        }
        schedule.next_register = Some(now + REGISTER_EVERY);
        let added = match account.try_lock() {
            Ok(mut guard) => match guard.as_mut() {
                Some(account) => {
                    // A lock during this step ends it between two requests.
                    account.set_stop(Some(stop));
                    let added = stores
                        .iter()
                        .filter_map(|relay| relay.register_account_devices(account).ok())
                        .map(|names| names.len())
                        .sum();
                    account.set_stop(None);
                    added
                }
                None => 0,
            },
            Err(_) => {
                // The window uses the account now: the next round tries again soon.
                schedule.next_register = Some(now + CHECK_EVERY);
                0
            }
        };
        #[cfg(test)]
        self.registered
            .fetch_add(added, std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let _ = added;
        schedule.next_register
    }

    /// The hosted relay ended the free path of `relay`, the relay sync of the vault `id`
    /// (`410`): it gets no call any more, its row shows [`ConnectState::HostedEnded`], and
    /// the window says it once ([`ended_copy_words`]).
    fn show_ended(&self, id: &str, relay: &RelaySync, why: PathEnded) -> bool {
        lock(&self.ended).insert(relay.config().state_path.clone(), why);
        let status = UiStatus::Connect(ConnectState::HostedEnded(why));
        let mut out = lock(&self.out);
        let before = out.statuses.insert(id.to_owned(), status.clone());
        let changed = before.as_ref() != Some(&status);
        if changed {
            out.push(SyncEvent::Failure {
                id: id.to_owned(),
                text: ended_copy_words(why),
            });
        }
        changed
    }

    /// The vault store of the vault `id` was deleted at a recovery
    /// ([`RelaySync::store_deleted`]): its row shows [`ConnectState::StoreDeleted`], and the
    /// window says it once ([`deleted_copy_words`]).
    fn show_deleted(&self, id: &str, why: StoreDeleted) -> bool {
        lock(&self.out).show_deleted(id, why)
    }

    /// Tell [`SyncHealth`] the result of a sync of the vault `id`, and post its notice.
    /// A sync that a lock ended (`Locked`) says nothing.
    fn record(
        &self,
        now: Instant,
        id: &str,
        sync: &VaultSync,
        result: &Result<SyncOutcome, SyncError>,
    ) {
        let notice = match result {
            Err(SyncError::Vault(VaultErrorKind::Locked)) => None,
            Ok(_) => {
                lock(&self.health).success(id);
                None
            }
            Err(err) => {
                lock(&self.health).failure(now, id, kind_of(sync), *err, || log_details(sync))
            }
        };
        self.announce(notice);
    }

    /// Post the notification of a vault that keeps failing, through the hook of the app.
    fn announce(&self, notice: Option<StuckNotice>) {
        let Some(notice) = notice else {
            return;
        };
        let name = lock(&self.plan).names.get(&notice.id).cloned();
        let hook = lock(&self.stuck_hook).clone();
        if let Some(hook) = hook {
            hook(
                &notice.id,
                name.as_deref().unwrap_or("Vault"),
                notice.reason,
            );
        }
    }

    /// The relay refused the device of the vault `id`: show "Removed from the relay" for
    /// it, once, with a note. The step before a lock does not push to it.
    fn show_removed(&self, id: &str) -> bool {
        self.relay_backoff.store(true, Ordering::SeqCst);
        let status = UiStatus::from_error(SyncError::RemovedFromRelay);
        let mut out = lock(&self.out);
        let before = out.statuses.insert(id.to_owned(), status.clone());
        let shown = before.as_ref() != Some(&status);
        if shown {
            out.push(SyncEvent::Failure {
                id: id.to_owned(),
                text: format!("Sync: {}.", SyncError::RemovedFromRelay),
            });
        }
        shown
    }

    /// See [`SyncWorker::refresh`]. The status of the open folder vault goes to
    /// [`SyncHealth`]: up to date ends a streak; waiting for iCloud, a folder that is
    /// away, and a failed read count as failures.
    fn refresh(&self, now: Instant) -> bool {
        let (synced, open) = {
            let plan = lock(&self.plan);
            (
                plan.synced.clone(),
                plan.open.as_ref().map(|(id, _)| id.clone()),
            )
        };
        let previous = lock(&self.out).statuses.clone();
        let mut statuses = BTreeMap::new();
        let mut observed = None;
        // The vault stores that were deleted at a recovery: each says it once.
        let mut deleted = Vec::new();
        for (id, sync) in synced {
            let kept = previous.get(&id).filter(|status| {
                matches!(
                    status,
                    UiStatus::NeedsPassphrase
                        | UiStatus::Damaged
                        | UiStatus::Problem(_)
                        | UiStatus::Connect(_)
                )
            });
            let status = match &sync {
                VaultSync::Folder(sync) => {
                    let report = sync.status();
                    if open.as_deref() == Some(id.as_str()) {
                        observed = match &report {
                            Ok(report) => match report.status {
                                FileStatus::UpToDate if kept.is_none() => Some(Observed::Synced),
                                FileStatus::NotDownloaded | FileStatus::FolderUnavailable => {
                                    let err = if report.status == FileStatus::NotDownloaded {
                                        SyncError::NotDownloaded
                                    } else {
                                        SyncError::FolderUnavailable
                                    };
                                    Some(Observed::Failed(
                                        err,
                                        LogDetails {
                                            file_status: Some(report.status),
                                            file_sha256: report.file_sha256.clone(),
                                            last_sha256: report.last_file_sha256.clone(),
                                        },
                                    ))
                                }
                                _ => None,
                            },
                            Err(err) => Some(Observed::Failed(*err, LogDetails::default())),
                        }
                        .map(|observed| (id.clone(), observed));
                    }
                    match (kept, report) {
                        (Some(kept), Ok(report)) if report.status == FileStatus::UpToDate => {
                            kept.clone()
                        }
                        (_, Ok(report)) => UiStatus::from_file(report.status, report.last_sync_at),
                        (_, Err(err)) => UiStatus::from_error(err),
                    }
                }
                // The relay status needs the key: the last known state, or the result
                // of the last sync of the worker.
                VaultSync::Relay(sync) => match (sync.store_deleted(), kept, sync.state()) {
                    (Some(why), _, Ok(Some(_))) => {
                        deleted.push((id.clone(), why));
                        UiStatus::Connect(ConnectState::StoreDeleted(why))
                    }
                    // The mark went (the window found the store again): the next sync says.
                    (
                        None,
                        Some(UiStatus::Connect(ConnectState::StoreDeleted(_))),
                        Ok(Some(state)),
                    ) => UiStatus::UpToDate(state.last_sync_at),
                    (_, Some(kept), Ok(Some(_))) => kept.clone(),
                    (_, _, Ok(Some(state))) => UiStatus::UpToDate(state.last_sync_at),
                    (_, _, Ok(None)) => UiStatus::from_error(SyncError::NotEnabled),
                    (_, _, Err(err)) => UiStatus::from_error(err),
                },
            };
            statuses.insert(id, status);
        }
        let changed = {
            let mut out = lock(&self.out);
            if let Some(id) = open
                && out.change_waits
                && let Some(UiStatus::UpToDate(_)) = statuses.get(&id)
            {
                statuses.insert(id, UiStatus::Syncing);
            }
            let changed = out.statuses != statuses;
            out.statuses = statuses;
            for (id, why) in deleted {
                let status = UiStatus::Connect(ConnectState::StoreDeleted(why));
                if previous.get(&id) != Some(&status) {
                    out.push(SyncEvent::Failure {
                        id,
                        text: deleted_copy_words(why).to_owned(),
                    });
                }
            }
            changed
        };
        if let Some((id, observed)) = observed {
            let notice = {
                let mut health = lock(&self.health);
                match observed {
                    Observed::Synced => {
                        health.success(&id);
                        None
                    }
                    Observed::Failed(err, details) => {
                        health.failure(now, &id, SyncKind::Folder, err, || details)
                    }
                }
            };
            self.announce(notice);
        }
        changed
    }
}

/// The waiter thread (contract relay-sync-v1, section 11): a long poll on the relay for
/// the open vault while it is unlocked and its key is in memory. A new version sets the
/// pull flag and wakes the worker, once for each pair of versions. After an error, or
/// when the relay answers again with nothing new (the same versions, or the same version
/// well before the wait ran out), it waits 5 seconds, then doubles up to 60. A lock ends
/// a poll in flight. A removed device shows "Removed from the relay" at once, and the
/// waiter asks the relay about that vault no more until a sync of the worker works
/// again. A `401` that is no removal (a failed sign-in) is an error as any other.
fn wait_for_relay(shared: &Shared) {
    let mut retry = RELAY_RETRY_FIRST;
    let mut signalled: Option<RelayPoll> = None;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        let (open, vault) = {
            let plan = lock(&shared.plan);
            (
                plan.open.as_ref().and_then(|(id, sync)| {
                    sync.as_relay().map(|relay| (id.clone(), relay.clone()))
                }),
                plan.vault.clone(),
            )
        };
        let ready = open.as_ref().is_some_and(|(_, relay)| {
            relay.has_session()
                && !relay.is_removed()
                && ended_of(shared, relay).is_none()
                && relay.store_deleted().is_none()
        }) && vault.as_ref().is_some_and(is_unlocked);
        let Some((id, relay)) = open.filter(|_| ready) else {
            signalled = None;
            if !shared.waiter_sleep(RELAY_IDLE) {
                return;
            }
            continue;
        };
        let started = Instant::now();
        let new = match relay.poll(RELAY_WAIT) {
            Ok(poll) if poll.changed() => {
                if signalled == Some(poll) {
                    // This Mac did not move since the last word: the pull failed,
                    // backs off, or is still on its way.
                    false
                } else {
                    signalled = Some(poll);
                    shared.pull.store(true, Ordering::SeqCst);
                    shared.wake();
                    true
                }
            }
            Ok(_) => {
                signalled = None;
                // A full long poll is the normal answer; an early one is not.
                started.elapsed() >= RELAY_WAIT / 2
            }
            Err(error) if PathEnded::of_sync(error).is_some() => {
                // The hosted relay ended this free relay copy: the worker shows it at its
                // next step, and the waiter asks no more.
                if let Some(why) = PathEnded::of_sync(error)
                    && shared.show_ended(&id, &relay, why)
                {
                    shared.repaint(Topic::Sync);
                }
                false
            }
            Err(SyncError::RemovedFromRelay) if relay.is_removed() => {
                // The relay refused this device: the window shows it now, and the next
                // round finds the vault removed and asks no more.
                if shared.show_removed(&id) {
                    shared.repaint(Topic::Sync);
                }
                shared.wake();
                false
            }
            Err(_) => false,
        };
        let wait = if new {
            retry = RELAY_RETRY_FIRST;
            MIN_WAIT
        } else {
            let wait = retry;
            retry = (retry * 2).min(RELAY_RETRY_MAX);
            wait
        };
        if !shared.waiter_sleep(wait) {
            return;
        }
    }
}

fn run(shared: &Shared) {
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        let next = shared.tick(Instant::now());
        let wait = next
            .map_or(CHECK_EVERY, |at| {
                at.saturating_duration_since(Instant::now())
            })
            .max(MIN_WAIT);
        if !shared.sleep(wait) {
            return;
        }
    }
}

/// The sync worker of the app. Idle until [`Self::start`]: a test calls [`Self::tick`]
/// itself.
#[derive(Default)]
pub(crate) struct SyncWorker {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    /// The waiter thread. A stop does not join it: it can be in a long poll of up to 40
    /// seconds. It ends at the next look at the stop flag, or at once when a lock ends
    /// its poll.
    waiter: Option<JoinHandle<()>>,
}

impl SyncWorker {
    /// Start the thread. It calls the waker when what the window shows
    /// changes. A second call does nothing.
    pub(crate) fn start(&mut self, wake: Waker) {
        if self.thread.is_some() {
            return;
        }
        *lock(&self.shared.repaint) = Some(wake);
        self.shared.stop.store(false, Ordering::SeqCst);
        let shared = Arc::clone(&self.shared);
        self.thread = std::thread::Builder::new()
            .name("apassy-sync".to_owned())
            .spawn(move || run(&shared))
            .ok();
        if self
            .waiter
            .as_ref()
            .is_none_or(|waiter| waiter.is_finished())
        {
            let shared = Arc::clone(&self.shared);
            self.waiter = std::thread::Builder::new()
                .name("apassy-sync-relay".to_owned())
                .spawn(move || wait_for_relay(&shared))
                .ok();
        }
    }

    /// Stop the thread and wait for it, at most [`STOP_WAIT`]. The key and the token of
    /// the open relay vault leave the memory first, so a relay transfer and the long
    /// poll end at once; a folder sync that runs now finishes first.
    pub(crate) fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        let open = lock(&self.shared.plan).open.clone();
        if let Some((_, VaultSync::Relay(relay))) = open {
            relay.forget();
        }
        self.shared.wake();
        self.shared.wake_waiter();
        if let Some(thread) = self.thread.take() {
            let deadline = Instant::now() + STOP_WAIT;
            while !thread.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
        // A waiter in a long poll ends on its own; a sleeping one ends now.
        if self
            .waiter
            .as_ref()
            .is_some_and(|waiter| waiter.is_finished())
        {
            self.waiter = None;
        }
    }

    /// The lock around each sync operation that changes files. Take it before the
    /// vault mutex, and never with the vault mutex held.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn op_lock(&self) -> SyncOpLock {
        Arc::clone(&self.shared.op)
    }

    /// Set while the relay sync of the open vault waits after a failure. The step before
    /// a lock reads it: it does not push to a relay that failed a moment ago.
    pub(crate) fn relay_backoff_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shared.relay_backoff)
    }

    /// Sync `open` from now on: the open vault, or `None`. The schedule starts again.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn track(&self, open: Option<(String, FolderSync)>, vault: SharedVault) {
        self.track_sync(open.map(|(id, sync)| (id, sync.into())), vault);
    }

    /// [`Self::track`] for a vault that syncs through a folder or through the relay.
    pub(crate) fn track_sync(&self, open: Option<(String, VaultSync)>, vault: SharedVault) {
        let (old, same) = {
            let mut plan = lock(&self.shared.plan);
            plan.generation += 1;
            plan.vault = Some(vault);
            let old = std::mem::replace(&mut plan.open, open);
            let same = match (&old, &plan.open) {
                (Some((old_id, old)), Some((id, new))) => old_id == id && old.same_as(new),
                _ => false,
            };
            (old, same)
        };
        // The key and the token of a vault that is not open any more go.
        if !same {
            if let Some((_, VaultSync::Relay(relay))) = old {
                relay.forget();
            }
            self.shared.pull.store(false, Ordering::SeqCst);
        }
        lock(&self.shared.out).change_waits = false;
        self.shared.wake();
        self.shared.wake_waiter();
    }

    /// Follow `vault` for the same open vault, without a new schedule: the push of a lock
    /// click holds the vault outside the shared slot ([`crate::host::sync::LockPush`]),
    /// and the worker must not take the empty shared slot for a lock.
    pub(crate) fn follow_vault(&self, vault: SharedVault) {
        lock(&self.shared.plan).vault = Some(vault);
    }

    /// Grows at each start of the schedule ([`Self::reset`]).
    pub(crate) fn generation(&self) -> u64 {
        lock(&self.shared.plan).generation
    }

    /// Move the vault out of `from` into a slot of its own, and follow that slot
    /// ([`Self::follow_vault`]). A step that finds `from` empty meanwhile sees the move
    /// and does not take it for a lock. `None` when `from` has no vault.
    pub(crate) fn move_vault(&self, from: &SharedVault) -> Option<SharedVault> {
        lock(&self.shared.plan).vault_moves += 1;
        let vault = lock(from).take();
        let mut plan = lock(&self.shared.plan);
        plan.vault_moves += 1;
        let vault = Arc::new(Mutex::new(Some(vault?)));
        plan.vault = Some(Arc::clone(&vault));
        Some(vault)
    }

    /// The synced vaults of the list, through a folder or through the relay. Wakes the
    /// thread when they changed.
    pub(crate) fn set_synced_all(&self, synced: Vec<(String, VaultSync)>) {
        let changed = {
            let mut plan = lock(&self.shared.plan);
            let same = plan.synced.len() == synced.len()
                && plan
                    .synced
                    .iter()
                    .zip(&synced)
                    .all(|(a, b)| a.0 == b.0 && a.1.same_as(&b.1));
            if !same {
                plan.synced = synced;
            }
            !same
        };
        if changed {
            self.shared.wake();
        }
    }

    /// The Connect account of this Mac while the app has an account session (plan s7
    /// unit M5): the worker adds the newer verified devices of the account to the vault
    /// stores every [`REGISTER_EVERY`]. `None` after a sign-out.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn set_account(&self, account: Option<AccountSlot>) {
        let mut plan = lock(&self.shared.plan);
        let same = match (&plan.account, &account) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same {
            plan.account = account;
            plan.account_stop.store(true, Ordering::SeqCst);
            plan.account_stop = Arc::new(AtomicBool::new(false));
        }
    }

    /// The window synced, or the step before a lock did: the schedule starts again, and
    /// no change waits.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn reset(&self) {
        lock(&self.shared.plan).generation += 1;
        lock(&self.shared.out).change_waits = false;
        self.shared.wake();
    }

    /// One step of the schedule at `now`, without a wait. Returns when the next step is
    /// due. A test calls it with its own instants; the thread calls the same step.
    #[cfg(test)]
    pub(crate) fn tick(&self, now: Instant) -> Option<Instant> {
        self.shared.tick(now)
    }

    /// Read the file status of each synced vault of the list. The open vault also
    /// counts a change of a credential that waits to sync.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn refresh(&self) {
        if self.shared.refresh(Instant::now()) {
            self.shared.repaint(Topic::Sync);
        }
    }

    /// Write the sync log at `log` ([`crate::host::sync_health::sync_log_path`]), or
    /// no log.
    pub(crate) fn set_log(&self, log: Option<PathBuf>) {
        lock(&self.shared.health).set_log(log);
    }

    /// The account session whose key the vault stores of Apassy Connect sign with.
    pub(crate) fn set_connect(&self, session: Arc<crate::connect::AccountSession>) {
        *lock(&self.shared.connect) = Some(session);
    }

    /// The name of each vault of the list, by list ID, for a notification.
    pub(crate) fn set_names(&self, names: BTreeMap<String, String>) {
        let mut plan = lock(&self.shared.plan);
        if plan.names != names {
            plan.names = names;
        }
    }

    /// Post the notification of a vault that keeps failing with `hook`.
    pub(crate) fn set_stuck_notifier(
        &self,
        hook: impl Fn(&str, &str, SyncStuckReason) + Send + Sync + 'static,
    ) {
        *lock(&self.shared.stuck_hook) = Some(Arc::new(hook));
    }

    /// A sync of the vault `id` that the window ran (the owner, or the unlock): its
    /// result goes to the sync log and the streak of the vault, as a sync of the worker.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn record(
        &self,
        id: &str,
        sync: &VaultSync,
        result: &Result<SyncOutcome, SyncError>,
    ) {
        self.shared.record(Instant::now(), id, sync, result);
    }

    pub(crate) fn result_recorder(
        &self,
    ) -> impl FnOnce(&str, &VaultSync, &Result<SyncOutcome, SyncError>) + use<> {
        let shared = Arc::clone(&self.shared);
        move |id, sync, result| shared.record(Instant::now(), id, sync, result)
    }

    /// A copy of the statuses.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn statuses(&self) -> BTreeMap<String, UiStatus> {
        lock(&self.shared.out).statuses.clone()
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn set_status(&self, id: &str, status: UiStatus) {
        lock(&self.shared.out)
            .statuses
            .insert(id.to_owned(), status);
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn remove_status(&self, id: &str) {
        lock(&self.shared.out).statuses.remove(id);
    }

    #[cfg(test)]
    pub(crate) fn queue_event_for_test(&self, event: SyncEvent) {
        lock(&self.shared.out).push(event);
    }

    /// Take the events since the last call.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn take_events(&self) -> Vec<SyncEvent> {
        std::mem::take(&mut lock(&self.shared.out).events)
    }

    /// Whether a change of a credential in the open vault waits to sync.
    #[cfg(test)]
    pub(crate) fn change_waits(&self) -> bool {
        lock(&self.shared.out).change_waits
    }

    /// Pretend that a change of a credential waits to sync since `since`.
    #[cfg(test)]
    pub(crate) fn force_changed_since(&self, since: Instant) {
        let generation = lock(&self.shared.plan).generation;
        let mut schedule = lock(&self.shared.schedule);
        self.shared.catch_up(&mut schedule, generation);
        schedule.changed_since = Some(since);
        lock(&self.shared.out).change_waits = true;
    }

    /// Whether the thread runs.
    #[cfg(test)]
    pub(crate) fn running(&self) -> bool {
        self.thread.is_some()
    }

    /// How often the worker asked iCloud for the synced file of the open vault.
    #[cfg(test)]
    pub(crate) fn downloads_asked(&self) -> usize {
        self.shared.downloads_asked.load(Ordering::SeqCst)
    }
}

impl Drop for SyncWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{DeviceKey, RelayConfig, RelaySync};
    use crate::vault::RelayDevice;

    const PASS: &str = "synthetic-worker-relay-pass";

    /// A vault with a relay row and a relay state for a relay that does not answer (a
    /// closed loopback port).
    fn relay_vault(dir: &std::path::Path) -> (SharedVault, RelaySync) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        drop(listener);
        let vault_path = dir.join("vault.db");
        let mut vault = Vault::create(&vault_path, PASS).expect("create");
        vault.unlock(PASS).expect("unlock");
        let key = DeviceKey::generate().expect("key");
        vault
            .set_relay_device(&RelayDevice {
                relay_url: url.clone(),
                team_id: "t_7k2m5q4x3c".to_owned(),
                device_id: 2,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().expect("pkcs8").clone(),
                created_at: 0,
                account_key: false,
            })
            .expect("row");
        // As the app builds it from the vault list (`relay_of`).
        let link = crate::vaults::RelayLink::new(&url, "t_7k2m5q4x3c", 2);
        let config = RelayConfig::for_link(dir, &vault_path, &link, "relay").expect("config");
        std::fs::create_dir_all(&config.work_dir).expect("sync dir");
        let state = serde_json::json!({
            "format": 3,
            "transport": "relay",
            "file_name": "",
            "vault_id": vault.sync_identity().expect("identity").vault_id,
            "last_file_sha256": null,
            "last_content": null,
            "last_sync_at": null,
            "relay_url": url,
            "team_id": "t_7k2m5q4x3c",
            "device_id": 2,
        });
        std::fs::write(&config.state_path, state.to_string()).expect("state");
        let sync = RelaySync::new(config);
        assert!(sync.state().expect("state").is_some());
        (Arc::new(Mutex::new(Some(vault))), sync)
    }

    /// ADR 0022: the worker pulls a relay vault at the first step, quietly when the relay
    /// is away, again at once when the waiter heard of a push, and a lock drops the key.
    #[test]
    fn the_worker_pulls_a_relay_vault_and_a_lock_drops_its_key() {
        let dir = tempfile::TempDir::new().expect("dir");
        let (vault, relay) = relay_vault(dir.path());
        let worker = SyncWorker::default();
        worker.track_sync(
            Some(("v1".to_owned(), VaultSync::Relay(relay.clone()))),
            Arc::clone(&vault),
        );
        worker.set_synced_all(vec![("v1".to_owned(), VaultSync::Relay(relay.clone()))]);
        let now = Instant::now();
        let next = worker.tick(now).expect("a next step");
        assert!(next <= now + CHECK_EVERY);
        assert!(relay.has_session(), "the sync loaded the key");
        let status = worker.statuses().get("v1").cloned();
        assert!(
            matches!(&status, Some(UiStatus::Problem(text)) if text.contains("relay not reachable")),
            "{status:?}"
        );
        assert!(worker.take_events().is_empty(), "an absent relay is quiet");
        assert!(
            worker.relay_backoff_flag().load(Ordering::SeqCst),
            "the step before a lock does not push to a relay that failed"
        );

        // The failed pull waits 5 seconds: the waiter's word waits with it.
        assert_eq!(
            lock(&worker.shared.schedule).relay_retry_at,
            Some(now + RELAY_RETRY_FIRST)
        );
        assert!(next <= now + LOCK_CHECK_EVERY, "the key is in memory");
        worker.shared.pull.store(true, Ordering::SeqCst);
        worker.tick(now + MIN_WAIT);
        assert!(worker.shared.pull.load(Ordering::SeqCst), "kept for later");
        // At its time the pull runs, fails again, and waits 10 seconds.
        let later = now + RELAY_RETRY_FIRST;
        worker.tick(later);
        assert!(!worker.shared.pull.load(Ordering::SeqCst));
        assert_eq!(
            lock(&worker.shared.schedule).relay_retry_at,
            Some(later + RELAY_RETRY_FIRST * 2)
        );
        assert!(
            worker.take_events().is_empty(),
            "no new note for the same failure"
        );

        // A lock drops the key and the token.
        lock(&vault).as_mut().expect("vault").lock().expect("lock");
        worker.tick(later + MIN_WAIT);
        assert!(!relay.has_session());
        // The status of a relay vault comes from its state, not from the relay.
        worker.refresh();
        assert!(worker.statuses().contains_key("v1"));
    }

    /// A failed pull is tried again at its retry time, not at the next check 30 seconds
    /// later, and no step asks for the next one at a time that passed (a wake every
    /// MIN_WAIT).
    #[test]
    fn a_failed_pull_is_retried_at_its_time_without_a_wake_burst() {
        let dir = tempfile::TempDir::new().expect("dir");
        let (vault, relay) = relay_vault(dir.path());
        let worker = SyncWorker::default();
        worker.track_sync(
            Some(("v1".to_owned(), VaultSync::Relay(relay.clone()))),
            Arc::clone(&vault),
        );
        let start = Instant::now();
        let mut now = start;
        let mut retries = Vec::new();
        let mut failures = 0;
        while now < start + Duration::from_secs(40) {
            let next = worker.tick(now).expect("a next step");
            assert!(
                next > now,
                "a wake at a time that passed, at {:?}",
                now - start
            );
            let seen = lock(&worker.shared.schedule).relay_failures;
            if seen != failures {
                failures = seen;
                retries.push((now - start).as_secs());
            }
            now = next;
        }
        // The first pull, then 5, 10, and 20 seconds after each failure.
        assert_eq!(retries, [0, 5, 15, 35]);
    }

    #[test]
    fn the_relay_backoff_doubles_up_to_a_minute() {
        let waits: Vec<u64> = (1..=7).map(|n| relay_backoff(n).as_secs()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 60, 60, 60]);
        assert_eq!(relay_backoff(0).as_secs(), 5);
    }

    mod icloud {
        //! The worker and a stand-in for iCloud that calls the copy on this Mac old.

        use super::*;
        use crate::contracts::CredentialKind;
        use crate::sync::{CloudDownload, CloudFileStatus, CloudProbe, SyncConfig};
        use crate::vault::{Field, ItemDraft, SecretValue};

        const CANARY: &str = "SYNTH-secret-canary-7f3a";
        const PASSPHRASE: &str = "synthetic-worker-icloud-pass";
        const NAME: &str = "Personal canary vault";

        #[derive(Debug, Default)]
        struct FakeCloud {
            download: Mutex<Option<CloudDownload>>,
            requests: std::sync::atomic::AtomicUsize,
        }

        impl CloudProbe for FakeCloud {
            fn status(&self, _path: &std::path::Path) -> Option<CloudFileStatus> {
                (*lock(&self.download)).map(|download| CloudFileStatus {
                    download,
                    downloading: false,
                    download_error: false,
                })
            }

            fn request_download(&self, _path: &std::path::Path) -> bool {
                self.requests.fetch_add(1, Ordering::SeqCst);
                true
            }
        }

        /// The open vault syncs with a folder; iCloud says that a newer version than the
        /// materialized copy is on the server. The worker shows "Waiting", asks iCloud,
        /// logs the wait without a secret, notifies once after 10 minutes, and logs the
        /// recovery when the newest copy is there.
        #[test]
        fn an_old_icloud_copy_waits_logs_and_notifies_once() {
            let dir = tempfile::TempDir::new().expect("dir");
            let folder = dir.path().join("Mobile Documents").join("Apassy");
            std::fs::create_dir_all(&folder).expect("folder");
            let vault_path = dir.path().join("vault.db");
            let mut vault = Vault::create(&vault_path, PASSPHRASE).expect("create");
            vault.unlock(PASSPHRASE).expect("unlock");
            vault
                .add(ItemDraft {
                    title: "Canary title".to_owned(),
                    kind: CredentialKind::ApiKey,
                    notes: String::new(),
                    tags: Vec::new(),
                    fields: vec![Field {
                        name: "token".to_owned(),
                        value: SecretValue::new(CANARY.to_owned()),
                        secret: true,
                    }],
                })
                .expect("add");
            let cloud = Arc::new(FakeCloud::default());
            let sync = FolderSync::new(SyncConfig::in_data_dir(
                dir.path(),
                &vault_path,
                &folder,
                "v1",
            ))
            .with_cloud(cloud.clone());
            sync.enable(&mut vault, NAME).expect("enable");
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault)));

            let worker = SyncWorker::default();
            let log = dir.path().join("logs").join("sync.log");
            worker.set_log(Some(log.clone()));
            worker.set_names(BTreeMap::from([("v1".to_owned(), NAME.to_owned())]));
            let notices: Arc<Mutex<Vec<(String, String, SyncStuckReason)>>> = Arc::default();
            {
                let notices = Arc::clone(&notices);
                worker.set_stuck_notifier(move |id, name, reason| {
                    lock(&notices).push((id.to_owned(), name.to_owned(), reason));
                });
            }
            worker.track(Some(("v1".to_owned(), sync.clone())), Arc::clone(&vault));
            worker.set_synced_all(vec![("v1".to_owned(), sync.clone().into())]);

            // iCloud says current: up to date, nothing logged.
            *lock(&cloud.download) = Some(CloudDownload::Current);
            let t0 = Instant::now();
            worker.tick(t0);
            assert!(matches!(
                worker.statuses().get("v1"),
                Some(UiStatus::UpToDate(_))
            ));
            assert!(!log.exists(), "nothing failed");

            // A newer version on the server; the old copy stays on this Mac.
            *lock(&cloud.download) = Some(CloudDownload::NotDownloaded);
            let mut now = t0 + CHECK_EVERY;
            let next = worker.tick(now).expect("next");
            assert_eq!(worker.statuses().get("v1"), Some(&UiStatus::Waiting));
            assert_eq!(cloud.requests.load(Ordering::SeqCst), 1, "asked iCloud");
            assert!(next <= now + DOWNLOAD_EVERY, "looks again soon");
            let text = std::fs::read_to_string(&log).expect("log");
            assert_eq!(text.lines().count(), 1, "{text}");
            assert!(
                text.contains(" sync-failed vault=v1 kind=folder error=NotDownloaded ")
                    && text.contains(" file=NotDownloaded "),
                "{text}"
            );

            // Waiting for 10 minutes: one notification, then no more.
            let until = now + Duration::from_secs(10 * 60);
            while now < until {
                now += DOWNLOAD_EVERY;
                worker.tick(now);
            }
            assert_eq!(
                *lock(&notices),
                vec![(
                    "v1".to_owned(),
                    NAME.to_owned(),
                    SyncStuckReason::WaitingForIcloud
                )]
            );
            for _ in 0..10 {
                now += CHECK_EVERY;
                worker.tick(now);
            }
            assert_eq!(lock(&notices).len(), 1, "once for each streak");
            assert!(cloud.requests.load(Ordering::SeqCst) > 1, "asked again");

            // The newest copy is there: up to date, and the log says so.
            *lock(&cloud.download) = Some(CloudDownload::Current);
            now += CHECK_EVERY;
            worker.tick(now);
            assert!(matches!(
                worker.statuses().get("v1"),
                Some(UiStatus::UpToDate(_))
            ));
            let text = std::fs::read_to_string(&log).expect("log");
            let last = text.lines().last().expect("a line");
            assert!(
                last.contains(" sync-ok vault=v1 kind=folder after="),
                "{text}"
            );
            // The same wait repeated: a line at most every 10 minutes.
            assert!(text.lines().count() <= 4, "{text}");
            for secret in [CANARY, PASSPHRASE, NAME, "Canary title"] {
                assert!(!text.contains(secret), "{secret} in the log: {text}");
            }
            assert!(
                !text.contains(&dir.path().display().to_string()),
                "no path: {text}"
            );
        }
    }

    mod live {
        //! The worker and the waiter against the in-process fake relay.

        use super::*;
        use crate::contracts::CredentialKind;
        use crate::host::fake_relay::FakeRelay;
        use crate::sync::PendingJoin;
        use crate::vault::{Field, ItemDraft, SecretValue};

        fn item(title: &str) -> ItemDraft {
            ItemDraft {
                title: title.to_owned(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".to_owned(),
                    value: SecretValue::new("SYNTH-worker".to_owned()),
                    secret: true,
                }],
            }
        }

        /// One Mac: its relay sync and its unlocked vault.
        fn mac(root: &std::path::Path, name: &str, url: &str) -> (RelaySync, std::path::PathBuf) {
            let data = root.join(name);
            std::fs::create_dir_all(&data).expect("data");
            let vault_path = data.join("vault.db");
            let sync = RelaySync::new(RelayConfig::in_data_dir(&data, &vault_path, url, "vault"));
            (sync, vault_path)
        }

        /// Mac A makes the team; Mac B joins and adopts. Both unlocked.
        fn pair(root: &std::path::Path, relay: &FakeRelay) -> (RelaySync, Vault, RelaySync, Vault) {
            let (a, path_a) = mac(root, "a", &relay.url);
            let (b, _) = mac(root, "b", &relay.url);
            let mut vault_a = Vault::create(&path_a, PASS).expect("create");
            vault_a.unlock(PASS).expect("unlock");
            vault_a.add(item("Alpha")).expect("add");
            a.create_team(&mut vault_a, "Personal", &relay.team_code(), "Mac A")
                .expect("team");
            let code = a.create_link(&vault_a).expect("link");
            let pending = PendingJoin::request(&code.link, "", "Mac B").expect("request");
            let links = a.pending_links(&vault_a, Some(&code)).expect("links");
            a.confirm_link(&vault_a, &links[0]).expect("confirm");
            let joined = pending.poll().expect("poll").expect("confirmed");
            let download = joined.download(&root.join("b-work")).expect("download");
            let (mut vault_b, _) = b.adopt(&joined, &download, PASS).expect("adopt");
            vault_b.unlock(PASS).expect("unlock");
            (a, vault_a, b, vault_b)
        }

        /// A worker with its threads, syncing `vault` through `relay` as the open vault.
        fn running(id: &str, relay: &RelaySync, vault: &SharedVault) -> SyncWorker {
            let mut worker = SyncWorker::default();
            worker.track_sync(
                Some((id.to_owned(), VaultSync::Relay(relay.clone()))),
                Arc::clone(vault),
            );
            worker.start(Arc::new(|_| {}));
            worker
        }

        /// A pull that keeps failing (the relay went back to an older copy) does not
        /// make the waiter and the worker ask the relay again and again: a few requests
        /// in three seconds, not dozens.
        #[test]
        fn a_failing_pull_does_not_spin() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (_a, _vault_a, b, mut vault_b) = pair(root.path(), &relay);
            vault_b.add(item("Beta")).expect("add");
            b.sync(&mut vault_b).expect("push version 2");
            relay.roll_back_to(1);
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let heads = relay.count("GET /v1/sync/head");
            let worker = running("b", &b, &vault);
            std::thread::sleep(Duration::from_secs(3));
            let asked = relay.count("GET /v1/sync/head") - heads;
            drop(worker);
            assert!((1..=6).contains(&asked), "{asked} head requests in 3 s");
            assert_eq!(
                b.sync(lock(&vault).as_mut().unwrap()).unwrap_err(),
                SyncError::StaleCopy
            );
        }

        /// Plan s7 unit M5: the hosted relay ends a free relay copy (`410 hosted_retired`
        /// on every sync route). The worker and the waiter stop at the first refusal: no
        /// back-off loop, one state with the choices, one note, and the vault on this Mac
        /// as it was.
        #[test]
        fn a_relay_copy_that_the_hosted_relay_ended_stops_at_the_first_410() {
            use crate::host::fake_relay::HOSTED_RETIRED;
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (_a, _vault_a, b, mut vault_b) = pair(root.path(), &relay);
            vault_b.add(item("Beta")).expect("add");
            let items = vault_b.search("").expect("search").len();
            relay.fail_next("GET /v1/sync", 1_000, HOSTED_RETIRED);
            relay.fail_next("PUT /v1/sync", 1_000, HOSTED_RETIRED);
            relay.fail_next("POST /v1/sync", 1_000, HOSTED_RETIRED);
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let before = relay.count("GET /v1/sync") + relay.count("PUT /v1/sync");
            // The vault is in the list too, as in the app: the statuses of the list keep
            // the state.
            let mut worker = SyncWorker::default();
            worker.set_synced_all(vec![("b".to_owned(), VaultSync::Relay(b.clone()))]);
            worker.track_sync(
                Some(("b".to_owned(), VaultSync::Relay(b.clone()))),
                Arc::clone(&vault),
            );
            worker.start(Arc::new(|_| {}));
            std::thread::sleep(Duration::from_secs(4));
            let asked = relay.count("GET /v1/sync") + relay.count("PUT /v1/sync") - before;
            let status = worker.statuses().get("b").cloned();
            let events = worker.take_events();
            drop(worker);
            assert!(
                (1..=3).contains(&asked),
                "{asked} sync requests in 4 s: {:?}",
                relay.log()
            );
            assert_eq!(
                status,
                Some(UiStatus::Connect(ConnectState::HostedEnded(
                    PathEnded::Retired
                ))),
                "{events:?} {:?}",
                relay.log()
            );
            let notes: Vec<_> = events
                .iter()
                .filter(|event| matches!(event, SyncEvent::Failure { .. }))
                .collect();
            assert_eq!(notes.len(), 1, "one note: {events:?}");
            assert_eq!(
                lock(&vault)
                    .as_ref()
                    .unwrap()
                    .search("")
                    .expect("search")
                    .len(),
                items,
                "nothing local is lost"
            );
        }

        /// A vault store that Connect deleted at a recovery (the window marked its relay
        /// sync) is asked nothing: no sync of the worker, no long poll of the waiter, no
        /// push at a change; its row (also of a vault that is not open) says it, and one
        /// note says it once.
        #[test]
        fn a_store_deleted_at_a_recovery_is_asked_nothing_and_said_once() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (a, _vault_a, b, mut vault_b) = pair(root.path(), &relay);
            vault_b.add(item("Beta")).expect("add");
            b.set_store_deleted(Some(StoreDeleted::Recovered));
            a.set_store_deleted(Some(StoreDeleted::OwnerRecovered));
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let before = relay.log().len();
            let mut worker = SyncWorker::default();
            worker.set_synced_all(vec![
                ("a".to_owned(), VaultSync::Relay(a.clone())),
                ("b".to_owned(), VaultSync::Relay(b.clone())),
            ]);
            worker.track_sync(
                Some(("b".to_owned(), VaultSync::Relay(b.clone()))),
                Arc::clone(&vault),
            );
            worker.start(Arc::new(|_| {}));
            // Past the settle time of the change of B.
            std::thread::sleep(SETTLE + Duration::from_secs(2));
            worker.refresh();
            let statuses = worker.statuses();
            let events = worker.take_events();
            drop(worker);
            assert_eq!(relay.log().len(), before, "asked: {:?}", relay.log());
            assert_eq!(
                statuses.get("b"),
                Some(&UiStatus::Connect(ConnectState::StoreDeleted(
                    StoreDeleted::Recovered
                ))),
                "{events:?}"
            );
            assert_eq!(
                statuses.get("a"),
                Some(&UiStatus::Connect(ConnectState::StoreDeleted(
                    StoreDeleted::OwnerRecovered
                )))
            );
            let notes: Vec<&String> = events
                .iter()
                .filter_map(|event| match event {
                    SyncEvent::Failure { id, text } if id == "b" => Some(text),
                    _ => None,
                })
                .collect();
            assert_eq!(
                notes,
                [&deleted_copy_words(StoreDeleted::Recovered).to_owned()],
                "one note: {events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, SyncEvent::Damaged(_))),
                "{events:?}"
            );
        }

        /// A relay that answers every long poll at once with the same version (a second
        /// poll of one device, a relay that stops) does not make the waiter ask again
        /// at once.
        #[test]
        fn an_early_long_poll_answer_does_not_spin() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (_a, _vault_a, b, vault_b) = pair(root.path(), &relay);
            relay.answer_polls_at_once(true);
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let heads = relay.count("GET /v1/sync/head");
            let worker = running("b", &b, &vault);
            std::thread::sleep(Duration::from_secs(3));
            let asked = relay.count("GET /v1/sync/head") - heads;
            drop(worker);
            assert!((1..=6).contains(&asked), "{asked} head requests in 3 s");
        }

        /// Wait until the relay got one more request that starts with `prefix`.
        fn wait_for(relay: &FakeRelay, prefix: &str, seen: usize) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while relay.count(prefix) == seen && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(relay.count(prefix) > seen, "no {prefix}");
        }

        /// The status of a removed Mac.
        fn removed() -> UiStatus {
            UiStatus::from_error(SyncError::RemovedFromRelay)
        }

        /// Mac A removes Mac B from the relay. B keeps its key and its old token in
        /// memory, as a Mac that synced a moment ago.
        fn removed_b(root: &std::path::Path, relay: &FakeRelay) -> (RelaySync, SharedVault) {
            let (a, vault_a, b, vault_b) = pair(root, relay);
            let device = vault_b.relay_device().unwrap().unwrap().device_id;
            a.remove_device(&vault_a, device).expect("A removes B");
            assert!(b.has_session());
            (b, Arc::new(Mutex::new(Some(vault_b))))
        }

        /// The waiter of a removed Mac shows "Removed from the relay" within seconds, with
        /// one note, and then asks the relay no more: no sign-in, no long poll.
        #[test]
        fn the_waiter_of_a_removed_mac_tells_at_once_and_stops() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (b, vault) = removed_b(root.path(), &relay);
            let worker = SyncWorker::default();
            worker.track_sync(
                Some(("b".to_owned(), VaultSync::Relay(b.clone()))),
                Arc::clone(&vault),
            );
            let challenges = relay.count("POST /v1/auth/challenge");
            std::thread::scope(|scope| {
                let waiter = scope.spawn(|| wait_for_relay(&worker.shared));
                let deadline = Instant::now() + Duration::from_secs(3);
                while worker.statuses().get("b") != Some(&removed()) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                assert_eq!(worker.statuses().get("b"), Some(&removed()));
                let asked = relay.log().len();
                std::thread::sleep(Duration::from_secs(3));
                assert_eq!(relay.log().len(), asked, "{:?}", relay.log());
                worker.shared.stop.store(true, Ordering::SeqCst);
                worker.shared.wake_waiter();
                waiter.join().expect("waiter");
            });
            assert_eq!(relay.count("POST /v1/auth/challenge"), challenges + 1);
            assert!(b.is_removed());
            let events = worker.take_events();
            assert_eq!(events.len(), 1, "{events:?}");
            assert!(
                matches!(&events[0], SyncEvent::Failure { id, text }
                    if id == "b" && text.contains("removed from the relay")),
                "{events:?}"
            );
        }

        /// A relay that refused the challenge for a moment (suspended, then resumed)
        /// looks like a removal: the status says "Removed from the relay". The worker
        /// asks once more at its next try, syncs, and the status goes; the waiter then
        /// polls again.
        #[test]
        fn a_mac_refused_for_a_moment_syncs_again_at_its_next_try() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (_a, _vault_a, b, vault_b) = pair(root.path(), &relay);
            let b = b.with_removed_probe(Duration::from_secs(1));
            // The next sync signs in with the key of the vault.
            b.forget();
            relay.fail_next("POST /v1/auth/challenge", 1, 401);
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let heads = relay.count("GET /v1/sync/head");
            let worker = running("b", &b, &vault);
            let deadline = Instant::now() + Duration::from_secs(3);
            while worker.statuses().get("b") != Some(&removed()) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(worker.statuses().get("b"), Some(&removed()));
            let deadline = Instant::now() + Duration::from_secs(5);
            while !matches!(worker.statuses().get("b"), Some(UiStatus::UpToDate(_)))
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                matches!(worker.statuses().get("b"), Some(UiStatus::UpToDate(_))),
                "{:?}",
                worker.statuses()
            );
            assert!(!b.is_removed());
            // The head of the sync, then the long poll of the waiter.
            let deadline = Instant::now() + Duration::from_secs(10);
            while relay.count("GET /v1/sync/head") < heads + 2 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(worker);
            assert!(
                relay.count("GET /v1/sync/head") >= heads + 2,
                "the waiter polls again: {:?}",
                relay.log()
            );
        }

        /// The waiter polls while a sync signs in: the session is in memory and has no
        /// token yet. The relay refuses the challenge of the sync. The poll does not sign
        /// in beside it: it waits for that sign-in and takes its refusal. So the mark
        /// says "removed" for both, and no token stays: two sign-ins at once left the
        /// refused sync without a mark (no status for a while), or a mark beside a token
        /// that no later sign-in cleared (the status came back after each sync).
        #[test]
        fn a_poll_beside_a_refused_sign_in_takes_its_refusal() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (_a, _vault_a, b, vault_b) = pair(root.path(), &relay);
            b.forget();
            relay.fail_next("POST /v1/auth/challenge", 1, 401);
            let gate = relay.hold("POST /v1/auth/challenge", Duration::from_secs(10));
            let challenges = relay.count("POST /v1/auth/challenge");
            let tokens = relay.count("POST /v1/auth/token");
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            std::thread::scope(|scope| {
                let sync = scope.spawn(|| b.sync_shared(&vault, |_| true));
                gate.wait_entered();
                assert!(b.has_session() && !b.is_removed());
                let poll = scope.spawn(|| b.poll(Duration::from_secs(1)));
                // A second sign-in, if the poll could start one, reaches the relay now.
                std::thread::sleep(Duration::from_millis(300));
                assert_eq!(
                    relay.count("POST /v1/auth/challenge"),
                    challenges + 1,
                    "{:?}",
                    relay.log()
                );
                gate.release();
                assert_eq!(sync.join().expect("sync"), Err(SyncError::RemovedFromRelay));
                assert_eq!(poll.join().expect("poll"), Err(SyncError::RemovedFromRelay));
            });
            assert!(b.is_removed());
            assert_eq!(relay.count("POST /v1/auth/challenge"), challenges + 1);
            assert_eq!(
                relay.count("POST /v1/auth/token"),
                tokens,
                "{:?}",
                relay.log()
            );
        }

        /// The steps of the worker on a removed Mac ask the relay once, show the status,
        /// and then nothing more: not at the retry times, not for a change that waits, not
        /// at the 5-minute pull. Another relay vault then syncs as usual.
        #[test]
        fn the_worker_asks_a_removed_mac_nothing_more_and_other_vaults_go_on() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (b, vault) = removed_b(root.path(), &relay);
            let worker = SyncWorker::default();
            worker.track_sync(
                Some(("b".to_owned(), VaultSync::Relay(b.clone()))),
                Arc::clone(&vault),
            );
            worker.set_synced_all(vec![("b".to_owned(), VaultSync::Relay(b.clone()))]);
            let challenges = relay.count("POST /v1/auth/challenge");
            let start = Instant::now();
            worker.tick(start);
            assert_eq!(worker.statuses().get("b"), Some(&removed()));
            assert_eq!(relay.count("POST /v1/auth/challenge"), challenges + 1);
            assert_eq!(worker.take_events().len(), 1);
            let asked = relay.log().len();
            lock(&vault)
                .as_mut()
                .unwrap()
                .add(item("Late"))
                .expect("add");
            for seconds in [1, 5, 10, 15, 35, 95, 400] {
                let now = start + Duration::from_secs(seconds);
                worker.force_changed_since(now - SETTLE);
                worker.tick(now);
            }
            assert_eq!(relay.log().len(), asked, "{:?}", relay.log());
            assert!(worker.take_events().is_empty(), "the note shows once");
            assert_eq!(worker.statuses().get("b"), Some(&removed()));

            // A lock and an unlock do not ask again either.
            b.forget();
            worker.tick(start + Duration::from_secs(401));
            assert_eq!(relay.log().len(), asked);

            // Another vault on the relay syncs.
            let (a, path_a) = mac(root.path(), "c", &relay.url);
            let mut vault_c = Vault::create(&path_a, PASS).expect("create");
            vault_c.unlock(PASS).expect("unlock");
            a.create_team(&mut vault_c, "Work", &relay.team_code(), "Mac C")
                .expect("team");
            let vault_c: SharedVault = Arc::new(Mutex::new(Some(vault_c)));
            worker.track_sync(
                Some(("c".to_owned(), VaultSync::Relay(a.clone()))),
                Arc::clone(&vault_c),
            );
            worker.set_synced_all(vec![
                ("b".to_owned(), VaultSync::Relay(b.clone())),
                ("c".to_owned(), VaultSync::Relay(a.clone())),
            ]);
            worker.tick(start + Duration::from_secs(402));
            assert!(
                matches!(worker.statuses().get("c"), Some(UiStatus::UpToDate(_))),
                "{:?}",
                worker.statuses()
            );
        }

        /// A stop ends a relay transfer of the worker at once: a quit does not wait for a
        /// slow download, and the key leaves the memory.
        #[test]
        fn a_stop_ends_a_relay_transfer_at_once() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (a, mut vault_a, b, vault_b) = pair(root.path(), &relay);
            vault_a.add(item("Gamma")).expect("add");
            a.sync(&mut vault_a).expect("push version 2");
            relay.delay("GET /v1/sync/snapshot", Duration::from_secs(4));
            let downloads = relay.count("GET /v1/sync/snapshot");
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let mut worker = running("b", &b, &vault);
            wait_for(&relay, "GET /v1/sync/snapshot", downloads);
            let started = Instant::now();
            worker.stop();
            let took = started.elapsed();
            assert!(took < Duration::from_millis(1500), "the stop took {took:?}");
            assert!(!b.has_session(), "the key left the memory");
        }

        /// The relay steps of a sync run without the vault mutex and without the sync op
        /// lock: while a slow download runs, another thread (the window, the agent
        /// broker) takes the op lock and the vault at once.
        #[test]
        fn a_slow_relay_transfer_does_not_hold_the_vault() {
            let root = tempfile::TempDir::new().expect("dir");
            let relay = FakeRelay::start();
            let (a, mut vault_a, b, vault_b) = pair(root.path(), &relay);
            vault_a.add(item("Gamma")).expect("add");
            a.sync(&mut vault_a).expect("push version 2");
            relay.delay("GET /v1/sync/snapshot", Duration::from_millis(1500));
            let downloads = relay.count("GET /v1/sync/snapshot");
            let vault: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
            let worker = SyncWorker::default();
            worker.track_sync(
                Some(("b".to_owned(), VaultSync::Relay(b.clone()))),
                Arc::clone(&vault),
            );
            let op = worker.op_lock();
            let now = Instant::now();
            let (op_waited, waited) = std::thread::scope(|scope| {
                let pull = scope.spawn(|| worker.tick(now));
                // The download has started and is held for 1.5 s.
                wait_for(&relay, "GET /v1/sync/snapshot", downloads);
                let started = Instant::now();
                drop(lock(&op));
                let op_waited = started.elapsed();
                let started = Instant::now();
                let titles = lock(&vault)
                    .as_ref()
                    .map(|open| open.search("").map(|found| found.len()));
                let waited = started.elapsed();
                assert!(titles.is_some());
                pull.join().expect("tick");
                (op_waited, waited)
            });
            assert!(
                op_waited < Duration::from_millis(300),
                "the op lock waited {op_waited:?}"
            );
            assert!(
                waited < Duration::from_millis(500),
                "the vault waited {waited:?}"
            );
            let slot = lock(&vault);
            let found = slot.as_ref().unwrap().search("Gamma").expect("search");
            assert_eq!(found.len(), 1, "the pull merged version 2");
        }
    }
}
