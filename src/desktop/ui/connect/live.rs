//! The vault build of Settings > Connect: the account of this device (`crate::connect`)
//! on worker threads, the polling of the checkout and of the device links, and the owner
//! checks.
//!
//! - **One account session for the app** ([`AccountSession`], plan s7 unit M5b): the
//!   section, the sync of the vault stores ([`Live::sync_account`] and the sync worker),
//!   and the node's tunnel (`crate::node::tunnel::AccountAuth`) use the same account,
//!   key, and token. [`step`] runs at every frame of the app (also while Settings is not
//!   shown): it lets the session follow the vault session, so the session opens with the
//!   unlock (one read of the key store, on a worker; none after a Touch ID unlock, which
//!   read the key with the vault's own key) and closes at a lock, a quit, and a new vault
//!   session. After it opened, the section asks Connect for the account once ("Asking
//!   Apassy Connect…"), again every [`REFRESH_EVERY`], and after [`RETRY_UNREACHABLE`]
//!   when Connect could not be reached ("Connect unreachable"). Neither blocks the unlock
//!   or the vault.
//! - **The start-screen step** ([`AccountSession::open_for_start`]): while no vault is
//!   unlocked, "Use a vault from another Mac" › "Apassy Connect" on the start screen opens
//!   the session for that step only ([`start_path`]): one read of the key, or, without an
//!   account file, the join of this device with the code of another device of the
//!   account (the same sheets and steps as Settings › Connect: [`sheets`], [`act`],
//!   [`choose`]). The session closes when the owner leaves the step, at a lock, and when a
//!   vault session starts; that vault's session then opens as above. A link for the
//!   account's origin there opens it too ([`DesktopApp::connect_open_for_link`]).
//! - One step at a time runs on a worker ([`Task`]); the UI thread never waits on the
//!   network and never holds the account lock.
//! - The account file is read on the UI thread (a small file, no secret).
//! - A step that needs the owner check asks for it with an [`OwnerRequest`]; the owner
//!   flows keep the proof until [`OwnerFlows::take_connect_proof`] takes it here, once,
//!   and the account checks it again against the exact action before it calls Connect.
//! - When Connect says this device was removed (`403 device_removed`), or its key cannot
//!   be read any more, the session is removed for every part, the section shows it, and
//!   nothing is deleted: only "Forget This Mac…" and its confirmation delete the key,
//!   the account file, and the account rows of the open vault.
//!
//! [`OwnerFlows::take_connect_proof`]: crate::desktop::owner_check::OwnerFlows::take_connect_proof

use std::cell::OnceCell;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::Zeroizing;

use super::{
    Account, Action, ConnectView, DELETED, Device, FORGOT, Group, JOIN_POLL_EVERY, LEFT, Member,
    Offer, POLL_EVERY, Plan, Plans, Price, REMOVED_NOTE, Sheet, SheetChoice, Shown, WAIT_AT_MOST,
};
use crate::broker::approvals::{ConnectGroupChange, OwnerAction, OwnerProof};
use crate::connect::{
    AccountSession, AccountSigner, AccountState, AccountView, CheckoutRequest, ConnectAccount,
    ConnectClient, ConnectError, DeviceKeyStore, DeviceLink, Follow, Forgotten, GroupDetail,
    JoinPoll, JoinRequest, OpenTicket, PendingJoin, PlansView, SessionState, drop_account_rows,
    forget_this_device,
};
use crate::desktop::DesktopApp;
use crate::desktop::owner_check::{OwnerRequest, Task, TaskPoll};
use crate::sync::StorePlan;

type Slot<T> = Arc<Mutex<Option<T>>>;

fn slot<T>() -> Slot<T> {
    Arc::new(Mutex::new(None))
}

/// The account is asked again this long after the last answer, so the plan state and
/// the device list of the sync stay fresh while Settings is closed.
pub(crate) const REFRESH_EVERY: Duration = Duration::from_secs(30 * 60);
/// While Settings › Connect shows, and for [`WATCH_FOR`] after an invite or a join of a
/// family or team, the account is asked this often: a join request and its confirmation
/// show within seconds (FLOW-23). Otherwise [`REFRESH_EVERY`].
pub(crate) const WATCH_EVERY: Duration = Duration::from_secs(15);
/// How long an invite of this account, or a join of this account that waits for the
/// organizer, keeps [`WATCH_EVERY`] while Settings › Connect is closed.
pub(crate) const WATCH_FOR: Duration = Duration::from_secs(30 * 60);
/// A refresh that could not reach Connect is tried again after this long.
pub(crate) const RETRY_UNREACHABLE: Duration = Duration::from_secs(60);
/// A sync of a vault store that was refused asks for the account again after at least
/// this long since the last answer ([`Live::refresh_soon`]).
pub(crate) const REFRESH_SOON_AFTER: Duration = Duration::from_secs(60);

/// A step that waits for the proof of its owner check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Guarded {
    Confirm {
        join_id: u64,
    },
    Revoke {
        device_id: String,
    },
    Delete,
    /// "New Recovery Code…" (connect-account-v1 section 9.1).
    NewRecoveryCode,
    EnablePqLogin,
    EnablePqAuthority,
    /// "Recover…" of the recovery of the account `account_id` (section 9): the code and
    /// the name stay in the sheet.
    Recover {
        account_id: String,
    },
    /// "Forget This Mac…" of an account file of an earlier version.
    ForgetOld,
    Group {
        group_id: String,
        change: ConnectGroupChange,
    },
}

/// What Connect said at the last refresh.
#[derive(Debug, Clone)]
struct Snapshot {
    pq_login_ready: bool,
    pq_authority_pin: Option<crate::connect::list_authority::Pin>,
    pq_checkpoint_eligible: bool,
    legacy_checkpoint: (u64, String),
    view: AccountView,
    group: Option<GroupDetail>,
    /// Which keys may sign the heads of a vault store: from the trust store of the account
    /// after this view (`crate::connect::signer_policy`), never from the view itself.
    signers: crate::sync::SignerPolicy,
    /// When this refresh was asked of Connect.
    asked: Instant,
}

/// A recovery: the note about a new device key, the account id, the words of the new code,
/// and the number of vault copies that Connect deleted.
type RecoveredCode = (Option<String>, String, Zeroizing<String>, Option<u64>);
/// A settled recovery of an earlier try: the account id, the words of the new code when this
/// process still held them, and the number of deleted copies.
type ResumedCode = (String, Option<Zeroizing<String>>, Option<u64>);

/// The result of one worker step.
#[allow(clippy::large_enum_variant)] // One message at a time on the channel; a box buys nothing.
enum Outcome {
    /// A creation: the note about a new device key that it made, if any, the account id,
    /// and the words of the recovery code, shown once.
    Created(Result<(Option<String>, String, Zeroizing<String>), ConnectError>),
    /// A recovery (section 9): the note about a new device key, the account id, the words
    /// of the new code, shown once, and the number of vault copies that Connect deleted.
    Recovered(Result<RecoveredCode, ConnectError>),
    /// A recovery of an earlier try that Connect had not answered was settled: `None` when
    /// there was none or Connect did not take it; else the account id, the words of the new
    /// code when this process still held them, and the number of deleted copies.
    RecoveryResumed(Result<Option<ResumedCode>, ConnectError>),
    Refreshed(Result<(Snapshot, Option<PlansView>), ConnectError>),
    Plans(Result<PlansView, ConnectError>),
    Checkout(Result<(String, String), ConnectError>),
    Polled(Result<AccountView, ConnectError>),
    Portal(Result<String, ConnectError>),
    Linked(Result<(Zeroizing<String>, u64), ConnectError>),
    Pending(Result<Vec<PendingJoin>, ConnectError>),
    Confirmed(Result<String, ConnectError>),
    Refused(Result<(), ConnectError>),
    /// A revoke: `Some` when this device revoked itself.
    Revoked(Result<Option<Forgotten>, ConnectError>),
    Deleted(Result<Forgotten, ConnectError>),
    /// "New Recovery Code…": the account id, the words of the new code, shown once, and
    /// whether the account file recorded it.
    PqLoginEnabled(Result<(), ConnectError>),
    PqAuthorityPrepared(Result<OwnerAction, ConnectError>),
    PqAuthorityEnabled(Result<(), ConnectError>),
    NewRecovery(Result<(String, Zeroizing<String>, bool), ConnectError>),
    /// "I Saved It" of the sheet of a recovery code: the mark of a code that nobody saw
    /// went.
    RecoverySeen(Result<(), ConnectError>),
    /// "OK" of the line of a new recovery code that another device made.
    RecoveryChangeSeen(Result<(), ConnectError>),
    Invited(Result<(String, u64), ConnectError>),
    JoinedGroup(Result<String, ConnectError>),
    GroupChanged(Result<String, ConnectError>),
    /// A join started (or resumed): the confirmer's name, the words (empty for a key in the
    /// account already), and the note of the sheet (this device made a new key for it).
    JoinStarted(Result<(String, String, Option<String>), ConnectError>),
    /// A join of this device that waited on disk resumed: `None` when there was none.
    JoinResumed(Option<(String, String)>),
    /// A poll of this device's join: `None` waits, `Some(state)` is confirmed.
    JoinPolled(Result<Option<AccountState>, ConnectError>),
    JoinCancelled,
    /// A step that needed the account of the session and found none (signed out,
    /// removed, or a lock came first).
    Failed(ConnectError),
    /// "Forget This Mac…" after a removal, confirmed by the owner.
    Forgot(Result<Forgotten, ConnectError>),
}

impl Outcome {
    /// The error of the step, for the session ([`AccountSession::with_account`]).
    fn error(&self) -> Option<&ConnectError> {
        match self {
            Self::Created(Err(error))
            | Self::Recovered(Err(error))
            | Self::RecoveryResumed(Err(error))
            | Self::Refreshed(Err(error))
            | Self::Plans(Err(error))
            | Self::Checkout(Err(error))
            | Self::Polled(Err(error))
            | Self::Portal(Err(error))
            | Self::Linked(Err(error))
            | Self::Pending(Err(error))
            | Self::Confirmed(Err(error))
            | Self::Refused(Err(error))
            | Self::Revoked(Err(error))
            | Self::Deleted(Err(error))
            | Self::PqAuthorityPrepared(Err(error))
            | Self::PqAuthorityEnabled(Err(error))
            | Self::PqLoginEnabled(Err(error))
            | Self::NewRecovery(Err(error))
            | Self::RecoverySeen(Err(error))
            | Self::RecoveryChangeSeen(Err(error))
            | Self::Invited(Err(error))
            | Self::JoinedGroup(Err(error))
            | Self::GroupChanged(Err(error))
            | Self::JoinStarted(Err(error))
            | Self::JoinPolled(Err(error))
            | Self::Failed(error)
            | Self::Forgot(Err(error)) => Some(error),
            _ => None,
        }
    }
}

/// The checkout that the waiting sheet follows.
#[derive(Debug, Clone)]
struct Waiting {
    started: Instant,
    polled: Option<Instant>,
}

/// What the sync of a vault store needs of the account (plan s7 unit M3).
#[derive(Clone)]
pub(crate) struct SyncAccount {
    /// The account of the session; a worker of the sync locks it for its Connect calls.
    pub(crate) account: Slot<ConnectAccount>,
    /// The Connect origin of the account.
    pub(crate) origin: String,
    /// The plan state of the last refresh; `None` before Connect answered once.
    pub(crate) plan: Option<StorePlan>,
    /// The account key of the session.
    pub(crate) signer: Option<Arc<AccountSigner>>,
    /// Which keys may sign the heads of a vault store (connect-account-v1 section 7.5,
    /// `crate::connect::signer_policy`): of the last refresh, else of the account file.
    pub(crate) signers: crate::sync::SignerPolicy,
    /// The signed names of the devices that the verified device list removed (from
    /// version 1, so also a device removed before this one joined), by key; empty while
    /// no verified list is in memory, or while a worker holds the account.
    pub(crate) removed_names: Vec<(Vec<u8>, String)>,
    /// When the newest device list that verified on this device (and is in `signers`)
    /// was asked of Connect; `None` before such an answer. It comes with `signers` as one
    /// value (`crate::connect::ListedSigners`), so a new time never reaches the sync with
    /// older signers. A refresh whose list did not verify, and any other step, leave it as
    /// it was.
    pub(crate) verified_at: Option<Instant>,
}

/// The vault build's part of the section state.
#[derive(Default)]
pub(crate) struct Live {
    /// The one account session of the app (plan s7 unit M5b).
    session: Arc<AccountSession>,
    /// The read of the key for this vault session, on its worker.
    opening: Option<Task<SessionState>>,
    /// The account file, read once (again after a change).
    file: OnceCell<Option<AccountState>>,
    snapshot: Option<Snapshot>,
    plans: Option<Plans>,
    task: Option<Task<Outcome>>,
    error: Option<String>,
    /// The vault session that the section state belongs to.
    epoch: Option<Option<[u8; 32]>>,
    pub(crate) guarded: Option<Guarded>,
    waiting: Option<Waiting>,
    link: Slot<DeviceLink>,
    pending: Vec<PendingJoin>,
    pending_at: Option<Instant>,
    join: Slot<JoinRequest>,
    join_at: Option<Instant>,
    /// A join of this device that waited on disk was looked for in this session
    /// ([`resume_join`]).
    resume_tried: bool,
    /// When the account was last asked; `None`: ask at the next frame.
    refreshed_at: Option<Instant>,
    /// Until when an invite or a join of the family or team is watched ([`WATCH_EVERY`]).
    /// A watch that ended stays here, so a join that still waits does not start it again.
    watch_until: Option<Instant>,
    /// The last refresh could not reach Connect, and when.
    unreachable: Option<(ConnectError, Instant)>,
    /// The start screen showed the Connect path at the last frame ([`start_path`]).
    start_path: bool,
    /// A link for the account's origin on the start screen waits for the session of the
    /// start-screen step: the target of `relay_join_request`.
    link_after_open: Option<Option<String>>,
    /// Tests: the Connect origin of a creation or a join.
    pub(crate) origin: Option<String>,
    /// Tests: shorter polls than [`POLL_EVERY`] and [`JOIN_POLL_EVERY`].
    pub(crate) poll_every: Option<Duration>,
    pub(crate) join_poll_every: Option<Duration>,
    /// The signers of the vault stores from the last write of the account file, with the
    /// time of the newest list that verified in them (`AccountSession::signers_after`), and
    /// the write it counts.
    signers: Option<crate::connect::ListedSigners>,
    signers_seen: u64,
    /// The key of a new recovery code whose request Connect did not answer
    /// ([`ConnectError::RecoveryUnanswered`]): the read that settles it replaces the error.
    unanswered_rotation: Option<String>,
    /// This device recovered the account in this session: the number of vault copies that
    /// Connect deleted, when it named it. The account group says so until "OK".
    recovered: Option<Option<u64>>,
    /// A recovery of this device that Connect had not answered was looked for in this
    /// session ([`resume_recovery`]).
    recovery_resume_tried: bool,
}

impl Live {
    /// The one account session of the app.
    pub(crate) fn session(&self) -> Arc<AccountSession> {
        Arc::clone(&self.session)
    }

    /// Use `store` and the data directory `dir` for the account (the window: the key
    /// store of this platform; a test: a store in memory and a temporary directory). The
    /// session closes first; the next frame opens it for an unlocked vault.
    pub(crate) fn configure(
        &mut self,
        store: Option<Arc<dyn DeviceKeyStore>>,
        dir: Option<PathBuf>,
    ) {
        self.session.configure(store, dir);
        self.reset();
        self.epoch = None;
    }

    fn path(&self) -> Option<PathBuf> {
        self.session.path()
    }

    fn store(&self) -> Option<Arc<dyn DeviceKeyStore>> {
        self.session.store()
    }

    fn file(&self) -> Option<&AccountState> {
        self.file
            .get_or_init(|| self.session.account_state())
            .as_ref()
    }

    fn client(&self) -> Result<ConnectClient, ConnectError> {
        match &self.origin {
            Some(origin) => ConnectClient::new(origin),
            None => ConnectClient::configured(),
        }
    }

    fn busy(&self) -> bool {
        self.task.is_some() || self.opening.is_some()
    }

    /// Forget what the section showed of the account, and read the account file again.
    /// The session itself follows the vault ([`step`]).
    fn reset(&mut self) {
        self.end_join();
        self.file = OnceCell::new();
        self.snapshot = None;
        self.guarded = None;
        self.waiting = None;
        self.link = slot();
        self.pending.clear();
        self.refreshed_at = None;
        self.watch_until = None;
        self.unreachable = None;
        self.error = None;
        self.signers = None;
        self.unanswered_rotation = None;
        self.recovered = None;
        self.recovery_resume_tried = false;
    }

    /// The join step ends (a lock, a quit, the end of the start-screen step, another
    /// session): the join of this device is cancelled at Connect on a thread of its own,
    /// best effort. When Connect does not take the cancel (it cannot be reached, or the
    /// other device confirmed first), the pending join stays on disk, and the next visit of
    /// the join step resumes it ([`resume_join`]). Returns the thread of the cancel.
    fn end_join(&mut self) -> Option<std::thread::JoinHandle<()>> {
        let join = std::mem::replace(&mut self.join, slot());
        self.join_at = None;
        self.resume_tried = false;
        // A poll that runs holds the lock until it ends: the thread waits for it.
        let held = join.try_lock().map(|guard| guard.is_some()).unwrap_or(true);
        held.then(|| {
            std::thread::spawn(move || {
                let taken = join
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(request) = taken {
                    let _ = request.cancel();
                }
            })
        })
    }

    /// The account of this device for the sync through Apassy Connect (plan s7 unit M3):
    /// `Some` while the session is open. The sync of a vault store does not wait for an
    /// answer of Connect: before the first refresh the signers come from the trust store
    /// of the account file, and the plan is not known yet.
    pub(crate) fn sync_account(&self) -> Option<SyncAccount> {
        if !self.session.is_open() {
            return None;
        }
        let file = self.file()?;
        let snapshot = self.snapshot.as_ref();
        // The signers and the time of the list in them, as one value.
        let (signers, verified_at) = match &self.signers {
            Some(listed) => (listed.policy.clone(), listed.verified_at),
            None => snapshot.map_or_else(
                || (crate::connect::signer_policy(file), None),
                |snapshot| {
                    (
                        snapshot.signers.clone(),
                        snapshot.view.list_verified.then_some(snapshot.asked),
                    )
                },
            ),
        };
        Some(SyncAccount {
            account: self.session.slot(),
            origin: file.origin.clone(),
            plan: snapshot.map(|snapshot| StorePlan::from_view(&snapshot.view.plan)),
            signer: self.session.signer(),
            signers,
            removed_names: self
                .session
                .slot()
                .try_lock()
                .ok()
                .and_then(|account| {
                    account
                        .as_ref()
                        .and_then(ConnectAccount::verified_list)
                        .map(|list| {
                            list.removed
                                .iter()
                                .cloned()
                                .zip(list.removed_names.iter().cloned())
                                .collect()
                        })
                })
                .unwrap_or_default(),
            verified_at,
        })
    }

    /// The error of the last step of the account, as the section shows it.
    pub(crate) fn last_error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The account id of the account file of this device.
    pub(crate) fn account_id(&self) -> Option<String> {
        self.file().map(|file| file.account_id.clone())
    }

    /// The account file changed (a step of Shared Vaults): read it again.
    pub(crate) fn file_changed(&mut self) {
        self.file = OnceCell::new();
    }

    /// The Connect origin of the account file of this device, also while the session is
    /// not open: a link for that origin needs the account ([`Self::sync_account`]).
    pub(crate) fn account_origin(&self) -> Option<String> {
        self.file().map(|file| file.origin.clone())
    }

    /// Ask Connect for the account at the next frame, at most once a minute: a sync of a
    /// vault store was refused or waits for a device, so a removal or a new device reaches
    /// the policy of the running sessions sooner than [`REFRESH_EVERY`].
    pub(crate) fn refresh_soon(&mut self) {
        if self
            .refreshed_at
            .is_some_and(|at| at.elapsed() >= REFRESH_SOON_AFTER)
        {
            self.refreshed_at = None;
        }
    }

    /// Ask Connect for the account at the next frame ("Try Again" of a vault store that
    /// checks the device list).
    pub(crate) fn refresh_now(&mut self) {
        self.refreshed_at = None;
        self.unreachable = None;
    }

    /// The poll intervals.
    fn poll_every(&self) -> Duration {
        self.poll_every.unwrap_or(POLL_EVERY)
    }

    fn join_poll_every(&self) -> Duration {
        self.join_poll_every.unwrap_or(JOIN_POLL_EVERY)
    }

    /// Run `work` on a worker thread. A step that it replaces is asked again later.
    fn spawn(&mut self, ctx: &egui::Context, work: impl FnOnce() -> Outcome + Send + 'static) {
        self.error = None;
        if self.task.is_some() {
            self.refreshed_at = None;
        }
        self.task = Some(Task::spawn(Some(ctx.clone()), work));
    }

    /// Run `work` with the account of the session on a worker thread. A removal that it
    /// meets is the state of the session for every part.
    fn with_account(
        &mut self,
        ctx: &egui::Context,
        work: impl FnOnce(&mut ConnectAccount) -> Outcome + Send + 'static,
    ) {
        let session = Arc::clone(&self.session);
        self.spawn(ctx, move || {
            let mut done = None;
            let result = session.with_account(|account| {
                let outcome = work(account);
                let error = outcome.error().cloned();
                done = Some(outcome);
                error.map_or(Ok(()), Err)
            });
            match (done, result) {
                (Some(outcome), _) => outcome,
                (None, Err(error)) => Outcome::Failed(error),
                (None, Ok(())) => Outcome::Failed(ConnectError::Local),
            }
        });
    }

    /// Read the key for `ticket` on a worker.
    fn open(&mut self, ctx: Option<&egui::Context>, ticket: OpenTicket) {
        let session = Arc::clone(&self.session);
        self.refreshed_at = None;
        self.unreachable = None;
        self.opening = Some(Task::spawn(ctx.cloned(), move || session.open_now(ticket)));
    }
}

impl DesktopApp {
    /// A step of the screenshot tour in Settings › Connect (`examples/screenshots.rs`, step
    /// `connect STEP`), on the fake Connect of the tour: `recover` opens the recovery sheet,
    /// `recover-fill` puts `text` (the account id and the code, as the Copy button of a code
    /// copies them) in it, `recover-go` presses "Recover…" (the owner check opens), and
    /// `saved` presses "I Saved It". `revoke` presses Revoke… of the first other device,
    /// `go` the button of the open alert or sheet (an owner check opens), `new-recovery`
    /// "New Code…" of the Recovery Code row, and `share-…` a button of Shared Vaults
    /// ([`DesktopApp::tour_share`]): the rows of the section have no fixed place; `link-…`
    /// a step of the Share sheet (`DesktopApp::tour_link`). Returns false when the step
    /// does not fit the window.
    #[doc(hidden)]
    pub fn tour_connect(&mut self, ctx: &egui::Context, step: &str, text: Option<&str>) -> bool {
        match step {
            "recover" => {
                act(self, ctx, Action::Recover);
                matches!(self.ui.connect.sheet, Some(Sheet::Recover { .. }))
            }
            "recover-fill" => {
                let (
                    Some(text),
                    Some(Sheet::Recover {
                        account_id, code, ..
                    }),
                ) = (text, &mut self.ui.connect.sheet)
                else {
                    return false;
                };
                *code = Zeroizing::new(text.to_owned());
                if let Some(id) = crate::connect::find_account_id(text) {
                    *account_id = id;
                }
                true
            }
            "recover-go" => {
                if !matches!(self.ui.connect.sheet, Some(Sheet::Recover { .. })) {
                    return false;
                }
                choose(self, ctx, SheetChoice::Go);
                self.owner.check.is_some()
            }
            "saved" => {
                if !matches!(self.ui.connect.sheet, Some(Sheet::Recovery { .. })) {
                    return false;
                }
                choose(self, ctx, SheetChoice::Done);
                true
            }
            "revoke" => {
                let Shown::Account(account) = view(self).shown else {
                    return false;
                };
                let Some(index) = account
                    .devices
                    .iter()
                    .position(|device| !device.this && device.verified)
                else {
                    return false;
                };
                act(self, ctx, Action::Revoke(index));
                matches!(self.ui.connect.sheet, Some(Sheet::Revoke { .. }))
            }
            "go" => {
                if self.ui.connect.sheet.is_none() {
                    return false;
                }
                choose(self, ctx, SheetChoice::Go);
                self.owner.check.is_some()
            }
            "new-recovery" => {
                act(self, ctx, Action::NewRecoveryCode);
                self.owner.check.is_some()
            }
            step if step.starts_with("share-") => self.tour_share(ctx, step),
            step if step.starts_with("link-") => self.tour_link(ctx, step),
            _ => false,
        }
    }

    /// Before the app quits: a join of this device is cancelled at Connect, and the quit
    /// waits up to two seconds for it. A cancel that Connect did not take leaves the pending
    /// join on disk for the next start.
    pub(crate) fn connect_quit(&mut self) {
        if let Some(cancel) = self.ui.connect.live.end_join() {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !cancel.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// The one Apassy Connect account session of the app, for the node's tunnel and the
    /// sync worker.
    pub(crate) fn connect_session(&self) -> Arc<AccountSession> {
        self.ui.connect.live.session()
    }

    /// The window of the app: the account file of `data_dir` and the key store of this
    /// platform (the Keychain through the signed helper on macOS, a private file on
    /// Linux). The sync worker signs the vault stores with the key of this session.
    pub(crate) fn connect_use_platform(&mut self, data_dir: &Path) {
        let store = crate::connect::platform_store(data_dir);
        self.connect_configure(store, Some(data_dir.to_path_buf()));
    }

    /// Use `store` and the data directory `dir` for the account of the session.
    pub(crate) fn connect_configure(
        &mut self,
        store: Option<Arc<dyn DeviceKeyStore>>,
        dir: Option<PathBuf>,
    ) {
        self.ui.connect.live.configure(store, dir);
        self.sync.worker.set_connect(self.ui.connect.live.session());
    }

    /// The Keychain account of the account key when the next Touch ID unlock should read
    /// it with the vault's unlock key (the Mac, with an account file).
    pub(crate) fn connect_key_with_unlock(&self) -> Option<&'static str> {
        let session = &self.ui.connect.live.session;
        session
            .store()
            .and_then(|store| store.keychain_account())
            .filter(|_| session.has_account())
    }

    /// After an unlock: the session opens for the new vault session now, with the key
    /// that the Touch ID unlock offered, without a read of the store.
    pub(crate) fn connect_after_unlock(&mut self) {
        if let Some(epoch) = self.owner_ui.session.epoch() {
            self.ui.connect.live.session.open_offered(epoch);
        }
    }

    /// The steps of Settings › Connect at each frame of the app ([`step`]).
    pub(crate) fn poll_connect(&mut self, ctx: &egui::Context) {
        step(self, ctx);
    }

    /// A lock or a quit: the account session closes at once, and the section forgets
    /// what it showed.
    pub(crate) fn connect_lock(&mut self) {
        let live = &mut self.ui.connect.live;
        live.session.close();
        live.opening = None;
        live.link_after_open = None;
        live.reset();
        live.epoch = None;
        self.ui.connect.sheet = None;
        self.ui.connect.share.reset();
        self.ui.connect.links.reset();
    }

    /// A link for the origin of this device's Connect account on the start screen, while
    /// the session is not open: the session opens for this start-screen step, and the
    /// link goes on as with an open session when it is open (`relay_join_request` with
    /// `target` again). Never while a vault is unlocked: Settings › Connect signs in then.
    pub(crate) fn connect_open_for_link(
        &mut self,
        target: Option<String>,
        ctx: Option<&egui::Context>,
    ) {
        if self.owner_ui.session.epoch().is_some() {
            return;
        }
        self.ui.connect.live.link_after_open = Some(target);
        start_sign_in(self, ctx);
    }
}

fn plans_of(view: &PlansView) -> Plans {
    Plans {
        currency: view.currency.clone(),
        offers: view
            .plans
            .iter()
            .map(|offer| Offer {
                plan: offer.plan.clone(),
                name: offer.name.clone(),
                included: offer.included,
                max: offer.max,
                prices: offer
                    .prices
                    .iter()
                    .map(|price| Price {
                        interval: price.interval.clone(),
                        amount: price.amount,
                        extra: price.extra,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// The plans of `GET /v1/plans` as the section shows them (the tests read the fixture
/// through it).
#[cfg(test)]
pub(crate) fn plans_from(view: &PlansView) -> Plans {
    plans_of(view)
}

fn plan_of(view: &crate::connect::PlanView) -> Plan {
    Plan {
        plan: view.plan.clone(),
        status: view.status.clone(),
        entitled: view.entitled,
        interval: view.interval.clone(),
        quantity: view.quantity,
        renews_at: view.renews_at,
        ends_at: view.ends_at,
        grace_until: view.grace_until,
        read_only_until: view.read_only_until,
        delete_at: view.delete_at,
    }
}

/// The account as the section shows it. This Mac comes first among the devices.
fn account_of(snapshot: &Snapshot, this_device: &str) -> Account {
    let view = &snapshot.view;
    let mut devices: Vec<Device> = view
        .devices
        .iter()
        .map(|device| Device {
            id: device.device_id.clone(),
            // The name that the signed device list holds for the key, when it verified.
            name: device.shown_name().to_owned(),
            platform: device.platform.clone(),
            created_at: device.created_at,
            last_seen_at: device.last_seen_at,
            this: device.device_id == this_device,
            verified: device.verified,
            fingerprint: device.fingerprint.clone(),
        })
        .collect();
    devices.sort_by_key(|device| !device.this);
    let group = view.group.as_ref().map(|short| {
        let detail = snapshot
            .group
            .as_ref()
            .filter(|detail| detail.group_id == short.group_id);
        let members: Vec<Member> = detail
            .map(|detail| {
                detail
                    .members
                    .iter()
                    .map(|member| Member {
                        account_id: member.account_id.clone(),
                        name: member.name.clone(),
                        role: member.role.clone(),
                        state: member.state.clone(),
                        joined_at: member.joined_at,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let owner_name = detail
            .and_then(|detail| {
                detail
                    .members
                    .iter()
                    .find(|member| member.account_id == detail.owner_account)
            })
            .map_or_else(|| "The organizer".to_owned(), |member| member.name.clone());
        Group {
            id: short.group_id.clone(),
            kind: short.kind.clone(),
            role: short.role.clone(),
            state: short.state.clone(),
            owner_name,
            quantity: detail
                .map(|detail| detail.quantity)
                .or(view.plan.quantity)
                .unwrap_or(0),
            members,
        }
    });
    let adds_left =
        crate::connect::trust::MAX_ADD_VERSION.saturating_sub(view.device_list.len() as u64);
    Account {
        protection: super::AccountProtection::Login,
        account_id: view.account_id.clone(),
        name: view.name.clone(),
        email: view.email.clone(),
        plan: plan_of(&view.plan),
        devices,
        group,
        list_verified: view.list_verified,
        list_nearly_full: view.list_verified
            && adds_left <= crate::connect::trust::ADDS_LEFT_WARNING,
        recovery_unseen: false,
        recovered: None,
        recovery_changed: view
            .recovery_changed
            .as_ref()
            .map(|changed| super::RecoveryLine {
                text: super::recovery_changed(changed.device_name.as_deref(), changed.at),
                recovery_key: changed.recovery_key.clone(),
            }),
    }
}

/// The view of the section now.
fn protection(file: &AccountState, snapshot: &Snapshot) -> super::AccountProtection {
    use super::AccountProtection;
    if let Some(authority) = &file.pq_authority {
        return if snapshot.view.list_verified
            && snapshot.pq_authority_pin.as_ref() == Some(&authority.pin)
        {
            AccountProtection::Ready
        } else {
            AccountProtection::Pending
        };
    }
    if !snapshot.pq_login_ready {
        return AccountProtection::Login;
    }
    if file.recovery_unseen || file.recovery_pending.is_some() {
        return AccountProtection::SaveRecovery;
    }
    if snapshot.view.recovery_key != file.recovery_key {
        return AccountProtection::Recovery;
    }
    if !file
        .recovery_key
        .as_deref()
        .and_then(crate::sync::decode_b64u)
        .is_some_and(|key| crate::connect::words::is_pq_recovery_public_key(&key))
    {
        return AccountProtection::Recovery;
    }
    if !snapshot.pq_checkpoint_eligible
        || snapshot.legacy_checkpoint.0 != file.list_version
        || snapshot.legacy_checkpoint.1 != file.list_head
    {
        return AccountProtection::OtherDevices;
    }
    AccountProtection::Checkpoint
}

pub(crate) fn view(app: &DesktopApp) -> ConnectView {
    let live = &app.ui.connect.live;
    let locked = app.owner_ui.session.epoch().is_none();
    let file = live.file();
    let state = live.session.state();
    let shown = match (file, &state) {
        (None, _) if live.session.has_old_account_file() => Shown::OldFile,
        (None, _) => Shown::None,
        (Some(file), SessionState::Removed(error)) => Shown::Removed {
            name: file.name.clone(),
            device_name: file.device_name.clone(),
            note: removed_note(error),
        },
        (Some(file), SessionState::Open) => match (&live.snapshot, &live.unreachable) {
            (Some(snapshot), _) => Shown::Account(Account {
                protection: protection(file, snapshot),
                recovery_unseen: file.recovery_unseen,
                recovered: live.recovered,
                ..account_of(snapshot, &file.device_id)
            }),
            (None, Some((error, _))) if !live.busy() => Shown::Unreachable {
                name: file.name.clone(),
                device_name: file.device_name.clone(),
                note: message(error),
            },
            (None, _) => Shown::Loading {
                name: file.name.clone(),
            },
        },
        (Some(file), SessionState::Opening) if !locked => Shown::Loading {
            name: file.name.clone(),
        },
        (Some(file), _) => Shown::SignedOut {
            name: file.name.clone(),
            device_name: file.device_name.clone(),
        },
    };
    ConnectView {
        shown,
        plans: live.plans.clone(),
        locked,
        busy: live.busy(),
        error: if app.ui.connect.sheet.is_none() {
            live.error.clone().or_else(|| unreadable_file(live))
        } else {
            None
        },
        now: crate::desktop::companion::now(),
    }
}

/// The devices of the open Apassy Connect account, for the one list of Settings ›
/// Devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountDevices {
    pub(crate) devices: Vec<Device>,
    /// The device list that Connect sent verified on this device.
    pub(crate) verified: bool,
    /// The list has few versions left for a new device.
    pub(crate) nearly_full: bool,
}

/// The devices of the account while it is open here and Connect answered, or `None`:
/// this Mac is not on Apassy Connect now.
pub(crate) fn account_devices(app: &DesktopApp) -> Option<AccountDevices> {
    let live = &app.ui.connect.live;
    if !matches!(live.session.state(), SessionState::Open) {
        return None;
    }
    let file = live.file()?;
    let snapshot = live.snapshot.as_ref()?;
    let account = account_of(snapshot, &file.device_id);
    Some(AccountDevices {
        devices: account.devices,
        verified: account.list_verified,
        nearly_full: account.list_nearly_full,
    })
}

/// "Remove Device…" of a device of the account (Settings › Devices, and "Remove This
/// Mac…" here): the owner check names the device and its key; the removal follows it.
pub(crate) fn remove_device(app: &mut DesktopApp, ctx: &egui::Context, device_id: &str) {
    let view = view(app);
    let Shown::Account(account) = view.shown else {
        app.set_err("Apassy Connect is not open on this device. Nothing was removed.");
        return;
    };
    let Some(device) = account
        .devices
        .iter()
        .find(|device| device.id == device_id)
        .cloned()
    else {
        return;
    };
    app.ui.connect.live.error = None;
    app.ui.connect.live.guarded = Some(Guarded::Revoke {
        device_id: device.id.clone(),
    });
    app.ask_owner(
        OwnerRequest::RevokeConnectDevice {
            account_id: account.account_id,
            device_id: device.id,
            device_name: device.name,
            fingerprint: device.fingerprint,
            this_device: device.this,
        },
        Some(ctx),
    );
}

/// An account file that is there and cannot be read now: the section asks to try again
/// (no step decides on it; "Forget" is only for a file that this version cannot take).
fn unreadable_file(live: &Live) -> Option<String> {
    (live.file().is_none() && live.session.account_file_unreadable())
        .then(|| message(&ConnectError::AccountFileUnreadable))
}

/// The error of the last step, also while a sheet is open (the tests).
#[cfg(test)]
pub(crate) fn error_for_test(app: &DesktopApp) -> Option<String> {
    app.ui.connect.live.error.clone()
}

/// The status line of Settings > Connect.
pub(crate) fn status_line(app: &DesktopApp) -> String {
    view(app).status_line()
}

/// Draw the section, its sheet, and run its steps.
pub(crate) fn section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    step(app, &ctx);
    resume_join(app, &ctx);
    let view = view(app);
    if let Some(action) = super::draw(ui, &view) {
        act(app, &ctx, action);
    }
    if matches!(view.shown, Shown::Account(_)) && !view.locked {
        super::share::section(app, ui);
        super::super::share_sheet::settings_section(app, ui);
    }
    sheets(app, &ctx);
}

/// Draw the open sheet of the account flows and act on what the owner chose: Settings ›
/// Connect, and the join of this device on the start screen ([`start_account`]).
pub(crate) fn sheets(app: &mut DesktopApp, ctx: &egui::Context) {
    let ctx = ctx.clone();
    let live = &app.ui.connect.live;
    let busy = live.busy();
    let error = live.error.clone();
    let now = crate::desktop::companion::now();
    let state = &mut app.ui.connect;
    let choice = state.sheet.as_mut().and_then(|sheet| {
        super::sheet(
            &ctx,
            sheet,
            state.live.plans.as_ref(),
            busy,
            error.as_deref(),
            now,
            &|ui, text| {
                if let Some(modules) = crate::desktop::companion::QrModules::new(text) {
                    super::super::companion::draw_qr(ui, &modules, 150.0, "QR code of the code");
                }
            },
        )
    });
    if let Some(choice) = choice {
        choose(app, &ctx, choice);
    }
    let live = &app.ui.connect.live;
    if live.waiting.is_some() || !live.pending.is_empty() || live.busy() {
        ctx.request_repaint_after(Duration::from_millis(250));
    } else if matches!(
        app.ui.connect.sheet,
        Some(Sheet::AddDevice { .. } | Sheet::JoinWaiting { .. })
    ) {
        ctx.request_repaint_after(Duration::from_secs(1));
    }
}

/// The steps of one frame, also while Settings is closed: the session follows the vault
/// session, then the result of the worker, the owner proof, the polls, and the refresh
/// of the account.
pub(crate) fn step(app: &mut DesktopApp, ctx: &egui::Context) {
    start_path(app, ctx);
    follow(app, ctx);
    if app.ui.connect.live.start_path {
        resume_join(app, ctx);
    }
    link_after_open(app, ctx);
    finish(app, ctx);
    resume_recovery(app, ctx);
    hand_over_signers(app);
    guarded(app, ctx);
    polls(app, ctx);
    keep_fresh(app, ctx);
    // Shared Vaults: its worker, its owner checks, and the lists of the shared stores,
    // also while Settings is closed (a head of a key not verified yet reads them again);
    // only with an unlocked vault (not for the start-screen step of the session).
    if app.ui.connect.live.session.is_open() && app.owner_ui.session.epoch().is_some() {
        super::share::step(app, ctx);
        super::super::share_sheet::step(app, ctx);
    }
}

/// The signers of the vault stores after each write of the account file (any step of
/// Settings › Connect, of Shared Vaults, or of the sync; also a step whose call to Connect
/// failed): from the account file alone, to the sync of each vault at once.
pub(super) fn hand_over_signers(app: &mut DesktopApp) {
    let live = &mut app.ui.connect.live;
    if let Some(signers) = live.session.signers_after(&mut live.signers_seen) {
        live.signers = Some(signers);
        app.relay_hand_over_signers();
    }
}

/// The session follows the vault session: it closes at a lock and at another vault
/// session, and opens for an unlocked one with one read of the key store. While no vault
/// is unlocked it follows the start-screen step, if one is on.
fn follow(app: &mut DesktopApp, ctx: &egui::Context) {
    let vault = app.owner_ui.session.epoch();
    let live = &mut app.ui.connect.live;
    let epoch = vault.or_else(|| live.session.start_epoch());
    live.session.tidy();
    if live.epoch.is_some_and(|seen| seen != epoch) {
        // A lock or another unlock: what the section showed goes with the session.
        live.opening = None;
        live.reset();
        app.ui.connect.sheet = None;
    }
    let live = &mut app.ui.connect.live;
    live.epoch = Some(epoch);
    if let Follow::Read(ticket) = live.session.follow(epoch) {
        live.open(Some(ctx), ticket);
    }
    if let Some(task) = &live.opening {
        match task.poll() {
            TaskPoll::Waiting => {}
            TaskPoll::Done(_) | TaskPoll::Lost => {
                live.opening = None;
                live.file = OnceCell::new();
            }
        }
    }
}

/// The join step shows (Settings › Connect, or the start screen's Connect path) and this
/// device has no account file: a join of this device that waited on disk (a restart, a
/// lock, or a quit came while it waited, and Connect did not take its cancel) resumes,
/// once for each session, and asks Connect at once.
fn resume_join(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &mut app.ui.connect.live;
    if live.resume_tried || live.busy() || app.ui.connect.sheet.is_some() {
        return;
    }
    let (Some(store), Some(path)) = (live.store(), live.path()) else {
        return;
    };
    if live.file().is_some() || !crate::connect::has_pending_join(&path) {
        return;
    }
    let free = live.join.try_lock().is_ok_and(|guard| guard.is_none());
    if !free {
        return;
    }
    live.resume_tried = true;
    let join = Arc::clone(&live.join);
    live.spawn(ctx, move || {
        let Ok(Some(request)) = JoinRequest::resume(store.as_ref(), &path) else {
            return Outcome::JoinResumed(None);
        };
        let shown = (
            request.confirmer_name().to_owned(),
            request.words().to_owned(),
        );
        *join
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(request);
        Outcome::JoinResumed(Some(shown))
    });
}

/// A recovery of this device that Connect did not answer (a lost answer, a quit, a restart)
/// is settled once for each vault session, while this device has no account file: Connect
/// may have made this device the root of the account, and then the account file is written
/// here (with the mark of a code that nobody saw, unless this process still holds the new
/// code: then its sheet shows it).
fn resume_recovery(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &mut app.ui.connect.live;
    if live.recovery_resume_tried || live.busy() || app.ui.connect.sheet.is_some() {
        return;
    }
    let Some(epoch) = app.owner_ui.session.epoch() else {
        return;
    };
    let (Some(store), Some(path)) = (live.store(), live.path()) else {
        return;
    };
    live.recovery_resume_tried = true;
    if live.file().is_some() || !crate::connect::has_pending_recovery(&path) {
        return;
    }
    let session = live.session();
    live.spawn(ctx, move || {
        Outcome::RecoveryResumed(ConnectAccount::resume_recovery(store.as_ref(), &path).map(
            |resumed| {
                resumed.map(|(account, code, deleted)| {
                    let account_id = account.state().account_id.clone();
                    // The vault locked meanwhile: the account file stays, and the next unlock
                    // opens it.
                    session.install(account, Some(epoch));
                    (account_id, code.map(|code| code.words()), deleted)
                })
            },
        ))
    });
}

/// Whether the start screen shows a step that needs the account session: "Use a vault
/// from another Mac" › "Apassy Connect" while no vault is unlocked, or its relay source
/// while a link for the account's origin waits for the session or a join of that link
/// holds the account key.
fn start_wanted(app: &DesktopApp) -> bool {
    use crate::desktop::ui::start::Step;
    use crate::desktop::ui::sync::OpenSource;
    if app.owner_ui.session.epoch().is_some() || app.ui.start != Step::OpenSynced {
        return false;
    }
    let live = &app.ui.connect.live;
    match app.sync.relay.source {
        OpenSource::Connect => true,
        OpenSource::Relay => {
            live.link_after_open.is_some()
                || app.sync.relay.join_with_account() == Some(OpenSource::Relay)
        }
        OpenSource::Folder => false,
    }
}

/// The start-screen step follows the screen: entering "Apassy Connect" opens the session
/// for it, and leaving the screen closes it. Each visit lists the vault stores again.
/// Every way out (another source of the segment, another start screen, a vault session)
/// also ends what holds the account key: a join from a vault store of the account that
/// started on the source that is left, and a join of this device into the account.
fn start_path(app: &mut DesktopApp, ctx: &egui::Context) {
    let wanted = start_wanted(app);
    if !wanted && app.ui.connect.live.start_path {
        end_start_holders(app);
    }
    if wanted == app.ui.connect.live.start_path {
        return;
    }
    app.ui.connect.live.start_path = wanted;
    app.relay_connect_forget_stores();
    if !wanted {
        let live = &mut app.ui.connect.live;
        live.link_after_open = None;
        live.session.end_start();
    } else if app.sync.relay.source == crate::desktop::ui::sync::OpenSource::Connect {
        begin_start(app, Some(ctx));
    }
}

/// The start-screen step ends: a join that holds the account key of its session goes, also
/// when the step ends because a vault was unlocked (a store download that runs, a copy that
/// waits for its passphrase); only a vault that its passphrase opens already is not stopped
/// (`relay_join_cancel` keeps a running adoption or merge: it opens in a moment). The sheet
/// of a join of this device goes too (its join is cancelled with the session).
fn end_start_holders(app: &mut DesktopApp) {
    if app.sync.relay.join_with_account().is_some() {
        app.relay_join_cancel();
    }
    if matches!(
        app.ui.connect.sheet,
        Some(Sheet::JoinAccount { .. } | Sheet::JoinWaiting { .. })
    ) {
        app.ui.connect.sheet = None;
    }
}

/// Open the session for the start-screen step. The section forgets what it showed of an
/// earlier session.
fn begin_start(app: &mut DesktopApp, ctx: Option<&egui::Context>) {
    if app.owner_ui.session.epoch().is_some() {
        return;
    }
    let live = &mut app.ui.connect.live;
    let follow = live.session.open_for_start();
    let epoch = live.session.start_epoch();
    if live.epoch != Some(epoch) {
        live.opening = None;
        live.reset();
        live.epoch = Some(epoch);
    }
    if let Follow::Read(ticket) = follow {
        live.open(ctx, ticket);
    }
}

/// "Sign In…" of the start screen: open the session for the start-screen step, or read
/// the key again after a cancelled or failed read. Never while a vault is unlocked.
pub(crate) fn start_sign_in(app: &mut DesktopApp, ctx: Option<&egui::Context>) {
    if app.owner_ui.session.epoch().is_some() {
        return;
    }
    if app.ui.connect.live.session.start_epoch().is_none() {
        begin_start(app, ctx);
        return;
    }
    let live = &mut app.ui.connect.live;
    if live.busy() {
        return;
    }
    if let Some(ticket) = live.session.retry() {
        live.error = None;
        live.open(ctx, ticket);
    }
}

/// A link for the account's origin that waited for the session of the start-screen step
/// goes on when the session is open, or says why it cannot.
fn link_after_open(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &app.ui.connect.live;
    if live.link_after_open.is_none() || live.opening.is_some() {
        return;
    }
    let state = live.session.state();
    if state == SessionState::Opening {
        return;
    }
    let target = app.ui.connect.live.link_after_open.take().flatten();
    match state {
        SessionState::Open => app.relay_join_request(target, Some(ctx)),
        SessionState::Removed(error) => {
            app.sync.relay.join_error = Some(removed_note(&error));
        }
        SessionState::SignedOut(error) => {
            app.sync.relay.join_error = Some(message(&error));
        }
        _ => {
            app.sync.relay.join_error = Some(message(&ConnectError::SignedOut));
        }
    }
}

/// What the start screen's Connect path shows of the account of this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StartAccount {
    /// No account file: this device joins the account with the code of another device
    /// of it. `error`: why the last join failed.
    Join { error: Option<String> },
    /// The account file is of an earlier version of Apassy.
    OldFile,
    /// The key is being read.
    Opening,
    /// The key was not read (cancelled, or unavailable): "Sign In…" reads it again.
    SignedOut { note: Option<String> },
    /// Connect removed this device from its account, or its key cannot be used.
    Removed { note: String },
    /// The session is open: the vault stores can be listed.
    Open,
}

/// The account part of the start screen's Connect path now.
pub(crate) fn start_account(app: &DesktopApp) -> StartAccount {
    let live = &app.ui.connect.live;
    if live.file().is_none() {
        if live.session.has_old_account_file() {
            return StartAccount::OldFile;
        }
        let error = if app.ui.connect.sheet.is_none() {
            live.error.clone().or_else(|| unreadable_file(live))
        } else {
            None
        };
        return StartAccount::Join { error };
    }
    // The read ends when its worker is collected: "Sign In…" shows after that.
    if live.opening.is_some() {
        return StartAccount::Opening;
    }
    match live.session.state() {
        SessionState::Open => StartAccount::Open,
        SessionState::Opening => StartAccount::Opening,
        SessionState::Removed(error) => StartAccount::Removed {
            note: removed_note(&error),
        },
        SessionState::SignedOut(ConnectError::SignedOut) | SessionState::Closed => {
            StartAccount::SignedOut { note: None }
        }
        SessionState::SignedOut(error) => StartAccount::SignedOut {
            note: Some(message(&error)),
        },
    }
}

/// Ask Connect for the account after the session opened, every [`REFRESH_EVERY`] (every
/// [`WATCH_EVERY`] while [`watching`]), and after [`RETRY_UNREACHABLE`] when it could not
/// be reached.
fn keep_fresh(app: &mut DesktopApp, ctx: &egui::Context) {
    let watch = watching(app);
    let every = if watch { WATCH_EVERY } else { REFRESH_EVERY };
    let live = &app.ui.connect.live;
    if !live.session.is_open() || live.busy() {
        return;
    }
    let due = match (&live.unreachable, live.refreshed_at) {
        (Some((_, at)), _) => at.elapsed() >= RETRY_UNREACHABLE,
        (None, None) => true,
        (None, Some(at)) => at.elapsed() >= every,
    };
    if due {
        refresh(app, ctx);
    } else if watch
        && live.unreachable.is_none()
        && let Some(at) = live.refreshed_at
    {
        // An idle window draws no frame by itself: wake it for the next read.
        ctx.request_repaint_after(WATCH_EVERY.saturating_sub(at.elapsed()));
    }
}

/// Whether join requests are watched now ([`WATCH_EVERY`]): Settings › Connect shows, or
/// an invite or a join of this account is younger than [`WATCH_FOR`].
fn watching(app: &DesktopApp) -> bool {
    use super::super::settings_view::SettingsSection;
    let page = app.place == crate::desktop::Place::Settings
        && app.ui.settings_section == SettingsSection::Connect;
    page || app
        .ui
        .connect
        .live
        .watch_until
        .is_some_and(|until| Instant::now() < until)
}

/// Tests: the last read of the account was `ago`.
#[cfg(test)]
pub(crate) fn refreshed_ago_for_test(app: &mut DesktopApp, ago: Duration) {
    app.ui.connect.live.refreshed_at = Instant::now().checked_sub(ago);
}

/// The join requests that wait for this account to confirm them: the pending members of
/// the family or team that it manages. Settings shows their count (FLOW-23).
pub(crate) fn join_requests(app: &DesktopApp) -> usize {
    match view(app).shown {
        Shown::Account(account) => account.join_requests(),
        _ => 0,
    }
}

fn message(error: &ConnectError) -> String {
    error.to_string()
}

/// The text of a failed recovery (section 9): Connect's one refusal names its three
/// causes; a `429` says when to try again.
fn recover_message(error: &ConnectError) -> String {
    match error {
        ConnectError::Forbidden => super::RECOVER_REFUSED.to_owned(),
        ConnectError::RateLimited(seconds) => super::recover_wait(*seconds),
        other => message(other),
    }
}

/// Apply the result of the worker, if it is there.
fn finish(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &mut app.ui.connect.live;
    let Some(task) = &live.task else {
        return;
    };
    let outcome = match task.poll() {
        TaskPoll::Waiting => return,
        TaskPoll::Lost => {
            live.task = None;
            live.error = Some(message(&ConnectError::Local));
            return;
        }
        TaskPoll::Done(outcome) => outcome,
    };
    live.task = None;
    apply(app, ctx, outcome);
}

/// Refresh the account, its group, and the plans.
fn refresh(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &mut app.ui.connect.live;
    if !live.session.is_open() || live.busy() {
        return;
    }
    let want_plans = live.plans.is_none();
    let asked = Instant::now();
    app.ui.connect.live.with_account(ctx, move |account| {
        let snapshot = account.view().and_then(|view| {
            let group = if view.group.is_some() {
                account.group()?
            } else {
                None
            };
            let pq_checkpoint_eligible = account.verified_list().is_some_and(|list| {
                list.live.len() == 1
                    && crate::sync::encode_b64u(&list.live[0]) == account.state().public_key
                    && list.shares.peers.is_empty()
                    && list.shares.shares.is_empty()
                    && list.shares.joins.is_empty()
            });
            Ok(Snapshot {
                pq_checkpoint_eligible,
                legacy_checkpoint: (
                    account.state().list_version,
                    account.state().list_head.clone(),
                ),
                pq_login_ready: account
                    .signer()
                    .is_ok_and(|signer| signer.login_pq_active()),
                pq_authority_pin: account
                    .state()
                    .pq_authority
                    .as_ref()
                    .map(|state| state.pin.clone()),
                view,
                group,
                signers: crate::connect::signer_policy(account.state()),
                asked,
            })
        });
        match snapshot {
            Ok(snapshot) => {
                let plans = want_plans.then(|| account.client().plans().ok()).flatten();
                Outcome::Refreshed(Ok((snapshot, plans)))
            }
            Err(error) => Outcome::Refreshed(Err(error)),
        }
    });
    app.ui.connect.live.refreshed_at = Some(Instant::now());
}

/// Connect could not be reached, or did not answer now: "Connect unreachable" until a
/// refresh works. Never a removal.
fn unreachable(error: &ConnectError) -> bool {
    matches!(
        error,
        ConnectError::Offline | ConnectError::Broken | ConnectError::RateLimited(_)
    ) || matches!(error, ConnectError::Refused { status, .. } if *status >= 500)
}

/// The note of the removed state for `error`: Connect said this device was removed, or
/// its key cannot be read any more.
fn removed_note(error: &ConnectError) -> String {
    match error {
        ConnectError::Revoked => REMOVED_NOTE.to_owned(),
        other => message(other),
    }
}

/// Drop the account rows of the open vault after this Mac was forgotten.
fn drop_rows(app: &DesktopApp, forgotten: &Forgotten) {
    let _ = app
        .owner_ui
        .session
        .with_vault(|vault| drop_account_rows(vault, forgotten));
}

#[allow(clippy::too_many_lines)]
fn apply(app: &mut DesktopApp, ctx: &egui::Context, outcome: Outcome) {
    let live = &mut app.ui.connect.live;
    // Any step may have written the account file: a read of the account settles a pending
    // new recovery code, and a new code records its result. The section reads it again.
    live.file = OnceCell::new();
    // A code is shown only to an unlocked vault: after a lock its words go, and the account
    // file keeps the mark of a code that nobody saw (the lasting line after the unlock).
    let locked = app.owner_ui.session.epoch().is_none();
    match outcome {
        Outcome::Created(Ok((note, account_id, words))) => {
            live.refreshed_at = Some(Instant::now());
            if !locked {
                app.ui.connect.sheet = Some(Sheet::Recovery {
                    account_id,
                    words,
                    unrecorded: false,
                });
            }
            if let Some(note) = note {
                app.set_note(note);
            }
        }
        Outcome::Recovered(Ok((note, account_id, words, deleted))) => {
            live.refreshed_at = Some(Instant::now());
            live.recovered = Some(deleted);
            live.file = OnceCell::new();
            // The vaults whose stores the recovery deleted say so now, and ask Connect
            // nothing more.
            app.relay_note_deleted_stores();
            if !locked {
                app.ui.connect.sheet = Some(Sheet::Recovery {
                    account_id,
                    words,
                    unrecorded: false,
                });
            }
            if let Some(note) = note {
                app.set_note(note);
            }
        }
        Outcome::Recovered(Err(error)) => {
            if error == ConnectError::RecoveryCodeNotShown {
                // An earlier try that Connect had taken was settled: the account file is
                // written, and its new code was never shown.
                app.ui.connect.sheet = None;
                live.recovered = Some(None);
                if let Some(ticket) = live.session.retry() {
                    live.open(Some(ctx), ticket);
                }
                app.set_note(super::RECOVERED_UNSEEN);
            } else {
                live.error = Some(recover_message(&error));
            }
        }
        Outcome::RecoveryResumed(Ok(Some((account_id, words, deleted)))) => {
            live.recovered = Some(deleted);
            app.relay_note_deleted_stores();
            let live = &mut app.ui.connect.live;
            match words {
                Some(words) if !locked => {
                    live.refreshed_at = Some(Instant::now());
                    app.ui.connect.sheet = Some(Sheet::Recovery {
                        account_id,
                        words,
                        unrecorded: false,
                    });
                }
                // The note stays in the status line: the refresh that follows clears the
                // error of the section.
                _ => app.set_note(super::RECOVERED_UNSEEN),
            }
        }
        Outcome::RecoveryResumed(Ok(None)) => {}
        Outcome::RecoveryResumed(Err(error)) => live.error = Some(recover_message(&error)),
        Outcome::NewRecovery(Ok((account_id, words, recorded))) => {
            // The account file keeps the mark of a code that nobody saw until "I Saved It"
            // closes this sheet: a lock or a quit before it leaves the lasting line.
            live.unanswered_rotation = None;
            if !locked {
                app.ui.connect.sheet = Some(Sheet::Recovery {
                    account_id,
                    words,
                    unrecorded: !recorded,
                });
            }
        }
        Outcome::NewRecovery(Err(error @ ConnectError::RecoveryUnanswered)) => {
            // The next read of the account settles it, and its answer replaces this error.
            live.unanswered_rotation = live
                .file()
                .and_then(|file| file.recovery_pending.as_ref())
                .map(|pending| pending.recovery_key.clone());
            live.error = Some(message(&error));
        }
        Outcome::PqAuthorityPrepared(Ok(OwnerAction::EnableConnectPqAuthority {
            account_id,
            list_version,
            list_head,
            root_fingerprint,
        })) => {
            if !locked {
                live.guarded = Some(Guarded::EnablePqAuthority);
                app.ask_owner(
                    OwnerRequest::EnableConnectPqAuthority {
                        account_id,
                        list_version,
                        list_head,
                        root_fingerprint,
                    },
                    Some(ctx),
                );
            }
        }
        Outcome::PqAuthorityPrepared(Ok(_)) => live.error = Some(message(&ConnectError::Local)),
        Outcome::PqAuthorityEnabled(Ok(())) => {
            app.set_ok("The account authority checkpoint was verified. Your account and vault stores are preserved.");
            refresh(app, ctx);
        }
        Outcome::PqLoginEnabled(Ok(())) => {
            app.set_ok("Sign-in is strengthened. Continue with Account protection to save an updated recovery code and confirm the account checkpoint.");
            refresh(app, ctx);
        }
        Outcome::RecoverySeen(Ok(())) | Outcome::RecoveryChangeSeen(Ok(())) => {
            refresh(app, ctx);
        }
        Outcome::Created(Err(ConnectError::RecoveryCodeNotShown)) => {
            // An earlier run left the creation pending: the account is made and its file
            // written, but its recovery code was never shown. The section shows the
            // account, and says so.
            app.ui.connect.sheet = None;
            if let Some(ticket) = live.session.retry() {
                live.open(Some(ctx), ticket);
            }
            live.error = Some(message(&ConnectError::RecoveryCodeNotShown));
        }
        Outcome::Refreshed(Ok((snapshot, plans))) => {
            // The signers of this refresh, with its time, reach the sync from the feed of
            // the account file (one value, `hand_over_signers`).
            if let Some(listed) = live.session.signers_after(&mut live.signers_seen) {
                live.signers = Some(listed);
            }
            // This account waits for the organizer: watch for the confirmation, once.
            let waits = snapshot
                .view
                .group
                .as_ref()
                .is_some_and(|group| group.state == "pending");
            if waits && live.watch_until.is_none() {
                live.watch_until = Some(Instant::now() + WATCH_FOR);
            }
            live.snapshot = Some(snapshot);
            live.unreachable = None;
            if let Some(plans) = plans {
                live.plans = Some(plans_of(&plans));
            }
            settle_unanswered(live);
            // The key of the session goes to the sync of the vault stores, with the plan
            // state and the verified devices.
            app.relay_share_connect();
        }
        Outcome::Refreshed(Err(error)) if unreachable(&error) => {
            live.unreachable = Some((error.clone(), Instant::now()));
            if live.snapshot.is_some() {
                live.error = Some(message(&error));
            }
        }
        Outcome::Plans(Ok(plans)) => live.plans = Some(plans_of(&plans)),
        Outcome::Checkout(Ok((url, _session))) => {
            ctx.open_url(egui::OpenUrl::new_tab(url.clone()));
            live.waiting = Some(Waiting {
                started: Instant::now(),
                polled: Some(Instant::now()),
            });
            app.ui.connect.sheet = Some(Sheet::Waiting {
                url,
                stopped: false,
            });
        }
        Outcome::Polled(Ok(view)) => {
            let Some(_) = live.waiting else {
                return;
            };
            let entitled = view.plan.entitled;
            if let Some(snapshot) = &mut live.snapshot {
                snapshot.view = view.clone();
            }
            if entitled {
                live.waiting = None;
                let name = view
                    .plan
                    .plan
                    .as_deref()
                    .map(|key| {
                        live.plans
                            .as_ref()
                            .and_then(|plans| plans.offer(key))
                            .map_or_else(
                                || super::fallback_name(key).to_owned(),
                                |offer| offer.name.clone(),
                            )
                    })
                    .unwrap_or_default();
                let line = match (view.plan.ends_at, view.plan.renews_at) {
                    (Some(at), _) => format!("Ends {}.", super::day(at)),
                    (None, Some(at)) => format!("Renews {}.", super::day(at)),
                    _ => String::new(),
                };
                app.ui.connect.sheet = Some(Sheet::Active {
                    title: format!("{name} Is Active"),
                    line: super::active_lines(view.plan.plan.as_deref(), &line),
                });
                refresh(app, ctx);
            }
        }
        Outcome::Portal(Ok(url)) => ctx.open_url(egui::OpenUrl::new_tab(url)),
        Outcome::Linked(Ok((code, expires_at))) => {
            live.pending.clear();
            live.pending_at = Some(Instant::now());
            app.ui.connect.sheet = Some(Sheet::AddDevice { code, expires_at });
        }
        Outcome::Pending(Ok(pending)) => {
            live.pending_at = Some(Instant::now());
            if !matches!(app.ui.connect.sheet, Some(Sheet::AddDevice { .. })) {
                return;
            }
            if let Some(join) = pending.first() {
                app.ui.connect.sheet = Some(Sheet::Words {
                    join_id: join.join_id,
                    device_name: join.device_name.clone(),
                    platform: join.platform.clone(),
                    words: join.words.clone(),
                });
            }
            app.ui.connect.live.pending = pending;
        }
        Outcome::Confirmed(Ok(name)) => {
            live.link = slot();
            live.pending.clear();
            let platform = match &app.ui.connect.sheet {
                Some(Sheet::Words { platform, .. }) => platform.clone(),
                _ => String::new(),
            };
            // A Mac whose open vault does not sync yet: "Also keep your vault there?".
            let offer_sync = platform == "mac"
                && app
                    .current_vault()
                    .is_some_and(|entry| entry.sync.is_none());
            app.ui.connect.sheet = Some(Sheet::DeviceAdded {
                name,
                platform,
                offer_sync,
            });
            refresh(app, ctx);
        }
        Outcome::Refused(Ok(())) => {
            live.link = slot();
            live.pending.clear();
            app.ui.connect.sheet = None;
        }
        Outcome::Revoked(Ok(Some(forgotten))) => {
            drop_rows(app, &forgotten);
            app.ui.connect.live.session.forget();
            app.ui.connect.live.reset();
            app.set_ok(LEFT);
        }
        Outcome::Revoked(Ok(None)) => {
            app.set_ok("The device is removed.");
            refresh(app, ctx);
        }
        Outcome::Deleted(Ok(forgotten)) => {
            drop_rows(app, &forgotten);
            app.ui.connect.live.session.forget();
            app.ui.connect.live.reset();
            app.ui.connect.sheet = None;
            app.set_ok(DELETED);
        }
        Outcome::Deleted(Err(error)) => {
            // The account left memory with the call: "Sign In…" reads it again.
            live.reset();
            if error == ConnectError::Conflict {
                app.ui.connect.sheet = Some(Sheet::MembersFirst);
            } else {
                live.error = Some(message(&error));
            }
        }
        Outcome::Invited(Ok((url, expires_at))) => {
            live.watch_until = Some(Instant::now() + WATCH_FOR);
            if let Some(Sheet::Invite { link, .. }) = &mut app.ui.connect.sheet {
                *link = Some((url, expires_at));
            }
        }
        Outcome::JoinedGroup(Ok(owner_name)) => {
            live.watch_until = Some(Instant::now() + WATCH_FOR);
            app.ui.connect.sheet = Some(Sheet::JoinSent { owner_name });
            refresh(app, ctx);
        }
        Outcome::JoinedGroup(Err(ConnectError::Conflict)) => {
            if let Some(Sheet::JoinGroup { refused, .. }) = &mut app.ui.connect.sheet {
                *refused = true;
            }
        }
        Outcome::GroupChanged(Ok(text)) => {
            app.ui.connect.sheet = None;
            app.set_ok(text);
            refresh(app, ctx);
        }
        Outcome::JoinStarted(Ok((confirmer, words, note))) => {
            // A key in the account already finishes at the next poll.
            live.join_at = (!words.is_empty()).then(Instant::now);
            app.ui.connect.sheet = Some(Sheet::JoinWaiting {
                confirmer,
                words,
                note,
            });
        }
        Outcome::JoinResumed(Some((confirmer, words))) => {
            // Ask Connect at once: the other device may have confirmed meanwhile.
            live.join_at = None;
            if app.ui.connect.sheet.is_none() {
                app.ui.connect.sheet = Some(Sheet::JoinWaiting {
                    confirmer,
                    words,
                    note: None,
                });
            }
        }
        Outcome::JoinResumed(None) => {}
        Outcome::JoinPolled(Ok(None)) => live.join_at = Some(Instant::now()),
        Outcome::JoinPolled(Ok(Some(_))) => {
            app.ui.connect.sheet = Some(Sheet::Joined);
            refresh(app, ctx);
        }
        Outcome::JoinPolled(Err(error)) => {
            live.join = slot();
            app.ui.connect.sheet = None;
            live.error = Some(message(&error));
        }
        Outcome::JoinCancelled => {
            // A cancel that Connect did not take leaves the pending join on disk; it waits
            // for the next session instead of coming back now.
            live.join = slot();
            live.resume_tried = true;
        }
        Outcome::Forgot(Ok(forgotten)) => {
            drop_rows(app, &forgotten);
            app.ui.connect.live.session.forget();
            app.ui.connect.live.reset();
            app.ui.connect.sheet = None;
            app.set_ok(FORGOT);
        }
        Outcome::Forgot(Err(error)) => live.error = Some(message(&error)),
        Outcome::Polled(Err(error)) => {
            // A failed poll waits for the next one; it is not the owner's problem yet.
            if let Some(waiting) = &mut live.waiting {
                waiting.polled = Some(Instant::now());
            }
            let _ = error;
        }
        // A removal also starts from Settings › Devices: its failure shows there too.
        Outcome::Revoked(Err(error)) => {
            live.session.note(&error);
            if matches!(live.session.state(), SessionState::Removed(_)) && live.file().is_some() {
                live.snapshot = None;
                live.waiting = None;
                app.ui.connect.sheet = None;
                return;
            }
            let text = message(&error);
            live.error = Some(text.clone());
            app.set_err(format!("Nothing was removed. {text}"));
        }
        Outcome::Failed(error)
        | Outcome::Created(Err(error))
        | Outcome::Refreshed(Err(error))
        | Outcome::Plans(Err(error))
        | Outcome::Checkout(Err(error))
        | Outcome::Portal(Err(error))
        | Outcome::Linked(Err(error))
        | Outcome::Pending(Err(error))
        | Outcome::Confirmed(Err(error))
        | Outcome::Refused(Err(error))
        | Outcome::PqAuthorityPrepared(Err(error))
        | Outcome::PqAuthorityEnabled(Err(error))
        | Outcome::PqLoginEnabled(Err(error))
        | Outcome::NewRecovery(Err(error))
        | Outcome::RecoverySeen(Err(error))
        | Outcome::RecoveryChangeSeen(Err(error))
        | Outcome::Invited(Err(error))
        | Outcome::JoinedGroup(Err(error))
        | Outcome::GroupChanged(Err(error))
        | Outcome::JoinStarted(Err(error)) => {
            live.session.note(&error);
            if matches!(live.session.state(), SessionState::Removed(_)) && live.file().is_some() {
                // Removed for every part: the section shows it, and nothing is deleted.
                live.snapshot = None;
                live.waiting = None;
                app.ui.connect.sheet = None;
                return;
            }
            live.error = Some(message(&error));
        }
    }
}

/// A read of the account settled a new recovery code that Connect had not answered (the
/// pending rotation left the account file): its error goes. When Connect took the code, the
/// section shows the lasting line of a code that nobody saw instead; when it did not, the
/// error says that the current code still works.
fn settle_unanswered(live: &mut Live) {
    let Some(key) = live.unanswered_rotation.clone() else {
        return;
    };
    let Some(file) = live.file() else {
        return;
    };
    if file.recovery_pending.is_some() {
        return;
    }
    let taken = file.recovery_key.as_deref() == Some(key.as_str());
    live.unanswered_rotation = None;
    // Only the error of that step: a later step's error stays.
    if live.error.as_deref() == Some(message(&ConnectError::RecoveryUnanswered).as_str()) {
        live.error = (!taken).then(|| message(&ConnectError::RecoveryNotTaken));
    }
}

/// Run the step that waits for the owner check when its proof is there. A check that
/// ended without a proof (cancelled, or refused) drops the step.
fn guarded(app: &mut DesktopApp, ctx: &egui::Context) {
    let Some(step) = app.ui.connect.live.guarded.clone() else {
        return;
    };
    if app.ui.connect.live.busy() {
        return;
    }
    let Some(proof) = app.owner.take_connect_proof() else {
        if app.owner.check.is_none() {
            app.ui.connect.live.guarded = None;
        }
        return;
    };
    app.ui.connect.live.guarded = None;
    let Some(epoch) = app.owner_ui.session.epoch() else {
        app.ui.connect.live.error = Some(super::LOCKED.to_owned());
        return;
    };
    run_guarded(app, ctx, step, proof, epoch);
}

fn run_guarded(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    step: Guarded,
    proof: OwnerProof,
    epoch: [u8; 32],
) {
    let store = app.ui.connect.live.store();
    let path = app.ui.connect.live.path();
    let live = &mut app.ui.connect.live;
    match step {
        Guarded::Confirm { join_id } => {
            let Some(join) = live
                .pending
                .iter()
                .find(|join| join.join_id == join_id)
                .cloned()
            else {
                return;
            };
            let link = Arc::clone(&live.link);
            live.with_account(ctx, move |account| {
                let link = link
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(link) = link.as_ref() else {
                    return Outcome::Confirmed(Err(ConnectError::JoinRefused));
                };
                Outcome::Confirmed(
                    account
                        .confirm_join(link, &join, proof, &epoch)
                        .map(|device| device.name),
                )
            });
        }
        Guarded::Revoke { device_id } => {
            let Some(device) = live.snapshot.as_ref().and_then(|snapshot| {
                snapshot
                    .view
                    .devices
                    .iter()
                    .find(|device| device.device_id == device_id)
                    .cloned()
            }) else {
                return;
            };
            live.with_account(ctx, move |account| {
                Outcome::Revoked(account.revoke(&device, proof, &epoch).and_then(|outcome| {
                    if !outcome.this_device {
                        return Ok(None);
                    }
                    match (store, path) {
                        (Some(store), Some(path)) => {
                            forget_this_device(store.as_ref(), &path).map(Some)
                        }
                        _ => Err(ConnectError::Local),
                    }
                }))
            });
        }
        Guarded::ForgetOld => {
            let session = live.session();
            live.spawn(ctx, move || {
                drop(session.take_any());
                let (Some(store), Some(path)) = (store, path) else {
                    return Outcome::Forgot(Err(ConnectError::KeychainUnavailable));
                };
                Outcome::Forgot(crate::connect::forget_old_account_file(
                    store.as_ref(),
                    &path,
                    proof,
                    &epoch,
                ))
            });
        }
        Guarded::Delete => {
            let session = live.session();
            live.spawn(ctx, move || {
                let (Some(account), Some(store)) = (session.take(), store) else {
                    return Outcome::Deleted(Err(ConnectError::SignedOut));
                };
                Outcome::Deleted(
                    account
                        .delete(store.as_ref(), proof, &epoch)
                        .map(|(_, forgotten)| forgotten),
                )
            });
        }
        Guarded::EnablePqAuthority => {
            let Some(store) = store else {
                live.error = Some(message(&ConnectError::KeychainUnavailable));
                return;
            };
            live.with_account(ctx, move |account| {
                Outcome::PqAuthorityEnabled(account.enable_pq_authority(
                    store.as_ref(),
                    proof,
                    &epoch,
                ))
            });
        }
        Guarded::EnablePqLogin => {
            let Some(store) = store else {
                live.error = Some(message(&ConnectError::KeychainUnavailable));
                return;
            };
            live.with_account(ctx, move |account| {
                Outcome::PqLoginEnabled(account.enable_pq_login(store.as_ref(), proof, &epoch))
            });
        }
        Guarded::NewRecoveryCode => {
            live.with_account(ctx, move |account| {
                let account_id = account.state().account_id.clone();
                Outcome::NewRecovery(
                    account
                        .new_recovery_code(proof, &epoch)
                        .map(|rotated| (account_id, rotated.code.words(), rotated.recorded)),
                )
            });
        }
        Guarded::Recover { account_id } => {
            // The code and the name are those of the open sheet; a closed sheet drops the
            // step.
            let Some(Sheet::Recover {
                code, device_name, ..
            }) = &app.ui.connect.sheet
            else {
                return;
            };
            let (code, device_name) = (code.clone(), device_name.clone());
            let (Some(store), Some(path)) = (store, path) else {
                live.error = Some(message(&ConnectError::KeychainUnavailable));
                return;
            };
            let client = live.client();
            let session = live.session();
            live.spawn(ctx, move || {
                Outcome::Recovered(client.and_then(|client| {
                    let typed = match crate::connect::read_recovery(&code) {
                        crate::connect::TypedRecovery::Ready(typed) => typed,
                        _ => return Err(ConnectError::Invalid),
                    };
                    let (account, recovery, deleted) = ConnectAccount::recover(
                        client,
                        store.as_ref(),
                        &path,
                        &account_id,
                        &typed,
                        &device_name,
                        proof,
                        &epoch,
                    )?;
                    let note = match account.left_in_other_account() {
                        Some((confirmer, device)) => {
                            Some(super::join_left_behind(confirmer, device))
                        }
                        None => account
                            .made_new_key()
                            .then(|| super::JOIN_NEW_KEY.to_owned()),
                    };
                    let id = account.state().account_id.clone();
                    // The vault locked meanwhile: the account file and the key stay, and
                    // the next unlock opens them.
                    session.install(account, Some(epoch));
                    Ok((note, id, recovery.words(), deleted))
                }))
            });
        }
        Guarded::Group { group_id, change } => {
            live.with_account(ctx, move |account| {
                let result = match change {
                    ConnectGroupChange::ConfirmMember { account_id, name } => account
                        .confirm_member(&group_id, &account_id, &name, proof, &epoch)
                        .map(|member| format!("{} is in the group now.", member.name)),
                    ConnectGroupChange::RemoveMember { account_id, name } => {
                        let own = account_id == account.state().account_id;
                        account
                            .remove_member(&group_id, &account_id, &name, proof, &epoch)
                            .map(|_| {
                                if own {
                                    "You left the group.".to_owned()
                                } else {
                                    format!("{name} is removed.")
                                }
                            })
                    }
                    ConnectGroupChange::SetSeats { quantity } => account
                        .set_seats(&group_id, quantity, proof, &epoch)
                        .map(|answer| format!("Stripe changes the plan to {}.", answer.quantity)),
                };
                Outcome::GroupChanged(result)
            });
        }
    }
}

/// The polls of the open sheets: the checkout every 3 s, the device link and this Mac's
/// join every 5 s. The checkout stops after 30 minutes.
fn polls(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &mut app.ui.connect.live;
    if live.busy() {
        return;
    }
    let now = Instant::now();
    let checkout_every = live.poll_every();
    if let Some(waiting) = &mut live.waiting {
        if now.duration_since(waiting.started) >= WAIT_AT_MOST {
            live.waiting = None;
            if let Some(Sheet::Waiting { stopped, .. }) = &mut app.ui.connect.sheet {
                *stopped = true;
            }
            return;
        }
        if waiting
            .polled
            .is_none_or(|at| now.duration_since(at) >= checkout_every)
        {
            waiting.polled = Some(now);
            live.with_account(ctx, |account| Outcome::Polled(account.view()));
        }
        return;
    }
    let every = live.join_poll_every();
    let due = |at: Option<Instant>| at.is_none_or(|at| now.duration_since(at) >= every);
    if matches!(app.ui.connect.sheet, Some(Sheet::AddDevice { .. })) && due(live.pending_at) {
        live.pending_at = Some(now);
        let link = Arc::clone(&live.link);
        live.with_account(ctx, move |account| {
            let link = link
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match link.as_ref() {
                Some(link) => Outcome::Pending(account.pending_joins(link)),
                None => Outcome::Pending(Ok(Vec::new())),
            }
        });
        return;
    }
    if matches!(app.ui.connect.sheet, Some(Sheet::JoinWaiting { .. })) && due(live.join_at) {
        live.join_at = Some(now);
        let join = Arc::clone(&live.join);
        let session = live.session();
        // The vault session, or the start-screen step, that the section belongs to.
        let epoch = live.epoch.flatten();
        live.spawn(ctx, move || {
            let mut guard = join
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(request) = guard.as_mut() else {
                return Outcome::JoinCancelled;
            };
            match request.poll() {
                Ok(JoinPoll::Waiting) => Outcome::JoinPolled(Ok(None)),
                Ok(JoinPoll::Refused) => {
                    *guard = None;
                    Outcome::JoinPolled(Err(ConnectError::JoinRefused))
                }
                Ok(JoinPoll::Confirmed(account)) => {
                    *guard = None;
                    let state = account.state().clone();
                    if session.install(*account, epoch) {
                        Outcome::JoinPolled(Ok(Some(state)))
                    } else {
                        Outcome::JoinPolled(Err(ConnectError::SignedOut))
                    }
                }
                Err(error) => Outcome::JoinPolled(Err(error)),
            }
        });
    }
}

/// What the owner chose in the section.
pub(crate) fn act(app: &mut DesktopApp, ctx: &egui::Context, action: Action) {
    let view = view(app);
    let account = match &view.shown {
        Shown::Account(account) => Some(account.clone()),
        _ => None,
    };
    match action {
        Action::Create => {
            app.ui.connect.live.error = None;
            app.ui.connect.sheet = Some(Sheet::Create {
                name: String::new(),
                device_name: crate::sync::device_name(),
            });
        }
        Action::AddThisMac => {
            app.ui.connect.live.error = None;
            app.ui.connect.sheet = Some(Sheet::JoinAccount {
                code: Zeroizing::new(String::new()),
            });
        }
        Action::Recover => {
            // Only for a device without an account file (the section offers it only then).
            if app.ui.connect.live.file().is_some() {
                return;
            }
            app.ui.connect.live.error = None;
            app.ui.connect.sheet = Some(Sheet::Recover {
                account_id: String::new(),
                code: Zeroizing::new(String::new()),
                device_name: crate::sync::device_name(),
            });
        }
        Action::CopyAccountId => {
            if let Some(account) = account {
                ctx.copy_text(account.account_id);
            }
        }
        Action::RecoveredSeen => app.ui.connect.live.recovered = None,
        Action::SignIn => sign_in(app, ctx),
        Action::ChoosePlan => {
            app.ui.connect.sheet = Some(Sheet::Picker {
                plan: "personal".to_owned(),
                interval: "month".to_owned(),
                count: 1,
            });
            load_plans(app, ctx);
        }
        Action::ManageBilling => app.ui.connect.live.with_account(ctx, |account| {
            Outcome::Portal(account.portal().map(|answer| answer.url))
        }),
        Action::AddDevice => {
            let link = Arc::clone(&app.ui.connect.live.link);
            app.ui.connect.live.with_account(ctx, move |account| {
                Outcome::Linked(account.start_link().map(|made| {
                    let code = Zeroizing::new(made.code().to_owned());
                    let expires_at = made.expires_at();
                    *link
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(made);
                    (code, expires_at)
                }))
            });
        }
        Action::OpenDevices => super::super::settings_view::open(
            app,
            super::super::settings_view::SettingsSection::Devices,
        ),
        Action::Revoke(index) => {
            if let Some(device) = account
                .as_ref()
                .and_then(|account| account.devices.get(index))
            {
                app.ui.connect.sheet = Some(Sheet::Revoke {
                    index,
                    name: device.name.clone(),
                    this: device.this,
                    detail: super::device_detail(device),
                });
            }
        }
        Action::Invite => {
            let Some(group) = account.as_ref().and_then(|account| account.group.clone()) else {
                return;
            };
            let choose_role = group.kind == "team" && group.role == "owner";
            app.ui.connect.sheet = Some(Sheet::Invite {
                kind: group.kind.clone(),
                choose_role,
                role: "member".to_owned(),
                link: None,
            });
            if !choose_role {
                invite(app, ctx, "member".to_owned());
            }
        }
        Action::ConfirmMember(index) => {
            let Some((account, group)) = account.and_then(|account| {
                let group = account.group.clone()?;
                Some((account, group))
            }) else {
                return;
            };
            let Some(member) = group.members.get(index) else {
                return;
            };
            ask_group(
                app,
                ctx,
                &account.account_id,
                &group.id,
                ConnectGroupChange::ConfirmMember {
                    account_id: member.account_id.clone(),
                    name: member.name.clone(),
                },
            );
        }
        Action::RemoveMember(index) => {
            let Some(group) = account.as_ref().and_then(|account| account.group.clone()) else {
                return;
            };
            if let Some(member) = group.members.get(index) {
                app.ui.connect.sheet = Some(Sheet::RemoveMember {
                    account_id: member.account_id.clone(),
                    name: member.name.clone(),
                    kind: group.kind.clone(),
                    leave: false,
                });
            }
        }
        Action::Leave => {
            let Some(account) = account else {
                return;
            };
            if let Some(group) = &account.group {
                app.ui.connect.sheet = Some(Sheet::RemoveMember {
                    account_id: account.account_id.clone(),
                    name: account.name.clone(),
                    kind: group.kind.clone(),
                    leave: true,
                });
            }
        }
        Action::ChangeSeats => {
            let Some(group) = account.as_ref().and_then(|account| account.group.clone()) else {
                return;
            };
            app.ui.connect.sheet = Some(Sheet::Seats {
                kind: group.kind.clone(),
                quantity: group.quantity.max(1),
            });
            load_plans(app, ctx);
        }
        Action::JoinGroup => {
            app.ui.connect.sheet = Some(Sheet::JoinGroup {
                link: String::new(),
                refused: false,
            });
        }
        Action::Delete => app.ui.connect.sheet = Some(Sheet::Delete),
        Action::EnablePqAuthority => {
            let Some(store) = app.ui.connect.live.store() else {
                return;
            };
            app.ui.connect.live.error = None;
            app.ui.connect.live.with_account(ctx, move |account| {
                Outcome::PqAuthorityPrepared(account.pq_authority_action(store.as_ref()))
            });
        }
        Action::EnablePqLogin => {
            let Some(file) = app.ui.connect.live.file().cloned() else {
                return;
            };
            app.ui.connect.live.error = None;
            app.ui.connect.live.guarded = Some(Guarded::EnablePqLogin);
            app.ask_owner(
                OwnerRequest::EnableConnectPqLogin {
                    account_id: file.account_id,
                    device_id: file.device_id,
                },
                Some(ctx),
            );
        }
        Action::NewRecoveryCode => {
            let Some(account) = account else {
                return;
            };
            app.ui.connect.live.error = None;
            app.ui.connect.live.guarded = Some(Guarded::NewRecoveryCode);
            app.ask_owner(
                OwnerRequest::NewRecoveryCode {
                    account_id: account.account_id,
                },
                Some(ctx),
            );
        }
        Action::RecoveryChangeSeen => {
            let Some(changed) = account.and_then(|account| account.recovery_changed) else {
                return;
            };
            app.ui.connect.live.error = None;
            app.ui.connect.live.with_account(ctx, move |account| {
                Outcome::RecoveryChangeSeen(account.recovery_change_seen(&changed.recovery_key))
            });
        }
        Action::ForgetOld => {
            app.ui.connect.live.error = None;
            app.ui.connect.live.guarded = Some(Guarded::ForgetOld);
            app.ask_owner(OwnerRequest::ForgetOldConnectAccount, Some(ctx));
        }
        Action::ForgetRemoved => {
            app.ui.connect.live.error = None;
            app.ui.connect.sheet = Some(Sheet::ForgetRemoved);
        }
    }
}

/// "Sign In…" and "Try Again": refresh an open account, or read the key of the session
/// again after a cancelled or failed read. Never while Apassy is locked.
fn sign_in(app: &mut DesktopApp, ctx: &egui::Context) {
    if app.owner_ui.session.epoch().is_none() {
        app.ui.connect.live.error = Some(super::LOCKED.to_owned());
        return;
    }
    let live = &mut app.ui.connect.live;
    if live.session.is_open() {
        live.unreachable = None;
        refresh(app, ctx);
        return;
    }
    if live.busy() {
        return;
    }
    if live.store().is_none() {
        live.error = Some(message(&ConnectError::KeychainUnavailable));
        return;
    }
    if let Some(ticket) = live.session.retry() {
        live.error = None;
        live.open(Some(ctx), ticket);
    }
}

fn load_plans(app: &mut DesktopApp, ctx: &egui::Context) {
    let live = &mut app.ui.connect.live;
    if live.plans.is_some() || live.busy() {
        return;
    }
    let Ok(client) = live.client() else {
        return;
    };
    live.spawn(ctx, move || Outcome::Plans(client.plans()));
}

fn invite(app: &mut DesktopApp, ctx: &egui::Context, role: String) {
    app.ui.connect.live.with_account(ctx, move |account| {
        Outcome::Invited(
            account
                .invite(&role)
                .map(|answer| (answer.url, answer.expires_at)),
        )
    });
}

/// Ask for the owner check of a change of the group, and remember the step.
fn ask_group(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    account_id: &str,
    group_id: &str,
    change: ConnectGroupChange,
) {
    app.ui.connect.live.guarded = Some(Guarded::Group {
        group_id: group_id.to_owned(),
        change: change.clone(),
    });
    app.ask_owner(
        OwnerRequest::ChangeConnectGroup {
            account_id: account_id.to_owned(),
            group_id: group_id.to_owned(),
            change,
        },
        Some(ctx),
    );
}

/// What the owner chose in a sheet.
#[allow(clippy::too_many_lines)]
pub(crate) fn choose(app: &mut DesktopApp, ctx: &egui::Context, choice: SheetChoice) {
    let Some(sheet) = app.ui.connect.sheet.take() else {
        return;
    };
    let view = view(app);
    let account = match &view.shown {
        Shown::Account(account) => Some(account.clone()),
        _ => None,
    };
    if let SheetChoice::Copy(text) = &choice {
        ctx.copy_text(text.clone());
        app.ui.connect.sheet = Some(sheet);
        return;
    }
    match (sheet, choice) {
        (Sheet::Recovery { .. }, SheetChoice::Done) => {
            // The owner saw the code: the mark of a code that nobody saw goes (a new code;
            // nothing changes after a creation).
            if app.ui.connect.live.session.is_open() {
                app.ui.connect.live.with_account(ctx, |account| {
                    Outcome::RecoverySeen(account.recovery_code_seen())
                });
            }
        }
        (sheet @ Sheet::Recovery { .. }, _) => app.ui.connect.sheet = Some(sheet),
        (
            Sheet::Recover {
                account_id,
                code,
                device_name,
            },
            SheetChoice::Go,
        ) => {
            let ready = super::recover_check(&account_id, &code, &device_name).2;
            let id = account_id.trim().to_ascii_lowercase();
            app.ui.connect.sheet = Some(Sheet::Recover {
                account_id,
                code,
                device_name,
            });
            if !ready || app.ui.connect.live.busy() || app.ui.connect.live.file().is_some() {
                return;
            }
            if app.owner_ui.session.epoch().is_none() {
                app.ui.connect.live.error = Some(super::LOCKED.to_owned());
                return;
            }
            app.ui.connect.live.error = None;
            app.ui.connect.live.guarded = Some(Guarded::Recover {
                account_id: id.clone(),
            });
            app.ask_owner(
                OwnerRequest::RecoverConnectAccount { account_id: id },
                Some(ctx),
            );
        }
        (Sheet::Create { name, device_name }, SheetChoice::Go) => {
            let live = &app.ui.connect.live;
            let (Some(store), Some(path), Some(epoch)) =
                (live.store(), live.path(), app.owner_ui.session.epoch())
            else {
                app.ui.connect.live.error = Some(message(&ConnectError::KeychainUnavailable));
                app.ui.connect.sheet = Some(Sheet::Create { name, device_name });
                return;
            };
            let client = live.client();
            let session = live.session();
            let (typed, device) = (name.clone(), device_name.clone());
            app.ui.connect.live.spawn(ctx, move || {
                Outcome::Created(client.and_then(|client| {
                    let (account, recovery) =
                        ConnectAccount::create(client, store.as_ref(), &path, &typed, &device)?;
                    // The note of a new device key, as at a join: an account of an earlier
                    // join that still lists this device, else the new key.
                    let note = match account.left_in_other_account() {
                        Some((confirmer, device)) => {
                            Some(super::join_left_behind(confirmer, device))
                        }
                        None => account
                            .made_new_key()
                            .then(|| super::JOIN_NEW_KEY.to_owned()),
                    };
                    let account_id = account.state().account_id.clone();
                    // The vault locked meanwhile: the account file and the key stay, and
                    // the next unlock opens them.
                    session.install(account, Some(epoch));
                    Ok((note, account_id, recovery.words()))
                }))
            });
            app.ui.connect.sheet = Some(Sheet::Create { name, device_name });
        }
        (
            Sheet::Picker {
                plan,
                interval,
                count,
            },
            SheetChoice::Go,
        ) => {
            let request = CheckoutRequest::new(&plan, &interval, count);
            app.ui.connect.live.with_account(ctx, move |account| {
                Outcome::Checkout(
                    account
                        .checkout(&request)
                        .map(|answer| (answer.url, answer.session_id)),
                )
            });
            app.ui.connect.sheet = Some(Sheet::Picker {
                plan,
                interval,
                count,
            });
        }
        (Sheet::Waiting { url, stopped }, SheetChoice::OpenAgain) => {
            ctx.open_url(egui::OpenUrl::new_tab(url.clone()));
            app.ui.connect.sheet = Some(Sheet::Waiting { url, stopped });
        }
        (sheet @ Sheet::Picker { .. }, SheetChoice::TryAgain) => {
            app.ui.connect.sheet = Some(sheet);
            app.ui.connect.live.error = None;
            load_plans(app, ctx);
        }
        (Sheet::Waiting { url, .. }, SheetChoice::CheckAgain) => {
            app.ui.connect.live.waiting = Some(Waiting {
                started: Instant::now(),
                polled: None,
            });
            app.ui.connect.sheet = Some(Sheet::Waiting {
                url,
                stopped: false,
            });
        }
        (Sheet::Waiting { .. }, _) => {
            app.ui.connect.live.waiting = None;
            refresh(app, ctx);
        }
        // "New Code" of a code that expired.
        (Sheet::AddDevice { .. }, SheetChoice::TryAgain) => {
            app.ui.connect.live.link = slot();
            app.ui.connect.live.pending.clear();
            act(app, ctx, Action::AddDevice);
        }
        (Sheet::AddDevice { .. }, _) => {
            app.ui.connect.live.link = slot();
            app.ui.connect.live.pending.clear();
            app.ui.devices.adding = None;
        }
        (
            Sheet::Words {
                join_id,
                device_name,
                platform,
                words,
            },
            SheetChoice::Go,
        ) => {
            let sheet = Sheet::Words {
                join_id,
                device_name: device_name.clone(),
                platform,
                words: words.clone(),
            };
            let Some(account) = account else {
                return;
            };
            let Some(join) = app
                .ui
                .connect
                .live
                .pending
                .iter()
                .find(|join| join.join_id == join_id)
                .cloned()
            else {
                return;
            };
            let request = OwnerRequest::ConfirmConnectDevice {
                account_id: account.account_id.clone(),
                join_id,
                device_name: device_name.clone(),
                public_key: join.public_key.clone(),
                words: words.clone(),
            };
            app.ui.connect.live.guarded = Some(Guarded::Confirm { join_id });
            app.ui.connect.sheet = Some(sheet);
            app.ask_owner(request, Some(ctx));
        }
        (Sheet::Words { join_id, .. }, SheetChoice::Refuse) => {
            app.ui.connect.live.with_account(ctx, move |account| {
                Outcome::Refused(account.refuse_join(join_id))
            });
        }
        (sheet @ Sheet::Words { .. }, _) => {
            // Cancel: the join stays pending at Connect until its link expires.
            let _ = sheet;
            app.ui.connect.live.link = slot();
            app.ui.connect.live.pending.clear();
        }
        (Sheet::Revoke { index, .. }, SheetChoice::Go) => {
            let Some(device) = account.and_then(|account| account.devices.get(index).cloned())
            else {
                return;
            };
            remove_device(app, ctx, &device.id);
        }
        (Sheet::JoinAccount { code }, SheetChoice::Go) => {
            let (Some(store), Some(path)) =
                (app.ui.connect.live.store(), app.ui.connect.live.path())
            else {
                app.ui.connect.live.error = Some(message(&ConnectError::KeychainUnavailable));
                app.ui.connect.sheet = Some(Sheet::JoinAccount { code });
                return;
            };
            let client = app.ui.connect.live.client();
            let join = Arc::clone(&app.ui.connect.live.join);
            let pasted = code.clone();
            app.ui.connect.live.spawn(ctx, move || {
                Outcome::JoinStarted(client.and_then(|client| {
                    let request = JoinRequest::start(
                        client,
                        store.as_ref(),
                        &path,
                        pasted.trim(),
                        &crate::sync::device_name(),
                    )?;
                    // The note of the sheet: an account of an earlier join that still lists
                    // this device, else a new key.
                    let note = match request.left_in_other_account() {
                        Some((confirmer, device)) => {
                            Some(super::join_left_behind(confirmer, device))
                        }
                        None => request
                            .made_new_key()
                            .then(|| super::JOIN_NEW_KEY.to_owned()),
                    };
                    let shown = (
                        request.confirmer_name().to_owned(),
                        request.words().to_owned(),
                        note,
                    );
                    *join
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(request);
                    Ok(shown)
                }))
            });
            app.ui.connect.sheet = Some(Sheet::JoinAccount { code });
        }
        (Sheet::JoinWaiting { .. }, _) => {
            let join = Arc::clone(&app.ui.connect.live.join);
            if !app.ui.connect.live.busy() {
                app.ui.connect.live.spawn(ctx, move || {
                    let taken = join
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some(request) = taken {
                        let _ = request.cancel();
                    }
                    Outcome::JoinCancelled
                });
            }
        }
        (
            Sheet::Invite {
                kind,
                choose_role,
                role,
                link: None,
            },
            SheetChoice::Go,
        ) => {
            invite(app, ctx, role.clone());
            app.ui.connect.sheet = Some(Sheet::Invite {
                kind,
                choose_role,
                role,
                link: None,
            });
        }
        (
            Sheet::RemoveMember {
                account_id, name, ..
            },
            SheetChoice::Go,
        ) => {
            let Some((own, group)) = account.and_then(|account| {
                let group = account.group.clone()?;
                Some((account.account_id, group))
            }) else {
                return;
            };
            ask_group(
                app,
                ctx,
                &own,
                &group.id,
                ConnectGroupChange::RemoveMember { account_id, name },
            );
        }
        (Sheet::Seats { kind, quantity }, SheetChoice::Go) => {
            let Some((own, group)) = account.and_then(|account| {
                let group = account.group.clone()?;
                Some((account.account_id, group))
            }) else {
                return;
            };
            app.ui.connect.sheet = Some(Sheet::Seats { kind, quantity });
            ask_group(
                app,
                ctx,
                &own,
                &group.id,
                ConnectGroupChange::SetSeats { quantity },
            );
        }
        (Sheet::JoinGroup { link, .. }, SheetChoice::Go) => {
            let pasted = link.clone();
            app.ui.connect.live.with_account(ctx, move |account| {
                Outcome::JoinedGroup(account.join_group(&pasted).map(|joined| joined.owner_name))
            });
            app.ui.connect.sheet = Some(Sheet::JoinGroup {
                link,
                refused: false,
            });
        }
        (Sheet::Delete, SheetChoice::Go) => {
            let Some(account) = account else {
                return;
            };
            app.ui.connect.live.guarded = Some(Guarded::Delete);
            app.ask_owner(
                OwnerRequest::DeleteConnectAccount {
                    account_id: account.account_id,
                },
                Some(ctx),
            );
        }
        (Sheet::ForgetRemoved, SheetChoice::Go) => {
            // Only the owner's confirmation deletes the key and the account file here.
            let (Some(store), Some(path)) =
                (app.ui.connect.live.store(), app.ui.connect.live.path())
            else {
                app.ui.connect.live.error = Some(message(&ConnectError::KeychainUnavailable));
                return;
            };
            let session = app.ui.connect.live.session();
            app.ui.connect.live.spawn(ctx, move || {
                drop(session.take_any());
                Outcome::Forgot(forget_this_device(store.as_ref(), &path))
            });
        }
        (Sheet::DeviceAdded { .. }, choice) => {
            app.ui.devices.adding = None;
            refresh(app, ctx);
            if choice == SheetChoice::TurnOnSync {
                app.sync_turn_on_for_new_mac(Some(ctx));
            }
        }
        (Sheet::Joined | Sheet::JoinSent { .. }, _) => {
            refresh(app, ctx);
        }
        // Cancel, Done, OK, and Close of every other sheet: it closes.
        _ => {}
    }
}
