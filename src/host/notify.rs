//! Native notifications for the owner (goal items N1 to N4, ADR 0010).
//!
//! Two worker threads:
//!
//! - The watcher wakes when a question starts to wait (the approval queue calls it) and
//!   every [`POLL_INTERVAL`]. It finds new waiting questions and new blocked requests in
//!   the activity log. Each new question gets one notification ([`OwnerEvent`],
//!   ADR 0025 §3e). It asks the notifier for clicks on notifications only when a click
//!   can wait (`ActivationPolls`): each ask starts a notifier process.
//! - The sender posts each notification through the notifier
//!   (`Contents/Helpers/ApassyNotify.app`, see `apassy::native`). A call can block up
//!   to 40 s, so the sender never delays the watcher.
//!
//! The bookkeeping of [`QuestionAlerts`] (ALERT-01) decides when a question notifies:
//! each question of this computer and of the other computers of the account
//! ([`NotificationCenter::set_remote_source`]) once, one reminder about a minute before
//! its end, one "N questions expired" at most every 10 minutes with a count that the
//! sidebar shows until the owner opens Decisions ([`NotificationCenter::missed`]), and
//! "Apassy is locked" when an agent asked while the vault was locked (FLOW-07).
//!
//! A preview has the agent name and the event type only. [`Notification::new`] takes
//! no other text (N2). The notice of a vault that does not sync
//! ([`NotificationCenter::sync_notifier`], docs/operations/sync.md section 7) has the
//! vault name and a reason from a fixed list ([`Notification::sync_stuck`]). The
//! result of each delivery and the channel state are visible in the app. A failed delivery changes nothing in the queue: the run still waits,
//! and the event stays in the inbox (N3). A notification is never an approval (N4):
//! this module cannot make an owner proof.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::broker::SharedVault;
use crate::broker::approvals::ApprovalQueue;
use crate::host::inbox::{EventKey, needs_notification};
use crate::host::question_alerts::{Alert, OpenQuestion, PanelPresence, QuestionAlerts};
use crate::native::{
    HelperErrorCode, MAX_AGENT_NAME_CHARS, NativeError, NativeHelper, Notification,
    NotificationAuthorization, NotificationEvent, NotificationSetting, NotificationStatus,
    NotifyOutcome, SyncStuckReason,
};

/// How often the watcher reads the activity log.
pub const POLL_INTERVAL: Duration = Duration::from_millis(1000);
/// How often the watcher asks the notifier for clicks while an Apassy notification is on
/// screen and Apassy does not become active (`ActivationPolls`).
pub const ACTIVATION_POLL: Duration = Duration::from_secs(5);
/// How long a notification that nothing in Apassy settles counts as on screen: a blocked
/// request, a credential request or a correction, "N questions expired", "Apassy is
/// locked", a vault that does not sync, an update.
const SHOWN_FOR: Duration = Duration::from_secs(5 * 60);
/// How many new activity entries the watcher reads in one pass.
const ACTIVITY_WINDOW: usize = 50;
/// The notification ID of "N questions expired" without a route.
const EXPIRED_ID: &str = "questions-expired";
/// The notification ID of "Apassy is locked" without a route.
const LOCKED_ID: &str = "vault-locked";
/// System Settings > Notifications, at the entry of the notifier bundle ("Apassy").
pub const NOTIFICATION_SETTINGS_URL: &str = "x-apple.systempreferences:com.apple.Notifications-Settings.extension?id=com.wydrox.apassy.notify";

/// Open System Settings > Notifications > Apassy. The URL is fixed text. A thread
/// waits for `open`, so no finished process stays.
pub fn open_notification_settings() -> std::io::Result<()> {
    let mut child = std::process::Command::new("/usr/bin/open")
        .arg(NOTIFICATION_SETTINGS_URL)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// The result of one delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The sender has the notification.
    Sending,
    /// Notification Center lists the notification.
    Delivered,
    /// The owner did not get a notification. The text has no secret value.
    Failed(String),
}

impl Delivery {
    pub fn label(&self) -> String {
        match self {
            Self::Sending => "Notification: sending.".to_owned(),
            Self::Delivered => "Notification: delivered.".to_owned(),
            Self::Failed(text) => {
                format!(
                    "Notification failed: {text} A question still waits in Decisions; other events are in the activity log."
                )
            }
        }
    }
}

/// Something new that waits for the owner in Decisions (ADR 0025 §3e, §5, §6). Each one
/// gets one notification. The preview has the agent name and the kind of event only: no
/// item name, command, project, or value (N2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerEvent {
    /// A question of an agent waits in the approval queue.
    QuestionWaiting,
    /// An agent asks the owner to paste a credential (`credential_request`).
    CredentialRequested,
    /// Apassy proposes a correction of a declaration (`correction`).
    CorrectionProposed,
}

impl OwnerEvent {
    /// The key of the event with the ID of its question, request, or correction.
    pub fn key(self, id: u64) -> EventKey {
        match self {
            Self::QuestionWaiting => EventKey::Run(id),
            Self::CredentialRequested => EventKey::Request(id),
            Self::CorrectionProposed => EventKey::Correction(id),
        }
    }

    /// Agent requests need a decision; suggestions have a nonurgent template.
    pub fn native(self) -> NotificationEvent {
        match self {
            Self::CorrectionProposed => NotificationEvent::Suggestion,
            Self::QuestionWaiting | Self::CredentialRequested => NotificationEvent::ApprovalWaiting,
        }
    }

    /// The name in the preview: the agent, or "Apassy" for a correction, which no agent
    /// asked for.
    pub fn preview_name(self, agent: &str) -> String {
        match self {
            Self::CorrectionProposed => "Apassy".to_owned(),
            Self::QuestionWaiting | Self::CredentialRequested => preview_name(agent),
        }
    }
}

/// What the app knows about the notification channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelState {
    /// No answer from the notifier yet.
    Unknown,
    /// The notifier asked macOS for permission. macOS shows its prompt until the
    /// owner answers, at most 120 s.
    Asking,
    /// The settings of the notifier bundle (display name "Apassy").
    Ready(NotificationStatus),
    /// The notifier did not answer. The text has no secret value.
    Problem(String),
}

impl ChannelState {
    /// True when macOS can show an Apassy notification.
    pub fn can_deliver(&self) -> bool {
        matches!(self, Self::Ready(status) if status.can_deliver())
    }

    /// True when the owner has not decided about notifications, and no prompt is
    /// on the screen now.
    pub fn needs_permission(&self) -> bool {
        matches!(
            self,
            Self::Ready(status) if status.authorization == NotificationAuthorization::NotDetermined
        )
    }

    /// True when only System Settings can turn the notifications on: the owner or
    /// macOS denied them, or alerts and Notification Center are off. macOS shows no
    /// new permission prompt after a denial.
    pub fn needs_settings(&self) -> bool {
        matches!(
            self,
            Self::Ready(status)
                if status.authorization == NotificationAuthorization::Denied
                    || (!status.can_deliver()
                        && status.authorization != NotificationAuthorization::NotDetermined)
        )
    }

    /// Text for the owner.
    pub fn summary(&self) -> String {
        match self {
            Self::Unknown => "Apassy is checking the notification settings.".to_owned(),
            Self::Asking => {
                "macOS asks you now: select \"Allow\" in the Apassy notification at the top right of the screen. Until then, questions wait in Decisions without a notification.".to_owned()
            }
            Self::Problem(text) => {
                format!("Notifications do not work: {text} Questions still wait in Decisions.")
            }
            Self::Ready(status) => match status.authorization {
                NotificationAuthorization::NotDetermined => {
                    "You did not allow notifications yet. Select \"Allow notifications\". Until then, questions wait in Decisions without a notification.".to_owned()
                }
                NotificationAuthorization::Denied => {
                    "Notifications are not allowed for Apassy. macOS does not ask again: allow them in System Settings > Notifications > Apassy. Questions still wait in Decisions.".to_owned()
                }
                NotificationAuthorization::Authorized | NotificationAuthorization::Provisional
                    if status.can_deliver() =>
                {
                    let banners = if status.alert == NotificationSetting::Enabled {
                        "Banners are on."
                    } else {
                        "Banners are off. Notifications go to Notification Center only."
                    };
                    format!("Notifications are allowed. {banners}")
                }
                NotificationAuthorization::Authorized | NotificationAuthorization::Provisional => {
                    "Notifications are allowed, but alerts and Notification Center are off for Apassy. Turn them on in System Settings > Notifications > Apassy. Questions still wait in Decisions.".to_owned()
                }
                NotificationAuthorization::Unknown => {
                    "macOS gave an unknown notification permission. Questions still wait in Decisions.".to_owned()
                }
            },
        }
    }
}

/// A snapshot for the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CenterView {
    pub channel: ChannelState,
    pub deliveries: BTreeMap<EventKey, Delivery>,
}

impl CenterView {
    fn queue_delivery(&mut self, key: EventKey, event: NotificationEvent) {
        // A reminder may wait or be held while the original banner is still shown.
        if matches!(key, EventKey::Run(_))
            && event == NotificationEvent::ApprovalReminder
            && self.deliveries.get(&key) == Some(&Delivery::Delivered)
        {
            return;
        }
        self.deliveries.insert(key, Delivery::Sending);
    }

    fn hold_delivery(&mut self, key: EventKey) {
        if self.deliveries.get(&key) == Some(&Delivery::Sending) {
            self.deliveries.remove(&key);
        }
    }
}

/// A click is a navigation hint, never an owner decision. Exact events have been
/// checked against the current unlocked vault and the current waiting items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationDestination {
    Update(String),
    Event {
        key: EventKey,
        vault_path: PathBuf,
        session_epoch: [u8; 32],
    },
    /// Unknown, settled, or another vault: show the list, select nothing.
    Requests,
    /// "N questions expired": Decisions, with nothing chosen.
    Missed,
    /// "Apassy is locked": the app comes to the front at its lock screen; nothing else.
    Unlock,
}

#[derive(Default)]
struct RoutingState {
    routes: BTreeMap<String, NotificationDestination>,
    order: VecDeque<String>,
    active: BTreeMap<EventKey, (PathBuf, String)>,
    activations: VecDeque<String>,
    removals: BTreeSet<String>,
}

impl RoutingState {
    fn register(
        &mut self,
        path: PathBuf,
        key: EventKey,
        session_epoch: [u8; 32],
    ) -> Option<String> {
        let destination = NotificationDestination::Event {
            key,
            vault_path: path.clone(),
            session_epoch,
        };
        if let Some((_, token)) = self.active.get(&key)
            && self.routes.get(token) == Some(&destination)
        {
            return Some(token.clone());
        }
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).ok()?;
        let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        self.routes.insert(token.clone(), destination);
        self.order.push_back(token.clone());
        self.active.insert(key, (path, token.clone()));
        while self.order.len() > 512 {
            if let Some(old) = self.order.pop_front() {
                self.routes.remove(&old);
                self.active.retain(|_, (_, token)| *token != old);
            }
        }
        Some(token)
    }

    fn settled(&mut self, path: &std::path::Path, live: &BTreeSet<EventKey>) -> Vec<String> {
        let removed: Vec<_> = self
            .active
            .iter()
            .filter_map(|(key, (event_path, _))| {
                // Activity is history, not a waiting question. A vault switch removes
                // its old waiting alerts, but must never settle events in the new vault.
                (!matches!(key, EventKey::Activity(_))
                    && (event_path.as_path() != path || !live.contains(key)))
                .then_some(*key)
            })
            .collect();
        for key in &removed {
            if let Some((_, token)) = self.active.remove(key) {
                self.removals.insert(token);
            }
        }
        self.removals.iter().take(512).cloned().collect()
    }
}

enum Job {
    UpdateReady {
        version: String,
        route: String,
    },
    Notify {
        key: EventKey,
        agent: String,
        event: NotificationEvent,
        route: Option<String>,
        waiting_key: Option<String>,
    },
    /// A vault that does not sync. It is not an inbox event: no delivery is kept.
    SyncStuck {
        id: String,
        vault: String,
        reason: SyncStuckReason,
    },
    /// "N questions expired". It is not an inbox event: no delivery is kept.
    Expired(u32),
    /// "Apassy is locked": an agent asked while the vault was locked.
    Locked,
    Remove(Vec<String>),
    PollActivations,
    Reconcile,
    Status,
    Authorize,
}

struct Shared {
    approval_changed: AtomicBool,
    view: Mutex<CenterView>,
    stop: AtomicBool,
    /// Set by the approval queue. The watcher resets it.
    wake: Mutex<bool>,
    woken: Condvar,
    on_change: Box<dyn Fn() + Send + Sync>,
    routing: Mutex<RoutingState>,
    vault: SharedVault,
    approvals: Weak<ApprovalQueue>,
    run_epoch: String,
    /// Also called when a run starts to wait: the questions waiter posts it through the
    /// relay ([`NotificationCenter::set_question_hook`]).
    question_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// When questions notify, remind, and count as missed (ALERT-01).
    alerts: Mutex<QuestionAlerts>,
    /// The questions of the other computers ([`NotificationCenter::set_remote_source`]).
    remote_source: Mutex<Option<RemoteSource>>,
    /// How long a question of this computer waits, in seconds: the approval timeout of
    /// the broker ([`NotificationCenter::set_question_wait`]).
    question_wait: AtomicU64,
    /// The routes of "N questions expired" and "Apassy is locked". Each is one route for
    /// the life of the center, so a new notification replaces the last one.
    expired_route: Option<String>,
    locked_route: Option<String>,
    /// When the watcher asks the notifier for clicks.
    activation: Mutex<ActivationPolls>,
}

/// When the watcher asks the notifier for clicks on Apassy notifications. A click starts
/// the notifier through LaunchServices: it keeps the route of the notification and opens
/// Apassy, which then asks for the route (`native/ApassyNotify/Routing.swift`). Each ask
/// starts a notifier process, which checks the code signature of Apassy, so the watcher
/// asks only when a click can wait:
///
/// - once at start (a click can start Apassy), and when Apassy becomes active or gets a
///   reopen ([`NotificationCenter::app_activated`]): the notifier opens Apassy after a
///   click;
/// - at most every [`ACTIVATION_POLL`] while a notification is on screen: one that macOS
///   listed for a question that still waits, or for [`SHOWN_FOR`] one that nothing in
///   Apassy settles. A click while Apassy is already in front changes no focus;
/// - never when no notification is on screen.
#[derive(Debug)]
struct ActivationPolls {
    /// Apassy became active or got a reopen since the last ask.
    activated: bool,
    last: Option<Instant>,
    /// Until when a notification that nothing settles counts as on screen.
    shown_until: Option<Instant>,
}

impl Default for ActivationPolls {
    fn default() -> Self {
        Self {
            activated: true,
            last: None,
            shown_until: None,
        }
    }
}

impl ActivationPolls {
    fn activated(&mut self) {
        self.activated = true;
    }

    /// macOS listed a notification that nothing in Apassy settles.
    fn posted(&mut self, now: Instant) {
        let until = now + SHOWN_FOR;
        self.shown_until = Some(self.shown_until.map_or(until, |shown| shown.max(until)));
    }

    /// Ask now? `question_shown`: macOS listed the notification of a question that still
    /// waits.
    fn due(&mut self, now: Instant, question_shown: bool) -> bool {
        let shown = question_shown || self.shown_until.is_some_and(|until| now < until);
        let due = self.activated
            || (shown
                && self
                    .last
                    .is_none_or(|last| now.saturating_duration_since(last) >= ACTIVATION_POLL));
        if due {
            self.activated = false;
            self.last = Some(now);
        }
        due
    }
}

/// Lists the open questions of the other computers of the account, or `None` when this
/// computer cannot list them now (the vault is locked, or the questions are off).
type RemoteSource = Box<dyn Fn() -> Option<Vec<OpenQuestion>> + Send + Sync>;

impl Shared {
    fn update(&self, change: impl FnOnce(&mut CenterView)) {
        change(&mut self.view.lock().unwrap_or_else(PoisonError::into_inner));
        (self.on_change)();
    }

    fn wake(&self) {
        *self.wake.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.woken.notify_all();
    }

    /// The open questions of the other computers, or `None` without a source or a list.
    /// Never call it with the vault mutex held: the source takes the lock of the
    /// questions waiter.
    fn remote_questions(&self) -> Option<Vec<OpenQuestion>> {
        self.remote_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|source| source())
    }

    fn alerts(&self) -> std::sync::MutexGuard<'_, QuestionAlerts> {
        self.alerts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn activation(&self) -> std::sync::MutexGuard<'_, ActivationPolls> {
        self.activation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// macOS listed the notification of a question of `questions`, which still wait.
    fn question_shown(&self, questions: impl IntoIterator<Item = EventKey>) -> bool {
        let view = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        questions
            .into_iter()
            .any(|key| view.deliveries.get(&key) == Some(&Delivery::Delivered))
    }

    /// Wait for a wake-up or the poll interval. Returns false after `stop`.
    fn sleep(&self, interval: Duration) -> bool {
        let guard = self.wake.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut guard, _) = self
            .woken
            .wait_timeout_while(guard, interval, |woken| {
                !*woken && !self.stop.load(Ordering::SeqCst)
            })
            .unwrap_or_else(PoisonError::into_inner);
        *guard = false;
        !self.stop.load(Ordering::SeqCst)
    }
}

/// The notification service of the desktop app.
pub struct NotificationCenter {
    shared: Arc<Shared>,
    /// Shared with [`Self::sync_notifier`]: a stop closes the channel for both.
    jobs: Arc<Mutex<Option<Sender<Job>>>>,
    watcher: Option<JoinHandle<()>>,
    approvals: Arc<ApprovalQueue>,
}

impl std::fmt::Debug for NotificationCenter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationCenter").finish_non_exhaustive()
    }
}

impl NotificationCenter {
    /// Start the watcher and the sender. The center replaces the notifier of
    /// `approvals`: it wakes the watcher and then calls `on_change`. `on_change` also
    /// runs after each delivery, so the app can repaint.
    pub fn start(
        approvals: Arc<ApprovalQueue>,
        vault: SharedVault,
        helper: NativeHelper,
        on_change: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let mut routing = RoutingState::default();
        let mut fixed_route = |destination: NotificationDestination| {
            let route = random_token()?;
            routing.routes.insert(route.clone(), destination);
            Some(route)
        };
        let expired_route = fixed_route(NotificationDestination::Missed);
        let locked_route = fixed_route(NotificationDestination::Unlock);
        let shared = Arc::new(Shared {
            approval_changed: AtomicBool::new(false),
            view: Mutex::new(CenterView {
                channel: ChannelState::Unknown,
                deliveries: BTreeMap::new(),
            }),
            stop: AtomicBool::new(false),
            wake: Mutex::new(false),
            woken: Condvar::new(),
            on_change: Box::new(on_change),
            question_hook: Mutex::new(None),
            alerts: Mutex::new(QuestionAlerts::default()),
            remote_source: Mutex::new(None),
            question_wait: AtomicU64::new(crate::broker::server::QUESTION_WAIT.as_secs()),
            expired_route,
            locked_route,
            activation: Mutex::new(ActivationPolls::default()),
            routing: Mutex::new(routing),
            vault: Arc::clone(&vault),
            approvals: Arc::downgrade(&approvals),
            // Run IDs belong to this process; persistent request/correction IDs do not.
            run_epoch: {
                let mut random = [0u8; 32];
                if getrandom::fill(&mut random).is_ok() {
                    crate::companion::crypto::hex(&random)
                } else {
                    format!("{}-{:?}", std::process::id(), std::time::SystemTime::now())
                }
            },
        });
        {
            let shared = Arc::clone(&shared);
            approvals.set_notifier(move || {
                shared.approval_changed.store(true, Ordering::SeqCst);
                shared.wake();
                if let Some(hook) = shared
                    .question_hook
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                {
                    hook();
                }
            });
        }
        let (sender, receiver) = mpsc::channel();
        let _ = sender.send(Job::Status);
        // The sender is not joined at stop: a helper call can take 40 s. It ends after
        // its current call, because the channel closes.
        {
            let worker = Arc::clone(&shared);
            let started = std::thread::Builder::new()
                .name("apassy-notify-send".to_owned())
                .spawn(move || send_loop(&worker, &helper, &receiver));
            if let Err(err) = started {
                shared.update(|view| {
                    view.channel = ChannelState::Problem(format!(
                        "the notification thread did not start: {err}."
                    ));
                });
            }
        }
        let watcher = {
            let shared = Arc::clone(&shared);
            let jobs = sender.clone();
            let approvals = Arc::clone(&approvals);
            std::thread::Builder::new()
                .name("apassy-notify-watch".to_owned())
                .spawn(move || watch_loop(&shared, &approvals, &vault, &jobs))
                .ok()
        };
        Self {
            shared,
            jobs: Arc::new(Mutex::new(Some(sender))),
            watcher,
            approvals,
        }
    }

    /// A function that posts the notification of a vault that does not sync: the list
    /// ID of the vault, its name, and the reason (docs/operations/sync.md, section 7).
    /// The sync worker calls it from its thread. The same vault again replaces its
    /// notification. After [`Self::stop`] it posts nothing.
    pub fn sync_notifier(&self) -> impl Fn(&str, &str, SyncStuckReason) + Send + Sync + 'static {
        let jobs = Arc::clone(&self.jobs);
        move |id: &str, vault: &str, reason: SyncStuckReason| {
            if let Some(jobs) = jobs.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                let _ = jobs.send(Job::SyncStuck {
                    id: sync_notification_id(id),
                    vault: preview_name(vault),
                    reason,
                });
            }
        }
    }

    pub(crate) fn update_ready(&self, version: &str) {
        let mut random = [0u8; 32];
        if getrandom::fill(&mut random).is_err() {
            return;
        }
        let route: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        self.shared
            .routing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .routes
            .insert(
                route.clone(),
                NotificationDestination::Update(version.to_owned()),
            );
        if let Some(jobs) = self
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = jobs.send(Job::UpdateReady {
                version: version.to_owned(),
                route,
            });
        }
    }

    /// Run `hook` too when a run starts to wait: the questions waiter
    /// (`crate::questions::QuestionsWorker::waker`) then posts it through the relay at once.
    pub fn set_question_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .shared
            .question_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(hook));
    }

    /// List the questions of the other computers of the account with `source` (the
    /// questions waiter, `crate::questions::QuestionsWorker::remote_source`). Each one then
    /// notifies, reminds, and counts as missed as a question of this computer does. A
    /// click on its notification opens it in Decisions.
    pub fn set_remote_source(
        &self,
        source: impl Fn() -> Option<Vec<OpenQuestion>> + Send + Sync + 'static,
    ) {
        *self
            .shared
            .remote_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(source));
        self.shared.wake();
    }

    /// How long a question of this computer waits: the approval timeout of the broker.
    /// The reminder comes about a minute before its end.
    pub fn set_question_wait(&self, wait: Duration) {
        self.shared
            .question_wait
            .store(wait.as_secs(), Ordering::SeqCst);
    }

    /// Apply a panel or screen event and recheck the waiting questions.
    pub fn set_panel_presence(&self, event: PanelPresence) {
        self.shared.alerts().set_panel_presence(unix_now(), event);
        self.shared.wake();
    }

    /// Apassy became active or got a reopen: a click on a notification opens it. The
    /// watcher asks the notifier for the click now.
    pub fn app_activated(&self) {
        self.shared.activation().activated();
        self.shared.wake();
    }

    /// The questions that ended with no answer since the owner last looked at Decisions:
    /// the sidebar shows the count.
    pub fn missed(&self) -> u32 {
        self.shared.alerts().missed()
    }

    /// The owner looks at Decisions now: the missed questions are seen, and a shown "N
    /// questions expired" goes.
    pub fn decisions_seen(&self) {
        if self.shared.alerts().looked(unix_now()) {
            self.send(Job::Remove(vec![fixed_id(
                self.shared.expired_route.as_ref(),
                EXPIRED_ID,
            )]));
        }
    }

    /// A copy of the channel state and the deliveries.
    pub fn view(&self) -> CenterView {
        self.shared
            .view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The delivery of one event, if the center sent a notification for it.
    pub fn delivery(&self, key: EventKey) -> Option<Delivery> {
        self.view().deliveries.get(&key).cloned()
    }

    /// Consume one click, re-reading live state before exposing an exact event.
    /// UI must clear its previous selection for Requests, and must not substitute
    /// the newest waiting item. No method here can approve or unlock a vault.
    pub fn take_activation(&self) -> Option<NotificationDestination> {
        self.take_activation_for(false)
    }

    fn take_activation_for(&self, native: bool) -> Option<NotificationDestination> {
        let route = {
            let mut routing = self
                .shared
                .routing
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let token = routing.activations.pop_front()?;
            routing.routes.get(&token).cloned()
        };
        Some(
            route.map_or(NotificationDestination::Requests, |destination| {
                self.revalidate_destination_for(&destination, native)
            }),
        )
    }

    /// Revalidate immediately before the UI consumes a queued navigation hint.
    /// Paths and vault-local numeric IDs alone are insufficient: the session epoch
    /// also changes when the same vault is locked and unlocked between UI frames.
    pub fn revalidate_destination(
        &self,
        destination: &NotificationDestination,
    ) -> NotificationDestination {
        self.revalidate_destination_for(destination, false)
    }

    fn revalidate_destination_for(
        &self,
        destination: &NotificationDestination,
        native: bool,
    ) -> NotificationDestination {
        if matches!(
            destination,
            NotificationDestination::Update(_)
                | NotificationDestination::Missed
                | NotificationDestination::Unlock
        ) {
            return destination.clone();
        }
        // Before the vault mutex: the source takes the lock of the questions waiter.
        let remote = matches!(
            destination,
            NotificationDestination::Event {
                key: EventKey::Remote(_),
                ..
            }
        )
        .then(|| self.shared.remote_questions())
        .flatten();
        let NotificationDestination::Event {
            key,
            vault_path,
            session_epoch,
        } = destination
        else {
            return NotificationDestination::Requests;
        };
        let vault = self
            .shared
            .vault
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if native
            && vault
                .as_ref()
                .is_some_and(|open| open.path() == vault_path && open.is_locked())
        {
            return NotificationDestination::Unlock;
        }
        let live = vault.as_ref().filter(|open| {
            !open.is_locked() && open.path() == vault_path && open.epoch() == *session_epoch
        });
        let valid = live.is_some_and(|open| match *key {
            EventKey::Run(id) => self.approvals.pending().iter().any(|run| run.id == id),
            EventKey::Request(id) => open
                .credential_requests(true)
                .is_ok_and(|items| items.iter().any(|item| item.id == id)),
            EventKey::Correction(id) => open
                .corrections(true)
                .is_ok_and(|items| items.iter().any(|item| item.id == id)),
            EventKey::Activity(id) => open
                .recent_activity(ACTIVITY_WINDOW)
                .is_ok_and(|items| items.iter().any(|item| item.id == id)),
            EventKey::Remote(_) => remote
                .as_ref()
                .is_some_and(|questions| questions.iter().any(|question| question.key == *key)),
        });
        if valid {
            destination.clone()
        } else {
            NotificationDestination::Requests
        }
    }

    /// Forget the deliveries of activity entries. Another vault has other entries with
    /// the same IDs (ADR 0013). Waiting runs keep theirs.
    pub fn forget_activity(&self) {
        self.shared.update(|view| {
            view.deliveries
                .retain(|key, _| !matches!(key, EventKey::Activity(_)));
        });
    }

    /// Read the notification settings again. It never shows a prompt.
    pub fn refresh_status(&self) {
        self.send(Job::Status);
    }

    /// Show a channel problem, for example when System Settings does not open. The
    /// text must not contain a secret value.
    pub fn report_problem(&self, text: String) {
        self.shared
            .update(|view| view.channel = ChannelState::Problem(text));
    }

    /// Post one notification for `event` with the ID of its question, request, or
    /// correction. The same key again replaces the notification. The text has no secret
    /// value ([`OwnerEvent::preview_name`]).
    pub fn announce(&self, event: OwnerEvent, id: u64, agent: &str) {
        let jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(jobs) = jobs.as_ref() {
            let path = self
                .shared
                .vault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .filter(|open| !open.is_locked())
                .map(|open| open.path().to_path_buf());
            queue_event(&self.shared, jobs, event, id, agent, path.as_ref());
        }
    }

    /// Show the macOS permission prompt when the owner has not decided. The channel
    /// shows [`ChannelState::Asking`] until the notifier answers.
    pub fn request_permission(&self) {
        self.shared
            .update(|view| view.channel = ChannelState::Asking);
        self.send(Job::Authorize);
    }

    fn send(&self, job: Job) {
        if let Some(jobs) = self
            .jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = jobs.send(job);
        }
    }

    /// Stop both threads. A notification that the sender posts now can still finish.
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.wake();
        self.jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.join();
        }
    }
}

impl Drop for NotificationCenter {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Unix seconds now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// A random route: 64 lowercase hex characters, or `None` without entropy.
fn random_token() -> Option<String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).ok()?;
    Some(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The macOS identifier of a notification with a fixed route: the notifier uses the
/// route when there is one, else the ID.
fn fixed_id(route: Option<&String>, id: &str) -> String {
    route.cloned().unwrap_or_else(|| id.to_owned())
}

/// The notification ID of the vault with the list ID `id`: `sync-<id>`, or `sync` for an
/// ID that does not fit the notifier.
fn sync_notification_id(id: &str) -> String {
    let id = format!("sync-{id}");
    let valid = id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid { id } else { "sync".to_owned() }
}

/// The agent name for a preview: printable characters, at most 40 characters.
fn preview_name(agent: &str) -> String {
    let name: String = agent
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_AGENT_NAME_CHARS)
        .collect();
    if name.trim().is_empty() {
        "unknown".to_owned()
    } else {
        name
    }
}

/// The IDs of `ids` above `last`, oldest first, and the new mark. Without a mark yet
/// (`None`: the first look at this vault) nothing is new: the mark becomes the highest
/// ID.
fn fresh_ids(last: Option<u64>, ids: &[u64]) -> (Vec<u64>, u64) {
    let highest = ids.iter().copied().max().unwrap_or(0);
    match last {
        None => (Vec::new(), highest),
        Some(last) => {
            let mut fresh: Vec<u64> = ids.iter().copied().filter(|id| *id > last).collect();
            fresh.sort_unstable();
            (fresh, last.max(highest))
        }
    }
}

/// What waits for the owner in the vault besides the questions: the open credential
/// requests with the agent name, and the open corrections.
struct OwnerItems {
    requests: Vec<(u64, String)>,
    corrections: Vec<u64>,
}

/// The newest credential request and correction that the watcher saw in one vault file.
struct OwnerMarks {
    path: PathBuf,
    request: u64,
    correction: u64,
}

/// Announce the credential requests and the corrections that are newer than `marks`
/// (ADR 0025 §5, §6), and return the marks for the next pass. The first look at a vault
/// file announces nothing: what waited before is in Decisions already.
fn announce_owner_items(
    shared: &Shared,
    jobs: &Sender<Job>,
    marks: Option<OwnerMarks>,
    path: PathBuf,
    items: &OwnerItems,
) -> OwnerMarks {
    let marks = marks.filter(|marks| marks.path == path);
    let request_ids: Vec<u64> = items.requests.iter().map(|(id, _)| *id).collect();
    let (requests, request) = fresh_ids(marks.as_ref().map(|m| m.request), &request_ids);
    let (corrections, correction) =
        fresh_ids(marks.as_ref().map(|m| m.correction), &items.corrections);
    for id in requests {
        let agent = items
            .requests
            .iter()
            .find(|(request, _)| *request == id)
            .map_or("", |(_, agent)| agent.as_str());
        queue_event(
            shared,
            jobs,
            OwnerEvent::CredentialRequested,
            id,
            agent,
            Some(&path),
        );
    }
    for id in corrections {
        queue_event(
            shared,
            jobs,
            OwnerEvent::CorrectionProposed,
            id,
            "",
            Some(&path),
        );
    }
    OwnerMarks {
        path,
        request,
        correction,
    }
}

fn watch_loop(shared: &Shared, approvals: &ApprovalQueue, vault: &SharedVault, jobs: &Sender<Job>) {
    // `None` until the watcher sees an unlocked vault. Then that vault file and its
    // newest entry ID: older entries are history and cause no notification. Each vault
    // file has its own entry IDs, so another file starts again (ADR 0013).
    let mut last_entry: Option<(PathBuf, u64)> = None;
    // The same for the credential requests and the corrections.
    let mut owner_marks: Option<OwnerMarks> = None;
    loop {
        // The broker can signal under a lock. Call the shell from this thread.
        if shared.approval_changed.swap(false, Ordering::SeqCst) {
            (shared.on_change)();
        }
        let now = unix_now();
        let pending = approvals.pending_with_age();
        // Before the vault state: an arrival after this read counts in the next pass, never
        // as history of an open vault.
        let locked_total = approvals.locked_requests_total();
        // Before the vault mutex: the source takes the lock of the questions waiter.
        let remote = shared.remote_questions();
        let remote_keys = remote_keys(shared, remote.as_deref(), now);
        let (rows, owner_items, unlocked) = {
            let guard = vault.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.as_ref() {
                Some(open) if !open.is_locked() => {
                    let path = open.path().to_path_buf();
                    let owner_items = match (open.credential_requests(true), open.corrections(true))
                    {
                        (Ok(requests), Ok(corrections)) => Some((
                            path.clone(),
                            OwnerItems {
                                requests: requests
                                    .into_iter()
                                    .map(|request| (request.id, request.agent_name))
                                    .collect(),
                                corrections: corrections
                                    .into_iter()
                                    .map(|correction| correction.id)
                                    .collect(),
                            },
                        )),
                        _ => None,
                    };
                    (
                        open.recent_activity(ACTIVITY_WINDOW)
                            .ok()
                            .map(|rows| (path, rows)),
                        owner_items,
                        true,
                    )
                }
                _ => (None, None, false),
            }
        };
        // Reconcile only from a successful unlocked refresh. Locking or an I/O
        // failure is not evidence that a waiting request has settled.
        if let Some((path, items)) = owner_items.as_ref() {
            let live: BTreeSet<_> = pending
                .iter()
                .map(|(run, _)| EventKey::Run(run.id))
                .chain(remote_keys.iter().copied())
                .chain(items.requests.iter().map(|(id, _)| EventKey::Request(*id)))
                .chain(items.corrections.iter().map(|id| EventKey::Correction(*id)))
                .collect();
            let removed = shared
                .routing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .settled(path, &live);
            if !removed.is_empty() {
                let _ = jobs.send(Job::Remove(removed));
            }
            let _ = jobs.send(Job::Reconcile);
        }
        let path = owner_items.as_ref().map(|(path, _)| path);
        announce_questions(
            shared,
            approvals,
            jobs,
            now,
            &pending,
            remote.as_deref(),
            path,
            if unlocked {
                Locking::Open(locked_total)
            } else {
                Locking::Locked(locked_total)
            },
        );

        let question_shown = shared.question_shown(
            pending
                .iter()
                .map(|(run, _)| EventKey::Run(run.id))
                .chain(remote_keys.iter().copied()),
        );
        if shared.activation().due(Instant::now(), question_shown) {
            let _ = jobs.send(Job::PollActivations);
        }
        owner_marks = owner_items.map(|(path, items)| {
            announce_owner_items(shared, jobs, owner_marks.take(), path, &items)
        });
        match rows {
            None => last_entry = None,
            Some((path, rows)) => {
                let newest = rows.first().map_or(0, |row| row.id);
                let last = last_entry
                    .take()
                    .filter(|(last_path, _)| *last_path == path)
                    .map(|(_, last)| last);
                if let Some(last) = last {
                    for row in rows.iter().rev().filter(|row| row.id > last) {
                        if needs_notification(row.decision, &row.reason) {
                            queue_notification(
                                shared,
                                jobs,
                                EventKey::Activity(row.id),
                                &row.agent_name,
                                NotificationEvent::RequestBlocked,
                                Some(&path),
                            );
                        }
                    }
                }
                last_entry = Some((path, last.map_or(newest, |last| last.max(newest))));
            }
        }
        if !shared.sleep(POLL_INTERVAL) {
            return;
        }
    }
}

/// The questions of the other computers whose notifications stay: those of the list, or
/// without a list (an unlock before the first list, a relay error) those of the last list
/// that have not ended. No list is not evidence that a question ended.
fn remote_keys(shared: &Shared, remote: Option<&[OpenQuestion]>, now: u64) -> Vec<EventKey> {
    match remote {
        Some(questions) => questions.iter().map(|question| question.key).collect(),
        None => shared.alerts().remote_open(now),
    }
}

/// The vault in one pass of the watcher, with the total of requests that found it locked
/// ([`ApprovalQueue::locked_requests_total`]), read before the vault.
enum Locking {
    Open(u64),
    Locked(u64),
}

/// The questions of one pass of the watcher (ALERT-01): each new question of this
/// computer and of the other computers gets "Approval waiting", a question near its end
/// gets its reminder, the questions that ended with no answer get "N questions expired"
/// when it is due, and a request that found the vault locked gets "Apassy is locked"
/// (FLOW-07). Each text has the agent name or a count only (N2).
#[allow(clippy::too_many_arguments)]
fn announce_questions(
    shared: &Shared,
    approvals: &ApprovalQueue,
    jobs: &Sender<Job>,
    now: u64,
    pending: &[(crate::broker::approvals::PendingRun, Duration)],
    remote: Option<&[OpenQuestion]>,
    path: Option<&PathBuf>,
    locking: Locking,
) {
    let wait = Duration::from_secs(shared.question_wait.load(Ordering::SeqCst));
    let local: Vec<OpenQuestion> = pending
        .iter()
        .map(|(run, age)| OpenQuestion {
            key: EventKey::Run(run.id),
            agent: run.agent.clone(),
            ends_at: now.saturating_add(wait.saturating_sub(*age).as_secs()),
            answered_here: false,
        })
        .collect();
    let (alerts, locked, clear_locked) = {
        let mut book = shared.alerts();
        let mut alerts = book.local(now, &local);
        alerts.extend(book.remote(now, remote));
        book.timed_out(now, approvals.timed_out_total());
        alerts.extend(book.summary(now));
        match locking {
            Locking::Open(total) => {
                book.locked_history(total);
                (alerts, false, book.unlocked())
            }
            Locking::Locked(total) => (alerts, book.locked(now, total), false),
        }
    };
    for alert in alerts {
        match alert {
            Alert::Waiting {
                key: EventKey::Run(id),
                agent,
            } => queue_event(shared, jobs, OwnerEvent::QuestionWaiting, id, &agent, path),
            Alert::Waiting { key, agent } => queue_notification(
                shared,
                jobs,
                key,
                &OwnerEvent::QuestionWaiting.preview_name(&agent),
                NotificationEvent::ApprovalWaiting,
                path,
            ),
            Alert::Reminder { key, agent } => queue_notification(
                shared,
                jobs,
                key,
                &OwnerEvent::QuestionWaiting.preview_name(&agent),
                NotificationEvent::ApprovalReminder,
                path,
            ),
            Alert::Expired { count } => {
                let _ = jobs.send(Job::Expired(count));
            }
        }
    }
    if locked {
        let _ = jobs.send(Job::Locked);
    }
    if clear_locked {
        let _ = jobs.send(Job::Remove(vec![fixed_id(
            shared.locked_route.as_ref(),
            LOCKED_ID,
        )]));
    }
}

fn queue_event(
    shared: &Shared,
    jobs: &Sender<Job>,
    event: OwnerEvent,
    id: u64,
    agent: &str,
    path: Option<&PathBuf>,
) {
    queue_notification(
        shared,
        jobs,
        event.key(id),
        &event.preview_name(agent),
        event.native(),
        path,
    );
}

fn queue_notification(
    shared: &Shared,
    jobs: &Sender<Job>,
    key: EventKey,
    agent: &str,
    event: NotificationEvent,
    path: Option<&PathBuf>,
) {
    shared.update(|view| view.queue_delivery(key, event));
    let route = {
        let vault = shared.vault.lock().unwrap_or_else(PoisonError::into_inner);
        vault
            .as_ref()
            .filter(|open| !open.is_locked() && path.is_some_and(|path| open.path() == path))
            .and_then(|open| {
                shared
                    .routing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .register(open.path().to_path_buf(), key, open.epoch())
            })
    };
    let waiting_key = path
        .filter(|_| !matches!(key, EventKey::Activity(_)))
        .map(|path| waiting_key(path, key, &shared.run_epoch));
    let _ = jobs.send(Job::Notify {
        key,
        agent: preview_name(agent),
        event,
        route,
        waiting_key,
    });
}

fn waiting_key(path: &std::path::Path, key: EventKey, run_epoch: &str) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut input = path.as_os_str().as_bytes().to_vec();
    input.push(0);
    input.extend_from_slice(key.notification_id().as_bytes());
    if matches!(key, EventKey::Run(_)) {
        input.extend_from_slice(run_epoch.as_bytes());
    }
    crate::companion::crypto::sha256_hex(&input)
}

fn current_waiting_keys(shared: &Shared) -> Option<Vec<String>> {
    // Before the vault mutex: the source takes the lock of the questions waiter.
    let remote = shared.remote_questions();
    let remote = remote_keys(shared, remote.as_deref(), unix_now());
    let guard = shared.vault.lock().unwrap_or_else(PoisonError::into_inner);
    let open = guard.as_ref().filter(|open| !open.is_locked())?;
    let requests = open.credential_requests(true).ok()?;
    let corrections = open.corrections(true).ok()?;
    let approvals = shared.approvals.upgrade()?;
    let mut keys: Vec<_> = approvals
        .pending()
        .iter()
        .map(|run| EventKey::Run(run.id))
        .chain(remote)
        .chain(requests.iter().map(|item| EventKey::Request(item.id)))
        .chain(corrections.iter().map(|item| EventKey::Correction(item.id)))
        .map(|key| waiting_key(open.path(), key, &shared.run_epoch))
        .collect();
    keys.sort();
    (keys.len() <= 512).then_some(keys)
}

fn send_loop(shared: &Shared, helper: &NativeHelper, jobs: &Receiver<Job>) {
    let mut reconciled = None;
    while let Ok(job) = jobs.recv() {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        match job {
            Job::Notify {
                key,
                agent,
                event,
                route,
                waiting_key,
            } => {
                if matches!(key, EventKey::Run(_))
                    && shared.alerts().hold_local_delivery(
                        unix_now(),
                        key,
                        event == NotificationEvent::ApprovalReminder,
                    )
                {
                    shared.update(|view| view.hold_delivery(key));
                    continue;
                }
                // A delayed send can race settlement after a previous reconciliation.
                // Force a new delivered-alert read on the next successful refresh.
                if waiting_key.is_some() {
                    reconciled = None;
                }
                let result = Notification::new(&key.notification_id(), &agent, event).and_then(
                    |notification| {
                        helper.notify_routed(
                            &notification,
                            route.as_deref(),
                            waiting_key.as_deref(),
                        )
                    },
                );
                let denied = matches!(&result, Err(err) if err.code() == Some(HelperErrorCode::NotificationsDenied));
                // A question's notification counts as on screen while the question waits.
                if !matches!(key, EventKey::Run(_) | EventKey::Remote(_)) {
                    posted(shared, &result);
                }
                let (delivery, mut channel) = delivery_of(result);
                if denied {
                    // Show the real permission state: "not decided" keeps the "Allow
                    // notifications" button, "denied" shows the settings button.
                    if let Ok(status) = helper.notify_status() {
                        channel = Some(ChannelState::Ready(status));
                    }
                }
                shared.update(|view| {
                    view.deliveries.insert(key, delivery);
                    if let Some(channel) = channel {
                        view.channel = channel;
                    }
                });
            }
            Job::UpdateReady { version, route } => {
                let result =
                    Notification::new("update-ready", &version, NotificationEvent::UpdateReady)
                        .and_then(|notification| {
                            helper.notify_routed(&notification, Some(&route), None)
                        });
                posted(shared, &result);
            }
            Job::SyncStuck { id, vault, reason } => {
                let result = Notification::sync_stuck(&id, &vault, reason)
                    .and_then(|notification| helper.notify(&notification));
                // No delivery to keep: the status line of the vault in Settings shows the
                // sync problem itself.
                post_result(shared, helper, result);
            }
            Job::Expired(count) => {
                // The sidebar and Decisions show the missed questions themselves.
                let result =
                    Notification::questions_expired(EXPIRED_ID, count).and_then(|notification| {
                        helper.notify_routed(&notification, shared.expired_route.as_deref(), None)
                    });
                post_result(shared, helper, result);
            }
            Job::Locked => {
                let result = Notification::new(LOCKED_ID, "Apassy", NotificationEvent::VaultLocked)
                    .and_then(|notification| {
                        helper.notify_routed(&notification, shared.locked_route.as_deref(), None)
                    });
                post_result(shared, helper, result);
            }
            Job::Remove(ids) => {
                if let Err(error) = helper.notify_remove(&ids) {
                    shared.update(|view| {
                        view.channel = ChannelState::Problem(format!(
                            "Old notifications could not be cleared: {}",
                            failure_text(&error)
                        ))
                    });
                } else {
                    let mut routing = shared
                        .routing
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for id in ids {
                        routing.removals.remove(&id);
                    }
                }
            }
            Job::Reconcile => {
                // Re-read at execution, so an announcement queued since the watcher
                // snapshot cannot be removed as stale. One sender orders both calls.
                match current_waiting_keys(shared) {
                    Some(keys) if reconciled.as_ref() != Some(&keys) => {
                        match helper.notify_reconcile(&keys) {
                            Ok(()) => reconciled = Some(keys),
                            Err(error) => shared.update(|view| {
                                view.channel = ChannelState::Problem(format!(
                                    "Old notifications could not be reconciled: {}",
                                    failure_text(&error)
                                ))
                            }),
                        }
                    }
                    Some(_) => {}
                    None => reconciled = None,
                }
            }
            Job::PollActivations => match helper.notify_activations() {
                Ok(tokens) if !tokens.is_empty() => {
                    let mut routing = shared
                        .routing
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    routing.activations.extend(tokens);
                    while routing.activations.len() > 128 {
                        routing.activations.pop_front();
                    }
                    drop(routing);
                    (shared.on_change)();
                }
                Ok(_) => {}
                Err(error) => shared.update(|view| {
                    view.channel = ChannelState::Problem(format!(
                        "Notification opening is unavailable: {} Open Requests in Apassy.",
                        failure_text(&error)
                    ))
                }),
            },
            Job::Status => {
                let channel = channel_of(helper.notify_status());
                shared.update(|view| view.channel = channel);
            }
            Job::Authorize => {
                let channel = channel_of(helper.notify_authorize());
                shared.update(|view| view.channel = channel);
            }
        }
    }
}

/// A notification that nothing in Apassy settles is on screen when macOS listed it: the
/// watcher asks for clicks on it for a while ([`ActivationPolls`]).
fn posted(shared: &Shared, result: &Result<NotifyOutcome, NativeError>) {
    if matches!(result, Ok(outcome) if outcome.delivered) {
        shared.activation().posted(Instant::now());
    }
}

/// Show what a notification that keeps no delivery says of the channel: a problem with
/// the notifier, and the real permission state after a refusal, as for an inbox event.
fn post_result(shared: &Shared, helper: &NativeHelper, result: Result<NotifyOutcome, NativeError>) {
    posted(shared, &result);
    let denied =
        matches!(&result, Err(err) if err.code() == Some(HelperErrorCode::NotificationsDenied));
    let (_, mut channel) = delivery_of(result);
    if denied && let Ok(status) = helper.notify_status() {
        channel = Some(ChannelState::Ready(status));
    }
    if let Some(channel) = channel {
        shared.update(|view| view.channel = channel);
    }
}

fn channel_of(result: Result<NotificationStatus, NativeError>) -> ChannelState {
    match result {
        Ok(status) => ChannelState::Ready(status),
        Err(err) => ChannelState::Problem(failure_text(&err)),
    }
}

/// The delivery and, when the helper told it, the new channel state.
fn delivery_of(result: Result<NotifyOutcome, NativeError>) -> (Delivery, Option<ChannelState>) {
    match result {
        Ok(outcome) if outcome.delivered => (
            Delivery::Delivered,
            Some(ChannelState::Ready(outcome.status)),
        ),
        Ok(outcome) => (
            Delivery::Failed(
                "macOS did not list the notification. Notifications for Apassy are off or hidden."
                    .to_owned(),
            ),
            Some(ChannelState::Ready(outcome.status)),
        ),
        Err(err) => {
            let text = failure_text(&err);
            let channel = matches!(
                err.code(),
                Some(
                    HelperErrorCode::NotificationsDenied
                        | HelperErrorCode::NotificationsUnavailable
                        | HelperErrorCode::CallerNotAllowed
                )
            ) || matches!(err, NativeError::HelperMissing(_));
            (
                Delivery::Failed(text.clone()),
                channel.then_some(ChannelState::Problem(text)),
            )
        }
    }
}

/// Text for the owner. It has no secret value: the notifier messages are fixed text.
fn failure_text(err: &NativeError) -> String {
    match err {
        NativeError::Helper {
            code: HelperErrorCode::NotificationsDenied,
            ..
        } => "notifications are not allowed for Apassy.".to_owned(),
        NativeError::Helper {
            code: HelperErrorCode::NotificationsUnavailable,
            ..
        } => {
            "the notifier is not inside Apassy.app (Contents/Helpers/ApassyNotify.app).".to_owned()
        }
        NativeError::Helper {
            code: HelperErrorCode::CallerNotAllowed,
            ..
        } => {
            "the notifier refused this app. The Apassy.app bundle is broken or changed.".to_owned()
        }
        NativeError::HelperMissing(_) => {
            "this build has no notifier. Notifications work only in Apassy.app.".to_owned()
        }
        NativeError::Timeout(limit) => {
            format!("the notifier did not answer in {} s.", limit.as_secs())
        }
        other => {
            let mut text = other.to_string();
            if !text.ends_with(['.', '!', '?']) {
                text.push('.');
            }
            text
        }
    }
}

impl crate::host::Host {
    /// A native window became active. Ask the notification watcher for its click.
    pub fn notification_app_activated(&self) {
        if let Some(center) = &self.notifications {
            center.app_activated();
        }
    }

    /// The watcher wakes Questions when a click is ready.
    pub fn take_activation(&self) -> Option<NotificationDestination> {
        self.notifications.as_ref()?.take_activation_for(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_failure_adds_only_missing_sentence_punctuation() {
        for message in [
            "Unavailable in the test helper",
            "Unavailable in the test helper.",
        ] {
            let error = NativeError::Helper {
                code: HelperErrorCode::NotAvailable,
                message: message.to_owned(),
            };
            let channel = ChannelState::Problem(failure_text(&error));
            assert_eq!(
                channel.summary(),
                "Notifications do not work: not_available: Unavailable in the test helper. Questions still wait in Decisions."
            );
        }
    }

    #[test]
    fn a_held_local_reminder_keeps_the_delivered_banner() {
        let key = EventKey::Run(1);
        let unsent = EventKey::Run(2);
        let mut view = CenterView {
            channel: ChannelState::Unknown,
            deliveries: BTreeMap::from([(key, Delivery::Delivered)]),
        };
        view.queue_delivery(key, NotificationEvent::ApprovalReminder);
        assert_eq!(view.deliveries.get(&key), Some(&Delivery::Delivered));
        view.hold_delivery(key);
        assert_eq!(view.deliveries.get(&key), Some(&Delivery::Delivered));

        view.queue_delivery(unsent, NotificationEvent::ApprovalWaiting);
        assert_eq!(view.deliveries.get(&unsent), Some(&Delivery::Sending));
        view.hold_delivery(unsent);
        assert_eq!(view.deliveries.get(&unsent), None);
    }

    #[test]
    fn waiting_identity_separates_vaults_and_process_local_run_ids() {
        let a = std::path::Path::new("/synthetic/a.db");
        let b = std::path::Path::new("/synthetic/b.db");
        assert_ne!(
            waiting_key(a, EventKey::Run(1), "launch-a"),
            waiting_key(a, EventKey::Run(1), "launch-b")
        );
        assert_ne!(
            waiting_key(a, EventKey::Request(1), "launch-a"),
            waiting_key(b, EventKey::Request(1), "launch-a")
        );
        assert_eq!(
            waiting_key(a, EventKey::Request(1), "launch-a"),
            waiting_key(a, EventKey::Request(1), "launch-b")
        );
    }

    #[test]
    fn removal_retries_keep_the_exact_settled_capability_and_history() {
        let mut routes = RoutingState::default();
        let path = PathBuf::from("/synthetic/a.db");
        let a = routes
            .register(path.clone(), EventKey::Run(1), [1; 32])
            .expect("entropy");
        let b = routes
            .register(path.clone(), EventKey::Run(2), [1; 32])
            .expect("entropy");
        let activity = routes
            .register(path.clone(), EventKey::Activity(3), [1; 32])
            .expect("entropy");
        let live = BTreeSet::from([EventKey::Run(2)]);
        assert_eq!(routes.settled(&path, &live), vec![a.clone()]);
        assert_eq!(routes.settled(&path, &live), vec![a.clone()]);
        assert_eq!(
            routes.routes.get(&a),
            Some(&NotificationDestination::Event {
                key: EventKey::Run(1),
                vault_path: path.clone(),
                session_epoch: [1; 32]
            })
        );
        assert!(routes.active.values().any(|(_, token)| token == &b));
        assert!(routes.active.values().any(|(_, token)| token == &activity));
        routes.removals.remove(&a);
        assert!(routes.settled(&path, &live).is_empty());
    }

    #[test]
    fn click_revalidates_finished_requests_and_locked_vaults() {
        let dir = tempfile::tempdir().unwrap();
        let passphrase = "Synthetic click test passphrase";
        let mut vault =
            crate::vault::Vault::create(&dir.path().join("test.apassy"), passphrase).unwrap();
        vault.unlock(passphrase).unwrap();
        let path = vault.path().to_path_buf();
        let epoch = vault.epoch();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let approvals = Arc::new(ApprovalQueue::new());
        let center = NotificationCenter {
            shared: Arc::new(Shared {
                approval_changed: AtomicBool::new(false),
                view: Mutex::new(CenterView {
                    channel: ChannelState::Unknown,
                    deliveries: BTreeMap::new(),
                }),
                stop: AtomicBool::new(false),
                wake: Mutex::new(false),
                woken: Condvar::new(),
                on_change: Box::new(|| {}),
                routing: Mutex::new(RoutingState::default()),
                vault: Arc::clone(&vault),
                approvals: Arc::downgrade(&approvals),
                run_epoch: "test".into(),
                question_hook: Mutex::new(None),
                alerts: Mutex::new(QuestionAlerts::default()),
                remote_source: Mutex::new(None),
                question_wait: AtomicU64::new(30),
                expired_route: None,
                locked_route: None,
                activation: Mutex::new(ActivationPolls::default()),
            }),
            jobs: Arc::new(Mutex::new(None)),
            watcher: None,
            approvals,
        };
        let finished = NotificationDestination::Event {
            key: EventKey::Run(57),
            vault_path: path,
            session_epoch: epoch,
        };
        let click = || {
            let mut routing = center.shared.routing.lock().unwrap();
            let token = "synthetic-click".to_owned();
            routing.routes.insert(token.clone(), finished.clone());
            routing.activations.push_back(token);
        };
        click();
        assert_eq!(
            center.take_activation_for(true),
            Some(NotificationDestination::Requests)
        );
        vault.lock().unwrap().as_mut().unwrap().lock().unwrap();
        click();
        assert_eq!(
            center.take_activation(),
            Some(NotificationDestination::Requests)
        );
        assert_eq!(
            center.revalidate_destination(&finished),
            NotificationDestination::Requests
        );
        click();
        assert_eq!(
            center.take_activation_for(true),
            Some(NotificationDestination::Unlock)
        );
        assert_eq!(
            center.revalidate_destination(&NotificationDestination::Missed),
            NotificationDestination::Missed
        );
    }

    /// The watcher asks the notifier for clicks once at start, at once when Apassy
    /// becomes active, every 5 s while a notification is on screen, and never with no
    /// notification. The old watcher asked every second: 600 notifier processes in 10
    /// minutes.
    #[test]
    fn clicks_are_asked_for_only_when_one_can_wait() {
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let mut polls = ActivationPolls::default();
        // At start: a click can start Apassy.
        assert!(polls.due(at(0), false));
        // Ten minutes without a notification: no ask.
        assert!((1..=600).all(|second| !polls.due(at(second), false)));

        // Apassy becomes active: one ask at once, then none.
        polls.activated();
        assert!(polls.due(at(601), false));
        assert!(!polls.due(at(602), false));

        // The notification of a waiting question is on screen: one ask each 5 s.
        let asks: Vec<u64> = (602..=631)
            .filter(|second| polls.due(at(*second), true))
            .collect();
        assert_eq!(asks, vec![606, 611, 616, 621, 626, 631]);
        // Apassy becomes active again: an ask at once, between the 5-second asks.
        polls.activated();
        assert!(polls.due(at(632), true));
        // The question settled: no ask.
        assert!((633..=700).all(|second| !polls.due(at(second), false)));

        // A notification that nothing settles (a blocked request): asks for 5 minutes.
        polls.posted(at(800));
        let asks = (800..=1400)
            .filter(|second| polls.due(at(*second), false))
            .count();
        assert_eq!(asks, 60);
        assert!(!polls.due(at(800) + SHOWN_FOR, false));
        assert!((1101..=2000).all(|second| !polls.due(at(second), false)));
    }

    fn status(authorization: NotificationAuthorization) -> NotificationStatus {
        NotificationStatus {
            authorization,
            alert: NotificationSetting::Enabled,
            alert_style: crate::native::AlertStyle::Banner,
            notification_center: NotificationSetting::Enabled,
            lock_screen: NotificationSetting::Enabled,
            sound: NotificationSetting::Enabled,
        }
    }

    /// Each vault has its own sync notification; an ID that does not fit the notifier
    /// still gives one.
    #[test]
    fn each_vault_has_its_own_sync_notification_id() {
        assert_eq!(
            sync_notification_id("0123456789abcdef0123456789abcdef"),
            "sync-0123456789abcdef0123456789abcdef"
        );
        assert_eq!(sync_notification_id("bad id"), "sync");
        assert_eq!(sync_notification_id(&"a".repeat(64)), "sync");
        for id in ["v1", "bad id", ""] {
            assert!(
                Notification::sync_stuck(
                    &sync_notification_id(id),
                    "Personal",
                    SyncStuckReason::Error
                )
                .is_ok()
            );
        }
    }

    /// ADR 0025 §3e: each question, request, and correction has its own key, and the
    /// preview names only the agent (N2).
    #[test]
    fn owner_events_have_their_own_keys_and_name_only_the_agent() {
        assert_eq!(OwnerEvent::QuestionWaiting.key(4), EventKey::Run(4));
        assert_eq!(OwnerEvent::CredentialRequested.key(4), EventKey::Request(4));
        assert_eq!(
            OwnerEvent::CorrectionProposed.key(4),
            EventKey::Correction(4)
        );
        for event in [
            OwnerEvent::QuestionWaiting,
            OwnerEvent::CredentialRequested,
            OwnerEvent::CorrectionProposed,
        ] {
            let name = event.preview_name("Claude\u{7}Code");
            let preview = Notification::new(&event.key(4).notification_id(), &name, event.native())
                .expect("a valid preview");
            assert!(!preview.body().contains('\u{7}'), "{}", preview.body());
            assert_eq!(
                preview.title(),
                if event == OwnerEvent::CorrectionProposed {
                    "Suggestion available"
                } else {
                    "Approval waiting"
                }
            );
        }
        assert_eq!(
            OwnerEvent::QuestionWaiting.preview_name("Claude Code"),
            "Claude Code"
        );
        assert_eq!(
            OwnerEvent::CorrectionProposed.preview_name("Codex"),
            "Apassy"
        );
        assert_eq!(OwnerEvent::QuestionWaiting.preview_name("  "), "unknown");
    }

    /// ADR 0025 §5, §6: a credential request or a correction gets one notification when
    /// it is new. What waited at the first look is not announced again.
    #[test]
    fn only_new_requests_and_corrections_are_announced() {
        assert_eq!(fresh_ids(None, &[3, 7, 5]), (Vec::new(), 7));
        assert_eq!(fresh_ids(Some(7), &[3, 9, 7, 8]), (vec![8, 9], 9));
        assert_eq!(fresh_ids(Some(9), &[3]), (Vec::new(), 9));
        assert_eq!(fresh_ids(None, &[]), (Vec::new(), 0));
        assert_eq!(fresh_ids(Some(0), &[1]), (vec![1], 1));
    }

    #[test]
    fn the_button_shows_only_before_a_decision_and_not_during_the_prompt() {
        assert!(
            ChannelState::Ready(status(NotificationAuthorization::NotDetermined))
                .needs_permission()
        );
        assert!(!ChannelState::Asking.needs_permission());
        assert!(!ChannelState::Asking.can_deliver());
        assert!(ChannelState::Asking.summary().contains("\"Allow\""));
        assert!(!ChannelState::Ready(status(NotificationAuthorization::Denied)).needs_permission());
        assert!(
            !ChannelState::Ready(status(NotificationAuthorization::Authorized)).needs_permission()
        );
        assert!(ChannelState::Ready(status(NotificationAuthorization::Authorized)).can_deliver());
    }

    #[test]
    fn only_system_settings_can_help_after_a_denial() {
        // Measured on macOS 27: after a denial, or after an unanswered prompt, a new
        // permission request fails at once with no prompt.
        assert!(ChannelState::Ready(status(NotificationAuthorization::Denied)).needs_settings());
        let mut off = status(NotificationAuthorization::Authorized);
        off.alert = NotificationSetting::Disabled;
        off.notification_center = NotificationSetting::Disabled;
        assert!(ChannelState::Ready(off).needs_settings());
        for state in [
            ChannelState::Ready(status(NotificationAuthorization::NotDetermined)),
            ChannelState::Ready(status(NotificationAuthorization::Authorized)),
            ChannelState::Asking,
            ChannelState::Unknown,
        ] {
            assert!(!state.needs_settings(), "{state:?}");
        }
        assert!(NOTIFICATION_SETTINGS_URL.ends_with("?id=com.wydrox.apassy.notify"));
        assert!(NOTIFICATION_SETTINGS_URL.ends_with(crate::native::NOTIFIER_BUNDLE_ID));
    }

    #[test]
    fn a_refused_or_missing_notifier_is_a_visible_channel_problem() {
        for err in [
            NativeError::Helper {
                code: HelperErrorCode::CallerNotAllowed,
                message: "synthetic".to_owned(),
            },
            NativeError::Helper {
                code: HelperErrorCode::NotificationsUnavailable,
                message: "synthetic".to_owned(),
            },
            NativeError::HelperMissing("/nowhere/ApassyNotify".into()),
        ] {
            let (delivery, channel) = delivery_of(Err(err.clone()));
            let Delivery::Failed(text) = &delivery else {
                panic!("{err:?} gave {delivery:?}");
            };
            assert!(text.contains("notifier"), "{text}");
            assert!(
                matches!(channel, Some(ChannelState::Problem(_))),
                "{err:?} gave {channel:?}"
            );
        }
        // A timeout is a failed delivery, but it says nothing about the channel.
        let (delivery, channel) = delivery_of(Err(NativeError::Timeout(Duration::from_secs(40))));
        assert!(matches!(delivery, Delivery::Failed(_)));
        assert_eq!(channel, None);
    }
}
