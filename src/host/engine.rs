use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "linux")]
use super::session_watch;
use super::{
    Topic, Waker,
    auto_lock::AutoLock,
    brain_host::BouncerHostFlows,
    browser::{self, BrowserHost},
    cards::CardDesk,
    companion::Listener,
    connect_account::{ConnectAccess, feed::Feed},
    node::NodeFlows,
    notices::NoticeDesk,
    notify::NotificationCenter,
    owner_cli::{self, CliHost},
    passkey_socket::{self, PlatformHost, locate_bridge},
    session_watch::SessionWatch,
    sync::SyncFlows,
    task::{Task, TaskPoll},
    update::Updater,
    vault_list::VaultListState,
};
use crate::broker::{
    BrokerHandle,
    approvals::{ApprovalQueue, LocalAuthenticator, OwnerFrequency, OwnerGate},
    model_server::ModelServer,
};
use crate::connect::{AccountSession, DeviceKeyStore, Follow};
use crate::native::{Biometry, NativeHelper, owner_lifecycle::OwnerLifecycle};
use crate::node::backend::NodeBackend;
use crate::owner::model::ModelResult;
use crate::owner::owner_store::{ENDED_BY_LOCK, ENDED_BY_QUIT, ENDED_BY_SWITCH, OwnerSession};
use crate::questions::QuestionsWorker;
use crate::vaults::Registry;

#[derive(Debug, Default)]
pub(crate) enum BrokerState {
    #[default]
    NotStarted,
    Running(BrokerHandle),
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    Failed(String),
}

/// The configuration of an owner host.
pub struct HostOptions {
    pub data_dir: PathBuf,
    pub broker_socket: PathBuf,
    pub owner_socket: PathBuf,
    pub browser_socket: PathBuf,
    pub start_broker: bool,
    /// Start the updater and permit automatic installation at quit.
    pub updates: bool,
    pub node: Option<Arc<dyn NodeBackend>>,
    /// The local owner check. If absent, the host uses the native helper when available.
    pub authenticator: Option<Arc<dyn LocalAuthenticator>>,
    pub question_feed: bool,
    /// Assign socket inboxes to the host. The egui window reads them by default.
    pub services: bool,
    /// Account key storage and the origin of new accounts.
    pub connect: ConnectAccess,
    /// A test can supply a card desk with a fake panel.
    pub card_desk: Option<CardDesk>,
}

impl Default for HostOptions {
    fn default() -> Self {
        Self {
            data_dir: crate::paths::data_dir(),
            broker_socket: crate::agent::client::default_socket_path(),
            owner_socket: crate::owner::client::default_socket_path(),
            browser_socket: crate::browser::wire::default_socket_path(),
            start_broker: true,
            updates: true,
            node: None,
            authenticator: None,
            question_feed: true,
            services: false,
            connect: ConnectAccess::Platform,
            card_desk: None,
        }
    }
}

/// Owns the vault session and its runtime services. The owner shell polls on its
/// event thread and presents requests that need owner interaction.
pub struct Host {
    pub(crate) session: OwnerSession,
    pub(crate) vault_list: VaultListState,
    pub(crate) waker: Waker,
    pub(crate) broker: BrokerState,
    pub(crate) helper: Option<NativeHelper>,
    pub(crate) lifecycle: Option<OwnerLifecycle>,
    pub(crate) session_watch: SessionWatch,
    pub(crate) frequency_read: Option<Task<Result<OwnerFrequency, String>>>,
    native_probe: Option<Task<NativeState>>,
    native_state: Option<NativeState>,
    authenticator: Option<Arc<dyn LocalAuthenticator>>,
    pub(crate) notifications: Option<NotificationCenter>,
    pub(crate) questions: Option<QuestionsWorker>,
    pub(crate) auto_lock: AutoLock,
    pub(crate) sync: SyncFlows,
    pub(crate) updates: Updater,
    updates_enabled: bool,
    #[cfg(target_os = "macos")]
    pub(super) touch_id: super::session::TouchIdState,
    cards: CardDesk,
    notices: NoticeDesk,
    pub(crate) cli: CliHost,
    pub(crate) browser: BrowserHost,
    pub(crate) platform: PlatformHost,
    pub(crate) companion: Listener,
    #[cfg(test)]
    pub(crate) companion_test_options: super::companion::TestOptions,
    pub(crate) model_server: Option<Arc<ModelServer>>,
    pub(crate) bouncer_host: BouncerHostFlows,
    pub(crate) node: NodeFlows,
    connect: Arc<AccountSession>,
    /// The dials to the nodes of the other Macs of the account.
    dials: super::requests::Dials,
    pub(super) connect_origin: Option<String>,
    #[cfg(target_os = "linux")]
    _instance: Option<crate::owner::serve::instance::OwnerInstance>,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<Host>();
};

/// Touch ID and keychain state from `ping`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NativeState {
    /// `None` until the helper answers, or when it cannot answer.
    pub biometry: Option<Biometry>,
    /// Why the helper did not answer.
    pub problem: Option<String>,
}

impl Host {
    /// Start the agent broker on `socket`. It shares the owner vault slot.
    #[cfg(feature = "vault")]
    pub fn start_broker(&mut self, socket: &std::path::Path) {
        let vault = self.session.shared_vault();
        let started = match &self.model_server {
            Some(server) => crate::broker::start_with_model_server(vault, socket, server),
            None => crate::broker::start(vault, socket),
        };
        self.broker = match started {
            Ok(handle) => BrokerState::Running(handle),
            Err(err) => BrokerState::Failed(format!(
                "The agent broker did not start at {}: {err}",
                socket.display()
            )),
        };
    }

    /// Start the helper probe and the notification center. The window calls this once.
    pub(crate) fn start_native(&mut self) {
        // Apple helpers must never become an accidental Linux authentication path.
        let helper = if cfg!(target_os = "macos") {
            NativeHelper::locate().ok()
        } else {
            None
        };
        self.helper = helper.clone();
        // Linux: the D-Bus observer feeds the owner window and auto-lock, and the two
        // device settings live in a private file (no helper, no keychain).
        #[cfg(target_os = "linux")]
        {
            use session_watch::{SessionWatch, store};
            self.session_watch = SessionWatch::start(
                self.session.owner_window.clone(),
                self.auto_lock.source.clone(),
                self.waker.clone(),
            );
            self.auto_lock
                .start_task(&self.waker, store::read_auto_lock);
            self.frequency_read = Some(Task::spawn_waking(
                &self.waker,
                Topic::Settings,
                store::read_owner_frequency,
            ));
        }
        if let Some(helper) = &helper {
            self.lifecycle = crate::native::owner_lifecycle::OwnerLifecycle::start(
                helper,
                self.session.owner_window.clone(),
                self.auto_lock.source.clone(),
                self.waker.clone(),
            )
            .ok();
            let reader = helper.clone();
            self.auto_lock.start_task(&self.waker, move || {
                reader.auto_lock_read().map_err(|e| e.to_string())
            });
            let helper = helper.clone();
            self.frequency_read = Some(Task::spawn_waking(
                &self.waker,
                Topic::Settings,
                move || helper.owner_policy_read().map_err(|e| e.to_string()),
            ));
        }
        if let Some(helper) = helper.clone() {
            self.native_probe = Some(Task::spawn_waking(
                &self.waker,
                Topic::Settings,
                move || match helper.ping() {
                    Ok(info) => NativeState {
                        biometry: Some(info.biometry),
                        problem: None,
                    },
                    Err(err) => NativeState {
                        biometry: None,
                        problem: Some(err.to_string()),
                    },
                },
            ));
        }
        if let (Some(approvals), Some(helper)) = (self.approvals(), helper) {
            let wake = self.waker.clone();
            let center = NotificationCenter::start(
                approvals,
                self.session.shared_vault(),
                helper,
                move || wake(Topic::Questions),
            );
            if let BrokerState::Running(handle) = &self.broker {
                center.set_question_wait(handle.approval_timeout());
            }
            self.notifications = Some(center);
        }
        if let Some(approvals) = self.approvals() {
            let worker = crate::questions::QuestionsWorker::start(
                approvals,
                self.session.shared_vault(),
                self.owner_gate(),
                crate::questions::QuestionsConfig::default(),
            );
            let wake = self.waker.clone();
            worker.set_on_change(move || wake(Topic::Questions));
            let account = self.connect_session();
            worker.set_account(move || {
                account
                    .account_state()
                    .as_ref()
                    .map(crate::relay::requests::Account::from)
            });
            if let Some(center) = &self.notifications {
                center.set_question_hook(worker.waker());
                // ALERT-01: the questions of the other computers notify here too.
                let remote = worker.remote_source();
                // ADR 0049: a credential request of another Mac notifies the same way.
                let credentials = worker.remote_credential_source();
                let access = worker.remote_access_source();
                center.set_remote_source(move || {
                    remote().map(|questions| {
                        questions
                            .iter()
                            .map(super::question_alerts::open_remote)
                            .chain(
                                credentials()
                                    .unwrap_or_default()
                                    .iter()
                                    .map(super::question_alerts::open_remote_credential),
                            )
                            .chain(
                                access()
                                    .unwrap_or_default()
                                    .iter()
                                    .filter(|request| request.card.card.supports_mac_answers())
                                    .map(super::question_alerts::open_remote_access),
                            )
                            .collect()
                    })
                });
            }
            self.questions = Some(worker);
        }
    }

    /// The owner-authorization gate for this app.
    pub fn owner_gate(&self) -> OwnerGate {
        let gate = OwnerGate::new(
            self.session.shared_vault(),
            self.authenticator.clone().or_else(|| {
                self.helper
                    .clone()
                    .map(|helper| Arc::new(helper) as Arc<dyn LocalAuthenticator>)
            }),
        )
        .with_window(self.session.owner_window.clone());
        // The start screen's Apassy Connect path confirms its few steps while no vault is
        // unlocked (`OwnerAction::allowed_without_vault`), bound to its session.
        #[cfg(feature = "vault")]
        let gate = {
            let session = self.connect_session();
            gate.with_start_session(std::sync::Arc::new(move || session.start_epoch()))
        };
        gate
    }

    /// An owner host with no services started. Used by the desktop smoke test.
    pub(crate) fn idle() -> Self {
        let waker: Waker = Arc::new(|_| {});
        Self {
            session: OwnerSession::new(),
            vault_list: VaultListState::default(),
            waker: waker.clone(),
            broker: BrokerState::NotStarted,
            helper: None,
            lifecycle: None,
            session_watch: SessionWatch::default(),
            frequency_read: None,
            native_probe: None,
            native_state: None,
            authenticator: None,
            notifications: None,
            questions: None,
            auto_lock: AutoLock::default(),
            sync: SyncFlows::default(),
            updates: Updater::idle(),
            updates_enabled: true,
            #[cfg(target_os = "macos")]
            touch_id: Default::default(),
            cards: CardDesk::default(),
            notices: NoticeDesk::new(waker),
            cli: CliHost::default(),
            browser: BrowserHost::default(),
            platform: PlatformHost::default(),
            companion: Listener::default(),
            #[cfg(test)]
            companion_test_options: Default::default(),
            model_server: None,
            bouncer_host: BouncerHostFlows::default(),
            node: NodeFlows::default(),
            connect: Arc::new(AccountSession::new()),
            dials: super::requests::Dials::default(),
            connect_origin: None,
            #[cfg(target_os = "linux")]
            _instance: None,
        }
    }

    /// Start the services and open the last used vault in the locked state.
    pub fn start(
        waker: Waker,
        options: HostOptions,
    ) -> Result<Self, crate::owner::serve::instance::InstanceError> {
        let mut host = Self::idle();
        #[cfg(target_os = "linux")]
        {
            host._instance = Some(crate::owner::serve::instance::OwnerInstance::acquire(
                &options.data_dir,
            )?);
        }
        host.begin(&options, waker);
        host.load_vault_list(options.data_dir.clone(), true);
        host.set_question_feed(options.question_feed && !saved_feed_off(&options.data_dir));
        match host.open_last_vault() {
            Ok(Some(id)) => {
                host.mark_vault_opened(&id);
                let _ = host.vault_list.registry.save(&options.data_dir);
                host.sync_track_open_vault();
            }
            Ok(None) => {}
            Err(error) => host.vault_list.note = Some(error),
        }
        #[cfg(target_os = "macos")]
        {
            host.probe_touch_id_keychain();
            host.refresh_touch_id_setting();
        }
        host.start_sync_worker();
        host.start_updates(&options.data_dir);
        host.start_sockets(&options);
        Ok(host)
    }

    /// Start the services that must be ready before a vault opens.
    pub(crate) fn begin(&mut self, options: &HostOptions, waker: Waker) {
        self.authenticator = options.authenticator.clone();
        self.cards = options.card_desk.clone().unwrap_or_default();
        self.updates_enabled = options.updates;
        self.set_waker(waker);
        self.connect_origin = options.connect.origin_override().map(str::to_owned);
        self.configure_connect(
            options
                .connect
                .store(&options.data_dir, &self.session.shared_vault()),
            Some(options.data_dir.clone()),
        );
        self.node = NodeFlows::platform(
            options.node.clone(),
            self.connect_session(),
            &self.session.shared_vault(),
            &options.data_dir,
        );
        self.sync.services = options.services;
        if options.services {
            self.sync.feed = Some(Feed::spawn(self.connect_session(), self.waker.clone()));
        }
        self.model_server = Some(ModelServer::start(
            Some(
                options
                    .data_dir
                    .join(crate::broker::model_server::SETTINGS_FILE),
            ),
            crate::broker::model_server::Layout::discover(),
        ));
        if options.start_broker {
            self.start_broker(&options.broker_socket);
        }
        self.start_native();
    }

    pub(crate) fn set_waker(&mut self, waker: Waker) {
        self.notices.set_waker(waker.clone());
        self.waker = waker;
    }

    pub(crate) fn start_updates(&mut self, data_dir: &Path) -> Option<Result<String, String>> {
        if !self.updates_enabled {
            return None;
        }
        let wake = self.waker.clone();
        let (updater, note) = Updater::start(data_dir, move || wake(Topic::Updates));
        self.updates = updater;
        note
    }

    pub(crate) fn notify_update_ready(&self, staged: Option<&super::update::Staged>) {
        self.updates
            .notify_ready(self.notifications.as_ref(), staged);
    }

    pub(crate) fn start_sockets(&mut self, options: &HostOptions) {
        self.cli
            .start(&options.owner_socket, &self.waker, options.services);
        self.browser
            .start(&options.browser_socket, &self.waker, options.services);
        if let Some(path) = locate_bridge() {
            self.platform.enable(path, options.services);
        }
    }

    /// The open vault session.
    pub fn session(&self) -> &OwnerSession {
        &self.session
    }

    /// The owner card desk for requests that need a local check.
    pub fn cards(&self) -> &CardDesk {
        &self.cards
    }

    /// Service results for the current vault epoch.
    pub fn notices(&self) -> &NoticeDesk {
        &self.notices
    }

    /// The vault registry for this host.
    pub fn registry(&self) -> &Registry {
        &self.vault_list.registry
    }

    /// The last native probe result, if the helper has returned one.
    pub fn native_state(&self) -> Option<&NativeState> {
        self.native_state.as_ref()
    }

    pub(crate) fn set_native_state(&mut self, state: NativeState) {
        if self.native_state.as_ref() != Some(&state) {
            self.native_state = Some(state);
            (self.waker)(Topic::Settings);
        }
    }

    /// The account session used by the node and sync worker.
    pub fn connect_session(&self) -> Arc<AccountSession> {
        Arc::clone(&self.connect)
    }

    pub(crate) fn configure_connect(
        &self,
        store: Option<Arc<dyn DeviceKeyStore>>,
        dir: Option<PathBuf>,
    ) {
        self.connect.configure(store, dir);
        self.sync.worker.set_connect(self.connect_session());
    }

    pub(crate) fn set_question_feed(&self, on: bool) {
        if let Some(questions) = &self.questions {
            questions.set_feed(on);
        }
    }

    /// Advance the services that follow the owner session. Schedule another poll at
    /// the returned interval if present, or when the waker reports a change.
    pub fn poll(&mut self) -> Option<Duration> {
        self.settle_lock_push();
        let lock = self.auto_lock_due();
        if lock.due {
            let _ = self.lock();
        }
        self.finish_auto_lock(lock);
        self.invalidate_browser_bypass();
        self.poll_native_probe();
        #[cfg(target_os = "macos")]
        self.poll_touch_id();
        if let Some(task) = &self.frequency_read {
            match task.poll() {
                TaskPoll::Waiting => {}
                TaskPoll::Done(Ok(policy)) => {
                    self.session.owner_window.configure(policy);
                    self.frequency_read = None;
                }
                TaskPoll::Done(Err(_)) | TaskPoll::Lost => {
                    self.session
                        .owner_window
                        .configure(OwnerFrequency::EveryTime);
                    self.frequency_read = None;
                }
            }
        }
        self.connect.tidy();
        if let Follow::Read(ticket) = self
            .connect
            .follow(self.sync_epoch().or_else(|| self.connect.start_epoch()))
        {
            let connect = self.connect_session();
            // The account session applies the result itself, including its epoch check.
            Task::spawn_waking(&self.waker, Topic::Session, move || {
                connect.open_now(ticket)
            });
        }
        if self.connect.is_open() {
            self.dials.open(self.connect_session());
        }
        if self.sync.services {
            self.read_sync_events();
            if let Some(mut feed) = self.sync.feed.take() {
                feed.poll(self);
                self.sync.feed = Some(feed);
            }
        }
        let mut next = self.auto_lock_poll_interval();
        self.sync_node(&mut |delay| next = Some(next.map_or(delay, |current| current.min(delay))));
        self.sync_bouncer_host();
        let wanted = self.companion_wanted();
        if self.companion_needs_stop(wanted) {
            self.stop_companion();
        }
        self.start_companion_if_off(wanted);
        if let super::update::Phase::Ready(staged) = self.updates.view().phase {
            self.notify_update_ready(Some(&staged));
        }
        self.platform.sync(self.session.epoch(), &self.waker);
        let epoch = self.session.epoch();
        self.cards.set_epoch(epoch);
        self.notices.set_epoch(epoch);
        owner_cli::service_tick(self);
        browser::service_tick(self);
        passkey_socket::service_tick(self);
        self.session.expire_reveals();
        if let Some(delay) = self.session.next_reveal_expiry() {
            next = Some(next.map_or(delay, |current| current.min(delay)));
        }
        next
    }

    /// Clear a browser bypass from a prior vault session or owner window.
    pub(crate) fn invalidate_browser_bypass(&mut self) {
        if self.browser.bypass_epoch != self.session.epoch()
            || self.browser.bypass_generation != self.session.owner_window.generation()
        {
            self.browser.clear_bypass();
        }
    }

    /// Lock the vault, end waiting runs, and clear the services of this session.
    pub fn lock(&mut self) -> ModelResult<()> {
        // The node records the end of its sessions while the vault is still open.
        self.record_remote_sessions_before_lock();
        self.stop_node();
        self.lock_ending_runs(ENDED_BY_LOCK)
    }

    pub(crate) fn lock_ending_runs(&mut self, reason: &str) -> ModelResult<()> {
        self.end_lock_push(reason);
        self.cards.set_epoch(None);
        self.notices.set_epoch(None);
        let approvals = self.approvals();
        let result = self.session.lock_ending_runs(approvals.as_deref(), reason);
        self.browser.forget_session();
        self.platform.completion = None;
        self.stop_companion();
        if let Some(questions) = &self.questions {
            questions.forget();
        }
        self.dials.close();
        self.connect.close();
        if reason != ENDED_BY_SWITCH {
            self.connect.drop_carried_key();
        }
        if let Some(mut feed) = self.sync.feed.take() {
            feed.clear(self);
            self.sync.feed = Some(feed);
        }
        (self.waker)(Topic::Session);
        result
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn end_waiting_runs(&self) {
        if let Some(approvals) = self.approvals() {
            approvals.invalidate_all();
        }
    }

    pub(crate) fn stop_request_services(&mut self) {
        self.cli.stop();
        self.browser.stop();
        self.platform.completion = None;
        self.platform.stop();
        self.stop_node();
    }

    pub(crate) fn stop_native(&mut self) {
        if let Some(mut center) = self.notifications.take() {
            center.stop();
        }
        if let Some(mut questions) = self.questions.take() {
            questions.stop();
        }
    }

    /// Change the schedule of the native account feed.
    pub fn account_feed(&mut self) -> Option<&mut Feed> {
        self.sync.feed.as_mut()
    }

    /// Use the short share refresh interval while a native owner window is visible. No
    /// snapshot changes, so no topic is sent; the next poll reads the new schedule.
    pub fn set_owner_window_visible(&mut self, visible: bool) {
        if let Some(feed) = &mut self.sync.feed {
            feed.set_visible(visible);
        }
    }

    /// Stop new feed work. Join the returned thread after releasing the Host lock.
    pub fn stop_account_feed(&mut self) -> Option<std::thread::JoinHandle<()>> {
        self.sync.feed.take().map(Feed::stop)
    }

    /// Stop the services and lock the vault before the owner process exits.
    pub fn shutdown(&mut self) {
        self.cards.shutdown();
        self.notices.shutdown();
        self.stop_sync_worker();
        self.stop_request_services();
        let _ = self.lock_ending_runs(ENDED_BY_QUIT);
        self.stop_native();
        self.finish_shutdown();
        if let Some(feed) = self.stop_account_feed() {
            let _ = feed.join();
        }
        // Background workers can retain the vault slot beyond shutdown. Close
        // the locked file here so those references cannot keep its file lock.
        self.session
            .shared_vault()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    pub(crate) fn finish_shutdown(&mut self) {
        if let Some(server) = self.model_server.take() {
            server.shutdown();
        }
        self.updates.stop();
        if self.updates_enabled {
            let _ = self.updates.install_at_quit();
        }
        self.broker = BrokerState::NotStarted;
        self.lifecycle = None;
        self.session_watch = SessionWatch::default();
    }

    pub(crate) fn approvals(&self) -> Option<Arc<ApprovalQueue>> {
        match &self.broker {
            BrokerState::Running(handle) => Some(Arc::clone(handle.approvals())),
            _ => None,
        }
    }

    pub(crate) fn poll_native_probe(&mut self) {
        let Some(probe) = &self.native_probe else {
            return;
        };
        match probe.poll() {
            TaskPoll::Waiting => {}
            TaskPoll::Done(state) => {
                self.native_probe = None;
                self.set_native_state(state);
            }
            TaskPoll::Lost => self.native_probe = None,
        }
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        self.notices.shutdown();
        // The normal shutdown already stopped the model server and handled an update.
        if let Some(server) = self.model_server.take() {
            self.stop_sync_worker();
            self.stop_request_services();
            let _ = self.lock_ending_runs(ENDED_BY_QUIT);
            self.stop_native();
            if let Some(feed) = self.stop_account_feed() {
                let _ = feed.join();
            }
            server.shutdown();
            self.updates.stop();
        }
    }
}

/// Whether the owner turned "Show agents on my other devices" off on this Mac. The setting
/// is `feed_off` in `<data dir>/ui.json` (relay-feed-v1 section 8), written by the egui
/// window. A shell without the switch keeps the choice. A missing, large, or damaged file
/// leaves the feed on, as the egui window reads it.
fn saved_feed_off(data_dir: &Path) -> bool {
    use std::io::Read;

    const MAX_FILE_BYTES: u64 = 64 * 1024;
    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct Saved {
        feed_off: bool,
    }
    let Ok(file) = std::fs::File::open(data_dir.join("ui.json")) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_FILE_BYTES
    {
        return false;
    }
    serde_json::from_slice::<Saved>(&bytes).is_ok_and(|saved| saved.feed_off)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerCheck};
    use crate::browser::{
        bypass::{BypassScope, OwnerPasskeyCodeBypass},
        trust::InstanceIdentity,
    };
    use crate::native::{AuthCancel, NativeError};
    use std::time::Instant;

    fn unlocked_host(dir: &Path) -> Host {
        let mut host = Host::idle();
        host.session
            .create_file(&dir.join("vault.db"), "synthetic-passphrase")
            .unwrap();
        host.session.unlock("synthetic-passphrase").unwrap();
        host
    }

    fn grant_bypass(host: &mut Host) {
        host.browser.bypass = Some(OwnerPasskeyCodeBypass::approved(
            InstanceIdentity {
                bundle_id: "com.example.browser".into(),
                team_id: "test".into(),
                user_data_root: "/synthetic/browser".into(),
                debugging: "9222".into(),
                unsafe_switches: vec!["remote-debugging-port".into()],
            },
            BypassScope::FiveMinutes,
            Instant::now(),
        ));
        host.browser.bypass_epoch = host.session.epoch();
        host.browser.bypass_generation = host.session.owner_window.generation();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn creating_another_vault_clears_the_browser_session_and_owner_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        host.load_vault_list(dir.path().to_path_buf(), false);
        host.session
            .owner_window
            .configure(OwnerFrequency::UntilLock);
        host.session.owner_window.observe(true);
        host.create_vault("A", "synthetic-passphrase".to_owned().into(), false)
            .unwrap();
        grant_bypass(&mut host);
        host.browser.pending = Some(crate::owner::wire::SecretText::new("synthetic".into()));
        let old_epoch = host.session.epoch().unwrap();
        let (ticket, _) = host.session.owner_window.ticket(old_epoch).unwrap();
        assert!(ticket.valid());

        host.create_vault("B", "synthetic-passphrase".to_owned().into(), false)
            .unwrap();
        assert!(!host.session.is_locked());
        assert_ne!(host.session.epoch(), Some(old_epoch));
        assert!(!ticket.valid());
        assert!(host.browser.bypass.is_none());
        assert!(host.browser.bypass_epoch.is_none());
        assert!(host.browser.pending.is_none());
    }

    #[test]
    fn auto_lock_and_manual_lock_clear_the_browser_bypass() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = unlocked_host(dir.path());
        grant_bypass(&mut host);
        host.lock().unwrap();
        assert!(host.session.is_locked());
        assert!(host.browser.bypass.is_none());
        assert!(host.browser.bypass_epoch.is_none());

        host.session.unlock("synthetic-passphrase").unwrap();
        grant_bypass(&mut host);
        host.auto_lock.policy = super::super::auto_lock::LockPolicy::Session;
        host.auto_lock.source.record(None, true);
        host.poll();
        assert!(host.session.is_locked());
        assert!(host.browser.bypass.is_none());
        assert!(host.browser.bypass_epoch.is_none());
    }

    #[test]
    fn browser_bypass_expires_on_a_vault_epoch_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = unlocked_host(dir.path());
        grant_bypass(&mut host);
        host.poll();
        assert!(host.browser.bypass.is_some());
        host.session.lock().unwrap();
        host.session.unlock("synthetic-passphrase").unwrap();
        assert_ne!(host.browser.bypass_epoch, host.session.epoch());
        host.poll();
        assert!(host.browser.bypass.is_none());
        assert!(host.browser.bypass_epoch.is_none());
    }

    #[test]
    fn settings_waker_reports_a_changed_native_probe_result() {
        let mut host = Host::idle();
        let (send, topics) = std::sync::mpsc::channel();
        host.set_waker(Arc::new(move |topic| send.send(topic).unwrap()));
        assert_eq!(host.native_state(), None);
        let state = NativeState {
            biometry: Some(Biometry::Available),
            problem: None,
        };
        for _ in 0..2 {
            host.native_probe = Some(Task::ready(state.clone()));
            host.poll();
            assert_eq!(host.native_state(), Some(&state));
        }
        assert_eq!(topics.try_iter().collect::<Vec<_>>(), [Topic::Settings]);
    }

    #[test]
    fn the_saved_feed_choice_of_the_egui_window_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ui.json");
        assert!(!saved_feed_off(dir.path()), "no file: the feed is on");
        for (text, off) in [
            (
                r#"{"feed_off":true,"sidebar_hidden":true,"list_order":"name"}"#,
                true,
            ),
            (r#"{"feed_off":false}"#, false),
            (r#"{"sidebar_hidden":true}"#, false),
            (r#"{"feed_off":"yes"}"#, false),
            ("not json", false),
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(saved_feed_off(dir.path()), off, "{text}");
        }
        let large = format!(r#"{{"feed_off":true,"pad":"{}"}}"#, "x".repeat(64 * 1024));
        std::fs::write(&path, large).unwrap();
        assert!(!saved_feed_off(dir.path()), "a large file is ignored");
    }

    #[test]
    fn owner_auth_refuses_a_proof_when_the_local_authenticator_returns_an_error() {
        struct Refused;
        impl LocalAuthenticator for Refused {
            fn authenticate(
                &self,
                _reason: &str,
                _title: &str,
                cancel: &AuthCancel,
            ) -> Result<(), NativeError> {
                assert!(!cancel.is_cancelled());
                Err(NativeError::Cancelled)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut host = unlocked_host(dir.path());
        host.authenticator = Some(Arc::new(Refused));
        assert!(matches!(
            host.owner_gate()
                .authorize(OwnerAction::Reveal { item_id: 1 }, OwnerCheck::TouchId),
            Err(OwnerAuthError::Cancelled)
        ));
    }
}
