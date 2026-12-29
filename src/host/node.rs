//! The Mac's own node in the desktop app (ADR 0037, cloud slice, decision 1).
//!
//! The app binary (`crates/apassy-app`) passes the node backend in
//! (`RunOptions::node`); a build without it has no node. The lifecycle follows the
//! iPhone listener (`companion.rs`):
//!
//! - [`Host::sync_node`] compares what the vault wants with what runs: in a frame
//!   at most once a second, at once after a new vault session, and with no frame every
//!   [`IDLE_SYNC_INTERVAL`] while the vault is unlocked. A start needs an unlocked vault
//!   with the tailnet route on, or the public route (remote access) on (`Node::wanted`;
//!   remote agents connect by themselves, so none is needed before); a running node goes
//!   on while the vault is unlocked with either route on (`Node::may_run`), and a new
//!   session of the same vault file (a passphrase change, a backup) is taken over
//!   (`Node::adopt`). It starts the node on a worker thread (Touch ID for the node key,
//!   the Tailscale command line), or stops it. The window calls it from `logic`, so it
//!   runs also while the window is minimized. A start that failed is not tried again
//!   until the vault session changes or the owner asks ([`Host::retry_node`]),
//!   except a failure that can pass by itself (Tailscale was not up yet, a port was
//!   taken, Connect did not answer: `Node::retry_in`), which is tried again after
//!   [`RETRY_INTERVAL`], or sooner while the Connect account still opens. The route then
//!   comes up without the owner.
//! - The tailnet route (plan S2–S3, unit N4) follows the same lifecycle: a lock, a quit,
//!   and the end of waiting runs stop the front first, then the relay, then the local
//!   route of the node origin (`Node::stop`). While the node runs for the tailnet, a
//!   close of the window minimizes it too: the iPhone still reaches the Mac.
//! - [`Host::stop_node`] stops it at once: the node (every session ends), the
//!   Funnel route off, the host thread joined. The app calls it on lock, on quit, before
//!   an update restart, and before it leaves a vault for another one. After an open, a
//!   create, or a restore, the next comparison stops a node of the earlier vault.
//! - While the node runs, closing the window minimizes it instead of quitting
//!   (the desktop window): the cloud agents still reach the Mac. A click
//!   on the Dock icon or the Window menu shows it again. Quit Apassy (⌘Q) quits.
//!
//! - At the start of the app, before any vault opens, a Funnel route that a crash left on
//!   for the node is turned off (`Node::clear_stale_route`, on a thread of its own).
//! - Connect requests of remote agents (plan "Bouncer section" decision 4): the node
//!   wakes the window when they change, and each frame the window gives each new
//!   request of the node to the questions lane
//!   (`QuestionsWorker::post_connect`, the iPhone card), and the end of each one that the
//!   node no longer has (`QuestionsWorker::end_connect`): allowed or denied on this Mac,
//!   expired, or withdrawn. An iPhone answer that the lane verified (Face ID for an
//!   Allow) decides the request on the node ([`answer_connect`]).
//!
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError,
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use super::{
    BrokerState, Host, Topic,
    task::{Task, TaskPoll},
};
use crate::broker::SharedVault;
use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerGate, OwnerProof};
use crate::native::AuthCancel;
use crate::node::backend::NodeError;
use crate::node::tunnel::{CertState, ConnectReason, TunnelState};
use crate::vault::{
    ActivityDecision, CloudCredentials, NewActivity, Vault, VaultError, VaultErrorKind,
};

use super::Waker;
use super::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
use crate::node::backend::NodeBackend;
use crate::node::{
    CloudAgentView, ConnectRouteStatus, Node, NodeOptions, NodeStatus, PublicRoute, connect_name,
};
use crate::questions::{
    ConnectAnswer, ConnectApplied, ConnectDecision, ConnectEnd, PendingConnectCard,
};

/// The frames of a window in use compare the node with the vault at most this often.
const SYNC_INTERVAL: Duration = Duration::from_secs(1);
/// With no other frame, an unlocked vault is compared again after this long. The node
/// changes only through the window (a start, a stop, the route check below, and
/// [`DesktopApp::node_changed`], which wakes the window), so this only catches a vault
/// change that nothing reported. It is not a poll that keeps the window busy.
pub(crate) const IDLE_SYNC_INTERVAL: Duration = Duration::from_secs(10);
/// How often a running node checks its route (tailnet name, Funnel handler).
const MAINTAIN_INTERVAL: Duration = Duration::from_secs(60);
/// A start that failed because Tailscale was not up (or a port was taken) is tried again
/// after this long.
pub(crate) const RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// While Bouncer > Agents shows, the remote access block is read again this often (on a
/// worker thread: it runs the Tailscale command line).
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) const ACCESS_READ_INTERVAL: Duration = Duration::from_secs(10);
/// A start of the node on a worker thread.
struct Starting {
    /// The vault session that it was made for.
    epoch: [u8; 32],
    /// The message of the node error when it fails.
    task: Task<Result<(), String>>,
}

/// The remote access block and the remote agents as the last read on a worker thread saw
/// them. The pages draw this copy; a frame never runs the Tailscale command line.
#[derive(Default)]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct AccessCache {
    /// `None` until the first read ends.
    pub(crate) status: Option<NodeStatus>,
    pub(crate) agents: Vec<CloudAgentView>,
    pub(crate) reading: Option<Task<(NodeStatus, Vec<CloudAgentView>)>>,
    pub(crate) read_at: Option<Instant>,
    /// A change of the owner: read again at once.
    pub(crate) stale: bool,
    /// How many reads started (a test counts them).
    pub(crate) reads: u64,
}

/// The node of the window.
#[derive(Default)]
pub(crate) struct NodeFlows {
    /// `None`: this build has no node (tests, the demo).
    pub(crate) node: Option<Arc<Node>>,
    /// A start on its way, for the vault session it was made for.
    starting: Option<Starting>,
    /// A route check on its way.
    maintaining: Option<Task<bool>>,
    /// The vault session that the running node serves.
    pub(crate) running_for: Option<[u8; 32]>,
    /// A start that failed, for that vault session, and why.
    pub(crate) failed: Option<([u8; 32], String)>,
    /// When that start failed, if it can be tried again by itself (`Node::retry_soon`).
    pub(crate) retry_at: Option<Instant>,
    synced_at: Option<Instant>,
    /// The vault session of the last comparison: a new one is compared at once.
    synced_epoch: Option<[u8; 32]>,
    maintained_at: Option<Instant>,
    /// The connect requests that the window gave the questions lane: id, and when each
    /// ends on the node.
    posted: BTreeMap<String, u64>,
    /// The questions lane has the handler of the iPhone answers to connect cards.
    connect_hooked: bool,
    /// The node wakes the window when its connect requests change.
    connects_wake: bool,
    /// The remote access block, read on a worker thread.
    pub(crate) access: AccessCache,
    native: OnceLock<NativeNode>,
}

impl NodeFlows {
    /// The node of the product, for `backend` (the embedded relay of the app crate). Its
    /// "Apassy Connect" route signs in with `connect`, the one account session of the
    /// app (plan s7 units M4 and M5b).
    pub(crate) fn platform(
        backend: Option<Arc<dyn NodeBackend>>,
        connect: Arc<crate::connect::AccountSession>,
        vault: &crate::broker::SharedVault,
        data_dir: &std::path::Path,
    ) -> Self {
        #[cfg(debug_assertions)]
        if let Some(options) = test_nodes()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(data_dir)
        {
            let node = Node::new(options);
            let connect = test_connects()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(data_dir);
            node.set_connect(connect);
            return Self {
                node: Some(Arc::new(node)),
                ..Self::default()
            };
        }
        let node = backend.map(|backend| {
            let mut options = NodeOptions::platform(backend, vault);
            options.data_dir = data_dir.join("node");
            Arc::new(Node::new(options))
        });
        if let Some(node) = &node {
            node.set_connect(Some(crate::node::tunnel::ConnectSetup::for_session(
                connect,
            )));
            // Before any vault opens: a start waits for it (the start lock).
            let node = Arc::clone(node);
            let _ = std::thread::Builder::new()
                .name("apassy-node-route".to_owned())
                .spawn(move || node.clear_stale_route());
        }
        Self {
            node,
            ..Self::default()
        }
    }

    /// A node service of the tests.
    #[cfg(test)]
    pub(crate) fn with_node(node: Arc<Node>) -> Self {
        Self {
            node: Some(node),
            ..Self::default()
        }
    }
}

impl Host {
    /// The node service, for Bouncer > Agents. `None`: this build has no node.
    pub fn cloud_node(&self) -> Option<Arc<Node>> {
        self.node.node.clone()
    }

    /// True while the node runs.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn node_running(&self) -> bool {
        self.node
            .node
            .as_ref()
            .is_some_and(|node| node.is_running())
    }

    /// The owner changed something of the cloud agents (the route, an agent): compare
    /// at the next frame, which this asks for, and try a failed start again.
    pub fn node_changed(&mut self) {
        if let Some(native) = self.node.native.get() {
            native.control.refresh();
        }
        self.node.synced_at = None;
        self.node.failed = None;
        self.node.retry_at = None;
        self.node.access.stale = true;
        (self.waker)(Topic::Agents);
    }

    /// Try a start that failed again.
    pub fn retry_node(&mut self) {
        self.node_changed();
    }

    /// What the open vault wants of `node`: the session that wants a start (the route
    /// on), and the session in which a running node may go on (the route on;
    /// a node that serves an earlier session of the same file takes the new one).
    fn node_wanted(&self, node: &Node) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        self.session
            .with_vault(|vault| {
                let allowed = node.may_run_here(vault);
                if allowed.is_some() && node.serves().is_some() && node.serves() != allowed {
                    node.adopt(vault);
                }
                (node.wanted_here(vault), allowed)
            })
            .unwrap_or((None, None))
    }

    /// Start or stop the node so that it matches the vault. See the module text.
    pub(crate) fn sync_node(&mut self, schedule: &mut impl FnMut(Duration)) {
        let Some(node) = self.node.node.clone() else {
            return;
        };
        if self.node.native.get().is_some() {
            self.sync_native_node(&node, schedule);
            return;
        }
        if let Some(Starting { epoch, task }) = &self.node.starting {
            let epoch = *epoch;
            match task.poll() {
                TaskPoll::Waiting => {
                    schedule(Duration::from_millis(200));
                    return;
                }
                TaskPoll::Done(Ok(())) => self.node.running_for = Some(epoch),
                TaskPoll::Done(Err(message)) => {
                    self.node.failed = Some((epoch, message));
                    self.node.retry_at = node
                        .retry_in(RETRY_INTERVAL)
                        .map(|wait| Instant::now() + wait);
                }
                TaskPoll::Lost => {
                    self.node.failed = Some((epoch, "The node did not start.".to_owned()));
                }
            }
            self.node.starting = None;
        }
        self.poll_maintain(&node, schedule);
        // Each frame: the node wakes the window when its connect requests change
        // (`Node::set_on_connects_change`), and this reads memory only.
        self.sync_connects(&node);
        // A frame between two comparisons asks for no frame of its own: a new vault
        // session (an unlock, another vault) is compared at once, and the idle look below
        // catches a change that no frame reported.
        let epoch = self.session.epoch();
        if epoch == self.node.synced_epoch
            && self
                .node
                .synced_at
                .is_some_and(|at| at.elapsed() < SYNC_INTERVAL)
        {
            return;
        }
        self.node.synced_at = Some(Instant::now());
        self.node.synced_epoch = epoch;
        if epoch.is_some() {
            schedule(IDLE_SYNC_INTERVAL);
        }
        // What runs decides, not what the window started: the node can stop by itself
        // (the route went off, the tailnet name changed).
        let (wanted, allowed) = self.node_wanted(&node);
        let serves = node.serves();
        if serves.is_some() && serves != allowed {
            self.stop_node();
        } else if serves.is_some() {
            self.node.running_for = serves;
            return;
        } else {
            self.node.running_for = None;
        }
        let Some(epoch) = wanted else {
            return;
        };
        if let Some(at) = self.node.retry_at {
            if Instant::now() >= at {
                // Tailscale may be up now: try the start again.
                self.node.failed = None;
                self.node.retry_at = None;
            } else {
                schedule(at.saturating_duration_since(Instant::now()));
            }
        }
        if self
            .node
            .failed
            .as_ref()
            .is_some_and(|(failed, _)| *failed == epoch)
        {
            return;
        }
        let BrokerState::Running(broker) = &self.broker else {
            self.node.failed = Some((
                epoch,
                "The agent broker is not running, so the node does not start.".to_owned(),
            ));
            return;
        };
        let context = broker.context();
        let vault = self.session.shared_vault();
        let starter = Arc::clone(&node);
        self.node.starting = Some(Starting {
            epoch,
            task: Task::spawn_waking(&self.waker, Topic::Agents, move || {
                starter
                    .start(&vault, context)
                    .map_err(|error| error.message)
            }),
        });
    }

    /// Check the route of a running node once a minute, on a worker thread.
    fn poll_maintain(&mut self, node: &Arc<Node>, schedule: &mut impl FnMut(Duration)) {
        if let Some(task) = &self.node.maintaining {
            match task.poll() {
                TaskPoll::Waiting => return,
                TaskPoll::Done(stopped) => {
                    if stopped {
                        // Started again at the next comparison, with the new origin.
                        self.node.running_for = None;
                        self.node.synced_at = None;
                    }
                }
                TaskPoll::Lost => {}
            }
            self.node.maintaining = None;
        }
        if self.node.running_for.is_none() {
            return;
        }
        if let Some(at) = self.node.maintained_at {
            let since = at.elapsed();
            if since < MAINTAIN_INTERVAL {
                // The window wakes for the next check, also while it is minimized.
                schedule(MAINTAIN_INTERVAL - since);
                return;
            }
        }
        self.node.maintained_at = Some(Instant::now());
        let node = Arc::clone(node);
        self.node.maintaining = Some(Task::spawn_waking(&self.waker, Topic::Agents, move || {
            node.maintain()
        }));
    }

    /// Save the remote session audit while the native vault is still open.
    pub(crate) fn record_remote_sessions_before_lock(&self) {
        if self.node.native.get().is_some()
            && let Some(node) = &self.node.node
        {
            node.record_sessions_before_lock();
        }
    }

    /// Stop the node now. See the module text. A start on its way gives up.
    pub(crate) fn stop_node(&mut self) {
        if let Some(native) = self.node.native.get_mut() {
            native.control.route_revision.fetch_add(1, Ordering::SeqCst);
            native.control.refresh();
            native.stop(&self.waker);
            return;
        }
        self.node.starting = None;
        self.node.running_for = None;
        self.node.failed = None;
        self.node.retry_at = None;
        self.node.synced_at = None;
        self.node.synced_epoch = None;
        if let Some(node) = &self.node.node {
            node.stop();
        }
    }

    /// Give the questions lane the new connect requests of the node and the end of each
    /// one that it no longer has. See the module text.
    fn sync_connects(&mut self, node: &Arc<Node>) {
        if !self.node.connects_wake {
            let wake = self.waker.clone();
            node.set_on_connects_change(move || wake(Topic::Questions));
            self.node.connects_wake = true;
        }
        let ends = node.take_connect_ends();
        let Some(questions) = self.questions.as_ref() else {
            self.node.posted.clear();
            return;
        };
        if !self.node.connect_hooked {
            let answering = Arc::clone(node);
            let vault = self.session.shared_vault();
            questions
                .set_on_connect_answer(move |answer| answer_connect(&answering, &vault, answer));
            self.node.connect_hooked = true;
        }
        let pending = node.pending_connects();
        let mac_name = card_text(&crate::sync::device_name());
        for connect in &pending {
            if self.node.posted.contains_key(&connect.id) {
                continue;
            }
            // A request that ends within seconds, or of a form that the card does not
            // take, stays on this Mac (the lane says why in its view).
            let _ = questions.post_connect(PendingConnectCard {
                id: connect.id.clone(),
                client_name: card_text(&connect_name(connect)),
                mac_name: mac_name.clone(),
                code: connect.code.clone(),
                expires_at: connect.expires_at,
                redirect_host: (!connect.redirect_host.is_empty())
                    .then(|| connect.redirect_host.clone()),
            });
            self.node
                .posted
                .insert(connect.id.clone(), connect.expires_at);
        }
        let mut ends: BTreeMap<String, ConnectEnd> = ends.into_iter().collect();
        let now = unix_now();
        let gone: Vec<(String, u64)> = self
            .node
            .posted
            .iter()
            .filter(|(id, _)| !pending.iter().any(|connect| &connect.id == *id))
            .map(|(id, at)| (id.clone(), *at))
            .collect();
        for (id, expires_at) in gone {
            let end = ends.remove(&id).unwrap_or(if expires_at <= now {
                ConnectEnd::Expired
            } else {
                ConnectEnd::Withdrawn
            });
            questions.end_connect(&id, end);
            self.node.posted.remove(&id);
        }
        // Decided on this Mac while the node still listed them: the lane takes the first
        // end of each, so the later "gone" end changes nothing.
        for (id, end) in ends {
            questions.end_connect(&id, end);
        }
    }
}
/// The answer of an iPhone to a connect card, after the questions lane checked it (an
/// Allow is signed with the Face ID answer key of the iPhone): decide the request on the
/// node. A request that the node no longer has, or that it cannot decide, is
/// `NotPending`: the lane then settles with the end that this Mac gives it.
fn answer_connect(node: &Node, vault: &SharedVault, answer: &ConnectAnswer) -> ConnectApplied {
    let decided = match answer.decision {
        ConnectDecision::Allow => node
            .allow_connect_on(vault, &answer.id, Some(&answer.device_name))
            .map(drop),
        ConnectDecision::Deny => node.deny_connect(&answer.id),
    };
    if decided.is_ok() {
        ConnectApplied::Applied
    } else {
        ConnectApplied::NotPending
    }
}

/// The longest text of a connect card field (contract relay-questions-v1 section 7.4).
const MAX_CARD_NAME_BYTES: usize = 64;

fn card_text(text: &str) -> String {
    let mut end = text.len().min(MAX_CARD_NAME_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].trim().to_owned()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Epoch = [u8; 32];
const NATIVE_ACCESS_READ_INTERVAL: Duration = Duration::from_secs(60);
/// While the Agents page shows, the state of the Connect tunnel is compared this often.
const TUNNEL_WATCH_INTERVAL: Duration = Duration::from_secs(1);

#[derive(PartialEq, Eq)]
struct NativeAccess {
    status: Option<NodeStatus>,
    agents: Vec<RemoteAgent>,
}

/// The native shell gets a copy of the last worker result. A new vault session
/// never uses a copy from the previous session.
#[derive(Default)]
pub struct RemoteSnapshot {
    pub available: bool,
    pub unlocked: bool,
    pub route_on: bool,
    pub starting: bool,
    /// The node serves the route of the agents. On Connect it can be true without an
    /// address.
    pub running: bool,
    /// An address that works now: on Connect only while the tunnel is on with a public
    /// certificate.
    pub address: Option<String>,
    pub status: Option<NodeStatus>,
    pub failure: Option<String>,
    /// The code of the node error of `failure`.
    pub failure_code: Option<String>,
    pub agents: Vec<RemoteAgent>,
    /// Funnel or Connect, never both. `None`: the owner chose none and remote access is off.
    pub route: Option<PublicRoute>,
    pub connect: Option<ConnectRouteStatus>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RemoteAgent {
    pub id: u64,
    pub name: String,
    pub last_used_at: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    epoch: Epoch,
    route_on: bool,
    /// The setting, or a pairing in progress (`Node::tailnet_wanted`).
    tailnet_on: bool,
    /// The node serves the paired devices through Connect (`Node::devices_wanted`).
    devices: bool,
}

/// A start on its way.
struct NativeStart {
    revision: u64,
    /// The `retry_revision` that it answers ([`RemoteControl::wake_node`]).
    retry: u64,
    task: Task<Result<(), NodeError>>,
}

/// A start that failed, and when it is tried again by itself.
struct NativeFailure {
    error: NodeError,
    retry_at: Option<Instant>,
}

/// The native lifecycle uses one start or stop at a time. A stop can cancel a
/// start, but the next start waits for both tasks to finish.
struct NativeNode {
    control: Arc<RemoteControl>,
    target: Option<Target>,
    revision: u64,
    starting: Option<NativeStart>,
    stopping: Option<Task<()>>,
    maintaining: Option<Task<bool>>,
    maintained_at: Option<Instant>,
    failed: Option<NativeFailure>,
    /// Why the last start failed, until one succeeds or the target changes: `failed` goes
    /// with each new try.
    problem: Option<NodeError>,
    access: Option<NativeAccess>,
    reading: Option<Task<NativeAccess>>,
    read_at: Option<Instant>,
    read_revision: u64,
    retry_revision: u64,
    /// The tunnel as the shell last heard of it: it changes without a read.
    tunnel: Option<(TunnelState, CertState, Option<ConnectReason>)>,
}

impl NativeNode {
    fn new(node: Option<Arc<Node>>, waker: Waker) -> Self {
        Self {
            control: Arc::new(RemoteControl {
                node,
                waker,
                route_revision: AtomicU64::new(0),
                read_revision: AtomicU64::new(0),
                retry_revision: AtomicU64::new(0),
                closing: AtomicBool::new(false),
                page_visible: AtomicBool::new(false),
                active: AtomicBool::new(false),
                attempt: AtomicU64::new(1),
                failure: Mutex::new(None),
                settled: AtomicU64::new(0),
            }),
            target: None,
            revision: 0,
            starting: None,
            stopping: None,
            maintaining: None,
            maintained_at: None,
            failed: None,
            problem: None,
            access: None,
            reading: None,
            read_at: None,
            read_revision: 0,
            retry_revision: 0,
            tunnel: None,
        }
    }

    /// Tell the shell when the tunnel or its certificate changed. Reads no network.
    fn watch_tunnel(&mut self, node: &Node, waker: &Waker) {
        let tunnel = node
            .connect_status()
            .tunnel
            .map(|tunnel| (tunnel.state, tunnel.certificate, tunnel.reason));
        if self.tunnel != tunnel {
            self.tunnel = tunnel;
            waker(Topic::Remote);
            waker(Topic::Devices);
        }
    }

    /// Keep the end of a start for Settings > Devices.
    fn note_problem(&mut self, problem: Option<&NodeError>, waker: &Waker) {
        if self.problem.as_ref() != problem {
            self.problem = problem.cloned();
            waker(Topic::Devices);
        }
    }

    fn stop(&mut self, waker: &Waker) {
        self.failed = None;
        self.note_problem(None, waker);
        self.access = None;
        self.read_at = None;
        self.maintained_at = None;
        if let Some(node) = self.control.node.clone()
            && self.stopping.is_none()
            && (self.starting.is_some() || node.is_running())
        {
            let control = self.control.clone();
            self.stopping = Some(Task::spawn_waking(waker, Topic::Remote, move || {
                control.stop(&node);
            }));
        }
    }

    fn read(&mut self, vault: &SharedVault, route_on: bool, waker: &Waker) {
        let revision = self.control.read_revision.load(Ordering::SeqCst);
        if let Some(task) = &self.reading {
            match task.poll() {
                TaskPoll::Waiting => return,
                TaskPoll::Done(snapshot) if self.read_revision == revision => {
                    let changed = self.access.as_ref() != Some(&snapshot);
                    self.access = Some(snapshot);
                    if changed {
                        waker(Topic::Remote);
                    }
                }
                TaskPoll::Done(_) | TaskPoll::Lost => {}
            }
            self.reading = None;
            self.read_at = Some(Instant::now());
        }
        if self.read_revision != revision
            || self
                .read_at
                .is_none_or(|at| at.elapsed() >= NATIVE_ACCESS_READ_INTERVAL)
        {
            let Some(node) = self.control.node.clone() else {
                return;
            };
            let vault = Arc::clone(vault);
            let control = self.control.clone();
            self.read_revision = revision;
            self.reading = Some(Task::spawn_waking(waker, Topic::Remote, move || {
                let status = (route_on || control.page_visible.load(Ordering::SeqCst))
                    .then(|| node.status(&vault));
                let agents = vault
                    .lock()
                    .ok()
                    .and_then(|vault| vault.as_ref()?.cloud_agents().ok())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|agent| RemoteAgent {
                        id: agent.agent_id,
                        name: agent.name,
                        last_used_at: agent.last_used_at,
                    })
                    .collect();
                NativeAccess { status, agents }
            }));
        }
    }
}

/// Work shared between the native host poller and its remote operations.
pub struct RemoteControl {
    node: Option<Arc<Node>>,
    waker: Waker,
    route_revision: AtomicU64,
    read_revision: AtomicU64,
    retry_revision: AtomicU64,
    closing: AtomicBool,
    page_visible: AtomicBool,
    // Node::is_running becomes false before the worker removes Funnel.
    active: AtomicBool,
    attempt: AtomicU64,
    /// The last start that failed, with the `retry_revision` that it answered.
    failure: Mutex<Option<(u64, NodeError)>>,
    /// The `retry_revision` before the last comparison that found the node running with
    /// all that the vault wants, and no stop or start on its way.
    settled: AtomicU64,
}

impl RemoteControl {
    pub(crate) fn node(&self) -> Option<Arc<Node>> {
        self.node.clone()
    }

    /// Ask the poller to compare the node with the vault now, and to try a start that
    /// failed again. A running node goes on: it stops only when what it must serve
    /// changed. The result is for [`Self::failure_after`].
    pub(crate) fn wake_node(&self) -> u64 {
        let wake = self.retry_revision.fetch_add(1, Ordering::SeqCst) + 1;
        self.refresh();
        wake
    }

    /// Why the last start failed, when it began after the call [`Self::wake_node`] that
    /// gave `wake`: an earlier failure says nothing about this one.
    pub(crate) fn failure_after(&self, wake: u64) -> Option<NodeError> {
        lock(&self.failure)
            .as_ref()
            .filter(|(answers, _)| *answers >= wake)
            .map(|(_, error)| error.clone())
    }

    /// The node that runs is the one that the vault wants since the call
    /// [`Self::wake_node`] that gave `wake`: it does not stop or start again for a change
    /// before that call.
    pub(crate) fn settled_after(&self, wake: u64) -> bool {
        self.settled.load(Ordering::SeqCst) >= wake
    }

    fn note_start(&self, answers: u64, failure: Option<&NodeError>) {
        *lock(&self.failure) = failure.map(|error| (answers, error.clone()));
    }

    fn refresh(&self) {
        self.read_revision.fetch_add(1, Ordering::SeqCst);
        (self.waker)(Topic::Remote);
    }

    pub fn set_page_visible(&self, visible: bool) {
        if self.page_visible.swap(visible, Ordering::SeqCst) != visible && visible {
            self.refresh();
        }
    }

    fn current(&self, revision: u64) -> bool {
        !self.closing.load(Ordering::SeqCst)
            && self.route_revision.load(Ordering::SeqCst) == revision
    }

    fn stop(&self, node: &Node) {
        node.stop();
        self.active.store(false, Ordering::SeqCst);
    }

    /// Cancel pending starts before the poller stops. Give an active node the
    /// existing Tailscale command timeout to finish its stop, off the Host lock.
    pub fn shutdown(&self) {
        if self.closing.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(node) = self.node.clone() else {
            return;
        };
        let running = node.is_running() || self.active.load(Ordering::SeqCst);
        let (done, completion) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("apassy-node-shutdown".to_owned())
            .spawn(move || {
                node.stop();
                let _ = done.send(());
            });
        if running && worker.is_ok() {
            let _ = completion.recv_timeout(Duration::from_secs(10));
        }
    }
}

impl Host {
    /// Enable native lifecycle handling before the Mac core starts its poller.
    pub fn remote_control(&self) -> Arc<RemoteControl> {
        Arc::clone(
            &self
                .node
                .native
                .get_or_init(|| NativeNode::new(self.cloud_node(), self.waker.clone()))
                .control,
        )
    }

    /// The control of this Mac's node for a pairing with it. `None`: this build has no
    /// node, or no native lifecycle runs it.
    pub(super) fn pairing_control(&self) -> Option<Arc<RemoteControl>> {
        self.node
            .native
            .get()
            .map(|native| Arc::clone(&native.control))
            .filter(|control| control.node.is_some())
    }

    /// Why the paired devices cannot reach this Mac's node now: its last start failed, or
    /// it runs without Tailscale and Connect refuses it. `None`: it serves them, or it is
    /// on its way.
    pub(super) fn devices_failure(&self) -> Option<NodeError> {
        let epoch = self.session.epoch()?;
        let native = self.node.native.get()?;
        native.target.filter(|target| target.epoch == epoch)?;
        let node = self.node.node.as_ref()?;
        if node.serves() == Some(epoch) {
            let reason = node.connect_status().tunnel?.reason?;
            return (!node.tailnet_running()).then(|| NodeError::new(reason.code(), ""));
        }
        // These pass by themselves within seconds.
        native
            .problem
            .clone()
            .filter(|error| !matches!(error.code.as_str(), "connect_not_ready" | "node_stopped"))
    }

    pub fn remote_snapshot(&self) -> RemoteSnapshot {
        let epoch = self.session.epoch();
        let available = self.node.node.is_some();
        let Some(native) = self.node.native.get() else {
            return RemoteSnapshot {
                available,
                ..RemoteSnapshot::default()
            };
        };
        let Some(target) = native.target.filter(|target| Some(target.epoch) == epoch) else {
            return RemoteSnapshot {
                available,
                unlocked: epoch.is_some(),
                ..RemoteSnapshot::default()
            };
        };
        let status = native
            .access
            .as_ref()
            .and_then(|access| access.status.clone());
        let agents = native
            .access
            .as_ref()
            .map(|access| access.agents.clone())
            .unwrap_or_default();
        let serving = self.node.node.as_ref().filter(|node| {
            target.route_on
                && native.starting.is_none()
                && native.stopping.is_none()
                && node.serves() == epoch
        });
        let address = serving.and_then(|node| node.remote_mcp_url());
        let connect = self.node.node.as_ref().map(|node| node.connect_status());
        let route = match self.node.node.as_ref().and_then(|node| node.public_route()) {
            // Both routes run: name the one whose address the shell shows.
            Some(PublicRoute::Both) => {
                let on_connect = address.as_ref().is_some_and(|address| {
                    connect
                        .as_ref()
                        .and_then(|connect| connect.public_name.as_ref())
                        .is_some_and(|name| *address == format!("https://{name}/mcp"))
                });
                Some(if on_connect {
                    PublicRoute::Connect
                } else {
                    PublicRoute::Funnel
                })
            }
            None if target.route_on => Some(PublicRoute::Funnel),
            route => route,
        };
        // The public name works for an agent only through an open tunnel, and with a
        // certificate that the agent accepts.
        let (running, address) = if route == Some(PublicRoute::Connect) {
            let reachable = connect
                .as_ref()
                .and_then(|connect| connect.tunnel.as_ref())
                .is_some_and(|tunnel| {
                    tunnel.state == TunnelState::On
                        && matches!(tunnel.certificate, CertState::Valid { .. })
                });
            (
                serving.is_some_and(|node| node.agents_on_connect()),
                address.filter(|_| reachable),
            )
        } else {
            (address.is_some(), address)
        };
        RemoteSnapshot {
            available,
            unlocked: true,
            route_on: target.route_on,
            starting: target.route_on && native.starting.is_some() && native.stopping.is_none(),
            running,
            address,
            status,
            failure: native
                .failed
                .as_ref()
                .map(|failed| failed.error.message.clone()),
            failure_code: native
                .failed
                .as_ref()
                .map(|failed| failed.error.code.clone()),
            agents,
            route,
            connect,
        }
    }

    fn sync_native_node(&mut self, node: &Arc<Node>, schedule: &mut impl FnMut(Duration)) {
        let control = self.remote_control();
        if control.closing.load(Ordering::SeqCst) {
            return;
        }
        self.sync_connects(node);
        let vault = self.session.shared_vault();
        // Before the target: what changed before a wake is in the comparison for it.
        let retry_revision = control.retry_revision.load(Ordering::SeqCst);
        let (target, revision) = self
            .session
            .with_vault(|vault| {
                node.release_tailnet(vault);
                let setting = (!vault.is_locked())
                    .then(|| vault.cloud_node_setting().ok())
                    .flatten();
                let target = setting.map(|setting| Target {
                    epoch: vault.epoch(),
                    route_on: setting.route_on,
                    tailnet_on: node.tailnet_wanted(vault),
                    devices: node.devices_wanted(vault),
                });
                (target, control.route_revision.load(Ordering::SeqCst))
            })
            .unwrap_or_default();
        let native = self.node.native.get_mut().expect("native lifecycle");
        if native.target != target || native.revision != revision {
            let epoch_only = native.revision == revision
                && native.starting.is_none()
                && native.stopping.is_none()
                && matches!((native.target, target), (Some(old), Some(new))
                    if old.epoch != new.epoch && Target { epoch: new.epoch, ..old } == new);
            let adopted =
                epoch_only && self.session.with_vault(|vault| node.adopt(vault)) == Some(true);
            if adopted {
                native.access = None;
                native.read_at = None;
            } else {
                native.stop(&self.waker);
            }
            control.refresh();
            native.target = target;
            native.revision = revision;
        }
        if let Some(task) = &native.stopping
            && !matches!(task.poll(), TaskPoll::Waiting)
        {
            native.stopping = None;
            control.refresh();
        }
        if let Some(start) = &native.starting {
            let error = match start.task.poll() {
                TaskPoll::Waiting => return schedule(Duration::from_millis(200)),
                TaskPoll::Done(result) => result.err(),
                TaskPoll::Lost => Some(NodeError::new("node_failed", "The node did not start.")),
            };
            let accept =
                start.revision == revision && native.stopping.is_none() && target.is_some();
            let answers = start.retry;
            native.starting = None;
            if accept {
                control.note_start(answers, error.as_ref());
                native.note_problem(error.as_ref(), &self.waker);
                match error {
                    Some(error) => {
                        tracing::warn!(code = %error.code, "The node did not start.");
                        native.failed = Some(NativeFailure {
                            error,
                            retry_at: node
                                .retry_in(RETRY_INTERVAL)
                                .map(|wait| Instant::now() + wait),
                        });
                    }
                    None if node.is_running() => tracing::info!("The node started."),
                    None => {}
                }
            }
            control.refresh();
        }
        if native.stopping.is_some() {
            return schedule(Duration::from_millis(200));
        }
        let Some(target) = target else { return };
        if native.retry_revision != retry_revision {
            native.failed = None;
            native.retry_revision = retry_revision;
        }
        if let Some(task) = &native.maintaining {
            match task.poll() {
                TaskPoll::Waiting => return schedule(Duration::from_millis(200)),
                TaskPoll::Done(true) => {
                    control.active.store(false, Ordering::SeqCst);
                    control.refresh();
                }
                TaskPoll::Done(false) | TaskPoll::Lost => {}
            }
            native.maintaining = None;
        }
        native.read(&vault, target.route_on, &self.waker);
        schedule(NATIVE_ACCESS_READ_INTERVAL);
        native.watch_tunnel(node, &self.waker);
        if node.is_running() {
            control.settled.store(retry_revision, Ordering::SeqCst);
            if native.tunnel.is_some() && control.page_visible.load(Ordering::SeqCst) {
                schedule(TUNNEL_WATCH_INTERVAL);
            }
            if native
                .maintained_at
                .is_none_or(|at| at.elapsed() >= MAINTAIN_INTERVAL)
            {
                native.maintained_at = Some(Instant::now());
                let node = node.clone();
                native.maintaining =
                    Some(Task::spawn_waking(&self.waker, Topic::Remote, move || {
                        node.maintain()
                    }));
            }
            return;
        }
        if !target.route_on && !target.tailnet_on && !target.devices {
            return;
        }
        if let Some(failed) = &native.failed {
            let Some(at) = failed.retry_at else {
                return;
            };
            let wait = at.saturating_duration_since(Instant::now());
            if !wait.is_zero() {
                return schedule(wait);
            }
            native.failed = None;
        }
        let BrokerState::Running(broker) = &self.broker else {
            // The service can start after the unlock: look again.
            let error = NodeError::new(
                "service_off",
                "Apassy’s agent service is off. Start the service, then check again.",
            );
            tracing::warn!(code = %error.code, "The node did not start.");
            control.note_start(retry_revision, Some(&error));
            native.note_problem(Some(&error), &self.waker);
            native.failed = Some(NativeFailure {
                error,
                retry_at: Some(Instant::now() + RETRY_INTERVAL),
            });
            control.refresh();
            return schedule(RETRY_INTERVAL);
        };
        let context = broker.context();
        let node = node.clone();
        // Set this before the worker enters Node::start. Funnel can be on before
        // Node::is_running becomes true.
        control.active.store(true, Ordering::SeqCst);
        native.starting = Some(NativeStart {
            revision,
            retry: retry_revision,
            task: Task::spawn_waking(&self.waker, Topic::Remote, move || {
                let current = || {
                    control.current(revision)
                        && with_epoch(&vault, target.epoch, |vault| {
                            vault
                                .cloud_node_setting()
                                .is_ok_and(|setting| setting.route_on == target.route_on)
                                && node.tailnet_wanted(vault) == target.tailnet_on
                                && node.devices_wanted(vault) == target.devices
                        })
                        .unwrap_or(false)
                };
                if !current() {
                    control.active.store(false, Ordering::SeqCst);
                    return Ok(());
                }
                let result = node.start(&vault, context);
                if result.is_err() {
                    control.active.store(false, Ordering::SeqCst);
                }
                if !current() {
                    control.stop(&node);
                    return Ok(());
                }
                result
            }),
        });
        (self.waker)(Topic::Remote);
    }

    pub fn remote_request(&self) -> Result<RemoteRequest, NodeError> {
        let control = self.remote_control();
        if control.node.is_none() {
            return Err(NodeError::new(
                "unavailable",
                "Remote access is unavailable.",
            ));
        }
        let epoch = self
            .session
            .epoch()
            .ok_or_else(|| NodeError::new("vault_locked", "Unlock the vault first."))?;
        let revision = control.route_revision.load(Ordering::SeqCst);
        Ok(RemoteRequest {
            control,
            gate: self.owner_gate(),
            vault: self.session.shared_vault(),
            epoch,
            revision,
            changing_node: self
                .node
                .native
                .get()
                .is_some_and(|native| native.starting.is_some() || native.stopping.is_some()),
        })
    }
}

/// Operations carry the original vault epoch across the owner check and worker calls.
pub struct RemoteRequest {
    control: Arc<RemoteControl>,
    gate: OwnerGate,
    vault: SharedVault,
    epoch: Epoch,
    revision: u64,
    changing_node: bool,
}

fn changed() -> NodeError {
    NodeError::new("changed", "The vault or the remote access setting changed.")
}

fn credential_error(error: VaultError) -> NodeError {
    match error.kind() {
        VaultErrorKind::Conflict => NodeError::new("changed", "The credential list changed."),
        VaultErrorKind::NotFound => NodeError::new("not_found", "This remote agent is gone."),
        VaultErrorKind::InvalidInput => {
            NodeError::new("invalid_input", "Check the selected credentials.")
        }
        _ => NodeError::new("vault_error", "Apassy cannot access the credential list."),
    }
}

fn with_epoch<T>(
    slot: &SharedVault,
    epoch: Epoch,
    action: impl FnOnce(&mut Vault) -> T,
) -> Option<T> {
    let mut slot = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    slot.as_mut()
        .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
        .map(action)
}

impl RemoteRequest {
    fn is_current(&self) -> bool {
        self.control.current(self.revision) && with_epoch(&self.vault, self.epoch, |_| ()).is_some()
    }

    /// Refuse Connect without an account: it would only turn a working Funnel off.
    fn check_route(&self, route: PublicRoute) -> Result<(), NodeError> {
        let node = self.control.node.as_ref().expect("request has a node");
        if route != PublicRoute::Funnel && !node.connect_status().available {
            return Err(NodeError::new(
                "no_account",
                "This Mac has no Apassy Connect account.",
            ));
        }
        Ok(())
    }

    fn save_route(&self, route: PublicRoute) -> Result<(), NodeError> {
        self.control
            .node
            .as_ref()
            .expect("request has a node")
            .save_public_route(route)
    }

    /// Choose the public route. Remote access stays on or off, so this needs no owner
    /// check: turning it on needed one, and each agent still asks the owner. A running
    /// node starts again on the new route.
    pub fn choose(&self, route: PublicRoute) -> Result<(), NodeError> {
        self.check_route(route)?;
        with_epoch(&self.vault, self.epoch, |_| {
            if !self.control.current(self.revision) {
                return Err(changed());
            }
            self.save_route(route)?;
            self.control.route_revision.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .ok_or_else(changed)??;
        self.control.refresh();
        Ok(())
    }

    /// Turn remote access on, on `route` when the owner chose one.
    pub fn on(
        self,
        prompt: &Arc<OwnerPrompt>,
        route: Option<PublicRoute>,
    ) -> Result<(), NodeError> {
        if let Some(route) = route {
            self.check_route(route)?;
        }
        let action = OwnerAction::TurnOnRemoteAccess;
        let mut proof = self.authorize(prompt, &action)?;
        self.set_route(true, |vault| {
            proof
                .check(&action, &vault.epoch())
                .map_err(|refusal| NodeError::new("changed", refusal.message()))?;
            route.map_or(Ok(()), |route| self.save_route(route))
        })?;
        if let Some(seed) = proof.take_window_seed() {
            seed.apply();
        }
        Ok(())
    }

    fn authorize(
        &self,
        prompt: &Arc<OwnerPrompt>,
        action: &OwnerAction,
    ) -> Result<OwnerProof, NodeError> {
        if prompt.busy() {
            return Err(NodeError::new("busy", "An owner check is active."));
        }
        let control = self.control.clone();
        let vault = self.vault.clone();
        let epoch = self.epoch;
        let revision = self.revision;
        let agent = match action {
            OwnerAction::ChangeGrants { agent_id, .. } => Some(*agent_id),
            _ => None,
        };
        let context = Arc::new(PromptContext {
            attempt: control.attempt.fetch_add(1, Ordering::Relaxed),
            subject: "remote",
            question: None,
            item: None,
            deadline: prompt.deadline(),
            still_shown: Box::new(move || {
                control.current(revision)
                    && with_epoch(&vault, epoch, |vault| {
                        agent.is_none_or(|id| vault.cloud_agent_summary(id).is_ok())
                    }) == Some(true)
            }),
        });
        authorize_prompted(
            prompt,
            &self.gate,
            action,
            context.clone(),
            false,
            &AuthCancel::default(),
            || Ok(()),
        )
        .map_err(|error| match error {
            _ if !(context.still_shown)() => changed(),
            OwnerAuthError::Cancelled | OwnerAuthError::TouchIdCancelled => {
                NodeError::new("cancelled", error.message())
            }
            _ => NodeError::new("owner_check_failed", error.message()),
        })
    }

    pub fn credentials(&self, id: u64) -> Result<CloudCredentials, NodeError> {
        with_epoch(&self.vault, self.epoch, |vault| vault.cloud_credentials(id))
            .ok_or_else(changed)?
            .map_err(credential_error)
    }

    pub fn save_credentials(
        &self,
        prompt: &Arc<OwnerPrompt>,
        id: u64,
        seen: &str,
        wanted: &[u64],
    ) -> Result<(), NodeError> {
        let changes = self
            .credentials(id)?
            .changes(seen, wanted)
            .map_err(credential_error)?;
        let needs_check = !changes.add.is_empty();
        let action = OwnerAction::ChangeGrants {
            agent_id: id,
            item_ids: changes.add,
        };
        let mut proof = needs_check
            .then(|| self.authorize(prompt, &action))
            .transpose()?;
        with_epoch(&self.vault, self.epoch, |vault| {
            if !self.control.current(self.revision) {
                return Err(changed());
            }
            if let Some(proof) = &proof {
                proof
                    .check(&action, &vault.epoch())
                    .map_err(|_| changed())?;
            }
            vault
                .save_cloud_credentials(id, seen, wanted)
                .map_err(|error| {
                    if error.kind() == VaultErrorKind::NotFound {
                        changed()
                    } else {
                        credential_error(error)
                    }
                })
        })
        .ok_or_else(changed)??;
        if let Some(seed) = proof.as_mut().and_then(OwnerProof::take_window_seed) {
            seed.apply();
        }
        self.control.refresh();
        if let Some(node) = &self.control.node {
            node.sync_catalog_for_epoch(self.epoch).map_err(|_| {
                NodeError::new(
                    "sync_failed",
                    "Saved in the vault. The running node could not update its list.",
                )
            })?;
        }
        Ok(())
    }

    pub fn off(self) -> Result<(), NodeError> {
        self.set_route(false, |_| Ok(()))
    }

    fn set_route(
        &self,
        on: bool,
        check: impl FnOnce(&Vault) -> Result<(), NodeError>,
    ) -> Result<(), NodeError> {
        with_epoch(&self.vault, self.epoch, |vault| {
            if self.control.closing.load(Ordering::SeqCst) || (on && !self.control.current(self.revision)) {
                return Err(changed());
            }
            check(vault)?;
            let setting = vault.cloud_node_setting().map_err(|_| NodeError::new("vault_error", "Apassy cannot read the route setting."))?;
            vault.set_cloud_route_on(on).map_err(|_| NodeError::new("vault_error", "Apassy cannot save the route setting."))?;
            if setting.route_on != on {
                let connect = self.control.node.as_ref()
                    .is_some_and(|node| node.public_route() == Some(PublicRoute::Connect));
                let (operation, reason) = if on && connect {
                    (crate::node::ACTIVITY_ROUTE_ON, "Remote access is on through Apassy Connect. Each remote run requires your approval.")
                } else if on {
                    (crate::node::ACTIVITY_ROUTE_ON, "Remote access is on through Tailscale Funnel. Each remote run requires your approval.")
                } else {
                    (crate::node::ACTIVITY_ROUTE_OFF, "Remote access is off. Remote agents cannot reach this Mac.")
                };
                let _ = vault.record_activity(&NewActivity {
                    agent_id: None, agent_name: String::new(), item_id: None,
                    operation: operation.to_owned(), decision: ActivityDecision::Allow, reason: reason.to_owned(),
                });
            }
            // Off invalidates an owner check even if the setting was already off.
            self.control.route_revision.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }).ok_or_else(changed)??;
        self.control.refresh();
        Ok(())
    }

    pub fn remove(&self, id: u64) -> Result<bool, NodeError> {
        with_epoch(&self.vault, self.epoch, |vault| {
            let agents = vault.cloud_agents().map_err(|_| NodeError::new("vault_error", "Apassy cannot read the remote agents."))?;
            let agent = agents.into_iter().find(|agent| agent.agent_id == id)
                .ok_or_else(|| NodeError::new("not_found", "Apassy cannot find this remote agent."))?;
            vault.revoke_agent(id).map_err(|_| NodeError::new("vault_error", "Apassy cannot remove this remote agent."))?;
            let _ = vault.record_activity(&NewActivity {
                agent_id: Some(id), agent_name: agent.name.clone(), item_id: None,
                operation: crate::node::ACTIVITY_DISCONNECTED.to_owned(), decision: ActivityDecision::Allow,
                reason: format!("You disconnected {}. Its token stops working, and it must connect again and be allowed.", agent.name),
            });
            Ok(())
        }).ok_or_else(changed)??;
        let mut restart = self.changing_node;
        if let Some(node) = &self.control.node
            && node.serves() == Some(self.epoch)
        {
            let _ = node.sync_catalog();
            // A failed revoke keeps the pending row for the next start. A catalog
            // error after a successful revoke does not keep the row.
            restart |= with_epoch(&self.vault, self.epoch, |vault| {
                vault.pending_cloud_revocations().map_or(true, |pending| {
                    pending.iter().any(|(agent, _)| *agent == id)
                })
            })
            .unwrap_or(false);
        }
        if restart {
            self.control.route_revision.fetch_add(1, Ordering::SeqCst);
        }
        self.control.refresh();
        Ok(restart)
    }

    pub fn retry(&self, port: Option<u16>) -> Result<(), NodeError> {
        if !self.is_current() {
            return Err(changed());
        }
        if let Some(port) = port {
            if self.changing_node {
                return Err(NodeError::new(
                    "busy",
                    "The node still changes state. Try again.",
                ));
            }
            // Node checks the permitted ports and refuses while it runs.
            self.control
                .node
                .as_ref()
                .expect("request has a node")
                .use_funnel_port(port)?;
        }
        if let Some(node) = &self.control.node
            && node.serves() == Some(self.epoch)
        {
            // The public route can fail while a separate route keeps the node running.
            let route_failed = node.remote_mcp_url().is_none()
                && with_epoch(&self.vault, self.epoch, |vault| {
                    vault
                        .cloud_node_setting()
                        .is_ok_and(|setting| setting.route_on)
                }) == Some(true);
            // A tunnel with a reason waits up to 15 minutes: a new start asks Connect now.
            let tunnel_waits = node
                .connect_status()
                .tunnel
                .is_some_and(|tunnel| tunnel.reason.is_some());
            if route_failed || tunnel_waits {
                self.control.route_revision.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.control.retry_revision.fetch_add(1, Ordering::SeqCst);
        self.control.refresh();
        Ok(())
    }
}

#[cfg(debug_assertions)]
fn test_nodes() -> &'static std::sync::Mutex<BTreeMap<std::path::PathBuf, NodeOptions>> {
    static NODES: OnceLock<std::sync::Mutex<BTreeMap<std::path::PathBuf, NodeOptions>>> =
        OnceLock::new();
    NODES.get_or_init(Default::default)
}

#[cfg(debug_assertions)]
type TestConnects = BTreeMap<std::path::PathBuf, crate::node::tunnel::ConnectSetup>;

#[cfg(debug_assertions)]
fn test_connects() -> &'static std::sync::Mutex<TestConnects> {
    static CONNECTS: OnceLock<std::sync::Mutex<TestConnects>> = OnceLock::new();
    CONNECTS.get_or_init(Default::default)
}

/// Give the node of [`register_test_remote_node`] a Connect account.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn register_test_remote_connect(
    data_dir: &std::path::Path,
    setup: crate::node::tunnel::ConnectSetup,
) {
    let old = test_connects()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(data_dir.to_owned(), setup);
    assert!(old.is_none(), "test data directories must be unique");
}

/// Supply local fakes to the next core opened at the given test data directory.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn register_test_remote_node(data_dir: &std::path::Path, options: NodeOptions) {
    assert!(data_dir.is_absolute());
    assert_eq!(options.data_dir, data_dir.join("node"));
    let old = test_nodes()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(data_dir.to_owned(), options);
    assert!(old.is_none(), "test data directories must be unique");
}

#[cfg(test)]
mod credential_tests {
    use super::*;
    use crate::host::owner_prompt::{OwnerPromptEvent, PromptOutcome};
    use crate::vault::{EnvDelivery, Field, ItemDraft, SecretValue};

    #[test]
    fn remote_credentials_detect_binding_and_revision_changes_during_approval() {
        let directory = tempfile::tempdir().unwrap();
        let (mut vault, items) = crate::node::tests::synthetic_vault(&directory);
        let id = vault
            .add_cloud_agent("Remote", &[items.httpbin], 1, 4_000_000_000)
            .unwrap();
        let epoch = vault.epoch();
        let slot = Arc::new(Mutex::new(Some(vault)));
        let request = RemoteRequest {
            control: NativeNode::new(None, Arc::new(|_| {})).control,
            gate: OwnerGate::new(slot.clone(), None),
            vault: slot.clone(),
            epoch,
            revision: 0,
            changing_node: false,
        };
        let (send, events) = mpsc::channel();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            move |event: OwnerPromptEvent<'_>| {
                if let OwnerPromptEvent::Check { check_id, .. } = event {
                    send.send(check_id.to_owned()).unwrap();
                }
            },
        )));
        for binding in [true, false] {
            let seen = request.credentials(id).unwrap().seen;
            std::thread::scope(|scope| {
                let saving =
                    scope.spawn(|| request.save_credentials(&prompt, id, &seen, &[items.stripe]));
                let check = events.recv_timeout(Duration::from_secs(5)).unwrap();
                with_epoch(&slot, epoch, |vault| {
                    if binding {
                        vault
                            .set_env_binding_with(
                                items.stripe,
                                "SYNTH_STRIPE_KEY",
                                "token",
                                &EnvDelivery::Placeholder(vec!["other.example.com".into()]),
                            )
                            .unwrap();
                    } else {
                        let before = vault.details(items.stripe).unwrap().summary;
                        vault
                            .update(
                                items.stripe,
                                before.revision,
                                ItemDraft {
                                    title: before.title,
                                    kind: before.kind,
                                    notes: String::new(),
                                    tags: Vec::new(),
                                    fields: vec![Field {
                                        name: "token".into(),
                                        value: SecretValue::new("synthetic-replacement-123".into()),
                                        secret: true,
                                    }],
                                },
                            )
                            .unwrap();
                    }
                })
                .unwrap();
                assert!(prompt.finish(&check, PromptOutcome::Passed));
                assert_eq!(saving.join().unwrap().unwrap_err().code, "changed");
            });
            let current = with_epoch(&slot, epoch, |vault| vault.agent_view(id).unwrap()).unwrap();
            assert!(current.visible(items.httpbin) && !current.visible(items.stripe));
        }
    }
}
