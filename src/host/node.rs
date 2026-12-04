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
//!   taken: `Node::retry_soon`), which is tried again after [`RETRY_INTERVAL`]. The
//!   tailnet route then comes up without the owner.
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
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{
    BrokerState, Host, Topic,
    task::{Task, TaskPoll},
};
use crate::broker::SharedVault;
use crate::node::backend::NodeBackend;
use crate::node::{CloudAgentView, Node, NodeOptions, NodeStatus, connect_name};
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
}

impl NodeFlows {
    /// The node of the product, for `backend` (the embedded relay of the app crate). Its
    /// "Apassy Connect" route signs in with `connect`, the one account session of the
    /// app (plan s7 units M4 and M5b).
    pub(crate) fn platform(
        backend: Option<Arc<dyn NodeBackend>>,
        connect: Arc<crate::connect::AccountSession>,
        data_dir: &std::path::Path,
    ) -> Self {
        let node = backend.map(|backend| {
            let mut options = NodeOptions::platform(backend);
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
                    self.node.retry_at = node.retry_soon().then(|| Instant::now() + RETRY_INTERVAL);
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

    /// Stop the node now. See the module text. A start on its way gives up.
    pub(crate) fn stop_node(&mut self) {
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
