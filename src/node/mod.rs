//! The Mac's own node (ADR 0037, cloud slice): an embedded relay in the app process
//! that hosted cloud agents reach through Tailscale Funnel
//! (docs/design/implementation-plan-0037-cloud-agents.md).
//!
//! The root crate cannot depend on the relay crate (the relay depends on this one), so
//! the app talks to its node through the object-safe traits of `backend`. The relay
//! crate implements them (`apassy_relay::embedded::EmbeddedRelay`); the app crate passes
//! that implementation in. Tests use a fake backend.
//!
//! [`Node`] is the service of the desktop and of Bouncer > Agents. It owns the
//! running node, its host thread (`host`), and the Funnel route (`funnel`):
//!
//! - [`Node::start`] (for an unlocked vault with the route on, also before any remote
//!   agent: remote agents connect by themselves): the key of the node
//!   (`master_key`), the node on the loopback with its public listener on the stable
//!   port of the vault, the personal team of the vault, the catalog mirror
//!   (`catalog`), the Funnel route on 8443, and the host thread. It blocks (Touch ID,
//!   the Tailscale command line): the desktop runs it on a worker thread.
//! - [`Node::stop`]: the node first (every session ends, every run key goes), then the
//!   Funnel route off, then the host thread is joined. The desktop calls it on lock, on
//!   quit, and wherever it ends waiting runs.
//! - The API of the UI: [`Node::status`], [`Node::set_route`] (the remote access switch),
//!   [`Node::pending_connects`], [`Node::allow_connect`] (after the owner check
//!   `AllowConnect`), [`Node::deny_connect`], [`Node::agents`], [`Node::revoke_agent`]
//!   (Disconnect…), and [`Node::recent_activity`]. Each blocks briefly; the UI calls
//!   them off its thread, except [`Node::pending_connects`], which reads memory only.
//! - Remote agents connect by themselves with the MCP authorization flow (plan "Bouncer
//!   section" decision 4): an allowed connect request makes a relay agent with no item
//!   and a vault agent of kind `cloud` with its OAuth client (`connected_with = oauth`).
//!   Every allowed connect makes a new agent, also for a client that has one: a client id
//!   is public, so a connect never takes over an agent and its credentials; the old agent
//!   stays until the owner disconnects it. The command-line fallback
//!   [`Node::add_remote_agent`] (`apassy agents add-remote`) makes one with a token.
//!   Neither sees a credential until the owner chooses some.
//!
//! On the tailnet (ADR 0037 stage 2; plan `docs/design/implementation-plan-s2-s3.md`,
//! unit N4): with the tailnet route of the vault on (`Vault::set_cloud_tailnet_on`, after
//! the owner check), the node also serves the devices of the vault on the tailnet behind
//! the TLS front (`tailnet`), and a vault's questions team can live on the node
//! (`questions_team`):
//!
//! - [`Node::start`] starts the relay with its tailnet listener
//!   (`NodeBackend::start_on_tailnet`), the node certificate, the front on the tailnet
//!   addresses (or the Serve TCP fallback), and the local route of the node origin, so the
//!   Mac's own clients reach the node over the loopback. The node runs while the vault is
//!   unlocked with either route on; the Funnel route only with the public route on.
//! - A stop goes the other way: the front first, then the relay (every session and run
//!   key gone), then the local route, then Funnel. A lock, a quit, and the end of waiting
//!   runs stop it ([`Node::stop`]).
//! - The API of Settings > Devices (unit N7): [`Node::status`] (`NodeStatus::tailnet`),
//!   [`Node::set_tailnet`], [`Node::set_tailnet_port`], [`Node::ensure_questions_team`],
//!   [`Node::pairing_link`], [`Node::revoke_device`], and "Move approvals to this Mac"
//!   ([`Node::move_approvals`], [`Node::finish_move`], [`Node::cancel_move`],
//!   [`Node::move_state`]). The owner checks are the caller's.
//!
//! Lock order: the node (read or write), then the catalog state, then the vault. No code
//! holds the vault while it waits for the node.

pub mod acme;
pub mod backend;
pub mod catalog;
pub mod funnel;
mod host;
pub mod master_key;
pub mod public_cert;
pub mod questions_team;
pub mod tailnet;
pub mod tunnel;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use self::backend::{
    AgentAccess, AuditRow, NodeAgentId, NodeBackend, NodeConfig, NodeError, NodeRunId, NodeSecret,
    NodeTailnet, NodeTeamId, PendingConnect, TokenIssue,
};
use self::funnel::{Funnel, FunnelError, SystemTailscale, Tailscale, TailscaleCli};
use self::master_key::{KeySource, KeyStore, KeychainStore, NoKeychain, VaultKeys};
use self::tailnet::{TailnetHere, TailnetRoute};
use self::tunnel::{
    ConnectReason, ConnectSetup, Targets, Tunnel, TunnelHandle, TunnelOptions, TunnelStatus,
};
use crate::broker::SharedVault;
use crate::broker::decide::BrokerContext;
use crate::net::NodeCertificate;
use crate::net::tls_front::FrontRoute;
use crate::questions::feed::note_remote_access_problem;
use crate::questions::{
    ConnectAnswer, ConnectApplied, ConnectAuthority, ConnectDecision as AnswerDecision, ConnectEnd,
    QuestionsClient,
};
use crate::sync::LinkCode;
use crate::vault::{
    ActivityDecision, CLOUD_PORT_MAX, CLOUD_PORT_MIN, ConnectedWith, NewActivity, RelayMembership,
    TrustedDeviceKind, Vault,
};

pub use host::LiveSession;

/// The name of the personal team of a vault in the node.
const TEAM_NAME: &str = "Personal";
/// The file in the node directory with the last Funnel target of the app, so a stale
/// handler of an earlier port is known as the app's own.
const LAST_TARGET_FILE: &str = "funnel-target";
/// The local port of the front in the last Serve fallback (N8-5): a forward to it after a
/// crash is stale.
const SERVE_TCP_PORT_FILE: &str = "serve-tcp-port";
/// The file in the node directory with the Funnel port that the owner chose ("Use Port
/// 10000"). Without it the route uses 8443.
const FUNNEL_PORT_FILE: &str = "funnel-port";
/// The file in the node directory with the public route of this Mac ([`PublicRoute`]; plan
/// s7 unit M4). The route is of this Mac (its Connect account), not of a vault.
const CONNECT_ROUTE_FILE: &str = "connect-route";
/// The audit rows of one run that Logs reads at most.
const RUN_AUDIT_ROWS: u32 = 500;
/// Rows of "Recent cloud activity".
const RECENT_ROWS: u32 = 20;
/// Ports tried for the public listener before the start gives up.
const PORT_TRIES: u16 = 64;
/// The longest agent name, in bytes (the limit of the vault and of the node).
const MAX_NAME_BYTES: usize = 64;
/// The connect ends that wait for the desktop at most.
const MAX_CONNECT_ENDS: usize = 64;

/// The vault's token end of an agent of the MCP authorization flow: none. The node gives
/// it short access tokens and refreshes them (9999-12-31T23:59:59Z).
pub const NO_TOKEN_EXPIRY: u64 = 253_402_300_799;
/// The token lifetimes of `apassy agents add-remote`, in days.
pub const REMOTE_TOKEN_DAYS: std::ops::RangeInclusive<u32> = 1..=365;
/// The name of a remote agent whose client gave none.
pub const MCP_CLIENT_NAME: &str = "MCP client";

/// The Activity operations of the remote agents and the remote access of this Mac. The
/// Logs page shows them as connections.
pub const ACTIVITY_CONNECTED: &str = "remote agent connected";
pub const ACTIVITY_CONNECT_DENIED: &str = "remote agent denied";
pub const ACTIVITY_DISCONNECTED: &str = "agent disconnected";
pub const ACTIVITY_ROUTE_ON: &str = "remote access on";
pub const ACTIVITY_ROUTE_OFF: &str = "remote access off";

/// The name of the remote agent of a connect request: its client name, or
/// [`MCP_CLIENT_NAME`]. The text comes from the remote client: it is not verified.
pub fn connect_name(connect: &PendingConnect) -> String {
    connect
        .client_name
        .as_deref()
        .map(clean_name)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| MCP_CLIENT_NAME.to_owned())
}

/// The line "Returns to <host>" of a connect request for the owner's prompts and cards,
/// or "Returns to a program on a computer (localhost)" for a loopback host
/// (`crate::questions::envelope::connect_returns_to`; review 0.5.16).
pub fn connect_returns_to(connect: &PendingConnect) -> String {
    crate::questions::envelope::connect_returns_to(&connect.redirect_host)
}

/// True when the code of a connect request goes back to a program on a computer
/// (`localhost`, `127.0.0.0/8`, `[::1]`): then a program on this Mac can have started it.
pub fn connect_is_local(connect: &PendingConnect) -> bool {
    crate::questions::envelope::is_local_redirect_host(&connect.redirect_host)
}

/// `text` without control, format, or tag characters (`crate::text::is_hidden_char`, the
/// rule of the connect page and the connect card), trimmed, at most [`MAX_NAME_BYTES`].
fn clean_name(text: &str) -> String {
    let text = crate::text::strip_hidden(text);
    cut(text.trim(), MAX_NAME_BYTES).trim_end().to_owned()
}

/// `text` cut to at most `max` bytes at a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `wanted` (cleaned; [`MCP_CLIENT_NAME`] when empty), or with the first free number
/// when an agent in `taken` has the name, without regard to case: "Grok Bot 2". The
/// result is at most 64 bytes.
pub fn unique_name(taken: &[String], wanted: &str) -> String {
    let base = Some(clean_name(wanted))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| MCP_CLIENT_NAME.to_owned());
    let free = |name: &str| {
        !taken
            .iter()
            .any(|other| other.trim().eq_ignore_ascii_case(name))
    };
    if free(&base) {
        return base;
    }
    let mut number = 2u32;
    loop {
        let suffix = format!(" {number}");
        let name = format!(
            "{}{suffix}",
            cut(&base, MAX_NAME_BYTES - suffix.len()).trim_end()
        );
        if free(&name) {
            return name;
        }
        number += 1;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn error(code: &str, message: impl Into<String>) -> NodeError {
    NodeError::new(code, message)
}

fn funnel_error(error: &FunnelError) -> NodeError {
    let code = match error {
        FunnelError::NoTailscale => "no_tailscale",
        FunnelError::NotConnected(_) => "tailscale_not_connected",
        FunnelError::PortTaken { .. } => "funnel_port_taken",
        FunnelError::HttpsPublic => "funnel_https_public",
        FunnelError::Policy { .. } => "funnel_policy",
        FunnelError::Unreadable(_) | FunnelError::Failed(_) => "funnel_failed",
    };
    NodeError::new(code, error.message())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// What a node service is made of.
pub struct NodeOptions {
    /// The relay implementation (`apassy_relay::embedded::EmbeddedRelay`).
    pub backend: Arc<dyn NodeBackend>,
    pub keys: Arc<dyn KeyStore>,
    pub cli: Arc<dyn TailscaleCli>,
    /// `<app data>/node`.
    pub data_dir: PathBuf,
}

impl NodeOptions {
    /// The product: the key in the open vault of `vault` on the Mac (ADR 0052) and in the
    /// file elsewhere, the Tailscale command line, and `<app data>/node`.
    pub fn platform(backend: Arc<dyn NodeBackend>, vault: &SharedVault) -> Self {
        let keys: Arc<dyn KeyStore> = if cfg!(target_os = "macos") {
            let old = crate::native::NativeHelper::locate()
                .ok()
                .map(|helper| Arc::new(KeychainStore::new(helper)) as Arc<dyn KeyStore>);
            Arc::new(VaultKeys::new(Arc::clone(vault), old))
        } else {
            Arc::new(NoKeychain)
        };
        Self {
            backend,
            keys,
            cli: Arc::new(SystemTailscale),
            data_dir: crate::paths::data_dir().join("node"),
        }
    }
}

/// One device of the questions team of the vault on the node, for Settings > Devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDeviceView {
    /// The relay's device id, for [`Node::revoke_device`].
    pub id: u64,
    /// The name of the trusted device of the vault, else the name the device gave.
    pub name: String,
    /// The kind of the trusted device of the vault; `None`: the vault has no row for it.
    pub kind: Option<TrustedDeviceKind>,
    /// `owner`, `manager`, or `member`.
    pub role: String,
    pub key_holder: bool,
    pub created_at: u64,
    pub last_seen_at: Option<u64>,
    /// It gave the node a push handle that has not failed.
    pub push: bool,
    /// The device of this Mac.
    pub this_mac: bool,
}

/// The tailnet route of the node as Settings > Devices shows it (plan unit N7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailnetStatus {
    /// The tailnet route of the open vault is on (off when no vault is open).
    pub on: bool,
    /// The front runs.
    pub running: bool,
    /// The node origin: the running one, else the one Tailscale gives now (when the route
    /// is on).
    pub origin: Option<String>,
    /// The port of the node origin.
    pub port: u16,
    /// The addresses that the front listens on.
    pub bound: Vec<SocketAddr>,
    /// The front binds `127.0.0.1` and Tailscale Serve forwards the port (the fallback
    /// when no interface has the Tailscale address).
    pub serve_fallback: bool,
    /// The pin of the node certificate, b64u.
    pub pin: Option<String>,
    /// The pin as six words for a visual check (`tailnet::pin_words`).
    pub pin_words: Option<String>,
    /// The node's display name of the pairing links.
    pub name: Option<String>,
    /// The push gateway of the node.
    pub push_gateway: String,
    /// The questions team of the vault on this node, once made.
    pub questions_team: Option<String>,
    /// The relay of the questions of the vault when they go elsewhere (the hosted relay):
    /// Settings offers "Move approvals to this Mac".
    pub questions_elsewhere: Option<String>,
    /// The devices of the questions team on the node, oldest first.
    pub devices: Vec<NodeDeviceView>,
}

/// "Move approvals to this Mac" (ADR 0037, Migration) now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MoveState {
    /// No move runs.
    Idle,
    /// The node team is made: a device pairs with its link (the "Add an iPhone" sheet with
    /// the client of [`Node::move_approvals`]). The questions still go through
    /// `hosted_team` until [`Node::finish_move`].
    Pairing {
        team_id: String,
        hosted_team: String,
    },
}

/// A move that started: the client of this Mac's device in the new node team, for the
/// pairing sheet (links, confirmation, handoff).
#[derive(Debug)]
pub struct MoveStart {
    pub client: QuestionsClient,
    pub team_id: String,
    /// The questions team that the vault leaves.
    pub hosted_team: String,
    /// The address that the device links of the team name: the node origin with its pin
    /// and alternatives (`LinkCode::for_origin`).
    pub url: crate::sync::RelayUrl,
    /// The node's display name of the links.
    pub name: String,
}

/// A move that ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveDone {
    /// The questions team of the vault on the node now.
    pub team_id: String,
    /// The hosted relay removed the devices of the old notifications-only team (best
    /// effort). False also for a relay sync team, whose devices stay.
    pub hosted_removed: bool,
}

/// The node as the remote access block of Bouncer > Agents shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub tailscale: Tailscale,
    /// The public route switch of the open vault (off when no vault is open).
    pub route_on: bool,
    pub running: bool,
    /// The MCP URL for agents, `https://<DNSName>:<Funnel port>/mcp`, while the public route
    /// is on.
    pub url: Option<String>,
    /// The loopback port of the public listener.
    pub port: Option<u16>,
    /// The node key is a file, because the Keychain is unavailable to this build.
    pub keychain_fallback: bool,
    /// Text for the owner: why the node did not start, items that it does not take, a
    /// lost key, and the limits of the route.
    pub warnings: Vec<String>,
    /// What keeps remote access from working while the route is on; `None` when nothing
    /// does (or the route is off). The remote access block shows its button.
    pub problem: Option<RouteProblem>,
    /// The Funnel port of the route: 8443, or 10000 after "Use Port 10000".
    pub funnel_port: u16,
    /// The tailnet route (plan unit N4).
    pub tailnet: TailnetStatus,
    /// The "Apassy Connect" route (plan s7 unit M4).
    pub connect: ConnectRouteStatus,
}

/// How this Mac is reached from outside the tailnet. The owner's choice is one word in
/// [`CONNECT_ROUTE_FILE`]; without the file only Funnel serves remote access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicRoute {
    /// Tailscale Funnel only.
    Funnel,
    /// Apassy Connect only, while remote access is on: the node never turns Funnel on.
    Connect,
    /// Apassy Connect beside Funnel: the "Apassy Connect" switch
    /// ([`Node::set_connect_route`]). The tunnel also runs while remote access is off,
    /// for the owner's devices.
    Both,
}

impl PublicRoute {
    fn word(self) -> &'static str {
        match self {
            Self::Funnel => "funnel",
            Self::Connect => "connect",
            Self::Both => "on",
        }
    }
}

/// Why remote access does not work, for the remote access block (plan F6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteProblem {
    /// Tailscale is not installed: "Get Tailscale…".
    NoTailscale,
    /// Tailscale is not connected: "Check Again".
    NotConnected,
    /// The tailnet policy does not allow Funnel for this Mac: "Open Admin Console…", to
    /// the link of Tailscale's message when it gave one.
    Policy { link: Option<String> },
    /// Another handler has the Funnel port of the route. `alternative`: the other Funnel
    /// port, "Use Port 10000" ([`Node::use_funnel_port`]); `None` when the route is on
    /// 10000 already.
    PortTaken { alternative: Option<u16> },
    /// The owner's Serve handler on 443 is public.
    HttpsPublic,
    /// Another failure: the message says what.
    Failed(String),
}

impl RouteProblem {
    /// The problem of a failed start, with the Funnel port that it used.
    fn of(error: &NodeError, funnel_port: u16) -> Option<Self> {
        Some(match error.code.as_str() {
            "no_tailscale" => Self::NoTailscale,
            "tailscale_not_connected" => Self::NotConnected,
            "funnel_policy" => Self::Policy {
                link: admin_link(&error.message),
            },
            "funnel_port_taken" => Self::PortTaken {
                alternative: funnel::alternative_port(funnel_port),
            },
            "funnel_https_public" => Self::HttpsPublic,
            // A stop on purpose, or a locked vault, is no problem of the route.
            "node_stopped" | "vault_locked" | "route_off" => return None,
            _ => Self::Failed(error.message.clone()),
        })
    }
}

/// The link to the Tailscale admin console in a message of the tailnet policy.
fn admin_link(message: &str) -> Option<String> {
    message
        .split_whitespace()
        .map(|word| word.trim_end_matches(['.', ',', ')']))
        .find(|word| {
            ["https://login.tailscale.com/", "https://tailscale.com/"]
                .iter()
                .any(|prefix| word.starts_with(prefix))
                && word.len() <= 300
                && word.bytes().all(|b| b.is_ascii_graphic())
        })
        .map(str::to_owned)
}

/// A remote agent that the owner just connected (an allowed connect request): always a
/// new agent with no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectedAgent {
    /// The vault agent.
    pub agent_id: u64,
    /// The name it got: the client name, or with a number when it was taken ("Grok Bot 2").
    pub name: String,
}

/// A remote agent of the command line that was just made. The token is here once.
#[derive(Debug)]
pub struct AddedAgent {
    /// The vault agent.
    pub agent_id: u64,
    /// The name it got: the name asked for, or with a number when it was taken.
    pub name: String,
    pub token: NodeSecret,
    pub expires_at: u64,
    /// The MCP URL for the agent.
    pub url: String,
}

/// A saved CLI registration whose token still needs to reach its connection.
pub(crate) struct PendingRemoteAgent {
    shared: Arc<host::Shared>,
    agent: Option<u64>,
}

#[cfg(any(feature = "host", test))]
impl PendingRemoteAgent {
    pub(crate) fn hand_over(&mut self, send: impl FnOnce() -> bool) -> bool {
        if self
            .agent
            .is_some_and(|agent| self.shared.hand_over_cli(agent, send))
        {
            self.agent = None;
            return true;
        }
        false
    }
}

impl Drop for PendingRemoteAgent {
    fn drop(&mut self) {
        if let Some(agent) = self.agent.take() {
            let shared = self.shared.clone();
            let _ = std::thread::Builder::new()
                .name("apassy-cli-remote-cancel".into())
                .spawn(move || shared.cancel_cli(agent));
        }
    }
}

enum RemoteRegistration {
    Untracked(Option<[u8; 32]>),
    #[cfg(any(feature = "host", test))]
    Tracked([u8; 32]),
}

/// One remote (cloud) agent of this Mac, for the Agents page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudAgentView {
    pub agent_id: u64,
    pub name: String,
    /// (item id, item name), in id order: the credentials it may use. Empty until the
    /// owner chooses some.
    pub items: Vec<(u64, String)>,
    /// `OAuth`: it connected by itself and the owner allowed it; `Token`: a token of the
    /// command line (or an agent made before schema 27).
    pub connected_with: ConnectedWith,
    /// When the token of a token agent ends; `None` for an agent of the flow, whose
    /// tokens the node refreshes (see `access`).
    pub token_expires_at: Option<u64>,
    pub created_at: u64,
    pub last_used_at: Option<u64>,
    /// A released run of the agent has a session that may still be live.
    pub live_session: bool,
    /// How it reaches the node now (`RunningNode::agent_access`); `None` while the node
    /// does not run or cannot say.
    pub access: Option<AgentAccess>,
}

struct Running {
    /// Each start has its own number, so that a check stops only the node it saw.
    serial: u64,
    shared: Arc<host::Shared>,
    host: Option<JoinHandle<()>>,
    port: u16,
    funnel_on: bool,
    /// The tailnet route, when it is on.
    tailnet: Option<TailnetRoute>,
    /// The tunnel to Apassy Connect, when its route is on (plan s7 unit M4).
    tunnel: Option<TunnelHandle>,
    /// `https://<public name>` that this start serves to cloud agents, when it knew it.
    connect_origin: Option<String>,
    /// Connect is the agents' route of this start: the tunnel serves public streams.
    /// Otherwise it serves the paired devices only.
    connect_agents: bool,
    /// The tailnet route is on, but Tailscale was not there at the start.
    tailnet_waiting: bool,
    /// Funnel is the agents' route, but Tailscale was not there at the start.
    funnel_waiting: bool,
    /// The tunnel runs, but no origin for the devices was known at the start: Connect
    /// had not named this Mac yet.
    origin_waiting: bool,
    /// Where the streams of the tunnel go, for the tests.
    #[cfg(test)]
    connect_targets: Targets,
    /// The pairing route of a node that runs with only the Connect route (no tailnet
    /// route): the devices pair with it and reach the node through the Connect dial
    /// (plan s7 unit M5). The Mac's own clients reach it through a local route.
    connect_pairing: Option<ConnectPairing>,
}

/// The origin, the pin, and the name of the pairing codes of a node with only the
/// Connect route (plan s7 unit M5; node-pairing-v1 sections 3 and 7a): the origin that
/// the devices sign (the one they paired with, else the public name with the node port),
/// the pin of the node certificate that the dial serves, and the node name.
#[derive(Debug, Clone)]
struct ConnectPairing {
    origin: String,
    pin: crate::net::pin::Pin,
    name: String,
}

/// The "Apassy Connect" route of this Mac, for Bouncer > Agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRouteStatus {
    /// This Mac has a Connect account (the route can be turned on).
    pub available: bool,
    /// The owner's switch.
    pub on: bool,
    /// The node runs.
    pub running: bool,
    /// The public name, from the tunnel or the kept registration.
    pub public_name: Option<String>,
    /// The tunnel, while the node runs with it: for the route, or for the paired devices.
    pub tunnel: Option<TunnelStatus>,
    /// The tunnel runs and takes the dials of the paired devices, also while the route
    /// is off.
    pub devices: bool,
    /// Why Connect does not work for this Mac; `None` while it works, or while it is not
    /// known yet.
    pub reason: Option<ConnectReason>,
    /// The Connect origin of the account.
    pub origin: Option<String>,
}

/// What a new pairing code of this Mac can use now ([`Node::pairing_way`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingWay {
    /// Tailscale is connected, or the account has the tunnel.
    Ready,
    /// No Tailscale, and no Connect account.
    NoAccount,
    /// No Tailscale, and the account did not open in time.
    Opening,
    /// No Tailscale, and Connect does not work for this Mac.
    Refused(ConnectReason),
}

/// A pairing of an iPhone with this Mac's node is in progress ([`Node::hold_pairing`]):
/// the node keeps its routes for it and does not restart by itself. Drop ends it.
pub struct PairingHold {
    node: Arc<Node>,
    epoch: [u8; 32],
}

impl std::fmt::Debug for PairingHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingHold")
    }
}

impl Drop for PairingHold {
    fn drop(&mut self) {
        let mut hold = lock(&self.node.pairing_hold);
        if let Some((epoch, count)) = hold.as_mut()
            && *epoch == self.epoch
        {
            *count -= 1;
            if *count == 0 {
                *hold = None;
            }
        }
    }
}

#[derive(Default)]
struct Notes {
    /// Why the last start failed.
    failure: Option<NodeError>,
    /// Why the last start left Funnel off while the node runs for another route.
    funnel_failure: Option<NodeError>,
    keychain_fallback: bool,
    /// The node key was new and the older node moved aside, or the node lost the team
    /// of the vault: the cloud agents must be added again.
    lost_key: bool,
    /// Why the tailnet route runs without something (Funnel failed beside it), or what
    /// changed for the devices (a new origin, a new pin).
    tailnet_notes: Vec<String>,
}

/// A move of the questions of a vault to the node, between its start and its end. The
/// node membership is in memory only: a quit drops it, and the team stays unused on the
/// node.
struct Move {
    epoch: [u8; 32],
    node: RelayMembership,
    hosted_team: String,
}

/// The failure codes after which the desktop tries a start again by itself
/// ([`Node::retry_soon`]): Tailscale was not there yet, a port was taken, or Connect did
/// not take this Mac now.
const RETRY_CODES: [&str; 14] = [
    "no_tailscale",
    "tailscale_not_connected",
    "tailscale_no_address",
    "tailnet_port_taken",
    "tailnet_serve_failed",
    "connect_no_account",
    "connect_no_plan",
    "connect_signed_out",
    "connect_offline",
    "connect_too_many_macs",
    "connect_key_in_other_vault",
    "connect_removed",
    "connect_failed",
    CONNECT_NOT_READY,
];
/// The Connect account of this vault session still opens: the next start comes after
/// [`NOT_READY_RETRY`].
const CONNECT_NOT_READY: &str = "connect_not_ready";
const NOT_READY_RETRY: Duration = Duration::from_secs(5);
/// How long [`Node::pairing_way`] waits for the account to open.
const ACCOUNT_WAIT: Duration = Duration::from_secs(5);

/// The node service. Every method can be called from any thread.
pub struct Node {
    backend: Arc<dyn NodeBackend>,
    keys: Arc<dyn KeyStore>,
    funnel: Funnel,
    cli: Arc<dyn TailscaleCli>,
    data_dir: PathBuf,
    /// Tests only (debug builds): `127.0.0.1` stands in for the tailnet address.
    test_loopback: bool,
    /// Tests only: Tailscale is off now, also with `test_loopback`.
    #[cfg(test)]
    test_tailnet_off: std::sync::atomic::AtomicBool,
    moving: Mutex<Option<Move>>,
    /// The vault session with pairings in progress, and how many ([`PairingHold`]).
    pairing_hold: Mutex<Option<([u8; 32], usize)>>,
    /// The vault session in which this Mac serves its own requests queue beside the questions
    /// team of another Mac ([`Node::want_own_queue`]).
    own_queue: Mutex<Option<[u8; 32]>>,
    /// The key, read once in each app process. It opens metadata only. Each vault that
    /// starts the node gets its copy.
    key: Mutex<Option<(Zeroizing<String>, KeySource)>>,
    /// Held for the whole of a start: one start at a time, and a stop waits for the start
    /// on its way, so nothing (no Funnel route) is left after the stop returns.
    start_lock: Mutex<()>,
    running: Mutex<Option<Running>>,
    /// Stops that wait for a start: the start gives up at its next step.
    stops_waiting: AtomicUsize,
    serial: AtomicU64,
    notes: Mutex<Notes>,
    /// Connect requests that the owner decided on this Mac or that the node withdrew, for
    /// the questions lane ([`Node::take_connect_ends`]), oldest first.
    connect_ends: Mutex<std::collections::VecDeque<(String, ConnectEnd)>>,
    /// Called on the host thread when the connect requests change; every node of this
    /// service gets it.
    on_connects: Arc<Mutex<Option<host::ConnectsHook>>>,
    /// The Connect account of this build ([`Node::set_connect`]); `None`: no Connect route.
    connect: Mutex<Option<ConnectSetup>>,
}

/// The state of the open vault that a start needs.
struct VaultState {
    epoch: [u8; 32],
    file: PathBuf,
    team: Option<String>,
    /// The loopback port of the public listener (0 without the public route).
    port: u16,
    route_on: bool,
    tailnet_on: bool,
    tailnet_port: u16,
    last_origin: Option<String>,
    push_gateway: String,
    /// The origin and the pin of the questions membership of the vault, when it is a team
    /// of a node (it has a pin).
    node_questions: Option<(String, String)>,
    /// The node serves the paired devices through Connect ([`Node::devices_wanted`]).
    devices: bool,
}

/// The error of a start that needed Connect.
fn connect_error(failure: &tunnel::Failure) -> NodeError {
    error(
        failure
            .reason()
            .map_or(CONNECT_NOT_READY, ConnectReason::code),
        format!("Apassy Connect: {failure}."),
    )
}

/// Whether `origin` is a Tailscale address, `https://<ipv4>:<port>`, and not a name.
fn names_an_address(origin: &str) -> bool {
    origin
        .strip_prefix("https://")
        .and_then(|rest| rest.rsplit_once(':'))
        .is_some_and(|(host, _)| host.parse::<Ipv4Addr>().is_ok())
}

/// Whether the relay of `membership` must still revoke a device that the owner removed.
pub(crate) fn has_pending_removal(vault: &Vault, membership: &RelayMembership) -> bool {
    vault
        .pending_relay_revocations(&membership.team_id)
        .is_ok_and(|pending| {
            pending.iter().any(|row| {
                row.relay_device_id != membership.device_id && row.sign_key != membership.public_key
            })
        })
}

/// Whether the team of `membership` has a live trusted device beside this Mac.
pub(crate) fn has_other_device(vault: &Vault, membership: &RelayMembership) -> bool {
    vault.trusted_devices().is_ok_and(|devices| {
        devices.iter().any(|device| {
            device.sign_key != membership.public_key
                && device
                    .relay_devices
                    .get(&membership.team_id)
                    .is_some_and(|number| *number != membership.device_id)
        })
    })
}

/// The error code of a connect answer whose [`ConnectAuthority`] does not hold any more.
const CONNECT_ANSWER_ENDED: &str = "connect_answer_ended";

fn connect_answer_ended() -> NodeError {
    error(
        CONNECT_ANSWER_ENDED,
        "The device may not answer requests any more, or the vault changed. Nothing was decided.",
    )
}

fn remote_request_ended() -> NodeError {
    error(
        "request_ended",
        "The remote agent request ended or the vault changed. No agent was made.",
    )
}

impl Node {
    pub fn new(options: NodeOptions) -> Self {
        let funnel = Funnel::new(Arc::clone(&options.cli));
        if let Some(port) = std::fs::read_to_string(options.data_dir.join(FUNNEL_PORT_FILE))
            .ok()
            .and_then(|text| text.trim().parse::<u16>().ok())
        {
            funnel.set_port(port);
        }
        Self {
            backend: options.backend,
            keys: options.keys,
            funnel,
            cli: options.cli,
            data_dir: options.data_dir,
            test_loopback: false,
            #[cfg(test)]
            test_tailnet_off: std::sync::atomic::AtomicBool::new(false),
            moving: Mutex::new(None),
            pairing_hold: Mutex::new(None),
            own_queue: Mutex::new(None),
            key: Mutex::new(None),
            start_lock: Mutex::new(()),
            running: Mutex::new(None),
            stops_waiting: AtomicUsize::new(0),
            serial: AtomicU64::new(0),
            notes: Mutex::new(Notes::default()),
            connect_ends: Mutex::new(std::collections::VecDeque::new()),
            on_connects: Arc::new(Mutex::new(None)),
            connect: Mutex::new(None),
        }
    }

    /// Tests only: the tailnet route uses `127.0.0.1` as the tailnet address of this Mac
    /// (no Tailscale), and the front binds and admits the loopback. Release builds ignore
    /// it.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_tailnet(mut self) -> Self {
        self.test_loopback = cfg!(debug_assertions);
        self
    }

    /// Call `hook` (on the host thread, with no lock of the node held) each time the
    /// connect requests that wait change: the desktop wakes its window, so Decisions and
    /// the iPhone card see a new request at once, also while the window is idle.
    pub fn set_on_connects_change(&self, hook: impl Fn() + Send + Sync + 'static) {
        *lock(&self.on_connects) = Some(Arc::new(hook));
    }

    /// True while the node runs.
    pub fn is_running(&self) -> bool {
        lock(&self.running).is_some()
    }

    /// True while the node runs with its tailnet route (the front).
    pub fn tailnet_running(&self) -> bool {
        lock(&self.running)
            .as_ref()
            .is_some_and(|running| running.tailnet.is_some())
    }

    /// The node origin of the running tailnet route.
    pub fn node_origin(&self) -> Option<String> {
        lock(&self.running)
            .as_ref()
            .and_then(|running| running.tailnet.as_ref())
            .map(|route| route.origin.clone())
    }

    /// The origin that a new node team and its pairing codes name: the node origin of the
    /// tailnet route, else, for a node with only the Connect route, the origin that its
    /// devices sign and reach through the Connect dial (plan s7 unit M5).
    pub fn pairing_origin(&self) -> Option<String> {
        lock(&self.running).as_ref().and_then(|running| {
            running
                .tailnet
                .as_ref()
                .map(|route| route.origin.clone())
                .or_else(|| {
                    running
                        .connect_pairing
                        .as_ref()
                        .map(|pairing| pairing.origin.clone())
                })
        })
    }

    /// The last start failed for a reason that can pass by itself (Tailscale was not up,
    /// a port was taken): the desktop tries again after a while.
    pub fn retry_soon(&self) -> bool {
        lock(&self.notes)
            .failure
            .as_ref()
            .is_some_and(|failure| RETRY_CODES.contains(&failure.code.as_str()))
    }

    /// When to start again after a failure that can pass by itself: after `normal`, or
    /// sooner while the Connect account of this vault session still opens. `None`: only
    /// a change starts the node again.
    pub fn retry_in(&self, normal: Duration) -> Option<Duration> {
        let not_ready = lock(&self.notes)
            .failure
            .as_ref()
            .is_some_and(|failure| failure.code == CONNECT_NOT_READY);
        self.retry_soon()
            .then_some(if not_ready { NOT_READY_RETRY } else { normal })
    }

    /// The vault session that the node serves, while it runs.
    pub fn serves(&self) -> Option<[u8; 32]> {
        lock(&self.running)
            .as_ref()
            .map(|running| running.shared.epoch())
    }

    /// Whether the open vault wants a node to start: unlocked, and the public or the
    /// tailnet route on. No remote agent is needed: remote agents connect by themselves
    /// through the running node. `Some` is the vault session.
    pub fn wanted(vault: &Vault) -> Option<[u8; 32]> {
        Self::may_run(vault)
    }

    /// Whether a running node may go on for the open vault: unlocked, and the public or
    /// the tailnet route on.
    pub fn may_run(vault: &Vault) -> Option<[u8; 32]> {
        if vault.is_locked() {
            return None;
        }
        vault
            .cloud_node_setting()
            .is_ok_and(|setting| setting.route_on || setting.tailnet_on)
            .then(|| vault.epoch())
    }

    /// [`Node::wanted`] with the "Apassy Connect" route of this Mac: an unlocked vault
    /// also wants the node while its paired devices need the tunnel.
    pub fn wanted_here(&self, vault: &Vault) -> Option<[u8; 32]> {
        self.may_run_here(vault)
    }

    /// [`Node::may_run`] with the "Apassy Connect" route of this Mac, and with a pairing in
    /// progress.
    pub fn may_run_here(&self, vault: &Vault) -> Option<[u8; 32]> {
        Self::may_run(vault).or_else(|| {
            (!vault.is_locked() && (self.held_for(vault) || self.devices_wanted(vault)))
                .then(|| vault.epoch())
        })
    }

    /// A pairing with this node is in progress in the session of `vault`.
    fn held_for(&self, vault: &Vault) -> bool {
        lock(&self.pairing_hold).is_some_and(|(epoch, _)| epoch == vault.epoch())
    }

    /// Whether the node of the open vault takes the tailnet route: the setting is on, or a
    /// pairing in progress needs it.
    pub fn tailnet_wanted(&self, vault: &Vault) -> bool {
        self.held_for(vault)
            || vault
                .cloud_node_setting()
                .is_ok_and(|setting| setting.tailnet_on)
    }

    /// Turn the tailnet route off once its last device left: only this Mac is in the team of
    /// this node, no removal waits, and no pairing is in progress. The next pairing asks the
    /// owner for the route again. A vault that cannot be read keeps it.
    #[cfg(feature = "host")]
    pub(crate) fn release_tailnet(&self, vault: &mut Vault) {
        let on = vault
            .cloud_node_setting()
            .is_ok_and(|setting| setting.tailnet_on);
        if !on || vault.is_locked() || self.held_for(vault) {
            return;
        }
        let alone = self.own_questions_team(vault).is_some_and(|team| {
            vault.trusted_devices().is_ok()
                && vault.pending_relay_revocations(&team.team_id).is_ok()
                && !has_other_device(vault, &team)
                && !has_pending_removal(vault, &team)
        });
        if alone {
            let _ = vault.set_cloud_tailnet_on(false);
        }
    }

    /// Whether the node serves the paired devices of the open vault through Apassy
    /// Connect, whatever the route of the agents is: this Mac has a Connect account, and
    /// "Apassy Connect" is on beside Funnel, a pairing is in progress, this Mac serves its own
    /// requests queue, or another live
    /// device is in the team of this node (or must still be revoked there, which needs the
    /// node). It reads the vault and small files only.
    pub fn devices_wanted(&self, vault: &Vault) -> bool {
        !vault.is_locked()
            && self.connect_account().is_some()
            && self.devices_wanted_on(vault, self.public_route())
    }

    /// [`Self::devices_wanted`] for the route `route`, on a Mac with a Connect account.
    fn devices_wanted_on(&self, vault: &Vault, route: Option<PublicRoute>) -> bool {
        route == Some(PublicRoute::Both)
            || self.held_for(vault)
            || *lock(&self.own_queue) == Some(vault.epoch())
            || self.own_questions_team(vault).is_some_and(|team| {
                has_other_device(vault, &team) || has_pending_removal(vault, &team)
            })
    }

    /// The questions membership of the open vault, when its team is on this Mac's node: it
    /// has the pin of the certificate that this node keeps, or the origin that the vault
    /// keeps for this node.
    pub fn own_questions_team(&self, vault: &Vault) -> Option<RelayMembership> {
        let membership = crate::relay::membership::primary_membership(vault).ok()??;
        let pin = membership.pin.as_deref()?;
        let origin = vault.cloud_node_setting().ok()?.node_origin;
        (origin.as_deref() == Some(membership.relay_url.as_str())
            || tailnet::kept_pin(&self.data_dir).is_some_and(|kept| kept.text() == pin))
        .then_some(membership)
    }

    /// Serve this Mac's own requests queue in the vault session `epoch` through Apassy Connect,
    /// or not any more (`None`). The caller checked `serves_own_queue`. Returns whether that
    /// changed: the caller then lets the desktop compare the node with the vault.
    pub fn want_own_queue(&self, epoch: Option<[u8; 32]>) -> bool {
        let mut wanted = lock(&self.own_queue);
        let changed = *wanted != epoch;
        *wanted = epoch;
        changed
    }

    /// The team of this Mac's own requests queue on this node, with the relay key that this Mac
    /// has in the questions team of the other Mac: the team of an earlier call, or a new one.
    /// The questions team of the vault does not change. Returns the client of this Mac in the
    /// team, the address for the other devices with `tunnel`, and the membership. No relay
    /// call. `conflict`: this Mac is in no questions team of another Mac.
    pub fn own_queue_team(
        &self,
        vault: &SharedVault,
        device_name: &str,
        tunnel: crate::sync::TunnelRoute,
    ) -> Result<(QuestionsClient, crate::sync::RelayUrl, RelayMembership), NodeError> {
        let (_, _, epoch) = self.route_info()?;
        let (origin, pin, alt) = self.pairing_trust()?;
        let read = || error("vault_error", "The relay memberships cannot be read.");
        let place = |vault: &Vault| {
            crate::relay::membership::primary_membership(vault)
                .map_err(|_| read())?
                .filter(|primary| {
                    !primary.key_pkcs8.is_empty()
                        && primary.pin.is_some()
                        && !questions_team::on_node(primary, &origin)
                })
                .ok_or_else(|| {
                    error(
                        "conflict",
                        concat!(
                            "No other ",
                            crate::computer!(),
                            " holds the approvals of this vault."
                        ),
                    )
                })
        };
        let locked = || error("vault_locked", "The vault is locked.");
        let (primary, kept) = {
            let guard = lock(vault);
            let open = guard
                .as_ref()
                .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                .ok_or_else(locked)?;
            (
                place(open)?,
                open.own_queue_membership().map_err(|_| read())?,
            )
        };
        let shared = self
            .shared()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?;
        let kept = kept.filter(|own| {
            own.public_key == primary.public_key
                && questions_team::on_node(own, &origin)
                && shared.with_node(|node| node.has_team(&NodeTeamId(own.team_id.clone())))
                    == Some(true)
        });
        let membership = match kept {
            Some(mut own) => {
                self.take_route_trust(vault, epoch, &mut own)?;
                own
            }
            None => {
                let key = crate::sync::DeviceKey::from_pkcs8(primary.key_pkcs8.clone())
                    .map_err(questions_team::sync_error)?;
                let own = shared
                    .with_node(|node| {
                        questions_team::new_node_team_with(
                            node,
                            (&origin, &pin, &alt),
                            device_name,
                            &key,
                            crate::vault::MembershipPurpose::RequestsMac,
                        )
                    })
                    .ok_or_else(|| error("node_stopped", "The node is not running."))??;
                let mut guard = lock(vault);
                let open = guard
                    .as_mut()
                    .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                    .ok_or_else(locked)?;
                // The other Mac can have removed this one meanwhile, or the questions moved.
                if place(open)?.public_key != own.public_key {
                    return Err(error("conflict", "The approvals of this vault changed."));
                }
                open.set_own_queue_membership(&own)
                    .map_err(|_| error("vault_error", "The relay membership cannot be saved."))?;
                own
            }
        };
        let client =
            QuestionsClient::from_membership(&membership).map_err(questions_team::sync_error)?;
        let url = crate::sync::membership_relay_url(&membership)
            .and_then(|url| url.with_tunnel(Some(tunnel)))
            .map_err(questions_team::sync_error)?;
        Ok((client, url, membership))
    }

    /// A pairing with this Mac's node starts in the vault session `epoch`: until the
    /// returned hold drops, the node takes the tailnet route and the tunnel (when this Mac
    /// has a Connect account) for it, and does not restart by itself to add a route. The
    /// caller passed the owner check for the route.
    pub fn hold_pairing(self: &Arc<Self>, epoch: [u8; 32]) -> PairingHold {
        let mut hold = lock(&self.pairing_hold);
        *hold = Some(match *hold {
            Some((held, count)) if held == epoch => (epoch, count + 1),
            _ => (epoch, 1),
        });
        PairingHold {
            node: Arc::clone(self),
            epoch,
        }
    }

    /// What a new pairing code of this Mac can use now. It asks Tailscale, then the
    /// Connect account, which can still open after an unlock: it waits up to 5 s, or
    /// until `cancelled`. It holds no lock: call it off the UI thread.
    pub fn pairing_way(&self, cancelled: &dyn Fn() -> bool) -> PairingWay {
        if self.tailnet_here().is_ok() {
            return PairingWay::Ready;
        }
        let Some(setup) = self.connect_account() else {
            return PairingWay::NoAccount;
        };
        let until = Instant::now() + ACCOUNT_WAIT;
        loop {
            match setup.auth.entitled() {
                Ok(()) => return PairingWay::Ready,
                Err(tunnel::Failure::NoAccount) => return PairingWay::NoAccount,
                Err(failure) => {
                    if let Some(reason) = failure.reason() {
                        return PairingWay::Refused(reason);
                    }
                }
            }
            if cancelled() || Instant::now() >= until {
                return PairingWay::Opening;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Serve the new session of the same vault file (a passphrase change or a backup
    /// ends the session without a lock), so its sessions and the route stay. Returns
    /// false when no node runs, or it serves another file: then stop it.
    pub fn adopt(&self, vault: &Vault) -> bool {
        lock(&self.running)
            .as_ref()
            .is_some_and(|running| running.shared.adopt(vault))
    }

    fn master_key(&self) -> Result<(NodeSecret, KeySource, bool), NodeError> {
        let mut cached = lock(&self.key);
        if let Some((key, source)) = cached.as_ref() {
            let current = match (self.keys.vault(), master_key::raw_key(key)) {
                // Only the key of the node that is there now goes into another vault.
                (Some(vault), Some(raw)) => {
                    let opens = master_key::opens_node(&self.data_dir, &raw);
                    if opens {
                        let _ = vault.store(&raw);
                    }
                    opens
                }
                _ => true,
            };
            if current {
                return Ok((NodeSecret::new(key.to_string()), *source, false));
            }
            *cached = None;
        }
        let loaded = master_key::open_key(self.keys.as_ref(), &self.data_dir)?;
        *cached = Some((
            Zeroizing::new(loaded.secret.expose().to_owned()),
            loaded.source,
        ));
        Ok((loaded.secret, loaded.source, loaded.retired.is_some()))
    }

    /// `route`: the public route of this start. `account`: this Mac has a Connect account.
    fn vault_state(
        &self,
        vault: &SharedVault,
        route: Option<PublicRoute>,
        account: bool,
    ) -> Result<VaultState, NodeError> {
        let mut guard = lock(vault);
        let vault = guard
            .as_mut()
            .filter(|vault| !vault.is_locked())
            .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
        let storage = |_| error("vault_error", "The vault cannot be read for the node.");
        let setting = vault.cloud_node_setting().map_err(storage)?;
        let devices = account && self.devices_wanted_on(vault, route);
        let tailnet_on = setting.tailnet_on || self.held_for(vault);
        if !setting.route_on && !tailnet_on && !devices {
            return Err(error(
                "route_off",
                "Remote access is off (Bouncer > Agents).",
            ));
        }
        let port = match (setting.route_on, setting.port) {
            (false, _) => 0,
            (true, Some(port)) => port,
            (true, None) => {
                let port = free_port()?;
                vault.set_cloud_node_port(port).map_err(storage)?;
                port
            }
        };
        // The team on this node: the own queue of this Mac, else the questions team.
        let node_questions = vault
            .own_queue_membership()
            .ok()
            .flatten()
            .or_else(|| {
                crate::relay::membership::primary_membership(vault)
                    .ok()
                    .flatten()
            })
            .and_then(|membership| Some((membership.relay_url, membership.pin?)));
        Ok(VaultState {
            epoch: vault.epoch(),
            file: vault.path().to_path_buf(),
            team: setting.team_id,
            port,
            route_on: setting.route_on,
            tailnet_on,
            tailnet_port: tailnet::port_or_default(setting.tailnet_port),
            last_origin: setting.node_origin,
            push_gateway: setting
                .push_gateway
                .unwrap_or_else(|| tailnet::DEFAULT_PUSH_GATEWAY.to_owned()),
            node_questions,
            devices,
        })
    }

    /// The tailnet of this Mac now, or the stand-in of the tests.
    fn tailnet_here(&self) -> Result<TailnetHere, NodeError> {
        #[cfg(test)]
        if self.test_tailnet_off.load(Ordering::SeqCst) {
            return Err(funnel_error(&FunnelError::NoTailscale));
        }
        if self.test_loopback {
            return Ok(TailnetHere::test_loopback());
        }
        tailnet::find(self.cli.as_ref())
    }

    fn last_target(&self) -> Option<u16> {
        std::fs::read_to_string(self.data_dir.join(LAST_TARGET_FILE))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn note_target(&self, port: u16) {
        let _ = std::fs::write(self.data_dir.join(LAST_TARGET_FILE), port.to_string());
    }

    /// A stop waits: the start gives up.
    fn check_not_stopping(&self) -> Result<(), NodeError> {
        if self.stops_waiting.load(Ordering::SeqCst) == 0 {
            Ok(())
        } else {
            Err(error(
                "node_stopped",
                "The node was stopped while it started.",
            ))
        }
    }

    /// Forget the cloud agents of the vault: its node or its team is new.
    fn forget_agents(vault: &SharedVault, epoch: [u8; 32]) {
        let mut guard = lock(vault);
        if let Some(vault) = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
        {
            let on = vault
                .cloud_node_setting()
                .is_ok_and(|setting| setting.route_on);
            if vault.reset_cloud_node().is_ok() && on {
                let _ = vault.set_cloud_route_on(true);
            }
        }
    }

    /// Start the node for the open vault, unless it runs. See the module text. One start
    /// runs at a time. On an error nothing runs, and [`Node::status`] says why.
    pub fn start(&self, vault: &SharedVault, broker: BrokerContext) -> Result<(), NodeError> {
        self.start_for_epoch(vault, broker, None, || true)
    }

    fn start_for_epoch(
        &self,
        vault: &SharedVault,
        broker: BrokerContext,
        epoch: Option<[u8; 32]>,
        live: impl Fn() -> bool,
    ) -> Result<(), NodeError> {
        let _one = lock(&self.start_lock);
        if !live() {
            return Err(remote_request_ended());
        }
        let result = self.start_inner(vault, broker, epoch);
        let port = self.funnel.port();
        let problem = result
            .as_ref()
            .err()
            .and_then(|failure| RouteProblem::of(failure, port));
        // Only remote access of agents has a problem to show: with its route off, the
        // node runs for the paired devices.
        note_remote_access_problem(problem.is_some() && Self::route_is_on(vault));
        lock(&self.notes).failure = result.as_ref().err().cloned();
        result
    }

    /// Remote access of agents is on for the open vault.
    fn route_is_on(vault: &SharedVault) -> bool {
        lock(vault)
            .as_ref()
            .filter(|vault| !vault.is_locked())
            .and_then(|vault| vault.cloud_node_setting().ok())
            .is_some_and(|setting| setting.route_on)
    }

    /// At the start of the app, before any vault opens: turn off a Funnel route of this
    /// node that a crash left on (its handler is still the app's last target). A route
    /// of another program is left alone. It runs the Tailscale command line, and does
    /// nothing while a node runs.
    pub fn clear_stale_route(&self) {
        let _one = lock(&self.start_lock);
        if self.is_running() {
            return;
        }
        if let Some(port) = self.last_target() {
            let _ = self.funnel.disable(port);
        }
    }

    fn start_inner(
        &self,
        vault: &SharedVault,
        broker: BrokerContext,
        expected: Option<[u8; 32]>,
    ) -> Result<(), NodeError> {
        if let Some(running) = self.serves() {
            return if expected.is_none_or(|epoch| epoch == running) {
                Ok(())
            } else {
                Err(remote_request_ended())
            };
        }
        self.check_not_stopping()?;
        // One read: the owner can change the route during the start.
        let chosen = self.public_route();
        let connect_only = chosen == Some(PublicRoute::Connect);
        let account = self.connect_account();
        let state = self.vault_state(vault, chosen, account.is_some())?;
        if expected.is_some_and(|epoch| epoch != state.epoch) {
            return Err(remote_request_ended());
        }
        {
            let mut notes = lock(&self.notes);
            notes.tailnet_notes.clear();
            notes.funnel_failure = None;
        }
        // The owner chose Connect: without an account there is no public route. Funnel
        // never takes its place.
        if connect_only && account.is_none() && state.route_on && !state.tailnet_on {
            return Err(error(
                "connect_no_account",
                "This Mac has no Apassy Connect account.",
            ));
        }
        // The tunnel has two sides. The agents' side (public streams, the public name as an
        // origin, the certificate order) opens only for the owner's choice; the devices'
        // side also for the paired devices.
        let connect_agents = state.route_on
            && account.is_some()
            && matches!(chosen, Some(PublicRoute::Connect | PublicRoute::Both));
        let connect = account
            .filter(|_| connect_agents || state.devices)
            .map(|mut setup| {
                if !connect_agents {
                    setup.acme = None;
                }
                setup
            });
        // The Funnel route needs the MagicDNS name; the tailnet route its address.
        let dns_name = if state.route_on && !connect_only {
            let found = match self.funnel.status() {
                Tailscale::Missing => Err(funnel_error(&FunnelError::NoTailscale)),
                Tailscale::NotConnected { state } => {
                    Err(funnel_error(&FunnelError::NotConnected(state)))
                }
                Tailscale::Connected { dns_name } => Ok(dns_name),
            };
            found.map(Some)
        } else {
            Ok(None)
        };
        let dns_name = match dns_name {
            Ok(name) => name,
            // With the tailnet route or the Connect route on, the node starts without Funnel.
            Err(failure) if state.tailnet_on || connect.is_some() => {
                self.note_funnel_failure(failure);
                None
            }
            Err(failure) => return Err(failure),
        };
        let funnel_waiting = state.route_on && !connect_only && dns_name.is_none();
        let mut tailnet_waiting = false;
        let here = match state.tailnet_on.then(|| self.tailnet_here()) {
            None => None,
            Some(Ok(here)) => Some(here),
            // Connect carries the devices until Tailscale is back ([`Node::maintain`]).
            Some(Err(failure)) if connect.is_some() => {
                lock(&self.notes).tailnet_notes.push(failure.message);
                tailnet_waiting = true;
                None
            }
            Some(Err(failure)) => return Err(failure),
        };
        self.check_not_stopping()?;
        let (key, source, retired) = self.master_key()?;
        {
            let mut notes = lock(&self.notes);
            notes.keychain_fallback = source == KeySource::File;
            notes.lost_key |= retired;
        }
        let mut team_id = state.team.clone();
        if retired {
            // A new empty node: the cloud agents of the vault are gone with the old one.
            Self::forget_agents(vault, state.epoch);
            team_id = None;
        }
        self.check_not_stopping()?;
        // The certificate key is sealed under the node key, which moves into the config.
        let certificate_key = Zeroizing::new(key.expose().as_bytes().to_vec());
        // The node certificate of the device routes: the tailnet front and the device
        // streams of the tunnel serve the same one.
        let certificate = if here.is_some() || connect.is_some() {
            Some(self.node_certificate(&state, &certificate_key)?)
        } else {
            None
        };
        // The key that seals the Connect files (derived from the node key, which is not
        // kept).
        let seal = match &connect {
            Some(_) => Some(Arc::new(
                crate::net::sealed_key::SealKey::derive(
                    &certificate_key,
                    crate::net::sealed_key::CONNECT_INFO,
                )
                .map_err(|failure| error("node_key", failure.to_string()))?,
            )),
            None => None,
        };
        drop(certificate_key);
        self.check_not_stopping()?;
        // The devices sign in with the node origin, and it never changes for a team of this
        // node: a paired device keeps its identity, and reaches the node at another
        // address (an alternative of its code, or the Connect dial). The team is this
        // node's when its pin is the pin of the certificate, or its origin is the one that
        // the vault keeps for the node. Before the first team: the tailnet address, else
        // the last origin.
        let own_origin = state
            .node_questions
            .as_ref()
            .filter(|(origin, pin)| {
                state.last_origin.as_ref() == Some(origin)
                    || certificate
                        .as_ref()
                        .is_some_and(|certificate| certificate.pin.text() == *pin)
            })
            .map(|(origin, _)| origin.clone())
            .filter(|_| certificate.is_some());
        let known_origin = own_origin
            .clone()
            .or_else(|| here.as_ref().map(|here| here.origin(state.tailnet_port)))
            .or_else(|| connect.as_ref().and(state.last_origin.clone()));
        // The public name, when something of this start needs it; else the tunnel
        // registers by itself.
        let (public_name, refused) = match (&connect, &certificate) {
            (Some(setup), Some(certificate)) if connect_agents || known_origin.is_none() => {
                match self.connect_name(setup, &certificate.pin.text()) {
                    Ok(name) => (Some(name), None),
                    Err(failure) => (None, Some(failure)),
                }
            }
            _ => (None, None),
        };
        self.check_not_stopping()?;
        // A node that never had an address: its public name with the node port (a pinned
        // origin names a port; Connect is the transport).
        let device_origin = known_origin.or_else(|| {
            public_name
                .as_ref()
                .map(|name| format!("https://{name}:{}", state.tailnet_port))
        });
        let connect_origin = public_name
            .filter(|_| connect_agents)
            .map(|name| format!("https://{name}"));
        // The first public origin: Funnel's when Funnel is up, else the public name at
        // Connect while remote access is on. With both, the public name at Connect is a
        // further origin: the node answers each request with the origin it arrived on
        // (relay docs/SPEC.md section 31.1).
        let public_url = match (&dns_name, &connect_origin, &device_origin) {
            (Some(name), _, _) => self.funnel.origin(name),
            (None, Some(connect_origin), _) => connect_origin.clone(),
            // No public route: the node origin is the only origin.
            (None, _, Some(device_origin)) => device_origin.clone(),
            (None, _, None) if connect.is_some() => {
                return Err(connect_error(&refused.unwrap_or(tunnel::Failure::NotReady)));
            }
            (None, _, None) => {
                return Err(error(
                    "route_off",
                    "Remote access is off (Bouncer > Agents).",
                ));
            }
        };
        let public_origins: Vec<String> = connect_origin
            .iter()
            .filter(|origin| dns_name.is_some() && **origin != public_url)
            .cloned()
            .collect();
        let funnel_wanted = dns_name.is_some();
        // The public listener serves Funnel, and the public streams of Connect while
        // remote access is on.
        let public_wanted = funnel_wanted || connect_origin.is_some();
        let tailnet_config = device_origin.as_ref().map(|origin| NodeTailnet {
            node_origin: origin.clone(),
            tailnet_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            tailnet_agents: false,
            push_gateway: Some(state.push_gateway.clone()),
        });
        let node = match self.backend.start_on_tailnet(
            NodeConfig {
                data_dir: self.data_dir.clone(),
                master_key: key,
                public_url: public_url.clone(),
                public_origins,
                public_listen: public_wanted
                    .then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, state.port))),
            },
            tailnet_config,
        ) {
            Ok(node) => node,
            Err(failure) => {
                // A handler that an earlier process left on for this port (a crash) must
                // not outlive a start that failed: nothing listens behind it.
                if funnel_wanted {
                    let _ = self.funnel.disable(state.port);
                }
                return Err(failure);
            }
        };
        let tailnet_target = node.tailnet_addr().zip(node.local_route_addr());
        let connect_targets = Targets {
            device: node.tailnet_addr(),
            // Without the agents' side no public stream reaches the node, also beside
            // Funnel.
            public: (connect_agents && public_wanted)
                .then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, state.port))),
        };
        let team = match team_id.map(NodeTeamId) {
            Some(team) if node.has_team(&team) => team,
            stored => {
                if stored.is_some() {
                    // The node does not know the team of the vault (its directory is new):
                    // the node ids of the vault's agents name nothing any more.
                    Self::forget_agents(vault, state.epoch);
                    lock(&self.notes).lost_key = true;
                }
                match node.create_team(TEAM_NAME) {
                    Ok(team) => {
                        let mut guard = lock(vault);
                        let saved = guard
                            .as_mut()
                            .filter(|vault| !vault.is_locked() && vault.epoch() == state.epoch)
                            .map(|vault| vault.set_cloud_node_team(Some(&team.0)));
                        if !matches!(saved, Some(Ok(()))) {
                            drop(guard);
                            node.stop();
                            return Err(error(
                                "vault_locked",
                                "The vault was locked while the node started.",
                            ));
                        }
                        team
                    }
                    Err(failure) => {
                        node.stop();
                        return Err(failure);
                    }
                }
            }
        };
        let mut shared = host::Shared::new(
            node,
            team,
            Arc::clone(vault),
            state.file.clone(),
            broker,
            state.epoch,
            public_url,
        );
        shared.on_connects = Arc::clone(&self.on_connects);
        let shared = Arc::new(shared);
        if let Err(failure) = self
            .check_not_stopping()
            .and_then(|()| shared.refresh(&[]).map(drop))
        {
            Self::teardown(&shared, None);
            return Err(failure);
        }
        // The front, after the relay: it forwards to the relay's tailnet listener.
        let mut route = match (&here, &certificate) {
            (Some(here), Some(certificate)) => {
                match self.start_route(
                    here,
                    &state,
                    tailnet_target,
                    certificate.clone(),
                    own_origin.clone(),
                ) {
                    Ok(route) => Some(route),
                    Err(failure) => {
                        Self::teardown(&shared, None);
                        return Err(failure);
                    }
                }
            }
            _ => None,
        };
        if let Some(origin) = device_origin
            .as_deref()
            .filter(|_| route.is_some() || connect.is_some())
        {
            self.note_origin(
                vault,
                &state,
                origin,
                route
                    .as_ref()
                    .filter(|_| own_origin.is_some())
                    .map(|route| route.address.as_str()),
            );
        }
        let mut funnel_on = false;
        if funnel_wanted {
            // The owner chose Connect, or a stop came, during this start.
            let refused = self.check_not_stopping().err().or_else(|| {
                (self.public_route() == Some(PublicRoute::Connect))
                    .then(|| error("node_stopped", "The remote access route changed."))
            });
            if let Some(failure) = refused {
                Self::stop_parts(&shared, None, route.take());
                return Err(failure);
            }
            match self.funnel.enable(state.port, self.last_target()) {
                Ok(_) => {
                    funnel_on = true;
                    self.note_target(state.port);
                }
                Err(failure) if route.is_some() || connect.is_some() => {
                    self.note_funnel_failure(funnel_error(&failure));
                }
                Err(failure) => {
                    Self::teardown(&shared, None);
                    return Err(funnel_error(&failure));
                }
            }
        }
        let host = match host::spawn(Arc::clone(&shared)) {
            Ok(host) => host,
            Err(_) => {
                Self::stop_parts(&shared, None, route.take());
                if funnel_on {
                    let _ = self.funnel.disable(state.port);
                }
                return Err(error(
                    "node_failed",
                    "The host thread of the node did not start.",
                ));
            }
        };
        let current = {
            let guard = lock(vault);
            guard
                .as_ref()
                .is_some_and(|vault| !vault.is_locked() && vault.epoch() == state.epoch)
        };
        if let Err(failure) = self.check_not_stopping().and_then(|()| {
            if current {
                Ok(())
            } else {
                Err(error(
                    "node_stopped",
                    "The vault was locked while the node started.",
                ))
            }
        }) {
            Self::stop_parts(&shared, Some(host), route.take());
            if funnel_on {
                let _ = self.funnel.disable(state.port);
            }
            return Err(failure);
        }
        // The tunnel last: it connects by itself, and a stop closes it first.
        let node_pin = certificate.as_ref().map(|certificate| certificate.pin);
        let tunnel = match (connect, certificate, seal) {
            (Some(setup), Some(certificate), Some(seal)) => {
                self.start_tunnel(setup, certificate, seal, connect_targets)
            }
            _ => None,
        };
        // Only the Connect route: the devices pair with the device origin and reach the
        // node through the dial; this Mac's own clients take a local route to it.
        let origin_waiting = tunnel.is_some() && device_origin.is_none();
        let connect_pairing = match (&route, &tunnel, &device_origin, node_pin) {
            (None, Some(_), Some(origin), Some(pin)) => tailnet_target
                .and_then(|(_, local)| crate::sync::relay_http::set_local_route(origin, local).ok())
                .map(|()| ConnectPairing {
                    origin: origin.clone(),
                    pin,
                    name: crate::sync::device_name(),
                }),
            _ => None,
        };
        *lock(&self.running) = Some(Running {
            serial: self.serial.fetch_add(1, Ordering::SeqCst) + 1,
            shared,
            host: Some(host),
            port: state.port,
            funnel_on,
            tailnet: route,
            tunnel,
            connect_origin,
            connect_agents,
            tailnet_waiting,
            funnel_waiting,
            origin_waiting,
            #[cfg(test)]
            connect_targets,
            connect_pairing,
        });
        Ok(())
    }

    /// The Connect account of this Mac, for the tunnel.
    fn connect_account(&self) -> Option<ConnectSetup> {
        lock(&self.connect)
            .clone()
            .filter(|setup| setup.auth.has_account())
    }

    /// Funnel stays off while the node runs for another route: why.
    fn note_funnel_failure(&self, failure: NodeError) {
        let mut notes = lock(&self.notes);
        notes.tailnet_notes.push(format!(
            "The public route for cloud agents is off: {}",
            failure.message
        ));
        notes.funnel_failure = Some(failure);
    }

    /// The node certificate of this start. A new one changes the pin.
    fn node_certificate(
        &self,
        state: &VaultState,
        certificate_key: &[u8],
    ) -> Result<NodeCertificate, NodeError> {
        let (certificate, new) =
            tailnet::certificate(&self.data_dir, certificate_key, &crate::sync::device_name())?;
        if new && state.node_questions.is_some() {
            lock(&self.notes).tailnet_notes.push(
                concat!(
                    "The node certificate of this ",
                    crate::computer!(),
                    " is new, so its pin changed. Pair your iPhone again."
                )
                .to_owned(),
            );
        }
        Ok(certificate)
    }

    /// The public name of the node with the certificate of `pin`: the kept registration
    /// when it has this pin, else a registration now. After a failure the tunnel registers
    /// later, and [`Node::maintain`] starts the node again with the name.
    fn connect_name(&self, setup: &ConnectSetup, pin: &str) -> Result<String, tunnel::Failure> {
        let origin = setup.auth.origin();
        if let Some(file) = tunnel::load_node_file(&self.data_dir, &origin, &setup.zone)
            .filter(|file| file.pin == pin)
        {
            return Ok(file.public_name);
        }
        tunnel::register_now(
            setup.auth.as_ref(),
            &self.data_dir,
            &crate::sync::device_name(),
            pin,
            &setup.zone,
        )
        .map(|view| view.public_name)
        .inspect_err(|failure| {
            lock(&self.notes)
                .tailnet_notes
                .push(format!("Apassy Connect: {failure}."));
        })
    }

    fn start_tunnel(
        &self,
        setup: ConnectSetup,
        certificate: NodeCertificate,
        seal: Arc<crate::net::sealed_key::SealKey>,
        targets: Targets,
    ) -> Option<TunnelHandle> {
        match Tunnel::start(TunnelOptions {
            setup,
            node_dir: self.data_dir.clone(),
            name: crate::sync::device_name(),
            certificate,
            targets,
            seal,
        }) {
            Ok(tunnel) => Some(tunnel),
            Err(failure) => {
                lock(&self.notes).tailnet_notes.push(format!(
                    "The tunnel to Apassy Connect did not start: {failure}."
                ));
                None
            }
        }
    }

    /// Give the node the Connect account of this build (the app: [`ConnectSetup::for_session`]
    /// with the one account session of the app, plan s7 unit M5b). `None` turns the Connect route off for this
    /// process. It takes effect at the next start.
    pub fn set_connect(&self, setup: Option<ConnectSetup>) {
        *lock(&self.connect) = setup;
    }

    /// This build has a Connect account for the route.
    pub fn has_connect(&self) -> bool {
        lock(&self.connect).is_some()
    }

    /// The public route that the owner chose for this Mac. `None`: no choice yet.
    pub fn public_route(&self) -> Option<PublicRoute> {
        let text = std::fs::read_to_string(self.data_dir.join(CONNECT_ROUTE_FILE)).ok()?;
        [PublicRoute::Funnel, PublicRoute::Connect, PublicRoute::Both]
            .into_iter()
            .find(|route| route.word() == text.trim())
    }

    /// Save the public route. The next start of the node uses it: the caller restarts a
    /// running node.
    pub fn save_public_route(&self, route: PublicRoute) -> Result<(), NodeError> {
        std::fs::create_dir_all(&self.data_dir)
            .and_then(|()| {
                std::fs::write(
                    self.data_dir.join(CONNECT_ROUTE_FILE),
                    format!("{}\n", route.word()),
                )
            })
            .map_err(|_| error("node_failed", "The remote access route cannot be saved."))?;
        lock(&self.notes).failure = None;
        Ok(())
    }

    /// The "Apassy Connect" route of this Mac is on, alone or beside Funnel.
    pub fn connect_route_on(&self) -> bool {
        matches!(
            self.public_route(),
            Some(PublicRoute::Connect | PublicRoute::Both)
        )
    }

    /// Turn the "Apassy Connect" route on or off. A running node stops, so the desktop
    /// starts it again with the new routes (off: the tunnel closes and no stream
    /// survives). Devices still authenticate inside the pinned TLS, and cloud agents
    /// reach the public listener only while remote access is on, where every connect
    /// asks the owner: the switch itself grants nothing.
    pub fn set_connect_route(&self, on: bool) -> Result<(), NodeError> {
        let path = self.data_dir.join(CONNECT_ROUTE_FILE);
        let saved = if on {
            std::fs::create_dir_all(&self.data_dir).and_then(|()| std::fs::write(&path, "on\n"))
        } else {
            match std::fs::remove_file(&path) {
                Err(failure) if failure.kind() != std::io::ErrorKind::NotFound => Err(failure),
                _ => Ok(()),
            }
        };
        saved.map_err(|_| error("node_failed", "The Apassy Connect route cannot be saved."))?;
        lock(&self.notes).failure = None;
        if self.is_running() {
            self.stop();
        }
        Ok(())
    }

    /// The "Apassy Connect" route as Bouncer > Agents shows it.
    pub fn connect_status(&self) -> ConnectRouteStatus {
        let tunnel = lock(&self.running)
            .as_ref()
            .and_then(|running| running.tunnel.as_ref())
            .map(TunnelHandle::status);
        let setup = self.connect_account();
        let on = self.connect_route_on();
        let reason = match &tunnel {
            Some(tunnel) => tunnel.reason,
            None if setup.is_none() => on.then_some(ConnectReason::NoAccount),
            None => lock(&self.notes)
                .failure
                .as_ref()
                .and_then(|failure| ConnectReason::of_code(&failure.code)),
        };
        let kept = setup.as_ref().and_then(|setup| {
            tunnel::load_node_file(&self.data_dir, &setup.auth.origin(), &setup.zone)
                .map(|file| file.public_name)
        });
        ConnectRouteStatus {
            available: setup.is_some(),
            on,
            running: self.is_running(),
            devices: tunnel.is_some(),
            reason,
            origin: setup.as_ref().map(|setup| setup.auth.origin()),
            public_name: tunnel
                .as_ref()
                .and_then(|status| status.public_name.clone())
                .or(kept),
            tunnel,
        }
    }

    /// The tailnet route of a start: the front on the relay's tailnet listener, then the
    /// local route of the origin to the local route listener. `targets`: the tailnet
    /// listener and the local route listener. `origin`: the origin of the team of this
    /// node, when it has one.
    fn start_route(
        &self,
        here: &TailnetHere,
        state: &VaultState,
        targets: Option<(SocketAddr, SocketAddr)>,
        certificate: NodeCertificate,
        origin: Option<String>,
    ) -> Result<TailnetRoute, NodeError> {
        let (target, local_target) = targets.ok_or_else(|| {
            error(
                "node_failed",
                "The relay of the node has no tailnet listener.",
            )
        })?;
        self.check_not_stopping()?;
        let previous_local_port = std::fs::read_to_string(self.data_dir.join(SERVE_TCP_PORT_FILE))
            .ok()
            .and_then(|text| text.trim().parse().ok());
        let route = TailnetRoute::start(tailnet::RouteOptions {
            here,
            port: state.tailnet_port,
            origin,
            certificate,
            target,
            local_target,
            previous_local_port,
            cli: Arc::clone(&self.cli),
            name: crate::sync::device_name(),
        })?;
        if let Some(local_port) = route.serve_local_port() {
            let _ = std::fs::write(
                self.data_dir.join(SERVE_TCP_PORT_FILE),
                local_port.to_string(),
            );
        }
        Ok(route)
    }

    /// Keep the node origin in the vault. `address`: the Tailscale address of now, for a
    /// team of this node, whose origin never changes: an iPhone that paired at an earlier
    /// address, without another way in its code, must pair again.
    fn note_origin(
        &self,
        vault: &SharedVault,
        state: &VaultState,
        origin: &str,
        address: Option<&str>,
    ) {
        if address.is_some_and(|address| address != origin) && names_an_address(origin) {
            lock(&self.notes).tailnet_notes.push(
                concat!(
                    "The Tailscale address of this ",
                    crate::computer!(),
                    " changed. If an iPhone cannot connect, pair it again."
                )
                .to_owned(),
            );
        }
        if state.last_origin.as_deref() == Some(origin) {
            return;
        }
        let mut guard = lock(vault);
        if let Some(vault) = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == state.epoch)
        {
            let _ = vault.set_cloud_node_origin(Some(origin));
        }
    }

    /// Stop the node and join the host thread.
    fn teardown(shared: &host::Shared, host: Option<JoinHandle<()>>) {
        if let Some(node) = shared.take_node() {
            node.stop();
        }
        if let Some(host) = host {
            let _ = host.join();
        }
    }

    /// Stop the parts in the order of a stop: the front, the relay and the host thread,
    /// then the local route.
    fn stop_parts(
        shared: &host::Shared,
        host: Option<JoinHandle<()>>,
        route: Option<TailnetRoute>,
    ) {
        let mut route = route;
        if let Some(route) = route.as_mut() {
            route.stop_front();
        }
        Self::teardown(shared, host);
        if let Some(route) = route {
            route.finish();
        }
    }

    /// Stop the node: every session ends and every run key goes, the Funnel route goes
    /// off, and the host thread ends. A start on its way gives up, and this call waits
    /// for it. Nothing runs, and no route of the node is on, after it returns.
    pub fn stop(&self) {
        self.stop_running(None);
    }

    /// Stop the running node; with `only`, only when it is the start of that number.
    fn stop_running(&self, only: Option<u64>) {
        self.stop_running_for_epoch(only, None, || true);
    }

    fn stop_running_for_epoch(
        &self,
        only: Option<u64>,
        epoch: Option<[u8; 32]>,
        live: impl Fn() -> bool,
    ) {
        self.stops_waiting.fetch_add(1, Ordering::SeqCst);
        let one = lock(&self.start_lock);
        self.stops_waiting.fetch_sub(1, Ordering::SeqCst);
        let running = {
            let mut running = lock(&self.running);
            if !live()
                || only.is_some_and(|serial| running.as_ref().map(|r| r.serial) != Some(serial))
                || epoch
                    .is_some_and(|epoch| running.as_ref().map(|r| r.shared.epoch()) != Some(epoch))
            {
                return;
            }
            running.take()
        };
        let Some(mut running) = running else {
            return;
        };
        // A move waits for a device of the node team: its key goes with the node.
        lock(&self.moving).take();
        // The tunnel first: its WebSocket closes and every stream through it ends.
        if let Some(mut tunnel) = running.tunnel.take() {
            tunnel.stop();
        }
        // The summary rows, while the vault is still open (at a quit; a lock wrote its
        // own rows already).
        host::end_all_sessions(&running.shared, "the node stopped");
        // The front first, then the node: the sessions end at once, before the slower
        // command line. Then the local route of the origin.
        Self::stop_parts(&running.shared, running.host.take(), running.tailnet.take());
        if let Some(pairing) = running.connect_pairing.take() {
            crate::sync::relay_http::clear_local_route(&pairing.origin);
        }
        if running.funnel_on {
            let _ = self.funnel.disable(running.port);
        }
        drop(one);
    }

    /// Check the routes of a running node: when the tailnet name changed or the Funnel
    /// handler is gone, or the Tailscale address of this Mac changed, stop it (the desktop
    /// starts it again with the new address; the sessions end). It also stops a node that
    /// started without Tailscale once Tailscale is back, so that it gets that route, but
    /// not during a pairing or a session of an agent. A tailnet that is down keeps the
    /// node: the front follows the addresses. Only the node that it checked is stopped.
    /// Returns true when it stopped the node.
    pub fn maintain(&self) -> bool {
        let held = lock(&self.pairing_hold).map(|(epoch, _)| epoch);
        let Some((serial, port, public_url, funnel_on, on_tailnet, connect_late, waiting)) =
            lock(&self.running).as_ref().map(|running| {
                let held = held == Some(running.shared.epoch());
                // The tunnel registered after a start without the public name: start
                // again with it.
                let connect_late = running
                    .tunnel
                    .as_ref()
                    .and_then(|tunnel| tunnel.status().public_name)
                    .is_some_and(|name| {
                        running.origin_waiting
                            || (!held
                                && running.connect_agents
                                && running.connect_origin != Some(format!("https://{name}")))
                    });
                let free = !held && running.shared.live_sessions().is_empty();
                (
                    running.serial,
                    running.port,
                    running.shared.public_url.clone(),
                    running.funnel_on,
                    running
                        .tailnet
                        .as_ref()
                        .map(|route| (route.address.clone(), route.port)),
                    connect_late,
                    (
                        free && running.tailnet_waiting,
                        free && running.funnel_waiting,
                    ),
                )
            })
        else {
            return false;
        };
        let (tailnet_waiting, funnel_waiting) = waiting;
        let mut stop = connect_late
            || (tailnet_waiting && self.tailnet_here().is_ok())
            || (funnel_waiting && matches!(self.funnel.status(), Tailscale::Connected { .. }));
        if funnel_on {
            let name_changed = match self.funnel.status() {
                Tailscale::Connected { dns_name } => self.funnel.origin(&dns_name) != public_url,
                _ => true,
            };
            let route_gone = self
                .funnel
                .serve_state(port)
                .is_ok_and(|state| state.funnel_port != funnel::PortUse::Ours);
            stop |= name_changed || route_gone;
        }
        if let Some((address, tailnet_port)) = on_tailnet
            && !self.test_loopback
            && let Ok(here) = tailnet::find(self.cli.as_ref())
        {
            stop |= here.origin(tailnet_port) != address;
        }
        if stop {
            self.stop_running(Some(serial));
            return !self.is_running();
        }
        false
    }

    /// Stop a node that started without Tailscale when Tailscale is back, also during a
    /// session of an agent: the owner makes a pairing code now, and its address must be
    /// the tailnet one. The next start takes the route.
    #[cfg(feature = "host")]
    pub(crate) fn take_tailnet(&self) {
        let waiting = lock(&self.running)
            .as_ref()
            .filter(|running| running.tailnet_waiting)
            .map(|running| running.serial);
        if waiting.is_some() && self.tailnet_here().is_ok() {
            self.stop_running(waiting);
        }
    }

    fn shared(&self) -> Option<Arc<host::Shared>> {
        lock(&self.running)
            .as_ref()
            .map(|running| Arc::clone(&running.shared))
    }

    /// The MCP URL of the running node, while its Funnel route is on.
    fn mcp_url(&self) -> Option<String> {
        lock(&self.running)
            .as_ref()
            .filter(|running| running.funnel_on)
            .map(|running| format!("{}/mcp", running.shared.public_url))
    }

    /// The MCP URL of remote agents on the running node: Funnel's while Funnel is on, else
    /// the public name at Connect while Connect is their route. The caller checks that
    /// remote access is on.
    #[cfg(feature = "host")]
    pub(crate) fn remote_mcp_url(&self) -> Option<String> {
        self.mcp_url().or_else(|| {
            lock(&self.running)
                .as_ref()
                .and_then(|running| running.connect_origin.as_ref())
                .map(|origin| format!("{origin}/mcp"))
        })
    }

    /// True while the running node serves cloud agents through Connect.
    #[cfg(feature = "host")]
    pub(crate) fn agents_on_connect(&self) -> bool {
        lock(&self.running)
            .as_ref()
            .is_some_and(|running| running.connect_agents)
    }

    /// True while the Funnel route of the running node is on.
    fn funnel_running(&self) -> bool {
        lock(&self.running)
            .as_ref()
            .is_some_and(|running| running.funnel_on)
    }

    /// The node for the remote access block. It runs the Tailscale command line.
    pub fn status(&self, vault: &SharedVault) -> NodeStatus {
        let tailscale = self.funnel.status();
        let (route_on, port) = {
            let guard = lock(vault);
            guard
                .as_ref()
                .filter(|vault| !vault.is_locked())
                .and_then(|vault| vault.cloud_node_setting().ok())
                .map_or((false, None), |setting| (setting.route_on, setting.port))
        };
        let running = self.is_running();
        let funnel_running = self.funnel_running();
        // With Connect alone, the state of Tailscale is no problem of remote access.
        let connect_only = self.public_route() == Some(PublicRoute::Connect);
        // The MCP URL only while the public route is on: a node that runs for the tailnet
        // only has no address for remote agents.
        let url = self
            .mcp_url()
            .or_else(|| match &tailscale {
                _ if connect_only => self
                    .connect_status()
                    .public_name
                    .map(|name| format!("https://{name}/mcp")),
                Tailscale::Connected { dns_name } => {
                    Some(format!("{}/mcp", self.funnel.origin(dns_name)))
                }
                _ => None,
            })
            .filter(|_| route_on);
        let mut warnings = Vec::new();
        let notes = lock(&self.notes);
        if let Some(failure) = &notes.failure {
            warnings.push(failure.message.clone());
        }
        let problem = notes
            .failure
            .as_ref()
            .filter(|_| route_on && !running)
            .and_then(|failure| RouteProblem::of(failure, self.funnel.port()))
            // The node runs for the devices, and Funnel did not come on beside it.
            .or_else(|| {
                notes
                    .funnel_failure
                    .as_ref()
                    .filter(|_| route_on && running && !connect_only && !funnel_running)
                    .and_then(|failure| RouteProblem::of(failure, self.funnel.port()))
                    .map(|problem| match problem {
                        // Another port is only for a node that does not run.
                        RouteProblem::PortTaken { .. } => {
                            RouteProblem::PortTaken { alternative: None }
                        }
                        problem => problem,
                    })
            })
            .or(match &tailscale {
                _ if !route_on || connect_only => None,
                Tailscale::Missing => Some(RouteProblem::NoTailscale),
                Tailscale::NotConnected { .. } => Some(RouteProblem::NotConnected),
                Tailscale::Connected { .. } => None,
            });
        // The feed of this Mac says `problem` while the route is on and this holds.
        note_remote_access_problem(problem.is_some());
        if notes.lost_key {
            warnings.push("The node lost its key or the team of this vault, so Apassy started it empty. Add your cloud agents again.".to_owned());
        }
        if notes.keychain_fallback {
            warnings.push("The node key is a file in the Apassy folder. Other programs of your user can read it.".to_owned());
        }
        drop(notes);
        if let Some(shared) = self.shared() {
            for (item, why) in &lock(&shared.catalog).skipped {
                warnings.push(format!(
                    "Item {item} is not offered to cloud agents: {why}."
                ));
            }
        }
        if route_on {
            warnings.push(
                concat!(
                    "The name of this ",
                    crate::computer!(),
                    " is in public certificate logs while the route is on. The ",
                    crate::computer!(),
                    " must stay awake and the vault unlocked for each run."
                )
                .to_owned(),
            );
        }
        warnings.extend(lock(&self.notes).tailnet_notes.iter().cloned());
        let keychain_fallback = lock(&self.notes).keychain_fallback;
        let tailnet = self.tailnet_status(vault);
        NodeStatus {
            tailscale,
            route_on,
            running,
            url,
            port,
            keychain_fallback,
            warnings,
            problem,
            funnel_port: self.funnel.port(),
            tailnet,
            connect: self.connect_status(),
        }
    }

    /// The Funnel port of the route: 8443, or 10000 after [`Node::use_funnel_port`].
    pub fn funnel_port(&self) -> u16 {
        self.funnel.port()
    }

    /// "Use Port 10000": the route uses the Funnel `port` (8443 or 10000) from the next
    /// start, and the node directory keeps the choice. The MCP address changes, so a
    /// remote agent connects again with the new address. Only while the node does not
    /// run (the block offers it for a failed start); a failed start is tried again.
    pub fn use_funnel_port(&self, port: u16) -> Result<(), NodeError> {
        if !funnel::is_funnel_port(port) {
            return Err(error(
                "invalid_port",
                "Funnel takes only port 8443 or 10000.",
            ));
        }
        let _one = lock(&self.start_lock);
        if self.is_running() {
            return Err(error(
                "node_running",
                "Turn remote access off before you change its port.",
            ));
        }
        std::fs::create_dir_all(&self.data_dir)
            .and_then(|()| std::fs::write(self.data_dir.join(FUNNEL_PORT_FILE), port.to_string()))
            .map_err(|_| error("node_failed", "The port cannot be saved."))?;
        self.funnel.set_port(port);
        lock(&self.notes).failure = None;
        note_remote_access_problem(false);
        Ok(())
    }

    /// The tailnet route for Settings > Devices. With the route on and the node stopped,
    /// it asks Tailscale for the origin that a start would have.
    pub fn tailnet_status(&self, vault: &SharedVault) -> TailnetStatus {
        let setting = {
            let guard = lock(vault);
            guard
                .as_ref()
                .filter(|vault| !vault.is_locked())
                .and_then(|vault| vault.cloud_node_setting().ok())
        };
        let Some(setting) = setting else {
            return TailnetStatus {
                port: tailnet::port_or_default(None),
                push_gateway: tailnet::DEFAULT_PUSH_GATEWAY.to_owned(),
                ..TailnetStatus::default()
            };
        };
        let port = tailnet::port_or_default(setting.tailnet_port);
        let mut status = TailnetStatus {
            on: setting.tailnet_on,
            port,
            push_gateway: setting
                .push_gateway
                .clone()
                .unwrap_or_else(|| tailnet::DEFAULT_PUSH_GATEWAY.to_owned()),
            ..TailnetStatus::default()
        };
        let running = lock(&self.running).as_ref().and_then(|running| {
            running.tailnet.as_ref().map(|route| {
                (
                    route.origin.clone(),
                    route.bound(),
                    route.route,
                    route.pin,
                    route.name.clone(),
                )
            })
        });
        match running {
            Some((origin, bound, route, pin, name)) => {
                status.running = true;
                status.origin = Some(origin);
                status.bound = bound;
                status.serve_fallback = route == FrontRoute::ServeTcp;
                status.pin = Some(pin.text());
                status.pin_words = Some(tailnet::pin_words(&pin));
                status.name = Some(name);
            }
            None if setting.tailnet_on => {
                status.origin = self.tailnet_here().ok().map(|here| here.origin(port));
            }
            None => {}
        }
        // The questions team of the vault, on this node or elsewhere.
        let (membership, own) = {
            let guard = lock(vault);
            let open = guard.as_ref().filter(|vault| !vault.is_locked());
            (
                open.and_then(|vault| {
                    crate::relay::membership::primary_membership(vault)
                        .ok()
                        .flatten()
                }),
                open.and_then(|vault| self.own_questions_team(vault))
                    .is_some(),
            )
        };
        let Some(membership) = membership else {
            return status;
        };
        // The next start keeps the origin of the team.
        if own && !status.running && status.origin.is_some() {
            status.origin = Some(membership.relay_url.clone());
        }
        // A node with only the Connect route pairs with its own origin (plan s7 unit M5).
        let connect_origin = lock(&self.running)
            .as_ref()
            .filter(|running| running.tailnet.is_none())
            .and_then(|running| running.connect_pairing.as_ref())
            .map(|pairing| pairing.origin.clone());
        let here = status
            .origin
            .as_deref()
            .or(connect_origin.as_deref())
            .is_some_and(|origin| questions_team::on_node(&membership, origin));
        if !here {
            status.questions_elsewhere = Some(membership.relay_url.clone());
            return status;
        }
        status.questions_team = Some(membership.team_id.clone());
        if !status.running && connect_origin.is_none() {
            return status;
        }
        let team = NodeTeamId(membership.team_id.clone());
        let devices = self
            .shared()
            .and_then(|shared| shared.with_node(|node| node.devices(&team)))
            .and_then(Result::ok)
            .unwrap_or_default();
        let guard = lock(vault);
        let open = guard.as_ref().filter(|vault| !vault.is_locked());
        status.devices = devices
            .into_iter()
            .map(|device| {
                let trusted = open.and_then(|vault| {
                    vault
                        .trusted_device_by_relay_id(&membership.team_id, device.id)
                        .ok()
                        .flatten()
                });
                NodeDeviceView {
                    id: device.id,
                    name: trusted
                        .as_ref()
                        .map_or_else(|| device.name.clone(), |trusted| trusted.name.clone()),
                    kind: trusted.as_ref().map(|trusted| trusted.kind),
                    role: device.role,
                    key_holder: device.key_holder,
                    created_at: device.created_at,
                    last_seen_at: device.last_seen_at,
                    push: device.push,
                    this_mac: device.id == membership.device_id,
                }
            })
            .collect();
        status
    }

    /// Turn the tailnet route on or off. The caller passed the owner check for on
    /// (`OwnerRequest::SetTailnetRoute`, unit N7); off takes reach away and needs none. A
    /// running node starts again with the new route: the desktop starts it at its next
    /// comparison (the desktop calls `node_changed`).
    pub fn set_tailnet(&self, vault: &SharedVault, on: bool) -> Result<(), NodeError> {
        {
            let mut guard = lock(vault);
            let vault = guard
                .as_mut()
                .filter(|vault| !vault.is_locked())
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            vault
                .set_cloud_tailnet_on(on)
                .map_err(|_| error("vault_error", "The route setting cannot be saved."))?;
        }
        if self.is_running() && self.tailnet_running() != on {
            self.stop();
        }
        Ok(())
    }

    /// Set the port of the node origin (`None`: 8444). A new port changes the origin:
    /// every paired device pairs again, so Settings offers it only before the first
    /// pairing. A running route starts again on the new port.
    pub fn set_tailnet_port(
        &self,
        vault: &SharedVault,
        port: Option<u16>,
    ) -> Result<(), NodeError> {
        {
            let mut guard = lock(vault);
            let vault = guard
                .as_mut()
                .filter(|vault| !vault.is_locked())
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            vault.set_cloud_tailnet_port(port).map_err(|_| {
                error(
                    "invalid_request",
                    "Choose a port from 1024 to 65535, not 8443 or 10000.",
                )
            })?;
        }
        let running_port = lock(&self.running)
            .as_ref()
            .and_then(|running| running.tailnet.as_ref().map(|route| route.port));
        if running_port.is_some_and(|running| running != tailnet::port_or_default(port)) {
            self.stop();
        }
        Ok(())
    }

    /// The running tailnet route: its origin, pin, alternatives, and name, and the vault
    /// session that the node serves. `tailnet_off` when it does not run.
    fn route_info(&self) -> Result<(String, String, [u8; 32]), NodeError> {
        let running = lock(&self.running);
        let running = running.as_ref().ok_or_else(|| {
            error(
                "tailnet_off",
                concat!(
                    "The node of this ",
                    crate::computer!(),
                    " is not on the tailnet. Turn on “Reachable on your tailnet”."
                ),
            )
        })?;
        if running.tailnet.is_none()
            && let Some(pairing) = &running.connect_pairing
        {
            // Only the Connect route (plan s7 unit M5).
            return Ok((
                pairing.origin.clone(),
                pairing.name.clone(),
                running.shared.epoch(),
            ));
        }
        let route = running.tailnet.as_ref().ok_or_else(|| {
            error(
                "tailnet_off",
                concat!(
                    "The node of this ",
                    crate::computer!(),
                    " is not on the tailnet. Turn on “Reachable on your tailnet”."
                ),
            )
        })?;
        Ok((
            route.origin.clone(),
            route.name.clone(),
            running.shared.epoch(),
        ))
    }

    /// The origin, the pin, and the tailnet alternatives that a new node team names: the
    /// tailnet route, else the route of a node with only the Connect route (plan s7 unit
    /// M5; its code adds the Connect route as its last alternative).
    fn pairing_trust(&self) -> Result<(String, crate::net::pin::Pin, Vec<String>), NodeError> {
        let running = lock(&self.running);
        let running = running
            .as_ref()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?;
        if let Some(route) = &running.tailnet {
            return Ok((route.origin.clone(), route.pin, route.alt.clone()));
        }
        running
            .connect_pairing
            .as_ref()
            .map(|pairing| (pairing.origin.clone(), pairing.pin, Vec::new()))
            .ok_or_else(|| error("node_stopped", "The node is not running."))
    }

    /// The pin and the alternatives of the running route: the certificate that the front
    /// serves now.
    fn route_trust(&self) -> Result<(String, Vec<String>), NodeError> {
        let running = lock(&self.running);
        let running = running
            .as_ref()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?;
        if let Some(route) = &running.tailnet {
            return Ok((route.pin.text(), route.alt.clone()));
        }
        running
            .connect_pairing
            .as_ref()
            .map(|pairing| (pairing.pin.text(), Vec::new()))
            .ok_or_else(|| error("node_stopped", "The node is not running."))
    }

    /// Give `membership`, a team of this node, the pin and the alternatives of the running
    /// route, in the vault too, when they differ: the node certificate was replaced (its
    /// key did not open) or the alternatives changed. This Mac is that node and reaches it
    /// through the local route, so the stored pin only feeds the pairing links. Without
    /// this, every new pairing link would carry the old pin and every iPhone would refuse
    /// it (N8-2).
    fn take_route_trust(
        &self,
        vault: &SharedVault,
        epoch: [u8; 32],
        membership: &mut RelayMembership,
    ) -> Result<(), NodeError> {
        let (pin, alt) = self.route_trust()?;
        if membership.pin.as_deref() == Some(pin.as_str()) && membership.alt == alt {
            return Ok(());
        }
        let mut guard = lock(vault);
        let open = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
            .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
        open.set_membership_trust(&membership.team_id, Some(&pin), &alt)
            .map_err(|_| error("vault_error", "The relay membership cannot be saved."))?;
        membership.pin = Some(pin);
        membership.alt = alt;
        Ok(())
    }

    /// The questions team of the open vault on this node (plan D6): the membership of an
    /// earlier call, or a new team of devices with this Mac, named `device_name`, as its
    /// first device; the vault keeps it (`adopt_node_team`) and the questions worker uses
    /// it. The caller passed the owner check for `OwnerAction::EnableRelayQuestions` with
    /// the node origin. `conflict`: the questions of the vault go through another relay
    /// (use [`Node::move_approvals`]) or through a team of another Mac.
    pub fn ensure_questions_team(
        &self,
        vault: &SharedVault,
        device_name: &str,
    ) -> Result<RelayMembership, NodeError> {
        let (origin, _, epoch) = self.route_info()?;
        let found = {
            let guard = lock(vault);
            let open = guard
                .as_ref()
                .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            let any = crate::relay::membership::primary_membership(open)
                .map_err(|_| error("vault_error", "The relay memberships cannot be read."))?;
            let other_team = crate::relay::membership::existing_questions_team(open)
                .ok()
                .flatten();
            (any, other_team)
        };
        let shared = self
            .shared()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?;
        // The team of an earlier directory of this node, which the new one replaces.
        let mut lost: Option<String> = None;
        match found {
            (Some(mut membership), _) if questions_team::on_node(&membership, &origin) => {
                let team = NodeTeamId(membership.team_id.clone());
                if shared.with_node(|node| node.has_team(&team)) == Some(true) {
                    self.take_route_trust(vault, epoch, &mut membership)?;
                    return Ok(membership);
                }
                // The node lost the team (its directory is new): the membership names
                // nothing. A new team takes its place in one vault step, below.
                lost = Some(membership.team_id);
            }
            (Some(_), _) => {
                return Err(error(
                    "conflict",
                    concat!(
                        "The approvals of this vault go through another relay. Move them to this ",
                        crate::computer!(),
                        " first."
                    ),
                ));
            }
            (None, Some(_)) => {
                return Err(error(
                    "conflict",
                    concat!(
                        "This vault has its approvals on another ",
                        crate::computer!(),
                        ". Join them from that ",
                        crate::computer!(),
                        " with “Add an iPhone or a ",
                        crate::computer!(),
                        "…”."
                    ),
                ));
            }
            (None, None) => {}
        }
        let route_err = || error("node_stopped", "The node is not running.");
        let membership = {
            let (origin, pin, alt) = self.pairing_trust()?;
            shared
                .with_node(|node| {
                    questions_team::new_node_team_at(node, &origin, &pin, &alt, device_name)
                })
                .ok_or_else(route_err)??
        };
        let mut guard = lock(vault);
        let open = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
            .ok_or_else(|| error("vault_locked", "The vault was locked."))?;
        match lost {
            Some(old) => crate::relay::membership::move_questions_to_node(
                open,
                &membership,
                &old,
                device_name,
            )
            .map(drop),
            None => {
                crate::relay::membership::adopt_node_team(open, &membership, device_name).map(drop)
            }
        }
        .map_err(questions_team::sync_error)?;
        Ok(membership)
    }

    /// A pairing link of the questions team of the open vault on this node, for an iPhone
    /// or another Mac: the node origin, the pin, the alternatives, and the node name
    /// (node-pairing-v1 section 6), with the client that lists and confirms the devices
    /// that use it. The sheet appends the ADR 0032 handoff (`PairingChannel::link`). It
    /// makes a relay call through the local route: call it off the UI thread.
    pub fn pairing_link(
        &self,
        vault: &SharedVault,
    ) -> Result<(QuestionsClient, LinkCode), NodeError> {
        let (client, url, name) = self.pairing_client(vault, None)?;
        let link = client
            .create_link()
            .and_then(|code| code.for_origin(&url, Some(&name)))
            .map_err(questions_team::sync_error)?;
        Ok((client, link))
    }

    /// The client of this Mac's device in the questions team of the open vault on this
    /// node, and what its pairing codes name: the node origin with the pin and the
    /// alternatives of now, `tunnel` as the last alternative (node-pairing-v1 section 7a),
    /// and the node name. No relay call.
    pub fn pairing_client(
        &self,
        vault: &SharedVault,
        tunnel: Option<crate::sync::TunnelRoute>,
    ) -> Result<(QuestionsClient, crate::sync::RelayUrl, String), NodeError> {
        let (origin, name, epoch) = self.route_info()?;
        let mut membership = {
            let guard = lock(vault);
            let open = guard
                .as_ref()
                .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            questions_team::node_questions_membership(open, &origin)?
        }
        .ok_or_else(|| {
            error(
                "not_found",
                concat!(
                    "This vault has no approvals on this ",
                    crate::computer!(),
                    " yet. Turn them on first."
                ),
            )
        })?;
        // The link names the certificate that the front serves now, never a stored pin
        // of a replaced one (N8-2).
        self.take_route_trust(vault, epoch, &mut membership)?;
        let client =
            QuestionsClient::from_membership(&membership).map_err(questions_team::sync_error)?;
        let url = crate::sync::membership_relay_url(&membership)
            .and_then(|url| url.with_tunnel(tunnel))
            .map_err(questions_team::sync_error)?;
        Ok((client, url, name))
    }

    /// Revoke a device of the questions team of the open vault on this node: its tokens
    /// stop at once and its push handle goes (`RunningNode::revoke_device`), and its trusted
    /// device row goes with a new question key, so it cannot read the next questions. The
    /// caller passed the owner check (`OwnerRequest::RevokeNodeDevice`, unit N7). This Mac
    /// itself is refused (`conflict`).
    pub fn revoke_device(
        &self,
        vault: &SharedVault,
        device_id: u64,
        device_uuid: &str,
    ) -> Result<(), NodeError> {
        let (origin, _, epoch) = self.route_info()?;
        let membership = {
            let guard = lock(vault);
            let open = guard
                .as_ref()
                .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            questions_team::node_questions_membership(open, &origin)?
        }
        .ok_or_else(|| {
            error(
                "not_found",
                concat!(
                    "This vault has no approvals on this ",
                    crate::computer!(),
                    "."
                ),
            )
        })?;
        if device_id == membership.device_id {
            return Err(error(
                "conflict",
                concat!(
                    "This ",
                    crate::computer!(),
                    " holds the approvals of the vault. Turn them off instead."
                ),
            ));
        }
        // Resolve the request's stable UUID before making any remote change.
        {
            let guard = lock(vault);
            let open = guard
                .as_ref()
                .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                .ok_or_else(|| error("vault_locked", "The vault changed or was locked."))?;
            open.trusted_device_by_relay_id(&membership.team_id, device_id)
                .map_err(|_| error("vault_error", "The device mapping cannot be read."))?
                .filter(|device| device.uuid == device_uuid)
                .ok_or_else(|| {
                    error(
                        "not_found",
                        "The trusted device or its relay mapping is missing.",
                    )
                })?;
        }
        let team = NodeTeamId(membership.team_id.clone());
        let shared = self
            .shared()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?;
        shared
            .with_node(|node| node.revoke_device(&team, device_id))
            .ok_or_else(|| error("node_stopped", "The node is not running."))??;
        Self::finish_device_revoke(vault, epoch, device_uuid)?;
        Ok(())
    }

    fn finish_device_revoke(
        vault: &SharedVault,
        epoch: [u8; 32],
        device_uuid: &str,
    ) -> Result<(), NodeError> {
        let mut guard = lock(vault);
        let open = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
            .ok_or_else(|| {
                error(
                    "vault_locked",
                    "The vault changed or was locked. Device removal is incomplete.",
                )
            })?;
        if !open
            .remove_trusted_device_and_rotate(device_uuid)
            .map_err(|_| error("vault_error", "The device row cannot be removed."))?
        {
            return Err(error("not_found", "The trusted device row is missing."));
        }
        Ok(())
    }

    /// "Move approvals to this Mac", step 1 (ADR 0037, Migration; plan D6): a new team of
    /// devices on this node for the questions of the open vault, while they still go
    /// through the hosted relay. Returns the client of this Mac's device in it: the sheet
    /// shows its pairing link (`LinkCode::for_origin`) and confirms the iPhone
    /// with it (a new device key and a new confirmation are unavoidable: identity is per
    /// team, ADR 0019 §4). Then [`Node::finish_move`]. A move that runs is replaced. The
    /// caller passed the owner check for `OwnerAction::EnableRelayQuestions` with the node
    /// origin. `not_found`: the questions of the vault do not go through another relay.
    pub fn move_approvals(
        &self,
        vault: &SharedVault,
        device_name: &str,
    ) -> Result<MoveStart, NodeError> {
        let (origin, _, epoch) = self.route_info()?;
        let hosted = {
            let guard = lock(vault);
            let open = guard
                .as_ref()
                .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            crate::relay::membership::primary_membership(open)
                .map_err(|_| error("vault_error", "The relay memberships cannot be read."))?
        };
        let hosted = hosted
            .filter(|membership| !questions_team::on_node(membership, &origin))
            .ok_or_else(|| {
                error(
                    "not_found",
                    "The approvals of this vault do not go through another relay.",
                )
            })?;
        let route_err = || error("node_stopped", "The node is not running.");
        let shared = self.shared().ok_or_else(route_err)?;
        let node = {
            let (origin, pin, alt) = self.pairing_trust()?;
            shared
                .with_node(|node| {
                    questions_team::new_node_team_at(node, &origin, &pin, &alt, device_name)
                })
                .ok_or_else(route_err)??
        };
        let client = QuestionsClient::from_membership(&node).map_err(questions_team::sync_error)?;
        let url = crate::sync::membership_relay_url(&node).map_err(questions_team::sync_error)?;
        let (_, name, _) = self.route_info()?;
        let start = MoveStart {
            client,
            team_id: node.team_id.clone(),
            hosted_team: hosted.team_id.clone(),
            url,
            name,
        };
        *lock(&self.moving) = Some(Move {
            epoch,
            node,
            hosted_team: hosted.team_id,
        });
        Ok(start)
    }

    /// The move now.
    pub fn move_state(&self) -> MoveState {
        lock(&self.moving)
            .as_ref()
            .map_or(MoveState::Idle, |moving| MoveState::Pairing {
                team_id: moving.node.team_id.clone(),
                hosted_team: moving.hosted_team.clone(),
            })
    }

    /// Give up a move: its key goes from memory. The team stays unused on the node.
    pub fn cancel_move(&self) {
        lock(&self.moving).take();
    }

    /// "Move approvals to this Mac", step 2, after a device of the vault joined the node
    /// team (its confirmation wrote its trusted device row): the questions of the vault go
    /// through the node team now (`move_questions_to_node`), and the devices of the old
    /// notifications-only team leave the hosted relay (`DELETE /v1/devices/{id}`, best
    /// effort: first the other devices, then this Mac's own). A relay sync team keeps its
    /// devices. The feed and the access requests follow the questions team. It makes relay
    /// calls: call it off the UI thread.
    pub fn finish_move(
        &self,
        vault: &SharedVault,
        device_name: &str,
    ) -> Result<MoveDone, NodeError> {
        self.finish_move_with(vault, device_name, true)
    }

    /// [`Node::finish_move`] for a hosted team that only this Mac is in: only this Mac
    /// leaves the hosted relay, so a device that this Mac does not know keeps its place
    /// there.
    #[cfg(feature = "host")]
    pub(crate) fn finish_move_alone(
        &self,
        vault: &SharedVault,
        device_name: &str,
    ) -> Result<MoveDone, NodeError> {
        self.finish_move_with(vault, device_name, false)
    }

    fn finish_move_with(
        &self,
        vault: &SharedVault,
        device_name: &str,
        remove_others: bool,
    ) -> Result<MoveDone, NodeError> {
        let moving = lock(&self.moving)
            .take()
            .ok_or_else(|| error("not_found", "No move of the approvals runs."))?;
        let hosted = {
            let mut guard = lock(vault);
            let open = guard
                .as_mut()
                .filter(|vault| !vault.is_locked() && vault.epoch() == moving.epoch)
                .ok_or_else(|| {
                    error(
                        "vault_locked",
                        "The vault was locked. Start the move again.",
                    )
                })?;
            crate::relay::membership::move_questions_to_node(
                open,
                &moving.node,
                &moving.hosted_team,
                device_name,
            )
            .map_err(questions_team::sync_error)?
        };
        let team_id = moving.node.team_id.clone();
        let mut hosted_removed = false;
        if crate::relay::membership::questions_only(&hosted)
            && let Ok(client) = QuestionsClient::from_membership(&hosted)
        {
            let own = hosted.device_id;
            let others: Vec<u64> = remove_others
                .then(|| client.devices().ok())
                .flatten()
                .map(|devices| {
                    devices
                        .into_iter()
                        .filter(|device| device.id != own && !device.current)
                        .map(|device| device.id)
                        .collect()
                })
                .unwrap_or_default();
            let mut all = true;
            for device in others {
                all &= client.remove_device(device).is_ok();
            }
            // The last device of the last owner may be refused: its key is gone anyway.
            let _ = client.remove_device(own);
            client.close();
            hosted_removed = all;
        }
        Ok(MoveDone {
            team_id,
            hosted_removed,
        })
    }

    /// "Move Approvals to Connect", step 2 (plan s7 unit M5, section 5), after a device
    /// joined the node team with a code that carries the Connect route: the questions of
    /// the vault go through the node team now, but the hosted membership stays in the
    /// vault (`crate::relay::membership::move_questions_keeping_hosted`) and its devices
    /// stay on the hosted relay. The window takes them off only after the first question
    /// went round through the node team (`finish_move_to_connect`), and puts the hosted
    /// team back after a failure (`undo_move_to_connect`). No relay call.
    pub fn finish_move_keeping_hosted(
        &self,
        vault: &SharedVault,
        device_name: &str,
    ) -> Result<MoveDone, NodeError> {
        let moving = lock(&self.moving)
            .take()
            .ok_or_else(|| error("not_found", "No move of the approvals runs."))?;
        let mut guard = lock(vault);
        let open = guard
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == moving.epoch)
            .ok_or_else(|| {
                error(
                    "vault_locked",
                    "The vault was locked. Start the move again.",
                )
            })?;
        crate::relay::membership::move_questions_keeping_hosted(
            open,
            &moving.node,
            &moving.hosted_team,
            device_name,
        )
        .map_err(questions_team::sync_error)?;
        Ok(MoveDone {
            team_id: moving.node.team_id.clone(),
            hosted_removed: false,
        })
    }

    /// Turn the public route (remote access) on or off. Off stops the node at once; on
    /// lets the desktop start it. A change writes the Activity row `remote access on` or
    /// `remote access off`. On gives authority: the caller asks for the owner check
    /// first (`OwnerRequest::TurnOnRemoteAccess`).
    pub fn set_route(&self, vault: &SharedVault, on: bool) -> Result<(), NodeError> {
        {
            let mut guard = lock(vault);
            let vault = guard
                .as_mut()
                .filter(|vault| !vault.is_locked())
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            let was = vault
                .cloud_node_setting()
                .is_ok_and(|setting| setting.route_on);
            vault
                .set_cloud_route_on(on)
                .map_err(|_| error("vault_error", "The route setting cannot be saved."))?;
            if was != on {
                let _ = vault.record_activity(&NewActivity {
                    agent_id: None,
                    agent_name: String::new(),
                    item_id: None,
                    operation: if on { ACTIVITY_ROUTE_ON } else { ACTIVITY_ROUTE_OFF }.to_owned(),
                    decision: ActivityDecision::Allow,
                    reason: if on {
                        concat!("Remote access is on: remote agents can reach this ", crate::computer!(), " through Tailscale Funnel while it is awake and the vault is unlocked. Every remote run still asks you.")
                    } else {
                        concat!("Remote access is off: no remote agent reaches this ", crate::computer!(), ".")
                    }
                    .to_owned(),
                });
            }
        }
        if !on {
            lock(&self.notes).failure = None;
            note_remote_access_problem(false);
        }
        // Off stops the node (a tailnet route starts again without Funnel); on stops a
        // node that runs for the tailnet only, so that it starts again with Funnel.
        if !on || (self.is_running() && !self.funnel_running()) {
            self.stop();
        }
        Ok(())
    }

    /// The connect requests that wait for the owner, oldest first, as the host thread
    /// read them from the node last (at most a few seconds old). It reads memory only, so
    /// the UI may call it each frame. Empty while no node runs.
    pub fn pending_connects(&self) -> Vec<PendingConnect> {
        let at = now();
        self.shared()
            .map(|shared| {
                lock(&shared.connects)
                    .iter()
                    .filter(|connect| connect.expires_at > at)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Allow the connect request `id` on this Mac, after the owner check
    /// `OwnerAction::AllowConnect` (Touch ID). The errors: `Node::allow_connect_on`.
    pub fn allow_connect(
        &self,
        vault: &SharedVault,
        id: &str,
    ) -> Result<ConnectedAgent, NodeError> {
        self.allow_connect_on(vault, id, None)
    }

    /// Decide a connect request with the verified answer of an iPhone (an Allow is signed
    /// with its Face ID answer key). `authority` is checked again in the step that decides:
    /// an answer that lost it decides nothing (`Refused`). A request that the node no longer
    /// has, or that it cannot decide, is `NotPending`: the lane then settles with the end
    /// that this Mac gives it.
    pub fn answer_connect(
        &self,
        vault: &SharedVault,
        answer: &ConnectAnswer,
        authority: &ConnectAuthority,
    ) -> ConnectApplied {
        let decided = match answer.decision {
            AnswerDecision::Allow => self
                .allow_connect_on(vault, &answer.id, Some(authority))
                .map(drop),
            AnswerDecision::Deny => self.deny_connect_on(&answer.id, Some(authority)),
        };
        match decided {
            Ok(()) => ConnectApplied::Applied,
            Err(failure) if failure.code == CONNECT_ANSWER_ENDED => ConnectApplied::Refused,
            Err(_) => ConnectApplied::NotPending,
        }
    }

    /// Allow the connect request `id`: with `authority`, for the iPhone whose Face ID answer
    /// the questions lane verified; `None` for this Mac. Always a new relay agent with no
    /// item, then a vault agent of kind `cloud` with `see_all = 0`, the OAuth client, and
    /// `connected_with = oauth`, then the decision on the relay. The save and the decision
    /// are one step for the vault: a failure takes both agents back. A client that already
    /// has a live agent gets a second one ("Grok Bot 2"), with no credential: a client id
    /// is public, so an allow never connects a request to an agent that exists, and the
    /// old agent stays until the owner disconnects it. Errors:
    /// `connect_not_pending` (decided, ended, or unknown), `node_stopped`,
    /// `vault_locked`, `team_limit` (20 remote agents), `agent_not_saved` (the vault did
    /// not take the agent: the relay agent is revoked and the request denied),
    /// `connect_answer_ended` (`authority` does not hold any more: nothing was made and the
    /// request still waits).
    fn allow_connect_on(
        &self,
        vault: &SharedVault,
        id: &str,
        authority: Option<&ConnectAuthority>,
    ) -> Result<ConnectedAgent, NodeError> {
        let shared = self
            .shared()
            .ok_or_else(|| error("node_stopped", "Remote access is not running."))?;
        let serves = lock(vault).as_ref().is_some_and(|vault| {
            !vault.is_locked()
                && vault.epoch() == shared.epoch()
                && authority.is_none_or(|authority| authority.holds(vault))
        });
        if !serves {
            return Err(match authority {
                Some(_) => connect_answer_ended(),
                None => error("vault_locked", "The vault is locked."),
            });
        }
        shared.poll_connects();
        let connect = self
            .pending_connects()
            .into_iter()
            .find(|connect| connect.id == id)
            .ok_or_else(|| {
                error(
                    "connect_not_pending",
                    "This connect request does not wait any more.",
                )
            })?;
        let by = authority.map_or_else(
            || concat!("Allowed with Touch ID on this ", crate::computer!(), ".").to_owned(),
            |authority| {
                format!(
                    "Allowed with Face ID on {}.",
                    cut(authority.device_name(), MAX_NAME_BYTES)
                )
            },
        );
        let (agent_id, name) =
            match shared.allow_connect(&connect, &connect_name(&connect), authority) {
                Ok(made) => made,
                Err(failure) => {
                    if failure.code == host::AGENT_NOT_SAVED {
                        // Nothing was saved and the relay agent is revoked: the client must
                        // not wait for a connection that cannot come.
                        let _ = self.deny_connect_on(id, authority);
                    }
                    return Err(failure);
                }
            };
        // As for a deny: the request waits no more, so the Mac shows it no more before
        // the next read of the host thread.
        lock(&shared.connects).retain(|connect| connect.id != id);
        self.note_connect_end(id, ConnectEnd::Allowed);
        Self::record(
            &shared,
            Some(agent_id),
            &name,
            ACTIVITY_CONNECTED,
            ActivityDecision::Allow,
            format!(
                "{by} {name} connected with the MCP authorization flow (code {}). It sees no credential until you choose some, and every run asks you.",
                cut(&connect.code, 16)
            ),
        );
        Ok(ConnectedAgent { agent_id, name })
    }

    /// Deny the connect request `id`: the browser page says "You denied the
    /// connection." Errors: `connect_not_pending`, `node_stopped`.
    pub fn deny_connect(&self, id: &str) -> Result<(), NodeError> {
        self.deny_connect_on(id, None)
    }

    /// [`Node::deny_connect`], with `authority` for the verified answer of an iPhone
    /// (`connect_answer_ended` when it does not hold any more: the request still waits).
    fn deny_connect_on(
        &self,
        id: &str,
        authority: Option<&ConnectAuthority>,
    ) -> Result<(), NodeError> {
        let shared = self
            .shared()
            .ok_or_else(|| error("node_stopped", "Remote access is not running."))?;
        let name = lock(&shared.connects)
            .iter()
            .find(|connect| connect.id == id)
            .map_or_else(|| MCP_CLIENT_NAME.to_owned(), connect_name);
        shared.deny_connect(id, authority)?;
        lock(&shared.connects).retain(|connect| connect.id != id);
        self.note_connect_end(id, ConnectEnd::Denied);
        Self::record(
            &shared,
            None,
            &name,
            ACTIVITY_CONNECT_DENIED,
            ActivityDecision::Deny,
            format!("You denied the connection of {name}. Nothing was made."),
        );
        Ok(())
    }

    /// The connect requests that ended on this Mac since the last call (allowed, denied),
    /// oldest first. The desktop gives each to the questions lane
    /// (`QuestionsWorker::end_connect`), so the iPhone cards settle.
    pub fn take_connect_ends(&self) -> Vec<(String, ConnectEnd)> {
        lock(&self.connect_ends).drain(..).collect()
    }

    fn note_connect_end(&self, id: &str, end: ConnectEnd) {
        let mut ends = lock(&self.connect_ends);
        if ends.len() >= MAX_CONNECT_ENDS {
            ends.pop_front();
        }
        ends.push_back((id.to_owned(), end));
    }

    /// One Activity row about a remote agent, in the vault session of the node.
    fn record(
        shared: &host::Shared,
        agent_id: Option<u64>,
        name: &str,
        operation: &str,
        decision: ActivityDecision,
        reason: String,
    ) {
        shared.in_vault(|vault| {
            let _ = vault.record_activity(&NewActivity {
                agent_id,
                agent_name: cut(name, MAX_NAME_BYTES).to_owned(),
                item_id: None,
                operation: operation.to_owned(),
                decision,
                reason,
            });
        });
    }

    /// The command-line fallback (`apassy agents add-remote NAME [--days N]`): a remote
    /// agent with no item and a bearer token of `days` days (1 to 365), for a client
    /// without the MCP authorization flow. Starts the node when it does not run (the
    /// route must be on). The token is in the answer once, with the MCP address. The
    /// caller asks for the owner check first (`OwnerAction::AddRemoteAgent`).
    pub fn add_remote_agent(
        &self,
        vault: &SharedVault,
        broker: BrokerContext,
        name: &str,
        days: u32,
    ) -> Result<AddedAgent, NodeError> {
        self.add_remote_agent_fenced(vault, broker, name, days, None, || true)
    }

    /// Keep a socket request bound to the unlocked epoch from its owner check.
    /// The egui dialog uses the epoch of the vault at entry.
    pub(crate) fn add_remote_agent_fenced(
        &self,
        vault: &SharedVault,
        broker: BrokerContext,
        name: &str,
        days: u32,
        expected: Option<[u8; 32]>,
        live: impl Fn() -> bool,
    ) -> Result<AddedAgent, NodeError> {
        self.add_remote_agent_inner(
            vault,
            broker,
            name,
            days,
            RemoteRegistration::Untracked(expected),
            live,
        )
        .map(|(added, _)| added)
    }

    #[cfg(any(feature = "host", test))]
    pub(crate) fn add_remote_agent_for_cli(
        &self,
        vault: &SharedVault,
        broker: BrokerContext,
        name: &str,
        days: u32,
        epoch: [u8; 32],
        live: impl Fn() -> bool,
    ) -> Result<(AddedAgent, PendingRemoteAgent), NodeError> {
        let (added, pending) = self.add_remote_agent_inner(
            vault,
            broker,
            name,
            days,
            RemoteRegistration::Tracked(epoch),
            live,
        )?;
        Ok((
            added,
            pending.expect("a tracked registration has a handover guard"),
        ))
    }

    fn add_remote_agent_inner(
        &self,
        vault: &SharedVault,
        broker: BrokerContext,
        name: &str,
        days: u32,
        registration: RemoteRegistration,
        live: impl Fn() -> bool,
    ) -> Result<(AddedAgent, Option<PendingRemoteAgent>), NodeError> {
        let (expected, track_cli) = match registration {
            RemoteRegistration::Untracked(epoch) => (epoch, false),
            #[cfg(any(feature = "host", test))]
            RemoteRegistration::Tracked(epoch) => (Some(epoch), true),
        };
        if !REMOTE_TOKEN_DAYS.contains(&days) {
            return Err(error(
                "invalid_request",
                "The token lifetime is 1 to 365 days.",
            ));
        }
        if clean_name(name).is_empty() {
            return Err(error("invalid_request", "Name the remote agent."));
        }
        let (epoch, route_on) = {
            let guard = lock(vault);
            let vault = guard
                .as_ref()
                .filter(|vault| !vault.is_locked())
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            let epoch = vault.epoch();
            if expected.is_some_and(|expected| expected != epoch) || !live() {
                return Err(remote_request_ended());
            }
            (
                epoch,
                vault
                    .cloud_node_setting()
                    .is_ok_and(|setting| setting.route_on),
            )
        };
        if !route_on {
            return Err(error(
                "route_off",
                "Remote access is off (Bouncer > Agents).",
            ));
        }
        let running = lock(&self.running)
            .as_ref()
            .map(|r| (r.serial, r.shared.epoch(), r.funnel_on));
        if let Some((serial, running_epoch, funnel_on)) = running {
            if running_epoch != epoch {
                return Err(remote_request_ended());
            }
            if !funnel_on {
                // Restart only the tailnet instance that serves the checked epoch.
                self.stop_running_for_epoch(Some(serial), Some(epoch), &live);
            }
        }
        if !self.is_running() {
            self.start_for_epoch(vault, broker, Some(epoch), &live)?;
        }
        let shared = self
            .shared()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?;
        let (agent_id, name, created) = shared.add_agent_fenced(
            name,
            TokenIssue::Now {
                lifetime_days: days,
            },
            epoch,
            track_cli,
            live,
        )?;
        let pending = track_cli.then(|| PendingRemoteAgent {
            shared: shared.clone(),
            agent: Some(agent_id),
        });
        let token = created
            .token
            .ok_or_else(|| error("relay_error", "The node made no token for the agent."))?;
        Self::record(
            &shared,
            Some(agent_id),
            &name,
            ACTIVITY_CONNECTED,
            ActivityDecision::Allow,
            format!(
                "Added with apassy agents add-remote: a token for {days} days. {name} sees no credential until you choose some, and every run asks you."
            ),
        );
        Ok((
            AddedAgent {
                agent_id,
                name,
                token,
                expires_at: created.expires_at,
                url: format!("{}/mcp", shared.public_url),
            },
            pending,
        ))
    }

    /// The remote (cloud) agents of the open vault, with how each reaches the node now.
    /// It reads the vault, then asks the node without the vault held.
    pub fn agents(&self, vault: &SharedVault) -> Result<Vec<CloudAgentView>, NodeError> {
        let shared = self.shared();
        let at = now();
        let (mut views, epoch) = {
            let guard = lock(vault);
            let vault = guard
                .as_ref()
                .filter(|vault| !vault.is_locked())
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            // Live sessions only of the node of this vault session.
            let live = shared
                .as_ref()
                .filter(|shared| shared.epoch() == vault.epoch())
                .map(|shared| shared.live_sessions())
                .unwrap_or_default();
            let agents = vault
                .cloud_agents()
                .map_err(|_| error("vault_error", "The cloud agents cannot be read."))?;
            let views: Vec<(u64, CloudAgentView)> = agents
                .into_iter()
                .map(|agent| {
                    let connected_with = vault
                        .cloud_agent_link(agent.agent_id)
                        .ok()
                        .flatten()
                        .map_or(ConnectedWith::Token, |(_, with)| with);
                    let view = CloudAgentView {
                        items: agent
                            .items
                            .iter()
                            .map(|item| {
                                let name = vault
                                    .details(*item)
                                    .map_or_else(|_| format!("Item {item}"), |d| d.summary.title);
                                (*item, name)
                            })
                            .collect(),
                        live_session: live.iter().any(|session| {
                            session.agent_id == agent.agent_id
                                && session.expires_at.is_none_or(|end| end > at)
                        }),
                        agent_id: agent.agent_id,
                        name: agent.name,
                        connected_with,
                        // An agent of the flow made before this field has the far end.
                        token_expires_at: (connected_with == ConnectedWith::Token
                            && agent.token_expires_at < NO_TOKEN_EXPIRY)
                            .then_some(agent.token_expires_at),
                        created_at: agent.created_at,
                        last_used_at: agent.last_used_at,
                        access: None,
                    };
                    (agent.relay_agent_id, view)
                })
                .collect();
            (views, vault.epoch())
        };
        if let Some(shared) = shared.filter(|shared| shared.epoch() == epoch) {
            for (relay, view) in &mut views {
                view.access = shared
                    .with_node(|node| node.agent_access(&shared.team, NodeAgentId(*relay)))
                    .and_then(Result::ok);
            }
        }
        Ok(views.into_iter().map(|(_, view)| view).collect())
    }

    /// Disconnect (revoke) a remote agent: the vault at once; the node too, now or at its
    /// next start. Its token stops at its next request, its OAuth refresh family is
    /// revoked, the open connect requests of its client are denied, its pending runs are
    /// denied, and its sessions end. It writes the Activity row `agent disconnected`. It
    /// takes authority away: no owner check is needed (the UI confirms it in a sheet).
    pub fn revoke_agent(&self, vault: &SharedVault, agent_id: u64) -> Result<(), NodeError> {
        let shared = self.shared();
        let (relay_agent, epoch) = {
            let mut guard = lock(vault);
            let vault = guard
                .as_mut()
                .filter(|vault| !vault.is_locked())
                .ok_or_else(|| error("vault_locked", "The vault is locked."))?;
            let (relay, name) = vault
                .cloud_agents()
                .ok()
                .and_then(|agents| agents.into_iter().find(|agent| agent.agent_id == agent_id))
                .map(|agent| (agent.relay_agent_id, agent.name))
                .ok_or_else(|| error("not_found", "No such cloud agent."))?;
            vault
                .revoke_agent(agent_id)
                .map_err(|_| error("vault_error", "The agent cannot be revoked."))?;
            let _ = vault.record_activity(&NewActivity {
                agent_id: Some(agent_id),
                agent_name: name.clone(),
                item_id: None,
                operation: ACTIVITY_DISCONNECTED.to_owned(),
                decision: ActivityDecision::Allow,
                reason: format!(
                    "You disconnected {name}. Its token stops working, and it must connect again and be allowed."
                ),
            });
            (relay, vault.epoch())
        };
        // Only the node of this vault session knows the agent; else the revocation waits
        // in the vault for the node of this vault (`pending_cloud_revocations`).
        if let Some(shared) = shared.filter(|shared| shared.epoch() == epoch) {
            let revoked =
                shared.with_node(|node| node.revoke_agent(&shared.team, NodeAgentId(relay_agent)));
            if matches!(revoked, Some(Ok(())))
                || matches!(&revoked, Some(Err(e)) if e.code == "not_found")
            {
                let mut guard = lock(vault);
                if let Some(vault) = guard
                    .as_mut()
                    .filter(|vault| !vault.is_locked() && vault.epoch() == epoch)
                {
                    let _ = vault.forget_cloud_agent(agent_id);
                }
            }
            let _ = shared.refresh(&[]);
        }
        Ok(())
    }

    /// Send the catalog mirror and the item list of each remote agent to the node now:
    /// after the owner chose the credentials of a remote agent ("Choose Credentials…").
    /// The host thread does it every few seconds anyway.
    pub fn sync_catalog(&self) -> Result<(), NodeError> {
        self.shared()
            .ok_or_else(|| error("node_stopped", "The node is not running."))?
            .refresh(&[])
            .map(drop)
    }

    /// "Recent cloud activity": the newest masked audit rows of the node.
    pub fn recent_activity(&self) -> Vec<AuditRow> {
        self.shared()
            .and_then(|shared| {
                shared
                    .with_node(|node| node.recent_audit(&shared.team, None, RECENT_ROWS))
                    .and_then(Result::ok)
            })
            .unwrap_or_default()
    }

    /// The proxied requests and the other audit rows of one run of the node, newest
    /// first (masked: never a value). Logs reads them when the owner opens a cloud run;
    /// [`Node::recent_activity`] has only the newest rows of all runs. Empty while the
    /// node does not run.
    pub fn run_audit(&self, run_id: u64) -> Vec<AuditRow> {
        self.shared()
            .and_then(|shared| {
                shared
                    .with_node(|node| {
                        node.recent_audit(&shared.team, Some(NodeRunId(run_id)), RUN_AUDIT_ROWS)
                    })
                    .and_then(Result::ok)
            })
            .unwrap_or_default()
    }

    /// The node directory.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A port of the dynamic range that is free on the loopback now. The vault keeps it,
/// so the Funnel target stays the same.
fn free_port() -> Result<u16, NodeError> {
    let span = u32::from(CLOUD_PORT_MAX - CLOUD_PORT_MIN) + 1;
    let mut seed = [0u8; 4];
    getrandom::fill(&mut seed).map_err(|_| error("node_failed", "No randomness."))?;
    let start = u32::from_le_bytes(seed) % span;
    for offset in 0..u32::from(PORT_TRIES) {
        let port = CLOUD_PORT_MIN + u16::try_from((start + offset * 997) % span).unwrap_or(0);
        if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return Ok(port);
        }
    }
    Err(error(
        "node_failed",
        "No free port for the public listener of the node.",
    ))
}

#[cfg(test)]
mod tailnet_tests;
#[cfg(test)]
pub(crate) mod tests;
