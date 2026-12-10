//! The HTTP layer (docs/SPEC.md, "HTTP API").
//!
//! One accept loop, one thread per request, with limits (`config::Limits`): agent
//! paths leave a reserve of threads to members. Order for each request: `GET /healthz`;
//! the edge secret; the proxy path `/p/`; the route (404, 405); the body (413); the
//! token and its role; the endpoint. Every JSON answer is an envelope. The endpoints of
//! the owner's host (`/v1/host/...`) are not agent paths: they use the member lane.
//! Question long polls have a lane of their own (`Limits::question_long_polls`), and feed
//! long polls another (`Limits::feed_long_polls`), apart from `max_active`, so they never
//! take the threads of the member reserve, and feed polls never take a question poll's.
//!
//! An embedded node has a second listener (`Scope::Public`) that serves only `POST /mcp`
//! and the proxy, and each listener of a node counts failed authentications
//! (`AuthFailures` for its other paths, `AgentAuthFailures` by source address for `/mcp`
//! and `/p/`, docs/SPEC.md section 30.5). With `RelayConfig::oauth` (an embedded node)
//! both listeners also serve the MCP authorization flow (`oauth`, docs/SPEC.md section
//! 31), and a 401 of `POST /mcp` carries `WWW-Authenticate`. A node on the tailnet has a
//! third listener (`Scope::Tailnet`, docs/SPEC.md section 32) that its TLS front forwards
//! to: the device routes, and on the Linux node the team routes too; never the OAuth
//! flow, `/v1/connect`, or anything else (404). It counts failed authentications by
//! tailnet peer on every path (`FailureKeys::PerPeer`).

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tiny_http::{Header, Request, Response};

use crate::api::{
    self, CLIENT_PREFIX_HEADER, CLIENT_PREFIX_MAC_HEADER, ChallengeRequest, ConnectCreate,
    DecisionRequest, EDGE_HEADER, Envelope, JoinRequest, LinkCancel, LinkRequest, NewItem, Policy,
    ReleaseRequest, RunRequest, TeamCreate, TeamCreatedRef, TeamKind, TokenRequest, paths,
};
use crate::config::Limits;
use crate::error::{RelayError, RelayResult, codes};
use crate::ids::{AgentId, CollectionId, DeviceId, GrantId, ItemId, MemberId, RunId};
use crate::now_unix;
use crate::proxy::Proxy;
use crate::secret::{TokenKind, parse_token};
use crate::server::approvals::Denier;
use crate::server::auth::{self, Need, Principal};
use crate::server::feed::{self, ActionId};
use crate::server::hub::Hub;
use crate::server::questions::{self, Qid};
use crate::server::sync::{PushRequest, SyncError};
use crate::server::{
    Core, account, admin, approvals, billing_store, connect, decide, devices, host, joins, links,
    mail, mcp, oauth, push, sync, tunnel_routes,
};
use crate::session::SessionSource;

/// Seconds a client waits after 503 `busy` (`Retry-After`).
pub const BUSY_RETRY_AFTER: &str = "2";
/// `Retry-After` of `POST /v1/connect` when the relay made its Connect teams of the day.
pub const CONNECT_RETRY_AFTER: &str = "3600";
/// Seconds between two probes of the listener (`listener_alive`), and the failed probes
/// in a row after which the relay stops with an error, so its container restarts.
const LISTENER_PROBE_SECS: u64 = 10;
const LISTENER_PROBE_FAILURES: u32 = 3;
/// Seconds between two sweeps of timed out runs and expired sessions.
const MAINTENANCE_SECS: u64 = 5;
/// Seconds between two sweeps of a Connect team that had no request since its last one.
const IDLE_MAINTENANCE_SECS: u64 = 60;
/// Bad bearer tokens and session keys that one listener takes in one window on its
/// paths other than `/mcp` and `/p/` (`AuthFailures`), that one source address takes
/// on `/mcp` and `/p/` (`AgentAuthFailures`), and that one tailnet peer takes on the
/// tailnet listener. One more request in the window gets 429 `rate_limited`.
pub const AUTH_FAILURES_MAX: u32 = 20;
/// Shared tailnet bucket when Serve supplies no peer address (old Tailscale).
pub const AUTH_FAILURES_WITHOUT_PEER_MAX: u32 = 200;
/// The window of `AUTH_FAILURES_MAX`, in seconds, and the `Retry-After` of its 429.
pub const AUTH_FAILURE_WINDOW_SECS: u64 = 60;
/// Bad bearer tokens and session keys on `/mcp` and `/p/` of one listener without a
/// source address, in one window: they share one count (`AgentAuthFailures`), so it is
/// high enough that the agents of the owner keep working while a stranger floods it,
/// and a flood is still bounded (review 0.5.16, docs/SPEC.md section 30.5).
pub const AGENT_SHARED_FAILURES_MAX: u32 = 600;
/// The source addresses whose failures one listener keeps. A failure of a further
/// source counts in the shared window until a window of the table ends.
pub const AUTH_SOURCES_MAX: usize = 4096;
/// Bad bearer tokens and session keys that one `device` stream of the Connect tunnel
/// takes in one window (`TunnelDeviceFailures`). One more request on that stream in the
/// window gets 429 `rate_limited`; a new stream (a new dial) has its own count.
pub const TUNNEL_STREAM_FAILURES_MAX: u32 = 10;
/// Bad bearer tokens and session keys that all `device` streams of the Connect tunnel
/// on one listener take together in one window. Connect names no dialing account to the
/// node (connect-tunnel-v1 section 5), so this is the count of the node: above what the
/// dials of one account can bring in a window at Connect's dial rate (60 a minute, times
/// `TUNNEL_STREAM_FAILURES_MAX`), so one account alone never holds the others at 429.
pub const TUNNEL_DEVICE_FAILURES_MAX: u32 = 1200;
// One account at Connect's default dial rate (60 dials a minute) cannot reach the count of
// the node alone.
const _: () = assert!(60 * TUNNEL_STREAM_FAILURES_MAX < TUNNEL_DEVICE_FAILURES_MAX);

/// What a listener serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Every route: the hosted relay, and the loopback listener of an embedded node.
    Node,
    /// Explicit loopback-only staging service: existing Connect account, tunnel and
    /// vault-sync routes. Never mounted by the normal Relay::start entry point.
    PrelaunchConnect,
    /// Isolated authenticated carrier; only explicitly guarded account routes.
    CarrierConnect,
    /// `POST /mcp` and `/p/` only: the listener of an embedded node that Tailscale
    /// Funnel reaches. Every other request, `/healthz` included, is 404 `not_found`.
    Public,
    /// The listener that the TLS front of a node forwards to (docs/SPEC.md section 32.1):
    /// `/healthz` and the device routes (`DEVICE_EXACT`, `DEVICE_UNDER`); with `agents`
    /// (the Linux node) also the team routes (`TEAM_EXACT`, `TEAM_UNDER`, `/mcp`, `/p/`).
    /// Never the OAuth flow, `/v1/connect`, or any other path: 404 `not_found`, before
    /// any other check. No header of the front is trusted.
    Tailnet { agents: bool },
}

/// The device paths of the tailnet scope that are served exactly.
const DEVICE_EXACT: [&str; 6] = [
    paths::HEALTH,
    paths::JOIN,
    paths::TEAMS,
    paths::ME,
    paths::LEAVE,
    paths::INVITES,
];
/// The device paths of the tailnet scope that are served with every path below them.
const DEVICE_UNDER: [&str; 8] = [
    "/v1/auth",
    paths::DEVICES,
    paths::JOINS,
    paths::MEMBERS,
    paths::SYNC,
    paths::QUESTIONS,
    "/v1/push",
    paths::FEED,
];
/// The team paths of the tailnet scope of the Linux node, served exactly.
const TEAM_EXACT: [&str; 3] = [paths::ACCESS, paths::AUDIT, paths::MCP];
/// The team paths of the tailnet scope of the Linux node, with every path below them.
const TEAM_UNDER: [&str; 7] = [
    paths::COLLECTIONS,
    paths::ITEMS,
    paths::GRANTS,
    "/v1/agents",
    paths::APPROVALS,
    paths::RUNS,
    "/v1/host",
];

/// `path` is `prefix` or below it (`prefix/...`).
fn is_under(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Scope {
    /// True when this scope serves `method` on `path`.
    pub fn serves(self, method: &str, path: &str) -> bool {
        match self {
            Self::Node => true,
            Self::CarrierConnect => super::connect_ingress::supports(method, path),
            Self::PrelaunchConnect => {
                (method == "GET" && matches!(path, paths::HEALTH | "/v1/plans"))
                    || account::route(method, path).is_ok()
                    || tunnel_routes::route(method, path).is_ok()
                    || route(method, path)
                        .is_ok_and(|(_, endpoint)| endpoint.serves_in_connect_mode())
            }
            Self::Public => {
                (method == "POST" && path == paths::MCP) || path.starts_with(paths::PROXY_PREFIX)
            }
            Self::Tailnet { agents } => {
                DEVICE_EXACT.contains(&path)
                    || DEVICE_UNDER.iter().any(|prefix| is_under(path, prefix))
                    || (agents
                        && (TEAM_EXACT.contains(&path)
                            || TEAM_UNDER.iter().any(|prefix| is_under(path, prefix))
                            || path.starts_with(paths::PROXY_PREFIX)))
            }
        }
    }

    /// The MCP authorization flow is served on this listener (with `RelayConfig::oauth`):
    /// on the node and public listeners, never on the tailnet listener.
    pub fn serves_oauth(self) -> bool {
        matches!(self, Self::Node | Self::Public)
    }

    /// The kind of the audit row of a listener at its limit.
    fn limit_kind(self) -> &'static str {
        match self {
            Self::Node => "auth_limit_node",
            Self::PrelaunchConnect | Self::CarrierConnect => "auth_limit_prelaunch",
            Self::Public => "auth_limit_public",
            Self::Tailnet { .. } => "auth_limit_tailnet",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::PrelaunchConnect => "prelaunch_connect",
            Self::CarrierConnect => "carrier_connect",
            Self::Public => "public",
            Self::Tailnet { .. } => "tailnet",
        }
    }
}

/// A fixed window of `AUTH_FAILURE_WINDOW_SECS` that starts at its first failure, and
/// the failures in it.
#[derive(Debug, Default, Clone, Copy)]
struct Window {
    start: u64,
    count: u32,
}

impl Window {
    fn ended(&self, now: u64) -> bool {
        now >= self.start.saturating_add(AUTH_FAILURE_WINDOW_SECS)
    }

    /// The failures of the window at `now`: none once it ended.
    fn count(&mut self, now: u64) -> u32 {
        if self.ended(now) {
            *self = Self {
                start: now,
                count: 0,
            };
        }
        self.count
    }

    fn record(&mut self, now: u64) {
        if self.count == 0 || self.ended(now) {
            *self = Self {
                start: now,
                count: 0,
            };
        }
        self.count = self.count.saturating_add(1);
    }
}

/// The failed authentications of one listener on its paths other than `/mcp` and `/p/`:
/// bad bearer tokens in a fixed window of `AUTH_FAILURE_WINDOW_SECS` that starts at its
/// first failure, for each key. With `AUTH_FAILURES_MAX` of them, every request of those
/// paths and that key gets 429 `rate_limited` until the window ends; then the count
/// starts again. In memory only.
///
/// The node and public listeners, and the Mac's local route, use one key for the whole
/// listener (`AuthFailures::limited`, `AuthFailures::record`). The tailnet listener that
/// the TLS front forwards to uses the tailnet peer of each request for every path
/// (`Listener::counted`, N8-1), so one peer with bad tokens never locks out another
/// peer. With no PROXY address, the shared loopback key has a higher 200/min limit.
#[derive(Debug, Default)]
pub struct AuthFailures {
    /// For each key: its window.
    windows: Mutex<HashMap<IpAddr, Window>>,
}

/// The key of a listener that counts as one.
const WHOLE_LISTENER: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
/// At most this many keys. A new key past it is not counted (the front admits only
/// tailnet peers, so this many is far above a real tailnet).
pub const AUTH_FAILURE_KEYS_MAX: usize = 4096;

impl AuthFailures {
    /// True while the whole listener is at its limit.
    pub fn limited(&self, now: u64) -> bool {
        self.limited_for(WHOLE_LISTENER, now)
    }

    /// Counts one bad bearer token or session key for the whole listener.
    pub fn record(&self, now: u64) {
        self.record_for(WHOLE_LISTENER, now);
    }

    /// True while `key` is at its limit.
    pub fn limited_for(&self, key: IpAddr, now: u64) -> bool {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(window) = windows.get_mut(&key) else {
            return false;
        };
        if window.ended(now) {
            windows.remove(&key);
            return false;
        }
        window.count
            >= if key.is_loopback() {
                AUTH_FAILURES_WITHOUT_PEER_MAX
            } else {
                AUTH_FAILURES_MAX
            }
    }

    /// Counts one bad bearer token or session key of `key`.
    pub fn record_for(&self, key: IpAddr, now: u64) {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if !windows.contains_key(&key) && windows.len() >= AUTH_FAILURE_KEYS_MAX {
            windows.retain(|_, window| !window.ended(now));
            if windows.len() >= AUTH_FAILURE_KEYS_MAX {
                return;
            }
        }
        windows.entry(key).or_default().record(now);
    }
}

/// How a listener keys its failed authentications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKeys {
    /// One window for the whole listener on its paths other than `/mcp` and `/p/`, and
    /// the source addresses of `X-Forwarded-For` on those two (`AgentAuthFailures`): the
    /// node and public listeners, and the local route of the Mac
    /// (`Serving::local_route`).
    Whole,
    /// One window for each tailnet peer, on every path: the tailnet listener at this
    /// address, which the TLS front forwards to. The front names the peer of each
    /// connection in process (`apassy::net::front_peers`); a connection that it did not
    /// make is keyed by its own address, the loopback. No header is read: a peer could
    /// forge `X-Forwarded-For`.
    PerPeer(SocketAddr),
}

/// The client address of a request to `/mcp` or `/p/`: the last address of
/// `X-Forwarded-For`, which Tailscale Funnel sets to the address that connected to it.
/// An IPv6 address counts by its /64, as one host can use any address of it. Only the
/// failed-auth count reads it: it gives no identity and no authority, and a value that
/// a local program forges only puts its own failures in another count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Source(IpAddr);

impl Source {
    /// `None` without the header or with a value that is not one address.
    pub fn from_forwarded(value: Option<&str>) -> Option<Self> {
        let last = value?.rsplit(',').next()?.trim();
        let addr = match last.parse::<IpAddr>().ok()? {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => {
                    let s = v6.segments();
                    IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
                }
            },
            v4 => v4,
        };
        Some(Self(addr))
    }
}

/// The failed authentications of one listener on `/mcp` and `/p/` (review 0.5.16): a
/// window for each source address (`AUTH_FAILURES_MAX`), so a stranger with bad tokens
/// holds only their own address at 429, and one shared window for the requests without
/// an address (`AGENT_SHARED_FAILURES_MAX`). A source that the full table
/// (`AUTH_SOURCES_MAX`) cannot take counts, and is checked, in the shared window. In
/// memory only. The tailnet listener does not use it (`FailureKeys::PerPeer`).
#[derive(Debug, Default)]
pub struct AgentAuthFailures {
    state: Mutex<AgentFailureState>,
}

#[derive(Debug, Default)]
struct AgentFailureState {
    sources: HashMap<Source, Window>,
    shared: Window,
}

impl AgentFailureState {
    /// True when `source` has a window in the table or the table has room for it. A
    /// full table first drops the windows that ended.
    fn has_room(&mut self, source: &Source, now: u64) -> bool {
        if self.sources.contains_key(source) {
            return true;
        }
        if self.sources.len() >= AUTH_SOURCES_MAX {
            self.sources.retain(|_, window| !window.ended(now));
        }
        self.sources.len() < AUTH_SOURCES_MAX
    }
}

impl AgentAuthFailures {
    /// True while `source` (or, without one, the shared window) is at its limit.
    pub fn limited(&self, source: Option<Source>, now: u64) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(source) = source
            && state.has_room(&source, now)
        {
            return state
                .sources
                .get_mut(&source)
                .is_some_and(|window| window.count(now) >= AUTH_FAILURES_MAX);
        }
        state.shared.count(now) >= AGENT_SHARED_FAILURES_MAX
    }

    /// Counts one bad bearer token or session key of `source`.
    pub fn record(&self, source: Option<Source>, now: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(source) = source
            && state.has_room(&source, now)
        {
            state.sources.entry(source).or_default().record(now);
            return;
        }
        state.shared.record(now);
    }
}

/// The failed authentications of the `device` streams of the Connect tunnel on one
/// listener: a window for each stream (`TUNNEL_STREAM_FAILURES_MAX`), keyed by the serial
/// that the node's front gives the stream in process (`apassy::net::front_peers`), and
/// one window for all of them together (`TUNNEL_DEVICE_FAILURES_MAX`). The node cannot
/// tell the dialing account (Connect names none in the stream's `open`), so a stream is
/// the finest key and the node the coarsest. A stream that the full table
/// (`AUTH_SOURCES_MAX`) cannot take counts in the shared window only. In memory only.
#[derive(Debug, Default)]
pub struct TunnelDeviceFailures {
    state: Mutex<TunnelFailureState>,
}

#[derive(Debug, Default)]
struct TunnelFailureState {
    streams: HashMap<u64, Window>,
    node: Window,
}

/// Which window of a tunnel `device` stream is at its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelLimit {
    /// The stream's own window.
    Stream,
    /// The window of every `device` stream of the listener.
    Node,
}

impl TunnelDeviceFailures {
    /// The window at its limit for a request on stream `serial`, if any.
    pub fn limited(&self, serial: u64, now: u64) -> Option<TunnelLimit> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.node.count(now) >= TUNNEL_DEVICE_FAILURES_MAX {
            return Some(TunnelLimit::Node);
        }
        let stream = state.streams.get_mut(&serial)?;
        if stream.ended(now) {
            state.streams.remove(&serial);
            return None;
        }
        (stream.count >= TUNNEL_STREAM_FAILURES_MAX).then_some(TunnelLimit::Stream)
    }

    /// Counts one bad bearer token or session key on stream `serial`: in its window and
    /// in the window of every `device` stream.
    pub fn record(&self, serial: u64, now: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.node.record(now);
        if !state.streams.contains_key(&serial) && state.streams.len() >= AUTH_SOURCES_MAX {
            state.streams.retain(|_, window| !window.ended(now));
            if state.streams.len() >= AUTH_SOURCES_MAX {
                return;
            }
        }
        state.streams.entry(serial).or_default().record(now);
    }
}

/// Which failed-auth count a request is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counted {
    /// Every path but `/mcp`, `/p/`, and the MCP authorization flow: the listener's.
    Listener,
    /// `/mcp` and `/p/`: the count of the source address, or the shared one.
    Agent(Option<Source>),
    /// Every path of the tailnet listener: the count of the tailnet peer (N8-1).
    Peer(IpAddr),
    /// A request through a `public` stream of the Connect tunnel (the front names it in
    /// process, `apassy::net::front_peers`), on a listener other than the tailnet one: in
    /// no count of the listener, so a stranger's bad tokens through Connect never put a
    /// cloud agent with a good token at 429, and no header of the client is read. Connect
    /// bounds the streams of a node (docs/SPEC.md section 35.4), and each carries one
    /// request (the deadline transport): that bounds the tries.
    Tunnel,
    /// A request through a `device` stream of the Connect tunnel (on the tailnet
    /// listener), with the stream's serial: the count of that stream and the count of
    /// every `device` stream of the listener (`TunnelDeviceFailures`). Never the count of
    /// a tailnet peer, and no header of the client is read.
    TunnelDevice(u64),
}

impl Counted {
    /// The count of a request to `path`, with its `X-Forwarded-For`, on a listener that
    /// counts as one (`FailureKeys::Whole`).
    fn of(path: &str, forwarded: Option<&str>) -> Self {
        if path == paths::MCP || path.starts_with(paths::PROXY_PREFIX) {
            Self::Agent(Source::from_forwarded(forwarded))
        } else {
            Self::Listener
        }
    }

    /// The `bucket` of the audit row of a 429.
    fn bucket(self) -> &'static str {
        match self {
            Self::Listener => "listener",
            Self::Agent(Some(_)) => "source",
            Self::Agent(None) => "shared",
            Self::Peer(_) => "peer",
            Self::Tunnel => "tunnel",
            Self::TunnelDevice(_) => "tunnel_stream",
        }
    }
}

/// Routes of the tailnet scope that a stream of the Connect tunnel never reaches (404,
/// as an unknown path): a team code (`POST /v1/teams`), an invite, and a join with an
/// invite. A device of the node's account, a device of an account with a grant, and
/// Connect itself can open a `device` stream; none of them needs these through Connect
/// (docs/SPEC.md section 35.3). Device links (`/v1/devices/link`, pairing through
/// Connect) and every route that needs a device token stay.
const TUNNEL_DEVICE_REFUSED: [&str; 3] = [paths::TEAMS, paths::INVITES, paths::JOIN];

/// One listener: what it serves, and its failed-auth counts (`None` when
/// `RelayConfig::auth_limiter` is off). The MCP authorization flow is in neither: it
/// has a count for each client (`oauth::ClientFailures`).
pub struct Listener {
    pub scope: Scope,
    pub failures: Option<AuthFailures>,
    pub agent_failures: Option<AgentAuthFailures>,
    /// The counts of the `device` streams of the Connect tunnel (the tailnet listener).
    pub tunnel_failures: Option<TunnelDeviceFailures>,
    pub keys: FailureKeys,
    /// The tailnet scope on the Mac's own local route (`Serving::local_route`).
    pub local_route: bool,
    /// The bound address, to find the streams of the Connect tunnel (`front_peers`).
    pub listen: Option<SocketAddr>,
}

impl Listener {
    /// A listener with the counts on or off.
    pub fn new(scope: Scope, limiter: bool, keys: FailureKeys, local_route: bool) -> Self {
        Self {
            scope,
            failures: limiter.then(AuthFailures::default),
            agent_failures: limiter.then(AgentAuthFailures::default),
            tunnel_failures: limiter.then(TunnelDeviceFailures::default),
            keys,
            local_route,
            listen: None,
        }
    }

    fn counts(&self) -> bool {
        self.failures.is_some() || self.agent_failures.is_some() || self.tunnel_failures.is_some()
    }

    /// The serial of the Connect tunnel stream that `request` came through, when the
    /// front of this process pumps it.
    fn tunnel_serial(&self, request: &Request) -> Option<u64> {
        match (request.remote_addr(), self.listen) {
            (Some(remote), Some(listen)) => {
                apassy::net::front_peers::tunnel_stream(*remote, listen).map(|stream| stream.serial)
            }
            _ => None,
        }
    }

    /// True when `request` came through a stream of the Connect tunnel that the front of
    /// this process pumps.
    fn via_tunnel(&self, request: &Request) -> bool {
        self.tunnel_serial(request).is_some()
    }

    /// The failed-auth count of `request` to `path`.
    fn counted(&self, request: &Request, path: &str) -> Counted {
        if let Some(serial) = self.tunnel_serial(request) {
            // A `device` stream reaches the tailnet listener; a `public` stream the public
            // listener (docs/SPEC.md section 35.3).
            return if matches!(self.scope, Scope::Tailnet { .. }) {
                Counted::TunnelDevice(serial)
            } else {
                Counted::Tunnel
            };
        }
        let FailureKeys::PerPeer(listen) = self.keys else {
            let forwarded = header_value(request, "X-Forwarded-For");
            return Counted::of(path, forwarded.as_deref());
        };
        let Some(remote) = request.remote_addr().copied() else {
            return Counted::Peer(WHOLE_LISTENER);
        };
        let peer = apassy::net::front_peers::peer_of(remote, listen)
            .unwrap_or_else(|| remote.ip().to_canonical());
        Counted::Peer(peer)
    }

    fn record_failure(&self, counted: Counted, now: u64) {
        match counted {
            Counted::Listener => {
                if let Some(failures) = &self.failures {
                    failures.record(now);
                }
            }
            Counted::Peer(key) => {
                if let Some(failures) = &self.failures {
                    failures.record_for(key, now);
                }
            }
            Counted::Agent(source) => {
                if let Some(failures) = &self.agent_failures {
                    failures.record(source, now);
                }
            }
            Counted::Tunnel => {}
            Counted::TunnelDevice(serial) => {
                if let Some(failures) = &self.tunnel_failures {
                    failures.record(serial, now);
                }
            }
        }
    }

    fn limited(&self, counted: Counted, now: u64) -> bool {
        match counted {
            Counted::Listener => self
                .failures
                .as_ref()
                .is_some_and(|failures| failures.limited(now)),
            Counted::Peer(key) => self
                .failures
                .as_ref()
                .is_some_and(|failures| failures.limited_for(key, now)),
            Counted::Agent(source) => self
                .agent_failures
                .as_ref()
                .is_some_and(|failures| failures.limited(source, now)),
            Counted::Tunnel => false,
            Counted::TunnelDevice(serial) => self
                .tunnel_failures
                .as_ref()
                .is_some_and(|failures| failures.limited(serial, now).is_some()),
        }
    }

    /// The window of a tunnel `device` stream that holds `counted` at 429, for the audit.
    fn tunnel_limit(&self, counted: Counted, now: u64) -> Option<TunnelLimit> {
        let Counted::TunnelDevice(serial) = counted else {
            return None;
        };
        self.tunnel_failures.as_ref()?.limited(serial, now)
    }

    /// The kind of the audit row of a listener (or one of its peers) at its limit.
    fn limit_kind(&self) -> &'static str {
        if self.local_route {
            "auth_limit_tailnet_local"
        } else {
            self.scope.limit_kind()
        }
    }
}

/// The endpoints of the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    Me,
    TeamCreate,
    Connect,
    ConnectChallenge,
    Join,
    Challenge,
    Token,
    DeviceEnroll,
    DeviceList,
    DeviceRevoke(u64),
    KeyHolder(u64),
    LinkCreate,
    Link,
    LinkCancel,
    LinkList,
    LinkConfirm(u64),
    LinkRefuse(u64),
    JoinList,
    JoinConfirm(u64),
    JoinRefuse(u64),
    Leave,
    MemberRole(u64),
    InviteCreate,
    InviteList,
    MemberList,
    MemberRevoke(u64),
    CollectionCreate,
    CollectionList,
    PolicyPut(u64),
    ItemCreate,
    ItemList,
    ItemArchive(u64),
    GrantCreate,
    GrantList,
    GrantRevoke(u64),
    AgentCreate,
    AgentList,
    AgentRevoke(u64),
    ApprovalList,
    Approve(u64),
    Deny(u64),
    Audit,
    Access,
    RunCreate,
    RunGet(u64),
    HostRequests,
    HostRelease(u64),
    HostDeny(u64),
    Mcp,
    StandaloneAuthorityGet,
    StandaloneAuthorityInstall,
    StandaloneRetirementChallenge,
    StandaloneRetirement,
    SyncHead,
    SyncSnapshot,
    SyncPush,
    SyncReceipt,
    SyncDelete,
    QuestionPost,
    QuestionList,
    AnswerPost(Qid),
    AnswerList(Qid),
    Settle(Qid),
    PushTokenPut,
    PushTokenDelete,
    PushHandlePut,
    PushHandleDelete,
    FeedPut,
    FeedList,
    FeedDelete,
    FeedActionPost,
    FeedActionList,
    FeedActionGet(ActionId),
    FeedActionSettle(ActionId),
}

type Routed = (Need, Endpoint);

fn pick(method: &str, choices: &[(&str, Need, Endpoint)]) -> RelayResult<Routed> {
    choices
        .iter()
        .find(|(m, _, _)| *m == method)
        .map(|(_, need, endpoint)| (*need, *endpoint))
        .ok_or_else(|| {
            RelayError::new(
                codes::METHOD_NOT_ALLOWED,
                "This path does not allow this method.",
            )
        })
}

/// Resolves a method and a path to the auth need and the endpoint.
impl Endpoint {
    /// The endpoints of shared team vaults and their runs: runs, MCP, access, the host
    /// lane, and new collections, policies, items, grants, and team agents. A relay with
    /// `team_vaults` off refuses them (ADR 0037, D8). Lists, archives, and revocations
    /// stay, so a team can see and clean up what it has.
    pub fn is_team_vault_use(&self) -> bool {
        use Endpoint::*;
        matches!(
            self,
            Mcp | Access
                | RunCreate
                | RunGet(_)
                | HostRequests
                | HostRelease(_)
                | HostDeny(_)
                | CollectionCreate
                | PolicyPut(_)
                | ItemCreate
                | GrantCreate
                | AgentCreate
        )
    }
}

impl Endpoint {
    /// The routes of the free questions-only Connect path of ADR 0032 that a free Connect
    /// team loses with `APASSY_RELAY_FREE_CONNECT=0`: questions and their answers, the feed
    /// and its actions, and the push token and handle.
    pub fn is_free_connect_use(&self) -> bool {
        use Endpoint::*;
        matches!(
            self,
            QuestionPost
                | QuestionList
                | AnswerPost(_)
                | AnswerList(_)
                | Settle(_)
                | PushTokenPut
                | PushTokenDelete
                | PushHandlePut
                | PushHandleDelete
                | FeedPut
                | FeedList
                | FeedDelete
                | FeedActionPost
                | FeedActionList
                | FeedActionGet(_)
                | FeedActionSettle(_)
        )
    }

    /// The team routes that `connect` mode serves (docs/SPEC.md section 37): relay-sync-v1
    /// of a vault store, its sign-in, `GET /v1/me`, and the device list. Every other team
    /// route is 410 `hosted_retired` there.
    pub fn serves_in_connect_mode(&self) -> bool {
        use Endpoint::*;
        matches!(
            self,
            Me | Challenge
                | Token
                | DeviceList
                | SyncHead
                | SyncSnapshot
                | SyncPush
                | SyncReceipt
                | SyncDelete
        )
    }
}

/// The answer of `connect` mode to a route that Connect does not serve.
fn hosted_retired() -> RelayError {
    RelayError::new(
        codes::HOSTED_RETIRED,
        "This route is retired: this relay serves Apassy Connect only (accounts, vault stores, billing, groups, and the tunnel). Approvals and teams run on your own Apassy node (ADR 0037).",
    )
}

/// The answer to the free Connect path after `APASSY_RELAY_FREE_CONNECT=0`.
fn free_connect_ended() -> RelayError {
    RelayError::new(
        codes::FREE_CONNECT_ENDED,
        "Free approvals through this relay have ended. Use this Mac as your node over Tailscale (free), or Apassy Connect.",
    )
}

/// True when `connect` mode answers `method path` with 410 `hosted_retired` (docs/SPEC.md
/// section 37): `/mcp`, `/p/` and below, and every path of the route table whose routes
/// are not relay sync of a vault store (`Endpoint::serves_in_connect_mode`), whatever the
/// method. The paths of accounts, billing, groups, and the tunnel are served, and a path
/// that the relay never had stays 404.
pub fn retired_in_connect_mode(method: &str, path: &str) -> bool {
    if account::is_account_path(path)
        || billing_store::is_billing_path(path)
        || tunnel_routes::is_tunnel_path(path)
        || links::is_public_path(path)
        || links::viewer_file(path).is_some()
    {
        return false;
    }
    if path == paths::MCP || path.starts_with(paths::PROXY_PREFIX) {
        return true;
    }
    match route(method, path) {
        Ok((_, endpoint)) => !endpoint.serves_in_connect_mode(),
        // Another method of a known path: retired unless one of its methods is served.
        Err(error) if error.code == codes::METHOD_NOT_ALLOWED => ["GET", "POST", "PUT", "DELETE"]
            .iter()
            .filter_map(|other| route(other, path).ok())
            .all(|(_, endpoint)| !endpoint.serves_in_connect_mode()),
        Err(_) => false,
    }
}

/// The answer of a relay with `team_vaults` off to a team-vault request or the proxy.
fn team_vaults_retired() -> RelayError {
    RelayError::new(
        codes::TEAM_VAULTS_RETIRED,
        "Shared team vaults, agent runs, and the proxy are off on this relay. A team runs them on its own Apassy node (ADR 0037).",
    )
}

pub fn route(method: &str, path: &str) -> RelayResult<Routed> {
    use Endpoint::*;
    let not_found = || RelayError::new(codes::NOT_FOUND, "No such path.");
    let id = |text: &str| text.parse::<u64>().map_err(|_| not_found());
    let segments: Vec<&str> = path.strip_prefix('/').unwrap_or(path).split('/').collect();
    match segments.as_slice() {
        ["mcp"] => pick(method, &[("POST", Need::Agent, Mcp)])
            .map_err(|_| RelayError::new(codes::METHOD_NOT_ALLOWED, "MCP takes POST only.")),
        ["v1", "me"] => pick(method, &[("GET", Need::Any, Me)]),
        ["v1", "auth", "challenge"] => pick(method, &[("POST", Need::Edge, Challenge)]),
        ["v1", "auth", "token"] => pick(method, &[("POST", Need::Edge, Token)]),
        ["v1", "devices", "enroll"] => pick(method, &[("POST", Need::Member, DeviceEnroll)]),
        ["v1", "devices"] => pick(method, &[("GET", Need::Member, DeviceList)]),
        ["v1", "devices", "links"] => pick(
            method,
            &[
                ("POST", Need::Member, LinkCreate),
                ("GET", Need::Member, LinkList),
            ],
        ),
        ["v1", "devices", "link"] => pick(method, &[("POST", Need::Edge, Link)]),
        ["v1", "devices", "link", "cancel"] => pick(method, &[("POST", Need::Edge, LinkCancel)]),
        ["v1", "devices", "links", n, "confirm"] => {
            pick(method, &[("POST", Need::Member, LinkConfirm(id(n)?))])
        }
        ["v1", "devices", "links", n, "refuse"] => {
            pick(method, &[("POST", Need::Member, LinkRefuse(id(n)?))])
        }
        ["v1", "devices", n, "key-holder"] => {
            pick(method, &[("POST", Need::Owner, KeyHolder(id(n)?))])
        }
        ["v1", "devices", n] => pick(method, &[("DELETE", Need::Member, DeviceRevoke(id(n)?))]),
        ["v1", "joins"] => pick(method, &[("GET", Need::Approver, JoinList)]),
        ["v1", "joins", n, "confirm"] => {
            pick(method, &[("POST", Need::Approver, JoinConfirm(id(n)?))])
        }
        ["v1", "joins", n, "refuse"] => {
            pick(method, &[("POST", Need::Approver, JoinRefuse(id(n)?))])
        }
        ["v1", "leave"] => pick(method, &[("POST", Need::Member, Leave)]),
        ["v1", "members", n, "role"] => pick(method, &[("PUT", Need::Owner, MemberRole(id(n)?))]),
        ["v1", "join"] => pick(method, &[("POST", Need::Edge, Join)]),
        ["v1", "teams"] => pick(method, &[("POST", Need::Edge, TeamCreate)]),
        ["v1", "connect", "challenge"] => pick(method, &[("POST", Need::Edge, ConnectChallenge)]),
        ["v1", "connect"] => pick(method, &[("POST", Need::Edge, Connect)]),
        ["v1", "invites"] => pick(
            method,
            &[
                ("POST", Need::Approver, InviteCreate),
                ("GET", Need::Approver, InviteList),
            ],
        ),
        ["v1", "members"] => pick(method, &[("GET", Need::Approver, MemberList)]),
        ["v1", "members", n] => pick(method, &[("DELETE", Need::Owner, MemberRevoke(id(n)?))]),
        ["v1", "collections"] => pick(
            method,
            &[
                ("POST", Need::Approver, CollectionCreate),
                ("GET", Need::Member, CollectionList),
            ],
        ),
        ["v1", "collections", n, "policy"] => {
            pick(method, &[("PUT", Need::Approver, PolicyPut(id(n)?))])
        }
        ["v1", "items"] => pick(
            method,
            &[
                ("POST", Need::Approver, ItemCreate),
                ("GET", Need::Member, ItemList),
            ],
        ),
        ["v1", "items", n] => pick(method, &[("DELETE", Need::Approver, ItemArchive(id(n)?))]),
        ["v1", "grants"] => pick(
            method,
            &[
                ("POST", Need::Approver, GrantCreate),
                ("GET", Need::Approver, GrantList),
            ],
        ),
        ["v1", "grants", n] => pick(method, &[("DELETE", Need::Approver, GrantRevoke(id(n)?))]),
        ["v1", "agents"] => pick(
            method,
            &[
                ("POST", Need::Member, AgentCreate),
                ("GET", Need::Member, AgentList),
            ],
        ),
        ["v1", "agents", n] => pick(method, &[("DELETE", Need::Member, AgentRevoke(id(n)?))]),
        ["v1", "approvals"] => pick(method, &[("GET", Need::Approver, ApprovalList)]),
        ["v1", "approvals", n, "approve"] => {
            pick(method, &[("POST", Need::Approver, Approve(id(n)?))])
        }
        ["v1", "approvals", n, "deny"] => pick(method, &[("POST", Need::Approver, Deny(id(n)?))]),
        ["v1", "audit"] => pick(method, &[("GET", Need::Approver, Audit)]),
        ["v1", "access"] => pick(method, &[("GET", Need::Agent, Access)]),
        ["v1", "runs"] => pick(method, &[("POST", Need::Agent, RunCreate)]),
        ["v1", "runs", n] => pick(method, &[("GET", Need::Agent, RunGet(id(n)?))]),
        ["v1", "host", "requests"] => pick(method, &[("GET", Need::Owner, HostRequests)]),
        ["v1", "host", "requests", n, "release"] => {
            pick(method, &[("POST", Need::Owner, HostRelease(id(n)?))])
        }
        ["v1", "host", "requests", n, "deny"] => {
            pick(method, &[("POST", Need::Owner, HostDeny(id(n)?))])
        }
        ["v1", "sync"] => pick(method, &[("DELETE", Need::Owner, SyncDelete)]),
        ["v1", "standalone", "authority"] => pick(
            method,
            &[
                ("GET", Need::Member, StandaloneAuthorityGet),
                ("POST", Need::Edge, StandaloneAuthorityInstall),
            ],
        ),
        ["v1", "standalone", "retirement", "challenge"] => pick(
            method,
            &[("POST", Need::Edge, StandaloneRetirementChallenge)],
        ),
        ["v1", "standalone", "retirement"] => {
            pick(method, &[("POST", Need::Edge, StandaloneRetirement)])
        }
        ["v1", "sync", "head"] => pick(method, &[("GET", Need::Member, SyncHead)]),
        ["v1", "sync", "snapshot"] => pick(
            method,
            &[
                ("GET", Need::Member, SyncSnapshot),
                ("PUT", Need::Member, SyncPush),
            ],
        ),
        ["v1", "sync", "receipt"] => pick(method, &[("POST", Need::Member, SyncReceipt)]),
        ["v1", "questions"] => pick(
            method,
            &[
                ("POST", Need::Member, QuestionPost),
                ("GET", Need::Member, QuestionList),
            ],
        ),
        ["v1", "questions", qid, "answers"] => {
            let qid = questions::path_qid(qid)?;
            pick(
                method,
                &[
                    ("POST", Need::Member, AnswerPost(qid)),
                    ("GET", Need::Member, AnswerList(qid)),
                ],
            )
        }
        ["v1", "questions", qid, "settle"] => pick(
            method,
            &[("POST", Need::Member, Settle(questions::path_qid(qid)?))],
        ),
        ["v1", "push", "token"] => pick(
            method,
            &[
                ("PUT", Need::Member, PushTokenPut),
                ("DELETE", Need::Member, PushTokenDelete),
            ],
        ),
        ["v1", "push", "handle"] => pick(
            method,
            &[
                ("PUT", Need::Member, PushHandlePut),
                ("DELETE", Need::Member, PushHandleDelete),
            ],
        ),
        ["v1", "feed"] => pick(
            method,
            &[
                ("PUT", Need::Member, FeedPut),
                ("GET", Need::Member, FeedList),
                ("DELETE", Need::Member, FeedDelete),
            ],
        ),
        ["v1", "feed", "actions"] => pick(
            method,
            &[
                ("POST", Need::Member, FeedActionPost),
                ("GET", Need::Member, FeedActionList),
            ],
        ),
        ["v1", "feed", "actions", id] => pick(
            method,
            &[(
                "GET",
                Need::Member,
                FeedActionGet(feed::path_action_id(id)?),
            )],
        ),
        ["v1", "feed", "actions", id, "settle"] => pick(
            method,
            &[(
                "POST",
                Need::Member,
                FeedActionSettle(feed::path_action_id(id)?),
            )],
        ),
        _ => Err(not_found()),
    }
}

/// What the accept loop needs.
pub struct Serving {
    pub hub: Arc<Hub>,
    /// The proxy of `/p/`; `None` in `connect` mode (docs/SPEC.md section 37).
    pub proxy: Option<Arc<Proxy>>,
    pub server: tiny_http::Server,
    pub stop: Arc<AtomicBool>,
    /// What this listener serves. Only the `Node` listener runs the maintenance.
    pub scope: Scope,
    /// The limits of this listener's lanes.
    pub limits: Limits,
    /// A tailnet-scope listener for the Mac's own clients (the local route of the node
    /// origin, N8-1): the TLS front never forwards to it, so no tailnet peer shares its
    /// failed-auth count. It counts as one window.
    pub local_route: bool,
}

/// True for a path that agents use: the proxy, MCP, runs, and access. These
/// requests can be slow (a long poll, a slow upstream host), so they never take the
/// slots kept for members and approvers.
pub fn is_agent_path(url: &str) -> bool {
    let path = url.split_once('?').map_or(url, |(path, _)| path);
    path.starts_with(paths::PROXY_PREFIX)
        || path == "/mcp"
        || path == "/v1/access"
        || path == "/v1/runs"
        || path.starts_with("/v1/runs/")
}

/// The long polls that have threads of their own, apart from `max_active`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollKind {
    /// `GET /v1/questions` or `GET /v1/questions/{qid}/answers` with a `wait` above 0:
    /// the question lane (`Limits::question_long_polls`, docs/SPEC.md 25.5).
    Question,
    /// `GET /v1/feed`, `GET /v1/feed/actions`, or `GET /v1/feed/actions/{id}` with a
    /// `wait` above 0: the feed lane (`Limits::feed_long_polls`, docs/SPEC.md 27.7).
    Feed,
}

/// The kind of a question or feed long poll, or `None` for any other request.
pub fn poll_kind(method: &str, url: &str) -> Option<PollKind> {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let one_segment = |rest: &str| !rest.is_empty() && !rest.contains('/');
    let waits = method == "GET"
        && query_param(query, "wait")
            .and_then(|wait| wait.parse::<u64>().ok())
            .is_some_and(|wait| wait > 0);
    if !waits {
        return None;
    }
    if path == paths::QUESTIONS
        || path
            .strip_prefix("/v1/questions/")
            .and_then(|rest| rest.strip_suffix("/answers"))
            .is_some_and(one_segment)
    {
        return Some(PollKind::Question);
    }
    let feed = path == paths::FEED
        || path == paths::FEED_ACTIONS
        || path
            .strip_prefix("/v1/feed/actions/")
            .is_some_and(one_segment);
    feed.then_some(PollKind::Feed)
}

/// True for a question long poll with a `wait` above 0 (docs/SPEC.md 25.5).
pub fn is_question_poll(method: &str, url: &str) -> bool {
    poll_kind(method, url) == Some(PollKind::Question)
}

/// The threads a request runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    Health,
    Rejected,
    /// Members, approvers, the host, `/healthz`: any of `max_active`.
    Member,
    /// The proxy, MCP, runs, access: `max_active` without the member reserve.
    Agent,
    /// A question long poll: `question_long_polls`, apart from `max_active`.
    Question,
    /// A feed long poll: `feed_long_polls`, apart from `max_active` and the question
    /// lane.
    Feed,
}

/// The request threads in use: all of them, those of agent paths, and the question and
/// feed long polls (not in `all`).
struct Slots {
    all: AtomicUsize,
    agent: AtomicUsize,
    questions: AtomicUsize,
    feeds: AtomicUsize,
    health: AtomicUsize,
    rejected: AtomicUsize,
}

impl Slots {
    fn release(&self, lane: Lane) {
        match lane {
            Lane::Health => {
                self.health.fetch_sub(1, Ordering::Relaxed);
            }
            Lane::Rejected => {
                self.rejected.fetch_sub(1, Ordering::Relaxed);
            }
            Lane::Question => {
                self.questions.fetch_sub(1, Ordering::Relaxed);
            }
            Lane::Feed => {
                self.feeds.fetch_sub(1, Ordering::Relaxed);
            }
            Lane::Agent => {
                self.all.fetch_sub(1, Ordering::Relaxed);
                self.agent.fetch_sub(1, Ordering::Relaxed);
            }
            Lane::Member => {
                self.all.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Owns the global slots even if the handler panics or its thread cannot start.
struct SlotGuard {
    slots: Arc<Slots>,
    lane: Lane,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.slots.release(self.lane);
    }
}

/// Owns one team's agent slot until the response and handler are complete.
struct TeamSlotGuard {
    core: Arc<Core>,
}

impl TeamSlotGuard {
    /// One agent slot of the team. Over `agent_requests`: `None`, and a `limit_reached`
    /// row. `checked`: the caller's token was checked. On the proxy path it was not (the
    /// session is found later), so the row is one of `Core::outside_limit`.
    fn take(core: &Arc<Core>, now: u64, checked: bool) -> Option<Self> {
        let limits = core
            .team_limits
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let acquired = core
            .agent_requests
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < limits.agent_requests as usize).then_some(active + 1)
            })
            .is_ok();
        drop(limits);
        if acquired {
            Some(Self { core: core.clone() })
        } else {
            if checked {
                let _ = core
                    .store
                    .with(|conn| core.limit_error_on(conn, now, "agent_requests"));
            } else {
                core.outside_limit(now, "agent_requests");
            }
            None
        }
    }
}

impl Drop for TeamSlotGuard {
    fn drop(&mut self) {
        self.core.agent_requests.fetch_sub(1, Ordering::Relaxed);
    }
}

/// True when a TCP connection to the listener at `addr` (an unspecified address as the
/// loopback) opens within a second. tiny_http accepts on a thread of its own and drops
/// the listener when that thread ends, for example when it cannot start a thread for a
/// connection (out of PIDs): then no request comes any more, and the process would stay
/// up without serving.
pub fn listener_alive(addr: std::net::SocketAddr) -> bool {
    let mut target = addr;
    if target.ip().is_unspecified() {
        target.set_ip(match target {
            std::net::SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            std::net::SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    std::net::TcpStream::connect_timeout(&target, Duration::from_secs(1)).is_ok()
}

/// Accepts requests until `stop` is set. At most `max_active` requests run at
/// once, and agent paths leave `member_reserve` of them free. A request over a
/// limit gets 503 `busy` with `Retry-After`. Returns an error when tiny_http's accept
/// thread ended (an accept error, or `LISTENER_PROBE_FAILURES` failed probes of the
/// listener in a row), so the process exits non-zero and `restart` brings it back.
pub fn serve(serving: Serving) -> RelayResult<()> {
    let Serving {
        hub,
        proxy,
        server,
        stop,
        scope,
        limits,
        local_route,
    } = serving;
    let listen = server.server_addr().to_ip();
    let keys = match (scope, listen) {
        (Scope::Tailnet { .. }, Some(addr)) if !local_route => FailureKeys::PerPeer(addr),
        _ => FailureKeys::Whole,
    };
    let listener = Arc::new(Listener {
        listen,
        ..Listener::new(scope, hub.config.auth_limiter, keys, local_route)
    });
    let agent_max = limits.max_active.saturating_sub(limits.member_reserve);
    let slots = Arc::new(Slots {
        all: AtomicUsize::new(0),
        agent: AtomicUsize::new(0),
        questions: AtomicUsize::new(0),
        feeds: AtomicUsize::new(0),
        health: AtomicUsize::new(0),
        rejected: AtomicUsize::new(0),
    });
    // The maintenance of every team runs on its own thread, so many teams never slow the
    // accept loop. One for the relay: the public listener has none. The billing part has
    // a thread of its own: its Stripe calls never hold the teams' pass.
    let maintenance = matches!(
        scope,
        Scope::Node | Scope::PrelaunchConnect | Scope::CarrierConnect
    )
    .then(|| {
        let (hub, stop) = (hub.clone(), stop.clone());
        std::thread::Builder::new()
            .name("relay-maintenance".to_string())
            .spawn(move || {
                let mut last = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                    if last.elapsed() >= Duration::from_secs(MAINTENANCE_SECS) {
                        last = Instant::now();
                        maintain_teams(&hub, now_unix());
                    }
                }
            })
    });
    if maintenance.as_ref().is_some_and(Result::is_err) {
        eprintln!("apassy-relay: the maintenance thread cannot start");
    }
    let billing_maintenance = (scope == Scope::Node && hub.billing.is_some()).then(|| {
        let (hub, stop) = (hub.clone(), stop.clone());
        std::thread::Builder::new()
            .name("relay-billing".to_string())
            .spawn(move || {
                let mut last = Instant::now();
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                    if last.elapsed() >= Duration::from_secs(MAINTENANCE_SECS) {
                        last = Instant::now();
                        // The pass stops between accounts when the relay stops.
                        maintain_billing_until(&hub, now_unix(), &|| stop.load(Ordering::Relaxed));
                    }
                }
            })
    });
    if billing_maintenance.as_ref().is_some_and(Result::is_err) {
        eprintln!("apassy-relay: the billing maintenance thread cannot start");
    }
    // The code mail of public links (docs/SPEC.md section 38.7): a thread of its own, so a
    // slow SMTP server never holds a request or the maintenance pass.
    let mail_sender =
        (scope == Scope::Node && hub.links().is_some_and(|links| links.mail_sender())).then(|| {
            let (hub, stop) = (hub.clone(), stop.clone());
            std::thread::Builder::new()
                .name("relay-mail".to_string())
                .spawn(move || mail::run(hub, stop))
        });
    if mail_sender.as_ref().is_some_and(Result::is_err) {
        eprintln!("apassy-relay: the mail thread cannot start: no code mail is sent");
        if let Some(links) = hub.links() {
            links.mail_stopped();
        }
    }
    let mut probed = Instant::now();
    let mut failed_probes = 0;
    let mut outcome = Ok(());
    while !stop.load(Ordering::Relaxed) {
        if let Some(addr) = listen
            && probed.elapsed() >= Duration::from_secs(LISTENER_PROBE_SECS)
        {
            probed = Instant::now();
            failed_probes = if listener_alive(addr) {
                0
            } else {
                failed_probes + 1
            };
            if failed_probes >= LISTENER_PROBE_FAILURES {
                eprintln!(
                    "apassy-relay: the listener on {addr} does not accept connections any more: stopping, so the container restarts"
                );
                outcome = Err(RelayError::internal("The listener stopped."));
                break;
            }
        }
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(request)) => {
                // Only the accept loop takes a slot, so a load and an add do not race.
                let poll = poll_kind(request.method().as_str(), request.url());
                let lane = if request.method().as_str() == "GET" && request.url() == "/healthz" {
                    Lane::Health
                } else if poll == Some(PollKind::Question)
                    && slots.questions.load(Ordering::Relaxed) < limits.question_long_polls
                {
                    Lane::Question
                } else if poll == Some(PollKind::Feed)
                    && slots.feeds.load(Ordering::Relaxed) < limits.feed_long_polls
                {
                    Lane::Feed
                } else if is_agent_path(request.url()) {
                    Lane::Agent
                } else {
                    Lane::Member
                };
                let full = match lane {
                    Lane::Health => slots.health.load(Ordering::Relaxed) >= 4,
                    Lane::Rejected => unreachable!(),
                    Lane::Question | Lane::Feed => false,
                    Lane::Agent => {
                        slots.all.load(Ordering::Relaxed) >= limits.max_active
                            || slots.agent.load(Ordering::Relaxed) >= agent_max
                    }
                    Lane::Member => slots.all.load(Ordering::Relaxed) >= limits.max_active,
                };
                if full {
                    // Never write or drain a refused body on the accept loop. A bounded
                    // refusal lane closes input first; overflow closes the transport.
                    request.abort_input();
                    if slots.rejected.load(Ordering::Relaxed) >= 8 {
                        request.abort();
                        drop(request);
                        continue;
                    }
                    slots.rejected.fetch_add(1, Ordering::Relaxed);
                    let guard = SlotGuard {
                        slots: slots.clone(),
                        lane: Lane::Rejected,
                    };
                    let _ = std::thread::Builder::new()
                        .name("relay-refusal".into())
                        .spawn(move || {
                            let _guard = guard;
                            respond_busy(request);
                        });
                } else {
                    match lane {
                        Lane::Health => {
                            slots.health.fetch_add(1, Ordering::Relaxed);
                        }
                        Lane::Rejected => unreachable!(),
                        Lane::Question => {
                            slots.questions.fetch_add(1, Ordering::Relaxed);
                        }
                        Lane::Feed => {
                            slots.feeds.fetch_add(1, Ordering::Relaxed);
                        }
                        Lane::Agent => {
                            slots.all.fetch_add(1, Ordering::Relaxed);
                            slots.agent.fetch_add(1, Ordering::Relaxed);
                        }
                        Lane::Member => {
                            slots.all.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let (hub, proxy, listener) = (hub.clone(), proxy.clone(), listener.clone());
                    let guard = SlotGuard {
                        slots: slots.clone(),
                        lane,
                    };
                    // Only a question or feed poll in its own lane may wait: one that
                    // overflows into the member lane is answered at once.
                    let hold = matches!(lane, Lane::Question | Lane::Feed);
                    let _ = std::thread::Builder::new()
                        .name("relay-request".to_string())
                        .spawn(move || {
                            let _guard = guard;
                            handle(&hub, proxy.as_deref(), &listener, request, hold);
                        });
                }
            }
            Ok(None) => {}
            // tiny_http's accept thread sends its error and ends: nothing is accepted
            // any more.
            Err(error) => {
                eprintln!(
                    "apassy-relay: the listener failed ({error}): stopping, so the container restarts"
                );
                outcome = Err(RelayError::internal("The listener failed."));
                break;
            }
        }
    }
    if outcome.is_err() {
        stop.store(true, Ordering::Relaxed);
    }
    if let Some(Ok(handle)) = maintenance {
        let _ = handle.join();
    }
    if let Some(Ok(handle)) = billing_maintenance {
        let _ = handle.join();
    }
    if let Some(Ok(handle)) = mail_sender {
        if let Some(links) = hub.links() {
            links.wake();
        }
        let _ = handle.join();
    }
    outcome
}

/// One maintenance pass over every team: timed out runs, expired sessions, joins,
/// links, and questions, old sync heads, and a warning for a Connect team near or at its
/// file cap (`audit::watch_cap`; nothing is deleted). A Connect team with no request
/// since its last pass is passed over until `IDLE_MAINTENANCE_SECS` went by: its expiries
/// are read at request time too, so the pass only writes them down.
pub fn maintain(hub: &Hub, now: u64) {
    maintain_teams(hub, now);
    maintain_billing(hub, now);
}

/// The teams and accounts part of `maintain`: the relay's maintenance thread runs it,
/// and the billing part runs on a thread of its own, so a slow Stripe never holds it.
pub fn maintain_teams(hub: &Hub, now: u64) {
    for core in hub.all() {
        let last_pass = core.maintained_at.load(Ordering::Relaxed);
        let idle = core.last_request.load(Ordering::Relaxed) < last_pass
            && now < last_pass.saturating_add(IDLE_MAINTENANCE_SECS);
        if core.hosted() && idle {
            continue;
        }
        core.maintained_at.store(now, Ordering::Relaxed);
        // First, so a failed sweep below does not hide a full file.
        let level = crate::server::audit::watch_cap(&core, now)
            .unwrap_or(crate::server::audit::CapLevel::Ok);
        let swept = approvals::maintenance(&core, now)
            .and_then(|()| devices::maintenance(&core, now))
            .and_then(|()| joins::expire(&core, now))
            .and_then(|()| sync::maintenance(&core, now))
            .and_then(|()| questions::maintenance(&core, now));
        // The feed sweep writes no row: it runs also when a sweep above failed (a full
        // file), so old feeds and actions still go.
        let swept = feed::maintenance(&core, now).and(swept);
        // A full file refuses the rows of a sweep too: `watch_cap` warned about it, at
        // most once an hour, so the pass does not log it again every few seconds.
        if let Err(error) = swept
            && !(error.code == codes::TEAM_LIMIT && level != crate::server::audit::CapLevel::Ok)
        {
            eprintln!(
                "apassy-relay: the maintenance sweep of team {} failed",
                core.team
            );
        }
    }
    // Connect accounts: the removals that wait for a vault store, old links, and old
    // account audit rows (docs/SPEC.md section 33).
    if hub.config.connect.accounts {
        account::maintain(hub, now);
    }
    // Public links: expired links and codes, old mails, and the links of deleted accounts
    // (docs/SPEC.md section 38).
    if let Some(links) = hub.links() {
        links.maintain(&hub.directory.store, now);
    }
}

/// Connect billing: event ids older than 30 days, the reads of Stripe, and the stores of
/// plans at their deletion day (docs/SPEC.md section 34.6), at most once an hour.
pub fn maintain_billing(hub: &Hub, now: u64) {
    maintain_billing_until(hub, now, &|| false);
}

/// `maintain_billing` that stops between accounts once `stop` answers true.
pub fn maintain_billing_until(hub: &Hub, now: u64, stop: &dyn Fn() -> bool) {
    if let Some(billing) = hub.billing.as_deref() {
        let last = hub.billing_maintained_at.load(Ordering::Relaxed);
        if last == 0 || now >= last.saturating_add(billing_store::MAINTENANCE_SECS) {
            hub.billing_maintained_at.store(now, Ordering::Relaxed);
            if billing_store::maintain_until(hub, billing, now, stop).is_err() {
                eprintln!("apassy-relay: the billing maintenance pass failed");
            }
        }
    }
}

fn header_value(request: &Request, name: &'static str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_string())
}

fn json_header() -> Header {
    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("static header")
}

fn no_store_header() -> Header {
    Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).expect("static header")
}

fn respond_json(request: Request, status: u16, envelope: &Envelope, close: bool) {
    respond_json_with(request, status, envelope, close, Vec::new());
}

/// A JSON answer with extra headers (`ETag`, `Retry-After`).
fn respond_json_with(
    request: Request,
    status: u16,
    envelope: &Envelope,
    close: bool,
    headers: Vec<Header>,
) {
    let body = serde_json::to_vec(envelope).unwrap_or_default();
    // The body is in memory: always `Content-Length`, never chunked.
    let mut response = Response::from_data(body)
        .with_status_code(status)
        .with_header(json_header())
        .with_header(no_store_header())
        .with_chunked_threshold(usize::MAX);
    if close && let Ok(header) = Header::from_bytes(&b"Connection"[..], &b"close"[..]) {
        response.add_header(header);
    }
    let own_retry = headers
        .iter()
        .any(|header| header.field.equiv("Retry-After"));
    if status == 503
        && !own_retry
        && let Ok(header) = Header::from_bytes(&b"Retry-After"[..], BUSY_RETRY_AFTER.as_bytes())
    {
        response.add_header(header);
    }
    for header in headers {
        response.add_header(header);
    }
    let _ = request.respond(response);
}

/// `ETag: "<version>"`.
fn etag(version: u64) -> Option<Header> {
    Header::from_bytes(&b"ETag"[..], format!("\"{version}\"").as_bytes()).ok()
}

/// 503 `busy` as an envelope, with `Retry-After`.
fn respond_busy(request: Request) {
    request.abort_input();
    let error = RelayError::new(codes::BUSY, "The relay is busy. Try again in a moment.");
    let body = serde_json::to_vec(&error.to_envelope()).unwrap_or_default();
    let mut response = Response::from_data(body)
        .with_status_code(error.status())
        .with_header(json_header())
        .with_header(no_store_header());
    if let Ok(header) = Header::from_bytes(&b"Retry-After"[..], BUSY_RETRY_AFTER.as_bytes()) {
        response.add_header(header);
    }
    let _ = request.respond(response);
}

fn respond_error(request: Request, error: &RelayError) {
    let close = error.code == codes::PAYLOAD_TOO_LARGE;
    respond_json(request, error.status(), &error.to_envelope(), close);
}

fn respond_ok(request: Request, result: Value) {
    respond_json(request, 200, &Envelope::success(result), false);
}

/// 429 `rate_limited` with `Retry-After` for a request whose failed-auth count is at its
/// limit, and a row in the relay audit at most once per ten seconds for each listener.
/// The row names the count; a per-peer row also names the tailnet peer.
fn respond_auth_limited(
    hub: &Hub,
    listener: &Listener,
    counted: Counted,
    request: Request,
    now: u64,
) {
    let mut detail = json!({
        "code": codes::RATE_LIMITED,
        "scope": listener.scope.name(),
        "bucket": counted.bucket(),
    });
    if let Counted::Peer(peer) = counted {
        detail["peer"] = json!(peer.to_string());
    }
    if listener.tunnel_limit(counted, now) == Some(TunnelLimit::Node) {
        detail["bucket"] = json!("tunnel_node");
    }
    if listener.local_route {
        detail["listener"] = json!("local_route");
    }
    hub.refusal(now, listener.limit_kind(), "rate_limited", &detail);
    let error = RelayError::new(
        codes::RATE_LIMITED,
        "Too many requests with a bad token or session key. Try again later.",
    );
    respond_json_with(
        request,
        error.status(),
        &error.to_envelope(),
        false,
        Header::from_bytes(
            &b"Retry-After"[..],
            AUTH_FAILURE_WINDOW_SECS.to_string().as_bytes(),
        )
        .ok()
        .into_iter()
        .collect(),
    );
}

/// Handles one request. `hold`: a question or feed long poll may wait (its own lane).
fn handle(hub: &Hub, proxy: Option<&Proxy>, listener: &Listener, mut request: Request, hold: bool) {
    let now = now_unix();
    let method = request.method().as_str().to_string();
    let url = request.url().to_string();
    let (path, query) = match url.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (url.clone(), String::new()),
    };
    if matches!(
        listener.scope,
        Scope::PrelaunchConnect | Scope::CarrierConnect
    ) {
        // This profile has no trusted reverse proxy and never accepts public callers'
        // assertions about the edge, source address, or origin. The TLS transport
        // reaches only this restricted backend; its normal handlers still authorize.
        let authority = hub.config.public_url.strip_prefix("https://").unwrap_or("");
        let hosts: Vec<_> = request
            .headers()
            .iter()
            .filter(|h| h.field.equiv("Host"))
            .collect();
        let forbidden = request.headers().iter().any(|h| {
            let name = h.field.as_str().as_str().to_ascii_lowercase();
            name.eq_ignore_ascii_case(EDGE_HEADER)
                || name.eq_ignore_ascii_case(CLIENT_PREFIX_HEADER)
                || name.eq_ignore_ascii_case(CLIENT_PREFIX_MAC_HEADER)
                || name == "forwarded"
                || name == "x-real-ip"
                || name.starts_with("x-forwarded-")
                || name.starts_with("cf-")
                || (listener.scope == Scope::CarrierConnect && name.starts_with("x-apassy-"))
        });
        if forbidden || hosts.len() != 1 || hosts[0].value.as_str() != authority {
            request.abort_input();
            respond_error(
                request,
                &RelayError::invalid(
                    "The staging service refuses forwarded metadata or a different Host.",
                ),
            );
            return;
        }
    }
    let carrier_context = if listener.scope == Scope::CarrierConnect {
        let context = request
            .remote_addr()
            .zip(listener.listen)
            .and_then(|(source, target)| super::connect_ingress::lookup(*source, target));
        let Some(context) = context else {
            request.abort_input();
            respond_error(
                request,
                &RelayError::new(codes::EDGE_REFUSED, "The carrier attribution is missing."),
            );
            return;
        };
        if !super::connect_ingress::supports(&method, &url) {
            request.abort_input();
            respond_error(request, &RelayError::new(codes::NOT_FOUND, "No such path."));
            return;
        }
        // Preserve the edge's declared-body bound before authentication can answer
        // early. This narrow profile uses explicit lengths, never chunked bodies.
        let max_body = if method == "POST" && path == "/v1/account/list-authority" {
            super::list_authority::MAX_CHECKPOINT_BODY
        } else if method == "POST" {
            api::MAX_JSON_BODY
        } else {
            0
        };
        let invalid_framing = header_value(&request, "Transfer-Encoding").is_some()
            || (method == "POST" && request.body_length().is_none());
        let oversized = request
            .body_length()
            .is_some_and(|length| length > max_body);
        if invalid_framing || oversized {
            request.abort_input();
            respond_error(
                request,
                &RelayError::new(
                    if oversized {
                        codes::PAYLOAD_TOO_LARGE
                    } else {
                        codes::INVALID_REQUEST
                    },
                    "The carrier route requires a bounded body with Content-Length.",
                ),
            );
            return;
        }
        if !context.route_allowed(&method, &url) {
            request.abort_input();
            respond_error(
                request,
                &RelayError::new(
                    codes::RATE_LIMITED,
                    "Too many requests. Try again in a minute.",
                ),
            );
            return;
        }
        Some(context)
    } else {
        None
    };
    // A relay that serves public links serves no service worker script, on any path
    // (connect-share-v1 section 5): a worker registered on this origin could see every
    // later open of a link. A browser names such a request with `Service-Worker: script`.
    if hub.config.connect.accounts
        && header_value(&request, "Service-Worker")
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("script"))
    {
        request.abort_input();
        respond_json(
            request,
            400,
            &RelayError::invalid("This relay serves no service worker.").to_envelope(),
            true,
        );
        return;
    }
    // Only the two tunnel routes take an `Upgrade` (docs/SPEC.md section 35.6). Every
    // other request that asks for one is 400 before any handler sees it or a body is read,
    // on every listener. (The transport refuses an upgrade with a body or of another
    // method itself.)
    if wants_upgrade(&request) && !upgrade_allowed(hub, listener.scope, &method, &path) {
        request.abort_input();
        respond_json(
            request,
            400,
            &RelayError::invalid("This route does not upgrade the connection.").to_envelope(),
            true,
        );
        return;
    }
    // The MCP authorization flow, on a relay that has it (an embedded node), and never on
    // its tailnet listener.
    let oauth_route = hub
        .config
        .oauth
        .as_ref()
        .filter(|_| listener.scope.serves_oauth())
        .and_then(|_| oauth::route(&method, &path));
    // The public listener knows two routes and the flow. Anything else is not there,
    // before any other check.
    if oauth_route.is_none() && !listener.scope.serves(&method, &path) {
        respond_error(request, &RelayError::new(codes::NOT_FOUND, "No such path."));
        return;
    }
    if matches!(listener.scope, Scope::Tailnet { .. })
        && TUNNEL_DEVICE_REFUSED.contains(&path.as_str())
        && listener.via_tunnel(&request)
    {
        request.abort_input();
        respond_error(request, &RelayError::new(codes::NOT_FOUND, "No such path."));
        return;
    }
    // The public origin of this request (docs/SPEC.md section 31.1), from the listener and
    // the tunnel stream, never from a header. A tunnel stream whose server name is no
    // origin of the node is not served.
    let Some(arrival) = arrival_origin(&hub.config, listener, &request) else {
        request.abort_input();
        respond_error(request, &RelayError::new(codes::NOT_FOUND, "No such path."));
        return;
    };
    if method == "GET" && path == paths::HEALTH {
        // Health has no request body. Do not let destructor draining occupy its
        // reserved seats; guarded connections cannot have a pipelined successor.
        request.abort_input();
        let version = Header::from_bytes("x-apassy-relay-version", env!("CARGO_PKG_VERSION"))
            .expect("the Cargo version is a valid header");
        let commit = Header::from_bytes(
            "x-apassy-relay-commit",
            option_env!("APASSY_RELEASE_COMMIT").unwrap_or("unknown"),
        )
        .expect("the build commit is a valid header");
        // The mode beside the version and the commit: the read-back of the cutover
        // (docs/operations/connect.md) checks `connect` here.
        let mode = Header::from_bytes(
            "x-apassy-relay-mode",
            if hub.config.connect.plain_files() {
                "connect"
            } else {
                "relay"
            },
        )
        .expect("the mode is a valid header");
        let _ = request.respond(
            Response::from_string("ok\n")
                .with_header(version)
                .with_header(commit)
                .with_header(mode),
        );
        return;
    }
    let edge = header_value(&request, EDGE_HEADER);
    if let Some(secret) = hub.config.edge.secret()
        && !auth::edge_ok(secret, edge.as_deref())
    {
        hub.refusal(
            now,
            "edge",
            "auth_failed",
            &json!({"code": codes::EDGE_REFUSED, "kind": "edge"}),
        );
        respond_error(
            request,
            &RelayError::new(
                codes::EDGE_REFUSED,
                "The request did not come through the edge.",
            ),
        );
        return;
    }
    // `connect` mode (docs/SPEC.md section 37): every route of the relay that Connect does
    // not serve is 410 before its body is read, before a token is checked, and before it
    // could reach the proxy (none exists) or MCP.
    if hub.config.connect.plain_files() && retired_in_connect_mode(&method, &path) {
        respond_error(request, &hosted_retired());
        return;
    }
    // The flow has its own count for each client (31.5): a stranger's bad tokens on
    // `/mcp` never hold the owner's client away from its metadata, page, or refresh.
    if let Some(route) = oauth_route {
        let via_tunnel = listener.via_tunnel(&request);
        respond_oauth(
            hub, request, route, &method, &path, &query, arrival, via_tunnel, now,
        );
        return;
    }
    let counted = listener.counted(&request, &path);
    if listener.limited(counted, now) {
        respond_auth_limited(hub, listener, counted, request, now);
        return;
    }
    // Apassy Connect accounts (connect-account-v1): only with the account routes on, else
    // the paths fall through to the route table and are 404.
    if hub.config.connect.accounts && account::is_account_path(&path) {
        respond_account(
            hub,
            listener,
            counted,
            request,
            &method,
            &path,
            now,
            carrier_context.as_ref(),
        );
        return;
    }
    // Public links (connect-share-v1): the public routes and the viewer page, only where
    // the account routes are.
    if hub.config.connect.accounts && links::is_public_path(&path) {
        respond_public_link(hub, request, &method, &path, now);
        return;
    }
    if hub.config.connect.accounts
        && let Some((content_type, body)) = links::viewer_file(&path)
    {
        respond_viewer(request, &method, content_type, body);
        return;
    }
    // Connect billing (connect-billing-v1): the public plans and Stripe's webhook, only
    // with the account routes on.
    if hub.config.connect.accounts && billing_store::is_billing_path(&path) {
        respond_billing(hub, request, &method, &path, now);
        return;
    }
    // The Connect tunnel (connect-tunnel-v1): with the account routes only, as they.
    if hub.config.connect.accounts && tunnel_routes::is_tunnel_path(&path) {
        respond_tunnel(hub, listener, counted, request, &method, &path, now);
        return;
    }
    if path.starts_with(paths::PROXY_PREFIX) && !hub.config.team_vaults {
        respond_error(request, &team_vaults_retired());
        return;
    }
    if path.starts_with(paths::PROXY_PREFIX) {
        let Some(proxy) = proxy else {
            respond_error(request, &hosted_retired());
            return;
        };
        let key = path
            .strip_prefix(paths::PROXY_PREFIX)
            .and_then(|rest| rest.split('/').next());
        // A key that names no live session counts against the listener. The proxy
        // refuses it itself, with its own answer and audit row.
        if listener.counts() && key.is_none_or(|key| hub.find(key, now).is_none()) {
            listener.record_failure(counted, now);
        }
        // Parse only: the proxy still validates and finds the session itself.
        let core = key
            .and_then(parse_token)
            .filter(|parsed| parsed.kind == TokenKind::Session)
            .and_then(|parsed| parsed.team)
            .and_then(|team| hub.team(&team));
        // A session works only on the origin that it was made for: on another origin of the
        // node its key is answered as one that names no session.
        if let (Some(core), Some(key)) = (&core, key)
            && core
                .sessions
                .origin_of(key)
                .is_some_and(|origin| origin != arrival)
        {
            proxy.refuse_unknown_session(request, now);
            return;
        }
        let _guard = if let Some(core) = core {
            match TeamSlotGuard::take(&core, now, false) {
                Some(guard) => Some(guard),
                None => {
                    respond_busy(request);
                    return;
                }
            }
        } else {
            None
        };
        proxy.handle(request, now);
        return;
    }
    let (need, endpoint) = match route(&method, &path) {
        Ok(routed) => routed,
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    };
    // The end of the free Connect path (`APASSY_RELAY_FREE_CONNECT=0`): no new free Connect
    // team and no recovery of one, before the body is read.
    if !hub.config.free_connect
        && matches!(endpoint, Endpoint::Connect | Endpoint::ConnectChallenge)
    {
        respond_error(request, &free_connect_ended());
        return;
    }
    // A relay-wide setting, the same for every caller: refuse before any token check.
    if !hub.config.team_vaults && endpoint.is_team_vault_use() {
        respond_error(request, &team_vaults_retired());
        return;
    }
    // Edge endpoints choose a team only from their contract body or code.
    if matches!(
        endpoint,
        Endpoint::TeamCreate
            | Endpoint::Connect
            | Endpoint::ConnectChallenge
            | Endpoint::Join
            | Endpoint::Challenge
            | Endpoint::Token
            | Endpoint::Link
            | Endpoint::LinkCancel
            | Endpoint::StandaloneAuthorityInstall
            | Endpoint::StandaloneRetirementChallenge
            | Endpoint::StandaloneRetirement
    ) {
        let authorization = header_value(&request, "Authorization");
        if auth::bearer(authorization.as_deref()).is_some() {
            respond_error(request, &RelayError::unauthenticated());
            return;
        }
        let body = match read_body(&mut request, &method) {
            Ok(body) => body,
            Err(error) => {
                respond_error(request, &error);
                return;
            }
        };
        // Only the Worker sets the client prefix, and only on `POST /v1/connect`. A
        // Worker from before its proof forwarded a client's copy, so the edge secret alone
        // does not prove it: the prefix counts only with the Worker's HMAC of it.
        let (prefix, mac) = if endpoint == Endpoint::Connect {
            (
                header_value(&request, CLIENT_PREFIX_HEADER),
                header_value(&request, CLIENT_PREFIX_MAC_HEADER),
            )
        } else {
            (None, None)
        };
        // Without an edge there is no Worker to prove a prefix.
        let prefix = hub.config.edge.secret().and_then(|secret| {
            connect::verified_prefix(secret.expose(), prefix.as_deref(), mac.as_deref())
        });
        // A challenge names the sign-in origin of the request's `Host` (a node has more
        // than one, docs/SPEC.md section 32.3).
        let host = (endpoint == Endpoint::Challenge)
            .then(|| header_value(&request, "Host"))
            .flatten();
        let result = dispatch_edge(hub, endpoint, &body, prefix, host.as_deref(), now);
        let recovery = endpoint == Endpoint::ConnectChallenge
            || (endpoint == Endpoint::Connect
                && serde_json::from_slice::<api::ConnectCreate>(&body)
                    .is_ok_and(|request| request.recovery_nonce.is_some()));
        match result {
            Ok(result) => respond_ok(request, result),
            // The caps of Connect teams last longer than a busy moment: the daily caps an
            // hour, the count of a client prefix until the next UTC day.
            Err(error)
                if (endpoint == Endpoint::Connect || recovery)
                    && (error.code == codes::BUSY || error.code == codes::RATE_LIMITED) =>
            {
                let wait = if recovery {
                    (60 - now % 60).to_string()
                } else if error.code == codes::BUSY {
                    CONNECT_RETRY_AFTER.to_string()
                } else {
                    connect::until_tomorrow(now).to_string()
                };
                respond_json_with(
                    request,
                    error.status(),
                    &error.to_envelope(),
                    false,
                    Header::from_bytes(&b"Retry-After"[..], wait.as_bytes())
                        .ok()
                        .into_iter()
                        .collect(),
                );
            }
            Err(error) => respond_error(request, &error),
        }
        return;
    }
    // A feed must declare its length within its cap (400, then 413) before the token is
    // read, as a push (section 27.4).
    if endpoint == Endpoint::FeedPut
        && let Err(error) = feed_length(&request)
    {
        respond_error(request, &error);
        return;
    }
    // The sealed summary of a question (push-gateway-v1 section 12): only a node in the
    // gateway mode reads it, and checks its form (400) before the token; the hosted relay
    // ignores the header.
    let summary = if endpoint == Endpoint::QuestionPost && hub.push.is_gateway() {
        match push::checked_summary(header_value(&request, push::SUMMARY_HEADER).as_deref()) {
            Ok(summary) => summary,
            Err(error) => {
                respond_error(request, &error);
                return;
            }
        }
    } else {
        None
    };
    // A push answers a malformed request (400) before it reads the token (section 24.3).
    let push = if endpoint == Endpoint::SyncPush {
        match PushRequest::from_headers(|name| header_value(&request, name)) {
            Ok(push) => Some(push),
            Err(error) => {
                respond_error(request, &error);
                return;
            }
        }
    } else {
        None
    };
    // Every other endpoint: the team comes from the token, before anything is opened.
    // The token is checked before the body is read and before a slot of the team is
    // taken, so a caller without a valid token cannot hold a team's slots (team ids are
    // public).
    let authorization = header_value(&request, "Authorization");
    let token = auth::bearer(authorization.as_deref());
    let Some(core) = token.and_then(|token| hub.for_token(token)) else {
        listener.record_failure(counted, now);
        hub.refusal(
            now,
            "token",
            "auth_failed",
            &json!({"code": codes::UNAUTHENTICATED, "path_kind": endpoint_kind(endpoint)}),
        );
        respond_auth_error(
            hub,
            listener.scope,
            endpoint,
            request,
            &RelayError::unauthenticated(),
            token.is_some(),
            arrival,
        );
        return;
    };
    let principal = match authenticate(&core, need, token, now) {
        Ok(principal) => principal,
        Err(error) => {
            // Anyone can send a token with the team's id: for a Connect team the row
            // goes to the relay audit, not the team's capped file.
            if error.code == codes::UNAUTHENTICATED || error.code == codes::TOKEN_EXPIRED {
                listener.record_failure(counted, now);
                core.outside_refusal(
                    now,
                    "token",
                    "auth_failed",
                    &json!({"code": error.code, "path_kind": endpoint_kind(endpoint)}),
                );
            }
            respond_auth_error(
                hub,
                listener.scope,
                endpoint,
                request,
                &error,
                true,
                arrival,
            );
            return;
        }
    };
    // A generic credential/host session has no standalone vault capability.
    if core.kind != TeamKind::Account
        && matches!(
            endpoint,
            Endpoint::SyncHead
                | Endpoint::SyncSnapshot
                | Endpoint::SyncPush
                | Endpoint::SyncReceipt
                | Endpoint::SyncDelete
                | Endpoint::StandaloneAuthorityGet
        )
        && let Err(error) =
            super::standalone_authority::authorize_session(&core, token.unwrap_or_default(), now)
    {
        respond_error(request, &error);
        return;
    }
    // A vault store of an account (connect-account-v1 section 8) serves relay sync only:
    // its devices come from their account, never from an invite or a device link, and it
    // has no items, agents, questions, feed, or push. Pushes need an entitled plan of the
    // account that made it, pulls a plan that still allows them.
    if core.kind == TeamKind::Account
        && let Err(error) = vault_store_allows(hub, &core, endpoint, principal.as_ref(), now)
    {
        respond_error(request, &error);
        return;
    }
    // A free Connect team after the end of the free path (`APASSY_RELAY_FREE_CONNECT=0`):
    // no questions, feed, or push, before the body is read. Its devices, its sign-in,
    // its leaving, and its relay sync stay (the sync has its own gate, `Core::sync_bytes`),
    // so the app can move its approvals and its vault and delete the membership.
    if core.kind == TeamKind::Connect && !hub.config.free_connect && endpoint.is_free_connect_use()
    {
        respond_error(request, &free_connect_ended());
        return;
    }
    // A Connect team has a request rate (section 26); an operator team has none.
    if let Err((error, wait)) = core.take_request(now) {
        respond_json_with(
            request,
            error.status(),
            &error.to_envelope(),
            false,
            Header::from_bytes(&b"Retry-After"[..], wait.to_string().as_bytes())
                .ok()
                .into_iter()
                .collect(),
        );
        return;
    }
    let _guard = if is_agent_path(&path) {
        match TeamSlotGuard::take(&core, now, true) {
            Some(guard) => Some(guard),
            None => {
                respond_busy(request);
                return;
            }
        }
    } else {
        None
    };
    if matches!(
        endpoint,
        Endpoint::SyncHead | Endpoint::SyncSnapshot | Endpoint::SyncPush | Endpoint::SyncDelete
    ) {
        respond_sync(
            &core, endpoint, request, principal, need, token, &query, push,
        );
        return;
    }
    let max_body = if endpoint == Endpoint::FeedPut {
        api::MAX_FEED_BODY
    } else {
        api::MAX_JSON_BODY
    };
    let body = match read_body_max(&mut request, &method, max_body) {
        Ok(body) => body,
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    };
    // A body can take a long time to arrive. Read the caller again now, so a device or
    // member revoked, or a role changed, while the body was on its way counts for this
    // request too (the token was checked first only to protect the team's slots).
    let after_body = now_unix();
    let principal = if method == "POST" || method == "PUT" {
        match authenticate(&core, need, token, after_body) {
            Ok(principal) => principal,
            Err(error) => {
                respond_auth_error(
                    hub,
                    listener.scope,
                    endpoint,
                    request,
                    &error,
                    true,
                    arrival,
                );
                return;
            }
        }
    } else {
        principal
    };
    // The question routes take the time after the body too: a slow body cannot answer
    // a question that expired while it arrived, or post one with an old clock.
    let now = if matches!(
        endpoint,
        Endpoint::QuestionPost
            | Endpoint::AnswerPost(_)
            | Endpoint::Settle(_)
            | Endpoint::PushTokenPut
            | Endpoint::PushHandlePut
            | Endpoint::FeedPut
            | Endpoint::FeedActionPost
            | Endpoint::FeedActionSettle(_)
    ) {
        after_body
    } else {
        now
    };
    if endpoint == Endpoint::Mcp {
        respond_mcp(
            hub,
            listener.scope,
            &core,
            request,
            principal,
            &body,
            arrival,
        );
        return;
    }
    match dispatch(
        &core,
        endpoint,
        principal.as_ref(),
        &query,
        &body,
        summary.as_deref(),
        hold,
        now,
    ) {
        Ok(result) => respond_ok(request, result),
        Err(error) => respond_error(request, &error),
    }
}

/// What a vault store serves (connect-account-v1 section 8): `GET /v1/me`, the device
/// list, and relay sync. Every other team route is 403 `forbidden`. A push and a receipt
/// need an entitled plan of the store's account (403 `plan_required`, the place of the
/// `sync_bytes` check of relay-sync-v1 section 4), and a push by a device of another
/// account (a shared store, section 16) an entitled plan of that account too: a member
/// beyond the paid seats, or one whose plan is read-only, pulls and does not push. A pull
/// or a download needs a plan of the store's account that allows pulls
/// (`PlanView::can_pull`); `DELETE /v1/sync` always works.
fn vault_store_allows(
    hub: &Hub,
    core: &Core,
    endpoint: Endpoint,
    principal: Option<&Principal>,
    now: u64,
) -> RelayResult<()> {
    let plan_required = || {
        RelayError::new(
            codes::PLAN_REQUIRED,
            "This account is not on Apassy Connect.",
        )
    };
    let owner = |hub: &Hub| -> RelayResult<String> {
        hub.account_of_team(&core.team)?
            .ok_or_else(|| RelayError::internal("A vault store has no account."))
    };
    let plan_of = |account: &str| {
        hub.accounts
            .plans()
            .plan(&hub.directory.store, account, now)
    };
    let plan = |hub: &Hub| -> RelayResult<api::PlanView> { plan_of(&owner(hub)?) };
    match endpoint {
        Endpoint::Me | Endpoint::DeviceList | Endpoint::SyncDelete => Ok(()),
        Endpoint::SyncPush => {
            let owner = owner(hub)?;
            if !plan_of(&owner)?.entitled {
                return Err(plan_required());
            }
            let pusher = store_device_account(hub, core, principal)?;
            if pusher.as_deref() == Some(owner.as_str()) {
                return Ok(());
            }
            match pusher {
                Some(account) if plan_of(&account)?.entitled => Ok(()),
                _ => Err(RelayError::new(
                    codes::PLAN_REQUIRED,
                    "Your account cannot change this shared vault: its plan is read-only or has no seat. It still gets the changes of the others.",
                )),
            }
        }
        Endpoint::SyncReceipt => {
            if plan(hub)?.entitled {
                Ok(())
            } else {
                Err(plan_required())
            }
        }
        Endpoint::SyncHead | Endpoint::SyncSnapshot => {
            if plan(hub)?.can_pull() {
                Ok(())
            } else {
                Err(plan_required())
            }
        }
        _ => Err(RelayError::forbidden(
            "A vault store of Apassy Connect serves relay sync only; its devices come from the account.",
        )),
    }
}

/// The account of the store device of `principal` in the vault store of `core`
/// (`account_store_device`), or `None` for a caller without a store device row.
fn store_device_account(
    hub: &Hub,
    core: &Core,
    principal: Option<&Principal>,
) -> RelayResult<Option<String>> {
    let Some(device) = principal.and_then(|principal| match principal {
        Principal::Member(member) => member.device.as_ref().map(|device| device.id.0),
        Principal::Agent(_) => None,
    }) else {
        return Ok(None);
    };
    use rusqlite::OptionalExtension;
    hub.directory.store.with(|conn| {
        conn.query_row(
            "SELECT account_id FROM account_store_device WHERE team_id = ?1 AND store_device = ?2",
            rusqlite::params![core.team.as_str(), crate::server::store::to_i(device)],
            |row| row.get(0),
        )
        .optional()
        .map_err(crate::server::store::db)
    })
}

/// One request of an account route (connect-account-v1): the route (404, 405), then for
/// an edge route no `Authorization` (400) and the body; for the others the account token
/// (401, or 403 `account_required` for a team token) before the body, and again after it.
/// A 401 counts in the listener's failed-auth limiter. Bodies are at most 64 KiB.
#[allow(clippy::too_many_arguments)]
fn respond_account(
    hub: &Hub,
    listener: &Listener,
    counted: Counted,
    mut request: Request,
    method: &str,
    path: &str,
    now: u64,
    carrier_context: Option<&super::connect_ingress::Context>,
) {
    // Every answer of the routes of public links carries the marker (connect-share-v1
    // section 4): a client takes a 404 for a revoke as done only with it.
    let marker = links::is_account_links_path(path);
    let (need, endpoint) = match account::route(method, request.url()) {
        Ok(routed) => routed,
        Err(error) => {
            respond_error_marked(request, &error, marker);
            return;
        }
    };
    // DELETE /v1/account carries `{}`: read it as a POST body.
    let body_method = if method == "DELETE" { "POST" } else { method };
    let authorization = header_value(&request, "Authorization");
    if need == Need::Edge {
        if authorization.is_some() {
            respond_error_marked(
                request,
                &RelayError::invalid("An edge route of Apassy Connect takes no Authorization."),
                marker,
            );
            return;
        }
        let body = match read_body(&mut request, body_method) {
            Ok(body) => body,
            Err(error) => {
                respond_error_marked(request, &error, marker);
                return;
            }
        };
        // A new account and a recovery count for the client prefix that the Worker proved,
        // as `POST /v1/connect` does; any other call, or one without the proof, has none.
        let prefix = matches!(
            endpoint,
            account::AccountEndpoint::Create | account::AccountEndpoint::Recover
        )
        .then(|| {
            (
                header_value(&request, CLIENT_PREFIX_HEADER),
                header_value(&request, CLIENT_PREFIX_MAC_HEADER),
            )
        });
        let prefix = match (&prefix, hub.config.edge.secret()) {
            (Some((prefix, mac)), Some(secret)) => {
                connect::verified_prefix(secret.expose(), prefix.as_deref(), mac.as_deref())
            }
            _ => None,
        };
        let prefix = carrier_context
            .as_ref()
            .map(|context| context.coarse.as_str())
            .or(prefix);
        let created = endpoint == account::AccountEndpoint::Create;
        match account::dispatch_edge(hub, &endpoint, &body, prefix, now) {
            Ok(result) => respond_ok_marked(request, result, marker),
            Err(error)
                if error.code == codes::RATE_LIMITED || (created && error.code == codes::BUSY) =>
            {
                respond_json_with(
                    request,
                    error.status(),
                    &error.to_envelope(),
                    false,
                    Header::from_bytes(&b"Retry-After"[..], b"3600")
                        .ok()
                        .into_iter()
                        .chain(marked(marker))
                        .collect(),
                )
            }
            Err(error) => respond_error_marked(request, &error, marker),
        }
        return;
    }
    let token = auth::bearer(authorization.as_deref());
    let refused = |error: &RelayError| {
        if error.code == codes::UNAUTHENTICATED {
            listener.record_failure(counted, now);
            hub.refusal(
                now,
                "account_token",
                "auth_failed",
                &json!({"code": error.code, "path_kind": "account"}),
            );
        }
    };
    let caller = match account::authenticate(hub, token, now) {
        Ok(caller) => caller,
        Err(error) => {
            refused(&error);
            respond_error_marked(request, &error, marker);
            return;
        }
    };
    // The routes of section 16 count for the calling device before the body is read: the
    // reads of other accounts' lists in a budget of their own, the others in the budget
    // of the ceremony.
    if let account::AccountEndpoint::Peers(peers) = &endpoint
        && let Err(refusal) = if peers.is_read() {
            hub.accounts.peer_reads()
        } else {
            hub.accounts.peer_calls()
        }
        .take(&caller.device, now)
    {
        respond_json_with(
            request,
            refusal.error.status(),
            &refusal.error.to_envelope(),
            false,
            Header::from_bytes(
                &b"Retry-After"[..],
                refusal.retry_after.to_string().as_bytes(),
            )
            .ok()
            .into_iter()
            .chain(marked(marker))
            .collect(),
        );
        return;
    }
    let max = if endpoint == account::AccountEndpoint::ListAuthorityInstall {
        super::list_authority::MAX_CHECKPOINT_BODY
    } else {
        api::MAX_JSON_BODY
    };
    let body = match read_body_max(&mut request, body_method, max) {
        Ok(body) => body,
        Err(error) => {
            respond_error_marked(request, &error, marker);
            return;
        }
    };
    // Read the caller again after the body: a device revoked while the body arrived does
    // not act.
    let now = now_unix();
    let caller = match account::authenticate(hub, token, now) {
        Ok(caller) => caller,
        Err(error) => {
            refused(&error);
            respond_error_marked(request, &error, marker);
            return;
        }
    };
    match account::dispatch(hub, &caller, &endpoint, &body, now) {
        Ok(result) => respond_ok_marked(request, result, marker),
        // The links of a UTC day: `Retry-After` until the day ends.
        Err(error) if error.code == codes::LINK_CREATE_LIMIT => respond_json_with(
            request,
            error.status(),
            &error.to_envelope(),
            false,
            Header::from_bytes(
                &b"Retry-After"[..],
                links::until_tomorrow(now).to_string().as_bytes(),
            )
            .ok()
            .into_iter()
            .chain(marked(marker))
            .collect(),
        ),
        Err(error) => respond_error_marked(request, &error, marker),
    }
}

/// `x-apassy-links: 1` (`links::MARKER`), on every answer of the routes of public links.
fn links_marker() -> Header {
    Header::from_bytes(links::MARKER.0.as_bytes(), links::MARKER.1.as_bytes())
        .expect("static header")
}

/// The marker as extra headers, when `marker`.
fn marked(marker: bool) -> Vec<Header> {
    if marker {
        vec![links_marker()]
    } else {
        Vec::new()
    }
}

fn respond_error_marked(request: Request, error: &RelayError, marker: bool) {
    let close = error.code == codes::PAYLOAD_TOO_LARGE;
    respond_json_with(
        request,
        error.status(),
        &error.to_envelope(),
        close,
        marked(marker),
    );
}

fn respond_ok_marked(request: Request, result: Value, marker: bool) {
    respond_json_with(
        request,
        200,
        &Envelope::success(result),
        false,
        marked(marker),
    );
}

/// `Referrer-Policy: no-referrer`, on every answer of the public link routes.
fn no_referrer_header() -> Header {
    Header::from_bytes(&b"Referrer-Policy"[..], &b"no-referrer"[..]).expect("static header")
}

/// `POST /v1/links/{link_id}/open` and `…/code` (connect-share-v1 sections 4.4 and 4.5):
/// edge routes, so an `Authorization` header is 400. Every answer has `no-store` and
/// `no-referrer`; a refusal of the code route may carry its `Retry-After`.
fn respond_public_link(hub: &Hub, mut request: Request, method: &str, path: &str, now: u64) {
    let refuse = |request: Request, error: &RelayError, retry_after: Option<u64>| {
        let mut headers = vec![no_referrer_header(), links_marker()];
        if let Some(seconds) = retry_after
            && let Ok(header) =
                Header::from_bytes(&b"Retry-After"[..], seconds.to_string().as_bytes())
        {
            headers.push(header);
        }
        let close = error.code == codes::PAYLOAD_TOO_LARGE;
        respond_json_with(
            request,
            error.status(),
            &error.to_envelope(),
            close,
            headers,
        );
    };
    let endpoint = match links::public_route(method, path) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            request.abort_input();
            refuse(request, &error, None);
            return;
        }
    };
    if header_value(&request, "Authorization").is_some() {
        request.abort_input();
        refuse(
            request,
            &RelayError::invalid("A public link route takes no Authorization."),
            None,
        );
        return;
    }
    let body = match read_body_max(&mut request, method, links::MAX_PUBLIC_BODY) {
        Ok(body) => body,
        Err(error) => {
            refuse(request, &error, None);
            return;
        }
    };
    let answer = match &endpoint {
        links::PublicLinkEndpoint::Open(link_id) => {
            links::open(hub, link_id, &body, now).map_err(links::CodeRefusal::from)
        }
        links::PublicLinkEndpoint::Code(link_id) => links::request_code(hub, link_id, &body, now),
    };
    match answer {
        Ok(result) => respond_json_with(
            request,
            200,
            &Envelope::success(result),
            false,
            vec![no_referrer_header(), links_marker()],
        ),
        Err(refusal) => refuse(request, &refusal.error, refusal.retry_after),
    }
}

/// The viewer of public links (`/s`, `/share.js`, `/share.css`, connect-share-v1 section
/// 5) for a relay without the edge Worker: the same files and headers. `GET` and `HEAD`
/// only.
fn respond_viewer(request: Request, method: &str, content_type: &str, body: &'static str) {
    request.abort_input();
    let (status, content_type, body) = if method == "GET" || method == "HEAD" {
        (200, content_type, body)
    } else {
        (405, "text/plain; charset=utf-8", "method not allowed\n")
    };
    let mut response = Response::from_data(body.as_bytes().to_vec())
        .with_status_code(status)
        .with_chunked_threshold(usize::MAX);
    if let Ok(header) = Header::from_bytes(&b"Content-Type"[..], content_type.as_bytes()) {
        response.add_header(header);
    }
    for (name, value) in links::VIEWER_HEADERS {
        if let Ok(header) = Header::from_bytes(name.as_bytes(), value.as_bytes()) {
            response.add_header(header);
        }
    }
    let _ = request.respond(response);
}

/// `GET /v1/plans` (public: no `Authorization`, 400 with one) and `POST
/// /v1/stripe/webhook` (connect-billing-v1 sections 2 and 7). The webhook takes the raw
/// body: at most 256 KiB, read with one byte more to see a longer one (413 before the
/// signature), then the `Stripe-Signature` check, the event, and the effect. Without
/// Stripe set up both answer 503 `busy`.
fn respond_billing(hub: &Hub, mut request: Request, method: &str, path: &str, now: u64) {
    let wanted = if path == billing_store::PLANS_PATH {
        "GET"
    } else {
        "POST"
    };
    if method != wanted {
        respond_error(
            request,
            &RelayError::new(
                codes::METHOD_NOT_ALLOWED,
                "This path does not allow this method.",
            ),
        );
        return;
    }
    let billing = match account::billing(hub) {
        Ok(billing) => billing,
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    };
    if path == billing_store::PLANS_PATH {
        if header_value(&request, "Authorization").is_some() {
            respond_error(
                request,
                &RelayError::invalid("GET /v1/plans takes no Authorization."),
            );
            return;
        }
        match billing.plans(now).and_then(|view| {
            serde_json::to_value(view)
                .map_err(|_| RelayError::internal("The plans cannot be written."))
        }) {
            Ok(result) => respond_ok(request, result),
            Err(error) => respond_error(request, &error),
        }
        return;
    }
    let signature = header_value(&request, crate::server::stripe::SIGNATURE_HEADER);
    // The declared size, then the signature header and its time, before a byte of the
    // body is read: a refusal here reads and drains nothing.
    let declared = request.body_length();
    let early = if declared.is_some_and(|len| len > crate::server::stripe::MAX_WEBHOOK_BODY) {
        Some(RelayError::new(
            codes::PAYLOAD_TOO_LARGE,
            "The webhook body is larger than 256 KiB.",
        ))
    } else {
        billing.webhook_precheck(signature.as_deref(), now).err()
    };
    if let Some(error) = early {
        request.abort_input();
        respond_error(request, &error);
        return;
    }
    let body = match read_body_max(
        &mut request,
        "POST",
        crate::server::stripe::MAX_WEBHOOK_BODY,
    ) {
        Ok(body) => body,
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    };
    match billing.webhook(signature.as_deref(), &body, now) {
        Ok(outcome) => {
            billing_store::after_webhook(hub, billing, &outcome.effect, now);
            match serde_json::to_value(&outcome.answer) {
                Ok(result) => respond_ok(request, result),
                Err(_) => respond_error(
                    request,
                    &RelayError::internal("The answer cannot be written."),
                ),
            }
        }
        Err(error) => respond_error(request, &error),
    }
}

/// A request that asks to upgrade its connection: the one rule of the vendored HTTP
/// server (`tiny_http::asks_upgrade`: an `Upgrade` header, or the token `upgrade` in any
/// `Connection` header), which also picks the transport's raw reader.
fn wants_upgrade(request: &Request) -> bool {
    tiny_http::asks_upgrade(request.headers())
}

/// An upgrade may go on: one of the two tunnel routes, on the node listener of a relay
/// with the account routes.
fn upgrade_allowed(hub: &Hub, scope: Scope, method: &str, path: &str) -> bool {
    hub.config.connect.accounts
        && matches!(scope, Scope::Node | Scope::PrelaunchConnect)
        && tunnel_routes::is_upgrade_route(method, path)
}

/// The tunnel routes (connect-tunnel-v1 sections 3 and 6). The two WebSocket routes go to
/// the broker, which checks them in the contract's order and answers `101` or an error;
/// the JSON routes read the caller, the body, and the caller again, as the account routes.
fn respond_tunnel(
    hub: &Hub,
    listener: &Listener,
    counted: Counted,
    mut request: Request,
    method: &str,
    path: &str,
    now: u64,
) {
    let endpoint = match tunnel_routes::route(method, path) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    };
    let Some(broker) = hub.tunnel() else {
        respond_error(request, &RelayError::new(codes::NOT_FOUND, "No such path."));
        return;
    };
    let upgrade_refused = |error: Option<crate::server::tunnel::TunnelError>| {
        // A bad token on an upgrade route counts as on the JSON routes.
        if error.is_some_and(|error| error.code == codes::UNAUTHENTICATED) {
            listener.record_failure(counted, now);
            hub.refusal(
                now,
                "account_token",
                "auth_failed",
                &json!({"code": codes::UNAUTHENTICATED, "path_kind": "tunnel"}),
            );
        }
    };
    match &endpoint {
        tunnel_routes::TunnelEndpoint::NodeSocket => {
            upgrade_refused(broker.serve_node(request));
            return;
        }
        tunnel_routes::TunnelEndpoint::Dial(node_id) => {
            upgrade_refused(broker.serve_dial(request, node_id));
            return;
        }
        _ => {}
    }
    let body_method = if method == "DELETE" { "POST" } else { method };
    let authorization = header_value(&request, "Authorization");
    let token = auth::bearer(authorization.as_deref());
    let refused = |error: &RelayError| {
        if error.code == codes::UNAUTHENTICATED {
            listener.record_failure(counted, now);
            hub.refusal(
                now,
                "account_token",
                "auth_failed",
                &json!({"code": error.code, "path_kind": "tunnel"}),
            );
        }
    };
    if let Err(error) = account::authenticate(hub, token, now) {
        refused(&error);
        respond_error(request, &error);
        return;
    }
    let body = match read_body(&mut request, body_method) {
        Ok(body) => body,
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    };
    let now = now_unix();
    let caller = match account::authenticate(hub, token, now) {
        Ok(caller) => caller,
        Err(error) => {
            refused(&error);
            respond_error(request, &error);
            return;
        }
    };
    match tunnel_routes::dispatch(hub, broker, &caller, &endpoint, &body, now) {
        Ok(result) => respond_ok(request, result),
        Err(error) => respond_error(request, &error),
    }
}

/// The sync endpoints with headers, a streamed body, or a streamed answer (docs/SPEC.md
/// section 24.5). `PUT /v1/sync/snapshot` is the one route that bypasses `read_body` and
/// its 64 KiB cap: the snapshot streams to a temporary file. It reads the caller again
/// after the body, as every POST and PUT does.
#[allow(clippy::too_many_arguments)]
fn respond_sync(
    core: &Core,
    endpoint: Endpoint,
    mut request: Request,
    principal: Option<Principal>,
    need: Need,
    token: Option<&str>,
    query: &str,
    push: Option<PushRequest>,
) {
    let now = now_unix();
    let Ok(member) = member_of(principal.as_ref()).cloned() else {
        respond_error(request, &RelayError::unauthenticated());
        return;
    };
    let answer: Result<(Value, Option<u64>), SyncError> = match endpoint {
        Endpoint::SyncHead => (|| {
            let since = number(query, "since")?.unwrap_or(0);
            let wait = number(query, "wait")?.unwrap_or(0);
            if wait > approvals::MAX_WAIT_SECS {
                return Err(RelayError::invalid("The wait is from 0 to 25 seconds."));
            }
            let view = sync::head(core, &member, since, wait, now)?;
            Ok((to_value(&view)?, Some(view.version)))
        })()
        .map_err(SyncError::from),
        Endpoint::SyncSnapshot => {
            let snapshot = number(query, "version").and_then(|version| {
                let version = version
                    .ok_or_else(|| RelayError::invalid("The query value `version` is required."))?;
                sync::open_snapshot(core, &member, version, now)
            });
            match snapshot {
                Ok(snapshot) => {
                    let version = snapshot.version;
                    if respond_snapshot(request, snapshot) {
                        let _ = sync::record_fetch(core, &member, version, now_unix());
                    }
                }
                Err(error) => respond_error(request, &error),
            }
            return;
        }
        Endpoint::SyncPush => {
            let Some(push) = push else {
                respond_error(request, &RelayError::internal("The push has no headers."));
                return;
            };
            let reauth = || match authenticate(core, need, token, now_unix())? {
                Some(Principal::Member(member)) => Ok(member),
                _ => Err(RelayError::unauthenticated()),
            };
            sync::push(core, &member, &push, request.as_reader(), &reauth, now)
                .and_then(|view| Ok((to_value(&view)?, Some(view.version))))
        }
        Endpoint::SyncDelete => header_value(&request, "If-Match")
            .as_deref()
            .and_then(sync::parse_if_match)
            .ok_or_else(|| {
                SyncError::from(RelayError::invalid(
                    "If-Match is required: the version in quotes, such as \"3\".",
                ))
            })
            .and_then(|if_match| sync::delete(core, &member, if_match, now))
            .map(|value| (value, None)),
        _ => Err(RelayError::internal("This endpoint is served elsewhere.").into()),
    };
    match answer {
        Ok((value, version)) => respond_json_with(
            request,
            200,
            &Envelope::success(value),
            false,
            version.and_then(etag).into_iter().collect(),
        ),
        Err(SyncError {
            error,
            current,
            retry_after,
        }) => respond_json_with(
            request,
            error.status(),
            &error.to_envelope(),
            error.code == codes::PAYLOAD_TOO_LARGE,
            current
                .and_then(etag)
                .into_iter()
                .chain(retry_after.and_then(|seconds| {
                    Header::from_bytes(&b"Retry-After"[..], seconds.to_string().as_bytes()).ok()
                }))
                .collect(),
        ),
    }
}

/// Streams a snapshot file with its head. True when the answer was sent.
fn respond_snapshot(request: Request, snapshot: sync::Snapshot<'_>) -> bool {
    let sync::Snapshot {
        file,
        version,
        head,
        signature,
        slot,
        ..
    } = snapshot;
    let headers = [
        Header::from_bytes(&b"Content-Type"[..], &b"application/octet-stream"[..]).ok(),
        Some(no_store_header()),
        etag(version),
        Header::from_bytes(crate::sync_head::HEAD_HEADER.as_bytes(), head.as_bytes()).ok(),
        Header::from_bytes(
            crate::sync_head::SIGNATURE_HEADER.as_bytes(),
            signature.as_bytes(),
        )
        .ok(),
    ];
    // Always `Content-Length`, never chunked: the app checks the size.
    let mut response = Response::from_file(file).with_chunked_threshold(usize::MAX);
    for header in headers.into_iter().flatten() {
        response.add_header(header);
    }
    let sent = request.respond(response).is_ok();
    // The transfer slot is held until the bytes are sent.
    drop(slot);
    sent
}

fn dispatch_edge(
    hub: &Hub,
    endpoint: Endpoint,
    body: &[u8],
    prefix: Option<&str>,
    host: Option<&str>,
    now: u64,
) -> RelayResult<Value> {
    match endpoint {
        Endpoint::TeamCreate => team_create(hub, body, now),
        Endpoint::Connect => connect_create(hub, body, prefix, now),
        Endpoint::ConnectChallenge => {
            let request: api::ConnectChallenge = parse_body(body)?;
            hub.connect_challenge(&request.public_key, now)
        }
        Endpoint::Join => {
            let request: JoinRequest = parse_body(body)?;
            let code = request.code.expose();
            let core = (TokenKind::of(code) == Some(TokenKind::Invite))
                .then(|| hub.for_token(code))
                .flatten()
                .ok_or_else(admin::invite_invalid)?;
            joins::join(&core, &request, now)
        }
        Endpoint::Link => {
            let request: LinkRequest = parse_body(body)?;
            let code = request.code.expose();
            let core = (TokenKind::of(code) == Some(TokenKind::Link))
                .then(|| hub.for_token(code))
                .flatten()
                .ok_or_else(RelayError::unauthenticated)?;
            joins::link(&core, &request, now)
        }
        Endpoint::LinkCancel => {
            let request: LinkCancel = parse_body(body)?;
            let code = request.code.expose();
            let core = (TokenKind::of(code) == Some(TokenKind::Link))
                .then(|| hub.for_token(code))
                .flatten()
                .ok_or_else(RelayError::unauthenticated)?;
            joins::link_cancel(&core, &request, now)
        }
        Endpoint::Challenge => {
            let request: ChallengeRequest = parse_body(body)?;
            let core = hub
                .team(&request.team_id)
                .ok_or_else(RelayError::unauthenticated)?;
            devices::challenge_for(&core, &request, host, now)
        }
        Endpoint::StandaloneRetirementChallenge => {
            super::standalone_authority::retirement_challenge(&parse_body(body)?, now)
        }
        Endpoint::StandaloneRetirement => {
            let request: super::standalone_authority::RetirementRequest = parse_body(body)?;
            let core = hub.team(&request.team_id);
            super::standalone_authority::retirement(core.as_deref(), &request, now)
        }
        Endpoint::StandaloneAuthorityInstall => {
            let request: super::standalone_authority::InstallRequest = parse_body(body)?;
            let core = hub
                .team(&request.team_id)
                .ok_or_else(RelayError::unauthenticated)?;
            super::standalone_authority::install(&core, &request.records, now)
        }
        Endpoint::Token => {
            let request: TokenRequest = parse_body(body)?;
            let core = hub
                .team(&request.team_id)
                .ok_or_else(RelayError::unauthenticated)?;
            devices::token(&core, &request, now)
        }
        _ => Err(RelayError::internal("This endpoint needs a bearer token.")),
    }
}

/// `POST /v1/teams`.
fn team_create(hub: &Hub, body: &[u8], now: u64) -> RelayResult<Value> {
    let request: TeamCreate = parse_body(body)?;
    let (team_id, member_id, device_id) = hub.create_team(&request, now)?;
    to_value(&TeamCreatedRef {
        team_id: &team_id,
        member_id,
        secret: None,
        device_id: Some(device_id),
        kind: None,
    })
}

/// `POST /v1/connect` (docs/SPEC.md section 26). Without the Worker's prefix header and
/// its proof the request counts as the prefix `unknown`.
fn connect_create(hub: &Hub, body: &[u8], prefix: Option<&str>, now: u64) -> RelayResult<Value> {
    let request: ConnectCreate = parse_body(body)?;
    let prefix = prefix.unwrap_or(connect::UNKNOWN_PREFIX);
    let (team_id, member_id, device_id) = hub.create_connect_team(&request, prefix, now)?;
    to_value(&TeamCreatedRef {
        team_id: &team_id,
        member_id,
        secret: None,
        device_id: Some(device_id),
        kind: Some(TeamKind::Connect),
    })
}

/// A short name of an endpoint for the audit. No path, so no id or query leaks.
fn endpoint_kind(endpoint: Endpoint) -> &'static str {
    match endpoint {
        Endpoint::Mcp => "mcp",
        Endpoint::RunCreate | Endpoint::RunGet(_) | Endpoint::Access => "agent",
        _ => "v1",
    }
}

fn authenticate(
    core: &Core,
    need: Need,
    token: Option<&str>,
    now: u64,
) -> RelayResult<Option<Principal>> {
    if need == Need::Edge {
        return Ok(None);
    }
    let principal = match token {
        Some(token) => Some(auth::authenticate_core(core, token, now)?),
        None => None,
    };
    auth::allow(need, principal.as_ref())?;
    Ok(principal)
}

/// Reads a JSON body of at most `MAX_JSON_BODY` bytes for POST and PUT.
fn read_body(request: &mut Request, method: &str) -> RelayResult<Vec<u8>> {
    read_body_max(request, method, api::MAX_JSON_BODY)
}

/// Reads a JSON body of at most `max` bytes for POST and PUT.
fn read_body_max(request: &mut Request, method: &str, max: usize) -> RelayResult<Vec<u8>> {
    if method != "POST" && method != "PUT" {
        return Ok(Vec::new());
    }
    if request.body_length().is_some_and(|len| len > max) {
        return Err(body_too_large(max));
    }
    read_limited_body(request.as_reader(), max)
}

fn read_limited_body(reader: &mut dyn Read, max: usize) -> RelayResult<Vec<u8>> {
    let mut body = Vec::new();
    reader
        .take(max as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| RelayError::invalid("The body cannot be read."))?;
    if body.len() > max {
        return Err(body_too_large(max));
    }
    Ok(body)
}

fn body_too_large(max: usize) -> RelayError {
    RelayError::new(
        codes::PAYLOAD_TOO_LARGE,
        format!("The body is larger than {} KiB.", max / 1024),
    )
}

/// `PUT /v1/feed` declares its length (400 without `Content-Length` or with
/// `Transfer-Encoding`) within `MAX_FEED_BODY` (413).
fn feed_length(request: &Request) -> RelayResult<()> {
    if header_value(request, "Transfer-Encoding").is_some() {
        return Err(RelayError::invalid(
            "Send the feed with Content-Length, not Transfer-Encoding.",
        ));
    }
    match request.body_length() {
        None => Err(RelayError::invalid("Content-Length is required.")),
        Some(len) if len > api::MAX_FEED_BODY => Err(RelayError::new(
            codes::PAYLOAD_TOO_LARGE,
            "The body is larger than 352 KiB.",
        )),
        Some(_) => Ok(()),
    }
}

/// The public origin that `request` arrived on (docs/SPEC.md section 31.1), one of
/// `RelayConfig::public_origins`. On the public listener, a stream of the Connect tunnel
/// has the origin whose host is the TLS server name that the node's public certificate
/// answered: the front writes it down in process (`apassy::net::front_peers`), keyed by
/// the loopback addresses of its connection to this listener. Every other connection
/// (Funnel's from `tailscaled`, a program of this Mac) and every other listener has the
/// first origin, `public_url`. `None`: a tunnel stream whose server name is no origin of
/// the node, or that has none; the request is refused, never given a guessed origin. No
/// header of the request (`Host`, `X-Forwarded-*`, `Forwarded`) is read.
fn arrival_origin<'a>(
    config: &'a crate::config::RelayConfig,
    listener: &Listener,
    request: &Request,
) -> Option<&'a str> {
    let first = config.public_url.as_str();
    if listener.scope != Scope::Public {
        return Some(first);
    }
    let (Some(remote), Some(listen)) = (request.remote_addr(), listener.listen) else {
        return Some(first);
    };
    match apassy::net::front_peers::tunnel_stream(*remote, listen) {
        None => Some(first),
        Some(stream) => stream
            .server_name
            .as_deref()
            .and_then(|name| config.public_origin_named(name)),
    }
}

/// `POST /mcp` of an authenticated caller. `arrival` is the public origin of the request
/// (`arrival_origin`): a browser's `Origin` must be it, and an access token of the MCP
/// authorization flow works only on the origin that its client registered at
/// (`oauth::agent_origin`); elsewhere it is 401 with the challenge of this origin, so the
/// client can connect here.
fn respond_mcp(
    hub: &Hub,
    scope: Scope,
    core: &Core,
    request: Request,
    principal: Option<Principal>,
    body: &[u8],
    arrival: &str,
) {
    let origin = header_value(&request, "Origin");
    if let Some(origin) = origin
        && origin.trim_end_matches('/') != arrival
    {
        respond_error(
            request,
            &RelayError::forbidden("The Origin header is not the origin of this relay."),
        );
        return;
    }
    let Some(Principal::Agent(agent)) = principal else {
        respond_auth_error(
            hub,
            scope,
            Endpoint::Mcp,
            request,
            &RelayError::unauthenticated(),
            true,
            arrival,
        );
        return;
    };
    match oauth::agent_origin(hub, &core.team, agent.id) {
        Ok(Some(bound)) if bound != arrival => {
            respond_auth_error(
                hub,
                scope,
                Endpoint::Mcp,
                request,
                &RelayError::unauthenticated(),
                true,
                arrival,
            );
            return;
        }
        Ok(_) => {}
        Err(error) => {
            respond_error(request, &error);
            return;
        }
    }
    match mcp::handle(core, &agent, body) {
        mcp::Reply::Accepted => {
            let response = Response::empty(202).with_header(no_store_header());
            let _ = request.respond(response);
        }
        mcp::Reply::Json(message) => {
            let bytes = serde_json::to_vec(&message).unwrap_or_default();
            let response = Response::from_data(bytes)
                .with_header(json_header())
                .with_header(no_store_header());
            let _ = request.respond(response);
        }
    }
}

/// An error answer that may be a 401 of `POST /mcp`: on a relay with OAuth it carries
/// `WWW-Authenticate` with the address of the resource metadata (RFC 9728 section 5.1),
/// so a client can start the authorization flow. `token_sent`: the request had a bearer
/// token. Never on the tailnet listener, which does not serve the flow
/// (`Scope::serves_oauth`).
fn respond_auth_error(
    hub: &Hub,
    scope: Scope,
    endpoint: Endpoint,
    request: Request,
    error: &RelayError,
    token_sent: bool,
    arrival: &str,
) {
    let challenge = (endpoint == Endpoint::Mcp && error.status() == 401 && scope.serves_oauth())
        .then(|| oauth::www_authenticate(&hub.config, arrival, token_sent))
        .flatten()
        .and_then(|value| Header::from_bytes(&b"WWW-Authenticate"[..], value.as_bytes()).ok());
    respond_json_with(
        request,
        error.status(),
        &error.to_envelope(),
        error.code == codes::PAYLOAD_TOO_LARGE,
        challenge.into_iter().collect(),
    );
}

/// One request of the MCP authorization flow (`oauth::handle`): its body (at most
/// `oauth::MAX_BODY`) and its answer. A bad code or refresh token counts for its client
/// (`oauth::ClientFailures`), not in the listener's failed-auth limiter; through a `public`
/// stream of the Connect tunnel (`via_tunnel`), for no client.
#[allow(clippy::too_many_arguments)]
fn respond_oauth(
    hub: &Hub,
    mut request: Request,
    route: oauth::Route,
    method: &str,
    path: &str,
    query: &str,
    arrival: &str,
    via_tunnel: bool,
    now: u64,
) {
    let body = if oauth::has_body(route) {
        match read_body_max(&mut request, method, oauth::MAX_BODY) {
            Ok(body) => body,
            Err(error) => {
                let reply = oauth::Reply::Json {
                    status: error.status(),
                    body: json!({"error": "invalid_request", "error_description": error.message}),
                    auth_failed: false,
                    retry_after: None,
                };
                write_oauth(request, reply, error.code == codes::PAYLOAD_TOO_LARGE);
                return;
            }
        }
    } else {
        Vec::new()
    };
    let content_type = header_value(&request, "Content-Type");
    // A bad code or refresh token counts for its client only (`oauth::ClientFailures`),
    // never in the listener's limiter: one stranger must not lock every client out.
    let reply = oauth::handle(
        hub,
        route,
        path,
        query,
        &body,
        content_type.as_deref(),
        arrival,
        via_tunnel,
        now,
    );
    write_oauth(request, reply, false);
}

/// Writes an answer of the flow: JSON with `Cache-Control: no-store` and `Pragma:
/// no-cache`, or a page or a 303 with `oauth::PAGE_HEADERS`. Never a cookie.
fn write_oauth(request: Request, reply: oauth::Reply, close: bool) {
    let header =
        |name: &str, value: &str| Header::from_bytes(name.as_bytes(), value.as_bytes()).ok();
    let page_headers = || {
        oauth::PAGE_HEADERS
            .iter()
            .filter_map(|&(name, value)| header(name, value))
            .collect::<Vec<_>>()
    };
    let response = match reply {
        oauth::Reply::Json {
            status,
            body,
            retry_after,
            ..
        } => {
            let mut response = Response::from_data(serde_json::to_vec(&body).unwrap_or_default())
                .with_status_code(status)
                .with_header(json_header())
                .with_header(no_store_header())
                .with_chunked_threshold(usize::MAX);
            for extra in [
                header("Pragma", "no-cache"),
                retry_after.and_then(|secs| header("Retry-After", secs.to_string().as_str())),
                close.then(|| header("Connection", "close")).flatten(),
            ]
            .into_iter()
            .flatten()
            {
                response.add_header(extra);
            }
            response
        }
        oauth::Reply::Page {
            status,
            html,
            refresh,
        } => {
            let mut response = Response::from_data(html.into_bytes())
                .with_status_code(status)
                .with_chunked_threshold(usize::MAX);
            for extra in page_headers()
                .into_iter()
                .chain(header("Content-Type", "text/html; charset=utf-8"))
                .chain(
                    refresh
                        .then(|| header("Refresh", oauth::PAGE_REFRESH_SECS.to_string().as_str()))
                        .flatten(),
                )
            {
                response.add_header(extra);
            }
            response
        }
        oauth::Reply::Redirect { location } => {
            let mut response = Response::from_data(Vec::new())
                .with_status_code(303)
                .with_chunked_threshold(usize::MAX);
            for extra in page_headers()
                .into_iter()
                .chain(header("Location", location.as_str()))
            {
                response.add_header(extra);
            }
            response
        }
    };
    let _ = request.respond(response);
}

fn parse_body<T: DeserializeOwned>(body: &[u8]) -> RelayResult<T> {
    serde_json::from_slice(body).map_err(|_| {
        RelayError::invalid("The JSON body is missing, or does not match this endpoint.")
    })
}

/// A body that may be empty: an empty body is `{}`.
fn parse_optional<T: DeserializeOwned>(body: &[u8]) -> RelayResult<T> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return parse_body(b"{}");
    }
    parse_body(body)
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

fn number(query: &str, name: &str) -> RelayResult<Option<u64>> {
    query_param(query, name)
        .map(|text| {
            text.parse::<u64>()
                .map_err(|_| RelayError::invalid(format!("The query value `{name}` is a number.")))
        })
        .transpose()
}

fn member_of(principal: Option<&Principal>) -> RelayResult<&auth::MemberAuth> {
    match principal {
        Some(Principal::Member(member)) => Ok(member),
        _ => Err(RelayError::unauthenticated()),
    }
}

/// The member of a device's access token. The question and push endpoints are for
/// devices only: a member token is 401 before its body is read as a request.
fn device_member_of(principal: Option<&Principal>) -> RelayResult<&auth::MemberAuth> {
    let member = member_of(principal)?;
    if member.device.is_none() {
        return Err(RelayError::unauthenticated());
    }
    Ok(member)
}

fn agent_of(principal: Option<&Principal>) -> RelayResult<&auth::AgentAuth> {
    match principal {
        Some(Principal::Agent(agent)) => Ok(agent),
        _ => Err(RelayError::unauthenticated()),
    }
}

/// The `wait` of a query: 0 to 25 seconds.
fn wait_of(query: &str) -> RelayResult<u64> {
    let wait = number(query, "wait")?.unwrap_or(0);
    if wait > approvals::MAX_WAIT_SECS {
        return Err(RelayError::invalid("The wait is from 0 to 25 seconds."));
    }
    Ok(wait)
}

/// Runs one endpoint. The principal has passed `auth::allow` for its need. `hold`: a
/// question long poll may wait. `summary`: the checked sealed summary of a question post
/// (a node in the gateway mode only).
#[allow(clippy::too_many_arguments)]
fn dispatch(
    core: &Core,
    endpoint: Endpoint,
    principal: Option<&Principal>,
    query: &str,
    body: &[u8],
    summary: Option<&str>,
    hold: bool,
    now: u64,
) -> RelayResult<Value> {
    use Endpoint::*;
    if matches!(endpoint, HostRequests | HostRelease(_) | HostDeny(_)) {
        devices::authorize_host(core, member_of(principal)?)?;
    }
    match endpoint {
        Me => admin::me(core, principal.ok_or_else(RelayError::unauthenticated)?),
        StandaloneAuthorityGet => super::standalone_authority::get(core),
        StandaloneAuthorityInstall | StandaloneRetirementChallenge | StandaloneRetirement => {
            Err(RelayError::internal("This endpoint is served elsewhere."))
        }
        DeviceEnroll => devices::enroll(core, member_of(principal)?, &parse_body(body)?, now),
        DeviceList => devices::list(core, member_of(principal)?),
        DeviceRevoke(id) => devices::revoke(core, member_of(principal)?, DeviceId(id), now),
        KeyHolder(id) => devices::key_holder(core, member_of(principal)?, DeviceId(id), now),
        LinkCreate => joins::links_create(core, member_of(principal)?, now),
        LinkList => joins::links_list(core, member_of(principal)?, now),
        LinkConfirm(id) => {
            joins::links_confirm(core, member_of(principal)?, id, &parse_body(body)?, now)
        }
        LinkRefuse(id) => joins::links_refuse(core, member_of(principal)?, id, now),
        JoinList => joins::list(core, now),
        JoinConfirm(id) => joins::confirm(core, member_of(principal)?, id, &parse_body(body)?, now),
        JoinRefuse(id) => joins::refuse(core, member_of(principal)?, id, now),
        Leave => admin::leave(core, member_of(principal)?, now),
        MemberRole(id) => admin::role_change(
            core,
            member_of(principal)?,
            MemberId(id),
            &parse_body(body)?,
            now,
        ),
        Join | TeamCreate | Connect | ConnectChallenge | Challenge | Token | Link | LinkCancel => {
            Err(RelayError::internal("This endpoint is served elsewhere."))
        }
        InviteCreate => admin::invite_create(core, member_of(principal)?, &parse_body(body)?, now),
        InviteList => admin::invite_list(core),
        MemberList => admin::member_list(core),
        MemberRevoke(id) => admin::member_revoke(core, member_of(principal)?, MemberId(id), now),
        CollectionCreate => {
            admin::collection_create(core, member_of(principal)?, parse_body(body)?, now)
        }
        CollectionList => admin::collection_list(core, member_of(principal)?),
        PolicyPut(id) => admin::policy_put(
            core,
            member_of(principal)?,
            CollectionId(id),
            parse_body::<Policy>(body)?,
            now,
        ),
        ItemCreate => admin::item_create(
            core,
            member_of(principal)?,
            parse_body::<NewItem>(body)?,
            now,
        ),
        ItemList => admin::item_list(
            core,
            member_of(principal)?,
            number(query, "collection")?.map(CollectionId),
        ),
        ItemArchive(id) => admin::item_archive(core, member_of(principal)?, ItemId(id), now),
        GrantCreate => admin::grant_create(core, member_of(principal)?, &parse_body(body)?, now),
        GrantList => admin::grant_list(core),
        GrantRevoke(id) => admin::grant_revoke(core, member_of(principal)?, GrantId(id), now),
        AgentCreate => admin::agent_create(core, member_of(principal)?, &parse_body(body)?, now),
        AgentList => admin::agent_list(core, member_of(principal)?),
        AgentRevoke(id) => admin::agent_revoke(core, member_of(principal)?, AgentId(id), now),
        ApprovalList => to_value(&approvals::list(core, now)?),
        // The keys are on the owner's host: nobody approves here, whatever the body is.
        Approve(_) => Err(approvals::approve_on_host()),
        Deny(id) => to_value(&approvals::deny(
            core,
            Denier::Approver(member_of(principal)?),
            RunId(id),
            &parse_optional::<DecisionRequest>(body)?,
            now,
        )?),
        Audit => {
            let after = number(query, "after")?.unwrap_or(0);
            let limit = number(query, "limit")?.unwrap_or(100);
            if !(1..=500).contains(&limit) {
                return Err(RelayError::invalid("The limit is from 1 to 500."));
            }
            admin::audit_list(core, after, limit as u32)
        }
        Access => admin::access(core, agent_of(principal)?),
        RunCreate => {
            let request: RunRequest = parse_body(body)?;
            to_value(&decide::request_run(
                core,
                agent_of(principal)?,
                &request,
                now,
            )?)
        }
        RunGet(id) => {
            let wait = number(query, "wait")?.unwrap_or(0);
            if wait > approvals::MAX_WAIT_SECS {
                return Err(RelayError::invalid("The wait is from 0 to 25 seconds."));
            }
            to_value(&approvals::get_run(
                core,
                agent_of(principal)?,
                RunId(id),
                wait,
            )?)
        }
        HostRequests => {
            let wait = number(query, "wait")?.unwrap_or(0);
            if wait > approvals::MAX_WAIT_SECS {
                return Err(RelayError::invalid("The wait is from 0 to 25 seconds."));
            }
            to_value(&host::list(core, member_of(principal)?, wait)?)
        }
        HostRelease(id) => to_value(&host::release(
            core,
            member_of(principal)?,
            RunId(id),
            &parse_body::<ReleaseRequest>(body)?,
            now,
        )?),
        SyncReceipt => sync::receipt(core, member_of(principal)?, &parse_body(body)?, now),
        QuestionPost => questions::post_with_summary(
            core,
            device_member_of(principal)?,
            &parse_body(body)?,
            summary,
            now,
        ),
        QuestionList => {
            let since = number(query, "since")?.unwrap_or(0);
            let wait = wait_of(query)?;
            to_value(&questions::list(
                core,
                device_member_of(principal)?,
                since,
                wait,
                hold,
            )?)
        }
        AnswerPost(qid) => questions::answer(
            core,
            device_member_of(principal)?,
            qid,
            &parse_body(body)?,
            now,
        ),
        AnswerList(qid) => {
            let after = number(query, "after")?.unwrap_or(0);
            let wait = wait_of(query)?;
            to_value(&questions::answers(
                core,
                device_member_of(principal)?,
                qid,
                after,
                wait,
                hold,
            )?)
        }
        Settle(qid) => questions::settle(
            core,
            device_member_of(principal)?,
            qid,
            &parse_body(body)?,
            now,
        ),
        PushTokenPut => {
            questions::push_token_put(core, device_member_of(principal)?, &parse_body(body)?, now)
        }
        PushTokenDelete => questions::push_token_delete(core, device_member_of(principal)?, now),
        PushHandlePut => {
            push::handle_put(core, device_member_of(principal)?, &parse_body(body)?, now)
        }
        PushHandleDelete => push::handle_delete(core, device_member_of(principal)?, now),
        FeedPut => feed::put(core, device_member_of(principal)?, &parse_body(body)?, now),
        FeedDelete => feed::delete(core, device_member_of(principal)?, now),
        FeedList => {
            let since = number(query, "since")?.unwrap_or(0);
            let wait = wait_of(query)?;
            to_value(&feed::list(
                core,
                device_member_of(principal)?,
                since,
                wait,
                hold,
            )?)
        }
        FeedActionPost => {
            feed::post_action(core, device_member_of(principal)?, &parse_body(body)?, now)
        }
        FeedActionList => {
            let after = number(query, "after")?.unwrap_or(0);
            let wait = wait_of(query)?;
            to_value(&feed::actions(
                core,
                device_member_of(principal)?,
                after,
                wait,
                hold,
            )?)
        }
        FeedActionGet(id) => {
            let wait = wait_of(query)?;
            to_value(&feed::status(
                core,
                device_member_of(principal)?,
                id,
                wait,
                hold,
            )?)
        }
        FeedActionSettle(id) => feed::settle(
            core,
            device_member_of(principal)?,
            id,
            &parse_body(body)?,
            now,
        ),
        SyncHead | SyncSnapshot | SyncPush | SyncDelete => {
            Err(RelayError::internal("This endpoint is served elsewhere."))
        }
        HostDeny(id) => to_value(&approvals::deny(
            core,
            Denier::Host(member_of(principal)?),
            RunId(id),
            &parse_optional::<DecisionRequest>(body)?,
            now,
        )?),
        Mcp => Err(RelayError::internal("MCP is served elsewhere.")),
    }
}

fn to_value<T: serde::Serialize>(value: &T) -> RelayResult<Value> {
    serde_json::to_value(value).map_err(|_| RelayError::internal("A result cannot be written."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_webhook_body_stream_stops_one_byte_above_the_limit() {
        let max = crate::server::stripe::MAX_WEBHOOK_BODY;
        let mut reader = std::io::Cursor::new(vec![b' '; max + 32]);

        let error = read_limited_body(&mut reader, max).unwrap_err();

        assert_eq!(
            (error.code, error.status()),
            (codes::PAYLOAD_TOO_LARGE, 413)
        );
        assert_eq!(reader.position(), (max + 1) as u64);
    }

    fn team_core() -> (tempfile::TempDir, Arc<Hub>, Arc<Core>) {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::RelayConfig::from_lookup(|name| match name {
            "APASSY_RELAY_DATA" => Some(dir.path().join("data").display().to_string()),
            "APASSY_RELAY_PUBLIC_URL" => Some("https://relay.example.test".into()),
            "APASSY_RELAY_EDGE_SECRET" => Some("synthetic-edge-secret-0123456789abcdef".into()),
            "APASSY_RELAY_KEY" => Some("synthetic-master-key-for-test".into()),
            _ => None,
        })
        .unwrap();
        crate::server::Relay::init(&config, "Test", "owner").unwrap();
        let hub = Hub::open(config, Arc::new(AtomicBool::new(false))).unwrap();
        let core = hub.all().pop().unwrap();
        (dir, hub, core)
    }

    #[test]
    fn the_listener_probe_sees_a_listener_go() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        assert!(listener_alive(addr));
        drop(listener);
        assert!(!listener_alive(addr));
        // An unspecified address is probed on the loopback.
        let any = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = any.local_addr().unwrap().port();
        assert!(listener_alive(std::net::SocketAddr::from((
            [0, 0, 0, 0],
            port
        ))));
    }

    #[test]
    fn slot_guards_release_during_unwind() {
        let (_dir, _hub, core) = team_core();
        let slots = Arc::new(Slots {
            all: AtomicUsize::new(1),
            agent: AtomicUsize::new(1),
            questions: AtomicUsize::new(0),
            feeds: AtomicUsize::new(1),
            health: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _global = SlotGuard {
                slots: slots.clone(),
                lane: Lane::Agent,
            };
            let _feed = SlotGuard {
                slots: slots.clone(),
                lane: Lane::Feed,
            };
            let _team = TeamSlotGuard::take(&core, now_unix(), true).unwrap();
            assert_eq!(core.agent_requests.load(Ordering::Relaxed), 1);
            panic!("synthetic handler panic");
        }));
        assert!(result.is_err());
        assert_eq!(slots.all.load(Ordering::Relaxed), 0);
        assert_eq!(slots.agent.load(Ordering::Relaxed), 0);
        assert_eq!(slots.feeds.load(Ordering::Relaxed), 0);
        assert_eq!(core.agent_requests.load(Ordering::Relaxed), 0);
        assert!(TeamSlotGuard::take(&core, now_unix(), true).is_some());
        assert_eq!(core.agent_requests.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn limit_audit_has_an_independent_ten_second_window_per_kind() {
        let (_dir, _hub, core) = team_core();
        for (now, kind) in [
            (100, "members"),
            (105, "members"),
            (105, "items"),
            (110, "members"),
        ] {
            let error = core
                .store
                .with(|conn| core.limit_error_on(conn, now, kind))
                .unwrap();
            assert_eq!(error.code, codes::TEAM_LIMIT);
            assert!(error.message.contains(kind));
        }
        let rows = core
            .store
            .with(|conn| crate::server::audit::list(conn, 0, 100))
            .unwrap();
        let rows: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "limit_reached")
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows.iter().map(|row| row.at).collect::<Vec<_>>(),
            [100, 105, 110]
        );
        assert!(rows.iter().all(|row| row.actor == "relay"));
    }

    #[test]
    fn routes_and_methods() {
        assert_eq!(route("GET", "/v1/me").unwrap(), (Need::Any, Endpoint::Me));
        assert_eq!(
            route("POST", "/v1/approvals/7/approve").unwrap(),
            (Need::Approver, Endpoint::Approve(7))
        );
        assert_eq!(
            route("DELETE", "/v1/members/3").unwrap(),
            (Need::Owner, Endpoint::MemberRevoke(3))
        );
        assert_eq!(
            route("GET", "/v1/host/requests").unwrap(),
            (Need::Owner, Endpoint::HostRequests)
        );
        assert_eq!(
            route("POST", "/v1/host/requests/7/release").unwrap(),
            (Need::Owner, Endpoint::HostRelease(7))
        );
        assert_eq!(
            route("POST", "/v1/host/requests/7/deny").unwrap(),
            (Need::Owner, Endpoint::HostDeny(7))
        );
        assert_eq!(
            route("GET", "/v1/host/requests/7/release")
                .unwrap_err()
                .code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("GET", "/v1/host/requests/x/release")
                .unwrap_err()
                .code,
            codes::NOT_FOUND
        );
        assert_eq!(
            route("GET", "/v1/join").unwrap_err().code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("GET", "/mcp").unwrap_err().code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("DELETE", "/mcp").unwrap_err().code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("GET", "/v1/nothing").unwrap_err().code,
            codes::NOT_FOUND
        );
        assert_eq!(
            route("GET", "/v1/runs/abc").unwrap_err().code,
            codes::NOT_FOUND
        );
        assert_eq!(route("GET", "/v1/me/").unwrap_err().code, codes::NOT_FOUND);
        assert_eq!(
            route("PUT", "/v1/sync/snapshot").unwrap(),
            (Need::Member, Endpoint::SyncPush)
        );
        assert_eq!(
            route("GET", "/v1/sync/snapshot").unwrap(),
            (Need::Member, Endpoint::SyncSnapshot)
        );
        assert_eq!(
            route("GET", "/v1/sync/head").unwrap(),
            (Need::Member, Endpoint::SyncHead)
        );
        assert_eq!(
            route("POST", "/v1/sync/receipt").unwrap(),
            (Need::Member, Endpoint::SyncReceipt)
        );
        assert_eq!(
            route("DELETE", "/v1/sync").unwrap(),
            (Need::Owner, Endpoint::SyncDelete)
        );
        assert_eq!(
            route("POST", "/v1/devices/link/cancel").unwrap(),
            (Need::Edge, Endpoint::LinkCancel)
        );
        assert_eq!(
            route("POST", "/v1/connect").unwrap(),
            (Need::Edge, Endpoint::Connect)
        );
        for (method, path) in [
            ("GET", "/v1/connect"),
            ("GET", "/v1/sync"),
            ("POST", "/v1/sync/snapshot"),
            ("PUT", "/v1/sync/head"),
        ] {
            assert_eq!(
                route(method, path).unwrap_err().code,
                codes::METHOD_NOT_ALLOWED
            );
        }
        assert!(!is_agent_path("/v1/sync/head?since=1&wait=25"));
        let qid = Qid::parse("oKGio6SlpqeoqaqrrK2urw").unwrap();
        assert_eq!(
            route("POST", "/v1/questions").unwrap(),
            (Need::Member, Endpoint::QuestionPost)
        );
        assert_eq!(
            route("GET", "/v1/questions").unwrap(),
            (Need::Member, Endpoint::QuestionList)
        );
        assert_eq!(
            route("POST", "/v1/questions/oKGio6SlpqeoqaqrrK2urw/answers").unwrap(),
            (Need::Member, Endpoint::AnswerPost(qid))
        );
        assert_eq!(
            route("GET", "/v1/questions/oKGio6SlpqeoqaqrrK2urw/answers").unwrap(),
            (Need::Member, Endpoint::AnswerList(qid))
        );
        assert_eq!(
            route("POST", "/v1/questions/oKGio6SlpqeoqaqrrK2urw/settle").unwrap(),
            (Need::Member, Endpoint::Settle(qid))
        );
        assert_eq!(
            route("PUT", "/v1/push/token").unwrap(),
            (Need::Member, Endpoint::PushTokenPut)
        );
        assert_eq!(
            route("PUT", "/v1/push/handle").unwrap(),
            (Need::Member, Endpoint::PushHandlePut)
        );
        assert_eq!(
            route("DELETE", "/v1/push/handle").unwrap(),
            (Need::Member, Endpoint::PushHandleDelete)
        );
        assert_eq!(
            route("DELETE", "/v1/push/token").unwrap(),
            (Need::Member, Endpoint::PushTokenDelete)
        );
        assert_eq!(
            route("POST", "/v1/questions/short/answers")
                .unwrap_err()
                .code,
            codes::INVALID_REQUEST
        );
        for (method, path) in [
            ("PUT", "/v1/questions"),
            ("GET", "/v1/questions/oKGio6SlpqeoqaqrrK2urw/settle"),
            ("DELETE", "/v1/questions/oKGio6SlpqeoqaqrrK2urw/answers"),
            ("GET", "/v1/push/token"),
            ("GET", "/v1/push/handle"),
            ("POST", "/v1/push/handle"),
        ] {
            assert_eq!(
                route(method, path).unwrap_err().code,
                codes::METHOD_NOT_ALLOWED
            );
        }
        assert_eq!(
            route("GET", "/v1/questions/oKGio6SlpqeoqaqrrK2urw")
                .unwrap_err()
                .code,
            codes::NOT_FOUND
        );
        let action = ActionId::parse("sLGys7S1tre4ubq7vL2-vw").unwrap();
        for (method, path, endpoint) in [
            ("PUT", "/v1/feed", Endpoint::FeedPut),
            ("GET", "/v1/feed", Endpoint::FeedList),
            ("DELETE", "/v1/feed", Endpoint::FeedDelete),
            ("POST", "/v1/feed/actions", Endpoint::FeedActionPost),
            ("GET", "/v1/feed/actions", Endpoint::FeedActionList),
            (
                "GET",
                "/v1/feed/actions/sLGys7S1tre4ubq7vL2-vw",
                Endpoint::FeedActionGet(action),
            ),
            (
                "POST",
                "/v1/feed/actions/sLGys7S1tre4ubq7vL2-vw/settle",
                Endpoint::FeedActionSettle(action),
            ),
        ] {
            assert_eq!(route(method, path).unwrap(), (Need::Member, endpoint));
        }
        for (method, path) in [
            ("POST", "/v1/feed"),
            ("DELETE", "/v1/feed/actions"),
            ("POST", "/v1/feed/actions/sLGys7S1tre4ubq7vL2-vw"),
            ("GET", "/v1/feed/actions/sLGys7S1tre4ubq7vL2-vw/settle"),
        ] {
            assert_eq!(
                route(method, path).unwrap_err().code,
                codes::METHOD_NOT_ALLOWED
            );
        }
        assert_eq!(
            route("GET", "/v1/feed/actions/short").unwrap_err().code,
            codes::INVALID_REQUEST
        );
        assert_eq!(
            route("GET", "/v1/feed/actions/sLGys7S1tre4ubq7vL2-vw/x")
                .unwrap_err()
                .code,
            codes::NOT_FOUND
        );
        assert!(!is_agent_path("/v1/feed?since=0&wait=25"));
    }

    #[test]
    fn question_and_feed_polls_are_gets_with_a_wait() {
        for (method, url, kind) in [
            ("GET", "/v1/questions?since=3&wait=25", PollKind::Question),
            ("GET", "/v1/questions?wait=1", PollKind::Question),
            (
                "GET",
                "/v1/questions/oKGio6SlpqeoqaqrrK2urw/answers?after=0&wait=25",
                PollKind::Question,
            ),
            ("GET", "/v1/feed?since=3&wait=25", PollKind::Feed),
            ("GET", "/v1/feed/actions?after=0&wait=1", PollKind::Feed),
            (
                "GET",
                "/v1/feed/actions/sLGys7S1tre4ubq7vL2-vw?wait=25",
                PollKind::Feed,
            ),
        ] {
            assert_eq!(poll_kind(method, url), Some(kind), "{method} {url}");
            assert_eq!(
                is_question_poll(method, url),
                kind == PollKind::Question,
                "{method} {url}"
            );
        }
        for (method, url) in [
            ("GET", "/v1/questions"),
            ("GET", "/v1/questions?since=3&wait=0"),
            ("GET", "/v1/questions?wait=x"),
            ("POST", "/v1/questions?wait=25"),
            ("GET", "/v1/questions/x/settle?wait=25"),
            ("GET", "/v1/questions//answers?wait=25"),
            ("GET", "/v1/questions/a/b/answers?wait=25"),
            ("GET", "/v1/sync/head?wait=25"),
            ("GET", "/v1/questionsx?wait=25"),
            ("GET", "/v1/feed?since=3&wait=0"),
            ("PUT", "/v1/feed?wait=25"),
            ("POST", "/v1/feed/actions?wait=25"),
            ("GET", "/v1/feed/actions/a/settle?wait=25"),
            ("GET", "/v1/feed/actions/?wait=25"),
            ("GET", "/v1/feedx?wait=25"),
        ] {
            assert_eq!(poll_kind(method, url), None, "{method} {url}");
        }
    }

    #[test]
    fn agent_paths_are_the_slow_ones() {
        for url in [
            "/p/apassy_ses_x/api.example.com/v1",
            "/mcp",
            "/v1/access",
            "/v1/runs",
            "/v1/runs/7?wait=25",
        ] {
            assert!(is_agent_path(url), "{url}");
        }
        for url in [
            "/healthz",
            "/v1/approvals/7/approve",
            "/v1/approvals",
            "/v1/host/requests?wait=25",
            "/v1/host/requests/7/release",
            "/v1/me",
            "/v1/runsx",
            "/mcp/x",
            "/v1/items?x=/p/",
        ] {
            assert!(!is_agent_path(url), "{url}");
        }
    }

    #[test]
    fn the_public_scope_serves_mcp_posts_and_the_proxy_only() {
        for (method, path) in [
            ("POST", "/mcp"),
            ("GET", "/p/apassy_ses_x/api.example.com/v1"),
            ("POST", "/p/"),
        ] {
            assert!(Scope::Public.serves(method, path), "{method} {path}");
            assert!(Scope::Node.serves(method, path), "{method} {path}");
        }
        for (method, path) in [
            ("GET", "/mcp"),
            ("POST", "/mcp/x"),
            ("GET", "/healthz"),
            ("GET", "/"),
            ("GET", "/v1/me"),
            ("POST", "/v1/runs"),
            ("GET", "/v1/host/requests"),
            ("GET", "/px/"),
        ] {
            assert!(!Scope::Public.serves(method, path), "{method} {path}");
            assert!(Scope::Node.serves(method, path), "{method} {path}");
        }
    }

    #[test]
    fn the_tailnet_scope_serves_the_device_routes_and_with_agents_the_team_routes() {
        let devices = Scope::Tailnet { agents: false };
        let linux = Scope::Tailnet { agents: true };
        for (method, path) in [
            ("GET", "/healthz"),
            ("POST", "/v1/auth/challenge"),
            ("POST", "/v1/auth/token"),
            ("GET", "/v1/devices"),
            ("POST", "/v1/devices/links"),
            ("POST", "/v1/devices/link"),
            ("POST", "/v1/devices/link/cancel"),
            ("POST", "/v1/devices/links/3/confirm"),
            ("DELETE", "/v1/devices/3"),
            ("POST", "/v1/join"),
            ("GET", "/v1/joins"),
            ("POST", "/v1/joins/3/confirm"),
            ("POST", "/v1/invites"),
            ("POST", "/v1/teams"),
            ("GET", "/v1/me"),
            ("POST", "/v1/leave"),
            ("GET", "/v1/members"),
            ("PUT", "/v1/members/3/role"),
            ("DELETE", "/v1/sync"),
            ("GET", "/v1/sync/head"),
            ("PUT", "/v1/sync/snapshot"),
            ("POST", "/v1/questions"),
            ("GET", "/v1/questions/oKGio6SlpqeoqaqrrK2urw/answers"),
            ("PUT", "/v1/push/handle"),
            ("PUT", "/v1/push/token"),
            ("PUT", "/v1/feed"),
            ("GET", "/v1/feed/actions"),
        ] {
            assert!(devices.serves(method, path), "{method} {path}");
            assert!(linux.serves(method, path), "{method} {path}");
        }
        for (method, path) in [
            ("POST", "/mcp"),
            ("GET", "/p/apassy_ses_x/api.example.com/v1"),
            ("POST", "/v1/runs"),
            ("GET", "/v1/runs/7"),
            ("GET", "/v1/access"),
            ("GET", "/v1/host/requests"),
            ("POST", "/v1/host/requests/7/release"),
            ("POST", "/v1/collections"),
            ("PUT", "/v1/collections/3/policy"),
            ("POST", "/v1/items"),
            ("DELETE", "/v1/items/3"),
            ("POST", "/v1/grants"),
            ("POST", "/v1/agents"),
            ("GET", "/v1/approvals"),
            ("GET", "/v1/audit"),
        ] {
            assert!(!devices.serves(method, path), "{method} {path}");
            assert!(linux.serves(method, path), "{method} {path}");
        }
        for (method, path) in [
            ("POST", "/v1/connect"),
            ("POST", "/v1/connect/challenge"),
            ("GET", "/.well-known/oauth-authorization-server"),
            ("GET", "/.well-known/oauth-protected-resource"),
            ("POST", "/oauth/register"),
            ("GET", "/oauth/authorize"),
            ("POST", "/oauth/token"),
            ("GET", "/"),
            ("GET", "/v1/mex"),
            ("GET", "/v1/devicesx"),
            ("GET", "/v1/questionsx"),
            ("GET", "/v1/runsx"),
            ("GET", "/mcp/x"),
            ("GET", "/v1/feedx"),
            ("GET", "/v1/me/x"),
            ("GET", "/healthz/x"),
            ("GET", "/px/"),
        ] {
            assert!(!devices.serves(method, path), "{method} {path}");
            assert!(!linux.serves(method, path), "{method} {path}");
        }
        assert!(!devices.serves_oauth() && !linux.serves_oauth());
        assert!(Scope::Node.serves_oauth() && Scope::Public.serves_oauth());
        assert_eq!(linux.name(), "tailnet");
        assert_eq!(devices.limit_kind(), "auth_limit_tailnet");
    }

    #[test]
    fn the_failed_auth_limit_trips_at_the_21st_request_and_resets_after_its_window() {
        let failures = AuthFailures::default();
        let start = 1_000;
        for n in 0..AUTH_FAILURES_MAX {
            assert!(!failures.limited(start + u64::from(n)), "{n}");
            failures.record(start + u64::from(n));
        }
        // The 21st request in the window is refused, bad or good.
        assert!(failures.limited(start + 20));
        assert!(failures.limited(start + AUTH_FAILURE_WINDOW_SECS - 1));
        // The window started at the first failure: it ends 60 s later.
        assert!(!failures.limited(start + AUTH_FAILURE_WINDOW_SECS));
        failures.record(start + AUTH_FAILURE_WINDOW_SECS);
        assert!(!failures.limited(start + AUTH_FAILURE_WINDOW_SECS + 1));
        // Failures of an old window do not count in a new one.
        let spread = AuthFailures::default();
        for n in 0..AUTH_FAILURES_MAX {
            spread.record(10 * u64::from(n));
        }
        assert!(!spread.limited(10 * u64::from(AUTH_FAILURES_MAX)));
    }

    #[test]
    fn a_source_is_the_last_forwarded_address_and_an_ipv6_address_counts_by_its_64() {
        let source = |value: &str| Source::from_forwarded(Some(value));
        assert_eq!(source("203.0.113.9"), source(" 203.0.113.9 "));
        assert_eq!(source("198.51.100.1, 203.0.113.9"), source("203.0.113.9"));
        assert_ne!(source("203.0.113.9"), source("203.0.113.10"));
        assert_eq!(
            source("2001:db8:1:2:aaaa::1"),
            source("2001:db8:1:2:bbbb::7")
        );
        assert_ne!(source("2001:db8:1:2::1"), source("2001:db8:1:3::1"));
        assert_eq!(source("::ffff:203.0.113.9"), source("203.0.113.9"));
        for bad in ["", "unknown", "203.0.113.9:443", "not an address, "] {
            assert_eq!(source(bad), None, "{bad:?}");
        }
        assert_eq!(Source::from_forwarded(None), None);
    }

    /// Review 0.5.16: bad tokens of one source hold only that source at 429, never an
    /// agent from another address or one without an address; requests without an
    /// address share a much higher limit, so a flood is still bounded.
    #[test]
    fn agent_routes_count_failures_by_source_and_share_a_high_limit_without_one() {
        let failures = AgentAuthFailures::default();
        let stranger = Source::from_forwarded(Some("198.51.100.66"));
        let agent = Source::from_forwarded(Some("203.0.113.9"));
        let start = 5_000;
        for n in 0..AUTH_FAILURES_MAX {
            assert!(!failures.limited(stranger, start), "{n}");
            failures.record(stranger, start);
        }
        assert!(failures.limited(stranger, start + 1));
        assert!(!failures.limited(agent, start + 1));
        assert!(!failures.limited(None, start + 1));
        // The window of the source ends 60 s after its first failure.
        assert!(!failures.limited(stranger, start + AUTH_FAILURE_WINDOW_SECS));
        // Without an address: the shared window, at `AGENT_SHARED_FAILURES_MAX`.
        for n in 0..AGENT_SHARED_FAILURES_MAX {
            assert!(!failures.limited(None, start), "{n}");
            failures.record(None, start);
        }
        assert!(failures.limited(None, start + 1));
        assert!(!failures.limited(agent, start + 1), "a source has its own");
        assert!(!failures.limited(None, start + AUTH_FAILURE_WINDOW_SECS));
    }

    #[test]
    fn a_full_source_table_counts_new_sources_in_the_shared_window() {
        let failures = AgentAuthFailures::default();
        let start = 9_000;
        for n in 0..AUTH_SOURCES_MAX {
            let addr = std::net::Ipv4Addr::from(0x0A00_0000_u32 + n as u32);
            failures.record(Source::from_forwarded(Some(&addr.to_string())), start);
        }
        let late = Source::from_forwarded(Some("203.0.113.200"));
        for _ in 0..AGENT_SHARED_FAILURES_MAX {
            failures.record(late, start);
        }
        // The late source went to the shared window, and is checked there.
        assert!(failures.limited(late, start + 1));
        assert!(failures.limited(None, start + 1));
        // A source of the table keeps its own count.
        let first = Source::from_forwarded(Some("10.0.0.0"));
        assert!(!failures.limited(first, start + 1));
        // When the windows of the table end, the late source gets a window of its own.
        let later = start + AUTH_FAILURE_WINDOW_SECS;
        assert!(!failures.limited(late, later));
        failures.record(late, later);
        assert!(!failures.limited(late, later));
    }

    #[test]
    fn a_tunnel_device_stream_counts_alone_and_with_every_stream_of_the_node() {
        let failures = TunnelDeviceFailures::default();
        let start = 20_000;
        for n in 0..TUNNEL_STREAM_FAILURES_MAX {
            assert_eq!(failures.limited(1, start), None, "{n}");
            failures.record(1, start);
        }
        // Stream 1 is held; stream 2 (another dial) is not.
        assert_eq!(failures.limited(1, start + 1), Some(TunnelLimit::Stream));
        assert_eq!(failures.limited(2, start + 1), None);
        // The window of a stream ends like every window.
        assert_eq!(failures.limited(1, start + AUTH_FAILURE_WINDOW_SECS), None);
        // Every stream together: at the node's count every stream is held, also a new one.
        let failures = TunnelDeviceFailures::default();
        let streams = u64::from(TUNNEL_DEVICE_FAILURES_MAX / TUNNEL_STREAM_FAILURES_MAX);
        for serial in 0..streams {
            for _ in 0..TUNNEL_STREAM_FAILURES_MAX {
                failures.record(serial + 100, start);
            }
        }
        assert_eq!(failures.limited(99_999, start + 1), Some(TunnelLimit::Node));
        assert_eq!(
            failures.limited(99_999, start + AUTH_FAILURE_WINDOW_SECS),
            None
        );
    }

    #[test]
    fn a_full_stream_table_still_counts_for_the_node() {
        let failures = TunnelDeviceFailures::default();
        let start = 30_000;
        for serial in 0..AUTH_SOURCES_MAX as u64 {
            failures.record(serial, start);
        }
        // A further stream has no window of its own, but its failures count for the node.
        let late = AUTH_SOURCES_MAX as u64 + 1;
        for _ in 0..TUNNEL_STREAM_FAILURES_MAX {
            failures.record(late, start);
        }
        assert!(!failures.state.lock().unwrap().streams.contains_key(&late));
        assert_eq!(
            failures.state.lock().unwrap().node.count,
            AUTH_SOURCES_MAX as u32 + TUNNEL_STREAM_FAILURES_MAX
        );
        // That many failures are far above the node's count: every stream is held.
        assert_eq!(failures.limited(late, start), Some(TunnelLimit::Node));
        // When the windows of the table end, the late stream gets one.
        failures.record(late, start + AUTH_FAILURE_WINDOW_SECS);
        assert!(failures.state.lock().unwrap().streams.contains_key(&late));
    }

    #[test]
    fn only_mcp_and_the_proxy_count_by_source() {
        let forwarded = Some("203.0.113.9");
        let source = Source::from_forwarded(forwarded);
        assert_eq!(Counted::of("/mcp", forwarded), Counted::Agent(source));
        assert_eq!(
            Counted::of("/p/apassy_ses_x/api.example.com/", forwarded),
            Counted::Agent(source)
        );
        assert_eq!(Counted::of("/mcp", None), Counted::Agent(None));
        assert_eq!(Counted::of("/v1/me", forwarded), Counted::Listener);
        assert_eq!(Counted::Agent(None).bucket(), "shared");
        assert_eq!(Counted::Agent(source).bucket(), "source");
        assert_eq!(Counted::Listener.bucket(), "listener");
        assert_eq!(Counted::Peer(WHOLE_LISTENER).bucket(), "peer");
        assert_eq!(Counted::TunnelDevice(7).bucket(), "tunnel_stream");
    }

    /// N8-1: the keys of the tailnet listener (its peers) have windows of their own, and
    /// none of them is the window of the whole listener.
    #[test]
    fn each_failure_key_has_its_own_window() {
        let failures = AuthFailures::default();
        let peer_a: IpAddr = "100.64.0.11".parse().unwrap();
        let peer_b: IpAddr = "100.64.0.12".parse().unwrap();
        let start = 7_000;
        for _ in 0..AUTH_FAILURES_MAX {
            failures.record_for(peer_a, start);
        }
        assert!(failures.limited_for(peer_a, start + 1));
        assert!(!failures.limited_for(peer_b, start + 1));
        assert!(!failures.limited(start + 1));
        assert!(!failures.limited_for(peer_a, start + AUTH_FAILURE_WINDOW_SECS));
    }

    #[test]
    fn query_values() {
        assert_eq!(query_param("after=3&limit=9", "limit"), Some("9"));
        assert_eq!(number("wait=12", "wait").unwrap(), Some(12));
        assert!(number("wait=x", "wait").is_err());
        assert_eq!(number("", "wait").unwrap(), None);
    }
}
