//! Staged, unmounted HTTPS carrier for an existing end-to-end TLS connection.
//!
//! This module starts no listener and is NOT registered in `server::http`. The
//! production edge's per-path checks cannot inspect encrypted inner HTTP. Mounting
//! this requires a reviewed ingress that preserves those checks, not just an edge
//! secret on the outer request. See docs/contracts/tls-http-carrier-v1.md.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;

use super::connect_ingress::{self, Context, Policy};
use crate::secret::SecretString;

pub const PATH: &str = "/v1/tls-carrier";
pub const STEP_PATH: &str = "/v1/tls-carrier/step";
pub const MAX_CHUNK: usize = 65_536;
const MAX_BODY: usize = 90_000;
const MAX_SESSIONS: usize = 64;
const MAX_TOTAL: u64 = 16 * 1024 * 1024;
const MAX_STEPS: u64 = 1024;
const LIFETIME: Duration = Duration::from_secs(120);
const IDLE: Duration = Duration::from_secs(60);

/// Response for an HTTPS adapter. Always set Cache-Control: no-store; never log
/// request/response bodies or the session capability. No redirects or cookies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}
impl Reply {
    fn json(status: u16, value: serde_json::Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(&value).expect("JSON value"),
        }
    }
    fn error(status: u16, code: &str) -> Self {
        Self::json(status, json!({"error":code}))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    version: u8,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Close {
    version: u8,
    session: String,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Step {
    version: u8,
    session: String,
    sequence: u64,
    send_b64u: String,
    receive_max: usize,
    wait_ms: u64,
}
struct State {
    socket: TcpStream,
    next: u64,
    sent: u64,
    received: u64,
    last: Option<(Step, Reply)>,
    touched: Instant,
    dead: bool,
}
struct Session {
    born: Instant,
    owner: Option<String>,
    _attribution: Option<connect_ingress::Entry>,
    // Shutdown does not wait for a step holding the state lock.
    closer: TcpStream,
    state: Mutex<State>,
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.closer.shutdown(Shutdown::Both);
    }
}

/// Construct only in an explicitly staged harness. Fixed loopback endpoint, never
/// supplied by HTTP, no DNS, redirects, arbitrary destinations or plaintext proxy.
/// The peer must terminate the client's strictly authenticated TLS and preserve
/// application policy. The carrier itself does not terminate or authenticate TLS.
pub struct StagedCarrier {
    endpoint: SocketAddr,
    edge: Option<(SecretString, Arc<Policy>)>,
    opening: Mutex<()>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}
impl StagedCarrier {
    pub fn new(endpoint: SocketAddr) -> Result<Self, &'static str> {
        if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
            return Err("a fixed nonzero loopback TLS endpoint is required");
        }
        Ok(Self {
            endpoint,
            edge: None,
            opening: Mutex::new(()),
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Caller supplies the RAW path; normalization must not turn another path into
    /// this route. Adapter must bound body reading to MAX_BODY before buffering.
    /// A single process-wide instance is required for quotas and ordering.
    pub fn handle(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Reply {
        let context = match &self.edge {
            Some((secret, policy)) => match Context::from_edge(headers, secret, policy.clone()) {
                Some(context) => Some(context),
                None => return Reply::error(403, "carrier_refused"),
            },
            None => None,
        };
        let public_headers: Vec<_> = headers
            .iter()
            .filter(|(name, _)| {
                !(context.is_some()
                    && [
                        "x-apassy-edge",
                        connect_ingress::CLIENT,
                        connect_ingress::PROOF,
                    ]
                    .iter()
                    .any(|trusted| name.eq_ignore_ascii_case(trusted)))
            })
            .cloned()
            .collect();
        let headers = &public_headers;
        if path != PATH && path != STEP_PATH {
            return Reply::error(404, "carrier_missing");
        }
        if body.len() > MAX_BODY {
            return Reply::error(413, "carrier_invalid");
        }
        if headers.iter().any(|(name, _)| {
            let name = name.to_ascii_lowercase();
            matches!(
                name.as_str(),
                "authorization" | "proxy-authorization" | "cookie" | "origin" | "upgrade"
            ) || name.starts_with("x-apassy-")
        }) {
            return Reply::error(400, "carrier_invalid");
        }
        self.reap();
        match (method, path) {
            ("POST", PATH) => match serde_json::from_slice::<Open>(body) {
                Ok(open) if open.version == 1 => self.open(context),
                _ => Reply::error(400, "carrier_invalid"),
            },
            ("POST", STEP_PATH) => match serde_json::from_slice::<Step>(body) {
                Ok(step) => self.step(step, context.as_ref()),
                _ => Reply::error(400, "carrier_invalid"),
            },
            ("DELETE", PATH) => {
                let close = match serde_json::from_slice::<Close>(body) {
                    Ok(close) if close.version == 1 && valid_handle(&close.session) => close,
                    _ => return Reply::error(400, "carrier_invalid"),
                };
                let mut sessions = self.sessions.lock().unwrap();
                if let Some(session) = sessions.get(&close.session)
                    && session.owner.as_deref() != context.as_ref().map(|c| c.fine.as_str())
                {
                    return Reply::error(404, "carrier_missing");
                }
                if let Some(session) = sessions.remove(&close.session) {
                    let _ = session.closer.shutdown(Shutdown::Both);
                }
                Reply {
                    status: 204,
                    body: Vec::new(),
                }
            }
            _ => Reply::error(405, "carrier_invalid"),
        }
    }

    /// Called on every request; adapters must also call it at least once per second
    /// so abandoned sessions close even when no further request arrives.
    pub fn reap(&self) {
        self.sessions.lock().unwrap().retain(|_, session| {
            let keep = session.born.elapsed() < LIFETIME
                && match session.state.try_lock() {
                    Ok(state) => !state.dead && state.touched.elapsed() < IDLE,
                    // An in-flight step is separately bounded by the absolute deadline.
                    Err(_) => true,
                };
            if !keep {
                let _ = session.closer.shutdown(Shutdown::Both);
            }
            keep
        });
    }

    fn open(&self, context: Option<Context>) -> Reply {
        let Ok(_opening) = self.opening.try_lock() else {
            return Reply::error(429, "carrier_busy");
        };
        if self.sessions.lock().unwrap().len() >= MAX_SESSIONS {
            return Reply::error(429, "carrier_busy");
        }
        if let Some(context) = &context {
            let owned = self
                .sessions
                .lock()
                .unwrap()
                .values()
                .filter(|s| s.owner.as_deref() == Some(context.fine.as_str()))
                .count();
            if owned >= 4 || !context.open_allowed() {
                return Reply::error(429, "carrier_busy");
            }
        }
        let socket = match TcpStream::connect_timeout(&self.endpoint, Duration::from_secs(2)) {
            Ok(socket) => socket,
            Err(_) => return Reply::error(502, "carrier_broken"),
        };
        let closer = match socket.try_clone() {
            Ok(closer) => closer,
            Err(_) => return Reply::error(502, "carrier_broken"),
        };
        let mut random = [0u8; 32];
        if getrandom::fill(&mut random).is_err() {
            return Reply::error(503, "carrier_broken");
        }
        let handle = URL_SAFE_NO_PAD.encode(random);
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.contains_key(&handle) {
            return Reply::error(503, "carrier_broken");
        }
        let owner = context.as_ref().map(|c| c.fine.clone());
        let attribution = match context {
            Some(context) => match (socket.local_addr(), socket.peer_addr()) {
                (Ok(source), Ok(target)) => {
                    Some(connect_ingress::register(source, target, context))
                }
                _ => return Reply::error(502, "carrier_broken"),
            },
            None => None,
        };
        sessions.insert(
            handle.clone(),
            Arc::new(Session {
                born: Instant::now(),
                owner,
                _attribution: attribution,
                closer,
                state: Mutex::new(State {
                    socket,
                    next: 0,
                    sent: 0,
                    received: 0,
                    last: None,
                    touched: Instant::now(),
                    dead: false,
                }),
            }),
        );
        Reply::json(
            201,
            json!({"version":1,"session":handle,"expires_ms":120000,"max_chunk":MAX_CHUNK}),
        )
    }

    fn step(&self, step: Step, context: Option<&Context>) -> Reply {
        if step.version != 1
            || !valid_handle(&step.session)
            || step.send_b64u.len() > 87_382
            || step.receive_max == 0
            || step.receive_max > MAX_CHUNK
            || !(1..=30_000).contains(&step.wait_ms)
        {
            return Reply::error(400, "carrier_invalid");
        }
        let bytes = match URL_SAFE_NO_PAD.decode(&step.send_b64u) {
            Ok(bytes)
                if bytes.len() <= MAX_CHUNK && URL_SAFE_NO_PAD.encode(&bytes) == step.send_b64u =>
            {
                bytes
            }
            _ => return Reply::error(400, "carrier_invalid"),
        };
        let session = self.sessions.lock().unwrap().get(&step.session).cloned();
        let Some(session) = session else {
            return Reply::error(404, "carrier_missing");
        };
        if session.owner.as_deref() != context.map(|c| c.fine.as_str()) {
            return Reply::error(404, "carrier_missing");
        }
        // Never queue HTTP workers behind a long poll. An identical in-flight
        // retry receives busy and can retry the same sequence later.
        let mut state = match session.state.try_lock() {
            Ok(state) => state,
            Err(_) => return Reply::error(409, "carrier_busy"),
        };
        if state.dead || session.born.elapsed() >= LIFETIME || state.touched.elapsed() >= IDLE {
            state.dead = true;
            let _ = session.closer.shutdown(Shutdown::Both);
            return Reply::error(404, "carrier_missing");
        }
        if let Some((previous, reply)) = &state.last
            && previous == &step
        {
            return reply.clone();
        }
        if step.sequence != state.next || state.next >= MAX_STEPS {
            state.dead = true;
            let _ = session.closer.shutdown(Shutdown::Both);
            return Reply::error(409, "carrier_order");
        }
        if state.sent + bytes.len() as u64 > MAX_TOTAL || state.received >= MAX_TOTAL {
            state.dead = true;
            let _ = session.closer.shutdown(Shutdown::Both);
            return Reply::error(413, "carrier_invalid");
        }
        let deadline = session.born + LIFETIME;
        let write_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
        let mut written = 0;
        while written < bytes.len() {
            let remaining = write_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || state.socket.set_write_timeout(Some(remaining)).is_err() {
                return break_session(&session, &mut state);
            }
            match state.socket.write(&bytes[written..]) {
                Ok(0) | Err(_) => return break_session(&session, &mut state),
                Ok(n) => written += n,
            }
        }
        state.sent += written as u64;
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(step.wait_ms));
        if remaining.is_zero() || state.socket.set_read_timeout(Some(remaining)).is_err() {
            return break_session(&session, &mut state);
        }
        let mut output = vec![0; step.receive_max.min((MAX_TOTAL - state.received) as usize)];
        let (n, eof) = match state.socket.read(&mut output) {
            Ok(n) => (n, n == 0),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                (0, false)
            }
            Err(_) => return break_session(&session, &mut state),
        };
        output.truncate(n);
        state.received += n as u64;
        state.next += 1;
        state.touched = Instant::now();
        let reply = Reply::json(
            200,
            json!({"version":1,"sequence":step.sequence,
            "received_b64u":URL_SAFE_NO_PAD.encode(output),"eof":eof,
            "sent_total":state.sent,"received_total":state.received}),
        );
        state.last = Some((step, reply.clone()));
        reply
    }
}
fn break_session(session: &Session, state: &mut State) -> Reply {
    state.dead = true;
    let _ = session.closer.shutdown(Shutdown::Both);
    Reply::error(502, "carrier_broken")
}
fn valid_handle(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == value)
}

/// Private staging only: plain HTTP listener exclusively on loopback. A Watch
/// needs an operator-provided HTTPS frontend and its separately verified trust.
/// No production configuration/environment option enables this listener.
pub struct StagingServer {
    server: tiny_http::Server,
    carrier: Arc<StagedCarrier>,
}
impl StagingServer {
    pub fn bind(
        bind: SocketAddr,
        endpoint: SocketAddr,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if !bind.ip().is_loopback() {
            return Err("staging listener must be loopback".into());
        }
        let carrier = Arc::new(StagedCarrier::new(endpoint)?);
        let server = tiny_http::Server::http_with_deadlines(
            bind,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(40),
        )?;
        Ok(Self { server, carrier })
    }
    /// Only the isolated service may select the guarded TLS target. No public
    /// constructor can point this authenticated adapter at another loopback service.
    pub(crate) fn bind_authenticated(
        bind: SocketAddr,
        endpoint: SocketAddr,
        secret: SecretString,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if secret.len() < crate::config::MIN_EDGE_SECRET_BYTES {
            return Err("a separately provisioned edge secret is required".into());
        }
        let mut server = Self::bind(bind, endpoint)?;
        Arc::get_mut(&mut server.carrier).expect("new carrier").edge =
            Some((secret, Arc::new(Policy::default())));
        Ok(server)
    }

    pub fn address(&self) -> SocketAddr {
        self.server.server_addr().to_ip().expect("TCP listener")
    }
    pub fn serve(self, stop: &std::sync::atomic::AtomicBool) -> std::io::Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            while !stop.load(Ordering::Acquire) {
                self.carrier.reap();
                let Some(mut request) = self.server.recv_timeout(Duration::from_millis(200))?
                else {
                    continue;
                };
                if active.load(Ordering::Acquire) >= 16 {
                    respond(request, Reply::error(429, "carrier_busy"));
                    continue;
                }
                active.fetch_add(1, Ordering::AcqRel);
                let active = &active;
                let carrier = &self.carrier;
                scope.spawn(move || {
                    let headers = request
                        .headers()
                        .iter()
                        .map(|h| (h.field.to_string(), h.value.to_string()))
                        .collect::<Vec<_>>();
                    let mut body = Vec::new();
                    let reply = if request.body_length().is_some_and(|len| len > MAX_BODY) {
                        Reply::error(413, "carrier_invalid")
                    } else if request
                        .as_reader()
                        .take(MAX_BODY as u64 + 1)
                        .read_to_end(&mut body)
                        .is_err()
                    {
                        Reply::error(400, "carrier_invalid")
                    } else {
                        carrier.handle(request.method().as_str(), request.url(), &headers, &body)
                    };
                    respond(request, reply);
                    active.fetch_sub(1, Ordering::AcqRel);
                });
            }
            for session in self.carrier.sessions.lock().unwrap().values() {
                let _ = session.closer.shutdown(Shutdown::Both);
            }
            Ok(())
        })
    }
}
fn respond(mut request: tiny_http::Request, reply: Reply) {
    request.abort_input();
    let mut response = tiny_http::Response::from_data(reply.body).with_status_code(reply.status);
    for (name, value) in [
        ("Content-Type", "application/json"),
        ("Cache-Control", "no-store"),
        ("Connection", "close"),
    ] {
        response.add_header(tiny_http::Header::from_bytes(name, value).expect("fixed header"));
    }
    let _ = request.respond(response);
}
