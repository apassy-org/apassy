//! The browser socket of the desktop app (ADR 0021).
//!
//! [`crate::owner::socket`] hands each request of `browser.sock` to the active
//! owner shell. Status and site-scoped login lists answer at once. Fills, writes,
//! codes and passkeys need an exact owner check. A save request holds its password
//! in Rust until the check ends.
//!
//! Every command but `status` and `show` comes only from a peer that
//! [`crate::browser::caller::peer_identity_seen`] accepts: the signed Apassy host that a
//! known browser started (macOS), or the root-owned host with its direct browser
//! parent (Linux, ADR 0045). A direct client of `browser.sock` gets `unsupported` and
//! the UI thread never sees its request: it cannot list logins, ask for a fill, or
//! write a login ([`needs_peer`]). On Linux the check runs again before the answer
//! leaves ([`crate::browser::caller::check_same_peer`]).
//!
//! A verified unsafe browser instance (remote debugging or a test extension: another
//! program can drive it) gets passkeys and codes only with an owner bypass grant
//! ([`crate::browser::bypass`]), and password commands
//! ([`crate::browser::bypass::password_operation`]) only after a fresh owner check of
//! the exact request: its `trusted_gesture` is ignored, so the owner window never
//! covers them.
//!
//! Before any passkey dialog, the app checks the type, challenge, origin and relying
//! party in the client data and hashes the exact bytes. A code request checks the
//! origin and the matching vault field before its dialog. A request that
//! Apassy cannot serve answers `none_open`, `vault_locked`, `no_match`, or `unsupported`
//! before any dialog, so the browser can use its own passkeys. After the dialog opens,
//! each end answers `cancelled`, `owner_check_failed`, `excluded`, or `refused`. The
//! socket watches the peer while the dialog is open: when the browser hangs up, the
//! dialog closes, and a late check signs and fills nothing. The proof names the origin
//! from the client data, the relying party, the credential, the hash, and the request.
//! The native service hands over each approved answer inside the vault session's
//! delivery fence. A lock after this handover does not call the answer back.

#[cfg(feature = "desktop")]
use super::passkey_socket::PasskeyDone;
use super::service_request::{
    NO_ACCOUNT, OwnerRequest, PasskeyAccount, PasskeyRequest, PasskeyRequestExtensions,
};
use crate::broker::approvals::{OwnerAction, OwnerProof};
#[cfg(feature = "desktop")]
use crate::browser::site::Page;
#[cfg(feature = "desktop")]
use crate::owner::owner_store::OwnerSession;
use crate::owner::serve::browser::{
    self as browser_ops, BrowserClient, BrowserOp, Prepared, watches_peer,
};
use crate::owner::socket::Envelope;
#[cfg(feature = "desktop")]
use crate::vault::LargeBlobResult;
pub(crate) use browser_ops::needs_peer;
use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(feature = "desktop")]
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use super::cards::{Card, CardChoice, CardEnd, CardTicket};
use super::notices::{NoticeKind, NoticePoster};
use super::task::{Task, TaskPoll};
use super::{Host, Topic, Waker, service_inbox::ServiceInbox};
use crate::broker::approvals::LocalWindowSource;
use crate::browser::wire::{self, Command, Data, Request, Response, VaultState};
use crate::owner::model::ModelError;
use crate::owner::owner_store::OwnerWorker;
use crate::owner::socket::{
    self as owner_socket, LineWire, OwnerSocket, PeerGone, PeerSeen, WireEnvelope,
};
use crate::owner::wire::SecretText;

/// A fill dialog closes this long before the socket stops waiting, so the extension
/// gets `cancelled`, and a late check fills nothing. The deadline starts when the
/// socket parses the request.
const TICKET_MARGIN: Duration = Duration::from_secs(15);

/// The longest agent wait of the extension: then it gets `pending: false` and asks
/// again. The window looks at a wait only at its end, when an agent asks for a fill
/// (the broker wakes it), and when the browser hangs up (the socket thread wakes it).
const AGENT_WAIT: Duration = Duration::from_secs(50);

/// The note in the owner check dialog for a password `fill`, `save`, `create` or
/// `update` from a verified unsafe browser instance. The extension shows the same text
/// (the wording of the approved extension mockup).
#[cfg(feature = "desktop")]
pub(crate) const BROWSER_ORIGIN_NOTE: &str = "Your browser asked for this (the Apassy extension). If you did not ask for it in your browser just now, click Cancel.";

pub(crate) const REMOTE_CONTROL_NOTE: &str = "Asks each time: this browser allows remote control";

/// The browser wire on the socket.
pub(crate) struct BrowserWire;

/// One request of the browser socket, with the hang-up state of its connection.
pub(crate) struct BrowserRequest {
    received: Instant,
    pub(crate) binding: Option<crate::browser::bypass::RequestBinding>,
    pub(crate) identity: std::sync::Mutex<Option<crate::browser::trust::InstanceIdentity>>,
    pub(crate) command: Command,
    pub(crate) trusted_gesture: bool,
    pub(crate) gone: PeerGone,
    /// Set by [`BrowserWire::check_peer`] after the platform check of the peer passed.
    /// A request of [`needs_peer`] without it is refused before any vault access.
    pub(crate) peer_checked: std::sync::atomic::AtomicBool,
}

impl LineWire for BrowserWire {
    type Request = BrowserRequest;
    type Response = Response;
    const NAME: &'static str = "browser";
    const MAX_REQUEST_BYTES: usize = wire::MAX_REQUEST_BYTES;
    const MAX_CONNECTIONS: usize = 4;
    const BUSY: &'static str = "Apassy has too many browser connections.";

    fn parse(line: &[u8]) -> Result<BrowserRequest, Response> {
        Request::parse(line)
            .map(|command| BrowserRequest {
                received: Instant::now(),
                binding: {
                    #[derive(serde::Deserialize)]
                    struct Binding {
                        bypass_nonce: String,
                        host_connection: String,
                    }
                    serde_json::from_slice::<Binding>(line)
                        .ok()
                        .map(|b| crate::browser::bypass::RequestBinding {
                            nonce: b.bypass_nonce,
                            connection: b.host_connection,
                        })
                        .filter(|b| b.valid())
                },
                identity: std::sync::Mutex::new(None),
                trusted_gesture: {
                    #[derive(serde::Deserialize)]
                    struct Gesture {
                        #[serde(default)]
                        trusted_gesture: bool,
                        #[serde(default)]
                        owner_window_host: u32,
                    }
                    serde_json::from_slice::<Gesture>(line)
                        .is_ok_and(|g| g.trusted_gesture && g.owner_window_host == 1)
                },
                command,
                gone: PeerGone::default(),
                peer_checked: std::sync::atomic::AtomicBool::new(false),
            })
            .map_err(Response::from)
    }

    fn error(code: &'static str, message: &'static str) -> Response {
        Response::error(code, message)
    }

    /// Every command of [`needs_peer`] (and any request with the gesture marker) comes
    /// only from the signed Apassy host that a known browser started. The check fails
    /// closed: a direct client of the socket gets `unsupported`.
    fn check_peer(stream: &UnixStream, request: &BrowserRequest) -> Result<PeerSeen, Response> {
        if needs_peer(&request.command) || request.trusted_gesture {
            let (identity, seen) =
                crate::browser::caller::peer_identity_seen(stream).map_err(Response::from)?;
            *request
                .identity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = identity;
            request
                .peer_checked
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Ok(seen);
        }
        Ok(PeerSeen::default())
    }

    /// A checked request gets its answer only while the same peer and browser parent
    /// are at the other end (Linux; nothing on macOS).
    fn check_peer_again(stream: &UnixStream, seen: &PeerSeen) -> Result<(), Response> {
        crate::browser::caller::check_same_peer(stream, seen).map_err(Response::from)
    }

    fn watch(request: &BrowserRequest) -> Option<PeerGone> {
        (watches_peer(&request.command) || matches!(request.command, Command::BypassRequest(_)))
            .then(|| request.gone.clone())
    }
}

/// The browser socket and requests that wait for an owner check.
#[derive(Default)]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct BrowserService {
    pub(crate) agent_epochs: std::collections::BTreeMap<String, u64>,
    pub(crate) agent_waits: std::collections::BTreeMap<String, (Instant, BrowserTicket)>,
    pub(crate) next_binding: Option<crate::browser::bypass::RequestBinding>,
    pub(crate) refused: Vec<(crate::browser::bypass::RequestBinding, Command, Instant)>,
    pub(crate) unsafe_instance: Option<crate::browser::trust::InstanceIdentity>,
    pub(crate) trusted_instances:
        Option<Result<Vec<crate::browser::trust::InstanceIdentity>, String>>,
    pub(crate) bypass: Option<crate::browser::bypass::OwnerPasskeyCodeBypass>,
    pub(crate) bypass_epoch: Option<[u8; 32]>,
    pub(crate) bypass_generation: u64,
    pub(crate) next_debugging_deadline: Option<Instant>,
    pub(crate) socket: Option<OwnerSocket>,
    inbox: Option<ServiceInbox<WireEnvelope<BrowserWire>>>,
    intake: Vec<Task<BrowserIntake>>,
    agent_queue: VecDeque<AgentRequest>,
    agent_task: Option<Task<AgentAnswer>>,
    completion: Vec<CompletingBrowser>,
    check: Option<BrowserCheck>,
    #[cfg(debug_assertions)]
    fixture: Option<std::sync::mpsc::Receiver<WireEnvelope<BrowserWire>>>,
    /// Why the browser socket did not start.
    pub(crate) problem: Option<String>,
    /// The values of the fill that the last owner check passed.
    pub(crate) filled: Option<Filled>,
    /// The password of a save, from its ticket, for the owner check that passed.
    pub(crate) pending: Option<SecretText>,
    /// The login that the last save added.
    pub(crate) saved: Option<u64>,
    /// A completed password-only update; it returns no secret.
    pub(crate) updated: Option<(u64, String, String)>,
    /// Preserve precise model failures across the owner-check handoff.
    pub(crate) failure: Option<ModelError>,
    /// The code of the fill that the last owner check passed.
    pub(crate) code: Option<FilledCode>,
    /// When the extension last sent a request. Settings shows it.
    pub(crate) last_seen: Option<Instant>,
    /// macOS: the Chromium manifest of an older Apassy that Settings found and deleted,
    /// checked once per run of the app; `Some(None)` when there was none.
    #[cfg(not(target_os = "linux"))]
    #[cfg(feature = "desktop")]
    pub(crate) old_chromium: Option<Option<crate::browser::install::OldChromium>>,
}

// The Host field keeps its type name at shared call sites.
pub(crate) type BrowserHost = BrowserService;

impl BrowserService {
    pub(crate) fn clear_bypass(&mut self) {
        self.bypass = None;
        self.bypass_epoch = None;
        self.bypass_generation = 0;
        self.next_debugging_deadline = None;
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn window_inbox(&self) -> Option<&Receiver<WireEnvelope<BrowserWire>>> {
        self.inbox.as_ref()?.for_window()
    }

    #[cfg(all(feature = "desktop", test))]
    pub(crate) fn set_test_inbox(&mut self, requests: Receiver<WireEnvelope<BrowserWire>>) {
        self.inbox = Some(ServiceInbox::Window(requests));
    }

    pub(crate) fn forget_session(&mut self) {
        self.clear_bypass();
        self.check = None;
        self.intake.clear();
        for completion in &self.completion {
            completion.gone.set();
        }
        self.filled = None;
        self.pending = None;
        self.code = None;
    }

    pub(crate) fn start(&mut self, socket: &Path, waker: &Waker, services: bool) {
        #[cfg(debug_assertions)]
        if services {
            self.fixture = browser_ops::take_fixture(socket);
        }
        let repaint = waker.clone();
        match owner_socket::start_line::<BrowserWire>(socket, move || repaint(Topic::Questions)) {
            Ok((handle, inbox)) => {
                self.socket = Some(handle);
                self.inbox = Some(ServiceInbox::new(inbox, services));
                self.problem = None;
                // An agent that asks for a fill ends the waits of the extension at once.
                let wake = waker.clone();
                crate::broker::browser_fill::set_demand_wake(Some(std::sync::Arc::new(
                    move || wake(Topic::Questions),
                )));
            }
            Err(err) => {
                self.problem = Some(wire::socket_problem(socket).map_or_else(
                    || {
                        format!(
                            "The browser socket did not start at {}: {err}",
                            socket.display()
                        )
                    },
                    str::to_owned,
                ));
            }
        }
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.socket.as_ref().is_some_and(OwnerSocket::update_busy)
            || self.check.is_some()
            || !self.completion.is_empty()
            || self.filled.is_some()
            || self.pending.is_some()
            || self.saved.is_some()
            || self.updated.is_some()
            || self.code.is_some()
    }
    #[cfg(all(test, feature = "desktop"))]
    pub(crate) fn socket_path(&self) -> Option<&Path> {
        self.socket.as_ref().map(OwnerSocket::socket_path)
    }

    /// Stop the socket. Waiting requests get "stopped".
    pub(crate) fn stop(&mut self) {
        self.forget_session();
        self.refused.clear();
        self.next_binding = None;
        self.unsafe_instance = None;
        if let Some(mut socket) = self.socket.take() {
            socket.stop();
        }
        self.inbox = None;
        self.agent_waits.clear();
        self.agent_epochs.clear();
        self.agent_queue.clear();
        self.agent_task = None;
        self.completion.clear();
        #[cfg(debug_assertions)]
        {
            self.fixture = None;
        }
        self.saved = None;
        self.updated = None;
        self.failure = None;
    }
}

/// One code for the browser. The digits are erased on drop.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct FilledCode {
    pub(crate) item: u64,
    pub(crate) origin: String,
    pub(crate) code: SecretText,
    pub(crate) remaining: u64,
}

/// The values of a passkey request that its answer repeats: the request ID and the
/// client data, as the app checked them.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
type PasskeyEcho = browser_ops::Echo;

impl BrowserService {
    /// Answer the agent waits that end now. The window looks again when the first
    /// other one ends ([`AGENT_WAIT`]); a demand and a hang-up wake it earlier.
    pub(crate) fn poll_agent_waits(&mut self, epoch: Option<u64>) -> Option<Duration> {
        let waits = std::mem::take(&mut self.agent_waits);
        let mut next: Option<Duration> = None;
        for (instance, (started, ticket)) in waits {
            let pending = epoch.is_some_and(|e| self.agent_epochs.get(&instance) != Some(&e));
            let waited = started.elapsed();
            if !ticket.is_live() || pending || waited >= AGENT_WAIT {
                if pending {
                    self.agent_epochs.insert(instance.clone(), epoch.unwrap());
                }
                ticket.send(Response::ok(
                    "Agent wait completed",
                    Data::AgentWait { pending },
                ));
            } else {
                let left = AGENT_WAIT.saturating_sub(waited).min(ticket.left());
                next = Some(next.map_or(left, |next| next.min(left)));
                self.agent_waits.insert(instance, (started, ticket));
            }
        }
        next
    }
}

/// The values of one fill. The password is erased on drop.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct Filled {
    pub(crate) item: u64,
    pub(crate) origin: String,
    pub(crate) username: String,
    pub(crate) password: SecretText,
    /// The title of a login that `create` added, `None` for a fill.
    pub(crate) created: Option<String>,
}

/// The way back to one fill request. A ticket that drops without an answer tells the
/// extension that nothing was filled: for example when the owner closes the dialog.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct BrowserTicket {
    pub(crate) reply: Option<Sender<Response>>,
    /// True only for a new extension gesture on a peer-checked connection.
    pub(crate) trusted_gesture: bool,
    pub(crate) delivery_fence: Option<crate::broker::approvals::OwnerDeliveryFence>,
    vault_delivery: Option<crate::vault::DeliveryFence>,
    notices: Option<NoticePoster>,
    /// After this time the socket no longer waits for the answer.
    pub(crate) deadline: Instant,
    /// The password of a save. It is erased when the ticket drops.
    pub(crate) secret: Option<SecretText>,
    /// Set when the browser hung up. `None` for a request without a watched connection.
    pub(crate) gone: Option<PeerGone>,
    /// The request ID and the client data of a passkey request.
    pub(crate) echo: Option<PasskeyEcho>,
    /// A password command from a verified unsafe instance: it always asks
    /// ([`REMOTE_CONTROL_NOTE`]).
    pub(crate) remote_control: bool,
    bypassed: bool,
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl BrowserTicket {
    pub(crate) fn new(reply: Sender<Response>, gone: Option<PeerGone>) -> Self {
        Self {
            reply: Some(reply),
            trusted_gesture: false,
            delivery_fence: None,
            vault_delivery: None,
            notices: None,
            deadline: Instant::now() + owner_socket::REPLY_TIMEOUT.saturating_sub(TICKET_MARGIN),
            secret: None,
            gone,
            echo: None,
            remote_control: false,
            bypassed: false,
        }
    }

    pub(crate) fn allows_window(&self) -> bool {
        self.trusted_gesture && self.is_live()
    }

    /// The note of a password command from a verified unsafe instance, which asks each
    /// time. `None` for every other request.
    pub(crate) fn remote_control_note(&self) -> Option<&'static str> {
        self.remote_control.then_some(REMOTE_CONTROL_NOTE)
    }

    /// True when the browser hung up.
    pub(crate) fn hung_up(&self) -> bool {
        self.gone.as_ref().is_some_and(PeerGone::is_set)
    }

    /// True while the browser still waits: it did not hang up, and the deadline did not
    /// pass. A passkey signs and a code is made only for a live ticket.
    pub(crate) fn is_live(&self) -> bool {
        self.reply.is_some() && !self.hung_up() && !self.left().is_zero()
    }

    /// Send the answer. False when nobody waits for it any more.
    pub(crate) fn send(mut self, response: Response) -> bool {
        if response.ok {
            if !self.is_live() || self.delivery_fence.as_ref().is_some_and(|f| !f.valid()) {
                return false;
            }
            if let Some(fence) = self.vault_delivery.take() {
                return fence
                    .deliver(|| self.is_live() && self.send_to_connection(response))
                    .unwrap_or(false);
            }
        }
        self.send_to_connection(response)
    }

    fn send_to_connection(&mut self, response: Response) -> bool {
        self.reply
            .take()
            .is_some_and(|reply| reply.send(response).is_ok())
    }

    pub(crate) fn answer_show(self) {
        self.send(Response::ok("Apassy was asked to open.", Data::None));
    }

    /// The time until the deadline. Zero after it.
    pub(crate) fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

impl Drop for BrowserTicket {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            let _ = reply.send(Response::error(
                "cancelled",
                "The owner check closed before it passed. Nothing was filled or updated.",
            ));
        }
    }
}

/// Effects that need the owner shell.
pub(crate) enum Dispatch {
    Done,
    Status(BrowserTicket),
    Agent {
        command: Command,
        identity: Option<crate::browser::trust::InstanceIdentity>,
        ticket: BrowserTicket,
    },
    Wait,
    Show(BrowserTicket),
    EndBypass {
        identity: Option<crate::browser::trust::InstanceIdentity>,
        had_grant: bool,
    },
    Debugging {
        request: Box<OwnerRequest>,
        ticket: BrowserTicket,
    },
    Prepare {
        command: Command,
        ticket: BrowserTicket,
    },
}

impl BrowserService {
    pub(crate) fn receive(
        &mut self,
        Envelope { request, reply }: WireEnvelope<BrowserWire>,
    ) -> Dispatch {
        self.next_debugging_deadline = None;
        let BrowserRequest {
            received,
            binding,
            command,
            gone,
            trusted_gesture,
            identity,
            peer_checked,
        } = request;
        // Defense in depth: the socket thread ran the peer check, but a request that
        // needs one and did not pass it never reaches the vault.
        let checked = peer_checked.into_inner();
        if (needs_peer(&command) || trusted_gesture) && !checked {
            let _ = reply.send(Response::error(
                "unsupported",
                "Apassy cannot verify this browser, so the browser handles this request itself.",
            ));
            return Dispatch::Done;
        }
        self.next_binding = binding.clone();
        self.refused
            .retain(|(_, _, at)| at.elapsed() < Duration::from_secs(300));
        let identity = identity
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(identity) = identity.as_ref() {
            self.unsafe_instance = Some(identity.clone());
            self.next_debugging_deadline = if crate::browser::bypass::owner_operation(&command) {
                self.bypass.as_ref().and_then(|g| match g.scope {
                    crate::browser::bypass::Scope::Until(end) if &g.identity == identity => {
                        Some(end)
                    }
                    _ => None,
                })
            } else {
                None
            };
            if crate::browser::bypass::owner_operation(&command)
                && !((self
                    .bypass
                    .as_ref()
                    .is_some_and(|g| matches!(g.scope, crate::browser::bypass::Scope::Until(_)))
                    || self
                        .refused
                        .iter()
                        .any(|(b, c, _)| Some(b) == binding.as_ref() && c == &command))
                    && crate::browser::bypass::consume(
                        &mut self.bypass,
                        identity,
                        Instant::now(),
                        &command,
                        binding.as_ref(),
                    ))
            {
                if let Some(binding) = binding
                    && !self.refused.iter().any(|(b, _, _)| b == &binding)
                {
                    if self.refused.len() >= 4 {
                        self.refused.remove(0);
                    }
                    self.refused.push((binding, command, Instant::now()));
                }
                let _ = reply.send(Response::error("unsafe_browser", "This browser is controlled by other programs. Open Apassy's extension popup and choose Allow once… to request permission in Apassy."));
                return Dispatch::Done;
            }
        } else if matches!(
            command,
            Command::BypassStatus | Command::BypassRequest(_) | Command::BypassEnd
        ) {
            self.unsafe_instance = None;
        }

        self.handle_browser_verified(
            Envelope {
                request: command,
                reply,
            },
            Some(gone),
            trusted_gesture,
            identity,
            Some(received),
        )
    }

    pub(crate) fn handle_browser_verified(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        trusted_gesture: bool,
        identity: Option<crate::browser::trust::InstanceIdentity>,
        received: Option<Instant>,
    ) -> Dispatch {
        let Envelope { request, reply } = envelope;
        self.last_seen = Some(Instant::now());
        let mut ticket = BrowserTicket::new(reply, gone);
        if let Some(received) = received {
            ticket.deadline = received + owner_socket::REPLY_TIMEOUT.saturating_sub(TICKET_MARGIN);
        }
        if !ticket.is_live() {
            return Dispatch::Done;
        }
        if let Some(end) = self.next_debugging_deadline.take() {
            ticket.deadline = ticket.deadline.min(end);
        }
        // Another program can drive a verified unsafe instance, and with it the
        // extension's gesture: its password commands always need a fresh owner check
        // of the exact request, never the owner window.
        let unsafe_password =
            identity.is_some() && crate::browser::bypass::password_operation(&request);
        ticket.trusted_gesture = trusted_gesture && !unsafe_password;
        ticket.remote_control = unsafe_password;
        ticket.bypassed = identity.is_some() && crate::browser::bypass::owner_operation(&request);
        match request {
            Command::AgentWait { instance } => {
                if self.agent_epochs.len() >= 16 && !self.agent_epochs.contains_key(&instance) {
                    self.agent_epochs
                        .retain(|id, _| self.agent_waits.contains_key(id));
                }
                if let Some((_, old)) = self.agent_waits.remove(&instance) {
                    old.send(Response::ok(
                        "Wait replaced",
                        Data::AgentWait { pending: false },
                    ));
                }
                self.agent_waits.insert(instance, (Instant::now(), ticket));
                return Dispatch::Wait;
            }
            command @ (Command::AgentBlocked { .. } | Command::AgentPoll { .. }) => {
                return Dispatch::Agent {
                    command,
                    identity,
                    ticket,
                };
            }
            Command::BypassStatus => {
                let identity = self.unsafe_instance.clone();
                let remaining = identity.as_ref().and_then(|id| {
                    self.bypass
                        .as_ref()
                        .and_then(|g| g.remaining(id, Instant::now()))
                });
                // A verified unsafe instance asks a fresh check for each password command.
                let asks_each_time = identity.is_some();
                ticket.send(Response::ok(
                    "Browser debugging status",
                    Data::Bypass {
                        identity,
                        remaining,
                        asks_each_time,
                    },
                ));
            }
            Command::BypassEnd => {
                let identity = self.unsafe_instance.clone();
                let had_grant = self
                    .bypass
                    .as_ref()
                    .is_some_and(|grant| Some(&grant.identity) == identity.as_ref());
                if had_grant {
                    self.bypass = None;
                }
                ticket.send(Response::ok("Bypass ended", Data::None));
                return Dispatch::EndBypass {
                    identity,
                    had_grant,
                };
            }
            Command::BypassRequest(scope) => {
                let binding = self
                    .next_binding
                    .take()
                    .filter(|b| self.refused.iter().any(|(old, _, _)| old == b));
                let Some(binding) = binding else {
                    ticket.send(Response::error(
                        "bad_request",
                        "Retry the exact refused request from its open extension connection.",
                    ));
                    return Dispatch::Done;
                };
                let request_label = self
                    .refused
                    .iter()
                    .find(|(old, _, _)| old == &binding)
                    .map(|(_, command, _)| match command {
                        Command::PasskeyGet(r) => format!("Passkey sign-in at {}", r.origin),
                        Command::PasskeyCreate(r) => format!("Create passkey at {}", r.origin),
                        Command::FillCode { url, .. } => format!("Fill one-time code at {url}"),
                        _ => "Unsupported request".into(),
                    })
                    .unwrap_or_default();
                if let Some(identity) = self.unsafe_instance.clone() {
                    return Dispatch::Debugging {
                        request: Box::new(OwnerRequest::BrowserDebugging {
                            request_label,
                            identity,
                            scope: Some(scope),
                            binding: Some(binding),
                        }),
                        ticket,
                    };
                } else {
                    ticket.send(Response::error(
                        "unsupported",
                        "This browser has no verified unsafe profile.",
                    ));
                }
            }

            Command::Show => return Dispatch::Show(ticket),
            Command::Status => return Dispatch::Status(ticket),
            command => return Dispatch::Prepare { command, ticket },
        }
        Dispatch::Done
    }
}

#[cfg(feature = "desktop")]
pub(crate) enum Notice {
    None,
    Ok(String),
    Error(String),
}

#[cfg(feature = "desktop")]
impl Notice {
    fn ok(message: impl Into<String>) -> Self {
        Self::Ok(message.into())
    }

    fn error(message: impl Into<String>) -> Self {
        Self::Error(message.into())
    }
}

#[cfg(feature = "desktop")]
impl BrowserService {
    /// Make the code of a passed check. It waits for the ticket.
    pub(crate) fn complete_fill_code(
        &mut self,
        session: &mut OwnerSession,
        item_id: u64,
        field: &str,
        origin: &str,
        proof: OwnerProof,
    ) -> Notice {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return Notice::error(err.message());
            }
        };
        match session.fill_code(item_id, field, &page, proof) {
            Ok(mut code) => {
                self.code = Some(FilledCode {
                    item: item_id,
                    origin: page.origin(),
                    code: SecretText::new(std::mem::take(&mut *code.digits)),
                    remaining: code.left,
                });
                Notice::None
            }
            Err(err) => Notice::error(err.message),
        }
    }

    /// Move the password of a save from the ticket of a passed check to the app, for
    /// [`Self::complete_save`].
    pub(crate) fn hold_browser_secret(&mut self, ticket: &mut BrowserTicket) {
        self.pending = ticket.secret.take();
    }

    /// Add the login of a save after the owner check.
    pub(crate) fn complete_save(
        &mut self,
        session: &mut OwnerSession,
        title: &str,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) -> Notice {
        let (Some(password), Ok(page)) = (self.pending.take(), Page::parse(origin)) else {
            drop(proof);
            return Notice::error("The password from the page is gone. Nothing was saved.");
        };
        match session.save_login(title, username, password, &page, proof) {
            Ok(item) => {
                self.saved = Some(item);
                Notice::ok(format!("The login \"{title}\" is saved."))
            }
            Err(err) => Notice::error(err.message),
        }
    }

    /// Complete the exact update with the secret held by its live browser ticket.
    pub(crate) fn complete_browser_update(
        &mut self,
        session: &mut OwnerSession,
        item: u64,
        revision: u64,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) -> Notice {
        let (Some(password), Ok(page)) = (self.pending.take(), Page::parse(origin)) else {
            drop(proof);
            return Notice::error("The password from the page is gone. Nothing was updated.");
        };
        match session.update_page_login(item, revision, username, password, &page, proof) {
            Ok(item) => {
                self.updated = Some((item, page.origin(), username.to_owned()));
                Notice::ok("The login password is updated in Apassy.")
            }
            Err(err) => {
                let message = err.message.clone();
                self.failure = Some(err);
                Notice::error(message)
            }
        }
    }

    /// Add the login of a create after the owner check. Its values wait for the ticket.
    pub(crate) fn complete_create(
        &mut self,
        session: &mut OwnerSession,
        title: &str,
        username: &str,
        origin: &str,
        (length, symbols): (u32, bool),
        proof: OwnerProof,
    ) -> Notice {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return Notice::error(err.message());
            }
        };
        match session.create_login(title, username, &page, length, symbols, proof) {
            Ok((item, mut values)) => {
                self.filled = Some(Filled {
                    item,
                    origin: page.origin(),
                    username: std::mem::take(&mut values.username),
                    password: SecretText::new(std::mem::take(&mut *values.password)),
                    created: Some(title.to_owned()),
                });
                Notice::None
            }
            Err(err) => Notice::error(err.message),
        }
    }

    /// Take the values of one fill after the owner check. They wait for the ticket.
    pub(crate) fn complete_fill(
        &mut self,
        session: &mut OwnerSession,
        item_id: u64,
        origin: &str,
        proof: OwnerProof,
    ) -> Notice {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return Notice::error(err.message());
            }
        };
        match session.fill_login(item_id, &page, proof) {
            // The status and the history wait for the delivery to the browser.
            Ok(mut values) => {
                self.filled = Some(Filled {
                    item: item_id,
                    origin: page.origin(),
                    username: std::mem::take(&mut values.username),
                    password: SecretText::new(std::mem::take(&mut *values.password)),
                    created: None,
                });
                Notice::None
            }
            Err(err) => Notice::error(err.message),
        }
    }

    /// Answer the browser request of a finished owner check. `before` is the status
    /// sequence before the action.
    pub(crate) fn answer_browser_ticket(
        &mut self,
        session: &mut OwnerSession,
        ticket: BrowserTicket,
        passkey: &mut Option<Result<PasskeyDone, ModelError>>,
        status: Option<&str>,
        failed: bool,
    ) -> Notice {
        self.pending = None;
        if let Some(error) = self.failure.take() {
            ticket.send(Response::error(error.code, error.message));
            return Notice::None;
        }
        if let Some((item, origin, username)) = self.updated.take() {
            if !ticket.send(Response::ok(
                "Updated in Apassy.",
                Data::Updated {
                    item,
                    origin,
                    username,
                },
            )) {
                return Notice::error(
                    "The password is updated in Apassy, but the browser stopped waiting for the answer. Check the login before trying again.",
                );
            }
            return Notice::None;
        }
        if let Some(result) = passkey.take() {
            return Self::answer_browser_passkey(ticket, result);
        }
        if let Some(code) = self.code.take() {
            return Self::answer_browser_code(session, ticket, code);
        }
        let filled = self.filled.take();
        if let Some(item) = self.saved.take() {
            if !ticket.send(Response::ok("Saved.", Data::Saved { item })) {
                return Notice::error(
                    "The login is saved in Apassy, but the browser stopped waiting for the answer.",
                );
            }
            return Notice::None;
        }
        match filled {
            Some(filled) if !failed => {
                let item = filled.item;
                let origin = filled.origin.clone();
                let created = filled.created;
                let delivered = ticket.send(Response::ok(
                    "Login values sent to the browser. The extension checks the form before filling.",
                    Data::Fill {
                        item,
                        origin: filled.origin,
                        username: filled.username,
                        password: filled.password,
                    },
                ));
                if !delivered {
                    return Notice::error(match created {
                        Some(title) => format!(
                            "The login \"{title}\" is in Apassy, but the browser stopped waiting. Fill it from the Apassy button in the browser."
                        ),
                        None => "The browser stopped waiting. Nothing was filled.".to_owned(),
                    });
                }
                let site = origin
                    .split_once("://")
                    .map_or(origin.as_str(), |(_, site)| site)
                    .to_owned();
                match session.record_fill(item, &origin) {
                    Ok(()) => Notice::ok(match created {
                        Some(title) => format!(
                            "The new login \"{title}\" is in Apassy. Its values were sent to your browser for {site}."
                        ),
                        None => format!("Login values were sent to your browser for {site}."),
                    }),
                    Err(err) => Notice::error(format!(
                        "Login values were sent to your browser for {site}, but the history did not save it: {}",
                        err.message
                    )),
                }
            }
            _ => {
                ticket.send(Response::error(
                    "refused",
                    status.unwrap_or("Apassy did not fill the login."),
                ));
                Notice::None
            }
        }
    }

    /// Answer a passkey check. A passkey that the vault made stays in Apassy when the
    /// page did not get it: the status says so.
    fn answer_browser_passkey(
        mut ticket: BrowserTicket,
        result: Result<PasskeyDone, ModelError>,
    ) -> Notice {
        let echo = ticket.echo.take();
        let (done, echo) = match (result, echo) {
            (Ok(done), Some(echo)) => (done, echo),
            (Ok(_), None) => {
                ticket.send(Response::error("refused", "Apassy did not sign."));
                return Notice::None;
            }
            (Err(err), _) => {
                let code = match err.code {
                    "excluded" | "unsupported" => err.code,
                    _ => "refused",
                };
                ticket.send(Response::error(code, err.message));
                return Notice::None;
            }
        };
        match done {
            PasskeyDone::Signed(assertion) => {
                let stored = matches!(assertion.large_blob, Some(LargeBlobResult::Written(true)));
                let delivered = ticket.send(browser_ops::passkey_signed(&echo, &assertion));
                if delivered {
                    Notice::ok("You are signed in with a passkey from Apassy.")
                } else if stored {
                    // The write is in the vault before the answer goes: say so.
                    Notice::error(
                        "The browser stopped waiting. The page got no passkey. The data the page sent is stored with the passkey.",
                    )
                } else {
                    Notice::error("The browser stopped waiting. The page got no passkey.")
                }
            }
            PasskeyDone::Created(created) => {
                let delivered = ticket.send(browser_ops::passkey_created(&echo, &created));
                if delivered {
                    Notice::ok("The new passkey is saved in Apassy.")
                } else {
                    Notice::error(
                        "The new passkey is saved in Apassy, but the page did not get it. Remove it in Apassy, or sign in and add the passkey again.",
                    )
                }
            }
        }
    }

    /// Answer a code check, and record the fill in the history of the login.
    fn answer_browser_code(
        session: &mut OwnerSession,
        ticket: BrowserTicket,
        code: FilledCode,
    ) -> Notice {
        let FilledCode {
            item,
            origin,
            code,
            remaining,
        } = code;
        let delivered = ticket.send(Response::ok(
            "Filled.",
            Data::Code {
                item,
                origin: origin.clone(),
                code,
                remaining,
            },
        ));
        if !delivered {
            return Notice::error("The browser stopped waiting. No code was filled.");
        }
        match session.record_fill(item, &origin) {
            Ok(()) => Notice::ok("The one-time code is filled in your browser."),
            Err(err) => Notice::error(format!(
                "The one-time code is filled in your browser, but the history did not save it: {}",
                err.message
            )),
        }
    }
}

pub(crate) fn answer_agent(
    command: Command,
    identity: Option<crate::browser::trust::InstanceIdentity>,
) -> Response {
    use crate::broker::browser_fill;
    match command {
        Command::AgentBlocked { instance, url } => {
            browser_fill::blocked(&instance, &url);
            Response::ok("Browser cannot receive agent fills", Data::None)
        }
        Command::AgentPoll {
            instance,
            url,
            document,
            focused,
            receipt,
            filled,
            exposed,
        } => browser_fill::poll(
            &instance,
            identity,
            &url,
            document,
            focused,
            receipt.as_deref(),
            filled,
            exposed,
        ),
        _ => unreachable!("only agent polls and vetoes reach this handler"),
    }
}

fn owner_request(op: &BrowserOp) -> OwnerRequest {
    match op {
        BrowserOp::Fill {
            item,
            title,
            username,
            page,
        } => OwnerRequest::FillLogin {
            item_id: *item,
            item_name: title.clone(),
            username: username.clone(),
            origin: page.origin(),
        },
        BrowserOp::Update {
            item,
            title,
            username,
            revision,
            page,
            ..
        } => OwnerRequest::UpdateLogin {
            item_id: *item,
            item_name: title.clone(),
            username: username.clone(),
            revision: *revision,
            origin: page.origin(),
        },
        BrowserOp::Save {
            title,
            username,
            page,
            ..
        } => OwnerRequest::SaveLogin {
            title: title.clone(),
            username: username.clone(),
            origin: page.origin(),
        },
        BrowserOp::Create {
            title,
            username,
            length,
            symbols,
            page,
        } => OwnerRequest::CreateLogin {
            title: title.clone(),
            username: username.clone(),
            length: *length,
            symbols: *symbols,
            origin: page.origin(),
        },
        BrowserOp::Code {
            item,
            title,
            field,
            page,
        } => OwnerRequest::FillCode {
            item_id: *item,
            item_name: title.clone(),
            field: field.clone(),
            origin: page.origin(),
        },
        BrowserOp::Sign {
            origin,
            rid,
            rp_id,
            client_data_hash,
            accounts,
            prf,
            prf_by_credential,
            large_blob,
            ..
        } => {
            // The vault lists the newest credential first. A reused check may sign
            // only after the same account selection as the desktop dialog.
            let one_account = !accounts[0].user_name.is_empty()
                && accounts
                    .iter()
                    .all(|a| a.user_name == accounts[0].user_name);
            OwnerRequest::SignPasskey {
                request: PasskeyRequest {
                    origin: Some(origin.clone()),
                    rid: rid.clone(),
                    rp_id: rp_id.clone(),
                    client_data_hash: *client_data_hash,
                },
                accounts: accounts
                    .iter()
                    .map(|account| PasskeyAccount {
                        item_id: account.item_id,
                        item_name: account.title.clone(),
                        user_name: account.user_name.clone(),
                        user_display_name: account.user_display_name.clone(),
                        credential_id: account.credential_id.clone(),
                        added: account.added,
                    })
                    .collect(),
                chosen: if one_account { 0 } else { NO_ACCOUNT },
                extensions: PasskeyRequestExtensions {
                    prf: prf.clone(),
                    prf_by_credential: prf_by_credential.clone(),
                    large_blob: large_blob.clone(),
                },
            }
        }
        BrowserOp::Make {
            action,
            attach_name,
            ..
        } => {
            let OwnerAction::CreatePasskey {
                origin,
                rid,
                rp_id,
                client_data_hash,
                user_handle,
                user_name,
                user_display_name,
                algorithms,
                excluded,
                target,
            } = action.as_ref()
            else {
                unreachable!("registration action");
            };
            OwnerRequest::CreatePasskey {
                request: PasskeyRequest {
                    origin: origin.clone(),
                    rid: rid.clone(),
                    rp_id: rp_id.clone(),
                    client_data_hash: *client_data_hash,
                },
                user_handle: user_handle.clone(),
                user_name: user_name.clone(),
                user_display_name: user_display_name.clone(),
                algorithms: algorithms.clone(),
                excluded: excluded.clone(),
                target: target.clone(),
                attach_name: attach_name.clone(),
            }
        }
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn into_owner_request(op: BrowserOp, ticket: &mut BrowserTicket) -> OwnerRequest {
    let request = owner_request(&op);
    match op {
        BrowserOp::Update { password, .. } | BrowserOp::Save { password, .. } => {
            ticket.secret = Some(password);
        }
        BrowserOp::Sign { echo, .. } | BrowserOp::Make { echo, .. } => {
            ticket.echo = Some(echo);
        }
        _ => {}
    }
    request
}

struct BrowserIntake {
    result: Prepared,
    worker: OwnerWorker,
    ticket: BrowserTicket,
    epoch: [u8; 32],
    window_generation: u64,
}

struct AgentRequest {
    command: Command,
    identity: Option<crate::browser::trust::InstanceIdentity>,
    ticket: BrowserTicket,
}

struct AgentAnswer {
    response: Response,
    ticket: BrowserTicket,
    epoch: Option<[u8; 32]>,
}

struct CompletingBrowser {
    gone: PeerGone,
    task: Task<BrowserCompletion>,
}

struct BrowserCompletion {
    epoch: [u8; 32],
    updated: Option<u64>,
    items: bool,
    history: bool,
}

enum CheckedOp {
    Browser(Box<BrowserOp>, Box<OwnerWorker>),
    Debugging,
}

struct BrowserCheck {
    op: CheckedOp,
    action: OwnerAction,
    card: Card,
    choices: Vec<CardChoice>,
    ticket: BrowserTicket,
    epoch: [u8; 32],
    window_generation: u64,
    state: CheckState,
}

enum CheckState {
    Reuse(Task<Option<OwnerProof>>),
    Card(Box<CardTicket>),
    ValidateDebugging(Task<Option<OwnerProof>>),
}

fn busy(ticket: BrowserTicket) {
    ticket.send(Response::error(
        "busy",
        "Another owner check is open in Apassy. Finish it, then try again.",
    ));
}

fn post(host: &Host, card: &Card, choices: Vec<CardChoice>) -> CheckState {
    let desk = host.cards();
    let ticket = if choices.is_empty() {
        desk.post(card.clone())
    } else {
        desk.post_choice(card.clone(), choices)
    };
    (host.waker)(Topic::Cards);
    CheckState::Card(Box::new(ticket))
}

fn card_choices(op: &CheckedOp, request: &OwnerRequest) -> Vec<CardChoice> {
    use super::service_request::page_text;
    let (CheckedOp::Browser(op, _), OwnerRequest::SignPasskey { accounts, .. }) = (op, request)
    else {
        return Vec::new();
    };
    if accounts.len() < 2 {
        return Vec::new();
    }
    accounts
        .iter()
        .enumerate()
        .filter_map(|(index, account)| {
            let label = page_text(&account.item_name);
            let name = page_text(&account.user_name);
            let display = page_text(&account.user_display_name);
            let mut detail = match (name.is_empty(), display.is_empty() || display == name) {
                (true, true) => String::new(),
                (false, true) => name,
                (true, false) => display,
                (false, false) => format!("{name} ({display})"),
            };
            if let Some(added) = account.added {
                if !detail.is_empty() {
                    detail.push_str(" · ");
                }
                detail.push_str(&format!("Added {}", crate::vault::format_utc(added)));
            }
            let action = op.action(index)?;
            Some(CardChoice {
                label,
                detail,
                action,
            })
        })
        .collect()
}

fn card_facts(request: &OwnerRequest) -> Vec<String> {
    let origin = match request {
        OwnerRequest::FillLogin {
            item_name,
            username,
            ..
        } => {
            return vec![format!(
                "Fill the login \"{item_name}\" ({username}). The page gets the username and password once."
            )];
        }
        OwnerRequest::UpdateLogin { origin, .. }
        | OwnerRequest::SaveLogin { origin, .. }
        | OwnerRequest::CreateLogin { origin, .. }
        | OwnerRequest::FillCode { origin, .. } => Some(origin.as_str()),
        OwnerRequest::SignPasskey { request, .. } | OwnerRequest::CreatePasskey { request, .. } => {
            request.origin.as_deref()
        }
        _ => None,
    };
    let Some(mut reason) = request.service_reason() else {
        return Vec::new();
    };
    // The panel shows the verified origin as its own row.
    if let Some(origin) = origin {
        let prefix = format!("For {origin}: ");
        if reason.starts_with(&prefix) {
            reason.replace_range(..prefix.len(), "");
            if let Some(first) = reason.get_mut(..1) {
                first.make_ascii_uppercase();
            }
        }
    }
    vec![reason]
}

fn start_check(
    host: &mut Host,
    op: CheckedOp,
    mut request: OwnerRequest,
    ticket: BrowserTicket,
    epoch: [u8; 32],
    window_generation: u64,
) {
    if !ticket.is_live() || host.session.epoch() != Some(epoch) {
        return;
    }
    if host.browser.check.is_some() || host.cards().is_busy() {
        busy(ticket);
        return;
    }
    let ready_for_reuse = request.is_ready();
    let mut choices = card_choices(&op, &request);
    if let OwnerRequest::SignPasskey { chosen, .. } = &mut request {
        if !choices.is_empty() {
            // The chooser describes all eligible accounts before the owner selects one.
            *chosen = NO_ACCOUNT;
        } else if !ready_for_reuse {
            // A single imported credential can lack a user name. Allow selects it.
            *chosen = 0;
        }
    }
    let Some(action) = choices
        .first()
        .map(|choice| choice.action.clone())
        .or_else(|| request.service_action())
    else {
        return;
    };
    let mut facts = card_facts(&request);
    if let Some(note) = ticket.remote_control_note() {
        facts.push(note.to_owned());
    }
    // A bypass can use the owner window only after an explicit Allow in the panel.
    // It never uses the popup click as a BrowserGesture.
    let debugging = matches!(op, CheckedOp::Debugging);
    let reuse_gesture = !debugging && ticket.allows_window() && !action.needs_fresh_local_check();
    let card = Card {
        source: "browser",
        title: action.touch_id_title().to_owned(),
        facts,
        action: action.clone(),
        fresh: !debugging && (!reuse_gesture || choices.is_empty()),
        deadline: ticket.deadline,
        peer_gone: ticket.gone.clone(),
    };
    let state = if reuse_gesture && ready_for_reuse {
        let gate = host.owner_gate();
        let action = action.clone();
        CheckState::Reuse(Task::spawn_waking(&host.waker, Topic::Cards, move || {
            gate.reuse_local(action, LocalWindowSource::BrowserGesture)
        }))
    } else {
        post(host, &card, std::mem::take(&mut choices))
    };
    host.browser.check = Some(BrowserCheck {
        op,
        action,
        card,
        choices,
        ticket,
        epoch,
        window_generation,
        state,
    });
}

fn poll_check(host: &mut Host) {
    let Some(mut pending) = host.browser.check.take() else {
        return;
    };
    let window_current = host.session.owner_window.generation() == pending.window_generation;
    if host.session.epoch() != Some(pending.epoch)
        || !pending.ticket.is_live()
        || (!window_current
            && (pending.ticket.bypassed || matches!(pending.op, CheckedOp::Debugging)))
    {
        drop(pending.ticket);
        (host.waker)(Topic::Cards);
        return;
    }
    let debugging_validated = matches!(pending.state, CheckState::ValidateDebugging(_));
    let result = match &mut pending.state {
        CheckState::Reuse(task) => match task.poll() {
            TaskPoll::Waiting => None,
            TaskPoll::Done(_) if host.cards().is_busy() => Some(CardEnd::Busy),
            TaskPoll::Done(Some(proof)) if window_current => Some(CardEnd::Passed(proof)),
            TaskPoll::Done(_) | TaskPoll::Lost => {
                let choices = std::mem::take(&mut pending.choices);
                pending.state = post(host, &pending.card, choices);
                None
            }
        },
        CheckState::Card(card) => {
            let end = card.try_take();
            if matches!(end, Some(CardEnd::Passed(_)))
                && let CheckedOp::Browser(op, _) = &pending.op
                && op.choices() > 1
            {
                let Some(action) = card.chosen().and_then(|index| op.action(index)) else {
                    return;
                };
                pending.action = action;
            }
            end
        }
        CheckState::ValidateDebugging(task) => match task.poll() {
            TaskPoll::Waiting => None,
            TaskPoll::Done(Some(proof)) => Some(CardEnd::Passed(proof)),
            TaskPoll::Done(None) | TaskPoll::Lost => Some(CardEnd::Denied),
        },
    };
    let Some(result) = result else {
        host.browser.check = Some(pending);
        return;
    };
    let result = match result {
        CardEnd::Passed(proof)
            if matches!(pending.op, CheckedOp::Debugging) && !debugging_validated =>
        {
            let action = pending.action.clone();
            let epoch = pending.epoch;
            pending.state = CheckState::ValidateDebugging(Task::spawn_waking(
                &host.waker,
                Topic::Cards,
                move || proof.check(&action, &epoch).is_ok().then_some(proof),
            ));
            host.browser.check = Some(pending);
            return;
        }
        result => result,
    };
    (host.waker)(Topic::Cards);
    let BrowserCheck {
        op,
        action,
        mut ticket,
        epoch,
        window_generation,
        ..
    } = pending;
    match result {
        CardEnd::Busy => busy(ticket),
        CardEnd::Passed(proof) if proof.action() == &action && ticket.is_live() => {
            match op {
                CheckedOp::Browser(op, worker) => {
                    ticket.delivery_fence = Some(proof.delivery_fence(host.session.shared_vault()));
                    let gone = ticket.gone.get_or_insert_with(PeerGone::default).clone();
                    let task = Task::spawn_waking(&host.waker, Topic::Cards, move || {
                        complete_native(*op, *worker, action, proof, ticket, epoch)
                    });
                    host.browser
                        .completion
                        .push(CompletingBrowser { gone, task });
                }
                CheckedOp::Debugging => {
                    let OwnerAction::BrowserDebugging {
                        identity,
                        scope: Some(scope),
                        binding,
                    } = action
                    else {
                        return;
                    };
                    if !host.browser.refused.iter().any(|(old, _, at)| {
                        Some(old) == binding.as_ref() && at.elapsed() < Duration::from_secs(300)
                    }) {
                        return;
                    }
                    let mut grant = crate::browser::bypass::OwnerPasskeyCodeBypass::approved(
                        identity,
                        scope,
                        Instant::now(),
                    );
                    grant.binding = binding;
                    // Do not install a grant whose requester has already left.
                    if ticket.send(Response::ok(
                        "Browser debugging permission is active.",
                        Data::None,
                    )) {
                        host.browser.bypass = Some(grant);
                        host.browser.bypass_epoch = Some(epoch);
                        host.browser.bypass_generation = window_generation;
                    }
                }
            }
        }
        _ => drop(ticket),
    }
}

fn complete_native(
    mut op: BrowserOp,
    mut worker: OwnerWorker,
    action: OwnerAction,
    proof: OwnerProof,
    mut ticket: BrowserTicket,
    epoch: [u8; 32],
) -> BrowserCompletion {
    let mut completion = BrowserCompletion {
        epoch,
        updated: None,
        items: false,
        history: false,
    };
    if !ticket.is_live() {
        return completion;
    }
    let Ok(fence) = worker.with_vault(crate::vault::Vault::delivery_fence) else {
        return completion;
    };
    ticket.vault_delivery = Some(fence);
    let notices = ticket.notices.take();
    let mut ticket = Some(ticket);
    let notice = browser_ops::finish_operation(
        &mut worker,
        &mut op,
        &action,
        proof,
        BrowserClient::App,
        |response| {
            use crate::browser::wire::PasskeyLargeBlobResult;
            // A write can succeed before the browser disconnects.
            match &response.data {
                Data::Updated { item, .. } => {
                    completion.updated = Some(*item);
                    completion.items = true;
                }
                Data::Saved { .. } | Data::PasskeyCreated { .. } => completion.items = true,
                Data::Passkey {
                    large_blob: Some(PasskeyLargeBlobResult::Written { written: true }),
                    ..
                } => {
                    completion.items = true;
                }
                Data::Fill { .. } => {
                    completion.items = matches!(action, OwnerAction::CreateLogin { .. })
                }
                _ => {}
            }
            let fills = matches!(response.data, Data::Fill { .. } | Data::Code { .. });
            let delivered = ticket.take().is_some_and(|ticket| ticket.send(response));
            completion.history = completion.items || (fills && delivered);
            delivered
        },
    );
    if let Some(notices) = notices {
        let (kind, text) = match notice {
            browser_ops::OperationNotice::Info(text) => (NoticeKind::Info, text),
            browser_ops::OperationNotice::Warning(text) => (NoticeKind::Warning, text),
        };
        notices.post("browser", kind, text);
    }
    completion
}

fn take_ready<T: Send + 'static>(tasks: &mut Vec<Task<T>>) -> Vec<T> {
    let mut ready = Vec::new();
    tasks.retain(|task| match task.poll() {
        TaskPoll::Done(value) => {
            ready.push(value);
            false
        }
        TaskPoll::Waiting => true,
        TaskPoll::Lost => false,
    });
    ready
}

fn check_debugging_request(
    host: &Host,
    request: &OwnerRequest,
) -> Result<(), crate::browser::wire::WireError> {
    use crate::browser::{site::Page, webauthn, wire::WireError};
    let OwnerRequest::BrowserDebugging {
        binding: Some(binding),
        ..
    } = request
    else {
        return Err(WireError::new(
            "bad_request",
            "The browser request has no binding.",
        ));
    };
    let command = host
        .browser
        .refused
        .iter()
        .find_map(|(old, command, _)| (old == binding).then_some(command));
    match command {
        Some(Command::PasskeyGet(request)) => webauthn::client_data(
            &request.rid,
            &request.origin,
            &request.rp_id,
            &request.client_data_json,
            webauthn::TYPE_GET,
        )
        .map(|_| ()),
        Some(Command::PasskeyCreate(request)) => webauthn::client_data(
            &request.rid,
            &request.origin,
            &request.rp_id,
            &request.client_data_json,
            webauthn::TYPE_CREATE,
        )
        .map(|_| ()),
        Some(Command::FillCode { url, .. }) => Page::parse(url)
            .map(|_| ())
            .map_err(|error| WireError::new("unsupported_page", error.message())),
        _ => Err(WireError::new(
            "bad_request",
            "The refused browser request expired.",
        )),
    }
}

fn dispatch_native(host: &mut Host, dispatch: Dispatch) {
    match dispatch {
        Dispatch::Done | Dispatch::Wait => {}
        Dispatch::Status(ticket) => {
            ticket.send(browser_ops::status(browser_ops::vault_state(&host.session)));
        }
        Dispatch::Show(ticket) => {
            (host.waker)(Topic::ShowMain);
            ticket.answer_show();
        }
        Dispatch::EndBypass {
            identity,
            had_grant,
        } => {
            let ends_debugging_card = host.browser.check.as_ref().is_some_and(|check| {
                matches!(&check.action, OwnerAction::BrowserDebugging { identity: requested, .. }
                    if Some(requested) == identity.as_ref())
            });
            if had_grant || ends_debugging_card {
                host.browser.check = None;
                host.browser.intake.clear();
                (host.waker)(Topic::Cards);
            }
        }
        Dispatch::Prepare {
            command,
            mut ticket,
        } => {
            if host.browser.intake.len() >= BrowserWire::MAX_CONNECTIONS {
                busy(ticket);
                return;
            }
            let Some(epoch) = host.session.epoch() else {
                // In a locked or absent vault prepare returns before it reads any items.
                if let Prepared::Reply(response) = browser_ops::prepare(
                    &host.session,
                    browser_ops::vault_state(&host.session),
                    command,
                    BrowserClient::App,
                ) {
                    ticket.send(*response);
                }
                return;
            };
            let Ok(worker) = host.session.worker() else {
                return;
            };
            ticket.notices = Some(host.notices().at_epoch());
            let window_generation = host.session.owner_window.generation();
            host.browser.intake.push(Task::spawn_waking(
                &host.waker,
                Topic::Questions,
                move || {
                    let result = browser_ops::prepare(
                        &worker,
                        VaultState::Unlocked,
                        command,
                        BrowserClient::App,
                    );
                    BrowserIntake {
                        result,
                        worker,
                        ticket,
                        epoch,
                        window_generation,
                    }
                },
            ));
        }
        Dispatch::Agent {
            command,
            identity,
            ticket,
        } => {
            if host.browser.agent_queue.len() >= BrowserWire::MAX_CONNECTIONS {
                busy(ticket);
                return;
            }
            host.browser.agent_queue.push_back(AgentRequest {
                command,
                identity,
                ticket,
            });
        }
        Dispatch::Debugging { request, ticket } => {
            if let Err(error) = check_debugging_request(host, &request) {
                ticket.send(error.into());
                return;
            }
            if let Some(epoch) = host.session.epoch() {
                start_check(
                    host,
                    CheckedOp::Debugging,
                    *request,
                    ticket,
                    epoch,
                    host.session.owner_window.generation(),
                );
            }
        }
    }
}

// Keep the socket order of agent polls. An older focused poll must never run
// after a newer poll from the same instance and restore its previous target.
fn poll_agent(host: &mut Host) {
    if let Some(task) = &host.browser.agent_task {
        match task.poll() {
            TaskPoll::Waiting => return,
            TaskPoll::Done(AgentAnswer {
                response,
                ticket,
                epoch,
            }) => {
                if !matches!(response.data, Data::AgentFill { .. })
                    || (epoch.is_some() && host.session.epoch() == epoch)
                {
                    ticket.send(response);
                }
            }
            TaskPoll::Lost => {}
        }
        host.browser.agent_task = None;
    }
    while let Some(AgentRequest {
        command,
        identity,
        ticket,
    }) = host.browser.agent_queue.pop_front()
    {
        if !ticket.is_live() {
            continue;
        }
        let epoch = host.session.epoch();
        host.browser.agent_task = Some(Task::spawn_waking(
            &host.waker,
            Topic::Questions,
            move || {
                let response = answer_agent(command, identity);
                AgentAnswer {
                    response,
                    ticket,
                    epoch,
                }
            },
        ));
        return;
    }
}

pub(super) fn service_tick(host: &mut Host) {
    let Some(inbox) = host.browser.inbox.as_ref().and_then(ServiceInbox::for_host) else {
        return;
    };
    #[allow(unused_mut)]
    let mut envelopes: Vec<_> = inbox
        .try_iter()
        .take(BrowserWire::MAX_CONNECTIONS)
        .collect();
    #[cfg(debug_assertions)]
    if let Some(fixture) = &host.browser.fixture {
        envelopes.extend(
            fixture
                .try_iter()
                .take(BrowserWire::MAX_CONNECTIONS - envelopes.len()),
        );
    }
    if envelopes.len() == BrowserWire::MAX_CONNECTIONS {
        (host.waker)(Topic::Questions);
    }
    for envelope in envelopes {
        let dispatch = host.browser.receive(envelope);
        dispatch_native(host, dispatch);
    }

    poll_check(host);
    for BrowserIntake {
        result,
        worker,
        ticket,
        epoch,
        window_generation,
    } in take_ready(&mut host.browser.intake)
    {
        if host.session.epoch() != Some(epoch)
            || !ticket.is_live()
            || (ticket.bypassed && window_generation != host.session.owner_window.generation())
        {
            continue;
        }
        match result {
            Prepared::Reply(response) => {
                ticket.send(*response);
            }
            Prepared::Confirm(op) => {
                let request = owner_request(&op);
                start_check(
                    host,
                    CheckedOp::Browser(op, Box::new(worker)),
                    request,
                    ticket,
                    epoch,
                    window_generation,
                );
            }
        }
    }
    poll_agent(host);
    let mut completions = Vec::new();
    host.browser
        .completion
        .retain(|running| match running.task.poll() {
            TaskPoll::Waiting => true,
            TaskPoll::Done(completion) => {
                completions.push(completion);
                false
            }
            TaskPoll::Lost => false,
        });
    for completion in completions {
        if host.session.epoch() != Some(completion.epoch) {
            continue;
        }
        if let Some(item) = completion.updated {
            host.session.item_changed_by_worker(item);
        }
        if completion.items {
            (host.waker)(Topic::Items);
        }
        if completion.history {
            (host.waker)(Topic::History);
        }
    }
    host.browser
        .poll_agent_waits(crate::broker::browser_fill::pending_epoch());
}

#[cfg(test)]
mod service_tests {
    use super::*;
    use crate::broker::approvals::owner_window::LifecycleProbe;
    use crate::broker::approvals::{CheckMethod, OwnerFrequency};
    use crate::browser::webauthn::encode_bytes;
    use crate::host::cards::{CardAnswer, CardDesk};
    use crate::host::owner_prompt::{OwnerPrompt, OwnerPromptEvent, PromptOutcome};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex, mpsc};

    const WAIT: Duration = Duration::from_secs(8);

    /// Let the workers that sent an answer end. A worker answers before it closes its vault
    /// connection. Under cargo-nextest the process exits when the test returns, and a worker
    /// still inside the vault code then crashes it with SIGSEGV.
    fn workers_end(host: &Host) {
        let deadline = Instant::now() + WAIT;
        while host
            .browser
            .completion
            .iter()
            .any(|running| matches!(running.task.poll(), TaskPoll::Waiting))
        {
            assert!(Instant::now() < deadline, "The browser worker did not end.");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    struct FillFixture {
        host: Host,
        item: u64,
        desk: CardDesk,
        prompt: Arc<OwnerPrompt>,
        events: mpsc::Receiver<Value>,
        dir: tempfile::TempDir,
    }

    impl FillFixture {
        fn new() -> Self {
            use crate::contracts::CredentialKind;
            use crate::vault::{Field, ItemDraft, SecretValue, Vault};

            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("test.db");
            let passphrase = "synthetic browser fill passphrase";
            let mut vault = Vault::create(&path, passphrase).unwrap();
            vault.unlock(passphrase).unwrap();
            let item = vault
                .add(ItemDraft {
                    title: "Test browser login".into(),
                    kind: CredentialKind::Login,
                    notes: String::new(),
                    tags: Vec::new(),
                    fields: vec![
                        Field {
                            name: "username".into(),
                            value: SecretValue::new("test-browser-user".into()),
                            secret: false,
                        },
                        Field {
                            name: "password".into(),
                            value: SecretValue::new("synthetic browser password".into()),
                            secret: true,
                        },
                        Field {
                            name: "website".into(),
                            value: SecretValue::new("https://example.com".into()),
                            secret: false,
                        },
                    ],
                })
                .unwrap()
                .id;
            drop(vault);
            let mut host = Host::idle();
            host.session.open_file(&path).unwrap();
            host.session.unlock(passphrase).unwrap();
            let (_, inbox) = mpsc::channel();
            host.browser.inbox = Some(ServiceInbox::new(inbox, true));
            let (send, events) = mpsc::channel();
            let prompt = Arc::new(OwnerPrompt::new(Some(
                move |event: OwnerPromptEvent<'_>| {
                    let _ = send.send(serde_json::to_value(event).unwrap());
                },
            )));
            let desk = CardDesk::attach_panel(&host, Arc::clone(&prompt));
            desk.set_epoch(host.session.epoch());
            Self {
                dir,
                host,
                item,
                desk,
                prompt,
                events,
            }
        }

        fn fill(&mut self, trusted: bool) -> mpsc::Receiver<Response> {
            let packet = json!({
                "v":1,"cmd":"fill","url":"https://example.com","item":self.item,
                "trusted_gesture":trusted,"owner_window_host":1
            });
            let request = BrowserWire::parse(packet.to_string().as_bytes()).unwrap();
            request
                .peer_checked
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let (reply, result) = mpsc::channel();
            let dispatch = self.host.browser.receive(Envelope { request, reply });
            dispatch_native(&mut self.host, dispatch);
            result
        }

        fn card(&mut self) -> Value {
            let deadline = Instant::now() + WAIT;
            loop {
                service_tick(&mut self.host);
                let snapshot = serde_json::to_value(self.desk.snapshot()).unwrap();
                if let Some(card) = snapshot["questions"].get(0) {
                    return card.clone();
                }
                assert!(Instant::now() < deadline, "Expected a browser fill card.");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn event(&self, kind: &str) -> Value {
            let event = self.events.recv_timeout(WAIT).unwrap();
            assert_eq!(event["type"], kind);
            event
        }

        fn approve(&self, card: &Value) {
            self.desk
                .answer_with_choice(
                    self.host.owner_gate(),
                    card["id"].as_u64().unwrap(),
                    CardAnswer::Allow,
                    None,
                    true,
                )
                .unwrap();
            let check = self.event("check");
            assert_eq!(check["subject"], "card");
            assert_eq!(check["method"], "touch_id");
            assert!(
                self.prompt
                    .finish(check["check_id"].as_str().unwrap(), PromptOutcome::Passed)
            );
        }

        fn answer(&mut self, reply: mpsc::Receiver<Response>) -> Response {
            let deadline = Instant::now() + WAIT;
            loop {
                service_tick(&mut self.host);
                assert!(
                    !self.desk.is_busy(),
                    "A second browser card opened without a new owner check."
                );
                match reply.recv_timeout(Duration::from_millis(5)) {
                    Ok(response) => {
                        workers_end(&self.host);
                        return response;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => assert!(Instant::now() < deadline),
                    Err(err) => panic!("Browser reply stopped: {err}"),
                }
            }
        }
    }

    #[test]
    fn browser_card_opens_the_five_minute_window_for_the_next_fill() {
        let mut fixture = FillFixture::new();
        let window = fixture.host.session.owner_window.clone();
        window.configure(OwnerFrequency::FiveMinutes);
        window.observe(true);
        let epoch = fixture.host.session.epoch().unwrap();
        assert!(!window.covers(epoch));

        let first = fixture.fill(true);
        let card = fixture.card();
        assert_eq!(card["source"], "browser");
        assert_eq!(card["rows"][0]["value"], "https://example.com");
        assert_eq!(card["rows"][0]["kind"], "origin");
        assert_eq!(card["warnings"].as_array().unwrap().len(), 1);
        assert!(!card["facts"][0].as_str().unwrap().contains("example.com"));
        fixture.approve(&card);
        // The real card path applies the deferred seed before making the ticket ready.
        let deadline = Instant::now() + WAIT;
        while fixture.desk.is_busy() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(fixture.answer(first).data, Data::Fill { .. }));
        assert!(window.covers(epoch));

        let second = fixture.fill(true);
        assert!(matches!(fixture.answer(second).data, Data::Fill { .. }));
        assert!(fixture.events.try_recv().is_err());
    }

    #[test]
    fn browser_session_read_during_a_worker_proof_probe() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut fixture = FillFixture::new();
        let window = fixture.host.session.owner_window.clone();
        let (entered, probe_started) = mpsc::sync_channel(1);
        let (read_started, measure) = mpsc::channel();
        let measure = Mutex::new(measure);
        let count = AtomicUsize::new(0);
        window.set_probe(LifecycleProbe(Arc::new(move || {
            // The first probe seeds the window, the second makes the reusable
            // proof, and the third checks it in the vault operation.
            if count.fetch_add(1, Ordering::SeqCst) == 2 {
                let _ = entered.send(());
                if measure.lock().unwrap().recv_timeout(WAIT).is_err() {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            true
        })));
        window.configure(OwnerFrequency::FiveMinutes);
        window.observe(true);
        let epoch = fixture.host.session.epoch().unwrap();
        window.seed(epoch, CheckMethod::TouchId, window.generation());

        let reply = fixture.fill(true);
        let deadline = Instant::now() + WAIT;
        while probe_started.try_recv().is_err() {
            service_tick(&mut fixture.host);
            assert!(
                Instant::now() < deadline,
                "The worker did not check its proof."
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let host = Mutex::new(&fixture.host);
        let started = Instant::now();
        read_started.send(()).unwrap();
        {
            // The session op takes the Host mutex and reads the vault lock state.
            let host = host.lock().unwrap();
            assert!(host.session().location().is_some());
            assert!(!host.session().is_locked());
        }
        let elapsed = started.elapsed();
        eprintln!("Browser session state read during a 25 ms proof probe: {elapsed:?}");
        assert!(elapsed < Duration::from_millis(200));
        assert!(matches!(fixture.answer(reply).data, Data::Fill { .. }));
    }

    #[test]
    fn browser_handoff_uses_the_captured_vault_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = crate::vault::Vault::create(
            &dir.path().join("fence.db"),
            "synthetic handover passphrase",
        )
        .unwrap();
        vault.unlock("synthetic handover passphrase").unwrap();
        let (send, receive) = mpsc::channel();
        let mut ticket = BrowserTicket::new(send, None);
        ticket.vault_delivery = Some(vault.delivery_fence());
        vault.lock().unwrap();
        vault.unlock("synthetic handover passphrase").unwrap();

        assert!(!ticket.send(Response::ok("Expected to be cancelled", Data::None)));
        assert_eq!(receive.recv_timeout(WAIT).unwrap().code, "cancelled");
    }

    #[test]
    fn browser_fill_gets_a_card_during_an_automatic_question_check() {
        use crate::broker::approvals::{ApprovalOutcome, PendingRun, QuestionInfo};
        use crate::host::engine::BrokerState;
        use crate::host::questions::{AnswerRequest, QuestionAnswer, QuestionDesk};

        let mut fixture = FillFixture::new();
        let socket = fixture.dir.path().join("broker").join("broker.sock");
        fixture.host.broker = BrokerState::Running(
            crate::broker::start_with(
                fixture.host.session.shared_vault(),
                &socket,
                crate::broker::BrokerOptions::with_tls(
                    crate::broker::http::TlsClient::platform().unwrap(),
                ),
            )
            .unwrap(),
        );
        let queue = fixture.host.approvals().unwrap();
        let (send, added) = mpsc::channel();
        queue.watch(move || {
            let _ = send.send(());
        });
        let questions = QuestionDesk::new(&fixture.host, Arc::clone(&fixture.prompt));
        let waiting = Arc::clone(&queue);
        let waiter = std::thread::spawn(move || {
            waiting.wait_for(
                PendingRun {
                    id: 0,
                    agent: "Test agent".into(),
                    command: vec!["/usr/bin/true".into()],
                    cwd: String::new(),
                    env_names: Vec::new(),
                    purpose: String::new(),
                    risk: String::new(),
                    user_request: String::new(),
                    request_source: String::new(),
                    agent_request: String::new(),
                    remember: None,
                    question: QuestionInfo::default(),
                },
                WAIT,
                || true,
            )
        });
        added.recv_timeout(WAIT).unwrap();
        let snapshot = questions.questions(&fixture.host);
        let question = &snapshot["questions"][0];
        let id = question["id"].as_u64().unwrap();
        questions
            .answer(
                &fixture.host,
                AnswerRequest {
                    id,
                    view: question["view"].as_str().unwrap(),
                    answer: QuestionAnswer::Once,
                    scope: None,
                    automatic: true,
                    values: Vec::new(),
                    item: None,
                },
            )
            .unwrap();
        let check = fixture.event("check");
        assert_eq!(check["subject"], "question");
        assert_eq!(check["method"], "touch_id");

        let reply = fixture.fill(false);
        let card = fixture.card();
        assert_eq!(card["source"], "browser");
        assert_eq!(card["priority"], true);
        assert!(matches!(reply.try_recv(), Err(mpsc::TryRecvError::Empty)));
        assert_eq!(fixture.event("cancel")["check_id"], check["check_id"]);
        assert!(queue.pending().iter().any(|run| run.id == id));

        queue.invalidate_all();
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
    }

    #[test]
    fn unverified_browser_save_never_reaches_a_card() {
        let (send, receive) = mpsc::channel();
        let (reply, result) = mpsc::channel();
        let mut host = Host::idle();
        host.browser.inbox = Some(ServiceInbox::new(receive, true));
        let request = BrowserWire::parse(
            br#"{"v":1,"cmd":"save","url":"https://example.test","title":"Test","username":"user","password":"synthetic-browser-password"}"#,
        )
        .unwrap();
        send.send(Envelope { request, reply }).unwrap();

        service_tick(&mut host);
        let response = result.try_recv().unwrap();
        assert_eq!(response.code, "unsupported");
        assert!(
            !serde_json::to_string(&response)
                .unwrap()
                .contains("synthetic-browser-password")
        );
        assert!(host.browser.check.is_none());
        assert!(host.browser.intake.is_empty());
        // As in egui, a request refused before it is handled does not count as seen.
        assert!(host.browser.last_seen.is_none());
    }

    #[test]
    fn native_browser_request_marks_the_browser_seen() {
        let (send, receive) = mpsc::channel();
        let (reply, result) = mpsc::channel();
        let mut host = Host::idle();
        host.browser.inbox = Some(ServiceInbox::new(receive, true));
        assert!(host.browser.last_seen.is_none());
        let request = BrowserWire::parse(br#"{"v":1,"cmd":"status"}"#).unwrap();
        request
            .peer_checked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let before = Instant::now();
        send.send(Envelope { request, reply }).unwrap();

        service_tick(&mut host);
        result.recv_timeout(WAIT).unwrap();
        let seen = host.browser.last_seen.expect("browser request recorded");
        assert!(seen >= before);
    }

    fn registration(host: &mut Host) -> mpsc::Receiver<Response> {
        let epoch = host.session.epoch().unwrap();
        let generation = host.session.owner_window.generation();
        let worker = host.session.worker().unwrap();
        let client_data = encode_bytes(
            br#"{"type":"webauthn.create","challenge":"AAAAAAAAAAAAAAAAAAAAAA","origin":"https://example.com","crossOrigin":false}"#,
        );
        let packet = serde_json::json!({
            "v":1,"cmd":"passkey_create","rid":"3b241101-e2bb-4255-8caf-4136c566a962",
            "origin":"https://example.com","rp_id":"example.com","client_data_json":client_data,
            "user_handle":"AQI=","user_name":"test-user","user_display_name":"Test",
            "algorithms":[-7],"excluded":[],"title":"Test"
        });
        let command = Request::parse(packet.to_string().as_bytes()).unwrap();
        let Prepared::Confirm(op) =
            browser_ops::prepare(&worker, VaultState::Unlocked, command, BrowserClient::App)
        else {
            panic!("Expected a registration operation");
        };
        let request = owner_request(&op);
        let (send, receive) = mpsc::channel();
        let mut ticket = BrowserTicket::new(send, None);
        ticket.trusted_gesture = true;
        start_check(
            host,
            CheckedOp::Browser(op, Box::new(worker)),
            request,
            ticket,
            epoch,
            generation,
        );
        receive
    }

    #[test]
    fn browser_passkey_reuses_an_open_window_and_keeps_host_responsive() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        host.session
            .create_file(&dir.path().join("test.db"), "synthetic browser passphrase")
            .unwrap();
        host.session.unlock("synthetic browser passphrase").unwrap();
        let window = host.session.owner_window.clone();
        let (entered, blocked) = mpsc::sync_channel(1);
        let (resume, wait) = mpsc::channel();
        let probe = Arc::new(Mutex::new(
            None::<(mpsc::SyncSender<()>, mpsc::Receiver<()>)>,
        ));
        let pending_probe = probe.clone();
        window.set_probe(LifecycleProbe(Arc::new(move || {
            if let Some((entered, wait)) = pending_probe.lock().unwrap().take() {
                let _ = entered.send(());
                return wait.recv_timeout(WAIT).is_ok();
            }
            true
        })));
        window.configure(OwnerFrequency::OneMinute);
        window.observe(true);
        let epoch = host.session.epoch().unwrap();
        window.seed(epoch, CheckMethod::TouchId, window.generation());
        *probe.lock().unwrap() = Some((entered, wait));

        let host = Mutex::new(host);
        let answer = registration(&mut host.lock().unwrap());
        blocked
            .recv_timeout(WAIT)
            .expect("Browser reuse did not probe the owner window.");
        assert_eq!(host.try_lock().unwrap().session().epoch(), Some(epoch));
        resume.send(()).unwrap();

        let deadline = Instant::now() + WAIT;
        let response = loop {
            let mut host = host.lock().unwrap();
            assert!(!matches!(
                host.browser.check.as_ref().map(|request| &request.state),
                Some(CheckState::Card(_))
            ));
            poll_check(&mut host);
            drop(host);
            match answer.recv_timeout(Duration::from_millis(10)) {
                Ok(response) => break response,
                Err(mpsc::RecvTimeoutError::Timeout) => assert!(Instant::now() < deadline),
                Err(err) => panic!("Browser reply stopped: {err}"),
            }
        };
        assert!(matches!(response.data, Data::PasskeyCreated { .. }));
        workers_end(&host.lock().unwrap());
    }

    #[test]
    fn browser_passkey_uses_a_fresh_card_when_the_window_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::idle();
        host.session
            .create_file(&dir.path().join("test.db"), "synthetic browser passphrase")
            .unwrap();
        host.session.unlock("synthetic browser passphrase").unwrap();
        let _answer = registration(&mut host);
        let deadline = Instant::now() + WAIT;
        loop {
            poll_check(&mut host);
            let pending = host.browser.check.as_ref().expect("Browser request ended.");
            if matches!(pending.state, CheckState::Card(_)) {
                assert!(pending.card.fresh);
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
