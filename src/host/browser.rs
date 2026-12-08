//! The browser socket of the desktop app (ADR 0021).
//!
//! [`super::owner_socket`] hands each request of `browser.sock` to
//! [`DesktopApp::poll_browser`]. `status`, `show`, and `logins` answer at once. `fill`,
//! `save`, and `create` open the same owner check dialog as the views, with a note that
//! the browser asked for it, and answer after the owner confirms or cancels it. Each of
//! them needs its own check. Only the answer of a passed fill or create has a secret
//! value. The password of a save waits in the ticket of the dialog.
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
//! For `passkey_get`, `passkey_create`, and `fill_code`, before any dialog the app checks
//! the client data that the extension built ([`crate::browser::webauthn::client_data`]: type,
//! challenge, origin, relying party), and hashes the exact bytes itself. A request that
//! Apassy cannot serve answers `none_open`, `vault_locked`, `no_match`, or `unsupported`
//! before any dialog, so the browser can use its own passkeys. After the dialog opens,
//! each end answers `cancelled`, `owner_check_failed`, `excluded`, or `refused`. The
//! socket watches the peer while the dialog is open: when the browser hangs up, the
//! dialog closes, and a late check signs and fills nothing. The proof names the origin
//! from the client data, the relying party, the credential, the hash, and the request.

use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(feature = "desktop")]
use std::sync::mpsc::Receiver;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use super::{Host, Topic, Waker, service_inbox::ServiceInbox};
use crate::browser::wire::{self, Command, Data, Request, Response};
use crate::owner::model::ModelError;
use crate::owner::socket::{
    self as owner_socket, LineWire, OwnerSocket, PeerGone, PeerSeen, WireEnvelope,
};
use crate::owner::wire::SecretText;

/// A fill dialog closes this long before the socket stops waiting, so the extension
/// gets `cancelled`, and a late check fills nothing. The deadline starts when the UI
/// thread takes the request, a little after the socket starts to wait.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
const TICKET_MARGIN: Duration = Duration::from_secs(15);

/// The longest agent wait of the extension: then it gets `pending: false` and asks
/// again. The window looks at a wait only at its end, when an agent asks for a fill
/// (the broker wakes it), and when the browser hangs up (the socket thread wakes it).
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
const AGENT_WAIT: Duration = Duration::from_secs(50);

/// The note in the owner check dialog for a password `fill`, `save`, `create` or
/// `update` from a verified unsafe browser instance. The extension shows the same text
/// (the wording of the approved extension mockup).
pub(crate) const REMOTE_CONTROL_NOTE: &str = "Asks each time: this browser allows remote control";

/// The browser wire on the socket.
pub(crate) struct BrowserWire;

/// One request of the browser socket, with the hang-up state of its connection.
pub(crate) struct BrowserRequest {
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) binding: Option<crate::browser::bypass::RequestBinding>,
    pub(crate) identity: std::sync::Mutex<Option<crate::browser::trust::InstanceIdentity>>,
    pub(crate) command: Command,
    pub(crate) trusted_gesture: bool,
    pub(crate) gone: PeerGone,
    /// Set by [`BrowserWire::check_peer`] after the platform check of the peer passed.
    /// A request of [`needs_peer`] without it is refused before any vault access.
    pub(crate) peer_checked: std::sync::atomic::AtomicBool,
}

/// True for every command that reads the vault, can return a secret, or changes a
/// login or the bypass state: all but `status` and `show`. Each needs the checked peer
/// of [`BrowserWire::check_peer`]. `logins` and `suggestions` are included, so a
/// direct client of the socket cannot list the item IDs that a fill takes.
pub(crate) fn needs_peer(command: &Command) -> bool {
    !matches!(command, Command::Status | Command::Show)
}

/// True for a command that needs a checked peer and ends when the peer hangs up: a
/// passkey or a one-time code. The older commands keep their behavior.
fn guarded(command: &Command) -> bool {
    matches!(
        command,
        Command::AgentWait { .. }
            | Command::AgentPoll { .. }
            | Command::PasskeyGet(_)
            | Command::PasskeyCreate(_)
            | Command::FillCode { .. }
    )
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
        (guarded(&request.command)
            || matches!(
                request.command,
                Command::Fill { .. }
                    | Command::Update { .. }
                    | Command::Save { .. }
                    | Command::Create { .. }
            ))
        .then(|| request.gone.clone())
    }
}

/// The browser socket, and the values of a fill on their way to its ticket.
#[derive(Default)]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct BrowserHost {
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

impl BrowserHost {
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
        self.filled = None;
        self.pending = None;
        self.code = None;
    }

    pub(crate) fn start(&mut self, socket: &Path, waker: &Waker, services: bool) {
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
pub(crate) struct PasskeyEcho {
    pub(crate) rid: String,
    pub(crate) client_data_json: String,
}

impl BrowserHost {
    /// Answer the agent waits that end now. The window looks again when the first
    /// other one ends ([`AGENT_WAIT`]); a demand and a hang-up wake it earlier.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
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
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl BrowserTicket {
    pub(crate) fn new(reply: Sender<Response>, gone: Option<PeerGone>) -> Self {
        Self {
            reply: Some(reply),
            trusted_gesture: false,
            delivery_fence: None,
            deadline: Instant::now() + owner_socket::REPLY_TIMEOUT.saturating_sub(TICKET_MARGIN),
            secret: None,
            gone,
            echo: None,
            remote_control: false,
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
        if response.ok
            && (!self.is_live() || self.delivery_fence.as_ref().is_some_and(|f| !f.valid()))
        {
            return false;
        }
        self.reply
            .take()
            .is_some_and(|reply| reply.send(response).is_ok())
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

/// The host service receives its own inbox. Refuse requests until the service has a handler.
pub(super) fn service_tick(host: &mut Host) {
    if let Some(inbox) = host.browser.inbox.as_ref().and_then(ServiceInbox::for_host) {
        for envelope in inbox.try_iter() {
            drop(envelope.request);
            let _ = envelope.reply.send(Response::error(
                "stopped",
                "The browser service is unavailable. Nothing was filled.",
            ));
        }
    }
}

#[cfg(test)]
mod service_tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn unavailable_browser_service_drops_a_queued_password() {
        let (send, receive) = mpsc::channel();
        let (reply, result) = mpsc::channel();
        let mut host = Host::idle();
        host.browser.inbox = Some(ServiceInbox::new(receive, true));
        let request = BrowserWire::parse(
            br#"{"v":1,"cmd":"save","url":"https://example.test","title":"Test","username":"user","password":"synthetic-browser-password"}"#,
        )
        .unwrap();
        send.send(owner_socket::Envelope { request, reply })
            .unwrap();

        service_tick(&mut host);
        let response = result.try_recv().unwrap();
        assert_eq!(response.code, "stopped");
        assert!(
            !serde_json::to_string(&response)
                .unwrap()
                .contains("synthetic-browser-password")
        );
        let inbox = host.browser.inbox.as_ref().unwrap().for_host().unwrap();
        assert!(matches!(inbox.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }
}
