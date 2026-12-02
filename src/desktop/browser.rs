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

use std::path::Path;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui;

use std::os::unix::net::UnixStream;

use super::DesktopApp;
use super::owner_check::{
    NO_ACCOUNT, OwnerRequest, PasskeyAccount, PasskeyRequest, PasskeyRequestExtensions, page_text,
};
use super::owner_cli::bring_to_front;
use super::owner_socket::{
    self, Envelope, LineWire, OwnerSocket, PeerGone, PeerSeen, WireEnvelope,
};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::browser::site::Page;
use crate::browser::webauthn;
use crate::browser::wire::{
    self, Command, Data, LoginRow, PasskeyCreateRequest, PasskeyGetRequest,
    PasskeyLargeBlobRequest, PasskeyLargeBlobResult, PasskeyPrfResults, PasskeyPrfValues, Request,
    Response, VaultState, WireError,
};
use crate::desktop::model::ModelError;
use crate::owner::wire::SecretText;
use crate::vault::{
    LargeBlobOp, LargeBlobResult, PasskeyAssertion, PasskeyCreated, PasskeyPrfInput, PasskeyTarget,
};

/// A fill dialog closes this long before the socket stops waiting, so the extension
/// gets `cancelled`, and a late check fills nothing. The deadline starts when the UI
/// thread takes the request, a little after the socket starts to wait.
const TICKET_MARGIN: Duration = Duration::from_secs(15);

/// While a browser dialog is open, the app looks at least this often whether the
/// browser hung up. The socket thread also wakes the app when it sees the hang-up.
const HANG_UP_REPAINT: Duration = Duration::from_millis(500);

/// The longest agent wait of the extension: then it gets `pending: false` and asks
/// again. The window looks at a wait only at its end, when an agent asks for a fill
/// (the broker wakes it), and when the browser hangs up (the socket thread wakes it).
const AGENT_WAIT: Duration = Duration::from_secs(50);

/// The note in the owner check dialog for a request of the browser.
pub(crate) const BROWSER_ORIGIN_NOTE: &str = "Your browser asked for this (the Apassy extension). If you did not ask for it in your browser just now, click Cancel.";

/// The note in the owner check dialog for a password `fill`, `save`, `create` or
/// `update` from a verified unsafe browser instance. The extension shows the same text
/// (the wording of the approved extension mockup).
pub(crate) const REMOTE_CONTROL_NOTE: &str = "Asks each time: this browser allows remote control";

/// The ES256 algorithm of COSE: the only passkey type that Apassy makes.
const ES256: i64 = -7;

/// The browser wire on the socket.
pub(crate) struct BrowserWire;

/// The WebAuthn extensions of a `passkey_get`, for the owner request. The browser sends
/// raw WebAuthn PRF inputs, so the vault makes the salts (`hashed: false`).
fn browser_extensions(request: &PasskeyGetRequest) -> PasskeyRequestExtensions {
    let input = |values: &PasskeyPrfValues| PasskeyPrfInput {
        first: values.first.clone(),
        second: values.second.clone(),
        hashed: false,
    };
    PasskeyRequestExtensions {
        prf: request
            .prf
            .as_ref()
            .and_then(|prf| prf.eval.as_ref())
            .map(input),
        prf_by_credential: request
            .prf
            .as_ref()
            .map(|prf| {
                prf.eval_by_credential
                    .iter()
                    .map(|(id, values)| (id.clone(), input(values)))
                    .collect()
            })
            .unwrap_or_default(),
        large_blob: request.large_blob.as_ref().map(|blob| match blob {
            PasskeyLargeBlobRequest::Read => LargeBlobOp::Read,
            PasskeyLargeBlobRequest::Write(bytes) => {
                LargeBlobOp::Write(zeroize::Zeroizing::new(bytes.clone()))
            }
        }),
    }
}

/// True when the assertion wrote a large blob into the vault. The write is committed
/// before the answer goes, so a lost answer leaves the blob stored.
pub(crate) fn blob_written(assertion: &PasskeyAssertion) -> bool {
    matches!(assertion.large_blob, Some(LargeBlobResult::Written(true)))
}

/// The PRF outputs and the largeBlob result of an assertion, for the browser. A read
/// without a stored blob has no entry.
fn browser_extension_results(
    assertion: &PasskeyAssertion,
) -> (Option<PasskeyPrfResults>, Option<PasskeyLargeBlobResult>) {
    let prf = assertion.prf.as_ref().map(|output| PasskeyPrfResults {
        first: SecretText::new(webauthn::encode_bytes(&*output.first)),
        second: output
            .second
            .as_ref()
            .map(|second| SecretText::new(webauthn::encode_bytes(&**second))),
    });
    let large_blob = match &assertion.large_blob {
        Some(LargeBlobResult::Read(Some(blob))) => Some(PasskeyLargeBlobResult::Data {
            data: SecretText::new(webauthn::encode_bytes(blob)),
        }),
        Some(LargeBlobResult::Read(None)) | None => None,
        Some(LargeBlobResult::Written(written)) => {
            Some(PasskeyLargeBlobResult::Written { written: *written })
        }
    };
    (prf, large_blob)
}

/// One request of the browser socket, with the hang-up state of its connection.
pub(crate) struct BrowserRequest {
    binding: Option<crate::browser::bypass::RequestBinding>,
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
pub(crate) struct BrowserHost {
    agent_epochs: std::collections::BTreeMap<String, u64>,
    agent_waits: std::collections::BTreeMap<String, (Instant, BrowserTicket)>,
    next_binding: Option<crate::browser::bypass::RequestBinding>,
    refused: Vec<(crate::browser::bypass::RequestBinding, Command, Instant)>,
    pub(crate) unsafe_instance: Option<crate::browser::trust::InstanceIdentity>,
    pub(crate) trusted_instances:
        Option<Result<Vec<crate::browser::trust::InstanceIdentity>, String>>,
    pub(crate) bypass: Option<crate::browser::bypass::OwnerPasskeyCodeBypass>,
    pub(crate) bypass_epoch: Option<[u8; 32]>,
    pub(crate) bypass_generation: u64,
    next_debugging_deadline: Option<Instant>,
    socket: Option<OwnerSocket>,
    inbox: Option<Receiver<WireEnvelope<BrowserWire>>>,
    /// Why the browser socket did not start.
    pub(crate) problem: Option<String>,
    /// The values of the fill that the last owner check passed.
    filled: Option<Filled>,
    /// The password of a save, from its ticket, for the owner check that passed.
    pending: Option<SecretText>,
    /// The login that the last save added.
    saved: Option<u64>,
    /// A completed password-only update; it returns no secret.
    updated: Option<(u64, String, String)>,
    /// Preserve precise model failures across the owner-check handoff.
    failure: Option<ModelError>,
    /// The code of the fill that the last owner check passed.
    code: Option<FilledCode>,
    /// The result of the passkey check that passed, for the browser or for the macOS
    /// passkey sheet ([`super::passkey_socket`]).
    pub(crate) passkey: Option<Result<PasskeyDone, ModelError>>,
    /// When the extension last sent a request. Settings shows it.
    pub(crate) last_seen: Option<Instant>,
    /// macOS: the Chromium manifest of an older Apassy that Settings found and deleted,
    /// checked once per run of the app; `Some(None)` when there was none.
    #[cfg(not(target_os = "linux"))]
    pub(crate) old_chromium: Option<Option<crate::browser::install::OldChromium>>,
}

impl BrowserHost {
    pub(crate) fn update_busy(&self) -> bool {
        self.socket.as_ref().is_some_and(OwnerSocket::update_busy)
            || self.filled.is_some()
            || self.pending.is_some()
            || self.saved.is_some()
            || self.updated.is_some()
            || self.code.is_some()
            || self.passkey.is_some()
    }
    #[cfg(test)]
    pub(crate) fn socket_path(&self) -> Option<&Path> {
        self.socket.as_ref().map(OwnerSocket::socket_path)
    }

    /// Stop the socket. Waiting requests get "stopped".
    pub(crate) fn stop(&mut self) {
        self.bypass = None;
        self.refused.clear();
        self.next_binding = None;
        self.unsafe_instance = None;
        if let Some(mut socket) = self.socket.take() {
            socket.stop();
        }
        self.inbox = None;
        self.filled = None;
        self.pending = None;
        self.saved = None;
        self.updated = None;
        self.failure = None;
        self.code = None;
        self.passkey = None;
    }
}

/// A passkey that the vault signed or made after the owner check, on its way to the
/// ticket.
pub(crate) enum PasskeyDone {
    Signed(PasskeyAssertion),
    Created(PasskeyCreated),
}

/// One code for the browser. The digits are erased on drop.
struct FilledCode {
    item: u64,
    origin: String,
    code: SecretText,
    remaining: u64,
}

/// The values of a passkey request that its answer repeats: the request ID and the
/// client data, as the app checked them.
pub(crate) struct PasskeyEcho {
    rid: String,
    client_data_json: String,
}

impl BrowserHost {
    /// Answer the agent waits that end now. The window looks again when the first
    /// other one ends ([`AGENT_WAIT`]); a demand and a hang-up wake it earlier.
    fn poll_agent_waits(&mut self, epoch: Option<u64>, ctx: &egui::Context) {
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
        if let Some(next) = next {
            ctx.request_repaint_after(next);
        }
    }
}

/// The values of one fill. The password is erased on drop.
struct Filled {
    item: u64,
    origin: String,
    username: String,
    password: SecretText,
    /// The title of a login that `create` added, `None` for a fill.
    created: Option<String>,
}

/// The way back to one fill request. A ticket that drops without an answer tells the
/// extension that nothing was filled: for example when the owner closes the dialog.
pub(crate) struct BrowserTicket {
    reply: Option<Sender<Response>>,
    /// True only for a new extension gesture on a peer-checked connection.
    trusted_gesture: bool,
    pub(crate) delivery_fence: Option<crate::broker::approvals::OwnerDeliveryFence>,
    /// After this time the socket no longer waits for the answer.
    deadline: Instant,
    /// The password of a save. It is erased when the ticket drops.
    secret: Option<SecretText>,
    /// Set when the browser hung up. `None` for a request without a watched connection.
    gone: Option<PeerGone>,
    /// The request ID and the client data of a passkey request.
    echo: Option<PasskeyEcho>,
    /// A password command from a verified unsafe instance: it always asks
    /// ([`REMOTE_CONTROL_NOTE`]).
    remote_control: bool,
}

impl BrowserTicket {
    fn new(reply: Sender<Response>, gone: Option<PeerGone>) -> Self {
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
    fn left(&self) -> Duration {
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

impl DesktopApp {
    /// Start the browser socket. A failure shows in Settings, and the app keeps working.
    pub(crate) fn start_browser(&mut self, socket: &Path, ctx: &egui::Context) {
        let repaint = ctx.clone();
        match owner_socket::start_line::<BrowserWire>(socket, move || repaint.request_repaint()) {
            Ok((handle, inbox)) => {
                self.browser.socket = Some(handle);
                self.browser.inbox = Some(inbox);
                self.browser.problem = None;
                // An agent that asks for a fill ends the waits of the extension at once.
                let wake = ctx.clone();
                crate::broker::browser_fill::set_demand_wake(Some(std::sync::Arc::new(
                    move || wake.request_repaint(),
                )));
            }
            Err(err) => {
                self.browser.problem = Some(wire::socket_problem(socket).map_or_else(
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

    /// Answer the requests that wait. The app calls this each frame, also while the
    /// window is hidden.
    pub(crate) fn poll_browser(&mut self, ctx: &egui::Context) {
        if self.browser.bypass_epoch != self.owner_ui.session.epoch()
            || self.browser.bypass_generation != self.owner_ui.session.owner_window.generation()
        {
            self.browser.bypass = None;
        }
        self.browser
            .poll_agent_waits(crate::broker::browser_fill::pending_epoch(), ctx);
        // A browser that hung up closes its dialog, also while the window is hidden.
        self.expire_browser_check(ctx);
        let Some(inbox) = &self.browser.inbox else {
            return;
        };
        let envelopes: Vec<WireEnvelope<BrowserWire>> = inbox.try_iter().collect();
        for Envelope { request, reply } in envelopes {
            self.browser.next_debugging_deadline = None;
            let BrowserRequest {
                binding,
                command,
                gone,
                trusted_gesture,
                identity,
                peer_checked,
            } = request;
            // Defense in depth: the socket thread ran the peer check, but a request that
            // needs one and did not pass it never reaches the vault.
            if needs_peer(&command) && !peer_checked.into_inner() {
                let _ = reply.send(Response::error(
                    "unsupported",
                    "Apassy cannot verify this browser, so the browser handles this request itself.",
                ));
                continue;
            }
            self.browser.next_binding = binding.clone();
            self.browser
                .refused
                .retain(|(_, _, at)| at.elapsed() < Duration::from_secs(300));
            let identity = identity
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(identity) = identity.as_ref() {
                self.browser.unsafe_instance = Some(identity.clone());
                self.browser.next_debugging_deadline =
                    if crate::browser::bypass::owner_operation(&command) {
                        self.browser.bypass.as_ref().and_then(|g| match g.scope {
                            crate::browser::bypass::Scope::Until(end)
                                if &g.identity == identity =>
                            {
                                Some(end)
                            }
                            _ => None,
                        })
                    } else {
                        None
                    };
                if crate::browser::bypass::owner_operation(&command)
                    && !((self.browser.bypass.as_ref().is_some_and(|g| {
                        matches!(g.scope, crate::browser::bypass::Scope::Until(_))
                    }) || self
                        .browser
                        .refused
                        .iter()
                        .any(|(b, c, _)| Some(b) == binding.as_ref() && c == &command))
                        && crate::browser::bypass::consume(
                            &mut self.browser.bypass,
                            identity,
                            Instant::now(),
                            &command,
                            binding.as_ref(),
                        ))
                {
                    if let Some(binding) = binding
                        && !self.browser.refused.iter().any(|(b, _, _)| b == &binding)
                    {
                        if self.browser.refused.len() >= 4 {
                            self.browser.refused.remove(0);
                        }
                        self.browser
                            .refused
                            .push((binding, command, Instant::now()));
                    }
                    let _ = reply.send(Response::error("unsafe_browser", "This browser is controlled by other programs. Open Apassy's extension popup and choose Allow once… to request permission in Apassy."));
                    continue;
                }
            } else if matches!(
                command,
                Command::BypassStatus | Command::BypassRequest(_) | Command::BypassEnd
            ) {
                self.browser.unsafe_instance = None;
            }
            self.handle_browser_verified(
                Envelope {
                    request: command,
                    reply,
                },
                Some(gone),
                trusted_gesture,
                identity,
                ctx,
            );
        }
    }

    /// Answer one request. Tests call this with an envelope of their own.
    #[cfg(test)]
    pub(crate) fn handle_browser(
        &mut self,
        envelope: Envelope<Command, Response>,
        ctx: &egui::Context,
    ) {
        self.handle_browser_watched(envelope, None, ctx);
    }

    /// Answer one request whose connection sets `gone` when the browser hangs up.
    #[cfg(test)]
    pub(crate) fn handle_browser_watched(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        ctx: &egui::Context,
    ) {
        self.handle_browser_verified(envelope, gone, false, None, ctx);
    }

    pub(super) fn handle_browser_verified(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        trusted_gesture: bool,
        identity: Option<crate::browser::trust::InstanceIdentity>,
        ctx: &egui::Context,
    ) {
        let Envelope { request, reply } = envelope;
        self.browser.last_seen = Some(Instant::now());
        let mut ticket = BrowserTicket::new(reply, gone);
        if let Some(end) = self.browser.next_debugging_deadline.take() {
            ticket.deadline = ticket.deadline.min(end);
        }
        // Another program can drive a verified unsafe instance, and with it the
        // extension's gesture: its password commands always need a fresh owner check
        // of the exact request, never the owner window.
        let unsafe_password =
            identity.is_some() && crate::browser::bypass::password_operation(&request);
        ticket.trusted_gesture = trusted_gesture && !unsafe_password;
        ticket.remote_control = unsafe_password;
        match request {
            Command::AgentWait { instance } => {
                if self.browser.agent_epochs.len() >= 16
                    && !self.browser.agent_epochs.contains_key(&instance)
                {
                    self.browser
                        .agent_epochs
                        .retain(|id, _| self.browser.agent_waits.contains_key(id));
                }
                if let Some((_, old)) = self.browser.agent_waits.remove(&instance) {
                    old.send(Response::ok(
                        "Wait replaced",
                        Data::AgentWait { pending: false },
                    ));
                }
                self.browser
                    .agent_waits
                    .insert(instance, (Instant::now(), ticket));
                // The next frame answers it at once when an agent already asks, and else
                // plans the look at its end.
                ctx.request_repaint();
            }
            Command::AgentBlocked { instance, url } => {
                crate::broker::browser_fill::blocked(&instance, &url);
                ticket.send(Response::ok(
                    "Browser cannot receive agent fills",
                    Data::None,
                ));
            }
            Command::AgentPoll {
                instance,
                url,
                document,
                focused,
                receipt,
                filled,
                exposed,
            } => {
                let answer = crate::broker::browser_fill::poll(
                    &instance,
                    identity,
                    &url,
                    document,
                    focused,
                    receipt.as_deref(),
                    filled,
                    exposed,
                );
                ticket.send(answer);
            }
            Command::BypassStatus => {
                let identity = self.browser.unsafe_instance.clone();
                let remaining = identity.as_ref().and_then(|id| {
                    self.browser
                        .bypass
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
                if self
                    .browser
                    .bypass
                    .as_ref()
                    .is_some_and(|g| Some(&g.identity) == self.browser.unsafe_instance.as_ref())
                {
                    self.browser.bypass = None;
                    if self
                        .owner
                        .check
                        .as_ref()
                        .is_some_and(|d| d.browser.is_some())
                    {
                        self.close_owner_check(Some(ctx));
                    }
                }
                ticket.send(Response::ok("Bypass ended", Data::None));
            }
            Command::BypassRequest(scope) => {
                let binding = self
                    .browser
                    .next_binding
                    .take()
                    .filter(|b| self.browser.refused.iter().any(|(old, _, _)| old == b));
                let Some(binding) = binding else {
                    ticket.send(Response::error(
                        "bad_request",
                        "Retry the exact refused request from its open extension connection.",
                    ));
                    return;
                };
                let request_label = self
                    .browser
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
                if let Some(identity) = self.browser.unsafe_instance.clone() {
                    if self.owner_check_busy(ctx) {
                        ticket.send(Response::error(
                            "busy",
                            "Finish the owner question in Apassy first.",
                        ));
                    } else {
                        self.prepare_owner(
                            OwnerRequest::BrowserDebugging {
                                request_label,
                                identity,
                                scope: Some(scope),
                                binding: Some(binding),
                            },
                            Some(ctx),
                            false,
                        );
                        bring_to_front(ctx);
                        ticket.send(Response::ok(
                            "Answer Allow or Dismiss in Apassy.",
                            Data::None,
                        ));
                    }
                } else {
                    ticket.send(Response::error(
                        "unsupported",
                        "This browser has no verified unsafe profile.",
                    ));
                }
            }
            Command::Status => {
                ticket.send(self.browser_status());
            }
            Command::Show => {
                bring_to_front(ctx);
                ticket.send(Response::ok("Apassy was asked to open.", Data::None));
            }
            Command::Logins { url } => {
                ticket.send(self.browser_logins(&url, None));
            }
            Command::Suggestions { url, username } => {
                ticket.send(self.browser_logins(&url, Some(&username)));
            }
            Command::Update {
                url,
                item,
                username,
                password,
            } => {
                let mut ticket = ticket;
                ticket.secret = Some(password);
                self.browser_update(&url, item, &username, ticket, ctx);
            }
            Command::Fill { url, item } => self.browser_fill(&url, item, ticket, ctx),
            Command::Save {
                url,
                title,
                username,
                password,
            } => {
                let mut ticket = ticket;
                ticket.secret = Some(password);
                self.browser_new_login(&url, &title, &username, None, ticket, ctx);
            }
            Command::Create {
                url,
                title,
                username,
                length,
                symbols,
            } => self.browser_new_login(
                &url,
                &title,
                &username,
                Some((length, symbols)),
                ticket,
                ctx,
            ),
            Command::FillCode { url, item, field } => {
                self.browser_fill_code(&url, item, field.as_deref(), ticket, ctx);
            }
            Command::PasskeyGet(request) => self.browser_passkey_get(&request, ticket, ctx),
            Command::PasskeyCreate(request) => self.browser_passkey_create(&request, ticket, ctx),
        }
    }

    fn browser_vault(&self) -> VaultState {
        let session = &self.owner_ui.session;
        if !session.has_file() {
            VaultState::None
        } else if session.is_locked() {
            VaultState::Locked
        } else {
            VaultState::Unlocked
        }
    }

    fn browser_status(&self) -> Response {
        let vault = self.browser_vault();
        let message = match vault {
            VaultState::None => "No vault is open in Apassy.",
            VaultState::Locked => "Apassy is locked.",
            VaultState::Unlocked => "Apassy is unlocked.",
        };
        Response::ok(
            message,
            Data::Status {
                vault,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
        )
    }

    /// The page of a request, when the vault is unlocked.
    fn browser_page(&self, url: &str) -> Result<Page, WireError> {
        match self.browser_vault() {
            VaultState::None => {
                return Err(WireError::new(
                    "none_open",
                    "No vault is open. Open and unlock a vault in Apassy.",
                ));
            }
            VaultState::Locked => {
                return Err(WireError::new(
                    "vault_locked",
                    "Apassy is locked. Unlock it to fill logins.",
                ));
            }
            VaultState::Unlocked => {}
        }
        Page::parse(url).map_err(|err| WireError::new("unsupported_page", err.message()))
    }

    fn browser_logins(&self, url: &str, username: Option<&str>) -> Response {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => return error.into(),
        };
        let found = match username {
            Some(username) => self.owner_ui.session.suggestions_for_page(&page, username),
            None => self.owner_ui.session.logins_for_page(&page),
        };
        match found {
            Ok(found) => {
                let message = match found.len() {
                    0 => format!("No login is for {}.", page.host()),
                    1 => format!("1 login is for {}.", page.host()),
                    count => format!("{count} logins are for {}.", page.host()),
                };
                Response::ok(
                    message,
                    Data::Logins {
                        origin: page.origin(),
                        host: page.host(),
                        logins: found
                            .into_iter()
                            .map(|login| LoginRow {
                                item: login.id,
                                title: login.title,
                                username: login.username,
                                has_totp: login.has_totp,
                            })
                            .collect(),
                    },
                )
            }
            Err(err) => Response::error(err.code, err.message),
        }
    }

    /// Open the owner check dialog for one fill. One dialog at a time: a second request
    /// gets `busy`, so a program cannot replace a dialog that the owner reads.
    fn browser_fill(&mut self, url: &str, item: u64, ticket: BrowserTicket, ctx: &egui::Context) {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        let login = match self.owner_ui.session.page_login(item, &page) {
            Ok(login) => login,
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        };
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        self.ask_owner_for_browser(
            OwnerRequest::FillLogin {
                item_id: login.id,
                item_name: login.title,
                username: login.username,
                origin: page.origin(),
            },
            ticket,
            ctx,
        );
    }

    /// Explicit password update. Browser target attestation stays in the extension;
    /// this host checks the exact vault item/account/site before and after approval.
    fn browser_update(
        &mut self,
        url: &str,
        item: u64,
        username: &str,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let target = self.browser_page(url).and_then(|page| {
            self.owner_ui
                .session
                .page_login_update_target(item, &page, username)
                .map(|(login, revision)| (page, login, revision))
                .map_err(|err| WireError::new(err.code, err.message))
        });
        let (page, login, revision) = match target {
            Ok(target) => target,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        self.ask_owner_for_browser(
            OwnerRequest::UpdateLogin {
                item_id: item,
                item_name: login.title,
                username: login.username,
                origin: page.origin(),
                revision,
            },
            ticket,
            ctx,
        );
    }

    /// Open the owner check dialog for a new login: a save (`generate` is `None`) or a
    /// create (`generate` names the length and the symbols). A login with the same
    /// username for the page gets `exists` before the dialog.
    fn browser_new_login(
        &mut self,
        url: &str,
        title: &str,
        username: &str,
        generate: Option<(u32, bool)>,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        match self.owner_ui.session.login_with_username(&page, username) {
            Ok(None) => {}
            Ok(Some(existing)) => {
                ticket.send(Response::error(
                    "exists",
                    format!(
                        "\"{}\" is in Apassy for this page with the username {}. Nothing was saved.",
                        existing.title, existing.username
                    ),
                ));
                return;
            }
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        }
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        let request = match generate {
            None => OwnerRequest::SaveLogin {
                title: title.to_owned(),
                username: username.to_owned(),
                origin: page.origin(),
            },
            Some((length, symbols)) => OwnerRequest::CreateLogin {
                title: title.to_owned(),
                username: username.to_owned(),
                origin: page.origin(),
                length,
                symbols,
            },
        };
        self.ask_owner_for_browser(request, ticket, ctx);
    }

    /// The vault state before a passkey request: an open, unlocked vault. Both answers
    /// let the browser use its own passkeys.
    fn browser_unlocked(&self) -> Result<(), WireError> {
        match self.browser_vault() {
            VaultState::None => Err(WireError::new(
                "none_open",
                "No vault is open. Open and unlock a vault in Apassy.",
            )),
            VaultState::Locked => Err(WireError::new(
                "vault_locked",
                "Apassy is locked. Unlock it to use passkeys.",
            )),
            VaultState::Unlocked => Ok(()),
        }
    }

    /// Open the owner check dialog for `request` with `ticket`, when no other check is
    /// open. One dialog at a time: a second request gets `busy`.
    fn ask_owner_for_browser(
        &mut self,
        request: OwnerRequest,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        let eligible = ticket.trusted_gesture && ticket.is_live();
        self.prepare_owner(request, Some(ctx), false);
        if let Some(dialog) = self.owner.check.as_mut() {
            dialog.browser = Some(ticket);
        }
        self.start_local_owner(
            crate::broker::approvals::LocalWindowSource::BrowserGesture,
            eligible,
            ctx,
        );
        if self.owner.check.is_some() && !self.owner.touch_id_ready() {
            bring_to_front(ctx);
        }
    }

    /// Open the owner check dialog for one code of login `item` on the page. The login
    /// must match the page as for a fill, and `field` must hold a one-time password.
    fn browser_fill_code(
        &mut self,
        url: &str,
        item: u64,
        field: Option<&str>,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let page = match self.browser_page(url) {
            Ok(page) => page,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        let code = match self.owner_ui.session.page_code(item, &page, field) {
            Ok(code) => code,
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        };
        self.ask_owner_for_browser(
            OwnerRequest::FillCode {
                item_id: code.id,
                item_name: code.title,
                field: code.field,
                origin: page.origin(),
            },
            ticket,
            ctx,
        );
    }

    /// Open the owner check dialog for one assertion. The client data is checked and
    /// hashed first. No passkey for the relying party answers `no_match` without a dialog.
    fn browser_passkey_get(
        &mut self,
        request: &PasskeyGetRequest,
        mut ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let checked = self.browser_unlocked().and_then(|()| {
            let client = webauthn::client_data(
                &request.rid,
                &request.origin,
                &request.rp_id,
                &request.client_data_json,
                "webauthn.get",
            )?;
            let allowed = webauthn::decode_ids(&request.allowed)?;
            Ok((client, allowed))
        });
        let (client, allowed) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        let found = match self.owner_ui.session.passkeys_for(&client.rp_id, &allowed) {
            Ok(found) => found,
            Err(err) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
        };
        if found.is_empty() {
            ticket.send(Response::error(
                "no_match",
                format!("Apassy has no passkey for {}.", client.rp_id),
            ));
            return;
        }
        let accounts: Vec<PasskeyAccount> = found
            .into_iter()
            .map(|info| PasskeyAccount {
                item_id: info.item_id,
                item_name: info.title,
                user_name: info.user_name,
                user_display_name: info.user_display_name,
                credential_id: info.credential_id,
                added: info.added,
            })
            .collect();
        // The vault lists the newest passkey first. Several passkeys of ONE account:
        // the dialog selects the newest, because the older one may be unknown to the
        // site; the owner sees the selection and can choose another. Passkeys of
        // different accounts: the owner chooses first, and no check starts before.
        let one_account = !accounts[0].user_name.is_empty()
            && accounts
                .iter()
                .all(|account| account.user_name == accounts[0].user_name);
        let chosen = if one_account { 0 } else { NO_ACCOUNT };
        ticket.echo = Some(PasskeyEcho {
            rid: client.rid.clone(),
            client_data_json: webauthn::encode_bytes(&client.client_data_json),
        });
        self.ask_owner_for_browser(
            OwnerRequest::SignPasskey {
                request: PasskeyRequest {
                    origin: Some(client.origin),
                    rid: client.rid,
                    rp_id: client.rp_id,
                    client_data_hash: client.client_data_hash,
                },
                accounts,
                chosen,
                extensions: browser_extensions(request),
            },
            ticket,
            ctx,
        );
    }

    /// Open the owner check dialog for one registration. The client data is checked and
    /// hashed first. A request without ES256 answers `unsupported` without a dialog. An
    /// excluded credential answers `excluded` only after the check.
    fn browser_passkey_create(
        &mut self,
        request: &PasskeyCreateRequest,
        mut ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        let checked = self.browser_unlocked().and_then(|()| {
            let client = webauthn::client_data(
                &request.rid,
                &request.origin,
                &request.rp_id,
                &request.client_data_json,
                "webauthn.create",
            )?;
            let user_handle = webauthn::decode_bytes(&request.user_handle, 1, 64)?;
            let excluded = webauthn::decode_ids(&request.excluded)?;
            Ok((client, user_handle, excluded))
        });
        let (client, user_handle, excluded) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                ticket.send(error.into());
                return;
            }
        };
        if !request.algorithms.is_empty() && !request.algorithms.contains(&ES256) {
            ticket.send(Response::error(
                "unsupported",
                "The site asks for a passkey type that Apassy does not make.",
            ));
            return;
        }
        // The names come from the page. They are cut and cleaned for the dialog and the
        // vault, so they cannot hide the site.
        let user_name = page_text(&request.user_name);
        let user_display_name = page_text(&request.user_display_name);
        if user_name.is_empty() {
            ticket.send(Response::error(
                "bad_request",
                "A new passkey needs the name of the account.",
            ));
            return;
        }
        let title = match page_text(&request.title) {
            title if title.is_empty() => client.rp_id.clone(),
            title => title,
        };
        // A login for this page with this username and no passkey gets the passkey.
        let attach = match Page::parse(&client.origin).map(|page| {
            self.owner_ui
                .session
                .passkey_attach_target(&page, &user_name)
        }) {
            Ok(Ok(found)) => found,
            Ok(Err(err)) => {
                ticket.send(Response::error(err.code, err.message));
                return;
            }
            Err(_) => None,
        };
        let (target, attach_name) = match attach {
            Some((login, revision)) => (
                PasskeyTarget::Attach {
                    item_id: login.id,
                    revision,
                },
                Some(login.title),
            ),
            None => (
                PasskeyTarget::NewItem {
                    title: title.clone(),
                },
                None,
            ),
        };
        ticket.echo = Some(PasskeyEcho {
            rid: client.rid.clone(),
            client_data_json: webauthn::encode_bytes(&client.client_data_json),
        });
        self.ask_owner_for_browser(
            OwnerRequest::CreatePasskey {
                request: PasskeyRequest {
                    origin: Some(client.origin),
                    rid: client.rid,
                    rp_id: client.rp_id,
                    client_data_hash: client.client_data_hash,
                },
                user_handle,
                user_name,
                user_display_name,
                algorithms: request.algorithms.clone(),
                excluded,
                target,
                attach_name,
            },
            ticket,
            ctx,
        );
    }

    /// Sign or make the passkey of a passed check. The result waits for the ticket of
    /// the browser or of the macOS passkey sheet. The ticket was live just before.
    pub(crate) fn complete_passkey(&mut self, action: &OwnerAction, proof: OwnerProof) {
        let session = &mut self.owner_ui.session;
        let result = match action {
            OwnerAction::SignPasskey { .. } => {
                session.sign_passkey(action, proof).map(PasskeyDone::Signed)
            }
            _ => session
                .create_passkey(action, proof)
                .map(PasskeyDone::Created),
        };
        if let Err(err) = &result {
            self.set_err(err.message.clone());
        }
        self.browser.passkey = Some(result);
    }

    /// Make the code of a passed check. It waits for the ticket.
    pub(crate) fn complete_fill_code(
        &mut self,
        item_id: u64,
        field: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return self.set_err(err.message());
            }
        };
        match self
            .owner_ui
            .session
            .fill_code(item_id, field, &page, proof)
        {
            Ok(mut code) => {
                self.browser.code = Some(FilledCode {
                    item: item_id,
                    origin: page.origin(),
                    code: SecretText::new(std::mem::take(&mut *code.digits)),
                    remaining: code.left,
                });
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Move the password of a save from the ticket of a passed check to the app, for
    /// [`Self::complete_save`].
    pub(crate) fn hold_browser_secret(&mut self, ticket: &mut BrowserTicket) {
        self.browser.pending = ticket.secret.take();
    }

    /// Add the login of a save after the owner check.
    pub(crate) fn complete_save(
        &mut self,
        title: &str,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let (Some(password), Ok(page)) = (self.browser.pending.take(), Page::parse(origin)) else {
            drop(proof);
            return self.set_err("The password from the page is gone. Nothing was saved.");
        };
        match self
            .owner_ui
            .session
            .save_login(title, username, password, &page, proof)
        {
            Ok(item) => {
                self.browser.saved = Some(item);
                self.set_ok(format!("The login \"{title}\" is saved."));
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Complete the exact update with the secret held by its live browser ticket.
    pub(crate) fn complete_browser_update(
        &mut self,
        item: u64,
        revision: u64,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let (Some(password), Ok(page)) = (self.browser.pending.take(), Page::parse(origin)) else {
            drop(proof);
            return self.set_err("The password from the page is gone. Nothing was updated.");
        };
        match self
            .owner_ui
            .session
            .update_page_login(item, revision, username, password, &page, proof)
        {
            Ok(item) => {
                self.browser.updated = Some((item, page.origin(), username.to_owned()));
                self.set_ok("The login password is updated in Apassy.");
            }
            Err(err) => {
                self.set_err(err.message.clone());
                self.browser.failure = Some(err);
            }
        }
    }

    /// Add the login of a create after the owner check. Its values wait for the ticket.
    pub(crate) fn complete_create(
        &mut self,
        title: &str,
        username: &str,
        origin: &str,
        length: u32,
        symbols: bool,
        proof: OwnerProof,
    ) {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return self.set_err(err.message());
            }
        };
        match self
            .owner_ui
            .session
            .create_login(title, username, &page, length, symbols, proof)
        {
            Ok((item, mut values)) => {
                self.browser.filled = Some(Filled {
                    item,
                    origin: page.origin(),
                    username: std::mem::take(&mut values.username),
                    password: SecretText::new(std::mem::take(&mut *values.password)),
                    created: Some(title.to_owned()),
                });
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Take the values of one fill after the owner check. They wait for the ticket.
    pub(crate) fn complete_fill(&mut self, item_id: u64, origin: &str, proof: OwnerProof) {
        let page = match Page::parse(origin) {
            Ok(page) => page,
            Err(err) => {
                drop(proof);
                return self.set_err(err.message());
            }
        };
        match self.owner_ui.session.fill_login(item_id, &page, proof) {
            // The status and the history wait for the delivery to the browser.
            Ok(mut values) => {
                self.browser.filled = Some(Filled {
                    item: item_id,
                    origin: page.origin(),
                    username: std::mem::take(&mut values.username),
                    password: SecretText::new(std::mem::take(&mut *values.password)),
                    created: None,
                });
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// Close a fill dialog when the socket no longer waits for it. A late owner check
    /// then fills nothing. The app calls this each frame.
    pub(crate) fn expire_browser_check(&mut self, ctx: &egui::Context) {
        let Some((left, hung_up)) = self
            .owner
            .check
            .as_ref()
            .and_then(|dialog| dialog.browser.as_ref())
            .map(|ticket| (ticket.left(), ticket.hung_up()))
        else {
            return;
        };
        if hung_up {
            self.close_owner_check(Some(ctx));
            self.set_note(
                "The browser cancelled the request. Nothing was signed, filled, or saved.",
            );
        } else if left.is_zero() {
            self.close_owner_check(Some(ctx));
            self.set_err("The browser stopped waiting for the owner check. Nothing was filled.");
        } else {
            ctx.request_repaint_after(left.min(HANG_UP_REPAINT));
        }
    }

    /// Move the deadline of an open fill dialog to now, as if the time passed.
    #[cfg(test)]
    pub(crate) fn age_browser_check(&mut self) {
        if let Some(ticket) = self
            .owner
            .check
            .as_mut()
            .and_then(|dialog| dialog.browser.as_mut())
        {
            ticket.deadline = Instant::now();
        }
    }

    /// True when no fill values wait for a ticket.
    #[cfg(test)]
    pub(crate) fn browser_filled_is_empty(&self) -> bool {
        self.browser.filled.is_none()
    }

    /// True when no password of a save waits.
    #[cfg(test)]
    pub(crate) fn browser_pending_is_empty(&self) -> bool {
        self.browser.pending.is_none() && self.browser.saved.is_none()
    }

    /// A new inbox of the browser socket. Tests send requests into it as if the socket
    /// thread had read them, with or without its peer check.
    #[cfg(test)]
    pub(crate) fn browser_test_inbox(&mut self) -> Sender<WireEnvelope<BrowserWire>> {
        let (inbox, requests) = std::sync::mpsc::channel();
        self.browser.inbox = Some(requests);
        inbox
    }

    /// Answer the browser request of a finished owner check. `before` is the status
    /// sequence before the action.
    pub(crate) fn answer_browser_ticket(&mut self, ticket: BrowserTicket, before: u64) {
        self.browser.pending = None;
        if let Some(error) = self.browser.failure.take() {
            ticket.send(Response::error(error.code, error.message));
            return;
        }
        if let Some((item, origin, username)) = self.browser.updated.take() {
            if !ticket.send(Response::ok(
                "Updated in Apassy.",
                Data::Updated {
                    item,
                    origin,
                    username,
                },
            )) {
                self.set_err("The password is updated in Apassy, but the browser stopped waiting for the answer. Check the login before trying again.");
            }
            return;
        }
        if let Some(result) = self.browser.passkey.take() {
            return self.answer_browser_passkey(ticket, result);
        }
        if let Some(code) = self.browser.code.take() {
            return self.answer_browser_code(ticket, code);
        }
        let filled = self.browser.filled.take();
        let failed = self.status_seq != before && self.status_kind == super::StatusKind::Error;
        if let Some(item) = self.browser.saved.take() {
            if !ticket.send(Response::ok("Saved.", Data::Saved { item })) {
                self.set_err(
                    "The login is saved in Apassy, but the browser stopped waiting for the answer.",
                );
            }
            return;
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
                    self.set_err(match created {
                        Some(title) => format!(
                            "The login \"{title}\" is in Apassy, but the browser stopped waiting. Fill it from the Apassy button in the browser."
                        ),
                        None => "The browser stopped waiting. Nothing was filled.".to_owned(),
                    });
                    return;
                }
                let site = origin
                    .split_once("://")
                    .map_or(origin.as_str(), |(_, site)| site)
                    .to_owned();
                match self.owner_ui.session.record_fill(item, &origin) {
                    Ok(()) => self.set_ok(match created {
                        Some(title) => format!(
                            "The new login \"{title}\" is in Apassy. Its values were sent to your browser for {site}."
                        ),
                        None => format!("Login values were sent to your browser for {site}."),
                    }),
                    Err(err) => self.set_err(format!(
                        "Login values were sent to your browser for {site}, but the history did not save it: {}",
                        err.message
                    )),
                }
            }
            _ => {
                ticket.send(Response::error(
                    "refused",
                    if self.status_seq == before {
                        "Apassy did not fill the login.".to_owned()
                    } else {
                        self.status_text.clone()
                    },
                ));
            }
        }
    }

    /// Answer a passkey check. A passkey that the vault made stays in Apassy when the
    /// page did not get it: the status says so.
    fn answer_browser_passkey(
        &mut self,
        mut ticket: BrowserTicket,
        result: Result<PasskeyDone, ModelError>,
    ) {
        let echo = ticket.echo.take();
        let (done, echo) = match (result, echo) {
            (Ok(done), Some(echo)) => (done, echo),
            (Ok(_), None) => {
                ticket.send(Response::error("refused", "Apassy did not sign."));
                return;
            }
            (Err(err), _) => {
                let code = match err.code {
                    "excluded" | "unsupported" => err.code,
                    _ => "refused",
                };
                ticket.send(Response::error(code, err.message));
                return;
            }
        };
        match done {
            PasskeyDone::Signed(assertion) => {
                let stored = blob_written(&assertion);
                let (prf, large_blob) = browser_extension_results(&assertion);
                let delivered = ticket.send(Response::ok(
                    "Signed.",
                    Data::Passkey {
                        rid: echo.rid,
                        credential_id: webauthn::encode_bytes(&assertion.credential_id),
                        user_handle: webauthn::encode_bytes(&assertion.user_handle),
                        authenticator_data: webauthn::encode_bytes(&assertion.authenticator_data),
                        signature: webauthn::encode_bytes(&assertion.signature),
                        client_data_json: echo.client_data_json,
                        algorithm: assertion.algorithm,
                        prf,
                        large_blob,
                    },
                ));
                if delivered {
                    self.set_ok("You are signed in with a passkey from Apassy.");
                } else if stored {
                    // The write is in the vault before the answer goes: say so.
                    self.set_err(
                        "The browser stopped waiting. The page got no passkey. The data the page sent is stored with the passkey.",
                    );
                } else {
                    self.set_err("The browser stopped waiting. The page got no passkey.");
                }
            }
            PasskeyDone::Created(created) => {
                let item = created.item_id;
                let delivered = ticket.send(Response::ok(
                    "Created.",
                    Data::PasskeyCreated {
                        rid: echo.rid,
                        item,
                        credential_id: webauthn::encode_bytes(&created.credential_id),
                        attestation_object: webauthn::encode_bytes(&created.attestation_object),
                        authenticator_data: webauthn::encode_bytes(&created.authenticator_data),
                        public_key_spki: webauthn::encode_bytes(&created.public_key_spki),
                        algorithm: created.algorithm,
                        client_data_json: echo.client_data_json,
                    },
                ));
                if delivered {
                    self.set_ok("The new passkey is saved in Apassy.");
                } else {
                    self.set_err(
                        "The new passkey is saved in Apassy, but the page did not get it. Remove it in Apassy, or sign in and add the passkey again.",
                    );
                }
            }
        }
    }

    /// Answer a code check, and record the fill in the history of the login.
    fn answer_browser_code(&mut self, ticket: BrowserTicket, code: FilledCode) {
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
            self.set_err("The browser stopped waiting. No code was filled.");
            return;
        }
        match self.owner_ui.session.record_fill(item, &origin) {
            Ok(()) => self.set_ok("The one-time code is filled in your browser."),
            Err(err) => self.set_err(format!(
                "The one-time code is filled in your browser, but the history did not save it: {}",
                err.message
            )),
        }
    }

    /// True when no code and no passkey result wait for a ticket.
    #[cfg(test)]
    pub(crate) fn browser_results_are_empty(&self) -> bool {
        self.browser.code.is_none() && self.browser.passkey.is_none()
    }
}

#[cfg(test)]
mod owner_window_delivery_tests {
    use super::*;

    /// The delay of the next frame that one frame of `poll` asks for, after two empty
    /// frames that settle egui. `Duration::MAX`: no frame.
    fn asked_repaint(ctx: &egui::Context, mut poll: impl FnMut(&egui::Context)) -> Duration {
        for _ in 0..2 {
            ctx.run_ui(egui::RawInput::default(), |_| {})
                .drop_without_applying_deltas();
        }
        let output = ctx.run_ui(egui::RawInput::default(), |ui| poll(ui.ctx()));
        let delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        output.drop_without_applying_deltas();
        delay
    }

    /// The extension keeps a wait open almost all the time. The window answers it when it
    /// ends, when an agent asks (the broker wakes it), or when the browser hangs up (the
    /// socket thread wakes it), and asks for no frame in between: it did ten a second.
    #[test]
    fn an_agent_wait_wakes_the_window_only_at_its_end() {
        let mut host = BrowserHost::default();
        let ctx = egui::Context::default();
        assert_eq!(
            asked_repaint(&ctx, |ctx| host.poll_agent_waits(None, ctx)),
            Duration::MAX,
            "no wait"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (
                Instant::now() - Duration::from_secs(20),
                BrowserTicket::new(tx, None),
            ),
        );
        let delay = asked_repaint(&ctx, |ctx| host.poll_agent_waits(None, ctx));
        assert!(
            delay > Duration::from_secs(29) && delay <= Duration::from_secs(30),
            "{delay:?}"
        );
        assert!(rx.try_recv().is_err(), "the wait goes on");
    }

    #[test]
    fn agent_wait_pending_timeout_and_replacement() {
        let mut host = BrowserHost::default();
        let ctx = egui::Context::default();
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (Instant::now(), BrowserTicket::new(tx, None)),
        );
        host.poll_agent_waits(None, &ctx);
        assert!(rx.try_recv().is_err());
        host.poll_agent_waits(Some(1), &ctx);
        assert!(matches!(
            rx.recv().unwrap().data,
            Data::AgentWait { pending: true }
        ));
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (
                Instant::now() - Duration::from_secs(51),
                BrowserTicket::new(tx, None),
            ),
        );
        // The same demand cannot trigger another document polling window.
        host.poll_agent_waits(Some(1), &ctx);
        assert!(matches!(
            rx.recv().unwrap().data,
            Data::AgentWait { pending: false }
        ));

        let mut app = DesktopApp::new();
        let (tx, old) = std::sync::mpsc::channel();
        let (next, new) = std::sync::mpsc::channel();
        for reply in [tx, next] {
            app.handle_browser(
                Envelope {
                    request: Command::AgentWait {
                        instance: "same".into(),
                    },
                    reply,
                },
                &ctx,
            );
        }
        assert!(matches!(
            old.recv().unwrap().data,
            Data::AgentWait { pending: false }
        ));
        assert!(new.try_recv().is_err());
        assert_eq!(app.browser.agent_waits.len(), 1);
    }

    #[test]
    fn lifecycle_revocation_discards_debugging_grants() {
        let mut app = DesktopApp::new();
        let identity = crate::browser::trust::InstanceIdentity {
            bundle_id: "net.imput.helium".into(),
            team_id: "S4Q33XPHB4".into(),
            user_data_root: "/tmp/synthetic".into(),
            debugging: "9223".into(),
            unsafe_switches: vec!["remote-debugging-port".into()],
        };
        app.browser.bypass = Some(crate::browser::bypass::OwnerPasskeyCodeBypass::approved(
            identity,
            crate::browser::bypass::BypassScope::FiveMinutes,
            Instant::now(),
        ));
        app.browser.bypass_epoch = app.owner_ui.session.epoch();
        app.browser.bypass_generation = app.owner_ui.session.owner_window.generation();
        app.owner_ui
            .session
            .owner_window
            .invalidate_for("synthetic_mac_lock");
        app.poll_browser(&egui::Context::default());
        assert!(app.browser.bypass.is_none());
    }
    #[test]
    fn owner_window_revocation_after_vault_read_refuses_browser_delivery() {
        use crate::broker::approvals::{CheckMethod, LocalWindowSource, OwnerFrequency};
        let dir = tempfile::tempdir().unwrap();
        let mut app = DesktopApp::new();
        app.owner_ui
            .session
            .create_file(
                &dir.path().join("delivery.db"),
                "synthetic-delivery-passphrase",
            )
            .unwrap();
        app.owner_ui
            .session
            .unlock("synthetic-delivery-passphrase")
            .unwrap();
        let window = app.owner_ui.session.owner_window.clone();
        window.configure(OwnerFrequency::OneMinute);
        window.observe(true);
        window.seed(
            app.owner_ui.session.epoch().unwrap(),
            CheckMethod::TouchId,
            window.generation(),
        );
        let action = OwnerAction::FillLogin {
            item_id: 1,
            login: "Synthetic".into(),
            origin: "https://example.test".into(),
        };
        let proof = app
            .owner_gate()
            .reuse_local(action, LocalWindowSource::BrowserGesture)
            .unwrap();
        let (reply, answer) = std::sync::mpsc::channel();
        let mut ticket = BrowserTicket::new(reply, None);
        ticket.delivery_fence = Some(proof.delivery_fence(app.owner_ui.session.shared_vault()));
        window.invalidate();
        assert!(!ticket.send(Response::ok(
            "Synthetic fill",
            Data::Fill {
                item: 1,
                origin: "https://example.test".into(),
                username: "synthetic".into(),
                password: SecretText::new("synthetic-canary".into())
            }
        )));
        assert!(
            !answer.try_recv().unwrap().ok,
            "revocation must deliver only cancellation, never the computed secret"
        );
    }
}
