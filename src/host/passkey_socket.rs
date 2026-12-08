//! Passkeys for the macOS passkey sheet: the app side of the credential bridge.
//!
//! The AutoFill extension (`ApassyAutoFill.appex`) is sandboxed. It talks to the signed
//! credential bridge (`Contents/MacOS/apassy-credential-bridge`) through a socket in the
//! app group container. The bridge checks the code signature of each extension peer, and
//! that its own parent is the signed Apassy app. The app starts the bridge as its child
//! for each unlocked vault session, and talks to it through the pipes of the child: one
//! JSON object per line (`native/ApassyCredentialBridge/BridgeWire.swift`).
//!
//! - bridge to app: `{"type":"ready","v":1,"socket":…}`,
//!   `{"type":"request","v":1,"rid":UUID,"owner_check":…,"peer":{…},"payload":{"op":…}}`,
//!   `{"type":"cancel","v":1,"rid":UUID,"reason":…}`, and a fatal
//!   `{"type":"error","v":1,"code":…,"message":…}`.
//! - app to bridge: `{"type":"response","rid":UUID,"result":{"ok":…}}` with the result
//!   shape of the iPhone core (standard base64), and `{"type":"shutdown"}`.
//!
//! The app checks the provenance of each request (`peer`): the signed extension of this
//! Apassy.app, as the bridge found it. A development override is refused in a release.
//! `owner_check` is a hint of the bridge and never an authority: the app decides itself
//! which call needs its owner check. `passkey_list`, `autofill_list`, and
//! `credential_identities` answer at once: they have metadata only, no password, no
//! seed, and no key. `autofill_credential` and `autofill_code` open the owner check
//! dialog for exactly that request and login (and code field), like a passkey. A login
//! without a password (a passkey only) never fills a password.
//! `passkey_assert` and `passkey_register` open the owner check dialog of the app. The
//! proof names the request exactly, with no web origin: macOS checked the relying party.
//! So a proof for the browser never signs a request of the sheet, and the other way
//! around. A cancel line, a deadline, a bridge that ends, a lock, or a vault switch
//! closes the dialog, and a late check signs and fills nothing. There is no way to
//! export a key or a seed here: every other call answers `unsupported`.
//!
//! Before it starts the bridge, a release build checks that it is the program next to
//! the app executable, and that its signature is the Apassy team's
//! (`/usr/bin/codesign --verify`). A bridge that fails the check never starts.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::{Host, Topic, Waker, service_inbox::ServiceInbox};
use crate::browser::webauthn;
use crate::owner::model::ModelError;
use crate::owner::socket::PeerGone;

/// The file name of the bridge in `Contents/MacOS`.
pub(crate) const BRIDGE_FILE: &str = "apassy-credential-bridge";
/// Debug builds only: the path of a bridge to start.
pub(crate) const BRIDGE_ENV: &str = "APASSY_CREDENTIAL_BRIDGE";
/// The code requirement of the bridge: Apple-issued Developer ID or development
/// certificate of the Apassy team, and the bridge's own identifier.
const BRIDGE_REQUIREMENT: &str = "=anchor apple generic and identifier \"com.wydrox.apassy.credential-bridge\" and certificate leaf[subject.OU] = \"7S3F9767BM\"";
const CODESIGN: &str = "/usr/bin/codesign";
/// The signed extension that may ask, as the bridge names it in `peer`.
const EXTENSION_IDENTIFIER: &str = "com.wydrox.apassy.autofill";
const TEAM: &str = "7S3F9767BM";
const EXTENSION_FROM_BUNDLE: &str = "Contents/PlugIns/ApassyAutoFill.appex";
/// The longest line of the bridge: a request frame of 128 KiB (a large blob write of
/// 64 KiB in base64) and its envelope.
pub(crate) const MAX_LINE_BYTES: usize = 136 * 1024;
/// The bridge gives up on a request after 180 s. The dialog closes a little before.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
const REQUEST_TIME: Duration = Duration::from_secs(175);
/// After a bridge fails, the app waits this long before it starts one again.
const RESTART_PAUSE: Duration = Duration::from_secs(10);
/// A stopped bridge gets this long to exit after its input closes.
const STOP_GRACE: Duration = Duration::from_secs(2);
/// The most requests that may wait at one time.
const MAX_WAITING: usize = 16;

/// A line for the bridge, or the end of its input.
pub(crate) enum Out {
    Line(Zeroizing<Vec<u8>>),
    Stop,
}

/// What the bridge sent.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) enum PlatformEvent {
    /// The bridge listens on `socket`.
    Ready { socket: String },
    Request {
        rid: String,
        op: String,
        args: Value,
        cancel: PeerGone,
    },
    /// The bridge ended, failed, or sent a line that is not the protocol.
    Closed(String),
}

/// A bridge event with the reply ticket for a request.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) enum PlatformMessage {
    Ready(String),
    Request {
        op: String,
        args: Value,
        ticket: Box<PlatformTicket>,
    },
    Closed(String),
}

/// The provenance that a release accepts: the signed extension inside this Apassy.app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PeerRule {
    /// Release: the signature check of the bridge, this identifier and team, and the
    /// exact resolved path of the extension of this bundle.
    Signed { appex: PathBuf },
    /// Debug builds and tests: also the development override of a development bridge.
    Development,
}

impl PeerRule {
    /// The rule of the running app.
    fn for_this_app() -> Self {
        if cfg!(debug_assertions) {
            return Self::Development;
        }
        let appex = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .ok()
            .and_then(|exe| {
                Some(
                    exe.parent()?
                        .parent()?
                        .parent()?
                        .join(EXTENSION_FROM_BUNDLE),
                )
            })
            .and_then(|path| std::fs::canonicalize(path).ok())
            // No extension in the bundle: no path matches, so every request is refused.
            .unwrap_or_default();
        Self::Signed { appex }
    }

    /// Check the `peer` of a request. The error has no value of the request.
    fn check(&self, peer: &Value) -> Result<(), &'static str> {
        let fields = peer.as_object().ok_or("the request has no provenance")?;
        let keys: Vec<&str> = fields.keys().map(String::as_str).collect();
        if keys
            != [
                "check",
                "path",
                "pid",
                "signing_identifier",
                "source",
                "team",
            ]
        {
            return Err("the provenance has other fields");
        }
        let text = |name: &str| fields.get(name).and_then(Value::as_str).unwrap_or("\u{0}");
        if text("source") != "macos_autofill_extension"
            || !fields
                .get("pid")
                .and_then(Value::as_u64)
                .is_some_and(|pid| (1..=u64::from(u32::MAX)).contains(&pid))
        {
            return Err("the provenance is not an extension process");
        }
        match (text("check"), self) {
            ("code_signature", Self::Signed { appex }) => {
                if text("signing_identifier") == EXTENSION_IDENTIFIER
                    && text("team") == TEAM
                    && !appex.as_os_str().is_empty()
                    && Path::new(text("path")) == appex.as_path()
                {
                    Ok(())
                } else {
                    Err("the extension is not the signed extension of this Apassy.app")
                }
            }
            ("code_signature", Self::Development) => {
                if text("signing_identifier") == EXTENSION_IDENTIFIER && text("team") == TEAM {
                    Ok(())
                } else {
                    Err("the extension is not the signed Apassy extension")
                }
            }
            ("development_override", Self::Development) => Ok(()),
            _ => Err("the bridge did not check the signature of the extension"),
        }
    }
}

/// A password or a code for macOS AutoFill after the owner check, on its way to the
/// ticket. The buffers are erased on drop.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) enum SystemFilled {
    Login {
        item: u64,
        username: String,
        password: Zeroizing<String>,
    },
    Code {
        item: u64,
        digits: Zeroizing<String>,
        remaining: u64,
    },
}

/// A passkey that the vault signed or made after the owner check, on its way to the
/// ticket.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) enum PasskeyDone {
    Signed(crate::vault::PasskeyAssertion),
    Created(crate::vault::PasskeyCreated),
}

/// The cancel state of each request that waits, by request ID. The reader thread sets it.
type Waiting = Arc<Mutex<HashMap<String, PeerGone>>>;

/// The bridge of the macOS passkey sheet. Idle until the window finds the bridge, so
/// tests start nothing.
#[derive(Default)]
pub(crate) struct PlatformHost {
    /// The bridge program. `None`: this build has none, or the window did not look.
    path: Option<PathBuf>,
    services: bool,
    running: Option<Bridge>,
    /// Why the bridge does not run. Settings can show it.
    pub(crate) problem: Option<String>,
    /// The socket of the bridge after its `ready` line.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) socket: Option<String>,
    /// The result of the passkey check that passed, for the browser or the macOS
    /// passkey sheet.
    pub(crate) completion: Option<Result<PasskeyDone, ModelError>>,
    /// The password or code of the AutoFill check that passed.
    pub(crate) filled: Option<Result<SystemFilled, ModelError>>,
    retry_after: Option<Instant>,
}

struct Bridge {
    child: Child,
    out: Sender<Out>,
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    events: ServiceInbox<PlatformEvent>,
    waiting: Waiting,
    /// The vault session that the bridge serves.
    epoch: [u8; 32],
}

impl PlatformHost {
    pub(crate) fn sync(&mut self, epoch: Option<[u8; 32]>, waker: &Waker) {
        if self
            .running
            .as_ref()
            .is_some_and(|bridge| Some(bridge.epoch) != epoch)
        {
            // A lock, an unlock, or another vault ends the session of the bridge.
            self.stop();
        }
        if self.running.is_none()
            && let (Some(epoch), Some(path)) = (epoch, self.path.clone())
            && self.retry_after.is_none_or(|after| Instant::now() >= after)
        {
            let repaint = waker.clone();
            match start_bridge(&path, epoch, self.services, move || {
                repaint(Topic::Questions)
            }) {
                Ok(bridge) => {
                    self.running = Some(bridge);
                    self.problem = None;
                }
                Err(problem) => {
                    self.problem = Some(problem);
                    self.retry_after = Some(Instant::now() + RESTART_PAUSE);
                }
            }
        }
    }

    // moves into Host in S1
    #[cfg(feature = "desktop")]
    pub(crate) fn events(&self) -> impl Iterator<Item = PlatformMessage> + use<> {
        self.messages(ServiceInbox::for_window)
    }

    fn messages(
        &self,
        inbox: fn(
            &ServiceInbox<PlatformEvent>,
        ) -> Option<&std::sync::mpsc::Receiver<PlatformEvent>>,
    ) -> impl Iterator<Item = PlatformMessage> + use<> {
        let batch = self.running.as_ref().and_then(|bridge| {
            let events = inbox(&bridge.events)?.try_iter().collect::<Vec<_>>();
            Some((events, bridge.out.clone(), Arc::clone(&bridge.waiting)))
        });
        batch.into_iter().flat_map(|(events, out, waiting)| {
            events.into_iter().map(move |event| match event {
                PlatformEvent::Ready { socket } => PlatformMessage::Ready(socket),
                PlatformEvent::Request {
                    rid,
                    op,
                    args,
                    cancel,
                } => PlatformMessage::Request {
                    op,
                    args,
                    ticket: Box::new(PlatformTicket::new(
                        rid,
                        out.clone(),
                        cancel,
                        Some(Arc::clone(&waiting)),
                    )),
                },
                PlatformEvent::Closed(why) => PlatformMessage::Closed(why),
            })
        })
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn closed(&mut self, why: String) {
        self.stop();
        self.problem = Some(why);
        self.retry_after = Some(Instant::now() + RESTART_PAUSE);
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.completion.is_some()
            || self.filled.is_some()
            || self.running.as_ref().is_some_and(|bridge| {
                !bridge
                    .waiting
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .is_empty()
            })
    }
    /// Use the bridge at `path`. The app starts it at the next unlock.
    pub(crate) fn enable(&mut self, path: PathBuf, services: bool) {
        self.path = Some(path);
        self.services = services;
    }

    /// Stop the bridge. Each request that waits is cancelled: its dialog closes at the
    /// next frame, and it signs nothing.
    pub(crate) fn stop(&mut self) {
        self.socket = None;
        self.filled = None;
        if let Some(bridge) = self.running.take() {
            bridge.stop();
        }
    }
}

/// Refuse requests until the native AutoFill service has a handler.
pub(super) fn service_tick(host: &mut Host) {
    for event in host.platform.messages(ServiceInbox::for_host) {
        match event {
            PlatformMessage::Ready(socket) => host.platform.socket = Some(socket),
            PlatformMessage::Request {
                mut args, ticket, ..
            } => {
                erase_arguments(&mut args);
                drop(args);
                ticket.fail(
                    "stopped",
                    "The AutoFill service is unavailable. Nothing was filled or signed.",
                );
            }
            PlatformMessage::Closed(why) => host.platform.closed(why),
        }
    }
}

fn erase_arguments(args: &mut Value) {
    match args {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(erase_arguments),
        Value::Object(values) => values.values_mut().for_each(erase_arguments),
        _ => {}
    }
}

impl Bridge {
    fn stop(self) {
        let Self {
            mut child,
            out,
            waiting,
            ..
        } = self;
        for gone in waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            gone.set();
        }
        let _ = out.send(Out::Line(json_line(&json!({ "type": "shutdown" }))));
        let _ = out.send(Out::Stop);
        // The bridge exits at the end of its input. A bridge that does not stops after
        // the grace time, on a thread, so the window never waits for it.
        let _ = std::thread::Builder::new()
            .name("apassy-bridge-reap".to_owned())
            .spawn(move || {
                let start = Instant::now();
                while start.elapsed() < STOP_GRACE {
                    if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let _ = child.kill();
                let _ = child.wait();
            });
    }
}

/// One JSON object and a line break, in an erasing buffer.
fn json_line(value: &Value) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(4096));
    if serde_json::to_writer(&mut *bytes, value).is_err() {
        bytes.clear();
    }
    bytes.push(b'\n');
    bytes
}

/// The way back to one request of the bridge. A ticket that drops without an answer
/// answers `cancelled`: for example when the owner closes the dialog.
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct PlatformTicket {
    pub(crate) delivery_fence: Option<crate::broker::approvals::OwnerDeliveryFence>,
    pub(crate) rid: String,
    out: Option<Sender<Out>>,
    cancel: PeerGone,
    deadline: Instant,
    waiting: Option<Waiting>,
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl PlatformTicket {
    pub(crate) fn new(
        rid: String,
        out: Sender<Out>,
        cancel: PeerGone,
        waiting: Option<Waiting>,
    ) -> Self {
        Self {
            rid,
            delivery_fence: None,
            out: Some(out),
            cancel,
            deadline: Instant::now() + REQUEST_TIME,
            waiting,
        }
    }

    /// A ticket whose lines go to the returned receiver, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(rid: &str) -> (Self, PeerGone, Receiver<Out>) {
        let (out, lines) = mpsc::channel();
        let cancel = PeerGone::default();
        (
            Self::new(rid.to_owned(), out, cancel.clone(), None),
            cancel,
            lines,
        )
    }

    /// Move the deadline to now, as if the time passed.
    #[cfg(test)]
    pub(crate) fn age(&mut self) {
        self.deadline = Instant::now();
    }

    /// True while the bridge still waits: no cancel line, the bridge runs, and the
    /// deadline did not pass. A passkey signs only for a live ticket.
    pub(crate) fn is_live(&self) -> bool {
        self.out.is_some() && !self.cancel.is_set() && Instant::now() < self.deadline
    }

    /// Send `{"ok":true,"result":…}`. False when the bridge is gone. A result with a
    /// secret is written straight into the erasing line buffer.
    pub(crate) fn ok(mut self, result: &impl Serialize) -> bool {
        if !self.is_live() || self.delivery_fence.as_ref().is_some_and(|f| !f.valid()) {
            return false;
        }
        #[derive(Serialize)]
        struct Done<'a, T> {
            ok: bool,
            result: &'a T,
        }
        self.answer(&Done { ok: true, result })
    }

    /// Send `{"ok":false,"error":{…}}`, with the error code that the extension knows.
    pub(crate) fn fail(mut self, code: &str, message: &str) -> bool {
        self.answer(&error_body(native_code(code), message))
    }

    pub(crate) fn answer(&mut self, result: &impl Serialize) -> bool {
        let Some(out) = self.out.take() else {
            return false;
        };
        if let Some(waiting) = &self.waiting {
            waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.rid);
        }
        #[derive(Serialize)]
        struct Response<'a, T> {
            #[serde(rename = "type")]
            kind: &'static str,
            rid: &'a str,
            result: &'a T,
        }
        let mut line = Zeroizing::new(Vec::with_capacity(4096));
        let response = Response {
            kind: "response",
            rid: &self.rid,
            result,
        };
        if serde_json::to_writer(&mut *line, &response).is_err() {
            return false;
        }
        line.push(b'\n');
        out.send(Out::Line(line)).is_ok() && !self.cancel.is_set()
    }
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl Drop for PlatformTicket {
    fn drop(&mut self) {
        if self.out.is_some() {
            self.answer(&error_body(
                "cancelled",
                "The owner check closed before it passed. Nothing was signed.",
            ));
        }
    }
}

/// The error code of the app as the extension reads it (`ProviderWire.swift`).
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
fn native_code(code: &str) -> &str {
    match code {
        "vault_locked" => "locked",
        "none_open" => "no_vault",
        "no_match" | "no_code" => "not_found",
        other => other,
    }
}

fn error_body(code: &str, message: &str) -> Value {
    json!({ "ok": false, "error": { "code": code, "message": message } })
}

/// The answer of `passkey_assert`, in the shape of the iPhone core (standard base64).
/// The PRF outputs and a read blob are in erasing buffers until the line is written.
#[derive(Serialize)]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct PlatformAssertion {
    credential_id: String,
    user_handle: String,
    authenticator_data: String,
    signature: String,
    algorithm: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    prf: Option<PlatformPrf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    large_blob: Option<PlatformLargeBlob>,
}

#[derive(Serialize)]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
struct PlatformPrf {
    #[serde(serialize_with = "secret_text")]
    first: Zeroizing<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_secret_text"
    )]
    second: Option<Zeroizing<String>>,
}

/// `{"data": …}` for a read of a stored blob, `{"written": bool}` for a write.
#[derive(Serialize)]
#[serde(untagged)]
// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
enum PlatformLargeBlob {
    Data {
        #[serde(serialize_with = "secret_text")]
        data: Zeroizing<String>,
    },
    Written {
        written: bool,
    },
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
fn secret_text<S: serde::Serializer>(
    value: &Zeroizing<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value)
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
fn optional_secret_text<S: serde::Serializer>(
    value: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(text) => serializer.serialize_str(text),
        None => serializer.serialize_none(),
    }
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
impl From<&crate::vault::PasskeyAssertion> for PlatformAssertion {
    fn from(assertion: &crate::vault::PasskeyAssertion) -> Self {
        use crate::vault::LargeBlobResult;
        let prf = assertion.prf.as_ref().map(|output| PlatformPrf {
            first: Zeroizing::new(webauthn::encode_bytes(&*output.first)),
            second: output
                .second
                .as_ref()
                .map(|second| Zeroizing::new(webauthn::encode_bytes(&**second))),
        });
        let large_blob = match &assertion.large_blob {
            Some(LargeBlobResult::Read(Some(blob))) => Some(PlatformLargeBlob::Data {
                data: Zeroizing::new(webauthn::encode_bytes(blob)),
            }),
            Some(LargeBlobResult::Read(None)) | None => None,
            Some(LargeBlobResult::Written(written)) => {
                Some(PlatformLargeBlob::Written { written: *written })
            }
        };
        Self {
            credential_id: webauthn::encode_bytes(&assertion.credential_id),
            user_handle: webauthn::encode_bytes(&assertion.user_handle),
            authenticator_data: webauthn::encode_bytes(&assertion.authenticator_data),
            signature: webauthn::encode_bytes(&assertion.signature),
            algorithm: assertion.algorithm,
            prf,
            large_blob,
        }
    }
}

// ---- The bridge program. ----

/// The bridge next to the running executable, when it is there. Debug builds first read
/// [`BRIDGE_ENV`]; release builds ignore it.
pub(crate) fn locate_bridge() -> Option<PathBuf> {
    if cfg!(debug_assertions)
        && let Some(path) = std::env::var_os(BRIDGE_ENV).filter(|value| !value.is_empty())
    {
        return Some(PathBuf::from(path));
    }
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()?;
    let path = exe.parent()?.join(BRIDGE_FILE);
    path.is_file().then_some(path)
}

/// Check the bridge at `path` before it starts. Release builds: the program is the file
/// next to the running executable, and its signature meets [`BRIDGE_REQUIREMENT`].
/// Debug builds accept the path of [`BRIDGE_ENV`] as it is.
fn verify_bridge(path: &Path) -> Result<PathBuf, String> {
    let canonical = std::fs::canonicalize(path)
        .map_err(|err| format!("the credential bridge is missing: {err}"))?;
    if cfg!(debug_assertions) && std::env::var_os(BRIDGE_ENV).is_some() {
        return Ok(canonical);
    }
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|err| format!("cannot find the running executable: {err}"))?;
    if exe.parent().map(|dir| dir.join(BRIDGE_FILE)) != Some(canonical.clone()) {
        return Err("the credential bridge is not the one in this Apassy.app.".to_owned());
    }
    let status = Command::new(CODESIGN)
        .args(["--verify", "--strict", "-R", BRIDGE_REQUIREMENT])
        .arg(&canonical)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("cannot check the signature of the credential bridge: {err}"))?;
    if !status.success() {
        return Err("the credential bridge does not have the Apassy signature.".to_owned());
    }
    Ok(canonical)
}

/// Start the bridge at `path` for the vault session `epoch`. The bridge takes no
/// arguments.
fn start_bridge(
    path: &Path,
    epoch: [u8; 32],
    services: bool,
    wake: impl Fn() + Send + 'static,
) -> Result<Bridge, String> {
    let program = verify_bridge(path)?;
    let mut child = Command::new(&program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|err| format!("the credential bridge did not start: {err}"))?;
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("the pipes of the credential bridge are missing.".to_owned());
    };
    let (out, lines) = mpsc::channel();
    let (events_in, events) = mpsc::channel();
    let waiting: Waiting = Arc::default();
    let rule = PeerRule::for_this_app();
    let refusals = out.clone();
    let spawned = std::thread::Builder::new()
        .name("apassy-bridge-write".to_owned())
        .spawn(move || write_bridge(stdin, &lines))
        .and_then(|_| {
            let waiting = Arc::clone(&waiting);
            std::thread::Builder::new()
                .name("apassy-bridge-read".to_owned())
                .spawn(move || read_bridge(stdout, &rule, &events_in, &refusals, &waiting, &wake))
        });
    if let Err(err) = spawned {
        let _ = out.send(Out::Stop);
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("the credential bridge did not start: {err}"));
    }
    Ok(Bridge {
        child,
        out,
        events: ServiceInbox::new(events, services),
        waiting,
        epoch,
    })
}

/// Write each line to the bridge until [`Out::Stop`] or the end of the channel. The
/// input of the bridge closes after.
fn write_bridge(mut stdin: ChildStdin, lines: &Receiver<Out>) {
    for line in lines {
        match line {
            Out::Line(bytes) => {
                if stdin
                    .write_all(&bytes)
                    .and_then(|()| stdin.flush())
                    .is_err()
                {
                    return;
                }
            }
            Out::Stop => return,
        }
    }
}

/// True for a request ID of the bridge: a UUID, as Foundation writes it.
fn is_rid(rid: &str) -> bool {
    rid.len() == 36
        && rid.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// True when the keys of `line` are exactly `keys` (sorted), and `v` is 1.
fn exact(line: &Map<String, Value>, keys: &[&str]) -> bool {
    let mut have: Vec<&str> = line.keys().map(String::as_str).collect();
    have.sort_unstable();
    have == keys && line.get("v").and_then(Value::as_u64) == Some(1)
}

/// What one line of the bridge asks for.
enum Line {
    Ready(String),
    Request {
        rid: String,
        op: String,
        args: Value,
        peer: Value,
    },
    Cancel(String),
    Fatal(String),
}

/// Parse one line of the bridge strictly. `None`: not the protocol.
fn parse_line(bytes: &[u8]) -> Option<Line> {
    let Value::Object(mut line) = serde_json::from_slice::<Value>(bytes).ok()? else {
        return None;
    };
    let kind = line.get("type")?.as_str()?.to_owned();
    match kind.as_str() {
        "ready" if exact(&line, &["socket", "type", "v"]) => {
            Some(Line::Ready(line.get("socket")?.as_str()?.to_owned()))
        }
        "request"
            if exact(
                &line,
                &["owner_check", "payload", "peer", "rid", "type", "v"],
            ) =>
        {
            // `owner_check` is a hint of the bridge. The app decides by the call.
            line.get("owner_check")?.as_bool()?;
            let rid = line
                .get("rid")?
                .as_str()
                .filter(|rid| is_rid(rid))?
                .to_owned();
            let peer = line.remove("peer")?;
            let Value::Object(mut payload) = line.remove("payload")? else {
                return None;
            };
            let Value::String(op) = payload.remove("op")? else {
                return None;
            };
            Some(Line::Request {
                rid,
                op,
                args: Value::Object(payload),
                peer,
            })
        }
        "cancel" if exact(&line, &["reason", "rid", "type", "v"]) => {
            line.get("reason")?.as_str()?;
            let rid = line.get("rid")?.as_str().filter(|rid| is_rid(rid))?;
            Some(Line::Cancel(rid.to_owned()))
        }
        "error" if exact(&line, &["code", "message", "type", "v"]) => {
            let code = line.get("code")?.as_str()?;
            let code: String = code
                .chars()
                .filter(|c| c.is_ascii_lowercase() || *c == '_')
                .take(64)
                .collect();
            Some(Line::Fatal(format!(
                "the credential bridge stopped ({code})."
            )))
        }
        _ => None,
    }
}

/// Read the lines of the bridge until its output ends. A cancel line sets the cancel
/// state of its request. A request whose provenance `rule` refuses gets
/// `caller_not_allowed` through `out`, and the app never sees it. The end of the
/// output, an error line, or a line that is not the protocol cancels every request and
/// ends the bridge.
pub(crate) fn read_bridge(
    output: impl Read,
    rule: &PeerRule,
    events: &Sender<PlatformEvent>,
    out: &Sender<Out>,
    waiting: &Waiting,
    wake: &dyn Fn(),
) {
    let mut reader = BufReader::new(output);
    let why = loop {
        let mut bytes = Zeroizing::new(Vec::new());
        match (&mut reader)
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut bytes)
        {
            Ok(0) => break "the credential bridge ended.".to_owned(),
            Ok(_) if bytes.last() == Some(&b'\n') => {}
            Ok(_) => break "the credential bridge sent a line that is too long.".to_owned(),
            Err(err) => break format!("the credential bridge cannot be read: {err}"),
        }
        let event = match parse_line(&bytes) {
            None => break "the credential bridge sent a line that is not valid.".to_owned(),
            Some(Line::Fatal(why)) => break why,
            Some(Line::Ready(socket)) => PlatformEvent::Ready { socket },
            Some(Line::Cancel(rid)) => {
                if let Some(gone) = waiting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&rid)
                {
                    gone.set();
                }
                wake();
                continue;
            }
            Some(Line::Request {
                rid,
                op,
                args,
                peer,
            }) => {
                if let Err(why) = rule.check(&peer) {
                    let refusal = json!({
                        "type": "response",
                        "rid": rid,
                        "result": error_body("caller_not_allowed", &format!("Apassy refused the request: {why}.")),
                    });
                    let _ = out.send(Out::Line(json_line(&refusal)));
                    continue;
                }
                let mut table = waiting.lock().unwrap_or_else(PoisonError::into_inner);
                if table.contains_key(&rid) {
                    break "the credential bridge sent one request ID twice.".to_owned();
                }
                if table.len() >= MAX_WAITING {
                    break "the credential bridge sent too many requests.".to_owned();
                }
                let cancel = PeerGone::default();
                table.insert(rid.clone(), cancel.clone());
                PlatformEvent::Request {
                    rid,
                    op,
                    args,
                    cancel,
                }
            }
        };
        if events.send(event).is_err() {
            return;
        }
        wake();
    };
    for gone in waiting
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain()
        .map(|(_, gone)| gone)
    {
        gone.set();
    }
    let _ = events.send(PlatformEvent::Closed(why));
    wake();
}
