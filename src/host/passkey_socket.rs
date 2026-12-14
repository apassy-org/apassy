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
//! For the Host service, delivery ends at handover to the bridge writer's channel.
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

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::cards::{Card, CardEnd, CardTicket};
use super::notices::{NoticeKind, NoticePoster};
use super::service_request::{
    OwnerRequest, PasskeyAccount, PasskeyRequest, PasskeyRequestExtensions, page_text,
};
use super::task::{Task, TaskPoll};
use super::{Host, Topic, Waker, service_inbox::ServiceInbox};
use crate::broker::SharedVault;
use crate::broker::approvals::{LocalWindowSource, OwnerAction, OwnerProof, PasskeyExtras};
use crate::browser::site::{Page, Website};
use crate::browser::webauthn;
use crate::contracts::CredentialKind;
use crate::owner::model::{ModelError, ModelResult};
use crate::owner::owner_store::{OwnerWorker, SYSTEM_FILL_ORIGIN, SystemLogin};
use crate::owner::socket::PeerGone;
use crate::vault::{DeliveryFence, LargeBlobResult, PasskeyAssertion, PasskeyTarget, Vault};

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
pub(crate) enum PlatformEvent {
    /// The bridge listens on `socket`.
    Ready { socket: String },
    Request {
        rid: String,
        op: String,
        args: RequestArgs,
        cancel: RequestWait,
    },
    /// The bridge ended, failed, or sent a line that is not the protocol.
    Closed(String),
}

/// A bridge event with the reply ticket for a request.
pub(crate) enum PlatformMessage {
    Ready(String),
    Request {
        op: String,
        args: RequestArgs,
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
pub(crate) enum PasskeyDone {
    Signed(crate::vault::PasskeyAssertion),
    Created(crate::vault::PasskeyCreated),
}

/// The bridge reader starts the deadline before the request waits for the Host.
pub(crate) struct RequestWait {
    gone: PeerGone,
    deadline: Instant,
}

impl RequestWait {
    #[cfg(test)]
    pub(crate) fn is_set(&self) -> bool {
        self.gone.is_set()
    }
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
    starting: Option<BridgeStart>,
    intake: Option<Intake>,
    queued_check: Option<QueuedCheck>,
    check: Option<PendingCheck>,
    finishing: Option<Finishing>,
    /// Why the bridge does not run. Settings can show it.
    pub(crate) problem: Option<String>,
    /// The socket of the bridge after its `ready` line.
    pub(crate) socket: Option<String>,
    /// The result of the passkey check that passed, for the browser or the macOS
    /// passkey sheet.
    pub(crate) completion: Option<Result<PasskeyDone, ModelError>>,
    /// The password or code of the AutoFill check that passed.
    pub(crate) filled: Option<Result<SystemFilled, ModelError>>,
    retry_after: Option<Instant>,
}

struct BridgeStart {
    epoch: [u8; 32],
    task: Task<Result<Bridge, String>>,
}

struct Bridge {
    stop: Sender<()>,
    out: Sender<Out>,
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
            // Refuse the requests before closing the bridge of the old session.
            if let Some(intake) = self.intake.take() {
                refuse_locked(intake.ticket);
            }
            if let Some(check) = self.check.take() {
                refuse_locked(check.ticket);
            }
            if let Some(check) = self.queued_check.take() {
                refuse_locked(check.ticket);
            }
            self.stop();
        }
        if let Some(starting) = &self.starting {
            let result = match starting.task.poll() {
                TaskPoll::Waiting => return,
                TaskPoll::Done(result) => result,
                TaskPoll::Lost => Err("The credential bridge did not start.".into()),
            };
            let current = Some(starting.epoch) == epoch;
            self.starting = None;
            if current {
                self.bridge_started(result);
            }
        }
        if self.running.is_none()
            && let (Some(epoch), Some(path)) = (epoch, self.path.clone())
            && self.retry_after.is_none_or(|after| Instant::now() >= after)
        {
            let repaint = waker.clone();
            if self.services {
                let task = Task::spawn_waking(waker, Topic::Questions, move || {
                    start_bridge(&path, epoch, true, move || repaint(Topic::Questions))
                });
                self.starting = Some(BridgeStart { epoch, task });
            } else {
                self.bridge_started(start_bridge(&path, epoch, false, move || {
                    repaint(Topic::Questions)
                }));
            }
        }
    }

    fn bridge_started(&mut self, result: Result<Bridge, String>) {
        match result {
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

    #[cfg(feature = "desktop")]
    pub(crate) fn events(&self) -> impl Iterator<Item = PlatformMessage> + use<> {
        self.messages(ServiceInbox::for_window, usize::MAX)
    }

    fn messages(
        &self,
        inbox: fn(
            &ServiceInbox<PlatformEvent>,
        ) -> Option<&std::sync::mpsc::Receiver<PlatformEvent>>,
        limit: usize,
    ) -> impl Iterator<Item = PlatformMessage> + use<> {
        let batch = self.running.as_ref().and_then(|bridge| {
            let events = inbox(&bridge.events)?
                .try_iter()
                .take(limit)
                .collect::<Vec<_>>();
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
                        cancel.gone,
                        cancel.deadline,
                        Some(Arc::clone(&waiting)),
                    )),
                },
                PlatformEvent::Closed(why) => PlatformMessage::Closed(why),
            })
        })
    }

    pub(crate) fn closed(&mut self, why: String) {
        self.stop();
        self.problem = Some(why);
        self.retry_after = Some(Instant::now() + RESTART_PAUSE);
    }

    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.completion.is_some()
            || self.filled.is_some()
            || self.finishing.is_some()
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
        self.starting = None;
        self.filled = None;
        self.intake = None;
        self.queued_check = None;
        self.check = None;
        self.running = None;
    }
}

/// True when the assertion wrote a large blob into the vault. The write is committed
/// before the answer goes, so a lost answer leaves the blob stored.
pub(crate) fn blob_written(assertion: &PasskeyAssertion) -> bool {
    matches!(assertion.large_blob, Some(LargeBlobResult::Written(true)))
}

// ---- The requests. ----

const MAX_DOMAINS: usize = 16;
const MAX_ALGORITHMS: usize = 16;
const ES256: i64 = -7;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    rp_id: String,
    #[serde(default)]
    allowed: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertArgs<'a> {
    id: u64,
    rp_id: String,
    credential_id: String,
    client_data_hash: String,
    #[serde(default)]
    #[serde(borrow)]
    prf: Option<PrfArgs<'a>>,
    #[serde(default)]
    #[serde(borrow)]
    large_blob: Option<LargeBlobArgs<'a>>,
}

/// The PRF inputs of an assertion, as the iPhone core takes them: WebAuthn inputs of 0
/// to 1024 bytes (what macOS gives the extension; WebAuthn sets no minimum), or with
/// `hashed` salts of 32 bytes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrfArgs<'a> {
    first: &'a str,
    #[serde(default)]
    second: Option<&'a str>,
    #[serde(default)]
    hashed: bool,
}

/// `{"read": true}` or `{"write": <the uncompressed blob>}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LargeBlobArgs<'a> {
    #[serde(default)]
    read: bool,
    #[serde(default)]
    write: Option<&'a str>,
}

/// The longest WebAuthn PRF input, in bytes.
const MAX_PRF_INPUT_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterArgs {
    rp_id: String,
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    user_handle: String,
    client_data_hash: String,
    #[serde(default)]
    algorithms: Vec<i64>,
    #[serde(default)]
    excluded: Vec<String>,
    #[serde(default)]
    attach_id: Option<u64>,
    #[serde(default)]
    attach_revision: Option<u64>,
    #[serde(default)]
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainsArgs {
    domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemArgs {
    id: u64,
    #[serde(default)]
    selection: Option<FillSelection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FillSelection {
    vault: String,
    service: Option<String>,
}

struct FillRevision {
    item: u64,
    revision: u64,
}

impl FillRevision {
    fn of(login: &SystemLogin) -> Self {
        Self {
            item: login.id,
            revision: login.revision,
        }
    }

    fn matches(&self, vault: &Vault) -> bool {
        vault
            .details(self.item)
            .is_ok_and(|details| details.summary.revision == self.revision)
            && vault.is_archived(self.item).is_ok_and(|archived| !archived)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

/// A failure before any dialog: a code and a message for the bridge.
type Refusal = (&'static str, String);

fn bad(message: &str) -> Refusal {
    ("bad_request", message.to_owned())
}

/// Bytes in standard base64 with `min..=max` bytes.
fn bytes_in(text: &str, min: usize, max: usize, what: &str) -> Result<Vec<u8>, Refusal> {
    webauthn::decode_bytes(text, min, max).map_err(|_| bad(&format!("The {what} is not valid.")))
}

fn hash_in(text: &str) -> Result<[u8; 32], Refusal> {
    let bytes = bytes_in(text, 32, 32, "client data hash")?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

fn ids_in(ids: &[String]) -> Result<Vec<Vec<u8>>, Refusal> {
    webauthn::decode_ids(ids).map_err(|_| bad("A credential ID is not valid."))
}

fn prf_in(prf: &PrfArgs<'_>) -> Result<crate::vault::PasskeyPrfInput, Refusal> {
    let (min, max) = if prf.hashed {
        (32, 32)
    } else {
        (0, MAX_PRF_INPUT_BYTES)
    };
    Ok(crate::vault::PasskeyPrfInput {
        first: bytes_in(prf.first, min, max, "PRF input")?,
        second: prf
            .second
            .map(|second| bytes_in(second, min, max, "PRF input"))
            .transpose()?,
        hashed: prf.hashed,
    })
}

/// An empty write or a write of more than 64 KiB is not refused here: the vault answers
/// `written: false` and stores nothing.
fn large_blob_in(blob: &LargeBlobArgs<'_>) -> Result<crate::vault::LargeBlobOp, Refusal> {
    match (blob.read, blob.write) {
        (true, None) => Ok(crate::vault::LargeBlobOp::Read),
        (false, Some(text)) => bytes_in(text, 0, MAX_LINE_BYTES, "large blob")
            .map(|blob| crate::vault::LargeBlobOp::Write(Zeroizing::new(blob))),
        _ => Err(bad("The large blob request needs read or write.")),
    }
}

impl Host {
    fn platform_worker(&self) -> Result<OwnerWorker, Refusal> {
        if !self.session.has_file() {
            return Err((
                "none_open",
                "No vault is open. Open and unlock a vault in Apassy.".into(),
            ));
        }
        self.session.worker().map_err(|_| {
            (
                "vault_locked",
                "Apassy is locked. Unlock it to use passkeys.".into(),
            )
        })
    }

    /// Check one request of the bridge and answer metadata calls immediately.
    #[cfg(feature = "desktop")]
    pub(crate) fn handle_platform(
        &self,
        op: &str,
        args: RequestArgs,
        mut ticket: PlatformTicket,
    ) -> Option<(OwnerRequest, PlatformTicket)> {
        if !ticket.is_live() {
            return None;
        }
        match PlatformRequest(self.platform_worker()).read(op, &ticket.rid, args.value()) {
            Ok(PlatformReply::Metadata(value)) => {
                ticket.ok(&value);
                None
            }
            Ok(PlatformReply::Check(request, login)) => {
                ticket.bind_login(login, self.session.shared_vault());
                Some((request, ticket))
            }
            Err((code, message)) => {
                ticket.fail(code, &message);
                None
            }
        }
    }

    #[cfg(all(feature = "desktop", test))]
    pub(crate) fn platform_selection_for_test(&self) -> Option<Value> {
        let worker = self.platform_worker().ok()?;
        Some(json!({ "vault": platform_vault_id(&worker).ok()? }))
    }
}

#[allow(clippy::large_enum_variant)]
enum PlatformReply {
    Metadata(Value),
    Check(OwnerRequest, Option<FillRevision>),
}

struct PlatformRequest(Result<OwnerWorker, Refusal>);

impl PlatformRequest {
    fn vault(&self) -> Result<&OwnerWorker, Refusal> {
        self.0.as_ref().map_err(Clone::clone)
    }

    fn read(&self, op: &str, rid: &str, args: &Value) -> Result<PlatformReply, Refusal> {
        match op {
            "passkey_list" => self.platform_list(args).map(PlatformReply::Metadata),
            "autofill_list" => self.platform_fill_list(args).map(PlatformReply::Metadata),
            "credential_identities" => self.platform_identities(args).map(PlatformReply::Metadata),
            "passkey_assert" => self
                .platform_assert(rid, args)
                .map(|r| PlatformReply::Check(r, None)),
            "passkey_register" => self
                .platform_register(rid, args)
                .map(|r| PlatformReply::Check(r, None)),
            "autofill_credential" => self.platform_fill(rid, args),
            "autofill_code" => self.platform_code(rid, args),
            _ => Err((
                "unsupported",
                "Apassy does not do this for the macOS passkey sheet.".into(),
            )),
        }
    }

    /// The passkeys of a relying party, without keys.
    fn platform_list(&self, args: &Value) -> Result<Value, Refusal> {
        let args: ListArgs =
            Deserialize::deserialize(args).map_err(|_| bad("The list request is not valid."))?;
        let vault = self.vault()?;
        let allowed = ids_in(&args.allowed)?;
        let found = vault
            .passkeys_for(&args.rp_id, &allowed)
            .map_err(|err| (err.code, err.message))?;
        let passkeys: Vec<Value> = found
            .iter()
            .map(|info| {
                json!({
                    "id": info.item_id,
                    "title": info.title,
                    "rp_id": info.rp_id,
                    "user_name": info.user_name,
                    "user_display_name": info.user_display_name,
                    "credential_id": webauthn::encode_bytes(&info.credential_id),
                    "user_handle": webauthn::encode_bytes(&info.user_handle),
                })
            })
            .collect();
        Ok(json!({ "passkeys": passkeys }))
    }

    /// The owner request of an assertion. The passkey must be canonical, for this relying
    /// party, with this credential ID: otherwise `no_match` without a dialog.
    fn platform_assert(&self, rid: &str, args: &Value) -> Result<OwnerRequest, Refusal> {
        let args: AssertArgs<'_> =
            Deserialize::deserialize(args).map_err(|_| bad("The sign-in request is not valid."))?;
        let vault = self.vault()?;
        let credential_id = bytes_in(
            &args.credential_id,
            1,
            crate::vault::passkey::MAX_CREDENTIAL_ID_BYTES,
            "credential ID",
        )?;
        let client_data_hash = hash_in(&args.client_data_hash)?;
        let extensions = PasskeyRequestExtensions {
            prf: args.prf.as_ref().map(prf_in).transpose()?,
            prf_by_credential: Vec::new(),
            large_blob: args.large_blob.as_ref().map(large_blob_in).transpose()?,
        };
        let info = vault
            .passkey_of(args.id, &args.rp_id, &credential_id)
            .map_err(|err| (err.code, err.message))?
            .ok_or_else(|| {
                (
                    "no_match",
                    format!("Apassy has no such passkey for {}.", args.rp_id),
                )
            })?;
        Ok(OwnerRequest::SignPasskey {
            request: PasskeyRequest {
                origin: None,
                rid: rid.to_owned(),
                rp_id: info.rp_id.clone(),
                client_data_hash,
            },
            accounts: vec![PasskeyAccount {
                item_id: info.item_id,
                item_name: info.title,
                user_name: info.user_name,
                user_display_name: info.user_display_name,
                credential_id: info.credential_id,
                added: info.added,
            }],
            chosen: 0,
            extensions,
        })
    }

    /// The owner request of a registration. A request without ES256 answers
    /// `unsupported` without a dialog.
    fn platform_register(&self, rid: &str, args: &Value) -> Result<OwnerRequest, Refusal> {
        let args: RegisterArgs = Deserialize::deserialize(args)
            .map_err(|_| bad("The passkey registration is not valid."))?;
        let vault = self.vault()?;
        if args.algorithms.len() > MAX_ALGORITHMS {
            return Err(bad("The request names too many algorithms."));
        }
        if !args.algorithms.is_empty() && !args.algorithms.contains(&ES256) {
            return Err((
                "unsupported",
                "The request asks for a passkey type that Apassy does not make.".to_owned(),
            ));
        }
        // An invalid relying party ID fails here, before any dialog.
        vault
            .passkeys_for(&args.rp_id, &[])
            .map_err(|err| (err.code, err.message))?;
        let user_handle = bytes_in(&args.user_handle, 1, 64, "user handle")?;
        let client_data_hash = hash_in(&args.client_data_hash)?;
        let excluded = ids_in(&args.excluded)?;
        let user_name = page_text(&args.user_name);
        if user_name.is_empty() {
            return Err(bad("A new passkey needs the name of the account."));
        }
        let user_display_name = page_text(&args.user_display_name);
        let (target, attach_name) = match (args.attach_id, args.attach_revision) {
            (Some(item_id), Some(revision)) => {
                let details = vault
                    .details(item_id)
                    .map_err(|err| (err.code, err.message))?;
                (
                    PasskeyTarget::Attach { item_id, revision },
                    Some(details.name),
                )
            }
            (None, None) => {
                let title = match page_text(&args.title) {
                    title if title.is_empty() => args.rp_id.clone(),
                    title => title,
                };
                (PasskeyTarget::NewItem { title }, None)
            }
            _ => {
                return Err(bad(
                    "Adding a passkey to a login needs its id and its revision.",
                ));
            }
        };
        Ok(OwnerRequest::CreatePasskey {
            request: PasskeyRequest {
                origin: None,
                rid: rid.to_owned(),
                rp_id: args.rp_id,
                client_data_hash,
            },
            user_handle,
            user_name,
            user_display_name,
            algorithms: args.algorithms,
            excluded,
            target,
            attach_name,
        })
    }

    // ---- Passwords and codes for macOS AutoFill. ----

    /// The logins for the service identifiers of macOS: the ones whose website matches
    /// (with the rule of a browser fill), then the others. Only logins with a password.
    /// No secret value.
    fn platform_fill_list(&self, args: &Value) -> Result<Value, Refusal> {
        let args: DomainsArgs = Deserialize::deserialize(args)
            .map_err(|_| bad("The AutoFill list request is not valid."))?;
        if args.domains.len() > MAX_DOMAINS {
            return Err(bad("The AutoFill list request names too many websites."));
        }
        let pages: Vec<Page> = args
            .domains
            .iter()
            .filter_map(|text| service_page(text))
            .collect();
        let vault_id = platform_vault_id(self.vault()?)?;
        let logins = self.platform_logins()?;
        let mut matches = Vec::new();
        let mut others = Vec::new();
        for login in logins.iter().filter(|login| login.has_password) {
            let hit = pages.iter().any(|page| login_matches(login, page));
            let entry = json!({
                "id": login.id,
                "title": login.title,
                "username": login.username,
                "website": login.websites.first(),
                "has_totp": login.code_field.is_some(),
                "revision": login.revision,
                "has_passkey": login.has_passkey,
            });
            if hit {
                matches.push(entry);
            } else {
                others.push(entry);
            }
        }
        Ok(json!({ "matches": matches, "others": others, "vault_id": vault_id }))
    }

    /// The identities for the AutoFill list of macOS: the logins with a password, the
    /// passkeys, and the logins with a one-time password, once per host. No secret value.
    fn platform_identities(&self, args: &Value) -> Result<Value, Refusal> {
        let _: NoArgs = Deserialize::deserialize(args)
            .map_err(|_| bad("The identity request is not valid."))?;
        let vault = self.vault()?;
        let vault_id = platform_vault_id(vault)?;
        let logins = self.platform_logins()?;
        let mut identities = Vec::new();
        let mut totp = Vec::new();
        for login in &logins {
            for host in login_hosts(login) {
                if login.has_password {
                    identities.push(json!({
                        "id": login.id,
                        "username": login.username,
                        "host": host,
                    }));
                }
                if login.code_field.is_some() {
                    totp.push(json!({
                        "id": login.id,
                        "title": login.title,
                        "username": login.username,
                        "host": host,
                    }));
                }
            }
        }
        let passkeys: Vec<Value> = vault
            .all_passkeys()
            .map_err(|err| (err.code, err.message))?
            .iter()
            .map(|info| {
                json!({
                    "id": info.item_id,
                    "title": info.title,
                    "rp_id": info.rp_id,
                    "user_name": info.user_name,
                    "user_display_name": info.user_display_name,
                    "credential_id": webauthn::encode_bytes(&info.credential_id),
                    "user_handle": webauthn::encode_bytes(&info.user_handle),
                })
            })
            .collect();
        Ok(json!({
            "identities": identities, "passkeys": passkeys, "totp": totp, "vault_id": vault_id
        }))
    }

    /// The owner request of a password fill. A login without a password never fills.
    fn platform_fill(&self, rid: &str, args: &Value) -> Result<PlatformReply, Refusal> {
        let login = self.platform_login(args)?;
        let revision = Some(FillRevision::of(&login));
        if !login.has_password {
            return Err((
                "not_found",
                "This login has no password: it signs in with a passkey only.".to_owned(),
            ));
        }
        Ok(PlatformReply::Check(
            OwnerRequest::SystemFillLogin {
                rid: rid.to_owned(),
                item_id: login.id,
                item_name: login.title,
                username: login.username,
            },
            revision,
        ))
    }

    /// The owner request of a code fill: the first one-time password of the login.
    fn platform_code(&self, rid: &str, args: &Value) -> Result<PlatformReply, Refusal> {
        let login = self.platform_login(args)?;
        let revision = Some(FillRevision::of(&login));
        let Some(field) = login.code_field else {
            return Err((
                "not_found",
                "This login has no one-time password.".to_owned(),
            ));
        };
        Ok(PlatformReply::Check(
            OwnerRequest::SystemFillCode {
                rid: rid.to_owned(),
                item_id: login.id,
                item_name: login.title,
                field,
            },
            revision,
        ))
    }

    fn platform_login(&self, args: &Value) -> Result<SystemLogin, Refusal> {
        let args: ItemArgs = Deserialize::deserialize(args)
            .map_err(|_| bad("The AutoFill request is not valid."))?;
        let selection = args.selection.ok_or_else(stale_identity)?;
        let vault = self.vault()?;
        if selection.vault != platform_vault_id(vault)? {
            return Err(stale_identity());
        }
        let login = vault
            .system_login(args.id)
            .map_err(|err| (err.code, err.message))?
            .ok_or_else(stale_identity)?;
        if selection.service.is_some_and(|service| {
            !service_page(&service).is_some_and(|page| login_matches(&login, &page))
        }) {
            return Err(stale_identity());
        }
        Ok(login)
    }

    fn platform_logins(&self) -> Result<Vec<SystemLogin>, Refusal> {
        let vault = self.vault()?;
        let candidates = vault
            .with_vault(|v| v.search(""))
            .map_err(|err| (err.code, err.message))?
            .map_err(|err| ("refused", err.to_string()))?;
        let mut logins = Vec::new();
        for item in candidates {
            if item.kind == CredentialKind::Login
                && let Some(login) = vault
                    .system_login(item.id)
                    .map_err(|err| (err.code, err.message))?
            {
                logins.push(login);
            }
        }
        Ok(logins)
    }
}

fn platform_vault_id(vault: &OwnerWorker) -> Result<String, Refusal> {
    vault
        .with_vault(|v| {
            let identity = v.sync_identity()?;
            // Copies can share the sync ID. Bind the record to this file too.
            let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
            digest.update(identity.vault_id.as_bytes());
            digest.update(v.path().as_os_str().as_encoded_bytes());
            Ok::<_, crate::vault::VaultError>(crate::vault::to_hex(digest.finish().as_ref()))
        })
        .map_err(|err| (err.code, err.message))?
        .map_err(|err| ("refused", err.to_string()))
}

fn stale_identity() -> Refusal {
    ("not_found", "This AutoFill identity is out of date.".into())
}

fn login_matches(login: &SystemLogin, page: &Page) -> bool {
    login
        .websites
        .iter()
        .filter_map(|value| Website::parse(value))
        .any(|site| site.matches(page))
}

impl Host {
    #[cfg(feature = "desktop")]
    pub(crate) fn complete_platform_passkey(
        &mut self,
        action: &OwnerAction,
        proof: OwnerProof,
    ) -> Option<String> {
        let result = self
            .session
            .worker()
            .and_then(|mut vault| passkey_result(&mut vault, action, proof));
        let error = result.as_ref().err().map(|err| err.message.clone());
        self.platform.completion = Some(result);
        error
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn complete_platform_system_fill(
        &mut self,
        rid: &str,
        item_id: u64,
        title: &str,
        proof: OwnerProof,
    ) -> Option<String> {
        let result = self
            .session
            .worker()
            .and_then(|mut vault| password_result(&mut vault, rid, item_id, title, proof));
        let error = result.as_ref().err().map(|err| err.message.clone());
        self.platform.filled = Some(result);
        error
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn complete_platform_system_code(
        &mut self,
        rid: &str,
        item_id: u64,
        field: &str,
        proof: OwnerProof,
    ) -> Option<String> {
        let result = self
            .session
            .worker()
            .and_then(|mut vault| code_result(&mut vault, rid, item_id, field, proof));
        let error = result.as_ref().err().map(|err| err.message.clone());
        self.platform.filled = Some(result);
        error
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn answer_platform(
        &mut self,
        ticket: PlatformTicket,
    ) -> Option<Result<String, String>> {
        if let Some(filled) = self.platform.filled.take() {
            return answer_system_fill(ticket, filled, |item| {
                self.session.record_fill(item, SYSTEM_FILL_ORIGIN)
            });
        }
        answer_passkey(ticket, self.platform.completion.take())
    }
}

fn passkey_result(
    vault: &mut OwnerWorker,
    action: &OwnerAction,
    proof: OwnerProof,
) -> ModelResult<PasskeyDone> {
    match action {
        OwnerAction::SignPasskey { .. } => {
            vault.sign_passkey(action, proof).map(PasskeyDone::Signed)
        }
        _ => vault
            .create_passkey(action, proof)
            .map(PasskeyDone::Created),
    }
}

fn password_result(
    vault: &mut OwnerWorker,
    rid: &str,
    item: u64,
    title: &str,
    proof: OwnerProof,
) -> ModelResult<SystemFilled> {
    vault
        .system_fill(rid, item, title, proof)
        .map(|values| SystemFilled::Login {
            item,
            username: values.username,
            password: values.password,
        })
}

fn code_result(
    vault: &mut OwnerWorker,
    rid: &str,
    item: u64,
    field: &str,
    proof: OwnerProof,
) -> ModelResult<SystemFilled> {
    vault
        .system_code(rid, item, field, proof)
        .map(|code| SystemFilled::Code {
            item,
            digits: code.digits,
            remaining: code.left,
        })
}

/// Answer the request of a passed check and return its status, if any.
fn answer_passkey(
    ticket: PlatformTicket,
    result: Option<ModelResult<PasskeyDone>>,
) -> Option<Result<String, String>> {
    let stored = matches!(
        &result,
        Some(Ok(PasskeyDone::Signed(assertion))) if blob_written(assertion)
    );
    let (delivered, created) = match result {
        Some(Ok(PasskeyDone::Signed(assertion))) => {
            (ticket.ok(&PlatformAssertion::from(&assertion)), false)
        }
        Some(Ok(PasskeyDone::Created(created))) => (
            ticket.ok(&json!({
                "id": created.item_id,
                "credential_id": webauthn::encode_bytes(&created.credential_id),
                "attestation_object": webauthn::encode_bytes(&created.attestation_object),
            })),
            true,
        ),
        Some(Err(err)) => {
            let code = match err.code {
                "excluded" | "unsupported" => err.code,
                _ => "refused",
            };
            ticket.fail(code, &err.message);
            return None;
        }
        None => {
            ticket.fail("refused", "Apassy did not sign.");
            return None;
        }
    };
    Some(match (delivered, created) {
        (true, false) => Ok("You are signed in with a passkey from Apassy.".into()),
        (true, true) => Ok("The new passkey is saved in Apassy.".into()),
        // The write is in the vault before the answer goes: say so.
        (false, false) if stored => Err("macOS stopped waiting. Nothing was signed in. The data that was sent is stored with the passkey.".into()),
        (false, false) => Err("macOS stopped waiting. Nothing was signed in.".into()),
        (false, true) => Err("The new passkey is saved in Apassy, but macOS stopped waiting for it. Remove it in Apassy, or add the passkey again.".into()),
    })
}

/// Answer a passed AutoFill check, and record the fill in the history of the login:
/// the time and "macOS AutoFill", no value.
fn answer_system_fill(
    ticket: PlatformTicket,
    filled: ModelResult<SystemFilled>,
    record: impl FnOnce(u64) -> ModelResult<()>,
) -> Option<Result<String, String>> {
    #[derive(Serialize)]
    struct Login<'a> {
        username: &'a str,
        password: &'a str,
    }
    #[derive(Serialize)]
    struct Code<'a> {
        code: &'a str,
        remaining: u64,
    }
    let (item, delivered, what) = match &filled {
        Ok(SystemFilled::Login {
            item,
            username,
            password,
        }) => (
            *item,
            ticket.ok(&Login {
                username,
                password: password.as_str(),
            }),
            "The login",
        ),
        Ok(SystemFilled::Code {
            item,
            digits,
            remaining,
        }) => (
            *item,
            ticket.ok(&Code {
                code: digits.as_str(),
                remaining: *remaining,
            }),
            "The one-time code",
        ),
        Err(err) => {
            let code = match err.code {
                "not_found" | "no_code" => "not_found",
                _ => "refused",
            };
            ticket.fail(code, &err.message);
            return None;
        }
    };
    drop(filled);
    if !delivered {
        return Some(Err("macOS stopped waiting. Nothing was filled.".into()));
    }
    Some(match record(item) {
        Ok(()) => Ok(format!("{what} is filled with macOS AutoFill.")),
        Err(err) => Err(format!(
            "{what} is filled with macOS AutoFill, but the history did not save it: {}",
            err.message
        )),
    })
}

/// The page of a service identifier of macOS: a URL, or a bare domain (then `https`).
fn service_page(text: &str) -> Option<Page> {
    let text = text.trim();
    if text.contains("://") {
        Page::parse(text).ok()
    } else {
        Page::parse(&format!("https://{text}")).ok()
    }
}

/// The hosts of the websites of a login, once each, as `host` or `host:port`.
fn login_hosts(login: &SystemLogin) -> Vec<String> {
    let mut hosts: Vec<String> = Vec::new();
    for value in &login.websites {
        if Website::parse(value).is_none() {
            continue;
        }
        let rest = value
            .trim()
            .split_once("://")
            .map_or(value.trim(), |(_, rest)| rest);
        let Ok(page) = Page::parse(&format!("https://{rest}")) else {
            continue;
        };
        let origin = page.origin();
        let host = origin.trim_start_matches("https://").to_owned();
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

struct Intake {
    epoch: Option<[u8; 32]>,
    ticket: PlatformTicket,
    task: Task<Result<IntakeReply, Refusal>>,
}

#[allow(clippy::large_enum_variant)]
enum IntakeReply {
    Metadata(Zeroizing<Vec<u8>>, DeliveryFence),
    Check(OwnerRequest, Option<FillRevision>),
}

struct QueuedCheck {
    epoch: [u8; 32],
    ticket: PlatformTicket,
    request: OwnerRequest,
}

struct PendingCheck {
    epoch: [u8; 32],
    ticket: PlatformTicket,
    card: Card,
    stage: CheckStage,
}

struct Finishing {
    epoch: [u8; 32],
    task: Task<Option<u64>>,
}

#[allow(clippy::large_enum_variant)]
enum CheckStage {
    Reuse(Task<Option<OwnerProof>>),
    Card(CardTicket),
}

const CARD_SOURCE: &str = "autofill";
const BUSY: &str = "Another owner check is open in Apassy. Finish it, then try again.";

fn refuse_locked(ticket: PlatformTicket) {
    ticket.fail(
        "vault_locked",
        "Apassy is locked. Unlock it to use passkeys.",
    );
}

/// Take only the Host receiver. Bridge startup, vault work, and the owner
/// window's lifecycle probe run outside the Host mutex.
pub(super) fn service_tick(host: &mut Host) {
    if !host.platform.services {
        return;
    }
    poll_finishing(host);
    poll_check(host);
    poll_intake(host);
    if host
        .platform
        .queued_check
        .as_ref()
        .is_some_and(|check| !check.ticket.is_live())
    {
        host.platform.queued_check = None;
    }
    if host.platform.finishing.is_none()
        && let Some(QueuedCheck {
            epoch,
            ticket,
            request,
        }) = host.platform.queued_check.take()
    {
        if host.session.epoch() == Some(epoch) {
            begin_check(host, epoch, request, ticket);
        } else {
            refuse_locked(ticket);
        }
    }
    while host.platform.intake.is_none() && host.platform.queued_check.is_none() {
        let Some(event) = host.platform.messages(ServiceInbox::for_host, 1).next() else {
            break;
        };
        match event {
            PlatformMessage::Ready(socket) => host.platform.socket = Some(socket),
            PlatformMessage::Closed(why) => host.platform.closed(why),
            PlatformMessage::Request { op, args, ticket } => {
                let mut ticket = *ticket;
                if !ticket.is_live() {
                    continue;
                }
                ticket.notices = Some(host.notices().at_epoch());
                let epoch = host.session.epoch();
                let request = PlatformRequest(host.platform_worker());
                let rid = ticket.rid.clone();
                let task = Task::spawn_waking(&host.waker, Topic::Cards, move || {
                    match request.read(&op, &rid, args.value())? {
                        PlatformReply::Metadata(value) => {
                            let delivery = request
                                .vault()?
                                .with_vault(Vault::delivery_fence)
                                .map_err(|err| (err.code, err.message))?;
                            response_line(&rid, &Success::new(&value))
                                .map(|line| IntakeReply::Metadata(line, delivery))
                                .ok_or((
                                    "refused",
                                    "Apassy could not prepare the AutoFill list.".into(),
                                ))
                        }
                        PlatformReply::Check(request, login) => {
                            Ok(IntakeReply::Check(request, login))
                        }
                    }
                });
                host.platform.intake = Some(Intake {
                    epoch,
                    ticket,
                    task,
                });
            }
        }
    }
}

fn poll_finishing(host: &mut Host) {
    let Some(finishing) = host.platform.finishing.take() else {
        return;
    };
    match finishing.task.poll() {
        TaskPoll::Waiting => host.platform.finishing = Some(finishing),
        TaskPoll::Done(Some(item)) if host.session.epoch() == Some(finishing.epoch) => {
            host.session.item_changed_by_worker(item);
            (host.waker)(Topic::Items);
            (host.waker)(Topic::History);
        }
        TaskPoll::Done(_) | TaskPoll::Lost => {}
    }
}

fn finish_notice(notices: Option<NoticePoster>, message: Option<Result<String, String>>) {
    if let (Some(notices), Some(message)) = (notices, message) {
        match message {
            Ok(text) => notices.post(CARD_SOURCE, NoticeKind::Info, text),
            Err(text) => notices.post(CARD_SOURCE, NoticeKind::Warning, text),
        }
    }
}

fn poll_intake(host: &mut Host) {
    let Some(mut intake) = host.platform.intake.take() else {
        return;
    };
    if !intake.ticket.is_live() {
        return;
    }
    if host.session.epoch() != intake.epoch {
        refuse_locked(intake.ticket);
        return;
    }
    match intake.task.poll() {
        TaskPoll::Waiting => host.platform.intake = Some(intake),
        TaskPoll::Lost => {
            intake
                .ticket
                .fail("refused", "Apassy could not read the AutoFill request.");
        }
        TaskPoll::Done(Err((code, message))) => {
            intake.ticket.fail(code, &message);
        }
        TaskPoll::Done(Ok(IntakeReply::Metadata(line, delivery))) => {
            intake.ticket.vault_delivery = Some(delivery);
            intake.ticket.send_prepared(line, true);
        }
        TaskPoll::Done(Ok(IntakeReply::Check(request, login))) => {
            if let Some(epoch) = intake.epoch {
                intake.ticket.bind_login(login, host.session.shared_vault());
                if host.platform.finishing.is_some() && host.platform.check.is_none() {
                    host.platform.queued_check = Some(QueuedCheck {
                        epoch,
                        ticket: intake.ticket,
                        request,
                    });
                } else {
                    begin_check(host, epoch, request, intake.ticket);
                }
            } else {
                refuse_locked(intake.ticket);
            }
        }
    }
}

fn begin_check(host: &mut Host, epoch: [u8; 32], request: OwnerRequest, ticket: PlatformTicket) {
    if host.platform.check.is_some() || host.cards().is_busy() {
        ticket.fail("busy", BUSY);
        return;
    }
    if !ticket.is_live() {
        return;
    }
    let Some(action) = request
        .is_ready()
        .then(|| request.service_action())
        .flatten()
        .filter(|action| matches_ticket(action, &ticket.rid))
    else {
        ticket.fail("bad_request", "The AutoFill request is not ready.");
        return;
    };
    let card = Card {
        source: CARD_SOURCE,
        title: action.touch_id_title().to_owned(),
        facts: native_facts(&request, &action),
        fresh: action.needs_fresh_local_check(),
        deadline: ticket.deadline,
        peer_gone: Some(ticket.cancel.clone()),
        action,
    };
    let gate = host.owner_gate();
    let stage = if !card.fresh {
        let action = card.action.clone();
        let cancel = ticket.cancel.clone();
        let deadline = ticket.deadline;
        let task = Task::spawn_waking(&host.waker, Topic::Cards, move || {
            (!cancel.is_set() && Instant::now() < deadline)
                .then(|| gate.reuse_local(action, LocalWindowSource::AutoFill))
                .flatten()
        });
        CheckStage::Reuse(task)
    } else {
        CheckStage::Card(host.cards().post(card.clone()))
    };
    host.platform.check = Some(PendingCheck {
        epoch,
        ticket,
        card,
        stage,
    });
    (host.waker)(Topic::Cards);
}

fn native_facts(request: &OwnerRequest, action: &OwnerAction) -> Vec<String> {
    // CardDesk displays the relying party in the Origin row.
    let detail = match (request, action) {
        (
            OwnerRequest::SignPasskey {
                accounts, chosen, ..
            },
            OwnerAction::SignPasskey { extensions, .. },
        ) => {
            let account = &accounts[*chosen];
            let user = if account.user_name.is_empty() {
                &account.user_display_name
            } else {
                &account.user_name
            };
            let extra = PasskeyExtras::of(extensions).sentences();
            format!(
                "macOS asks to sign in as {} with the passkey of the login \"{}\".{extra}",
                page_text(user),
                page_text(&account.item_name)
            )
        }
        (
            OwnerRequest::CreatePasskey {
                user_name,
                user_display_name,
                attach_name,
                target,
                ..
            },
            _,
        ) => {
            let user = if user_name.is_empty() {
                user_display_name
            } else {
                user_name
            };
            let place = match (attach_name, target) {
                (Some(name), _) => format!("in the login \"{}\"", page_text(name)),
                (None, PasskeyTarget::NewItem { title }) => {
                    format!("as the new login \"{}\"", page_text(title))
                }
                (None, PasskeyTarget::Attach { .. }) => "in a login".into(),
            };
            format!(
                "macOS asks to create a passkey for {} and save it {place}.",
                page_text(user)
            )
        }
        _ => {
            return request
                .service_reason()
                .map(|reason| match reason.strip_suffix("click Cancel.") {
                    Some(prefix) => format!("{prefix}click Deny."),
                    None => reason,
                })
                .into_iter()
                .collect();
        }
    };
    vec![
        detail,
        "If you did not ask for it just now, click Deny.".into(),
    ]
}

fn matches_ticket(action: &OwnerAction, ticket_rid: &str) -> bool {
    match action {
        OwnerAction::FillSystemLogin { rid, .. }
        | OwnerAction::FillSystemCode { rid, .. }
        | OwnerAction::SignPasskey {
            rid, origin: None, ..
        }
        | OwnerAction::CreatePasskey {
            rid, origin: None, ..
        } => rid == ticket_rid,
        _ => false,
    }
}

fn poll_check(host: &mut Host) {
    let Some(mut pending) = host.platform.check.take() else {
        return;
    };
    let end = if !pending.ticket.is_live() {
        // The socket ticket and card share the deadline and PeerGone flag.
        (host.waker)(Topic::Cards);
        return;
    } else if host.session.epoch() != Some(pending.epoch) {
        Some(CardEnd::Locked)
    } else {
        match &mut pending.stage {
            CheckStage::Reuse(task) => match task.poll() {
                TaskPoll::Waiting => None,
                _ if host.cards().is_busy() => Some(CardEnd::Busy),
                TaskPoll::Done(Some(proof)) => Some(CardEnd::Passed(proof)),
                TaskPoll::Done(None) | TaskPoll::Lost => {
                    pending.stage = CheckStage::Card(host.cards().post(pending.card.clone()));
                    (host.waker)(Topic::Cards);
                    None
                }
            },
            CheckStage::Card(ticket) => ticket.try_take(),
        }
    };
    let Some(end) = end else {
        host.platform.check = Some(pending);
        return;
    };
    (host.waker)(Topic::Cards);
    match end {
        CardEnd::Passed(proof) => finish_check(host, pending, proof),
        CardEnd::Denied | CardEnd::Expired | CardEnd::PeerGone => {
            // Dropping the ticket sends the same cancellation as closing the egui check.
        }
        CardEnd::Locked => refuse_locked(pending.ticket),
        CardEnd::Busy => {
            pending.ticket.fail("busy", BUSY);
        }
    }
}

fn finish_check(host: &mut Host, pending: PendingCheck, proof: OwnerProof) {
    let PendingCheck {
        epoch,
        mut ticket,
        card,
        ..
    } = pending;
    if !ticket.is_live() {
        return;
    }
    if host.session.epoch() != Some(epoch) {
        refuse_locked(ticket);
        return;
    }
    if !matches_ticket(&card.action, &ticket.rid) {
        ticket.fail(
            "refused",
            "The owner check no longer authorizes this AutoFill request.",
        );
        return;
    }
    let Ok(mut vault) = host.session.worker() else {
        refuse_locked(ticket);
        return;
    };
    ticket.delivery_fence = Some(proof.delivery_fence(host.session.shared_vault()));
    let wake = host.waker.clone();
    let task = Task::spawn_waking(&host.waker, Topic::Cards, move || {
        // The worker has the checked epoch. Every Vault call checks it again
        // while it holds the vault slot, and consumes proof for the exact action.
        if !ticket.is_live() {
            return None;
        }
        let Ok((delivery_epoch, delivery)) = vault.with_vault(|v| (v.epoch(), v.delivery_fence()))
        else {
            refuse_locked(ticket);
            return None;
        };
        debug_assert_eq!(epoch, delivery_epoch);
        ticket.vault_delivery = Some(delivery);
        let notices = ticket.notices.take();
        let record = |vault: &mut OwnerWorker, item| {
            vault.record_fill(item, SYSTEM_FILL_ORIGIN)?;
            wake(Topic::History);
            Ok(())
        };
        let (changed, message) = match &card.action {
            OwnerAction::FillSystemLogin {
                rid,
                item_id,
                login,
            } => {
                let filled = password_result(&mut vault, rid, *item_id, login, proof);
                (
                    None,
                    answer_system_fill(ticket, filled, |item| record(&mut vault, item)),
                )
            }
            OwnerAction::FillSystemCode {
                rid,
                item_id,
                field,
            } => {
                let filled = code_result(&mut vault, rid, *item_id, field, proof);
                (
                    None,
                    answer_system_fill(ticket, filled, |item| record(&mut vault, item)),
                )
            }
            action @ (OwnerAction::SignPasskey { .. } | OwnerAction::CreatePasskey { .. }) => {
                let result = passkey_result(&mut vault, action, proof);
                let changed = match (&result, action) {
                    (Ok(PasskeyDone::Created(created)), _) => Some(created.item_id),
                    (
                        Ok(PasskeyDone::Signed(assertion)),
                        OwnerAction::SignPasskey { item_id, .. },
                    ) if blob_written(assertion) => Some(*item_id),
                    _ => None,
                };
                (changed, answer_passkey(ticket, Some(result)))
            }
            _ => unreachable!("checked AutoFill action"),
        };
        finish_notice(notices, message);
        changed
    });
    host.platform.finishing = Some(Finishing { epoch, task });
}

/// Owns the decoded bridge payload until request validation ends.
pub(crate) struct RequestArgs(Value);

impl RequestArgs {
    pub(crate) fn new(value: Value) -> Self {
        Self(value)
    }

    pub(crate) fn value(&self) -> &Value {
        &self.0
    }
}

impl Drop for RequestArgs {
    fn drop(&mut self) {
        erase_arguments(&mut self.0);
    }
}

#[cfg(test)]
impl std::fmt::Debug for RequestArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestArgs(..)")
    }
}

#[cfg(test)]
impl PartialEq<Value> for RequestArgs {
    fn eq(&self, other: &Value) -> bool {
        &self.0 == other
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

impl Drop for Bridge {
    fn drop(&mut self) {
        for gone in self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            gone.set();
        }
        let _ = self
            .out
            .send(Out::Line(json_line(&json!({ "type": "shutdown" }))));
        let _ = self.out.send(Out::Stop);
        let _ = self.stop.send(());
    }
}

/// Give the child to its reaper at startup. Drop can then end the process even
/// if thread creation fails at shutdown or a pipe writer is blocked.
fn watch_bridge(mut child: Child) -> Result<Sender<()>, String> {
    let (send_child, receive_child) = mpsc::channel::<Child>();
    let (stop, stopped) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("apassy-bridge-reap".to_owned())
        .spawn(move || {
            let Ok(mut child) = receive_child.recv() else {
                return;
            };
            let _ = stopped.recv();
            let start = Instant::now();
            while start.elapsed() < STOP_GRACE {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            kill_bridge(&mut child);
        });
    if let Err(err) = spawned {
        kill_bridge(&mut child);
        return Err(format!("the credential bridge cannot be supervised: {err}"));
    }
    if let Err(mpsc::SendError(mut child)) = send_child.send(child) {
        kill_bridge(&mut child);
        return Err("the credential bridge cannot be supervised.".into());
    }
    Ok(stop)
}

fn kill_bridge(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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
pub(crate) struct PlatformTicket {
    pub(crate) delivery_fence: Option<crate::broker::approvals::OwnerDeliveryFence>,
    vault_delivery: Option<DeliveryFence>,
    login: Option<(FillRevision, SharedVault)>,
    notices: Option<NoticePoster>,
    pub(crate) rid: String,
    out: Option<Sender<Out>>,
    cancel: PeerGone,
    deadline: Instant,
    waiting: Option<Waiting>,
    #[cfg(test)]
    before_handover: Option<Box<dyn FnOnce() + Send>>,
}

impl PlatformTicket {
    pub(crate) fn new(
        rid: String,
        out: Sender<Out>,
        cancel: PeerGone,
        deadline: Instant,
        waiting: Option<Waiting>,
    ) -> Self {
        Self {
            rid,
            delivery_fence: None,
            vault_delivery: None,
            login: None,
            notices: None,
            out: Some(out),
            cancel,
            deadline,
            waiting,
            #[cfg(test)]
            before_handover: None,
        }
    }

    fn bind_login(&mut self, login: Option<FillRevision>, vault: SharedVault) {
        self.login = login.map(|login| (login, vault));
    }

    /// A ticket whose lines go to the returned receiver, for tests.
    #[cfg(test)]
    pub(crate) fn for_test(rid: &str) -> (Self, PeerGone, Receiver<Out>) {
        let (out, lines) = mpsc::channel();
        let cancel = PeerGone::default();
        (
            Self::new(
                rid.to_owned(),
                out,
                cancel.clone(),
                Instant::now() + REQUEST_TIME,
                None,
            ),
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
        if !self.is_live() {
            return false;
        }
        self.answer(&Success::new(result), true)
    }

    /// Send `{"ok":false,"error":{…}}`, with the error code that the extension knows.
    pub(crate) fn fail(mut self, code: &str, message: &str) -> bool {
        self.answer(&error_body(native_code(code), message), false)
    }

    fn answer(&mut self, result: &impl Serialize, success: bool) -> bool {
        response_line(&self.rid, result).is_some_and(|line| self.send_prepared(line, success))
    }

    fn send_prepared(&mut self, line: Zeroizing<Vec<u8>>, success: bool) -> bool {
        // A window can revoke while Rust prepares the response. Probe before
        // taking the waiting lock so the reader can still mark a hang-up.
        if success && self.delivery_fence.as_ref().is_some_and(|f| !f.valid()) {
            return false;
        }
        #[cfg(test)]
        if success && let Some(pause) = self.before_handover.take() {
            pause();
        }
        // A login edit can invalidate a previously matched service. Keep the
        // revision stable until the answer enters the bridge writer's channel.
        let login = success.then(|| self.login.take()).flatten();
        let _slot = if let Some((revision, vault)) = &login {
            let slot = vault.lock().unwrap_or_else(PoisonError::into_inner);
            if !slot.as_ref().is_some_and(|v| revision.matches(v)) {
                drop(slot);
                let (code, message) = stale_identity();
                self.answer(&error_body(code, &message), false);
                return false;
            }
            Some(slot)
        } else {
            None
        };
        if success && let Some(delivery) = self.vault_delivery.take() {
            return delivery
                .deliver(|| self.enqueue(line, success))
                .unwrap_or(false);
        }
        self.enqueue(line, success)
    }

    fn enqueue(&mut self, line: Zeroizing<Vec<u8>>, success: bool) -> bool {
        let mut waiting = self
            .waiting
            .as_ref()
            .map(|waiting| waiting.lock().unwrap_or_else(PoisonError::into_inner));
        if success && !self.is_live() {
            return false;
        }
        let Some(out) = self.out.take() else {
            return false;
        };
        let delivered = out.send(Out::Line(line)).is_ok() && !self.cancel.is_set();
        if let Some(waiting) = &mut waiting {
            waiting.remove(&self.rid);
        }
        delivered
    }
}

#[derive(Serialize)]
struct Success<'a, T> {
    ok: bool,
    result: &'a T,
}

impl<'a, T> Success<'a, T> {
    fn new(result: &'a T) -> Self {
        Self { ok: true, result }
    }
}

fn response_line(rid: &str, result: &impl Serialize) -> Option<Zeroizing<Vec<u8>>> {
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
        rid,
        result,
    };
    serde_json::to_writer(&mut *line, &response).ok()?;
    line.push(b'\n');
    Some(line)
}

impl Drop for PlatformTicket {
    fn drop(&mut self) {
        if self.out.is_some() {
            self.answer(
                &error_body(
                    "cancelled",
                    "The owner check closed before it passed. Nothing was signed.",
                ),
                false,
            );
        }
    }
}

/// The error code of the app as the extension reads it (`ProviderWire.swift`).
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
enum PlatformLargeBlob {
    Data {
        #[serde(serialize_with = "secret_text")]
        data: Zeroizing<String>,
    },
    Written {
        written: bool,
    },
}

fn secret_text<S: serde::Serializer>(
    value: &Zeroizing<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value)
}

fn optional_secret_text<S: serde::Serializer>(
    value: &Option<Zeroizing<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(text) => serializer.serialize_str(text),
        None => serializer.serialize_none(),
    }
}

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
        kill_bridge(&mut child);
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
        kill_bridge(&mut child);
        return Err(format!("the credential bridge did not start: {err}"));
    }
    let stop = watch_bridge(child)?;
    Ok(Bridge {
        stop,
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
        args: RequestArgs,
        peer: Value,
    },
    Cancel(String),
    Fatal(String),
}

/// Parse one line of the bridge strictly. `None`: not the protocol.
fn parse_line(bytes: &[u8]) -> Option<Line> {
    let mut raw = RequestArgs::new(serde_json::from_slice(bytes).ok()?);
    let Value::Object(line) = &mut raw.0 else {
        return None;
    };
    let kind = line.get("type")?.as_str()?.to_owned();
    match kind.as_str() {
        "ready" if exact(line, &["socket", "type", "v"]) => {
            Some(Line::Ready(line.get("socket")?.as_str()?.to_owned()))
        }
        "request"
            if exact(
                line,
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
            let mut args = RequestArgs::new(line.remove("payload")?);
            let mut op = RequestArgs::new(args.0.as_object_mut()?.remove("op")?);
            let Value::String(op) = &mut op.0 else {
                return None;
            };
            Some(Line::Request {
                rid,
                op: std::mem::take(op),
                args,
                peer,
            })
        }
        "cancel" if exact(line, &["reason", "rid", "type", "v"]) => {
            line.get("reason")?.as_str()?;
            let rid = line.get("rid")?.as_str().filter(|rid| is_rid(rid))?;
            Some(Line::Cancel(rid.to_owned()))
        }
        "error" if exact(line, &["code", "message", "type", "v"]) => {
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
            Ok(len) if len <= MAX_LINE_BYTES && bytes.last() == Some(&b'\n') => {}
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
                let cancel = RequestWait {
                    gone: PeerGone::default(),
                    deadline: Instant::now() + REQUEST_TIME,
                };
                table.insert(rid.clone(), cancel.gone.clone());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::approvals::{
        CheckMethod, OwnerCheck, OwnerFrequency, owner_window::LifecycleProbe,
    };
    use crate::host::cards::{CardAnswer, CardDesk};
    use crate::host::owner_prompt::{OwnerPrompt, OwnerPromptEvent, PromptOutcome};
    use crate::vault::{Field, ItemDraft, SecretValue};
    use std::sync::atomic::{AtomicBool, Ordering};

    const PASS: &str = "synthetic platform passphrase";
    const RP: &str = "login.example.test";
    const RID: &str = "A1B2C3D4-0000-4000-8000-000000000001";
    const RID2: &str = "A1B2C3D4-0000-4000-8000-000000000002";
    const WAIT: Duration = Duration::from_secs(8);

    fn host(dir: &Path) -> Host {
        let mut host = Host::idle();
        host.session
            .create_file(&dir.join("platform.apassy"), PASS)
            .unwrap();
        host.session.unlock(PASS).unwrap();
        host.cards().set_epoch(host.session.epoch());
        host.notices().set_epoch(host.session.epoch());
        host
    }

    fn register(host: &Host) -> OwnerRequest {
        let args = json!({
            "rp_id": RP, "user_name": "Synthetic", "user_handle": "AQ==",
            "client_data_hash": webauthn::encode_bytes(&[9; 32]),
        });
        let result = PlatformRequest(host.platform_worker()).read("passkey_register", RID, &args);
        let Ok(PlatformReply::Check(request, _)) = result else {
            panic!("The registration request did not pass validation.");
        };
        request
    }

    fn login(host: &Host) -> u64 {
        host.session
            .with_vault(|vault| {
                vault
                    .add(ItemDraft {
                        title: "Test login".into(),
                        kind: CredentialKind::Login,
                        notes: String::new(),
                        tags: Vec::new(),
                        fields: vec![
                            Field {
                                name: "website".into(),
                                value: SecretValue::new(format!("https://{RP}")),
                                secret: false,
                            },
                            Field {
                                name: "username".into(),
                                value: SecretValue::new("test account".into()),
                                secret: false,
                            },
                            Field {
                                name: "password".into(),
                                value: SecretValue::new("synthetic password".into()),
                                secret: true,
                            },
                        ],
                    })
                    .unwrap()
                    .id
            })
            .unwrap()
    }

    fn fill_request(
        host: &Host,
        rid: &str,
        item: u64,
        mut ticket: PlatformTicket,
    ) -> (OwnerRequest, PlatformTicket) {
        let worker = host.platform_worker().unwrap();
        let id = platform_vault_id(&worker).unwrap();
        let args = json!({"id":item, "selection":{"vault":id, "service":RP}});
        let result = PlatformRequest(Ok(worker)).read("autofill_credential", rid, &args);
        let Ok(PlatformReply::Check(request, login)) = result else {
            panic!("The fill request did not pass validation.");
        };
        ticket.bind_login(login, host.session.shared_vault());
        (request, ticket)
    }

    fn until<T>(mut read: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(value) = read() {
                return value;
            }
            assert!(Instant::now() < end, "Expected an AutoFill event.");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait_for_finishing(host: &mut Host) {
        // The reply can arrive before the worker finishes history and notices.
        until(|| {
            poll_finishing(host);
            host.platform.finishing.is_none().then_some(())
        });
    }

    fn panel(host: &Host) -> (CardDesk, Arc<OwnerPrompt>, Receiver<Value>) {
        let (send, events) = mpsc::channel();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            move |event: OwnerPromptEvent<'_>| {
                let _ = send.send(serde_json::to_value(event).unwrap());
            },
        )));
        (CardDesk::attach_panel(host, prompt.clone()), prompt, events)
    }

    #[test]
    fn platform_deferred_card_approval_opens_the_window_for_the_next_fill() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = host(dir.path());
        let item = login(&host);
        let epoch = host.session.epoch().unwrap();
        let window = &host.session.owner_window;
        window.configure(OwnerFrequency::FiveMinutes);
        window.observe(true);
        assert!(!window.covers(epoch));
        let (desk, prompt, events) = panel(&host);

        let (ticket, _, first) = PlatformTicket::for_test(RID);
        let (request, ticket) = fill_request(&host, RID, item, ticket);
        begin_check(&mut host, epoch, request, ticket);
        let card = until(|| {
            poll_check(&mut host);
            serde_json::to_value(desk.snapshot()).unwrap()["questions"][0]["id"].as_u64()
        });
        desk.answer(host.owner_gate(), card, CardAnswer::Allow)
            .unwrap();
        let check = events.recv_timeout(WAIT).unwrap();
        assert_eq!(check["subject"], "card");
        assert!(prompt.finish(check["check_id"].as_str().unwrap(), PromptOutcome::Passed));
        let answer = until(|| {
            poll_check(&mut host);
            poll_finishing(&mut host);
            first.try_recv().ok()
        });
        assert_eq!(reply(answer)["result"]["ok"], true);
        assert!(host.session.owner_window.covers(epoch));
        wait_for_finishing(&mut host);

        let (ticket, _, second) = PlatformTicket::for_test(RID2);
        let (request, ticket) = fill_request(&host, RID2, item, ticket);
        begin_check(&mut host, epoch, request, ticket);
        let answer = until(|| {
            poll_check(&mut host);
            assert_eq!(
                serde_json::to_value(desk.snapshot()).unwrap()["questions"],
                json!([])
            );
            second.try_recv().ok()
        });
        assert_eq!(reply(answer)["result"]["ok"], true);
        assert!(events.try_recv().is_err());
        wait_for_finishing(&mut host);
    }

    #[test]
    fn platform_fill_interrupts_an_automatic_question_check() {
        use crate::broker::approvals::{ApprovalOutcome, PendingRun, QuestionInfo};
        use crate::host::engine::BrokerState;
        use crate::host::questions::{AnswerRequest, QuestionAnswer, QuestionDesk};

        // The broker refuses a socket directory that other users can read.
        let dir = tempfile::Builder::new()
            .prefix("autofill-question-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let mut host = host(dir.path());
        let item = login(&host);
        let epoch = host.session.epoch().unwrap();
        let pin = crate::net::Pin::of_certificate(b"synthetic AutoFill test");
        let tls = crate::broker::http::TlsClient::pinned(&pin).unwrap();
        let broker = crate::broker::start_with(
            host.session.shared_vault(),
            &dir.path().join("broker.sock"),
            crate::broker::BrokerOptions {
                transcript_roots: Vec::new(),
                ..crate::broker::BrokerOptions::with_tls(tls)
            },
        )
        .unwrap();
        host.broker = BrokerState::Running(broker);
        let (desk, prompt, events) = panel(&host);
        let questions = QuestionDesk::new(&host, prompt.clone());
        let queue = host.approvals().unwrap();
        let run = PendingRun {
            id: 0,
            agent: "Synthetic agent".into(),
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
        };
        let waiting = queue.clone();
        let waiter = std::thread::spawn(move || waiting.wait_for(run, WAIT, || true));
        let question = until(|| {
            questions.questions(&host)["questions"]
                .as_array()?
                .first()
                .cloned()
        });
        let run_id = question["id"].as_u64().unwrap();
        questions
            .answer(
                &host,
                AnswerRequest {
                    id: run_id,
                    view: question["view"].as_str().unwrap(),
                    answer: QuestionAnswer::Once,
                    scope: None,
                    automatic: true,
                    item: None,
                    values: Vec::new(),
                },
            )
            .unwrap();
        let automatic = events.recv_timeout(WAIT).unwrap();
        assert_eq!(automatic["subject"], "question");

        let (ticket, _, lines) = PlatformTicket::for_test(RID);
        let (request, ticket) = fill_request(&host, RID, item, ticket);
        begin_check(&mut host, epoch, request, ticket);
        let card = until(|| {
            poll_check(&mut host);
            assert!(
                lines.try_recv().is_err(),
                "The fill must wait for an owner check."
            );
            let snapshot = serde_json::to_value(desk.snapshot()).unwrap();
            let id = snapshot["questions"][0]["id"].as_u64()?;
            assert_eq!(snapshot["questions"][0]["source"], "autofill");
            assert_eq!(snapshot["interrupted_run"], run_id);
            Some(id)
        });
        let cancelled = events.recv_timeout(WAIT).unwrap();
        assert_eq!(cancelled["type"], "cancel");
        assert_eq!(cancelled["check_id"], automatic["check_id"]);
        desk.answer(host.owner_gate(), card, CardAnswer::Allow)
            .unwrap();
        let fill = events.recv_timeout(WAIT).unwrap();
        assert_eq!(fill["subject"], "card");
        assert!(prompt.finish(fill["check_id"].as_str().unwrap(), PromptOutcome::Passed));
        let response = until(|| {
            poll_check(&mut host);
            lines.try_recv().ok()
        });
        assert_eq!(reply(response)["result"]["ok"], true);
        assert_eq!(queue.pending().len(), 1);
        questions.shutdown();
        queue.invalidate_all();
        assert_eq!(waiter.join().unwrap(), ApprovalOutcome::Invalidated);
        wait_for_finishing(&mut host);
    }

    fn reply(line: Out) -> Value {
        let Out::Line(bytes) = line else {
            panic!("Expected a bridge reply.");
        };
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn platform_registration_reuses_the_owner_window_without_holding_host() {
        let dir = tempfile::tempdir().unwrap();
        let host = Mutex::new(host(dir.path()));
        let (entered_tx, entered) = mpsc::channel();
        let (release, release_rx) = mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let pause_probe = Arc::new(AtomicBool::new(false));
        let (ticket, _, lines) = PlatformTicket::for_test(RID);
        {
            let mut host = host.lock().unwrap();
            let epoch = host.session.epoch().unwrap();
            let window = &host.session.owner_window;
            let pause_on_worker = Arc::clone(&pause_probe);
            window.set_probe(LifecycleProbe(Arc::new(move || {
                if pause_on_worker.swap(false, Ordering::SeqCst) {
                    entered_tx.send(()).unwrap();
                    return release_rx.lock().unwrap().recv_timeout(WAIT).is_ok();
                }
                true
            })));
            window.configure(OwnerFrequency::UntilLock);
            window.observe(true);
            window.seed(epoch, CheckMethod::Passphrase, window.generation());
            pause_probe.store(true, Ordering::SeqCst);
            let request = register(&host);
            begin_check(&mut host, epoch, request, ticket);
        }
        entered.recv_timeout(WAIT).unwrap();
        let session = host
            .try_lock()
            .expect("The lifecycle probe must leave Host available.");
        assert!(!session.session.is_locked());
        drop(session);
        release.send(()).unwrap();

        let deadline = Instant::now() + WAIT;
        let line = loop {
            poll_check(&mut host.lock().unwrap());
            if let Ok(line) = lines.try_recv() {
                break line;
            }
            assert!(
                Instant::now() < deadline,
                "No reply arrived for the registration."
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        let response = reply(line);
        assert_eq!(
            response["result"]["ok"], true,
            "{}",
            response["result"]["error"]["code"]
        );
        let mut host = host.lock().unwrap();
        assert_eq!(host.session.passkeys_for(RP, &[]).unwrap().len(), 1);
        wait_for_finishing(&mut host);
    }

    #[test]
    fn platform_drops_a_proof_for_an_expired_ticket() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = host(dir.path());
        let epoch = host.session.epoch().unwrap();
        let action = register(&host).service_action().unwrap();
        let proof = host
            .owner_gate()
            .authorize(
                action.clone(),
                OwnerCheck::Passphrase(PASS.to_owned().into()),
            )
            .unwrap();
        let (mut ticket, gone, lines) = PlatformTicket::for_test(RID);
        ticket.age();
        let card = Card {
            source: CARD_SOURCE,
            title: action.touch_id_title().into(),
            facts: vec![],
            fresh: false,
            deadline: ticket.deadline,
            peer_gone: Some(gone),
            action,
        };
        host.platform.check = Some(PendingCheck {
            epoch,
            ticket,
            card,
            stage: CheckStage::Reuse(Task::ready(Some(proof))),
        });
        poll_check(&mut host);
        assert!(host.platform.check.is_none());
        assert_eq!(
            reply(lines.try_recv().unwrap())["result"]["error"]["code"],
            "cancelled"
        );
        assert!(host.session.passkeys_for(RP, &[]).unwrap().is_empty());
    }

    #[test]
    fn platform_waits_for_history_before_the_next_fill() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = host(dir.path());
        host.platform.services = true;
        let (desk, _, _) = panel(&host);
        let epoch = host.session.epoch().unwrap();
        let item = login(&host);
        let (resume, history) = mpsc::channel();
        host.platform.finishing = Some(Finishing {
            epoch,
            task: Task::spawn_with(None, move || {
                history.recv_timeout(WAIT).unwrap();
                None
            }),
        });
        let (ticket, _, lines) = PlatformTicket::for_test(RID);
        let (request, ticket) = fill_request(&host, RID, item, ticket);
        host.platform.intake = Some(Intake {
            epoch: Some(epoch),
            ticket,
            task: Task::ready(Ok(IntakeReply::Check(request, None))),
        });
        service_tick(&mut host);
        assert!(host.platform.queued_check.is_some());
        assert!(lines.try_recv().is_err());
        resume.send(()).unwrap();
        until(|| {
            service_tick(&mut host);
            serde_json::to_value(desk.snapshot()).unwrap()["questions"][0]["id"].as_u64()
        });
        assert!(host.platform.queued_check.is_none());
    }

    #[test]
    fn platform_refuses_late_delivery_and_keeps_notices_in_the_original_session() {
        for action in ["lock", "switch", "quit", "peer"] {
            let dir = tempfile::tempdir().unwrap();
            let mut host = host(dir.path());
            let epoch = host.session.epoch().unwrap();
            let request = register(&host);
            let owner_action = request.service_action().unwrap();
            let proof = host
                .owner_gate()
                .authorize(
                    owner_action.clone(),
                    OwnerCheck::Passphrase(PASS.to_owned().into()),
                )
                .unwrap();
            let (mut ticket, gone, lines) = PlatformTicket::for_test(RID);
            let (ready, handover) = mpsc::channel();
            let (resume, go) = mpsc::channel();
            ticket.notices = Some(host.notices().at_epoch());
            ticket.before_handover = Some(Box::new(move || {
                ready.send(()).unwrap();
                go.recv_timeout(WAIT).unwrap();
            }));
            let card = Card {
                source: CARD_SOURCE,
                title: owner_action.touch_id_title().into(),
                facts: vec![],
                fresh: false,
                deadline: ticket.deadline,
                peer_gone: Some(gone.clone()),
                action: owner_action,
            };
            finish_check(
                &mut host,
                PendingCheck {
                    epoch,
                    ticket,
                    card,
                    stage: CheckStage::Reuse(Task::ready(None)),
                },
                proof,
            );
            handover.recv_timeout(WAIT).unwrap();
            match action {
                "lock" => {
                    host.lock().unwrap();
                    host.session.unlock(PASS).unwrap();
                }
                "switch" => {
                    let path = dir.path().join("another.apassy");
                    Vault::create(&path, PASS).unwrap();
                    host.session.open_file(&path).unwrap();
                    host.session.unlock(PASS).unwrap();
                }
                "quit" => host.shutdown(),
                "peer" => gone.set(),
                _ => unreachable!(),
            }
            host.notices().set_epoch(host.session.epoch());
            resume.send(()).unwrap();
            let response = reply(lines.recv_timeout(WAIT).unwrap());
            assert_eq!(response["result"]["error"]["code"], "cancelled", "{action}");
            assert!(response["result"].get("result").is_none());
            wait_for_finishing(&mut host);
            let notices = host.notices().list();
            if action == "peer" {
                assert_eq!(host.session.passkeys_for(RP, &[]).unwrap().len(), 1);
                assert_eq!(notices.len(), 1);
                assert_eq!(notices[0].source, "autofill");
                assert_eq!(notices[0].kind, NoticeKind::Warning);
                assert!(
                    notices[0]
                        .text
                        .contains("saved in Apassy, but macOS stopped waiting")
                );
            } else {
                assert!(notices.is_empty(), "{action}");
            }
        }
    }

    #[test]
    fn platform_reports_a_failed_history_write() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let (ticket, _, lines) = PlatformTicket::for_test(RID);
        let filled = SystemFilled::Login {
            item: 1,
            username: "test account".into(),
            password: Zeroizing::new("synthetic password".into()),
        };
        let message = answer_system_fill(ticket, Ok(filled), |_| {
            Err(ModelError {
                code: "storage",
                message: "The vault storage write failed.".into(),
            })
        });
        assert_eq!(reply(lines.try_recv().unwrap())["result"]["ok"], true);
        finish_notice(Some(host.notices().at_epoch()), message);
        let notices = host.notices().list();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, NoticeKind::Warning);
        assert!(notices[0].text.contains("the history did not save it"));
    }

    #[test]
    fn platform_owner_window_revocation_refuses_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = host(dir.path());
        let epoch = host.session.epoch().unwrap();
        let window = host.session.owner_window.clone();
        let (reach, probing) = mpsc::channel();
        let (resume, proceed) = mpsc::channel();
        let proceed = Mutex::new(proceed);
        let countdown = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe_count = countdown.clone();
        window.set_probe(LifecycleProbe(Arc::new(move || {
            if probe_count.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                == Ok(1)
            {
                reach.send(()).unwrap();
                return proceed.lock().unwrap().recv_timeout(WAIT).is_ok();
            }
            true
        })));
        window.configure(OwnerFrequency::UntilLock);
        window.observe(true);
        window.seed(epoch, CheckMethod::Passphrase, window.generation());
        let item = login(&host);
        let (ticket, _, lines) = PlatformTicket::for_test(RID);
        let (request, ticket) = fill_request(&host, RID, item, ticket);
        // Reuse, action check, then delivery check.
        countdown.store(3, Ordering::SeqCst);
        begin_check(&mut host, epoch, request, ticket);
        until(|| {
            poll_check(&mut host);
            host.platform.finishing.is_some().then_some(())
        });
        probing.recv_timeout(WAIT).unwrap();
        window.invalidate();
        resume.send(()).unwrap();
        let response = reply(lines.recv_timeout(WAIT).unwrap());
        assert_eq!(response["result"]["error"]["code"], "cancelled");
        assert!(response["result"].get("result").is_none());
        wait_for_finishing(&mut host);
        let history = host.session.item_events(item, 10).unwrap();
        assert!(
            !history
                .iter()
                .any(|entry| entry.detail.contains(SYSTEM_FILL_ORIGIN))
        );
    }

    #[test]
    fn platform_wrong_service_does_not_use_the_open_owner_window() {
        let dir = tempfile::tempdir().unwrap();
        let host = host(dir.path());
        let item = login(&host);
        let epoch = host.session.epoch().unwrap();
        let window = &host.session.owner_window;
        window.configure(OwnerFrequency::UntilLock);
        window.observe(true);
        window.seed(epoch, CheckMethod::Passphrase, window.generation());
        assert!(window.covers(epoch));
        let worker = host.platform_worker().unwrap();
        let id = platform_vault_id(&worker).unwrap();
        let args = json!({
            "id": item, "selection": {"vault": id, "service": "https://other.example.test"}
        });
        let request = PlatformRequest(Ok(worker));
        assert!(matches!(
            request.read("autofill_credential", RID, &args),
            Err(("not_found", _))
        ));
    }

    #[test]
    fn platform_locked_vault_refuses_identity_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut host = host(dir.path());
        let epoch = host.session.epoch();
        let item = login(&host);
        let (ticket, _, lines) = PlatformTicket::for_test(RID);
        let read =
            PlatformRequest(host.platform_worker()).read("credential_identities", RID, &json!({}));
        let Ok(PlatformReply::Metadata(identities)) = read else {
            panic!("Expected an identity list.");
        };
        assert_eq!(identities["identities"][0]["id"], item);
        let line = response_line(RID, &Success::new(&identities)).unwrap();
        let delivery = host.session.with_vault(|v| v.delivery_fence()).unwrap();
        host.platform.intake = Some(Intake {
            epoch,
            ticket,
            task: Task::ready(Ok(IntakeReply::Metadata(line, delivery))),
        });
        host.session.lock().unwrap();
        // The extension only replaces the system store on a successful reply.
        poll_intake(&mut host);
        let response = reply(lines.try_recv().unwrap());
        assert_eq!(response["result"]["error"]["code"], "locked");
        assert!(response["result"].get("result").is_none());
        let result =
            PlatformRequest(host.platform_worker()).read("credential_identities", RID, &json!({}));
        assert!(matches!(result, Err(("vault_locked", _))));
    }
}
