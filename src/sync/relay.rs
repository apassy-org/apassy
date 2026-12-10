//! Sync of a vault through the Apassy relay (ADR 0022, contract relay-sync-v1).
//!
//! The relay keeps one opaque, device-signed, versioned copy per vault: the same
//! stripped SQLCipher copy that a folder gets. A push is a compare-and-swap on the
//! version (`If-Match`). A `412` means that another Mac pushed first: the engine
//! fetches, merges, and pushes again, at most three rounds.
//!
//! Before a merge the Mac checks the head of the copy (section 13): a device of the
//! team signed it (a removed device only for the versions it pushed while it was a
//! member), the vault is this vault, the version is above the one this Mac saw last
//! (its anchor), and the chain of heads since the anchor links to the anchor. A Mac with
//! no anchor accepts the current head behind the owner's explicit action.
//!
//! The device key is in the vault (`Vault::relay_device`), so the app signs in and
//! syncs only while the vault is unlocked. [`RelaySync::forget`] drops the key and the
//! access token from memory at a lock, and ends every relay call of the session in
//! flight: a long poll, a download, an upload, a device call. A download or an upload
//! also ends after `TRANSFER_LIMIT`, and an upload starts with a token that lasts that
//! long.
//!
//! [`RelaySync::sync_shared`] takes the shared vault slot of the app and holds its
//! mutex only to read the vault, to merge, and to write the sync copy: every relay call
//! runs without it. One sync of a vault runs at a time (a clone shares the guard): a
//! `*_shared` call waits for the one that runs, and a call with the vault in hand
//! (`&mut Vault`, the vault mutex may be held) does not wait: it fails with
//! [`SyncError::Running`]. [`RelaySync::pause`] and [`RelaySync::stop_runs`] end the
//! sync that runs and keep others out until [`RelaySync::resume`], for "Turn off".
//!
//! The team and device calls (a new team, "Add a Mac", the device list) are in
//! [`devices`].
//!
//! A vault store of Apassy Connect (plan s7 unit M3, contract connect-account-v1 section
//! 8) is a relay-sync-v1 team whose device key is the account device key of this Mac
//! ([`SessionKey::Account`]): the vault row holds no private key (schema 34), and the
//! signer comes from the Connect account in memory ([`RelaySync::set_account_signer`]).
//! Turning it on, the second Mac of the account, and the move from the hosted relay are
//! in [`connect`].

pub mod connect;
mod devices;
mod link;
mod member;
pub mod standalone_pair;

pub use devices::{DeviceView, KeySource, LinkCode, PendingLink};
pub use link::{
    LINK_INVALID_TEXT, LINK_UPDATE_TEXT, LinkKind, LinkRefusal, MAX_LINK_BYTES,
    MAX_NODE_NAME_CHARS, PIN_CHANGED_TEXT, PairedLink, clean_node_name, encode_node_name,
};
pub use member::{RelayCallError, RelayMember, membership_relay_url};

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Seek;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use super::relay_crypto::{
    DeviceKey, HeadFields, MAX_SNAPSHOT_BYTES, NO_PREVIOUS, SignedHead, decode_b64u, hash_from_hex,
    link_code_team, safety_words, same_words, sha256_hex, sign_in_message, valid_team_code,
};
use super::relay_http::{self, Answer, Body, Cancel, HttpError, RelayUrl, Request, TlsTrust};
use super::standalone_authority::{
    Authority as StandaloneAuthority, SigningKey as StandaloneSigningKey,
};
use super::state::{self, ApprovedHead, SyncState, TransportKind};
use super::transport::{Precondition, Remote, RemoteHead, SyncTransport};
use super::{
    RelayRefusal, SharedSlot, SyncError, SyncOutcome, TempFile, VaultAccess, copy_error,
    device_name, unix_now,
};
use crate::vault::{
    MergeReport, RelayDevice, SyncIdentity, SyncScope, Vault, VaultErrorKind, to_hex,
};
use crate::vaults::RelayLink;

/// A sync tries at most this many pushes before it leaves the change for the next one.
const MAX_ROUNDS: usize = 3;
/// A `503 busy` is tried again at most this many times.
const BUSY_RETRIES: usize = 3;
/// The longest wait for `Retry-After` of a `503`.
const MAX_BUSY_WAIT: Duration = Duration::from_secs(5);
/// The wait after a `429` without `Retry-After`, and the longest one honoured.
const RATE_WAIT: u64 = 60;
const MAX_RATE_WAIT: u64 = 300;
/// A chain answer has at most 1000 heads, oldest first; a Mac reads at most this many
/// answers (the relay keeps 10000 heads).
// 256 PQ entries per page preserves the original 20,000-entry traversal bound.
const MAX_CHAIN_PAGES: usize = 80;
const MAX_CHAIN_ENTRIES: usize = 20_000;
/// The heads of a store that a relay keeps (relay-sync-v1 section 12, a fixed part of the
/// contract; the relay's maintenance uses this constant): it drops a head only while this
/// many newer ones stay. A first download takes a chain that starts above version 1
/// (`kept_from`) only when the relay keeps at least this many heads of it.
pub const KEPT_HEADS: u64 = 10_000;
/// The longest long poll that the relay holds.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(25);
/// An access token lasts 15 minutes.
const TOKEN_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// The app signs in again when less than this is left of a token.
const TOKEN_MARGIN: Duration = Duration::from_secs(60);
/// A device that the relay refused asks the relay again after this long: the relay
/// gives the same `401` while it is suspended or stops (contract section 13).
pub(crate) const REMOVED_PROBE_EVERY: Duration = Duration::from_secs(15 * 60);
/// A team name and a device name have at most this many bytes.
const MAX_NAME_BYTES: usize = 64;
/// A pending join waits this long after a failed poll, doubling up to the second value.
const JOIN_RETRY_FIRST: Duration = Duration::from_secs(2);
const JOIN_RETRY_MAX: Duration = Duration::from_secs(60);
/// The first capacity of a JSON request body. A small body never moves.
const REQUEST_CAPACITY: usize = 4096;
/// A download or an upload of a snapshot ends after this long, whatever it is doing.
pub(crate) const TRANSFER_LIMIT: Duration = Duration::from_secs(10 * 60);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `text` trimmed, without control characters, cut to 64 bytes at a character
/// boundary. An empty result is `fallback`.
pub(crate) fn clean_name(text: &str, fallback: &str) -> String {
    let mut name = String::new();
    for ch in text.trim().chars().filter(|ch| !ch.is_control()) {
        if name.len() + ch.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        name.push(ch);
    }
    let name = name.trim().to_owned();
    if name.is_empty() {
        fallback.to_owned()
    } else {
        name
    }
}

// ---- Calls. ----

/// Why a relay call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApiError {
    /// No relay answered, or something that is not the relay (no JSON envelope).
    Unreachable,
    /// The connection broke after the request started. A push may have landed.
    Broken,
    /// The relay answered with an error envelope.
    Relay {
        status: u16,
        code: String,
        retry_after: Option<u64>,
    },
    /// A failure on this Mac, before or after the call.
    Sync(SyncError),
}

impl From<SyncError> for ApiError {
    fn from(error: SyncError) -> Self {
        Self::Sync(error)
    }
}

/// The error of a call for the owner.
pub(crate) fn sync_error(error: ApiError) -> SyncError {
    match error {
        ApiError::Unreachable | ApiError::Broken => SyncError::RelayUnreachable,
        ApiError::Sync(error) => error,
        ApiError::Relay { status, code, .. } => match (status, code.as_str()) {
            (401, _) => SyncError::RemovedFromRelay,
            (412, _) => SyncError::PreconditionFailed,
            (413, _) => SyncError::TooLarge,
            (403, "invite_invalid") => SyncError::Relay(RelayRefusal::InviteInvalid),
            (403, "join_pending") => SyncError::Relay(RelayRefusal::JoinPending),
            (403, "join_refused") => SyncError::Relay(RelayRefusal::JoinRefused),
            (403, "sync_head_invalid") => SyncError::Relay(RelayRefusal::HeadInvalid),
            (403, "team_limit") => SyncError::Relay(RelayRefusal::TeamLimit),
            (403, "plan_required") => SyncError::Relay(RelayRefusal::PlanRequired),
            (403, _) => SyncError::Relay(RelayRefusal::Forbidden),
            (400, _) => SyncError::Relay(RelayRefusal::InvalidRequest),
            (404, _) => SyncError::Relay(RelayRefusal::NotFound),
            (409, _) => SyncError::Relay(RelayRefusal::Conflict),
            (410, "free_connect_ended") => SyncError::Relay(RelayRefusal::FreeEnded),
            (410, "hosted_retired") => SyncError::Relay(RelayRefusal::HostedRetired),
            (429, _) => SyncError::Relay(RelayRefusal::RateLimited),
            (503, _) => SyncError::Relay(RelayRefusal::Busy),
            _ => SyncError::Relay(RelayRefusal::Error),
        },
    }
}

/// Whether a failure can pass by itself: the network, a busy or limiting relay, a
/// relay error, or another sync of the vault that runs.
pub(crate) fn is_transient(error: SyncError) -> bool {
    matches!(
        error,
        SyncError::RelayUnreachable
            | SyncError::RelayBusy
            | SyncError::Running
            | SyncError::Relay(
                RelayRefusal::RateLimited | RelayRefusal::Busy | RelayRefusal::Error
            )
    )
}

/// Whether a copy that failed to download or to merge with `error` fails the same way
/// again: it needs the new passphrase, it is damaged or too large, it holds another
/// vault, or it has a newer schema than this app. The network, a lock, and a file
/// error on this Mac can pass.
fn sticks(error: SyncError) -> bool {
    matches!(
        error,
        SyncError::NeedsPassphrase
            | SyncError::Damaged
            | SyncError::OtherVault
            | SyncError::TooLarge
            | SyncError::Vault(VaultErrorKind::UnsupportedSchema)
    )
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: String,
}

/// The JSON envelope of every answer, read straight from the answer bytes: no copy of
/// a token or a code stays in an intermediate value.
#[derive(Deserialize)]
struct Envelope<T> {
    ok: bool,
    #[serde(default = "Option::default")]
    result: Option<T>,
    #[serde(default)]
    error: Option<ErrorBody>,
}

/// The `result` of a `{"ok":true,...}` envelope as `T`, or the error of the answer.
fn decode<T: DeserializeOwned>(answer: &Answer) -> Result<T, ApiError> {
    let envelope: Envelope<T> =
        serde_json::from_slice(&answer.body).map_err(|_| ApiError::Unreachable)?;
    match envelope.ok {
        true if (200..300).contains(&answer.status) => match envelope.result {
            Some(result) => Ok(result),
            None => T::deserialize(Value::Null).map_err(|_| ApiError::Unreachable),
        },
        false if answer.status >= 400 => Err(ApiError::Relay {
            status: answer.status,
            code: envelope
                .error
                .map(|error| error.code)
                .filter(|code| !code.is_empty())
                .unwrap_or_else(|| "relay_error".to_owned()),
            retry_after: answer
                .header("retry-after")
                .and_then(|text| text.parse().ok()),
        }),
        _ => Err(ApiError::Unreachable),
    }
}

/// The `result` of a `{"ok":true,...}` envelope, or the error of the answer.
#[cfg(test)]
fn envelope(answer: &Answer) -> Result<Value, ApiError> {
    decode(answer)
}

fn http_error(error: HttpError) -> ApiError {
    match error {
        HttpError::Connect | HttpError::Protocol => ApiError::Unreachable,
        HttpError::PinMismatch => ApiError::Sync(SyncError::PinMismatch),
        HttpError::Broken => ApiError::Broken,
    }
}

/// When each relay may be asked again after a `429` (contract section 3).
fn rate_limits() -> &'static Mutex<BTreeMap<String, Instant>> {
    static LIMITS: OnceLock<Mutex<BTreeMap<String, Instant>>> = OnceLock::new();
    LIMITS.get_or_init(Mutex::default)
}

/// The time left before `url` may be asked again, when a `429` asked to wait.
pub(crate) fn rate_limited(url: &RelayUrl) -> Option<Duration> {
    limited(url.as_str())
}

/// The time left of the wait kept under `key`.
fn limited(key: &str) -> Option<Duration> {
    let mut limits = lock(rate_limits());
    let left = limits
        .get(key)
        .map(|until| until.saturating_duration_since(Instant::now()));
    match left {
        Some(left) if !left.is_zero() => Some(left),
        Some(_) => {
            limits.remove(key);
            None
        }
        None => None,
    }
}

/// The key of the waits of the budget `scope` of `url`.
fn scope_key(url: &RelayUrl, scope: &str) -> String {
    format!("{} {scope}", url.as_str())
}

fn rate_limit_error(left: Duration) -> ApiError {
    ApiError::Relay {
        status: 429,
        code: "rate_limited".to_owned(),
        retry_after: Some(left.as_secs().max(1)),
    }
}

/// Sleep `wait` in short steps. False when the cancel of `request` closes, or when its
/// deadline comes first.
fn pause(request: &Request<'_>, wait: Duration) -> bool {
    let end = Instant::now() + wait;
    if request.deadline.is_some_and(|deadline| deadline < end) {
        return false;
    }
    loop {
        if request.cancel.is_some_and(Cancel::is_closed) {
            return false;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

/// One call with the retries of `503 busy`. A `429` makes every call to that relay
/// fail at once, without the network, until its `Retry-After` passed (contract
/// section 3). A cancel or a deadline ends the wait before a retry.
pub(crate) fn call<T: DeserializeOwned>(
    url: &RelayUrl,
    request: &Request<'_>,
) -> Result<T, ApiError> {
    call_with_busy_retries(url, request, BUSY_RETRIES, None)
}

/// [`call`] on a route that Connect counts in a budget of its own, `scope` (the reads and
/// the ceremony of the shared vaults, connect-account-v1 sections 3 and 13): a `429` of it
/// holds back only the calls of that budget until its `Retry-After` passed, and a wait of
/// the whole relay holds it back too.
pub(crate) fn call_in_scope<T: DeserializeOwned>(
    url: &RelayUrl,
    request: &Request<'_>,
    scope: &str,
) -> Result<T, ApiError> {
    call_with_busy_retries(url, request, BUSY_RETRIES, Some(scope))
}

/// One call that never sends the same body again after `503 busy`: the caller decides
/// what comes next (a Connect sign-in takes a fresh challenge). A `429` is handled as in
/// [`call`].
pub(crate) fn call_without_busy_retries<T: DeserializeOwned>(
    url: &RelayUrl,
    request: &Request<'_>,
) -> Result<T, ApiError> {
    call_with_busy_retries(url, request, 0, None)
}

fn call_with_busy_retries<T: DeserializeOwned>(
    url: &RelayUrl,
    request: &Request<'_>,
    busy_retries: usize,
    scope: Option<&str>,
) -> Result<T, ApiError> {
    call_marked_with(url, request, busy_retries, scope, None).0
}

/// [`call`], and whether the last answer carried the header `marker` with the value `1`:
/// the marker of an answer that a route of that relay gave, so a `404` of it is the
/// route's own answer and not one of a relay that does not have the route
/// (connect-share-v1, `x-apassy-links`). No answer is no marker.
pub(crate) fn call_marked<T: DeserializeOwned>(
    url: &RelayUrl,
    request: &Request<'_>,
    marker: &str,
) -> (Result<T, ApiError>, bool) {
    call_marked_with(url, request, BUSY_RETRIES, None, Some(marker))
}

fn call_marked_with<T: DeserializeOwned>(
    url: &RelayUrl,
    request: &Request<'_>,
    busy_retries: usize,
    scope: Option<&str>,
    marker: Option<&str>,
) -> (Result<T, ApiError>, bool) {
    // This dispatcher is only for the first-party relay protocol, including the
    // first join/create call before a Session exists. Preserve paired node pins.
    let authenticated = url.clone().require_first_party_identity();
    let url = &authenticated;
    let key = scope.map_or_else(|| url.as_str().to_owned(), |scope| scope_key(url, scope));
    let mut attempt = 0;
    loop {
        if let Some(left) = rate_limited(url).or_else(|| limited(&key)) {
            return (Err(rate_limit_error(left)), false);
        }
        let answer = match relay_http::exchange(url, request) {
            Ok(answer) => answer,
            Err(error) => return (Err(http_error(error)), false),
        };
        let marked = marker.is_some_and(|name| answer.header(name).map(str::trim) == Some("1"));
        let result = decode(&answer);
        if let Err(ApiError::Relay {
            status: 503,
            retry_after,
            ..
        }) = &result
            && attempt < busy_retries
        {
            let wait = Duration::from_secs(retry_after.unwrap_or(2)).min(MAX_BUSY_WAIT);
            if !pause(request, wait) {
                return (result, marked);
            }
            attempt += 1;
            continue;
        }
        match result {
            Err(ApiError::Relay {
                status: 429,
                retry_after,
                ..
            }) => {
                let wait =
                    Duration::from_secs(retry_after.unwrap_or(RATE_WAIT).clamp(1, MAX_RATE_WAIT));
                lock(rate_limits()).insert(key, Instant::now() + wait);
                return (Err(rate_limit_error(wait)), marked);
            }
            other => return (other, marked),
        }
    }
}

/// A JSON request. The body is written into a buffer that is erased on drop: it can
/// hold a team code or a link code.
pub(crate) fn json_request<'a>(
    method: &'static str,
    path: &str,
    bearer: Option<&'a str>,
    body: &impl Serialize,
) -> Request<'a> {
    let mut request = Request::new(method, path.to_owned(), bearer);
    let mut bytes = Zeroizing::new(Vec::with_capacity(REQUEST_CAPACITY));
    if serde_json::to_writer(&mut *bytes, body).is_err() {
        bytes.clear();
    }
    request.body = Body::Json(bytes);
    request
}

// ---- Sign-in. ----

#[derive(Deserialize)]
struct Challenge {
    nonce: String,
    origin: String,
    #[serde(default)]
    device_id: Option<u64>,
    #[serde(default)]
    authority_head: Option<String>,
    #[serde(default)]
    standalone_authority: Option<StandaloneAuthorityEnvelope>,
}

#[derive(Deserialize)]
struct StandaloneAuthorityEnvelope {
    pin: super::standalone_authority::RootPin,
    root_public_key: String,
    records: Vec<super::standalone_authority::SignedRecord>,
}

#[derive(Deserialize)]
struct TokenAnswer {
    token: String,
    expires_at: u64,
    team_id: String,
    device_id: u64,
}

struct Token {
    value: Zeroizing<String>,
    until: Instant,
}

/// The mark of a device that the relay refused (contract section 13): a challenge got
/// `401`, or a call got `401` again after a new sign-in. While it holds, no sign-in asks
/// the relay; after [`REMOVED_PROBE_EVERY`] one sign-in may ask again, and a sign-in
/// that works clears it. It also carries the mark of a vault store that was deleted at a
/// recovery ([`RelaySync::set_store_deleted`]): while that holds, no call asks at all.
#[derive(Debug)]
pub(crate) struct Removal {
    /// When a sign-in may ask the relay again; `None` while the device is not marked.
    until: Mutex<Option<Instant>>,
    every: Duration,
    /// The vault store was deleted at a recovery: no call asks the relay, with no probe.
    deleted: Mutex<Option<connect::StoreDeleted>>,
}

impl Removal {
    fn new(every: Duration) -> Self {
        Self {
            until: Mutex::new(None),
            every,
            deleted: Mutex::new(None),
        }
    }

    fn set_deleted(&self, deleted: Option<connect::StoreDeleted>) {
        *lock(&self.deleted) = deleted;
    }

    fn deleted(&self) -> Option<connect::StoreDeleted> {
        *lock(&self.deleted)
    }

    /// When a sign-in may ask the relay again, while the relay refused the device and no
    /// sign-in worked since.
    pub(crate) fn until(&self) -> Option<Instant> {
        *lock(&self.until)
    }

    /// Whether a sign-in must not ask the relay now.
    fn holds(&self) -> bool {
        lock(&self.until).is_some_and(|until| Instant::now() < until)
    }

    /// The relay refused the device now.
    fn note(&self) {
        *lock(&self.until) = Some(Instant::now() + self.every);
    }

    /// Take the mark of another session, the later time of the two.
    fn note_until(&self, until: Instant) {
        let mut held = lock(&self.until);
        *held = Some(held.map_or(until, |held| held.max(until)));
    }

    /// The next sign-in may ask the relay now: an action of the owner.
    fn ask_now(&self) {
        if let Some(until) = lock(&self.until).as_mut() {
            *until = Instant::now();
        }
    }

    fn clear(&self) {
        *lock(&self.until) = None;
    }
}

/// One sign-in of a [`Session`] at a time ([`Session::bearer_until`]).
#[derive(Debug, Default)]
struct SignIns {
    running: Mutex<bool>,
    ended: Condvar,
}

/// The turn of one caller to sign in. The next caller goes when it ends.
struct SignInTurn<'a>(&'a SignIns);

impl Drop for SignInTurn<'_> {
    fn drop(&mut self) {
        *lock(&self.0.running) = false;
        self.0.ended.notify_all();
    }
}

impl SignIns {
    /// Wait while another caller signs in, at most until `deadline`, then take the turn.
    /// `Unreachable` when the deadline passed first, as a call that ran out of time.
    fn take(&self, deadline: Option<Instant>) -> Result<SignInTurn<'_>, ApiError> {
        let mut running = lock(&self.running);
        while *running {
            running = match deadline {
                None => self
                    .ended
                    .wait(running)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(ApiError::Unreachable);
                    }
                    self.ended
                        .wait_timeout(running, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
        *running = true;
        Ok(SignInTurn(self))
    }
}

/// The key of a session: a key of the vault's own (the PKCS#8 document of the
/// membership), or the Connect account device key of this Mac for a vault store (schema
/// 34, `key_source = 'account'`). The account key signs only the relay-sync sign-in and
/// the heads here (its allow-list, `crate::connect::SIGNING_TAGS`).
pub(crate) enum SessionKey {
    Own(DeviceKey),
    Account(Arc<crate::connect::AccountSigner>),
}

impl From<DeviceKey> for SessionKey {
    fn from(key: DeviceKey) -> Self {
        Self::Own(key)
    }
}

impl SessionKey {
    /// The public key, X9.63 (65 bytes).
    pub(crate) fn public_key(&self) -> &[u8] {
        match self {
            Self::Own(key) => key.public_key(),
            Self::Account(signer) => signer.public_key(),
        }
    }

    /// The public key as b64u, as the wire carries it.
    pub(crate) fn public_key_b64u(&self) -> String {
        match self {
            Self::Own(key) => key.public_key_b64u(),
            Self::Account(signer) => signer.public_key_b64u(),
        }
    }

    /// An ECDSA P-256 SHA-256 signature, DER. The account key refuses a message outside
    /// its allow-list (`Damaged`: no code of this module asks for one).
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SyncError> {
        match self {
            Self::Own(key) => key.sign(message),
            Self::Account(signer) => signer.sign(message).map_err(account_key_error),
        }
    }

    /// The PKCS#8 document for the vault row. `None` for the account key: it never
    /// leaves the Keychain, and its row holds no private key.
    pub(crate) fn pkcs8(&self) -> Option<&Zeroizing<Vec<u8>>> {
        match self {
            Self::Own(key) => key.pkcs8(),
            Self::Account(_) => None,
        }
    }

    /// Whether this is the Connect account key of this Mac.
    pub(crate) fn is_account(&self) -> bool {
        matches!(self, Self::Account(_))
    }

    /// The signed head of `fields`.
    fn sign_head(&self, fields: HeadFields) -> Result<SignedHead, SyncError> {
        match self {
            Self::Own(_) => Err(SyncError::StandaloneEnrollmentRequired),
            Self::Account(signer) => signer.sign_head(fields).map_err(account_key_error),
        }
    }
}

/// A failure of the account key as a sync error: signed out (a lock) is `Locked`, any
/// other `Damaged`.
fn account_key_error(error: crate::connect::ConnectError) -> SyncError {
    match error {
        crate::connect::ConnectError::SignedOut => SyncError::Vault(VaultErrorKind::Locked),
        _ => SyncError::Damaged,
    }
}

/// A device of one team on one relay: its key, and an access token while it lasts.
/// Debug is redacted.
pub(crate) struct Session {
    url: RelayUrl,
    team_id: String,
    key: SessionKey,
    device_id: Mutex<Option<u64>>,
    token: Mutex<Option<Token>>,
    devices: Mutex<Option<Vec<DeviceView>>>,
    /// Ends every call in flight and refuses every later one: the vault locked.
    cancel: Cancel,
    /// Set when the relay refused this device ([`Removal`]). [`RelaySync`] shares it
    /// with each session of its vault, so it outlives a lock.
    removed: Arc<Removal>,
    /// One sign-in at a time: the waiter of the worker and a sync can need a token at
    /// the same moment.
    sign_ins: SignIns,
    /// For a vault store of a Connect account: which keys may sign its heads
    /// (`ConnectAccount::signer_policy`). Every transport of the session takes it
    /// ([`RelayTransport::with_signer_policy`]). A session with the account key starts with
    /// a policy that accepts no key.
    signer_keys: Option<SignerSource>,
    /// For a vault store: the account that made it, as the account file said
    /// ([`Self::for_store_of`]). The state of the sync keeps it.
    store_account: Option<String>,
    /// Device-local authority and co-key; neither is recovered from the vault or relay.
    standalone: Mutex<Option<StandaloneCredentials>>,
    /// A generic questions/member token never grants standalone sync authority.
    standalone_sync: AtomicBool,
    /// A newly completed explicit owner ceremony, never a protected-store reload.
    fresh_standalone_enrollment: AtomicBool,
}

struct StandaloneCredentials {
    authority: StandaloneAuthority,
    writer: Arc<StandaloneSigningKey>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("url", &self.url.as_str())
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub(crate) fn new(
        url: RelayUrl,
        team_id: &str,
        key: impl Into<SessionKey>,
        device_id: Option<u64>,
    ) -> Self {
        Self {
            url: url.require_first_party_identity(),
            team_id: team_id.to_owned(),
            key: key.into(),
            device_id: Mutex::new(device_id),
            token: Mutex::new(None),
            devices: Mutex::new(None),
            cancel: Cancel::default(),
            removed: Arc::new(Removal::new(REMOVED_PROBE_EVERY)),
            sign_ins: SignIns::default(),
            signer_keys: None,
            store_account: None,
            standalone: Mutex::new(None),
            standalone_sync: AtomicBool::new(true),
            fresh_standalone_enrollment: AtomicBool::new(false),
        }
        .with_account_default()
    }

    /// Generic questions/host membership retains its own existing protocol. A later
    /// sync transport upgrades the session and discards this narrower bearer token.
    fn for_membership(self) -> Self {
        self.standalone_sync.store(false, Ordering::SeqCst);
        self
    }

    fn uses_standalone_sync(&self) -> bool {
        !self.key.is_account() && self.standalone_sync.load(Ordering::SeqCst)
    }

    fn require_standalone_sync(&self) -> Result<(), SyncError> {
        if self.key.is_account() {
            return Ok(());
        }
        self.load_standalone_authority(
            self.device_id()
                .ok_or(SyncError::StandaloneEnrollmentRequired)?,
        )?;
        if !self.standalone_sync.swap(true, Ordering::SeqCst) {
            *lock(&self.token) = None;
        }
        Ok(())
    }

    /// Install only authority already verified against an independently authenticated
    /// full root fingerprint, with this device's protected local co-key.
    pub(crate) fn with_standalone_authority(
        self,
        authority: StandaloneAuthority,
        writer: Arc<StandaloneSigningKey>,
    ) -> Result<Self, SyncError> {
        let id = self
            .device_id()
            .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        self.install_standalone_authority(id, authority, writer)?;
        self.fresh_standalone_enrollment
            .store(true, Ordering::SeqCst);
        Ok(self)
    }

    fn install_standalone_authority(
        &self,
        device_id: u64,
        authority: StandaloneAuthority,
        writer: Arc<StandaloneSigningKey>,
    ) -> Result<(), SyncError> {
        if self.key.is_account()
            || authority.pin().scope.origin != self.url.as_str()
            || authority.pin().scope.team_id != self.team_id
            || !authority.authorizes_writer(device_id, self.key.public_key(), &writer.public_key())
        {
            // A persisted revocation must also end cached authority in this session.
            // Retaining the old live writer after refusing the new state would let
            // a relay replay that old state while this process still runs.
            *lock(&self.standalone) = None;
            *lock(&self.token) = None;
            if let Some(SignerSource::Shared(slot)) = &self.signer_keys {
                *lock(slot) = None;
            }
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        if let Some(SignerSource::Shared(slot)) = &self.signer_keys {
            *lock(slot) = Some(authority.signer_policy());
        }
        *lock(&self.standalone) = Some(StandaloneCredentials { authority, writer });
        Ok(())
    }

    /// A restored P-256 vault row is not writer enrollment. The protected local store
    /// must already hold the matching independently pinned registry and ML-DSA key.
    fn load_standalone_authority(&self, device_id: u64) -> Result<(), SyncError> {
        if self.key.is_account() || lock(&self.standalone).is_some() {
            return Ok(());
        }
        let held = super::standalone_store::platform_load_authenticated(
            self.url.as_str(),
            &self.team_id,
            device_id,
            self.key.public_key(),
        )
        .map_err(|_| SyncError::StandaloneEnrollmentRequired)?
        .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        self.install_standalone_authority(device_id, held.authority, held.writer)
    }

    fn sign_head(&self, fields: HeadFields) -> Result<SignedHead, SyncError> {
        if fields.team_id != self.team_id {
            return Err(SyncError::WrongVault);
        }
        if self.key.is_account() {
            return self.key.sign_head(fields);
        }
        self.load_standalone_authority(fields.device_id)?;
        let held = lock(&self.standalone);
        let held = held
            .as_ref()
            .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        if !held.authority.authorizes_writer(
            fields.device_id,
            self.key.public_key(),
            &held.writer.public_key(),
        ) {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        held.writer
            .sign_head(fields)
            .map_err(|_| SyncError::Damaged)
    }

    /// The session of a vault store that the account `account_id` made.
    pub(crate) fn for_store_of(mut self, account_id: &str) -> Self {
        self.store_account = Some(account_id.to_owned());
        self
    }

    /// Note in `state` which account made the store of this session and which account key
    /// of this device signs in to it: a store from before a recovery of the account is
    /// told from a later one by that key (`crate::sync::store_deleted`). Nothing for a
    /// session with a key of its own.
    fn mark_store(&self, state: &mut SyncState) {
        if self.key.is_account() {
            state.store_account.clone_from(&self.store_account);
            state.store_key = Some(self.key.public_key_b64u());
        }
    }

    /// A session of the account key accepts no head until it gets its policy: a vault
    /// store never takes a signer from the relay's word alone.
    fn with_account_default(mut self) -> Self {
        if self.key.is_account() {
            // Every account-backed path, including a resumed vault row and a rebound
            // shared store, requires current independently provisioned service trust.
            self.url = self.url.require_service_identity();
            self.signer_keys = Some(SignerSource::Fixed(Arc::new(SignerPolicy::default())));
        } else {
            self.signer_keys = Some(SignerSource::Shared(Arc::new(Mutex::new(None))));
        }
        self
    }

    /// The session whose transports accept heads as the policy in `slot` allows at the
    /// moment of each check: the slot of the vault's relay sync, which the window sets from
    /// the account file at each hand-over of the account session and after each refresh of
    /// the account, so a removal reaches a session that runs. An empty slot accepts no
    /// head.
    pub(crate) fn with_shared_signers(mut self, slot: Arc<Mutex<Option<SignerPolicy>>>) -> Self {
        self.signer_keys = Some(SignerSource::Shared(slot));
        self
    }

    /// The session with a policy of its own: the join of a store of this account alone
    /// or an adoption, which verified the device list just before. An adoption rebinds it
    /// to the policy of its relay sync ([`Self::rebound`]).
    pub(crate) fn with_fixed_signers(mut self, policy: SignerPolicy) -> Self {
        self.signer_keys = Some(SignerSource::Fixed(Arc::new(policy)));
        self
    }

    /// The session with the removal mark `removed` of its relay sync.
    fn sharing_removed(mut self, removed: &Arc<Removal>) -> Self {
        self.removed = Arc::clone(removed);
        self
    }

    /// The signer policy of this session as it is now, for a session of the account key.
    fn policy_now(&self) -> Option<SignerPolicy> {
        self.signer_keys.as_ref().and_then(SignerSource::policy)
    }

    /// This session of the account key, with the same device, key, and token, on the
    /// policy slot `slot` and the removal mark `removed` of a relay sync: a session of a
    /// join hands itself to the relay sync of the new vault, so the window's later policy
    /// reaches it. `None` for a session of a key of its own.
    fn rebound(
        &self,
        slot: &Arc<Mutex<Option<SignerPolicy>>>,
        removed: &Arc<Removal>,
    ) -> Option<Self> {
        let SessionKey::Account(signer) = &self.key else {
            return None;
        };
        let mut session = Self::new(
            self.url.clone(),
            &self.team_id,
            SessionKey::Account(Arc::clone(signer)),
            self.device_id(),
        )
        .sharing_removed(removed)
        .with_shared_signers(Arc::clone(slot));
        session.store_account.clone_from(&self.store_account);
        if let Some(token) = lock(&self.token).as_ref() {
            *lock(&session.token) = Some(Token {
                value: token.value.clone(),
                until: token.until,
            });
        }
        Some(session)
    }

    pub(crate) fn device_id(&self) -> Option<u64> {
        *lock(&self.device_id)
    }

    /// Let the next sign-in ask the relay, also when it refused this device a moment
    /// ago: for an action of the owner, as "Turn off".
    pub(crate) fn ask_again(&self) {
        self.removed.ask_now();
    }

    /// Note a `401` that means "removed" and pass the error on.
    fn note_removed(&self, error: ApiError) -> ApiError {
        if matches!(error, ApiError::Relay { status: 401, .. }) {
            self.removed.note();
        }
        error
    }

    /// The vault locked: drop the token, end the calls in flight, and refuse every later
    /// call. The key goes with the last holder of this value.
    fn close(&self) {
        self.cancel.close();
        *lock(&self.token) = None;
        *lock(&self.devices) = None;
    }

    /// Let [`Self::close`] end `request`, and end it by `deadline`.
    fn bind<'a>(&'a self, request: &mut Request<'a>, deadline: Option<Instant>) {
        request.cancel = Some(&self.cancel);
        request.deadline = deadline;
    }

    /// Challenge and token (contract section 5). A `403 join_pending` is
    /// `Relay(JoinPending)`.
    fn sign_in(&self, deadline: Option<Instant>) -> Result<Token, ApiError> {
        let public_key = self.key.public_key_b64u();
        if self.uses_standalone_sync()
            && let Some(device_id) = self.device_id()
        {
            self.load_standalone_authority(device_id)?;
        }
        let mut request = json_request(
            "POST",
            "/v1/auth/challenge",
            None,
            &serde_json::json!({"team_id": self.team_id, "public_key": public_key,
                "standalone_sync": self.uses_standalone_sync()}),
        );
        self.bind(&mut request, deadline);
        // A challenge for a key that is no live device of the team gets `401`.
        let challenge: Challenge =
            call(&self.url, &request).map_err(|error| self.note_removed(error))?;
        if challenge.origin.trim_end_matches('/') != self.url.as_str() {
            return Err(SyncError::OriginMismatch.into());
        }
        if decode_b64u(&challenge.nonce).is_none_or(|nonce| nonce.len() != 32) {
            return Err(ApiError::Unreachable);
        }
        let message = sign_in_message(
            self.url.as_str(),
            &self.team_id,
            &public_key,
            &challenge.nonce,
        );
        let signature = super::relay_crypto::encode_b64u(&self.key.sign(&message)?);
        let mut body = serde_json::json!({
            "team_id": self.team_id,
            "public_key": public_key,
            "nonce": challenge.nonce,
            "signature": signature,
            "standalone_sync": self.uses_standalone_sync(),
        });
        if self.uses_standalone_sync() {
            let device_id = challenge
                .device_id
                .filter(|id| *id != 0)
                .ok_or(SyncError::StandaloneEnrollmentRequired)?;
            if self.device_id().is_some_and(|known| known != device_id) {
                return Err(SyncError::WrongVault.into());
            }
            self.load_standalone_authority(device_id)?;
            if let Some(envelope) = &challenge.standalone_authority {
                let update = {
                    let held = lock(&self.standalone);
                    let held = held
                        .as_ref()
                        .ok_or(SyncError::StandaloneEnrollmentRequired)?;
                    if &envelope.pin != held.authority.pin()
                        || envelope.root_public_key != held.authority.root_public_key()
                    {
                        return Err(SyncError::StandaloneAuthorityChanged.into());
                    }
                    envelope.records.as_slice() != held.authority.records()
                };
                if update {
                    // The relay transports signed records only. Extend the existing
                    // protected pin and log durably before accepting a new login head.
                    let fresh = super::standalone_store::platform_apply_authenticated_records(
                        self.url.as_str(),
                        &self.team_id,
                        device_id,
                        self.key.public_key(),
                        &envelope.records,
                    )
                    .map_err(|_| SyncError::StandaloneAuthorityChanged)?;
                    self.install_standalone_authority(device_id, fresh.authority, fresh.writer)?;
                }
            }
            let held = lock(&self.standalone);
            let held = held
                .as_ref()
                .ok_or(SyncError::StandaloneEnrollmentRequired)?;
            if challenge.authority_head.as_deref() != Some(held.authority.head_hash())
                || !held.authority.authorizes_writer(
                    device_id,
                    self.key.public_key(),
                    &held.writer.public_key(),
                )
            {
                return Err(SyncError::StandaloneAuthorityChanged.into());
            }
            body["standalone_authority_head"] = held.authority.head_hash().into();
            body["standalone_signature"] = held
                .writer
                .sign_login(
                    &held.authority.pin().scope,
                    device_id,
                    &challenge.nonce,
                    held.authority.head_hash(),
                )
                .map_err(|_| SyncError::Damaged)?
                .into();
        }
        let mut request = json_request("POST", "/v1/auth/token", None, &body);
        self.bind(&mut request, deadline);
        // A `401` here is a sign-in that failed (the nonce ended, the relay started
        // again), not a removal (contract section 5): it passes by itself.
        let answer: TokenAnswer = call(&self.url, &request).map_err(|error| match error {
            ApiError::Relay { status: 401, .. } => SyncError::Relay(RelayRefusal::Error).into(),
            other => other,
        })?;
        let token = Zeroizing::new(answer.token);
        let prefix = format!("apassy_acc_{}_", self.team_id);
        if answer.team_id != self.team_id
            || !token.starts_with(&prefix)
            || !token[prefix.len()..].bytes().all(|b| b.is_ascii_hexdigit())
            || answer.device_id == 0
            || (self.uses_standalone_sync() && challenge.device_id != Some(answer.device_id))
        {
            return Err(ApiError::Unreachable);
        }
        let mut device_id = lock(&self.device_id);
        match *device_id {
            Some(known) if known != answer.device_id => {
                return Err(SyncError::WrongVault.into());
            }
            _ => *device_id = Some(answer.device_id),
        }
        drop(device_id);
        // The relay knows this device: a mark of an earlier refusal goes.
        self.removed.clear();
        let left = answer.expires_at.saturating_sub(unix_now());
        Ok(Token {
            value: token,
            until: Instant::now() + Duration::from_secs(left).min(TOKEN_LIFETIME),
        })
    }

    /// The access token: the one in memory, or a new sign-in that ends by `deadline`. A
    /// closed session signs in no more.
    fn bearer(&self, deadline: Option<Instant>) -> Result<Zeroizing<String>, ApiError> {
        self.bearer_until(deadline, None)
    }

    /// [`Self::bearer`] with a token in memory only when it lasts past `until` too: an
    /// upload needs a token that lasts to its end, since the relay reads it again after
    /// the body (contract section 5).
    ///
    /// One sign-in of the session runs at a time. A caller that needs a token while
    /// another signs in (the waiter of the worker beside a sync) waits for it, at most
    /// until its own `deadline`, and then takes its answer: its token, or the refusal
    /// that marked the device. So a refusal and a sign-in that works never cross: two
    /// sign-ins at once could leave a refused sync with no mark, or a mark with a
    /// token in memory, which no later sign-in would clear.
    fn bearer_until(
        &self,
        deadline: Option<Instant>,
        until: Option<Instant>,
    ) -> Result<Zeroizing<String>, ApiError> {
        if let Some(ready) = self.bearer_ready(until) {
            return ready;
        }
        let _turn = self.sign_ins.take(deadline)?;
        if let Some(ready) = self.bearer_ready(until) {
            return ready;
        }
        let token = self.sign_in(deadline)?;
        let value = token.value.clone();
        if !self.cancel.is_closed() {
            *lock(&self.token) = Some(token);
        }
        Ok(value)
    }

    /// The answer of [`Self::bearer_until`] without a sign-in: a closed session, a
    /// removed device before its next try, or a token in memory that lasts past
    /// `until`. `None`: a sign-in is needed.
    fn bearer_ready(&self, until: Option<Instant>) -> Option<Result<Zeroizing<String>, ApiError>> {
        if self.cancel.is_closed() {
            return Some(Err(SyncError::Vault(VaultErrorKind::Locked).into()));
        }
        // A vault store that was deleted at a recovery is asked nothing.
        if self.removed.deleted().is_some() {
            return Some(Err(SyncError::StoreDeleted.into()));
        }
        // A removed device signs in no more until its next try ([`Removal`]), the owner
        // turns sync off, or joins again (contract section 13).
        if self.removed.holds() {
            return Some(Err(SyncError::RemovedFromRelay.into()));
        }
        let margin = Instant::now() + TOKEN_MARGIN;
        let needed = until.map_or(margin, |until| until.max(margin));
        lock(&self.token)
            .as_ref()
            .filter(|token| token.until > needed)
            .map(|token| Ok(token.value.clone()))
    }

    /// A call with the access token. A `401` signs in again once and repeats the call
    /// once; a second `401` stays, means "Removed from the relay", and holds the
    /// sign-ins of this device ([`Removal`]).
    pub(crate) fn authed<T>(
        &self,
        call: impl Fn(&str) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        self.authed_by(None, call)
    }

    /// [`Self::authed`] with a sign-in that ends by `deadline`.
    pub(crate) fn authed_by<T>(
        &self,
        deadline: Option<Instant>,
        call: impl Fn(&str) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        self.authed_until(deadline, None, call)
    }

    /// [`Self::authed_by`] with a token that lasts past `until` ([`Self::bearer_until`]).
    fn authed_until<T>(
        &self,
        deadline: Option<Instant>,
        until: Option<Instant>,
        call: impl Fn(&str) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        let mut retried = false;
        loop {
            let bearer = self.bearer_until(deadline, until)?;
            match call(&bearer) {
                Err(ApiError::Relay { status: 401, .. }) if !retried => {
                    *lock(&self.token) = None;
                    retried = true;
                }
                Err(error) => return Err(self.note_removed(error)),
                other => return other,
            }
        }
    }

    /// The live devices of the team. The list is kept for the session; `refresh` reads
    /// it again.
    pub(crate) fn devices(&self, refresh: bool) -> Result<Vec<DeviceView>, ApiError> {
        if !refresh && let Some(devices) = lock(&self.devices).clone() {
            return Ok(devices);
        }
        let devices: Vec<DeviceView> = self.authed(|bearer| {
            let mut request = Request::new("GET", "/v1/devices".to_owned(), Some(bearer));
            self.bind(&mut request, None);
            call(&self.url, &request)
        })?;
        *lock(&self.devices) = Some(devices.clone());
        Ok(devices)
    }
}

// ---- The head answer. ----

#[derive(Debug, Deserialize)]
pub(crate) struct HeadView {
    version: u64,
    #[serde(default)]
    snapshot_deleted: bool,
    #[serde(default)]
    head: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    chain: Vec<ChainEntry>,
    #[serde(default)]
    chain_from: Option<u64>,
    /// The oldest version whose head the relay keeps (relay-sync-v1 section 9): a first
    /// download checks the chain from there.
    #[serde(default)]
    kept_from: Option<u64>,
    #[serde(default)]
    receipts: Vec<Receipt>,
    #[serde(default)]
    signers: Vec<Signer>,
}

#[derive(Debug, Deserialize)]
struct ChainEntry {
    version: u64,
    head: String,
    signature: String,
}

/// A device that signed a head of the answer, with its key (contract section 9). A
/// removed device signs only the versions up to the last one it pushed.
#[derive(Debug, Clone, Deserialize)]
struct Signer {
    device_id: u64,
    public_key: String,
    #[serde(default)]
    removed: bool,
    #[serde(default)]
    last_version: Option<u64>,
}

/// Which keys may sign a head of a vault store of a Connect account (connect-account-v1
/// section 7.5). It comes from the trust store of this Mac alone
/// (`crate::connect::signer_policy`): never from an answer of Connect, a group, or a store
/// that Connect marks shared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignerPolicy {
    /// Immutable P-256 identity to ML-DSA key bindings, authenticated by the locally
    /// pinned account authority. A relay-provided key can never populate this map.
    pub pq: Vec<SyncSignerKey>,
    /// X9.63 keys of the devices of the signed device list that this Mac verified: each
    /// signs any version.
    pub accepted: Vec<Vec<u8>>,
    /// X9.63 keys that left the list (devices that this Mac knew, or that the list it
    /// verified removed before it joined). As the current
    /// head, each signs only the versions of a store up to its anchor (the version that
    /// this Mac merged or pushed last): what this Mac had merged of that store when it
    /// learned of the removal. Below a head that an accepted key signed, each also signs a
    /// head of the chain: the device that signed the head above it had taken it. A key that
    /// this Mac never knew as a device signs nothing.
    pub left: Vec<Vec<u8>>,
    /// The vault stores shared between accounts (connect-account-v1 section 16): each has
    /// signers of its own, which replace `accepted` and `left` for a head of that store
    /// (`crate::connect::store_signer_policy`).
    pub stores: Vec<StoreSigners>,
}

/// The signers of one vault store shared between accounts, from the trust store of this
/// Mac alone: as [`SignerPolicy::accepted`] and [`SignerPolicy::left`], for that store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreSigners {
    pub pq: Vec<SyncSignerKey>,
    pub team_id: String,
    pub accepted: Vec<Vec<u8>>,
    pub left: Vec<Vec<u8>>,
}

/// A device co-key authenticated by the locally pinned account authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSignerKey {
    pub identity: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl SignerPolicy {
    /// Only `keys` may sign.
    pub fn only(keys: Vec<Vec<u8>>) -> Self {
        Self {
            pq: Vec::new(),
            accepted: keys,
            left: Vec::new(),
            stores: Vec::new(),
        }
    }

    /// The policy for a head of the store `team_id`: the store's own signers when it is
    /// shared between accounts, else the account's.
    pub fn for_team(&self, team_id: &str) -> Self {
        match self.stores.iter().find(|store| store.team_id == team_id) {
            Some(store) => Self {
                pq: store.pq.clone(),
                accepted: store.accepted.clone(),
                left: store.left.clone(),
                stores: Vec::new(),
            },
            None => Self {
                pq: self.pq.clone(),
                accepted: self.accepted.clone(),
                left: self.left.clone(),
                stores: Vec::new(),
            },
        }
    }

    /// Whether `key` may sign the version `version` of a store whose anchor is `anchor`, as
    /// its current head.
    pub fn allows(&self, key: &[u8], version: u64, anchor: u64) -> bool {
        self.accepts(key) || (version <= anchor && self.left_key(key))
    }

    /// Whether `key` is a device of the list that counted: it signs any version.
    pub fn accepts(&self, key: &[u8]) -> bool {
        self.accepted.iter().any(|accepted| accepted == key)
    }

    fn signing(&self, key: &[u8], role: Role, anchor: u64) -> Signing {
        match role {
            _ if self.accepts(key) => Signing::Accepted,
            Role::Head(version) if version <= anchor && self.left_key(key) => Signing::Left,
            Role::Head(_) if self.left_key(key) => Signing::LeftAfterAnchor,
            Role::Below if self.left_key(key) => Signing::Left,
            _ => Signing::Unlisted,
        }
    }

    /// Whether `key` was a device that this Mac knew and that left the list.
    pub fn left_key(&self, key: &[u8]) -> bool {
        self.left.iter().any(|left| left == key)
    }
}

/// Where a session or a transport finds its [`SignerPolicy`].
#[derive(Debug, Clone)]
pub(crate) enum SignerSource {
    /// A policy of its own (a join, an adoption, a test).
    Fixed(Arc<SignerPolicy>),
    /// The policy of the relay sync of the vault, as it is at each check. `None`: no key.
    Shared(Arc<Mutex<Option<SignerPolicy>>>),
}

impl SignerSource {
    /// The policy as it is now; `None`: no key signs.
    fn policy(&self) -> Option<SignerPolicy> {
        match self {
            Self::Fixed(policy) => Some(SignerPolicy::clone(policy)),
            Self::Shared(slot) => lock(slot).clone(),
        }
    }

    /// How `key` may sign a head of the store `team_id`: as the head of `version` with the
    /// anchor `anchor`, or as a head of the chain below such a head ([`Signing`]).
    #[cfg(test)]
    fn signs(&self, team_id: &str, key: &[u8], role: Role, anchor: u64) -> Signing {
        let Some(policy) = self.policy().map(|policy| policy.for_team(team_id)) else {
            return Signing::No;
        };
        policy.signing(key, role, anchor)
    }
}

/// Where a signed head stands in a check: the current head (with its version), or a head
/// of the chain below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Head(u64),
    Below,
}

/// How the signer of a head may sign it under a [`SignerPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signing {
    /// A device of the list that counted.
    Accepted,
    /// A device that left: a head up to the anchor, or a head of the chain below a head
    /// of an accepted key.
    Left,
    /// A device that left, as the current head after the anchor: the client waits for a
    /// live device to sign over it ([`SyncError::WaitsForAccountDevice`]).
    LeftAfterAnchor,
    /// A device of the team whose signature verifies, with a key that the policy does not
    /// hold: a device that this Mac has not learned yet, or one that it never knew.
    Unlisted,
    /// Not a signer.
    No,
}

/// The head that a vault store waits on ([`SyncError::WaitsForAccountDevice`]): a device
/// that left the account pushed it after the anchor of this Mac, and no live device signed
/// over it yet. The window names the device from the verified device list and offers the
/// steps of the owner ([`RelaySync::use_departed_copy`], [`RelaySync::replace_relay_copy`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepartedHead {
    /// The X9.63 key of the device that signed it: a key that left the device list.
    pub key: Vec<u8>,
    /// Its device number in the store.
    pub device_id: u64,
    /// The version of the head.
    pub version: u64,
    /// The hash of the head.
    pub head_hash: String,
    /// When it was pushed, by the clock of the device that pushed it (`HeadFields::time`).
    pub time: u64,
}

/// What the checks of the heads of one relay sync note for the window: the head that a
/// vault store waits on, and a chain entry by a key that the policy does not hold. A
/// clone of the relay sync shares it.
#[derive(Debug, Default)]
pub(crate) struct HeadNotes {
    waiting: Mutex<Option<DepartedHead>>,
    /// The current head that the relay served at the last check, after the checks of the
    /// team, the vault, and the signer: the copy that "Use the relay copy…" would take
    /// ([`RelaySync::served_head`]).
    served: Mutex<Option<DepartedHead>>,
    unlisted: Mutex<Option<UnlistedEntry>>,
    /// The head of a first download whose chain holds an entry by a key that no list
    /// verifies, after the lists were read again ([`SyncError::HistoryUnverified`]).
    history: Mutex<Option<DepartedHead>>,
    /// The heads that the relay keeps by contract ([`KEPT_HEADS`] when `None`); only a test
    /// of a relay that keeps fewer sets it ([`JoinedDevice::set_kept_heads_for_test`]).
    kept_heads: Mutex<Option<u64>>,
    /// When the newest device list that verified on this Mac was asked of Connect
    /// ([`RelaySync::note_device_list`]); `None` before one.
    listed: Mutex<Option<Instant>>,
}

impl HeadNotes {
    /// A check accepted a head: nothing waits.
    fn clear(&self) {
        *lock(&self.waiting) = None;
        *lock(&self.unlisted) = None;
    }
}

/// The current head whose chain holds an entry by a key that the policy does not hold, and
/// when it was first refused.
#[derive(Debug, Clone)]
struct UnlistedEntry {
    head: String,
    since: Instant,
}

/// The X9.63 key that the relay lists for the device `device_id` among `signers`.
fn signer_key(signers: &[Signer], device_id: u64) -> Option<Vec<u8>> {
    signers
        .iter()
        .find(|signer| signer.device_id == device_id)
        .and_then(|signer| decode_b64u(&signer.public_key))
}

/// How one of `signers` signed `head` (contract section 13, check 3): a live device of the
/// team for any version, a removed device only for a version up to the last one it pushed
/// while it was a member. With `allowed` (a vault store of a Connect account) the signer's
/// key must also be one that the policy allows in `role`, with the store's anchor `anchor`
/// ([`Signing`]); without it every signer of the team that signed is
/// [`Signing::Accepted`].
fn signed_by_member(
    head: &SignedHead,
    signers: &[Signer],
    allowed: Option<&SignerSource>,
    role: Role,
    anchor: u64,
) -> Signing {
    let Some(key) = signers
        .iter()
        .find(|signer| signer.device_id == head.fields.device_id)
        .filter(|signer| {
            !signer.removed
                || signer
                    .last_version
                    .is_some_and(|last| head.fields.version <= last)
        })
        .and_then(|signer| decode_b64u(&signer.public_key))
        .filter(|key| key.len() == 65 && key[0] == 0x04)
    else {
        return Signing::No;
    };
    match allowed {
        None if head.verify(&key) => Signing::Accepted,
        None => Signing::No,
        Some(allowed) => {
            let Some(policy) = allowed.policy().map(|p| p.for_team(&head.fields.team_id)) else {
                return Signing::No;
            };
            if head.is_pq() {
                let mut bindings = policy.pq.iter().filter(|binding| binding.identity == key);
                let Some(binding) = bindings.next() else {
                    return Signing::Unlisted;
                };
                // Ambiguous authority is refused, even if one key verifies.
                if bindings.next().is_some() || !head.verify_pq(&binding.public_key) {
                    return Signing::No;
                }
            } else if !head.verify(&key) {
                return Signing::No;
            }
            // v1 is historical evidence only. `RelayTransport::signing` checks the
            // exact local checkpoint for a current v1 head before reaching here.
            policy.signing(&key, role, anchor)
        }
    }
}

/// "Device N merged version V" (contract section 9). The app sends it after a merge;
/// "Received by …" shows it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Receipt {
    pub device_id: u64,
    #[serde(default)]
    pub device_name: String,
    pub version: u64,
    pub at: u64,
}

/// Link the chain `entries` (versions `since + 1` onward) to the anchor: the first
/// `previous` is the anchor hash, each later `previous` is the hash of the entry
/// before, and `verify` accepts each entry. Returns the version and the hash of the
/// last entry. Any break is [`SyncError::ForkedCopy`] (contract section 13, check 5).
pub(crate) fn link_chain(
    since: u64,
    anchor: &str,
    chain_from: Option<u64>,
    entries: &[SignedHead],
    mut verify: impl FnMut(&SignedHead) -> Result<bool, SyncError>,
) -> Result<(u64, String), SyncError> {
    if entries.is_empty() || chain_from != Some(since + 1) {
        return Err(SyncError::ForkedCopy);
    }
    let mut version = since;
    let mut previous = anchor.to_owned();
    for entry in entries {
        if entry.fields.version != version + 1 || entry.fields.previous != previous {
            return Err(SyncError::ForkedCopy);
        }
        if !verify(entry)? {
            return Err(SyncError::ForkedCopy);
        }
        version += 1;
        previous = entry.hash();
    }
    Ok((version, previous))
}

/// Whether `key` is a key that left the signers of the store of `session`, by its policy
/// now ([`SignerPolicy::for_team`]): for a store of this account a key that the device list
/// of this Mac held and removed ([`SignerPolicy::left`]); for a store shared between
/// accounts also an ended key of another account of the store (section 16.6).
fn departed_key(session: &Session, key: &[u8]) -> bool {
    session.policy_now().is_some_and(|policy| {
        let policy = policy.for_team(&session.team_id);
        policy.left_key(key) && !policy.accepts(key)
    })
}

// ---- The transport. ----

#[derive(Debug, Clone, Default)]
struct Anchor {
    /// The version that this Mac saw last, and its head hash. 0 and `None`: no anchor.
    version: u64,
    hash: Option<String>,
    /// The current head that the last [`RelayTransport::head`] accepted.
    current: Option<(u64, String)>,
    /// That head was signed by a device that left the account ([`Signing::Left`]): a live
    /// device of the account pushes a head of its own over it at its next sync.
    current_departed: bool,
    /// A locally anchored classical account head needs a v2 checkpoint even when
    /// its vault content did not change.
    current_legacy: bool,
    /// Ciphertext deletion is availability only; it never resets this signed anchor.
    current_deleted: bool,
}

/// The relay as a [`SyncTransport`]: the head with its checks, the snapshot download,
/// the push with `If-Match`, and the long poll.
#[derive(Debug, Clone)]
pub struct RelayTransport {
    session: Arc<Session>,
    /// The vault id that a head must name. `None` before an adoption: the copy
    /// decides, and the adoption checks it.
    vault_id: Option<String>,
    max_bytes: u64,
    anchor: Arc<Mutex<Anchor>>,
    /// Every relay call of this transport ends by then (the step before a lock).
    deadline: Option<Instant>,
    /// Which keys may sign a head of this copy, when set ([`Self::with_signer_policy`]).
    signer_keys: Option<SignerSource>,
    /// What the checks note for the window ([`HeadNotes`]).
    notes: Arc<HeadNotes>,
    /// The one head of a device that left that the owner accepted, once
    /// ([`RelaySync::use_departed_copy`]).
    departed: Option<DepartedHead>,
    /// The download of a new device ([`JoinedDevice::download`]): with no anchor, the chain
    /// below the head of a vault store is checked too ([`Self::check_first_chain`]).
    first_chain: bool,
    /// The head (version, hash) that the owner took without its earlier history
    /// ([`Self::with_head_without_history`]).
    without_history: Option<(u64, String)>,
    /// The one current head that the owner chose to take with "Use the relay copy…" (its
    /// version and hash, [`RelaySync::use_relay_copy_approved`]): with no anchor, any other
    /// head is [`SyncError::StaleCopy`], and nothing changes.
    approved: Option<(u64, String)>,
}

impl RelayTransport {
    pub(crate) fn new(
        session: Arc<Session>,
        vault_id: Option<&str>,
        anchor_version: u64,
        anchor_hash: Option<&str>,
        max_bytes: u64,
    ) -> Self {
        let signer_keys = session.signer_keys.clone();
        Self {
            session,
            vault_id: vault_id.map(str::to_owned),
            max_bytes,
            anchor: Arc::new(Mutex::new(Anchor {
                version: anchor_version,
                hash: anchor_hash.map(str::to_owned),
                current: None,
                current_departed: false,
                current_legacy: false,
                current_deleted: false,
            })),
            deadline: None,
            signer_keys,
            notes: Arc::default(),
            departed: None,
            first_chain: false,
            without_history: None,
            approved: None,
        }
    }

    /// The transport of the download of a new device: with no anchor, the chain below the
    /// head of a vault store is checked as well. "Use the relay copy…" of a device that
    /// has the vault keeps its trust in the current head alone.
    pub(crate) fn with_first_chain_check(mut self) -> Self {
        self.first_chain = true;
        self
    }

    /// Take only the current head of version `version` with the hash `hash` when there is no
    /// anchor ("Use the relay copy…" after the owner check that named it).
    pub(crate) fn with_approved_head(mut self, version: u64, hash: &str) -> Self {
        self.approved = Some((version, hash.to_owned()));
        self
    }

    /// The transport with the notes `notes` of its relay sync.
    pub(crate) fn with_notes(mut self, notes: Arc<HeadNotes>) -> Self {
        self.notes = notes;
        self
    }

    /// Accept `head`, a head of a device that left the account after the anchor of this
    /// Mac, once, as the owner chose: only that version with that hash, signed by that key
    /// and device. Any other head is checked as usual.
    pub(crate) fn with_departed(mut self, head: DepartedHead) -> Self {
        self.departed = Some(head);
        self
    }

    /// Accept a head, and each head of its chain, only when the key of its signer is one
    /// of `keys` (X9.63): for a vault store of a Connect account, the keys of the
    /// verified devices of the account (`ConnectAccount::verified_keys`). A device that
    /// Connect lists but this Mac did not verify signs nothing that this Mac merges.
    pub fn with_signer_keys(self, keys: Vec<Vec<u8>>) -> Self {
        self.with_signer_policy(SignerPolicy::only(keys))
    }

    /// Accept a head, and each head of its chain, only when `policy` allows the key of
    /// its signer: a vault store of a Connect account ([`SignerPolicy`]).
    pub fn with_signer_policy(mut self, policy: SignerPolicy) -> Self {
        self.signer_keys = Some(SignerSource::Fixed(Arc::new(policy)));
        self
    }

    /// How a device of `signers` that this transport accepts signed `head` in `role`, with
    /// the anchor `anchor` of this copy.
    fn signing(&self, head: &SignedHead, signers: &[Signer], role: Role, anchor: u64) -> Signing {
        if !self.session.key.is_account() {
            let credentials = lock(&self.session.standalone);
            let Some(credentials) = credentials.as_ref() else {
                return Signing::No;
            };
            let authority = &credentials.authority;
            if head.fields.team_id != self.session.team_id {
                return Signing::No;
            }
            let held = lock(&self.anchor);
            let exact = held.version == head.fields.version
                && held.hash.as_deref() == Some(head.hash().as_str());
            // Legacy signatures do not establish authority. Only the exact bytes
            // committed by a local anchor or root-signed migration checkpoint count.
            if !head.is_pq() {
                if HeadFields::parse(&head.text).as_ref() != Some(&head.fields) {
                    return Signing::No;
                }
                return if exact || authority.is_checkpoint(head) {
                    Signing::Accepted
                } else {
                    Signing::No
                };
            }
            if authority.verify_head(head) {
                return Signing::Accepted;
            }
            return if (role == Role::Below || exact) && authority.verify_historical_head(head) {
                Signing::Left
            } else {
                Signing::No
            };
        }
        if self.signer_keys.is_some() && !head.is_pq() && matches!(role, Role::Head(_)) {
            let held = lock(&self.anchor);
            let exact = held.version == head.fields.version
                && held.hash.as_deref() == Some(head.hash().as_str());
            let approved = self.approved.as_ref().is_some_and(|(version, hash)| {
                *version == head.fields.version && *hash == head.hash()
            });
            if !exact && !approved {
                return Signing::No;
            }
        }
        match signed_by_member(head, signers, self.signer_keys.as_ref(), role, anchor) {
            Signing::LeftAfterAnchor if self.takes_departed(head, signers) => Signing::Left,
            signing => signing,
        }
    }

    /// Whether `head` is the head of a device that left that the owner accepted.
    fn takes_departed(&self, head: &SignedHead, signers: &[Signer]) -> bool {
        self.departed.as_ref().is_some_and(|departed| {
            departed.version == head.fields.version
                && departed.device_id == head.fields.device_id
                && departed.head_hash == head.hash()
                && signer_key(signers, departed.device_id).as_deref()
                    == Some(departed.key.as_slice())
        })
    }

    /// The refusal of the current head `head` (its hash), or of a chain entry below it, by
    /// a key that the policy does not hold: [`SyncError::ChecksDeviceList`] until a device
    /// list that verified on this Mac, asked of Connect after the first refusal of that
    /// head, still refuses it, then [`SyncError::UnknownSigner`] (for the current head
    /// itself, `Damaged`). A list that did not verify, or one asked before the refusal,
    /// ends nothing.
    ///
    /// A policy of its own ([`SignerSource::Fixed`]: the join of a store of this account
    /// alone, or an adoption, which verified the list just before) waits for no list: its
    /// refusal is final at once. The join of a store shared between accounts follows the
    /// slot of the account's signers instead (`RelaySync::joined_from_store`).
    fn unlisted(&self, head: &str) -> SyncError {
        if matches!(self.signer_keys, Some(SignerSource::Fixed(_))) {
            return SyncError::UnknownSigner;
        }
        let listed = *lock(&self.notes.listed);
        let mut held = lock(&self.notes.unlisted);
        match held.as_ref() {
            Some(seen) if seen.head == head && listed.is_some_and(|asked| asked > seen.since) => {
                SyncError::UnknownSigner
            }
            Some(seen) if seen.head == head => SyncError::ChecksDeviceList,
            _ => {
                *held = Some(UnlistedEntry {
                    head: head.to_owned(),
                    since: Instant::now(),
                });
                SyncError::ChecksDeviceList
            }
        }
    }

    /// Whether the owner took `head` without its earlier history
    /// ([`Self::with_head_without_history`]).
    fn takes_without_history(&self, head: &SignedHead) -> bool {
        self.without_history
            .as_ref()
            .is_some_and(|(version, hash)| *version == head.fields.version && *hash == head.hash())
    }

    /// A first download whose chain holds an entry by a key that a fresh list still does
    /// not hold: [`SyncError::HistoryUnverified`] (the head noted for the owner's choice)
    /// when a device of a verified list signed `head`, else `Damaged`.
    fn history_refused(&self, head: &SignedHead, signers: &[Signer]) -> SyncError {
        if self.signing(head, signers, Role::Head(head.fields.version), 0) != Signing::Accepted {
            return SyncError::Damaged;
        }
        *lock(&self.notes.history) =
            signer_key(signers, head.fields.device_id).map(|key| DepartedHead {
                key,
                device_id: head.fields.device_id,
                version: head.fields.version,
                head_hash: head.hash(),
                time: head.fields.time,
            });
        SyncError::HistoryUnverified
    }

    /// The first download takes `head` without the checks of the entries below it whose
    /// key no list verifies, as the owner chose ("Take This Copy Without Its Earlier
    /// History…"): only that head, still signed by a device of a verified list, and a chain
    /// that links to it; any other head is checked as usual.
    pub(crate) fn with_head_without_history(mut self, head: &DepartedHead) -> Self {
        self.without_history = Some((head.version, head.head_hash.clone()));
        self
    }

    /// Re-sign a departed writer's head or an anchored legacy account head even
    /// when the encrypted vault has no content changes.
    fn head_needs_checkpoint(&self) -> bool {
        let anchor = lock(&self.anchor);
        anchor.current_departed || anchor.current_legacy
    }

    /// End every relay call of this transport by `deadline`.
    pub(crate) fn with_deadline(mut self, deadline: Option<Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    /// The deadline of a download or an upload: `TRANSFER_LIMIT` from now, or the
    /// deadline of the transport when it comes first.
    fn transfer_deadline(&self) -> Option<Instant> {
        let limit = Instant::now() + TRANSFER_LIMIT;
        Some(self.deadline.map_or(limit, |deadline| deadline.min(limit)))
    }

    /// The Mac merged or pushed version `version` with head hash `hash`: the anchor
    /// of the next check.
    pub(crate) fn set_anchor(&self, version: u64, hash: &str) {
        let mut anchor = lock(&self.anchor);
        anchor.version = version;
        anchor.hash = Some(hash.to_owned());
        if anchor
            .current
            .as_ref()
            .is_none_or(|(held, _)| *held != version)
        {
            anchor.current_departed = false;
            anchor.current_legacy = false;
            anchor.current_deleted = false;
        }
        anchor.current = Some((version, hash.to_owned()));
    }

    /// `GET /v1/sync/head?since=N&wait=S`. A long poll ends at once when the session
    /// closes.
    pub(crate) fn head_view(&self, since: u64, wait: Duration) -> Result<HeadView, ApiError> {
        self.session.require_standalone_sync()?;
        let seconds = wait.min(MAX_WAIT).as_secs();
        let path = if seconds > 0 {
            format!("/v1/sync/head?since={since}&wait={seconds}")
        } else {
            format!("/v1/sync/head?since={since}")
        };
        self.session.authed_by(self.deadline, |bearer| {
            let mut request = Request::new("GET", path.clone(), Some(bearer));
            request.wait = Duration::from_secs(seconds);
            self.session.bind(&mut request, self.deadline);
            call(&self.session.url, &request)
        })
    }

    /// `POST /v1/sync/receipt`: this Mac merged `version`. Best effort.
    fn send_receipt(&self, version: u64) {
        let _ = self.session.authed_by(self.deadline, |bearer| {
            let mut request = json_request(
                "POST",
                "/v1/sync/receipt",
                Some(bearer),
                &serde_json::json!({"version": version}),
            );
            self.session.bind(&mut request, self.deadline);
            call::<IgnoredAny>(&self.session.url, &request)
        });
    }

    /// Checks 1 to 3 of section 13: the team, the vault, and the signature of a device
    /// of the team that `signers` lists, with the anchor `anchor` of this copy. Answers
    /// how the current head is signed: by an accepted key, or by a key that left (up to the
    /// anchor). A head of a key that left, after the anchor, is
    /// [`SyncError::WaitsForAccountDevice`]; any other signer is `Damaged`.
    fn check_identity(
        &self,
        head: &SignedHead,
        signers: &[Signer],
        anchor: u64,
    ) -> Result<Signing, SyncError> {
        if head.fields.team_id != self.session.team_id {
            return Err(SyncError::Damaged);
        }
        if let Some(vault_id) = &self.vault_id
            && &head.fields.vault_id != vault_id
        {
            return Err(SyncError::OtherVault);
        }
        match self.signing(head, signers, Role::Head(head.fields.version), anchor) {
            signing @ (Signing::Accepted | Signing::Left) => Ok(signing),
            Signing::LeftAfterAnchor => {
                *lock(&self.notes.waiting) =
                    signer_key(signers, head.fields.device_id).map(|key| DepartedHead {
                        key,
                        device_id: head.fields.device_id,
                        version: head.fields.version,
                        head_hash: head.hash(),
                        time: head.fields.time,
                    });
                Err(SyncError::WaitsForAccountDevice)
            }
            // A device that this Mac has not learned yet (it may have joined since the
            // last device list): the list is read again first, and only a fresh list that
            // still does not hold it makes the copy damaged.
            Signing::Unlisted => Err(match self.unlisted(&head.hash()) {
                SyncError::UnknownSigner => SyncError::Damaged,
                waiting => waiting,
            }),
            Signing::No => Err(SyncError::Damaged),
        }
    }

    /// The chain below `head` at the first download of a new device of a vault store of an
    /// account (no anchor), from the answer `view` of `since=0` on: the entries link to each other and
    /// end at `head`, each is of this team and vault, and each is signed by a device of the
    /// list or a key that left it, as at any later check. Only the entries that the relay
    /// serves can be checked: the chain must start at version 1, or at the oldest head that
    /// the relay says it keeps (`kept_from`, above 1 once it dropped older heads), and reach
    /// the head with no gap. A chain that starts later than that is `Damaged`, except a
    /// chain of the head alone when it is the head of a device that left that the owner
    /// took ([`Self::with_departed`]).
    /// A signer that this device does not know yet waits for the device list
    /// ([`Self::unlisted`]); any other break is `Damaged`.
    fn check_first_chain(&self, head: &SignedHead, mut view: HeadView) -> Result<(), SyncError> {
        let mut since = 0;
        let mut link: Option<String> = None;
        let mut checked_entries = 0usize;
        for _ in 0..MAX_CHAIN_PAGES {
            checked_entries = checked_entries.saturating_add(view.chain.len());
            if checked_entries > MAX_CHAIN_ENTRIES {
                return Err(SyncError::Damaged);
            }
            let mut entries = Vec::with_capacity(view.chain.len());
            for entry in &view.chain {
                let parsed = SignedHead::from_wire(&entry.head, &entry.signature)
                    .filter(|parsed| parsed.fields.version == entry.version)
                    .ok_or(SyncError::Damaged)?;
                entries.push(parsed);
            }
            let first = entries.first().ok_or(SyncError::Damaged)?;
            let (from, anchor) = match &link {
                Some(hash) => (since, hash.clone()),
                None if view.chain_from == Some(1) => (0, NO_PREVIOUS.to_owned()),
                // The relay dropped the heads below the ones it keeps: the chain is checked
                // from the oldest kept head, whose `previous` names a head that is gone.
                None if view.chain_from.is_some_and(|from| from > 1)
                    && view.kept_from == view.chain_from
                    && first.fields.version <= head.fields.version =>
                {
                    // A relay keeps the newest `KEPT_HEADS` heads: a cut that keeps fewer is
                    // not its rule, and only the owner's choice takes such a copy.
                    let kept = head.fields.version - first.fields.version + 1;
                    let rule = lock(&self.notes.kept_heads).unwrap_or(KEPT_HEADS);
                    if kept < rule && !self.takes_without_history(head) {
                        return Err(self.history_refused(head, &view.signers));
                    }
                    (
                        first.fields.version.saturating_sub(1),
                        first.fields.previous.clone(),
                    )
                }
                // A cut history: the entries below the head are not there to check. Only the
                // head of a device that left, which the owner took by its owner check, goes.
                None if entries.len() == 1
                    && first.text == head.text
                    && self.departed.as_ref().is_some_and(|departed| {
                        departed.version == head.fields.version && departed.head_hash == head.hash()
                    }) =>
                {
                    (
                        first.fields.version.saturating_sub(1),
                        first.fields.previous.clone(),
                    )
                }
                None => return Err(SyncError::Damaged),
            };
            let linked = link_chain(from, &anchor, view.chain_from, &entries, |entry| {
                let same_vault = self
                    .vault_id
                    .as_ref()
                    .is_none_or(|vault_id| &entry.fields.vault_id == vault_id)
                    && entry.fields.vault_id == head.fields.vault_id;
                if entry.fields.team_id != self.session.team_id || !same_vault {
                    return Ok(false);
                }
                let role = if entry.text == head.text {
                    Role::Head(entry.fields.version)
                } else {
                    Role::Below
                };
                match self.signing(entry, &view.signers, role, 0) {
                    Signing::Accepted | Signing::Left => Ok(true),
                    // The owner took this head without its earlier history.
                    Signing::Unlisted
                        if role == Role::Below && self.takes_without_history(head) =>
                    {
                        Ok(true)
                    }
                    // A first download offers no relay copy to take instead: a signer that a
                    // fresh list still does not hold makes the copy damaged, or, below a head
                    // of a verified device, waits for the owner's choice.
                    Signing::Unlisted => Err(match self.unlisted(&head.hash()) {
                        SyncError::UnknownSigner => self.history_refused(head, &view.signers),
                        waiting => waiting,
                    }),
                    // The head itself passed `check_identity`, also a head of a device that
                    // left that the owner took.
                    Signing::LeftAfterAnchor if entry.text == head.text => Ok(true),
                    Signing::LeftAfterAnchor | Signing::No => Ok(false),
                }
            });
            let (last, hash) = match linked {
                Ok(linked) => linked,
                Err(SyncError::ForkedCopy) => return Err(SyncError::Damaged),
                Err(error) => return Err(error),
            };
            if last == head.fields.version {
                return match entries.last() {
                    Some(entry) if entry.text == head.text => Ok(()),
                    _ => Err(SyncError::Damaged),
                };
            }
            if last > head.fields.version {
                return Err(SyncError::Damaged);
            }
            since = last;
            link = Some(hash);
            view = self.head_view(since, Duration::ZERO).map_err(sync_error)?;
            if view.version != head.fields.version {
                // The copy moved on meanwhile: the next check starts again.
                return Err(SyncError::RelayBusy);
            }
        }
        Err(SyncError::Damaged)
    }

    /// Accept `head`, signed as `signing`, as the current copy.
    fn accept(&self, head: SignedHead, signing: Signing) -> Result<Remote, SyncError> {
        if head.fields.size > self.max_bytes {
            return Err(SyncError::TooLarge);
        }
        let sha256 = hash_from_hex(&head.fields.snapshot_sha256).ok_or(SyncError::Damaged)?;
        let mut anchor = lock(&self.anchor);
        anchor.current = Some((head.fields.version, head.hash()));
        anchor.current_departed = signing == Signing::Left;
        anchor.current_legacy = self.signer_keys.is_some() && !head.is_pq();
        drop(anchor);
        self.notes.clear();
        Ok(Remote::Head(RemoteHead {
            version: head.fields.version,
            sha256,
            size: head.fields.size,
            signed: Some(Box::new(head)),
        }))
    }

    fn device_id(&self) -> Result<u64, SyncError> {
        self.session.device_id().ok_or(SyncError::NotEnabled)
    }
}

impl SyncTransport for RelayTransport {
    /// The current head after the checks of section 13. An empty relay is `Empty`; an
    /// empty relay after this Mac saw a version is `StaleCopy`. A chain of more than
    /// 1000 heads comes in pages, oldest first: the Mac reads on from the last one.
    fn head(&self) -> Result<Remote, SyncError> {
        if !self.session.key.is_account() {
            self.session.load_standalone_authority(self.device_id()?)?;
            let held = lock(&self.session.standalone);
            let held = held
                .as_ref()
                .ok_or(SyncError::StandaloneEnrollmentRequired)?;
            if let Some(checkpoint) = held.authority.checkpoint() {
                if self
                    .vault_id
                    .as_ref()
                    .is_some_and(|id| id != &checkpoint.vault_id)
                {
                    return Err(SyncError::OtherVault);
                }
                let mut anchor = lock(&self.anchor);
                if anchor.version == 0 {
                    anchor.version = checkpoint.version;
                    anchor.hash = Some(checkpoint.head_sha256.clone());
                }
            }
        }
        let anchor = lock(&self.anchor).clone();
        let mut since = anchor.version;
        let mut link = anchor.hash.clone();
        let mut checked_entries = 0usize;
        for _ in 0..MAX_CHAIN_PAGES {
            let view = self.head_view(since, Duration::ZERO).map_err(sync_error)?;
            checked_entries = checked_entries.saturating_add(view.chain.len());
            if checked_entries > MAX_CHAIN_ENTRIES {
                return Err(SyncError::ForkedCopy);
            }
            if view.version == 0 {
                if anchor.version > 0 {
                    return Err(SyncError::StaleCopy);
                }
                lock(&self.anchor).current = Some((0, NO_PREVIOUS.to_owned()));
                return Ok(Remote::Empty);
            }
            let head = view
                .head
                .as_deref()
                .zip(view.signature.as_deref())
                .and_then(|(head, signature)| SignedHead::from_wire(head, signature))
                .filter(|head| head.fields.version == view.version)
                .ok_or(SyncError::Damaged)?;
            let signing = self.check_identity(&head, &view.signers, anchor.version)?;
            lock(&self.anchor).current_deleted = view.snapshot_deleted;
            let served_key = if self.session.key.is_account() {
                signer_key(&view.signers, head.fields.device_id)
            } else {
                lock(&self.session.standalone)
                    .as_ref()
                    .and_then(|held| held.authority.writer(head.fields.device_id))
                    .and_then(|writer| decode_b64u(&writer.identity))
            };
            *lock(&self.notes.served) = served_key.map(|key| DepartedHead {
                key,
                device_id: head.fields.device_id,
                version: head.fields.version,
                head_hash: head.hash(),
                time: head.fields.time,
            });
            if anchor.version == 0
                && let Some((version, hash)) = &self.approved
                && (head.fields.version != *version || head.hash() != *hash)
            {
                // Not the copy that the owner chose: nothing is taken.
                return Err(SyncError::StaleCopy);
            }
            if anchor.version == 0 {
                // No anchor: trust on first use, behind the owner's action. The download of
                // a new device of an account checks the chain below the head first.
                if self.first_chain && self.signer_keys.is_some() {
                    self.check_first_chain(&head, view)?;
                }
                return self.accept(head, signing);
            }
            let version = head.fields.version;
            if version < anchor.version
                || (version == anchor.version && Some(head.hash()) != anchor.hash)
            {
                return Err(SyncError::StaleCopy);
            }
            if version == anchor.version {
                return self.accept(head, signing);
            }
            let mut entries = Vec::with_capacity(view.chain.len());
            for entry in &view.chain {
                let parsed = SignedHead::from_wire(&entry.head, &entry.signature)
                    .filter(|parsed| parsed.fields.version == entry.version)
                    .ok_or(SyncError::ForkedCopy)?;
                entries.push(parsed);
            }
            let anchor_hash = link.clone().ok_or(SyncError::ForkedCopy)?;
            let (last, hash) =
                link_chain(since, &anchor_hash, view.chain_from, &entries, |entry| {
                    let same_vault = self
                        .vault_id
                        .as_ref()
                        .is_none_or(|vault_id| &entry.fields.vault_id == vault_id);
                    // Below the head, which an accepted key signed: a key that left signs
                    // too, since the device that signed above it had taken it.
                    let role = if entry.text == head.text {
                        Role::Head(entry.fields.version)
                    } else {
                        Role::Below
                    };
                    if entry.fields.team_id != self.session.team_id || !same_vault {
                        return Ok(false);
                    }
                    match self.signing(entry, &view.signers, role, anchor.version) {
                        Signing::Accepted | Signing::Left => Ok(true),
                        // A device that this Mac has not learned yet: the window asks
                        // Connect for the device list before it offers the relay copy.
                        Signing::Unlisted => Err(self.unlisted(&head.hash())),
                        Signing::LeftAfterAnchor | Signing::No => Ok(false),
                    }
                })?;
            if last == version {
                return match entries.last() {
                    Some(entry) if entry.text == head.text => self.accept(head, signing),
                    _ => Err(SyncError::ForkedCopy),
                };
            }
            if last > version {
                return Err(SyncError::ForkedCopy);
            }
            // The answer holds the oldest 1000 heads: read on from the last one.
            since = last;
            link = Some(hash);
        }
        Err(SyncError::ForkedCopy)
    }

    /// `GET /v1/sync/snapshot?version=N`, streamed to `dest` while it is hashed. The
    /// bytes must have the hash and the size of the head. A lock ends it at once, and it
    /// ends after `TRANSFER_LIMIT`.
    fn fetch(&self, head: &RemoteHead, dest: &Path) -> Result<(File, String), SyncError> {
        if lock(&self.anchor).current_deleted {
            return Err(SyncError::RelayCopyDeleted);
        }
        let signed = head.signed.as_ref().ok_or(SyncError::Damaged)?;
        if head.size > self.max_bytes {
            return Err(SyncError::TooLarge);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dest)
            .map_err(|_| SyncError::Io)?;
        let file = Mutex::new(file);
        let path = format!("/v1/sync/snapshot?version={}", head.version);
        let deadline = self.transfer_deadline();
        let result = self.session.authed_by(self.deadline, |bearer| {
            if let Some(left) = rate_limited(&self.session.url) {
                return Err(rate_limit_error(left));
            }
            let mut out = lock(&file);
            out.set_len(0).map_err(|_| SyncError::Io)?;
            out.rewind().map_err(|_| SyncError::Io)?;
            let mut request = Request::new("GET", path.clone(), Some(bearer));
            self.session.bind(&mut request, deadline);
            let (answer, got) =
                relay_http::download(&self.session.url, &request, &mut out, head.size)
                    .map_err(http_error)?;
            match got {
                Some(got) => Ok((answer, got)),
                None => Err(decode::<IgnoredAny>(&answer)
                    .err()
                    .unwrap_or(ApiError::Unreachable)),
            }
        });
        let checked = result.map_err(sync_error).and_then(|(answer, got)| {
            let header_matches = answer
                .header("x-apassy-sync-head")
                .is_none_or(|text| text == signed.head_b64u());
            if got.sha256 == head.sha256 && got.size == head.size && header_matches {
                Ok(to_hex(&got.sha256))
            } else {
                Err(SyncError::Damaged)
            }
        });
        let mut file = file.into_inner().unwrap_or_else(PoisonError::into_inner);
        match checked.and_then(|hash| {
            file.rewind().map_err(|_| SyncError::Io)?;
            Ok(hash)
        }) {
            Ok(hash) => Ok((file, hash)),
            Err(error) => {
                drop(file);
                let _ = fs::remove_file(dest);
                Err(error)
            }
        }
    }

    /// `PUT /v1/sync/snapshot` with a new signed head and `If-Match`. The relay
    /// transport never pushes without `If-Match`: `Any` uses the version that the last
    /// [`Self::head`] saw. A lock ends it at once, and it ends after `TRANSFER_LIMIT`.
    /// The token must last until then: the relay reads it again after the body.
    fn put(
        &self,
        file: &Path,
        sha256: &[u8; 32],
        expect: Precondition,
    ) -> Result<RemoteHead, SyncError> {
        self.session.require_standalone_sync()?;
        let current = lock(&self.anchor).current.clone();
        let base = match expect {
            Precondition::Absent => 0,
            Precondition::Version(version) => version,
            Precondition::Any => current.as_ref().map_or(0, |(version, _)| *version),
        };
        let previous = if base == 0 {
            NO_PREVIOUS.to_owned()
        } else {
            match current {
                Some((version, hash)) if version == base => hash,
                // The head of that version was not checked: look again first.
                _ => return Err(SyncError::PreconditionFailed),
            }
        };
        let size = fs::metadata(file).map_err(|_| SyncError::Io)?.len();
        if size > self.max_bytes || size > MAX_SNAPSHOT_BYTES {
            return Err(SyncError::TooLarge);
        }
        let fields = HeadFields {
            vault_id: self.vault_id.clone().ok_or(SyncError::NotEnabled)?,
            version: base + 1,
            snapshot_sha256: to_hex(sha256),
            size,
            previous,
            team_id: self.session.team_id.clone(),
            device_id: self.device_id()?,
            time: unix_now(),
        };
        let signed = self.session.sign_head(fields)?;
        {
            let policy = self
                .signer_keys
                .as_ref()
                .and_then(SignerSource::policy)
                .map(|p| p.for_team(&self.session.team_id))
                .ok_or(SyncError::UnknownSigner)?;
            let identity = self.session.key.public_key();
            let mut keys = policy.pq.iter().filter(|key| key.identity == identity);
            let binding = keys.next().ok_or(SyncError::UnknownSigner)?;
            if keys.next().is_some()
                || !policy.accepts(identity)
                || !signed.verify_pq(&binding.public_key)
            {
                return Err(SyncError::UnknownSigner);
            }
        }
        let (head_header, signature_header) = (signed.head_b64u(), signed.signature_b64u());
        let deadline = self.transfer_deadline();
        let pushed = self
            .session
            .authed_until(self.deadline, deadline, |bearer| {
                let mut request = Request::new("PUT", "/v1/sync/snapshot".to_owned(), Some(bearer));
                self.session.bind(&mut request, deadline);
                request.headers.push(("If-Match", format!("\"{base}\"")));
                request
                    .headers
                    .push(("X-Apassy-Sync-Head", head_header.clone()));
                request
                    .headers
                    .push(("X-Apassy-Sync-Signature", signature_header.clone()));
                request.body = Body::File(file, size);
                call::<IgnoredAny>(&self.session.url, &request)
            });
        match pushed {
            Ok(_) => {}
            Err(ApiError::Broken) => {
                // Unknown outcome (section 10): the push landed when the relay has
                // this head as the next version.
                let view = self.head_view(base, Duration::ZERO).map_err(sync_error)?;
                if view.version != base + 1 || view.head.as_deref() != Some(head_header.as_str()) {
                    return Err(SyncError::RelayUnreachable);
                }
            }
            Err(error) => return Err(sync_error(error)),
        }
        let hash = signed.hash();
        lock(&self.anchor).current = Some((base + 1, hash));
        Ok(RemoteHead {
            version: base + 1,
            sha256: *sha256,
            size,
            signed: Some(Box::new(signed)),
        })
    }

    /// The long poll of section 11: `GET /v1/sync/head?since=N&wait=25`. True when the
    /// relay has another version than `since`.
    fn wait_for_change(&self, since: u64, timeout: Duration) -> Result<bool, SyncError> {
        let view = self.head_view(since, timeout).map_err(sync_error)?;
        Ok(view.version != since)
    }
}

/// Store the relay identity of `session` as the sync membership of `vault`: its own key
/// in the row, or an account row without a private key for a vault store of Apassy
/// Connect (schema 34).
fn store_session_row(
    vault: &mut Vault,
    session: &Session,
    device_id: u64,
) -> Result<(), SyncError> {
    match &session.key {
        SessionKey::Own(key) => {
            let row = RelayDevice {
                relay_url: session.url.as_str().to_owned(),
                team_id: session.team_id.clone(),
                device_id,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().ok_or(SyncError::Damaged)?.clone(),
                created_at: 0,
                account_key: false,
            };
            vault.set_relay_device(&row)?;
            if session.fresh_standalone_enrollment.load(Ordering::SeqCst) {
                vault.complete_standalone_sync_reenrollment(
                    session.url.as_str(),
                    &session.team_id,
                    device_id,
                    key.public_key(),
                )?;
                session
                    .fresh_standalone_enrollment
                    .store(false, Ordering::SeqCst);
            }
            Ok(())
        }
        SessionKey::Account(signer) => Ok(vault.set_account_relay_device(
            session.url.as_str(),
            &session.team_id,
            device_id,
            signer.public_key(),
        )?),
    }
}

// ---- The engine. ----

/// A failure after the session closed (a lock, a pause, a quit) is `Locked`: the relay
/// call ended on purpose.
fn ended_by_lock<T>(session: &Session, result: Result<T, SyncError>) -> Result<T, SyncError> {
    match result {
        Err(_) if session.cancel.is_closed() => Err(SyncError::Vault(VaultErrorKind::Locked)),
        other => other,
    }
}

/// Whether this Mac saw a relay version: an anchor of the state.
fn has_anchor(state: &SyncState) -> bool {
    state.last_remote_version != 0 || state.last_head_sha256.is_some()
}

/// The purposes of the work files of a relay sync: `.<state>.relay.<purpose>` in the
/// work folder.
const WORK_PURPOSES: [&str; 3] = ["merge", "push", "passphrase"];

/// Remove the relay work files that a crash or a kill left in `<data_dir>/sync`: the
/// files `.<name>.relay.<purpose>` of every state name (also of "Turn on", whose state
/// name differs) and the downloads of a Mac that joins (`.<team>-<device>.relay.adopt`).
/// They are copies of a vault under the passphrase of that time. Call it at the start of
/// the app, before any relay call runs.
pub fn clear_relay_work(data_dir: &Path) {
    let Ok(entries) = fs::read_dir(data_dir.join("sync")) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.')
            && name.contains(".relay.")
            && entry.file_type().is_ok_and(|kind| !kind.is_dir())
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// The paths and the relay of the sync of one vault. The engine does not change them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayConfig {
    /// The live local vault file.
    pub vault_path: PathBuf,
    /// The relay origin.
    pub url: String,
    /// The local sync state file (JSON), in the Apassy data folder.
    pub state_path: PathBuf,
    /// A private folder for the copies that a merge reads and a push strips.
    pub work_dir: PathBuf,
    /// How the client checks the relay's certificate: pinned for a node
    /// (node-pairing-v1). [`TlsTrust::System`] from [`Self::in_data_dir`].
    pub trust: TlsTrust,
    /// The alternative destinations of a pinned relay, `host:port` each, in order, and
    /// its Connect route last (node-pairing-v1 section 7a).
    pub alt: Vec<String>,
    /// What dials the Connect route of a pinned relay ([`Self::with_dialer`], the iPhone
    /// core). None: the route is kept and never dialled.
    dialer: Option<super::relay_http::DialerRef>,
}

impl RelayConfig {
    /// The usual layout: the state file `<data_dir>/sync/<state_name>.json`, and the
    /// work folder `<data_dir>/sync`. The relay has system trust ([`Self::with_trust`]
    /// pins it).
    pub fn in_data_dir(data_dir: &Path, vault_path: &Path, url: &str, state_name: &str) -> Self {
        let dir = data_dir.join("sync");
        Self {
            vault_path: vault_path.to_owned(),
            url: url.to_owned(),
            state_path: dir.join(format!("{state_name}.json")),
            work_dir: dir,
            trust: TlsTrust::System,
            alt: Vec::new(),
            dialer: None,
        }
    }

    /// [`Self::in_data_dir`] for the relay link `link` of the vault list: its origin,
    /// and its pin and alternatives when it has them. A stored pin that is not a pin is
    /// `InvalidRelayAddress`: it never falls back to system trust.
    pub fn for_link(
        data_dir: &Path,
        vault_path: &Path,
        link: &RelayLink,
        state_name: &str,
    ) -> Result<Self, SyncError> {
        let trust = TlsTrust::from_pin_text(link.pin.as_deref())?;
        let config = Self::in_data_dir(data_dir, vault_path, &link.url, state_name)
            .with_trust(trust, &link.alt);
        config.relay_url()?;
        Ok(config)
    }

    /// The same layout with the trust `trust` and the alternatives `alt` of the relay.
    #[must_use]
    pub fn with_trust(mut self, trust: TlsTrust, alt: &[String]) -> Self {
        self.trust = trust;
        self.alt = alt.to_vec();
        self
    }

    /// The same layout with the trust and the alternatives of `url` (a pinned link).
    #[must_use]
    pub fn with_url_trust(self, url: &RelayUrl) -> Self {
        if url.is_private_service() {
            // Service identities rotate independently of vault/node pairing metadata.
            return self.with_trust(TlsTrust::System, &[]);
        }
        self.with_trust(url.trust(), &url.alternative_list())
    }

    /// The same layout whose relay address dials its Connect route with `dialer`.
    #[must_use]
    pub fn with_dialer(mut self, dialer: Arc<dyn super::relay_http::TunnelDialer>) -> Self {
        self.dialer = Some(super::relay_http::DialerRef(dialer));
        self
    }

    /// The relay address with its trust and alternatives (and the dialer of its Connect
    /// route, when the layout has one).
    pub fn relay_url(&self) -> Result<RelayUrl, SyncError> {
        let url = RelayUrl::parse_with_trust(&self.url, self.trust)?.alternatives(&self.alt)?;
        Ok(match &self.dialer {
            Some(dialer) => url.with_dialer(Arc::clone(&dialer.0)),
            None => url,
        })
    }
}

/// The relay link of the vault list for a device of `team_id` at `url`: its origin, and
/// its pin and alternatives when the address is pinned.
pub(crate) fn relay_link(url: &RelayUrl, team_id: &str, device_id: u64) -> RelayLink {
    let link = RelayLink::new(url.as_str(), team_id, device_id);
    if url.is_private_service() {
        link
    } else {
        link.with_trust(url.trust().pin_text(), url.alternative_list())
    }
}

/// The address of the vault's membership of `team_id` on `url`: a membership with a pin
/// (vault schema 28) connects only with that pin and its alternatives, also when the
/// settings have none (node-pairing-v1 section 9 step 5). A pin in the settings that
/// differs from the stored one is `WrongVault`.
pub(crate) fn membership_url(
    vault: &Vault,
    url: RelayUrl,
    team_id: &str,
) -> Result<RelayUrl, SyncError> {
    let Some(membership) = vault.relay_membership(team_id)? else {
        return Ok(url);
    };
    if membership.uses_account_key() {
        return Ok(url.require_service_identity());
    }
    let stored = TlsTrust::from_pin_text(membership.pin.as_deref())?;
    match (stored, url.trust()) {
        (TlsTrust::System, _) => Ok(url),
        (stored, TlsTrust::System) => url.with_trust(stored)?.alternatives(&membership.alt),
        (stored, given) if stored == given => Ok(url),
        _ => Err(SyncError::WrongVault),
    }
}

/// Keep the pin and the alternatives of a pinned `url` with the membership of `team_id`
/// in the vault (vault schema 28). A hosted address leaves the membership as it is.
pub(crate) fn keep_membership_trust(
    vault: &mut Vault,
    url: &RelayUrl,
    team_id: &str,
) -> Result<(), SyncError> {
    if url.is_private_service() {
        return Ok(());
    }
    if let Some(pin) = url.pin() {
        vault.set_membership_trust(team_id, Some(&pin.text()), &url.alternative_list())?;
    }
    Ok(())
}

/// The result of turning relay sync on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEnableReport {
    /// The link for the vault list (`SyncLink::relay`).
    pub link: RelayLink,
    /// The team name on the relay.
    pub team: String,
    pub outcome: SyncOutcome,
}

/// The result of [`RelaySync::adopt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAdoptReport {
    /// The link for the vault list (`SyncLink::relay`).
    pub link: RelayLink,
    /// The sync record of the copy: its last writer.
    pub identity: SyncIdentity,
}

/// What a long poll of [`RelaySync::poll`] saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayPoll {
    /// The version that this Mac saw last (the anchor of the state file).
    pub since: u64,
    /// The current version on the relay.
    pub version: u64,
}

impl RelayPoll {
    /// Whether the relay has another version than this Mac saw.
    pub fn changed(&self) -> bool {
        self.version != self.since
    }
}

/// Sync of one vault through the relay. A clone shares the key and the token in memory.
#[derive(Clone)]
pub struct RelaySync {
    config: RelayConfig,
    scope: SyncScope,
    max_bytes: u64,
    session: Arc<Mutex<Option<Arc<Session>>>>,
    /// The head hash of a copy that failed for a reason that does not pass by itself
    /// ([`sticks`]: it needs the new passphrase, its bytes are damaged, it has a newer
    /// schema), with that failure. A sync does not download the same copy again until
    /// the head changes, the owner acts, or the vault locks.
    refused: Arc<Mutex<Option<(String, SyncError)>>>,
    /// Held by each sync of this vault: one runs at a time.
    runs: Arc<Mutex<()>>,
    /// Set by [`Self::pause`] and [`Self::stop_runs`]: a sync that gets the guard then
    /// ends with `Locked`, until [`Self::resume`].
    paused: Arc<AtomicBool>,
    /// The relay refused the device of this Mac ([`Self::is_removed`]). It outlives a
    /// lock; a sign-in that works, turning sync off, or a new join clears it.
    removed: Arc<Removal>,
    /// The Connect account key of this Mac, for a vault store ([`SessionKey::Account`]),
    /// set by the window while the account is signed in. A clone shares it.
    account: Arc<Mutex<Option<Arc<crate::connect::AccountSigner>>>>,
    /// Which keys may sign the heads of a vault store ([`SignerPolicy`]), set by the window
    /// with the account key ([`Self::set_account_signers`]). Without it a vault store
    /// waits as it waits for the key.
    account_keys: Arc<Mutex<Option<SignerPolicy>>>,
    /// A vault store asked for the account key, and none was in memory: Connect is
    /// signed out on this Mac ([`Self::needs_account_key`]).
    account_missing: Arc<AtomicBool>,
    /// The plan of the Connect account, as the window last read it, for the status of
    /// a vault store ([`connect::StorePlan`]).
    plan: Arc<Mutex<Option<connect::StorePlan>>>,
    /// What the checks of the heads noted for the window ([`Self::waiting_head`]).
    notes: Arc<HeadNotes>,
}

impl fmt::Debug for RelaySync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySync")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RelaySync {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            config,
            scope: SyncScope::vault(),
            max_bytes: MAX_SNAPSHOT_BYTES,
            session: Arc::new(Mutex::new(None)),
            refused: Arc::new(Mutex::new(None)),
            runs: Arc::new(Mutex::new(())),
            paused: Arc::new(AtomicBool::new(false)),
            removed: Arc::new(Removal::new(REMOVED_PROBE_EVERY)),
            account: Arc::new(Mutex::new(None)),
            account_keys: Arc::new(Mutex::new(None)),
            account_missing: Arc::new(AtomicBool::new(false)),
            plan: Arc::new(Mutex::new(None)),
            notes: Arc::default(),
        }
    }

    /// The head hash of a vault store whose signer, or the signer of a head of whose
    /// chain, the policy does not hold ([`SyncError::ChecksDeviceList`], and after a fresh
    /// device list [`SyncError::UnknownSigner`] or a damaged head), as the last check that
    /// met it found it; `None` after a check that accepted a head. Shared Vaults keys its
    /// quiet time on it.
    pub fn unlisted_head(&self) -> Option<String> {
        lock(&self.notes.unlisted)
            .as_ref()
            .map(|seen| seen.head.clone())
    }

    /// Ask the relay again `every` after it refused the device of this Mac, instead of
    /// [`REMOVED_PROBE_EVERY`]. For a test.
    pub fn with_removed_probe(mut self, every: Duration) -> Self {
        self.removed = Arc::new(Removal::new(every));
        self
    }

    /// Refuse to push or fetch a copy larger than `bytes` (at most 64 MiB). For a test,
    /// or a relay with a lower `sync_bytes`.
    pub fn with_snapshot_limit(mut self, bytes: u64) -> Self {
        self.max_bytes = bytes.min(MAX_SNAPSHOT_BYTES);
        self
    }

    pub fn config(&self) -> &RelayConfig {
        &self.config
    }

    /// The local sync state. `None` when sync is off.
    pub fn state(&self) -> Result<Option<SyncState>, SyncError> {
        state::read(&self.config.state_path)
    }

    fn require_state(&self) -> Result<SyncState, SyncError> {
        self.state()?
            .filter(|state| state.transport == TransportKind::Relay)
            .ok_or(SyncError::NotEnabled)
    }

    /// Drop the device key and the access token from memory: the vault locked. Every
    /// relay call in flight with them ends at once (a long poll, a download, an upload),
    /// and the dropped session signs in no more. The next sync reads the key from the
    /// unlocked vault again.
    pub fn forget(&self) {
        let session = lock(&self.session).take();
        if let Some(session) = session {
            // A session of a join or an adoption has a mark of its own.
            if let Some(until) = session.removed.until() {
                self.removed.note_until(until);
            }
            session.close();
        }
        *lock(&self.refused) = None;
        // The Connect account key leaves memory with the vault key (a lock, a quit); the
        // window shares it again after the next "Sign In…".
        *lock(&self.account) = None;
    }

    /// Whether the key is in memory, so that [`Self::poll`] can sign in.
    pub fn has_session(&self) -> bool {
        lock(&self.session).is_some()
    }

    /// Whether the relay refused the device of this Mac: another Mac removed it
    /// (contract section 13, "Removed from the relay"). Every later relay call of this
    /// vault then fails at once with [`SyncError::RemovedFromRelay`], without a sign-in,
    /// also after a lock, until [`Self::removed_until`]: then one sign-in asks the relay
    /// again, since a suspended relay gives the same `401`, and a sign-in that works
    /// clears it. [`Self::disable`] and a new relay sync of the vault (a join with a new
    /// link) clear it too. A new start of the app asks the relay once more.
    pub fn is_removed(&self) -> bool {
        self.removed_until().is_some()
    }

    /// While [`Self::is_removed`]: when a sign-in may ask the relay again.
    pub fn removed_until(&self) -> Option<Instant> {
        let session = lock(&self.session)
            .as_ref()
            .and_then(|session| session.removed.until());
        match (self.removed.until(), session) {
            (Some(own), Some(session)) => Some(own.max(session)),
            (own, session) => own.or(session),
        }
    }

    /// No sync of this vault from now until [`Self::resume`], for "Turn off" while the
    /// device leaves the team: the key and the token leave the memory
    /// ([`Self::forget`]), which ends the relay calls of the sync that runs, and a sync
    /// that waits for it ends with `Locked`. The device calls still work.
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        self.forget();
    }

    /// Syncs of this vault run again after [`Self::pause`] or [`Self::stop_runs`].
    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    /// End the sync of this vault that runs, and keep others out while the guard lives
    /// and after it, until [`Self::resume`]: the key and the token leave the memory
    /// ([`Self::forget`]), which ends its relay calls at once, and this waits for its
    /// local step to end. Take it before the vault mutex, never with it held.
    pub fn stop_runs(&self) -> MutexGuard<'_, ()> {
        self.paused.store(true, Ordering::SeqCst);
        loop {
            self.forget();
            match self.runs.try_lock() {
                Ok(guard) => return guard,
                Err(TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    /// Whether a sync of this vault runs now.
    pub fn is_running(&self) -> bool {
        matches!(self.runs.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// The guard of a sync with the vault in hand: `Running` when another sync of this
    /// vault runs, since it may wait for the vault that the caller holds. `Locked` while
    /// paused.
    fn try_run(&self) -> Result<MutexGuard<'_, ()>, SyncError> {
        let guard = match self.runs.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return Err(SyncError::Running),
        };
        self.not_paused()?;
        Ok(guard)
    }

    /// The guard of a sync with the shared vault slot: it waits for the sync that runs.
    /// `Locked` while paused, also when the pause came during the wait.
    fn run_shared(&self) -> Result<MutexGuard<'_, ()>, SyncError> {
        let guard = lock(&self.runs);
        self.not_paused()?;
        Ok(guard)
    }

    fn not_paused(&self) -> Result<(), SyncError> {
        if self.paused.load(Ordering::SeqCst) {
            return Err(SyncError::Vault(VaultErrorKind::Locked));
        }
        Ok(())
    }

    /// `StoreDeleted` while the vault store of this sync is marked as deleted at a
    /// recovery ([`Self::set_store_deleted`]): before the session, so not even a key of an
    /// earlier account is read for it.
    fn not_deleted(&self) -> Result<(), SyncError> {
        match self.store_deleted() {
            Some(_) => Err(SyncError::StoreDeleted),
            None => Ok(()),
        }
    }

    /// Whether the vault has synced content that the last sync did not see. The vault
    /// must be unlocked.
    pub fn local_changed(&self, vault: &Vault) -> Result<bool, SyncError> {
        let state = self.require_state()?;
        let content = to_hex(&vault.sync_content(&self.scope)?);
        Ok(state.last_content.as_deref() != Some(content.as_str()))
    }

    /// The session of the vault: the one in memory, or a new one from the relay row of
    /// the unlocked vault.
    pub(crate) fn session(&self, vault: &Vault) -> Result<Arc<Session>, SyncError> {
        if let Some(session) = lock(&self.session).clone() {
            if !session.key.is_account() && vault.standalone_sync_requires_enrollment()? {
                return Err(SyncError::StandaloneEnrollmentRequired);
            }
            return Ok(session);
        }
        let row = vault.relay_device()?.ok_or(SyncError::NotEnabled)?;
        if !row.uses_account_key() && vault.standalone_sync_requires_enrollment()? {
            return Err(SyncError::StandaloneEnrollmentRequired);
        }
        let url = self.config.relay_url()?;
        if row.relay_url != url.as_str() {
            return Err(SyncError::WrongVault);
        }
        let url = membership_url(vault, url, &row.team_id)?;
        let mut signer_keys = None;
        let key = if row.uses_account_key() {
            // A vault store of Apassy Connect: the account key of this Mac signs, and it
            // must be the key that the row names.
            let (Some(signer), true) = (
                lock(&self.account).clone(),
                lock(&self.account_keys).is_some(),
            ) else {
                self.account_missing.store(true, Ordering::SeqCst);
                return Err(SyncError::Vault(VaultErrorKind::Locked));
            };
            self.account_missing.store(false, Ordering::SeqCst);
            if signer.public_key() != row.public_key.as_slice() {
                return Err(SyncError::WrongVault);
            }
            signer_keys = Some(Arc::clone(&self.account_keys));
            SessionKey::Account(signer)
        } else {
            let key = DeviceKey::from_pkcs8(row.key_pkcs8)?;
            if key.public_key() != row.public_key.as_slice() {
                return Err(SyncError::Damaged);
            }
            SessionKey::Own(key)
        };
        let mut session = Session::new(url, &row.team_id, key, Some(row.device_id))
            .sharing_removed(&self.removed);
        if let Some(slot) = signer_keys {
            session = session.with_shared_signers(slot);
        }
        if !session.key.is_account() {
            session.load_standalone_authority(row.device_id)?;
        }
        let session = Arc::new(session);
        *lock(&self.session) = Some(Arc::clone(&session));
        Ok(session)
    }

    /// The transport of `state`: its anchor, and without one the head that the owner chose
    /// ([`SyncState::approved_head`]), which is then the only head that it takes.
    fn transport(&self, session: Arc<Session>, state: &SyncState) -> RelayTransport {
        let transport = RelayTransport::new(
            session,
            Some(&state.vault_id),
            state.last_remote_version,
            state.last_head_sha256.as_deref(),
            self.max_bytes,
        )
        .with_notes(Arc::clone(&self.notes));
        match &state.approved_head {
            Some(approved) if !has_anchor(state) => {
                transport.with_approved_head(approved.version, &approved.head_sha256)
            }
            _ => transport,
        }
    }

    /// The head that the last check of this vault store waits on
    /// ([`SyncError::WaitsForAccountDevice`]): its signer, version, hash, and time, for the
    /// steps of the owner. `None` after a check that accepted a head.
    pub fn waiting_head(&self) -> Option<DepartedHead> {
        lock(&self.notes.waiting).clone()
    }

    /// A device list that verified on this Mac reached the policy
    /// ([`Self::set_account_signers`]); `asked` is when this Mac asked Connect for it. A
    /// head refused before `asked` by a key that the policy still does not hold is refused
    /// from the next check on ([`SyncError::UnknownSigner`]), instead of waiting for the
    /// list ([`SyncError::ChecksDeviceList`]). Only a verified list counts, and an older
    /// one changes nothing.
    pub fn note_device_list(&self, asked: Instant) {
        let mut listed = lock(&self.notes.listed);
        if listed.is_none_or(|held| asked > held) {
            *listed = Some(asked);
        }
    }

    /// Since when this vault store checks the device list for the head that it refused
    /// ([`SyncError::ChecksDeviceList`]); `None` while it does not.
    pub fn checking_since(&self) -> Option<Instant> {
        lock(&self.notes.unlisted).as_ref().map(|seen| seen.since)
    }

    /// Tests: the check of the device list began `ago` earlier, as if that time had passed:
    /// the time of the list noted before moves as far, so a list asked before the refusal
    /// stays before it.
    #[doc(hidden)]
    pub fn backdate_check_for_test(&self, ago: Duration) {
        if let Some(seen) = lock(&self.notes.unlisted).as_mut() {
            seen.since = seen.since.checked_sub(ago).unwrap_or(seen.since);
        }
        if let Some(asked) = lock(&self.notes.listed).as_mut() {
            *asked = asked.checked_sub(ago).unwrap_or(*asked);
        }
    }

    /// "Use the Copy That … Left…": take `head`, the head that this vault store waits on
    /// ([`Self::waiting_head`]), once as the anchor: the vault merges it and pushes a head
    /// of this device over it, and the next syncs go on as usual. Only for a key that the
    /// device list of this Mac held and removed ([`SignerPolicy::left`]); any other key is
    /// `Damaged`. The relay copy is checked again first: a head that changed meanwhile, or
    /// another signer, is checked as usual (the owner then sees the new state).
    pub fn use_departed_copy(
        &self,
        vault: &mut Vault,
        head: &DepartedHead,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.try_run()?;
        self.use_departed_copy_in(vault, head)
    }

    /// [`Self::use_departed_copy`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls run without the slot's mutex.
    pub fn use_departed_copy_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        head: &DepartedHead,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.run_shared()?;
        self.use_departed_copy_in(&mut SharedSlot { slot, accept }, head)
    }

    fn use_departed_copy_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        head: &DepartedHead,
    ) -> Result<SyncOutcome, SyncError> {
        let mut state = self.require_state()?;
        let session = vault.with(|vault| self.checked_session(vault, &state))?;
        if !departed_key(&session, &head.key) {
            return Err(SyncError::Damaged);
        }
        *lock(&self.refused) = None;
        // The owner's check named this head: it replaces a head that an earlier check of
        // "Use the relay copy…" named.
        if state.approved_head.is_some() {
            state.approved_head = Some(ApprovedHead {
                version: head.version,
                head_sha256: head.head_hash.clone(),
            });
        }
        let transport = self
            .transport(Arc::clone(&session), &state)
            .with_departed(head.clone());
        ended_by_lock(
            &session,
            self.rounds(vault, &mut state, &transport, true, None),
        )
    }

    /// The transport of the vault, for a caller that drives it.
    pub fn relay_transport(&self, vault: &Vault) -> Result<RelayTransport, SyncError> {
        let state = self.require_state()?;
        let session = self.session(vault)?;
        Ok(self.transport(session, &state))
    }

    /// Write the state with the path of the local vault file and the time.
    fn write_state(&self, state: &SyncState) -> Result<(), SyncError> {
        let mut state = state.clone();
        state.vault_path = Some(
            fs::canonicalize(&self.config.vault_path)
                .unwrap_or_else(|_| self.config.vault_path.clone()),
        );
        state.last_sync_at = Some(unix_now());
        state::write(&self.config.state_path, &state)
    }

    /// The private path of a work file in the work folder. One sync of a vault runs at
    /// a time (the guard), so each purpose has one fixed name: a file that a crash left
    /// goes at the next sync ([`Self::clear_work`]).
    fn work_path(&self, purpose: &str) -> Result<PathBuf, SyncError> {
        state::ensure_private_dir(&self.config.work_dir)?;
        Ok(self.work_file(purpose))
    }

    fn work_file(&self, purpose: &str) -> PathBuf {
        let stem = self
            .config
            .state_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("relay");
        self.config
            .work_dir
            .join(format!(".{stem}.relay.{purpose}"))
    }

    /// Remove the work files that a crash or a quit in a transfer left: copies of the
    /// vault, under the passphrase of that time. Call it with the guard held.
    fn clear_work(&self) {
        for purpose in WORK_PURPOSES {
            let _ = fs::remove_file(self.work_file(purpose));
        }
    }

    fn require_config_path(&self, vault: &Vault) -> Result<(), SyncError> {
        match fs::canonicalize(&self.config.vault_path) {
            Ok(path) if path == vault.path() => Ok(()),
            _ => Err(SyncError::WrongVault),
        }
    }

    fn require_unlocked(&self, vault: &Vault) -> Result<(), SyncError> {
        self.require_config_path(vault)?;
        if vault.is_locked() {
            return Err(SyncError::Vault(VaultErrorKind::Locked));
        }
        Ok(())
    }

    /// The session of a synced vault, checked against the state.
    fn checked_session(&self, vault: &Vault, state: &SyncState) -> Result<Arc<Session>, SyncError> {
        self.require_unlocked(vault)?;
        if vault.sync_identity()?.vault_id != state.vault_id {
            return Err(SyncError::WrongVault);
        }
        let session = self.session(vault)?;
        if state.team_id.as_deref() != Some(session.team_id.as_str())
            || state.device_id != session.device_id()
            || state.relay_url.as_deref() != Some(session.url.as_str())
        {
            return Err(SyncError::WrongVault);
        }
        Ok(session)
    }

    /// The failure of the copy with head hash `hash`, when it failed before for a
    /// reason that does not pass by itself.
    fn refused_before(&self, hash: &str) -> Result<(), SyncError> {
        match lock(&self.refused).as_ref() {
            Some((refused, error)) if refused == hash => Err(*error),
            _ => Ok(()),
        }
    }

    fn remember_refusal(&self, hash: &str, error: SyncError) {
        if sticks(error) {
            *lock(&self.refused) = Some((hash.to_owned(), error));
        }
    }

    /// Sync the unlocked vault (contract section 10): check and merge a newer copy,
    /// then push when the vault has content that the copy lacks, or when the copy has
    /// an earlier schema ([`MergeReport::remote_outdated`]), with `If-Match`. A
    /// `412` starts another round; after three the change stays for the next sync.
    /// `Running` when another sync of this vault runs.
    pub fn sync(&self, vault: &mut Vault) -> Result<SyncOutcome, SyncError> {
        self.sync_by(vault, None)
    }

    /// [`Self::sync`] for the step before a lock: every relay call ends within `limit`,
    /// and a sync that runs already is not waited for (`Running`).
    pub fn sync_within(
        &self,
        vault: &mut Vault,
        limit: Duration,
    ) -> Result<SyncOutcome, SyncError> {
        self.sync_by(vault, Some(Instant::now() + limit))
    }

    fn sync_by(
        &self,
        vault: &mut Vault,
        deadline: Option<Instant>,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.try_run()?;
        self.not_deleted()?;
        self.clear_work();
        let mut state = self.require_state()?;
        let session = self.checked_session(vault, &state)?;
        let transport = self
            .transport(Arc::clone(&session), &state)
            .with_deadline(deadline);
        ended_by_lock(
            &session,
            self.rounds(vault, &mut state, &transport, true, None),
        )
    }

    /// [`Self::sync`] with the shared vault slot of the app. The slot's mutex is held
    /// only to read the vault, to merge, and to write the sync copy; the sign-in, the
    /// head, the download, and the upload run without it. `accept` tells whether the
    /// vault in the slot is still the one of this sync (a switch can change it). A
    /// vault that locks in between ends the sync with `Locked`.
    pub fn sync_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.run_shared()?;
        self.not_deleted()?;
        self.clear_work();
        let mut state = self.require_state()?;
        let mut access = SharedSlot { slot, accept };
        let session = access.with(|vault| self.checked_session(vault, &state))?;
        let transport = self.transport(Arc::clone(&session), &state);
        ended_by_lock(
            &session,
            self.rounds(&mut access, &mut state, &transport, true, None),
        )
    }

    /// [`Self::sync_shared`] for the push of a lock click, which runs without the app's
    /// lock: a sync that runs already is not waited for (`Running`), and every relay call
    /// ends within `limit`.
    pub fn sync_shared_within(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        limit: Duration,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.try_run()?;
        self.not_deleted()?;
        self.clear_work();
        let mut state = self.require_state()?;
        let mut access = SharedSlot { slot, accept };
        let session = access.with(|vault| self.checked_session(vault, &state))?;
        let transport = self
            .transport(Arc::clone(&session), &state)
            .with_deadline(Some(Instant::now() + limit));
        ended_by_lock(
            &session,
            self.rounds(&mut access, &mut state, &transport, true, None),
        )
    }

    /// The rounds of a sync. `fetched` is a copy that this sync downloaded already, with
    /// its head hash: the first round merges it instead of a new download when the head
    /// is still that one.
    fn rounds<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        state: &mut SyncState,
        transport: &RelayTransport,
        persist: bool,
        mut fetched: Option<(TempFile, String)>,
    ) -> Result<SyncOutcome, SyncError> {
        let file_name = String::new();
        let mut merge: Option<MergeReport> = None;
        for _ in 0..MAX_ROUNDS {
            let head = match transport.head()? {
                Remote::Head(head) => Some(head),
                Remote::Empty => None,
                Remote::Unavailable | Remote::NotReady => {
                    return Err(SyncError::RelayUnreachable);
                }
            };
            if lock(&transport.anchor).current_deleted {
                return Err(SyncError::RelayCopyDeleted);
            }
            let remote_version = head.as_ref().map_or(0, |head| head.version);
            let mut remote_content = state.last_content.clone();
            if let Some(head) = head.as_ref().filter(|head| {
                head.version > state.last_remote_version
                    || (state.last_remote_version == 0 && state.last_head_sha256.is_none())
            }) {
                let hash = head.signed.as_ref().ok_or(SyncError::Damaged)?.hash();
                let work = match fetched.take().filter(|(_, fetched)| *fetched == hash) {
                    Some((work, _)) => Ok(work),
                    None => {
                        self.refused_before(&hash)?;
                        let work = TempFile::new(self.work_path("merge")?)?;
                        transport.fetch(head, &work.path).map(|_| work)
                    }
                };
                let report = work.and_then(|work| {
                    vault.with(|vault| {
                        vault
                            .merge_from(&work.path, &self.scope)
                            .map_err(copy_error)
                    })
                });
                let report = report.inspect_err(|error| self.remember_refusal(&hash, *error))?;
                // A copy of an earlier schema gets a copy of the current schema, also with
                // the same content. No remote content forces the push, here and in a
                // later sync when this push fails.
                remote_content =
                    (!report.remote_outdated()).then(|| to_hex(&report.remote_content));
                state.last_remote_version = head.version;
                state.last_head_sha256 = Some(hash.clone());
                state.last_content = remote_content.clone();
                transport.set_anchor(head.version, &hash);
                if persist {
                    self.write_state(state)?;
                    transport.send_receipt(head.version);
                }
                merge = Some(match merge {
                    None => report,
                    Some(mut total) => {
                        total.inserted += report.inserted;
                        total.updated += report.updated;
                        total.deleted += report.deleted;
                        total.conflicts.extend(report.conflicts);
                        total.skipped_variables.extend(report.skipped_variables);
                        total.remote = report.remote;
                        total.remote_content = report.remote_content;
                        total.remote_schema = report.remote_schema;
                        total
                    }
                });
            }
            // Under the vault: the content, and the copy to push when it differs. A head that
            // a device that left the account signed gets a head of this device over it, with
            // the same content: so a device that is behind takes the copy again (contract
            // connect-account-v1 section 7.5).
            let has_head = head.is_some();
            let needs_checkpoint = transport.head_needs_checkpoint();
            let copy = vault.with(|vault| {
                let content = to_hex(&vault.sync_content(&self.scope)?);
                if has_head
                    && !needs_checkpoint
                    && remote_content.as_deref() == Some(content.as_str())
                {
                    return Ok(Err(content));
                }
                let work = TempFile::new(self.work_path("push")?)?;
                let copy = vault.write_sync_copy(&work.path, &device_name())?;
                Ok(Ok((work, copy)))
            })?;
            let (work, copy) = match copy {
                Ok(copy) => copy,
                Err(content) => {
                    state.last_content = Some(content);
                    if persist {
                        self.write_state(state)?;
                    }
                    return Ok(SyncOutcome {
                        file_name,
                        merge,
                        pushed: false,
                    });
                }
            };
            let pushed = transport.put(
                &work.path,
                &copy.sha256,
                Precondition::Version(remote_version),
            );
            drop(work);
            match pushed {
                Ok(pushed) => {
                    let hash = pushed.signed.as_ref().ok_or(SyncError::Damaged)?.hash();
                    state.last_remote_version = pushed.version;
                    state.last_head_sha256 = Some(hash.clone());
                    state.last_content = Some(to_hex(&copy.content));
                    transport.set_anchor(pushed.version, &hash);
                    if persist {
                        self.write_state(state)?;
                    }
                    return Ok(SyncOutcome {
                        file_name,
                        merge,
                        pushed: true,
                    });
                }
                Err(SyncError::PreconditionFailed) => {}
                Err(error) => return Err(error),
            }
        }
        Err(SyncError::RelayBusy)
    }

    /// The passphrase changed on another Mac: `passphrase` must open the relay copy,
    /// and the copy must hold this vault. Then the vault file is rekeyed to it, and the
    /// sync runs with the copy that was downloaded for the check. The vault must be
    /// unlocked.
    ///
    /// Without an anchor ([`Self::keeps_passphrase`], after "Use the relay copy") the
    /// vault is not rekeyed: `passphrase` only opens the copy for the merge, and the
    /// vault goes up under its own passphrase.
    ///
    /// `Err`: nothing changed. `Ok`: the vault uses the new passphrase now (or merged
    /// the copy), and the inner result is the sync after it; a failed sync tries again
    /// later.
    pub fn take_new_passphrase(
        &self,
        vault: &mut Vault,
        passphrase: &str,
    ) -> Result<Result<SyncOutcome, SyncError>, SyncError> {
        let _run = self.try_run()?;
        self.take_new_passphrase_in(vault, passphrase)
    }

    /// [`Self::take_new_passphrase`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls run without the slot's mutex.
    pub fn take_new_passphrase_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        passphrase: &str,
    ) -> Result<Result<SyncOutcome, SyncError>, SyncError> {
        let _run = self.run_shared()?;
        self.take_new_passphrase_in(&mut SharedSlot { slot, accept }, passphrase)
    }

    fn take_new_passphrase_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        passphrase: &str,
    ) -> Result<Result<SyncOutcome, SyncError>, SyncError> {
        let mut state = self.require_state()?;
        let session = vault.with(|vault| self.checked_session(vault, &state))?;
        *lock(&self.refused) = None;
        let transport = self.transport(Arc::clone(&session), &state);
        if !has_anchor(&state) {
            return self.merge_with_passphrase(vault, &mut state, &transport, &session, passphrase);
        }
        let fetched = ended_by_lock(&session, self.rekey_to_copy(vault, &transport, passphrase))?;
        // The vault uses the new passphrase now, whatever the sync after it does.
        Ok(ended_by_lock(
            &session,
            self.rounds(vault, &mut state, &transport, true, Some(fetched)),
        ))
    }

    /// Download the current relay copy and rekey the vault to `passphrase`, which must
    /// open the copy. Returns the copy and its head hash, for the merge after it.
    /// `Err`: the vault keeps its passphrase.
    fn rekey_to_copy<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        transport: &RelayTransport,
        passphrase: &str,
    ) -> Result<(TempFile, String), SyncError> {
        let Remote::Head(head) = transport.head()? else {
            return Err(SyncError::RelayEmpty);
        };
        let hash = head.signed.as_ref().ok_or(SyncError::Damaged)?.hash();
        let work = TempFile::new(self.work_path("passphrase")?)?;
        transport.fetch(&head, &work.path)?;
        vault.with(|vault| Ok(vault.take_passphrase_of_copy(&work.path, passphrase)?))?;
        Ok((work, hash))
    }

    /// Whether [`Self::take_new_passphrase`] keeps the passphrase of this Mac: this Mac
    /// has no anchor ("Use the relay copy" forgot it), so the relay copy can be older
    /// than this vault, from before a passphrase change. The typed passphrase then only
    /// opens the copy for the merge.
    pub fn keeps_passphrase(&self) -> bool {
        self.state()
            .ok()
            .flatten()
            .is_some_and(|state| state.transport == TransportKind::Relay && !has_anchor(&state))
    }

    /// The passphrase step without an anchor: `passphrase` opens the relay copy only
    /// for the merge, the vault keeps its own passphrase, and the merged vault goes up
    /// under it. Rekeying to the copy's passphrase could bring back a passphrase that the
    /// owner changed (a relay restored from a backup).
    fn merge_with_passphrase<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        state: &mut SyncState,
        transport: &RelayTransport,
        session: &Session,
        passphrase: &str,
    ) -> Result<Result<SyncOutcome, SyncError>, SyncError> {
        let merged = self.merge_copy_with_passphrase(vault, state, transport, passphrase);
        let (report, version) = ended_by_lock(session, merged)?;
        transport.send_receipt(version);
        // The merge is in the vault now, whatever the push after it does.
        Ok(
            ended_by_lock(session, self.rounds(vault, state, transport, true, None)).map(
                |mut outcome| {
                    outcome.merge.get_or_insert(report);
                    outcome
                },
            ),
        )
    }

    /// Download the current relay copy and merge it into the vault with `passphrase`,
    /// which opens only the copy: the vault keeps its own passphrase. The head becomes
    /// the anchor of `state`, and the next round pushes the vault, also when its
    /// content is the copy's. Returns the merge and the version.
    fn merge_copy_with_passphrase<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        state: &mut SyncState,
        transport: &RelayTransport,
        passphrase: &str,
    ) -> Result<(MergeReport, u64), SyncError> {
        let Remote::Head(head) = transport.head()? else {
            return Err(SyncError::RelayEmpty);
        };
        let hash = head.signed.as_ref().ok_or(SyncError::Damaged)?.hash();
        let work = TempFile::new(self.work_path("passphrase")?)?;
        transport.fetch(&head, &work.path)?;
        let report = vault.with(|vault| {
            Ok(vault.merge_from_with_passphrase(&work.path, &self.scope, passphrase)?)
        })?;
        state.last_remote_version = head.version;
        state.last_head_sha256 = Some(hash.clone());
        // The copy is under another passphrase: the next round pushes the vault, also
        // when its content is the copy's.
        state.last_content = None;
        transport.set_anchor(head.version, &hash);
        self.write_state(state)?;
        Ok((report, head.version))
    }

    /// Replace the copy on the relay with this Mac's vault: push a new version over the
    /// current head, signed as usual, without checking or merging the relay copy. For a
    /// damaged relay copy (it fails a check, or its bytes are not its head's). The
    /// relay still checks the push: a copy of another vault there stays (`OtherVault`;
    /// "Delete the copy on the relay" is the way out). A Mac whose chain then does not
    /// link (it saw a head that failed the checks) uses the relay copy
    /// ([`Self::use_relay_copy`]).
    pub fn replace_relay_copy(&self, vault: &mut Vault) -> Result<SyncOutcome, SyncError> {
        let _run = self.try_run()?;
        self.replace_relay_copy_in(vault)
    }

    /// [`Self::replace_relay_copy`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls run without the slot's mutex.
    pub fn replace_relay_copy_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.run_shared()?;
        self.replace_relay_copy_in(&mut SharedSlot { slot, accept })
    }

    /// Use the relay copy as it is now, when this Mac refuses it (`StaleCopy` or
    /// `ForkedCopy`, contract section 13): a relay restored from a backup, or a history
    /// that does not include this Mac's last change. This Mac forgets its anchor, so it
    /// takes the current head as at a first sync, behind this action of the owner; the
    /// checks of the team, the vault, and the signature still apply. The vault merges
    /// the copy and pushes what the copy lacks. The device stays on the relay.
    pub fn use_relay_copy(&self, vault: &mut Vault) -> Result<SyncOutcome, SyncError> {
        let _run = self.try_run()?;
        self.use_relay_copy_in(vault, None)
    }

    /// [`Self::use_relay_copy`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls run without the slot's mutex.
    pub fn use_relay_copy_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.run_shared()?;
        self.use_relay_copy_in(&mut SharedSlot { slot, accept }, None)
    }

    /// "Use the relay copy…" of a vault store of a Connect account, after the owner check
    /// that named `approved`, the current head that the relay served
    /// ([`Self::served_head`]): as [`Self::use_relay_copy_shared`], and only that head is
    /// taken. Another current head is [`SyncError::StaleCopy`], and the anchor stays.
    pub fn use_relay_copy_approved(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        approved: &DepartedHead,
    ) -> Result<SyncOutcome, SyncError> {
        let _run = self.run_shared()?;
        self.use_relay_copy_in(&mut SharedSlot { slot, accept }, Some(approved))
    }

    /// The current head that the relay served at the last check of this vault, after the
    /// checks of the team, the vault, and the signer: its signer, version, hash, and time.
    /// The sheet of "Use the relay copy…" names it.
    pub fn served_head(&self) -> Option<DepartedHead> {
        lock(&self.notes.served).clone()
    }

    /// A copy that then fails the same way again ([`sticks`]: it needs another
    /// passphrase, or its bytes are damaged) keeps the forgotten anchor in the state, so
    /// the next step of the owner ("Type the passphrase of the copy…", which keeps the
    /// passphrase of this vault ([`Self::keeps_passphrase`]), or "Replace with this Mac's
    /// vault…") starts from the copy as it is now too. The head that the owner's check
    /// named stays with it ([`SyncState::approved_head`]): until a head is merged, every
    /// sync takes only that head, and another one is [`SyncError::StaleCopy`], which asks
    /// for the owner check again.
    fn use_relay_copy_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        approved: Option<&DepartedHead>,
    ) -> Result<SyncOutcome, SyncError> {
        let mut state = self.require_state()?;
        let session = vault.with(|vault| self.checked_session(vault, &state))?;
        *lock(&self.refused) = None;
        state.last_remote_version = 0;
        state.last_head_sha256 = None;
        state.approved_head = approved.map(|approved| ApprovedHead {
            version: approved.version,
            head_sha256: approved.head_hash.clone(),
        });
        let transport = self.transport(Arc::clone(&session), &state);
        let mut result = ended_by_lock(
            &session,
            self.rounds(vault, &mut state, &transport, true, None),
        );
        if let Err(error) = result
            && sticks(error)
            && let Err(failed) = state::write(&self.config.state_path, &state)
        {
            result = Err(failed);
        }
        result
    }

    fn replace_relay_copy_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
    ) -> Result<SyncOutcome, SyncError> {
        let mut state = self.require_state()?;
        let session = vault.with(|vault| self.checked_session(vault, &state))?;
        *lock(&self.refused) = None;
        let transport = self.transport(Arc::clone(&session), &state);
        ended_by_lock(&session, self.replace_rounds(vault, &mut state, &transport))
    }

    fn replace_rounds<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        state: &mut SyncState,
        transport: &RelayTransport,
    ) -> Result<SyncOutcome, SyncError> {
        for _ in 0..MAX_ROUNDS {
            let (base, previous) = if !transport.session.key.is_account() {
                // An explicit replacement can restore deleted ciphertext, but cannot
                // reset history or bless an unverified predecessor from the relay.
                match transport.head()? {
                    Remote::Head(head) => {
                        (head.version, head.signed.ok_or(SyncError::Damaged)?.hash())
                    }
                    Remote::Empty => (0, NO_PREVIOUS.to_owned()),
                    Remote::Unavailable | Remote::NotReady => {
                        return Err(SyncError::RelayUnreachable);
                    }
                }
            } else {
                let view = transport
                    .head_view(state.last_remote_version, Duration::ZERO)
                    .map_err(sync_error)?;
                if view.version == 0 {
                    (0, NO_PREVIOUS.to_owned())
                } else {
                    let text = view
                        .head
                        .as_deref()
                        .and_then(decode_b64u)
                        .ok_or(SyncError::Damaged)?;
                    if let Some(fields) = std::str::from_utf8(&text).ok().and_then(|text| {
                        HeadFields::parse_v2(text).or_else(|| HeadFields::parse(text))
                    }) && fields.vault_id != state.vault_id
                    {
                        return Err(SyncError::OtherVault);
                    }
                    (view.version, sha256_hex(&text))
                }
            };
            lock(&transport.anchor).current = Some((base, previous));
            let (work, copy) = vault.with(|vault| {
                let work = TempFile::new(self.work_path("push")?)?;
                let copy = vault.write_sync_copy(&work.path, &device_name())?;
                Ok((work, copy))
            })?;
            match transport.put(&work.path, &copy.sha256, Precondition::Version(base)) {
                Ok(pushed) => {
                    let hash = pushed.signed.as_ref().ok_or(SyncError::Damaged)?.hash();
                    state.last_remote_version = pushed.version;
                    state.last_head_sha256 = Some(hash.clone());
                    state.last_content = Some(to_hex(&copy.content));
                    transport.set_anchor(pushed.version, &hash);
                    self.write_state(state)?;
                    return Ok(SyncOutcome {
                        file_name: String::new(),
                        merge: None,
                        pushed: true,
                    });
                }
                Err(SyncError::PreconditionFailed) => {}
                Err(error) => return Err(error),
            }
        }
        Err(SyncError::RelayBusy)
    }

    /// Legacy creation entry point. Standalone sync now requires the owner-approved
    /// root and writer ceremony in [`Self::create_team_standalone_shared`]. This
    /// method fails before creating a team or sending a classical-only sign-in.
    pub fn create_team(
        &self,
        vault: &mut Vault,
        vault_name: &str,
        team_code: &str,
        device: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.try_run()?;
        self.create_team_in(vault, vault_name, team_code, device)
    }

    /// Create a standalone team only after the owner approved the generated local
    /// root and writer keys. Persist its authenticated registry before the first login.
    #[expect(
        clippy::too_many_arguments,
        reason = "the setup separately binds the vault slot, team invitation and owner proof"
    )]
    pub fn create_team_standalone_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        vault_name: &str,
        team_code: &str,
        device: &str,
        pending: &super::standalone_bootstrap::PendingBootstrap,
        proof: &crate::broker::approvals::OwnerProof,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.run_shared()?;
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled);
        }
        let expected = pending.action();
        let authorized_accept =
            |vault: &Vault| accept(vault) && proof.check(&expected, &vault.epoch()).is_ok();
        let mut vault = SharedSlot {
            slot,
            accept: authorized_accept,
        };
        let local = vault.with(|vault| {
            self.require_unlocked(vault)?;
            pending.authorize(proof, &vault.epoch())?;
            Ok(vault.sync_identity()?)
        })?;
        let url = self.config.relay_url()?;
        let team_code = team_code.trim();
        if !valid_team_code(team_code) {
            return Err(SyncError::Relay(RelayRefusal::InviteInvalid));
        }
        let team = clean_name(vault_name, "Vault");
        let (_, session) = pending.create(&url, team_code, &team, device)?;
        let report =
            self.finish_enable(&mut vault, Arc::new(session), &local.vault_id, team, None)?;
        // Enrollment is committed. A failed cleanup must not report it as failed or
        // cause another team to be created; the retry record remains device-protected.
        let _ = pending.forget_pending();
        Ok(report)
    }

    /// Owner-approved fresh codeless setup on a self-host deployment whose existing
    /// free-Connect policy permits it. Existing memberships/legacy pending attempts
    /// never silently create a second team or acquire a new root through recovery.
    pub fn create_team_standalone_codeless_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        vault_name: &str,
        pending: &super::standalone_bootstrap::PendingBootstrap,
        proof: &crate::broker::approvals::OwnerProof,
    ) -> Result<RelayEnableReport, crate::relay::connect::ConnectError> {
        let _run = self.run_shared()?;
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled.into());
        }
        let mut vault = SharedSlot { slot, accept };
        let local = vault.with(|vault| {
            self.require_unlocked(vault)?;
            if vault.pending_connect()?.is_some()
                || crate::relay::membership::existing_questions_team(vault)?.is_some()
            {
                return Err(SyncError::StandaloneEnrollmentRequired);
            }
            pending.authorize(proof, &vault.epoch())?;
            Ok(vault.sync_identity()?)
        })?;
        let url = self.config.relay_url()?;
        if crate::relay::membership::on_hosted_relay(url.as_str()) {
            return Err(SyncError::Relay(RelayRefusal::FreeEnded).into());
        }
        let (_, session) = pending.create_codeless(&url)?;
        let report = self.finish_enable(
            &mut vault,
            Arc::new(session),
            &local.vault_id,
            clean_name(vault_name, "Vault"),
            None,
        )?;
        let _ = pending.forget_pending();
        Ok(report)
    }

    /// [`Self::create_team`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls and the upload of version 1 run without
    /// the slot's mutex.
    pub fn create_team_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        vault_name: &str,
        team_code: &str,
        device: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.run_shared()?;
        self.create_team_in(
            &mut SharedSlot { slot, accept },
            vault_name,
            team_code,
            device,
        )
    }

    fn create_team_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        _vault_name: &str,
        _team_code: &str,
        _device: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled);
        }
        vault.with(|vault| self.require_unlocked(vault))?;
        // The owner-approved PendingBootstrap route commits a root before a team
        // is created. The old P-256-only API cannot authorize that ceremony.
        Err(SyncError::StandaloneEnrollmentRequired)
    }

    /// Legacy codeless entry point. A generic questions membership is not standalone
    /// writer authority; this method fails before network traffic until an owner-root
    /// enrollment has been completed through the supported bootstrap flow.
    pub fn create_team_codeless(
        &self,
        vault: &mut Vault,
        vault_name: &str,
        device: &str,
    ) -> Result<RelayEnableReport, crate::relay::connect::ConnectError> {
        let _run = self.try_run()?;
        self.create_team_codeless_in(vault, vault_name, device)
    }

    /// [`Self::create_team_codeless`] using the shared vault slot. The same explicit
    /// enrollment requirement applies before any request is sent.
    pub fn create_team_codeless_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        vault_name: &str,
        device: &str,
    ) -> Result<RelayEnableReport, crate::relay::connect::ConnectError> {
        let _run = self.run_shared()?;
        self.create_team_codeless_in(&mut SharedSlot { slot, accept }, vault_name, device)
    }

    fn create_team_codeless_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        _vault_name: &str,
        _device: &str,
    ) -> Result<RelayEnableReport, crate::relay::connect::ConnectError> {
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled.into());
        }
        vault.with(|vault| self.require_unlocked(vault))?;
        Err(SyncError::StandaloneEnrollmentRequired.into())
    }

    /// Turn relay sync on for a vault that is already on the relay, with a device that
    /// a link added (contract section 6, last paragraph): the copy must hold this vault
    /// ("The relay copy holds another vault."); the vault merges it and pushes.
    pub fn enable_joined(
        &self,
        vault: &mut Vault,
        joined: &JoinedDevice,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.try_run()?;
        self.enable_joined_in(vault, joined)
    }

    /// [`Self::enable_joined`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls run without the slot's mutex.
    pub fn enable_joined_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        joined: &JoinedDevice,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.run_shared()?;
        self.enable_joined_in(&mut SharedSlot { slot, accept }, joined)
    }

    /// [`Self::enable_joined`] for a relay copy under another passphrase than the vault
    /// (the join failed with `NeedsPassphrase`): `passphrase` must open the copy, the
    /// vault takes it (the copy of the team wins, as in a folder sync), merges the copy,
    /// and pushes (contract section 6). A wrong passphrase is `Vault(WrongKeyOrCorrupt)`,
    /// and nothing changed: the device can try again. Any other error after the
    /// passphrase opened the copy can leave the vault with the new passphrase
    /// (`Vault::verify_passphrase_at` tells).
    pub fn enable_joined_with_passphrase(
        &self,
        vault: &mut Vault,
        joined: &JoinedDevice,
        passphrase: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.try_run()?;
        self.enable_joined_by(vault, joined, Some(passphrase))
    }

    /// [`Self::enable_joined_with_passphrase`] with the shared vault slot of the app, as
    /// [`Self::sync_shared`]: the relay calls run without the slot's mutex.
    pub fn enable_joined_with_passphrase_shared(
        &self,
        slot: &Mutex<Option<Vault>>,
        accept: impl Fn(&Vault) -> bool,
        joined: &JoinedDevice,
        passphrase: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        let _run = self.run_shared()?;
        self.enable_joined_by(&mut SharedSlot { slot, accept }, joined, Some(passphrase))
    }

    fn enable_joined_in<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        joined: &JoinedDevice,
    ) -> Result<RelayEnableReport, SyncError> {
        self.enable_joined_by(vault, joined, None)
    }

    fn enable_joined_by<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        joined: &JoinedDevice,
        passphrase: Option<&str>,
    ) -> Result<RelayEnableReport, SyncError> {
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled);
        }
        let local = vault.with(|vault| {
            self.require_unlocked(vault)?;
            Ok(vault.sync_identity()?)
        })?;
        if self.config.relay_url()?.as_str() != joined.session.url.as_str() {
            return Err(SyncError::WrongVault);
        }
        *lock(&self.refused) = None;
        self.finish_enable(
            vault,
            self.take_session(&joined.session),
            &local.vault_id,
            joined.team.clone(),
            passphrase,
        )
    }

    /// The first sync of a new device, then its key, its state, and its link. The
    /// session is in memory from the start, so [`Self::forget`] (a lock, a quit) ends
    /// its relay calls; a failure drops it. `passphrase` is the passphrase of a relay
    /// copy under another passphrase, which the vault takes
    /// ([`Self::enable_joined_with_passphrase`]).
    fn finish_enable<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        session: Arc<Session>,
        vault_id: &str,
        team: String,
        passphrase: Option<&str>,
    ) -> Result<RelayEnableReport, SyncError> {
        *lock(&self.session) = Some(Arc::clone(&session));
        self.removed.clear();
        self.removed.set_deleted(None);
        let result = self.finish_enable_with(vault, &session, vault_id, team, passphrase);
        if result.is_err() {
            let mut held = lock(&self.session);
            if held
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(held, &session))
            {
                *held = None;
            }
        }
        ended_by_lock(&session, result)
    }

    fn finish_enable_with<A: VaultAccess + ?Sized>(
        &self,
        vault: &mut A,
        session: &Arc<Session>,
        vault_id: &str,
        team: String,
        passphrase: Option<&str>,
    ) -> Result<RelayEnableReport, SyncError> {
        let device_id = session.device_id().ok_or(SyncError::NotEnabled)?;
        if !session.key.is_account() {
            vault.with(|vault| {
                if vault.standalone_sync_requires_enrollment()?
                    && !session.fresh_standalone_enrollment.load(Ordering::SeqCst)
                {
                    return Err(SyncError::StandaloneEnrollmentRequired);
                }
                Ok(())
            })?;
        }
        let mut state =
            SyncState::new_relay(session.url.as_str(), &session.team_id, device_id, vault_id);
        session.mark_store(&mut state);
        let transport = self.transport(Arc::clone(session), &state);
        // The relay copy is the copy of the team: this vault takes its passphrase, as
        // a folder sync does, and merges it (contract section 6).
        let fetched = match passphrase {
            Some(passphrase) => Some(self.rekey_to_copy(vault, &transport, passphrase)?),
            None => None,
        };
        let outcome = self.rounds(vault, &mut state, &transport, false, fetched)?;
        vault.with(|vault| {
            store_session_row(vault, session, device_id)?;
            keep_membership_trust(vault, &session.url, &session.team_id)
        })?;
        self.write_state(&state)?;
        if outcome.merge.is_some() {
            transport.send_receipt(state.last_remote_version);
        }
        let link = relay_link(&session.url, &session.team_id, device_id);
        Ok(RelayEnableReport {
            link,
            team,
            outcome,
        })
    }

    /// Make a new local vault at `RelayConfig::vault_path` from a relay copy that
    /// `download` holds, and turn on relay sync for it (contract section 7.2, steps 5
    /// and 6). `passphrase` must open the copy; a wrong one makes no file, and the
    /// owner can try again with the same download. The new vault opens locked.
    pub fn adopt(
        &self,
        joined: &JoinedDevice,
        download: &RelayDownload,
        passphrase: &str,
    ) -> Result<(Vault, RelayAdoptReport), SyncError> {
        let result = self.stage_adoption(joined, download, passphrase, false)?;
        RelayTransport::new(Arc::clone(&joined.session), None, 0, None, self.max_bytes)
            .send_receipt(download.version());
        *lock(&self.session) = Some(self.take_session(&joined.session));
        Ok(result)
    }

    /// Prepare a local vault and sync state before the host commits the selection. The
    /// vault is locked again at the end unless `keep_unlocked` (the host opens it at once
    /// and needs no second KDF).
    pub(crate) fn stage_adoption(
        &self,
        joined: &JoinedDevice,
        download: &RelayDownload,
        passphrase: &str,
        keep_unlocked: bool,
    ) -> Result<(Vault, RelayAdoptReport), SyncError> {
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled);
        }
        let device_id = joined.session.device_id().ok_or(SyncError::NotEnabled)?;
        let (mut vault, adopted) =
            Vault::adopt_sync_copy(&download.file.path, &self.config.vault_path, passphrase)?;
        let new_file = vault.path().to_owned();
        let fail = |vault: Vault, error: SyncError| {
            drop(vault);
            let _ = fs::remove_file(&new_file);
            Err(error)
        };
        if adopted.identity.vault_id != download.head.fields.vault_id {
            return fail(vault, SyncError::OtherVault);
        }
        let session = &joined.session;
        let stored = vault
            .unlock(passphrase)
            .map_err(SyncError::from)
            .and_then(|()| store_session_row(&mut vault, session, device_id))
            // A pinned node: its pin and alternatives stay with the membership.
            .and_then(|()| match session.url.pin() {
                Some(pin) => vault
                    .set_membership_trust(
                        &session.team_id,
                        Some(&pin.text()),
                        &session.url.alternative_list(),
                    )
                    .map_err(SyncError::from),
                None => Ok(()),
            })
            .and_then(|()| {
                if keep_unlocked {
                    Ok(())
                } else {
                    vault.lock().map_err(SyncError::from)
                }
            });
        if let Err(error) = stored {
            return fail(vault, error);
        }
        let mut state = SyncState::new_relay(
            session.url.as_str(),
            &session.team_id,
            device_id,
            &adopted.identity.vault_id,
        );
        session.mark_store(&mut state);
        state.last_remote_version = download.head.fields.version;
        state.last_head_sha256 = Some(download.head.hash());
        // A copy of an earlier schema: the first sync pushes the current schema.
        state.last_content = (!adopted.outdated()).then(|| to_hex(&adopted.content));
        if let Err(error) = self.write_state(&state) {
            return fail(vault, error);
        }
        Ok((
            vault,
            RelayAdoptReport {
                link: relay_link(&session.url, &session.team_id, device_id),
                identity: adopted.identity,
            },
        ))
    }

    /// The session of a join, for this relay sync. A session of the account key (a vault
    /// store) goes on with the policy slot and the removal mark of this relay sync, with its
    /// token: the policy that the join took from the account file stays until the window
    /// sets a newer one, and every later one reaches it. A session of a key of its own is
    /// taken as it is.
    fn take_session(&self, session: &Arc<Session>) -> Arc<Session> {
        let Some(rebound) = session.rebound(&self.account_keys, &self.removed) else {
            return Arc::clone(session);
        };
        let mut slot = lock(&self.account_keys);
        if slot.is_none() {
            *slot = session.policy_now();
        }
        drop(slot);
        if let SessionKey::Account(signer) = &session.key {
            self.set_account_signer(Some(Arc::clone(signer)));
        }
        Arc::new(rebound)
    }

    /// Turn relay sync off: remove the relay row of the vault (when it is given and
    /// unlocked) and the state file. The relay keeps the copy and the device. Returns
    /// whether sync was on.
    pub fn disable(&self, vault: Option<&mut Vault>) -> Result<bool, SyncError> {
        if let Some(vault) = vault {
            self.require_unlocked(vault)?;
            vault.remove_relay_device()?;
        }
        self.forget();
        self.removed.clear();
        self.removed.set_deleted(None);
        state::remove(&self.config.state_path)
    }

    /// The long poll of section 11, with the key and the token in memory: the version
    /// that this Mac saw and the relay's version when the relay answered (at once when
    /// they differ, else after a push or `timeout`). `Locked` when the key is not in
    /// memory (no sync since the unlock) or the vault locked during the poll.
    pub fn poll(&self, timeout: Duration) -> Result<RelayPoll, SyncError> {
        self.not_deleted()?;
        let state = self.require_state()?;
        let session = lock(&self.session)
            .clone()
            .ok_or(SyncError::Vault(VaultErrorKind::Locked))?;
        let since = state.last_remote_version;
        let view = self
            .transport(Arc::clone(&session), &state)
            .head_view(since, timeout);
        drop(session);
        match view {
            Ok(view) => Ok(RelayPoll {
                since,
                version: view.version,
            }),
            Err(_) if !self.has_session() => Err(SyncError::Vault(VaultErrorKind::Locked)),
            Err(error) => Err(sync_error(error)),
        }
    }

    /// [`Self::poll`]: whether the relay has another version than this Mac saw.
    pub fn wait_for_change(&self, timeout: Duration) -> Result<bool, SyncError> {
        self.poll(timeout).map(|poll| poll.changed())
    }
}

// ---- A new Mac. ----

/// The new Mac of "Use a vault from another Mac" > "Apassy relay" (contract section
/// 7.2), after it sent its device link. The key and the link code are only in memory
/// until a vault holds the key. Debug is redacted.
pub struct PendingJoin {
    session: Arc<Session>,
    standalone: Option<standalone_pair::PendingEnrollment>,
    /// The link code, for a cancel before the confirmation.
    code: Zeroizing<String>,
    /// When the next poll may ask the relay, and the wait after the next failure.
    retry: Mutex<(Instant, Duration)>,
    /// The first wait after a failure that can pass: [`JOIN_RETRY_FIRST`].
    retry_first: Duration,
    /// The link id on the relay.
    pub link_id: u64,
    /// The team name.
    pub team: String,
    /// The safety words that both Macs show.
    pub safety: String,
    /// Unix time when the link expires.
    pub expires_at: u64,
}

impl fmt::Debug for PendingJoin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingJoin")
            .field("link_id", &self.link_id)
            .field("safety", &self.safety)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct LinkAnswer {
    id: u64,
    team_id: String,
    team: String,
    safety: String,
    expires_at: u64,
}

/// The body of `POST /v1/devices/link` and of its cancel.
#[derive(Serialize)]
struct LinkBody<'a> {
    code: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<&'a str>,
    public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    approval_enrollment: Option<&'a crate::questions::device_link::ApprovalLinkEnrollment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    standalone_enrollment: Option<&'a standalone_pair::Enrollment>,
}

impl PendingJoin {
    /// Parse the pasted or scanned text: a device link `<origin>/link#<code>` with its
    /// parameters (contract node-pairing-v1: `pin`, `alt`, `name`, `handoff`), or a bare
    /// code with the relay address `relay_url` from the field above it. The address of a
    /// pinned link carries its pin and alternatives; the handoff, the pin, and the name
    /// never reach the relay. A link that the grammar refuses is `LinkInvalid` with its
    /// reason, also a node pairing link (`/pair#`, not a device link), and makes no
    /// request.
    pub fn parse_link(
        text: &str,
        relay_url: &str,
    ) -> Result<(RelayUrl, Zeroizing<String>), SyncError> {
        let paired = Self::parse_paired(text, relay_url)?;
        Ok((paired.url()?, paired.code))
    }

    /// [`Self::parse_link`] with every part of the link: the origin, the code, the pin,
    /// the alternatives, the node name, and the handoff. A bare code is a hosted link of
    /// `relay_url`.
    pub fn parse_paired(text: &str, relay_url: &str) -> Result<PairedLink, SyncError> {
        let trimmed = text.trim();
        if !trimmed.contains('#') {
            // A bare code: a hosted relay of the field above it, as before.
            let url = RelayUrl::parse(relay_url)?;
            if link_code_team(trimmed).is_none() {
                return Err(SyncError::Relay(RelayRefusal::Forbidden));
            }
            return Ok(PairedLink {
                kind: LinkKind::Device,
                origin: url.as_str().to_owned(),
                code: Zeroizing::new(trimmed.to_owned()),
                pin: None,
                alt: Vec::new(),
                tunnel: None,
                name: None,
                handoff: None,
                without_handoff: Zeroizing::new(format!("{}/link#{trimmed}", url.as_str())),
            });
        }
        let paired = PairedLink::parse(text).map_err(SyncError::LinkInvalid)?;
        if paired.kind != LinkKind::Device {
            return Err(SyncError::LinkInvalid(LinkRefusal::BadCode));
        }
        Ok(paired)
    }

    /// Make a device key and send the link (`POST /v1/devices/link`). The relay's
    /// safety words must be the ones that this Mac computes.
    pub fn request(text: &str, relay_url: &str, device: &str) -> Result<Self, SyncError> {
        Self::request_with_key(text, relay_url, device, DeviceKey::generate()?)
    }

    /// [`Self::request`] with the device key `key`. A retry of the same code after a
    /// failure sends the same key: the relay then gives the same answer (contract
    /// section 7.2, step 3), so an answer lost on the network does not use up the code.
    pub fn request_with_key(
        text: &str,
        relay_url: &str,
        device: &str,
        key: DeviceKey,
    ) -> Result<Self, SyncError> {
        Self::request_as(
            text,
            relay_url,
            device,
            SessionKey::Own(key),
            None,
            None,
            None,
        )
    }

    /// [`Self::request_with_key`] whose address dials the Connect route of a pinned link
    /// with `dialer` (the iPhone core, node-pairing-v1 section 7a): the join and every
    /// later call of its session reach the node through the dial when the tailnet does
    /// not. The requests and their bodies are the same.
    pub fn request_via(
        text: &str,
        relay_url: &str,
        device: &str,
        key: DeviceKey,
        dialer: Option<Arc<dyn super::relay_http::TunnelDialer>>,
    ) -> Result<Self, SyncError> {
        Self::request_as(
            text,
            relay_url,
            device,
            SessionKey::Own(key),
            dialer,
            None,
            None,
        )
    }

    pub fn request_via_enrolled(
        text: &str,
        relay_url: &str,
        device: &str,
        key: DeviceKey,
        dialer: Option<Arc<dyn super::relay_http::TunnelDialer>>,
        enrollment: &crate::questions::device_link::ApprovalLinkEnrollment,
    ) -> Result<Self, SyncError> {
        let (_, channel) =
            crate::relay::pairing::PairingChannel::parse(text).ok_or(SyncError::SafetyMismatch)?;
        let team = channel.team_id().ok_or(SyncError::SafetyMismatch)?;
        if !channel.verify_approval_enrollment(team, key.public_key(), device, enrollment) {
            return Err(SyncError::SafetyMismatch);
        }
        Self::request_as(
            text,
            relay_url,
            device,
            SessionKey::Own(key),
            dialer,
            Some(enrollment),
            None,
        )
    }

    /// Join standalone vault sync only through the owner's QR capability. The
    /// caller retains the co-key across an unanswered request and retries it exactly.
    pub fn request_standalone_with_key(
        text: &str,
        relay_url: &str,
        device: &str,
        key: DeviceKey,
        writer: Arc<super::standalone_authority::SigningKey>,
    ) -> Result<Self, SyncError> {
        Self::request_standalone_via(text, relay_url, device, key, writer, None)
    }

    /// The same authenticated standalone QR join using the native host's existing
    /// direct/alternative/Connect route policy. The owner-root handoff and every
    /// subsequent poll/download remain on this exact session and pinned route.
    pub fn request_standalone_via(
        text: &str,
        relay_url: &str,
        device: &str,
        key: DeviceKey,
        writer: Arc<super::standalone_authority::SigningKey>,
        dialer: Option<Arc<dyn super::relay_http::TunnelDialer>>,
    ) -> Result<Self, SyncError> {
        let (_, channel) = crate::relay::pairing::PairingChannel::parse(text)
            .ok_or(SyncError::StandaloneEnrollmentRequired)?;
        let name = clean_name(device, "Mac");
        let enrollment = standalone_pair::Enrollment::new(&channel, &key, &name, &writer)?;
        let pending = standalone_pair::PendingEnrollment {
            channel,
            writer,
            enrollment,
            name,
        };
        Self::request_as(
            text,
            relay_url,
            device,
            SessionKey::Own(key),
            dialer,
            None,
            Some(pending),
        )
    }

    fn request_as(
        text: &str,
        relay_url: &str,
        device: &str,
        key: SessionKey,
        dialer: Option<Arc<dyn super::relay_http::TunnelDialer>>,
        approval_enrollment: Option<&crate::questions::device_link::ApprovalLinkEnrollment>,
        standalone: Option<standalone_pair::PendingEnrollment>,
    ) -> Result<Self, SyncError> {
        let (url, code) = Self::parse_link(text, relay_url)?;
        let url = match dialer {
            Some(dialer) => url.with_dialer(dialer),
            None => url,
        };
        let team_id = link_code_team(&code).unwrap_or_default().to_owned();
        let answer: LinkAnswer = call(
            &url,
            &json_request(
                "POST",
                "/v1/devices/link",
                None,
                &LinkBody {
                    code: code.as_str(),
                    device_name: Some(&clean_name(device, "Mac")),
                    approval_enrollment,
                    standalone_enrollment: standalone.as_ref().map(|s| &s.enrollment),
                    public_key: &key.public_key_b64u(),
                },
            ),
        )
        .map_err(sync_error)?;
        if answer.team_id != team_id {
            return Err(SyncError::RelayUnreachable);
        }
        let safety = safety_words(&team_id, &code, key.public_key());
        if !same_words(&safety, &answer.safety) {
            return Err(SyncError::SafetyMismatch);
        }
        // The legacy words stay on the relay wire; a Connect screen authenticates both keys.
        let safety = match (crate::relay::pairing::PairingChannel::parse(text), &key) {
            (Some((_, channel)), SessionKey::Own(own)) => channel
                .phone_safety_with_enrollment(
                    &team_id,
                    own,
                    &clean_name(device, "Mac"),
                    approval_enrollment,
                )
                .ok_or(SyncError::SafetyMismatch)?,
            (Some(_), SessionKey::Account(_)) => return Err(SyncError::SafetyMismatch),
            (None, _) => safety,
        };
        let safety = match (&standalone, &key) {
            (Some(pending), SessionKey::Own(own)) => pending
                .channel
                .phone_safety(
                    &team_id,
                    own,
                    &format!(
                        "{}\0standalone-v2:{}",
                        pending.name,
                        pending
                            .enrollment
                            .digest()
                            .ok_or(SyncError::SafetyMismatch)?
                    ),
                )
                .ok_or(SyncError::SafetyMismatch)?,
            _ => safety,
        };
        Ok(Self {
            standalone,
            session: Arc::new(Session::new(url, &team_id, key, None).for_membership()),
            code,
            retry: Mutex::new((Instant::now(), Duration::ZERO)),
            retry_first: JOIN_RETRY_FIRST,
            link_id: answer.id,
            team: answer.team,
            safety,
            expires_at: answer.expires_at.min(unix_now().saturating_add(600)),
        })
    }

    /// The join with another first wait after a failure that can pass, for tests that
    /// cannot wait the 2 s of the app.
    #[doc(hidden)]
    #[must_use]
    pub fn with_first_retry_wait(mut self, wait: Duration) -> Self {
        self.retry_first = wait;
        self
    }

    /// The first wait after a failure that can pass: 2 s unless a test changed it.
    #[doc(hidden)]
    pub fn first_retry_wait(&self) -> Duration {
        self.retry_first
    }

    /// Ask the relay whether the other Mac confirmed (every 5 s, section 7.2 step 4).
    /// `None` while it waits; the device after a confirmation;
    /// `Relay(JoinRefused)` after a refusal or the expiry. A failure that can pass by
    /// itself (no network, a busy or limiting relay) keeps the join waiting: the next
    /// polls skip the relay for 2 seconds, then 4, up to 60.
    pub fn poll(&self) -> Result<Option<JoinedDevice>, SyncError> {
        let waiting = || {
            if unix_now() < self.expires_at {
                Ok(None)
            } else {
                Err(SyncError::Relay(RelayRefusal::JoinRefused))
            }
        };
        if Instant::now() < lock(&self.retry).0 {
            return waiting();
        }
        match self.session.bearer(None) {
            Ok(_) => {
                if let Some(pending) = &self.standalone
                    && !pending.receive(&self.session)?
                {
                    return waiting();
                }
                *lock(&self.retry) = (Instant::now(), Duration::ZERO);
                Ok(Some(JoinedDevice {
                    session: Arc::clone(&self.session),
                    team: self.team.clone(),
                    notes: Arc::default(),
                    signers: None,
                }))
            }
            Err(error) => match sync_error(error) {
                SyncError::Relay(RelayRefusal::JoinPending) => {
                    *lock(&self.retry) = (Instant::now(), Duration::ZERO);
                    waiting()
                }
                error if is_transient(error) => {
                    let mut retry = lock(&self.retry);
                    let wait = if retry.1.is_zero() {
                        self.retry_first
                    } else {
                        (retry.1 * 2).min(JOIN_RETRY_MAX)
                    };
                    let wait = wait.max(rate_limited(&self.session.url).unwrap_or_default());
                    *retry = (Instant::now() + wait, wait);
                    drop(retry);
                    waiting()
                }
                other => Err(other),
            },
        }
    }

    /// Cancel before the confirmation (`POST /v1/devices/link/cancel` with the code and
    /// the key): the first Mac no longer shows this Mac, and the link ends. When the
    /// other Mac confirmed in the meantime (`409`), this Mac removes its new device
    /// instead. The key goes with this value.
    pub fn cancel(self) -> Result<(), SyncError> {
        let public_key = self.session.key.public_key_b64u();
        let cancelled = call::<IgnoredAny>(
            &self.session.url,
            &json_request(
                "POST",
                "/v1/devices/link/cancel",
                None,
                &LinkBody {
                    code: self.code.as_str(),
                    device_name: None,
                    approval_enrollment: None,
                    standalone_enrollment: None,
                    public_key: &public_key,
                },
            ),
        );
        match cancelled {
            Ok(_) => Ok(()),
            Err(ApiError::Relay { status: 409, .. }) => {
                // Only the owner root can undo an admitted writer. Never report a
                // classical row deletion as a cryptographic revocation.
                if self.standalone.is_some() {
                    return Err(SyncError::StandaloneAuthorityChanged);
                }
                JoinedDevice {
                    session: self.session,
                    team: self.team,
                    notes: Arc::default(),
                    signers: None,
                }
                .cancel();
                Ok(())
            }
            Err(error) => Err(sync_error(error)),
        }
    }
}

/// A device that the other Mac confirmed, before a vault holds its key.
pub struct JoinedDevice {
    session: Arc<Session>,
    team: String,
    /// What the checks of its downloads noted ([`Self::waiting_head`]).
    notes: Arc<HeadNotes>,
    /// For a vault store of a Connect account: the slot of the signer policy that its
    /// session follows from the first request ([`Self::set_signers`]).
    pub(crate) signers: Option<Arc<Mutex<Option<SignerPolicy>>>>,
}

impl fmt::Debug for JoinedDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinedDevice")
            .field("team", &self.team)
            .finish_non_exhaustive()
    }
}

/// A checked relay copy in the work folder. It is removed on drop.
pub struct RelayDownload {
    file: TempFile,
    head: SignedHead,
}

impl fmt::Debug for RelayDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayDownload")
            .field("version", &self.head.fields.version)
            .finish_non_exhaustive()
    }
}

impl RelayDownload {
    /// The version of the copy.
    pub fn version(&self) -> u64 {
        self.head.fields.version
    }

    #[cfg(all(feature = "host", target_os = "macos"))]
    pub(crate) fn vault_id(&self) -> &str {
        &self.head.fields.vault_id
    }
}

impl JoinedDevice {
    /// A completed standalone admission can be removed only by its owner root.
    pub fn needs_owner_revocation(&self) -> bool {
        self.session.uses_standalone_sync() && !self.session.key.is_account()
    }

    /// Stop a download of an existing membership. Keep the membership at Connect.
    #[cfg(all(feature = "host", target_os = "macos"))]
    pub(crate) fn stop_download(&self) {
        self.session.close();
    }

    /// Tell the relay that this Mac took `version` (best effort, at most `limit`). The
    /// host sends it after it committed the adopted vault; a stop ends it at once.
    #[cfg(all(feature = "host", target_os = "macos"))]
    pub(crate) fn send_adoption_receipt(&self, version: u64, limit: Duration) {
        RelayTransport::new(Arc::clone(&self.session), None, 0, None, MAX_SNAPSHOT_BYTES)
            .with_deadline(Some(Instant::now() + limit))
            .send_receipt(version);
    }

    /// The team name.
    pub fn team(&self) -> &str {
        &self.team
    }

    /// The signer policy of the account file after a step that wrote it (the window hands
    /// each one over): the session of a vault store shared between accounts follows it
    /// while the copy downloads, so a list that a refresh read reaches the check of the
    /// next download. No effect for any other device.
    pub fn set_signers(&self, policy: Option<SignerPolicy>) {
        if let Some(slot) = &self.signers {
            *lock(slot) = policy;
        }
    }

    /// The relay team id (for a vault store of an account, the store).
    pub fn team_id(&self) -> &str {
        &self.session.team_id
    }

    /// Whether its session follows the signers of the account file: a vault store shared
    /// between accounts ([`Self::set_signers`]).
    pub fn follows_shared_signers(&self) -> bool {
        self.signers.is_some()
    }

    /// The device number of this Mac on the relay.
    pub fn device_id(&self) -> u64 {
        self.session.device_id().unwrap_or_default()
    }

    /// Check the current head with no anchor (checks 1, 3, and 6 of section 13; the
    /// adoption checks the vault) and download the copy to `work_dir`. An empty relay
    /// is `RelayEmpty`.
    pub fn download(&self, work_dir: &Path) -> Result<RelayDownload, SyncError> {
        self.download_on(work_dir, &mut self.first_transport(), None)
    }

    /// The head that the last download of a vault store waits on
    /// ([`SyncError::WaitsForAccountDevice`]): a device that left the account pushed it.
    pub fn waiting_head(&self) -> Option<DepartedHead> {
        lock(&self.notes.waiting).clone()
    }

    /// Tests of a relay that keeps fewer heads than [`KEPT_HEADS`] (its `limits.kept_heads`):
    /// the first download of this device takes a chain of at least `kept` heads that starts
    /// above version 1.
    #[doc(hidden)]
    pub fn set_kept_heads_for_test(&self, kept: u64) {
        *lock(&self.notes.kept_heads) = Some(kept);
    }

    /// The head of the last download whose earlier history holds an entry by a key that no
    /// list verifies ([`SyncError::HistoryUnverified`]): signed by a device of a verified
    /// list. Its device names it in the owner's choice.
    pub fn unverified_history_head(&self) -> Option<DepartedHead> {
        lock(&self.notes.history).clone()
    }

    /// The lists of the other accounts of a shared store were asked of Connect at `asked`
    /// and verified (their signers reached [`Self::set_signers`] first): a chain entry
    /// refused before then by a key that the signers still do not hold decides the next
    /// download ([`SyncError::HistoryUnverified`] or `Damaged`) instead of waiting.
    pub fn note_device_list(&self, asked: Instant) {
        let mut listed = lock(&self.notes.listed);
        if listed.is_none_or(|held| asked > held) {
            *listed = Some(asked);
        }
    }

    /// [`Self::download`] that takes `head`, the head of the last download whose earlier
    /// history did not verify, as the owner chose ("Take This Copy Without Its Earlier
    /// History…"): that head only, still signed by a device of a verified list, and a chain
    /// that links to it; the entries below it whose key no list verifies are not checked.
    /// Another head is checked as usual.
    pub fn download_without_history(
        &self,
        work_dir: &Path,
        head: &DepartedHead,
    ) -> Result<RelayDownload, SyncError> {
        let mut transport = self.first_transport().with_head_without_history(head);
        self.download_on(work_dir, &mut transport, None)
    }

    /// Take the head that the last download waited on. The first sync pushes a
    /// new head over it. Another head is checked as usual.
    pub fn download_departed(
        &self,
        work_dir: &Path,
        head: &DepartedHead,
    ) -> Result<RelayDownload, SyncError> {
        if !departed_key(&self.session, &head.key) {
            return Err(SyncError::Damaged);
        }
        let mut transport = self.first_transport().with_departed(head.clone());
        self.download_on(work_dir, &mut transport, None)
    }

    #[cfg(all(feature = "host", target_os = "macos"))]
    pub(crate) fn check_adoption_head(&self) -> Result<(), SyncError> {
        self.read_adoption_head(&mut self.first_transport())
            .map(drop)
    }

    /// Apply one exception to the exact approved head. Do not fetch a different
    /// snapshot, even if it would otherwise pass the normal checks.
    #[cfg(all(feature = "host", target_os = "macos"))]
    pub(crate) fn download_approved(
        &self,
        work_dir: &Path,
        head: &DepartedHead,
        departed: bool,
    ) -> Result<RelayDownload, SyncError> {
        let transport = self.first_transport();
        let mut transport = if departed {
            if !departed_key(&self.session, &head.key) {
                return Err(SyncError::Damaged);
            }
            transport.with_departed(head.clone())
        } else {
            transport.with_head_without_history(head)
        };
        self.download_on(work_dir, &mut transport, Some(head))
    }

    fn first_transport(&self) -> RelayTransport {
        RelayTransport::new(Arc::clone(&self.session), None, 0, None, MAX_SNAPSHOT_BYTES)
            .with_notes(Arc::clone(&self.notes))
            .with_first_chain_check()
    }

    fn read_adoption_head(&self, transport: &mut RelayTransport) -> Result<RemoteHead, SyncError> {
        *lock(&self.notes.history) = None;
        match transport.head()? {
            Remote::Head(head) => Ok(head),
            Remote::Empty => Err(SyncError::RelayEmpty),
            Remote::Unavailable | Remote::NotReady => Err(SyncError::RelayUnreachable),
        }
    }

    fn download_on(
        &self,
        work_dir: &Path,
        transport: &mut RelayTransport,
        expected: Option<&DepartedHead>,
    ) -> Result<RelayDownload, SyncError> {
        let head = self.read_adoption_head(transport)?;
        let signed = *head.signed.clone().ok_or(SyncError::Damaged)?;
        if expected.is_some_and(|expected| {
            signed.fields.version != expected.version || signed.hash() != expected.head_hash
        }) {
            return Err(SyncError::PreconditionFailed);
        }
        state::ensure_private_dir(work_dir)?;
        let file = TempFile::new(work_dir.join(format!(
            ".{}-{}.relay.adopt",
            self.session.team_id,
            self.device_id()
        )))?;
        transport.fetch(&head, &file.path)?;
        Ok(RelayDownload { file, head: signed })
    }

    /// Cancel after a confirmation: remove this device from the relay, best effort
    /// (section 7.2 step 7). The key goes with this value.
    pub fn cancel(self) {
        let _ = self.session.authed(|bearer| {
            // The sign-in before this call names the device.
            let id = self.device_id();
            call::<IgnoredAny>(
                &self.session.url,
                &Request::new("DELETE", format!("/v1/devices/{id}"), Some(bearer)),
            )
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_join_waits_2_seconds_after_the_first_failure_that_can_pass() {
        assert_eq!(super::JOIN_RETRY_FIRST, std::time::Duration::from_secs(2));
        assert_eq!(super::JOIN_RETRY_MAX, std::time::Duration::from_secs(60));
    }

    use super::*;
    use crate::sync::relay_crypto::{decode_b64u, is_hash_hex};

    const HEAD_1: &str = "YXBhc3N5LXJlbGF5LXN5bmMtaGVhZC12MQowZjNjMmExMC01YjdlLTRkOWEtOGMyMS02ZjBlNGIxZDlhNzcgMSA1Yjc3MzQzYmQ4ODFhNGY0MjViZGUxZWM5OTc5OTQ2ZWMxYWRkMTFkZTAyMDEwZDRjNjMxNTk5NzdiYWM0ZGU4IDE4CjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAgdF83azJtNXE0eDNjLzIgMTc5MDAwMDAwMA";
    const HEAD_2: &str = "YXBhc3N5LXJlbGF5LXN5bmMtaGVhZC12MQowZjNjMmExMC01YjdlLTRkOWEtOGMyMS02ZjBlNGIxZDlhNzcgMiA3ZGQ5MWFiMjFiMzBkZjEyYTk0M2M1MDdkNmU3ZDgwOGY2ZWEyNjA4ZmFhMzIzOWFhN2ZlZDYyMWVjYWUyNDFhIDIwCmQ1NjJhNGM5OTUxYWMzNmIyMTFlZDk3ODZhNjg5N2YxNjg3MDYzOWM1NGRmOWQxNjhjNTZjMzlkNGNlMzg3ZDkgdF83azJtNXE0eDNjLzIgMTc5MDAwMDA2MA";
    const SIGNATURE_1: &str = "MEUCIHD6Ih2lhM6u-hBJFTF2urGCw1UeM8vL3oM2mIDm0MvgAiEAxXcwrQRcPb0WAAgj4tylCij4Qxlbu7jISfCuxGIJDHA";
    const SIGNATURE_2: &str = "MEUCIQDpxvOaoLg8rz7vXW0U0xd6lGyttG8CeaRV76DrHTChYgIgIpwTtg1Z-BqkmTw1uDnO8FHS_YddNgbMPCWJP8KKa-g";
    const PUBLIC: &str =
        "BOpHkB5VvTHXawpUXZxgu44Q97I2bzq9G_uI6tFM9mj8De047e1fNWI8MIERDsaxhBC0ih1DPfXaM4mdBbExjrA";
    const HEAD_1_HASH: &str = "d562a4c9951ac36b211ed9786a6897f16870639c54df9d168c56c39d4ce387d9";
    const HEAD_2_HASH: &str = "2a3d34a3454acf98a897115ed30e8ea195852d7e943c780974c1f2489810cc3c";

    /// Contract section 15: the app accepts the chain [head 1, head 2] from the anchor
    /// (1, head 1 hash) and refuses it from an anchor whose hash differs.
    #[test]
    fn the_vector_chain_links_to_its_anchor_only() {
        let public = decode_b64u(PUBLIC).unwrap();
        let one = SignedHead::from_wire(HEAD_1, SIGNATURE_1).unwrap();
        let two = SignedHead::from_wire(HEAD_2, SIGNATURE_2).unwrap();
        let verify = |head: &SignedHead| Ok(head.verify(&public));
        // From no head at all: the chain starts with the 64 zeros.
        assert_eq!(
            link_chain(0, NO_PREVIOUS, Some(1), &[one.clone(), two.clone()], verify),
            Ok((2, HEAD_2_HASH.to_owned()))
        );
        assert_eq!(
            link_chain(1, HEAD_1_HASH, Some(2), std::slice::from_ref(&two), verify),
            Ok((2, HEAD_2_HASH.to_owned()))
        );
        let other = "1".repeat(64);
        assert_eq!(
            link_chain(1, &other, Some(2), std::slice::from_ref(&two), verify),
            Err(SyncError::ForkedCopy)
        );
        // A chain that starts later than the anchor, or that is empty, is refused.
        assert_eq!(
            link_chain(0, NO_PREVIOUS, Some(2), std::slice::from_ref(&two), verify),
            Err(SyncError::ForkedCopy)
        );
        assert_eq!(
            link_chain(1, HEAD_1_HASH, Some(2), &[], verify),
            Err(SyncError::ForkedCopy)
        );
        // A head signed by another key breaks the chain.
        let stranger = DeviceKey::generate().unwrap();
        assert_eq!(
            link_chain(1, HEAD_1_HASH, Some(2), &[two], |head| Ok(
                head.verify(stranger.public_key())
            )),
            Err(SyncError::ForkedCopy)
        );
    }

    /// Contract section 13, check 3: a live signer verifies any version; a removed one
    /// only up to the last version it pushed; another key, or no signer, never.
    #[test]
    fn a_removed_signer_verifies_only_its_own_versions() {
        let two = SignedHead::from_wire(HEAD_2, SIGNATURE_2).unwrap();
        let signer = |removed, last_version| Signer {
            device_id: 2,
            public_key: PUBLIC.to_owned(),
            removed,
            last_version,
        };
        assert_eq!(
            signed_by_member(&two, &[signer(false, None)], None, Role::Head(2), 0),
            Signing::Accepted
        );
        assert_eq!(
            signed_by_member(&two, &[signer(true, Some(2))], None, Role::Head(2), 0),
            Signing::Accepted
        );
        assert_eq!(
            signed_by_member(&two, &[signer(true, Some(7))], None, Role::Head(2), 0),
            Signing::Accepted
        );
        assert_eq!(
            signed_by_member(&two, &[signer(true, Some(1))], None, Role::Head(2), 0),
            Signing::No
        );
        assert_eq!(
            signed_by_member(&two, &[signer(true, None)], None, Role::Head(2), 0),
            Signing::No
        );
        assert_eq!(
            signed_by_member(&two, &[], None, Role::Head(2), 0),
            Signing::No
        );
        let stranger = DeviceKey::generate().unwrap();
        let other = Signer {
            public_key: stranger.public_key_b64u(),
            ..signer(false, None)
        };
        assert_eq!(
            signed_by_member(&two, &[other], None, Role::Head(2), 0),
            Signing::No
        );
        let elsewhere = Signer {
            device_id: 3,
            ..signer(false, None)
        };
        assert_eq!(
            signed_by_member(&two, &[elsewhere], None, Role::Head(2), 0),
            Signing::No
        );
    }

    /// The signer policy of a vault store: a device of the verified list signs any
    /// version; a key that left signs only up to the store's anchor; any other key (one
    /// that the account lists without verification, one of another account) never.
    #[test]
    fn a_signer_policy_takes_a_departed_key_only_up_to_the_anchor() {
        let (mine, left, other) = (vec![1u8; 65], vec![3u8; 65], vec![4u8; 65]);
        let policy = SignerPolicy {
            pq: Vec::new(),
            stores: Vec::new(),
            accepted: vec![mine.clone()],
            left: vec![left.clone()],
        };
        assert!(policy.allows(&mine, 9, 0));
        assert!(policy.allows(&left, 4, 4));
        assert!(policy.allows(&left, 3, 4));
        assert!(!policy.allows(&left, 5, 4));
        assert!(!policy.allows(&left, 1, 0));
        assert!(!policy.allows(&other, 1, 9));
        assert!(!SignerPolicy::default().allows(&mine, 1, 9));
        assert!(!SignerPolicy::only(vec![mine.clone()]).allows(&other, 1, 9));
        // As a head of the chain below a head of an accepted key, a key that left signs
        // any version; a key never known never does (it is unlisted: the window asks for
        // a fresh device list before it offers the relay copy).
        let source = SignerSource::Fixed(Arc::new(policy.clone()));
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &left, Role::Below, 0),
            Signing::Left
        );
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &left, Role::Head(5), 4),
            Signing::LeftAfterAnchor
        );
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &left, Role::Head(4), 4),
            Signing::Left
        );
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &other, Role::Below, 9),
            Signing::Unlisted
        );
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &mine, Role::Below, 0),
            Signing::Accepted
        );
        // A shared source follows its slot; an empty slot takes no key.
        let slot = Arc::new(Mutex::new(None));
        let source = SignerSource::Shared(Arc::clone(&slot));
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &mine, Role::Head(1), 0),
            Signing::No
        );
        *lock(&slot) = Some(policy);
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &mine, Role::Head(1), 0),
            Signing::Accepted
        );
        lock(&slot).as_mut().unwrap().accepted.clear();
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &mine, Role::Head(1), 0),
            Signing::Unlisted
        );
        // A store shared between accounts has signers of its own: there they replace the
        // account's, and every other store keeps the account's.
        let shared = SignerPolicy {
            pq: Vec::new(),
            accepted: vec![mine.clone()],
            left: Vec::new(),
            stores: vec![StoreSigners {
                pq: Vec::new(),
                team_id: "t_aaaaaaaaaa".into(),
                accepted: vec![other.clone()],
                left: vec![left.clone()],
            }],
        };
        let source = SignerSource::Fixed(Arc::new(shared));
        assert_eq!(
            source.signs("t_aaaaaaaaaa", &other, Role::Head(9), 0),
            Signing::Accepted
        );
        assert_eq!(
            source.signs("t_aaaaaaaaaa", &mine, Role::Head(9), 0),
            Signing::Unlisted
        );
        assert_eq!(
            source.signs("t_aaaaaaaaaa", &left, Role::Head(2), 4),
            Signing::Left
        );
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &other, Role::Head(9), 0),
            Signing::Unlisted
        );
        assert_eq!(
            source.signs("t_7k2m5q4x3c", &mine, Role::Head(9), 0),
            Signing::Accepted
        );
    }

    /// A vault store of a Connect account accepts a head only from the keys of the
    /// verified devices of the account, also when the relay lists another signer.
    #[test]
    fn pq_sync_heads_require_local_authority_and_exact_legacy_checkpoints() {
        use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[17; 32]).unwrap();
        let other = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[18; 32]).unwrap();
        let legacy = SignedHead::from_wire(HEAD_2, SIGNATURE_2).unwrap();
        let identity = decode_b64u(PUBLIC).unwrap();
        let fields = HeadFields {
            version: 3,
            previous: legacy.hash(),
            ..legacy.fields.clone()
        };
        let text = fields.text_v2();
        let mut signature = vec![0; 3309];
        pair.sign(text.as_bytes(), &mut signature).unwrap();
        let current = SignedHead {
            fields,
            signature,
            text,
        };
        let signers = [Signer {
            device_id: 2,
            public_key: PUBLIC.to_owned(),
            removed: false,
            last_version: None,
        }];
        let policy = SignerPolicy {
            accepted: vec![identity.clone()],
            pq: vec![SyncSignerKey {
                identity: identity.clone(),
                public_key: pair.public_key().as_ref().to_vec(),
            }],
            ..SignerPolicy::default()
        };
        let make = |version, hash: Option<&str>, policy: SignerPolicy| {
            let session = Arc::new(Session::new(
                RelayUrl::parse("http://127.0.0.1:9").unwrap(),
                "t_7k2m5q4x3c",
                SessionKey::Account(Arc::new(
                    crate::connect::AccountSigner::open_or_create(
                        &crate::connect::MemoryKeyStore::new(),
                    )
                    .unwrap(),
                )),
                Some(1),
            ));
            RelayTransport::new(
                session,
                Some(&current.fields.vault_id),
                version,
                hash,
                1 << 20,
            )
            .with_signer_policy(policy)
        };
        let fresh = make(0, None, policy.clone());
        assert_eq!(
            fresh.check_identity(&legacy, &signers, 0),
            Err(SyncError::Damaged)
        );
        assert_eq!(
            fresh.check_identity(&current, &signers, 0),
            Ok(Signing::Accepted)
        );
        let anchor = make(2, Some(&legacy.hash()), policy.clone());
        assert_eq!(
            anchor.check_identity(&legacy, &signers, 2),
            Ok(Signing::Accepted)
        );
        let account_signer =
            crate::connect::AccountSigner::open_or_create(&crate::connect::MemoryKeyStore::new())
                .unwrap();
        let session = Arc::new(Session::new(
            RelayUrl::parse("http://127.0.0.1:9").unwrap(),
            "t_7k2m5q4x3c",
            SessionKey::Account(Arc::new(account_signer)),
            Some(1),
        ));
        let migrate = RelayTransport::new(
            session,
            Some(&legacy.fields.vault_id),
            2,
            Some(&legacy.hash()),
            1 << 20,
        )
        .with_signer_policy(policy.clone());
        let checked = migrate.check_identity(&legacy, &signers, 2).unwrap();
        migrate.accept(legacy.clone(), checked).unwrap();
        assert!(migrate.head_needs_checkpoint());
        migrate.set_anchor(3, &current.hash());
        assert!(!migrate.head_needs_checkpoint());
        let wrong = make(2, Some(NO_PREVIOUS), policy.clone());
        assert_eq!(
            wrong.check_identity(&legacy, &signers, 2),
            Err(SyncError::Damaged)
        );
        // History remains historical, beneath a v2 checkpoint, even after revocation.
        let mut removed = policy.clone();
        removed.accepted.clear();
        removed.left.push(identity.clone());
        let departed = make(2, Some(&legacy.hash()), removed);
        assert_eq!(
            departed.check_identity(&legacy, &signers, 2),
            Ok(Signing::Left)
        );
        assert_eq!(
            departed.check_identity(&current, &signers, 2),
            Err(SyncError::WaitsForAccountDevice)
        );
        assert_eq!(
            departed.signing(&legacy, &signers, Role::Below, 0),
            Signing::Left
        );
        let mut substituted = policy.clone();
        substituted.pq[0].public_key = other.public_key().as_ref().to_vec();
        assert_eq!(
            make(0, None, substituted).check_identity(&current, &signers, 0),
            Err(SyncError::Damaged)
        );
        assert_eq!(
            make(0, None, SignerPolicy::only(vec![identity])).check_identity(&current, &signers, 0),
            Err(SyncError::Damaged)
        );
        let mut replay = current.clone();
        replay.fields.version += 1;
        assert_eq!(
            fresh.check_identity(&replay, &signers, 0),
            Err(SyncError::Damaged)
        );
        assert_eq!(
            link_chain(
                2,
                &legacy.hash(),
                Some(3),
                std::slice::from_ref(&current),
                |h| Ok(h.verify_pq(pair.public_key().as_ref()))
            ),
            Ok((3, current.hash()))
        );
        assert_eq!(
            link_chain(2, NO_PREVIOUS, Some(3), &[current], |_| Ok(true)),
            Err(SyncError::ForkedCopy)
        );
    }

    #[test]
    fn standalone_heads_use_the_pinned_device_mapping_and_exact_legacy_anchor() {
        use super::super::standalone_authority::{
            Action, Authority, Checkpoint, Record, RootPin, Scope, SigningKey, Writer,
            root_fingerprint,
        };
        let old = SignedHead::from_wire(HEAD_2, SIGNATURE_2).unwrap();
        let classical = DeviceKey::generate().unwrap();
        let root = SigningKey::generate().unwrap();
        let writer = Arc::new(SigningKey::generate().unwrap());
        let pin = RootPin::new(
            Scope::new("http://127.0.0.1:9", &old.fields.team_id).unwrap(),
            1,
            &root_fingerprint(&root.public_key()).unwrap(),
        )
        .unwrap();
        let record = root
            .sign_record(
                Record::bootstrap(
                    &pin,
                    Writer {
                        device_id: 2,
                        identity: classical.public_key_b64u(),
                        public_key: writer.public_key(),
                    },
                    Some(Checkpoint {
                        vault_id: old.fields.vault_id.clone(),
                        version: old.fields.version,
                        head_sha256: old.hash(),
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        let authority = Authority::bootstrap(pin, &root.public_key(), &[record]).unwrap();
        let session = Arc::new(
            Session::new(
                RelayUrl::parse("http://127.0.0.1:9").unwrap(),
                &old.fields.team_id,
                classical,
                Some(2),
            )
            .with_standalone_authority(authority, Arc::clone(&writer))
            .unwrap(),
        );
        let transport = RelayTransport::new(
            Arc::clone(&session),
            Some(&old.fields.vault_id),
            2,
            Some(&old.hash()),
            1 << 20,
        );
        let current = session
            .sign_head(HeadFields {
                version: 3,
                previous: old.hash(),
                ..old.fields.clone()
            })
            .unwrap();
        assert!(current.is_pq());
        // Relay signer rows supply no authority, including a forged writer-id alias.
        assert_eq!(
            transport.check_identity(&current, &[], 2),
            Ok(Signing::Accepted)
        );
        let alias = writer
            .sign_head(HeadFields {
                device_id: 99,
                ..current.fields.clone()
            })
            .unwrap();
        assert_eq!(
            transport.check_identity(&alias, &[], 2),
            Err(SyncError::Damaged)
        );
        assert_eq!(
            transport.check_identity(&old, &[], 2),
            Ok(Signing::Accepted)
        );
        transport.accept(old.clone(), Signing::Accepted).unwrap();
        assert!(transport.head_needs_checkpoint());
        let unanchored = SignedHead::from_wire(HEAD_1, SIGNATURE_1).unwrap();
        assert_eq!(
            transport.signing(&unanchored, &[], Role::Below, 2),
            Signing::No
        );
        let mut tampered = old.clone();
        tampered.fields.snapshot_sha256 = "f".repeat(64);
        assert_eq!(
            transport.check_identity(&tampered, &[], 2),
            Err(SyncError::Damaged)
        );
        let Remote::Head(known) = transport.accept(old.clone(), Signing::Accepted).unwrap() else {
            panic!("expected authenticated anchor");
        };
        lock(&transport.anchor).current_deleted = true;
        let dir = tempfile::TempDir::new().unwrap();
        let absent = dir.path().join("deleted-copy");
        assert!(matches!(
            transport.fetch(&known, &absent),
            Err(SyncError::RelayCopyDeleted)
        ));
        assert!(!absent.exists());
        assert_eq!(lock(&transport.anchor).version, 2);
        transport.set_anchor(current.fields.version, &current.hash());
        assert!(!lock(&transport.anchor).current_deleted);
        // Keep the older local anchor for the removed-writer cases below.
        transport.set_anchor(2, &old.hash());
        {
            let mut held = lock(&session.standalone);
            let held = held.as_mut().unwrap();
            let revoke = root
                .sign_record(
                    held.authority
                        .next_record(Action::Revoke { device_id: 2 })
                        .unwrap(),
                )
                .unwrap();
            held.authority.apply(&[revoke]).unwrap();
        }
        assert_eq!(
            transport.check_identity(&current, &[], 2),
            Err(SyncError::Damaged)
        );
        assert_eq!(
            transport.signing(&current, &[], Role::Below, 2),
            Signing::Left
        );
        assert_eq!(
            session.sign_head(current.fields),
            Err(SyncError::StandaloneEnrollmentRequired)
        );
    }

    #[test]
    fn a_classical_join_cannot_create_standalone_writer_authority() {
        let session = Session::new(
            RelayUrl::parse("http://127.0.0.1:9").unwrap(),
            "t_7k2m5q4x3c",
            DeviceKey::generate().unwrap(),
            Some(2),
        )
        .for_membership();
        assert!(!session.uses_standalone_sync());
        let old = SignedHead::from_wire(HEAD_2, SIGNATURE_2).unwrap();
        assert_eq!(
            session.key.sign_head(old.fields),
            Err(SyncError::StandaloneEnrollmentRequired)
        );
        assert!(lock(&session.standalone).is_none());
    }

    #[test]
    fn a_restored_vault_cannot_reuse_a_cached_standalone_session() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("restored.db");
        let mut vault = Vault::create(&path, "synthetic-session-restore-pass").unwrap();
        vault.unlock("synthetic-session-restore-pass").unwrap();
        let sync = RelaySync::new(RelayConfig::in_data_dir(
            dir.path(),
            &path,
            "http://127.0.0.1:9",
            "restored",
        ));
        let session = Arc::new(Session::new(
            RelayUrl::parse("http://127.0.0.1:9").unwrap(),
            "t_7k2m5q4x3c",
            DeviceKey::generate().unwrap(),
            Some(2),
        ));
        *lock(&sync.session) = Some(Arc::clone(&session));
        assert!(Arc::ptr_eq(&sync.session(&vault).unwrap(), &session));
        let backup = dir.path().join("backup.db");
        vault.backup(&backup).unwrap();
        let mut vault = Vault::restore(
            &backup,
            &dir.path().join("restored-copy.db"),
            "synthetic-session-restore-pass",
        )
        .unwrap();
        vault.unlock("synthetic-session-restore-pass").unwrap();
        assert!(matches!(
            sync.session(&vault),
            Err(SyncError::StandaloneEnrollmentRequired)
        ));
        // Even a still-cached ceremony cannot bypass the restored-file check.
        session
            .fresh_standalone_enrollment
            .store(true, Ordering::SeqCst);
        assert!(matches!(
            sync.session(&vault),
            Err(SyncError::StandaloneEnrollmentRequired)
        ));
        // The separate Connect account authority does not consume this marker.
        let account = Arc::new(Session::new(
            RelayUrl::parse("http://127.0.0.1:9").unwrap(),
            "t_7k2m5q4x3c",
            SessionKey::Account(Arc::new(
                crate::connect::AccountSigner::open_or_create(
                    &crate::connect::MemoryKeyStore::new(),
                )
                .unwrap(),
            )),
            Some(2),
        ));
        *lock(&sync.session) = Some(Arc::clone(&account));
        assert!(Arc::ptr_eq(&sync.session(&vault).unwrap(), &account));
        assert!(vault.standalone_sync_requires_enrollment().unwrap());
    }

    #[test]
    fn an_account_store_accepts_heads_only_from_the_verified_keys() {
        let two = SignedHead::from_wire(HEAD_2, SIGNATURE_2).unwrap();
        let public = decode_b64u(PUBLIC).unwrap();
        let signers = [Signer {
            device_id: 2,
            public_key: PUBLIC.to_owned(),
            removed: false,
            last_version: None,
        }];
        let transport = |keys: Option<Vec<Vec<u8>>>| {
            let session = Session::new(
                RelayUrl::parse("http://127.0.0.1:9").unwrap(),
                "t_7k2m5q4x3c",
                SessionKey::Account(Arc::new(
                    crate::connect::AccountSigner::open_or_create(
                        &crate::connect::MemoryKeyStore::new(),
                    )
                    .unwrap(),
                )),
                Some(1),
            );
            let transport = RelayTransport::new(
                Arc::new(session),
                Some("0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77"),
                2,
                Some(&two.hash()),
                1 << 20,
            );
            match keys {
                Some(keys) => transport.with_signer_keys(keys),
                None => transport,
            }
        };
        assert_eq!(
            transport(None).check_identity(&two, &signers, 0),
            Err(SyncError::Damaged)
        );
        assert_eq!(
            transport(Some(vec![public.clone()])).check_identity(&two, &signers, 0),
            Ok(Signing::Accepted)
        );
        let stranger = DeviceKey::generate().unwrap();
        for keys in [vec![stranger.public_key().to_vec()], Vec::new()] {
            assert_eq!(
                transport(Some(keys)).check_identity(&two, &signers, 0),
                Err(SyncError::Damaged)
            );
        }
        // Each head of a chain is checked the same way.
        let only_stranger = transport(Some(vec![stranger.public_key().to_vec()]));
        assert_eq!(
            only_stranger.signing(&two, &signers, Role::Below, 0),
            Signing::Unlisted
        );
        assert_eq!(
            transport(Some(vec![public.clone()])).signing(&two, &signers, Role::Below, 0),
            Signing::Accepted
        );
        // A session of the account key accepts no head before it has its policy.
        let account = Session::new(
            RelayUrl::parse("http://127.0.0.1:9").unwrap(),
            "t_7k2m5q4x3c",
            SessionKey::Account(Arc::new(
                crate::connect::AccountSigner::open_or_create(
                    &crate::connect::MemoryKeyStore::new(),
                )
                .unwrap(),
            )),
            Some(1),
        );
        let fresh = RelayTransport::new(
            Arc::new(account),
            Some("0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77"),
            0,
            None,
            1 << 20,
        );
        assert_eq!(
            fresh.check_identity(&two, &signers, 0),
            Err(SyncError::Damaged)
        );
        // A key that left signs the version at the anchor; after it, the client waits for
        // a live device of the account instead of calling the copy damaged.
        let departed = transport(None).with_signer_policy(SignerPolicy {
            pq: Vec::new(),
            stores: Vec::new(),
            accepted: Vec::new(),
            left: vec![public],
        });
        assert_eq!(
            departed.check_identity(&two, &signers, 2),
            Ok(Signing::Left)
        );
        assert_eq!(
            departed.check_identity(&two, &signers, 1),
            Err(SyncError::WaitsForAccountDevice)
        );
    }

    #[test]
    fn the_start_clears_every_relay_work_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let sync = dir.path().join("sync");
        fs::create_dir_all(&sync).unwrap();
        let left = [
            ".v1.relay.push",
            ".v1.relay-new.relay.push",
            ".v1.relay-new.relay.merge",
            ".v1.relay.passphrase",
            ".t_7k2m5q4x3c-3.relay.adopt",
            ".v1.relay.push-journal",
        ];
        let kept = ["v1.json", "v1.relay-new.json", ".Personal.apassy.merge"];
        for name in left.iter().chain(kept.iter()) {
            fs::write(sync.join(name), b"x").unwrap();
        }
        clear_relay_work(dir.path());
        let mut names: Vec<String> = fs::read_dir(&sync)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        let mut want: Vec<String> = kept.iter().map(|name| (*name).to_owned()).collect();
        want.sort();
        assert_eq!(names, want);
        // No sync folder: nothing to do.
        clear_relay_work(&dir.path().join("missing"));
    }

    #[test]
    fn transient_failures_are_told_apart() {
        assert!(is_transient(SyncError::RelayUnreachable));
        assert!(is_transient(SyncError::Relay(RelayRefusal::RateLimited)));
        assert!(is_transient(SyncError::Relay(RelayRefusal::Busy)));
        assert!(!is_transient(SyncError::Relay(RelayRefusal::JoinRefused)));
        assert!(!is_transient(SyncError::RemovedFromRelay));
        assert!(!is_transient(SyncError::NeedsPassphrase));
    }

    #[test]
    fn names_are_cut_at_a_character_boundary() {
        assert_eq!(clean_name("  Personal\n ", "Vault"), "Personal");
        assert_eq!(clean_name(" \t", "Vault"), "Vault");
        let long = clean_name(&"ż".repeat(40), "Vault");
        assert_eq!(long.len(), 64);
        assert!(long.chars().all(|ch| ch == 'ż'));
    }

    #[test]
    fn a_pasted_link_names_its_relay_and_a_bare_code_uses_the_field() {
        let code = format!("apassy_lnk_t_7k2m5q4x3c_{}", "ab".repeat(32));
        let (url, parsed) =
            PendingJoin::parse_link(&format!(" https://relay.example.test/link#{code} "), "")
                .unwrap();
        assert_eq!(url.as_str(), "https://relay.example.test");
        assert_eq!(parsed.as_str(), code);
        let (url, _) = PendingJoin::parse_link(&code, "http://127.0.0.1:8787").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:8787");
        assert_eq!(
            PendingJoin::parse_link(&code, "http://relay.example.test:80").unwrap_err(),
            SyncError::InvalidRelayAddress
        );
        assert!(PendingJoin::parse_link("apassy_lnk_bad", "https://r.example.test").is_err());
    }

    #[test]
    fn relay_errors_have_owner_texts() {
        let relay = |status, code: &str| ApiError::Relay {
            status,
            code: code.to_owned(),
            retry_after: None,
        };
        assert_eq!(
            sync_error(relay(412, "precondition_failed")),
            SyncError::PreconditionFailed
        );
        assert_eq!(
            sync_error(relay(401, "token_expired")),
            SyncError::RemovedFromRelay
        );
        assert_eq!(
            sync_error(relay(413, "payload_too_large")),
            SyncError::TooLarge
        );
        assert_eq!(
            sync_error(relay(403, "join_pending")),
            SyncError::Relay(RelayRefusal::JoinPending)
        );
        assert_eq!(sync_error(ApiError::Broken), SyncError::RelayUnreachable);
        assert!(SyncError::ForkedCopy.to_string().contains(concat!(
            "does not include this ",
            crate::computer!(),
            "'s last change"
        )));
        assert!(SyncError::TooLarge.to_string().contains("64 MiB"));
    }

    #[test]
    fn an_answer_without_an_envelope_is_not_the_relay() {
        let answer = |status, body: &str| Answer::for_test(status, body);
        assert_eq!(
            envelope(&answer(502, "relay unreachable")),
            Err(ApiError::Unreachable)
        );
        assert_eq!(envelope(&answer(200, "{\"ok\":true}")), Ok(Value::Null));
        let token: Result<TokenAnswer, _> = decode(&answer(
            200,
            "{\"ok\":true,\"result\":{\"token\":\"t\",\"expires_at\":1,\"team_id\":\"x\",\"device_id\":2}}",
        ));
        assert_eq!(token.map(|token| token.device_id).ok(), Some(2));
        assert_eq!(
            decode::<TokenAnswer>(&answer(200, "{\"ok\":true,\"result\":{}}")).err(),
            Some(ApiError::Unreachable)
        );
        assert_eq!(
            envelope(&answer(302, "{\"ok\":true,\"result\":1}")),
            Err(ApiError::Unreachable)
        );
        assert!(matches!(
            envelope(&answer(
                412,
                "{\"ok\":false,\"error\":{\"code\":\"precondition_failed\",\"message\":\"x\"}}"
            )),
            Err(ApiError::Relay { status: 412, .. })
        ));
        assert!(is_hash_hex(HEAD_1_HASH));
        let _ = HeadFields::parse("");
    }

    /// A lock ends the device calls in flight at once ("Devices…", "Remove", a new
    /// link), also when the relay never answers, and they fail with `Locked`.
    #[test]
    fn a_lock_ends_the_device_calls_at_once() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        // A relay that takes the requests and never answers.
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
            }
        });
        let dir = tempfile::TempDir::new().unwrap();
        let sync = RelaySync::new(RelayConfig::in_data_dir(
            dir.path(),
            &dir.path().join("vault.db"),
            &url,
            "vault",
        ));
        let session = Session::new(
            RelayUrl::parse(&url).unwrap(),
            "t_7k2m5q4x3c",
            DeviceKey::generate().unwrap(),
            Some(2),
        );
        // A token in memory: the calls go to the relay without a sign-in.
        *lock(&session.token) = Some(Token {
            value: Zeroizing::new("apassy_acc_t_7k2m5q4x3c_00".to_owned()),
            until: Instant::now() + TOKEN_LIFETIME,
        });
        *lock(&sync.session) = Some(Arc::new(session));
        let calls: Vec<_> = (0..3)
            .map(|call| {
                let sync = sync.clone();
                std::thread::spawn(move || {
                    let started = Instant::now();
                    let result = match call {
                        0 => sync.devices(KeySource::Memory).map(|_| ()),
                        1 => sync.remove_device(KeySource::Memory, 3),
                        _ => sync.create_link(KeySource::Memory).map(|_| ()),
                    };
                    (result, started.elapsed())
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(500));
        sync.forget();
        for call in calls {
            let (result, took) = call.join().unwrap();
            assert_eq!(result, Err(SyncError::Vault(VaultErrorKind::Locked)));
            assert!(took < Duration::from_secs(3), "{took:?}");
        }
    }
    /// The signers that a relay sync holds say whether its store is shared between
    /// accounts (`RelaySync::shares_between_accounts`): Shared Vaults notes the lists of such
    /// a store itself, also before it has a status after an unlock.
    #[test]
    fn the_signers_say_which_stores_are_shared_between_accounts() {
        let dir = tempfile::TempDir::new().unwrap();
        let sync = RelaySync::new(RelayConfig::in_data_dir(
            dir.path(),
            &dir.path().join("vault.db"),
            "http://127.0.0.1:9",
            "vault",
        ));
        assert!(!sync.shares_between_accounts("t_7k2m5q4x3c"));
        sync.set_account_signers(Some(SignerPolicy {
            pq: Vec::new(),
            accepted: Vec::new(),
            left: Vec::new(),
            stores: vec![StoreSigners {
                pq: Vec::new(),
                team_id: "t_7k2m5q4x3c".to_owned(),
                accepted: Vec::new(),
                left: Vec::new(),
            }],
        }));
        assert!(sync.shares_between_accounts("t_7k2m5q4x3c"));
        assert!(!sync.shares_between_accounts("t_aaaaaaaaaa"));
    }
    #[test]
    fn account_sync_first_contact_and_resumed_vault_require_current_service_identity() {
        use crate::connect::client::{ConnectServiceIdentity, install_service_identity};
        use std::io::{Read, Write};
        let certificate = crate::net::NodeCertificate::generate("synthetic Connect sync").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let config =
            crate::net::tls_front::server_config(&certificate.der, &certificate.key).unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(Arc::clone(&config)).unwrap(),
                    tcp,
                );
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    head.push(byte[0]);
                }
                assert!(String::from_utf8_lossy(&head).contains("synthetic-sync-token"));
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"ok\":true,\"result\":{}}").unwrap();
                stream.flush().unwrap();
            }
        });
        let signer = Arc::new(
            crate::connect::AccountSigner::open_or_create(&crate::connect::MemoryKeyStore::new())
                .unwrap(),
        );
        let first = Session::new(
            RelayUrl::parse(&origin).unwrap(),
            "t_7k2m5q4x3c",
            SessionKey::Account(Arc::clone(&signer)),
            Some(1),
        );
        assert!(first.url.is_private_service());
        let request = Request::new(
            "GET",
            "/v1/sync/head".to_owned(),
            Some("synthetic-sync-token"),
        );
        // Missing identity fails before TCP, despite a live listener and account key.
        assert!(call::<serde_json::Value>(&first.url, &request).is_err());
        install_service_identity(&ConnectServiceIdentity {
            origin: origin.clone(),
            leaf_sha256: certificate.pin.text(),
        })
        .unwrap();
        call::<serde_json::Value>(&first.url, &request).unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("vault.db");
        let mut vault = Vault::create(&path, "synthetic-sync-passphrase").unwrap();
        vault.unlock("synthetic-sync-passphrase").unwrap();
        store_session_row(&mut vault, &first, 1).unwrap();
        keep_membership_trust(&mut vault, &first.url, "t_7k2m5q4x3c").unwrap();
        let membership = vault.relay_membership("t_7k2m5q4x3c").unwrap().unwrap();
        assert!(
            membership.pin.is_none(),
            "service pins are not node pairing state"
        );
        assert!(
            membership_relay_url(&membership)
                .unwrap()
                .is_private_service()
        );
        let link = relay_link(&first.url, "t_7k2m5q4x3c", 1);
        assert!(link.pin.is_none());
        let sync =
            RelaySync::new(RelayConfig::for_link(dir.path(), &path, &link, "vault").unwrap());
        sync.set_account_signer(Some(signer));
        sync.set_account_signers(Some(SignerPolicy::default()));
        let resumed = sync.session(&vault).unwrap();
        assert!(resumed.key.is_account());
        assert!(resumed.url.is_private_service());
        call::<serde_json::Value>(&resumed.url, &request).unwrap();
        server.join().unwrap();
    }
}
