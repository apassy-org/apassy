//! Client for the Swift native helper in `Apassy.app` (ADR 0010).
//!
//! The crate forbids unsafe code. Touch ID (LocalAuthentication), the data
//! protection keychain, and native notifications need Apple APIs, so a small
//! Swift helper calls them. This module starts the helper, writes one JSON
//! request line, and reads one JSON response line within a time limit. The
//! protocol and the error codes are in `docs/operations/native-app.md`.
//!
//! The bundle has three native programs:
//! - `Contents/MacOS/apassy-helper` runs `authenticate`.
//! - `Contents/Helpers/ApassyKeychain.app/Contents/MacOS/ApassyKeychain` runs
//!   the keychain commands. It is a copy of `apassy-helper` with its own
//!   provisioning profile, because macOS permits the keychain entitlements
//!   only for the main executable of a bundle with a matching profile.
//! - `Contents/Helpers/ApassyNotify.app/Contents/MacOS/ApassyNotify` (bundle
//!   ID `com.wydrox.apassy.notify`, display name "Apassy") runs the
//!   notification commands. macOS accepts a notification client only when
//!   its signing identifier is the bundle ID of its app bundle, so the
//!   notifier is the main program of its own bundle. The notifier builds the
//!   text from fixed templates (goal item N2).
//!
//! The app starts each program as its child. Each program checks that its
//! parent is the signed Apassy app that contains it. The app checks the other
//! direction before the first request byte: the running child must be that helper
//! of this bundle, signed by the team of the running app (`child_trust.rs`). Release
//! builds always check; only debug and test builds can turn the check off, through
//! [`NativeHelper::with_paths`] or the variables [`HELPER_ENV`],
//! [`KEYCHAIN_HELPER_ENV`] and [`NOTIFIER_ENV`].
//!
//! An owner check with Touch ID can stop early: [`NativeHelper::authenticate_cancellable`]
//! takes an [`AuthCancel`] handle. A cancel kills the helper of that one check and
//! waits a short, bounded time for its exit, so the Touch ID prompt of the helper
//! closes with it.
//!
//! Secret handling: [`KeychainSecret`] has a redacted `Debug` and no
//! `Clone`. The client overwrites its own request and response buffers after
//! use. This is best effort. It does not erase copies in the helper, in the
//! allocator, in swap, or in crash dumps.

pub(crate) mod base64;
pub mod check;
/// The check of a started helper process before the first request byte.
pub(crate) mod child_trust;
/// The Linux device settings file (owner-check frequency and auto-lock).
pub mod device_policy;
/// Optional Linux system authentication and explicitly enabled keyring storage.
#[cfg(target_os = "linux")]
pub mod linux;
/// Session lock, sleep and inactivity events and the lock rule, without a UI.
pub mod session_lock;
#[cfg(feature = "vault")]
mod standalone;

#[cfg(all(feature = "vault", feature = "host"))]
pub(crate) mod owner_lifecycle;

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(any(debug_assertions, not(target_os = "macos")))]
use std::process::Child;
use std::process::{ChildStdin, ChildStdout, ExitStatus};
#[cfg(debug_assertions)]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use child_trust::{Anchor, Role};

/// Protocol version that `ping` returns.
pub const PROTOCOL_VERSION: u64 = 1;
/// Debug builds only: path of the helper for tests and development.
pub const HELPER_ENV: &str = "APASSY_NATIVE_HELPER";
/// Debug builds only: path of the keychain helper. Defaults to [`HELPER_ENV`].
pub const KEYCHAIN_HELPER_ENV: &str = "APASSY_NATIVE_KEYCHAIN_HELPER";
/// Debug builds only: path of the notifier. Defaults to [`HELPER_ENV`].
pub const NOTIFIER_ENV: &str = "APASSY_NATIVE_NOTIFIER";
/// File name of the helper next to the `apassy` executable.
pub const HELPER_FILE: &str = "apassy-helper";
/// Path of the keychain helper, relative to `Contents`.
pub const KEYCHAIN_HELPER_FROM_CONTENTS: &str =
    "Helpers/ApassyKeychain.app/Contents/MacOS/ApassyKeychain";
/// Path of the notifier, relative to `Contents`.
pub const NOTIFIER_FROM_CONTENTS: &str = "Helpers/ApassyNotify.app/Contents/MacOS/ApassyNotify";
/// Bundle ID of the notifier. The notifications and the permission belong to it.
pub const NOTIFIER_BUNDLE_ID: &str = "com.wydrox.apassy.notify";
/// Keychain service of the Touch ID unlock item. It matches `keychainService` in
/// `native/ApassyHelper/Keychain.swift`.
pub const KEYCHAIN_SERVICE: &str = "com.wydrox.apassy.vault-unlock";
/// Prefix of the keychain account for one vault file.
pub const UNLOCK_ACCOUNT_PREFIX: &str = "vault-unlock-";
/// Largest keychain secret, in bytes. The helper has the same limit.
pub const MAX_SECRET_BYTES: usize = 4096;
/// Largest Touch ID reason, in characters. The helper has the same limit.
pub const MAX_REASON_CHARS: usize = 200;
/// Largest agent name in a notification, in characters.
pub const MAX_AGENT_NAME_CHARS: usize = 40;
/// Largest path in a `ubiquity_status` request, in bytes. The helper has the same limit.
pub const MAX_PATH_BYTES: usize = 1024;
const MAX_IDENTIFIER_CHARS: usize = 64;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_MESSAGE_CHARS: usize = 400;
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// Error codes from the helper. The list matches `ErrorCode` in
/// `native/ApassyHelper/Protocol.swift`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HelperErrorCode {
    /// The request was malformed. This is a bug in the caller.
    InvalidRequest,
    /// The owner or the system cancelled the Touch ID prompt.
    Cancelled,
    /// The owner selected "Use Apassy Passphrase". Ask for the passphrase.
    Fallback,
    /// Touch ID is not available: no sensor, or the keyboard is not paired.
    NotAvailable,
    /// No fingerprint is enrolled.
    NotEnrolled,
    /// Touch ID is locked after failed attempts. The Mac password resets it.
    LockedOut,
    /// Touch ID did not confirm the owner, or a keychain call failed.
    Failed,
    /// The keychain helper has no provisioning profile or entitlement.
    /// Touch ID can confirm actions but cannot unlock the vault.
    KeychainUnavailable,
    /// No unlock key is in the keychain.
    NotFound,
    /// The fingerprints changed after setup. The item is not usable.
    /// Unlock with the passphrase, delete the item, and set up again.
    BiometryChanged,
    /// The notifier is not inside `ApassyNotify.app`, or a program other than
    /// the notifier got a notification command.
    NotificationsUnavailable,
    /// The owner did not allow notifications. The event stays in the inbox.
    NotificationsDenied,
    /// The helper refused the request, because its parent process is not the
    /// signed Apassy app that contains it. A program other than Apassy.app
    /// started the helper.
    CallerNotAllowed,
    /// An unexpected helper error.
    Internal,
}

impl HelperErrorCode {
    pub const ALL: [Self; 14] = [
        Self::InvalidRequest,
        Self::Cancelled,
        Self::Fallback,
        Self::NotAvailable,
        Self::NotEnrolled,
        Self::LockedOut,
        Self::Failed,
        Self::KeychainUnavailable,
        Self::NotFound,
        Self::BiometryChanged,
        Self::NotificationsUnavailable,
        Self::NotificationsDenied,
        Self::CallerNotAllowed,
        Self::Internal,
    ];

    /// The code on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::Cancelled => "cancelled",
            Self::Fallback => "fallback",
            Self::NotAvailable => "not_available",
            Self::NotEnrolled => "not_enrolled",
            Self::LockedOut => "locked_out",
            Self::Failed => "failed",
            Self::KeychainUnavailable => "keychain_unavailable",
            Self::NotFound => "not_found",
            Self::BiometryChanged => "biometry_changed",
            Self::NotificationsUnavailable => "notifications_unavailable",
            Self::NotificationsDenied => "notifications_denied",
            Self::CallerNotAllowed => "caller_not_allowed",
            Self::Internal => "internal",
        }
    }

    pub fn from_wire(code: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == code)
    }
}

impl fmt::Display for HelperErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed helper call. No variant holds a secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeError {
    /// A client check failed. The client did not start the helper.
    InvalidArgument(&'static str),
    /// No helper file at this path.
    HelperMissing(PathBuf),
    /// The helper did not start, or a pipe failed.
    Io(String),
    /// No response within the time limit. The client stopped the helper.
    Timeout(Duration),
    /// The caller cancelled the call through its [`AuthCancel`]. The client stopped
    /// the helper, or did not start it. A response that came before the cancel is
    /// dropped.
    Cancelled,
    /// The response broke the protocol, or the helper exited without one.
    Protocol(String),
    /// The helper answered with an error code.
    Helper {
        code: HelperErrorCode,
        message: String,
    },
    /// The helper file or the started process is not that helper of this signed
    /// bundle. The client sent no request byte, and it stopped the process.
    Untrusted(String),
}

impl NativeError {
    /// The helper error code, if the helper answered with one.
    pub fn code(&self) -> Option<HelperErrorCode> {
        match self {
            Self::Helper { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(what) => write!(f, "invalid argument: {what}"),
            Self::HelperMissing(path) => {
                write!(f, "the native helper is missing at {}", path.display())
            }
            Self::Io(err) => write!(f, "the native helper failed to run: {err}"),
            Self::Timeout(limit) => write!(
                f,
                "the native helper did not answer within {} s",
                limit.as_secs()
            ),
            Self::Cancelled => f.write_str("the native helper call was cancelled"),
            Self::Protocol(err) => write!(f, "the native helper broke the protocol: {err}"),
            Self::Helper { code, message } => write!(f, "{code}: {message}"),
            Self::Untrusted(reason) => {
                write!(f, "the native helper failed its identity check: {reason}")
            }
        }
    }
}

impl std::error::Error for NativeError {}

/// Secret bytes for the keychain, for example the vault unlock key.
/// `Debug` is redacted. There is no `Clone` and no `Serialize`. Drop
/// overwrites the bytes (best effort).
pub struct KeychainSecret(Vec<u8>);

impl KeychainSecret {
    /// Accepts 1 to [`MAX_SECRET_BYTES`] bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, NativeError> {
        if bytes.is_empty() || bytes.len() > MAX_SECRET_BYTES {
            let mut bytes = bytes;
            wipe(&mut bytes);
            return Err(NativeError::InvalidArgument(
                "a keychain secret must have 1 to 4096 bytes",
            ));
        }
        Ok(Self(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for KeychainSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeychainSecret([redacted])")
    }
}

impl Drop for KeychainSecret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

fn wipe_string(text: String) {
    let mut bytes = text.into_bytes();
    wipe(&mut bytes);
}

/// Touch ID state from `ping`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Biometry {
    Available,
    /// `NotAvailable`, `NotEnrolled`, `LockedOut`, or another code.
    Unavailable(HelperErrorCode),
}

/// Result of `ping`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperInfo {
    pub protocol: u64,
    pub helper_version: String,
    /// The bundle that the helper found. `None` outside an app bundle.
    pub bundle_id: Option<String>,
    /// The keychain access group from the signed entitlements. `None` means
    /// that keychain commands return `keychain_unavailable`.
    pub keychain_access_group: Option<String>,
    pub biometry: Biometry,
}

/// Result of `keychain_exists`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeychainItemState {
    pub exists: bool,
    /// True when the fingerprints changed after the item was stored.
    pub biometry_changed: bool,
}

/// Notification permission of the Apassy bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationAuthorization {
    NotDetermined,
    Denied,
    Authorized,
    Provisional,
    Unknown,
}

/// One notification setting of the Apassy bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationSetting {
    NotSupported,
    Disabled,
    Enabled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertStyle {
    None,
    Banner,
    Alert,
    Unknown,
}

/// Result of `notify_status` and `notify_authorize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationStatus {
    pub authorization: NotificationAuthorization,
    pub alert: NotificationSetting,
    pub alert_style: AlertStyle,
    pub notification_center: NotificationSetting,
    pub lock_screen: NotificationSetting,
    pub sound: NotificationSetting,
}

impl NotificationStatus {
    /// True when macOS can show an Apassy notification to the owner. When
    /// false, the app shows a delivery problem next to the inbox.
    pub fn can_deliver(&self) -> bool {
        matches!(
            self.authorization,
            NotificationAuthorization::Authorized | NotificationAuthorization::Provisional
        ) && (self.alert == NotificationSetting::Enabled
            || self.notification_center == NotificationSetting::Enabled)
    }
}

/// Result of `notify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyOutcome {
    /// True when Notification Center lists the notification.
    pub delivered: bool,
    pub status: NotificationStatus,
}

/// What iCloud Drive says about the copy of a file on this Mac
/// (`NSURLUbiquitousItemDownloadingStatusKey`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UbiquityDownload {
    /// The copy on this Mac is the newest version.
    Current,
    /// A copy is on this Mac, but iCloud has a newer version.
    Downloaded,
    /// iCloud has not downloaded the file. A copy on this Mac can still be an old
    /// version.
    NotDownloaded,
    /// A status that this app does not know.
    Unknown,
}

/// Result of `ubiquity_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UbiquityStatus {
    /// False when the file is not in iCloud Drive. The other fields are then
    /// `Unknown` and false.
    pub ubiquitous: bool,
    pub download: UbiquityDownload,
    /// iCloud downloads the file now.
    pub downloading: bool,
    /// The last download of iCloud failed.
    pub download_error: bool,
    /// The helper asked iCloud for the newest version
    /// (`startDownloadingUbiquitousItem`).
    pub download_requested: bool,
}

/// Event types that can cause a notification (goal N1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationEvent {
    UpdateReady,
    /// A run waits for the owner.
    ApprovalWaiting,
    /// A nonurgent declaration suggestion; no agent waits for it.
    Suggestion,
    /// The bouncer or a rule blocked a request.
    RequestBlocked,
    /// A synced vault has not synced for minutes (docs/operations/sync.md, section 7).
    /// Only [`Notification::sync_stuck`] makes one.
    SyncStuck,
    /// A question still waits, and about one minute of its wait is left.
    ApprovalReminder,
    /// Questions ended with no answer. Only [`Notification::questions_expired`] makes
    /// one: it has the count.
    QuestionsExpired,
    /// An agent asked while the vault was locked. The broker cannot name the agent
    /// without the vault, so the text names none.
    VaultLocked,
}

impl NotificationEvent {
    /// The event name on the wire. It matches `NotificationEvent` in
    /// `native/ApassyNotify/Notify.swift`.
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::UpdateReady => "update_ready",
            Self::ApprovalWaiting => "approval_waiting",
            Self::RequestBlocked => "request_blocked",
            Self::Suggestion => "suggestion",
            Self::SyncStuck => "sync_stuck",
            Self::ApprovalReminder => "approval_reminder",
            Self::QuestionsExpired => "questions_expired",
            Self::VaultLocked => "vault_locked",
        }
    }
}

/// The most questions that one "Questions expired" notification counts. The notifier has
/// the same limit.
pub const MAX_EXPIRED_COUNT: u32 = 999;

/// Why a vault does not sync, for a [`NotificationEvent::SyncStuck`] notification. A
/// fixed list: the notifier has the same texts (goal N2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStuckReason {
    /// iCloud has a newer copy of the synced file but has not downloaded it.
    WaitingForIcloud,
    /// The passphrase changed on another Mac.
    NeedsPassphrase,
    /// The synced copy fails a check.
    Damaged,
    /// Another sync error. The sync log has its name.
    Error,
}

impl SyncStuckReason {
    pub const ALL: [Self; 4] = [
        Self::WaitingForIcloud,
        Self::NeedsPassphrase,
        Self::Damaged,
        Self::Error,
    ];

    /// The reason on the wire. It matches `SyncStuckReason` in
    /// `native/ApassyNotify/Notify.swift`.
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::WaitingForIcloud => "waiting_for_icloud",
            Self::NeedsPassphrase => "needs_passphrase",
            Self::Damaged => "damaged",
            Self::Error => "error",
        }
    }

    /// The words in the notification.
    pub fn text(self) -> &'static str {
        match self {
            Self::WaitingForIcloud => "iCloud has not downloaded the newest copy",
            Self::NeedsPassphrase => "the passphrase changed on another Mac",
            Self::Damaged => "the synced copy is damaged",
            Self::Error => "a sync error",
        }
    }

    /// How long the vault has not synced when the notification comes: 10 minutes while
    /// iCloud downloads, else 5.
    pub fn minutes(self) -> u64 {
        match self {
            Self::WaitingForIcloud => 10,
            Self::NeedsPassphrase | Self::Damaged | Self::Error => 5,
        }
    }
}

/// A notification preview. The only inputs are the agent name and the event
/// type (goal N2), or for a sync notification the vault name and a reason from a
/// fixed list. There is no constructor for free text, so a command, a user
/// request, or a value cannot get into a preview through this type.
///
/// The request to the notifier has the id, the event, the agent (or vault) name,
/// and for a sync notification the reason code only.
/// The notifier builds the same title and body from its own fixed templates.
/// The test `swift_and_rust_previews_match` compares the two.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    id: String,
    event: NotificationEvent,
    agent: String,
    reason: Option<SyncStuckReason>,
    /// The number of a [`NotificationEvent::QuestionsExpired`] notification.
    count: Option<u32>,
    title: String,
    body: String,
}

impl Notification {
    /// `event_id` identifies the inbox event. A second notification with the
    /// same id replaces the first. `agent_name` is the owner's label for the
    /// agent.
    pub fn new(
        event_id: &str,
        agent_name: &str,
        event: NotificationEvent,
    ) -> Result<Self, NativeError> {
        check_identifier(event_id, EVENT_ID_RULE)?;
        check_preview_name(agent_name)?;
        let (title, body) = match event {
            NotificationEvent::UpdateReady => (
                "Update ready",
                format!("Apassy {agent_name} is ready. Restart to update."),
            ),
            NotificationEvent::ApprovalWaiting => (
                "Approval waiting",
                format!("Agent \"{agent_name}\" waits for your decision. Open Apassy to review."),
            ),
            NotificationEvent::Suggestion => (
                "Suggestion available",
                "Apassy has a suggestion to review when convenient.".to_owned(),
            ),
            NotificationEvent::RequestBlocked => (
                "Request blocked",
                format!("Apassy blocked a request from agent \"{agent_name}\"."),
            ),
            NotificationEvent::ApprovalReminder => (
                "Approval waiting",
                format!(
                    "Agent \"{agent_name}\" still waits for your decision. About 1 minute is left. Open Apassy to review."
                ),
            ),
            NotificationEvent::VaultLocked => (
                "Apassy is locked",
                "An agent needs the vault. Unlock Apassy.".to_owned(),
            ),
            NotificationEvent::SyncStuck => {
                return Err(NativeError::InvalidArgument(
                    "a sync notification has a reason: use Notification::sync_stuck",
                ));
            }
            NotificationEvent::QuestionsExpired => {
                return Err(NativeError::InvalidArgument(
                    "an expiry notification has a count: use Notification::questions_expired",
                ));
            }
        };
        Ok(Self {
            id: event_id.to_owned(),
            event,
            agent: agent_name.to_owned(),
            reason: None,
            count: None,
            title: title.to_owned(),
            body,
        })
    }

    /// "N questions expired": `count` questions ended with no answer. The only input is
    /// the number, 1 to [`MAX_EXPIRED_COUNT`]; the notifier builds the same text. The
    /// `agent` field on the wire is the fixed name "Apassy".
    pub fn questions_expired(event_id: &str, count: u32) -> Result<Self, NativeError> {
        check_identifier(event_id, EVENT_ID_RULE)?;
        if !(1..=MAX_EXPIRED_COUNT).contains(&count) {
            return Err(NativeError::InvalidArgument(
                "the count of expired questions must be 1 to 999",
            ));
        }
        let title = if count == 1 {
            "1 question expired".to_owned()
        } else {
            format!("{count} questions expired")
        };
        Ok(Self {
            id: event_id.to_owned(),
            event: NotificationEvent::QuestionsExpired,
            agent: "Apassy".to_owned(),
            reason: None,
            count: Some(count),
            title,
            body: "No answer came in time. Open Decisions in Apassy.".to_owned(),
        })
    }

    /// The notification of a vault that has not synced for minutes. The inputs are the
    /// name of the vault (the `agent` field on the wire, with the same limits) and a
    /// reason from a fixed list; the notifier builds the same text.
    pub fn sync_stuck(
        event_id: &str,
        vault_name: &str,
        reason: SyncStuckReason,
    ) -> Result<Self, NativeError> {
        check_identifier(event_id, EVENT_ID_RULE)?;
        check_preview_name(vault_name)?;
        Ok(Self {
            id: event_id.to_owned(),
            event: NotificationEvent::SyncStuck,
            agent: vault_name.to_owned(),
            reason: Some(reason),
            count: None,
            title: "Sync stopped".to_owned(),
            body: format!(
                "\"{vault_name}\" has not synced for {} minutes: {}. Open Settings > Vault > Sync.",
                reason.minutes(),
                reason.text()
            ),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn event(&self) -> NotificationEvent {
        self.event
    }

    pub fn agent(&self) -> &str {
        &self.agent
    }

    /// The reason of a [`NotificationEvent::SyncStuck`] notification.
    pub fn reason(&self) -> Option<SyncStuckReason> {
        self.reason
    }

    /// The number of a [`NotificationEvent::QuestionsExpired`] notification.
    pub fn count(&self) -> Option<u32> {
        self.count
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn body(&self) -> &str {
        &self.body
    }
}

/// A handle that stops one owner check with Touch ID
/// ([`NativeHelper::authenticate_cancellable`]).
///
/// The clones share one state: the dialog keeps one, and the worker thread of the
/// check uses another. During the check the handle holds the helper process, so
/// [`AuthCancel::cancel`] kills it from any thread. It kills that one child only.
/// A cancelled handle stays cancelled. Make a new handle for each check.
#[derive(Clone, Default)]
pub struct AuthCancel(Arc<Mutex<CancelState>>);

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    /// The helper of the running check. `None` before it starts, after it ends, and
    /// after a cancel stopped it.
    child: Option<HelperChild>,
    /// Wakes the worker thread of the running check.
    wake: Option<mpsc::Sender<Wake>>,
}

/// What ends the wait of one exchange.
enum Wake {
    Response(Result<Vec<u8>, NativeError>),
    Cancel,
}

impl AuthCancel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stop the check. When a helper runs, it is killed and reaped before this
    /// returns, and its worker thread returns [`NativeError::Cancelled`] at once. The
    /// call never waits for the owner, and waits at most [`REAP_LIMIT`] for the reap: a
    /// helper that does not end by then goes to a reaper thread. A cancel after the
    /// check ended does nothing.
    pub fn cancel(&self) {
        let (child, wake) = {
            let mut state = self.lock();
            state.cancelled = true;
            (state.child.take(), state.wake.take())
        };
        if let Some(child) = child {
            stop(child);
        }
        if let Some(wake) = wake {
            let _ = wake.send(Wake::Cancel);
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.lock().cancelled
    }

    /// A guard that cancels this handle when it is dropped. Keep it with the task of
    /// the check: the end of the task, a closed dialog, or a quit then stops the
    /// helper. A drop after the check ended does nothing.
    pub fn cancel_on_drop(&self) -> CancelOnDrop {
        CancelOnDrop(self.clone())
    }

    fn lock(&self) -> MutexGuard<'_, CancelState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for AuthCancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthCancel")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

/// Cancels its [`AuthCancel`] on drop. See [`AuthCancel::cancel_on_drop`].
#[derive(Debug)]
pub struct CancelOnDrop(AuthCancel);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Time limits for helper calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// `ping`, `keychain_store`, `keychain_exists`, `keychain_delete`,
    /// `notify_status`.
    pub quick: Duration,
    /// `notify`. The helper can wait 20 s for the first permission prompt.
    pub notify: Duration,
    /// `authenticate`, `keychain_read`, `notify_authorize`: they wait for
    /// the owner.
    pub interactive: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            quick: Duration::from_secs(10),
            notify: Duration::from_secs(40),
            interactive: Duration::from_secs(180),
        }
    }
}

/// Paths of the helper programs and the time limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHelper {
    helper: PathBuf,
    keychain_helper: PathBuf,
    notifier: PathBuf,
    timeouts: Timeouts,
    trust: Trust,
}

/// How the client checks a helper before it sends a request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Trust {
    /// The helper must be that helper of the running app's bundle, signed by its
    /// team ([`child_trust`]). Release builds always use this.
    RunningApp,
    /// Debug and test builds only: start the program at the given path unchecked.
    #[cfg(debug_assertions)]
    Unchecked,
    /// Unit tests only: check against a fixture bundle.
    #[cfg(all(test, target_os = "macos"))]
    Anchored(Anchor),
}

#[cfg(feature = "vault")]
impl crate::broker::approvals::LocalAuthenticator for NativeHelper {
    fn authenticate(
        &self,
        reason: &str,
        title: &str,
        cancel: &AuthCancel,
    ) -> Result<(), NativeError> {
        self.authenticate_with(reason, Some(title), Some(cancel))
    }
}

impl NativeHelper {
    /// Use explicit helper paths. The notifier is `helper` too;
    /// [`NativeHelper::with_notifier`] changes it.
    ///
    /// The explicit test hook: in a debug or test build the client starts these
    /// programs without the identity check, so tests can use a fake helper. A release
    /// build checks them like [`NativeHelper::for_executable`] does, so a path outside
    /// the signed bundle fails there.
    pub fn with_paths(helper: impl Into<PathBuf>, keychain_helper: impl Into<PathBuf>) -> Self {
        let helper = helper.into();
        #[cfg(debug_assertions)]
        let trust = Trust::Unchecked;
        #[cfg(not(debug_assertions))]
        let trust = Trust::RunningApp;
        Self {
            notifier: helper.clone(),
            helper,
            keychain_helper: keychain_helper.into(),
            timeouts: Timeouts::default(),
            trust,
        }
    }

    /// Unit tests only: check each helper against the fixture bundle of `anchor`.
    #[cfg(all(test, target_os = "macos"))]
    fn with_anchor(mut self, anchor: Anchor) -> Self {
        self.trust = Trust::Anchored(anchor);
        self
    }

    /// Use `notifier` for the notification commands.
    pub fn with_notifier(mut self, notifier: impl Into<PathBuf>) -> Self {
        self.notifier = notifier.into();
        self
    }

    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Find the helpers in the bundle of the running executable.
    ///
    /// Debug builds first read [`HELPER_ENV`], [`KEYCHAIN_HELPER_ENV`], and
    /// [`NOTIFIER_ENV`]; those programs start without the identity check. Release
    /// builds ignore them: a process that can set the environment of the app must not
    /// replace the Touch ID check with a fake helper. Without them, every helper must
    /// pass the identity check, also in a debug build.
    pub fn locate() -> Result<Self, NativeError> {
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|err| NativeError::Io(format!("cannot find the running executable: {err}")))?;
        Ok(Self::resolve(
            cfg!(debug_assertions),
            env_path(HELPER_ENV),
            env_path(KEYCHAIN_HELPER_ENV),
            env_path(NOTIFIER_ENV),
            &exe,
        ))
    }

    fn resolve(
        allow_env: bool,
        env_helper: Option<PathBuf>,
        env_keychain: Option<PathBuf>,
        env_notifier: Option<PathBuf>,
        exe: &Path,
    ) -> Self {
        match env_helper {
            Some(helper) if allow_env => {
                let keychain = env_keychain.unwrap_or_else(|| helper.clone());
                let notifier = env_notifier.unwrap_or_else(|| helper.clone());
                Self::with_paths(helper, keychain).with_notifier(notifier)
            }
            _ => Self::for_executable(exe),
        }
    }

    /// Helper paths for an `apassy` executable at `exe`
    /// (`Apassy.app/Contents/MacOS/apassy`).
    pub fn for_executable(exe: &Path) -> Self {
        let macos = exe.parent().unwrap_or_else(|| Path::new("."));
        let contents = macos.parent().unwrap_or(macos);
        Self {
            trust: Trust::RunningApp,
            ..Self::with_paths(
                macos.join(HELPER_FILE),
                contents.join(KEYCHAIN_HELPER_FROM_CONTENTS),
            )
            .with_notifier(contents.join(NOTIFIER_FROM_CONTENTS))
        }
    }

    pub fn helper_path(&self) -> &Path {
        &self.helper
    }

    /// A file check only. Signed builds check the child before its first request.
    #[cfg(all(
        feature = "host",
        feature = "vault",
        target_os = "macos",
        not(test),
        not(all(feature = "test-clipboard", debug_assertions))
    ))]
    pub(crate) fn clipboard_helper_available(&self) -> bool {
        use std::os::unix::fs::PermissionsExt;

        self.helper
            .metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    }

    pub fn keychain_helper_path(&self) -> &Path {
        &self.keychain_helper
    }

    pub fn notifier_path(&self) -> &Path {
        &self.notifier
    }

    fn program(&self, role: Role) -> &Path {
        match role {
            Role::Helper => &self.helper,
            Role::Keychain => &self.keychain_helper,
            Role::Notifier => &self.notifier,
        }
    }

    /// Start the main helper for a long exchange (the owner lifecycle) after the
    /// identity check of [`child_trust`]: the helper started suspended, passed the
    /// check, and runs now. Write no byte to it before this returns.
    #[cfg(any(test, all(feature = "vault", feature = "host")))]
    pub(crate) fn start_checked_helper(&self) -> Result<HelperChild, NativeError> {
        let mut child = launch(Target {
            program: self.program(Role::Helper),
            role: Role::Helper,
            trust: &self.trust,
        })?;
        if let Err(err) = child.resume() {
            stop(child);
            return Err(err);
        }
        Ok(child)
    }

    /// `ping` on the main helper.
    pub fn ping(&self) -> Result<HelperInfo, NativeError> {
        parse_info(&self.call(Role::Helper, request("ping"), self.timeouts.quick)?)
    }

    /// `ping` on the keychain helper. `keychain_access_group` tells if Touch
    /// ID unlock is possible in this build.
    pub fn ping_keychain(&self) -> Result<HelperInfo, NativeError> {
        parse_info(&self.call(Role::Keychain, request("ping"), self.timeouts.quick)?)
    }

    /// Show the Touch ID prompt with `reason`. `Ok` means that the owner
    /// passed Touch ID now. `Fallback` and `Cancelled` mean: ask for the
    /// Apassy passphrase.
    pub fn authenticate(&self, reason: &str) -> Result<(), NativeError> {
        self.authenticate_with(reason, None, None)
    }

    /// [`NativeHelper::authenticate`] that `cancel` can stop. After
    /// [`AuthCancel::cancel`] the helper is dead and reaped, and this call returns
    /// [`NativeError::Cancelled`], also when the owner passed Touch ID just before the
    /// cancel. A handle that is already cancelled starts no helper.
    pub fn authenticate_cancellable(
        &self,
        reason: &str,
        cancel: &AuthCancel,
    ) -> Result<(), NativeError> {
        self.authenticate_with(reason, None, Some(cancel))
    }

    /// Fixed-template heading for a broker owner check; cancellation is unchanged.
    pub fn authenticate_titled(
        &self,
        reason: &str,
        title: &'static str,
        cancel: Option<&AuthCancel>,
    ) -> Result<(), NativeError> {
        self.authenticate_with(reason, Some(title), cancel)
    }

    fn authenticate_with(
        &self,
        reason: &str,
        title: Option<&str>,
        cancel: Option<&AuthCancel>,
    ) -> Result<(), NativeError> {
        check_reason(reason)?;
        let mut req = request("authenticate");
        req.insert("reason".into(), Value::String(reason.to_owned()));
        if let Some(title) = title {
            check_title(title)?;
            req.insert("title".into(), Value::String(title.to_owned()));
        }
        self.call_with(Role::Helper, req, self.timeouts.interactive, cancel)
            .map(drop)
    }

    /// Write a deliberate desktop owner copy. The text travels through the existing
    /// erased `secret_b64` stdin field, never command arguments or a response.
    /// The returned count and random marker identify this exact pasteboard write.
    // The macOS helper only: Linux owns its clipboard (clipboard::linux).
    #[cfg(all(feature = "host", feature = "vault", any(target_os = "macos", test)))]
    pub(crate) fn clipboard_write(&self, text: &str) -> Result<(u64, String), NativeError> {
        // The vault permits 64 KiB fields; base64 fits the helper's 128 KiB limit.
        if text.len() > 65_536 {
            return Err(NativeError::Protocol("clipboard value is too large".into()));
        }
        let mut entropy = [0_u8; 16];
        getrandom::fill(&mut entropy)
            .map_err(|_| NativeError::Protocol("clipboard identity is unavailable".into()))?;
        let owner: String = entropy.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut req = request("clipboard_write");
        req.insert("owner".into(), Value::String(owner.clone()));
        req.insert(
            "secret_b64".into(),
            Value::String(base64::encode(text.as_bytes())),
        );
        let result = self
            .call(
                Role::Helper,
                req,
                self.timeouts.quick.min(Duration::from_secs(2)),
            )
            .and_then(|response| {
                let count = response
                    .get("change_count")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        NativeError::Protocol("clipboard write has no identity".into())
                    })?;
                if response.get("owner").and_then(Value::as_str) != Some(owner.as_str()) {
                    return Err(NativeError::Protocol(
                        "clipboard write has a different owner".into(),
                    ));
                }
                Ok(count)
            });
        match result {
            Ok(count) => Ok((count, owner)),
            Err(err) => {
                // A write can succeed before its reply is lost. We already know its
                // random marker, so attempt cleanup without reading any clipboard text.
                let mut cleanup = request("clipboard_clear");
                cleanup.insert("owner".into(), Value::String(owner));
                let _ = self.call(
                    Role::Helper,
                    cleanup,
                    self.timeouts.quick.min(Duration::from_secs(1)),
                );
                Err(err)
            }
        }
    }

    /// Clear only an unchanged exact owner write. The helper never reads clipboard
    /// text and never returns any value from another app.
    // The macOS helper only: Linux owns its clipboard (clipboard::linux).
    #[cfg(all(feature = "host", feature = "vault", any(target_os = "macos", test)))]
    pub(crate) fn clipboard_clear_if_unchanged(
        &self,
        count: u64,
        owner: &str,
    ) -> Result<(), NativeError> {
        check_identifier(owner, "clipboard write owner")?;
        let mut req = request("clipboard_clear");
        req.insert("change_count".into(), Value::from(count));
        req.insert("owner".into(), Value::String(owner.to_owned()));
        self.call(
            Role::Helper,
            req,
            self.timeouts.quick.min(Duration::from_secs(2)),
        )
        .map(drop)
    }

    /// Store `secret` under `account`. The item needs the current
    /// fingerprints. A stored item with the same account is replaced.
    pub fn keychain_store(
        &self,
        account: &str,
        secret: &KeychainSecret,
    ) -> Result<(), NativeError> {
        check_identifier(account, ACCOUNT_RULE)?;
        let mut req = request("keychain_store");
        req.insert("account".into(), Value::String(account.to_owned()));
        req.insert(
            "secret_b64".into(),
            Value::String(base64::encode(secret.expose())),
        );
        self.call(Role::Keychain, req, self.timeouts.quick)
            .map(drop)
    }

    /// Show the Touch ID prompt with `reason` and read the secret.
    pub fn keychain_read(
        &self,
        account: &str,
        reason: &str,
    ) -> Result<KeychainSecret, NativeError> {
        self.keychain_read_with_title(account, reason, None)
    }

    /// Unlock heading comes from the desktop's fixed template.
    pub fn keychain_read_titled(
        &self,
        account: &str,
        reason: &str,
        title: &'static str,
    ) -> Result<KeychainSecret, NativeError> {
        self.keychain_read_with_title(account, reason, Some(title))
    }

    fn keychain_read_with_title(
        &self,
        account: &str,
        reason: &str,
        title: Option<&str>,
    ) -> Result<KeychainSecret, NativeError> {
        let mut response = self.keychain_read_response(account, reason, title, None, None)?;
        take_secret(&mut response, "secret_b64")
    }

    /// [`Self::keychain_read_titled`] that reads the item `also` too, under the same
    /// Touch ID: the helper reads it with the context that the first read authenticated
    /// and never shows a second prompt (both items have the access control of
    /// [`Self::keychain_store`]). The vault unlock reads the Apassy Connect key of this
    /// Mac with it. The second item never fails the first: [`AlsoItem`] says what it gave.
    pub fn keychain_read_with_also(
        &self,
        account: &str,
        reason: &str,
        title: &'static str,
        also: &str,
    ) -> Result<(KeychainSecret, AlsoItem), NativeError> {
        self.keychain_read_unlock(account, reason, title, Some(also), None)
    }

    pub(crate) fn keychain_read_unlock(
        &self,
        account: &str,
        reason: &str,
        title: &'static str,
        also: Option<&str>,
        cancel: Option<&AuthCancel>,
    ) -> Result<(KeychainSecret, AlsoItem), NativeError> {
        if let Some(also) = also {
            check_identifier(also, ACCOUNT_RULE)?;
        }
        let mut response =
            self.keychain_read_response(account, reason, Some(title), also, cancel)?;
        let secret = take_secret(&mut response, "secret_b64")?;
        let item = match response.get("also_status").and_then(Value::as_str) {
            Some("read") => take_secret(&mut response, "also_secret_b64")
                .map_or(AlsoItem::NotRead, AlsoItem::Read),
            Some("not_found") => AlsoItem::NotFound,
            Some("biometry_changed") => AlsoItem::BiometryChanged,
            // `not_read`, or a helper without the field.
            _ => AlsoItem::NotRead,
        };
        if let Some(Value::String(left)) = response.remove("also_secret_b64") {
            wipe_string(left);
        }
        Ok((secret, item))
    }

    fn keychain_read_response(
        &self,
        account: &str,
        reason: &str,
        title: Option<&str>,
        also: Option<&str>,
        cancel: Option<&AuthCancel>,
    ) -> Result<Map<String, Value>, NativeError> {
        check_identifier(account, ACCOUNT_RULE)?;
        check_reason(reason)?;
        let mut req = request("keychain_read");
        req.insert("account".into(), Value::String(account.to_owned()));
        req.insert("reason".into(), Value::String(reason.to_owned()));
        if let Some(title) = title {
            check_title(title)?;
            req.insert("title".into(), Value::String(title.to_owned()));
        }
        if let Some(also) = also {
            req.insert("also_account".into(), Value::String(also.to_owned()));
        }
        self.call_with(Role::Keychain, req, self.timeouts.interactive, cancel)
    }

    /// Delete the item. Returns true when an item was deleted.
    pub fn keychain_delete(&self, account: &str) -> Result<bool, NativeError> {
        self.keychain_delete_with(account, None)
    }

    pub(crate) fn keychain_delete_with(
        &self,
        account: &str,
        cancel: Option<&AuthCancel>,
    ) -> Result<bool, NativeError> {
        check_identifier(account, ACCOUNT_RULE)?;
        let mut req = request("keychain_delete");
        req.insert("account".into(), Value::String(account.to_owned()));
        let response = self.call_with(Role::Keychain, req, self.timeouts.quick, cancel)?;
        bool_field(&response, "deleted")
    }

    /// Check the item without a prompt.
    pub fn keychain_exists(&self, account: &str) -> Result<KeychainItemState, NativeError> {
        check_identifier(account, ACCOUNT_RULE)?;
        let mut req = request("keychain_exists");
        req.insert("account".into(), Value::String(account.to_owned()));
        let response = self.call(Role::Keychain, req, self.timeouts.quick)?;
        Ok(KeychainItemState {
            exists: bool_field(&response, "exists")?,
            biometry_changed: bool_field(&response, "biometry_changed")?,
        })
    }

    /// The iCloud status of the file at `path`, an absolute path. With `download`, the
    /// helper also asks iCloud for the newest version when the copy on this Mac is not
    /// the newest one. It reads no file content. A file that is not there is the helper
    /// error `not_found`.
    pub fn ubiquity_status(
        &self,
        path: &Path,
        download: bool,
    ) -> Result<UbiquityStatus, NativeError> {
        let path = path
            .to_str()
            .filter(|path| {
                path.starts_with('/')
                    && path.len() <= MAX_PATH_BYTES
                    && !path.chars().any(char::is_control)
            })
            .ok_or(NativeError::InvalidArgument(
                "the path must be absolute UTF-8 text of at most 1024 bytes without control characters",
            ))?;
        let mut req = request("ubiquity_status");
        req.insert("path".into(), Value::String(path.to_owned()));
        req.insert("download".into(), Value::Bool(download));
        let response = self.call(Role::Helper, req, self.timeouts.quick)?;
        if !bool_field(&response, "ubiquitous")? {
            return Ok(UbiquityStatus {
                ubiquitous: false,
                download: UbiquityDownload::Unknown,
                downloading: false,
                download_error: false,
                download_requested: false,
            });
        }
        let download = match str_field(&response, "status")? {
            "current" => UbiquityDownload::Current,
            "downloaded" => UbiquityDownload::Downloaded,
            "not_downloaded" => UbiquityDownload::NotDownloaded,
            _ => UbiquityDownload::Unknown,
        };
        Ok(UbiquityStatus {
            ubiquitous: true,
            download,
            downloading: bool_field(&response, "downloading")?,
            download_error: bool_field(&response, "download_error")?,
            download_requested: bool_field(&response, "download_requested")?,
        })
    }

    /// Post a notification through the notifier. Never asks for permission.
    /// The notifier builds fixed text; a notification is not an approval (N4).
    pub fn notify(&self, notification: &Notification) -> Result<NotifyOutcome, NativeError> {
        self.notify_routed(notification, None, None)
    }

    /// A local opaque capability identifies the destination. An optional one-way
    /// waiting key supports settlement reconciliation across app launches. Neither
    /// field contains a vault path, command, purpose, or credential value.
    pub fn notify_routed(
        &self,
        notification: &Notification,
        route: Option<&str>,
        waiting_key: Option<&str>,
    ) -> Result<NotifyOutcome, NativeError> {
        let mut req = request("notify");
        if let Some(route) = route {
            check_route_token(route)?;
            req.insert("route".into(), Value::String(route.to_owned()));
        }
        if let Some(waiting_key) = waiting_key {
            check_route_token(waiting_key)?;
            req.insert("waiting_key".into(), Value::String(waiting_key.to_owned()));
        }
        req.insert("id".into(), Value::String(notification.id.clone()));
        req.insert(
            "event".into(),
            Value::String(notification.event.as_wire().to_owned()),
        );
        req.insert("agent".into(), Value::String(notification.agent.clone()));
        if let Some(reason) = notification.reason {
            req.insert("reason".into(), Value::String(reason.as_wire().to_owned()));
        }
        if let Some(count) = notification.count {
            req.insert("count".into(), Value::from(count));
        }
        let response = self.call(Role::Notifier, req, self.timeouts.notify)?;
        Ok(NotifyOutcome {
            delivered: bool_field(&response, "delivered")?,
            status: parse_status(&response)?,
        })
    }

    /// Remove delivered/pending local alerts only. Activity remains in the vault.
    pub fn notify_remove(&self, ids: &[String]) -> Result<(), NativeError> {
        if ids.len() > 512 {
            return Err(NativeError::InvalidArgument(
                "too many notification identifiers",
            ));
        }
        for id in ids {
            check_identifier(id, EVENT_ID_RULE)?;
        }
        let mut req = request("notify_remove");
        req.insert(
            "ids".into(),
            Value::Array(ids.iter().cloned().map(Value::String).collect()),
        );
        self.call(Role::Notifier, req, self.timeouts.quick)?;
        Ok(())
    }

    /// Reconcile waiting alerts, including alerts delivered before this app launch.
    /// Keys are one-way local identifiers; they contain no path or request text.
    pub fn notify_reconcile(&self, waiting_keys: &[String]) -> Result<(), NativeError> {
        if waiting_keys.len() > 512 {
            return Err(NativeError::InvalidArgument(
                "too many waiting notification keys",
            ));
        }
        for key in waiting_keys {
            check_route_token(key)?;
        }
        let mut req = request("notify_reconcile");
        req.insert(
            "waiting_keys".into(),
            Value::Array(waiting_keys.iter().cloned().map(Value::String).collect()),
        );
        self.call(Role::Notifier, req, self.timeouts.quick)?;
        Ok(())
    }

    /// Read opaque click capabilities through the signed caller-only helper channel.
    pub fn notify_activations(&self) -> Result<Vec<String>, NativeError> {
        let response = self.call(
            Role::Notifier,
            request("notify_activations"),
            self.timeouts.quick,
        )?;
        let tokens = response
            .get("routes")
            .and_then(Value::as_array)
            .filter(|tokens| tokens.len() <= 128)
            .ok_or_else(|| NativeError::Protocol("invalid notification activations".into()))?;
        tokens
            .iter()
            .map(|token| {
                let token = token
                    .as_str()
                    .ok_or_else(|| NativeError::Protocol("invalid activation token".into()))?;
                check_route_token(token)
                    .map_err(|_| NativeError::Protocol("invalid activation token".into()))?;
                Ok(token.to_owned())
            })
            .collect()
    }

    /// Notification permission and settings of the notifier bundle. Never
    /// shows a prompt.
    pub fn notify_status(&self) -> Result<NotificationStatus, NativeError> {
        parse_status(&self.call(
            Role::Notifier,
            request("notify_status"),
            self.timeouts.quick,
        )?)
    }

    /// Show the notification permission prompt if the owner has not decided.
    /// Waits for the owner's answer.
    pub fn notify_authorize(&self) -> Result<NotificationStatus, NativeError> {
        parse_status(&self.call(
            Role::Notifier,
            request("notify_authorize"),
            self.timeouts.interactive,
        )?)
    }

    #[cfg(all(feature = "vault", feature = "host"))]
    pub(crate) fn browser_trust_read(
        &self,
    ) -> Result<Vec<crate::browser::trust::InstanceIdentity>, NativeError> {
        let fields = self.call(
            Role::Keychain,
            request("browser_trust_read"),
            self.timeouts.quick,
        )?;
        let profiles: Vec<crate::browser::trust::InstanceIdentity> =
            serde_json::from_str(str_field(&fields, "profiles")?)
                .map_err(|_| NativeError::Protocol("invalid browser trust store".into()))?;
        if profiles.len() > 32 || profiles.iter().any(|p| !p.valid()) {
            return Err(NativeError::Protocol("invalid browser identity".into()));
        }
        Ok(profiles)
    }
    #[cfg(all(feature = "vault", feature = "host"))]
    pub(crate) fn browser_trust_write(
        &self,
        profiles: &[crate::browser::trust::InstanceIdentity],
    ) -> Result<(), NativeError> {
        if profiles.len() > 32 || profiles.iter().any(|p| !p.valid()) {
            return Err(NativeError::Protocol("invalid browser identity".into()));
        }
        let json = serde_json::to_string(profiles)
            .map_err(|_| NativeError::Protocol("invalid trust store".into()))?;
        let mut req = request("browser_trust_write");
        req.insert("profiles".into(), Value::String(json.clone()));
        let fields = self.call(Role::Keychain, req, self.timeouts.quick)?;
        if str_field(&fields, "profiles")? != json {
            return Err(NativeError::Protocol(
                "browser trust readback failed".into(),
            ));
        }
        Ok(())
    }
    #[cfg(all(feature = "vault", feature = "host"))]
    pub(crate) fn owner_policy_read(
        &self,
    ) -> Result<crate::broker::approvals::OwnerFrequency, NativeError> {
        let fields = self.call(
            Role::Keychain,
            request("owner_policy_read"),
            self.timeouts.quick,
        )?;
        crate::broker::approvals::OwnerFrequency::parse(str_field(&fields, "policy")?)
            .ok_or_else(|| NativeError::Protocol("unknown owner-check policy".into()))
    }
    // The macOS helper only: Linux keeps it in native::device_policy.
    #[cfg(all(feature = "vault", feature = "host", any(target_os = "macos", test)))]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn owner_policy_write(
        &self,
        policy: crate::broker::approvals::OwnerFrequency,
    ) -> Result<(), NativeError> {
        let mut req = request("owner_policy_write");
        req.insert("policy".into(), Value::String(policy.code().into()));
        let fields = self.call(Role::Keychain, req, self.timeouts.quick)?;
        if str_field(&fields, "policy")? != policy.code() {
            return Err(NativeError::Protocol("owner policy readback failed".into()));
        }
        Ok(())
    }
    #[cfg(all(feature = "vault", feature = "host"))]
    pub(crate) fn auto_lock_read(&self) -> Result<crate::host::auto_lock::LockPolicy, NativeError> {
        let fields = self.call(
            Role::Keychain,
            request("auto_lock_read"),
            self.timeouts.quick,
        )?;
        crate::host::auto_lock::LockPolicy::parse(str_field(&fields, "policy")?)
            .ok_or_else(|| NativeError::Protocol("unknown owner-check policy".into()))
    }
    // The macOS helper only: Linux keeps it in native::device_policy.
    #[cfg(all(feature = "vault", feature = "host", any(target_os = "macos", test)))]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn auto_lock_write(
        &self,
        policy: crate::host::auto_lock::LockPolicy,
    ) -> Result<(), NativeError> {
        let mut req = request("auto_lock_write");
        req.insert("policy".into(), Value::String(policy.code().into()));
        let fields = self.call(Role::Keychain, req, self.timeouts.quick)?;
        if str_field(&fields, "policy")? != policy.code() {
            return Err(NativeError::Protocol("owner policy readback failed".into()));
        }
        Ok(())
    }
    /// Send one request and return the fields of a successful response.
    fn call(
        &self,
        role: Role,
        req: Map<String, Value>,
        timeout: Duration,
    ) -> Result<Map<String, Value>, NativeError> {
        self.call_with(role, req, timeout, None)
    }

    fn call_with(
        &self,
        role: Role,
        mut req: Map<String, Value>,
        timeout: Duration,
        cancel: Option<&AuthCancel>,
    ) -> Result<Map<String, Value>, NativeError> {
        // Clipboard exchanges include post-response exit waiting in their deadline.
        // Other helper commands retain the existing independent exit grace.
        let bounded_exit = matches!(
            req.get("cmd").and_then(Value::as_str),
            Some("clipboard_write" | "clipboard_clear")
        );
        let line = serde_json::to_vec(&req);
        if let Some(Value::String(secret)) = req.remove("secret_b64") {
            wipe_string(secret);
        }
        let mut line =
            line.map_err(|err| NativeError::Protocol(format!("cannot encode: {err}")))?;
        line.push(b'\n');
        // The helper built by the Xcode Debug phase accepts only clipboard requests.
        // Owner checks and Keychain operations keep their usual trust policy.
        #[cfg(all(debug_assertions, target_os = "macos"))]
        let trust = if bounded_exit && option_env!("APASSY_MAC_DEBUG_CLIPBOARD") == Some("1") {
            &Trust::Unchecked
        } else {
            &self.trust
        };
        #[cfg(not(all(debug_assertions, target_os = "macos")))]
        let trust = &self.trust;
        let target = Target {
            program: self.program(role),
            role,
            trust,
        };
        let mut raw = exchange(target, line, timeout, cancel, bounded_exit)?;
        let parsed = serde_json::from_slice::<Value>(&raw);
        wipe(&mut raw);
        let Ok(Value::Object(mut fields)) = parsed else {
            return Err(NativeError::Protocol(
                "the response is not a JSON object".into(),
            ));
        };
        match fields.get("ok") {
            Some(Value::Bool(true)) => Ok(fields),
            Some(Value::Bool(false)) => {
                let code = match fields.remove("error") {
                    Some(Value::String(code)) => code,
                    _ => return Err(NativeError::Protocol("an error has no code".into())),
                };
                let code = HelperErrorCode::from_wire(&code).ok_or_else(|| {
                    NativeError::Protocol(format!("unknown error code {:?}", truncate(&code)))
                })?;
                let message = match fields.remove("message") {
                    Some(Value::String(message)) => truncate(&message),
                    _ => String::new(),
                };
                Err(NativeError::Helper { code, message })
            }
            _ => Err(NativeError::Protocol("the response has no ok flag".into())),
        }
    }
}

fn check_route_token(token: &str) -> Result<(), NativeError> {
    if token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(NativeError::InvalidArgument(
            "a notification route must be 64 lowercase hex digits",
        ))
    }
}

/// The base64 secret `field` of a `keychain_read` response, decoded; the text is wiped.
fn take_secret(
    response: &mut Map<String, Value>,
    field: &str,
) -> Result<KeychainSecret, NativeError> {
    let Some(Value::String(encoded)) = response.remove(field) else {
        return Err(NativeError::Protocol(format!(
            "keychain_read has no {field}"
        )));
    };
    let decoded = base64::decode(&encoded);
    wipe_string(encoded);
    match decoded {
        Some(bytes) => KeychainSecret::new(bytes)
            .map_err(|_| NativeError::Protocol("keychain_read returned a bad length".into())),
        None => Err(NativeError::Protocol(
            "keychain_read returned invalid base64".into(),
        )),
    }
}

/// The second item of [`NativeHelper::keychain_read_with_also`].
#[derive(Debug)]
pub enum AlsoItem {
    /// Read under the same Touch ID.
    Read(KeychainSecret),
    /// No such item.
    NotFound,
    /// The fingerprints changed after the item was stored: it cannot be read any more.
    BiometryChanged,
    /// The keychain wanted another authentication for it, or the read failed: read it
    /// on its own.
    NotRead,
}

/// Keychain account of the Touch ID unlock item for the vault file at `vault_path`
/// (goal item A3). Use the canonical path. The account is `vault-unlock-` and 16
/// hexadecimal digits of the 64-bit FNV-1a hash of the path bytes. The hash hides
/// the path in the keychain attributes. It does not change between Rust releases.
/// A vault file at another path has another account, so Touch ID unlock is off for
/// a moved or restored file until the owner turns it on again.
pub fn vault_unlock_account(vault_path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in vault_path.as_os_str().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{UNLOCK_ACCOUNT_PREFIX}{hash:016x}")
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn request(cmd: &str) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("cmd".into(), Value::String(cmd.to_owned()));
    map
}

fn truncate(text: &str) -> String {
    text.chars().take(MAX_MESSAGE_CHARS).collect()
}

const ACCOUNT_RULE: &str =
    "the account must have 1 to 64 characters from A-Z, a-z, 0-9, '.', '_', '-'";
const EVENT_ID_RULE: &str =
    "the event id must have 1 to 64 characters from A-Z, a-z, 0-9, '.', '_', '-'";

fn check_identifier(value: &str, rule: &'static str) -> Result<(), NativeError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_CHARS
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(NativeError::InvalidArgument(rule))
    }
}

/// The agent name of a notification, or the vault name of a sync notification.
fn check_preview_name(name: &str) -> Result<(), NativeError> {
    if name.trim().is_empty()
        || name.chars().count() > MAX_AGENT_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(NativeError::InvalidArgument(
            "the agent name must have 1 to 40 characters and no control characters",
        ));
    }
    Ok(())
}

fn check_reason(reason: &str) -> Result<(), NativeError> {
    if reason.trim().is_empty()
        || reason.chars().count() > MAX_REASON_CHARS
        || reason.chars().any(char::is_control)
    {
        return Err(NativeError::InvalidArgument(
            "the reason must have 1 to 200 characters and no control characters",
        ));
    }
    Ok(())
}

fn bool_field(fields: &Map<String, Value>, name: &str) -> Result<bool, NativeError> {
    fields
        .get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| NativeError::Protocol(format!("the response has no boolean {name}")))
}

fn str_field<'a>(fields: &'a Map<String, Value>, name: &str) -> Result<&'a str, NativeError> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| NativeError::Protocol(format!("the response has no string {name}")))
}

fn optional_str(fields: &Map<String, Value>, name: &str) -> Result<Option<String>, NativeError> {
    match fields.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(NativeError::Protocol(format!(
            "{name} is not a string or null"
        ))),
    }
}

fn parse_info(fields: &Map<String, Value>) -> Result<HelperInfo, NativeError> {
    let protocol = fields
        .get("protocol")
        .and_then(Value::as_u64)
        .ok_or_else(|| NativeError::Protocol("ping has no protocol number".into()))?;
    if protocol != PROTOCOL_VERSION {
        return Err(NativeError::Protocol(format!(
            "the helper speaks protocol {protocol}, the app speaks {PROTOCOL_VERSION}"
        )));
    }
    let biometry = match str_field(fields, "biometry")? {
        "available" => Biometry::Available,
        code => Biometry::Unavailable(HelperErrorCode::from_wire(code).ok_or_else(|| {
            NativeError::Protocol(format!("unknown biometry state {:?}", truncate(code)))
        })?),
    };
    Ok(HelperInfo {
        protocol,
        helper_version: str_field(fields, "helper_version")?.to_owned(),
        bundle_id: optional_str(fields, "bundle_id")?,
        keychain_access_group: optional_str(fields, "keychain_access_group")?,
        biometry,
    })
}

fn parse_setting(
    fields: &Map<String, Value>,
    name: &str,
) -> Result<NotificationSetting, NativeError> {
    Ok(match str_field(fields, name)? {
        "not_supported" => NotificationSetting::NotSupported,
        "disabled" => NotificationSetting::Disabled,
        "enabled" => NotificationSetting::Enabled,
        _ => NotificationSetting::Unknown,
    })
}

fn parse_status(fields: &Map<String, Value>) -> Result<NotificationStatus, NativeError> {
    let authorization = match str_field(fields, "authorization")? {
        "not_determined" => NotificationAuthorization::NotDetermined,
        "denied" => NotificationAuthorization::Denied,
        "authorized" => NotificationAuthorization::Authorized,
        "provisional" => NotificationAuthorization::Provisional,
        _ => NotificationAuthorization::Unknown,
    };
    let alert_style = match str_field(fields, "alert_style")? {
        "none" => AlertStyle::None,
        "banner" => AlertStyle::Banner,
        "alert" => AlertStyle::Alert,
        _ => AlertStyle::Unknown,
    };
    Ok(NotificationStatus {
        authorization,
        alert: parse_setting(fields, "alert")?,
        alert_style,
        notification_center: parse_setting(fields, "notification_center")?,
        lock_screen: parse_setting(fields, "lock_screen")?,
        sound: parse_setting(fields, "sound")?,
    })
}

/// The program of one exchange and how to check it.
#[derive(Clone, Copy)]
struct Target<'a> {
    program: &'a Path,
    role: Role,
    trust: &'a Trust,
}

/// The checks before the start (steps 1 and 2 of [`child_trust`]). `None`: the debug
/// or test hook turned the check off.
fn prepare(program: &Path, role: Role, trust: &Trust) -> Result<Option<Anchor>, NativeError> {
    let anchor = match trust {
        Trust::RunningApp => Anchor::of_running_app().map_err(NativeError::Untrusted)?,
        #[cfg(debug_assertions)]
        Trust::Unchecked => return Ok(None),
        #[cfg(all(test, target_os = "macos"))]
        Trust::Anchored(anchor) => anchor.clone(),
    };
    anchor
        .check_program(role, program)
        .map_err(NativeError::Untrusted)?;
    Ok(Some(anchor))
}

/// A started helper process.
pub(crate) enum HelperChild {
    /// Started suspended and checked ([`child_trust`]); runs after [`HelperChild::resume`].
    #[cfg(target_os = "macos")]
    Checked(apassy_spawn::Process),
    /// Debug and test builds only: started without the identity check. (Release builds
    /// on other systems keep the variant so that the type is not empty; nothing makes it.)
    #[cfg(any(debug_assertions, not(target_os = "macos")))]
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    Unchecked(Child),
}

impl HelperChild {
    /// Let a checked helper run. Does nothing for a running one.
    fn resume(&mut self) -> Result<(), NativeError> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) if process.is_suspended() => process
                .resume()
                .map_err(|err| NativeError::Io(format!("cannot resume the helper: {err}"))),
            #[cfg(target_os = "macos")]
            Self::Checked(_) => Ok(()),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(_) => Ok(()),
        }
    }

    #[cfg(all(feature = "vault", feature = "host"))]
    pub(crate) fn kill(&mut self) -> std::io::Result<()> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.kill(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => child.kill(),
        }
    }

    /// Kill the helper and reap it, waiting at most [`REAP_LIMIT`]. False when the
    /// helper was not reaped in that time (for example a child that another tracer holds
    /// stopped): it then stays an unreaped child, and its pid still names it.
    pub(crate) fn kill_and_reap(&mut self) -> bool {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.kill_and_reap(REAP_LIMIT).is_ok(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => {
                let _ = child.kill();
                let deadline = Instant::now() + REAP_LIMIT;
                loop {
                    match child.try_wait() {
                        Ok(Some(_)) => return true,
                        Ok(None) if Instant::now() < deadline => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        _ => return false,
                    }
                }
            }
        }
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.wait(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => child.wait(),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.try_wait(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => child.try_wait(),
        }
    }

    #[cfg(all(feature = "vault", feature = "host"))]
    pub(crate) fn stdin_mut(&mut self) -> Option<&mut ChildStdin> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.stdin.as_mut(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => child.stdin.as_mut(),
        }
    }

    fn take_stdin(&mut self) -> Option<ChildStdin> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.stdin.take(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => child.stdin.take(),
        }
    }

    pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Checked(process) => process.stdout.take(),
            #[cfg(any(debug_assertions, not(target_os = "macos")))]
            Self::Unchecked(child) => child.stdout.take(),
        }
    }
}

/// The environment of a checked helper: a fixed PATH and the few session variables
/// that system frameworks read. No loader variable, no development override.
#[cfg(target_os = "macos")]
fn helper_environment() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    const KEEP: [&str; 6] = [
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "LANG",
        "__CF_USER_TEXT_ENCODING",
    ];
    let mut env = vec![("PATH".into(), "/usr/bin:/bin:/usr/sbin:/sbin".into())];
    for (name, value) in std::env::vars_os() {
        let bytes = name.as_encoded_bytes();
        if KEEP.iter().any(|keep| keep.as_bytes() == bytes) || bytes.starts_with(b"LC_") {
            env.push((name, value));
        }
    }
    env
}

/// Start the program of `target`. A checked program starts suspended and passes the
/// check of its running code ([`child_trust`]) before this returns; it is still
/// suspended, and the caller resumes it when it holds it. On a failed check the child
/// is killed and reaped without a resume. An unchecked program (debug and test hook)
/// runs at once.
fn launch(target: Target<'_>) -> Result<HelperChild, NativeError> {
    let program = target.program;
    if !program.is_file() {
        return Err(NativeError::HelperMissing(program.to_path_buf()));
    }
    match prepare(program, target.role, target.trust)? {
        Some(anchor) => start_checked(program, target.role, &anchor),
        #[cfg(debug_assertions)]
        None => Command::new(program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map(HelperChild::Unchecked)
            .map_err(|err| NativeError::Io(format!("cannot start {}: {err}", program.display()))),
        #[cfg(not(debug_assertions))]
        None => Err(NativeError::Untrusted("the identity check is off".into())),
    }
}

#[cfg(target_os = "macos")]
fn start_checked(program: &Path, role: Role, anchor: &Anchor) -> Result<HelperChild, NativeError> {
    let process = apassy_spawn::Process::spawn(program, &helper_environment())
        .map_err(|err| NativeError::Io(format!("cannot start {}: {err}", program.display())))?;
    if let Err(reason) = anchor.check_suspended(role, &process) {
        // Bounded: a child that another tracer holds stopped must not block this thread.
        stop(HelperChild::Checked(process));
        return Err(NativeError::Untrusted(reason));
    }
    Ok(HelperChild::Checked(process))
}

#[cfg(not(target_os = "macos"))]
fn start_checked(
    _program: &Path,
    _role: Role,
    _anchor: &Anchor,
) -> Result<HelperChild, NativeError> {
    Err(NativeError::Untrusted(
        "the native helpers run only in Apassy.app on macOS".into(),
    ))
}

/// Start the program, check the running child, write `line`, and read one response
/// line. No byte of `line` reaches the child before the check of the running code
/// passed. The helper stops after the time limit, or at once when `cancel` is cancelled.
fn exchange(
    target: Target<'_>,
    mut line: Vec<u8>,
    timeout: Duration,
    cancel: Option<&AuthCancel>,
    bounded_exit: bool,
) -> Result<Vec<u8>, NativeError> {
    let started = Instant::now();
    if cancel.is_some_and(AuthCancel::is_cancelled) {
        wipe(&mut line);
        return Err(NativeError::Cancelled);
    }
    // A checked helper comes back suspended and checked: no byte and no instruction
    // before here.
    let mut child = match launch(target) {
        Ok(child) => child,
        Err(err) => {
            wipe(&mut line);
            return Err(err);
        }
    };
    // The handle stays locked from the cancel check until it holds the running helper.
    // So a cancel during the start or the check is seen here, and the helper never
    // runs; a later cancel finds the helper to stop.
    let mut state = cancel.map(AuthCancel::lock);
    if state.as_ref().is_some_and(|state| state.cancelled) {
        wipe(&mut line);
        stop(child);
        return Err(NativeError::Cancelled);
    }
    if let Err(err) = child.resume() {
        wipe(&mut line);
        stop(child);
        return Err(err);
    }
    let (Some(stdin), Some(stdout)) = (child.take_stdin(), child.take_stdout()) else {
        wipe(&mut line);
        stop(child);
        return Err(NativeError::Io("the helper pipes are missing".into()));
    };
    let (sender, receiver) = mpsc::channel();
    let reader = sender.clone();
    let mut helper = match (state.as_mut(), cancel) {
        (Some(state), Some(cancel)) => {
            state.child = Some(child);
            state.wake = Some(sender);
            RunningHelper::Shared(cancel)
        }
        _ => RunningHelper::Own(Some(child)),
    };
    drop(state);
    std::thread::spawn(move || {
        let mut stdin = stdin;
        let written = stdin.write_all(&line).and_then(|()| stdin.flush());
        wipe(&mut line);
        drop(stdin);
        let result = match written {
            Ok(()) => read_line(stdout),
            Err(err) => Err(NativeError::Io(format!("cannot write the request: {err}"))),
        };
        let _ = reader.send(Wake::Response(result));
    });
    let wait = if bounded_exit {
        timeout.saturating_sub(started.elapsed())
    } else {
        timeout
    };
    let result = match receiver.recv_timeout(wait) {
        Ok(Wake::Response(Ok(response))) => {
            let grace = if bounded_exit {
                timeout.saturating_sub(started.elapsed()).min(EXIT_GRACE)
            } else {
                EXIT_GRACE
            };
            helper.reap(grace);
            Ok(response)
        }
        Ok(Wake::Response(Err(err))) => {
            helper.stop();
            Err(err)
        }
        Ok(Wake::Cancel) => {
            helper.stop();
            Err(NativeError::Cancelled)
        }
        Err(_) => {
            helper.stop();
            Err(NativeError::Timeout(timeout))
        }
    };
    drop(helper);
    // A cancel during the exchange wins over its result, so a late answer counts for
    // nothing.
    if cancel.is_some_and(AuthCancel::is_cancelled) {
        if let Ok(mut response) = result {
            wipe(&mut response);
        }
        return Err(NativeError::Cancelled);
    }
    result
}

/// The helper process of one exchange. With a cancel handle, the handle holds the
/// process, so that [`AuthCancel::cancel`] can stop it from another thread.
enum RunningHelper<'a> {
    Own(Option<HelperChild>),
    Shared(&'a AuthCancel),
}

impl RunningHelper<'_> {
    /// Kill and reap the helper. Does nothing when a cancel stopped it already.
    fn stop(&mut self) {
        let child = match self {
            Self::Own(child) => child.take(),
            Self::Shared(cancel) => cancel.lock().child.take(),
        };
        if let Some(child) = child {
            stop(child);
        }
    }

    /// True when the helper exited and is reaped, or a cancel stopped it.
    fn exited(&mut self) -> bool {
        let gone = |child: &mut Option<HelperChild>| match child.as_mut().map(HelperChild::try_wait)
        {
            None => true,
            Some(Ok(None)) => false,
            Some(_) => {
                *child = None;
                true
            }
        };
        match self {
            Self::Own(child) => gone(child),
            Self::Shared(cancel) => gone(&mut cancel.lock().child),
        }
    }

    /// Wait for the helper to exit after its response. Stop it after a grace time.
    fn reap(&mut self, grace: Duration) {
        let start = Instant::now();
        while start.elapsed() < grace {
            if self.exited() {
                return;
            }
            std::thread::sleep(
                Duration::from_millis(10).min(grace.saturating_sub(start.elapsed())),
            );
        }
        self.stop();
    }
}

impl Drop for RunningHelper<'_> {
    fn drop(&mut self) {
        self.stop();
        if let Self::Shared(cancel) = self {
            cancel.lock().wake = None;
        }
    }
}

fn read_line(stdout: impl Read) -> Result<Vec<u8>, NativeError> {
    let mut reader = BufReader::new(stdout.take(MAX_RESPONSE_BYTES as u64 + 1));
    let mut buffer = Vec::new();
    reader
        .read_until(b'\n', &mut buffer)
        .map_err(|err| NativeError::Io(format!("cannot read the response: {err}")))?;
    if buffer.last() != Some(&b'\n') {
        let reason = if buffer.len() > MAX_RESPONSE_BYTES {
            "the response is too long"
        } else {
            "the helper exited without a complete response"
        };
        wipe(&mut buffer);
        return Err(NativeError::Protocol(reason.into()));
    }
    buffer.pop();
    Ok(buffer)
}

/// How long a stop waits for a killed helper to be reaped.
const REAP_LIMIT: Duration = Duration::from_secs(2);

/// Kill and reap the helper. The caller waits at most [`REAP_LIMIT`]: a helper that is
/// not reaped by then goes to a reaper thread, which waits for its end.
fn stop(mut child: HelperChild) {
    if child.kill_and_reap() {
        return;
    }
    tracing::warn!(
        event = "helper_not_reaped",
        "a killed native helper did not end in time; a reaper thread waits for it"
    );
    let reaper = std::thread::Builder::new()
        .name("apassy-helper-reaper".to_owned())
        .spawn(move || {
            let _ = child.wait();
        });
    // Without a thread the child drops here: the drop tries once more, also bounded.
    drop(reaper);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_title_has_a_bounded_plain_text_contract() {
        assert!(check_title("Unlock Apassy").is_ok());
        assert!(check_title(&"é".repeat(60)).is_ok());
        for invalid in [
            "".to_owned(),
            "x".repeat(61),
            "line\nbreak".to_owned(),
            "tab\there".to_owned(),
        ] {
            assert!(check_title(&invalid).is_err());
        }
    }

    #[cfg(all(unix, feature = "desktop", feature = "vault"))]
    #[test]
    fn clipboard_transport_uses_stdin_and_returns_only_exact_write_identity() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temporary fixture");
        let path = dir.path().join("fake-clipboard-helper");
        // A synthetic process only. It cannot import AppKit or touch a pasteboard.
        std::fs::write(
            &path,
            r#"#!/usr/bin/env python3
import base64, json, sys
assert len(sys.argv) == 1
req = json.loads(sys.stdin.readline())
if req['cmd'] == 'clipboard_write':
    assert base64.b64decode(req['secret_b64']) == b'synthetic-copy-canary'
    assert 'secret' not in req and 'text' not in req
    print(json.dumps({'ok': True, 'change_count': 41, 'owner': req['owner']}))
elif req['cmd'] == 'clipboard_clear':
    assert req['change_count'] == 41 and len(req['owner']) == 32
    assert 'secret_b64' not in req
    print(json.dumps({'ok': True}))
else:
    raise AssertionError('unexpected fixture command')
"#,
        )
        .expect("write fake helper");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("fixture permissions");
        let client = NativeHelper::with_paths(&path, &path);
        let (count, owner) = client
            .clipboard_write("synthetic-copy-canary")
            .expect("write transport");
        assert_eq!(count, 41);
        assert_eq!(owner.len(), 32);
        client
            .clipboard_clear_if_unchanged(count, &owner)
            .expect("clear transport");
    }

    #[cfg(all(unix, feature = "desktop", feature = "vault"))]
    #[test]
    fn clipboard_missing_acknowledgement_attempts_cleanup_by_preissued_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temporary fixture");
        let path = dir.path().join("fake-lost-ack-helper");
        std::fs::write(
            &path,
            r#"#!/usr/bin/env python3
import json, pathlib, sys
root = pathlib.Path(__file__).parent
req = json.loads(sys.stdin.readline())
if req['cmd'] == 'clipboard_write':
    assert 'secret_b64' in req
    (root / 'owner').write_text(req['owner'])
    print(json.dumps({'ok': True}))
elif req['cmd'] == 'clipboard_clear':
    assert req['owner'] == (root / 'owner').read_text()
    assert 'change_count' not in req and 'secret_b64' not in req
    (root / 'cleaned').write_text('yes')
    print(json.dumps({'ok': True}))
"#,
        )
        .expect("write fake helper");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("fixture permissions");
        let client = NativeHelper::with_paths(&path, &path);
        let err = client
            .clipboard_write("synthetic-copy-canary")
            .expect_err("missing write identity");
        assert!(matches!(err, NativeError::Protocol(_)));
        assert!(!format!("{err:?}").contains("synthetic-copy-canary"));
        assert!(dir.path().join("cleaned").exists());
    }

    #[cfg(all(unix, feature = "desktop", feature = "vault"))]
    #[test]
    fn clipboard_deadline_includes_exit_wait_and_failed_ack_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("temporary fixture");
        let path = dir.path().join("fake-slow-exit-helper");
        // Reply immediately, then remain alive. Each exchange must stop the process
        // within its short injected budget instead of waiting the 2s exit grace.
        std::fs::write(
            &path,
            r#"#!/usr/bin/env python3
import json, sys, time
req = json.loads(sys.stdin.readline())
print(json.dumps({'ok': True}), flush=True)
time.sleep(0.8)
"#,
        )
        .expect("write fake helper");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("fixture permissions");
        let client = NativeHelper::with_paths(&path, &path).with_timeouts(Timeouts {
            quick: Duration::from_millis(100),
            ..Timeouts::default()
        });
        let started = Instant::now();
        assert!(client.clipboard_write("synthetic-copy-canary").is_err());
        assert!(
            started.elapsed() < Duration::from_millis(700),
            "clipboard exit and cleanup exceeded their injected budgets"
        );
    }

    #[cfg(all(feature = "desktop", feature = "vault"))]
    #[test]
    fn clipboard_invalid_identity_and_oversized_value_start_no_helper() {
        let client = NativeHelper::with_paths(
            "/nonexistent/synthetic/helper",
            "/nonexistent/synthetic/helper",
        );
        assert!(matches!(
            client.clipboard_clear_if_unchanged(1, "bad owner"),
            Err(NativeError::InvalidArgument(_))
        ));
        let value = "x".repeat(65_537);
        let err = client.clipboard_write(&value).expect_err("oversized");
        assert!(matches!(err, NativeError::Protocol(_)));
        assert!(!format!("{err:?}").contains(&value));
    }

    #[test]
    fn error_codes_round_trip() {
        for code in HelperErrorCode::ALL {
            assert_eq!(HelperErrorCode::from_wire(code.as_str()), Some(code));
        }
        assert_eq!(HelperErrorCode::from_wire("CANCELLED"), None);
        assert_eq!(HelperErrorCode::from_wire(""), None);
    }

    #[test]
    fn secret_debug_is_redacted_and_limits_hold() {
        let secret = KeychainSecret::new(b"synthetic-secret-123".to_vec()).expect("valid");
        let debug = format!("{secret:?}");
        assert_eq!(debug, "KeychainSecret([redacted])");
        assert!(!debug.contains("synthetic"));
        assert!(KeychainSecret::new(Vec::new()).is_err());
        assert!(KeychainSecret::new(vec![7; MAX_SECRET_BYTES]).is_ok());
        assert!(KeychainSecret::new(vec![7; MAX_SECRET_BYTES + 1]).is_err());
    }

    #[test]
    fn identifiers_and_reasons_are_checked() {
        assert!(check_identifier("vault-unlock.v1_A", ACCOUNT_RULE).is_ok());
        for bad in ["", "has space", "slash/x", "ünicode", &"a".repeat(65)] {
            assert!(check_identifier(bad, ACCOUNT_RULE).is_err(), "{bad:?}");
        }
        assert!(check_reason("Unlock the Apassy vault").is_ok());
        for bad in ["", "   ", "line\nbreak", &"r".repeat(201)] {
            assert!(check_reason(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unlock_account_is_stable_and_valid() {
        // FNV-1a test vectors: the empty input and "a".
        assert_eq!(
            vault_unlock_account(Path::new("")),
            "vault-unlock-cbf29ce484222325"
        );
        assert_eq!(
            vault_unlock_account(Path::new("a")),
            "vault-unlock-af63dc4c8601ec8c"
        );
        let one = vault_unlock_account(Path::new("/Users/owner/vault.db"));
        let other = vault_unlock_account(Path::new("/Users/owner/vault2.db"));
        assert_ne!(one, other);
        assert!(check_identifier(&one, ACCOUNT_RULE).is_ok());
        assert!(!one.contains("owner"));
    }

    #[test]
    fn bundle_paths_follow_the_app_layout() {
        let helper = NativeHelper::for_executable(Path::new("/A/Apassy.app/Contents/MacOS/apassy"));
        assert_eq!(
            helper.helper_path(),
            Path::new("/A/Apassy.app/Contents/MacOS/apassy-helper")
        );
        assert_eq!(
            helper.keychain_helper_path(),
            Path::new(
                "/A/Apassy.app/Contents/Helpers/ApassyKeychain.app/Contents/MacOS/ApassyKeychain"
            )
        );
        assert_eq!(
            helper.notifier_path(),
            Path::new(
                "/A/Apassy.app/Contents/Helpers/ApassyNotify.app/Contents/MacOS/ApassyNotify"
            )
        );
        let fake = NativeHelper::with_paths("/tmp/h", "/tmp/k");
        assert_eq!(fake.notifier_path(), Path::new("/tmp/h"));
        assert_eq!(
            fake.with_notifier("/tmp/n").notifier_path(),
            Path::new("/tmp/n")
        );
    }

    #[test]
    fn env_override_applies_only_when_allowed() {
        let exe = Path::new("/A/Apassy.app/Contents/MacOS/apassy");
        let fake = PathBuf::from("/tmp/fake-helper");
        let fake_kc = PathBuf::from("/tmp/fake-keychain");
        let fake_nt = PathBuf::from("/tmp/fake-notifier");

        let release = NativeHelper::resolve(
            false,
            Some(fake.clone()),
            Some(fake_kc.clone()),
            Some(fake_nt.clone()),
            exe,
        );
        assert_eq!(release, NativeHelper::for_executable(exe));

        let debug = NativeHelper::resolve(
            true,
            Some(fake.clone()),
            Some(fake_kc.clone()),
            Some(fake_nt.clone()),
            exe,
        );
        assert_eq!(debug.helper_path(), fake);
        assert_eq!(debug.keychain_helper_path(), fake_kc);
        assert_eq!(debug.notifier_path(), fake_nt);

        let one = NativeHelper::resolve(true, Some(fake.clone()), None, None, exe);
        assert_eq!(one.keychain_helper_path(), fake);
        assert_eq!(one.notifier_path(), fake);

        let none = NativeHelper::resolve(true, None, Some(fake_kc), Some(fake_nt), exe);
        assert_eq!(none, NativeHelper::for_executable(exe));
    }

    #[test]
    fn delivery_needs_permission_and_a_visible_setting() {
        let mut status = NotificationStatus {
            authorization: NotificationAuthorization::Authorized,
            alert: NotificationSetting::Enabled,
            alert_style: AlertStyle::Banner,
            notification_center: NotificationSetting::Enabled,
            lock_screen: NotificationSetting::Enabled,
            sound: NotificationSetting::Enabled,
        };
        assert!(status.can_deliver());
        status.alert = NotificationSetting::Disabled;
        assert!(status.can_deliver());
        status.notification_center = NotificationSetting::Disabled;
        assert!(!status.can_deliver());
        status.alert = NotificationSetting::Enabled;
        status.authorization = NotificationAuthorization::Denied;
        assert!(!status.can_deliver());
        status.authorization = NotificationAuthorization::NotDetermined;
        assert!(!status.can_deliver());
    }
}

/// The identity check of a started helper inside the exchange.
#[cfg(all(test, unix))]
mod child_trust_tests {
    #[cfg(target_os = "macos")]
    use super::child_trust::Signer;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn roles_match_the_bundle_constants() {
        assert_eq!(
            Role::Helper.program(),
            format!("Contents/MacOS/{HELPER_FILE}")
        );
        assert_eq!(
            Role::Keychain.program(),
            format!("Contents/{KEYCHAIN_HELPER_FROM_CONTENTS}")
        );
        assert_eq!(
            Role::Notifier.program(),
            format!("Contents/{NOTIFIER_FROM_CONTENTS}")
        );
        assert_eq!(Role::Notifier.identifier(), NOTIFIER_BUNDLE_ID);
        let bundled =
            NativeHelper::for_executable(Path::new("/A/Apassy.app/Contents/MacOS/apassy"));
        for role in [Role::Helper, Role::Keychain, Role::Notifier] {
            assert_eq!(
                bundled.program(role),
                Path::new("/A/Apassy.app").join(role.program())
            );
        }
    }

    #[test]
    fn the_running_app_trust_starts_no_program_outside_a_signed_app() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("Apassy.app/Contents/MacOS/apassy");
        let helper = exe.with_file_name(HELPER_FILE);
        std::fs::create_dir_all(helper.parent().unwrap()).unwrap();
        let marker = dir.path().join("started");
        std::fs::write(
            &helper,
            format!("#!/bin/sh\ntouch '{}'\ncat\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        // The test program is not Apassy.app signed by a team, so the check fails
        // before the start.
        let client = NativeHelper::for_executable(&exe);
        let err = client.authenticate("Synthetic reason").unwrap_err();
        assert!(matches!(err, NativeError::Untrusted(_)), "{err:?}");
        std::thread::sleep(Duration::from_millis(200));
        assert!(!marker.exists(), "the unchecked program started");
    }

    /// A fixture bundle with the echo program of `child_trust` as the program of
    /// `role`, signed ad hoc as `identifier`.
    #[cfg(target_os = "macos")]
    fn echo_bundle(dir: &Path, role: Role, identifier: &str) -> (PathBuf, PathBuf) {
        let app = dir.join("Apassy.app");
        let program = app.join(role.program());
        super::child_trust::fixtures::echo_program(&program, identifier);
        super::child_trust::fixtures::seal(&app);
        (app, program)
    }

    /// The identifier part of a helper requirement alone: the ad hoc fixture has no
    /// Apple anchor and no team.
    #[cfg(target_os = "macos")]
    fn identifier_only(role: Role) -> Signer {
        Signer::Requirement(format!("identifier \"{}\"", role.identifier()))
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_child_of_another_signer_gets_no_secret_byte() {
        use super::child_trust::fixtures::received;
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = echo_bundle(dir.path(), Role::Keychain, Role::Keychain.identifier());
        let client = NativeHelper::with_paths(&program, &program).with_anchor(Anchor::for_tests(
            &app,
            Signer::Team("ABCDE12345".to_owned()),
        ));
        let secret = KeychainSecret::new(b"synthetic-unlock-canary-7731".to_vec()).unwrap();
        let err = client
            .keychain_store("vault-unlock-0123456789abcdef", &secret)
            .unwrap_err();
        let NativeError::Untrusted(reason) = &err else {
            panic!("expected an identity failure, got {err:?}");
        };
        assert!(reason.contains(Role::Keychain.identifier()), "{reason}");
        // The program got no byte: the request is written only after the check.
        assert!(received(&program).is_empty());
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("synthetic-unlock-canary"));
        assert!(!shown.contains(&super::base64::encode(b"synthetic-unlock-canary-7731")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_checked_child_gets_the_request_only_after_the_check() {
        use super::child_trust::fixtures::received;
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = echo_bundle(dir.path(), Role::Helper, Role::Helper.identifier());
        let client = NativeHelper::with_paths(&program, &program)
            .with_anchor(Anchor::for_tests(&app, identifier_only(Role::Helper)));
        // The fixture passes the identifier requirement, gets the line, and echoes it.
        assert_eq!(
            client.ping(),
            Err(NativeError::Protocol("the response has no ok flag".into()))
        );
        assert_eq!(received(&program), b"{\"cmd\":\"ping\"}\n");
        // The same file at the path of another role is not that role's program.
        let err = client.ping_keychain().unwrap_err();
        assert!(matches!(err, NativeError::Untrusted(_)), "{err:?}");
        assert_eq!(received(&program), b"{\"cmd\":\"ping\"}\n");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_success_line_from_an_ad_hoc_helper_is_never_read() {
        use super::child_trust::fixtures::received;
        let dir = tempfile::tempdir().unwrap();
        // The right identifier with an ad hoc signature: no Apple anchor, no team. With
        // the request written, the echo would come back as a protocol error.
        let (app, program) = echo_bundle(dir.path(), Role::Helper, Role::Helper.identifier());
        let client = NativeHelper::with_paths(&program, &program).with_anchor(Anchor::for_tests(
            &app,
            Signer::Team("ABCDE12345".to_owned()),
        ));
        let err = client.authenticate("Synthetic reason").unwrap_err();
        assert!(matches!(err, NativeError::Untrusted(_)), "{err:?}");
        assert!(received(&program).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_lifecycle_start_returns_only_a_checked_child() {
        use super::child_trust::fixtures::received;
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = echo_bundle(dir.path(), Role::Helper, Role::Helper.identifier());
        let refused = NativeHelper::with_paths(&program, &program).with_anchor(Anchor::for_tests(
            &app,
            Signer::Team("ABCDE12345".to_owned()),
        ));
        assert!(matches!(
            refused.start_checked_helper(),
            Err(NativeError::Untrusted(_))
        ));
        let checked = NativeHelper::with_paths(&program, &program)
            .with_anchor(Anchor::for_tests(&app, identifier_only(Role::Helper)));
        let child = checked.start_checked_helper().expect("a checked child");
        stop(child);
        assert!(received(&program).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_cancel_during_the_identity_check_refuses_the_call() {
        use super::child_trust::fixtures::received;
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = echo_bundle(dir.path(), Role::Helper, Role::Helper.identifier());
        let client = NativeHelper::with_paths(&program, &program).with_anchor(
            Anchor::for_tests(&app, identifier_only(Role::Helper))
                .with_pause(Duration::from_millis(400)),
        );
        let cancel = AuthCancel::new();
        let stopper = cancel.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            stopper.cancel();
        });
        // The cancel reaps the child during the check, so its pid could name another
        // process afterwards: the call must not write.
        let result = client.authenticate_cancellable("Synthetic reason", &cancel);
        canceller.join().unwrap();
        assert_eq!(result, Err(NativeError::Cancelled));
        assert!(received(&program).is_empty());
    }
}

#[cfg(all(test, feature = "vault", feature = "host", unix))]
mod owner_policy_tests {
    use super::*;
    #[test]
    fn browser_trust_protected_store_readback_and_corruption() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("synthetic-trust-helper");
        std::fs::write(&file, "#!/usr/bin/python3\nimport sys,json\nr=json.loads(sys.stdin.readline())\nassert r['cmd'] in ('browser_trust_read','browser_trust_write')\nassert set(r)==({'cmd'} if r['cmd']=='browser_trust_read' else {'cmd','profiles'})\nprint(json.dumps({'ok':True,'profiles':r.get('profiles','[]')}))\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        let helper = NativeHelper::with_paths(&file, &file);
        assert!(helper.browser_trust_read().unwrap().is_empty());
        let id = crate::browser::trust::InstanceIdentity {
            bundle_id: "net.imput.helium".into(),
            team_id: "S4Q33XPHB4".into(),
            user_data_root: "/tmp/synthetic".into(),
            debugging: "9223".into(),
            unsafe_switches: vec!["remote-debugging-port".into()],
        };
        helper
            .browser_trust_write(std::slice::from_ref(&id))
            .unwrap();
        std::fs::write(
            &file,
            "#!/bin/sh\necho '{\"ok\":true,\"profiles\":\"[]\"}'\n",
        )
        .unwrap();
        assert!(
            helper.browser_trust_write(&[id]).is_err(),
            "readback cannot silently lose trust entries"
        );
        std::fs::write(
            &file,
            "#!/bin/sh\necho '{\"ok\":true,\"profiles\":\"[{}]\"}'\n",
        )
        .unwrap();
        assert!(helper.browser_trust_read().is_err());
    }
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn owner_policy_unknown_corrupt_or_failed_readback_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy-helper");
        for response in [
            r#"{"ok":true,"policy":"never"}"#,
            r#"{"ok":true}"#,
            r#"{"ok":false,"error":"keychain_unavailable","message":"Synthetic"}"#,
        ] {
            std::fs::write(
                &file,
                format!("#!/bin/sh\nread request\nprintf '%s\\n' '{}'\n", response),
            )
            .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
            let helper = NativeHelper::with_paths(&file, &file);
            assert!(helper.owner_policy_read().is_err());
            assert!(
                helper
                    .owner_policy_write(crate::broker::approvals::OwnerFrequency::OneHour)
                    .is_err()
            );
        }
    }
    #[test]
    fn owner_policy_read_and_exact_write_readback_use_narrow_commands() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy-helper");
        std::fs::write(&file,"#!/usr/bin/python3\nimport sys,json\nr=json.loads(sys.stdin.readline())\nassert r['cmd'] in ('owner_policy_read','owner_policy_write')\nassert set(r)==({'cmd'} if r['cmd']=='owner_policy_read' else {'cmd','policy'})\nprint(json.dumps({'ok':True,'policy':r.get('policy','5m')}))\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        let helper = NativeHelper::with_paths(&file, &file);
        assert_eq!(
            helper.owner_policy_read().unwrap(),
            crate::broker::approvals::OwnerFrequency::FiveMinutes
        );
        helper
            .owner_policy_write(crate::broker::approvals::OwnerFrequency::OneHour)
            .unwrap();
    }
}

#[cfg(all(test, feature = "vault", feature = "host", unix))]
mod auto_lock_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn auto_lock_unknown_corrupt_or_failed_readback_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy-helper");
        for response in [
            r#"{"ok":true,"policy":"unknown"}"#,
            r#"{"ok":true}"#,
            r#"{"ok":false,"error":"keychain_unavailable","message":"Synthetic"}"#,
        ] {
            std::fs::write(
                &file,
                format!("#!/bin/sh\nread request\nprintf '%s\\n' '{}'\n", response),
            )
            .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
            let helper = NativeHelper::with_paths(&file, &file);
            assert!(helper.auto_lock_read().is_err());
            assert!(
                helper
                    .auto_lock_write(crate::host::auto_lock::LockPolicy::OneHour)
                    .is_err()
            );
        }
    }
    #[test]
    fn auto_lock_read_and_exact_write_readback_use_narrow_commands() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy-helper");
        std::fs::write(&file,"#!/usr/bin/python3\nimport sys,json\nr=json.loads(sys.stdin.readline())\nassert r['cmd'] in ('auto_lock_read','auto_lock_write')\nassert set(r)==({'cmd'} if r['cmd']=='auto_lock_read' else {'cmd','policy'})\nprint(json.dumps({'ok':True,'policy':r.get('policy','15m')}))\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        let helper = NativeHelper::with_paths(&file, &file);
        assert_eq!(
            helper.auto_lock_read().unwrap(),
            crate::host::auto_lock::LockPolicy::FifteenMinutes
        );
        helper
            .auto_lock_write(crate::host::auto_lock::LockPolicy::OneHour)
            .unwrap();
    }
}

fn check_title(title: &str) -> Result<(), NativeError> {
    if title.is_empty() || title.chars().count() > 60 || title.chars().any(char::is_control) {
        return Err(NativeError::Protocol(
            "title must have 1 to 60 characters and no control characters".into(),
        ));
    }
    Ok(())
}
