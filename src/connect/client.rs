//! The calls of the Connect account contract (connect-account-v1 sections 6 to 10, and
//! `GET /v1/plans` of connect-billing-v1 section 2), over the relay HTTP client of the
//! app: the origin rules of relay-sync-v1 section 3, the JSON envelope, the retries of
//! `503 busy`, and the wait of a `429`.
//!
//! HTTPS requires an independently provisioned, exact-origin service leaf pin and
//! strict hybrid TLS with an ML-DSA-65 identity before any HTTP bytes.
//! Each call is one request with a 30-second deadline. The edge calls carry no
//! `Authorization`; the others carry the account token, which only this client sends
//! and only to its own origin (plan 0035 I-2). Results ignore unknown fields; the request
//! bodies are exactly those of the contract. The answers are checked by the callers in
//! [`super::account`].

use std::collections::BTreeMap;
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::broker::http::TlsClient;
use crate::net::pin::{Pin, parse as parse_pin};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::ConnectError;
use super::trust::ListEntry;
use crate::sync::relay::{
    ApiError, call, call_in_scope, call_marked, call_without_busy_retries, json_request,
};
use crate::sync::relay_http::Request;
use crate::sync::{RelayUrl, SyncError};

/// The deadline of one call.
const CALL_DEADLINE: Duration = Duration::from_secs(30);

/// The Connect origin that the host of this process set ([`set_configured_origin`]).
static PROCESS_ORIGIN: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// The Connect origin of this build: the one that the host of this process set
/// ([`set_configured_origin`], the iPhone core from its config), else
/// `APASSY_CONNECT_URL` when it is set (a sandbox Connect), else
/// [`super::DEFAULT_CONNECT_URL`]. An account keeps the origin it was made at in its
/// account file, so this only chooses where a new account or join goes, and which
/// Connect host a pairing code may name (node-pairing-v1 section 7a).
pub fn configured_origin() -> String {
    if let Some(origin) = PROCESS_ORIGIN
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    {
        return origin;
    }
    std::env::var("APASSY_CONNECT_URL")
        .ok()
        .filter(|text| !text.trim().is_empty())
        .unwrap_or_else(|| super::DEFAULT_CONNECT_URL.to_owned())
}

/// Set the Connect origin of this process (without a trailing slash): the iPhone core
/// does it at its start with the origin of its config, as it sets the device name, so
/// the pairing codes that it reads name the same Connect host. The last call wins.
pub fn set_configured_origin(origin: &str) {
    *PROCESS_ORIGIN
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some(origin.trim_end_matches('/').to_owned());
}

/// An origin-bound service identity delivered by the trusted installer, or verified
/// out of band by the self-host owner. This is the full SHA-256 leaf DER hash in
/// canonical base64url, never a short visual fingerprint or a value learned online.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectServiceIdentity {
    pub origin: String,
    pub leaf_sha256: String,
}

impl ConnectServiceIdentity {
    fn checked(&self) -> Result<(String, Pin), ConnectError> {
        let url = RelayUrl::parse(&self.origin).map_err(|_| ConnectError::Invalid)?;
        if url.is_loopback() || url.as_str() != self.origin {
            return Err(ConnectError::Invalid);
        }
        let pin = parse_pin(&self.leaf_sha256).ok_or(ConnectError::Invalid)?;
        Ok((self.origin.clone(), pin))
    }
}

fn service_identities() -> &'static RwLock<BTreeMap<String, Pin>> {
    static IDENTITIES: OnceLock<RwLock<BTreeMap<String, Pin>>> = OnceLock::new();
    IDENTITIES.get_or_init(|| RwLock::new(BTreeMap::new()))
}

/// Install or rotate a service identity from trusted local configuration. Native hosts
/// call this before connecting, including after app relaunch. Callers must never fill
/// this from a network response, a pairing URL, or a first connection's certificate.
/// Replacing an origin's pin revokes the old pin for subsequent HTTP requests and
/// WebSocket reconnects. Existing connections must be stopped by the host at rotation.
pub fn install_service_identity(identity: &ConnectServiceIdentity) -> Result<(), ConnectError> {
    install_service_identities(std::slice::from_ref(identity))
}

/// Maximum size of a trusted installer list (public origins and pins only).
const MAX_SERVICE_IDENTITIES: usize = 32;
const MAX_SERVICE_IDENTITIES_BYTES: usize = 16 * 1024;

fn checked_service_identities(
    identities: &[ConnectServiceIdentity],
) -> Result<BTreeMap<String, Pin>, ConnectError> {
    if identities.len() > MAX_SERVICE_IDENTITIES
        || identities
            .iter()
            .map(|identity| {
                identity
                    .origin
                    .len()
                    .saturating_add(identity.leaf_sha256.len())
            })
            .try_fold(0usize, |total, length| total.checked_add(length))
            .is_none_or(|length| length > MAX_SERVICE_IDENTITIES_BYTES)
    {
        return Err(identity_error("connect_service_identity_invalid"));
    }
    let mut checked = BTreeMap::new();
    for identity in identities {
        let (origin, pin) = identity
            .checked()
            .map_err(|_| identity_error("connect_service_identity_invalid"))?;
        if checked.insert(origin, pin).is_some() {
            return Err(identity_error("connect_service_identity_duplicate"));
        }
    }
    Ok(checked)
}

/// Atomically install a bounded list from a trusted native host. Validate every
/// entry before replacing any pin. Existing identities outside the list remain.
/// The same trust rules as [`install_service_identity`] apply to every entry.
pub fn install_service_identities(
    identities: &[ConnectServiceIdentity],
) -> Result<(), ConnectError> {
    let checked = checked_service_identities(identities)?;
    service_identities()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend(checked);
    Ok(())
}

fn identity_error(code: &str) -> ConnectError {
    ConnectError::Refused {
        status: 0,
        code: code.to_owned(),
    }
}

// Both inputs are compile-time installer data, shared by desktop, relay CLI and
// the Rust core linked into the signed phone/watch apps. Process environment with
// the plural name is deliberately never read.
fn build_service_identities(
    list: Option<&str>,
    single: Option<&str>,
) -> Result<BTreeMap<String, Pin>, ConnectError> {
    let total = list
        .map_or(0, str::len)
        .saturating_add(single.map_or(0, str::len));
    if total > MAX_SERVICE_IDENTITIES_BYTES {
        return Err(identity_error("connect_service_identity_invalid"));
    }
    let mut entries: Vec<ConnectServiceIdentity> = match list {
        Some(json) => serde_json::from_str(json)
            .map_err(|_| identity_error("connect_service_identity_invalid"))?,
        None => Vec::new(),
    };
    if let Some(json) = single {
        entries.push(
            serde_json::from_str(json)
                .map_err(|_| identity_error("connect_service_identity_invalid"))?,
        );
    }
    checked_service_identities(&entries)
}

/// Validate the complete embedded installer input before a native core starts.
/// It installs no runtime override and never learns identities from the network.
pub fn validate_installer_service_identities() -> Result<(), ConnectError> {
    build_service_identities(
        option_env!("APASSY_FIRST_PARTY_SERVICE_IDENTITIES"),
        option_env!("APASSY_CONNECT_SERVICE_IDENTITY"),
    )
    .map(|_| ())
}

fn hosted_service_origin(origin: &str) -> bool {
    let authority = origin.strip_prefix("https://").unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    host == "apassy-relay.wyderka.cc"
        || host == "apassy.wyderka.cc"
        || host.ends_with(".apassy.wyderka.cc")
}

fn runtime_service_pin(origin: &str, json: &str) -> Result<Pin, ConnectError> {
    if hosted_service_origin(origin) {
        return Err(identity_error("connect_service_identity_missing"));
    }
    if json.len() > MAX_SERVICE_IDENTITIES_BYTES {
        return Err(identity_error("connect_service_identity_invalid"));
    }
    let identity: ConnectServiceIdentity = serde_json::from_str(json)
        .map_err(|_| identity_error("connect_service_identity_invalid"))?;
    let (bound, pin) = identity
        .checked()
        .map_err(|_| identity_error("connect_service_identity_invalid"))?;
    if bound != origin {
        return Err(identity_error("connect_service_identity_origin_mismatch"));
    }
    Ok(pin)
}

fn service_pin(origin: &str) -> Result<Pin, ConnectError> {
    // Validate the full installer list even when the requested origin is an earlier
    // valid entry. Malformed/duplicate trailing entries can never partly provision it.
    let built = build_service_identities(
        option_env!("APASSY_FIRST_PARTY_SERVICE_IDENTITIES"),
        option_env!("APASSY_CONNECT_SERVICE_IDENTITY"),
    )?;
    if let Some(pin) = service_identities()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(origin)
        .copied()
    {
        return Ok(pin);
    }
    if let Some(pin) = built.get(origin) {
        return Ok(*pin);
    }
    // Runtime overrides are owner configuration for self-hosts only. Hosted Connect,
    // Questions and push never accept pins from a process-environment override.
    if !hosted_service_origin(origin)
        && let Ok(json) = std::env::var("APASSY_CONNECT_SERVICE_IDENTITY")
    {
        return runtime_service_pin(origin, &json);
    }
    Err(identity_error("connect_service_identity_missing"))
}

/// Strict TLS for the exact Connect origin, shared by HTTP and outer WebSockets.
/// `None` is only the documented explicit `http://` loopback fixture. There is no
/// platform-root fallback when a deployed service identity is absent or mismatched.
pub fn service_tls(origin: &str) -> Result<Option<TlsClient>, ConnectError> {
    let url = RelayUrl::parse(origin).map_err(|_| ConnectError::Invalid)?;
    if url.is_loopback() {
        return Ok(None);
    }
    TlsClient::pinned(&service_pin(url.as_str())?)
        .map(Some)
        .map_err(|_| identity_error("connect_service_tls_unavailable"))
}

/// The error of a failed call.
pub(super) fn connect_error(error: ApiError) -> ConnectError {
    match error {
        ApiError::Unreachable => ConnectError::Offline,
        ApiError::Broken => ConnectError::Broken,
        ApiError::Sync(SyncError::RelayUnreachable) => ConnectError::Offline,
        ApiError::Sync(_) => ConnectError::Local,
        ApiError::Relay {
            status,
            code,
            retry_after,
        } => match (status, code.as_str()) {
            (401, _) => ConnectError::Unauthenticated,
            // `403 device_removed` is a removal only as the answer of the token call to a
            // signature of this device ([`ConnectClient::token`]): from any other route it is
            // a refusal like any other.
            (403, "join_pending") => ConnectError::JoinPending,
            (403, "join_refused") => ConnectError::JoinRefused,
            (403, "plan_required") => ConnectError::PlanRequired,
            (403, "account_required") => ConnectError::AccountRequired,
            (403, "account_limit") => ConnectError::AccountLimit,
            (403, "not_in_group") => ConnectError::NotInGroup,
            (403, "forbidden") => ConnectError::Forbidden,
            (404 | 405, _) => ConnectError::NotFound,
            (409, "conflict") => ConnectError::Conflict,
            (409, "account_id_taken") => ConnectError::AccountIdTaken,
            (409, "seat_limit") => ConnectError::SeatLimit,
            // The daily budget of new links (connect-share-v1 section 7): its `Retry-After`
            // is the end of the UTC day, not a short wait, so it is a refusal of its own.
            (429, "link_create_limit") => ConnectError::Refused { status, code },
            (429, _) => ConnectError::RateLimited(retry_after.unwrap_or(60).max(1)),
            _ => ConnectError::Refused { status, code },
        },
    }
}

// ---- Bodies of the requests (section 6 to 10). ----

/// The body of `POST /v1/tunnel/nodes` (connect-tunnel-v1 section 3.1).
#[derive(Serialize)]
struct RegisterNode<'a> {
    name: &'a str,
    pin: &'a str,
}

/// A node as Connect answers it (`NodeView`, connect-tunnel-v1 section 3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelNodeView {
    pub node_id: String,
    pub account_id: String,
    pub device_id: String,
    pub name: String,
    pub pin: String,
    pub public_name: String,
    pub online: bool,
    pub created_at: u64,
}

#[derive(Serialize)]
pub(super) struct CreateAccount<'a> {
    /// The id of the new account, made by this device: the root entry names it.
    pub account_id: &'a str,
    pub name: &'a str,
    pub device_name: &'a str,
    pub platform: &'a str,
    pub public_key: &'a str,
    /// b64u of the Ed25519 public key of the recovery code.
    pub recovery_key: &'a str,
    pub signature: &'a str,
    /// The root entry of the device list (version 1), signed by the new device key over
    /// its name.
    pub statement: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_pq_public_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_pq_signature: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct ChallengeRequest<'a> {
    pub account_id: &'a str,
    pub public_key: &'a str,
}

#[derive(Serialize)]
pub(super) struct TokenRequest<'a> {
    pub account_id: &'a str,
    pub public_key: &'a str,
    pub nonce: &'a str,
    pub signature: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<&'a str>,
}

#[derive(Serialize)]
struct LinkRequest<'a> {
    link_hash: &'a str,
}

/// `POST …/pending/{join_id}/confirm`: the key that this device adds, and its statement.
#[derive(Serialize)]
struct ConfirmRequest<'a> {
    public_key: &'a str,
    /// The version of the `add` entry of the device list.
    version: u64,
    statement: &'a str,
}

/// The body of `DELETE /v1/account/devices/{device_id}`: the `remove` entry of the device
/// list.
#[derive(Serialize)]
struct RevokeRequest<'a> {
    version: u64,
    statement: &'a str,
}

#[derive(Serialize)]
pub(super) struct JoinBody<'a> {
    pub login_pq_public_key: &'a str,
    pub login_pq_signature: &'a str,
    pub account_id: &'a str,
    pub link_hash: &'a str,
    pub device_name: &'a str,
    pub platform: &'a str,
    pub public_key: &'a str,
    pub signature: &'a str,
}

#[derive(Serialize)]
pub(super) struct JoinCancel<'a> {
    pub account_id: &'a str,
    pub link_hash: &'a str,
    pub public_key: &'a str,
    pub signature: &'a str,
}

#[derive(Serialize)]
pub(super) struct VaultCreate<'a> {
    pub vault_id: &'a str,
    pub name: &'a str,
    /// The id of the new store, made by this device.
    pub team_id: &'a str,
    /// The `store` entry for it at the version after the head (section 8).
    pub version: u64,
    pub statement: &'a str,
}

/// The device to add to a store and the key that this device verified for it.
#[derive(Serialize)]
struct StoreDeviceRequest<'a> {
    device_id: &'a str,
    public_key: &'a str,
}

#[derive(Serialize)]
pub(super) struct RecoverBody<'a> {
    pub account_id: &'a str,
    pub device_name: &'a str,
    pub platform: &'a str,
    pub public_key: &'a str,
    /// b64u of the Ed25519 public key of the new recovery code.
    pub recovery_key: &'a str,
    /// The new device's signature over the `apassy-connect recover v1` message.
    pub signature: &'a str,
    /// The old recovery key's Ed25519 signature over the same message.
    pub recovery_signature: &'a str,
    /// The root entry of the new device list (version 1), signed by the new device key
    /// over its name.
    pub statement: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<&'a super::words::RecoveryAuthority>,
}

/// `POST /v1/account/checkout` (connect-billing-v1 section 4): `people` only for Family,
/// `seats` only for Team; the other is left out of the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckoutRequest {
    /// `personal`, `family`, or `team`.
    pub plan: String,
    /// `month` or `year`.
    pub interval: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub people: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seats: Option<u64>,
}

impl CheckoutRequest {
    /// The body for `count` units of `plan`: people for Family, seats for Team, nothing
    /// for Personal.
    pub fn new(plan: &str, interval: &str, count: u64) -> Self {
        Self {
            plan: plan.to_owned(),
            interval: interval.to_owned(),
            people: (plan == "family").then_some(count),
            seats: (plan == "team").then_some(count),
        }
    }
}

#[derive(Serialize)]
struct InviteRequest<'a> {
    role: &'a str,
}

#[derive(Serialize)]
struct GroupJoinRequest<'a> {
    code: &'a str,
}

#[derive(Serialize)]
struct SeatsRequest {
    quantity: u64,
}

/// The empty JSON object of `DELETE /v1/account` and the refusal of a join.
#[derive(Serialize)]
struct Empty {}

// ---- Results. ----

/// `POST /v1/account`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccountCreated {
    pub account_id: String,
    pub device_id: String,
    pub created_at: u64,
}

/// `POST /v1/account/challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Challenge {
    pub nonce: String,
    /// The origin that Connect signs for; the client stops when it differs. The
    /// `expires_at` of the answer is not read: Connect enforces it, and a Mac clock that
    /// is off must not stop a sign-in.
    pub origin: String,
    #[serde(default)]
    pub login_pq: Option<LoginPqChallenge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LoginPqChallenge {
    pub version: u8,
    pub device_id: String,
    pub public_key: String,
}

#[derive(Serialize)]
pub(super) struct LoginPqEnrollment<'a> {
    pub nonce: &'a str,
    pub public_key: &'a str,
    pub signature: &'a str,
    pub pq_signature: &'a str,
}

#[derive(Deserialize)]
pub(super) struct LoginPqEnrolled {
    pub version: u8,
    pub account_id: String,
    pub device_id: String,
    pub public_key: String,
}

/// `POST /v1/account/token`. The caller moves the token into a `Zeroizing` at once (the
/// relay sync client does the same).
#[derive(Deserialize)]
pub(super) struct TokenAnswer {
    pub token: String,
    pub expires_at: u64,
    pub account_id: String,
    pub device_id: String,
}

/// The `PlanView` of connect-billing-v1 section 8. Every time is Unix seconds or `None`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlanView {
    /// `personal`, `family`, `team`, or `None` without a plan.
    #[serde(default)]
    pub plan: Option<String>,
    /// `none`, `pending`, `active`, `trialing`, `past_due`, `read_only`, or `suspended`.
    pub status: String,
    pub entitled: bool,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub quantity: Option<u64>,
    #[serde(default)]
    pub renews_at: Option<u64>,
    #[serde(default)]
    pub ends_at: Option<u64>,
    #[serde(default)]
    pub grace_until: Option<u64>,
    #[serde(default)]
    pub read_only_until: Option<u64>,
    #[serde(default)]
    pub delete_at: Option<u64>,
    #[serde(default)]
    pub group_id: Option<String>,
}

/// A live device of the account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DeviceView {
    pub device_id: String,
    pub name: String,
    pub platform: String,
    /// b64u of the X9.63 public key.
    pub public_key: String,
    pub created_at: u64,
    /// Rounded down to the hour, or `None`.
    #[serde(default)]
    pub last_seen_at: Option<u64>,
    /// Set by this device, never by Connect: the key is a device of the signed device list
    /// that this device verified ([`super::ConnectAccount::view`]). An unverified device is
    /// not an account device for any decision.
    #[serde(skip)]
    pub verified: bool,
    /// Set by this device for a verified device: the name that the signed device list
    /// holds for its key (the name that its `root` or `add` signed). Show it, not
    /// [`Self::name`], wherever the owner decides about the device.
    #[serde(skip)]
    pub signed_name: Option<String>,
    /// Set by this device: the short fingerprint of [`Self::public_key`]
    /// (`super::key_fingerprint`), empty for a key that is not a point.
    #[serde(skip)]
    pub fingerprint: String,
}

impl DeviceView {
    /// The name to show: the signed name of a verified device, else the name of Connect.
    pub fn shown_name(&self) -> &str {
        self.signed_name.as_deref().unwrap_or(&self.name)
    }
}

/// The group of the account (connect-billing-v1).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupView {
    pub group_id: String,
    /// `family` or `team`.
    pub kind: String,
    /// `owner`, `admin`, or `member`.
    pub role: String,
    /// `pending` or `active`.
    pub state: String,
}

/// `GET /v1/account`. `email` is the copy of the Stripe customer's email; Apassy shows it
/// and never stores it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccountView {
    pub account_id: String,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    pub created_at: u64,
    pub plan: PlanView,
    pub devices: Vec<DeviceView>,
    #[serde(default)]
    pub group: Option<GroupView>,
    /// The signed device list, from version 1 ([`super::trust`]).
    #[serde(default)]
    pub device_list: Vec<ListEntry>,
    /// b64u of the public recovery key that Connect stores (section 9.1): the `previous`
    /// of a new recovery code.
    #[serde(default)]
    pub recovery_key: Option<String>,
    /// When a device of the account last made a new recovery code; `None` while the key
    /// is the one of the creation or of the last recovery.
    #[serde(default)]
    pub recovery_rotated_at: Option<u64>,
    /// The device id of the device that made it.
    #[serde(default)]
    pub recovery_rotated_by: Option<String>,
    /// Set by this device, never by Connect: `device_list` verified from the pinned root and
    /// went on from the pinned version. When it is false, no device of the view is
    /// verified, and the trust store keeps what it had.
    #[serde(skip)]
    pub list_verified: bool,
    /// Set by this device, never by Connect: the recovery key of the account is not the
    /// one that this device saw last (another device made a new recovery code). Settings ›
    /// Connect says so until the owner takes note of it
    /// (`ConnectAccount::recovery_change_seen`).
    #[serde(skip)]
    pub recovery_changed: Option<RecoveryChange>,
}

/// The recovery key of an account changed since this device saw it last (section 9.1):
/// another device of the account made a new recovery code, so the code that this device
/// knew of no longer works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryChange {
    /// b64u of the recovery key that Connect holds now: "OK" pins it.
    pub recovery_key: String,
    /// When the device made it, by the clock of Connect.
    pub at: Option<u64>,
    /// The device that made it, when Connect names one.
    pub device_id: Option<String>,
    /// The name that the verified device list signed for that device, when it holds it.
    pub device_name: Option<String>,
}

/// `DELETE /v1/account`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccountDeleted {
    pub account_id: String,
    pub deleted_stores: u64,
    pub subscription_canceled: bool,
}

/// `POST /v1/account/devices/link`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct LinkAnswer {
    pub link_id: u64,
    pub expires_at: u64,
}

/// One entry of `GET /v1/account/devices/pending`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct PendingView {
    #[serde(default)]
    pub login_pq_public_key: Option<String>,
    pub join_id: u64,
    pub link_id: u64,
    pub device_name: String,
    pub platform: String,
    pub public_key: String,
    /// The joining key's signature over the `apassy-connect join v1` message, which names
    /// `device_name`. A join whose signature does not verify is not offered.
    #[serde(default)]
    pub signature: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// The device that confirms a join.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Confirmer {
    pub device_id: String,
    pub name: String,
    pub public_key: String,
}

/// `POST /v1/account/devices/join`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct JoinAnswer {
    pub join_id: u64,
    pub account_id: String,
    pub confirmer: Confirmer,
    pub expires_at: u64,
    /// The signed device list of the account, from version 1.
    #[serde(default)]
    pub device_list: Vec<ListEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct JoinId {
    pub join_id: u64,
}

/// `DELETE /v1/account/devices/{device_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RevokeAnswer {
    pub device_id: String,
    pub removed_from_stores: u64,
}

/// A device in a vault store.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StoreDevice {
    pub store_device_id: u64,
    pub device_id: String,
    pub account_id: String,
}

/// A vault store: a relay-sync-v1 team of kind `account` for one vault (section 8).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VaultStoreView {
    pub team_id: String,
    pub vault_id: String,
    pub name: String,
    /// The account that made the store, as Connect has it (empty from a Connect without
    /// it: then no `store` entry is signed by itself for it).
    #[serde(default)]
    pub account_id: String,
    pub created_at: u64,
    pub shared: bool,
    pub devices: Vec<StoreDevice>,
    /// The accounts whose active `share` of this store Connect counts as void (section 16):
    /// the owner's device ends those shares; nothing starts from it.
    #[serde(default)]
    pub void: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(super) struct VaultDeleted {
    pub team_id: String,
}

/// `POST /v1/account/recovery` (section 9.1).
#[derive(Serialize, Debug)]
pub(super) struct RecoveryRotate<'a> {
    /// b64u of the recovery key that Connect stores now.
    pub previous: &'a str,
    /// b64u of the Ed25519 public key of the new recovery code.
    pub recovery_key: &'a str,
    /// The device's signature over the `apassy-connect recovery-rotate v1` message.
    pub signature: &'a str,
}

/// The answer of `POST /v1/account/recovery`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecoveryRotated {
    pub account_id: String,
    pub rotated_at: u64,
    /// b64u of the recovery key that Connect holds after the call: the client takes the
    /// rotation only when it is the key that it sent.
    #[serde(default)]
    pub recovery_key: Option<String>,
}

/// `POST /v1/account/recover`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RecoverAnswer {
    pub account_id: String,
    pub device_id: String,
    pub deleted_stores: u64,
}

/// `GET /v1/account/entitlement`.
#[derive(Deserialize)]
pub(super) struct EntitlementAnswer {
    /// The `expires_at` of the answer is the `exp` of the claims, which the client reads.
    pub token: String,
}

/// A key of the well-known document.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WellKnownKey {
    pub kid: String,
    pub alg: String,
    pub public_key: String,
}

/// `GET /.well-known/apassy-connect.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WellKnown {
    pub v: u64,
    pub origin: String,
    pub keys: Vec<WellKnownKey>,
}

impl WellKnown {
    /// The ML-DSA-65 keys of the document; a key of another algorithm or shape is left out.
    pub fn keys(&self) -> Vec<super::EntitlementKey> {
        self.keys
            .iter()
            .filter_map(|key| {
                super::EntitlementKey::from_published(&key.kid, &key.alg, &key.public_key)
            })
            .collect()
    }
}

/// One price of a plan (connect-billing-v1 section 2): cents with VAT included.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlanPrice {
    /// `month` or `year`.
    pub interval: String,
    pub lookup_key: String,
    pub amount: u64,
    #[serde(default)]
    pub extra: Option<u64>,
}

/// One plan of `GET /v1/plans`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlanOffer {
    pub plan: String,
    pub name: String,
    /// `account`, `person`, or `member`.
    pub unit: String,
    pub included: u64,
    pub max: u64,
    pub prices: Vec<PlanPrice>,
}

/// `GET /v1/plans`: the prices come from Connect, never from the app.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlansView {
    pub currency: String,
    /// `inclusive`.
    pub tax: String,
    pub plans: Vec<PlanOffer>,
}

impl PlanOffer {
    /// The price of `interval`, if Connect has one.
    pub fn price(&self, interval: &str) -> Option<&PlanPrice> {
        self.prices.iter().find(|price| price.interval == interval)
    }

    /// The total in cents for `count` units (people or seats; Personal 1) of `interval`
    /// (connect-billing-v1 section 2): `amount + max(0, count − included) × extra`, for
    /// `1 ≤ count ≤ max`. `None` outside that range, or without that price.
    pub fn total(&self, interval: &str, count: u64) -> Option<u64> {
        if count == 0 || count > self.max {
            return None;
        }
        let price = self.price(interval)?;
        let further = count.saturating_sub(self.included);
        if further == 0 {
            return Some(price.amount);
        }
        price
            .extra?
            .checked_mul(further)
            .and_then(|extra| extra.checked_add(price.amount))
    }
}

/// `POST /v1/account/checkout`: the Stripe Checkout page that the Mac opens in the
/// default browser.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CheckoutAnswer {
    pub url: String,
    pub session_id: String,
    pub expires_at: u64,
}

/// `POST /v1/account/portal`: the Stripe Customer Portal page.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PortalAnswer {
    pub url: String,
}

/// A member of a family or team (connect-billing-v1 section 6).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupMember {
    pub account_id: String,
    pub name: String,
    /// `owner`, `admin`, or `member`.
    pub role: String,
    /// `pending` or `active`.
    pub state: String,
    #[serde(default)]
    pub joined_at: Option<u64>,
}

/// `GET /v1/account/group`: the `GroupView` of connect-billing-v1 section 6, with the
/// members. (The short group of `GET /v1/account` is [`GroupView`].)
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupDetail {
    pub group_id: String,
    /// `family` or `team`.
    pub kind: String,
    /// The role of this account: `owner`, `admin`, or `member`.
    pub role: String,
    pub owner_account: String,
    pub included: u64,
    /// The subscription quantity: people or seats.
    pub quantity: u64,
    pub members: Vec<GroupMember>,
}

/// `POST /v1/account/group/invites`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InviteAnswer {
    pub invite_id: u64,
    /// `https://<site>/connect/join#apassy_gin_<group id>_<64 hex>`.
    pub url: String,
    pub expires_at: u64,
}

/// `POST /v1/account/group/join`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GroupJoined {
    pub group_id: String,
    pub kind: String,
    /// `pending` until the owner or an admin confirms.
    pub state: String,
    pub owner_name: String,
}

/// `DELETE /v1/account/group/members/{account_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MemberRemoved {
    pub account_id: String,
    pub removed_from_stores: u64,
}

/// `POST /v1/account/group/seats`: the new quantity applies when Stripe confirms it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SeatsAnswer {
    pub quantity: u64,
    pub pending: bool,
}

/// The `result` of an envelope that [`ConnectClient::get_document`] read, or its error.
fn call_answer<T: DeserializeOwned>(
    value: serde_json::Value,
    status: u16,
) -> Result<T, ConnectError> {
    if value["ok"] == serde_json::Value::Bool(true) && (200..300).contains(&status) {
        return serde_json::from_value(value["result"].clone())
            .map_err(|_| ConnectError::BadAnswer);
    }
    let code = value["error"]["code"]
        .as_str()
        .filter(|code| !code.is_empty())
        .unwrap_or("relay_error")
        .to_owned();
    if status < 400 {
        return Err(ConnectError::Offline);
    }
    Err(connect_error(ApiError::Relay {
        status,
        code,
        retry_after: None,
    }))
}

/// A client of one Connect origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectClient {
    url: RelayUrl,
}

impl ConnectClient {
    /// A client of `origin`: `https://` anywhere, `http://` on loopback only, no path.
    pub fn new(origin: &str) -> Result<Self, ConnectError> {
        let url = RelayUrl::parse(origin).map_err(|_| ConnectError::Invalid)?;
        Ok(Self { url })
    }

    /// A client of [`configured_origin`].
    pub fn configured() -> Result<Self, ConnectError> {
        Self::new(&configured_origin())
    }

    /// The origin, as the signed messages carry it: no trailing slash.
    pub fn origin(&self) -> &str {
        self.url.as_str()
    }

    pub(crate) fn authenticated_url(&self) -> Result<RelayUrl, ConnectError> {
        if self.url.is_loopback() {
            return Ok(self.url.clone());
        }
        self.url
            .clone()
            .with_service_identity(service_pin(self.origin())?)
            .map_err(|_| ConnectError::Invalid)
    }

    fn send<T: DeserializeOwned>(&self, mut request: Request<'_>) -> Result<T, ConnectError> {
        request.deadline = Some(Instant::now() + CALL_DEADLINE);
        call(&self.authenticated_url()?, &request).map_err(connect_error)
    }

    /// `method path` with a JSON body on a route of the budget `scope` of section 16
    /// (`super::share`, its only caller): a `429` of it holds back only that budget.
    pub(super) fn send_json_in_scope<T: DeserializeOwned>(
        &self,
        method: &'static str,
        path: &str,
        bearer: Option<&str>,
        body: &impl Serialize,
        scope: &str,
    ) -> Result<T, ConnectError> {
        let mut request = json_request(method, path, bearer, body);
        request.deadline = Some(Instant::now() + CALL_DEADLINE);
        call_in_scope(&self.authenticated_url()?, &request, scope).map_err(connect_error)
    }

    /// `GET path` on a route of the budget `scope` of section 16.
    pub(super) fn get_json_in_scope<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        scope: &str,
    ) -> Result<T, ConnectError> {
        let mut request = Request::new("GET", path.to_owned(), bearer);
        request.deadline = Some(Instant::now() + CALL_DEADLINE);
        call_in_scope(&self.authenticated_url()?, &request, scope).map_err(connect_error)
    }

    fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: &impl Serialize,
    ) -> Result<T, ConnectError> {
        self.send(json_request("POST", path, bearer, body))
    }

    fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        bearer: Option<&str>,
    ) -> Result<T, ConnectError> {
        self.send(Request::new("GET", path.to_owned(), bearer))
    }

    // ---- Edge routes: no Authorization. ----

    pub(super) fn create_account(
        &self,
        body: &CreateAccount<'_>,
    ) -> Result<AccountCreated, ConnectError> {
        self.post("/v1/account", None, body)
    }

    pub(super) fn list_authority(
        &self,
        token: &str,
    ) -> Result<super::list_authority::Authority, ConnectError> {
        self.list_authority_pages("/v1/account/list-authority", Some(token))
    }

    pub(super) fn list_authority_for(
        &self,
        account: &str,
    ) -> Result<super::list_authority::Authority, ConnectError> {
        if !super::words::valid_account_id(account) {
            return Err(ConnectError::Invalid);
        }
        self.list_authority_pages(&format!("/v1/account/list-authority/{account}"), None)
    }

    /// Each page stays under the normal response cap. The checkpoint must be identical
    /// and proof versions contiguous across pages; a concurrent fork cannot be spliced.
    fn list_authority_pages(
        &self,
        path: &str,
        bearer: Option<&str>,
    ) -> Result<super::list_authority::Authority, ConnectError> {
        #[derive(Deserialize)]
        struct Page {
            checkpoint: super::list_authority::Checkpoint,
            entries: Vec<super::list_authority::EntryProof>,
            #[serde(default)]
            next_version: Option<u64>,
        }
        let mut after = 0;
        let mut result: Option<super::list_authority::Authority> = None;
        loop {
            let page: Page = self.get(&format!("{path}?after={after}"), bearer)?;
            if page.entries.len() > 128
                || page.checkpoint.version == 0
                || page.checkpoint.version > super::trust::MAX_LIST as u64
            {
                return Err(ConnectError::BadAnswer);
            }
            let authority = result.get_or_insert_with(|| super::list_authority::Authority {
                checkpoint: page.checkpoint.clone(),
                entries: Vec::new(),
            });
            if authority.checkpoint != page.checkpoint {
                return Err(ConnectError::BadAnswer);
            }
            for proof in page.entries {
                let expected = authority.checkpoint.version + authority.entries.len() as u64 + 1;
                if proof.version != expected || expected > super::trust::MAX_LIST as u64 {
                    return Err(ConnectError::BadAnswer);
                }
                authority.entries.push(proof);
            }
            match page.next_version {
                None => return result.ok_or(ConnectError::BadAnswer),
                Some(next)
                    if next > after
                        && next < super::trust::MAX_LIST as u64
                        && authority
                            .entries
                            .last()
                            .is_some_and(|proof| proof.version == next) =>
                {
                    after = next
                }
                Some(_) => return Err(ConnectError::BadAnswer),
            }
        }
    }

    pub(super) fn checkpoint_authority(
        &self,
        token: &str,
        checkpoint: &super::list_authority::Checkpoint,
    ) -> Result<(), ConnectError> {
        let _: serde_json::Value =
            self.post("/v1/account/list-authority", Some(token), checkpoint)?;
        Ok(())
    }

    pub(super) fn stage_authority(
        &self,
        token: &str,
        stage: &super::list_authority::Stage,
    ) -> Result<(), ConnectError> {
        let _: serde_json::Value = self.send(json_request(
            "PUT",
            "/v1/account/list-authority",
            Some(token),
            stage,
        ))?;
        Ok(())
    }

    pub(super) fn enroll_login_pq(
        &self,
        token: &str,
        body: &LoginPqEnrollment<'_>,
    ) -> Result<LoginPqEnrolled, ConnectError> {
        self.post("/v1/account/login-pq", Some(token), body)
    }

    pub(super) fn challenge(&self, body: &ChallengeRequest<'_>) -> Result<Challenge, ConnectError> {
        self.post("/v1/account/challenge", None, body)
    }

    /// The token call never repeats a body after `503 busy`: the nonce of a refused body
    /// stays unused, and the sign-in takes a fresh challenge instead. It is the only call
    /// whose `403 device_removed` is [`ConnectError::Revoked`]: Connect gives it to a valid
    /// signature of this device.
    pub(super) fn token(&self, body: &TokenRequest<'_>) -> Result<TokenAnswer, ConnectError> {
        let mut request = json_request("POST", "/v1/account/token", None, body);
        request.deadline = Some(Instant::now() + CALL_DEADLINE);
        call_without_busy_retries(&self.authenticated_url()?, &request).map_err(|error| match error
        {
            ApiError::Relay {
                status: 403, code, ..
            } if code == "device_removed" => ConnectError::Revoked,
            other => connect_error(other),
        })
    }

    pub(super) fn join(&self, body: &JoinBody<'_>) -> Result<JoinAnswer, ConnectError> {
        self.post("/v1/account/devices/join", None, body)
    }

    pub(super) fn cancel_join(&self, body: &JoinCancel<'_>) -> Result<JoinId, ConnectError> {
        self.post("/v1/account/devices/join/cancel", None, body)
    }

    pub(super) fn recover(&self, body: &RecoverBody<'_>) -> Result<RecoverAnswer, ConnectError> {
        self.post("/v1/account/recover", None, body)
    }

    /// A public document: the JSON envelope of section 2, or the bare document (a
    /// `.well-known` file may be served as it is). Any other answer is an error.
    fn get_document<T: DeserializeOwned>(&self, path: &str) -> Result<T, ConnectError> {
        let mut request = Request::new("GET", path.to_owned(), None);
        request.deadline = Some(Instant::now() + CALL_DEADLINE);
        let answer = crate::sync::relay_http::exchange(&self.authenticated_url()?, &request)
            .map_err(|error| match error {
                crate::sync::HttpError::Broken => ConnectError::Broken,
                _ => ConnectError::Offline,
            })?;
        let value: serde_json::Value =
            serde_json::from_slice(&answer.body).map_err(|_| ConnectError::Offline)?;
        if value.get("ok").is_some() {
            // The envelope: an error goes through the usual mapping.
            return call_answer(value, answer.status);
        }
        if answer.status != 200 {
            return Err(ConnectError::Offline);
        }
        serde_json::from_value(value).map_err(|_| ConnectError::BadAnswer)
    }

    /// `GET /.well-known/apassy-connect.json`: the public keys of the entitlement token.
    pub fn well_known(&self) -> Result<WellKnown, ConnectError> {
        self.get_document("/.well-known/apassy-connect.json")
    }

    /// `GET /v1/plans` (public): the plans and their prices.
    pub fn plans(&self) -> Result<PlansView, ConnectError> {
        self.get_document("/v1/plans")
    }

    // ---- Routes with the account token. ----

    pub(super) fn account(&self, token: &str) -> Result<AccountView, ConnectError> {
        self.get("/v1/account", Some(token))
    }

    pub(super) fn delete_account(&self, token: &str) -> Result<AccountDeleted, ConnectError> {
        self.send(json_request(
            "DELETE",
            "/v1/account",
            Some(token),
            &Empty {},
        ))
    }

    pub(super) fn link(&self, token: &str, link_hash: &str) -> Result<LinkAnswer, ConnectError> {
        self.post(
            "/v1/account/devices/link",
            Some(token),
            &LinkRequest { link_hash },
        )
    }

    pub(super) fn pending(&self, token: &str) -> Result<Vec<PendingView>, ConnectError> {
        self.get("/v1/account/devices/pending", Some(token))
    }

    pub(super) fn confirm(
        &self,
        token: &str,
        join_id: u64,
        public_key: &str,
        (version, statement): (u64, &str),
    ) -> Result<DeviceView, ConnectError> {
        self.post(
            &format!("/v1/account/devices/pending/{join_id}/confirm"),
            Some(token),
            &ConfirmRequest {
                public_key,
                version,
                statement,
            },
        )
    }

    pub(super) fn rotate_recovery(
        &self,
        token: &str,
        body: &RecoveryRotate<'_>,
    ) -> Result<RecoveryRotated, ConnectError> {
        self.post("/v1/account/recovery", Some(token), body)
    }

    pub(super) fn refuse(&self, token: &str, join_id: u64) -> Result<JoinId, ConnectError> {
        self.post(
            &format!("/v1/account/devices/pending/{join_id}/refuse"),
            Some(token),
            &Empty {},
        )
    }

    pub(super) fn revoke(
        &self,
        token: &str,
        device_id: &str,
        (version, statement): (u64, &str),
    ) -> Result<RevokeAnswer, ConnectError> {
        if !super::words::valid_device_id(device_id) {
            return Err(ConnectError::Invalid);
        }
        self.send(json_request(
            "DELETE",
            &format!("/v1/account/devices/{device_id}"),
            Some(token),
            &RevokeRequest { version, statement },
        ))
    }

    pub(super) fn create_vault_store(
        &self,
        token: &str,
        body: &VaultCreate<'_>,
    ) -> Result<VaultStoreView, ConnectError> {
        self.post("/v1/account/vaults", Some(token), body)
    }

    pub(super) fn vault_stores(&self, token: &str) -> Result<Vec<VaultStoreView>, ConnectError> {
        self.get("/v1/account/vaults", Some(token))
    }

    pub(super) fn add_store_device(
        &self,
        token: &str,
        team_id: &str,
        device_id: &str,
        public_key: &str,
    ) -> Result<StoreDevice, ConnectError> {
        if !crate::sync::relay_crypto::valid_team_id(team_id)
            || !super::words::valid_device_id(device_id)
        {
            return Err(ConnectError::Invalid);
        }
        self.post(
            &format!("/v1/account/vaults/{team_id}/devices"),
            Some(token),
            &StoreDeviceRequest {
                device_id,
                public_key,
            },
        )
    }

    pub(super) fn delete_vault_store(
        &self,
        token: &str,
        team_id: &str,
    ) -> Result<VaultDeleted, ConnectError> {
        if !crate::sync::relay_crypto::valid_team_id(team_id) {
            return Err(ConnectError::Invalid);
        }
        self.send(Request::new(
            "DELETE",
            format!("/v1/account/vaults/{team_id}"),
            Some(token),
        ))
    }

    // ---- Public links (connect-share-v1 sections 4.1 to 4.3, `super::link`). ----

    /// `POST /v1/account/links` with the exact body of the pending link, and whether the
    /// answer carried the marker of the links routes (a `404` without it: a relay without
    /// the routes).
    pub(super) fn create_link(
        &self,
        token: &str,
        body: &super::link::CreateBody,
    ) -> (Result<super::link::LinkView, ConnectError>, bool) {
        self.send_marked(json_request("POST", "/v1/account/links", Some(token), body))
    }

    /// `GET /v1/account/links`, and whether the answer carried the marker of the links
    /// routes.
    pub(super) fn links(&self, token: &str) -> (Result<super::link::LinkList, ConnectError>, bool) {
        self.send_marked(Request::new(
            "GET",
            "/v1/account/links".to_owned(),
            Some(token),
        ))
    }

    /// `request` on a links route: the result, and whether the answer carried
    /// `x-apassy-links: 1`.
    fn send_marked<T: DeserializeOwned>(
        &self,
        mut request: Request<'_>,
    ) -> (Result<T, ConnectError>, bool) {
        request.deadline = Some(Instant::now() + CALL_DEADLINE);
        let url = match self.authenticated_url() {
            Ok(url) => url,
            Err(error) => return (Err(error), false),
        };
        let (result, marked) = call_marked(&url, &request, super::link::LINKS_MARKER);
        (result.map_err(connect_error), marked)
    }

    /// `DELETE /v1/account/links/{link_id}`, and whether the answer carried the marker
    /// of the links routes (`x-apassy-links: 1`): only a `404` with it says that the link
    /// is gone; a `404` without it may come from a relay without the route. A link id of
    /// another form is never sent.
    pub(super) fn delete_link(
        &self,
        token: &str,
        link_id: &str,
    ) -> (Result<super::link::LinkDeleted, ConnectError>, bool) {
        if link_id.len() != 32
            || !link_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return (Err(ConnectError::Invalid), false);
        }
        self.send_marked(json_request(
            "DELETE",
            &format!("/v1/account/links/{link_id}"),
            Some(token),
            &Empty {},
        ))
    }

    pub(super) fn entitlement(&self, token: &str) -> Result<EntitlementAnswer, ConnectError> {
        self.get("/v1/account/entitlement", Some(token))
    }

    /// `POST /v1/tunnel/nodes` (connect-tunnel-v1 section 3.1): register the node of the
    /// calling device with its display name and the pin of its node certificate, or
    /// update both. The node's tunnel (`crate::node::tunnel`, plan s7 unit M4) calls it
    /// before it opens its WebSocket.
    pub fn register_node(
        &self,
        token: &str,
        name: &str,
        pin: &str,
    ) -> Result<TunnelNodeView, ConnectError> {
        self.post("/v1/tunnel/nodes", Some(token), &RegisterNode { name, pin })
    }
    // ---- Billing and groups (connect-billing-v1 sections 4 to 6, 8). ----

    pub(super) fn checkout(
        &self,
        token: &str,
        body: &CheckoutRequest,
    ) -> Result<CheckoutAnswer, ConnectError> {
        self.post("/v1/account/checkout", Some(token), body)
    }

    pub(super) fn portal(&self, token: &str) -> Result<PortalAnswer, ConnectError> {
        self.post("/v1/account/portal", Some(token), &Empty {})
    }

    pub(super) fn plan(&self, token: &str) -> Result<PlanView, ConnectError> {
        self.get("/v1/account/plan", Some(token))
    }

    pub(super) fn group(&self, token: &str) -> Result<GroupDetail, ConnectError> {
        self.get("/v1/account/group", Some(token))
    }

    pub(super) fn invite(&self, token: &str, role: &str) -> Result<InviteAnswer, ConnectError> {
        self.post(
            "/v1/account/group/invites",
            Some(token),
            &InviteRequest { role },
        )
    }

    pub(super) fn join_group(&self, token: &str, code: &str) -> Result<GroupJoined, ConnectError> {
        self.post(
            "/v1/account/group/join",
            Some(token),
            &GroupJoinRequest { code },
        )
    }

    pub(super) fn confirm_member(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<GroupMember, ConnectError> {
        if !super::words::valid_account_id(account_id) {
            return Err(ConnectError::Invalid);
        }
        self.post(
            &format!("/v1/account/group/members/{account_id}/confirm"),
            Some(token),
            &Empty {},
        )
    }

    pub(super) fn remove_member(
        &self,
        token: &str,
        account_id: &str,
    ) -> Result<MemberRemoved, ConnectError> {
        if !super::words::valid_account_id(account_id) {
            return Err(ConnectError::Invalid);
        }
        self.send(Request::new(
            "DELETE",
            format!("/v1/account/group/members/{account_id}"),
            Some(token),
        ))
    }

    pub(super) fn set_seats(
        &self,
        token: &str,
        quantity: u64,
    ) -> Result<SeatsAnswer, ConnectError> {
        self.post(
            "/v1/account/group/seats",
            Some(token),
            &SeatsRequest { quantity },
        )
    }
}

#[cfg(test)]
mod service_identity_tests {
    use super::*;

    #[test]
    fn installer_list_is_bounded_exact_and_validated_as_one_unit() {
        let identity = |origin: &str| ConnectServiceIdentity {
            origin: origin.to_owned(),
            leaf_sha256: Pin::of_certificate(origin.as_bytes()).text(),
        };
        let connect = identity(super::super::DEFAULT_CONNECT_URL);
        let push = identity("https://push.apassy.wyderka.cc");
        let json = serde_json::to_string(&[&connect, &push]).unwrap();
        let valid = build_service_identities(Some(&json), None).unwrap();
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[&push.origin], push.checked().unwrap().1);
        let singular = serde_json::to_string(&connect).unwrap();
        assert_eq!(
            build_service_identities(None, Some(&singular))
                .unwrap()
                .len(),
            1
        );
        assert!(
            build_service_identities(Some(&json), Some(&singular)).is_err(),
            "duplicate across formats"
        );
        let duplicate = serde_json::to_string(&[&push, &push]).unwrap();
        assert!(build_service_identities(Some(&duplicate), None).is_err());
        for malformed in [
            "[",
            "{}",
            "null",
            r#"[{"origin":"https://push.apassy.wyderka.cc","leaf_sha256":"short"}]"#,
        ] {
            assert!(build_service_identities(Some(malformed), None).is_err());
        }
        let noncanonical =
            serde_json::to_string(&[identity("https://identity.example:443")]).unwrap();
        assert!(build_service_identities(Some(&noncanonical), None).is_err());
        let oversized = " ".repeat(MAX_SERVICE_IDENTITIES_BYTES + 1);
        assert!(build_service_identities(Some(&oversized), None).is_err());
        let excess: Vec<_> = (0..=MAX_SERVICE_IDENTITIES)
            .map(|index| identity(&format!("https://identity-{index}.example")))
            .collect();
        assert!(checked_service_identities(&excess).is_err());
        for origin in [
            connect.origin.as_str(),
            push.origin.as_str(),
            "https://push.apassy.wyderka.cc:8443",
        ] {
            let json = serde_json::to_string(&identity(origin)).unwrap();
            assert!(
                runtime_service_pin(origin, &json).is_err(),
                "runtime cannot provision hosted origin"
            );
        }
        let self_host = identity("https://owner-service.example:9443");
        let json = serde_json::to_string(&self_host).unwrap();
        assert_eq!(
            runtime_service_pin(&self_host.origin, &json).unwrap(),
            self_host.checked().unwrap().1
        );
        assert!(runtime_service_pin("https://other-owner.example:9443", &json).is_err());
    }

    #[test]
    fn trusted_host_list_rotation_is_atomic_on_invalid_or_duplicate_entries() {
        let origin = "https://atomic-service-list.example";
        let before = ConnectServiceIdentity {
            origin: origin.into(),
            leaf_sha256: Pin::of_certificate(b"old synthetic leaf").text(),
        };
        let after = ConnectServiceIdentity {
            origin: origin.into(),
            leaf_sha256: Pin::of_certificate(b"new synthetic leaf").text(),
        };
        install_service_identity(&before).unwrap();
        let malformed = ConnectServiceIdentity {
            origin: "https://invalid-service-list.example".into(),
            leaf_sha256: "short".into(),
        };
        assert!(install_service_identities(&[after.clone(), malformed]).is_err());
        assert_eq!(
            service_identities().read().unwrap()[origin],
            before.checked().unwrap().1
        );
        assert!(install_service_identities(&[after.clone(), after.clone()]).is_err());
        assert_eq!(
            service_identities().read().unwrap()[origin],
            before.checked().unwrap().1
        );
        install_service_identities(std::slice::from_ref(&after)).unwrap();
        assert_eq!(
            service_identities().read().unwrap()[origin],
            after.checked().unwrap().1
        );
        service_identities().write().unwrap().remove(origin);
    }
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn synthetic_service_bootstrap_rotation_and_wrong_leaf_send_no_bearer() {
        let first = crate::net::NodeCertificate::generate("synthetic Connect first").unwrap();
        let second = crate::net::NodeCertificate::generate("synthetic Connect rotated").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let client = ConnectClient::new(&origin).unwrap();
        assert!(
            client.authenticated_url().is_err(),
            "no trust on first contact"
        );
        let first_config = crate::net::tls_front::server_config(&first.der, &first.key).unwrap();
        let second_config = crate::net::tls_front::server_config(&second.der, &second.key).unwrap();
        let server = std::thread::spawn(move || {
            let mut observed = Vec::new();
            for config in [first_config, second_config.clone(), second_config] {
                let (tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                let mut request = Vec::new();
                loop {
                    let mut byte = [0];
                    match stream.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => break,
                    }
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if !request.is_empty() {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"ok\":true,\"result\":{}}");
                    let _ = stream.flush();
                }
                observed.push(request);
            }
            observed
        });
        install_service_identity(&ConnectServiceIdentity {
            origin: origin.clone(),
            leaf_sha256: first.pin.text(),
        })
        .unwrap();
        let url = client.authenticated_url().unwrap();
        assert_eq!(url.pin(), Some(first.pin));
        let _: serde_json::Value = client.get("/bootstrap", Some("synthetic-bearer")).unwrap();
        // The replacement certificate is not trusted until an independent local update.
        assert!(
            client
                .get::<serde_json::Value>("/wrong-leaf", Some("synthetic-bearer"))
                .is_err()
        );
        install_service_identity(&ConnectServiceIdentity {
            origin: origin.clone(),
            leaf_sha256: second.pin.text(),
        })
        .unwrap();
        assert_eq!(client.authenticated_url().unwrap().pin(), Some(second.pin));
        let _: serde_json::Value = client.get("/rotated", Some("synthetic-bearer")).unwrap();
        let observed = server.join().unwrap();
        assert!(
            observed[0]
                .windows(b"synthetic-bearer".len())
                .any(|w| w == b"synthetic-bearer")
        );
        assert!(
            observed[1].is_empty(),
            "wrong identity must receive no HTTP bytes"
        );
        assert!(!observed[2].is_empty());
        service_identities().write().unwrap().remove(&origin);
    }

    #[test]
    fn a_busy_retry_rechecks_rotated_service_trust_before_sending_the_bearer() {
        let old = crate::net::NodeCertificate::generate("synthetic old service").unwrap();
        let replacement =
            crate::net::NodeCertificate::generate("synthetic rotated service").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        install_service_identity(&ConnectServiceIdentity {
            origin: origin.clone(),
            leaf_sha256: old.pin.text(),
        })
        .unwrap();
        let config = crate::net::tls_front::server_config(&old.der, &old.key).unwrap();
        let server_origin = origin.clone();
        let server = std::thread::spawn(move || {
            let mut observed = Vec::new();
            for attempt in 0..2 {
                let (tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut stream = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(config.clone()).unwrap(),
                    tcp,
                );
                let mut request = Vec::new();
                loop {
                    let mut byte = [0];
                    match stream.read(&mut byte) {
                        Ok(1) => request.push(byte[0]),
                        _ => break,
                    }
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if attempt == 0 {
                    // The client has captured the old URL already. Rotate before its
                    // automatic retry, while the old service still presents its leaf.
                    install_service_identity(&ConnectServiceIdentity {
                        origin: server_origin.clone(),
                        leaf_sha256: replacement.pin.text(),
                    })
                    .unwrap();
                    let body = b"{\"ok\":false,\"error\":{\"code\":\"busy\"}}";
                    write!(stream, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nRetry-After: 1\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                    stream.write_all(body).unwrap();
                    stream.flush().unwrap();
                } else if !request.is_empty() {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"ok\":true,\"result\":{}}").unwrap();
                    stream.flush().unwrap();
                }
                observed.push(request);
            }
            observed
        });
        let result = ConnectClient::new(&origin)
            .unwrap()
            .get::<serde_json::Value>("/v1/account", Some("synthetic-rotation-bearer"));
        assert!(
            result.is_err(),
            "retired identity cannot authenticate a new retry"
        );
        let observed = server.join().unwrap();
        assert!(!observed[0].is_empty());
        assert!(
            observed[1].is_empty(),
            "the retired service must receive no retry HTTP bytes"
        );
        service_identities().write().unwrap().remove(&origin);
    }

    #[test]
    fn no_built_in_placeholder_or_remote_plaintext_service_identity() {
        if option_env!("APASSY_CONNECT_SERVICE_IDENTITY").is_none()
            && option_env!("APASSY_FIRST_PARTY_SERVICE_IDENTITIES").is_none()
        {
            assert!(matches!(service_tls(super::super::DEFAULT_CONNECT_URL),
                Err(ConnectError::Refused { status: 0, code })
                    if code == "connect_service_identity_missing"));
        }
        assert!(service_tls("http://connect.example:8443").is_err());
    }

    #[test]
    fn service_identity_is_full_and_bound_to_one_exact_origin() {
        let pin = Pin::of_certificate(b"synthetic provisioning format fixture");
        let identity = ConnectServiceIdentity {
            origin: "https://identity.example:443".to_owned(),
            leaf_sha256: pin.text(),
        };
        assert!(
            identity.checked().is_err(),
            "configuration uses canonical origins"
        );
        for origin in [
            "https://identity.example/path",
            "http://127.0.0.1:8443",
            "https://identity.example/",
        ] {
            assert!(
                ConnectServiceIdentity {
                    origin: origin.to_owned(),
                    leaf_sha256: pin.text()
                }
                .checked()
                .is_err()
            );
        }
        assert!(
            ConnectServiceIdentity {
                origin: "https://identity.example".to_owned(),
                leaf_sha256: "six short words are not a pin".to_owned()
            }
            .checked()
            .is_err()
        );
        install_service_identity(&ConnectServiceIdentity {
            origin: "https://identity.example".to_owned(),
            leaf_sha256: pin.text(),
        })
        .unwrap();
        assert_eq!(
            ConnectClient::new("https://identity.example")
                .unwrap()
                .authenticated_url()
                .unwrap()
                .pin(),
            Some(pin)
        );
        for origin in ["https://other.example", "https://identity.example:8443"] {
            assert!(
                ConnectClient::new(origin)
                    .unwrap()
                    .authenticated_url()
                    .is_err()
            );
        }
        service_identities()
            .write()
            .unwrap()
            .remove("https://identity.example");
        assert!(service_tls("http://127.0.0.1:8443").unwrap().is_none());
    }
}
