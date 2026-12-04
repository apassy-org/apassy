//! Apassy Connect accounts (ADR 0037 stage 7, contract connect-account-v1, docs/SPEC.md
//! section 33).
//!
//! An account is one person: a name, a recovery key, and its devices. Each device is one
//! P-256 key made on the device; Connect holds the public key only. There is no password
//! and no email sign-in: **no account sign-in adds a device**. A new device joins only by a
//! one-use link that a live device of the account made (`POST /v1/account/devices/link`,
//! only the hash of the code reaches Connect) and the confirmation of that device after the
//! person compared six safety words, which Connect cannot compute (it never sees the code).
//! The confirmation carries an entry of the account's **signed device list**: the
//! confirming device signs the next version of the list, which names the hash of the entry
//! before and the key it adds; a revoke is such an entry too, signed by the revoking
//! device. The list starts at the account's root key (version 1: the first device, or the
//! device of the last recovery) and goes with every account answer and the join answer, so
//! the devices check the list themselves and need not trust Connect for it.
//!
//! Sign-in is a challenge (`POST /v1/account/challenge`, a nonce of 60 seconds that Connect
//! does not store: random bytes, the expiry, and an HMAC under a key of this process over
//! the account and the key) and a signature over the domain `apassy-connect sign-in v1`
//! (`POST /v1/account/token`). A challenge never ends another one; a nonce is used up only
//! by the sign-in that it grants. The account token (`apassy_act_…`) lives 15 minutes in
//! memory, never on disk. Each request reads the device again in `relay.db`, so a revoked
//! device loses its token at once; the revoke drops its tokens from memory too. A device
//! that was removed learns it only from its own signed sign-in (403 `device_removed`).
//!
//! The recovery code stays with the person: Connect holds the versioned public key derived
//! from it (`device::RecoveryKey`), and a recovery is signed with that key.
//!
//! A vault store is a relay-sync-v1 team of kind `account` (`Hub::create_vault_store`):
//! its relay-sync routes work unchanged with the account device key, and its devices come
//! only from this module (`http` refuses the invite, link, and member routes for it).
//!
//! The plan and the group of an account come from [`Plans`] and [`Groups`]: billing (C2)
//! and groups (C3) fill them. Until then an account has no plan ([`NoPlans`]: no new vault
//! store, no push, no entitlement token: 403 `plan_required`) and no group ([`NoGroups`]:
//! a device of another account is 403 `not_in_group`).
//!
//! The audit (the relay's, in `relay.db`) names accounts and devices by id. It never holds
//! a token, a link code, a recovery code, a key, or a client address.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use ring::hmac;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::{
    AccountChallengeRequest, AccountConfirm, AccountConfirmer, AccountCreate, AccountCreated,
    AccountDeleted, AccountDevice, AccountGroup, AccountJoin, AccountJoinCancel, AccountJoinId,
    AccountJoined, AccountLinkCreated, AccountLinkRequest, AccountPendingJoin, AccountRecover,
    AccountRecovered, AccountRecoveryRotate, AccountRecoveryRotated, AccountRevoke, AccountRevoked,
    AccountTokenRef, AccountTokenRequest, AccountView, EmptyRequest, EntitlementAnswer, ListEntry,
    ListOp, PlanView, Platform, StoreDevice, StoreDeviceAdd, TeamKind, VaultStoreCreate,
    VaultStoreDeleted, VaultStoreView, WellKnown, WellKnownKey,
};
use crate::device;
use crate::error::{RelayError, RelayResult, codes};
use crate::hostkeys::{decode_b64, encode_b64};
use crate::ids::TeamId;
use crate::secret::{
    TokenHash, is_connect_id, new_account_token, parse_account_token, same_bytes, token_hash,
};
use crate::server::auth::Need;
use crate::server::connect::{PrefixLimiter, UNKNOWN_PREFIX, checked_prefix};
use crate::server::entitlement::{
    Claims, Entitlement, EntitlementSigner, PUBLISH_LEAD_SECS, PublishedKey,
};
use crate::server::hub::Hub;
use crate::server::store::{Store, db, to_i, to_u};

/// The life of an account token: 15 minutes.
pub const TOKEN_SECS: u64 = 900;
/// The life of a sign-in nonce: 60 seconds.
pub const NONCE_SECS: u64 = 60;
/// The domain of the MAC of a sign-in nonce (relay-internal).
const NONCE_DOMAIN: &str = "apassy-connect nonce v1";
/// Nonces that granted a sign-in, kept until they expire, at most; over it a sign-in is
/// 503 `busy` and its nonce stays unused.
pub const MAX_USED_NONCES: usize = 100_000;
/// Used nonces of one key at most (a sign-in each 2 s for the 60 s of a nonce); over it a
/// sign-in of that key is 429 `rate_limited` and its nonce stays unused.
pub const USED_NONCES_PER_KEY: usize = 30;
/// Live account tokens of one device at most; a further sign-in drops the oldest.
pub const TOKENS_PER_DEVICE: usize = 8;
/// Live account tokens of the relay at most; over it a sign-in is 503 `busy`.
pub const MAX_TOKENS: usize = 100_000;
/// The life of a device link: 10 minutes.
pub const LINK_SECS: u64 = 600;
/// Open links of one device at most.
pub const LINKS_PER_DEVICE: u64 = 3;
/// Live devices of one account at most (`403 account_limit`).
pub const MAX_DEVICES: u64 = 10;
/// Vault stores for each person of the plan (`403 account_limit`).
pub const STORES_PER_PERSON: u64 = 10;
/// The `store` entries of one device list over its life, also of stores deleted since
/// (`403 account_limit`): a bound well above the store limit of a plan, so that stores
/// made and deleted again do not use up the versions of the list that add something.
pub const MAX_STORE_ENTRIES: u64 = 256;
/// Devices of one account in one vault store at most (`403 account_limit`).
pub const STORE_DEVICES_PER_ACCOUNT: u64 = 10;
/// Failed recovery signatures of one account in one hour at most (`429 rate_limited`).
pub const RECOVERY_TRIES_PER_HOUR: u32 = 5;
/// Failed recovery signatures of one client prefix in one hour at most (`429`).
pub const RECOVERY_PREFIX_TRIES_PER_HOUR: u32 = 20;
/// Account ids (of an account or of none) and prefixes with counted recovery failures at
/// once, each; a new one beyond it is 503 `busy` until the hour of the oldest ends.
pub const MAX_RECOVERY_ENTRIES: usize = 10_000;
/// A repeat of `POST /v1/account/recover` with the same body within this time, while the
/// device it made is live, answers the same result.
pub const RECOVER_RETRY_SECS: u64 = 600;
/// The longest signed device list of an account: a change past it is 403 `account_limit`
/// (a recovery starts a new list).
pub const MAX_LIST_ENTRIES: u64 = 1024;
/// Active peers of one account at most (section 16, `403 account_limit`).
pub const MAX_PEERS: u64 = 64;
/// Active shares and joins of one account together at most (section 16).
pub const MAX_SHARED: u64 = 128;
/// The versions kept at the end of a list for the entries that end something: the
/// live-device limit (at least 10), every peer, and every share and join. An entry that
/// adds something (`add`, `peer`, `share`, `join`) past `LAST_ADD_VERSION` is 403
/// `account_limit`, so every live device (also the last one by itself), peer, share, and
/// join of a list can still be ended before `MAX_LIST_ENTRIES`, and the account can then be
/// recovered.
pub const LIST_REMOVAL_RESERVE: u64 =
    (if MAX_DEVICES > 10 { MAX_DEVICES } else { 10 }) + MAX_PEERS + MAX_SHARED;
/// The last version of a device list that may add something (822).
pub const LAST_ADD_VERSION: u64 = MAX_LIST_ENTRIES - LIST_REMOVAL_RESERVE;
/// Links (with their joins) are kept this long after they expire.
pub const LINK_KEEP_SECS: u64 = 86_400;
/// The relay audit rows of accounts are kept this long.
pub const ACCOUNT_AUDIT_RETENTION_SECS: u64 = 90 * 86_400;
/// How often the pruning part of the account maintenance runs at most.
pub const MAINTENANCE_SECS: u64 = 3600;
/// The path of the well-known document.
pub const WELL_KNOWN_PATH: &str = "/.well-known/apassy-connect.json";

// ---- Seams for billing (C2) and groups (C3). ----

/// The plan of an account (connect-billing-v1 section 8). Billing (C2) implements it from
/// the Stripe tables of `relay.db`; [`Hub::set_plans`] installs it. Each call gets the
/// directory store and takes its own lock: no lock of this module is held.
pub trait Plans: Send + Sync {
    /// The `PlanView` of `account` at `now`.
    fn plan(&self, directory: &Store, account: &str, now: u64) -> RelayResult<PlanView>;

    /// The `PlanView` of `account` at `now` read on `conn`, the open transaction of the
    /// directory, for a check that must hold at the commit of the change it guards (the
    /// `share` entry of section 16). `None`: this seam reads only through the store, and
    /// the caller keeps the answer of [`Plans::plan`] that it read before the transaction.
    fn plan_on(
        &self,
        _conn: &Connection,
        _account: &str,
        _now: u64,
    ) -> RelayResult<Option<PlanView>> {
        Ok(None)
    }

    /// The people (Family) or members (Team) that count for the store limit: 1 for
    /// Personal and without a plan.
    fn people(&self, _directory: &Store, _account: &str, _now: u64) -> RelayResult<u64> {
        Ok(1)
    }

    /// `DELETE /v1/account` cancels the subscription at once (connect-billing-v1 section
    /// 9). Returns whether one was canceled.
    fn cancel_for_deletion(
        &self,
        _directory: &Store,
        _account: &str,
        _now: u64,
    ) -> RelayResult<bool> {
        Ok(false)
    }

    /// What the plan of `account` gives for sharing (connect-share-v1 section 7): a Team
    /// member with an entitled plan has the Team limits; an account on another entitled
    /// plan the standard ones; an account without an entitled plan the standard ones too,
    /// and its code mails count in the share of the relay's mails for accounts without a
    /// plan (`Sharing::NoPlan`).
    fn sharing(&self, directory: &Store, account: &str, now: u64) -> RelayResult<Sharing> {
        let view = self.plan(directory, account, now)?;
        Ok(if !view.entitled {
            Sharing::NoPlan
        } else if view.plan.as_deref() == Some("team") {
            Sharing::Team
        } else {
            Sharing::Standard
        })
    }
}

/// The sharing limits of an account's plan (connect-share-v1 section 7). The numbers are
/// the relay's settings (`config::LinkSettings`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sharing {
    /// No entitled plan: the standard limits, and its code mails count in the share of
    /// the relay's mails for accounts without a plan.
    NoPlan,
    /// Personal or Family.
    Standard,
    /// A Team member.
    Team,
    /// A relay that you run yourself with open plans: no plan limit.
    Open,
}

/// The plans of a relay that you run yourself (`APASSY_RELAY_ACCOUNT_PLANS=open`, R0):
/// every account is entitled without Stripe, as Personal, and its sharing has no plan
/// limit. `Hub::open` installs it; the configuration refuses it beside Stripe and in
/// `connect` mode.
pub struct OpenPlans;

impl OpenPlans {
    /// The view of every account: Personal, active, entitled, nothing that ends.
    pub fn view() -> PlanView {
        PlanView {
            plan: Some("personal".to_string()),
            status: "active".to_string(),
            entitled: true,
            quantity: Some(1),
            ..PlanView::none()
        }
    }
}

impl Plans for OpenPlans {
    fn plan(&self, _directory: &Store, _account: &str, _now: u64) -> RelayResult<PlanView> {
        Ok(Self::view())
    }

    fn plan_on(
        &self,
        _conn: &Connection,
        _account: &str,
        _now: u64,
    ) -> RelayResult<Option<PlanView>> {
        Ok(Some(Self::view()))
    }

    fn sharing(&self, _directory: &Store, _account: &str, _now: u64) -> RelayResult<Sharing> {
        Ok(Sharing::Open)
    }
}

/// No account has a plan: every account is `none` (until billing, C2).
pub struct NoPlans;

impl Plans for NoPlans {
    fn plan(&self, _directory: &Store, _account: &str, _now: u64) -> RelayResult<PlanView> {
        Ok(PlanView::none())
    }
}

/// The groups of accounts (connect-billing-v1 section 6). Groups (C3) implement it;
/// [`Hub::set_groups`] installs it.
pub trait Groups: Send + Sync {
    /// The group of `account` for `GET /v1/account`, or `None`.
    fn group_of(
        &self,
        _directory: &Store,
        _account: &str,
        _now: u64,
    ) -> RelayResult<Option<AccountGroup>> {
        Ok(None)
    }

    /// Whether a device of `other` may be added to a vault store of `account`: both are
    /// active members of one group. Else the add is 403 `not_in_group`.
    fn share_group(
        &self,
        _directory: &Store,
        _account: &str,
        _other: &str,
        _now: u64,
    ) -> RelayResult<bool> {
        Ok(false)
    }

    /// [`Groups::share_group`] read on `conn`, the open transaction of the directory, for a
    /// check that must hold at the commit of the change it guards (the entries and share
    /// codes of section 16). `None`: this seam reads only through the store, and the caller
    /// keeps the answer of [`Groups::share_group`] that it read before the transaction.
    fn share_group_on(
        &self,
        _conn: &Connection,
        _account: &str,
        _other: &str,
        _now: u64,
    ) -> RelayResult<Option<bool>> {
        Ok(None)
    }

    /// Whether `DELETE /v1/account` is refused (409 `conflict`): an organizer or a Team
    /// owner with confirmed members.
    fn blocks_deletion(&self, _directory: &Store, _account: &str, _now: u64) -> RelayResult<bool> {
        Ok(false)
    }
}

/// No account is in a group (until groups, C3).
pub struct NoGroups;

impl Groups for NoGroups {}

// ---- Routes. ----

/// The account endpoints (connect-account-v1 section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountEndpoint {
    Create,
    Challenge,
    Token,
    Join,
    JoinCancel,
    Recover,
    WellKnown,
    View,
    /// `POST /v1/account/recovery`: a live device makes a new recovery code (section 9.1).
    RecoveryRotate,
    LoginPq,
    ListAuthority(u64),
    ListAuthorityGet(String, u64),
    ListAuthorityReset(String, u64),
    ListAuthorityInstall,
    ListAuthorityStage,
    Delete,
    Link,
    Pending,
    Confirm(u64),
    Refuse(u64),
    Revoke(String),
    VaultCreate,
    VaultList,
    StoreDeviceAdd(TeamId),
    VaultDelete(TeamId),
    Entitlement,
    /// `POST /v1/account/list` and `/v1/account/peers/…` (section 16, `server::peers`).
    Peers(crate::server::peers::PeerEndpoint),
    // connect-billing-v1 (docs/SPEC.md section 34).
    Plan,
    Checkout,
    Portal,
    /// `/v1/account/group/…` (connect-billing-v1 section 6, `server::group`).
    Group(crate::server::group::GroupEndpoint),
    /// `/v1/account/links` and below (connect-share-v1 section 4, `server::links`).
    Links(crate::server::links::AccountLinkEndpoint),
}

/// True for a path of this contract: `/v1/account` and below, and the well-known document.
pub fn is_account_path(path: &str) -> bool {
    path == "/v1/account" || path.starts_with("/v1/account/") || path == WELL_KNOWN_PATH
}

/// The need and the endpoint of an account path: `Need::Edge` (no `Authorization`) or
/// `Need::Account` (an account token). 404 `not_found` for an unknown path, 405 for a
/// known path with another method.
pub fn route(method: &str, path: &str) -> RelayResult<(Need, AccountEndpoint)> {
    use AccountEndpoint::*;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let authority_after = || -> RelayResult<u64> {
        if query.is_empty() {
            return Ok(0);
        }
        let value = query
            .strip_prefix("after=")
            .ok_or_else(|| RelayError::invalid("Only after is accepted for authority pages."))?;
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(RelayError::invalid("Invalid authority page cursor."));
        }
        value
            .parse()
            .map_err(|_| RelayError::invalid("Invalid authority page cursor."))
    };
    let not_found = || RelayError::new(codes::NOT_FOUND, "No such path.");
    let wrong_method = || {
        RelayError::new(
            codes::METHOD_NOT_ALLOWED,
            "This path does not allow this method.",
        )
    };
    let pick = |choices: Vec<(&str, Need, AccountEndpoint)>| {
        choices
            .into_iter()
            .find(|(m, _, _)| *m == method)
            .map(|(_, need, endpoint)| (need, endpoint))
            .ok_or_else(wrong_method)
    };
    if path == WELL_KNOWN_PATH {
        return pick(vec![("GET", Need::Edge, WellKnown)]);
    }
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let id = |text: &str| text.parse::<u64>().map_err(|_| not_found());
    match segments.as_slice() {
        ["v1", "account"] => pick(vec![
            ("POST", Need::Edge, Create),
            ("GET", Need::Account, View),
            ("DELETE", Need::Account, Delete),
        ]),
        ["v1", "account", "challenge"] => pick(vec![("POST", Need::Edge, Challenge)]),
        ["v1", "account", "token"] => pick(vec![("POST", Need::Edge, Token)]),
        ["v1", "account", "recover"] => pick(vec![("POST", Need::Edge, Recover)]),
        ["v1", "account", "list-authority"] => pick(vec![
            ("GET", Need::Account, ListAuthority(authority_after()?)),
            ("POST", Need::Account, ListAuthorityInstall),
            ("PUT", Need::Account, ListAuthorityStage),
        ]),
        ["v1", "account", "list-authority", account, "reset"] if is_connect_id(account, "acc_") => {
            pick(vec![(
                "GET",
                Need::Edge,
                ListAuthorityReset((*account).to_owned(), authority_after()?),
            )])
        }
        ["v1", "account", "list-authority", account] if is_connect_id(account, "acc_") => {
            pick(vec![(
                "GET",
                Need::Edge,
                ListAuthorityGet((*account).to_owned(), authority_after()?),
            )])
        }
        ["v1", "account", "login-pq"] => pick(vec![("POST", Need::Account, LoginPq)]),
        ["v1", "account", "recovery"] => pick(vec![("POST", Need::Account, RecoveryRotate)]),
        ["v1", "account", "entitlement"] => pick(vec![("GET", Need::Account, Entitlement)]),
        ["v1", "account", "plan"] => pick(vec![("GET", Need::Account, Plan)]),
        ["v1", "account", "checkout"] => pick(vec![("POST", Need::Account, Checkout)]),
        ["v1", "account", "portal"] => pick(vec![("POST", Need::Account, Portal)]),
        ["v1", "account", "links", rest @ ..] => {
            let endpoint = crate::server::links::account_route(method, rest)?;
            Ok((Need::Account, Links(endpoint)))
        }
        ["v1", "account", "group", rest @ ..] => {
            let (need, endpoint) = crate::server::group::route(method, rest)?;
            Ok((need, Group(endpoint)))
        }
        ["v1", "account", "list"] | ["v1", "account", "peers", ..] => {
            let endpoint = crate::server::peers::route(method, &segments[2..])?;
            Ok((Need::Account, Peers(endpoint)))
        }
        ["v1", "account", "devices", "link"] => pick(vec![("POST", Need::Account, Link)]),
        ["v1", "account", "devices", "pending"] => pick(vec![("GET", Need::Account, Pending)]),
        ["v1", "account", "devices", "join"] => pick(vec![("POST", Need::Edge, Join)]),
        ["v1", "account", "devices", "join", "cancel"] => {
            pick(vec![("POST", Need::Edge, JoinCancel)])
        }
        ["v1", "account", "devices", "pending", n, "confirm"] => {
            pick(vec![("POST", Need::Account, Confirm(id(n)?))])
        }
        ["v1", "account", "devices", "pending", n, "refuse"] => {
            pick(vec![("POST", Need::Account, Refuse(id(n)?))])
        }
        ["v1", "account", "devices", device] if is_connect_id(device, "dev_") => pick(vec![(
            "DELETE",
            Need::Account,
            Revoke((*device).to_string()),
        )]),
        ["v1", "account", "vaults"] => pick(vec![
            ("POST", Need::Account, VaultCreate),
            ("GET", Need::Account, VaultList),
        ]),
        ["v1", "account", "vaults", team, "devices"] => {
            let team = TeamId::parse(team).ok_or_else(not_found)?;
            pick(vec![("POST", Need::Account, StoreDeviceAdd(team))])
        }
        ["v1", "account", "vaults", team] => {
            let team = TeamId::parse(team).ok_or_else(not_found)?;
            pick(vec![("DELETE", Need::Account, VaultDelete(team))])
        }
        _ => Err(not_found()),
    }
}

// ---- Errors. ----

pub(crate) fn forbidden(message: &str) -> RelayError {
    RelayError::new(codes::FORBIDDEN, message)
}

pub(crate) fn conflict(message: &str) -> RelayError {
    RelayError::new(codes::CONFLICT, message)
}

pub(crate) fn plan_required() -> RelayError {
    RelayError::new(
        codes::PLAN_REQUIRED,
        "This account is not on Apassy Connect.",
    )
}

pub(crate) fn account_limit(message: &str) -> RelayError {
    RelayError::new(codes::ACCOUNT_LIMIT, message)
}

pub(crate) fn not_in_group() -> RelayError {
    RelayError::new(
        codes::NOT_IN_GROUP,
        "That device belongs to an account outside your family or team.",
    )
}

/// 403 `account_required`: a route of Connect that needs an account token, called with a
/// relay-sync team token (a token of a revoked device is 401 `unauthenticated`).
pub fn account_required() -> RelayError {
    RelayError::new(
        codes::ACCOUNT_REQUIRED,
        "This route needs an Apassy Connect account device.",
    )
}

fn random_source() -> RelayError {
    RelayError::internal("The system has no random source.")
}

pub(crate) fn busy(message: &str) -> RelayError {
    RelayError::new(codes::BUSY, message)
}

// ---- Values. ----

/// A new id: `prefix` and 10 random characters of `a-z2-7`.
fn new_id(prefix: &str) -> RelayResult<String> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut bytes = [0u8; 10];
    getrandom::fill(&mut bytes).map_err(|_| random_source())?;
    let mut text = String::with_capacity(prefix.len() + 10);
    text.push_str(prefix);
    for byte in bytes {
        text.push(char::from(ALPHABET[usize::from(byte & 31)]));
    }
    Ok(text)
}

/// A person's name or a device name in its canonical form ([`device::canonical_name`]):
/// trimmed, 1 to 64 bytes of UTF-8, no control character, not `-`.
fn checked_name(text: &str, what: &str) -> RelayResult<String> {
    device::canonical_name(text)
        .map(str::to_string)
        .ok_or_else(|| {
            RelayError::invalid(format!(
                "The {what} is 1 to 64 bytes with no control character, and not “-”."
            ))
        })
}

/// A vault name: trimmed, 1 to 64 bytes of UTF-8 without a control character. It is
/// signed into no message, so `-` is a vault name too.
fn checked_vault_name(text: &str) -> RelayResult<String> {
    let text = text.trim();
    if text.is_empty()
        || text.len() > crate::api::MAX_NAME_BYTES
        || text.chars().any(char::is_control)
    {
        return Err(RelayError::invalid(
            "The vault name is 1 to 64 bytes with no control character.",
        ));
    }
    Ok(text.to_string())
}

/// A vault id: a UUID of 36 lowercase characters.
fn valid_vault_id(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

/// A link hash: b64u of 32 bytes, 43 characters.
pub(crate) fn valid_link_hash(text: &str) -> bool {
    text.len() == 43 && decode_b64(text, 32).is_ok_and(|bytes| bytes.len() == 32)
}

/// The public key of a request: b64u of a P-256 point (65 bytes). 400 otherwise.
pub(crate) fn public_key_of(text: &str) -> RelayResult<[u8; device::PUBLIC_KEY_BYTES]> {
    device::decode_public_key(text)
        .map_err(|_| RelayError::invalid("The public key is not a P-256 key."))
}

pub(crate) fn signature_of(text: &str) -> RelayResult<Vec<u8>> {
    decode_b64(text, device::MAX_SIGNATURE_BYTES)
        .map_err(|_| RelayError::invalid("The signature is not valid."))
}

/// The SHA-256 of a public key: `account_key` and the nonces keep keys by it.
fn key_hash(public_key: &[u8]) -> [u8; 32] {
    Sha256::digest(public_key).into()
}

/// The SHA-256 of a request body as Connect parsed it: the same body again has the same
/// hash.
pub(crate) fn body_hash<T: Serialize>(body: &T) -> RelayResult<[u8; 32]> {
    let bytes =
        serde_json::to_vec(body).map_err(|_| RelayError::internal("A body cannot be written."))?;
    Ok(Sha256::digest(bytes).into())
}

/// A strict request body: unknown, duplicate, and missing fields are 400.
pub(crate) fn strict<T: DeserializeOwned>(body: &[u8]) -> RelayResult<T> {
    serde_json::from_slice(body)
        .map_err(|_| RelayError::invalid("The request body does not match the contract."))
}

/// An empty body or `{}`: the DELETE routes without a body.
pub(crate) fn no_body(body: &[u8]) -> RelayResult<()> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    strict::<EmptyRequest>(body).map(drop)
}

pub(crate) fn to_value<T: Serialize>(value: &T) -> RelayResult<Value> {
    serde_json::to_value(value).map_err(|_| RelayError::internal("The answer cannot be written."))
}

/// The hour of `now`: `last_seen_at` is kept rounded down to it.
fn hour(now: u64) -> u64 {
    now - now % 3600
}

pub(crate) fn actor(account: &str) -> String {
    format!("account:{account}")
}

// ---- In-memory sign-in state. ----

struct Token {
    pq_key_hash: Option<[u8; 32]>,
    account: String,
    device: String,
    expires_at: u64,
}

/// The caps of the sign-in tables (`MAX_TOKENS`, `MAX_USED_NONCES`,
/// `USED_NONCES_PER_KEY`); a unit test lowers them.
#[derive(Debug, Clone, Copy)]
struct Caps {
    tokens: usize,
    used_nonces: usize,
    used_per_key: usize,
}

const CAPS: Caps = Caps {
    tokens: MAX_TOKENS,
    used_nonces: MAX_USED_NONCES,
    used_per_key: USED_NONCES_PER_KEY,
};

/// The clock of the sign-in nonces: Unix seconds that follow the wall clock forward and
/// never go back. A nonce carries its expiry on this clock, and a used nonce stays in the
/// table until this clock passes it, so a wall clock that is set back never makes a used
/// nonce valid again.
#[derive(Default)]
pub(crate) struct NonceClock {
    /// The last wall time seen, and this clock at that moment.
    last_wall: u64,
    now: u64,
}

impl NonceClock {
    /// This clock at the wall time `wall`: the steps forward of the wall clock count,
    /// its steps back do not.
    pub(crate) fn tick(&mut self, wall: u64) -> u64 {
        if self.now == 0 {
            self.now = wall;
        } else if wall > self.last_wall {
            self.now = self.now.saturating_add(wall - self.last_wall);
        }
        self.last_wall = wall;
        self.now
    }
}

/// A nonce that granted a sign-in: its expiry on the nonce clock and the key it was for.
#[derive(Debug, Clone, Copy)]
struct UsedNonce {
    expires_at: u64,
    key: [u8; 32],
}

#[derive(Default)]
struct AuthState {
    tokens: HashMap<TokenHash, Token>,
    token_order: VecDeque<TokenHash>,
    /// The nonces that granted a sign-in, until they expire on the nonce clock: each grants
    /// one.
    used: HashMap<[u8; device::NONCE_BYTES], UsedNonce>,
    /// How many of `used` each key holds (`USED_NONCES_PER_KEY`).
    used_by_key: HashMap<[u8; 32], usize>,
    clock: NonceClock,
}

impl AuthState {
    /// Drops the tokens expired at the wall time `now` and the used nonces expired on the
    /// nonce clock `clock`.
    fn purge(&mut self, now: u64, clock: u64) {
        self.tokens.retain(|_, token| token.expires_at > now);
        let by_key = &mut self.used_by_key;
        self.used.retain(|_, used| {
            let keep = used.expires_at > clock;
            if !keep && let Some(count) = by_key.get_mut(&used.key) {
                *count = count.saturating_sub(1);
            }
            keep
        });
        self.used_by_key.retain(|_, count| *count > 0);
        let tokens = &self.tokens;
        self.token_order.retain(|hash| tokens.contains_key(hash));
    }

    /// The last step of a sign-in, under the lock: a used nonce is 401; a key that used
    /// `USED_NONCES_PER_KEY` nonces of the last minute is 429 `rate_limited` for that key
    /// only; a full table is 503 `busy`; both leave the nonce unused. Else the nonce is
    /// used (until it expires) and the token is kept. The device's oldest token goes when
    /// it holds `TOKENS_PER_DEVICE`. `nonce` is the nonce, its expiry on the nonce clock,
    /// and the SHA-256 of its key; `clock` is the nonce clock now.
    fn grant(
        &mut self,
        nonce: ([u8; device::NONCE_BYTES], u64, [u8; 32]),
        hash: TokenHash,
        token: Token,
        (now, clock): (u64, u64),
        caps: Caps,
    ) -> RelayResult<()> {
        self.purge(now, clock);
        if self.used.contains_key(&nonce.0) {
            return Err(RelayError::unauthenticated());
        }
        if self.used_by_key.get(&nonce.2).copied().unwrap_or(0) >= caps.used_per_key {
            return Err(RelayError::new(
                codes::RATE_LIMITED,
                "This device signed in too often. Try again in a minute.",
            ));
        }
        let held = self
            .tokens
            .values()
            .filter(|entry| entry.device == token.device)
            .count();
        let at_device_cap = held >= TOKENS_PER_DEVICE;
        if (!at_device_cap && self.tokens.len() >= caps.tokens)
            || self.used.len() >= caps.used_nonces
        {
            return Err(busy("The relay holds too many sign-ins. Try again later."));
        }
        if at_device_cap
            && let Some(oldest) = self
                .token_order
                .iter()
                .find(|hash| {
                    self.tokens
                        .get(*hash)
                        .is_some_and(|entry| entry.device == token.device)
                })
                .copied()
        {
            self.tokens.remove(&oldest);
            self.token_order.retain(|hash| *hash != oldest);
        }
        self.used.insert(
            nonce.0,
            UsedNonce {
                expires_at: nonce.1,
                key: nonce.2,
            },
        );
        *self.used_by_key.entry(nonce.2).or_insert(0) += 1;
        self.token_order.push_back(hash);
        self.tokens.insert(hash, token);
        Ok(())
    }

    /// Drops every token of `device`.
    fn drop_device(&mut self, device: &str) {
        self.tokens.retain(|_, token| token.device != device);
        let tokens = &self.tokens;
        self.token_order.retain(|hash| tokens.contains_key(hash));
    }

    /// Drops every token of `account`.
    fn drop_account(&mut self, account: &str) {
        self.tokens.retain(|_, token| token.account != account);
        let tokens = &self.tokens;
        self.token_order.retain(|hash| tokens.contains_key(hash));
    }
}

/// The failed recoveries of the last hour, in memory only, apart from the sign-in state:
/// of each account id, existing or not, in one table (so no state of the tables answers
/// a known id and an unknown one apart), and of each proven client prefix (by its HMAC
/// under a salt of this process, never as text).
#[derive(Default)]
struct RecoveryState {
    ids: HashMap<String, (u64, u32)>,
    prefixes: HashMap<[u8; 32], (u64, u32)>,
}

/// The account id of a failed recovery: an existing account, or an id that names none.
#[derive(Debug, Clone, Copy)]
enum Tried<'a> {
    Known(&'a str),
    Unknown(&'a str),
}

impl RecoveryState {
    fn purge(&mut self, now: u64) {
        self.ids
            .retain(|_, (start, _)| now < start.saturating_add(3600));
        self.prefixes
            .retain(|_, (start, _)| now < start.saturating_add(3600));
    }

    /// Counts one failed recovery of the id `tried`: a wrong recovery signature of an
    /// existing account (`Tried::Known`) or a recovery of an id that names no account
    /// (`Tried::Unknown`), both in the one table of ids, and of the client prefix. Both
    /// kinds have the same rule and the same answers in every state of the tables: only a
    /// failure is ever counted or limited (a valid recovery signature never comes here); 429
    /// `rate_limited` when the id or the source already failed too often this hour (nothing
    /// more is counted); a new entry in a full table is 503 `busy`, and nothing is counted.
    /// Else the failure counts, and the answer stays the caller's 403.
    fn fail(
        &mut self,
        tried: Tried<'_>,
        prefix: &[u8; 32],
        now: u64,
        cap: usize,
    ) -> RelayResult<()> {
        self.purge(now);
        let table = &mut self.ids;
        let (Tried::Known(id) | Tried::Unknown(id)) = tried;
        let id_tries = table.get(id).map_or(0, |(_, count)| *count);
        let prefix_tries = self.prefixes.get(prefix).map_or(0, |(_, count)| *count);
        if id_tries >= RECOVERY_TRIES_PER_HOUR || prefix_tries >= RECOVERY_PREFIX_TRIES_PER_HOUR {
            return Err(RelayError::new(
                codes::RATE_LIMITED,
                "Too many recovery tries for this account. Try again in an hour.",
            ));
        }
        if (!table.contains_key(id) && table.len() >= cap)
            || (!self.prefixes.contains_key(prefix) && self.prefixes.len() >= cap)
        {
            return Err(busy(
                "Connect holds too many recovery tries. Try again later.",
            ));
        }
        table.entry(id.to_string()).or_insert((now, 0)).1 += 1;
        self.prefixes.entry(*prefix).or_insert((now, 0)).1 += 1;
        Ok(())
    }
}

/// The account state of a relay: the sign-in state in memory, the recovery tries, the
/// keys of this process (nonce MAC and prefix salt), the seams of billing and groups, and
/// the entitlement signer. One for each `Hub`.
pub struct Accounts {
    state: Mutex<AuthState>,
    recovery: Mutex<RecoveryState>,
    recovery_cleanup: Mutex<()>,
    /// The MAC key of the sign-in nonces: 32 random bytes, made at start.
    nonce_key: hmac::Key,
    /// The salt of the client prefixes of the recovery tries.
    prefix_salt: hmac::Key,
    /// A recovery key of a random code of this process: a recovery of an unknown account
    /// verifies its signature with it, so it costs the work of a known one, and fails.
    stand_in_recovery_key: Vec<u8>,
    stand_in_legacy_recovery_key: Vec<u8>,
    /// The new accounts of each client prefix today.
    prefixes: PrefixLimiter,
    /// The requests of each device to the ceremony routes of section 16 and `POST
    /// /v1/account/list` (`peers::PeerCalls`).
    peer_calls: crate::server::peers::PeerCalls,
    /// The reads of other accounts' lists by each device (`peers::PeerCalls::reads`).
    peer_reads: crate::server::peers::PeerCalls,
    plans: RwLock<Arc<dyn Plans>>,
    groups: RwLock<Arc<dyn Groups>>,
    signer: Option<EntitlementSigner>,
    /// The time of the last pruning pass (`maintain`).
    pruned_at: AtomicU64,
}

fn random_key() -> RelayResult<hmac::Key> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| random_source())?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, bytes.as_slice()))
}

impl Accounts {
    /// The state of a relay with the signing key of its configuration (none: no token).
    pub fn new(signer: Option<EntitlementSigner>) -> RelayResult<Self> {
        Ok(Self {
            state: Mutex::new(AuthState::default()),
            recovery: Mutex::new(RecoveryState::default()),
            recovery_cleanup: Mutex::new(()),
            nonce_key: random_key()?,
            prefix_salt: random_key()?,
            stand_in_recovery_key: {
                let mut code = zeroize::Zeroizing::new([0u8; 32]);
                getrandom::fill(code.as_mut_slice()).map_err(|_| random_source())?;
                device::RecoveryKey::from_code(code.as_slice())
                    .map_err(|_| random_source())?
                    .public_key()
            },
            // Migration-only dummy: an unknown account still performs the work
            // of a submitted legacy proof without creating a legacy credential.
            stand_in_legacy_recovery_key: {
                let mut code = zeroize::Zeroizing::new([0u8; 16]);
                getrandom::fill(code.as_mut_slice()).map_err(|_| random_source())?;
                device::RecoveryKey::from_code(code.as_slice())
                    .map_err(|_| random_source())?
                    .public_key()
            },
            prefixes: PrefixLimiter::default(),
            peer_calls: crate::server::peers::PeerCalls::default(),
            peer_reads: crate::server::peers::PeerCalls::reads(),
            plans: RwLock::new(Arc::new(NoPlans)),
            groups: RwLock::new(Arc::new(NoGroups)),
            signer,
            pruned_at: AtomicU64::new(0),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, AuthState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The requests of each device to the ceremony routes of section 16 and `POST
    /// /v1/account/list`.
    pub fn peer_calls(&self) -> &crate::server::peers::PeerCalls {
        &self.peer_calls
    }

    /// The reads of other accounts' lists by each device (`GET
    /// /v1/account/peers/{account_id}`, `POST /v1/account/peers/lists`).
    pub fn peer_reads(&self) -> &crate::server::peers::PeerCalls {
        &self.peer_reads
    }

    fn recovery(&self) -> std::sync::MutexGuard<'_, RecoveryState> {
        self.recovery.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn plans(&self) -> Arc<dyn Plans> {
        self.plans
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn groups(&self) -> Arc<dyn Groups> {
        self.groups
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set_plans(&self, plans: Arc<dyn Plans>) {
        *self.plans.write().unwrap_or_else(PoisonError::into_inner) = plans;
    }

    pub fn set_groups(&self, groups: Arc<dyn Groups>) {
        *self.groups.write().unwrap_or_else(PoisonError::into_inner) = groups;
    }

    pub fn signer(&self) -> Option<&EntitlementSigner> {
        self.signer.as_ref()
    }

    /// The live account tokens in memory (for tests and the operator).
    pub fn live_tokens(&self, now: u64) -> usize {
        let mut state = self.state();
        let clock = state.clock.tick(now);
        state.purge(now, clock);
        state.tokens.len()
    }

    /// The nonce clock at the wall time `now` ([`NonceClock`]).
    fn nonce_clock(&self, now: u64) -> u64 {
        self.state().clock.tick(now)
    }

    /// The 16-byte MAC of a nonce: HMAC-SHA256 under the nonce key of
    /// `"apassy-connect nonce v1" 0x00 account 0x00 SHA-256(key) 0x00 random ‖ expiry`.
    fn nonce_mac(&self, account: &str, key: &[u8; 32], head: &[u8]) -> [u8; 16] {
        let mut context = hmac::Context::with_key(&self.nonce_key);
        for (index, part) in [
            NONCE_DOMAIN.as_bytes(),
            account.as_bytes(),
            key.as_slice(),
            head,
        ]
        .iter()
        .enumerate()
        {
            if index > 0 {
                context.update(&[0]);
            }
            context.update(part);
        }
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&context.sign().as_ref()[..16]);
        mac
    }

    /// A new nonce for the key `key` (its SHA-256) of `account`, valid until
    /// `expires_at` on the nonce clock: 12 random bytes, the expiry as a big-endian u32,
    /// and the MAC. Nothing is kept.
    fn new_nonce(&self, account: &str, key: &[u8; 32], expires_at: u64) -> RelayResult<String> {
        let expiry = u32::try_from(expires_at)
            .map_err(|_| RelayError::internal("The clock is past the nonce format."))?;
        let mut nonce = [0u8; device::NONCE_BYTES];
        getrandom::fill(&mut nonce[..12]).map_err(|_| random_source())?;
        nonce[12..16].copy_from_slice(&expiry.to_be_bytes());
        let mac = self.nonce_mac(account, key, &nonce[..16]);
        nonce[16..].copy_from_slice(&mac);
        Ok(encode_b64(&nonce))
    }

    /// The bytes and the expiry of a nonce of this process for `account` and `key`, not
    /// expired at `now` on the nonce clock; `None` for anything else.
    fn check_nonce(
        &self,
        text: &str,
        account: &str,
        key: &[u8; 32],
        now: u64,
    ) -> Option<([u8; device::NONCE_BYTES], u64)> {
        let bytes: [u8; device::NONCE_BYTES] = decode_b64(text, device::NONCE_BYTES)
            .ok()?
            .try_into()
            .ok()?;
        let mac = self.nonce_mac(account, key, &bytes[..16]);
        if !same_bytes(&mac, &bytes[16..]) {
            return None;
        }
        let expires_at = u64::from(u32::from_be_bytes(bytes[12..16].try_into().ok()?));
        (expires_at > now && expires_at <= now.saturating_add(NONCE_SECS))
            .then_some((bytes, expires_at))
    }

    /// The salted hash of a client prefix for the recovery tries.
    fn prefix_tag(&self, prefix: &str) -> [u8; 32] {
        let mut tag = [0u8; 32];
        tag.copy_from_slice(
            hmac::sign(&self.prefix_salt, checked_prefix(prefix).as_bytes()).as_ref(),
        );
        tag
    }
}

// ---- The caller. ----

/// The live account device of a request with an account token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCaller {
    pub account: String,
    pub device: String,
    pub public_key: Vec<u8>,
}

/// One live device of an account, from `relay.db`.
pub(crate) fn live_device(conn: &Connection, device: &str) -> RelayResult<Option<AccountCaller>> {
    conn.query_row(
        "SELECT d.account_id, d.public_key FROM account_device d JOIN account a ON a.id = d.account_id \
         WHERE d.id = ?1 AND d.revoked_at IS NULL",
        params![device],
        |row| {
            Ok(AccountCaller {
                account: row.get(0)?,
                device: device.to_string(),
                public_key: row.get(1)?,
            })
        },
    )
    .optional()
    .map_err(db)
}

/// The caller of an account token, for every route with `Need::Account` (also those of
/// billing, groups, and the tunnel): a well-formed token in memory, not expired, whose
/// device is live in `relay.db` now. A team token is 403 `account_required`; anything
/// else is 401 `unauthenticated`, one message for every cause. Marks the device seen
/// (rounded to the hour, at most one write an hour).
pub fn authenticate(hub: &Hub, token: Option<&str>, now: u64) -> RelayResult<AccountCaller> {
    let token = token.ok_or_else(RelayError::unauthenticated)?;
    let Some(account) = parse_account_token(token) else {
        if crate::secret::parse_token(token).is_some() {
            return Err(account_required());
        }
        return Err(RelayError::unauthenticated());
    };
    let hash = token_hash(token);
    let (device, pq_key_hash) = {
        let state = hub.accounts.state();
        match state.tokens.get(&hash) {
            Some(entry) if entry.expires_at > now && entry.account == account => {
                (entry.device.clone(), entry.pq_key_hash)
            }
            _ => return Err(RelayError::unauthenticated()),
        }
    };
    let caller = hub.directory.store.with(|conn| {
        let caller = live_device(conn, &device)?
            .filter(|caller| caller.account == account)
            .ok_or_else(RelayError::unauthenticated)?;
        if login_pq_key(conn, &device)?.as_deref().map(key_hash) != pq_key_hash {
            return Err(RelayError::unauthenticated());
        }
        conn.execute(
            "UPDATE account_device SET last_seen_at = ?2 WHERE id = ?1 \
             AND (last_seen_at IS NULL OR last_seen_at <> ?2)",
            params![device, to_i(hour(now))],
        )
        .map_err(db)?;
        Ok(caller)
    })?;
    Ok(caller)
}

// ---- Dispatch. ----

/// An edge endpoint: no `Authorization`. `prefix` is the client prefix that the Worker
/// proved (`connect::verified_prefix`, only for `POST /v1/account` and
/// `POST /v1/account/recover`), else `None`. A new account counts only for a proven
/// prefix (the Worker proves every call it forwards); a recovery without one counts as
/// `UNKNOWN_PREFIX`.
pub fn dispatch_edge(
    hub: &Hub,
    endpoint: &AccountEndpoint,
    body: &[u8],
    prefix: Option<&str>,
    now: u64,
) -> RelayResult<Value> {
    match endpoint {
        AccountEndpoint::Create => create(hub, body, prefix, now),
        AccountEndpoint::Challenge => challenge(hub, &strict(body)?, now),
        AccountEndpoint::Token => token(hub, &strict(body)?, now),
        AccountEndpoint::Join => join(hub, &strict(body)?, now),
        AccountEndpoint::JoinCancel => join_cancel(hub, &strict(body)?, now),
        AccountEndpoint::Recover => {
            recover(hub, &strict(body)?, prefix.unwrap_or(UNKNOWN_PREFIX), now)
        }
        AccountEndpoint::WellKnown => well_known(hub),
        AccountEndpoint::ListAuthorityGet(account, after) => {
            super::list_authority::get(hub, account, *after)
        }
        AccountEndpoint::ListAuthorityReset(account, after) => {
            super::list_authority::get_reset(hub, account, *after)
        }
        _ => Err(RelayError::internal("Not an edge endpoint.")),
    }
}

/// An endpoint with the account token of `caller`.
pub fn dispatch(
    hub: &Hub,
    caller: &AccountCaller,
    endpoint: &AccountEndpoint,
    body: &[u8],
    now: u64,
) -> RelayResult<Value> {
    match endpoint {
        AccountEndpoint::View => view(hub, caller, now),
        AccountEndpoint::Delete => {
            no_body(body)?;
            delete_account(hub, caller, now)
        }
        AccountEndpoint::ListAuthority(after) => {
            super::list_authority::get(hub, &caller.account, *after)
        }
        AccountEndpoint::ListAuthorityInstall => {
            super::list_authority::install(hub, caller, &strict(body)?)
        }
        AccountEndpoint::ListAuthorityStage => {
            super::list_authority::stage(hub, caller, &strict(body)?)
        }
        AccountEndpoint::LoginPq => enroll_login_pq(hub, caller, &strict(body)?, now),
        AccountEndpoint::RecoveryRotate => recovery_rotate(hub, caller, &strict(body)?, now),
        AccountEndpoint::Link => link(hub, caller, &strict(body)?, now),
        AccountEndpoint::Pending => pending(hub, caller, now),
        AccountEndpoint::Confirm(join_id) => confirm(hub, caller, *join_id, &strict(body)?, now),
        AccountEndpoint::Refuse(join_id) => {
            strict::<EmptyRequest>(body)?;
            refuse(hub, caller, *join_id, now)
        }
        AccountEndpoint::Revoke(device) => revoke(hub, caller, device, &strict(body)?, now),
        AccountEndpoint::VaultCreate => vault_create(hub, caller, &strict(body)?, now),
        AccountEndpoint::VaultList => vault_list(hub, caller),
        AccountEndpoint::StoreDeviceAdd(team) => {
            store_device_add(hub, caller, team, &strict(body)?, now)
        }
        AccountEndpoint::VaultDelete(team) => {
            no_body(body)?;
            vault_delete(hub, caller, team, now)
        }
        AccountEndpoint::Entitlement => entitlement(hub, caller, now),
        AccountEndpoint::Plan => to_value(&hub.accounts.plans().plan(
            &hub.directory.store,
            &caller.account,
            now,
        )?),
        AccountEndpoint::Checkout => {
            to_value(&billing(hub)?.checkout(&caller.account, body, now)?)
        }
        AccountEndpoint::Portal => to_value(&billing(hub)?.portal(&caller.account, body)?),
        AccountEndpoint::Group(endpoint) => {
            crate::server::group::dispatch(hub, caller, endpoint, body, now)
        }
        AccountEndpoint::Peers(endpoint) => {
            crate::server::peers::dispatch(hub, caller, endpoint, body, now)
        }
        AccountEndpoint::Links(endpoint) => {
            crate::server::links::dispatch(hub, caller, endpoint, body, now)
        }
        _ => Err(RelayError::internal("Not an account endpoint.")),
    }
}

/// The billing of this relay, or 503 `busy` when Stripe is not set up
/// (`STRIPE_SECRET_KEY_FILE`, `STRIPE_WEBHOOK_SECRET_FILE`).
pub(crate) fn billing(hub: &Hub) -> RelayResult<&crate::server::billing_store::ConnectBilling> {
    hub.billing
        .as_deref()
        .ok_or_else(|| busy("Billing is not set up on this relay."))
}

// ---- Account and sign-in (section 6). ----

/// The view of one device (live or not).
fn device_view(conn: &Connection, device: &str) -> RelayResult<AccountDevice> {
    conn.query_row(
        "SELECT id, name, platform, public_key, created_at, last_seen_at FROM account_device WHERE id = ?1",
        params![device],
        device_from_row,
    )
    .map_err(db)
}

fn device_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AccountDevice> {
    let platform: String = row.get(2)?;
    let key: Vec<u8> = row.get(3)?;
    Ok(AccountDevice {
        device_id: row.get(0)?,
        name: row.get(1)?,
        platform: Platform::parse(&platform).ok_or(rusqlite::Error::InvalidQuery)?,
        public_key: encode_b64(&key),
        created_at: to_u(row.get(4)?),
        last_seen_at: row.get::<_, Option<i64>>(5)?.map(|at| hour(to_u(at))),
    })
}

// ---- The signed device list (section 7.5). ----

/// The head of the device list of `account`: its version and list hash.
pub(crate) fn list_head(conn: &Connection, account: &str) -> RelayResult<(u64, String)> {
    conn.query_row(
        "SELECT version, hash FROM account_list WHERE account_id = ?1 ORDER BY version DESC LIMIT 1",
        params![account],
        |row| Ok((to_u(row.get(0)?), row.get(1)?)),
    )
    .optional()
    .map_err(db)?
    .ok_or_else(|| RelayError::internal("An account has no device list."))
}

/// The device list of `account`, from version 1, with the entries of section 16.
pub(crate) fn list_entries(conn: &Connection, account: &str) -> RelayResult<Vec<ListEntry>> {
    entries_of(conn, "account_list", account)
}

/// The last device list of `account` before its last recovery (`account_list_reset`),
/// empty for none (connect-account-v1 section 16.4).
pub(crate) fn reset_list_entries(conn: &Connection, account: &str) -> RelayResult<Vec<ListEntry>> {
    entries_of(conn, "account_list_reset", account)
}

/// The entries of `account` in the list table `table`, from version 1.
fn entries_of(conn: &Connection, table: &str, account: &str) -> RelayResult<Vec<ListEntry>> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT version, op, key, link_hash, name, by_key, signature, peer_account, peer_root, team_id \
             FROM {table} WHERE account_id = ?1 ORDER BY version"
        ))
        .map_err(db)?;
    let rows = statement
        .query_map(params![account], |row| {
            let op: String = row.get(1)?;
            let key: Option<Vec<u8>> = row.get(2)?;
            let by: Vec<u8> = row.get(5)?;
            let signature: Vec<u8> = row.get(6)?;
            let root: Option<Vec<u8>> = row.get(8)?;
            Ok(ListEntry {
                version: to_u(row.get(0)?),
                op: ListOp::parse(&op).ok_or(rusqlite::Error::InvalidQuery)?,
                key: key.as_deref().map(encode_b64),
                link_hash: row.get(3)?,
                name: row.get(4)?,
                by: encode_b64(&by),
                signature: Some(encode_b64(&signature)),
                account_id: row.get(7)?,
                root: root.as_deref().map(encode_b64),
                team_id: row.get(9)?,
            })
        })
        .map_err(db)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(db)
}

/// One new entry of a device list, before it is written: `name` is the device name of a
/// `root` or an `add` (`None` for a `remove`), `signature` the signature of `by` over its
/// message.
struct ListChange<'a> {
    op: ListOp,
    key: &'a [u8],
    link_hash: Option<&'a str>,
    name: Option<&'a str>,
    by: &'a [u8],
    signature: &'a [u8],
}

/// The `apassy-connect device-list v1` message of `change` as version `version` of the
/// list of `account`, after the entry whose hash is `previous` (`None` for version 1).
fn list_message(
    origin: &str,
    account: &str,
    version: u64,
    previous: Option<&str>,
    change: &ListChange<'_>,
) -> Vec<u8> {
    device::account_list_message(
        origin,
        account,
        version,
        previous.unwrap_or(device::LIST_NONE),
        change.op.as_str(),
        &encode_b64(change.key),
        change.link_hash.unwrap_or(device::LIST_NONE),
        change.name.unwrap_or(device::LIST_NONE),
        &encode_b64(change.by),
    )
}

/// The root entry (version 1) of a new list of `account` for the key `root` and its
/// device name, signed by that key (`statement`): 400 when the statement is not its
/// signature over the root message of this origin.
fn root_change<'a>(
    origin: &str,
    account: &str,
    root: &'a [u8],
    name: &'a str,
    statement: &'a [u8],
) -> RelayResult<ListChange<'a>> {
    let change = ListChange {
        op: ListOp::Root,
        key: root,
        link_hash: None,
        name: Some(name),
        by: root,
        signature: statement,
    };
    if !device::verify(
        root,
        &list_message(origin, account, 1, None, &change),
        statement,
    ) {
        return Err(RelayError::invalid(
            "The statement is not the signature of the key over the root entry of the device list. Nothing was made.",
        ));
    }
    Ok(change)
}

/// Writes `change` as version `version` of the list of `account`, after the entry whose
/// hash is `previous` (`None` for version 1), and answers its hash.
fn write_list_entry(
    conn: &Connection,
    origin: &str,
    account: &str,
    version: u64,
    previous: Option<&str>,
    change: &ListChange<'_>,
    now: u64,
) -> RelayResult<String> {
    let message = list_message(origin, account, version, previous, change);
    let hash = device::account_list_hash(&message);
    conn.execute(
        "INSERT INTO account_list (account_id, version, op, key, link_hash, name, by_key, signature, hash, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            account,
            to_i(version),
            change.op.as_str(),
            change.key,
            change.link_hash,
            change.name,
            change.by,
            change.signature,
            hash,
            to_i(now)
        ],
    )
    .map_err(db)?;
    Ok(hash)
}

/// A new device list of `account` with the checked root entry `root` (`root_change`) as
/// its version 1: at the account's creation and at a recovery, which drops the list
/// before, with the share marks of section 16 that name its versions. The list before a
/// recovery is kept as the account's list before its reset (`account_list_reset`, the last
/// one only): the other accounts of its stores verify it from the root that their lists
/// pinned for it then (connect-account-v1 section 16.4).
fn start_list(
    conn: &Connection,
    origin: &str,
    account: &str,
    root: &ListChange<'_>,
    now: u64,
) -> RelayResult<()> {
    let had_list: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM account_list WHERE account_id = ?1)",
            params![account],
            |row| row.get(0),
        )
        .map_err(db)?;
    if had_list {
        conn.execute(
            "DELETE FROM account_list_reset WHERE account_id = ?1",
            params![account],
        )
        .map_err(db)?;
        conn.execute(
            &format!(
                "INSERT INTO account_list_reset ({ACCOUNT_LIST_ENTRY_COLUMNS}) \
                 SELECT {ACCOUNT_LIST_ENTRY_COLUMNS} FROM account_list WHERE account_id = ?1"
            ),
            params![account],
        )
        .map_err(db)?;
    }
    for sql in [
        "DELETE FROM account_list WHERE account_id = ?1",
        "DELETE FROM account_share_void WHERE account_id = ?1",
        "DELETE FROM account_join_share WHERE account_id = ?1",
    ] {
        conn.execute(sql, params![account]).map_err(db)?;
    }
    write_list_entry(conn, origin, account, 1, None, root, now).map(drop)
}

/// The columns of a list entry in `account_list` and `account_list_reset`.
const ACCOUNT_LIST_ENTRY_COLUMNS: &str = "account_id, version, op, key, link_hash, name, by_key, \
     signature, hash, created_at, peer_account, peer_root, team_id";

/// The checks of every new entry of the list of `caller`'s account, inside the
/// transaction of the change: `version` must be the head's version and 1 (409 `conflict`
/// otherwise: the list moved, and the device signs again from the new head), the list must
/// have room (`MAX_LIST_ENTRIES` for any entry, `LAST_ADD_VERSION` for one that adds
/// something: 403 `account_limit`), and `by` must be a device of the list at its head.
/// Answers the hash of the head, which the entry names.
pub(crate) fn next_entry(
    conn: &Connection,
    caller: &AccountCaller,
    version: u64,
    op: ListOp,
    by: &[u8],
) -> RelayResult<String> {
    let (head, previous) = list_head(conn, &caller.account)?;
    if version != head.saturating_add(1) {
        return Err(conflict(
            "The device list changed. Read the account again and sign the new version.",
        ));
    }
    if version > MAX_LIST_ENTRIES {
        return Err(account_limit(
            "This account changed its devices too often. Recover the account to start a new device list.",
        ));
    }
    if op.adds() && version > LAST_ADD_VERSION {
        return Err(account_limit(
            "The device list of this account is nearly full, so nothing more can be added to it. Removing a device still works, and so does ending a share; a recovery starts a new device list.",
        ));
    }
    if key_last_op(conn, &caller.account, by)?.is_none_or(|op| op == ListOp::Remove.as_str()) {
        return Err(RelayError::unauthenticated());
    }
    Ok(previous)
}

/// The op of the last device entry of `account`'s list that names `key`.
fn key_last_op(conn: &Connection, account: &str, key: &[u8]) -> RelayResult<Option<String>> {
    conn.query_row(
        "SELECT op FROM account_list WHERE account_id = ?1 AND key = ?2 ORDER BY version DESC LIMIT 1",
        params![account, key],
        |row| row.get(0),
    )
    .optional()
    .map_err(db)
}

/// Appends a signed change of `caller` to the device list of its account, inside the
/// transaction of the change: the checks of `next_entry`, and the change's signature must
/// be the caller's over the entry's message with the head's hash (400 otherwise). Nothing
/// is written on a refusal.
fn append_signed(
    conn: &Connection,
    origin: &str,
    caller: &AccountCaller,
    version: u64,
    change: &ListChange<'_>,
    now: u64,
) -> RelayResult<()> {
    let previous = next_entry(conn, caller, version, change.op, change.by)?;
    // The list stays a list that every device verifies: the signer is a device of it, an
    // `add` names a key that was never in it, and a `remove` a key that is in it now.
    match (change.op, key_last_op(conn, &caller.account, change.key)?) {
        (ListOp::Add, None) => {}
        (ListOp::Add, Some(_)) => {
            return Err(conflict(
                "This key is or was a device of an account. Make a new key.",
            ));
        }
        (ListOp::Remove, Some(op)) if op != ListOp::Remove.as_str() => {}
        _ => return Err(RelayError::not_found("device")),
    }
    let message = list_message(origin, &caller.account, version, Some(&previous), change);
    if change.by != caller.public_key.as_slice()
        || !device::verify(&caller.public_key, &message, change.signature)
    {
        return Err(RelayError::invalid(
            "The statement is not the signature of this device over the next entry of the device list. Nothing changed.",
        ));
    }
    super::list_authority::consume(conn, origin, caller, version, &message)?;
    write_list_entry(
        conn,
        origin,
        &caller.account,
        version,
        Some(&previous),
        change,
        now,
    )
    .map(drop)
}

fn live_devices(conn: &Connection, account: &str) -> RelayResult<u64> {
    conn.query_row(
        "SELECT count(*) FROM account_device WHERE account_id = ?1 AND revoked_at IS NULL",
        params![account],
        |row| row.get::<_, i64>(0),
    )
    .map(to_u)
    .map_err(db)
}

/// True when `key` (its SHA-256) was ever the key of an account device.
fn key_used(conn: &Connection, key: &[u8; 32]) -> RelayResult<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM account_key WHERE key_hash = ?1)",
        params![key.as_slice()],
        |row| row.get(0),
    )
    .map_err(db)
}

/// True when `key` (its SHA-256) is or was a device of `account`: `account_key` keeps the
/// account after a revoke and after the account's deletion.
fn key_of_account(conn: &Connection, key: &[u8; 32], account: &str) -> RelayResult<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM account_key WHERE key_hash = ?1 AND account_id = ?2)",
        params![key.as_slice(), account],
        |row| row.get(0),
    )
    .map_err(db)
}

/// A new device row and its key in `account_key`, inside a transaction. `added_by` is the
/// confirming device, `None` for a root (the first device, or the device of a recovery).
/// The device list gets its entry from the caller.
fn insert_device(
    conn: &Connection,
    account: &str,
    name: &str,
    platform: Platform,
    public_key: &[u8],
    added_by: Option<&str>,
    now: u64,
) -> RelayResult<String> {
    if key_used(conn, &key_hash(public_key))? {
        return Err(conflict(
            "This key is or was a device of an account. Make a new key.",
        ));
    }
    let mut id = new_id("dev_")?;
    while conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM account_device WHERE id = ?1)",
            params![id],
            |row| row.get::<_, bool>(0),
        )
        .map_err(db)?
    {
        id = new_id("dev_")?;
    }
    conn.execute(
        "INSERT INTO account_device (id, account_id, name, platform, public_key, created_at, added_by) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, account, name, platform.as_str(), public_key, to_i(now), added_by],
    )
    .map_err(db)?;
    conn.execute(
        "INSERT INTO account_key (key_hash, account_id, created_at) VALUES (?1, ?2, ?3)",
        params![key_hash(public_key).as_slice(), account, to_i(now)],
    )
    .map_err(db)?;
    Ok(id)
}

/// 503 `busy` of `POST /v1/account` over the relay's caps.
fn accounts_full() -> RelayError {
    busy("Apassy Connect makes no new accounts now. Try again later.")
}

/// The caps of new accounts (`APASSY_RELAY_CONNECT_ACCOUNTS_PER_DAY`, `_MAX`): 503 `busy`
/// over either.
fn check_account_room(conn: &Connection, hub: &Hub, now: u64) -> RelayResult<()> {
    let settings = &hub.config.connect;
    if settings.accounts_per_day == 0 || settings.accounts_max == 0 {
        return Err(accounts_full());
    }
    let (today, held): (i64, i64) = conn
        .query_row(
            "SELECT (SELECT count(*) FROM account WHERE created_at > ?1), (SELECT count(*) FROM account)",
            params![to_i(now.saturating_sub(86_400))],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(db)?;
    if to_u(today) >= settings.accounts_per_day || to_u(held) >= settings.accounts_max {
        return Err(accounts_full());
    }
    Ok(())
}

/// What Connect knows of the key of a `POST /v1/account`.
enum EarlierCreate {
    /// The key was never a device.
    Fresh,
    /// The same body made the account of this key, whose device is live: its answer.
    Repeat(AccountCreated),
    /// The key is or was a device otherwise (another body, a revoked device, a deleted
    /// account): 409 `conflict`.
    KeyUsed,
}

/// The earlier creation of the same body and key, at any time while the device that it
/// made is live: a device repeats its pending creation until it has an answer, also after
/// a restart.
fn earlier_create(
    conn: &Connection,
    public_key: &[u8],
    hash: &[u8; 32],
) -> RelayResult<EarlierCreate> {
    if !key_used(conn, &key_hash(public_key))? {
        return Ok(EarlierCreate::Fresh);
    }
    let earlier: Option<(String, String, i64)> = conn
        .query_row(
            "SELECT a.id, d.id, a.created_at FROM account a JOIN account_device d ON d.account_id = a.id \
             WHERE d.public_key = ?1 AND a.create_hash = ?2 AND d.revoked_at IS NULL",
            params![public_key, hash.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(db)?;
    Ok(match earlier {
        Some((account_id, device_id, at)) => EarlierCreate::Repeat(AccountCreated {
            account_id,
            device_id,
            created_at: to_u(at),
        }),
        None => EarlierCreate::KeyUsed,
    })
}

fn key_used_error() -> RelayError {
    conflict("This key is or was a device of an account.")
}

/// 409 `account_id_taken`: the id is held, or was held, by an account. The device makes
/// a new id and signs again.
fn account_id_taken() -> RelayError {
    RelayError::new(
        codes::ACCOUNT_ID_TAKEN,
        "This account id is taken. Make a new id and sign again.",
    )
}

/// Whether an account ever had the id `account` (`account_id_used`, never deleted).
fn account_id_used(conn: &Connection, account: &str) -> RelayResult<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM account_id_used WHERE id = ?1) OR EXISTS(SELECT 1 FROM account WHERE id = ?1)",
        params![account],
        |row| row.get(0),
    )
    .map_err(db)
}

/// `POST /v1/account`: a new account with its first device, the account's root. The
/// account id is the device's (`account_id`); an id is used once: an id that an account
/// has or ever had is 409 `account_id_taken` (`account_id_used`, never deleted). The
/// signature over the `apassy-connect account v1` message of this origin proves the key
/// and binds the recovery key; the statement is the key's signature over the root entry
/// of the device list, with that id and the device name (400 otherwise, nothing made). A
/// key is a device of at most one account, ever (409 `conflict`); the same body again
/// answers the same result while the device that it made is live, and counts nothing.
/// Every other try counts for the proven client prefix, whatever its answer (also a body
/// that does not parse; 429 `rate_limited` over the day's cap), and new accounts have the
/// caps of the relay (503 `busy`).
fn create(hub: &Hub, body: &[u8], prefix: Option<&str>, now: u64) -> RelayResult<Value> {
    let request: RelayResult<AccountCreate> = strict(body);
    // A repeat of the same body: the same answer, before any count.
    if let Ok(request) = &request
        && let Ok(public_key) = public_key_of(&request.public_key)
    {
        let hash = body_hash(request)?;
        if let EarlierCreate::Repeat(earlier) = hub
            .directory
            .store
            .with(|conn| earlier_create(conn, &public_key, &hash))?
        {
            return to_value(&earlier);
        }
    }
    // Any other try counts for its prefix, whatever it answers below.
    let ticket = prefix
        .map(|prefix| {
            hub.accounts
                .prefixes
                .reserve(prefix, hub.config.connect.accounts_per_day, now)
                .map_err(|error| {
                    if error.code == codes::RATE_LIMITED {
                        RelayError::new(
                            codes::RATE_LIMITED,
                            "This network made its new accounts for today. Try again tomorrow.",
                        )
                    } else {
                        error
                    }
                })
        })
        .transpose()?;
    let answer = request.and_then(|request| {
        let hash = body_hash(&request)?;
        create_counted(hub, &request, &hash, now)
    });
    if let Some(ticket) = ticket {
        ticket.keep();
    }
    answer
}

/// The checks and the creation of [`create`] after its prefix counted the try.
fn create_counted(
    hub: &Hub,
    request: &AccountCreate,
    hash: &[u8; 32],
    now: u64,
) -> RelayResult<Value> {
    if !is_connect_id(&request.account_id, "acc_") {
        return Err(RelayError::invalid(
            "The account id is acc_ and 10 characters of a-z2-7.",
        ));
    }
    let name = checked_name(&request.name, "name")?;
    let device_name = checked_name(&request.device_name, "device name")?;
    let public_key = public_key_of(&request.public_key)?;
    let recovery_key = device::decode_recovery_key(&request.recovery_key).map_err(|_| {
        RelayError::invalid("The recovery key must use the versioned ML-DSA-65 profile.")
    })?;
    if !device::is_pq_recovery_key(&recovery_key) {
        return Err(RelayError::invalid(
            "New accounts require an ML-DSA-65 recovery key.",
        ));
    }
    let signature = signature_of(&request.signature)?;
    let statement = signature_of(&request.statement)?;
    use apassy::connect::device_key::{
        LOGIN_PQ_PUBLIC_BYTES, LOGIN_PQ_SIGNATURE_BYTES, login_pq_create_message, verify_login_pq,
    };
    let pq_public_text = request
        .login_pq_public_key
        .as_deref()
        .ok_or_else(|| RelayError::invalid("New accounts require an ML-DSA-65 login co-key."))?;
    let pq_public = decode_b64(pq_public_text, LOGIN_PQ_PUBLIC_BYTES)
        .map_err(|_| RelayError::invalid("Invalid login co-key."))?;
    if pq_public.len() != LOGIN_PQ_PUBLIC_BYTES {
        return Err(RelayError::invalid("Invalid login co-key."));
    }
    let pq_signature = decode_b64(
        request
            .login_pq_signature
            .as_deref()
            .ok_or_else(|| RelayError::invalid("New accounts require both login proofs."))?,
        LOGIN_PQ_SIGNATURE_BYTES,
    )
    .map_err(|_| RelayError::invalid("Invalid login co-proof."))?;
    let message = login_pq_create_message(
        &hub.config.public_url,
        &request.account_id,
        &name,
        &device_name,
        request.platform.as_str(),
        &request.public_key,
        &request.recovery_key,
        &request.statement,
        pq_public_text,
    );
    if !device::verify(&public_key, &message, &signature)
        || !verify_login_pq(&pq_public, &message, &pq_signature)
    {
        return Err(RelayError::invalid(
            "Both device keys must sign the fresh account transcript.",
        ));
    }
    let account = request.account_id.as_str();
    let root = root_change(
        &hub.config.public_url,
        account,
        &public_key,
        &device_name,
        &statement,
    )?;
    hub.directory.store.with(|conn| {
        if let EarlierCreate::KeyUsed = earlier_create(conn, &public_key, hash)? {
            return Err(key_used_error());
        }
        check_account_room(conn, hub, now)
    })?;
    let created = hub.directory.store.tx(|tx| {
        // Again under the lock: another request may have used the key, the id, or the
        // room.
        match earlier_create(tx, &public_key, hash)? {
            EarlierCreate::Repeat(earlier) => return Ok(earlier),
            EarlierCreate::KeyUsed => return Err(key_used_error()),
            EarlierCreate::Fresh => {}
        }
        if account_id_used(tx, account)? {
            return Err(account_id_taken());
        }
        check_account_room(tx, hub, now)?;
        tx.execute(
            "INSERT INTO account (id, name, created_at, recovery_key, create_hash) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![account, name, to_i(now), recovery_key.as_slice(), hash.as_slice()],
        )
        .map_err(db)?;
        tx.execute(
            "INSERT INTO account_id_used (id, created_at) VALUES (?1, ?2)",
            params![account, to_i(now)],
        )
        .map_err(db)?;
        let device = insert_device(tx, account, &device_name, request.platform, &public_key, None, now)?;
        tx.execute("INSERT INTO account_login_pq (device_id, public_key) VALUES (?1, ?2)",
            params![device, pq_public]).map_err(db)?;
        start_list(tx, &hub.config.public_url, account, &root, now)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(account),
            "account_created",
            None,
            &json!({"account_id": account, "device_id": device}),
        )?;
        Ok(AccountCreated {
            account_id: account.to_string(),
            device_id: device,
            created_at: now,
        })
    })?;
    to_value(&created)
}

/// `POST /v1/account/challenge`: a nonce for a key that is or was a device of the account
/// (live, revoked, or of the deleted account): the sign-in tells a removed device so. The
/// nonce is not stored, so a challenge never ends another one. A key whose join waits is
/// 403 `join_pending`; a key whose join was refused, cancelled, or expired is 403
/// `join_refused`; any other key is 401.
fn challenge(hub: &Hub, request: &AccountChallengeRequest, now: u64) -> RelayResult<Value> {
    if !is_connect_id(&request.account_id, "acc_") {
        return Err(RelayError::unauthenticated());
    }
    let public_key = public_key_of(&request.public_key)?;
    let key = key_hash(&public_key);
    let known = hub.directory.store.with(|conn| {
        if key_of_account(conn, &key, &request.account_id)? {
            return Ok(true);
        }
        let join: Option<(String, i64)> = conn
            .query_row(
                "SELECT state, expires_at FROM account_join WHERE account_id = ?1 AND public_key = ?2 ORDER BY id DESC LIMIT 1",
                params![request.account_id, public_key.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db)?;
        match join {
            Some((state, expires_at)) if state == "pending" && to_u(expires_at) > now => Err(
                RelayError::new(codes::JOIN_PENDING, "The other device has not confirmed yet."),
            ),
            Some((state, _)) if state != "confirmed" => Err(RelayError::new(
                codes::JOIN_REFUSED,
                "The other device refused, or the link expired.",
            )),
            _ => Ok(false),
        }
    })?;
    if !known {
        return Err(RelayError::unauthenticated());
    }
    let pq_device = hub.directory.store.with(|conn| {
        conn.query_row("SELECT d.id, p.public_key FROM account_device d JOIN account_login_pq p ON p.device_id = d.id WHERE d.account_id = ?1 AND d.public_key = ?2",
            params![request.account_id, public_key.as_slice()], |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)))
            .optional().map_err(db)
    })?;
    let nonce_key = login_nonce_key(
        &public_key,
        pq_device.as_ref().map(|(_, key)| key.as_slice()),
    );
    let expires_at = now.saturating_add(NONCE_SECS);
    let clock = hub.accounts.nonce_clock(now);
    let nonce = hub.accounts.new_nonce(
        &request.account_id,
        &nonce_key,
        clock.saturating_add(NONCE_SECS),
    )?;
    let login_pq = pq_device.map(|(device_id, key)| json!({"version": 2, "device_id": device_id, "public_key": encode_b64(&key)}));
    Ok(
        json!({"nonce": nonce, "expires_at": expires_at, "origin": hub.config.public_url, "login_pq": login_pq}),
    )
}

/// 403 `device_removed`: a valid signed sign-in of a key that was a device of the account
/// and is not live any more.
fn device_removed() -> RelayError {
    RelayError::new(
        codes::DEVICE_REMOVED,
        "This device was removed from its Apassy Connect account.",
    )
}

/// `POST /v1/account/token`: first the nonce (its MAC for this account and key, not
/// expired), the key, and the signature over the `apassy-connect sign-in v1` message of
/// this origin, the account, the key, and the nonce: any failure is the same 401 and uses
/// nothing. Then the device: live goes on; a key that was a device of the account is 403
/// `device_removed`; else 401. Last, under the lock: a used nonce is 401, a key with
/// `USED_NONCES_PER_KEY` used nonces 429, a full table 503 `busy`, both with the nonce
/// unused, else the nonce is used and the token kept. Nonces live on the nonce clock
/// ([`NonceClock`]).
fn token(hub: &Hub, request: &AccountTokenRequest, now: u64) -> RelayResult<Value> {
    let public_key = device::decode_public_key(&request.public_key)
        .map_err(|_| RelayError::unauthenticated())?;
    let legacy_hash = key_hash(&public_key);
    let clock = hub.accounts.nonce_clock(now);
    let signature = decode_b64(&request.signature, device::MAX_SIGNATURE_BYTES)
        .map_err(|_| RelayError::unauthenticated())?;
    let message = device::account_sign_in_message(
        &hub.config.public_url,
        &request.account_id,
        &request.public_key,
        &request.nonce,
    );
    if !device::verify(&public_key, &message, &signature) {
        return Err(RelayError::unauthenticated());
    }
    let (device, pq_key_hash, nonce, nonce_key) = hub.directory.store.tx(|tx| {
        let device: Option<(String, Option<i64>)> = tx.query_row(
            "SELECT id, revoked_at FROM account_device WHERE account_id = ?1 AND public_key = ?2",
            params![request.account_id, public_key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?))).optional().map_err(db)?;
        let Some((device, revoked_at)) = device else {
            hub.accounts.check_nonce(&request.nonce, &request.account_id, &legacy_hash, clock)
                .ok_or_else(RelayError::unauthenticated)?;
            return Err(if key_of_account(tx, &legacy_hash, &request.account_id)? { device_removed() }
                else { RelayError::unauthenticated() });
        };
        let pq = login_pq_key(tx, &device)?;
        let nonce_key = login_nonce_key(&public_key, pq.as_deref());
        let nonce = hub.accounts.check_nonce(&request.nonce, &request.account_id, &nonce_key, clock)
            .ok_or_else(RelayError::unauthenticated)?;
        if let Some(pq) = &pq {
            let proof = decode_b64(request.pq_signature.as_deref().ok_or_else(RelayError::unauthenticated)?,
                apassy::connect::device_key::LOGIN_PQ_SIGNATURE_BYTES).map_err(|_| RelayError::unauthenticated())?;
            let message = apassy::connect::device_key::login_pq_message(false, &hub.config.public_url,
                &request.account_id, &device, &request.public_key, &encode_b64(pq), &request.nonce);
            if !apassy::connect::device_key::verify_login_pq(pq, &message, &proof) {
                return Err(RelayError::unauthenticated());
            }
        } else if request.pq_signature.is_some() {
            return Err(RelayError::unauthenticated());
        }
        if revoked_at.is_some() { return Err(device_removed()); }
        tx.execute("UPDATE account_device SET last_seen_at = ?2 WHERE id = ?1", params![device, to_i(hour(now))]).map_err(db)?;
        Ok((device, pq.as_deref().map(key_hash), nonce, nonce_key))
    })?;
    let token = new_account_token(&request.account_id)?;
    let expires_at = now.saturating_add(TOKEN_SECS);
    hub.accounts.state().grant(
        (nonce.0, nonce.1, nonce_key),
        token_hash(token.expose()),
        Token {
            account: request.account_id.clone(),
            device: device.clone(),
            expires_at,
            pq_key_hash,
        },
        (now, clock),
        CAPS,
    )?;
    to_value(&AccountTokenRef {
        token: token.expose(),
        expires_at,
        account_id: &request.account_id,
        device_id: &device,
    })
}

fn login_pq_key(conn: &Connection, device: &str) -> RelayResult<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT public_key FROM account_login_pq WHERE device_id = ?1",
        params![device],
        |row| row.get(0),
    )
    .optional()
    .map_err(db)
}

/// The minimum changes the challenge MAC key context, invalidating all v1 nonces.
fn login_nonce_key(legacy: &[u8], pq: Option<&[u8]>) -> [u8; 32] {
    match pq {
        None => key_hash(legacy),
        Some(pq) => {
            let mut context = b"apassy-connect login-nonce v2 ML-DSA-65\0".to_vec();
            context.extend_from_slice(legacy);
            context.extend_from_slice(pq);
            key_hash(&context)
        }
    }
}

fn enroll_login_pq(
    hub: &Hub,
    caller: &AccountCaller,
    request: &crate::api::AccountLoginPq,
    now: u64,
) -> RelayResult<Value> {
    use apassy::connect::device_key::{
        LOGIN_PQ_PUBLIC_BYTES, LOGIN_PQ_SIGNATURE_BYTES, login_pq_message, verify_login_pq,
    };
    let pq = decode_b64(&request.public_key, LOGIN_PQ_PUBLIC_BYTES)
        .map_err(|_| RelayError::invalid("Invalid PQ login key."))?;
    if pq.len() != LOGIN_PQ_PUBLIC_BYTES {
        return Err(RelayError::invalid("Invalid PQ login key."));
    }
    let legacy_signature = signature_of(&request.signature)?;
    let pq_signature = decode_b64(&request.pq_signature, LOGIN_PQ_SIGNATURE_BYTES)
        .map_err(|_| RelayError::unauthenticated())?;
    let message = login_pq_message(
        true,
        &hub.config.public_url,
        &caller.account,
        &caller.device,
        &encode_b64(&caller.public_key),
        &request.public_key,
        &request.nonce,
    );
    if !device::verify(&caller.public_key, &message, &legacy_signature)
        || !verify_login_pq(&pq, &message, &pq_signature)
    {
        return Err(RelayError::unauthenticated());
    }
    let clock = hub.accounts.nonce_clock(now);
    hub.directory.store.tx(|tx| {
        let current = live_device(tx, &caller.device)?.ok_or_else(RelayError::unauthenticated)?;
        if current != *caller {
            return Err(RelayError::unauthenticated());
        }
        let existing = login_pq_key(tx, &caller.device)?;
        if existing.as_ref().is_some_and(|held| held != &pq) {
            return Err(conflict(
                "This device already has a different PQ login key. It cannot be rebound.",
            ));
        }
        let nonce_key = login_nonce_key(&caller.public_key, existing.as_deref());
        hub.accounts
            .check_nonce(&request.nonce, &caller.account, &nonce_key, clock)
            .ok_or_else(RelayError::unauthenticated)?;
        if existing.is_none() {
            tx.execute(
                "INSERT INTO account_login_pq (device_id, public_key) VALUES (?1, ?2)",
                params![caller.device, pq],
            )
            .map_err(db)?;
        }
        Ok(())
    })?;
    // Persisted comparison in authenticate also defeats a v1 grant racing this purge.
    hub.accounts
        .state()
        .tokens
        .retain(|_, token| token.device != caller.device || token.pq_key_hash.is_some());
    Ok(
        json!({"account_id":caller.account,"device_id":caller.device,"public_key":request.public_key,"version":2}),
    )
}

/// `GET /v1/account`: the live devices and the signed device list.
fn view(hub: &Hub, caller: &AccountCaller, now: u64) -> RelayResult<Value> {
    let plan = hub
        .accounts
        .plans()
        .plan(&hub.directory.store, &caller.account, now)?;
    let group = hub
        .accounts
        .groups()
        .group_of(&hub.directory.store, &caller.account, now)?;
    let view = hub.directory.store.with(|conn| {
        #[allow(clippy::type_complexity)]
        let (name, email, created_at, recovery_key, rotated_at, rotated_by): (
            String,
            Option<String>,
            i64,
            Vec<u8>,
            Option<i64>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT name, email, created_at, recovery_key, recovery_rotated_at, recovery_rotated_by \
                 FROM account WHERE id = ?1",
                params![caller.account],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .map_err(db)?;
        let mut statement = conn
            .prepare(
                "SELECT id FROM account_device WHERE account_id = ?1 AND revoked_at IS NULL ORDER BY created_at, id",
            )
            .map_err(db)?;
        let ids = statement
            .query_map(params![caller.account], |row| row.get::<_, String>(0))
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        let devices = ids
            .iter()
            .map(|id| device_view(conn, id))
            .collect::<RelayResult<Vec<_>>>()?;
        Ok(AccountView {
            account_id: caller.account.clone(),
            name,
            email,
            created_at: to_u(created_at),
            plan,
            devices,
            group,
            device_list: list_entries(conn, &caller.account)?,
            recovery_key: encode_b64(&recovery_key),
            // Both or neither: a key of a directory file from before the device column
            // has a time and no device, and shows as the key of the creation.
            recovery_rotated_at: rotated_at.filter(|_| rotated_by.is_some()).map(to_u),
            recovery_rotated_by: rotated_by,
        })
    })?;
    to_value(&view)
}

/// `DELETE /v1/account`: the subscription is canceled (billing), every vault store of the
/// account is deleted, and then in one transaction its devices leave every other store
/// (their map rows go with a waiting removal for each store file, applied after the
/// commit) and its devices, links, joins, nodes, and grants go. The keys stay used
/// (`account_key`). The brain gets `forget`.
fn delete_account(hub: &Hub, caller: &AccountCaller, now: u64) -> RelayResult<Value> {
    if hub
        .accounts
        .groups()
        .blocks_deletion(&hub.directory.store, &caller.account, now)?
    {
        return Err(conflict(
            "Remove the members of your family or team before you delete the account.",
        ));
    }
    let canceled =
        hub.accounts
            .plans()
            .cancel_for_deletion(&hub.directory.store, &caller.account, now)?;
    let deleted_stores = delete_stores_of(hub, &caller.account, now)?;
    let removals = hub.directory.store.tx(|tx| {
        // Its devices leave the stores of other accounts in this transaction.
        let removals = leave_other_stores(tx, &caller.account, now)?;
        let devices = removals.len() as u64;
        tx.execute(
            "DELETE FROM tunnel_grant WHERE account_id = ?1 OR node_id IN (SELECT id FROM tunnel_node WHERE account_id = ?1)",
            params![caller.account],
        )
        .map_err(db)?;
        tx.execute("DELETE FROM tunnel_node WHERE account_id = ?1", params![caller.account])
            .map_err(db)?;
        tx.execute(
            "UPDATE stripe_customer SET email = NULL WHERE account_id = ?1",
            params![caller.account],
        )
        .map_err(db)?;
        // Its group rows (a member's membership; an owner's group without confirmed
        // members, with its pending members and invites).
        crate::server::group::forget_account(tx, &caller.account)?;
        // The void marks that name it in other lists (its own go with its list).
        tx.execute(
            "DELETE FROM account_share_void WHERE account_id = ?1 OR peer_account = ?1",
            params![caller.account],
        )
        .map_err(db)?;
        // The links, the joins, and the devices go with the account (ON DELETE CASCADE).
        tx.execute("DELETE FROM account WHERE id = ?1", params![caller.account])
            .map_err(db)?;
        enqueue_brain(tx, "forget", &caller.account, now)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "account_deleted",
            None,
            &json!({"account_id": caller.account, "deleted_stores": deleted_stores,
                    "devices": devices, "subscription_canceled": canceled}),
        )?;
        Ok(removals)
    })?;
    hub.accounts.state().drop_account(&caller.account);
    // Its public links, in `links.db` (connect-share-v1 section 1). A failure here leaves
    // them to the maintenance pass, which deletes the links of every account that is gone.
    if let Some(links) = hub.links()
        && links.delete_account(&caller.account).is_err()
    {
        eprintln!(
            "apassy-relay: the public links of a deleted account wait for the maintenance pass"
        );
    }
    hub.apply_removals(&removals, now);
    crate::server::tunnel_routes::account_deleted(hub, &caller.account);
    to_value(&AccountDeleted {
        account_id: caller.account.clone(),
        deleted_stores,
        subscription_canceled: canceled,
    })
}

/// An I-4 event for the bouncer brain (connect-account-v1 section 11), kept until a later
/// unit delivers it (`done_at`) and for 90 days after that.
fn enqueue_brain(conn: &Connection, kind: &str, subject: &str, now: u64) -> RelayResult<()> {
    conn.execute(
        "INSERT INTO brain_event (kind, subject, created_at, next_at) VALUES (?1, ?2, ?3, ?3)",
        params![kind, subject, to_i(now)],
    )
    .map_err(db)?;
    Ok(())
}

// ---- Account devices (section 7). ----

/// `POST /v1/account/devices/link`: a one-use link of 10 minutes for the hash of a code
/// that the calling device made and keeps.
fn link(
    hub: &Hub,
    caller: &AccountCaller,
    request: &AccountLinkRequest,
    now: u64,
) -> RelayResult<Value> {
    if !valid_link_hash(&request.link_hash) {
        return Err(RelayError::invalid("The link hash is b64u of 32 bytes."));
    }
    let expires_at = now.saturating_add(LINK_SECS);
    let link_id = hub.directory.store.tx(|tx| {
        let open: i64 = tx
            .query_row(
                "SELECT count(*) FROM account_link WHERE device_id = ?1 AND used_at IS NULL AND expires_at > ?2",
                params![caller.device, to_i(now)],
                |row| row.get(0),
            )
            .map_err(db)?;
        if to_u(open) >= LINKS_PER_DEVICE {
            return Err(account_limit("This device has 3 open links. Wait until one ends."));
        }
        let taken: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM account_link WHERE link_hash = ?1)",
                params![request.link_hash],
                |row| row.get(0),
            )
            .map_err(db)?;
        if taken {
            return Err(conflict("This link was made before. Make a new code."));
        }
        tx.execute(
            "INSERT INTO account_link (account_id, device_id, link_hash, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![caller.account, caller.device, request.link_hash, to_i(now), to_i(expires_at)],
        )
        .map_err(db)?;
        let link_id = to_u(tx.last_insert_rowid());
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "account_link_created",
            None,
            &json!({"link_id": link_id, "device_id": caller.device}),
        )?;
        Ok(link_id)
    })?;
    to_value(&AccountLinkCreated {
        link_id,
        expires_at,
    })
}

/// `GET /v1/account/devices/pending`: the pending joins of links that this device made.
fn pending(hub: &Hub, caller: &AccountCaller, now: u64) -> RelayResult<Value> {
    let joins = hub.directory.store.with(|conn| {
        let mut statement = conn
            .prepare(
                "SELECT j.id, j.link_id, j.name, j.platform, j.public_key, j.created_at, j.expires_at, j.signature, p.public_key, p.signature \
                 FROM account_join j JOIN account_link l ON l.id = j.link_id LEFT JOIN account_join_pq p ON p.join_id = j.id \
                 WHERE l.device_id = ?1 AND j.state = 'pending' AND j.expires_at > ?2 ORDER BY j.id",
            )
            .map_err(db)?;
        let rows = statement
            .query_map(params![caller.device, to_i(now)], |row| {
                let platform: String = row.get(3)?;
                let key: Vec<u8> = row.get(4)?;
                let signature: Vec<u8> = row.get(7)?;
                Ok(AccountPendingJoin {
                    join_id: to_u(row.get(0)?),
                    link_id: to_u(row.get(1)?),
                    device_name: row.get(2)?,
                    platform: Platform::parse(&platform).ok_or(rusqlite::Error::InvalidQuery)?,
                    public_key: encode_b64(&key),
                    signature: encode_b64(&signature),
                    login_pq_public_key: row.get::<_, Option<Vec<u8>>>(8)?.as_deref().map(encode_b64),
                    login_pq_signature: row.get(9)?,
                    created_at: to_u(row.get(5)?),
                    expires_at: to_u(row.get(6)?),
                })
            })
            .map_err(db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db)
    })?;
    to_value(&joins)
}

/// The confirmer of a link: the device that made it.
fn confirmer(conn: &Connection, link_id: u64) -> RelayResult<AccountConfirmer> {
    conn
        .query_row(
            "SELECT d.id, d.name, d.public_key FROM account_link l JOIN account_device d ON d.id = l.device_id WHERE l.id = ?1",
            params![to_i(link_id)],
            |row| {
                let key: Vec<u8> = row.get(2)?;
                Ok(AccountConfirmer {
                    device_id: row.get(0)?,
                    name: row.get(1)?,
                    public_key: encode_b64(&key),
                })
            },
        )
        .map_err(db)
}

/// `POST /v1/account/devices/join` (edge): a new device asks to join with the hash of the
/// link code and its signature over the `apassy-connect join v1` message. An unknown, used,
/// or expired link is 403 `forbidden`; the same body again answers the same result. Nothing
/// is added until the device that made the link confirms. The answer carries the signed
/// device list, so the new device checks the confirmer against the root of its code.
fn join(hub: &Hub, request: &AccountJoin, now: u64) -> RelayResult<Value> {
    let name = checked_name(&request.device_name, "device name")?;
    if !is_connect_id(&request.account_id, "acc_") || !valid_link_hash(&request.link_hash) {
        return Err(RelayError::invalid(
            "The account id or the link hash is not valid.",
        ));
    }
    let public_key = public_key_of(&request.public_key)?;
    let signature = signature_of(&request.signature)?;
    // The signature covers the canonical device name: the confirming device checks it
    // again before it signs that name into the device list.
    let message = device::account_join_message(
        &hub.config.public_url,
        &request.account_id,
        &request.link_hash,
        &request.public_key,
        &name,
    );
    if !device::verify(&public_key, &message, &signature) {
        return Err(RelayError::invalid(
            "The signature is not one of the key over the join message of this Connect and this device name.",
        ));
    }
    let pq_public = super::list_authority::join_key(&hub.config.public_url, request)?;
    let hash = body_hash(request)?;
    let joined = hub.directory.store.tx(|tx| {
        let earlier: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT id, link_id, expires_at FROM account_join WHERE body_hash = ?1",
                params![hash.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(db)?;
        if let Some((join_id, link_id, expires_at)) = earlier {
            return Ok(AccountJoined {
                join_id: to_u(join_id),
                account_id: request.account_id.clone(),
                confirmer: confirmer(tx, to_u(link_id))?,
                expires_at: to_u(expires_at),
                device_list: list_entries(tx, &request.account_id)?,
            });
        }
        let link: Option<(i64, i64)> = tx
            .query_row(
                "SELECT l.id, l.expires_at FROM account_link l JOIN account_device d ON d.id = l.device_id \
                 WHERE l.account_id = ?1 AND l.link_hash = ?2 AND l.used_at IS NULL AND l.expires_at > ?3 \
                 AND d.revoked_at IS NULL",
                params![request.account_id, request.link_hash, to_i(now)],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db)?;
        let (link_id, expires_at) =
            link.ok_or_else(|| forbidden("The link is not valid, was used, or expired."))?;
        if key_used(tx, &key_hash(&public_key))? {
            return Err(conflict("This key is or was a device of an account. Make a new key."));
        }
        tx.execute(
            "UPDATE account_link SET used_at = ?2 WHERE id = ?1",
            params![link_id, to_i(now)],
        )
        .map_err(db)?;
        tx.execute(
            "INSERT INTO account_join (link_id, account_id, name, platform, public_key, signature, body_hash, state, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
            params![link_id, request.account_id, name, request.platform.as_str(), public_key.as_slice(),
                    signature.as_slice(), hash.as_slice(), to_i(now), expires_at],
        )
        .map_err(db)?;
        let join_id = to_u(tx.last_insert_rowid());
        tx.execute("INSERT INTO account_join_pq(join_id,public_key,signature) VALUES (?1,?2,?3)",
            params![to_i(join_id), pq_public, request.login_pq_signature]).map_err(db)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&request.account_id),
            "account_join_requested",
            None,
            &json!({"join_id": join_id, "link_id": link_id}),
        )?;
        Ok(AccountJoined {
            join_id,
            account_id: request.account_id.clone(),
            confirmer: confirmer(tx, to_u(link_id))?,
            expires_at: to_u(expires_at),
            device_list: list_entries(tx, &request.account_id)?,
        })
    })?;
    to_value(&joined)
}

/// `POST /v1/account/devices/join/cancel` (edge): the new device ends its pending join,
/// with its signature over the `apassy-connect join-cancel v1` message (400 otherwise).
fn join_cancel(hub: &Hub, request: &AccountJoinCancel, now: u64) -> RelayResult<Value> {
    if !is_connect_id(&request.account_id, "acc_") || !valid_link_hash(&request.link_hash) {
        return Err(RelayError::invalid(
            "The account id or the link hash is not valid.",
        ));
    }
    let public_key = public_key_of(&request.public_key)?;
    let signature = signature_of(&request.signature)?;
    let message = device::account_join_cancel_message(
        &hub.config.public_url,
        &request.account_id,
        &request.link_hash,
        &request.public_key,
    );
    if !device::verify(&public_key, &message, &signature) {
        return Err(RelayError::invalid(
            "The signature is not one of the key over the join-cancel message of this Connect.",
        ));
    }
    let join_id = hub.directory.store.tx(|tx| {
        let join: Option<i64> = tx
            .query_row(
                "SELECT j.id FROM account_join j JOIN account_link l ON l.id = j.link_id \
                 WHERE j.account_id = ?1 AND l.link_hash = ?2 AND j.public_key = ?3 AND j.state = 'pending'",
                params![request.account_id, request.link_hash, public_key.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        let join = join.ok_or_else(|| forbidden("There is no such pending join."))?;
        tx.execute(
            "UPDATE account_join SET state = 'cancelled', decided_at = ?2 WHERE id = ?1",
            params![join, to_i(now)],
        )
        .map_err(db)?;
        Ok(to_u(join))
    })?;
    to_value(&AccountJoinId { join_id })
}

/// A pending join of a link that `caller` made: 404 for no such join of the account, 403
/// for a join of another device's link, 409 when it is not pending any more. Answers the
/// name, the platform, the key, and the link hash of the join.
fn own_pending_join(
    conn: &Connection,
    caller: &AccountCaller,
    join_id: u64,
    now: u64,
) -> RelayResult<(String, Platform, Vec<u8>, String)> {
    type Row = (String, String, Vec<u8>, String, String, i64, String);
    let row: Option<Row> = conn
        .query_row(
            "SELECT j.name, j.platform, j.public_key, j.state, l.device_id, j.expires_at, l.link_hash \
             FROM account_join j JOIN account_link l ON l.id = j.link_id WHERE j.id = ?1 AND j.account_id = ?2",
            params![to_i(join_id), caller.account],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(db)?;
    let (name, platform, key, state, maker, expires_at, link_hash) =
        row.ok_or_else(|| RelayError::not_found("join"))?;
    if maker != caller.device {
        return Err(forbidden(
            "Only the device that made the link confirms or refuses it.",
        ));
    }
    if state != "pending" || to_u(expires_at) <= now {
        return Err(conflict("The join is not pending any more."));
    }
    let platform = Platform::parse(&platform)
        .ok_or_else(|| RelayError::internal("A join has an unknown platform."))?;
    Ok((name, platform, key, link_hash))
}

/// `POST /v1/account/devices/pending/{join_id}/confirm`: the device that made the link
/// adds exactly the key it computed the words for, with the `add` entry of the device list
/// that it signed for that key and the join's link. Another key is 409; a version that is
/// not the next one is 409 (the device signs again); a statement that does not verify is
/// 400; all three add nothing. The device row and its list entry are written together.
fn confirm(
    hub: &Hub,
    caller: &AccountCaller,
    join_id: u64,
    request: &AccountConfirm,
    now: u64,
) -> RelayResult<Value> {
    let receipt_kind = format!("confirm/{join_id}");
    if let Some(result) = hub.directory.store.with(|conn| {
        super::list_authority::receipt(conn, caller, request.version, &receipt_kind, request)
    })? {
        return Ok(result);
    }
    let public_key = public_key_of(&request.public_key)?;
    let statement = decode_b64(&request.statement, device::MAX_SIGNATURE_BYTES)
        .map_err(|_| RelayError::invalid("The statement is not valid."))?;
    let added = hub.directory.store.tx(|tx| {
        let (name, platform, key, link_hash) = own_pending_join(tx, caller, join_id, now)?;
        if key != public_key.as_slice() {
            return Err(conflict("The pending join has another key. Nothing was added."));
        }
        if live_devices(tx, &caller.account)? >= MAX_DEVICES {
            return Err(account_limit("This account has 10 devices."));
        }
        let pq_public: Vec<u8> = tx.query_row("SELECT public_key FROM account_join_pq WHERE join_id = ?1", params![to_i(join_id)], |row| row.get(0))
            .optional().map_err(db)?.ok_or_else(|| conflict("The pending join needs a PQ possession proof. Start a new link."))?;
        super::list_authority::check_added_key(tx, &caller.account, request.version, &key, &pq_public)?;
        // The entry signs the name of the join exactly as Connect keeps it.
        let change = ListChange {
            op: ListOp::Add,
            key: &key,
            link_hash: Some(&link_hash),
            name: Some(&name),
            by: &caller.public_key,
            signature: &statement,
        };
        append_signed(tx, &hub.config.public_url, caller, request.version, &change, now)?;
        let device = insert_device(tx, &caller.account, &name, platform, &key, Some(&caller.device), now)?;
        tx.execute("INSERT INTO account_login_pq(device_id,public_key) VALUES (?1,?2)", params![device, pq_public]).map_err(db)?;
        tx.execute(
            "UPDATE account_join SET state = 'confirmed', decided_at = ?2, device_id = ?3 WHERE id = ?1",
            params![to_i(join_id), to_i(now), device],
        )
        .map_err(db)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "account_device_added",
            None,
            &json!({"join_id": join_id, "device_id": device, "by": caller.device,
                    "list_version": request.version}),
        )?;
        let result = device_view(tx, &device)?;
        super::list_authority::remember(tx, caller, request.version, &receipt_kind, request, &result)?;
        Ok(result)
    })?;
    to_value(&added)
}

/// `POST /v1/account/devices/pending/{join_id}/refuse`.
fn refuse(hub: &Hub, caller: &AccountCaller, join_id: u64, now: u64) -> RelayResult<Value> {
    hub.directory.store.tx(|tx| {
        own_pending_join(tx, caller, join_id, now)?;
        tx.execute(
            "UPDATE account_join SET state = 'refused', decided_at = ?2 WHERE id = ?1",
            params![to_i(join_id), to_i(now)],
        )
        .map_err(db)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "account_join_refused",
            None,
            &json!({"join_id": join_id, "by": caller.device}),
        )
    })?;
    to_value(&AccountJoinId { join_id })
}

/// Removes `device` from every vault store that holds it, inside the transaction `tx`:
/// its rows of `account_store_device` go (its store sign-in is refused from the commit on,
/// `store_device_live`), and a removal for each store file waits in
/// `account_store_removal` (`Hub::queue_store_removal`). The caller applies them after the
/// commit (`Hub::apply_removals`). Answers the removals.
pub(crate) fn queue_device_removals(
    tx: &Connection,
    device: &str,
    now: u64,
) -> RelayResult<Vec<crate::server::hub::StoreRemoval>> {
    let stores: Vec<(String, i64)> = {
        let mut statement = tx
            .prepare("SELECT team_id, store_device FROM account_store_device WHERE device_id = ?1")
            .map_err(db)?;
        let rows = statement
            .query_map(params![device], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db)?
    };
    let mut removals = Vec::with_capacity(stores.len());
    for (team, store_device) in stores {
        let Some(team) = TeamId::parse(&team) else {
            continue;
        };
        let removal = crate::server::hub::StoreRemoval {
            team,
            device: device.to_string(),
            store_device: to_u(store_device),
        };
        crate::server::hub::queue_store_removal(tx, &removal, now)?;
        removals.push(removal);
    }
    Ok(removals)
}

/// `DELETE /v1/account/devices/{device_id}` from any live device of the account (also
/// itself), with the `remove` entry of the device list that the calling device signed for
/// the device's key (409 when the version is not the next one, 400 when it does not
/// verify; nothing changes). At once, in one transaction: the entry, the revoke in
/// `relay.db` (every later request of its tokens fails there), its open links end, its
/// share codes end with the pending answers to them and the answers it gave, its node
/// goes, the brain gets `revoke`, and its store rows go with a waiting removal for each
/// store file. Then its tokens leave memory, its tunnel closes, and each removal is
/// applied to its store file when that file is open. Its row stays (revoked): its key
/// stays used, and Connect tells the device itself that it was removed.
fn revoke(
    hub: &Hub,
    caller: &AccountCaller,
    device: &str,
    request: &AccountRevoke,
    now: u64,
) -> RelayResult<Value> {
    let receipt_kind = format!("revoke/{device}");
    if let Some(result) = hub.directory.store.with(|conn| {
        super::list_authority::receipt(conn, caller, request.version, &receipt_kind, request)
    })? {
        return Ok(result);
    }
    let statement = decode_b64(&request.statement, device::MAX_SIGNATURE_BYTES)
        .map_err(|_| RelayError::invalid("The statement is not valid."))?;
    let removals = hub.directory.store.tx(|tx| {
        let target = live_device(tx, device)?
            .filter(|target| target.account == caller.account)
            .ok_or_else(|| RelayError::not_found("device"))?;
        let change = ListChange {
            op: ListOp::Remove,
            key: &target.public_key,
            link_hash: None,
            name: None,
            by: &caller.public_key,
            signature: &statement,
        };
        append_signed(tx, &hub.config.public_url, caller, request.version, &change, now)?;
        tx.execute(
            "UPDATE account_device SET revoked_at = ?2 WHERE id = ?1",
            params![device, to_i(now)],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE account_join SET state = 'expired', decided_at = ?2 WHERE state = 'pending' \
             AND link_id IN (SELECT id FROM account_link WHERE device_id = ?1)",
            params![device, to_i(now)],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE account_link SET expires_at = min(expires_at, ?2) WHERE device_id = ?1 AND used_at IS NULL",
            params![device, to_i(now)],
        )
        .map_err(db)?;
        // Its share codes end, with the pending answers to them and the ones it gave
        // (section 16.2).
        tx.execute(
            "UPDATE account_peer_join SET state = 'expired', decided_at = ?2 WHERE state = 'pending' \
             AND (device_id = ?1 OR link_id IN (SELECT id FROM account_peer_link WHERE device_id = ?1))",
            params![device, to_i(now)],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE account_peer_link SET expires_at = min(expires_at, ?2) WHERE device_id = ?1",
            params![device, to_i(now)],
        )
        .map_err(db)?;
        tx.execute(
            "DELETE FROM tunnel_grant WHERE node_id IN (SELECT id FROM tunnel_node WHERE device_id = ?1)",
            params![device],
        )
        .map_err(db)?;
        tx.execute("DELETE FROM tunnel_node WHERE device_id = ?1", params![device])
            .map_err(db)?;
        let removals = queue_device_removals(tx, device, now)?;
        enqueue_brain(tx, "revoke", device, now)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "account_device_revoked",
            None,
            &json!({"device_id": device, "by": caller.device, "list_version": request.version}),
        )?;
        super::list_authority::remember(tx, caller, request.version, &receipt_kind, request,
            &AccountRevoked { device_id: device.to_owned(), removed_from_stores: removals.len() as u64 })?;
        Ok(removals)
    })?;
    hub.accounts.state().drop_device(device);
    crate::server::tunnel_routes::device_revoked(hub, device);
    hub.apply_removals(&removals, now);
    to_value(&AccountRevoked {
        device_id: device.to_string(),
        removed_from_stores: removals.len() as u64,
    })
}

// ---- Vault stores (section 8). ----

/// The view of one vault store for the account `viewer`. The account that made it, and an
/// account whose join of it counts (`peers::StoreJoin::Counts`), see every device row and
/// every void mark of it; any other account (the owner may add its devices before its
/// join) sees only its own device rows and the void mark that names it.
fn store_view(conn: &Connection, team: &TeamId, viewer: &str) -> RelayResult<VaultStoreView> {
    let row = crate::server::directory::team_by_id(conn, team)?
        .filter(|row| row.kind == TeamKind::Account)
        .ok_or_else(|| RelayError::not_found("vault store"))?;
    let owner = row.account_id.clone().unwrap_or_default();
    let mut statement = conn
        .prepare(
            "SELECT store_device, device_id, account_id FROM account_store_device WHERE team_id = ?1 ORDER BY store_device",
        )
        .map_err(db)?;
    let mut devices = statement
        .query_map(params![team.as_str()], |row| {
            Ok(StoreDevice {
                store_device_id: to_u(row.get(0)?),
                device_id: row.get(1)?,
                account_id: row.get(2)?,
            })
        })
        .map_err(db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db)?;
    let mut void: Vec<String> =
        crate::server::peers::void_shares(conn, &owner, Some(team.as_str()))?
            .into_iter()
            .map(|share| share.account_id)
            .collect();
    let shared = devices.iter().any(|device| device.account_id != owner);
    if viewer != owner
        && crate::server::peers::store_join(conn, viewer, team.as_str(), &owner)?
            != crate::server::peers::StoreJoin::Counts
    {
        devices.retain(|device| device.account_id == viewer);
        void.retain(|account| account == viewer);
    }
    Ok(VaultStoreView {
        team_id: team.clone(),
        vault_id: row.vault_id.unwrap_or_default(),
        name: row.name,
        account_id: owner,
        created_at: row.created_at,
        shared,
        devices,
        void,
    })
}

/// 403 `account_limit` when the list of `account` holds [`MAX_STORE_ENTRIES`] `store`
/// entries (of stores that exist or were deleted).
fn store_entries_room(conn: &Connection, account: &str) -> RelayResult<()> {
    let entries: i64 = conn
        .query_row(
            "SELECT count(*) FROM account_list WHERE account_id = ?1 AND op = 'store'",
            params![account],
            |row| row.get(0),
        )
        .map_err(db)?;
    if to_u(entries) >= MAX_STORE_ENTRIES {
        return Err(account_limit(
            "This account made 256 vault stores with its device list, also counting deleted ones. A recovery of the account starts a new device list.",
        ));
    }
    Ok(())
}

/// The stores of an account (made by it), by id.
fn owned_stores(conn: &Connection, account: &str) -> RelayResult<Vec<TeamId>> {
    let mut statement = conn
        .prepare("SELECT id FROM team WHERE kind = 'account' AND account_id = ?1 ORDER BY created_at, id")
        .map_err(db)?;
    let ids = statement
        .query_map(params![account], |row| row.get::<_, String>(0))
        .map_err(db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db)?;
    Ok(ids.iter().filter_map(|id| TeamId::parse(id)).collect())
}

/// Whether the store id `team` is taken: a team row with it, an entry of any list that
/// names it (also of a store that was deleted), or a file at its path.
fn store_id_taken(hub: &Hub, conn: &Connection, team: &TeamId) -> RelayResult<bool> {
    let named: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM team WHERE id = ?1) \
             OR EXISTS(SELECT 1 FROM account_list WHERE team_id = ?1) \
             OR EXISTS(SELECT 1 FROM account_list_reset WHERE team_id = ?1) \
             OR EXISTS(SELECT 1 FROM account_recovery_cleanup WHERE team_id = ?1)",
            params![team.as_str()],
            |row| row.get(0),
        )
        .map_err(db)?;
    Ok(named || std::fs::symlink_metadata(hub.config.team_path(team)).is_ok())
}

fn store_id_taken_error() -> RelayError {
    conflict("That store id is taken. Make a new id and sign its entry again.")
}

/// `POST /v1/account/vaults`: the store of one vault, with the calling device as store
/// device 1 and the id that the device made, and its signed `store` entry. In this order:
/// the shape (400); a store of this account for the vault id answers it (nothing is
/// written); an entitled plan (403 `plan_required`) and the store limit (403
/// `account_limit`); the id is not taken (409 `conflict`: `store_id_taken`); then the
/// store file is made with that id, and in the directory transaction that inserts the
/// store the limit and the id again, the checks of the entry (`peers::store_entry`: 409
/// for another version, 403 `account_limit` for the room, 401 for a signer, 400 for the
/// signature, 409 for the rules), the entry, the store row, and the store device row. Any
/// failure removes the file.
fn vault_create(
    hub: &Hub,
    caller: &AccountCaller,
    request: &VaultStoreCreate,
    now: u64,
) -> RelayResult<Value> {
    if !valid_vault_id(&request.vault_id) {
        return Err(RelayError::invalid(
            "The vault id is a UUID of 36 lowercase characters.",
        ));
    }
    let name = checked_vault_name(&request.name)?;
    let team = TeamId::parse(&request.team_id).ok_or_else(|| {
        RelayError::invalid("The store id is t_ and 10 characters of a-z and 2-7.")
    })?;
    let statement = decode_b64(&request.statement, device::MAX_SIGNATURE_BYTES)
        .map_err(|_| RelayError::invalid("The statement is not valid."))?;
    let existing = hub.directory.store.with(|conn| {
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM team WHERE kind = 'account' AND account_id = ?1 AND vault_id = ?2",
                params![caller.account, request.vault_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        Ok(existing.as_deref().and_then(TeamId::parse))
    })?;
    if let Some(existing) = existing {
        return to_value(
            &hub.directory
                .store
                .with(|conn| store_view(conn, &existing, &caller.account))?,
        );
    }
    let plans = hub.accounts.plans();
    if !plans
        .plan(&hub.directory.store, &caller.account, now)?
        .entitled
    {
        return Err(plan_required());
    }
    let people = plans
        .people(&hub.directory.store, &caller.account, now)?
        .max(1);
    let limit = STORES_PER_PERSON.saturating_mul(people);
    let full = || account_limit(&format!("This account has {limit} vault stores."));
    hub.directory.store.with(|conn| {
        if to_u(owned_stores(conn, &caller.account)?.len() as i64) >= limit {
            return Err(full());
        }
        store_entries_room(conn, &caller.account)?;
        if store_id_taken(hub, conn, &team)? {
            return Err(store_id_taken_error());
        }
        Ok(())
    })?;
    let origin = hub.config.public_url.clone();
    let made = hub.create_vault_store(
        &caller.account,
        &caller.device,
        &caller.public_key,
        &request.vault_id,
        &name,
        &team,
        |tx| {
            if to_u(owned_stores(tx, &caller.account)?.len() as i64) >= limit {
                return Err(full());
            }
            store_entries_room(tx, &caller.account)?;
            let named: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM account_list WHERE team_id = ?1) \
                     OR EXISTS(SELECT 1 FROM account_list_reset WHERE team_id = ?1) \
             OR EXISTS(SELECT 1 FROM account_recovery_cleanup WHERE team_id = ?1)",
                    params![team.as_str()],
                    |row| row.get(0),
                )
                .map_err(db)?;
            if named {
                return Err(store_id_taken_error());
            }
            crate::server::peers::store_entry(
                tx,
                &origin,
                caller,
                &team,
                request.version,
                &statement,
                now,
            )
        },
        now,
    )?;
    to_value(
        &hub.directory
            .store
            .with(|conn| store_view(conn, &made, &caller.account))?,
    )
}

/// `GET /v1/account/vaults`: the stores that hold a device of this account, and the stores
/// it made, each as `store_view` shows it to this account.
fn vault_list(hub: &Hub, caller: &AccountCaller) -> RelayResult<Value> {
    let views = hub.directory.store.with(|conn| {
        let mut statement = conn
            .prepare(
                "SELECT id FROM team WHERE kind = 'account' AND (account_id = ?1 OR id IN \
                 (SELECT team_id FROM account_store_device WHERE account_id = ?1)) ORDER BY created_at, id",
            )
            .map_err(db)?;
        let ids = statement
            .query_map(params![caller.account], |row| row.get::<_, String>(0))
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?;
        ids.iter()
            .filter_map(|id| TeamId::parse(id))
            .map(|team| store_view(conn, &team, &caller.account))
            .collect::<RelayResult<Vec<_>>>()
    })?;
    to_value(&views)
}

/// The vault store `team` and whether `caller`'s device is in it. 404 for no team and for
/// a team that is not a vault store (connect-account-v1 section 8: `account_required` is
/// only for a team token on an account route).
fn store_of(
    conn: &Connection,
    caller: &AccountCaller,
    team: &TeamId,
) -> RelayResult<(String, bool)> {
    let row = crate::server::directory::team_by_id(conn, team)?
        .ok_or_else(|| RelayError::not_found("vault store"))?;
    if row.kind != TeamKind::Account {
        return Err(RelayError::not_found("vault store"));
    }
    let member: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM account_store_device WHERE team_id = ?1 AND device_id = ?2)",
            params![team.as_str(), caller.device],
            |row| row.get(0),
        )
        .map_err(db)?;
    Ok((row.account_id.unwrap_or_default(), member))
}

/// `POST /v1/account/vaults/{team_id}/devices`, from a device in the store: adds a live
/// device of the account that made the store, or of an account that the owner's list
/// shares the store with (section 16) and that shares a group with it
/// ([`Groups::share_group`]), when its key is the key the caller verified (else 409); an
/// unknown or revoked device, and a device of any other account, is 403 `not_in_group`.
/// `Hub::add_store_device` checks the device, the share, and the group again in the
/// transaction that maps it (`may_join_store`).
fn store_device_add(
    hub: &Hub,
    caller: &AccountCaller,
    team: &TeamId,
    request: &StoreDeviceAdd,
    now: u64,
) -> RelayResult<Value> {
    if !is_connect_id(&request.device_id, "dev_") {
        return Err(RelayError::invalid("The device id is not valid."));
    }
    let public_key = public_key_of(&request.public_key)?;
    let (owner, member) = hub
        .directory
        .store
        .with(|conn| store_of(conn, caller, team))?;
    if !member {
        return Err(forbidden(
            "Only a device in the vault store adds a device to it.",
        ));
    }
    let target = hub
        .directory
        .store
        .with(|conn| live_device(conn, &request.device_id))?
        .ok_or_else(not_in_group)?;
    if target.account != owner
        && (!hub
            .directory
            .store
            .with(|conn| share_active(conn, &owner, team.as_str(), &target.account))?
            || !hub.accounts.groups().share_group(
                &hub.directory.store,
                &owner,
                &target.account,
                now,
            )?)
    {
        return Err(not_in_group());
    }
    if target.public_key != public_key.as_slice() {
        return Err(conflict(
            "That device has another key than the one you checked. Nothing was added.",
        ));
    }
    if !hub
        .accounts
        .plans()
        .plan(&hub.directory.store, &owner, now)?
        .entitled
    {
        return Err(plan_required());
    }
    let existing = hub.directory.store.with(|conn| {
        let existing: Option<i64> = conn
            .query_row(
                "SELECT store_device FROM account_store_device WHERE team_id = ?1 AND device_id = ?2",
                params![team.as_str(), target.device],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        if existing.is_none() {
            let held: i64 = conn
                .query_row(
                    "SELECT count(*) FROM account_store_device WHERE team_id = ?1 AND account_id = ?2",
                    params![team.as_str(), target.account],
                    |row| row.get(0),
                )
                .map_err(db)?;
            if to_u(held) >= STORE_DEVICES_PER_ACCOUNT {
                return Err(account_limit("This account has 10 devices in the vault store."));
            }
        }
        Ok(existing)
    })?;
    let store_device_id = match existing {
        Some(id) => to_u(id),
        None => hub.add_store_device(
            team,
            &target.account,
            &target.device,
            &target.public_key,
            now,
        )?,
    };
    to_value(&StoreDevice {
        store_device_id,
        device_id: target.device,
        account_id: target.account,
    })
}

/// `DELETE /v1/account/vaults/{team_id}`: a device in the store, of the account that made
/// it, deletes it with its snapshots.
fn vault_delete(hub: &Hub, caller: &AccountCaller, team: &TeamId, now: u64) -> RelayResult<Value> {
    let (owner, member) = hub
        .directory
        .store
        .with(|conn| store_of(conn, caller, team))?;
    if owner != caller.account || !member {
        return Err(forbidden(
            "Only a device in the vault store, of the account that made it, deletes it.",
        ));
    }
    hub.delete_vault_store(team, &actor(&caller.account), now)?;
    to_value(&VaultStoreDeleted {
        team_id: team.clone(),
    })
}

/// Deletes every vault store that `account` made (also the billing maintenance pass, at
/// the deletion day of an ended plan). Returns how many.
pub(crate) fn delete_stores_of(hub: &Hub, account: &str, now: u64) -> RelayResult<u64> {
    let stores = hub
        .directory
        .store
        .with(|conn| owned_stores(conn, account))?;
    for team in &stores {
        hub.delete_vault_store(team, &actor(account), now)?;
    }
    Ok(stores.len() as u64)
}

/// Removes every device of `account` from the stores of other accounts, inside the
/// transaction `tx` of the account's deletion (`queue_device_removals`). Answers the
/// removals; the caller applies them after the commit.
fn leave_other_stores(
    tx: &Connection,
    account: &str,
    now: u64,
) -> RelayResult<Vec<crate::server::hub::StoreRemoval>> {
    let devices: Vec<String> = {
        let mut statement = tx
            .prepare("SELECT DISTINCT device_id FROM account_store_device WHERE account_id = ?1")
            .map_err(db)?;
        let rows = statement
            .query_map(params![account], |row| row.get(0))
            .map_err(db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db)?
    };
    let mut removals = Vec::new();
    for device in devices {
        removals.extend(queue_device_removals(tx, &device, now)?);
    }
    Ok(removals)
}

// ---- Recovery (section 9). ----

/// The earlier answer of the same recovery body within `RECOVER_RETRY_SECS`, while the
/// device it made is live.
fn earlier_recovery(
    conn: &Connection,
    account: &str,
    hash: &[u8; 32],
    now: u64,
) -> RelayResult<Option<AccountRecovered>> {
    let earlier: Option<(String, i64)> = conn
        .query_row(
            "SELECT a.recover_device, a.recover_deleted FROM account a \
             JOIN account_device d ON d.id = a.recover_device AND d.account_id = a.id \
             WHERE a.id = ?1 AND a.recover_hash = ?2 AND d.revoked_at IS NULL \
             AND (a.recovered_at > ?3 OR EXISTS (SELECT 1 FROM account_recovery_cleanup c \
             WHERE c.account_id = a.id AND c.recover_hash = a.recover_hash))",
            params![
                account,
                hash.as_slice(),
                to_i(now.saturating_sub(RECOVER_RETRY_SECS))
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(db)?;
    Ok(earlier.map(|(device_id, deleted)| AccountRecovered {
        account_id: account.to_string(),
        device_id,
        deleted_stores: to_u(deleted),
    }))
}

/// A receipt and its credential/live snapshot must be read under one directory
/// lock. Otherwise an identical winner can rotate the key between those reads,
/// making the losing request verify the old proof against the replacement key.
enum RecoverySnapshot {
    Repeated(AccountRecovered),
    Uncommitted(Option<(Vec<u8>, u64)>),
}

fn recovery_snapshot(
    conn: &Connection,
    account: &str,
    hash: &[u8; 32],
    now: u64,
) -> RelayResult<RecoverySnapshot> {
    if let Some(earlier) = earlier_recovery(conn, account, hash, now)? {
        return Ok(RecoverySnapshot::Repeated(earlier));
    }
    let key: Option<Vec<u8>> = conn
        .query_row(
            "SELECT recovery_key FROM account WHERE id = ?1",
            params![account],
            |row| row.get(0),
        )
        .optional()
        .map_err(db)?;
    let stored = match key {
        Some(key) => Some((key, live_devices(conn, account)?)),
        None => None,
    };
    Ok(RecoverySnapshot::Uncommitted(stored))
}

/// Complete only the exact stores captured by a committed recovery. A process
/// interruption can leave a job after its row was removed but before its files went.
/// Serial draining plus reserved IDs prevents deleting a newly recreated store.
fn drain_recovery_cleanup(hub: &Hub, only: Option<(&str, &[u8; 32])>, now: u64) -> RelayResult<()> {
    let _guard = hub
        .accounts
        .recovery_cleanup
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let jobs: Vec<(String, Vec<u8>, String)> = hub.directory.store.with(|conn| {
        let mut query = conn
            .prepare(
                "SELECT account_id, recover_hash, team_id FROM account_recovery_cleanup \
            WHERE (?1 IS NULL OR account_id = ?1) AND (?2 IS NULL OR recover_hash = ?2) LIMIT 256",
            )
            .map_err(db)?;
        let rows = query
            .query_map(
                params![
                    only.map(|(account, _)| account),
                    only.map(|(_, hash)| hash.as_slice())
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(db)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(db)
    })?;
    for (account, hash, id) in jobs {
        let team = TeamId::parse(&id)
            .ok_or_else(|| RelayError::internal("Invalid captured recovery store."))?;
        let held = hub.directory.team(&team)?;
        if let Some(row) = held {
            if row.kind != TeamKind::Account || row.account_id.as_deref() != Some(&account) {
                return Err(RelayError::internal(
                    "Captured recovery store changed owner.",
                ));
            }
            // A second deletion path may have completed after the existence check.
            if let Err(error) = hub.delete_vault_store(&team, &actor(&account), now) {
                if error.code != codes::NOT_FOUND {
                    return Err(error);
                }
                if hub.directory.team(&team)?.is_some() {
                    return Err(error);
                }
                crate::server::hub::remove_team_file(&hub.config, &team)?;
            }
        } else {
            crate::server::hub::remove_team_file(&hub.config, &team)?;
        }
        hub.directory.store.with(|conn| conn.execute(
            "DELETE FROM account_recovery_cleanup WHERE account_id = ?1 AND recover_hash = ?2 AND team_id = ?3",
            params![account, hash, id]).map_err(db).map(drop))?;
    }
    Ok(())
}

fn finish_recovery_cleanup(hub: &Hub, account: &str, hash: &[u8; 32], now: u64) -> RelayResult<()> {
    drain_recovery_cleanup(hub, Some((account, hash)), now)
        .map_err(|_| busy("The recovery committed; its captured stores are still being removed. Retry the same request."))
}

/// `POST /v1/account/recover` (edge): only an account with no live device, signed by its
/// recovery key. The message names the new device key and the next recovery key; the new
/// device key signs it too, and signs the root entry of the new device list with its
/// device name (`statement`; 400 otherwise for either, not counted). A wrong recovery signature, an
/// unknown account, and an account with a live device are the same 403. The recovery
/// signature is checked first, and a valid one is never limited: only failures count and
/// are limited, a wrong recovery signature of an existing account and a recovery of an
/// unknown account id alike: `RECOVERY_TRIES_PER_HOUR` for the id (known and unknown ids in
/// one table) and `RECOVERY_PREFIX_TRIES_PER_HOUR` for the client prefix (429), in
/// tables of `MAX_RECOVERY_ENTRIES` each (503 when full); an unknown id verifies its
/// signature with a stand-in key, so both do the same work. The new device is the account's new
/// root and starts a new device list, every vault store of the account is deleted (a new
/// device list cannot verify the old heads), the recovery key is replaced, the
/// subscription stays. The same body again within `RECOVER_RETRY_SECS` answers the same
/// result.
fn recover(hub: &Hub, request: &AccountRecover, prefix: &str, now: u64) -> RelayResult<Value> {
    let wrong = || forbidden("The recovery key did not sign this for this account.");
    if !is_connect_id(&request.account_id, "acc_") {
        return Err(wrong());
    }
    let name = checked_name(&request.device_name, "device name")?;
    let public_key = public_key_of(&request.public_key)?;
    let next_recovery = device::decode_recovery_key(&request.recovery_key).map_err(|_| {
        RelayError::invalid("The recovery key must use the versioned ML-DSA-65 profile.")
    })?;
    let signature = signature_of(&request.signature)?;
    let statement = signature_of(&request.statement)?;
    let message = device::account_recover_message(
        &hub.config.public_url,
        &request.account_id,
        &request.public_key,
        &request.recovery_key,
    );
    if !device::verify(&public_key, &message, &signature) {
        return Err(RelayError::invalid(
            "The signature is not one of the key over the recover message of this Connect.",
        ));
    }
    let root = root_change(
        &hub.config.public_url,
        &request.account_id,
        &public_key,
        &name,
        &statement,
    )?;
    let hash = body_hash(request)?;
    if let Some(earlier) = hub
        .directory
        .store
        .with(|conn| earlier_recovery(conn, &request.account_id, &hash, now))?
    {
        finish_recovery_cleanup(hub, &request.account_id, &hash, now)?;
        return to_value(&earlier);
    }
    let authority = request.authority.as_ref().ok_or_else(|| {
        RelayError::invalid("Recovery requires both new device keys and the exact PQ root.")
    })?;
    let pq_public = decode_b64(
        &authority.public_key,
        apassy::connect::device_key::LOGIN_PQ_PUBLIC_BYTES,
    )
    .map_err(|_| RelayError::invalid("Invalid recovery device PQ key."))?;
    let pq_signature = decode_b64(
        &authority.signature,
        apassy::connect::device_key::LOGIN_PQ_SIGNATURE_BYTES,
    )
    .map_err(|_| RelayError::invalid("Invalid recovery device PQ proof."))?;
    apassy::connect::words::recovery_authority_state(
        &hub.config.public_url,
        &request.account_id,
        &request.public_key,
        &name,
        &request.statement,
        authority,
    )
    .ok_or_else(|| RelayError::invalid("The recovery checkpoint does not match the new root."))?;
    let message = apassy::connect::words::recovery_authority_message(
        &hub.config.public_url,
        &request.account_id,
        &name,
        request.platform.as_str(),
        &request.public_key,
        &request.recovery_key,
        &request.statement,
        authority,
    );
    if !apassy::connect::device_key::verify_login_pq(&pq_public, &message, &pq_signature) {
        return Err(RelayError::invalid(
            "The new device PQ key did not sign this recovery.",
        ));
    }
    if !device::is_pq_recovery_key(&next_recovery) {
        return Err(RelayError::invalid(
            "Recovery must install an ML-DSA-65 recovery key.",
        ));
    }
    let tag = hub.accounts.prefix_tag(prefix);
    let stored = match hub
        .directory
        .store
        .with(|conn| recovery_snapshot(conn, &request.account_id, &hash, now))?
    {
        RecoverySnapshot::Repeated(earlier) => {
            finish_recovery_cleanup(hub, &request.account_id, &hash, now)?;
            return to_value(&earlier);
        }
        RecoverySnapshot::Uncommitted(stored) => stored,
    };
    let recovery_signature = decode_b64(
        &request.recovery_signature,
        device::RECOVERY_SIGNATURE_BYTES,
    )
    .unwrap_or_default();
    // Choose work by the submitted proof profile. Unknown accounts and stored
    // keys of another profile still verify a dummy of that profile; there is no
    // fallback, and a dummy verification can never authorize recovery.
    let legacy_proof = recovery_signature.len() == 64;
    let dummy = if legacy_proof {
        &hub.accounts.stand_in_legacy_recovery_key
    } else {
        &hub.accounts.stand_in_recovery_key
    };
    let matching_key = stored.as_ref().map(|(key, _)| key).filter(|key| {
        if legacy_proof {
            key.len() == 32
        } else {
            device::is_pq_recovery_key(key)
        }
    });
    let proof_valid =
        device::verify_recovery(matching_key.unwrap_or(dummy), &message, &recovery_signature)
            && matching_key.is_some();
    let Some((recovery_key, live)) = stored else {
        hub.accounts.recovery().fail(
            Tried::Unknown(&request.account_id),
            &tag,
            now,
            MAX_RECOVERY_ENTRIES,
        )?;
        return Err(wrong());
    };
    if !proof_valid {
        hub.accounts.recovery().fail(
            Tried::Known(&request.account_id),
            &tag,
            now,
            MAX_RECOVERY_ENTRIES,
        )?;
        return Err(wrong());
    }
    if live != 0 {
        return Err(wrong());
    }
    // Key reuse is checked only in the transaction below, after its exact receipt
    // lookup. A winner after our snapshot must not turn its identical retry into a conflict.
    let (device, deleted_stores) = hub.directory.store.tx(|tx| {
        // A concurrent identical request returns its committed result, and never
        // captures stores made after that recovery.
        if let Some(earlier) = earlier_recovery(tx, &request.account_id, &hash, now)? {
            return Ok((earlier.device_id, earlier.deleted_stores));
        }
        // Again under the lock: another recovery may have won the race, with the same
        // recovery key or after it was replaced.
        let current: Option<Vec<u8>> = tx
            .query_row(
                "SELECT recovery_key FROM account WHERE id = ?1",
                params![request.account_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db)?;
        if current.as_deref() != Some(recovery_key.as_slice())
            || live_devices(tx, &request.account_id)? != 0
        {
            return Err(wrong());
        }
        if crate::server::list_authority::load(tx, &request.account_id)?.is_some()
            && !device::is_pq_recovery_key(&recovery_key) {
            return Err(wrong());
        }
        if key_used(tx, &key_hash(&public_key))? { return Err(key_used_error()); }
        let pending_cleanup: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM account_recovery_cleanup WHERE account_id = ?1)",
            params![request.account_id], |row| row.get(0)).map_err(db)?;
        if pending_cleanup { return Err(busy("An earlier recovery is still removing its captured stores. Retry later.")); }
        let stores = owned_stores(tx, &request.account_id)?;
        // Old devices are already all revoked. Retire their outstanding invitations
        // and bearer authority together with the new root and immutable login key.
        tx.execute("DELETE FROM account_link WHERE account_id = ?1", params![request.account_id]).map_err(db)?;
        let device = insert_device(tx, &request.account_id, &name, request.platform, &public_key, None, now)?;
        tx.execute("INSERT INTO account_login_pq(device_id, public_key) VALUES (?1, ?2)", params![device, pq_public]).map_err(db)?;
        crate::server::list_authority::reset_for_recovery(tx, &request.account_id)?;
        start_list(tx, &hub.config.public_url, &request.account_id, &root, now)?;
        for team in &stores {
            tx.execute("INSERT OR IGNORE INTO account_recovery_cleanup(account_id,recover_hash,team_id) VALUES (?1,?2,?3)",
                params![request.account_id, hash.as_slice(), team.as_str()]).map_err(db)?;
        }
        let deleted_stores = stores.len() as u64;
        tx.execute(
            "UPDATE account SET recovery_key = ?2, recover_hash = ?3, recovered_at = ?4, \
             recover_device = ?5, recover_deleted = ?6, recovery_rotated_at = NULL, \
             recovery_rotated_by = NULL WHERE id = ?1",
            params![
                request.account_id,
                next_recovery.as_slice(),
                hash.as_slice(),
                to_i(now),
                device,
                to_i(deleted_stores)
            ],
        )
        .map_err(db)?;
        crate::server::list_authority::install_on(tx, &hub.config.public_url,
            &AccountCaller { account: request.account_id.clone(), device: device.clone(), public_key: public_key.to_vec() },
            &authority.checkpoint)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&request.account_id),
            "account_recovered",
            None,
            &json!({"account_id": request.account_id, "device_id": device, "deleted_stores": deleted_stores}),
        )?;
        Ok((device, deleted_stores))
    })?;
    hub.accounts
        .state()
        .tokens
        .retain(|_, token| token.account != request.account_id || token.device == device);
    finish_recovery_cleanup(hub, &request.account_id, &hash, now)?;
    to_value(&AccountRecovered {
        account_id: request.account_id.clone(),
        device_id: device,
        deleted_stores,
    })
}

/// `POST /v1/account/recovery` (section 9.1): a live device replaces the account's
/// recovery key with the key of a new recovery code. `previous` and `recovery_key` must be
/// recovery keys and the caller's own key must sign the `apassy-connect recovery-rotate v1`
/// message of this Connect (else 400). A stored key that already is `recovery_key` is a
/// retry after a lost answer: the same result, nothing changes. Else, in one transaction,
/// the stored key must still be `previous` (else 409: the device reads the account again
/// and signs once more), the caller must still be live (else 401), and the key is
/// replaced with an audit row. The time of the change (`recovery_rotated_at`) answers a
/// retry; a recovery clears it, so a retry then answers the time of that recovery.
fn recovery_rotate(
    hub: &Hub,
    caller: &AccountCaller,
    request: &AccountRecoveryRotate,
    now: u64,
) -> RelayResult<Value> {
    let previous = device::decode_recovery_key(&request.previous)
        .map_err(|_| RelayError::invalid("The previous recovery key is invalid."))?;
    let next = device::decode_recovery_key(&request.recovery_key).map_err(|_| {
        RelayError::invalid("The recovery key must use the versioned ML-DSA-65 profile.")
    })?;
    let signature = signature_of(&request.signature)?;
    let message = device::account_recovery_rotate_message(
        &hub.config.public_url,
        &caller.account,
        &encode_b64(&caller.public_key),
        &request.previous,
        &request.recovery_key,
    );
    if !device::verify(&caller.public_key, &message, &signature) {
        return Err(RelayError::invalid(
            "The signature is not one of this device over the recovery-rotate message of this Connect.",
        ));
    }
    // The time at which the stored key was set: its rotation, else its recovery, else the
    // creation of the account.
    let stored = |conn: &Connection| -> RelayResult<(Vec<u8>, u64)> {
        let (key, at): (Vec<u8>, i64) = conn
            .query_row(
                "SELECT recovery_key, COALESCE(recovery_rotated_at, recovered_at, created_at) \
                 FROM account WHERE id = ?1",
                params![caller.account],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db)?
            .ok_or_else(RelayError::unauthenticated)?;
        Ok((key, to_u(at)))
    };
    // The answer names the key that Connect holds now: the client takes the rotation only
    // when it is the key that it sent.
    let answer = |rotated_at: u64| {
        to_value(&AccountRecoveryRotated {
            account_id: caller.account.clone(),
            rotated_at,
            recovery_key: request.recovery_key.clone(),
        })
    };
    let (key, at) = hub.directory.store.with(stored)?;
    if same_bytes(&key, next.as_slice()) {
        return answer(at);
    }
    let rotated_at = hub.directory.store.tx(|tx| {
        // Again under the lock: another device may have made a new code in the meantime.
        let (key, at) = stored(tx)?;
        if same_bytes(&key, next.as_slice()) {
            return Ok(at);
        }
        if !device::is_pq_recovery_key(&next) {
            return Err(RelayError::invalid("Rotation must install an ML-DSA-65 recovery key."));
        }
        if !same_bytes(&key, previous.as_slice()) {
            return Err(conflict(
                "The recovery key of this account changed. Read the account again and sign the new key.",
            ));
        }
        live_device(tx, &caller.device)?
            .filter(|live| live.account == caller.account)
            .ok_or_else(RelayError::unauthenticated)?;
        tx.execute(
            "UPDATE account SET recovery_key = ?2, recovery_rotated_at = ?3, recovery_rotated_by = ?4 \
             WHERE id = ?1",
            params![caller.account, next.as_slice(), to_i(now), caller.device],
        )
        .map_err(db)?;
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "recovery_key_rotated",
            None,
            &json!({"account_id": caller.account, "device_id": caller.device}),
        )?;
        Ok(now)
    })?;
    answer(rotated_at)
}

// ---- The entitlement token (section 10). ----

/// `GET /v1/account/entitlement`: a token of 24 hours for an entitled account, else 403
/// `plan_required`. Without a signing key, and while the signing key is not published
/// long enough (`signs_now`): 503 `busy`.
fn entitlement(hub: &Hub, caller: &AccountCaller, now: u64) -> RelayResult<Value> {
    let plan = hub
        .accounts
        .plans()
        .plan(&hub.directory.store, &caller.account, now)?;
    let plan_name = plan
        .plan
        .as_deref()
        .filter(|name| matches!(*name, "personal" | "family" | "team"));
    let (true, Some(plan_name)) = (plan.entitled, plan_name) else {
        return Err(plan_required());
    };
    let signer = hub
        .accounts
        .signer()
        .ok_or_else(|| busy("This Connect has no signing key for entitlement tokens."))?;
    if !hub
        .directory
        .store
        .with(|conn| signs_now(conn, signer.kid(), now))?
    {
        return Err(busy(
            "The new signing key of this Connect is not published long enough yet. Try again later.",
        ));
    }
    let claims = Claims::new(
        signer.kid(),
        &caller.account,
        plan_name,
        plan.group_id.as_deref(),
        now,
    );
    let token = Entitlement::sign(signer, &claims)?;
    hub.directory.store.with(|conn| {
        conn.execute(
            "UPDATE entitlement_key SET last_signed_at = ?2 WHERE kid = ?1",
            params![signer.kid(), to_i(now)],
        )
        .map_err(db)
    })?;
    to_value(&EntitlementAnswer {
        token,
        expires_at: claims.exp,
    })
}

/// Whether the key `kid` signs at `now`: this relay published it at least
/// `PUBLISH_LEAD_SECS` ago (`entitlement_key.created_at`), or it is among the first keys
/// this relay ever had (no key was recorded before it).
fn signs_now(conn: &Connection, kid: &str, now: u64) -> RelayResult<bool> {
    let row: Option<(i64, bool)> = conn
        .query_row(
            "SELECT k.created_at, NOT EXISTS(SELECT 1 FROM entitlement_key o WHERE o.created_at < k.created_at) \
             FROM entitlement_key k WHERE k.kid = ?1",
            params![kid],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(db)?;
    Ok(row.is_some_and(|(created_at, first)| {
        first || now >= to_u(created_at).saturating_add(PUBLISH_LEAD_SECS)
    }))
}

/// Records at start, as history, the kid and public key of the signing key and of each
/// key of `APASSY_CONNECT_PUBLISHED_KEYS_FILE` with the time this relay first published
/// it. The time decides when a new signing key signs (`signs_now`); the rows never decide
/// what is published.
pub fn record_keys(hub: &Hub, now: u64) -> RelayResult<()> {
    let keys: Vec<PublishedKey> = published_keys(hub);
    hub.directory.store.tx(|tx| {
        for key in &keys {
            tx.execute(
                "INSERT INTO entitlement_key (kid, public_key, created_at) VALUES (?1, ?2, ?3) ON CONFLICT(kid) DO NOTHING",
                params![key.kid, key.public_key.as_slice(), to_i(now)],
            )
            .map_err(db)?;
        }
        Ok(())
    })
}

/// The keys that verify tokens: the signing key and the keys of
/// `APASSY_CONNECT_PUBLISHED_KEYS_FILE` (the next key before a rotation, the previous one
/// for a day after it), from the configuration only. A key removed from the file goes at
/// the next start.
pub fn published_keys(hub: &Hub) -> Vec<PublishedKey> {
    let mut keys: Vec<PublishedKey> = hub
        .accounts
        .signer()
        .map(EntitlementSigner::published)
        .into_iter()
        .collect();
    for key in &hub.config.connect.published_keys {
        if !keys.iter().any(|known| known.kid == key.kid) {
            keys.push(key.clone());
        }
    }
    keys
}

/// `GET /.well-known/apassy-connect.json` (edge).
fn well_known(hub: &Hub) -> RelayResult<Value> {
    let keys = published_keys(hub)
        .into_iter()
        .map(|key| WellKnownKey {
            kid: key.kid,
            alg: "ML-DSA-65".to_string(),
            public_key: encode_b64(&key.public_key),
        })
        .collect();
    to_value(&WellKnown {
        v: 2,
        origin: hub.config.public_url.clone(),
        keys,
    })
}

// ---- Maintenance. ----

/// The account part of the relay's maintenance pass (`http::maintain`): the removals
/// from vault stores that wait (`Hub::retry_store_removals`) at every pass; at most once
/// in `MAINTENANCE_SECS`, links (and their joins) more than `LINK_KEEP_SECS` past their
/// end and the relay audit rows of accounts older than `ACCOUNT_AUDIT_RETENTION_SECS`.
pub fn maintain(hub: &Hub, now: u64) {
    if let Err(error) = drain_recovery_cleanup(hub, None, now) {
        eprintln!(
            "apassy-relay: captured recovery stores still await cleanup: {}",
            error.message
        );
    }
    if let Err(error) = hub.retry_store_removals(now) {
        eprintln!(
            "apassy-relay: the removals from vault stores could not be retried: {}",
            error.message
        );
    }
    let last = hub.accounts.pruned_at.load(Ordering::Relaxed);
    if last != 0 && now < last.saturating_add(MAINTENANCE_SECS) {
        return;
    }
    hub.accounts.pruned_at.store(now, Ordering::Relaxed);
    if let Err(error) = prune(hub, now) {
        eprintln!(
            "apassy-relay: the account maintenance pass failed: {}",
            error.message
        );
    }
}

/// Deletes old links with their joins (`ON DELETE CASCADE`; the device list keeps the
/// link hash of each `add`), old relay audit rows of accounts, the rows of devices revoked
/// longer ago than the audit (their keys stay in `account_key`, so a removed device still
/// learns that it was removed, and the device list keeps their entries), and I-4 events
/// delivered longer ago than the audit (`done_at`): an event that was never delivered
/// stays until it is. Answers how many links and audit rows went.
pub fn prune(hub: &Hub, now: u64) -> RelayResult<(usize, usize)> {
    let before = to_i(now.saturating_sub(ACCOUNT_AUDIT_RETENTION_SECS));
    hub.directory.store.tx(|tx| {
        let links = tx
            .execute(
                "DELETE FROM account_link WHERE expires_at < ?1",
                params![to_i(now.saturating_sub(LINK_KEEP_SECS))],
            )
            .map_err(db)?
            + crate::server::peers::prune_links(tx, now)?;
        let audit = tx
            .execute(
                "DELETE FROM audit WHERE actor LIKE 'account:%' AND at < ?1",
                params![before],
            )
            .map_err(db)?;
        tx.execute(
            "DELETE FROM account_device WHERE revoked_at IS NOT NULL AND revoked_at < ?1",
            params![before],
        )
        .map_err(db)?;
        tx.execute(
            "DELETE FROM brain_event WHERE done_at IS NOT NULL AND done_at < ?1",
            params![before],
        )
        .map_err(db)?;
        // A list before a reset stays while a vault store that exists names its account:
        // the account made it, or the list of the account that made it has a `share` of
        // it with that account.
        tx.execute(
            "DELETE FROM account_list_reset WHERE account_id NOT IN ( \
               SELECT account_id FROM team WHERE kind = 'account' AND account_id IS NOT NULL \
               UNION SELECT l.peer_account FROM account_list l JOIN team t ON t.id = l.team_id \
               WHERE l.op = 'share' AND t.kind = 'account' AND l.account_id = t.account_id)",
            [],
        )
        .map_err(db)?;
        Ok((links, audit))
    })
}

/// The SQL of an active share (section 16) of the store `<team>` by the account that made
/// it (`<owner>`) with the account `<member>`, as Connect counts it (docs/SPEC.md section
/// 33.13): the last `share` or `unshare` entry of the owner's list for that store and that
/// account is a `share` (`l`); it came after the last removal of `<member>` from its group
/// (`account_share_void`: a removal is never a grant, so only a newer `share` counts);
/// the owner's list holds its `store` entry of the store (a share counts only with it);
/// and the owner's last `peer` entry of `<member>` pins the root of `<member>`'s list now
/// (the key of its version 1: after a recovery of `<member>` the old pin names no device of
/// it). `<join>` is empty, or [`MEMBER_JOINED`] for a sign-in.
const ACTIVE_SHARE: &str = "EXISTS(SELECT 1 FROM account_list l WHERE l.account_id = <owner> \
     AND l.team_id = <team> AND l.peer_account = <member> AND l.op = 'share' \
     AND NOT EXISTS(SELECT 1 FROM account_list u WHERE u.account_id = l.account_id \
       AND u.team_id = l.team_id AND u.peer_account = l.peer_account AND u.op = 'unshare' \
       AND u.version > l.version) \
     AND l.version > coalesce((SELECT v.version FROM account_share_void v \
       WHERE v.account_id = l.account_id AND v.peer_account = l.peer_account), 0) \
     AND EXISTS(SELECT 1 FROM account_list st WHERE st.account_id = l.account_id \
       AND st.team_id = l.team_id AND st.op = 'store') \
     AND (SELECT p.peer_root FROM account_list p WHERE p.account_id = l.account_id \
       AND p.peer_account = l.peer_account AND p.op = 'peer' ORDER BY p.version DESC LIMIT 1) \
       = (SELECT r.key FROM account_list r WHERE r.account_id = l.peer_account AND r.version = 1)\
     <join>)";

/// The part of [`ACTIVE_SHARE`] for a sign-in: the member's last `join` of the store naming
/// the owner names a share (a join without one, of an earlier build, signs in nothing), no
/// `leave` came after it, and it answered the share `l` (`account_join_share`: the version
/// of the share that the last `join` named). The owner may add the member's devices to the
/// store before it; they sign in only after it.
const MEMBER_JOINED: &str = " AND EXISTS(SELECT 1 FROM account_list j \
       JOIN account_join_share js ON js.account_id = j.account_id AND js.team_id = j.team_id \
       WHERE j.account_id = l.peer_account AND j.team_id = l.team_id \
       AND j.peer_account = l.account_id AND j.op = 'join' AND j.peer_root IS NOT NULL \
       AND js.share_version = l.version \
       AND NOT EXISTS(SELECT 1 FROM account_list e WHERE e.account_id = j.account_id \
         AND e.team_id = j.team_id AND e.peer_account = j.peer_account \
         AND e.op IN ('join', 'leave') AND e.version > j.version))";

/// [`ACTIVE_SHARE`] with its three values, and the member's `join` when `joined`.
fn active_share_sql(owner: &str, team: &str, member: &str, joined: bool) -> String {
    ACTIVE_SHARE
        .replace("<owner>", owner)
        .replace("<team>", team)
        .replace("<member>", member)
        .replace("<join>", if joined { MEMBER_JOINED } else { "" })
}

/// Whether the account device `device` of `account`, with the key `public_key`, may be in
/// the vault store `team` now: it is live, and its account made the store, or the list of
/// the account that made it has an active `share` of the store with it (section 16) and
/// both are active members of one group. `Hub::add_store_device` checks it in the
/// directory transaction that maps the device.
pub(crate) fn may_join_store(
    conn: &Connection,
    team: &TeamId,
    account: &str,
    device: &str,
    public_key: &[u8],
) -> RelayResult<bool> {
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM account_device d JOIN account a ON a.id = d.account_id \
         JOIN team t ON t.id = ?1 \
         WHERE d.id = ?2 AND d.account_id = ?3 AND d.public_key = ?4 AND d.revoked_at IS NULL \
         AND t.kind = 'account' AND (t.account_id = ?3 OR ({} AND EXISTS(SELECT 1 FROM group_member x \
           JOIN group_member y ON y.group_id = x.group_id WHERE x.account_id = ?3 \
           AND y.account_id = t.account_id AND x.state = 'active' AND y.state = 'active'))))",
        active_share_sql("t.account_id", "t.id", "?3", false)
    );
    conn.query_row(
        &sql,
        params![team.as_str(), device, account, public_key],
        |row| row.get(0),
    )
    .map_err(db)
}

/// Whether the list of `owner` has an active `share` of its store `team` with `member`
/// ([`ACTIVE_SHARE`] without the member's `join`).
pub(crate) fn share_active(
    conn: &Connection,
    owner: &str,
    team: &str,
    member: &str,
) -> RelayResult<bool> {
    conn.query_row(
        &format!("SELECT {}", active_share_sql("?1", "?2", "?3", false)),
        params![owner, team, member],
        |row| row.get(0),
    )
    .map_err(db)
}

/// Whether the store device `store_device` of the vault store `team` is a live account
/// device in `relay.db` (`account_store_device` and `account_device`) that may be in the
/// store now: a device of the account that made the store, or of an account that the
/// owner's list shares the store with ([`ACTIVE_SHARE`]), whose own list joined it after
/// that share ([`MEMBER_JOINED`]), and that is an active member of one group with it. The
/// relay-sync sign-in to a vault store needs it, besides its row in the store file, so a
/// device of another account signs in no more from the moment the share ends, the member
/// leaves, or the two accounts share no group.
pub fn store_device_live(conn: &Connection, team: &TeamId, store_device: u64) -> RelayResult<bool> {
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM account_store_device s JOIN account_device d ON d.id = s.device_id \
         JOIN team t ON t.id = s.team_id \
         WHERE s.team_id = ?1 AND s.store_device = ?2 AND d.revoked_at IS NULL AND d.account_id = s.account_id \
         AND (s.account_id = t.account_id OR ({} AND EXISTS(SELECT 1 FROM group_member a JOIN group_member b \
           ON b.group_id = a.group_id WHERE a.account_id = s.account_id AND b.account_id = t.account_id \
           AND a.state = 'active' AND b.state = 'active'))))",
        active_share_sql("t.account_id", "t.id", "s.account_id", true)
    );
    conn.query_row(&sql, params![team.as_str(), to_i(store_device)], |row| {
        row.get(0)
    })
    .map_err(db)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_snapshot_observes_winning_receipt_before_the_replacement_credential() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE account(id TEXT PRIMARY KEY, recovery_key BLOB, recover_hash BLOB, recovered_at INTEGER, recover_device TEXT, recover_deleted INTEGER);
            CREATE TABLE account_device(id TEXT PRIMARY KEY, account_id TEXT, revoked_at INTEGER);
            CREATE TABLE account_recovery_cleanup(account_id TEXT, recover_hash BLOB);
            INSERT INTO account(id,recovery_key) VALUES('acc_fixture',X'01');").unwrap();
        let hash = [7u8; 32];
        let at = 10_000;
        // Request B's original cheap retry lookup misses request A's commit.
        assert!(
            earlier_recovery(&conn, "acc_fixture", &hash, at)
                .unwrap()
                .is_none()
        );
        // A commits the new key, live replacement device and exact body receipt.
        conn.execute(
            "INSERT INTO account_device VALUES('dev_new','acc_fixture',NULL)",
            [],
        )
        .unwrap();
        conn.execute("UPDATE account SET recovery_key=X'02',recover_hash=?1,recovered_at=?2,recover_device='dev_new',recover_deleted=1 WHERE id='acc_fixture'",
            params![hash.as_slice(),i64::try_from(at).unwrap()]).unwrap();
        // B must not compare its old recovery proof against X'02' and count a failure.
        let RecoverySnapshot::Repeated(answer) =
            recovery_snapshot(&conn, "acc_fixture", &hash, at).unwrap()
        else {
            panic!("the exact winning receipt must precede the replacement-key snapshot")
        };
        assert_eq!(answer.device_id, "dev_new");
        assert_eq!(answer.deleted_stores, 1);
        // A different request never receives the winner's result.
        let RecoverySnapshot::Uncommitted(Some((key, live))) =
            recovery_snapshot(&conn, "acc_fixture", &[8; 32], at).unwrap()
        else {
            panic!("different request must verify current authority")
        };
        assert_eq!(key, vec![2]);
        assert_eq!(live, 1);
        assert!(matches!(
            recovery_snapshot(&conn, "acc_fixture", &hash, at + RECOVER_RETRY_SECS + 1).unwrap(),
            RecoverySnapshot::Uncommitted(_)
        ));
        conn.execute(
            "UPDATE account_device SET revoked_at=?1",
            params![i64::try_from(at + 1).unwrap()],
        )
        .unwrap();
        assert!(matches!(
            recovery_snapshot(&conn, "acc_fixture", &hash, at + 1).unwrap(),
            RecoverySnapshot::Uncommitted(_)
        ));
    }

    #[test]
    fn routes_and_methods() {
        assert_eq!(
            route("POST", "/v1/account").unwrap(),
            (Need::Edge, AccountEndpoint::Create)
        );
        assert_eq!(
            route("GET", "/v1/account").unwrap(),
            (Need::Account, AccountEndpoint::View)
        );
        assert_eq!(
            route("POST", "/v1/account/devices/pending/4/confirm").unwrap(),
            (Need::Account, AccountEndpoint::Confirm(4))
        );
        assert_eq!(
            route("DELETE", "/v1/account/devices/dev_p4n6r2t7bc")
                .unwrap()
                .1,
            AccountEndpoint::Revoke("dev_p4n6r2t7bc".into())
        );
        assert_eq!(
            route("DELETE", "/v1/account/devices/join")
                .unwrap_err()
                .code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("DELETE", "/v1/account/devices/dev_X")
                .unwrap_err()
                .code,
            codes::NOT_FOUND
        );
        assert_eq!(
            route("POST", "/v1/account/recovery").unwrap(),
            (Need::Account, AccountEndpoint::RecoveryRotate)
        );
        assert_eq!(
            route("GET", "/v1/account/recovery").unwrap_err().code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("PUT", "/v1/account").unwrap_err().code,
            codes::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            route("GET", "/v1/account/nope").unwrap_err().code,
            codes::NOT_FOUND
        );
        assert_eq!(route("GET", WELL_KNOWN_PATH).unwrap().0, Need::Edge);
        assert!(is_account_path("/v1/account/vaults"));
        assert!(!is_account_path("/v1/accounts"));
    }

    #[test]
    fn values_have_their_forms() {
        assert!(valid_vault_id("0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77"));
        assert!(!valid_vault_id("0F3C2A10-5B7E-4D9A-8C21-6F0E4B1D9A77"));
        assert!(valid_link_hash(
            "K6tgKp_oqj7XbiWqWmDhJq-DIThtvhqbEWY8teg5JbY"
        ));
        assert!(!valid_link_hash(
            "K6tgKp_oqj7XbiWqWmDhJq-DIThtvhqbEWY8teg5Jb"
        ));
        assert!(is_connect_id(&new_id("acc_").unwrap(), "acc_"));
        assert_eq!(hour(7201), 7200);
        assert!(checked_name("  ", "name").is_err());
        assert_eq!(checked_name(" Rafal ", "name").unwrap(), "Rafal");
        // `-` is the placeholder of the device-list message: never a person's or a
        // device's name, but a vault name signs nothing.
        assert!(checked_name("-", "name").is_err());
        assert_eq!(checked_vault_name(" - ").unwrap(), "-");
        assert!(checked_vault_name(" ").is_err());
    }

    const NOW: u64 = 1_790_000_000;

    #[test]
    fn a_nonce_is_bound_to_its_account_key_and_time_and_is_not_stored() {
        let accounts = Accounts::new(None).unwrap();
        let key = [7u8; 32];
        let nonce = accounts
            .new_nonce("acc_aaaaaaaaaa", &key, NOW + NONCE_SECS)
            .unwrap();
        assert_eq!(decode_b64(&nonce, 32).unwrap().len(), 32);
        let (bytes, expires_at) = accounts
            .check_nonce(&nonce, "acc_aaaaaaaaaa", &key, NOW)
            .unwrap();
        assert_eq!(expires_at, NOW + NONCE_SECS);
        assert_eq!(encode_b64(&bytes), nonce);
        // Many more challenges of the same key leave it valid: nothing is kept.
        for _ in 0..100 {
            accounts
                .new_nonce("acc_aaaaaaaaaa", &key, NOW + NONCE_SECS)
                .unwrap();
        }
        assert!(
            accounts
                .check_nonce(&nonce, "acc_aaaaaaaaaa", &key, NOW)
                .is_some()
        );
        // Another account, another key, an expired one, a changed byte: refused.
        assert!(
            accounts
                .check_nonce(&nonce, "acc_bbbbbbbbbb", &key, NOW)
                .is_none()
        );
        assert!(
            accounts
                .check_nonce(&nonce, "acc_aaaaaaaaaa", &[8u8; 32], NOW)
                .is_none()
        );
        assert!(
            accounts
                .check_nonce(&nonce, "acc_aaaaaaaaaa", &key, NOW + NONCE_SECS)
                .is_none()
        );
        let mut changed = bytes;
        changed[13] ^= 1;
        assert!(
            accounts
                .check_nonce(&encode_b64(&changed), "acc_aaaaaaaaaa", &key, NOW)
                .is_none()
        );
        // A nonce of another process (another key) is refused.
        let other = Accounts::new(None).unwrap();
        assert!(
            other
                .check_nonce(&nonce, "acc_aaaaaaaaaa", &key, NOW)
                .is_none()
        );
        assert!(
            accounts
                .check_nonce("bm9uY2U", "acc_aaaaaaaaaa", &key, NOW)
                .is_none()
        );
    }

    fn token_for(device: &str) -> Token {
        Token {
            pq_key_hash: None,
            account: "acc_aaaaaaaaaa".into(),
            device: device.into(),
            expires_at: NOW + TOKEN_SECS,
        }
    }

    /// A nonce, its expiry on the nonce clock, and the SHA-256 of its key.
    fn used(seed: u8, key: u8) -> ([u8; 32], u64, [u8; 32]) {
        ([seed; 32], NOW + NONCE_SECS, [key; 32])
    }

    #[test]
    fn a_full_table_answers_busy_and_leaves_the_nonce_unused() {
        let mut state = AuthState::default();
        let small = Caps {
            tokens: 1,
            used_nonces: 10,
            used_per_key: 10,
        };
        let first = used(1, 1);
        state
            .grant(
                first,
                token_hash("t1"),
                token_for("dev_a"),
                (NOW, NOW),
                small,
            )
            .unwrap();
        // A used nonce grants nothing again.
        assert_eq!(
            state
                .grant(
                    first,
                    token_hash("t2"),
                    token_for("dev_a"),
                    (NOW, NOW),
                    small
                )
                .unwrap_err()
                .code,
            codes::UNAUTHENTICATED
        );
        // The token table is full for another device: 503, and its nonce stays unused.
        let second = used(2, 2);
        assert_eq!(
            state
                .grant(
                    second,
                    token_hash("t3"),
                    token_for("dev_b"),
                    (NOW, NOW),
                    small
                )
                .unwrap_err()
                .code,
            codes::BUSY
        );
        assert!(!state.used.contains_key(&second.0));
        // With room again the same nonce works.
        state
            .grant(
                second,
                token_hash("t3"),
                token_for("dev_b"),
                (NOW, NOW),
                CAPS,
            )
            .unwrap();
        // A full table of used nonces is 503 too.
        let one_used = Caps {
            tokens: 100,
            used_nonces: 2,
            used_per_key: 10,
        };
        assert_eq!(
            state
                .grant(
                    used(3, 3),
                    token_hash("t4"),
                    token_for("dev_c"),
                    (NOW, NOW),
                    one_used
                )
                .unwrap_err()
                .code,
            codes::BUSY
        );
        // Used nonces leave with their expiry on the nonce clock.
        state.purge(NOW, NOW + NONCE_SECS);
        assert!(state.used.is_empty());
        assert!(state.used_by_key.is_empty());
        // A device at its cap drops its oldest token, also with the table full.
        let mut state = AuthState::default();
        for index in 0..TOKENS_PER_DEVICE {
            state
                .grant(
                    used(10 + index as u8, 4),
                    token_hash(&format!("d{index}")),
                    token_for("dev_d"),
                    (NOW, NOW),
                    CAPS,
                )
                .unwrap();
        }
        let full = Caps {
            tokens: TOKENS_PER_DEVICE,
            used_nonces: 100,
            used_per_key: 100,
        };
        state
            .grant(
                used(99, 4),
                token_hash("d-new"),
                token_for("dev_d"),
                (NOW, NOW),
                full,
            )
            .unwrap();
        assert_eq!(state.tokens.len(), TOKENS_PER_DEVICE);
        assert!(!state.tokens.contains_key(&token_hash("d0")));
    }

    #[test]
    fn one_key_cannot_fill_the_table_of_used_nonces() {
        let mut state = AuthState::default();
        let caps = Caps {
            tokens: 1000,
            used_nonces: 1000,
            used_per_key: 3,
        };
        for seed in 0..3 {
            state
                .grant(
                    used(seed, 1),
                    token_hash(&format!("a{seed}")),
                    token_for("dev_a"),
                    (NOW, NOW),
                    caps,
                )
                .unwrap();
        }
        // The fourth nonce of the same key in the minute: 429 for that key, unused.
        let fourth = used(3, 1);
        assert_eq!(
            state
                .grant(
                    fourth,
                    token_hash("a3"),
                    token_for("dev_a"),
                    (NOW, NOW),
                    caps
                )
                .unwrap_err()
                .code,
            codes::RATE_LIMITED
        );
        assert!(!state.used.contains_key(&fourth.0));
        // Another key signs in as before.
        state
            .grant(
                used(50, 2),
                token_hash("b0"),
                token_for("dev_b"),
                (NOW, NOW),
                caps,
            )
            .unwrap();
        // When the first nonces expire, the key signs in again.
        state
            .grant(
                fourth,
                token_hash("a3"),
                token_for("dev_a"),
                (NOW, NOW + NONCE_SECS),
                caps,
            )
            .unwrap();
        assert_eq!(state.used_by_key.get(&[1u8; 32]).copied(), Some(1));
    }

    #[test]
    fn the_nonce_clock_never_goes_back() {
        let mut clock = NonceClock::default();
        assert_eq!(clock.tick(NOW), NOW);
        assert_eq!(clock.tick(NOW + 10), NOW + 10);
        // The wall clock is set back an hour: the nonce clock stands still, then follows
        // the wall clock forward from there.
        assert_eq!(clock.tick(NOW - 3600), NOW + 10);
        assert_eq!(clock.tick(NOW - 3590), NOW + 20);
        // A used nonce stays used through the step back: it never grants twice.
        let mut state = AuthState::default();
        let nonce = used(7, 7);
        let first = state.clock.tick(NOW);
        state
            .grant(
                nonce,
                token_hash("x1"),
                token_for("dev_x"),
                (NOW, first),
                CAPS,
            )
            .unwrap();
        let later = state.clock.tick(NOW + 120);
        state.purge(NOW + 120, later);
        assert!(state.used.is_empty());
        let back = state.clock.tick(NOW + 5);
        assert!(back >= NOW + 120, "the clock went back");
        let accounts = Accounts::new(None).unwrap();
        let key = [9u8; 32];
        let issued = accounts.nonce_clock(NOW);
        let text = accounts
            .new_nonce("acc_aaaaaaaaaa", &key, issued + NONCE_SECS)
            .unwrap();
        let after = accounts.nonce_clock(NOW + 120);
        let set_back = accounts.nonce_clock(NOW + 5);
        assert!(set_back >= after);
        assert!(
            accounts
                .check_nonce(&text, "acc_aaaaaaaaaa", &key, set_back)
                .is_none(),
            "an expired nonce stays expired when the wall clock goes back"
        );
    }

    #[test]
    fn recovery_failures_count_per_account_and_prefix_in_a_capped_table() {
        let mut state = RecoveryState::default();
        let prefix = [1u8; 32];
        for _ in 0..RECOVERY_TRIES_PER_HOUR {
            state
                .fail(Tried::Known("acc_a"), &prefix, NOW, 100)
                .unwrap();
        }
        assert_eq!(
            state
                .fail(Tried::Known("acc_a"), &prefix, NOW, 100)
                .unwrap_err()
                .code,
            codes::RATE_LIMITED
        );
        // Another account from the same prefix goes on until the prefix's limit.
        let mut account = 0;
        while state
            .fail(Tried::Known(&format!("acc_{account}")), &prefix, NOW, 100)
            .is_ok()
        {
            account += 1;
        }
        assert_eq!(
            u32::try_from(account).unwrap() + RECOVERY_TRIES_PER_HOUR,
            RECOVERY_PREFIX_TRIES_PER_HOUR
        );
        // Another prefix is free for another account; the hour ends both.
        state
            .fail(Tried::Known("acc_new"), &[2u8; 32], NOW, 100)
            .unwrap();
        state
            .fail(Tried::Known("acc_a"), &prefix, NOW + 3600, 100)
            .unwrap();
        // A full table: a new account is 503 and is not counted.
        let mut state = RecoveryState::default();
        state.fail(Tried::Known("acc_a"), &prefix, NOW, 1).unwrap();
        assert_eq!(
            state
                .fail(Tried::Known("acc_b"), &prefix, NOW, 1)
                .unwrap_err()
                .code,
            codes::BUSY
        );
        assert!(!state.ids.contains_key("acc_b"));
        assert_eq!(
            state
                .fail(Tried::Known("acc_a"), &[3u8; 32], NOW, 1)
                .unwrap_err()
                .code,
            codes::BUSY
        );
        state.fail(Tried::Known("acc_a"), &prefix, NOW, 1).unwrap();
    }

    #[test]
    fn an_unknown_account_id_has_the_rule_of_an_existing_one() {
        // The same answers over 6 tries from fresh prefixes: 5 failures, then 429.
        let answers = |tried: Tried<'_>| {
            let mut state = RecoveryState::default();
            (0u8..6)
                .map(|index| {
                    state
                        .fail(tried, &[index; 32], NOW, 100)
                        .map_err(|error| error.code)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            answers(Tried::Unknown("acc_b")),
            answers(Tried::Known("acc_a"))
        );
        assert_eq!(
            answers(Tried::Unknown("acc_b"))[5],
            Err(codes::RATE_LIMITED)
        );
        // The prefix limit is the same for both kinds.
        let mut state = RecoveryState::default();
        let prefix = [1u8; 32];
        let mut tries = 0;
        while state
            .fail(Tried::Unknown(&format!("acc_{tries}")), &prefix, NOW, 100)
            .is_ok()
        {
            tries += 1;
        }
        assert_eq!(tries, RECOVERY_PREFIX_TRIES_PER_HOUR);
        assert_eq!(
            state
                .fail(Tried::Known("acc_a"), &prefix, NOW, 100)
                .unwrap_err(),
            state
                .fail(Tried::Unknown("acc_z"), &prefix, NOW, 100)
                .unwrap_err()
        );
        // A full table: a new id is 503 for both kinds.
        let mut state = RecoveryState::default();
        state
            .fail(Tried::Unknown("acc_b"), &prefix, NOW, 1)
            .unwrap();
        for tried in [Tried::Unknown("acc_c"), Tried::Known("acc_d")] {
            assert_eq!(
                state.fail(tried, &prefix, NOW, 1).unwrap_err().code,
                codes::BUSY
            );
        }
        // The hour ends them.
        state
            .fail(Tried::Unknown("acc_c"), &prefix, NOW + 3600, 1)
            .unwrap();
    }

    #[test]
    fn a_known_and_an_unknown_id_get_the_same_answer_in_every_table_state() {
        // Each state of the table, filled by failures of known or of unknown ids from one
        // client prefix: a new id of either kind gets the same answer, so no answer tells
        // them apart.
        fn tried(known: bool, id: &str) -> Tried<'_> {
            if known {
                Tried::Known(id)
            } else {
                Tried::Unknown(id)
            }
        }
        for known in [true, false] {
            for filled in 0..4u8 {
                let state = || {
                    let mut state = RecoveryState::default();
                    for index in 0..filled {
                        let id = format!("acc_fill{index}");
                        state.fail(tried(known, &id), &[0u8; 32], NOW, 2).ok();
                    }
                    state
                };
                let answer = |tried: Tried<'_>| {
                    state()
                        .fail(tried, &[0u8; 32], NOW, 2)
                        .map_err(|error| error.code)
                };
                assert_eq!(
                    answer(Tried::Known("acc_known")),
                    answer(Tried::Unknown("acc_unknown")),
                    "{filled} entries"
                );
            }
        }
    }
}
