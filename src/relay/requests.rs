//! Requests through Apassy Connect (contract connect-requests-v1): a device of the account
//! asks for the requests of a vault without a code, and the Mac that holds them names the
//! route to its node.
//!
//! The records go through the synced vault (`Vault::write_requests_record`), so only the
//! devices with the open vault read them, and Connect never does. Each one is signed by the
//! account device key of the device that wrote it, and it counts only while that key is in
//! the verified device list of the account.
//!
//! - An **offer** ([`Offer`]) is what a device wants to answer with: its name, its kind, its
//!   relay key, and its answer key, signed by the relay key itself. An Apple Watch has no
//!   account key; its iPhone puts the offer of the watch into an ask of its own.
//! - An **ask** ([`Ask`]) is an offer that a device of the account sends for one vault.
//! - A **link** ([`link_device`]) says which device of the account a trusted device is.
//! - A **route** ([`Route`]) is where the questions team of the vault is now: the node of the
//!   Mac that wrote it, its pin, and its addresses with the Connect route.
//! - A **queue** ([`MacQueue`]) is the team of the own requests of one more Mac, on its own
//!   node, with the numbers of the devices there. Each Mac writes only its own record, so the
//!   queues do not depend on each other or on the Mac that holds the questions team.
//!
//! Nothing here trusts a device by its name. An ask gives no right at all: only the owner
//! check on the Mac that holds the questions team does (`crate::host::requests`), for the
//! exact keys of the ask.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::connect::device_key::REQUESTS_TAG;
use crate::connect::{AccountSigner, AccountState};
use crate::questions::envelope::{Sealed, open};
use crate::relay::membership::{new_device_uuid, primary_membership, this_device_removed};
use crate::relay::pairing::{Handoff, ecdh_key};
use crate::sync::{
    DeviceKey, SyncError, decode_b64u, encode_b64u, membership_relay_url, sha256_hex,
    verify_signature,
};
use crate::vault::{
    AllowedDevice, MAX_TRUSTED_DEVICE_NAME_BYTES, MembershipPurpose, RelayMembership,
    TrustedDevice, TrustedDeviceKind, Vault, VaultError, VaultErrorKind, VaultResult,
};

mod watch;

pub use watch::{
    GRANT_PREFIX, GRANT_SECONDS, GrantText, OtherWatch, Removal, SwitchState, SwitchView,
    WatchGrant, WatchReport, check_grant, confirm_without_queue, pending_removal, prepare_grant,
    publish_removals, removals_due, revoke_watch, revoked_numbers, watch_identity, watch_removal,
    watch_switch, write_grant,
};

/// The record of an ask: this prefix and [`ask_id`].
pub const ASK_PREFIX: &str = "requests-ask-v1:";
/// The record that links a trusted device to its account device: this prefix and the UUID of
/// its row.
pub const DEVICE_PREFIX: &str = "requests-device-v1:";
/// The record of the own requests queue of a Mac: this prefix and the UUID of its row.
pub const MAC_PREFIX: &str = "requests-mac-v1:";
/// The record of the route.
pub const ROUTE_RECORD: &str = "requests-team-v1";
/// What the relay key of an offer signs, before the offer. The account key never signs it.
const KEY_TAG: &str = "apassy-connect requests-key v1";
/// An ask ends after this without an answer.
pub const ASK_SECONDS: u64 = 30 * 24 * 60 * 60;
/// The clock of another device may be ahead by this much.
const AHEAD_SECONDS: u64 = 10 * 60;
/// What an ask that ended says: it was allowed, refused, or taken back.
const CLOSED: &[u8] = br#"{"v":1,"closed":true}"#;

/// The account as this device knows it: the origin, the account, and the keys of its
/// verified devices (X9.63).
#[derive(Clone, Debug)]
pub struct Account {
    pub origin: String,
    pub account_id: String,
    pub known: Vec<Vec<u8>>,
}

impl From<&AccountState> for Account {
    fn from(state: &AccountState) -> Self {
        Self {
            origin: state.origin.clone(),
            account_id: state.account_id.clone(),
            known: state.known_keys(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfferBody {
    v: u8,
    kind: TrustedDeviceKind,
    name: String,
    /// The relay key, b64u of X9.63.
    sign_key: String,
    /// The answer key of an iPhone or a watch; `null` for a Mac.
    answer_key: Option<String>,
    at: u64,
}

/// The signed text of an offer, as it travels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOffer {
    offer: String,
    key_signature: String,
}

/// What a device wants to answer with. Read only from a [`SignedOffer`] that verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub kind: TrustedDeviceKind,
    pub name: String,
    pub sign_key: Vec<u8>,
    pub answer_key: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskBody {
    v: u8,
    vault_id: String,
    account_id: String,
    origin: String,
    offer: SignedOffer,
    at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteBody {
    v: u8,
    vault_id: String,
    account_id: String,
    origin: String,
    team_id: String,
    relay_url: String,
    pin: String,
    alt: Vec<String>,
    /// The relay key of the Mac in the team.
    mac_key: String,
    at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkBody {
    v: u8,
    vault_id: String,
    account_id: String,
    origin: String,
    /// The UUID of the trusted device row, and its relay key.
    device: String,
    sign_key: String,
    /// The account key of the same device.
    device_account_key: String,
    at: u64,
}

/// The body of a [`MAC_PREFIX`] record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MacBody {
    v: u8,
    vault_id: String,
    account_id: String,
    origin: String,
    /// The questions team of the vault, in which a Mac allowed this one.
    primary_team: String,
    /// The UUID of the row of the Mac, and its relay key: the one of its row.
    mac: String,
    mac_key: String,
    /// The team of its own requests on its own node, and the way there.
    team_id: String,
    relay_url: String,
    pin: String,
    alt: Vec<String>,
    /// Every device of the team, with the Mac itself.
    devices: Vec<MacNumber>,
    at: u64,
}

/// The number of the device with the relay key `key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MacNumber {
    key: String,
    number: u64,
}

/// A [`MacBody`], signed by the account key of the Mac and by its relay key: the account says
/// that it is a device of the owner, the relay key that it is exactly the trusted Mac.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MacSigned {
    v: u8,
    body: String,
    account_key: String,
    signature: String,
    key_signature: String,
}

/// A record signed by an account device key.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    v: u8,
    body: String,
    account_key: String,
    signature: String,
}

/// An ask that verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub id: String,
    pub offer: Offer,
    /// The account device key that signed it.
    pub account_key: Vec<u8>,
    pub at: u64,
    /// The SHA-256 of the whole signed offer ([`SignedOffer::sha256`]).
    pub offer_sha256: String,
}

impl Ask {
    /// A name for exactly this ask: its id, kind, device name, relay key, answer key, and
    /// account key. The owner allows the ask that the app showed, so a later record under the
    /// same id with anything else in it has another revision. The time is not in it: the same
    /// device can ask again.
    pub fn revision(&self) -> String {
        let answer_key = self
            .offer
            .answer_key
            .as_deref()
            .map(encode_b64u)
            .unwrap_or_default();
        // No part holds a control character, so the separator is unambiguous.
        let text = [
            "apassy requests-revision v1",
            &self.id,
            self.offer.kind.as_str(),
            &self.offer.name,
            &encode_b64u(&self.offer.sign_key),
            &answer_key,
            &encode_b64u(&self.account_key),
        ]
        .join("\0");
        sha256_hex(text.as_bytes())
    }
}

/// A route that verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub team_id: String,
    pub relay_url: String,
    pub pin: String,
    pub alt: Vec<String>,
    pub mac_key: Vec<u8>,
}

fn invalid() -> VaultError {
    VaultError::new(VaultErrorKind::InvalidInput)
}

fn point(text: &str) -> Option<Vec<u8>> {
    decode_b64u(text).filter(|key| p256::PublicKey::from_sec1_bytes(key).is_ok() && key.len() == 65)
}

fn fresh(at: u64, now: u64, lives: u64) -> bool {
    at <= now.saturating_add(AHEAD_SECONDS) && now <= at.saturating_add(lives)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.len() <= MAX_TRUSTED_DEVICE_NAME_BYTES
        && !name.chars().any(char::is_control)
}

/// The name of an ask: 16 hex characters of the SHA-256 of the relay key. A device that asks
/// again overwrites its own ask.
pub fn ask_id(sign_key: &[u8]) -> String {
    sha256_hex(sign_key)[..16].to_owned()
}

fn tagged(tag: &str, what: &str, text: &str) -> Vec<u8> {
    format!("{tag}\0{what}\0{text}").into_bytes()
}

impl SignedOffer {
    /// The offer of this device: `key` is its relay key, `answer_key` the key that signs its
    /// answers (an iPhone and a watch have one, a Mac has none).
    pub fn new(
        kind: TrustedDeviceKind,
        name: &str,
        key: &DeviceKey,
        answer_key: Option<&[u8]>,
        now: u64,
    ) -> VaultResult<Self> {
        let body = OfferBody {
            v: 1,
            kind,
            name: name.trim().to_owned(),
            sign_key: encode_b64u(key.public_key()),
            answer_key: answer_key.map(encode_b64u),
            at: now,
        };
        let offer = serde_json::to_string(&body).map_err(|_| invalid())?;
        let signature = key
            .sign(&tagged(KEY_TAG, "offer", &offer))
            .map_err(|_| invalid())?;
        let signed = Self {
            offer,
            key_signature: encode_b64u(&signature),
        };
        signed.open(now).ok_or_else(invalid)?;
        Ok(signed)
    }

    /// The hex SHA-256 of the offer with its signature, as it travels.
    pub fn sha256(&self) -> VaultResult<String> {
        let text = serde_json::to_vec(self).map_err(|_| invalid())?;
        Ok(sha256_hex(&text))
    }

    /// The offer, when its relay key signed it and every field has its form. An iPhone and a
    /// watch need an answer key that is not their relay key; a Mac has none.
    pub fn open(&self, now: u64) -> Option<Offer> {
        let body: OfferBody = serde_json::from_str(&self.offer).ok()?;
        let sign_key = point(&body.sign_key)?;
        let answer_key = match (&body.answer_key, body.kind) {
            (Some(key), TrustedDeviceKind::Iphone | TrustedDeviceKind::Watch) => {
                Some(point(key).filter(|key| *key != sign_key)?)
            }
            (None, TrustedDeviceKind::Mac) => None,
            _ => return None,
        };
        let signature = decode_b64u(&self.key_signature)?;
        (body.v == 1
            && valid_name(&body.name)
            && fresh(body.at, now, ASK_SECONDS)
            && verify_signature(
                &sign_key,
                &tagged(KEY_TAG, "offer", &self.offer),
                &signature,
            ))
        .then_some(Offer {
            kind: body.kind,
            name: body.name,
            sign_key,
            answer_key,
        })
    }
}

fn seal(signer: &AccountSigner, what: &str, body: &impl Serialize) -> VaultResult<Vec<u8>> {
    let body = serde_json::to_string(body).map_err(|_| invalid())?;
    let signature = signer
        .sign(&tagged(REQUESTS_TAG, what, &body))
        .map_err(|_| invalid())?;
    serde_json::to_vec(&Signed {
        v: 1,
        body,
        account_key: signer.public_key_b64u(),
        signature: encode_b64u(&signature),
    })
    .map_err(|_| invalid())
}

/// The body of a record that a verified device of the account signed, and that key.
fn unseal<T: serde::de::DeserializeOwned>(
    value: &[u8],
    what: &str,
    account: &Account,
) -> Option<(T, Vec<u8>)> {
    let signed: Signed = serde_json::from_slice(value).ok()?;
    let key = point(&signed.account_key).filter(|key| account.known.contains(key))?;
    let signature = decode_b64u(&signed.signature)?;
    (signed.v == 1
        && verify_signature(&key, &tagged(REQUESTS_TAG, what, &signed.body), &signature))
    .then_some(())?;
    Some((serde_json::from_str(&signed.body).ok()?, key))
}

/// Write the ask of `offer` for the open vault, signed by this device of the account.
/// Returns its id.
pub fn write_ask(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    offer: &SignedOffer,
    now: u64,
) -> VaultResult<String> {
    let opened = offer.open(now).ok_or_else(invalid)?;
    if watch::ended_keys(vault, &opened)? {
        return Err(VaultError::new(VaultErrorKind::AlreadyExists));
    }
    let id = ask_id(&opened.sign_key);
    let value = ask_record(vault, account, signer, offer, now)?;
    vault.write_requests_record(&format!("{ASK_PREFIX}{id}"), &value)?;
    Ok(id)
}

/// The signed ask of `offer` for the open vault.
fn ask_record(
    vault: &Vault,
    account: &Account,
    signer: &AccountSigner,
    offer: &SignedOffer,
    at: u64,
) -> VaultResult<Vec<u8>> {
    let body = AskBody {
        v: 1,
        vault_id: vault.sync_identity()?.vault_id,
        account_id: account.account_id.clone(),
        origin: account.origin.clone(),
        offer: offer.clone(),
        at,
    };
    seal(signer, "ask", &body)
}

/// End the ask `id`: it was refused or taken back. The grant of a watch ends with it, and for good:
/// without a row that trusts them already, the keys of an ask with a grant are revoked in the same
/// transaction, so the old ask and the old grant together allow nothing either. An unknown id
/// changes nothing.
pub fn close_ask(vault: &mut Vault, id: &str) -> VaultResult<()> {
    let name = format!("{ASK_PREFIX}{id}");
    let Some(ask) = vault.read_vault_secret(&name)? else {
        return Ok(());
    };
    let mut records = vec![(name, CLOSED.to_vec())];
    if let Some(grant) = watch::closed_grant(vault, id)? {
        records.push(grant);
        if let Some((sign_key, answer_key)) = watch::refused_keys(vault, id, &ask)? {
            return vault.revoke_watch_keys(&sign_key, Some(&answer_key), &records);
        }
    }
    vault.write_requests_records(&records)
}

/// The open asks of the vault that verify: signed by a device of the account, for this vault
/// and this account, not too old, under the id of their own key, and without a key of a
/// removed device. Any other record is left out.
pub fn open_asks(vault: &Vault, account: &Account, now: u64) -> VaultResult<Vec<Ask>> {
    let vault_id = vault.sync_identity()?.vault_id;
    let mut out = Vec::new();
    for (id, value) in vault.requests_records(ASK_PREFIX)? {
        let Some((body, account_key)) = unseal::<AskBody>(&value, "ask", account) else {
            continue;
        };
        let Some(offer) = body.offer.open(now) else {
            continue;
        };
        if body.v != 1
            || body.vault_id != vault_id
            || body.account_id != account.account_id
            || body.origin != account.origin
            || !fresh(body.at, now, ASK_SECONDS)
            || ask_id(&offer.sign_key) != id
            || watch::ended_keys(vault, &offer)?
        {
            continue;
        }
        out.push(Ask {
            id,
            offer,
            account_key,
            at: body.at,
            offer_sha256: body.offer.sha256()?,
        });
    }
    Ok(out)
}

/// Take back the ask that this iPhone sent for the watch of `offer`; `own` is the account key
/// of this iPhone. Returns whether an ask was open: an allowed, refused, or old one is not.
/// `InvalidInput`: the open ask is of another device of the account, or it has other keys, so
/// it is not the ask of this offer.
pub fn cancel_watch_ask(
    vault: &mut Vault,
    account: &Account,
    own: &[u8],
    offer: &Offer,
    now: u64,
) -> VaultResult<bool> {
    if offer.kind != TrustedDeviceKind::Watch {
        return Err(invalid());
    }
    let id = ask_id(&offer.sign_key);
    let Some(ask) = open_asks(vault, account, now)?
        .into_iter()
        .find(|ask| ask.id == id)
    else {
        return Ok(false);
    };
    // The name of the watch can change between two offers; its keys and its kind cannot.
    if ask.account_key != own
        || ask.offer.kind != offer.kind
        || ask.offer.sign_key != offer.sign_key
        || ask.offer.answer_key != offer.answer_key
    {
        return Err(invalid());
    }
    close_ask(vault, &id)?;
    Ok(true)
}

/// Whether the ask of the watch of `offer` ended without an allowance: a Mac refused it, or it
/// was taken back. [`allow_ask`] writes the row, the route, and the end of the ask in one
/// transaction, so an ended ask without them was not allowed.
pub fn watch_ask_ended(
    vault: &Vault,
    account: &Account,
    offer: &Offer,
    now: u64,
) -> VaultResult<bool> {
    let ended = vault
        .read_vault_secret(&format!("{ASK_PREFIX}{}", ask_id(&offer.sign_key)))?
        .is_some_and(|value| value.as_slice() == CLOSED);
    if !ended {
        return Ok(false);
    }
    let Some(row) = existing_device(vault, offer)? else {
        return Ok(true);
    };
    // A move writes the row before the route: without a route the rest is on its way.
    let Some(route) = read_route(vault, account, now)? else {
        return Ok(false);
    };
    Ok(!row.relay_devices.contains_key(&route.team_id) || !vault.requests_on(&row.uuid)?)
}

/// Keep which device of the account the trusted device `uuid` is: the one whose account key
/// signed the ask that the owner allowed. The app shows one row for both; no right comes from
/// it. A watch gets no link: the account key of its ask is that of its iPhone. The same link
/// writes nothing.
pub fn link_device(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    uuid: &str,
    device_account_key: &[u8],
    now: u64,
) -> VaultResult<()> {
    let device = vault
        .trusted_device(uuid)?
        .ok_or_else(|| VaultError::new(VaultErrorKind::NotFound))?;
    match link_record(
        vault,
        account,
        signer,
        (
            device.uuid.as_str(),
            device.kind,
            device.sign_key.as_slice(),
        ),
        device_account_key,
        now,
    )? {
        Some(value) => vault.write_requests_record(&link_name(uuid), &value),
        None => Ok(()),
    }
}

/// The signed link of [`link_device`] for the row `(uuid, kind, relay key)`, or `None` when
/// there is nothing to write.
fn link_record(
    vault: &Vault,
    account: &Account,
    signer: &AccountSigner,
    (uuid, kind, sign_key): (&str, TrustedDeviceKind, &[u8]),
    device_account_key: &[u8],
    now: u64,
) -> VaultResult<Option<Vec<u8>>> {
    if kind == TrustedDeviceKind::Watch
        || read_link(vault, account, uuid, sign_key)?.as_deref() == Some(device_account_key)
    {
        return Ok(None);
    }
    let body = LinkBody {
        v: 1,
        vault_id: vault.sync_identity()?.vault_id,
        account_id: account.account_id.clone(),
        origin: account.origin.clone(),
        device: uuid.to_owned(),
        sign_key: encode_b64u(sign_key),
        device_account_key: encode_b64u(device_account_key),
        at: now,
    };
    seal(signer, "device", &body).map(Some)
}

/// Write everything that the owner's allowance of `ask` changes in the vault, in one
/// transaction: the route to the team of `member`, the trusted row of the device (the one with
/// exactly its keys, else a new one) with its `number` in that team, its link, its requests on,
/// and the end of the ask. After an error the vault is as it was. The caller checked the owner,
/// and under the same lock that the ask stands. Returns the UUID of the row.
pub fn allow_ask(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    ask: &Ask,
    member: &RelayMembership,
    number: u64,
    now: u64,
) -> VaultResult<String> {
    let offer = &ask.offer;
    let uuid = match existing_device(vault, offer)? {
        Some(device) => device.uuid,
        None => new_device_uuid()?,
    };
    let mut records = Vec::new();
    if let Some(value) = route_record(vault, account, signer, member, now)? {
        records.push((ROUTE_RECORD.to_owned(), value));
    }
    let row = (uuid.as_str(), offer.kind, offer.sign_key.as_slice());
    if let Some(value) = link_record(vault, account, signer, row, &ask.account_key, now)? {
        records.push((link_name(&uuid), value));
    }
    records.push((format!("{ASK_PREFIX}{}", ask.id), CLOSED.to_vec()));
    records.extend(watch::closed_grant(vault, &ask.id)?);
    vault.allow_requests(
        &AllowedDevice {
            uuid: &uuid,
            name: &offer.name,
            kind: offer.kind,
            sign_key: &offer.sign_key,
            answer_key: offer.answer_key.as_deref(),
            team_id: &member.team_id,
            relay_device_id: number,
        },
        &records,
    )?;
    Ok(uuid)
}

/// A UUID of an older build can hold capital letters: the name of a record is lowercase.
fn link_name(uuid: &str) -> String {
    format!("{DEVICE_PREFIX}{}", uuid.to_ascii_lowercase())
}

/// The account key of the device `uuid` with the relay key `sign_key`, when a verified device
/// of the account signed the link for exactly that row and that key, and that account key is
/// still in the list.
fn read_link(
    vault: &Vault,
    account: &Account,
    uuid: &str,
    sign_key: &[u8],
) -> VaultResult<Option<Vec<u8>>> {
    let Some(value) = vault.read_vault_secret(&link_name(uuid))? else {
        return Ok(None);
    };
    let Some((body, _)) = unseal::<LinkBody>(&value, "device", account) else {
        return Ok(None);
    };
    let holds = body.v == 1
        && body.vault_id == vault.sync_identity()?.vault_id
        && body.account_id == account.account_id
        && body.origin == account.origin
        && body.device == uuid
        && point(&body.sign_key).as_deref() == Some(sign_key);
    Ok(point(&body.device_account_key).filter(|key| holds && account.known.contains(key)))
}

/// The account keys of the live trusted devices, by the UUID of the row: from the link that a
/// Mac kept, else from an open ask of `asks` with exactly the keys of the row. Never by a name,
/// and never for a watch.
pub fn device_links(
    vault: &Vault,
    account: &Account,
    asks: &[Ask],
) -> VaultResult<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for device in vault.trusted_devices()? {
        if device.kind == TrustedDeviceKind::Watch {
            continue;
        }
        let key = match read_link(vault, account, &device.uuid, &device.sign_key)? {
            Some(key) => Some(key),
            None => asks
                .iter()
                .find(|ask| {
                    ask.offer.sign_key == device.sign_key
                        && ask.offer.answer_key == device.answer_key
                        && ask.offer.kind == device.kind
                })
                .map(|ask| ask.account_key.clone()),
        };
        if let Some(key) = key {
            out.insert(device.uuid, key);
        }
    }
    Ok(out)
}

/// The live trusted device that `offer` belongs to: the row with exactly its relay key.
/// `Err(InvalidInput)`: that row has another answer key or another kind, so the offer is not
/// of that device, whatever its name says.
pub fn existing_device(vault: &Vault, offer: &Offer) -> VaultResult<Option<TrustedDevice>> {
    let Some(device) = vault
        .trusted_devices()?
        .into_iter()
        .find(|device| device.sign_key == offer.sign_key)
    else {
        return Ok(None);
    };
    if device.kind != offer.kind || device.answer_key != offer.answer_key {
        return Err(invalid());
    }
    Ok(Some(device))
}

/// Name the questions team of the vault for the devices of the account. `member` is this
/// Mac's membership in it, with the pin and the addresses that the other devices use. The
/// same route writes nothing.
pub fn publish_route(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    member: &RelayMembership,
    now: u64,
) -> VaultResult<()> {
    match route_record(vault, account, signer, member, now)? {
        Some(value) => vault.write_requests_record(ROUTE_RECORD, &value),
        None => Ok(()),
    }
}

/// The signed route of [`publish_route`], or `None` when the vault has the same one.
fn route_record(
    vault: &Vault,
    account: &Account,
    signer: &AccountSigner,
    member: &RelayMembership,
    now: u64,
) -> VaultResult<Option<Vec<u8>>> {
    let route = Route {
        team_id: member.team_id.clone(),
        relay_url: member.relay_url.clone(),
        pin: member.pin.clone().ok_or_else(invalid)?,
        alt: member.alt.clone(),
        mac_key: member.public_key.clone(),
    };
    if read_route(vault, account, now)?.as_ref() == Some(&route) {
        return Ok(None);
    }
    let body = RouteBody {
        v: 1,
        vault_id: vault.sync_identity()?.vault_id,
        account_id: account.account_id.clone(),
        origin: account.origin.clone(),
        team_id: route.team_id,
        relay_url: route.relay_url,
        pin: route.pin,
        alt: route.alt,
        mac_key: encode_b64u(&route.mac_key),
        at: now,
    };
    seal(signer, "team", &body).map(Some)
}

/// The route to the questions team of the vault, or `None`: there is none, or it does not
/// hold. It holds when a verified device of the account signed it for this vault, its team is
/// the questions team of the vault, the Mac that it names is a live trusted Mac of that team,
/// its address is pinned, and its dial goes through the account's own Connect.
pub fn read_route(vault: &Vault, account: &Account, now: u64) -> VaultResult<Option<Route>> {
    let Some(value) = vault.read_vault_secret(ROUTE_RECORD)? else {
        return Ok(None);
    };
    let Some((body, _)) = unseal::<RouteBody>(&value, "team", account) else {
        return Ok(None);
    };
    let Some(mac_key) = point(&body.mac_key) else {
        return Ok(None);
    };
    let holds = body.v == 1
        && body.vault_id == vault.sync_identity()?.vault_id
        && body.account_id == account.account_id
        && body.origin == account.origin
        && body.at <= now.saturating_add(AHEAD_SECONDS)
        && vault.questions_team()?.as_deref() == Some(body.team_id.as_str())
        && vault.trusted_devices()?.iter().any(|device| {
            device.kind == TrustedDeviceKind::Mac
                && device.sign_key == mac_key
                && device.relay_devices.contains_key(&body.team_id)
        });
    let route = Route {
        team_id: body.team_id,
        relay_url: body.relay_url,
        pin: body.pin,
        alt: body.alt,
        mac_key,
    };
    Ok((holds && route.address_holds(&account.origin)).then_some(route))
}

/// This Mac's own requests queue, from its local membership and its own record.
#[derive(Debug)]
pub struct OwnQueue {
    pub membership: RelayMembership,
    /// The numbers of the devices in its team, by relay key; this Mac is one of them.
    pub numbers: BTreeMap<Vec<u8>, u64>,
}

/// The requests queue of another Mac that this device is in.
#[derive(Debug)]
pub struct MacQueue {
    /// The Mac whose requests these are.
    pub mac: TrustedDevice,
    /// This device in the team of the queue, with the relay key that it has already.
    pub membership: RelayMembership,
    /// The Mac and this device, each with its number in the team. No other device is in the
    /// list, so a card of this queue counts only from this Mac.
    pub devices: Vec<TrustedDevice>,
}

/// The body of a queue record, the relay key that signed it, and the numbers of the devices by
/// relay key.
type OpenedMac = (MacBody, Vec<u8>, BTreeMap<Vec<u8>, u64>);

/// The body of a queue record that the relay key in it signed, that key, and the numbers.
fn open_mac(signed: &MacSigned) -> Option<OpenedMac> {
    let body: MacBody = serde_json::from_str(&signed.body).ok()?;
    let mac_key = point(&body.mac_key)?;
    let signature = decode_b64u(&signed.key_signature)?;
    if signed.v != 1
        || body.v != 1
        || !verify_signature(&mac_key, &tagged(KEY_TAG, "mac", &signed.body), &signature)
    {
        return None;
    }
    let mut numbers = BTreeMap::new();
    let mut used = BTreeSet::new();
    for device in &body.devices {
        if device.number == 0
            || !used.insert(device.number)
            || numbers.insert(point(&device.key)?, device.number).is_some()
        {
            return None;
        }
    }
    numbers
        .contains_key(&mac_key)
        .then_some((body, mac_key, numbers))
}

fn mac_name(uuid: &str) -> String {
    format!("{MAC_PREFIX}{}", uuid.to_ascii_lowercase())
}

/// This Mac's own requests queue, when it is in use: this Mac is a live device of the
/// questions team that the vault names, with the same relay key, and its own record names the
/// team of the queue. `None` in every other state: this Mac then asks through the questions
/// team, as before. It needs no account: only this Mac has the key that signs the record.
pub fn own_queue(vault: &Vault) -> VaultResult<Option<OwnQueue>> {
    let Some(membership) = vault.own_queue_membership()? else {
        return Ok(None);
    };
    let Some(primary) = primary_membership(vault)? else {
        return Ok(None);
    };
    if primary.public_key != membership.public_key
        || vault.questions_team()?.as_deref() != Some(primary.team_id.as_str())
        || vault.trusted_key_removed(&membership.public_key)?
    {
        return Ok(None);
    }
    let Some(uuid) = vault.live_mac_uuid(&membership.public_key)? else {
        return Ok(None);
    };
    let Some(value) = vault.read_vault_secret(&mac_name(&uuid))? else {
        return Ok(None);
    };
    let Some((body, mac_key, numbers)) = serde_json::from_slice::<MacSigned>(&value)
        .ok()
        .and_then(|signed| open_mac(&signed))
    else {
        return Ok(None);
    };
    let holds = body.vault_id == vault.sync_identity()?.vault_id
        && body.mac == uuid
        && mac_key == membership.public_key
        && body.team_id == membership.team_id
        && body.primary_team == primary.team_id
        && numbers.get(&mac_key) == Some(&membership.device_id);
    Ok(holds.then_some(OwnQueue {
        membership,
        numbers,
    }))
}

/// Whether this Mac serves its own requests: another Mac holds the questions team, and this
/// one is a live device of it through the node of that Mac. The first time it also needs the
/// link that the other Mac wrote after its owner check for exactly this account key
/// (section 5.1): a Mac that only a code paired asks through the questions team as before.
pub fn serves_own_queue(
    vault: &Vault,
    account: &Account,
    signer: &AccountSigner,
) -> VaultResult<bool> {
    let Some(primary) = primary_membership(vault)? else {
        return Ok(false);
    };
    if primary.pin.is_none()
        || primary.key_pkcs8.is_empty()
        || vault.questions_team()?.as_deref() != Some(primary.team_id.as_str())
        || !account.known.iter().any(|key| key == signer.public_key())
        || this_device_removed(vault, &primary)?
    {
        return Ok(false);
    }
    let Some(me) = vault.trusted_devices()?.into_iter().find(|device| {
        device.kind == TrustedDeviceKind::Mac
            && device.sign_key == primary.public_key
            && device.relay_devices.get(&primary.team_id) == Some(&primary.device_id)
    }) else {
        return Ok(false);
    };
    let kept = vault
        .own_queue_membership()?
        .is_some_and(|own| own.public_key == primary.public_key);
    Ok(kept
        || read_link(vault, account, &me.uuid, &me.sign_key)?.as_deref()
            == Some(signer.public_key()))
}

/// The devices that this Mac adds to its own queue: every other live device that a Mac
/// allowed in the questions team. A device that is off keeps its place; its answers are
/// refused. A revoked one is not there, also before its row went.
pub fn queue_recipients(vault: &Vault) -> VaultResult<Vec<TrustedDevice>> {
    let Some(primary) = primary_membership(vault)? else {
        return Ok(Vec::new());
    };
    let mut out = vault.trusted_devices()?;
    out.retain(|device| {
        device.sign_key != primary.public_key && device.relay_devices.contains_key(&primary.team_id)
    });
    let mut kept = Vec::new();
    for device in out {
        if !vault.watch_revoked(&device)? {
            kept.push(device);
        }
    }
    Ok(kept)
}

/// Name this Mac's own queue for the devices of the account. `member` is its membership there
/// with the pin and the addresses that the other devices use, one of them the Connect route
/// of the account; `numbers` are the devices of the team without this Mac. Only live devices
/// go into the record. The same queue writes nothing. `InvalidInput`: no Connect route, or
/// this Mac is no live device of the questions team.
pub fn publish_queue(
    vault: &mut Vault,
    account: &Account,
    signer: &AccountSigner,
    member: &RelayMembership,
    numbers: &BTreeMap<Vec<u8>, u64>,
    now: u64,
) -> VaultResult<()> {
    let primary = primary_membership(vault)?
        .filter(|primary| primary.public_key == member.public_key)
        .ok_or_else(invalid)?;
    let mac = vault
        .live_mac_uuid(&member.public_key)?
        .ok_or_else(invalid)?;
    let route = Route {
        team_id: member.team_id.clone(),
        relay_url: member.relay_url.clone(),
        pin: member.pin.clone().ok_or_else(invalid)?,
        alt: member.alt.clone(),
        mac_key: member.public_key.clone(),
    };
    if !route.dials_through(&account.origin) {
        return Err(invalid());
    }
    let mut devices = vec![MacNumber {
        key: encode_b64u(&member.public_key),
        number: member.device_id,
    }];
    devices.extend(queue_recipients(vault)?.iter().filter_map(|device| {
        Some(MacNumber {
            key: encode_b64u(&device.sign_key),
            number: *numbers.get(&device.sign_key)?,
        })
    }));
    let mut body = MacBody {
        v: 1,
        vault_id: vault.sync_identity()?.vault_id,
        account_id: account.account_id.clone(),
        origin: account.origin.clone(),
        primary_team: primary.team_id,
        mac,
        mac_key: encode_b64u(&member.public_key),
        team_id: route.team_id,
        relay_url: route.relay_url,
        pin: route.pin,
        alt: route.alt,
        devices,
        at: now,
    };
    let name = mac_name(&body.mac);
    if let Some(value) = vault.read_vault_secret(&name)?
        && let Some(((old, account_key), ..)) = read_mac(&value, account)
        && account_key == signer.public_key()
    {
        // Only the time differs: a new record would end the open scoped access for nothing.
        let at = std::mem::replace(&mut body.at, old.at);
        if serde_json::to_string(&body).ok() == serde_json::to_string(&old).ok() {
            return Ok(());
        }
        body.at = at;
    }
    let key = DeviceKey::from_pkcs8(member.key_pkcs8.clone()).map_err(|_| invalid())?;
    let body = serde_json::to_string(&body).map_err(|_| invalid())?;
    let signature = signer
        .sign(&tagged(REQUESTS_TAG, "mac", &body))
        .map_err(|_| invalid())?;
    let key_signature = key
        .sign(&tagged(KEY_TAG, "mac", &body))
        .map_err(|_| invalid())?;
    let value = serde_json::to_vec(&MacSigned {
        v: 1,
        body,
        account_key: signer.public_key_b64u(),
        signature: encode_b64u(&signature),
        key_signature: encode_b64u(&key_signature),
    })
    .map_err(|_| invalid())?;
    vault.write_requests_record(&name, &value)
}

/// A queue record that a verified device of the account and the relay key of its Mac signed:
/// the body with the account key, the relay key, and the numbers.
#[allow(clippy::type_complexity)]
fn read_mac(
    value: &[u8],
    account: &Account,
) -> Option<((MacBody, Vec<u8>), Vec<u8>, BTreeMap<Vec<u8>, u64>)> {
    let signed: MacSigned = serde_json::from_slice(value).ok()?;
    let account_key = point(&signed.account_key).filter(|key| account.known.contains(key))?;
    let signature = decode_b64u(&signed.signature)?;
    if !verify_signature(
        &account_key,
        &tagged(REQUESTS_TAG, "mac", &signed.body),
        &signature,
    ) {
        return None;
    }
    let (body, mac_key, numbers) = open_mac(&signed)?;
    Some(((body, account_key), mac_key, numbers))
}

/// The requests queues of the other Macs that this device is in now, by the UUID of the Mac.
/// The questions team is not one of them ([`read_route`], [`primary_membership`]).
///
/// A queue holds when a verified device of the account and the relay key of a live trusted Mac
/// signed it for this vault and this account; that Mac has a number in the questions team that
/// the vault names, so the owner allowed it; the address is pinned and has the Connect route
/// of the account; and this device is live, has its requests on, and has a number in the
/// queue. Nothing is stored: call it before each use, and again in the step that decides.
pub fn mac_queues(vault: &Vault, account: &Account, now: u64) -> VaultResult<Vec<MacQueue>> {
    let Some(member) = primary_membership(vault)?.filter(|member| !member.key_pkcs8.is_empty())
    else {
        return Ok(Vec::new());
    };
    queues_of(vault, account, &member.public_key, &member.key_pkcs8, now)
}

/// A queue record of a live trusted Mac of the questions team, whoever is in it.
struct SignedQueue {
    body: MacBody,
    mac: TrustedDevice,
    numbers: BTreeMap<Vec<u8>, u64>,
}

/// The queue records for the questions team `team` that a verified device of the account and the
/// relay key of a live trusted Mac of that team signed for this vault and this account. Its address
/// and its time are not checked here.
fn signed_queues(vault: &Vault, account: &Account, team: &str) -> VaultResult<Vec<SignedQueue>> {
    let vault_id = vault.sync_identity()?.vault_id;
    let trusted = vault.trusted_devices()?;
    let mut out = Vec::new();
    for (id, value) in vault.requests_records(MAC_PREFIX)? {
        let Some(((body, _), mac_key, numbers)) = read_mac(&value, account) else {
            continue;
        };
        let holds = body.vault_id == vault_id
            && body.account_id == account.account_id
            && body.origin == account.origin
            && body.primary_team == team
            && body.team_id != team
            && body.mac.to_ascii_lowercase() == id;
        let mac = trusted.iter().find(|device| {
            device.uuid == body.mac
                && device.kind == TrustedDeviceKind::Mac
                && device.sign_key == mac_key
                && device.relay_devices.contains_key(team)
        });
        if let Some(mac) = mac.filter(|_| holds) {
            out.push(SignedQueue {
                mac: mac.clone(),
                body,
                numbers,
            });
        }
    }
    Ok(out)
}

/// [`mac_queues`] for the trusted device with the relay key `public_key`.
fn queues_of(
    vault: &Vault,
    account: &Account,
    public_key: &[u8],
    key_pkcs8: &zeroize::Zeroizing<Vec<u8>>,
    now: u64,
) -> VaultResult<Vec<MacQueue>> {
    let Some(team) = vault.questions_team()? else {
        return Ok(Vec::new());
    };
    let trusted: Vec<TrustedDevice> = vault
        .trusted_devices()?
        .into_iter()
        .filter(|device| device.relay_devices.contains_key(&team))
        .collect();
    let Some(me) = trusted.iter().find(|device| device.sign_key == public_key) else {
        return Ok(Vec::new());
    };
    if !vault.requests_on(&me.uuid)? {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for queue in signed_queues(vault, account, &team)? {
        let SignedQueue { body, mac, numbers } = queue;
        let holds = mac.uuid != me.uuid && body.at <= now.saturating_add(AHEAD_SECONDS);
        let (Some(number), Some(mac_number)) =
            (numbers.get(public_key), numbers.get(&mac.sign_key))
        else {
            continue;
        };
        let route = Route {
            team_id: body.team_id,
            relay_url: body.relay_url,
            pin: body.pin,
            alt: body.alt,
            mac_key: mac.sign_key.clone(),
        };
        if holds && route.dials_through(&account.origin) {
            out.push(MacQueue::new(
                &route,
                (&mac, *mac_number),
                (me, *number),
                key_pkcs8,
            ));
        }
    }
    Ok(out)
}

impl MacQueue {
    fn new(
        route: &Route,
        (mac, mac_number): (&TrustedDevice, u64),
        (me, number): (&TrustedDevice, u64),
        key_pkcs8: &zeroize::Zeroizing<Vec<u8>>,
    ) -> Self {
        let numbered = |device: &TrustedDevice, number| {
            let mut device = device.clone();
            device.relay_devices.insert(route.team_id.clone(), number);
            device
        };
        let mac = numbered(mac, mac_number);
        Self {
            devices: vec![mac.clone(), numbered(me, number)],
            mac,
            membership: route.membership(number, &me.sign_key, key_pkcs8),
        }
    }
}

impl Route {
    fn address_holds(&self, origin: &str) -> bool {
        // The key is not read for the address.
        let shape = self.membership(1, &[], &zeroize::Zeroizing::new(Vec::new()));
        membership_relay_url(&shape).is_ok_and(|url| {
            url.pin().is_some() && url.tunnel().is_none_or(|tunnel| tunnel.is_through(origin))
        })
    }

    /// The address is pinned and one of its ways is the Connect route of `origin`.
    fn dials_through(&self, origin: &str) -> bool {
        let shape = self.membership(1, &[], &zeroize::Zeroizing::new(Vec::new()));
        membership_relay_url(&shape).is_ok_and(|url| {
            url.pin().is_some() && url.tunnel().is_some_and(|tunnel| tunnel.is_through(origin))
        })
    }

    fn membership(
        &self,
        device_id: u64,
        public_key: &[u8],
        key_pkcs8: &zeroize::Zeroizing<Vec<u8>>,
    ) -> RelayMembership {
        RelayMembership {
            team_id: self.team_id.clone(),
            relay_url: self.relay_url.clone(),
            device_id,
            public_key: public_key.to_vec(),
            key_pkcs8: key_pkcs8.clone(),
            purposes: BTreeSet::from([MembershipPurpose::Questions]),
            created_at: 0,
            pin: Some(self.pin.clone()),
            alt: self.alt.clone(),
        }
    }
}

/// Bring this device to the route of the vault: with the key that waits, or with the key that
/// it answers with already. It takes only a team in which its own trusted device row, found by
/// its exact key, has a number: the Mac wrote that number after its owner check. Returns
/// whether something changed. No relay call.
pub fn take_route(vault: &mut Vault, account: &Account, now: u64) -> VaultResult<bool> {
    let Some(route) = read_route(vault, account, now)? else {
        return Ok(false);
    };
    let member = primary_membership(vault)?;
    let waiting = vault.requests_ask_key()?;
    // The waiting key goes first: a device that was removed and asked again still holds the
    // membership of its removed key.
    for key in waiting.iter().chain(&member) {
        if key.key_pkcs8.is_empty()
            || key.public_key == route.mac_key
            || key.team_id == route.team_id
        {
            continue;
        }
        let number = vault
            .trusted_devices()?
            .into_iter()
            .find(|device| device.sign_key == key.public_key)
            .and_then(|device| device.relay_devices.get(&route.team_id).copied());
        if let Some(number) = number {
            let next = route.membership(number, &key.public_key, &key.key_pkcs8);
            let old = member.as_ref().map(|old| old.team_id.as_str());
            vault.take_requests_membership(old, &next)?;
            // The Mac answered the ask. One that this device wrote again meanwhile ends too; the
            // route is taken either way.
            let _ = close_ask(vault, &ask_id(&key.public_key));
            return Ok(true);
        }
    }
    // In the team already: only its pin and its addresses can change, never its origin. The
    // Mac that holds the team never takes an address from a record.
    if let Some(member) = member
        && member.team_id == route.team_id
        && member.relay_url == route.relay_url
        && member.public_key != route.mac_key
        && (member.pin.as_deref() != Some(route.pin.as_str()) || member.alt != route.alt)
    {
        vault.set_membership_trust(&route.team_id, Some(&route.pin), &route.alt)?;
        return Ok(true);
    }
    Ok(false)
}

/// What an iPhone gives the Apple Watch that a Mac allowed (section 8): the question handoff of
/// the vault and the route to the team.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchBody {
    v: u8,
    handoff: Handoff,
    relay_url: String,
    pin: String,
    alt: Vec<String>,
    /// The queues of the other Macs. A body with one has `v` 2; without one it is the same as
    /// before they existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    queues: Vec<WatchQueue>,
}

/// One [`MacQueue`] for the watch: the rows of the two devices are in the handoff.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchQueue {
    mac: String,
    mac_number: u64,
    number: u64,
    team_id: String,
    relay_url: String,
    pin: String,
    alt: Vec<String>,
}

/// [`WatchBody`], sealed to the relay key of the watch with a key of its own.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchSealed {
    v: u8,
    from: String,
    nonce: String,
    ciphertext: String,
}

const WATCH_INFO: &[u8] = b"apassy-connect-watch-handoff-v1";

fn watch_aad(from: &[u8], watch: &[u8]) -> Vec<u8> {
    format!(
        "apassy-connect-watch-handoff-v1\0{}\0{}",
        encode_b64u(from),
        encode_b64u(watch)
    )
    .into_bytes()
}

/// Seal the question handoff and the queues of the other Macs ([`mac_queues`]) for the watch of
/// `offer`: only the holder of its relay key opens it. A Mac that starts its queue later, or
/// changes its address, needs a new handoff. `NotFound`: no Mac allowed this watch yet, or the vault has no route.
pub fn seal_for_watch(
    vault: &Vault,
    account: &Account,
    offer: &Offer,
    now: u64,
) -> VaultResult<String> {
    let missing = || VaultError::new(VaultErrorKind::NotFound);
    let route = read_route(vault, account, now)?.ok_or_else(missing)?;
    let row = existing_device(vault, offer)?.ok_or_else(missing)?;
    if row.kind != TrustedDeviceKind::Watch {
        return Err(invalid());
    }
    if !row.relay_devices.contains_key(&route.team_id) || !vault.requests_on(&row.uuid)? {
        return Err(missing());
    }
    let queues: Vec<WatchQueue> = queues_of(
        vault,
        account,
        &offer.sign_key,
        &zeroize::Zeroizing::new(Vec::new()),
        now,
    )?
    .into_iter()
    .filter_map(|queue| {
        let team = &queue.membership.team_id;
        Some(WatchQueue {
            mac_number: *queue.mac.relay_devices.get(team)?,
            number: queue.membership.device_id,
            mac: queue.mac.uuid,
            team_id: queue.membership.team_id,
            relay_url: queue.membership.relay_url,
            pin: queue.membership.pin?,
            alt: queue.membership.alt,
        })
    })
    .collect();
    let body = WatchBody {
        v: if queues.is_empty() { 1 } else { 2 },
        queues,
        handoff: Handoff::for_device(vault, &route.team_id, &offer.sign_key)?,
        relay_url: route.relay_url,
        pin: route.pin,
        alt: route.alt,
    };
    let from = DeviceKey::generate().map_err(|_| invalid())?;
    let key = from
        .pkcs8()
        .and_then(|private| ecdh_key(private, &offer.sign_key, WATCH_INFO, WATCH_INFO))
        .ok_or_else(invalid)?;
    let sealed = Sealed::new(
        &key,
        &watch_aad(from.public_key(), &offer.sign_key),
        &Handoff::plaintext(&body)?,
    )
    .ok_or_else(invalid)?;
    serde_json::to_string(&WatchSealed {
        v: 1,
        from: encode_b64u(from.public_key()),
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    })
    .map_err(|_| invalid())
}

/// Open what [`seal_for_watch`] sealed for the relay key `key` of this watch: the handoff and
/// this watch's membership in the team. `None`: it is for another key, or it is damaged.
pub fn open_for_watch(text: &str, key: &DeviceKey) -> Option<(Handoff, RelayMembership)> {
    open_queues_for_watch(text, key).map(|(handoff, membership, _)| (handoff, membership))
}

/// [`open_for_watch`] with the queues of the other Macs. The iPhone checked them when it sealed
/// the text; the Mac checks each answer again.
pub fn open_queues_for_watch(
    text: &str,
    key: &DeviceKey,
) -> Option<(Handoff, RelayMembership, Vec<MacQueue>)> {
    let sealed: WatchSealed = serde_json::from_str(text).ok()?;
    let from = point(&sealed.from)?;
    let private = key.pkcs8()?;
    let shared = ecdh_key(private, &from, WATCH_INFO, WATCH_INFO)?;
    let nonce: [u8; 12] = decode_b64u(&sealed.nonce)?.try_into().ok()?;
    let plain = open(
        &shared,
        &nonce,
        &watch_aad(&from, key.public_key()),
        &decode_b64u(&sealed.ciphertext)?,
    )?;
    let body: WatchBody = serde_json::from_slice(&plain).ok()?;
    let number = body
        .handoff
        .devices
        .iter()
        .find(|device| device.sign_key == key.public_key())
        .and_then(|device| device.relay_devices.get(&body.handoff.team_id).copied())?;
    let membership = RelayMembership {
        team_id: body.handoff.team_id.clone(),
        relay_url: body.relay_url,
        device_id: number,
        public_key: key.public_key().to_vec(),
        key_pkcs8: private.clone(),
        purposes: BTreeSet::from([MembershipPurpose::Questions]),
        created_at: 0,
        pin: Some(body.pin),
        alt: body.alt,
    };
    let pinned = |member: &RelayMembership| {
        membership_relay_url(member).is_ok_and(|url| url.pin().is_some())
    };
    let rows = &body.handoff.devices;
    let me = rows
        .iter()
        .find(|device| device.sign_key == key.public_key())?;
    let mut queues = Vec::new();
    for queue in body.queues {
        let mac = rows.iter().find(|device| {
            device.uuid == queue.mac
                && device.kind == TrustedDeviceKind::Mac
                && device.uuid != me.uuid
        })?;
        let route = Route {
            team_id: queue.team_id,
            relay_url: queue.relay_url,
            pin: queue.pin,
            alt: queue.alt,
            mac_key: mac.sign_key.clone(),
        };
        let opened = MacQueue::new(&route, (mac, queue.mac_number), (me, queue.number), private);
        if !pinned(&opened.membership) || route.team_id == membership.team_id {
            return None;
        }
        queues.push(opened);
    }
    let version = if queues.is_empty() { 1 } else { 2 };
    (sealed.v == 1
        && body.v == version
        && body.handoff.recipient == key.public_key()
        && pinned(&membership))
    .then_some((body.handoff, membership, queues))
}

/// How the requests of the open vault are on a device that is not the Mac that holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HereState {
    /// The requests do not come here.
    Off,
    /// A Mac must allow them.
    Waiting,
    On,
    /// The owner removed this device: it must ask again, with a new key.
    Removed,
}

/// What [`HereState::Waiting`] waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitsFor {
    /// The owner must allow this device on the Mac that holds the requests.
    Approval,
    /// A Mac allowed this device: its row or the route comes with a next sync.
    Sync,
}

/// What this device waits for; `None` when it does not wait. Without a row it can not know
/// whether the ask reached the Mac already: that is `Approval` too.
pub fn waits_for(vault: &Vault) -> VaultResult<Option<WaitsFor>> {
    let (state, row) = here(vault)?;
    if state != HereState::Waiting {
        return Ok(None);
    }
    // Without an open ask of the waiting key this device is in the team already, and only its
    // row is missing.
    let asks = match vault.requests_ask_key()? {
        Some(waiting) => ask_is_open(vault, &waiting.public_key)?,
        None => false,
    };
    Ok(Some(if row.is_none() && asks {
        WaitsFor::Approval
    } else {
        WaitsFor::Sync
    }))
}

/// Whether the ask of the relay key `key` is there and did not end.
fn ask_is_open(vault: &Vault, key: &[u8]) -> VaultResult<bool> {
    Ok(vault
        .read_vault_secret(&format!("{ASK_PREFIX}{}", ask_id(key)))?
        .is_some_and(|value| value.as_slice() != CLOSED))
}

/// The state of this device, and its trusted device row when it has one.
pub fn here(vault: &Vault) -> VaultResult<(HereState, Option<TrustedDevice>)> {
    let row = |key: &[u8]| -> VaultResult<Option<TrustedDevice>> {
        Ok(vault
            .trusted_devices()?
            .into_iter()
            .find(|device| device.sign_key == key))
    };
    let mut without_member = HereState::Off;
    if let Some(waiting) = vault.requests_ask_key()? {
        if vault.trusted_key_removed(&waiting.public_key)? {
            without_member = HereState::Removed;
        } else {
            // Allowed, and the route is on its way; or still open. A closed ask without a row was
            // refused or taken back: its key only stays for an allowance that is on its way, and
            // the membership says how this device is.
            let row = row(&waiting.public_key)?;
            if row.is_some() || ask_is_open(vault, &waiting.public_key)? {
                return Ok((HereState::Waiting, row));
            }
        }
    }
    let Some(member) = primary_membership(vault)? else {
        return Ok((without_member, None));
    };
    if this_device_removed(vault, &member)? {
        return Ok((HereState::Removed, None));
    }
    let row = row(&member.public_key)?;
    let state = match &row {
        Some(row) if vault.requests_on(&row.uuid)? => HereState::On,
        Some(_) => HereState::Off,
        None => HereState::Waiting,
    };
    Ok((state, row))
}

/// The key of an ask of this device: the key that it answers with, else the key that waits,
/// else a new one that the vault keeps until a Mac allows it. A key of a removed device is
/// never used again.
pub fn ask_key(vault: &mut Vault, origin: &str) -> Result<DeviceKey, SyncError> {
    if let Some(member) = primary_membership(vault)?
        && !member.key_pkcs8.is_empty()
        && !vault.trusted_key_removed(&member.public_key)?
    {
        return DeviceKey::from_pkcs8(member.key_pkcs8.clone());
    }
    if let Some(waiting) = vault.requests_ask_key()?
        && !vault.trusted_key_removed(&waiting.public_key)?
    {
        return DeviceKey::from_pkcs8(waiting.key_pkcs8.clone());
    }
    let key = DeviceKey::generate()?;
    let pkcs8 = key.pkcs8().ok_or(SyncError::Damaged)?.clone();
    vault.set_requests_ask_key(origin, key.public_key(), &pkcs8)?;
    Ok(key)
}

/// Whether this device has an open ask.
pub fn asks_now(vault: &Vault) -> VaultResult<bool> {
    let keys = vault
        .requests_ask_key()?
        .into_iter()
        .chain(primary_membership(vault)?);
    for key in keys {
        if ask_is_open(vault, &key.public_key)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Take the ask of this device back. A device that answers already keeps its key and its row.
///
/// The key that waits stays too: a Mac can have allowed it before this cancel reaches it, or the
/// allowance came with a sync and [`take_route`] did not run yet. The allowance wins then, as for
/// a watch ([`cancel_watch_ask`]): this device takes the route, and its switch turns the requests
/// off. Without an allowance the state is [`HereState::Off`], and a later ask uses the same key.
pub fn cancel_ask(vault: &mut Vault) -> VaultResult<()> {
    let keys: Vec<Vec<u8>> = vault
        .requests_ask_key()?
        .into_iter()
        .chain(primary_membership(vault)?)
        .map(|row| row.public_key)
        .collect();
    for key in keys {
        close_ask(vault, &ask_id(&key))?;
    }
    vault.forget_requests_ask_key().map(|_| ())
}

#[cfg(test)]
mod tests;
