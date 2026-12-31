//! Requests on the devices of the Apassy Connect account, without a code (contract
//! connect-requests-v1; mac-core-v1 devices.md, `requests_*`).
//!
//! The questions team of the vault stays on this Mac's own node. A device of the account asks
//! for the requests through the synced vault (`crate::relay::requests`); here the owner allows
//! it once with a fresh check that names its exact keys. This Mac then adds the key to the
//! team on its node, writes the trusted device row, and names the route, with the Connect
//! route in it. A hosted relay never gets a team for this.
//!
//! For an Apple Watch the click on this Mac can come from the iPhone: a grant that its answer key
//! signed after Face ID (section 8.1). [`Granted`] then runs the same [`Allow`] with every other
//! check. [`end_revoked`] and the settle step end a watch that the owner turned off.
//!
//! The same module turns the requests of one device off and on, moves the paired devices of a
//! hosted team to the node with the keys that they have, and lets this Mac ask when another Mac
//! holds the requests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use super::devices::revoke::{live_devices, relay_me, sees_every_device};
use super::devices::{Error, Result, VaultSession, lock};
use super::node::RemoteControl;
use super::owner_prompt::OwnerPrompt;
use super::pairing::{self, Kind, Route, Start};
use super::{Host, Topic, Waker};
use crate::broker::approvals::{OwnerAction, OwnerGate};
use crate::connect::{AccountSession, AccountSigner, ConnectError};
use crate::native::AuthCancel;
use crate::node::Node;
use crate::questions::QuestionsClient;
use crate::questions::device_link::{
    link_device_name, split_linked_device_name, watch_link_device_name,
};
use crate::relay::membership::{
    PathEnded, existing_questions_team, primary_membership, questions_only, this_device,
};
use crate::relay::pairing::pairing_route;
use crate::relay::requests::{
    Account, Ask, HereState, Offer, SignedOffer, WaitsFor, allow_ask, ask_key, asks_now,
    cancel_ask, check_grant, close_ask, confirm_without_queue, device_links, existing_device, here,
    link_device, open_asks, own_queue, publish_queue, publish_removals, publish_route,
    queue_recipients, read_route, removals_due, serves_own_queue, take_route, waits_for, write_ask,
};
use crate::sync::{RelayCallError, RelayMember, RelayUrl, device_name, sha256_hex};
use crate::vault::{
    ActivityDecision, NewActivity, RelayMembership, TrustedDevice, TrustedDeviceKind, Vault,
};

/// One device of the account that asks for the requests.
#[derive(Serialize)]
pub(super) struct AskRow {
    id: String,
    name: String,
    kind: &'static str,
    /// The device answers through the relay of now already, with the same keys.
    existing: bool,
    /// The fingerprint of the account key that sent the ask, as the owner check shows it.
    fingerprint: String,
    /// Names exactly this ask with all of its keys ([`Ask::revision`]). `requests_allow` takes
    /// it back.
    revision: String,
    /// The account device ID of the device that asks, when Connect listed it and it verified.
    /// `None` for a watch: its ask comes from its iPhone.
    pub(super) account_device: Option<String>,
    #[serde(skip)]
    pub(super) account_key: Vec<u8>,
}

impl AskRow {
    /// The kind of the account device that this ask can be of; `None` for a watch.
    pub(super) fn account_kind(&self) -> Option<&'static str> {
        (self.kind != TrustedDeviceKind::Watch.as_str()).then_some(self.kind)
    }
}

/// The move of the paired devices of a hosted team to this Mac.
#[derive(Serialize)]
pub(super) struct MoveRow {
    ready: bool,
    /// The paired devices that did not ask yet, and the devices that only the old team knows:
    /// Apassy must open there once.
    missing: Vec<String>,
}

/// What the owner can do about the requests of the account devices.
#[derive(Default)]
pub(super) struct Overview {
    pub(super) asks: Vec<AskRow>,
    pub(super) movable: Option<MoveRow>,
    /// The account keys of the trusted devices, by the UUID of the row ([`device_links`]).
    pub(super) links: BTreeMap<String, Vec<u8>>,
}

fn account_of(session: &AccountSession) -> Option<Account> {
    session.account_state().as_ref().map(Account::from)
}

fn no_account() -> Error {
    Error::new("connect_setup", "Set up Apassy Connect on this Mac first.")
}

fn signed_out() -> Error {
    Error::new("signed_out", "Sign in to Apassy Connect on this Mac first.")
}

/// The membership of the hosted team whose devices can move to `node`: not on this node, not
/// on another one, and with a key of its own.
fn hosted_team(vault: &Vault, node: &Node) -> Result<Option<RelayMembership>> {
    if node.own_questions_team(vault).is_some() {
        return Ok(None);
    }
    Ok(primary_membership(vault)?
        .filter(|member| member.pin.is_none() && !member.key_pkcs8.is_empty()))
}

/// The live devices of the team of `member`, without this Mac.
fn others(vault: &Vault, member: &RelayMembership) -> Result<Vec<TrustedDevice>> {
    Ok(vault
        .trusted_devices()?
        .into_iter()
        .filter(|device| {
            device.sign_key != member.public_key
                && device
                    .relay_devices
                    .get(&member.team_id)
                    .is_some_and(|number| *number != member.device_id)
        })
        .collect())
}

/// One live device of a team, as the relay of the team lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TeamDevice {
    id: u64,
    /// It can hold the answer key of the device (`split_linked_device_name`).
    name: String,
    key: Vec<u8>,
}

/// The answer of `GET /v1/devices` by number. `None`: a device without a name or a key, or two
/// with the same number or key, so the list proves nothing.
pub(super) fn team_devices(value: &serde_json::Value) -> Option<Vec<TeamDevice>> {
    let names = value
        .as_array()?
        .iter()
        .map(|device| device["name"].as_str());
    let mut out = live_devices(value)?
        .into_iter()
        .zip(names)
        .map(|(device, name)| {
            Some(TeamDevice {
                id: device.id,
                name: name?.to_owned(),
                key: device.public_key.filter(|key| key.len() == 65)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let ids: BTreeSet<_> = out.iter().map(|device| device.id).collect();
    let keys: BTreeSet<_> = out.iter().map(|device| &device.key).collect();
    if ids.len() != out.len() || keys.len() != out.len() {
        return None;
    }
    out.sort_by_key(|device| device.id);
    Some(out)
}

/// What the relay of the old team says about it before a move.
enum OldTeam {
    /// Every live device of the team.
    Listed(Vec<TeamDevice>),
    /// The relay ended this service for good (`410`): no request goes through it any more, so a
    /// move takes a working route from nobody.
    Ended,
}

impl OldTeam {
    /// The complete list of the team of `hosted`, from its relay now. Any answer that does not
    /// prove a complete list is an error, and the move must not go on. It blocks for the relay.
    fn read(hosted: &RelayMembership) -> Result<Self> {
        let unread = || {
            Error::new(
                "devices_unread",
                "Apassy could not read the list of your paired devices. Nothing changed. Try again.",
            )
        };
        let member = RelayMember::from_membership(hosted)
            .ok()
            .filter(|member| member.public_key() == hosted.public_key)
            .ok_or_else(unread)?;
        let get = |path: &str| -> Result<Option<serde_json::Value>> {
            match member.call("GET", path, None, Duration::ZERO) {
                Ok(value) => Ok(Some(value)),
                Err(RelayCallError::Relay { status, code })
                    if PathEnded::of_answer(status, &code).is_some() =>
                {
                    Ok(None)
                }
                Err(_) => Err(unread()),
            }
        };
        let read = || -> Result<Self> {
            let Some(devices) = get("/v1/devices")? else {
                return Ok(Self::Ended);
            };
            let Some(me) = get("/v1/me")? else {
                return Ok(Self::Ended);
            };
            let devices = team_devices(&devices).ok_or_else(unread)?;
            // A member that is no owner sees its own devices only.
            let whole =
                sees_every_device(relay_me(&me).as_ref(), &hosted.team_id, hosted.device_id)
                    && devices.iter().any(|device| {
                        device.id == hosted.device_id && device.key == hosted.public_key
                    });
            if !whole {
                return Err(unread());
            }
            Ok(Self::Listed(devices))
        };
        let old = read();
        member.close();
        old
    }

    /// The same devices with the same numbers and keys. A name is only a label.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Ended, Self::Ended) => true,
            (Self::Listed(now), Self::Listed(before)) => now
                .iter()
                .map(|device| (device.id, &device.key))
                .eq(before.iter().map(|device| (device.id, &device.key))),
            _ => false,
        }
    }

    fn devices(&self) -> &[TeamDevice] {
        match self {
            Self::Listed(devices) => devices,
            Self::Ended => &[],
        }
    }
}

/// The names of the devices in `listed`, the old team of `hosted`, that would lose their requests
/// with a move because this vault does not know them: another device paired them, and its change
/// did not sync yet, or its number belongs to another key here.
///
/// Not such a device is this Mac, a paired device with exactly this number and key, a device that
/// asked with this key (the owner sees its ask after the move), and in a team that also syncs the
/// vault one that sent no answer key and that the vault never trusted: it only syncs.
fn left_behind(
    hosted: &RelayMembership,
    trusted: &[TrustedDevice],
    asks: &[Ask],
    listed: &[TeamDevice],
) -> Vec<String> {
    let number = |device: &TrustedDevice| device.relay_devices.get(&hosted.team_id).copied();
    listed
        .iter()
        .filter_map(|old| {
            let (name, answers) = split_linked_device_name(&old.name);
            let own = old.id == hosted.device_id && old.key == hosted.public_key;
            let other_key = trusted
                .iter()
                .any(|device| number(device) == Some(old.id) && device.sign_key != old.key);
            let row = trusted.iter().find(|device| device.sign_key == old.key);
            let known = row.is_some_and(|device| number(device) == Some(old.id))
                || asks.iter().any(|ask| ask.offer.sign_key == old.key)
                || (!questions_only(hosted) && answers.is_none() && row.is_none());
            (!own && (other_key || !known)).then(|| {
                if name.trim().is_empty() {
                    "Another device".to_owned()
                } else {
                    name
                }
            })
        })
        .collect()
}

/// The asks and the move of the open vault, from the vault, the account file, and the device lists
/// `listed` that were read last, by team. A list that was not read yet stops nothing here:
/// [`Move::run`] reads it again.
pub(super) fn overview(
    vault: &Vault,
    session: &AccountSession,
    node: Option<&Node>,
    listed: &BTreeMap<String, Vec<TeamDevice>>,
) -> Result<Overview> {
    let Some(account) = account_of(session) else {
        return Ok(Overview::default());
    };
    let asks = open_asks(vault, &account, crate::vaults::now())?;
    let links = device_links(vault, &account, &asks)?;
    let only_links = |links| Overview {
        links,
        ..Overview::default()
    };
    let Some(node) = node else {
        return Ok(only_links(links));
    };
    let member = primary_membership(vault)?;
    let hosted = hosted_team(vault, node)?;
    // Another Mac holds the requests: it shows the asks.
    if existing_questions_team(vault)?.is_some()
        || (member.is_some() && hosted.is_none() && node.own_questions_team(vault).is_none())
    {
        return Ok(only_links(links));
    }
    let own = member.as_ref().map(|member| member.public_key.clone());
    let movable = match &hosted {
        Some(hosted) => {
            let paired = others(vault, hosted)?;
            let trusted = vault.trusted_devices()?;
            (!paired.is_empty()).then(|| {
                let mut missing: Vec<String> = paired
                    .iter()
                    .filter(|device| !asks.iter().any(|ask| asked(ask, device)))
                    .map(|device| device.name.clone())
                    .collect();
                if let Some(listed) = listed.get(&hosted.team_id) {
                    missing.extend(left_behind(hosted, &trusted, &asks, listed));
                }
                MoveRow {
                    ready: missing.is_empty(),
                    missing,
                }
            })
        }
        None => None,
    };
    let mut rows = Vec::new();
    for ask in &asks {
        if own.as_ref() == Some(&ask.offer.sign_key) {
            continue;
        }
        // The keys of another device with this relay key: not an ask of that device.
        let Ok(existing) = existing_device(vault, &ask.offer) else {
            continue;
        };
        if let Some(device) = &existing {
            // A paired device that asks for the move is a part of the move, not an ask. One
            // that is in the team here with its requests on has nothing to ask for.
            let here = member
                .as_ref()
                .is_some_and(|member| device.relay_devices.contains_key(&member.team_id));
            if movable.is_some() || (here && vault.requests_on(&device.uuid)?) {
                continue;
            }
        }
        rows.push(AskRow {
            id: ask.id.clone(),
            name: ask.offer.name.clone(),
            kind: ask.offer.kind.as_str(),
            existing: existing.is_some(),
            fingerprint: crate::connect::key_fingerprint(&ask.account_key),
            revision: ask.revision(),
            account_device: None,
            account_key: ask.account_key.clone(),
        });
    }
    Ok(Overview {
        asks: rows,
        movable,
        links,
    })
}

/// Whether `device` asked with exactly the keys that it is trusted with.
fn asked(ask: &Ask, device: &TrustedDevice) -> bool {
    ask.offer.sign_key == device.sign_key
        && ask.offer.answer_key == device.answer_key
        && ask.offer.kind == device.kind
}

/// The account after Connect gave its signed device list now: an ask of a device that was
/// removed a minute ago must not pass. Connect must answer.
fn fresh_account(session: &AccountSession) -> Result<Account> {
    if !session.has_account() {
        return Err(no_account());
    }
    session
        .with_account(|account| {
            let known = account.verified_keys()?;
            let mut out = Account::from(account.state());
            out.known.retain(|key| known.contains(key));
            Ok(out)
        })
        .map_err(|error| match error {
            ConnectError::SignedOut | ConnectError::Unauthenticated => signed_out(),
            ConnectError::Revoked | ConnectError::KeyLost => Error::new(
                "connect_removed",
                "This Mac was removed from your Connect account.",
            ),
            _ => Error::new("network", "Apassy Connect did not answer. Try again."),
        })
}

/// The name of the device on the relay, with its answer key as a code would carry it.
fn relay_name(offer: &Offer) -> String {
    let key = offer.answer_key.as_deref().unwrap_or_default();
    match offer.kind {
        TrustedDeviceKind::Iphone => link_device_name(&offer.name, key),
        TrustedDeviceKind::Watch => watch_link_device_name(&offer.name, key),
        TrustedDeviceKind::Mac => None,
    }
    .unwrap_or_else(|| offer.name.clone())
}

/// This Mac's membership as the other devices use it: with the pin and the addresses of now.
fn shared_member(mut member: RelayMembership, url: &RelayUrl) -> RelayMembership {
    member.relay_url = url.as_str().to_owned();
    member.pin = url.pin().map(|pin| pin.text());
    member.alt = url.alternative_list();
    member
}

fn wake(host: &Host) -> Waker {
    let questions = host
        .questions
        .as_ref()
        .map(crate::questions::worker::QuestionsWorker::waker);
    let waker = host.waker.clone();
    Arc::new(move |topic| {
        if topic == Topic::Questions
            && let Some(wake) = &questions
        {
            wake();
        }
        waker(topic);
    })
}

/// `requests_allow`: the owner allows one ask.
pub struct Allow {
    start: Start,
    session: VaultSession,
    account: Arc<AccountSession>,
    ask: Ask,
    wake: Waker,
}

impl Allow {
    /// `fingerprint` and `revision`: those of the row of `devices` that the owner saw. An ask
    /// that changed since is `changed`, before any owner check.
    pub fn prepare(host: &Host, id: &str, fingerprint: &str, revision: &str) -> Result<Self> {
        let session = VaultSession::open(host)?;
        let account = host.connect_session();
        let known = account_of(&account).ok_or_else(no_account)?;
        let ask = session.with(|vault| {
            let ask = find_ask(vault, &known, id)?;
            if crate::connect::key_fingerprint(&ask.account_key) != fingerprint
                || ask.revision() != revision
            {
                return Err(Error::changed());
            }
            existing_device(vault, &ask.offer).map_err(|_| other_keys())?;
            Ok(ask)
        })?;
        let start = Start::prepare(host, Kind::Iphone, Some(Route::ThisMac)).map_err(|error| {
            if error.code == "remove_first" {
                Error::new("move_first", "Move your paired devices to this Mac first.")
            } else {
                error.without_relay()
            }
        })?;
        Ok(Self {
            start,
            session,
            account,
            ask,
            wake: wake(host),
        })
    }

    /// It blocks for Connect, the owner check, and the start of this Mac's node; `cancel`
    /// ends each of them.
    pub fn run(self, attempt: u64, prompt: &Arc<OwnerPrompt>, cancel: &AuthCancel) -> Result<()> {
        self.allow(Some((attempt, prompt)), cancel)
            .map_err(Error::without_relay)
    }

    /// `click`: the owner check on this Mac. `None`: only the grant of the iPhone counts, with no
    /// prompt and no owner window.
    fn allow(self, click: Option<(u64, &Arc<OwnerPrompt>)>, cancel: &AuthCancel) -> Result<()> {
        let known = fresh_account(&self.account)?;
        self.still_asked(&known)?;
        let offer = &self.ask.offer;
        let action = match click {
            Some(_) => OwnerAction::AllowRequests {
                team_id: self.start.node_team(),
                device_name: offer.name.clone(),
                kind: offer.kind,
                sign_key: offer.sign_key.clone(),
                answer_key: offer.answer_key.clone(),
                account_key: self.ask.account_key.clone(),
            },
            None => self
                .session
                .with(|vault| self.granted_action(vault, &known))?,
        };
        let target = self
            .start
            .node_target_for(&action, cancel, |gate| match click {
                Some((attempt, prompt)) => self.start.owner_check(prompt, attempt, &action, cancel),
                None => gate
                    .authorize_watch_grant(&known, &self.ask, crate::vaults::now())
                    .ok()
                    .flatten()
                    .ok_or_else(Error::changed),
            })?;
        let (url, _) = target.address.as_ref().ok_or_else(pairing::unavailable)?;
        if cancel.is_cancelled() {
            return Err(Error::cancelled());
        }
        // The ask can be taken back or replaced, or its device can leave the account, while
        // the owner reads: the list of the account is read again too.
        let known = fresh_account(&self.account)?;
        let existing = self.still_asked(&known)?;
        if cancel.is_cancelled() {
            return Err(Error::cancelled());
        }
        let signer = self.account.signer().ok_or_else(signed_out)?;
        let number = target
            .client
            .enroll_key(&relay_name(offer), &offer.sign_key)?;
        let kept = self.session.with(|vault| {
            // The last look at the ask is under the lock of the writes that it allows.
            self.same_ask(vault, &known)?;
            if click.is_none() && self.granted_action(vault, &known)? != action {
                return Err(Error::changed());
            }
            let member = primary_membership(vault)?
                .filter(|member| {
                    member.team_id == target.client.team_id()
                        && member.public_key == target.client.public_key()
                })
                .ok_or_else(Error::changed)?;
            // A setting of the node, not of the device: it is on before anything is trusted. A
            // grant of the iPhone covers the watch only, so it changes no setting of this Mac.
            if click.is_some() {
                vault.set_cloud_tailnet_on(true)?;
            }
            allow_ask(
                vault,
                &known,
                &signer,
                &self.ask,
                &shared_member(member, url),
                number,
                crate::vaults::now(),
            )?;
            if click.is_none() {
                record(
                    vault,
                    "requests-watch-allow",
                    format!(
                        "Allowed \"{}\" to see and answer requests, with Face ID on your iPhone.",
                        offer.name
                    ),
                );
            }
            Ok(())
        });
        if kept.is_err() && existing.is_none() {
            // The vault changed nothing, and the relay keeps no device that the vault does not
            // trust. Trust with this number that came meanwhile is not of this try: it stays.
            let team = target.client.team_id();
            let trusted = self.session.with(|vault| {
                Ok(existing_device(vault, offer)?
                    .is_some_and(|device| device.relay_devices.get(team) == Some(&number)))
            });
            if !matches!(trusted, Ok(true)) {
                let _ = target.client.remove_device(number);
            }
        }
        target.client.close();
        (self.wake)(Topic::Devices);
        (self.wake)(Topic::Questions);
        kept
    }

    /// What the grant of the iPhone allows now, from the vault. Without one nothing goes on.
    fn granted_action(&self, vault: &Vault, known: &Account) -> Result<OwnerAction> {
        check_grant(vault, known, &self.ask, crate::vaults::now())?
            .and_then(|grant| OwnerGate::watch_grant_action(&grant, &self.ask))
            .ok_or_else(Error::changed)
    }

    fn still_asked(&self, known: &Account) -> Result<Option<TrustedDevice>> {
        self.session.with(|vault| self.same_ask(vault, known))
    }

    /// The same ask still stands: its account key, its keys, and its name. Returns the trusted
    /// device that has these keys already.
    fn same_ask(&self, vault: &Vault, known: &Account) -> Result<Option<TrustedDevice>> {
        let ask = find_ask(vault, known, &self.ask.id)?;
        if ask.offer != self.ask.offer || ask.account_key != self.ask.account_key {
            return Err(Error::changed());
        }
        existing_device(vault, &ask.offer).map_err(|_| other_keys())
    }
}

/// A line of Activity for a step without a click on this Mac. A failure changes nothing.
fn record(vault: &mut Vault, operation: &str, reason: String) {
    let _ = vault.record_activity(&NewActivity {
        agent_id: None,
        agent_name: String::new(),
        item_id: None,
        operation: operation.to_owned(),
        decision: ActivityDecision::Allow,
        reason,
    });
}

/// The watches that iPhones of the owner allowed with Face ID, ready to run off the event thread.
pub(super) struct Granted(Vec<Allow>);

impl Granted {
    /// The asks with a valid grant for this Mac, which must hold the questions team on its node
    /// already; the run looks again (`Start::node_target_for`). Every other ask stays
    /// in the list for the owner's click.
    pub(super) fn find(host: &Host) -> Self {
        let asks = || -> Result<Vec<Ask>> {
            let node = host
                .pairing_control()
                .and_then(|control| control.node())
                .ok_or_else(pairing::unavailable)?;
            let known = account_of(&host.connect_session()).ok_or_else(no_account)?;
            VaultSession::open(host)?.with(|vault| {
                if node.own_questions_team(vault).is_none() {
                    return Ok(Vec::new());
                }
                let now = crate::vaults::now();
                let mut out = Vec::new();
                for ask in open_asks(vault, &known, now)? {
                    if check_grant(vault, &known, &ask, now)?.is_some() {
                        out.push(ask);
                    }
                }
                Ok(out)
            })
        };
        Self(
            asks()
                .unwrap_or_default()
                .iter()
                .filter_map(|ask| {
                    let fingerprint = crate::connect::key_fingerprint(&ask.account_key);
                    Allow::prepare(host, &ask.id, &fingerprint, &ask.revision()).ok()
                })
                .collect(),
        )
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Allow each one. A step that fails trusts nothing; the next tick tries again while the grant
    /// holds, and after that the ask waits for the click.
    pub(super) fn run(self) {
        for allow in self.0 {
            let _ = allow.allow(None, &AuthCancel::new());
        }
    }
}

/// End each watch that the owner turned off on an iPhone: its row, and the question key. The relay
/// number then goes as for each removed device. It needs no account and no relay. Returns whether
/// a watch went.
pub(super) fn end_revoked(vault: &mut Vault) -> Result<bool> {
    let gone = vault.remove_revoked_watches()?;
    for device in &gone {
        record(
            vault,
            "requests-watch-off",
            format!(
                "Removed \"{}\". It was turned off on an iPhone.",
                device.name
            ),
        );
    }
    Ok(!gone.is_empty())
}

fn other_keys() -> Error {
    Error::new(
        "changed",
        "This device has other keys now. Remove it first.",
    )
}

fn find_ask(vault: &Vault, account: &Account, id: &str) -> Result<Ask> {
    open_asks(vault, account, crate::vaults::now())?
        .into_iter()
        .find(|ask| ask.id == id)
        .ok_or_else(|| Error::new("changed", "This device does not ask any more."))
}

/// `requests_refuse`: the ask ends. With a grant of the iPhone the keys of its watch end too
/// (`close_ask`), also when another Mac allowed them and that did not sync yet.
pub fn refuse(host: &Host, id: &str) -> Result<()> {
    let session = VaultSession::open(host)?;
    let account = account_of(&host.connect_session()).ok_or_else(no_account)?;
    session.with(|vault| {
        find_ask(vault, &account, id)?;
        Ok(close_ask(vault, id)?)
    })?;
    (host.waker)(Topic::Devices);
    Ok(())
}

/// `requests_set`: the requests of one trusted device.
pub struct Switch {
    session: VaultSession,
    gate: OwnerGate,
    device: TrustedDevice,
    on: bool,
    wake: Waker,
}

impl Switch {
    /// `id`: the id of the row of `devices`.
    pub fn prepare(host: &Host, id: &str, on: bool) -> Result<Self> {
        let session = VaultSession::open(host)?;
        let device = session.with(|vault| super::devices::other_device(vault, id))?;
        Ok(Self {
            session,
            gate: host.owner_gate(),
            device,
            on,
            wake: wake(host),
        })
    }

    /// Off takes effect at once. On needs a fresh owner check.
    pub fn run(self, attempt: u64, prompt: &Arc<OwnerPrompt>, cancel: &AuthCancel) -> Result<()> {
        let uuid = self.device.uuid.clone();
        if self.on {
            let action = OwnerAction::TurnOnRequests {
                device_uuid: uuid.clone(),
                device_name: self.device.name.clone(),
            };
            let proof =
                pairing::authorize(prompt, &self.gate, attempt, &action, &self.session, cancel)?;
            self.session.with(|vault| {
                pairing::checked(proof, &action, cancel, vault)?;
                // The owner allowed the device with the keys that it had then.
                let same = vault.trusted_device(&uuid)?.is_some_and(|device| {
                    device.sign_key == self.device.sign_key
                        && device.answer_key == self.device.answer_key
                });
                if !same {
                    return Err(Error::changed());
                }
                Ok(vault.set_requests_on(&uuid, true)?)
            })?;
        } else {
            self.session
                .with(|vault| Ok(vault.set_requests_on(&uuid, false)?))?;
        }
        (self.wake)(Topic::Devices);
        (self.wake)(Topic::Questions);
        Ok(())
    }
}

/// `requests_move`: every paired device of the hosted team moves to this Mac's node with the
/// keys that it has. All of them, or nothing changes.
pub struct Move {
    session: VaultSession,
    gate: OwnerGate,
    account: Arc<AccountSession>,
    control: Arc<RemoteControl>,
    node: Arc<Node>,
    wake: Waker,
}

/// What moves: the hosted membership, and each paired device with its offer.
struct Moving {
    hosted: RelayMembership,
    devices: Vec<(TrustedDevice, Ask)>,
}

impl Moving {
    /// The same team and the same devices, each with the same keys.
    fn same_keys(&self, other: &Self) -> bool {
        self.hosted.team_id == other.hosted.team_id
            && self.hosted.device_id == other.hosted.device_id
            && self.hosted.public_key == other.hosted.public_key
            && self.devices.len() == other.devices.len()
            && self
                .devices
                .iter()
                .zip(&other.devices)
                .all(|((device, ask), (old, before))| {
                    device.uuid == old.uuid
                        && ask.offer.sign_key == before.offer.sign_key
                        && ask.offer.answer_key == before.offer.answer_key
                        && ask.account_key == before.account_key
                })
    }
}

impl Move {
    pub fn prepare(host: &Host) -> Result<Self> {
        let control = host.pairing_control().ok_or_else(pairing::unavailable)?;
        let node = control.node().ok_or_else(pairing::unavailable)?;
        Ok(Self {
            session: VaultSession::open(host)?,
            gate: host.owner_gate(),
            account: host.connect_session(),
            control,
            node,
            wake: wake(host),
        })
    }

    /// What moves now. `old`: the old team as its relay listed it; a device that this vault does
    /// not know stops the move.
    fn moving(&self, account: &Account, old: Option<&OldTeam>) -> Result<Moving> {
        self.session
            .with(|vault| Self::moving_in(vault, &self.node, account, old))
    }

    fn moving_in(
        vault: &Vault,
        node: &Node,
        account: &Account,
        old: Option<&OldTeam>,
    ) -> Result<Moving> {
        let not_ready = || {
            Error::new(
                "not_ready",
                "Open Apassy on your other paired devices first.",
            )
        };
        let hosted = hosted_team(vault, node)?.ok_or_else(Error::changed)?;
        let asks = open_asks(vault, account, crate::vaults::now())?;
        let mut devices = Vec::new();
        for device in others(vault, &hosted)? {
            let ask = asks
                .iter()
                .find(|ask| asked(ask, &device))
                .cloned()
                .ok_or_else(not_ready)?;
            devices.push((device, ask));
        }
        if devices.is_empty() {
            return Err(Error::changed());
        }
        if let Some(old) = old
            && !left_behind(&hosted, &vault.trusted_devices()?, &asks, old.devices()).is_empty()
        {
            return Err(not_ready());
        }
        Ok(Moving { hosted, devices })
    }

    pub fn run(self, attempt: u64, prompt: &Arc<OwnerPrompt>, cancel: &AuthCancel) -> Result<()> {
        self.move_all(attempt, prompt, cancel)
            .map_err(Error::without_relay)
    }

    fn move_all(self, attempt: u64, prompt: &Arc<OwnerPrompt>, cancel: &AuthCancel) -> Result<()> {
        let account = fresh_account(&self.account)?;
        let named = |moving: &Moving| OwnerAction::MoveRequests {
            hosted_team: moving.hosted.team_id.clone(),
            devices: moving
                .devices
                .iter()
                .map(|(device, _)| (device.uuid.clone(), device.sign_key.clone()))
                .collect(),
        };
        // The relay of the old team can know a device that did not reach this vault. Without its
        // complete list the owner is not asked at all.
        let before = OldTeam::read(&self.moving(&account, None)?.hosted)?;
        let shown = self.moving(&account, Some(&before))?;
        let action = named(&shown);
        pairing::node_way(&self.node, &self.session, cancel)?;
        let proof =
            pairing::authorize(prompt, &self.gate, attempt, &action, &self.session, cancel)?;
        let tailnet_was_on = self.session.with(|vault| {
            pairing::checked(proof, &action, cancel, vault)?;
            Ok(vault.cloud_node_setting()?.tailnet_on)
        })?;
        let (hold, ready) = pairing::hold_ready(&self.session, &self.control, &self.node, cancel)?;
        // The same devices with the same keys as the owner allowed, all still in the account.
        let account = fresh_account(&self.account)?;
        let moving = self.moving(&account, Some(&before))?;
        if named(&moving) != action || !moving.same_keys(&shown) {
            return Err(Error::changed());
        }
        let signer = self.account.signer().ok_or_else(signed_out)?;
        let slot = self.session.slot();
        let name = device_name();
        let start = self
            .node
            .move_approvals(slot, &name)
            .map_err(pairing::node_error)?;
        let team = start.team_id.clone();
        let moved = Self::enroll(&start.client, &moving, cancel).and_then(|numbers| {
            // The owner check and the relay calls took time: nobody joined, left, or changed a
            // key meanwhile, in the old team and in the vault.
            let after = OldTeam::read(&moving.hosted)?;
            if !after.same(&before) {
                return Err(Error::changed());
            }
            if cancel.is_cancelled() {
                return Err(Error::cancelled());
            }
            self.session.with(|vault| {
                let last = Self::moving_in(vault, &self.node, &account, Some(&after))?;
                if !last.same_keys(&moving) {
                    return Err(Error::changed());
                }
                // Everything that the devices need in the new team is in the vault before the
                // questions go there. Until then no device takes it: the vault still names the
                // old team.
                let now = crate::vaults::now();
                vault.set_cloud_tailnet_on(true)?;
                for ((device, ask), number) in moving.devices.iter().zip(&numbers) {
                    vault.set_trusted_device_relay_id(&device.uuid, &team, *number)?;
                    link_device(
                        vault,
                        &account,
                        &signer,
                        &device.uuid,
                        &ask.account_key,
                        now,
                    )?;
                }
                Ok(())
            })?;
            self.node
                .finish_move_alone(slot, &name)
                .map(|_| ())
                .map_err(pairing::node_error)
        });
        start.client.close();
        if let Err(error) = moved {
            // The questions are where they were. The new team stays unused on this Mac's node.
            self.node.cancel_move();
            let _ = self.session.with(|vault| {
                for (device, _) in &moving.devices {
                    let _ = vault.clear_trusted_device_relay_id(&device.uuid, &team);
                }
                if !tailnet_was_on {
                    vault.set_cloud_tailnet_on(false)?;
                }
                Ok(())
            });
            return Err(error);
        }
        // From here the questions go through the node, so nothing below makes the move fail. A
        // route that is not written now is written by the next tick ([`settle`]); each device
        // then ends its own ask when it takes the route.
        if let Ok(target) = ready.target(&self.session, &self.control, &self.node, hold) {
            let _ = self.session.with(|vault| {
                let member = self
                    .node
                    .own_questions_team(vault)
                    .filter(|member| member.team_id == team)
                    .ok_or_else(Error::changed)?;
                let (url, _) = target.address.as_ref().ok_or_else(pairing::unavailable)?;
                let now = crate::vaults::now();
                publish_route(vault, &account, &signer, &shared_member(member, url), now)?;
                for (_, ask) in &moving.devices {
                    close_ask(vault, &ask.id)?;
                }
                Ok(())
            });
            target.client.close();
        }
        (self.wake)(Topic::Devices);
        (self.wake)(Topic::Questions);
        Ok(())
    }

    /// Add the key of each device to the new team on this Mac's node. Returns their numbers there,
    /// in the order of `moving`. The vault does not change.
    fn enroll(client: &QuestionsClient, moving: &Moving, cancel: &AuthCancel) -> Result<Vec<u64>> {
        let mut numbers = Vec::new();
        for (device, ask) in &moving.devices {
            if cancel.is_cancelled() {
                return Err(Error::cancelled());
            }
            numbers.push(client.enroll_key(&relay_name(&ask.offer), &device.sign_key)?);
        }
        Ok(numbers)
    }
}

/// `requests_here`: how the requests of the open vault come to this Mac.
#[derive(Serialize)]
pub struct Here {
    /// `no_account`, `this_mac` (this Mac holds the requests, or no Mac does), `off`,
    /// `waiting`, `on`, or `removed`.
    state: &'static str,
    /// Only with `waiting`: `approval` (the owner must allow this Mac) or `sync` (it is
    /// allowed, and the route is on its way).
    waiting_for: Option<WaitsFor>,
}

/// Whether another Mac holds the questions team of the vault.
fn on_another_mac(vault: &Vault, node: Option<&Node>) -> Result<bool> {
    if node.is_some_and(|node| node.own_questions_team(vault).is_some()) {
        return Ok(false);
    }
    Ok(existing_questions_team(vault)?.is_some()
        || primary_membership(vault)?.is_some_and(|member| member.pin.is_some()))
}

pub fn requests_here(host: &Host) -> Result<Here> {
    let session = VaultSession::open(host)?;
    let node = host.pairing_control().and_then(|control| control.node());
    let has_account = host.connect_session().has_account();
    session.with(|vault| {
        let state = if !on_another_mac(vault, node.as_deref())? {
            "this_mac"
        } else if !has_account {
            "no_account"
        } else {
            match here(vault)?.0 {
                // A Mac that the owner turned off asks with the key of its membership.
                HereState::Off if asks_now(vault)? => "waiting",
                HereState::Off => "off",
                HereState::Waiting => "waiting",
                HereState::On => "on",
                HereState::Removed => "removed",
            }
        };
        let waiting_for = match state {
            "waiting" => waits_for(vault)?.or(Some(WaitsFor::Approval)),
            _ => None,
        };
        Ok(Here { state, waiting_for })
    })
}

/// `requests_ask`: this Mac asks for the requests that another Mac holds.
pub struct AskHere {
    session: VaultSession,
    gate: OwnerGate,
    account: Arc<AccountSession>,
    node: Option<Arc<Node>>,
    action: OwnerAction,
    waker: Waker,
}

/// What the owner allows with `requests_ask`: an ask of this account for this team.
fn ask_action(account: &Account, team_id: Option<String>) -> OwnerAction {
    OwnerAction::AskRequests {
        origin: account.origin.clone(),
        account_id: account.account_id.clone(),
        team_id,
    }
}

impl AskHere {
    pub fn prepare(host: &Host) -> Result<Self> {
        let session = VaultSession::open(host)?;
        let account = host.connect_session();
        let known = account_of(&account).ok_or_else(no_account)?;
        let node = host.pairing_control().and_then(|control| control.node());
        let team_id = session.with(|vault| {
            if !on_another_mac(vault, node.as_deref())? {
                return Err(Error::new("unavailable", "This Mac holds the requests."));
            }
            Ok(vault.questions_team()?)
        })?;
        Ok(Self {
            session,
            gate: host.owner_gate(),
            account,
            node,
            action: ask_action(&known, team_id),
            waker: host.waker.clone(),
        })
    }

    pub fn run(self, attempt: u64, prompt: &Arc<OwnerPrompt>, cancel: &AuthCancel) -> Result<()> {
        self.ask(attempt, prompt, cancel)
            .map_err(Error::without_relay)
    }

    fn ask(self, attempt: u64, prompt: &Arc<OwnerPrompt>, cancel: &AuthCancel) -> Result<()> {
        let known = fresh_account(&self.account)?;
        let signer = self.account.signer().ok_or_else(signed_out)?;
        let proof = pairing::authorize(
            prompt,
            &self.gate,
            attempt,
            &self.action,
            &self.session,
            cancel,
        )?;
        self.session.with(|vault| {
            let seed = pairing::checked(proof, &self.action, cancel, vault)?;
            // The owner allowed an ask of this account, for the team that another Mac held then.
            if !on_another_mac(vault, self.node.as_deref())?
                || ask_action(&known, vault.questions_team()?) != self.action
            {
                return Err(Error::changed());
            }
            let now = crate::vaults::now();
            let key = ask_key(vault, &known.origin)?;
            let offer = SignedOffer::new(TrustedDeviceKind::Mac, &device_name(), &key, None, now)?;
            write_ask(vault, &known, &signer, &offer, now)?;
            if let Some(seed) = seed {
                seed.apply();
            }
            Ok(())
        })?;
        (self.waker)(Topic::Devices);
        Ok(())
    }
}

/// `requests_ask_cancel`: returns how the requests are on this Mac now. When the other Mac allowed
/// this one first, that wins: this Mac keeps its key and takes the route at once, and the state is
/// `on`, or `waiting` for `sync`. The owner turns the requests off with the switch.
pub fn cancel_here(host: &Host) -> Result<Here> {
    let known = account_of(&host.connect_session());
    let node = host.pairing_control().and_then(|control| control.node());
    let took = VaultSession::open(host)?.with(|vault| {
        cancel_ask(vault)?;
        let elsewhere = on_another_mac(vault, node.as_deref())?;
        // A route that cannot be read now is read again by the next tick ([`settle`]).
        Ok(known
            .filter(|_| elsewhere)
            .is_some_and(|known| take_route(vault, &known, crate::vaults::now()).unwrap_or(false)))
    })?;
    let wake = wake(host);
    if took {
        wake(Topic::Questions);
    }
    wake(Topic::Devices);
    requests_here(host)
}

/// What the tick of the devices does off the event thread: a Mac that another Mac allowed takes
/// the route of the vault and serves its own requests, and the Mac that holds the team names its
/// route again after its pin or its addresses changed. No owner check: none of them trusts a
/// device that the owner did not allow. Returns whether the questions of this Mac changed.
pub(super) fn settle(
    session: &VaultSession,
    account: &AccountSession,
    control: Option<&Arc<RemoteControl>>,
) -> bool {
    let node = control.and_then(|control| control.node());
    let Some(known) = account_of(account) else {
        // No account and no Connect route: the requests go through the questions team again.
        // An account file that cannot be read now says nothing.
        return account.path().is_some()
            && !account.account_file_unreadable()
            && !account.has_old_account_file()
            && stop_queue(session, node.as_deref());
    };
    let now = crate::vaults::now();
    let Ok(own) = session.with(|vault| {
        Ok(node
            .as_ref()
            .and_then(|node| node.own_questions_team(vault)))
    }) else {
        return false;
    };
    let Some(own) = own else {
        let took = session
            .with(|vault| Ok(take_route(vault, &known, now)?))
            .unwrap_or(false);
        let served = match (control, &node, account.signer()) {
            (Some(control), Some(node), Some(signer)) => {
                // A step that fails is tried again by the next tick; the record of before stays.
                serve_queue(session, &known, &signer, control, node).unwrap_or(false)
            }
            _ => false,
        };
        // Without a queue of its own, this Mac still says that it refuses the revoked watches.
        if let Some(signer) = account.signer() {
            let _ = session.with(|vault| Ok(confirm_without_queue(vault, &known, &signer, now)?));
        }
        return took || served;
    };
    if let Some(node) = &node {
        let _ = name_route(session, account, &known, node, &own);
        let _ = confirm_primary(session, account, &known, node, &own);
    }
    // This Mac holds the questions team: it has no second queue.
    stop_queue(session, node.as_deref())
}

/// End this Mac's own queue: its membership goes, and the node does not run for it any more.
/// Returns whether there was one.
fn stop_queue(session: &VaultSession, node: Option<&Node>) -> bool {
    if let Some(node) = node {
        node.want_own_queue(None);
    }
    session
        .with(|vault| Ok(vault.forget_own_queue()?))
        .unwrap_or(false)
}

/// Say for each revoked watch that it is in no list of the questions team on this Mac's node.
fn confirm_primary(
    session: &VaultSession,
    account: &AccountSession,
    known: &Account,
    node: &Node,
    own: &RelayMembership,
) -> Result<()> {
    if node.serves() != Some(session.epoch())
        || session
            .with(|vault| Ok(removals_due(vault, known, own)?))?
            .is_empty()
    {
        return Ok(());
    }
    let signer = account.signer().ok_or_else(signed_out)?;
    let (client, ..) = node
        .pairing_client(session.slot(), None)
        .map_err(pairing::node_error)?;
    let confirmed = confirm_removals(session, known, &signer, &client, own);
    client.close();
    confirmed
}

/// Take the revoked keys out of the team of `client`, read its list again, and then confirm the
/// keys that are not in it. An enrollment that broke off before its row goes this way too.
fn confirm_removals(
    session: &VaultSession,
    known: &Account,
    signer: &AccountSigner,
    client: &QuestionsClient,
    member: &RelayMembership,
) -> Result<()> {
    let due = session.with(|vault| Ok(removals_due(vault, known, member)?))?;
    if due.is_empty() {
        return Ok(());
    }
    let hashed = |list: Vec<(u64, Vec<u8>)>| -> BTreeMap<String, u64> {
        list.into_iter()
            .map(|(number, key)| (sha256_hex(&key), number))
            .collect()
    };
    let before = hashed(client.device_keys()?);
    for number in due.iter().filter_map(|id| before.get(id)) {
        let _ = client.remove_device(*number);
    }
    let after = hashed(client.device_keys()?);
    let gone: Vec<String> = due
        .into_iter()
        .filter(|id| !after.contains_key(id))
        .collect();
    session.with(|vault| {
        Ok(publish_removals(
            vault,
            known,
            signer,
            member,
            &gone,
            crate::vaults::now(),
        )?)
    })
}

/// Serve the requests of this Mac from its own node (connect-requests-v1), so they do not need
/// the Mac that holds the questions team. The owner allowed this Mac there, and that Mac allowed
/// each device that this one adds here, by its exact key. Returns whether the queue changed.
fn serve_queue(
    session: &VaultSession,
    known: &Account,
    signer: &AccountSigner,
    control: &RemoteControl,
    node: &Node,
) -> Result<bool> {
    if !session.with(|vault| Ok(serves_own_queue(vault, known, signer)?))? {
        // A move of the questions team can reach this vault before its route: the team of the
        // queue stays for then, out of use (`own_queue`). It goes with the key of this Mac.
        let waits = session.with(|vault| {
            let own = vault.own_queue_membership()?;
            let primary = primary_membership(vault)?;
            Ok(match (own, primary) {
                (Some(own), Some(primary)) => {
                    own.public_key == primary.public_key
                        && !vault.trusted_key_removed(&own.public_key)?
                }
                _ => false,
            })
        })?;
        if waits {
            node.want_own_queue(None);
            return Ok(false);
        }
        return Ok(stop_queue(session, Some(node)));
    }
    if node.want_own_queue(Some(session.epoch())) {
        control.wake_node();
    }
    if node.serves() != Some(session.epoch()) {
        return Ok(false);
    }
    // Without the Connect route now, the record of before stays as it is.
    let Some(tunnel) = pairing_route(&node.connect_status(), &crate::connect::configured_origin())
    else {
        return Ok(false);
    };
    let (client, url, member) = node
        .own_queue_team(session.slot(), &device_name(), tunnel)
        .map_err(pairing::node_error)?;
    let changed = fill_queue(session, known, signer, &client, &url, member);
    // Only after the record of the queue names the live devices.
    if changed.is_ok()
        && let Ok(Some(own)) = session.with(|vault| Ok(own_queue(vault)?))
    {
        let _ = confirm_removals(session, known, signer, &client, &own.membership);
    }
    client.close();
    changed
}

/// Bring the team of the own queue to the live devices of the questions team, then name it.
fn fill_queue(
    session: &VaultSession,
    known: &Account,
    signer: &AccountSigner,
    client: &QuestionsClient,
    url: &RelayUrl,
    member: RelayMembership,
) -> Result<bool> {
    let (recipients, before) = session.with(|vault| {
        let before = own_queue(vault)?
            .filter(|own| own.membership.team_id == member.team_id)
            .map(|own| own.numbers);
        Ok((queue_recipients(vault)?, before))
    })?;
    let in_team = client.devices()?;
    let mut numbers = BTreeMap::new();
    let mut complete = true;
    for device in &recipients {
        let kept = before
            .as_ref()
            .and_then(|before| before.get(&device.sign_key).copied())
            .filter(|number| in_team.iter().any(|device| device.id == *number));
        let number = match kept {
            Some(number) => Ok(number),
            // The same key gets the same number, so a try that broke off adds no second device.
            None => client.enroll_key(
                &relay_name(&Offer {
                    kind: device.kind,
                    name: device.name.clone(),
                    sign_key: device.sign_key.clone(),
                    answer_key: device.answer_key.clone(),
                }),
                &device.sign_key,
            ),
        };
        // One device that fails does not keep the queue from the others.
        match number {
            Ok(number) => {
                numbers.insert(device.sign_key.clone(), number);
            }
            Err(_) => complete = false,
        }
    }
    session.with(|vault| {
        // The last look is under the lock of the write: a device or this Mac can have been
        // removed meanwhile.
        if !serves_own_queue(vault, known, signer)? {
            return Err(Error::changed());
        }
        let shared = shared_member(member, url);
        Ok(publish_queue(
            vault,
            known,
            signer,
            &shared,
            &numbers,
            crate::vaults::now(),
        )?)
    })?;
    // A device that the owner removed leaves the node too. Its answers do not count since the
    // removal, and it gets no new question key. With an unknown number nobody goes now.
    if complete {
        for device in in_team {
            if !device.current && !numbers.values().any(|number| *number == device.id) {
                let _ = client.remove_device(device.id);
            }
        }
    }
    let after = session.with(|vault| Ok(own_queue(vault)?.map(|own| own.numbers)))?;
    Ok(after != before)
}

fn name_route(
    session: &VaultSession,
    account: &AccountSession,
    known: &Account,
    node: &Node,
    own: &RelayMembership,
) -> Option<()> {
    if node.serves() != Some(session.epoch()) {
        return None;
    }
    let now = crate::vaults::now();
    // Only a vault whose devices came through the account has a route to keep, and a device that
    // got a number in this team needs one.
    let (named, waits) = session
        .with(|vault| {
            let me = this_device(vault, own)?.map(|device| device.uuid);
            let paired = vault.trusted_devices()?.iter().any(|device| {
                Some(&device.uuid) != me.as_ref() && device.relay_devices.contains_key(&own.team_id)
            });
            Ok((read_route(vault, known, now)?, paired))
        })
        .ok()?;
    if named.is_none() && !waits {
        return None;
    }
    let signer = account.signer()?;
    let tunnel = pairing_route(&node.connect_status(), &crate::connect::configured_origin());
    // A tunnel that is away for a moment is no new address.
    if tunnel.is_none()
        && named
            .as_ref()
            .is_some_and(|route| route.alt.iter().any(|alt| alt.starts_with("wss://")))
    {
        return None;
    }
    let (client, url, _) = node.pairing_client(session.slot(), tunnel).ok()?;
    client.close();
    session
        .with(|vault| {
            let member = primary_membership(vault)?
                .filter(|member| {
                    member.team_id == own.team_id && member.public_key == own.public_key
                })
                .ok_or_else(Error::changed)?;
            Ok(publish_route(
                vault,
                known,
                &signer,
                &shared_member(member, &url),
                now,
            )?)
        })
        .ok()
}

/// The dialer of this process for the nodes of the other Macs of the account: installed with
/// the vault session, closed with it.
#[derive(Default)]
pub(super) struct Dials(std::sync::Mutex<Option<crate::connect::dial::Transport>>);

impl Dials {
    pub(super) fn open(&self, account: Arc<AccountSession>) {
        let mut held = lock(&self.0);
        if held.is_some() {
            return;
        }
        let transport = crate::connect::dial::Transport::new(account, true);
        crate::sync::set_host_dialer(transport.dialer());
        *held = Some(transport);
    }

    /// Every dial ends at once, and no address of a later session dials with this account.
    pub(super) fn close(&self) {
        if let Some(transport) = lock(&self.0).take() {
            crate::sync::set_host_dialer(None);
            transport.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::membership::new_device_uuid;
    use crate::sync::{DeviceKey, encode_b64u};
    use crate::vault::MembershipPurpose;
    use serde_json::json;

    const TEAM: &str = "t_7k2m5q4x3c";

    fn key() -> Vec<u8> {
        DeviceKey::generate().unwrap().public_key().to_vec()
    }

    fn listed(id: u64, name: &str, key: &[u8]) -> TeamDevice {
        TeamDevice {
            id,
            name: name.to_owned(),
            key: key.to_vec(),
        }
    }

    fn hosted(key: &[u8], purposes: &[MembershipPurpose]) -> RelayMembership {
        RelayMembership {
            team_id: TEAM.to_owned(),
            relay_url: "https://relay.example.test".to_owned(),
            device_id: 1,
            public_key: key.to_vec(),
            key_pkcs8: zeroize::Zeroizing::new(vec![1]),
            purposes: purposes.iter().copied().collect(),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        }
    }

    fn ask(sign_key: &[u8]) -> Ask {
        Ask {
            id: "0123456789abcdef".to_owned(),
            offer: Offer {
                kind: TrustedDeviceKind::Iphone,
                name: "Synthetic iPhone".to_owned(),
                sign_key: sign_key.to_vec(),
                answer_key: Some(key()),
            },
            account_key: key(),
            at: 0,
            offer_sha256: String::new(),
        }
    }

    /// The live rows of a vault with one iPhone `key` that has the number `number` in the team.
    fn trusted(key: &[u8], number: u64) -> Vec<TrustedDevice> {
        let dir = tempfile::tempdir().unwrap();
        let pass = "synthetic-requests-pass";
        let mut vault = Vault::create(&dir.path().join("move.db"), pass).unwrap();
        vault.unlock(pass).unwrap();
        let uuid = new_device_uuid().unwrap();
        vault
            .register_trusted_device(&uuid, "iPhone", TrustedDeviceKind::Iphone, key, None)
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, TEAM, number)
            .unwrap();
        vault.trusted_devices().unwrap()
    }

    #[test]
    fn a_move_leaves_no_device_behind_that_only_the_old_team_knows() {
        let (mac, phone, other) = (key(), key(), key());
        let team = hosted(&mac, &[MembershipPurpose::Questions]);
        let rows = trusted(&phone, 2);
        let own = listed(1, "Synthetic Mac", &mac);
        let paired = listed(2, "iPhone", &phone);
        let left = |rows: &[TrustedDevice], asks: &[Ask], old: &[TeamDevice]| {
            left_behind(&team, rows, asks, old)
        };
        assert!(left(&rows, &[], &[own.clone(), paired.clone()]).is_empty());

        // Another device, with its shown name only, until it asks with this key.
        let marked = link_device_name("Old iPhone", &key()).unwrap();
        let extra = [own.clone(), paired, listed(3, &marked, &other)];
        assert_eq!(left(&rows, &[], &extra), ["Old iPhone"]);
        assert_eq!(left(&rows, &[ask(&phone)], &extra), ["Old iPhone"]);
        assert!(left(&rows, &[ask(&other)], &extra).is_empty());

        // The number of the iPhone with another key, and its key with another number.
        assert_eq!(
            left(&rows, &[], &[own.clone(), listed(2, "iPhone", &other)]).len(),
            1
        );
        assert_eq!(
            left(&rows, &[ask(&other)], &[listed(2, "iPhone", &other)]).len(),
            1
        );
        assert_eq!(
            left(&rows, &[], &[own, listed(9, " ", &phone)]),
            ["Another device"]
        );
        // The number of this Mac with another key is not this Mac.
        assert_eq!(left(&rows, &[], &[listed(1, "Mac", &other)]), ["Mac"]);
    }

    /// In a team that also syncs the vault, a device without an answer key only syncs.
    #[test]
    fn a_device_that_only_syncs_does_not_stop_a_move() {
        let (mac, phone, other) = (key(), key(), key());
        let both = [MembershipPurpose::Questions, MembershipPurpose::Sync];
        let team = hosted(&mac, &both);
        let rows = trusted(&phone, 2);
        assert!(left_behind(&team, &rows, &[], &[listed(3, "Second Mac", &other)]).is_empty());
        let marked = link_device_name("Old iPhone", &key()).unwrap();
        assert_eq!(
            left_behind(&team, &rows, &[], &[listed(3, &marked, &other)]),
            ["Old iPhone"]
        );
        assert_eq!(
            left_behind(&team, &rows, &[], &[listed(3, "iPhone", &phone)]).len(),
            1
        );
    }

    #[test]
    fn a_device_list_counts_only_when_every_device_is_clear() {
        let (one, two) = (key(), key());
        let device =
            |id: u64, key: &[u8]| json!({"id":id, "name":"Mac", "public_key":encode_b64u(key)});
        let good = team_devices(&json!([device(2, &two), device(1, &one)])).unwrap();
        assert_eq!(
            good.iter().map(|device| device.id).collect::<Vec<_>>(),
            [1, 2]
        );
        for bad in [
            json!({"devices":[]}),
            json!([device(1, &one), device(1, &two)]),
            json!([device(1, &one), device(2, &one)]),
            json!([device(1, &one), {"id":2, "name":"Mac"}]),
            json!([device(1, &one), {"id":2, "name":"Mac", "public_key":""}]),
            json!([device(1, &one), {"id":2, "public_key":encode_b64u(&two)}]),
        ] {
            assert_eq!(team_devices(&bad), None, "{bad}");
        }

        let list = OldTeam::Listed;
        let first = list(good.clone());
        let mut renamed = good.clone();
        renamed[0].name = "New name".to_owned();
        assert!(list(renamed).same(&first));
        let mut other_key = good.clone();
        other_key[1].key = key();
        assert!(!list(other_key).same(&first));
        assert!(!list(good[..1].to_vec()).same(&first));
        assert!(!OldTeam::Ended.same(&first));
        assert!(OldTeam::Ended.same(&OldTeam::Ended));
    }
}
