//! Devices that can answer the vault's questions, and sync status for the vault list.

pub(crate) mod revoke;
pub(crate) mod sync_words;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::pairing::PairChoices;
use super::requests::{TeamDevice, team_devices};
use super::sync_worker::UiStatus;
use super::task::{Task, TaskPoll};
use super::{Host, Topic};
use crate::broker::SharedVault;
use crate::connect::AccountSession;
use crate::node::{has_other_device, has_pending_removal};
use crate::relay::membership::{primary_membership, signs_with_account_key};
use crate::sync::{
    FileStatus, RelayMember, RelayRefusal, SyncError, SyncOutcome, VaultSync, device_name,
};
use crate::vault::questions::PendingRelayRevocation;
use crate::vault::{
    MembershipPurpose, RelayMembership, TrustedDevice, TrustedDeviceKind, Vault, VaultError,
    VaultErrorKind,
};
use crate::vaults::VaultEntry;
use revoke::{RevokeKey, RevokeOutcome, revoke_key, revoke_round, revoke_wait};

const READY_FOR: Duration = Duration::from_secs(24 * 60 * 60);
const READ_EVERY: Duration = Duration::from_secs(10);

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
    /// Why, as a word for the app: with `no_route`, the word of the Connect reason.
    pub reason: Option<&'static str>,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
        }
    }

    pub(super) fn because(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    /// The same error for a step that does not go through a relay for the owner: the requests of
    /// Apassy Connect and a synced folder. The engine is shared, and its texts can name one.
    pub(super) fn without_relay(mut self) -> Self {
        if self.message.to_ascii_lowercase().contains("relay") {
            self.message = match self.code {
                "network" => "The connection did not answer. Try again.",
                "changed" => return Self::changed(),
                "unavailable" => "This connection is not available any more.",
                "expired" => "This step took too long. Try again.",
                "busy" => "Another device saves now. Try again soon.",
                _ => "Apassy could not finish this step. Try again.",
            }
            .to_owned();
        }
        self
    }

    pub(super) fn changed() -> Self {
        Self::new("changed", "The vault or device changed. Try again.")
    }

    pub(super) fn cancelled() -> Self {
        Self::new("cancelled", "The owner check was cancelled.")
    }

    pub(super) fn expired() -> Self {
        Self::new("expired", "The pairing code expired. Make a new code.")
    }
}

impl From<VaultError> for Error {
    fn from(error: VaultError) -> Self {
        SyncError::Vault(error.kind()).into()
    }
}

impl From<SyncError> for Error {
    fn from(error: SyncError) -> Self {
        let code = match error {
            SyncError::Vault(VaultErrorKind::Locked) => "locked",
            SyncError::Vault(VaultErrorKind::WrongKeyOrCorrupt) => "wrong_passphrase",
            SyncError::Running | SyncError::RelayBusy => "busy",
            SyncError::NotEnabled
            | SyncError::Relay(RelayRefusal::FreeEnded | RelayRefusal::HostedRetired) => {
                "unavailable"
            }
            SyncError::WrongVault
            | SyncError::OtherVault
            | SyncError::AlreadyEnabled
            | SyncError::Vault(VaultErrorKind::AlreadyExists | VaultErrorKind::Conflict)
            | SyncError::Relay(RelayRefusal::Conflict | RelayRefusal::NotFound) => "changed",
            SyncError::Relay(RelayRefusal::JoinRefused) => "expired",
            SyncError::Relay(_)
            | SyncError::RelayUnreachable
            | SyncError::RemovedFromRelay
            | SyncError::PinMismatch
            | SyncError::OriginMismatch => "network",
            _ => "io",
        };
        Self::new(code, sync_words::relay_error(error))
    }
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The open vault and its exact unlock session. The handle can cross a worker boundary.
#[derive(Clone)]
pub(super) struct VaultSession {
    pub(super) id: String,
    slot: SharedVault,
    epoch: [u8; 32],
}

impl VaultSession {
    pub(super) fn open(host: &Host) -> Result<Self> {
        let id = host
            .vault_list
            .current
            .clone()
            .ok_or_else(|| Error::new("no_vault", "No vault is open."))?;
        let epoch = host
            .session
            .epoch()
            .ok_or_else(|| Error::new("locked", "Unlock the vault first."))?;
        Ok(Self {
            id,
            slot: host.session.shared_vault(),
            epoch,
        })
    }

    pub(super) fn with<T>(&self, work: impl FnOnce(&mut Vault) -> Result<T>) -> Result<T> {
        let mut slot = lock(&self.slot);
        let vault = slot
            .as_mut()
            .filter(|vault| !vault.is_locked() && vault.epoch() == self.epoch)
            .ok_or_else(Error::changed)?;
        work(vault)
    }

    pub(super) fn is_current(&self) -> bool {
        self.with(|_| Ok(())).is_ok()
    }

    /// The slot of the vault, for a call of the node: it checks the epoch itself.
    pub(super) fn slot(&self) -> &SharedVault {
        &self.slot
    }

    pub(super) fn epoch(&self) -> [u8; 32] {
        self.epoch
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DeviceState {
    Ready,
    Offline,
    ThisMac,
    Removing,
    NotRemoved,
}

#[derive(Serialize)]
struct Row {
    id: String,
    name: String,
    kind: &'static str,
    answers: &'static str,
    state: DeviceState,
    last_seen: Option<u64>,
    removable: bool,
    parent: Option<String>,
    /// Whether the requests come to this device: `on` or `off`. `null`: no trusted device.
    requests: Option<&'static str>,
    /// The verified device of the Connect account that this row is. `None`: not known, or a
    /// watch, which has no account key.
    account_device: Option<String>,
}

#[derive(Serialize)]
pub struct Snapshot {
    devices: Vec<Row>,
    /// The devices of the Connect account that ask for the requests.
    asks: Vec<super::requests::AskRow>,
    /// The paired devices of a hosted relay that can move to this Mac.
    #[serde(rename = "move")]
    movable: Option<super::requests::MoveRow>,
    can_add: bool,
    add_note: Option<&'static str>,
    pair: PairChoices,
    /// Why the devices paired with this Mac cannot reach it now.
    problem: Option<String>,
    /// The code of `problem`, as the error of a pairing has it.
    problem_code: Option<&'static str>,
    /// With the code `no_route`: the word of the Connect reason.
    problem_reason: Option<&'static str>,
}

fn answers(kind: TrustedDeviceKind) -> &'static str {
    match kind {
        TrustedDeviceKind::Iphone => "Every answer, production and new credentials too.",
        TrustedDeviceKind::Watch => "Access requests: Allow Once and Deny.",
        TrustedDeviceKind::Mac => "Asks for approvals.",
    }
}

fn presence(at: Option<u64>, now: u64) -> DeviceState {
    if at.is_some_and(|at| now.saturating_sub(at) <= READY_FOR.as_secs()) {
        DeviceState::Ready
    } else {
        DeviceState::Offline
    }
}

fn relay_id(team: &str, number: u64) -> String {
    format!("q:{team}:{number}")
}

fn identity<'a>(device: &'a TrustedDevice, team: Option<&str>) -> (String, Option<(&'a str, u64)>) {
    let mapping = team
        .and_then(|team| device.relay_devices.get_key_value(team))
        .or_else(|| device.relay_devices.first_key_value())
        .map(|(team, number)| (team.as_str(), *number));
    let id = mapping.map_or_else(
        || format!("local:{}", device.uuid),
        |(team, number)| relay_id(team, number),
    );
    (id, mapping)
}

fn mine(device: &TrustedDevice, members: &[RelayMembership]) -> bool {
    members.iter().any(|member| {
        device.sign_key == member.public_key
            || device.relay_devices.get(&member.team_id) == Some(&member.device_id)
    })
}

/// The live trusted device behind the row `id` of `devices`, never this Mac.
pub(super) fn other_device(vault: &mut Vault, id: &str) -> Result<TrustedDevice> {
    let inventory = inventory(vault)?;
    let team = inventory.team.as_deref();
    inventory
        .live
        .iter()
        .find(|device| identity(device, team).0 == id && !mine(device, &inventory.members))
        .cloned()
        .ok_or_else(|| Error::new("changed", "This device is no longer in the list."))
}

type RelaySeen = BTreeMap<u64, (Vec<u8>, u64)>;

#[derive(Default)]
pub struct Devices {
    state: Mutex<Discovery>,
}

#[derive(Default)]
struct Discovery {
    epoch: Option<[u8; 32]>,
    task: Option<Task<Read>>,
    due: Option<Instant>,
    seen: BTreeMap<String, RelaySeen>,
    retries: BTreeMap<RevokeKey, Retry>,
    account: Vec<AccountDevice>,
    /// The last whole device list of each team that answered.
    listed: BTreeMap<String, Vec<TeamDevice>>,
    opened: bool,
    // Refresh local identities even if the relay is offline.
    last_rows: Vec<TrustedDevice>,
}

struct Retry {
    failures: u32,
    next: Option<Instant>,
}

#[derive(PartialEq, Eq)]
struct AccountDevice {
    id: String,
    key: Vec<u8>,
    kind: &'static str,
    name: String,
    last_seen: Option<u64>,
}

struct Read {
    account: Option<Vec<AccountDevice>>,
    seen: BTreeMap<String, RelaySeen>,
    listed: BTreeMap<String, Vec<TeamDevice>>,
    revoked: Vec<(RevokeKey, RevokeOutcome)>,
    /// The questions of this Mac took another route.
    route: bool,
}

struct Inventory {
    team: Option<String>,
    members: Vec<RelayMembership>,
    live: Vec<TrustedDevice>,
    pending: Vec<PendingRelayRevocation>,
    /// This Mac serves its own requests queue.
    own_queue: bool,
}

fn inventory(vault: &mut Vault) -> Result<Inventory> {
    let team = primary_membership(vault)?.map(|member| member.team_id);
    // The key that waits for a Mac is in no team: no relay call uses it.
    let mut members = vault.relay_memberships()?;
    // The team of this Mac's own queue has a step of its own (`super::requests::settle`).
    members.retain(|member| {
        !member.purposes.contains(&MembershipPurpose::RequestsAsk)
            && !member.purposes.contains(&MembershipPurpose::RequestsMac)
    });
    let live = vault.trusted_devices()?;
    let mut pending = Vec::new();
    for member in &members {
        if signs_with_account_key(member)
            || !member.purposes.contains(&MembershipPurpose::Questions)
        {
            continue;
        }
        pending.extend(
            vault
                .pending_relay_revocations(&member.team_id)?
                .into_iter()
                .filter(|row| {
                    row.relay_device_id != member.device_id && row.sign_key != member.public_key
                }),
        );
    }
    Ok(Inventory {
        own_queue: vault.own_queue_membership()?.is_some(),
        team,
        members,
        live,
        pending,
    })
}

impl Devices {
    pub fn snapshot(&self, host: &Host) -> Result<Snapshot> {
        let session = VaultSession::open(host)?;
        let node = host.pairing_control().and_then(|control| control.node());
        let account = host.connect_session();
        // Read before the vault: the tick takes the two locks in the other order.
        let listed = {
            let mut state = lock(&self.state);
            state.reset_for(session.epoch);
            state.listed.clone()
        };
        let (inventory, pair, on_node, mut requests, off) = session.with(|vault| {
            let on_node = node.as_deref().is_some_and(|node| {
                node.own_questions_team(vault).is_some_and(|team| {
                    has_other_device(vault, &team) || has_pending_removal(vault, &team)
                })
            });
            let inventory = inventory(vault)?;
            let mut off = BTreeSet::new();
            for device in &inventory.live {
                if !vault.requests_on(&device.uuid)? {
                    off.insert(device.uuid.clone());
                }
            }
            Ok((
                inventory,
                super::pairing::choices(vault, node.as_deref())?,
                on_node,
                super::requests::overview(vault, &account, node.as_deref(), &listed)?,
                off,
            ))
        })?;
        let problem = on_node
            .then(|| host.devices_failure())
            .flatten()
            .map(super::pairing::node_error);
        let mut state = lock(&self.state);
        state.reset_for(session.epoch);
        if !state.opened {
            state.opened = true;
            state.due = None;
        }
        let now = crate::vaults::now();
        let open = account.is_open();
        // The verified account device with exactly this account key, of the same kind.
        let account_device = |key: &[u8], kind: &str| {
            state
                .account
                .iter()
                .find(|device| open && device.key == key && device.kind == kind)
                .map(|device| device.id.clone())
        };
        for ask in &mut requests.asks {
            ask.account_device = ask
                .account_kind()
                .and_then(|kind| account_device(&ask.account_key, kind));
        }
        let mut devices = vec![Row {
            id: "this".to_owned(),
            name: device_name(),
            kind: "mac",
            answers: answers(TrustedDeviceKind::Mac),
            state: DeviceState::ThisMac,
            last_seen: None,
            removable: false,
            parent: None,
            requests: None,
            account_device: open
                .then(|| account.account_state())
                .flatten()
                .map(|own| own.device_id),
        }];
        let team = inventory.team.as_deref();
        for device in &inventory.live {
            if mine(device, &inventory.members) {
                continue;
            }
            let (id, mapping) = identity(device, team);
            let last_seen = mapping.and_then(|(team, number)| {
                let (key, at) = state.seen.get(team)?.get(&number)?;
                (key == &device.sign_key).then_some(*at)
            });
            devices.push(Row {
                id,
                name: device.name.clone(),
                kind: device.kind.as_str(),
                answers: answers(device.kind),
                state: presence(last_seen, now),
                last_seen,
                removable: true,
                parent: None,
                requests: Some(if off.contains(&device.uuid) {
                    "off"
                } else {
                    "on"
                }),
                // The relay key of an older pairing can be the account key itself.
                account_device: (device.kind != TrustedDeviceKind::Watch)
                    .then(|| {
                        let key = requests.links.get(&device.uuid).unwrap_or(&device.sign_key);
                        account_device(key, device.kind.as_str())
                    })
                    .flatten(),
            });
        }
        // The vault does not store a parent iPhone for a Watch (ADR 0039). Use the
        // only iPhone of the same team when there is exactly one, as in egui.
        let mut phones = BTreeMap::new();
        for device in &inventory.live {
            if device.kind == TrustedDeviceKind::Iphone {
                let (id, mapping) = identity(device, team);
                if let Some((team, _)) = mapping {
                    phones
                        .entry(team)
                        .and_modify(|phone| *phone = None)
                        .or_insert(Some(id));
                }
            }
        }
        for device in &inventory.live {
            if device.kind == TrustedDeviceKind::Watch {
                let (id, mapping) = identity(device, team);
                if let Some(row) = devices.iter_mut().find(|row| row.id == id) {
                    row.parent = mapping.and_then(|(team, _)| phones.get(team)?.clone());
                }
            }
        }
        for pending in &inventory.pending {
            let id = relay_id(&pending.team_id, pending.relay_device_id);
            devices.push(Row {
                id,
                name: pending.name.clone(),
                kind: pending.kind.as_str(),
                answers: answers(pending.kind),
                state: if state.retries.contains_key(&revoke_key(pending)) {
                    DeviceState::NotRemoved
                } else {
                    DeviceState::Removing
                },
                last_seen: None,
                removable: true,
                parent: None,
                requests: None,
                account_device: None,
            });
        }
        let node_origin = host.cloud_node().and_then(|node| node.pairing_origin());
        for entry in host.registry().entries() {
            if let Some((id, url)) = linux_node(entry, node_origin.as_deref()) {
                let name = url.split_once("://").map_or(url, |(_, host)| host);
                devices.push(Row {
                    id,
                    name: name.to_owned(),
                    kind: "linux",
                    answers: "This node syncs a vault. Disconnect it from the Mac that linked it.",
                    state: DeviceState::Offline,
                    last_seen: None,
                    removable: false,
                    parent: None,
                    requests: None,
                    account_device: None,
                });
            }
        }
        if open {
            for account in &state.account {
                // One row for one device: its trusted row stands for its account row too.
                let mut rows: Vec<&mut Row> = devices
                    .iter_mut()
                    .filter(|row| row.account_device.as_deref() == Some(account.id.as_str()))
                    .collect();
                // With two pairings of one device, its time is of neither for sure.
                if let [row] = rows.as_mut_slice()
                    && row.last_seen.is_none()
                {
                    row.last_seen = account.last_seen;
                    row.state = presence(row.last_seen, now);
                }
                // Its ask stands for it too, until the owner answers. The ask of a watch has no
                // account device, so the iPhone of the watch keeps its row.
                let asks = requests
                    .asks
                    .iter()
                    .any(|ask| ask.account_device.as_deref() == Some(account.id.as_str()));
                if asks || !rows.is_empty() {
                    continue;
                }
                devices.push(Row {
                    id: format!("account:{}", account.id),
                    name: account.name.clone(),
                    kind: account.kind,
                    answers: "Remove this device in Apassy Connect settings.",
                    state: presence(account.last_seen, now),
                    last_seen: account.last_seen,
                    removable: false,
                    parent: None,
                    requests: None,
                    account_device: Some(account.id.clone()),
                });
            }
        }
        let (problem, problem_code, problem_reason) = match problem {
            Some(error) => (Some(error.message), Some(error.code), error.reason),
            None => (None, None, None),
        };
        Ok(Snapshot {
            devices,
            asks: requests.asks,
            movable: requests.movable,
            can_add: pair.can_add(),
            add_note: pair.add_note(),
            pair,
            problem,
            problem_code,
            problem_reason,
        })
    }

    pub fn remove(&self, host: &mut Host, id: &str, watches: &[String]) -> Result<()> {
        let session = VaultSession::open(host)?;
        if id.starts_with("linux:") {
            return Err(Error::new(
                "unavailable",
                "Disconnect this node from the Mac that linked it.",
            ));
        }
        if id.starts_with("account:") {
            return Err(Error::new(
                "unavailable",
                "Remove this device in Apassy Connect settings.",
            ));
        }
        let retry = session.with(|vault| {
            let inventory = inventory(vault)?;
            let team = inventory.team.as_deref();
            let missing = || Error::new("changed", "This device is no longer in the list.");
            if let Some(pending) = inventory
                .pending
                .iter()
                .find(|pending| relay_id(&pending.team_id, pending.relay_device_id) == id)
            {
                if !watches.is_empty() {
                    return Err(Error::new(
                        "invalid_input",
                        "Select the watches separately to try removal again.",
                    ));
                }
                return Ok(vec![revoke_key(pending)]);
            }
            let device = inventory
                .live
                .iter()
                .find(|device| identity(device, team).0 == id)
                .ok_or_else(missing)?;
            if mine(device, &inventory.members)
                || !watches.is_empty() && device.kind != TrustedDeviceKind::Iphone
            {
                return Err(Error::new(
                    "invalid_input",
                    "Apassy cannot remove these devices together.",
                ));
            }
            let team = identity(device, team).1.map(|(team, _)| team);
            let mut selected = BTreeSet::new();
            for id in watches {
                let watch = inventory
                    .live
                    .iter()
                    .find(|candidate| identity(candidate, inventory.team.as_deref()).0 == *id)
                    .filter(|candidate| {
                        candidate.kind == TrustedDeviceKind::Watch
                            && !mine(candidate, &inventory.members)
                    })
                    .filter(|candidate| {
                        team.is_some_and(|team| candidate.relay_devices.contains_key(team))
                    })
                    .ok_or_else(missing)?;
                selected.insert(watch.uuid.as_str());
            }
            selected.insert(&device.uuid);
            for uuid in selected {
                vault.remove_trusted_device_and_rotate(uuid)?;
            }
            Ok(Vec::new())
        });
        // A later vault write can fail after an earlier device was removed. Its durable
        // revocation still needs to run, and the UI must refresh even on an error.
        let mut state = lock(&self.state);
        state.reset_for(session.epoch);
        for key in retry.as_ref().into_iter().flatten() {
            state.retries.remove(key);
        }
        state.due = None;
        drop(state);
        if let Some(questions) = &host.questions {
            questions.wake();
        }
        (host.waker)(Topic::Devices);
        retry.map(|_| ())
    }

    pub fn tick(&self, host: &Host) {
        let Ok(vault) = VaultSession::open(host) else {
            *lock(&self.state) = Discovery::default();
            return;
        };
        let mut state = lock(&self.state);
        state.reset_for(vault.epoch);
        if let Some(task) = &state.task {
            match task.poll() {
                TaskPoll::Waiting => return,
                TaskPoll::Done(read) => {
                    let mut changed = false;
                    if let Some(account) = read.account {
                        changed |= account != state.account;
                        state.account = account;
                    }
                    for (team, seen) in read.seen {
                        changed |= state.seen.get(&team) != Some(&seen);
                        state.seen.insert(team, seen);
                    }
                    for (team, listed) in read.listed {
                        changed |= state.listed.get(&team) != Some(&listed);
                        state.listed.insert(team, listed);
                    }
                    for (key, result) in read.revoked {
                        let outcome = match result {
                            RevokeOutcome::Confirmed => {
                                if vault
                                    .with(|vault| {
                                        Ok(vault.confirm_relay_revocation(&key.0, &key.1, key.2)?)
                                    })
                                    .is_ok()
                                {
                                    state.retries.remove(&key);
                                    changed = true;
                                    continue;
                                }
                                RevokeOutcome::Retry(
                                    "The vault could not record the removal.".to_owned(),
                                )
                            }
                            other => other,
                        };
                        let failures = state
                            .retries
                            .get(&key)
                            .map_or(1, |retry| retry.failures.saturating_add(1));
                        let next = matches!(outcome, RevokeOutcome::Retry(_))
                            .then(|| Instant::now() + revoke_wait(failures));
                        state.retries.insert(key, Retry { failures, next });
                        changed = true;
                    }
                    if read.route {
                        changed = true;
                        if let Some(questions) = &host.questions {
                            questions.wake();
                        }
                        (host.waker)(Topic::Questions);
                    }
                    if changed {
                        (host.waker)(Topic::Devices);
                    }
                }
                TaskPoll::Lost => {}
            }
            state.task = None;
        }
        let now = Instant::now();
        if state.due.is_some_and(|due| now < due) {
            return;
        }
        // A watch that the owner turned off on an iPhone goes first: its number is then a pending
        // revocation of this same round.
        if vault
            .with(super::requests::end_revoked)
            .is_ok_and(|ended| ended)
        {
            if let Some(questions) = &host.questions {
                questions.wake();
            }
            (host.waker)(Topic::Devices);
            (host.waker)(Topic::Questions);
        }
        // Sync may hold the vault while it waits on network I/O. The task takes a copy
        // of the membership and does the relay work without the host or vault mutex.
        let Ok(inventory) = vault.with(inventory) else {
            return;
        };
        state.due = Some(now + READ_EVERY);
        if inventory.live != state.last_rows {
            state.last_rows = inventory.live;
            (host.waker)(Topic::Devices);
        } else if state.seen.values().any(|seen| !seen.is_empty()) {
            // A device can cross the Ready limit without the relay data changing.
            (host.waker)(Topic::Devices);
        }
        let work: Vec<_> = inventory
            .pending
            .into_iter()
            .filter(|pending| {
                state
                    .retries
                    .get(&revoke_key(pending))
                    .is_none_or(|retry| retry.next.is_some_and(|at| now >= at))
            })
            .collect();
        let account = host.connect_session();
        if !account.is_open() && !state.account.is_empty() {
            state.account.clear();
            (host.waker)(Topic::Devices);
        }
        let scan = state.opened;
        // Without an account this Mac also stops its own queue.
        let settles = account.is_open() || inventory.own_queue && !account.has_account();
        let granted = settles
            .then(|| super::requests::Granted::find(host))
            .filter(|granted| !granted.is_empty());
        if !work.is_empty() || settles || scan && !inventory.members.is_empty() {
            let control = host.pairing_control();
            state.task = Some(Task::spawn_waking(&host.waker, Topic::Devices, move || {
                let route = settles && super::requests::settle(&vault, &account, control.as_ref());
                let mut read = discover(vault, inventory.members, work, scan.then_some(account));
                read.route = route;
                // Last: it can wait for the node, and no revocation waits for it.
                if let Some(granted) = granted {
                    granted.run();
                }
                read
            }));
        }
    }
}

impl Discovery {
    fn reset_for(&mut self, epoch: [u8; 32]) {
        if self.epoch != Some(epoch) {
            *self = Self {
                epoch: Some(epoch),
                ..Self::default()
            };
        }
    }
}

fn discover(
    vault: VaultSession,
    members: Vec<RelayMembership>,
    pending: Vec<PendingRelayRevocation>,
    account: Option<Arc<AccountSession>>,
) -> Read {
    let mut seen = BTreeMap::new();
    let mut listed = BTreeMap::new();
    let mut revoked = Vec::new();
    for membership in members {
        if !vault.is_current() {
            break;
        }
        if signs_with_account_key(&membership) {
            continue;
        }
        let work: Vec<_> = pending
            .iter()
            .filter(|pending| pending.team_id == membership.team_id)
            .map(|pending| (revoke_key(pending), pending.sign_key.clone()))
            .collect();
        let member = RelayMember::from_membership(&membership)
            .ok()
            .filter(|member| member.public_key() == membership.public_key);
        let Some(member) = member else {
            revoked.extend(work.into_iter().map(|(key, _)| {
                (
                    key,
                    RevokeOutcome::Stop("The relay key is unavailable.".to_owned()),
                )
            }));
            continue;
        };
        if !work.is_empty() {
            revoked.extend(revoke_round(&member, membership.device_id, work));
        }
        if account.is_some()
            && let Ok(value) = member.call("GET", "/v1/devices", None, Duration::ZERO)
            && let Some(devices) = revoke::live_devices(&value)
        {
            if let Some(all) = team_devices(&value) {
                listed.insert(membership.team_id.clone(), all);
            }
            seen.insert(
                membership.team_id,
                devices
                    .into_iter()
                    .filter_map(|device| {
                        Some((device.id, (device.public_key?, device.last_seen_at?)))
                    })
                    .collect(),
            );
        }
        member.close();
    }
    let account =
        if let Some(account) = account.filter(|account| vault.is_current() && account.is_open()) {
            account
                .with_account(|account| {
                    let mine = account.state().device_id.clone();
                    let devices = account
                        .view()?
                        .devices
                        .into_iter()
                        .filter(|device| device.verified && device.device_id != mine)
                        .filter_map(|device| {
                            let key = crate::sync::decode_b64u(&device.public_key)?;
                            let kind = match device.platform.as_str() {
                                "iphone" => "iphone",
                                "linux" => "linux",
                                _ => "mac",
                            };
                            Some(AccountDevice {
                                name: device.shown_name().to_owned(),
                                id: device.device_id,
                                key,
                                kind,
                                last_seen: device.last_seen_at,
                            })
                        })
                        .collect();
                    Ok(devices)
                })
                .ok()
        } else {
            Some(Vec::new())
        };
    Read {
        account,
        seen,
        listed,
        revoked,
        route: false,
    }
}

fn linux_node<'a>(entry: &'a VaultEntry, own_origin: Option<&str>) -> Option<(String, &'a str)> {
    let link = entry.sync_relay()?;
    if link.pin.is_none() || own_origin == Some(link.url.as_str()) {
        return None;
    }
    Some((
        format!("linux:{}:{}:{}", entry.id, link.team_id, link.device_id),
        &link.url,
    ))
}

#[derive(Serialize)]
struct SyncRow {
    id: String,
    name: String,
    kind: &'static str,
    place: Option<String>,
    status: &'static str,
    tag: &'static str,
    text: String,
    at: Option<u64>,
    can_sync_now: bool,
}

#[derive(Serialize)]
pub struct SyncSnapshot {
    vaults: Vec<SyncRow>,
}

pub fn sync(host: &Host) -> SyncSnapshot {
    let statuses = host.sync.worker.statuses();
    let icloud = crate::sync::icloud_folder();
    let vaults = host
        .registry()
        .entries()
        .iter()
        .map(|entry| {
            let unlocked =
                host.vault_list.current.as_deref() == Some(&entry.id) && !host.session.is_locked();
            let mut row = SyncRow {
                id: entry.id.clone(),
                name: entry.name.clone(),
                kind: "off",
                place: None,
                status: "off",
                tag: "Off",
                text: "Sync is off.".to_owned(),
                at: None,
                can_sync_now: false,
            };
            let Some(link) = &entry.sync else { return row };
            let status = statuses.get(&entry.id).unwrap_or(&UiStatus::Syncing);
            if let Some(relay) = entry.sync_relay() {
                row.kind = if relay.connect { "connect" } else { "relay" };
                row.place = Some(if relay.connect {
                    "Apassy Connect".to_owned()
                } else {
                    relay.url.clone()
                });
                row.tag = sync_words::tag_of(status, relay.connect).0;
                row.text = sync_words::words_of(status, None, relay.connect);
            } else {
                let is_icloud = icloud.as_ref() == Some(&link.folder);
                row.kind = "folder";
                row.place = Some(if is_icloud {
                    "iCloud Drive".to_owned()
                } else {
                    link.folder.display().to_string()
                });
                row.tag = status.folder_tag().0;
                row.text = status.folder_words(is_icloud);
                row.can_sync_now = unlocked;
            }
            (row.status, row.at) = match status {
                UiStatus::UpToDate(at) => ("up_to_date", *at),
                UiStatus::Syncing => ("syncing", None),
                UiStatus::Waiting => ("waiting", None),
                UiStatus::NeedsPassphrase => ("needs_passphrase", None),
                UiStatus::FolderUnavailable => ("folder_unavailable", None),
                UiStatus::Damaged => ("damaged", None),
                UiStatus::Problem(_) => ("problem", None),
                UiStatus::Connect(state) => {
                    use super::sync_worker::ConnectState::*;
                    match state {
                        PastDue { last, .. } => ("past_due", *last),
                        ReadOnly { .. } => ("read_only", None),
                        Suspended { .. } => ("suspended", None),
                        SignedOut => ("signed_out", None),
                        HostedEnded(_) => ("hosted_ended", None),
                        StoreDeleted(_) => ("store_deleted", None),
                    }
                }
            };
            row
        })
        .collect();
    SyncSnapshot { vaults }
}

pub fn sync_now<'a, E: From<Error>>(
    lock_host: impl Fn() -> Result<MutexGuard<'a, Host>, E>,
    id: &str,
) -> Result<(), E> {
    sync_now_with(lock_host, id, Clone::clone)
}

fn sync_now_with<'a, E: From<Error>>(
    lock_host: impl Fn() -> Result<MutexGuard<'a, Host>, E>,
    id: &str,
    folder_sync: impl FnOnce(&crate::sync::FolderSync) -> crate::sync::FolderSync,
) -> Result<(), E> {
    let (session, sync, op) = {
        let host = lock_host()?;
        let session = VaultSession::open(&host)?;
        let sync = sync_target(&host, &session, id)?;
        (session, sync, host.sync.worker.op_lock())
    };
    let VaultSync::Folder(folder) = &sync else {
        return Err(Error::new("unavailable", "Sync Now is available for folder sync.").into());
    };
    let _guard = sync_lock(&op)?;
    let folder = folder_sync(folder);
    if matches!(
        folder.status().map(|report| report.status),
        Ok(FileStatus::NotDownloaded)
    ) {
        let _ = folder.request_download();
    }
    let result = folder.sync_shared(&session.slot, |vault| vault.epoch() == session.epoch);
    let status = sync_status(&sync, &result);
    let record = {
        let host = lock_host()?;
        if host.vault_list.current.as_deref() != Some(id)
            || host.session.epoch() != Some(session.epoch)
            || !host
                .vault_sync_of(id)
                .is_some_and(|target| target.same_as(&sync))
        {
            return Err(Error::changed().into());
        }
        apply_sync_status(&host, id, status);
        host.sync.worker.result_recorder()
    };
    record(id, &sync, &result);
    result
        .map(|_| ())
        .map_err(|error| Error::from(error).without_relay().into())
}

pub fn sync_passphrase<'a, E: From<Error>>(
    lock_host: impl Fn() -> Result<MutexGuard<'a, Host>, E>,
    id: &str,
    passphrase: &str,
) -> Result<(), E> {
    let op = lock_host()?.sync.worker.op_lock();
    let _guard = sync_lock(&op)?;
    let (session, sync, needs_passphrase) = {
        let host = lock_host()?;
        let session = VaultSession::open(&host)?;
        let sync = sync_target(&host, &session, id)?;
        let needs_passphrase = matches!(
            host.sync.worker.statuses().get(id),
            Some(UiStatus::NeedsPassphrase)
        );
        (session, sync, needs_passphrase)
    };
    // The worker can replace NeedsPassphrase with Syncing during a folder check.
    // The sync engine checks the key and ID of the actual copy.
    let folder_changed = matches!(&sync, VaultSync::Folder(folder)
        if folder.status().is_ok_and(|report| report.status == FileStatus::Changed));
    if !needs_passphrase && !folder_changed {
        return Err(Error::changed().into());
    }
    #[cfg(target_os = "macos")]
    let rekeys = !matches!(&sync, VaultSync::Relay(relay) if relay.keeps_passphrase());
    let outcome = match &sync {
        VaultSync::Folder(folder) => Ok(session.with(|vault| {
            folder
                .take_new_passphrase(vault, passphrase)
                .map_err(Into::into)
        })?),
        VaultSync::Relay(relay) => relay
            .take_new_passphrase_shared(
                &session.slot,
                |vault| !vault.is_locked() && vault.epoch() == session.epoch,
                passphrase,
            )
            .map_err(Error::from)?,
    };
    let host = lock_host()?;
    #[cfg(target_os = "macos")]
    let host = {
        let mut host = host;
        if rekeys
            && let Some(entry) = host.registry().get(id)
            && let Some(helper) = &host.helper
        {
            let _ = super::unlock::turn_off(helper, &entry.path);
        }
        host.refresh_touch_id_setting();
        host
    };
    // A successful rekey ends the original epoch. The worker starts the next
    // relay round with the new epoch, just as after a fresh unlock.
    if matches!(outcome, Err(SyncError::Vault(VaultErrorKind::Locked))) {
        host.sync.worker.set_status(id, UiStatus::Syncing);
        host.sync.worker.reset();
        (host.waker)(Topic::Sync);
    } else {
        sync_result(&host, id, &sync, &outcome);
    }
    (host.waker)(Topic::Session);
    Ok(())
}

fn sync_target(host: &Host, session: &VaultSession, id: &str) -> Result<VaultSync> {
    if session.id != id {
        return Err(Error::changed());
    }
    host.vault_sync_of(id)
        .ok_or_else(|| Error::new("unavailable", "Sync is off for this vault."))
}

fn sync_lock(op: &Mutex<()>) -> Result<MutexGuard<'_, ()>> {
    match op.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => Err(SyncError::Running.into()),
    }
}

fn sync_result(host: &Host, id: &str, sync: &VaultSync, result: &Result<SyncOutcome, SyncError>) {
    host.sync.worker.record(id, sync, result);
    apply_sync_status(host, id, sync_status(sync, result));
}

fn sync_status(sync: &VaultSync, result: &Result<SyncOutcome, SyncError>) -> UiStatus {
    match result {
        Ok(_) => UiStatus::UpToDate(
            sync.state()
                .ok()
                .flatten()
                .and_then(|state| state.last_sync_at),
        ),
        Err(error) => UiStatus::from_error(*error),
    }
}

fn apply_sync_status(host: &Host, id: &str, status: UiStatus) {
    host.sync.worker.reset();
    host.sync.worker.set_status(id, status);
    (host.waker)(Topic::Sync);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{CloudFileStatus, CloudProbe, FolderSync, SyncConfig};
    use crate::vaults::SyncLink;
    use std::path::Path;
    use std::sync::mpsc;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn a_folder_or_connect_error_names_no_relay() {
        for error in [
            SyncError::PreconditionFailed,
            SyncError::RelayUnreachable,
            SyncError::RelayBusy,
            SyncError::RemovedFromRelay,
            SyncError::TooLarge,
            SyncError::PinMismatch,
            SyncError::Relay(RelayRefusal::RateLimited),
            SyncError::Relay(RelayRefusal::Conflict),
            SyncError::Relay(RelayRefusal::HostedRetired),
        ] {
            let before = Error::from(error);
            let code = before.code;
            let after = before.without_relay();
            assert_eq!(after.code, code);
            assert!(
                !after.message.to_ascii_lowercase().contains("relay"),
                "{}",
                after.message
            );
        }
        let kept = Error::new("no_route", "Try again.").because("offline");
        let kept = kept.without_relay();
        assert_eq!(
            (kept.message.as_str(), kept.reason),
            ("Try again.", Some("offline"))
        );
    }

    #[derive(Debug)]
    struct PausedCloud {
        started: mpsc::Sender<()>,
        resume: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl CloudProbe for PausedCloud {
        fn status(&self, _path: &Path) -> Option<CloudFileStatus> {
            if let Some(resume) = lock(&self.resume).take() {
                self.started.send(()).unwrap();
                resume.recv_timeout(WAIT).unwrap();
            }
            None
        }

        fn request_download(&self, _path: &Path) -> bool {
            false
        }
    }

    #[test]
    fn sync_now_reports_a_vault_switch_during_folder_io() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let local = root.join("first.apassy");
        let other = root.join("second.apassy");
        let folder = root.join("folder");
        let passphrase = "synthetic passphrase";
        drop(Vault::create(&local, passphrase).unwrap());
        drop(Vault::create(&other, passphrase).unwrap());

        let mut host = Host::idle();
        host.load_vault_list(root.to_path_buf(), false);
        let registry = &mut host.vault_list.registry;
        let id = registry.add("First", &local, 1).unwrap();
        let other_id = registry.add("Second", &other, 2).unwrap();
        host.session.open_file(&local).unwrap();
        host.mark_vault_opened(&id);
        host.session.unlock(passphrase).unwrap();
        let sync = FolderSync::new(SyncConfig::in_data_dir(root, &local, &folder, &id));
        let report = VaultSession::open(&host)
            .unwrap()
            .with(|vault| Ok(sync.enable(vault, "First")?))
            .unwrap();
        host.vault_list.registry.entry_mut(&id).unwrap().sync =
            Some(SyncLink::new(&id, &folder, &report.file_name));
        let host = Mutex::new(host);
        let (started, waiting) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        std::thread::scope(|scope| {
            let round = scope.spawn(|| {
                sync_now_with(
                    || Ok::<_, Error>(lock(&host)),
                    &id,
                    |folder| {
                        folder.clone().with_cloud(Arc::new(PausedCloud {
                            started,
                            resume: Mutex::new(Some(paused)),
                        }))
                    },
                )
            });
            waiting.recv_timeout(WAIT).unwrap();
            let mut active = host.try_lock().expect("Sync Now must release the host");
            active.session.open_file(&other).unwrap();
            active.mark_vault_opened(&other_id);
            assert_eq!(
                active.vault_list.current.as_deref(),
                Some(other_id.as_str())
            );
            drop(active);
            resume.send(()).unwrap();
            assert_eq!(round.join().unwrap().unwrap_err().code, "changed");
        });
    }
}
