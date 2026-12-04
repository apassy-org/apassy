//! Devices that can answer the vault's questions, and sync status for the vault list.

pub(crate) mod revoke;
pub(crate) mod sync_words;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::sync_worker::UiStatus;
use super::task::{Task, TaskPoll};
use super::{Host, Topic};
use crate::broker::SharedVault;
use crate::connect::AccountSession;
use crate::relay::membership::{questions_membership, signs_with_account_key};
use crate::sync::{
    FileStatus, KeySource, RelayMember, RelayRefusal, SyncError, SyncOutcome, VaultSync,
    device_name,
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
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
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
}

#[derive(Serialize)]
pub struct Snapshot {
    devices: Vec<Row>,
    can_add: bool,
    add_note: Option<String>,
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
    revoked: Vec<(RevokeKey, RevokeOutcome)>,
}

struct Inventory {
    team: Option<String>,
    members: Vec<RelayMembership>,
    live: Vec<TrustedDevice>,
    pending: Vec<PendingRelayRevocation>,
}

fn inventory(vault: &mut Vault) -> Result<Inventory> {
    let team = questions_membership(vault)?.map(|member| member.team_id);
    let members = vault.relay_memberships()?;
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
        team,
        members,
        live,
        pending,
    })
}

impl Devices {
    pub fn snapshot(&self, host: &Host) -> Result<Snapshot> {
        let session = VaultSession::open(host)?;
        let (inventory, availability) =
            session.with(|vault| Ok((inventory(vault)?, super::pairing::available(vault))))?;
        let mut state = lock(&self.state);
        state.reset_for(session.epoch);
        if !state.opened {
            state.opened = true;
            state.due = None;
        }
        let now = crate::vaults::now();
        let mut devices = vec![Row {
            id: "this".to_owned(),
            name: device_name(),
            kind: "mac",
            answers: answers(TrustedDeviceKind::Mac),
            state: DeviceState::ThisMac,
            last_seen: None,
            removable: false,
            parent: None,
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
            });
        }
        let node_origin = host.cloud_node().and_then(|node| node.pairing_origin());
        for entry in host.registry().entries() {
            if let Some((id, url, _)) = linux_node(entry, node_origin.as_deref()) {
                let name = url.split_once("://").map_or(url, |(_, host)| host);
                devices.push(Row {
                    id,
                    name: name.to_owned(),
                    kind: "linux",
                    answers: "Syncs a vault.",
                    state: DeviceState::Offline,
                    last_seen: None,
                    removable: entry.id == session.id,
                    parent: None,
                });
            }
        }
        if host.connect_session().is_open() {
            for account in &state.account {
                if let Some(device) = inventory
                    .live
                    .iter()
                    .find(|device| device.sign_key == account.key)
                {
                    let id = identity(device, team).0;
                    if let Some(row) = devices.iter_mut().find(|row| row.id == id)
                        && row.last_seen.is_none()
                    {
                        row.last_seen = account.last_seen;
                        row.state = presence(row.last_seen, now);
                    }
                    continue;
                }
                devices.push(Row {
                    id: format!("account:{}", account.id),
                    name: account.name.clone(),
                    kind: account.kind,
                    answers: "Uses the Apassy Connect account.",
                    state: presence(account.last_seen, now),
                    last_seen: account.last_seen,
                    removable: false,
                    parent: None,
                });
            }
        }
        let add_note = availability.err().map(|error| error.message);
        Ok(Snapshot {
            devices,
            can_add: add_note.is_none(),
            add_note,
        })
    }

    pub fn remove(&self, host: &mut Host, id: &str, watches: &[String]) -> Result<()> {
        let session = VaultSession::open(host)?;
        if id.starts_with("linux:") {
            if !watches.is_empty() {
                return Err(Error::new(
                    "invalid_input",
                    "Select a Linux node on its own.",
                ));
            }
            return remove_linux_node(host, &session, id);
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
        if !work.is_empty() || scan && (!inventory.members.is_empty() || account.is_open()) {
            state.task = Some(Task::spawn_waking(&host.waker, Topic::Devices, move || {
                discover(vault, inventory.members, work, scan.then_some(account))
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
        revoked,
    }
}

fn linux_node<'a>(
    entry: &'a VaultEntry,
    own_origin: Option<&str>,
) -> Option<(String, &'a str, u64)> {
    let link = entry.sync_relay()?;
    if link.pin.is_none() || own_origin == Some(link.url.as_str()) {
        return None;
    }
    Some((
        format!("linux:{}:{}:{}", entry.id, link.team_id, link.device_id),
        &link.url,
        link.device_id,
    ))
}

/// Disconnect this vault from a pinned Linux sync relay. Keep its remote vault copy.
fn remove_linux_node(host: &mut Host, session: &VaultSession, id: &str) -> Result<()> {
    let own_origin = host.cloud_node().and_then(|node| node.pairing_origin());
    let entry = host
        .registry()
        .get(&session.id)
        .ok_or_else(Error::changed)?;
    let (shown, _, device) = linux_node(entry, own_origin.as_deref()).ok_or_else(Error::changed)?;
    if shown != id {
        return Err(Error::changed());
    }
    let relay = host.relay_of(&session.id).ok_or_else(Error::changed)?;
    let op = host.sync.worker.op_lock();
    let _op = sync_lock(&op)?;
    let result = {
        let _runs = relay.stop_runs();
        (|| {
            session.with(|vault| Ok(relay.session(vault).map(|_| ())?))?;
            match relay.remove_device(KeySource::Memory, device) {
                Ok(())
                | Err(SyncError::RemovedFromRelay | SyncError::Relay(RelayRefusal::Conflict)) => {}
                Err(error) => return Err(error.into()),
            }
            let mut registry = host.registry().clone();
            registry
                .entry_mut(&session.id)
                .ok_or_else(Error::changed)?
                .sync = None;
            if host.vault_list.persist {
                registry
                    .save(&host.vault_list.data_dir)
                    .map_err(|_| Error::new("io", "Apassy could not save the vault list."))?;
            }
            host.vault_list.registry = registry;
            host.sync.worker.remove_status(&session.id);
            lock(&host.sync.relay_cache).remove(&session.id);
            session.with(|vault| Ok(relay.disable(Some(vault)).map(|_| ())?))
        })()
    };
    host.sync_track_open_vault();
    (host.waker)(Topic::Devices);
    (host.waker)(Topic::Sync);
    result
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

pub fn sync_now(host: &Host, id: &str) -> Result<()> {
    let session = VaultSession::open(host)?;
    let sync = sync_target(host, &session, id)?;
    let VaultSync::Folder(folder) = &sync else {
        return Err(Error::new(
            "unavailable",
            "Sync Now is available for folder sync.",
        ));
    };
    let op = host.sync.worker.op_lock();
    let _guard = sync_lock(&op)?;
    let result = session.with(|vault| {
        if matches!(
            folder.status().map(|report| report.status),
            Ok(FileStatus::NotDownloaded)
        ) {
            let _ = folder.request_download();
        }
        Ok(sync.sync(vault))
    })?;
    sync_result(host, id, &sync, &result);
    result.map(|_| ()).map_err(Into::into)
}

pub fn sync_passphrase(host: &mut Host, id: &str, passphrase: &str) -> Result<()> {
    let session = VaultSession::open(host)?;
    let sync = sync_target(host, &session, id)?;
    let op = host.sync.worker.op_lock();
    let _guard = sync_lock(&op)?;
    // A folder check can replace NeedsPassphrase with Syncing while the changed
    // file still waits. The sync engine checks the key and ID of the actual copy.
    let needs_passphrase = matches!(
        host.sync.worker.statuses().get(id),
        Some(UiStatus::NeedsPassphrase)
    );
    let folder_changed = matches!(&sync, VaultSync::Folder(folder)
        if folder.status().is_ok_and(|report| report.status == FileStatus::Changed));
    if !needs_passphrase && !folder_changed {
        return Err(Error::changed());
    }
    #[cfg(target_os = "macos")]
    let rekeys = !matches!(&sync, VaultSync::Relay(relay) if relay.keeps_passphrase());
    let outcome = session.with(|vault| {
        Ok(match &sync {
            VaultSync::Folder(folder) => folder.take_new_passphrase(vault, passphrase).map(Ok),
            VaultSync::Relay(relay) => relay.take_new_passphrase(vault, passphrase),
        })
    })??;
    #[cfg(target_os = "macos")]
    if rekeys
        && let Some(entry) = host.registry().get(id)
        && let Some(helper) = &host.helper
    {
        let _ = super::unlock::turn_off(helper, &entry.path);
    }
    #[cfg(target_os = "macos")]
    host.refresh_touch_id_setting();
    sync_result(host, id, &sync, &outcome);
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
    let worker = &host.sync.worker;
    worker.record(id, sync, result);
    worker.reset();
    worker.set_status(
        id,
        match result {
            Ok(_) => UiStatus::UpToDate(
                sync.state()
                    .ok()
                    .flatten()
                    .and_then(|state| state.last_sync_at),
            ),
            Err(error) => UiStatus::from_error(*error),
        },
    );
    (host.waker)(Topic::Sync);
}
