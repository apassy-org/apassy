//! Moving one credential between two unlocked vaults of the combined list (design R9).
//!
//! One attempt runs at a time:
//!
//! 1. `multi_vault_transfer_prepare` names the credential and both unlocks. A worker reads the
//!    people of the vaults and makes the plan. The attempt is `ready` with its preview for
//!    [`PREVIEW_LIFETIME`].
//! 2. `multi_vault_transfer_confirm` takes the digest of that preview and uses the plan up. A
//!    worker asks the owner for exactly this plan, reads the people again, and commits.
//! 3. `multi_vault_transfer_attempt` tells the state. `multi_vault_transfer_cancel` ends the
//!    attempt until the commit starts.
//!
//! An interrupted transfer is in `multi_vault_transfer_pending`. A new attempt finishes it.
//!
//! **Sync.** `done` says that this Mac has the result, not that another device has it. The
//! `sync` value of the attempt says that, and `multi_vault_transfer_sync` lists every move that
//! still waits. The destination syncs first. The source is held from before the commit until then,
//! so its deletion never leaves this Mac before the copy does. One worker at a time tries again
//! until both vaults synced or the app quits. The holds end with the app.
//!
//! **Locks.** The Host, the additional vaults, the attempts, the syncs, then the two vault slots:
//! the active vault first, else by vault ID. Nothing waits for the network or the owner with one of
//! them.
//!
//! The end of either unlock ends the attempt. The plan never leaves this process, and no reply
//! has a secret value.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use apassy::host::owner_prompt::OwnerPrompt;
use apassy::host::sync::controls::RelayWatch;
use apassy::host::transfer::{
    TransferGuard, TransferPeople, TransferStore, TransferSubject, TransferSynced,
};
use apassy::native::AuthCancel;
use apassy::vault::Vault;
use apassy::vault::transfer::{
    ApprovedTransfer, Side, TransferError, TransferOutcome, TransferPlan, TransferRequest,
    TransferResult, pending_transfers, wire,
};

use super::*;
use crate::ops::State as Domains;

pub(in crate::ops) const OPS: &[&str] = &[
    "multi_vault_transfer_prepare",
    "multi_vault_transfer_confirm",
    "multi_vault_transfer_attempt",
    "multi_vault_transfer_cancel",
    "multi_vault_transfer_pending",
    "multi_vault_transfer_sync",
];

/// How long the owner can read a preview before it must be made again.
const PREVIEW_LIFETIME: Duration = Duration::from_secs(300);

/// The wait after a failed sync. It doubles up to [`SYNC_RETRY_MAX`].
const SYNC_RETRY_FIRST: Duration = Duration::from_secs(5);
const SYNC_RETRY_MAX: Duration = Duration::from_secs(60);
/// How often to look at a locked vault, or at one that the sync worker follows.
const SYNC_LOOK_EVERY: Duration = Duration::from_secs(3);
/// How soon the sync worker sees a new move, or that the app quits.
const SYNC_STEP: Duration = Duration::from_millis(200);
const CORE_FAILED: &str = "The Mac core failed. Apassy tries again.";

pub(in crate::ops) struct State {
    prompt: Arc<OwnerPrompt>,
    attempts: Mutex<Attempts>,
    syncs: Mutex<Syncs>,
    /// The relay calls of the sync that runs. A quit or a lock ends them.
    watch: RelayWatch,
}

/// The syncs after the moves.
#[derive(Default)]
struct Syncs {
    rows: Vec<AfterMove>,
    /// One worker runs them all.
    working: bool,
    /// The unlock of the additional vault that syncs now.
    running: Option<Place>,
}

/// What the other devices know about one move.
struct AfterMove {
    /// The number of its attempt.
    number: u64,
    destination: SyncSide,
    source: SyncSide,
    /// Why it waits, for the owner.
    message: Option<String>,
    failures: u32,
    next: Instant,
}

struct SyncSide {
    vault: String,
    state: SideState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SideState {
    /// The vault does not sync: only this Mac has the change.
    Local,
    Waiting,
    Synced,
}

/// The end of one try.
enum Tried {
    Ended(SideState),
    /// It needs the owner or the sync worker of the active vault.
    Look(&'static str),
    Failed(String),
}

impl SyncSide {
    fn new(host: &Host, place: &Place) -> Self {
        Self {
            vault: place.vault.clone(),
            state: if host.transfer_syncs(&place.vault) {
                SideState::Waiting
            } else {
                SideState::Local
            },
        }
    }

    fn view(&self) -> Value {
        let state = match self.state {
            SideState::Local => "local",
            SideState::Waiting => "waiting",
            SideState::Synced => "synced",
        };
        json!({"vault": self.vault, "state": state})
    }
}

impl AfterMove {
    /// The side whose turn it is: the destination first.
    fn turn(&mut self) -> Option<&mut SyncSide> {
        [&mut self.destination, &mut self.source]
            .into_iter()
            .find(|side| side.state == SideState::Waiting)
    }

    fn waits(&self) -> bool {
        [&self.destination, &self.source]
            .iter()
            .any(|side| side.state == SideState::Waiting)
    }

    fn view(&self) -> Value {
        json!({
            "attempt": self.number, "destination": self.destination.view(),
            "source": self.source.view(), "message": self.message,
        })
    }

    fn note(&mut self, tried: Tried, now: Instant) {
        match tried {
            Tried::Ended(state) => {
                if let Some(side) = self.turn() {
                    side.state = state;
                }
                self.message = None;
                self.failures = 0;
                self.next = now;
            }
            Tried::Look(message) => {
                self.message = Some(message.to_owned());
                self.next = now + SYNC_LOOK_EVERY;
            }
            Tried::Failed(message) => {
                self.message = Some(message);
                let wait = SYNC_RETRY_FIRST.saturating_mul(1 << self.failures.min(4));
                self.failures = self.failures.saturating_add(1);
                self.next = now + wait.min(SYNC_RETRY_MAX);
            }
        }
    }
}

#[derive(Default)]
struct Attempts {
    next: u64,
    current: Option<Attempt>,
    workers: Vec<JoinHandle<()>>,
    stopped: bool,
}

struct Attempt {
    number: u64,
    route: Route,
    cancel: AuthCancel,
    phase: Phase,
}

enum Phase {
    Preparing,
    Ready(Box<Ready>),
    /// The owner check is open.
    Checking,
    /// The owner confirmed. The people are read again.
    Verifying,
    /// The commit runs. Nothing stops it any more.
    Moving,
    Done(Value),
    Failed(Failure),
}

struct Ready {
    /// The credential in the source vault.
    item: u64,
    plan: TransferPlan,
    account: Option<(String, String)>,
    until: Instant,
}

enum Failure {
    /// A value of `docs/contracts/vault-transfer.md`.
    Transfer(Value),
    /// A step of the bridge ended before the commit: nothing was moved.
    Bridge(Error),
}

impl From<TransferError> for Failure {
    fn from(error: TransferError) -> Self {
        Self::Transfer(wire::failure(&error))
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Bridge(error)
    }
}

type Step<T> = std::result::Result<T, Failure>;

/// One unlock of one vault of the vault list.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    vault: String,
    unlock_id: String,
}

#[derive(Clone)]
struct Route {
    source: Place,
    destination: Place,
}

impl Phase {
    fn is_over(&self) -> bool {
        matches!(self, Self::Done(_) | Self::Failed(_))
    }

    fn can_stop(&self) -> bool {
        !self.is_over() && !matches!(self, Self::Moving)
    }
}

impl Attempt {
    /// End the attempt with `failure`, unless the commit started. The plan goes with it.
    fn stop(&mut self, failure: Failure) {
        if self.phase.can_stop() {
            self.phase = Phase::Failed(failure);
            self.cancel.cancel();
        }
    }

    fn expire(&mut self, now: Instant) {
        if matches!(&self.phase, Phase::Ready(ready) if ready.until <= now) {
            self.stop(expired().into());
        }
    }

    fn view(&self) -> Value {
        let mut view = json!({
            "attempt": self.number, "state": "", "expires_in": null,
            "preview": null, "outcome": null, "failure": null, "error": null,
        });
        let state = match &self.phase {
            Phase::Preparing => "preparing",
            Phase::Ready(ready) => {
                let left = ready.until.saturating_duration_since(Instant::now());
                view["expires_in"] = json!(left.as_secs());
                view["preview"] = wire::preview(&ready.plan);
                "ready"
            }
            Phase::Checking => "checking",
            Phase::Verifying => "verifying",
            Phase::Moving => "moving",
            Phase::Done(outcome) => {
                view["outcome"] = outcome.clone();
                "done"
            }
            Phase::Failed(failure) => {
                match failure {
                    Failure::Transfer(value) => view["failure"] = value.clone(),
                    Failure::Bridge(error) => {
                        view["error"] = json!({"code": error.code, "message": error.message});
                    }
                }
                "failed"
            }
        };
        view["state"] = json!(state);
        view
    }
}

impl Attempts {
    fn find(&mut self, number: u64) -> Result<&mut Attempt> {
        self.current
            .as_mut()
            .filter(|attempt| attempt.number == number)
            .ok_or_else(|| Error::new("not_found", "This transfer ended."))
    }

    /// Move the attempt to `phase`, unless something ended it.
    fn advance(&mut self, number: u64, phase: Phase) -> Step<()> {
        let attempt = self.find(number)?;
        if !attempt.phase.can_stop() || attempt.cancel.is_cancelled() {
            return Err(stopped().into());
        }
        attempt.phase = phase;
        Ok(())
    }

    fn spawn(&mut self, work: impl FnOnce() + Send + 'static) -> Result<()> {
        self.workers.retain(|worker| !worker.is_finished());
        let worker = thread::Builder::new()
            .name("apassy-transfer".to_owned())
            .spawn(work)
            .map_err(|_| Error::internal())?;
        self.workers.push(worker);
        Ok(())
    }
}

impl State {
    pub(in crate::ops) fn new(context: &crate::ops::Context<'_>) -> Self {
        Self {
            prompt: Arc::clone(context.owner_prompt),
            attempts: Mutex::default(),
            syncs: Mutex::default(),
            watch: RelayWatch::default(),
        }
    }

    /// End an attempt whose preview expired or whose vault locked.
    pub(in crate::ops) fn tick(&self, host: &Host, additional: &super::State) {
        self.end_sync_of_locked(host, additional);
        let Some(route) = self
            .attempts()
            .current
            .as_ref()
            .filter(|attempt| attempt.phase.can_stop())
            .map(|attempt| attempt.route.clone())
        else {
            return;
        };
        let ended = {
            let mut vaults = additional.guard();
            vaults.follow(host);
            sessions(host, &vaults, &route).err()
        };
        // Only a call with the Host locked starts another attempt, so this is still the same.
        if let Some(attempt) = &mut self.attempts().current {
            if let Some(error) = ended {
                attempt.stop(error.into());
            }
            attempt.expire(Instant::now());
        }
    }

    /// Refuse new attempts and stop the current one. No join.
    pub(in crate::ops) fn cancel(&self) {
        let mut attempts = self.attempts();
        attempts.stopped = true;
        if let Some(attempt) = &mut attempts.current {
            attempt.stop(stopped().into());
        }
        drop(attempts);
        // A sync that starts later sees `stopped`.
        self.watch.forget();
    }

    pub(in crate::ops) fn shutdown(&self) {
        self.cancel();
        let workers = std::mem::take(&mut self.attempts().workers);
        for worker in workers {
            let _ = worker.join();
        }
    }

    fn attempts(&self) -> MutexGuard<'_, Attempts> {
        self.attempts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take it after the attempts.
    fn syncs(&self) -> MutexGuard<'_, Syncs> {
        self.syncs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The attempt with the sync of its result. `sync` is `null` when neither vault syncs.
    fn view(&self, attempt: &Attempt) -> Value {
        let mut view = attempt.view();
        view["sync"] = if attempt.phase.is_over() {
            self.syncs()
                .rows
                .iter()
                .find(|row| row.number == attempt.number)
                .map_or(Value::Null, AfterMove::view)
        } else {
            Value::Null
        };
        view
    }

    /// A lock ends the relay calls of an additional vault, as for the active one.
    fn end_sync_of_locked(&self, host: &Host, additional: &super::State) {
        let Some(place) = self.syncs().running.clone() else {
            return;
        };
        if active_id(host) == Some(place.vault.as_str()) {
            // The sync worker of the active vault shares its relay session.
            return;
        }
        let mut vaults = additional.guard();
        vaults.follow(host);
        let unlock = session_of(host, &vaults, &place.vault)
            .and_then(OwnerSession::epoch)
            .map(unlock_id);
        if unlock.as_ref() != Some(&place.unlock_id) {
            self.watch.forget();
        }
    }

    /// Before the commit: note what must sync after it, and hold the source.
    fn begin_sync(&self, host: &mut Host, number: u64, route: &Route) {
        let row = AfterMove {
            number,
            destination: SyncSide::new(host, &route.destination),
            source: SyncSide::new(host, &route.source),
            message: None,
            failures: 0,
            next: Instant::now(),
        };
        let mut syncs = self.syncs();
        // The result of an earlier move went with its attempt.
        syncs.rows.retain(AfterMove::waits);
        if row.waits() {
            syncs.rows.push(row);
            drop(syncs);
            host.hold_transfer(number, &route.source.vault, &route.destination.vault);
        }
    }

    /// Nothing was moved.
    fn drop_sync(&self, host: &mut Host, number: u64) {
        self.syncs().rows.retain(|row| row.number != number);
        host.release_transfer(number);
    }

    /// Record how a worker ended. A panic during the commit leaves the result unknown.
    fn fail(&self, number: u64, failure: Option<Failure>) {
        let mut attempts = self.attempts();
        let Ok(attempt) = attempts.find(number) else {
            return;
        };
        if attempt.phase.is_over() {
            return;
        }
        attempt.phase = Phase::Failed(match failure {
            Some(failure) => failure,
            None if matches!(attempt.phase, Phase::Moving) => TransferError::Unconfirmed.into(),
            None => Error::internal().into(),
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    source: Place,
    destination: Place,
    item: u64,
    revision: u64,
    /// A folder of the destination vault.
    folder: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    attempt: u64,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Number {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    attempt: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    source: Place,
    destination: Place,
}

pub(in crate::ops) fn call(
    domains: &Arc<Domains>,
    host: &Arc<Mutex<Host>>,
    op: &str,
    input: &str,
) -> Result<Reply> {
    let state = &domains.vault_transfer;
    let reply = match op {
        "multi_vault_transfer_prepare" => prepare(domains, host, parse(input)?)?,
        "multi_vault_transfer_confirm" => confirm(domains, host, parse(input)?)?,
        "multi_vault_transfer_attempt" => {
            let mut attempts = state.attempts();
            let attempt = attempts.find(parse::<Number>(input)?.attempt)?;
            attempt.expire(Instant::now());
            state.view(attempt)
        }
        "multi_vault_transfer_cancel" => {
            let mut attempts = state.attempts();
            let attempt = attempts.find(parse::<Number>(input)?.attempt)?;
            attempt.stop(stopped().into());
            // `moving` and `done` in the reply say that the cancel came too late.
            state.view(attempt)
        }
        "multi_vault_transfer_pending" => pending(domains, host, parse(input)?)?,
        "multi_vault_transfer_sync" => {
            parse::<Empty>(input)?;
            let syncs = state.syncs();
            let waiting: Vec<_> = syncs
                .rows
                .iter()
                .filter(|row| row.waits())
                .map(AfterMove::view)
                .collect();
            json!({"waiting": waiting})
        }
        _ => return Err(Error::invalid_input()),
    };
    Ok(Reply::Json(reply))
}

fn prepare(domains: &Arc<Domains>, host: &Arc<Mutex<Host>>, request: Prepare) -> Result<Value> {
    let route = Route {
        source: request.source,
        destination: request.destination,
    };
    let request = TransferRequest {
        item_id: request.item,
        expected_revision: request.revision,
        folder: request.folder,
    };
    let mut locked = lock_host(host)?;
    locked.refuse_while_locking().map_err(vault_error)?;
    let state = &domains.vault_transfer;
    let guard = TransferGuard::new(&locked, &state.prompt).ok_or_else(|| not_unlocked(&locked))?;
    if locked.transfer_is_held(&route.destination.vault) {
        // Its sync waits for another vault. Two moves could wait for each other forever.
        return Err(Error::new(
            "busy",
            "An earlier move out of this vault must sync first. Nothing was moved.",
        ));
    }
    let stores = {
        let mut vaults = domains.multi_vault.guard();
        vaults
            .follow(&locked)
            .ok_or_else(|| not_unlocked(&locked))?;
        stores(&locked, &vaults, &route)
    };

    let mut attempts = state.attempts();
    if attempts.stopped {
        return Err(stopped());
    }
    if let Some(attempt) = &mut attempts.current {
        // A new preview replaces one that nobody confirmed.
        if !attempt.phase.is_over() && !matches!(attempt.phase, Phase::Ready(_)) {
            return Err(Error::new("busy", "Another transfer is active."));
        }
        attempt.stop(stopped().into());
    }
    attempts.next = attempts.next.wrapping_add(1);
    let number = attempts.next;
    let cancel = AuthCancel::new();
    let (phase, stores) = match stores {
        Ok(stores) => (Phase::Preparing, Some(stores)),
        Err(error) => (Phase::Failed(error.into()), None),
    };
    let attempt = Attempt {
        number,
        route: route.clone(),
        cancel: cancel.clone(),
        phase,
    };
    let view = state.view(&attempt);
    attempts.current = Some(attempt);
    if let Some(stores) = stores {
        let work = Work {
            number,
            route,
            stores,
            cancel,
            guard,
            domains: Arc::clone(domains),
            host: Arc::clone(host),
        };
        let spawned = attempts.spawn(move || work.run(|work| work.prepare(request)));
        if let Err(error) = spawned {
            attempts.current = None;
            return Err(error);
        }
    }
    Ok(view)
}

fn confirm(domains: &Arc<Domains>, host: &Arc<Mutex<Host>>, request: Confirm) -> Result<Value> {
    let locked = lock_host(host)?;
    let state = &domains.vault_transfer;
    let guard = TransferGuard::new(&locked, &state.prompt).ok_or_else(|| not_unlocked(&locked))?;
    let (route, stores) = {
        let mut vaults = domains.multi_vault.guard();
        vaults
            .follow(&locked)
            .ok_or_else(|| not_unlocked(&locked))?;
        let route = state.attempts().find(request.attempt)?.route.clone();
        let stores = stores(&locked, &vaults, &route);
        (route, stores)
    };
    let name = |place: &Place| {
        locked
            .registry()
            .get(&place.vault)
            .map(|entry| entry.name.clone())
            .ok_or_else(not_listed)
    };
    let names = (name(&route.source)?, name(&route.destination)?);

    let mut attempts = state.attempts();
    if attempts.stopped {
        return Err(stopped());
    }
    let attempt = attempts.find(request.attempt)?;
    attempt.expire(Instant::now());
    if !matches!(attempt.phase, Phase::Ready(_)) {
        // The plan is used up, or the attempt ended. The view says which.
        return Ok(state.view(attempt));
    }
    if guard.owner_busy() {
        return Err(Error::new("busy", "An owner check is active."));
    }
    let stores = match stores {
        Ok(stores) => stores,
        Err(error) => {
            attempt.stop(error.into());
            return Ok(state.view(attempt));
        }
    };
    let Phase::Ready(ready) = std::mem::replace(&mut attempt.phase, Phase::Checking) else {
        return Err(Error::internal());
    };
    let Ready {
        item,
        plan,
        account,
        ..
    } = *ready;
    let subject = TransferSubject {
        digest: plan.digest(),
        title: plan.preview().title.clone(),
        source: names.0,
        destination: names.1,
        finishes_earlier: plan.preview().finishes_earlier,
    };
    // Another digest uses the plan up too.
    let plan = match plan.approve(&request.digest) {
        Ok(plan) => plan,
        Err(error) => {
            attempt.stop(error.into());
            return Ok(state.view(attempt));
        }
    };
    let view = state.view(attempt);
    let work = Work {
        number: attempt.number,
        route,
        stores,
        cancel: attempt.cancel.clone(),
        guard,
        domains: Arc::clone(domains),
        host: Arc::clone(host),
    };
    let spawned =
        attempts.spawn(move || work.run(|work| work.commit(item, &plan, &subject, &account)));
    if let Err(error) = spawned {
        attempts.current = None;
        return Err(error);
    }
    Ok(view)
}

fn pending(domains: &Domains, host: &Mutex<Host>, request: Pending) -> Result<Value> {
    let route = Route {
        source: request.source,
        destination: request.destination,
    };
    let host = lock_host(host)?;
    let mut vaults = domains.multi_vault.guard();
    vaults.follow(&host).ok_or_else(|| not_unlocked(&host))?;
    let found = with_pair(&host, &vaults, &route, |source, destination| {
        pending_transfers(source, destination)
    });
    Ok(match found {
        Ok(found) => {
            let rows: Vec<_> = found
                .into_iter()
                .map(|row| {
                    json!({
                        "item_id": row.item_id, "title": row.title,
                        "revision": row.revision, "copy_id": row.copy_id,
                    })
                })
                .collect();
            json!({"pending": rows, "failure": null})
        }
        Err(error) => json!({"pending": [], "failure": wire::failure(&error)}),
    })
}

/// One step of an attempt on its own thread. It holds no lock while it waits.
struct Work {
    number: u64,
    route: Route,
    stores: (TransferStore, TransferStore),
    cancel: AuthCancel,
    guard: TransferGuard,
    domains: Arc<Domains>,
    host: Arc<Mutex<Host>>,
}

impl Work {
    fn run(self, step: impl FnOnce(&Self) -> Step<()>) {
        let result = catch_unwind(AssertUnwindSafe(|| step(&self)));
        let state = &self.domains.vault_transfer;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(failure)) => state.fail(self.number, Some(failure)),
            Err(_) => {
                state.fail(self.number, None);
                self.guard.announce();
            }
        }
        // Also after an unknown result: the copy can be in the destination.
        if catch_unwind(AssertUnwindSafe(|| self.sync_all())).is_err() {
            let mut syncs = state.syncs();
            syncs.working = false;
            syncs.running = None;
        }
    }

    /// Sync the vaults of every move, until none waits or the app quits. It returns at once
    /// when another worker does it.
    fn sync_all(&self) {
        let state = &self.domains.vault_transfer;
        {
            let mut syncs = state.syncs();
            if syncs.working {
                return;
            }
            syncs.working = true;
        }
        loop {
            let stopped = state.attempts().stopped;
            let due = {
                let mut syncs = state.syncs();
                // In one step with the end of the work, so a new move finds a worker.
                if stopped || !syncs.rows.iter().any(AfterMove::waits) {
                    syncs.working = false;
                    return;
                }
                let now = Instant::now();
                syncs
                    .rows
                    .iter_mut()
                    .filter(|row| row.next <= now)
                    .find_map(|row| {
                        let number = row.number;
                        row.turn().map(|side| (number, side.vault.clone()))
                    })
            };
            match due {
                Some((number, vault)) => self.sync_one(number, &vault),
                None => thread::sleep(SYNC_STEP),
            }
        }
    }

    /// One try for the vault whose turn it is in the move `number`.
    fn sync_one(&self, number: u64, vault: &str) {
        let state = &self.domains.vault_transfer;
        let mut tried = self.try_sync(vault);
        let ended = matches!(tried, Tried::Ended(_));
        if ended {
            match lock_host(&self.host) {
                // The destination goes first, so from here the source can sync.
                Ok(mut host) => host.release_transfer(number),
                Err(_) => tried = Tried::Look(CORE_FAILED),
            }
        }
        if let Some(row) = state
            .syncs()
            .rows
            .iter_mut()
            .find(|row| row.number == number)
        {
            row.note(tried, Instant::now());
        }
        if ended {
            // A sync can also bring changes of other devices.
            self.guard.announce();
        }
    }

    fn try_sync(&self, vault: &str) -> Tried {
        let state = &self.domains.vault_transfer;
        let sync = {
            let Ok(host) = lock_host(&self.host) else {
                return Tried::Look(CORE_FAILED);
            };
            let mut vaults = self.domains.multi_vault.guard();
            vaults.follow(&host);
            host.keep_transfer_holds();
            if !host.transfer_syncs(vault) {
                return Tried::Ended(SideState::Local);
            }
            if host.transfer_is_held(vault) {
                return Tried::Look("Another move out of this vault must sync first.");
            }
            let Some((sync, epoch)) = session_of(&host, &vaults, vault)
                .and_then(|session| Some((host.transfer_sync(vault, session)?, session.epoch()?)))
            else {
                return Tried::Look("Unlock this vault to sync the move.");
            };
            state.syncs().running = Some(Place {
                vault: vault.to_owned(),
                unlock_id: unlock_id(epoch),
            });
            sync
        };
        let done = sync.run(&state.watch, || state.attempts().stopped);
        state.syncs().running = None;
        if let Ok(host) = lock_host(&self.host) {
            host.end_transfer_sync(vault);
        }
        match done {
            TransferSynced::Synced => Tried::Ended(SideState::Synced),
            TransferSynced::Worker => Tried::Look("This vault did not sync the move yet."),
            TransferSynced::Failed(message) => Tried::Failed(message),
        }
    }

    fn people(&self) -> Step<TransferPeople> {
        let people = self
            .guard
            .read_audiences(&self.stores.0, &self.stores.1, &self.cancel);
        if self.cancel.is_cancelled() {
            return Err(stopped().into());
        }
        Ok(people?)
    }

    fn prepare(&self, request: TransferRequest) -> Step<()> {
        let item = request.item_id;
        let people = self.people()?;
        let host = lock_host(&self.host)?;
        let mut vaults = self.domains.multi_vault.guard();
        vaults.follow(&host);
        self.require_same_stores(&host, &vaults)?;
        let plan = with_pair(&host, &vaults, &self.route, |source, destination| {
            TransferPlan::prepare(source, destination, request, &people.audiences)
        })?;
        self.domains.vault_transfer.attempts().advance(
            self.number,
            Phase::Ready(Box::new(Ready {
                item,
                plan,
                account: people.account,
                until: Instant::now() + PREVIEW_LIFETIME,
            })),
        )
    }

    fn commit(
        &self,
        item: u64,
        plan: &ApprovedTransfer,
        subject: &TransferSubject,
        account: &Option<(String, String)>,
    ) -> Step<()> {
        let state = &self.domains.vault_transfer;
        let approval = self
            .guard
            .authorize(self.number, subject, &self.cancel)
            .map_err(Error::from)?;
        state.attempts().advance(self.number, Phase::Verifying)?;
        let people = self.people()?;
        if people.account != *account {
            return Err(TransferError::Changed.into());
        }

        let mut host = lock_host(&self.host)?;
        let outcome = {
            let mut vaults = self.domains.multi_vault.guard();
            let epoch = vaults.follow(&host).ok_or(TransferError::Changed)?;
            self.require_same_stores(&host, &vaults)?;
            if !approval.spend(subject, &epoch) {
                return Err(expired().into());
            }
            // From here a cancel comes too late.
            state.attempts().advance(self.number, Phase::Moving)?;
            state.begin_sync(&mut host, self.number, &self.route);
            let outcome = with_pair(&host, &vaults, &self.route, |source, destination| {
                plan.commit(source, destination, &people.audiences)
            });
            // Also after an error: `unconfirmed` can leave a change.
            self.guard.announce();
            if matches!(&outcome, Err(error) if !matches!(error, TransferError::Unconfirmed)) {
                state.drop_sync(&mut host, self.number);
            }
            outcome?
        };
        if matches!(outcome, TransferOutcome::Moved(_))
            && active_id(&host) == Some(self.route.source.vault.as_str())
        {
            host.transferred_from_active(item);
        }
        if let Ok(attempt) = state.attempts().find(self.number) {
            attempt.phase = Phase::Done(wire::outcome(&outcome));
        }
        Ok(())
    }

    /// The people were read for these stores. A vault that joined or left one since needs a
    /// new read.
    fn require_same_stores(&self, host: &Host, vaults: &Vaults) -> TransferResult<()> {
        if stores(host, vaults, &self.route)? == self.stores {
            Ok(())
        } else {
            Err(TransferError::Changed)
        }
    }
}

/// The two sessions of `route`, each still in the unlock that the route names.
fn sessions<'a>(
    host: &'a Host,
    vaults: &'a Vaults,
    route: &Route,
) -> TransferResult<(&'a OwnerSession, &'a OwnerSession)> {
    if route.source.vault == route.destination.vault {
        return Err(TransferError::SameVault);
    }
    let session = |place: &Place, side: Side| {
        let session = session_of(host, vaults, &place.vault).ok_or(TransferError::Locked(side))?;
        let epoch = session.epoch().ok_or(TransferError::Locked(side))?;
        if unlock_id(epoch) == place.unlock_id {
            Ok(session)
        } else {
            Err(TransferError::Changed)
        }
    };
    Ok((
        session(&route.source, Side::Source)?,
        session(&route.destination, Side::Destination)?,
    ))
}

/// Run `work` with the source and the destination. It holds both vault slots for the whole
/// call, always taken in one order: the active vault, then by vault ID.
fn with_pair<T>(
    host: &Host,
    vaults: &Vaults,
    route: &Route,
    work: impl FnOnce(&mut Vault, &mut Vault) -> TransferResult<T>,
) -> TransferResult<T> {
    let (source, destination) = sessions(host, vaults, route)?;
    let rank = |place: &Place| {
        (
            active_id(host) != Some(place.vault.as_str()),
            place.vault.clone(),
        )
    };
    let done = if rank(&route.source) < rank(&route.destination) {
        source.with_vault(|source| destination.with_vault(|destination| work(source, destination)))
    } else {
        destination.with_vault(|destination| source.with_vault(|source| work(source, destination)))
    };
    done.flatten().unwrap_or(Err(TransferError::Changed))
}

fn stores(
    host: &Host,
    vaults: &Vaults,
    route: &Route,
) -> TransferResult<(TransferStore, TransferStore)> {
    with_pair(host, vaults, route, |source, destination| {
        Ok((
            host.transfer_store(&route.source.vault, source),
            host.transfer_store(&route.destination.vault, destination),
        ))
    })
}

fn stopped() -> Error {
    Error::new("cancelled", "The transfer stopped. Nothing was moved.")
}

fn expired() -> Error {
    Error::new(
        "expired",
        "This took too long. Check the transfer again. Nothing was moved.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(destination: SideState, source: SideState) -> AfterMove {
        let side = |vault: &str, state| SyncSide {
            vault: vault.to_owned(),
            state,
        };
        AfterMove {
            number: 1,
            destination: side("work", destination),
            source: side("personal", source),
            message: None,
            failures: 0,
            next: Instant::now(),
        }
    }

    #[test]
    fn the_destination_syncs_before_the_source() {
        let mut row = row(SideState::Waiting, SideState::Waiting);
        let now = Instant::now();
        assert_eq!(row.turn().unwrap().vault, "work");
        // No failure gives the turn to the source or calls the move synced.
        for wait in [5, 10, 20, 40, 60, 60] {
            row.note(Tried::Failed("Sync: offline.".into()), now);
            assert_eq!(row.next, now + Duration::from_secs(wait));
            assert_eq!(row.turn().unwrap().vault, "work");
        }
        row.note(Tried::Look("Unlock this vault to sync the move."), now);
        let view = row.view();
        assert_eq!(view["destination"]["state"], "waiting");
        assert_eq!(view["source"]["state"], "waiting");
        assert_eq!(view["message"], "Unlock this vault to sync the move.");

        row.note(Tried::Ended(SideState::Synced), now);
        assert_eq!(row.turn().unwrap().vault, "personal");
        assert_eq!(row.view()["message"], Value::Null);
        assert!(row.waits());
        row.note(Tried::Ended(SideState::Synced), now);
        assert!(!row.waits());
        assert_eq!(row.view()["source"]["state"], "synced");
    }

    #[test]
    fn a_vault_without_sync_is_never_called_synced() {
        let mut row = row(SideState::Local, SideState::Waiting);
        assert_eq!(row.turn().unwrap().vault, "personal");
        assert_eq!(row.view()["destination"]["state"], "local");
    }
}
