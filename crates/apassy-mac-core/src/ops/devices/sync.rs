use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apassy::host::connect_account::{AccountSyncAttempt, AccountSyncError};
use apassy::host::owner_prompt::OwnerPrompt;
use apassy::host::sync::SyncFlow;
use apassy::host::sync::controls::{self, ActionCancel, OffCheck, Places, Target};
use apassy::host::sync::refused::{self, Choice};
use apassy::host::{Host, devices, sync::notices::ShareNotice};
use serde::Deserialize;

use super::super::{Context, Error, Passphrase, Reply, Result, parse};
use super::{empty, lock, wire};

const REFRESH: Duration = Duration::from_secs(5);

type WorkerCall = Box<dyn FnOnce() + Send>;

pub(super) struct State {
    prompt: Arc<OwnerPrompt>,
    shared: Arc<Mutex<Desk>>,
    send: Mutex<Option<mpsc::Sender<WorkerCall>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
struct Desk {
    stopped: bool,
    sequence: u64,
    flow: Option<Flow>,
    places: Places,
    places_at: Option<Instant>,
    places_pending: bool,
    choice: Option<(Target, Choice)>,
    choice_at: Option<Instant>,
    choice_pending: bool,
    cleaned: bool,
    plan: controls::PlanCache,
    copy: refused::CopyCache,
    /// The vaults with a move to Apassy Connect that did not finish.
    moves: BTreeSet<String>,
    moves_at: Option<Instant>,
    moves_pending: bool,
    /// When this desk first saw each vault check its device list (Unix seconds).
    checking: BTreeMap<String, u64>,
}

struct Flow {
    target: Target,
    cancel: ActionCancel,
    snapshot: SyncFlow,
}

#[derive(Default)]
struct Done {
    text: Option<String>,
    check: Option<OffCheck>,
}

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        let (send, receive) = mpsc::channel::<WorkerCall>();
        let worker = thread::Builder::new()
            .name("apassy-mac-sync-desk".to_owned())
            .spawn(move || {
                while let Ok(work) = receive.recv() {
                    work();
                }
            })
            .ok();
        Self {
            prompt: context.owner_prompt.clone(),
            shared: Arc::default(),
            send: Mutex::new(Some(send)),
            worker: Mutex::new(worker),
        }
    }

    pub(super) fn tick(&self, host: &Host) {
        let mut desk = lock(&self.shared);
        if desk
            .choice
            .as_ref()
            .is_some_and(|(target, _)| !target.matches(host))
        {
            desk.choice = None;
            desk.choice_at = None;
        }
        let cancel = desk
            .flow
            .as_ref()
            .filter(|flow| {
                matches!(flow.snapshot.step.as_str(), "working" | "owner_check")
                    && controls::epoch(host) != Some(flow.target.epoch())
            })
            .map(|flow| flow.cancel.clone());
        drop(desk);
        if let Some(cancel) = cancel {
            cancel.invalidate();
        }
    }

    pub(super) fn cancel(&self) {
        let mut desk = lock(&self.shared);
        desk.stopped = true;
        desk.choice = None;
        let cancel = desk.flow.as_ref().map(|flow| flow.cancel.clone());
        drop(desk);
        if let Some(cancel) = cancel {
            cancel.invalidate();
        }
    }

    /// The cancel ends the relay calls of a running upload first. Then the join runs
    /// without the mutex of the handle.
    pub(super) fn shutdown(&self) {
        self.cancel();
        lock(&self.send).take();
        let worker = lock(&self.worker).take();
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }

    fn send(&self, work: impl FnOnce() + Send + 'static) -> Result<()> {
        lock(&self.send)
            .as_ref()
            .ok_or_else(Error::internal)?
            .send(Box::new(work))
            .map_err(|_| Error::internal())
    }

    fn refresh_places(&self, host: &Arc<Mutex<Host>>) {
        let mut desk = lock(&self.shared);
        if desk.stopped
            || desk.places_pending
            || desk.places_at.is_some_and(|at| at.elapsed() < REFRESH)
        {
            return;
        }
        desk.places_pending = true;
        drop(desk);

        let shared = self.shared.clone();
        let host = host.clone();
        let _ = self.send(move || {
            if lock(&shared).stopped {
                return;
            }
            let clean = !lock(&shared).cleaned;
            if clean {
                let _ = controls::clean_staged(&host);
            }
            let mut plan = std::mem::take(&mut lock(&shared).plan);
            let places = Places::read(&host, &mut plan);
            let mut desk = lock(&shared);
            desk.plan = plan;
            desk.cleaned |= clean;
            desk.places_pending = false;
            desk.places_at = Some(Instant::now());
            if !desk.stopped
                && let Ok(places) = places
                && desk.places != places
            {
                desk.places = places;
                drop(desk);
                controls::wake(&host);
            }
        });
    }

    fn refresh_moves(&self, host: &Arc<Mutex<Host>>) {
        let mut desk = lock(&self.shared);
        if desk.stopped
            || desk.moves_pending
            || desk.moves_at.is_some_and(|at| at.elapsed() < REFRESH)
        {
            return;
        }
        desk.moves_pending = true;
        drop(desk);

        let shared = self.shared.clone();
        let host = host.clone();
        let _ = self.send(move || {
            if lock(&shared).stopped {
                return;
            }
            let moves = refused::pending_moves(&host);
            let mut desk = lock(&shared);
            desk.moves_pending = false;
            desk.moves_at = Some(Instant::now());
            if !desk.stopped
                && let Ok(moves) = moves
                && desk.moves != moves
            {
                desk.moves = moves;
                drop(desk);
                controls::wake(&host);
            }
        });
    }

    fn refresh_choice(&self, host: &Arc<Mutex<Host>>, target: &Target) {
        let mut desk = lock(&self.shared);
        if desk.stopped
            || desk.choice_pending
            || desk.choice_at.is_some_and(|at| at.elapsed() < REFRESH)
        {
            return;
        }
        desk.choice_pending = true;
        drop(desk);

        let shared = self.shared.clone();
        let target = target.clone();
        let host = host.clone();
        let _ = self.send(move || {
            if lock(&shared).stopped {
                return;
            }
            let mut copy = std::mem::take(&mut lock(&shared).copy);
            let choice = refused::discover(&target, &mut copy).ok().flatten();
            lock(&shared).copy = copy;
            let current = crate::lock_host(&host).is_ok_and(|host| target.matches(&host));
            let mut desk = lock(&shared);
            desk.choice_pending = false;
            if !current || desk.stopped {
                return;
            }
            desk.choice_at = Some(Instant::now());
            let same = match (&desk.choice, &choice) {
                (Some((previous, before)), Some(after)) => {
                    target.same_session(previous) && before.same_copy(after)
                }
                (None, None) => true,
                _ => false,
            };
            if !same {
                desk.choice = choice.map(|choice| (target.clone(), choice));
                drop(desk);
                target.wake();
            }
        });
    }

    fn start(
        &self,
        host: &Arc<Mutex<Host>>,
        target: Target,
        kind: &str,
        work: impl FnOnce(&Running) -> devices::Result<Done> + Send + 'static,
    ) -> Result<Reply> {
        let mut desk = lock(&self.shared);
        if desk.stopped
            || desk.flow.as_ref().is_some_and(|flow| {
                matches!(flow.snapshot.step.as_str(), "working" | "owner_check")
            })
        {
            return Err(Error::new("busy", "Another sync operation is in progress."));
        }
        desk.sequence = desk.sequence.checked_add(1).ok_or_else(Error::internal)?;
        let attempt = desk.sequence;
        let cancel = ActionCancel::default();
        desk.flow = Some(Flow {
            target: target.clone(),
            cancel: cancel.clone(),
            snapshot: SyncFlow {
                attempt,
                vault: target.id().to_owned(),
                kind: kind.to_owned(),
                step: "working".to_owned(),
                text: None,
                error: None,
                last_device: None,
                waiting_change: None,
                can_delete: None,
            },
        });
        drop(desk);

        let job = Running {
            attempt,
            cancel,
            host: host.clone(),
            target,
            shared: self.shared.clone(),
            prompt: self.prompt.clone(),
        };
        job.target.wake();
        self.send(move || {
            let result = if job.cancel.is_cancelled() {
                Err(devices::Error::new("changed", "The open vault changed."))
            } else {
                if !lock(&job.shared).cleaned {
                    let _ = controls::clean_staged(&job.host);
                    lock(&job.shared).cleaned = true;
                }
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&job)))
                    .unwrap_or_else(|_| {
                        Err(devices::Error::new("internal", "The Mac core failed."))
                    })
            };
            job.finish(result);
        })?;
        wire(AccountSyncAttempt { attempt })
    }
}

struct Running {
    attempt: u64,
    cancel: ActionCancel,
    host: Arc<Mutex<Host>>,
    target: Target,
    shared: Arc<Mutex<Desk>>,
    prompt: Arc<OwnerPrompt>,
}

impl Running {
    fn owner(
        &self,
        action: &apassy::broker::approvals::OwnerAction,
    ) -> devices::Result<apassy::broker::approvals::OwnerProof> {
        self.update(|flow| flow.step = "owner_check".to_owned());
        let proof = refused::check_owner(
            &self.target,
            &self.host,
            &self.prompt,
            self.attempt,
            action,
            &self.cancel,
        )?;
        self.update(|flow| flow.step = "working".to_owned());
        Ok(proof)
    }

    fn update(&self, update: impl FnOnce(&mut SyncFlow)) {
        let mut desk = lock(&self.shared);
        if desk.stopped {
            return;
        }
        if let Some(flow) = desk
            .flow
            .as_mut()
            .filter(|flow| flow.snapshot.attempt == self.attempt)
        {
            update(&mut flow.snapshot);
            drop(desk);
            self.target.wake();
        }
    }

    fn finish(&self, result: devices::Result<Done>) {
        let result = if self.cancel.cancelled() {
            Err(devices::Error::new(
                "cancelled",
                "The sync operation was cancelled.",
            ))
        } else {
            result
        };
        self.update(|flow| match result {
            Ok(done) => {
                flow.step = "done".to_owned();
                flow.text = done.text;
                if let Some(check) = done.check {
                    flow.last_device = Some(check.last_device);
                    flow.waiting_change = Some(check.waiting_change);
                    flow.can_delete = Some(check.can_delete);
                }
            }
            Err(error) => {
                flow.step = "failed".to_owned();
                flow.error = Some(AccountSyncError {
                    code: error.code.to_owned(),
                    text: error.message,
                });
            }
        });
        let mut desk = lock(&self.shared);
        desk.choice_at = None;
        desk.moves_at = None;
    }
}

#[derive(Deserialize)]
struct Vault {
    vault: String,
}

#[derive(Deserialize)]
struct SyncPassphrase {
    vault: String,
    passphrase: Passphrase,
}

#[derive(Deserialize)]
struct TurnOn {
    vault: String,
    place: Option<String>,
    folder: Option<std::path::PathBuf>,
}

#[derive(Deserialize)]
struct TurnOff {
    vault: String,
    delete_copy: bool,
    attempt: u64,
}

#[derive(Deserialize)]
struct Cancel {
    attempt: u64,
}

#[derive(Deserialize)]
struct Resolve {
    vault: String,
    token: String,
    option: String,
}

fn target(host: &Mutex<Host>, vault: &str) -> Result<Target> {
    Ok(Target::read(&*crate::lock_host(host)?, vault)?)
}

pub(super) fn call(state: &State, host: &Arc<Mutex<Host>>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "sync" => {
            state.refresh_moves(host);
            snapshot(&*crate::lock_host(host)?, state)
        }
        "sync_now" => {
            let request: Vault = parse(input)?;
            controls::sync_now(host, &request.vault)?;
            Ok(empty())
        }
        "sync_passphrase" => {
            let request: SyncPassphrase = parse(input)?;
            controls::sync_passphrase(host, &request.vault, &request.passphrase.0)?;
            Ok(empty())
        }
        "sync_options" => {
            let request: Vault = parse(input)?;
            state.refresh_places(host);
            let host = crate::lock_host(host)?;
            wire(lock(&state.shared).places.options(&host, &request.vault)?)
        }
        "sync_flow" => wire(
            lock(&state.shared)
                .flow
                .as_ref()
                .map(|flow| flow.snapshot.clone()),
        ),
        "sync_on" => {
            let request: TurnOn = parse(input)?;
            let target = target(host, &request.vault)?;
            let destination = lock(&state.shared)
                .places
                .destination(request.place.as_deref(), request.folder)?;
            state.start(host, target, "on", move |job| {
                controls::turn_on(&job.host, &job.target, &job.cancel, destination)?;
                Ok(Done::default())
            })
        }
        "sync_off_check" => {
            let request: Vault = parse(input)?;
            let target = target(host, &request.vault)?;
            state.start(host, target, "off_check", |job| {
                let check = controls::off_check(&job.host, &job.target, &job.cancel)?;
                Ok(Done {
                    text: check
                        .waiting_change
                        .then(|| "The latest changes are only on this Mac.".to_owned()),
                    check: Some(check),
                })
            })
        }
        "sync_off" => {
            let request: TurnOff = parse(input)?;
            let target = target(host, &request.vault)?;
            let checked = lock(&state.shared).flow.as_ref().is_some_and(|flow| {
                flow.snapshot.attempt == request.attempt
                    && flow.snapshot.kind == "off_check"
                    && flow.snapshot.step == "done"
                    && flow.target.same_session(&target)
                    && (!request.delete_copy || flow.snapshot.can_delete == Some(true))
            });
            if !checked {
                return Err(Error::new("changed", "Check the sync setting again."));
            }
            state.start(host, target, "off", move |job| {
                let proof = if request.delete_copy {
                    let action = controls::delete_action(&job.target)?;
                    let proof = job.owner(&action)?;
                    Some((action, proof))
                } else {
                    None
                };
                controls::turn_off(
                    &job.host,
                    &job.target,
                    &job.cancel,
                    proof.as_ref().map(|(action, proof)| (action, proof)),
                )?;
                Ok(Done::default())
            })
        }
        "sync_choice" => {
            let request: Vault = parse(input)?;
            let Ok(target) = target(host, &request.vault) else {
                return wire(Option::<apassy::host::sync::SyncChoice>::None);
            };
            state.refresh_choice(host, &target);
            let desk = lock(&state.shared);
            wire(
                desk.choice
                    .as_ref()
                    .filter(|(shown, _)| shown.same_session(&target))
                    .map(|(_, choice)| choice.snapshot()),
            )
        }
        "sync_resolve" => {
            let request: Resolve = parse(input)?;
            let target = target(host, &request.vault)?;
            let choice = lock(&state.shared)
                .choice
                .as_ref()
                .filter(|(shown, choice)| {
                    shown.same_session(&target) && choice.matches_token(&request.token)
                })
                .map(|(_, choice)| choice.clone())
                .ok_or_else(|| {
                    Error::new("changed", "The synced copy changed. Review it again.")
                })?;
            state.start(host, target, "resolve", move |job| {
                let result = refused::resolve(
                    &job.host,
                    &job.target,
                    &choice,
                    &request.option,
                    &job.cancel,
                    |action| job.owner(action),
                );
                // A token whose copy changed is never accepted again: the owner reviews
                // the copy as it is now.
                if result.as_ref().is_ok() || result.as_ref().is_err_and(|e| e.code == "changed") {
                    let mut desk = lock(&job.shared);
                    if desk
                        .choice
                        .as_ref()
                        .is_some_and(|(_, shown)| shown.matches_token(&request.token))
                    {
                        desk.choice = None;
                    }
                }
                result?;
                Ok(Done::default())
            })
        }
        "sync_cancel" => {
            let request: Cancel = parse(input)?;
            let cancel = lock(&state.shared)
                .flow
                .as_ref()
                .filter(|flow| {
                    flow.snapshot.attempt == request.attempt
                        && matches!(flow.snapshot.step.as_str(), "working" | "owner_check")
                })
                .map(|flow| flow.cancel.clone());
            if let Some(cancel) = cancel {
                cancel.cancel();
            }
            Ok(empty())
        }
        "sync_retry" => {
            let request: Vault = parse(input)?;
            let mut host = crate::lock_host(host)?;
            let target = Target::read(&host, &request.vault)?;
            controls::retry(&mut host, &target)?;
            Ok(empty())
        }
        "sync_conflicts" => wire(controls::conflicts(host)?),
        _ => Err(Error::invalid_input()),
    }
}

fn snapshot(host: &Host, state: &State) -> Result<Reply> {
    let mut value = serde_json::to_value(devices::sync(host)).map_err(|_| Error::internal())?;
    if let Some(rows) = value["vaults"].as_array_mut() {
        for row in rows {
            let Some(notice) = row["id"]
                .as_str()
                .and_then(|id| host.sync_notices().get(id))
            else {
                continue;
            };
            if let Some(share) = notice.share {
                row["tag"] = "Shared vault".into();
                let text = match share {
                    ShareNotice::Checking => Some("Checking who shares this vault…"),
                    ShareNotice::Waiting => {
                        Some("Waiting for a device of a person who shares this vault.")
                    }
                    ShareNotice::Ended => Some("Sharing ended. This vault stays on this Mac."),
                    ShareNotice::Shared => None,
                };
                if let Some(text) = text {
                    row["text"] = text.into();
                }
            } else if row["status"] == "up_to_date"
                && let Some(failure) = &notice.failure
            {
                row["text"] = failure.as_str().into();
            }
        }
    }
    // Sync Now for a relay or Connect vault needs its unlocked session.
    let current = controls::open_vault_id(host);
    if let Some(rows) = value["vaults"].as_array_mut() {
        for row in rows {
            if matches!(row["kind"].as_str(), Some("relay" | "connect")) {
                row["can_sync_now"] = (current.is_some()
                    && row["id"].as_str() == current
                    && row["status"].as_str() != Some("store_deleted"))
                .into();
            }
        }
    }
    states(&mut value, host, state);
    // The open vault by ID: names can repeat.
    value["current"] = controls::current_vault_id(host).into();
    Ok(Reply::Json(value))
}

/// The states that the engine tells only through its error, an unfinished move, and
/// since when a vault checks its device list (for "Try Again" after 10 minutes).
fn states(value: &mut serde_json::Value, host: &Host, state: &State) {
    let states = controls::relay_states(host);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let mut desk = lock(&state.shared);
    track_checking(&mut desk.checking, &states, now);
    let Some(rows) = value["vaults"].as_array_mut() else {
        return;
    };
    for row in rows {
        let Some(id) = row["id"].as_str().map(str::to_owned) else {
            continue;
        };
        row["since"] = serde_json::Value::Null;
        if matches!(row["kind"].as_str(), Some("relay" | "connect"))
            && let Some(status) = states.get(&id)
        {
            row["status"] = (*status).into();
            if let Some(since) = desk.checking.get(&id) {
                row["since"] = (*since).into();
            }
            if *status == "removed" {
                row["can_sync_now"] = false.into();
            }
        }
        if desk.moves.contains(&id) {
            row["status"] = "unfinished_move".into();
            row["text"] = "The move to Apassy Connect did not finish.".into();
            row["can_sync_now"] = false.into();
        }
    }
}

/// Keep the first time each vault was seen checking its device list, until it stops.
fn track_checking(
    checking: &mut BTreeMap<String, u64>,
    states: &BTreeMap<String, &'static str>,
    now: u64,
) {
    checking.retain(|id, _| states.get(id) == Some(&"checking_devices"));
    for (id, status) in states {
        if *status == "checking_devices" {
            checking.entry(id.clone()).or_insert(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_list_check_keeps_its_first_time_until_it_ends() {
        let mut checking = BTreeMap::new();
        let mut states = BTreeMap::from([("a".to_owned(), "checking_devices")]);
        track_checking(&mut checking, &states, 100);
        track_checking(&mut checking, &states, 700);
        assert_eq!(checking.get("a"), Some(&100));
        states.insert("a".to_owned(), "offline");
        track_checking(&mut checking, &states, 800);
        assert!(checking.is_empty());
        states.insert("a".to_owned(), "checking_devices");
        track_checking(&mut checking, &states, 900);
        assert_eq!(checking.get("a"), Some(&900));
    }
}
