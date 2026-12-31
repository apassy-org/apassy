mod open;
mod sync;

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use apassy::host::Host;
use apassy::host::devices::{self, Devices};
use apassy::host::owner_prompt::OwnerPrompt;
use apassy::host::pairing::{Kind, Pairing, Route, Start};
use apassy::host::requests;
use apassy::native::AuthCancel;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Context, Error, Reply, Result, SecretReply, parse};

pub(super) const OPS: &[&str] = &[
    "devices",
    "device_remove",
    "requests_allow",
    "requests_refuse",
    "requests_set",
    "requests_move",
    "requests_here",
    "requests_ask",
    "requests_ask_cancel",
    "requests_cancel",
    "pair_start",
    "pair_code",
    "pair_status",
    "pair_confirm",
    "pair_refuse",
    "pair_cancel",
    "pair_new_code",
    "sync",
    "sync_now",
    "sync_passphrase",
    "sync_options",
    "sync_flow",
    "sync_on",
    "sync_off_check",
    "sync_off",
    "sync_choice",
    "sync_resolve",
    "sync_retry",
    "sync_cancel",
    "sync_conflicts",
    "open_begin",
    "open_status",
    "open_account",
    "open_choose",
    "open_confirm",
    "open_passphrase",
    "open_cancel",
];

pub(super) struct State {
    devices: Devices,
    sync: sync::State,
    open: open::State,
    prompt: Arc<OwnerPrompt>,
    sequence: AtomicU64,
    change: Mutex<()>,
    pair: Mutex<Option<Arc<Pairing>>>,
    /// A code that is being made: `pair_cancel` without a pairing, a lock, and a quit
    /// end it.
    starting: Mutex<Option<AuthCancel>>,
}

/// The code of [`State::starting`]. Drop forgets it.
struct Starting<'a> {
    state: &'a State,
    cancel: AuthCancel,
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        lock(&self.state.starting).take();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self {
            devices: Devices::default(),
            sync: sync::State::new(context),
            open: open::State::new(context),
            prompt: context.owner_prompt.clone(),
            sequence: AtomicU64::new(1),
            change: Mutex::new(()),
            pair: Mutex::new(None),
            starting: Mutex::new(None),
        }
    }

    pub(super) fn tick(&self, host: &Host) {
        self.devices.tick(host);
        self.sync.tick(host);
        self.open.tick(host);
        let mut pair = lock(&self.pair);
        if pair.as_ref().is_some_and(|pair| !pair.is_current()) {
            pair.take();
        }
    }

    pub(super) fn cancel(&self) {
        self.sync.cancel();
        self.open.cancel();
        self.cancel_start();
    }

    fn cancel_start(&self) {
        let cancel = lock(&self.starting).clone();
        if let Some(cancel) = cancel {
            cancel.cancel();
        }
    }

    /// The caller holds the change lock, so one code at a time is made.
    fn begin(&self) -> Starting<'_> {
        let cancel = AuthCancel::new();
        *lock(&self.starting) = Some(cancel.clone());
        Starting {
            state: self,
            cancel,
        }
    }

    pub(super) fn shutdown(&self) {
        self.cancel_start();
        self.sync.shutdown();
        self.open.shutdown();
        let pair = lock(&self.pair).take();
        if let Some(pair) = pair {
            pair.shutdown();
        }
    }

    fn lookup(&self, id: &str) -> Result<Arc<Pairing>> {
        lock(&self.pair)
            .as_ref()
            .filter(|pair| pair.id() == id && pair.is_current())
            .cloned()
            .ok_or_else(|| Error::new("changed", "The pairing session is closed or was replaced."))
    }

    fn next(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::Relaxed)
    }

    fn change(&self) -> Result<MutexGuard<'_, ()>> {
        match self.change.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Err(Error::new(
                "busy",
                "Another pairing operation is in progress.",
            )),
        }
    }

    fn install(&self, pair: Pairing) -> Result<Reply> {
        if !pair.is_current() {
            return Err(Error::new("changed", "The open vault changed."));
        }
        let reply = wire(pair.started())?;
        *lock(&self.pair) = Some(Arc::new(pair));
        Ok(reply)
    }
}

impl From<devices::Error> for Error {
    fn from(error: devices::Error) -> Self {
        Self::new(error.code, error.message).because(error.reason)
    }
}

#[derive(Deserialize)]
struct Begin {
    kind: Kind,
    /// Without it, the route of the team of now, else the relay.
    route: Option<Route>,
}

#[derive(Deserialize)]
struct Cancel {
    /// Without it, the code that `pair_start` or `pair_new_code` is making.
    pairing: Option<String>,
}

#[derive(Deserialize)]
struct Session {
    pairing: String,
}

#[derive(Deserialize)]
struct RequestsAsk {
    ask: String,
}

/// The ask exactly as its row showed it to the owner. All three are required.
#[derive(Deserialize)]
struct RequestsAllow {
    ask: String,
    fingerprint: String,
    revision: String,
}

#[derive(Deserialize)]
struct RequestsSet {
    id: String,
    on: bool,
}

#[derive(Deserialize)]
struct Remove {
    id: String,
    #[serde(default)]
    watches: Vec<String>,
}

fn wire(value: impl Serialize) -> Result<Reply> {
    serde_json::to_value(value)
        .map(Reply::Json)
        .map_err(|_| Error::internal())
}

fn empty() -> Reply {
    Reply::Json(json!({}))
}

pub(super) fn call(state: &State, host: &Arc<Mutex<Host>>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "devices" => wire(state.devices.snapshot(&*crate::lock_host(host)?)?),
        "device_remove" => {
            let request: Remove = parse(input)?;
            state
                .devices
                .remove(&mut *crate::lock_host(host)?, &request.id, &request.watches)?;
            Ok(empty())
        }
        "requests_here" => wire(requests::requests_here(&*crate::lock_host(host)?)?),
        "requests_refuse" => {
            let request: RequestsAsk = parse(input)?;
            requests::refuse(&*crate::lock_host(host)?, &request.ask)?;
            Ok(empty())
        }
        "requests_ask_cancel" => {
            requests::cancel_here(&*crate::lock_host(host)?)?;
            Ok(empty())
        }
        "requests_cancel" => {
            // Before the change lock, which the waiting step holds.
            state.cancel_start();
            Ok(empty())
        }
        "requests_allow" | "requests_set" | "requests_move" | "requests_ask" => {
            let _change = state.change()?;
            let starting = state.begin();
            let (attempt, prompt, cancel) = (state.next(), &state.prompt, &starting.cancel);
            // Each step reads what it needs under the host lock, then blocks without it.
            match op {
                "requests_allow" => {
                    let request: RequestsAllow = parse(input)?;
                    let step = requests::Allow::prepare(
                        &*crate::lock_host(host)?,
                        &request.ask,
                        &request.fingerprint,
                        &request.revision,
                    )?;
                    step.run(attempt, prompt, cancel)?;
                }
                "requests_set" => {
                    let request: RequestsSet = parse(input)?;
                    let step = requests::Switch::prepare(
                        &*crate::lock_host(host)?,
                        &request.id,
                        request.on,
                    )?;
                    step.run(attempt, prompt, cancel)?;
                }
                "requests_move" => {
                    let step = requests::Move::prepare(&*crate::lock_host(host)?)?;
                    step.run(attempt, prompt, cancel)?;
                }
                _ => {
                    let step = requests::AskHere::prepare(&*crate::lock_host(host)?)?;
                    step.run(attempt, prompt, cancel)?;
                }
            }
            Ok(empty())
        }
        "pair_start" => {
            let request: Begin = parse(input)?;
            let _change = state.change()?;
            if lock(&state.pair)
                .as_ref()
                .is_some_and(|pair| pair.is_current() && !pair.terminal())
            {
                return Err(Error::new("busy", "A pairing session is already open."));
            }
            let starting = state.begin();
            let start = Start::prepare(&*crate::lock_host(host)?, request.kind, request.route)?;
            let attempt = state.next();
            state.install(start.run(
                format!("p-{attempt}"),
                attempt,
                request.kind,
                &state.prompt,
                &starting.cancel,
            )?)
        }
        "pair_cancel" => {
            let Some(id) = parse::<Cancel>(input)?.pairing else {
                // Before the change lock, which the waiting start holds.
                state.cancel_start();
                return Ok(empty());
            };
            let _change = state.change()?;
            let pair = state.lookup(&id)?;
            pair.cancel()?;
            lock(&state.pair).take();
            Ok(empty())
        }
        "pair_new_code" => {
            let session: Session = parse(input)?;
            let _change = state.change()?;
            let pair = state.lookup(&session.pairing)?;
            let starting = state.begin();
            state.install(pair.restart(format!("p-{}", state.next()), &starting.cancel)?)
        }
        "pair_code" | "pair_status" | "pair_confirm" | "pair_refuse" => {
            let session: Session = parse(input)?;
            let pair = state.lookup(&session.pairing)?;
            match op {
                "pair_code" => secret(&pair.code()?),
                "pair_status" => wire(pair.status()?),
                "pair_confirm" => {
                    let gate = crate::lock_host(host)?.owner_gate();
                    pair.confirm(&state.prompt, &gate, state.next())?;
                    Ok(empty())
                }
                "pair_refuse" => {
                    pair.refuse()?;
                    Ok(empty())
                }
                _ => Err(Error::invalid_input()),
            }
        }
        "sync" | "sync_now" | "sync_passphrase" | "sync_options" | "sync_flow" | "sync_on"
        | "sync_off_check" | "sync_off" | "sync_choice" | "sync_resolve" | "sync_retry"
        | "sync_conflicts" | "sync_cancel" => sync::call(&state.sync, host, op, input),
        "open_begin" | "open_status" | "open_account" | "open_choose" | "open_confirm"
        | "open_passphrase" | "open_cancel" => open::call(&state.open, host, op, input),
        _ => Err(Error::invalid_input()),
    }
}

fn secret(link: &str) -> Result<Reply> {
    const PREFIX: &[u8] = b"{\"ok\":true,\"result\":{\"link\":\"";
    const SUFFIX: &[u8] = br#""}}"#;
    // PairingChannel returns a URL with base64url and URI delimiters. Reject
    // characters that would need JSON escaping before writing to the fixed buffer.
    if !link
        .bytes()
        .all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\'))
    {
        return Err(Error::internal());
    }
    let mut reply = SecretReply::new(PREFIX.len() + link.len() + SUFFIX.len());
    let mut bytes = reply.json_mut();
    bytes.write_all(PREFIX).map_err(|_| Error::internal())?;
    bytes
        .write_all(link.as_bytes())
        .map_err(|_| Error::internal())?;
    bytes.write_all(SUFFIX).map_err(|_| Error::internal())?;
    Ok(Reply::Secret(reply))
}
