use std::path::Path;
use std::sync::{Mutex, PoisonError};

use apassy::host::Host;
use apassy::native::AuthCancel;
use apassy::vaults;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::{Error, Passphrase, Reply, Result, parse, required};

pub(super) struct State(Mutex<UnlockState>);

enum UnlockState {
    Idle,
    Reading(AuthCancel),
    Stopped,
}

impl State {
    pub(super) fn new(_context: &super::Context<'_>) -> Self {
        Self(Mutex::new(UnlockState::Idle))
    }

    pub(super) fn tick(&self, _host: &Host) {}

    fn unlock(&self) -> Result<UnlockGuard<'_>> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match &*state {
            UnlockState::Idle => {
                let cancel = AuthCancel::new();
                *state = UnlockState::Reading(cancel.clone());
                Ok(UnlockGuard {
                    state: self,
                    cancel,
                })
            }
            UnlockState::Reading(_) => Err(Error::new("busy", "A Touch ID unlock is active.")),
            UnlockState::Stopped => Err(unlock_cancelled()),
        }
    }

    pub(super) fn shutdown(&self) {
        let reading = {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *state, UnlockState::Stopped)
        };
        if let UnlockState::Reading(cancel) = reading {
            cancel.cancel();
        }
    }
}

struct UnlockGuard<'a> {
    state: &'a State,
    cancel: AuthCancel,
}

impl Drop for UnlockGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.state.0.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, UnlockState::Reading(_)) {
            *state = UnlockState::Idle;
        }
    }
}

fn unlock_cancelled() -> Error {
    Error::new("cancelled", "The Touch ID unlock was cancelled.")
}

pub(super) const OPS: &[&str] = &[
    "info",
    "vaults",
    "session",
    "vault_open",
    "vault_create",
    "unlock",
    "unlock_touch_id",
    "lock",
    "activity",
    "window_visibility",
    #[cfg(test)]
    "panic",
];

// Deserialize directly so the passphrase is held in zeroizing storage.
#[derive(Deserialize)]
struct Request {
    path: Option<String>,
    name: Option<String>,
    passphrase: Option<Passphrase>,
    touch_id: Option<bool>,
    visible: Option<bool>,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    dispatch(state, host, op, input).map(Reply::Json)
}

fn dispatch(state: &State, host_lock: &Mutex<Host>, op: &str, input: &str) -> Result<Value> {
    let request: Request = parse(input)?;
    let mut host = lock_host(host_lock)?;
    Ok(match op {
        "info" => json!({
            "version": env!("CARGO_PKG_VERSION"),
            "commit": option_env!("APASSY_MAC_COMMIT").unwrap_or(""),
        }),
        "vaults" => vaults(&host),
        "session" => status(&host),
        "vault_open" => {
            let path = required(request.path)?;
            if path.contains('\0') {
                return Err(Error::invalid_input());
            }
            host.open_vault(Path::new(&path))?;
            status(&host)
        }
        "vault_create" => {
            host.create_vault(
                &required(request.name)?,
                required(request.passphrase)?.0,
                required(request.touch_id)?,
            )?;
            status(&host)
        }
        "unlock" => {
            let passphrase = required(request.passphrase)?.0;
            host.refuse_while_locking()?;
            if !host.session().has_file() {
                return Err(Error::no_vault());
            }
            host.unlock_vault(&passphrase)?;
            drop(passphrase);
            status(&host)
        }
        "unlock_touch_id" => {
            host.refuse_while_locking()?;
            if let Some(ticket) = host.begin_touch_id_unlock()? {
                drop(host);
                let unlock = state.unlock()?;
                let keys = ticket.read(&unlock.cancel);
                host = lock_host(host_lock)?;
                if unlock.cancel.is_cancelled() {
                    return Err(unlock_cancelled());
                }
                if let Err(err) = host.finish_touch_id_unlock(&ticket, keys) {
                    drop(host);
                    return Err(if err.code == "wrong_key" {
                        ticket.forget_stale_key(&unlock.cancel).into()
                    } else {
                        err.into()
                    });
                }
            }
            status(&host)
        }
        "lock" => {
            // A second click while the first one pushes: the vault reads as locked already.
            if host.lock_is_pushing() {
                return Ok(status(&host));
            }
            match host.begin_lock_push() {
                Some(push) => {
                    // The push runs without the Host lock; `session` and reads answer
                    // `locked` meanwhile.
                    drop(host);
                    let result = push.push();
                    host = lock_host(host_lock)?;
                    host.finish_lock_push(push, result)?;
                }
                None => host.lock()?,
            }
            status(&host)
        }
        "activity" => {
            host.note_activity();
            json!({})
        }
        "window_visibility" => {
            host.set_owner_window_visible(required(request.visible)?);
            json!({})
        }
        #[cfg(test)]
        "panic" => panic!("test panic while the host is locked"),
        _ => return Err(Error::invalid_input()),
    })
}

fn vaults(host: &Host) -> Value {
    let current_id = host
        .session()
        .location()
        .and_then(|path| host.registry().find_path(path))
        .map(|entry| &entry.id);
    let rows: Vec<_> = host.registry().entries().iter().map(|entry| {
        json!({"name": entry.name, "path": entry.path, "current": current_id == Some(&entry.id)})
    }).collect();
    json!({"vaults": rows, "touch_id": host.touch_id_available()})
}

/// The per-process key of `unlock_id`, so the raw vault epoch never leaves the core.
static UNLOCK_KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();

/// The opaque name of one unlock of one vault.
pub(super) fn unlock_id(epoch: [u8; 32]) -> String {
    use std::hash::BuildHasher;
    format!(
        "{:016x}",
        UNLOCK_KEY.get_or_init(Default::default).hash_one(epoch)
    )
}

fn status(host: &Host) -> Value {
    let session = host.session();
    let Some(path) = session.location() else {
        return json!({
            "state": "no_vault", "vault": null, "touch_id_unlock": false, "unlock_id": null,
        });
    };
    // Changes at each unlock and lock; `null` while locked, also while a lock click pushes.
    let unlock_id = session.epoch().map(unlock_id);
    let name = host
        .registry()
        .find_path(path)
        .map_or_else(|| vaults::name_from_path(path), |entry| entry.name.clone());
    let state = if session.is_locked() {
        "locked"
    } else {
        "unlocked"
    };
    json!({
        "state": state,
        "vault": {"name": name, "path": path},
        "touch_id_unlock": host.touch_id_unlock_enabled(),
        "unlock_id": unlock_id,
    })
}
