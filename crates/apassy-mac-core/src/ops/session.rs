use std::path::Path;
use std::sync::Mutex;

use apassy::host::Host;
use apassy::vaults;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::{Error, Passphrase, Reply, Result, parse, required};

stateless_domain!();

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
}

pub(super) fn call(_state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    dispatch(host, op, input).map(Reply::Json)
}

fn dispatch(host_lock: &Mutex<Host>, op: &str, input: &str) -> Result<Value> {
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
            if !host.session().has_file() {
                return Err(Error::no_vault());
            }
            host.unlock_vault(&passphrase)?;
            drop(passphrase);
            status(&host)
        }
        "unlock_touch_id" => {
            if let Some(ticket) = host.begin_touch_id_unlock()? {
                drop(host);
                let keys = ticket.read();
                host = lock_host(host_lock)?;
                if let Err(err) = host.finish_touch_id_unlock(&ticket, keys) {
                    drop(host);
                    return Err(if err.code == "wrong_key" {
                        ticket.forget_stale_key().into()
                    } else {
                        err.into()
                    });
                }
            }
            status(&host)
        }
        "lock" => {
            host.lock()?;
            status(&host)
        }
        "activity" => {
            host.note_activity();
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

fn status(host: &Host) -> Value {
    let session = host.session();
    let Some(path) = session.location() else {
        return json!({"state": "no_vault", "vault": null, "touch_id_unlock": false});
    };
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
    })
}
