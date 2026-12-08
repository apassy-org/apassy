use std::sync::Mutex;

use apassy::host::{Host, devices};
use serde::Deserialize;

use super::super::{Error, Passphrase, Reply, Result, parse};
use super::{empty, wire};

#[derive(Deserialize)]
struct SyncNow {
    vault: String,
}

#[derive(Deserialize)]
struct SyncPassphrase {
    vault: String,
    passphrase: Passphrase,
}

pub(super) fn call(host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "sync" => wire(devices::sync(&*crate::lock_host(host)?)),
        "sync_now" => {
            let request: SyncNow = parse(input)?;
            devices::sync_now(|| crate::lock_host(host), &request.vault)?;
            Ok(empty())
        }
        "sync_passphrase" => {
            let request: SyncPassphrase = parse(input)?;
            devices::sync_passphrase(
                || crate::lock_host(host),
                &request.vault,
                &request.passphrase.0,
            )?;
            Ok(empty())
        }
        _ => Err(Error::new(
            "unavailable",
            "This sync operation is unavailable.",
        )),
    }
}
