use std::sync::{Arc, Mutex};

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

pub(super) struct State;

impl State {
    pub(super) fn new(_context: &super::super::Context<'_>) -> Self {
        Self
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn cancel(&self) {}

    pub(super) fn shutdown(&self) {}
}

pub(super) fn call(
    _state: &State,
    host: &Arc<Mutex<Host>>,
    op: &str,
    input: &str,
) -> Result<Reply> {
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
