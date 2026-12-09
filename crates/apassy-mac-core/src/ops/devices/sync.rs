use std::sync::{Arc, Mutex};

use apassy::host::{Host, devices, sync::notices::ShareNotice};
use serde::Deserialize;

use super::super::{Error, Passphrase, Reply, Result, parse};
use super::empty;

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
        "sync" => snapshot(&*crate::lock_host(host)?),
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

fn snapshot(host: &Host) -> Result<Reply> {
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
    Ok(Reply::Json(value))
}
