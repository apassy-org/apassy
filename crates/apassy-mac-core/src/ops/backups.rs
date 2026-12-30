//! The backup history of the Connect account and the restore of one version as a new
//! local vault. Each operation returns at once; read `backups` after a `connect` event.

use std::sync::{Arc, Mutex};

use apassy::host::{Host, connect_account::backups::BackupDesk};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;

use super::{Passphrase, Reply, Result, parse};

pub(super) struct State(BackupDesk);

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self(BackupDesk::new(context.host))
    }

    pub(super) fn tick(&self, host: &Host) {
        self.0.tick(host);
    }

    pub(super) fn cancel(&self) {
        self.0.stop();
    }

    pub(super) fn shutdown(&self) {
        self.0.shutdown();
    }
}

pub(super) const OPS: &[&str] = &[
    "backups",
    "backup_vaults",
    "backup_versions",
    "backup_restore",
    "backup_open",
    "backup_cancel",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {
    #[serde(rename = "op")]
    _op: IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Versions {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    vault_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Restore {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    vault_id: String,
    backup_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    attempt: u64,
    /// The passphrase of the vault at the time of the version, never the recovery code of
    /// the account.
    passphrase: Passphrase,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    #[serde(rename = "op")]
    _op: IgnoredAny,
    attempt: u64,
}

pub(super) fn call(state: &State, host: &Arc<Mutex<Host>>, op: &str, input: &str) -> Result<Reply> {
    let desk = &state.0;
    let reply = match op {
        "backups" => {
            parse::<Empty>(input)?;
            json!(desk.snapshot(host))
        }
        "backup_vaults" => {
            parse::<Empty>(input)?;
            json!({ "attempt": desk.load(host, None)? })
        }
        "backup_versions" => {
            let Versions { vault_id, .. } = parse(input)?;
            json!({ "attempt": desk.load(host, Some(vault_id))? })
        }
        "backup_restore" => {
            let Restore {
                vault_id,
                backup_id,
                ..
            } = parse(input)?;
            json!({ "attempt": desk.restore(host, vault_id, backup_id)? })
        }
        "backup_open" => {
            let Open {
                attempt,
                passphrase,
                ..
            } = parse(input)?;
            desk.open(host, attempt, passphrase.0)?;
            json!({})
        }
        "backup_cancel" => {
            let Attempt { attempt, .. } = parse(input)?;
            json!({ "restored": desk.cancel(attempt) })
        }
        _ => return Err(super::Error::invalid_input()),
    };
    Ok(Reply::Json(reply))
}
