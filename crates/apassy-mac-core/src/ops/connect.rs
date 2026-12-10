use std::io::Write;
use std::sync::{Arc, Mutex};

use apassy::host::{
    Host,
    connect_account::desk::{AccountDesk, Action, DeskError, SecretKind},
};
use serde::Deserialize;
use serde_json::json;

use super::{Error, Passphrase, Reply, Result, SecretReply, parse};

pub(super) struct State(AccountDesk);

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self(AccountDesk::new(
            context.host,
            Arc::clone(context.owner_prompt),
        ))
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
    "account",
    "account_create",
    "account_join",
    "account_recover",
    "account_secret",
    "account_recovery_seen",
    "account_sign_in",
    "account_refresh",
    "account_plans",
    "account_checkout",
    "account_portal",
    "account_link",
    "account_link_confirm",
    "account_link_refuse",
    "account_device_remove",
    "account_sign_out",
    "account_new_code",
    "account_delete",
    "account_forget",
    "account_cancel",
];

#[derive(Deserialize)]
struct Create {
    name: String,
    device: String,
}

#[derive(Deserialize)]
struct Join {
    code: Passphrase,
    device: String,
}

#[derive(Deserialize)]
struct Recover {
    account_id: String,
    code: Passphrase,
    device: String,
}

#[derive(Deserialize)]
struct Attempt {
    attempt: u64,
}

#[derive(Deserialize)]
struct Seen {
    attempt: Option<u64>,
}

#[derive(Deserialize)]
struct Secret {
    attempt: u64,
    kind: SecretInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SecretInput {
    RecoveryCode,
    LinkCode,
}

#[derive(Deserialize)]
struct Checkout {
    plan: String,
    interval: String,
}

#[derive(Deserialize)]
struct Decide {
    attempt: u64,
    join: String,
}

#[derive(Deserialize)]
struct Remove {
    device: String,
}

impl From<DeskError> for Error {
    fn from(error: DeskError) -> Self {
        Self::new(error.code, error.text)
    }
}

pub(super) fn call(state: &State, host: &Arc<Mutex<Host>>, op: &str, input: &str) -> Result<Reply> {
    let desk = &state.0;
    let action = match op {
        "account" => return Ok(Reply::Json(json!(desk.snapshot(host)))),
        "account_create" => {
            let Create { name, device } = parse(input)?;
            Action::Create { name, device }
        }
        "account_join" => {
            let Join { code, device } = parse(input)?;
            Action::Join {
                code: code.0,
                device,
            }
        }
        "account_recover" => {
            let Recover {
                account_id,
                code,
                device,
            } = parse(input)?;
            Action::Recover {
                account_id,
                code: code.0,
                device,
            }
        }
        "account_secret" => {
            let Secret { attempt, kind } = parse(input)?;
            let kind = match kind {
                SecretInput::RecoveryCode => SecretKind::Recovery,
                SecretInput::LinkCode => SecretKind::Link,
            };
            let host = crate::lock_host(host)?;
            let code = desk.take_secret(&host, attempt, kind)?;
            return secret(&code);
        }
        "account_recovery_seen" => {
            let Seen { attempt } = parse(input)?;
            desk.acknowledge(host, attempt)?;
            return Ok(Reply::Json(json!({})));
        }
        "account_sign_in" | "account_refresh" => {
            desk.refresh(host, op == "account_sign_in")?;
            return Ok(Reply::Json(json!({})));
        }
        "account_plans" => Action::Plans,
        "account_checkout" => {
            let Checkout { plan, interval } = parse(input)?;
            Action::Checkout { plan, interval }
        }
        "account_portal" => Action::Portal,
        "account_link" => Action::Link,
        "account_link_confirm" | "account_link_refuse" => {
            let Decide { attempt, join } = parse(input)?;
            let join = join.parse().map_err(|_| Error::invalid_input())?;
            desk.decide(host, attempt, join, op == "account_link_confirm")?;
            return Ok(Reply::Json(json!({})));
        }
        "account_device_remove" => {
            let Remove { device } = parse(input)?;
            Action::Remove { device }
        }
        "account_sign_out" => Action::SignOut,
        "account_new_code" => Action::NewCode,
        "account_delete" => Action::Delete,
        "account_forget" => Action::Forget,
        "account_cancel" => {
            let Attempt { attempt } = parse(input)?;
            desk.cancel(attempt)?;
            return Ok(Reply::Json(json!({})));
        }
        _ => return Err(Error::invalid_input()),
    };
    let attempt = desk.begin(host, action)?;
    Ok(Reply::Json(json!({ "attempt": attempt })))
}

fn secret(code: &str) -> Result<Reply> {
    const PREFIX: &[u8] = br#"{"ok":true,"result":{"code":""#;
    const SUFFIX: &[u8] = br#""}}"#;
    // The engine gives ASCII recovery words or a link code. Do not copy the
    // value through a JSON string or allow it to escape the secret buffer.
    if !code
        .bytes()
        .all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\'))
    {
        return Err(Error::internal());
    }
    let mut reply = SecretReply::new(PREFIX.len() + code.len() + SUFFIX.len());
    let mut bytes = reply.json_mut();
    bytes.write_all(PREFIX).map_err(|_| Error::internal())?;
    bytes
        .write_all(code.as_bytes())
        .map_err(|_| Error::internal())?;
    bytes.write_all(SUFFIX).map_err(|_| Error::internal())?;
    Ok(Reply::Secret(reply))
}
