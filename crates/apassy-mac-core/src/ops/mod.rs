mod agents;
mod devices;
mod history;
mod item_edit;
mod items;
mod menu;
mod questions;
mod session;
mod settings;
mod sharing;

use apassy::owner::model::ModelError;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::MacCore;

type Result<T> = std::result::Result<T, Error>;

pub(super) struct Error {
    code: &'static str,
    message: String,
}

impl Error {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(super) fn internal() -> Self {
        Self::new("internal", "The Mac core failed.")
    }

    pub(super) fn invalid_input() -> Self {
        Self::new(
            "invalid_input",
            "The request is invalid or has a missing field.",
        )
    }

    fn no_vault() -> Self {
        Self::new("no_vault", "No vault is open.")
    }

    fn locked() -> Self {
        Self::new("locked", "Unlock the vault first.")
    }
}

impl From<ModelError> for Error {
    fn from(err: ModelError) -> Self {
        let code = match err.code {
            "invalid_input" | "not_found" | "no_vault" | "unavailable" | "needs_passphrase"
            | "cancelled" => err.code,
            "vault_locked" => "locked",
            "wrong_key" => "wrong_passphrase",
            "already_exists" => "exists",
            "owner_check_changed" => "cancelled",
            _ => "internal",
        };
        Self::new(code, err.message)
    }
}

struct Passphrase(Zeroizing<String>);

impl<'de> Deserialize<'de> for Passphrase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

fn required<T>(value: Option<T>) -> Result<T> {
    value.ok_or_else(Error::invalid_input)
}

fn parse<T: DeserializeOwned>(input: &str) -> Result<T> {
    serde_json::from_str(input).map_err(|_| Error::invalid_input())
}

#[derive(Deserialize)]
struct OperationName {
    op: String,
}

struct Domain {
    ops: &'static [&'static str],
    call: fn(&MacCore, &str, &str) -> Result<Value>,
}

const DOMAINS: &[Domain] = &[
    Domain {
        ops: agents::OPS,
        call: agents::call,
    },
    Domain {
        ops: devices::OPS,
        call: devices::call,
    },
    Domain {
        ops: history::OPS,
        call: history::call,
    },
    Domain {
        ops: item_edit::OPS,
        call: item_edit::call,
    },
    Domain {
        ops: items::OPS,
        call: items::call,
    },
    Domain {
        ops: menu::OPS,
        call: menu::call,
    },
    Domain {
        ops: questions::OPS,
        call: questions::call,
    },
    Domain {
        ops: session::OPS,
        call: session::call,
    },
    Domain {
        ops: settings::OPS,
        call: settings::call,
    },
    Domain {
        ops: sharing::OPS,
        call: sharing::call,
    },
];

pub(super) fn call(core: &MacCore, input: &str) -> Result<Value> {
    let OperationName { op } = parse(input)?;
    let domain = DOMAINS
        .iter()
        .find(|domain| domain.ops.contains(&op.as_str()))
        .ok_or_else(Error::invalid_input)?;
    (domain.call)(core, &op, input)
}

pub(super) fn reply(result: Result<Value>) -> String {
    match result {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(err) => json!({"ok": false, "error": {"code": err.code, "message": err.message}}),
    }
    .to_string()
}
