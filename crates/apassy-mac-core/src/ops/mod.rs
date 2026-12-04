mod items;
mod session;

use std::path::Path;

use apassy::contracts::CredentialKind;
use apassy::owner::model::ModelError;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{MacCore, lock_host};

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

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Info,
    Vaults,
    Session,
    VaultOpen,
    VaultCreate,
    Unlock,
    UnlockTouchId,
    Lock,
    Activity,
    Items,
    Item,
    #[cfg(test)]
    Panic,
}

// Deserialize directly to avoid an intermediate JSON value that owns a passphrase.
#[derive(Deserialize)]
struct Request {
    op: Operation,
    path: Option<String>,
    name: Option<String>,
    passphrase: Option<Passphrase>,
    touch_id: Option<bool>,
    query: Option<String>,
    kind: Option<CredentialKind>,
    id: Option<u64>,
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

pub(super) fn call(core: &MacCore, input: &str) -> Result<Value> {
    let request: Request = serde_json::from_str(input).map_err(|_| Error::invalid_input())?;
    let mut host = lock_host(&core.host)?;
    Ok(match request.op {
        Operation::Info => json!({
            "version": env!("CARGO_PKG_VERSION"),
            "commit": option_env!("APASSY_MAC_COMMIT").unwrap_or(""),
        }),
        Operation::Vaults => session::vaults(&host),
        Operation::Session => session::status(&host),
        Operation::VaultOpen => {
            let path = required(request.path)?;
            if path.contains('\0') {
                return Err(Error::invalid_input());
            }
            host.open_vault(Path::new(&path))?;
            session::status(&host)
        }
        Operation::VaultCreate => {
            host.create_vault(
                &required(request.name)?,
                required(request.passphrase)?.0,
                required(request.touch_id)?,
            )?;
            session::status(&host)
        }
        Operation::Unlock => {
            let passphrase = required(request.passphrase)?.0;
            if !host.session().has_file() {
                return Err(Error::no_vault());
            }
            host.unlock_vault(&passphrase)?;
            drop(passphrase);
            session::status(&host)
        }
        Operation::UnlockTouchId => {
            if let Some(ticket) = host.begin_touch_id_unlock()? {
                drop(host);
                let keys = ticket.read();
                host = lock_host(&core.host)?;
                if let Err(err) = host.finish_touch_id_unlock(&ticket, keys) {
                    drop(host);
                    return Err(if err.code == "wrong_key" {
                        ticket.forget_stale_key().into()
                    } else {
                        err.into()
                    });
                }
            }
            session::status(&host)
        }
        Operation::Lock => {
            host.lock()?;
            session::status(&host)
        }
        Operation::Activity => {
            host.note_activity();
            json!({})
        }
        Operation::Items => items::list(host.session(), &required(request.query)?, request.kind)?,
        Operation::Item => items::detail(host.session(), required(request.id)?)?,
        #[cfg(test)]
        Operation::Panic => panic!("test panic while the host is locked"),
    })
}

pub(super) fn reply(result: Result<Value>) -> String {
    match result {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(err) => json!({"ok": false, "error": {"code": err.code, "message": err.message}}),
    }
    .to_string()
}
