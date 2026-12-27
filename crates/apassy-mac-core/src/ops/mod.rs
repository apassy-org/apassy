macro_rules! stateless_domain {
    () => {
        pub(super) struct State;

        impl State {
            pub(super) fn new(_context: &super::Context<'_>) -> Self {
                Self
            }

            pub(super) fn tick(&self, _host: &apassy::host::Host) {}

            pub(super) fn shutdown(&self) {}
        }
    };
}

mod agents;
mod backups;
mod cards;
mod connect;
mod devices;
mod history;
mod item_edit;
mod items;
mod menu;
mod multi_vault;
mod notices;
mod questions;
mod remote;
mod review;
mod session;
mod settings;
mod sharing;
mod tools;
mod updates;

use std::path::Path;
use std::sync::Arc;

use apassy::host::{Host, owner_prompt::OwnerPrompt};
use apassy::owner::model::ModelError;
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::MacCore;

type Result<T> = std::result::Result<T, Error>;

pub(super) struct Error {
    code: &'static str,
    message: String,
    /// Only on the wire when it is there: why, as a word (devices.md, `no_route`).
    reason: Option<&'static str>,
}

impl Error {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
        }
    }

    fn because(mut self, reason: Option<&'static str>) -> Self {
        self.reason = reason;
        self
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
            | "cancelled" | "synced_copy" => err.code,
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

pub(super) struct Context<'a> {
    pub(super) host: &'a Host,
    pub(super) owner_prompt: &'a Arc<OwnerPrompt>,
    // The agents slice will use this field.
    #[allow(dead_code)]
    pub(super) host_home: Option<&'a Path>,
    // S10-10 applies this policy to AgentDesk.
    #[allow(dead_code)]
    pub(super) real_host_home: bool,
}

struct Domain {
    ops: &'static [&'static str],
    call: fn(&MacCore, &str, &str) -> Result<Reply>,
}

macro_rules! domains {
    ($($name:ident),+ $(,)?) => {
        pub(super) struct State {
            /// Not in the list of domains: its workers need the additional vaults.
            vault_transfer: multi_vault::transfer::State,
            $($name: $name::State),+
        }

        impl State {
            pub(super) fn new(context: &Context<'_>) -> Self {
                Self {
                    vault_transfer: multi_vault::transfer::State::new(context),
                    $($name: $name::State::new(context)),+
                }
            }

            pub(super) fn tick(&self, host: &Host) {
                $(self.$name.tick(host);)+
                self.vault_transfer.tick(host, &self.multi_vault);
            }

            pub(super) fn shutdown(&self) {
                // A commit that runs ends before its vaults lock.
                self.vault_transfer.shutdown();
                $(self.$name.shutdown();)+
            }

            // Cancel sets flags without I/O or joins so the FFI queues can drain.
            // Shutdown then joins the workers without the Host lock.
            pub(super) fn prepare_shutdown(&self) {
                self.cards.cancel();
                self.notices.shutdown();
                self.session.shutdown();
                self.vault_transfer.cancel();
                self.multi_vault.stop();
                self.connect.cancel();
                self.backups.cancel();
                self.devices.cancel();
            }
        }

        const DOMAINS: &[Domain] = &[
            $(Domain {
                ops: $name::OPS,
                call: |core, op, input| $name::call(&core.domains.$name, &core.host, op, input),
            }),+
        ];
    };
}

// Shut down the card desk first, then the question desk and the other domains.
domains!(
    cards,
    questions,
    agents,
    devices,
    history,
    item_edit,
    items,
    menu,
    session,
    multi_vault,
    settings,
    sharing,
    connect,
    backups,
    notices,
    remote,
    review,
    tools,
    updates,
);

pub(super) fn call(core: &MacCore, input: &str) -> Result<Reply> {
    let (unlock, input) = multi_vault::split_fence(input)?;
    let OperationName { op } = parse(input)?;
    if op == "prepare_shutdown" {
        core.prepare_shutdown();
        return Ok(Reply::Json(json!({})));
    }
    if multi_vault::transfer::OPS.contains(&op.as_str()) {
        return multi_vault::transfer::call(&core.domains, &core.host, &op, input);
    }
    let domain = DOMAINS
        .iter()
        .find(|domain| domain.ops.contains(&op.as_str()))
        .ok_or_else(Error::invalid_input)?;
    if multi_vault::LOCK_ALL_BEFORE.contains(&op.as_str()) {
        core.domains.multi_vault.lock_all();
    }
    let _admission = core.domains.multi_vault.admit(&core.host, &op, unlock)?;
    // The domain gets the complete input, including op. With deny_unknown_fields,
    // declare op in its request type, for example as serde::de::IgnoredAny.
    (domain.call)(core, &op, input)
}

pub(super) enum Reply {
    Json(Value),
    // The item-edit slice will use this path for secret replies.
    #[allow(dead_code)]
    Secret(SecretReply),
}

pub(super) struct SecretReply(Zeroizing<Vec<u8>>);

impl SecretReply {
    // Allocate the complete JSON envelope and terminator before writing a secret.
    #[allow(dead_code)]
    pub(super) fn new(json_len: usize) -> Self {
        Self(Zeroizing::new(vec![0; json_len + 1]))
    }

    #[allow(dead_code)]
    pub(super) fn json_mut(&mut self) -> &mut [u8] {
        let json_len = self.0.len() - 1;
        &mut self.0[..json_len]
    }

    pub(super) fn into_c_string(mut self) -> Result<std::ffi::CString> {
        let bytes = &*self.0;
        if bytes.capacity() != bytes.len() || std::ffi::CStr::from_bytes_with_nul(bytes).is_err() {
            return Err(Error::internal());
        }
        // The vector is full and already terminated, so CString keeps its allocation.
        Ok(
            std::ffi::CString::from_vec_with_nul(std::mem::take(&mut *self.0))
                .expect("validated C string"),
        )
    }
}

pub(super) fn reply(result: Result<Reply>) -> std::ffi::CString {
    let result = match result {
        Ok(Reply::Secret(secret)) => match secret.into_c_string() {
            Ok(reply) => return reply,
            Err(error) => Err(error),
        },
        Ok(Reply::Json(value)) => Ok(value),
        Err(error) => Err(error),
    };
    let json = match result {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(err) => {
            let mut error = json!({"code": err.code, "message": err.message});
            if let Some(reason) = err.reason {
                error["reason"] = json!(reason);
            }
            json!({"ok": false, "error": error})
        }
    };
    std::ffi::CString::new(json.to_string()).expect("JSON has no NUL bytes")
}
