use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use apassy::host::{
    Host,
    settings::{RestoreInbox, SettingsDesk},
};
use apassy::owner::model::ModelError;
use serde::Deserialize;
use serde_json::json;

use crate::lock_host;

use super::{Error, Passphrase, Reply, Result, parse};

pub(super) struct State {
    desk: SettingsDesk,
    restore: RestoreInbox,
}

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self {
            desk: SettingsDesk::new(Arc::clone(context.owner_prompt)),
            restore: RestoreInbox::register(context.host),
        }
    }

    pub(super) fn tick(&self, host: &Host) {
        self.desk.tick(host);
    }

    pub(super) fn shutdown(&self) {
        self.desk.set_visible(false);
    }
}

pub(super) const OPS: &[&str] = &[
    "settings",
    "settings_visibility",
    "set_lock_after",
    "set_ask_touch_id",
    "touch_id_unlock_on",
    "touch_id_unlock_off",
    "change_passphrase",
    "bouncer_stop",
    "bouncer_start",
    "bouncer_install_info",
    "bouncer_install",
    "bouncer_cancel_install",
    "settings_take_restore",
    "backup",
    "restore",
    "settings_notify",
];

#[derive(Deserialize)]
struct Visibility {
    visible: bool,
}

#[derive(Deserialize)]
struct Policy {
    old: Option<String>,
    value: String,
}

#[derive(Deserialize)]
struct TouchIdOn {
    passphrase: Passphrase,
}

#[derive(Deserialize)]
struct ChangePassphrase {
    current: Passphrase,
    new: Passphrase,
    repeat: Passphrase,
}

#[derive(Deserialize)]
struct Backup {
    path: PathBuf,
}

#[derive(Deserialize)]
struct Restore {
    backup: PathBuf,
    name: String,
    passphrase: Passphrase,
}

#[derive(Deserialize)]
struct Notify {
    action: String,
}

fn failure(err: ModelError) -> Error {
    let code = match err.code {
        "wrong_key" => "wrong_passphrase",
        "already_exists" => "exists",
        "vault_locked" => "locked",
        "owner_check_required" => "changed",
        "not_found" | "storage" => "io",
        "invalid_input" | "no_vault" | "cancelled" | "owner_check_failed" | "changed"
        | "unavailable" | "busy" | "not_a_backup" | "io" => err.code,
        _ => "internal",
    };
    Error::new(code, err.message)
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let desk = &state.desk;
    match op {
        "settings" => {
            let host = lock_host(host)?;
            return Ok(Reply::Json(desk.snapshot(&host)));
        }
        "settings_visibility" => desk.set_visible(parse::<Visibility>(input)?.visible),
        "set_lock_after" => {
            let args = parse::<Policy>(input)?;
            desk.set_lock_after(host, &args.value).map_err(failure)?;
        }
        "set_ask_touch_id" => {
            let args = parse::<Policy>(input)?;
            let old = super::required(args.old)?;
            let value = desk
                .set_owner_frequency(host, &old, &args.value)
                .map_err(failure)?;
            return Ok(Reply::Json(json!({"value": value})));
        }
        "touch_id_unlock_on" => {
            let args = parse::<TouchIdOn>(input)?;
            desk.touch_id_on(host, args.passphrase.0).map_err(failure)?;
        }
        "touch_id_unlock_off" => {
            desk.touch_id_off(host).map_err(failure)?;
        }
        "change_passphrase" => {
            let args = parse::<ChangePassphrase>(input)?;
            desk.change_passphrase(host, &args.current.0, &args.new.0, &args.repeat.0)
                .map_err(failure)?;
        }
        "bouncer_stop" | "bouncer_start" => {
            desk.bouncer(host, op == "bouncer_start").map_err(failure)?;
        }
        "bouncer_install_info" => {
            return Ok(Reply::Json(desk.model_install_info(host).map_err(failure)?));
        }
        "bouncer_install" | "bouncer_cancel_install" => {
            desk.model_install(host, op == "bouncer_cancel_install")
                .map_err(failure)?;
        }
        "settings_take_restore" => {
            return Ok(Reply::Json(json!({"path": state.restore.take()})));
        }
        "backup" => {
            let args = parse::<Backup>(input)?;
            desk.backup(host, &args.path).map_err(failure)?;
            return Ok(Reply::Json(json!({"locked": true})));
        }
        "restore" => {
            let args = parse::<Restore>(input)?;
            let result = desk
                .restore(host, &args.backup, &args.name, &args.passphrase.0)
                .map_err(failure)?;
            return Ok(Reply::Json(result));
        }
        "settings_notify" => {
            let args = parse::<Notify>(input)?;
            let host = lock_host(host)?;
            desk.notify(&host, &args.action).map_err(failure)?;
        }
        _ => return Err(Error::invalid_input()),
    }
    Ok(Reply::Json(json!({})))
}
