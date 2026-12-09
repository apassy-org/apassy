use std::sync::{Arc, Mutex};

use apassy::browser::trust::InstanceIdentity;
use apassy::host::{Host, tools::ToolsDesk};
use serde::Deserialize;
use serde_json::json;

use super::{Error, Reply, Result, parse};
use crate::lock_host;

pub(super) struct State {
    desk: ToolsDesk,
}

impl State {
    pub(super) fn new(context: &super::Context<'_>) -> Self {
        Self {
            desk: ToolsDesk::new(
                context.host,
                context.host_home,
                Arc::clone(context.owner_prompt),
            ),
        }
    }

    pub(super) fn tick(&self, _host: &Host) {}
    pub(super) fn shutdown(&self) {}
}

pub(super) const OPS: &[&str] = &[
    "tools",
    "tools_activity",
    "tools_autofill",
    "tools_install_links",
    "tools_end_sessions",
    "tools_browser_connect",
    "tools_browser_disconnect",
    "tools_browser_open_store",
    "tools_trust",
    "tools_remove_trust",
];

#[derive(Deserialize)]
struct Browser {
    id: String,
}

#[derive(Deserialize)]
struct Profile {
    identity: InstanceIdentity,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    let desk = &state.desk;
    let result = match op {
        "tools" => return Ok(Reply::Json(desk.snapshot())),
        "tools_activity" => {
            let host = lock_host(host)?;
            return Ok(Reply::Json(desk.activity(&host)));
        }
        "tools_autofill" => return Ok(Reply::Json(desk.autofill())),
        "tools_install_links" => desk.install_links(),
        "tools_end_sessions" => {
            let mut host = lock_host(host)?;
            desk.end_sessions(&mut host);
            Ok(())
        }
        "tools_browser_connect" => {
            let opened = desk
                .browser_connect(&parse::<Browser>(input)?.id)
                .map_err(failure)?;
            return Ok(Reply::Json(json!({"store_opened": opened})));
        }
        "tools_browser_disconnect" => desk.browser_change(&parse::<Browser>(input)?.id, false),
        "tools_browser_open_store" => desk.open_store(&parse::<Browser>(input)?.id),
        "tools_trust" => desk.trust(host, parse::<Profile>(input)?.identity),
        "tools_remove_trust" => desk.remove(&parse::<Profile>(input)?.identity),
        _ => return Err(Error::invalid_input()),
    };
    result.map_err(failure)?;
    Ok(Reply::Json(json!({})))
}

fn failure(error: apassy::owner::model::ModelError) -> Error {
    let code = match error.code {
        "invalid_input" | "unavailable" | "conflict" | "io" | "busy" | "changed" | "cancelled"
        | "owner_check_failed" => error.code,
        "vault_locked" => "locked",
        _ => "internal",
    };
    Error::new(code, error.message)
}
