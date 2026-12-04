use std::sync::Mutex;

use apassy::host::Host;
use serde::Deserialize;
use serde_json::json;

use crate::lock_host;

use super::{Error, Reply, Result, parse};

stateless_domain!();

pub(super) const OPS: &[&str] = &["menu", "panel_presence"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MenuRequest {
    #[serde(rename = "op")]
    _op: String,
    // The local midnight will bound the Today section.
    #[serde(rename = "since")]
    _since: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PanelState {
    Shown,
    Hidden,
    Later,
    ScreenLocked,
    ScreenUnlocked,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanelPresenceRequest {
    #[serde(rename = "op")]
    _op: String,
    #[serde(rename = "state")]
    _state: PanelState,
}

pub(super) fn call(_state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "menu" => {
            let _: MenuRequest = parse(input)?;
            let snapshot = lock_host(host)?.menu_snapshot()?;
            let result = serde_json::to_value(snapshot).map_err(|_| Error::internal())?;
            Ok(Reply::Json(result))
        }
        "panel_presence" => {
            // The banner gate will consume this state once the locked-vault wait lands.
            let _: PanelPresenceRequest = parse(input)?;
            Ok(Reply::Json(json!({})))
        }
        _ => Err(Error::invalid_input()),
    }
}
