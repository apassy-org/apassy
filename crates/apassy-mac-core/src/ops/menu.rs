use std::sync::Mutex;

use apassy::host::Host;
use apassy::host::question_alerts::PanelPresence;
use serde::Deserialize;
use serde_json::json;

use crate::lock_host;

use super::{Error, Reply, Result, parse};

stateless_domain!();

pub(super) const OPS: &[&str] = &["menu", "quick_search", "panel_presence"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MenuRequest {
    #[serde(rename = "op")]
    _op: String,
    since: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickSearchRequest {
    #[serde(rename = "op")]
    _op: String,
    query: String,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    8
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PanelPresenceRequest {
    #[serde(rename = "op")]
    _op: String,
    state: PanelPresence,
}

pub(super) fn call(_state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    match op {
        "menu" => {
            let request: MenuRequest = parse(input)?;
            let snapshot = lock_host(host)?.menu_snapshot(request.since)?;
            let result = serde_json::to_value(snapshot).map_err(|_| Error::internal())?;
            Ok(Reply::Json(result))
        }
        "quick_search" => {
            let request: QuickSearchRequest = parse(input)?;
            let results = lock_host(host)?.quick_search(&request.query, request.limit)?;
            let result = serde_json::to_value(results).map_err(|_| Error::internal())?;
            Ok(Reply::Json(result))
        }
        "panel_presence" => {
            let request: PanelPresenceRequest = parse(input)?;
            lock_host(host)?.set_panel_presence(request.state);
            Ok(Reply::Json(json!({})))
        }
        _ => Err(Error::invalid_input()),
    }
}
