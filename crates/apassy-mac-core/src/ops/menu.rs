// Measurement only: a changed source file.
use std::sync::Mutex;

use apassy::host::question_alerts::PanelPresence;
use apassy::host::{Host, inbox::EventKey, notify::NotificationDestination};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::lock_host;

use super::session::unlock_id;
use super::{Error, Reply, Result, parse};

stateless_domain!();

pub(super) const OPS: &[&str] = &[
    "menu",
    "quick_search",
    "panel_presence",
    "notification_activated",
    "notification_activation",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MenuRequest {
    #[serde(rename = "op")]
    _op: String,
    since: u64,
    #[serde(default)]
    scope: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuickSearchRequest {
    #[serde(rename = "op")]
    _op: String,
    query: String,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    scope: bool,
}

fn default_limit() -> usize {
    8
}

/// The vault and the unlock that a reply came from, `null` while no vault is unlocked. Item and
/// decision numbers repeat between vaults, and so do vault names. The caller must hold the Host
/// lock from the read of the rows until this call.
fn scope(host: &Host) -> Value {
    let session = host.session();
    match (session.location(), session.epoch()) {
        (Some(path), Some(epoch)) => json!({"path": path, "unlock_id": unlock_id(epoch)}),
        _ => Value::Null,
    }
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
            let host = lock_host(host)?;
            let snapshot = host.menu_snapshot(request.since)?;
            let mut result = serde_json::to_value(snapshot).map_err(|_| Error::internal())?;
            if request.scope {
                result["scope"] = scope(&host);
            }
            Ok(Reply::Json(result))
        }
        "quick_search" => {
            let request: QuickSearchRequest = parse(input)?;
            let host = lock_host(host)?;
            let results = host.quick_search(&request.query, request.limit)?;
            let mut result = serde_json::to_value(results).map_err(|_| Error::internal())?;
            if request.scope {
                result["scope"] = scope(&host);
            }
            Ok(Reply::Json(result))
        }
        "panel_presence" => {
            let request: PanelPresenceRequest = parse(input)?;
            lock_host(host)?.set_panel_presence(request.state);
            Ok(Reply::Json(json!({})))
        }
        "notification_activated" => {
            lock_host(host)?.notification_app_activated();
            Ok(Reply::Json(json!({})))
        }
        "notification_activation" => {
            let route = lock_host(host)?
                .take_activation()
                .map(|destination| match destination {
                    NotificationDestination::Event { key, .. } => match key {
                        EventKey::Run(id) => json!({"kind": "run", "id": id}),
                        EventKey::Request(id) => json!({"kind": "credential", "id": id}),
                        EventKey::Remote(id) => json!({"kind": "remote", "id": id}),
                        EventKey::Activity(id) => json!({"kind": "history_activity", "id": id}),
                        EventKey::Correction(_) => json!({"kind": "requests"}),
                    },
                    NotificationDestination::Update(_) => json!({"kind": "updates"}),
                    NotificationDestination::Missed => json!({"kind": "history"}),
                    NotificationDestination::Requests => json!({"kind": "requests"}),
                    NotificationDestination::Unlock => json!({"kind": "unlock"}),
                });
            Ok(Reply::Json(json!({"route": route})))
        }
        _ => Err(Error::invalid_input()),
    }
}
