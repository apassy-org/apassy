use std::sync::{Arc, Mutex};

use apassy::host::Host;
use apassy::host::node::{RemoteControl, RemoteSnapshot};
use apassy::host::owner_prompt::OwnerPrompt;
use apassy::node::funnel::Tailscale;
use apassy::node::{NodeStatus, RouteProblem};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Context, Error, Reply, Result, parse};

pub(super) const OPS: &[&str] = &[
    "remote",
    "remote_on",
    "remote_off",
    "remote_agent_remove",
    "remote_retry",
];

pub(super) struct State {
    control: Arc<RemoteControl>,
    prompt: Arc<OwnerPrompt>,
}

impl State {
    pub(super) fn new(context: &Context<'_>) -> Self {
        Self {
            control: context.host.remote_control(),
            prompt: context.owner_prompt.clone(),
        }
    }

    pub(super) fn tick(&self, _host: &Host) {}

    pub(super) fn shutdown(&self) {
        self.control.shutdown();
    }
}

#[derive(Deserialize)]
struct Remove {
    id: u64,
}

#[derive(Deserialize)]
struct Retry {
    port: Option<u16>,
}

pub(super) fn call(state: &State, host: &Mutex<Host>, op: &str, input: &str) -> Result<Reply> {
    if op == "remote" {
        let snapshot = crate::lock_host(host)?.remote_snapshot();
        return Ok(Reply::Json(wire(snapshot)));
    }
    let request = crate::lock_host(host)?
        .remote_request()
        .map_err(node_error)?;
    match op {
        "remote_on" => request.on(&state.prompt),
        "remote_off" => request.off(),
        "remote_agent_remove" => request.remove(parse::<Remove>(input)?.id),
        "remote_retry" => request.retry(parse::<Retry>(input)?.port),
        _ => return Err(Error::invalid_input()),
    }
    .map_err(node_error)?;
    Ok(Reply::Json(json!({})))
}

fn node_error(error: apassy::node::backend::NodeError) -> Error {
    let code = match error.code.as_str() {
        "busy" => "busy",
        "cancelled" => "cancelled",
        "changed" => "changed",
        "invalid_port" => "invalid_input",
        "not_found" => "not_found",
        "owner_check_failed" => "owner_check_failed",
        "unavailable" => "unavailable",
        "vault_locked" => "locked",
        _ => "remote_failed",
    };
    Error::new(code, error.message)
}

fn wire(snapshot: RemoteSnapshot) -> Value {
    let status = snapshot
        .status
        .as_ref()
        .filter(|s| s.route_on == snapshot.route_on);
    let problem = status.and_then(problem).or_else(|| {
        snapshot
            .failure
            .map(|message| json!({"kind": "failed", "message": message}))
    });
    let agents: Vec<_> = snapshot
        .agents
        .into_iter()
        .map(|agent| json!({"id": agent.id, "name": agent.name}))
        .collect();
    json!({
        "available": snapshot.available,
        "unlocked": snapshot.unlocked,
        "route_on": snapshot.route_on,
        "starting": snapshot.starting,
        "running": snapshot.running,
        "loaded": status.is_some() || problem.is_some(),
        "address": status.and_then(|status| status.url.as_deref()).filter(|_| snapshot.running && problem.is_none()),
        "problem": problem,
        "agents": agents,
    })
}

fn problem(status: &NodeStatus) -> Option<Value> {
    let issue = match &status.problem {
        Some(problem) => problem,
        None if !status.route_on => match status.tailscale {
            Tailscale::Missing => &RouteProblem::NoTailscale,
            Tailscale::NotConnected { .. } => &RouteProblem::NotConnected,
            Tailscale::Connected { .. } => return None,
        },
        None => return None,
    };
    Some(match issue {
        RouteProblem::NoTailscale => json!({"kind": "not_installed"}),
        RouteProblem::NotConnected => json!({"kind": "not_connected"}),
        RouteProblem::Policy { link } => json!({"kind": "policy", "link": link}),
        RouteProblem::PortTaken { alternative } => json!({
            "kind": "port_taken", "port": status.funnel_port, "alternative": alternative,
        }),
        RouteProblem::HttpsPublic => json!({"kind": "https_public"}),
        RouteProblem::Failed(message) => json!({"kind": "failed", "message": message}),
    })
}
