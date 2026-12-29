use std::sync::{Arc, Mutex};

use apassy::host::Host;
use apassy::host::node::{RemoteControl, RemoteSnapshot};
use apassy::host::owner_prompt::OwnerPrompt;
use apassy::node::funnel::Tailscale;
use apassy::node::tunnel::{CertState, ConnectReason, TunnelState};
use apassy::node::{NodeStatus, PublicRoute, RouteProblem};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Context, Error, Reply, Result, parse};

pub(super) const OPS: &[&str] = &[
    "remote",
    "remote_visibility",
    "remote_on",
    "remote_off",
    "remote_route",
    "remote_agent_remove",
    "remote_credentials",
    "remote_credentials_save",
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
struct Visibility {
    visible: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Route {
    Connect,
    Funnel,
}

impl From<Route> for PublicRoute {
    fn from(route: Route) -> Self {
        match route {
            Route::Connect => Self::Connect,
            Route::Funnel => Self::Funnel,
        }
    }
}

#[derive(Deserialize)]
struct On {
    route: Option<Route>,
}

#[derive(Deserialize)]
struct Choose {
    route: Route,
}

#[derive(Deserialize)]
struct Agent {
    id: u64,
}

#[derive(Deserialize)]
struct SaveCredentials {
    id: u64,
    seen: String,
    wanted: Vec<u64>,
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
    if op == "remote_visibility" {
        state
            .control
            .set_page_visible(parse::<Visibility>(input)?.visible);
        return Ok(Reply::Json(json!({})));
    }
    let request = crate::lock_host(host)?
        .remote_request()
        .map_err(node_error)?;
    match op {
        "remote_on" => request.on(&state.prompt, parse::<On>(input)?.route.map(Into::into)),
        "remote_route" => request.choose(parse::<Choose>(input)?.route.into()),
        "remote_off" => request.off(),
        "remote_agent_remove" => {
            let restart = request
                .remove(parse::<Agent>(input)?.id)
                .map_err(node_error)?;
            return Ok(Reply::Json(json!({"restart": restart})));
        }
        "remote_credentials" => {
            let list = request
                .credentials(parse::<Agent>(input)?.id)
                .map_err(node_error)?;
            return Ok(Reply::Json(json!(list)));
        }
        "remote_credentials_save" => {
            if input.len() > 16 * 1024 {
                return Err(Error::invalid_input());
            }
            let save = parse::<SaveCredentials>(input)?;
            if save.seen.len() != 64 || save.wanted.len() > apassy::vault::MAX_CLOUD_AGENT_ITEMS {
                return Err(Error::invalid_input());
            }
            request.save_credentials(&state.prompt, save.id, &save.seen, &save.wanted)
        }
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
        "invalid_port" | "invalid_input" => "invalid_input",
        "sync_failed" => "sync_failed",
        "no_account" => "no_account",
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
    let on_connect = snapshot.route == Some(PublicRoute::Connect);
    let has_account = snapshot
        .connect
        .as_ref()
        .is_some_and(|connect| connect.available);
    // The state of Connect says it: its reason, or an account that still opens.
    let said_by_connect = on_connect
        && (snapshot.failure_code.as_deref() == Some("connect_not_ready")
            || snapshot
                .connect
                .as_ref()
                .is_some_and(|connect| connect.reason.is_some()));
    let failed = |message: &str| json!({"kind": "failed", "message": message});
    let loaded = status.is_some() || snapshot.failure.is_some();
    let problem = status
        .and_then(|status| problem(status, on_connect))
        .or_else(|| snapshot.failure.as_deref().map(failed))
        .or_else(|| {
            (snapshot.route_on
                && !on_connect
                && status.is_some_and(|status| status.running)
                && snapshot.address.is_none())
            .then(|| failed("Tailscale Funnel is off."))
        })
        // With the route off, the node runs for the paired devices only.
        .filter(|problem| problem["kind"] != "failed" || (snapshot.route_on && !said_by_connect))
        // The state of Connect says it, with the way to an account.
        .filter(|_| !on_connect || has_account);
    let connect = connect(&snapshot);
    let agents: Vec<_> = snapshot
        .agents
        .into_iter()
        .map(
            |agent| json!({"id": agent.id, "name": agent.name, "last_used_at": agent.last_used_at}),
        )
        .collect();
    json!({
        "available": snapshot.available,
        "unlocked": snapshot.unlocked,
        "route_on": snapshot.route_on,
        "starting": snapshot.starting,
        "running": snapshot.running,
        "loaded": loaded || problem.is_some(),
        "address": snapshot.address.filter(|_| problem.is_none()),
        "problem": problem,
        "agents": agents,
        "route": snapshot.route.map(|route| match route {
            PublicRoute::Connect => "connect",
            PublicRoute::Funnel | PublicRoute::Both => "funnel",
        }),
        "connect": connect,
    })
}

/// The Connect route of the agents: its account, its tunnel, why it does not work, and
/// why there is no certificate yet. The tunnel of the paired devices alone is "off" here.
fn connect(snapshot: &RemoteSnapshot) -> Value {
    let Some(status) = &snapshot.connect else {
        return json!({
            "available": false, "state": "off", "why": null, "reason": null,
            "certificate": null,
        });
    };
    let tunnel = status.tunnel.as_ref();
    let on = status.on && snapshot.route_on;
    // A Mac without an account cannot use the route, on or off.
    let reason = status
        .reason
        .filter(|_| on || (status.on && !status.available));
    let state = match tunnel.map(|tunnel| &tunnel.state) {
        _ if !status.on => "off",
        _ if !status.available => "not_on_connect",
        _ if !on => "off",
        _ if reason.is_some_and(ConnectReason::not_on_connect) => "not_on_connect",
        _ if reason.is_some() => "reconnecting",
        None | Some(TunnelState::Off | TunnelState::Connecting) => "connecting",
        Some(TunnelState::On) => "on",
        Some(TunnelState::Reconnecting { .. }) => "reconnecting",
        Some(TunnelState::NotOnConnect) => "not_on_connect",
    };
    let why = match tunnel.map(|tunnel| &tunnel.state) {
        _ if state != "reconnecting" => None,
        Some(TunnelState::Reconnecting { why }) => Some(why.as_str()),
        _ => snapshot.failure.as_deref(),
    };
    let certificate = match tunnel.map(|tunnel| &tunnel.certificate) {
        Some(CertState::Missing(reason)) if on => Some(reason.as_str()),
        Some(CertState::Requesting) if on => Some("the certificate is on its way"),
        _ => None,
    };
    json!({
        "available": status.available, "state": state, "why": why,
        "reason": reason.map(ConnectReason::word), "certificate": certificate,
    })
}

fn problem(status: &NodeStatus, on_connect: bool) -> Option<Value> {
    let issue = match &status.problem {
        // Connect does not use Tailscale.
        Some(problem) if on_connect && !matches!(problem, RouteProblem::Failed(_)) => return None,
        Some(problem) => problem,
        None if on_connect => return None,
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
