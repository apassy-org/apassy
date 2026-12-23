use std::sync::{Arc, Mutex};

use apassy::host::Host;
use apassy::host::node::{RemoteControl, RemoteSnapshot};
use apassy::host::owner_prompt::OwnerPrompt;
use apassy::node::funnel::Tailscale;
use apassy::node::tunnel::{CertState, TunnelState};
use apassy::node::{ConnectRouteStatus, NodeStatus, PublicRoute, RouteProblem};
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
                .remove(parse::<Remove>(input)?.id)
                .map_err(node_error)?;
            return Ok(Reply::Json(json!({"restart": restart})));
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
        "invalid_port" => "invalid_input",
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
    let problem = status
        .and_then(|status| problem(status, on_connect))
        .or_else(|| {
            snapshot
                .failure
                .map(|message| json!({"kind": "failed", "message": message}))
        })
        .or_else(|| {
            (snapshot.route_on
                && !on_connect
                && status.is_some_and(|status| status.running)
                && snapshot.address.is_none())
            .then(|| json!({"kind": "failed", "message": "Tailscale Funnel is off."}))
        })
        // The state of Connect says it, with the way to an account.
        .filter(|_| !on_connect || has_account);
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
        "loaded": status.is_some() || problem.is_some(),
        "address": snapshot.address.filter(|_| problem.is_none()),
        "problem": problem,
        "agents": agents,
        "route": snapshot.route.map(|route| match route {
            PublicRoute::Connect => "connect",
            PublicRoute::Funnel | PublicRoute::Both => "funnel",
        }),
        "connect": connect(snapshot.connect.as_ref(), snapshot.route_on),
    })
}

/// The Connect route: its account, its tunnel, and why there is no certificate yet.
fn connect(status: Option<&ConnectRouteStatus>, route_on: bool) -> Value {
    let Some(status) = status else {
        return json!({"available": false, "state": "off", "why": null, "certificate": null});
    };
    let tunnel = status.tunnel.as_ref();
    let (state, why) = match tunnel.map(|tunnel| &tunnel.state) {
        _ if !status.on => ("off", None),
        _ if !status.available => ("not_on_connect", None),
        None if !route_on => ("off", None),
        None | Some(TunnelState::Off | TunnelState::Connecting) => ("connecting", None),
        Some(TunnelState::On) => ("on", None),
        Some(TunnelState::Reconnecting { why }) => ("reconnecting", Some(why)),
        Some(TunnelState::NotOnConnect) => ("not_on_connect", None),
    };
    let certificate = match tunnel.map(|tunnel| &tunnel.certificate) {
        Some(CertState::Missing(reason)) if status.on => Some(reason.as_str()),
        Some(CertState::Requesting) if status.on => Some("the certificate is on its way"),
        _ => None,
    };
    json!({
        "available": status.available, "state": state, "why": why, "certificate": certificate,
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
