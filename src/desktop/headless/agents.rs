//! Agents: the connected agents of every Mac of the vault and the page of one, connecting
//! an agent and its one-time token, remote access, and the activity (`ui::agents`,
//! `ui::agents_page`, `ui::agent_onboarding`, `ui::agent_setup`, `ui::logs`). The command
//! line tools are Settings › Tools.
//!
//! No answer has a secret value, except the new token of `agent_token`: the owner check
//! that made it revealed it, as the egui token sheet shows it. It stays in the backend
//! until `agent_token_done` (or a lock); Copy goes through the backend's clipboard,
//! which clears it.

use std::cell::RefCell;
use std::collections::BTreeSet;

use eframe::egui;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::vault::kind_name;
use super::{Answer, Request, fail, model_error, state};
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::ui::agent_onboarding::{self, ConnectHost};
use crate::desktop::ui::agent_setup::Host;
use crate::desktop::ui::agents::{self as page, Choosing};
use crate::desktop::ui::agents_page::{
    ACCESS_HELP, AccessView, AgentPage, AgentsView, CONNECT_HELP, ProblemButton, SectionEmpty,
    SeeKind,
};
use crate::desktop::ui::bouncer::{
    self, ActivityScope, AgentRef, DeviceScope, LogEvent, LogFilter, LogKind, LogOutcome,
};
use crate::desktop::ui::kit::{self, Tone};
use crate::desktop::ui::{agents_page, bouncer_load};
use crate::desktop::{BrokerState, DesktopApp, StatusKind, clipboard};

type Call = fn(&mut DesktopApp, &Request) -> Answer;

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    let run: Call = match method {
        "agents" => |app, _| agents(app),
        "agent" => |app, request| agent_ref(request).and_then(|agent| agent_page(app, &agent)),
        "agent_note" => save_note,
        "agent_remove_exception" => remove_exception,
        "agent_forget_program" => forget_program,
        "agent_choices" => |app, request| request.u64("id").and_then(|id| choices(app, id)),
        "agent_choose" => choose,
        "agent_disconnect" => |app, request| request.u64("id").and_then(|id| disconnect(app, id)),
        "agent_connect" => connect,
        "agent_rotate" => |app, request| request.u64("id").and_then(|id| rotate(app, id)),
        "agent_token" => |app, _| token(app),
        "agent_token_status" => |app, _| token_status(app),
        "agent_token_copy" => |app, request| copy_token(app, request.str("what")),
        "agent_token_setup" => |app, request| setup_again(app, request.str("host")),
        "agent_token_done" => |app, _| token_done(app),
        "agents_remote_access" => remote_access,
        "agents_connect_route" => connect_route,
        "agents_access_fix" => access_fix,
        "agents_activity" => |app, _| activity(app),
        "agents_activity_more" => |app, _| {
            app.ui.bouncer.load_more();
            activity(app)
        },
        "agents_activity_requests" => |app, request| {
            request
                .u64("relay_run")
                .map(|run| proxied_requests(app, run))
        },
        _ => return None,
    };
    if app.owner_ui.session.is_locked() {
        return Some(Err(fail("locked", "The vault is locked.")));
    }
    Some(run(app, request))
}

/// What Agents adds to `state`: the counts of the sidebar, and a new token that waits
/// for its sheet (never its value).
pub(super) fn summary(app: &DesktopApp) -> Value {
    let session = &app.owner_ui.session;
    if session.is_locked() {
        return Value::Null;
    }
    let agents = session.agents().unwrap_or_default();
    let now = kit::now();
    json!({
        "active": agents.iter().filter(|agent| !agent.revoked).count()
            + page::other_macs_connected(app),
        "expired": agents
            .iter()
            .filter(|agent| !agent.revoked && agent.token_expired_at(now))
            .count(),
        "fresh": app.owner_ui.fresh_token.as_ref().map(|fresh| json!({
            "agent_name": fresh.agent_name,
            "rotated": fresh.rotated,
        })),
    })
}

thread_local! {
    /// The context of the backend thread, for the calls that start a worker which wakes
    /// the window when it ends. Calls and ticks run on that one thread.
    static CONTEXT: RefCell<Option<egui::Context>> = const { RefCell::new(None) };
}

fn context() -> egui::Context {
    CONTEXT.with(|context| context.borrow().clone().unwrap_or_default())
}

/// The token sheet's polls (`agents::draw_fresh_token`): after the owner check, the
/// settings of the host are saved at once. A lock hides a token that the owner did not
/// dismiss, as `ui::draw` does.
pub(super) fn tick(app: &mut DesktopApp, ctx: &egui::Context) {
    CONTEXT.with(|context| {
        context.borrow_mut().get_or_insert_with(|| ctx.clone());
    });
    let session = &app.owner_ui.session;
    if !session.has_file() || session.is_locked() {
        if app.owner_ui.fresh_token.is_some() || app.ui.agent_setup.busy() {
            app.owner_ui.fresh_token = None;
            app.ui.agent_setup = Default::default();
            app.ui.agent_onboarding = Default::default();
        }
        return;
    }
    page::prepare_fresh_token(app, ctx);
}

// ---- The data of the Bouncer pages. ----

/// The clock of the Bouncer cache: Unix seconds (the native window has no egui frames).
fn clock() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

/// Read the agents, the runs, and the feeds again when the cache says so (at most once
/// per 2 seconds, as the egui pages).
fn refresh(app: &mut DesktopApp) {
    let pending = match &app.broker {
        BrokerState::Running(handle) => handle.approvals().pending(),
        _ => Vec::new(),
    };
    bouncer_load::refresh_at(app, clock(), &pending);
}

fn now_offset() -> (u64, i64) {
    let now = kit::now();
    (now, bouncer::local_offset(now))
}

fn tone(tone: Tone) -> &'static str {
    match tone {
        Tone::Good => "good",
        Tone::Warning => "warning",
        Tone::Critical => "critical",
        Tone::Neutral | Tone::Accent => "neutral",
    }
}

fn host_id(host: ConnectHost) -> &'static str {
    match host {
        ConnectHost::Claude => "claude",
        ConnectHost::Codex => "codex",
        ConnectHost::T3 => "t3",
        ConnectHost::Other => "other",
    }
}

/// The client of an agent, for its tile: from its name, as a reconnect guesses it.
fn client(name: &str) -> &'static str {
    host_id(ConnectHost::guess(name))
}

fn scope_key(scope: &DeviceScope) -> String {
    match scope {
        DeviceScope::All => "all".to_owned(),
        DeviceScope::ThisMac => "this".to_owned(),
        DeviceScope::Other(device) => format!("mac:{device}"),
    }
}

/// The key of an agent for the window: a JSON array, opaque to Swift.
fn agent_key(agent: &AgentRef) -> String {
    match agent {
        AgentRef::Local(id) => json!(["local", id.to_string()]).to_string(),
        AgentRef::Other { device, id } => json!(["other", device, id]).to_string(),
    }
}

fn agent_ref(request: &Request) -> Result<AgentRef, (&'static str, String)> {
    let parts: Vec<String> = serde_json::from_str(request.str("key")).unwrap_or_default();
    match parts.as_slice() {
        [kind, id] if kind == "local" => id
            .parse()
            .map(AgentRef::Local)
            .map_err(|_| fail("invalid_input", "The call needs an agent.")),
        [kind, device, id] if kind == "other" => Ok(AgentRef::Other {
            device: device.clone(),
            id: id.clone(),
        }),
        _ => Err(fail("invalid_input", "The call needs an agent.")),
    }
}

// ---- The list. ----

/// The agents of every Mac of the vault by environment, the disconnected ones, and the
/// remote access block of this Mac.
fn agents(app: &mut DesktopApp) -> Answer {
    app.owner_ui.session.agents().map_err(model_error)?;
    refresh(app);
    app.poll_remote_access(&context());
    let (now, offset) = now_offset();
    let access = page::access_view(app);
    let data = &app.ui.bouncer.data;
    let view = AgentsView::of(data, &ActivityScope::default(), access, now, offset);
    let mut rows = Vec::new();
    let environments: Vec<Value> = view
        .sections
        .iter()
        .map(|section| {
            let shown = section.rows.iter().map(|row| (row, false));
            let gone = section.disconnected.iter().map(|row| (row, true));
            for (row, disconnected) in shown.chain(gone) {
                let Some(agent) = &row.agent else { continue };
                let line = data.agent(agent);
                rows.push(json!({
                    "key": agent_key(agent),
                    "id": match agent {
                        AgentRef::Local(id) => Some(*id),
                        AgentRef::Other { .. } => None,
                    },
                    "env": scope_key(&section.scope),
                    "name": row.name,
                    "client": client(&row.name),
                    "remote": row.remote,
                    "status": row.status,
                    "tone": tone(row.tone),
                    "projects": line.map(|line| line.projects.clone()).unwrap_or_default(),
                    "runs_today": row.runs_today,
                    "asks": row.asks,
                    "asks_often": row.asks_often,
                    "last_active": line.and_then(|line| line.last_active),
                    "disconnected": disconnected,
                }));
            }
            json!({
                "key": scope_key(&section.scope),
                "name": section.name,
                "this_mac": section.this_mac,
                "detail": section.detail,
                "note": section.note,
                "never_reported": section.empty == Some(SectionEmpty::NeverReported),
            })
        })
        .collect();
    Ok(json!({
        "environments": environments,
        "agents": rows,
        "remote_access": view.access.as_ref().map(access_json),
    }))
}

fn access_json(access: &AccessView) -> Value {
    let problem = access.problem.as_ref().map(|problem| {
        let button = problem.button().map(|(label, button)| match button {
            ProblemButton::GetTailscale => {
                json!({"label": label, "link": agents_page::TAILSCALE_DOWNLOAD})
            }
            ProblemButton::AdminConsole(link) => json!({"label": label, "link": link}),
            ProblemButton::CheckAgain => json!({"label": label, "action": "check_again"}),
            ProblemButton::UsePort(port) => {
                json!({"label": label, "action": "use_port", "port": port})
            }
        });
        json!({"line": problem.line(), "tone": tone(problem.tone()), "button": button})
    });
    let connect = access.connect.as_ref().map(|row| {
        json!({
            "on": row.on,
            "enabled": row.switch_enabled(),
            "line": row.line(),
            "tone": tone(row.tone()),
            "address": row.address,
            "certificate": row.certificate_line(),
        })
    });
    json!({
        "on": access.switch_on(),
        "enabled": access.switch_enabled(),
        "reading": access.reading,
        "address": access.address,
        "problem": problem,
        "no_remote_agents": access.no_remote_agents,
        "connect": connect,
        "help": ACCESS_HELP,
        "connect_help": CONNECT_HELP,
    })
}

// ---- The page of one agent. ----

fn see_kind(kind: SeeKind) -> &'static str {
    match kind {
        SeeKind::Only => "only",
        SeeKind::Never => "never",
        SeeKind::AlwaysAsk => "always_ask",
    }
}

fn mark(outcome: &LogOutcome) -> &'static str {
    match outcome {
        LogOutcome::WaitsForYou => "waits",
        outcome if outcome.denied() => "denied",
        LogOutcome::AllowedByBouncer => "allowed_bouncer",
        _ => "allowed",
    }
}

/// The page of one agent: an agent of this Mac with what it can see, its programs, its
/// note, and its token; an agent of another Mac only shows.
fn agent_page(app: &mut DesktopApp, agent: &AgentRef) -> Answer {
    let summaries = app.owner_ui.session.agents().map_err(model_error)?;
    refresh(app);
    let (now, offset) = now_offset();
    let facts = match agent {
        AgentRef::Local(id) => page::read_facts(app, *id),
        AgentRef::Other { .. } => None,
    };
    let data = &app.ui.bouncer.data;
    let found = AgentPage::of(data, agent, facts.as_ref(), now, offset)
        .ok_or_else(|| fail("not_found", "The agent is gone."))?;
    let line = data.agent(agent);
    let local = match agent {
        AgentRef::Local(id) => summaries.iter().find(|summary| summary.id == *id),
        AgentRef::Other { .. } => None,
    };
    let note = facts
        .as_ref()
        .map_or_else(|| page::other_note(app, agent), |facts| facts.note.clone());
    let editable = facts.is_some() && !found.disconnected;
    Ok(json!({
        "key": agent_key(agent),
        "id": local.map(|summary| summary.id),
        "name": found.name,
        "client": client(&found.name),
        "remote": found.remote,
        "env_name": found.env_name,
        "this_mac": matches!(agent, AgentRef::Local(_)),
        "line": found.line,
        "help": found.help,
        "tiles": found.tiles.iter().map(|tile| json!({
            "label": tile.label,
            "value": tile.value,
            "share": tile.share,
        })).collect::<Vec<_>>(),
        "runs": found.runs.iter().map(|run| json!({
            "at": run.at,
            "first": run.first,
            "mono": run.mono,
            "second": run.second,
            "mark": mark(&run.outcome),
        })).collect::<Vec<_>>(),
        "can_see": found.can_see.as_ref().map(|see| json!({
            "all": see.all,
            "nothing": see.nothing(),
            "rows": see.rows.iter().map(|row| json!({
                "item": row.item,
                "name": row.name,
                "kind": see_kind(row.kind),
            })).collect::<Vec<_>>(),
        })),
        "programs": found.programs.iter().map(|program| json!({
            "id": program.id,
            "path": program.path,
            "command": program.command,
            "project": program.project,
        })).collect::<Vec<_>>(),
        "projects": line.map(|line| line.projects.clone()).unwrap_or_default(),
        "connected_at": local.map(|summary| summary.created_at).or_else(|| line.and_then(|line| line.connected_at)),
        "last_active": line.and_then(|line| line.last_active),
        "disconnected": found.disconnected,
        "token_expired": found.token_expired,
        "token_end": facts.as_ref().and_then(|facts| facts.token_end),
        "token_lifetime_days": app.owner_ui.session.token_lifetime_days().ok(),
        "note": note,
        "editable": editable,
        // A remote agent connects by itself: no token to rotate here.
        "can_rotate": editable && !found.remote,
    }))
}

/// The note for the bouncer: a hint, not a limit (ADR 0025 §3f). It moves no
/// authority, so it needs no owner check.
fn save_note(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    app.owner_ui
        .session
        .set_agent_note(id, request.str("note"))
        .map_err(model_error)?;
    app.set_ok("The note is saved.");
    Ok(state(app))
}

/// Remove a row of what the agent can see: a listed item goes at once, "Never" and
/// "Always ask" give authority back after the owner check.
fn remove_exception(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    let item = request.u64("item")?;
    let kind = match request.str("kind") {
        "only" => SeeKind::Only,
        "never" => SeeKind::Never,
        "always_ask" => SeeKind::AlwaysAsk,
        _ => return Err(fail("invalid_input", "The call needs a kind.")),
    };
    page::remove_see(app, None, id, item, kind);
    Ok(state(app))
}

/// Forget a program that the owner allowed for the captures of the agent. It takes
/// authority away: no owner check.
fn forget_program(app: &mut DesktopApp, request: &Request) -> Answer {
    let agent = request.u64("id")?;
    let id = request.u64("program")?;
    match app
        .owner_ui
        .session
        .with_vault(|vault| vault.forget_program(agent, id))
    {
        Some(Ok(true)) => {
            app.set_ok("Forgotten. Its next capture asks you again.");
            Ok(state(app))
        }
        None => Err(fail("locked", "The vault is locked.")),
        _ => Err(fail("not_found", "The program was not forgotten.")),
    }
}

/// The credentials that the agent may see now (listed); empty when it sees all names.
fn listed(app: &DesktopApp, id: u64) -> BTreeSet<u64> {
    app.owner_ui
        .session
        .with_vault(|vault| vault.visible_items_for_agent(id))
        .and_then(Result::ok)
        .flatten()
        .unwrap_or_default()
}

/// "Choose Credentials…": the active credentials, and which ones the agent sees.
fn choices(app: &mut DesktopApp, id: u64) -> Answer {
    let session = &app.owner_ui.session;
    let items = session.search("").map_err(model_error)?;
    let archived = session.archived().map_err(model_error)?;
    let chosen = listed(app, id);
    let items: Vec<Value> = items
        .iter()
        .filter(|item| !archived.contains_key(&item.id))
        .map(|item| {
            json!({
                "id": item.id,
                "name": item.name,
                "kind": kind_name(item.kind),
                "service": item.service,
                "chosen": chosen.contains(&item.id),
            })
        })
        .collect();
    Ok(json!({"items": items}))
}

/// Save the choice: the removed credentials go at once; the added ones give access, so
/// the owner check comes first (`OwnerRequest::ChooseAgentItems`), as in the egui sheet.
fn choose(app: &mut DesktopApp, request: &Request) -> Answer {
    let agent_id = request.u64("id")?;
    let chosen: BTreeSet<u64> = request
        .get("chosen")
        .as_array()
        .ok_or_else(|| fail("invalid_input", "The call needs `chosen`."))?
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    let name = page::agent_name(app, agent_id);
    let (add, remove) = page::choose_changes(&Choosing {
        agent_id,
        before: listed(app, agent_id),
        chosen,
        search: String::new(),
    });
    for item in &remove {
        app.owner_ui
            .session
            .remove_listed_item(agent_id, *item)
            .map_err(model_error)?;
    }
    if add.is_empty() {
        app.sync_remote_catalog();
        app.set_ok(if remove.is_empty() {
            "Nothing changed.".to_owned()
        } else {
            format!("{name} no longer sees the removed credentials.")
        });
    } else {
        app.ask_owner(
            OwnerRequest::ChooseAgentItems {
                agent_id,
                agent_name: name,
                add,
            },
            None,
        );
    }
    Ok(state(app))
}

/// "Disconnect…": the token stops working; a remote agent is revoked on the node too.
/// It takes authority away, so it needs no owner check.
fn disconnect(app: &mut DesktopApp, id: u64) -> Answer {
    let remote = app
        .owner_ui
        .session
        .with_vault(|vault| vault.cloud_agent_ids())
        .and_then(Result::ok)
        .is_some_and(|ids| ids.contains(&id));
    let name = page::agent_name(app, id);
    if page::disconnect_agent(app, id, &name, remote) {
        Ok(state(app))
    } else {
        Err(fail("unavailable", app.status_text.clone()))
    }
}

/// The status line of an action that failed in the backend (`set_err` after the status
/// `seq`), as an error.
fn checked(app: &DesktopApp, seq: u64) -> Answer {
    if app.status_seq != seq && app.status_kind == StatusKind::Error {
        Err(fail("unavailable", app.status_text.clone()))
    } else {
        Ok(state(app))
    }
}

// ---- Connecting an agent and its token. ----

/// "Connect an Agent": register the agent (or take the connected agent of that name)
/// and ask for the one owner check that gives the token.
fn connect(app: &mut DesktopApp, request: &Request) -> Answer {
    let host = match request.str("host") {
        "claude" => ConnectHost::Claude,
        "codex" => ConnectHost::Codex,
        "t3" => ConnectHost::T3,
        "other" => ConnectHost::Other,
        _ => return Err(fail("invalid_input", "Choose a client.")),
    };
    let seq = app.status_seq;
    agent_onboarding::connect(app, None, host, request.str("name"));
    checked(app, seq)
}

/// "Rotate Token…" (egui: "Reconnect with a New Token…"): a new token after the owner
/// check; the old one stops working.
fn rotate(app: &mut DesktopApp, id: u64) -> Answer {
    let name = page::agent_name(app, id);
    let seq = app.status_seq;
    agent_onboarding::connect(app, None, ConnectHost::guess(&name), &name);
    checked(app, seq)
}

fn no_token() -> (&'static str, String) {
    fail(
        "not_found",
        "No new token waits. Apassy shows a token one time.",
    )
}

/// The new token, its MCP configuration, and the start of the host: shown one time.
fn token(app: &mut DesktopApp) -> Answer {
    let host = page::prepare_fresh_token(app, &context()).ok_or_else(no_token)?;
    let fresh = app.owner_ui.fresh_token.as_ref().ok_or_else(no_token)?;
    let token = Zeroizing::new(fresh.token.expose().to_owned());
    Ok(json!({
        "agent_name": fresh.agent_name,
        "rotated": fresh.rotated,
        "host": host_id(host),
        "token": token.as_str(),
        "config": page::mcp_config(&token).as_str(),
        "launch_command": host.setup().map(agent_onboarding::launch_command),
    }))
}

/// The save of the host settings, and whether the agent used the new token yet (its
/// newest use is after the token's issue). A saved setting proves no connection.
fn token_status(app: &mut DesktopApp) -> Answer {
    let host = page::prepare_fresh_token(app, &context()).ok_or_else(no_token)?;
    let name = app
        .owner_ui
        .fresh_token
        .as_ref()
        .map(|fresh| fresh.agent_name.clone())
        .unwrap_or_default();
    let agents = app.owner_ui.session.agents().map_err(model_error)?;
    let agent = agents
        .iter()
        .filter(|agent| !agent.revoked && agent.name == name)
        .max_by_key(|agent| {
            (
                Some(agent.id) == app.owner_ui.selected_agent,
                agent.token_issued_at,
            )
        });
    refresh(app);
    let used = agent.is_some_and(|agent| {
        app.ui
            .bouncer
            .data
            .agent(&AgentRef::Local(agent.id))
            .and_then(|line| line.last_active)
            .is_some_and(|at| at >= agent.token_issued_at)
    });
    let setup = &app.ui.agent_setup;
    Ok(json!({
        "host": host_id(host),
        "setup_host": Host::from_index(app.ui.setup_host).id(),
        "busy": setup.busy(),
        "saved": setup.result.as_ref().is_some_and(Result::is_ok),
        "error": setup.result.as_ref().and_then(|result| result.as_ref().err()),
        "first_use": used,
    }))
}

/// Copy the token or the MCP configuration (it holds the token) through the backend's
/// clipboard, which clears it after 30 seconds.
fn copy_token(app: &mut DesktopApp, what: &str) -> Answer {
    let fresh = app.owner_ui.fresh_token.as_ref().ok_or_else(no_token)?;
    let value = match what {
        "token" => Zeroizing::new(fresh.token.expose().to_owned()),
        "config" => page::mcp_config(fresh.token.expose()),
        _ => {
            return Err(fail(
                "invalid_input",
                "Copy the token or the configuration.",
            ));
        }
    };
    if !clipboard::supported() {
        return Err(fail("unavailable", clipboard::unsupported_note()));
    }
    let epoch = app
        .owner_ui
        .session
        .epoch()
        .ok_or_else(|| fail("locked", "The vault is locked."))?;
    app.owner
        .clipboard
        .copy_secret(value, epoch, std::time::Instant::now())
        .map_err(|error| fail("unavailable", error.message()))?;
    app.set_ok("Copied. Clears in 30 seconds if the clipboard still holds Apassy's copy.");
    Ok(state(app))
}

/// Save the host settings again, for Claude Code or Codex ("Connect …" of the sheet).
fn setup_again(app: &mut DesktopApp, host: &str) -> Answer {
    let host = match host {
        "claude" => Host::Claude,
        "codex" => Host::Codex,
        _ => return Err(fail("invalid_input", "Choose Claude Code or Codex.")),
    };
    let fresh = app.owner_ui.fresh_token.as_ref().ok_or_else(no_token)?;
    let token = Zeroizing::new(fresh.token.expose().to_owned());
    app.ui.setup_host = host.index();
    app.ui.agent_setup.start(host, &token, &context());
    Ok(state(app))
}

/// The owner closed the token sheet: Apassy forgets the token.
fn token_done(app: &mut DesktopApp) -> Answer {
    let host = page::prepare_fresh_token(app, &context()).ok_or_else(no_token)?;
    let saved = app
        .ui
        .agent_setup
        .result
        .as_ref()
        .is_some_and(Result::is_ok);
    page::dismiss_fresh_token(app, saved || host == ConnectHost::Other);
    Ok(state(app))
}

// ---- Remote access. ----

fn with_node(app: &DesktopApp) -> Result<(), (&'static str, String)> {
    app.cloud_node()
        .map(|_| ())
        .ok_or_else(|| fail("unavailable", "This build of Apassy has no remote access."))
}

/// The remote access switch: on asks for the owner check (Touch ID), off needs nothing.
fn remote_access(app: &mut DesktopApp, request: &Request) -> Answer {
    with_node(app)?;
    if request.bool("on") {
        app.ask_remote_access_on(None);
    } else {
        app.remote_access_off();
        app.node_changed();
    }
    Ok(state(app))
}

/// The "Apassy Connect" switch: no owner check either way.
fn connect_route(app: &mut DesktopApp, request: &Request) -> Answer {
    with_node(app)?;
    app.set_connect_route(request.bool("on"));
    Ok(state(app))
}

/// The button of a problem that the backend handles: "Check Again", "Use Port …".
/// The pages of Tailscale open in the window (`link`).
fn access_fix(app: &mut DesktopApp, request: &Request) -> Answer {
    with_node(app)?;
    match request.str("action") {
        "check_again" => app.check_remote_access_again(),
        "use_port" => {
            let port = u16::try_from(request.u64("port")?)
                .map_err(|_| fail("invalid_input", "The port is not valid."))?;
            app.use_funnel_port(port);
        }
        _ => return Err(fail("invalid_input", "Apassy does not know this fix.")),
    }
    Ok(state(app))
}

// ---- Activity (egui: Bouncer › Logs). ----

fn event_json(event: &LogEvent) -> Value {
    json!({
        "key": event.key().to_string(),
        "at": event.at,
        "env_name": event.env_name,
        "this_mac": event.env == DeviceScope::ThisMac,
        "agent": event.agent,
        "remote_agent": event.remote_agent,
        "kind": event.kind.label(),
        "connection": event.kind.is_connection(),
        "run": event.kind == LogKind::Run,
        "credential": event.credential,
        "production": event.production,
        "project": event.project,
        "outcome": event.outcome.text(),
        "mark": if event.kind.is_connection() { "neutral" } else { mark(&event.outcome) },
        "denied": event.outcome.denied(),
        "relay_run": event.relay_run,
        "command": event.command,
    })
}

/// Every run, connect, disconnect, and change of remote access of every Mac of the
/// vault, newest first.
fn activity(app: &mut DesktopApp) -> Answer {
    app.owner_ui.session.agents().map_err(model_error)?;
    refresh(app);
    let data = &app.ui.bouncer.data;
    let events = bouncer::filter_events(
        &data.events,
        &ActivityScope::default(),
        &LogFilter::default(),
    );
    Ok(json!({
        "events": events.into_iter().map(event_json).collect::<Vec<_>>(),
        "more": data.more_events,
    }))
}

/// The proxied requests of one cloud run of this Mac: time, method, host, and status,
/// never a path, a header, a body, or a value.
fn proxied_requests(app: &DesktopApp, relay_run: u64) -> Value {
    let rows: Vec<Value> = bouncer_load::proxied_requests(app, relay_run)
        .iter()
        .map(|row| {
            json!({
                "at": row.at,
                "method": row.method,
                "host": row.host,
                "result": row.result,
                "refused": row.refused,
            })
        })
        .collect();
    json!({"requests": rows})
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::{PASS, call, unlocked_app};
    use crate::broker::approvals::OwnerCheck;

    fn ok(answer: &serde_json::Value) -> &serde_json::Value {
        assert_eq!(answer["ok"], true, "{answer}");
        &answer["result"]
    }

    /// Connect a new agent through the calls: the owner check, then the token.
    fn connected(app: &mut crate::desktop::DesktopApp, host: &str, name: &str) -> String {
        let asked = call(
            app,
            json!({"method": "agent_connect", "host": host, "name": name}),
        );
        assert!(!ok(&asked)["owner_check"].is_null(), "{asked}");
        assert!(
            app.owner_ui.fresh_token.is_none(),
            "no token before the check"
        );
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("owner check");
        let token = call(app, json!({"method": "agent_token"}));
        ok(&token)["token"].as_str().expect("token").to_owned()
    }

    #[test]
    fn connect_shows_the_token_once_and_only_in_its_own_answer() {
        let (mut app, _dir) = unlocked_app();
        let token = connected(&mut app, "other", "CI on GitHub");
        assert!(token.starts_with("apassy_agt_"));

        let state = call(&mut app, json!({"method": "state"}));
        let fresh = &state["result"]["areas"]["agents"]["fresh"];
        assert_eq!(fresh["agent_name"], "CI on GitHub", "{state}");
        let listed = call(&mut app, json!({"method": "agents"}));
        let key = ok(&listed)["agents"][0]["key"]
            .as_str()
            .expect("key")
            .to_owned();
        assert_eq!(ok(&listed)["agents"][0]["client"], "other");
        let page = call(&mut app, json!({"method": "agent", "key": key}));
        assert_eq!(ok(&page)["name"], "CI on GitHub");
        assert_eq!(ok(&page)["editable"], true);
        let status = call(&mut app, json!({"method": "agent_token_status"}));
        assert_eq!(ok(&status)["host"], "other");
        assert_eq!(ok(&status)["first_use"], false);
        let activity = call(&mut app, json!({"method": "agents_activity"}));
        for answer in [&state, &listed, &page, &status, &activity] {
            assert!(!answer.to_string().contains(&token), "{answer}");
        }

        let done = call(&mut app, json!({"method": "agent_token_done"}));
        assert!(ok(&done)["areas"]["agents"]["fresh"].is_null());
        assert!(app.owner_ui.fresh_token.is_none());
        let again = call(&mut app, json!({"method": "agent_token"}));
        assert_eq!(again["error"]["code"], "not_found", "{again}");
    }

    #[test]
    fn note_choice_and_disconnect_of_an_agent() {
        let (mut app, _dir) = unlocked_app();
        let added = call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Stripe", "secret": "sk_test_agents_1"}),
        );
        let item = ok(&added)["id"].as_u64().expect("id");
        connected(&mut app, "codex", "");
        call(&mut app, json!({"method": "agent_token_done"}));
        let id = app.owner_ui.session.agents().unwrap()[0].id;

        let saved = call(
            &mut app,
            json!({"method": "agent_note", "id": id, "note": "Only the Stripe test key."}),
        );
        ok(&saved);
        let key = json!(["local", id.to_string()]).to_string();
        let page = call(&mut app, json!({"method": "agent", "key": key}));
        assert_eq!(ok(&page)["note"], "Only the Stripe test key.");
        assert_eq!(ok(&page)["client"], "codex");
        assert_eq!(ok(&page)["can_rotate"], true);

        // A new agent sees every name; choosing one credential removes the others at
        // once and adds this one with the owner check.
        let choices = call(&mut app, json!({"method": "agent_choices", "id": id}));
        assert_eq!(ok(&choices)["items"][0]["name"], "Stripe");
        let chosen = call(
            &mut app,
            json!({"method": "agent_choose", "id": id, "chosen": [item]}),
        );
        assert!(!ok(&chosen)["owner_check"].is_null(), "{chosen}");
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("owner check");
        let choices = call(&mut app, json!({"method": "agent_choices", "id": id}));
        assert_eq!(ok(&choices)["items"][0]["chosen"], true, "{choices}");

        // Rotation asks for the owner check before any token.
        let rotated = call(&mut app, json!({"method": "agent_rotate", "id": id}));
        assert!(!ok(&rotated)["owner_check"].is_null(), "{rotated}");
        call(&mut app, json!({"method": "owner_check_cancel"}));
        assert!(app.owner_ui.fresh_token.is_none());

        let gone = call(&mut app, json!({"method": "agent_disconnect", "id": id}));
        ok(&gone);
        assert!(app.owner_ui.session.agents().unwrap()[0].revoked);
        let page = call(&mut app, json!({"method": "agent", "key": key}));
        assert_eq!(ok(&page)["disconnected"], true);
        assert_eq!(ok(&page)["editable"], false);
        for answer in [&page, &choices] {
            assert!(!answer.to_string().contains("sk_test_agents_1"));
        }
    }

    #[test]
    fn the_calls_refuse_while_locked_and_a_lock_hides_the_token() {
        let (mut app, _dir) = unlocked_app();
        connected(&mut app, "other", "");
        call(&mut app, json!({"method": "lock"}));
        for method in ["agents", "agent_token", "agents_activity", "agent_connect"] {
            let refused = call(&mut app, json!({"method": method}));
            assert_eq!(refused["error"]["code"], "locked", "{method}: {refused}");
        }
        super::tick(&mut app, &eframe::egui::Context::default());
        assert!(app.owner_ui.fresh_token.is_none());
        let state = call(&mut app, json!({"method": "state"}));
        assert!(state["result"]["areas"]["agents"].is_null());
        let unknown = call(&mut app, json!({"method": "agent", "key": "nope"}));
        assert_eq!(unknown["ok"], false);
    }

    #[test]
    fn remote_access_needs_a_node_and_bad_input_is_refused() {
        let (mut app, _dir) = unlocked_app();
        let refused = call(
            &mut app,
            json!({"method": "agents_remote_access", "on": true}),
        );
        assert_eq!(refused["error"]["code"], "unavailable", "{refused}");
        let listed = call(&mut app, json!({"method": "agents"}));
        assert!(ok(&listed)["remote_access"].is_null());
        let bad = call(&mut app, json!({"method": "agent_connect", "host": "nope"}));
        assert_eq!(bad["error"]["code"], "invalid_input");
        let bad = call(
            &mut app,
            json!({"method": "agent", "key": "[\"local\",\"x\"]"}),
        );
        assert_eq!(bad["error"]["code"], "invalid_input");
    }
}
