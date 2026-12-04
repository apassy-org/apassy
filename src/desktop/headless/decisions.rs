//! Decisions: what waits for the owner, the answers, History and the week, and the
//! floating question window (`ui::decisions*`, `ui::mail_tasks`, `question_window`).
//!
//! The answers reuse the egui paths: `ui::decisions::apply` (and `apply_remote`) for a
//! question, `apply_request` and `decisions_credential::apply_*` for a credential request
//! (ADR 0049), `apply_suggestion`, the node's connect calls, the access request calls, and
//! the mail task review. A guarded answer opens the owner check (`DesktopApp::ask_owner`);
//! the window answers with `state`. An owner check of the question window has
//! `question: true` in `state.owner_check`: the window shows it itself.
//!
//! Each decision has a string id, `KIND:NUMBER` (`run:12`, `remote:3`, `request:4`,
//! `remote_request:2`, `suggestion:7`, `access:5`, `legacy:1`, `mail:ID`,
//! `connect:ID`). A past decision of History has its event key as a string. No answer
//! has a secret value: a paste and typed field values come in with `Request::secret`
//! and are erased after the answer.

use std::cell::RefCell;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use eframe::egui;
use serde_json::{Value, json};

use super::{Answer, Request, fail, state};
use crate::broker::approvals::{AnswerKind, PendingRun, shown_path};
use crate::broker::mail_tasks::MailTaskState;
use crate::desktop::DesktopApp;
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::ui::bouncer::{self, DeviceScope, LogSource};
use crate::desktop::ui::decisions::{self as ui, Key, Primary, RequestAnswer, SuggestionAnswer};
use crate::desktop::ui::decisions_bouncer::{self as cards, HistoryFilter, HistoryView};
use crate::desktop::ui::decisions_credential::{self as credential, Owner};
use crate::desktop::ui::{bouncer_load, decisions_activity, decisions_past, mail_tasks};
use crate::questions::RemoteQuestion;
use crate::vault::Environment;

thread_local! {
    /// The context of the backend thread: the answers repaint it, so the window wakes
    /// when a check or a send ends. `tick` sets it; a test runs without one.
    static CTX: RefCell<Option<egui::Context>> = const { RefCell::new(None) };
    /// The last click on a notification of Decisions: its number and its decision.
    static ROUTE: RefCell<(u64, Option<String>)> = const { RefCell::new((0, None)) };
}

fn ctx() -> egui::Context {
    CTX.with(|cell| cell.borrow().clone()).unwrap_or_default()
}

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    let run = |app: &mut DesktopApp, step: fn(&mut DesktopApp, &Request) -> Answer| {
        if app.owner_ui.session.is_locked() {
            return Err(fail("locked", "The vault is locked."));
        }
        step(app, request)
    };
    Some(match method {
        "decisions" => run(app, list),
        "decision_answer" => run(app, answer_question),
        "decision_connect" => run(app, connect),
        "decision_access" => run(app, access),
        "decision_legacy" => run(app, legacy),
        "decision_request" => run(app, credential_request),
        "decision_request_detect" => run(app, detect),
        "decision_suggestion" => run(app, suggestion),
        "decision_mail_task" => run(app, mail_task),
        "decision_past" => run(app, past),
        "decision_past_act" => run(app, past_act),
        _ => return None,
    })
}

/// What Decisions adds to `state`: the red count of the sidebar, the questions that
/// expired unseen, the question of the floating window, and the last notification click.
pub(super) fn summary(app: &DesktopApp) -> Value {
    let session = &app.owner_ui.session;
    if !session.has_file() || session.is_locked() {
        return Value::Null;
    }
    let pending = pending(app);
    let remote = ui::remote_waiting(app);
    let badge = ui::badge_count(app, &pending) + bouncer_load::pending_connects(app).len();
    let mut stamp = std::collections::hash_map::DefaultHasher::new();
    pending
        .iter()
        .map(|run| run.id)
        .for_each(|id| id.hash(&mut stamp));
    remote
        .iter()
        .map(|r| r.question.id)
        .for_each(|id| id.hash(&mut stamp));
    badge.hash(&mut stamp);
    let question = ui::window_head(app)
        .map(|(key, count, check)| json!({"id": key_id(key), "count": count, "check": check}));
    let (seq, route) = ROUTE.with(|cell| cell.borrow().clone());
    json!({
        "badge": badge,
        "missed": ui::missed_count(app),
        "stamp": format!("{:x}", stamp.finish()),
        "question": question,
        "route": {"seq": seq, "id": route},
    })
}

/// The polls that the egui views of Decisions ran while they drew: the notification
/// click, and the floating question window (`ui::decisions::floating_prompt`).
pub(super) fn tick(app: &mut DesktopApp, ctx: &egui::Context) {
    CTX.with(|cell| {
        if cell.borrow().is_none() {
            *cell.borrow_mut() = Some(ctx.clone());
        }
    });
    route(app);
    if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
        return;
    }
    ui::window_tick(app, ctx);
    // Values typed for a request of another Mac wait only for the owner check of their
    // save (`send_remote_credential` takes them); without it they are erased.
    let saving =
        app.owner.check.as_ref().is_some_and(|dialog| {
            matches!(dialog.request, OwnerRequest::SaveRemoteCredential { .. })
        });
    if !saving {
        app.ui.decisions.fields.keep_only(None);
    }
}

// ---- Ids. ----

/// A decision by its id.
enum Target {
    Key(Key),
    Connect(String),
    MailTask(String),
}

fn target(id: &str) -> Result<Target, (&'static str, String)> {
    let wrong = || fail("invalid_input", "The call needs the id of a decision.");
    let (kind, rest) = id.split_once(':').ok_or_else(wrong)?;
    let number = || rest.parse::<u64>().map_err(|_| wrong());
    Ok(Target::Key(match kind {
        "run" => Key::Run(number()?),
        "remote" => Key::Remote(number()?),
        "request" => Key::Request(number()?),
        "remote_request" => Key::RemoteCredential(number()?),
        "suggestion" => Key::Suggestion(number()?),
        "access" => Key::Access(number()?),
        "legacy" => Key::LegacyAccess(number()?),
        "connect" if !rest.is_empty() => return Ok(Target::Connect(rest.to_owned())),
        "mail" if !rest.is_empty() => return Ok(Target::MailTask(rest.to_owned())),
        _ => return Err(wrong()),
    }))
}

fn key_id(key: Key) -> String {
    match key {
        Key::Run(id) => format!("run:{id}"),
        Key::Remote(id) => format!("remote:{id}"),
        Key::Request(id) => format!("request:{id}"),
        Key::RemoteCredential(id) => format!("remote_request:{id}"),
        Key::Suggestion(id) => format!("suggestion:{id}"),
        Key::Access(id) => format!("access:{id}"),
        Key::LegacyAccess(id) => format!("legacy:{id}"),
        // The window never shows a connect request by its stamp.
        Key::Connect(stamp) => format!("connect-stamp:{stamp}"),
    }
}

fn gone() -> (&'static str, String) {
    fail("not_found", "This decision no longer waits.")
}

fn pending(app: &DesktopApp) -> Vec<PendingRun> {
    app.approvals()
        .map(|queue| queue.pending())
        .unwrap_or_default()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn millis(left: Duration) -> u64 {
    u64::try_from(left.as_millis()).unwrap_or(u64::MAX)
}

// ---- The list. ----

/// Everything that waits, History, and the week. `filter`, `agent`, `device`, and
/// `project` set the scope of History (the scope of the Bouncer pages) when present;
/// `seen` says that the owner looks at Decisions (ALERT-01).
fn list(app: &mut DesktopApp, request: &Request) -> Answer {
    set_scope(app, request);
    if request.bool("seen")
        && let Some(center) = &app.owner.notifications
    {
        center.decisions_seen();
    }
    let pending = pending(app);
    // The one clock of the Bouncer cache for every area of the window.
    bouncer_load::refresh_at(app, super::clock(), &pending);
    let open = ui::open(app, &pending);
    let now = unix_now();
    let this_mac = this_mac_name(app);
    let mut waiting: Vec<Value> = open
        .connects
        .iter()
        .map(|connect| {
            json!({
                "id": format!("connect:{}", connect.id),
                "kind": "connect",
                "agent": connect.name,
                "remote_agent": true,
                "title": format!("{} wants to connect", connect.name),
                "subtitle": this_mac,
                "left_ms": connect.expires_at.saturating_sub(now) * 1000,
                "connect": {
                    "code": connect.code,
                    "returns_to": connect.returns_to,
                    "local": connect.local,
                    "warning": crate::questions::envelope::LOCAL_CONNECT_WARNING,
                    "mac": this_mac,
                },
            })
        })
        .collect();
    for current in &open.waiting {
        waiting.push(question(app, &current.run, current.left, None, &this_mac));
    }
    for remote in &open.remote {
        let run = remote.question.question.run.clone();
        waiting.push(question(
            app,
            &run,
            remote.left,
            Some(&remote.question),
            &this_mac,
        ));
    }
    waiting.extend(mail_tasks_rows(app));
    // Only a request that still waits, as the badge counts it (`ui::badge_count`): one
    // that a later answer, a revoke, or the clock ended leaves the list at once, before
    // the access worker writes its end.
    let access: Vec<Value> = open
        .access
        .iter()
        .filter(|r| {
            r.state == "open"
                && app
                    .owner_ui
                    .session
                    .with_vault(|v| v.access_record_live(r))
                    .unwrap_or(false)
        })
        .map(|r| access_row(app, r))
        .collect();
    let legacy: Vec<Value> = open.legacy_access.iter().map(legacy_row).collect();
    let mut requests: Vec<Value> = open
        .requests
        .iter()
        .map(|request| request_row(app, request))
        .collect();
    requests.extend(open.remote_credentials.iter().map(|remote| {
        let card = &remote.card.card;
        json!({
            "id": format!("remote_request:{}", remote.id),
            "kind": "request",
            "agent": card.agent.name,
            "title": card.name,
            "subtitle": credential::remote_subtitle(remote),
            "left_ms": remote.expires_at().saturating_sub(now) * 1000,
            "request": {
                "headline": format!("{} asks for a {}", card.agent.name, card.name),
                "project": if card.project.is_empty() { "No project" } else { card.project.as_str() },
                "asker": shown_path(remote.asker(), 40),
                "purpose": card.purpose,
                "where_to_get": card.where_to_get,
                "domains": ui::where_domains(&card.where_to_get),
                "folder": null,
                "remote": true,
                "fields": card.fields.iter().map(|field| json!({
                    "name": field.name,
                    "env_name": field.env_name,
                    "secret": field.secret,
                })).collect::<Vec<_>>(),
                "note": remote.sent,
                "sent": remote.sent.is_some(),
            },
        })
    }));
    let suggestions: Vec<Value> = open
        .suggestions
        .iter()
        .map(|(correction, item)| suggestion_row(app, correction, item))
        .collect();
    let questions = app
        .owner
        .questions
        .as_ref()
        .map(|questions| questions.view());
    let receive_problem = questions
        .as_ref()
        .and_then(|view| view.receive_problem.clone());
    let answered = questions
        .as_ref()
        .map(|view| ui::answered_lines(view, now))
        .unwrap_or_default();
    let notifications_off = app.owner.notifications.as_ref().and_then(|center| {
        let view = center.view();
        (!view.channel.can_deliver()).then(|| view.channel.summary())
    });
    let activity = decisions_activity::load(app);
    let scope = &app.ui.activity_scope;
    let week = activity.week(&scope.device).unwrap_or_default();
    let mut environments: Vec<Value> = activity
        .weeks
        .iter()
        .filter(|week| week.source.in_scope(&scope.device))
        .map(|week| {
            json!({
                "name": week.source.name(),
                "counts": week.counts.map_or_else(
                    || "No counts".to_owned(),
                    |counts| format!("{} by you · {} automatic", counts.by_you, counts.automatic),
                ),
                "note": null,
            })
        })
        .collect();
    if scope.device == DeviceScope::All {
        environments.extend(
            activity
                .unavailable
                .iter()
                .map(|mac| json!({"name": mac.name, "counts": "No counts", "note": mac.note})),
        );
    }
    let top_agents: Vec<Value> = activity
        .top_agents(&scope.device)
        .into_iter()
        .map(|agent| json!({"name": agent.name, "uses": agent.uses, "source": agent.source.name()}))
        .collect();
    Ok(json!({
        "subtitle": activity.week(&scope.device).map(|counts| counts.line()).unwrap_or_default(),
        "receive_problem": receive_problem,
        "answered": answered,
        "notifications_off": notifications_off,
        "waiting": waiting,
        "access": access,
        "legacy": legacy,
        "requests": requests,
        "suggestions": suggestions,
        "week": {
            "by_you": week.by_you,
            "automatic": week.automatic,
            "environments": environments,
            "top_agents": top_agents,
            "first_run": !app.ui.bouncer.data.has_agents,
            "notes": activity.feed_notes(&scope.device),
        },
        "history": history(app, now),
        "scope": scope_json(app),
    }))
}

/// History in the scope and its filters, by day, newest first.
fn history(app: &DesktopApp, now: u64) -> Value {
    let offset = bouncer::local_offset(now);
    let state = cards::State {
        filter: app.ui.decision_history.filter,
        agent: app.ui.decision_history.agent.clone(),
        selected: None,
    };
    let view = HistoryView::of(
        &app.ui.bouncer.data,
        &app.ui.activity_scope,
        &state,
        now,
        offset,
    );
    let groups: Vec<Value> = view
        .groups
        .iter()
        .map(|(title, rows)| {
            json!({
                "title": title,
                "rows": rows.iter().map(|row| json!({
                    "id": row.key.to_string(),
                    "agent": row.agent,
                    "remote_agent": row.remote,
                    "title": row.title,
                    "env_name": row.env_name,
                    "outcome": row.outcome,
                    "denied": row.denied,
                    "meta": row.meta,
                    "reason": row.reason,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "filter": filter_name(state.filter),
        "agent": state.agent,
        "agents": view.agents,
        "none_yet": view.none_yet,
        "groups": groups,
    })
}

fn filter_name(filter: HistoryFilter) -> &'static str {
    match filter {
        HistoryFilter::All => "all",
        HistoryFilter::AskedYou => "asked_you",
        HistoryFilter::Automatic => "automatic",
        HistoryFilter::Denied => "denied",
    }
}

/// The scope of the Bouncer pages: the environment (a Mac, or all) and the project.
fn scope_json(app: &DesktopApp) -> Value {
    let data = &app.ui.bouncer.data;
    let scope = &app.ui.activity_scope;
    json!({
        "device": device_name(&scope.device),
        "project": scope.project,
        "environments": data.environments.iter().map(|env| json!({
            "id": device_name(&env.scope),
            "name": env.name,
            "note": env.note,
        })).collect::<Vec<_>>(),
        "projects": data.projects,
    })
}

fn device_name(device: &DeviceScope) -> String {
    match device {
        DeviceScope::All => "all".to_owned(),
        DeviceScope::ThisMac => "this_mac".to_owned(),
        DeviceScope::Other(id) => format!("other:{id}"),
    }
}

fn set_scope(app: &mut DesktopApp, request: &Request) {
    if let Some(filter) = request.opt_str("filter") {
        app.ui.decision_history.filter = match filter {
            "asked_you" => HistoryFilter::AskedYou,
            "automatic" => HistoryFilter::Automatic,
            "denied" => HistoryFilter::Denied,
            _ => HistoryFilter::All,
        };
    }
    if !request.get("agent").is_null() || request.bool("all_agents") {
        app.ui.decision_history.agent = request.opt_str("agent").map(str::to_owned);
    }
    if let Some(device) = request.opt_str("device") {
        app.ui.activity_scope.device = match device.split_once(':') {
            Some(("other", id)) => DeviceScope::Other(id.to_owned()),
            _ if device == "this_mac" => DeviceScope::ThisMac,
            _ => DeviceScope::All,
        };
    }
    if !request.get("project").is_null() || request.bool("all_projects") {
        app.ui.activity_scope.project = request.opt_str("project").map(str::to_owned);
    }
}

fn this_mac_name(app: &DesktopApp) -> String {
    app.ui
        .bouncer
        .data
        .environment(&DeviceScope::ThisMac)
        .map_or_else(
            || concat!("This ", crate::computer!()).to_owned(),
            |env| env.name.clone(),
        )
}

// ---- Questions. ----

/// A question of this Mac, or of another Mac (`remote`), with everything its detail and
/// its bar show.
fn question(
    app: &mut DesktopApp,
    run: &PendingRun,
    left: Duration,
    remote: Option<&RemoteQuestion>,
    this_mac: &str,
) -> Value {
    let info = &run.question;
    let cloud = ui::is_cloud(run);
    let names = ui::item_names(run);
    let project = ui::project_text(run);
    let mut notes: Vec<Value> = Vec::new();
    let mut note = |text: String, tone: &str| notes.push(json!({"text": text, "tone": tone}));
    match remote {
        Some(remote) => {
            note(
                format!(
                    "Asked on {}. The answer goes there through the relay, end-to-end encrypted.",
                    shown_path(remote.asker(), 40)
                ),
                "accent",
            );
            if let Some(line) = ui::also_on(
                app,
                Key::Remote(remote.id),
                &remote.question.team_id,
                Some(remote.question.asker.uuid.as_str()),
            ) {
                note(line, "plain");
            }
            if let Some(sent) = &remote.sent {
                note(sent.clone(), "good");
            }
        }
        None => {
            if let Some(local) = ui::local_only_note(app, run.id) {
                note(local, "warning");
            } else if let Some(team) = ui::posted_team(app, run.id)
                && let Some(line) = ui::also_on(app, Key::Run(run.id), &team, None)
            {
                note(line, "plain");
            }
        }
    }
    let offers = |kind: AnswerKind| info.valid_answers.contains(&kind);
    let classify = info.classifiable_item().map(|item| {
        let others = info.unconfirmed_after_classification();
        json!({
            "name": item.name,
            "others": others,
            "note": (others > 0).then(|| ui::classification_note(&item.name, others)),
        })
    });
    let primary = if cloud || classify.is_some() {
        None
    } else {
        match (ui::primary(info), ui::primary_label(info)) {
            (Some(Primary::InProject(_)), Some(label)) => {
                Some(json!({"label": label, "answer": "in_project", "production": false}))
            }
            (Some(Primary::Production(_)), Some(label)) => {
                Some(json!({"label": label, "answer": "production", "production": true}))
            }
            _ => None,
        }
    };
    let (id, subtitle) = match remote {
        Some(remote) => (format!("remote:{}", remote.id), ui::remote_subtitle(remote)),
        None if cloud => (
            format!("run:{}", run.id),
            format!("{} · {this_mac}", run.agent),
        ),
        None => (
            format!("run:{}", run.id),
            format!("{} · {project}", run.agent),
        ),
    };
    json!({
        "id": id,
        "kind": "question",
        "agent": run.agent,
        "remote_agent": cloud,
        "title": names,
        "subtitle": subtitle,
        "production": ui::production(run),
        "left_ms": millis(left),
        "question": {
            "headline": ui::question_headline(info),
            "wants": format!("{} wants to use {names}", run.agent),
            "project": project,
            "cloud": cloud,
            "items": info.items.iter().map(|item| json!({
                "name": item.name,
                "production": item.production,
                "unconfirmed": item.unconfirmed,
                "always_ask": item.always_ask,
            })).collect::<Vec<_>>(),
            "variables": if info.items.is_empty() { run.env_names.clone() } else { Vec::new() },
            "action": ui::action_label(info.action),
            "sends_to": ui::command_hosts(&run.command),
            "command": ui::shell_words(&run.command),
            "user_request": (!run.user_request.is_empty()).then_some(&run.user_request),
            "request_source": if run.request_source.is_empty() { "from the agent" } else { run.request_source.as_str() },
            "agent_request": (!run.agent_request.is_empty()).then_some(&run.agent_request),
            "purpose": run.purpose,
            "why": ui::why_beyond_title(run),
            "every_time": ui::asks_every_time(info),
            "notes": notes,
            "answers": {
                "program": !cloud && ui::offers_program(info),
                "primary": primary,
                "classify": if cloud { None } else { classify },
                "never": !cloud && offers(AnswerKind::NeverForAgent),
                "always_ask": !cloud && offers(AnswerKind::AlwaysAskForAgent),
                "disconnect": !cloud && offers(AnswerKind::Disconnect),
            },
            "sent": remote.and_then(|remote| remote.sent.clone()),
        },
    })
}

/// The answer of the owner to a question. `answer`: `deny` (with an optional
/// `comment`), `once`, `program`, `in_project`, `production`, `development`,
/// `mark_production`, `never`, `always_ask`, or `disconnect` (the window confirmed it).
/// `window`: the floating window gave it, so its owner check shows there.
fn answer_question(app: &mut DesktopApp, request: &Request) -> Answer {
    let Target::Key(key @ (Key::Run(_) | Key::Remote(_))) = target(request.str("id"))? else {
        return Err(fail(
            "invalid_input",
            "The call needs the id of a question.",
        ));
    };
    let ctx = ctx();
    let remote = match key {
        Key::Remote(id) => Some(
            ui::remote_waiting(app)
                .into_iter()
                .find(|remote| remote.question.id == id)
                .ok_or_else(gone)?,
        ),
        _ => None,
    };
    let run = match (key, &remote) {
        (Key::Run(id), _) => pending(app)
            .into_iter()
            .find(|run| run.id == id)
            .ok_or_else(gone)?,
        (_, Some(remote)) => remote.question.question.run.clone(),
        _ => return Err(gone()),
    };
    let name = request.str("answer");
    if name == "disconnect" {
        ui::confirm_disconnect(app, key, &run.agent);
        return Ok(state(app));
    }
    let answer = parse_answer(name, request.str("comment"), &run)?;
    if request.bool("window") {
        if !ui::answer_in_window(app, &ctx, key, answer) {
            return Err(fail(
                "not_found",
                "The window shows another question now. Nothing was answered.",
            ));
        }
    } else if let Some(remote) = remote {
        ui::apply_remote(app, &ctx, &remote.question, answer);
    } else {
        ui::apply(app, &ctx, &run, answer);
    }
    Ok(state(app))
}

fn parse_answer(
    name: &str,
    comment: &str,
    run: &PendingRun,
) -> Result<ui::Answer, (&'static str, String)> {
    let no_longer = || fail("not_allowed", "This question no longer offers this answer.");
    Ok(match name {
        "deny" => ui::dismiss_answer(comment),
        "once" => ui::Answer::Once,
        "program" => ui::Answer::Program,
        "in_project" => match ui::primary(&run.question) {
            Some(Primary::InProject(action)) => ui::Answer::InProject(action),
            _ => return Err(no_longer()),
        },
        "production" => match ui::primary(&run.question) {
            Some(Primary::Production(action)) => ui::Answer::Production(action),
            _ => return Err(no_longer()),
        },
        "development" | "mark_production" => {
            let item = run.question.classifiable_item().ok_or_else(no_longer)?;
            let (item_id, name_of) = (item.item_id, item.name.clone());
            if name == "development" {
                ui::Answer::Development {
                    item_id,
                    name: name_of,
                }
            } else {
                ui::Answer::MarkProduction {
                    item_id,
                    name: name_of,
                }
            }
        }
        "never" => ui::Answer::Never,
        "always_ask" => ui::Answer::AlwaysAsk,
        _ => return Err(fail("invalid_input", "Apassy does not know this answer.")),
    })
}

/// A connect request of a remote agent: `allow` opens the owner check for exactly this
/// request and `code`; Deny needs nothing.
fn connect(app: &mut DesktopApp, request: &Request) -> Answer {
    let Target::Connect(id) = target(request.str("id"))? else {
        return Err(fail("invalid_input", "The call needs a connect request."));
    };
    if request.bool("allow") {
        let code = request.str("code");
        match app
            .pending_connects()
            .into_iter()
            .find(|pending| pending.id == id && pending.code == code)
        {
            Some(pending) => app.ask_allow_connect(&pending, Some(&ctx())),
            None => {
                app.set_err("This connect request does not wait any more. Nothing was connected.")
            }
        }
    } else {
        app.deny_connect(&id);
    }
    Ok(state(app))
}

// ---- Access requests. ----

fn access_row(app: &DesktopApp, r: &crate::vault::access_once::AccessRecord) -> Value {
    use crate::questions::access_request::{self as card_words, Choice, Delivery, HostSource};
    let c = &r.card.card;
    let now = unix_now();
    let mut notes: Vec<String> = Vec::new();
    if let Some(questions) = &app.owner.questions {
        let view = questions.view();
        let note = view.access_local_only.get(&r.id).cloned().or_else(|| {
            view.problem.map(|p| {
                format!(
                    concat!(
                        "Review on this ",
                        crate::computer!(),
                        ". Remote publication is unavailable: {}"
                    ),
                    p
                )
            })
        });
        let note = note.or_else(|| {
            (!view.on).then(|| {
                concat!(
                    "Review on this ",
                    crate::computer!(),
                    ". The relay connection is not ready."
                )
                .to_owned()
            })
        });
        notes.extend(note);
    }
    if c.team_id == "local" {
        notes.push(
            concat!(
                "Review on this ",
                crate::computer!(),
                ". Connect an iPhone before creating a request to send there."
            )
            .to_owned(),
        );
    }
    let action = c.action.map_or("Incomplete", |a| match a {
        card_words::Action::Read => "Read",
        card_words::Action::Change => "Change",
        card_words::Action::Deploy => "Deploy",
        card_words::Action::Delete => "Delete",
    });
    let mut facts: Vec<(String, String)> = vec![
        ("Agent ID".to_owned(), c.agent.id.clone()),
        (
            "Item".to_owned(),
            format!(
                "{} / {} · revision {}",
                c.item.local_id, c.item.uuid, c.item.revision
            ),
        ),
        (crate::computer_cap!().to_owned(), c.asker.device.clone()),
        ("Vault".to_owned(), c.vault_id.clone()),
    ];
    match &c.agent.host {
        None => facts.push(("Agent host".to_owned(), "Unknown".to_owned())),
        Some(host) => facts.push((
            if c.agent.host_source == HostSource::AgentClaimed {
                "Agent-reported host (not verified)"
            } else {
                "Connection label (not executable attestation)"
            }
            .to_owned(),
            host.clone(),
        )),
    }
    facts.extend([
        ("Environment".to_owned(), format!("{:?}", c.item.environment)),
        ("Variables".to_owned(), card_words::display_text(&c.item.binding_name)),
        (
            "Delivery".to_owned(),
            if c.item.delivery == Delivery::RealValue {
                "Real value reaches the process. Reviewed destinations do not confine its networking."
            } else {
                "Placeholder restricted to these exact hosts and ports before expiry."
            }
            .to_owned(),
        ),
        (
            "Project".to_owned(),
            c.project.as_ref().map_or("Incomplete", |p| p.label.as_str()).to_owned(),
        ),
    ]);
    if let Some(project) = &c.project {
        facts.push((
            "Project identity".to_owned(),
            card_words::display_text(&project.key),
        ));
    }
    facts.push(("Folder".to_owned(), card_words::display_text(&c.cwd)));
    facts.push(("Action".to_owned(), action.to_owned()));
    if !c.hosts.is_empty() {
        facts.push(("Hosts".to_owned(), c.hosts.join("\n")));
    }
    facts.push(("Expires".to_owned(), crate::vault::format_utc(c.expires_at)));
    let status = app
        .owner_ui
        .session
        .with_vault(|v| v.access_status(c.agent.id.parse().unwrap_or(0), r.id).ok())
        .flatten();
    let receipt = r.receipt.as_ref().map(|receipt| {
        let answered = receipt.device_name.as_ref().map_or_else(
            || "Access request ended without an answer".to_owned(),
            |device| {
                if receipt.device_kind == Some(card_words::DeviceKind::Watch) {
                    format!(
                        "Answered on {}",
                        crate::questions::device_link::watch_label(device)
                    )
                } else {
                    format!("Answered on {device}")
                }
            },
        );
        format!(
            "{answered}. {:?} · Consent history; live permit: {}",
            receipt.outcome,
            status.as_ref().map_or("unavailable", |s| s.permit.as_str())
        )
    });
    let live = status.as_ref().is_some_and(|s| s.state == "open") && now < c.expires_at;
    json!({
        "id": format!("access:{}", r.id),
        "kind": "access",
        "agent": c.agent.name,
        "title": c.item.name,
        "subtitle": format!(
            "{} · {}",
            c.agent.name,
            c.project.as_ref().map_or("No project", |p| p.label.as_str())
        ),
        "production": c.item.environment == card_words::Environment::Production,
        "left_ms": (r.state == "open").then(|| c.expires_at.saturating_sub(now) * 1000),
        "access": {
            "headline": format!("{} asks for {}", c.agent.name, c.item.name),
            "line": format!("{} · Asked on {}", c.vault_name, c.asker.name),
            "notes": notes,
            "facts": facts.into_iter().map(|(label, value)| json!({"label": label, "value": value})).collect::<Vec<_>>(),
            "reason": c.reason,
            "local_review": c.local_review_reason.as_ref().map(|reason| format!("Review access on {}: {reason}", c.asker.name)),
            "receipt": receipt,
            "live": live,
            "allow_once": live && c.valid_answers.contains(&Choice::AllowOnce),
        },
    })
}

/// An access request: `allow_once` and `grant` open the owner check; `deny` acts at once.
fn access(app: &mut DesktopApp, request: &Request) -> Answer {
    let Target::Key(Key::Access(id)) = target(request.str("id"))? else {
        return Err(fail("invalid_input", "The call needs an access request."));
    };
    let record = app
        .owner_ui
        .session
        .with_vault(|v| v.scoped_access_requests().unwrap_or_default())
        .unwrap_or_default()
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(gone)?;
    let c = &record.card.card;
    let live = app
        .owner_ui
        .session
        .with_vault(|v| v.access_status(c.agent.id.parse().unwrap_or(0), id).ok())
        .flatten()
        .is_some_and(|s| s.state == "open")
        && unix_now() < c.expires_at;
    if !live {
        return Err(gone());
    }
    let ctx = ctx();
    match request.str("answer") {
        "allow_once" => {
            if !c
                .valid_answers
                .contains(&crate::questions::access_request::Choice::AllowOnce)
            {
                return Err(fail(
                    "not_allowed",
                    "This request does not offer Allow Once.",
                ));
            }
            app.ask_owner(
                OwnerRequest::AllowAccessOnce {
                    request_id: id,
                    digest: record.card.digest.clone(),
                },
                Some(&ctx),
            );
        }
        "deny" => match app.owner_ui.session.deny_access_request(id) {
            Ok(()) => app.set_ok("Denied."),
            Err(e) => app.set_err(e.message),
        },
        "grant" => app.ask_owner(
            OwnerRequest::GrantRequest {
                request_id: id,
                agent_id: c.agent.id.parse().unwrap_or(0),
                item_id: c.item.local_id.parse().unwrap_or(0),
                agent_name: c.agent.name.clone(),
                item_name: c.item.name.clone(),
                place: crate::vault::GrantPlace::Folder(c.cwd.clone()),
                mode: crate::vault::ExecMode::Bouncer,
            },
            Some(&ctx),
        ),
        _ => return Err(fail("invalid_input", "Apassy does not know this answer.")),
    }
    Ok(state(app))
}

fn legacy_row(note: &crate::vault::AccessRequest) -> Value {
    json!({
        "id": format!("legacy:{}", note.id),
        "kind": "legacy",
        "agent": note.agent_name,
        "title": note.item_name,
        "subtitle": format!(concat!("{} · ", crate::desktop_app!(), " review"), note.agent_name),
        "legacy": {
            "headline": format!("{} asks for {}", note.agent_name, note.item_name),
            "created": format!("Original note: {}", crate::vault::format_utc(note.created_at)),
            "reason": crate::questions::access_request::display_text(&note.reason),
        },
    })
}

/// "Send a New Deny-Only Card to iPhone" of an old access note: the new request's id.
fn legacy(app: &mut DesktopApp, request: &Request) -> Answer {
    let Target::Key(Key::LegacyAccess(id)) = target(request.str("id"))? else {
        return Err(fail("invalid_input", "The call needs an access note."));
    };
    let response = app
        .owner_ui
        .session
        .with_vault(|v| crate::broker::access_once::dispatch_legacy(v, id));
    match response {
        Some(r) if r.ok => {
            let new = r.result.as_ref().and_then(|r| r["request_id"].as_u64());
            Ok(json!({"id": new.map(|id| format!("access:{id}"))}))
        }
        _ => Err(fail(
            "unavailable",
            concat!(
                "The note could not be dispatched. Review on this ",
                crate::computer!(),
                "."
            ),
        )),
    }
}

// ---- Credential requests (ADR 0025 §6, ADR 0049). ----

fn request_row(app: &DesktopApp, request: &crate::vault::agent_items::CredentialRequest) -> Value {
    let fields = app
        .owner_ui
        .session
        .with_vault(|vault| vault.request_fields(request.id))
        .flatten();
    let view = app
        .owner
        .questions
        .as_ref()
        .map(|questions| questions.view());
    let note = view.and_then(|view| {
        view.credential_local_only
            .get(&request.id)
            .cloned()
            .or_else(|| {
                view.credential_posted
                    .contains_key(&request.id)
                    .then(|| "Also waits on your other devices.".to_owned())
            })
    });
    json!({
        "id": format!("request:{}", request.id),
        "kind": "request",
        "agent": request.agent_name,
        "title": request.name,
        "subtitle": format!("{} · {}", request.agent_name, ui::request_project(request)),
        "request": {
            "headline": ui::request_title(request),
            "project": ui::request_project(request),
            "asker": null,
            "purpose": request.purpose,
            "where_to_get": request.where_to_get,
            "domains": ui::where_domains(&request.where_to_get),
            "folder": request.folder,
            "remote": false,
            "fields": fields.map(|fields| fields.iter().map(|field| json!({
                "name": field.name,
                "env_name": field.env_name,
                "secret": field.secret,
            })).collect::<Vec<_>>()),
            "note": note,
            "sent": false,
        },
    })
}

/// Save or Not Now for a credential request. A request of this Mac: Save takes `paste`
/// (one credential) or `values` (one per named field) and `folder`, and needs no owner
/// check. A request of another Mac: Save opens the owner check of this Mac, then sends
/// the values. What the owner typed is erased after the answer.
fn credential_request(app: &mut DesktopApp, request: &Request) -> Answer {
    let save = match request.str("answer") {
        "save" => true,
        "not_now" => false,
        _ => return Err(fail("invalid_input", "Apassy does not know this answer.")),
    };
    let answer = if save {
        RequestAnswer::Save
    } else {
        RequestAnswer::NotNow
    };
    let values: Vec<String> = request
        .get("values")
        .as_array()
        .map(|values| {
            values
                .iter()
                .map(|value| value.as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default();
    let ctx = ctx();
    let result = match target(request.str("id"))? {
        Target::Key(Key::Request(id)) => save_local(app, &ctx, request, id, answer, values),
        Target::Key(Key::RemoteCredential(id)) => {
            let remote = credential::remote_requests(app)
                .into_iter()
                .find(|remote| remote.id == id)
                .ok_or_else(gone);
            remote.map(|remote| {
                if save {
                    app.ui.decisions.fields.fill(Owner::Remote(id), values);
                }
                credential::apply_remote(app, &ctx, &remote, answer);
            })
        }
        _ => Err(fail(
            "invalid_input",
            "The call needs a credential request.",
        )),
    };
    // A save of another Mac keeps the values until its owner check passes (`tick`).
    let remote_save =
        app.owner.check.as_ref().is_some_and(|dialog| {
            matches!(dialog.request, OwnerRequest::SaveRemoteCredential { .. })
        });
    if !remote_save {
        ui::erase_typed(app);
    }
    result.map(|()| state(app))
}

fn save_local(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    request: &Request,
    id: u64,
    answer: RequestAnswer,
    values: Vec<String>,
) -> Result<(), (&'static str, String)> {
    let open = app
        .owner_ui
        .session
        .open_credential_requests()
        .map_err(super::model_error)?
        .into_iter()
        .find(|open| open.id == id)
        .ok_or_else(gone)?;
    // A folder that is gone gives way to the top level, as in the egui view.
    let tree = crate::desktop::ui::folders::FolderTree::load(app);
    let folder = request
        .opt_str("folder")
        .filter(|uuid| tree.get(uuid).is_some())
        .map(str::to_owned);
    let fields = app
        .owner_ui
        .session
        .with_vault(|vault| vault.request_fields(id))
        .flatten();
    match fields {
        Some(fields) => {
            app.ui.decisions.fields.fill(Owner::Local(id), values);
            credential::apply_local(app, ctx, &open, &fields, answer, folder.as_deref());
        }
        None => {
            ui::fill_request(app, id, folder, &request.secret("paste"));
            ui::apply_request(app, ctx, &open, answer);
        }
    }
    Ok(())
}

/// What Apassy finds in a paste, as New Credential shows it. No value comes back.
fn detect(_app: &mut DesktopApp, request: &Request) -> Answer {
    let paste = request.secret("paste");
    let found = crate::vault::detect::detect(&paste);
    let first = found.first().filter(|_| found.len() == 1);
    Ok(json!({
        "count": found.len(),
        "line": first.map(crate::vault::detect::summary_line),
        "provider": first.and_then(|found| found.provider.as_deref())
            .and_then(crate::vault::providers::find)
            .map(|provider| provider.label.clone()),
        "production": first.map(|found| found.environment == Environment::Production),
    }))
}

// ---- Suggestions (ADR 0025 §5). ----

fn suggestion_row(
    app: &DesktopApp,
    correction: &crate::vault::agent_items::Correction,
    item: &crate::desktop::owner_store::OwnerSummary,
) -> Value {
    let choice = |answer: SuggestionAnswer| match answer {
        SuggestionAnswer::Ignore => "ignore".to_owned(),
        SuggestionAnswer::Accept => "accept".to_owned(),
        SuggestionAnswer::Environment(environment) => environment.as_str().to_owned(),
    };
    let choices: Vec<Value> = ui::suggestion_choices(correction)
        .into_iter()
        .map(|(label, answer)| {
            json!({
                "label": label,
                "answer": choice(answer),
                "needs_check": ui::suggestion_needs_check(app, correction, answer),
            })
        })
        .collect();
    json!({
        "id": format!("suggestion:{}", correction.id),
        "kind": "suggestion",
        "agent": item.name,
        "title": item.name,
        "subtitle": ui::suggestion_subtitle(correction),
        "suggestion": {
            "headline": ui::suggestion_question(correction, &item.name, item.kind),
            "item_kind": super::vault::kind_name(item.kind),
            "facts": ui::fact_rows(&correction.facts).into_iter()
                .map(|(label, value)| json!({"label": label, "value": value}))
                .collect::<Vec<_>>(),
            "note": ui::suggestion_note(correction),
            "choices": choices,
            "ignore_needs_check": ui::suggestion_needs_check(app, correction, SuggestionAnswer::Ignore),
        },
    })
}

/// An answer to a suggestion: `ignore`, `accept`, or an environment. One that the vault
/// finds too loose opens the owner check; the others act at once.
fn suggestion(app: &mut DesktopApp, request: &Request) -> Answer {
    let Target::Key(Key::Suggestion(id)) = target(request.str("id"))? else {
        return Err(fail("invalid_input", "The call needs a suggestion."));
    };
    let (correction, item) = app
        .owner_ui
        .session
        .open_suggestions()
        .map_err(super::model_error)?
        .into_iter()
        .find(|(correction, _)| correction.id == id)
        .ok_or_else(gone)?;
    let answer = match request.str("answer") {
        "ignore" => SuggestionAnswer::Ignore,
        "accept" => SuggestionAnswer::Accept,
        other => SuggestionAnswer::Environment(
            Environment::parse(other)
                .map_err(|_| fail("invalid_input", "Apassy does not know this answer."))?,
        ),
    };
    let offered = answer == SuggestionAnswer::Ignore
        || ui::suggestion_choices(&correction)
            .iter()
            .any(|(_, choice)| *choice == answer);
    if !offered {
        return Err(fail(
            "not_allowed",
            "This suggestion does not offer this answer.",
        ));
    }
    ui::apply_suggestion(app, &ctx(), &correction, &item.name, answer);
    Ok(state(app))
}

// ---- Mail tasks. ----

fn mail_tasks_rows(app: &DesktopApp) -> Vec<Value> {
    let (Some(approvals), Some(epoch)) = (app.approvals(), app.owner_ui.session.epoch()) else {
        return Vec::new();
    };
    approvals
        .mail_tasks()
        .list_for_owner(&epoch)
        .unwrap_or_default()
        .into_iter()
        .filter(|task| matches!(task.state, MailTaskState::Pending | MailTaskState::Active))
        .map(|task| {
            let pending = task.state == MailTaskState::Pending;
            json!({
                "id": format!("mail:{}", task.id),
                "kind": "mail_task",
                "agent": format!("Agent #{}", task.binding.agent_id),
                "title": if pending { "Mail task to review" } else { "Active mail task" },
                "subtitle": format!(
                    "Agent #{} · {} recipients",
                    task.binding.agent_id,
                    task.draft.recipients.len()
                ),
                "left_ms": task.remaining_seconds.saturating_mul(1000),
                "mail": {
                    "pending": pending,
                    "details": mail_tasks::detail_lines(&task).into_iter()
                        .map(|(label, value)| json!({"label": label, "value": mail_tasks::visible(&value)}))
                        .collect::<Vec<_>>(),
                },
            })
        })
        .collect()
}

/// `review` opens the owner check that lets the bouncer decide the task's sends; `deny`
/// and `revoke` narrow authority at once.
fn mail_task(app: &mut DesktopApp, request: &Request) -> Answer {
    let Target::MailTask(id) = target(request.str("id"))? else {
        return Err(fail("invalid_input", "The call needs a mail task."));
    };
    let ctx = ctx();
    match request.str("answer") {
        "review" => {
            let (Some(approvals), Some(epoch)) = (app.approvals(), app.owner_ui.session.epoch())
            else {
                return Err(fail("unavailable", "The broker is not running."));
            };
            let task = approvals
                .mail_tasks()
                .list_for_owner(&epoch)
                .unwrap_or_default()
                .into_iter()
                .find(|task| task.id == id && task.state == MailTaskState::Pending)
                .ok_or_else(gone)?;
            app.ask_owner(OwnerRequest::ActivateMailTask { task }, Some(&ctx));
        }
        "deny" => app.end_mail_task(&id, false, &ctx),
        "revoke" => app.end_mail_task(&id, true, &ctx),
        _ => return Err(fail("invalid_input", "Apassy does not know this answer.")),
    }
    Ok(state(app))
}

// ---- History: a past decision (ADR 0046). ----

fn past_event(
    app: &DesktopApp,
    request: &Request,
) -> Result<bouncer::LogEvent, (&'static str, String)> {
    let key: u64 = request
        .str("id")
        .parse()
        .map_err(|_| fail("invalid_input", "The call needs the id of a past decision."))?;
    cards::find(&app.ui.bouncer.data, &app.ui.activity_scope, key)
        .cloned()
        .ok_or_else(|| fail("not_found", "History no longer has this decision."))
}

/// The detail of a past decision: what happened, why, what can change next time, and
/// the facts.
fn past(app: &mut DesktopApp, request: &Request) -> Answer {
    let event = past_event(app, request)?;
    let now = unix_now();
    let offset = bouncer::local_offset(now);
    let agent = event.agent.clone().unwrap_or_else(|| "An agent".to_owned());
    let credential = event
        .credential
        .clone()
        .unwrap_or_else(|| "A credential".to_owned());
    let when = bouncer::ago(event.at, now, offset);
    let line = if event.project.is_empty() {
        format!("{} · {when}", event.outcome.text())
    } else {
        format!("{} · {} · {when}", event.outcome.text(), event.project)
    };
    let facts = [
        ("Environment", event.env_name.clone()),
        ("Agent", agent.clone()),
        ("Credential", credential.clone()),
        (
            "Project",
            if event.project.is_empty() {
                "No project".to_owned()
            } else {
                event.project.clone()
            },
        ),
        ("Outcome", event.outcome.text()),
        (
            "Time",
            format!(
                "{}, {}",
                bouncer::day_month_year(event.at, offset),
                bouncer::clock(event.at, offset)
            ),
        ),
    ];
    let detail = match &event.source {
        LogSource::Decision(id) => decisions_past::read(app, *id),
        _ => None,
    };
    let past = detail.map(|past| {
        json!({
            "reason": past.reason,
            "note": past.note,
            "next": past.next.iter().map(|row| json!({
                "text": row.text,
                "detail": row.detail,
                "buttons": row.buttons.iter().map(|button| json!({
                    "label": button.label,
                    "spoken": button.spoken,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "details": past.details.iter()
                .map(|(label, value)| json!({"label": label, "value": value}))
                .collect::<Vec<_>>(),
            "command": past.command,
        })
    });
    Ok(json!({
        "id": event.key().to_string(),
        "agent": agent,
        "remote_agent": event.remote_agent,
        "title": format!("{agent} · {credential}"),
        "line": line,
        "denied": event.outcome.denied(),
        "facts": facts.iter().map(|(label, value)| json!({"label": label, "value": value})).collect::<Vec<_>>(),
        "command": event.command,
        "request": event.kind == bouncer::LogKind::Request,
        "feed_note": matches!(event.source, LogSource::Feed(_)).then(|| format!("Change on {}.", event.env_name)),
        "past": past,
    }))
}

/// A button of "Next time" (`row`, `button`), read again from the vault. One that
/// loosens opens the owner check; one that tightens acts at once. Open Credential and
/// Open Settings come back for the window to do.
fn past_act(app: &mut DesktopApp, request: &Request) -> Answer {
    let event = past_event(app, request)?;
    let LogSource::Decision(id) = event.source else {
        return Err(fail(
            "not_allowed",
            "This decision has no next-time answers.",
        ));
    };
    let index = |name: &str| {
        request
            .u64(name)
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX))
    };
    let (row, button) = (index("row")?, index("button")?);
    let act = decisions_past::read(app, id)
        .and_then(|past| {
            past.next
                .get(row)?
                .buttons
                .get(button)
                .map(|b| b.act.clone())
        })
        .ok_or_else(|| fail("not_found", "This answer is no longer offered."))?;
    Ok(match act {
        decisions_past::Act::OpenCredential(item) => json!({"open_credential": item}),
        decisions_past::Act::OpenSettings => json!({"open_settings": true}),
        act => {
            decisions_past::act(app, &ctx(), act);
            json!({})
        }
    })
}

// ---- Notifications. ----

/// A click on a notification of Decisions selects its decision in the window, once.
/// Update and Unlock are not Decisions': they stay for their area.
fn route(app: &mut DesktopApp) {
    use crate::desktop::inbox::EventKey;
    use crate::desktop::notify::NotificationDestination as Destination;
    let Some(destination) = app.ui.notification_destination.take() else {
        return;
    };
    if matches!(destination, Destination::Update(_) | Destination::Unlock) {
        app.ui.notification_destination = Some(destination);
        return;
    }
    let destination = app
        .owner
        .notifications
        .as_ref()
        .map_or(Destination::Requests, |center| {
            center.revalidate_destination(&destination)
        });
    let id = match destination {
        Destination::Event { key, .. } => match key {
            EventKey::Run(id) => Some(format!("run:{id}")),
            EventKey::Request(id) => Some(format!("request:{id}")),
            EventKey::Correction(id) => Some(format!("suggestion:{id}")),
            EventKey::Remote(key) => ui::remote_by_key(app, key)
                .map(|id| format!("remote:{id}"))
                .or_else(|| {
                    credential::remote_by_key(app, key).map(|id| format!("remote_request:{id}"))
                }),
            EventKey::Activity(_) => None,
        },
        _ => None,
    };
    if id.is_none() && !matches!(destination, Destination::Missed) {
        app.set_note("This request is no longer waiting. Review current requests or Logs.");
    }
    ROUTE.with(|cell| {
        let mut route = cell.borrow_mut();
        *route = (route.0 + 1, id);
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::super::tests::{call, unlocked_app};
    use crate::broker::action_kind::ActionKind;
    use crate::broker::approvals::{
        AnswerKind, ApprovalQueue, PendingRun, QuestionInfo, QuestionItem,
    };
    use crate::broker::project::Project;
    use crate::desktop::{BrokerState, DesktopApp};

    /// A question of a synthetic agent in the queue of the app's broker. The waiter
    /// thread ends with the queue's answer.
    fn ask(app: &mut DesktopApp, dir: &tempfile::TempDir) -> (Arc<ApprovalQueue>, u64) {
        app.start_broker(&dir.path().join("s").join("broker.sock"));
        let BrokerState::Running(handle) = &app.broker else {
            panic!("the broker did not start");
        };
        let queue = Arc::clone(handle.approvals());
        let run = PendingRun {
            id: 0,
            agent: "Claude Code".to_owned(),
            command: vec!["stripe".to_owned(), "payouts".to_owned(), "list".to_owned()],
            cwd: "/synthetic/acme-billing".to_owned(),
            env_names: vec!["STRIPE_SECRET_KEY".to_owned()],
            purpose: "List the payouts.".to_owned(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo {
                project: Some(Project {
                    key: "/synthetic/acme-billing".to_owned(),
                    label: "acme-billing".to_owned(),
                    root: "/synthetic/acme-billing".into(),
                }),
                action: ActionKind::Read,
                items: vec![QuestionItem {
                    item_id: 1,
                    name: "Stripe live".to_owned(),
                    production: true,
                    ..QuestionItem::default()
                }],
                valid_answers: vec![
                    AnswerKind::Once,
                    AnswerKind::Production(ActionKind::Read),
                    AnswerKind::NeverForAgent,
                    AnswerKind::AlwaysAskForAgent,
                ],
                why: "This is a production key.".to_owned(),
                ..QuestionInfo::default()
            },
        };
        let epoch = app.owner_ui.session.epoch().expect("unlocked");
        let waiter = Arc::clone(&queue);
        std::thread::spawn(move || {
            waiter.wait_for_evaluation_question(
                run,
                1,
                epoch,
                [0; 32],
                None,
                std::time::Duration::from_secs(30),
                || true,
            )
        });
        let start = std::time::Instant::now();
        let id = loop {
            if let Some(run) = queue.pending().first() {
                break run.id;
            }
            assert!(start.elapsed().as_secs() < 10, "the question did not wait");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        (queue, id)
    }

    #[test]
    fn a_question_lists_answers_and_a_stricter_answer_needs_no_check() {
        let (mut app, dir) = unlocked_app();
        let (queue, id) = ask(&mut app, &dir);
        let listed = call(&mut app, json!({"method": "decisions"}));
        assert_eq!(listed["ok"], true, "{listed}");
        let row = &listed["result"]["waiting"][0];
        assert_eq!(row["id"], format!("run:{id}"));
        assert_eq!(row["production"], true);
        assert_eq!(row["question"]["command"], "stripe payouts list");
        assert_eq!(
            row["question"]["answers"]["primary"]["answer"],
            "production"
        );
        assert_eq!(row["question"]["answers"]["never"], true);
        let state = call(&mut app, json!({"method": "state"}));
        assert_eq!(state["result"]["areas"]["decisions"]["badge"], 1);

        // Allow production gives authority: the owner check opens, the run still waits.
        let allowed = call(
            &mut app,
            json!({"method": "decision_answer", "id": format!("run:{id}"), "answer": "production"}),
        );
        assert_eq!(allowed["ok"], true, "{allowed}");
        assert!(allowed["result"]["owner_check"].is_object(), "{allowed}");
        assert_eq!(allowed["result"]["owner_check"]["question"], false);
        assert_eq!(queue.pending().len(), 1);
        call(&mut app, json!({"method": "owner_check_cancel"}));

        // Never for the agent is stricter: no check, the question ends.
        let never = call(
            &mut app,
            json!({"method": "decision_answer", "id": format!("run:{id}"), "answer": "never"}),
        );
        assert_eq!(never["ok"], true, "{never}");
        assert!(never["result"]["owner_check"].is_null(), "{never}");
        assert!(queue.pending().is_empty());
        let again = call(
            &mut app,
            json!({"method": "decision_answer", "id": format!("run:{id}"), "answer": "deny"}),
        );
        assert_eq!(again["error"]["code"], "not_found");
    }

    #[test]
    fn the_floating_window_shows_the_question_and_takes_its_answer() {
        let (mut app, dir) = unlocked_app();
        let (queue, id) = ask(&mut app, &dir);
        let ctx = eframe::egui::Context::default();
        super::tick(&mut app, &ctx);
        let state = call(&mut app, json!({"method": "state"}));
        let question = &state["result"]["areas"]["decisions"]["question"];
        assert_eq!(question["id"], format!("run:{id}"), "{state}");
        assert_eq!(question["count"], 1);
        let denied = call(
            &mut app,
            json!({"method": "decision_answer", "id": format!("run:{id}"), "answer": "deny",
                   "comment": "Not now.", "window": true}),
        );
        assert_eq!(denied["ok"], true, "{denied}");
        assert!(queue.pending().is_empty());
        super::tick(&mut app, &ctx);
        let state = call(&mut app, json!({"method": "state"}));
        assert!(state["result"]["areas"]["decisions"]["question"].is_null());
    }

    #[test]
    fn a_credential_request_saves_a_paste_and_never_answers_it() {
        use crate::vault::agent_items::NewCredentialRequest;
        let (mut app, _dir) = unlocked_app();
        let secret = "re_synthetic_headless_value_1234567890";
        let agent_id = app
            .owner_ui
            .session
            .register_agent("Codex")
            .expect("agent")
            .0
            .id;
        let id = app
            .owner_ui
            .session
            .with_vault(|vault| {
                vault.open_credential_request(&NewCredentialRequest {
                    agent_id,
                    agent_name: "Codex".to_owned(),
                    project_key: "/synthetic/shop".to_owned(),
                    project_label: "shop".to_owned(),
                    name: "Resend key".to_owned(),
                    purpose: "Send the receipts.".to_owned(),
                    where_to_get: "resend.com/api-keys".to_owned(),
                    folder: None,
                })
            })
            .expect("unlocked")
            .expect("request");
        let listed = call(&mut app, json!({"method": "decisions"}));
        let row = &listed["result"]["requests"][0];
        assert_eq!(row["id"], format!("request:{id}"), "{listed}");
        assert_eq!(row["request"]["domains"][0], "resend.com");
        let found = call(
            &mut app,
            json!({"method": "decision_request_detect", "paste": format!("RESEND_API_KEY={secret}")}),
        );
        assert_eq!(found["result"]["count"], 1, "{found}");
        assert!(!found.to_string().contains(secret));
        let saved = call(
            &mut app,
            json!({"method": "decision_request", "id": format!("request:{id}"), "answer": "save",
                   "paste": format!("RESEND_API_KEY={secret}")}),
        );
        assert_eq!(saved["ok"], true, "{saved}");
        assert!(!saved.to_string().contains(secret));
        let listed = call(&mut app, json!({"method": "decisions"}));
        assert_eq!(listed["result"]["requests"], json!([]), "{listed}");
        assert!(!listed.to_string().contains(secret));
        assert!(crate::desktop::ui::decisions::paste_is_empty(&app));
    }

    /// The backend wakes the window at each repaint request, not only at the first: egui
    /// calls the callback again only after a pass (`settle`).
    #[test]
    fn each_repaint_request_wakes_the_window_after_a_step() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let ctx = eframe::egui::Context::default();
        let wakes = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&wakes);
        ctx.set_request_repaint_callback(move |info| {
            if info.delay.is_zero() {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        let started = std::time::Instant::now();
        ctx.request_repaint();
        let first = wakes.load(Ordering::Relaxed);
        assert!(first >= 1);
        // egui repaints its first passes itself; then each request wakes again.
        for _ in 0..6 {
            super::super::settle(&ctx, started);
        }
        for _ in 0..3 {
            let settled = wakes.load(Ordering::Relaxed);
            ctx.request_repaint();
            assert!(wakes.load(Ordering::Relaxed) > settled);
            super::super::settle(&ctx, started);
            super::super::settle(&ctx, started);
        }
    }

    /// An access request leaves what waits as soon as it can no longer be answered (here
    /// the agent is revoked), not when the access worker writes its end later.
    #[test]
    fn an_access_request_that_ended_leaves_the_list_at_once() {
        use crate::contracts::CredentialKind;
        use crate::vault::{Field, ItemDraft, SecretValue};
        let (mut app, dir) = unlocked_app();
        let cwd = std::fs::canonicalize(dir.path()).expect("cwd");
        let (agent, id) = app
            .owner_ui
            .session
            .with_vault(|vault| {
                let item = vault
                    .add(ItemDraft {
                        title: "API token".to_owned(),
                        kind: CredentialKind::ApiKey,
                        notes: String::new(),
                        tags: Vec::new(),
                        fields: vec![Field {
                            name: "token".to_owned(),
                            value: SecretValue::new("SYNTH-headless-access".to_owned()),
                            secret: true,
                        }],
                    })
                    .expect("item")
                    .id;
                let agent = vault.register_agent("claude-code").expect("agent").0.id;
                vault
                    .set_env_binding(item, "API_TOKEN", "token")
                    .expect("binding");
                vault.set_agent_sees_all(agent, true).expect("sees all");
                let summary = vault
                    .list_agents()
                    .expect("agents")
                    .into_iter()
                    .find(|a| a.id == agent)
                    .expect("summary");
                let response = crate::broker::access_once::create(
                    vault,
                    &summary,
                    item,
                    "Synthetic request",
                    cwd.to_str(),
                    &crate::questions::access_request::Scope {
                        action: crate::questions::access_request::Action::Read,
                        hosts: vec!["api.example.test".into()],
                    },
                );
                assert!(response.ok, "{response:?}");
                (
                    agent,
                    response.result.expect("result")["request_id"]
                        .as_u64()
                        .expect("id"),
                )
            })
            .expect("unlocked");
        let listed = call(&mut app, json!({"method": "decisions"}));
        let row = &listed["result"]["access"][0];
        assert_eq!(row["id"], format!("access:{id}"), "{listed}");
        assert!(row["left_ms"].as_u64().is_some_and(|ms| ms > 0), "{row}");
        assert!(!listed.to_string().contains("SYNTH-headless-access"));
        app.owner_ui
            .session
            .with_vault(|vault| vault.revoke_agent(agent))
            .expect("unlocked")
            .expect("revoke");
        let listed = call(&mut app, json!({"method": "decisions"}));
        assert_eq!(listed["result"]["access"], json!([]), "{listed}");
        let answer = call(
            &mut app,
            json!({"method": "decision_access", "id": format!("access:{id}"), "answer": "deny"}),
        );
        assert_eq!(answer["error"]["code"], "not_found", "{answer}");
    }

    #[test]
    fn the_calls_refuse_a_locked_vault_and_a_wrong_id() {
        let (mut app, _dir) = unlocked_app();
        let empty = call(&mut app, json!({"method": "decisions"}));
        assert_eq!(empty["result"]["waiting"], json!([]), "{empty}");
        assert_eq!(empty["result"]["history"]["none_yet"], true);
        let wrong = call(
            &mut app,
            json!({"method": "decision_answer", "id": "run:x", "answer": "deny"}),
        );
        assert_eq!(wrong["error"]["code"], "invalid_input");
        call(&mut app, json!({"method": "lock"}));
        for method in [
            "decisions",
            "decision_answer",
            "decision_request",
            "decision_past",
        ] {
            let refused = call(&mut app, json!({"method": method, "id": "run:1"}));
            assert_eq!(refused["error"]["code"], "locked", "{method}: {refused}");
        }
        let state = call(&mut app, json!({"method": "state"}));
        assert!(state["result"]["areas"]["decisions"].is_null());
    }
}
