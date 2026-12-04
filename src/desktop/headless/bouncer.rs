//! Settings › Bouncer: the bouncer brain (its state, start and stop, the install of the
//! Laya environment, how it starts), where it runs (ADR 0035, "Use My Server"), the
//! warnings of the broker, today's counts, and calibration and learning (ADR 0026 §2:
//! the figures, the remembered patterns, the threshold calibration, the candidate brain).
//! Ported from `ui::settings` (`broker_section`), `brain_hosting_ui`, and `learning_ui`;
//! their steps are called, not copied.
//!
//! No answer has a secret value. The token of "Use My Server" stays in the backend's
//! draft (`brain_host::BouncerHostFlows`): Copy goes through the backend's clipboard, and
//! a pasted token comes in with `request.secret` and is erased with the draft. Guarded
//! actions (the host, a calibration, a promotion, a rollback) ask the owner check and
//! answer `state`.

use std::sync::PoisonError;

use serde_json::{Value, json};

use super::start::ctx;
use super::{Answer, Request, fail, state};
use crate::broker::bouncer::DEFAULT_TASK_MATCH;
use crate::broker::finetune::TrainingGate;
use crate::broker::model_server::{
    BouncerSettings, IDLE_CHOICES, InstallState, ServerState, StartMode,
};
use crate::broker::{heads_place, learning, route_diagnostics};
use crate::desktop::DesktopApp;
use crate::desktop::brain_hosting_ui::{
    self as hosting, ADDRESS_HINT, CONSENT_TITLE, NEVER_SENT, RunsOnAction, SENT, TRUST_WARNING,
};
use crate::desktop::learning_ui::{self, candidate_lines, training_lines};
use crate::desktop::ui::Sheet;
use crate::desktop::ui::kit::Tone;
use crate::desktop::ui::settings::{self as egui_settings, InstallOffer, ModelAction};
use crate::vault::{ActivationAction, BouncerHostKind, docker_run_lines, format_utc, model_label};

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    type Call = fn(&mut DesktopApp, &Request) -> Answer;
    let run: Call = match method {
        "bouncer" => |app, _| Ok(bouncer(app)),
        "bouncer_brain" => |app, request| brain_action(app, request.str("action")),
        "bouncer_start_mode" => |app, request| start_mode(app, request.str("mode")),
        "bouncer_idle" => |app, request| request.u64("minutes").and_then(|m| idle(app, m)),
        "bouncer_this_mac" => |app, _| this_mac(app),
        "bouncer_hosting_open" => |app, _| hosting_open(app),
        "bouncer_hosting_copy_token" => |app, _| hosting_copy_token(app),
        "bouncer_hosting_continue" => hosting_continue,
        "bouncer_hosting_submit" => |app, _| hosting_submit(app),
        "bouncer_hosting_close" => |app, _| {
            hosting_close(app);
            Ok(state(app))
        },
        "bouncer_compute" => |app, _| {
            learning_ui::compute_proposal(app, active_level(app));
            Ok(state(app))
        },
        "bouncer_proposal_dismiss" => |app, _| {
            app.learning.proposal = None;
            Ok(state(app))
        },
        "bouncer_apply" => |app, _| apply_proposal(app),
        "bouncer_reset" => |app, _| {
            learning_ui::reset_calibration(app, learning::now());
            Ok(state(app))
        },
        "bouncer_pattern_remove" => |app, request| {
            request.u64("id").map(|id| {
                learning_ui::remove_pattern(app, id);
                state(app)
            })
        },
        "bouncer_promote" => |app, _| promote(app),
        "bouncer_roll_back" => |app, _| roll_back(app),
        "bouncer_train" => |app, _| {
            learning_ui::start_training(app, &ctx());
            Ok(state(app))
        },
        "bouncer_train_stop" => |app, _| {
            app.learning.stop_training();
            Ok(state(app))
        },
        "bouncer_upload" => |app, _| upload(app),
        _ => return None,
    };
    if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
        return Some(Err(fail("locked", "The vault is locked.")));
    }
    Some(run(app, request))
}

/// What Settings › Bouncer adds to `state`: a training or an upload runs (its end wakes
/// the window), never more.
pub(super) fn summary(app: &DesktopApp) -> Value {
    if app.owner_ui.session.is_locked() {
        return Value::Null;
    }
    json!({
        "training": app.learning.training.is_some(),
        "placing": app.learning.placing.is_some(),
    })
}

/// The polls of `learning_ui::settings_panel`: a finished training or upload. The draft
/// of "Use My Server" ends in `DesktopApp::tick` (`sync_bouncer_host`).
pub(super) fn tick(app: &mut DesktopApp, _ctx: &eframe::egui::Context) {
    learning_ui::poll(app);
}

fn tone(tone: Tone) -> &'static str {
    match tone {
        Tone::Neutral | Tone::Accent => "neutral",
        Tone::Good => "good",
        Tone::Warning => "warning",
        Tone::Critical => "critical",
    }
}

fn start_code(mode: StartMode) -> &'static str {
    match mode {
        StartMode::WithApassy => "with_apassy",
        StartMode::WhenNeeded => "when_needed",
        StartMode::External => "external",
        StartMode::Off => "off",
    }
}

fn kind_code(kind: BouncerHostKind) -> &'static str {
    match kind {
        BouncerHostKind::ThisMac => "this_mac",
        BouncerHostKind::OwnServer => "own_server",
        BouncerHostKind::Connect => "connect",
    }
}

/// Everything Settings › Bouncer shows.
fn bouncer(app: &mut DesktopApp) -> Value {
    json!({
        "runs_on": runs_on(app),
        "brain": brain(app),
        "broker": egui_settings::broker_warning(app)
            .map(|(text, level)| json!({"text": text, "tone": tone(level)})),
        "reasons": reasons(),
        "today": today(app),
        "learning": learning(app),
    })
}

/// "Runs on" (`brain_hosting_ui::runs_on_rows`): the chosen host, its note (the host
/// name, never the token), and why it cannot be used.
fn runs_on(app: &DesktopApp) -> Value {
    let Some(stored) = hosting::stored_host(app) else {
        return Value::Null;
    };
    let host = match stored {
        Ok(host) => host,
        Err(message) => return json!({"error": message}),
    };
    let kind = host
        .as_ref()
        .map_or(BouncerHostKind::ThisMac, |host| host.kind);
    let problem = app.bouncer_host.problem.as_deref().map(|problem| {
        let (headline, reason) = hosting::fallback_lines(problem);
        json!({"headline": headline, "reason": (!reason.is_empty()).then_some(reason)})
    });
    json!({
        "kind": kind_code(kind),
        "title": hosting::kind_title(kind),
        "note": host.as_ref().map(hosting::host_note),
        "problem": problem,
        "this_mac": hosting::kind_title(BouncerHostKind::ThisMac),
    })
}

/// The "Bouncer brain" rows (`ui::settings::model_server_rows`). `null`: Apassy runs no
/// model server ("Brain not ready").
fn brain(app: &DesktopApp) -> Value {
    let Some(server) = app.model_server.as_ref() else {
        return Value::Null;
    };
    let status = server.status();
    let (words, level, status_note) = egui_settings::model_server_words(&status);
    // A server of the owner runs the brain: the install is about this Mac.
    let install = if status.remote {
        InstallOffer::default()
    } else {
        egui_settings::install_offer(&status)
    };
    // During an install the state says so: its progress and note are below.
    let (words, level) = if install.installing {
        ("Installing".to_owned(), Tone::Neutral)
    } else {
        (words, level)
    };
    let current = status.settings.start;
    let active = matches!(
        status.state,
        ServerState::Starting { .. } | ServerState::Running { .. }
    );
    // The one action of the row, as the egui row offers it.
    let action = if install.installing {
        Some("cancel_install")
    } else if install.button.is_some() {
        Some("install")
    } else if current.managed() && !status.remote {
        if status.owned {
            Some("stop")
        } else {
            // A start would fail while the preflight fails: no "Start".
            (!active && status.preflight.is_ok()).then_some("start")
        }
    } else {
        None
    };
    let progress = match &status.install {
        InstallState::Installing {
            step, of, label, ..
        } => json!({"step": step, "of": of, "label": label}),
        _ => Value::Null,
    };
    let busy = matches!(status.state, ServerState::Starting { .. }) || install.installing;
    let launch_agents: Vec<Value> = status
        .launch_agents
        .iter()
        .filter_map(|agent| {
            let conflict = agent.conflict(current)?;
            Some(json!({
                "text": egui_settings::launch_agent_text(&agent.label, &conflict),
                "commands": agent.remove_commands(),
            }))
        })
        .collect();
    let local = !status.remote;
    json!({
        "state": words,
        "tone": tone(level),
        "note": install.note.clone().or(status_note),
        "busy": busy,
        "action": action,
        "install_help": install.button,
        "progress": progress,
        "warnings": install.warnings.iter()
            .map(|(text, level)| json!({"text": text, "tone": tone(*level)}))
            .collect::<Vec<_>>(),
        "env_note": status.url_from_env
            .then_some("APASSY_BOUNCER_URL sets the address. It wins over the setting."),
        "start": local.then(|| json!({
            "value": start_code(current),
            "options": StartMode::ALL.iter()
                .map(|mode| json!({"code": start_code(*mode), "label": mode.label()}))
                .collect::<Vec<_>>(),
        })),
        "idle": (local && current == StartMode::WhenNeeded).then(|| json!({
            "value": status.settings.idle_minutes,
            "options": IDLE_CHOICES,
        })),
        "commands": install.commands.map(|(label, text)| json!({"label": label, "text": text})),
        "launch_agents": launch_agents,
        "log": status.log.display().to_string(),
        "install_log": status.install_log.display().to_string(),
    })
}

/// "Why it asked": the counters since Apassy started. `null` before the first question.
fn reasons() -> Value {
    let routes = route_diagnostics::snapshot();
    let reasons = routes.top_reasons();
    if reasons.is_empty() {
        return Value::Null;
    }
    json!({
        "summary": routes.summary(),
        "rows": reasons.iter()
            .map(|(reason, count)| json!({"reason": reason.headline(), "count": count}))
            .collect::<Vec<_>>(),
    })
}

/// "Today": what the bouncer allowed, what asked, what failed, in the owner's day.
fn today(app: &DesktopApp) -> Value {
    let shared = app.owner_ui.session.shared_vault();
    let guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(vault) = guard.as_ref().filter(|vault| !vault.is_locked()) else {
        return Value::Null;
    };
    let counts = egui_settings::local_day_bounds(learning::now())
        .and_then(|(start, end)| vault.bouncer_counts(start, end).ok());
    match counts {
        Some(counts) => json!({
            "allowed": counts.by_model,
            "asked": counts.asked,
            "failed": counts.failed,
            "help": egui_settings::TODAY_FAILED_HELP,
        }),
        None => json!({"error": "Today's bouncer counts are unavailable."}),
    }
}

/// The active task_match level of the open vault.
fn active_level(app: &DesktopApp) -> f64 {
    match learning_ui::load(app, learning::now(), false) {
        Some(Ok(loaded)) => loaded
            .calibration
            .map_or(DEFAULT_TASK_MATCH, |calibration| calibration.task_match),
        _ => DEFAULT_TASK_MATCH,
    }
}

/// Calibration and learning (`learning_ui::settings_panel` with the patterns of the
/// former Learning view). `null`: locked.
fn learning(app: &mut DesktopApp) -> Value {
    let now = learning::now();
    let loaded = match learning_ui::load(app, now, true) {
        None => return Value::Null,
        Some(Err(message)) => return json!({"error": message}),
        Some(Ok(loaded)) => loaded,
    };
    if loaded.is_empty() {
        return json!({"empty": true});
    }
    let week = learning_ui::week(&loaded.days, now);
    let (active, still) = learning_ui::pattern_counts(&loaded.patterns, now);
    let patterns: Vec<Value> = loaded
        .patterns
        .iter()
        .map(|pattern| {
            let (words, level) = learning_ui::state_text(pattern, now);
            let agent = loaded
                .agents
                .get(&pattern.key.agent_id)
                .cloned()
                .unwrap_or_else(|| format!("Agent {}", pattern.key.agent_id));
            json!({
                "id": pattern.id,
                "display": pattern.display,
                "state": words,
                "tone": tone(level),
                "meta": learning_ui::pattern_meta(
                    &agent,
                    &pattern.key.project_dir,
                    &pattern.key.cwd_rel,
                    &pattern.key.items,
                    &loaded.item_names,
                    pattern.uses,
                ),
            })
        })
        .collect();
    let level = loaded
        .calibration
        .as_ref()
        .map_or(DEFAULT_TASK_MATCH, |calibration| calibration.task_match);
    let proposal = app.learning.proposal.as_ref().map(|proposal| {
        json!({
            "text": format!(
                "Proposal: {:.0}% (now {:.0}%). {}",
                proposal.proposed * 100.0,
                proposal.current * 100.0,
                proposal.reason
            ),
            "detail": format!(
                "Decisions {}, your decisions {}, your denials {}. Newer part of the log: ask rate {:.0}% now, {:.0}% with the proposal, denials allowed {}.",
                proposal.decisions,
                proposal.owner_decisions,
                proposal.owner_denials,
                proposal.held_out_before.ask_rate() * 100.0,
                proposal.held_out_after.ask_rate() * 100.0,
                proposal.held_out_misses()
            ),
            "valid": proposal.valid,
            "apply": format!("Apply {:.0}%", proposal.proposed * 100.0),
        })
    });
    json!({
        "empty": false,
        "week": {
            "total": week.automatic(),
            "bouncer": week.by_model,
            "pattern": week.by_pattern,
            "answer": week.by_answer,
        },
        "active_patterns": active,
        "learning_patterns": still,
        "patterns": patterns,
        "calibration": {
            "level": format!("{:.0}%", level * 100.0),
            "since": loaded.calibration.as_ref().map_or_else(
                || "Default".to_owned(),
                |calibration| format!("Applied {}", format_utc(calibration.at)),
            ),
            "custom": loaded.calibration.is_some(),
            "proposal": proposal,
        },
        "models": models(app, &loaded),
    })
}

/// The candidate card (`learning_ui::draw_models`): the candidate in shadow mode, the
/// training gate, and the active brain.
fn models(app: &mut DesktopApp, loaded: &learning_ui::Loaded) -> Value {
    let (decisions, denials) = loaded.owner_counts;
    let gate = TrainingGate {
        owner_decisions: decisions as usize,
        owner_denials: denials as usize,
        power: learning_ui::power(app),
    };
    let running = app.learning.training_elapsed();
    let placing = app.learning.placing.is_some();
    let no_key = app
        .model_server
        .as_deref()
        .and_then(learning_ui::no_upload_key);
    let host = heads_place::host_label(&loaded.host);
    json!({
        "candidate_lines": candidate_lines(loaded.candidate.as_ref()),
        "candidate": loaded.candidate.as_ref().map(|candidate| candidate.model_version.clone()),
        "can_promote": loaded.candidate.as_ref().is_some_and(|candidate| candidate.can_promote()),
        "warning": no_key.filter(|_| loaded.unplaced),
        "placing": placing.then(|| format!("Apassy uploads the head sets to {host}.")),
        "upload": loaded.unplaced && app.model_server.is_some(),
        "can_upload": !placing && running.is_none() && no_key.is_none(),
        "training_lines": training_lines(&gate, running),
        "training": running.is_some(),
        "can_train": gate.is_open(),
        "active_lines": learning_ui::active_lines(loaded.active.as_ref()),
        "active_warning": loaded.active_unplaced.then(|| format!(
            "Its head set is not on {host} yet, so every run at the model step asks you until Apassy uploads it."
        )),
        "roll_back": loaded.active.as_ref()
            .filter(|active| active.action == ActivationAction::Promote)
            .map(|active| format!("Roll Back to {}", model_label(&active.previous_version))),
    })
}

/// The row's action of the bouncer brain, and its menu (the logs).
fn brain_action(app: &mut DesktopApp, action: &str) -> Answer {
    let Some(server) = app.model_server.clone() else {
        return Err(fail("invalid_input", "Apassy runs no bouncer brain."));
    };
    let status = server.status();
    let action = match action {
        "start" => ModelAction::Start,
        "stop" => ModelAction::Stop,
        "install" => ModelAction::Install,
        "cancel_install" => ModelAction::CancelInstall,
        "open_log" => ModelAction::OpenLog(status.log),
        "open_install_log" => ModelAction::OpenLog(status.install_log),
        _ => return Err(fail("invalid_input", "Apassy does not know this action.")),
    };
    egui_settings::apply_model_action(app, &server, action);
    Ok(state(app))
}

/// "Start the bouncer brain": how it starts.
fn start_mode(app: &mut DesktopApp, mode: &str) -> Answer {
    let Some(server) = app.model_server.clone() else {
        return Err(fail("invalid_input", "Apassy runs no bouncer brain."));
    };
    let Some(start) = StartMode::ALL
        .into_iter()
        .find(|candidate| start_code(*candidate) == mode)
    else {
        return Err(fail(
            "invalid_input",
            "Choose how the bouncer brain starts.",
        ));
    };
    let settings = BouncerSettings {
        start,
        ..server.settings()
    };
    egui_settings::apply_model_action(app, &server, ModelAction::Settings(settings));
    Ok(state(app))
}

/// "Stop after": the minutes without a run before the idle stop.
fn idle(app: &mut DesktopApp, minutes: u64) -> Answer {
    let Some(server) = app.model_server.clone() else {
        return Err(fail("invalid_input", "Apassy runs no bouncer brain."));
    };
    let Some(idle_minutes) = u32::try_from(minutes)
        .ok()
        .filter(|minutes| IDLE_CHOICES.contains(minutes))
    else {
        return Err(fail("invalid_input", "Choose one of the offered times."));
    };
    let settings = BouncerSettings {
        idle_minutes,
        ..server.settings()
    };
    egui_settings::apply_model_action(app, &server, ModelAction::Settings(settings));
    Ok(state(app))
}

/// "Runs on" › This Mac: the owner check names the change.
fn this_mac(app: &mut DesktopApp) -> Answer {
    let on_this_mac = matches!(
        hosting::stored_host(app),
        Some(Ok(ref host)) if host.as_ref().is_none_or(|host| host.kind == BouncerHostKind::ThisMac)
    );
    if !on_this_mac {
        hosting::apply(app, RunsOnAction::ThisMac, None);
    }
    Ok(state(app))
}

/// "My Server…": a new draft with a generated token. The answer has the start commands
/// of the server (they hold no token), never the token.
fn hosting_open(app: &mut DesktopApp) -> Answer {
    hosting::open_server_sheet(app);
    if app.bouncer_host.draft.is_none() {
        return Err(fail("internal", app.status_text.clone()));
    }
    Ok(json!({"commands": docker_run_lines()}))
}

/// Copy the generated token through the backend's clipboard, which clears it.
fn hosting_copy_token(app: &mut DesktopApp) -> Answer {
    let (Some(draft), Some(epoch)) = (
        app.bouncer_host.draft.as_ref(),
        app.owner_ui.session.epoch(),
    ) else {
        return Err(fail("invalid_input", "Choose My Server again."));
    };
    let token = draft.token_copy();
    match app
        .owner
        .clipboard
        .copy_secret(token, epoch, std::time::Instant::now())
    {
        Ok(_) => {
            app.set_ok("Copied. Clears in 30 seconds if the clipboard still holds Apassy's copy.");
        }
        Err(err) => app.set_err(err.message()),
    }
    Ok(state(app))
}

/// "Continue": the address and the token of step 1. An empty `token` keeps the generated
/// one; another is the owner's own. The answer is the consent screen.
fn hosting_continue(app: &mut DesktopApp, request: &Request) -> Answer {
    let token = request.secret("token");
    let Some(draft) = app.bouncer_host.draft.as_mut() else {
        return Err(fail("invalid_input", "Choose My Server again."));
    };
    draft.address = request.str("address").trim().to_owned();
    draft.paste = !token.trim().is_empty();
    draft.set_pasted(&token);
    if !draft.address_ok() {
        return Err(fail("invalid_input", ADDRESS_HINT));
    }
    if !draft.ready() {
        return Err(fail(
            "invalid_input",
            "The token needs 16 to 512 characters, without spaces.",
        ));
    }
    draft.step = hosting::HostingStep::Consent;
    Ok(json!({
        "title": CONSENT_TITLE,
        "lead": format!("Each bouncer request goes to {}.", draft.host()),
        "sent": SENT,
        "never_sent": NEVER_SENT,
        "warning": TRUST_WARNING,
        "note": hosting::consent_note(),
    }))
}

/// "Use My Server": the fresh owner check of the change. The change carries the token,
/// so the draft ends here; the window's sheet is already closed.
fn hosting_submit(app: &mut DesktopApp) -> Answer {
    let Some(change) = app
        .bouncer_host
        .draft
        .as_ref()
        .and_then(hosting::HostingDraft::change)
    else {
        return Err(fail("invalid_input", "Choose My Server again."));
    };
    hosting_close(app);
    app.ask_owner(
        crate::desktop::owner_check::OwnerRequest::ChangeBouncerHosting { change },
        None,
    );
    Ok(state(app))
}

/// End the draft and its token.
fn hosting_close(app: &mut DesktopApp) {
    app.bouncer_host.draft = None;
    if matches!(app.ui.sheet, Some(Sheet::BrainHosting)) {
        app.ui.sheet = None;
    }
}

/// "Apply …" of the computed proposal: only a valid one, with the owner check.
fn apply_proposal(app: &mut DesktopApp) -> Answer {
    let Some(proposed) = app
        .learning
        .proposal
        .as_ref()
        .filter(|proposal| proposal.valid)
        .map(|proposal| proposal.proposed)
    else {
        return Err(fail("invalid_input", "Compute a valid proposal first."));
    };
    learning_ui::ask_apply_calibration(app, proposed, None);
    Ok(state(app))
}

/// "Promote" of the candidate, only when the shadow gate passes and its head set is on
/// the host of the bouncer brain.
fn promote(app: &mut DesktopApp) -> Answer {
    let candidate = match learning_ui::load(app, learning::now(), false) {
        Some(Ok(loaded)) => loaded.candidate,
        _ => None,
    };
    let Some(candidate) = candidate.filter(|candidate| candidate.can_promote()) else {
        return Err(fail(
            "invalid_input",
            "No candidate brain can be promoted now.",
        ));
    };
    learning_ui::ask_promote(app, candidate.id, candidate.model_version, None);
    Ok(state(app))
}

/// "Roll Back to …" of the newest promotion.
fn roll_back(app: &mut DesktopApp) -> Answer {
    let active = match learning_ui::load(app, learning::now(), false) {
        Some(Ok(loaded)) => loaded.active,
        _ => None,
    };
    let Some(active) = active.filter(|active| active.action == ActivationAction::Promote) else {
        return Err(fail("invalid_input", "There is no promotion to roll back."));
    };
    learning_ui::ask_roll_back(app, &active, None);
    Ok(state(app))
}

/// "Upload the Head Sets" to the bouncer brain.
fn upload(app: &mut DesktopApp) -> Answer {
    if let Some(reason) = app
        .model_server
        .as_deref()
        .and_then(learning_ui::no_upload_key)
    {
        return Err(fail("invalid_input", reason));
    }
    if app.learning.training.is_some() {
        return Err(fail("invalid_input", "Wait until the training ends."));
    }
    learning_ui::start_placing(app, &ctx());
    Ok(state(app))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::{call, unlocked_app};
    use crate::broker::approvals::OwnerCheck;

    fn ok(answer: &serde_json::Value) -> &serde_json::Value {
        assert_eq!(answer["ok"], true, "{answer}");
        &answer["result"]
    }

    #[test]
    fn a_new_vault_shows_this_mac_and_nothing_to_learn() {
        let (mut app, _dir) = unlocked_app();
        let answer = call(&mut app, json!({"method": "bouncer"}));
        let bouncer = ok(&answer);
        assert_eq!(bouncer["runs_on"]["kind"], "this_mac", "{bouncer}");
        assert!(bouncer["runs_on"]["note"].is_null());
        // The tests start no model server: no brain rows, and nothing to learn yet.
        assert!(bouncer["brain"].is_null());
        assert_eq!(bouncer["learning"]["empty"], true);
        assert_eq!(bouncer["today"]["allowed"], 0);
        // This Mac again is no change: no owner check.
        let same = call(&mut app, json!({"method": "bouncer_this_mac"}));
        assert!(ok(&same)["owner_check"].is_null(), "{same}");
        // Without a model server the brain calls are refused, not ignored.
        let start = call(
            &mut app,
            json!({"method": "bouncer_brain", "action": "start"}),
        );
        assert_eq!(start["ok"], false);
        let state = call(&mut app, json!({"method": "state"}));
        assert_eq!(state["result"]["areas"]["bouncer"]["training"], false);
    }

    #[test]
    fn my_server_asks_the_owner_and_never_answers_the_token() {
        let (mut app, _dir) = unlocked_app();
        let opened = call(&mut app, json!({"method": "bouncer_hosting_open"}));
        assert!(
            ok(&opened)["commands"]
                .as_str()
                .unwrap()
                .contains("LAYA_API_KEY_FILE")
        );
        let generated = app
            .bouncer_host
            .draft
            .as_ref()
            .expect("draft")
            .token_copy()
            .to_string();
        assert!(!opened.to_string().contains(&generated));

        let wrong = call(
            &mut app,
            json!({"method": "bouncer_hosting_continue", "address": "http://brain.synthetic.ts.net", "token": ""}),
        );
        assert_eq!(wrong["error"]["message"], super::ADDRESS_HINT, "{wrong}");
        let short = call(
            &mut app,
            json!({"method": "bouncer_hosting_continue", "address": "https://brain.synthetic.ts.net", "token": "short"}),
        );
        assert_eq!(short["ok"], false, "{short}");

        let pasted = "SYNTH-pasted-token-0123456789";
        let consent = call(
            &mut app,
            json!({"method": "bouncer_hosting_continue", "address": "https://brain.synthetic.ts.net", "token": pasted}),
        );
        assert_eq!(
            ok(&consent)["lead"],
            "Each bouncer request goes to brain.synthetic.ts.net."
        );
        assert!(!consent.to_string().contains(pasted));

        let asked = call(&mut app, json!({"method": "bouncer_hosting_submit"}));
        assert!(!ok(&asked)["owner_check"].is_null(), "{asked}");
        assert!(
            app.bouncer_host.draft.is_none(),
            "the draft ends with the submit"
        );
        for answer in [&asked, &call(&mut app, json!({"method": "bouncer"}))] {
            let text = answer.to_string();
            assert!(
                !text.contains(pasted) && !text.contains(&generated),
                "{text}"
            );
        }
        // A wrong passphrase changes nothing.
        assert!(
            app.confirm_owner_now(OwnerCheck::passphrase("not the pass 1"))
                .is_err()
        );
        let after = call(&mut app, json!({"method": "bouncer"}));
        assert_eq!(ok(&after)["runs_on"]["kind"], "this_mac");
    }

    #[test]
    fn calibration_proposes_and_resets_without_a_check() {
        let (mut app, _dir) = unlocked_app();
        let computed = call(&mut app, json!({"method": "bouncer_compute"}));
        assert!(ok(&computed)["owner_check"].is_null());
        assert!(app.learning.proposal.is_some());
        // An empty log gives no valid proposal: Apply is refused.
        if !app.learning.proposal.as_ref().unwrap().valid {
            let apply = call(&mut app, json!({"method": "bouncer_apply"}));
            assert_eq!(apply["ok"], false, "{apply}");
        }
        call(&mut app, json!({"method": "bouncer_proposal_dismiss"}));
        assert!(app.learning.proposal.is_none());
        let reset = call(&mut app, json!({"method": "bouncer_reset"}));
        assert!(ok(&reset)["owner_check"].is_null(), "{reset}");
        let promote = call(&mut app, json!({"method": "bouncer_promote"}));
        assert_eq!(promote["ok"], false, "no candidate");
        let roll = call(&mut app, json!({"method": "bouncer_roll_back"}));
        assert_eq!(roll["ok"], false, "no promotion");
    }

    #[test]
    fn the_brain_rows_change_how_it_starts_and_refuse_other_times() {
        use crate::broker::model_server::{BouncerSettings, Host, Layout, ModelServer};
        let (mut app, dir) = unlocked_app();
        let settings_path = dir.path().join("bouncer.json");
        // No uv, no LaunchAgent, and no installed model.
        app.model_server = Some(ModelServer::start_with_host(
            Some(settings_path.clone()),
            BouncerSettings::load(&settings_path),
            Layout {
                script: None,
                laya_dir: dir.path().join("laya"),
                checkpoints: Vec::new(),
                log: dir.path().join("bouncer.log"),
            },
            Host::none(),
        ));
        let answer = call(&mut app, json!({"method": "bouncer"}));
        let brain = &ok(&answer)["brain"];
        assert_eq!(brain["start"]["value"], "when_needed", "{brain}");
        assert_eq!(brain["start"]["options"].as_array().unwrap().len(), 4);
        assert_eq!(brain["idle"]["options"], json!([10, 30, 60]));

        let idle = call(&mut app, json!({"method": "bouncer_idle", "minutes": 10}));
        assert_eq!(idle["ok"], true, "{idle}");
        let odd = call(&mut app, json!({"method": "bouncer_idle", "minutes": 7}));
        assert_eq!(odd["ok"], false, "{odd}");
        let off = call(
            &mut app,
            json!({"method": "bouncer_start_mode", "mode": "off"}),
        );
        assert_eq!(off["ok"], true, "{off}");
        let answer = call(&mut app, json!({"method": "bouncer"}));
        let brain = &ok(&answer)["brain"];
        assert_eq!(brain["state"], "Off", "{brain}");
        assert!(brain["idle"].is_null(), "no idle stop while off");
        let wrong = call(
            &mut app,
            json!({"method": "bouncer_start_mode", "mode": "always"}),
        );
        assert_eq!(wrong["ok"], false);
        let action = call(
            &mut app,
            json!({"method": "bouncer_brain", "action": "nope"}),
        );
        assert_eq!(action["ok"], false);
    }

    #[test]
    fn every_call_is_refused_while_locked() {
        let (mut app, _dir) = unlocked_app();
        call(&mut app, json!({"method": "bouncer_hosting_open"}));
        call(&mut app, json!({"method": "lock"}));
        for method in [
            "bouncer",
            "bouncer_hosting_open",
            "bouncer_hosting_copy_token",
            "bouncer_compute",
            "bouncer_this_mac",
        ] {
            let refused = call(&mut app, json!({"method": method}));
            assert_eq!(refused["error"]["code"], "locked", "{method}: {refused}");
        }
        // The lock ended the draft and its token (`sync_bouncer_host` in the tick).
        app.sync_bouncer_host();
        assert!(app.bouncer_host.draft.is_none());
        let state = call(&mut app, json!({"method": "state"}));
        assert!(state["result"]["areas"]["bouncer"].is_null());
    }
}
