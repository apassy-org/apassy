//! The credentials: the list, the detail, and what the owner does on one credential
//! (`ui::items`, `ui::otp`, `ui::timeline`, the item actions of `ui::folders`).
//!
//! No answer has a secret value, except a value or a code that the owner revealed after
//! an owner check (`revealed_value`, `code_seed`), exactly as the egui page shows it. A
//! copy goes through the backend's own clipboard (`CopyField`, `CopyCode`), never
//! through the window. Guarded actions ask for the owner check and answer `state`.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Answer, Request, fail, model_error, state};
use crate::broker::approvals::action_words;
use crate::contracts::CredentialKind;
use crate::desktop::owner_check::{OwnerRequest, page_text};
use crate::desktop::owner_store::{
    DETAIL_PREFIX, MAX_DETAILS, OwnerDetails, OwnerSummary, SecretForm, field_label,
};
use crate::desktop::ui::folders::{self, FolderTree};
use crate::desktop::ui::items::{self, AccessFacts, EnvState, Looks, Rule};
use crate::desktop::ui::{kit, otp, timeline};
use crate::desktop::ui_prefs::ListOrder;
use crate::desktop::{DesktopApp, DesktopModel, DetailDraft, ExtraField, ItemDraft, Place};
use crate::vault::Environment;
use crate::vault::usage::{UseDecidedBy, UseOutcome};

/// The agent uses that the detail lists at most ("Show All" shows them).
const USES: usize = 50;

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    let id = || request.u64("id");
    Some(match method {
        "items" => items(app),
        "search" => search(app, request.str("query")),
        "set_order" => set_order(app, request.str("order")),
        "item" => id().and_then(|id| item(app, id, request.bool("history"))),
        "edit_form" => id().and_then(|id| edit_form(app, id)),
        "add" => add(app, request),
        "update" => update(app, request),
        "reveal" => id().and_then(|item_id| {
            open(app, item_id)?;
            ask(app, OwnerRequest::Reveal { item_id })
        }),
        "hide" => id().and_then(|id| hide(app, id)),
        "copy_field" => copy_field(app, request),
        "show_code" | "copy_code" => code(app, method, request),
        "hide_code" => id().and_then(|id| {
            open(app, id)?;
            app.owner_ui.session.hide_code(id, request.str("field"));
            app.set_ok("The code is hidden.");
            Ok(state(app))
        }),
        "archive" => id().and_then(|id| archive(app, id)),
        "unarchive" => id().and_then(|item_id| {
            let name = open(app, item_id)?.name;
            ask(app, OwnerRequest::Unarchive { item_id, name })
        }),
        "delete" => delete(app, request),
        "confirm_review" => id().and_then(|item_id| {
            open(app, item_id)?;
            ask(app, OwnerRequest::ConfirmReview { item_id })
        }),
        "remove_passkey" => remove_passkey(app, request),
        "set_always_ask" => id().and_then(|id| {
            let details = open(app, id)?;
            items::set_always_ask(app, None, &details, request.bool("on"));
            Ok(state(app))
        }),
        "set_environment" => set_environment(app, request),
        "remove_rule" => remove_rule(app, request),
        "remove_scope" => request.u64("scope").map(|scope| {
            items::remove_evaluation_scope(app, scope);
            state(app)
        }),
        "move_items" | "add_to_folder" | "remove_from_folder" => {
            change_folders(app, method, request)
        }
        "undo_move" => {
            folders::undo_move(app);
            Ok(state(app))
        }
        _ => return None,
    })
}

/// What the credentials add to `state`: a mark that changes with each change of the
/// vault, and whether a revealed value or code is still shown (it hides itself), so
/// the window reloads only after a change.
pub(super) fn summary(app: &DesktopApp) -> Value {
    let session = &app.owner_ui.session;
    if session.is_locked() {
        return Value::Null;
    }
    json!({
        "changes": session.with_vault(|vault| vault.change_count().ok()).flatten(),
        "revealed": session.next_reveal_expiry().is_some(),
        "undo": !app.ui.move_undo.is_empty(),
    })
}

/// The polls that the egui views of this area ran while they drew. The expiry of the
/// revealed values runs in `poll_owner_flows`; nothing else polls here.
pub(super) fn tick(_app: &mut DesktopApp, _ctx: &eframe::egui::Context) {}

/// The credential `id`, or an error when it is gone or the vault is locked.
fn open(app: &DesktopApp, id: u64) -> Result<OwnerDetails, (&'static str, String)> {
    let details = app.owner_ui.session.details(id).map_err(model_error)?;
    if details.hidden {
        return Err(fail("locked", details.message));
    }
    Ok(details)
}

/// Ask for the owner check of a guarded action. It runs after the check passes.
fn ask(app: &mut DesktopApp, request: OwnerRequest) -> Answer {
    app.ask_owner(request, None);
    Ok(state(app))
}

/// The ids of a call: `ids`, a list of numbers.
fn ids(request: &Request) -> Result<Vec<u64>, (&'static str, String)> {
    let ids: Vec<u64> = request
        .get("ids")
        .as_array()
        .map(|ids| ids.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    if ids.is_empty() {
        return Err(fail("invalid_input", "The call needs `ids`."));
    }
    Ok(ids)
}

// ---- The list. ----

/// The folders and the credentials of the open vault, metadata only, with the line of
/// each row (`list_column`): the username or the kind, and the host or the folder of a
/// look-alike.
fn items(app: &DesktopApp) -> Answer {
    let session = &app.owner_ui.session;
    let summaries = session.search("").map_err(model_error)?;
    let archived = session.archived().map_err(model_error)?;
    let conflicts = session.conflict_copies().map_err(model_error)?;
    let folders = session
        .with_vault(|vault| vault.folders())
        .ok_or_else(|| fail("locked", "The vault is locked."))?
        .map_err(|error| fail("unavailable", error.to_string()))?;
    let tree = FolderTree::load(app);
    let folders: Vec<Value> = folders
        .iter()
        .map(|folder| {
            json!({
                "uuid": folder.uuid,
                "parent": folder.parent,
                "name": folder.name,
                "position": folder.position,
            })
        })
        .collect();
    // Look-alikes among the active credentials tell themselves apart by their host,
    // else by their folder when they are in different folders.
    let active: Vec<&OwnerSummary> = summaries
        .iter()
        .filter(|item| !archived.contains_key(&item.id))
        .collect();
    let mut alike_folder: BTreeMap<u64, Option<String>> = BTreeMap::new();
    for group in items::look_alike_groups(
        active
            .iter()
            .map(|item| (item.id, item.kind, item.name.as_str())),
    ) {
        let labels: Vec<String> = group.iter().map(|id| tree.paths_label(*id)).collect();
        let differ = labels.iter().any(|label| label != &labels[0]);
        for (id, label) in group.iter().zip(labels) {
            alike_folder.insert(*id, differ.then_some(label));
        }
    }
    let rows: Vec<Value> = summaries
        .iter()
        .map(|item| {
            let looks = Looks::of(app, item.id, item.kind, &item.service, &item.name);
            let username = matches!(item.kind, CredentialKind::Login | CredentialKind::Database)
                .then(|| page_text(&items::plain_field(app, item.id, "username")))
                .unwrap_or_default();
            let mut subtitle = if username.is_empty() {
                looks.kind_label.clone()
            } else {
                username.clone()
            };
            if let Some(folder) = alike_folder.get(&item.id) {
                let host = items::list_host(
                    &items::plain_field(app, item.id, "website"),
                    &items::plain_field(app, item.id, "host"),
                );
                subtitle = items::look_alike_line(&subtitle, &host, folder.as_deref());
            }
            let is_archived = archived.contains_key(&item.id);
            json!({
                "id": item.id,
                "name": item.name,
                "kind": kind_name(item.kind),
                "kind_label": item.kind.label(),
                "service": item.service,
                "project": item.project,
                "folders": tree.folders_of(item.id),
                "archived": is_archived,
                "conflict": is_archived && conflicts.contains_key(&item.id),
                "subtitle": subtitle,
                "username": username,
                "production": looks.environment == EnvState::Production,
                "created_at": item.created_at,
            })
        })
        .collect();
    let review: Vec<Value> = session
        .items_needing_review()
        .unwrap_or_default()
        .into_iter()
        .map(|(id, name)| json!({"id": id, "name": name}))
        .collect();
    Ok(json!({
        "folders": folders,
        "items": rows,
        "order": match app.ui.list_order {
            ListOrder::Newest => "newest",
            ListOrder::Name => "name",
        },
        "review": review,
        "undo": (!app.ui.move_undo.is_empty()).then(|| app.ui.move_undo_kind.button()),
    }))
}

/// The credentials that a search finds: name, username, website, host, project,
/// service, and notes (`OwnerSession::search`).
fn search(app: &DesktopApp, query: &str) -> Answer {
    let found = app
        .owner_ui
        .session
        .search(query.trim())
        .map_err(model_error)?;
    let ids: Vec<u64> = found.iter().map(|item| item.id).collect();
    Ok(json!({"ids": ids}))
}

/// The order of the list, kept with the window's preferences.
fn set_order(app: &mut DesktopApp, order: &str) -> Answer {
    let order = match order {
        "newest" => ListOrder::Newest,
        "name" => ListOrder::Name,
        _ => return Err(fail("invalid_input", "Choose Newest First or Name.")),
    };
    app.ui.set_list_order(order);
    Ok(json!({}))
}

// ---- The detail. ----

/// One credential for the detail column (`draw_detail_header`, `draw_detail_body`). A
/// secret field has its value only while the owner revealed it.
#[allow(clippy::too_many_lines)] // One answer for the page: its groups in order.
fn item(app: &DesktopApp, id: u64, history: bool) -> Answer {
    let details = open(app, id)?;
    let session = &app.owner_ui.session;
    let looks = Looks::of(app, id, details.kind, &details.service, &details.name);
    let passkey = items::passkey_of(app, &details);
    // A website or macOS gave the account name of a passkey login: cleaned as the page does.
    let username = if passkey.is_some() {
        page_text(&details.username)
    } else {
        details.username.clone()
    };
    let copyable = |name: &str| session.can_copy_field(id, name, details.revision);
    let secrets: Vec<Value> = details
        .secret_lines
        .iter()
        .filter(|line| !line.name.starts_with(DETAIL_PREFIX))
        .enumerate()
        .map(|(index, line)| {
            // A key or a token says "Secret"; a login says "Password".
            let label = match details.kind {
                CredentialKind::ApiKey | CredentialKind::Custom if index == 0 => {
                    "Secret".to_owned()
                }
                _ => field_label(&line.name),
            };
            json!({
                "name": line.name,
                "label": label,
                "value": session.revealed_value(id, &line.name),
                "copyable": copyable(&line.name),
            })
        })
        .collect();
    let now = kit::now();
    let mut code_shown = false;
    let codes: Vec<Value> = details
        .details
        .iter()
        .filter(|detail| otp::is_otp_detail(detail))
        .map(|line| {
            let code = session
                .code_seed(id, &line.name)
                .map(|seed| otp::Code::at(seed, now));
            code_shown |= matches!(code, Some(Ok(_)));
            match code {
                Some(Ok(code)) => json!({
                    "name": line.name, "label": line.label, "code": code.grouped(),
                    "left": code.left, "period": code.period, "error": null,
                }),
                Some(Err(error)) => json!({
                    "name": line.name, "label": line.label, "code": null,
                    "left": 0, "period": 0, "error": error.to_string(),
                }),
                None => json!({
                    "name": line.name, "label": line.label, "code": null,
                    "left": 0, "period": 0, "error": null,
                }),
            }
        })
        .collect();
    let extra: Vec<Value> = details
        .details
        .iter()
        .filter(|detail| !otp::is_otp_detail(detail))
        .map(|detail| {
            let setup_key = otp::exposes_setup_key(detail);
            json!({
                "name": detail.name,
                "label": detail.label,
                // A visible setup key is never drawn.
                "value": if setup_key { None } else { detail.value.as_deref() },
                "hidden": detail.hidden,
                "setup_key": setup_key,
                "revealed": if detail.hidden { session.revealed_value(id, &detail.name) } else { None },
                "copyable": detail.hidden && copyable(&detail.name),
                "imported": items::is_import_data(detail),
            })
        })
        .collect();
    let variable = session
        .env_binding(id)
        .ok()
        .flatten()
        .map(|binding| binding.env_name)
        .filter(|name| name != &format!("APASSY_ITEM_{id}"));
    let website_detail = details.details.iter().any(|detail| {
        detail
            .value
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
            && crate::browser::site::is_website_field(&detail.name, Some(&detail.label))
    });
    let website =
        items::website_link(&details.website).map(|(host, url)| json!({"host": host, "url": url}));
    let revealed = details.any_revealed();
    let note = match (revealed, code_shown) {
        (true, true) => Some(format!(
            "{} {}",
            details.reveal_warning(),
            otp::clipboard_note()
        )),
        (true, false) => Some(details.reveal_warning().to_owned()),
        (false, true) => Some(format!(
            "The code is visible for 30 seconds, or until you hide it or lock the vault. {}",
            otp::clipboard_note()
        )),
        (false, false) => None,
    };
    let tree = FolderTree::load(app);
    let agents_use_it = !session.secret_fields(id).unwrap_or_default().is_empty();
    Ok(json!({
        "id": details.id,
        "revision": details.revision,
        "name": details.name,
        "kind": kind_name(details.kind),
        "kind_label": looks.kind_label,
        "provider": looks.provider,
        "cap": looks.environment.cap().map(|(label, red)| json!({"label": label, "production": red})),
        "service": details.service,
        "project": details.project,
        "username": username,
        "website": details.website,
        "website_link": website,
        "add_website": details.kind == CredentialKind::Login
            && details.website.is_empty()
            && !website_detail
            && !details.archived
            && passkey.is_none(),
        "host": details.host,
        "database_name": details.database_name,
        "public_label": details.public_label,
        "variable": variable,
        "notes": details.notes,
        "archived": details.archived,
        "secrets": secrets,
        "codes": codes,
        "details": extra,
        "revealed": revealed,
        "note": note,
        "folders": tree.folders_of(id),
        "folder_label": tree.paths_label(id),
        "can_add_folder": tree.can_add(id),
        "can_add_detail": details.details.len() < MAX_DETAILS,
        "conflict": conflict(app, id, details.archived),
        "review": items::review_rows(app, id).map(|rows| json!({
            "note": items::REVIEW_NOTE,
            "rows": rows.iter().map(|(term, value)| json!({"label": term, "value": value})).collect::<Vec<_>>(),
        })),
        "environment_question": if details.archived { None } else { items::environment_question_text(app, &details) },
        "passkey": passkey.map(|passkey| {
            let info = &passkey.info;
            json!({
                "website": page_text(&info.rp_id),
                "account": page_text(&info.user_name),
                "display_name": page_text(&info.user_display_name),
                "credential_id": items::short_credential_id(&info.credential_id),
                "has_password": passkey.has_password,
            })
        }),
        "agents_use_it": agents_use_it,
        "uses": if agents_use_it { uses(app, id, now) } else { Vec::new() },
        "scopes": scopes(app, id),
        "rules": if agents_use_it { rules(app, id, now) } else { Vec::new() },
        "access": agents_use_it.then(|| access(app, &details)),
        "history": history.then(|| item_history(app, id, now)),
        "footer": footer(app, &details, now),
    }))
}

/// "Restored conflict copy" or "Current version" (`conflict_detail`): the other side of
/// a sync conflict, without a value of either version.
fn conflict(app: &DesktopApp, id: u64, archived: bool) -> Value {
    let session = &app.owner_ui.session;
    let conflicts = session.conflict_copies().unwrap_or_default();
    if conflicts.is_empty() {
        return Value::Null;
    }
    let items = session.search("").unwrap_or_default();
    let archives = session.archived().unwrap_or_default();
    if let Some(original) = conflicts.get(&id) {
        let current = original.and_then(|original| items.iter().find(|item| item.id == original));
        let text = match current {
            Some(current) if !archives.contains_key(&current.id) => format!(
                "The current version is active: {}. This copy keeps the other version from sync.",
                current.name
            ),
            Some(current) => format!(
                "The current version is archived: {}. This copy keeps the other version from sync.",
                current.name
            ),
            None => "The original credential is no longer in this vault. This copy keeps the other version from sync.".to_owned(),
        };
        let links: Vec<Value> = current
            .map(|current| json!({"id": current.id, "name": "Open Current Version"}))
            .into_iter()
            .collect();
        return json!({
            "title": if archived { "Conflict Copy" } else { "Restored Conflict Copy" },
            "text": text,
            "links": links,
        });
    }
    let copies: Vec<Value> = items
        .iter()
        .filter(|item| {
            conflicts.get(&item.id) == Some(&Some(id)) && archives.contains_key(&item.id)
        })
        .map(|item| json!({"id": item.id, "name": item.name}))
        .collect();
    if copies.is_empty() {
        return Value::Null;
    }
    json!({
        "title": if archived { "Current Version · Archived" } else { "Current Version · Active" },
        "text": "Sync kept this version as the current version. The other versions stay in archived conflict copies.",
        "links": copies,
    })
}

/// "Agent use": the newest uses, each with how it ended.
fn uses(app: &DesktopApp, id: u64, now: u64) -> Vec<Value> {
    app.owner_ui
        .session
        .with_vault(|vault| vault.item_uses(id, USES))
        .and_then(Result::ok)
        .unwrap_or_default()
        .iter()
        .map(|item_use| {
            let (_, outcome) = items::use_outcome(item_use);
            let mark = match (item_use.outcome, item_use.decided_by) {
                (UseOutcome::Allowed, UseDecidedBy::Owner) => "owner",
                (UseOutcome::Allowed, _) => "allowed",
                (UseOutcome::Denied | UseOutcome::Refused, _) => "refused",
                (UseOutcome::TimedOut, _) => "timed_out",
            };
            json!({
                "id": item_use.id,
                "who": format!("{} in {}", item_use.agent_name, item_use.project_label),
                "command": item_use.command_summary,
                "outcome": outcome,
                "mark": mark,
                "when": kit::relative_time(item_use.at, now),
            })
        })
        .collect()
}

/// "Stored bouncer scopes": legacy records, inspectable and removable.
fn scopes(app: &DesktopApp, id: u64) -> Vec<Value> {
    let session = &app.owner_ui.session;
    let Ok(scopes) = session.evaluation_scopes(id) else {
        return Vec::new();
    };
    let agents = session.agents().unwrap_or_default();
    scopes
        .iter()
        .map(|scope| {
            let agent = agents
                .iter()
                .find(|agent| agent.id == scope.agent_id)
                .map_or_else(|| format!("Agent {}", scope.agent_id), |agent| agent.name.clone());
            let hosts = if scope.hosts.is_empty() {
                "No destination host".to_owned()
            } else {
                scope.hosts.join(", ")
            };
            json!({
                "id": scope.id,
                "title": format!("{agent} · {} in {}", action_words(scope.action), scope.project.label),
                "line": format!("{} · {hosts}", scope.project.key),
                "exact": scope.command_binding.is_some(),
            })
        })
        .collect()
}

/// "Rules from your answers", in the order of the page.
fn rules(app: &DesktopApp, id: u64, now: u64) -> Vec<Value> {
    items::rules_of(app, id)
        .iter()
        .map(|rule| {
            json!({
                "title": rule.title(),
                "line": match rule {
                    Rule::Answer(answer) => Some(items::answer_line(answer, now)),
                    Rule::Exception(..) => None,
                },
                // Removing an exception gives authority back: the owner check first.
                "checked": matches!(rule, Rule::Exception(..)),
            })
        })
        .collect()
}

/// "Agent Access": what decides each use, "Always ask me", the environment, and the
/// known hosts (`agent_settings_group`).
fn access(app: &DesktopApp, details: &OwnerDetails) -> Value {
    let id = details.id;
    let session = &app.owner_ui.session;
    let always_ask = session
        .with_vault(|vault| vault.always_ask(id))
        .and_then(Result::ok)
        .unwrap_or(false);
    let state = EnvState::of(app, id);
    let (environment, set) = match state {
        EnvState::None => ("Not set".to_owned(), false),
        EnvState::Unconfirmed(_) => ("Not confirmed".to_owned(), true),
        EnvState::Known(environment) => (items::environment_label(environment).to_owned(), true),
        EnvState::Production => ("Production".to_owned(), true),
    };
    let by_owner = session
        .with_vault(|vault| vault.declaration_sources(id))
        .and_then(Result::ok)
        .is_some_and(|sources| sources == crate::vault::DeclarationSources::default());
    let hosts = items::bouncer_hosts(app, id);
    let declaration = match state {
        EnvState::None => None,
        _ if by_owner => Some("Set by you"),
        _ => Some("Set automatically"),
    };
    json!({
        "status": AccessFacts::of(app, details).status(),
        "always_ask": always_ask,
        "always_ask_note": items::ALWAYS_ASK_NOTE,
        "environment": environment,
        // Without a declaration the environment is chosen in the declaration sheet.
        "can_choose_environment": set,
        "environment_note": items::environment_note(state),
        "hosts": hosts,
        "hosts_note": hosts.is_empty().then_some(items::NO_HOST_NOTE),
        "declaration": declaration,
    })
}

/// "Show History": the changes of the credential and the agent requests with it.
fn item_history(app: &DesktopApp, id: u64, now: u64) -> Value {
    let session = &app.owner_ui.session;
    let events: Vec<Value> = session
        .item_events(id, crate::vault::MAX_ITEM_EVENTS)
        .unwrap_or_default()
        .iter()
        .map(|event| {
            let (text, detail, _) = timeline::event_text(event);
            json!({"id": event.id, "text": text, "detail": detail, "when": kit::relative_time(event.at, now)})
        })
        .collect();
    let requests: Vec<Value> = session
        .item_activity(id, crate::vault::MAX_ACTIVITY_ROWS)
        .unwrap_or_default()
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "agent": row.agent,
                "operation": row.operation,
                "decision": match row.decision {
                    crate::vault::ActivityDecision::Allow => "Allowed",
                    crate::vault::ActivityDecision::Deny => "Denied",
                    crate::vault::ActivityDecision::Error => "Failed",
                },
                "reason": row.reason,
                "when": kit::relative_time(row.at, now),
            })
        })
        .collect();
    json!({"events": events, "requests": requests})
}

/// "Imported from 1Password · Added … · Changed …" (`footer`).
fn footer(app: &DesktopApp, details: &OwnerDetails, now: u64) -> String {
    let times = app
        .owner_ui
        .session
        .item_times()
        .ok()
        .and_then(|times| times.get(&details.id).copied())
        .unwrap_or_default();
    let imported: Vec<_> = details
        .details
        .iter()
        .filter(|detail| items::is_import_data(detail))
        .collect();
    let mut parts = Vec::new();
    if !imported.is_empty() {
        parts.push(
            if imported
                .iter()
                .any(|detail| detail.label.starts_with("1Password "))
            {
                "Imported from 1Password"
            } else {
                "Imported"
            }
            .to_owned(),
        );
    }
    if let Some(added) = times.added {
        parts.push(format!("Added {}", kit::relative_time(added, now)));
    }
    if let Some(changed) = times
        .changed
        .filter(|changed| Some(*changed) != times.added)
    {
        parts.push(format!("Changed {}", kit::relative_time(changed, now)));
    }
    parts.join(" · ")
}

// ---- Actions on one credential. ----

/// Hide every revealed value and code of the credential.
fn hide(app: &mut DesktopApp, id: u64) -> Answer {
    open(app, id)?;
    app.owner_ui.session.hide(id).map_err(model_error)?;
    for detail in open(app, id)?
        .details
        .iter()
        .filter(|detail| otp::is_otp_detail(detail))
    {
        app.owner_ui.session.hide_code(id, &detail.name);
    }
    app.set_ok("The values are hidden.");
    Ok(state(app))
}

/// Copy one secret field after the owner check, at the revision that the owner saw. A
/// row of the list names neither: its first secret field at the current revision.
fn copy_field(app: &mut DesktopApp, request: &Request) -> Answer {
    let item_id = request.u64("id")?;
    let details = open(app, item_id)?;
    let revision = request.u64("revision").unwrap_or(details.revision);
    let field = match request.opt_str("field") {
        Some(field) => field.to_owned(),
        None => details
            .secret_lines
            .iter()
            .find(|line| !line.name.starts_with(DETAIL_PREFIX))
            .map(|line| line.name.clone())
            .ok_or_else(|| fail("not_found", "This credential has no secret to copy."))?,
    };
    if !app
        .owner_ui
        .session
        .can_copy_field(item_id, &field, revision)
    {
        return Err(fail(
            "conflict",
            "The credential changed. Look at it again and copy.",
        ));
    }
    ask(
        app,
        OwnerRequest::CopyField {
            item_id,
            field,
            revision,
        },
    )
}

/// Show or copy the code of one one-time password, each with its own owner check.
fn code(app: &mut DesktopApp, method: &str, request: &Request) -> Answer {
    let item_id = request.u64("id")?;
    let field = request.str("field").to_owned();
    let details = open(app, item_id)?;
    if !details
        .details
        .iter()
        .any(|detail| otp::is_otp_detail(detail) && detail.name == field)
    {
        return Err(fail(
            "not_found",
            "This credential has no such one-time password.",
        ));
    }
    ask(
        app,
        if method == "show_code" {
            OwnerRequest::ShowCode { item_id, field }
        } else {
            OwnerRequest::CopyCode { item_id, field }
        },
    )
}

/// Archive: it only takes authority away, so it needs no owner check (`archive_sheet`).
fn archive(app: &mut DesktopApp, id: u64) -> Answer {
    let name = open(app, id)?.name;
    app.owner_ui.session.archive(id).map_err(model_error)?;
    app.set_ok(format!("{name} is archived. Agents cannot use it."));
    Ok(state(app))
}

/// Delete for good, at the revision that the owner saw, after the owner check (FLOW-19).
fn delete(app: &mut DesktopApp, request: &Request) -> Answer {
    let item_id = request.u64("id")?;
    let revision = request.u64("revision")?;
    let name = open(app, item_id)?.name;
    ask(
        app,
        OwnerRequest::DeleteItem {
            item_id,
            revision,
            name,
        },
    )
}

/// Remove the passkey of a login, or delete a login that has no password, after the
/// owner check (`removal_sheet`). The revision is the one the owner saw.
fn remove_passkey(app: &mut DesktopApp, request: &Request) -> Answer {
    let item_id = request.u64("id")?;
    let revision = request.u64("revision")?;
    let details = open(app, item_id)?;
    let Some(passkey) = items::passkey_of(app, &details) else {
        return Err(fail("not_found", "This login has no passkey."));
    };
    if details.revision != revision {
        return Err(fail(
            "conflict",
            "The login changed. Select the action again and read the warning.",
        ));
    }
    ask(
        app,
        OwnerRequest::RemovePasskey {
            item_id,
            revision,
            name: details.name,
            delete_login: !passkey.has_password,
        },
    )
}

/// The environment as the owner's answer: production at once, another one after the
/// owner check (`set_environment`). A credential without a declaration sets it in the
/// declaration sheet.
fn set_environment(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    let environment = match request.str("environment") {
        "production" => Environment::Production,
        "staging" => Environment::Staging,
        "development" => Environment::Development,
        "local" => Environment::Local,
        _ => return Err(fail("invalid_input", "Choose an environment.")),
    };
    let details = open(app, id)?;
    if EnvState::of(app, id) == EnvState::None {
        return Err(fail(
            "invalid_input",
            "This credential has no declaration yet. Set the environment in its declaration.",
        ));
    }
    items::set_environment(app, None, &details, environment);
    Ok(state(app))
}

/// Remove one rule of the page, by its place in `rules`.
fn remove_rule(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    let index = usize::try_from(request.u64("index")?).unwrap_or(usize::MAX);
    open(app, id)?;
    let Some(rule) = items::rules_of(app, id).into_iter().nth(index) else {
        return Err(fail("not_found", "The rule is gone."));
    };
    items::remove_rule(app, None, rule);
    Ok(state(app))
}

/// "Move to Folder…", "Add to Folder…", "Remove from This Folder" for the chosen
/// credentials, in one transaction with an Undo (`ui::folders`). `place` is the folder
/// of the list (null: All Credentials): a move replaces the folder through which each
/// credential is in that list.
fn change_folders(app: &mut DesktopApp, method: &str, request: &Request) -> Answer {
    let ids = ids(request)?;
    if app.owner_ui.session.is_locked() {
        return Err(fail("locked", "The vault is locked."));
    }
    let folder = request.opt_str("folder").map(str::to_owned);
    let place = Place::Folder(request.opt_str("place").map(str::to_owned));
    let before = std::mem::replace(&mut app.place, place);
    let changed = match (method, &folder) {
        ("move_items", _) => folders::move_items(app, &ids, folder.as_deref()),
        ("add_to_folder", Some(folder)) => folders::add_items(app, &ids, folder),
        ("remove_from_folder", Some(folder)) => folders::remove_items(app, &ids, folder),
        _ => {
            app.place = before;
            return Err(fail("invalid_input", "Choose a folder."));
        }
    };
    app.place = before;
    Ok(json!({
        "changed": changed,
        "undo": (changed && !app.ui.move_undo.is_empty()).then(|| app.ui.move_undo_kind.button()),
        "state": state(app),
    }))
}

// ---- Adding and editing. ----

/// A login or an API key with one secret value, in an optional folder.
fn add(app: &mut DesktopApp, request: &Request) -> Answer {
    let field = |name: &str| request.str(name).trim().to_owned();
    let secret = request.secret("secret");
    let kind = match request.str("kind") {
        "login" => CredentialKind::Login,
        "api_key" => CredentialKind::ApiKey,
        _ => return Err(fail("invalid_input", "Choose Login or API key.")),
    };
    let draft = ItemDraft {
        name: field("name"),
        kind,
        username: field("username"),
        website: field("website"),
        ..ItemDraft::default()
    };
    let mut secrets = SecretForm::default();
    match kind {
        CredentialKind::Login => secrets.password = secret.to_string(),
        _ => secrets.token = secret.to_string(),
    }
    let folder = request.opt_str("folder");
    let summary = app
        .owner_ui
        .session
        .add_in_folder(&draft, &secrets, folder)
        .map_err(model_error)?;
    app.set_ok("The credential is saved.");
    Ok(json!({"id": summary.id}))
}

/// The stored values for the edit sheet (`open_edit`): the plain fields and the custom
/// details. A hidden detail and every secret field come blank: blank keeps the value.
fn edit_form(app: &DesktopApp, id: u64) -> Answer {
    let details = open(app, id)?;
    let draft = details.to_draft();
    let fields: Vec<Value> = DesktopModel::extra_fields(details.kind)
        .iter()
        .map(|field| {
            let (key, value) = match field {
                ExtraField::Username => ("username", &draft.username),
                ExtraField::Website => ("website", &draft.website),
                ExtraField::Host => ("host", &draft.host),
                ExtraField::DatabaseName => ("database_name", &draft.database_name),
                ExtraField::FieldName => ("field_name", &draft.field_name),
                ExtraField::PublicLabel => ("public_label", &draft.public_label),
            };
            let label = if *field == ExtraField::PublicLabel {
                "Public key"
            } else {
                field.label()
            };
            json!({"key": key, "label": label, "value": value})
        })
        .collect();
    // The secret inputs of the kind (`secret_rows`).
    let secrets: Vec<Value> = match details.kind {
        CredentialKind::ApiKey => vec![json!({"key": "token", "label": "Token"})],
        CredentialKind::Login | CredentialKind::Database => {
            vec![json!({"key": "password", "label": "Password"})]
        }
        CredentialKind::SshKey => vec![
            json!({"key": "private_key", "label": "Private key"}),
            json!({"key": "key_passphrase", "label": "Key passphrase"}),
        ],
        CredentialKind::Custom => vec![json!({"key": "custom_value", "label": "Secret value"})],
    };
    let custom: Vec<Value> = draft
        .details
        .iter()
        .map(|detail| {
            json!({
                "label": detail.label,
                "value": detail.value,
                "hidden": detail.hidden,
                "stored": detail.stored,
                "locked": detail.hidden && crate::otp::is_otp_label(&detail.label),
            })
        })
        .collect();
    // A login that signs in with a passkey and has no password needs no password.
    let passkey_only = details.kind == CredentialKind::Login
        && items::passkey_of(app, &details).is_some_and(|passkey| !passkey.has_password);
    Ok(json!({
        "id": id,
        "revision": details.revision,
        "kind": kind_name(details.kind),
        "kind_label": details.kind.label(),
        "name": draft.name,
        "fields": fields,
        "secrets": secrets,
        "service": draft.service,
        "project": draft.project,
        "notes": draft.notes,
        "details": custom,
        "max_details": MAX_DETAILS,
        "otp_label": crate::otp::LABEL,
        "passkey_only": passkey_only,
    }))
}

/// Save the edit sheet at the revision it opened with (`save_edit`). Blank secret
/// inputs keep their stored values; a setup key typed as a visible detail becomes a
/// hidden one, as the egui form does before it draws.
fn update(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    let revision = request.u64("revision")?;
    let current = open(app, id)?;
    let mut draft = current.to_draft();
    draft.name = request.str("name").to_owned();
    for (key, slot) in [
        ("username", &mut draft.username),
        ("website", &mut draft.website),
        ("host", &mut draft.host),
        ("database_name", &mut draft.database_name),
        ("field_name", &mut draft.field_name),
        ("public_label", &mut draft.public_label),
        ("service", &mut draft.service),
        ("project", &mut draft.project),
        ("notes", &mut draft.notes),
    ] {
        if let Some(value) = request.opt_str(key) {
            value.clone_into(slot);
        }
    }
    let rows = request
        .get("details")
        .as_array()
        .cloned()
        .unwrap_or_default();
    if rows.len() > MAX_DETAILS {
        return Err(fail(
            "invalid_input",
            format!("A credential has at most {MAX_DETAILS} custom details."),
        ));
    }
    draft.details = rows
        .iter()
        .map(|row| DetailDraft {
            label: row["label"].as_str().unwrap_or_default().to_owned(),
            value: row["value"].as_str().unwrap_or_default().to_owned(),
            hidden: row["hidden"].as_bool().unwrap_or(false),
            stored: row["stored"].as_str().map(str::to_owned),
        })
        .collect();
    let mut secrets = SecretForm::default();
    for (key, slot) in [
        ("token", &mut secrets.token),
        ("password", &mut secrets.password),
        ("private_key", &mut secrets.private_key),
        ("key_passphrase", &mut secrets.key_passphrase),
        ("custom_value", &mut secrets.custom_value),
    ] {
        slot.push_str(&request.secret(key));
    }
    if let Some(values) = request.get("detail_secrets").as_array() {
        for (slot, value) in secrets.details.iter_mut().zip(values) {
            slot.push_str(value.as_str().unwrap_or_default());
        }
    }
    for (detail, secret) in draft.details.iter_mut().zip(secrets.details.iter_mut()) {
        if !detail.hidden
            && (crate::otp::is_otp_label(&detail.label) || crate::otp::is_totp_uri(&detail.value))
        {
            items::set_hidden(detail, secret, true);
        }
    }
    otp::check_form(&draft, &secrets).map_err(|message| fail("invalid_input", message))?;
    let session = &mut app.owner_ui.session;
    if session.is_unchanged(id, &draft, &secrets).unwrap_or(false) {
        app.set_note("There are no changes to save.");
        return Ok(json!({"changed": false}));
    }
    session
        .update(id, revision, &draft, &secrets)
        .map_err(model_error)?;
    // The item changed, so the suggestion can change (goal item B4).
    app.owner_ui.declaration_form = app
        .owner_ui
        .session
        .declaration_form(id)
        .unwrap_or_default();
    app.set_ok("The credential is updated.");
    Ok(json!({"changed": true}))
}

pub(super) fn kind_name(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::ApiKey => "api_key",
        CredentialKind::Login => "login",
        CredentialKind::SshKey => "ssh_key",
        CredentialKind::Database => "database",
        CredentialKind::Custom => "custom",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::tests::{PASS, call, unlocked_app};
    use crate::broker::approvals::OwnerCheck;
    use crate::contracts::CredentialKind;
    use crate::desktop::owner_store::SecretForm;
    use crate::desktop::{DesktopApp, DetailDraft, ItemDraft};

    const PASSWORD: &str = "headless-login-password-9";
    const RECOVERY: &str = "headless-recovery-code-7";
    const SEED: &str = "JBSWY3DPEHPK3PXP";

    /// A login with a website, a password, a one-time password, and a hidden detail.
    fn login(app: &mut DesktopApp) -> u64 {
        let mut secrets = SecretForm::default();
        secrets.password = PASSWORD.to_owned();
        secrets.details[0] = SEED.to_owned();
        secrets.details[1] = RECOVERY.to_owned();
        let hidden = |label: &str| DetailDraft {
            label: label.to_owned(),
            hidden: true,
            ..DetailDraft::default()
        };
        app.owner_ui
            .session
            .add(
                &ItemDraft {
                    name: "GitHub".to_owned(),
                    kind: CredentialKind::Login,
                    username: "octo@example.test".to_owned(),
                    website: "https://github.com/login".to_owned(),
                    details: vec![hidden(crate::otp::LABEL), hidden("Recovery code")],
                    ..ItemDraft::default()
                },
                &secrets,
            )
            .expect("add")
            .id
    }

    fn ok(answer: &Value) -> &Value {
        assert_eq!(answer["ok"], true, "{answer}");
        &answer["result"]
    }

    fn assert_no_secret(answer: &Value) {
        let text = answer.to_string();
        for secret in [PASSWORD, RECOVERY, SEED] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    #[test]
    fn the_list_and_the_detail_answer_metadata_only() {
        let (mut app, _dir) = unlocked_app();
        let id = login(&mut app);
        let listed = call(&mut app, json!({"method": "items"}));
        let row = &ok(&listed)["items"][0];
        assert_eq!(row["subtitle"], "octo@example.test");
        assert_eq!(row["username"], "octo@example.test");
        assert_no_secret(&listed);

        let detail = call(
            &mut app,
            json!({"method": "item", "id": id, "history": true}),
        );
        let result = ok(&detail);
        assert_eq!(result["secrets"][0]["label"], "Password");
        assert_eq!(result["secrets"][0]["value"], Value::Null);
        assert_eq!(result["codes"][0]["code"], Value::Null);
        assert_eq!(result["website_link"]["host"], "github.com");
        assert_eq!(result["details"][0]["revealed"], Value::Null);
        assert!(
            result["history"]["events"]
                .as_array()
                .is_some_and(|e| !e.is_empty())
        );
        assert_no_secret(&detail);

        let found = call(&mut app, json!({"method": "search", "query": "octo"}));
        assert_eq!(ok(&found)["ids"], json!([id]));
        let form = call(&mut app, json!({"method": "edit_form", "id": id}));
        assert_eq!(ok(&form)["fields"][0]["key"], "username");
        assert_no_secret(&form);
        assert_no_secret(&call(&mut app, json!({"method": "state"})));
    }

    #[test]
    fn a_reveal_and_a_code_wait_for_the_owner_check() {
        let (mut app, _dir) = unlocked_app();
        let id = login(&mut app);
        let asked = call(&mut app, json!({"method": "reveal", "id": id}));
        assert!(ok(&asked)["owner_check"].is_object(), "{asked}");
        assert_no_secret(&call(&mut app, json!({"method": "item", "id": id})));
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        let shown = call(&mut app, json!({"method": "item", "id": id}));
        // The value the owner revealed, and only the password and the hidden detail.
        assert_eq!(ok(&shown)["secrets"][0]["value"], PASSWORD);
        assert_eq!(ok(&shown)["details"][0]["revealed"], RECOVERY);
        assert!(!shown.to_string().contains(SEED));
        ok(&call(&mut app, json!({"method": "hide", "id": id})));
        assert_no_secret(&call(&mut app, json!({"method": "item", "id": id})));

        let field = ok(&call(&mut app, json!({"method": "item", "id": id})))["codes"][0]["name"]
            .as_str()
            .expect("code field")
            .to_owned();
        let asked = call(
            &mut app,
            json!({"method": "show_code", "id": id, "field": field}),
        );
        assert!(ok(&asked)["owner_check"].is_object());
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        let code = call(&mut app, json!({"method": "item", "id": id}));
        assert_eq!(
            ok(&code)["codes"][0]["code"].as_str().map(str::len),
            Some(7)
        );
        assert_no_secret(&code);

        let copy = call(
            &mut app,
            json!({"method": "copy_field", "id": id, "field": "password", "revision": 999}),
        );
        assert_eq!(copy["error"]["code"], "conflict");
    }

    #[test]
    fn edit_keeps_blank_secrets_and_refuses_a_stale_revision() {
        let (mut app, _dir) = unlocked_app();
        let id = login(&mut app);
        let form = call(&mut app, json!({"method": "edit_form", "id": id}));
        let form = ok(&form).clone();
        let saved = call(
            &mut app,
            json!({
                "method": "update", "id": id, "revision": form["revision"],
                "name": "GitHub work", "username": "octo@example.test",
                "website": "github.com", "details": form["details"], "notes": "2FA on",
            }),
        );
        assert_eq!(ok(&saved)["changed"], true);
        let password = app
            .owner_ui
            .session
            .with_vault(|vault| vault.reveal(id, "password").map(|v| v.expose().to_owned()))
            .expect("unlocked")
            .expect("password");
        assert_eq!(password, PASSWORD);
        let detail = call(&mut app, json!({"method": "item", "id": id}));
        assert_eq!(ok(&detail)["name"], "GitHub work");
        assert_eq!(ok(&detail)["notes"], "2FA on");
        let stale = call(
            &mut app,
            json!({"method": "update", "id": id, "revision": form["revision"], "name": "Again"}),
        );
        assert_eq!(stale["ok"], false);
    }

    #[test]
    fn archive_delete_and_move_with_undo() {
        let (mut app, _dir) = unlocked_app();
        let id = login(&mut app);
        ok(&call(&mut app, json!({"method": "archive", "id": id})));
        assert_eq!(
            ok(&call(&mut app, json!({"method": "items"})))["items"][0]["archived"],
            true
        );
        let asked = call(&mut app, json!({"method": "unarchive", "id": id}));
        assert!(ok(&asked)["owner_check"].is_object());
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        assert_eq!(
            ok(&call(&mut app, json!({"method": "items"})))["items"][0]["archived"],
            false
        );

        let folder = crate::desktop::ui::folders::create(&mut app, None, "Work").expect("folder");
        let moved = call(
            &mut app,
            json!({"method": "move_items", "ids": [id], "folder": folder.uuid, "place": null}),
        );
        assert_eq!(ok(&moved)["undo"], "Undo Move");
        assert_eq!(
            ok(&call(&mut app, json!({"method": "items"})))["items"][0]["folders"],
            json!([folder.uuid])
        );
        ok(&call(&mut app, json!({"method": "undo_move"})));
        assert_eq!(
            ok(&call(&mut app, json!({"method": "items"})))["items"][0]["folders"],
            json!([])
        );

        let revision = ok(&call(&mut app, json!({"method": "item", "id": id})))["revision"].clone();
        let asked = call(
            &mut app,
            json!({"method": "delete", "id": id, "revision": revision}),
        );
        assert!(ok(&asked)["owner_check"].is_object());
        assert_eq!(
            ok(&call(&mut app, json!({"method": "items"})))["items"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        assert_eq!(
            ok(&call(&mut app, json!({"method": "items"})))["items"]
                .as_array()
                .map(Vec::len),
            Some(0)
        );
    }

    #[test]
    fn a_locked_vault_refuses_every_call() {
        let (mut app, _dir) = unlocked_app();
        let id = login(&mut app);
        ok(&call(&mut app, json!({"method": "lock"})));
        for request in [
            json!({"method": "items"}),
            json!({"method": "item", "id": id}),
            json!({"method": "edit_form", "id": id}),
            json!({"method": "reveal", "id": id}),
            json!({"method": "archive", "id": id}),
            json!({"method": "delete", "id": id, "revision": 1}),
            json!({"method": "update", "id": id, "revision": 1, "name": "X"}),
            json!({"method": "move_items", "ids": [id], "folder": null}),
        ] {
            let answer = call(&mut app, request.clone());
            assert_eq!(answer["ok"], false, "{request} {answer}");
        }
        assert!(app.owner.check.is_none());
    }
}
