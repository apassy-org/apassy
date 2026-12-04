//! Organizing the credentials: New Credential with its paste, login, and other routes
//! (`ui::new_credential`, the add sheet of `ui::items`), the folder sheets
//! (`ui::folders`), the 1Password import (`ui::import`), duplicates and their merge
//! (`ui::duplicates`), and the "Hosts and risk" sheets of a credential: declaration,
//! command settings, connector (`ui::items`).
//!
//! A paste is a secret: the window sends it with each call (`text`, erased on drop), and
//! the backend detects it again. No answer has a secret value: a paste comes back masked
//! as the egui field shows it (`sk_test_••••`), the import preview has titles and
//! labels, the duplicates have titles. Saving a declaration, a variable, or a connector
//! asks for the owner check, as the egui sheets do; a new credential, a folder change,
//! an import, and a merge do not (they move no authority).

use serde_json::{Value, json};

use super::{Answer, Request, fail, model_error, state};
use crate::broker::profile::REPORTING_API_V0;
use crate::contracts::CredentialKind;
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::owner_store::{SecretForm, field_label};
use crate::desktop::ui::folders::{self, FolderTree};
use crate::desktop::ui::items;
use crate::desktop::ui::{Sheet, duplicates, new_credential, otp};
use crate::desktop::{DesktopApp, DesktopModel, DetailDraft, ExtraField, ItemDraft};
use crate::vault::detect::{self, Detected};
use crate::vault::{EnvDelivery, Environment, Reversibility, RiskLevel, Scope, providers};

/// The calls of this area. Each needs an open, unlocked vault.
const METHODS: &[&str] = &[
    "add",
    "new_form",
    "detect_paste",
    "add_pasted",
    "create_folder",
    "rename_folder",
    "move_folder",
    "delete_folder",
    "import_read",
    "import_run",
    "import_delete_file",
    "import_close",
    "duplicates",
    "merge_duplicates",
    "merge_identical",
    "hosts_and_risk",
    "declaration_form",
    "save_declaration",
    "variable_form",
    "save_variable",
    "remove_variable",
    "connector_form",
    "save_connector",
    "remove_connector",
];

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    if !METHODS.contains(&method) {
        return None;
    }
    if app.owner_ui.session.is_locked() {
        return Some(Err(fail("locked", "The vault is locked.")));
    }
    let id = || request.u64("id");
    Some(match method {
        "add" => add(app, request),
        "new_form" => new_form(request),
        "detect_paste" => Ok(detect_paste(&request.secret("text"))),
        "add_pasted" => add_pasted(app, request),
        "create_folder" => create_folder(app, request),
        "rename_folder" => rename_folder(app, request),
        "move_folder" => move_folder(app, request),
        "delete_folder" => delete_folder(app, request),
        "import_read" => import_read(app, request),
        "import_run" => import_run(app, request),
        "import_delete_file" => {
            app.import.delete_file();
            Ok(import_answer(app))
        }
        "import_close" => {
            app.import.forget();
            Ok(json!({}))
        }
        "duplicates" => Ok(duplicate_groups(app)),
        "merge_duplicates" => merge_duplicates(app, request),
        "merge_identical" => merge_identical(app),
        "hosts_and_risk" => id().map(|id| hosts_and_risk(app, id)),
        "declaration_form" => id().and_then(|id| declaration_form(app, id, request)),
        "save_declaration" => save_declaration(app, request),
        "variable_form" => id().and_then(|id| variable_form(app, id)),
        "save_variable" => save_variable(app, request),
        "remove_variable" => id().map(|id| {
            let result = app.owner_ui.session.clear_env_binding(id);
            app.apply(result, "The variable and its process grants are removed.");
            state(app)
        }),
        "connector_form" => id().map(|id| connector_form(app, id)),
        "save_connector" => save_connector(app, request),
        "remove_connector" => id().map(|id| {
            let result = app.owner_ui.session.clear_connector(id);
            app.apply(result, "The connector and its grants are removed.");
            state(app)
        }),
        _ => return None,
    })
}

/// The folder of a call: a UUID, or null for the top level.
fn folder_of(request: &Request) -> Option<String> {
    request
        .opt_str("folder")
        .filter(|uuid| !uuid.is_empty())
        .map(str::to_owned)
}

fn kind_of(name: &str) -> Option<CredentialKind> {
    Some(match name {
        "login" => CredentialKind::Login,
        "api_key" => CredentialKind::ApiKey,
        "ssh_key" => CredentialKind::SshKey,
        "database" => CredentialKind::Database,
        "custom" => CredentialKind::Custom,
        _ => return None,
    })
}

// ---- New Credential. ----

/// The inputs of a new credential of one kind (`item_form`): its plain fields and its
/// secret fields, in the order of the egui form.
fn new_form(request: &Request) -> Answer {
    let kind =
        kind_of(request.str("kind")).ok_or_else(|| fail("invalid_input", "Choose a kind."))?;
    let fields: Vec<Value> = DesktopModel::extra_fields(kind)
        .iter()
        .map(|field| {
            let (key, optional) = match field {
                ExtraField::Username => ("username", false),
                ExtraField::Website => ("website", kind == CredentialKind::Login),
                ExtraField::Host => ("host", false),
                ExtraField::DatabaseName => ("database_name", false),
                ExtraField::FieldName => ("field_name", false),
                ExtraField::PublicLabel => ("public_label", true),
            };
            let label = if *field == ExtraField::PublicLabel {
                "Public key"
            } else {
                field.label()
            };
            json!({"key": key, "label": label, "optional": optional})
        })
        .collect();
    let secrets: Vec<Value> = super::vault::secret_inputs(kind)
        .into_iter()
        .map(|mut input| {
            input["optional"] = json!(input["key"] == "key_passphrase");
            input
        })
        .collect();
    Ok(json!({
        "kind": super::vault::kind_name(kind),
        "kind_label": kind.label(),
        "name_placeholder": items::name_placeholder(kind),
        "fields": fields,
        "secrets": secrets,
        "otp": kind == CredentialKind::Login,
        "otp_label": crate::otp::LABEL,
    }))
}

/// A credential of any kind from the login and other routes, in an optional folder
/// (`add_sheet`). `secret` is the one value of the first form (a password or a token);
/// the full form sends each secret field by its key, and `otp` the setup key or the
/// `otpauth://` link of a login's one-time password.
fn add(app: &mut DesktopApp, request: &Request) -> Answer {
    let kind = kind_of(request.str("kind"))
        .ok_or_else(|| fail("invalid_input", "Choose the kind of the credential."))?;
    let field = |name: &str| request.str(name).trim().to_owned();
    let mut draft = ItemDraft {
        name: field("name"),
        kind,
        username: field("username"),
        website: field("website"),
        host: field("host"),
        database_name: field("database_name"),
        field_name: field("field_name"),
        public_label: field("public_label"),
        service: field("service"),
        project: field("project"),
        notes: request.str("notes").to_owned(),
        ..ItemDraft::default()
    };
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
    let secret = request.secret("secret");
    if !secret.is_empty() {
        match kind {
            CredentialKind::Login | CredentialKind::Database => secrets.password.push_str(&secret),
            CredentialKind::ApiKey => secrets.token.push_str(&secret),
            CredentialKind::SshKey => secrets.private_key.push_str(&secret),
            CredentialKind::Custom => secrets.custom_value.push_str(&secret),
        }
    }
    let code = request.secret("otp");
    if kind == CredentialKind::Login && !code.trim().is_empty() {
        draft.details.push(DetailDraft {
            label: crate::otp::LABEL.to_owned(),
            hidden: true,
            ..DetailDraft::default()
        });
        secrets.details[0].push_str(code.trim());
    }
    otp::check_form(&draft, &secrets).map_err(|message| fail("invalid_input", message))?;
    let folder = folder_of(request);
    let summary = app
        .owner_ui
        .session
        .add_in_folder(&draft, &secrets, folder.as_deref())
        .map_err(model_error)?;
    let place = FolderTree::load(app).in_folder(folder.as_deref());
    app.set_ok(format!("Added {}{place}.", summary.name));
    Ok(json!({"id": summary.id, "folder": folder}))
}

/// What a paste holds (`detect`): one row for each credential, with its title, its
/// line, and its environment, and the paste masked as the egui field shows it. No value.
fn detect_paste(text: &str) -> Value {
    let detected = detect::detect(text);
    let rows: Vec<Value> = detected
        .iter()
        .map(|found| {
            json!({
                "key": new_credential::row_key(found),
                "title": found.title,
                "kind": super::vault::kind_name(found.kind),
                "provider": new_credential::provider_label(found),
                "service": found.provider.as_deref().and_then(providers::find).map(|p| p.label.clone()).unwrap_or_default(),
                "variable": found.env_name,
                "host": found.hosts.first(),
                "cap": new_credential::row_cap(found).map(|(label, production)| json!({"label": label, "production": production})),
            })
        })
        .collect();
    json!({
        "rows": rows,
        "masked": if text.trim().is_empty() { String::new() } else { new_credential::masked_paste(&detected) },
        "nothing_found": (!text.trim().is_empty() && detected.is_empty()).then_some(new_credential::NOTHING_FOUND),
    })
}

/// Add the rows of a paste that the owner kept, with the typed titles, in one
/// transaction (`add_kept`). A row that the window did not show is not added.
fn add_pasted(app: &mut DesktopApp, request: &Request) -> Answer {
    let text = request.secret("text");
    let chosen = request.get("rows").as_array().cloned().unwrap_or_default();
    let kept: Vec<Detected> = detect::detect(&text)
        .into_iter()
        .filter_map(|mut found| {
            let key = new_credential::row_key(&found);
            let row = chosen
                .iter()
                .find(|row| row["key"].as_str() == Some(&key))?;
            if !row["keep"].as_bool().unwrap_or(true) {
                return None;
            }
            let title = row["title"].as_str().unwrap_or_default().trim();
            if !title.is_empty() {
                title.clone_into(&mut found.title);
            }
            Some(found)
        })
        .collect();
    drop(text);
    if kept.is_empty() {
        return Err(fail("invalid_input", "Choose a credential to add."));
    }
    let folder = folder_of(request);
    let added = app
        .owner_ui
        .session
        .add_detected_items(&kept, folder.as_deref())
        .map_err(model_error)?;
    drop(kept);
    let lines = app
        .owner_ui
        .session
        .added_credentials(&added)
        .unwrap_or_default();
    let place = FolderTree::load(app).in_folder(folder.as_deref());
    match lines.as_slice() {
        [one] => app.set_ok(format!("Added {}{place}.", one.line())),
        _ => app.set_ok(format!("Added {} credentials{place}.", added.len())),
    }
    let ids: Vec<u64> = added.iter().map(|item| item.id).collect();
    Ok(json!({"ids": ids, "folder": folder}))
}

// ---- Folders. ----

/// The message of a folder change that failed: the status line that `ui::folders` set.
fn folder_failed(app: &DesktopApp) -> (&'static str, String) {
    fail("invalid_input", app.status_text.clone())
}

fn create_folder(app: &mut DesktopApp, request: &Request) -> Answer {
    let parent = request.opt_str("parent").filter(|uuid| !uuid.is_empty());
    let folder =
        folders::create(app, parent, request.str("name")).ok_or_else(|| folder_failed(app))?;
    Ok(json!({"uuid": folder.uuid}))
}

fn rename_folder(app: &mut DesktopApp, request: &Request) -> Answer {
    if !folders::rename(app, request.str("uuid"), request.str("name")) {
        return Err(folder_failed(app));
    }
    Ok(json!({}))
}

/// "Move Folder…": into `parent`, or to the top level (`move_folder_sheet`).
fn move_folder(app: &mut DesktopApp, request: &Request) -> Answer {
    let uuid = request.str("uuid");
    let tree = FolderTree::load(app);
    let name = tree
        .name(uuid)
        .ok_or_else(|| fail("not_found", "The folder is gone."))?;
    let parent = request.opt_str("parent").filter(|uuid| !uuid.is_empty());
    if parent.is_some_and(|parent| tree.subtree(uuid).contains(parent)) {
        return Err(fail("invalid_input", "A folder cannot move into itself."));
    }
    app.owner_ui
        .session
        .move_folder(uuid, parent)
        .map_err(model_error)?;
    app.set_ok(format!("Moved folder “{name}”."));
    Ok(json!({}))
}

/// "Delete…": the credentials and subfolders go to the parent; no credential is deleted.
fn delete_folder(app: &mut DesktopApp, request: &Request) -> Answer {
    let uuid = request.str("uuid");
    let parent = FolderTree::load(app)
        .get(uuid)
        .ok_or_else(|| fail("not_found", "The folder is gone."))?
        .parent
        .clone();
    if !folders::delete(app, uuid) {
        return Err(folder_failed(app));
    }
    Ok(json!({"parent": parent}))
}

// ---- Import from 1Password. ----

/// Read the export at `path` and answer the preview (`ImportState::read`).
fn import_read(app: &mut DesktopApp, request: &Request) -> Answer {
    app.import.path = request.str("path").to_owned();
    app.import.read(&app.owner_ui.session);
    if let Some(error) = app.import.error.clone() {
        return Err(fail("invalid_input", error));
    }
    Ok(import_answer(app))
}

/// Import the items at `selected` (indexes of the preview); a failed item does not stop
/// the import (`ImportState::run`).
fn import_run(app: &mut DesktopApp, request: &Request) -> Answer {
    let Some(preview) = &app.import.preview else {
        return Err(fail("invalid_input", "Read the export file first."));
    };
    let chosen: Vec<u64> = request
        .get("selected")
        .as_array()
        .map(|ids| ids.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    app.import.selected = preview
        .items
        .iter()
        .enumerate()
        .map(|(index, item)| item.can_import() && chosen.contains(&(index as u64)))
        .collect();
    let imported = app.import.run(&mut app.owner_ui.session);
    app.set_ok(format!(
        "Imported {}.",
        count(imported, "credential", "credentials")
    ));
    Ok(import_answer(app))
}

/// The preview (titles and labels only) or the result of the import.
fn import_answer(app: &DesktopApp) -> Value {
    let state = &app.import;
    let preview = state.preview.as_ref().map(|preview| {
        let rows: Vec<Value> = preview
            .items
            .iter()
            .enumerate()
            .map(|(index, item)| {
                let source = if item.source_vault.is_empty() {
                    preview.format.label().to_owned()
                } else {
                    item.source_vault.clone()
                };
                let target = item.kind().map_or("Not imported", CredentialKind::label);
                let line = if item.category_label.is_empty()
                    || preview.format == crate::import::Format::Csv
                {
                    format!("{source} · {target}")
                } else {
                    format!("{source} · {} → {target}", item.category_label)
                };
                json!({
                    "index": index,
                    "title": item.title,
                    "line": line,
                    "kind": item.kind().map(super::vault::kind_name),
                    "duplicate": item.duplicate,
                    "skip_reason": item.skip_reason(),
                    "warnings": item.warnings,
                    "can_import": item.can_import(),
                    "selected": state.selected.get(index).copied().unwrap_or(false),
                })
            })
            .collect();
        json!({
            "subtitle": format!(
                "{} in the {}. Apassy can import {}. Agents get no access to imported items.",
                count(preview.items.len(), "item", "items"),
                preview.format.label(),
                preview.importable(),
            ),
            "items": rows,
        })
    });
    let report = state.report.as_ref().map(|report| {
        json!({
            "imported": report.imported,
            "failed": report.failed.iter().map(|(title, reason)| json!({"title": title, "reason": reason})).collect::<Vec<_>>(),
            "file": report.file.as_ref().map(|file| file.display().to_string()),
            "deleted": report.deleted.as_ref().map(|result| result.is_ok()),
            "delete_error": report.deleted.as_ref().and_then(|result| result.as_ref().err()),
            "duplicates": report.duplicates,
        })
    });
    json!({"preview": preview, "report": report})
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

// ---- Duplicates. ----

/// The groups of items that look like the same account (`Vault::duplicate_groups`),
/// with titles and labels only. `group` names a group: the ID of its first item.
fn duplicate_groups(app: &DesktopApp) -> Value {
    let groups = app
        .owner_ui
        .session
        .with_vault(|vault| vault.duplicate_groups())
        .and_then(Result::ok)
        .unwrap_or_default();
    let rows: Vec<Value> = groups
        .iter()
        .map(|group| {
            json!({
                "group": group.items.first().map_or(0, |item| item.id),
                "ids": group.items.iter().map(|item| item.id).collect::<Vec<_>>(),
                "titles": group.items.iter().map(|item| item.title.as_str()).collect::<Vec<_>>().join(", "),
                "summary": duplicates::summary(group),
                "identical": group.identical,
                "keep": group.mergeable.then_some(group.keep).or(group.keep_choices.first().copied()),
                "choices": duplicates::keep_options(group).into_iter().map(|(id, label)| json!({"id": id, "label": label})).collect::<Vec<_>>(),
                "reason": group.keep_choices.is_empty().then(|| group.reason.clone().unwrap_or_else(|| "Cannot merge".to_owned())),
            })
        })
        .collect();
    json!({"groups": rows})
}

/// Merge the group `group` into `keep`: the others are archived (`ui::duplicates`).
fn merge_duplicates(app: &mut DesktopApp, request: &Request) -> Answer {
    let first = request.u64("group")?;
    let keep = request.u64("keep")?;
    let group = app
        .owner_ui
        .session
        .with_vault(|vault| vault.duplicate_groups())
        .and_then(Result::ok)
        .unwrap_or_default()
        .into_iter()
        .find(|group| group.items.first().is_some_and(|item| item.id == first))
        .ok_or_else(|| fail("conflict", "These items are not duplicates now."))?;
    let archived = duplicates::merge(&mut app.owner_ui.session, &group, keep)
        .map_err(|message| fail("conflict", message))?;
    let title = group
        .items
        .iter()
        .find(|item| item.id == keep)
        .map_or_else(String::new, |item| item.title.clone());
    app.set_ok(format!(
        "Merged {} into “{title}”.",
        count(archived, "item", "items")
    ));
    Ok(duplicate_groups(app))
}

/// "Merge All Identical": each identical group into its suggested item.
fn merge_identical(app: &mut DesktopApp) -> Answer {
    let groups: Vec<_> = app
        .owner_ui
        .session
        .with_vault(|vault| vault.duplicate_groups())
        .and_then(Result::ok)
        .unwrap_or_default()
        .into_iter()
        .filter(|group| group.identical && group.mergeable)
        .collect();
    let mut merged = 0;
    let mut failed = None;
    for group in &groups {
        match duplicates::merge(&mut app.owner_ui.session, group, group.keep) {
            Ok(_) => merged += 1,
            Err(message) => {
                failed.get_or_insert(message);
            }
        }
    }
    if let Some(message) = failed {
        return Err(fail("conflict", message));
    }
    app.set_ok(format!("Merged {}.", count(merged, "group", "groups")));
    Ok(duplicate_groups(app))
}

// ---- Hosts and risk. ----

fn title_case(value: &str) -> String {
    let mut chars = value.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().collect::<String>() + chars.as_str()
    })
}

/// The three rows under "Hosts and risk" (`access_section`): the declaration, the
/// command settings of a credential with a secret field, and the connector of an API key.
fn hosts_and_risk(app: &DesktopApp, id: u64) -> Value {
    let session = &app.owner_ui.session;
    let kind = session.details(id).map(|details| details.kind).ok();
    let declaration = session.declaration(id).ok().flatten();
    let provider = session
        .declaration_form(id)
        .ok()
        .filter(|form| form.stored)
        .and_then(|form| form.provider)
        .and_then(|provider| providers::find(&provider))
        .map(|provider| provider.label.clone());
    let declaration = match &declaration {
        Some(declaration) => json!({
            "set": true,
            "subtitle": match &provider {
                Some(provider) => format!("{provider} · project {}", declaration.project),
                None => format!("Project {}", declaration.project),
            },
            "value": format!("{} · {} risk", title_case(declaration.environment.as_str()), declaration.risk.as_str()),
        }),
        None => json!({
            "set": false,
            "subtitle": "Every agent run with this credential waits for you.",
            "value": "Not set",
        }),
    };
    let variable = (!session.secret_fields(id).unwrap_or_default().is_empty()).then(|| {
        let value = match session.env_binding(id).ok().flatten() {
            Some(binding) => {
                let name = if binding.env_name == format!("APASSY_ITEM_{id}") {
                    "Automatic".to_owned()
                } else {
                    binding.env_name
                };
                match binding.delivery {
                    EnvDelivery::Value => name,
                    EnvDelivery::Placeholder(_) => format!("{name} · placeholder"),
                }
            }
            None if session.process_binding(id).ok().flatten().is_some() => "Automatic".to_owned(),
            None => "Choose field".to_owned(),
        };
        json!({"value": value})
    });
    let connector = (kind == Some(CredentialKind::ApiKey)).then(|| {
        json!({
            "value": session.connector(id).ok().flatten().map_or_else(|| "None".to_owned(), |destination| destination.base_url),
        })
    });
    json!({
        "note": "Agents never receive a secret value. They ask Apassy to run a command or to call an API, and Apassy decides.",
        "declaration": declaration,
        "variable": variable,
        "connector": connector,
    })
}

/// The declaration sheet (`declaration_sheet`): the stored or the suggested values, the
/// suggestion of each field (for its hint), the providers with their known hosts, the
/// reasons, and the acceptance line. `environment` is the choice of the Environment row
/// of a credential without a declaration (`choose_environment`).
fn declaration_form(app: &mut DesktopApp, id: u64, request: &Request) -> Answer {
    app.owner_ui.session.details(id).map_err(model_error)?;
    items::prepare_sheet(app, id, &Sheet::Declaration);
    if let Some(environment) = request.opt_str("environment") {
        let environment = Environment::parse(environment)
            .map_err(|_| fail("invalid_input", "Choose an environment."))?;
        app.owner_ui
            .declaration_form
            .choose_environment(environment);
    }
    let form = &app.owner_ui.declaration_form;
    let suggestion = form.suggestion.clone().unwrap_or_default();
    let suggested = |value: Option<(&str, bool, &str)>| {
        value.map(|(value, conflict, reason)| json!({"value": value, "conflict": conflict, "reason": reason}))
    };
    let catalog: Vec<Value> = providers::builtin()
        .map(|catalog| {
            catalog
                .providers()
                .iter()
                .map(|provider| json!({"id": provider.id, "label": provider.label, "known_hosts": provider.known_hosts}))
                .collect()
        })
        .unwrap_or_default();
    let stats = app.owner_ui.session.suggestion_stats().ok();
    Ok(json!({
        "id": id,
        "stored": form.stored,
        "has_suggestion": form.suggestion.is_some(),
        "project": form.project,
        "provider": form.provider,
        "environment": form.environment.as_str(),
        "risk": form.risk.as_str(),
        "scope": form.scope.as_str(),
        "reversibility": form.reversibility.as_str(),
        "suggested_provider": suggestion.provider,
        "suggested": {
            "environment": suggested(suggestion.environment.as_ref().map(|s| (s.value.as_str(), s.conflict, s.reason.as_str()))),
            "risk": suggested(suggestion.risk.as_ref().map(|s| (s.value.as_str(), s.conflict, s.reason.as_str()))),
            "scope": suggested(suggestion.scope.as_ref().map(|s| (s.value.as_str(), s.conflict, s.reason.as_str()))),
            "reversibility": suggested(suggestion.reversibility.as_ref().map(|s| (s.value.as_str(), s.conflict, s.reason.as_str()))),
        },
        "options": {
            "environment": Environment::ALL.iter().map(|value| value.as_str()).collect::<Vec<_>>(),
            "risk": RiskLevel::ALL.iter().map(|value| value.as_str()).collect::<Vec<_>>(),
            "scope": Scope::ALL.iter().map(|value| value.as_str()).collect::<Vec<_>>(),
            "reversibility": Reversibility::ALL.iter().map(|value| value.as_str()).collect::<Vec<_>>(),
        },
        "providers": catalog,
        "reasons": items::suggestion_reasons(form),
        "acceptance": items::acceptance_text(stats.as_ref()),
    }))
}

/// Save the declaration after the owner check: it is a rule input for the bouncer.
fn save_declaration(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    let mut form = app
        .owner_ui
        .session
        .declaration_form(id)
        .map_err(model_error)?;
    let invalid = |_| fail("invalid_input", "Choose a value for each field.");
    form.project = request.str("project").trim().to_owned();
    if form.project.is_empty() {
        return Err(fail("invalid_input", "Type the project name."));
    }
    form.environment = Environment::parse(request.str("environment")).map_err(invalid)?;
    form.risk = RiskLevel::parse(request.str("risk")).map_err(invalid)?;
    form.scope = Scope::parse(request.str("scope")).map_err(invalid)?;
    form.reversibility = Reversibility::parse(request.str("reversibility")).map_err(invalid)?;
    form.provider = request
        .opt_str("provider")
        .filter(|provider| providers::find(provider).is_some())
        .map(str::to_owned);
    app.ask_owner(OwnerRequest::SaveDeclaration { item_id: id, form }, None);
    Ok(state(app))
}

/// The command settings sheet (`variable_sheet`): what a run delivers now.
fn variable_form(app: &mut DesktopApp, id: u64) -> Answer {
    let fields = app
        .owner_ui
        .session
        .secret_fields(id)
        .map_err(model_error)?;
    if fields.is_empty() {
        return Err(fail("not_found", "This credential has no secret field."));
    }
    items::prepare_sheet(app, id, &Sheet::Variable);
    let state = &app.owner_ui;
    let field = if fields.contains(&state.env_field_input) {
        state.env_field_input.clone()
    } else {
        fields[0].clone()
    };
    Ok(json!({
        "id": id,
        "env_name": state.env_name_input,
        "field": field,
        "fields": fields.iter().map(|name| json!({"name": name, "label": field_label(name)})).collect::<Vec<_>>(),
        "placeholder": state.env_placeholder_input,
        "hosts": state.env_hosts_input,
        "has_binding": state.session.env_binding(id).ok().flatten().is_some(),
        "placeholder_hint": items::PLACEHOLDER_HINT,
        "real_value_hint": items::REAL_VALUE_HINT,
    }))
}

/// Save the command settings after the owner check: the variable decides which secret a
/// process gets. The name and the hosts are checked first, as the egui sheet does.
fn save_variable(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    let fields = app
        .owner_ui
        .session
        .secret_fields(id)
        .map_err(model_error)?;
    let field = request.str("field").to_owned();
    if !fields.contains(&field) {
        return Err(fail("invalid_input", "Choose the secret field."));
    }
    let env_name = request.str("env_name").trim().to_owned();
    if !env_name.is_empty() && crate::vault::checked_env_name(&env_name).is_err() {
        return Err(fail(
            "invalid_input",
            "Use A-Z, 0-9, and _ and start with a letter or _. System names such as PATH or DYLD_* are not permitted.",
        ));
    }
    let delivery = if request.bool("placeholder") {
        EnvDelivery::Placeholder(items::host_list(request.str("hosts")))
    } else {
        EnvDelivery::Value
    };
    if let EnvDelivery::Placeholder(hosts) = &delivery
        && (hosts.is_empty()
            || hosts.len() > crate::vault::MAX_PLACEHOLDER_HOSTS
            || !hosts
                .iter()
                .all(|host| crate::vault::parse_placeholder_host(host).is_some()))
    {
        return Err(fail(
            "invalid_input",
            "Name 1 to 16 hosts, such as api.stripe.com or api.example.com:8443, separated by commas.",
        ));
    }
    app.ask_owner(
        OwnerRequest::SaveVariable {
            item_id: id,
            env_name,
            field,
            delivery,
        },
        None,
    );
    Ok(state(app))
}

/// The connector sheet (`connector_sheet`).
fn connector_form(app: &DesktopApp, id: u64) -> Value {
    let current = app.owner_ui.session.connector(id).ok().flatten();
    json!({
        "id": id,
        "profile": REPORTING_API_V0.label,
        "base_url": current.as_ref().map(|destination| destination.base_url.clone()).unwrap_or_default(),
        "has_connector": current.is_some(),
    })
}

/// Save the connector after the owner check: it decides where the token goes.
fn save_connector(app: &mut DesktopApp, request: &Request) -> Answer {
    let id = request.u64("id")?;
    app.owner_ui.session.details(id).map_err(model_error)?;
    let base_url = request.str("base_url").trim().to_owned();
    crate::broker::http::parse_destination(&base_url)
        .map_err(|message| fail("invalid_input", message))?;
    app.ask_owner(
        OwnerRequest::SaveConnector {
            item_id: id,
            base_url,
        },
        None,
    );
    Ok(state(app))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::tests::{PASS, call, unlocked_app};
    use crate::broker::approvals::OwnerCheck;
    use crate::desktop::DesktopApp;

    const KEY: &str = "sk_test_organize_synthetic_value";
    const ENV: &str = "# .env\nRESEND_API_KEY=re_ORGANIZE0SYNTHETIC\nSTRIPE_SECRET_KEY=sk_test_organize_synth\nDATABASE_PASSWORD=organize-synthetic-pass\n";
    const PASSWORD: &str = "organize-login-password-3";
    const SEED: &str = "JBSWY3DPEHPK3PXP";

    fn ok(answer: &Value) -> &Value {
        assert_eq!(answer["ok"], true, "{answer}");
        &answer["result"]
    }

    fn assert_no_secret(answer: &Value) {
        let text = answer.to_string();
        for secret in [
            KEY,
            "ORGANIZE0SYNTHETIC",
            "ORGANIZE0SYNTH",
            "organize-synthetic-pass",
            PASSWORD,
            SEED,
            "SYNTH-OP-",
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }

    fn names(app: &mut DesktopApp) -> Vec<String> {
        let listed = call(app, json!({"method": "items"}));
        let mut names: Vec<String> = ok(&listed)["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["name"].as_str().unwrap_or_default().to_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn each_route_adds_in_the_chosen_folder_without_answering_a_secret() {
        let (mut app, _dir) = unlocked_app();
        let folder = ok(&call(
            &mut app,
            json!({"method": "create_folder", "name": "Work"}),
        ))["uuid"]
            .as_str()
            .expect("uuid")
            .to_owned();

        // The login route, with a one-time password.
        let login = call(
            &mut app,
            json!({"method": "add", "kind": "login", "name": "GitHub", "username": "octo",
                   "website": "github.com", "password": PASSWORD, "otp": SEED, "folder": folder}),
        );
        let id = ok(&login)["id"].as_u64().expect("id");
        assert_no_secret(&login);
        let detail = call(&mut app, json!({"method": "item", "id": id}));
        assert_eq!(ok(&detail)["folders"], json!([folder]));
        assert_eq!(ok(&detail)["codes"].as_array().map(Vec::len), Some(1));
        assert_no_secret(&detail);

        // The other route: each kind with its own fields.
        for (kind, extra) in [
            ("api_key", json!({"token": KEY})),
            ("ssh_key", json!({"private_key": "organize-synthetic-pass"})),
            (
                "database",
                json!({"host": "db.example.test", "database_name": "app", "username": "app", "password": PASSWORD}),
            ),
            (
                "custom",
                json!({"field_name": "webhook_secret", "custom_value": PASSWORD}),
            ),
        ] {
            let form = call(&mut app, json!({"method": "new_form", "kind": kind}));
            assert!(
                ok(&form)["secrets"]
                    .as_array()
                    .is_some_and(|s| !s.is_empty())
            );
            let mut request = json!({"method": "add", "kind": kind, "name": format!("New {kind}")});
            for (key, value) in extra.as_object().expect("fields") {
                request[key] = value.clone();
            }
            let added = call(&mut app, request);
            assert_no_secret(&added);
            ok(&added);
        }
        let refused = call(
            &mut app,
            json!({"method": "add", "kind": "login", "name": "", "password": PASSWORD}),
        );
        assert_eq!(refused["ok"], false, "{refused}");

        // The paste route: one value, then a .env file with one row for each line.
        let one = call(&mut app, json!({"method": "detect_paste", "text": KEY}));
        let rows = ok(&one)["rows"].as_array().expect("rows").clone();
        assert_eq!(rows.len(), 1);
        assert!(
            ok(&one)["masked"]
                .as_str()
                .is_some_and(|m| m.starts_with("sk_test_"))
        );
        assert_no_secret(&one);
        let env = call(&mut app, json!({"method": "detect_paste", "text": ENV}));
        let mut rows = ok(&env)["rows"].as_array().expect("rows").clone();
        assert_eq!(rows.len(), 3, "{env}");
        assert_no_secret(&env);
        rows[0]["title"] = json!("Resend mail");
        rows[2]["keep"] = json!(false);
        let added = call(
            &mut app,
            json!({"method": "add_pasted", "text": ENV, "rows": rows, "folder": folder}),
        );
        assert_eq!(
            ok(&added)["ids"].as_array().map(Vec::len),
            Some(2),
            "{added}"
        );
        assert_no_secret(&added);
        assert!(names(&mut app).contains(&"Resend mail".to_owned()));
        let nothing = call(
            &mut app,
            json!({"method": "detect_paste", "text": "otpauth://totp/x?secret=not-base32!"}),
        );
        assert!(ok(&nothing)["nothing_found"].is_string(), "{nothing}");
        assert_no_secret(&call(&mut app, json!({"method": "items"})));
        assert_no_secret(&call(&mut app, json!({"method": "state"})));
    }

    #[test]
    fn folders_change_and_a_delete_keeps_the_credentials() {
        let (mut app, _dir) = unlocked_app();
        let make = |app: &mut DesktopApp, name: &str, parent: Value| {
            ok(&call(
                app,
                json!({"method": "create_folder", "name": name, "parent": parent}),
            ))["uuid"]
                .as_str()
                .expect("uuid")
                .to_owned()
        };
        let work = make(&mut app, "Work", Value::Null);
        let acme = make(&mut app, "Acme", json!(work));
        let home = make(&mut app, "Home", Value::Null);
        let same = call(&mut app, json!({"method": "create_folder", "name": "Work"}));
        assert_eq!(same["ok"], false, "{same}");

        ok(&call(
            &mut app,
            json!({"method": "rename_folder", "uuid": acme, "name": "Acme Inc"}),
        ));
        let id = ok(&call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Key", "token": KEY, "folder": acme}),
        ))["id"]
            .as_u64()
            .expect("id");
        let into_itself = call(
            &mut app,
            json!({"method": "move_folder", "uuid": work, "parent": acme}),
        );
        assert_eq!(into_itself["ok"], false);
        ok(&call(
            &mut app,
            json!({"method": "move_folder", "uuid": acme, "parent": home}),
        ));
        let listed = call(&mut app, json!({"method": "items"}));
        let moved = ok(&listed)["folders"]
            .as_array()
            .expect("folders")
            .iter()
            .find(|folder| folder["uuid"] == json!(acme))
            .cloned()
            .expect("acme");
        assert_eq!(moved["parent"], json!(home));
        assert_eq!(moved["name"], "Acme Inc");

        // Delete: the credential goes to the parent, and stays in the vault.
        let deleted = call(&mut app, json!({"method": "delete_folder", "uuid": acme}));
        assert_eq!(ok(&deleted)["parent"], json!(home));
        let detail = call(&mut app, json!({"method": "item", "id": id}));
        assert_eq!(ok(&detail)["folders"], json!([home]));
        let gone = call(&mut app, json!({"method": "delete_folder", "uuid": acme}));
        assert_eq!(gone["ok"], false);
    }

    #[allow(dead_code)]
    mod zip_fixture {
        include!("../../../tests/support/zip_fixture.rs");
    }

    /// A 1PUX export with an API credential, a login, and a pair of identical keys, as
    /// the egui import tests write it. Each secret starts with `SYNTH-OP-`.
    fn export(dir: &std::path::Path) -> std::path::PathBuf {
        let item = |category: &str, title: &str, fields: Value| {
            json!({"categoryUuid": category, "state": "active", "overview": {"title": title},
                   "details": {"sections": [{"title": "", "fields": fields}]}})
        };
        let api = |title: &str, token: &str| {
            item(
                "112",
                title,
                json!([
                    {"id": "credential", "title": "credential", "value": {"concealed": token}},
                    {"id": "hostname", "title": "hostname", "value": {"string": "api.example.test"}},
                ]),
            )
        };
        let card = item(
            "002",
            "Visa",
            json!([
                {"id": "ccnum", "title": "number", "value": {"creditCardNumber": "SYNTH-OP-4111"}},
            ]),
        );
        let data = json!({"accounts": [{"vaults": [{"attrs": {"name": "Engineering"}, "items": [
            api("Stripe test key", "SYNTH-OP-dup-token"),
            api("Stripe copy", "SYNTH-OP-dup-token"),
            api("Fine key", "SYNTH-OP-fine"),
            card,
        ]}]}]});
        let path = dir.join("1PasswordExport.1pux");
        std::fs::write(&path, zip_fixture::onepux(&data.to_string())).expect("write");
        path
    }

    #[test]
    fn an_import_shows_titles_imports_the_selection_and_merges_duplicates() {
        let (mut app, dir) = unlocked_app();
        let file = export(dir.path());
        let missing = call(
            &mut app,
            json!({"method": "import_read", "path": dir.path().join("missing.1pux")}),
        );
        assert_eq!(missing["ok"], false);

        let read = call(&mut app, json!({"method": "import_read", "path": file}));
        let items = ok(&read)["preview"]["items"]
            .as_array()
            .expect("items")
            .clone();
        assert_eq!(items.len(), 4, "{read}");
        assert_eq!(items[0]["line"], "Engineering · API Credential → API key");
        assert_no_secret(&read);

        let run = call(
            &mut app,
            json!({"method": "import_run", "selected": [0, 1, 2]}),
        );
        let report = &ok(&run)["report"];
        assert_eq!(report["imported"], 3, "{run}");
        assert_eq!(report["duplicates"], true);
        assert_no_secret(&run);
        assert_eq!(
            names(&mut app),
            ["Fine key", "Stripe copy", "Stripe test key"]
        );

        let groups = call(&mut app, json!({"method": "duplicates"}));
        let group = ok(&groups)["groups"][0].clone();
        assert_eq!(group["titles"], "Stripe test key, Stripe copy");
        assert_no_secret(&groups);
        let merged = call(
            &mut app,
            json!({"method": "merge_duplicates", "group": group["group"], "keep": group["keep"]}),
        );
        assert_eq!(ok(&merged)["groups"], json!([]), "{merged}");
        let archived = ok(&call(&mut app, json!({"method": "items"})))["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|item| item["archived"] == true)
            .count();
        assert_eq!(archived, 1);

        ok(&call(&mut app, json!({"method": "import_delete_file"})));
        assert!(!file.exists());
        ok(&call(&mut app, json!({"method": "import_close"})));
        assert!(app.import.report.is_none());
    }

    #[test]
    fn hosts_and_risk_sheets_save_after_the_owner_check() {
        let (mut app, _dir) = unlocked_app();
        let id = ok(&call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Key", "token": KEY}),
        ))["id"]
            .as_u64()
            .expect("id");
        let rows = call(&mut app, json!({"method": "hosts_and_risk", "id": id}));
        assert!(ok(&rows)["declaration"].is_object(), "{rows}");
        assert!(ok(&rows)["connector"].is_object());

        // A credential without a declaration opens the form with the chosen environment.
        let form = call(
            &mut app,
            json!({"method": "declaration_form", "id": id, "environment": "development"}),
        );
        let form = ok(&form).clone();
        assert_eq!(form["environment"], "development");
        let empty = call(
            &mut app,
            json!({"method": "save_declaration", "id": id, "project": " ", "environment": "development",
                   "risk": "low", "scope": "read-only", "reversibility": "reversible"}),
        );
        assert_eq!(empty["ok"], false);
        let asked = call(
            &mut app,
            json!({"method": "save_declaration", "id": id, "project": "shop", "environment": "development",
                   "risk": "low", "scope": "read-only", "reversibility": "reversible", "provider": form["provider"]}),
        );
        assert!(ok(&asked)["owner_check"].is_object(), "{asked}");
        assert!(
            app.owner_ui
                .session
                .declaration(id)
                .expect("read")
                .is_none()
        );
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        let stored = app
            .owner_ui
            .session
            .declaration(id)
            .expect("read")
            .expect("declaration");
        assert_eq!(stored.project, "shop");

        let variable = call(&mut app, json!({"method": "variable_form", "id": id}));
        let field = ok(&variable)["field"].clone();
        let bad = call(
            &mut app,
            json!({"method": "save_variable", "id": id, "env_name": "PATH", "field": field}),
        );
        assert_eq!(bad["ok"], false);
        let asked = call(
            &mut app,
            json!({"method": "save_variable", "id": id, "env_name": "SHOP_KEY", "field": field}),
        );
        assert!(ok(&asked)["owner_check"].is_object(), "{asked}");
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        assert_eq!(
            app.owner_ui
                .session
                .env_binding(id)
                .expect("read")
                .expect("binding")
                .env_name,
            "SHOP_KEY"
        );

        let bad = call(
            &mut app,
            json!({"method": "save_connector", "id": id, "base_url": "ftp://x"}),
        );
        assert_eq!(bad["ok"], false);
        let asked = call(
            &mut app,
            json!({"method": "save_connector", "id": id, "base_url": "http://127.0.0.1:8787"}),
        );
        assert!(ok(&asked)["owner_check"].is_object(), "{asked}");
        app.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("check");
        assert!(app.owner_ui.session.connector(id).expect("read").is_some());
        ok(&call(
            &mut app,
            json!({"method": "remove_connector", "id": id}),
        ));
        assert!(app.owner_ui.session.connector(id).expect("read").is_none());
        assert_no_secret(&call(
            &mut app,
            json!({"method": "hosts_and_risk", "id": id}),
        ));
    }

    #[test]
    fn a_locked_vault_refuses_every_call() {
        let (mut app, _dir) = unlocked_app();
        ok(&call(&mut app, json!({"method": "lock"})));
        for method in super::METHODS {
            let answer = call(&mut app, json!({"method": method, "id": 1, "text": KEY}));
            assert_eq!(answer["error"]["code"], "locked", "{method} {answer}");
        }
        assert!(app.owner.check.is_none());
    }
}
