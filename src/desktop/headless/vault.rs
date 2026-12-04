//! The credentials: the list, the detail, and adding (`ui::items`, `ui::new_credential`).
//! No answer has a secret value: an item lists the names of its secret fields only.

use serde_json::{Value, json};

use super::{Answer, Request, fail, model_error};
use crate::contracts::CredentialKind;
use crate::desktop::owner_store::{SecretForm, field_label};
use crate::desktop::{DesktopApp, ItemDraft};

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    Some(match method {
        "items" => items(app),
        "item" => request.u64("id").and_then(|id| item(app, id)),
        "add" => add(app, request),
        _ => return None,
    })
}

/// What the credentials add to `state`.
pub(super) fn summary(_app: &DesktopApp) -> Value {
    Value::Null
}

/// The polls that the egui views of this area ran while they drew.
pub(super) fn tick(_app: &mut DesktopApp, _ctx: &eframe::egui::Context) {}

/// The folders and the credentials of the open vault, metadata only.
fn items(app: &DesktopApp) -> Answer {
    let session = &app.owner_ui.session;
    let summaries = session.search("").map_err(model_error)?;
    let archived = session.archived().map_err(model_error)?;
    let read = |vault: &mut crate::vault::Vault| -> Result<_, crate::vault::VaultError> {
        Ok((vault.folders()?, vault.folder_index()?))
    };
    let (folders, index) = session
        .with_vault(read)
        .ok_or_else(|| fail("locked", "The vault is locked."))?
        .map_err(|error| fail("unavailable", error.to_string()))?;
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
    let items: Vec<Value> = summaries
        .iter()
        .map(|item| {
            json!({
                "id": item.id,
                "name": item.name,
                "kind": kind_name(item.kind),
                "kind_label": item.kind.label(),
                "service": item.service,
                "project": item.project,
                "folders": index.folders(item.id),
                "archived": archived.contains_key(&item.id),
            })
        })
        .collect();
    Ok(json!({"folders": folders, "items": items}))
}

/// One credential for the detail column. Secret fields are listed by name only.
fn item(app: &DesktopApp, id: u64) -> Answer {
    let details = app.owner_ui.session.details(id).map_err(model_error)?;
    let secrets: Vec<Value> = details
        .secret_lines
        .iter()
        .map(|line| json!({"name": line.name, "label": field_label(&line.name)}))
        .collect();
    let extra: Vec<Value> = details
        .details
        .iter()
        .map(|line| {
            json!({
                "label": line.label,
                "value": line.value,
                "hidden": line.hidden,
                "totp": line.totp,
            })
        })
        .collect();
    Ok(json!({
        "id": details.id,
        "name": details.name,
        "kind": kind_name(details.kind),
        "kind_label": details.kind.label(),
        "service": details.service,
        "project": details.project,
        "username": details.username,
        "website": details.website,
        "host": details.host,
        "database_name": details.database_name,
        "notes": details.notes,
        "archived": details.archived,
        "secrets": secrets,
        "details": extra,
    }))
}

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

pub(super) fn kind_name(kind: CredentialKind) -> &'static str {
    match kind {
        CredentialKind::ApiKey => "api_key",
        CredentialKind::Login => "login",
        CredentialKind::SshKey => "ssh_key",
        CredentialKind::Database => "database",
        CredentialKind::Custom => "custom",
    }
}
