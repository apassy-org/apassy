//! The start screens: the first vault, the unlock, and the lock (`ui::start`).

use serde_json::Value;

use super::{Answer, Request, fail, model_error, state};
use crate::desktop::DesktopApp;

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    Some(match method {
        "create" => create(app, &request.secret("name"), &request.secret("passphrase")),
        "unlock" => unlock(app, &request.secret("passphrase")),
        "lock" => {
            app.lock_vault(None);
            Ok(state(app))
        }
        _ => return None,
    })
}

/// What the start screens add to `state`. The Mac app shows no window state here yet.
pub(super) fn summary(_app: &DesktopApp) -> Value {
    Value::Null
}

/// The polls that the egui views of this area ran while they drew.
pub(super) fn tick(_app: &mut DesktopApp, _ctx: &eframe::egui::Context) {}

/// The first vault, as the Create screen makes it (`ui::start`): a private folder, the
/// file, the unlock, and the vault list.
fn create(app: &mut DesktopApp, name: &str, passphrase: &str) -> Answer {
    if app.owner_ui.session.has_file() {
        return Err(fail("invalid_input", "A vault is already open."));
    }
    app.vault_list.name_input = name.trim().to_owned();
    let fallback = app.create_fallback_name();
    let (name, path) = app
        .new_vault_target("", fallback)
        .map_err(|message| fail("invalid_input", message))?;
    crate::desktop::ui::start::ensure_private_folder(&path)
        .map_err(|message| fail("not_allowed", message))?;
    app.owner_ui
        .session
        .create_file(&path, passphrase)
        .map_err(model_error)?;
    let unlocked = app.owner_ui.session.unlock(passphrase);
    app.reset_vault_state(None);
    app.end_waiting_runs();
    app.list_open_vault(&name, None);
    unlocked.map_err(model_error)?;
    app.set_ok("Your vault is ready.");
    Ok(state(app))
}

/// The passphrase unlock of the Unlock screen (`ui::start::unlock_with_passphrase`).
fn unlock(app: &mut DesktopApp, passphrase: &str) -> Answer {
    app.owner_ui
        .session
        .unlock(passphrase)
        .map_err(model_error)?;
    app.owner.unlock.unlocking = None;
    app.owner.unlock.check_generation = None;
    let line = app.sync_after_unlock();
    app.set_ok(match line {
        Some(line) => format!("The vault is unlocked. {line}"),
        None => "The vault is unlocked.".to_owned(),
    });
    Ok(state(app))
}
