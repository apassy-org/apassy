//! The start screens: the first vault, the unlock (passphrase or Touch ID), open, restore,
//! and the vault list with its switch (`ui::start`, `ui::vaults`). The vault list calls
//! work while the vault is locked: the unlock screen switches vaults, and Settings uses
//! the same calls while it is open.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use eframe::egui;
use serde_json::{Value, json};
use zeroize::Zeroize;

use super::{Answer, Request, fail, model_error, state};
use crate::desktop::owner_check::TOUCH_ID_UNLOCKED;
use crate::desktop::ui::start::{self as egui_start, Step};
use crate::desktop::ui::{sync, vaults};
use crate::desktop::{DesktopApp, StatusKind};

thread_local! {
    /// The context of the backend thread, for the steps that hand it to a worker (its
    /// repaint wakes the window). A call before the first tick gets a context of its own.
    static CONTEXT: RefCell<egui::Context> = RefCell::new(egui::Context::default());
}

/// The backend's context, for a call (`DesktopApp` methods that take `&egui::Context`).
pub(super) fn ctx() -> egui::Context {
    CONTEXT.with(|context| context.borrow().clone())
}

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    Some(match method {
        "create" => create(app, request),
        "unlock" => unlock(app, &request.secret("passphrase")),
        "unlock_touch_id" => unlock_touch_id(app, request.bool("auto")),
        "lock" => {
            app.lock_vault(Some(&ctx()));
            Ok(state(app))
        }
        "start_step" => start_step(app, request.str("step")),
        "restore" => restore(app, request),
        "vault_switch" => {
            let seq = app.status_seq;
            app.switch_vault(request.str("id"), Some(&ctx()));
            outcome(app, seq)
        }
        "vault_open_file" => open_file(app, request),
        "vault_rename" => {
            app.vault_list.name_input = request.str("name").to_owned();
            let renamed = app.rename_vault(request.str("id"));
            app.vault_list.name_input.clear();
            if renamed {
                Ok(state(app))
            } else {
                Err(fail("invalid_input", app.status_text.clone()))
            }
        }
        "vault_remove" => {
            if app.remove_vault(request.str("id")) {
                Ok(state(app))
            } else {
                Err(fail("not_allowed", app.status_text.clone()))
            }
        }
        "vault_show_in_finder" => show_in_finder(app, request.str("id")),
        "vault_list_note_close" => {
            app.vault_list.note = None;
            Ok(state(app))
        }
        _ => return None,
    })
}

/// What the start screens need while the vault is locked: the step, the vault list, the
/// missing vault, and Touch ID unlock. Small: a few vaults.
pub(super) fn summary(app: &DesktopApp) -> Value {
    let list = &app.vault_list;
    let session = &app.owner_ui.session;
    let current = list.current.as_deref().filter(|_| session.has_file());
    let vaults: Vec<Value> = list
        .registry
        .entries()
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "name": entry.name,
                "path": entry.path.display().to_string(),
                "missing": !entry.path.is_file(),
                "current": Some(entry.id.as_str()) == current,
            })
        })
        .collect();
    let missing = list
        .missing
        .as_deref()
        .and_then(|id| list.registry.get(id))
        .map(|entry| {
            json!({"id": entry.id, "name": entry.name, "text": vaults::missing_text(entry)})
        });
    let unlock = &app.owner.unlock;
    let ready = egui_start::touch_id_ready(app);
    let folders: Vec<Value> = if app.sync.offered {
        app.sync
            .folders
            .iter()
            .map(|folder| json!({"label": folder.label, "path": folder.path.display().to_string()}))
            .collect()
    } else {
        Vec::new()
    };
    json!({
        "step": match app.ui.start {
            Step::Create => "create",
            Step::Restore => "restore",
            Step::Home | Step::Open | Step::OpenSynced => "home",
        },
        "vaults": vaults,
        "missing": missing,
        "list_note": list.note,
        "touch_id": {
            "ready": ready,
            "waiting": unlock.unlocking.is_some(),
            "note": unlock.setting.as_ref().filter(|_| ready).and_then(|setting| setting.note.clone()),
        },
        "name_hint": app.create_fallback_name(),
        "sync_folders": folders,
    })
}

/// The polls that the egui views of this area ran while they drew: none; the Touch ID
/// unlock runs in `poll_owner_flows`. The context is kept for the calls.
pub(super) fn tick(_app: &mut DesktopApp, ctx: &egui::Context) {
    CONTEXT.with(|context| context.borrow_mut().clone_from(ctx));
}

/// The state after a step that reports a failure with `set_err`: the error, when the
/// step set a new one.
fn outcome(app: &DesktopApp, seq: u64) -> Answer {
    if app.status_seq != seq && matches!(app.status_kind, StatusKind::Error) {
        return Err(fail("not_allowed", app.status_text.clone()));
    }
    Ok(state(app))
}

fn unlocked(app: &DesktopApp) -> bool {
    app.owner_ui.session.has_file() && !app.owner_ui.session.is_locked()
}

/// A vault, as the Create screen makes it (`ui::start::create_vault`): the name, the
/// passphrase twice, a private folder, the file, the unlock, the vault list, and the
/// sync folder of the Create screen.
fn create(app: &mut DesktopApp, request: &Request) -> Answer {
    if unlocked(app) {
        return Err(fail("invalid_input", "A vault is already open."));
    }
    let passphrase = request.secret("passphrase");
    let repeat = request.secret("repeat");
    crate::desktop::owner_store::check_new_passphrase(&passphrase)
        .map_err(|message| fail("invalid_input", message))?;
    if request.opt_str("repeat").is_some() && *repeat != *passphrase {
        return Err(fail("invalid_input", "The two passphrases are different."));
    }
    app.vault_list.name_input = request.str("name").trim().to_owned();
    let fallback = app.create_fallback_name();
    let target = app.new_vault_target("", fallback);
    app.vault_list.name_input.clear();
    let (name, path) = target.map_err(|message| fail("invalid_input", message))?;
    egui_start::ensure_private_folder(&path).map_err(|message| fail("not_allowed", message))?;
    app.owner_ui
        .session
        .create_file(&path, &passphrase)
        .map_err(model_error)?;
    let unlocked = app.owner_ui.session.unlock(&passphrase);
    let ctx = ctx();
    app.reset_vault_state(Some(&ctx));
    app.end_waiting_runs();
    app.list_open_vault(&name, Some(&ctx));
    unlocked.map_err(model_error)?;
    // The Sync choice of the Create screen (`ui::sync::after_create`).
    app.sync.create_folder = request
        .opt_str("sync_folder")
        .filter(|folder| !folder.trim().is_empty())
        .map(PathBuf::from);
    app.sync.create_custom = false;
    let synced = sync::after_create(app);
    app.set_ok(format!(
        "Your vault is ready. Add your first credential, then make a backup in Settings.{}",
        synced
            .as_ref()
            .ok()
            .and_then(Option::as_deref)
            .unwrap_or("")
    ));
    if let Err(message) = synced {
        app.set_err(message);
    }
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
        Some(line) => format!("{UNLOCKED} {line}"),
        None => UNLOCKED.to_owned(),
    });
    Ok(state(app))
}

/// The result of the window's passphrase unlock.
const UNLOCKED: &str = "The vault is unlocked.";

/// A result line without the unlock that the window just did: it shows the open vault,
/// so only what follows (a sync line) is news. Only the window unlocks this backend.
pub(super) fn after_unlock(status: &str) -> &str {
    [UNLOCKED, TOUCH_ID_UNLOCKED]
        .iter()
        .find_map(|said| status.strip_prefix(said))
        .map_or(status, str::trim_start)
}

/// "Unlock with Touch ID" (`ui::start::touch_id_unlock`). The backend polls the result
/// and unlocks (`poll_owner_flows`). `auto` is the start when the unlock screen shows:
/// once for each vault file, and not over an owner check.
fn unlock_touch_id(app: &mut DesktopApp, auto: bool) -> Answer {
    if !egui_start::touch_id_ready(app) {
        return Err(fail(
            "not_allowed",
            "Touch ID unlock is not on for this vault. Type the passphrase.",
        ));
    }
    if app.owner.unlock.unlocking.is_some() {
        return Ok(state(app));
    }
    if auto {
        if app.owner.unlock.auto_started || app.owner.check.is_some() {
            return Ok(state(app));
        }
        app.owner.unlock.auto_started = true;
    }
    app.start_touch_id_unlock(&ctx());
    Ok(state(app))
}

/// The step of the start screens: "home", "create" (a new vault), or "restore". A new
/// vault from an open vault locks it first, as "New vault…" of the egui window.
fn start_step(app: &mut DesktopApp, step: &str) -> Answer {
    let step = match step {
        "home" => Step::Home,
        "create" => Step::Create,
        "restore" => Step::Restore,
        _ => return Err(fail("invalid_input", "Apassy does not know this step.")),
    };
    if unlocked(app) {
        if step != Step::Home {
            app.leave_vault_for(step, Some(&ctx()));
        }
    } else {
        app.vault_list.name_input.clear();
        app.ui.start = step;
    }
    Ok(state(app))
}

/// Restore a backup into a new vault file (`ui::start::restore_now`): the file opens
/// locked, agents are revoked, and each credential waits for a review.
fn restore(app: &mut DesktopApp, request: &Request) -> Answer {
    let source = request.str("source").trim();
    if source.is_empty() {
        return Err(fail("invalid_input", "Choose the backup file."));
    }
    app.owner_ui.restore_source = source.to_owned();
    app.owner_ui.restore_dest = request.str("dest").to_owned();
    app.vault_list.name_input = request.str("name").trim().to_owned();
    app.owner_ui.passphrase.zeroize();
    app.owner_ui
        .passphrase
        .push_str(&request.secret("passphrase"));
    let restored = egui_start::restore_now(app, Some(&ctx()));
    // A failure before the restore leaves the typed passphrase in the field.
    app.owner_ui.passphrase.zeroize();
    app.owner_ui.restore_source.clear();
    app.owner_ui.restore_dest.clear();
    app.vault_list.name_input.clear();
    if restored {
        Ok(state(app))
    } else {
        // `restore_now` reports each failure with `set_err`.
        Err(fail("not_allowed", app.status_text.clone()))
    }
}

/// Open a vault file (`DesktopApp::open_vault_file`): a listed file is a switch, a new
/// one joins the list. An unlocked vault locks first, as "Open vault file…" does.
fn open_file(app: &mut DesktopApp, request: &Request) -> Answer {
    let path = request.str("path").trim();
    if path.is_empty() {
        return Err(fail("invalid_input", "Choose the vault file."));
    }
    let ctx = ctx();
    if unlocked(app) {
        app.leave_vault(Some(&ctx));
    }
    let seq = app.status_seq;
    app.vault_list.name_input = request.str("name").trim().to_owned();
    app.open_vault_file(path, Some(&ctx));
    app.vault_list.name_input.clear();
    outcome(app, seq)
}

fn show_in_finder(app: &mut DesktopApp, id: &str) -> Answer {
    let Some(path) = app
        .vault_list
        .registry
        .get(id)
        .map(|entry| entry.path.clone())
    else {
        return Err(fail(
            "invalid_input",
            "This vault is not in the list any more.",
        ));
    };
    vaults::show_in_finder(&path).map_err(|err| {
        fail(
            "unavailable",
            format!("Apassy cannot show {} ({err}).", Path::new(&path).display()),
        )
    })?;
    Ok(state(app))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::{PASS, call, unlocked_app};

    #[test]
    fn create_checks_the_passphrases_and_the_vault_list_switches() {
        let (mut app, _dir) = unlocked_app();
        let state = call(&mut app, json!({"method": "state"}));
        let start = &state["result"]["areas"]["start"];
        assert_eq!(start["vaults"].as_array().map(Vec::len), Some(1));
        assert_eq!(start["vaults"][0]["current"], true);
        assert_eq!(start["touch_id"]["ready"], false);

        // An open vault refuses a create; "New Vault…" locks it first.
        let refused = call(
            &mut app,
            json!({"method": "create", "name": "Work", "passphrase": PASS, "repeat": PASS}),
        );
        assert_eq!(refused["ok"], false);
        let step = call(&mut app, json!({"method": "start_step", "step": "create"}));
        assert_eq!(step["result"]["locked"], true, "{step}");
        assert_eq!(step["result"]["areas"]["start"]["step"], "create");

        let other = "another-vault-pass-2";
        let different = call(
            &mut app,
            json!({"method": "create", "name": "Work", "passphrase": other, "repeat": "nope nope nope"}),
        );
        assert_eq!(different["ok"], false);
        let short = call(
            &mut app,
            json!({"method": "create", "name": "Work", "passphrase": "short", "repeat": "short"}),
        );
        assert_eq!(short["ok"], false);
        let created = call(
            &mut app,
            json!({"method": "create", "name": "Work", "passphrase": other, "repeat": other}),
        );
        assert_eq!(created["result"]["locked"], false, "{created}");
        assert_eq!(created["result"]["vault_name"], "Work");
        assert!(!created.to_string().contains(other));
        let vaults = created["result"]["areas"]["start"]["vaults"].clone();
        assert_eq!(vaults.as_array().map(Vec::len), Some(2));
        let first = vaults
            .as_array()
            .and_then(|list| list.iter().find(|vault| vault["name"] == "Test"))
            .and_then(|vault| vault["id"].as_str())
            .expect("first vault")
            .to_owned();

        // The switch locks the open vault and opens the other one locked.
        let switched = call(&mut app, json!({"method": "vault_switch", "id": first}));
        assert_eq!(switched["result"]["locked"], true, "{switched}");
        assert_eq!(switched["result"]["vault_name"], "Test");
        let renamed = call(
            &mut app,
            json!({"method": "vault_rename", "id": first, "name": "Personal"}),
        );
        assert_eq!(renamed["result"]["vault_name"], "Personal", "{renamed}");
        // The open vault stays in the list.
        let kept = call(&mut app, json!({"method": "vault_remove", "id": first}));
        assert_eq!(kept["ok"], false);
        let unlocked = call(&mut app, json!({"method": "unlock", "passphrase": PASS}));
        assert_eq!(unlocked["result"]["locked"], false);
        // The window shows the open vault: no toast says it again.
        assert_eq!(unlocked["result"]["status"]["text"], "", "{unlocked}");

        // Opening the file of a listed vault is a switch.
        let work = vaults
            .as_array()
            .and_then(|list| list.iter().find(|vault| vault["name"] == "Work"))
            .and_then(|vault| vault["path"].as_str())
            .expect("second vault")
            .to_owned();
        let opened = call(&mut app, json!({"method": "vault_open_file", "path": work}));
        assert_eq!(opened["result"]["vault_name"], "Work", "{opened}");
        assert_eq!(opened["result"]["locked"], true);
        let missing = call(&mut app, json!({"method": "vault_open_file", "path": ""}));
        assert_eq!(missing["ok"], false);
        // Touch ID is not set up in a test.
        let touch = call(&mut app, json!({"method": "unlock_touch_id"}));
        assert_eq!(touch["ok"], false);
    }

    #[test]
    fn a_backup_restores_into_a_new_locked_vault() {
        let (mut app, dir) = unlocked_app();
        let backup = dir.path().join("test.backup");
        app.owner_ui.session.backup(&backup).expect("backup");
        let wrong = call(
            &mut app,
            json!({"method": "restore", "source": backup.display().to_string(), "passphrase": "not the pass 1"}),
        );
        assert_eq!(wrong["ok"], false);
        let restored = call(
            &mut app,
            json!({"method": "restore", "source": backup.display().to_string(), "name": "Restored", "passphrase": PASS}),
        );
        assert_eq!(restored["result"]["locked"], true, "{restored}");
        assert_eq!(restored["result"]["vault_name"], "Restored");
        assert!(!restored.to_string().contains(PASS));
        assert!(app.owner_ui.passphrase.is_empty());
        let unlocked = call(&mut app, json!({"method": "unlock", "passphrase": PASS}));
        assert_eq!(unlocked["result"]["locked"], false, "{unlocked}");
    }
}
