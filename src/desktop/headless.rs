//! The desktop backend without the egui window (ADR 0050). The native Mac window
//! (SwiftUI, `macos/ApassyMac`) links this crate into its own process and drives it
//! with JSON calls through `crates/apassy-desktop-core`.
//!
//! One thread owns the [`DesktopApp`]: it answers each call, and between calls it runs
//! [`DesktopApp::tick`], the step that the egui window runs each frame (broker, node,
//! owner socket, browser, sync, auto-lock). The owner channel stays in this process: no
//! port and no socket for the window (ADR 0001, ADR 0041 §"Options for the window").
//!
//! Calls: `{"method": "<name>", ...}`. Answers: `{"ok": true, "result": {...}}` or
//! `{"ok": false, "error": {"code": "...", "message": "..."}}`, as in ios-core-v1 §4.
//! No answer has a secret value: an item lists the names of its secret fields only.

use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::owner_store::{SecretForm, field_label};
use super::{DesktopApp, ItemDraft, RunOptions, StatusKind};
use crate::contracts::CredentialKind;

/// How often the backend steps without a call. The egui window steps at least as often
/// while it repaints for a timer.
const TICK: Duration = Duration::from_millis(100);

enum Job {
    Call(Zeroizing<String>, mpsc::Sender<String>),
    Stop,
}

/// The running backend. Drop stops it as a window close does: waiting runs end, the
/// vault locks, typed secrets are erased.
pub struct Host {
    jobs: mpsc::Sender<Job>,
    thread: Option<JoinHandle<()>>,
}

impl Host {
    /// Start the backend on its own thread, with the options of the app binary.
    pub fn start(options: RunOptions) -> Self {
        crate::decision_log::enable(crate::decision_log::default_path());
        let (jobs, inbox) = mpsc::channel::<Job>();
        let thread = std::thread::Builder::new()
            .name("apassy-desktop".to_owned())
            .spawn(move || run(options, &inbox))
            .expect("start the desktop thread");
        Self {
            jobs,
            thread: Some(thread),
        }
    }

    /// Answer one call. The request is erased after it is read: it can hold a passphrase.
    pub fn call(&self, request: Zeroizing<String>) -> String {
        let (reply, answer) = mpsc::channel();
        if self.jobs.send(Job::Call(request, reply)).is_err() {
            return error("stopped", "Apassy stopped.");
        }
        answer
            .recv()
            .unwrap_or_else(|_| error("stopped", "Apassy stopped."))
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.jobs.send(Job::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run(options: RunOptions, inbox: &mpsc::Receiver<Job>) {
    // shortcut: no repaint callback; the native window reads `state` on a timer. Wire
    // `Context::set_request_repaint_callback` to the window when Decisions move here.
    let ctx = egui::Context::default();
    let mut app = DesktopApp::with_context(&ctx, options);
    loop {
        match inbox.recv_timeout(TICK) {
            Ok(Job::Call(request, reply)) => {
                let _ = reply.send(answer(&mut app, &request));
            }
            Ok(Job::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        app.tick(&ctx);
    }
    app.shut_down_window();
}

fn answer(app: &mut DesktopApp, request: &str) -> String {
    let Ok(request) = serde_json::from_str::<Value>(request) else {
        return error("invalid_input", "The call is not JSON.");
    };
    let text = |name: &str| -> Zeroizing<String> {
        Zeroizing::new(request[name].as_str().unwrap_or_default().to_owned())
    };
    let result = match request["method"].as_str().unwrap_or_default() {
        "state" => Ok(state(app)),
        "create" => create(app, &text("name"), &text("passphrase")),
        "unlock" => unlock(app, &text("passphrase")),
        "lock" => {
            app.lock_vault(None);
            Ok(state(app))
        }
        "items" => items(app),
        "item" => match request["id"].as_u64() {
            Some(id) => item(app, id),
            None => Err(("invalid_input", "The call needs an item id.".to_owned())),
        },
        "add" => add(app, &request, &text("secret")),
        _ => Err(("invalid_input", "Apassy does not know this call.".to_owned())),
    };
    match result {
        Ok(result) => json!({"ok": true, "result": result}).to_string(),
        Err((code, message)) => error(code, &message),
    }
}

type Answer = Result<Value, (&'static str, String)>;

fn error(code: &str, message: &str) -> String {
    json!({"ok": false, "error": {"code": code, "message": message}}).to_string()
}

fn model_error(error: super::ModelError) -> (&'static str, String) {
    (error.code, error.message)
}

fn state(app: &DesktopApp) -> Value {
    let session = &app.owner_ui.session;
    json!({
        "has_vault": session.has_file(),
        "locked": session.is_locked(),
        "vault_name": app.current_vault_name(),
        "status": {
            "seq": app.status_seq,
            "text": app.status_text,
            "kind": match app.status_kind {
                StatusKind::Neutral => "neutral",
                StatusKind::Ok => "ok",
                StatusKind::Error => "error",
            },
        },
    })
}

/// The first vault, as the Create screen makes it (`ui::start`): a private folder, the
/// file, the unlock, and the vault list.
fn create(app: &mut DesktopApp, name: &str, passphrase: &str) -> Answer {
    if app.owner_ui.session.has_file() {
        return Err(("invalid_input", "A vault is already open.".to_owned()));
    }
    app.vault_list.name_input = name.trim().to_owned();
    let fallback = app.create_fallback_name();
    let (name, path) = app
        .new_vault_target("", fallback)
        .map_err(|message| ("invalid_input", message))?;
    super::ui::start::ensure_private_folder(&path).map_err(|message| ("not_allowed", message))?;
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
    app.owner_ui.session.unlock(passphrase).map_err(model_error)?;
    app.owner.unlock.unlocking = None;
    app.owner.unlock.check_generation = None;
    let line = app.sync_after_unlock();
    app.set_ok(match line {
        Some(line) => format!("The vault is unlocked. {line}"),
        None => "The vault is unlocked.".to_owned(),
    });
    Ok(state(app))
}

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
        .ok_or(("locked", "The vault is locked.".to_owned()))?
        .map_err(|error| ("unavailable", error.to_string()))?;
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
fn add(app: &mut DesktopApp, request: &Value, secret: &str) -> Answer {
    let field = |name: &str| request[name].as_str().unwrap_or_default().trim().to_owned();
    let kind = match request["kind"].as_str() {
        Some("login") => CredentialKind::Login,
        Some("api_key") => CredentialKind::ApiKey,
        _ => return Err(("invalid_input", "Choose Login or API key.".to_owned())),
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
        CredentialKind::Login => secrets.password = secret.to_owned(),
        _ => secrets.token = secret.to_owned(),
    }
    let folder = request["folder"].as_str();
    let summary = app
        .owner_ui
        .session
        .add_in_folder(&draft, &secrets, folder)
        .map_err(model_error)?;
    app.set_ok("The credential is saved.");
    Ok(json!({"id": summary.id}))
}

fn kind_name(kind: CredentialKind) -> &'static str {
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
    use super::*;

    fn call(app: &mut DesktopApp, request: Value) -> Value {
        serde_json::from_str(&answer(app, &request.to_string())).expect("JSON answer")
    }

    #[test]
    fn a_vault_round_trip_never_answers_a_secret() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut app = DesktopApp::new();
        app.load_vault_list(dir.path().to_path_buf(), false);
        let pass = "headless-vault-pass-1";

        let created = call(
            &mut app,
            json!({"method": "create", "name": "Test", "passphrase": pass}),
        );
        assert_eq!(created["ok"], true, "{created}");
        assert_eq!(created["result"]["locked"], false);

        let secret = "sk_live_headless_secret_value";
        let added = call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Stripe", "secret": secret}),
        );
        assert_eq!(added["ok"], true, "{added}");
        let id = added["result"]["id"].as_u64().expect("id");

        let listed = call(&mut app, json!({"method": "items"}));
        assert_eq!(listed["result"]["items"][0]["name"], "Stripe");
        let detail = call(&mut app, json!({"method": "item", "id": id}));
        assert_eq!(detail["result"]["kind"], "api_key");
        assert!(!detail.to_string().contains(secret));
        assert!(!listed.to_string().contains(secret));

        let locked = call(&mut app, json!({"method": "lock"}));
        assert_eq!(locked["result"]["locked"], true);
        let refused = call(&mut app, json!({"method": "items"}));
        assert_eq!(refused["ok"], false);
        let wrong = call(
            &mut app,
            json!({"method": "unlock", "passphrase": "not the pass 1"}),
        );
        assert_eq!(wrong["ok"], false);
        let unlocked = call(&mut app, json!({"method": "unlock", "passphrase": pass}));
        assert_eq!(unlocked["result"]["locked"], false, "{unlocked}");

        assert_eq!(call(&mut app, json!({"method": "nope"}))["ok"], false);
        assert!(answer(&mut app, "not json").contains("invalid_input"));
    }
}
