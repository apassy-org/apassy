//! Settings: the vault list with folder sync and backup, security, tools, and updates
//! (`ui::settings`, `ui::vaults`, the folder part of `ui::sync`, `ui::cli_tools`,
//! `ui::browser_settings`, `ui::autofill_provider`, `ui::updates`). Devices, Bouncer,
//! Connect, and relay sync belong to other areas. A row that needs nothing from the
//! owner does not show: `settings` leaves such a value out.
//!
//! The vault list calls (switch, open, rename, remove, Show in Finder) are in `start.rs`:
//! the unlock screen uses them too.

use std::path::PathBuf;

use serde_json::{Value, json};
use zeroize::Zeroize;

use super::start::ctx;
use super::{Answer, Request, fail, model_error, state};
use crate::broker::approvals::OwnerFrequency;
use crate::browser::install::{self, BROWSERS, Install};
use crate::desktop::auto_lock::LockPolicy;
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::ui::kit::Tone;
use crate::desktop::ui::sync::UiStatus;
use crate::desktop::ui::{autofill_provider, browser_settings, cli_tools, sync, updates, vaults};
use crate::desktop::unlock::{HELPER_MISSING_NOTE, UnlockMethod};
use crate::desktop::update::Phase;
use crate::desktop::{DesktopApp, StatusKind};

/// The note of a Touch ID unlock that was turned off here.
const TOUCH_ID_OFF: &str =
    "Touch ID unlock is off. Apassy deleted the unlock key from the keychain.";

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    const METHODS: &[&str] = &[
        "settings",
        "sync_folder",
        "sync_off",
        "sync_now",
        "sync_passphrase",
        "sync_replace_damaged",
        "sync_notice_close",
        "backup",
        "change_passphrase",
        "touch_id_on",
        "touch_id_off",
        "auto_lock",
        "owner_frequency",
        "cli_install",
        "cli_end_sessions",
        "browser_action",
        "browser_trust",
        "browser_untrust",
        "autofill_open_settings",
        "update_action",
        "update_auto",
    ];
    if !METHODS.contains(&method) {
        return None;
    }
    if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
        return Some(Err(fail("locked", "The vault is locked.")));
    }
    Some(match method {
        "settings" => Ok(settings(app, request.bool("refresh"))),
        "sync_folder" => sync_folder(app, request.str("id"), request.str("folder")),
        "sync_off" => sync_off(app, request.str("id")),
        "sync_now" => {
            app.sync_now();
            Ok(state(app))
        }
        "sync_passphrase" => {
            let result = app.sync_take_passphrase(&request.secret("passphrase"));
            done(
                app,
                result,
                "The vault uses the new passphrase and is in sync.",
            )
        }
        "sync_replace_damaged" => {
            let result = app.sync_replace_damaged();
            done(
                app,
                result,
                "The synced copy has the vault of this Mac now.",
            )
        }
        "sync_notice_close" => {
            app.sync.notice = None;
            Ok(state(app))
        }
        "backup" => backup(app, request.str("path")),
        "change_passphrase" => change_passphrase(app, request),
        "touch_id_on" => touch_id_on(app, request),
        "touch_id_off" => touch_id_off(app),
        "auto_lock" => auto_lock(app, request.str("policy")),
        "owner_frequency" => owner_frequency(app, request.str("policy")),
        "cli_install" => done(
            app,
            cli_tools::install(),
            "CLI tools are installed in ~/.local/bin. Add it to PATH, then run eval \"$(apassy login)\" in Terminal.",
        ),
        "cli_end_sessions" => {
            app.end_cli_sessions();
            app.set_ok("Every command-line session ended.");
            Ok(state(app))
        }
        "browser_action" => browser_action(app, request.str("browser"), request.str("action")),
        "browser_trust" => browser_trust(app),
        "browser_untrust" => request
            .u64("index")
            .and_then(|index| browser_untrust(app, index)),
        "autofill_open_settings" => {
            autofill_provider::open_pane();
            app.ui.autofill.invalidate();
            Ok(state(app))
        }
        "update_action" => update_action(app, request.str("action")),
        "update_auto" => {
            if let Some(on) = request.get("check").as_bool() {
                app.updates.set_auto_check(on);
            }
            if let Some(on) = request.get("install").as_bool() {
                app.updates.set_auto_install(on);
            }
            Ok(state(app))
        }
        _ => return None,
    })
}

/// What this area adds to `state.areas`: nothing; Settings reads `settings` while it shows.
pub(super) fn summary(_app: &DesktopApp) -> Value {
    Value::Null
}

/// The polls that the egui views of this area ran while they drew: the autofill state is
/// read in `settings`, the other polls run in `DesktopApp::tick` and `poll_owner_flows`.
pub(super) fn tick(_app: &mut DesktopApp, _ctx: &eframe::egui::Context) {}

fn tone(tone: Tone) -> &'static str {
    match tone {
        Tone::Neutral => "neutral",
        Tone::Accent => "accent",
        Tone::Good => "good",
        Tone::Warning => "warning",
        Tone::Critical => "critical",
    }
}

fn options<T: Copy>(
    all: &[T],
    code: impl Fn(T) -> &'static str,
    label: impl Fn(T) -> &'static str,
) -> Vec<Value> {
    all.iter()
        .map(|value| json!({"code": code(*value), "label": label(*value)}))
        .collect()
}

/// Everything Settings shows. `refresh` reads the AutoFill state again (the window came
/// to the front: the owner may have changed it in System Settings).
fn settings(app: &mut DesktopApp, refresh: bool) -> Value {
    // What the egui views did while they drew: statuses of synced vaults, the retired
    // Chromium manifest, and the AutoFill state.
    if app.sync.offered
        && app
            .vault_list
            .registry
            .entries()
            .iter()
            .any(|entry| entry.sync_state().is_some() && !app.sync.statuses.contains_key(&entry.id))
    {
        app.sync_refresh();
    }
    if refresh {
        app.ui.autofill.invalidate();
    }
    if cfg!(target_os = "macos") {
        app.ui.autofill.poll(&ctx(), autofill_provider::read);
    }
    json!({
        "vaults": vault_rows(app),
        "sync": sync_state(app),
        "security": security(app),
        "tools": tools(app),
        "updates": update_state(app),
    })
}

/// Each vault: where it lives, and its folder sync. A relay or Connect vault shows its
/// way only: Devices changes it.
fn vault_rows(app: &DesktopApp) -> Vec<Value> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let current = app
        .vault_list
        .current
        .as_deref()
        .filter(|_| app.owner_ui.session.has_file());
    app.vault_list
        .registry
        .entries()
        .iter()
        .map(|entry| {
            let link = entry.sync.as_ref().filter(|_| entry.sync_state().is_some());
            let relay = link.is_some_and(|link| link.is_relay());
            let status = app.sync.statuses.get(&entry.id);
            let folder = link.filter(|_| !relay);
            let icloud = folder.is_some_and(|link| Some(&link.folder) == app.sync.icloud.as_ref());
            json!({
                "id": entry.id,
                "name": entry.name,
                "path": entry.path.display().to_string(),
                "place": vaults::short_location(&entry.path, home.as_deref(), &app.vault_list.data_dir),
                "current": Some(entry.id.as_str()) == current,
                "missing": !entry.path.is_file(),
                "sync": {
                    "method": sync::method_words(app, entry),
                    "relay": relay,
                    "folder": folder.map(|link| link.folder.display().to_string()),
                    "label": folder.map(|link| sync::folder_label(&app.sync.folders, &link.folder)),
                    "file": folder.map(|link| link.file.clone()),
                    "tag": folder.and(status).map(|status| {
                        let (text, kind) = status.tag();
                        json!({"text": text, "tone": tone(kind)})
                    }),
                    "line": folder.and(status).map(|status| status.words(icloud)),
                    "needs_passphrase": folder.is_some() && status == Some(&UiStatus::NeedsPassphrase),
                    "damaged": folder.is_some() && status == Some(&UiStatus::Damaged),
                },
            })
        })
        .collect()
}

fn sync_state(app: &DesktopApp) -> Value {
    let folders: Vec<Value> = app
        .sync
        .folders
        .iter()
        .map(|folder| json!({"label": folder.label, "path": folder.path.display().to_string()}))
        .collect();
    json!({
        "offered": app.sync.offered,
        "folders": folders,
        "notice": app.sync.notice.as_ref().map(|notice| json!({
            "title": notice.title,
            "text": notice.text,
            "warning": notice.warning,
            "vault": notice.vault,
        })),
    })
}

/// Security: Touch ID unlock, how often to confirm, and the auto-lock. The words are
/// those of `ui::settings::touch_id_rows` and `security_section`.
fn security(app: &DesktopApp) -> Value {
    let unlock = &app.owner.unlock;
    let busy = unlock.reading.is_some() || unlock.changing.is_some();
    let setting = unlock.setting.as_ref();
    let on = setting.is_some_and(|setting| setting.method == UnlockMethod::TouchId);
    let can_set_up = setting
        .is_some_and(|setting| setting.method == UnlockMethod::Passphrase && setting.can_set_up);
    let checks_note = app.owner.touch_id_note();
    let checks = if checks_note.is_none() {
        "Owner checks use Touch ID."
    } else {
        "Owner checks use the passphrase."
    };
    let (note, warning) = if busy {
        (
            "Apassy is reading or changing the Touch ID unlock setting.".to_owned(),
            false,
        )
    } else {
        match setting.and_then(|setting| setting.note.as_deref()) {
            Some(HELPER_MISSING_NOTE) if checks_note.is_some() => (
                "Touch ID works only in Apassy.app. Unlock and owner checks use the passphrase."
                    .to_owned(),
                true,
            ),
            Some(warning) => (format!("{warning} {checks}"), true),
            None => (checks.to_owned(), false),
        }
    };
    let policy = app.owner_ui.session.owner_window.policy();
    json!({
        "touch_id": {
            "on": on,
            "asks_for": asks_for(app),
            "can_set_up": can_set_up,
            "busy": busy,
            "note": note,
            "warning": warning,
        },
        "owner_frequency": {
            "value": policy.code(),
            "options": options(&OwnerFrequency::ALL, OwnerFrequency::code, OwnerFrequency::label),
            "enabled": app.owner.helper.is_some()
                && app.owner.frequency_read.is_none()
                && app.owner.frequency_write.is_none(),
            "note": app.owner.frequency_note,
        },
        "auto_lock": {
            "value": app.auto_lock.policy.code(),
            "options": options(&LockPolicy::ALL, LockPolicy::code, LockPolicy::label),
            "enabled": app.auto_lock_storable() && !app.auto_lock.busy(),
            "note": app.auto_lock.note,
        },
    })
}

/// Tools: the command line, the browser extension, and Mac AutoFill.
fn tools(app: &mut DesktopApp) -> Value {
    let row = cli_tools::place().row();
    let sessions = app.cli_sessions_open();
    let problem = app
        .cli
        .socket_path()
        .is_none()
        .then(|| app.cli.problem.clone())
        .flatten();
    let autofill = app
        .ui
        .autofill
        .shown()
        .filter(|provider| *provider != autofill_provider::Provider::Absent)
        .map(|provider| {
            let (value, kind, button) = autofill_provider::row_view(provider);
            json!({"value": value, "tone": tone(kind), "button": button.is_some()})
        });
    json!({
        "cli": {
            "value": row.value,
            "footer": row.footer,
            "install": row.install,
            "sessions": sessions,
            "problem": problem,
        },
        "browser": browser_state(app),
        "autofill": autofill,
    })
}

fn browser_state(app: &mut DesktopApp) -> Value {
    let (Some(bundle), Some(home)) = (Install::current(), install::home()) else {
        return json!({
            "available": false,
            "note": browser_settings::SOURCE_BUILD_NOTE,
            "rows": [],
            "warnings": [],
        });
    };
    #[cfg(not(target_os = "linux"))]
    if app.browser.old_chromium.is_none() {
        app.browser.old_chromium = Some(install::retire_chromium_manifest(&home));
    }
    let host = bundle.host();
    let rows: Vec<Value> = BROWSERS
        .iter()
        .filter_map(|browser| {
            let state = install::state(&home, browser, &host);
            let stale = install::manifest_path(&home, browser).is_file();
            let row = browser_settings::row_view(browser, &state, stale)?;
            let buttons: Vec<Value> = row
                .buttons
                .iter()
                .map(|button| {
                    let (label, _, help) = browser_settings::button_view(*button, row.status);
                    json!({"action": browser_action_name(*button), "label": label, "help": help})
                })
                .collect();
            Some(json!({
                "id": browser.id,
                "name": browser.name,
                "status": row.status,
                "tone": match row.tone {
                    browser_settings::RowTone::Accent => "good",
                    browser_settings::RowTone::Warning => "warning",
                    browser_settings::RowTone::Secondary => "neutral",
                },
                "note": row.note,
                "buttons": buttons,
            }))
        })
        .collect();
    // On Linux no warning applies, so nothing pushes.
    #[cfg_attr(target_os = "linux", allow(unused_mut))]
    let mut warnings: Vec<&str> = Vec::new();
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(line) = browser_settings::chromium_note(&app.browser.old_chromium) {
            warnings.push(line);
        }
        if !bundle.is_installed_app() {
            warnings.push("This Apassy.app is not /Applications/Apassy.app. The agent profile protects it only when agents start with the apassy-sandbox of this app.");
        }
    }
    // Browser debugging: the instances that agents may fill in (`debugging_group`).
    let untrusted = app
        .browser
        .unsafe_instance
        .as_ref()
        .map(crate::browser::trust::InstanceIdentity::description);
    let profiles = app
        .browser
        .trusted_instances
        .get_or_insert_with(crate::browser::trust::profiles);
    let (trusted, debugging_error) = match profiles {
        Ok(profiles) => (
            profiles
                .iter()
                .map(crate::browser::trust::InstanceIdentity::description)
                .collect::<Vec<_>>(),
            false,
        ),
        Err(_) => (Vec::new(), true),
    };
    json!({
        "available": true,
        "rows": rows,
        "warnings": warnings,
        "last_seen": browser_settings::last_seen_text(app.browser.last_seen),
        "problem": app.browser.problem,
        "debugging": {
            "untrusted": untrusted,
            "trusted": trusted,
            "error": debugging_error,
        },
    })
}

fn browser_action_name(action: browser_settings::Action) -> &'static str {
    match action {
        browser_settings::Action::Connect => "connect",
        browser_settings::Action::Disconnect => "disconnect",
        browser_settings::Action::OpenStore => "open_store",
    }
}

fn browser_action(app: &mut DesktopApp, id: &str, action: &str) -> Answer {
    let action = match action {
        "connect" => browser_settings::Action::Connect,
        "disconnect" => browser_settings::Action::Disconnect,
        "open_store" => browser_settings::Action::OpenStore,
        _ => return Err(fail("invalid_input", "Apassy does not know this action.")),
    };
    let browser = BROWSERS
        .iter()
        .find(|browser| browser.id == id)
        .ok_or_else(|| fail("invalid_input", "Apassy does not know this browser."))?;
    let (Some(bundle), Some(home)) = (Install::current(), install::home()) else {
        return Err(fail("not_allowed", browser_settings::SOURCE_BUILD_NOTE));
    };
    let seq = app.status_seq;
    browser_settings::act(app, &home, &bundle, action, browser);
    outcome(app, seq)
}

/// "Trust…" of a browser instance that agents fill in: an owner check first.
fn browser_trust(app: &mut DesktopApp) -> Answer {
    let identity = app
        .browser
        .unsafe_instance
        .clone()
        .ok_or_else(|| fail("invalid_input", "No browser instance waits for trust."))?;
    app.prepare_owner(
        OwnerRequest::BrowserDebugging {
            request_label: "Agent fills in all profiles of this instance".into(),
            identity,
            scope: None,
            binding: None,
        },
        Some(&ctx()),
        false,
    );
    Ok(state(app))
}

fn browser_untrust(app: &mut DesktopApp, index: u64) -> Answer {
    let identity = app
        .browser
        .trusted_instances
        .as_ref()
        .and_then(|profiles| profiles.as_ref().ok())
        .and_then(|profiles| profiles.get(usize::try_from(index).ok()?))
        .cloned()
        .ok_or_else(|| {
            fail(
                "invalid_input",
                "This browser instance is not trusted any more.",
            )
        })?;
    let removed = crate::browser::trust::remove(&identity);
    app.browser.trusted_instances = None;
    removed.map_err(|message| fail("not_allowed", message))?;
    Ok(state(app))
}

fn update_state(app: &DesktopApp) -> Value {
    let view = app.updates.view();
    let version = app.updates.build().label();
    if !view.supported {
        return json!({"supported": false, "version": version, "footer": updates::LINUX_NOTE});
    }
    let (line, kind, checked) = updates::status_words(&view);
    let button = updates::phase_button(&view).map(|(label, _, help, action)| {
        json!({"label": label, "help": help, "action": update_action_name(action)})
    });
    let progress = match &view.phase {
        Phase::Downloading {
            received, total, ..
        } if *total > 0 => Some(*received as f64 / *total as f64),
        _ => None,
    };
    let note =
        updates::phase_note(&view).map(|(text, kind)| json!({"text": text, "tone": tone(kind)}));
    let last_install =
        updates::last_install_line(&view).map(|(text, ok)| json!({"text": text, "ok": ok}));
    json!({
        "supported": true,
        "version": version,
        "footer": updates::FOOTER,
        "running": view.running,
        "busy": matches!(view.phase, Phase::Checking | Phase::Downloading { .. } | Phase::Verifying { .. }),
        "line": line,
        "tone": tone(kind),
        "last_check": checked,
        "button": button,
        "progress": progress,
        "note": note,
        "auto_check": view.auto_check,
        "auto_install": view.auto_install,
        "last_install": last_install,
    })
}

fn update_action_name(action: updates::Action) -> &'static str {
    match action {
        updates::Action::CheckNow => "check_now",
        updates::Action::Download => "download",
        updates::Action::Restart => "restart",
        updates::Action::OpenImage => "open_image",
        updates::Action::OpenDownloadPage => "open_download_page",
        updates::Action::OpenChangelog => "open_changelog",
        updates::Action::HideBanner => "hide_banner",
    }
}

fn update_action(app: &mut DesktopApp, name: &str) -> Answer {
    let action = [
        updates::Action::CheckNow,
        updates::Action::Download,
        updates::Action::Restart,
        updates::Action::OpenImage,
        updates::Action::OpenDownloadPage,
        updates::Action::OpenChangelog,
    ]
    .into_iter()
    .find(|action| update_action_name(*action) == name)
    .ok_or_else(|| fail("invalid_input", "Apassy does not know this action."))?;
    let seq = app.status_seq;
    updates::act(app, &ctx(), action);
    outcome(app, seq)
}

/// The state after a step that returns its failure text, with its result line.
fn done(app: &mut DesktopApp, result: Result<(), String>, ok: &str) -> Answer {
    result.map_err(|message| fail("not_allowed", message))?;
    app.set_ok(ok);
    Ok(state(app))
}

/// The state after a step that reports a failure with `set_err`: the error, when the
/// step set a new one.
fn outcome(app: &DesktopApp, seq: u64) -> Answer {
    if app.status_seq != seq && matches!(app.status_kind, StatusKind::Error) {
        return Err(fail("not_allowed", app.status_text.clone()));
    }
    Ok(state(app))
}

/// Folder sync of the open vault in `folder` (`ui::sync::settings_section`, a folder
/// choice). A vault on the relay changes its way in Devices.
fn sync_folder(app: &mut DesktopApp, id: &str, folder: &str) -> Answer {
    if app.is_relay(id) {
        return Err(fail(
            "not_allowed",
            "This vault syncs through the relay. Change it in Devices.",
        ));
    }
    let text = app
        .sync_enable(id, &PathBuf::from(folder.trim()))
        .map_err(|message| fail("invalid_input", message))?;
    app.set_ok(text);
    Ok(state(app))
}

/// "Turn Off" of folder sync (`ui::sync::turn_off_sheet`): the synced copy stays.
fn sync_off(app: &mut DesktopApp, id: &str) -> Answer {
    if app.is_relay(id) {
        return Err(fail(
            "not_allowed",
            "This vault syncs through the relay. Turn it off in Devices.",
        ));
    }
    let name = app
        .vault_list
        .registry
        .get(id)
        .map(|entry| entry.name.clone())
        .ok_or_else(|| fail("invalid_input", "This vault is not in the list any more."))?;
    let Some((folder, file)) = app.sync_disable(id) else {
        return Err(fail("invalid_input", "Sync is off for this vault."));
    };
    let folder = sync::folder_label(&app.sync.folders, &folder);
    app.set_ok(format!(
        "Sync of “{name}” is off. The synced copy {file} stays in {folder}."
    ));
    Ok(state(app))
}

/// "Back Up Now…": the owner check first; the backup then runs and the vault locks
/// (`OwnerRequest::BackupVault`).
fn backup(app: &mut DesktopApp, path: &str) -> Answer {
    let path = PathBuf::from(path.trim());
    if !path.is_absolute() {
        return Err(fail("invalid_input", "Choose where to save the backup."));
    }
    app.ask_owner(OwnerRequest::BackupVault { path }, Some(&ctx()));
    Ok(state(app))
}

/// Change the passphrase (`ui::settings::change_passphrase`). Waiting runs end, and a
/// Touch ID unlock key with the old passphrase goes.
fn change_passphrase(app: &mut DesktopApp, request: &Request) -> Answer {
    let current = request.secret("current");
    let new = request.secret("new");
    let repeat = request.secret("repeat");
    let result = app
        .owner_ui
        .session
        .change_passphrase(&current, &new, &repeat);
    drop((current, new, repeat));
    app.end_waiting_runs();
    result.map_err(model_error)?;
    app.set_ok(
        "The passphrase is changed. Unlock with the new passphrase from now on. Old backups still need the old passphrase.",
    );
    app.after_passphrase_change(&ctx());
    Ok(state(app))
}

/// Turn on Touch ID unlock with the passphrase (`DesktopApp::start_touch_id_setup`). The
/// result comes with a later `state`.
fn touch_id_on(app: &mut DesktopApp, request: &Request) -> Answer {
    let unlock = &app.owner.unlock;
    let busy = unlock.reading.is_some() || unlock.changing.is_some();
    let can_set_up = unlock
        .setting
        .as_ref()
        .is_some_and(|setting| setting.method == UnlockMethod::Passphrase && setting.can_set_up);
    if busy || !can_set_up {
        return Err(fail(
            "not_allowed",
            "Touch ID unlock cannot be turned on now.",
        ));
    }
    let passphrase = request.secret("passphrase");
    if passphrase.is_empty() {
        return Err(fail("invalid_input", "Type the passphrase."));
    }
    let field = &mut app.owner.unlock.setup_passphrase;
    field.zeroize();
    field.push_str(&passphrase);
    app.start_touch_id_setup(&ctx());
    Ok(state(app))
}

fn touch_id_off(app: &mut DesktopApp) -> Answer {
    let unlock = &app.owner.unlock;
    let on = unlock
        .setting
        .as_ref()
        .is_some_and(|setting| setting.method == UnlockMethod::TouchId);
    if !on || unlock.reading.is_some() || unlock.changing.is_some() {
        return Err(fail(
            "not_allowed",
            "Touch ID unlock cannot be turned off now.",
        ));
    }
    app.start_touch_id_off(Some(&ctx()), TOUCH_ID_OFF);
    Ok(state(app))
}

fn auto_lock(app: &mut DesktopApp, code: &str) -> Answer {
    let policy =
        LockPolicy::parse(code).ok_or_else(|| fail("invalid_input", "Choose a lock time."))?;
    if !app.auto_lock_storable() || app.auto_lock.busy() {
        return Err(fail(
            "not_allowed",
            "This build cannot change the auto-lock now.",
        ));
    }
    if policy != app.auto_lock.policy {
        app.save_auto_lock(policy, &ctx());
    }
    Ok(state(app))
}

/// What an owner check asks for now: the words of "Ask for …" and of its owner check.
pub(super) fn asks_for(app: &DesktopApp) -> &'static str {
    if app.owner.touch_id_note().is_none() {
        "Touch ID"
    } else {
        "the passphrase"
    }
}

/// How often to confirm: an owner check first (`OwnerRequest::ChangeOwnerFrequency`).
fn owner_frequency(app: &mut DesktopApp, code: &str) -> Answer {
    let new =
        OwnerFrequency::parse(code).ok_or_else(|| fail("invalid_input", "Choose how often."))?;
    let old = app.owner_ui.session.owner_window.policy();
    if app.owner.helper.is_none()
        || app.owner.frequency_read.is_some()
        || app.owner.frequency_write.is_some()
    {
        return Err(fail(
            "not_allowed",
            "This build cannot save a protected owner-check setting.",
        ));
    }
    if new != old {
        app.ask_owner(
            OwnerRequest::ChangeOwnerFrequency { old, new },
            Some(&ctx()),
        );
    }
    Ok(state(app))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::{PASS, call, unlocked_app};
    use crate::broker::approvals::OwnerFrequency;
    use crate::desktop::owner_check::OwnerRequest;

    #[test]
    fn settings_show_the_vault_and_refuse_while_locked() {
        let (mut app, dir) = unlocked_app();
        let answer = call(&mut app, json!({"method": "settings"}));
        assert_eq!(answer["ok"], true, "{answer}");
        let settings = &answer["result"];
        assert_eq!(settings["vaults"][0]["name"], "Test");
        assert_eq!(settings["vaults"][0]["current"], true);
        assert_eq!(settings["vaults"][0]["sync"]["method"], "Not synced");
        assert!(settings["security"]["auto_lock"]["options"].is_array());
        assert!(settings["tools"]["cli"]["value"].is_string());
        assert!(settings["updates"]["version"].is_string());
        assert!(!answer.to_string().contains(PASS));
        // "Ask for …" and its owner check name the same thing: here the passphrase.
        assert_eq!(
            settings["security"]["touch_id"]["asks_for"],
            "the passphrase"
        );
        app.ask_owner(
            OwnerRequest::ChangeOwnerFrequency {
                old: OwnerFrequency::ALL[0],
                new: OwnerFrequency::ALL[1],
            },
            None,
        );
        let asked = call(&mut app, json!({"method": "state"}));
        let action = asked["result"]["owner_check"]["action"]
            .as_str()
            .unwrap_or_default();
        assert!(action.contains("asks for the passphrase to"), "{asked}");
        call(&mut app, json!({"method": "owner_check_cancel"}));

        // A guarded backup opens the owner check; nothing is written before it.
        let target = dir.path().join("out.backup");
        let backup = call(
            &mut app,
            json!({"method": "backup", "path": target.display().to_string()}),
        );
        assert!(backup["result"]["owner_check"].is_object(), "{backup}");
        assert!(!target.exists());
        let cancelled = call(&mut app, json!({"method": "owner_check_cancel"}));
        assert!(cancelled["result"]["owner_check"].is_null());
        let relative = call(&mut app, json!({"method": "backup", "path": "out.backup"}));
        assert_eq!(relative["ok"], false);

        // No helper in a test: the protected settings refuse.
        let frequency = call(
            &mut app,
            json!({"method": "owner_frequency", "policy": "5m"}),
        );
        assert_eq!(frequency["ok"], false);
        let touch = call(
            &mut app,
            json!({"method": "touch_id_on", "passphrase": PASS}),
        );
        assert_eq!(touch["ok"], false);
        assert!(!touch.to_string().contains(PASS));
        let off = call(&mut app, json!({"method": "sync_off", "id": "nope"}));
        assert_eq!(off["ok"], false);
        let folder = call(
            &mut app,
            json!({"method": "sync_folder", "id": settings["vaults"][0]["id"], "folder": "relative"}),
        );
        assert_eq!(folder["ok"], false);

        call(&mut app, json!({"method": "lock"}));
        for method in [
            "settings",
            "backup",
            "change_passphrase",
            "cli_end_sessions",
        ] {
            let refused = call(&mut app, json!({"method": method}));
            assert_eq!(refused["error"]["code"], "locked", "{method}: {refused}");
        }
    }

    #[test]
    fn the_passphrase_changes_and_never_comes_back() {
        let (mut app, _dir) = unlocked_app();
        let new = "a-new-headless-pass-2";
        let wrong = call(
            &mut app,
            json!({"method": "change_passphrase", "current": "not the pass 1", "new": new, "repeat": new}),
        );
        assert_eq!(wrong["ok"], false);
        assert!(!wrong.to_string().contains(new));
        let different = call(
            &mut app,
            json!({"method": "change_passphrase", "current": PASS, "new": new, "repeat": "other other other"}),
        );
        assert_eq!(different["ok"], false);
        let changed = call(
            &mut app,
            json!({"method": "change_passphrase", "current": PASS, "new": new, "repeat": new}),
        );
        assert_eq!(changed["ok"], true, "{changed}");
        assert!(!changed.to_string().contains(new));
        call(&mut app, json!({"method": "lock"}));
        let old = call(&mut app, json!({"method": "unlock", "passphrase": PASS}));
        assert_eq!(old["ok"], false);
        let unlocked = call(&mut app, json!({"method": "unlock", "passphrase": new}));
        assert_eq!(unlocked["result"]["locked"], false, "{unlocked}");
    }
}
