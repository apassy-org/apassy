//! The owner check ("Confirm that it is you"), as `ui::owner_check_view` shows it. Every
//! guarded action of every area asks for it with `DesktopApp::ask_owner`; the window shows
//! one sheet from `state.owner_check` and answers it with these calls. The action runs in
//! the backend only after the check passes (`poll_owner_flows`).

use serde_json::{Value, json};

use super::{Answer, Request, fail, state};
use crate::broker::approvals::{CheckMethod, OwnerCheck};
use crate::desktop::DesktopApp;
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::ui::owner_check_view::AccountChoice;
use crate::desktop::{browser, owner_cli};

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    Some(match method {
        "owner_check_passphrase" => {
            check(app, OwnerCheck::Passphrase(request.secret("passphrase")))
        }
        "owner_check_touch_id" => {
            if !app.owner.touch_id_ready() {
                return Some(Err(fail(
                    "not_allowed",
                    "Touch ID is not available. Type the passphrase.",
                )));
            }
            check(app, OwnerCheck::TouchId)
        }
        "owner_check_cancel" => {
            app.close_owner_check(None);
            Ok(state(app))
        }
        "owner_check_choose_account" => request.u64("index").map(|index| {
            app.choose_passkey(usize::try_from(index).unwrap_or(usize::MAX));
            state(app)
        }),
        _ => return None,
    })
}

fn check(app: &mut DesktopApp, check: OwnerCheck) -> Answer {
    let Some(dialog) = app.owner.check.as_ref() else {
        return Err(fail("invalid_input", "No check is open."));
    };
    // The owner acted on a check of the question window: a browser request is now busy
    // instead of ending it (`mark_window_check_manual`).
    if dialog.question.is_some() {
        app.mark_window_check_manual();
    }
    app.start_owner_check(check, None);
    Ok(state(app))
}

/// The open check, or null. `question` is true when the floating question window shows
/// it (Decisions), not the sheet of the main window.
pub(super) fn check_state(app: &DesktopApp) -> Value {
    let Some(dialog) = app.owner.check.as_ref() else {
        return Value::Null;
    };
    let mut notes: Vec<&str> = Vec::new();
    if dialog.origin.is_some() {
        notes.push(owner_cli::CLI_ORIGIN_NOTE);
    }
    if dialog.browser.is_some() {
        notes.push(browser::BROWSER_ORIGIN_NOTE);
    }
    let remote = dialog
        .browser
        .as_ref()
        .and_then(browser::BrowserTicket::remote_control_note);
    let variables: Vec<Value> = match &dialog.request {
        OwnerRequest::BindVariables { variables } => variables
            .iter()
            .map(|binding| json!({"item": binding.item_name, "variable": binding.env_name}))
            .collect(),
        _ => Vec::new(),
    };
    let accounts = AccountChoice::of(&dialog.request).map(|choice| {
        json!({
            "rp_id": choice.rp_id,
            "origin": choice.origin,
            "chosen": choice.chosen,
            "rows": choice.rows.iter().map(|(item, who, added)| {
                json!({"item": item, "who": who, "added": added})
            }).collect::<Vec<_>>(),
        })
    });
    json!({
        "action": match &dialog.request {
            // The words of the setting ("Ask for the passphrase"), not always Touch ID.
            OwnerRequest::ChangeOwnerFrequency { new, .. } => format!(
                "Change how often Apassy asks for {} to {} on this Mac?",
                super::settings::asks_for(app),
                new.label()
            ),
            request => request.describe(),
        },
        "notes": notes,
        "remote_control": remote,
        "variables": variables,
        "accounts": accounts,
        "ready": dialog.request.is_ready(),
        "running": dialog.running.as_ref().map(|(method, _, _)| match method {
            CheckMethod::TouchId => "touch_id",
            CheckMethod::Polkit => "system",
            CheckMethod::Passphrase => "passphrase",
            CheckMethod::Companion | CheckMethod::Remote => "device",
        }),
        "message": dialog.message,
        "touch_id": app.owner.touch_id_ready(),
        "touch_id_note": app.owner.touch_id_note(),
        "question": dialog.question.is_some(),
    })
}
