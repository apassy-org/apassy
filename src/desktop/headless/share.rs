//! The Share sheet of a credential or a folder: its public links through Apassy Connect
//! (ADR 0047 section 4, release A; contract connect-share-v1; `ui::share_sheet`). The
//! People part comes with release B; the egui sheet has none either.
//!
//! The egui sheet draws `share_sheet::sheet_view` and hands the owner's press to
//! `share_sheet::act`; these calls do the same. Its worker, the owner check
//! `CreatePublicLink`, and the list of Connect run in `share_sheet::step`, which
//! `connect::live::step` runs in `DesktopApp::tick`.
//!
//! No answer has a link text: a link holds its key. Copy goes through the backend's
//! clipboard, which clears it.

use serde_json::{Value, json};

use super::start::ctx;
use super::{Answer, Request, fail, model_error, state};
use crate::connect::link::LinkTarget;
use crate::desktop::DesktopApp;
use crate::desktop::ui::share_sheet::{self, EXPIRIES, Form, LinkAction, Ready, SheetView};

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    if !matches!(method, "share" | "share_act") {
        return None;
    }
    let session = &app.owner_ui.session;
    if !session.has_file() || session.is_locked() {
        return Some(Err(fail("locked", "The vault is locked.")));
    }
    let target = match target(app, request) {
        Ok(target) => target,
        Err(error) => return Some(Err(error)),
    };
    let ctx = ctx();
    let answer = if method == "share" {
        share_sheet::open(app, &target);
        Ok(view_json(&share_sheet::sheet_view(app, &target)))
    } else {
        act(app, &ctx, &target, request)
    };
    super::connect::flush(app, &ctx);
    Some(answer)
}

/// What `state.areas.share` carries: a step of the links runs.
pub(super) fn summary(app: &DesktopApp) -> Value {
    json!({ "busy": app.ui.connect.links.busy() })
}

/// The target of the call: `id` of a credential, or `folder` (a UUID).
fn target(app: &DesktopApp, request: &Request) -> Result<LinkTarget, (&'static str, String)> {
    if let Some(folder) = request.opt_str("folder") {
        let known = app
            .owner_ui
            .session
            .with_vault(|vault| vault.folders().ok())
            .flatten()
            .is_some_and(|folders| folders.iter().any(|f| f.uuid == folder));
        if !known {
            return Err(fail("not_found", "The folder is gone."));
        }
        return Ok(LinkTarget::Folder(folder.to_owned()));
    }
    let id = request.u64("id")?;
    app.owner_ui.session.details(id).map_err(model_error)?;
    Ok(LinkTarget::Item(id))
}

fn act(
    app: &mut DesktopApp,
    ctx: &eframe::egui::Context,
    target: &LinkTarget,
    request: &Request,
) -> Answer {
    share_sheet::open(app, target);
    let uuid = request.str("uuid").to_owned();
    let action = match request.str("action") {
        "open_form" => LinkAction::OpenForm,
        "cancel_form" => LinkAction::CancelForm,
        "submit" => {
            // The choices of the window; the backend checks them before the owner check.
            app.ui.connect.links.form = Some(Form {
                expires_in: request.u64("expires_in")?,
                one_time: request.bool("one_time"),
                emails: request.bool("emails"),
                addresses: request.str("addresses").to_owned(),
            });
            LinkAction::Submit
        }
        "copy" => LinkAction::Copy(uuid),
        "copy_made" => LinkAction::CopyMade,
        "revoke" => LinkAction::Revoke {
            uuid,
            link_id: request.str("link_id").to_owned(),
        },
        "retry" => LinkAction::Retry,
        "done" => {
            share_sheet::forget(app);
            return Ok(state(app));
        }
        _ => return Err(fail("invalid_input", "Apassy does not know this action.")),
    };
    share_sheet::act(app, ctx, target, action);
    Ok(state(app))
}

fn view_json(view: &SheetView) -> Value {
    json!({
        "name": view.name,
        "lead": share_sheet::lead(view.secrets),
        "ready": match view.ready {
            Ready::Yes => "yes",
            Ready::NoAccount => "no_account",
            Ready::SignedOut => "signed_out",
        },
        "links": view.links.iter().map(super::connect::link_json).collect::<Vec<_>>(),
        "form": view.form.as_ref().map(|form| json!({
            "expires_in": form.expires_in,
            "one_time": form.one_time,
            "emails": form.emails,
            "addresses": form.addresses,
        })),
        "made": view.made,
        "busy": view.busy,
        "error": view.error,
        "retry": view.retry,
        "blocked": view.blocked,
        "no_email": view.no_email,
        "expiries": EXPIRIES
            .iter()
            .map(|(seconds, label)| json!({"seconds": seconds, "label": label}))
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use eframe::egui;
    use serde_json::{Value, json};

    use super::super::connect::tests::{create_account, use_connect};
    use super::super::tests::{PASS, call, unlocked_app};
    use crate::desktop::DesktopApp;
    use crate::desktop::ui::connect_tests::fake_connect::FakeConnect;

    const SECRET: &str = "sk_test_share_sheet_value_42";

    fn ok(answer: &Value) -> &Value {
        assert_eq!(answer["ok"], true, "{answer}");
        &answer["result"]
    }

    /// The backend steps until the sheet of `id` holds `done`.
    fn until(
        app: &mut DesktopApp,
        ctx: &egui::Context,
        id: u64,
        what: &str,
        done: impl Fn(&Value) -> bool,
    ) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            super::super::tick(app, ctx);
            let answer = call(app, json!({"method": "share", "id": id}));
            if done(&answer["result"]) {
                return answer["result"].clone();
            }
            assert!(Instant::now() < deadline, "timed out: {what}: {answer}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn no_secret(answer: &Value, link_ids: &[String]) {
        let text = answer.to_string();
        assert!(!text.contains(SECRET), "a secret in {text}");
        // A link text is `<origin>/s#v1.<key>`: no answer has one.
        assert!(!text.contains("/s#v1."), "a link in {text}");
        for id in link_ids {
            assert!(!text.contains(&format!("#{id}")), "a link in {text}");
        }
    }

    #[test]
    fn a_link_is_made_after_the_owner_check_copied_and_revoked() {
        let connect = FakeConnect::start();
        let (mut app, dir) = unlocked_app();
        use_connect(&mut app, &dir, "data", &connect);
        let ctx = egui::Context::default();
        let added = call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Stripe", "secret": SECRET}),
        );
        let id = ok(&added)["id"].as_u64().expect("id");

        // Without an account: the sheet says so and makes no link.
        let first = call(&mut app, json!({"method": "share", "id": id}));
        assert_eq!(ok(&first)["ready"], "no_account", "{first}");
        assert_eq!(first["result"]["name"], "Stripe");
        assert_eq!(first["result"]["expiries"][3]["seconds"], 7 * 86_400);

        create_account(&mut app, &ctx);
        until(&mut app, &ctx, id, "the account", |view| {
            view["ready"] == "yes" && view["busy"] == false
        });

        // The choices; bad addresses are refused before any owner check.
        ok(&call(
            &mut app,
            json!({"method": "share_act", "id": id, "action": "open_form"}),
        ));
        let view = call(&mut app, json!({"method": "share", "id": id}));
        assert_eq!(view["result"]["form"]["expires_in"], 7 * 86_400);
        let bad = call(
            &mut app,
            json!({"method": "share_act", "id": id, "action": "submit", "expires_in": 3600,
                   "emails": true, "addresses": "not an address"}),
        );
        assert_eq!(ok(&bad)["owner_check"], Value::Null, "{bad}");
        let view = call(&mut app, json!({"method": "share", "id": id}));
        assert_ne!(view["result"]["error"], Value::Null, "{view}");

        // Create Link asks the owner check; nothing goes to Connect before it passes.
        let asked = call(
            &mut app,
            json!({"method": "share_act", "id": id, "action": "submit", "expires_in": 3600,
                   "one_time": true, "emails": false, "addresses": ""}),
        );
        assert_ne!(ok(&asked)["owner_check"], Value::Null, "{asked}");
        assert!(connect.link_bodies().is_empty());
        ok(&call(
            &mut app,
            json!({"method": "owner_check_passphrase", "passphrase": PASS}),
        ));
        let made = until(&mut app, &ctx, id, "the new link", |view| {
            view["made"].is_string() && view["busy"] == false
        });
        let links = made["links"].as_array().expect("links");
        assert_eq!(links.len(), 1, "{made}");
        assert_eq!(links[0]["can_revoke"], true);
        assert!(
            links[0]["detail"]
                .as_str()
                .is_some_and(|d| d.contains("Show once")),
            "{made}"
        );
        let link_ids: Vec<String> = connect.link_bodies().keys().cloned().collect();
        assert_eq!(link_ids.len(), 1);
        no_secret(&made.clone(), &link_ids);
        no_secret(&call(&mut app, json!({"method": "state"})), &link_ids);

        // Copy goes through the backend's clipboard: the answer is `state`, no link.
        let copied = call(
            &mut app,
            json!({"method": "share_act", "id": id, "action": "copy_made"}),
        );
        assert!(
            ok(&copied)["status"]["text"]
                .as_str()
                .is_some_and(|t| t.contains("copied")),
            "{copied}"
        );
        no_secret(&copied, &link_ids);

        // Revoke needs no owner check; the row leaves the sheet.
        let uuid = links[0]["uuid"].as_str().expect("uuid").to_owned();
        let link_id = links[0]["link_id"].as_str().expect("link id").to_owned();
        let revoked = call(
            &mut app,
            json!({"method": "share_act", "id": id, "action": "revoke", "uuid": uuid, "link_id": link_id}),
        );
        assert_eq!(ok(&revoked)["owner_check"], Value::Null);
        until(&mut app, &ctx, id, "the revoke", |view| {
            view["links"].as_array().is_some_and(Vec::is_empty) && view["busy"] == false
        });

        // Done forgets the sheet: its made link goes.
        ok(&call(
            &mut app,
            json!({"method": "share_act", "id": id, "action": "done"}),
        ));
        let view = call(&mut app, json!({"method": "share", "id": id}));
        assert_eq!(view["result"]["made"], Value::Null);
    }

    #[test]
    fn the_sheet_refuses_while_locked_and_for_a_missing_target() {
        let (mut app, _dir) = unlocked_app();
        let missing = call(&mut app, json!({"method": "share", "id": 999}));
        assert_eq!(missing["ok"], false, "{missing}");
        let folder = call(&mut app, json!({"method": "share", "folder": "nope"}));
        assert_eq!(folder["error"]["code"], "not_found", "{folder}");
        let unknown = call(
            &mut app,
            json!({"method": "share_act", "id": 999, "action": "open_form"}),
        );
        assert_eq!(unknown["ok"], false);

        ok(&call(&mut app, json!({"method": "lock"})));
        for request in [
            json!({"method": "share", "id": 1}),
            json!({"method": "share_act", "id": 1, "action": "open_form"}),
        ] {
            assert_eq!(call(&mut app, request)["error"]["code"], "locked");
        }
        let state = call(&mut app, json!({"method": "state"}));
        assert_eq!(state["result"]["areas"]["share"]["busy"], false);
    }
}
