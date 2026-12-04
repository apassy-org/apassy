//! Apassy Connect: the account of this Mac (create, add this Mac with the code of another
//! device, recover, sign in, the devices and their verification, the recovery code,
//! removing devices, forgetting this Mac), the plan and billing, the family or team, the
//! Shared Vaults and the Public Links of Settings › Connect (`ui::connect`,
//! `ui::connect::live`, `ui::connect::share`, the Settings part of `ui::share_sheet`), and
//! the Connect path of the start screen: a Mac without a vault joins the account and opens
//! one of its vaults (`ui::sync::relay::connect_open_screen`).
//!
//! The egui section draws a view and returns the owner's press; these calls hand the same
//! presses to the same functions (`live::act`, `live::choose`, `share::act`, ...), and
//! the backend runs every step, poll, and owner check (`live::step` runs in
//! `DesktopApp::tick`).
//!
//! No answer has a secret value: a typed code is taken with `request.secret` and erased
//! with the sheet. Only `connect_code` answers the code that a sheet shows the owner to
//! save or to type on another device (a new recovery code, the code of "Add a Device…",
//! a share code), as the egui sheet shows it; Copy goes through the backend's clipboard,
//! which clears it.

use eframe::egui::{self, OutputCommand};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::start::ctx;
use super::{Answer, Request, fail, state};
use crate::desktop::DesktopApp;
use crate::desktop::ui::connect::live::{self, StartAccount};
use crate::desktop::ui::connect::share::{
    self, OtherStore, OwnStore, Person, PersonState, ShareAction, ShareChoice, ShareSheet,
};
use crate::desktop::ui::connect::{
    self as egui_connect, Account, Action, ConnectView, Group, Plans, Sheet, SheetChoice, Shown,
};
use crate::desktop::ui::kit::Tone;
use crate::desktop::ui::share_sheet::{self, LinkAction, LinkRow};
use crate::desktop::ui::start::Step;
use crate::desktop::ui::sync::relay::{self, JoinView, OpenSource};

const METHODS: &[&str] = &[
    "connect",
    "connect_act",
    "connect_sheet",
    "connect_code",
    "connect_copy",
    "connect_share_act",
    "connect_share_sheet",
    "connect_link",
    "connect_start",
    "connect_start_open",
    "connect_store_use",
    "connect_store_open",
    "connect_store_take",
    "connect_store_cancel",
    "connect_stores_again",
];

/// The calls of the start screen's Connect path: they work while no vault is unlocked.
const START_METHODS: &[&str] = &[
    "connect_start",
    "connect_start_open",
    "connect_store_use",
    "connect_store_open",
    "connect_store_take",
    "connect_store_cancel",
    "connect_stores_again",
];

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    if !METHODS.contains(&method) {
        return None;
    }
    let ctx = ctx();
    let open = unlocked(app);
    let allowed = open
        || START_METHODS.contains(&method)
        // The join of this Mac on the start screen: "Add This Mac…" and its sheets.
        || (start_path(app) && matches!(method, "connect_act" | "connect_sheet"));
    if !allowed {
        return Some(Err(fail("locked", "Unlock Apassy to change Connect.")));
    }
    let answer = match method {
        "connect" => Ok(connect(app, &ctx)),
        "connect_act" => act(app, &ctx, request),
        "connect_sheet" => sheet(app, &ctx, request),
        "connect_code" => code(app),
        "connect_copy" => copy_what(app, request.str("what")),
        "connect_share_act" => share_act(app, &ctx, request),
        "connect_share_sheet" => share_sheet(app, &ctx, request),
        "connect_link" => link(app, &ctx, request),
        "connect_start" => Ok(start_view(app, &ctx)),
        "connect_start_open" => start_open(app, request.bool("on")),
        "connect_store_use" => store_use(app, &ctx, request.str("team_id")),
        "connect_store_open" => store_open(app, &ctx, request),
        "connect_store_take" => store_take(app, &ctx, request.str("what")),
        "connect_store_cancel" => {
            app.relay_join_cancel();
            app.owner_ui.passphrase.zeroize();
            Ok(state(app))
        }
        "connect_stores_again" => {
            app.relay_connect_forget_stores();
            Ok(state(app))
        }
        _ => return None,
    };
    flush(app, &ctx);
    Some(answer)
}

/// What `state.areas.connect` carries: the line of the account (for Settings), the join
/// requests that wait (a badge), and whether the start screen shows the Connect path.
pub(super) fn summary(app: &DesktopApp) -> Value {
    let open = unlocked(app);
    json!({
        "start_path": start_path(app),
        "status_line": open.then(|| live::status_line(app)),
        "join_requests": if open { live::join_requests(app) } else { 0 },
    })
}

/// The polls that the egui views of this area ran while they drew: the join of a vault
/// store (the start screen's Connect path, and "Open…" of a shared vault), the list of
/// the account's vault stores on the start screen, and the browser and clipboard commands
/// that the steps of `live` give egui (the Checkout and Portal pages, a copy).
pub(super) fn tick(app: &mut DesktopApp, ctx: &egui::Context) {
    let start = start_path(app);
    if start || app.sync.relay.join_with_account() == Some(OpenSource::Connect) {
        app.relay_join_step(Some(ctx));
    }
    if start && live::start_account(app) == StartAccount::Open {
        let _ = app.relay_connect_stores(ctx);
    }
}

fn unlocked(app: &DesktopApp) -> bool {
    app.owner_ui.session.has_file() && !app.owner_ui.session.is_locked()
}

/// The start screen shows "Use a vault from another Mac" › "Apassy Connect".
fn start_path(app: &DesktopApp) -> bool {
    app.owner_ui.session.epoch().is_none()
        && app.ui.start == Step::OpenSynced
        && app.sync.relay.source == OpenSource::Connect
}

fn tone(tone: Tone) -> &'static str {
    match tone {
        Tone::Neutral => "neutral",
        Tone::Accent => "accent",
        Tone::Good => "good",
        Tone::Warning => "warning",
        Tone::Critical => "critical",
    }
}

// ---- The browser and the clipboard. ----

#[cfg(test)]
thread_local! {
    /// The pages that the tests opened, instead of the browser.
    pub(super) static OPENED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The commands that the egui steps gave the context since the last look: a page for
/// the default browser (`ctx.open_url`), a copy (`ctx.copy_text`). The egui window's
/// frame applies them; here the backend does, for every area, after their ticks
/// (`headless::tick`), before the empty pass of `settle` would drop them.
pub(super) fn flush(app: &mut DesktopApp, ctx: &egui::Context) {
    let commands = ctx.output_mut(|output| std::mem::take(&mut output.commands));
    for command in commands {
        match command {
            OutputCommand::OpenUrl(open) => open_url(app, &open.url),
            OutputCommand::CopyText(text) => copy(app, Zeroizing::new(text)),
            _ => {}
        }
    }
}

fn open_url(app: &mut DesktopApp, url: &str) {
    #[cfg(test)]
    {
        OPENED.with(|opened| opened.borrow_mut().push(url.to_owned()));
        let _ = app;
    }
    #[cfg(not(test))]
    {
        let spawned = std::process::Command::new("/usr/bin/open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match spawned {
            Ok(mut child) => {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
            }
            Err(_) => app.set_err("The page cannot be opened."),
        }
    }
}

/// A copy through the backend's clipboard, which clears it after two minutes: the owner
/// pastes a code or a link in another app.
fn copy(app: &mut DesktopApp, text: Zeroizing<String>) {
    let Some(epoch) = app.owner_ui.session.epoch() else {
        app.set_err("Unlock Apassy to copy.");
        return;
    };
    match app
        .owner
        .clipboard
        .copy_link(text, epoch, std::time::Instant::now())
    {
        Ok(_) => {
            app.set_ok("Copied. Clears in 2 minutes if the clipboard still holds Apassy's copy.")
        }
        Err(error) => app.set_err(error.message()),
    }
}

// ---- Settings › Connect. ----

/// Everything Settings › Connect shows: the account, the open sheet, Shared Vaults,
/// Public Links, and the download of a shared vault.
fn connect(app: &mut DesktopApp, ctx: &egui::Context) -> Value {
    live::page_shown(app, ctx);
    let view = live::view(app);
    let share = share::view(app).map(|view| share_json(&view));
    let links = links_json(&share_sheet::settings_view(app));
    let store = (app.sync.relay.join_with_account() == Some(OpenSource::Connect))
        .then(|| join_json(app.sync.relay.join_view(None).as_ref()));
    json!({
        "shown": shown_json(&view),
        "status_line": view.status_line(),
        "locked": view.locked,
        "busy": view.busy,
        "error": view.error,
        "plans": view.plans.as_ref().map(plans_json),
        "sheet": app.ui.connect.sheet.as_ref().map(|sheet| sheet_json(&view, sheet)),
        "sheet_error": app.ui.connect.sheet.as_ref().and(app.ui.connect.live.last_error()),
        "share": share,
        "share_sheet": app.ui.connect.share.sheet.as_ref().map(share_sheet_json),
        "links": links,
        "store": store,
        "store_error": store_error(app),
    })
}

fn shown_json(view: &ConnectView) -> Value {
    match &view.shown {
        Shown::None => json!({"kind": "none"}),
        Shown::SignedOut { name, device_name } => {
            json!({"kind": "signed_out", "name": name, "device_name": device_name})
        }
        Shown::Loading { name } => json!({"kind": "loading", "name": name}),
        Shown::Unreachable {
            name,
            device_name,
            note,
        } => json!({"kind": "unreachable", "name": name, "device_name": device_name, "note": note}),
        Shown::Removed {
            name,
            device_name,
            note,
        } => json!({"kind": "removed", "name": name, "device_name": device_name, "note": note}),
        Shown::OldFile => json!({"kind": "old_file", "note": egui_connect::OLD_FILE}),
        Shown::Account(account) => {
            json!({"kind": "account", "account": account_json(view, account)})
        }
    }
}

fn account_json(view: &ConnectView, account: &Account) -> Value {
    let plan = &account.plan;
    let (value, value_tone) = view.plan_value(plan);
    let note = egui_connect::plan_note(plan);
    let (can_choose, billing) = egui_connect::plan_buttons(account);
    let group = account.group.as_ref();
    let seats = group
        .filter(|group| group.manages() && plan.entitled)
        .map(|group| {
            json!({
                "label": if group.kind == "team" { "Seats" } else { "People" },
                "value": format!("{} of {}", group.active(), group.quantity),
                "can_change": group.role == "owner",
            })
        });
    let devices: Vec<Value> = account
        .devices
        .iter()
        .map(|device| {
            json!({
                "id": device.id,
                "name": device.name,
                "platform": device.platform,
                "kind": device.kind(),
                "this": device.this,
                "verified": device.verified,
                "detail": egui_connect::device_detail(device),
                "created_at": device.created_at,
                "last_seen_at": device.last_seen_at,
            })
        })
        .collect();
    json!({
        "account_id": account.account_id,
        "name": account.name,
        "email": account.email,
        "plan": {
            "value": value,
            "tone": tone(value_tone),
            "note": note.as_ref().map(|(line, _)| line),
            "note_tone": note.as_ref().map(|(_, note_tone)| tone(*note_tone)),
            "can_choose": can_choose,
            "billing": billing,
            "entitled": plan.entitled,
        },
        "seats": seats,
        "group": group.map(|group| group_json(account, group)),
        "can_join_group": group.is_none() && !plan.entitled,
        "devices": devices,
        "list_verified": account.list_verified,
        "list_nearly_full": account.list_nearly_full,
        "recovery_unseen": account.recovery_unseen,
        "recovery_changed": account.recovery_changed.as_ref().map(|changed| &changed.text),
        "recovered": account.recovered.map(egui_connect::recovered_line),
        "join_requests": account.join_requests(),
    })
}

fn group_json(account: &Account, group: &Group) -> Value {
    let (managed, managed_tone) = egui_connect::managed_by(&group.state, &group.owner_name);
    let members: Vec<Value> = group
        .members
        .iter()
        .map(|member| {
            json!({
                "account_id": member.account_id,
                "name": member.name,
                "role": egui_connect::role_cap(&group.kind, &member.role),
                "pending": member.state == "pending",
                "detail": egui_connect::member_detail(&group.kind, member),
                "can_remove": member.role != "owner"
                    && member.account_id != account.account_id
                    && (group.role == "owner" || member.role == "member"),
            })
        })
        .collect();
    json!({
        "kind": group.kind,
        "label": group.label(),
        "role": group.role,
        "manages": group.manages(),
        "managed_by": managed,
        "managed_tone": tone(managed_tone),
        "members": members,
    })
}

fn plans_json(plans: &Plans) -> Value {
    let offers: Vec<Value> = plans
        .offers
        .iter()
        .map(|offer| {
            let prices: Vec<Value> = offer
                .prices
                .iter()
                .map(|price| {
                    let unit = if offer.plan == "team" {
                        format!("a member {}", egui_connect::per(&price.interval))
                    } else {
                        egui_connect::per(&price.interval).to_owned()
                    };
                    json!({
                        "interval": price.interval,
                        "amount": price.amount,
                        "extra": price.extra,
                        "text": egui_connect::money(&plans.currency, price.amount),
                        "unit": unit,
                        "line": egui_connect::plan_line(offer, &price.interval, &plans.currency),
                    })
                })
                .collect();
            json!({
                "plan": offer.plan,
                "name": offer.name,
                "included": offer.included,
                "max": offer.max,
                "counted": offer.counted(),
                "unit_label": offer.unit_label(),
                "prices": prices,
            })
        })
        .collect();
    json!({"currency": plans.currency, "offers": offers})
}

/// The open sheet, without a code: [`code`] answers the code that it shows.
fn sheet_json(view: &ConnectView, sheet: &Sheet) -> Value {
    match sheet {
        Sheet::Create { name, device_name } => {
            json!({"kind": "create", "name": name, "device_name": device_name})
        }
        Sheet::Recovery {
            account_id,
            unrecorded,
            ..
        } => json!({"kind": "recovery", "account_id": account_id, "unrecorded": unrecorded}),
        Sheet::Recover {
            account_id,
            device_name,
            ..
        } => json!({"kind": "recover", "account_id": account_id, "device_name": device_name}),
        Sheet::Picker {
            plan,
            interval,
            count,
        } => json!({"kind": "picker", "plan": plan, "interval": interval, "count": count}),
        Sheet::Waiting { stopped, .. } => json!({"kind": "waiting", "stopped": stopped}),
        Sheet::Active { title, line } => json!({"kind": "active", "title": title, "line": line}),
        Sheet::AddDevice { code, expires_at } => json!({
            "kind": "add_device",
            "shown": format!("{}…", code.chars().take(26).collect::<String>()),
            "seconds_left": expires_at.saturating_sub(view.now),
        }),
        Sheet::Words {
            device_name,
            platform,
            words,
            ..
        } => {
            json!({"kind": "words", "device_name": device_name, "platform": platform, "words": words})
        }
        Sheet::DeviceAdded {
            name,
            platform,
            offer_sync,
        } => {
            json!({"kind": "device_added", "name": name, "platform": platform, "offer_sync": offer_sync})
        }
        Sheet::Revoke {
            name, this, detail, ..
        } => json!({"kind": "revoke", "name": name, "this": this, "detail": detail}),
        Sheet::ForgetRemoved => json!({"kind": "forget_removed"}),
        Sheet::JoinAccount { .. } => json!({"kind": "join_account"}),
        Sheet::JoinWaiting {
            confirmer,
            words,
            note,
        } => json!({"kind": "join_waiting", "confirmer": confirmer, "words": words, "note": note}),
        Sheet::Joined => json!({"kind": "joined"}),
        Sheet::Invite {
            kind,
            choose_role,
            role,
            link,
        } => {
            // The page of the link, without its key: Copy copies the whole link.
            let shown = link.as_ref().map(|(url, _)| match url.split_once('#') {
                Some((page, _)) => format!("{page}#…"),
                None => url.clone(),
            });
            json!({
                "kind": "invite",
                "group": kind,
                "choose_role": choose_role,
                "role": role,
                "link": shown,
                "expires": link.as_ref().map(|(_, at)| egui_connect::day(*at)),
            })
        }
        Sheet::RemoveMember {
            name, kind, leave, ..
        } => json!({"kind": "remove_member", "name": name, "group": kind, "leave": leave}),
        Sheet::Seats { kind, quantity } => {
            let offer = view.plans.as_ref().and_then(|plans| plans.offer(kind));
            let lead = offer.zip(view.plans.as_ref()).and_then(|(offer, plans)| {
                let extra = offer.price("month")?.extra?;
                let money = egui_connect::money(&plans.currency, extra);
                Some(if kind == "team" {
                    format!("Each seat costs {money} a month.")
                } else {
                    format!(
                        "Each person after {} costs {money} a month.",
                        offer.included
                    )
                })
            });
            json!({
                "kind": "seats",
                "group": kind,
                "quantity": quantity,
                "max": offer.map(|offer| offer.max),
                "lead": lead,
            })
        }
        Sheet::JoinGroup { refused, .. } => json!({"kind": "join_group", "refused": refused}),
        Sheet::JoinSent { owner_name } => json!({"kind": "join_sent", "owner_name": owner_name}),
        Sheet::Delete => json!({"kind": "delete"}),
        Sheet::MembersFirst => json!({"kind": "members_first"}),
    }
}

/// A press in the section. A device and a member come by id, so a list that changed
/// meanwhile never moves the press to another row.
fn act(app: &mut DesktopApp, ctx: &egui::Context, request: &Request) -> Answer {
    let name = request.str("action");
    if !unlocked(app) {
        // The start screen's Connect path: the join of this Mac, and the read of the key.
        match name {
            "add_this_mac" => live::act(app, ctx, Action::AddThisMac),
            "sign_in" => live::start_sign_in(app, Some(ctx)),
            _ => return Err(fail("locked", "Unlock Apassy to change Connect.")),
        }
        return Ok(state(app));
    }
    let account = match live::view(app).shown {
        Shown::Account(account) => Some(account),
        _ => None,
    };
    let device = |id: &str| {
        account
            .as_ref()
            .and_then(|account| account.devices.iter().position(|device| device.id == id))
            .ok_or_else(|| fail("not_found", "This device is not in the account any more."))
    };
    let member = |id: &str| {
        account
            .as_ref()
            .and_then(|account| account.group.as_ref())
            .and_then(|group| {
                group
                    .members
                    .iter()
                    .position(|member| member.account_id == id)
            })
            .ok_or_else(|| fail("not_found", "This person is not in the group any more."))
    };
    let action = match name {
        "create" => Action::Create,
        "add_this_mac" => Action::AddThisMac,
        "recover" => Action::Recover,
        "sign_in" => Action::SignIn,
        "choose_plan" => Action::ChoosePlan,
        "manage_billing" => Action::ManageBilling,
        "add_device" => Action::AddDevice,
        "revoke" => Action::Revoke(device(request.str("device_id"))?),
        "forget_removed" => Action::ForgetRemoved,
        "forget_old" => Action::ForgetOld,
        "invite" => Action::Invite,
        "confirm_member" => Action::ConfirmMember(member(request.str("account_id"))?),
        "remove_member" => Action::RemoveMember(member(request.str("account_id"))?),
        "change_seats" => Action::ChangeSeats,
        "leave" => Action::Leave,
        "join_group" => Action::JoinGroup,
        "new_recovery_code" => Action::NewRecoveryCode,
        "recovery_change_seen" => Action::RecoveryChangeSeen,
        "recovered_seen" => Action::RecoveredSeen,
        "delete" => Action::Delete,
        _ => return Err(fail("invalid_input", "Apassy does not know this action.")),
    };
    live::act(app, ctx, action);
    Ok(state(app))
}

/// A choice in the open sheet. "go" takes the fields that the owner typed first; a typed
/// code is erased with the sheet.
fn sheet(app: &mut DesktopApp, ctx: &egui::Context, request: &Request) -> Answer {
    let choice = match request.str("choice") {
        "cancel" => SheetChoice::Cancel,
        "go" => SheetChoice::Go,
        "refuse" => SheetChoice::Refuse,
        "done" => SheetChoice::Done,
        "open_again" => SheetChoice::OpenAgain,
        "check_again" => SheetChoice::CheckAgain,
        "try_again" => SheetChoice::TryAgain,
        "turn_on_sync" => SheetChoice::TurnOnSync,
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    };
    let locked = !unlocked(app);
    let plans = live::view(app).plans;
    let Some(open) = app.ui.connect.sheet.as_mut() else {
        return Err(fail("not_found", "No Connect sheet is open."));
    };
    let joining = matches!(
        open,
        Sheet::JoinAccount { .. } | Sheet::JoinWaiting { .. } | Sheet::Joined
    );
    if locked && !joining {
        return Err(fail("locked", "Unlock Apassy to change Connect."));
    }
    if choice == SheetChoice::Go {
        fill(open, request, plans.as_ref())?;
    }
    live::choose(app, ctx, choice);
    Ok(state(app))
}

/// The fields of the open sheet, as the owner typed them, checked as the egui sheet
/// checks them before its button works.
fn fill(
    open: &mut Sheet,
    request: &Request,
    plans: Option<&Plans>,
) -> Result<(), (&'static str, String)> {
    let required = |value: &str, what: &str| {
        let value = value.trim();
        if value.is_empty() {
            Err(fail("invalid_input", format!("Type {what}.")))
        } else {
            Ok(value.to_owned())
        }
    };
    match open {
        Sheet::Create { name, device_name } => {
            *name = required(request.str("name"), "your name")?;
            *device_name = required(request.str("device_name"), "the name of this device")?;
        }
        Sheet::Recover {
            account_id,
            code,
            device_name,
        } => {
            let typed = request.secret("code");
            let mut id = request.str("account_id").trim().to_owned();
            // A pasted text from the Copy button of a recovery code holds the id too.
            if id.is_empty()
                && let Some(found) = crate::connect::find_account_id(&typed)
            {
                id = found;
            }
            let device = request.str("device_name").trim().to_owned();
            let (id_note, code_note, ready) = egui_connect::recover_check(&id, &typed, &device);
            if let Some(note) = id_note {
                return Err(fail("invalid_input", note));
            }
            if let Some(note) = code_note {
                return Err(fail("invalid_input", note));
            }
            if !ready {
                return Err(fail(
                    "invalid_input",
                    "Type the account ID, the 16 words of the recovery code, and the name of this device.",
                ));
            }
            *account_id = id;
            *code = typed;
            *device_name = device;
        }
        Sheet::Picker {
            plan,
            interval,
            count,
        } => {
            let chosen = request.str("plan");
            let every = request.str("interval");
            let people = request.u64("count")?;
            let total = plans
                .and_then(|plans| plans.offer(chosen))
                .and_then(|offer| offer.total(every, people));
            if total.is_none() {
                return Err(fail(
                    "invalid_input",
                    "Choose a plan and a number that it offers.",
                ));
            }
            chosen.clone_into(plan);
            every.clone_into(interval);
            *count = people;
        }
        Sheet::JoinAccount { code } => {
            let typed = request.secret("code");
            if typed.trim().is_empty() {
                return Err(fail("invalid_input", "Paste the code of the other device."));
            }
            *code = typed;
        }
        Sheet::Invite { role, .. } => {
            *role = if request.str("role") == "admin" {
                "admin"
            } else {
                "member"
            }
            .to_owned();
        }
        Sheet::Seats { quantity, .. } => {
            let wanted = request.u64("quantity")?;
            let max = plans
                .and_then(|plans| plans.offer(request.str("group")))
                .map_or(u64::MAX, |offer| offer.max);
            if wanted == 0 || wanted > max {
                return Err(fail("invalid_input", format!("Choose 1 to {max}.")));
            }
            *quantity = wanted;
        }
        Sheet::JoinGroup { link, .. } => {
            let typed = request.secret("link");
            if typed.trim().is_empty() {
                return Err(fail("invalid_input", "Paste the invite link."));
            }
            link.zeroize();
            link.push_str(typed.trim());
        }
        _ => {}
    }
    Ok(())
}

/// The code that the open sheet shows the owner: the new recovery code with the account
/// id (to save), the code of "Add a Device…" or a share code (to type or scan on the other
/// device). As the egui sheet shows it, once; it stays in the backend with the sheet.
fn code(app: &DesktopApp) -> Answer {
    if let Some(sheet) = &app.ui.connect.sheet {
        match sheet {
            Sheet::Recovery {
                account_id, words, ..
            } => {
                let words: Vec<&str> = words.split_whitespace().collect();
                return Ok(json!({"account_id": account_id, "words": words}));
            }
            Sheet::AddDevice { code, .. } => return Ok(json!({"code": code.as_str()})),
            _ => {}
        }
    }
    if let Some(ShareSheet::Code { code, .. }) = &app.ui.connect.share.sheet {
        return Ok(json!({"code": code.as_str()}));
    }
    Err(fail(
        "not_found",
        "No code is shown. Apassy shows a code one time.",
    ))
}

/// Copy the account id, the recovery code (with the account id, as a recovery reads it),
/// the code of "Add a Device…", the invite link, or the share code.
fn copy_what(app: &mut DesktopApp, what: &str) -> Answer {
    let text = match (what, &app.ui.connect.sheet, &app.ui.connect.share.sheet) {
        ("account_id", _, _) => match live::view(app).shown {
            Shown::Account(account) => Some(account.account_id),
            _ => None,
        },
        (
            "recovery",
            Some(Sheet::Recovery {
                account_id, words, ..
            }),
            _,
        ) => Some(egui_connect::recovery_copy(account_id, words)),
        ("code", Some(Sheet::AddDevice { code, .. }), _) => Some(code.as_str().to_owned()),
        (
            "invite",
            Some(Sheet::Invite {
                link: Some((url, _)),
                ..
            }),
            _,
        ) => Some(url.clone()),
        ("share_code", _, Some(ShareSheet::Code { code, .. })) => Some(code.as_str().to_owned()),
        _ => None,
    };
    let text = text.ok_or_else(|| fail("not_found", "There is nothing to copy now."))?;
    copy(app, Zeroizing::new(text));
    Ok(state(app))
}

// ---- Shared Vaults. ----

fn person_json(person: &Person) -> Value {
    let word = match person.state {
        PersonState::Syncs => None,
        PersonState::NotJoined => Some((share::NOT_JOINED_STATE, Tone::Neutral)),
        PersonState::NotAccepted => Some((share::NOT_COMPARED_STATE, Tone::Warning)),
        PersonState::Reset => Some((share::RESET_STATE, Tone::Warning)),
        PersonState::Left => Some((share::LEFT_STATE, Tone::Neutral)),
        PersonState::Ended => Some((share::ENDED_STATE, Tone::Neutral)),
    };
    json!({
        "name": share::person_of(&person.name),
        "label": person.name,
        "account": person.account,
        "state": word.map(|(text, _)| text),
        "state_tone": word.map(|(_, word_tone)| tone(word_tone)),
        "problem": person.problem(),
        "ended": matches!(person.state, PersonState::Left | PersonState::Ended),
        "reset": person.state == PersonState::Reset,
    })
}

fn own_json(store: &OwnStore) -> Value {
    json!({
        "team_id": store.team_id,
        "vault": store.vault,
        "people": store.members.iter().chain(&store.ended).map(person_json).collect::<Vec<_>>(),
    })
}

fn other_json(store: &OtherStore) -> Value {
    json!({
        "team_id": store.team_id,
        "owner": store.owner,
        "owner_name": store.owner_name,
        "title": store.title,
        "joined": store.joined.is_some(),
        "line": store.joined.as_ref().filter(|line| !line.is_empty()),
        "checking": store.joined.as_deref() == Some(share::CHECKING),
        "download": store.download,
        "left": store.left,
    })
}

/// Shared Vaults, as the egui group shows it: a store of this account outside a family or
/// team that nobody shares is not shown.
fn share_json(view: &share::ShareView) -> Value {
    let own: Vec<Value> = view
        .own
        .iter()
        .filter(|store| view.in_group || !store.members.is_empty() || !store.ended.is_empty())
        .map(own_json)
        .collect();
    let claims: Vec<Value> = view
        .claims
        .iter()
        .map(|(team_id, vault)| json!({"team_id": team_id, "vault": vault, "line": share::claim_line(vault)}))
        .collect();
    json!({
        "own": own,
        "others": view.others.iter().map(other_json).collect::<Vec<_>>(),
        "claims": claims,
        "in_group": view.in_group,
        "busy": view.busy,
        "error": view.error,
        "notes": view.notes,
    })
}

fn share_sheet_json(sheet: &ShareSheet) -> Value {
    match sheet {
        ShareSheet::Pick {
            vault,
            members,
            chosen,
            ..
        } => {
            let people: Vec<Value> = members
                .iter()
                .map(|(account, name)| json!({"account": account, "name": name}))
                .collect();
            json!({"kind": "pick", "vault": vault, "people": people, "chosen": chosen})
        }
        ShareSheet::Code {
            name, expires_at, ..
        } => json!({"kind": "code", "lead": share::send_to(name), "expires_at": expires_at}),
        ShareSheet::Confirm {
            name,
            device,
            words,
            ..
        } => json!({
            "kind": "confirm",
            "lead": format!("{} {}", share::asks(name, device), share::CONFIRM_TAIL),
            "words": words,
        }),
        ShareSheet::Paste { .. } => json!({"kind": "paste"}),
        ShareSheet::Match {
            name,
            device,
            words,
        } => json!({
            "kind": "match",
            "lead": format!("{} {}", share::shares_with_you(name, device), share::MATCH_TAIL),
            "words": words,
        }),
        ShareSheet::End { name, leave, .. } => json!({"kind": "end", "name": name, "leave": leave}),
        ShareSheet::Done { title, line } => json!({"kind": "done", "title": title, "line": line}),
    }
}

fn share_act(app: &mut DesktopApp, ctx: &egui::Context, request: &Request) -> Answer {
    let team_id = request.str("team_id").to_owned();
    let owner = request.str("owner").to_owned();
    let account = request.str("account").to_owned();
    let name = request.str("name").to_owned();
    let action = match request.str("action") {
        "share_with" => ShareAction::ShareWith {
            team_id,
            vault: request.str("vault").to_owned(),
        },
        "accept" => ShareAction::Accept,
        "join" => ShareAction::Join { team_id, owner },
        "download" => ShareAction::Download { team_id, owner },
        "share_again" => ShareAction::ShareAgain {
            team_id,
            account,
            name,
        },
        "stop" => ShareAction::Stop {
            team_id,
            account,
            name,
        },
        "leave" => ShareAction::Leave {
            team_id,
            owner,
            name,
        },
        "claim" => ShareAction::Claim { team_id },
        _ => return Err(fail("invalid_input", "Apassy does not know this action.")),
    };
    share::act(app, ctx, action);
    Ok(state(app))
}

fn share_sheet(app: &mut DesktopApp, ctx: &egui::Context, request: &Request) -> Answer {
    let choice = match request.str("choice") {
        "cancel" => ShareChoice::Cancel,
        "go" => ShareChoice::Go,
        "differ" => ShareChoice::Differ,
        "done" => ShareChoice::Done,
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    };
    let Some(open) = app.ui.connect.share.sheet.as_mut() else {
        return Err(fail("not_found", "No sheet of Shared Vaults is open."));
    };
    if choice == ShareChoice::Go {
        match open {
            ShareSheet::Pick {
                members, chosen, ..
            } => {
                let account = request.str("account");
                *chosen = members.iter().position(|(id, _)| id == account);
                if chosen.is_none() {
                    return Err(fail("invalid_input", "Choose the person."));
                }
            }
            ShareSheet::Paste { code } => {
                let typed = request.secret("code");
                if typed.trim().is_empty() {
                    return Err(fail(
                        "invalid_input",
                        "Paste the code that the other person sent you.",
                    ));
                }
                *code = typed;
            }
            _ => {}
        }
    }
    share::choose(app, ctx, choice);
    Ok(state(app))
}

// ---- Public Links. ----

pub(super) fn link_json(row: &LinkRow) -> Value {
    json!({
        "uuid": row.uuid,
        "link_id": row.link_id,
        "title": row.title,
        "detail": row.detail,
        "can_copy": row.can_copy,
        "can_revoke": row.can_revoke,
    })
}

fn links_json(view: &share_sheet::SettingsView) -> Value {
    json!({
        "links": view.links.iter().map(link_json).collect::<Vec<_>>(),
        "unknown": view.unknown.iter().map(link_json).collect::<Vec<_>>(),
        "error": view.error,
        "busy": view.busy,
    })
}

/// Copy or revoke a link of Public Links. A link that the vault does not hold has no
/// key here; its Revoke asks first in the window (a confirmation dialog).
fn link(app: &mut DesktopApp, ctx: &egui::Context, request: &Request) -> Answer {
    let uuid = request.str("uuid").to_owned();
    let action = match request.str("action") {
        "copy" => LinkAction::Copy(uuid),
        "revoke" => LinkAction::Revoke {
            uuid,
            link_id: request.str("link_id").to_owned(),
        },
        "retry" => LinkAction::Retry,
        _ => return Err(fail("invalid_input", "Apassy does not know this action.")),
    };
    share_sheet::settings_act(app, ctx, action);
    Ok(state(app))
}

// ---- The start screen's Connect path, and the download of a vault store. ----

/// "Use a Vault from Apassy Connect": the start screen's Connect path, or back home. The
/// account session opens for the path at the next step (`live::step`), and closes when
/// the owner leaves it.
fn start_open(app: &mut DesktopApp, on: bool) -> Answer {
    if app.owner_ui.session.epoch().is_some() {
        return Err(fail("not_allowed", "Lock the vault first."));
    }
    app.relay_join_cancel();
    app.owner_ui.passphrase.zeroize();
    app.vault_list.name_input.clear();
    if on {
        app.ui.start = Step::OpenSynced;
        app.sync.relay.source = OpenSource::Connect;
    } else {
        app.ui.start = Step::Home;
    }
    Ok(state(app))
}

/// What the Connect path shows: the account of this Mac, the vault stores of the account,
/// the join of a chosen store, and the sheet of the join of this Mac.
fn start_view(app: &mut DesktopApp, ctx: &egui::Context) -> Value {
    let account = match live::start_account(app) {
        StartAccount::Join { error } => json!({"kind": "join", "error": error}),
        StartAccount::OldFile => json!({"kind": "old_file", "note": relay::CONNECT_OPEN_OLD_FILE}),
        StartAccount::Opening => json!({"kind": "opening"}),
        StartAccount::SignedOut { note } => json!({"kind": "signed_out", "note": note}),
        StartAccount::Removed { note } => json!({"kind": "removed", "note": note}),
        StartAccount::Open => json!({"kind": "open"}),
    };
    let stores = if live::start_account(app) == StartAccount::Open {
        match app.relay_connect_stores(ctx).cloned() {
            None => Value::Null,
            Some(Err(text)) => json!({"error": text}),
            Some(Ok(stores)) => {
                let list: Vec<Value> = stores
                    .iter()
                    .map(|store| json!({"team_id": store.team_id, "name": store.name, "shared": store.shared}))
                    .collect();
                json!({"list": list})
            }
        }
    } else {
        Value::Null
    };
    let view = live::view(app);
    let sheet = app
        .ui
        .connect
        .sheet
        .as_ref()
        .filter(|sheet| {
            matches!(
                sheet,
                Sheet::JoinAccount { .. } | Sheet::JoinWaiting { .. } | Sheet::Joined
            )
        })
        .map(|sheet| sheet_json(&view, sheet));
    json!({
        "account": account,
        "stores": stores,
        "store": app.sync.relay.join_view(None).as_ref().map(|join| join_json(Some(join))),
        "store_error": store_error(app),
        "sheet": sheet,
        "sheet_error": sheet.as_ref().and(app.ui.connect.live.last_error()),
        "busy": view.busy,
    })
}

fn store_error(app: &DesktopApp) -> Option<String> {
    app.sync.relay.join_error.clone()
}

/// The join of a vault store as the window shows it: its step, the vault, the line, and
/// the one button of a step that needs the owner.
fn join_json(join: Option<&JoinView>) -> Value {
    let Some(join) = join else {
        return Value::Null;
    };
    let computer = crate::computer!();
    let (kind, team, line, line_tone, button) = match join {
        JoinView::Sending => (
            "sending",
            "",
            "Apassy sends the link to the relay…".to_owned(),
            Tone::Accent,
            None,
        ),
        JoinView::Waiting { safety } => (
            "waiting",
            "",
            format!("Waiting for the other {computer}… Both show: {safety}"),
            Tone::Accent,
            None,
        ),
        JoinView::Downloading { team } => (
            "downloading",
            team.as_str(),
            format!("Apassy downloads “{team}”…"),
            Tone::Accent,
            None,
        ),
        JoinView::Ready { team } => (
            "ready",
            team.as_str(),
            format!(
                "“{team}” is on this {computer}, still encrypted. Use the passphrase of the vault on the other {computer}."
            ),
            Tone::Good,
            None,
        ),
        JoinView::Opening { team } => (
            "opening",
            team.as_str(),
            format!("Apassy opens “{team}” with the passphrase…"),
            Tone::Accent,
            None,
        ),
        JoinView::Passphrase { team } => (
            "passphrase",
            team.as_str(),
            format!("The copy of “{team}” uses another passphrase than this vault."),
            Tone::Warning,
            None,
        ),
        JoinView::Departed { words, label } => (
            "departed",
            "",
            format!(
                "{words} No device of the account has saved a copy over it yet. This copy comes from a device that was removed from the account. Do not use it if that device was lost or stolen. {} Apassy can take this copy once, and the vault of this {computer} starts from it.",
                relay::DEPARTED_ADVICE
            ),
            Tone::Warning,
            Some(label.clone()),
        ),
        JoinView::WithoutHistory { words } => (
            "without_history",
            "",
            words.clone(),
            Tone::Warning,
            Some(relay::WITHOUT_HISTORY.to_owned()),
        ),
    };
    json!({"kind": kind, "team": team, "line": line, "tone": tone(line_tone), "button": button})
}

/// "Use This Vault…" of a vault store of the account: its copy downloads.
fn store_use(app: &mut DesktopApp, ctx: &egui::Context, team_id: &str) -> Answer {
    let store = match app.relay_connect_stores(ctx) {
        Some(Ok(stores)) => stores
            .iter()
            .find(|store| store.team_id == team_id)
            .cloned(),
        _ => None,
    };
    let store =
        store.ok_or_else(|| fail("not_found", "This vault is not in the list any more."))?;
    app.relay_connect_use(store, Some(ctx));
    Ok(state(app))
}

/// The passphrase of the downloaded copy and the name of the vault here: the vault opens.
fn store_open(app: &mut DesktopApp, ctx: &egui::Context, request: &Request) -> Answer {
    let passphrase = request.secret("passphrase");
    if passphrase.is_empty() {
        return Err(fail("invalid_input", "Type the passphrase of the vault."));
    }
    let seq = app.status_seq;
    app.owner_ui.passphrase.zeroize();
    app.owner_ui.passphrase.push_str(&passphrase);
    app.vault_list.name_input = request.str("name").trim().to_owned();
    app.relay_open_vault(Some(ctx));
    // A step that did not take the passphrase leaves it in the field.
    app.owner_ui.passphrase.zeroize();
    app.vault_list.name_input.clear();
    if app.status_seq != seq && matches!(app.status_kind, crate::desktop::StatusKind::Error) {
        return Err(fail("not_allowed", app.status_text.clone()));
    }
    Ok(state(app))
}

/// The button of a copy that the owner takes against a warning: the copy of a device that
/// left the account, or a copy without its earlier history. Each runs an owner check.
fn store_take(app: &mut DesktopApp, ctx: &egui::Context, what: &str) -> Answer {
    let flag = match what {
        "departed" => relay::TAKE_DEPARTED,
        "without_history" => relay::TAKE_WITHOUT_HISTORY,
        _ => return Err(fail("invalid_input", "Apassy does not know this copy.")),
    };
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(flag), true));
    app.relay_join_step(Some(ctx));
    Ok(state(app))
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use eframe::egui;
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::super::tests::{PASS, call, unlocked_app};
    use super::OPENED;
    use crate::connect::MemoryKeyStore;
    use crate::desktop::DesktopApp;
    use crate::desktop::ui::connect_tests::fake_connect::FakeConnect;

    /// The Connect of `app` is `connect`, with a key store in memory, a data directory in
    /// `dir`, and short polls.
    pub(crate) fn use_connect(
        app: &mut DesktopApp,
        dir: &TempDir,
        name: &str,
        connect: &FakeConnect,
    ) {
        let data = dir.path().join(name);
        std::fs::create_dir_all(&data).expect("data dir");
        app.connect_configure(Some(Arc::new(MemoryKeyStore::new())), Some(data));
        let live = &mut app.ui.connect.live;
        live.origin = Some(connect.url.clone());
        live.poll_every = Some(Duration::from_millis(40));
        live.join_poll_every = Some(Duration::from_millis(40));
    }

    /// The backend steps (`headless::tick`) until `done` holds for the answer of `method`.
    fn until(
        app: &mut DesktopApp,
        ctx: &egui::Context,
        method: &str,
        what: &str,
        done: impl Fn(&Value) -> bool,
    ) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            super::super::tick(app, ctx);
            let answer = call(app, json!({"method": method}));
            if done(&answer["result"]) {
                return answer["result"].clone();
            }
            assert!(Instant::now() < deadline, "timed out: {what}: {answer}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn ok(answer: &Value) {
        assert_eq!(answer["ok"], true, "{answer}");
    }

    /// Create the account through the calls, save the recovery code, and wait for the
    /// account. Returns the 16 words, which no other answer may hold.
    pub(crate) fn create_account(app: &mut DesktopApp, ctx: &egui::Context) -> Vec<String> {
        ok(&call(
            app,
            json!({"method": "connect_act", "action": "create"}),
        ));
        let view = call(app, json!({"method": "connect"}));
        assert_eq!(view["result"]["sheet"]["kind"], "create", "{view}");
        let empty = call(
            app,
            json!({"method": "connect_sheet", "choice": "go", "name": " "}),
        );
        assert_eq!(empty["ok"], false, "a name is needed");
        ok(&call(
            app,
            json!({"method": "connect_sheet", "choice": "go", "name": "Rafal", "device_name": "Test Mac"}),
        ));
        until(app, ctx, "connect", "the recovery code", |view| {
            view["sheet"]["kind"] == "recovery"
        });
        let code = call(app, json!({"method": "connect_code"}));
        let words: Vec<String> = code["result"]["words"]
            .as_array()
            .expect("words")
            .iter()
            .filter_map(|word| word.as_str().map(str::to_owned))
            .collect();
        assert_eq!(words.len(), 16, "{code}");
        ok(&call(
            app,
            json!({"method": "connect_copy", "what": "recovery"}),
        ));
        ok(&call(
            app,
            json!({"method": "connect_sheet", "choice": "done"}),
        ));
        until(app, ctx, "connect", "the account", |view| {
            view["shown"]["kind"] == "account"
        });
        words
    }

    /// No answer holds the recovery code `words`, as text or as a list: no two of its
    /// words in a row (a single word can be any other word of the answer).
    fn holds_none(answer: &Value, words: &[String]) {
        let text = answer.to_string();
        for pair in words.windows(2) {
            let (first, second) = (&pair[0], &pair[1]);
            assert!(
                !text.contains(&format!("{first} {second}")),
                "a secret in {text}"
            );
            assert!(
                !text.contains(&format!("\"{first}\",\"{second}\"")),
                "a secret in {text}"
            );
        }
    }

    #[test]
    fn the_account_its_plan_and_its_guarded_steps_run_through_the_calls() {
        let connect = FakeConnect::start();
        let (mut app, dir) = unlocked_app();
        use_connect(&mut app, &dir, "data", &connect);
        let ctx = egui::Context::default();
        OPENED.with(|opened| opened.borrow_mut().clear());

        let first = until(&mut app, &ctx, "connect", "the section", |view| {
            view["shown"]["kind"] == "none"
        });
        assert_eq!(first["sheet"], Value::Null);
        let words = create_account(&mut app, &ctx);
        let view = call(&mut app, json!({"method": "connect"}));
        holds_none(&view, &words);
        holds_none(&call(&mut app, json!({"method": "state"})), &words);
        let account = &view["result"]["shown"]["account"];
        assert_eq!(account["name"], "Rafal", "{view}");
        assert_eq!(account["devices"][0]["this"], true);
        assert_eq!(account["devices"][0]["verified"], true);
        assert_eq!(account["plan"]["can_choose"], true);
        // The code is shown once: the sheet went with it.
        assert_eq!(
            call(&mut app, json!({"method": "connect_code"}))["ok"],
            false
        );

        // The plan: the picker, the checkout page in the browser, the active plan.
        ok(&call(
            &mut app,
            json!({"method": "connect_act", "action": "choose_plan"}),
        ));
        until(&mut app, &ctx, "connect", "the plans", |view| {
            view["plans"]["offers"]
                .as_array()
                .is_some_and(|offers| !offers.is_empty())
        });
        let too_many = call(
            &mut app,
            json!({"method": "connect_sheet", "choice": "go", "plan": "family", "interval": "month", "count": 11}),
        );
        assert_eq!(too_many["ok"], false, "a family has at most 10 people");
        ok(&call(
            &mut app,
            json!({"method": "connect_sheet", "choice": "go", "plan": "personal", "interval": "month", "count": 1}),
        ));
        until(&mut app, &ctx, "connect", "the waiting sheet", |view| {
            view["sheet"]["kind"] == "waiting"
        });
        let (session, _) = connect.checkouts().pop().expect("a checkout");
        let opened = OPENED.with(|opened| opened.borrow().clone());
        assert_eq!(
            opened.len(),
            1,
            "the browser got the checkout page: {opened:?}"
        );
        assert!(connect.complete_checkout(&session));
        until(&mut app, &ctx, "connect", "the active plan", |view| {
            view["sheet"]["kind"] == "active"
        });
        ok(&call(
            &mut app,
            json!({"method": "connect_sheet", "choice": "done"}),
        ));
        let view = until(&mut app, &ctx, "connect", "the plan row", |view| {
            view["shown"]["account"]["plan"]["billing"] == true && view["busy"] == false
        });
        assert_eq!(view["shown"]["account"]["plan"]["can_choose"], false);

        // The portal needs no owner check; the deletion does.
        ok(&call(
            &mut app,
            json!({"method": "connect_act", "action": "manage_billing"}),
        ));
        until(&mut app, &ctx, "connect", "the portal", |_| {
            OPENED.with(|opened| opened.borrow().len()) == 2
        });
        assert_eq!(
            call(&mut app, json!({"method": "state"}))["result"]["owner_check"],
            Value::Null
        );
        ok(&call(
            &mut app,
            json!({"method": "connect_act", "action": "delete"}),
        ));
        let view = call(&mut app, json!({"method": "connect"}));
        assert_eq!(view["result"]["sheet"]["kind"], "delete");
        let asked = call(&mut app, json!({"method": "connect_sheet", "choice": "go"}));
        assert_ne!(asked["result"]["owner_check"], Value::Null, "{asked}");
        ok(&call(&mut app, json!({"method": "owner_check_cancel"})));
        assert_eq!(connect.accounts().len(), 1, "nothing was deleted");

        // A new recovery code needs the owner check too, and its words are new.
        ok(&call(
            &mut app,
            json!({"method": "connect_act", "action": "new_recovery_code"}),
        ));
        let checked = call(
            &mut app,
            json!({"method": "owner_check_passphrase", "passphrase": PASS}),
        );
        ok(&checked);
        until(&mut app, &ctx, "connect", "the new code", |view| {
            view["sheet"]["kind"] == "recovery"
        });
        let new = call(&mut app, json!({"method": "connect_code"}));
        assert_eq!(new["result"]["words"].as_array().map(Vec::len), Some(16));
        ok(&call(
            &mut app,
            json!({"method": "connect_sheet", "choice": "done"}),
        ));

        // Locked: Settings › Connect refuses, the start-screen path answers.
        ok(&call(&mut app, json!({"method": "lock"})));
        assert_eq!(
            call(&mut app, json!({"method": "connect"}))["error"]["code"],
            "locked"
        );
        assert_eq!(
            call(
                &mut app,
                json!({"method": "connect_act", "action": "delete"})
            )["error"]["code"],
            "locked"
        );
        assert_eq!(
            call(&mut app, json!({"method": "connect_code"}))["ok"],
            false
        );
        let state = call(&mut app, json!({"method": "state"}));
        assert_eq!(
            state["result"]["areas"]["connect"]["status_line"],
            Value::Null
        );
    }

    #[test]
    fn a_mac_without_a_vault_joins_the_account_on_the_start_screen() {
        let connect = FakeConnect::start();
        let (mut a, dir) = unlocked_app();
        use_connect(&mut a, &dir, "data-a", &connect);
        let a_ctx = egui::Context::default();
        create_account(&mut a, &a_ctx);

        let mut b = DesktopApp::new();
        b.load_vault_list(dir.path().join("mac-b"), true);
        use_connect(&mut b, &dir, "data-b", &connect);
        let ctx = egui::Context::default();
        // Only the start-screen path works without a vault.
        assert_eq!(
            call(&mut b, json!({"method": "connect"}))["error"]["code"],
            "locked"
        );
        ok(&call(
            &mut b,
            json!({"method": "connect_start_open", "on": true}),
        ));
        let state = call(&mut b, json!({"method": "state"}));
        assert_eq!(state["result"]["areas"]["connect"]["start_path"], true);
        until(&mut b, &ctx, "connect_start", "the join", |view| {
            view["account"]["kind"] == "join"
        });
        ok(&call(
            &mut b,
            json!({"method": "connect_act", "action": "add_this_mac"}),
        ));
        let view = call(&mut b, json!({"method": "connect_start"}));
        assert_eq!(view["result"]["sheet"]["kind"], "join_account", "{view}");

        // A shows the code; B pastes it; both show the same words.
        ok(&call(
            &mut a,
            json!({"method": "connect_act", "action": "add_device"}),
        ));
        until(&mut a, &a_ctx, "connect", "the code", |view| {
            view["sheet"]["kind"] == "add_device"
        });
        let code = call(&mut a, json!({"method": "connect_code"}))["result"]["code"]
            .as_str()
            .expect("code")
            .to_owned();
        assert!(
            !call(&mut a, json!({"method": "connect"}))
                .to_string()
                .contains(&code)
        );
        ok(&call(
            &mut b,
            json!({"method": "connect_sheet", "choice": "go", "code": code}),
        ));
        let waiting = until(&mut b, &ctx, "connect_start", "the words", |view| {
            view["sheet"]["kind"] == "join_waiting"
        });
        assert!(
            !waiting.to_string().contains(&code),
            "the code stays in the backend"
        );
        let words = waiting["sheet"]["words"]
            .as_str()
            .expect("words")
            .to_owned();
        let a_view = until(&mut a, &a_ctx, "connect", "the words on A", |view| {
            view["sheet"]["kind"] == "words"
        });
        assert_eq!(a_view["sheet"]["words"], words.as_str());
        let asked = call(&mut a, json!({"method": "connect_sheet", "choice": "go"}));
        assert_ne!(asked["result"]["owner_check"], Value::Null, "{asked}");
        ok(&call(
            &mut a,
            json!({"method": "owner_check_passphrase", "passphrase": PASS}),
        ));
        until(&mut a, &a_ctx, "connect", "the device", |view| {
            view["sheet"]["kind"] == "device_added"
        });
        ok(&call(
            &mut a,
            json!({"method": "connect_sheet", "choice": "done"}),
        ));
        until(&mut b, &ctx, "connect_start", "joined", |view| {
            view["sheet"]["kind"] == "joined"
        });
        ok(&call(
            &mut b,
            json!({"method": "connect_sheet", "choice": "done"}),
        ));
        // The session of the step is open: the vaults of the account are listed (none here).
        let listed = until(&mut b, &ctx, "connect_start", "the list", |view| {
            view["account"]["kind"] == "open" && view["stores"]["list"].is_array()
        });
        assert_eq!(listed["stores"]["list"], json!([]));
        let a_view = until(&mut a, &a_ctx, "connect", "two devices", |view| {
            view["shown"]["account"]["devices"].as_array().map(Vec::len) == Some(2)
        });
        let other = a_view["shown"]["account"]["devices"][1].clone();
        assert_eq!(other["verified"], true, "{other}");
        // Removing B from A needs a confirmation, then the owner check.
        let id = other["id"].as_str().expect("id").to_owned();
        ok(&call(
            &mut a,
            json!({"method": "connect_act", "action": "revoke", "device_id": id}),
        ));
        let view = call(&mut a, json!({"method": "connect"}));
        assert_eq!(view["result"]["sheet"]["kind"], "revoke");
        let asked = call(&mut a, json!({"method": "connect_sheet", "choice": "go"}));
        assert_ne!(asked["result"]["owner_check"], Value::Null);
        ok(&call(&mut a, json!({"method": "owner_check_cancel"})));
        let gone = call(
            &mut a,
            json!({"method": "connect_act", "action": "revoke", "device_id": "dev_nope"}),
        );
        assert_eq!(gone["error"]["code"], "not_found");

        // Back home closes the path.
        ok(&call(
            &mut b,
            json!({"method": "connect_start_open", "on": false}),
        ));
        let state = call(&mut b, json!({"method": "state"}));
        assert_eq!(state["result"]["areas"]["connect"]["start_path"], false);
    }
}
