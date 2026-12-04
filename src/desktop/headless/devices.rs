//! Settings › Devices (`ui::devices`, `ui::devices_live`, `ui::companion`, the relay sheets
//! of `ui::sync::relay` and `ui::sync::questions`, and the notification rows of
//! `ui::settings`): this Mac and its notifications, every device of the open vault with
//! "Add a Device…" and "Remove Device…", relay sync of the open vault, the requests to the
//! other devices, how devices connect (the direct connection, your own server, the moves
//! of the approvals), and Wi-Fi pairing. Apassy Connect is an area of its own.
//!
//! The flows stay the state machines of the egui window: a call starts a step with the
//! same function as the egui button, the polls that its sheets ran while they drew run in
//! [`tick`], and `devices` answers the sheet that is open (`sheet`), so the window draws
//! each step and sends the owner's choice back. Guarded steps ask the shared owner check.
//! No answer carries a secret: the link of "Add a Device…" is the text that the egui window
//! draws as a QR code (and shows as text for a Mac); a typed team code, a pasted link, and
//! a passphrase are erased after their call and never answered.

use std::cell::Cell;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::start::ctx;
use super::{Answer, Request, fail, state};
use crate::desktop::notify::{self, Delivery};
use crate::desktop::ui::companion::wifi_view;
use crate::desktop::ui::devices::{
    self, Action, AddKind, AddRoute, CodeStep, DevicesSheet, DevicesView, GuideStep, Kind,
    NodeProblem, NodeState, Questions, Target,
};
use crate::desktop::ui::kit::Tone;
use crate::desktop::ui::sync::relay::{self, AddState, Job, JoinView};
use crate::desktop::ui::sync::{self as sync_ui, SyncSheet, questions};
use crate::desktop::ui::vaults::VaultSheet;
use crate::desktop::ui::{Sheet, close_sheet as close_ui_sheet};
use crate::desktop::{DesktopApp, clipboard};
use crate::questions::device_link::{LinkedDeviceKind, shown_link_name, split_linked_device_name};
use crate::vault::TrustedDeviceKind;

thread_local! {
    /// When the window last read `devices`: the node status is read only while the pane
    /// shows, as the egui section read it only while it drew.
    static SEEN: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// The pane counts as shown this long after its last read (it reads after each change).
const SHOWN_FOR: Duration = Duration::from_secs(15);

pub(super) fn call(app: &mut DesktopApp, method: &str, request: &Request) -> Option<Answer> {
    const METHODS: &[&str] = &[
        "devices",
        "devices_action",
        "devices_add",
        "devices_remove",
        "devices_sheet_close",
        "devices_wifi",
        "devices_notifications",
        "devices_link",
        "devices_team",
        "devices_relay",
    ];
    if !METHODS.contains(&method) {
        return None;
    }
    if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
        return Some(Err(fail("locked", "The vault is locked.")));
    }
    Some(match method {
        "devices" => Ok(devices(app)),
        "devices_action" => action(app, request),
        "devices_add" => add(app, request.str("kind")),
        "devices_remove" => remove(app, request),
        "devices_sheet_close" => close_sheet(app),
        "devices_wifi" => wifi_action(app, request),
        "devices_notifications" => notifications_action(app, request.str("action")),
        "devices_link" => link_action(app, request),
        "devices_team" => team_action(app, request),
        "devices_relay" => relay_action(app, request),
        _ => return None,
    })
}

/// What this area adds to `state.areas`: a mark of the open sheet, or null. A step of a
/// sheet (a pairing, a relay join) moves in [`tick`] without a repaint of its own, as the
/// egui sheet redrew on a timer: the mark changes with it, so the pane reads `devices`
/// again. The pane reads everything else after each change.
pub(super) fn summary(app: &DesktopApp) -> Value {
    use std::hash::{Hash, Hasher};
    if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
        return Value::Null;
    }
    let sheet = sheet(app);
    if sheet.is_null() {
        return Value::Null;
    }
    let mut mark = std::collections::hash_map::DefaultHasher::new();
    sheet.to_string().hash(&mut mark);
    json!({"sheet": format!("{:x}", mark.finish())})
}

/// The polls that the egui views of this area ran while they drew: the wait for Apassy
/// Connect, the account part of a removal, and the Wi-Fi notice (each frame); the node
/// status (while the pane shows); and the steps of the open relay sheet.
pub(super) fn tick(app: &mut DesktopApp, ctx: &eframe::egui::Context) {
    if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
        return;
    }
    devices::tick(app, ctx);
    if SEEN
        .with(Cell::get)
        .is_some_and(|at| at.elapsed() < SHOWN_FOR)
    {
        devices::poll(app, ctx);
    }
    match open_sync_sheet(app) {
        Some(SyncSheet::AddMac { id }) => app.relay_add_step(&id, false),
        Some(SyncSheet::AddIphone { id }) => app.relay_add_step(&id, true),
        Some(SyncSheet::RelaySetup { .. }) => app.relay_join_step(Some(ctx)),
        Some(SyncSheet::Devices { id }) => app.relay_devices_step(&id),
        Some(SyncSheet::TurnOff { id })
            if app.vault_list.current.as_deref() == Some(id.as_str()) =>
        {
            app.relay_turn_off_step(&id);
        }
        _ => {}
    }
}

/// The relay sheet of this area that is open, if any.
fn open_sync_sheet(app: &DesktopApp) -> Option<SyncSheet> {
    match &app.ui.sheet {
        Some(Sheet::Vault(VaultSheet::Sync(
            sheet @ (SyncSheet::AddMac { .. }
            | SyncSheet::AddIphone { .. }
            | SyncSheet::RelaySetup { .. }
            | SyncSheet::Devices { .. }
            | SyncSheet::QuestionsTeam { .. }
            | SyncSheet::TurnOff { .. }),
        ))) => Some(sheet.clone()),
        _ => None,
    }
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

fn kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Mac => "mac",
        Kind::Iphone => "iphone",
        Kind::Watch => "watch",
        Kind::LinuxNode => "linux",
    }
}

fn add_kind(code: &str) -> Option<AddKind> {
    match code {
        "iphone" => Some(AddKind::Iphone),
        "watch" => Some(AddKind::Watch),
        "mac" => Some(AddKind::Mac),
        _ => None,
    }
}

/// The kind of a device that asks with a link, from the marker of its name.
fn linked_kind(device_name: &str) -> (String, Kind) {
    let (shown, found) = split_linked_device_name(device_name);
    let kind = match found {
        Some((LinkedDeviceKind::Iphone, _)) => Kind::Iphone,
        Some((LinkedDeviceKind::Watch, _)) => Kind::Watch,
        None => Kind::Mac,
    };
    (shown, kind)
}

// ---- The pane. ----

/// Everything the pane shows, and the sheet that is open.
fn devices(app: &mut DesktopApp) -> Value {
    SEEN.with(|seen| seen.set(Some(Instant::now())));
    let ctx = ctx();
    // What the egui section did while it drew: the node status, and the receipts of the
    // other Macs for the relay line.
    devices::poll(app, &ctx);
    if let Some(id) = app.vault_list.current.clone().filter(|id| app.is_relay(id)) {
        app.relay_receipts_due(&id, &ctx);
    }
    let view = devices::view(app);
    json!({
        "this_mac": {
            "name": crate::sync::device_name(),
            "notifications": notifications(app),
        },
        "status_line": view.status_line(),
        "devices": rows(&view),
        "notes": view.notes.iter().map(|(text, t)| json!({"text": text, "tone": tone(*t)})).collect::<Vec<_>>(),
        "legacy": view.legacy.as_ref().map(|legacy| json!({
            "line": devices::legacy_line(legacy.ended, &legacy.version),
            "blocks": legacy.blocks,
        })),
        "direct": direct(&view),
        "approvals": approvals(&view),
        "requests": requests(&view),
        "own_server": view.own_server.as_ref().filter(|server| server.host.is_some() || server.can_set_up).map(|server| json!({
            "host": server.host,
            "can_set_up": server.can_set_up,
        })),
        "wifi": wifi(app, view.now),
        "relay": relay_state(app),
        "sheet": sheet(app),
    })
}

/// The device rows in the order of the egui list: this Mac, each iPhone with its watches
/// (`under`), the other Macs, the Linux nodes.
fn rows(view: &DevicesView) -> Vec<Value> {
    let mut after_phone = false;
    view.devices
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let under = device.kind == Kind::Watch && after_phone;
            after_phone = device.kind == Kind::Iphone || under;
            let line = device.line();
            json!({
                "index": index,
                "name": device.name,
                "kind": kind(device.kind),
                "detail": device.subline(),
                "line": line.map(|(text, _)| text),
                "tone": line.map_or("neutral", |(_, t)| tone(t)),
                "last_contact": device.last_contact.map(|at| devices::last_contact(at, view.now)),
                "button": device.button(),
                "waiting": device.waiting(),
                "this_mac": device.target == Target::ThisMac,
                "under": under,
            })
        })
        .collect()
}

/// The notification row of this Mac: its state, and the fixes only while it does not work
/// (`ui::settings::notification_rows`).
fn notifications(app: &DesktopApp) -> Value {
    let Some(view) = app.owner.notifications.as_ref().map(|center| center.view()) else {
        let (value, note) = if cfg!(target_os = "linux") {
            (
                "Not available",
                "Apassy on Linux shows no desktop notifications yet. Questions wait in Decisions.",
            )
        } else {
            (
                "Not running",
                "They start with the broker. Questions still wait in Decisions.",
            )
        };
        return json!({"value": value, "working": false, "note": note, "allow": false, "open_settings": false, "check": false, "failed": null});
    };
    let channel = &view.channel;
    let value = if channel.can_deliver() {
        "On"
    } else if channel.needs_permission() {
        "Not allowed yet"
    } else {
        "Off"
    };
    let failed = view
        .deliveries
        .values()
        .filter(|delivery| matches!(delivery, Delivery::Failed(_)))
        .count();
    json!({
        "value": value,
        "working": channel.can_deliver(),
        "note": (!channel.can_deliver()).then(|| channel.summary()),
        "allow": channel.needs_permission(),
        "open_settings": channel.needs_settings(),
        "check": !channel.can_deliver(),
        "failed": (failed > 0).then(|| format!(
            "{failed} {} failed. Questions still wait in Decisions.",
            if failed == 1 { "notification" } else { "notifications" }
        )),
    })
}

/// A problem line with at most one button (`ui::devices::problem_line`).
fn problem(text: impl Into<String>, t: Tone, action: Option<(&str, &str)>) -> Value {
    json!({
        "text": text.into(),
        "tone": tone(t),
        "action": action.map(|(code, _)| code),
        "label": action.map(|(_, label)| label),
    })
}

/// The direct connection (Tailscale): the switch, and while it is on its address, its
/// safety words, and its problem (`ui::devices::direct_group`).
fn direct(view: &DevicesView) -> Value {
    let on = view.route_on();
    let mut address = None;
    let mut words = None;
    let mut starting = false;
    let mut port = None;
    let problem = match (&view.node, &view.problem) {
        _ if !on => None,
        (NodeState::Missing, _) => Some(problem(
            "Tailscale is not installed.",
            Tone::Warning,
            Some(("get_tailscale", "Get Tailscale…")),
        )),
        (NodeState::NotConnected, _) => Some(problem(
            "Tailscale is not connected.",
            Tone::Warning,
            Some(("check_again", "Check Again")),
        )),
        (NodeState::Off | NodeState::Locked, _) => None,
        (
            NodeState::On { .. },
            Some(NodeProblem::PortTaken {
                port: taken,
                before_pairing: true,
            }),
        ) => {
            let next = taken.saturating_add(1);
            port = Some(next);
            Some(problem(
                format!("Another app uses port {taken}."),
                Tone::Warning,
                Some(("use_port", &format!("Use Port {next}"))),
            ))
        }
        (NodeState::On { .. }, Some(NodeProblem::PortTaken { port: taken, .. })) => Some(problem(
            format!("Another app uses port {taken}. Quit it."),
            Tone::Warning,
            None,
        )),
        (NodeState::On { .. }, Some(NodeProblem::Failed(text))) => Some(problem(
            text.as_str(),
            Tone::Warning,
            Some(("check_again", "Check Again")),
        )),
        (NodeState::On { address: shown }, changed) => {
            match shown {
                Some(shown) => {
                    address = Some(format!("{}:{}", shown.ipv4, shown.port));
                    words = shown.words.clone().filter(|_| changed.is_none());
                }
                None => starting = true,
            }
            changed.as_ref().filter(|_| shown.is_some()).map(|_| {
                problem(
                    "The address changed. Add your devices again.",
                    Tone::Critical,
                    Some(("pair_again", "Add Again…")),
                )
            })
        }
    };
    json!({
        "on": on,
        "enabled": !view.locked,
        "note": matches!(view.node, NodeState::Locked).then_some(devices::DIRECT_LOCKED),
        "help": devices::DIRECT_HELP.join(" "),
        "address": address,
        "words": words,
        "words_help": devices::WORDS_HELP.join(" "),
        "starting": starting,
        "problem": problem,
        "port": port,
    })
}

/// The moves of the approvals and their lines (`ui::devices::approvals_group`); the
/// requests switches are in [`requests`].
fn approvals(view: &DevicesView) -> Value {
    let (here, connect) = if view.legacy.is_some() {
        (false, false)
    } else {
        (
            view.can_move && matches!(view.node, NodeState::On { address: Some(_) }),
            view.can_move_connect,
        )
    };
    json!({
        "move_here": here,
        "move_connect": connect,
        "connect_pending": view.connect_pending.then_some(devices::CONNECT_PENDING_NOTE),
        "old_server_entry": view.old_server_entry.then(|| devices::OLD_SERVER_ENTRY_HELP.join(" ")),
    })
}

/// "Send Requests to My Devices" and "Show Agents on My Other Devices"
/// (`ui::devices::requests_rows`); none while the vault has no team.
fn requests(view: &DevicesView) -> Value {
    let Some(requests) = view
        .requests
        .as_ref()
        .filter(|requests| requests.questions != Questions::NeedsTeam)
    else {
        return Value::Null;
    };
    let (note, enabled) = requests.questions.subline();
    json!({
        "on": matches!(requests.questions, Questions::On | Questions::Ended),
        "enabled": enabled,
        "note": note,
        "fix": (requests.questions == Questions::RemovedSync).then_some(devices::REQUESTS_REMOVED_SYNC_FIX),
        "help": devices::REQUESTS_HELP.join(" "),
        "show_agents": (requests.questions == Questions::On).then_some(requests.feed_shown),
        "show_agents_help": devices::SHOW_AGENTS_HELP.join(" "),
    })
}

/// The Wi-Fi Pairing group, while a Wi-Fi iPhone is paired or the listener is on
/// (`ui::companion::wifi_view`).
fn wifi(app: &DesktopApp, now: u64) -> Value {
    let Some(wifi) = wifi_view(app) else {
        return Value::Null;
    };
    json!({
        "end": wifi.end.line(),
        "help": devices::WIFI_HELP.join(" "),
        "listening": wifi.listening,
        "starting": wifi.starting,
        "failed": wifi.failed,
        "devices": wifi.devices.iter().map(|device| json!({
            "id": device.id,
            "name": device.name,
            "paired": format!("Paired {}", devices::day_month(device.paired_at)),
            "last_contact": device.last_seen_at.map(|at| devices::last_contact(at, now)),
        })).collect::<Vec<_>>(),
    })
}

/// Relay sync of the open vault (the relay part of `ui::sync::settings_section`): its
/// state in words, and what the owner can do.
fn relay_state(app: &DesktopApp) -> Value {
    if !app.sync.offered {
        return Value::Null;
    }
    let Some(entry) = app.current_vault() else {
        return Value::Null;
    };
    let link = entry.sync.as_ref().filter(|_| entry.sync_state().is_some());
    let on = link.is_some_and(|link| link.is_relay());
    let connect = on && app.syncs_on_connect(&entry.id);
    let status = app.sync.statuses.get(&entry.id);
    let removed =
        on && (app.relay_removed(&entry.id) || app.relay_store_deleted(&entry.id).is_some());
    let syncing = app.relay_busy(&entry.id, Job::SyncNow);
    let tag = status
        .filter(|_| on)
        .map(|status| relay::tag_of(status, connect));
    let line = match status {
        _ if !on => None,
        _ if syncing => Some(Job::SyncNow.progress().to_owned()),
        Some(sync_ui::UiStatus::NeedsPassphrase) if app.relay_keeps_passphrase(&entry.id) => {
            Some(relay::OLDER_COPY_WORDS.to_owned())
        }
        Some(status) => Some(app.share_sync_line(&entry.id, status).unwrap_or_else(|| {
            relay::words_of(status, app.sync.relay.receipt(&entry.id), connect)
        })),
        None if connect => Some("Syncs through Apassy Connect.".to_owned()),
        None => Some("Syncs through the Apassy relay.".to_owned()),
    };
    let line = match (line, tag) {
        (Some(line), Some((tag, _))) => Some(sync_ui::without_tag(&line, tag)),
        (line, _) => line,
    };
    let folder = link
        .filter(|link| !link.is_relay())
        .map(|link| sync_ui::folder_label(&app.sync.folders, &link.folder));
    let progress: Vec<&str> = [Job::TurnOn, Job::TurnOff, Job::Replace, Job::Move]
        .into_iter()
        .filter(|job| app.relay_busy(&entry.id, *job))
        .map(Job::progress)
        .collect();
    json!({
        "vault": entry.name,
        "on": on,
        "connect": connect,
        "label": relay::label_of(connect),
        "folder": folder,
        "tag": tag.map(|(text, t)| json!({"text": text, "tone": tone(t)})),
        "line": line,
        "removed": removed,
        "syncing": syncing,
        "progress": progress,
    })
}

// ---- The open sheet. ----

/// The sheet of this area that is open: a sheet of the pane ("Add a Device" step 1, the
/// removal, the Wi-Fi notice) or a relay sheet of a flow.
fn sheet(app: &DesktopApp) -> Value {
    if let Some(sheet) = &app.ui.devices.sheet {
        return match sheet {
            DevicesSheet::Remove {
                device,
                vault,
                watches,
            } => json!({
                "kind": "remove",
                "title": format!("Remove {}?", device.name),
                "text": devices::removal_lead(device, vault.as_deref()),
                "watches": watches.iter().map(|watch| json!({"name": watch.name, "remove": watch.remove})).collect::<Vec<_>>(),
            }),
            DevicesSheet::WifiNotice { tailnet } => json!({
                "kind": "wifi_notice",
                "title": devices::WIFI_NOTICE_TITLE,
                "text": if *tailnet {
                    "Your iPhone can use the direct connection (Tailscale) instead."
                } else {
                    "Add your iPhone again with Add a Device…."
                },
                "line": devices::WifiEnd::NOW.line(),
            }),
            DevicesSheet::Guide(GuideStep::Choose) => json!({
                "kind": "choose",
                "title": devices::ADD_TITLE,
                "text": devices::CHOOSE_LEAD,
                "kinds": AddKind::ALL.iter().map(|kind| json!({
                    "code": match kind { AddKind::Iphone => "iphone", AddKind::Watch => "watch", AddKind::Mac => "mac" },
                    "label": kind.words(),
                })).collect::<Vec<_>>(),
            }),
            DevicesSheet::Guide(GuideStep::Starting { failed, .. }) => json!({
                "kind": "starting",
                "title": devices::ADD_TITLE,
                "text": if *failed { devices::CONNECT_FAILED } else { devices::CONNECTING },
                "failed": failed,
            }),
            DevicesSheet::Guide(GuideStep::Setup) => json!({
                "kind": "setup",
                "title": devices::SETUP_TITLE,
                "text": devices::SETUP_LEAD,
            }),
        };
    }
    let Some(sheet) = open_sync_sheet(app) else {
        return Value::Null;
    };
    let Some(entry) = app.vault_list.registry.get(sheet.id()).cloned() else {
        return Value::Null;
    };
    match sheet {
        SyncSheet::AddMac { .. } | SyncSheet::AddIphone { .. } => add_sheet(app, &entry.name),
        SyncSheet::QuestionsTeam { .. } => team_sheet(app, &entry),
        SyncSheet::RelaySetup { .. } => setup_sheet(app, &entry),
        SyncSheet::Devices { .. } => relay_devices_sheet(app, &entry),
        SyncSheet::TurnOff { .. } if entry.sync_relay().is_some() => turn_off_sheet(app, &entry),
        _ => Value::Null,
    }
}

/// "Add a Device…" in both modes: the code to scan or the link to paste, the device that
/// asks with its words, and the end (`relay::add_mac_sheet`, `relay::questions_add_sheet`).
fn add_sheet(app: &DesktopApp, vault: &str) -> Value {
    let Some(add) = app.relay_add_state() else {
        return json!({"kind": "add", "step": "making", "title": devices::ADD_TITLE, "cancel": true});
    };
    let busy = |job| app.relay_busy(&add.id, job);
    let progress: Vec<&str> = [Job::NewLink, Job::Confirm, Job::Refuse]
        .into_iter()
        .filter(|job| busy(*job))
        .map(Job::progress)
        .collect();
    let older_links: Vec<Value> = add
        .links
        .iter()
        .filter(|(pending, _)| pending.safety.is_none())
        .map(
            |(pending, _)| json!({"id": pending.id, "name": shown_link_name(&pending.device_name)}),
        )
        .collect();
    let older = add.older.as_ref().map(|device| {
        json!({
            "kind": if device.kind == TrustedDeviceKind::Watch { "Apple Watch" } else { "iPhone" },
            "name": device.name,
        })
    });
    let mut answer = json!({
        "kind": "add",
        "mode": if add.iphone { "iphone" } else { "mac" },
        "progress": progress,
        "error": add.error,
        "can_new_link": add.error.is_some() && add.link.is_none() && !add.removed,
        "older_links": older_links,
        "deciding": busy(Job::Confirm) || busy(Job::Refuse),
        "cancel": true,
    });
    let step = if add.iphone {
        questions_step(app, &add)
    } else {
        mac_step(&add, vault)
    };
    if let (Value::Object(answer), Value::Object(step)) = (&mut answer, step) {
        answer.extend(step);
        if answer.get("step").and_then(Value::as_str) == Some("result") {
            answer.insert("older".to_owned(), older.unwrap_or(Value::Null));
        }
    }
    answer
}

/// The first device that asks with the safety words.
fn asking(add: &AddState) -> Option<Value> {
    add.links
        .iter()
        .find(|(pending, _)| pending.safety.is_some())
        .map(|(pending, words)| {
            let (name, device) = linked_kind(&pending.device_name);
            json!({
                "id": pending.id,
                "name": name,
                "kind": kind(device),
                "words": words,
                "watch_line": (device == Kind::Watch).then_some(devices::WATCH_LINE),
            })
        })
}

/// The words step of a device that asks.
fn words_step(asking: Value) -> Value {
    json!({
        "step": "words",
        "title": devices::join_title(asking["name"].as_str().unwrap_or_default()),
        "text": devices::WORDS_LEAD,
        "asking": asking,
    })
}

/// "Add a Device…" of relay sync: the link for another Mac or an iPhone, the Mac that
/// asks, and "Added." (`relay::add_mac_sheet`).
fn mac_step(add: &AddState, vault: &str) -> Value {
    if let Some(added) = &add.added {
        return json!({"step": "result", "title": added, "good": true, "lines": [], "again": []});
    }
    if let Some(asking) = asking(add) {
        return words_step(asking);
    }
    let Some(link) = &add.link else {
        return json!({
            "step": "making",
            "title": format!("Add a Device to “{vault}”"),
            "making": add.error.is_none(),
        });
    };
    json!({
        "step": "code",
        "title": format!("Add a Device to “{vault}”"),
        "text": concat!(
            "On an iPhone, open Apassy, select “Add your vault”, and scan this code. On another ",
            crate::computer!(),
            ", open Apassy, select “Use a vault from another ",
            crate::computer!(),
            "”, then Apassy relay, and paste the link. The link works once, for 10 minutes. It gives nothing until you confirm the device here."
        ),
        "device": "mac",
        "qr": link.as_str(),
        "link": link.as_str(),
        "copy": true,
        "expires_at": add.expires_at,
        "expired_text": "The link expired. Make a new link for the other device.",
        "waiting": add.links.is_empty(),
    })
}

/// The steps of the guide in the questions mode, and of a move of "How devices connect"
/// (`relay::questions_add_sheet`).
fn questions_step(app: &DesktopApp, add: &AddState) -> Value {
    let guide = app.ui.devices.adding;
    let adding = guide.unwrap_or(AddKind::Iphone);
    let moving = app.questions_move_sheet(&add.id);
    let moved = app.questions_moved(&add.id);
    let removing = moving
        .as_ref()
        .is_some_and(|(_, removing)| *removing || add.added_device.is_some());
    if let Some(moved) = moved {
        if moved.failed {
            return json!({
                "step": "old_entry",
                "title": devices::OLD_ENTRY_TITLE,
                "lines": [devices::OLD_ENTRY_LEAD, devices::OLD_ENTRY_NOTE],
                "cancel": false,
            });
        }
        if let (Some(kind_added), Some(name)) = (guide, moved.joined.first()) {
            return added(name, kind_added.kind(), !add.via_connect, &moved.watches);
        }
        return json!({
            "step": "moved",
            "title": devices::MOVED_TITLE,
            "lines": [devices::MOVED_LEAD],
            "moved": {"joined": moved.joined, "removed": moved.removed.then_some(devices::MOVED_REMOVED)},
            "again": moved.watches.iter().map(|watch| devices::pair_watch_again(watch)).collect::<Vec<_>>(),
            "cancel": false,
        });
    }
    if let Some((iphone, _)) = moving.as_ref().filter(|_| removing) {
        if guide.is_some() {
            return json!({"step": "finishing", "title": devices::ADD_TITLE, "text": devices::FINISHING, "cancel": false});
        }
        return move_step(iphone, false, None, add);
    }
    if let Some((name, device)) = &add.added_device {
        let shown = match device {
            TrustedDeviceKind::Watch => Kind::Watch,
            TrustedDeviceKind::Iphone => Kind::Iphone,
            TrustedDeviceKind::Mac => Kind::Mac,
        };
        return added(name, shown, add.node && !add.via_connect, &[]);
    }
    if let Some(text) = &add.added {
        // A confirmation whose keys the vault did not keep: the result and Done.
        return json!({"step": "result", "title": text, "good": false, "lines": [], "again": []});
    }
    if let Some(asking) = asking(add).filter(|_| !removing) {
        return words_step(asking);
    }
    if let Some((iphone, _)) = moving.as_ref().filter(|_| guide.is_none()) {
        return move_step(
            iphone,
            true,
            add.link.as_ref().map(|link| link.as_str()),
            add,
        );
    }
    let step = CodeStep {
        kind: adding,
        account: false,
        shown: add
            .link
            .as_ref()
            .filter(|_| adding == AddKind::Mac)
            .map(|link| devices::shown_link(link)),
        seconds_left: None,
    };
    let (title, text) = step.texts();
    let copy = step.shown.is_some();
    let Some(link) = &add.link else {
        return json!({"step": "making", "title": title, "text": text, "making": add.error.is_none()});
    };
    json!({
        "step": "code",
        "title": title,
        "text": text,
        "device": kind(adding.kind()),
        // A Mac cannot scan: its step has the field only.
        "qr": (adding != AddKind::Mac).then_some(link.as_str()),
        "link": step.shown,
        "copy": copy,
        "expires_at": add.expires_at,
        "expired_text": devices::CODE_EXPIRED,
        "waiting": false,
    })
}

/// The end: "<Device> Is Added" (`ui::devices::added_step`).
fn added(name: &str, shown: Kind, direct: bool, watches: &[String]) -> Value {
    let lines: Vec<&str> = match shown {
        Kind::Watch => vec![devices::WATCH_LINE],
        Kind::Iphone if direct => vec![devices::DIRECT_NOTE],
        _ => Vec::new(),
    };
    json!({
        "step": "result",
        "title": devices::added_title(name),
        "good": true,
        "lines": lines,
        "again": watches.iter().map(|watch| devices::pair_watch_again(watch)).collect::<Vec<_>>(),
        "cancel": false,
    })
}

/// The move sheet of "Move to This Mac…" and "Move to Apassy Connect…": the three steps,
/// the code while the iPhone scans (`ui::devices::move_step`).
fn move_step(iphone: &str, scanning: bool, link: Option<&str>, add: &AddState) -> Value {
    let steps = [
        (devices::MOVE_STEP_TEAM.to_owned(), None, 1),
        (
            devices::move_scan(iphone),
            scanning.then_some(devices::MOVE_STEP_WORDS),
            if scanning { 0 } else { 1 },
        ),
        (
            devices::MOVE_STEP_REMOVE.to_owned(),
            None,
            if scanning { -1 } else { 0 },
        ),
    ];
    json!({
        "step": "move",
        "title": devices::MOVE_TITLE,
        "text": devices::MOVE_LEAD,
        "steps": steps.iter().map(|(title, line, state)| json!({"title": title, "line": line, "state": state})).collect::<Vec<_>>(),
        "qr": link,
        "expires_at": add.expires_at,
        "expired_text": devices::CODE_EXPIRED,
        "cancel": scanning,
    })
}

/// "Use Your Own Server", or the join of the vault's questions team from another Mac
/// (`questions::team_sheet`, `questions::join_sheet`).
fn team_sheet(app: &DesktopApp, entry: &crate::vaults::VaultEntry) -> Value {
    let questions = &app.sync.relay.questions;
    if join_team(app).is_some() {
        return json!({
            "kind": "team_join",
            "title": format!("Join the Questions of “{}”", entry.name),
            "text": concat!("Paste the link of Add a Device… from a ", crate::computer!(), " of this vault."),
            "device_name": app.sync.relay.device_input,
            "joining": questions.joining(&entry.id),
            "words": questions.join_words,
            "words_lead": devices::WORDS_LEAD,
            "words_after": concat!("Then confirm on the other ", crate::computer!(), "."),
            "error": questions.error,
        });
    }
    json!({
        "kind": "team_server",
        "title": questions::OWN_SERVER_TITLE,
        "text": "Requests of this vault go through a server that you run.",
        "footer": concat!("Connecting needs ", crate::owner_check!(), "."),
        "url": app.sync.relay.url_input,
        "device_name": app.sync.relay.device_input,
        "notice": questions::free_approvals_notice(app.sync.relay.url_input.trim()),
        "busy": questions.creating(&entry.id),
        "error": questions.error,
    })
}

/// The questions team of the open vault that this Mac is not in.
fn join_team(app: &DesktopApp) -> Option<String> {
    app.owner_ui
        .session
        .with_vault(
            |vault| match crate::relay::membership::questions_availability(vault).ok()? {
                crate::relay::membership::QuestionsAvailability::JoinTeam { team_id } => {
                    Some(team_id)
                }
                _ => None,
            },
        )
        .flatten()
}

/// What a Mac that joins shows (`relay::join_progress`).
fn join_progress(view: JoinView) -> Value {
    match view {
        JoinView::Sending => {
            json!({"step": "sending", "text": "Apassy sends the link to the relay…"})
        }
        JoinView::Waiting { safety } => json!({
            "step": "waiting",
            "text": concat!("Waiting for the other ", crate::computer!(), "… Both ", crate::computers!(), " show:"),
            "words": safety,
            "after": concat!("Confirm on the other ", crate::computer!(), " if it shows the same words."),
        }),
        JoinView::Downloading { team } => json!({
            "step": "downloading",
            "text": format!(concat!("The other ", crate::computer!(), " confirmed this ", crate::computer!(), ". Apassy downloads “{}” from the relay…"), team),
        }),
        JoinView::Ready { team } => json!({
            "step": "ready",
            "text": format!(concat!("“{}” is on this ", crate::computer!(), ", still encrypted."), team),
        }),
        JoinView::Opening { team } => json!({
            "step": "opening",
            "text": format!("Apassy opens “{team}” with the passphrase…"),
        }),
        JoinView::Passphrase { team } => json!({
            "step": "passphrase",
            "text": format!(concat!("The other ", crate::computer!(), " confirmed this ", crate::computer!(), ". The relay copy of “{}” uses another passphrase than this vault."), team),
        }),
        // shortcut: the copy of a removed device of a vault store is taken in Settings ›
        // Connect; here the sheet shows the words and Cancel.
        JoinView::Departed { words, .. } | JoinView::WithoutHistory { words } => {
            json!({"step": "departed", "text": words})
        }
    }
}

/// "Apassy relay": a new relay copy, your own node, Apassy Connect, or the join of a vault
/// that is on the relay already (`relay::setup_sheet`).
fn setup_sheet(app: &DesktopApp, entry: &crate::vaults::VaultEntry) -> Value {
    let relay_ui = &app.sync.relay;
    let busy = app.relay_busy(&entry.id, Job::TurnOn);
    let join = relay_ui.join_view(Some(&entry.id));
    json!({
        "kind": "relay_setup",
        "vault": entry.name,
        "connect": app.connect_sync_available(),
        "url": relay_ui.url_input,
        "device_name": relay_ui.device_input,
        "hosted_url": crate::sync::DEFAULT_RELAY_URL,
        "join": join.map(join_progress),
        "progress": busy.then(|| Job::TurnOn.progress()).into_iter().collect::<Vec<_>>(),
        "error": relay_ui.join_error,
        "texts": {
            "lead": concat!(
                "The relay keeps one encrypted copy of this vault and passes the changes of each ",
                crate::computer!(),
                " to the others within seconds. It never gets the passphrase, so it cannot open the vault."
            ),
            "code": concat!("The operator of the relay gives you a team code. It works once. Apassy makes a key for this ", crate::computer!(), " and keeps it in the vault."),
            "codeless": relay::codeless_copy_words(),
            "node": relay::NODE_SETUP_WORDS,
            "join": concat!(
                "For a vault that is on the relay already. On the ",
                crate::computer!(),
                " that syncs it, select “Add a Device…” and copy the link. Apassy merges the relay copy with this vault."
            ),
            "connect": format!("{} {}", relay::CONNECT_SETUP_LEAD, relay::CONNECT_SETUP_WORDS),
            "merge": format!(
                concat!("Type the passphrase of the relay copy. “{0}” takes it, as on your other ", crate::computers!(), ", and Apassy merges the copy into it. From then on you unlock “{0}” with the passphrase of the copy."),
                entry.name
            ),
        },
    })
}

/// "Devices…": the Macs of the relay team, and "Remove" for each other Mac
/// (`relay::devices_sheet`).
fn relay_devices_sheet(app: &DesktopApp, entry: &crate::vaults::VaultEntry) -> Value {
    let list = app.relay_devices_list(&entry.id);
    json!({
        "kind": "relay_devices",
        "title": format!(concat!(crate::computers_cap!(), " That Sync “{}”"), entry.name),
        "text": concat!(
            "Each ", crate::computer!(), " has its own key on the relay. A removed ", crate::computer!(),
            " keeps its copy of the vault and the passphrase: to lock a person out, also change the passphrase and rotate each credential."
        ),
        "loading": list.is_none(),
        "list": list.as_ref().and_then(|list| list.as_ref().ok()).map(|devices| devices.iter().map(|device| json!({
            "id": device.id,
            "name": relay::link_device_label(&device.name),
            "current": device.current,
            "seen": device.last_seen_at.map_or_else(|| "Not seen yet".to_owned(), |at| format!("Last seen {}", sync_ui::ago(at))),
        })).collect::<Vec<_>>()),
        "error": list.and_then(Result::err),
        "removing": app.relay_busy(&entry.id, Job::Remove).then(|| Job::Remove.progress()),
        "removed": app.relay_removed(&entry.id),
        "remove_text": "It keeps its vault but stops syncing, and it can no longer answer the questions of this vault: Apassy makes a new question key. To add it again you need a new link and the owner check.",
    })
}

/// "Turn off" of a vault on the relay, also before a switch to a folder
/// (`relay::turn_off_sheet`).
fn turn_off_sheet(app: &DesktopApp, entry: &crate::vaults::VaultEntry) -> Value {
    let open = app.vault_list.current.as_deref() == Some(entry.id.as_str());
    let (last, switch_to) = app.relay_turn_off_state(&entry.id);
    let last = last.filter(|_| open);
    let mut text = match (open, last) {
        (false, _) => concat!("The key of this ", crate::computer!(), " for the relay is in the vault. Open and unlock the vault to turn relay sync off: the key then leaves the vault, and this ", crate::computer!(), " leaves the relay team."),
        (true, Some(true)) => concat!("Apassy stops merging this vault, and its key for the relay leaves the vault. The vault on this ", crate::computer!(), " stays. This ", crate::computer!(), " is the last ", crate::computer!(), " of the relay team: the copy on the relay stays unless you delete it now."),
        (true, _) => concat!("Apassy stops merging this vault, and this ", crate::computer!(), " leaves the relay team. The vault on this ", crate::computer!(), " stays. The copy on the relay stays, and your other ", crate::computers!(), " keep syncing with it. To sync this ", crate::computer!(), " again, add it from another ", crate::computer!(), "."),
    }
    .to_owned();
    let title = match &switch_to {
        Some(folder) => {
            let label = sync_ui::folder_label(&app.sync.folders, folder);
            text.push_str(&format!(" Then “{}” syncs with {label}.", entry.name));
            format!("Sync “{}” with {label} Instead of the Relay?", entry.name)
        }
        None => format!("Stop Syncing “{}” Through the Relay?", entry.name),
    };
    let progress: Vec<&str> = [Job::LastMac, Job::TurnOff]
        .into_iter()
        .filter(|job| app.relay_busy(&entry.id, *job))
        .map(Job::progress)
        .collect();
    json!({
        "kind": "relay_turn_off",
        "title": title,
        "text": text,
        "last": last,
        "delete_text": concat!("Apassy deletes every version of the copy on the relay. The vault on this ", crate::computer!(), " stays."),
        "button": if switch_to.is_some() { "Switch" } else { "Turn Off" },
        "enabled": open && progress.is_empty(),
        "progress": progress,
    })
}

// ---- The calls. ----

/// A choice in the pane (`ui::devices::Action`), run as the egui section runs it.
fn action(app: &mut DesktopApp, request: &Request) -> Answer {
    let ctx = ctx();
    let view = devices::view(app);
    let chosen = match request.str("action") {
        "route" => Action::SetRoute(request.bool("on")),
        "check_again" => Action::CheckAgain,
        "use_port" => {
            let port = u16::try_from(request.u64("port")?)
                .map_err(|_| fail("invalid_input", "The port is not valid."))?;
            Action::UsePort(port)
        }
        "pair_again" => Action::PairAgain,
        "move_here" => Action::Move,
        "move_connect" => Action::MoveConnect,
        "undo_connect_move" => Action::UndoConnectMove,
        "add" => Action::Add,
        "remove" => {
            let index = usize::try_from(request.u64("index")?).unwrap_or(usize::MAX);
            if view
                .devices
                .get(index)
                .and_then(|device| device.button())
                .is_none()
            {
                return Err(fail("invalid_input", "This device cannot be removed now."));
            }
            Action::Remove(index)
        }
        "requests" => Action::SetQuestions(request.bool("on")),
        "show_agents" => Action::ShowAgents(request.bool("on")),
        "own_server" => Action::OwnServer,
        "copy_address" => return copy_address(app, &view),
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    };
    devices::act(app, &ctx, &view, chosen);
    Ok(state(app))
}

/// "Copy" of the address of this Mac's node: through the backend's clipboard.
fn copy_address(app: &mut DesktopApp, view: &DevicesView) -> Answer {
    let NodeState::On {
        address: Some(address),
    } = &view.node
    else {
        return Err(fail(
            "invalid_input",
            "The direct connection has no address yet.",
        ));
    };
    copy(app, &address.origin)?;
    app.set_ok(concat!(
        "The address of this ",
        crate::computer!(),
        " is copied."
    ));
    Ok(state(app))
}

/// Copy a link or an address through the backend's clipboard, which clears it later.
fn copy(app: &mut DesktopApp, text: &str) -> Result<(), (&'static str, String)> {
    if !clipboard::supported() {
        return Err(fail("unavailable", clipboard::unsupported_note()));
    }
    let epoch = app
        .owner_ui
        .session
        .epoch()
        .ok_or_else(|| fail("locked", "The vault is locked."))?;
    app.owner
        .clipboard
        .copy_link(Zeroizing::new(text.to_owned()), epoch, Instant::now())
        .map(|_| ())
        .map_err(|error| fail("unavailable", error.message()))
}

/// Step 1 of "Add a Device" chose `kind`: Apassy picks the route and starts its flow
/// (`ui::devices_live::start`). A Mac of an Apassy Connect account joins the account:
/// `connect_account` tells the window to open "Add a Device…" of Settings › Connect.
fn add(app: &mut DesktopApp, code: &str) -> Answer {
    let kind = add_kind(code).ok_or_else(|| fail("invalid_input", "Choose a device."))?;
    if devices::add_route(kind, devices::route_facts(app)) == AddRoute::Account {
        app.ui.devices.sheet = None;
        return Err(fail(
            "connect_account",
            concat!(
                "This ",
                crate::computer!(),
                " is on Apassy Connect: add the other ",
                crate::computer!(),
                " in Settings › Connect."
            ),
        ));
    }
    devices::start(app, &ctx(), kind);
    Ok(state(app))
}

/// "Remove Device" of the removal sheet, with the watches that the owner left ticked.
fn remove(app: &mut DesktopApp, request: &Request) -> Answer {
    let Some(DevicesSheet::Remove {
        device,
        mut watches,
        ..
    }) = app.ui.devices.sheet.clone()
    else {
        return Err(fail("invalid_input", "No removal is open."));
    };
    if let Some(ticks) = request.get("watches").as_array() {
        for (watch, tick) in watches.iter_mut().zip(ticks) {
            watch.remove = tick.as_bool().unwrap_or(false);
        }
    }
    devices::confirm_remove(app, &ctx(), &device, &watches);
    Ok(state(app))
}

/// Cancel, Done, or Later of the open sheet, as its egui sheet closes it. After the join of
/// a move there is no cancel: the end of the move runs.
fn close_sheet(app: &mut DesktopApp) -> Answer {
    let ctx = ctx();
    if let Some(sheet) = app.ui.devices.sheet.take() {
        match sheet {
            DevicesSheet::Remove { .. } => app.ui.devices.revoke_binding = None,
            DevicesSheet::WifiNotice { .. } => app.ui.set_wifi_notice_seen(),
            DevicesSheet::Guide(_) => {
                app.ui.devices.adding = None;
                app.ui.devices.starting_at = None;
            }
        }
        return Ok(state(app));
    }
    match open_sync_sheet(app) {
        Some(SyncSheet::TurnOff { .. }) => {
            app.relay_turn_off_cancel();
            close_ui_sheet(app, &ctx);
        }
        Some(SyncSheet::QuestionsTeam { .. }) => {
            app.sync.relay.questions.forget_pending();
            app.questions_join_cancel();
            sync_ui::cancel_sheet(app, &ctx);
        }
        Some(SyncSheet::AddIphone { id }) => {
            let removing = app.questions_move_sheet(&id).is_some_and(|(_, removing)| {
                removing
                    || app
                        .relay_add_state()
                        .is_some_and(|add| add.added_device.is_some())
            });
            if removing && app.questions_moved(&id).is_none() {
                return Err(fail("invalid_input", "The move finishes first."));
            }
            app.ui.devices.adding = None;
            sync_ui::cancel_sheet(app, &ctx);
        }
        Some(_) => sync_ui::cancel_sheet(app, &ctx),
        None => {}
    }
    Ok(state(app))
}

/// The guide waits for Apassy Connect: Try Again (`GuideStep::Starting`).
fn retry_guide(app: &mut DesktopApp) -> Answer {
    let Some(DevicesSheet::Guide(GuideStep::Starting { kind, .. })) = app.ui.devices.sheet else {
        return Err(fail("invalid_input", "Nothing to try again."));
    };
    devices::start(app, &ctx(), kind);
    Ok(state(app))
}

/// Wi-Fi pairing (`ui::companion::draw`): the listener, Try Again, Remove…, and Reset
/// Pairing… (no owner check: it only takes authority away).
fn wifi_action(app: &mut DesktopApp, request: &Request) -> Answer {
    match request.str("action") {
        "listen" => app.set_companion_on(request.bool("on")),
        "retry" => app.retry_companion(),
        "remove" => {
            let last = app
                .owner_ui
                .session
                .companion_devices()
                .unwrap_or_default()
                .len()
                == 1;
            app.remove_companion_device(request.str("id"), request.str("name"));
            // The last iPhone went: the group goes, and the listener stops.
            if last {
                app.set_companion_on(false);
            }
        }
        "reset" => app.reset_companion(),
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    }
    Ok(state(app))
}

/// The fixes of the notification row (`ui::settings::notify`).
fn notifications_action(app: &mut DesktopApp, action: &str) -> Answer {
    let Some(center) = &app.owner.notifications else {
        return Err(fail("unavailable", "Notifications are not running."));
    };
    match action {
        // The notifier asks macOS. After a denial, macOS shows no new prompt.
        "allow" => center.request_permission(),
        "open_settings" => match notify::open_notification_settings() {
            Ok(()) => center.refresh_status(),
            Err(err) => center.report_problem(format!(
                "Apassy cannot open System Settings ({err}). Open System Settings > Notifications > Apassy."
            )),
        },
        "check" => center.refresh_status(),
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    }
    Ok(state(app))
}

/// A step of the open "Add a Device…": Copy, New Code, Check Again, Confirm…, Refuse, the
/// older device, Later, and Try Again of step 1.
fn link_action(app: &mut DesktopApp, request: &Request) -> Answer {
    if request.str("action") == "retry_guide" {
        return retry_guide(app);
    }
    let ctx = ctx();
    let add = app
        .relay_add_state()
        .ok_or_else(|| fail("invalid_input", "No device link is open."))?;
    match request.str("action") {
        "copy" => {
            let link = add
                .link
                .as_ref()
                .filter(|_| !add.iphone || app.ui.devices.adding == Some(AddKind::Mac))
                .ok_or_else(|| fail("invalid_input", "This link is only for a QR code."))?;
            copy(app, link)?;
            app.set_ok("The link is copied. It works once, for 10 minutes.");
        }
        "new" if add.iphone => app.relay_add_iphone_start(&add.id),
        "new" => app.relay_add_mac_start(&add.id),
        "check" => app.relay_add_mac_poll(),
        "confirm" => app.relay_ask_confirm(request.u64("id")?, Some(&ctx)),
        "refuse" => app.relay_refuse_link(request.u64("id")?),
        "older" => app.relay_answer_older(request.bool("remove"), Some(&ctx)),
        "later" => {
            app.questions_move_seen(true);
            app.ui.devices.adding = None;
            sync_ui::cancel_sheet(app, &ctx);
        }
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    }
    Ok(state(app))
}

/// "Connect…" of your own server, or "Join…" of the vault's questions team. Both run the
/// owner check before anything changes; the pasted link waits in memory for it only.
fn team_action(app: &mut DesktopApp, request: &Request) -> Answer {
    let ctx = ctx();
    let Some(SyncSheet::QuestionsTeam { id }) = open_sync_sheet(app) else {
        return Err(fail("invalid_input", "No team sheet is open."));
    };
    let entry = app
        .vault_list
        .registry
        .get(&id)
        .cloned()
        .ok_or_else(|| fail("not_found", "The vault is not in the list."))?;
    let device = request.str("device").trim().to_owned();
    app.sync.relay.device_input.clone_from(&device);
    let result = match request.str("action") {
        "connect" => {
            let url = request.str("url").trim().to_owned();
            if url.is_empty() || app.sync.relay.questions.creating(&id) {
                return Err(fail("invalid_input", "Type the address of the server."));
            }
            app.sync.relay.url_input.clone_from(&url);
            app.questions_ask_new_team(
                &entry,
                &url,
                Zeroizing::new(String::new()),
                &device,
                Some(&ctx),
            )
        }
        "join" => {
            let team_id = join_team(app)
                .ok_or_else(|| fail("invalid_input", "This vault has no team to join."))?;
            if app.sync.relay.questions.joining(&id) {
                return Ok(state(app));
            }
            app.questions_ask_join(
                &entry,
                &team_id,
                request.secret("link"),
                &device,
                Some(&ctx),
            )
        }
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    };
    if let Err(text) = result {
        app.questions_failed(text);
    }
    Ok(state(app))
}

/// Relay sync of the open vault: its sheets, "Sync Now", "Turn On", the join of a vault on
/// the relay, the passphrase of its copy, "Remove" in "Devices…", and "Turn Off".
fn relay_action(app: &mut DesktopApp, request: &Request) -> Answer {
    let ctx = ctx();
    let id = app
        .vault_list
        .current
        .clone()
        .ok_or_else(|| fail("invalid_input", "Open a vault of the list first."))?;
    let open = |app: &mut DesktopApp, sheet: SyncSheet| {
        app.sync_open_sheet(sheet, Some(&ctx));
    };
    match request.str("action") {
        "setup" => open(app, SyncSheet::RelaySetup { id }),
        "add" if app.is_relay(&id) => {
            open(app, SyncSheet::AddMac { id: id.clone() });
            app.relay_add_step(&id, false);
        }
        "devices" if app.is_relay(&id) => {
            open(app, SyncSheet::Devices { id: id.clone() });
            app.relay_devices_step(&id);
        }
        "turn_off_sheet" if app.is_relay(&id) => {
            open(app, SyncSheet::TurnOff { id: id.clone() });
            app.relay_turn_off_step(&id);
        }
        "sync_now" => app.sync_now(),
        "refresh" => app.relay_load_devices(&id),
        "remove_device" => {
            if app.relay_removed(&id) || app.relay_busy(&id, Job::Remove) {
                return Err(fail(
                    "invalid_input",
                    "This Mac cannot remove a device now.",
                ));
            }
            let name = request.str("name").to_owned();
            app.relay_remove_device(&id, request.u64("device_id")?, &name);
        }
        "turn_off" => {
            let (last, switch_to) = app.relay_turn_off_state(&id);
            let delete = last == Some(true) && request.bool("delete");
            // The answer of the relay closes the sheet and says what stays on the relay.
            if let Err(text) = app.relay_turn_off(&id, delete, switch_to) {
                app.set_err(text);
            }
        }
        "enable" => enable(app, &id, request),
        "join" => {
            let relay_ui = &mut app.sync.relay;
            relay_ui.url_input = request.str("url").trim().to_owned();
            relay_ui.device_input = request.str("device").trim().to_owned();
            relay_ui.link_input = request.str("link").to_owned();
            app.relay_join_request(Some(id), Some(&ctx));
            // The pasted link never stays: a retry pastes it again.
            app.sync.relay.link_input.zeroize();
        }
        "merge" => {
            if !matches!(
                app.sync.relay.join_view(Some(&id)),
                Some(JoinView::Passphrase { .. })
            ) || app.relay_busy(&id, Job::TurnOn)
            {
                return Err(fail(
                    "invalid_input",
                    "No relay copy waits for its passphrase.",
                ));
            }
            // The answer of the relay closes the sheet, or asks again.
            app.relay_join_passphrase(request.secret("passphrase"));
        }
        _ => return Err(fail("invalid_input", "Apassy does not know this choice.")),
    }
    Ok(state(app))
}

/// "Turn On" of the "Apassy relay" sheet: a new relay copy (with a team code where the
/// relay needs one), your own node with its pairing link, or Apassy Connect. The team code
/// and the pairing link work once: they are erased after the try.
fn enable(app: &mut DesktopApp, id: &str, request: &Request) {
    if app.relay_busy(id, Job::TurnOn) {
        return;
    }
    let url = request.str("url").trim().to_owned();
    let device = request.str("device").trim().to_owned();
    let with_code = request.bool("with_code");
    let relay_ui = &mut app.sync.relay;
    relay_ui.url_input.clone_from(&url);
    relay_ui.device_input.clone_from(&device);
    relay_ui.with_code = with_code;
    // The answer of the relay, the node, or Connect closes the sheet ([`Job::TurnOn`]).
    let result = match request.str("mode") {
        "connect" => app.relay_enable_connect(id),
        "node" => app.relay_enable_node(id, &request.secret("pair"), &device),
        _ if !relay::needs_team_code(&url, with_code) => {
            app.relay_enable_codeless(id, &url, &device)
        }
        _ => app.relay_enable_new(id, &url, &request.secret("code"), &device),
    };
    if let Err(text) = result {
        app.set_err(text);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::tests::{PASS, call, unlocked_app};
    use crate::broker::approvals::OwnerCheck;
    use crate::desktop::fake_relay::FakeRelay;

    fn devices(app: &mut crate::desktop::DesktopApp) -> Value {
        let answer = call(app, json!({"method": "devices"}));
        assert_eq!(answer["ok"], true, "{answer}");
        answer["result"].clone()
    }

    /// The backend step between calls, as the backend thread runs it.
    fn tick(app: &mut crate::desktop::DesktopApp) {
        super::tick(app, &super::ctx());
    }

    #[test]
    fn the_pane_shows_this_mac_and_refuses_while_locked() {
        let (mut app, _dir) = unlocked_app();
        let pane = devices(&mut app);
        assert_eq!(pane["devices"][0]["this_mac"], true, "{pane}");
        assert_eq!(pane["devices"][0]["kind"], "mac");
        assert!(
            pane["devices"][0]["button"].is_null(),
            "this Mac has no Remove"
        );
        assert_eq!(
            pane["status_line"],
            concat!("This ", crate::computer!(), " only")
        );
        assert!(pane["this_mac"]["notifications"]["value"].is_string());
        assert!(pane["direct"]["on"].is_boolean());
        assert!(pane["sheet"].is_null());
        assert!(!pane.to_string().contains(PASS));

        // "Add a Device…" opens step 1; Cancel closes it.
        let added = call(
            &mut app,
            json!({"method": "devices_action", "action": "add"}),
        );
        assert_eq!(added["ok"], true, "{added}");
        let pane = devices(&mut app);
        assert_eq!(pane["sheet"]["kind"], "choose", "{pane}");
        assert_eq!(pane["sheet"]["kinds"].as_array().map(Vec::len), Some(3));
        // `state.areas.devices` marks the open sheet, so the pane follows its steps.
        let marked =
            call(&mut app, json!({"method": "state"}))["result"]["areas"]["devices"].clone();
        assert!(marked["sheet"].is_string(), "{marked}");
        call(&mut app, json!({"method": "devices_sheet_close"}));
        assert!(devices(&mut app)["sheet"].is_null());
        let closed = call(&mut app, json!({"method": "state"}));
        assert!(closed["result"]["areas"]["devices"].is_null(), "{closed}");

        // This Mac cannot be removed; an unknown choice is refused.
        let refused = call(
            &mut app,
            json!({"method": "devices_action", "action": "remove", "index": 0}),
        );
        assert_eq!(refused["ok"], false);
        let unknown = call(
            &mut app,
            json!({"method": "devices_action", "action": "nope"}),
        );
        assert_eq!(unknown["ok"], false);
        let no_kind = call(
            &mut app,
            json!({"method": "devices_add", "kind": "toaster"}),
        );
        assert_eq!(no_kind["ok"], false);

        call(&mut app, json!({"method": "lock"}));
        for method in [
            "devices",
            "devices_action",
            "devices_add",
            "devices_remove",
            "devices_sheet_close",
            "devices_wifi",
            "devices_link",
            "devices_team",
            "devices_relay",
        ] {
            let refused = call(&mut app, json!({"method": method, "action": "add"}));
            assert_eq!(refused["error"]["code"], "locked", "{method}: {refused}");
        }
    }

    #[test]
    fn the_own_server_sheet_keeps_no_typed_link() {
        let (mut app, _dir) = unlocked_app();
        // "Set Up…" of your own server opens the team sheet with this Mac's name.
        let opened = call(
            &mut app,
            json!({"method": "devices_action", "action": "own_server"}),
        );
        assert_eq!(opened["ok"], true, "{opened}");
        let pane = devices(&mut app);
        assert_eq!(pane["sheet"]["kind"], "team_server", "{pane}");
        assert!(
            pane["sheet"]["device_name"]
                .as_str()
                .is_some_and(|name| !name.is_empty())
        );
        // An address that is not valid fails in the sheet; nothing asks the owner.
        let tried = call(
            &mut app,
            json!({"method": "devices_team", "action": "connect", "url": "http://plain.example", "device": "Synthetic Mac"}),
        );
        assert!(tried["result"]["owner_check"].is_null(), "{tried}");
        assert!(devices(&mut app)["sheet"]["error"].is_string());
        // `state.areas.devices` marks the open sheet, so the pane follows its steps.
        let marked =
            call(&mut app, json!({"method": "state"}))["result"]["areas"]["devices"].clone();
        assert!(marked["sheet"].is_string(), "{marked}");
        call(&mut app, json!({"method": "devices_sheet_close"}));
        assert!(devices(&mut app)["sheet"].is_null());
        let closed = call(&mut app, json!({"method": "state"}));
        assert!(closed["result"]["areas"]["devices"].is_null(), "{closed}");
    }

    #[test]
    fn relay_sync_turns_on_adds_a_mac_with_the_words_and_never_answers_a_secret() {
        let relay = FakeRelay::start();
        let (mut a, _dir) = unlocked_app();
        a.sync.offered = true;
        let team_code = relay.team_code();

        let pane = devices(&mut a);
        assert_eq!(pane["relay"]["on"], false, "{pane}");
        call(
            &mut a,
            json!({"method": "devices_relay", "action": "setup"}),
        );
        let pane = devices(&mut a);
        assert_eq!(pane["sheet"]["kind"], "relay_setup", "{pane}");
        assert_eq!(pane["sheet"]["url"], crate::sync::DEFAULT_RELAY_URL);

        // "Turn On" with the team code: the code is erased and never answered.
        let on = call(
            &mut a,
            json!({"method": "devices_relay", "action": "enable", "mode": "new", "url": relay.url,
                   "with_code": true, "code": team_code, "device": "Synthetic MacBook"}),
        );
        assert_eq!(on["ok"], true, "{on}");
        a.relay_settle_for_test();
        assert!(!on.to_string().contains(&team_code));
        assert!(a.sync.relay.team_code.is_empty());
        let pane = devices(&mut a);
        assert_eq!(pane["relay"]["on"], true, "{}: {pane}", a.status_text);
        assert!(!pane.to_string().contains(&team_code));

        // "Add a Device…": the link as a QR code and as text, with Copy.
        call(&mut a, json!({"method": "devices_relay", "action": "add"}));
        a.relay_settle_for_test();
        let pane = devices(&mut a);
        let sheet = &pane["sheet"];
        assert_eq!(sheet["kind"], "add", "{pane}");
        assert_eq!(sheet["mode"], "mac");
        assert_eq!(sheet["step"], "code", "{pane}");
        let link = sheet["qr"].as_str().expect("a link").to_owned();
        assert_eq!(sheet["link"], link.as_str());
        assert_eq!(
            a.relay_add_mac_link_for_test().as_deref(),
            Some(link.as_str())
        );

        // Mac B pastes the link; Mac A shows the same words and confirms after the check.
        let dir_b = tempfile::tempdir().expect("temp dir");
        let mut b = crate::desktop::DesktopApp::new();
        b.load_vault_list(dir_b.path().to_path_buf(), true);
        b.sync.offered = true;
        b.sync.relay.link_input = link.clone();
        b.sync.relay.device_input = "Synthetic Mac mini".to_owned();
        b.relay_join_request(None, None);
        b.relay_join_settle_for_test();
        let Some(crate::desktop::ui::sync::relay::JoinView::Waiting { safety }) =
            b.sync.relay.join_view(None)
        else {
            panic!("{:?}", b.sync.relay.join_error);
        };
        a.relay_add_mac_poll_for_test();
        let pane = devices(&mut a);
        let sheet = &pane["sheet"];
        assert_eq!(sheet["step"], "words", "{pane}");
        assert_eq!(sheet["asking"]["words"], safety.as_str());
        assert_eq!(sheet["asking"]["name"], "Synthetic Mac mini");
        let link_id = sheet["asking"]["id"].clone();
        let asked = call(
            &mut a,
            json!({"method": "devices_link", "action": "confirm", "id": link_id}),
        );
        assert!(asked["result"]["owner_check"].is_object(), "{asked}");
        a.confirm_owner_now(OwnerCheck::passphrase(PASS))
            .expect("owner check");
        a.relay_settle_for_test();
        let pane = devices(&mut a);
        assert_eq!(pane["sheet"]["step"], "result", "{}: {pane}", a.status_text);
        assert!(pane["sheet"]["qr"].is_null(), "the used link is gone");
        call(&mut a, json!({"method": "devices_sheet_close"}));

        // "Devices…" lists both Macs; this Mac has no Remove.
        call(
            &mut a,
            json!({"method": "devices_relay", "action": "devices"}),
        );
        a.relay_settle_for_test();
        tick(&mut a);
        let pane = devices(&mut a);
        let names: Vec<&str> = pane["sheet"]["list"]
            .as_array()
            .expect("the list")
            .iter()
            .filter_map(|device| device["name"].as_str())
            .collect();
        assert!(names.contains(&"Synthetic Mac mini"), "{pane}");
        call(&mut a, json!({"method": "devices_sheet_close"}));

        // "Turn Off…" asks the relay whether this Mac is the last one first.
        call(
            &mut a,
            json!({"method": "devices_relay", "action": "turn_off_sheet"}),
        );
        a.relay_settle_for_test();
        let pane = devices(&mut a);
        assert_eq!(pane["sheet"]["kind"], "relay_turn_off", "{pane}");
        assert_eq!(pane["sheet"]["last"], false, "{pane}");
        call(
            &mut a,
            json!({"method": "devices_relay", "action": "turn_off"}),
        );
        a.relay_settle_for_test();
        let pane = devices(&mut a);
        assert_eq!(pane["relay"]["on"], false, "{}: {pane}", a.status_text);
        assert!(!pane.to_string().contains(&team_code));
        assert!(!pane.to_string().contains(PASS));
    }

    #[test]
    fn a_pasted_link_and_a_passphrase_are_never_kept() {
        let relay = FakeRelay::start();
        let (mut app, _dir) = unlocked_app();
        app.sync.offered = true;
        call(
            &mut app,
            json!({"method": "devices_relay", "action": "setup"}),
        );
        let pasted = format!("{}/link#apassy_lnk_{}", relay.url, "7".repeat(43));
        let joined = call(
            &mut app,
            json!({"method": "devices_relay", "action": "join", "url": relay.url, "link": pasted, "device": "Synthetic Mac"}),
        );
        assert_eq!(joined["ok"], true, "{joined}");
        assert!(app.sync.relay.link_input.is_empty(), "the link is erased");
        app.relay_settle_for_test();
        let pane = devices(&mut app);
        assert!(!pane.to_string().contains(&pasted), "{pane}");
        // No copy waits for a passphrase: the merge refuses and the passphrase goes.
        let merge = call(
            &mut app,
            json!({"method": "devices_relay", "action": "merge", "passphrase": "synthetic-copy-pass"}),
        );
        assert_eq!(merge["ok"], false);
        assert!(!merge.to_string().contains("synthetic-copy-pass"));
    }
}
