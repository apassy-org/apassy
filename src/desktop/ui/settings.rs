//! The sections of Settings (ADR 0026 §3), as the detail column of the Settings view
//! ([`super::settings_view`]) draws them:
//!
//! - Vault: the open vault, its sync, its backups, and import.
//! - Security: Touch ID and the passphrase.
//! - Devices: this Mac with its node on the tailnet, every device of every team, and
//!   the Wi-Fi Pairing group in its notice state (plan S2–S3, unit N7).
//! - Bouncer: the bouncer brain with its actions, and calibration and learning.
//! - Tools: the command line and the browser extension.
//! - Keyboard: the keyboard shortcuts.
//! - Updates: the updater and the version.
//!
//! Each section is a list of groups of rows ([`rows`]): the label on the left, the value
//! or the control on the right, and at most one short note for each group. A status that
//! needs nothing from the owner does not show. Each change that is rare or risky opens a
//! sheet.
//!
//! Settings of single agents are gone (ADR 0025 §3f): the agent screen shows, it does
//! not configure.

use std::path::PathBuf;

use eframe::egui;

use super::kit::{self, Font, Icon, Style, Tone};
use super::settings_view::SettingsSection;
use super::{
    CHANGE_FIELDS, PASSPHRASE_CAPACITY, Sheet, TOUCH_ID_SETUP_FIELD, close_sheet,
    forget_secret_field, secure_input, start,
};
use crate::broker::model_server::{
    AgentConflict, BouncerSettings, FETCH_LABEL, FETCH_SCRIPT, IDLE_CHOICES, InstallState, Problem,
    ServerState, StartMode, Status, UV_MISSING, shell_word,
};
use crate::desktop::notify::{self, Delivery};
use crate::desktop::owner_store::Ephemeral;
use crate::desktop::unlock::{HELPER_MISSING_NOTE, UnlockMethod};
use crate::desktop::{BrokerState, DesktopApp};

#[path = "settings_rows.rs"]
pub(crate) mod rows;

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;

/// The groups of a section, under its header.
pub(super) fn draw(app: &mut DesktopApp, ui: &mut egui::Ui, section: SettingsSection) {
    match section {
        SettingsSection::Vault => {
            super::vaults::settings_section(app, ui);
            super::sync::settings_section(app, ui);
            backup_section(app, ui);
            super::import::section(app, ui);
        }
        SettingsSection::Security => security_section(app, ui),
        SettingsSection::Devices => devices_section(app, ui),
        SettingsSection::Connect => super::connect::section(app, ui),
        SettingsSection::Bouncer => broker_section(app, ui),
        SettingsSection::Tools => {
            command_line_section(app, ui);
            super::browser_settings::section(app, ui);
            if cfg!(target_os = "macos") {
                super::autofill_provider::section(app, ui);
            }
        }
        SettingsSection::Keyboard => shortcuts_section(ui),
        SettingsSection::Updates => super::updates::section(app, ui),
    }
}

/// The status line of a section in the list of Settings: what the owner most likely
/// wants to know, in a few words.
pub(super) fn status_line(app: &DesktopApp, section: SettingsSection) -> String {
    match section {
        SettingsSection::Vault => {
            let Some(entry) = app.current_vault() else {
                return "No vault is open".to_owned();
            };
            if app.sync.offered {
                format!("{} · {}", entry.name, super::sync::method_words(app, entry))
            } else {
                entry.name.clone()
            }
        }
        SettingsSection::Security => {
            let touch_id = app
                .owner
                .unlock
                .setting
                .as_ref()
                .is_some_and(|setting| setting.method == UnlockMethod::TouchId);
            if touch_id {
                "Unlock with Touch ID".to_owned()
            } else {
                "Unlock with the passphrase".to_owned()
            }
        }
        SettingsSection::Devices => super::devices::status_line(app),
        SettingsSection::Connect => super::connect::status_line(app),
        SettingsSection::Bouncer => app.model_server.as_ref().map_or_else(
            || "Every run waits for you".to_owned(),
            |server| {
                let status = server.status();
                let words = model_server_words(&status).0;
                if status.remote {
                    format!("Brain: {words} · My server")
                } else {
                    format!("Brain: {words}")
                }
            },
        ),
        SettingsSection::Tools => {
            if super::cli_tools::installed() {
                "Command line installed".to_owned()
            } else {
                "Command line not installed".to_owned()
            }
        }
        SettingsSection::Keyboard => format!("{} shortcuts", SHORTCUTS.len()),
        SettingsSection::Updates => format!("Version {}", app.updates.build().label()),
    }
}

/// A row that shows more rows below it: "Show" and "Hide". The state stays in the
/// memory of egui.
fn shows_more(ui: &egui::Ui, key: &str) -> (egui::Id, bool) {
    let id = egui::Id::new(("apassy-settings-more", key));
    (
        id,
        ui.ctx()
            .data(|data| data.get_temp::<bool>(id))
            .unwrap_or(false),
    )
}

fn show_more_button(ui: &mut egui::Ui, id: egui::Id, open: bool, name: &str) {
    let label = if open { "Hide" } else { "Show" };
    let button = kit::small_button(ui, label, Style::Bordered);
    let spoken = format!("{label} {name}");
    ui.ctx()
        .accesskit_node_builder(button.id, |node| node.set_label(spoken));
    if button.clicked() {
        ui.ctx().data_mut(|data| data.insert_temp(id, !open));
    }
}

/// What the owner chose for the macOS notifications of this Mac.
#[derive(Debug, Clone, Copy)]
pub(super) enum NotifyAction {
    Allow,
    OpenSettings,
    Check,
}

/// Settings > Devices (plan S2–S3, unit N7): this Mac with its node on the tailnet and
/// its notifications, every device of every team, the add button, and the Wi-Fi Pairing
/// group ([`super::devices`]).
fn devices_section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    super::devices::section(app, ui);
}

/// The notification rows of the This Mac group. The buttons and the note show only
/// while they do not work (goal items N1 to N4).
pub(super) fn notification_rows(app: &DesktopApp, g: &mut rows::Group<'_>) -> Option<NotifyAction> {
    let mut notify_action = None;
    let Some(view) = app.owner.notifications.as_ref().map(|center| center.view()) else {
        // Linux has no notifier yet (the macOS one is a signed helper app).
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
        g.line_note(
            "Notifications",
            Some(rows::value(value)),
            Some(rows::note(note)),
            |_| {},
        );
        return None;
    };
    let channel = &view.channel;
    let words = if channel.can_deliver() {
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
    g.row(|ui| {
        rows::one_line(
            ui,
            rows::label_text("Notifications").into(),
            Some(rows::value(words)),
            |ui| {
                if channel.needs_permission()
                    && kit::small_button(ui, "Allow…", Style::Prominent)
                        .on_hover_text(
                            "macOS shows a prompt for \"Apassy\" at the top right of the screen. Select \"Allow\".",
                        )
                        .clicked()
                {
                    notify_action = Some(NotifyAction::Allow);
                }
                if channel.needs_settings()
                    && kit::small_button(ui, "Open System Settings…", Style::Bordered)
                        .on_hover_text(
                            "System Settings > Notifications > Apassy. Turn on \"Allow notifications\" and select \"Banners\".",
                        )
                        .clicked()
                {
                    notify_action = Some(NotifyAction::OpenSettings);
                }
                if !channel.can_deliver()
                    && kit::small_button(ui, "Check Again", Style::Bordered).clicked()
                {
                    notify_action = Some(NotifyAction::Check);
                }
            },
        );
        // What to do, only while notifications do not work.
        if !channel.can_deliver() {
            ui.add(egui::Label::new(rows::note(&channel.summary())).wrap());
        }
        if failed > 0 {
            ui.add(
                egui::Label::new(
                    kit::text(
                        format!(
                            "{failed} {} failed. Questions still wait in Decisions.",
                            if failed == 1 {
                                "notification"
                            } else {
                                "notifications"
                            }
                        ),
                        Font::Callout,
                    )
                    .color(Tone::Critical.text()),
                )
                .wrap(),
            );
        }
    });
    notify_action
}

/// Do what the owner chose in the notification rows.
pub(super) fn notify(app: &DesktopApp, action: NotifyAction) {
    let Some(center) = &app.owner.notifications else {
        return;
    };
    match action {
        // The notifier (Contents/Helpers/ApassyNotify.app, display name "Apassy") asks
        // macOS. After a denial, macOS shows no new prompt.
        NotifyAction::Allow => center.request_permission(),
        NotifyAction::OpenSettings => match notify::open_notification_settings() {
            Ok(()) => center.refresh_status(),
            Err(err) => center.report_problem(format!(
                "Apassy cannot open System Settings ({err}). Open System Settings > Notifications > Apassy."
            )),
        },
        NotifyAction::Check => center.refresh_status(),
    }
}

/// Settings > Security > Unlock: Touch ID, with how owner checks confirm in its note,
/// and the passphrase.
fn security_section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let mut change = false;
    let ctx = ui.ctx().clone();
    let setup_id = egui::Id::new("apassy-touch-id-setup");
    let mut setup = ctx
        .data(|data| data.get_temp::<bool>(setup_id))
        .unwrap_or(false);
    let mut action = None;
    rows::group(ui, Some("Unlock"), |g| {
        if cfg!(target_os = "linux") {
            g.note_row("Use your vault passphrase to unlock. Optional Secret Service storage can be enabled with apassy owner keyring-enable; other programs running as your user can read an unlocked keyring item.");
        } else {
            action = touch_id_rows(app, g, &mut setup);
        }
        g.line("Passphrase", None, |ui| {
            change = kit::small_button(ui, "Change passphrase…", Style::Bordered)
                .on_hover_text("Old backups still need the old passphrase.")
                .clicked();
        });
    });
    let policy = app.owner_ui.session.owner_window.policy();
    let mut selected = policy;
    rows::group(ui, Some("Owner checks"), |g| {
        g.field(
            if cfg!(target_os = "linux") {
                "How often to ask"
            } else {
                "How often to ask for Touch ID"
            },
            |ui| {
                let options: Vec<_> = crate::broker::approvals::OwnerFrequency::ALL
                    .into_iter()
                    .map(|value| (value, value.label().to_owned()))
                    .collect();
                ui.add_enabled_ui(
                    (app.owner.helper.is_some()
                        || (cfg!(target_os = "linux")
                            && app.owner.session.observation().lock_observed()))
                        && app.owner.frequency_read.is_none()
                        && app.owner.frequency_write.is_none(),
                    |ui| {
                        kit::picker(
                            ui,
                            "owner-check-frequency",
                            &mut selected,
                            &options,
                            policy.label(),
                            260.0,
                        )
                    },
                )
                .inner
            },
        );
        g.note_row(if cfg!(target_os = "linux") {
            crate::desktop::session_watch::owner_note(&app.owner.session.observation())
        } else {
            concat!("After you confirm with Touch ID or your passphrase, Apassy doesn't ask again for anything until this time is up. The window ends when your ", crate::computer!(), " locks or sleeps.").to_owned()
        });
    });
    if let Some(note) = &app.owner.frequency_note {
        rows::footnote(ui, note);
    }
    let lock_policy = app.auto_lock.policy;
    let mut lock_selected = lock_policy;
    rows::group(ui, Some("Vault locking"), |g| {
        g.field("Lock after inactivity", |ui| {
            let options: Vec<_> = crate::desktop::auto_lock::LockPolicy::ALL
                .into_iter()
                .map(|value| (value, value.label().to_owned()))
                .collect();
            ui.add_enabled_ui(app.auto_lock_storable() && !app.auto_lock.busy(), |ui| {
                kit::picker(
                    ui,
                    "auto-lock",
                    &mut lock_selected,
                    &options,
                    lock_policy.label(),
                    260.0,
                )
            })
            .inner
        });
        g.note_row(if cfg!(target_os = "linux") {
            crate::desktop::session_watch::lock_note(&app.owner.session.observation())
        } else {
            "Agents can't use your credentials while the vault is locked.".to_owned()
        });
    });
    if let Some(note) = &app.auto_lock.note {
        rows::footnote(ui, note);
    }
    if lock_selected != lock_policy {
        app.save_auto_lock(lock_selected, &ctx);
    }
    if selected != policy {
        app.ask_owner(
            crate::desktop::owner_check::OwnerRequest::ChangeOwnerFrequency {
                old: policy,
                new: selected,
            },
            Some(&ctx),
        );
    }
    ctx.data_mut(|data| data.insert_temp(setup_id, setup));
    match action {
        Some(TouchIdAction::Off) => app.start_touch_id_off(
            Some(&ctx),
            "Touch ID unlock is off. Apassy deleted the unlock key from the keychain.",
        ),
        Some(TouchIdAction::On) => app.start_touch_id_setup(&ctx),
        None => {}
    }
    if change {
        app.ui.sheet = Some(Sheet::ChangePassphrase);
    }
}

enum TouchIdAction {
    On,
    Off,
}

/// The Touch ID switch (goal items A2, A3). The passphrase stays the root key. "On"
/// first asks for the passphrase in a row below; "Off" acts at once. Its note says how
/// owner checks confirm, and why Touch ID unlock is not available.
fn touch_id_rows(
    app: &mut DesktopApp,
    g: &mut rows::Group<'_>,
    setup: &mut bool,
) -> Option<TouchIdAction> {
    let unlock = &app.owner.unlock;
    let busy = unlock.reading.is_some() || unlock.changing.is_some();
    let setting = unlock.setting.clone();
    let touch_id = setting
        .as_ref()
        .is_some_and(|setting| setting.method == UnlockMethod::TouchId);
    let can_set_up = setting
        .as_ref()
        .is_some_and(|setting| setting.method == UnlockMethod::Passphrase && setting.can_set_up);
    *setup &= can_set_up && !busy;
    let shown = touch_id || *setup;
    let mut on = shown;
    // Owner checks use Touch ID apart from the unlock setting.
    let checks_note = app.owner.touch_id_note();
    let checks = if checks_note.is_none() {
        "Owner checks use Touch ID."
    } else {
        "Owner checks use the passphrase."
    };
    let warning = setting.as_ref().and_then(|setting| setting.note.as_deref());
    let note = if busy {
        rows::note("Apassy is reading or changing the Touch ID unlock setting.")
    } else {
        match warning {
            // A source build: one line for both.
            Some(HELPER_MISSING_NOTE) if checks_note.is_some() => kit::text(
                "Touch ID works only in Apassy.app. Unlock and owner checks use the passphrase.",
                Font::Callout,
            )
            .color(Tone::Warning.text()),
            Some(warning) => {
                kit::text(format!("{warning} {checks}"), Font::Callout).color(Tone::Warning.text())
            }
            None => rows::note(checks),
        }
    };
    let note = Some(note);
    let value = touch_id.then(|| rows::value("The passphrase still works"));
    g.line_note("Touch ID", value, note, |ui| {
        ui.add_enabled_ui(!busy && (touch_id || can_set_up), |ui| {
            kit::toggle(ui, &mut on, "Touch ID unlock")
        });
    });
    let mut action = None;
    if on != shown {
        if touch_id {
            action = Some(TouchIdAction::Off);
        } else {
            *setup = on;
        }
    }
    if *setup {
        g.line_note(
            "Passphrase",
            None,
            Some(rows::note(
                "Touch ID setup, a restore, and recovery need the passphrase. A fingerprint change turns Touch ID unlock off.",
            )),
            |ui| {
                let ctx = ui.ctx().clone();
                if kit::small_button(ui, "Turn on", Style::Prominent).clicked() {
                    action = Some(TouchIdAction::On);
                }
                let field = ui
                    .scope(|ui| {
                        ui.set_max_width(200.0);
                        secure_input(
                            ui,
                            TOUCH_ID_SETUP_FIELD,
                            &mut app.owner.unlock.setup_passphrase,
                            PASSPHRASE_CAPACITY,
                            "Passphrase",
                        )
                    })
                    .inner;
                ctx.accesskit_node_builder(field.id, |node| {
                    node.set_label("Passphrase for Touch ID unlock");
                });
                if field.lost_focus() && ctx.input(|input| input.key_pressed(egui::Key::Enter)) {
                    action = Some(TouchIdAction::On);
                }
            },
        );
    }
    action
}

/// Settings > Vault > Backup.
fn backup_section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let mut open = None;
    rows::section(
        ui,
        Some("Backup"),
        Some("The vault locks after a backup."),
        |g| {
            g.line("Encrypted copy of the vault", None, |ui| {
                if kit::small_button(ui, "Back up now…", Style::Bordered)
                    .on_hover_text("The vault locks after the backup.")
                    .clicked()
                {
                    open = Some(Sheet::Backup);
                }
            });
            g.line("Restore from a backup", None, |ui| {
                if kit::small_button(ui, "Restore…", Style::Bordered)
                    .on_hover_text("Agents are revoked, and each credential waits for your review.")
                    .clicked()
                {
                    open = Some(Sheet::Restore);
                }
            });
        },
    );
    if open.is_some() {
        app.ui.sheet = open;
    }
}

/// The keyboard shortcuts of the window, with the modifier names of the platform.
const SHORTCUTS: &[(&str, &str)] = &[
    (
        concat!(crate::shortcut!("1"), " to ", crate::shortcut!("5")),
        "All credentials, Overview, Decisions, Agents, Logs",
    ),
    (crate::shortcut!(","), "Settings"),
    (crate::back_shortcut!(), "Back to the list"),
    (crate::shortcut!("N"), "New credential"),
    (crate::shortcut!("F"), "Search credentials"),
    (crate::shortcut!("L"), "Lock the vault"),
    (crate::sidebar_shortcut!(), "Hide or show the sidebar"),
    (
        concat!("Return, ", crate::shortcut!("S")),
        "The default action of the open sheet",
    ),
    (
        crate::shortcut_shift!("H"),
        "Show or hide the secret values",
    ),
    #[cfg(target_os = "linux")]
    (crate::shortcut!("W"), "Close the window"),
    #[cfg(target_os = "linux")]
    (crate::shortcut!("Q"), "Quit Apassy"),
    (
        concat!("Tab, ", crate::shift_key!(), "Tab"),
        "Next or previous control",
    ),
    ("← → ↑ ↓", "Nearest control"),
    ("Space", "Press the control, or the next option"),
    ("← → on a picker", "Previous or next option"),
    (
        "Page Up, Page Down, Home, End",
        "Scroll the page or the sheet",
    ),
    ("Esc", "Close the sheet, a menu, or an error"),
];

/// Settings > Keyboard: each shortcut beside its command.
fn shortcuts_section(ui: &mut egui::Ui) {
    rows::group(ui, Some("Keyboard shortcuts"), |g| {
        for &(keys, action) in SHORTCUTS {
            g.line(
                action,
                Some(kit::text(keys, Font::Mono).color(kit::palette().secondary)),
                |_| {},
            );
        }
        // macOS only: its app menu owns ⌘H. Linux has no such menu.
        #[cfg(not(target_os = "linux"))]
        g.note_row("⌘H stays the macOS shortcut for \"Hide Apassy\", so showing values uses ⌘⇧H.");
    });
}

/// The hover text and the description of the "Today" row of Settings › Bouncer: what
/// "failed" counts.
pub(crate) const TODAY_FAILED_HELP: &str = "Failed: bouncer brain or readiness errors, or questions left unanswered. These can also count as asked.";

/// "Today" in Settings › Bouncer, label and value as the rows beside it: what the
/// bouncer allowed, what asked you, and what failed today. What "failed" counts is the
/// hover text and the description of the value, which VoiceOver reads as one phrase
/// with its label. `None`: the counts cannot be read.
fn today_row(g: &mut rows::Group<'_>, counts: Option<crate::vault::BouncerCounts>) {
    match counts {
        Some(counts) => {
            let value = format!(
                "{} allowed · {} asked you · {} failed",
                counts.by_model, counts.asked, counts.failed
            );
            let spoken = format!("Today: {value}");
            g.row(|ui| {
                rows::one_line(ui, rows::label_text("Today").into(), None, |ui| {
                    let painted = ui.add(egui::Label::new(rows::value(value.as_str())).truncate());
                    ui.ctx().accesskit_node_builder(painted.id, |node| {
                        node.set_label(spoken.as_str());
                        node.set_description(TODAY_FAILED_HELP);
                    });
                    painted.on_hover_text(TODAY_FAILED_HELP);
                });
            });
        }
        None => g.tone_row(
            "Today's bouncer counts are unavailable.",
            Tone::Warning.text(),
        ),
    }
}

/// The key of "Why it asked" in [`shows_more`].
const REASONS_KEY: &str = "bouncer-reasons";

/// "Why it asked" · "Show" in Settings › Bouncer, only when a question was asked since
/// Apassy started; open, the counts since then and the most common reasons. `more` is
/// [`shows_more`] of [`REASONS_KEY`].
fn reason_rows(
    g: &mut rows::Group<'_>,
    routes: &crate::broker::route_diagnostics::Counters,
    (id, open): (egui::Id, bool),
) {
    let reasons = routes.top_reasons();
    if reasons.is_empty() {
        return;
    }
    g.line("Why it asked", None, |ui| {
        show_more_button(ui, id, open, "why the bouncer asked");
    });
    if open {
        g.note_row(routes.summary());
        for (reason, count) in reasons {
            g.line(
                reason.headline(),
                Some(kit::text(count.to_string(), Font::Body)),
                |_| {},
            );
        }
    }
}

/// UTC bounds of the owner's calendar day. Resolve both boundaries in the system
/// timezone: subtracting today's offset or adding 24 hours fails on DST days.
pub(crate) fn local_day_bounds(now: u64) -> Option<(u64, u64)> {
    local_day_bounds_with(now, |at| time::UtcOffset::local_offset_at(at).ok())
}

fn local_day_bounds_with(
    now: u64,
    offset_at: impl Fn(time::OffsetDateTime) -> Option<time::UtcOffset>,
) -> Option<(u64, u64)> {
    let now = time::OffsetDateTime::from_unix_timestamp(now.try_into().ok()?).ok()?;
    let date = now.to_offset(offset_at(now)?).date();
    let boundary = |date: time::Date| -> Option<u64> {
        let nominal = date.midnight().assume_utc().unix_timestamp();
        let (mut low, mut high) = (nominal - 172_800, nominal + 172_800);
        // Search calendar dates rather than assuming that local midnight exists
        // or has the same UTC offset as noon (some zones change at midnight).
        while low < high {
            let mid = low + (high - low) / 2;
            let at = time::OffsetDateTime::from_unix_timestamp(mid).ok()?;
            if at.to_offset(offset_at(at)?).date() < date {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        low.try_into().ok()
    };
    Some((boundary(date)?, boundary(date.next_day()?)?))
}

/// Settings > Bouncer: the model server (ADR 0024) in one row with its state and its
/// action, how it starts, a broker that does not take agent requests, and calibration
/// and learning.
fn broker_section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let server = app.model_server.clone();
    let status = server.as_ref().map(|server| server.status());
    let mut action = None;
    let mut runs_on = None;
    let routes = crate::broker::route_diagnostics::snapshot();
    // Why the bouncer asked since Apassy started: a look back, behind "Show".
    let reasons_more = shows_more(ui, REASONS_KEY);
    rows::group(ui, Some("Bouncer brain"), |g| {
        // Who runs the bouncer brain (ADR 0035, plan 0035 J1), above its state.
        runs_on = crate::desktop::brain_hosting_ui::runs_on_rows(app, g);
        if let Some(status) = &status {
            action = model_server_rows(g, status);
        }
        broker_rows(app, g);
        // With a model server, the "Bouncer brain" row says whether the brain is ready
        // ("Ready" only after a successful inference warm-up). Without one, this row
        // says that it is not.
        if status.is_none() {
            g.line(
                "Bouncer",
                Some(kit::text("Brain not ready", Font::Body)),
                |_| {},
            );
        }
        reason_rows(g, &routes, reasons_more);
        let shared = app.owner_ui.session.shared_vault();
        let guard = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(vault) = guard.as_ref().filter(|vault| !vault.is_locked()) {
            let counts = local_day_bounds(crate::broker::learning::now())
                .and_then(|(start, end)| vault.bouncer_counts(start, end).ok());
            today_row(g, counts);
        }
    });
    if let Some(choice) = runs_on {
        let ctx = ui.ctx().clone();
        crate::desktop::brain_hosting_ui::apply(app, choice, Some(&ctx));
    }
    crate::desktop::learning_ui::settings_panel(app, ui);
    let Some(server) = server else {
        return;
    };
    // The supervisor changes its state on its own thread. The page reads it each frame.
    let starting = status.as_ref().is_some_and(|status| {
        matches!(status.state, ServerState::Starting { .. })
            || matches!(status.install, InstallState::Installing { .. })
    });
    ui.ctx().request_repaint_after(if starting {
        std::time::Duration::from_millis(500)
    } else {
        std::time::Duration::from_secs(5)
    });
    match action {
        Some(ModelAction::Copy(text)) => {
            ui.ctx().copy_text(text);
            app.set_ok("The commands are copied. Paste them in Terminal.");
        }
        Some(action) => apply_model_action(app, &server, action),
        None => {}
    }
}

/// Run what the owner chose in the rows of the model server. `Copy` is the window's own:
/// it puts the text on its pasteboard.
pub(crate) fn apply_model_action(
    app: &mut DesktopApp,
    server: &std::sync::Arc<crate::broker::model_server::ModelServer>,
    action: ModelAction,
) {
    match action {
        ModelAction::Settings(settings) => {
            let off = settings.start == StartMode::Off;
            match server.set_settings(settings) {
                Ok(()) if off => app.set_note("The bouncer brain is off. Every run waits for you."),
                Ok(()) => {}
                Err(err) => app.set_err(format!("Apassy cannot save the bouncer setting: {err}")),
            }
        }
        ModelAction::Start => server.start_now(),
        ModelAction::Stop => server.stop(),
        ModelAction::Install => {
            if let Err(err) = server.install() {
                app.set_err(err);
            }
        }
        ModelAction::CancelInstall => {
            server.cancel_install();
            app.set_note("The install stopped. \"Install…\" starts it again.");
        }
        ModelAction::OpenLog(log) => {
            if !log.is_file() {
                app.set_note(
                    "There is no log yet. Apassy writes it when it starts the bouncer brain.",
                );
            } else if let Err(err) = open_file(&log) {
                app.set_err(format!("Apassy cannot open {} ({err}).", log.display()));
            }
        }
        ModelAction::Copy(_) => {}
    }
}

/// The broker, only when something is wrong: it failed to start, or it has no address
/// of the bouncer. A broker that accepts agent requests needs no row.
fn broker_rows(app: &DesktopApp, g: &mut rows::Group<'_>) {
    if let Some((text, tone)) = broker_warning(app) {
        g.tone_row(text, tone.text());
    }
}

/// The words of [`broker_rows`] and their tone. `None`: the broker takes agent requests.
pub(crate) fn broker_warning(app: &DesktopApp) -> Option<(String, Tone)> {
    match &app.broker {
        BrokerState::Running(handle) if handle.bouncer_url().is_none() => Some((
            "Apassy has no address for the bouncer brain. Every run waits for you.".to_owned(),
            Tone::Warning,
        )),
        BrokerState::Failed(message) => Some((
            format!("The broker does not take agent requests. {message}"),
            Tone::Critical,
        )),
        BrokerState::Running(_) | BrokerState::NotStarted => None,
    }
}

/// What the owner chose in the rows of the model server.
pub(crate) enum ModelAction {
    Settings(BouncerSettings),
    Start,
    Stop,
    OpenLog(PathBuf),
    Install,
    CancelInstall,
    /// Commands for Terminal, to the pasteboard. They hold no secret.
    Copy(String),
}
/// The state in words, its tone, and a note.
pub(crate) fn model_server_words(status: &Status) -> (String, Tone, Option<String>) {
    let url = &status.url;
    let zero_shot = status.settings.start.managed()
        && status
            .preflight
            .as_ref()
            .is_ok_and(|ready| ready.checkpoint.is_none());
    let model_note = |model: &Option<String>| {
        let mut note = model
            .as_ref()
            .map_or_else(String::new, |model| format!("Brain: {model}."));
        if zero_shot {
            if !note.is_empty() {
                note.push(' ');
            }
            note.push_str("Zero-shot model: there is no apassy-base-v1 checkpoint.");
        }
        (!note.is_empty()).then_some(note)
    };
    if status.remote
        && let ServerState::External { up, model } = &status.state
    {
        return remote_server_words(*up, model.as_deref());
    }
    match &status.state {
        ServerState::Off => (
            "Off".to_owned(),
            Tone::Warning,
            Some("Apassy asks no bouncer brain. Every run waits for you.".to_owned()),
        ),
        ServerState::External { up: None, .. } => (
            "Checking".to_owned(),
            Tone::Neutral,
            Some(format!(
                "Apassy does not start or stop the bouncer brain. It asks {url}."
            )),
        ),
        ServerState::External {
            up: Some(true),
            model,
        } => (
            "Ready".to_owned(),
            Tone::Good,
            Some(model.as_ref().map_or_else(
                || format!("The bouncer brain at {url} answers."),
                |model| format!("Brain: {model} at {url}."),
            )),
        ),
        ServerState::External {
            up: Some(false), ..
        } => (
            "Not running".to_owned(),
            Tone::Warning,
            Some(format!(
                "Nothing answers at {url}. Until it answers, every run waits for you."
            )),
        ),
        // A start would fail: say so here, not "the next run starts it". The note
        // under the rows names what is missing.
        ServerState::Stopped if status.settings.start.managed() && status.preflight.is_err() => (
            "Cannot start".to_owned(),
            Tone::Warning,
            Some(
                "Something that the bouncer brain needs is missing. Until then, every run waits for you."
                    .to_owned(),
            ),
        ),
        ServerState::Stopped => (
            "Not running".to_owned(),
            Tone::Neutral,
            Some(if status.settings.start == StartMode::WhenNeeded {
                "The next run that needs the bouncer brain starts it.".to_owned()
            } else {
                "Until it runs, every run waits for you.".to_owned()
            }),
        ),
        // The base weights are not in the Hugging Face cache, so this start downloads
        // them (about 800 MB).
        ServerState::Starting { .. } if !status.weights_cached => (
            "Starting (downloading the model weights, first start only)".to_owned(),
            Tone::Neutral,
            Some(
                "The bouncer brain downloads the Laya base weights from Hugging Face. This can take several minutes. Until it answers, every run waits for you."
                    .to_owned(),
            ),
        ),
        ServerState::Starting { since } => (
            format!("Starting ({} s)", since.elapsed().as_secs()),
            Tone::Neutral,
            Some("The first start loads the bouncer brain. This can take a minute.".to_owned()),
        ),
        ServerState::Running { model, outside } => (
            "Ready".to_owned(),
            Tone::Good,
            if *outside {
                Some(format!("Started outside Apassy. {}", model_note(model).unwrap_or_default()))
            } else {
                model_note(model)
            },
        ),
        // The server runs, but with the key of another start of Apassy.
        ServerState::Failed {
            problem: problem @ Problem::KeyRefused { .. },
            ..
        } => (
            "Not ready".to_owned(),
            Tone::Warning,
            Some(format!("{} Every run waits for you.", problem.text())),
        ),
        ServerState::Failed { problem, .. } => (
            "Not running".to_owned(),
            Tone::Warning,
            Some(format!(
                "{} Until it runs, every run waits for you.",
                problem.text()
            )),
        ),
    }
}

/// The note of the "Bouncer brain" row while the owner's server does not answer (ADR
/// 0035 section 3: no answer is never an allowance, and there is no silent fallback).
pub(super) const REMOTE_DOWN: &str =
    "Your server does not answer. Until it answers, every run waits for you.";

/// The state of a remote bouncer brain host (ADR 0035) in words, its tone and a note.
/// The note names neither the address nor the token: the "Runs on" row names the host.
pub(super) fn remote_server_words(
    up: Option<bool>,
    model: Option<&str>,
) -> (String, Tone, Option<String>) {
    match up {
        None => (
            "Checking".to_owned(),
            Tone::Neutral,
            Some("Apassy checks your server.".to_owned()),
        ),
        Some(true) => (
            "Ready".to_owned(),
            Tone::Good,
            Some(model.map_or_else(
                || "Your server answers.".to_owned(),
                |model| format!("Brain: {model} on your server."),
            )),
        ),
        Some(false) => (
            "Not running".to_owned(),
            Tone::Warning,
            Some(REMOTE_DOWN.to_owned()),
        ),
    }
}

/// The install commands of `docs/operations/bouncer.md` section 1, with the paths of
/// this Mac. The menu of the "Bouncer brain" row copies them.
pub(super) fn install_commands(status: &Status) -> String {
    let dir = shell_word(&status.laya_dir.to_string_lossy());
    let mut commands =
        format!("D={dir}\nmkdir -p \"$D\" && chmod 700 \"$(dirname \"$D\")\" && cd \"$D\"");
    // The same `uv venv` as "Install the bouncer brain": none with a Python, `--clear` for a
    // `.venv` without one.
    if let Some(args) = status.venv_args {
        commands.push_str("\nuv ");
        commands.push_str(&args.join(" "));
    }
    commands.push_str("\nuv pip install --python .venv/bin/python \"laya[serve]==0.3.20\"");
    if let Some(tools) = &status.script_dir {
        let requirements = tools.join("requirements.txt");
        commands.push_str(&format!(
            "\nuv pip install --python .venv/bin/python -r {}",
            shell_word(&requirements.to_string_lossy())
        ));
        // The base weights, as the last step of "Install the bouncer brain".
        commands.push('\n');
        commands.push_str(&fetch_command(tools));
    }
    commands
}

/// The command that downloads the base weights, in the Laya folder. `-B`: no
/// `__pycache__` in the app bundle, so its code signature stays valid.
fn fetch_command(tools: &std::path::Path) -> String {
    format!(
        ".venv/bin/python -B {}",
        shell_word(&tools.join(FETCH_SCRIPT).to_string_lossy())
    )
}

/// The "Bouncer brain" row, how the bouncer brain starts, and the notes of an install or a problem.
fn model_server_rows(g: &mut rows::Group<'_>, status: &Status) -> Option<ModelAction> {
    let mut action = None;
    let current = status.settings.start;
    let (words, tone, status_note) = model_server_words(status);
    // A server of the owner runs the brain: the install is about this Mac.
    let install = if status.remote {
        InstallOffer::default()
    } else {
        install_offer(status)
    };
    let note = install.note.clone().or(status_note);
    let active = matches!(
        status.state,
        ServerState::Starting { .. } | ServerState::Running { .. }
    );
    g.line_note(
        "Bouncer brain",
        Some(kit::text(words, Font::Body).color(tone.text())),
        note.as_deref().map(rows::note),
        |ui| {
            // The rare actions: the logs and the Terminal commands.
            let more = kit::icon_button(ui, Icon::More, "More bouncer actions", kit::Size::Small);
            egui::Popup::menu(&more).show(|ui| {
                ui.set_min_width(220.0);
                if ui
                    .selectable_label(false, "Open log")
                    .on_hover_text(status.log.display().to_string())
                    .clicked()
                {
                    action = Some(ModelAction::OpenLog(status.log.clone()));
                }
                if ui
                    .selectable_label(false, "Open install log")
                    .on_hover_text(status.install_log.display().to_string())
                    .clicked()
                {
                    action = Some(ModelAction::OpenLog(status.install_log.clone()));
                }
                if let Some((label, commands)) = &install.commands
                    && ui.selectable_label(false, *label).clicked()
                {
                    action = Some(ModelAction::Copy(commands.clone()));
                }
            });
            if install.installing {
                if kit::small_button(ui, "Cancel install", Style::Bordered).clicked() {
                    action = Some(ModelAction::CancelInstall);
                }
            } else if let Some(hover) = &install.button {
                if kit::small_button(ui, "Install…", Style::Prominent)
                    .on_hover_text(hover)
                    .clicked()
                {
                    action = Some(ModelAction::Install);
                }
            } else if current.managed() && !status.remote {
                // A start would fail while the preflight fails, so there is no
                // "Start now". The note names what is missing.
                if status.owned {
                    if kit::small_button(ui, "Stop", Style::Bordered).clicked() {
                        action = Some(ModelAction::Stop);
                    }
                } else if !active
                    && status.preflight.is_ok()
                    && kit::small_button(ui, "Start now", Style::Prominent).clicked()
                {
                    action = Some(ModelAction::Start);
                }
            }
        },
    );
    for (text, tone) in &install.warnings {
        g.tone_row(text, tone.text());
    }
    if status.url_from_env {
        g.note_row("APASSY_BOUNCER_URL sets the address. It wins over the setting.");
    }
    if status.remote {
        // The start rows are about a server on this Mac; they return with This Mac.
        if let Some(next) = launch_agent_rows(g, status) {
            action = Some(next);
        }
        return action;
    }
    g.field("Start the bouncer brain", |ui| {
        let mut mode = current;
        let options: Vec<(StartMode, String)> = StartMode::ALL
            .iter()
            .map(|mode| (*mode, mode.label().to_owned()))
            .collect();
        let response = kit::picker(
            ui,
            "bouncer-start",
            &mut mode,
            &options,
            current.label(),
            200.0,
        );
        if mode != current {
            action = Some(ModelAction::Settings(BouncerSettings {
                start: mode,
                ..status.settings.clone()
            }));
        }
        response
    });
    if current == StartMode::WhenNeeded {
        let minutes = status.settings.idle_minutes;
        g.field("Stop after", |ui| {
            let mut chosen = minutes;
            let options: Vec<(u32, String)> = IDLE_CHOICES
                .iter()
                .map(|minutes| (*minutes, format!("{minutes} minutes without a run")))
                .collect();
            let label = format!("{minutes} minutes without a run");
            let response = kit::picker(ui, "bouncer-idle", &mut chosen, &options, label, 200.0);
            if chosen != minutes {
                action = Some(ModelAction::Settings(BouncerSettings {
                    idle_minutes: chosen,
                    ..status.settings.clone()
                }));
            }
            response
        });
    }
    if let Some(next) = launch_agent_rows(g, status) {
        action = Some(next);
    }
    action
}

/// What the "Bouncer brain" row offers for the install of the Laya environment.
#[derive(Default)]
pub(crate) struct InstallOffer {
    /// The install runs: "Cancel install".
    pub(crate) installing: bool,
    /// "Install…" with its hover text.
    pub(crate) button: Option<String>,
    /// The short note of the row, in place of the note of the state.
    pub(crate) note: Option<String>,
    /// The Terminal commands in the menu of the row: its label and the commands.
    pub(crate) commands: Option<(&'static str, String)>,
    /// Rows in a status color: a failed install, or a missing `uv`.
    pub(crate) warnings: Vec<(String, Tone)>,
}

/// The install of the Laya environment: its progress, its result, and, in a managed mode
/// with a missing environment, "Install…" with a short note. The commands for Terminal
/// are in the menu of the row.
pub(crate) fn install_offer(status: &Status) -> InstallOffer {
    let mut offer = InstallOffer::default();
    match &status.install {
        InstallState::Installing {
            step,
            of,
            label,
            since,
        } => {
            let seconds = since.elapsed().as_secs();
            let progress = if *of == 0 {
                format!("Installing the bouncer brain: preparing ({seconds} s).")
            } else {
                format!("Installing the bouncer brain: step {step} of {of}, {label} ({seconds} s).")
            };
            let what = if *label == FETCH_LABEL {
                "It downloads the Laya base weights (about 800 MB)."
            } else {
                "uv downloads Python packages."
            };
            offer.installing = true;
            offer.note = Some(format!("{progress} {what} This can take several minutes."));
            return offer;
        }
        InstallState::Failed { reason, .. } => {
            offer
                .warnings
                .push((format!("The install failed. {reason}"), Tone::Warning));
        }
        InstallState::Done if status.venv_ready => {
            offer.note = Some(format!(
                "The bouncer brain is installed in {}.",
                status.laya_dir.display()
            ));
        }
        InstallState::Done | InstallState::Idle => {}
    }
    let problem = status
        .preflight
        .as_ref()
        .err()
        .filter(|problem| matches!(problem, Problem::NoScript | Problem::NoVenv { .. }));
    // Only the download of the weights failed: the server can start and downloads
    // them, and "Install…" tries the download again.
    let weights_retry = problem.is_none()
        && status.venv_ready
        && !status.weights_cached
        && matches!(status.install, InstallState::Failed { .. });
    if !status.settings.start.managed()
        || (problem.is_none() && status.venv_ready && !weights_retry)
    {
        return offer;
    }
    if weights_retry {
        offer.note = Some(
            "The model weights are not in the cache yet. The first start of the model server downloads the weights."
                .to_owned(),
        );
        match &status.uv {
            Some(_) => offer.button = Some("Download the model weights again".to_owned()),
            None => offer.warnings.push((UV_MISSING.to_owned(), Tone::Warning)),
        }
        if let Some(tools) = &status.script_dir {
            let command = format!(
                "cd {} && {}",
                shell_word(&status.laya_dir.to_string_lossy()),
                fetch_command(tools)
            );
            offer.commands = Some(("Copy the download command", command));
        }
        return offer;
    }
    let mut note = String::new();
    match problem {
        Some(Problem::NoScript) => note.push_str(
            "Apassy cannot find the start script tools/basemodel/start.sh. Build the app with scripts/build-app.sh. ",
        ),
        Some(_) => note.push_str("The Laya environment is missing. "),
        None => {}
    }
    if !status.venv_ready {
        match &status.uv {
            Some(uv) => {
                offer.button = Some(format!(
                    "Install the Laya environment in {} with {}. It downloads Python packages and can take several minutes.",
                    status.laya_dir.display(),
                    uv.display()
                ));
            }
            None => offer.warnings.push((UV_MISSING.to_owned(), Tone::Warning)),
        }
        offer.commands = Some(("Copy the install commands", install_commands(status)));
    }
    note.push_str("Until then, every run waits for you.");
    offer.note = Some(note);
    offer
}

/// A row for each LaunchAgent that runs `start.sh` with a missing model, or in a mode
/// where Apassy starts the server itself, with the commands that remove it. Apassy never
/// changes the LaunchAgent.
fn launch_agent_rows(g: &mut rows::Group<'_>, status: &Status) -> Option<ModelAction> {
    let mut action = None;
    for agent in &status.launch_agents {
        let Some(conflict) = agent.conflict(status.settings.start) else {
            continue;
        };
        let text = launch_agent_text(&agent.label, &conflict);
        g.line_note(
            "LaunchAgent",
            None,
            Some(kit::text(text, Font::Callout).color(Tone::Warning.text())),
            |ui| {
                if kit::small_button(ui, "Copy remove commands", Style::Bordered)
                    .on_hover_text("Apassy does not change the LaunchAgent. Paste the commands in Terminal to remove it.")
                    .clicked()
                {
                    action = Some(ModelAction::Copy(agent.remove_commands()));
                }
            },
        );
    }
    action
}

/// Why a LaunchAgent of the bouncer brain is in the way (`label` is its label).
pub(crate) fn launch_agent_text(label: &str, conflict: &AgentConflict) -> String {
    match conflict {
        AgentConflict::MissingModel(model) => format!(
            "The LaunchAgent {label} starts the bouncer brain with APASSY_BASE_MODEL {}. That file does not exist, so the start fails.",
            model.display()
        ),
        AgentConflict::Mode(mode) => format!(
            "The LaunchAgent {label} also starts the bouncer brain. With \"{}\", Apassy starts and stops the bouncer brain itself.",
            mode.label()
        ),
    }
}

/// Settings > Tools > Command line (ADR 0017): the install, the open sessions with "End
/// all", and a socket that failed.
fn command_line_section(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let open = app.cli_sessions_open();
    let row = super::cli_tools::place().row();
    let mut end = false;
    let mut install = false;
    rows::section(ui, Some("Command line"), Some(row.footer), |g| {
        g.line("apassy", Some(rows::value(row.value)), |ui| {
            if row.install {
                install = kit::small_button(ui, "Install tools…", Style::Bordered)
                    .on_hover_text(
                        "Install links in ~/.local/bin. Existing commands are not replaced.",
                    )
                    .clicked();
            }
        });
        if open > 0 {
            let sessions = if open == 1 {
                "1 session open".to_owned()
            } else {
                format!("{open} sessions open")
            };
            g.line("Sessions", Some(rows::value(sessions)), |ui| {
                end = kit::small_button(ui, "End all", Style::Bordered)
                    .on_hover_text("End all sessions")
                    .clicked();
            });
        }
        if app.cli.socket_path().is_none()
            && let Some(problem) = app.cli.problem.as_deref()
        {
            g.tone_row(problem, Tone::Critical.text());
        }
    });
    let mut repair = None;
    rows::group_label_with_help(
        ui,
        "Agent host health",
        &[
            "Configuration is inspected locally.",
            "A first request and hook trust still need verification.",
        ],
    );
    let dirs = app
        .ui
        .host_dirs
        .clone()
        .unwrap_or_else(super::agent_onboarding::HostDirs::from_env);
    rows::group_box(ui, |g| {
        for host in [
            super::agent_setup::Host::Claude,
            super::agent_setup::Host::Codex,
        ] {
            let health = super::agent_onboarding::host_health(&dirs, host);
            // The button names the host for VoiceOver: "Repair Claude Code…".
            let spoken = health
                .action
                .map(|action| format!("{} {}…", action.trim_end_matches('…'), host.name()));
            let buttons: Vec<(&str, &str, Style)> = match (health.action, spoken.as_deref()) {
                (Some(label), Some(spoken)) => vec![(label, spoken, Style::Bordered)],
                _ => Vec::new(),
            };
            let text = rows::label_text(&format!("{}: {}", host.name(), health.status));
            // The facts of the check are the hover text and the description of the row.
            let pressed = g.row(|ui| {
                rows::text_buttons_detailed(ui, text, Some(health.details.as_str()), &buttons)
            });
            if pressed.is_some() {
                repair = Some((host, health.action == Some("Repair…")));
            }
        }
    });
    if let Some((host, broken)) = repair {
        if broken {
            super::agent_onboarding::repair_host(app, ui.ctx(), host);
        } else {
            super::agent_onboarding::open_for(app, host);
        }
    }
    if install {
        match super::cli_tools::install() {
            Ok(()) => app.set_ok(
                "CLI tools are installed in ~/.local/bin. Add it to PATH, then run eval \"$(apassy login)\" in Terminal.",
            ),
            Err(error) => app.set_err(error),
        }
    }
    if end {
        app.end_cli_sessions();
        app.set_ok("Every command-line session ended.");
    }
}

/// Open a file in its app with `/usr/bin/open`. A thread waits for `open`, so no
/// finished process stays.
fn open_file(path: &std::path::Path) -> std::io::Result<()> {
    let mut child = std::process::Command::new("/usr/bin/open")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

// ---- Sheets. ----

/// Change the master passphrase (goal item V5). The new passphrase is typed two times.
pub(super) fn passphrase_sheet(app: &mut DesktopApp, ctx: &egui::Context) -> bool {
    let mut change = false;
    let mut cancel = false;
    let response = kit::sheet(ctx, "change-passphrase", 500.0, |ui| {
        passphrase_form(app, ui);
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                change = kit::button(ui, "Change passphrase", Style::Prominent)
                    .on_hover_text(crate::shortcut!("S"))
                    .clicked();
                cancel = kit::button(ui, "Cancel", Style::Bordered).clicked();
            },
        );
    });
    change |= super::save_pressed(app, ctx);
    if change {
        change_passphrase(app, ctx);
    }
    if cancel {
        close_sheet(app, ctx);
    }
    response.escape
}

pub(super) fn passphrase_form(app: &mut DesktopApp, ui: &mut egui::Ui) {
    kit::sheet_title(
        ui,
        "Change passphrase",
        Some(
            "Apassy encrypts the vault file again with the new passphrase and keeps the SQLCipher key settings. Old backups still need the old passphrase. Agent runs that wait for you end.",
        ),
    );
    kit::section(
        ui,
        None,
        Some("The new passphrase needs 12 or more characters. Type it two times."),
        |s| {
            let fields = [
                (
                    CHANGE_FIELDS[0],
                    "Current passphrase",
                    &mut app.owner_ui.passphrase_current,
                ),
                (
                    CHANGE_FIELDS[1],
                    "New passphrase",
                    &mut app.owner_ui.passphrase_new,
                ),
                (
                    CHANGE_FIELDS[2],
                    "Repeat the new one",
                    &mut app.owner_ui.passphrase_repeat,
                ),
            ];
            for (salt, label, value) in fields {
                s.field(label, |ui| {
                    secure_input(ui, salt, value, PASSPHRASE_CAPACITY, "")
                });
            }
        },
    );
}

fn change_passphrase(app: &mut DesktopApp, ctx: &egui::Context) {
    let current = Ephemeral::take(&mut app.owner_ui.passphrase_current);
    let new = Ephemeral::take(&mut app.owner_ui.passphrase_new);
    let repeat = Ephemeral::take(&mut app.owner_ui.passphrase_repeat);
    for field in CHANGE_FIELDS {
        forget_secret_field(ctx, field);
    }
    let result =
        app.owner_ui
            .session
            .change_passphrase(current.expose(), new.expose(), repeat.expose());
    drop((current, new, repeat));
    if app
        .apply(
            result,
            "The passphrase is changed. Unlock with the new passphrase from now on. Old backups still need the old passphrase.",
        )
        .is_some()
    {
        // The Touch ID unlock key holds the old passphrase (goal item A3).
        app.after_passphrase_change(ctx);
        app.ui.sheet = None;
    }
    app.end_waiting_runs();
}

pub(super) fn backup_sheet(app: &mut DesktopApp, ctx: &egui::Context) -> bool {
    let mut backup = false;
    let mut cancel = false;
    let response = kit::sheet(ctx, "backup", 500.0, |ui| {
        kit::sheet_title(
            ui,
            "Back up the vault",
            Some(
                "Apassy writes an encrypted copy. A restore needs the passphrase that the vault has now. The vault locks after the backup.",
            ),
        );
        kit::section(
            ui,
            None,
            Some("Keep the backup in a safe place, for example on an external disk."),
            |s| {
                let field = s.field("Backup file", |ui| {
                    super::files::path_input(
                        ui,
                        &mut app.files,
                        &mut app.owner_ui.backup_path,
                        "vault-backup-path",
                        start::BACKUP_EXAMPLE,
                        super::files::DialogKind::SaveBackup,
                    )
                });
                backup = field.lost_focus()
                    && field.ctx.input(|input| input.key_pressed(egui::Key::Enter));
            },
        );
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                backup |= kit::button(ui, "Back up", Style::Prominent)
                    .on_hover_text(crate::shortcut!("S"))
                    .clicked();
                cancel = kit::button(ui, "Cancel", Style::Bordered).clicked();
            },
        );
    });
    backup |= super::save_pressed(app, ctx);
    if backup {
        let path = PathBuf::from(app.owner_ui.backup_path.trim());
        app.ui.sheet = None;
        app.ask_owner(
            crate::desktop::owner_check::OwnerRequest::BackupVault { path },
            Some(ctx),
        );
    }
    if cancel {
        close_sheet(app, ctx);
    }
    response.escape
}

pub(super) fn restore_sheet(app: &mut DesktopApp, ctx: &egui::Context) -> bool {
    let mut restore = false;
    let mut cancel = false;
    let response = kit::sheet(ctx, "restore", 520.0, |ui| {
        kit::sheet_title(
            ui,
            "Restore from a backup",
            Some(
                "Apassy copies the backup to a new vault file and opens it locked. Agents are revoked, and each credential waits for your review before agents can use it.",
            ),
        );
        restore = start::restore_form(app, ui);
        kit::sheet_buttons(
            ui,
            |_| {},
            |ui| {
                restore |= kit::button(ui, "Restore", Style::Prominent)
                    .on_hover_text(crate::shortcut!("S"))
                    .clicked();
                cancel = kit::button(ui, "Cancel", Style::Bordered).clicked();
            },
        );
    });
    restore |= super::save_pressed(app, ctx);
    if restore {
        start::restore_now(app, Some(ctx));
    }
    if cancel {
        close_sheet(app, ctx);
    }
    response.escape
}
