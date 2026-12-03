//! The window frame (ADR 0026 §1): the sidebar, the list column, the detail column, and
//! the sheets. A wide place (Overview, Agents, Logs: `Place::is_wide`) has one pane after
//! the sidebar instead of the list and the detail ([`wide_pane`]).

use eframe::egui::{self, Frame, Margin};

use super::Sheet;
#[cfg(not(feature = "vault"))]
use super::close_sheet;
use super::columns::{Columns, SidebarMode};
use super::kit;
#[cfg(feature = "vault")]
use super::kit::{Style, Tone};
use crate::desktop::{DesktopApp, Place};

#[cfg(feature = "vault")]
pub(super) type Pending = Vec<crate::broker::approvals::PendingRun>;
#[cfg(not(feature = "vault"))]
pub(super) type Pending = ();

pub(super) fn draw(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    #[cfg(feature = "vault")]
    let pending = watch_approvals(app, &ctx);
    #[cfg(not(feature = "vault"))]
    let pending = ();
    #[cfg(feature = "vault")]
    if let Some(destination) = app.ui.notification_destination.take() {
        let destination = app.owner.notifications.as_ref().map_or(
            crate::desktop::notify::NotificationDestination::Requests,
            |center| center.revalidate_destination(&destination),
        );
        super::decisions::route_notification(app, destination);
    }
    #[cfg(all(feature = "vault", target_os = "macos"))]
    crate::desktop::native_menu::process(app, &ctx);
    shortcuts(app, &ctx);
    let columns = Columns::of(app, ctx.content_rect().width());
    if !columns.narrow {
        app.ui.sidebar_float = false;
    }
    // The columns are split by a hairline, as in the mockup, not by the 1-point line
    // of egui.
    let sidebar = egui::Panel::left("apassy-sidebar")
        .resizable(false)
        .exact_size(columns.sidebar_width())
        .show_separator_line(false)
        .frame(
            Frame::NONE
                .fill(kit::palette().sidebar)
                .inner_margin(Margin {
                    left: side_margin(columns.sidebar),
                    right: side_margin(columns.sidebar),
                    top: 0,
                    bottom: 10,
                }),
        )
        .show(ui, |ui| {
            super::sidebar::draw(app, ui, &pending, columns.sidebar)
        })
        .response
        .rect;
    let wide = app.place.is_wide();
    let list = (!wide).then(|| {
        egui::Panel::left("apassy-list")
            .resizable(false)
            .exact_size(columns.list_width)
            .show_separator_line(false)
            .frame(Frame::NONE.fill(kit::palette().list))
            .show(ui, |ui| list_column(app, ui, &pending))
            .response
            .rect
    });
    for rect in std::iter::once(sidebar).chain(list) {
        column_edge(ui, rect);
    }
    egui::CentralPanel::default()
        .frame(Frame::NONE.fill(kit::palette().detail))
        .show(ui, |ui| {
            if wide {
                wide_pane(app, ui, &pending);
            } else {
                detail_column(app, ui, &pending);
            }
        });
    if columns.sidebar == SidebarMode::Float {
        super::sidebar::draw_float(app, &ctx, &pending);
    }
    #[cfg(feature = "vault")]
    super::decisions::floating_prompt(app, &ctx, &pending);
    sheets(app, &ctx);
}

/// The margin at the sides of the sidebar. On the rail, wide enough for the traffic
/// lights ([`kit::RAIL_WIDTH`]), it keeps the icon rows 42 points wide, near the 40 of
/// the mockup.
fn side_margin(mode: SidebarMode) -> i8 {
    if mode == SidebarMode::Full { 10 } else { 18 }
}

/// The hairline at the right edge of a column, inside it.
fn column_edge(ui: &egui::Ui, rect: egui::Rect) {
    let width = 1.0 / ui.ctx().pixels_per_point();
    let x = rect.right() - width / 2.0;
    ui.painter().vline(
        x,
        rect.y_range(),
        egui::Stroke::new(width, kit::palette().column_edge),
    );
}

/// The list column of the place. After a navigation with the keyboard, its first
/// control takes the focus.
fn list_column(app: &mut DesktopApp, ui: &mut egui::Ui, pending: &Pending) {
    super::focus::page_start(&mut app.ui.focus, &ui.ctx().clone());
    #[cfg(feature = "vault")]
    match &app.place {
        Place::Folder(_) | Place::Shared(_) => super::items::list_column(app, ui),
        Place::Decisions => super::decisions::list_column(app, ui, pending),
        Place::Settings => super::settings_view::list_column(app, ui),
        // Wide places have no list column.
        Place::Overview | Place::Agents | Place::Logs => {}
    }
    #[cfg(not(feature = "vault"))]
    {
        let _ = pending;
        match &app.place {
            Place::Folder(_) | Place::Shared(_) => super::demo::list_column(app, ui),
            Place::Decisions => super::demo::decisions_list(app, ui),
            Place::Settings => super::settings_view::list_column(app, ui),
            Place::Overview | Place::Agents | Place::Logs => {}
        }
    }
}

/// The detail column of the place.
fn detail_column(app: &mut DesktopApp, ui: &mut egui::Ui, pending: &Pending) {
    #[cfg(feature = "vault")]
    match &app.place {
        Place::Folder(_) | Place::Shared(_) => super::items::detail_column(app, ui, pending),
        Place::Decisions => super::decisions::detail_column(app, ui, pending),
        Place::Settings => super::settings_view::detail_column(app, ui),
        Place::Overview | Place::Agents | Place::Logs => {}
    }
    #[cfg(not(feature = "vault"))]
    {
        let _ = pending;
        match &app.place {
            Place::Folder(_) | Place::Shared(_) => super::demo::detail_column(app, ui),
            Place::Decisions => super::demo::decisions_detail(app, ui),
            Place::Settings => super::settings_view::detail_column(app, ui),
            Place::Overview | Place::Agents | Place::Logs => {}
        }
    }
}

/// The one pane of a wide place. Overview, Agents, and Logs read the Bouncer cache,
/// which computes again at most once per 2 seconds (never per frame).
fn wide_pane(app: &mut DesktopApp, ui: &mut egui::Ui, pending: &Pending) {
    let ctx = ui.ctx().clone();
    if !matches!(app.place, Place::Overview | Place::Agents | Place::Logs) {
        return;
    }
    super::focus::page_start(&mut app.ui.focus, &ctx);
    #[cfg(feature = "vault")]
    super::bouncer_load::refresh(app, &ctx, pending);
    #[cfg(not(feature = "vault"))]
    super::demo::bouncer_refresh(app, &ctx);
    match app.place {
        Place::Overview => super::overview::wide_pane(app, ui, pending),
        Place::Logs => super::logs::wide_pane(app, ui, pending),
        #[cfg(feature = "vault")]
        Place::Agents => super::agents::wide_pane(app, ui, pending),
        #[cfg(not(feature = "vault"))]
        Place::Agents => super::demo::agents_wide(app, ui),
        _ => {}
    }
}

/// The banners on top of a detail: a run that waits (but in Decisions), a ready update,
/// and a sync note. Each scope keeps the IDs below it the same when it comes or goes, so
/// the focus stays on its control.
#[cfg(feature = "vault")]
pub(super) fn banners(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[crate::broker::approvals::PendingRun],
) {
    ui.scope(|ui| {
        if app.place != Place::Decisions {
            approval_banner(app, ui, pending);
        }
    });
    ui.scope(|ui| token_banner(app, ui));
    ui.scope(|ui| super::updates::banner(app, ui));
    ui.scope(|ui| super::sync::banner(app, ui));
}

/// Go to a place with the keyboard. The first control of its list takes the focus.
fn go(app: &mut DesktopApp, place: Place) {
    super::sidebar::navigate(app, place);
    app.ui.focus.focus_page_start();
}

/// Window shortcuts. They act only when no sheet, alert, token, or owner check is open,
/// except ⌘L.
///
/// - ⌘1 to ⌘5: All credentials, Overview, Decisions, Agents, Logs. ⌘,: Settings.
/// - ⌘[: back from a credential or an agent to nothing selected.
/// - ⌘N: a new credential.
/// - ⌘F: search the credentials.
/// - ⌘⇧H: show or hide the secret values of the open credential. ⌘H stays the macOS
///   shortcut for "Hide Apassy": the app menu takes it before the window.
/// - ⌘L: lock the vault, also with a sheet open, but not during an owner check.
/// - ⌃⌘S: collapse or expand the sidebar; in a narrow window, open or close it over
///   the list.
///
/// Linux: ⌘ is Ctrl. The sidebar is F9 (Ctrl+S means Save in GNOME and KDE
/// applications), Back is also Alt+Left, and [`window_keys`] adds Ctrl+W and Ctrl+Q.
///
/// Tab and Shift-Tab move the focus, and the page scrolls to it. Space or Return
/// presses the focused control. Page Up, Page Down, Home, and End scroll the page.
pub(super) fn shortcuts(app: &mut DesktopApp, ctx: &egui::Context) {
    use eframe::egui::{Key, Modifiers};

    // A check of the question window does not hold the lock: the lock ends it.
    #[cfg(feature = "vault")]
    if !app.owner_check_in_main_window() && kit::shortcut(ctx, Modifiers::COMMAND, Key::L) {
        app.lock_vault(Some(ctx));
        return;
    }
    #[cfg(feature = "vault")]
    let busy = app.ui.sheet.is_some()
        || app.pending_delete
        || app.owner_ui.fresh_token.is_some()
        || app.owner_check_in_main_window()
        || app.learning.inspected.is_some();
    #[cfg(not(feature = "vault"))]
    let busy = app.ui.sheet.is_some() || app.pending_delete;
    if busy {
        return;
    }
    // Before ⌘ alone: ⌃⌘S must not reach a ⌘S handler. On Linux the sidebar is F9.
    if kit::shortcut(ctx, kit::SIDEBAR_SHORTCUT.0, kit::SIDEBAR_SHORTCUT.1) {
        app.ui
            .toggle_sidebar_in(ctx.content_rect().width() < kit::NARROW_WINDOW);
        return;
    }
    let places = [
        (Key::Num1, Place::CREDENTIALS),
        (Key::Num2, Place::Overview),
        (Key::Num3, Place::Decisions),
        (Key::Num4, Place::Agents),
        (Key::Num5, Place::Logs),
    ];
    for (key, place) in places {
        if kit::shortcut(ctx, Modifiers::COMMAND, key) {
            go(app, place);
            return;
        }
    }
    if kit::shortcut(ctx, Modifiers::COMMAND, Key::Comma) {
        super::settings_view::show(app);
        app.ui.focus.focus_page_start();
        return;
    }
    // Linux also takes Alt+Left, the Back key of GNOME and KDE applications.
    if kit::shortcut(ctx, Modifiers::COMMAND, Key::OpenBracket)
        || (cfg!(target_os = "linux") && kit::shortcut(ctx, Modifiers::ALT, Key::ArrowLeft))
    {
        if app.place.is_credentials() && app.selected_item_id.is_some() {
            app.selected_item_id = None;
            app.ui.focus.focus_page_start();
        }
        #[cfg(feature = "vault")]
        if app.place == Place::Agents && app.owner_ui.selected_agent.is_some() {
            app.owner_ui.selected_agent = None;
            app.ui.focus.focus_page_start();
        }
        // "‹ Agents": back from an agent page to all agents.
        if app.place == Place::Agents && app.ui.agent_page.open.is_some() {
            app.ui.agent_page.open = None;
            app.ui.agent_page.note_open = None;
            app.ui.focus.focus_page_start();
        }
        if app.place == Place::Logs && app.ui.logs.has_selection() {
            app.ui.logs.clear_selection();
            app.ui.focus.focus_page_start();
        }
        // The demo build has no shortcut after this one.
        #[cfg_attr(not(feature = "vault"), allow(clippy::needless_return))]
        return;
    }
    #[cfg(feature = "vault")]
    if kit::shortcut(ctx, Modifiers::COMMAND | Modifiers::SHIFT, Key::H) {
        if app.place.is_credentials() && app.selected_item_id.is_some() {
            super::items::toggle_masking(app, ctx);
        }
    } else if matches!(app.place, Place::Folder(_))
        && !ctx.text_edit_focused()
        && kit::shortcut(ctx, Modifiers::COMMAND, Key::Z)
    {
        super::folders::undo_move(app);
    } else if matches!(app.place, Place::Folder(_))
        && !ctx.text_edit_focused()
        && kit::shortcut(ctx, Modifiers::COMMAND | Modifiers::SHIFT, Key::M)
    {
        super::folders::open_move_many(app);
    } else if kit::shortcut(ctx, Modifiers::COMMAND, Key::N) {
        app.show_credentials();
        app.ui.sheet = Some(Sheet::NewCredential);
    } else if kit::shortcut(ctx, Modifiers::COMMAND, Key::F) {
        app.show_credentials();
        app.ui.focus_search = true;
    }
}

/// Linux only, on every screen: Ctrl+W closes the window as its close button does
/// (while the node serves cloud agents, that minimizes it), and Ctrl+Q quits Apassy.
/// The Mac has both in its menu bar.
#[cfg(target_os = "linux")]
pub(super) fn window_keys(ctx: &egui::Context) {
    use eframe::egui::{Key, Modifiers};

    if kit::shortcut(ctx, Modifiers::COMMAND, Key::Q) {
        crate::desktop::request_quit(ctx);
    } else if kit::shortcut(ctx, Modifiers::COMMAND, Key::W) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

/// Runs that wait for the owner. A new run asks macOS for attention. A broker thread
/// adds a run at any time: the notifier of the notification center wakes the window
/// then. A waiting run can also end on its own (a timeout, the agent stops), so the
/// window looks again each second while one waits. Without the notification center
/// nothing wakes it, so it looks each second.
#[cfg(feature = "vault")]
fn watch_approvals(app: &mut DesktopApp, ctx: &egui::Context) -> Pending {
    let crate::desktop::BrokerState::Running(handle) = &app.broker else {
        return Vec::new();
    };
    let pending = handle.approvals().pending();
    if !pending.is_empty() || app.owner.notifications.is_none() {
        ctx.request_repaint_after(std::time::Duration::from_secs(1));
    }
    if pending
        .iter()
        .any(|run| !app.owner_ui.signaled_runs.contains(&run.id))
    {
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
            egui::UserAttentionType::Critical,
        ));
    }
    app.owner_ui.signaled_runs = pending.iter().map(|run| run.id).collect();
    pending
}

/// Active agents whose token expired. An expired token stops the agent until the owner
/// rotates it; a revoked agent needs nothing.
#[cfg(feature = "vault")]
pub(super) fn expired_tokens(agents: &[crate::vault::AgentSummary], now: u64) -> usize {
    expired_agents(agents, now).count()
}

#[cfg(feature = "vault")]
pub(super) fn expired_agents(
    agents: &[crate::vault::AgentSummary],
    now: u64,
) -> impl Iterator<Item = &crate::vault::AgentSummary> {
    agents
        .iter()
        .filter(move |agent| !agent.revoked && agent.token_expired_at(now))
}

/// The title and the button of the token banner, for the names of the agents whose
/// token expired: one agent reconnects at once, several open Agents.
#[cfg(feature = "vault")]
pub(super) fn token_banner_words(names: &[&str]) -> Option<(String, &'static str)> {
    let clip = super::bouncer::clip;
    match names {
        [] => None,
        [name] => Some((format!("Token expired: {}", clip(name)), "Reconnect…")),
        names => {
            let shown: Vec<String> = names.iter().take(2).copied().map(clip).collect();
            let list = match names.len() - shown.len() {
                0 => shown.join(", "),
                more => format!("{} and {more} more", shown.join(", ")),
            };
            Some((format!("Tokens expired: {list}"), "Show Agents"))
        }
    }
}

/// An agent whose token expired is refused on every request, so say it on top of each
/// detail. The page of that agent shows its own notice instead.
#[cfg(feature = "vault")]
fn token_banner(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let agents = app.owner_ui.session.agents().unwrap_or_default();
    let open = match (&app.place, &app.ui.agent_page.open) {
        (Place::Agents, Some(super::bouncer::AgentRef::Local(id))) => Some(*id),
        _ => None,
    };
    let expired: Vec<&crate::vault::AgentSummary> = expired_agents(&agents, kit::now())
        .filter(|agent| Some(agent.id) != open)
        .collect();
    let names: Vec<&str> = expired.iter().map(|agent| agent.name.as_str()).collect();
    let Some((title, button)) = token_banner_words(&names) else {
        return;
    };
    let clicked = kit::notice(ui, Tone::Warning, &title, None, |ui| {
        kit::small_button(ui, button, Style::Prominent).clicked()
    });
    if !clicked {
        return;
    }
    match expired.as_slice() {
        [agent] => {
            let ctx = ui.ctx().clone();
            super::agent_onboarding::reconnect(app, &ctx, &agent.name);
        }
        _ => {
            app.ui.agent_page.open = None;
            super::sidebar::navigate(app, Place::Agents);
        }
    }
}

/// A question that waits for the owner, on top of each detail but Decisions. "Review"
/// opens it in Decisions.
#[cfg(feature = "vault")]
fn approval_banner(
    app: &mut DesktopApp,
    ui: &mut egui::Ui,
    pending: &[crate::broker::approvals::PendingRun],
) {
    let Some(run) = pending.first() else {
        return;
    };
    let title = format!("{} waits for your answer", run.agent);
    let more = pending.len() - 1;
    kit::notice(ui, Tone::Warning, &title, None, |ui| {
        ui.add(
            egui::Label::new(
                kit::text(super::decisions::shell_words(&run.command), kit::Font::Mono)
                    .color(kit::palette().label),
            )
            .truncate(),
        );
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            if kit::small_button(ui, "Review", Style::Prominent).clicked() {
                super::decisions::select(app, run.id);
                super::sidebar::navigate(app, Place::Decisions);
            }
            if more > 0
                && kit::small_button(ui, &format!("{more} more waiting"), Style::Link).clicked()
            {
                super::sidebar::navigate(app, Place::Decisions);
            }
        });
    });
}

/// The sheet over the window, the delete alert, and the token sheet.
pub(super) fn sheets(app: &mut DesktopApp, ctx: &egui::Context) {
    #[cfg(feature = "vault")]
    {
        if app.owner_ui.fresh_token.is_some() {
            super::agents::draw_fresh_token(app, ctx);
            return;
        }
        if app.pending_delete && app.selected_item_id.is_some() {
            super::items::draw_delete_alert(app, ctx);
        }
    }
    #[cfg(not(feature = "vault"))]
    if app.pending_delete && app.selected_item_id.is_some() {
        super::demo::draw_delete_alert(app, ctx);
    }
    // Settings > Devices: its sheets and the once-only Wi-Fi notice (plan S2–S3, N7).
    super::devices::overlays(app, ctx);
    let Some(sheet) = app.ui.sheet.clone() else {
        return;
    };
    #[cfg(feature = "vault")]
    let confirming_discard = app.ui.discard_item_changes;
    let escape = match sheet {
        #[cfg(feature = "vault")]
        Sheet::AddItem { kind_chosen } => super::items::add_sheet(app, ctx, kind_chosen),
        #[cfg(feature = "vault")]
        Sheet::EditItem => super::items::edit_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Declaration => super::items::declaration_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Variable => super::items::variable_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Connector => super::items::connector_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::ArchiveItem => super::items::archive_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::RegisterAgent => super::agent_onboarding::sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::RevokeAgent { agent_id, name } => {
            super::agents::revoke_sheet(app, ctx, agent_id, &name)
        }
        #[cfg(feature = "vault")]
        Sheet::ChooseCredentials { agent_id, name } => {
            super::agents::choose_sheet(app, ctx, agent_id, &name)
        }
        #[cfg(feature = "vault")]
        Sheet::ChangePassphrase => super::settings::passphrase_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Backup => super::settings::backup_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Restore => super::settings::restore_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Vault(sheet) => super::vaults::sheet(app, ctx, &sheet),
        #[cfg(feature = "vault")]
        Sheet::Import => super::import::sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::Duplicates => super::duplicates::sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::ResetCompanion => super::companion::reset_sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::NewCredential => super::new_credential::sheet(app, ctx),
        #[cfg(feature = "vault")]
        Sheet::MoveToFolder { item_id } => super::folders::move_sheet(app, ctx, item_id),
        #[cfg(feature = "vault")]
        Sheet::MoveItemsToFolder { item_ids } => {
            super::folders::move_many_sheet(app, ctx, &item_ids)
        }
        #[cfg(feature = "vault")]
        Sheet::AddToFolder { item_ids } => super::folders::add_sheet(app, ctx, &item_ids),
        #[cfg(feature = "vault")]
        Sheet::MoveFolder { uuid } => super::folders::move_folder_sheet(app, ctx, &uuid),
        #[cfg(feature = "vault")]
        Sheet::NewFolder { parent } => {
            super::folders::new_folder_sheet(app, ctx, parent.as_deref())
        }
        #[cfg(feature = "vault")]
        Sheet::RenameFolder { uuid } => super::folders::rename_sheet(app, ctx, &uuid),
        #[cfg(feature = "vault")]
        Sheet::DeleteFolder { uuid } => super::folders::delete_sheet(app, ctx, &uuid),
        #[cfg(feature = "vault")]
        Sheet::Share { item_id } => {
            super::share_sheet::sheet(app, ctx, crate::connect::link::LinkTarget::Item(item_id))
        }
        #[cfg(feature = "vault")]
        Sheet::ShareFolder { uuid } => {
            super::share_sheet::sheet(app, ctx, crate::connect::link::LinkTarget::Folder(uuid))
        }
        #[cfg(feature = "vault")]
        Sheet::BrainHosting => crate::desktop::brain_hosting_ui::sheet(app, ctx),
        #[cfg(not(feature = "vault"))]
        Sheet::AddItem { kind_chosen } => super::demo::add_sheet(app, ctx, kind_chosen),
        #[cfg(not(feature = "vault"))]
        Sheet::EditItem => super::demo::edit_sheet(app, ctx),
    };
    // Escape closes the top sheet, but not while the owner check is open over it.
    #[cfg(feature = "vault")]
    let checking = app.owner_check_in_main_window();
    #[cfg(not(feature = "vault"))]
    let checking = false;
    #[cfg(feature = "vault")]
    if confirming_discard {
        super::items::discard_changes_alert(app, ctx);
        return;
    }
    if escape && !checking {
        #[cfg(feature = "vault")]
        super::items::request_close_form(app, ctx);
        #[cfg(not(feature = "vault"))]
        close_sheet(app, ctx);
    }
}

#[cfg(all(test, feature = "vault"))]
mod tests {
    #[test]
    fn the_agents_badge_counts_active_agents_with_an_expired_token() {
        use crate::vault::AgentSummary;
        let agent = |id, revoked, expires| AgentSummary {
            id,
            name: format!("Agent {id}"),
            created_at: 0,
            revoked,
            token_issued_at: 0,
            token_expires_at: expires,
        };
        let agents = [
            agent(1, false, 100),
            agent(2, false, 500),
            agent(3, true, 100),
        ];
        assert_eq!(super::expired_tokens(&agents, 99), 0);
        assert_eq!(super::expired_tokens(&agents, 100), 1);
        assert_eq!(super::expired_tokens(&agents, 600), 2);
    }

    #[test]
    fn the_token_banner_names_the_agents_in_few_words() {
        use super::token_banner_words as words;
        assert_eq!(words(&[]), None);
        assert_eq!(
            words(&["T3 Code"]),
            Some(("Token expired: T3 Code".to_owned(), "Reconnect…"))
        );
        assert_eq!(
            words(&["T3 Code", "Codex"]),
            Some(("Tokens expired: T3 Code, Codex".to_owned(), "Show Agents"))
        );
        assert_eq!(
            words(&["A", "B", "C", "D"]),
            Some(("Tokens expired: A, B and 2 more".to_owned(), "Show Agents"))
        );
        // A name is shown as every name is: no control character, cut when long.
        let long = format!("Agent\u{7}{}", "x".repeat(200));
        let (title, _) = words(&[long.as_str()]).unwrap();
        assert!(!title.contains('\u{7}'));
        assert!(title.chars().count() < 120, "{title}");
    }
}
