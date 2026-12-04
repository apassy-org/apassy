//! The start screens: welcome, create, open, restore, and unlock. They fill the window
//! while no vault file is open or the vault is locked. Create, Open, and Restore add
//! the vault to the vault list with a name (ADR 0013).

use std::path::{Path, PathBuf};

use eframe::egui::{self, Align, Frame, Id, Key, Label, Rect, Vec2};

use super::kit::{self, Font, Icon, Style, Tone};
use super::{
    PASSPHRASE_CAPACITY, VAULT_PASSPHRASE_FIELD, VAULT_REPEAT_FIELD, default_vault_path, files,
    forget_secret_field, secure_input, vaults,
};
use crate::desktop::owner_store::Ephemeral;
use crate::desktop::unlock::UnlockMethod;
use crate::desktop::{DesktopApp, Place};

/// Width of the start column.
const WIDTH: f32 = 400.0;

/// The step of the start screens. `Home` is the welcome screen without a file, and the
/// unlock screen with a locked file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Step {
    #[default]
    Home,
    Create,
    Open,
    Restore,
    /// Open a synced vault (ADR 0014).
    OpenSynced,
}

pub(super) fn draw(app: &mut DesktopApp, ui: &mut egui::Ui) {
    egui::CentralPanel::default()
        .frame(Frame::NONE.fill(kit::palette().window))
        .show(ui, |ui| {
            let full = ui.max_rect();
            kit::window_drag_region(
                ui,
                Rect::from_min_size(full.min, Vec2::new(full.width(), kit::TITLE_BAR)),
            );
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    super::focus::page_start(&mut app.ui.focus, &ui.ctx().clone());
                    centered(ui, |ui| screen(app, ui));
                    kit::follow_focus(ui);
                    kit::keyboard_scroll(ui);
                });
        });
}

/// Example paths of the fields, in the style of the platform.
pub(super) const VAULT_EXAMPLE: &str = if cfg!(target_os = "linux") {
    "/media/work/work.db"
} else {
    "/Volumes/Work/work.db"
};
pub(super) const BACKUP_EXAMPLE: &str = if cfg!(target_os = "linux") {
    "/media/backup/apassy.backup"
} else {
    "/Volumes/Backup/apassy.backup"
};

/// The forms of the start screens, for their errors ([`super::form_error`]).
pub(crate) const CREATE_FORM: &str = "start-create";
pub(crate) const OPEN_FORM: &str = "start-open";
pub(crate) const RESTORE_FORM: &str = "start-restore";
pub(crate) const UNLOCK_FORM: &str = "start-unlock";

/// The first field of a step takes the focus once, after [`go`]. A text field takes
/// it also for a pointer user, as in a macOS form: the owner types next.
fn first_field(app: &mut DesktopApp, field: &egui::Response) {
    kit::claim_start_focus(&mut app.ui.focus_start_field, field);
}

/// The field `salt` takes the focus once when a failed submit named it to fix.
fn fix_field(app: &mut DesktopApp, salt: &'static str, field: &egui::Response) {
    if app.ui.fix_field != Some(salt) {
        return;
    }
    let mut pending = true;
    kit::claim_start_focus(&mut pending, field);
    if !pending {
        app.ui.fix_field = None;
    }
}

/// A column of `WIDTH`, centered in the window. The height of the last frame gives the
/// top space.
fn centered(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    let id = Id::new("apassy-start-height");
    let last: f32 = ui.ctx().data(|data| data.get_temp(id)).unwrap_or(420.0);
    let top = ((ui.available_height() - last) / 2.0).max(kit::TITLE_BAR + 24.0);
    ui.add_space(top);
    let side = ((ui.available_width() - WIDTH) / 2.0).max(24.0);
    let height = ui
        .horizontal(|ui| {
            ui.add_space(side);
            ui.vertical(|ui| {
                ui.set_width(WIDTH);
                add(ui);
            })
            .response
            .rect
            .height()
        })
        .inner;
    ui.ctx().data_mut(|data| data.insert_temp(id, height));
    ui.add_space(32.0);
}

fn screen(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let has_file = app.owner_ui.session.has_file();
    match app.ui.start {
        Step::Home if has_file => unlock(app, ui),
        Step::Home => welcome(app, ui),
        Step::Create => create(app, ui),
        Step::Open => open(app, ui),
        Step::Restore => restore(app, ui),
        Step::OpenSynced => super::sync::open_screen(app, ui),
    }
}

/// The app mark: a key on an accent tile.
fn mark(ui: &mut egui::Ui, icon: Icon, color: egui::Color32) {
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(64.0), egui::Sense::hover());
        ui.painter().rect_filled(
            rect.translate(Vec2::new(0.0, 2.0)),
            16,
            kit::palette().shadow.gamma_multiply_u8(22),
        );
        ui.painter().rect_filled(rect, 16, color);
        kit::paint_icon(
            ui.painter(),
            rect.shrink(17.0),
            icon,
            kit::palette().on_accent,
        );
    });
    ui.add_space(14.0);
}

fn title(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.vertical_centered(|ui| {
        ui.label(kit::text(title, Font::LargeTitle).color(kit::palette().label));
        ui.add_space(4.0);
        ui.add(
            Label::new(kit::text(subtitle, Font::Body).color(kit::palette().secondary))
                .wrap()
                .halign(Align::Center),
        );
    });
    ui.add_space(24.0);
}

fn back(app: &mut DesktopApp, ui: &mut egui::Ui) {
    if kit::back_link(ui, "Back") {
        // The passphrase fields share one buffer across Create, Open, and Restore: a
        // passphrase kept after an error leaves with its page.
        erase_passphrases(app, ui.ctx());
        go(app, Step::Home);
    }
    ui.add_space(8.0);
}

fn welcome(app: &mut DesktopApp, ui: &mut egui::Ui) {
    mark(ui, Icon::Key, kit::palette().accent);
    title(
        ui,
        "Welcome to Apassy",
        concat!(
            "Credentials for you and your agents. Each vault is one encrypted file on this ",
            crate::computer!(),
            ". Agents use the secrets through Apassy and never see the values."
        ),
    );
    vaults::start_notices(app, ui);
    vaults::welcome_list(app, ui);
    if kit::wide_button(ui, "Create my first vault", Style::Prominent).clicked() {
        go(app, Step::Create);
    }
    if app.sync.offered {
        ui.add_space(8.0);
        if kit::wide_button(
            ui,
            concat!("Use a vault from another ", crate::computer!()),
            Style::Bordered,
        )
        .clicked()
        {
            super::sync::begin_open(app);
        }
    }
    ui.add_space(10.0);
    ui.vertical_centered(|ui| {
        if kit::small_button(ui, "Open a local vault file…", Style::Link).clicked() {
            go(app, Step::Open);
        }
    });
    ui.add_space(10.0);
    ui.vertical_centered(|ui| {
        if kit::small_button(ui, "Restore from a backup…", Style::Link).clicked() {
            go(app, Step::Restore);
        }
    });
}

/// Go to a start step with an empty name field.
/// Go to a step. Its first field takes the focus (for a keyboard user).
fn go(app: &mut DesktopApp, step: Step) {
    app.vault_list.name_input.clear();
    app.ui.start = step;
    app.ui.focus_start_field = step != Step::Home;
    if step == Step::Home {
        app.ui.focus.focus_page_start();
    }
}

/// Fill an empty path field with the default location.
fn prefill(path: &mut String, default: &Path) {
    if path.trim().is_empty() {
        *path = default.display().to_string();
    }
}

fn create(app: &mut DesktopApp, ui: &mut egui::Ui) {
    back(app, ui);
    let first = app.vault_list.registry.is_empty();
    let heading = if first {
        "Create your vault"
    } else {
        "Create a new vault"
    };
    ui.label(kit::text(heading, Font::Title).color(kit::palette().label));
    kit::paragraph(
        ui,
        "Apassy cannot recover a lost passphrase. The data is then gone.",
        Font::Callout,
        kit::palette().secondary,
    );
    ui.add_space(14.0);
    let ctx = ui.ctx().clone();
    let mut submit = false;
    let name_hint = app.create_fallback_name().unwrap_or("For example Work");
    kit::section(
        ui,
        None,
        Some("12 or more characters. A sentence of several words is strong and easy to remember."),
        |s| {
            let name = vaults::name_field(app, s, "vault-create-name", name_hint);
            first_field(app, &name);
            let mut typed = name.changed();
            // Return in a field goes on to the next one.
            if enter_pressed(&name) {
                ctx.memory_mut(|memory| {
                    memory.request_focus(super::secret_field_id(VAULT_PASSPHRASE_FIELD));
                });
            }
            let first = s.field("Passphrase", |ui| {
                secure_input(
                    ui,
                    VAULT_PASSPHRASE_FIELD,
                    &mut app.owner_ui.passphrase,
                    PASSPHRASE_CAPACITY,
                    "Required",
                )
            });
            fix_field(app, VAULT_PASSPHRASE_FIELD, &first);
            typed |= first.changed();
            if enter_pressed(&first) {
                ctx.memory_mut(|memory| {
                    memory.request_focus(super::secret_field_id(VAULT_REPEAT_FIELD));
                });
            }
            let repeat = s.field("Repeat", |ui| {
                secure_input(
                    ui,
                    VAULT_REPEAT_FIELD,
                    &mut app.owner_ui.passphrase_confirm,
                    PASSPHRASE_CAPACITY,
                    "Type it again",
                )
            });
            fix_field(app, VAULT_REPEAT_FIELD, &repeat);
            typed |= repeat.changed();
            submit = enter_pressed(&repeat);
            if typed {
                app.clear_form_err(CREATE_FORM);
            }
        },
    );
    super::form_error(app, ui, CREATE_FORM);
    super::sync::create_option(app, ui);
    let mut open = app.ui.is_expanded("start-location");
    if kit::disclosure(ui, &mut open, "Location").changed() {
        app.ui.set_expanded("start-location", open);
    }
    if open {
        ui.add_space(4.0);
        let name = match app.vault_list.name_input.trim() {
            "" => app.create_fallback_name().unwrap_or("vault").to_owned(),
            typed => typed.to_owned(),
        };
        let default = app
            .vault_list
            .registry
            .new_vault_path(&app.vault_list.data_dir, &name)
            .display()
            .to_string();
        kit::section(
            ui,
            None,
            Some("Leave the field empty to use the Apassy data folder."),
            |s| {
                s.field("File", |ui| {
                    files::path_input(
                        ui,
                        &mut app.files,
                        &mut app.owner_ui.create_path,
                        "vault-create-path",
                        &default,
                        files::DialogKind::SaveVault,
                    )
                });
            },
        );
    } else {
        ui.add_space(14.0);
    }
    if kit::wide_button(ui, "Create vault", Style::Prominent).clicked() || submit {
        create_vault(app, &ctx);
    }
}

/// Create the vault file, add it to the vault list, and unlock it with the same
/// passphrase. A failure keeps what the owner typed, except a passphrase that is the
/// problem, and the error stands in the form with the focus on the field to fix. After
/// the create, the passphrase fields and their undo history are erased (key-memory
/// review F1, F3).
pub(super) fn create_vault(app: &mut DesktopApp, ctx: &egui::Context) {
    let fallback = app.create_fallback_name();
    let (name, path) = match app.new_vault_target(&app.owner_ui.create_path, fallback) {
        Ok(target) => target,
        Err(message) => {
            if app.vault_list.name_input.trim().is_empty() && fallback.is_none() {
                // Keep the typed passphrases and return to the missing field.
                app.ui.focus_start_field = true;
                ctx.request_repaint();
            }
            app.set_form_err(CREATE_FORM, message);
            return;
        }
    };
    if let Err(message) =
        crate::desktop::owner_store::check_new_passphrase(&app.owner_ui.passphrase)
    {
        // A passphrase that is too short goes, with its repeat: the owner types a new one.
        erase_passphrases(app, ctx);
        app.ui.fix_field = Some(VAULT_PASSPHRASE_FIELD);
        app.set_form_err(CREATE_FORM, message);
        ctx.request_repaint();
        return;
    }
    if app.owner_ui.passphrase != app.owner_ui.passphrase_confirm {
        // Only the repeat goes: the owner types it again.
        use zeroize::Zeroize;
        app.owner_ui.passphrase_confirm.zeroize();
        forget_secret_field(ctx, VAULT_REPEAT_FIELD);
        app.ui.fix_field = Some(VAULT_REPEAT_FIELD);
        app.set_form_err(CREATE_FORM, "The two passphrases are different.");
        ctx.request_repaint();
        return;
    }
    if let Err(message) = ensure_private_folder(&path) {
        app.set_form_err(CREATE_FORM, message);
        app.ui.focus_start_field = true;
        return;
    }
    let mut created = None;
    app.in_form(CREATE_FORM, |app| {
        let result = app
            .owner_ui
            .session
            .create_file(&path, &app.owner_ui.passphrase);
        created = app.apply(result, "The vault is created.");
    });
    if created.is_none() {
        // The name gives the file: the owner fixes it there.
        app.ui.focus_start_field = true;
        return;
    }
    let passphrase = Ephemeral::take(&mut app.owner_ui.passphrase);
    erase_passphrases(app, ctx);
    let unlocked = app.owner_ui.session.unlock(passphrase.expose());
    app.reset_vault_state(Some(ctx));
    app.end_waiting_runs();
    app.list_open_vault(&name, Some(ctx));
    app.ui.start = Step::Home;
    app.place = Place::CREDENTIALS;
    drop(passphrase);
    // The Sync choice of the Create screen.
    let synced = if unlocked.is_ok() {
        super::sync::after_create(app)
    } else {
        Ok(None)
    };
    let ready = format!(
        "Your vault is ready. Add your first credential, then make a backup in Settings.{}",
        synced
            .as_ref()
            .ok()
            .and_then(|line| line.as_deref())
            .unwrap_or("")
    );
    let _ = app.apply(unlocked, &ready);
    if let Err(message) = synced {
        app.set_err(message);
    }
}

/// Erase both passphrase fields of the create form and their undo history.
fn erase_passphrases(app: &mut DesktopApp, ctx: &egui::Context) {
    use zeroize::Zeroize;
    app.owner_ui.passphrase.zeroize();
    app.owner_ui.passphrase_confirm.zeroize();
    forget_secret_field(ctx, VAULT_PASSPHRASE_FIELD);
    forget_secret_field(ctx, VAULT_REPEAT_FIELD);
}

/// Create a missing parent folder with mode 0700. The broker does not start in a data
/// folder with a wider mode.
pub(super) fn ensure_private_folder(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;

    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    if parent.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|err| {
            format!(
                "Apassy cannot create the folder {}: {err}",
                parent.display()
            )
        })
}

fn open(app: &mut DesktopApp, ui: &mut egui::Ui) {
    back(app, ui);
    ui.label(kit::text("Open a vault", Font::Title).color(kit::palette().label));
    kit::paragraph(
        ui,
        "Type the location of an Apassy vault file. Apassy adds it to your vaults. You unlock it on the next screen.",
        Font::Callout,
        kit::palette().secondary,
    );
    ui.add_space(14.0);
    if app.vault_list.registry.is_empty() {
        prefill(&mut app.owner_ui.open_path, &default_vault_path());
    }
    let name_hint = match app.owner_ui.open_path.trim() {
        "" => "From the file name".to_owned(),
        path => crate::vaults::name_from_path(Path::new(path)),
    };
    let mut submit = false;
    kit::section(
        ui,
        None,
        Some("A file in your vaults opens as it is. A new file gets the name."),
        |s| {
            let field = s.field("File", |ui| {
                files::path_input(
                    ui,
                    &mut app.files,
                    &mut app.owner_ui.open_path,
                    "vault-open-path",
                    VAULT_EXAMPLE,
                    files::DialogKind::OpenVault,
                )
            });
            first_field(app, &field);
            submit = enter_pressed(&field);
            let name = vaults::name_field(app, s, "vault-open-name", &name_hint);
            submit |= enter_pressed(&name);
            if field.changed() || name.changed() {
                app.clear_form_err(OPEN_FORM);
            }
        },
    );
    super::form_error(app, ui, OPEN_FORM);
    if kit::wide_button(ui, "Open", Style::Prominent).clicked() || submit {
        let ctx = ui.ctx().clone();
        let typed = app.owner_ui.open_path.clone();
        app.in_form(OPEN_FORM, |app| app.open_vault_file(&typed, Some(&ctx)));
    }
}

fn restore(app: &mut DesktopApp, ui: &mut egui::Ui) {
    back(app, ui);
    ui.label(kit::text("Restore from a backup", Font::Title).color(kit::palette().label));
    kit::paragraph(
        ui,
        "Apassy copies the backup to a new vault file and opens it locked. Agents are revoked, and each credential waits for your review before agents can use it.",
        Font::Callout,
        kit::palette().secondary,
    );
    ui.add_space(14.0);
    let ctx = ui.ctx().clone();
    let mut submit = restore_form(app, ui);
    super::form_error(app, ui, RESTORE_FORM);
    submit |= kit::wide_button(ui, "Restore", Style::Prominent).clicked();
    if submit {
        app.in_form(RESTORE_FORM, |app| restore_now(app, &ctx));
    }
}

/// The restore fields. Returns true when the owner presses Enter in the passphrase.
pub(super) fn restore_form(app: &mut DesktopApp, ui: &mut egui::Ui) -> bool {
    kit::paragraph(
        ui,
        "Phone and Apple Watch approvals will be suspended in the restored vault. Pair each device again with owner confirmation before using remote approvals. Standalone relay sync also needs fresh writer enrollment. Unlocking and viewing your saved items will still work.",
        Font::Callout,
        kit::palette().secondary,
    );
    ui.add_space(10.0);
    let (name_hint, dest_hint) = match app.new_vault_target(
        &app.owner_ui.restore_dest,
        Some(&restore_fallback_name(app)),
    ) {
        Ok((name, path)) => (name, path.display().to_string()),
        Err(_) => (restore_fallback_name(app), String::new()),
    };
    let mut submit = false;
    // The placeholders show the default file and say whose passphrase it is.
    let footer =
        (!cfg!(target_os = "linux")).then_some("Touch ID unlock stays off for the restored file.");
    kit::section(ui, None, footer, |s| {
        let source = s.field("Backup file", |ui| {
            files::path_input(
                ui,
                &mut app.files,
                &mut app.owner_ui.restore_source,
                "vault-restore-source",
                BACKUP_EXAMPLE,
                files::DialogKind::OpenBackup,
            )
        });
        first_field(app, &source);
        vaults::name_field(app, s, "vault-restore-name", &name_hint);
        s.field("New vault file", |ui| {
            files::path_input(
                ui,
                &mut app.files,
                &mut app.owner_ui.restore_dest,
                "vault-restore-dest",
                &dest_hint,
                files::DialogKind::SaveVault,
            )
        });
        let field = s.field("Passphrase", |ui| {
            secure_input(
                ui,
                VAULT_PASSPHRASE_FIELD,
                &mut app.owner_ui.passphrase,
                PASSPHRASE_CAPACITY,
                "Passphrase of the backup",
            )
        });
        submit = enter_pressed(&field);
    });
    submit
}

/// The name of a restored vault when the owner types none: from the typed file name,
/// else "Restored".
fn restore_fallback_name(app: &DesktopApp) -> String {
    match app.owner_ui.restore_dest.trim() {
        "" => "Restored".to_owned(),
        dest => crate::vaults::name_from_path(Path::new(dest)),
    }
}

/// Restore needs the typed passphrase. Touch ID never supplies it (A2). The restored
/// file is a new vault in the list (ADR 0013). A vault that was open and unlocked ends
/// its waiting runs, as at a switch.
pub(super) fn restore_now(app: &mut DesktopApp, ctx: &egui::Context) {
    let source = PathBuf::from(app.owner_ui.restore_source.trim());
    let fallback = restore_fallback_name(app);
    let (name, dest) = match app.new_vault_target(&app.owner_ui.restore_dest, Some(&fallback)) {
        Ok(target) => target,
        Err(message) => {
            app.set_err(message);
            return;
        }
    };
    if let Err(message) = ensure_private_folder(&dest) {
        app.set_err(message);
        return;
    }
    let passphrase = Ephemeral::take(&mut app.owner_ui.passphrase);
    forget_secret_field(ctx, VAULT_PASSPHRASE_FIELD);
    let result = app
        .owner_ui
        .session
        .restore(&source, &dest, passphrase.expose());
    drop(passphrase);
    if app
        .apply(
            result,
            "The backup is restored. Unlock the vault, then review each credential.",
        )
        .is_some()
    {
        app.reset_vault_state(Some(ctx));
        app.end_waiting_runs();
        app.list_open_vault(&name, Some(ctx));
        app.ui.start = Step::Home;
        app.place = Place::CREDENTIALS;
    }
}

fn unlock(app: &mut DesktopApp, ui: &mut egui::Ui) {
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(64.0), egui::Sense::hover());
        ui.painter().rect_filled(
            rect.translate(Vec2::new(0.0, 2.0)),
            16,
            kit::palette().shadow.gamma_multiply_u8(22),
        );
        kit::paint_app_logo(ui.painter(), rect);
    });
    ui.add_space(14.0);
    let file = app
        .owner_ui
        .session
        .location()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    let touch_id = touch_id_ready(app);
    let subtitle = match app.current_vault_name() {
        Some(name) if touch_id => format!("Use Touch ID or type the passphrase of “{name}”."),
        Some(name) => format!("Type the passphrase of “{name}” to unlock it."),
        None => "Type your passphrase to unlock the vault.".to_owned(),
    };
    title(ui, "Apassy is locked", &subtitle);
    vaults::start_notices(app, ui);
    super::sync::unlock_notices(app, ui);
    vaults::unlock_picker(app, ui);
    let (focused, minimized) = ui
        .ctx()
        .input(|i| (i.viewport().focused, i.viewport().minimized));
    if should_auto_start_touch_id(
        touch_id_ready(app),
        app.owner.unlock.unlocking.is_some(),
        app.owner.check.is_some(),
        focused,
        minimized,
        app.owner.unlock.auto_started,
    ) {
        app.owner.unlock.auto_started = true;
        app.start_touch_id_unlock(ui.ctx());
    }
    draw_unlock_card(app, ui);
    ui.add_space(14.0);
    ui.vertical_centered(|ui| {
        ui.add(
            Label::new(kit::text(file, Font::Footnote).color(kit::palette().secondary))
                .truncate()
                .halign(Align::Center),
        );
        ui.horizontal(|ui| {
            // Center the three links.
            let width = 300.0;
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            if kit::small_button(ui, "New vault…", Style::Link).clicked() {
                go(app, Step::Create);
            }
            if kit::small_button(ui, "Open vault file…", Style::Link).clicked() {
                go(app, Step::Open);
            }
            if kit::small_button(ui, "Restore…", Style::Link).clicked() {
                go(app, Step::Restore);
            }
        });
    });
    super::sync::start_link(app, ui);
}

/// The passphrase field, Unlock, and Touch ID when it is set up. The field takes the
/// focus when nothing else has it.
pub(super) fn draw_unlock_card(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let touch_id = touch_id_ready(app);
    if touch_id {
        touch_id_unlock(app, ui);
    }
    let ctx = ui.ctx().clone();
    let mut submit = false;
    kit::section(ui, None, None, |s| {
        let field = s.field("Passphrase", |ui| {
            secure_input(
                ui,
                VAULT_PASSPHRASE_FIELD,
                &mut app.owner_ui.passphrase,
                PASSPHRASE_CAPACITY,
                "Required",
            )
        });
        if field.changed() {
            app.clear_form_err(UNLOCK_FORM);
        }
        // Check Return before restoring focus. A single-line TextEdit surrenders
        // focus on Return; requesting it again would hide that submit event.
        submit = enter_pressed(&field);
        if !submit && ctx.memory(|memory| memory.focused().is_none()) && app.owner.check.is_none() {
            field.request_focus();
        }
    });
    super::form_error(app, ui, UNLOCK_FORM);
    if kit::wide_button(
        ui,
        "Unlock",
        if touch_id {
            Style::Bordered
        } else {
            Style::Prominent
        },
    )
    .clicked()
        || submit
    {
        unlock_with_passphrase(app, &ctx);
    }
    if !touch_id {
        touch_id_unlock(app, ui);
    }
}

/// Unlock with the typed passphrase. The field and its undo history are erased first
/// (key-memory review F1, F3).
pub(crate) fn unlock_with_passphrase(app: &mut DesktopApp, ctx: &egui::Context) {
    let passphrase = Ephemeral::take(&mut app.owner_ui.passphrase);
    forget_secret_field(ctx, VAULT_PASSPHRASE_FIELD);
    let result = app.owner_ui.session.unlock(passphrase.expose());
    drop(passphrase);
    // Sync before the owner sees the list (ADR 0014). A sync problem does not stop the
    // unlock.
    let loaded = if result.is_ok() {
        app.owner.unlock.unlocking = None;
        app.owner.unlock.check_generation = None;
        app.place = Place::CREDENTIALS;
        app.sync_after_unlock()
    } else {
        None
    };
    let ok = match loaded {
        Some(line) => format!("The vault is unlocked. {line}"),
        None => "The vault is unlocked.".to_owned(),
    };
    app.in_form(UNLOCK_FORM, |app| {
        let _ = app.apply(result, &ok);
    });
}

/// Touch ID unlock (goal items A2, A3). It shows only when it is set up for this file.
fn touch_id_unlock(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let unlock = &app.owner.unlock;
    if unlock.reading.is_some() {
        ui.add_space(8.0);
        kit::note(ui, "Apassy is checking the Touch ID unlock setting.");
        return;
    }
    let Some(setting) = unlock.setting.clone() else {
        return;
    };
    let touch_id = setting.method == UnlockMethod::TouchId;
    if touch_id {
        ui.add_space(8.0);
        let waiting = unlock.unlocking.is_some();
        let response = ui
            .add_enabled_ui(!waiting, |ui| {
                kit::wide_button(
                    ui,
                    if waiting {
                        "Waiting for Touch ID…"
                    } else {
                        "Unlock with Touch ID"
                    },
                    Style::Prominent,
                )
            })
            .inner;
        if response.clicked() {
            let ctx = ui.ctx().clone();
            app.start_touch_id_unlock(&ctx);
        }
    }
    if let Some(note) = &setting.note
        && touch_id
    {
        ui.add_space(6.0);
        kit::tone_note(ui, note, Tone::Warning);
    }
}

/// Return ended the edit of `field`. The key is then consumed: a field that takes the
/// focus later in the same frame would see the same Return, give the focus up, and
/// the focus would fall back to the first control of the page ("Back").
fn enter_pressed(field: &egui::Response) -> bool {
    field.lost_focus()
        && field
            .ctx
            .input_mut(|input| input.consume_key(egui::Modifiers::NONE, Key::Enter))
}

fn touch_id_ready(app: &DesktopApp) -> bool {
    app.owner.unlock.reading.is_none()
        && app.owner.unlock.path == app.owner_ui.session.vault_path()
        && app
            .owner
            .unlock
            .setting
            .as_ref()
            .is_some_and(|s| s.method == UnlockMethod::TouchId)
}

fn should_auto_start_touch_id(
    ready: bool,
    running: bool,
    checking: bool,
    focused: Option<bool>,
    minimized: Option<bool>,
    started: bool,
) -> bool {
    ready && !running && !checking && focused == Some(true) && minimized != Some(true) && !started
}

#[cfg(test)]
mod touch_id_auto_tests {
    use super::should_auto_start_touch_id as decide;
    #[test]
    fn auto_start_requires_every_condition_and_runs_only_once() {
        assert!(decide(true, false, false, Some(true), Some(false), false));
        assert!(!decide(false, false, false, Some(true), Some(false), false));
        assert!(!decide(true, true, false, Some(true), Some(false), false));
        assert!(!decide(true, false, true, Some(true), Some(false), false));
        for focus in [None, Some(false)] {
            assert!(!decide(true, false, false, focus, Some(false), false));
        }
        assert!(!decide(true, false, false, Some(true), Some(true), false));
        // Cancel/failure clears the task, but does not clear the appearance latch.
        assert!(!decide(true, false, false, Some(true), Some(false), true));
    }
}
