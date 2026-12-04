//! Drawing code for the desktop shell. Keep state changes in [`super::DesktopApp`].
//!
//! The window follows Mail and 1Password (ADR 0026): a sidebar, a list, and a detail
//! with grouped rows; sheets for changes, a toast for results, and Settings in its own
//! window. [`kit`] has the tokens and the controls. Each screen shows the common path
//! first and folds the rest away.

#[cfg(feature = "vault")]
pub(crate) mod agent_onboarding;
#[cfg(feature = "vault")]
pub(crate) mod agent_setup;
#[cfg(feature = "vault")]
pub(crate) mod agents;
/// Bouncer > Agents as one wide page, and the page of one agent (both builds).
pub(crate) mod agents_page;
#[cfg(all(test, feature = "vault"))]
mod agents_remote_tests;
/// Settings > Tools > Passkeys (macOS): the state of the AutoFill provider.
#[cfg(feature = "vault")]
pub(crate) mod autofill_provider;
/// The Bouncer section: what Overview and Logs show, and their cache
/// (implementation-plan-bouncer-section).
pub(crate) mod bouncer;
/// The vault build fills the Bouncer data from the vault and the feeds.
#[cfg(feature = "vault")]
pub(crate) mod bouncer_load;
#[cfg(all(test, feature = "vault"))]
mod bouncer_page_tests;
#[cfg(feature = "vault")]
pub(crate) mod browser_settings;
#[cfg(all(test, feature = "vault"))]
mod browser_tests;
#[cfg(all(test, feature = "vault"))]
mod cli_tests;
#[cfg(feature = "vault")]
pub(crate) mod cli_tools;
/// The list column and the detail column of each place.
mod columns;
#[cfg(feature = "vault")]
pub(crate) mod companion;
#[cfg(all(test, feature = "vault"))]
mod companion_tests;
/// Settings > Connect: the Apassy Connect account, plans, devices, and groups (plan s7 M2).
pub(crate) mod connect;
/// "Use a vault from another Mac" › "Apassy Connect" on the start screen.
#[cfg(all(test, feature = "vault"))]
mod connect_start_tests;
#[cfg(all(test, feature = "vault"))]
pub(crate) mod connect_tests;
/// Decisions: the questions that wait for the owner (ADR 0026 §2).
#[cfg(feature = "vault")]
pub(crate) mod decisions;
#[cfg(feature = "vault")]
pub(crate) mod decisions_activity;
#[cfg(all(test, feature = "vault"))]
mod decisions_activity_tests;
/// History, the connect card, and the cloud run card of Decisions (both builds).
pub(crate) mod decisions_bouncer;
/// The forms of credential requests with fields, of this Mac and of another Mac (ADR 0049).
#[cfg(feature = "vault")]
pub(crate) mod decisions_credential;
/// The detail of a past decision of this computer: "Why", "Next time", "Details".
#[cfg(feature = "vault")]
pub(crate) mod decisions_past;
#[cfg(all(test, feature = "vault"))]
mod decisions_tests;
#[cfg(not(feature = "vault"))]
mod demo;
#[cfg(feature = "vault")]
mod detail_rows;
/// Settings › Devices: one list of every device, the guide of "Add a Device…", and "How
/// devices connect".
pub(crate) mod devices;
/// Find duplicates and merge them (`src/vault/dedup.rs`).
#[cfg(feature = "vault")]
pub(crate) mod duplicates;
#[cfg(feature = "vault")]
pub(crate) mod files;
/// First credential actions, with optional agent setup.
#[cfg(feature = "vault")]
mod first_steps;
mod focus;
/// Folders of the personal vault: the tree and the sheets (ADR 0026 §5).
#[cfg(feature = "vault")]
pub(crate) mod folders;
#[cfg(feature = "vault")]
pub(crate) mod import;
#[cfg(feature = "vault")]
pub(crate) mod items;
#[cfg(all(test, feature = "vault"))]
mod keyboard_tests;
pub(crate) mod kit;
/// Bouncer > Logs (implementation-plan-bouncer-section §7).
mod logs;
#[cfg(feature = "vault")]
pub(crate) mod mail_tasks;
/// New credential entry points and local paste detection.
#[cfg(feature = "vault")]
pub(crate) mod new_credential;
/// The lifecycle of the Mac's own node in the window (ADR 0037).
#[cfg(all(test, feature = "vault"))]
mod node_tests;
/// One-time passwords (TOTP) on the credential pages.
#[cfg(feature = "vault")]
pub(crate) mod otp;
#[cfg(all(test, feature = "vault"))]
mod otp_tests;
/// Bouncer > Overview (implementation-plan-bouncer-section §3).
mod overview;
#[cfg(feature = "vault")]
pub(crate) mod owner_check_view;
#[cfg(all(test, feature = "vault"))]
mod owner_tests;
/// The colors by role (implementation-plan-misc M13).
pub(crate) mod palette;
/// An idle window asks for no frame soon.
#[cfg(all(test, feature = "vault"))]
mod repaint_tests;
mod scope_bar;
#[cfg(feature = "vault")]
pub(crate) mod settings;
/// Settings as a view of the window (ADR 0026 §3).
mod settings_view;
/// The Share sheet of a secret or a folder: its public links (ADR 0047).
#[cfg(feature = "vault")]
pub(crate) mod share_sheet;
mod shell;
/// The sidebar: full, as a rail of icons, or floating over the list.
mod sidebar;
#[cfg(feature = "vault")]
pub(crate) mod start;
/// Sync of the vaults through a folder (ADR 0014).
#[cfg(feature = "vault")]
pub(crate) mod sync;
#[cfg(all(test, feature = "vault"))]
mod sync_tests;
#[cfg(feature = "vault")]
pub(crate) mod timeline;
#[cfg(feature = "vault")]
pub(crate) mod updates;
#[cfg(all(test, feature = "vault"))]
mod vault_tests;
/// Several vaults, one open at a time (ADR 0013).
#[cfg(feature = "vault")]
pub(crate) mod vaults;
#[cfg(all(test, feature = "vault"))]
mod wording_tests;

use std::collections::BTreeSet;

use eframe::egui;
#[cfg(feature = "vault")]
use eframe::egui::TextEdit;

use crate::desktop::{DesktopApp, StatusKind};

/// The color behind the window, of the current appearance.
pub(crate) fn window_color() -> egui::Color32 {
    kit::palette().window
}

#[cfg(feature = "vault")]
pub(crate) use settings::rows as settings_rows;
#[cfg(feature = "vault")]
pub(crate) use settings_view::{SettingsSection, open as open_settings};

/// Byte capacity of a passphrase field. A field holds at most `MAX_PASSPHRASE_BYTES`
/// characters, and a character has at most 4 bytes, so typing never moves the text
/// (key-memory review F4).
#[cfg(feature = "vault")]
pub(crate) const PASSPHRASE_CAPACITY: usize = 4 * crate::vault::MAX_PASSPHRASE_BYTES;
/// Byte capacity of an item secret field, with the same rule. The vault takes at most
/// 65536 bytes in a field value (`MAX_FIELD_VALUE_BYTES` in `src/vault/types.rs`).
#[cfg(feature = "vault")]
const SECRET_VALUE_CAPACITY: usize = 4 * 65_536;
/// The passphrase field of the start screens (create, unlock, restore).
#[cfg(feature = "vault")]
const VAULT_PASSPHRASE_FIELD: &str = "vault-passphrase";
/// The second passphrase field when the owner creates a vault.
#[cfg(feature = "vault")]
const VAULT_REPEAT_FIELD: &str = "vault-passphrase-repeat";
/// The passphrase field of the owner check.
#[cfg(feature = "vault")]
pub(crate) const OWNER_CHECK_FIELD: &str = "owner-check-passphrase";
/// The passphrase field of the Touch ID setup.
#[cfg(feature = "vault")]
pub(crate) const TOUCH_ID_SETUP_FIELD: &str = "touch-id-setup-passphrase";
/// The fields of the passphrase change sheet.
#[cfg(feature = "vault")]
const CHANGE_FIELDS: [&str; 3] = ["passphrase-current", "passphrase-new", "passphrase-repeat"];
/// Every passphrase field.
#[cfg(feature = "vault")]
const PASSPHRASE_FIELDS: [&str; 7] = [
    VAULT_PASSPHRASE_FIELD,
    VAULT_REPEAT_FIELD,
    CHANGE_FIELDS[0],
    CHANGE_FIELDS[1],
    CHANGE_FIELDS[2],
    OWNER_CHECK_FIELD,
    TOUCH_ID_SETUP_FIELD,
];
/// The item forms that have secret fields.
#[cfg(feature = "vault")]
const SECRET_FORMS: [&str; 2] = ["add", "edit"];
/// The secret fields of an item form. They match [`super::owner_store::SecretForm::fields_mut`].
#[cfg(feature = "vault")]
const SECRET_FORM_FIELDS: [&str; 5] = ["token", "password", "private", "phrase", "custom"];

/// A global widget ID for a secret field, so the app can clear its undo history from
/// any place.
#[cfg(feature = "vault")]
fn secret_field_id(salt: &str) -> egui::Id {
    egui::Id::new(("apassy-secret-field", salt))
}

/// Forget the undo history of one secret field (key-memory review F1). Without this,
/// Cmd+Z in the field brings back the text after the app took it.
#[cfg(feature = "vault")]
pub(crate) fn forget_secret_field(ctx: &egui::Context, salt: &str) {
    let id = secret_field_id(salt);
    if let Some(mut state) = TextEdit::load_state(ctx, id) {
        state.clear_undoer();
        TextEdit::store_state(ctx, id, state);
    }
}

/// Forget the undo history of each field in an item secret form, with the hidden
/// custom details.
#[cfg(feature = "vault")]
fn forget_secret_form(ctx: &egui::Context, form: &str) {
    for field in SECRET_FORM_FIELDS {
        forget_secret_field(ctx, &format!("{form}-{field}"));
    }
    for index in 0..super::owner_store::MAX_DETAILS {
        forget_secret_field(ctx, &format!("{form}-detail-{index}"));
    }
}

/// Forget the undo history of every passphrase and secret field. The app calls this on
/// lock.
#[cfg(feature = "vault")]
pub(crate) fn forget_all_secret_fields(ctx: &egui::Context) {
    for salt in PASSPHRASE_FIELDS {
        forget_secret_field(ctx, salt);
    }
    for form in SECRET_FORMS {
        forget_secret_form(ctx, form);
    }
}

/// Give `value` its full capacity before typing starts (key-memory review F4). A
/// field with text moves once. The old buffer is erased.
#[cfg(feature = "vault")]
fn presize(value: &mut String, capacity: usize) {
    use zeroize::Zeroize;

    if value.capacity() >= capacity {
        return;
    }
    let mut sized = String::with_capacity(capacity);
    sized.push_str(value);
    value.zeroize();
    *value = sized;
}

/// A masked field for a passphrase or a secret. `capacity` is the byte capacity. The
/// field takes at most `capacity / 4` characters, so the text never grows past the
/// buffer (key-memory review F4). The widget ID is global ([`secret_field_id`]), so
/// the app can clear the undo history (F1).
#[cfg(feature = "vault")]
pub(crate) fn secure_input(
    ui: &mut egui::Ui,
    salt: &str,
    value: &mut String,
    capacity: usize,
    placeholder: &str,
) -> egui::Response {
    presize(value, capacity);
    let response = ui.add(
        TextEdit::singleline(value)
            .password(true)
            .id(secret_field_id(salt))
            .char_limit(capacity / 4)
            .hint_text(kit::text(placeholder, kit::Font::Body).color(kit::palette().tertiary))
            .margin(kit::FIELD_MARGIN)
            .desired_width(f32::INFINITY),
    );
    kit::claim_first_field(&response);
    response
}

/// The size of a new main window, and its smallest size.
pub(crate) const DEFAULT_WINDOW: (f32, f32) = (1180.0, 800.0);
pub(crate) const MIN_WINDOW: (f32, f32) = (900.0, 600.0);

/// The vault file of Apassy 0.2. The agent profile denies this directory (isolation,
/// §1). New vaults go to `vaults/` in the same directory (ADR 0013).
#[cfg(feature = "vault")]
pub(crate) fn default_vault_path() -> std::path::PathBuf {
    crate::vaults::legacy_vault_path(&crate::paths::data_dir())
}

/// Navigation and sheet state of the drawing code. It holds no secret text: typed
/// secrets live in [`super::owner_store::OwnerUiState`], which erases them.
#[derive(Default)]
pub(crate) struct UiState {
    /// The sheet over the window, if any.
    pub(crate) sheet: Option<Sheet>,
    /// The scope of the Bouncer pages ("Showing … in …"), one for all four.
    pub(crate) activity_scope: bouncer::ActivityScope,
    /// What the Bouncer pages show, computed at most once per 2 seconds.
    pub(crate) bouncer: bouncer::BouncerCache,
    /// The filters, the selection, and the open row of Logs.
    pub(crate) logs: logs::State,
    /// The open agent page of Agents and its open groups.
    pub(crate) agent_page: agents_page::State,
    /// The filters of History in Decisions.
    pub(crate) decision_history: decisions_bouncer::State,
    /// The demo build: the frame of the mockup that the Bouncer pages show.
    #[cfg(not(feature = "vault"))]
    pub(crate) demo_frame: demo::BouncerFrame,
    /// The sheet closes when the owner check for its action ends with success. The
    /// value is the status sequence number at the time of the request.
    #[cfg(feature = "vault")]
    pub(crate) close_after_check: Option<u64>,
    /// The status message on screen and the time it first showed.
    toast_shown: Option<(u64, f64)>,
    /// The status message that the owner closed.
    toast_closed: u64,
    /// Keyboard focus across sheets and pages.
    pub(crate) focus: focus::FocusState,
    /// Open disclosure groups.
    #[cfg_attr(not(feature = "vault"), allow(dead_code))]
    expanded: BTreeSet<String>,
    /// The step of the start screens.
    #[cfg(feature = "vault")]
    pub(crate) start: start::Step,
    /// The folders that Settings › Tools › Agent host health inspects. `None`: the
    /// folders of the environment (`HostDirs::from_env`).
    #[cfg(feature = "vault")]
    pub(crate) host_dirs: Option<agent_onboarding::HostDirs>,
    /// The owner collapsed the sidebar to its icons in a wide window (⌃⌘S or the
    /// sidebar button). `ui.json` keeps it across restarts.
    pub(crate) sidebar_hidden: bool,
    /// In a narrow window, the owner opened the sidebar: it floats over the list until
    /// a choice or a click outside it.
    pub(crate) sidebar_float: bool,
    /// The folders whose subfolders the sidebar shows, by UUID.
    pub(crate) open_folders: BTreeSet<String>,
    /// "Show agents on the iPhone" is off (relay-feed-v1 section 8). `ui.json` keeps it.
    pub(crate) feed_off: bool,
    /// The owner closed the once-only notice of the end of Wi-Fi pairing (ADR 0028 stage
    /// 3). `ui.json` keeps it: it is for this Mac, not for a vault.
    #[cfg(feature = "vault")]
    pub(crate) wifi_notice_seen: bool,
    /// The order of the credential list: newest first, or by name. `ui.json` keeps it.
    #[cfg(feature = "vault")]
    pub(crate) list_order: crate::desktop::ui_prefs::ListOrder,
    /// Settings > Devices: its sheets, the node cache, and the demo frame.
    pub(crate) devices: devices::State,
    /// Settings > Connect: its sheet, the account and its worker, and the demo frame.
    pub(crate) connect: connect::State,
    /// Settings > Tools > Passkeys (macOS): the kept state of the AutoFill provider.
    #[cfg(feature = "vault")]
    pub(crate) autofill: autofill_provider::State,
    /// The shared vaults in the sidebar (ADR 0026 §6). Nothing fills it until the vault
    /// keeps shared vaults; the tests draw synthetic ones.
    pub(crate) shared_vaults: Vec<sidebar::SharedVaultRow>,
    /// The section that Settings shows.
    pub(crate) settings_section: settings_view::SettingsSection,
    /// The selected question of Decisions.
    #[cfg(feature = "vault")]
    pub(crate) decisions: decisions::State,
    /// The note that the owner edits on an agent page.
    #[cfg(feature = "vault")]
    pub(crate) agents: agents::State,
    /// The groups of the "Find duplicates" sheet. Titles and labels, no value.
    #[cfg(feature = "vault")]
    pub(crate) duplicates: duplicates::State,
    /// The duplicate sets of the credential list (IDs only), read again on a change.
    #[cfg(feature = "vault")]
    pub(crate) duplicate_list: duplicates::ListCache,
    /// The name field of the New Folder and Rename sheets.
    #[cfg(feature = "vault")]
    pub(crate) folder_name: String,
    /// The folder that the Move sheet selects. `None`: the top level.
    #[cfg(feature = "vault")]
    pub(crate) move_target: Option<String>,
    #[cfg(feature = "vault")]
    pub(crate) create_folder: Option<String>,
    #[cfg(feature = "vault")]
    pub(crate) selected_items: BTreeSet<u64>,
    /// The focused library row, captured by the list for native Select All.
    #[cfg(feature = "vault")]
    pub(crate) native_library_focus: Option<egui::Id>,
    #[cfg(feature = "vault")]
    pub(crate) selection_anchor: Option<u64>,
    /// Scroll a newly saved row into view once, without moving keyboard focus.
    #[cfg(feature = "vault")]
    pub(crate) reveal_item: Option<u64>,
    #[cfg(feature = "vault")]
    pub(crate) search_all: bool,
    #[cfg(feature = "vault")]
    pub(crate) move_undo: Vec<crate::vault::ItemFolderMove>,
    /// What [`UiState::move_undo`] gives back: a move, an add, or a remove.
    #[cfg(feature = "vault")]
    pub(crate) move_undo_kind: folders::FolderUndo,
    #[cfg(feature = "vault")]
    pub(crate) notification_destination: Option<crate::desktop::notify::NotificationDestination>,
    #[cfg(feature = "vault")]
    notification_epoch: Option<[u8; 32]>,
    /// A window of Apassy had the focus in the last frame ([`watch_activation`]).
    #[cfg(feature = "vault")]
    app_active: bool,
    /// `ui.json`. Only the window sets it, so a test never writes the real folder.
    #[cfg(feature = "vault")]
    prefs_path: Option<std::path::PathBuf>,
    /// The filter of the credential list.
    #[cfg(feature = "vault")]
    pub(crate) credential_filter: items::Filter,
    /// ⌘F: the search field takes the focus in the next frame.
    #[cfg(feature = "vault")]
    pub(crate) focus_search: bool,
    #[cfg(feature = "vault")]
    pub(crate) credential_search_focused: bool,
    /// The Name field of the add form takes the focus in the next frame, after the
    /// owner picked a kind with the keyboard.
    #[cfg(feature = "vault")]
    pub(crate) focus_form_name: bool,
    /// "Add website…" opened the edit sheet: its Website field takes the focus.
    #[cfg(feature = "vault")]
    pub(crate) focus_form_website: bool,
    #[cfg(feature = "vault")]
    pub(crate) discard_item_changes: bool,
    #[cfg(feature = "vault")]
    pub(crate) discard_item_kind_change: bool,
    #[cfg(feature = "vault")]
    pub(crate) setup_host: usize,
    #[cfg(feature = "vault")]
    pub(crate) agent_setup: agent_setup::SetupState,
    /// "Connect an Agent": the host and the connection that waits for the owner check.
    #[cfg(feature = "vault")]
    pub(crate) agent_onboarding: agent_onboarding::State,
    /// The newly adopted vault whose local agent setup is still offered.
    #[cfg(feature = "vault")]
    pub(crate) setup_vault: Option<String>,
    /// The first field of a start screen takes the focus, after a step change.
    #[cfg(feature = "vault")]
    pub(crate) focus_start_field: bool,
    /// The field of a start screen to fix after a failed submit: it takes the focus once.
    #[cfg(feature = "vault")]
    pub(crate) fix_field: Option<&'static str>,
    /// The error of a form, shown in the form.
    #[cfg(feature = "vault")]
    pub(crate) form_error: Option<FormError>,
}

/// An error of a form. It stands in the form, under the fields, not in a toast at the
/// edge of the window. It goes when the form is not on the screen any more, and when the
/// owner types in the field it is about.
#[cfg(feature = "vault")]
#[derive(Debug)]
pub(crate) struct FormError {
    pub(crate) form: &'static str,
    pub(crate) text: String,
    /// The form drew it in this frame.
    drawn: bool,
}

#[cfg(feature = "vault")]
impl DesktopApp {
    /// Show `message` in `form` ([`form_error`]) instead of a toast. The status text keeps
    /// the message.
    pub(crate) fn set_form_err(&mut self, form: &'static str, message: impl Into<String>) {
        let message = message.into();
        self.set_err(message.clone());
        self.ui.toast_closed = self.status_seq;
        self.ui.form_error = Some(FormError {
            form,
            text: message,
            drawn: true,
        });
    }

    /// Run `action`; an error that it reports goes to `form` instead of a toast.
    pub(crate) fn in_form(&mut self, form: &'static str, action: impl FnOnce(&mut Self)) {
        let seq = self.status_seq;
        action(self);
        if self.status_seq != seq && self.status_kind == crate::desktop::StatusKind::Error {
            let message = self.status_text.clone();
            self.set_form_err(form, message);
        }
    }

    /// The owner typed again in `form`: its error goes.
    pub(crate) fn clear_form_err(&mut self, form: &'static str) {
        if self
            .ui
            .form_error
            .as_ref()
            .is_some_and(|error| error.form == form)
        {
            self.ui.form_error = None;
        }
    }
}

/// The error of `form`, when it has one: red text in the form.
#[cfg(feature = "vault")]
pub(crate) fn form_error(app: &mut DesktopApp, ui: &mut egui::Ui, form: &'static str) {
    let Some(error) = app
        .ui
        .form_error
        .as_mut()
        .filter(|error| error.form == form)
    else {
        return;
    };
    error.drawn = true;
    ui.add_space(6.0);
    kit::tone_note(ui, error.text.as_str(), kit::Tone::Critical);
    ui.add_space(6.0);
}

/// At the end of a frame: the error of a form that did not draw goes.
#[cfg(feature = "vault")]
fn end_form_error(app: &mut DesktopApp) {
    if let Some(error) = app.ui.form_error.as_mut() {
        if error.drawn {
            error.drawn = false;
        } else {
            app.ui.form_error = None;
        }
    }
}

#[cfg_attr(not(feature = "vault"), allow(dead_code))]
impl UiState {
    pub(crate) fn is_expanded(&self, key: &str) -> bool {
        self.expanded.contains(key)
    }

    pub(crate) fn set_expanded(&mut self, key: &str, open: bool) {
        if open {
            self.expanded.insert(key.to_owned());
        } else {
            self.expanded.remove(key);
        }
    }

    /// Read `ui.json` in `data_dir`, and keep its path for the next saves. A missing or
    /// broken file gives the defaults.
    #[cfg(feature = "vault")]
    pub(crate) fn load_prefs(&mut self, data_dir: std::path::PathBuf) {
        let path = crate::desktop::ui_prefs::UiPrefs::path(&data_dir);
        let prefs = crate::desktop::ui_prefs::UiPrefs::load(&path);
        self.sidebar_hidden = prefs.sidebar_hidden;
        self.open_folders = prefs.open_folders;
        self.feed_off = prefs.feed_off;
        self.wifi_notice_seen = prefs.wifi_notice_seen;
        self.list_order = prefs.list_order;
        self.prefs_path = Some(path);
    }

    /// Write `ui.json` when the window loaded it. A failed write is not an error for the
    /// owner: the setting then lasts until the quit.
    fn save_prefs(&self) {
        #[cfg(feature = "vault")]
        if let Some(path) = &self.prefs_path {
            let prefs = crate::desktop::ui_prefs::UiPrefs {
                sidebar_hidden: self.sidebar_hidden,
                open_folders: self.open_folders.clone(),
                feed_off: self.feed_off,
                wifi_notice_seen: self.wifi_notice_seen,
                list_order: self.list_order,
            };
            let _ = prefs.save(path);
        }
    }

    /// Collapse the sidebar to its icons or expand it, and keep the choice.
    pub(crate) fn toggle_sidebar(&mut self) {
        self.sidebar_hidden = !self.sidebar_hidden;
        self.save_prefs();
    }

    /// The sidebar button and ⌃⌘S. In a narrow window the sidebar is a rail: the
    /// button opens it over the list, or closes it. That choice is not kept.
    pub(crate) fn toggle_sidebar_in(&mut self, narrow: bool) {
        if narrow {
            self.sidebar_float = !self.sidebar_float;
        } else {
            self.sidebar_float = false;
            self.toggle_sidebar();
        }
    }

    /// The owner closed the Wi-Fi notice: it never shows again on this Mac.
    #[cfg(feature = "vault")]
    pub(crate) fn set_wifi_notice_seen(&mut self) {
        self.wifi_notice_seen = true;
        self.save_prefs();
    }

    /// Order the credential list newest first or by name, and keep the choice.
    #[cfg(feature = "vault")]
    pub(crate) fn set_list_order(&mut self, order: crate::desktop::ui_prefs::ListOrder) {
        if self.list_order != order {
            self.list_order = order;
            self.save_prefs();
        }
    }

    /// Turn "Show agents on the iPhone" off or on, and keep the choice.
    // Unused since Settings > Devices lists every device itself (plan S2–S3, unit N7).
    #[allow(dead_code)]
    pub(crate) fn set_feed_off(&mut self, off: bool) {
        self.feed_off = off;
        self.save_prefs();
    }

    /// Show or hide the subfolders of a folder in the sidebar, and keep the choice.
    pub(crate) fn toggle_folder(&mut self, uuid: &str) {
        if !self.open_folders.remove(uuid) {
            self.open_folders.insert(uuid.to_owned());
        }
        self.save_prefs();
    }
}

/// A sheet over the window. Item sheets act on the selected item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sheet {
    /// Add a credential. The first step picks the kind.
    AddItem {
        kind_chosen: bool,
    },
    EditItem,
    #[cfg(feature = "vault")]
    Declaration,
    #[cfg(feature = "vault")]
    Variable,
    #[cfg(feature = "vault")]
    Connector,
    /// "Connect an Agent": pick the host, then one owner check (ADR 0025 §2).
    #[cfg(feature = "vault")]
    RegisterAgent,
    /// Archive the selected item.
    #[cfg(feature = "vault")]
    ArchiveItem,
    /// "Disconnect AGENT…": a local agent, or a remote one (then also on the node).
    #[cfg(feature = "vault")]
    RevokeAgent {
        agent_id: u64,
        name: String,
    },
    /// "Choose Credentials…" of an agent page: the credentials that it may use.
    #[cfg(feature = "vault")]
    ChooseCredentials {
        agent_id: u64,
        name: String,
    },
    #[cfg(feature = "vault")]
    ChangePassphrase,
    #[cfg(feature = "vault")]
    Backup,
    #[cfg(feature = "vault")]
    Restore,
    /// Rename a vault, remove it from the list, or a missing vault file (ADR 0013).
    #[cfg(feature = "vault")]
    Vault(vaults::VaultSheet),
    /// Import from 1Password.
    #[cfg(feature = "vault")]
    Import,
    /// Find duplicates and merge them.
    #[cfg(feature = "vault")]
    Duplicates,
    /// Remove every paired iPhone and make a new certificate (ADR 0020).
    #[cfg(feature = "vault")]
    ResetCompanion,
    /// "+" and ⌘N: Login, Paste, or Other creation entry points.
    #[cfg(feature = "vault")]
    NewCredential,
    /// Move a credential to a folder (ADR 0026 §5).
    #[cfg(feature = "vault")]
    MoveToFolder {
        item_id: u64,
    },
    #[cfg(feature = "vault")]
    MoveItemsToFolder {
        item_ids: Vec<u64>,
    },
    /// Add credentials to one more folder (ADR 0047 §2).
    #[cfg(feature = "vault")]
    AddToFolder {
        item_ids: Vec<u64>,
    },
    #[cfg(feature = "vault")]
    MoveFolder {
        uuid: String,
    },
    /// A new folder in `parent` (`None`: the top level).
    #[cfg(feature = "vault")]
    NewFolder {
        parent: Option<String>,
    },
    #[cfg(feature = "vault")]
    RenameFolder {
        uuid: String,
    },
    /// Delete a folder. Its credentials move to its parent.
    #[cfg(feature = "vault")]
    DeleteFolder {
        uuid: String,
    },
    /// "Share…" of a credential: its public links (ADR 0047).
    #[cfg(feature = "vault")]
    Share {
        item_id: u64,
    },
    /// "Share…" of a folder: the public links of the folder with its subfolders.
    #[cfg(feature = "vault")]
    ShareFolder {
        uuid: String,
    },
    /// "Use My Server": the address, the token and the consent of the bouncer brain
    /// host (ADR 0035). The draft with the token is in `app.bouncer_host.draft`.
    #[cfg(feature = "vault")]
    BrainHosting,
}

pub(crate) fn apply_style(ctx: &egui::Context) {
    kit::apply_theme(ctx);
}

#[cfg(feature = "vault")]
pub(crate) fn invalidate_notifications(app: &mut DesktopApp) {
    if app.ui.notification_destination.is_some() {
        app.ui.notification_destination =
            Some(crate::desktop::notify::NotificationDestination::Requests);
    }
    app.ui.decisions = Default::default();
}

/// Apassy became active: one of its windows took the focus. A click on a notification
/// starts the notifier, which opens Apassy: a reopen brings back a hidden or minimized
/// window, and the window that comes to the front takes the focus. The notification
/// center then asks the notifier for the click at once, not on a timer.
#[cfg(feature = "vault")]
pub(crate) fn watch_activation(app: &mut DesktopApp, ctx: &egui::Context) {
    // The raw input: eframe updates it also in a tick of a hidden window (`run_logic`).
    let active = ctx.input(|input| {
        input.raw.focused
            || input
                .raw
                .viewports
                .values()
                .any(|viewport| viewport.focused == Some(true))
    });
    if active
        && !app.ui.app_active
        && let Some(center) = &app.owner.notifications
    {
        center.app_activated();
    }
    app.ui.app_active = active;
}

#[cfg(feature = "vault")]
pub(crate) fn poll_notifications(app: &mut DesktopApp) {
    let epoch = app.owner_ui.session.epoch();
    if app.ui.notification_epoch.is_some() && app.ui.notification_epoch != epoch {
        invalidate_notifications(app);
    }
    app.ui.notification_epoch = epoch;
    if let Some(destination) = app
        .owner
        .notifications
        .as_ref()
        .and_then(|center| center.take_activation())
    {
        app.ui.notification_destination = Some(destination);
    }
}

#[cfg(all(feature = "vault", any(target_os = "macos", test)))]
pub(super) fn native_menu_context(
    app: &DesktopApp,
    ctx: &egui::Context,
) -> super::native_menu::Context {
    let focus = ctx.memory(|memory| memory.focused());
    let owner_busy = app.owner_check_in_main_window()
        || app.owner_ui.fresh_token.is_some()
        || app.learning.inspected.is_some();
    let blocked = owner_busy
        || app.ui.sheet.is_some()
        || app.pending_delete
        || ctx.memory(|memory| memory.top_modal_layer()).is_some()
        || egui::Popup::is_any_open(ctx);
    let selected: Vec<u64> = if app.ui.selected_items.is_empty() {
        app.selected_item_id
            .as_deref()
            .and_then(|id| id.parse().ok())
            .into_iter()
            .collect()
    } else {
        app.ui.selected_items.iter().copied().collect()
    };
    let folder_exists = match &app.place {
        super::Place::Folder(Some(uuid)) => folders::FolderTree::load(app).get(uuid).is_some(),
        _ => false,
    };
    // One metadata-only ID listing, regardless of selection size. This includes
    // archived/legacy items without requiring a sync UUID or loading their fields.
    let selection_exists = !selected.is_empty()
        && app
            .owner_ui
            .session
            .with_vault(|vault| vault.items_in_folder(None, true))
            .is_some_and(|result| {
                result.is_ok_and(|ids| selected.iter().all(|id| ids.binary_search(id).is_ok()))
            });
    // "Remove from This Folder": every selected credential is in the folder of the list.
    let in_folder =
        matches!(&app.place, super::Place::Folder(Some(_))) && !selected.is_empty() && {
            let tree = folders::FolderTree::load(app);
            selected
                .iter()
                .all(|id| tree.directly_in(&app.place, *id).is_some())
        };
    super::native_menu::Context {
        epoch: app.owner_ui.session.epoch(),
        path: app
            .owner_ui
            .session
            .location()
            .map(std::path::Path::to_path_buf),
        place: app.place.clone(),
        selected,
        detail: app.selected_item_id.clone(),
        search: app.search.clone(),
        filter: match app.ui.credential_filter {
            items::Filter::All => 0,
            items::Filter::Conflicts => 1,
            items::Filter::Archived => 2,
            items::Filter::Duplicates => 3,
        },
        search_all: app.ui.search_all,
        sheet: app.ui.sheet.clone(),
        focus,
        text: ctx.text_edit_focused(),
        library: app.place.is_credentials()
            && focus.is_some()
            && focus == app.ui.native_library_focus,
        blocked,
        owner_busy,
        owner_identity: app.owner.check.as_ref().map(|dialog| dialog.identity),
        owner_text_input: ctx.text_edit_focused()
            && focus == Some(secret_field_id(OWNER_CHECK_FIELD))
            && app
                .owner
                .check
                .as_ref()
                .is_some_and(|dialog| dialog.running.is_none() && dialog.request.is_ready()),
        folder_exists,
        selection_exists,
        undo: app.ui.move_undo.clone(),
        undo_kind: app.ui.move_undo_kind,
        in_folder,
    }
}

#[cfg(all(feature = "vault", any(target_os = "macos", test)))]
pub(super) fn native_menu_command(
    app: &mut DesktopApp,
    ctx: &egui::Context,
    command: super::native_menu::Command,
    text: bool,
) {
    use super::native_menu::Command;
    use egui::{Event, Key, Modifiers};
    let key = match command {
        Command::NewCredential => Some((Key::N, false)),
        Command::MoveItems => Some((Key::M, true)),
        Command::Undo => Some((Key::Z, false)),
        Command::Redo => Some((Key::Z, true)),
        Command::SelectAll => Some((Key::A, false)),
        Command::Cut => Some((Key::X, false)),
        Command::Copy => Some((Key::C, false)),
        Command::Paste => Some((Key::V, false)),
        _ => None,
    };
    // AppKit normally consumes accelerators; also discard a duplicate delivery
    // before injecting egui text/list input or invoking an organization action.
    if let Some((key, shift)) = key {
        ctx.input_mut(|input| {
            input.events.retain(|event| {
                !matches!(event,
            Event::Key { key: event_key, modifiers, .. }
                if *event_key == key && modifiers.command && modifiers.shift == shift)
            })
        });
    }
    let event = match command {
        Command::Cut => Some(Event::Cut),
        Command::Copy => Some(Event::Copy),
        Command::Paste => {
            match arboard::Clipboard::new().and_then(|mut clipboard| clipboard.get_text()) {
                Ok(value) => Some(Event::Paste(value)),
                Err(_) => {
                    app.set_err("Text could not be pasted from the clipboard.");
                    None
                }
            }
        }
        Command::Undo | Command::Redo if text => key.map(|(key, shift)| Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: if shift {
                Modifiers::COMMAND | Modifiers::SHIFT
            } else {
                Modifiers::COMMAND
            },
        }),
        Command::SelectAll => Some(Event::Key {
            key: Key::A,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::COMMAND,
        }),
        Command::Undo => {
            folders::undo_move(app);
            None
        }
        Command::NewCredential => {
            app.show_credentials();
            app.ui.sheet = Some(Sheet::NewCredential);
            None
        }
        Command::NewFolder => {
            let parent = folders::FolderTree::load(app).folder_of_place(&app.place);
            folders::open_new(app, parent);
            None
        }
        Command::MoveItems => {
            folders::open_move_many(app);
            None
        }
        Command::AddToFolder => {
            let ids = folders::chosen_items(app);
            folders::open_add(app, ids);
            None
        }
        Command::RemoveFromFolder => {
            if let super::Place::Folder(Some(uuid)) = app.place.clone() {
                let ids = folders::chosen_items(app);
                folders::remove_items(app, &ids, &uuid);
            }
            None
        }
        Command::RenameFolder | Command::MoveFolder | Command::DeleteFolder => {
            if let super::Place::Folder(Some(uuid)) = app.place.clone() {
                match command {
                    Command::RenameFolder => folders::open_rename(app, &uuid),
                    Command::MoveFolder => folders::open_move_folder(app, uuid),
                    Command::DeleteFolder => folders::open_delete(app, &uuid),
                    _ => unreachable!(),
                }
            }
            None
        }
        Command::Redo => None,
    };
    if let Some(event) = event {
        ctx.input_mut(|input| input.events.push(event));
    }
}

pub(crate) fn draw(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let ctx = ui.ctx().clone();
    #[cfg(target_os = "linux")]
    shell::window_keys(&ctx);
    focus::begin_frame(&mut app.ui.focus, &ctx);
    #[cfg(feature = "vault")]
    {
        poll_notifications(app);
        app.poll_owner_flows(&ctx);
        app.poll_sync(&ctx);
        if let Some(id) = app.sync.adopted_vault.take() {
            app.ui.setup_vault = Some(id);
        }
        if app.ui.setup_vault.as_ref() != app.vault_list.current.as_ref() {
            app.ui.setup_vault = None;
        }
        close_sheet_after_check(app);
        if !app.owner_ui.session.has_file() || app.owner_ui.session.is_locked() {
            // A lock also hides a token that the owner did not dismiss, and leaves
            // Settings: it shows the settings of the open vault.
            app.owner_ui.fresh_token = None;
            app.ui.agent_setup = Default::default();
            app.ui.agent_onboarding = Default::default();
            app.ui.agents = Default::default();
            app.ui.agent_page = Default::default();
            app.ui.bouncer.clear();
            app.ui.logs = Default::default();
            app.ui.decision_history = Default::default();
            invalidate_notifications(app);
            app.ui.move_undo.clear();
            app.ui.selected_items.clear();
            app.ui.selection_anchor = None;
            app.ui.reveal_item = None;
            app.ui.sheet = None;
            if app.place == crate::desktop::Place::Settings {
                app.place = crate::desktop::Place::CREDENTIALS;
            }
            app.import.forget();
            app.ui.duplicates = Default::default();
            app.ui.duplicate_list = Default::default();
            #[cfg(target_os = "macos")]
            super::native_menu::process(app, &ctx);
            start::draw(app, ui);
        } else {
            shell::draw(app, ui);
        }
    }
    #[cfg(not(feature = "vault"))]
    shell::draw(app, ui);
    draw_toast(app, &ctx);
    #[cfg(feature = "vault")]
    owner_check_view::draw(app, &ctx);
    #[cfg(feature = "vault")]
    end_form_error(app);
    focus::end_frame(&mut app.ui.focus, &ctx);
}

/// True when the floating question window shows `question` now, as its owner check
/// began: first, unexpired and unchanged ([`decisions::window_shows_question`]).
#[cfg(feature = "vault")]
pub(crate) fn window_shows_question(
    app: &crate::desktop::DesktopApp,
    question: &crate::desktop::owner_check::WindowQuestion,
) -> bool {
    decisions::window_shows_question(app, question)
}

/// Close the sheet. Typed secrets of its form and their undo history are erased.
pub(crate) fn close_sheet(app: &mut DesktopApp, ctx: &egui::Context) {
    let _ = ctx;
    #[cfg(feature = "vault")]
    {
        app.ui.discard_item_changes = false;
        app.ui.discard_item_kind_change = false;
        app.files.forget();
    }
    #[cfg(feature = "vault")]
    match app.ui.sheet.take() {
        Some(Sheet::AddItem { .. }) => {
            app.owner_ui.add_secrets.clear();
            forget_secret_form(ctx, "add");
        }
        Some(Sheet::EditItem) => {
            app.owner_ui.edit_secrets.clear();
            forget_secret_form(ctx, "edit");
        }
        Some(Sheet::ChangePassphrase) => {
            use zeroize::Zeroize;
            app.owner_ui.passphrase_current.zeroize();
            app.owner_ui.passphrase_new.zeroize();
            app.owner_ui.passphrase_repeat.zeroize();
            for field in CHANGE_FIELDS {
                forget_secret_field(ctx, field);
            }
        }
        Some(Sheet::Restore) => {
            use zeroize::Zeroize;
            app.owner_ui.passphrase.zeroize();
            forget_secret_field(ctx, VAULT_PASSPHRASE_FIELD);
        }
        Some(Sheet::Import) => app.import.forget(),
        Some(Sheet::BrainHosting) => crate::desktop::brain_hosting_ui::forget(app, ctx),
        Some(Sheet::Duplicates) => {
            app.ui.duplicates = Default::default();
            app.import.forget();
        }
        _ => {}
    }
    #[cfg(not(feature = "vault"))]
    {
        app.ui.sheet = None;
    }
}

/// ⌘S in a sheet. It does nothing while the owner check is over the sheet.
pub(crate) fn save_pressed(app: &DesktopApp, ctx: &egui::Context) -> bool {
    #[cfg(feature = "vault")]
    if app.owner_check_in_main_window() {
        return false;
    }
    let _ = app;
    kit::save_shortcut(ctx)
}

/// Ask for the owner check from a sheet. The sheet closes when the action succeeds, and
/// stays open after a cancel or an error.
#[cfg(feature = "vault")]
pub(crate) fn ask_owner_from_sheet(
    app: &mut DesktopApp,
    request: crate::desktop::owner_check::OwnerRequest,
    ctx: &egui::Context,
) {
    app.ui.close_after_check = Some(app.status_seq);
    app.ask_owner(request, Some(ctx));
}

#[cfg(feature = "vault")]
fn close_sheet_after_check(app: &mut DesktopApp) {
    let Some(seq) = app.ui.close_after_check else {
        return;
    };
    if app.owner.check.is_some() {
        return;
    }
    app.ui.close_after_check = None;
    if app.status_seq > seq && app.status_kind == StatusKind::Ok {
        app.ui.sheet = None;
    }
}

/// How long a result stays on screen. An error stays until the owner closes it.
const TOAST_SECONDS: f64 = 4.5;
const TOAST_FADE: f64 = 0.35;

fn draw_toast(app: &mut DesktopApp, ctx: &egui::Context) {
    if app.status_text.is_empty() || app.ui.toast_closed == app.status_seq {
        return;
    }
    let now = ctx.input(|input| input.time);
    let shown_at = match app.ui.toast_shown {
        Some((seq, at)) if seq == app.status_seq => at,
        _ => {
            app.ui.toast_shown = Some((app.status_seq, now));
            now
        }
    };
    let error = app.status_kind == StatusKind::Error;
    let age = now - shown_at;
    let opacity = if error || age <= TOAST_SECONDS {
        1.0
    } else if age <= TOAST_SECONDS + TOAST_FADE {
        (1.0 - (age - TOAST_SECONDS) / TOAST_FADE) as f32
    } else {
        return;
    };
    if !error {
        let wait = if age < TOAST_SECONDS {
            TOAST_SECONDS - age
        } else {
            0.016
        };
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(wait));
    }
    let tone = match app.status_kind {
        StatusKind::Ok => kit::Tone::Good,
        StatusKind::Error => kit::Tone::Critical,
        StatusKind::Neutral => kit::Tone::Accent,
    };
    // Escape closes an error message when no sheet or menu is open.
    let escape = error
        && ctx.memory(|memory| memory.top_modal_layer()).is_none()
        && !egui::Popup::is_any_open(ctx)
        && ctx.input(|input| input.key_pressed(egui::Key::Escape));
    if kit::toast(ctx, &app.status_text, tone, opacity, error) || escape {
        app.ui.toast_closed = app.status_seq;
    }
}

/// "project · service", or nothing. The demo list uses it.
#[cfg(not(feature = "vault"))]
pub(super) fn meta_line(project: &str, service: &str) -> String {
    match (project.is_empty(), service.is_empty()) {
        (true, true) => String::new(),
        (false, true) => project.to_owned(),
        (true, false) => service.to_owned(),
        (false, false) => format!("{project} · {service}"),
    }
}

/// The color of the Postgres tile. A database of an unknown engine gets it too, as in
/// the mockup.
const DATABASE_TILE: egui::Color32 = kit::fixed::DATABASE;

/// The icon and the tile color of a credential kind, in the colors of the mockup: a
/// database has the blue Postgres tile and an SSH key the dark gray terminal tile.
pub(super) fn kind_icon(kind: crate::contracts::CredentialKind) -> (kit::Icon, egui::Color32) {
    use crate::contracts::CredentialKind;
    match kind {
        CredentialKind::ApiKey => (kit::Icon::Key, kit::fixed::ORANGE),
        CredentialKind::Login => (kit::Icon::Person, kit::palette().accent),
        CredentialKind::SshKey => (kit::Icon::Terminal, kit::fixed::SSH_KEY),
        CredentialKind::Database => (kit::Icon::Database, DATABASE_TILE),
        CredentialKind::Custom => (kit::Icon::Asterisk, kit::fixed::GRAY),
    }
}

/// The tile of a credential in a list or a header: the tile of its provider when the
/// service or the name names a known one, else the tile of its kind.
pub(super) fn credential_tile(
    kind: crate::contracts::CredentialKind,
    service: &str,
    name: &str,
) -> kit::Tile {
    if let Some((_, tile)) = named_provider(service, name) {
        return tile;
    }
    let (icon, color) = kind_icon(kind);
    kit::Tile::icon(color, icon)
}

/// The provider that the service or the name of a credential names: its label and its
/// tile, such as "Stripe" and the purple S. None without a known provider.
pub(super) fn named_provider(service: &str, name: &str) -> Option<(&'static str, kit::Tile)> {
    use egui::Color32;
    const PROVIDERS: [(&str, &str, Color32); 12] = [
        ("anthropic", "Anthropic", kit::fixed::ANTHROPIC),
        ("github", "GitHub", kit::fixed::GITHUB),
        ("stripe", "Stripe", kit::fixed::STRIPE),
        ("cloudflare", "Cloudflare", kit::fixed::CLOUDFLARE),
        ("fly.io", "Fly.io", kit::fixed::FLY_IO),
        ("openai", "OpenAI", kit::fixed::OPENAI),
        ("aws", "AWS", kit::fixed::AWS),
        ("amazon", "AWS", kit::fixed::AWS),
        ("slack", "Slack", kit::fixed::SLACK),
        ("sentry", "Sentry", kit::fixed::SENTRY),
        ("resend", "Resend", kit::fixed::RESEND),
        ("netflix", "Netflix", kit::fixed::NETFLIX),
    ];
    let words = format!("{} {}", service.to_lowercase(), name.to_lowercase());
    if words.contains("postgres") {
        return Some((
            "Postgres",
            kit::Tile::icon(DATABASE_TILE, kit::Icon::Database),
        ));
    }
    PROVIDERS
        .iter()
        .find(|(needle, _, _)| words.contains(needle))
        .map(|(_, provider, color)| (*provider, kit::Tile::letter(*color, provider)))
}

/// The plural section title of a credential kind, for the demo list.
#[cfg(not(feature = "vault"))]
pub(super) fn kind_plural(kind: crate::contracts::CredentialKind) -> &'static str {
    use crate::contracts::CredentialKind;
    match kind {
        CredentialKind::ApiKey => "API keys",
        CredentialKind::Login => "Logins",
        CredentialKind::SshKey => "SSH keys",
        CredentialKind::Database => "Databases",
        CredentialKind::Custom => "Custom secrets",
    }
}

/// One line about a credential kind, for the add sheet.
#[cfg(feature = "vault")]
pub(super) fn kind_blurb(kind: crate::contracts::CredentialKind) -> &'static str {
    use crate::contracts::CredentialKind;
    match kind {
        CredentialKind::ApiKey => "A token for an HTTP API",
        CredentialKind::Login => "A username and a password",
        CredentialKind::SshKey => "A private key for SSH or Git",
        CredentialKind::Database => "Host, database, user, password",
        CredentialKind::Custom => "Any other secret value",
    }
}

/// The label of an extra item field in the forms.
pub(super) fn extra_label(field: crate::desktop::ExtraField) -> &'static str {
    match field {
        crate::desktop::ExtraField::PublicLabel => "Public key",
        other => other.label(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "vault")]
    use crate::broker::approvals::{OwnerAction, OwnerCheck};
    use crate::desktop::Place;
    use crate::desktop::model::MASKED_VALUE;
    #[cfg(not(feature = "vault"))]
    use crate::desktop::model::REPORTING_ITEM_ID;
    #[cfg(feature = "vault")]
    use crate::desktop::owner_check::OwnerRequest;
    use eframe::egui::{Pos2, RawInput, Rect, Shape, Vec2};

    const DEFAULT_SIZE: Vec2 = Vec2::new(1180.0, 800.0);
    const MIN_SIZE: Vec2 = Vec2::new(900.0, 600.0);
    const TALL_SIZE: Vec2 = Vec2::new(1280.0, 2400.0);

    fn collect_shape_text(shape: &Shape, out: &mut String) {
        match shape {
            Shape::Text(text) => {
                out.push_str(text.galley.text());
                out.push('\n');
            }
            Shape::Vec(nested) => {
                for inner in nested {
                    collect_shape_text(inner, out);
                }
            }
            _ => {}
        }
    }

    /// Draw `frames` frames at `time` and return the text and the shape count of the
    /// last one. A new sheet is invisible in its first frame, while egui measures it.
    fn draw_at(app: &mut DesktopApp, size: Vec2, frames: u32, time: f64) -> (String, usize) {
        let ctx = egui::Context::default();
        let mut text = String::new();
        let mut shape_count = 0;
        for _ in 0..frames {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                time: Some(time),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| draw(app, ui));
            shape_count = output.shapes.len();
            text.clear();
            for clipped in &output.shapes {
                collect_shape_text(&clipped.shape, &mut text);
            }
            output.drop_without_applying_deltas();
        }
        (text, shape_count)
    }

    fn draw_frames(app: &mut DesktopApp, size: Vec2, frames: u32) -> (String, usize) {
        draw_at(app, size, frames, 0.0)
    }

    /// No view shows a synthetic or a stored secret value while it is masked.
    fn assert_masked(text: &str) {
        for canary in ["SYNTH-", "NOT-A-SECRET", "ui-draw-token-canary"] {
            assert!(!text.contains(canary), "a masked value is visible: {text}");
        }
    }

    #[cfg(feature = "vault")]
    const UI_PASS: &str = "ui-draw-pass-ok";
    #[cfg(feature = "vault")]
    const UI_TOKEN: &str = "ui-draw-token-canary";

    /// An unlocked synthetic vault file in the app. The directory must outlive the app.
    #[cfg(feature = "vault")]
    fn app_with_vault(dir: &tempfile::TempDir) -> DesktopApp {
        let mut app = DesktopApp::new();
        let path = dir.path().join("ui.db");
        app.owner_ui
            .session
            .create_file(&path, UI_PASS)
            .expect("create");
        app.owner_ui.session.unlock(UI_PASS).expect("unlock");
        app
    }

    /// An unlocked vault with one API key, selected.
    #[cfg(feature = "vault")]
    fn app_with_item(dir: &tempfile::TempDir) -> (DesktopApp, u64) {
        use crate::desktop::owner_store::SecretForm;

        let mut app = app_with_vault(dir);
        let mut secrets = SecretForm::default();
        secrets.token = UI_TOKEN.to_owned();
        let item = app
            .owner_ui
            .session
            .add(
                &crate::desktop::ItemDraft {
                    name: "Drawn key".to_owned(),
                    project: "ui".to_owned(),
                    ..crate::desktop::ItemDraft::default()
                },
                &secrets,
            )
            .expect("add");
        app.select_item(item.id.to_string());
        (app, item.id)
    }

    #[cfg(feature = "vault")]
    #[test]
    fn adoption_next_steps_belong_only_to_the_adopted_unlocked_vault() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        app.vault_list.current = Some("adopted-test-vault".to_owned());
        app.sync.adopted_vault = app.vault_list.current.clone();
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(
            text.contains(concat!("Use this vault on this ", crate::computer!())),
            "{text}"
        );
        assert!(app.sync.adopted_vault.is_none());
        app.owner_ui.session.lock().expect("lock");
        let (locked, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(
            !locked.contains(concat!("Use this vault on this ", crate::computer!())),
            "{locked}"
        );
        app.owner_ui.session.unlock(UI_PASS).expect("unlock");
        app.vault_list.current = Some("another-vault".to_owned());
        let (other, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(app.ui.setup_vault.is_none());
        assert!(
            !other.contains(concat!("Use this vault on this ", crate::computer!())),
            "{other}"
        );
    }

    /// A proof after a passed passphrase check (goal item A4).
    #[cfg(feature = "vault")]
    fn owner_ok(
        app: &DesktopApp,
        action: crate::broker::approvals::OwnerAction,
    ) -> crate::broker::approvals::OwnerProof {
        app.owner_gate()
            .authorize(action, OwnerCheck::passphrase(UI_PASS))
            .expect("owner check")
    }

    #[cfg(feature = "vault")]
    #[test]
    fn start_screen_without_a_file_offers_create_and_open() {
        let mut app = DesktopApp::new();
        app.sync.offered = true;
        let (text, shape_count) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(shape_count > 0);
        for expected in [
            "Welcome to Apassy",
            "Create my first vault",
            concat!("Use a vault from another ", crate::computer!()),
            "Open a local vault file",
            "Restore from a backup",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        assert!(
            !text.contains("Learning"),
            "no sidebar before a vault: {text}"
        );

        app.ui.start = start::Step::Create;
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(text.contains("Create your vault"), "{text}");
        assert!(
            text.contains("Repeat"),
            "the passphrase is typed two times: {text}"
        );
        assert!(
            text.contains("Apassy cannot recover a lost passphrase. The data is then gone."),
            "{text}"
        );

        // Restore keeps its lead; the placeholders say the rest, so no footer explains
        // the empty file field.
        app.ui.start = start::Step::Restore;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(
            text.contains("each credential waits for your review"),
            "{text}"
        );
        assert!(text.contains("Passphrase of the backup"), "{text}");
        assert!(!text.contains("Leave the file empty"), "{text}");
        assert!(!text.contains("The passphrase is the one of"), "{text}");
        // macOS: the restored file starts without Touch ID unlock, and the form says so.
        if cfg!(target_os = "linux") {
            assert!(!text.contains("Touch ID"), "{text}");
        } else {
            assert!(
                text.contains("Touch ID unlock stays off for the restored file."),
                "{text}"
            );
        }
    }

    /// The two create fields must match. After a mismatch the passphrase stays, the
    /// repeat is empty and takes the focus, and the error stands in the form.
    #[cfg(feature = "vault")]
    #[test]
    fn create_needs_the_same_passphrase_two_times() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = DesktopApp::new();
        let ctx = egui::Context::default();
        app.owner_ui.create_path = dir
            .path()
            .join("new")
            .join("vault.db")
            .display()
            .to_string();
        app.owner_ui.passphrase.push_str("ui-create-pass-1");
        app.owner_ui.passphrase_confirm.push_str("ui-create-pass-2");
        start::create_vault(&mut app, &ctx);
        assert!(!app.owner_ui.session.has_file(), "no file after a mismatch");
        assert!(app.status_text.contains("different"), "{}", app.status_text);
        assert_eq!(app.owner_ui.passphrase, "ui-create-pass-1");
        assert!(app.owner_ui.passphrase_confirm.is_empty());
        assert_eq!(app.ui.fix_field, Some(VAULT_REPEAT_FIELD));
        assert_eq!(
            app.ui.form_error.as_ref().map(|error| error.form),
            Some(start::CREATE_FORM)
        );

        app.owner_ui.passphrase_confirm.push_str("ui-create-pass-1");
        start::create_vault(&mut app, &ctx);
        assert!(app.owner_ui.session.has_file());
        assert!(
            !app.owner_ui.session.is_locked(),
            "create unlocks the new vault"
        );
        assert!(app.owner_ui.passphrase.is_empty());
        assert!(app.owner_ui.passphrase_confirm.is_empty());
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("new"))
            .expect("folder")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "a new data folder is private");
    }

    #[cfg(feature = "vault")]
    #[test]
    fn locked_file_shows_the_unlock_screen_only() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, _) = app_with_item(&dir);
        app.owner_ui.session.lock().expect("lock");
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(text.contains("Apassy is locked"), "{text}");
        assert!(text.contains("Unlock"), "{text}");
        assert!(!text.contains("Drawn key"), "items stay hidden: {text}");
        assert_masked(&text);
    }

    #[cfg(not(feature = "vault"))]
    #[test]
    fn demo_starts_locked_and_says_demo() {
        let mut app = DesktopApp::new();
        assert!(app.model.is_locked());
        let (text, shape_count) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(shape_count > 0);
        assert!(text.contains(crate::desktop::DEMO_BANNER), "{text}");
        assert!(text.contains("Demo data only"), "{text}");
        assert!(text.contains("The demo vault is locked"), "{text}");
        assert!(text.contains("Open vault"), "{text}");
    }

    /// An app with a selected credential in a folder and a synthetic shared vault, and
    /// each place with two texts that it shows.
    #[cfg(feature = "vault")]
    fn app_with_places(dir: &tempfile::TempDir) -> (DesktopApp, Vec<(Place, [&'static str; 2])>) {
        let (mut app, item) = app_with_item(dir);
        let folder = folders::create(&mut app, None, "Drawn folder").expect("folder");
        assert!(folders::move_item(&mut app, item, Some(&folder.uuid)));
        app.ui.shared_vaults = vec![sidebar::SharedVaultRow {
            uuid: "drawn-shared".to_owned(),
            name: "Drawn team".to_owned(),
            color: kit::palette().accent,
        }];
        app.select_item(item.to_string());
        let places = vec![
            (Place::CREDENTIALS, ["All credentials", "Drawn key"]),
            (
                Place::Folder(Some(folder.uuid)),
                ["Drawn folder", "Drawn key"],
            ),
            (
                Place::Shared("drawn-shared".to_owned()),
                ["Drawn team", "No credentials yet"],
            ),
            (Place::Overview, ["Overview", "No runs yet"]),
            // A new vault: no decisions yet, no "All clear" (frame 9c).
            (Place::Decisions, ["Decisions", "No decisions yet"]),
            (Place::Agents, ["Agents", "No agents yet"]),
            (Place::Logs, ["Logs", "No activity yet"]),
        ];
        (app, places)
    }

    /// The demo app, open, with a selected item, and each place with two texts.
    #[cfg(not(feature = "vault"))]
    fn app_with_places() -> (DesktopApp, Vec<(Place, [&'static str; 2])>) {
        let mut app = DesktopApp::new();
        app.model
            .unlock()
            .expect("open vault is not authentication");
        app.select_item(REPORTING_ITEM_ID.to_owned());
        let places = vec![
            (
                Place::CREDENTIALS,
                ["All credentials", "Project A reporting service"],
            ),
            (Place::Overview, ["Overview", "Needs attention"]),
            (Place::Decisions, ["Decisions", "Activity"]),
            // Frame 2: this Mac's remote access block heads the page.
            (Place::Agents, ["Agents", "Remote Access"]),
            (Place::Logs, ["Logs", "Grok Bot"]),
        ];
        (app, places)
    }

    /// Each place draws in three columns at the default and the smallest window size,
    /// with the sidebar full, collapsed to a rail, and floating in a narrow window; and
    /// Settings draws as a place, with its sections in the list column.
    #[test]
    fn every_place_draws_at_default_and_minimum_sizes() {
        #[derive(Debug, Clone, Copy, PartialEq)]
        enum Sidebar {
            Full,
            Collapsed,
            Float,
        }
        for size in [DEFAULT_SIZE, MIN_SIZE] {
            for sidebar_state in [Sidebar::Full, Sidebar::Collapsed, Sidebar::Float] {
                #[cfg(feature = "vault")]
                let dir = tempfile::TempDir::new().expect("temp dir");
                #[cfg(feature = "vault")]
                let (template, places) = app_with_places(&dir);
                #[cfg(not(feature = "vault"))]
                let (template, places) = app_with_places();
                let mut app = template;
                let selected = app.selected_item_id.clone();
                for (place, expected) in places {
                    app.place = place.clone();
                    app.selected_item_id = match place {
                        Place::Shared(_) => None,
                        _ => selected.clone(),
                    };
                    app.ui.sidebar_hidden = sidebar_state == Sidebar::Collapsed;
                    app.ui.sidebar_float = sidebar_state == Sidebar::Float;
                    let (text, shape_count) = draw_frames(&mut app, size, 3);
                    let at = format!("{place:?} at {size:?}, {sidebar_state:?}");
                    assert!(shape_count > 0, "{at} paints nothing");
                    for needle in expected {
                        assert!(text.contains(needle), "missing {needle} in {at}: {text}");
                    }
                    assert_masked(&text);
                    if place.is_credentials() && app.selected_item_id.is_some() {
                        assert!(text.contains(MASKED_VALUE), "masked value missing: {text}");
                    }
                    // The full sidebar has its section titles; the rail has icons only.
                    let narrow = size.x < kit::NARROW_WINDOW;
                    let full = match sidebar_state {
                        Sidebar::Full => !narrow,
                        Sidebar::Collapsed => false,
                        // A wide window has no float: the sidebar is full.
                        Sidebar::Float => true,
                    };
                    assert_eq!(text.contains("Personal"), full, "sidebar in {at}: {text}");
                    if full {
                        assert!(text.contains("Shared"), "{at}: {text}");
                        #[cfg(feature = "vault")]
                        assert!(text.contains("Drawn folder"), "{at}: {text}");
                    }
                }
                app.place = Place::Settings;
                let (text, _) = draw_frames(&mut app, size, 3);
                #[cfg(feature = "vault")]
                for section in [
                    "Vault", "Security", "Devices", "Bouncer", "Tools", "Updates",
                ] {
                    assert!(text.contains(section), "{section} at {size:?}: {text}");
                }
                #[cfg(not(feature = "vault"))]
                assert!(text.contains("Rules"), "{size:?}: {text}");
                assert!(!text.contains("Done"), "Settings is no window: {text}");
                assert_masked(&text);
            }
        }
    }

    /// Goal item P1: the agent page shows the expiry of the token and "Reconnect…".
    /// A new token waits for the owner check (A4), then shows once.
    #[cfg(feature = "vault")]
    #[test]
    fn agent_page_shows_token_expiry_and_rotation() {
        use crate::desktop::owner_store::FreshToken;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        let (agent, _token) = app
            .owner_ui
            .session
            .register_agent("Claude Code")
            .expect("register");
        app.place = Place::Agents;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Claude Code"), "{text}");
        assert!(text.contains("Runs Today"), "{text}");
        app.owner_ui.selected_agent = Some(agent.id);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        // A valid token is a rare matter, as in the mockup: its date and "Reconnect
        // with a New Token…" are in the "⋯" menu of the toolbar
        // (`agents::tests::the_token_line_tells_valid_from_expired_and_hides_the_far_end`).
        // An expired token shows on the page with "Reconnect…".
        assert!(text.contains("Disconnect…"), "{text}");
        assert!(!text.contains("Valid until"), "{text}");
        assert!(!text.contains("Reconnect…"), "{text}");

        // Settings has no token lifetime (ADR 0025 §3f); the command line sets it.
        for section in SettingsSection::ALL {
            open_settings(&mut app, section);
            let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
            assert!(!text.contains("Current lifetime"), "{section:?}: {text}");
        }

        app.place = Place::Agents;
        // The command line rotates a token; the sheet saves the settings of the host.
        app.ask_owner(
            OwnerRequest::RotateToken {
                agent_id: agent.id,
                agent_name: agent.name.clone(),
            },
            None,
        );
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Confirm that it is you"), "{text}");
        assert!(
            app.owner_ui.fresh_token.is_none(),
            "no rotation before the check"
        );
        app.confirm_owner_now(OwnerCheck::passphrase(UI_PASS))
            .expect("owner check");
        let shown = app
            .owner_ui
            .fresh_token
            .as_ref()
            .map(|fresh: &FreshToken| fresh.token.expose().to_owned())
            .expect("rotated");
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("The old token does not work"), "{text}");
        assert!(text.contains("Connect Claude Code"), "{text}");
        assert!(text.contains("Advanced setup"), "{text}");
        assert!(!text.contains(&shown), "the token is hidden by default");
        app.ui.agent_setup.advanced = true;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains(&shown), "Advanced setup shows the new token");

        // A lock hides the token for good.
        app.lock_vault(None);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(app.owner_ui.fresh_token.is_none());
        assert!(!text.contains(&shown));
    }

    /// Goal item V5: the passphrase sheet asks for the current passphrase and for the
    /// new passphrase two times.
    #[cfg(feature = "vault")]
    #[test]
    fn passphrase_sheet_asks_for_the_new_passphrase_two_times() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        app.place = Place::Settings;
        app.ui.sheet = Some(Sheet::ChangePassphrase);
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        for label in [
            "Change passphrase",
            "Current passphrase",
            "New passphrase",
            "Repeat the new one",
            "Old backups still need the old passphrase",
        ] {
            assert!(text.contains(label), "missing {label}: {text}");
        }
        let err = app
            .owner_ui
            .session
            .change_passphrase(UI_PASS, "ui-new-pass-ok-1", "ui-new-pass-ok-2")
            .expect_err("different repeat");
        assert!(err.message.contains("different"), "{}", err.message);
        assert!(!app.owner_ui.session.is_locked());
        app.owner_ui.session.lock().expect("lock");
        app.owner_ui
            .session
            .unlock(UI_PASS)
            .expect("the old passphrase works");
    }

    /// Goal item V4: after a restore, the list shows the items to review, and the item
    /// page has the review notice with "Confirm settings".
    #[cfg(feature = "vault")]
    #[test]
    fn restored_item_shows_the_review_and_confirm_action() {
        use crate::desktop::owner_store::{DeclarationForm, SecretForm};

        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        let mut secrets = SecretForm::default();
        secrets.token = UI_TOKEN.to_owned();
        let item = app
            .owner_ui
            .session
            .add(
                &crate::desktop::ItemDraft {
                    name: "Restored key".to_owned(),
                    ..crate::desktop::ItemDraft::default()
                },
                &secrets,
            )
            .expect("add");
        let form = DeclarationForm {
            project: "ui".to_owned(),
            ..DeclarationForm::default()
        };
        let proof = owner_ok(&app, OwnerAction::ChangeItemRules { item_id: item.id });
        app.owner_ui
            .session
            .set_declaration(item.id, &form, proof)
            .expect("declaration");
        let backup = dir.path().join("ui.backup");
        app.owner_ui.session.backup(&backup).expect("backup");
        app.owner_ui
            .session
            .restore(&backup, &dir.path().join("ui-restored.db"), UI_PASS)
            .expect("restore");
        app.owner_ui.session.unlock(UI_PASS).expect("unlock");

        app.place = Place::CREDENTIALS;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Restored key"), "{text}");

        app.select_item(item.id.to_string());
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Review after restore"), "{text}");
        assert!(text.contains("Confirm settings"), "{text}");
        assert!(text.contains("production, high risk"), "{text}");
        assert_masked(&text);

        // The confirmation waits for the owner check (goal item A4).
        app.ask_owner(OwnerRequest::ConfirmReview { item_id: item.id }, None);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Confirm that it is you"), "{text}");
        assert!(text.contains("Confirm settings"), "{text}");
        app.confirm_owner_now(OwnerCheck::passphrase(UI_PASS))
            .expect("owner check");
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(!text.contains("Confirm settings"), "{text}");
    }

    /// Goal item B4: a new item gets a suggested declaration. The sheet shows a hint
    /// only for a changed value, and the reasons on request. The save waits for the
    /// owner check, and the sheet then shows the acceptance share.
    #[cfg(feature = "vault")]
    #[test]
    fn declaration_sheet_shows_the_suggestion_and_the_acceptance_share() {
        use crate::desktop::owner_store::SecretForm;
        use crate::vault::{Environment, RiskLevel};

        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        let secret = format!("sk_live_{}", "EXAMPLE0".repeat(3));
        let mut secrets = SecretForm::default();
        secrets.token.clone_from(&secret);
        let item = app
            .owner_ui
            .session
            .add(
                &crate::desktop::ItemDraft {
                    name: "Payments".to_owned(),
                    project: "shop".to_owned(),
                    ..crate::desktop::ItemDraft::default()
                },
                &secrets,
            )
            .expect("add");
        app.select_item(item.id.to_string());
        app.ui
            .set_expanded(&format!("credential-agent-settings-{}", item.id), true);
        app.ui
            .set_expanded(&format!("credential-access-{}", item.id), true);
        let form = &app.owner_ui.declaration_form;
        assert!(!form.stored);
        assert_eq!(form.provider.as_deref(), Some("stripe"));
        assert_eq!(
            form.project, "shop",
            "the project of the item fills the form"
        );
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Declaration"), "{text}");
        assert!(
            text.contains("Not set"),
            "the item page says it is not set: {text}"
        );

        app.ui.sheet = Some(Sheet::Declaration);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Apassy suggests the values below"), "{text}");
        assert!(
            text.contains("Known hosts of Stripe: api.stripe.com"),
            "{text}"
        );
        assert!(
            text.contains("No suggested declaration is saved yet"),
            "{text}"
        );
        assert!(text.contains("Why these values?"), "{text}");
        assert!(
            !text.contains("You changed it."),
            "no hint for accepted values: {text}"
        );
        assert!(!text.contains(&secret), "the value stays hidden");

        let reason = app
            .owner_ui
            .declaration_form
            .suggestion
            .as_ref()
            .map(|suggestion| suggestion.provider_reason.clone())
            .expect("suggestion");
        assert!(!text.contains(&reason), "the reasons start folded");
        app.ui.set_expanded(items_why_key(), true);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains(&reason), "{text}");

        // The owner lowers the risk. The save waits for the owner check (goal item A4).
        app.owner_ui.declaration_form.risk = RiskLevel::Medium;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(
            text.contains("Apassy suggested high. You changed it."),
            "{text}"
        );
        let form = app.owner_ui.declaration_form.clone();
        app.ask_owner(
            OwnerRequest::SaveDeclaration {
                item_id: item.id,
                form,
            },
            None,
        );
        assert!(
            app.owner_ui
                .session
                .declaration(item.id)
                .expect("read")
                .is_none()
        );
        app.confirm_owner_now(OwnerCheck::passphrase(UI_PASS))
            .expect("owner check");
        let stored = app
            .owner_ui
            .session
            .declaration(item.id)
            .expect("read")
            .expect("saved");
        assert_eq!(stored.environment, Environment::Production);
        assert_eq!(stored.risk, RiskLevel::Medium);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(
            text.contains("Suggested declarations saved without a change: 0 of 1 (0%). Changed fields: risk 1."),
            "{text}"
        );
        // The stored declaration fills the form again, with the provider.
        app.select_item(item.id.to_string());
        assert!(app.owner_ui.declaration_form.stored);
        assert_eq!(
            app.owner_ui.declaration_form.provider.as_deref(),
            Some("stripe")
        );
    }

    #[cfg(feature = "vault")]
    fn items_why_key() -> &'static str {
        "declaration-why"
    }

    /// The add sheet asks for the kind first, then for the name and the secret.
    #[cfg(feature = "vault")]
    #[test]
    fn add_sheet_picks_a_kind_then_asks_for_the_secret() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        // A new vault shows the two first steps; the first one pastes a credential.
        assert!(text.contains("Paste your first credential"), "{text}");
        app.ui.sheet = Some(Sheet::AddItem { kind_chosen: false });
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        for kind in [
            "Add a credential",
            "API key",
            "Login",
            "SSH key",
            "Database",
            "Custom",
        ] {
            assert!(text.contains(kind), "missing {kind}: {text}");
        }
        assert!(!text.contains("Token"), "no fields before the kind: {text}");
        app.add_form.kind = crate::contracts::CredentialKind::Database;
        app.ui.sheet = Some(Sheet::AddItem { kind_chosen: true });
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        for field in [
            "New database login",
            "Name",
            "Host",
            "Database name",
            "Password",
            "Agent Settings (Optional)",
        ] {
            assert!(text.contains(field), "missing {field}: {text}");
        }
    }

    /// Closing a sheet erases the secrets typed in it (key-memory review F3).
    #[cfg(feature = "vault")]
    #[test]
    fn closing_a_sheet_erases_its_typed_secrets() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, _) = app_with_item(&dir);
        let ctx = egui::Context::default();
        app.ui.sheet = Some(Sheet::AddItem { kind_chosen: true });
        app.owner_ui.add_secrets.token.push_str(UI_TOKEN);
        close_sheet(&mut app, &ctx);
        assert!(app.ui.sheet.is_none());
        assert!(app.owner_ui.add_secrets.is_blank());

        app.ui.sheet = Some(Sheet::EditItem);
        app.owner_ui.edit_secrets.token.push_str(UI_TOKEN);
        close_sheet(&mut app, &ctx);
        assert!(app.owner_ui.edit_secrets.is_blank());

        app.ui.sheet = Some(Sheet::ChangePassphrase);
        app.owner_ui.passphrase_current.push_str(UI_PASS);
        app.owner_ui.passphrase_new.push_str(UI_PASS);
        app.owner_ui.passphrase_repeat.push_str(UI_PASS);
        close_sheet(&mut app, &ctx);
        assert!(app.owner_ui.passphrase_current.is_empty());
        assert!(app.owner_ui.passphrase_new.is_empty());
        assert!(app.owner_ui.passphrase_repeat.is_empty());

        app.ui.sheet = Some(Sheet::Restore);
        app.owner_ui.passphrase.push_str(UI_PASS);
        close_sheet(&mut app, &ctx);
        assert!(app.owner_ui.passphrase.is_empty());
    }

    /// A sheet closes after its owner check succeeds, and stays after a cancel.
    #[cfg(feature = "vault")]
    #[test]
    fn a_sheet_closes_only_after_a_successful_owner_check() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, item_id) = app_with_item(&dir);
        let ctx = egui::Context::default();
        app.ui.sheet = Some(Sheet::Declaration);
        let form = app.owner_ui.declaration_form.clone();
        let request = OwnerRequest::SaveDeclaration { item_id, form };

        ask_owner_from_sheet(&mut app, request.clone(), &ctx);
        app.close_owner_check(Some(&ctx));
        app.set_note("The owner check is cancelled. Apassy did nothing.");
        draw_frames(&mut app, DEFAULT_SIZE, 1);
        assert_eq!(
            app.ui.sheet,
            Some(Sheet::Declaration),
            "a cancel keeps the sheet"
        );

        ask_owner_from_sheet(&mut app, request, &ctx);
        assert!(
            app.confirm_owner_now(OwnerCheck::passphrase("ui-draw-pass-no"))
                .is_err()
        );
        draw_frames(&mut app, DEFAULT_SIZE, 1);
        assert_eq!(
            app.ui.sheet,
            Some(Sheet::Declaration),
            "a failed check keeps it"
        );

        let form = app.owner_ui.declaration_form.clone();
        ask_owner_from_sheet(
            &mut app,
            OwnerRequest::SaveDeclaration { item_id, form },
            &ctx,
        );
        app.confirm_owner_now(OwnerCheck::passphrase(UI_PASS))
            .expect("owner check");
        draw_frames(&mut app, DEFAULT_SIZE, 1);
        assert_eq!(app.ui.sheet, None, "success closes the sheet");
        assert!(
            app.owner_ui
                .session
                .declaration(item_id)
                .expect("read")
                .is_some()
        );
    }

    /// ADR 0011: the variable sheet offers a placeholder with hosts. The owner check
    /// saves the mode, and the credential page shows it.
    #[cfg(feature = "vault")]
    #[test]
    fn the_variable_sheet_saves_a_placeholder_with_its_hosts() {
        use crate::vault::EnvDelivery;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, item_id) = app_with_item(&dir);
        let ctx = egui::Context::default();
        items::prepare_sheet(&mut app, item_id, &Sheet::Variable);
        app.ui.sheet = Some(Sheet::Variable);
        // The item has no provider, so a new variable starts with the real value.
        assert!(!app.owner_ui.env_placeholder_input);
        app.owner_ui.env_placeholder_input = true;
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 2);
        for expected in [
            "What the program gets",
            "Placeholder",
            "Real value",
            "Hosts",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        assert_masked(&text);

        let hosts = items::host_list("API.example.com, api.other.example:8443\nAPI.example.com");
        assert_eq!(
            hosts,
            vec![
                "api.example.com".to_owned(),
                "api.other.example:8443".to_owned(),
                "api.example.com".to_owned()
            ]
        );
        ask_owner_from_sheet(
            &mut app,
            OwnerRequest::SaveVariable {
                item_id,
                env_name: "DRAWN_KEY".to_owned(),
                field: "token".to_owned(),
                delivery: EnvDelivery::Placeholder(hosts),
            },
            &ctx,
        );
        app.confirm_owner_now(OwnerCheck::passphrase(UI_PASS))
            .expect("owner check");
        let binding = app
            .owner_ui
            .session
            .env_binding(item_id)
            .expect("read")
            .expect("binding");
        assert_eq!(
            binding.delivery,
            EnvDelivery::Placeholder(vec![
                "api.example.com".to_owned(),
                "api.other.example:8443".to_owned()
            ])
        );
        app.ui.sheet = None;
        app.select_item(item_id.to_string());
        app.ui
            .set_expanded(&format!("credential-agent-settings-{}", item_id), true);
        app.ui
            .set_expanded(&format!("credential-access-{}", item_id), true);
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 2);
        assert!(text.contains("DRAWN_KEY · placeholder"), "{text}");
        items::prepare_sheet(&mut app, item_id, &Sheet::Variable);
        assert!(app.owner_ui.env_placeholder_input);
        assert_eq!(
            app.owner_ui.env_hosts_input,
            "api.example.com, api.other.example:8443"
        );

        // A value that is too short for a placeholder is refused.
        let mut secrets = crate::desktop::owner_store::SecretForm::default();
        secrets.token = "short-1".to_owned();
        let short = app
            .owner_ui
            .session
            .add(
                &crate::desktop::ItemDraft {
                    name: "Short key".to_owned(),
                    ..crate::desktop::ItemDraft::default()
                },
                &secrets,
            )
            .expect("add");
        let delivery = EnvDelivery::Placeholder(vec!["api.example.com".to_owned()]);
        let proof = owner_ok(
            &app,
            crate::broker::approvals::OwnerAction::BindVariable {
                item_id: short.id,
                field: "token".to_owned(),
                env_name: "SHORT_KEY".to_owned(),
                delivery: delivery.clone(),
                setup_key: false,
            },
        );
        let refused =
            app.owner_ui
                .session
                .set_env_binding(short.id, "SHORT_KEY", "token", &delivery, proof);
        assert!(
            refused.is_err_and(|err| err.message.contains("too short")),
            "a short value"
        );
    }

    /// A lock leaves the main window, closes every sheet, and hides a fresh token.
    #[cfg(feature = "vault")]
    #[test]
    fn a_lock_closes_sheets_and_shows_the_unlock_screen() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, _) = app_with_item(&dir);
        app.ui.sheet = Some(Sheet::EditItem);
        let ctx = egui::Context::default();
        app.lock_vault(Some(&ctx));
        let (text, _) = draw_frames(&mut app, DEFAULT_SIZE, 3);
        assert!(app.ui.sheet.is_none());
        assert!(text.contains("Apassy is locked"), "{text}");
        assert!(!text.contains("Edit credential"), "{text}");
    }

    /// A result fades after a few seconds. An error stays until the owner closes it.
    #[test]
    fn a_result_fades_and_an_error_stays() {
        let mut app = DesktopApp::new();
        app.set_ok("Synthetic result message.");
        let (text, _) = draw_at(&mut app, DEFAULT_SIZE, 3, 100.0);
        assert!(text.contains("Synthetic result message."), "{text}");
        let (text, _) = draw_at(&mut app, DEFAULT_SIZE, 3, 110.0);
        assert!(!text.contains("Synthetic result message."), "{text}");

        app.set_err("Synthetic error message.");
        let (text, _) = draw_at(&mut app, DEFAULT_SIZE, 3, 200.0);
        assert!(text.contains("Synthetic error message."), "{text}");
        let (text, _) = draw_at(&mut app, DEFAULT_SIZE, 3, 400.0);
        assert!(text.contains("Synthetic error message."), "{text}");
    }

    #[cfg(not(feature = "vault"))]
    #[test]
    fn activity_history_after_approve_once_draws_on_a_tall_frame() {
        use crate::desktop::DemoScenario;
        use crate::desktop::model::{REPORTING_AGENT_ID, SAMPLE_RULE_TEXT};

        let mut app = DesktopApp::new();
        app.model
            .unlock()
            .expect("open vault is not authentication");
        app.model
            .connect_agent(REPORTING_AGENT_ID)
            .expect("connect reporting agent");
        app.model
            .interpret_rule(SAMPLE_RULE_TEXT)
            .expect("review supported sample");
        app.model.confirm_rule().expect("confirm sample");
        app.model.activate_rule().expect("activate sample");
        let waiting = app
            .model
            .simulate(DemoScenario::Uncertain)
            .expect("uncertain fixture path");
        app.model
            .approve_once(&waiting.id, None)
            .expect("approve once");
        app.place = Place::Decisions;

        let (compact, _) = draw_frames(&mut app, MIN_SIZE, 3);
        assert!(
            compact.contains("This is a fixture risk simulation"),
            "fixture risk label missing: {compact}"
        );
        let (tall, _) = draw_frames(&mut app, TALL_SIZE, 3);
        for expected in [
            "Permitted request",
            "The owner approved this exact request once",
            "First decision: Wait",
            "History",
            "The request waits for an owner decision",
        ] {
            assert!(tall.contains(expected), "missing {expected}: {tall}");
        }
        assert!(
            !tall.contains("Approve once"),
            "completed use must not show Approve once: {tall}"
        );
    }

    /// Draw one frame with `events`, then two frames without, so a new sheet shows.
    #[cfg(feature = "vault")]
    fn draw_events(app: &mut DesktopApp, events: Vec<egui::Event>) -> String {
        let ctx = egui::Context::default();
        let mut text = String::new();
        for events in [events, Vec::new(), Vec::new()] {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, TALL_SIZE)),
                events,
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| draw(app, ui));
            text.clear();
            for clipped in &output.shapes {
                collect_shape_text(&clipped.shape, &mut text);
            }
            output.drop_without_applying_deltas();
        }
        text
    }

    #[cfg(feature = "vault")]
    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[cfg(feature = "vault")]
    fn add_named(app: &mut DesktopApp, name: &str, kind: crate::contracts::CredentialKind) -> u64 {
        use crate::desktop::owner_store::SecretForm;

        let mut secrets = SecretForm::default();
        secrets.token = UI_TOKEN.to_owned();
        secrets.password = UI_TOKEN.to_owned();
        app.owner_ui
            .session
            .add(
                &crate::desktop::ItemDraft {
                    name: name.to_owned(),
                    kind,
                    username: "ui-user".to_owned(),
                    ..crate::desktop::ItemDraft::default()
                },
                &secrets,
            )
            .expect("add")
            .id
    }

    /// The list hides an archived credential until a search or the "Archived" list
    /// ("Show archived"), and goes back to all credentials, newest first.
    #[cfg(feature = "vault")]
    #[test]
    fn the_list_hides_archived_credentials_until_asked() {
        use crate::contracts::CredentialKind;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        add_named(&mut app, "Alpha key", CredentialKind::ApiKey);
        add_named(&mut app, "Beta login", CredentialKind::Login);
        let gamma = add_named(&mut app, "Gamma key", CredentialKind::ApiKey);
        app.owner_ui.session.archive(gamma).expect("archive");
        app.place = Place::CREDENTIALS;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(
            text.contains("Alpha key") && text.contains("Beta login"),
            "{text}"
        );
        assert!(!text.contains("Gamma key"), "{text}");
        assert!(text.contains("1 archived credential is hidden."), "{text}");

        app.search = "gamma".to_owned();
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(
            text.contains("Gamma key") && text.contains("Archived"),
            "{text}"
        );
        assert!(!text.contains("Alpha key"), "{text}");

        app.search.clear();
        app.ui.credential_filter = items::Filter::Archived;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(
            text.contains("Gamma key") && !text.contains("Alpha key"),
            "{text}"
        );

        // "Show All" under the search field goes back to all credentials, newest first.
        assert!(text.contains("Show All"), "{text}");
        app.ui.credential_filter = items::Filter::All;
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        let newer = text.find("Beta login").expect("beta");
        let older = text.find("Alpha key").expect("alpha");
        assert!(newer < older, "{text}");
        assert!(!text.contains("Show All"), "{text}");
    }

    /// The page of a credential shows custom details (hidden ones masked), the history,
    /// and the agent requests.
    #[cfg(feature = "vault")]
    #[test]
    fn the_credential_page_shows_details_history_and_requests() {
        use crate::desktop::model::DetailDraft;
        use crate::desktop::owner_store::SecretForm;

        const HIDDEN: &str = "ui-hidden-detail-canary";
        let dir = tempfile::TempDir::new().expect("temp dir");
        let mut app = app_with_vault(&dir);
        let mut secrets = SecretForm::default();
        secrets.token = UI_TOKEN.to_owned();
        secrets.details[1] = HIDDEN.to_owned();
        let item = app
            .owner_ui
            .session
            .add(
                &crate::desktop::ItemDraft {
                    name: "Detailed key".to_owned(),
                    details: vec![
                        DetailDraft {
                            label: "Account ID".to_owned(),
                            value: "acct_ui".to_owned(),
                            ..DetailDraft::default()
                        },
                        DetailDraft {
                            label: "Recovery code".to_owned(),
                            hidden: true,
                            ..DetailDraft::default()
                        },
                    ],
                    ..crate::desktop::ItemDraft::default()
                },
                &secrets,
            )
            .expect("add");
        app.select_item(item.id.to_string());
        app.ui
            .set_expanded(&format!("credential-history-{}", item.id), true);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        for expected in [
            "Account ID",
            "acct_ui",
            "Recovery code",
            "History",
            "Added",
            "Agent requests",
            "No agent asked for this credential yet.",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        // One title for the history, and no footer under its lists.
        assert_eq!(text.matches("History").count(), 1, "{text}");
        assert!(!text.contains("newest first"), "{text}");
        // The rare actions are in the "⋯" menu of the toolbar, not on the page (ADR
        // 0026 §1).
        for gone in ["Add custom detail", "More actions", "Archive credential…"] {
            assert!(!text.contains(gone), "{gone} is on the page: {text}");
        }
        assert!(!text.contains(HIDDEN), "a hidden detail is masked");
        assert_masked(&text);

        let proof = owner_ok(&app, OwnerAction::Reveal { item_id: item.id });
        app.owner_ui.session.reveal(item.id, proof).expect("reveal");
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains(HIDDEN), "{text}");
        assert!(text.contains("You showed the secret"), "{text}");

        // "Add custom detail" opens the edit sheet with a new row.
        app.ui.sheet = None;
        app.owner_ui.session.hide(item.id).expect("hide");
        let details = app.owner_ui.session.details(item.id).expect("details");
        app.edit_form = details.to_draft();
        app.edit_form.details.push(DetailDraft::default());
        app.ui.sheet = Some(Sheet::EditItem);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        assert!(text.contains("Custom details"), "{text}");
        assert!(
            text.contains("Unchanged"),
            "a stored hidden value stays: {text}"
        );
        assert!(!text.contains(HIDDEN), "{text}");
    }

    /// The edit sheet says what a blank field does with its placeholder, not with a
    /// footer under each group.
    #[cfg(feature = "vault")]
    #[test]
    fn the_edit_form_has_no_footers() {
        use crate::desktop::model::DetailDraft;

        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, item_id) = app_with_item(&dir);
        let details = app.owner_ui.session.details(item_id).expect("details");
        app.edit_form = details.to_draft();
        app.edit_form.details.push(DetailDraft::default());
        app.ui.sheet = Some(Sheet::EditItem);
        let (text, _) = draw_frames(&mut app, TALL_SIZE, 3);
        for expected in [
            "Secret",
            "Unchanged",
            "Agent Settings (Optional)",
            "Custom details",
        ] {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        for gone in [
            "Leave a field blank",
            "leave the value blank",
            "Where it is used",
            "Apassy suggests safe agent settings",
        ] {
            assert!(!text.contains(gone), "{gone} is painted: {text}");
        }
        assert_masked(&text);
    }

    /// The archive sheet archives at once. The page then offers the way back, which
    /// needs the owner check.
    #[cfg(feature = "vault")]
    #[test]
    fn archive_from_the_page_and_back_with_the_owner_check() {
        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, item_id) = app_with_item(&dir);
        app.ui.sheet = Some(Sheet::ArchiveItem);
        let text = draw_events(&mut app, Vec::new());
        assert!(text.contains("Archive “Drawn key”?"), "{text}");
        // ⌘S takes the default action of the sheet.
        draw_events(&mut app, vec![key(egui::Key::S, egui::Modifiers::COMMAND)]);
        assert!(app.owner_ui.session.is_archived(item_id).expect("state"));
        assert!(app.ui.sheet.is_none());
        let text = draw_events(&mut app, Vec::new());
        assert!(text.contains("Restore from archive"), "{text}");
        app.ask_owner(
            OwnerRequest::Unarchive {
                item_id,
                name: "Drawn key".to_owned(),
            },
            None,
        );
        let text = draw_events(&mut app, Vec::new());
        assert!(
            text.contains("Bring \"Drawn key\" back from the archive"),
            "{text}"
        );
        app.confirm_owner_now(OwnerCheck::passphrase(UI_PASS))
            .expect("owner check");
        assert!(!app.owner_ui.session.is_archived(item_id).expect("state"));
    }

    /// ⌘N opens the add sheet, ⌘F goes to the search, ⌘⇧H asks to show the values, and
    /// ⌘S saves the edit sheet.
    #[cfg(feature = "vault")]
    #[test]
    fn keyboard_shortcuts_open_save_and_show() {
        use egui::{Key, Modifiers};

        let dir = tempfile::TempDir::new().expect("temp dir");
        let (mut app, item_id) = app_with_item(&dir);
        draw_events(
            &mut app,
            vec![key(Key::H, Modifiers::COMMAND | Modifiers::SHIFT)],
        );
        let check = app.owner.check.as_ref().expect("the owner check opens");
        assert!(matches!(check.request, OwnerRequest::Reveal { item_id: id } if id == item_id));
        app.close_owner_check(None);

        draw_events(&mut app, vec![key(Key::F, Modifiers::COMMAND)]);
        assert!(app.place.is_credentials());
        draw_events(&mut app, vec![key(Key::N, Modifiers::COMMAND)]);
        assert_eq!(app.ui.sheet, Some(Sheet::NewCredential));
        app.ui.sheet = None;

        app.select_item(item_id.to_string());
        let details = app.owner_ui.session.details(item_id).expect("details");
        app.edit_form = details.to_draft();
        app.edit_form.name = "Renamed by shortcut".to_owned();
        app.owner_ui.edit_revision = details.revision;
        app.ui.sheet = Some(Sheet::EditItem);
        draw_events(&mut app, Vec::new());
        draw_events(&mut app, vec![key(Key::S, Modifiers::COMMAND)]);
        assert!(app.ui.sheet.is_none(), "the sheet closes after the save");
        assert_eq!(
            app.owner_ui.session.details(item_id).expect("details").name,
            "Renamed by shortcut"
        );
        let history = app
            .owner_ui
            .session
            .item_events(item_id, 5)
            .expect("history");
        assert_eq!(history[0].kind, crate::vault::ItemEventKind::Edited);
    }

    /// A segmented picker is one Tab stop. Space selects the next option, and the arrow
    /// keys move left and right.
    #[cfg(feature = "vault")]
    #[test]
    fn tab_focuses_a_picker_and_space_cycles_its_options() {
        use egui::{Key, Modifiers};

        let ctx = egui::Context::default();
        let mut value = 0u8;
        let frame = |value: &mut u8, events: Vec<egui::Event>| {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, DEFAULT_SIZE)),
                events,
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| {
                kit::segmented(ui, "picker", value, &[(0, "One"), (1, "Two"), (2, "Three")]);
            });
            output.drop_without_applying_deltas();
        };
        frame(&mut value, Vec::new());
        frame(&mut value, vec![key(Key::Tab, Modifiers::NONE)]);
        frame(&mut value, Vec::new());
        frame(&mut value, vec![key(Key::Space, Modifiers::NONE)]);
        assert_eq!(value, 1, "Space selects the next option");
        frame(&mut value, vec![key(Key::ArrowRight, Modifiers::NONE)]);
        assert_eq!(value, 2);
        frame(&mut value, vec![key(Key::Space, Modifiers::NONE)]);
        assert_eq!(value, 0, "Space wraps around");
        frame(&mut value, vec![key(Key::ArrowLeft, Modifiers::NONE)]);
        assert_eq!(value, 0, "the first option stays at the left end");
    }
}
