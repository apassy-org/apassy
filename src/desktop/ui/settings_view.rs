//! Settings as a view of the window (ADR 0026 §3), as each other place: the gear at the
//! bottom of the sidebar and ⌘, open it. The list column lists the sections, each with
//! its tile, its name, and one short status line, as macOS System Settings does. The
//! detail column shows the selected section as groups of rows. A click on any sidebar
//! row leaves Settings.
//!
//! Sheets and owner checks that a section opens show over the window, as all others.

use eframe::egui;

use super::columns;
use super::kit::{self, Font, Icon};
use crate::desktop::{DesktopApp, Place};

/// A section of Settings, in the order of the list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) enum SettingsSection {
    /// The open vault, its sync, its backups, and import.
    #[cfg(feature = "vault")]
    #[default]
    Vault,
    /// Touch ID and the passphrase.
    #[cfg(feature = "vault")]
    Security,
    /// This Mac with its node on the tailnet, every device, and Wi-Fi Pairing. The
    /// demo build shows the frames of the Devices mockup.
    Devices,
    /// The Apassy Connect account of this Mac: its plan, the checkout and the portal,
    /// its devices, and its family or team (plan s7 unit M2). The demo build shows the
    /// frames of the Connect mockup.
    Connect,
    /// The model of the bouncer, and calibration and learning.
    #[cfg(feature = "vault")]
    Bouncer,
    /// The command line and the browser extension.
    #[cfg(feature = "vault")]
    Tools,
    /// The keyboard shortcuts.
    #[cfg(feature = "vault")]
    Keyboard,
    /// Updates and the version.
    #[cfg(feature = "vault")]
    Updates,
    /// The demo build: the fixture rule interpreter (ADR 0026 §2).
    #[cfg(not(feature = "vault"))]
    #[default]
    Rules,
}

impl SettingsSection {
    /// The sections in the order of the list.
    #[cfg(feature = "vault")]
    pub(crate) const ALL: [Self; 8] = [
        Self::Vault,
        Self::Security,
        Self::Devices,
        Self::Connect,
        Self::Bouncer,
        Self::Tools,
        Self::Keyboard,
        Self::Updates,
    ];
    #[cfg(not(feature = "vault"))]
    pub(crate) const ALL: [Self; 3] = [Self::Devices, Self::Connect, Self::Rules];

    pub(crate) fn label(self) -> &'static str {
        match self {
            #[cfg(feature = "vault")]
            Self::Vault => "Vault",
            #[cfg(feature = "vault")]
            Self::Security => "Security",
            Self::Devices => "Devices",
            Self::Connect => "Connect",
            #[cfg(feature = "vault")]
            Self::Bouncer => "Bouncer",
            #[cfg(feature = "vault")]
            Self::Tools => "Tools",
            #[cfg(feature = "vault")]
            Self::Keyboard => "Keyboard",
            #[cfg(feature = "vault")]
            Self::Updates => "Updates",
            #[cfg(not(feature = "vault"))]
            Self::Rules => "Rules",
        }
    }

    /// The tile of the section: its icon on a color, as in System Settings.
    fn tile(self) -> kit::Tile {
        let (color, icon) = match self {
            #[cfg(feature = "vault")]
            Self::Vault => (kit::fixed::SETTINGS_VAULT, Icon::Database),
            #[cfg(feature = "vault")]
            Self::Security => (kit::fixed::SETTINGS_SECURITY, Icon::Lock),
            Self::Devices => (kit::fixed::SETTINGS_DEVICES, Icon::Laptop),
            Self::Connect => (kit::fixed::SETTINGS_CONNECT, Icon::Cloud),
            #[cfg(feature = "vault")]
            Self::Bouncer => (kit::fixed::SETTINGS_BOUNCER, Icon::Shield),
            #[cfg(feature = "vault")]
            Self::Tools => (kit::fixed::SETTINGS_TOOLS, Icon::Terminal),
            #[cfg(feature = "vault")]
            Self::Keyboard => (kit::fixed::SETTINGS_KEYBOARD, Icon::Lines),
            #[cfg(feature = "vault")]
            Self::Updates => (kit::fixed::SETTINGS_UPDATES, Icon::Download),
            #[cfg(not(feature = "vault"))]
            Self::Rules => (kit::fixed::SETTINGS_RULES, Icon::List),
        };
        kit::Tile::icon(color, icon)
    }
}

/// Show Settings with the given section.
pub(crate) fn open(app: &mut DesktopApp, section: SettingsSection) {
    show(app);
    app.ui.settings_section = section;
}

/// Show Settings with the section that was open last. In a narrow window the floating
/// sidebar closes.
pub(super) fn show(app: &mut DesktopApp) {
    app.place = Place::Settings;
    app.ui.sidebar_float = false;
    #[cfg(feature = "vault")]
    app.ui.autofill.invalidate();
}

/// The status line of a section in the list.
fn status(app: &DesktopApp, section: SettingsSection) -> String {
    #[cfg(feature = "vault")]
    return super::settings::status_line(app, section);
    #[cfg(not(feature = "vault"))]
    match section {
        SettingsSection::Devices => super::demo::devices_status(app),
        SettingsSection::Connect => super::connect::status_line(app),
        SettingsSection::Rules => "Fixture rule interpreter".to_owned(),
    }
}

/// The list column: "Settings" with the name of the open vault, and one row for each
/// section.
pub(super) fn list_column(app: &mut DesktopApp, ui: &mut egui::Ui) {
    #[cfg(feature = "vault")]
    let subtitle = app
        .current_vault()
        .map(|entry| entry.name.clone())
        .unwrap_or_default();
    #[cfg(not(feature = "vault"))]
    let subtitle = "Demo".to_owned();
    // The demo build: `APASSY_DEMO_CONNECT` opens a frame of the Connect mockup.
    #[cfg(not(feature = "vault"))]
    super::connect::demo_from_env(app);
    columns::list_toolbar(ui, "Settings", &subtitle, |_| {});
    let rows: Vec<(SettingsSection, String)> = SettingsSection::ALL
        .into_iter()
        .map(|section| (section, status(app, section)))
        .collect();
    let groups = [columns::Group {
        title: String::new(),
        rows,
    }];
    let selected = app.ui.settings_section;
    let mut chosen = None;
    columns::grouped_rows(
        ui,
        "settings-list",
        &groups,
        false,
        |ui, (section, status)| {
            let response = ui
                .push_id(("settings-section", section), |ui| {
                    kit::list_row(
                        ui,
                        &kit::ListRow {
                            tile: section.tile(),
                            title: section.label(),
                            subtitle: status,
                            meta: None,
                            production: false,
                            selected: selected == *section,
                        },
                    )
                })
                .inner;
            if response.clicked() {
                chosen = Some(*section);
            }
        },
        |_| {},
    );
    if let Some(section) = chosen {
        app.ui.settings_section = section;
    }
}

/// The detail column: the selected section under its header.
pub(super) fn detail_column(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let section = app.ui.settings_section;
    columns::detail_toolbar(ui, |_| {});
    // Each section keeps its own scroll position and its own IDs, so the focus of one
    // section never moves to another.
    columns::detail_body(ui, ("settings", section), |ui| {
        #[cfg(feature = "vault")]
        {
            ui.scope(|ui| super::updates::banner(app, ui));
            // The Vault section has the sync notes in its Sync group.
            if section != SettingsSection::Vault {
                ui.scope(|ui| super::sync::banner(app, ui));
            }
            header(app, ui, section);
            ui.push_id(section, |ui| super::settings::draw(app, ui, section));
        }
        #[cfg(not(feature = "vault"))]
        {
            ui.add_space(12.0);
            match section {
                SettingsSection::Devices => {
                    header(app, ui, section);
                    super::demo::devices_section(app, ui);
                }
                SettingsSection::Connect => {
                    header(app, ui, section);
                    super::connect::section(app, ui);
                }
                SettingsSection::Rules => super::demo::draw_rules(app, ui),
            }
        }
        // Room for the shadow of the last group.
        ui.add_space(2.0);
    });
}

/// The header of a section, as the header of an agent: its tile, its name, and its
/// status line.
fn header(app: &DesktopApp, ui: &mut egui::Ui, section: SettingsSection) {
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        kit::tile(ui, &section.tile(), 44.0);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(kit::text(section.label(), Font::Title).color(kit::palette().label));
            let line = status(app, section);
            if !line.is_empty() {
                ui.add(
                    egui::Label::new(kit::text(line, Font::Body).color(kit::palette().secondary))
                        .truncate(),
                );
            }
        });
    });
    ui.add_space(2.0);
}
