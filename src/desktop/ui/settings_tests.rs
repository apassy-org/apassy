//! Headless tests of Settings as a view of the window (ADR 0026 §3): the gear and ⌘,
//! open it, the list column names each section, a click selects one, a sidebar click
//! leaves; each section shows its groups at a tall and at the minimum window size;
//! Devices (DESK-18 of the UI review of 0.5.21): the one list with Remove Device… and its
//! owner check, the guide of "Add a Device…" and its route, "How devices connect" with
//! the direct connection behind the owner check; and a sheet of Settings over the window. Synthetic values only; the relay is the in-process fake
//! relay on 127.0.0.1.

use eframe::egui::{self, Event, Key, Modifiers, Pos2, RawInput, Rect, Vec2};
use tempfile::TempDir;

use super::super::devices::{
    self, ADD_DEVICE, ADVANCED, AccountDevice, AddKind, Address, DeviceEntry, DevicesSheet,
    DevicesView, GuideStep, Kind, NodeProblem, NodeState, OwnServerView, Questions, REMOVE_DEVICE,
    RequestsView, Route, THIS_DEVICE, Target, WIFI_GROUP, WIFI_LISTEN, WIFI_NOTICE_TITLE,
    WifiDevice, WifiEnd, WifiView,
};
use super::super::owner_tests::{PASS, WRONG, unlocked_app_with_item};
use super::super::settings_view::SettingsSection;
use crate::broker::approvals::{OwnerAction, OwnerAuthError, OwnerCheck};
use crate::desktop::owner_check::OwnerRequest;
use crate::desktop::{DesktopApp, Place};

use crate::desktop::fake_relay;

/// The default window, a tall one that shows each group of a section, and the smallest
/// window ([`super::super::MIN_WINDOW`]).
const DEFAULT: Vec2 = Vec2::new(1180.0, 800.0);
const TALL: Vec2 = Vec2::new(1180.0, 6000.0);
const MIN: Vec2 = Vec2::new(super::super::MIN_WINDOW.0, super::super::MIN_WINDOW.1);

/// One frame of the whole window at `size`. Returns the painted texts with their
/// rectangles.
fn frame(
    ctx: &egui::Context,
    app: &mut DesktopApp,
    size: Vec2,
    events: Vec<Event>,
) -> Vec<(String, Rect)> {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
        events,
        ..Default::default()
    };
    let output = ctx.run_ui(input, |ui| super::super::draw(app, ui));
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
    }
    output.drop_without_applying_deltas();
    texts
}

/// Each painted text and its rectangle, cut to its clip rectangle.
fn texts_of(shape: &egui::Shape, clip: Rect, out: &mut Vec<(String, Rect)>) {
    match shape {
        egui::Shape::Text(text) => {
            let rect = text.visual_bounding_rect().intersect(clip);
            if rect.is_positive() {
                out.push((text.galley.text().to_owned(), rect));
            }
        }
        egui::Shape::Vec(nested) => nested.iter().for_each(|inner| texts_of(inner, clip, out)),
        _ => {}
    }
}

/// Three frames, so a new layout settles. Returns the painted texts of the last one.
fn frames(app: &mut DesktopApp, size: Vec2) -> (String, Vec<(String, Rect)>) {
    let ctx = egui::Context::default();
    let mut texts = Vec::new();
    for _ in 0..3 {
        texts = frame(&ctx, app, size, Vec::new());
    }
    let joined = texts
        .iter()
        .map(|(text, _)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    (joined, texts)
}

/// A click at `at`: the pointer moves there, presses, and releases.
fn click(ctx: &egui::Context, app: &mut DesktopApp, size: Vec2, at: Pos2) {
    let button = |pressed| Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    frame(ctx, app, size, vec![Event::PointerMoved(at)]);
    frame(ctx, app, size, vec![button(true)]);
    frame(ctx, app, size, vec![button(false)]);
}

/// A key press, after a frame that settles the window.
fn press(ctx: &egui::Context, app: &mut DesktopApp, key: Key, modifiers: Modifiers) {
    frame(ctx, app, DEFAULT, Vec::new());
    frame(
        ctx,
        app,
        DEFAULT,
        vec![Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }],
    );
    frame(ctx, app, DEFAULT, Vec::new());
}

/// The center of the first painted `text` left of `right`.
fn center_of(texts: &[(String, Rect)], text: &str, right: f32) -> Option<Pos2> {
    texts
        .iter()
        .find(|(painted, rect)| painted == text && rect.right() < right)
        .map(|(_, rect)| rect.center())
}

/// What each section shows, and what it never shows: the groups of another section.
/// The list column names every section, so no section name is in the second list.
fn cases() -> [(
    SettingsSection,
    &'static [&'static str],
    &'static [&'static str],
); 7] {
    [
        (
            SettingsSection::Vault,
            &[
                "Vault",
                "Backup",
                "Back up now…",
                "Restore…",
                "Import",
                "1Password",
            ],
            &["Change passphrase…", "Install tools…", "Pair…"],
        ),
        (
            SettingsSection::Security,
            if cfg!(target_os = "linux") {
                &[
                    "Unlock",
                    "Passphrase",
                    "Owner checks",
                    "How often to ask",
                    "Lock after inactivity",
                    "Never",
                    "Agents cannot use credentials while the vault is locked.",
                    "Every time",
                    "Change passphrase…",
                ]
            } else {
                &[
                    "Unlock",
                    "Touch ID",
                    "Owner checks use",
                    "Lock after inactivity",
                    "Never",
                    "Agents can't use your credentials while the vault is locked.",
                    "How often to ask for Touch ID",
                    "Every time",
                    "Change passphrase…",
                ]
            },
            if cfg!(target_os = "linux") {
                &[
                    "Back up now…",
                    "Install tools…",
                    "Touch ID",
                    "Owner checks use",
                ]
            } else {
                &["Back up now…", "Install tools…", "Owner confirmation"]
            },
        ),
        (
            SettingsSection::Devices,
            &[ADD_DEVICE, THIS_DEVICE, "Notifications", ADVANCED],
            &[
                "Back up now…",
                "Pair an iPhone",
                "Allow the iPhone app on this network",
                WIFI_GROUP,
                "Tailscale is not",
                "Apassy relay",
                "Get approvals on your iPhone",
                "None paired",
            ],
        ),
        (
            SettingsSection::Bouncer,
            &[
                "Bouncer brain",
                "Calibration and learning",
                "0 allowed · 0 asked you · 0 failed",
            ],
            &[
                "Back up now…",
                "Asked you",
                "Accepts agent requests",
                "Address",
            ],
        ),
        (
            SettingsSection::Tools,
            &[
                "Command line",
                "apassy",
                // The Linux package brings the command: Settings offers no install there.
                #[cfg(not(target_os = "linux"))]
                "Install tools…",
                "Browser extension",
            ],
            &["Back up now…", "Socket", "Sessions", "None open"],
        ),
        (
            SettingsSection::Keyboard,
            &["Keyboard shortcuts", "New credential", "Lock the vault"],
            // "Version" is also the status line of Updates in the list column: look for
            // a row of the Updates page itself.
            &[
                "Back up now…",
                "All shortcuts",
                #[cfg(target_os = "linux")]
                "your package manager",
                #[cfg(not(target_os = "linux"))]
                "Check now",
            ],
        ),
        (
            SettingsSection::Updates,
            &["Updates", "Version"],
            &[
                "Back up now…",
                "Contract",
                "Install tools…",
                "Keyboard shortcuts",
            ],
        ),
    ]
}

/// Each section shows its groups and no group of another section. The list column names
/// every section. The settings of single agents are gone (ADR 0025 §3f), and Settings has
/// no "Done": it is no window. At the smallest window, with the sidebar full, as a rail,
/// and floating, each section draws its list and its first group, and no text goes past
/// the right edge.
#[test]
fn each_section_shows_its_groups() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    for (section, shown, hidden) in cases() {
        super::super::open_settings(&mut app, section);
        let (text, _) = frames(&mut app, TALL);
        for listed in SettingsSection::ALL {
            assert!(
                text.contains(listed.label()),
                "{section:?}: the list has {listed:?}: {text}"
            );
        }
        for expected in shown {
            assert!(
                text.contains(expected),
                "{section:?} shows {expected}: {text}"
            );
        }
        for unexpected in hidden {
            assert!(
                !text.contains(unexpected),
                "{section:?} hides {unexpected}: {text}"
            );
        }
        for gone in ["Token lifetime", "Current lifetime", "Done"] {
            assert!(!text.contains(gone), "{section:?}: {gone} is gone: {text}");
        }
    }

    // The smallest window.
    for (hidden, float) in [(false, false), (true, false), (false, true)] {
        app.ui.sidebar_hidden = hidden;
        for (section, shown, _) in cases() {
            super::super::open_settings(&mut app, section);
            app.ui.sidebar_float = float;
            let (text, texts) = frames(&mut app, MIN);
            assert!(
                text.contains("Settings"),
                "MIN {hidden} {float}: {section:?}: {text}"
            );
            assert!(
                text.contains(shown[0]),
                "MIN {hidden} {float}: {section:?}: {}: {text}",
                shown[0]
            );
            for (painted, rect) in &texts {
                assert!(
                    rect.right() <= MIN.x + 0.5 && rect.left() >= -0.5,
                    "MIN {hidden} {float}: {section:?}: \"{painted}\" at {rect:?} is outside the window"
                );
            }
        }
    }
}

/// The gear at the bottom of the sidebar and ⌘, open Settings, with the section that was
/// open last. A click on a section in the list selects it. A click on a sidebar row
/// leaves Settings for that place.
#[test]
fn the_gear_and_command_comma_open_settings_and_the_sidebar_leaves_it() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let ctx = egui::Context::default();
    let texts = frame(&ctx, &mut app, DEFAULT, Vec::new());
    assert!(app.place.is_credentials());
    // The gear is the last control of the sidebar footer, at its right edge.
    let gear = Pos2::new(
        super::super::kit::SIDEBAR_WIDTH - 10.0 - 14.0,
        DEFAULT.y - 10.0 - 26.0,
    );
    drop(texts);
    click(&ctx, &mut app, DEFAULT, gear);
    assert_eq!(app.place, Place::Settings, "the gear opens Settings");
    assert_eq!(app.ui.settings_section, SettingsSection::Vault);

    // A click on each section in the list selects it.
    let list_right = super::super::kit::SIDEBAR_WIDTH + super::super::kit::LIST_WIDTH;
    for target in [
        SettingsSection::Devices,
        SettingsSection::Updates,
        SettingsSection::Security,
    ] {
        let texts = frame(&ctx, &mut app, DEFAULT, Vec::new());
        let at = center_of(&texts, target.label(), list_right)
            .unwrap_or_else(|| panic!("{} is in the list", target.label()));
        click(&ctx, &mut app, DEFAULT, at);
        assert_eq!(app.ui.settings_section, target);
        assert_eq!(app.place, Place::Settings);
    }

    // A sidebar row leaves Settings.
    let texts = frame(&ctx, &mut app, DEFAULT, Vec::new());
    let decisions = center_of(&texts, "Decisions", super::super::kit::SIDEBAR_WIDTH)
        .expect("the sidebar has Decisions");
    click(&ctx, &mut app, DEFAULT, decisions);
    assert_eq!(app.place, Place::Decisions, "the sidebar leaves Settings");

    // ⌘, comes back to the section that was open last; ⌘1 leaves.
    press(&ctx, &mut app, Key::Comma, Modifiers::COMMAND);
    assert_eq!(
        app.place,
        Place::Settings,
        concat!(crate::shortcut!(","), " opens Settings")
    );
    assert_eq!(app.ui.settings_section, SettingsSection::Security);
    press(&ctx, &mut app, Key::Num1, Modifiers::COMMAND);
    assert_eq!(app.place, Place::CREDENTIALS);
}

/// A sheet that a section opens shows over the main window, with Settings behind it.
/// Esc closes the sheet and Settings stays.
#[test]
fn a_sheet_of_settings_shows_over_the_window() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Vault);
    app.ui.sheet = Some(super::Sheet::Backup);
    let (text, _) = frames(&mut app, DEFAULT);
    assert!(text.contains("Back up the vault"), "{text}");
    assert!(text.contains("Settings"), "{text}");
    let ctx = egui::Context::default();
    press(&ctx, &mut app, Key::Escape, Modifiers::NONE);
    assert!(app.ui.sheet.is_none(), "Esc closes the sheet");
    assert_eq!(app.place, Place::Settings, "and Settings stays");
    press(&ctx, &mut app, Key::Escape, Modifiers::NONE);
    assert_eq!(app.place, Place::Settings, "Esc does not leave a view");
}

/// The painted texts of the Devices section for `view`, in a tall window, after three
/// frames.
fn view_texts(view: &DevicesView) -> String {
    joined(&view_rects(view))
}

/// The painted texts of the Devices section for `view`, with their rectangles.
fn view_rects(view: &DevicesView) -> Vec<(String, Rect)> {
    let ctx = egui::Context::default();
    let mut texts = Vec::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 2400.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                devices::draw(ui, view, |g| {
                    g.labeled("Notifications", super::rows::value("On"));
                });
            });
        });
        texts.clear();
        for clipped in &output.shapes {
            texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
        }
        output.drop_without_applying_deltas();
    }
    texts
}

fn joined(texts: &[(String, Rect)]) -> String {
    texts
        .iter()
        .map(|(text, _)| text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Tue 3 Nov 2026, 14:20 UTC.
const NOW: u64 = 1_793_715_600;

fn entry(
    name: &str,
    kind: Kind,
    role: &str,
    route: Option<Route>,
    ago: u64,
    target: Target,
) -> DeviceEntry {
    let mut entry = DeviceEntry::new(name, kind, route, target);
    entry.roles = vec![role.to_owned()];
    entry.last_contact = Some(NOW - ago);
    entry
}

/// Every kind of device and route: this Mac, an iPhone and its watch over the direct
/// connection, a Mac of the Apassy Connect account, a Mac and a Linux node on the owner's
/// own server, the direct connection on, and Wi-Fi pairing. "How devices connect" is
/// closed.
fn frame_one() -> DevicesView {
    let node = |id| Target::Node {
        team_id: "t_node".to_owned(),
        id,
        uuid: None,
    };
    DevicesView {
        node: NodeState::On {
            address: Some(Address {
                ipv4: "100.101.7.12".to_owned(),
                origin: "https://100.101.7.12:8444".to_owned(),
                port: 8444,
                words: Some("harbor lemon quartz otter cedar mango".to_owned()),
            }),
        },
        problem: None,
        locked: false,
        direct_on: true,
        can_move: false,
        can_move_connect: false,
        connect_pending: false,
        devices: vec![
            entry(
                "Mac mini (office)",
                Kind::Mac,
                "Hosts approvals",
                None,
                0,
                Target::ThisMac,
            ),
            entry(
                "Rafal's iPhone",
                Kind::Iphone,
                "Approves runs",
                Some(Route::Direct),
                10,
                node(2),
            ),
            entry(
                "Rafal's Apple Watch",
                Kind::Watch,
                "Sees requests",
                Some(Route::Direct),
                240,
                node(3),
            ),
            entry(
                "MacBook Pro",
                Kind::Mac,
                "Added 22 Sep 2026",
                Some(Route::Connect),
                120,
                Target::Account(AccountDevice {
                    id: "dev_macbook".to_owned(),
                }),
            ),
            entry(
                "Mac mini (studio)",
                Kind::Mac,
                "Syncs Personal",
                Some(Route::OwnServer),
                3_600,
                Target::Hosted {
                    team_id: "t_sync".to_owned(),
                    id: None,
                    uuid: "studio".to_owned(),
                },
            ),
            entry(
                "build-box",
                Kind::LinuxNode,
                "Syncs Acme team",
                Some(Route::OwnServer),
                300,
                Target::Linux {
                    vault: "acme".to_owned(),
                    team_id: "t_acme".to_owned(),
                    device_id: 7,
                },
            ),
        ],
        notes: Vec::new(),
        wifi: Some(WifiView {
            listening: true,
            starting: false,
            failed: None,
            devices: vec![WifiDevice {
                id: "wifi".to_owned(),
                name: "Rafal's iPhone".to_owned(),
                // 12 Sep 2026, 09:00 UTC.
                paired_at: 1_789_203_600,
                last_seen_at: Some(NOW - 3 * 3_600),
            }],
            end: WifiEnd::TwoVersions,
        }),
        requests: Some(RequestsView {
            questions: Questions::On,
            feed_shown: true,
        }),
        own_server: Some(OwnServerView {
            host: None,
            can_set_up: false,
        }),
        legacy: None,
        old_server_entry: false,
        advanced: false,
        now: NOW,
    }
}

/// `view` with "How devices connect" open.
fn opened(view: DevicesView) -> DevicesView {
    DevicesView {
        advanced: true,
        ..view
    }
}

/// The pane: one list with one plain line of how each device connects, its last contact,
/// "Remove Device…" on each row but this Mac's, one "Add a Device…", and "How devices
/// connect" closed: no address, no safety words, no Tailscale, no Wi-Fi group, and no
/// word of a relay.
#[test]
fn devices_pane_draws_one_list_and_one_button() {
    let view = frame_one();
    assert_eq!(view.status_line(), "6 devices");
    let rects = view_rects(&view);
    let text = joined(&rects);
    for expected in [
        THIS_DEVICE,
        "Mac mini (office)",
        "Rafal's iPhone",
        "Rafal's Apple Watch",
        "MacBook Pro",
        "Mac mini (studio)",
        "build-box",
        devices::DIRECT,
        "Connected through Apassy Connect",
        devices::OWN_SERVER,
        "Now",
        "4 min ago",
        "2 min ago",
        "1 h ago",
        "5 min ago",
        REMOVE_DEVICE,
        ADD_DEVICE,
        "Notifications",
        ADVANCED,
    ] {
        assert!(text.contains(expected), "the pane shows {expected}: {text}");
    }
    assert_eq!(text.matches(REMOVE_DEVICE).count(), 5, "{text}");
    assert_eq!(text.matches(ADD_DEVICE).count(), 1, "{text}");
    for gone in [
        "Address",
        "100.101.7.12",
        devices::SAFETY_WORDS,
        "harbor lemon",
        WIFI_GROUP,
        "Tailscale is not",
        "relay",
        "Revoke",
        "Forget",
        "Details…",
        "Node Words",
        "tailnet",
        "via ",
        devices::REQUESTS,
        devices::SHOW_AGENTS,
        "iPhone · Approves runs",
        "Wi-Fi pairing ends",
    ] {
        assert!(!text.contains(gone), "the pane has no {gone}: {text}");
    }
    // The watch sits under its iPhone, indented.
    let phone = rect_of(&rects, "Rafal's iPhone");
    let watch = rect_of(&rects, "Rafal's Apple Watch");
    assert!(watch.top() > phone.bottom(), "{watch:?} {phone:?}");
    assert!(watch.left() > phone.left() + 10.0, "{watch:?} {phone:?}");
    // Every line of a row is one line under its name.
    let line = rect_of(&rects, "Connected through Apassy Connect");
    let name = rect_of(&rects, "MacBook Pro");
    assert!(line.top() >= name.bottom() - 1.0, "{line:?} {name:?}");
    assert!((line.left() - name.left()).abs() < 1.0, "{line:?} {name:?}");
}

/// "How devices connect": the direct connection with its address and safety words, its
/// problems only while the owner has it on, your own server, the approvals, and Wi-Fi
/// pairing.
#[test]
fn devices_advanced_holds_the_routes() {
    let with = |node: NodeState, problem: Option<NodeProblem>| DevicesView {
        node,
        problem,
        ..opened(frame_one())
    };
    let off = |node: NodeState| DevicesView {
        direct_on: false,
        ..with(node, None)
    };
    let address = |ipv4: &str| Address {
        ipv4: ipv4.to_owned(),
        origin: format!("https://{ipv4}:8444"),
        port: 8444,
        words: Some("harbor lemon quartz otter cedar mango".to_owned()),
    };
    let only_this_mac = || frame_one().devices.into_iter().take(1).collect::<Vec<_>>();
    let cases: Vec<(&str, DevicesView, Vec<&str>, Vec<&str>)> = vec![
        (
            "on",
            opened(frame_one()),
            vec![
                devices::DIRECT,
                "Address",
                "100.101.7.12:8444",
                "Copy",
                devices::SAFETY_WORDS,
                "harbor lemon quartz otter cedar mango",
                devices::APPROVALS,
                devices::REQUESTS,
                devices::SHOW_AGENTS,
                WIFI_GROUP,
                "Wi-Fi pairing ends in two versions.",
                WIFI_LISTEN,
                "3 h ago",
                "Reset Pairing…",
            ],
            vec!["Port", "Paired 12 Sep", "Tailscale is not", "relay"],
        ),
        (
            "no Tailscale, on",
            with(NodeState::Missing, None),
            vec!["Tailscale is not installed.", "Get Tailscale…"],
            vec!["Address", devices::SAFETY_WORDS],
        ),
        (
            "no Tailscale, off",
            off(NodeState::Missing),
            vec![devices::DIRECT],
            vec!["Tailscale is not", "Get Tailscale…", "Address"],
        ),
        (
            "not connected, on",
            with(NodeState::NotConnected, None),
            vec!["Tailscale is not connected.", "Check Again"],
            vec!["Address", "Get Tailscale…"],
        ),
        (
            "not connected, off",
            off(NodeState::NotConnected),
            vec![devices::DIRECT],
            vec!["Tailscale is not", "Check Again"],
        ),
        (
            "off",
            off(NodeState::Off),
            vec![devices::DIRECT, devices::REQUESTS],
            vec!["Address", devices::SAFETY_WORDS, "Tailscale is"],
        ),
        (
            "starting",
            with(NodeState::On { address: None }, None),
            vec!["Address", "Starting…"],
            vec![devices::SAFETY_WORDS, "Copy"],
        ),
        (
            "locked",
            DevicesView {
                locked: true,
                direct_on: false,
                ..with(NodeState::Locked, None)
            },
            vec![devices::DIRECT_LOCKED],
            vec![devices::SAFETY_WORDS, "Copy", "Address"],
        ),
        (
            "port taken",
            with(
                NodeState::On { address: None },
                Some(NodeProblem::PortTaken {
                    port: 8444,
                    before_pairing: true,
                }),
            ),
            vec!["Another app uses port 8444.", "Use Port 8445"],
            vec!["Starting…", "Address"],
        ),
        (
            "port taken after the first device",
            with(
                NodeState::On { address: None },
                Some(NodeProblem::PortTaken {
                    port: 8444,
                    before_pairing: false,
                }),
            ),
            vec!["Another app uses port 8444. Quit it."],
            vec!["Use Port 8445"],
        ),
        (
            "address changed",
            with(
                NodeState::On {
                    address: Some(address("100.77.20.5")),
                },
                Some(NodeProblem::AddressChanged),
            ),
            vec![
                "100.77.20.5",
                "The address changed. Add your devices again.",
                "Add Again…",
            ],
            vec![devices::SAFETY_WORDS, "Port"],
        ),
        (
            "next version of Wi-Fi",
            DevicesView {
                wifi: frame_one().wifi.map(|wifi| WifiView {
                    end: WifiEnd::NextVersion,
                    ..wifi
                }),
                ..opened(frame_one())
            },
            vec!["Wi-Fi pairing ends in the next version."],
            vec!["Wi-Fi pairing ends in two versions."],
        ),
        (
            "first run",
            DevicesView {
                devices: only_this_mac(),
                wifi: None,
                requests: Some(RequestsView {
                    questions: Questions::NeedsTeam,
                    feed_shown: true,
                }),
                own_server: Some(OwnServerView {
                    host: None,
                    can_set_up: true,
                }),
                ..off(NodeState::Missing)
            },
            vec![
                "Mac mini (office)",
                ADD_DEVICE,
                devices::DIRECT,
                devices::OWN_SERVER,
                devices::USE_OWN_SERVER,
            ],
            vec![
                WIFI_GROUP,
                REMOVE_DEVICE,
                "Tailscale is",
                devices::APPROVALS,
                devices::REQUESTS,
            ],
        ),
        (
            "a team on your own server",
            DevicesView {
                own_server: Some(OwnServerView {
                    host: Some("relay.example.com".to_owned()),
                    can_set_up: false,
                }),
                ..opened(frame_one())
            },
            vec![devices::OWN_SERVER, "relay.example.com"],
            vec![devices::USE_OWN_SERVER],
        ),
    ];
    for (case, view, shown, hidden) in cases {
        let text = view_texts(&view);
        for expected in shown {
            assert!(text.contains(expected), "{case} shows {expected}: {text}");
        }
        for unexpected in hidden {
            assert!(
                !text.contains(unexpected),
                "{case} hides {unexpected}: {text}"
            );
        }
    }
    let first_run = DevicesView {
        devices: only_this_mac(),
        ..frame_one()
    };
    assert_eq!(
        first_run.status_line(),
        concat!("This ", crate::computer!(), " only")
    );
}

/// The words of the pane and of the guide follow the glossary of the UI review: Apassy
/// Connect with both words, "your own server", "direct connection (Tailscale)", "safety
/// words", "Remove Device"; no relay, no host name, no Revoke or Forget; one short line
/// per step. The last contact reads "Now", "4 min ago", "3 h ago", "Yesterday", "12 Sep".
#[test]
fn devices_words_follow_the_glossary() {
    use devices::{day_month, last_contact, origin_host};
    assert_eq!(last_contact(NOW - 59, NOW), "Now");
    assert_eq!(last_contact(NOW - 240, NOW), "4 min ago");
    assert_eq!(last_contact(NOW - 3 * 3_600, NOW), "3 h ago");
    assert_eq!(last_contact(NOW - 90_000, NOW), "Yesterday");
    assert_eq!(last_contact(1_789_203_600, NOW), "12 Sep");
    assert_eq!(day_month(0), "1 Jan");
    assert_eq!(day_month(1_767_225_599), "31 Dec");
    // 29 Feb 2028, 12:00 UTC.
    assert_eq!(day_month(1_835_438_400), "29 Feb");
    let mut device = entry(
        "MacBook Pro",
        Kind::Mac,
        "Syncs Personal",
        Some(Route::OwnServer),
        0,
        Target::ThisMac,
    );
    device.roles.push("Asks for approvals".to_owned());
    assert_eq!(
        device.subline(),
        concat!(
            crate::computer_cap!(),
            " · Syncs Personal · Asks for approvals"
        )
    );
    assert_eq!(device.button(), None);
    let mut other = DeviceEntry::new(
        "MacBook Pro",
        Kind::Mac,
        Some(Route::Connect),
        Target::Account(AccountDevice {
            id: "dev".to_owned(),
        }),
    );
    assert_eq!(other.button(), Some(REMOVE_DEVICE));
    other.failed = true;
    assert_eq!(other.button(), Some("Try Again"));
    other.failed = false;
    other.unverified = true;
    assert_eq!(other.button(), None, "nothing to remove before it verifies");
    assert_eq!(other.line().map(|(line, _)| line), Some("Not verified"));
    assert_eq!(origin_host("https://100.101.7.12:8444"), "100.101.7.12");
    assert_eq!(
        origin_host("https://build-box.tail0.ts.net"),
        "build-box.tail0.ts.net"
    );
    assert_eq!(
        [
            Route::Direct,
            Route::Connect,
            Route::Hosted,
            Route::OwnServer
        ]
        .map(Route::line),
        [
            "Direct connection (Tailscale)",
            "Connected through Apassy Connect",
            "Needs Apassy Connect",
            "Your own server",
        ]
    );
    let legacy = [
        devices::legacy_line(None, "0.5.20"),
        devices::legacy_line(Some(devices::Ended::Free), "0.5.20"),
        devices::legacy_line(Some(devices::Ended::Retired), "0.5.20"),
    ];
    assert_eq!(legacy[0], "Free approvals ended with Apassy 0.5.20.");
    let mut texts: Vec<String> = [
        ADD_DEVICE,
        REMOVE_DEVICE,
        THIS_DEVICE,
        ADVANCED,
        devices::DIRECT,
        devices::DIRECT_LOCKED,
        devices::SAFETY_WORDS,
        devices::OWN_SERVER,
        devices::USE_OWN_SERVER,
        devices::USE_OWN_SERVER_SPOKEN,
        devices::APPROVALS,
        devices::MOVE_ROW,
        devices::MOVE_HERE,
        devices::MOVE_TO_CONNECT,
        devices::MOVE_TO_CONNECT_SPOKEN,
        devices::CONNECT_PENDING,
        devices::CONNECT_PENDING_NOTE,
        devices::OLD_SERVER_ENTRY,
        devices::REQUESTS,
        devices::REQUESTS_OFF,
        devices::REQUESTS_JOIN,
        devices::REQUESTS_REMOVED,
        devices::REQUESTS_REMOVED_SYNC,
        devices::REQUESTS_REMOVED_SYNC_FIX,
        devices::REQUESTS_LOCKED,
        devices::REQUESTS_ENDED,
        devices::SHOW_AGENTS,
        devices::SHOW_AGENTS_NOTE,
        devices::ADD_TITLE,
        devices::CHOOSE_LEAD,
        devices::SCAN_TITLE,
        devices::SCAN_IPHONE,
        devices::SCAN_WATCH,
        devices::PASTE_TITLE,
        devices::PASTE_TEAM,
        devices::PASTE_ACCOUNT,
        devices::EXPIRES_IN,
        devices::CODE_EXPIRED,
        devices::NEW_CODE,
        devices::WORDS_LEAD,
        devices::WATCH_LINE,
        devices::DIRECT_NOTE,
        devices::KEEP_VAULT,
        devices::TURN_ON_SYNC,
        devices::CONNECTING,
        devices::CONNECT_FAILED,
        devices::SETUP_TITLE,
        devices::SETUP_LEAD,
        devices::SET_UP_CONNECT,
        devices::MOVE_TITLE,
        devices::MOVE_LEAD,
        devices::MOVE_STEP_TEAM,
        devices::MOVE_STEP_WORDS,
        devices::MOVE_STEP_REMOVE,
        devices::MOVED_TITLE,
        devices::MOVED_LEAD,
        devices::MOVED_REMOVED,
        devices::OLD_ENTRY_TITLE,
        devices::OLD_ENTRY_LEAD,
        devices::OLD_ENTRY_NOTE,
        devices::FINISHING,
    ]
    .iter()
    .map(|text| (*text).to_owned())
    .collect();
    texts.extend(devices::WORDS_HELP.iter().map(|line| (*line).to_owned()));
    texts.extend(legacy);
    for route in [
        Route::Direct,
        Route::Connect,
        Route::Hosted,
        Route::OwnServer,
    ] {
        texts.push(route.line().to_owned());
    }
    for text in &texts {
        let lower = text.to_lowercase();
        for banned in [
            "relay",
            "apassy-relay",
            "wyderka",
            "revoke",
            "forget",
            "node words",
            "tailnet",
            "pair again",
        ] {
            assert!(!lower.contains(banned), "{banned} in {text}");
        }
        // "Connect" names the paid service with both words ("Connected" and "Connecting"
        // are other words; "Settings › Connect" names the section).
        for (at, _) in text.match_indices("Connect") {
            let other_word = text[at + "Connect".len()..]
                .chars()
                .next()
                .is_some_and(char::is_alphabetic);
            assert!(
                other_word || text[..at].ends_with("Apassy ") || text[..at].ends_with("› "),
                "Connect alone in {text}"
            );
        }
        // One short line, no paragraph: 16 words at most.
        let words = text
            .split_whitespace()
            .filter(|word| word.chars().any(char::is_alphanumeric))
            .count();
        assert!(words <= 16, "{words} words: {text}");
    }
}

/// The removal sheet of every route ("Remove <Device>?", one line, the watches of an
/// iPhone, "Remove Device"), and the once-only Wi-Fi notice.
#[test]
fn devices_removal_and_notice_sheets() {
    let sheet_texts = |sheet: DevicesSheet| {
        let ctx = egui::Context::default();
        let mut texts = Vec::new();
        for _ in 0..3 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, DEFAULT)),
                ..Default::default()
            };
            let output = ctx.run_ui(input, |ui| match &sheet {
                DevicesSheet::Remove {
                    device,
                    vault,
                    watches,
                } => {
                    let mut watches = watches.clone();
                    devices::removal_sheet(ui.ctx(), device, vault.as_deref(), &mut watches);
                }
                DevicesSheet::WifiNotice { tailnet } => {
                    devices::wifi_notice(ui.ctx(), *tailnet);
                }
                DevicesSheet::Guide(step) => {
                    devices::guide_sheet(ui.ctx(), *step);
                }
            });
            texts.clear();
            for clipped in &output.shapes {
                texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
            }
            output.drop_without_applying_deltas();
        }
        joined(&texts)
    };
    let view = frame_one();
    let remove = |index: usize, vault: Option<&str>| DevicesSheet::Remove {
        device: view.devices[index].clone(),
        vault: vault.map(str::to_owned),
        watches: Vec::new(),
    };
    let text = sheet_texts(DevicesSheet::Remove {
        device: view.devices[1].clone(),
        vault: None,
        watches: vec![devices::WatchChoice {
            index: 2,
            name: "Rafal's Apple Watch".to_owned(),
            remove: true,
        }],
    });
    for expected in [
        "Remove Rafal's iPhone?",
        "It can no longer see or answer requests.",
        "Also remove Rafal's Apple Watch",
        "Cancel",
        "Remove Device",
    ] {
        assert!(text.contains(expected), "an iPhone: {expected}: {text}");
    }
    for (sheet, expected) in [
        (
            remove(4, Some("Personal")),
            "It stops syncing Personal and seeing requests.",
        ),
        (remove(3, None), "It leaves your Apassy Connect account."),
        (
            remove(5, Some("Acme team")),
            concat!(
                "This ",
                crate::computer!(),
                " stops syncing Acme team through it."
            ),
        ),
    ] {
        let text = sheet_texts(sheet);
        assert!(text.contains(expected), "{expected}: {text}");
        assert!(text.contains("Remove Device"), "{text}");
        assert!(!text.contains("Also remove"), "{text}");
        assert!(!text.contains("Revoke"), "{text}");
    }
    for (tailnet, way) in [
        (
            true,
            "Your iPhone can use the direct connection (Tailscale) instead.",
        ),
        (false, "Add your iPhone again with Add a Device…."),
    ] {
        let text = sheet_texts(DevicesSheet::WifiNotice { tailnet });
        for expected in [
            WIFI_NOTICE_TITLE,
            way,
            "Wi-Fi pairing ends in two versions.",
            "OK",
            "Open Devices",
        ] {
            assert!(
                text.contains(expected),
                "the notice shows {expected}: {text}"
            );
        }
        assert!(!text.contains("relay"), "{text}");
    }
    // The steps of the guide that the pane draws itself.
    let text = sheet_texts(DevicesSheet::Guide(GuideStep::Choose));
    for expected in [
        "Step 1 of 3",
        devices::ADD_TITLE,
        devices::CHOOSE_LEAD,
        "iPhone",
        "Apple Watch",
        crate::computer_cap!(),
        "Cancel",
    ] {
        assert!(text.contains(expected), "step 1: {expected}: {text}");
    }
    let text = sheet_texts(DevicesSheet::Guide(GuideStep::Setup));
    for expected in [
        devices::SETUP_TITLE,
        devices::SETUP_LEAD,
        devices::SET_UP_CONNECT,
        "Cancel",
    ] {
        assert!(text.contains(expected), "no route: {expected}: {text}");
    }
    let text = sheet_texts(DevicesSheet::Guide(GuideStep::Starting {
        kind: AddKind::Iphone,
        failed: false,
    }));
    assert!(text.contains(devices::CONNECTING), "{text}");
    assert!(!text.contains("Try Again"), "{text}");
    let text = sheet_texts(DevicesSheet::Guide(GuideStep::Starting {
        kind: AddKind::Iphone,
        failed: true,
    }));
    for expected in [devices::CONNECT_FAILED, "Try Again", "Cancel"] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
}

/// "How devices connect" › Approvals: "Send Requests to My Devices" in each state of the
/// vault (none while the vault has no team), "Show Agents on My Other Devices" only while
/// it is on, the moves, a move that waits for Apassy Connect, an old entry, and the old
/// hosted team's one line with one action: above the list while it blocks every way to
/// add a device, in Approvals otherwise.
#[test]
fn devices_approvals_hold_requests_moves_and_the_old_team() {
    use devices::{
        APPROVALS, CONNECT_PENDING, CONNECT_PENDING_NOTE, CONNECT_UNDO, Legacy, MOVE_HERE,
        MOVE_ROW, MOVE_TO_CONNECT, OLD_SERVER_ENTRY, REQUESTS, REQUESTS_REMOVED_SYNC_FIX,
        SHOW_AGENTS, SHOW_AGENTS_NOTE, legacy_line,
    };
    let with = |questions: Questions| DevicesView {
        requests: Some(RequestsView {
            questions,
            feed_shown: true,
        }),
        ..opened(frame_one())
    };
    for questions in [
        Questions::On,
        Questions::CanTurnOn,
        Questions::JoinTeam,
        Questions::Removed,
        Questions::RemovedSync,
        Questions::Locked,
        Questions::Ended,
    ] {
        let text = view_texts(&with(questions));
        for expected in [APPROVALS, REQUESTS] {
            assert!(text.contains(expected), "{questions:?}: {expected}: {text}");
        }
        let (subline, _) = questions.subline();
        assert_eq!(
            subline.is_none(),
            questions == Questions::On,
            "{questions:?}"
        );
        if let Some(subline) = subline {
            assert!(text.contains(subline), "{questions:?}: {subline}: {text}");
        }
        assert_eq!(
            text.contains(SHOW_AGENTS),
            questions == Questions::On,
            "the feed switch only while the requests are on: {questions:?}: {text}"
        );
        assert!(!text.contains(SHOW_AGENTS_NOTE), "{text}");
        assert_eq!(
            text.contains(REQUESTS_REMOVED_SYNC_FIX),
            questions == Questions::RemovedSync,
            "{text}"
        );
        assert_eq!(text.matches(ADD_DEVICE).count(), 1, "{text}");
    }
    // No team: the guide makes one; no switch, and no empty group.
    let text = view_texts(&with(Questions::NeedsTeam));
    assert!(!text.contains(REQUESTS), "{text}");
    assert!(!text.contains(APPROVALS), "{text}");
    // Closed: none of it.
    let text = view_texts(&frame_one());
    assert!(
        !text.contains(REQUESTS) && !text.contains(APPROVALS),
        "{text}"
    );

    // Both moves on one row, the move to Apassy Connect on the right.
    let both = DevicesView {
        can_move: true,
        can_move_connect: true,
        ..opened(frame_one())
    };
    let rects = view_rects(&both);
    let text = joined(&rects);
    for expected in [MOVE_ROW, MOVE_HERE, MOVE_TO_CONNECT] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    let here = rect_of(&rects, MOVE_HERE);
    let connect = rect_of(&rects, MOVE_TO_CONNECT);
    assert!((here.center().y - connect.center().y).abs() < 2.0);
    assert!(connect.left() > here.right(), "{connect:?} {here:?}");
    // Without the direct connection, the move to Apassy Connect alone.
    let text = view_texts(&DevicesView {
        node: NodeState::Off,
        direct_on: false,
        can_move: true,
        can_move_connect: true,
        ..opened(frame_one())
    });
    assert!(text.contains(MOVE_TO_CONNECT), "{text}");
    assert!(!text.contains(MOVE_HERE), "{text}");
    // A move that waits for its first approval through Apassy Connect.
    let text = view_texts(&DevicesView {
        connect_pending: true,
        ..opened(frame_one())
    });
    for expected in [CONNECT_PENDING, CONNECT_PENDING_NOTE, CONNECT_UNDO] {
        assert!(text.contains(expected), "{expected}: {text}");
    }
    // A move that left the old devices on the old server.
    let text = view_texts(&DevicesView {
        old_server_entry: true,
        ..opened(frame_one())
    });
    assert!(text.contains(OLD_SERVER_ENTRY), "{text}");

    // The old hosted team: in Approvals while another way can add a device.
    let legacy = |blocks: bool| Legacy {
        ended: Some(devices::Ended::Free),
        version: "0.5.20".to_owned(),
        blocks,
    };
    let line = legacy_line(Some(devices::Ended::Free), "0.5.20");
    let text = view_texts(&DevicesView {
        legacy: Some(legacy(false)),
        can_move: true,
        can_move_connect: true,
        requests: Some(RequestsView {
            questions: Questions::Ended,
            feed_shown: true,
        }),
        ..frame_one()
    });
    assert!(!text.contains(&line), "closed: no line: {text}");
    let rects = view_rects(&DevicesView {
        legacy: Some(legacy(false)),
        can_move: true,
        can_move_connect: true,
        ..opened(frame_one())
    });
    let text = joined(&rects);
    assert!(text.contains(&line), "{text}");
    assert_eq!(
        text.matches(MOVE_TO_CONNECT).count(),
        1,
        "one action: {text}"
    );
    assert!(!text.contains(MOVE_ROW), "the line has the move: {text}");
    assert!(
        rect_of(&rects, &line).top() > rect_of(&rects, ADD_DEVICE).bottom(),
        "in How devices connect"
    );
    // Above the list while it blocks: also while "How devices connect" is closed.
    let rects = view_rects(&DevicesView {
        legacy: Some(legacy(true)),
        ..frame_one()
    });
    let text = joined(&rects);
    assert_eq!(text.matches(&line).count(), 1, "{text}");
    assert_eq!(text.matches(MOVE_TO_CONNECT).count(), 1, "{text}");
    assert!(
        rect_of(&rects, &line).bottom() < rect_of(&rects, "Mac mini (office)").top(),
        "above the list: {text}"
    );
    assert!(!text.contains("relay"), "{text}");
}

/// Apassy picks the route of "Add a Device…": Apassy Connect when this Mac is on it (the
/// account for a Mac, this Mac's node for an iPhone or an Apple Watch, after its Apassy
/// Connect route starts), else the team that the vault uses (the owner's own server
/// stays), else the direct connection, else "Set Up Apassy Connect…". A Mac that is not
/// in the vault's team joins it first.
#[test]
fn add_route_picks_connect_then_the_team_then_the_direct_connection() {
    use devices::{AddRoute, RouteFacts, TeamPlace, add_route};
    let none = RouteFacts::default();
    let connect = RouteFacts {
        connect: true,
        connect_route: true,
        connect_running: true,
        ..none
    };
    let starting = RouteFacts {
        connect_running: false,
        ..connect
    };
    let direct = RouteFacts {
        direct: true,
        ..none
    };
    let team = |place, facts: RouteFacts| RouteFacts {
        team: Some(place),
        ..facts
    };
    for kind in AddKind::ALL {
        assert_eq!(add_route(kind, none), AddRoute::Setup, "{kind:?}");
        assert_eq!(add_route(kind, direct), AddRoute::NewTeam, "{kind:?}");
        assert_eq!(
            add_route(
                kind,
                RouteFacts {
                    join_team: true,
                    ..connect
                }
            ),
            AddRoute::JoinTeam,
            "{kind:?}"
        );
    }
    for kind in [AddKind::Iphone, AddKind::Watch] {
        assert_eq!(add_route(kind, connect), AddRoute::NewTeam);
        assert_eq!(add_route(kind, starting), AddRoute::StartConnect);
        assert_eq!(
            add_route(kind, team(TeamPlace::Node, connect)),
            AddRoute::Team
        );
        assert_eq!(
            add_route(kind, team(TeamPlace::Node, starting)),
            AddRoute::StartConnect
        );
        assert_eq!(add_route(kind, team(TeamPlace::Node, none)), AddRoute::Team);
        assert_eq!(
            add_route(kind, team(TeamPlace::OwnServer, connect)),
            AddRoute::Team,
            "your own server stays the owner's choice"
        );
        assert_eq!(
            add_route(kind, team(TeamPlace::Hosted, connect)),
            AddRoute::MoveToConnect
        );
        assert_eq!(
            add_route(kind, team(TeamPlace::Hosted, direct)),
            AddRoute::MoveHere
        );
        assert_eq!(
            add_route(kind, team(TeamPlace::Hosted, none)),
            AddRoute::Setup
        );
        // An account whose node has no Apassy Connect route: the other ways.
        let no_route = RouteFacts {
            connect: true,
            ..direct
        };
        assert_eq!(add_route(kind, no_route), AddRoute::NewTeam);
    }
    assert_eq!(add_route(AddKind::Mac, connect), AddRoute::Account);
    assert_eq!(add_route(AddKind::Mac, starting), AddRoute::Account);
    assert_eq!(
        add_route(AddKind::Mac, team(TeamPlace::Hosted, connect)),
        AddRoute::Account
    );
    assert_eq!(
        add_route(AddKind::Mac, team(TeamPlace::Node, none)),
        AddRoute::Team
    );
}

/// The texts of a sheet step, inside a sheet.
fn step_texts(draw: impl Fn(&mut egui::Ui)) -> String {
    joined(&step_rects(draw))
}

/// The painted texts of a sheet step, with their rectangles.
fn step_rects(draw: impl Fn(&mut egui::Ui)) -> Vec<(String, Rect)> {
    let ctx = egui::Context::default();
    let mut texts = Vec::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, DEFAULT)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            super::super::kit::sheet(ui.ctx(), "test-step", 440.0, |ui| draw(ui));
        });
        texts.clear();
        for clipped in &output.shapes {
            texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
        }
        output.drop_without_applying_deltas();
    }
    texts
}

/// The rectangle of the first painted text equal to `text`.
fn rect_of(texts: &[(String, Rect)], text: &str) -> Rect {
    texts
        .iter()
        .find(|(painted, _)| painted == text)
        .map(|(_, rect)| *rect)
        .unwrap_or_else(|| panic!("{text} not painted: {}", joined(texts)))
}

/// A stand-in for the QR code: a 120-point square with the text "QR" in its center.
fn fake_qr(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(120.0), egui::Sense::hover());
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "QR",
        egui::FontId::proportional(12.0),
        egui::Color32::BLACK,
    );
}

/// Steps 2 and 3 and the end of the guide, and the move of "How devices connect": one
/// short line per step, the same six words on every route, the code to scan for an
/// iPhone and an Apple Watch, the link or code to paste for a Mac, and "Turn On Sync" at
/// the end of a Mac whose vault does not sync.
#[test]
fn guide_steps_have_one_line_each() {
    use devices::{AddedFacts, CodeStep, MovePhase};
    let code = |kind: AddKind, account: bool| CodeStep {
        kind,
        account,
        shown: (kind == AddKind::Mac).then(|| {
            if account {
                "apassy_alk_acc_k7m2q4x3ca_0123…".to_owned()
            } else {
                devices::shown_link("https://100.101.7.12:8444/link#code&pin=x")
            }
        }),
        seconds_left: Some(9 * 60 + 41),
    };
    // Step 2 of an iPhone: the code above the countdown, no field.
    let rects = step_rects(|ui| {
        devices::code_step(ui, &code(AddKind::Iphone, false), fake_qr, |_| {});
    });
    let text = joined(&rects);
    for expected in [
        "Step 2 of 3",
        devices::SCAN_TITLE,
        devices::SCAN_IPHONE,
        "QR",
        devices::EXPIRES_IN,
        "9:41",
        "Cancel",
    ] {
        assert!(text.contains(expected), "iPhone: {expected}: {text}");
    }
    for gone in ["Link", "Copy", "via ", "Tailscale"] {
        assert!(!text.contains(gone), "iPhone: {gone}: {text}");
    }
    assert!(rect_of(&rects, "QR").bottom() < rect_of(&rects, devices::EXPIRES_IN).top());
    // An Apple Watch: the iPhone scans for it.
    let text = step_texts(|ui| {
        devices::code_step(ui, &code(AddKind::Watch, false), fake_qr, |_| {});
    });
    for expected in [devices::SCAN_TITLE, devices::SCAN_WATCH, "QR"] {
        assert!(text.contains(expected), "watch: {expected}: {text}");
    }
    // A Mac pastes: the link of the vault's team, or the code of the account.
    let text = step_texts(|ui| {
        devices::code_step(ui, &code(AddKind::Mac, false), fake_qr, |_| {});
    });
    for expected in [
        devices::PASTE_TITLE,
        devices::PASTE_TEAM,
        "Link",
        "https://100.101.7.12:8444/link#…",
        "Copy",
    ] {
        assert!(text.contains(expected), "Mac: {expected}: {text}");
    }
    assert!(!text.contains("QR") && !text.contains("pin=x"), "{text}");
    let text = step_texts(|ui| {
        devices::code_step(ui, &code(AddKind::Mac, true), fake_qr, |_| {});
    });
    for expected in [
        devices::PASTE_ACCOUNT,
        "Code",
        "apassy_alk_acc_k7m2q4x3ca_0123…",
    ] {
        assert!(text.contains(expected), "account: {expected}: {text}");
    }
    // Expired: "The code expired." and New Code only.
    let text = step_texts(|ui| {
        let expired = CodeStep {
            seconds_left: Some(0),
            ..code(AddKind::Iphone, false)
        };
        devices::code_step(ui, &expired, fake_qr, |_| {});
    });
    assert!(text.contains(devices::CODE_EXPIRED), "{text}");
    assert!(text.contains(devices::NEW_CODE), "{text}");
    for gone in ["Cancel", devices::EXPIRES_IN, "QR", devices::SCAN_IPHONE] {
        assert!(!text.contains(gone), "expired: {gone}: {text}");
    }
    // Step 3: the six words, the same on every route.
    let words = "amber falcon river stone maple orbit";
    for (name, kind) in [
        ("Rafal's iPhone", Kind::Iphone),
        ("Rafal's Apple Watch", Kind::Watch),
        ("MacBook Pro", Kind::Mac),
    ] {
        let text = step_texts(|ui| {
            devices::words_step(ui, name, kind, words, true, |_| {});
        });
        for expected in [
            "Step 3 of 3",
            devices::join_title(name).as_str(),
            devices::WORDS_LEAD,
            "Refuse",
            "Confirm…",
        ] {
            assert!(text.contains(expected), "{name}: {expected}: {text}");
        }
        for word in words.split_whitespace() {
            assert!(text.contains(word), "{name}: {word}: {text}");
        }
        assert_eq!(
            text.contains(devices::WATCH_LINE),
            kind == Kind::Watch,
            "{text}"
        );
    }
    // The end.
    let added = |name: &str, kind: Kind, facts: AddedFacts| {
        step_texts(|ui| {
            devices::added_step(ui, name, kind, &facts, |_| {});
        })
    };
    let text = added("Rafal's iPhone", Kind::Iphone, AddedFacts::default());
    assert!(text.contains("Rafal's iPhone Is Added"), "{text}");
    assert!(text.contains("Done"), "{text}");
    for gone in ["Tailscale", devices::KEEP_VAULT, devices::TURN_ON_SYNC] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
    let text = added(
        "Rafal's iPhone",
        Kind::Iphone,
        AddedFacts {
            direct: true,
            ..AddedFacts::default()
        },
    );
    assert!(text.contains(devices::DIRECT_NOTE), "{text}");
    let text = added("Rafal's Apple Watch", Kind::Watch, AddedFacts::default());
    assert!(text.contains(devices::WATCH_LINE), "{text}");
    let text = added(
        "MacBook Pro",
        Kind::Mac,
        AddedFacts {
            offer_sync: true,
            ..AddedFacts::default()
        },
    );
    for expected in [
        "MacBook Pro Is Added",
        devices::KEEP_VAULT,
        devices::TURN_ON_SYNC,
        "Done",
    ] {
        assert!(text.contains(expected), "Mac: {expected}: {text}");
    }
    let text = added(
        "Rafal's iPhone",
        Kind::Iphone,
        AddedFacts {
            watches: vec!["Rafal's Apple Watch".to_owned()],
            ..AddedFacts::default()
        },
    );
    assert!(
        text.contains("Add Rafal's Apple Watch again from the iPhone."),
        "{text}"
    );
    let text = step_texts(|ui| devices::finishing_step(ui, |_| {}));
    assert!(text.contains(devices::FINISHING), "{text}");

    // The move of "How devices connect", while the iPhone scans and after the join.
    let text = step_texts(|ui| {
        devices::move_step(
            ui,
            "Rafal's iPhone",
            MovePhase::Scan,
            Some(&code(AddKind::Iphone, false)),
            fake_qr,
            |_| {},
        );
    });
    for expected in [
        devices::MOVE_TITLE,
        devices::MOVE_LEAD,
        devices::MOVE_STEP_TEAM,
        "Scan with Rafal's iPhone",
        devices::MOVE_STEP_WORDS,
        devices::MOVE_STEP_REMOVE,
        "QR",
        "Cancel",
    ] {
        assert!(text.contains(expected), "move: {expected}: {text}");
    }
    let text = step_texts(|ui| {
        devices::move_step(
            ui,
            "Rafal's iPhone",
            MovePhase::Removing,
            None,
            fake_qr,
            |_| {},
        );
    });
    assert!(text.contains(devices::MOVE_STEP_REMOVE), "{text}");
    assert!(!text.contains("Cancel"), "no cancel after the join: {text}");
    let text = step_texts(|ui| {
        devices::moved_step(
            ui,
            &["Rafal's iPhone".to_owned()],
            true,
            &["Rafal's Apple Watch".to_owned()],
        );
    });
    for expected in [
        devices::MOVED_TITLE,
        devices::MOVED_LEAD,
        "Rafal's iPhone",
        devices::MOVED_REMOVED,
        "Add Rafal's Apple Watch again from the iPhone.",
        "Done",
    ] {
        assert!(text.contains(expected), "moved: {expected}: {text}");
    }
    let text = step_texts(|ui| {
        devices::moved_step(ui, &["Rafal's iPhone".to_owned()], false, &[]);
    });
    for gone in [devices::MOVED_REMOVED, "again from the iPhone"] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
    let text = step_texts(|ui| {
        devices::old_entry_step(ui, false);
    });
    for expected in [
        devices::OLD_ENTRY_TITLE,
        devices::OLD_ENTRY_LEAD,
        devices::OLD_ENTRY_NOTE,
        "Later",
    ] {
        assert!(text.contains(expected), "old entry: {expected}: {text}");
    }
    assert!(!text.contains("Try Again"), "{text}");
    let text = step_texts(|ui| {
        devices::old_entry_step(ui, true);
    });
    assert!(
        text.contains("Try Again") && text.contains("Later"),
        "{text}"
    );
}

/// The switch with `label` in the AccessKit tree of one frame: its center, whether it
/// is on, and whether it is disabled.
fn switch_in(ctx: &egui::Context, app: &mut DesktopApp, label: &str) -> Option<(Pos2, bool, bool)> {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, TALL)),
        ..Default::default()
    };
    let output = ctx.run_ui(input, |ui| super::super::draw(app, ui));
    let mut found = None;
    if let Some(update) = &output.platform_output.accesskit_update {
        for (_, node) in &update.nodes {
            if node.label() == Some(label)
                && let Some(toggled) = node.toggled()
                && let Some(bounds) = node.bounds()
            {
                let center = Pos2::new(
                    ((bounds.x0 + bounds.x1) / 2.0) as f32,
                    ((bounds.y0 + bounds.y1) / 2.0) as f32,
                );
                found = Some((
                    center,
                    toggled == egui::accesskit::Toggled::True,
                    node.is_disabled(),
                ));
            }
        }
    }
    output.drop_without_applying_deltas();
    found
}

/// Gives the open vault a relay sync team on the fake relay (a server of the owner).
fn sync_team(app: &DesktopApp, relay: &fake_relay::FakeRelay) {
    let vault = app.owner_ui.session.shared_vault();
    let key = crate::sync::DeviceKey::generate().expect("key");
    vault
        .lock()
        .unwrap()
        .as_mut()
        .expect("open vault")
        .set_relay_device(&crate::vault::RelayDevice {
            relay_url: relay.url.clone(),
            team_id: "t_7k2m5q4x3c".to_owned(),
            device_id: 2,
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().expect("pkcs8").clone(),
            created_at: 0,
            account_key: false,
        })
        .expect("relay row");
}

/// "Send Requests to My Devices" in "How devices connect": on opens the owner check for
/// exactly the sync team and changes nothing before it passes; then "Show Agents on My
/// Other Devices" shows and its switch keeps the choice; off needs no check and keeps
/// sync.
#[test]
fn the_requests_switch_needs_the_owner_check_and_off_needs_none() {
    use crate::relay::membership::{QuestionsAvailability, questions_availability};
    use devices::{REQUESTS, SHOW_AGENTS};
    let relay = fake_relay::FakeRelay::start();
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Devices);
    app.ui.devices.advanced = true;
    sync_team(&app, &relay);
    let vault = app.owner_ui.session.shared_vault();
    let availability = |app: &DesktopApp| {
        let shared = app.owner_ui.session.shared_vault();
        let guard = shared.lock().unwrap();
        questions_availability(guard.as_ref().expect("open vault")).unwrap()
    };
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let mut switch = None;
    for _ in 0..3 {
        switch = switch_in(&ctx, &mut app, REQUESTS);
    }
    let (at, on, disabled) = switch.expect("the requests switch is in the AccessKit tree");
    assert!(!on && !disabled, "off, and it can move");
    assert!(
        switch_in(&ctx, &mut app, SHOW_AGENTS).is_none(),
        "no feed switch while off"
    );
    click(&ctx, &mut app, TALL, at);
    let request = app
        .owner
        .check
        .as_ref()
        .expect("on opens the owner check")
        .request
        .clone();
    assert_eq!(
        request.action(),
        OwnerAction::EnableRelayQuestions {
            relay_url: relay.url.clone(),
            team_id: Some("t_7k2m5q4x3c".to_owned()),
        }
    );
    assert!(
        matches!(availability(&app), QuestionsAvailability::CanTurnOn { .. }),
        "nothing changes before the check"
    );
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert!(matches!(
        availability(&app),
        QuestionsAvailability::On { .. }
    ));

    // On: the feed switch shows, on by default; off keeps the choice.
    let mut feed = None;
    for _ in 0..3 {
        feed = switch_in(&ctx, &mut app, SHOW_AGENTS);
    }
    let (at, shown, _) = feed.expect("the feed switch shows while the requests are on");
    assert!(shown, "on by default");
    assert!(!app.ui.feed_off);
    click(&ctx, &mut app, TALL, at);
    assert!(app.ui.feed_off, "the switch turns the feed off");

    // Off needs no owner check and keeps sync.
    let mut switch = None;
    for _ in 0..3 {
        switch = switch_in(&ctx, &mut app, REQUESTS);
    }
    let (at, on, _) = switch.expect("the requests switch");
    assert!(on);
    click(&ctx, &mut app, TALL, at);
    assert!(app.owner.check.is_none(), "off needs no owner check");
    assert!(matches!(
        availability(&app),
        QuestionsAvailability::CanTurnOn { .. }
    ));
    let guard = vault.lock().unwrap();
    assert_eq!(
        guard
            .as_ref()
            .expect("open vault")
            .relay_device()
            .unwrap()
            .expect("sync stays")
            .team_id,
        "t_7k2m5q4x3c"
    );
}

/// The direct connection switch and every removal go through the owner check: the
/// requests name exactly what changes, and a proof of another action changes nothing.
#[test]
fn the_direct_connection_and_removal_name_their_owner_check() {
    let on = OwnerRequest::SetTailnetRoute { on: true };
    assert_eq!(on.action(), OwnerAction::SetTailnetRoute { on: true });
    assert!(
        on.describe().starts_with(concat!(
            "Turn on the direct connection (Tailscale) of this ",
            crate::computer!(),
            "."
        )),
        "{}",
        on.describe()
    );
    let off = OwnerRequest::SetTailnetRoute { on: false };
    assert_eq!(off.action(), OwnerAction::SetTailnetRoute { on: false });
    assert!(!off.describe().contains("relay"), "{}", off.describe());
    let remove = OwnerRequest::RevokeNodeDevice(devices::RevokeRequest {
        team_id: "t_node".to_owned(),
        devices: vec![(2, String::new()), (3, String::new())],
        device_name: "Rafal's iPhone".to_owned(),
        node: true,
        linux_vault: None,
    });
    assert_eq!(
        remove.action(),
        OwnerAction::RevokeNodeDevice {
            team_id: "t_node".to_owned(),
            device_ids: vec![2, 3],
            device_name: "Rafal's iPhone".to_owned(),
        }
    );
    assert!(
        remove.describe().starts_with("Remove \"Rafal's iPhone\"."),
        "{}",
        remove.describe()
    );
    assert_eq!(
        OwnerAction::SetTailnetRoute { on: true }.touch_id_title(),
        concat!("Reach this ", crate::computer!(), " on your tailnet")
    );
    assert!(
        !OwnerAction::SetTailnetRoute { on: true }
            .reason()
            .is_empty()
    );
    assert!(
        !OwnerAction::SetTailnetRoute { on: false }
            .reason()
            .contains("relay")
    );

    // The completion checks the proof: a proof of another action changes nothing.
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    let other = app
        .owner_gate()
        .authorize(
            OwnerAction::SetTailnetRoute { on: false },
            OwnerCheck::passphrase(PASS),
        )
        .expect("proof");
    app.devices_set_route(true, other);
    assert!(
        app.status_text.contains("did not match"),
        "{}",
        app.status_text
    );
    let setting = app
        .owner_ui
        .session
        .with_vault(|vault| vault.cloud_node_setting().map(|s| s.tailnet_on).ok())
        .flatten();
    assert_ne!(setting, Some(true), "the direct connection stays off");
}

/// A vault without a team: only this Mac and "Add a Device…"; no line about Tailscale or
/// a route that the vault does not use. "How devices connect" offers the direct
/// connection (its switch can move; no warning before the owner turns it on) and your
/// own server. A lock leaves Settings.
#[test]
fn devices_of_a_vault_without_a_team_show_this_mac_and_the_add_button() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Devices);
    let (text, _) = frames(&mut app, TALL);
    for expected in [THIS_DEVICE, ADD_DEVICE, ADVANCED] {
        assert!(text.contains(expected), "shows {expected}: {text}");
    }
    for gone in [
        "Tailscale",
        "Approvals go through",
        "Apassy relay",
        devices::DIRECT,
        REMOVE_DEVICE,
    ] {
        assert!(!text.contains(gone), "no {gone}: {text}");
    }
    assert_eq!(
        super::status_line(&app, SettingsSection::Devices),
        concat!("This ", crate::computer!(), " only")
    );
    app.ui.devices.advanced = true;
    let (text, _) = frames(&mut app, TALL);
    for expected in [
        devices::DIRECT,
        devices::OWN_SERVER,
        devices::USE_OWN_SERVER,
    ] {
        assert!(
            text.contains(expected),
            "How devices connect: {expected}: {text}"
        );
    }
    assert!(!text.contains("Tailscale is not"), "{text}");
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let mut switch = None;
    for _ in 0..3 {
        switch = switch_in(&ctx, &mut app, devices::DIRECT);
    }
    let (_, on, disabled) = switch.expect("the direct connection switch");
    assert!(!on, "off");
    assert!(!disabled, "the owner can turn it on");

    // A lock leaves Settings.
    app.owner_ui.session.lock().expect("lock");
    frames(&mut app, TALL);
    assert!(app.place.is_credentials(), "a lock leaves Settings");
}

/// "Add a Device…" opens the guide at "What are you adding?". Without a team, Apassy
/// Connect, or the direct connection, the one way left is "Set Up Apassy Connect…",
/// which opens Settings › Connect. With the vault's team on the owner's server, the route
/// is that team (its code sheet: `sync_tests`, through the same guide).
#[test]
fn the_add_button_opens_the_guide_and_picks_the_route() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Devices);
    let ctx = egui::Context::default();
    let mut texts = Vec::new();
    for _ in 0..3 {
        texts = frame(&ctx, &mut app, TALL, Vec::new());
    }
    let at = center_of(&texts, ADD_DEVICE, TALL.x).expect("Add a Device… is painted");
    click(&ctx, &mut app, TALL, at);
    assert!(
        matches!(
            app.ui.devices.sheet,
            Some(DevicesSheet::Guide(GuideStep::Choose))
        ),
        "{:?}",
        app.ui.devices.sheet
    );
    let mut texts = Vec::new();
    for _ in 0..2 {
        texts = frame(&ctx, &mut app, TALL, Vec::new());
    }
    assert!(joined(&texts).contains(devices::CHOOSE_LEAD));
    let at = center_of(&texts, "iPhone", TALL.x).expect("the iPhone row");
    click(&ctx, &mut app, TALL, at);
    assert_eq!(app.ui.devices.adding, Some(AddKind::Iphone));
    assert!(
        matches!(
            app.ui.devices.sheet,
            Some(DevicesSheet::Guide(GuideStep::Setup))
        ),
        "no route: {:?}",
        app.ui.devices.sheet
    );
    let mut texts = Vec::new();
    for _ in 0..2 {
        texts = frame(&ctx, &mut app, TALL, Vec::new());
    }
    let at = center_of(&texts, devices::SET_UP_CONNECT, TALL.x).expect("the one choice");
    click(&ctx, &mut app, TALL, at);
    assert!(app.ui.devices.sheet.is_none());
    assert_eq!(app.ui.settings_section, SettingsSection::Connect);

    // The vault's team on a server of the owner: its code, for the watch.
    let relay = fake_relay::FakeRelay::start();
    sync_team(&app, &relay);
    app.questions_turn_on(None);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    super::super::open_settings(&mut app, SettingsSection::Devices);
    let facts = devices::route_facts(&app);
    assert_eq!(
        devices::add_route(AddKind::Watch, facts),
        devices::AddRoute::Team,
        "{facts:?}"
    );
    assert_eq!(
        devices::add_route(AddKind::Mac, facts),
        devices::AddRoute::Team,
        "{facts:?}"
    );
}

/// With a sync team, the devices of the vault show with how they connect, and "Remove
/// Device…" of an iPhone opens its sheet; "Remove Device" there asks the owner check, and
/// only the right proof removes the iPhone. Off needs no check and keeps sync.
#[test]
fn devices_list_the_team_and_removal_needs_the_owner_check() {
    use crate::relay::membership::{QuestionsAvailability, questions_availability};
    // The device list of Devices goes to this relay on 127.0.0.1, never to the network.
    let relay = fake_relay::FakeRelay::start();
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Devices);
    sync_team(&app, &relay);
    let vault = app.owner_ui.session.shared_vault();
    let unchanged = |app: &DesktopApp| {
        let shared = app.owner_ui.session.shared_vault();
        let guard = shared.lock().unwrap();
        let open = guard.as_ref().expect("open vault");
        assert_eq!(
            questions_availability(open).unwrap(),
            QuestionsAvailability::CanTurnOn {
                team_id: "t_7k2m5q4x3c".to_owned()
            }
        );
        assert!(open.question_key().unwrap().is_none());
        assert!(open.trusted_devices().unwrap().is_empty());
    };
    app.questions_turn_on(None);
    let request = app
        .owner
        .check
        .as_ref()
        .expect("owner check")
        .request
        .clone();
    let expected = OwnerAction::EnableRelayQuestions {
        relay_url: relay.url.clone(),
        team_id: Some("t_7k2m5q4x3c".to_owned()),
    };
    assert_eq!(request.action(), expected);
    unchanged(&app);
    assert_eq!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG)),
        Err(OwnerAuthError::WrongPassphrase)
    );
    unchanged(&app);
    app.questions_turn_on(None);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let (text, _) = frames(&mut app, TALL);
    assert!(
        text.contains(THIS_DEVICE) && text.contains(ADD_DEVICE),
        "{text}"
    );

    // An iPhone linked through the team: a row with its line and Remove Device….
    let sign = crate::sync::DeviceKey::generate().expect("key");
    let answer = crate::sync::DeviceKey::generate().expect("key");
    let uuid = "5d2c9e1a-7b3f-4c8d-9e0a-1b2c3d4e5f60";
    vault
        .lock()
        .unwrap()
        .as_mut()
        .expect("open vault")
        .register_trusted_device(
            uuid,
            "Synthetic iPhone",
            crate::vault::TrustedDeviceKind::Iphone,
            sign.public_key(),
            Some(answer.public_key()),
        )
        .expect("iPhone row");
    assert_eq!(
        super::status_line(&app, SettingsSection::Devices),
        "2 devices"
    );
    let ctx = egui::Context::default();
    let mut texts = Vec::new();
    for _ in 0..3 {
        texts = frame(&ctx, &mut app, TALL, Vec::new());
    }
    let text = joined(&texts);
    for expected in ["Synthetic iPhone", devices::OWN_SERVER, REMOVE_DEVICE] {
        assert!(text.contains(expected), "shows {expected}: {text}");
    }
    let at = center_of(&texts, REMOVE_DEVICE, TALL.x).expect("Remove Device… is painted");
    click(&ctx, &mut app, TALL, at);
    assert!(
        matches!(&app.ui.devices.sheet, Some(DevicesSheet::Remove { device, .. }) if device.name == "Synthetic iPhone"),
        "Remove Device… opens its sheet"
    );
    assert!(app.owner.check.is_none(), "no owner check before the sheet");
    let texts = frame(&ctx, &mut app, TALL, Vec::new());
    assert!(
        texts
            .iter()
            .any(|(text, _)| text == "Remove Synthetic iPhone?"),
        "the sheet shows: {}",
        joined(&texts)
    );
    let remove = texts
        .iter()
        .find(|(text, _)| text == "Remove Device")
        .map(|(_, rect)| rect.center())
        .expect("the Remove Device button is painted");
    click(&ctx, &mut app, TALL, remove);
    assert!(app.ui.devices.sheet.is_none(), "the sheet closes");
    let request = app
        .owner
        .check
        .as_ref()
        .expect("the owner check opens")
        .request
        .clone();
    assert!(
        matches!(&request, OwnerRequest::RevokeNodeDevice(r) if r.device_name == "Synthetic iPhone" && !r.node),
        "{request:?}"
    );
    let present = |app: &DesktopApp| {
        let shared = app.owner_ui.session.shared_vault();
        let guard = shared.lock().unwrap();
        guard
            .as_ref()
            .expect("open vault")
            .trusted_devices()
            .unwrap()
            .iter()
            .any(|device| device.uuid == uuid)
    };
    assert_eq!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG)),
        Err(OwnerAuthError::WrongPassphrase)
    );
    assert!(present(&app), "a wrong passphrase removes nothing");
    app.ask_owner(request.clone(), None);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert!(!present(&app), "the right proof removes the iPhone");
    assert!(
        app.status_text.contains("Synthetic iPhone revoked"),
        "{}",
        app.status_text
    );

    // Off: stricter, no check; sync stays.
    app.questions_turn_off();
    assert!(app.owner.check.is_none(), "off needs no owner check");
    let guard = vault.lock().unwrap();
    let open = guard.as_ref().expect("open vault");
    assert_eq!(
        open.relay_device().unwrap().expect("sync stays").team_id,
        "t_7k2m5q4x3c"
    );
}

/// What Devices says of each device of the questions: its kind, how it answers, and the
/// push state of an iPhone only when the relay tells it.
#[test]
fn device_rows_say_how_each_device_answers() {
    use super::super::sync::questions::device_words;
    use crate::vault::{TrustedDevice, TrustedDeviceKind};
    let device = |kind, answer_key: Option<Vec<u8>>| TrustedDevice {
        uuid: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d".to_owned(),
        name: "Synthetic device".to_owned(),
        kind,
        relay_devices: Default::default(),
        sign_key: vec![4; 65],
        answer_key,
        created_at: 0,
        updated_at: 0,
        updated_by: String::new(),
    };
    let mac = device(TrustedDeviceKind::Mac, None);
    assert_eq!(
        device_words(&mac, true, None),
        concat!("This ", crate::computer!())
    );
    assert_eq!(
        device_words(&mac, false, None),
        concat!(
            crate::computer_cap!(),
            " · answers after ",
            crate::touch_id!()
        )
    );
    let phone = device(TrustedDeviceKind::Iphone, Some(vec![4; 65]));
    assert_eq!(
        device_words(&phone, false, None),
        "iPhone · answers with Face ID"
    );
    assert_eq!(
        device_words(&phone, false, Some(true)),
        "iPhone · answers with Face ID · Push on"
    );
    assert_eq!(
        device_words(&phone, false, Some(false)),
        "iPhone · answers with Face ID · Push off"
    );
    let waiting = device(TrustedDeviceKind::Iphone, None);
    assert_eq!(
        device_words(&waiting, false, None),
        "iPhone · its Face ID key has not synced yet"
    );
}

/// An Apple Watch in Devices (ADR 0039): "(Apple Watch)" after its name, what it can do,
/// no push state (it registers no push token in v1), and the words of its removal.
#[test]
fn a_watch_row_names_its_kind() {
    use super::super::sync::questions::{device_label, device_words, removal_words};
    use crate::vault::{TrustedDevice, TrustedDeviceKind};
    let device = |kind, answer_key: Option<Vec<u8>>| TrustedDevice {
        uuid: "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d".to_owned(),
        name: "Test Watch".to_owned(),
        kind,
        relay_devices: Default::default(),
        sign_key: vec![4; 65],
        answer_key,
        created_at: 0,
        updated_at: 0,
        updated_by: String::new(),
    };
    let watch = device(TrustedDeviceKind::Watch, Some(vec![4; 65]));
    assert_eq!(device_label(&watch), "Test Watch (Apple Watch)");
    for push in [None, Some(true), Some(false)] {
        assert_eq!(
            device_words(&watch, false, push),
            "Apple Watch · allows access requests once, on a wrist"
        );
    }
    assert_eq!(
        device_words(&device(TrustedDeviceKind::Watch, None), false, None),
        "Apple Watch · its answer key is missing; connect it again"
    );
    assert_eq!(
        device_label(&device(TrustedDeviceKind::Iphone, None)),
        "Test Watch"
    );
    assert!(
        removal_words(TrustedDeviceKind::Watch, false)
            .contains("so this Apple Watch cannot read the next questions")
    );
}

/// The name and the description of each AccessKit node of a frame.
type Spoken = Vec<(String, Option<String>)>;

/// Three frames of the whole window at [`TALL`] with AccessKit on. Returns the painted
/// texts of the last one, and the name and the description of each node (a label's
/// text is its AccessKit value, a button's its label).
fn painted_and_spoken(app: &mut DesktopApp) -> (Vec<(String, Rect)>, Spoken) {
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let mut texts = Vec::new();
    let mut nodes = Vec::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, TALL)),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| super::super::draw(app, ui));
        nodes = output
            .platform_output
            .accesskit_update
            .iter()
            .flat_map(|update| update.nodes.iter())
            .filter_map(|(_, node)| {
                let name = node.label().or_else(|| node.value())?;
                Some((name.to_owned(), node.description().map(str::to_owned)))
            })
            .collect();
        texts.clear();
        for clipped in &output.shapes {
            texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
        }
        output.drop_without_applying_deltas();
    }
    (texts, nodes)
}

/// Settings › Tools › Agent host health, with the folders of a test home: one line per
/// host with its state; the facts of the check are the hover text and the description of
/// the line, with no "Details" disclosure; the button names the host for VoiceOver.
#[test]
fn host_rows_describe_their_facts() {
    use super::super::agent_onboarding::{HostDirs, host_health};
    use super::super::agent_setup::Host;

    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    // Claude Code was set up once, and its MCP entry is gone: "Needs repair". Codex
    // was never set up: "Not connected".
    let home = dir.path().join("home");
    let apassy = home.join(".config/apassy");
    std::fs::create_dir_all(&apassy).expect("dir");
    std::fs::write(
        apassy.join("connection-claude.json"),
        "{\"version\":\"0.5.20\"}",
    )
    .expect("write");
    let dirs = HostDirs {
        home: home.clone(),
        claude_config: Some(home.join("claude-config")),
        codex_home: Some(home.join("codex-home")),
    };
    app.ui.host_dirs = Some(dirs.clone());
    super::super::open_settings(&mut app, SettingsSection::Tools);
    let (texts, nodes) = painted_and_spoken(&mut app);

    let claude = host_health(&dirs, Host::Claude);
    assert_eq!(claude.status, "Needs repair: connection missing");
    assert_eq!(claude.action, Some("Repair…"));
    let codex = host_health(&dirs, Host::Codex);
    assert_eq!(codex.status, "Not connected");
    for (host, health, spoken) in [
        (Host::Claude, &claude, "Repair Claude Code…"),
        (Host::Codex, &codex, "Connect Codex…"),
    ] {
        let line = format!("{}: {}", host.name(), health.status);
        assert!(
            texts.iter().any(|(text, _)| *text == line),
            "{line}: {texts:?}"
        );
        assert!(
            nodes.iter().any(|(name, said)| {
                *name == line && said.as_deref() == Some(health.details.as_str())
            }),
            "{line}: {} in {nodes:?}",
            health.details
        );
        assert!(
            nodes.iter().any(|(name, _)| name == spoken),
            "{spoken}: {nodes:?}"
        );
    }
    assert!(
        !texts.iter().any(|(text, _)| text == "Details"),
        "{texts:?}"
    );
}

/// "Ready" on the "Bouncer brain" row is a readiness statement: the row says it only
/// after a successful inference warm-up, of a server of this Mac or outside Apassy,
/// on this Mac or on the owner's server.
#[test]
fn bouncer_brain_says_ready_only_after_inference_readiness() {
    use std::path::PathBuf;

    use crate::broker::model_server::{
        BouncerSettings, InstallState, Problem, ServerState, Status,
    };
    let status = |state: ServerState, remote: bool| Status {
        settings: BouncerSettings::default(),
        state,
        preflight: Err(Problem::NoScript),
        url: "http://127.0.0.1:1".to_owned(),
        url_from_env: false,
        remote,
        log: PathBuf::from("/tmp/apassy-test/bouncer.log"),
        laya_dir: PathBuf::from("/tmp/apassy-test/laya"),
        script_dir: None,
        owned: false,
        venv_ready: false,
        uv: None,
        venv_args: None,
        install: InstallState::Idle,
        install_log: PathBuf::from("/tmp/apassy-test/install.log"),
        launch_agents: Vec::new(),
        weights_cached: true,
    };
    let words =
        |state: ServerState, remote: bool| super::model_server_words(&status(state, remote)).0;
    for remote in [false, true] {
        for state in [
            ServerState::Running {
                model: None,
                outside: false,
            },
            ServerState::Running {
                model: None,
                outside: true,
            },
            ServerState::External {
                up: Some(true),
                model: None,
            },
        ] {
            assert_eq!(words(state.clone(), remote), "Ready", "{state:?}");
        }
        for state in [
            ServerState::Off,
            ServerState::Stopped,
            ServerState::External {
                up: None,
                model: None,
            },
            ServerState::External {
                up: Some(false),
                model: None,
            },
            ServerState::Starting {
                since: std::time::Instant::now(),
            },
            ServerState::Failed {
                problem: Problem::Readiness("failed inference".into()),
                log_tail: vec![],
            },
            ServerState::Failed {
                problem: Problem::KeyRefused {
                    port: 8770,
                    external: false,
                },
                log_tail: vec![],
            },
        ] {
            assert_ne!(words(state.clone(), remote), "Ready", "{state:?}");
        }
    }
}

/// A server that refuses the key of this Apassy (status 401) is named in one short
/// sentence. "Managed outside Apassy" also names the fix.
#[test]
fn a_refused_key_is_one_short_sentence() {
    use std::path::PathBuf;

    use crate::broker::model_server::{
        BouncerSettings, InstallState, Problem, ServerState, StartMode, Status,
    };
    let note = |start: StartMode, external: bool| {
        let status = Status {
            settings: BouncerSettings {
                start,
                ..BouncerSettings::default()
            },
            state: ServerState::Failed {
                problem: Problem::KeyRefused {
                    port: 8770,
                    external,
                },
                log_tail: vec![],
            },
            preflight: Err(Problem::NoScript),
            url: "http://127.0.0.1:8770".to_owned(),
            url_from_env: false,
            remote: false,
            log: PathBuf::from("/tmp/apassy-test/bouncer.log"),
            laya_dir: PathBuf::from("/tmp/apassy-test/laya"),
            script_dir: None,
            owned: false,
            venv_ready: false,
            uv: None,
            venv_args: None,
            install: InstallState::Idle,
            install_log: PathBuf::from("/tmp/apassy-test/install.log"),
            launch_agents: Vec::new(),
            weights_cached: true,
        };
        super::model_server_words(&status)
    };
    let (words, _, managed) = note(StartMode::WhenNeeded, false);
    assert_eq!(words, "Not ready");
    assert_eq!(
        managed.as_deref(),
        Some("The bouncer brain on port 8770 refuses this Apassy's key. Every run waits for you.")
    );
    let (_, _, external) = note(StartMode::External, true);
    assert_eq!(
        external.as_deref(),
        Some(
            "The bouncer brain on port 8770 refuses this Apassy's key. Set APASSY_BOUNCER_KEY to its LAYA_API_KEY. Every run waits for you."
        )
    );
    for text in [managed, external].into_iter().flatten() {
        assert!(!text.contains("status 401"), "{text}");
        assert!(!text.contains("not ready"), "{text}");
    }
}

/// Settings › Bouncer says the state of the brain once: without a model server the
/// "Bouncer" row says "Brain not ready" (with one, the "Bouncer brain" row alone says it:
/// `settings_show_start_now_and_the_first_start_download` in `vault_tests.rs`). The
/// "Today" line is [`today_row_says_what_failed_counts`].
#[test]
fn the_bouncer_state_shows_once() {
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    assert!(app.model_server.is_none());
    super::super::open_settings(&mut app, SettingsSection::Bouncer);
    let (text, _) = frames(&mut app, TALL);
    assert_eq!(text.matches("Brain not ready").count(), 1, "{text}");
    assert!(!text.contains("Brain ready"), "{text}");
    for gone in [
        "Since Apassy started",
        "decided by the bouncer gate",
        "Failed: bouncer brain",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
}

/// One frame of `add` in a panel of 720 × 800 points. Returns the painted texts, and
/// the name and the description of each AccessKit node (a label's text is its value, a
/// button's its label). The context must have AccessKit on.
fn panel_frame(
    ctx: &egui::Context,
    events: Vec<Event>,
    mut add: impl FnMut(&mut egui::Ui),
) -> (Vec<(String, Rect)>, Spoken) {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 800.0))),
        events,
        ..Default::default()
    };
    let output = ctx.run_ui(input, |ui| {
        egui::CentralPanel::default().show(ui, &mut add);
    });
    let nodes = output
        .platform_output
        .accesskit_update
        .iter()
        .flat_map(|update| update.nodes.iter())
        .filter_map(|(_, node)| {
            let name = node.label().or_else(|| node.value())?;
            Some((name.to_owned(), node.description().map(str::to_owned)))
        })
        .collect();
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
    }
    output.drop_without_applying_deltas();
    (texts, nodes)
}

/// "Today" says what the bouncer allowed, what asked you, and what failed; what
/// "failed" counts is the hover text and the description of that painted line.
#[test]
fn today_row_says_what_failed_counts() {
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let counts = crate::vault::BouncerCounts {
        by_model: 41,
        asked: 3,
        failed: 1,
    };
    let mut drawn = (Vec::new(), Vec::new());
    for _ in 0..3 {
        drawn = panel_frame(&ctx, Vec::new(), |ui| {
            super::rows::group(ui, Some("Bouncer brain"), |g| {
                super::today_row(g, Some(counts));
            });
        });
    }
    let (texts, nodes) = drawn;
    // A label and its value, as the rows beside it; VoiceOver reads them as one phrase.
    let value = "41 allowed · 3 asked you · 1 failed";
    let today = "Today: 41 allowed · 3 asked you · 1 failed";
    let at = |painted: &str| {
        texts
            .iter()
            .find(|(text, _)| text == painted)
            .map(|(_, rect)| *rect)
            .unwrap_or_else(|| panic!("{painted} is not painted: {texts:?}"))
    };
    assert!(at("Today").left() < at(value).left(), "{texts:?}");
    assert!(!texts.iter().any(|(text, _)| text == today), "{texts:?}");
    assert!(
        nodes.iter().any(|(name, said)| {
            name == today && said.as_deref() == Some(super::TODAY_FAILED_HELP)
        }),
        "{nodes:?}"
    );
    assert!(
        !texts.iter().any(|(text, _)| text.starts_with("Failed:")),
        "the explanation is not painted at rest: {texts:?}"
    );

    let (texts, _) = panel_frame(&ctx, Vec::new(), |ui| {
        super::rows::group(ui, Some("Bouncer brain"), |g| super::today_row(g, None));
    });
    assert!(
        texts
            .iter()
            .any(|(text, _)| text == "Today's bouncer counts are unavailable."),
        "{texts:?}"
    );
}

/// One frame of the "Why it asked" rows of Settings › Bouncer for `counters`, in their
/// group.
fn reasons_frame(
    ctx: &egui::Context,
    counters: &crate::broker::route_diagnostics::Counters,
    events: Vec<Event>,
) -> (Vec<(String, Rect)>, Vec<String>) {
    let (texts, nodes) = panel_frame(ctx, events, |ui| {
        let more = super::shows_more(ui, super::REASONS_KEY);
        super::rows::group(ui, Some("Bouncer brain"), |g| {
            super::reason_rows(g, counters, more);
        });
    });
    (texts, nodes.into_iter().map(|(name, _)| name).collect())
}

/// "Why it asked" shows only when a question was asked since Apassy started. Closed, it
/// is one row with "Show"; "Show" opens the counts since then and the reasons.
#[test]
fn why_it_asked_opens_the_counts_since_apassy_started() {
    use crate::broker::route_diagnostics::{
        Counters, LatencyBucket, ReasonKind, RouteEvent, RouteKind, TaskMatchBucket, VerdictKind,
    };

    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let settle = |counters: &Counters| {
        let mut last = (Vec::new(), Vec::new());
        for _ in 0..3 {
            last = reasons_frame(&ctx, counters, Vec::new());
        }
        last
    };
    let has = |texts: &[(String, Rect)], needle: &str| texts.iter().any(|(text, _)| text == needle);

    // Nothing was asked: no row.
    let (texts, _) = settle(&Counters::default());
    assert!(!has(&texts, "Why it asked"), "{texts:?}");

    let asked = RouteEvent {
        route: RouteKind::Owner,
        reason: ReasonKind::ModelUnavailable,
        inference_attempted: false,
        verdict: VerdictKind::Asked,
        latency: LatencyBucket::UnderSecond,
        task_match: TaskMatchBucket::NotScored,
    };
    let counters = Counters {
        outcomes: [(asked, 2)].into_iter().collect(),
    };
    let headline = ReasonKind::ModelUnavailable.headline();
    let (texts, names) = settle(&counters);
    assert!(has(&texts, "Why it asked"), "{texts:?}");
    assert!(has(&texts, "Show"), "{texts:?}");
    assert!(
        !texts
            .iter()
            .any(|(text, _)| text.contains("Since Apassy started")),
        "{texts:?}"
    );
    assert!(!has(&texts, headline), "{texts:?}");
    assert!(
        names
            .iter()
            .any(|name| name == "Show why the bouncer asked"),
        "{names:?}"
    );

    // Click "Show".
    let at = texts
        .iter()
        .find(|(text, _)| text == "Show")
        .map(|(_, rect)| rect.center())
        .expect("Show");
    let button = |pressed| Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    reasons_frame(&ctx, &counters, vec![Event::PointerMoved(at)]);
    reasons_frame(&ctx, &counters, vec![button(true)]);
    reasons_frame(&ctx, &counters, vec![button(false)]);
    let (texts, names) = settle(&counters);
    assert!(has(&texts, &counters.summary()), "{texts:?}");
    assert!(
        counters.summary().starts_with("Since Apassy started"),
        "{}",
        counters.summary()
    );
    assert!(has(&texts, headline), "{texts:?}");
    assert!(has(&texts, "2"), "{texts:?}");
    assert!(has(&texts, "Hide"), "{texts:?}");
    assert!(
        names
            .iter()
            .any(|name| name == "Hide why the bouncer asked"),
        "{names:?}"
    );
}

#[test]
fn today_uses_local_calendar_boundaries_including_dst_and_skipped_midnight() {
    use time::{Date, Month, UtcOffset};
    let ts = |year, month, day, hour| {
        Date::from_calendar_date(year, Month::try_from(month).unwrap(), day)
            .unwrap()
            .with_hms(hour, 0, 0)
            .unwrap()
            .assume_utc()
            .unix_timestamp() as u64
    };
    for (offset, start, end) in [
        (-7 * 3600, ts(2026, 10, 31, 7), ts(2026, 11, 1, 7)),
        (
            5 * 3600 + 45 * 60,
            ts(2026, 10, 30, 18) + 900,
            ts(2026, 10, 31, 18) + 900,
        ),
    ] {
        assert_eq!(
            super::local_day_bounds_with(ts(2026, 10, 31, 12), |_| {
                UtcOffset::from_whole_seconds(offset).ok()
            }),
            Some((start, end))
        );
    }
    for (transition, before, after, now, start, end) in [
        (
            ts(2026, 3, 29, 1),
            1,
            2,
            ts(2026, 3, 29, 12),
            ts(2026, 3, 28, 23),
            ts(2026, 3, 29, 22),
        ),
        (
            ts(2026, 10, 25, 1),
            2,
            1,
            ts(2026, 10, 25, 12),
            ts(2026, 10, 24, 22),
            ts(2026, 10, 25, 23),
        ),
        (
            ts(2018, 11, 4, 3),
            -3,
            -2,
            ts(2018, 11, 4, 12),
            ts(2018, 11, 4, 3),
            ts(2018, 11, 5, 2),
        ),
    ] {
        assert_eq!(
            super::local_day_bounds_with(now, |at| {
                UtcOffset::from_whole_seconds(if at.unix_timestamp() < transition as i64 {
                    before * 3600
                } else {
                    after * 3600
                })
                .ok()
            }),
            Some((start, end))
        );
    }
    assert!(super::local_day_bounds_with(ts(2026, 10, 31, 12), |_| None).is_none());
}

#[test]
fn security_owner_frequency_defaults_every_time_and_names_covered_actions() {
    let dir = TempDir::new().unwrap();
    let (mut app, _) = unlocked_app_with_item(&dir);
    app.place = Place::Settings;
    app.ui.settings_section = SettingsSection::Security;
    let (text, _) = frames(&mut app, TALL);
    for expected in ["Lock after inactivity", "Never", "Every time"] {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    // Linux: with no observer (this test starts none) nothing is observed, so reuse is
    // off and the texts say why; macOS can reuse its owner window.
    let expected: &[&str] = if cfg!(target_os = "linux") {
        &[
            "How often to ask",
            "Each sensitive action requires fresh confirmation with the vault passphrase or optional system authentication.",
            "Approval reuse is off: Apassy cannot observe the screen lock here.",
            "Lock the vault manually when you finish.",
            "Inactivity counts only input in the Apassy window",
            "Agents cannot use credentials while the vault is locked.",
        ]
    } else {
        &[
            "Agents can't use your credentials while the vault is locked.",
            "How often to ask for Touch ID",
            "After you confirm with Touch ID or your passphrase",
            "Apassy doesn't ask again for anything until this time is up",
            concat!(crate::computer!(), " locks or sleeps"),
        ]
    };
    for expected in expected {
        assert!(text.contains(expected), "missing {expected}: {text}");
    }
    // The lock note does not repeat what the note of "How often to ask" lists.
    if cfg!(target_os = "linux") {
        assert!(!text.contains("Screen lock is not observed here"), "{text}");
    }
    if cfg!(target_os = "linux") {
        for unavailable in [
            "Touch ID",
            "Apassy doesn't ask again for anything until this time is up",
            concat!(crate::computer!(), " locks or sleeps"),
            "unavailable on Linux",
        ] {
            assert!(
                !text.contains(unavailable),
                "unexpected {unavailable}: {text}"
            );
        }
    }
}

/// The Security texts for full and partial observation (Linux renders them; the text
/// functions themselves are tested on every platform in `session_watch`).
#[test]
fn security_lock_texts_follow_the_observed_sources() {
    use crate::native::session_lock::Observation;
    if !cfg!(target_os = "linux") {
        return;
    }
    let full = Observation {
        session_bus: true,
        logind: true,
        logind_session: true,
        screen_saver: true,
        idle_hint: true,
        sleep_inhibitor: true,
    };
    let partial = Observation {
        screen_saver: false,
        idle_hint: false,
        ..full
    };
    for (obs, expected, absent) in [
        (
            full,
            &[
                "Apassy doesn't ask again for anything until this time is up",
                "The window ends when the screen locks, the computer sleeps, or you switch user.",
                "observed through systemd-logind and the screen saver service",
                "while the desktop reports the session idle",
            ][..],
            &["Approval reuse is off", "Not observed", "manually"][..],
        ),
        (
            partial,
            &[
                "The window ends at every lock and sleep that Apassy observes.",
                "Not observed: No screen saver service answers on the session bus",
                "Apassy observes only part of this session.",
                "Inactivity counts only input in the Apassy window",
            ][..],
            &["Approval reuse is off", "manually"][..],
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let (mut app, _) = unlocked_app_with_item(&dir);
        app.place = Place::Settings;
        app.ui.settings_section = SettingsSection::Security;
        app.owner.session.fixed = Some(obs);
        let (text, _) = frames(&mut app, TALL);
        for expected in expected {
            assert!(text.contains(expected), "missing {expected}: {text}");
        }
        for absent in absent {
            assert!(!text.contains(absent), "unexpected {absent}: {text}");
        }
    }
}

/// A fake signal source drives the real app: a screen lock ends the owner window and,
/// under "When the screen locks", locks the vault; a sleep locks it too.
#[test]
fn security_observed_lock_and_sleep_lock_the_vault_and_end_reuse() {
    use crate::broker::approvals::{CheckMethod, OwnerFrequency};
    use crate::desktop::auto_lock::LockPolicy;
    use crate::desktop::session_watch::Applier;
    use crate::native::session_lock::{Observation, SessionEvent};
    let full = Observation {
        session_bus: true,
        logind: true,
        logind_session: true,
        screen_saver: true,
        idle_hint: false,
        sleep_inhibitor: false,
    };
    for event in [SessionEvent::ScreenLocked, SessionEvent::Sleep] {
        let dir = TempDir::new().unwrap();
        let (mut app, _) = unlocked_app_with_item(&dir);
        let window = app.owner_ui.session.owner_window.clone();
        window.configure(OwnerFrequency::UntilLock);
        let applier = Applier::new(window.clone(), app.auto_lock.source.clone(), full);
        applier.apply(SessionEvent::ScreenUnlocked);
        applier.apply(SessionEvent::SessionActive);
        let epoch = app.owner_ui.session.epoch().unwrap();
        window.seed(epoch, CheckMethod::Passphrase, window.generation());
        let (proof, _) = window.ticket(epoch).expect("reuse while observed");
        app.auto_lock.policy = LockPolicy::Session;
        let ctx = egui::Context::default();
        app.poll_auto_lock(&ctx);
        assert!(!app.owner_ui.session.is_locked());
        applier.apply(event);
        assert!(!proof.valid(), "{event:?}");
        assert!(window.ticket(epoch).is_none(), "{event:?}");
        app.poll_auto_lock(&ctx);
        assert!(app.owner_ui.session.is_locked(), "{event:?}");
    }
}

// ---------------------------------------------------------------- bouncer brain host

/// The stored hosting choice of the open vault (plan 0035 J1).
fn stored_hosting(app: &DesktopApp) -> Option<crate::vault::BouncerHost> {
    let shared = app.owner_ui.session.shared_vault();
    let guard = shared.lock().unwrap();
    guard
        .as_ref()
        .expect("open vault")
        .bouncer_host(crate::vault::BouncerHostRole::Hosting)
        .expect("hosting row")
}

/// The generated token of the open "Use My Server" sheet.
fn draft_token(app: &DesktopApp) -> String {
    app.bouncer_host
        .draft
        .as_ref()
        .expect("draft")
        .token_copy()
        .to_string()
}

/// Settings > Bouncer starts on This Mac: one "Runs on" row, no note, no fallback, and
/// the start rows of the local bouncer brain stay.
#[test]
fn the_runs_on_row_starts_on_this_mac() {
    use crate::desktop::brain_hosting_ui::{FALLBACK_HEADLINE, GATE_STAYS, RUNS_ON};
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Bouncer);
    let (text, _) = frames(&mut app, TALL);
    assert!(text.contains(RUNS_ON), "{text}");
    assert!(
        text.contains(concat!("This ", crate::computer!())),
        "{text}"
    );
    assert!(!text.contains(GATE_STAYS), "{text}");
    assert!(!text.contains(FALLBACK_HEADLINE), "{text}");
    assert_eq!(stored_hosting(&app), None);
}

/// "Use My Server" ends in the fresh owner check of exactly that change, whose text has
/// the trust warning (ADR 0035 section 5). Nothing is stored before the check passes; a
/// wrong passphrase stores nothing. After it, the vault has the server with the
/// generated token, and neither Settings nor the status message shows the token.
#[test]
fn the_hosting_picker_needs_the_owner_check_and_shows_the_trust_warning() {
    use crate::desktop::brain_hosting_ui::{
        self as hosting, GATE_STAYS, HostingStep, RunsOnAction,
    };
    use crate::vault::{BouncerHostKind, HOSTING_CONSENT_VERSION};
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Bouncer);
    hosting::apply(&mut app, RunsOnAction::MyServer, None);
    assert_eq!(app.ui.sheet, Some(super::super::Sheet::BrainHosting));
    assert!(app.owner.check.is_none(), "the sheet comes first");
    let token = draft_token(&app);
    let (text, _) = frames(&mut app, TALL);
    assert!(text.contains(hosting::SERVER_TITLE), "{text}");
    assert!(text.contains(hosting::RUN_HEADER), "{text}");
    assert!(text.contains("docker run"), "{text}");
    assert!(text.contains("LAYA_API_KEY_FILE="), "{text}");
    assert!(text.contains(hosting::START_NOTE), "{text}");
    assert!(text.contains("Paste a Token"), "{text}");
    assert!(!text.contains(&token), "the token is masked: {text}");

    // A wrong address keeps step 1 and says why.
    {
        let draft = app.bouncer_host.draft.as_mut().expect("draft");
        draft.address = "http://brain.synthetic.ts.net".to_owned();
        assert!(draft.change().is_none());
    }
    let (text, _) = frames(&mut app, TALL);
    assert!(text.contains(hosting::ADDRESS_HINT), "{text}");
    hosting::submit(&mut app, None);
    assert!(app.owner.check.is_none(), "no check without a valid change");

    {
        let draft = app.bouncer_host.draft.as_mut().expect("draft");
        draft.address = "https://brain.synthetic.ts.net/".to_owned();
        draft.step = HostingStep::Consent;
    }
    let (text, _) = frames(&mut app, TALL);
    assert!(text.contains(hosting::TRUST_WARNING), "{text}");
    hosting::submit(&mut app, None);
    let request = app
        .owner
        .check
        .as_ref()
        .expect("owner check")
        .request
        .clone();
    let expected = OwnerAction::ChangeBouncerHosting {
        kind: BouncerHostKind::OwnServer,
        url: "https://brain.synthetic.ts.net".to_owned(),
        consent_version: HOSTING_CONSENT_VERSION,
    };
    assert_eq!(request.action(), expected);
    assert!(request.action().needs_fresh_local_check());
    let words = request.describe();
    assert!(words.contains("someone else controls"), "{words}");
    assert!(words.contains("https://brain.synthetic.ts.net"), "{words}");
    assert!(!words.contains(&token), "{words}");
    assert!(!format!("{request:?}").contains(&token));
    assert_eq!(stored_hosting(&app), None, "nothing before the check");

    assert_eq!(
        app.confirm_owner_now(OwnerCheck::passphrase(WRONG)),
        Err(OwnerAuthError::WrongPassphrase)
    );
    assert_eq!(
        stored_hosting(&app),
        None,
        "nothing after a wrong passphrase"
    );

    hosting::submit(&mut app, None);
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    let host = stored_hosting(&app).expect("stored host");
    assert_eq!(host.kind, BouncerHostKind::OwnServer);
    assert_eq!(host.url, "https://brain.synthetic.ts.net");
    assert_eq!(host.consent_version, HOSTING_CONSENT_VERSION);
    {
        let shared = app.owner_ui.session.shared_vault();
        let guard = shared.lock().unwrap();
        let bearer = guard
            .as_ref()
            .expect("open vault")
            .bouncer_host_bearer(crate::vault::BouncerHostRole::Hosting)
            .expect("bearer")
            .expect("a bearer");
        assert_eq!(bearer.expose(), token, "the generated token is stored");
    }
    assert!(app.bouncer_host.draft.is_none(), "the draft ends");
    assert!(!app.status_text.contains(&token), "{}", app.status_text);
    let (text, _) = frames(&mut app, TALL);
    assert_eq!(app.ui.sheet, None, "the sheet closes after the check");
    assert!(text.contains("My Server"), "{text}");
    assert!(
        text.contains(&format!("brain.synthetic.ts.net · {GATE_STAYS}")),
        "{text}"
    );
    assert!(!text.contains(&token), "{text}");
}

/// The consent step lists what leaves this Mac and what never does, names the host,
/// the version of the words, and the Touch ID for each change. Back keeps the token.
#[test]
fn the_consent_sheet_lists_what_leaves_the_mac() {
    use crate::desktop::brain_hosting_ui::{self as hosting, HostingStep, RunsOnAction};
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Bouncer);
    hosting::apply(&mut app, RunsOnAction::MyServer, None);
    let token = draft_token(&app);
    {
        let draft = app.bouncer_host.draft.as_mut().expect("draft");
        draft.address = "https://brain.synthetic.ts.net".to_owned();
        draft.step = HostingStep::Consent;
    }
    let (text, _) = frames(&mut app, TALL);
    assert!(text.contains(hosting::CONSENT_TITLE), "{text}");
    assert!(
        text.contains("Each bouncer request goes to brain.synthetic.ts.net."),
        "{text}"
    );
    for line in hosting::SENT.iter().chain(hosting::NEVER_SENT.iter()) {
        assert!(text.contains(line), "missing {line}: {text}");
    }
    assert!(text.contains(hosting::TRUST_WARNING), "{text}");
    assert!(text.contains(&hosting::consent_note()), "{text}");
    assert!(text.contains(hosting::USE_SERVER), "{text}");
    assert!(!text.contains(&token), "{text}");
    app.bouncer_host.draft.as_mut().expect("draft").step = HostingStep::Server;
    assert_eq!(draft_token(&app), token, "Back keeps the token");
    // Cancel erases the draft.
    let ctx = egui::Context::default();
    super::super::close_sheet(&mut app, &ctx);
    assert!(app.bouncer_host.draft.is_none());
}

/// A stored host that cannot be used shows the fallback: the brain runs on this Mac and
/// the row says why, once. The return to this Mac needs the owner check too.
#[test]
fn a_host_that_cannot_be_used_shows_the_fallback_and_the_return_needs_the_check() {
    use crate::desktop::brain_hosting_ui::{self as hosting, FALLBACK_HEADLINE, RunsOnAction};
    use crate::vault::{BouncerHostChange, BouncerHostKind, HOSTING_CONSENT_VERSION};
    let dir = TempDir::new().expect("temp dir");
    let (mut app, _) = unlocked_app_with_item(&dir);
    super::super::open_settings(&mut app, SettingsSection::Bouncer);
    {
        let shared = app.owner_ui.session.shared_vault();
        let mut guard = shared.lock().unwrap();
        guard
            .as_mut()
            .expect("open vault")
            .set_bouncer_host(
                crate::vault::BouncerHostRole::Hosting,
                &BouncerHostChange {
                    kind: BouncerHostKind::Connect,
                    url: "https://brain.connect.example".to_owned(),
                    bearer: None,
                    consent_version: HOSTING_CONSENT_VERSION,
                },
                1,
            )
            .expect("connect row");
    }
    app.bouncer_host.problem = Some(crate::broker::brain_host::CONNECT_UNAVAILABLE.to_owned());
    let (text, _) = frames(&mut app, TALL);
    assert!(text.contains("Apassy Connect"), "{text}");
    assert!(text.contains(FALLBACK_HEADLINE), "{text}");
    assert!(
        text.contains("needs the Connect sign-in, which this version does not have yet."),
        "{text}"
    );
    assert_eq!(
        text.matches(concat!("runs on this ", crate::computer!()))
            .count(),
        1,
        "{text}"
    );

    hosting::apply(&mut app, RunsOnAction::ThisMac, None);
    let request = app
        .owner
        .check
        .as_ref()
        .expect("owner check")
        .request
        .clone();
    assert_eq!(
        request.action(),
        OwnerAction::ChangeBouncerHosting {
            kind: BouncerHostKind::ThisMac,
            url: String::new(),
            consent_version: 0,
        }
    );
    assert!(request.action().needs_fresh_local_check());
    assert!(stored_hosting(&app).is_some(), "nothing before the check");
    app.confirm_owner_now(OwnerCheck::passphrase(PASS))
        .expect("owner check");
    assert_eq!(stored_hosting(&app), None);
}

/// A remote bouncer brain says whether the owner's server answers. No answer is not an
/// allowance: every run waits for the owner. The note names no address.
#[test]
fn a_remote_brain_state_waits_for_the_owner_and_names_no_address() {
    use super::super::kit::Tone;
    let (words, tone, note) = super::remote_server_words(Some(false), None);
    assert_eq!(words, "Not running");
    assert_eq!(tone, Tone::Warning);
    assert_eq!(note.as_deref(), Some(super::REMOTE_DOWN));
    let (words, tone, note) = super::remote_server_words(Some(true), Some("apassy-base-v1"));
    assert_eq!((words.as_str(), tone), ("Ready", Tone::Good));
    assert_eq!(
        note.as_deref(),
        Some("Brain: apassy-base-v1 on your server.")
    );
    let (words, _, _) = super::remote_server_words(None, None);
    assert_eq!(words, "Checking");
}

/// The texts of the moves and of the old hosted team follow plans section 5: relay sync
/// and shared vaults are never the paid feature, the paid part is Apassy Connect, the
/// hosted server is not for teams, and "free" without a limit is only what is free when
/// self-hosted.
#[test]
fn connect_move_texts_follow_the_rules_of_plans_section_5() {
    use super::super::devices::{
        CONNECT_PENDING, CONNECT_PENDING_NOTE, Ended, MOVE_TO_CONNECT, REQUESTS_ENDED, legacy_line,
    };
    use super::super::sync::questions::CONNECT_MOVE_WAITS;
    use super::super::sync::relay::{
        CONNECT_OPEN_EMPTY, CONNECT_OPEN_JOIN, CONNECT_OPEN_LEAD, CONNECT_OPEN_LOADING,
        CONNECT_OPEN_OLD_FILE, CONNECT_OPEN_SIGNING_IN, CONNECT_SIGN_IN,
    };
    use crate::desktop::sync_worker::ended_copy_words;
    use crate::questions::worker::ended_text;
    use crate::relay::membership::PathEnded;
    let mut texts: Vec<String> = [
        CONNECT_PENDING,
        CONNECT_PENDING_NOTE,
        MOVE_TO_CONNECT,
        REQUESTS_ENDED,
        CONNECT_MOVE_WAITS,
        CONNECT_OPEN_EMPTY,
        CONNECT_OPEN_LEAD,
        CONNECT_OPEN_JOIN,
        CONNECT_OPEN_OLD_FILE,
        CONNECT_OPEN_SIGNING_IN,
        CONNECT_OPEN_LOADING,
        CONNECT_SIGN_IN,
    ]
    .iter()
    .map(|text| (*text).to_owned())
    .collect();
    for why in [PathEnded::FreeEnded, PathEnded::Retired] {
        texts.push(ended_text(why));
        texts.push(ended_copy_words(why));
    }
    for ended in [None, Some(Ended::Free), Some(Ended::Retired)] {
        texts.push(legacy_line(ended, "0.5.20"));
    }
    for text in &texts {
        let lower = text.to_lowercase();
        for banned in [
            "paid relay sync",
            "relay sync (paid)",
            "shared vaults (paid)",
            "for teams",
            "stays free",
            "apassy-relay.wyderka.cc",
        ] {
            assert!(!lower.contains(banned), "{banned} in {text}");
        }
        if lower.contains("paid") {
            assert!(text.contains("Apassy Connect (paid)"), "{text}");
        }
        // "free" names the self-hosted path only: this Mac or your own node.
        if lower.contains("free") && !lower.contains("free approvals") {
            assert!(
                lower.contains("node") || lower.contains("free path"),
                "free without the self-hosted path: {text}"
            );
        }
    }
    // The ended state of a relay copy names both choices.
    for why in [PathEnded::FreeEnded, PathEnded::Retired] {
        let words = ended_copy_words(why);
        assert!(words.contains("Linux node (free)"), "{words}");
        assert!(words.contains("Apassy Connect"), "{words}");
        let text = ended_text(why);
        assert!(text.contains("Questions wait on this"), "{text}");
        assert!(text.contains("Apassy Connect"), "{text}");
    }
}

/// N8-7 (node-pairing-v1 section 4a): the help of the safety words says that they are
/// words to compare and that the same words are not proof of this computer.
#[test]
fn safety_words_help_says_the_words_are_no_proof() {
    let view = opened(frame_one());
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let mut nodes = Vec::new();
    for _ in 0..3 {
        nodes = devices_frame(&ctx, &view, Vec::new()).1;
    }
    let name = format!("About {}", devices::SAFETY_WORDS);
    let at = nodes
        .iter()
        .find(|(label, _)| *label == name)
        .map(|(_, rect)| rect.center())
        .unwrap_or_else(|| panic!("no ⓘ of the safety words in {nodes:?}"));
    let button = |pressed| Event::PointerButton {
        pos: at,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    devices_frame(&ctx, &view, vec![Event::PointerMoved(at)]);
    devices_frame(&ctx, &view, vec![button(true)]);
    devices_frame(&ctx, &view, vec![button(false)]);
    let mut text = String::new();
    for _ in 0..2 {
        text = devices_frame(&ctx, &view, Vec::new()).0;
    }
    for line in devices::WORDS_HELP {
        assert!(text.contains(line), "the open ⓘ shows {line:?}: {text}");
    }
    assert!(
        devices::WORDS_HELP
            .iter()
            .any(|line| line.contains("not proof of this")),
        "{:?}",
        devices::WORDS_HELP
    );
}

/// One frame of the Devices section for `view` with `events`: the painted text, and the
/// AccessKit nodes that have a label and bounds.
fn devices_frame(
    ctx: &egui::Context,
    view: &DevicesView,
    events: Vec<Event>,
) -> (String, Vec<(String, Rect)>) {
    let input = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 2400.0))),
        events,
        ..Default::default()
    };
    let output = ctx.run_ui(input, |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            devices::draw(ui, view, |g| {
                g.labeled("Notifications", super::rows::value("On"));
            });
        });
    });
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        texts_of(&clipped.shape, clipped.clip_rect, &mut texts);
    }
    let mut nodes = Vec::new();
    if let Some(update) = &output.platform_output.accesskit_update {
        for (_, node) in &update.nodes {
            if let (Some(name), Some(at)) = (node.label(), node.bounds()) {
                nodes.push((
                    name.to_owned(),
                    Rect::from_min_max(
                        egui::pos2(at.x0 as f32, at.y0 as f32),
                        egui::pos2(at.x1 as f32, at.y1 as f32),
                    ),
                ));
            }
        }
    }
    output.drop_without_applying_deltas();
    (joined(&texts), nodes)
}

/// The labeled AccessKit nodes of the Devices section for `view` that carry a
/// description: (label, description).
fn view_descriptions(view: &DevicesView) -> Vec<(String, String)> {
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let mut found = Vec::new();
    for _ in 0..3 {
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 2400.0))),
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                devices::draw(ui, view, |g| {
                    g.labeled("Notifications", super::rows::value("On"));
                });
            });
        });
        found = output
            .platform_output
            .accesskit_update
            .iter()
            .flat_map(|update| update.nodes.iter())
            // A label's text is its AccessKit value, a button's its label.
            .filter_map(|(_, node)| {
                let name = node.label().or_else(|| node.value())?;
                Some((name.to_owned(), node.description()?.to_owned()))
            })
            .collect();
        output.drop_without_applying_deltas();
    }
    found
}

/// The facts behind a row stay readable: each device row describes its kind and roles
/// (with the key of a device of Apassy Connect), and a Wi-Fi iPhone the day of its
/// pairing; each "Remove Device…" names its device for VoiceOver.
#[test]
fn device_rows_describe_their_facts() {
    let found = view_descriptions(&opened(frame_one()));
    for (label, description) in [
        ("Rafal's iPhone", "iPhone · Approves runs"),
        ("build-box", "Linux server · Syncs Acme team"),
        (
            "MacBook Pro",
            concat!(crate::computer_cap!(), " · Added 22 Sep 2026"),
        ),
        ("Rafal's iPhone", "Paired 12 Sep"),
    ] {
        assert!(
            found
                .iter()
                .any(|(name, said)| name == label && said == description),
            "{label}: {description} in {found:?}"
        );
    }
    let ctx = egui::Context::default();
    ctx.enable_accesskit();
    let mut nodes = Vec::new();
    for _ in 0..3 {
        nodes = devices_frame(&ctx, &frame_one(), Vec::new()).1;
    }
    for name in [
        "Remove Rafal's iPhone",
        "Remove MacBook Pro",
        "Remove build-box",
    ] {
        assert!(
            nodes.iter().any(|(label, _)| label == name),
            "{name} in {nodes:?}"
        );
    }
}
