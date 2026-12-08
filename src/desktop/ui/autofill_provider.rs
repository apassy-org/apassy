//! Settings › Tools › Passkeys (macOS): whether macOS uses the AutoFill provider of this
//! app (`ApassyAutoFill.appex`, docs/operations/mac-passkeys.md). macOS offers Apassy in
//! its passkey and password sheets only after the owner turns it on in System Settings ›
//! General › AutoFill & Passwords. The app is Rust and cannot call `ASSettingsHelper`, so
//! it reads the user election of PlugInKit (`pluginkit -m`, no privileges) off the UI
//! thread, keeps it, reads it again when Settings opens or the window comes back, and
//! opens that pane. Linux shows nothing.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(test)]
use std::path::Path;
use std::sync::mpsc;

use eframe::egui;

use super::kit::{self, Font, Style, Tone};
use super::settings::rows;

#[cfg(test)]
use crate::host::tools::autofill::parse;
use crate::host::tools::autofill::{PANE_URL, Provider, read};
const SETTINGS_APP: &str = "com.apple.systempreferences";

/// The kept state and the read that runs.
#[derive(Default)]
pub(crate) struct State {
    shown: Option<Provider>,
    reading: Option<mpsc::Receiver<Provider>>,
    /// Read again at the next draw.
    stale: bool,
    /// The window had the focus at the last draw.
    focused: bool,
}

impl State {
    /// Settings opened: read again.
    pub(crate) fn invalidate(&mut self) {
        self.stale = true;
    }

    /// The state to show, after a read that finished. Starts a read when there is none
    /// yet, after [`Self::invalidate`], and when the window gets the focus back (the
    /// owner may come back from System Settings).
    fn poll(&mut self, ctx: &egui::Context, read: impl FnOnce() -> Provider + Send + 'static) {
        let focused = ctx.input(|input| input.focused);
        if focused && !self.focused {
            self.stale = true;
        }
        self.focused = focused;
        if let Some(reading) = &self.reading {
            match reading.try_recv() {
                Ok(provider) => {
                    self.shown = Some(provider);
                    self.reading = None;
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.shown = Some(Provider::Unknown);
                    self.reading = None;
                }
            }
        }
        if !self.stale && self.shown.is_some() {
            return;
        }
        self.stale = false;
        let (send, receive) = mpsc::channel();
        let repaint = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("apassy-autofill-state".to_owned())
            .spawn(move || {
                let _ = send.send(read());
                repaint.request_repaint();
            });
        match spawned {
            Ok(_) => self.reading = Some(receive),
            Err(_) => self.shown = Some(Provider::Unknown),
        }
    }
}

/// Open AutoFill & Passwords in System Settings, or System Settings itself when that
/// pane does not open. A thread waits for `open`. Tests open nothing.
fn open_pane() {
    if cfg!(test) {
        return;
    }
    std::thread::spawn(|| {
        let open = |args: &[&str]| {
            std::process::Command::new("/usr/bin/open")
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        if !open(&[PANE_URL]) {
            let _ = open(&["-b", SETTINGS_APP]);
        }
    });
}

/// The value and the button of the row: "Open System Settings…" while not on.
pub(super) fn row_view(provider: Provider) -> (&'static str, Tone, Option<&'static str>) {
    match provider {
        Provider::On => (provider.label(), Tone::Good, None),
        Provider::Off => (
            provider.label(),
            Tone::Warning,
            Some("Open System Settings…"),
        ),
        Provider::Unknown | Provider::Absent => (
            provider.label(),
            Tone::Neutral,
            Some("Open System Settings…"),
        ),
    }
}

/// The group: "macOS AutoFill" with its state. Returns true when the owner pressed the
/// button.
pub(super) fn group(ui: &mut egui::Ui, provider: Provider) -> bool {
    let (value, tone, button) = row_view(provider);
    let color = match tone {
        Tone::Good => kit::palette().accent_text,
        Tone::Warning => Tone::Warning.text(),
        _ => kit::palette().secondary,
    };
    let mut pressed = false;
    rows::group(ui, Some("Passkeys"), |g| {
        g.line(
            "macOS AutoFill",
            Some(kit::text(value, Font::Body).color(color)),
            |ui| {
                if let Some(button) = button {
                    pressed = kit::small_button(ui, button, Style::Bordered)
                        .on_hover_text("Turn on Apassy in AutoFill & Passwords.")
                        .clicked();
                }
            },
        );
    });
    pressed
}

/// Settings › Tools › Passkeys. Nothing for an app without the provider, and nothing
/// before the first read ends.
pub(super) fn section(app: &mut crate::desktop::DesktopApp, ui: &mut egui::Ui) {
    let state = &mut app.ui.autofill;
    state.poll(ui.ctx(), read);
    let provider = match state.shown {
        None | Some(Provider::Absent) => return,
        Some(provider) => provider,
    };
    if group(ui, provider) {
        open_pane();
        state.invalidate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pluginkit -m -A -D -vvv -i com.wydrox.apassy.autofill` on macOS 27.2 with two
    /// old test copies (paths of synthetic folders).
    const THREE: &str = "-    com.wydrox.apassy.autofill(0.3.6)
\t            Path = /Applications/Apassy Test 036/Apassy.app/Contents/PlugIns/ApassyAutoFill.appex
\t            UUID = 38DF7BD0-67FE-449E-97CC-494D223A449C
\t   Parent Bundle = /Applications/Apassy Test 036/Apassy.app
\t    Display Name = Apassy

{TAG}    com.wydrox.apassy.autofill(0.5.21)
\t            Path = /Applications/Apassy.app/Contents/PlugIns/ApassyAutoFill.appex
\t            UUID = BEAB5FF3-946D-4C54-9E9C-4B0500C533CD
\t   Parent Bundle = /Applications/Apassy.app
\t        Platform = macOS

 (2 plug-ins)
";

    fn output(tag: &str) -> String {
        THREE.replace("{TAG}", tag)
    }

    #[test]
    fn the_election_of_this_apps_copy_is_its_state() {
        let app = Path::new("/Applications/Apassy.app");
        assert_eq!(parse(&output("+"), app), Provider::On);
        assert_eq!(parse(&output("!"), app), Provider::On);
        assert_eq!(parse(&output("-"), app), Provider::Off);
        assert_eq!(parse(&output(" "), app), Provider::Off);
        assert_eq!(parse(&output("="), app), Provider::Unknown);
        assert_eq!(parse(&output("?"), app), Provider::Unknown);
        // Another copy's election never counts for this app.
        assert_eq!(
            parse(
                &output("+"),
                Path::new("/Applications/Apassy Test 036/Apassy.app")
            ),
            Provider::Off
        );
        assert_eq!(
            parse(&output("+"), Path::new("/Users/me/Downloads/Apassy.app")),
            Provider::Unknown
        );
        assert_eq!(parse("", app), Provider::Unknown);
        assert_eq!(
            parse(
                "+    com.wydrox.apassy.autofill.other(1)\n\t Path = /Applications/Apassy.app/Contents/PlugIns/ApassyAutoFill.appex\n",
                app
            ),
            Provider::Unknown
        );
    }

    #[test]
    fn the_row_offers_system_settings_until_the_provider_is_on() {
        assert_eq!(row_view(Provider::On), ("On", Tone::Good, None));
        assert_eq!(
            row_view(Provider::Off),
            ("Off", Tone::Warning, Some("Open System Settings…"))
        );
        assert_eq!(row_view(Provider::Unknown).2, Some("Open System Settings…"));
        assert!(PANE_URL.starts_with("x-apple.systempreferences:"));
    }

    #[test]
    fn the_group_shows_the_state_and_its_button() {
        let paint = |provider| {
            let ctx = egui::Context::default();
            let mut text = String::new();
            for _ in 0..2 {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(700.0, 300.0),
                    )),
                    ..Default::default()
                };
                let output = ctx.run_ui(input, |ui| {
                    group(ui, provider);
                });
                text.clear();
                for clipped in &output.shapes {
                    crate::desktop::ui::owner_tests::collect(&clipped.shape, &mut text);
                }
                output.drop_without_applying_deltas();
            }
            text
        };
        let off = paint(Provider::Off);
        for expected in ["Passkeys", "macOS AutoFill", "Off", "Open System Settings…"] {
            assert!(off.contains(expected), "{expected}: {off}");
        }
        let on = paint(Provider::On);
        assert!(on.contains("On"), "{on}");
        assert!(!on.contains("Open System Settings…"), "{on}");
    }

    #[test]
    fn a_read_runs_off_the_ui_thread_and_again_after_settings_open() {
        let ctx = egui::Context::default();
        let mut state = State::default();
        let wait = |state: &mut State| {
            for _ in 0..200 {
                if state.reading.is_none() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
                state.poll(&ctx, || unreachable!("a read is running"));
            }
            panic!("the read did not end");
        };
        state.poll(&ctx, || Provider::Off);
        wait(&mut state);
        assert_eq!(state.shown, Some(Provider::Off));
        // Kept: no new read without a reason.
        state.poll(&ctx, || unreachable!("kept"));
        state.invalidate();
        state.poll(&ctx, || Provider::On);
        wait(&mut state);
        assert_eq!(state.shown, Some(Provider::On));
    }
}
