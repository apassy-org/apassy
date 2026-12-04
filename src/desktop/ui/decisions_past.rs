//! The detail of a past decision of this computer (ADR 0046): one sentence under "Why",
//! what can change under "Next time", and the facts behind "Details". Vault build only:
//! the History list itself (`decisions_bouncer.rs`) is in both builds.
//!
//! A button of "Next time" does only what the owner can already do elsewhere, plus one
//! entry point: saving the project answer that the question itself offered. A button
//! that loosens opens the owner check; one that tightens acts at once. A decision that a
//! check refused, or that the owner denied, has no button that loosens. The detail is
//! read once per status change, vault session, and two seconds ([`CacheKey`]); every
//! action checks again on click.

use eframe::egui::{self, Label, Ui};

use super::kit::{self, Font, Style};
use super::settings_rows as rows;
use crate::desktop::DesktopApp;
use crate::history::{act as history_act, past};
pub(crate) use past::Past;
use past::{ButtonRole, NextAct};

/// The key of the detail in the cache: the event, the status (each action sets one),
/// the vault session, and the time in steps of two seconds, so a change that the broker
/// makes on its own shows soon.
pub(crate) type CacheKey = (u64, u64, Option<[u8; 32]>, u64);

/// The cache key of the detail of `event_key` now.
pub(crate) fn cache_key(app: &DesktopApp, event_key: u64, now: u64) -> CacheKey {
    (event_key, app.status_seq, app.host.session.epoch(), now / 2)
}

/// Read the detail of a decision in the current vault.
pub(crate) fn read(app: &DesktopApp, id: u64) -> Option<Past> {
    app.host
        .session
        .with_vault(|vault| past::read(vault, id))
        .flatten()
}

/// Draw "Why" and "Next time". Returns the action of a pressed button.
pub(crate) fn draw_top(ui: &mut Ui, past: &Past) -> Option<NextAct> {
    kit::section(ui, Some("Why"), None, |s| {
        s.row(|ui| {
            let _ = rows::text_buttons_detailed(
                ui,
                kit::text(&past.reason, Font::Body).color(kit::palette().label),
                (!past.note.is_empty()).then_some(past.note.as_str()),
                &[],
            );
        });
    });
    if past.next.is_empty() {
        return None;
    }
    let mut pressed = None;
    kit::section(ui, Some("Next time"), None, |s| {
        for row in &past.next {
            // The helper puts its first button at the trailing edge: the buttons of a row
            // go in from the last, so they read left to right as listed.
            let buttons: Vec<(&str, &str, Style)> = row
                .buttons
                .iter()
                .rev()
                .map(|button| {
                    (
                        button.label,
                        button.spoken.as_str(),
                        match button.role {
                            ButtonRole::Bordered => Style::Bordered,
                            ButtonRole::Destructive => Style::DestructiveBordered,
                        },
                    )
                })
                .collect();
            let index = s.row(|ui| {
                rows::text_buttons_detailed(
                    ui,
                    kit::text(&row.text, Font::Body).color(kit::palette().label),
                    row.detail.as_deref(),
                    &buttons,
                )
            });
            if let Some(index) = index {
                pressed = row
                    .buttons
                    .iter()
                    .rev()
                    .nth(index)
                    .map(|button| button.act.clone());
            }
        }
    });
    pressed
}

/// Draw "Details", closed until the owner opens it: the "Decision" table (`facts`), the
/// facts of the decision, and the command of its use.
pub(crate) fn draw_details(ui: &mut Ui, past: &Past, open: &mut bool, facts: impl FnOnce(&mut Ui)) {
    ui.add_space(4.0);
    kit::disclosure(ui, open, "Details");
    if !*open {
        return;
    }
    facts(ui);
    kit::section(ui, None, None, |s| {
        for (label, value) in &past.details {
            if label.is_empty() {
                s.row(|ui| {
                    ui.add(
                        Label::new(kit::text(value, Font::Body).color(kit::palette().label)).wrap(),
                    );
                });
            } else {
                s.labeled(label, value.as_str());
            }
        }
    });
    if !past.command.is_empty() {
        kit::section(ui, Some("Command"), None, |s| {
            s.row(|ui| {
                ui.add(
                    Label::new(kit::text(&past.command, Font::Mono).color(kit::palette().label))
                        .wrap(),
                );
            });
        });
    }
}

/// Do what a button of "Next time" says.
pub(crate) fn act(app: &mut DesktopApp, ctx: &egui::Context, act: NextAct) {
    let session = &mut app.host.session;
    let result = match act {
        NextAct::Loosen(request) => return app.ask_owner(request.into(), Some(ctx)),
        NextAct::OpenCredential(item_id) => return app.select_item(item_id.to_string()),
        NextAct::OpenSettings => {
            return super::open_settings(app, super::SettingsSection::Bouncer);
        }
        action => session
            .with_vault(|vault| history_act::tighten(vault, action))
            .unwrap_or_else(|| Err("The vault is locked.".to_owned())),
    };
    match result {
        Ok(message) => app.set_ok(message),
        Err(message) => app.set_err(message),
    }
}

#[cfg(test)]
#[path = "decisions_past_tests.rs"]
mod tests;
