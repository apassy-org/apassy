//! Decisions: waiting runs, requests, suggestions, history, and the question window
//! (`ui::decisions*`, `learning_ui`, `question_window`, `question_alerts`).

use serde_json::Value;

use super::{Answer, Request};
use crate::desktop::DesktopApp;

pub(super) fn call(_app: &mut DesktopApp, _method: &str, _request: &Request) -> Option<Answer> {
    None
}

/// What this area adds to `state.areas` (badges, counts).
pub(super) fn summary(_app: &DesktopApp) -> Value {
    Value::Null
}

/// The polls that the egui views of this area ran while they drew.
pub(super) fn tick(_app: &mut DesktopApp, _ctx: &eframe::egui::Context) {}
