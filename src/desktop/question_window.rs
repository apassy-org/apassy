//! The question windows above the windows of every app, on every Space (owner
//! 2026-12-02): a question must never open where the owner cannot see it, and macOS
//! mutes notifications while the screen is shared.
//!
//! egui's "always on top" is the floating window level, on the Space where the window
//! opened. Each frame that shows a question window, [`lift`] finds the windows of this
//! app that are always on top and titled "Apassy" (only the two question windows of
//! `ui::decisions::floating_prompt` are) and moves them to the status window level, on
//! every Space and beside a full-screen app. It changes no other window, and it orders
//! nothing to the front, so the window takes no keyboard focus.
//!
//! Safe objc2 calls only: the crate forbids unsafe code, so the module finds the
//! windows through `NSApplication.windows`, not through a raw window handle.

use objc2::MainThreadMarker;
use objc2_app_kit::{
    NSApplication, NSFloatingWindowLevel, NSStatusWindowLevel, NSWindowCollectionBehavior,
};

/// The title of the question windows.
const TITLE: &str = "Apassy";

/// On every Space, beside a full-screen app, still in Mission Control, and out of the
/// ⌘` window cycle.
fn behavior() -> NSWindowCollectionBehavior {
    NSWindowCollectionBehavior::CanJoinAllSpaces
        | NSWindowCollectionBehavior::FullScreenAuxiliary
        | NSWindowCollectionBehavior::Stationary
        | NSWindowCollectionBehavior::IgnoresCycle
}

/// Lift the question windows. Off the main thread it does nothing.
pub(crate) fn lift() {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let behavior = behavior();
    for window in NSApplication::sharedApplication(mtm).windows().iter() {
        let level = window.level();
        if level != NSFloatingWindowLevel && level != NSStatusWindowLevel {
            continue;
        }
        let title = window.title().to_string();
        if title != TITLE {
            continue;
        }
        if level != NSStatusWindowLevel {
            window.setLevel(NSStatusWindowLevel);
        }
        if window.collectionBehavior() != behavior {
            window.setCollectionBehavior(behavior);
        }
    }
}
