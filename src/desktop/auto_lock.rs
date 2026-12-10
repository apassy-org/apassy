//! egui input adapter for the inactivity policy.
use super::DesktopApp;
pub(crate) use crate::host::auto_lock::LockPolicy;
use eframe::egui;

fn owner_input(input_time: &mut Option<u64>, ctx: &egui::Context) -> bool {
    let (time, input) = ctx.input(|i| {
        (
            i.time.to_bits(),
            i.events.iter().any(|e| {
                matches!(
                    e,
                    egui::Event::Key { .. }
                        | egui::Event::Text(_)
                        | egui::Event::Paste(_)
                        | egui::Event::PointerMoved(_)
                        | egui::Event::PointerButton { .. }
                        | egui::Event::MouseWheel { .. }
                        | egui::Event::Touch { .. }
                )
            }),
        )
    });
    // eframe run_logic preserves the last UI pass's input and time while
    // hidden. Consume that pass once, so stale events cannot postpone lock.
    input_time.replace(time) != Some(time) && input
}
impl DesktopApp {
    /// Whether this build can keep the setting (the macOS helper, or Linux's file).
    pub(crate) fn auto_lock_storable(&self) -> bool {
        self.host.helper.is_some() || cfg!(target_os = "linux")
    }
    pub(crate) fn save_auto_lock(&mut self, policy: LockPolicy, ctx: &egui::Context) {
        #[cfg(target_os = "linux")]
        self.host
            .auto_lock
            .start_task(&super::repaint_waker(ctx), move || {
                crate::desktop::session_watch::store::write_auto_lock(policy)
            });
        #[cfg(not(target_os = "linux"))]
        {
            let Some(helper) = self.host.helper.clone() else {
                return;
            };
            self.host
                .auto_lock
                .start_task(&super::repaint_waker(ctx), move || {
                    helper
                        .auto_lock_write(policy)
                        .map(|()| policy)
                        .map_err(|e| e.to_string())
                });
        }
    }
    pub(crate) fn poll_auto_lock(&mut self, ctx: &egui::Context) {
        if owner_input(&mut self.input_time, ctx) {
            self.host.note_activity();
        }
        let poll = self.host.auto_lock_due();
        if poll.due {
            self.lock_vault(Some(ctx));
        }
        self.host.finish_auto_lock(poll);
        if let Some(delay) = self.host.auto_lock_poll_interval() {
            ctx.request_repaint_after(delay);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auto_lock_hidden_logic_does_not_replay_owner_input() {
        let ctx = egui::Context::default();
        let mut input_time = None;
        let raw = egui::RawInput {
            time: Some(1.0),
            events: vec![egui::Event::Text("synthetic".into())],
            ..Default::default()
        };
        ctx.run_ui(raw, |_| assert!(owner_input(&mut input_time, &ctx)))
            .drop_without_applying_deltas();
        for _ in 0..3 {
            let _ = ctx.run_logic(&egui::RawInput::default(), |_| {
                assert!(!owner_input(&mut input_time, &ctx))
            });
        }
        let raw = egui::RawInput {
            time: Some(2.0),
            events: vec![egui::Event::Text("new".into())],
            ..Default::default()
        };
        ctx.run_ui(raw, |_| assert!(owner_input(&mut input_time, &ctx)))
            .drop_without_applying_deltas();
    }
}
