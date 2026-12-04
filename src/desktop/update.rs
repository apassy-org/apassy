//! Window controls for automatic updates (ADR 0015).
use super::owner_store::ENDED_BY_QUIT;
use super::{BrokerState, DesktopApp};
use crate::host::update::should_restart;
pub(crate) use crate::host::update::*;
use eframe::egui;
use std::sync::Arc;

impl DesktopApp {
    pub(crate) fn poll_update_restart(&mut self, ctx: &egui::Context) {
        let view = self.host.updates.view();
        let staged = match &view.phase {
            Phase::Ready(staged) if staged.kind == StagedKind::App => Some(staged),
            _ => None,
        };
        if let Some(super::notify::NotificationDestination::Update(version)) =
            &self.ui.notification_destination
        {
            let current = staged.is_some_and(|staged| &staged.version == version);
            self.ui.notification_destination = None;
            if current {
                self.restart_to_update(ctx);
                return;
            }
        }
        self.host.notify_update_ready(staged);
        let locked = self.host.session.is_locked();
        if !locked {
            self.host.updates.attempted_while_locked = false;
        }
        let agent_busy = match &self.host.broker {
            BrokerState::Running(handle) => handle.update_busy(),
            _ => false,
        };
        let owner_busy = self.owner.check.is_some()
            || self.owner_ui.fresh_token.is_some()
            || self.learning.inspected.is_some()
            || self.ui.sheet.is_some()
            || self.pending_delete
            || self.owner.unlock.unlocking.is_some()
            || !self.owner_ui.passphrase.is_empty()
            || ctx.memory(|m| m.top_modal_layer()).is_some()
            || egui::Popup::is_any_open(ctx);
        // An automatic restart waits for the full check of the stage in this process,
        // which runs off this thread; a manual restart checks the stage in its job.
        let checked =
            staged.is_some_and(|staged| self.host.updates.automatic_install_ready(staged));
        if !self.host.updates.attempted_while_locked
            && should_restart(
                checked,
                view.auto_install,
                locked,
                agent_busy,
                owner_busy,
                self.host.cli.update_busy()
                    || self.host.browser.update_busy()
                    || self.host.platform.update_busy(),
            )
        {
            self.host.updates.attempted_while_locked = true;
            if let Some(staged) = staged {
                if self.host.updates.automatic_retry_message(staged).is_some() {
                    return;
                }
                match self.host.updates.record_automatic_restart(staged) {
                    Ok(()) => self.restart_to_update(ctx),
                    Err(err) => self.set_err(err),
                }
            }
        }
    }
    /// "Restart now": lock the vault and end waiting runs as a quit does, start the
    /// installer, and close the window. The installer opens the new version.
    pub(crate) fn restart_to_update(&mut self, ctx: &egui::Context) {
        let job = match self.host.updates.install_job(true) {
            Ok(job) => job,
            Err(err) => {
                self.set_err(err);
                return;
            }
        };
        let approvals = match &self.host.broker {
            BrokerState::Running(handle) => Some(Arc::clone(handle.approvals())),
            _ => None,
        };
        // As a quit: the node stops, so the close below is not kept for cloud agents.
        self.stop_node();
        let _ = self
            .host
            .session
            .lock_ending_runs(approvals.as_deref(), ENDED_BY_QUIT);
        self.erase_typed_secrets(Some(ctx));
        match self.host.updates.start_install(&job) {
            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(err) => self.set_err(format!(
                "{err}. The vault is locked. Unlock it to go on, or quit Apassy and install the new version from the site."
            )),
        }
    }
}
