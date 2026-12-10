//! egui adapter for the macOS AutoFill service.

use std::time::Duration;

use eframe::egui;
#[cfg(test)]
use serde_json::Value;

use super::DesktopApp;
use super::owner_check::OwnerRequest;
use super::owner_cli::bring_to_front;
use crate::broker::approvals::{LocalWindowSource, OwnerAction, OwnerProof};
pub(crate) use crate::host::passkey_socket::*;

impl DesktopApp {
    /// Start or stop the bridge with the vault session, and answer what it sent.
    pub(crate) fn poll_platform(&mut self, ctx: &egui::Context) {
        self.host
            .platform
            .sync(self.host.session.epoch(), &super::repaint_waker(ctx));
        for event in self.host.platform.events() {
            match event {
                PlatformMessage::Ready(socket) => self.host.platform.socket = Some(socket),
                PlatformMessage::Request { op, args, ticket } => {
                    if let Some((request, ticket)) = self.host.handle_platform(&op, args, *ticket) {
                        self.ask_owner_for_platform(request, ticket, ctx);
                    }
                }
                PlatformMessage::Closed(why) => self.host.platform.closed(why),
            }
        }
        self.expire_platform_check(ctx);
    }

    #[cfg(test)]
    pub(crate) fn handle_platform(
        &mut self,
        op: &str,
        mut args: Value,
        ticket: PlatformTicket,
        ctx: &egui::Context,
    ) {
        // The egui tests drive this adapter before the bridge and provider.
        if matches!(op, "autofill_credential" | "autofill_code")
            && let Some(fields) = args.as_object_mut()
            && let Some(selection) = self.host.platform_selection_for_test()
        {
            fields.entry("selection").or_insert(selection);
        }
        let args = RequestArgs::new(args);
        if let Some((request, ticket)) = self.host.handle_platform(op, args, ticket) {
            self.ask_owner_for_platform(request, ticket, ctx);
        }
    }

    /// Open the owner check dialog for a request of the sheet, when no other check is
    /// open.
    fn ask_owner_for_platform(
        &mut self,
        request: OwnerRequest,
        ticket: PlatformTicket,
        ctx: &egui::Context,
    ) {
        if self.owner_check_busy(ctx) {
            ticket.fail(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            );
            return;
        }
        let eligible = ticket.is_live();
        self.prepare_owner(request, Some(ctx), false);
        if let Some(dialog) = self.owner.check.as_mut() {
            dialog.platform = Some(ticket);
        }
        self.start_local_owner(LocalWindowSource::AutoFill, eligible, ctx);
        if self.owner.check.is_some() && !self.touch_id_ready() {
            bring_to_front(ctx);
        }
    }

    pub(crate) fn complete_passkey(&mut self, action: &OwnerAction, proof: OwnerProof) {
        if let Some(error) = self.host.complete_platform_passkey(action, proof) {
            self.set_err(error);
        }
    }

    pub(crate) fn complete_system_fill(
        &mut self,
        rid: &str,
        item_id: u64,
        title: &str,
        proof: OwnerProof,
    ) {
        if let Some(error) = self
            .host
            .complete_platform_system_fill(rid, item_id, title, proof)
        {
            self.set_err(error);
        }
    }

    pub(crate) fn complete_system_code(
        &mut self,
        rid: &str,
        item_id: u64,
        field: &str,
        proof: OwnerProof,
    ) {
        if let Some(error) = self
            .host
            .complete_platform_system_code(rid, item_id, field, proof)
        {
            self.set_err(error);
        }
    }

    pub(crate) fn answer_platform_ticket(&mut self, ticket: PlatformTicket) {
        match self.host.answer_platform(ticket) {
            Some(Ok(message)) => self.set_ok(message),
            Some(Err(message)) => self.set_err(message),
            None => {}
        }
    }

    /// Close a dialog of the sheet when its request no longer waits. A late check then
    /// signs nothing.
    pub(crate) fn expire_platform_check(&mut self, ctx: &egui::Context) {
        let Some(live) = self
            .owner
            .check
            .as_ref()
            .and_then(|dialog| dialog.platform.as_ref())
            .map(PlatformTicket::is_live)
        else {
            return;
        };
        if live {
            ctx.request_repaint_after(Duration::from_millis(500));
        } else {
            self.close_owner_check(Some(ctx));
            self.set_note("macOS cancelled the passkey request. Nothing was signed or saved.");
        }
    }
}
