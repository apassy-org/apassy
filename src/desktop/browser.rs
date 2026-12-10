//! The egui adapter for the browser service.
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;
#[cfg(test)]
use std::{path::Path, sync::mpsc::Sender};

use eframe::egui;

use super::DesktopApp;
use super::owner_check::OwnerRequest;
use super::owner_cli::bring_to_front;
use super::owner_socket::WireEnvelope;
#[cfg(test)]
use super::owner_socket::{Envelope, PeerGone};
#[cfg(test)]
use crate::broker::approvals::OwnerAction;
use crate::broker::approvals::OwnerProof;
use crate::browser::wire::Response;
#[cfg(test)]
use crate::browser::wire::{Command, Data};
pub(crate) use crate::host::browser::{BROWSER_ORIGIN_NOTE, BrowserTicket, BrowserWire};
#[cfg(test)]
pub(crate) use crate::host::browser::{BrowserHost, REMOTE_CONTROL_NOTE};
use crate::host::browser::{Dispatch, Notice, answer_agent, into_owner_request};
use crate::owner::serve::browser::{self as browser_ops, BrowserClient, Prepared};
#[cfg(test)]
use crate::owner::wire::SecretText;

const HANG_UP_REPAINT: Duration = Duration::from_millis(500);

impl DesktopApp {
    #[cfg(test)]
    pub(crate) fn start_browser(&mut self, socket: &Path, ctx: &egui::Context) {
        self.host
            .browser
            .start(socket, &super::repaint_waker(ctx), false);
    }

    pub(crate) fn poll_browser(&mut self, ctx: &egui::Context) {
        self.host.invalidate_browser_bypass();
        if let Some(next) = self
            .host
            .browser
            .poll_agent_waits(crate::broker::browser_fill::pending_epoch())
        {
            ctx.request_repaint_after(next);
        }
        self.expire_browser_check(ctx);
        let Some(inbox) = self.host.browser.window_inbox() else {
            return;
        };
        let envelopes: Vec<WireEnvelope<BrowserWire>> = inbox.try_iter().collect();
        for envelope in envelopes {
            let effect = self.host.browser.receive(envelope);
            self.present_browser(effect, ctx);
        }
    }

    #[cfg(test)]
    pub(crate) fn handle_browser(
        &mut self,
        envelope: Envelope<Command, Response>,
        ctx: &egui::Context,
    ) {
        self.handle_browser_watched(envelope, None, ctx);
    }

    #[cfg(test)]
    pub(crate) fn handle_browser_watched(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        ctx: &egui::Context,
    ) {
        self.handle_browser_verified(envelope, gone, false, None, ctx);
    }

    #[cfg(test)]
    pub(super) fn handle_browser_verified(
        &mut self,
        envelope: Envelope<Command, Response>,
        gone: Option<PeerGone>,
        trusted_gesture: bool,
        identity: Option<crate::browser::trust::InstanceIdentity>,
        ctx: &egui::Context,
    ) {
        let effect = self.host.browser.handle_browser_verified(
            envelope,
            gone,
            trusted_gesture,
            identity,
            None,
        );
        self.present_browser(effect, ctx);
    }

    fn present_browser(&mut self, effect: Dispatch, ctx: &egui::Context) {
        use crate::browser::wire::Data;

        match effect {
            Dispatch::Done => {}
            Dispatch::Wait => ctx.request_repaint(),
            Dispatch::Show(ticket) => {
                bring_to_front(ctx);
                ticket.answer_show();
            }
            Dispatch::EndBypass { had_grant, .. } => {
                if had_grant
                    && self
                        .owner
                        .check
                        .as_ref()
                        .is_some_and(|d| d.browser.is_some())
                {
                    self.close_owner_check(Some(ctx));
                }
            }
            Dispatch::Debugging { request, ticket } => {
                if self.owner_check_busy(ctx) {
                    ticket.send(Response::error(
                        "busy",
                        "Finish the owner question in Apassy first.",
                    ));
                } else {
                    self.prepare_owner(*request, Some(ctx), false);
                    bring_to_front(ctx);
                    ticket.send(Response::ok(
                        "Answer Allow or Dismiss in Apassy.",
                        Data::None,
                    ));
                }
            }
            Dispatch::Status(ticket) => {
                ticket.send(browser_ops::status(browser_ops::vault_state(
                    &self.host.session,
                )));
            }
            Dispatch::Agent {
                command,
                identity,
                ticket,
            } => {
                ticket.send(answer_agent(command, identity));
            }
            Dispatch::Prepare {
                command,
                mut ticket,
            } => {
                match browser_ops::prepare(
                    &self.host.session,
                    browser_ops::vault_state(&self.host.session),
                    command,
                    BrowserClient::App,
                ) {
                    Prepared::Reply(response) => {
                        ticket.send(*response);
                    }
                    Prepared::Confirm(op) => {
                        let request = into_owner_request(*op, &mut ticket);
                        self.ask_owner_for_browser(request, ticket, ctx);
                    }
                }
            }
        }
    }

    /// Open the owner check dialog for `request` with `ticket`, when no other check is
    /// open. One dialog at a time: a second request gets `busy`.
    fn ask_owner_for_browser(
        &mut self,
        request: OwnerRequest,
        ticket: BrowserTicket,
        ctx: &egui::Context,
    ) {
        if self.owner_check_busy(ctx) {
            ticket.send(Response::error(
                "busy",
                "Another owner check is open in Apassy. Finish it, then try again.",
            ));
            return;
        }
        let eligible = ticket.trusted_gesture && ticket.is_live();
        self.prepare_owner(request, Some(ctx), false);
        if let Some(dialog) = self.owner.check.as_mut() {
            dialog.browser = Some(ticket);
        }
        self.start_local_owner(
            crate::broker::approvals::LocalWindowSource::BrowserGesture,
            eligible,
            ctx,
        );
        if self.owner.check.is_some() && !self.touch_id_ready() {
            bring_to_front(ctx);
        }
    }

    fn browser_notice(&mut self, result: Notice) {
        match result {
            Notice::None => {}
            Notice::Ok(message) => self.set_ok(message),
            Notice::Error(message) => self.set_err(message),
        }
    }

    pub(crate) fn hold_browser_secret(&mut self, ticket: &mut BrowserTicket) {
        self.host.browser.hold_browser_secret(ticket);
    }

    pub(crate) fn complete_fill(&mut self, item_id: u64, origin: &str, proof: OwnerProof) {
        let result =
            self.host
                .browser
                .complete_fill(&mut self.host.session, item_id, origin, proof);
        self.browser_notice(result);
    }

    pub(crate) fn complete_fill_code(
        &mut self,
        item_id: u64,
        field: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let result = self.host.browser.complete_fill_code(
            &mut self.host.session,
            item_id,
            field,
            origin,
            proof,
        );
        self.browser_notice(result);
    }

    pub(crate) fn complete_save(
        &mut self,
        title: &str,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let result =
            self.host
                .browser
                .complete_save(&mut self.host.session, title, username, origin, proof);
        self.browser_notice(result);
    }

    pub(crate) fn complete_browser_update(
        &mut self,
        item: u64,
        revision: u64,
        username: &str,
        origin: &str,
        proof: OwnerProof,
    ) {
        let result = self.host.browser.complete_browser_update(
            &mut self.host.session,
            item,
            revision,
            username,
            origin,
            proof,
        );
        self.browser_notice(result);
    }

    pub(crate) fn complete_create(
        &mut self,
        title: &str,
        username: &str,
        origin: &str,
        length: u32,
        symbols: bool,
        proof: OwnerProof,
    ) {
        let result = self.host.browser.complete_create(
            &mut self.host.session,
            title,
            username,
            origin,
            (length, symbols),
            proof,
        );
        self.browser_notice(result);
    }

    pub(crate) fn answer_browser_ticket(&mut self, ticket: BrowserTicket, before: u64) {
        let status = (self.status_seq != before).then_some(self.status_text.as_str());
        let failed = status.is_some() && self.status_kind == super::StatusKind::Error;
        let result = self.host.browser.answer_browser_ticket(
            &mut self.host.session,
            ticket,
            &mut self.host.platform.completion,
            status,
            failed,
        );
        self.browser_notice(result);
    }

    /// Close a fill dialog when the socket no longer waits for it. A late owner check
    /// then fills nothing. The app calls this each frame.
    pub(crate) fn expire_browser_check(&mut self, ctx: &egui::Context) {
        let Some((left, hung_up)) = self
            .owner
            .check
            .as_ref()
            .and_then(|dialog| dialog.browser.as_ref())
            .map(|ticket| (ticket.left(), ticket.hung_up()))
        else {
            return;
        };
        if hung_up {
            self.close_owner_check(Some(ctx));
            self.set_note(
                "The browser cancelled the request. Nothing was signed, filled, or saved.",
            );
        } else if left.is_zero() {
            self.close_owner_check(Some(ctx));
            self.set_err("The browser stopped waiting for the owner check. Nothing was filled.");
        } else {
            ctx.request_repaint_after(left.min(HANG_UP_REPAINT));
        }
    }

    /// Move the deadline of an open fill dialog to now, as if the time passed.
    #[cfg(test)]
    pub(crate) fn age_browser_check(&mut self) {
        if let Some(ticket) = self
            .owner
            .check
            .as_mut()
            .and_then(|dialog| dialog.browser.as_mut())
        {
            ticket.deadline = Instant::now();
        }
    }

    /// True when no fill values wait for a ticket.
    #[cfg(test)]
    pub(crate) fn browser_filled_is_empty(&self) -> bool {
        self.host.browser.filled.is_none()
    }

    /// True when no password of a save waits.
    #[cfg(test)]
    pub(crate) fn browser_pending_is_empty(&self) -> bool {
        self.host.browser.pending.is_none() && self.host.browser.saved.is_none()
    }

    /// A new inbox of the browser socket. Tests send requests into it as if the socket
    /// thread had read them, with or without its peer check.
    #[cfg(test)]
    pub(crate) fn browser_test_inbox(&mut self) -> Sender<WireEnvelope<BrowserWire>> {
        let (inbox, requests) = std::sync::mpsc::channel();
        self.host.browser.set_test_inbox(requests);
        inbox
    }

    /// True when no code and no passkey result wait for a ticket.
    #[cfg(test)]
    pub(crate) fn browser_results_are_empty(&self) -> bool {
        self.host.browser.code.is_none() && self.host.platform.completion.is_none()
    }
}

#[cfg(test)]
mod owner_window_delivery_tests {
    use super::*;

    /// The delay of the next frame that one frame of `poll` asks for, after two empty
    /// frames that settle egui. `Duration::MAX`: no frame.
    fn asked_repaint(ctx: &egui::Context, mut poll: impl FnMut(&egui::Context)) -> Duration {
        for _ in 0..2 {
            ctx.run_ui(egui::RawInput::default(), |_| {})
                .drop_without_applying_deltas();
        }
        let output = ctx.run_ui(egui::RawInput::default(), |ui| poll(ui.ctx()));
        let delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
        output.drop_without_applying_deltas();
        delay
    }

    /// The extension keeps a wait open almost all the time. The window answers it when it
    /// ends, when an agent asks (the broker wakes it), or when the browser hangs up (the
    /// socket thread wakes it), and asks for no frame in between: it did ten a second.
    #[test]
    fn an_agent_wait_wakes_the_window_only_at_its_end() {
        let mut host = BrowserHost::default();
        let ctx = egui::Context::default();
        assert_eq!(
            asked_repaint(&ctx, |ctx| {
                if let Some(delay) = host.poll_agent_waits(None) {
                    ctx.request_repaint_after(delay);
                }
            }),
            Duration::MAX,
            "no wait"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (
                Instant::now() - Duration::from_secs(20),
                BrowserTicket::new(tx, None),
            ),
        );
        let delay = asked_repaint(&ctx, |ctx| {
            if let Some(delay) = host.poll_agent_waits(None) {
                ctx.request_repaint_after(delay);
            }
        });
        assert!(
            delay > Duration::from_secs(29) && delay <= Duration::from_secs(30),
            "{delay:?}"
        );
        assert!(rx.try_recv().is_err(), "the wait goes on");
    }

    #[test]
    fn agent_wait_pending_timeout_and_replacement() {
        let mut host = BrowserHost::default();
        let ctx = egui::Context::default();
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (Instant::now(), BrowserTicket::new(tx, None)),
        );
        host.poll_agent_waits(None);
        assert!(rx.try_recv().is_err());
        host.poll_agent_waits(Some(1));
        assert!(matches!(
            rx.recv().unwrap().data,
            Data::AgentWait { pending: true }
        ));
        let (tx, rx) = std::sync::mpsc::channel();
        host.agent_waits.insert(
            "instance".into(),
            (
                Instant::now() - Duration::from_secs(51),
                BrowserTicket::new(tx, None),
            ),
        );
        // The same demand cannot trigger another document polling window.
        host.poll_agent_waits(Some(1));
        assert!(matches!(
            rx.recv().unwrap().data,
            Data::AgentWait { pending: false }
        ));

        let mut app = DesktopApp::new();
        let (tx, old) = std::sync::mpsc::channel();
        let (next, new) = std::sync::mpsc::channel();
        for reply in [tx, next] {
            app.handle_browser(
                Envelope {
                    request: Command::AgentWait {
                        instance: "same".into(),
                    },
                    reply,
                },
                &ctx,
            );
        }
        assert!(matches!(
            old.recv().unwrap().data,
            Data::AgentWait { pending: false }
        ));
        assert!(new.try_recv().is_err());
        assert_eq!(app.host.browser.agent_waits.len(), 1);
    }

    #[test]
    fn lifecycle_revocation_discards_debugging_grants() {
        let mut app = DesktopApp::new();
        let identity = crate::browser::trust::InstanceIdentity {
            bundle_id: "net.imput.helium".into(),
            team_id: "S4Q33XPHB4".into(),
            user_data_root: "/tmp/synthetic".into(),
            debugging: "9223".into(),
            unsafe_switches: vec!["remote-debugging-port".into()],
        };
        app.host.browser.bypass = Some(crate::browser::bypass::OwnerPasskeyCodeBypass::approved(
            identity,
            crate::browser::bypass::BypassScope::FiveMinutes,
            Instant::now(),
        ));
        app.host.browser.bypass_epoch = app.host.session.epoch();
        app.host.browser.bypass_generation = app.host.session.owner_window.generation();
        app.host
            .session
            .owner_window
            .invalidate_for("synthetic_mac_lock");
        app.poll_browser(&egui::Context::default());
        assert!(app.host.browser.bypass.is_none());
    }
    #[test]
    fn owner_window_revocation_after_vault_read_refuses_browser_delivery() {
        use crate::broker::approvals::{CheckMethod, LocalWindowSource, OwnerFrequency};
        let dir = tempfile::tempdir().unwrap();
        let mut app = DesktopApp::new();
        app.host
            .session
            .create_file(
                &dir.path().join("delivery.db"),
                "synthetic-delivery-passphrase",
            )
            .unwrap();
        app.host
            .session
            .unlock("synthetic-delivery-passphrase")
            .unwrap();
        let window = app.host.session.owner_window.clone();
        window.configure(OwnerFrequency::OneMinute);
        window.observe(true);
        window.seed(
            app.host.session.epoch().unwrap(),
            CheckMethod::TouchId,
            window.generation(),
        );
        let action = OwnerAction::FillLogin {
            item_id: 1,
            login: "Synthetic".into(),
            origin: "https://example.test".into(),
        };
        let proof = app
            .owner_gate()
            .reuse_local(action, LocalWindowSource::BrowserGesture)
            .unwrap();
        let (reply, answer) = std::sync::mpsc::channel();
        let mut ticket = BrowserTicket::new(reply, None);
        ticket.delivery_fence = Some(proof.delivery_fence(app.host.session.shared_vault()));
        window.invalidate();
        assert!(!ticket.send(Response::ok(
            "Synthetic fill",
            Data::Fill {
                item: 1,
                origin: "https://example.test".into(),
                username: "synthetic".into(),
                password: SecretText::new("synthetic-canary".into())
            }
        )));
        assert!(
            !answer.try_recv().unwrap().ok,
            "revocation must deliver only cancellation, never the computed secret"
        );
    }
}
