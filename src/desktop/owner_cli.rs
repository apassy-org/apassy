//! The egui dialog and window adapter for the owner command line.

#[cfg(test)]
use std::time::Duration;
use std::time::Instant;

use eframe::egui;

use super::DesktopApp;
use super::owner_check::{OwnerRequest, VariableBinding};
use super::owner_socket::Envelope;
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::host::BrokerState;
#[cfg(test)]
pub(crate) use crate::host::owner_cli::SESSION_PREFIX;
use crate::host::owner_cli::{
    self, After, BUSY, ItemChange, LOCKED, PASSPHRASE_CHANGED, SESSION_IDLE, SESSION_OPEN, Step,
    agent_row, now_unix,
};
pub(crate) use crate::host::owner_cli::{CLI_ORIGIN_NOTE, CliTicket};
use crate::owner::wire::{Data, Response, SecretText};
use crate::vault::AgentSummary;

/// Bring the window to the front, also from the Dock or another Space.
pub(crate) fn bring_to_front(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
        egui::UserAttentionType::Informational,
    ));
    ctx.request_repaint();
}

impl DesktopApp {
    pub(crate) fn complete_cli_code(
        &mut self,
        item: u64,
        field: &str,
        copy: bool,
        proof: OwnerProof,
    ) {
        let fence = proof.delivery_fence(self.host.session.shared_vault());
        let Some(epoch) = self.host.session.epoch() else {
            self.set_err("The vault is locked.");
            return;
        };
        let code = match self
            .host
            .session
            .cli_code_at(item, field, copy, proof, now_unix())
        {
            Ok(code) => code,
            Err(err) => {
                self.set_err(err.message);
                return;
            }
        };
        let left = code.left;
        if copy {
            if !fence.valid() {
                self.set_err("The owner check expired. Nothing was copied.");
                return;
            }
            if let Err(err) = self
                .owner
                .clipboard
                .copy(code.digits, left, epoch, Instant::now())
            {
                self.set_err(err.message());
                return;
            }
            self.host.cli.fresh_code = Some((SecretText::new(String::new()), left, true, fence));
            self.set_ok("The code is copied with its expiry.");
        } else {
            self.host.cli.fresh_code =
                Some((SecretText::new(code.digits.to_string()), left, false, fence));
            self.set_ok("The current one-time code is ready for the command line.");
        }
    }

    /// Start the owner socket. A failure shows in Settings, and the app keeps working.
    /// Start the owner socket for the window.
    #[cfg(test)]
    pub(crate) fn start_cli(&mut self, socket: &std::path::Path, ctx: &egui::Context) {
        self.host
            .cli
            .start(socket, &super::repaint_waker(ctx), false);
    }

    /// Answer the requests that wait. The app calls this each frame, also while the
    /// window is hidden ([`eframe::App::logic`]).
    pub(crate) fn poll_cli(&mut self, ctx: &egui::Context) {
        let Some(inbox) = self.host.cli.window_inbox() else {
            return;
        };
        let envelopes: Vec<Envelope> = inbox.try_iter().collect();
        for envelope in envelopes {
            self.handle_cli(envelope, ctx);
        }
    }

    /// Answer one request. Tests call this with an envelope of their own.
    pub(crate) fn handle_cli(&mut self, envelope: Envelope, ctx: &egui::Context) {
        let Envelope { request, reply } = envelope;
        let ticket = CliTicket::new(reply);
        let invocation = match self.host.prepare_cli(request) {
            Ok(invocation) => invocation,
            Err(refusal) => return ticket.send(refusal.into()),
        };
        let (step, effects) = invocation.run();
        if let Some(change) = effects.item_change {
            self.cli_item_changed(change, ctx);
        }
        if let Some(notice) = effects.notice {
            self.set_ok(notice);
        }
        match step {
            Step::Reply(response) => ticket.send(response),
            Step::Check(request) => self.ask_owner_for_cli(request, ticket, ctx),
            Step::Bind { request, refused } => {
                let mut ticket = ticket;
                ticket.after = After::Bindings { refused };
                self.ask_owner_for_cli(request, ticket, ctx);
            }
            Step::Lock => {
                self.lock_vault(Some(ctx));
                self.host.cli.sessions.clear();
                ticket.send(Response::ok(LOCKED, Data::None));
            }
            Step::Show(response) => {
                bring_to_front(ctx);
                ticket.send(response);
            }
            Step::Restore(path) => {
                super::ui::close_sheet(self, ctx);
                self.owner_ui.restore_source = path.display().to_string();
                super::ui::open_settings(self, super::ui::SettingsSection::Vault);
                self.ui.sheet = Some(super::ui::Sheet::Restore);
                bring_to_front(ctx);
                ticket.send(Response::ok(
                    "The restore sheet is open in Apassy. Type the passphrase of the backup there. A restore revokes every agent.",
                    Data::None,
                ));
            }
            Step::ChangePassphrase { current, new } => {
                let result = self.host.session.change_passphrase(
                    current.expose(),
                    new.expose(),
                    new.expose(),
                );
                drop((current, new));
                self.end_waiting_runs();
                match result {
                    Ok(()) => {
                        self.after_passphrase_change(ctx);
                        self.host.cli.sessions.clear();
                        self.set_ok("Command line: the passphrase is changed.");
                        ticket.send(Response::ok(PASSPHRASE_CHANGED, Data::None));
                    }
                    Err(err) => ticket.send(owner_cli::Refusal::from(err).into()),
                }
            }
        }
    }

    fn cli_item_changed(&mut self, change: ItemChange, ctx: &egui::Context) {
        let id = change.id();
        self.host.session.item_changed_by_worker(id);
        if self.selected_item_id.as_deref() != Some(id.to_string().as_str()) {
            return;
        }
        match change {
            ItemChange::Deleted(_) => {
                super::ui::close_sheet(self, ctx);
                self.pending_delete = false;
                self.selected_item_id = None;
                self.show_credentials();
            }
            ItemChange::Edited(_) if self.ui.sheet.is_none() => self.select_item(id.to_string()),
            _ => {}
        }
    }

    /// Open the owner check dialog for a command-line request. One dialog at a time: a
    /// second request gets `busy`, so a program cannot replace a dialog that the owner
    /// reads.
    fn ask_owner_for_cli(
        &mut self,
        request: OwnerRequest,
        mut ticket: CliTicket,
        ctx: &egui::Context,
    ) {
        if self.owner.check.is_some() {
            ticket.send(Response::error("busy", BUSY));
            return;
        }
        self.host.cli.clear_fresh();
        match &request {
            OwnerRequest::CliCode { .. } => {
                self.host.cli.fresh_code = None;
                ticket.after = After::Code;
            }
            OwnerRequest::OpenCliSession => ticket.after = After::Session,
            OwnerRequest::ExportDecisions => ticket.after = After::Export,
            OwnerRequest::RegisterAgent { .. } | OwnerRequest::RegisterSetupAgent { .. } => {
                ticket.after = After::RegisterAgent
            }
            OwnerRequest::AddRemoteAgent { .. } => {
                self.host.cli.fresh_remote = None;
                ticket.after = After::RemoteToken;
            }
            OwnerRequest::RotateToken { agent_id, .. }
            | OwnerRequest::ConnectAgent { agent_id, .. } => {
                ticket.after = After::Token {
                    agent_id: *agent_id,
                };
            }
            // A batch binding has its refusals in the ticket already.
            _ => {}
        }
        // A new remote agent always asks afresh: its token works from the internet,
        // and a session of the command line proves no owner at the Mac. A new session
        // also asks afresh: any program of this user can run `apassy login`, and the
        // session token it gets is good for hours, so an earlier owner window never
        // starts one (`OwnerAction::needs_fresh_local_check` refuses it too).
        let eligible = !matches!(
            request,
            OwnerRequest::AddRemoteAgent { .. } | OwnerRequest::OpenCliSession
        );
        // Attach the reply ticket before the global window can complete the
        // action synchronously. Inherited owner sessions share this policy.
        self.prepare_owner(request, Some(ctx), false);
        if let Some(dialog) = self.owner.check.as_mut() {
            dialog.origin = Some(ticket);
        }
        self.start_local_owner(
            crate::broker::approvals::LocalWindowSource::LocalOwner,
            eligible,
            ctx,
        );
        if self.owner.check.is_some() {
            bring_to_front(ctx);
        }
    }

    /// Answer the command-line request of a finished owner check. `before` is the status
    /// sequence before the action.
    pub(crate) fn answer_cli_ticket(&mut self, mut ticket: CliTicket, before: u64) {
        let failed = self.status_seq != before && self.status_kind == super::StatusKind::Error;
        let message = if self.status_seq == before {
            "Done.".to_owned()
        } else {
            self.status_text.clone()
        };
        let after = std::mem::replace(&mut ticket.after, After::Message);
        // A batch binding answers with a row for each variable, also when no variable
        // could be bound after the check.
        if let After::Bindings { mut refused } = after {
            let response = match self.host.cli.bound.take() {
                Some(rows) => {
                    refused.extend(rows);
                    Response::ok(message, Data::Bindings { results: refused })
                }
                None => Response::error("refused", message),
            };
            self.host.cli.clear_fresh();
            ticket.send(response);
            return;
        }
        if failed {
            self.host.cli.clear_fresh();
            if matches!(after, After::Token { .. }) {
                self.owner_ui.fresh_token = None;
            }
            ticket.send(Response::error("refused", message));
            return;
        }
        let response = match after {
            After::Message => Response::ok(message, Data::None),
            After::Code => match self.host.cli.fresh_code.take() {
                Some((code, seconds_left, copied, fence)) if fence.valid() => Response::ok(
                    message,
                    Data::Code {
                        code: (!copied).then_some(code),
                        seconds_left,
                        copied,
                    },
                ),
                _ => Response::error(
                    "refused",
                    "The owner code check expired or the vault was locked.",
                ),
            },
            After::Export => match self.host.cli.fresh_export.take() {
                Some(jsonl) => Response::ok(message, Data::Export { jsonl }),
                None => Response::error("refused", message),
            },
            After::RegisterAgent => match self.host.cli.fresh_agent.take() {
                Some((agent, token)) => Response::ok(message, Data::Token { agent, token }),
                None => Response::error("refused", message),
            },
            After::RemoteToken => match self.host.cli.fresh_remote.take() {
                Some((agent, token, mcp_url)) => Response::ok(
                    message,
                    Data::RemoteToken {
                        agent,
                        token,
                        mcp_url,
                    },
                ),
                None => Response::error("refused", message),
            },
            After::Session => match self.host.cli.issued.take() {
                Some(token) => Response::ok(
                    message,
                    Data::Session {
                        token,
                        idle_minutes: SESSION_IDLE.as_secs() / 60,
                    },
                ),
                None => Response::error("refused", message),
            },
            After::Token { agent_id } => {
                let fresh = self.owner_ui.fresh_token.take();
                let agent = self.host.session.agents().ok().and_then(|agents| {
                    agents
                        .into_iter()
                        .find(|agent| agent.id == agent_id)
                        .map(|agent| self.agent_row(agent))
                });
                match (fresh, agent) {
                    (Some(fresh), Some(agent)) => Response::ok(
                        message,
                        Data::Token {
                            agent,
                            token: SecretText::new(fresh.token.expose().to_owned()),
                        },
                    ),
                    _ => Response::error("refused", message),
                }
            }
            After::Bindings { .. } => Response::error("refused", message),
        };
        self.host.cli.clear_fresh();
        ticket.send(response);
    }

    /// Open a session after the owner check. The token goes to the ticket.
    pub(crate) fn open_cli_session(&mut self, proof: OwnerProof) {
        let result = self
            .host
            .cli
            .new_cli_session(self.host.session.epoch(), &proof);
        drop(proof);
        match result {
            Ok(token) => {
                self.host.cli.issued = Some(token);
                self.set_ok(SESSION_OPEN);
            }
            Err(err) => self.set_err(err.message),
        }
    }

    /// The number of open sessions. Settings shows it.
    pub(crate) fn cli_sessions_open(&mut self) -> usize {
        self.host
            .cli
            .prune_cli_sessions(self.host.session.epoch(), Instant::now());
        self.host.cli.sessions.len()
    }

    /// End every command-line session.
    pub(crate) fn end_cli_sessions(&mut self) {
        self.host.cli.sessions.clear();
    }

    /// Move the times of every session back by `by`, as if the time passed.
    #[cfg(test)]
    pub(crate) fn age_cli_sessions(&mut self, by: Duration) {
        for session in &mut self.host.cli.sessions {
            session.used = session.used.checked_sub(by).unwrap_or(session.used);
            session.opened = session.opened.checked_sub(by).unwrap_or(session.opened);
        }
    }

    fn agent_row(&self, agent: AgentSummary) -> crate::owner::wire::AgentRow {
        let sees_all = self.host.session.agent_sees_all(agent.id).unwrap_or(false);
        agent_row(agent, sees_all)
    }

    pub(crate) fn bind_variables(&mut self, variables: Vec<VariableBinding>, proof: OwnerProof) {
        self.host.cli.bound = None;
        match owner_cli::bind_variables(self.host.session.shared_vault(), variables, proof, || true)
        {
            Ok((message, rows)) => {
                if rows.iter().any(|row| row.bound) {
                    self.set_ok(message);
                } else {
                    self.set_err(message);
                }
                self.host.cli.bound = Some(rows);
            }
            Err(message) => self.set_err(message),
        }
    }
}

impl DesktopApp {
    pub(crate) fn complete_fresh_backup(&mut self, path: &std::path::Path, proof: OwnerProof) {
        let result = self.host.complete_checked_backup(path, proof);
        self.stop_companion();
        self.erase_typed_secrets(None);
        self.pending_delete = false;
        let _ = self.apply(
            result,
            "The backup is written. The vault is locked, and the command-line session ended.",
        );
    }
    pub(crate) fn complete_fresh_export(&mut self, proof: OwnerProof) {
        match self.host.session.export_decisions_checked(proof) {
            Ok(jsonl) => {
                self.set_ok(format!("Exported {} decisions.", jsonl.lines().count()));
                self.host.cli.fresh_export = Some(jsonl);
            }
            Err(e) => self.set_err(e.message),
        }
    }
    pub(crate) fn complete_fresh_agent(&mut self, name: &str, show_all: bool, proof: OwnerProof) {
        match self
            .host
            .session
            .register_setup_agent_checked(name, show_all, proof)
        {
            Ok((agent, token)) => {
                let row = self.agent_row(agent);
                self.set_ok(format!(
                    "{} is registered. The command line got its token.",
                    row.name
                ));
                self.host.cli.fresh_agent = Some((row, SecretText::new(token.expose().to_owned())));
            }
            Err(e) => self.set_err(e.message),
        }
    }

    /// After the owner check `AddRemoteAgent`: the remote agent and its token, for the
    /// ticket of the command line. The window does not show the token.
    pub(crate) fn complete_add_remote_agent(&mut self, name: &str, days: u32, proof: OwnerProof) {
        let action = OwnerAction::AddRemoteAgent {
            name: name.to_owned(),
            days,
        };
        let Some(epoch) = self.host.session.epoch() else {
            self.set_err("The vault is locked. No agent was made.");
            return;
        };
        if let Err(refusal) = proof.check(&action, &epoch) {
            self.set_err(refusal.message());
            return;
        }
        drop(proof);
        let context = match &self.host.broker {
            BrokerState::Running(broker) => Some(broker.context()),
            _ => None,
        };
        let (Some(node), Some(context)) =
            (self.cloud_node().filter(|node| node.is_running()), context)
        else {
            self.set_err("Remote access is not running. No agent was made.");
            return;
        };
        match node.add_remote_agent(&self.host.session.shared_vault(), context, name, days) {
            Ok(added) => {
                let (message, row, token, url) = owner_cli::remote_reply(added);
                self.set_ok(message);
                self.host.cli.fresh_remote = Some((row, token, url));
            }
            Err(error) => self.set_err(error.message),
        }
    }
}
