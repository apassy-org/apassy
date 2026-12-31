//! The Mac's own node in the desktop app (ADR 0037, cloud slice, decision 1).
//!
//! The app binary (`crates/apassy-app`) passes the node backend in
//! (`RunOptions::node`); a build without it has no node. The lifecycle follows the
//! iPhone listener (`companion.rs`):
//!
//! - [`DesktopApp::sync_node`] compares what the vault wants with what runs: in a frame
//!   at most once a second, at once after a new vault session, and with no frame every
//!   [`IDLE_SYNC_INTERVAL`] while the vault is unlocked. A start needs an unlocked vault
//!   with the tailnet route on, or the public route (remote access) on (`Node::wanted`;
//!   remote agents connect by themselves, so none is needed before); a running node goes
//!   on while the vault is unlocked with either route on (`Node::may_run`), and a new
//!   session of the same vault file (a passphrase change, a backup) is taken over
//!   (`Node::adopt`). It starts the node on a worker thread (Touch ID for the node key,
//!   the Tailscale command line), or stops it. The window calls it from `logic`, so it
//!   runs also while the window is minimized. A start that failed is not tried again
//!   until the vault session changes or the owner asks ([`DesktopApp::retry_node`]),
//!   except a failure that can pass by itself (Tailscale was not up yet, a port was
//!   taken: `Node::retry_soon`), which is tried again after [`RETRY_INTERVAL`]. The
//!   tailnet route then comes up without the owner.
//! - The tailnet route (plan S2–S3, unit N4) follows the same lifecycle: a lock, a quit,
//!   and the end of waiting runs stop the front first, then the relay, then the local
//!   route of the node origin (`Node::stop`). While the node runs for the tailnet, a
//!   close of the window minimizes it too: the iPhone still reaches the Mac.
//! - [`DesktopApp::stop_node`] stops it at once: the node (every session ends), the
//!   Funnel route off, the host thread joined. The app calls it on lock, on quit, before
//!   an update restart, and before it leaves a vault for another one. After an open, a
//!   create, or a restore, the next comparison stops a node of the earlier vault.
//! - While the node runs, closing the window minimizes it instead of quitting
//!   ([`DesktopApp::keep_open_for_node`]): the cloud agents still reach the Mac. A click
//!   on the Dock icon or the Window menu shows it again. Quit Apassy (⌘Q) quits.
//!
//! - At the start of the app, before any vault opens, a Funnel route that a crash left on
//!   for the node is turned off (`Node::clear_stale_route`, on a thread of its own).
//! - Connect requests of remote agents (plan "Bouncer section" decision 4): the node
//!   wakes the window when they change, and each frame the window gives each new
//!   request of the node to the questions lane
//!   (`QuestionsWorker::post_connect`, the iPhone card), and the end of each one that the
//!   node no longer has (`QuestionsWorker::end_connect`): allowed or denied on this Mac,
//!   expired, or withdrawn. An iPhone answer that the lane verified (Face ID for an
//!   Allow) decides the request on the node ([`Node::answer_connect`]). The node checks
//!   the authority of that answer again in the step that decides: after an Off, a removal,
//!   or a lock it decides nothing, and the request still waits.
//!
//! The Bouncer pages call the API of [`crate::node::Node`] through the helpers here:
//! [`DesktopApp::pending_connects`], [`DesktopApp::ask_allow_connect`] (Touch ID),
//! [`DesktopApp::deny_connect`], [`DesktopApp::remote_access`],
//! [`DesktopApp::ask_remote_access_on`] (Touch ID), [`DesktopApp::remote_access_off`],
//! [`DesktopApp::remote_agents`], and [`DesktopApp::disconnect_remote_agent`].
//!
//! The remote access block of Bouncer > Agents never runs the Tailscale command line in a
//! frame: [`DesktopApp::poll_remote_access`] reads [`DesktopApp::remote_access`] and
//! [`DesktopApp::remote_agents`] on a worker thread, at most every
//! [`ACCESS_READ_INTERVAL`] while the page shows and at once after a change, and the page
//! draws the copy in [`AccessCache`].

use std::sync::Arc;
use std::time::Instant;

use eframe::egui;

use super::DesktopApp;
use super::owner_check::{OwnerRequest, Task, TaskPoll};
use crate::broker::approvals::{OwnerAction, OwnerProof};
use crate::node::backend::PendingConnect;
use crate::node::{CloudAgentView, Node, NodeStatus, connect_name};

use crate::host::node::ACCESS_READ_INTERVAL;
#[cfg(test)]
pub(crate) use crate::host::node::{IDLE_SYNC_INTERVAL, NodeFlows};

/// The note when a close keeps the app open.
#[cfg(not(target_os = "linux"))]
pub(crate) const KEPT_OPEN: &str =
    "Apassy stays open for your cloud agents: the window is in the Dock. Quit Apassy to stop them.";
/// The note when a close keeps the app open: Linux has no Dock and no menu bar.
#[cfg(target_os = "linux")]
pub(crate) const KEPT_OPEN: &str = "Apassy stays open for your cloud agents: the window is minimized. Press Ctrl+Q to quit Apassy and stop them.";

impl DesktopApp {
    pub fn cloud_node(&self) -> Option<Arc<Node>> {
        self.host.cloud_node()
    }

    pub(crate) fn node_running(&self) -> bool {
        self.host.node_running()
    }

    pub fn node_changed(&mut self) {
        self.host.node_changed();
    }

    pub fn retry_node(&mut self) {
        self.host.retry_node();
    }

    pub(crate) fn sync_node(&mut self, ctx: &egui::Context) {
        self.host
            .sync_node(&mut |delay| ctx.request_repaint_after(delay));
    }

    pub(crate) fn stop_node(&mut self) {
        self.host.stop_node();
    }

    /// While the node runs, a close of the window minimizes it: the app keeps serving
    /// the cloud agents. eframe quits when no `CancelClose` comes in the frame of the
    /// request. Quit Apassy (⌘Q) does not ask to close the window, so it still quits.
    pub(crate) fn keep_open_for_node(&mut self, ctx: &egui::Context) {
        if !ctx.input(|input| input.viewport().close_requested())
            || !self.node_running()
            || super::quit_requested(ctx)
        {
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        self.set_note(KEPT_OPEN);
    }
}

impl DesktopApp {
    /// The connect requests that wait for the owner, oldest first, for Decisions (memory
    /// only: it may be called each frame). Empty without a node.
    pub(crate) fn pending_connects(&self) -> Vec<PendingConnect> {
        self.host
            .node
            .node
            .as_ref()
            .map(|node| node.pending_connects())
            .unwrap_or_default()
    }

    /// "Allow" on a connect card: the owner check "Connect <name> to this Mac" (Touch
    /// ID), which says where the code goes back, then [`Node::allow_connect`] for exactly
    /// this request, code, and redirect host.
    pub(crate) fn ask_allow_connect(
        &mut self,
        connect: &PendingConnect,
        ctx: Option<&egui::Context>,
    ) {
        self.ask_owner(
            OwnerRequest::AllowConnect {
                id: connect.id.clone(),
                client_name: connect_name(connect),
                code: connect.code.clone(),
                redirect_host: connect.redirect_host.clone(),
            },
            ctx,
        );
    }

    /// "Deny" on a connect card: no owner check, it gives no authority.
    pub(crate) fn deny_connect(&mut self, id: &str) {
        let Some(node) = self.host.node.node.clone() else {
            return;
        };
        match node.deny_connect(id) {
            Ok(()) => self.set_ok("The connection is denied. Nothing was made."),
            Err(error) => self.set_err(error.message),
        }
    }

    /// After the owner check `AllowConnect`: connect the remote agent of the request.
    pub(crate) fn complete_allow_connect(
        &mut self,
        id: &str,
        client_name: &str,
        code: &str,
        redirect_host: &str,
        proof: OwnerProof,
    ) {
        let action = OwnerAction::AllowConnect {
            id: id.to_owned(),
            client_name: client_name.to_owned(),
            code: code.to_owned(),
            redirect_host: redirect_host.to_owned(),
        };
        let Some(epoch) = self.host.session.epoch() else {
            self.set_err("The vault is locked. Nothing was connected.");
            return;
        };
        if let Err(refusal) = proof.check(&action, &epoch) {
            self.set_err(refusal.message());
            return;
        }
        drop(proof);
        let Some(node) = self.host.node.node.clone() else {
            self.set_err("This build of Apassy has no remote access.");
            return;
        };
        // Only the request that the owner saw, with its code and redirect host.
        if !node.pending_connects().iter().any(|connect| {
            connect.id == id && connect.code == code && connect.redirect_host == redirect_host
        }) {
            self.set_err("This connect request does not wait any more. Nothing was connected.");
            return;
        }
        match node.allow_connect(&self.host.session.shared_vault(), id) {
            Ok(agent) => self.set_ok(format!(
                concat!(
                    "{} is connected to this ",
                    crate::computer!(),
                    ". It sees no credential until you choose some in Agents."
                ),
                agent.name
            )),
            Err(error) => self.set_err(error.message),
        }
    }

    /// The remote access block: the route, the address, and its problem. It runs the
    /// Tailscale command line: call it off the UI thread. `None` without a node.
    pub fn remote_access(&self) -> Option<NodeStatus> {
        let node = self.host.node.node.as_ref()?;
        Some(node.status(&self.host.session.shared_vault()))
    }

    /// The remote access switch on: the owner check, then the route on; the next
    /// comparison starts the node.
    pub(crate) fn ask_remote_access_on(&mut self, ctx: Option<&egui::Context>) {
        self.ask_owner(OwnerRequest::TurnOnRemoteAccess, ctx);
    }

    /// After the owner check `TurnOnRemoteAccess`.
    pub(crate) fn complete_remote_access_on(&mut self, proof: OwnerProof) {
        let Some(epoch) = self.host.session.epoch() else {
            self.set_err("The vault is locked.");
            return;
        };
        if let Err(refusal) = proof.check(&OwnerAction::TurnOnRemoteAccess, &epoch) {
            self.set_err(refusal.message());
            return;
        }
        drop(proof);
        let Some(node) = self.host.node.node.clone() else {
            self.set_err("This build of Apassy has no remote access.");
            return;
        };
        match node.set_route(&self.host.session.shared_vault(), true) {
            Ok(()) => {
                self.node_changed();
                self.set_ok("Remote access is on. Give a remote agent the MCP address.");
            }
            Err(error) => self.set_err(error.message),
        }
    }

    /// The remote access switch off: no owner check, it takes authority away. The node
    /// stops at once: every session ends and the Funnel route goes off.
    pub(crate) fn remote_access_off(&mut self) {
        let Some(node) = self.host.node.node.clone() else {
            return;
        };
        match node.set_route(&self.host.session.shared_vault(), false) {
            Ok(()) => {
                self.stop_node();
                self.set_ok(concat!(
                    "Remote access is off. No remote agent reaches this ",
                    crate::computer!(),
                    "."
                ));
            }
            Err(error) => self.set_err(error.message),
        }
    }

    /// The "Apassy Connect" switch of the remote access block (plan s7 unit M4). No owner
    /// check either way: devices still authenticate inside the pinned TLS, and cloud
    /// agents reach the public listener only while remote access is on (which needed
    /// one), where each connect asks the owner. The node starts again with the route.
    pub(crate) fn set_connect_route(&mut self, on: bool) {
        let Some(node) = self.host.node.node.clone() else {
            self.set_err("This build of Apassy has no remote access.");
            return;
        };
        match node.set_connect_route(on) {
            Ok(()) => {
                self.stop_node();
                self.node_changed();
                self.set_ok(if on {
                    "Apassy Connect is on. This Mac connects to it while the vault is unlocked."
                } else {
                    "Apassy Connect is off. Nothing reaches this Mac through it."
                });
            }
            Err(error) => self.set_err(error.message),
        }
    }

    /// The remote agents of this Mac, for the Agents page. It asks the node: call it off
    /// the UI thread, or cache it.
    pub fn remote_agents(&self) -> Vec<CloudAgentView> {
        self.host
            .node
            .node
            .as_ref()
            .and_then(|node| node.agents(&self.host.session.shared_vault()).ok())
            .unwrap_or_default()
    }

    /// "Disconnect…" of a remote agent, after its sheet: the vault, the relay agent, its
    /// OAuth refresh family, and the open requests of its client. No owner check.
    pub(crate) fn disconnect_remote_agent(&mut self, agent_id: u64) {
        let Some(node) = self.host.node.node.clone() else {
            return;
        };
        match node.revoke_agent(&self.host.session.shared_vault(), agent_id) {
            Ok(()) => self.set_ok("The remote agent is disconnected. Its token stops working."),
            Err(error) => self.set_err(error.message),
        }
    }
}

impl DesktopApp {
    /// Read the remote access block and the remote agents again when the copy is older
    /// than [`ACCESS_READ_INTERVAL`] or a change made it stale, on a worker thread; take
    /// the result of a read that ended. Bouncer > Agents calls it each frame: a frame
    /// reads only memory.
    pub(crate) fn poll_remote_access(&mut self, ctx: &egui::Context) {
        let Some(node) = self.host.node.node.clone() else {
            return;
        };
        let access = &mut self.host.node.access;
        if let Some(task) = &access.reading {
            match task.poll() {
                TaskPoll::Waiting => return,
                TaskPoll::Done((status, agents)) => {
                    access.status = Some(status);
                    access.agents = agents;
                }
                TaskPoll::Lost => {}
            }
            access.reading = None;
            access.read_at = Some(Instant::now());
        }
        let due = access.stale
            || access
                .read_at
                .is_none_or(|at| at.elapsed() >= ACCESS_READ_INTERVAL);
        if !due {
            if let Some(at) = access.read_at {
                ctx.request_repaint_after(ACCESS_READ_INTERVAL.saturating_sub(at.elapsed()));
            }
            return;
        }
        access.stale = false;
        access.reads += 1;
        let vault = self.host.session.shared_vault();
        access.reading = Some(Task::spawn(Some(ctx.clone()), move || {
            let status = node.status(&vault);
            let agents = node.agents(&vault).unwrap_or_default();
            (status, agents)
        }));
    }

    /// The copy of the remote access block, for the page. `None` without a node or
    /// before the first read.
    pub(crate) fn remote_access_cached(&self) -> Option<&NodeStatus> {
        self.host.node.access.status.as_ref()
    }

    /// The copy of the remote agents of this Mac, for the page.
    pub(crate) fn remote_agents_cached(&self) -> &[CloudAgentView] {
        &self.host.node.access.agents
    }

    /// "Use Port 10000" (frame 8d): the route uses the other Funnel port from the next
    /// start, which this asks for at once. The MCP address changes.
    pub(crate) fn use_funnel_port(&mut self, port: u16) {
        let Some(node) = self.host.node.node.clone() else {
            return;
        };
        match node.use_funnel_port(port) {
            Ok(()) => {
                self.node_changed();
                self.set_ok(format!(
                    "Remote access uses port {port}. Give remote agents the new address."
                ));
            }
            Err(error) => self.set_err(error.message),
        }
    }

    /// "Check Again" (frame 8b): try a failed start again and read the block again.
    pub(crate) fn check_remote_access_again(&mut self) {
        self.node_changed();
    }

    /// After "Choose Credentials…" of a remote agent: send its new item list to the node
    /// now. A stopped node takes it at its next start.
    pub(crate) fn sync_remote_catalog(&mut self) {
        if let Some(node) = self.host.node.node.clone()
            && node.is_running()
        {
            let _ = node.sync_catalog();
        }
        self.host.node.access.stale = true;
    }
}
