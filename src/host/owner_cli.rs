//! The owner socket and its command-line sessions (ADR 0017).
use std::sync::mpsc::Receiver;
use std::time::Instant;

use super::{Topic, Waker};
use crate::owner::socket::{self as owner_socket, Envelope, OwnerSocket};
use crate::owner::wire::{AgentRow, BindingRow, SecretText};

/// The owner socket, the requests that wait, and the open sessions.
#[derive(Default)]
pub(crate) struct CliHost {
    pub(crate) socket: Option<OwnerSocket>,
    pub(crate) inbox: Option<Receiver<Envelope>>,
    /// Why the owner socket did not start.
    pub(crate) problem: Option<String>,
    pub(crate) sessions: Vec<CliSession>,
    /// The token of the session that the last owner check opened, for its ticket.
    pub(crate) issued: Option<SecretText>,
    /// The rows of the last batch binding, for its ticket.
    pub(crate) bound: Option<Vec<BindingRow>>,
    pub(crate) fresh_export: Option<String>,
    pub(crate) fresh_code: Option<(
        SecretText,
        u64,
        bool,
        crate::broker::approvals::OwnerDeliveryFence,
    )>,
    pub(crate) fresh_agent: Option<(AgentRow, SecretText)>,
    /// A new remote agent, its token, and the MCP address, for its ticket.
    pub(crate) fresh_remote: Option<(AgentRow, SecretText, String)>,
}

impl CliHost {
    pub(crate) fn start(&mut self, socket: &std::path::Path, waker: &Waker) {
        let wake = waker.clone();
        match owner_socket::start(socket, move || wake(Topic::Questions)) {
            Ok((handle, inbox)) => {
                self.socket = Some(handle);
                self.inbox = Some(inbox);
                self.problem = None;
            }
            Err(err) => {
                self.problem = Some(format!(
                    "The command line socket did not start at {}: {err}",
                    socket.display()
                ));
            }
        }
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.socket.as_ref().is_some_and(OwnerSocket::update_busy)
    }
    #[cfg(feature = "desktop")]
    pub(crate) fn socket_path(&self) -> Option<&std::path::Path> {
        self.socket.as_ref().map(OwnerSocket::socket_path)
    }

    /// Stop the socket and end every session. Waiting requests get "stopped".
    pub(crate) fn stop(&mut self) {
        if let Some(mut socket) = self.socket.take() {
            socket.stop();
        }
        self.inbox = None;
        self.sessions.clear();
        self.issued = None;
        self.bound = None;
        self.fresh_export = None;
        self.fresh_code = None;
        self.fresh_agent = None;
        self.fresh_remote = None;
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// The token of a new remote agent went to its ticket: none waits in the window.
    #[cfg(test)]
    pub(crate) fn fresh_remote_is_empty(&self) -> bool {
        self.fresh_remote.is_none()
    }
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) struct CliSession {
    pub(crate) digest: [u8; 32],
    pub(crate) epoch: [u8; 32],
    pub(crate) opened: Instant,
    pub(crate) used: Instant,
}
