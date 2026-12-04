//! The iPhone companion in the desktop app (ADR 0020, contract companion-v1).
//!
//! The app owns the listener of `apassy::companion`. It runs only while the setting is on
//! and the vault is unlocked, in exactly one vault session:
//!
//! - [`Host::sync_companion`] compares what the vault wants (setting on, unlocked,
//!   the epoch and the port) with what runs. It starts, restarts, or stops the listener.
//!   The window calls it each frame, so an unlock, a Touch ID unlock, and a change of the
//!   setting all start the listener without a separate hook.
//! - [`Host::stop_companion`] stops it at once. The app calls it on lock, on quit,
//!   when the owner turns the setting off, on "Reset pairing", and wherever it ends
//!   waiting runs: a backup, a restore, another vault, and a passphrase change.
//!
use super::{BrokerState, Host};
use crate::companion::{CompanionHandle, CompanionOptions, PairingController, hosts};

/// The listener, as the app sees it.
#[derive(Default)]
pub(crate) enum Listener {
    /// Not running: the setting is off, or the vault is locked.
    #[default]
    Off,
    Running {
        handle: CompanionHandle,
        /// The vault session that the listener serves.
        epoch: [u8; 32],
        // Unused since Settings has no Wi-Fi pairing (ADR 0028 stage 3, plan S2–S3 unit W1); W2 removes it.
        #[allow(dead_code)]
        mac_name: String,
    },
    /// The listener did not start. The app tries again only after the owner asks, or
    /// after the vault session changes.
    Failed {
        // moves into Host in S1
        #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
        message: String,
        epoch: [u8; 32],
        port: u16,
    },
}

impl Listener {
    /// The vault session and the port that this state was made for.
    fn made_for(&self) -> Option<([u8; 32], u16)> {
        match self {
            Self::Off => None,
            Self::Running { handle, epoch, .. } => Some((*epoch, handle.port())),
            Self::Failed { epoch, port, .. } => Some((*epoch, *port)),
        }
    }
}

/// Options that only the tests of the app set. The app itself never serves a peer on this
/// Mac, and it looks up the hosts of the link.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestOptions {
    pub(crate) link_hosts: Option<Vec<String>>,
    pub(crate) allow_local_peers: bool,
}

/// Text for the owner when the listener did not start.
fn start_failure(error: &std::io::Error, port: u16) -> String {
    let cause = match error.kind() {
        std::io::ErrorKind::AddrInUse => {
            format!("another program already uses port {port}")
        }
        std::io::ErrorKind::PermissionDenied => "the vault does not allow it now".to_owned(),
        _ => error.to_string(),
    };
    format!("The iPhone listener did not start: {cause}. Nothing listens on the network.")
}

impl Host {
    /// The pairing calls of the running listener.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn companion_controller(&self) -> Option<PairingController> {
        match &self.companion {
            Listener::Running { handle, .. } => Some(handle.pairing().clone()),
            _ => None,
        }
    }

    /// Start, restart, or stop the listener so that it matches the vault: it runs only
    /// with the setting on, in an unlocked vault, for the epoch and the port that the
    /// vault has now. A listener that failed stays failed until the epoch or the port
    /// changes, or the owner asks again.
    pub(crate) fn companion_wanted(&self) -> Option<([u8; 32], u16)> {
        match self.session.companion_status() {
            Ok((setting, epoch)) if setting.enabled => Some((epoch, setting.port)),
            _ => None,
        }
    }

    pub(crate) fn companion_needs_stop(&self, wanted: Option<([u8; 32], u16)>) -> bool {
        self.companion
            .made_for()
            .is_some_and(|made_for| wanted != Some(made_for))
    }

    pub(crate) fn start_companion_if_off(&mut self, wanted: Option<([u8; 32], u16)>) {
        if let Some((epoch, port)) = wanted
            && matches!(self.companion, Listener::Off)
        {
            self.start_companion(epoch, port);
        }
    }

    fn start_companion(&mut self, epoch: [u8; 32], port: u16) {
        let BrokerState::Running(broker) = &self.broker else {
            self.companion = Listener::Failed {
                message: "The agent broker is not running, so the iPhone listener does not start. Nothing listens on the network.".to_owned(),
                epoch,
                port,
            };
            return;
        };
        let mac_name = hosts::computer_name().unwrap_or_else(|| "Mac".to_owned());
        let options = CompanionOptions::new(
            self.session.shared_vault(),
            std::sync::Arc::clone(broker.approvals()),
            self.owner_gate(),
            mac_name.clone(),
            env!("CARGO_PKG_VERSION"),
            broker.approval_timeout(),
        );
        #[cfg(test)]
        let options = {
            let mut options = options;
            options.link_hosts = self.companion_test_options.link_hosts.clone();
            options.allow_local_peers = self.companion_test_options.allow_local_peers;
            options
        };
        self.companion = match crate::companion::start(options) {
            Ok(handle) => Listener::Running {
                handle,
                epoch,
                mac_name,
            },
            Err(error) => Listener::Failed {
                message: start_failure(&error, port),
                epoch,
                port,
            },
        };
    }

    pub(crate) fn stop_companion(&mut self) {
        if let Listener::Running { mut handle, .. } = std::mem::take(&mut self.companion) {
            handle.stop();
        }
    }
}
