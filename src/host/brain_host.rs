//! The host of the bouncer brain in the open vault (ADR 0035, plan 0035 unit C2).
use super::Host;
use crate::broker::{brain_host, http::TlsClient};
use std::sync::{Arc, PoisonError};

/// What the window applied to the model server.
#[derive(Debug, Default)]
pub(crate) struct BouncerHostFlows {
    /// The vault session whose hosting row the model server has. `None`: locked.
    session: Option<[u8; 32]>,
    /// The next call reads the row again, also in the same session (after a change).
    pub(crate) dirty: bool,
    /// Why the chosen host is not in use, for Settings. The bouncer brain then runs on
    /// this Mac.
    pub(crate) problem: Option<String>,
}

impl Host {
    /// Give the model server the hosting row of the open vault when the vault session
    /// changed or a change was made. Cheap when nothing changed: one look at the epoch.
    pub(crate) fn sync_bouncer_host(&mut self) {
        let Some(server) = self.model_server.clone() else {
            return;
        };
        let shared = self.session.shared_vault();
        let guard = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let open = guard.as_ref().filter(|vault| !vault.is_locked());
        let session = open.map(crate::vault::Vault::epoch);
        if session == self.bouncer_host.session && !self.bouncer_host.dirty {
            return;
        }
        let result = match open {
            None => Ok(None),
            Some(vault) => TlsClient::platform()
                .map_err(|error| {
                    format!(
                        concat!(
                            "The TLS settings of this ",
                            crate::computer!(),
                            " did not load ({error})."
                        ),
                        error = error
                    )
                })
                .and_then(|tls| brain_host::hosting_client(vault, &Arc::new(tls))),
        };
        drop(guard);
        self.bouncer_host.session = session;
        self.bouncer_host.dirty = false;
        match result {
            Ok(client) => {
                self.bouncer_host.problem = None;
                server.set_remote(client);
            }
            Err(message) => {
                // Never a silent remote fallback: the brain runs on this Mac, and
                // Settings says why the chosen host is not in use.
                tracing::info!(
                    problem = "bouncer_host",
                    "the chosen bouncer brain host is not in use"
                );
                server.set_remote(None);
                self.bouncer_host.problem = Some(message);
            }
        }
    }
}
