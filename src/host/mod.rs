//! Runtime services shared by Apassy's native owner shells.

use std::sync::Arc;

/// A service calls this after a change that the owner shell can display.
/// Calls can come from worker threads. The caller holds no service lock.
/// The callback must return without blocking and must not call into `Host` synchronously.
pub type Waker = Arc<dyn Fn(Topic) + Send + Sync>;

/// The part of the host that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Topic {
    Session,
    Items,
    Questions,
    History,
    Agents,
    Devices,
    Sync,
    Updates,
    Settings,
    Cards,
    Notices,
    Remote,
    Tools,
    Review,
    Connect,
    /// The owner CLI asked the Mac app to show the main window.
    ShowMain,
}

#[cfg(feature = "vault")]
pub mod agents;
#[cfg(feature = "vault")]
pub(crate) mod auto_lock;
#[cfg(feature = "vault")]
mod brain_host;
#[cfg(feature = "vault")]
pub(crate) mod browser;
#[cfg(feature = "vault")]
pub mod cards;
#[cfg(feature = "vault")]
pub(crate) mod companion;
#[cfg(feature = "vault")]
pub mod connect_account;
#[cfg(any(feature = "desktop", feature = "vault"))]
pub(crate) mod date;
#[cfg(feature = "vault")]
pub mod devices;
#[cfg(feature = "vault")]
mod engine;
#[cfg(any(feature = "desktop", feature = "vault"))]
pub(crate) mod money;
#[cfg(all(test, feature = "vault"))]
use crate::sync as relay_api;
#[cfg(all(test, feature = "vault"))]
#[path = "../../tests/common/fake_relay.rs"]
pub(crate) mod fake_relay;
#[cfg(feature = "vault")]
pub mod history;
#[cfg(feature = "vault")]
pub mod inbox;
#[cfg(feature = "vault")]
pub mod item_edit;
#[cfg(feature = "vault")]
pub mod menu;
#[cfg(feature = "vault")]
pub mod node;
#[cfg(feature = "vault")]
pub mod notices;
#[cfg(feature = "vault")]
pub mod notify;
#[cfg(feature = "vault")]
pub(crate) mod owner_cli;
#[cfg(feature = "vault")]
pub mod owner_prompt;
#[cfg(feature = "vault")]
pub mod pairing;
#[cfg(feature = "vault")]
pub(crate) mod passkey_socket;
#[cfg(feature = "vault")]
pub mod question_alerts;
#[cfg(feature = "vault")]
pub mod questions;
#[cfg(feature = "vault")]
pub mod requests;
#[cfg(feature = "vault")]
pub mod review;
#[cfg(feature = "vault")]
mod service_inbox;
#[cfg(feature = "vault")]
pub mod service_request;
#[cfg(all(feature = "vault", target_os = "macos"))]
mod session;
#[cfg(feature = "vault")]
pub(crate) mod session_watch;
#[cfg(all(feature = "vault", any(feature = "desktop", target_os = "macos")))]
pub mod settings;
#[cfg(feature = "vault")]
pub mod sharing;
#[cfg(feature = "vault")]
pub mod sync;
#[cfg(feature = "vault")]
pub(crate) mod sync_health;
#[cfg(feature = "vault")]
pub(crate) mod sync_worker;
#[cfg(feature = "vault")]
pub(crate) mod task;
#[cfg(feature = "vault")]
pub mod tools;
#[cfg(feature = "vault")]
pub mod transfer;
#[cfg(feature = "vault")]
pub mod unlock;
#[cfg(feature = "vault")]
pub mod update;
#[cfg(feature = "vault")]
mod vault_list;

#[cfg(feature = "vault")]
pub use connect_account::ConnectAccess;
#[cfg(feature = "vault")]
pub(crate) use engine::BrokerState;
#[cfg(feature = "vault")]
pub use engine::{Host, HostOptions, NativeState};
#[cfg(all(feature = "vault", target_os = "macos"))]
pub use session::TouchIdUnlock;
