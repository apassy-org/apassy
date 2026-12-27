//! Connect account operations (S10-12).

use std::path::Path;
use std::sync::Arc;

use crate::connect::{ConnectClient, ConnectError, DeviceKeyStore};

/// Selects the account key store independently of the vault's unlock keys.
#[derive(Default)]
pub enum ConnectAccess {
    #[default]
    Platform,
    Off,
    Test {
        store: Arc<dyn DeviceKeyStore>,
        origin: String,
    },
}

impl ConnectAccess {
    pub(super) fn store(
        &self,
        dir: &Path,
        vault: &crate::broker::SharedVault,
    ) -> Option<Arc<dyn DeviceKeyStore>> {
        match self {
            Self::Platform if platform_directory(dir) => crate::connect::platform_store(dir, vault),
            Self::Platform | Self::Off => None,
            Self::Test { store, .. } => Some(Arc::clone(store)),
        }
    }

    pub(super) fn origin_override(&self) -> Option<&str> {
        match self {
            Self::Test { origin, .. } => Some(origin),
            Self::Platform | Self::Off => None,
        }
    }
}

#[cfg(target_os = "macos")]
fn platform_directory(dir: &Path) -> bool {
    // The Keychain item of an earlier version is global to the application, not scoped
    // to the data path: a debug override must not move it.
    std::env::home_dir().is_some_and(|home| dir == home.join("Library/Application Support/Apassy"))
}

#[cfg(not(target_os = "macos"))]
fn platform_directory(_dir: &Path) -> bool {
    true
}

impl super::Host {
    /// Use the selected origin for new account requests. Persisted accounts
    /// retain the origin to which their key belongs.
    pub fn connect_client(&self) -> Result<ConnectClient, ConnectError> {
        if self.connect_session().store().is_none() {
            return Err(ConnectError::SignedOut);
        }
        match self.connect_origin.as_deref() {
            Some(origin) => ConnectClient::new(origin),
            None => ConnectClient::configured(),
        }
    }
}

pub mod backups;
pub mod desk;
pub mod feed;
pub mod shared;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountSnapshot {
    pub state: String,
    pub text: Option<String>,
    pub name: Option<String>,
    pub account_id: Option<String>,
    pub checked_at: Option<u64>,
    pub plan: Option<AccountPlan>,
    pub devices: Vec<AccountDevice>,
    pub recovery: String,
    pub group: Option<String>,
    pub shared_vaults: u64,
    pub synced_vaults: u64,
    pub only_device: bool,
    pub can_recover: bool,
    pub flow: Option<AccountFlow>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountPlan {
    pub id: String,
    pub name: String,
    pub status: String,
    pub until: Option<u64>,
    pub text: Option<String>,
    pub can_buy: bool,
    pub can_manage: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountDevice {
    pub id: String,
    pub name: String,
    pub this: bool,
    pub added_at: Option<u64>,
    pub seen_at: Option<u64>,
    pub removable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountFlow {
    pub attempt: u64,
    pub kind: String,
    pub step: String,
    pub words: Option<Vec<String>>,
    pub join: Option<AccountJoin>,
    pub url: Option<String>,
    pub expires_at: Option<u64>,
    pub plans: Option<Vec<AccountPlanOffer>>,
    pub deleted_copies: Option<u64>,
    pub has_remote_vaults: Option<bool>,
    pub waiting_change_vault: Option<String>,
    #[serde(default)]
    pub waiting_change_count: Option<u64>,
    pub error: Option<AccountSyncError>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountJoin {
    pub id: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountPlanOffer {
    pub id: String,
    pub name: String,
    pub interval: String,
    pub price: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountSyncError {
    pub code: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountSyncAttempt {
    pub attempt: u64,
}
