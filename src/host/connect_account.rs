//! Connect account operations (S10-12).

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
