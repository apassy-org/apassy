//! Local broker for the thin agent path (ADR 0004).
//!
//! The broker runs inside the owner process. It shares the open vault with the
//! desktop app. It reads a secret only after every check passes. It returns
//! only the permitted output fields to the agent. Manual grants are temporary.
//! They are not the rule engine from P3.

pub mod access_once;
pub mod action_kind;
pub mod agent_items;
pub mod approvals;
pub mod bouncer;
pub mod brain_host;
pub mod browser_fill;
pub mod calibration;
pub mod corrections;
pub mod decide;
mod declaration;
mod evaluation_binding;
pub mod exec;
pub mod finetune;
pub mod heads_place;
pub mod http;
pub mod learning;
mod mail_dispatch;
mod mail_policy;
pub mod mail_tasks;
pub mod model_server;
pub mod next_time;
mod operations;
pub mod packs;
pub mod patterns;
pub mod profile;
mod program_kind;
pub mod project;
pub mod prompts;
pub mod proxy;
pub mod reasons;
pub mod replay;
pub mod route_diagnostics;
mod run;
pub mod server;
pub mod shadow;
pub mod shell_risk;
mod task_smtp;

use std::sync::{Arc, Mutex};

use crate::vault::Vault;

/// The one open vault in this process. The desktop app and the broker share it.
pub type SharedVault = Arc<Mutex<Option<Vault>>>;

pub use run::{
    CLOUD_CARD_CWD_START, CLOUD_REQUEST_SOURCE, CloudApproval, CloudContext, CloudDecision,
    CloudRequest, evaluate_cloud,
};
pub use server::{
    BrokerHandle, BrokerOptions, start, start_with, start_with_model_server, start_with_tls,
};
