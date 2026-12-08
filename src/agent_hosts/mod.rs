//! Agent host configuration shared by the owner shells and the command line.

mod failure;
#[cfg(feature = "vault")]
mod files;
mod health;
mod json;
mod kind;
mod paths;
pub mod write;

pub use failure::{SetupError, failure_message};
pub use health::{HostDirs, HostHealth, host_health};
pub use kind::{AgentHost, SetupHost};
pub use paths::{SetupPaths, program_dir, sibling};
