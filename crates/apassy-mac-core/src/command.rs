//! Entry point for native Mac commands.

#[path = "../../apassy-app/src/owner.rs"]
mod owner;

/// Return -1 to start the window, or the exit code of the command.
pub(crate) fn run(args: Vec<String>) -> i32 {
    apassy::cli::entry::dispatch(args, Some(owner::run), apassy_relay::node::main).unwrap_or(-1)
}
