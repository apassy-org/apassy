//! Entry point for native Mac commands.

#[path = "../../apassy-app/src/argv.rs"]
mod argv;
#[path = "../../apassy-app/src/owner.rs"]
mod owner;

pub(crate) use argv::invalid as invalid_arguments;

/// Return -1 to start the window, or the exit code of the command.
pub(crate) fn run(args: Vec<String>) -> i32 {
    apassy::cli::entry::dispatch(
        args,
        Some(owner::run),
        apassy_relay::node::main,
        cfg!(debug_assertions),
    )
    .unwrap_or(-1)
}
