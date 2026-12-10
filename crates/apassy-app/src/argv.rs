//! Usage error shared with the native Mac entry point.

pub fn invalid() -> i32 {
    eprintln!("apassy: Invalid command arguments. Run apassy --help.");
    2
}
