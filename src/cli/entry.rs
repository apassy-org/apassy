//! Command dispatch shared by the egui and SwiftUI app executables.

use crate::contracts::CredentialKind;
use crate::host::Host;
use crate::owner::{model::ItemDraft, owner_store::SecretForm};

#[path = "../owner_diagnostics.rs"]
mod owner_diagnostics;

/// Whether the window build sends this command to the node.
pub fn is_node_command(args: &[String]) -> bool {
    let command = args.first().map(String::as_str);
    matches!(
        command,
        Some("serve" | "up" | "pair" | "team" | "sync-authority")
    ) || (cfg!(target_os = "linux") && matches!(command, Some("status" | "doctor")))
}

/// Run a command and return its exit code. `None` lets the caller start its window.
pub fn dispatch(
    mut args: Vec<String>,
    owner: Option<fn(&[String]) -> i32>,
    node: fn(Vec<String>) -> i32,
    allow_fake_core: bool,
) -> Option<i32> {
    if cfg!(target_os = "macos") {
        let launch_arguments = macos_launch_argument_count(&args, allow_fake_core);
        args.drain(..launch_arguments);
    }
    if let Some(owner) = owner
        && args.first().is_some_and(|arg| arg == "owner")
    {
        return Some(owner(&args[1..]));
    }
    if is_node_command(&args) {
        return Some(node(args));
    }

    owner_diagnostics::install();
    if args.is_empty() {
        return None;
    }
    match args.as_slice() {
        [flag] if flag == "--smoke-test" => Some(match smoke_test() {
            Ok(()) => {
                eprintln!(
                    "smoke-test: desktop model check passed. This check does not open a window."
                );
                eprintln!(
                    "smoke-test: owner vault round trip passed. No real credentials were used."
                );
                super::EXIT_OK
            }
            Err(error) => {
                eprintln!("smoke-test failed: {error}");
                super::EXIT_FAILED
            }
        }),
        // The signed bundle runs this check through its native notifier helper.
        [flag, step] if flag == "--notify-check" => {
            Some(crate::native::check::run_notify_check(step))
        }
        _ => Some(super::run(args)),
    }
}

/// Count the leading system arguments. Once a command starts, all its arguments
/// belong to that command.
fn macos_launch_argument_count(mut args: &[String], allow_fake_core: bool) -> usize {
    let total = args.len();
    while let Some((arg, rest)) = args.split_first() {
        if arg
            .strip_prefix("-psn_")
            .is_some_and(|suffix| !suffix.is_empty())
        {
            args = rest;
            continue;
        }
        let is_default = ["-NS", "-Apple"]
            .iter()
            .any(|prefix| arg.strip_prefix(prefix).is_some_and(|key| !key.is_empty()));
        let Some((value, tail)) = rest.split_first() else {
            break;
        };
        let is_fake_core = allow_fake_core && arg == "-ApassyFakeCore" && value == "YES";
        let is_launch_default =
            is_default && (!value.starts_with('-') || value.parse::<f64>().is_ok());
        if !(is_fake_core || is_launch_default) {
            break;
        }
        args = tail;
    }
    total - args.len()
}

fn smoke_test() -> Result<(), String> {
    // Keep sockets, native helpers and updates off. Open only the synthetic file.
    let dir = tempfile::tempdir().map_err(|error| error.to_string())?;
    let passphrase = "smoke-test-passphrase";
    let mut host = Host::idle();
    host.session
        .create_file(&dir.path().join("smoke.vault"), passphrase)
        .map_err(|error| error.message)?;
    host.lock().map_err(|error| error.message)?;
    if !host.session().is_locked() {
        return Err("the smoke vault did not lock".to_owned());
    }
    host.session
        .unlock(passphrase)
        .map_err(|error| error.message)?;
    let mut secrets = SecretForm::default();
    secrets.token.push_str("smoke-test-token");
    let item = host
        .item_create(
            &ItemDraft {
                name: "Smoke API key".to_owned(),
                kind: CredentialKind::ApiKey,
                ..ItemDraft::default()
            },
            &secrets,
        )
        .map_err(|error| error.message)?;
    drop(secrets);
    let items = host.session().search("").map_err(|error| error.message)?;
    if !matches!(items.as_slice(), [listed] if listed.id == item.id) {
        return Err("the smoke item is missing from the list".to_owned());
    }
    host.lock().map_err(|error| error.message)?;
    if !host.session().is_locked() {
        return Err("the smoke vault did not lock".to_owned());
    }
    Ok(())
}
