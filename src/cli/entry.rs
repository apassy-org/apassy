//! Command dispatch shared by the egui and SwiftUI app executables.

use crate::contracts::CredentialKind;
use crate::host::Host;
use crate::owner::{model::ItemDraft, owner_store::SecretForm};

#[path = "../owner_diagnostics.rs"]
mod owner_diagnostics;

/// Whether the window build sends this command to the node.
pub fn is_node_command(args: &[String]) -> bool {
    let command = args.first().map(String::as_str);
    matches!(command, Some("serve" | "up" | "pair" | "team"))
        || (cfg!(target_os = "linux") && matches!(command, Some("status" | "doctor")))
}

/// Run a command and return its exit code. `None` lets the caller start its window.
pub fn dispatch(
    args: Vec<String>,
    owner: Option<fn(&[String]) -> i32>,
    node: fn(Vec<String>) -> i32,
) -> Option<i32> {
    if let Some(owner) = owner
        && args.first().is_some_and(|arg| arg == "owner")
    {
        return Some(owner(&args[1..]));
    }
    if is_node_command(&args) {
        return Some(node(args));
    }

    owner_diagnostics::install();
    if args.is_empty() || (cfg!(target_os = "macos") && macos_launch_arguments(&args)) {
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

fn macos_launch_arguments(args: &[String]) -> bool {
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if arg
            .strip_prefix("-psn_")
            .is_some_and(|suffix| !suffix.is_empty())
        {
            continue;
        }
        if cfg!(debug_assertions) && arg == "-ApassyFakeCore" && args.next() == Some("YES") {
            continue;
        }
        let is_default = ["-NS", "-Apple"]
            .iter()
            .any(|prefix| arg.strip_prefix(prefix).is_some_and(|key| !key.is_empty()));
        if !is_default || args.next().is_none_or(|value| value.starts_with('-')) {
            return false;
        }
    }
    true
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
