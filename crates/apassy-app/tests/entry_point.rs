#![cfg(any(not(feature = "window"), feature = "owner"))]

use std::process::{Command, Output};

fn run(args: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_apassy-app"))
        .args(args.split_whitespace())
        .env_clear()
        .env("APASSY_DEBUG_DATA_DIR", dir.path())
        .env("APASSY_OWNER_SOCKET", dir.path().join("owner.sock"))
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .output()
        .expect("run apassy-app")
}

fn check(args: &str, code: i32, text: &str) {
    let result = run(args);
    let output = [result.stdout, result.stderr].concat();
    let output = String::from_utf8_lossy(&output);
    assert_eq!(result.status.code(), Some(code), "{args}: {output}");
    for expected in text.split('|') {
        assert!(output.contains(expected), "{args}: {output}");
    }
}

#[test]
#[cfg(all(feature = "window", feature = "owner"))]
fn desktop_command_table() {
    for row in include_str!("fixtures/entry-point.tsv").lines() {
        let mut fields = row.splitn(3, '\t');
        let code = fields.next().unwrap().parse().unwrap();
        let text = fields.next().unwrap();
        let args = fields.next().unwrap();
        check(args, code, text);
    }
}

#[test]
#[cfg(not(feature = "window"))]
fn headless_command_table() {
    for (args, code, text) in [
        ("", 2, "the Apassy node without a window"),
        ("--help", 0, "the Apassy node without a window"),
        ("team --help", 0, "the CLI of the Apassy team relay"),
        ("--version", 0, "apassy "),
        ("no-such-command", 2, "Unknown command"),
    ] {
        check(args, code, text);
    }
    // A usage error from the node parser proves dispatch without starting a node.
    for command in ["serve", "up", "pair", "status", "doctor", "uninstall"] {
        check(
            &format!("{command} --invalid-option"),
            2,
            "--invalid-option",
        );
    }
}
