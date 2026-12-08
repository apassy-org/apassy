#![cfg(any(not(feature = "window"), feature = "owner"))]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Output};

fn isolate<'a>(command: &'a mut Command, dir: &Path) -> &'a mut Command {
    command
        .env_clear()
        .env("APASSY_DEBUG_DATA_DIR", dir)
        .env("APASSY_OWNER_SOCKET", dir.join("owner.sock"))
        .env("HOME", dir)
        .env("TMPDIR", dir)
}

fn run(args: &str) -> Output {
    let dir = tempfile::tempdir().unwrap();
    isolate(
        &mut Command::new(env!("CARGO_BIN_EXE_apassy-app")),
        dir.path(),
    )
    .args(args.split_whitespace())
    .output()
    .expect("run apassy-app")
}

#[test]
fn malformed_argument_returns_usage() {
    let dir = tempfile::tempdir().unwrap();
    let result = isolate(
        &mut Command::new(env!("CARGO_BIN_EXE_apassy-app")),
        dir.path(),
    )
    .arg(OsStr::from_bytes(b"\xff"))
    .output()
    .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(
        result.stderr,
        b"apassy: Invalid command arguments. Run apassy --help.\n"
    );
}

#[test]
#[cfg(feature = "window")]
fn desktop_refuses_fake_core() {
    check("-ApassyFakeCore YES", 2, "Run apassy --help.");
}

#[test]
#[cfg(all(feature = "window", debug_assertions))]
fn desktop_command_panic_exits_with_101() {
    let dir = tempfile::tempdir().unwrap();
    let result = isolate(
        &mut Command::new(env!("CARGO_BIN_EXE_apassy-app")),
        dir.path(),
    )
    .env_remove("APASSY_OWNER_SOCKET")
    .env("APASSY_DEBUG_DATA_DIR", "relative")
    .arg("--help")
    .output()
    .unwrap();
    assert_eq!(result.status.code(), Some(101));
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("APASSY_DEBUG_DATA_DIR must be an absolute path.")
    );
}

#[test]
#[cfg(feature = "window")]
fn completions_succeeds_when_the_pipe_reader_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = isolate(
        &mut Command::new(env!("CARGO_BIN_EXE_apassy-app")),
        dir.path(),
    )
    .args(["completions", "bash"])
    .stdout(writer)
    .output()
    .unwrap();
    assert_eq!(result.status.code(), Some(0), "{:?}", result.stderr);
}

#[test]
#[cfg(feature = "window")]
fn decision_export_keeps_the_file_clean_with_a_closed_descriptor() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    for (redirect, options) in [
        ("exec \"$@\" >&-", &["--json"][..]),
        ("exec \"$@\" 2>&-", &[][..]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("export.jsonl");
        let socket = UnixListener::bind(dir.path().join("owner.sock")).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut child = isolate(&mut Command::new("/bin/sh"), dir.path())
            .args(["-c", redirect, "sh", env!("CARGO_BIN_EXE_apassy-app")])
            .args(["decisions", "export", "--output"])
            .arg(&output)
            .args(options)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match socket.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("the export did not connect to its test socket");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("cannot accept the export request: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = String::new();
        BufReader::new(&stream).read_line(&mut request).unwrap();
        let request: serde_json::Value = serde_json::from_str(&request).unwrap();
        assert_eq!(request["command"]["cmd"], "decision_export");
        writeln!(
            stream,
            "{}",
            serde_json::json!({
                "ok": true, "code": "ok", "message": "Synthetic export.",
                "data": {"type": "export", "jsonl": "{\"test\":\"export\"}\n"},
            })
        )
        .unwrap();
        drop(stream);
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read(&output).unwrap(), b"{\"test\":\"export\"}\n");
    }
}

#[test]
#[cfg(target_os = "macos")]
fn mac_bundle_check_cleans_up_after_failed_smoke_test() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let contents = dir.path().join("Test.app/Contents");
    let macos = contents.join("MacOS");
    fs::create_dir_all(&macos).unwrap();
    let binary = macos.join("apassy");
    fs::write(
        &binary,
        "#!/bin/sh\n[ \"$1\" = --smoke-test ] || exit 99\nprintf '%s' \"$TMPDIR\" > \"${0%/*}/scratch\"\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/check-mac-app-commands.sh");
    let plist = contents.join("Info.plist");
    for (id, expected) in [
        ("com.wydrox.apassy", "Outside CI, use a test bundle"),
        (
            "org.apassy.synthetic-test",
            "apassy --smoke-test exited with 1",
        ),
    ] {
        fs::write(
            &plist,
            format!("<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>"),
        )
        .unwrap();
        let output = Command::new(&script)
            .arg(&binary)
            .env_remove("CI")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
        if id == "com.wydrox.apassy" {
            assert!(!macos.join("scratch").exists());
        }
    }
    let scratch = fs::read_to_string(macos.join("scratch")).unwrap();
    assert!(scratch.starts_with("/private/tmp/apassy-cli-"));
    assert!(!Path::new(&scratch).exists());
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
