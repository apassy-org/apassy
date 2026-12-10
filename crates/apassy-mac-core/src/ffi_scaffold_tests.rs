use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{ApassyMac, MacCore, OwnerPromptEvent, apassy_mac_free, ops};

const LIMIT: Duration = Duration::from_secs(2);
const FIXTURE: &str = "APASSY_S10_SCAFFOLD_FIXTURE";
const SECRET: &str = "synthetic-socket-secret";

fn core_at(path: &Path) -> MacCore {
    MacCore::new(
        &json!({"data_dir":path,"start_broker":true,"log_decisions":false}).to_string(),
        |_| {},
        None::<fn(OwnerPromptEvent<'_>)>,
        None,
    )
    .unwrap()
}

fn call(core: &MacCore, input: &str) -> Value {
    serde_json::from_slice(ops::reply(ops::call(core, input)).as_bytes()).unwrap()
}

fn create_vault(core: &MacCore) {
    assert_eq!(
        call(
            core,
            r#"{"op":"vault_create","name":"Test","passphrase":"synthetic-passphrase","touch_id":false}"#
        )["result"]["state"],
        "unlocked"
    );
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap()
}

fn executable(path: &Path, script: &str) {
    std::fs::write(path, script).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn fixture_process(test: &str, path: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--nocapture"])
        .env(FIXTURE, path);
    command.env("APASSY_NATIVE_HELPER", path.join("test-helper"));
    command.env("APASSY_NATIVE_KEYCHAIN_HELPER", path.join("test-helper"));
    command.env("APASSY_NATIVE_NOTIFIER", path.join("test-helper"));
    command
}

fn wait_for_file(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(start.elapsed() < LIMIT, "did not create {path:?}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn request(path: &Path, request: Value) -> Value {
    let start = Instant::now();
    let mut socket = UnixStream::connect(path).unwrap_or_else(|err| panic!("{path:?}: {err}"));
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    writeln!(socket, "{request}").unwrap();
    let mut answer = String::new();
    BufReader::new(socket).read_line(&mut answer).unwrap();
    assert!(start.elapsed() < LIMIT);
    assert!(
        !answer.contains(SECRET),
        "response contains the request secret"
    );
    serde_json::from_str(&answer).unwrap()
}

#[test]
fn unavailable_services_refuse_all_three_socket_requests_promptly() {
    if let Some(path) = std::env::var_os(FIXTURE) {
        let path = Path::new(&path);
        let mac = core_at(path);
        create_vault(&mac);
        let platform = path.join("platform.sock");
        wait_for_file(&platform);

        let owner = request(
            &path.join("owner.sock"),
            json!({"v":1,"session":SECRET,"command":{"cmd":"add","secret":SECRET}}),
        );
        // The browser service runs (S10-05): an unverified save is refused at once.
        let browser = request(
            &path.join("browser.sock"),
            json!({"v":1,"cmd":"save","url":"https://example.test","title":"Test","username":"user","password":SECRET}),
        );
        let platform = request(&platform, json!({"op":"fill_login","synthetic":SECRET}));
        for response in [&owner, &browser, &platform["result"]] {
            assert_eq!(response["ok"], false, "{response}");
        }
        // S10-04 serves owner.sock: a command without a valid session is refused before any card.
        assert_eq!(owner["code"], "session_required");
        assert_eq!(browser["code"], "unsupported");
        // S10-06 serves the platform socket: an unknown operation is refused at once.
        assert_eq!(platform["result"]["error"]["code"], "unsupported");
        return;
    }
    let dir = private_dir();
    let bridge = dir.path().join("test-bridge");
    executable(
        &bridge,
        r#"#!/usr/bin/env python3
import json
import os
import socket
import sys
import uuid

path = os.path.join(os.path.dirname(__file__), "platform.sock")
with socket.socket(socket.AF_UNIX) as server:
    server.bind(path)
    server.listen(1)
    print(json.dumps({"v": 1, "type": "ready", "socket": path}), flush=True)
    conn, _ = server.accept()
    with conn:
        payload = json.loads(conn.makefile().readline())
        print(json.dumps({
            "v": 1, "type": "request", "rid": str(uuid.uuid4()),
            "owner_check": True, "payload": payload,
            "peer": {
                "check": "development_override", "path": "", "pid": os.getpid(),
                "signing_identifier": "", "source": "macos_autofill_extension", "team": "",
            },
        }), flush=True)
        conn.sendall(sys.stdin.buffer.readline())
    sys.stdin.buffer.readline()
"#,
    );
    let status = fixture_process(
        "ffi::scaffold_tests::unavailable_services_refuse_all_three_socket_requests_promptly",
        dir.path(),
    )
    .env("APASSY_CREDENTIAL_BRIDGE", &bridge)
    .status()
    .unwrap();
    assert!(status.success());
}

#[test]
fn quitting_cancels_an_unanswered_touch_id_key_read_and_stops_the_host() {
    if let Some(path) = std::env::var_os(FIXTURE) {
        let path = Path::new(&path);
        let core = core_at(path);
        create_vault(&core);
        assert_eq!(call(&core, r#"{"op":"lock"}"#)["result"]["state"], "locked");
        let shared = core.host.clone();
        let sockets = ["broker.sock", "owner.sock", "browser.sock"].map(|name| path.join(name));
        for socket in &sockets {
            assert!(socket.exists(), "{socket:?}");
        }

        let started = thread::scope(|scope| {
            let unlock = scope.spawn(|| call(&core, r#"{"op":"unlock_touch_id"}"#));
            wait_for_file(&path.join("reading"));
            let start = Instant::now();
            assert_eq!(call(&core, r#"{"op":"prepare_shutdown"}"#)["ok"], true);
            assert_eq!(unlock.join().unwrap()["error"]["code"], "cancelled");
            start
        });
        // SAFETY: this test owns the handle and the unlock call has finished.
        unsafe { apassy_mac_free(Box::into_raw(Box::new(ApassyMac(core)))) };
        assert!(started.elapsed() < LIMIT);
        assert!(shared.lock().unwrap().session().is_locked());
        for socket in &sockets {
            assert!(!socket.exists(), "{socket:?}");
        }
        return;
    }
    let dir = private_dir();
    let helper = dir.path().join("test-helper");
    executable(
        &helper,
        r#"#!/bin/sh
IFS= read -r request
case "$request" in
    *'"cmd":"keychain_read"'*)
        : > "${0%/*}/reading"
        exec /bin/sleep 5
        ;;
esac
exit 1
"#,
    );
    let status = fixture_process(
        "ffi::scaffold_tests::quitting_cancels_an_unanswered_touch_id_key_read_and_stops_the_host",
        dir.path(),
    )
    .env_remove("APASSY_CREDENTIAL_BRIDGE")
    .status()
    .unwrap();
    assert!(status.success());
}
