#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString, c_char, c_void};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use apassy::agent::client::{self, SendOptions};
use apassy::agent::wire::Action;
use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
use apassy::contracts::CredentialKind;
use apassy::vault::{
    Declaration, Environment, ExecMode, Field, ItemDraft, Reversibility, RiskLevel, Scope,
    SecretValue, Vault,
};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

mod common;
use common::assert_shape;

const PASS: &str = "synthetic-settings-original-passphrase";
const NEW: &str = "synthetic-settings-new-passphrase";
const WRONG: &str = "synthetic-settings-wrong-passphrase";
const CANARY: &str = "synthetic-settings-plaintext-canary";
const WAIT: Duration = Duration::from_secs(8);
const FIXTURE_ENV: &str = "APASSY_SETTINGS_FIXTURE_DIRECTORY";

const HELPER: &str = r#"#!/usr/bin/python3
import json
from pathlib import Path
import sys
import time

root = Path(__file__).parent
request = json.loads(sys.stdin.readline())
command = request["cmd"]

if (root / ("pause-" + command)).exists():
    (root / ("entered-" + command)).touch()
    deadline = time.monotonic() + 6
    while not (root / ("release-" + command)).exists() and time.monotonic() < deadline:
        time.sleep(0.01)

def emit(**fields):
    print(json.dumps({"ok": True, **fields}), flush=True)

if command == "owner_lifecycle":
    def snapshot(sequence, **fields):
        emit(sequence=sequence, active=True, revoke=False, screen_locked=False,
             lock_counter=0, idle_seconds=0.0, **fields)
    snapshot(1)
    for sequence, line in enumerate(sys.stdin, 2):
        snapshot(sequence, **json.loads(line))
elif command == "ping":
    emit(protocol=1, helper_version="test", biometry="available",
         keychain_access_group="synthetic.settings")
elif command in ("notify_status", "notify"):
    emit(authorization="authorized", alert="enabled", alert_style="banner",
         notification_center="enabled", lock_screen="disabled", sound="disabled",
         delivered=False)
elif command in ("notify_remove", "notify_reconcile"):
    emit()
elif command == "notify_activations":
    emit(routes=[])
elif command in ("owner_policy_read", "owner_policy_write", "auto_lock_read", "auto_lock_write"):
    path = root / command.rsplit("_", 1)[0]
    if command.endswith("write"):
        path.write_text(request["policy"])
    default = "every_time" if command.startswith("owner_policy") else "never"
    emit(policy=path.read_text() if path.exists() else default)
elif command in ("keychain_exists", "keychain_store", "keychain_delete"):
    # Keep a marker only. Do not retain or print the synthetic passphrase.
    path = root / ("key-" + request["account"])
    if command == "keychain_store":
        path.touch()
        emit()
    elif command == "keychain_delete":
        exists = path.exists()
        path.unlink(missing_ok=True)
        emit(deleted=exists)
    else:
        emit(exists=path.exists(), biometry_changed=False)
else:
    print('{"ok":false,"error":"not_available","message":"Unavailable in the test helper."}')
"#;

unsafe extern "C" fn event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Client keeps the sender alive through free. Sender supports worker threads.
    let sender = unsafe { &*context.cast::<Sender<String>>() };
    // SAFETY: the core holds a valid C string for the duration of the callback.
    let bytes = unsafe { CStr::from_ptr(event) };
    let _ = sender.send(bytes.to_string_lossy().into_owned());
}

struct Client {
    handle: *mut ApassyMac,
    _sender: Box<Sender<String>>,
    events: Receiver<String>,
}

impl Client {
    fn new(dir: &Path) -> Self {
        let config = CString::new(
            json!({
                "data_dir": dir, "host_home": dir, "start_broker": true, "log_decisions": false,
            })
            .to_string(),
        )
        .unwrap();
        let (sender, events) = mpsc::channel();
        let mut sender = Box::new(sender);
        // SAFETY: this client owns both the config for the call and the sender through free.
        let handle = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(event),
                Some(event),
                ptr::from_mut(&mut *sender).cast(),
            )
        };
        assert!(!handle.is_null());
        Self {
            handle,
            _sender: sender,
            events,
        }
    }

    fn call(&self, request: Value) -> Value {
        call(self.handle, &CString::new(request.to_string()).unwrap())
    }

    fn ok(&self, request: Value) -> Value {
        ok(self.call(request))
    }

    fn snapshot(&self) -> Value {
        self.ok(json!({"op":"settings"}))
    }

    fn error(&self, request: Value, code: &str) {
        assert_eq!(self.call(request)["error"]["code"], code);
    }

    fn check(&self) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("owner check");
            let event = parse_reply(&event);
            if event["type"] == "check" {
                assert_eq!(event["subject"], "settings");
                assert!(event["question"].is_null());
                return event;
            }
        }
    }

    fn protected(&self, request: Value, outcomes: &[&str]) -> Value {
        let handle = Handle(self.handle);
        thread::scope(|scope| {
            let result = scope.spawn(move || handle.call(request));
            for outcome in outcomes {
                let check = self.check();
                self.ok(json!({
                    "op":"owner_check_finish","check_id":check["check_id"],"outcome":outcome,
                }));
            }
            result.join().unwrap()
        })
    }

    fn drain_events(&self) {
        for event in self.events.try_iter() {
            parse_reply(&event);
        }
    }

    fn while_helper_waits(&self, dir: &Path, command: &str, request: Value) {
        std::fs::write(dir.join(format!("pause-{command}")), []).unwrap();
        let settings = Handle(self.handle);
        let probe = Handle(self.handle);
        thread::scope(|scope| {
            let settings = scope.spawn(move || settings.call(request));
            wait_for(|| dir.join(format!("entered-{command}")).exists());
            let (send, receive) = mpsc::channel();
            scope.spawn(move || send.send(probe.call(json!({"op":"session"}))).unwrap());
            let session = receive.recv_timeout(Duration::from_secs(2));
            std::fs::write(dir.join(format!("release-{command}")), []).unwrap();
            ok(settings.join().unwrap());
            assert_eq!(
                ok(session.expect("session must respond before helper release"))["state"],
                "unlocked"
            );
        });
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.drain_events();
        // SAFETY: all scoped calls are finished and the callback context is still alive.
        unsafe { apassy_mac_free(self.handle) };
        self.drain_events();
    }
}

struct Handle(*mut ApassyMac);

// SAFETY: this test transfers only a reference to a live handle to a scoped
// thread. The FFI allows concurrent calls, and Client stays alive through join.
unsafe impl Send for Handle {}

impl Handle {
    fn call(self, request: Value) -> Value {
        call(self.0, &CString::new(request.to_string()).unwrap())
    }
}

fn call(handle: *mut ApassyMac, request: &CStr) -> Value {
    // SAFETY: the caller keeps the handle and request alive through this call.
    let reply = unsafe { apassy_mac_call(handle, request.as_ptr()) };
    assert!(!reply.is_null());
    // SAFETY: the reply is a live NUL-terminated string owned by this test.
    let response = unsafe { CStr::from_ptr(reply) }.to_str().unwrap();
    let value = parse_reply(response);
    // SAFETY: this test no longer uses the reply.
    unsafe { apassy_mac_free_string(reply) };
    value
}

fn parse_reply(reply: &str) -> Value {
    assert!(
        [PASS, NEW, WRONG]
            .iter()
            .all(|secret| !reply.contains(secret))
    );
    serde_json::from_str(reply).expect("JSON response")
}

fn ok(reply: Value) -> Value {
    assert_eq!(reply["ok"], true, "{reply}");
    reply["result"].clone()
}

#[track_caller]
fn wait_for(mut condition: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !condition() {
        assert!(Instant::now() < end, "settings did not settle");
        thread::sleep(Duration::from_millis(25));
    }
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap()
}

#[test]
fn settings_round_trip() {
    // Set helper overrides in a new process. No process-wide environment changes
    // in the test runner, and no contact with the real helpers.
    let Some(dir) = std::env::var_os(FIXTURE_ENV) else {
        let dir = private_dir();
        let helper = dir.path().join("settings-helper");
        std::fs::write(&helper, HELPER).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "settings_round_trip", "--nocapture"])
            .env(FIXTURE_ENV, dir.path())
            .env("APASSY_NATIVE_HELPER", &helper)
            .env_remove("APASSY_NATIVE_KEYCHAIN_HELPER")
            .env("APASSY_NATIVE_NOTIFIER", &helper)
            .status()
            .unwrap();
        assert!(status.success());
        return;
    };
    let dir = Path::new(&dir);
    BouncerSettings {
        start: StartMode::Off,
        ..BouncerSettings::default()
    }
    .save(&dir.join(SETTINGS_FILE))
    .unwrap();
    let source = dir.join("personal.db");
    let project = dir.join("project");
    std::fs::create_dir(&project).unwrap();
    let mut vault = Vault::create(&source, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let (agent, token) = vault.register_agent("Test agent").unwrap();
    let item = vault
        .add(ItemDraft {
            title: "Test key".into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new(CANARY.into()),
                secret: true,
            }],
        })
        .unwrap()
        .id;
    vault.set_env_binding(item, "TEST_KEY", "token").unwrap();
    vault
        .set_declaration(
            item,
            &Declaration {
                project: "project".into(),
                environment: Environment::Development,
                risk: RiskLevel::Low,
                scope: Scope::ReadOnly,
                reversibility: Reversibility::Reversible,
            },
        )
        .unwrap();
    vault
        .set_exec_grant(agent.id, item, project.to_str().unwrap(), ExecMode::Ask)
        .unwrap();
    vault.set_always_ask(item, true).unwrap();
    drop(vault);

    let mac = Client::new(dir);
    assert_eq!(mac.ok(json!({"op":"questions"}))["broker"], true);
    mac.ok(json!({"op":"vault_open","path":source}));
    wait_for(|| mac.snapshot()["notifications"]["text"] == "On");
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/settings.json"
    ))
    .unwrap();
    let locked = mac.snapshot();
    assert_shape(
        &locked,
        &fixtures["settings_locked"]["response"]["result"],
        "settings",
    );
    mac.ok(json!({"op":"unlock","passphrase":PASS}));
    wait_for(|| mac.snapshot()["security"]["touch_id_unlock"]["available"] == true);
    let unlocked = mac.snapshot();
    let mut expected = fixtures["settings_unlocked"]["response"]["result"].clone();
    let mut actual = unlocked.clone();
    for snapshot in [&mut expected, &mut actual] {
        assert!(
            snapshot["approvals"]
                .as_object_mut()
                .unwrap()
                .remove("reasons")
                .is_some()
        );
    }
    assert_shape(&actual, &expected, "settings");
    assert_eq!(
        unlocked["approvals"]["learning"],
        json!({"active":0,"learning":0})
    );
    assert_eq!(unlocked["vault"]["can_back_up"], true);
    assert_eq!(call(mac.handle, c"{")["error"]["code"], "invalid_input");
    mac.error(
        json!({"op":"set_lock_after","value":"bad"}),
        "invalid_input",
    );
    wait_for(|| {
        mac.call(json!({"op":"set_ask_touch_id","old":"1h","value":"every_time"}))["error"]["code"]
            == "changed"
    });

    let ask = |old: &str, value: &str| json!({"op":"set_ask_touch_id","old":old,"value":value});
    assert_eq!(
        mac.protected(ask("every_time", "1m"), &["failed", "cancelled"])["error"]["code"],
        "cancelled"
    );
    assert_eq!(
        mac.snapshot()["security"]["ask_touch_id"]["value"],
        "every_time"
    );
    let mut old = "every_time";
    for code in ["1m", "5m", "15m", "1h", "until_lock", "every_time"] {
        // A failed passphrase change invalidates an existing owner window.
        mac.error(
            json!({"op":"change_passphrase","current":WRONG,"new":NEW,"repeat":NEW}),
            "wrong_passphrase",
        );
        assert_eq!(
            ok(mac.protected(ask(old, code), &["passed"]))["value"],
            code
        );
        assert_eq!(mac.snapshot()["security"]["ask_touch_id"]["value"], code);
        old = code;
    }
    for option in unlocked["security"]["lock_after"]["options"]
        .as_array()
        .unwrap()
    {
        let code = &option["code"];
        mac.ok(json!({"op":"set_lock_after","value":code}));
        assert_eq!(&mac.snapshot()["security"]["lock_after"]["value"], code);
    }
    mac.while_helper_waits(
        dir,
        "auto_lock_write",
        json!({"op":"set_lock_after","value":"15m"}),
    );
    ok(mac.protected(ask("every_time", "until_lock"), &["passed"]));

    mac.error(
        json!({"op":"touch_id_unlock_on","passphrase":WRONG}),
        "wrong_passphrase",
    );
    mac.while_helper_waits(
        dir,
        "keychain_store",
        json!({"op":"touch_id_unlock_on","passphrase":PASS}),
    );
    assert_eq!(mac.snapshot()["security"]["touch_id_unlock"]["on"], true);
    mac.error(
        json!({"op":"change_passphrase","current":PASS,"new":NEW,"repeat":WRONG}),
        "invalid_input",
    );
    mac.ok(json!({"op":"change_passphrase","current":PASS,"new":NEW,"repeat":NEW}));
    assert_eq!(mac.snapshot()["security"]["touch_id_unlock"]["on"], false);
    assert!(!std::fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("key-")
    }));

    let socket = dir.join("broker.sock");
    let run = thread::spawn(move || {
        client::send_with(
            &socket,
            token.expose(),
            Action::Run {
                access_request_id: None,
                codes: Default::default(),
                items: vec![item],
                command: vec!["/bin/echo".into(), "ok".into()],
                cwd: project.display().to_string(),
                purpose: "Print a test value.".into(),
                path: Some("/usr/bin:/bin".into()),
                user_request: None,
            },
            SendOptions {
                timeout: Some(WAIT),
                ..SendOptions::default()
            },
        )
    });
    wait_for(|| {
        !mac.ok(json!({"op":"questions"}))["questions"]
            .as_array()
            .unwrap()
            .is_empty()
            || run.is_finished()
    });
    if run.is_finished() {
        let reply = run.join().unwrap().unwrap();
        panic!(
            "request ended before the check: {:?}",
            reply.error.map(|err| err.code)
        );
    }
    let backup = dir.join("apassy.backup");
    let request = json!({"op":"backup","path":backup});
    assert_eq!(ok(mac.protected(request, &["passed"]))["locked"], true);
    assert_eq!(mac.ok(json!({"op":"session"}))["state"], "locked");
    assert_eq!(
        std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !std::fs::read(&backup)
            .unwrap()
            .windows(CANARY.len())
            .any(|bytes| bytes == CANARY.as_bytes())
    );
    assert!(!run.join().unwrap().unwrap().ok);
    let garbage = dir.join("invalid.backup");
    std::fs::write(&garbage, b"synthetic invalid backup").unwrap();
    mac.error(
        json!({"op":"restore","backup":garbage,"name":"Restored","passphrase":NEW}),
        "not_a_backup",
    );
    mac.error(
        json!({"op":"restore","backup":backup,"name":"Restored","passphrase":PASS}),
        "wrong_passphrase",
    );
    assert_eq!(
        mac.ok(json!({"op":"session"}))["vault"]["path"],
        source.to_str().unwrap()
    );
    assert_eq!(
        mac.ok(json!({"op":"restore","backup":backup,"name":"Restored","passphrase":NEW}))["state"],
        "locked"
    );
    let session = mac.ok(json!({"op":"session"}));
    assert_eq!(session["vault"]["name"], "Restored");
    let restored = session["vault"]["path"].as_str().unwrap().to_owned();
    drop(mac);

    let mac = Client::new(dir);
    wait_for(|| {
        mac.snapshot()["security"]["lock_after"]["value"] == "15m"
            && mac.snapshot()["security"]["ask_touch_id"]["value"] == "until_lock"
    });
    assert_eq!(mac.ok(json!({"op":"session"}))["vault"]["path"], restored);
    drop(mac);
    let mut vault = Vault::open(Path::new(&restored)).unwrap();
    vault.unlock(NEW).unwrap();
    let agents = vault.list_agents().unwrap();
    assert_eq!(agents.len(), 1);
    assert!(agents[0].revoked);

    let empty = private_dir();
    BouncerSettings {
        start: StartMode::Off,
        ..BouncerSettings::default()
    }
    .save(&empty.path().join(SETTINGS_FILE))
    .unwrap();
    let mac = Client::new(empty.path());
    assert_eq!(mac.ok(json!({"op":"session"}))["state"], "no_vault");
    assert_eq!(
        mac.ok(json!({"op":"restore","backup":backup,"name":"First Vault","passphrase":NEW}))["state"],
        "locked"
    );
}

#[test]
fn local_model_install_can_fail_retry_and_cancel_without_a_download() {
    let Some(dir) = std::env::var_os("APASSY_FFI_MODEL_DIR") else {
        let temp = private_dir();
        let contents = temp.path().join("Fixture.app/Contents");
        let program = contents.join("MacOS");
        let scripts = contents.join("Resources/tools/basemodel");
        let data = temp.path().join("data");
        std::fs::create_dir_all(&program).unwrap();
        std::fs::create_dir_all(&scripts).unwrap();
        std::fs::write(scripts.join("start.sh"), "#!/bin/sh\nexit 0\n").unwrap();
        let fixture = program.join("ffi-settings");
        std::fs::copy(std::env::current_exe().unwrap(), &fixture).unwrap();
        std::fs::create_dir_all(data.join("bin")).unwrap();
        let status = Command::new(fixture)
            .args([
                "--exact",
                "local_model_install_can_fail_retry_and_cancel_without_a_download",
                "--nocapture",
            ])
            .env("APASSY_FFI_MODEL_DIR", &data)
            .env("APASSY_DEBUG_DATA_DIR", &data)
            .env("APASSY_NATIVE_HELPER", temp.path().join("no-helper"))
            .env(
                "APASSY_NATIVE_KEYCHAIN_HELPER",
                temp.path().join("no-keychain"),
            )
            .env("APASSY_NATIVE_NOTIFIER", temp.path().join("no-notifier"))
            .status()
            .unwrap();
        assert!(status.success());
        return;
    };
    let dir = Path::new(&dir);
    let uv = dir.join("bin/uv");
    let script = |pip| {
        std::fs::write(&uv, format!(
            "#!/bin/sh\ncase \"$1\" in\nvenv) mkdir -p .venv/bin; touch .venv/bin/python ;;\npip) {pip} ;;\nesac\n"
        )).unwrap();
        std::fs::set_permissions(&uv, std::fs::Permissions::from_mode(0o700)).unwrap();
    };
    script("echo synthetic failure; exit 1");
    let mac = Client::new(dir);
    mac.ok(json!({"op":"settings_visibility","visible":true}));
    let install = || mac.snapshot()["approvals"]["install"]["state"].clone();
    assert_eq!(install(), "idle");
    let info = mac.ok(json!({"op":"bouncer_install_info"}));
    assert_eq!(info["can_install"], true);
    assert_eq!(info["download_bytes"], 800_000_000);
    assert_eq!(info["needed_bytes"], 4_000_000_000u64);
    assert!(info["available_bytes"].as_u64().unwrap() > 4_000_000_000);
    assert_eq!(info["space_problem"], Value::Null);
    assert_eq!(info["weights_only"], false);
    mac.ok(json!({"op":"bouncer_install"}));
    wait_for(|| install() == "failed");
    assert!(!dir.join("laya/.venv").exists());
    let info = mac.ok(json!({"op":"bouncer_install_info"}));
    assert_eq!(info["can_install"], true);
    let log = dir.join("logs/bouncer-install.log");
    assert_eq!(info["log"], json!(log));
    assert!(
        std::fs::read_to_string(log)
            .unwrap()
            .contains("synthetic failure")
    );

    script("touch blocked; sleep 30");
    mac.ok(json!({"op":"bouncer_install"}));
    wait_for(|| dir.join("laya/blocked").exists());
    assert_eq!(install(), "installing");
    assert!(dir.join("laya/.apassy-install-running").exists());
    assert_eq!(mac.ok(json!({"op":"session"}))["state"], "no_vault");
    mac.ok(json!({"op":"bouncer_cancel_install"}));
    wait_for(|| install() == "idle");
    assert!(!dir.join("laya/.venv").exists());

    script("touch .venv/bin/laya-serve");
    mac.ok(json!({"op":"bouncer_install"}));
    wait_for(|| install() == "done");
    assert!(dir.join("laya/.venv/bin/laya-serve").is_file());
    assert!(!dir.join("laya/.apassy-install-running").exists());
    let info = mac.ok(json!({"op":"bouncer_install_info"}));
    assert_eq!(info["can_install"], false);
    assert_eq!(info["installed"]["name"], "Laya base model");
    assert_eq!(info["needed_bytes"], 1_000_000_000u64);
    assert_eq!(info["weights_only"], true);
}
