#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apassy::agent::client::{self, SendOptions};
use apassy::agent::wire::{Action, WireResponse};
use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
use apassy::vault::Vault;
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

mod common;
use common::assert_shape;

const PASS: &str = "synthetic vault passphrase";
const WAIT: Duration = Duration::from_secs(12);

struct EventState {
    sender: Sender<Value>,
    leaked: AtomicBool,
}

fn contains_token(bytes: &[u8]) -> bool {
    bytes
        .windows(b"apassy_agt_".len())
        .any(|part| part == b"apassy_agt_")
}

unsafe extern "C" fn event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Client keeps the sender alive through MacCore shutdown.
    let state = unsafe { &*context.cast::<EventState>() };
    // SAFETY: Rust supplies a NUL-terminated string valid through the callback.
    let bytes = unsafe { CStr::from_ptr(event) }.to_bytes();
    if contains_token(bytes) {
        state.leaked.store(true, Ordering::Relaxed);
    } else if let Ok(value) = serde_json::from_slice(bytes) {
        let _ = state.sender.send(value);
    }
}

struct Client {
    mac: *mut ApassyMac,
    event_state: Box<EventState>,
    events: Receiver<Value>,
}

impl Client {
    fn new(data: &Path, home: Option<&Path>, temp: &Path) -> Self {
        assert!(data.starts_with(temp));
        assert!(
            home.is_none_or(
                |home| home == Path::new("/") || (home.starts_with(temp) && home.is_dir())
            )
        );
        let config = CString::new(
            json!({
                "data_dir":data, "host_home":home, "start_broker":true, "log_decisions":true
            })
            .to_string(),
        )
        .unwrap();
        let (sender, events) = mpsc::channel();
        let mut event_state = Box::new(EventState {
            sender,
            leaked: AtomicBool::new(false),
        });
        // SAFETY: Config is NUL terminated. The sender lives through free.
        let mac = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(event),
                Some(event),
                std::ptr::from_mut(&mut *event_state).cast(),
            )
        };
        assert!(!mac.is_null());
        Self {
            mac,
            event_state,
            events,
        }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: Client owns the live handle and a NUL-terminated request.
        let reply = unsafe { apassy_mac_call(self.mac, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The FFI owns the response until free.
        let bytes = unsafe { CStr::from_ptr(reply) }.to_bytes();
        assert!(!bytes.windows(b"sandbox-".len() + 32).any(|bytes| {
            bytes.starts_with(b"sandbox-") && bytes[8..].iter().all(u8::is_ascii_hexdigit)
        }));
        let parsed = serde_json::from_slice(bytes).unwrap();
        // SAFETY: this test owns the reply and has finished reading it.
        unsafe { apassy_mac_free_string(reply) };
        parsed
    }

    fn ok(&self, request: Value) -> Value {
        let mut reply = self.call(request);
        assert_eq!(reply["ok"], true, "{}", reply["error"]);
        reply["result"].take()
    }

    fn check(&self, subject: &str) -> Value {
        let end = Instant::now() + WAIT;
        loop {
            let event = self
                .events
                .recv_timeout(end.saturating_duration_since(Instant::now()))
                .expect("owner check");
            if event["type"] == "check" && event["subject"] == subject {
                return event;
            }
        }
    }

    fn finish(&self, check: &Value, outcome: &str) {
        self.ok(json!({"op":"owner_check_finish","check_id":check["check_id"],"outcome":outcome}));
    }

    fn setup(&self, setup: &Value, state: &str) -> Value {
        eventually(|| {
            let result = self.ok(json!({"op":"agent_setup","setup":setup}));
            if result["state"] == state {
                Some(result)
            } else {
                assert!(
                    matches!(result["state"].as_str(), Some("checking" | "writing")),
                    "{}",
                    result["error"]
                );
                None
            }
        })
    }

    fn add(&self, host: &str, outcome: &str) -> Value {
        let setup = self.ok(json!({"op":"agent_add","host":host,"name":null}))["setup"].clone();
        let check = self.check("agent_setup");
        assert_eq!(check["title"], "Add an agent");
        assert!(check["question"].is_null() && check["item"].is_null());
        assert_eq!(check["method"], "touch_id");
        self.finish(&check, outcome);
        setup
    }

    fn question(&self) -> Value {
        eventually(|| {
            let response = self.ok(json!({"op":"questions"}));
            response["questions"].as_array().unwrap().first().cloned()
        })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: The client owns the handle and all calls have returned.
        unsafe { apassy_mac_free(self.mac) };
        assert!(
            !self.event_state.leaked.load(Ordering::Relaxed),
            "An event contained a token."
        );
    }
}

fn eventually<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + WAIT;
    loop {
        if let Some(result) = read() {
            return result;
        }
        assert!(Instant::now() < end, "Expected state did not arrive.");
        thread::sleep(Duration::from_millis(20));
    }
}

fn run(socket: &Path, token: &str, item: u64, cwd: &Path) -> thread::JoinHandle<WireResponse> {
    let socket = socket.to_path_buf();
    let token = Zeroizing::new(token.to_owned());
    let cwd = cwd.display().to_string();
    thread::spawn(move || {
        client::send_with(
            &socket,
            &token,
            Action::Run {
                access_request_id: None,
                codes: Default::default(),
                items: vec![item],
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "test -n \"$SANDBOX_TEST_TOKEN\" && echo ok".into(),
                ],
                cwd,
                purpose: "Run the Apassy sandbox test.".into(),
                path: Some("/usr/bin:/bin".into()),
                user_request: Some("Run the Apassy sandbox test.".into()),
            },
            SendOptions {
                timeout: Some(WAIT),
                ..Default::default()
            },
        )
        .unwrap()
    })
}

fn fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/agents.json"
    ))
    .unwrap()
}

fn fixture_shape(name: &str, result: &Value) {
    let fixtures = fixtures();
    let expected = &fixtures[name]["response"]["result"];
    assert_shape(result, expected, name);
}

fn helper(home: &Path, name: &str) {
    let path = home.join("bin").join(name);
    fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn wrapper_token(path: &Path) -> Zeroizing<String> {
    let script = Zeroizing::new(fs::read_to_string(path).unwrap());
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let value = script
        .split_once("APASSY_AGENT_TOKEN='")
        .unwrap()
        .1
        .split_once('\'')
        .unwrap()
        .0;
    assert!(value.starts_with("apassy_agt_"));
    Zeroizing::new(value.to_owned())
}

#[test]
fn setup_list_checklist_and_remove() {
    // Child-only fixture configuration. No process-wide environment mutation.
    if let Some(root) = std::env::var_os("APASSY_S4_FFI_ROOT") {
        run_cases(&PathBuf::from(root));
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("s4-")
        .tempdir_in("/private/tmp")
        .unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(home.join("bin")).unwrap();
    helper(&home, "apassy-mcp");
    for folder in [
        "sentinel-home",
        "sentinel-claude",
        "sentinel-codex",
        "temporary",
    ] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.path().join(folder))
            .unwrap();
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "setup_list_checklist_and_remove", "--nocapture"])
        .env("APASSY_S4_FFI_ROOT", dir.path())
        .env("HOME", dir.path().join("sentinel-home"))
        .env("CLAUDE_CONFIG_DIR", dir.path().join("sentinel-claude"))
        .env("CODEX_HOME", dir.path().join("sentinel-codex"))
        .env("TMPDIR", dir.path().join("temporary"))
        .env("APASSY_TEST_AGENT_PROGRAM_DIR", home.join("bin"))
        .status()
        .unwrap();
    assert!(status.success());
    for folder in ["sentinel-home", "sentinel-claude", "sentinel-codex"] {
        assert!(
            fs::read_dir(dir.path().join(folder))
                .unwrap()
                .next()
                .is_none()
        );
    }
}

fn run_cases(root: &Path) {
    let data = root.join("data");
    let home = root.join("home");
    fs::DirBuilder::new().mode(0o700).create(&data).unwrap();
    BouncerSettings {
        start: StartMode::Off,
        ..Default::default()
    }
    .save(&data.join(SETTINGS_FILE))
    .unwrap();
    let vault = data.join("test.apassy");
    drop(Vault::create(&vault, PASS).unwrap());
    let client = Client::new(&data, Some(&home), root);
    client.ok(json!({"op":"vault_open","path":vault}));
    let add = json!({"op":"agent_add","host":"claude_code","name":null});
    assert_eq!(client.call(add.clone())["error"]["code"], "locked");
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let missing = client.call(add.clone());
    assert_eq!(missing["error"]["code"], "unavailable");
    assert!(
        missing["error"]["message"]
            .as_str()
            .unwrap()
            .contains("apassy-hook")
    );
    helper(&home, "apassy-hook");
    fixture_shape("agents_empty", &client.ok(json!({"op":"agents"})));

    let cancelled = client.add("claude_code", "cancelled");
    assert!(client.setup(&cancelled, "cancelled")["agent_id"].is_null());
    assert_eq!(client.ok(json!({"op":"agents"}))["agents"], json!([]));
    let config = home.join(".claude.json");
    assert!(!config.exists());

    fs::write(
        &config,
        br#"{"mcpServers":{"apassy":{"command":"another-server"}}}"#,
    )
    .unwrap();
    let original = fs::read(&config).unwrap();
    let conflict = client.ok(add.clone());
    let status = client.setup(&conflict["setup"], "failed");
    assert!(
        !client
            .events
            .try_iter()
            .any(|event| event["type"] == "check")
    );
    fixture_shape("agent_setup_failed_conflict", &status);
    assert_eq!(status["error"]["reason"], "config_conflict");
    assert_eq!(fs::read(&config).unwrap(), original);
    assert!(!data.join("apassy-sandbox").exists());
    assert_eq!(client.ok(json!({"op":"agents"}))["agents"], json!([]));
    fs::remove_file(&config).unwrap();

    let conflict = client.ok(add.clone());
    let check = client.check("agent_setup");
    fs::write(&config, &original).unwrap();
    client.finish(&check, "passed");
    let status = client.setup(&conflict["setup"], "failed");
    assert_eq!(status["error"]["reason"], "config_conflict");
    assert_eq!(fs::read(&config).unwrap(), original);
    assert_eq!(client.ok(json!({"op":"agents"}))["agents"], json!([]));
    fs::remove_file(&config).unwrap();

    let setup = client.ok(add.clone());
    fixture_shape("agent_add", &setup);
    let check = client.check("agent_setup");
    let busy = client.call(add.clone());
    assert_eq!(busy["error"]["code"], "busy");
    assert_shape(
        &busy,
        &fixtures()["agent_add_busy"]["response"],
        "agent_add_busy",
    );
    client.finish(&check, "passed");
    let status = client.setup(&setup["setup"], "done");
    assert!(status["token"].is_null());
    let agent_id = status["agent_id"].as_u64().unwrap();
    let detail = || client.ok(json!({"op":"agent","id":agent_id}));
    fixture_shape("agent_setting_up", &detail());
    assert_eq!(detail()["state"], "setting_up");
    assert_eq!(detail()["config_path"], "~/.claude.json");
    assert!(fs::read_to_string(&config).unwrap().contains("mcpServers"));
    assert!(
        fs::read_to_string(home.join(".claude/settings.json"))
            .unwrap()
            .contains("UserPromptSubmit")
    );

    let wrappers = home.join(".config/apassy");
    let mcp_wrapper = wrappers.join("apassy-mcp-claude.sh");
    let token = wrapper_token(&mcp_wrapper);
    assert!(*wrapper_token(&wrappers.join("apassy-hook-claude.sh")) == *token);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fs::write(
        wrappers.join("hook-health-claude-code.json"),
        json!({"broker_ack_at":now}).to_string(),
    )
    .unwrap();
    assert_eq!(detail()["checklist"][1]["state"], "done");

    let socket = data.join("broker.sock");
    assert_eq!(client.ok(json!({"op":"questions"}))["broker"], true);
    let catalog = client::send(&socket, &token, Action::ListAccess)
        .unwrap()
        .result
        .unwrap();
    let item = catalog["catalog"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["item_name"] == "Sandbox test")
        .unwrap_or_else(|| panic!("Missing sandbox item"));
    let item = item["item_id"].as_u64().unwrap();
    let sandbox = data.join("apassy-sandbox");
    let child = run(&socket, &token, item, &sandbox);
    let question = client.question();
    client.ok(json!({"op":"question_answer","id":question["id"],"view":question["view"],"answer":"once","auto":false}));
    let check = client.check("question");
    assert_eq!(client.call(add.clone())["error"]["code"], "busy");
    // The request and answer must fall in different Unix seconds.
    thread::sleep(Duration::from_secs(1));
    client.finish(&check, "passed");
    assert!(child.join().unwrap().ok, "Sandbox run failed.");
    let ready = eventually(|| {
        let result = detail();
        (result["state"] == "ready" && result["first_request"]["log_at"].is_u64()).then_some(result)
    });
    assert_eq!(ready["first_request"]["outcome"], "allowed");
    assert_eq!(ready["first_request"]["credential"], "Sandbox test");
    let request_at = ready["first_request"]["at"].as_u64().unwrap();
    let from_midnight = client.ok(json!({"op":"agent","id":agent_id,"since":request_at}));
    assert_eq!(from_midnight["projects"][0]["requests_today"], 1);
    let after_request = client.ok(json!({"op":"agent","id":agent_id,"since":request_at + 1}));
    assert_eq!(after_request["projects"][0]["requests_today"], 0);
    assert_eq!(after_request["projects"][0]["last_at"], request_at);
    let at = ready["first_request"]["log_at"].as_u64().unwrap();
    assert_eq!(
        at, request_at,
        "the file log and vault must use the same answer time"
    );
    let lines = apassy::decision_log::read(&apassy::decision_log::path_in(&data));
    assert!(
        lines
            .iter()
            .any(|line| line.agent_id == agent_id && line.at == at)
    );

    let waiting = run(&socket, &token, item, &sandbox);
    let question = client.question();
    let removed = client.ok(json!({"op":"agent_remove","id":agent_id}));
    fixture_shape("agent_remove", &removed);
    assert_eq!(removed["denied"], 1);
    assert!(!waiting.join().unwrap().ok);
    let closed = client.ok(json!({"op":"questions"}))["closed"].clone();
    assert!(closed.as_array().unwrap().iter().any(|entry| {
        entry["id"] == question["id"]
            && entry["kind"] == "answered_here"
            && entry["outcome"] == "denied"
    }));
    assert!(
        !client::send(&socket, &token, Action::ListAccess)
            .unwrap()
            .ok
    );
    assert!(config.is_file());
    assert_eq!(client.ok(json!({"op":"agents"}))["agents"], json!([]));

    let setup = client.add("claude_code", "passed");
    let replacement = client.setup(&setup, "done");
    assert_ne!(replacement["agent_id"], agent_id);
    assert!(*wrapper_token(&mcp_wrapper) != *token);
    let setup = client.add("other", "passed");
    let mut first = client.setup(&setup, "done");
    fixture_shape("agent_setup_done_other_token", &first);
    let token = Zeroizing::new(
        first["token"]
            .take()
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    );
    assert!(token.starts_with("apassy_agt_"));
    let second = client.setup(&setup, "done");
    fixture_shape("agent_setup_done_other_again", &second);
    client.ok(json!({"op":"agent_setup_finish","setup":setup}));
    assert!(client.setup(&setup, "done")["token"].is_null());

    let codex = client.add("codex", "passed");
    let codex = client.setup(&codex, "done");
    let id = codex["agent_id"].as_u64().unwrap();
    let detail = client.ok(json!({"op":"agent","id":id}));
    fixture_shape("agent_hook_untrusted", &detail);
    assert_eq!(detail["config_path"], "~/.codex/config.toml");
    assert_eq!(detail["checklist"][1]["reason"], "hook_untrusted");
    assert!(home.join(".codex/config.toml").is_file());
    assert!(home.join(".codex/hooks.json").is_file());

    let count = client.ok(json!({"op":"agents"}))["agents"]
        .as_array()
        .unwrap()
        .len();
    let unread = client.add("other", "passed");
    eventually(|| {
        let list = client.ok(json!({"op":"agents"}));
        (list["agents"].as_array().unwrap().len() == count + 1).then_some(())
    });
    client.ok(json!({"op":"agent_setup_finish","setup":unread}));
    assert!(client.setup(&unread, "cancelled")["token"].is_null());
    assert_eq!(
        client.ok(json!({"op":"agents"}))["agents"]
            .as_array()
            .unwrap()
            .len(),
        count
    );
    drop(client);

    let log_path = apassy::decision_log::path_in(&data);
    for path in [&log_path, &apassy::decision_log::rotated(&log_path)] {
        assert!(!fs::read(path).is_ok_and(|bytes| contains_token(&bytes)));
    }
    check_host_home(root, &data, &vault);
}

fn check_host_home(root: &Path, data: &Path, vault: &Path) {
    let invalid = Client::new(data, Some(Path::new("/")), root);
    invalid.ok(json!({"op":"vault_open","path":vault}));
    invalid.ok(json!({"op":"unlock","passphrase":PASS}));
    let list = invalid.ok(json!({"op":"agents"}));
    for host in ["claude_code", "codex"] {
        assert!(
            list["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["host"] == host && row["available"] == false)
        );
    }
    drop(invalid);

    let client = Client::new(data, None, root);
    client.ok(json!({"op":"vault_open","path":vault}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let setup = client.add("claude_code", "passed");
    let status = client.setup(&setup, "done");
    assert!(status["token"].is_null());

    let temp_root = root.join("temporary");
    let mut homes = fs::read_dir(&temp_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("apassy-host-")
        });
    let home = homes.next().unwrap();
    assert!(homes.next().is_none());
    assert_eq!(
        fs::metadata(&home).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(home.join(".claude.json").is_file());
    assert!(home.join(".claude/settings.json").is_file());
    assert!(home.join(".config/apassy/apassy-mcp-claude.sh").is_file());
    drop(client);
    assert!(!home.exists());
}
