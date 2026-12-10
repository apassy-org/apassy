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
    fn new(data: &Path, home: Option<&Path>, temp: &Path, log: bool) -> Self {
        assert!(data.starts_with(temp));
        assert!(
            home.is_none_or(
                |home| home == Path::new("/") || (home.starts_with(temp) && home.is_dir())
            )
        );
        let config = CString::new(
            json!({
                "data_dir":data, "host_home":home, "start_broker":true, "log_decisions":log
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
    let client = Client::new(&data, Some(&home), root, true);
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
    let invalid = Client::new(data, Some(Path::new("/")), root, false);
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

    let client = Client::new(data, None, root, false);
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

#[test]
fn managed_hosts_preserve_settings_and_read_legacy_connections() {
    if let Some(root) = std::env::var_os("APASSY_S10_FFI_ROOT") {
        configuration_cases(&PathBuf::from(root));
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("s10-agents-")
        .tempdir_in("/private/tmp")
        .unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    helper(dir.path(), "apassy-mcp");
    helper(dir.path(), "apassy-hook");
    let sentinel = dir.path().join("sentinel");
    fs::create_dir(&sentinel).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "managed_hosts_preserve_settings_and_read_legacy_connections",
        ])
        .env("APASSY_S10_FFI_ROOT", dir.path())
        .env("APASSY_TEST_AGENT_PROGRAM_DIR", &bin)
        .env("HOME", &sentinel)
        .env("CLAUDE_CONFIG_DIR", &sentinel)
        .env("CODEX_HOME", &sentinel)
        .status()
        .unwrap();
    assert!(result.success());
    assert_eq!(fs::read_dir(sentinel).unwrap().count(), 0);
}

fn configuration_cases(root: &Path) {
    use apassy::agent_hosts::{SetupHost, SetupPaths, write};
    use apassy::owner::wire::SecretText;

    let from_env = SetupPaths::from_env().unwrap();
    let sentinel = root.join("sentinel");
    assert_eq!(
        from_env.config_files(SetupHost::Claude),
        (
            sentinel.join(".claude.json"),
            sentinel.join("settings.json")
        )
    );
    assert_eq!(
        from_env.config_files(SetupHost::Codex),
        (sentinel.join("config.toml"), sentinel.join("hooks.json"))
    );

    for (host, setup, before, after) in [
        (
            "claude_code",
            SetupHost::Claude,
            include_str!("fixtures/agent_hosts/claude.before.json"),
            include_str!("fixtures/agent_hosts/claude.after.json"),
        ),
        (
            "codex",
            SetupHost::Codex,
            include_str!("fixtures/agent_hosts/codex.before.toml"),
            include_str!("fixtures/agent_hosts/codex.after.toml"),
        ),
        (
            "t3_code",
            SetupHost::Claude,
            include_str!("fixtures/agent_hosts/t3.before.json"),
            include_str!("fixtures/agent_hosts/t3.after.json"),
        ),
    ] {
        let home = root.join(host);
        let data = home.join("vaults");
        fs::create_dir_all(&data).unwrap();
        let paths = SetupPaths::in_home(&home, root.join("bin"));
        let (config, hooks) = paths.config_files(setup);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::create_dir_all(hooks.parent().unwrap()).unwrap();
        let target = home.join("config-target");
        if setup == SetupHost::Claude {
            std::os::unix::fs::symlink(&target, &config).unwrap();
        }
        let target = if setup == SetupHost::Claude {
            target
        } else {
            config.clone()
        };
        let original_hooks = include_str!("fixtures/agent_hosts/hooks.before.json");
        fs::write(&target, before).unwrap();
        fs::write(&hooks, original_hooks).unwrap();
        permissions(&target, 0o640);
        permissions(&hooks, 0o644);
        let vault_file = data.join("test.apassy");
        drop(Vault::create(&vault_file, PASS).unwrap());
        let client = Client::new(&data, Some(&home), root, false);
        client.ok(json!({"op":"vault_open","path":vault_file}));
        client.ok(json!({"op":"unlock","passphrase":PASS}));
        let add = || client.ok(json!({"op":"agent_add","host":host,"name":null}))["setup"].clone();

        permissions(&target, 0o440);
        let id = add();
        client.finish(&client.check("agent_setup"), "passed");
        assert_eq!(
            client.setup(&id, "failed")["error"]["reason"],
            "config_write"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), before);
        assert!(!backup_path(&target).exists());
        permissions(&target, 0o640);

        fs::write(&hooks, "invalid JSON").unwrap();
        let id = add();
        assert_eq!(
            client.setup(&id, "failed")["error"]["reason"],
            "hooks_invalid"
        );
        assert_eq!(fs::read_to_string(&hooks).unwrap(), "invalid JSON");
        assert!(!backup_path(&hooks).exists());
        fs::write(&hooks, original_hooks).unwrap();

        let legacy_copy = backup_path(&target);
        let copy_contents = "Settings from before the first setup.\n";
        fs::write(&legacy_copy, copy_contents).unwrap();
        permissions(&legacy_copy, 0o644);
        fs::create_dir_all(&paths.wrapper_dir).unwrap();
        permissions(&paths.wrapper_dir, 0o755);
        if setup == SetupHost::Claude {
            assert!(
                Command::new("/usr/bin/xattr")
                    .args(["-w", "org.apassy.synthetic", "metadata check"])
                    .arg(&target)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new("/bin/chmod")
                    .args(["+a", "everyone allow read"])
                    .arg(&target)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let connected = client.setup(&client.add(host, "passed"), "done");
        let agent = client.ok(json!({"op":"agent","id":connected["agent_id"]}));
        assert_eq!(agent["host"], host);
        if setup == SetupHost::Claude {
            assert_eq!(fs::read_link(&config).unwrap(), target);
        }
        let text = fs::read_to_string(&target)
            .unwrap()
            .replace(home.to_str().unwrap(), "$FIXTURE_HOME");
        assert_eq!(text.trim_end(), after.trim_end());
        assert_eq!(mode(&target), 0o640);
        assert_eq!(mode(&hooks), 0o644);
        assert_eq!(mode(&paths.wrapper_dir), 0o700);
        if setup == SetupHost::Claude {
            let attribute = Command::new("/usr/bin/xattr")
                .args(["-p", "org.apassy.synthetic"])
                .arg(&target)
                .output()
                .unwrap();
            assert!(attribute.status.success());
            assert_eq!(attribute.stdout, b"metadata check\n");
            let acl = Command::new("/bin/ls")
                .arg("-le")
                .arg(&target)
                .output()
                .unwrap();
            assert!(String::from_utf8_lossy(&acl.stdout).contains("everyone allow read"));
        }
        assert_eq!(
            fs::read_to_string(backup_path(&target)).unwrap(),
            copy_contents
        );
        assert_eq!(
            fs::read_to_string(backup_path(&hooks)).unwrap(),
            original_hooks
        );
        assert_eq!(mode(&backup_path(&target)), 0o600);
        assert_eq!(mode(&backup_path(&hooks)), 0o600);
        let hook_data: Value = serde_json::from_slice(&fs::read(&hooks).unwrap()).unwrap();
        assert_eq!(hook_data["keep"], true);
        let entries = hook_data["hooks"]["UserPromptSubmit"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["hooks"][0]["command"], "other-hook");
        if host == "t3_code" {
            client.ok(json!({"op":"agent_remove","id":connected["agent_id"]}));
        } else {
            other_vault_cases(&client, host, &paths, &data, &vault_file, &connected);
        }

        // A change during the owner check, and another between staging the two
        // settings files, both need to survive. No agent is registered until the
        // new snapshot is ready. The interactive queue still answers session.
        fs::write(&target, before).unwrap();
        let id = add();
        let check = client.check("agent_setup");
        let add_foreign = |source: &str, key: &str| {
            if setup == SetupHost::Claude {
                source.replacen('{', &format!("{{\n  \"{key}\": true,"), 1)
            } else {
                format!("{source}\n# {key}\n")
            }
        };
        let changed = add_foreign(before, "changedDuringCheck");
        fs::write(&target, &changed).unwrap();
        fs::write(home.join(".apassy-test-write-armed"), "").unwrap();
        client.finish(&check, "passed");
        let started = home.join(".apassy-test-write-started");
        eventually(|| started.exists().then_some(()));
        assert_eq!(client.ok(json!({"op":"session"}))["state"], "unlocked");
        assert_eq!(client.ok(json!({"op":"agents"}))["agents"], json!([]));
        fs::write(&target, add_foreign(&changed, "changedDuringWrite")).unwrap();
        fs::remove_file(started).unwrap();
        let reconnected = client.setup(&id, "done");
        let edited = fs::read_to_string(&target).unwrap();
        assert!(edited.contains("changedDuringCheck") && edited.contains("changedDuringWrite"));
        assert_eq!(
            fs::read_to_string(backup_path(&target)).unwrap(),
            copy_contents
        );
        assert_eq!(
            fs::read_to_string(backup_path(&hooks)).unwrap(),
            original_hooks
        );
        client.ok(json!({"op":"agent_remove","id":reconnected["agent_id"]}));
        drop(client);

        // Model CLI connections from earlier and later releases. Version is
        // informational. CLI setup has no native host field or sandbox evidence.
        let mut vault = Vault::open(&vault_file).unwrap();
        vault.unlock(PASS).unwrap();
        let (legacy, token) = vault
            .register_agent(match host {
                "t3_code" => "T3 Code",
                "codex" => "Codex",
                _ => "Claude Code",
            })
            .unwrap();
        drop(vault);
        fs::remove_file(paths.connection(setup)).unwrap();
        fs::remove_file(paths.wrapper(setup, "mcp")).unwrap();
        fs::remove_file(paths.wrapper(setup, "hook")).unwrap();
        write::stage_connection(
            &paths,
            setup,
            &paths.program_dir.join("apassy-mcp"),
            &paths.program_dir.join("apassy-hook"),
            &SecretText::new(token.expose().to_owned()),
            Some(&legacy.id.to_string()),
        )
        .unwrap();
        let files = [
            config,
            hooks,
            paths.wrapper(setup, "mcp"),
            paths.wrapper(setup, "hook"),
            paths.connection(setup),
            paths.hook_receipt(setup),
            backup_path(&target),
        ];
        let client = Client::new(&data, Some(&home), root, false);
        client.ok(json!({"op":"vault_open","path":vault_file}));
        client.ok(json!({"op":"unlock","passphrase":PASS}));
        let add = || client.ok(json!({"op":"agent_add","host":host,"name":null}))["setup"].clone();
        let identity = paths.connection(setup);
        let mut connection: Value = serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
        for version in ["0.5.12", "0.5.23", "0.5.24"] {
            connection["version"] = json!(version);
            fs::write(&identity, connection.to_string()).unwrap();
            let before = files.each_ref().map(stamp);
            let list = client.ok(json!({"op":"agents"}));
            assert_eq!(list["agents"][0]["state"], "ready");
            assert_eq!(list["agents"][0]["host"], host);
            assert_eq!(
                client.ok(json!({"op":"agent","id":legacy.id}))["state"],
                "ready"
            );
            assert_eq!(files.each_ref().map(stamp), before);
        }

        // Without a sidecar the numeric ID cannot identify a host. Show Other
        // and leave both legacy wrappers untouched.
        fs::remove_file(&identity).unwrap();
        let stamp_without_identity = || {
            files
                .iter()
                .filter(|path| **path != identity)
                .map(stamp)
                .collect::<Vec<_>>()
        };
        let before = stamp_without_identity();
        let list = client.ok(json!({"op":"agents"}));
        assert_eq!(list["agents"][0]["host"], "other");
        assert_ne!(list["agents"][0]["state"], "ready");
        assert_eq!(stamp_without_identity(), before);
        assert!(!identity.exists());
        // The token in the wrapper names an active agent of this vault.
        let error = client.setup(&add(), "failed")["error"].clone();
        assert_eq!(error["reason"], "already_connected");
        let name = list["agents"][0]["name"].as_str().unwrap();
        assert_eq!(
            error["message"],
            format!(
                "{} is already connected as \u{201c}{name}\u{201d}. Remove that agent first.",
                setup.default_name()
            )
        );
        assert_eq!(stamp_without_identity(), before);

        // After the owner removes that agent of 0.5.23, its token is unknown and the
        // connection has no vault: the owner decides, and Replace connects again.
        // The text does not claim another vault, because the connection names none.
        client.ok(json!({"op":"agent_remove","id":legacy.id}));
        let setup_id = add();
        let error = client.setup(&setup_id, "failed")["error"].clone();
        assert_eq!(error["reason"], "other_vault");
        let name = setup.default_name();
        assert_eq!(
            error["message"],
            format!(
                "{name} is connected with a token that this vault does not know. If you replace the connection, {name} stops using that token."
            )
        );
        assert_eq!(stamp_without_identity(), before);
        let replaced = replace(&client, host);
        let replaced = client.setup(&replaced, "done");
        let connection: Value = serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
        assert_eq!(connection["agent_id"], replaced["agent_id"].to_string());
        assert!(connection["vault_id"].is_string());

        // The token of that agent expires: setup replaces it without a question.
        let later = home.join(".apassy-test-days-later");
        fs::write(&later, "31").unwrap();
        let expired_wrapper = fs::read(paths.wrapper(setup, "mcp")).unwrap();
        let id = add();
        client.finish(&client.check("agent_setup"), "passed");
        let fresh = client.setup(&id, "done");
        fs::remove_file(&later).unwrap();
        assert_ne!(fresh["agent_id"], replaced["agent_id"]);
        let connection: Value = serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
        assert_eq!(connection["agent_id"], fresh["agent_id"].to_string());
        assert_ne!(
            fs::read(paths.wrapper(setup, "mcp")).unwrap(),
            expired_wrapper
        );
        client.ok(json!({"op":"agent_remove","id":replaced["agent_id"]}));
        client.ok(json!({"op":"agent_remove","id":fresh["agent_id"]}));
    }
    invalid_settings_and_rollback(root);
}

fn replace(client: &Client, host: &str) -> Value {
    let setup =
        client.ok(json!({"op":"agent_add","host":host,"name":null,"replace":true}))["setup"]
            .clone();
    client.finish(&client.check("agent_setup"), "passed");
    setup
}

/// Wrappers of another vault: the owner decides, and Replace accepts only the
/// wrappers that the refusal showed.
fn other_vault_cases(
    client: &Client,
    host: &str,
    paths: &apassy::agent_hosts::SetupPaths,
    data: &Path,
    vault_file: &Path,
    connected: &Value,
) {
    use apassy::agent_hosts::SetupHost;

    let setup = if host == "codex" {
        SetupHost::Codex
    } else {
        SetupHost::Claude
    };
    let name = setup.default_name();
    let add = |replace: bool| {
        client.ok(json!({"op":"agent_add","host":host,"name":null,"replace":replace}))["setup"]
            .clone()
    };
    let other_vault = format!(
        "{name} is connected to another vault. If you replace the connection, {name} stops using that vault."
    );
    // An agent of the other vault has the same number as the connected one.
    let other_path = data.join("other.apassy");
    let mut other = Vault::create(&other_path, PASS).unwrap();
    other.unlock(PASS).unwrap();
    let other_agent = loop {
        let (agent, _) = other.register_agent("Different vault").unwrap();
        if json!(agent.id) == connected["agent_id"] {
            break agent;
        }
    };
    drop(other);
    let sidecar = paths.connection(setup);
    let wrapper = paths.wrapper(setup, "mcp");
    let first = [stamp(&sidecar), stamp(&wrapper)];
    client.ok(json!({"op":"vault_open","path":other_path}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(
        client.ok(json!({"op":"agent","id":other_agent.id}))["host"],
        "other"
    );
    // Replace needs a refusal that showed the wrappers.
    assert_eq!(
        client.call(json!({"op":"agent_add","host":host,"name":null,"replace":true}))["error"]["code"],
        "invalid_input"
    );
    let error = client.setup(&add(false), "failed")["error"].clone();
    assert_eq!(error["reason"], "other_vault");
    assert_eq!(error["message"], other_vault);
    assert!(
        !client
            .events
            .try_iter()
            .any(|event| event["type"] == "check")
    );
    assert_eq!([stamp(&sidecar), stamp(&wrapper)], first);

    // The wrapper changes between the question and Replace.
    let original = fs::read(&wrapper).unwrap();
    let changed = String::from_utf8(original.clone()).unwrap().replace(
        "APASSY_AGENT_TOKEN='apassy_agt_",
        "APASSY_AGENT_TOKEN='apassy_agt_x",
    );
    fs::write(&wrapper, &changed).unwrap();
    let error = client.setup(&add(true), "failed")["error"].clone();
    assert_eq!(error["reason"], "config_changed");
    assert!(
        !client
            .events
            .try_iter()
            .any(|event| event["type"] == "check")
    );
    assert_eq!(fs::read_to_string(&wrapper).unwrap(), changed);
    // The refusal was not a question, so Replace has nothing to replace.
    assert_eq!(
        client.call(json!({"op":"agent_add","host":host,"name":null,"replace":true}))["error"]["code"],
        "invalid_input"
    );
    fs::write(&wrapper, &original).unwrap();

    // Connected from vault A, now vault B: Replace with the normal owner check.
    assert_eq!(
        client.setup(&add(false), "failed")["error"]["reason"],
        "other_vault"
    );
    let in_other = client.setup(&replace(client, host), "done");
    let bound: Value = serde_json::from_slice(&fs::read(&sidecar).unwrap()).unwrap();
    assert_eq!(bound["agent_id"], in_other["agent_id"].to_string());
    assert_ne!(fs::read(&wrapper).unwrap(), original);
    // The agent of this vault is active now: no question, a refusal with its name.
    let error = client.setup(&add(false), "failed")["error"].clone();
    assert_eq!(error["reason"], "already_connected");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains(&format!("\u{201c}{name}\u{201d}"))
    );

    // Back in vault A, the same happens in the other direction, also after the
    // agent of vault A is removed.
    client.ok(json!({"op":"vault_open","path":vault_file}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    client.ok(json!({"op":"agent_remove","id":connected["agent_id"]}));
    let error = client.setup(&add(false), "failed")["error"].clone();
    assert_eq!(error["reason"], "other_vault");
    assert_eq!(error["message"], other_vault);
    let back = client.setup(&replace(client, host), "done");
    client.ok(json!({"op":"agent_remove","id":back["agent_id"]}));
}

fn invalid_settings_and_rollback(root: &Path) {
    use apassy::agent_hosts::{SetupHost, SetupPaths};
    use apassy::contracts::CredentialKind;
    use apassy::vault::{Field, SecretValue};

    let home = root.join("failure-cases");
    let data = home.join("vaults");
    fs::create_dir_all(&data).unwrap();
    let paths = SetupPaths::in_home(&home, root.join("bin"));
    let (config, settings) = paths.config_files(SetupHost::Claude);
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let vault_path = data.join("blocked.apassy");
    let mut vault = Vault::create(&vault_path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault
        .add(apassy::vault::ItemDraft {
            title: "Sandbox test".into(),
            kind: CredentialKind::ApiKey,
            notes: "An unrelated credential".into(),
            tags: vec![],
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new("synthetic rollback fixture".into()),
                secret: true,
            }],
        })
        .unwrap();
    drop(vault);

    let client = Client::new(&data, Some(&home), root, false);
    client.ok(json!({"op":"vault_open","path":vault_path}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let add = || client.ok(json!({"op":"agent_add","host":"claude_code"}))["setup"].clone();

    // A script of the owner at the wrapper path is never replaced, also not on request.
    let wrapper = paths.wrapper(SetupHost::Claude, "mcp");
    fs::create_dir_all(wrapper.parent().unwrap()).unwrap();
    fs::write(&wrapper, "#!/bin/sh\nexec my-own-server \"$@\"\n").unwrap();
    let before = stamp(&wrapper);
    let error = client.setup(&add(), "failed")["error"].clone();
    assert_eq!(error["reason"], "wrapper_foreign");
    assert_eq!(
        error["message"],
        "~/.config/apassy/apassy-mcp-claude.sh is not an Apassy file. Move it to another folder, then try again."
    );
    assert_eq!(
        client.call(json!({"op":"agent_add","host":"claude_code","replace":true}))["error"]["code"],
        "invalid_input"
    );
    assert_eq!(stamp(&wrapper), before);
    assert!(!config.exists());
    fs::remove_file(&wrapper).unwrap();

    for target in [settings.parent().unwrap(), &home.join("does-not-exist")] {
        std::os::unix::fs::symlink(target, &config).unwrap();
        assert_eq!(
            client.setup(&add(), "failed")["error"]["reason"],
            "config_read"
        );
        assert_eq!(fs::read_link(&config).unwrap(), target);
        assert!(!backup_path(&config).exists());
        fs::remove_file(&config).unwrap();
    }
    for (path, body, problem) in [
        (&config, r#"{"k":[],"k":{}}"#, "duplicate JSON key"),
        (
            &settings,
            r#"{"nested":[{"k":true,"k":null}]}"#,
            "duplicate JSON key",
        ),
        (
            &config,
            r#"{"foreign":1.1234567890123456789}"#,
            "JSON number",
        ),
        (
            &settings,
            r#"{"foreign":18446744073709551617}"#,
            "JSON number",
        ),
        (&config, r#"{"foreign":1e400}"#, "JSON number"),
    ] {
        fs::write(path, body).unwrap();
        let before = stamp(path);
        let error = client.setup(&add(), "failed")["error"].clone();
        assert_eq!(error["reason"], "json_ambiguous");
        let message = error["message"].as_str().unwrap();
        assert!(
            message.contains(problem)
                && message.contains(path.file_name().unwrap().to_str().unwrap())
        );
        assert_eq!(stamp(path), before);
        assert!(!backup_path(path).exists());
        fs::remove_file(path).unwrap();
    }
    fs::write(&config, " \n ").unwrap();
    fs::write(&settings, "").unwrap();
    let unrelated = home.join("unrelated");
    fs::write(&unrelated, "keep").unwrap();
    let copy = backup_path(&config);
    std::os::unix::fs::symlink(&unrelated, &copy).unwrap();
    let id = client.add("claude_code", "passed");
    assert_eq!(
        client.setup(&id, "failed")["error"]["reason"],
        "config_write"
    );
    assert_eq!(fs::read_link(&copy).unwrap(), unrelated);
    assert_eq!(fs::read_to_string(&unrelated).unwrap(), "keep");
    fs::remove_file(&copy).unwrap();

    let id = client.add("claude_code", "passed");
    assert!(
        client.setup(&id, "failed")["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Sandbox test")
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), " \n ");
    assert_eq!(fs::read_to_string(&settings).unwrap(), "");
    assert!(!copy.exists() && !backup_path(&settings).exists());
    assert!(!paths.connection(SetupHost::Claude).exists());

    let next = data.join("next.apassy");
    drop(Vault::create(&next, PASS).unwrap());
    client.ok(json!({"op":"vault_open","path":next}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    fs::write(&config, r#"{"updatedAheadOfSetup":true}"#).unwrap();
    let id = client.add("claude_code", "passed");
    client.setup(&id, "done");
    assert_eq!(
        fs::read_to_string(&copy).unwrap(),
        r#"{"updatedAheadOfSetup":true}"#
    );
    assert_eq!(fs::read_to_string(backup_path(&settings)).unwrap(), "");

    let (_, hooks) = paths.config_files(SetupHost::Codex);
    fs::create_dir_all(hooks.parent().unwrap()).unwrap();
    fs::write(&hooks, " \n").unwrap();
    let id = client.add("codex", "passed");
    client.setup(&id, "done");
    assert_eq!(fs::read_to_string(backup_path(&hooks)).unwrap(), " \n");
}

fn stamp(path: &PathBuf) -> (SystemTime, String) {
    (
        fs::metadata(path).unwrap().modified().unwrap(),
        apassy::companion::crypto::sha256_hex(&fs::read(path).unwrap()),
    )
}

fn permissions(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn backup_path(path: &Path) -> PathBuf {
    let mut copy = path.as_os_str().to_os_string();
    copy.push(".before-apassy");
    copy.into()
}

#[test]
fn real_host_home_with_a_data_directory_is_refused_at_the_ffi() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let config = CString::new(
        json!({
            "data_dir":dir.path(),"real_host_home":true,"start_broker":false,"log_decisions":false
        })
        .to_string(),
    )
    .unwrap();
    // SAFETY: config is NUL-terminated. No callback state is passed.
    let handle = unsafe { apassy_mac_new(config.as_ptr(), None, None, std::ptr::null_mut()) };
    assert!(handle.is_null());
}
