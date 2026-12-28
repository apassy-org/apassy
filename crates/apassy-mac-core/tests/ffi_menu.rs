// Measurement only: a changed source file.
#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use apassy::agent::client::{self, SendOptions};
use apassy::agent::wire::{Action, WireResponse};
use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
use apassy::contracts::CredentialKind;
use apassy::owner::owner_store::ENDED_BY_SWITCH;
use apassy::vault::{
    ActivityDecision, AgentToken, DecidedBy, DecisionEntry, Declaration, Environment, ExecMode,
    Field, ItemDraft, LoggedDecision, RequestSource, Reversibility, RiskLevel, Scope, SecretValue,
    Vault,
};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

const PASS: &str = "synthetic vault passphrase";
const SECRET: &str = "synthetic-menu-test-token";
const WAIT: Duration = Duration::from_secs(8);

// The basic FFI client and broker fixture also support ffi_questions.rs. Keep
// this copy local until those helpers move into tests/common.
unsafe extern "C" fn event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Client keeps the sender alive through free. Sender supports worker threads.
    let send = unsafe { &*context.cast::<Sender<Value>>() };
    // SAFETY: Rust supplies a NUL-terminated string valid through the callback.
    let bytes = unsafe { CStr::from_ptr(event) }.to_bytes();
    if let Ok(value) = serde_json::from_slice(bytes) {
        let _ = send.send(value);
    }
}

struct Client {
    mac: *mut ApassyMac,
    _sender: Box<Sender<Value>>,
    events: Receiver<Value>,
}

impl Client {
    fn new(dir: &Path, start_broker: bool) -> Self {
        let config = CString::new(
            json!({
                "data_dir": dir, "host_home": dir, "start_broker": start_broker, "log_decisions": false,
            })
            .to_string(),
        )
        .unwrap();
        let (send, events) = mpsc::channel();
        let mut sender = Box::new(send);
        // SAFETY: config lives through new. The sender lives through free.
        let mac = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(event),
                None,
                ptr::from_mut(&mut *sender).cast(),
            )
        };
        assert!(!mac.is_null());
        Self {
            mac,
            _sender: sender,
            events,
        }
    }

    fn call_raw(&self, request: &str) -> Value {
        let request = CString::new(request).unwrap();
        // SAFETY: this test owns a live handle and a NUL-terminated request.
        let reply = unsafe { apassy_mac_call(self.mac, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: reply is a NUL-terminated string owned by this test through free.
        let data = unsafe { CStr::from_ptr(reply) }.to_bytes().to_vec();
        // SAFETY: this test owns the reply and has finished reading it.
        unsafe { apassy_mac_free_string(reply) };
        assert!(
            !data
                .windows(SECRET.len())
                .any(|part| part == SECRET.as_bytes())
        );
        serde_json::from_slice(&data).unwrap()
    }

    fn call(&self, request: &Value) -> Value {
        self.call_raw(&request.to_string())
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(&request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn wait_for_topic(&self, topic: &str, deadline: Instant) {
        loop {
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|_| panic!("expected {topic} topic"));
            assert!(!event.to_string().contains(SECRET));
            if event["topics"]
                .as_array()
                .is_some_and(|topics| topics.iter().any(|value| value == topic))
            {
                return;
            }
        }
    }

    fn questions(&self) -> Value {
        self.ok(json!({"op":"questions"}))
    }

    fn question(&self) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let snapshot = self.questions();
            if let Some(question) = snapshot["questions"].get(0) {
                assert_eq!(snapshot["questions"].as_array().unwrap().len(), 1);
                return question.clone();
            }
            self.wait_for_topic("questions", deadline);
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and has ended every call.
        unsafe { apassy_mac_free(self.mac) };
    }
}

fn test_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap()
}

fn add_key(vault: &mut Vault, title: &str) -> u64 {
    vault
        .add(ItemDraft {
            title: title.into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new(SECRET.into()),
                secret: true,
            }],
        })
        .unwrap()
        .id
}

struct Fixture {
    client: Client,
    dir: tempfile::TempDir,
    original: PathBuf,
    project: PathBuf,
    token: AgentToken,
    item: u64,
}

impl Fixture {
    fn new() -> Self {
        let dir = test_directory();
        BouncerSettings {
            start: StartMode::Off,
            ..BouncerSettings::default()
        }
        .save(&dir.path().join(SETTINGS_FILE))
        .unwrap();
        let original = dir.path().join("Personal.vault");
        let project = dir.path().canonicalize().unwrap().join("project");
        std::fs::create_dir(&project).unwrap();
        let mut vault = Vault::create(&original, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let item = add_key(&mut vault, "Test key");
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
        let (agent, token) = vault.register_agent("Test agent").unwrap();
        vault
            .set_exec_grant(agent.id, item, project.to_str().unwrap(), ExecMode::Ask)
            .unwrap();
        drop(vault);

        let client = Client::new(dir.path(), true);
        client.ok(json!({"op":"vault_open","path":original}));
        client.ok(json!({"op":"unlock","passphrase":PASS}));
        assert_eq!(client.questions()["broker"], true);
        client.wait_for_topic("session", Instant::now() + WAIT);
        Self {
            client,
            dir,
            original,
            project,
            token,
            item,
        }
    }

    fn run(&self) -> JoinHandle<std::io::Result<WireResponse>> {
        let socket = self.dir.path().join("broker.sock");
        let token = zeroize::Zeroizing::new(self.token.expose().to_owned());
        let item = self.item;
        let cwd = self.project.display().to_string();
        thread::spawn(move || {
            client::send_with(
                &socket,
                &token,
                Action::Run {
                    access_request_id: None,
                    codes: Default::default(),
                    items: vec![item],
                    command: vec!["/bin/echo".into(), "ok".into()],
                    cwd,
                    purpose: "Print a test value.".into(),
                    path: Some("/usr/bin:/bin".into()),
                    user_request: Some("Print a test value.".into()),
                },
                SendOptions {
                    timeout: Some(WAIT),
                    ..SendOptions::default()
                },
            )
        })
    }

    fn switch(&self) {
        let other = self.dir.path().join("Other.vault");
        drop(Vault::create(&other, PASS).unwrap());
        self.client.events.try_iter().for_each(drop);
        let result = self.client.ok(json!({"op":"vault_open","path":other}));
        assert_eq!(result["vault"]["name"], "Other");
        assert_eq!(result["state"], "locked");
        self.client.wait_for_topic("session", Instant::now() + WAIT);
        let questions = self.client.questions();
        assert_eq!(questions["questions"], json!([]));
        assert_eq!(questions["closed"], json!([]));
    }
}

fn fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/menu.json"
    ))
    .unwrap()
}

#[test]
fn menu_counts_only_active_credentials_when_unlocked() {
    let dir = test_directory();
    let path = dir.path().join("Personal.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    add_key(&mut vault, "Active key");
    let archived = add_key(&mut vault, "Archived key");
    vault.set_archived(archived, true).unwrap();
    drop(vault);

    let client = Client::new(dir.path(), false);
    let cases = fixtures();
    let check = |name| {
        let fixture: &Value = &cases[name];
        assert_eq!(
            client.call(&fixture["request"]),
            fixture["response"],
            "{name}"
        );
    };
    check("menu_no_vault");
    client.ok(json!({"op":"vault_open","path":path}));
    check("menu_locked");
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    check("menu_unlocked");
}

#[test]
fn today_uses_the_timestamp_and_returns_at_most_five_decisions() {
    let dir = test_directory();
    let path = dir.path().join("Personal.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let active = add_key(&mut vault, "Active key");
    let (agent, _) = vault.register_agent("Test agent").unwrap();
    let since = 1764802800;
    let mut entry = DecisionEntry {
        at: since,
        agent_id: agent.id,
        agent_name: agent.name,
        project_dir: String::new(),
        cwd_rel: String::new(),
        items: vec![active],
        user_request: String::new(),
        user_request_source: RequestSource::Host,
        command: Vec::new(),
        purpose: String::new(),
        env_names: Vec::new(),
        declarations: Vec::new(),
        rule_flags: Vec::new(),
        known_safe: false,
        model_facts: Vec::new(),
        pattern: String::new(),
        grant_asks: false,
        asked: false,
        decision: LoggedDecision::Allow,
        decided_by: DecidedBy::Rule,
        remembered: false,
        policy: String::new(),
        note: String::new(),
        instruction: String::new(),
    };
    vault.record_decision(&entry).unwrap();
    for offset in [-2, -1, -7, -3, -6, -5, -4] {
        entry.at = since.checked_add_signed(offset).unwrap();
        vault.record_decision(&entry).unwrap();
    }
    drop(vault);
    let client = Client::new(dir.path(), false);
    let fixtures = fixtures();
    let check = |name| {
        let fixture: &Value = &fixtures[name];
        assert_eq!(
            client.call(&fixture["request"]),
            fixture["response"],
            "{name}"
        );
    };
    client.ok(json!({"op":"vault_open","path":path}));
    check("menu_locked");
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    check("menu_today");

    let today = client.ok(json!({"op":"menu","since":since - 7}));
    let times: Vec<_> = today["today"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["at"].as_u64().unwrap())
        .collect();
    assert_eq!(times, [0, 1, 2, 3, 4].map(|offset| since - offset));
    let today = client.ok(json!({"op":"menu","since":since - 1}));
    assert_eq!(today["today"].as_array().unwrap().len(), 2);
}

#[test]
fn quick_search_returns_only_active_metadata() {
    let dir = test_directory();
    let path = dir.path().join("Personal.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let key = add_key(&mut vault, "Production key");
    vault.set_env_binding(key, "TEST_KEY", "token").unwrap();
    vault
        .set_declaration_environment(key, Environment::Production)
        .unwrap();
    let archived = add_key(&mut vault, "Archived key");
    vault.set_archived(archived, true).unwrap();
    for (title, username, hidden) in [
        ("Public login", "test@example.test", false),
        ("Hidden username login", SECRET, true),
    ] {
        vault
            .add(ItemDraft {
                title: title.into(),
                kind: CredentialKind::Login,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![
                    Field {
                        name: "username".into(),
                        value: SecretValue::new(username.into()),
                        secret: hidden,
                    },
                    Field {
                        name: "password".into(),
                        value: SecretValue::new(SECRET.into()),
                        secret: true,
                    },
                ],
            })
            .unwrap();
    }
    drop(vault);

    let client = Client::new(dir.path(), false);
    let cases = fixtures();
    let case = &cases["quick_search_production"];
    assert_eq!(client.call(&case["request"])["error"]["code"], "no_vault");
    client.ok(json!({"op":"vault_open","path":path}));
    assert_eq!(client.call(&case["request"])["error"]["code"], "locked");
    client.ok(json!({"op":"unlock","passphrase":PASS}));

    let mut reply = client.call(&case["request"]);
    let session = reply["result"]["session"].as_str().unwrap();
    assert_eq!(session.len(), 64);
    reply["result"]["session"] = json!("synthetic-session");
    assert_eq!(reply, case["response"]);

    let results = client.ok(json!({"op":"quick_search","query":""}));
    let rows = results["results"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1]["username"], "test@example.test");
    assert_eq!(rows[1]["copy_label"], "Copy Password");
    assert_eq!(rows[2]["username"], Value::Null);

    for request in [
        json!({"op":"quick_search","query":"","limit":0}),
        json!({"op":"quick_search","query":"","limit":21}),
        json!({"op":"quick_search","query":"","limit":null}),
        json!({"op":"quick_search","query":"","passphrase":"synthetic-only"}),
    ] {
        assert_eq!(client.call(&request)["error"]["code"], "invalid_input");
    }
}

#[test]
fn quick_search_offers_no_copy_and_no_variable_for_a_file() {
    let dir = test_directory();
    let path = dir.path().join("Personal.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    for (title, service) in [("A file", "File"), ("B other", "Files")] {
        let field = |name: &str, value: &str, secret| Field {
            name: name.into(),
            value: SecretValue::new(value.into()),
            secret,
        };
        vault
            .add(ItemDraft {
                title: title.into(),
                kind: CredentialKind::Custom,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![
                    field("service", service, false),
                    field("file_data", "c3ludGhldGlj", true),
                ],
            })
            .unwrap();
    }
    drop(vault);

    let client = Client::new(dir.path(), false);
    client.ok(json!({"op":"vault_open","path":path}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let results = client.ok(json!({"op":"quick_search","query":""}));
    let row = |name: &str| {
        results["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == name)
            .unwrap()
    };
    let file = row("A file");
    assert!(file.get("copy_label").is_none());
    assert_eq!(file["variable"], Value::Null);
    assert_eq!(row("B other")["copy_label"], "Copy Secret");
    assert!(!results.to_string().contains("c3ludGhldGlj"));
}

#[test]
fn switching_an_unlocked_vault_ends_the_question_and_clears_closed_history() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let first = fixture.run();
    let question = client.question();
    client.ok(
        json!({"op":"question_answer","id":question["id"],"view":question["view"],"answer":"deny"}),
    );
    assert!(!first.join().unwrap().unwrap().ok);
    assert_eq!(client.questions()["closed"][0]["id"], question["id"]);

    let waiting = fixture.run();
    let next = client.question();
    assert_ne!(next["id"], question["id"]);
    fixture.switch();
    assert!(!waiting.join().unwrap().unwrap().ok);

    let mut original = Vault::open(&fixture.original).unwrap();
    original.unlock(PASS).unwrap();
    assert_eq!(original.waiting_count().unwrap(), 0);
    let activity = original.recent_activity(20).unwrap();
    assert_eq!(
        activity
            .iter()
            .filter(|row| {
                row.decision == ActivityDecision::Deny && row.reason.starts_with(ENDED_BY_SWITCH)
            })
            .count(),
        1,
        "{activity:?}"
    );
}

#[test]
fn switching_a_locked_vault_ends_the_wait_for_unlock() {
    let fixture = Fixture::new();
    fixture.client.ok(json!({"op":"lock"}));
    let waiting = fixture.run();
    assert_eq!(fixture.client.question()["waiting_for_unlock"], true);
    assert!(!waiting.is_finished());

    fixture.switch();
    let reply = waiting
        .join()
        .unwrap()
        .expect("switch must send the waiting broker client a refusal");
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, "approval_invalidated");
}

#[test]
fn menu_rejects_bad_json_and_extra_fields() {
    let dir = test_directory();
    let client = Client::new(dir.path(), false);
    for request in [
        r#"{"op":"menu""#,
        r#"{"op":"menu"}"#,
        r#"{"op":"menu","since":-1}"#,
        r#"{"op":"menu","since":0,"passphrase":"synthetic-only"}"#,
    ] {
        assert_eq!(client.call_raw(request)["error"]["code"], "invalid_input");
    }
}

#[test]
fn panel_presence_matches_contract_fixtures() {
    let dir = test_directory();
    let client = Client::new(dir.path(), false);
    let cases = fixtures();
    for state in [
        "shown",
        "hidden",
        "later",
        "screen_locked",
        "screen_unlocked",
    ] {
        let fixture = &cases[format!("panel_presence_{state}")];
        assert_eq!(
            client.call(&fixture["request"]),
            fixture["response"],
            "{state}"
        );
    }
}

#[test]
fn panel_presence_rejects_invalid_requests() {
    let dir = test_directory();
    let client = Client::new(dir.path(), false);
    for request in [
        r#"{"op":"panel_presence"}"#,
        r#"{"op":"panel_presence","state":"unknown"}"#,
        r#"{"op":"panel_presence","state":"shown","extra":true}"#,
    ] {
        assert_eq!(client.call_raw(request)["error"]["code"], "invalid_input");
    }
}
