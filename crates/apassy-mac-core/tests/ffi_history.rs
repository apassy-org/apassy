#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::Permissions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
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

const PASS: &str = "synthetic vault passphrase";
const SECRET: &str = "synthetic-history-test-token";
const WAIT: Duration = Duration::from_secs(8);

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
    fn new(dir: &Path) -> Self {
        let config = CString::new(
            json!({
                "data_dir": dir,
                "host_home": dir,
                "start_broker": true,
                "log_decisions": false,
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
                Some(event),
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

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: this test owns a live handle and a NUL-terminated request.
        let reply = unsafe { apassy_mac_call(self.mac, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: reply is a NUL-terminated string owned by this test through free.
        let data = unsafe { CStr::from_ptr(reply) }.to_bytes();
        let parsed = serde_json::from_slice(data).unwrap();
        assert!(
            !data
                .windows(SECRET.len())
                .any(|part| part == SECRET.as_bytes())
        );
        // SAFETY: this test owns the reply and has finished reading it.
        unsafe { apassy_mac_free_string(reply) };
        parsed
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn next_event(&self, matches: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("expected event");
            assert!(!event.to_string().contains(SECRET));
            if matches(&event) {
                return event;
            }
        }
    }

    fn check(&self) -> Value {
        self.next_event(|event| event["type"] == "check")
    }

    fn finish(&self, check: &Value, outcome: &str) -> Value {
        self.call(json!({"op":"owner_check_finish","check_id":check["check_id"],"outcome":outcome}))
    }

    fn questions(&self) -> Value {
        self.ok(json!({"op":"questions"}))
    }

    fn question(&self) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            self.next_event(|event| {
                event["topics"]
                    .as_array()
                    .is_some_and(|topics| topics.contains(&json!("questions")))
            });
            let snapshot = self.questions();
            if !snapshot["questions"].as_array().unwrap().is_empty() {
                assert_eq!(snapshot["questions"].as_array().unwrap().len(), 1);
                return snapshot["questions"][0].clone();
            }
            assert!(Instant::now() < deadline, "{snapshot}");
        }
    }

    fn history(&self) -> Value {
        self.ok(json!({"op":"history","pages":1,"filter":"all"}))
    }

    fn detail(&self, id: &Value) -> Value {
        self.ok(json!({"op":"history_entry","id":id}))
    }

    fn attempt(&self, status: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let history = self.history();
            if history["attempt"]["state"] == status {
                return history["attempt"].clone();
            }
            assert!(Instant::now() < deadline, "{history}");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and has ended every call.
        unsafe { apassy_mac_free(self.mac) };
    }
}

struct Fixture {
    client: Client,
    _dir: tempfile::TempDir,
    _bouncer: Bouncer,
    socket: PathBuf,
    project: PathBuf,
    token: apassy::vault::AgentToken,
    item: u64,
    agent: u64,
}

impl Fixture {
    fn new(always_ask: bool) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let bouncer = Bouncer::new();
        BouncerSettings {
            start: StartMode::External,
            url: Some(format!("http://{}", bouncer.address)),
            ..BouncerSettings::default()
        }
        .save(&dir.path().join(SETTINGS_FILE))
        .unwrap();
        let path = dir.path().join("test.apassy");
        let project = dir.path().canonicalize().unwrap().join("project");
        std::fs::create_dir(&project).unwrap();
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Test key".to_owned(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".to_owned(),
                    value: SecretValue::new(SECRET.to_owned()),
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
        let (agent, token) = vault.register_agent("Test agent").unwrap();
        vault
            .set_exec_grant(agent.id, item, project.to_str().unwrap(), ExecMode::Ask)
            .unwrap();
        vault.set_always_ask(item, always_ask).unwrap();
        drop(vault);

        let client = Client::new(dir.path());
        client.ok(json!({"op":"vault_open","path":path}));
        client.ok(json!({"op":"unlock","passphrase":PASS}));
        let socket = dir.path().join("broker.sock");
        assert_eq!(client.questions()["broker"], true);
        Self {
            client,
            _dir: dir,
            _bouncer: bouncer,
            socket,
            project,
            token,
            item,
            agent: agent.id,
        }
    }

    fn run(&self) -> JoinHandle<std::io::Result<WireResponse>> {
        let socket = self.socket.clone();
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
}

fn answer(question: &Value, answer: &str, automatic: bool) -> Value {
    json!({"op":"question_answer","id":question["id"],"view":question["view"],"answer":answer,"auto":automatic})
}

// The model is ready but cannot decide the run. The broker asks the owner and
// can use a remembered answer on the next run without requesting inference.
struct Bouncer {
    address: SocketAddr,
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl Bouncer {
    fn new() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = mpsc::channel();
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopped.try_recv().is_ok() {
                    break;
                }
                if let Ok(stream) = stream {
                    let _ = Self::respond(stream);
                }
            }
        });
        Self {
            address,
            stop,
            worker: Some(worker),
        }
    }

    fn respond(mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_read_timeout(Some(WAIT))?;
        stream.set_write_timeout(Some(WAIT))?;
        let mut reader = BufReader::new(&mut stream);
        let mut request_line = String::new();
        reader.read_line(&mut request_line)?;
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body)?;
        let request: Value = serde_json::from_slice(&body).unwrap_or_default();
        let (status, response) = if request_line.starts_with("GET /health ") {
            ("200 OK", r#"{"status":"ok"}"#)
        } else if request["questions"].get("ready").is_some() {
            (
                "200 OK",
                r#"{"model":"test-bouncer","answers":{"ready":{"type":"noul","noul":0.5}}}"#,
            )
        } else {
            ("503 Service Unavailable", "{}")
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
            response.len()
        )
    }
}

impl Drop for Bouncer {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        let _ = TcpStream::connect(self.address);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn act(detail: &Value, button: &str) -> Value {
    json!({"op":"history_act","id":detail["id"],"view":detail["view"],"button":button})
}

fn buttons(detail: &Value) -> impl Iterator<Item = &Value> {
    detail["next"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|row| row["buttons"].as_array().unwrap())
}

fn allow_once(fixture: &Fixture) -> Value {
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    client.ok(answer(&question, "once", false));
    let check = client.check();
    assert_eq!(check["subject"], "question");
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    assert!(run.join().unwrap().unwrap().ok);
    let list = client.history();
    let entry = &list["entries"][0];
    assert_eq!(entry["outcome"], "allowed_by_you");
    client.detail(&entry["id"])
}

#[test]
fn history_saves_and_removes_the_answer_offered_by_a_real_run() {
    let fixture = Fixture::new(false);
    let client = &fixture.client;
    let detail = allow_once(&fixture);
    assert!(buttons(&detail).any(|button| button["id"] == "allow"));

    let golden: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/history.json"
    ))
    .unwrap();
    let list = client.history();
    assert_shape(
        &list["entries"][0],
        &golden["history"]["response"]["result"]["entries"][0],
        "entry",
    );
    assert_shape(
        &list["stamp"],
        &golden["history"]["response"]["result"]["stamp"],
        "stamp",
    );
    let mut facts = golden["asked"]["response"]["result"]["facts"].clone();
    facts["hosts"] = json!([]);
    assert_shape(&detail["facts"], &facts, "facts");
    let by_agent = |agent_id| {
        client.ok(json!({
            "op":"history", "pages":1, "filter":"all", "agent_id":agent_id
        }))
    };
    assert_eq!(by_agent(fixture.agent)["entries"], list["entries"]);
    assert_eq!(by_agent(fixture.agent + 1)["entries"], json!([]));
    let unchanged =
        client.ok(json!({"op":"history","pages":1,"filter":"all","stamp":list["stamp"]}));
    assert_eq!(unchanged["unchanged"], true);
    assert_shape(
        &unchanged,
        &golden["history_unchanged"]["response"]["result"],
        "unchanged",
    );
    assert_eq!(
        client.call(json!({"op":"history","pages":0,"filter":"all"}))["error"]["code"],
        "invalid_input"
    );
    assert_eq!(
        client.call(json!({"op":"history","pages":11,"filter":"all"}))["error"]["code"],
        "invalid_input"
    );
    assert_eq!(
        client.call(json!({"op":"history","pages":1,"filter":"all","unknown":true}))["error"]["code"],
        "invalid_input"
    );

    let mut stale = act(&detail, "allow");
    stale["view"] = json!("stale");
    assert_eq!(client.call(stale)["error"]["code"], "changed");
    assert_eq!(
        client.call(act(&detail, "forget"))["error"]["code"],
        "not_offered"
    );

    let run = fixture.run();
    let waiting = client.question();
    client.ok(answer(&waiting, "once", false));
    let other = client.check();
    assert_eq!(client.call(act(&detail, "allow"))["error"]["code"], "busy");
    assert_eq!(client.finish(&other, "cancelled")["ok"], true);
    client.attempt_question_failure();
    client.ok(answer(&waiting, "deny", false));
    assert!(!run.join().unwrap().unwrap().ok);
    let denied = client.history()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["outcome"] == "denied_by_you")
        .unwrap()
        .clone();
    assert!(buttons(&client.detail(&denied["id"])).all(|button| button["loosens"] == false));

    let checking = client.ok(act(&detail, "allow"));
    assert_shape(
        &checking,
        &golden["history_checking"]["response"]["result"],
        "checking",
    );
    let check = client.check();
    assert_shape(&check, &golden["check"]["callback"], "owner check");
    assert_eq!(check["subject"], "history");
    assert_eq!(check["attempt"], checking["attempt"]);
    assert_eq!(check["item"], fixture.item);
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    let result = client.attempt("success");
    assert_eq!(result["message"], "Saved. Safety rules can still ask.");
    assert_shape(
        &result,
        &golden["history_success"]["response"]["result"]["attempt"],
        "attempt",
    );

    let detail = client.detail(&detail["id"]);
    assert!(
        detail["next"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["text"].as_str().unwrap().starts_with("Rule: "))
    );
    let removed = client.ok(act(&detail, "remove_answer"));
    assert_shape(
        &removed,
        &golden["history_done"]["response"]["result"],
        "done",
    );

    let detail = client.detail(&detail["id"]);
    assert_eq!(client.ok(act(&detail, "always_ask"))["state"], "done");
    let detail = client.detail(&detail["id"]);
    assert_eq!(
        client.ok(act(&detail, "remove_exception"))["state"],
        "checking"
    );
    let check = client.check();
    assert_eq!(check["subject"], "history");
    assert_eq!(client.finish(&check, "cancelled")["ok"], true);
    client.attempt("failed");
    let detail = client.detail(&detail["id"]);
    assert!(buttons(&detail).any(|button| button["id"] == "remove_exception"));
    let other = fixture.run();
    let waiting = client.question();
    client.ok(answer(&waiting, "deny", false));
    assert!(!other.join().unwrap().unwrap().ok);
}

#[test]
fn locking_cancels_the_history_check_and_turn_off_can_be_retried() {
    let fixture = Fixture::new(true);
    let client = &fixture.client;
    let detail = allow_once(&fixture);
    client.ok(act(&detail, "turn_off"));
    let check = client.check();
    client.ok(json!({"op":"lock"}));
    let cancelled = client.next_event(|event| event["type"] == "cancel");
    assert_eq!(cancelled["check_id"], check["check_id"]);
    assert_eq!(
        client.call(json!({"op":"history","pages":1,"filter":"all"}))["error"]["code"],
        "locked"
    );
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(client.attempt("failed")["message"], "The vault is locked.");

    let detail = client.detail(&detail["id"]);
    client.ok(act(&detail, "turn_off"));
    let check = client.check();
    assert_eq!(check["subject"], "history");
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    client.attempt("success");
    let detail = client.detail(&detail["id"]);
    assert!(buttons(&detail).all(|button| button["id"] != "turn_off"));
    assert_eq!(client.ok(act(&detail, "never"))["state"], "done");
    assert!(
        buttons(&client.detail(&detail["id"])).any(|button| button["id"] == "remove_exception")
    );
}

impl Client {
    fn attempt_question_failure(&self) {
        let deadline = Instant::now() + WAIT;
        while self.questions()["attempt"]["state"] != "failed" {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }
}
