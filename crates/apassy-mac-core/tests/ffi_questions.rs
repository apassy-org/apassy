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
use apassy::agent::wire::{Action, RequestFieldKind, RequestFieldSpec, WireResponse};
use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
use apassy::contracts::CredentialKind;
use apassy::vault::answers::AnswerExpiry;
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
const SECRET: &str = "synthetic-question-test-token";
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
            json!({"data_dir": dir, "start_broker": true, "log_decisions": false}).to_string(),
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

    fn attempt(&self, state: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let snapshot = self.questions();
            if snapshot["attempt"]["state"] == state {
                return snapshot;
            }
            assert!(Instant::now() < deadline, "{snapshot}");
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
    dir: tempfile::TempDir,
    socket: PathBuf,
    project: PathBuf,
    token: apassy::vault::AgentToken,
    item: u64,
}

impl Fixture {
    fn new() -> Self {
        Self::with_bouncer(None)
    }

    fn with_bouncer(bouncer: Option<SocketAddr>) -> Self {
        Self::configured(bouncer, |_, _, _| {})
    }

    fn configured(
        bouncer: Option<SocketAddr>,
        configure: impl FnOnce(&mut Vault, u64, u64),
    ) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        BouncerSettings {
            start: if bouncer.is_some() {
                StartMode::External
            } else {
                StartMode::Off
            },
            url: bouncer.map(|address| format!("http://{address}")),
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
        configure(&mut vault, agent.id, item);
        drop(vault);

        let client = Client::new(dir.path());
        client.ok(json!({"op":"vault_open","path":path}));
        client.ok(json!({"op":"unlock","passphrase":PASS}));
        let socket = dir.path().join("broker.sock");
        assert_eq!(client.questions()["broker"], true);
        Self {
            client,
            dir,
            socket,
            project,
            token,
            item,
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

fn s2_fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/s2.json"
    ))
    .unwrap()
}

fn check_fixture(client: &Client, name: &str, adapt: impl FnOnce(&mut Value)) -> Value {
    let fixtures = s2_fixtures();
    let example = &fixtures[name];
    if let Some(expected) = example.get("callback") {
        let event = client.next_event(|event| event["type"] == expected["type"]);
        assert_shape(&event, expected, name);
        return event;
    }
    let mut request = example["request"].clone();
    adapt(&mut request);
    let reply = client.call(request);
    assert_eq!(reply["ok"], example["response"]["ok"], "{name}: {reply}");
    if reply["ok"] == false {
        assert_eq!(reply["error"]["code"], example["response"]["error"]["code"]);
    }
    assert_shape(&reply, &example["response"], name);
    reply
}

fn show(request: &mut Value, question: &Value) {
    request["id"] = question["id"].clone();
    request["view"] = question["view"].clone();
}

#[test]
fn locked_run_waits_then_uses_the_normal_question() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    client.ok(json!({"op":"lock"}));
    let run = fixture.run();
    let waiting = client.question();
    let result = check_fixture(client, "questions_waiting_for_unlock", |_| {});
    assert_eq!(result["result"]["vault"], "locked");
    assert_eq!(waiting["waiting_for_unlock"], true);
    assert_eq!(waiting["credentials"], json!([]));
    assert_eq!(waiting["agent"], "Unverified agent");
    assert_eq!(waiting["command"], "");
    assert_eq!(waiting["action"], "");
    assert_eq!(waiting["answers"]["once"], false);
    assert!(!run.is_finished());
    assert_eq!(
        client.call(answer(&waiting, "once", false))["error"]["code"],
        "locked"
    );

    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let question = client.question();
    assert_eq!(question["waiting_for_unlock"], false);
    assert_eq!(question["agent"], "Test agent");
    assert_eq!(question["credentials"], json!(["Test key"]));
    client.ok(answer(&question, "once", false));
    let check = client.check();
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    let done = run.join().unwrap().unwrap();
    assert!(done.ok, "{done:?}");
    assert_eq!(done.result.unwrap()["stdout"], "ok\n");
}

#[test]
fn shared_s2_fixtures_match_a_real_broker_answer() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    check_fixture(client, "questions", |_| {});
    check_fixture(client, "question_later", |_| {});
    check_fixture(client, "changed", |request| {
        request["id"] = question["id"].clone()
    });
    let response = check_fixture(client, "question_answer", |request| {
        show(request, &question)
    });
    let check = check_fixture(client, "check", |_| {});
    assert_eq!(check["attempt"], response["result"]["attempt"]);
    assert_eq!(check["question"], question["id"]);
    assert_eq!(check["method"], "touch_id");
    assert_eq!(check["title"], "Allow once");
    assert_eq!(check["fresh"], true);
    assert_eq!(
        client.call(answer(&question, "once", false))["error"]["code"],
        "busy"
    );
    check_fixture(client, "stale_check_id", |_| {});
    check_fixture(client, "owner_check_finish", |request| {
        request["check_id"] = check["check_id"].clone()
    });
    assert_eq!(
        client.finish(&check, "passed")["error"]["code"],
        "not_found"
    );

    let done = run.join().unwrap().unwrap();
    assert!(done.ok, "{done:?}");
    assert_eq!(done.result.unwrap()["stdout"], "ok\n");
    let snapshot = client.attempt("success");
    assert_eq!(
        client.call(answer(&question, "once", false))["error"]["code"],
        "not_waiting"
    );
    assert_eq!(snapshot["closed"][0]["kind"], "answered_here");
    assert_eq!(snapshot["closed"][0]["outcome"], "allowed");
    assert_eq!(snapshot["closed"][0]["agent"], "Test agent");
    assert_eq!(snapshot["closed"][0]["id"], question["id"]);
    assert_shape(
        &json!({"ok":true,"result":snapshot}),
        &s2_fixtures()["questions_closed"]["response"],
        "questions_closed",
    );
}

#[test]
fn explicit_deny_cancels_the_automatic_check() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    client.ok(answer(&question, "once", true));
    let check = client.check();
    assert_eq!(
        client.call(answer(&question, "once", true))["error"]["code"],
        "not_offered"
    );
    let denied = check_fixture(client, "question_deny", |request| show(request, &question));
    assert_eq!(denied["result"], json!({"state":"done","outcome":"denied"}));
    let cancelled = client.next_event(|event| event["type"] == "cancel");
    assert_eq!(cancelled["check_id"], check["check_id"]);
    assert_eq!(
        client.finish(&check, "passed")["error"]["code"],
        "not_found"
    );
    assert_eq!(
        run.join().unwrap().unwrap().error.unwrap().code,
        "approval_denied"
    );
    assert_eq!(client.questions()["closed"][0]["outcome"], "denied");
}

#[test]
fn automatic_check_cancel_or_failure_leaves_the_question_waiting() {
    for outcome in ["cancelled", "failed"] {
        let fixture = Fixture::new();
        let client = &fixture.client;
        let run = fixture.run();
        let question = client.question();
        client.ok(answer(&question, "once", true));
        let check = client.check();
        assert_eq!(client.finish(&check, outcome)["ok"], true);
        let snapshot = client.attempt("failed");
        assert_eq!(snapshot["questions"][0]["id"], question["id"]);
        assert_eq!(snapshot["closed"], json!([]));
        assert!(
            client
                .events
                .try_iter()
                .all(|event| event["type"] != "check")
        );
        assert_eq!(
            client.call(answer(&question, "once", true))["error"]["code"],
            "not_offered"
        );
        client.ok(answer(&question, "deny", false));
        assert_eq!(
            run.join().unwrap().unwrap().error.unwrap().code,
            "approval_denied"
        );
    }
}

#[test]
fn rust_checks_the_passphrase_and_retries() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    client.ok(answer(&question, "once", false));
    let mut check = client.check();
    for _ in 0..2 {
        assert_eq!(client.finish(&check, "failed")["ok"], true);
        let retry = client.check();
        assert_ne!(retry["check_id"], check["check_id"]);
        assert_eq!(retry["error"], "touch_id_failed");
        assert_eq!(retry["method"], "touch_id");
        check = retry;
    }
    assert_eq!(client.finish(&check, "failed")["ok"], true);
    let passphrase = check_fixture(client, "check_passphrase", |_| {});
    assert_ne!(passphrase["check_id"], check["check_id"]);
    assert_eq!(passphrase["method"], "passphrase");
    assert_eq!(passphrase["error"], "touch_id_failed");
    assert_eq!(
        client.finish(&passphrase, "passed")["error"]["code"],
        "not_found"
    );
    client.ok(json!({
        "op":"owner_check_finish","check_id":passphrase["check_id"],
        "outcome":"passphrase","passphrase":"wrong test passphrase",
    }));
    let retry = client.check();
    assert_eq!(retry["error"], "wrong_passphrase");
    check_fixture(client, "owner_check_finish_passphrase", |request| {
        request["check_id"] = retry["check_id"].clone();
        request["passphrase"] = json!(PASS);
    });
    assert!(run.join().unwrap().unwrap().ok);
}

#[test]
fn lock_during_check_cancels_and_closes_the_question() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    client.ok(answer(&question, "once", false));
    let check = client.check();
    client.ok(json!({"op":"lock"}));
    let cancelled = check_fixture(client, "cancel", |_| {});
    assert_eq!(cancelled["check_id"], check["check_id"]);
    assert_eq!(
        client.finish(&check, "passed")["error"]["code"],
        "not_found"
    );
    assert!(!run.join().unwrap().unwrap().ok);
    let snapshot = client.attempt("failed");
    assert_eq!(snapshot["questions"], json!([]));
    assert_eq!(snapshot["closed"], json!([]));
    assert_eq!(snapshot["vault"], "locked");
}

#[test]
fn free_during_check_does_not_wait_for_owner_input() {
    let fixture = Fixture::new();
    let run = fixture.run();
    let question = fixture.client.question();
    fixture.client.ok(answer(&question, "once", false));
    fixture.client.check();
    let Fixture { client, socket, .. } = fixture;
    let start = Instant::now();
    drop(client);
    assert!(start.elapsed() < WAIT);
    assert!(!socket.exists());
    assert!(!matches!(run.join().unwrap(), Ok(reply) if reply.ok));
}

#[test]
fn explicit_allow_once_replaces_the_automatic_check() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    client.ok(answer(&question, "once", true));
    let automatic = client.check();
    let answer = client.ok(answer(&question, "once", false));
    let cancel = client.next_event(|event| event["type"] == "cancel");
    assert_eq!(cancel["check_id"], automatic["check_id"]);
    let explicit = client.check();
    assert_eq!(explicit["attempt"], answer["attempt"]);
    assert_ne!(explicit["check_id"], automatic["check_id"]);
    assert_eq!(
        client.finish(&automatic, "passed")["error"]["code"],
        "not_found"
    );
    assert_eq!(client.finish(&explicit, "use_passphrase")["ok"], true);
    let passphrase = client.check();
    assert_eq!(passphrase["method"], "passphrase");
    client.ok(json!({
        "op":"owner_check_finish","check_id":passphrase["check_id"],"outcome":"passphrase","passphrase":PASS,
    }));
    assert!(run.join().unwrap().unwrap().ok);
}

#[test]
fn automatic_check_becomes_explicit_when_the_owner_chooses_passphrase() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    let attempt = client.ok(answer(&question, "once", true));
    let touch_id = client.check();
    assert_eq!(client.finish(&touch_id, "use_passphrase")["ok"], true);
    let passphrase = client.check();
    assert_eq!(passphrase["method"], "passphrase");
    assert_eq!(passphrase["attempt"], attempt["attempt"]);
    assert_eq!(
        client.call(answer(&question, "once", false))["error"]["code"],
        "busy"
    );
    check_fixture(client, "owner_check_finish_passphrase", |request| {
        request["check_id"] = passphrase["check_id"].clone();
        request["passphrase"] = json!(PASS);
    });
    assert!(run.join().unwrap().unwrap().ok);
    assert_eq!(
        client.attempt("success")["closed"][0]["kind"],
        "answered_here"
    );
}

#[test]
fn fallback_passphrase_input_or_submission_makes_the_check_explicit() {
    for submit in [false, true] {
        let fixture = Fixture::new();
        let client = &fixture.client;
        let run = fixture.run();
        let question = client.question();
        client.ok(answer(&question, "once", true));
        let touch = client.check();
        let mark =
            |check: &Value| json!({"op":"owner_check_engaged", "check_id":check["check_id"]});
        assert_eq!(client.call(mark(&touch))["error"]["code"], "not_found");
        assert_eq!(client.finish(&touch, "unavailable")["ok"], true);
        let mut field = client.check();
        assert_eq!(field["method"], "passphrase");
        if submit {
            client.ok(json!({
                "op":"owner_check_finish","check_id":field["check_id"],"outcome":"passphrase",
                "passphrase":"synthetic incorrect fallback",
            }));
            field = client.check();
            assert_eq!(field["error"], "wrong_passphrase");
        } else {
            assert_eq!(client.ok(mark(&field)), json!({}));
        }
        assert_eq!(
            client.call(answer(&question, "once", false))["error"]["code"],
            "busy"
        );
        client.ok(json!({
            "op":"owner_check_finish","check_id":field["check_id"],"outcome":"passphrase",
            "passphrase":PASS,
        }));
        assert!(run.join().unwrap().unwrap().ok);
        assert_eq!(client.call(mark(&field))["error"]["code"], "not_found");
    }
}

#[test]
fn closed_history_ends_at_lock_and_vault_switch() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let close_question = || {
        let run = fixture.run();
        let question = client.question();
        client.ok(answer(&question, "deny", false));
        assert!(!run.join().unwrap().unwrap().ok);
        assert_eq!(client.questions()["closed"][0]["id"], question["id"]);
    };
    close_question();
    client.ok(json!({"op":"lock"}));
    assert_eq!(client.questions()["closed"], json!([]));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(client.questions()["closed"], json!([]));

    close_question();
    let other = fixture.dir.path().join("other.apassy");
    drop(Vault::create(&other, PASS).unwrap());
    client.ok(json!({"op":"vault_open","path":other}));
    assert_eq!(client.questions()["closed"], json!([]));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(client.questions()["closed"], json!([]));
}

#[test]
fn switch_from_a_locked_vault_ends_the_unlock_wait() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let other = fixture.dir.path().join("locked-switch.apassy");
    drop(Vault::create(&other, PASS).unwrap());
    client.ok(json!({"op":"lock"}));
    let run = fixture.run();
    assert_eq!(client.question()["waiting_for_unlock"], true);
    client.ok(json!({"op":"vault_open","path":other}));
    assert_eq!(client.questions()["questions"], json!([]));
    assert_eq!(
        run.join().unwrap().unwrap().error.unwrap().code,
        "approval_invalidated"
    );
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(client.questions()["questions"], json!([]));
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

#[test]
fn in_project_answer_offers_the_passphrase_after_three_touch_id_failures() {
    let bouncer = Bouncer::new();
    let fixture = Fixture::with_bouncer(Some(bouncer.address));
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    let mut request = answer(&question, "in_project", false);
    request["scope"] = json!("always");
    assert_eq!(client.ok(request)["state"], "checking");
    let mut check = client.check();
    for _ in 0..2 {
        assert_eq!(client.finish(&check, "failed")["ok"], true);
        let retry = client.check();
        assert_ne!(retry["check_id"], check["check_id"]);
        assert_eq!(retry["error"], "touch_id_failed");
        assert_eq!(retry["method"], "touch_id");
        check = retry;
    }
    assert_eq!(client.finish(&check, "failed")["ok"], true);
    let passphrase = client.check();
    assert_eq!(passphrase["method"], "passphrase");
    assert_eq!(passphrase["error"], "touch_id_failed");
    client.ok(json!({
        "op":"owner_check_finish","check_id":passphrase["check_id"],
        "outcome":"passphrase","passphrase":PASS,
    }));
    let done = run.join().unwrap().unwrap();
    assert!(done.ok, "{done:?}");
    assert_eq!(client.attempt("success")["closed"][0]["outcome"], "allowed");
}

#[test]
fn in_project_answer_is_remembered_for_the_next_run() {
    let bouncer = Bouncer::new();
    let fixture = Fixture::with_bouncer(Some(bouncer.address));
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    let offered = check_fixture(client, "questions_in_project", |_| {});
    assert_eq!(
        offered["result"]["questions"][0]["answers"]["in_project"]["scopes"],
        s2_fixtures()["questions_in_project"]["response"]["result"]["questions"][0]["answers"]["in_project"]
            ["scopes"]
    );
    for (answer_kind, scope) in [
        ("in_project", "invalid"),
        ("once", "24h"),
        ("deny", "always"),
    ] {
        let mut scoped = answer(&question, answer_kind, false);
        scoped["scope"] = json!(scope);
        assert_eq!(client.call(scoped)["error"]["code"], "not_offered");
    }
    let checking = check_fixture(client, "question_in_project", |request| {
        show(request, &question)
    });
    assert_eq!(checking["result"]["state"], "checking");
    let check = client.check();
    assert_eq!(check["attempt"], checking["result"]["attempt"]);
    assert_eq!(check["question"], question["id"]);
    assert_eq!(check["method"], "touch_id");
    assert_eq!(check["fresh"], true);
    check_fixture(client, "owner_check_finish", |request| {
        request["check_id"] = check["check_id"].clone()
    });

    let done = run.join().unwrap().unwrap();
    assert!(done.ok, "{done:?}");
    assert_eq!(done.result.unwrap()["stdout"], "ok\n");
    let snapshot = client.attempt("success");
    assert_eq!(snapshot["closed"][0]["id"], question["id"]);
    assert_eq!(snapshot["closed"][0]["kind"], "answered_here");
    assert_eq!(snapshot["closed"][0]["outcome"], "allowed");

    let done = fixture.run().join().unwrap().unwrap();
    assert!(done.ok, "{done:?}");
    let result = done.result.unwrap();
    assert_eq!(result["decided_by"], "Remembered answer");
    assert_eq!(result["stdout"], "ok\n");
    let snapshot = client.questions();
    assert_eq!(snapshot["questions"], json!([]));
    assert_eq!(snapshot["closed"].as_array().unwrap().len(), 1);

    let Fixture {
        client,
        dir,
        project,
        item,
        ..
    } = fixture;
    drop(client);
    let mut vault = Vault::open(&dir.path().join("test.apassy")).unwrap();
    vault.unlock(PASS).unwrap();
    let answers = vault.answers_for_item(item).unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].scope.as_str(), "project");
    assert_eq!(answers[0].expiry, AnswerExpiry::Always);
    assert_eq!(answers[0].project.key, project.to_str().unwrap());
    assert_eq!(answers[0].action.as_str(), question["action"]);
}

#[test]
fn in_project_until_lock_asks_again_after_unlock() {
    let bouncer = Bouncer::new();
    let fixture = Fixture::with_bouncer(Some(bouncer.address));
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    check_fixture(client, "question_in_project_until_lock", |request| {
        show(request, &question)
    });
    let check = client.check();
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    assert!(run.join().unwrap().unwrap().ok);
    let next = fixture.run().join().unwrap().unwrap();
    assert!(next.ok, "{next:?}");
    assert_eq!(next.result.unwrap()["decided_by"], "Remembered answer");

    client.ok(json!({"op":"lock"}));
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let run = fixture.run();
    let next = client.question();
    assert_ne!(next["id"], question["id"]);
    check_fixture(client, "question_deny", |request| show(request, &next));
    assert!(!run.join().unwrap().unwrap().ok);
}

#[test]
fn in_project_24h_stores_an_expiry() {
    let bouncer = Bouncer::new();
    let fixture = Fixture::with_bouncer(Some(bouncer.address));
    let client = &fixture.client;
    let run = fixture.run();
    let question = client.question();
    check_fixture(client, "question_in_project_24h", |request| {
        show(request, &question)
    });
    let check = client.check();
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    assert!(run.join().unwrap().unwrap().ok);

    let Fixture {
        client, dir, item, ..
    } = fixture;
    drop(client);
    let mut vault = Vault::open(&dir.path().join("test.apassy")).unwrap();
    vault.unlock(PASS).unwrap();
    let answers = vault.answers_for_item(item).unwrap();
    let [answer] = answers.as_slice() else {
        panic!("expected one remembered answer");
    };
    assert_eq!(
        answer.expiry,
        AnswerExpiry::At(answer.created_at + 24 * 60 * 60)
    );
}

impl Fixture {
    fn ask(&self) -> JoinHandle<std::io::Result<WireResponse>> {
        let socket = self.socket.clone();
        let token = zeroize::Zeroizing::new(self.token.expose().to_owned());
        let cwd = self.project.display().to_string();
        thread::spawn(move || {
            client::send_with(
                &socket,
                &token,
                Action::AskOwnerForCredential {
                    name: "a test credential".to_owned(),
                    purpose: "For the sign-in test.".to_owned(),
                    fields: Some(vec![
                        RequestFieldSpec {
                            name: "Client ID".to_owned(),
                            env_name: Some("TEST_CLIENT_ID".to_owned()),
                            secret: false,
                            kind: Some(RequestFieldKind::Text),
                        },
                        RequestFieldSpec {
                            name: "Client secret".to_owned(),
                            env_name: Some("TEST_CLIENT_SECRET".to_owned()),
                            secret: true,
                            kind: Some(RequestFieldKind::Secret),
                        },
                    ]),
                    where_to_get: Some("example.com/credentials".to_owned()),
                    cwd: Some(cwd),
                    folder: None,
                },
                SendOptions {
                    timeout: Some(WAIT),
                    ..SendOptions::default()
                },
            )
        })
    }
}

fn credential_fixtures() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/questions.json"
    ))
    .unwrap()
}

fn hex(text: &str) -> String {
    use std::fmt::Write;
    text.bytes().fold(String::new(), |mut output, byte| {
        write!(output, "{byte:02x}").unwrap();
        output
    })
}

#[test]
fn credential_save_needs_no_owner_check_and_returns_field_names() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let agent = fixture.ask();
    let question = client.question();
    let examples = credential_fixtures();
    assert_shape(
        &client.questions(),
        &examples["credential"]["response"]["result"],
        "credential",
    );
    assert_eq!(question["kind"], "credential");
    assert_eq!(question["where_domain"], "example.com");
    assert_eq!(question["fields"][1]["label"], "Client secret");

    let denied_auto = client.call(answer(&question, "deny", true));
    assert_eq!(denied_auto["error"]["code"], "not_offered");
    let wrong_kind = client.call(answer(&question, "once", false));
    assert_eq!(wrong_kind["error"]["code"], "not_offered");
    let mut stale = answer(&question, "deny", false);
    stale["view"] = json!("stale");
    assert_eq!(client.call(stale)["error"]["code"], "changed");

    let mut save = answer(&question, "save", false);
    save["values"] = json!([hex("synthetic client"), null]);
    assert_eq!(
        client.call(save.clone())["error"]["message"],
        "Fill every field. Nothing was saved."
    );
    save["values"][1] = json!(hex("abc"));
    assert_eq!(
        client.call(save.clone())["error"]["message"],
        "A secret needs at least 4 characters. Nothing was saved."
    );
    save["values"][1] = json!("escaped\nhex");
    assert_eq!(client.call(save.clone())["error"]["code"], "invalid_input");
    save["values"][1] = json!("not-lowercase-hex");
    assert_eq!(client.call(save.clone())["error"]["code"], "invalid_input");
    let secret_hex = hex(SECRET);
    save["values"][1] = json!(secret_hex);
    assert_eq!(client.ok(save)["state"], "checking");

    let snapshot = client.attempt("success");
    assert_shape(&snapshot, &examples["saved"]["response"]["result"], "saved");
    assert_eq!(snapshot["closed"][0]["outcome"], "saved");
    assert!(!snapshot.to_string().contains(&secret_hex));
    let reply = agent.join().unwrap().unwrap().result.unwrap();
    assert_eq!(reply["created"], true);
    let fields = reply["fields"].as_array().unwrap();
    assert!(
        fields
            .iter()
            .any(|field| field["env_name"] == "TEST_CLIENT_ID" && field["secret"] == false)
    );
    assert!(
        fields
            .iter()
            .any(|field| field["env_name"] == "TEST_CLIENT_SECRET" && field["secret"] == true)
    );
    assert!(!reply.to_string().contains(SECRET));
    assert!(
        !client
            .events
            .try_iter()
            .any(|event| event["type"] == "check")
    );
}

#[test]
fn credential_use_existing_checks_the_owner_and_adds_the_item_to_the_agents_list() {
    use apassy::vault::exceptions::ExceptionKind;

    let fixture = Fixture::configured(None, |vault, agent, item| {
        vault.set_agent_sees_all(agent, false).unwrap();
        vault
            .add_agent_exception(agent, item, ExceptionKind::Never)
            .unwrap();
        let extra = vault
            .add(ItemDraft {
                title: "Existing credential".to_owned(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".to_owned(),
                    value: SecretValue::new(SECRET.to_owned()),
                    secret: true,
                }],
            })
            .unwrap();
        vault
            .set_env_binding(extra.id, "EXISTING_TEST_TOKEN", "token")
            .unwrap();
        assert!(!vault.agent_view(agent).unwrap().listed.contains(&extra.id));
    });
    let client = &fixture.client;
    let agent = fixture.ask();
    let question = client.question();
    let examples = credential_fixtures();
    let mut items = examples["items"]["request"].clone();
    show(&mut items, &question);
    items["query"] = json!("");
    let result = client.ok(items);
    assert_shape(&result, &examples["items"]["response"]["result"], "items");
    assert_eq!(result["items"].as_array().unwrap().len(), 1);
    let item = &result["items"][0];
    assert_eq!(item["name"], "Existing credential");
    assert_eq!(item["subtitle"], "API key · 1 field");
    assert_eq!(item["env_names"], json!(["EXISTING_TEST_TOKEN"]));

    let mut link = answer(&question, "use_existing", false);
    link["item"] = json!(fixture.item);
    assert_eq!(client.call(link.clone())["error"]["code"], "not_offered");
    link["item"] = item["id"].clone();
    let started = client.ok(link);
    let check = client.check();
    assert_shape(
        &check,
        &credential_fixtures()["link_check"]["callback"],
        "link check",
    );
    assert_eq!(check["attempt"], started["attempt"]);
    assert_eq!(check["question"], question["id"]);
    assert_eq!(check["item"], item["id"]);
    assert_eq!(check["subject"], "credential");
    assert_eq!(
        check["reason"],
        "let \"Test agent\" use \"Existing credential\""
    );
    assert_eq!(client.finish(&check, "passed")["ok"], true);
    let snapshot = client.attempt("success");
    assert_shape(
        &snapshot,
        &examples["linked"]["response"]["result"],
        "linked",
    );
    assert_eq!(snapshot["closed"][0]["outcome"], "linked");
    let reply = agent.join().unwrap().unwrap().result.unwrap();
    assert_eq!(reply["item_id"], item["id"]);
    assert_eq!(reply["created"], false);
    assert_eq!(reply["env_name"], "EXISTING_TEST_TOKEN");
    assert_eq!(
        reply["note"],
        "The owner chose a credential that is already in Apassy. You never get a value. Use the item_id in apassy_run_with_secrets: your command gets each field under the env_name listed here, which can differ from the names you asked for. The bouncer decides each use."
    );
    assert!(!reply.to_string().contains(SECRET));
    let Fixture {
        client, dir, token, ..
    } = fixture;
    drop(client);
    let mut vault = Vault::open(&dir.path().join("test.apassy")).unwrap();
    vault.unlock(PASS).unwrap();
    let agent = vault.authenticate_agent(token.expose()).unwrap();
    let agent_view = vault.agent_view(agent.id).unwrap();
    assert!(agent_view.restricted);
    assert!(agent_view.listed.contains(&item["id"].as_u64().unwrap()));
}

#[test]
fn credential_deny_closes_the_request_without_an_owner_check() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let agent = fixture.ask();
    let question = client.question();
    assert_eq!(
        client.ok(answer(&question, "deny", false))["outcome"],
        "denied"
    );
    assert_eq!(client.questions()["closed"][0]["outcome"], "denied");
    let error = agent.join().unwrap().unwrap().error.unwrap();
    assert_eq!(error.code, "dismissed");
    assert_eq!(error.message, "The owner declined to add this credential.");
}

#[test]
fn credential_owner_check_cancels_at_vault_lock() {
    let fixture = Fixture::new();
    let client = &fixture.client;
    let agent = fixture.ask();
    let question = client.question();
    let mut link = answer(&question, "use_existing", false);
    link["item"] = json!(fixture.item);
    client.ok(link.clone());
    let check = client.check();
    client.ok(json!({"op":"lock"}));
    let cancel = client.next_event(|event| event["type"] == "cancel");
    assert_eq!(cancel["check_id"], check["check_id"]);
    assert_eq!(client.questions()["attempt"], Value::Null);
    assert_eq!(client.questions()["closed"], json!([]));
    assert_eq!(client.call(link)["error"]["code"], "locked");
    assert_eq!(
        agent.join().unwrap().unwrap().error.unwrap().code,
        "waiting"
    );
}

#[test]
fn free_stops_the_sockets_and_records_the_waiting_run_as_ended_by_quit() {
    use std::os::unix::net::UnixStream;

    use apassy::host::inbox::{self, InboxKind};
    use apassy::owner::owner_store::{ENDED_BY_QUIT, OwnerSession};

    let fixture = Fixture::new();
    let run = fixture.run();
    let question = fixture.client.question();
    assert_eq!(
        fixture.client.ok(answer(&question, "once", false))["state"],
        "checking"
    );
    let check = fixture.client.check();
    let Fixture { client, dir, .. } = fixture;
    for name in ["broker.sock", "owner.sock", "browser.sock"] {
        assert!(UnixStream::connect(dir.path().join(name)).is_ok(), "{name}");
    }

    client.ok(json!({"op":"prepare_shutdown"}));
    let cancel = client.next_event(|event| event["type"] == "cancel");
    assert_eq!(cancel["check_id"], check["check_id"]);
    assert_eq!(
        client.finish(&check, "passed")["error"]["code"],
        "not_found"
    );
    drop(client); // Calls apassy_mac_free with a run still waiting for a decision.
    assert!(!run.join().unwrap().unwrap().ok);
    for name in ["broker.sock", "owner.sock", "browser.sock"] {
        assert!(
            UnixStream::connect(dir.path().join(name)).is_err(),
            "{name}"
        );
    }

    let mut session = OwnerSession::new();
    session.open_file(&dir.path().join("test.apassy")).unwrap();
    assert!(session.is_locked());
    session.unlock(PASS).unwrap();
    let events = inbox::collect(&session, &[]).unwrap();
    let ended = events
        .iter()
        .filter(|event| event.kind == InboxKind::ApprovalEnded { approved: false })
        .collect::<Vec<_>>();
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0].detail.starts_with(ENDED_BY_QUIT),
        "{}",
        ended[0].detail
    );
}
