#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apassy::owner::owner_store::detail_field_name;
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

mod common;
use common::assert_shape;

const PASS: &str = "synthetic S6 passphrase";
const OTP: &str = "JBSWY3DPEHPK3PXP";
const WAIT: Duration = Duration::from_secs(8);

fn hex(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for byte in value.bytes() {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}

struct Callback {
    canaries: Vec<String>,
    leaked: AtomicBool,
    send: Sender<Value>,
}

impl Callback {
    fn has_secret(&self, bytes: &[u8]) -> bool {
        self.canaries.iter().any(|needle| {
            bytes
                .windows(needle.len())
                .any(|part| part == needle.as_bytes())
        })
    }
}

unsafe extern "C" fn on_event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Client owns the context until apassy_mac_free returns.
    let callback = unsafe { &*context.cast::<Callback>() };
    // SAFETY: The core supplies a NUL-terminated string for this callback.
    let bytes = unsafe { CStr::from_ptr(event) }.to_bytes();
    if callback.has_secret(bytes) {
        callback.leaked.store(true, Ordering::Relaxed);
    } else if let Ok(value) = serde_json::from_slice(bytes) {
        let _ = callback.send.send(value);
    }
}

struct Client {
    core: *mut ApassyMac,
    callback: Box<Callback>,
    events: Receiver<Value>,
}

impl Client {
    fn new(dir: &Path, secret: &str, hidden: &str) -> Self {
        Self::with_broker(dir, secret, hidden, false)
    }

    fn with_broker(dir: &Path, secret: &str, hidden: &str, start_broker: bool) -> Self {
        let config = CString::new(
            json!({"data_dir":dir,"start_broker":start_broker,"log_decisions":!start_broker})
                .to_string(),
        )
        .unwrap();
        let (send, events) = mpsc::channel();
        let mut callback = Box::new(Callback {
            canaries: [secret, hidden, OTP, PASS]
                .into_iter()
                .flat_map(|value| {
                    let escaped = serde_json::to_string(value).unwrap();
                    [
                        value.to_owned(),
                        hex(value),
                        escaped[1..escaped.len() - 1].to_owned(),
                    ]
                })
                .collect(),
            leaked: AtomicBool::new(false),
            send,
        });
        // SAFETY: The config lives through new. Client owns the context through free.
        let core = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(on_event),
                Some(on_event),
                ptr::from_mut(&mut *callback).cast(),
            )
        };
        assert!(!core.is_null());
        Self {
            core,
            callback,
            events,
        }
    }

    fn call_raw(&self, input: &str, reveal: bool) -> Value {
        let request = CString::new(input).unwrap();
        // SAFETY: Client owns the live handle and request through the call.
        let result = unsafe { apassy_mac_call(self.core, request.as_ptr()) };
        assert!(!result.is_null());
        // SAFETY: The returned string is owned by Client and valid through free.
        let bytes = unsafe { CStr::from_ptr(result) }.to_bytes();
        let leaked = !reveal && self.callback.has_secret(bytes);
        let parsed = serde_json::from_slice(bytes).unwrap();
        // SAFETY: Client has finished reading this result and frees it once.
        unsafe { apassy_mac_free_string(result) };
        assert!(!leaked, "A non-reveal response contains a secret.");
        assert!(
            !self.callback.leaked.load(Ordering::Relaxed),
            "An event contains a secret."
        );
        parsed
    }

    fn call(&self, request: Value) -> Value {
        self.call_raw(&request.to_string(), false)
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert!(
            reply["ok"] == true,
            "Operation failed: {}",
            reply["error"]["code"]
        );
        reply["result"].clone()
    }

    fn check(&self, started: &Value, id: u64) -> Value {
        assert_eq!(started["state"], "checking");
        let deadline = Instant::now() + WAIT;
        loop {
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("expected owner-check event");
            if event["type"] == "check" {
                assert_eq!(event["subject"], "item");
                assert_eq!(event["item"], id);
                assert_eq!(event["question"], Value::Null);
                assert_eq!(event["attempt"], started["attempt"]);
                return event;
            }
        }
    }

    fn finish(&self, check: &Value, outcome: &str, passphrase: Option<&str>) {
        self.ok(json!({
            "op":"owner_check_finish","check_id":check["check_id"],
            "outcome":outcome,"passphrase":passphrase,
        }));
    }

    fn attempt(&self, started: &Value, state: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let view = self.ok(json!({"op":"item_attempt","attempt":started["attempt"]}));
            if view["state"] == state {
                return view;
            }
            assert_eq!(view["state"], "checking");
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("expected items event");
            assert!(event["type"] != "check");
        }
    }

    fn approve(&self, request: Value, id: u64) -> Value {
        let started = self.ok(request);
        let check = self.check(&started, id);
        self.finish(&check, "passed", None);
        self.attempt(&started, "done")
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: Client owns the handle and keeps its callback alive through free.
        unsafe { apassy_mac_free(self.core) };
        assert!(
            !self.callback.leaked.load(Ordering::Relaxed),
            "A callback contains a secret."
        );
    }
}

#[test]
fn edits_and_discloses_only_through_the_correct_channel() {
    let dir = tempfile::tempdir_in("/private/tmp").unwrap();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let token = format!("synthetic-s6-{nonce:x}\"\\\né");
    let hidden = format!("synthetic-s6-hidden-{nonce:x}");
    let client = Client::new(dir.path(), &token, &hidden);
    apassy::decision_log::append(&apassy::decision_log::Line::default());
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/item_edit.json"
    ))
    .unwrap();
    let shape = |value: &Value, case: &str| {
        assert_shape(value, &fixtures[case]["response"]["result"], case)
    };
    let otp = detail_field_name("OTP");
    let secret_detail = detail_field_name("Private detail");
    let mut draft = json!({
        "kind":"api_key","name":"S6 credential","service":"example.test","project":"Example",
        "details":[{"label":"OTP","hidden":true},{"label":"Private detail","hidden":true}],
    });

    assert_eq!(
        client.call(json!({"op":"item_form","id":12}))["error"]["code"],
        "no_vault"
    );
    client.ok(json!({"op":"vault_create","name":"S6","passphrase":PASS,"touch_id":false}));
    let created = client.ok(json!({
        "op":"item_create","draft":draft,"secrets":{"token":hex(&token)},
        "detail_secrets":[hex(OTP),hex(&hidden)],
    }));
    shape(&created, "create");
    let id = created["id"].as_u64().unwrap();
    let revision = created["revision"].as_u64().unwrap();

    let form = client.ok(json!({"op":"item_form","id":id}));
    let mut expected = fixtures["form"]["response"]["result"].clone();
    expected["details"]
        .as_array_mut()
        .unwrap()
        .push(expected_detail());
    assert_shape(&form, &expected, "form");
    assert_eq!(form["secrets"]["token"], true);
    assert_eq!(form["details"][1]["value"], "");
    draft["details"][0]["stored"] = json!(otp);
    draft["details"][1]["stored"] = json!(secret_detail);
    draft["notes"] = json!("An edited credential");

    let stale = client.call(json!({"op":"item_update","id":id,"revision":0,"draft":draft}));
    assert_eq!(stale["error"]["code"], "conflict");
    let saved = client.ok(json!({
        "op":"item_update","id":id,"revision":revision,"draft":draft,"secrets":{"token":""},
    }));
    shape(&saved, "update");
    let revision = saved["revision"].as_u64().unwrap();

    let actions = client.ok(json!({"op":"item_actions","id":id}));
    let mut expected = fixtures["actions"]["response"]["result"].clone();
    expected["copyable"]
        .as_array_mut()
        .unwrap()
        .push(json!("field"));
    assert_shape(&actions, &expected, "actions");
    assert_eq!(actions["production"], false);
    assert!(
        actions["copyable"]
            .as_array()
            .unwrap()
            .contains(&json!("token"))
    );
    assert!(
        !actions["copyable"]
            .as_array()
            .unwrap()
            .contains(&json!(otp))
    );
    assert_eq!(actions["codes"][0]["field"], otp);
    assert_eq!(actions["clipboard"], true);

    let started = client.ok(json!({"op":"item_reveal","id":id,"revision":revision}));
    shape(&started, "reveal");
    let check = client.check(&started, id);
    client.finish(&check, "unavailable", None);
    let check = client.check(&started, id);
    assert_eq!(check["method"], "passphrase");
    client.finish(&check, "passphrase", Some(PASS));
    let attempt = client.attempt(&started, "done");
    shape(&attempt, "attempt");
    assert_eq!(attempt["outcome"], "revealed");
    let take = json!({"op":"item_revealed","attempt":started["attempt"]});
    let revealed = client.call_raw(&take.to_string(), true);
    let mut expected = fixtures["revealed"]["response"].clone();
    let values = expected["result"]["values"].as_array_mut().unwrap();
    values.push(values[0].clone());
    assert_shape(&revealed, &expected, "revealed");
    assert!(revealed["ok"] == true);
    assert!((1..=30).contains(&revealed["result"]["seconds"].as_u64().unwrap()));
    let fields = revealed["result"]["values"].as_array().unwrap();
    assert_eq!(fields.len(), 2);
    for (field, value) in [
        ("token", token.as_str()),
        (secret_detail.as_str(), hidden.as_str()),
    ] {
        assert!(
            fields
                .iter()
                .any(|entry| entry["field"] == field && entry["hex"] == hex(value))
        );
    }
    assert_eq!(client.call(take)["error"]["code"], "not_found");
    reveals_one_field(&client, id, revision, &token, &hidden);

    let stale_delete = client.ok(json!({"op":"item_delete","id":id,"revision":revision}));
    shape(&stale_delete, "delete");
    let check = client.check(&stale_delete, id);
    draft["notes"] = json!("A newer revision");
    let saved = client.ok(json!({"op":"item_update","id":id,"revision":revision,"draft":draft}));
    let revision = saved["revision"].as_u64().unwrap();
    client.finish(&check, "passed", None);
    assert_eq!(
        client.attempt(&stale_delete, "failed")["message"],
        "The credential changed. Open it again."
    );
    assert_eq!(
        client.ok(json!({"op":"item_form","id":id}))["revision"],
        revision
    );

    let mut stale_session = fixtures["copy_changed_session"]["request"].clone();
    stale_session["id"] = json!(id);
    stale_session["revision"] = json!(revision);
    assert_eq!(
        client.call(stale_session),
        fixtures["copy_changed_session"]["response"],
    );
    let quick = client.ok(json!({"op":"quick_search","query":"S6 credential"}));
    let copy = client.ok(json!({
        "op":"item_copy","id":id,"revision":revision,"field":"token","session":quick["session"],
    }));
    shape(&copy, "copy");
    client.finish(&client.check(&copy, id), "passed", None);
    let copied = client.attempt(&copy, "done");
    assert_eq!(copied["clear_in"], 30);
    let code = client.approve(json!({"op":"item_code_copy","id":id,"field":otp}), id);
    assert!((10..=30).contains(&code["clear_in"].as_u64().unwrap()));
    assert_eq!(
        client.call(json!({"op":"item_copy","id":id,"revision":revision,"field":otp}))["error"]["code"],
        "not_offered"
    );
    let production =
        json!({"op":"item_environment","id":id,"revision":revision,"environment":"production"});
    let started = client.ok(production.clone());
    shape(&started, "environment");
    assert_eq!(started["state"], "done");
    let saved = client.attempt(&started, "done");
    assert_eq!(saved["outcome"], "saved");
    assert_eq!(
        client.ok(json!({"op":"item_actions","id":id}))["production"],
        true
    );
    assert_eq!(client.call(production)["error"]["code"], "invalid_input");
    let development = client.ok(
        json!({"op":"item_environment","id":id,"revision":revision,"environment":"development"}),
    );
    let check = client.check(&development, id);
    client.finish(&check, "passed", None);
    assert_eq!(client.attempt(&development, "done")["outcome"], "saved");
    assert_eq!(
        client.ok(json!({"op":"item_actions","id":id}))["production"],
        false
    );

    shape(
        &client.ok(json!({"op":"item_archive","id":id,"revision":revision})),
        "archive",
    );
    assert_eq!(
        client.call(json!({"op":"item_copy","id":id,"revision":revision,"field":"token"}))["error"]
            ["code"],
        "not_offered"
    );
    let restored = client.approve(json!({"op":"item_unarchive","id":id}), id);
    assert_eq!(restored["outcome"], "restored");
    let delete = json!({"op":"item_delete","id":id,"revision":revision});
    let started = client.ok(delete.clone());
    let check = client.check(&started, id);
    client.finish(&check, "cancelled", None);
    client.attempt(&started, "failed");
    shape(
        &client.ok(json!({"op":"item_cancel","attempt":started["attempt"]})),
        "cancel",
    );
    assert_eq!(client.ok(json!({"op":"item_form","id":id}))["id"], id);
    let deleted = client.approve(delete, id);
    assert_eq!(deleted["outcome"], "deleted");
    assert_eq!(
        client.call(json!({"op":"item_form","id":id}))["error"]["code"],
        "not_found"
    );

    let custom = client.ok(json!({"op":"item_create","draft":{"kind":"custom","name":"Custom credential","field_name":"old_key"},"secrets":{"custom_value":hex(&token)}}));
    let rename = client.call(json!({"op":"item_update","id":custom["id"],"revision":custom["revision"],"draft":{"kind":"custom","name":"Custom credential","field_name":"new_key"}}));
    assert_eq!(rename["error"]["message"], "Enter the custom secret.");

    client.ok(json!({"op":"lock"}));
    assert_eq!(
        client.call(json!({"op":"item_form","id":id}))["error"]["code"],
        "locked"
    );
    assert_eq!(
        client.call_raw(r#"{"op":"item_update","id":"#, false)["error"]["code"],
        "invalid_input"
    );
    let decisions = std::fs::read(apassy::decision_log::path_in(dir.path())).unwrap();
    assert!(!decisions.is_empty());
    assert!(
        !client.callback.has_secret(&decisions),
        "The decision log contains a secret."
    );
}

/// The item has a token, a hidden "Private detail", and the setup key "OTP".
fn reveals_one_field(client: &Client, id: u64, revision: u64, token: &str, hidden: &str) {
    let detail = detail_field_name("Private detail");
    let setup_key = detail_field_name("OTP");
    let request =
        |field: Value| json!({"op":"item_reveal_field","id":id,"revision":revision,"field":field});
    let refused = |request: Value| client.call(request)["error"]["code"].clone();

    // No request without a usable field becomes a reveal of all fields.
    let mut absent = request(Value::Null);
    absent.as_object_mut().unwrap().remove("field");
    for malformed in [
        absent,
        request(Value::Null),
        request(json!(7)),
        request(json!(["token"])),
        json!({"op":"item_reveal_field","id":id,"field":"token"}),
        json!({"op":"item_reveal","id":id,"revision":revision,"field":"token"}),
    ] {
        assert_eq!(refused(malformed), "invalid_input");
    }
    for field in ["", "missing", "service", setup_key.as_str()] {
        assert_eq!(refused(request(json!(field))), "not_offered");
    }
    let mut stale = request(json!(detail));
    stale["revision"] = json!(revision + 1);
    assert_eq!(refused(stale), "conflict");

    let started = client.ok(request(json!(detail)));
    client.finish(&client.check(&started, id), "passed", None);
    let attempt = client.attempt(&started, "done");
    assert_eq!(attempt["action"], "reveal");
    assert_eq!(attempt["outcome"], "revealed");
    // The attempt has the field of the owner check. The second request cannot change it.
    let take = json!({"op":"item_revealed","attempt":started["attempt"],"field":"token"});
    let revealed = client.call_raw(&take.to_string(), true);
    assert!(
        revealed["result"]["values"]
            == json!([{"field":detail,"label":"Private detail","hex":hex(hidden)}])
    );
    assert!(!revealed.to_string().contains(&hex(token)));
    assert_eq!(refused(take), "not_found");
}

fn expected_detail() -> Value {
    json!({"label":"Private detail","value":"","hidden":true,"stored":"field"})
}

#[test]
fn removes_saved_answers_and_asks_only_when_a_rule_gives_access_back() {
    use std::os::unix::fs::PermissionsExt;

    use apassy::agent::client;
    use apassy::agent::wire::Action;
    use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
    use apassy::contracts::CredentialKind;
    use apassy::vault::{
        Declaration, Environment, ExecMode, Field, ItemDraft, Reversibility, RiskLevel, Scope,
        SecretValue, Vault, exceptions::ExceptionKind,
    };

    let dir = tempfile::Builder::new()
        .prefix("s10-rules-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap();
    let data = dir.path();
    let project = data.join("project");
    std::fs::create_dir(&project).unwrap();
    let bouncer = AnswerTestBouncer::new();
    BouncerSettings {
        start: StartMode::External,
        url: Some(format!("http://{}", bouncer.address)),
        ..BouncerSettings::default()
    }
    .save(&data.join(SETTINGS_FILE))
    .unwrap();
    let path = data.join("test.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let add = |vault: &mut Vault, title: &str| {
        vault
            .add(ItemDraft {
                title: title.into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".into(),
                    secret: true,
                    value: SecretValue::new("synthetic-answer-key".into()),
                }],
            })
            .unwrap()
            .id
    };
    let item = add(&mut vault, "Test key");
    let unrelated = add(&mut vault, "Unrelated key");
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
    vault
        .add_agent_exception(agent.id, unrelated, ExceptionKind::Never)
        .unwrap();
    let (limited, _) = vault.register_agent("Limited agent").unwrap();
    vault
        .add_agent_exception(limited.id, unrelated, ExceptionKind::Only)
        .unwrap();
    vault
        .add_agent_exception(limited.id, unrelated, ExceptionKind::AlwaysAsk)
        .unwrap();
    drop(vault);

    let mac = Client::with_broker(data, "synthetic-answer-key", "unused-canary", true);
    mac.ok(json!({"op":"vault_open","path":path}));
    mac.ok(json!({"op":"unlock","passphrase":PASS}));
    let actions = |id| mac.ok(json!({"op":"item_actions","id":id}));
    let revision = actions(item)["revision"].clone();
    assert_eq!(actions(item)["answers"], json!([]));
    let token = zeroize::Zeroizing::new(token.expose().to_owned());
    assert_eq!(mac.ok(json!({"op":"questions"}))["broker"], true);
    let socket = data.join("broker.sock");
    std::thread::scope(|scope| {
        let run = scope.spawn(|| {
            client::send_with(
                &socket,
                &token,
                Action::Run {
                    access_request_id: None,
                    codes: Default::default(),
                    items: vec![item],
                    command: vec!["/bin/echo".into(), "ok".into()],
                    cwd: project.display().to_string(),
                    purpose: "Print ok.".into(),
                    path: Some("/usr/bin:/bin".into()),
                    user_request: Some("Print ok.".into()),
                },
                client::SendOptions {
                    timeout: Some(WAIT),
                    ..Default::default()
                },
            )
            .unwrap()
        });
        let deadline = Instant::now() + WAIT;
        let question = loop {
            let response = mac.ok(json!({"op":"questions"}));
            if let Some(question) = response["questions"].as_array().unwrap().first() {
                break question.clone();
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        };
        mac.ok(json!({
            "op":"question_answer","id":question["id"],"view":question["view"],
            "answer":"in_project","scope":"24h","auto":false
        }));
        let check = loop {
            let event = mac.events.recv_timeout(WAIT).unwrap();
            if event["type"] == "check" && event["subject"] == "question" {
                break event;
            }
        };
        mac.finish(&check, "passed", None);
        assert!(run.join().unwrap().ok);
    });

    let saved = actions(item)["answers"][0].clone();
    assert_eq!(saved["project"], "project");
    assert_eq!(saved["duration"], "for_24_hours");
    assert_eq!(mac.call(json!({
        "op":"item_answer_remove","id":unrelated,"revision":actions(unrelated)["revision"],"answer":saved["id"]
    }))["error"]["code"], "not_found");
    assert_eq!(
        mac.ok(json!({
            "op":"item_answer_remove","id":item,"revision":revision,"answer":saved["id"]
        }))["state"],
        "done"
    );
    assert_eq!(actions(item)["answers"], json!([]));
    assert_eq!(
        mac.ok(json!({
            "op":"item_always_ask","id":item,"revision":revision,"always_ask":true
        }))["state"],
        "done"
    );
    assert_eq!(actions(item)["always_ask"], true);
    let loosen = json!({"op":"item_always_ask","id":item,"revision":revision,"always_ask":false});
    let started = mac.ok(loosen.clone());
    mac.finish(&mac.check(&started, item), "cancelled", None);
    mac.attempt(&started, "failed");
    assert_eq!(actions(item)["always_ask"], true);
    mac.approve(loosen, item);
    assert_eq!(actions(item)["always_ask"], false);

    let detail = || mac.ok(json!({"op":"agent","id":agent.id}));
    let exception = detail()["exceptions"][0].clone();
    assert_eq!(exception["item_id"], unrelated);
    let remove = json!({
        "op":"item_exception_remove","agent":agent.id,"id":unrelated,
        "revision":exception["revision"],"kind":exception["rule"]
    });
    let started = mac.ok(remove.clone());
    mac.finish(&mac.check(&started, unrelated), "cancelled", None);
    mac.attempt(&started, "failed");
    assert_eq!(detail()["exceptions"][0], exception);
    mac.approve(remove, unrelated);
    assert_eq!(detail()["exceptions"], json!([]));

    let limited_detail = || mac.ok(json!({"op":"agent","id":limited.id}));
    let remove = |kind| {
        json!({
            "op":"item_exception_remove","agent":limited.id,"id":unrelated,
            "revision":actions(unrelated)["revision"],"kind":kind
        })
    };
    assert_eq!(mac.ok(remove("only"))["state"], "done");
    assert_eq!(limited_detail()["exceptions"][0]["rule"], "always_ask");
    let loosen = remove("always_ask");
    let started = mac.ok(loosen.clone());
    mac.finish(&mac.check(&started, unrelated), "cancelled", None);
    mac.attempt(&started, "failed");
    assert_eq!(limited_detail()["exceptions"][0]["rule"], "always_ask");
    mac.approve(loosen, unrelated);
    assert_eq!(limited_detail()["exceptions"], json!([]));
}

struct AnswerTestBouncer {
    address: std::net::SocketAddr,
    listener: std::net::TcpListener,
    stop: std::sync::Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl AnswerTestBouncer {
    fn new() -> Self {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let reader = listener.try_clone().unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let worker = std::thread::spawn(move || {
            for stream in reader.incoming() {
                if stopping.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(mut stream) = stream else { return };
                let _ = stream.set_read_timeout(Some(WAIT));
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let health = line.starts_with("GET /health ");
                let mut length = 0;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or_default() == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let request = serde_json::from_slice::<Value>(&body).unwrap_or_default();
                let (status, response) = if health {
                    ("200 OK", r#"{"status":"ok"}"#)
                } else if request["questions"].get("ready").is_some() {
                    (
                        "200 OK",
                        r#"{"model":"test-bouncer","answers":{"ready":{"type":"noul","noul":0.5}}}"#,
                    )
                } else {
                    ("503 Service Unavailable", "{}")
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                    response.len()
                );
            }
        });
        Self {
            address,
            listener,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for AnswerTestBouncer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(self.listener.local_addr().unwrap());
        self.worker.take().unwrap().join().unwrap();
    }
}
