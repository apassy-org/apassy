#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use apassy::agent::client::{self, SendOptions};
use apassy::agent::wire::Action;
use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
use apassy::contracts::CredentialKind;
use apassy::vault::{
    Declaration, Environment, Field, ItemDraft, Reversibility, RiskLevel, Scope, SecretValue, Vault,
};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PASS: &str = "Synthetic review passphrase";
const LIMIT: Duration = Duration::from_secs(12);

unsafe extern "C" fn event(context: *mut c_void, input: *const c_char) {
    // SAFETY: Client keeps the sender alive until free.
    let send = unsafe { &*context.cast::<Sender<Value>>() };
    // SAFETY: the core passes a NUL-terminated event that stays valid during this call.
    let bytes = unsafe { CStr::from_ptr(input) }.to_bytes();
    if let Ok(value) = serde_json::from_slice(bytes) {
        let _ = send.send(value);
    }
}

struct Client {
    handle: *mut ApassyMac,
    _send: Box<Sender<Value>>,
    events: Receiver<Value>,
}

impl Client {
    fn new(data: &Path) -> Self {
        let config = CString::new(
            json!({
                "data_dir":data, "start_broker":true, "log_decisions":false
            })
            .to_string(),
        )
        .unwrap();
        let (send, events) = mpsc::channel();
        let mut send = Box::new(send);
        // SAFETY: The config ends in NUL. The boxed sender lives through free.
        let handle = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(event),
                Some(event),
                std::ptr::from_mut(&mut *send).cast(),
            )
        };
        assert!(!handle.is_null());
        Self {
            handle,
            _send: send,
            events,
        }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: Client owns the handle and the NUL-terminated request.
        let reply = unsafe { apassy_mac_call(self.handle, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: the core returns an owned NUL-terminated reply. It is read before it is freed.
        let value = unsafe { serde_json::from_slice(CStr::from_ptr(reply).to_bytes()) };
        // SAFETY: `reply` came from `apassy_mac_call`, is not used after this, and is freed once.
        unsafe { apassy_mac_free_string(reply) };
        value.unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let mut reply = self.call(request);
        assert_eq!(reply["ok"], true, "{}", reply["error"]);
        reply["result"].take()
    }

    fn check(&self, subject: &str) -> Value {
        wait_for(|| {
            let event = self.events.recv_timeout(LIMIT).expect("owner check");
            (event["type"] == "check" && event["subject"] == subject).then_some(event)
        })
    }

    fn finish(&self, check: &Value, outcome: &str) {
        self.ok(json!({"op":"owner_check_finish","check_id":check["check_id"],"outcome":outcome}));
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: All calls have returned. Client owns the live handle.
        unsafe { apassy_mac_free(self.handle) };
    }
}

fn wait_for<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(Instant::now() < deadline, "Expected state did not arrive.");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn restored_credential_requires_review_before_the_broker_offers_a_run() {
    let temp = tempfile::Builder::new()
        .prefix("s10-review-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap();
    let data = temp.path();
    BouncerSettings {
        start: StartMode::Off,
        ..Default::default()
    }
    .save(&data.join(SETTINGS_FILE))
    .unwrap();
    let backup = data.join("source.bak");
    let mut source = Vault::create(&data.join("source.apassy"), PASS).unwrap();
    source.unlock(PASS).unwrap();
    let item = source
        .add(ItemDraft {
            title: "Synthetic key".into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new("synthetic-value".into()),
                secret: true,
            }],
        })
        .unwrap()
        .id;
    source
        .set_env_binding(item, "REVIEW_TEST_KEY", "token")
        .unwrap();
    source
        .save_declaration(
            item,
            &Declaration {
                project: "Review project".into(),
                environment: Environment::Development,
                risk: RiskLevel::Low,
                scope: Scope::ReadOnly,
                reversibility: Reversibility::Reversible,
            },
            None,
            None,
        )
        .unwrap();
    source.backup(&backup).unwrap();
    drop(source);

    let mac = Client::new(data);
    assert_eq!(
        mac.ok(json!({"op":"restore","backup":backup,"name":"Restored","passphrase":PASS}))["state"],
        "locked"
    );
    mac.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(mac.ok(json!({"op":"questions"}))["broker"], true);
    let review = || mac.ok(json!({"op":"review_items"}));
    assert_eq!(
        review(),
        json!({"count":1,"items":[{"id":item,"name":"Synthetic key"}]})
    );
    mac.ok(json!({"op":"lock"}));
    assert_eq!(
        mac.call(json!({"op":"review_items"}))["error"]["code"],
        "locked"
    );
    mac.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(review()["items"][0]["id"], item);

    let actions = || mac.ok(json!({"op":"item_actions","id":item}));
    assert_eq!(actions()["review"]["variable"], "REVIEW_TEST_KEY");
    assert_eq!(
        actions()["review"]["variable_field"],
        "Gets the field Token"
    );
    let shown = actions();
    let confirm_request = |shown: &Value| {
        json!({
            "op":"item_confirm_review", "id":item, "revision":shown["revision"],
            "review_digest":shown["review"]["digest"],
        })
    };
    let tighten = mac.ok(json!({
        "op":"item_environment", "id":item, "revision":shown["revision"],
        "environment":"production",
    }));
    assert_eq!(tighten["state"], "done");
    assert_eq!(actions()["revision"], shown["revision"]);
    assert_ne!(actions()["review"]["digest"], shown["review"]["digest"]);
    assert_eq!(
        mac.call(confirm_request(&shown))["error"]["code"],
        "conflict"
    );

    let setup = mac.ok(json!({"op":"agent_add","host":"other"}))["setup"].clone();
    mac.finish(&mac.check("agent_setup"), "passed");
    let token = wait_for(|| {
        let mut status = mac.ok(json!({"op":"agent_setup","setup":setup}));
        assert_ne!(status["state"], "failed");
        status["token"]
            .take()
            .as_str()
            .map(|value| Zeroizing::new(value.to_owned()))
    });
    let send = || {
        client::send_with(
            &data.join("broker.sock"),
            &token,
            Action::Run {
                access_request_id: None,
                codes: Default::default(),
                items: vec![item],
                command: vec!["/bin/echo".into(), "ok".into()],
                cwd: data.display().to_string(),
                purpose: "Print ok.".into(),
                path: Some("/usr/bin:/bin".into()),
                user_request: Some("Print ok.".into()),
            },
            SendOptions {
                timeout: Some(LIMIT),
                ..Default::default()
            },
        )
        .unwrap()
    };
    assert_eq!(send().error.unwrap().code, "review_required");

    let confirm = || mac.ok(confirm_request(&actions()));
    let checking = confirm();
    let check = mac.check("item");
    assert_eq!(check["attempt"], checking["attempt"]);
    assert_eq!(check["item"], item);
    assert_eq!(mac.ok(json!({"op":"session"}))["state"], "unlocked");
    mac.finish(&check, "cancelled");
    let attempt =
        |started: &Value| mac.ok(json!({"op":"item_attempt","attempt":started["attempt"]}));
    wait_for(|| (attempt(&checking)["state"] == "failed").then_some(()));
    assert_eq!(send().error.unwrap().code, "review_required");

    let checking = confirm();
    mac.finish(&mac.check("item"), "passed");
    wait_for(|| (attempt(&checking)["state"] == "done").then_some(()));
    assert_eq!(review(), json!({"count":0,"items":[]}));
    assert!(actions()["review"].is_null());

    thread::scope(|scope| {
        let run = scope.spawn(send);
        let question = wait_for(|| {
            mac.ok(json!({"op":"questions"}))["questions"]
                .as_array()
                .unwrap()
                .first()
                .cloned()
        });
        mac.ok(json!({"op":"question_answer","id":question["id"],"view":question["view"],"answer":"deny","auto":false}));
        assert_ne!(run.join().unwrap().error.unwrap().code, "review_required");
    });
}
