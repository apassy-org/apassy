#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use apassy::contracts::CredentialKind;
use apassy::owner::owner_store::detail_field_name;
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

mod common;
use common::assert_shape;

const PASSPHRASE: &str = "synthetic vault passphrase";
const SECRET: &str = "synthetic-token-s1a-1920";
const HIDDEN_DETAIL: &str = "synthetic-recovery-s1a-4612";

unsafe extern "C" fn event(ctx: *mut c_void, event: *const c_char) {
    // SAFETY: Client keeps the sender alive until free returns.
    let send = unsafe { &*ctx.cast::<Sender<Value>>() };
    // SAFETY: the event is a NUL-terminated string for the duration of this call.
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
        Self::start(dir, start_broker, false)
    }

    fn start(dir: &Path, start_broker: bool, log_decisions: bool) -> Self {
        let config = CString::new(
            json!({"data_dir": dir, "start_broker": start_broker, "log_decisions": log_decisions})
                .to_string(),
        )
        .unwrap();
        let (send, events) = mpsc::channel();
        let mut sender = Box::new(send);
        // SAFETY: the C string stays alive during new. The sender stays alive
        // until after the handle stops the poll thread.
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

    fn raw(&self, request: &CStr) -> String {
        // SAFETY: self owns the handle and request is NUL-terminated.
        let response = unsafe { apassy_mac_call(self.mac, request.as_ptr()) };
        assert!(!response.is_null());
        // SAFETY: the response remains valid until freed below.
        let text = unsafe { CStr::from_ptr(response) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: the response belongs to this call and is still live.
        unsafe { apassy_mac_free_string(response) };
        text
    }

    fn call(&self, request: Value) -> Value {
        let wire = CString::new(request.to_string()).unwrap();
        serde_json::from_str(&self.raw(&wire)).unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let answer = self.call(request);
        assert_eq!(answer["ok"], true, "{answer}");
        answer["result"].clone()
    }

    fn wait_for_session_event(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let event = self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("session event");
            if event["topics"]
                .as_array()
                .unwrap()
                .contains(&json!("session"))
            {
                return;
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: each Client owns its own handle and all calls have finished.
        unsafe { apassy_mac_free(self.mac) };
    }
}

fn private_temp_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap()
}

#[test]
fn create_vault_reports_the_minimum_passphrase_length() {
    let dir = private_temp_dir();
    let client = Client::new(dir.path(), false);
    let result = client.call(json!({
        "op":"vault_create", "name":"Test", "passphrase":"12345678901", "touch_id":false
    }));
    assert_eq!(apassy::vault::MIN_PASSPHRASE_BYTES, 12);
    assert_eq!(result["error"]["code"], "invalid_input");
    assert_eq!(
        result["error"]["message"],
        "The passphrase must have a minimum of 12 characters."
    );
    assert_eq!(client.ok(json!({"op":"session"}))["state"], "no_vault");
}

#[test]
fn vault_session_and_read_only_items() {
    let dir = private_temp_dir();
    let client = Client::new(dir.path(), true);
    let socket = dir.path().join("broker.sock");
    UnixStream::connect(&socket).expect("broker listens in the private directory");
    assert_eq!(
        client.ok(json!({"op":"info"}))["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        client.ok(json!({"op":"session"})),
        json!({
            "state":"no_vault", "vault":null, "touch_id_unlock":false, "unlock_id":null,
        })
    );
    assert_eq!(
        client.call(json!({"op":"items", "query":"", "kind":null}))["error"]["code"],
        "no_vault"
    );

    let created = client.ok(
        json!({"op":"vault_create", "name":"Personal", "passphrase":PASSPHRASE, "touch_id":false}),
    );
    assert_eq!(created["state"], "unlocked");
    assert_eq!(created["vault"]["name"], "Personal");
    assert_eq!(
        client.call(json!({
            "op":"vault_create", "name":"Personal", "passphrase":PASSPHRASE, "touch_id":false
        }))["error"]["code"],
        "exists"
    );
    let path = Path::new(created["vault"]["path"].as_str().unwrap());
    assert_eq!(
        client.ok(json!({"op":"vaults"}))["vaults"],
        json!([
            {"name":"Personal", "path":path, "current":true},
        ])
    );
    client.wait_for_session_event();
    assert_eq!(client.ok(json!({"op":"lock"}))["state"], "locked");
    client.wait_for_session_event();
    assert_eq!(
        client.call(json!({"op":"unlock_touch_id"}))["error"]["code"],
        "unavailable"
    );
    assert_eq!(
        client.call(json!({"op":"unlock", "passphrase":"wrong passphrase"}))["error"]["code"],
        "wrong_passphrase"
    );
    assert_eq!(
        client.call(json!({"op":"item", "id":42}))["error"]["code"],
        "locked"
    );
    assert_eq!(
        client.ok(json!({"op":"unlock", "passphrase":PASSPHRASE}))["state"],
        "unlocked"
    );
    client.wait_for_session_event();
    assert_eq!(client.ok(json!({"op":"activity"})), json!({}));

    // The host owns the vault file lock. Release it before the test API adds the item.
    drop(client);
    assert!(!socket.exists());
    let (id, revision) = seed_item(path);
    let variable = detail_field_name("Variable");
    let hidden = detail_field_name("Recovery");

    let client = Client::new(dir.path(), false);
    assert!(!socket.exists());
    assert_eq!(client.ok(json!({"op":"session"}))["state"], "locked");
    assert_eq!(
        client.ok(json!({"op":"vault_open", "path":path}))["state"],
        "locked"
    );
    client.ok(json!({"op":"unlock", "passphrase":PASSPHRASE}));
    assert_eq!(
        client.call(json!({"op":"item", "id":id + 1}))["error"]["code"],
        "not_found"
    );
    assert_eq!(
        client.ok(json!({"op":"items", "query":"Stripe", "kind":"api_key"}))["items"],
        json!([
            {"id":id, "name":"Stripe test", "kind":"api_key", "service":"api.stripe.com", "project":"", "revision":revision},
        ])
    );
    assert_eq!(
        client.ok(json!({"op":"items", "query":"Stripe", "kind":"login"}))["items"],
        json!([])
    );
    assert_eq!(
        client.ok(json!({"op":"items", "query":"Stripe", "search_generation":2}))["items"][0]["id"],
        id
    );
    assert_eq!(
        client.call(json!({"op":"items", "query":"", "search_generation":1}))["error"]["code"],
        "cancelled"
    );
    assert_eq!(
        client.ok(json!({"op":"items", "query":""}))["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let request = CString::new(json!({"op":"item", "id":id}).to_string()).unwrap();
    let text = client.raw(&request);
    assert!(!text.contains(SECRET));
    assert!(!text.contains(HIDDEN_DETAIL));
    let answer: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(answer["ok"], true);
    let item = &answer["result"];
    assert_eq!(item["name"], "Stripe test");
    assert_eq!(item["notes"], "Synthetic credential");
    assert_eq!(item["host"], "api.stripe.com");
    assert_eq!(item["revision"], revision);
    assert_eq!(item["archived"], false);
    assert!(
        item["secret_fields"]
            .as_array()
            .unwrap()
            .contains(&json!({"name":"token", "label":"Token"}))
    );
    let details = item["details"].as_array().unwrap();
    assert!(details.contains(&json!({"name":variable,"label":"Variable","value":"STRIPE_SECRET_KEY","hidden":false,"totp":false})));
    assert!(details.contains(
        &json!({"name":hidden,"label":"Recovery","value":null,"hidden":true,"totp":false})
    ));
}

#[test]
fn shared_contract_fixtures_match_real_responses() {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/s1.json"
    ))
    .unwrap();
    let dir = private_temp_dir();
    let mut client = Client::new(dir.path(), false);
    let check = |client: &Client, name: &str, adapt: &dyn Fn(&mut Value)| {
        let fixture = &fixtures[name];
        let mut request = fixture["request"].clone();
        adapt(&mut request);
        let actual = client.call(request);
        assert_eq!(actual["ok"], fixture["response"]["ok"], "{name}: {actual}");
        if actual["ok"] == false {
            assert_eq!(
                actual["error"]["code"],
                fixture["response"]["error"]["code"]
            );
        }
        assert_shape(&actual, &fixture["response"], name);
        actual
    };
    let unchanged = &|_: &mut Value| {};
    for name in ["info", "session_no_vault", "unlock_touch_id_no_vault"] {
        check(&client, name, unchanged);
    }
    let created = check(&client, "vault_create", unchanged);
    let path = Path::new(created["result"]["vault"]["path"].as_str().unwrap());
    for name in ["vaults", "activity", "lock"] {
        check(&client, name, unchanged);
    }

    drop(client);
    let (id, _) = seed_item(path);
    client = Client::new(dir.path(), false);
    check(&client, "vault_open", &|request| {
        request["path"] = json!(path)
    });

    for name in ["unlock", "unlock_touch_id", "items"] {
        check(&client, name, unchanged);
    }
    check(&client, "item", &|request| request["id"] = json!(id));
}

fn seed_item(path: &Path) -> (u64, u64) {
    let variable = detail_field_name("Variable");
    let hidden = detail_field_name("Recovery");
    let mut vault = Vault::open(path).unwrap();
    vault.unlock(PASSPHRASE).unwrap();
    let added = vault
        .add(ItemDraft {
            title: "Stripe test".into(),
            kind: CredentialKind::ApiKey,
            notes: "Synthetic credential".into(),
            tags: vec![],
            fields: vec![
                field("token", SECRET, true),
                field("service", "api.stripe.com", false),
                field("host", "api.stripe.com", false),
                field(&variable, "STRIPE_SECRET_KEY", false),
                field(&hidden, HIDDEN_DETAIL, true),
            ],
        })
        .unwrap();
    (added.id, added.revision)
}

fn field(name: &str, value: &str, secret: bool) -> Field {
    Field {
        name: name.into(),
        value: SecretValue::new(value.into()),
        secret,
    }
}

#[test]
fn invalid_input_and_null_free() {
    let dir = private_temp_dir();
    let client = Client::new(dir.path(), true);
    for request in [
        c"{",
        c"\xff",
        c"{}",
        c"{\"op\":\"unknown\"}",
        c"{\"op\":\"unlock\"}",
    ] {
        let answer: Value = serde_json::from_str(&client.raw(request)).unwrap();
        assert_eq!(answer["ok"], false);
        assert_eq!(answer["error"]["code"], "invalid_input");
    }
    // SAFETY: all supplied C strings are valid, and the functions accept NULL for free.
    unsafe {
        assert!(
            apassy_mac_new(
                c"{\"data_dir\":\"relative\",\"start_broker\":true}".as_ptr(),
                None,
                None,
                ptr::null_mut()
            )
            .is_null()
        );
        assert!(apassy_mac_new(c"{".as_ptr(), None, None, ptr::null_mut()).is_null());
        apassy_mac_free(ptr::null_mut());
        apassy_mac_free_string(ptr::null_mut());
    }
}

#[test]
fn rejects_relative_home_and_home_with_nul() {
    let dir = private_temp_dir();
    for host_home in ["relative", "/unsafe\0path"] {
        let config = CString::new(
            json!({"data_dir": dir.path(), "host_home": host_home, "start_broker": false})
                .to_string(),
        )
        .unwrap();
        // SAFETY: config is a live NUL-terminated C string and no callback is supplied.
        let handle = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        // SAFETY: a non-NULL handle is live and no calls used it.
        unsafe { apassy_mac_free(handle) };
        assert!(handle.is_null());
    }
}

#[test]
fn decision_log_uses_the_configured_data_directory() {
    let dir = private_temp_dir();
    let _client = Client::start(dir.path(), false, true);
    apassy::decision_log::append(&apassy::decision_log::Line::default());
    let path = dir.path().join("Library/Logs/Apassy/bouncer-decisions.log");
    let contents = std::fs::read_to_string(path).unwrap();
    assert!(
        serde_json::from_str::<Value>(contents.trim())
            .unwrap()
            .is_object()
    );
}

#[cfg(debug_assertions)]
#[test]
fn session_auto_lock_sends_an_event() {
    const TEST: &str = "session_auto_lock_sends_an_event";
    const LOCK_EVENT_FILE: &str = "APASSY_TEST_LOCK_EVENT_FILE";
    if let Some(lock_event) = std::env::var_os(LOCK_EVENT_FILE) {
        let dir = private_temp_dir();
        let client = Client::new(dir.path(), false);
        assert_eq!(
            client.ok(json!({
                "op":"vault_create", "name":"Test", "passphrase":PASSPHRASE, "touch_id":false
            }))["state"],
            "unlocked"
        );
        client.wait_for_session_event();
        std::fs::write(lock_event, "").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            client.wait_for_session_event();
            if client.ok(json!({"op":"session"}))["state"] == "locked" {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the native event did not lock the vault"
            );
        }
        return;
    }

    // Set helper overrides in a new test process. No test changes the environment,
    // native auto-lock settings, or Keychain of the current process.
    let dir = private_temp_dir();
    let helper = dir.path().join("helper");
    std::fs::write(
        &helper,
        r#"#!/bin/sh
read -r request
case "$request" in
    '{"cmd":"auto_lock_read"}')
        printf '%s\n' '{"ok":true,"policy":"session"}'
        ;;
    '{"cmd":"owner_lifecycle"}')
        while [ ! -f "$APASSY_TEST_LOCK_EVENT_FILE" ]; do sleep 0.05; done
        n=1
        while :; do
            printf '{"ok":true,"sequence":%s,"lock_counter":%s,"active":false,"screen_locked":true,"revoke":true,"idle_seconds":0,"event":"screen_locked"}\n' "$n" "$n"
            n=$((n + 1))
            sleep 0.05
        done
        ;;
    *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&helper, Permissions::from_mode(0o700)).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture"])
        .env(apassy::native::HELPER_ENV, &helper)
        .env(apassy::native::KEYCHAIN_HELPER_ENV, &helper)
        .env(apassy::native::NOTIFIER_ENV, &helper)
        .env(LOCK_EVENT_FILE, dir.path().join("lock"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
