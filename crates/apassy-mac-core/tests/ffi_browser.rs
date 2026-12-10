#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use apassy::broker::approvals::{OwnerCheck, OwnerGate};
use apassy::browser::webauthn::encode_bytes;
use apassy::browser::wire::{Data, Response};
use apassy::contracts::CredentialKind;
use apassy::host::cards::{CardEnd, FakeCard, FakeCardDesk, PeerGone};
use apassy::owner::serve::browser::BrowserFixture;
use apassy::vault::{Field, ItemDraft, SecretValue, Vault, custom_detail_name};
use apassy_mac_core::{ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string};
use serde_json::{Value, json};

const WAIT: Duration = Duration::from_secs(8);
const PASSPHRASE: &str = "synthetic browser test vault passphrase";
const PASSWORD: &str = "synthetic-browser-password";
const UPDATED_PASSWORD: &str = "synthetic-updated-password";
const ORIGIN: &str = "https://example.com";
const RID: &str = "3b241101-e2bb-4255-8caf-4136c566a962";

struct Client {
    handle: *mut ApassyMac,
    fixture: BrowserFixture,
    gate: OwnerGate,
    desk: FakeCardDesk,
    dir: tempfile::TempDir,
}

impl Client {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let fixture = BrowserFixture::new(&dir).unwrap();
        let (mac, desk, gate) = ApassyMac::with_test_cards(
            &json!({
                "data_dir":dir.path(),
                "host_home":dir.path().join("home"),
                "start_broker":false,
                "log_decisions":false
            })
            .to_string(),
        )
        .expect("start the test host");
        assert!(
            fs::symlink_metadata(dir.path().join("browser.sock"))
                .expect("start the test browser socket")
                .file_type()
                .is_socket()
        );
        Self {
            handle: Box::into_raw(mac),
            fixture,
            gate,
            desk,
            dir,
        }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: Client owns the live handle and request is NUL terminated.
        let reply = unsafe { apassy_mac_call(self.handle, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The FFI reply stays valid through apassy_mac_free_string.
        let bytes = unsafe { CStr::from_ptr(reply) }.to_bytes();
        let secret_in_reply = [PASSWORD, UPDATED_PASSWORD, PASSPHRASE]
            .iter()
            .any(|secret| {
                bytes
                    .windows(secret.len())
                    .any(|part| part == secret.as_bytes())
            });
        let parsed: Value = serde_json::from_slice(bytes).expect("JSON response");
        // SAFETY: This is the reply from apassy_mac_call above.
        unsafe { apassy_mac_free_string(reply) };
        assert!(
            !secret_in_reply,
            "A session or item response contains a secret."
        );
        assert_eq!(parsed["ok"], true, "{}", parsed["error"]["code"]);
        parsed["result"].clone()
    }

    fn open_vault(&self) -> u64 {
        let path = self.dir.path().join("fixture.db");
        let mut vault = Vault::create(&path, PASSPHRASE).unwrap();
        vault.unlock(PASSPHRASE).unwrap();
        let field = |name: &str, value: &str, secret| Field {
            name: name.into(),
            value: SecretValue::new(value.into()),
            secret,
        };
        let login = vault
            .add(ItemDraft {
                title: "Test login".into(),
                kind: CredentialKind::Login,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![
                    field("username", "test-user", false),
                    field("password", PASSWORD, true),
                    field("website", ORIGIN, false),
                    field(
                        &custom_detail_name("One-time password"),
                        "JBSWY3DPEHPK3PXP",
                        true,
                    ),
                ],
            })
            .unwrap();
        drop(vault);
        assert_eq!(
            self.call(json!({"op":"vault_open","path":path}))["state"],
            "locked"
        );
        assert_eq!(
            self.call(json!({"op":"unlock","passphrase":PASSPHRASE}))["state"],
            "unlocked"
        );
        login.id
    }

    fn raw_socket(&self, request: Value) -> Value {
        let mut stream = UnixStream::connect(self.dir.path().join("browser.sock")).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        writeln!(stream, "{request}").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn ask(&self, request: Value) -> (PeerGone, Receiver<Response>) {
        self.fixture.ask(request.to_string().as_bytes()).unwrap()
    }

    fn pending(&self) -> FakeCard {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(card) = self.desk.pending() {
                assert_eq!(card.card().source, "browser");
                assert!(card.card().deadline <= Instant::now() + Duration::from_secs(215));
                assert!(card.card().peer_gone.is_some());
                for fact in &card.card().facts {
                    assert!(!fact.contains(PASSWORD));
                    assert!(!fact.contains(UPDATED_PASSWORD));
                }
                return card;
            }
            assert!(Instant::now() < deadline, "Expected a browser owner card.");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn pass(&self, pending: FakeCard) {
        let proof = self
            .gate
            .authorize(
                pending.card().action.clone(),
                OwnerCheck::Passphrase(PASSPHRASE.to_owned().into()),
            )
            .unwrap();
        assert!(pending.finish(CardEnd::Passed(proof)));
    }

    fn approve(&self, request: Value) -> Response {
        let (_, reply) = self.ask(request);
        self.pass(self.pending());
        answer(&reply)
    }

    fn fill(&self, item: u64) -> (PeerGone, Receiver<Response>) {
        self.ask(json!({"v":1,"cmd":"fill","url":ORIGIN,"item":item}))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: Client owns this handle and all FFI calls are complete.
        unsafe { apassy_mac_free(self.handle) };
    }
}

fn answer(reply: &Receiver<Response>) -> Response {
    reply
        .recv_timeout(WAIT)
        .expect("Expected a browser response.")
}

fn client_data(kind: &str, origin: &str) -> String {
    encode_bytes(format!(
        r#"{{"type":"{kind}","challenge":"AAAAAAAAAAAAAAAAAAAAAA","origin":"{origin}","crossOrigin":false}}"#
    ).as_bytes())
}

fn registration(account: &str) -> Value {
    json!({
        "v":1,"cmd":"passkey_create","rid":RID,"origin":ORIGIN,"rp_id":"example.com",
        "client_data_json":client_data("webauthn.create", ORIGIN),"user_handle":"AQI=",
        "user_name":account,"user_display_name":"Test account","algorithms":[-7],
        "excluded":[],"title":"Test passkey","trusted_gesture":true,"owner_window_host":1
    })
}

fn assertion() -> Value {
    json!({
        "v":1,"cmd":"passkey_get","rid":RID,"origin":ORIGIN,"rp_id":"example.com",
        "client_data_json":client_data("webauthn.get", ORIGIN),"allowed":[]
    })
}

#[test]
fn status_locked_and_logins() {
    let client = Client::new();
    let status = || client.raw_socket(json!({"v":1,"cmd":"status"}));
    assert_eq!(status()["data"]["vault"], "none");
    assert_eq!(status()["data"]["version"], env!("CARGO_PKG_VERSION"));
    let item = client.open_vault();
    assert_eq!(status()["data"]["vault"], "unlocked");

    // A caller which connects directly still fails the real socket peer check.
    let logins = json!({"v":1,"cmd":"logins","url":ORIGIN});
    assert_eq!(client.raw_socket(logins.clone())["code"], "unsupported");
    let (_, reply) = client.ask(logins.clone());
    let response = answer(&reply);
    assert!(matches!(response.data, Data::Logins { logins, .. }
        if logins.len() == 1 && logins[0].item == item && logins[0].has_totp));

    assert_eq!(client.call(json!({"op":"lock"}))["state"], "locked");
    assert_eq!(status()["data"]["vault"], "locked");
    let (_, reply) = client.ask(logins);
    assert_eq!(answer(&reply).code, "vault_locked");
    assert!(client.desk.pending().is_none());
}

#[test]
fn browser_requests_update_the_last_request_time() {
    let client = Client::new();
    let last = || client.call(json!({"op":"tools_activity"}))["last_request_seconds"].clone();
    assert_eq!(last(), Value::Null);

    // As in egui, a request refused by the peer check is not a browser request.
    let logins = json!({"v":1,"cmd":"logins","url":ORIGIN});
    assert_eq!(client.raw_socket(logins.clone())["code"], "unsupported");
    assert_eq!(last(), Value::Null);

    let (_, reply) = client.ask(logins);
    answer(&reply);
    assert_eq!(last(), json!(0));
}

#[test]
fn fill_approval_and_cancel() {
    let client = Client::new();
    let item = client.open_vault();
    let (_, reply) = client.fill(item);
    let card = client.pending();
    assert!(
        card.card().fresh,
        "An old browser packet needs a fresh check."
    );
    assert_eq!(client.call(json!({"op":"session"}))["state"], "unlocked");
    assert!(reply.try_recv().is_err());
    client.pass(card);
    let response = answer(&reply);
    assert!(matches!(response.data, Data::Fill { password, origin, .. }
        if password.expose() == PASSWORD && origin == ORIGIN));

    let (_, reply) = client.fill(item);
    assert!(client.pending().finish(CardEnd::Denied));
    assert_eq!(answer(&reply).code, "cancelled");
}

#[test]
fn save_update_and_code() {
    let client = Client::new();
    let item = client.open_vault();
    let saved = client.approve(json!({
        "v":1,"cmd":"save","url":ORIGIN,"title":"Second login",
        "username":"second","password":PASSWORD
    }));
    assert!(matches!(saved.data, Data::Saved { item: saved } if saved != item));
    let deadline = Instant::now() + WAIT;
    loop {
        let notices = client.call(json!({"op":"notices"}));
        if notices["notices"].as_array().unwrap().iter().any(|notice| {
            notice["source"] == "browser"
                && notice["kind"] == "info"
                && notice["text"] == "The login \"Second login\" is saved."
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Expected the browser save notice."
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let generated = client.approve(json!({
        "v":1,"cmd":"create","url":ORIGIN,"title":"Generated login","username":"generated",
        "length":20,"symbols":true
    }));
    assert!(
        matches!(generated.data, Data::Fill { password, username, .. }
        if password.expose().len() == 20 && username == "generated")
    );
    let updated = client.approve(json!({
        "v":1,"cmd":"update","url":ORIGIN,"item":item,
        "username":"test-user","password":UPDATED_PASSWORD
    }));
    assert!(matches!(updated.data, Data::Updated { item: updated, .. } if updated == item));
    let filled = client.approve(json!({"v":1,"cmd":"fill","url":ORIGIN,"item":item}));
    assert!(matches!(filled.data, Data::Fill { password, .. }
        if password.expose() == UPDATED_PASSWORD));
    let code = client.approve(json!({"v":1,"cmd":"fill_code","url":ORIGIN,"item":item}));
    assert!(matches!(code.data, Data::Code { code, .. }
        if code.expose().len() == 6 && code.expose().bytes().all(|b| b.is_ascii_digit())));
}

#[test]
fn passkey_create_and_get() {
    let client = Client::new();
    client.open_vault();
    let created = client.approve(registration("passkey-user"));
    let Data::PasskeyCreated {
        credential_id,
        client_data_json,
        algorithm,
        ..
    } = created.data
    else {
        panic!("Browser refused registration: {}", created.code);
    };
    assert_eq!(algorithm, -7);
    assert_eq!(client_data_json, client_data("webauthn.create", ORIGIN));

    let response = client.approve(assertion());
    assert!(matches!(response.data, Data::Passkey {
        credential_id: signed, client_data_json, signature, algorithm: -7, ..
    } if signed == credential_id && !signature.is_empty()
        && client_data_json == client_data("webauthn.get", ORIGIN)));
}

#[test]
fn passkey_assertion_uses_the_selected_account() {
    let client = Client::new();
    client.open_vault();
    let first = client.approve(registration("first-user"));
    let Data::PasskeyCreated {
        credential_id: first,
        ..
    } = first.data
    else {
        panic!("Browser refused the first registration: {}", first.code);
    };
    assert!(matches!(
        client.approve(registration("second-user")).data,
        Data::PasskeyCreated { .. }
    ));

    let (_, reply) = client.ask(assertion());
    let card = client.pending();
    assert_eq!(card.choices().len(), 2);
    assert!(reply.try_recv().is_err());
    let selected = card
        .choices()
        .iter()
        .position(|choice| choice.detail.contains("first-user"))
        .unwrap();

    let wrong = client
        .gate
        .authorize(
            card.choices()[1 - selected].action.clone(),
            OwnerCheck::Passphrase(PASSPHRASE.to_owned().into()),
        )
        .unwrap();
    assert!(!card.finish_choice(selected, CardEnd::Passed(wrong)));
    assert!(reply.try_recv().is_err());

    let card = client.pending();
    let proof = client
        .gate
        .authorize(
            card.choices()[selected].action.clone(),
            OwnerCheck::Passphrase(PASSPHRASE.to_owned().into()),
        )
        .unwrap();
    assert!(card.finish_choice(selected, CardEnd::Passed(proof)));
    assert!(matches!(
        answer(&reply).data,
        Data::Passkey { credential_id, .. } if credential_id == first
    ));
}

#[test]
fn rejects_wrong_origin_before_any_card() {
    let client = Client::new();
    let item = client.open_vault();
    let (_, wrong_page) = client.ask(json!({
        "v":1,"cmd":"fill","url":"https://another.com","item":item
    }));
    assert_eq!(answer(&wrong_page).code, "no_match");
    let mut invalid = registration("passkey-user");
    invalid["client_data_json"] = json!(client_data("webauthn.create", "https://another.com"));
    let (_, wrong_origin) = client.ask(invalid);
    assert_eq!(answer(&wrong_origin).code, "bad_request");
    let mut invalid = assertion();
    invalid["rp_id"] = json!("another.com");
    let (_, wrong_rp) = client.ask(invalid);
    assert_eq!(answer(&wrong_rp).code, "unsupported");
    assert!(client.desk.pending().is_none());
}

#[test]
fn hangup_and_lock_cancel_cards() {
    let client = Client::new();
    let item = client.open_vault();
    let (gone, reply) = client.fill(item);
    let pending = client.pending();
    gone.set();
    assert_eq!(answer(&reply).code, "cancelled");
    assert!(!pending.finish(CardEnd::Denied));

    let (_, reply) = client.fill(item);
    let pending = client.pending();
    let proof = client
        .gate
        .authorize(
            pending.card().action.clone(),
            OwnerCheck::Passphrase(PASSPHRASE.to_owned().into()),
        )
        .unwrap();
    assert_eq!(client.call(json!({"op":"lock"}))["state"], "locked");
    assert!(!pending.finish(CardEnd::Passed(proof)));
    assert_eq!(answer(&reply).code, "cancelled");
}

#[test]
fn agent_wait_replaces_an_old_wait() {
    let client = Client::new();
    let request = json!({"v":1,"cmd":"agent_wait","instance":"aabbccddeeff00112233445566778899"});
    let (_, old) = client.ask(request.clone());
    let (gone, next) = client.ask(request);
    assert!(matches!(
        answer(&old).data,
        Data::AgentWait { pending: false }
    ));
    assert!(next.try_recv().is_err());
    gone.set();
    assert_eq!(answer(&next).code, "cancelled");
    assert!(client.desk.pending().is_none());
}
