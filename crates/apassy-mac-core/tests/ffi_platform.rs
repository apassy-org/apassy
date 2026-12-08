#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof};
use apassy::browser::webauthn::{decode_bytes, encode_bytes};
use apassy::contracts::CredentialKind;
use apassy::host::cards::{CardEnd, FakeCard, FakeCardDesk};
use apassy::owner::owner_store::detail_field_name;
use apassy::vault::{Field, ItemDraft, PasskeyCreate, PasskeyTarget, SecretValue, Vault};
use apassy_mac_core::{ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string};
use serde_json::{Value, json};

const PASS: &str = "synthetic autofill vault passphrase";
const PASSWORD: &str = "synthetic autofill password";
const SEED: &str = "JBSWY3DPEHPK3PXP";
const RP: &str = "login.example.test";
const HASH: [u8; 32] = [9; 32];
const WAIT: Duration = Duration::from_secs(8);

// This bridge forwards JSON lines between Host and the test. The test drives
// both ends of the same pipe protocol as the signed bridge, including cancel.
const BRIDGE: &str = r#"#!/usr/bin/python3
import os
import pathlib
import socket
import threading

control = socket.socket(socket.AF_UNIX)
control.settimeout(4)
control.connect(str(pathlib.Path(__file__).with_name("test.sock")))
control.settimeout(None)

def forward_replies():
    try:
        while data := os.read(0, 65536):
            control.sendall(data)
        control.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass

threading.Thread(target=forward_replies, daemon=True).start()
try:
    while data := control.recv(65536):
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(1, remaining):]
finally:
    control.close()
"#;

struct Client(*mut ApassyMac);

impl Client {
    fn new(dir: &Path) -> (Self, FakeCardDesk, OwnerGate) {
        let config = json!({
            "data_dir":dir,
            "start_broker":false,
            "log_decisions":false,
        });
        let (mac, cards, gate) = ApassyMac::with_test_cards(&config.to_string()).unwrap();
        (Self(Box::into_raw(mac)), cards, gate)
    }

    fn call(&self, request: Value) -> Value {
        let input = CString::new(request.to_string()).unwrap();
        // SAFETY: Client owns the handle and input through the call.
        let out = unsafe { apassy_mac_call(self.0, input.as_ptr()) };
        assert!(!out.is_null());
        // SAFETY: The reply remains live until Client frees it below.
        let value = unsafe { serde_json::from_slice(CStr::from_ptr(out).to_bytes()) };
        // SAFETY: Client owns this reply and frees it once.
        unsafe { apassy_mac_free_string(out) };
        let value: Value = value.unwrap();
        assert_eq!(value["ok"], true, "{}", value["error"]["code"]);
        value["result"].clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: Client owns this handle and all calls are complete.
        unsafe { apassy_mac_free(self.0) };
    }
}

struct Bridge(BufReader<UnixStream>);

impl Bridge {
    fn accept(listener: &UnixListener) -> Self {
        let stream = until(|| match listener.accept() {
            Ok((socket, _)) => Some(socket),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => None,
            Err(err) => panic!("The test bridge could not connect: {err}"),
        });
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.set_write_timeout(Some(WAIT)).unwrap();
        let mut bridge = Self(BufReader::new(stream));
        bridge.send(json!({"type":"ready", "v":1, "socket":"/synthetic-test.sock"}));
        bridge
    }

    fn send(&mut self, line: Value) {
        let stream = self.0.get_mut();
        serde_json::to_writer(&mut *stream, &line).unwrap();
        stream.write_all(b"\n").unwrap();
    }

    fn request(&mut self, id: u64, payload: Value) {
        self.send(request(id, payload));
    }

    fn reply(&mut self, id: u64) -> Value {
        let line = self.line();
        assert_eq!(line["type"], "response");
        assert_eq!(line["rid"], rid(id));
        if line["result"]["ok"] == false {
            assert_no_secret(&line);
            assert!(line["result"].get("result").is_none());
        }
        line["result"].clone()
    }

    fn expect_shutdown(&mut self) {
        assert_eq!(self.line()["type"], "shutdown");
        assert_eq!(
            self.0.read(&mut [0]).unwrap(),
            0,
            "The bridge must close its connection."
        );
    }

    fn line(&mut self) -> Value {
        let mut line = Vec::new();
        assert!(self.0.read_until(b'\n', &mut line).unwrap() > 0);
        serde_json::from_slice(&line).unwrap()
    }
}

fn request(id: u64, payload: Value) -> Value {
    json!({
        "type":"request", "v":1, "rid":rid(id), "owner_check":false,
        "peer":{
            "check":"development_override", "path":"", "pid":1,
            "signing_identifier":"", "source":"macos_autofill_extension", "team":"",
        },
        "payload":payload,
    })
}

fn rid(id: u64) -> String {
    format!("A1B2C3D4-0000-4000-8000-{id:012X}")
}

fn until<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + WAIT;
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(
            Instant::now() < end,
            "The test did not receive an event in time."
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn pending(cards: &FakeCardDesk) -> FakeCard {
    let card = until(|| cards.pending());
    assert_eq!(card.card().source, "autofill");
    assert!(card.card().peer_gone.is_some());
    assert!(card.card().deadline > Instant::now());
    assert_no_secret(&json!(card.card().facts));
    card
}

fn proof(gate: &OwnerGate, card: &FakeCard) -> OwnerProof {
    gate.authorize(
        card.card().action.clone(),
        OwnerCheck::Passphrase(PASS.to_owned().into()),
    )
    .unwrap()
}

fn assert_no_secret(value: &Value) {
    let text = value.to_string();
    assert!(
        ![PASSWORD, SEED, PASS, "passkey_key"]
            .iter()
            .any(|needle| text.contains(needle))
    );
}

fn login(vault: &mut Vault, title: &str, host: &str, with_code: bool) -> u64 {
    let field = |name: &str, value: &str, secret| Field {
        name: name.into(),
        value: SecretValue::new(value.into()),
        secret,
    };
    let mut fields = vec![
        field("website", &format!("https://{host}/login"), false),
        field("username", "synthetic@example.test", false),
        field("password", PASSWORD, true),
    ];
    if with_code {
        fields.push(field(&detail_field_name("One-time password"), SEED, true));
    }
    vault
        .add(ItemDraft {
            title: title.into(),
            kind: CredentialKind::Login,
            notes: String::new(),
            tags: vec![],
            fields,
        })
        .unwrap()
        .id
}

fn register() -> Value {
    json!({
        "op":"passkey_register", "rp_id":RP, "title":"New login",
        "user_name":"synthetic@example.test", "user_display_name":"Synthetic",
        "user_handle":encode_bytes(b"synthetic new account"),
        "client_data_hash":encode_bytes(&HASH), "algorithms":[-7],
    })
}

fn check_bridge_eof(bridge: &Path) {
    // The test peer listens but never calls accept or sends a request.
    let socket = bridge.with_file_name("test.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut child = Command::new(bridge)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdin.take());

    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("The test bridge did not exit after stdin closed.");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(status.success());
    drop(listener);
    fs::remove_file(socket).unwrap();
}

#[test]
fn ffi_platform() {
    // The test executable gets a private bridge override through its own
    // environment. Leave the parent process and other tests unchanged.
    const WORK: &str = "APASSY_FFI_PLATFORM_TEST_DIR";
    if let Some(path) = std::env::var_os(WORK) {
        let path = Path::new(&path);
        assert_eq!(path.parent(), Some(Path::new("/private/tmp")));
        assert!(
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("apassy-platform-")
        );
        run_platform(path);
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("apassy-platform-")
        .tempdir_in("/private/tmp")
        .unwrap();
    let bridge = dir.path().join("bridge");
    fs::write(&bridge, BRIDGE).unwrap();
    fs::set_permissions(&bridge, fs::Permissions::from_mode(0o700)).unwrap();
    check_bridge_eof(&bridge);
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "ffi_platform", "--nocapture"])
        .env(WORK, dir.path())
        .env("APASSY_CREDENTIAL_BRIDGE", &bridge)
        .env_remove("APASSY_NATIVE_HELPER")
        .env_remove("APASSY_NATIVE_KEYCHAIN_HELPER")
        .env_remove("APASSY_NATIVE_NOTIFIER")
        .status()
        .unwrap();
    assert!(status.success());
}

fn run_platform(dir: &Path) {
    let socket = dir.join("test.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let path = dir.join("autofill.apassy");
    let (coded, other, existing) = {
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let coded = login(&mut vault, "Matched login", RP, true);
        let other = login(&mut vault, "Other login", "other.example.test", false);
        let archived = login(&mut vault, "Archived login", RP, false);
        vault.set_archived(archived, true).unwrap();
        let existing = vault
            .create_passkey(PasskeyCreate {
                rp_id: RP,
                user_handle: b"synthetic account",
                user_name: "synthetic@example.test",
                user_display_name: "Synthetic",
                client_data_hash: &HASH,
                algorithms: &[-7],
                exclude: &[],
                target: PasskeyTarget::NewItem {
                    title: "Passkey only".into(),
                },
            })
            .unwrap();
        (coded, other, existing)
    };
    let data = dir.join("data");
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    let (client, cards, gate) = Client::new(&data);
    assert_eq!(
        client.call(json!({"op":"vault_open","path":path}))["state"],
        "locked"
    );
    assert!(matches!(listener.accept(), Err(err) if err.kind() == std::io::ErrorKind::WouldBlock));
    assert!(cards.pending().is_none());

    client.call(json!({"op":"unlock","passphrase":PASS}));
    let mut bridge = Bridge::accept(&listener);

    bridge.request(1, json!({"op":"autofill_list","domains":[RP]}));
    let list = bridge.reply(1);
    assert_eq!(list["ok"], true);
    assert_no_secret(&list);
    assert_eq!(list["result"]["matches"].as_array().unwrap().len(), 1);
    assert_eq!(list["result"]["matches"][0]["id"], coded);
    assert_eq!(list["result"]["matches"][0]["has_totp"], true);
    assert_eq!(list["result"]["others"].as_array().unwrap().len(), 1);
    assert_eq!(list["result"]["others"][0]["id"], other);
    bridge.request(2, json!({"op":"credential_identities"}));
    let identities = bridge.reply(2);
    assert_no_secret(&identities);
    assert_eq!(
        identities["result"]["identities"].as_array().unwrap().len(),
        2
    );
    assert_eq!(identities["result"]["totp"].as_array().unwrap().len(), 1);
    assert_eq!(identities["result"]["totp"][0]["id"], coded);
    assert_eq!(identities["result"]["passkeys"][0]["id"], existing.item_id);
    assert!(cards.pending().is_none());

    bridge.request(3, json!({"op":"autofill_credential","id":coded}));
    let card = pending(&cards);
    assert!(
        matches!(&card.card().action, OwnerAction::FillSystemLogin { rid: id, item_id, .. }
        if *id == rid(3) && *item_id == coded)
    );
    // The poller leaves the Host available while the owner check is pending.
    assert_eq!(client.call(json!({"op":"session"}))["state"], "unlocked");
    let pass = proof(&gate, &card);
    assert!(card.finish(CardEnd::Passed(pass)));
    let fill = bridge.reply(3);
    assert_eq!(fill["ok"], true);
    assert!(fill["result"]["password"].as_str() == Some(PASSWORD));
    assert_eq!(fill["result"]["username"], "synthetic@example.test");

    bridge.request(4, json!({"op":"autofill_credential","id":coded}));
    assert!(pending(&cards).finish(CardEnd::Denied));
    assert_eq!(bridge.reply(4)["error"]["code"], "cancelled");

    bridge.request(5, json!({"op":"autofill_code","id":coded}));
    let card = pending(&cards);
    assert!(
        matches!(&card.card().action, OwnerAction::FillSystemCode { item_id, .. } if *item_id == coded)
    );
    let pass = proof(&gate, &card);
    assert!(card.finish(CardEnd::Passed(pass)));
    let code = bridge.reply(5);
    assert_no_secret(&code);
    let code = code["result"]["code"].as_str().unwrap();
    let totp = apassy::otp::Totp::parse(SEED).unwrap();
    let now = apassy::lease::unix_now();
    assert!(
        [now.saturating_sub(2), now, now + 2]
            .into_iter()
            .any(|time| totp.code_at(time).0 == code)
    );

    let assertion = json!({
        "op":"passkey_assert", "id":existing.item_id, "rp_id":RP,
        "credential_id":encode_bytes(&existing.credential_id), "client_data_hash":encode_bytes(&HASH),
    });
    let mut unsound = request(6, assertion.clone());
    unsound["peer"]["source"] = json!("invalid");
    bridge.send(unsound);
    assert_eq!(bridge.reply(6)["error"]["code"], "caller_not_allowed");
    let mut wrong_rp = assertion.clone();
    wrong_rp["rp_id"] = json!("other.example.test");
    bridge.request(7, wrong_rp);
    assert_eq!(bridge.reply(7)["error"]["code"], "not_found");
    let mut bad_hash = assertion.clone();
    bad_hash["client_data_hash"] = json!("AAAA");
    bridge.request(8, bad_hash);
    assert_eq!(bridge.reply(8)["error"]["code"], "bad_request");
    assert!(cards.pending().is_none());

    bridge.request(9, assertion);
    let card = pending(&cards);
    assert!(
        matches!(&card.card().action, OwnerAction::SignPasskey { origin: None, rp_id, rid: id, .. }
        if rp_id == RP && *id == rid(9))
    );
    let pass = proof(&gate, &card);
    assert!(card.finish(CardEnd::Passed(pass)));
    let signed = bridge.reply(9);
    assert_eq!(signed["ok"], true);
    let decode = |key| decode_bytes(signed["result"][key].as_str().unwrap(), 1, 4096).unwrap();
    let mut signed_data = decode("authenticator_data");
    assert_eq!(
        &signed_data[..32],
        ring::digest::digest(&ring::digest::SHA256, RP.as_bytes()).as_ref()
    );
    assert_eq!(signed_data[32] & 0x05, 0x05);
    signed_data.extend_from_slice(&HASH);
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ECDSA_P256_SHA256_ASN1,
        &existing.public_key_spki[26..],
    )
    .verify(&signed_data, &decode("signature"))
    .unwrap();

    // Every Time asks the owner to approve each registration.
    bridge.request(10, register());
    let card = pending(&cards);
    assert!(
        matches!(&card.card().action, OwnerAction::CreatePasskey { origin: None, rp_id, .. } if rp_id == RP)
    );
    let pass = proof(&gate, &card);
    assert!(card.finish(CardEnd::Passed(pass)));
    let created = bridge.reply(10);
    assert_eq!(created["ok"], true);
    assert!(
        created["result"]["attestation_object"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );

    bridge.request(11, register());
    let card = pending(&cards);
    let pass = proof(&gate, &card);
    bridge.send(json!({"type":"cancel", "v":1, "rid":rid(11), "reason":"peer_closed"}));
    assert_eq!(bridge.reply(11)["error"]["code"], "cancelled");
    assert!(!card.finish(CardEnd::Passed(pass)));
    assert!(cards.pending().is_none());

    bridge.request(12, register());
    assert!(pending(&cards).finish(CardEnd::Expired));
    assert_eq!(bridge.reply(12)["error"]["code"], "cancelled");

    bridge.request(13, register());
    let card = pending(&cards);
    let pass = proof(&gate, &card);
    assert_eq!(client.call(json!({"op":"lock"}))["state"], "locked");
    assert_eq!(bridge.reply(13)["error"]["code"], "locked");
    bridge.expect_shutdown();
    assert!(!card.finish(CardEnd::Passed(pass)));
    assert!(cards.pending().is_none());
    assert!(matches!(listener.accept(), Err(err) if err.kind() == std::io::ErrorKind::WouldBlock));

    client.call(json!({"op":"unlock","passphrase":PASS}));
    let mut bridge = Bridge::accept(&listener);
    bridge.request(14, json!({"op":"passkey_list","rp_id":RP}));
    let list = bridge.reply(14);
    let keys = list["result"]["passkeys"].as_array().unwrap();
    assert_eq!(
        keys.len(),
        2,
        "Only the passed registration saved a passkey."
    );
    assert!(keys.iter().any(|key| key["id"] == created["result"]["id"]));
    bridge.request(
        15,
        json!({"op":"autofill_credential","id":existing.item_id}),
    );
    assert_eq!(bridge.reply(15)["error"]["code"], "not_found");
    assert!(cards.pending().is_none());
    drop(client);
    bridge.expect_shutdown();
}
