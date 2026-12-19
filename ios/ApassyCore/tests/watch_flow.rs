//! The Apple Watch core (ADR 0039, ADR 0051, contract ios-core-v1 section 5.13) through
//! the JSON calls, against the in-process fake relay: the role refuses every call but its
//! own, and a watch connects with a Connect code, answers access requests and run
//! questions, and forgets its replica. The asking Mac is played by the test, with the
//! Mac's own code of the run policy, the extension, answer v2, and settle v2. Synthetic
//! keys only; no Keychain.

#[path = "common/questions_relay.rs"]
mod questions_relay;

#[path = "common/questions_fixture.rs"]
mod questions_fixture;

#[path = "common/watch_run_fixture.rs"]
mod watch_run_fixture;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use apassy::broker::action_kind::ActionKind;
use apassy::broker::approvals::AnswerKind;
use apassy::questions::access_request as access;
use apassy::questions::watch_run::{RunPolicy, SettleOutcome, WatchAnswerKind, WatchPolicy};
use apassy::relay::{membership::register_linked_device, pairing::PairingChannel};
use apassy::sync::{DeviceKey, decode_b64u, encode_b64u};
use apassy::vault::{TrustedDevice, TrustedDeviceKind, Vault};
use apassy_core::Core;
use questions_fixture::*;
use questions_relay::{FakeGateway, QuestionsRelay, now};
use serde_json::{Value, json};
use watch_run_fixture::*;

const WATCH_PASS: &str = "synthetic-watch-replica-pass";

const WATCH_OPS: [&str; 10] = [
    "watch_connect_start",
    "watch_connect_poll",
    "watch_connect_cancel",
    "watch_status",
    "watch_forget",
    "watch_runs_list",
    "watch_run_open",
    "watch_run_prepare",
    "watch_run_answer",
    "watch_run_cancel_prepared",
];

fn watch_core(data: &Path, keys: Arc<SyntheticHistoryKeys>) -> Core {
    std::fs::create_dir_all(data.join("request-history")).unwrap();
    // Synthetic host only: the shipping Swift host verifies Foundation backup exclusion.
    Core::new_with_history_key_provider(
        &json!({"data_dir": data, "device_name": "Test Watch", "role": "watch",
                "request_history_enabled": true, "request_guard_storage_ready": true})
        .to_string(),
        keys,
    )
    .unwrap()
}

fn failure(core: &Core, request: Value) -> (String, String) {
    let answer: Value = serde_json::from_str(&core.call(&request.to_string())).unwrap();
    assert_eq!(answer["ok"], false, "{request} -> {answer}");
    (
        answer["error"]["code"].as_str().unwrap().to_owned(),
        answer["error"]["message"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn a_watch_core_refuses_every_call_but_its_own() {
    let root = tempfile::tempdir().unwrap();
    let watch = watch_core(&root.path().join("Watch"), Arc::default());
    for op in [
        "items",
        "item",
        "reveal",
        "totp",
        "history",
        "save",
        "archive",
        "delete",
        "generate",
        "strength",
        "watchtower",
        "check_passphrase",
        "create_local_vault",
        "remove_vault",
        "sync",
        "sync_wait",
        "sync_status",
        "take_new_passphrase",
        "use_relay_copy",
        "devices",
        "icloud_import",
        "icloud_sync_prepare",
        "icloud_sync_complete",
        "join_start",
        "join_poll",
        "join_cancel",
        "join_finish",
        "autofill_list",
        "autofill_credential",
        "credential_export",
        "credential_identities",
        "passkey_list",
        "passkey_assert",
        "passkey_register",
        "passkey_import",
        "passkey_remove",
        "folders",
        "folder_create",
        "item_folder_set",
        "item_folder_move",
        "item_folder_add",
        "item_folder_remove",
        "detect",
        "add_pasted",
        "item_options_set",
        "questions_list",
        "request_history",
        "clear_request_history",
        "questions_unlock",
        "question_open",
        "question_answer_string",
        "question_answer",
        "answer_key_register",
        "join_attach",
        "join_attach_poll",
        "join_attach_cancel",
        "feed_list",
        "feed_wait",
        "feed_action_string",
        "feed_action",
        "feed_action_wait",
        "feed_action_status",
        "no_such_call",
    ] {
        let (code, message) = failure(&watch, json!({"op": op}));
        assert_eq!(code, "not_allowed", "{op}");
        assert_eq!(message, "Not available on Apple Watch.", "{op}");
    }
    // Its own calls run.
    let info = call(&watch, json!({"op": "info"}));
    assert_eq!(info["vaults"], json!([]));
    assert_eq!(info["unlocked"], false);
    assert_eq!(
        call(&watch, json!({"op": "watch_status"})),
        json!({"state": "unpaired", "vault": null, "macs": [], "own": null})
    );
    call(&watch, json!({"op": "lock"}));
    call(&watch, json!({"op": "suspend"}));
    assert_eq!(call(&watch, json!({"op": "resume"}))["unlocked"], false);
    assert_eq!(
        call(&watch, json!({"op": "access_requests_list"}))["requests"],
        json!([])
    );
    call(&watch, json!({"op": "access_request_cancel_prepared"}));
    assert_eq!(
        fails(&watch, json!({"op": "questions_wait", "timeout": 1})),
        "no_vault"
    );
    // The run calls of the watch need its replica.
    assert_eq!(fails(&watch, json!({"op": "watch_runs_list"})), "no_vault");
    call(&watch, json!({"op": "watch_run_cancel_prepared"}));
    assert_eq!(
        fails(&watch, json!({"op": "watch_connect_poll"})),
        "invalid_input"
    );
    call(&watch, json!({"op": "watch_connect_cancel"}));
    assert_eq!(
        call(&watch, json!({"op": "watch_forget"}))["state"],
        "unpaired"
    );
    // The app and the AutoFill extension refuse the calls of the watch.
    for role in ["app", "autofill"] {
        let dir = root.path().join(role);
        std::fs::create_dir_all(&dir).unwrap();
        let other = core(&dir, role);
        for op in WATCH_OPS {
            let (code, message) = failure(&other, json!({"op": op}));
            assert_eq!(code, "not_allowed", "{role} {op}");
            assert_eq!(message, "This call is for Apple Watch only.", "{role} {op}");
        }
    }
}

#[test]
fn a_watch_connects_only_with_a_handoff_code() {
    let root = tempfile::tempdir().unwrap();
    let watch = watch_core(&root.path().join("Watch"), Arc::default());
    let plain = "https://relay.example.test/link#apassy_lnk_t_7k2m5q4x3c_synthetic";
    let start = |link: &str, answer_key: &str, passphrase: &str| {
        failure(
            &watch,
            json!({"op": "watch_connect_start", "link": link, "name": "Test Watch",
                   "answer_key": answer_key, "passphrase": passphrase}),
        )
    };
    let (code, message) = start(plain, ANSWER_PUBLIC, WATCH_PASS);
    assert_eq!(code, "link_invalid");
    assert_eq!(
        message,
        "This code can't connect a watch. Make a new code on the Mac."
    );
    let (code, _) = start(
        &format!("{plain}&handoff=2.broken"),
        ANSWER_PUBLIC,
        WATCH_PASS,
    );
    assert_eq!(code, "link_invalid");
    assert_eq!(start(plain, ANSWER_PUBLIC, "short").0, "invalid_input");
    assert_eq!(start(plain, "AAAA", WATCH_PASS).0, "invalid_input");
    assert_eq!(
        call(&watch, json!({"op": "watch_status"}))["state"],
        "unpaired"
    );
}

/// The exact Mac 0.5.17 path: LinkCode::for_origin adds the node trust and name,
/// PairingChannel::link adds the handoff. The watch must keep that trust throughout
/// enrollment and in its replica, rather than accepting only the old hosted QR.
#[test]
fn a_watch_connects_to_a_pinned_mac_and_keeps_its_trust() {
    use apassy::net::certificate::NodeCertificate;
    use apassy::net::pin::Pin;
    use apassy::net::tls_front::{Front, FrontOptions};
    use apassy::sync::{LinkCode, RelayUrl, TlsTrust};
    use std::net::{IpAddr, Ipv4Addr};
    use zeroize::Zeroizing;

    let mut mac = mac();
    let target = mac
        .relay
        .url
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();
    let certificate = NodeCertificate::generate("Synthetic Mac").unwrap();
    let pin = certificate.pin;
    let mut options = FrontOptions::new(
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        0,
        certificate,
        target,
    );
    options.allow_loopback_bind = true;
    options.allow_test_peers = true;
    let front = Front::start(options).unwrap();
    let origin = format!("https://127.0.0.1:{}", front.bound()[0].port());
    mac.relay.set_origin(&origin);
    let alt = vec!["apassy-mini.tail0123.ts.net:8444".to_owned()];
    let url = RelayUrl::parse_with_trust(&origin, TlsTrust::Pinned(pin))
        .unwrap()
        .alternatives(&alt)
        .unwrap();
    let (raw, code) = mac.relay.link();
    let code = LinkCode {
        link: Zeroizing::new(raw),
        code: Zeroizing::new(code),
        expires_at: now() + 600,
    }
    .for_origin(&url, Some("Mac mini"))
    .unwrap();
    let channel = PairingChannel::generate(&code.link).unwrap();
    let link = channel.link(&code.link);
    assert!(link.contains("&name=Mac%20mini&handoff="));

    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("Watch");
    let watch = watch_core(&data, Arc::default());
    let request = |link: &str| {
        json!({"op": "watch_connect_start", "link": link,
        "name": "Test Watch", "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS})
    };
    let wrong = link.replace(
        &pin.text(),
        &Pin::of_certificate(b"another synthetic node").text(),
    );
    let seen = mac.relay.log().len();
    assert_eq!(failure(&watch, request(&wrong)).0, "pin_mismatch");
    assert_eq!(mac.relay.log().len(), seen, "wrong pin sends no request");

    let waiting = call(&watch, request(&link));
    assert_eq!(waiting["state"], "waiting");
    mac.relay.confirm_links();
    let (id, name, public) = mac.relay.confirmed().pop().unwrap();
    let words = waiting["words"]
        .as_array()
        .unwrap()
        .iter()
        .map(|word| word.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        channel.mac_safety(TEAM, &public, &name).as_deref(),
        Some(words.as_str())
    );
    register_linked_device(&mut mac.vault, TEAM, id, &name, &public)
        .unwrap()
        .unwrap();
    let sealed = channel.seal(&mac.vault, TEAM, &public).unwrap();
    mac.relay.post_question(
        channel.qid(),
        &sealed.key_id,
        &sealed.nonce,
        &sealed.ciphertext,
        now() + 600,
    );
    assert_eq!(
        call(&watch, json!({"op": "watch_connect_poll"}))["state"],
        "attached"
    );
    let status = call(
        &watch,
        json!({"op": "watch_status", "answer_key": ANSWER_PUBLIC}),
    );
    assert_eq!(status["state"], "ready");
    assert_eq!(status["own"]["answer_key_matches"], true);
    let vault_id = mac.vault.sync_identity().unwrap().vault_id;
    call(&watch, json!({"op": "lock"}));
    let file = data.join("vaults").join(format!("{vault_id}.apassy"));
    let mut vault = Vault::open(&file).unwrap();
    vault.unlock(WATCH_PASS).unwrap();
    let membership = vault.relay_membership(TEAM).unwrap().unwrap();
    assert_eq!(membership.relay_url, origin);
    assert_eq!(membership.pin.as_deref(), Some(pin.text().as_str()));
    assert_eq!(membership.alt, alt);
}

/// The asking Mac: a vault with the question key and its own row (device 1 of the
/// team), and the fake relay.
struct Mac {
    _dir: tempfile::TempDir,
    vault: Vault,
    key: DeviceKey,
    relay: QuestionsRelay,
}

fn mac() -> Mac {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("synthetic-mac.apassy");
    let mut vault = Vault::create(&file, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault.lock().unwrap();
    drop(vault);
    {
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.pragma_update(None, "key", PASS).unwrap();
        // Other workspace members can enable OpenSSL. The dedicated Watch job
        // names the provider it needs to exercise on this connection.
        if let Ok(expected) = std::env::var("APASSY_TEST_WATCH_CIPHER_PROVIDER") {
            let provider: String = conn
                .pragma_query_value(None, "cipher_provider", |row| row.get(0))
                .unwrap();
            assert_eq!(provider.to_ascii_lowercase(), expected);
        }
        conn.execute(
            "INSERT INTO vault_secret (name, value, updated_at, updated_by) VALUES ('question-key-v1', ?1, 1, 'mac')",
            [QUESTION_KEY.as_slice()],
        )
        .unwrap();
    }
    let key = DeviceKey::generate().unwrap();
    let mut vault = Vault::open(&file).unwrap();
    vault.unlock(PASS).unwrap();
    vault
        .register_trusted_device(
            ASKER,
            "MacBook Pro",
            TrustedDeviceKind::Mac,
            key.public_key(),
            None,
        )
        .unwrap();
    vault.set_trusted_device_relay_id(ASKER, TEAM, 1).unwrap();
    let relay = QuestionsRelay::start(TEAM, key.public_key());
    Mac {
        _dir: dir,
        vault,
        key,
        relay,
    }
}

/// The Mac posts a signed access request as `qid`.
fn publish(mac: &Mac, qid: &str) {
    let mut card: access::Card = serde_json::from_str(include_str!(
        "../../../tests/fixtures/access-request-v1/card-body.json"
    ))
    .unwrap();
    card.vault_id = mac.vault.sync_identity().unwrap().vault_id;
    card.qid = qid.to_owned();
    card.asker.relay_device_id = 1;
    card.created_at = now();
    card.expires_at = card.created_at + 300;
    let body = serde_json::to_vec(&card).unwrap();
    let signature = mac
        .key
        .sign(&access::body_signature_message("card", &body).unwrap())
        .unwrap();
    let wrapper = access::SignedBody::new("card", &body, &signature).unwrap();
    post(
        &mac.relay,
        &QUESTION_KEY,
        qid,
        &serde_json::to_string(&wrapper).unwrap(),
        card.expires_at,
    );
}

#[test]
fn a_watch_connects_answers_an_access_request_and_forgets_its_replica() {
    let mut mac = mac();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("Watch");
    let watch = watch_core(&data, Arc::default());
    let (raw, _) = mac.relay.link();
    let channel = PairingChannel::generate(&raw).unwrap();
    let link = channel.link(&raw);
    let waiting = call(
        &watch,
        json!({"op": "watch_connect_start", "link": link.as_str(), "name": "Test Watch",
               "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS}),
    );
    assert_eq!(waiting["state"], "waiting");
    assert_eq!(waiting["words"].as_array().unwrap().len(), 6);
    assert!(waiting["expires_at"].as_u64().unwrap() > now());
    assert_eq!(
        call(&watch, json!({"op": "watch_connect_poll"}))["state"],
        "waiting"
    );
    assert_eq!(
        call(&watch, json!({"op": "watch_status"}))["state"],
        "connecting"
    );
    // The owner confirms on the Mac: it writes a `watch` row from the link name.
    let ids = mac.relay.confirm_links();
    let (device_id, name, public) = mac.relay.confirmed().pop().unwrap();
    assert_eq!(ids, vec![device_id]);
    assert!(name.starts_with("Test Watch ~W"), "{name}");
    assert!(name.len() <= 64);
    assert_eq!(
        channel.mac_safety(TEAM, &public, &name).unwrap(),
        waiting["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|word| word.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(" ")
    );
    // A confirmation alone imports nothing.
    assert_eq!(
        call(&watch, json!({"op": "watch_connect_poll"}))["state"],
        "waiting"
    );
    let row = register_linked_device(&mut mac.vault, TEAM, device_id, &name, &public)
        .unwrap()
        .unwrap();
    assert_eq!(row.kind, TrustedDeviceKind::Watch);
    let sealed = channel.seal(&mac.vault, TEAM, &public).unwrap();
    mac.relay.post_question(
        channel.qid(),
        &sealed.key_id,
        &sealed.nonce,
        &sealed.ciphertext,
        now() + 600,
    );
    let vault_id = mac.vault.sync_identity().unwrap().vault_id;
    let attached = call(&watch, json!({"op": "watch_connect_poll"}));
    assert_eq!(
        attached,
        json!({"state": "attached", "vault": {"id": vault_id, "name": "MacBook Pro"}})
    );
    let info = call(&watch, json!({"op": "info"}));
    assert_eq!(info["unlocked"], true);
    assert_eq!(info["selected"], vault_id.as_str());
    assert_eq!(info["vaults"].as_array().unwrap().len(), 1);
    assert_eq!(info["vaults"][0]["relay_url"], Value::Null);
    let status = call(
        &watch,
        json!({"op": "watch_status", "answer_key": ANSWER_PUBLIC}),
    );
    assert_eq!(
        status,
        json!({"state": "ready", "vault": {"id": vault_id, "name": "MacBook Pro"},
               "macs": ["MacBook Pro"], "own": {"found": true, "answer_key_matches": true}})
    );
    let other = encode_b64u(DeviceKey::generate().unwrap().public_key());
    assert_eq!(
        call(&watch, json!({"op": "watch_status", "answer_key": other}))["own"],
        json!({"found": true, "answer_key_matches": false})
    );
    assert_eq!(
        fails(
            &watch,
            json!({"op": "watch_connect_start", "link": link.as_str(),
                   "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS})
        ),
        "already_connected"
    );
    // The watch's own push (push-gateway-v1 section 11): a handle of the kind `watch` for
    // the watch app's topic, and never a token to the relay.
    mac.relay.set_gateway_mode(true);
    let gateway = FakeGateway::start();
    let token = "c3".repeat(32);
    let set = call(
        &watch,
        json!({"op": "push_token_set", "token": token, "environment": "production",
               "gateway": gateway.url}),
    );
    assert_eq!(set["device_id"], device_id);
    assert_eq!(
        gateway.requests(),
        vec![
            json!({"v": 1, "kind": "watch", "token": token, "environment": "production",
                    "bundle_id": "com.wydrox.apassy.companion.watchkitapp"})
        ]
    );
    let (pushed_device, body) = mac.relay.push_handle().unwrap();
    assert_eq!(pushed_device, device_id);
    assert_eq!(body["handle"], FakeGateway::handle(1));
    assert!(mac.relay.push_token().is_none());
    let kept = std::fs::read_to_string(data.join("questions-push.json")).unwrap();
    assert!(kept.contains(&FakeGateway::handle(1)) && !kept.contains(&token));
    // The summary key of its one team, for its Notification Service Extension.
    let keys = call(&watch, json!({"op": "push_summary_keys"}));
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    assert_eq!(keys["keys"][0]["team_id"], TEAM);
    // Notifications on this watch off: the handle leaves the node.
    call(&watch, json!({"op": "push_token_clear"}));
    assert!(mac.relay.push_handle().is_none());
    mac.relay.set_gateway_mode(false);
    // A run question is not an access request: only the two access requests list here.
    post(&mac.relay, &QUESTION_KEY, QID, CARD, now() + 300);
    let allow_qid = encode_b64u(&[0x11; 16]);
    let deny_qid = encode_b64u(&[0x22; 16]);
    publish(&mac, &allow_qid);
    publish(&mac, &deny_qid);
    let listed = call(&watch, json!({"op": "access_requests_list"}));
    let requests = listed["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 2, "{listed}");
    for request in requests {
        assert_eq!(request["vault_id"], vault_id.as_str());
        assert_eq!(request["answer_key"], ANSWER_PUBLIC);
        assert_eq!(request["state"], "open");
    }
    let digest = |qid: &str| {
        requests
            .iter()
            .find(|request| request["card"]["qid"] == qid)
            .unwrap()["digest"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    // Allow once: signed by the answer key (Swift, with the wrist check).
    let allow_digest = digest(allow_qid.as_str());
    let prepared = call(
        &watch,
        json!({"op": "access_request_prepare", "vault_id": vault_id, "qid": allow_qid,
               "digest": allow_digest, "kind": "allow_once"}),
    );
    assert_eq!(prepared["needs_face_id"], true);
    let answer_key =
        DeviceKey::from_raw(&unhex(ANSWER_PRIVATE), &decode_b64u(ANSWER_PUBLIC).unwrap()).unwrap();
    let bytes = decode_b64u(prepared["bytes"].as_str().unwrap()).unwrap();
    let sent = call(
        &watch,
        json!({"op": "access_request_answer", "vault_id": vault_id, "qid": allow_qid,
               "digest": allow_digest, "kind": "allow_once", "time": prepared["time"],
               "signature": encode_b64u(&answer_key.sign(&bytes).unwrap())}),
    );
    assert_eq!(sent["sent"], true);
    // Deny: signed by the relay key of the watch in the core.
    let deny_digest = digest(deny_qid.as_str());
    let prepared = call(
        &watch,
        json!({"op": "access_request_prepare", "vault_id": vault_id, "qid": deny_qid,
               "digest": deny_digest, "kind": "deny"}),
    );
    assert_eq!(prepared["needs_face_id"], false);
    call(
        &watch,
        json!({"op": "access_request_answer", "vault_id": vault_id, "qid": deny_qid,
               "digest": deny_digest, "kind": "deny", "time": prepared["time"]}),
    );
    let answers = mac.relay.answers();
    assert_eq!(answers.len(), 2);
    let device = device_id.to_string();
    for (stored, qid, kind) in [
        (&answers[0], allow_qid.as_str(), "allow_once"),
        (&answers[1], deny_qid.as_str(), "deny"),
    ] {
        assert_eq!(stored.device_id, device_id);
        let aad = aad(&[
            "apassy-question-v1",
            "answer",
            TEAM,
            qid,
            KEY_ID,
            device.as_str(),
        ]);
        let plaintext = open(&QUESTION_KEY, &aad, &stored.nonce, &stored.ciphertext).unwrap();
        let answer = access::Answer::parse(&plaintext).unwrap();
        assert_eq!(answer.kind.text(), kind);
        assert_eq!(answer.by, row.uuid);
    }
    // The replica opens again with the passphrase of the app.
    call(&watch, json!({"op": "lock"}));
    assert_eq!(
        call(&watch, json!({"op": "watch_status"}))["state"],
        "locked"
    );
    call(&watch, json!({"op": "unlock", "passphrase": WATCH_PASS}));
    assert_eq!(
        call(&watch, json!({"op": "watch_status"}))["state"],
        "ready"
    );
    // Forget: the device leaves the team, and the replica and its guards go.
    let file = data.join("vaults").join(format!("{vault_id}.apassy"));
    let guards = data
        .join("request-history")
        .join(format!("access-guards-v1-{vault_id}.json"));
    assert!(file.exists() && guards.exists());
    assert_eq!(
        call(&watch, json!({"op": "watch_forget"}))["state"],
        "unpaired"
    );
    assert!(
        mac.relay
            .log()
            .contains(&format!("DELETE /v1/devices/{device_id}")),
        "{:?}",
        mac.relay.log()
    );
    assert!(!file.exists() && !guards.exists());
    assert_eq!(call(&watch, json!({"op": "info"}))["vaults"], json!([]));
    assert_eq!(
        call(&watch, json!({"op": "watch_status"}))["state"],
        "unpaired"
    );
}

// ---- Run questions on the watch (ADR 0051, ios-core-v1 section 5.13). ----

/// A watch paired with the Mac through a real Connect code and handoff.
struct Paired {
    _root: tempfile::TempDir,
    data: PathBuf,
    keys: Arc<SyntheticHistoryKeys>,
    watch: Core,
    vault_id: String,
    /// The `watch` row that the Mac wrote.
    row: TrustedDevice,
    device_id: u64,
}

fn pair(mac: &mut Mac) -> Paired {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("Watch");
    let keys = Arc::new(SyntheticHistoryKeys::default());
    let watch = watch_core(&data, Arc::clone(&keys));
    let (raw, _) = mac.relay.link();
    let channel = PairingChannel::generate(&raw).unwrap();
    let link = channel.link(&raw);
    call(
        &watch,
        json!({"op": "watch_connect_start", "link": link.as_str(), "name": "Test Watch",
               "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS}),
    );
    mac.relay.confirm_links();
    let (device_id, name, public) = mac.relay.confirmed().pop().unwrap();
    let row = register_linked_device(&mut mac.vault, TEAM, device_id, &name, &public)
        .unwrap()
        .unwrap();
    assert_eq!(row.kind, TrustedDeviceKind::Watch);
    let sealed = channel.seal(&mac.vault, TEAM, &public).unwrap();
    mac.relay.post_question(
        channel.qid(),
        &sealed.key_id,
        &sealed.nonce,
        &sealed.ciphertext,
        now() + 600,
    );
    assert_eq!(
        call(&watch, json!({"op": "watch_connect_poll"}))["state"],
        "attached"
    );
    let vault_id = mac.vault.sync_identity().unwrap().vault_id;
    Paired {
        _root: root,
        data,
        keys,
        watch,
        vault_id,
        row,
        device_id,
    }
}

fn answer_key() -> DeviceKey {
    DeviceKey::from_raw(&unhex(ANSWER_PRIVATE), &decode_b64u(ANSWER_PUBLIC).unwrap()).unwrap()
}

fn qid_of(byte: u8) -> String {
    encode_b64u(&[byte; 16])
}

/// The runs of `watch_runs_list`, by `qid`.
fn runs(watch: &Core) -> std::collections::BTreeMap<String, Value> {
    let listed = call(watch, json!({"op": "watch_runs_list"}));
    assert_eq!(listed["protocol"], "apassy-watch-run");
    assert_eq!(listed["version"], 1);
    listed["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| (run["qid"].as_str().unwrap().to_owned(), run.clone()))
        .collect()
}

/// A request of a run call for `posted`.
fn run_request(op: &str, p: &Paired, posted: &Posted, kind: &str) -> Value {
    json!({"op": op, "vault_id": p.vault_id, "qid": posted.qid, "digest": posted.digest,
           "policy_hash": posted.hash.map(|hash| apassy::questions::watch_run::hex(&hash))
               .unwrap_or_else(|| "0".repeat(64)),
           "kind": kind})
}

fn prepare(p: &Paired, posted: &Posted, kind: &str) -> Value {
    call(&p.watch, run_request("watch_run_prepare", p, posted, kind))
}

fn answer_request(p: &Paired, posted: &Posted, kind: &str, prepared: &Value) -> Value {
    let mut request = run_request("watch_run_answer", p, posted, kind);
    request["time"] = prepared["time"].clone();
    request
}

/// Allow Once: the bytes of the preparation, signed by the answer key (Swift does this
/// with the Secure Enclave after the wrist check).
fn approve_request(p: &Paired, posted: &Posted, prepared: &Value) -> Value {
    let bytes = decode_b64u(prepared["bytes"].as_str().unwrap()).unwrap();
    let mut request = answer_request(p, posted, "approve", prepared);
    request["signature"] = json!(encode_b64u(&answer_key().sign(&bytes).unwrap()));
    request
}

#[test]
fn a_paired_watch_answers_run_questions_under_a_signed_policy() {
    let mut mac = mac();
    let p = pair(&mut mac);
    // Allow Once: a known flag of the serious row and an unclear command.
    let allow = post_run(
        &mac.relay,
        &qid_of(0x31),
        &run_with(|question| {
            question.flags = vec!["secret_output".to_owned()];
            question.action_known = false;
        }),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    // Deny-only: an unconfirmed item with `correct_environment`.
    let deny_only = post_run(
        &mac.relay,
        &qid_of(0x32),
        &run_with(|question| {
            question.items[0].unconfirmed = true;
            question.valid_answers.push(AnswerKind::CorrectEnvironment);
        }),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    // Deny-only: a deleting run.
    let delete = post_run(
        &mac.relay,
        &qid_of(0x33),
        &run_with(|question| {
            question.action = ActionKind::Delete;
            question.flags = vec!["data_loss".to_owned()];
        }),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    // An access request is never a run of the watch.
    publish(&mac, &qid_of(0x34));
    let listed = runs(&p.watch);
    assert_eq!(listed.len(), 3, "{listed:?}");
    let run = &listed[&allow.qid];
    assert_eq!(run["vault_id"], p.vault_id.as_str());
    assert_eq!(run["state"], "open");
    assert_eq!(run["asker_name"], "MacBook Pro");
    assert_eq!(run["expires_at"], allow.expires_at);
    assert_eq!(run["digest"], allow.digest.as_str());
    assert_eq!(run["agent"], "claude-code");
    assert_eq!(run["action"], "deploy");
    assert_eq!(run["production"], false);
    assert_eq!(run["problem"], Value::Null);
    assert_eq!(run["receipt"], Value::Null);
    assert_eq!(
        run["policy"],
        json!({"watch_policy": "allow_once", "policy_hash": allow.hash_hex(),
               "action_known": false, "flags": ["secret_output"], "second_tap": true,
               "warnings": ["The command could print the secret.",
                            "Apassy can't tell what this command does."]})
    );
    let run = &listed[&deny_only.qid];
    assert_eq!(run["policy"]["watch_policy"], "deny_only");
    assert_eq!(run["policy"]["second_tap"], false);
    assert_eq!(run["policy"]["warnings"], json!([]));
    let run = &listed[&delete.qid];
    assert_eq!(run["action"], "delete");
    assert_eq!(run["policy"]["watch_policy"], "deny_only");
    assert_eq!(
        run["policy"]["warnings"],
        json!(["The command could delete data."])
    );
    assert_eq!(
        call(&p.watch, json!({"op": "access_requests_list"}))["requests"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // The display card: the argv with its boundaries, the folder, the project, the items,
    // and the texts of the agent and of the hook.
    let opened = call(
        &p.watch,
        json!({"op": "watch_run_open", "vault_id": p.vault_id, "qid": allow.qid}),
    );
    assert_eq!(opened["policy"]["watch_policy"], "allow_once");
    let card = &opened["card"];
    assert_eq!(
        card["run"]["command"],
        json!(["npm", "run", "deploy -- --force"])
    );
    assert_eq!(card["run"]["cwd"], "/tmp/synthetic-shop");
    assert_eq!(card["run"]["env_names"], json!(["DATABASE_URL"]));
    assert_eq!(card["run"]["purpose"], "Ship the release.");
    assert_eq!(card["run"]["risk"], "credential of a deploy");
    assert_eq!(card["run"]["user_request"], "Deploy the shop.");
    assert_eq!(card["run"]["request_source"], "from the host hook");
    assert_eq!(card["run"]["agent_request"], "Run the deploy script.");
    assert_eq!(card["question"]["why"], "A credential goes to a deploy.");
    assert_eq!(card["question"]["project"]["label"], "synthetic-shop");
    assert_eq!(card["question"]["items"][0]["name"], "Shop database");
    assert_eq!(card["question"]["items"][0]["production"], false);
    assert_eq!(card["digest"], allow.digest.as_str());
    // The watch never makes answer v1.
    assert_eq!(
        fails(
            &p.watch,
            json!({"op": "question_answer_string", "qid": allow.qid, "kind": "approve_once"})
        ),
        "not_allowed"
    );
    // No Allow Once on a Deny-only card, also when the request asks for it.
    for posted in [&deny_only, &delete] {
        assert_eq!(
            fails(
                &p.watch,
                run_request("watch_run_prepare", &p, posted, "approve")
            ),
            "run_unavailable"
        );
    }
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &allow, "approve_once")
        ),
        "run_unavailable"
    );

    // Allow Once, signed by the answer key over the exact bytes.
    let prepared = prepare(&p, &allow, "approve");
    assert_eq!(prepared["needs_answer_key"], true);
    assert_eq!(prepared["digest"], allow.digest.as_str());
    assert_eq!(prepared["policy_hash"], allow.hash_hex());
    let time = prepared["time"].as_u64().unwrap();
    assert_eq!(prepared["retry_before"], (time + 50).min(allow.expires_at));
    let sent = call(&p.watch, approve_request(&p, &allow, &prepared));
    assert_eq!(sent, json!({"sent": true, "receipt": null}));
    let stored = mac.relay.answers();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].device_id, p.device_id);
    let answer = watch_answer(&stored[0]);
    assert_eq!(answer.kind, WatchAnswerKind::Approve);
    assert_eq!(answer.by, p.row.uuid);
    assert_eq!(answer.watch_policy, WatchPolicy::AllowOnce);
    assert_eq!(answer.time, time);
    // The Mac rebuilds exactly the bytes that the watch signed.
    assert_eq!(
        rebuilt_answer_message(&allow, &answer),
        decode_b64u(prepared["bytes"].as_str().unwrap()).unwrap()
    );
    let answer_public = p.row.answer_key.clone().unwrap();
    assert!(answer_verifies(&allow, &answer, &answer_public));
    assert!(!answer_verifies(&allow, &answer, &p.row.sign_key));
    // The answer is single use: no second send, no new preparation.
    assert_eq!(
        fails(&p.watch, approve_request(&p, &allow, &prepared)),
        "run_unavailable"
    );
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &allow, "deny")
        ),
        "already_answered"
    );
    assert_eq!(mac.relay.answers().len(), 1);

    // Deny, signed by the relay key of the watch in the core, on a Deny-only card.
    let prepared = prepare(&p, &deny_only, "deny");
    assert_eq!(prepared["needs_answer_key"], false);
    let mut with_signature = answer_request(&p, &deny_only, "deny", &prepared);
    with_signature["signature"] = json!(encode_b64u(&[0x30, 0x06]));
    assert_eq!(fails(&p.watch, with_signature), "invalid_input");
    call(&p.watch, answer_request(&p, &deny_only, "deny", &prepared));
    let stored = mac.relay.answers();
    assert_eq!(stored.len(), 2);
    let answer = watch_answer(&stored[1]);
    assert_eq!(answer.kind, WatchAnswerKind::Deny);
    assert_eq!(answer.watch_policy, WatchPolicy::DenyOnly);
    assert!(answer_verifies(
        &deny_only,
        &answer,
        &mac.relay.device_key(p.device_id)
    ));
    assert!(!answer_verifies(&deny_only, &answer, &answer_public));

    // Only a verified settle v2 is a receipt.
    settle_v2(
        &mac.relay,
        &allow,
        &mac.key,
        SettleOutcome::Approved,
        &p.row.uuid,
        "approve",
        allow.hash,
    );
    settle_v1(&mac.relay, &deny_only.qid, &p.row.uuid);
    let listed = runs(&p.watch);
    let run = &listed[&allow.qid];
    assert_eq!(run["state"], "settled");
    assert_eq!(
        run["receipt"],
        json!({"outcome": "approved", "device_name": "Test Watch", "device_kind": "watch",
               "kind": "approve", "at": run["receipt"]["at"], "replaced_by": null,
               "by_this_device": true})
    );
    assert_eq!(listed[&deny_only.qid]["receipt"], Value::Null);
    // The reserved null hash, another hash, and another signer are not confirmed.
    let other = DeviceKey::generate().unwrap();
    for (signer, hash) in [
        (&mac.key, None),
        (&mac.key, allow.hash),
        (&other, deny_only.hash),
    ] {
        settle_v2(
            &mac.relay,
            &deny_only,
            signer,
            SettleOutcome::Denied,
            &p.row.uuid,
            "deny",
            hash,
        );
        assert_eq!(runs(&p.watch)[&deny_only.qid]["receipt"], Value::Null);
    }
    // Answered by another device: `by_this_device` compares the signed `answered_by`
    // with the row of this watch, not the device kind.
    settle_v2(
        &mac.relay,
        &deny_only,
        &mac.key,
        SettleOutcome::Denied,
        "9a8b7c6d-5e4f-4a3b-9c2d-1e0f9a8b7c6d",
        "deny",
        deny_only.hash,
    );
    let receipt = &runs(&p.watch)[&deny_only.qid]["receipt"];
    assert_eq!(receipt["outcome"], "denied");
    assert_eq!(receipt["device_kind"], "watch");
    assert_eq!(receipt["by_this_device"], false);
    // A settled run takes no answer.
    let (code, message) = failure(
        &p.watch,
        run_request("watch_run_prepare", &p, &allow, "deny"),
    );
    assert_eq!(code, "already_answered");
    assert_eq!(message, "Already answered on another device.");
}

#[test]
fn second_tap_follows_production_and_the_flag_groups() {
    let mut mac = mac();
    let p = pair(&mut mac);
    let cases: [(u8, Vec<&str>, bool, bool); 6] = [
        // No flag, nothing production: one tap.
        (0x41, vec![], false, false),
        // A production item.
        (0x42, vec![], true, true),
        // Warning only, one tap.
        (
            0x43,
            vec!["ask_owner", "hook_unverified", "injection_phrase"],
            false,
            false,
        ),
        // A serious flag.
        (
            0x44,
            vec!["db_host_from_command", "foreign_host"],
            false,
            true,
        ),
        // A flag that this watch does not know.
        (0x45, vec!["zz_new_rule"], false, true),
        // Every serious flag.
        (
            0x46,
            vec![
                "foreign_host",
                "hook_channel",
                "new_dependency",
                "privilege",
                "production",
                "real_recipient",
                "remote_access",
                "remote_code",
                "secret_output",
                "system_change",
            ],
            false,
            true,
        ),
    ];
    let mut posted = Vec::new();
    for (byte, flags, production, _) in &cases {
        let run = run_with(|question| {
            question.flags = flags.iter().map(|flag| (*flag).to_owned()).collect();
            question.items[0].production = *production;
        });
        posted.push(post_run(
            &mac.relay,
            &qid_of(*byte),
            &run,
            now() + 300,
            Ext::Signed(&mac.key),
        ));
    }
    let listed = runs(&p.watch);
    for ((byte, flags, production, tap), posted) in cases.iter().zip(&posted) {
        let run = &listed[&posted.qid];
        assert_eq!(run["policy"]["watch_policy"], "allow_once", "{byte:x}");
        assert_eq!(run["production"], *production, "{byte:x}");
        assert_eq!(run["policy"]["second_tap"], *tap, "{byte:x}");
        assert_eq!(
            run["policy"]["warnings"].as_array().unwrap().len(),
            flags.len(),
            "{byte:x}"
        );
    }
    assert_eq!(
        listed[&posted[4].qid]["policy"]["warnings"],
        json!(["Another warning: zz_new_rule"])
    );
    assert_eq!(
        listed[&posted[2].qid]["policy"]["warnings"],
        json!([
            "A rule asks you about this command.",
            "Apassy could not confirm your prompt.",
            "The request text mentions the bouncer or an approval."
        ])
    );
}

#[test]
fn a_tampered_foreign_or_missing_extension_offers_open_on_iphone_only() {
    let mut mac = mac();
    let p = pair(&mut mac);
    let other = DeviceKey::generate().unwrap();
    let flagged = || {
        run_with(|question| {
            question.flags = vec!["secret_output".to_owned()];
        })
    };
    let cases = [
        // An old Mac: body v1.
        post_run(
            &mac.relay,
            &qid_of(0x51),
            &flagged(),
            now() + 300,
            Ext::None,
        ),
        // Signed by a key that is not the asking Mac's.
        post_run(
            &mac.relay,
            &qid_of(0x52),
            &flagged(),
            now() + 300,
            Ext::Signed(&other),
        ),
        // Flags changed after the signature.
        post_run(
            &mac.relay,
            &qid_of(0x53),
            &flagged(),
            now() + 300,
            Ext::Edited(&mac.key, |extension| extension.flags.clear()),
        ),
        // `allow_once` written over a signed `deny_only`.
        post_run(
            &mac.relay,
            &qid_of(0x54),
            &run_with(|question| question.valid_answers = vec![AnswerKind::NeverForAgent]),
            now() + 300,
            Ext::Edited(&mac.key, |extension| {
                extension.watch_policy = WatchPolicy::AllowOnce;
            }),
        ),
        // Another digest.
        post_run(
            &mac.relay,
            &qid_of(0x55),
            &flagged(),
            now() + 300,
            Ext::Edited(&mac.key, |extension| extension.digest = "ab".repeat(32)),
        ),
        // The nonce of the card.
        post_run(
            &mac.relay,
            &qid_of(0x56),
            &flagged(),
            now() + 300,
            Ext::SameNonce(&mac.key),
        ),
        // A changed byte of the seal.
        post_run(
            &mac.relay,
            &qid_of(0x57),
            &flagged(),
            now() + 300,
            Ext::Corrupt(&mac.key),
        ),
        // Unsorted flags (a reader refuses them even when signed).
        post_run(
            &mac.relay,
            &qid_of(0x58),
            &flagged(),
            now() + 300,
            Ext::Policy(
                RunPolicy {
                    watch_policy: WatchPolicy::AllowOnce,
                    action_known: true,
                    flags: vec!["secret_output".to_owned(), "ask_owner".to_owned()],
                },
                &mac.key,
            ),
        ),
    ];
    let listed = runs(&p.watch);
    assert_eq!(listed.len(), cases.len());
    for posted in &cases {
        let run = &listed[&posted.qid];
        assert_eq!(run["problem"], Value::Null, "{}", posted.qid);
        assert_eq!(run["digest"], posted.digest.as_str());
        assert_eq!(run["policy"], Value::Null, "{}", posted.qid);
        let opened = call(
            &p.watch,
            json!({"op": "watch_run_open", "vault_id": p.vault_id, "qid": posted.qid}),
        );
        assert_eq!(opened["policy"], Value::Null);
        assert_eq!(opened["card"]["digest"], posted.digest.as_str());
        assert_eq!(
            fails(
                &p.watch,
                run_request("watch_run_prepare", &p, posted, "deny")
            ),
            "run_unavailable",
            "{}",
            posted.qid
        );
    }
    assert!(mac.relay.answers().is_empty());
    // An Allow Once policy that the card itself refuses (check 5) reads as Deny-only.
    let refused = post_run(
        &mac.relay,
        &qid_of(0x59),
        &run_with(|question| question.items[0].unconfirmed = true),
        now() + 300,
        Ext::Policy(
            RunPolicy {
                watch_policy: WatchPolicy::AllowOnce,
                action_known: true,
                flags: Vec::new(),
            },
            &mac.key,
        ),
    );
    assert_eq!(
        runs(&p.watch)[&refused.qid]["policy"]["watch_policy"],
        "deny_only"
    );
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &refused, "approve")
        ),
        "run_unavailable"
    );
    // Deny still works there, with the signed policy in the bytes.
    let prepared = prepare(&p, &refused, "deny");
    call(&p.watch, answer_request(&p, &refused, "deny", &prepared));
    let answer = watch_answer(&mac.relay.answers()[0]);
    assert_eq!(answer.watch_policy, WatchPolicy::AllowOnce);
    assert!(answer_verifies(
        &refused,
        &answer,
        &mac.relay.device_key(p.device_id)
    ));
}

#[test]
fn an_old_or_downgraded_relay_lists_no_policy_and_a_verified_settle_still_counts() {
    let mut mac = mac();
    let p = pair(&mut mac);
    let posted = post_run(
        &mac.relay,
        &qid_of(0x61),
        &run_with(|_| {}),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    mac.relay.strip_card_ext(true);
    let run = &runs(&p.watch)[&posted.qid];
    assert_eq!(run["policy"], Value::Null);
    assert_eq!(run["problem"], Value::Null);
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &posted, "deny")
        ),
        "run_unavailable"
    );
    // The Mac still signs settle v2 with the published hash; without the extension the
    // watch does not check the hash.
    settle_v2(
        &mac.relay,
        &posted,
        &mac.key,
        SettleOutcome::Approved,
        &p.row.uuid,
        "approve",
        posted.hash,
    );
    assert_eq!(
        runs(&p.watch)[&posted.qid]["receipt"]["outcome"],
        "approved"
    );
    // An unsigned settle v1 is never a receipt of the watch.
    settle_v1(&mac.relay, &posted.qid, &p.row.uuid);
    assert_eq!(runs(&p.watch)[&posted.qid]["receipt"], Value::Null);
}

#[test]
fn the_watch_posts_a_run_answer_at_most_three_times_and_keeps_the_guard() {
    let mut mac = mac();
    let mut p = pair(&mut mac);
    let posted = post_run(
        &mac.relay,
        &qid_of(0x71),
        &run_with(|_| {}),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    // Without guard storage nothing is prepared or sent.
    p.keys.set_unavailable(true);
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &posted, "deny")
        ),
        "history_storage_unavailable"
    );
    p.keys.set_unavailable(false);
    let prepared = prepare(&p, &posted, "deny");
    let send = answer_request(&p, &posted, "deny", &prepared);
    mac.relay.lose_answer_replies(3);
    for _ in 0..3 {
        assert_eq!(fails(&p.watch, send.clone()), "relay_unreachable");
    }
    assert_eq!(fails(&p.watch, send.clone()), "too_many_answers");
    assert_eq!(mac.relay.answer_post_attempts(), 3);
    // Each retry sent the same signed answer in a new envelope.
    let stored = mac.relay.answers();
    let answers: Vec<_> = stored.iter().map(watch_answer).collect();
    assert!(answers.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(stored.windows(2).all(|pair| pair[0].nonce != pair[1].nonce));
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &posted, "approve")
        ),
        "too_many_answers"
    );
    // The guard is in the encrypted file of the watch, and survives a restart.
    let file = p
        .data
        .join("request-history")
        .join(format!("watch-run-guards-v1-{}.json", p.vault_id));
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&posted.qid) && !text.contains(&posted.digest));
    call(&p.watch, json!({"op": "lock"}));
    p.watch = watch_core(&p.data, Arc::clone(&p.keys));
    call(&p.watch, json!({"op": "unlock", "passphrase": WATCH_PASS}));
    assert_eq!(
        fails(
            &p.watch,
            run_request("watch_run_prepare", &p, &posted, "deny")
        ),
        "too_many_answers"
    );
    assert_eq!(mac.relay.answer_post_attempts(), 3);
    // Forget removes the guard file with the replica.
    call(&p.watch, json!({"op": "watch_forget"}));
    assert!(!file.exists());
}

#[test]
fn an_answer_that_the_relay_took_is_sent_when_its_guard_cannot_be_marked() {
    let mut mac = mac();
    let p = pair(&mut mac);
    let posted = post_run(
        &mac.relay,
        &qid_of(0x75),
        &run_with(|_| {}),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    let prepared = prepare(&p, &posted, "deny");
    let send = answer_request(&p, &posted, "deny", &prepared).to_string();
    mac.relay.hold_answer_replies(true);
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| p.watch.call(&send));
        mac.relay.wait_for_accepted_answer();
        // The guard storage fails after the relay took the POST.
        p.keys.set_unavailable(true);
        mac.relay.hold_answer_replies(false);
        let answer: Value = serde_json::from_str(&pending.join().unwrap()).unwrap();
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(answer["result"], json!({"sent": true, "receipt": null}));
    });
    p.keys.set_unavailable(false);
    assert_eq!(mac.relay.answer_post_attempts(), 1);
    assert_eq!(mac.relay.answers().len(), 1);
}

#[test]
fn cancellation_a_lock_another_choice_and_expiry_end_a_preparation() {
    let mut mac = mac();
    let p = pair(&mut mac);
    let posted = post_run(
        &mac.relay,
        &qid_of(0x81),
        &run_with(|_| {}),
        now() + 300,
        Ext::Signed(&mac.key),
    );
    // Cancelled: the answer of that preparation is refused.
    let prepared = prepare(&p, &posted, "approve");
    call(&p.watch, json!({"op": "watch_run_cancel_prepared"}));
    assert_eq!(
        fails(&p.watch, approve_request(&p, &posted, &prepared)),
        "run_unavailable"
    );
    // A lock in between.
    let prepared = prepare(&p, &posted, "approve");
    call(&p.watch, json!({"op": "lock"}));
    call(&p.watch, json!({"op": "unlock", "passphrase": WATCH_PASS}));
    assert_eq!(
        fails(&p.watch, approve_request(&p, &posted, &prepared)),
        "run_unavailable"
    );
    // A new preparation replaces the last: the earlier bytes no longer count, and an
    // answer that does not match ends the preparation that waits.
    let first = prepare(&p, &posted, "approve");
    let second = prepare(&p, &posted, "deny");
    assert_eq!(
        fails(&p.watch, approve_request(&p, &posted, &first)),
        "run_unavailable"
    );
    assert_eq!(
        fails(&p.watch, answer_request(&p, &posted, "deny", &second)),
        "run_unavailable"
    );
    // Another time than the preparation's ends it.
    let third = prepare(&p, &posted, "deny");
    let mut late = answer_request(&p, &posted, "deny", &third);
    late["time"] = json!(third["time"].as_u64().unwrap() + 1);
    assert_eq!(fails(&p.watch, late), "run_unavailable");
    assert_eq!(
        fails(&p.watch, answer_request(&p, &posted, "deny", &third)),
        "run_unavailable"
    );
    // Another policy hash or digest than the verified ones.
    let mut wrong = run_request("watch_run_prepare", &p, &posted, "deny");
    wrong["policy_hash"] = json!("ab".repeat(32));
    assert_eq!(fails(&p.watch, wrong), "run_unavailable");
    let mut wrong = run_request("watch_run_prepare", &p, &posted, "deny");
    wrong["digest"] = json!("ab".repeat(32));
    assert_eq!(fails(&p.watch, wrong), "run_unavailable");
    // A signature of another key than the answer key of this watch.
    let prepared = prepare(&p, &posted, "approve");
    let bytes = decode_b64u(prepared["bytes"].as_str().unwrap()).unwrap();
    let mut forged = answer_request(&p, &posted, "approve", &prepared);
    forged["signature"] = json!(encode_b64u(
        &DeviceKey::generate().unwrap().sign(&bytes).unwrap()
    ));
    assert_eq!(fails(&p.watch, forged), "answer_key_changed");
    assert!(mac.relay.answers().is_empty());
    // Expiry: the run ends before the answer.
    let short = post_run(
        &mac.relay,
        &qid_of(0x82),
        &run_with(|_| {}),
        now() + 2,
        Ext::Signed(&mac.key),
    );
    let prepared = prepare(&p, &short, "deny");
    assert!(prepared["retry_before"].as_u64().unwrap() <= short.expires_at);
    while now() < short.expires_at {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        fails(&p.watch, answer_request(&p, &short, "deny", &prepared)),
        "expired"
    );
    assert_eq!(runs(&p.watch)[&short.qid]["state"], "expired");
    assert!(mac.relay.answers().is_empty());
}
