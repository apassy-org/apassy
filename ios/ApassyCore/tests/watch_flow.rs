//! The Apple Watch core (ADR 0039, contract ios-core-v1 section 5.13) through the JSON
//! calls, against the in-process fake relay: the role refuses every call but its own,
//! and a watch connects with a Connect code, answers access requests, and forgets its
//! replica. The asking Mac is played by the test. Synthetic keys only; no Keychain.

#[path = "common/questions_relay.rs"]
mod questions_relay;

#[path = "common/questions_fixture.rs"]
mod questions_fixture;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use apassy::connect::AccountSigner;
use apassy::net::certificate::NodeCertificate;
use apassy::net::tls_front::{Front, FrontHandle, FrontOptions};
use apassy::questions::access_request as access;
use apassy::relay::membership::{new_device_uuid, register_linked_device};
use apassy::relay::pairing::PairingChannel;
use apassy::relay::requests::{
    Account, MAC_PREFIX, Offer, SignedOffer, publish_queue, publish_route, seal_for_watch,
};
use apassy::sync::{DeviceKey, decode_b64u, encode_b64u, sha256_hex};
use apassy::vault::{MembershipPurpose, RelayMembership, TrustedDevice, TrustedDeviceKind, Vault};
use apassy_core::Core;
use questions_fixture::*;
use questions_relay::{FakeGateway, QuestionsRelay, now};
use serde_json::{Value, json};

const WATCH_PASS: &str = "synthetic-watch-replica-pass";

/// The team on the node of the Mac, after a move from [`TEAM`].
const NODE_TEAM: &str = "t_3m5n7p2q4r";

const WATCH_OPS: [&str; 7] = [
    "watch_connect_start",
    "watch_connect_poll",
    "watch_connect_cancel",
    "watch_status",
    "watch_forget",
    "watch_requests_offer",
    "watch_requests_apply",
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
        "requests_state",
        "requests_ask",
        "requests_ask_cancel",
        "requests_set",
        "requests_watch_ask",
        "requests_watch_cancel",
        "requests_watch_handoff",
        "requests_watch_revision",
        "requests_watch_grant",
        "requests_watch_on",
        "requests_watch_off",
        "requests_watch_leave",
        "requests_watch_seen",
        "requests_watch_state",
        "requests_forward",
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
            assert_eq!(
                fails(&other, json!({"op": op})),
                "not_allowed",
                "{role} {op}"
            );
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
    publish_on(mac, &mac.relay, qid);
}

/// [`publish`] through `relay`, where the Mac is device 1 too.
fn publish_on(mac: &Mac, relay: &QuestionsRelay, qid: &str) {
    publish_as(mac, &mac.key, ASKER, relay, qid);
}

/// [`publish`] of the Mac with the key `key` and the row `asker`, device 1 of `relay`.
fn publish_as(mac: &Mac, key: &DeviceKey, asker: &str, relay: &QuestionsRelay, qid: &str) {
    let mut card: access::Card = serde_json::from_str(include_str!(
        "../../../tests/fixtures/access-request-v1/card-body.json"
    ))
    .unwrap();
    card.vault_id = mac.vault.sync_identity().unwrap().vault_id;
    card.team_id = relay.team_id.clone();
    card.qid = qid.to_owned();
    card.asker.device = asker.to_owned();
    card.asker.relay_device_id = 1;
    card.created_at = now();
    card.expires_at = card.created_at + 300;
    let body = serde_json::to_vec(&card).unwrap();
    let signature = key
        .sign(&access::body_signature_message("card", &body).unwrap())
        .unwrap();
    let wrapper = access::SignedBody::new("card", &body, &signature).unwrap();
    post(
        relay,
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
               "macs": ["MacBook Pro"], "own": {"found": true, "answer_key_matches": true},
               "identity": sha256_hex(&row.sign_key)})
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
    // A run question never shows on the watch; an access request does.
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

// ---- Requests through Apassy Connect (connect-requests-v1 section 8). ----

/// The node of the Mac in front of a fake relay: its pinned address.
struct Node {
    _front: FrontHandle,
    origin: String,
    pin: String,
}

fn node(relay: &QuestionsRelay) -> Node {
    let target = relay.url.strip_prefix("http://").unwrap().parse().unwrap();
    let certificate = NodeCertificate::generate("Synthetic Mac").unwrap();
    let pin = certificate.pin.text();
    let mut options = FrontOptions::new(
        vec![std::net::Ipv4Addr::LOCALHOST.into()],
        0,
        certificate,
        target,
    );
    options.allow_loopback_bind = true;
    options.allow_test_peers = true;
    let front = Front::start(options).unwrap();
    let origin = format!("https://127.0.0.1:{}", front.bound()[0].port());
    relay.set_origin(&origin);
    Node {
        _front: front,
        origin,
        pin,
    }
}

/// `watch_requests_offer`: its text, and what it says.
fn offer(watch: &Core) -> (String, Offer) {
    let answer = call(
        watch,
        json!({"op": "watch_requests_offer", "name": "Test Watch",
               "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS}),
    );
    let text = answer["offer"].as_str().unwrap().to_owned();
    let signed: SignedOffer = serde_json::from_str(&text).unwrap();
    let opened = signed.open(now()).expect("the watch signed its offer");
    (text, opened)
}

fn apply(handoff: &str) -> Value {
    json!({"op": "watch_requests_apply", "handoff": handoff,
           "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS})
}

/// The Mac allows the watch of `offer`: its row, with the number `number` in `team`.
fn allow(vault: &mut Vault, offer: &Offer, team: &str, number: u64) {
    let uuid = new_device_uuid().unwrap();
    vault
        .register_trusted_device(
            &uuid,
            &offer.name,
            offer.kind,
            &offer.sign_key,
            offer.answer_key.as_deref(),
        )
        .unwrap();
    vault
        .set_trusted_device_relay_id(&uuid, team, number)
        .unwrap();
}

/// What the iPhone gives the watch of `offer`: the Mac names the route to `team` on `node`, and
/// the iPhone seals it with the question keys. One vault plays the synced copy of both.
fn handoff(vault: &mut Vault, mac: &DeviceKey, team: &str, node: &Node, offer: &Offer) -> String {
    let signer = AccountSigner::with_key(DeviceKey::generate().unwrap());
    let account = Account {
        origin: "https://connect.example.test".to_owned(),
        account_id: "acc_k7m2q4x3ca".to_owned(),
        known: vec![signer.public_key().to_vec()],
    };
    let member = RelayMembership {
        team_id: team.to_owned(),
        relay_url: node.origin.clone(),
        device_id: 1,
        public_key: mac.public_key().to_vec(),
        key_pkcs8: mac.pkcs8().unwrap().clone(),
        purposes: [MembershipPurpose::Questions].into_iter().collect(),
        created_at: 0,
        pin: Some(node.pin.clone()),
        alt: Vec::new(),
    };
    vault.set_questions_team(team).unwrap();
    publish_route(vault, &account, &signer, &member, now()).unwrap();
    seal_for_watch(vault, &account, offer, now()).unwrap()
}

/// The questions that the watch lists now.
fn listed(watch: &Core) -> Vec<String> {
    call(watch, json!({"op": "access_requests_list"}))["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|request| request["card"]["qid"].as_str().unwrap().to_owned())
        .collect()
}

/// Connect `watch` with a code of the Mac, as before connect-requests-v1. Returns its row.
fn connect_with_code(mac: &mut Mac, watch: &Core) -> TrustedDevice {
    let (raw, _) = mac.relay.link();
    let channel = PairingChannel::generate(&raw).unwrap();
    let link = channel.link(&raw);
    call(
        watch,
        json!({"op": "watch_connect_start", "link": link.as_str(), "name": "Test Watch",
               "answer_key": ANSWER_PUBLIC, "passphrase": WATCH_PASS}),
    );
    mac.relay.confirm_links();
    let (id, name, public) = mac.relay.confirmed().pop().unwrap();
    let row = register_linked_device(&mut mac.vault, TEAM, id, &name, &public)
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
        call(watch, json!({"op": "watch_connect_poll"}))["state"],
        "attached"
    );
    row
}

/// A new watch waits with one key, takes only the handoff for its own keys, and reads the
/// requests of the pinned node. A lock closes the replica for every call.
#[test]
fn a_new_watch_applies_only_its_own_handoff() {
    let mut mac = mac();
    let node = node(&mac.relay);
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("Watch");
    let watch = watch_core(&data, Arc::default());
    let waiting = data.join("vaults").join("watch-ask.apassy");
    assert_eq!(fails(&watch, apply("{}")), "not_ready", "no offer waits");

    let (_, own) = offer(&watch);
    assert_eq!(own.kind, TrustedDeviceKind::Watch);
    assert_eq!(own.answer_key, decode_b64u(ANSWER_PUBLIC));
    // An app that starts again offers the same key.
    drop(watch);
    let watch = watch_core(&data, Arc::default());
    assert_eq!(offer(&watch).1, own);
    assert!(waiting.exists());
    assert_eq!(
        call(&watch, json!({"op": "watch_status"}))["state"],
        "unpaired"
    );

    // The Mac allows this watch and another one.
    let id = mac.relay.add_device(&own.sign_key);
    allow(&mut mac.vault, &own, TEAM, id);
    let other = Offer {
        sign_key: DeviceKey::generate().unwrap().public_key().to_vec(),
        answer_key: Some(DeviceKey::generate().unwrap().public_key().to_vec()),
        ..own.clone()
    };
    allow(&mut mac.vault, &other, TEAM, id + 1);
    let for_other = handoff(&mut mac.vault, &mac.key, TEAM, &node, &other);
    let sealed = handoff(&mut mac.vault, &mac.key, TEAM, &node, &own);
    let vault_id = mac.vault.sync_identity().unwrap().vault_id;
    let file = data.join("vaults").join(format!("{vault_id}.apassy"));

    let mut other_answer = apply(&sealed);
    other_answer["answer_key"] = json!(encode_b64u(DeviceKey::generate().unwrap().public_key()));
    let mut other_pass = apply(&sealed);
    other_pass["passphrase"] = json!("another-synthetic-pass");
    for (request, code) in [
        (apply("{}"), "invalid_input"),
        (apply(&for_other), "invalid_input"),
        (other_answer, "answer_key_changed"),
        (other_pass, "wrong_passphrase"),
    ] {
        assert_eq!(fails(&watch, request), code);
        assert!(!file.exists(), "{code}: no replica stays");
        assert!(waiting.exists(), "{code}: the key still waits");
        assert_eq!(call(&watch, json!({"op": "info"}))["vaults"], json!([]));
    }
    assert!(mac.relay.log().is_empty(), "{:?}", mac.relay.log());

    assert_eq!(
        call(&watch, apply(&sealed)),
        json!({"state": "attached", "vault": {"id": vault_id, "name": "MacBook Pro"}})
    );
    assert!(file.exists() && !waiting.exists());
    let status = json!({"op": "watch_status", "answer_key": ANSWER_PUBLIC});
    let ready = call(&watch, status.clone());
    assert_eq!(ready["state"], "ready");
    assert_eq!(
        ready["own"],
        json!({"found": true, "answer_key_matches": true})
    );
    let qid = encode_b64u(&[0x33; 16]);
    publish(&mac, &qid);
    assert_eq!(listed(&watch), [qid.as_str()]);

    for op in ["lock", "suspend"] {
        call(&watch, json!({"op": op}));
        let seen = mac.relay.log().len();
        assert_eq!(call(&watch, status.clone())["state"], "locked", "{op}");
        assert_eq!(fails(&watch, apply(&sealed)), "locked", "{op}");
        assert_eq!(
            fails(
                &watch,
                json!({"op": "watch_requests_offer", "answer_key": ANSWER_PUBLIC,
                       "passphrase": WATCH_PASS})
            ),
            "locked",
            "{op}"
        );
        let _ = watch.call(&json!({"op": "access_requests_list"}).to_string());
        assert_eq!(mac.relay.log().len(), seen, "no relay call after {op}");
        // The apply kept no passphrase, so nothing opens the replica by itself.
        assert_eq!(call(&watch, json!({"op": "resume"}))["unlocked"], false);
        call(&watch, json!({"op": "unlock", "passphrase": WATCH_PASS}));
        assert_eq!(listed(&watch), [qid.as_str()], "after {op}");
    }

    call(&watch, json!({"op": "lock"}));
    let mut vault = Vault::open(&file).unwrap();
    vault.unlock(WATCH_PASS).unwrap();
    let member = vault.relay_membership(TEAM).unwrap().unwrap();
    assert_eq!((member.device_id, member.public_key), (id, own.sign_key));
    assert_eq!(
        (member.relay_url, member.pin),
        (node.origin, Some(node.pin))
    );
}

/// A watch that a code connected keeps that pairing until a handoff for exactly its vault and its
/// keys comes. Then it moves to the node with the same keys, and leaves nothing of the old route.
#[test]
fn a_connected_watch_moves_only_with_a_handoff_for_its_vault_and_keys() {
    let mut mac = mac();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("Watch");
    let watch = watch_core(&data, Arc::default());
    let row = connect_with_code(&mut mac, &watch);
    let vault_id = mac.vault.sync_identity().unwrap().vault_id;
    let (_, own) = offer(&watch);
    assert_eq!(own.sign_key, row.sign_key, "the keys that it has");
    assert_eq!(own.answer_key, row.answer_key);
    assert!(!data.join("vaults").join("watch-ask.apassy").exists());
    let old_qid = encode_b64u(&[0x44; 16]);
    publish(&mac, &old_qid);
    assert_eq!(listed(&watch), [old_qid.as_str()]);

    // The Mac moves its requests to its node, and allows the watch there.
    let relay = QuestionsRelay::start(NODE_TEAM, mac.key.public_key());
    let node = node(&relay);
    let id = relay.add_device(&own.sign_key);
    mac.vault
        .set_trusted_device_relay_id(ASKER, NODE_TEAM, 1)
        .unwrap();
    mac.vault
        .set_trusted_device_relay_id(&row.uuid, NODE_TEAM, id)
        .unwrap();
    let other = Offer {
        sign_key: DeviceKey::generate().unwrap().public_key().to_vec(),
        answer_key: Some(DeviceKey::generate().unwrap().public_key().to_vec()),
        ..own.clone()
    };
    allow(&mut mac.vault, &other, NODE_TEAM, id + 1);
    let for_other = handoff(&mut mac.vault, &mac.key, NODE_TEAM, &node, &other);
    let sealed = handoff(&mut mac.vault, &mac.key, NODE_TEAM, &node, &own);
    // Another vault that allowed the same keys.
    let mut stranger = self::mac();
    allow(&mut stranger.vault, &own, TEAM, 2);
    let of_stranger = handoff(&mut stranger.vault, &stranger.key, TEAM, &node, &own);

    let mut other_answer = apply(&sealed);
    other_answer["answer_key"] = json!(encode_b64u(DeviceKey::generate().unwrap().public_key()));
    for (request, code) in [
        (apply("{}"), "invalid_input"),
        (apply(&for_other), "invalid_input"),
        (apply(&of_stranger), "invalid_input"),
        (other_answer, "answer_key_changed"),
    ] {
        assert_eq!(fails(&watch, request), code);
        assert_eq!(
            listed(&watch),
            [old_qid.as_str()],
            "{code}: still connected"
        );
    }
    call(&watch, json!({"op": "lock"}));
    assert_eq!(fails(&watch, apply(&sealed)), "locked");
    call(&watch, json!({"op": "unlock", "passphrase": WATCH_PASS}));
    assert_eq!(listed(&watch), [old_qid.as_str()], "a locked watch stays");
    assert!(relay.log().is_empty(), "{:?}", relay.log());

    let attached = json!({"state": "attached",
                          "vault": {"id": vault_id, "name": "MacBook Pro"}});
    assert_eq!(call(&watch, apply(&sealed)), attached);
    let seen = mac.relay.log().len();
    let new_qid = encode_b64u(&[0x55; 16]);
    publish_on(&mac, &relay, &new_qid);
    assert_eq!(listed(&watch), [new_qid.as_str()]);
    // The same handoff again, as the watch asks its iPhone from time to time.
    assert_eq!(call(&watch, apply(&sealed)), attached);
    assert_eq!(listed(&watch), [new_qid.as_str()]);
    assert_eq!(mac.relay.log().len(), seen, "nothing goes to the old relay");
    let info = call(&watch, json!({"op": "info"}));
    assert_eq!(info["vaults"].as_array().unwrap().len(), 1);
    let status = call(
        &watch,
        json!({"op": "watch_status", "answer_key": ANSWER_PUBLIC}),
    );
    assert_eq!(status["state"], "ready");
    assert_eq!(status["own"]["answer_key_matches"], true);

    call(&watch, json!({"op": "lock"}));
    let file = data.join("vaults").join(format!("{vault_id}.apassy"));
    let mut vault = Vault::open(&file).unwrap();
    vault.unlock(WATCH_PASS).unwrap();
    let members = vault.relay_memberships().unwrap();
    assert_eq!(members.len(), 1, "the old route is gone");
    assert_eq!(members[0].team_id, NODE_TEAM);
    assert_eq!(members[0].device_id, id);
    assert_eq!(members[0].public_key, row.sign_key);
    assert_eq!(members[0].pin.as_deref(), Some(node.pin.as_str()));
}

/// The queue of a second Mac comes to the watch with the handoff of its iPhone, beside the first
/// Mac. A watch answers each of them at its own node, also with one `qid`, and the next handoff ends
/// a queue and a device that are not in it. The first Mac works all the time.
#[test]
fn a_watch_uses_only_the_queues_and_devices_of_its_last_handoff() {
    const OWN: &str = "t_5n4p6r7t2v";
    let mut mac = mac();
    let first = node(&mac.relay);
    let key = DeviceKey::generate().unwrap();
    let uuid = new_device_uuid().unwrap();
    let relay = QuestionsRelay::start(OWN, key.public_key());
    let second = node(&relay);
    let root = tempfile::tempdir().unwrap();
    let watch = watch_core(&root.path().join("Watch"), Arc::default());
    let (_, own) = offer(&watch);
    let id = mac.relay.add_device(&own.sign_key);
    allow(&mut mac.vault, &own, TEAM, id);
    // Its number at the second Mac is another one.
    relay.add_device(DeviceKey::generate().unwrap().public_key());
    let number = relay.add_device(&own.sign_key);
    assert_ne!(number, id);
    mac.vault
        .register_trusted_device(
            &uuid,
            "Synthetic MacBook",
            TrustedDeviceKind::Mac,
            key.public_key(),
            None,
        )
        .unwrap();
    mac.vault
        .set_trusted_device_relay_id(&uuid, TEAM, 9)
        .unwrap();

    let signer = AccountSigner::with_key(DeviceKey::generate().unwrap());
    let account = Account {
        origin: "https://connect.example.test".to_owned(),
        account_id: "acc_k7m2q4x3ca".to_owned(),
        known: vec![signer.public_key().to_vec()],
    };
    let member = |team: &str, number, key: &DeviceKey, node: &Node| RelayMembership {
        team_id: team.to_owned(),
        relay_url: node.origin.clone(),
        device_id: number,
        public_key: key.public_key().to_vec(),
        key_pkcs8: key.pkcs8().unwrap().clone(),
        purposes: [MembershipPurpose::Questions].into_iter().collect(),
        created_at: 0,
        pin: Some(node.pin.clone()),
        alt: vec!["wss://connect.example.test/v1/tunnel/dial/node_k7m2q4x3ca".to_owned()],
    };
    mac.vault.set_questions_team(TEAM).unwrap();
    let route = member(TEAM, 1, &mac.key, &first);
    publish_route(&mut mac.vault, &account, &signer, &route, now()).unwrap();
    let seal = |vault: &Vault| seal_for_watch(vault, &account, &own, now()).unwrap();
    let macs = |watch: &Core| {
        let mut macs: Vec<String> =
            serde_json::from_value(call(watch, json!({"op": "watch_status"}))["macs"].clone())
                .unwrap();
        macs.sort();
        macs
    };

    // A handoff without a queue, as before.
    call(&watch, apply(&seal(&mac.vault)));
    let qid = encode_b64u(&[0x66; 16]);
    publish(&mac, &qid);
    publish_as(&mac, &key, &uuid, &relay, &qid);
    assert_eq!(listed(&watch), [qid.as_str()]);
    assert!(relay.log().is_empty(), "{:?}", relay.log());

    // The second Mac starts its queue, and the next handoff names it.
    mac.vault
        .add_relay_membership(&member(TEAM, 9, &key, &first))
        .unwrap();
    let queue = member(OWN, 1, &key, &second);
    let numbers = BTreeMap::from([(own.sign_key.clone(), number)]);
    publish_queue(&mut mac.vault, &account, &signer, &queue, &numbers, now()).unwrap();
    mac.vault.remove_relay_membership(TEAM).unwrap();
    let with_queue = seal(&mac.vault);
    call(&watch, apply(&with_queue));
    assert_eq!(listed(&watch), [qid.as_str(), qid.as_str()]);
    // The replica keeps the queue over a lock.
    call(&watch, json!({"op": "lock"}));
    call(&watch, json!({"op": "unlock", "passphrase": WATCH_PASS}));
    let rows = call(&watch, json!({"op": "access_requests_list"}))["requests"].clone();
    let row = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["card"]["team_id"] == OWN)
        .expect("the request of the second Mac");
    let mut request = json!({"op": "access_request_prepare", "vault_id": row["vault_id"],
                             "qid": qid, "digest": row["digest"], "kind": "deny"});
    assert_eq!(fails(&watch, request.clone()), "invalid_input", "no guess");
    request["team_id"] = json!(OWN);
    let prepared = call(&watch, request.clone());
    let mut answer = request.clone();
    answer["op"] = json!("access_request_answer");
    answer["time"] = prepared["time"].clone();
    assert_eq!(call(&watch, answer.clone())["sent"], true);
    assert!(mac.relay.answers().is_empty());
    assert_eq!(relay.answers()[0].device_id, number);

    // The queue ended: the next handoff takes it away, and the watch sends nothing there.
    let next = encode_b64u(&[0x77; 16]);
    publish_as(&mac, &key, &uuid, &relay, &next);
    assert_eq!(listed(&watch).len(), 3);
    request["qid"] = json!(next);
    mac.vault
        .write_requests_record(&format!("{MAC_PREFIX}{uuid}"), b"{}")
        .unwrap();
    call(&watch, apply(&seal(&mac.vault)));
    let seen = relay.log().len();
    assert_eq!(listed(&watch), [qid.as_str()]);
    assert_eq!(fails(&watch, request), "not_routed");
    assert_eq!(relay.log().len(), seen, "nothing to the ended queue");
    assert_eq!(macs(&watch), ["MacBook Pro", "Synthetic MacBook"]);

    // The owner removed the second Mac: the watch counts it no more, and stays connected.
    mac.vault.remove_trusted_device(&uuid).unwrap();
    call(&watch, apply(&seal(&mac.vault)));
    assert_eq!(macs(&watch), ["MacBook Pro"]);
    let status = call(
        &watch,
        json!({"op": "watch_status", "answer_key": ANSWER_PUBLIC}),
    );
    assert_eq!(status["state"], "ready", "{status}");
    assert_eq!(status["own"]["answer_key_matches"], true);
}
