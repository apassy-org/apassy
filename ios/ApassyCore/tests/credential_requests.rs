//! ADR 0049 credential requests on the iPhone: real JSON calls, a local fake relay,
//! synthetic keys and values, no Keychain or live service.
#[path = "common/questions_fixture.rs"]
mod questions_fixture;
#[path = "common/questions_relay.rs"]
mod questions_relay;
use apassy::questions::credential_request as credential;
use apassy::sync::{DeviceKey, decode_b64u, encode_b64u};
use apassy::vault::TrustedDeviceKind;
use questions_fixture::*;
use serde_json::{Value, json};

const SECRET: &str = "FAKE-client-secret-canary-7781";
/// Another question of the same team, for a second card.
const OTHER_QID: &str = "AAECAwQFBgcICQoLDA0ODw";

/// The synthetic card of the vectors, for this vault and team, as `qid` made at
/// `created_at`.
fn card(s: &Setup, qid: &str, created_at: u64) -> credential::Card {
    let vault = as_the_mac(s, |v| v.sync_identity().unwrap().vault_id);
    let mut c: credential::Card = serde_json::from_str(include_str!(
        "../../../tests/fixtures/credential-request-v1/card-body.json"
    ))
    .unwrap();
    c.vault_id = vault;
    c.team_id = TEAM.into();
    c.qid = qid.into();
    c.key_id = KEY_ID.into();
    c.asker.device = ASKER.into();
    c.asker.relay_device_id = 1;
    c.created_at = created_at;
    c.expires_at = created_at + credential::LIFETIME;
    c
}

/// The wire bytes of `c` signed with `key`.
fn wire(c: &credential::Card, key: &DeviceKey) -> credential::SignedBody {
    let body = serde_json::to_vec(c).unwrap();
    let sig = key
        .sign(&credential::body_signature_message("card", &body).unwrap())
        .unwrap();
    credential::SignedBody::new("card", &body, &sig).unwrap()
}

/// The asking Mac signs `c` with `key` and posts it. Returns the digest.
fn publish(s: &Setup, c: &credential::Card, key: &DeviceKey) -> String {
    let wrapper = wire(c, key);
    post(
        &s.relay,
        &QUESTION_KEY,
        &c.qid,
        &serde_json::to_string(&wrapper).unwrap(),
        c.expires_at,
    );
    wrapper.digest
}

/// `c` as the asking Mac verifies it.
fn verified(s: &Setup, c: &credential::Card) -> credential::VerifiedCard {
    let context = credential::Context {
        vault_id: &c.vault_id,
        team_id: &c.team_id,
        qid: &c.qid,
        key_id: &c.key_id,
        asker: &c.asker.device,
        relay_device_id: 1,
        expires_at: c.expires_at,
    };
    let bytes = serde_json::to_vec(&wire(c, &s.mac_key)).unwrap();
    credential::verify_card(
        &bytes,
        s.mac_key.public_key(),
        &context,
        questions_relay::now(),
    )
    .unwrap()
}

fn rows(s: &Setup) -> Vec<Value> {
    let listed = call(&s.core, json!({"op":"credential_requests_list"}));
    assert_eq!(listed["protocol"], "apassy-credential-request");
    assert_eq!(listed["version"], 1);
    listed["requests"].as_array().unwrap().clone()
}

/// The phone-local ID of the selected vault.
fn selected(s: &Setup) -> String {
    call(&s.core, json!({"op":"info"}))["selected"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn values() -> Value {
    json!([
        {"name":"Client ID","value":"synthetic-client-id-0001"},
        {"name":"Client secret","value":SECRET},
        {"name":"Webhook secret","value":"FAKE-webhook-secret-canary-7782"}
    ])
}

fn prepare_request(vault: &str, qid: &str, digest: &str, kind: &str, values: Value) -> Value {
    json!({"op":"credential_request_prepare","vault_id":vault,"qid":qid,"digest":digest,"kind":kind,"values":values})
}

fn prepare(s: &Setup, vault: &str, digest: &str, kind: &str, values: Value) -> Value {
    call(&s.core, prepare_request(vault, QID, digest, kind, values))
}

fn prepare_fails(s: &Setup, vault: &str, digest: &str, kind: &str, values: Value) -> String {
    fails(&s.core, prepare_request(vault, QID, digest, kind, values))
}

fn answer_request(vault: &str, digest: &str, kind: &str, prepared: &Value) -> Value {
    json!({"op":"credential_request_answer","vault_id":vault,"qid":QID,"digest":digest,"kind":kind,"time":prepared["time"]})
}

fn answer_key() -> DeviceKey {
    DeviceKey::from_raw(&unhex(ANSWER_PRIVATE), &decode_b64u(ANSWER_PUBLIC).unwrap()).unwrap()
}

/// Open the exact ciphertext delivered to the asking Mac.
fn posted(s: &Setup) -> credential::Answer {
    let answers = s.relay.answers();
    assert_eq!(answers.len(), 1);
    let stored = &answers[0];
    let aad = aad(&["apassy-question-v1", "answer", TEAM, QID, KEY_ID, "2"]);
    let plaintext = open(&QUESTION_KEY, &aad, &stored.nonce, &stored.ciphertext).unwrap();
    credential::Answer::parse(&plaintext).unwrap()
}

fn posted_dismissal(s: &Setup, c: &credential::Card) -> credential::Answer {
    let answer = posted(s);
    assert_eq!(answer.kind, credential::Choice::Dismiss);
    answer
        .verify(
            &verified(s, c),
            &s.relay.device_key(2),
            questions_relay::now(),
        )
        .unwrap();
    answer
}

#[test]
fn a_legacy_phone_reads_requests_but_must_reconnect_before_saving() {
    let s = setup();
    attach_legacy(&s);
    let c = card(&s, QID, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let listed = rows(&s);
    assert_eq!(listed.len(), 1);
    assert!(listed[0]["owner_approval"].is_null());
    assert_eq!(listed[0]["card"]["name"], c.name);
    let vault = selected(&s);
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "save", values()),
        "owner_approval_required"
    );
    assert!(s.relay.answers().is_empty());
    let p = prepare(&s, &vault, &digest, "dismiss", json!([]));
    assert_eq!(
        call(&s.core, answer_request(&vault, &digest, "dismiss", &p))["sent"],
        true
    );
    assert!(posted_dismissal(&s, &c).values.is_empty());
}

#[test]
fn an_enrolled_save_carries_every_value_with_the_typed_owner_proof() {
    let s = setup();
    let uuid = attach(&s);
    let (device, enrollment) = as_the_mac(&s, |vault| {
        (
            vault.trusted_device(&uuid).unwrap().unwrap(),
            vault.owner_approval_enrollment(&uuid).unwrap().unwrap(),
        )
    });
    let c = card(&s, QID, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let listed = rows(&s);
    assert_eq!(listed.len(), 1, "{listed:?}");
    let row = &listed[0];
    assert_eq!(row["state"], "open");
    assert_eq!(row["digest"], digest.as_str());
    assert_eq!(row["answer_key"], ANSWER_PUBLIC);
    assert!(row["receipt"].is_null());
    assert_eq!(row["card"]["fields"][1]["name"], "Client secret");
    assert_eq!(row["card"]["fields"][1]["secret"], true);
    assert_eq!(row["card"]["fields"][2]["env_name"], Value::Null);
    // Never a run card, and never an access request.
    assert!(call(&s.core, json!({"op":"questions_list"}))["questions"][0]["card"].is_null());
    assert_eq!(
        call(&s.core, json!({"op":"access_requests_list"}))["requests"],
        json!([])
    );
    let vault = row["vault_id"].as_str().unwrap().to_owned();

    // A save needs every field, in the order of the card; a dismissal has none.
    let mut short = values();
    short.as_array_mut().unwrap().pop();
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "save", short),
        "invalid_input"
    );
    let mut blank = values();
    blank[0]["value"] = json!("  ");
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "save", blank),
        "invalid_input"
    );
    let mut long = values();
    long[2]["value"] = json!("x".repeat(credential::MAX_VALUE_BYTES + 1));
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "save", long),
        "credential_too_long"
    );
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "dismiss", values()),
        "invalid_input"
    );

    // A signature of another key: nothing goes out, and the preparation is gone.
    let p = prepare(&s, &vault, &digest, "save", values());
    assert_eq!(p["needs_face_id"], true);
    assert!(!p.to_string().contains(SECRET));
    let bytes = decode_b64u(p["bytes"].as_str().unwrap()).unwrap();
    let mut send = answer_request(&vault, &digest, "save", &p);
    let wrong = DeviceKey::generate().unwrap();
    send["signature"] = json!(encode_b64u(&wrong.sign(&bytes).unwrap()));
    assert_eq!(fails(&s.core, send.clone()), "credential_unavailable");
    send["signature"] = json!(encode_b64u(&answer_key().sign(&bytes).unwrap()));
    assert_eq!(fails(&s.core, send), "credential_unavailable");
    // A fresh prepared enrolled save rejects even its genuine old P-256 answer key.
    let p = prepare(&s, &vault, &digest, "save", values());
    let bytes = decode_b64u(p["bytes"].as_str().unwrap()).unwrap();
    let mut classical = answer_request(&vault, &digest, "save", &p);
    classical["signature"] = json!(encode_b64u(&answer_key().sign(&bytes).unwrap()));
    assert_eq!(fails(&s.core, classical), "credential_unavailable");
    // A save without a signature is refused.
    let p = prepare(&s, &vault, &digest, "save", values());
    assert_eq!(
        fails(&s.core, answer_request(&vault, &digest, "save", &p)),
        "credential_unavailable"
    );
    assert!(s.relay.answers().is_empty());

    // With the enrolled ML-DSA-65 owner proof it goes out.
    let p = prepare(&s, &vault, &digest, "save", values());
    let bytes = decode_b64u(p["bytes"].as_str().unwrap()).unwrap();
    let mut send = answer_request(&vault, &digest, "save", &p);
    send["signature"] = json!(approval_signature(
        &s.approval_key,
        &p,
        apassy::questions::owner_approval_v2::Purpose::CredentialSave,
        &bytes,
        c.expires_at
    ));
    let sent = call(&s.core, send.clone());
    assert_eq!(sent["sent"], true);
    assert!(!sent.to_string().contains(SECRET));
    let answer = posted(&s);
    answer
        .verify_owner_save(
            &verified(&s, &c),
            &device,
            Some(&enrollment),
            questions_relay::now(),
        )
        .unwrap();
    assert_eq!(answer.by, uuid);
    assert_eq!(answer.kind, credential::Choice::Save);
    assert_eq!(answer.v, 2);
    assert_eq!(answer.values.len(), 3);
    assert_eq!(answer.values[1].value.expose(), SECRET);
    assert_eq!(answer.values_digest, p["values_digest"].as_str().unwrap());
    // The relay key of this iPhone does not sign a save.
    assert!(
        answer
            .verify(
                &verified(&s, &c),
                &s.relay.device_key(2),
                questions_relay::now()
            )
            .is_err()
    );
    // No second POST, and no new preparation after one that the relay took.
    assert_eq!(fails(&s.core, send), "credential_unavailable");
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "dismiss", json!([])),
        "credential_unavailable"
    );
    assert_eq!(s.relay.answers().len(), 1);
}

#[test]
fn a_dismissal_has_no_value_and_no_face_id() {
    let s = setup();
    attach(&s);
    let c = card(&s, QID, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let vault = selected(&s);
    let p = prepare(&s, &vault, &digest, "dismiss", json!([]));
    assert_eq!(p["needs_face_id"], false);
    // Swift sends no signature for a dismissal.
    let mut send = answer_request(&vault, &digest, "dismiss", &p);
    send["signature"] = json!("MEUCIQ");
    assert_eq!(fails(&s.core, send), "credential_unavailable");
    let p = prepare(&s, &vault, &digest, "dismiss", json!([]));
    assert_eq!(
        call(&s.core, answer_request(&vault, &digest, "dismiss", &p))["sent"],
        true
    );
    let answer = posted_dismissal(&s, &c);
    assert!(answer.values.is_empty());
}

#[test]
fn cancel_lock_and_three_uncertain_posts() {
    let s = setup();
    attach(&s);
    let c = card(&s, QID, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let vault = selected(&s);
    let p = prepare(&s, &vault, &digest, "dismiss", json!([]));
    call(&s.core, json!({"op":"credential_request_cancel_prepared"}));
    assert_eq!(
        fails(&s.core, answer_request(&vault, &digest, "dismiss", &p)),
        "credential_unavailable"
    );
    let p = prepare(&s, &vault, &digest, "save", values());
    call(&s.core, json!({"op":"lock"}));
    call(&s.core, json!({"op":"unlock","passphrase":PASS}));
    let mut send = answer_request(&vault, &digest, "save", &p);
    let bytes = decode_b64u(p["bytes"].as_str().unwrap()).unwrap();
    send["signature"] = json!(approval_signature(
        &s.approval_key,
        &p,
        apassy::questions::owner_approval_v2::Purpose::CredentialSave,
        &bytes,
        c.expires_at
    ));
    assert_eq!(fails(&s.core, send), "credential_unavailable");
    assert!(s.relay.answers().is_empty());
    s.relay.lose_answer_replies(3);
    for _ in 0..3 {
        let p = prepare(&s, &vault, &digest, "dismiss", json!([]));
        assert_eq!(
            fails(&s.core, answer_request(&vault, &digest, "dismiss", &p)),
            "relay_unreachable"
        );
    }
    assert_eq!(
        prepare_fails(&s, &vault, &digest, "dismiss", json!([])),
        "credential_unavailable"
    );
    assert_eq!(s.relay.answer_post_attempts(), 3);
}

#[test]
fn an_expired_card_or_a_wrong_digest_takes_no_answer() {
    let s = setup();
    attach(&s);
    let c = card(&s, QID, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let ended = card(&s, OTHER_QID, questions_relay::now() - 600);
    let ended_digest = publish(&s, &ended, &s.mac_key);
    let vault = selected(&s);
    let listed = rows(&s);
    assert!(
        listed
            .iter()
            .all(|row| row["card"]["qid"] != OTHER_QID || row["state"] == "expired"),
        "{listed:?}"
    );
    assert_eq!(
        fails(
            &s.core,
            prepare_request(&vault, OTHER_QID, &ended_digest, "dismiss", json!([]))
        ),
        "credential_unavailable"
    );
    assert_eq!(
        prepare_fails(&s, &vault, &"0".repeat(64), "dismiss", json!([])),
        "credential_unavailable"
    );
    // The digest of the card works.
    prepare(&s, &vault, &digest, "dismiss", json!([]));
}

#[test]
fn only_a_live_mac_row_with_the_exact_relay_device_asks() {
    // A card signed by another key than the Mac's.
    let s = setup();
    attach(&s);
    let c = card(&s, QID, questions_relay::now());
    publish(&s, &c, &DeviceKey::generate().unwrap());
    assert_eq!(rows(&s), Vec::<Value>::new());

    // The row of the asker is no Mac.
    let s = setup();
    attach(&s);
    let c = card(&s, QID, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    assert_eq!(rows(&s).len(), 1);
    as_the_mac(&s, |v| {
        v.register_trusted_device(
            ASKER,
            "MacBook Pro",
            TrustedDeviceKind::Iphone,
            s.mac_key.public_key(),
            None,
        )
        .unwrap();
    });
    assert_eq!(rows(&s), Vec::<Value>::new());
    assert_eq!(
        prepare_fails(&s, &selected(&s), &digest, "dismiss", json!([])),
        "credential_unavailable"
    );

    // The Mac row has no relay device in this team.
    let s = setup();
    attach(&s);
    let c = card(&s, QID, questions_relay::now());
    publish(&s, &c, &s.mac_key);
    assert_eq!(rows(&s).len(), 1);
    as_the_mac(&s, |v| {
        assert!(v.clear_trusted_device_relay_id(ASKER, TEAM).unwrap());
    });
    assert_eq!(rows(&s), Vec::<Value>::new());
}

#[test]
fn the_watch_and_autofill_never_read_credential_requests() {
    let dir = tempfile::tempdir().unwrap();
    for role in ["watch", "autofill"] {
        let path = dir.path().join(role);
        std::fs::create_dir_all(&path).unwrap();
        let core = core(&path, role);
        for op in [
            "credential_requests_list",
            "credential_request_prepare",
            "credential_request_answer",
            "credential_request_cancel_prepared",
        ] {
            let code = fails(&core, json!({ "op": op }));
            assert_eq!(code, "not_allowed", "{role} {op}");
        }
    }
}
