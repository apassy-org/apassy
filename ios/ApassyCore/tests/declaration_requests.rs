//! ADR 0053 declaration requests on the iPhone: real JSON calls, a local fake relay, and
//! synthetic keys and values. No Keychain or live service.
#[path = "common/questions_fixture.rs"]
mod questions_fixture;
#[path = "common/questions_relay.rs"]
mod questions_relay;
use apassy::questions::declaration_request as declaration;
use apassy::sync::{DeviceKey, decode_b64u, encode_b64u};
use apassy::vault::TrustedDeviceKind;
use questions_fixture::*;
use serde_json::{Value, json};

fn values(environment: &str, risk: &str, scope: &str, reversibility: &str) -> declaration::Values {
    declaration::Values {
        project: "synthetic-shop".into(),
        provider: String::new(),
        environment: environment.into(),
        risk: risk.into(),
        scope: scope.into(),
        reversibility: reversibility.into(),
    }
}

fn card(s: &Setup, created_at: u64) -> declaration::Card {
    let unset = || "default".to_owned();
    declaration::Card {
        vault_id: as_the_mac(s, |v| v.sync_identity().unwrap().vault_id),
        team_id: TEAM.into(),
        qid: QID.into(),
        key_id: KEY_ID.into(),
        to: "member".into(),
        request_id: "12".into(),
        asker: declaration::Asker {
            device: ASKER.into(),
            relay_device_id: 1,
            name: "Test Mac".into(),
        },
        vault_name: "Synthetic vault".into(),
        agent: declaration::Agent {
            id: "4".into(),
            name: "Test agent".into(),
        },
        project: "synthetic-shop".into(),
        reason: "The token is only for the synthetic test account.".into(),
        item: declaration::Item {
            uuid: "7f1c0e2a3b4d4e5f8a9b0c1d2e3f4a5b".into(),
            revision: 3,
            event: 9,
            name: "Synthetic API token".into(),
        },
        before: Some(declaration::Before {
            values: values("production", "high", "admin", "irreversible"),
            sources: declaration::Sources {
                environment: unset(),
                risk: unset(),
                scope: unset(),
                reversibility: unset(),
            },
        }),
        after: values("development", "medium", "read-write", "reversible"),
        found: declaration::Found::default(),
        created_at,
        expires_at: created_at + declaration::LIFETIME,
    }
}

fn wire(c: &declaration::Card, key: &DeviceKey) -> declaration::SignedBody {
    let body = serde_json::to_vec(c).unwrap();
    let sig = key
        .sign(&declaration::body_signature_message("card", &body).unwrap())
        .unwrap();
    declaration::SignedBody::new("card", &body, &sig).unwrap()
}

fn publish(s: &Setup, c: &declaration::Card, key: &DeviceKey) -> String {
    let wrapper = wire(c, key);
    let text = serde_json::to_string(&wrapper).unwrap();
    post(&s.relay, &QUESTION_KEY, &c.qid, &text, c.expires_at);
    wrapper.digest
}

fn rows(s: &Setup) -> Vec<Value> {
    let listed = call(&s.core, json!({"op":"declaration_requests_list"}));
    assert_eq!(listed["protocol"], "apassy-declaration-request");
    listed["requests"].as_array().unwrap().clone()
}

fn prepare(vault: &str, digest: &str, kind: &str) -> Value {
    json!({"op":"declaration_request_prepare","vault_id":vault,"qid":QID,"digest":digest,"kind":kind})
}

fn send(vault: &str, digest: &str, kind: &str, prepared: &Value, key: Option<&DeviceKey>) -> Value {
    let mut out = json!({"op":"declaration_request_answer","vault_id":vault,"qid":QID,
        "digest":digest,"kind":kind,"time":prepared["time"]});
    if let Some(key) = key {
        let bytes = decode_b64u(prepared["bytes"].as_str().unwrap()).unwrap();
        out["signature"] = json!(encode_b64u(&key.sign(&bytes).unwrap()));
    }
    out
}

fn answer_key() -> DeviceKey {
    DeviceKey::from_raw(&unhex(ANSWER_PRIVATE), &decode_b64u(ANSWER_PUBLIC).unwrap()).unwrap()
}

/// The one posted answer, opened and verified as the asking Mac does it.
fn posted(s: &Setup, c: &declaration::Card, key: &[u8]) -> declaration::Answer {
    let answers = s.relay.answers();
    assert_eq!(answers.len(), 1);
    let aad = aad(&["apassy-question-v1", "answer", TEAM, QID, KEY_ID, "2"]);
    let plaintext = open(
        &QUESTION_KEY,
        &aad,
        &answers[0].nonce,
        &answers[0].ciphertext,
    )
    .unwrap();
    assert_eq!(plaintext.len(), 1024, "one size for each answer");
    let context = declaration::Context {
        vault_id: &c.vault_id,
        team_id: &c.team_id,
        qid: &c.qid,
        key_id: &c.key_id,
        asker: &c.asker.device,
        relay_device_id: 1,
        expires_at: c.expires_at,
    };
    let bytes = serde_json::to_vec(&wire(c, &s.mac_key)).unwrap();
    let now = questions_relay::now();
    let card = declaration::verify_card(&bytes, s.mac_key.public_key(), &context, now).unwrap();
    let answer = declaration::Answer::parse(&plaintext).unwrap();
    answer.verify(&card, key, now).unwrap();
    answer
}

#[test]
fn an_approval_shows_both_states_and_needs_the_answer_key() {
    let s = setup();
    let uuid = attach(&s);
    let c = card(&s, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let listed = rows(&s);
    assert_eq!(listed.len(), 1, "{listed:?}");
    let row = &listed[0];
    assert_eq!(row["state"], "open");
    assert_eq!(row["digest"], digest.as_str());
    assert_eq!(row["answer_key"], ANSWER_PUBLIC);
    assert_eq!(row["card"]["before"]["values"]["environment"], "production");
    assert_eq!(row["card"]["before"]["sources"]["environment"], "default");
    assert_eq!(row["card"]["after"]["environment"], "development");
    let effects = row["effects"].as_array().unwrap();
    assert_eq!(effects[0]["weaker"], true, "{effects:?}");
    assert!(
        effects
            .iter()
            .any(|e| e["text"] == declaration::NO_PERMISSION)
    );
    // No other parser takes the card.
    for op in ["access_requests_list", "credential_requests_list"] {
        assert_eq!(
            call(&s.core, json!({"op":op}))["requests"],
            json!([]),
            "{op}"
        );
    }
    assert!(call(&s.core, json!({"op":"questions_list"}))["questions"][0]["card"].is_null());
    let vault = row["vault_id"].as_str().unwrap().to_owned();

    // No signature, and a signature of another key: nothing goes out.
    for key in [None, Some(DeviceKey::generate().unwrap())] {
        let p = call(&s.core, prepare(&vault, &digest, "approve"));
        assert_eq!(p["needs_face_id"], true);
        let request = send(&vault, &digest, "approve", &p, key.as_ref());
        assert_eq!(fails(&s.core, request), "declaration_unavailable");
    }
    // A signature for a denial never sends an approval.
    let p = call(&s.core, prepare(&vault, &digest, "deny"));
    let request = send(&vault, &digest, "approve", &p, Some(&answer_key()));
    assert_eq!(fails(&s.core, request), "declaration_unavailable");
    assert!(s.relay.answers().is_empty());

    let p = call(&s.core, prepare(&vault, &digest, "approve"));
    let request = send(&vault, &digest, "approve", &p, Some(&answer_key()));
    assert_eq!(call(&s.core, request.clone())["sent"], true);
    let answer = posted(&s, &c, &decode_b64u(ANSWER_PUBLIC).unwrap());
    assert_eq!(answer.by, uuid);
    assert_eq!(answer.kind, declaration::Choice::Approve);
    // No second POST and no new preparation after one that the relay took.
    assert_eq!(fails(&s.core, request), "declaration_unavailable");
    assert_eq!(
        fails(&s.core, prepare(&vault, &digest, "deny")),
        "declaration_unavailable"
    );
}

#[test]
fn a_denial_needs_no_face_id() {
    let s = setup();
    attach(&s);
    let c = card(&s, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let vault = rows(&s)[0]["vault_id"].as_str().unwrap().to_owned();
    let p = call(&s.core, prepare(&vault, &digest, "deny"));
    assert_eq!(p["needs_face_id"], false);
    call(&s.core, send(&vault, &digest, "deny", &p, None));
    let answer = posted(&s, &c, &s.relay.device_key(2));
    assert_eq!(answer.kind, declaration::Choice::Deny);
}

#[test]
fn a_lock_a_cancel_and_another_digest_drop_the_answer() {
    let s = setup();
    attach(&s);
    let c = card(&s, questions_relay::now());
    let digest = publish(&s, &c, &s.mac_key);
    let vault = rows(&s)[0]["vault_id"].as_str().unwrap().to_owned();
    assert_eq!(
        fails(&s.core, prepare(&vault, &"0".repeat(64), "approve")),
        "declaration_unavailable"
    );
    let p = call(&s.core, prepare(&vault, &digest, "approve"));
    call(&s.core, json!({"op":"declaration_request_cancel_prepared"}));
    let request = send(&vault, &digest, "approve", &p, Some(&answer_key()));
    assert_eq!(fails(&s.core, request), "declaration_unavailable");
    let p = call(&s.core, prepare(&vault, &digest, "approve"));
    call(&s.core, json!({"op":"lock"}));
    call(&s.core, json!({"op":"unlock","passphrase":PASS}));
    let request = send(&vault, &digest, "approve", &p, Some(&answer_key()));
    assert_eq!(fails(&s.core, request), "declaration_unavailable");
    assert!(s.relay.answers().is_empty());
}

#[test]
fn an_expired_or_wrongly_signed_card_takes_no_answer() {
    let s = setup();
    attach(&s);
    let c = card(&s, questions_relay::now() - declaration::LIFETIME - 10);
    let digest = publish(&s, &c, &s.mac_key);
    let vault = call(&s.core, json!({"op":"info"}))["selected"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rows(&s).iter().all(|row| row["state"] == "expired"));
    assert_eq!(
        fails(&s.core, prepare(&vault, &digest, "approve")),
        "declaration_unavailable"
    );

    // Another signing key, and a sender whose row is no Mac.
    let s = setup();
    attach(&s);
    let c = card(&s, questions_relay::now());
    publish(&s, &c, &DeviceKey::generate().unwrap());
    assert_eq!(rows(&s), Vec::<Value>::new());
    let s = setup();
    attach(&s);
    let c = card(&s, questions_relay::now());
    publish(&s, &c, &s.mac_key);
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
}

#[test]
fn a_card_that_loosens_an_owner_value_is_never_shown() {
    let s = setup();
    attach(&s);
    let mut c = card(&s, questions_relay::now());
    c.before.as_mut().unwrap().sources.environment = "owner".into();
    publish(&s, &c, &s.mac_key);
    assert_eq!(rows(&s), Vec::<Value>::new());
}

#[test]
fn the_watch_and_autofill_never_read_declaration_requests() {
    let dir = tempfile::tempdir().unwrap();
    for role in ["watch", "autofill"] {
        let path = dir.path().join(role);
        std::fs::create_dir_all(&path).unwrap();
        let core = core(&path, role);
        for op in [
            "declaration_requests_list",
            "declaration_request_prepare",
            "declaration_request_answer",
            "declaration_request_cancel_prepared",
        ] {
            assert_eq!(
                fails(&core, json!({ "op": op })),
                "not_allowed",
                "{role} {op}"
            );
        }
    }
}
