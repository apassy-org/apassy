//! The requests of a second Mac through its own node, beside the questions team of the first Mac
//! (`src/core/mac_queues.rs`; connect-requests-v1). Two fake relays with synthetic
//! keys: the first Mac has the questions team of the vault, and the second one its own queue
//! behind a pinned TLS front. The records that a second Mac writes into the vault are the app's
//! own (`publish_queue`). No Keychain, and nothing leaves the loopback.

#[path = "common/questions_fixture.rs"]
mod questions_fixture;
#[path = "common/questions_relay.rs"]
mod questions_relay;

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use apassy::connect::{AccountSigner, AccountState, MemoryKeyStore, account_file};
use apassy::net::certificate::NodeCertificate;
use apassy::net::tls_front::{Front, FrontHandle, FrontOptions};
use apassy::questions::{access_request as access, declaration_request as declaration};
use apassy::relay::membership::new_device_uuid;
use apassy::relay::requests::{Account, publish_queue};
use apassy::sync::{DeviceKey, decode_b64u, encode_b64u, sha256_hex, sign_in_message};
use apassy::vault::{MembershipPurpose, RelayMembership, TrustedDeviceKind, Vault};
use questions_fixture::*;
use questions_relay::{FakeGateway, QuestionsRelay, now};
use serde_json::{Value, json};

/// The team of the queue of the second Mac. As each relay makes it: `t_` and ten of `a-z2-7`. The
/// client connects to no other team.
const OWN: &str = "t_5n4p6r7t2v";
const ORIGIN: &str = "https://connect.example.test";
const DIAL: &str = "wss://connect.example.test/v1/tunnel/dial/node_k7m2q4x3ca";
/// Less than the timeout of one relay call (30 s): the wait for a Mac that is away is over.
const SOON: Duration = Duration::from_secs(20);

/// The second Mac: its row in the vault, its account key, and its node with its own queue.
struct Second {
    key: DeviceKey,
    uuid: String,
    signer: AccountSigner,
    relay: QuestionsRelay,
    _front: FrontHandle,
    origin: String,
    pin: String,
    /// The number of the iPhone in the queue.
    phone_number: u64,
}

fn front(relay: &QuestionsRelay) -> (FrontHandle, String, String) {
    let target = relay.url.strip_prefix("http://").unwrap().parse().unwrap();
    let certificate = NodeCertificate::generate("Synthetic MacBook").unwrap();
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
    (front, origin, pin)
}

fn account(signers: &[&AccountSigner]) -> Account {
    Account {
        origin: ORIGIN.to_owned(),
        account_id: "acc_k7m2q4x3ca".to_owned(),
        known: signers
            .iter()
            .map(|signer| signer.public_key().to_vec())
            .collect(),
    }
}

/// The account file of the iPhone, with `known` as the verified devices of the account.
fn write_account(setup: &Setup, known: &[&AccountSigner]) {
    let own = encode_b64u(DeviceKey::generate().unwrap().public_key());
    let mut state = AccountState::for_root(
        ORIGIN,
        "acc_k7m2q4x3ca",
        "dev_k7m2q4x3ca",
        "Test iPhone",
        &own,
        now(),
    );
    state
        .known
        .extend(known.iter().map(|signer| encode_b64u(signer.public_key())));
    let file = account_file(&setup.data);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, serde_json::to_vec(&state).unwrap()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The second Mac names its queue in the vault, as the vault file of that Mac does it: with its own
/// membership in the questions team, and with no membership of the iPhone.
fn publish(vault: &mut Vault, second: &Second, phone_key: &[u8]) {
    publish_with(vault, second, &[(phone_key, second.phone_number)]);
}

fn publish_with(vault: &mut Vault, second: &Second, devices: &[(&[u8], u64)]) {
    let phone = vault.relay_membership(TEAM).unwrap().unwrap();
    let member = |team: &str, number, url: &str, pin: Option<&str>| RelayMembership {
        team_id: team.to_owned(),
        relay_url: url.to_owned(),
        device_id: number,
        public_key: second.key.public_key().to_vec(),
        key_pkcs8: second.key.pkcs8().unwrap().clone(),
        purposes: [MembershipPurpose::Questions].into_iter().collect(),
        created_at: 0,
        pin: pin.map(str::to_owned),
        alt: pin.iter().map(|_| DIAL.to_owned()).collect(),
    };
    vault.remove_relay_membership(TEAM).unwrap();
    vault
        .add_relay_membership(&member(TEAM, 3, &phone.relay_url, None))
        .unwrap();
    let own = member(OWN, 1, &second.origin, Some(&second.pin));
    let numbers: BTreeMap<Vec<u8>, u64> = devices
        .iter()
        .map(|(key, number)| (key.to_vec(), *number))
        .collect();
    publish_queue(
        vault,
        &account(&[&second.signer]),
        &second.signer,
        &own,
        &numbers,
        now(),
    )
    .unwrap();
    vault.remove_relay_membership(TEAM).unwrap();
    vault.add_relay_membership(&phone).unwrap();
}

/// An iPhone in the questions team of the first Mac, and the queue of a second Mac beside it.
fn two_macs() -> (Setup, Second) {
    let setup = setup_with_history(true);
    assert!(
        setup
            .core
            .set_account_key_store(Arc::new(MemoryKeyStore::new()))
    );
    attach(&setup);
    let key = DeviceKey::generate().unwrap();
    let relay = QuestionsRelay::start(OWN, key.public_key());
    // Another device before the iPhone: its number here is not its number at the first Mac.
    relay.add_device(DeviceKey::generate().unwrap().public_key());
    let phone_key = setup.relay.device_key(2);
    let phone_number = relay.add_device(&phone_key);
    let (front, origin, pin) = front(&relay);
    let second = Second {
        key,
        uuid: new_device_uuid().unwrap(),
        signer: AccountSigner::with_key(DeviceKey::generate().unwrap()),
        relay,
        _front: front,
        origin,
        pin,
        phone_number,
    };
    write_account(&setup, &[&second.signer]);
    as_the_mac(&setup, |vault| {
        vault.set_questions_team(TEAM).unwrap();
        vault
            .register_trusted_device(
                &second.uuid,
                "Synthetic MacBook",
                TrustedDeviceKind::Mac,
                second.key.public_key(),
                None,
            )
            .unwrap();
        vault
            .set_trusted_device_relay_id(&second.uuid, TEAM, 3)
            .unwrap();
        publish(vault, &second, &phone_key);
    });
    // Without this, a test that expects nothing from the queue would pass for a wrong reason.
    let shown = list(&setup);
    assert_eq!(
        shown["vaults"][0]["macs"][0]["team_id"], OWN,
        "the queue has its route: {shown}"
    );
    (setup, second)
}

/// The run question of the vectors, asked by the second Mac: the same `qid`, and the same digest,
/// because the digest does not name the asker.
fn ask_both(setup: &Setup, second: &Second) {
    post(&setup.relay, &QUESTION_KEY, QID, CARD, now() + 300);
    let card = CARD.replace(ASKER, &second.uuid);
    assert_ne!(card, CARD);
    post(&second.relay, &QUESTION_KEY, QID, &card, now() + 300);
}

fn list(setup: &Setup) -> Value {
    call(&setup.core, json!({"op": "questions_list"}))
}

/// The question of `team` in the list.
fn question<'a>(list: &'a Value, team: &str) -> Option<&'a Value> {
    list["questions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|question| question["team_id"] == team)
}

/// The arguments of an answer to `team`.
fn deny(list: &Value, team: &str) -> Value {
    json!({"op": "question_answer", "qid": QID, "kind": "deny", "time": now(), "team_id": team,
           "vault_id": list["vaults"][0]["vault_id"]})
}

/// The app names no vault team, or the wrong one.
fn without_team(mut request: Value) -> Value {
    request.as_object_mut().unwrap().remove("team_id");
    request
}

/// Two Macs use one `qid`. The iPhone shows both, never guesses which one an answer is for, and
/// sends each answer only to its Mac, with the number that the iPhone has there.
#[test]
fn one_qid_on_two_macs_gets_two_answers() {
    let (setup, second) = two_macs();
    ask_both(&setup, &second);
    let shown = list(&setup);
    assert_eq!(shown["questions"].as_array().unwrap().len(), 2, "{shown}");
    let vaults = shown["vaults"].as_array().unwrap();
    assert_eq!(vaults.len(), 1, "a queue is no vault of its own: {shown}");
    assert_eq!(vaults[0]["status"]["team_id"], TEAM);
    assert_eq!(
        vaults[0]["macs"],
        json!([{"team_id": OWN, "mac_name": "Synthetic MacBook", "error": null}])
    );
    let first = question(&shown, TEAM).expect("the question of the first Mac");
    let other = question(&shown, OWN).expect("the question of the second Mac");
    assert!(first["card"].is_object() && other["card"].is_object());
    assert!(first["own_queue"].is_null(), "{first}");
    assert_eq!(other["own_queue"], true);
    assert_eq!(other["card"]["asker_device"], second.uuid.as_str());

    for op in ["question_open", "question_answer_string", "question_answer"] {
        let mut request = without_team(deny(&shown, OWN));
        request["op"] = json!(op);
        assert_eq!(fails(&setup.core, request), "invalid_input", "{op}");
    }
    let mut unknown = deny(&shown, OWN);
    unknown["team_id"] = json!("t_3c5x7z6b2d");
    assert_eq!(fails(&setup.core, unknown), "not_routed");
    assert!(setup.relay.answers().is_empty() && second.relay.answers().is_empty());

    let sent = call(&setup.core, deny(&shown, OWN));
    assert_eq!(sent["kind"], "deny");
    assert!(
        setup.relay.answers().is_empty(),
        "nothing to the first Mac: {:?}",
        setup.relay.answers()
    );
    let stored = second.relay.answers().pop().expect("the answer");
    assert_eq!(stored.device_id, second.phone_number);
    let number = second.phone_number.to_string();
    let plain = open(
        &QUESTION_KEY,
        &aad(&["apassy-question-v1", "answer", OWN, QID, KEY_ID, &number]),
        &stored.nonce,
        &stored.ciphertext,
    )
    .expect("sealed for the second Mac");
    let plain: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(plain["kind"], "deny");

    // The guard of that answer is for the second Mac only.
    let shown = list(&setup);
    assert_eq!(question(&shown, OWN).unwrap()["answered"], "deny");
    assert!(question(&shown, TEAM).unwrap()["answered"].is_null());
    call(&setup.core, deny(&shown, TEAM));
    assert_eq!(setup.relay.answers().len(), 1);
    assert_eq!(second.relay.answers().len(), 1);

    let history = call(&setup.core, json!({"op": "request_history"}));
    let entries = history["vaults"][0]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{history}");
    assert_ne!(entries[0]["id"], entries[1]["id"]);
    let teams: Vec<_> = entries.iter().map(|entry| &entry["team_id"]).collect();
    assert!(teams.contains(&&json!(OWN)) && teams.contains(&&Value::Null));
}

/// The same for the access requests: each Mac signs its own card, and each guard counts for one.
#[test]
fn access_requests_of_two_macs_with_one_qid_stay_apart() {
    let (setup, second) = two_macs();
    let vault_identity = as_the_mac(&setup, |vault| vault.sync_identity().unwrap().vault_id);
    let post_card = |relay: &QuestionsRelay, key: &DeviceKey, asker: &str| {
        let mut card: access::Card = serde_json::from_str(include_str!(
            "../../../tests/fixtures/access-request-v1/card-body.json"
        ))
        .unwrap();
        card.vault_id = vault_identity.clone();
        card.team_id = relay.team_id.clone();
        card.asker.device = asker.to_owned();
        card.asker.relay_device_id = 1;
        card.created_at = now();
        card.expires_at = card.created_at + 300;
        let body = serde_json::to_vec(&card).unwrap();
        let signature = key
            .sign(&access::body_signature_message("card", &body).unwrap())
            .unwrap();
        let signed = access::SignedBody::new("card", &body, &signature).unwrap();
        let text = serde_json::to_string(&signed).unwrap();
        post(relay, &QUESTION_KEY, QID, &text, card.expires_at);
    };
    post_card(&setup.relay, &setup.mac_key, ASKER);
    post_card(&second.relay, &second.key, &second.uuid);
    let listed = call(&setup.core, json!({"op": "access_requests_list"}));
    let rows = listed["requests"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{listed}");
    let row = |team: &str| {
        rows.iter()
            .find(|row| row["card"]["team_id"] == team)
            .unwrap()
    };
    assert_eq!(row(TEAM)["own_queue"], false);
    assert_eq!(row(OWN)["own_queue"], true);
    let request = |op: &str, team: &str, time: Option<&Value>| {
        let row = row(team);
        let mut request = json!({"op": op, "vault_id": row["vault_id"], "team_id": team,
                                 "qid": QID, "digest": row["digest"], "kind": "deny"});
        if let Some(time) = time {
            request["time"] = time.clone();
        }
        request
    };
    let prepare = "access_request_prepare";
    assert_eq!(
        fails(&setup.core, without_team(request(prepare, OWN, None))),
        "invalid_input"
    );
    // The card of one Mac with the team of the other one.
    let mut crossed = request(prepare, OWN, None);
    crossed["team_id"] = json!(TEAM);
    assert_eq!(fails(&setup.core, crossed), "access_unavailable");

    for (team, relay, other) in [
        (OWN, &second.relay, &setup.relay),
        (TEAM, &setup.relay, &second.relay),
    ] {
        let before = other.answers().len();
        let prepared = call(&setup.core, request(prepare, team, None));
        let send = request("access_request_answer", team, Some(&prepared["time"]));
        assert_eq!(call(&setup.core, send.clone())["sent"], true, "{team}");
        assert_eq!(relay.answers().len(), 1, "{team}");
        assert_eq!(other.answers().len(), before, "{team}");
        assert_eq!(fails(&setup.core, send), "access_unavailable", "{team}");
    }
}

/// The same for the declaration requests, with the approval that Face ID signs. A queue that ended
/// after Face ID gets no answer.
#[test]
fn declaration_requests_of_two_macs_with_one_qid_stay_apart() {
    let (setup, second) = two_macs();
    let vault_identity = as_the_mac(&setup, |vault| vault.sync_identity().unwrap().vault_id);
    let post_card = |relay: &QuestionsRelay, key: &DeviceKey, asker: &str| {
        let mut card: declaration::Card = serde_json::from_str(include_str!(
            "../../../tests/fixtures/declaration-request-v1/card-body.json"
        ))
        .unwrap();
        card.vault_id = vault_identity.clone();
        card.team_id = relay.team_id.clone();
        card.qid = QID.to_owned();
        card.key_id = KEY_ID.to_owned();
        card.asker.device = asker.to_owned();
        card.asker.relay_device_id = 1;
        card.created_at = now();
        card.expires_at = card.created_at + declaration::LIFETIME;
        let body = serde_json::to_vec(&card).unwrap();
        let signature = key
            .sign(&declaration::body_signature_message("card", &body).unwrap())
            .unwrap();
        let signed = declaration::SignedBody::new("card", &body, &signature).unwrap();
        let text = serde_json::to_string(&signed).unwrap();
        post(relay, &QUESTION_KEY, QID, &text, card.expires_at);
    };
    post_card(&setup.relay, &setup.mac_key, ASKER);
    post_card(&second.relay, &second.key, &second.uuid);
    let listed = call(&setup.core, json!({"op": "declaration_requests_list"}));
    let rows = listed["requests"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{listed}");
    let row = |team: &str| {
        rows.iter()
            .find(|row| row["card"]["team_id"] == team)
            .unwrap()
    };
    assert_eq!(row(TEAM)["own_queue"], false);
    assert_eq!(row(OWN)["own_queue"], true);
    // The phone-local ID of the vault, not the slot of a queue.
    assert_eq!(row(TEAM)["vault_id"], row(OWN)["vault_id"]);
    let request = |op: &str, team: &str| {
        let row = row(team);
        json!({"op": op, "vault_id": row["vault_id"], "team_id": team, "qid": QID,
               "digest": row["digest"], "kind": "approve"})
    };
    let prepare = "declaration_request_prepare";
    assert_eq!(
        fails(&setup.core, without_team(request(prepare, OWN))),
        "invalid_input"
    );
    let mut crossed = request(prepare, OWN);
    crossed["team_id"] = json!(TEAM);
    assert_eq!(fails(&setup.core, crossed), "declaration_unavailable");

    let key =
        DeviceKey::from_raw(&unhex(ANSWER_PRIVATE), &decode_b64u(ANSWER_PUBLIC).unwrap()).unwrap();
    let answer = |team: &str| {
        let prepared = call(&setup.core, request(prepare, team));
        assert_eq!(prepared["needs_face_id"], true);
        let bytes = decode_b64u(prepared["bytes"].as_str().unwrap()).unwrap();
        let mut send = request("declaration_request_answer", team);
        send["time"] = prepared["time"].clone();
        send["signature"] = json!(encode_b64u(&key.sign(&bytes).unwrap()));
        send
    };
    let first = answer(TEAM);
    assert_eq!(call(&setup.core, first.clone())["sent"], true);
    assert_eq!(setup.relay.answers().len(), 1);
    assert!(second.relay.answers().is_empty());
    assert_eq!(fails(&setup.core, first), "declaration_unavailable");

    // The switch goes off between Face ID and the answer.
    let own = answer(OWN);
    let phone = list(&setup)["status"]["device_uuid"]
        .as_str()
        .unwrap()
        .to_owned();
    as_the_mac(&setup, |vault| {
        vault.set_requests_on(&phone, false).unwrap()
    });
    assert_eq!(fails(&setup.core, own.clone()), "declaration_unavailable");
    assert!(second.relay.answers().is_empty());
    as_the_mac(&setup, |vault| vault.set_requests_on(&phone, true).unwrap());
    assert_eq!(
        fails(&setup.core, own),
        "declaration_unavailable",
        "an old Face ID does not come back with the switch"
    );
    assert_eq!(call(&setup.core, answer(OWN))["sent"], true);
    assert_eq!(second.relay.answers().len(), 1);
    assert_eq!(setup.relay.answers().len(), 1);
}

/// The first Mac does not answer at all. The requests of the second one still show soon, and an
/// answer to it does not wait for the first Mac.
#[test]
fn a_first_mac_that_is_away_does_not_hold_back_the_second() {
    let (setup, second) = two_macs();
    // It takes connections and says nothing, as a Mac that fell asleep.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let away = format!("http://{}", silent.local_addr().unwrap());
    as_the_mac(&setup, |vault| {
        let mut member = vault.relay_membership(TEAM).unwrap().unwrap();
        member.relay_url = away.clone();
        vault.remove_relay_membership(TEAM).unwrap();
        vault.add_relay_membership(&member).unwrap();
    });
    post(
        &second.relay,
        &QUESTION_KEY,
        QID,
        &CARD.replace(ASKER, &second.uuid),
        now() + 300,
    );
    let started = Instant::now();
    let shown = list(&setup);
    assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
    assert!(question(&shown, OWN).unwrap()["card"].is_object());
    assert_eq!(shown["vaults"][0]["error"], "relay_unreachable", "{shown}");
    assert_eq!(shown["vaults"][0]["macs"][0]["error"], Value::Null);

    let started = Instant::now();
    call(&setup.core, deny(&shown, OWN));
    assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
    assert_eq!(second.relay.answers().len(), 1);

    // The long poll of the second Mac brings its news while the first one is away.
    let waiting = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_secs(1));
            let qid = encode_b64u(&[0x51; 16]);
            let card = CARD.replace(ASKER, &second.uuid).replace(QID, &qid);
            post(&second.relay, &QUESTION_KEY, &qid, &card, now() + 300);
        });
        let news = call(&setup.core, json!({"op": "questions_wait", "timeout": 25}));
        assert_eq!(news["changed"], true);
    });
    assert!(waiting.elapsed() < SOON, "{:?}", waiting.elapsed());
}

/// Each thing that a queue stands on ends it, and an answer that was ready goes nowhere: the
/// account, the account device that signed it, the switch of this iPhone, and the trust in the Mac.
/// The route of the first Mac stays as long as its own trust holds.
#[test]
fn a_queue_without_its_trust_takes_no_answer() {
    let (setup, second) = two_macs();
    ask_both(&setup, &second);
    let shown = list(&setup);
    let ready = deny(&shown, OWN);
    let only_first = |why: &str| {
        assert_eq!(fails(&setup.core, ready.clone()), "not_routed", "{why}");
        let now = list(&setup);
        assert!(question(&now, OWN).is_none(), "{why}: {now}");
        assert!(question(&now, TEAM).is_some(), "{why}: {now}");
        assert!(now["vaults"][0]["macs"].is_null(), "{why}: {now}");
        assert!(second.relay.answers().is_empty(), "{why}");
    };

    // The second Mac left the account, with the vault still open here.
    write_account(&setup, &[]);
    only_first("the Mac left the account");
    write_account(&setup, &[&second.signer]);
    assert!(question(&list(&setup), OWN).is_some());

    // This iPhone left the account.
    std::fs::remove_file(account_file(&setup.data)).unwrap();
    only_first("no account");
    write_account(&setup, &[&second.signer]);
    assert!(question(&list(&setup), OWN).is_some());

    // The owner removed the second Mac: the requests of the first one still work.
    as_the_mac(&setup, |vault| {
        vault.remove_trusted_device(&second.uuid).unwrap()
    });
    only_first("the Mac was removed");
}

/// The switch of this iPhone turns every route off, and takes the push out of each team.
#[test]
fn requests_off_ends_every_route() {
    let (setup, second) = two_macs();
    ask_both(&setup, &second);
    let gateway = FakeGateway::start();
    second.relay.set_gateway_mode(true);
    call(
        &setup.core,
        json!({"op": "push_token_set", "token": "ab".repeat(32), "environment": "development",
               "gateway": gateway.url}),
    );
    // The queue gets its handle with its next read.
    let shown = list(&setup);
    let handle = second.relay.push_handle().expect("a handle at the queue");
    assert_eq!(handle.0, second.phone_number);
    let ready = deny(&shown, OWN);

    let off = call(&setup.core, json!({"op": "requests_set", "on": false}));
    assert_eq!(off["state"], "off", "{off}");
    assert!(second.relay.push_handle().is_none(), "no push after off");
    fails(&setup.core, ready);
    let polls = second.relay.log().len();
    let _ = setup
        .core
        .call(&json!({"op": "questions_list"}).to_string());
    assert_eq!(second.relay.log().len(), polls, "no read after off");
    assert!(second.relay.answers().is_empty());

    call(&setup.core, json!({"op": "requests_set", "on": true}));
    assert!(question(&list(&setup), OWN).is_some());
}

/// The second Mac moved to another address with another certificate. The iPhone follows the new
/// record, and sends nothing to the old address.
#[test]
fn a_moved_queue_leaves_its_old_address() {
    let (setup, mut second) = two_macs();
    ask_both(&setup, &second);
    assert!(question(&list(&setup), OWN).is_some());
    let phone_key = setup.relay.device_key(2);
    let moved = QuestionsRelay::start(OWN, second.key.public_key());
    moved.add_device(DeviceKey::generate().unwrap().public_key());
    assert_eq!(moved.add_device(&phone_key), second.phone_number);
    let (front, origin, pin) = front(&moved);
    (second.origin, second.pin) = (origin, pin);
    let _new_front = front;
    as_the_mac(&setup, |vault| publish(vault, &second, &phone_key));
    let seen = second.relay.log().len();
    let shown = list(&setup);
    assert!(question(&shown, OWN).is_none(), "no old question: {shown}");
    post(
        &moved,
        &QUESTION_KEY,
        QID,
        &CARD.replace(ASKER, &second.uuid),
        now() + 300,
    );
    let shown = list(&setup);
    call(&setup.core, deny(&shown, OWN));
    assert_eq!(moved.answers().len(), 1);
    assert_eq!(second.relay.log().len(), seen, "nothing to the old address");
}

/// A lock ends every route, with its keys.
#[test]
fn a_lock_ends_every_route() {
    let (setup, second) = two_macs();
    ask_both(&setup, &second);
    let shown = list(&setup);
    for op in ["lock", "suspend"] {
        call(&setup.core, json!({"op": op}));
        let seen = second.relay.log().len();
        assert_eq!(fails(&setup.core, deny(&shown, OWN)), "locked", "{op}");
        assert_eq!(second.relay.log().len(), seen, "{op}");
        if op == "suspend" {
            call(&setup.core, json!({"op": "resume"}));
        }
        let _ = setup
            .core
            .call(&json!({"op": "unlock", "passphrase": PASS}).to_string());
        assert!(question(&list(&setup), OWN).is_some(), "after {op}");
    }
}

/// The iPhone passes requests of its watch to the queue of a Mac that it proves right now, and to
/// no other address. The way out of the watch from that team is refused: the iPhone cannot know the
/// number of the watch there.
#[test]
fn the_iphone_forwards_only_to_a_queue_that_holds() {
    let (setup, second) = two_macs();
    list(&setup);
    let forward = |method: &str, path: &str, pin: &str| {
        let request = json!({"id": 1, "method": method, "url": format!("{}{path}", second.origin),
                             "headers": [["User-Agent", "synthetic-watch/1"]],
                             "timeout_ms": 20_000, "pin": pin});
        json!({"op": "requests_forward", "request": request.to_string()})
    };
    let status = |answer: Value| -> Value {
        serde_json::from_str::<Value>(answer["answer"].as_str().unwrap()).unwrap()["status"].clone()
    };
    let read = forward("GET", "/v1/questions?since=0", &second.pin);
    // Without a token of the watch the node refuses it, but it reached the node.
    assert_eq!(status(call(&setup.core, read.clone())), 401);
    let other = NodeCertificate::generate("Another Mac").unwrap().pin.text();
    assert_eq!(
        fails(&setup.core, forward("GET", "/v1/questions?since=0", &other)),
        "not_enabled"
    );
    for number in 1..=4 {
        let path = format!("/v1/devices/{number}");
        assert_eq!(
            fails(&setup.core, forward("DELETE", &path, &second.pin)),
            "not_allowed"
        );
    }
    write_account(&setup, &[]);
    let seen = second.relay.log().len();
    assert_eq!(fails(&setup.core, read), "not_enabled");
    assert_eq!(second.relay.log().len(), seen);
}

/// A lock and a suspend end the request of the watch itself, not only its answer: the long poll of
/// the second Mac still had most of its time.
#[test]
fn a_lock_ends_a_forwarded_request_at_the_queue() {
    let (setup, second) = two_macs();
    let watch = DeviceKey::generate().unwrap();
    second.relay.add_device(watch.public_key());
    let request = |method: &str, path: &str, token: Option<&str>, body: Option<Value>| {
        let mut request = json!({"id": 1, "method": method, "url": format!("{}{path}", second.origin),
                                 "headers": [], "timeout_ms": 50_000, "pin": second.pin});
        if let Some(token) = token {
            request["headers"] = json!([["Authorization", format!("Bearer {token}")]]);
        }
        if let Some(body) = body {
            request["body_b64u"] = json!(encode_b64u(body.to_string().as_bytes()));
        }
        json!({"op": "requests_forward", "request": request.to_string()})
    };
    let result = |path: &str, body: Value| -> Value {
        let answer = call(&setup.core, request("POST", path, None, Some(body)));
        let answer: Value = serde_json::from_str(answer["answer"].as_str().unwrap()).unwrap();
        assert_eq!(answer["status"], 200, "{answer}");
        let body = decode_b64u(answer["body_b64u"].as_str().unwrap()).unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()["result"].clone()
    };
    let public = encode_b64u(watch.public_key());
    let challenge = result(
        "/v1/auth/challenge",
        json!({"team_id": OWN, "public_key": public}),
    );
    let nonce = challenge["nonce"].as_str().unwrap();
    let signature = watch
        .sign(&sign_in_message(&second.origin, OWN, &public, nonce))
        .unwrap();
    let signed = result(
        "/v1/auth/token",
        json!({"nonce": nonce, "signature": encode_b64u(&signature)}),
    );
    let token = signed["token"].as_str().unwrap();
    let poll = request("GET", "/v1/questions?since=1000&wait=25", Some(token), None);
    let polls = || {
        let log = second.relay.log();
        log.iter()
            .filter(|line| *line == "GET /v1/questions")
            .count()
    };
    for op in ["lock", "suspend"] {
        let before = polls();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| fails(&setup.core, poll.clone()));
            let started = Instant::now();
            while polls() == before {
                assert!(started.elapsed() < SOON, "the poll is not at the Mac");
                std::thread::sleep(Duration::from_millis(20));
            }
            let locked = Instant::now();
            call(&setup.core, json!({"op": op}));
            assert_eq!(waiting.join().unwrap(), "locked", "{op}");
            let took = locked.elapsed();
            assert!(took < Duration::from_secs(10), "{op}: {took:?}");
        });
        call(&setup.core, json!({"op": "unlock", "passphrase": PASS}));
    }
}

/// The value that tells the app to refresh its watch: it changes with the queue of a Mac, and not
/// without a change. Without a watch there is none.
#[test]
fn the_watch_revision_follows_the_queues() {
    let (setup, second) = two_macs();
    let revision =
        || call(&setup.core, json!({"op": "requests_watch_revision"}))["revision"].clone();
    assert_eq!(revision(), Value::Null, "no watch");
    let watch = DeviceKey::generate().unwrap();
    as_the_mac(&setup, |vault| {
        let uuid = new_device_uuid().unwrap();
        vault
            .register_trusted_device(
                &uuid,
                "Test Watch",
                TrustedDeviceKind::Watch,
                watch.public_key(),
                Some(&decode_b64u(ANSWER_PUBLIC).unwrap()),
            )
            .unwrap();
        vault.set_trusted_device_relay_id(&uuid, TEAM, 4).unwrap();
    });
    let before = revision();
    assert!(before.is_string(), "{before}");
    assert_eq!(revision(), before);

    let phone_key = setup.relay.device_key(2);
    let moved = Second {
        origin: "https://127.0.0.1:9".to_owned(),
        ..second
    };
    as_the_mac(&setup, |vault| publish(vault, &moved, &phone_key));
    let after = revision();
    assert!(after.is_string());
    assert_ne!(after, before);
    std::fs::remove_file(account_file(&setup.data)).unwrap();
    assert_eq!(revision(), Value::Null, "no account");
}

/// A watch that both Macs trust, which a code added before the switch existed. Being on says
/// nothing about the way to a Mac: only an answer that this iPhone passed on is a contact. Off
/// takes the watch out of both teams at once, and stays at `removing`, because no Mac said so.
#[test]
fn watch_registered_is_not_reachable() {
    let (setup, second) = two_macs();
    let phone_key = setup.relay.device_key(2);
    let watch = DeviceKey::generate().unwrap();
    let answer = DeviceKey::generate().unwrap();
    // The second Mac has number 3 in the questions team.
    setup.relay.add_device(second.key.public_key());
    let here = setup.relay.add_device(watch.public_key());
    let there = second.relay.add_device(watch.public_key());
    as_the_mac(&setup, |vault| {
        let uuid = new_device_uuid().unwrap();
        let kind = TrustedDeviceKind::Watch;
        let answer_key = Some(answer.public_key());
        vault
            .register_trusted_device(&uuid, "Test Watch", kind, watch.public_key(), answer_key)
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, TEAM, here)
            .unwrap();
        let devices = [
            (phone_key.as_slice(), second.phone_number),
            (watch.public_key(), there),
        ];
        publish_with(vault, &second, &devices);
    });
    list(&setup);
    let report = json!({"identity": sha256_hex(watch.public_key()), "connected": true});
    let state = |report: &Value| {
        let request = json!({"op": "requests_watch_state", "report": report});
        call(&setup.core, request)
    };
    let shown = state(&report);
    assert_eq!(shown["state"], "on", "{shown}");
    assert!(shown["last_contact"].is_null(), "{shown}");
    let key = shown["key"].clone();
    // Another watch, and one without a key: that watch is off, and this one is named.
    for other in [
        json!({"identity": "0".repeat(64), "connected": true}),
        json!({"identity": "", "connected": true}),
    ] {
        let shown = state(&other);
        assert_eq!(shown["state"], "off", "{shown}");
        let named = json!([{"name": "Test Watch", "state": "registered", "key": key}]);
        assert_eq!(shown["others"], named, "{shown}");
    }
    // One that says nothing, and none: this one may still answer, so it is not off.
    for silent in [json!({"connected": true}), Value::Null] {
        let shown = state(&silent);
        assert_eq!(shown["state"], "registered", "{shown}");
        assert_eq!((&shown["key"], &shown["others"]), (&key, &json!([])));
    }
    // The owner did not turn it on here, so nothing ends it here.
    for paired in [true, false] {
        let seen = json!({"op": "requests_watch_seen", "paired": paired,
                          "report": {"identity": "", "connected": false}});
        assert_eq!(call(&setup.core, seen), json!({"ended": false}));
    }

    let forward = |path: &str, body: Option<Value>| {
        let mut request = json!({"id": 1, "method": if body.is_some() { "POST" } else { "GET" },
                                 "url": format!("{}{path}", second.origin), "headers": [],
                                 "timeout_ms": 20_000, "pin": second.pin});
        if let Some(body) = body {
            request["body_b64u"] = json!(encode_b64u(body.to_string().as_bytes()));
        }
        json!({"op": "requests_forward", "request": request.to_string()})
    };
    call(&setup.core, forward("/v1/questions?since=0", None));
    assert!(state(&report)["last_contact"].is_null(), "a refusal");
    let body = json!({"team_id": OWN, "public_key": encode_b64u(watch.public_key())});
    let before = now();
    call(&setup.core, forward("/v1/auth/challenge", Some(body)));
    let at = state(&report)["last_contact"].as_u64().expect("a contact");
    assert!((before..=now()).contains(&at));

    let key = state(&report)["key"].clone();
    call(&setup.core, json!({"op": "requests_watch_off", "key": key}));
    let gone = |relay: &QuestionsRelay, number: u64| {
        let line = format!("DELETE /v1/devices/{number}");
        relay.log().iter().filter(|entry| **entry == line).count()
    };
    assert_eq!(
        (gone(&setup.relay, here), gone(&second.relay, there)),
        (0, 0)
    );
    call(&setup.core, json!({"op": "requests_watch_leave"}));
    assert_eq!(
        (gone(&setup.relay, here), gone(&second.relay, there)),
        (1, 1)
    );
    let shown = state(&report);
    assert_eq!(shown["state"], "removing", "{shown}");
    assert!(shown["last_contact"].is_null(), "{shown}");
    call(&setup.core, json!({"op": "lock"}));
    call(&setup.core, json!({"op": "unlock", "passphrase": PASS}));
    assert_eq!(state(&report)["state"], "removing");
}
