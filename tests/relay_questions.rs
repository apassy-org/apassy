#![cfg(feature = "vault")]

//! Questions through the relay (ADR 0025 §3e, contract relay-questions-v1). Synthetic
//! values only; no network beyond the in-process fake relay on 127.0.0.1.
//!
//! Mac A has the vault on the relay and asks: its approval queue, its owner gate, and its
//! questions waiter. Mac B joined the team and adopted the vault: it answers as a Mac
//! does, with its relay key after an owner check (the passphrase stands in for Touch ID
//! in a test). An "iPhone" joins the team with a link and signs with a P-256 answer key,
//! the key of the contract test vectors. Mac A also lists the questions of Mac B and
//! answers them from its own waiter, as Decisions does.

#[path = "common/approval_fixture.rs"]
mod approval_fixture;

use crate::common::{fake_relay, standalone_sync};
use apassy::relay::pairing::PairingChannel;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apassy::broker::action_kind::ActionKind;
use apassy::broker::approvals::{
    AnswerKind, ApprovalOutcome, ApprovalQueue, CheckMethod, OwnerCheck, OwnerGate, PendingRun,
    QuestionInfo, QuestionItem, QuestionRefusal, Settled, verify_remote_answer,
};
use apassy::broker::project::Project;
use apassy::companion::digest::{question_digest_v2_hex, run_digest_hex};
use apassy::contracts::CredentialKind;
use apassy::questions::envelope::{
    AnswerBody, Card, Choice, RemoteEnvironment, Sealed, SettleBody, answer_aad, answer_string,
    card_aad, settle_aad,
};
use apassy::questions::worker::ACTIVITY_OPERATION;
use apassy::questions::{
    AnswerError, OpenedQuestion, QuestionsClient, QuestionsConfig, QuestionsError, QuestionsWorker,
    Unreadable, answer_from_mac, open_question, open_settle, prepare_answer, remote_owner_action,
    send_answer,
};
use apassy::relay::membership::{
    QuestionsAvailability, adopt_questions_team, disable_questions, enable_questions,
    new_questions_team, questions_availability, questions_membership, questions_only,
};
use apassy::sync::{DeviceKey, PendingJoin, RelayConfig, RelaySync, decode_b64u, encode_b64u};
use apassy::vault::{
    Environment, Field, ItemDraft, QuestionKey, SecretValue, TrustedDevice, TrustedDeviceKind,
    Vault,
};
use fake_relay::FakeRelay;
use tempfile::TempDir;

const PASS: &str = "synthetic-question-pass";
const SHOP_SECRET: &str = "SYNTH-shop-database-secret";
const API_SECRET: &str = "SYNTH-api-token-secret";
const TEAM: &str = "t_7k2m5q4x3c";
const QID: &str = "oKGio6SlpqeoqaqrrK2urw";
const PHONE_UUID: &str = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const ASKER_UUID: &str = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d";
// Exact reserved standalone pairing transport marker, never a user question.
const STANDALONE_HANDOFF_KEY_ID: &str = "c011ec7000000002";
const ANSWER_PRIVATE: &str = "bb684f0551ffd30d7040500bc8fa0d83efd5dbde18ea1e253f098b6ddfca5f1b";
const ANSWER_PUBLIC: &str =
    "BAotqUNjRqTfgIY4YuJGS5yZV2N5Jat0I5dFMlv29IqSFmgkZk2dzWe-n2AcgOt933rMrBOrK054Bc7RwNTeyts";

#[test]
fn access_spam_reserves_relay_capacity_for_execution_and_connect() {
    use apassy::questions::access_request as access;
    fn wait_until(ready: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !ready() {
            assert!(Instant::now() < end, "relay capacity test timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let w = world(true);
    w.with_a(|v| {
        v.set_env_binding(w.items[1], "API_TOKEN", "token").unwrap();
        for i in 0..10 {
            let (agent, _) = v
                .register_agent(&format!("Synthetic access spam {i}"))
                .unwrap();
            v.set_agent_sees_all(agent.id, true).unwrap();
            let result = apassy::broker::access_once::create(
                v,
                &agent,
                w.items[1],
                "Synthetic capacity test",
                w._root.path().to_str(),
                &access::Scope {
                    action: access::Action::Read,
                    hosts: vec!["api.example.test".into()],
                },
            );
            assert!(result.ok, "{result:?}");
        }
    });
    wait_until(|| w.questions_posted() >= 1);
    // The relay permits ten open questions from this asking device. The strict
    // enrollment capsule already occupies one; this one access card leaves eight
    // slots available, including the execution question tested below.
    std::thread::sleep(Duration::from_millis(750));
    assert_eq!(w.questions_posted(), 1);
    assert_eq!(w.relay.questions_posted(), w.setup_question_count + 1);
    let waiting = w.ask(w.run(vec![AnswerKind::Once]), Duration::from_secs(60));
    wait_until(|| !w.worker.view().posted.is_empty());
    assert_eq!(w.questions_posted(), 2);
    assert!(w.queue.deny(w.queue.pending()[0].id));
    let _ = waiting.join().unwrap();
}

#[test]
fn access_cards_and_both_signed_choices_use_the_unchanged_fake_carrier() {
    use apassy::questions::access_request as access;
    for choice in [access::Choice::Deny, access::Choice::AllowOnce] {
        let w = world(true);
        let phone = w.iphone();
        let id = w.with_a(|v| {
            v.set_env_binding(w.items[1], "API_TOKEN", "token").unwrap();
            v.set_agent_sees_all(w.agent, true).unwrap();
            let agent = v
                .list_agents()
                .unwrap()
                .into_iter()
                .find(|a| a.id == w.agent)
                .unwrap();
            let response = apassy::broker::access_once::create(
                v,
                &agent,
                w.items[1],
                "Read synthetic status.",
                w._root.path().to_str(),
                &access::Scope {
                    action: access::Action::Read,
                    hosts: vec!["api.example.test".into()],
                },
            );
            assert!(response.ok, "{response:?}");
            response.result.unwrap()["request_id"].as_u64().unwrap()
        });
        let request = w.with_a(|v| v.scoped_access_request(id).unwrap());
        let start = Instant::now();
        let record = loop {
            if let Some(r) = phone
                .client
                .list(0, Duration::ZERO)
                .unwrap()
                .questions
                .into_iter()
                .find(|r| r.qid == request.card.card.qid)
            {
                break r;
            }
            assert!(start.elapsed() < Duration::from_secs(15));
            std::thread::sleep(Duration::from_millis(20));
        };
        let c = &request.card.card;
        let mac = phone
            .devices
            .iter()
            .find(|d| d.uuid == c.asker.device)
            .unwrap();
        let plaintext = record
            .card()
            .open(
                &phone.keys[0],
                &card_aad(
                    &w.team,
                    &record.qid,
                    &record.key_id,
                    "member",
                    record.expires_at,
                ),
            )
            .unwrap();
        let verified = access::verify_card(
            &plaintext,
            &mac.sign_key,
            &access::Context {
                vault_id: &c.vault_id,
                team_id: &w.team,
                qid: &record.qid,
                key_id: &record.key_id,
                asker: &mac.uuid,
                relay_device_id: record.from_device_id,
                expires_at: record.expires_at,
            },
            now(),
        )
        .unwrap();
        let mut answer = access::Answer::prepare(&verified, &phone.uuid, choice, now()).unwrap();
        if choice == access::Choice::AllowOnce {
            answer.v = 2;
        }
        let message = answer.message(&verified).unwrap();
        answer.signature = encode_b64u(&if choice == access::Choice::Deny {
            phone.client.sign(&message).unwrap()
        } else {
            phone.owner_signature(
                &message,
                apassy::questions::owner_approval_v2::Purpose::AccessAllow,
                answer.expires_at,
            )
        });
        let bytes = serde_json::to_vec(&answer).unwrap();
        let sealed = Sealed::new(
            &phone.keys[0],
            &answer_aad(
                &w.team,
                &record.qid,
                &record.key_id,
                phone.client.device_id().unwrap(),
            ),
            &bytes,
        )
        .unwrap();
        phone.client.post_answer(&record.qid, &sealed).unwrap();
        // Appended duplicate copies can never install another permit.
        let _ = phone.client.post_answer(&record.qid, &sealed);
        let start = Instant::now();
        let receipt = loop {
            let state = w.with_a(|v| v.scoped_access_request(id).unwrap());
            if let Some(receipt) = state.receipt {
                break receipt;
            }
            assert!(start.elapsed() < Duration::from_secs(15));
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            receipt.outcome,
            if choice == access::Choice::Deny {
                access::Outcome::Denied
            } else {
                access::Outcome::AllowedOnce
            }
        );
        assert_eq!(receipt.answered_by.as_deref(), Some(phone.uuid.as_str()));
        assert_eq!(
            w.with_a(|v| v.access_status(w.agent, id).unwrap().permit),
            if choice == access::Choice::Deny {
                "unavailable"
            } else {
                "available"
            }
        );
        assert!(
            w.with_a(|v| v.exec_grants_for_agent(w.agent).unwrap())
                .is_empty()
        );
        assert!(w.with_a(|v| v.deny_access_request(id)).is_err());
    }
}

#[test]
fn two_iphones_and_local_denial_share_one_arbiter() {
    use apassy::questions::access_request as access;
    let w = world(true);
    let first = w.iphone();
    let second = w.iphone_named(
        "7f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
        "Second synthetic iPhone",
    );
    let id = w.with_a(|v| {
        v.set_env_binding(w.items[1], "API_TOKEN", "token").unwrap();
        v.set_agent_sees_all(w.agent, true).unwrap();
        let a = v
            .list_agents()
            .unwrap()
            .into_iter()
            .find(|a| a.id == w.agent)
            .unwrap();
        apassy::broker::access_once::create(
            v,
            &a,
            w.items[1],
            "Synthetic race",
            w._root.path().to_str(),
            &access::Scope {
                action: access::Action::Read,
                hosts: vec!["api.example.test".into()],
            },
        )
        .result
        .unwrap()["request_id"]
            .as_u64()
            .unwrap()
    });
    let proofs = w.with_a(|v| {
        let card = v.scoped_access_request(id).unwrap().card;
        [
            (&first, access::Choice::AllowOnce),
            (&second, access::Choice::Deny),
        ]
        .into_iter()
        .map(|(phone, choice)| {
            let mut answer = access::Answer::prepare(&card, &phone.uuid, choice, now()).unwrap();
            if choice == access::Choice::AllowOnce {
                answer.v = 2;
            }
            let bytes = answer.message(&card).unwrap();
            answer.signature = encode_b64u(&if choice == access::Choice::AllowOnce {
                phone.owner_signature(
                    &bytes,
                    apassy::questions::owner_approval_v2::Purpose::AccessAllow,
                    answer.expires_at,
                )
            } else {
                phone.client.sign(&bytes).unwrap()
            });
            apassy::broker::access_once::RemoteAccessAnswer::verify(
                v,
                id,
                answer,
                phone.client.device_id().unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>()
    });
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut tasks = Vec::new();
    for proof in proofs {
        let shared = w.shared_a.clone();
        let barrier = barrier.clone();
        tasks.push(std::thread::spawn(move || {
            barrier.wait();
            proof
                .commit(shared.lock().unwrap().as_mut().unwrap())
                .is_ok()
        }));
    }
    let shared = w.shared_a.clone();
    let wait = barrier.clone();
    tasks.push(std::thread::spawn(move || {
        wait.wait();
        shared
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .deny_access_request(id)
            .is_ok()
    }));
    assert_eq!(
        tasks
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum::<usize>(),
        1
    );
    let r = w.with_a(|v| v.scoped_access_request(id).unwrap());
    assert!(r.receipt.is_some());
    assert!(
        w.with_a(|v| v.exec_grants_for_agent(w.agent).unwrap())
            .is_empty()
    );
}

#[test]
fn changed_answer_key_mapping_or_revocation_invalidates_a_prepared_remote_proof() {
    use apassy::questions::access_request as access;
    for mutation in 0..3 {
        let w = world(true);
        let phone = w.iphone();
        w.with_a(|v| {
            v.set_env_binding(w.items[1], "API_TOKEN", "token").unwrap();
            v.set_agent_sees_all(w.agent, true).unwrap();
            let a = v
                .list_agents()
                .unwrap()
                .into_iter()
                .find(|a| a.id == w.agent)
                .unwrap();
            let id = apassy::broker::access_once::create(
                v,
                &a,
                w.items[1],
                "Synthetic rotation",
                w._root.path().to_str(),
                &access::Scope {
                    action: access::Action::Read,
                    hosts: vec!["api.example.test".into()],
                },
            )
            .result
            .unwrap()["request_id"]
                .as_u64()
                .unwrap();
            let r = v.scoped_access_request(id).unwrap();
            let mut answer =
                access::Answer::prepare(&r.card, &phone.uuid, access::Choice::AllowOnce, now())
                    .unwrap();
            answer.v = 2;
            answer.signature = encode_b64u(&phone.owner_signature(
                &answer.message(&r.card).unwrap(),
                apassy::questions::owner_approval_v2::Purpose::AccessAllow,
                answer.expires_at,
            ));
            let proof = apassy::broker::access_once::RemoteAccessAnswer::verify(
                v,
                id,
                answer,
                phone.client.device_id().unwrap(),
            )
            .unwrap();
            let old = v.trusted_device(&phone.uuid).unwrap().unwrap();
            match mutation {
                0 => {
                    let new = DeviceKey::generate().unwrap();
                    v.register_trusted_device(
                        &old.uuid,
                        &old.name,
                        old.kind,
                        &old.sign_key,
                        Some(new.public_key()),
                    )
                    .expect_err("an enrolled phone cannot replace its owner-confirmed key");
                    assert_eq!(v.trusted_device(&phone.uuid).unwrap().unwrap(), old);
                    proof
                        .commit(v)
                        .expect("refused key mutation preserves valid bound proof");
                    return;
                }
                1 => {
                    v.set_trusted_device_relay_id(
                        &old.uuid,
                        &w.team,
                        old.relay_devices[&w.team] + 1000,
                    )
                    .unwrap();
                }
                _ => {
                    v.remove_trusted_device_and_rotate(&old.uuid).unwrap();
                }
            }
            assert!(proof.commit(v).is_err());
            assert_eq!(v.access_status(w.agent, id).unwrap().permit, "unavailable");
            assert!(v.scoped_access_request(id).unwrap().receipt.is_none());
        });
    }
}

type SharedVault = Arc<Mutex<Option<Vault>>>;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn contract_key() -> QuestionKey {
    let mut bytes = [0u8; 32];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = at as u8;
    }
    QuestionKey::from_bytes(bytes)
}

fn answer_key() -> DeviceKey {
    DeviceKey::from_raw(
        &unhex(ANSWER_PRIVATE),
        &decode_b64u(ANSWER_PUBLIC).expect("public key"),
    )
    .expect("the answer key of the contract")
}

/// The run of section 7.1 of the contract, with items `ids`.
fn contract_run(id: u64, ids: [u64; 2], valid_answers: Vec<AnswerKind>) -> PendingRun {
    PendingRun {
        id,
        agent: "claude-code".to_owned(),
        command: vec!["npm".to_owned(), "run".to_owned(), "migrate".to_owned()],
        cwd: "/tmp/synthetic-shop".to_owned(),
        env_names: vec!["DATABASE_URL".to_owned(), "API_TOKEN".to_owned()],
        purpose: "Apply the new migration.".to_owned(),
        risk: "production credential: always asks the owner".to_owned(),
        user_request: "Deploy the new schema to staging.".to_owned(),
        request_source: "from the host hook".to_owned(),
        agent_request: "Run the migration.".to_owned(),
        remember: None,
        question: QuestionInfo {
            reason: Default::default(),
            flags: Vec::new(),
            id,
            item_ids: ids.to_vec(),
            project: Some(Project {
                key: "/tmp/synthetic-shop/.git".to_owned(),
                label: "synthetic-shop".to_owned(),
                root: PathBuf::from("/tmp/synthetic-shop"),
            }),
            action: ActionKind::Deploy,
            production: true,
            why: "A production credential goes to a deploy.".to_owned(),
            items: vec![
                QuestionItem {
                    item_id: ids[0],
                    name: "Shop database".to_owned(),
                    production: true,
                    unconfirmed: false,
                    always_ask: false,
                },
                QuestionItem {
                    item_id: ids[1],
                    name: "API token".to_owned(),
                    production: false,
                    unconfirmed: true,
                    always_ask: false,
                },
            ],
            valid_answers,
        },
    }
}

fn contract_answers() -> Vec<AnswerKind> {
    vec![
        AnswerKind::Once,
        AnswerKind::Production(ActionKind::Deploy),
        AnswerKind::CorrectEnvironment,
        AnswerKind::NeverForAgent,
        AnswerKind::AlwaysAskForAgent,
        AnswerKind::Disconnect,
    ]
}

// ---- The contract test vectors (section 20). ----

#[test]
fn the_contract_test_vectors_reproduce_exactly() {
    let key = contract_key();
    assert_eq!(key.key_id(), "630dcd2966c43366");
    let run = contract_run(123_456_789_012_345, [7, 9], contract_answers());
    let digest = question_digest_v2_hex(&run);
    assert_eq!(
        digest,
        "f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d"
    );
    let mut remembered = contract_run(123_456_789_012_345, [7, 9], vec![AnswerKind::Once]);
    remembered.remember = Some(apassy::broker::approvals::RememberOffer {
        pattern: "npm run migrate".to_owned(),
        approvals: 1,
        needed: 3,
    });
    remembered.question = QuestionInfo::default();
    assert_eq!(
        run_digest_hex(&remembered),
        "f9eaafb74648d988f9d086cd06f21f1f5f9a2429fa30e23ffa3a9d167dab4245"
    );
    assert_eq!(
        question_digest_v2_hex(&remembered),
        "0807a3e555dbde9f82b73ab8a6660911c1a28149eb1fe6382460166a798bf274"
    );

    // The card.
    let card = Card::from_run(QID, ASKER_UUID, "MacBook Pro", 1_790_000_000, &run);
    assert_eq!(card.v, 1);
    assert!(card.owner_prompt.is_none());
    assert_eq!(card.digest, digest);
    let plaintext = card.to_plaintext().expect("card");
    // Frozen v1 plaintext, also decoded by the TestFlight 0.5.10 iPhone core.
    const V1_FIXTURE: &str = r#"{"v":1,"qid":"oKGio6SlpqeoqaqrrK2urw","asker":{"device":"0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d","name":"MacBook Pro"},"created_at":1790000000,"run":{"id":"123456789012345","agent":"claude-code","command":["npm","run","migrate"],"cwd":"/tmp/synthetic-shop","env_names":["DATABASE_URL","API_TOKEN"],"purpose":"Apply the new migration.","risk":"production credential: always asks the owner","user_request":"Deploy the new schema to staging.","request_source":"from the host hook","agent_request":"Run the migration.","remember":null},"question":{"id":"123456789012345","item_ids":["7","9"],"items":[{"item_id":"7","name":"Shop database","production":true,"unconfirmed":false,"always_ask":false},{"item_id":"9","name":"API token","production":false,"unconfirmed":true,"always_ask":false}],"project":{"key":"/tmp/synthetic-shop/.git","label":"synthetic-shop"},"action":"deploy","production":true,"why":"A production credential goes to a deploy.","valid_answers":["once","production:deploy","correct_environment","never_for_agent","always_ask_for_agent","disconnect"]},"digest":"f3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d"}"#;
    assert_eq!(plaintext.as_slice(), V1_FIXTURE.as_bytes());
    assert_eq!(plaintext.len(), 1138);
    assert_eq!(
        hex(ring::digest::digest(&ring::digest::SHA256, &plaintext).as_ref()),
        "6b25b67d3570fe460fd30999abdd692269f46fd092f015846baafc2ba57c03dc"
    );
    let aad = card_aad(TEAM, QID, &key.key_id(), "member", 1_790_000_300);
    assert_eq!(
        hex(&aad),
        "6170617373792d7175657374696f6e2d7631006361726400745f376b326d357134783363006f4b47696f36536c7071656f71617172724b327572770036333064636432393636633433333636006d656d6265720031373930303030333030"
    );
    let card_nonce: [u8; 12] = std::array::from_fn(|at| at as u8);
    let sealed = Sealed::with_nonce(&key, &card_nonce, &aad, &plaintext);
    assert_eq!(sealed.nonce, "AAECAwQFBgcICQoL");
    let ciphertext = decode_b64u(&sealed.ciphertext).expect("b64u");
    assert_eq!(ciphertext.len(), 1154);
    assert_eq!(
        hex(ring::digest::digest(&ring::digest::SHA256, &ciphertext).as_ref()),
        "23bff23dc75b1d95e9e20a69e3b2fd622377422a0f781c749f0abec68c843d4f"
    );
    assert_eq!(
        hex(&ciphertext[ciphertext.len() - 16..]),
        "a64023ed808b856f3e612507ce64a66b"
    );
    assert_eq!(
        sealed.open(&key, &aad).expect("opens").as_slice(),
        plaintext.as_slice()
    );
    let parsed = Card::parse(&plaintext).expect("parse");
    assert_eq!(parsed, card);
    assert_eq!(parsed.to_run().expect("run"), {
        let mut back = run.clone();
        back.question.project.as_mut().unwrap().root = PathBuf::from(&run.cwd);
        back
    });
    // The card does not open with another routing bit, expiry, qid, team, key, or part.
    for other in [
        card_aad(TEAM, QID, &key.key_id(), "approvers", 1_790_000_300),
        card_aad(TEAM, QID, &key.key_id(), "member", 1_790_000_301),
        card_aad(
            TEAM,
            "oKGio6SlpqeoqaqrrK2urA",
            &key.key_id(),
            "member",
            1_790_000_300,
        ),
        card_aad("t_0000000000", QID, &key.key_id(), "member", 1_790_000_300),
        card_aad(TEAM, QID, "0000000000000000", "member", 1_790_000_300),
        answer_aad(TEAM, QID, &key.key_id(), 3),
        settle_aad(TEAM, QID, &key.key_id()),
    ] {
        assert!(sealed.open(&key, &other).is_none());
    }

    // The answer.
    let choice = Choice::AllowProduction {
        action: ActionKind::Deploy,
        project_key: "/tmp/synthetic-shop/.git".to_owned(),
    };
    let text = answer_string(PHONE_UUID, TEAM, QID, &choice, &digest, 1_790_000_030).expect("text");
    assert_eq!(
        text,
        "apassy-question-answer-v1\n6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b\nt_7k2m5q4x3c\noKGio6SlpqeoqaqrrK2urw\nallow_production:deploy:/tmp/synthetic-shop/.git\nf3b3231d5e65efa3edf428f34bb446d0b6d81ac964256e973c2ebf1d517f267d\n1790000030"
    );
    assert_eq!(
        hex(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref()),
        "92988898270a1b99cbe4550c67ba69f8a5d3c872bc9f9b41341cb19d2eaab270"
    );
    let signature_b64u = "MEQCIGMC9y1cqvAp-20KSFEKld0OxGzAAChwzuk1koc-mdXRAiAU9SNPzZkCVoP16J25cR9fHwzNI7JcENt9p-SIAsvETA";
    let signature = decode_b64u(signature_b64u).expect("signature");
    let public = decode_b64u(ANSWER_PUBLIC).expect("public");
    let verifies = |message: &[u8], signature: &[u8], key: &[u8]| {
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, key)
            .verify(message, signature)
            .is_ok()
    };
    assert!(verifies(text.as_bytes(), &signature, &public));
    let mut changed = text.clone().into_bytes();
    changed[30] ^= 1;
    assert!(!verifies(&changed, &signature, &public));
    let fresh = answer_key().sign(text.as_bytes()).expect("sign");
    assert_ne!(fresh, signature, "a new signature differs");
    assert!(verifies(text.as_bytes(), &fresh, &public));
    // The companion request key of companion-v1 is another key.
    let other = DeviceKey::generate().expect("key");
    assert!(!verifies(text.as_bytes(), &signature, other.public_key()));

    let body = AnswerBody::new(QID, PHONE_UUID, &choice, &digest, 1_790_000_030, &signature);
    let answer = body.to_plaintext().expect("answer");
    assert_eq!(
        String::from_utf8(answer.to_vec()).unwrap(),
        format!(
            r#"{{"v":1,"qid":"{QID}","by":"{PHONE_UUID}","kind":"allow_production","action":"deploy","project_key":"/tmp/synthetic-shop/.git","digest":"{digest}","time":1790000030,"signature":"{signature_b64u}"}}"#
        )
    );
    assert_eq!(answer.len(), 370);
    let aad = answer_aad(TEAM, QID, &key.key_id(), 3);
    assert_eq!(
        hex(&aad),
        "6170617373792d7175657374696f6e2d763100616e7377657200745f376b326d357134783363006f4b47696f36536c7071656f71617172724b3275727700363330646364323936366334333336360033"
    );
    let answer_nonce: [u8; 12] = std::array::from_fn(|at| 0x10 + at as u8);
    let sealed = Sealed::with_nonce(&key, &answer_nonce, &aad, &answer);
    assert_eq!(sealed.nonce, "EBESExQVFhcYGRob");
    assert_eq!(
        hex(&decode_b64u(&sealed.ciphertext).unwrap()),
        "25e833253c28ea4b6aaf5741e389da3e3d0f9a1fd7aea605e7fcc66c9dced1adcefff20efba899be0cb7c1ceb3cb32bf206d626c9953465defbab3b89e8d1ff8327cf7ec21c7ec2787484140c0b291f117db2557de3967a5f61be0d5bcf26128d2d20e2eda7de6910266abba48c80fb399588f148fb234ca61707674c2ca04549304e6b80a7a418b40b0a3e798143e954cf74dafda3441b8e0a99ded218ce4f533dcfdffac93b4114b8dd6b5a4bffeb094da742ad1e5e6a8821c796b3c594c23683028ef1c55d1b464cce313780013a5fecc377db92cc3bfcd5469686e75b04a01e226f674b06b3e519ad72f975b5aee88e3e4a8c5e8d3edca1a4b57c3d1627e17b8a7630579bf1b458e7660749530e2b713d036f4b7b363d0935a5b115481975d54a9351cda0cba86e3d202a94a984f4dd2bedf7d690c38ed4a3c058e95c8456e92c408d061d0062ede9e7299e4a0e157b9fc13d09fd25e76bfa0b456b99d17885a8f5d6583b02cbe06327ca1eb93ab08de920c3f69fd1aa8d635952bfa3b561c30"
    );
    assert_eq!(AnswerBody::parse(&answer), Some(body.clone()));
    assert_eq!(Choice::from_body(&body), Some(choice.clone()));
    assert!(
        sealed
            .open(&key, &answer_aad(TEAM, QID, &key.key_id(), 2))
            .is_none(),
        "the answer does not open with the device id 2"
    );

    // The settle.
    let settle = SettleBody {
        v: 1,
        qid: QID.to_owned(),
        outcome: "approved".to_owned(),
        answered_by: Some(PHONE_UUID.to_owned()),
        device_name: Some("Test iPhone".to_owned()),
        device_kind: Some("iphone".to_owned()),
        kind: Some("allow_production".to_owned()),
        at: 1_790_000_031,
        replaced_by: None,
    };
    let plaintext = settle.to_plaintext().expect("settle");
    assert_eq!(plaintext.len(), 205);
    let aad = settle_aad(TEAM, QID, &key.key_id());
    assert_eq!(
        hex(&aad),
        "6170617373792d7175657374696f6e2d763100736574746c6500745f376b326d357134783363006f4b47696f36536c7071656f71617172724b327572770036333064636432393636633433333636"
    );
    let settle_nonce: [u8; 12] = std::array::from_fn(|at| 0x20 + at as u8);
    let sealed = Sealed::with_nonce(&key, &settle_nonce, &aad, &plaintext);
    assert_eq!(sealed.nonce, "ICEiIyQlJicoKSor");
    assert_eq!(
        hex(&decode_b64u(&sealed.ciphertext).unwrap()),
        "08c5fe5e2bded018eaacc9ea731de0f33c0711044305ef3ce38e4cc5cdc9a95931c2f021ee37f50891bb8e780d94417ae76d1515fc3c76f7ca24e0c3472df717faea79cbe8b60ad589fe1467835b1e42cf7dad045cca0dc97bf303a57429ee4bc00a4175fd49e86be86a99b517e0fba583d6af00b7fc7d6a983f524c793c91a2f1a27695d2a61fb5a3dfb82ba1b0cc87f5cb65f8b240c5048e9db9946699d9cf33b2e300c919917c85e02c39b7da8a4cbd1d46065030eb6a8df582bea0f277bfec618de93fe7d74fd233a2f8646fb5f066a9390178f5251b3cc003cfec"
    );
    assert_eq!(SettleBody::parse(&plaintext), Some(settle));
    assert!(
        sealed
            .open(
                &key,
                &card_aad(TEAM, QID, &key.key_id(), "member", 1_790_000_300)
            )
            .is_none(),
        "the settle does not open as a card"
    );
}

/// Section 20.5: the asker accepts the answer of the vector from 1790000030 to
/// 1790000090 and refuses it after, with another digest, with a choice that the question
/// does not offer, and from a device whose answer key is another key.
#[test]
fn the_asker_takes_the_vector_answer_only_in_its_window() {
    let run = contract_run(123_456_789_012_345, [7, 9], contract_answers());
    let digest = question_digest_v2_hex(&run);
    let choice = Choice::AllowProduction {
        action: ActionKind::Deploy,
        project_key: "/tmp/synthetic-shop/.git".to_owned(),
    };
    let signature = decode_b64u(
        "MEQCIGMC9y1cqvAp-20KSFEKld0OxGzAAChwzuk1koc-mdXRAiAU9SNPzZkCVoP16J25cR9fHwzNI7JcENt9p-SIAsvETA",
    )
    .unwrap();
    let phone = TrustedDevice {
        uuid: PHONE_UUID.to_owned(),
        name: "Test iPhone".to_owned(),
        kind: TrustedDeviceKind::Iphone,
        relay_devices: [(TEAM.to_owned(), 3)].into(),
        sign_key: DeviceKey::generate().unwrap().public_key().to_vec(),
        answer_key: Some(decode_b64u(ANSWER_PUBLIC).unwrap()),
        created_at: 1,
        updated_at: 1,
        updated_by: String::new(),
    };
    assert!(choice.valid_for(&run.question));
    for clock in [1_790_000_030, 1_790_000_060, 1_790_000_090] {
        assert_eq!(
            verify_remote_answer(
                &phone,
                TEAM,
                QID,
                &choice,
                &digest,
                1_790_000_030,
                &signature,
                clock
            ),
            Err(apassy::broker::approvals::OwnerAuthError::RemoteRejected),
            "historical P256 grant has no current enrollment at {clock}"
        );
    }
    let check = |device: &TrustedDevice, choice: &Choice, digest: &str, clock| {
        verify_remote_answer(
            device,
            TEAM,
            QID,
            choice,
            digest,
            1_790_000_030,
            &signature,
            clock,
        )
    };
    assert_eq!(
        check(&phone, &choice, &digest, 1_790_000_091),
        Err(apassy::broker::approvals::OwnerAuthError::RemoteStale)
    );
    // The run changed: another digest.
    let mut changed = run.clone();
    changed.question.why = "Another reason.".to_owned();
    let other_digest = question_digest_v2_hex(&changed);
    assert_ne!(other_digest, digest, "changed");
    assert!(check(&phone, &choice, &other_digest, 1_790_000_030).is_err());
    // Not in valid_answers.
    let in_project = Choice::ApproveInProject {
        action: ActionKind::Deploy,
        project_key: "/tmp/synthetic-shop/.git".to_owned(),
    };
    assert!(!in_project.valid_for(&run.question));
    assert!(check(&phone, &in_project, &digest, 1_790_000_030).is_err());
    // Another answer key, or the relay key of the iPhone for an approval.
    let other = TrustedDevice {
        answer_key: Some(DeviceKey::generate().unwrap().public_key().to_vec()),
        ..phone.clone()
    };
    assert!(check(&other, &choice, &digest, 1_790_000_030).is_err());
    let swapped = TrustedDevice {
        sign_key: decode_b64u(ANSWER_PUBLIC).unwrap(),
        answer_key: Some(other.answer_key.clone().unwrap()),
        ..phone
    };
    assert!(
        check(&swapped, &choice, &digest, 1_790_000_030).is_err(),
        "a signature by the other key of the device is invalid"
    );
}

// ---- Two Macs and an iPhone with the fake relay. ----

struct Mac {
    data: PathBuf,
    vault_path: PathBuf,
    sync: RelaySync,
}

fn mac(root: &TempDir, name: &str, url: &str) -> Mac {
    let data = root.path().join(name).join("Apassy");
    fs::create_dir_all(&data).expect("data dir");
    let vault_path = data.join("vault.db");
    Mac {
        sync: RelaySync::new(RelayConfig::in_data_dir(&data, &vault_path, url, "vault")),
        data,
        vault_path,
    }
}

fn secret_item(title: &str, token: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".to_owned(),
            value: SecretValue::new(token.to_owned()),
            secret: true,
        }],
    }
}

struct World {
    _root: TempDir,
    relay: FakeRelay,
    a: Mac,
    b: Mac,
    shared_a: SharedVault,
    shared_b: SharedVault,
    queue: Arc<ApprovalQueue>,
    worker: QuestionsWorker,
    team: String,
    agent: u64,
    items: [u64; 2],
    setup_question_count: usize,
}

/// The production cadences with the 2 s floors of the lister, the reader, and the access
/// transport shortened: the tests wait for each cycle.
fn fast_polls() -> QuestionsConfig {
    QuestionsConfig {
        short_poll_every: Duration::from_millis(50),
        access_every: Duration::from_millis(100),
        ..QuestionsConfig::default()
    }
}

/// Mac A with the vault on the relay and Mac B that adopted it; with `enable`, both turn
/// the questions on and sync, so each has the question key and the row of the other.
/// Mac A runs its questions waiter.
fn world(enable: bool) -> World {
    let root = TempDir::new().expect("temp dir");
    let relay = FakeRelay::start();
    let a = mac(&root, "a", &relay.url);
    let b = mac(&root, "b", &relay.url);
    let mut vault_a = Vault::create(&a.vault_path, PASS).expect("create");
    vault_a.unlock(PASS).expect("unlock");
    let shop = vault_a
        .add(secret_item("Shop database", SHOP_SECRET))
        .expect("add")
        .id;
    let api = vault_a
        .add(secret_item("API token", API_SECRET))
        .expect("add")
        .id;
    let agent = vault_a.register_agent("claude-code").expect("agent").0.id;
    let report = standalone_sync::create_team(
        &a.sync,
        &mut vault_a,
        PASS,
        "Personal",
        &relay.team_code(),
        "Synthetic MacBook",
    )
    .expect("create team");
    let team = report.link.team_id.clone();
    let code = a.sync.create_link(&vault_a).expect("link");
    let channel = PairingChannel::generate(&code.link).unwrap();
    let pending = PendingJoin::request_standalone_with_key(
        &channel.link(&code.link),
        "",
        "Synthetic Mac mini",
        DeviceKey::generate().unwrap(),
        Arc::new(apassy::sync::standalone_authority::SigningKey::generate().unwrap()),
    )
    .expect("request");
    let links = a.sync.pending_links(&vault_a, Some(&code)).expect("links");
    let action = apassy::broker::approvals::OwnerAction::ConfirmSyncDevice {
        link_id: links[0].id,
        device_name: links[0].device_name.clone(),
        public_key: links[0].public_key.clone(),
        approval_enrollment_digest: links[0].enrollment_digest(),
    };
    standalone_sync::with_owner(&mut vault_a, PASS, action, |shared, proof| {
        let held = shared.lock().unwrap();
        let vault = held.as_ref().unwrap();
        a.sync
            .confirm_standalone_link(vault.into(), &links[0], &channel, proof, &vault.epoch())
            .expect("confirm");
    });
    let joined = pending.poll().expect("poll").expect("confirmed");
    // Strict enrollment transports its independently checked root/head over the
    // opaque Questions carrier. Account for these exact setup records separately
    // from the user decisions each test is about; retain their real relay capacity.
    let setup_records = QuestionsClient::from_member(joined.member())
        .list(0, Duration::ZERO)
        .unwrap()
        .questions;
    assert_eq!(setup_records.len(), 1, "one bounded root/head capsule");
    assert!(
        setup_records
            .iter()
            .all(|record| record.key_id == STANDALONE_HANDOFF_KEY_ID && record.state == "open")
    );
    let setup_question_count = setup_records.len();
    assert_eq!(relay.questions_posted(), setup_question_count);
    let download = joined.download(&b.data.join("sync")).expect("download");
    let (mut vault_b, _) = b.sync.adopt(&joined, &download, PASS).expect("adopt");
    vault_b.unlock(PASS).expect("unlock");
    if enable {
        enable_questions(&mut vault_a, "Synthetic MacBook").expect("on for A");
        a.sync.sync(&mut vault_a).expect("push A");
        b.sync.sync(&mut vault_b).expect("pull on B");
        enable_questions(&mut vault_b, "Synthetic Mac mini").expect("on for B");
        b.sync.sync(&mut vault_b).expect("push B");
        a.sync.sync(&mut vault_a).expect("pull on A");
        assert_eq!(vault_a.trusted_devices().unwrap().len(), 2);
        assert_eq!(vault_b.trusted_devices().unwrap().len(), 2);
        assert_eq!(
            vault_a.question_key().unwrap().unwrap().key_id(),
            vault_b.question_key().unwrap().unwrap().key_id(),
            "one key through the sync"
        );
    }
    let shared_a: SharedVault = Arc::new(Mutex::new(Some(vault_a)));
    let shared_b: SharedVault = Arc::new(Mutex::new(Some(vault_b)));
    let queue = Arc::new(ApprovalQueue::new());
    let worker = QuestionsWorker::start(
        Arc::clone(&queue),
        Arc::clone(&shared_a),
        OwnerGate::new(Arc::clone(&shared_a), None),
        QuestionsConfig {
            question_wait: Duration::from_secs(300),
            tick: Duration::from_millis(50),
            device_name: "Synthetic MacBook".to_owned(),
            ..fast_polls()
        },
    );
    World {
        _root: root,
        relay,
        a,
        b,
        shared_a,
        shared_b,
        queue,
        worker,
        team,
        agent,
        items: [shop, api],
        setup_question_count,
    }
}

impl World {
    /// User questions posted after the independently verified enrollment capsule.
    fn questions_posted(&self) -> usize {
        self.relay
            .questions_posted()
            .checked_sub(self.setup_question_count)
            .unwrap()
    }

    fn run(&self, valid_answers: Vec<AnswerKind>) -> PendingRun {
        contract_run(0, self.items, valid_answers)
    }

    /// A run of agent `claude-code` waits on Mac A for `timeout`.
    fn ask(
        &self,
        run: PendingRun,
        timeout: Duration,
    ) -> JoinHandle<Result<Settled, QuestionRefusal>> {
        let epoch = self.shared_a.lock().unwrap().as_ref().unwrap().epoch();
        let queue = Arc::clone(&self.queue);
        let agent = self.agent;
        std::thread::spawn(move || {
            queue.wait_for_question(run, agent, epoch, [0; 32], timeout, || true)
        })
    }

    fn with_a<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> T {
        f(self.shared_a.lock().unwrap().as_mut().unwrap())
    }

    fn with_b<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> T {
        f(self.shared_b.lock().unwrap().as_mut().unwrap())
    }

    /// Mac B as an answering device.
    fn mac_b(&self) -> Answerer {
        self.with_b(|vault| {
            let membership = questions_membership(vault).unwrap().expect("membership");
            let me = vault
                .trusted_devices()
                .unwrap()
                .into_iter()
                .find(|device| device.sign_key == membership.public_key)
                .expect("B is registered");
            Answerer {
                pq: None,
                enrollment: None,
                client: QuestionsClient::from_membership(&membership).expect("client"),
                keys: vec![vault.question_key().unwrap().unwrap()],
                devices: vault.trusted_devices().unwrap(),
                uuid: me.uuid,
                team: membership.team_id,
            }
        })
    }

    /// An iPhone that joins the team with a link, registered in vault A as if its own
    /// row came through the sync: its relay key signs the stricter answers, the answer key
    /// of the contract the approving ones.
    fn iphone(&self) -> Answerer {
        self.iphone_named(PHONE_UUID, "Test iPhone")
    }

    fn iphone_named(&self, _uuid: &str, name: &str) -> Answerer {
        let relay_key = DeviceKey::generate().unwrap();
        let answer = answer_key();
        let link_name =
            apassy::questions::device_link::link_device_name(name, answer.public_key()).unwrap();
        let client = self.with_a(|vault| {
            QuestionsClient::from_membership(&questions_membership(vault).unwrap().unwrap())
                .unwrap()
        });
        let code = client.create_link().unwrap();
        let channel = apassy::relay::pairing::PairingChannel::generate(&code.link).unwrap();
        let qr = channel.link(&code.link);
        let pq = approval_fixture::ApprovalKey::new();
        let capsule = pq.capsule(&channel, &self.team, relay_key.public_key(), &link_name);
        let pending =
            PendingJoin::request_via_enrolled(&qr, "", &link_name, relay_key, None, &capsule)
                .unwrap();
        let links = client.pending_links(Some(&code)).unwrap();
        let added = client.confirm_link(&links[0]).unwrap();
        let joined = pending.poll().unwrap().unwrap();
        let row = self
            .with_a(|vault| approval_fixture::register(vault, PASS, &channel, &links[0], added.id));
        let uuid = row.uuid;
        let enrollment =
            self.with_a(|vault| vault.owner_approval_enrollment(&uuid).unwrap().unwrap());
        let (keys, devices) = self.with_a(|vault| {
            (
                vec![vault.question_key().unwrap().unwrap()],
                vault.trusted_devices().unwrap(),
            )
        });
        Answerer {
            pq: Some(pq),
            enrollment: Some(enrollment),
            // The device of the join, with its key in memory (`JoinedDevice::member`).
            client: QuestionsClient::from_member(joined.member()),
            keys,
            devices,
            uuid,
            team: self.team.clone(),
        }
    }

    /// The Activity lines of the answers that did not count, newest first.
    fn refused_lines(&self) -> Vec<String> {
        self.with_a(|vault| {
            vault
                .recent_activity(100)
                .unwrap()
                .into_iter()
                .filter(|row| row.operation == ACTIVITY_OPERATION)
                .map(|row| row.reason)
                .collect()
        })
    }

    /// The view of the waiter once `count` answers took effect.
    fn wait_answered(&self, count: usize) -> apassy::questions::QuestionsView {
        let start = Instant::now();
        loop {
            let view = self.worker.view();
            if view.answered.len() >= count {
                return view;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "{view:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_refused(&self, count: usize) -> Vec<String> {
        let start = Instant::now();
        loop {
            let lines = self.refused_lines();
            if lines.len() >= count {
                return lines;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{count} lines, got {lines:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Mac B proves the owner for an approving answer: the passphrase in a test, Touch ID
    /// in the app.
    fn proof_b(
        &self,
        opened: &OpenedQuestion,
        choice: &Choice,
    ) -> (apassy::broker::approvals::OwnerProof, [u8; 32]) {
        let action = remote_owner_action(opened, choice).expect("approving");
        let gate = OwnerGate::new(Arc::clone(&self.shared_b), None);
        let proof = gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .expect("owner check on B");
        let epoch = self.with_b(|vault| vault.epoch());
        (proof, epoch)
    }
}

struct Answerer {
    pq: Option<approval_fixture::ApprovalKey>,
    enrollment: Option<apassy::vault::OwnerApprovalEnrollment>,
    client: QuestionsClient,
    keys: Vec<QuestionKey>,
    devices: Vec<TrustedDevice>,
    uuid: String,
    team: String,
}

impl Answerer {
    /// The next open question that is not in `seen`, opened and checked.
    fn next(&self, seen: &[String]) -> OpenedQuestion {
        let start = Instant::now();
        loop {
            let list = self.client.list(0, Duration::from_secs(2)).expect("list");
            if let Some(record) = list.questions.iter().find(|record| {
                record.state == "open"
                    && record.key_id != STANDALONE_HANDOFF_KEY_ID
                    && !seen.contains(&record.qid)
            }) {
                return open_question(record, &self.team, &self.keys, &self.devices, now())
                    .expect("the card opens");
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "no question came"
            );
        }
    }

    /// Seal and post an answer with what the caller chose: the digest, the team in the
    /// signed text and in the AAD, and the signature.
    #[allow(clippy::too_many_arguments)]
    fn raw(
        &self,
        opened: &OpenedQuestion,
        choice: &Choice,
        digest: &str,
        signed_team: &str,
        sealed_team: &str,
        time: u64,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Result<apassy::questions::AnswerReceipt, QuestionsError> {
        let qid = &opened.record.qid;
        let text = answer_string(&self.uuid, signed_team, qid, choice, digest, time).unwrap();
        let signature = sign(text.as_bytes());
        let body = AnswerBody::new(qid, &self.uuid, choice, digest, time, &signature);
        let key = &self.keys[0];
        let device_id = self.client.device_id().expect("device id");
        let sealed = Sealed::new(
            key,
            &answer_aad(sealed_team, qid, &key.key_id(), device_id),
            &body.to_plaintext().unwrap(),
        )
        .unwrap();
        self.client.post_answer(qid, &sealed)
    }

    fn owner_signature(
        &self,
        message: &[u8],
        purpose: apassy::questions::owner_approval_v2::Purpose,
        expires: u64,
    ) -> Vec<u8> {
        self.pq.as_ref().expect("enrolled phone key").proof(
            self.enrollment.as_ref().unwrap(),
            apassy::questions::owner_approval_v2::Role::Phone,
            purpose,
            message,
            expires,
        )
    }
    fn question_signature(&self, message: &[u8]) -> Vec<u8> {
        let time = std::str::from_utf8(message)
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        self.owner_signature(
            message,
            apassy::questions::owner_approval_v2::Purpose::Question,
            time.saturating_add(61),
        )
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.client.sign(message).expect("sign")
    }
}

fn settled(handle: JoinHandle<Result<Settled, QuestionRefusal>>) -> Settled {
    handle
        .join()
        .expect("join")
        .expect("the call got the answer")
}

#[test]
fn questions_through_the_relay_are_off_by_default() {
    let world = world(false);
    world.with_a(|vault| {
        assert!(questions_membership(vault).unwrap().is_none());
        assert_eq!(
            questions_availability(vault).unwrap(),
            QuestionsAvailability::CanTurnOn {
                team_id: world.team.clone()
            }
        );
        assert!(vault.question_key().unwrap().is_none());
        assert!(vault.trusted_devices().unwrap().is_empty());
    });
    let waiting = world.ask(world.run(vec![AnswerKind::Once]), Duration::from_secs(1));
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::TimedOut);
    assert_eq!(world.questions_posted(), 0, "nothing went to the relay");
    assert!(!world.worker.view().on);
    world.with_a(|vault| assert!(vault.question_key().unwrap().is_none()));
}

/// Mac A asks, Mac B answers "Allow once" after its owner check, and the run goes on with
/// a remote check. B reads the settle; a replay is refused by the relay, and the same
/// envelope in a new question does not open and is logged. Then an iPhone signs an
/// approval with its answer key (the same approval signed with its relay key does not
/// count), and the relay never gets a command, a credential name, a variable, or a
/// secret value: every JSON body of the whole round trip, sync included, is free of them.
#[test]
fn two_macs_round_trip() {
    let world = world(true);
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let b = world.mac_b();
    let opened = b.next(&[]);
    assert_eq!(opened.card.asker.name, "Synthetic MacBook");
    assert_eq!(opened.card.run.agent, "claude-code");
    assert_eq!(opened.record.to, "member");
    let choice = Choice::ApproveOnce;
    // Without the owner check the Mac sends no approving answer.
    let epoch = world.with_b(|vault| vault.epoch());
    assert_eq!(
        answer_from_mac(
            &b.client,
            &opened,
            &b.uuid,
            choice.clone(),
            now(),
            &b.keys,
            None,
            &epoch
        )
        .unwrap_err(),
        AnswerError::NeedsOwnerCheck
    );
    let (proof, epoch) = world.proof_b(&opened, &choice);
    let (prepared, signature) = world.with_b(|vault| {
        apassy::questions::mac_run_proof::prepare_mac_run(
            vault,
            &b.client,
            &opened,
            &b.uuid,
            choice.clone(),
            now(),
            Some(proof),
            &epoch,
        )
        .expect("protected Mac writer proof")
    });
    send_answer(&b.client, &opened, &prepared, &signature, &b.keys).expect("sent");
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::Approved);
    assert_eq!(ended.method, Some(CheckMethod::Remote));

    // The settle says who answered.
    let start = Instant::now();
    let record = loop {
        let list = b.client.list(0, Duration::ZERO).unwrap();
        if let Some(record) = list
            .questions
            .into_iter()
            .find(|record| record.qid == opened.record.qid && record.state == "settled")
        {
            break record;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "no settle");
        std::thread::sleep(Duration::from_millis(50));
    };
    let settle = open_settle(&record, &b.team, &b.keys).expect("settle opens");
    assert_eq!(settle.outcome, "approved");
    assert_eq!(settle.answered_by.as_deref(), Some(b.uuid.as_str()));
    assert_eq!(settle.device_name.as_deref(), Some("Synthetic Mac mini"));
    assert_eq!(settle.device_kind.as_deref(), Some("mac"));
    assert_eq!(settle.kind.as_deref(), Some("approve_once"));
    let view = world.wait_answered(1);
    assert_eq!(
        view.answered.last().unwrap().line(),
        "Answered on Synthetic Mac mini"
    );

    // A late answer: "Already answered".
    let late = prepare_answer(&opened, &b.uuid, Choice::Deny, now()).unwrap();
    let signature = b.sign(late.text.as_bytes());
    assert_eq!(
        send_answer(&b.client, &opened, &late, &signature, &b.keys).unwrap_err(),
        AnswerError::AlreadyAnswered
    );

    // The same answer envelope replayed into a new question does not open there.
    let replay_text = answer_string(
        &b.uuid,
        &b.team,
        &opened.record.qid,
        &choice,
        &opened.card.digest,
        now(),
    )
    .unwrap();
    let replay_body = AnswerBody::new(
        &opened.record.qid,
        &b.uuid,
        &choice,
        &opened.card.digest,
        now(),
        &b.sign(replay_text.as_bytes()),
    );
    let replay = Sealed::new(
        &b.keys[0],
        &answer_aad(
            &b.team,
            &opened.record.qid,
            &b.keys[0].key_id(),
            b.client.device_id().unwrap(),
        ),
        &replay_body.to_plaintext().unwrap(),
    )
    .unwrap();
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let second = b.next(std::slice::from_ref(&opened.record.qid));
    b.client
        .post_answer(&second.record.qid, &replay)
        .expect("the relay takes it");
    let lines = world.wait_refused(1);
    assert!(
        lines[0].starts_with("An answer from device ") && lines[0].contains("could not be read"),
        "{lines:?}"
    );
    // The question still waits; a deny ends it.
    let deny = prepare_answer(&second, &b.uuid, Choice::Deny, now()).unwrap();
    send_answer(
        &b.client,
        &second,
        &deny,
        &b.sign(deny.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);
    // Two answers took effect: B's approval and B's deny.
    world.wait_answered(2);

    // An iPhone approves with its answer key; the same approval signed with its relay
    // key does not count.
    let phone = world.iphone();
    // The questions above may still be open on the relay until their settle is there.
    let mut seen = vec![opened.record.qid.clone(), second.record.qid.clone()];
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let opened = phone.next(&seen);
    let choice = Choice::AllowProduction {
        action: ActionKind::Deploy,
        project_key: "/tmp/synthetic-shop/.git".to_owned(),
    };
    // The relay key of the iPhone is not its answer key.
    let wrong = prepare_answer(&opened, &phone.uuid, choice.clone(), now()).unwrap();
    send_answer(
        &phone.client,
        &opened,
        &wrong,
        &phone.sign(wrong.text.as_bytes()),
        &phone.keys,
    )
    .expect("the relay takes it");
    // Activity is newest first; the replay above is the first refused line.
    let lines = world.wait_refused(2);
    assert_eq!(
        lines[0], "An answer from Test iPhone did not count: its signature does not verify.",
        "{lines:?}"
    );
    let good = prepare_answer(&opened, &phone.uuid, choice, now()).unwrap();
    let signature = phone.question_signature(good.text.as_bytes());
    send_answer(&phone.client, &opened, &good, &signature, &phone.keys).expect("sent");
    let ended = settled(waiting);
    assert_eq!(
        ended.outcome,
        ApprovalOutcome::Approved,
        "the answer-key approval of the iPhone"
    );
    assert_eq!(ended.method, Some(CheckMethod::Remote));
    let answer = ended.answer.expect("a production allowance to remember");
    assert!(answer.production);
    assert_eq!(answer.action, ActionKind::Deploy);
    let view = world.wait_answered(3);
    let last = view.answered.last().expect("answered");
    assert_eq!(last.device_name, "Test iPhone");
    assert_eq!(last.device_kind, TrustedDeviceKind::Iphone);
    assert_eq!(last.kind, "allow_production");

    // No request body holds a command, an item name, or a secret: a correction and an
    // answer from each device, then every JSON body of the whole round trip.
    seen.push(opened.record.qid.clone());
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let opened = b.next(&seen);
    let correct = prepare_answer(
        &opened,
        &b.uuid,
        Choice::CorrectEnvironment {
            item_id: world.items[1],
            environment: RemoteEnvironment::Production,
        },
        now(),
    )
    .unwrap();
    send_answer(
        &b.client,
        &opened,
        &correct,
        &b.sign(correct.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    let opened_phone = phone.next(&seen);
    let approve = prepare_answer(&opened_phone, &phone.uuid, Choice::ApproveOnce, now()).unwrap();
    let signature = phone.question_signature(approve.text.as_bytes());
    send_answer(
        &phone.client,
        &opened_phone,
        &approve,
        &signature,
        &phone.keys,
    )
    .unwrap();
    assert_eq!(
        settled(waiting).outcome,
        ApprovalOutcome::Approved,
        "the approval after a correction"
    );
    let bodies: Vec<String> = world
        .relay
        .request_bodies()
        .into_iter()
        .filter(|body| body.starts_with('{'))
        .collect();
    assert!(
        bodies.iter().any(|body| body.contains("\"ciphertext\"")),
        "the questions went through the relay"
    );
    let forbidden = [
        "npm",
        "migrate",
        "synthetic-shop",
        "Shop database",
        "API token",
        "DATABASE_URL",
        "API_TOKEN",
        "claude-code",
        "production credential",
        SHOP_SECRET,
        API_SECRET,
        "SYNTH-",
    ];
    for body in &bodies {
        // A random nonce, key, or signature can hold a short word such as "npm" by
        // chance. The words are looked for in the body without those values.
        let plain = without_random_values(body);
        for word in forbidden {
            assert!(!plain.contains(word), "{word} in {body}");
        }
        // Nor the secret values as b64u.
        for word in [SHOP_SECRET, API_SECRET] {
            assert!(
                !body.contains(&encode_b64u(word.as_bytes())),
                "{word} in {body}"
            );
        }
    }
    let keys: BTreeSet<String> = bodies
        .iter()
        .filter_map(|body| serde_json::from_str::<serde_json::Value>(body).ok())
        .filter_map(|value| {
            value
                .as_object()
                .map(|map| map.keys().cloned().collect::<Vec<_>>())
        })
        .flatten()
        .collect();
    assert!(keys.contains("ciphertext") && keys.contains("key_id"));
}

/// An invalid signature, an answer that the question does not offer, a stale digest,
/// another team, and an old answer are refused, each with an Activity line without
/// values; a valid stricter answer then ends the question. A device has at most 3
/// answers to a question on the relay, so three devices answer. In a second question, a
/// changed comment and a current kind that the question does not offer do not settle.
#[test]
fn invalid_answers_are_refused_and_logged() {
    let world = world(true);
    let phone = world.iphone();
    let other = world.iphone_named("2a7d9c41-8e3b-4f6a-9d2c-1b0e5f4a3c2d", "Old iPhone");
    let waiting = world.ask(
        world.run(vec![AnswerKind::Once, AnswerKind::NeverForAgent]),
        Duration::from_secs(60),
    );
    let b = world.mac_b();
    let opened = b.next(&[]);
    let digest = opened.card.digest.clone();
    let deny = Choice::Deny;
    // 1. A signature that does not verify.
    b.raw(&opened, &deny, &digest, &b.team, &b.team, now(), |_| {
        vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]
    })
    .unwrap();
    world.wait_refused(1);
    // 2. Not offered: the question has no "Allow production".
    let production = Choice::AllowProduction {
        action: ActionKind::Deploy,
        project_key: "/tmp/synthetic-shop/.git".to_owned(),
    };
    assert_eq!(
        prepare_answer(&opened, &b.uuid, production.clone(), now()).unwrap_err(),
        AnswerError::NotOffered
    );
    b.raw(
        &opened,
        &production,
        &digest,
        &b.team,
        &b.team,
        now(),
        |m| b.sign(m),
    )
    .unwrap();
    world.wait_refused(2);
    // 3. A stale digest: the request changed.
    let stale = "0".repeat(64);
    b.raw(&opened, &deny, &stale, &b.team, &b.team, now(), |m| {
        b.sign(m)
    })
    .unwrap();
    world.wait_refused(3);
    // A fourth answer of the same device: the relay refuses it.
    assert_eq!(
        b.raw(&opened, &deny, &digest, &b.team, &b.team, now(), |m| b
            .sign(m))
            .unwrap_err()
            .code(),
        Some("too_many_answers")
    );
    // 4. Another team: in the AAD, then in the signed text.
    let opened_phone = phone.next(&[]);
    phone
        .raw(
            &opened_phone,
            &deny,
            &digest,
            &b.team,
            "t_0000000000",
            now(),
            |m| phone.sign(m),
        )
        .unwrap();
    world.wait_refused(4);
    phone
        .raw(
            &opened_phone,
            &deny,
            &digest,
            "t_0000000000",
            &b.team,
            now(),
            |m| phone.sign(m),
        )
        .unwrap();
    world.wait_refused(5);
    // 5. Too old.
    let opened_other = other.next(&[]);
    other
        .raw(
            &opened_other,
            &deny,
            &digest,
            &b.team,
            &b.team,
            now() - 120,
            |m| other.sign(m),
        )
        .unwrap();
    let lines = world.wait_refused(6);
    assert!(world.queue.pending().len() == 1, "the run still waits");
    let mut reasons: Vec<&str> = lines
        .iter()
        .map(|line| line.split(" did not count: ").nth(1).unwrap_or(line))
        .collect();
    reasons.sort_unstable();
    assert_eq!(
        reasons,
        [
            "it could not be read.",
            "its signature does not verify.",
            "its signature does not verify.",
            "the answer is too old.",
            "the question does not offer this answer.",
            "the request changed.",
        ],
        "{lines:?}"
    );
    for line in &lines {
        for value in [
            SHOP_SECRET,
            API_SECRET,
            "npm run",
            "Shop database",
            "DATABASE_URL",
        ] {
            assert!(!line.contains(value), "{line}");
        }
    }
    // A valid stricter answer, signed with the relay key without an owner check.
    let never = prepare_answer(&opened_phone, &phone.uuid, Choice::NeverForAgent, now()).unwrap();
    send_answer(
        &phone.client,
        &opened_phone,
        &never,
        &phone.sign(never.text.as_bytes()),
        &phone.keys,
    )
    .unwrap();
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::Denied);
    assert_eq!(ended.method, None);
    let view = world.wait_answered(1);
    assert_eq!(view.answered[0].kind, "never_for_agent");
    assert_eq!(view.refused.len(), 6);

    // A second question: a changed comment and an unoffered current kind do not settle.
    // The six refused lines above stay in Activity, so the counts go on from 6.
    let seen = [opened.record.qid.clone()];
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let opened = phone.next(&seen);
    let original = prepare_answer(
        &opened,
        &phone.uuid,
        Choice::DenyWithComment {
            comment: "No".into(),
        },
        now(),
    )
    .unwrap();
    let signature = phone.sign(original.text.as_bytes());
    let mut forged = original;
    forged.choice = Choice::DenyWithComment {
        comment: "Changed".into(),
    };
    send_answer(&phone.client, &opened, &forged, &signature, &phone.keys).unwrap();
    let lines = world.wait_refused(7);
    assert!(
        lines[0].contains("signature does not verify"),
        "the changed comment: {lines:?}"
    );
    assert_eq!(world.queue.pending().len(), 1, "the run still waits");
    assert!(
        !waiting.is_finished(),
        "the changed comment must not settle"
    );
    assert_eq!(
        prepare_answer(&opened, &phone.uuid, Choice::Approve, now()).unwrap_err(),
        AnswerError::NotOffered
    );
    let mut unoffered = prepare_answer(&opened, &phone.uuid, Choice::Deny, now()).unwrap();
    unoffered.choice = Choice::Approve;
    unoffered.text = answer_string(
        &phone.uuid,
        &world.team,
        &opened.record.qid,
        &unoffered.choice,
        &opened.card.digest,
        unoffered.time,
    )
    .unwrap();
    let signature = phone.question_signature(unoffered.text.as_bytes());
    send_answer(&phone.client, &opened, &unoffered, &signature, &phone.keys).unwrap();
    // Activity is newest first: the two lines of this question are the first two.
    let lines = world.wait_refused(8);
    let mut reasons: Vec<&str> = lines[..2]
        .iter()
        .map(|line| line.split(" did not count: ").nth(1).unwrap_or(line))
        .collect();
    reasons.sort_unstable();
    assert_eq!(
        reasons,
        [
            "its signature does not verify.",
            "the question does not offer this answer.",
        ],
        "{lines:?}"
    );
    assert_eq!(world.queue.pending().len(), 1, "the run still waits");
    assert!(!waiting.is_finished(), "the unoffered kind must not settle");
    let deny = prepare_answer(&opened, &phone.uuid, Choice::Deny, now()).unwrap();
    send_answer(
        &phone.client,
        &opened,
        &deny,
        &phone.sign(deny.text.as_bytes()),
        &phone.keys,
    )
    .unwrap();
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);
}

/// Two valid answers arrive before the asker reads them: the first one counts, and the
/// second finds the question settled.
#[test]
fn the_first_valid_answer_wins() {
    let world = world(true);
    // The asker's reads of the answers wait until both answers are on the relay.
    let reads = world
        .relay
        .hold("GET /v1/questions/", Duration::from_millis(2500));
    let phone = world.iphone();
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let b = world.mac_b();
    let opened = b.next(&[]);
    let deny = prepare_answer(&opened, &b.uuid, Choice::Deny, now()).unwrap();
    send_answer(
        &b.client,
        &opened,
        &deny,
        &b.sign(deny.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    let opened_phone = phone.next(&[]);
    let approve = prepare_answer(&opened_phone, &phone.uuid, Choice::ApproveOnce, now()).unwrap();
    let signature = phone.question_signature(approve.text.as_bytes());
    send_answer(
        &phone.client,
        &opened_phone,
        &approve,
        &signature,
        &phone.keys,
    )
    .expect("both answers are on the relay");
    assert_eq!(world.relay.answer_count(&opened.record.qid), 2);
    reads.release();
    let ended = settled(waiting);
    assert_eq!(
        ended.outcome,
        ApprovalOutcome::Denied,
        "the first answer counts"
    );
    let view = world.wait_answered(1);
    assert_eq!(view.answered.len(), 1);
    assert_eq!(view.answered[0].device_name, "Synthetic Mac mini");
    assert!(
        world.refused_lines().is_empty(),
        "the second is not refused"
    );
}

/// An origin-published root revocation ends a prepared Mac grant before mutable
/// device rows are cleaned up. A cached Questions bearer is not live authority.
#[test]
fn a_prepared_mac_grant_is_refused_after_origin_root_revocation() {
    use apassy::sync::standalone_authority::{Action, Authority, RootPin, SignedRecord};
    use apassy::sync::{RelayUrl, post_json};
    use serde_json::{Value, json};
    let world = world(true);
    let b = world.mac_b();
    let prepare = |opened: &OpenedQuestion| {
        let choice = Choice::ApproveOnce;
        let (proof, epoch) = world.proof_b(opened, &choice);
        world.with_b(|vault| {
            apassy::questions::mac_run_proof::prepare_mac_run(
                vault,
                &b.client,
                opened,
                &b.uuid,
                choice,
                now(),
                Some(proof),
                &epoch,
            )
            .expect("current protected writer prepares the grant")
        })
    };

    // Establish a real positive using the same protected co-key and receiver route.
    let first_waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let first = b.next(&[]);
    let (answer, proof) = prepare(&first);
    send_answer(&b.client, &first, &answer, &proof, &b.keys).unwrap();
    assert_eq!(settled(first_waiting).outcome, ApprovalOutcome::Approved);
    world.wait_answered(1);

    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let opened = b.next(std::slice::from_ref(&first.record.qid));
    let (prepared, signature) = prepare(&opened);
    let sender = world.with_a(|vault| vault.trusted_device(&b.uuid).unwrap().unwrap());
    let sender_id = b.client.device_id().unwrap();
    let owner = world.with_a(standalone_sync::owner);
    let root_membership = world.with_a(|vault| questions_membership(vault).unwrap().unwrap());
    let origin = RelayUrl::parse(&world.relay.url).unwrap();
    let post = |path: &str, body: Value| {
        let (status, bytes) = post_json(
            &origin,
            path,
            &serde_json::to_vec(&body).unwrap(),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(status, 200);
        let envelope: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(envelope["ok"], true);
        envelope["result"].clone()
    };
    let challenge = post(
        "/v1/auth/challenge",
        json!({
            "team_id": world.team,
            "public_key": encode_b64u(&root_membership.public_key),
            "standalone_sync": true,
        }),
    );
    let known = &challenge["standalone_authority"];
    let pin: RootPin = serde_json::from_value(known["pin"].clone()).unwrap();
    let records: Vec<SignedRecord> = serde_json::from_value(known["records"].clone()).unwrap();
    assert_eq!(
        known["root_public_key"].as_str(),
        Some(owner.public_key().as_str())
    );
    let mut authority = Authority::bootstrap(pin, &owner.public_key(), &records).unwrap();
    assert!(authority.live_writer(sender_id).is_some());
    let revoke = owner
        .sign_record(
            authority
                .next_record(Action::Revoke {
                    device_id: sender_id,
                })
                .unwrap(),
        )
        .unwrap();
    authority.apply(std::slice::from_ref(&revoke)).unwrap();
    assert!(authority.live_writer(sender_id).is_none());
    let published = post(
        "/v1/standalone/authority",
        json!({
            "team_id": world.team, "records": [revoke],
        }),
    );
    assert_eq!(
        published["records"].as_array().unwrap().len(),
        authority.records().len()
    );
    // Publish only the signed registry change. Both mutable rows deliberately stay.
    assert_eq!(
        world.with_a(|vault| vault.trusted_device(&b.uuid).unwrap().unwrap()),
        sender
    );
    assert!(world.relay.devices().contains(&sender_id));

    send_answer(&b.client, &opened, &prepared, &signature, &b.keys).unwrap();
    let refused = world.wait_refused(1);
    assert!(
        refused[0].starts_with("An answer from Synthetic Mac mini did not count:"),
        "{refused:?}"
    );
    assert_eq!(world.queue.pending().len(), 1);
    assert!(
        !waiting.is_finished(),
        "the revoked grant cannot release the run"
    );
    assert_eq!(
        world.with_a(|vault| vault.trusted_device(&b.uuid).unwrap().unwrap()),
        sender
    );
    assert!(world.relay.devices().contains(&sender_id));
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);
}

/// A question ends with its wait: the settle says so and a late answer is "Already
/// answered". A question that expired on the relay refuses answers as "Expired".
#[test]
fn a_question_expires_with_its_wait() {
    let world = world(true);
    let b = world.mac_b();
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(3));
    let opened = b.next(&[]);
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::TimedOut);
    let start = Instant::now();
    while world.relay.question_state(&opened.record.qid).as_deref() != Some("settled") {
        assert!(start.elapsed() < Duration::from_secs(10), "no settle");
        std::thread::sleep(Duration::from_millis(50));
    }
    let record = b
        .client
        .list(0, Duration::ZERO)
        .unwrap()
        .questions
        .into_iter()
        .find(|record| record.qid == opened.record.qid)
        .unwrap();
    let settle = open_settle(&record, &b.team, &b.keys).unwrap();
    assert_eq!(settle.outcome, "timed_out");
    assert_eq!(settle.answered_by, None);
    let late = prepare_answer(&opened, &b.uuid, Choice::Deny, now()).unwrap();
    assert_eq!(
        send_answer(
            &b.client,
            &opened,
            &late,
            &b.sign(late.text.as_bytes()),
            &b.keys
        )
        .unwrap_err(),
        AnswerError::AlreadyAnswered
    );

    let waiting = world.ask(world.run(contract_answers()), Duration::from_millis(3_500));
    let opened = b.next(std::slice::from_ref(&opened.record.qid));
    world.relay.expire_questions();
    let late = prepare_answer(&opened, &b.uuid, Choice::Deny, now()).unwrap();
    assert_eq!(
        send_answer(
            &b.client,
            &opened,
            &late,
            &b.sign(late.text.as_bytes()),
            &b.keys
        )
        .unwrap_err(),
        AnswerError::Expired
    );
    let record = b
        .client
        .list(0, Duration::ZERO)
        .unwrap()
        .questions
        .into_iter()
        .find(|record| record.qid == opened.record.qid)
        .unwrap();
    assert_eq!(record.state, "expired");
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::TimedOut);
}

/// Removing a device writes a new question key: the next question uses it, and a device
/// with the old key only cannot read it. A question posted before keeps its key, so its
/// answers still open. The removed device's answers do not count. "Remove" revokes the
/// device on the relay too: its calls fail from then on.
#[test]
fn removing_a_device_rotates_the_question_key() {
    let world = world(true);
    let phone = world.iphone();
    let old_key = world.with_a(|vault| vault.question_key().unwrap().unwrap().key_id());
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let b = world.mac_b();
    let first = b.next(&[]);
    assert_eq!(first.record.key_id, old_key);
    let phone_first = phone.next(&[]);
    // The owner removes the iPhone on Mac A.
    let (membership, phone_id) = world.with_a(|vault| {
        let membership = questions_membership(vault).unwrap().unwrap();
        let id = vault
            .trusted_device(&phone.uuid)
            .unwrap()
            .unwrap()
            .relay_devices[&world.team];
        assert!(vault.remove_trusted_device_and_rotate(&phone.uuid).unwrap());
        (membership, id)
    });
    assert!(
        phone.client.list(0, Duration::ZERO).is_ok(),
        "the removed iPhone still lists until the relay revokes it"
    );
    let new_key = world.with_a(|vault| vault.question_key().unwrap().unwrap().key_id());
    assert_ne!(new_key, old_key);
    // The removed iPhone's approval does not count.
    let approve = prepare_answer(&phone_first, &phone.uuid, Choice::ApproveOnce, now()).unwrap();
    let signature = phone.question_signature(approve.text.as_bytes());
    send_answer(
        &phone.client,
        &phone_first,
        &approve,
        &signature,
        &phone.keys,
    )
    .unwrap();
    let lines = world.wait_refused(1);
    assert!(
        lines[0].contains("the device is not a device of this vault"),
        "{lines:?}"
    );
    // The open question keeps its key: B answers it with the old key.
    let deny = prepare_answer(&first, &b.uuid, Choice::Deny, now()).unwrap();
    send_answer(
        &b.client,
        &first,
        &deny,
        &b.sign(deny.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);

    // The next question uses the new key. A device with the old key only cannot read it.
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let record = {
        let start = Instant::now();
        loop {
            let list = phone.client.list(0, Duration::from_secs(1)).unwrap();
            if let Some(record) = list.questions.into_iter().find(|record| {
                record.state == "open"
                    && record.key_id != STANDALONE_HANDOFF_KEY_ID
                    && record.qid != first.record.qid
            }) {
                break record;
            }
            assert!(start.elapsed() < Duration::from_secs(20));
        }
    };
    assert_eq!(record.key_id, new_key);
    assert_eq!(
        open_question(&record, &phone.team, &phone.keys, &phone.devices, now()).unwrap_err(),
        Unreadable::NoKey
    );
    // B gets the new key through the sync, then reads and answers.
    world
        .a
        .sync
        .sync_shared(&world.shared_a, |_| true)
        .expect("push the new key");
    world
        .b
        .sync
        .sync_shared(&world.shared_b, |_| true)
        .expect("pull the new key");
    let b = world.mac_b();
    assert_eq!(b.keys[0].key_id(), new_key);
    let opened = open_question(&record, &b.team, &b.keys, &b.devices, now()).expect("opens");
    let deny = prepare_answer(&opened, &b.uuid, Choice::Deny, now()).unwrap();
    send_answer(
        &b.client,
        &opened,
        &deny,
        &b.sign(deny.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);

    // "Remove" revokes the device on the relay too: its calls fail from then on.
    QuestionsClient::from_membership(&membership)
        .unwrap()
        .remove_device(phone_id)
        .expect("revoked");
    assert!(
        !world.relay.devices().contains(&phone_id),
        "the relay holds the removed iPhone no more"
    );
    assert!(matches!(
        phone.client.list(0, Duration::ZERO),
        Err(QuestionsError::Removed)
    ));
}

// ---- The questions of the other Macs on this Mac (section 13). ----

#[test]
fn current_remote_kinds_settle_with_signed_comments_and_guarded_classification() {
    for choice in [
        Choice::Approve,
        Choice::ApproveAsDevelopment,
        Choice::ApproveAsProduction,
        Choice::Deny,
        Choice::DenyWithComment {
            comment: "Stop here: é".into(),
        },
    ] {
        let world = world(true);
        let phone = world.iphone();
        let mut run = world.run(contract_answers());
        if matches!(choice, Choice::Approve) {
            for item in &mut run.question.items {
                item.unconfirmed = false;
            }
        }
        // The one unconfirmed item, the only item that a classification labels.
        let unknown = run
            .question
            .classifiable_item()
            .map(|item| item.item_id)
            .unwrap_or_default();
        let waiting = world.ask(run, Duration::from_secs(60));
        let opened = phone.next(&[]);
        assert_eq!(opened.card.v, 1);
        assert!(opened.card.owner_prompt.is_none());
        assert!(
            apassy::questions::envelope::allowed_answer_kinds(&opened.run.question)
                .iter()
                .any(|kind| kind == choice.kind())
        );
        let prepared = prepare_answer(&opened, &phone.uuid, choice.clone(), now()).unwrap();
        let signature = if choice.needs_owner_check() {
            phone.question_signature(prepared.text.as_bytes())
        } else {
            phone.sign(prepared.text.as_bytes())
        };
        send_answer(&phone.client, &opened, &prepared, &signature, &phone.keys).unwrap();
        let ended = settled(waiting);
        match choice {
            Choice::ApproveAsDevelopment => {
                assert_eq!(ended.classification, Some(Environment::Development));
                assert_eq!(ended.classified_item, Some(unknown));
            }
            Choice::ApproveAsProduction => {
                assert_eq!(ended.classification, Some(Environment::Production));
                assert_eq!(ended.classified_item, Some(unknown));
            }
            Choice::DenyWithComment { comment } => {
                assert_eq!(ended.outcome, ApprovalOutcome::Denied);
                assert_eq!(ended.refusal_comment, Some(comment));
                assert!(ended.classification.is_none());
                assert!(ended.method.is_none());
            }
            Choice::Deny => assert_eq!(ended.outcome, ApprovalOutcome::Denied),
            _ => assert_eq!(ended.outcome, ApprovalOutcome::Approved),
        }
        // Classification is deferred to the broker, never written by the receiver.
    }
}

/// Schema 27: an answer through the relay names its device for the decision log and the
/// uses (`Settled::answered_on`): an iPhone is "iPhone", another Mac its name. An answer
/// on this Mac names none (the broker then names "this Mac").
#[test]
fn an_answer_through_the_relay_names_its_device() {
    for approve in [true, false] {
        let world = world(true);
        let phone = world.iphone();
        let mut run = world.run(contract_answers());
        for item in &mut run.question.items {
            item.unconfirmed = false;
        }
        let waiting = world.ask(run, Duration::from_secs(60));
        let opened = phone.next(&[]);
        let choice = if approve {
            Choice::Approve
        } else {
            Choice::Deny
        };
        let prepared = prepare_answer(&opened, &phone.uuid, choice, now()).unwrap();
        let signature = if approve {
            phone.question_signature(prepared.text.as_bytes())
        } else {
            phone.sign(prepared.text.as_bytes())
        };
        send_answer(&phone.client, &opened, &prepared, &signature, &phone.keys).unwrap();
        let ended = settled(waiting);
        let outcome = if approve {
            ApprovalOutcome::Approved
        } else {
            ApprovalOutcome::Denied
        };
        assert_eq!(ended.outcome, outcome);
        assert_eq!(
            ended.answered_on.as_deref(),
            Some("iPhone"),
            "approve {approve}"
        );
    }

    let world = world(true);
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let b = world.mac_b();
    let opened = b.next(&[]);
    let deny = prepare_answer(&opened, &b.uuid, Choice::Deny, now()).unwrap();
    send_answer(
        &b.client,
        &opened,
        &deny,
        &b.sign(deny.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::Denied);
    assert_eq!(ended.answered_on.as_deref(), Some("Synthetic Mac mini"));

    // A denial on this Mac: no device of the relay.
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let start = Instant::now();
    let id = loop {
        if let Some(run) = world.queue.pending().into_iter().next() {
            break run.id;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "no run waits");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(world.queue.deny(id));
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::Denied);
    assert_eq!(ended.answered_on, None);
}

/// Post as B without starting another lister: every questions GET belongs to A.
fn post_question_from_b(world: &World) -> apassy::questions::client::Posted {
    let b = world.mac_b();
    let key = &b.keys[0];
    let created_at = now();
    let expires_at = created_at + 300;
    let card = Card::from_run(
        QID,
        &b.uuid,
        "Synthetic Mac mini",
        created_at,
        &world.run(contract_answers()),
    );
    let sealed = Sealed::new(
        key,
        &card_aad(&world.team, QID, &key.key_id(), "member", expires_at),
        &card.to_plaintext().expect("card"),
    )
    .expect("seal");
    b.client
        .post_question(QID, "member", expires_at, &sealed)
        .expect("B posts its question")
}

/// Two new polls prove a response after the preceding relay operation was consumed.
/// The fake relay logs paths without their query strings; only A runs a lister.
fn wait_for_receiver_polls(world: &World) {
    let polls = world.relay.count("GET /v1/questions");
    let started = Instant::now();
    while world.relay.count("GET /v1/questions") < polls + 2 {
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "A did not consume the relay response: {:?}",
            world.worker.view()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_receiver_view(
    world: &World,
    ready: impl Fn(&apassy::questions::QuestionsView) -> bool,
) -> apassy::questions::QuestionsView {
    let started = Instant::now();
    loop {
        let view = world.worker.view();
        if ready(&view) {
            return view;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "A did not reach the expected receiver state: {view:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn sync_b_to_a(world: &World) {
    world
        .b
        .sync
        .sync_shared(&world.shared_b, |_| true)
        .expect("push B's changes");
    world
        .a
        .sync
        .sync_shared(&world.shared_a, |_| true)
        .expect("pull B's changes on A");
}

fn assert_original_remote_question(world: &World, posted: &apassy::questions::client::Posted) {
    let view = wait_for_receiver_view(world, |view| {
        view.receive_problem.is_none()
            && view
                .remote
                .iter()
                .any(|question| question.question.record.qid == QID)
    });
    let remote = view
        .remote
        .iter()
        .find(|question| question.question.record.qid == QID)
        .unwrap();
    assert_eq!(remote.question.record.seq, posted.seq, "the original card");
    assert_eq!(remote.asker(), "Synthetic Mac mini");
    assert_eq!(
        world
            .worker
            .answering(remote.id)
            .expect("readable question")
            .send(Choice::ApproveOnce, None)
            .unwrap_err(),
        AnswerError::NeedsOwnerCheck,
        "retrying a card never authorizes an approval"
    );
    assert_eq!(world.relay.answer_count(QID), 0);
    assert_eq!(world.questions_posted(), 1, "B never reposted");
    assert_eq!(world.relay.question_state(QID).as_deref(), Some("open"));
}

/// A question received before its rotated key has synced must become readable after
/// the key arrives, without another relay event, vault lock, or worker restart.
#[test]
fn an_unreadable_remote_question_reappears_after_its_key_syncs() {
    let world = world(true);
    world.relay.answer_polls_at_once(true);
    let epoch = world.with_a(|vault| vault.epoch());
    let old_key = world.with_a(|vault| vault.question_key().unwrap().unwrap().key_id());
    let new_key = world.with_b(|vault| vault.rotate_question_key().expect("rotate on B"));
    assert_ne!(new_key.key_id(), old_key);
    let posted = post_question_from_b(&world);
    wait_for_receiver_polls(&world);
    assert_eq!(
        world.with_a(|vault| vault.question_key().unwrap().unwrap().key_id()),
        old_key,
        "A still has the old key when it consumes the card"
    );
    assert!(world.worker.view().remote.is_empty());
    assert!(world.worker.view().receive_problem.is_some());

    sync_b_to_a(&world);
    world.with_a(|vault| {
        assert!(!vault.is_locked());
        assert_eq!(vault.epoch(), epoch, "sync preserves A's unlocked session");
        assert_eq!(
            vault.question_key().unwrap().unwrap().key_id(),
            new_key.key_id()
        );
    });
    assert_original_remote_question(&world, &posted);
}

/// The question key alone is insufficient: an unseen asking device is retried after
/// its trusted row arrives through ordinary vault sync in the same unlocked session.
#[test]
fn an_unreadable_remote_question_reappears_after_its_asker_syncs() {
    let world = world(false);
    world.relay.answer_polls_at_once(true);
    world.with_a(|vault| enable_questions(vault, "Synthetic MacBook").expect("on for A"));
    world
        .a
        .sync
        .sync_shared(&world.shared_a, |_| true)
        .expect("push A");
    world
        .b
        .sync
        .sync_shared(&world.shared_b, |_| true)
        .expect("pull A on B");
    world.with_b(|vault| enable_questions(vault, "Synthetic Mac mini").expect("on for B"));
    let b = world.mac_b();
    let epoch = world.with_a(|vault| {
        assert_eq!(
            vault.question_key().unwrap().unwrap().key_id(),
            b.keys[0].key_id()
        );
        assert!(
            !vault
                .trusted_devices()
                .unwrap()
                .iter()
                .any(|device| device.uuid == b.uuid)
        );
        vault.epoch()
    });
    let posted = post_question_from_b(&world);
    wait_for_receiver_polls(&world);
    assert!(world.worker.view().remote.is_empty());
    assert!(world.worker.view().receive_problem.is_some());

    sync_b_to_a(&world);
    world.with_a(|vault| {
        assert!(!vault.is_locked());
        assert_eq!(vault.epoch(), epoch);
        assert!(
            vault
                .trusted_devices()
                .unwrap()
                .iter()
                .any(|device| device.uuid == b.uuid)
        );
    });
    assert_original_remote_question(&world, &posted);
}

fn settle_question_from_b(world: &World) {
    let b = world.mac_b();
    let key = &b.keys[0];
    let body = SettleBody {
        v: 1,
        qid: QID.to_owned(),
        outcome: "denied".to_owned(),
        answered_by: None,
        device_name: None,
        device_kind: None,
        kind: None,
        at: now(),
        replaced_by: None,
    };
    let sealed = Sealed::new(
        key,
        &settle_aad(&world.team, QID, &key.key_id()),
        &body.to_plaintext().expect("settle body"),
    )
    .expect("sealed settle");
    b.client
        .settle(QID, &sealed)
        .expect("B settles its question");
}

/// A terminal relay record discards the unreadable cache entry before its key arrives.
#[test]
fn a_settled_unreadable_remote_question_never_reappears_after_key_sync() {
    let world = world(true);
    world.relay.answer_polls_at_once(true);
    world.with_b(|vault| vault.rotate_question_key().expect("rotate on B"));
    post_question_from_b(&world);
    wait_for_receiver_polls(&world);
    assert!(world.worker.view().receive_problem.is_some());
    settle_question_from_b(&world);
    wait_for_receiver_polls(&world);
    let view = world.worker.view();
    assert!(
        view.receive_problem.is_none(),
        "terminal records clear the warning"
    );
    assert!(view.remote.is_empty());

    sync_b_to_a(&world);
    wait_for_receiver_polls(&world);
    let view = world.worker.view();
    assert!(
        view.remote.is_empty(),
        "settled pending card must not resurrect"
    );
    assert!(view.receive_problem.is_none());
    assert_eq!(world.relay.question_state(QID).as_deref(), Some("settled"));
    assert_eq!(world.questions_posted(), 1);
    assert_eq!(world.relay.answer_count(QID), 0);
}

/// Lock removes pending receiver state and its message. A terminal change while the
/// vault is locked must not leave an old card to reappear after unlocking and syncing.
#[test]
fn locking_clears_an_unreadable_remote_question_and_its_problem() {
    let world = world(true);
    world.relay.answer_polls_at_once(true);
    world.with_b(|vault| vault.rotate_question_key().expect("rotate on B"));
    post_question_from_b(&world);
    wait_for_receiver_polls(&world);
    assert!(world.worker.view().receive_problem.is_some());
    world.with_a(|vault| vault.lock().expect("lock A"));
    world.worker.forget();
    let view = wait_for_receiver_view(&world, |view| !view.on && view.receive_problem.is_none());
    assert!(view.remote.is_empty());
    settle_question_from_b(&world);
    world.with_a(|vault| vault.unlock(PASS).expect("unlock A"));
    sync_b_to_a(&world);
    wait_for_receiver_polls(&world);
    let view = world.worker.view();
    assert!(
        view.remote.is_empty(),
        "locked pending card must not resurrect"
    );
    assert!(view.receive_problem.is_none());
    assert_eq!(world.relay.question_state(QID).as_deref(), Some("settled"));
    assert_eq!(world.relay.answer_count(QID), 0);
}

/// Mac B asks with its own waiter; Mac A lists the question of B, "from" B, and answers
/// it from its Decisions with its relay key: "Allow once" only with a fresh owner check
/// of Mac A (`OwnerAction::AnswerRemoteQuestion`), and the run on B goes on with a
/// remote check. A stricter answer of A needs no check. Then the question leaves the
/// list of A.
#[test]
fn a_question_of_mac_b_shows_on_mac_a_and_its_answers_reach_b() {
    let world = world(true);
    let queue_b = Arc::new(ApprovalQueue::new());
    let _worker_b = QuestionsWorker::start(
        Arc::clone(&queue_b),
        Arc::clone(&world.shared_b),
        OwnerGate::new(Arc::clone(&world.shared_b), None),
        QuestionsConfig {
            question_wait: Duration::from_secs(300),
            tick: Duration::from_millis(50),
            device_name: "Synthetic Mac mini".to_owned(),
            ..fast_polls()
        },
    );
    let agent_b = world.with_b(|vault| vault.register_agent("claude-code").expect("agent").0.id);
    let ask_b = |run: PendingRun| {
        let epoch = world.with_b(|vault| vault.epoch());
        let queue = Arc::clone(&queue_b);
        std::thread::spawn(move || {
            queue.wait_for_question(
                run,
                agent_b,
                epoch,
                [0; 32],
                Duration::from_secs(60),
                || true,
            )
        })
    };
    let wait_remote = |count: usize| {
        let start = Instant::now();
        loop {
            let view = world.worker.view();
            if view.remote.len() == count {
                return view.remote;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "{view:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    let waiting = ask_b(world.run(contract_answers()));
    let remote = wait_remote(1).remove(0);
    assert_eq!(remote.asker(), "Synthetic Mac mini");
    assert_eq!(remote.question.run.agent, "claude-code");
    assert_eq!(remote.question.record.to, "member");
    assert!(remote.sent.is_none());
    assert_eq!(world.questions_posted(), 1, "only B asked");

    // Without the owner check of Mac A, no approving answer goes.
    let answering = world.worker.answering(remote.id).expect("answering");
    assert_eq!(
        answering.send(Choice::ApproveOnce, None).unwrap_err(),
        AnswerError::NeedsOwnerCheck
    );
    // A proof for another answer does not count either.
    let gate_a = OwnerGate::new(Arc::clone(&world.shared_a), None);
    let never = gate_a
        .authorize(
            remote_owner_action(answering.question(), &Choice::ApproveOnce)
                .map(|action| match action {
                    apassy::broker::approvals::OwnerAction::AnswerRemoteQuestion {
                        asker,
                        answer,
                        ..
                    } => apassy::broker::approvals::OwnerAction::AnswerRemoteQuestion {
                        qid: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                        asker,
                        answer,
                    },
                    other => other,
                })
                .expect("approving"),
            OwnerCheck::passphrase(PASS),
        )
        .expect("proof");
    assert_eq!(
        answering
            .send(Choice::ApproveOnce, Some(never))
            .unwrap_err(),
        AnswerError::NeedsOwnerCheck
    );
    let proof = gate_a
        .authorize(
            remote_owner_action(answering.question(), &Choice::ApproveOnce).expect("approving"),
            OwnerCheck::passphrase(PASS),
        )
        .expect("owner check on A");
    answering
        .send(Choice::ApproveOnce, Some(proof))
        .expect("sent");
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::Approved, "B goes on");
    assert_eq!(ended.method, Some(CheckMethod::Remote));
    // The settle takes it from the list of A.
    wait_remote(0);

    // A stricter answer from A: no owner check.
    let waiting = ask_b(world.run(contract_answers()));
    let remote = wait_remote(1).remove(0);
    world
        .worker
        .answering(remote.id)
        .expect("answering")
        .send(Choice::NeverForAgent, None)
        .expect("sent without a check");
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);
    wait_remote(0);
    assert_eq!(
        world.worker.answering(remote.id).unwrap_err(),
        AnswerError::Gone,
        "an answered question is gone"
    );
}

/// A vault that syncs another way gets a notifications-only team: a membership for the
/// questions only, the question key, and this Mac as a trusted device, with no snapshot
/// on the relay. Off removes that membership; relay sync was never on.
#[test]
fn a_notifications_only_team_carries_the_questions_and_goes_with_off() {
    let root = TempDir::new().expect("temp dir");
    let relay = FakeRelay::start();
    let mut vault = Vault::create(&root.path().join("icloud.db"), PASS).expect("create");
    vault.unlock(PASS).expect("unlock");
    assert_eq!(
        questions_availability(&vault).unwrap(),
        QuestionsAvailability::NeedsTeam
    );
    let membership = new_questions_team(
        &relay.url,
        &relay.team_code(),
        "Personal",
        "Synthetic MacBook",
    )
    .expect("team");
    assert!(questions_only(&membership));
    let device = adopt_questions_team(&mut vault, &membership, "Synthetic MacBook").expect("adopt");
    assert_eq!(device.kind, TrustedDeviceKind::Mac);
    assert_eq!(device.sign_key, membership.public_key);
    assert!(vault.question_key().unwrap().is_some());
    assert!(vault.relay_device().unwrap().is_none(), "no relay sync");
    assert_eq!(
        questions_availability(&vault).unwrap(),
        QuestionsAvailability::On {
            team_id: membership.team_id.clone()
        }
    );
    assert!(matches!(
        adopt_questions_team(&mut vault, &membership, "Synthetic MacBook"),
        Err(apassy::sync::SyncError::AlreadyEnabled)
    ));
    // A wrong team code makes no team.
    assert!(new_questions_team(&relay.url, "apassy_tcd_wrong", "Personal", "Mac").is_err());
    assert!(disable_questions(&mut vault).unwrap());
    assert!(questions_membership(&vault).unwrap().is_none());
    assert!(
        vault.relay_memberships().unwrap().is_empty(),
        "the key goes"
    );
}

// ---- Gate 3: removal, replays, binding, a second Mac, an old relay. ----

/// Mac B as the judge probed it: the owner removes B on Mac A, the vault syncs, and B
/// tries to register again. The vault refuses its key, B's waiter writes no row and says
/// that B was removed, and after the next syncs Mac A still has no live row of B.
#[test]
fn a_removed_mac_does_not_register_again() {
    let world = world(true);
    let (b_uuid, b_key) = world.with_b(|vault| {
        let membership = questions_membership(vault).unwrap().unwrap();
        let me = vault
            .trusted_devices()
            .unwrap()
            .into_iter()
            .find(|device| device.sign_key == membership.public_key)
            .unwrap();
        (me.uuid, membership.public_key)
    });
    assert!(world.with_a(|vault| vault.remove_trusted_device_and_rotate(&b_uuid).unwrap()));
    world
        .a
        .sync
        .sync_shared(&world.shared_a, |_| true)
        .expect("push A");
    world
        .b
        .sync
        .sync_shared(&world.shared_b, |_| true)
        .expect("pull on B");
    world.with_b(|vault| {
        assert!(vault.trusted_device(&b_uuid).unwrap().is_none());
        assert!(vault.trusted_key_removed(&b_key).unwrap());
        assert_eq!(
            questions_availability(vault).unwrap(),
            QuestionsAvailability::Removed {
                team_id: world.team.clone(),
                sync: true
            }
        );
        // Turning the questions on again with the same key is refused, and so is any
        // registration of the key under a new UUID.
        assert!(matches!(
            enable_questions(vault, "Synthetic Mac mini"),
            Err(apassy::sync::SyncError::Vault(
                apassy::vault::VaultErrorKind::AlreadyExists
            ))
        ));
        assert_eq!(
            vault
                .register_trusted_device(
                    "3c1f4b2a-6d5e-4f70-8a9b-0c1d2e3f4a5b",
                    "Synthetic Mac mini",
                    TrustedDeviceKind::Mac,
                    &b_key,
                    None,
                )
                .unwrap_err()
                .kind(),
            apassy::vault::VaultErrorKind::AlreadyExists
        );
    });
    // B's waiter runs: it says that B was removed and writes nothing.
    let queue_b = Arc::new(ApprovalQueue::new());
    let worker_b = QuestionsWorker::start(
        Arc::clone(&queue_b),
        Arc::clone(&world.shared_b),
        OwnerGate::new(Arc::clone(&world.shared_b), None),
        QuestionsConfig {
            question_wait: Duration::from_secs(300),
            tick: Duration::from_millis(20),
            device_name: "Synthetic Mac mini".to_owned(),
            ..fast_polls()
        },
    );
    let start = Instant::now();
    loop {
        let view = worker_b.view();
        if view.removed {
            assert!(!view.on);
            assert_eq!(
                view.problem.as_deref(),
                Some(apassy::questions::worker::REMOVED)
            );
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{view:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(worker_b);
    world
        .b
        .sync
        .sync_shared(&world.shared_b, |_| true)
        .expect("push B");
    world
        .a
        .sync
        .sync_shared(&world.shared_a, |_| true)
        .expect("pull on A");
    let live_b = world.with_a(|vault| {
        vault
            .trusted_devices()
            .unwrap()
            .into_iter()
            .filter(|device| device.sign_key == b_key)
            .count()
    });
    assert_eq!(live_b, 0, "Mac A has no live row of B");
}

/// The asking Mac's settled environment of `item`, as the declaration says.
fn environment_of(world: &World, item: u64) -> Option<apassy::vault::Environment> {
    world.with_a(|vault| {
        vault
            .declaration(item)
            .unwrap()
            .map(|declaration| declaration.environment)
    })
}

fn wait_environment(world: &World, item: u64, wanted: apassy::vault::Environment) {
    let start = Instant::now();
    while environment_of(world, item) != Some(wanted) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "no correction to {wanted:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The judge's probe of a replayed correction: "Development", then "Production", then
/// the first envelope again. The replay does not count, and the credential stays
/// production.
#[test]
fn a_replayed_correction_does_not_undo_a_newer_one() {
    use apassy::vault::Environment;
    let world = world(true);
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let b = world.mac_b();
    let opened = b.next(&[]);
    let item = world.items[1];
    let seal = |environment, time| {
        let choice = Choice::CorrectEnvironment {
            item_id: item,
            environment,
        };
        let qid = &opened.record.qid;
        let text =
            answer_string(&b.uuid, &b.team, qid, &choice, &opened.card.digest, time).unwrap();
        let body = AnswerBody::new(
            qid,
            &b.uuid,
            &choice,
            &opened.card.digest,
            time,
            &if choice.needs_owner_check() {
                let (proof, epoch) = world.proof_b(&opened, &choice);
                world.with_b(|vault| {
                    apassy::questions::mac_run_proof::prepare_mac_run(
                        vault,
                        &b.client,
                        &opened,
                        &b.uuid,
                        choice.clone(),
                        time,
                        Some(proof),
                        &epoch,
                    )
                    .expect("protected Mac correction")
                    .1
                })
            } else {
                b.sign(text.as_bytes())
            },
        );
        Sealed::new(
            &b.keys[0],
            &answer_aad(
                &b.team,
                qid,
                &b.keys[0].key_id(),
                b.client.device_id().unwrap(),
            ),
            &body.to_plaintext().unwrap(),
        )
        .unwrap()
    };
    let at = now();
    let development = seal(RemoteEnvironment::Development, at - 2);
    let production = seal(RemoteEnvironment::Production, at - 1);
    b.client
        .post_answer(&opened.record.qid, &development)
        .unwrap();
    wait_environment(&world, item, Environment::Development);
    b.client
        .post_answer(&opened.record.qid, &production)
        .unwrap();
    wait_environment(&world, item, Environment::Production);
    // The relay delivers the first envelope again.
    b.client
        .post_answer(&opened.record.qid, &development)
        .unwrap();
    let lines = world.wait_refused(1);
    assert!(
        lines[0].contains("Synthetic Mac mini")
            && lines[0].contains("not newer than an answer of this device that counted"),
        "{lines:?}"
    );
    assert_eq!(environment_of(&world, item), Some(Environment::Production));
    assert_eq!(
        world.queue.pending().len(),
        1,
        "a correction does not settle"
    );
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);
}

/// A correction of another device that the relay delivers after a newer one does not
/// count either: it is older than the last change of the credential.
#[test]
fn a_reordered_correction_of_another_device_does_not_count() {
    use apassy::vault::Environment;
    let world = world(true);
    let phone = world.iphone();
    let waiting = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let b = world.mac_b();
    let opened = b.next(&[]);
    let opened_phone = phone.next(&[]);
    let item = world.items[1];
    let at = now();
    // B answered "Production" after the iPhone answered "Development", but the relay
    // delivers B's answer first.
    let production = Choice::CorrectEnvironment {
        item_id: item,
        environment: RemoteEnvironment::Production,
    };
    let late = prepare_answer(&opened, &b.uuid, production, at - 1).unwrap();
    send_answer(
        &b.client,
        &opened,
        &late,
        &b.sign(late.text.as_bytes()),
        &b.keys,
    )
    .unwrap();
    wait_environment(&world, item, Environment::Production);
    let development = Choice::CorrectEnvironment {
        item_id: item,
        environment: RemoteEnvironment::Development,
    };
    let early = prepare_answer(&opened_phone, &phone.uuid, development, at - 5).unwrap();
    let signature = phone.question_signature(early.text.as_bytes());
    send_answer(
        &phone.client,
        &opened_phone,
        &early,
        &signature,
        &phone.keys,
    )
    .unwrap();
    let lines = world.wait_refused(1);
    assert!(
        lines[0].contains("Test iPhone")
            && lines[0].contains("the environment of the credential changed after this answer"),
        "{lines:?}"
    );
    assert_eq!(environment_of(&world, item), Some(Environment::Production));
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(waiting).outcome, ApprovalOutcome::Denied);
}

/// A relay without the questions routes answers `404`: the questions stay on this Mac,
/// the waiter says "update the relay" once in Activity, and asks the relay no more for
/// minutes.
#[test]
fn an_old_relay_without_questions_keeps_them_on_this_mac() {
    use apassy::questions::worker::UNSUPPORTED;
    let world = world(true);
    world.relay.fail_next("POST /v1/questions", 1000, 404);
    world.relay.fail_next("GET /v1/questions?", 1000, 404);
    let first = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let start = Instant::now();
    let view = loop {
        let view = world.worker.view();
        if view.unsupported && !view.local_only.is_empty() {
            break view;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{view:?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(view.problem.as_deref(), Some(UNSUPPORTED));
    assert_eq!(
        view.local_only.values().next().map(String::as_str),
        Some(UNSUPPORTED)
    );
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(first).outcome, ApprovalOutcome::Denied);
    // A second question stays here, with no post: the loops wait. Only the posts of
    // questions count: the feed of this Mac still goes out for the other Mac.
    let posts = world.relay.count("POST /v1/questions");
    let second = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    while world.worker.view().local_only.is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        world.relay.count("POST /v1/questions"),
        posts,
        "no new post during the wait"
    );
    let lines: Vec<String> = world
        .refused_lines()
        .into_iter()
        .filter(|line| line == UNSUPPORTED)
        .collect();
    assert_eq!(lines.len(), 1, "once in Activity");
    assert_eq!(world.questions_posted(), 0);
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(second).outcome, ApprovalOutcome::Denied);
}

/// Plan s7 unit M5: the hosted relay ends the free questions of the team (`410
/// free_connect_ended`). The questions stay on this Mac, the waiter asks the relay no
/// more (no retry storm), Settings gets one state with the choices, and Activity says it
/// once. Nothing local changes: the membership stays for a move.
#[test]
fn a_hosted_relay_that_ended_the_free_questions_is_asked_no_more() {
    use apassy::questions::worker::ended_text;
    use apassy::relay::membership::PathEnded;
    let world = world(true);
    world
        .relay
        .fail_next("POST /v1/questions", 1000, fake_relay::FREE_CONNECT_ENDED);
    world
        .relay
        .fail_next("GET /v1/questions", 1000, fake_relay::FREE_CONNECT_ENDED);
    let first = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    let start = Instant::now();
    let view = loop {
        let view = world.worker.view();
        if view.ended.is_some() {
            break view;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "{view:?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(view.ended, Some(PathEnded::FreeEnded));
    assert_eq!(
        view.problem.as_deref(),
        Some(ended_text(PathEnded::FreeEnded).as_str())
    );
    // The question waits here and the owner answers it on this Mac.
    while world.queue.pending().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(first).outcome, ApprovalOutcome::Denied);
    // The loops stop: a second question asks the relay nothing.
    std::thread::sleep(Duration::from_millis(500));
    let asked = world.relay.count("POST /v1/questions") + world.relay.count("GET /v1/questions");
    let second = world.ask(world.run(contract_answers()), Duration::from_secs(60));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        world.relay.count("POST /v1/questions") + world.relay.count("GET /v1/questions"),
        asked,
        "no call after the end"
    );
    let lines: Vec<String> = world
        .refused_lines()
        .into_iter()
        .filter(|line| *line == ended_text(PathEnded::FreeEnded))
        .collect();
    assert_eq!(lines.len(), 1, "once in Activity");
    while world.queue.pending().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(world.queue.deny(world.queue.pending()[0].id));
    assert_eq!(settled(second).outcome, ApprovalOutcome::Denied);
    let kept = world.with_a(|vault| {
        apassy::relay::membership::questions_membership(vault)
            .unwrap()
            .is_some()
    });
    assert!(kept, "the membership stays for a move");
}

/// A vault in iCloud Drive with a notifications-only team of Mac A, and the path of a
/// copy of the vault for Mac B.
struct Cloud {
    _root: TempDir,
    relay: FakeRelay,
    shared_a: SharedVault,
    membership: apassy::vault::RelayMembership,
    path_b: PathBuf,
}

fn cloud() -> Cloud {
    let root = TempDir::new().expect("temp dir");
    let relay = FakeRelay::start();
    let path_a = root.path().join("a.db");
    let mut vault = Vault::create(&path_a, PASS).expect("create");
    vault.unlock(PASS).expect("unlock");
    let membership = new_questions_team(
        &relay.url,
        &relay.team_code(),
        "Personal",
        "Synthetic MacBook",
    )
    .expect("team");
    adopt_questions_team(&mut vault, &membership, "Synthetic MacBook").expect("adopt");
    assert_eq!(
        vault.questions_team().unwrap().as_deref(),
        Some(membership.team_id.as_str())
    );
    // Mac B gets the vault through iCloud Drive: a copy of the file.
    vault.lock().expect("lock");
    let path_b = root.path().join("b.db");
    fs::copy(&path_a, &path_b).expect("copy");
    vault.unlock(PASS).expect("unlock");
    Cloud {
        _root: root,
        relay,
        shared_a: Arc::new(Mutex::new(Some(vault))),
        membership,
        path_b,
    }
}

/// An iPhone sends its answer key with its link; the Mac writes its row from the link
/// after the confirmation, and its Face ID answer then counts.
#[test]
fn an_iphone_link_carries_its_answer_key_and_the_mac_writes_its_row() {
    use apassy::questions::device_link::link_device_name;
    use apassy::relay::membership::register_linked_device;
    let cloud = cloud();
    let client_a = QuestionsClient::from_membership(&cloud.membership).unwrap();
    let code = client_a.create_link().expect("link");
    let relay_key = DeviceKey::generate().unwrap();
    let relay_public = relay_key.public_key().to_vec();
    let answer_public = decode_b64u(ANSWER_PUBLIC).unwrap();
    let name = link_device_name("Test iPhone", &answer_public).unwrap();
    let channel = PairingChannel::generate(&code.link).unwrap();
    let pq = approval_fixture::ApprovalKey::new();
    let capsule = pq.capsule(
        &channel,
        &cloud.membership.team_id,
        relay_key.public_key(),
        &name,
    );
    let pending = PendingJoin::request_via_enrolled(
        &channel.link(&code.link),
        "",
        &name,
        relay_key,
        None,
        &capsule,
    )
    .expect("join");
    let links = client_a.pending_links(Some(&code)).expect("links");
    assert_eq!(
        links[0].device_name, name,
        "the relay keeps the name with the key"
    );
    let device = client_a.confirm_link(&links[0]).expect("confirm");
    let joined = pending.poll().expect("poll").expect("confirmed");
    let row = {
        let mut guard = cloud.shared_a.lock().unwrap();
        let vault = guard.as_mut().unwrap();
        approval_fixture::register(vault, PASS, &channel, &links[0], device.id)
    };
    assert_eq!(row.kind, TrustedDeviceKind::Iphone);
    assert_eq!(row.name, "Test iPhone");
    assert_eq!(row.sign_key, relay_public);
    assert_eq!(row.answer_key.as_deref(), Some(answer_public.as_slice()));
    assert_eq!(row.relay_devices[&cloud.membership.team_id], device.id);
    // A Mac's link carries no answer key: the confirming Mac writes no row for it.
    {
        let mut guard = cloud.shared_a.lock().unwrap();
        let vault = guard.as_mut().unwrap();
        assert_eq!(
            register_linked_device(vault, &cloud.membership.team_id, 9, "Mac mini", &[4u8; 65])
                .unwrap(),
            None
        );
    }

    // Mac A asks; the iPhone approves with Face ID (its answer key) and it counts.
    let queue = Arc::new(ApprovalQueue::new());
    let _worker = QuestionsWorker::start(
        Arc::clone(&queue),
        Arc::clone(&cloud.shared_a),
        OwnerGate::new(Arc::clone(&cloud.shared_a), None),
        QuestionsConfig {
            question_wait: Duration::from_secs(300),
            tick: Duration::from_millis(50),
            device_name: "Synthetic MacBook".to_owned(),
            ..fast_polls()
        },
    );
    let (agent, items, epoch) = {
        let mut guard = cloud.shared_a.lock().unwrap();
        let vault = guard.as_mut().unwrap();
        let shop = vault
            .add(secret_item("Shop database", SHOP_SECRET))
            .unwrap()
            .id;
        let api = vault.add(secret_item("API token", API_SECRET)).unwrap().id;
        let agent = vault.register_agent("claude-code").unwrap().0.id;
        (agent, [shop, api], vault.epoch())
    };
    let run = contract_run(0, items, contract_answers());
    let waiting = {
        let queue = Arc::clone(&queue);
        std::thread::spawn(move || {
            queue.wait_for_question(run, agent, epoch, [0; 32], Duration::from_secs(60), || true)
        })
    };
    let phone = {
        let guard = cloud.shared_a.lock().unwrap();
        let vault = guard.as_ref().unwrap();
        Answerer {
            pq: Some(pq),
            enrollment: Some(vault.owner_approval_enrollment(&row.uuid).unwrap().unwrap()),
            client: QuestionsClient::from_member(joined.member()),
            keys: vec![vault.question_key().unwrap().unwrap()],
            devices: vault.trusted_devices().unwrap(),
            uuid: row.uuid.clone(),
            team: cloud.membership.team_id.clone(),
        }
    };
    let opened = phone.next(&[]);
    let approve = prepare_answer(&opened, &phone.uuid, Choice::ApproveOnce, now()).unwrap();
    let signature = phone.question_signature(approve.text.as_bytes());
    send_answer(&phone.client, &opened, &approve, &signature, &phone.keys).unwrap();
    let ended = settled(waiting);
    assert_eq!(ended.outcome, ApprovalOutcome::Approved);
    assert_eq!(ended.method, Some(CheckMethod::Remote));
}

/// A second Mac of a vault in iCloud Drive never makes a second questions team: it joins
/// the team of the vault with a link that Mac A confirms.
#[test]
fn a_second_mac_joins_the_questions_team_of_the_vault() {
    use apassy::relay::membership::{
        create_questions_team, existing_questions_team, join_questions_team,
    };
    use apassy::vault::{MembershipPurpose, RelayMembership};
    let cloud = cloud();
    let team = cloud.membership.team_id.clone();
    let mut vault_b = Vault::open(&cloud.path_b).expect("open");
    vault_b.unlock(PASS).expect("unlock");
    // The sync of a vault never carries the local table of the memberships: the copy of
    // the file does, so B drops A's key first.
    assert!(vault_b.remove_relay_membership(&team).unwrap());
    assert_eq!(
        questions_availability(&vault_b).unwrap(),
        QuestionsAvailability::JoinTeam {
            team_id: team.clone()
        }
    );
    assert_eq!(
        existing_questions_team(&vault_b).unwrap(),
        Some(team.clone())
    );
    // No second team: refused before the relay is asked.
    assert!(matches!(
        create_questions_team(
            &mut vault_b,
            &cloud.relay.url,
            &cloud.relay.team_code(),
            "Personal",
            "Synthetic Mac mini",
        ),
        Err(apassy::sync::SyncError::AlreadyEnabled)
    ));
    let other = new_questions_team(
        &cloud.relay.url,
        &cloud.relay.team_code(),
        "Personal",
        "Synthetic Mac mini",
    )
    .expect("a team on the relay");
    assert!(matches!(
        adopt_questions_team(&mut vault_b, &other, "Synthetic Mac mini"),
        Err(apassy::sync::SyncError::AlreadyEnabled)
    ));
    assert!(matches!(
        join_questions_team(&mut vault_b, &other, "Synthetic Mac mini"),
        Err(apassy::sync::SyncError::AlreadyEnabled)
    ));
    assert!(questions_membership(&vault_b).unwrap().is_none());

    // B joins with a link of A; A confirms (after its owner check in the app).
    let client_a = QuestionsClient::from_membership(&cloud.membership).unwrap();
    let code = client_a.create_link().expect("link");
    let pending = PendingJoin::request(&code.link, "", "Synthetic Mac mini").expect("join");
    let links = client_a.pending_links(Some(&code)).expect("links");
    client_a.confirm_link(&links[0]).expect("confirm");
    let joined = pending.poll().expect("poll").expect("confirmed");
    let member = joined.member();
    let membership = RelayMembership {
        team_id: member.team_id().to_owned(),
        relay_url: member.relay_url().to_owned(),
        device_id: member.device_id().unwrap(),
        public_key: member.public_key().to_vec(),
        key_pkcs8: joined.key_pkcs8().unwrap(),
        purposes: BTreeSet::from([MembershipPurpose::Questions]),
        created_at: 0,
        pin: None,
        alt: Vec::new(),
    };
    let me = join_questions_team(&mut vault_b, &membership, "Synthetic Mac mini").expect("join");
    assert_eq!(me.kind, TrustedDeviceKind::Mac);
    assert_eq!(me.relay_devices[&team], membership.device_id);
    assert_eq!(
        questions_availability(&vault_b).unwrap(),
        QuestionsAvailability::On {
            team_id: team.clone()
        }
    );
    assert_eq!(
        client_a.devices().unwrap().len(),
        2,
        concat!("one team, two ", apassy::computers!())
    );
}

/// The JSON `body` without its string values that are long base64url text (random
/// nonces, keys, signatures, and ciphertext). A body that is not JSON stays as it is.
fn without_random_values(body: &str) -> String {
    fn strip(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text)
                if text.len() >= 22
                    && text.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
                    }) =>
            {
                text.clear();
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(strip),
            serde_json::Value::Object(fields) => fields.values_mut().for_each(strip),
            _ => {}
        }
    }
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(mut value) => {
            strip(&mut value);
            value.to_string()
        }
        Err(_) => body.to_owned(),
    }
}

/// MCP cancellation must withdraw the question on the Mac and settle the exact
/// encrypted question already delivered to an iPhone through the fake relay.
#[test]
fn mcp_cancellation_settles_the_iphone_relay_question() {
    use apassy::agent::{client, wire::Action};
    use apassy::broker::{BrokerOptions, http::TlsClient, server};
    let mut world = world(true);
    let phone = world.iphone();
    let token = world.with_a(|vault| {
        vault
            .set_env_binding(world.items[1], "SYNTHETIC_API", "token")
            .unwrap();
        let (agent, token) = vault.register_agent("Synthetic MCP relay test").unwrap();
        vault.set_agent_sees_all(agent.id, true).unwrap();
        token
    });
    world.worker.stop();
    let mut options = BrokerOptions::with_tls(TlsClient::platform().unwrap());
    options.approval_timeout = Duration::from_secs(10);
    options.run_timeout = Duration::from_secs(2);
    let broker = server::start_with(
        Arc::clone(&world.shared_a),
        &world._root.path().join("broker/run.sock"),
        options,
    )
    .unwrap();
    world.queue = Arc::clone(broker.approvals());
    world.worker = QuestionsWorker::start(
        Arc::clone(&world.queue),
        Arc::clone(&world.shared_a),
        OwnerGate::new(Arc::clone(&world.shared_a), None),
        QuestionsConfig {
            tick: Duration::from_millis(20),
            feed: false,
            ..fast_polls()
        },
    );
    let socket = broker.socket_path().to_owned();
    let caller_token = token.expose().to_owned();
    let item = world.items[1];
    let cwd = world.a.data.display().to_string();
    let operation_id = "1234567890abcdef1234567890abcdef";
    let waiting = std::thread::spawn(move || {
        client::send(
            &socket,
            &caller_token,
            Action::Tracked {
                operation_id: operation_id.into(),
                idempotency_key: Some("relay-cancel".into()),
                action: Box::new(Action::Run {
                    access_request_id: None,
                    codes: Default::default(),
                    items: vec![item],
                    command: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        "printf forbidden > cancelled.txt".into(),
                    ],
                    cwd,
                    purpose: "Synthetic cancellation test".into(),
                    path: None,
                    user_request: Some("Test cancellation".into()),
                }),
            },
        )
        .unwrap()
    });
    let opened = phone.next(&[]);
    let cancelled = client::send(
        broker.socket_path(),
        token.expose(),
        Action::CancelOperation {
            operation_id: operation_id.into(),
        },
    )
    .unwrap();
    assert_eq!(cancelled.result.unwrap()["may_have_run"], false);
    assert_eq!(waiting.join().unwrap().error.unwrap().code, "cancelled");
    assert!(world.queue.pending().is_empty());
    let deadline = Instant::now() + Duration::from_secs(10);
    while world.relay.question_state(&opened.record.qid).as_deref() != Some("settled") {
        assert!(
            Instant::now() < deadline,
            "the iPhone question was not withdrawn"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let record = phone
        .client
        .list(0, Duration::ZERO)
        .unwrap()
        .questions
        .into_iter()
        .find(|r| r.qid == opened.record.qid)
        .unwrap();
    assert_eq!(
        open_settle(&record, &phone.team, &phone.keys)
            .unwrap()
            .outcome,
        "invalidated"
    );
    let late = prepare_answer(&opened, &phone.uuid, Choice::Deny, now()).unwrap();
    assert_eq!(
        send_answer(
            &phone.client,
            &opened,
            &late,
            &phone.sign(late.text.as_bytes()),
            &phone.keys
        )
        .unwrap_err(),
        AnswerError::AlreadyAnswered
    );
    assert!(!world.a.data.join("cancelled.txt").exists());
}

// ---- Credential requests (ADR 0049, contract relay-credential-request-v1). ----

mod credential_requests {
    use super::*;
    use apassy::agent::wire::RequestFieldSpec;
    use apassy::questions::credential_request::{
        self as credential, AnswerValue, SecretText, VerifiedCard,
    };
    use apassy::vault::agent_items::{CredentialRequestState, NewCredentialRequest};
    use apassy::vault::request_fields::{RequestField, normalize_fields};

    const CLIENT_ID: &str = "synthetic-relay-client-id-1";
    const CLIENT_SECRET: &str = "FAKE-relay-client-secret-canary-55";
    const OPERATION: &str = "answer credential request";
    const WATCH_UUID: &str = "3b8e0d52-9f4c-4a7b-8e3d-2c1f6a5b4d3e";
    const REMOVED_UUID: &str = "4c9f1e63-af5d-4b8c-9f4e-3d2a7b6c5e4f";
    const OTHER_UUID: &str = "5daf2f74-b06e-4c9d-a05f-4e3b8c7d6f50";

    fn fields() -> Vec<RequestField> {
        normalize_fields(&[
            RequestFieldSpec {
                name: "Client ID".into(),
                env_name: Some("SYNTH_CLIENT_ID".into()),
                secret: false,
                kind: None,
            },
            RequestFieldSpec {
                name: "Client secret".into(),
                env_name: None,
                secret: true,
                kind: None,
            },
        ])
        .expect("fields")
    }

    fn values(secret: &str) -> Vec<AnswerValue> {
        vec![
            AnswerValue {
                name: "Client ID".into(),
                value: SecretText::new(CLIENT_ID.into()),
            },
            AnswerValue {
                name: "Client secret".into(),
                value: SecretText::new(secret.into()),
            },
        ]
    }

    /// An answer of `by`, signed with `sign`.
    fn signed(
        card: &VerifiedCard,
        by: &str,
        kind: credential::Choice,
        values: Vec<AnswerValue>,
        time: u64,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> credential::Answer {
        let mut answer =
            credential::Answer::prepare(card, by, kind, values, time).expect("prepare");
        answer.signature = encode_b64u(&sign(&answer.message(card).expect("message")));
        answer
    }

    /// A v2 save from the exact phone enrolled by the real owner-confirmed fixture.
    fn owner_save(
        card: &VerifiedCard,
        phone: &Answerer,
        values: Vec<AnswerValue>,
        time: u64,
    ) -> credential::Answer {
        let mut answer =
            credential::Answer::prepare(card, &phone.uuid, credential::Choice::Save, values, time)
                .unwrap();
        answer.v = 2;
        sign_owner_save(card, phone, &mut answer);
        answer
    }

    fn sign_owner_save(card: &VerifiedCard, phone: &Answerer, answer: &mut credential::Answer) {
        answer.signature = encode_b64u(&phone.owner_signature(
            &answer.message(card).unwrap(),
            apassy::questions::owner_approval_v2::Purpose::CredentialSave,
            answer.expires_at,
        ));
    }

    impl World {
        /// An agent's credential request on Mac A, with its fields, while the agent's
        /// call waits (the broker remembers both).
        fn credential_request(&self, name: &str) -> u64 {
            self.with_a(|vault| {
                let id = vault
                    .open_credential_request(&NewCredentialRequest {
                        agent_id: self.agent,
                        agent_name: "claude-code".into(),
                        project_key: String::new(),
                        project_label: "shop".into(),
                        name: name.into(),
                        purpose: "Sign in with the synthetic provider.".into(),
                        where_to_get: "https://console.example.test/keys".into(),
                        folder: None,
                    })
                    .expect("request");
                vault.remember_request_fields(id, &fields(), now() + 300);
                id
            })
        }

        fn vault_id(&self) -> String {
            self.with_a(|vault| vault.sync_identity().unwrap().vault_id)
        }

        /// A device of `kind` that joined the team, registered in vault A with
        /// `answer_public` as its answer key.
        fn device_named(
            &self,
            _uuid: &str,
            name: &str,
            kind: TrustedDeviceKind,
            answer_public: &[u8],
        ) -> Answerer {
            let relay_key = DeviceKey::generate().expect("key");
            let link_name = match kind {
                TrustedDeviceKind::Iphone => {
                    apassy::questions::device_link::link_device_name(name, answer_public)
                }
                TrustedDeviceKind::Watch => {
                    apassy::questions::device_link::watch_link_device_name(name, answer_public)
                }
                TrustedDeviceKind::Mac => panic!("a Mac has no phone/Watch approval enrollment"),
            }
            .unwrap();
            let client = self.with_a(|vault| {
                QuestionsClient::from_membership(&questions_membership(vault).unwrap().unwrap())
                    .unwrap()
            });
            let code = client.create_link().unwrap();
            let channel = PairingChannel::generate(&code.link).unwrap();
            let pq = approval_fixture::ApprovalKey::new();
            let capsule = pq.capsule(&channel, &self.team, relay_key.public_key(), &link_name);
            let pending = PendingJoin::request_via_enrolled(
                &channel.link(&code.link),
                "",
                &link_name,
                relay_key,
                None,
                &capsule,
            )
            .unwrap();
            let links = client.pending_links(Some(&code)).unwrap();
            let added = client.confirm_link(&links[0]).unwrap();
            let joined = pending.poll().unwrap().unwrap();
            let device = self.with_a(|vault| {
                approval_fixture::register(vault, PASS, &channel, &links[0], added.id)
            });
            let (enrollment, keys, devices) = self.with_a(|vault| {
                (
                    vault
                        .owner_approval_enrollment(&device.uuid)
                        .unwrap()
                        .unwrap(),
                    vec![vault.question_key().unwrap().unwrap()],
                    vault.trusted_devices().unwrap(),
                )
            });
            Answerer {
                pq: Some(pq),
                enrollment: Some(enrollment),
                client: QuestionsClient::from_member(joined.member()),
                keys,
                devices,
                uuid: device.uuid,
                team: self.team.clone(),
            }
        }

        /// The Activity lines of the credential answers, newest first.
        fn credential_lines(&self) -> Vec<String> {
            self.with_a(|vault| {
                vault
                    .recent_activity(200)
                    .unwrap()
                    .into_iter()
                    .filter(|row| row.operation == OPERATION)
                    .map(|row| row.reason)
                    .collect()
            })
        }

        fn wait_credential_lines(&self, count: usize) -> Vec<String> {
            let start = Instant::now();
            loop {
                let lines = self.credential_lines();
                if lines.len() >= count {
                    return lines;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "{count} lines, got {lines:?}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        fn request_state(&self, id: u64) -> CredentialRequestState {
            self.with_a(|vault| vault.credential_request(id).unwrap().state)
        }
    }

    impl Answerer {
        /// The next open credential card not in `seen`, checked as an iPhone checks it.
        fn next_credential(&self, vault_id: &str, seen: &[String]) -> VerifiedCard {
            let start = Instant::now();
            loop {
                let list = self.client.list(0, Duration::from_secs(2)).expect("list");
                for record in list
                    .questions
                    .iter()
                    .filter(|record| record.state == "open" && !seen.contains(&record.qid))
                {
                    let aad = card_aad(
                        &self.team,
                        &record.qid,
                        &record.key_id,
                        &record.to,
                        record.expires_at,
                    );
                    let Some(plain) = record.card().open(&self.keys[0], &aad) else {
                        continue;
                    };
                    assert!(credential::is_credential_card(&plain));
                    // A credential card never opens as a run card.
                    assert!(
                        open_question(record, &self.team, &self.keys, &self.devices, now())
                            .is_err()
                    );
                    let asker = self
                        .devices
                        .iter()
                        .find(|device| {
                            device.kind == TrustedDeviceKind::Mac
                                && device.relay_devices.get(&self.team)
                                    == Some(&record.from_device_id)
                        })
                        .expect("the asking Mac");
                    let context = credential::Context {
                        vault_id,
                        team_id: &self.team,
                        qid: &record.qid,
                        key_id: &record.key_id,
                        asker: &asker.uuid,
                        relay_device_id: record.from_device_id,
                        expires_at: record.expires_at,
                    };
                    return credential::verify_card(&plain, &asker.sign_key, &context, now())
                        .expect("the card verifies");
                }
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "no credential card came"
                );
            }
        }

        fn post_credential(
            &self,
            card: &VerifiedCard,
            answer: &credential::Answer,
        ) -> Result<apassy::questions::AnswerReceipt, QuestionsError> {
            let key = &self.keys[0];
            let device_id = self.client.device_id().expect("device id");
            let sealed = Sealed::new(
                key,
                &answer_aad(&self.team, &card.card.qid, &key.key_id(), device_id),
                &credential::padded(&serde_json::to_vec(answer).expect("answer")).expect("pad"),
            )
            .expect("seal");
            self.client.post_answer(&card.card.qid, &sealed)
        }
    }

    /// The asking Mac publishes the card of a waiting request (fields, no value); a wrong
    /// key, another card's digest, changed values, an Apple Watch, a removed device, a
    /// sender that is not the stamped device, and a signature from the future are each
    /// refused with an Activity line; a valid iPhone answer saves the item as a paste on
    /// the Mac would, the Mac settles the card, and the old answer never counts for a new
    /// card. No value shows anywhere.
    #[test]
    fn only_a_valid_iphone_answer_saves_a_credential_request() {
        let world = world(true);
        let vault_id = world.vault_id();
        let phone = world.iphone();
        let watch = world.device_named(
            WATCH_UUID,
            "Test Watch",
            TrustedDeviceKind::Watch,
            &decode_b64u(ANSWER_PUBLIC).unwrap(),
        );
        let removed_key = DeviceKey::generate().unwrap();
        let removed = world.device_named(
            REMOVED_UUID,
            "Old iPhone",
            TrustedDeviceKind::Iphone,
            removed_key.public_key(),
        );
        let other = world.device_named(
            OTHER_UUID,
            "Other iPhone",
            TrustedDeviceKind::Iphone,
            &decode_b64u(ANSWER_PUBLIC).unwrap(),
        );
        let request = world.credential_request("Synthetic rejected signatures");
        let card = phone.next_credential(&vault_id, &[]);
        let mut seen = vec![card.card.qid.clone()];
        assert_eq!(
            card.card.request_fields().unwrap(),
            fields(),
            "the list survives"
        );
        assert_eq!(card.card.request_id, request.to_string());
        assert_eq!(card.card.agent.name, "claude-code");
        assert_eq!(card.card.project, "shop");
        assert!(!String::from_utf8_lossy(&card.body).contains(CLIENT_SECRET));
        let save = credential::Choice::Save;

        // 1. A save signed with the relay key instead of the Face ID answer key.
        let wrong_key = signed(
            &card,
            &phone.uuid,
            save,
            values(CLIENT_SECRET),
            now(),
            |m| phone.sign(m),
        );
        phone
            .post_credential(&card, &wrong_key)
            .expect("relay takes it");
        // A historical P-256 answer-key proof also cannot grant a Save.
        let classical = signed(
            &card,
            &phone.uuid,
            save,
            values(CLIENT_SECRET),
            now(),
            |m| answer_key().sign(m).unwrap(),
        );
        phone
            .post_credential(&card, &classical)
            .expect("relay takes it");
        // 2. A valid PQ signature that names another card's digest.
        let mut other_digest = owner_save(&card, &phone, values(CLIENT_SECRET), now());
        other_digest.digest = "0".repeat(64);
        sign_owner_save(&card, &phone, &mut other_digest);
        phone
            .post_credential(&card, &other_digest)
            .expect("relay takes it");
        // A sender gets only three attempts per question. Keep all rejection cases,
        // but give the independent context cases their own request and answer budget.
        world.wait_credential_lines(3);
        assert_eq!(world.request_state(request), CredentialRequestState::Open);
        let rejected_signatures = request;
        // The worker deliberately publishes only one credential card at a time.
        // Dismiss locally after proving rejection, then let its normal settle free it.
        world.with_a(|vault| {
            vault
                .settle_credential_request(
                    request,
                    apassy::vault::agent_items::RequestOutcome::Dismissed,
                )
                .unwrap()
        });
        let request = world.credential_request("Synthetic rejected contexts");
        let card = phone.next_credential(&vault_id, &seen);
        seen.push(card.card.qid.clone());
        assert_eq!(card.card.request_id, request.to_string());
        // 3. A value changed after a legitimate PQ signature.
        let mut changed = owner_save(&card, &phone, values(CLIENT_SECRET), now());
        changed.values[1].value = SecretText::new("FAKE-changed-after-signing".into());
        phone
            .post_credential(&card, &changed)
            .expect("relay takes it");
        // 4. An Apple Watch: it cannot paste, and the Mac refuses its row.
        let from_watch = signed(
            &card,
            &watch.uuid,
            save,
            values(CLIENT_SECRET),
            now(),
            |m| answer_key().sign(m).unwrap(),
        );
        watch
            .post_credential(&card, &from_watch)
            .expect("relay takes it");
        // 4b. An answer sealed for another team does not open, and still gets a line.
        let key = &watch.keys[0];
        let sealed = Sealed::new(
            key,
            &answer_aad(
                "t_other_team",
                &card.card.qid,
                &key.key_id(),
                watch.client.device_id().unwrap(),
            ),
            &credential::padded(&serde_json::to_vec(&from_watch).unwrap()).unwrap(),
        )
        .unwrap();
        watch
            .client
            .post_answer(&card.card.qid, &sealed)
            .expect("relay takes it");
        // 5. A removed enrolled iPhone with a valid PQ proof remains refused.
        let from_removed = owner_save(&card, &removed, values(CLIENT_SECRET), now());
        world.with_a(|vault| assert!(vault.remove_trusted_device(&removed.uuid).unwrap()));
        removed
            .post_credential(&card, &from_removed)
            .expect("relay takes it");
        // 6. A valid phone proof posted by a different stamped relay device.
        let relayed = owner_save(&card, &phone, values(CLIENT_SECRET), now());
        other
            .post_credential(&card, &relayed)
            .expect("relay takes it");
        // 7. A valid PQ signature with a future timestamp.
        let early = owner_save(&card, &other, values(CLIENT_SECRET), now() + 60);
        other
            .post_credential(&card, &early)
            .expect("relay takes it");
        let lines = world.wait_credential_lines(9);
        assert!(
            lines.iter().all(|line| line.contains("did not count")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("Apple Watch")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("does not open")),
            "{lines:?}"
        );
        assert_eq!(world.request_state(request), CredentialRequestState::Open);

        assert_eq!(
            world.request_state(rejected_signatures),
            CredentialRequestState::Dismissed
        );
        world.with_a(|vault| {
            vault
                .settle_credential_request(
                    request,
                    apassy::vault::agent_items::RequestOutcome::Dismissed,
                )
                .unwrap()
        });
        assert_eq!(
            world.request_state(request),
            CredentialRequestState::Dismissed
        );

        // 8. A separate legitimate request has an untouched answer budget. Every value
        // is saved as one item with its variables; none of the rejected requests saved.
        let request = world.credential_request("Synthetic OAuth client");
        let card = phone.next_credential(&vault_id, &seen);
        seen.push(card.card.qid.clone());
        assert_eq!(card.card.request_id, request.to_string());
        let good = owner_save(&card, &other, values(CLIENT_SECRET), now());
        other.post_credential(&card, &good).expect("relay takes it");
        let start = Instant::now();
        while world.request_state(request) == CredentialRequestState::Open {
            assert!(start.elapsed() < Duration::from_secs(20), "not saved");
            std::thread::sleep(Duration::from_millis(50));
        }
        let item = world.with_a(|vault| {
            let saved = vault.credential_request(request).unwrap();
            assert_eq!(saved.state, CredentialRequestState::Saved);
            let item = saved.item_id.expect("item");
            let envs: Vec<String> = vault
                .field_envs(item)
                .unwrap()
                .into_iter()
                .map(|field| field.env_name)
                .collect();
            assert_eq!(
                envs,
                ["SYNTHETIC_OAUTH_CLIENT_CLIENT_SECRET", "SYNTH_CLIENT_ID"]
            );
            let binding = vault.process_binding(item).unwrap().expect("bound");
            assert_eq!(
                vault.reveal(item, &binding.field).unwrap().expose(),
                CLIENT_SECRET
            );
            item
        });
        assert!(
            world
                .credential_lines()
                .first()
                .is_some_and(|line| line.contains("was saved on"))
        );
        // The signed settle names the device that answered.
        let start = Instant::now();
        let receipt = loop {
            let list = phone.client.list(0, Duration::from_secs(1)).expect("list");
            if let Some(record) = list
                .questions
                .iter()
                .find(|record| record.qid == card.card.qid && record.state == "settled")
            {
                let settle = record.settle.as_ref().expect("settle").sealed();
                let plain = settle
                    .open(
                        &phone.keys[0],
                        &settle_aad(&world.team, &card.card.qid, &settle.key_id),
                    )
                    .expect("opens");
                let mac = phone
                    .devices
                    .iter()
                    .find(|device| device.uuid == card.card.asker.device)
                    .unwrap();
                break credential::verify_receipt(&plain, &mac.sign_key, &card).expect("signed");
            }
            assert!(start.elapsed() < Duration::from_secs(20), "no settle");
        };
        assert_eq!(receipt.outcome, credential::Outcome::Saved);
        assert_eq!(receipt.answered_by, other.uuid);
        assert_eq!(receipt.device_kind, credential::DeviceKind::Iphone);

        // 9. A replay of the good answer for a new card of a new request never counts.
        let second = world.credential_request("Synthetic second client");
        let next = phone.next_credential(&vault_id, &seen);
        assert_eq!(next.card.request_id, second.to_string());
        let lines = world.credential_lines().len();
        // The same device posts it again: the card digest and the qid in it differ.
        other.post_credential(&next, &good).expect("relay takes it");
        world.wait_credential_lines(lines + 1);
        assert_eq!(world.request_state(second), CredentialRequestState::Open);

        // No value in the activity, the decision log, the history, the requests, the
        // view, or a question.
        world.with_a(|vault| {
            let text = format!(
                "{:?}{:?}{:?}{:?}{:?}",
                vault.recent_activity(500).unwrap(),
                vault.decision_log().unwrap(),
                vault
                    .item_events(item, apassy::vault::MAX_ITEM_EVENTS)
                    .unwrap(),
                vault.credential_requests(false).unwrap(),
                world.queue.pending(),
            );
            for value in [CLIENT_SECRET, "FAKE-changed-after-signing"] {
                assert!(!text.contains(value), "a value leaks");
            }
        });
        assert!(!format!("{:?}", world.worker.view()).contains(CLIENT_SECRET));
    }

    /// The relay is untrusted and can post any number of answers that do not open: the
    /// first three get a line each, then one line says that more came, and no more.
    #[test]
    fn junk_answers_get_a_bounded_number_of_lines() {
        let world = world(true);
        let vault_id = world.vault_id();
        let phone = world.iphone();
        let other = world.device_named(
            OTHER_UUID,
            "Other iPhone",
            TrustedDeviceKind::Iphone,
            &decode_b64u(ANSWER_PUBLIC).unwrap(),
        );
        let request = world.credential_request("Synthetic junk target");
        let card = phone.next_credential(&vault_id, &[]);
        let junk = |device: &Answerer| {
            let key = &device.keys[0];
            let sealed = Sealed::new(
                key,
                &answer_aad(
                    "t_other_team",
                    &card.card.qid,
                    &key.key_id(),
                    device.client.device_id().unwrap(),
                ),
                &[b' '; 1024],
            )
            .unwrap();
            device
                .client
                .post_answer(&card.card.qid, &sealed)
                .expect("relay takes it");
        };
        for _ in 0..3 {
            junk(&phone);
        }
        for _ in 0..2 {
            junk(&other);
        }
        let lines = world.wait_credential_lines(4);
        assert!(lines[0].contains("logs no more"), "{lines:?}");
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(
            world.credential_lines().len(),
            4,
            "the fifth writes nothing"
        );
        assert_eq!(world.request_state(request), CredentialRequestState::Open);
    }

    #[test]
    fn an_enrolled_mac_saves_exact_owner_confirmed_values_on_the_asking_mac() {
        let world = world(true);
        let worker_b = QuestionsWorker::start(
            Arc::new(ApprovalQueue::new()),
            Arc::clone(&world.shared_b),
            OwnerGate::new(Arc::clone(&world.shared_b), None),
            QuestionsConfig {
                question_wait: Duration::from_secs(300),
                tick: Duration::from_millis(50),
                device_name: "Synthetic Mac mini".into(),
                ..fast_polls()
            },
        );
        let request = world.credential_request("Synthetic Mac supplied client");
        let start = Instant::now();
        let answering = loop {
            let view = worker_b.view();
            if let Some(shown) = view
                .remote_credentials
                .iter()
                .find(|r| r.card.card.request_id == request.to_string())
            {
                break worker_b.credential_answering(shown.id).unwrap();
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "B did not receive credential card"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let exact = values(CLIENT_SECRET);
        assert_eq!(
            answering
                .send(credential::Choice::Save, exact.clone(), None)
                .unwrap_err(),
            AnswerError::NeedsOwnerCheck
        );
        let gate = OwnerGate::new(Arc::clone(&world.shared_b), None);
        let proof = gate
            .authorize(
                answering.owner_action(&exact).unwrap(),
                OwnerCheck::passphrase(PASS),
            )
            .unwrap();
        assert_eq!(
            answering
                .send(
                    credential::Choice::Save,
                    values("FAKE-changed-after-owner-check"),
                    Some(proof)
                )
                .unwrap_err(),
            AnswerError::NeedsOwnerCheck
        );
        assert_eq!(world.request_state(request), CredentialRequestState::Open);
        let proof = gate
            .authorize(
                answering.owner_action(&exact).unwrap(),
                OwnerCheck::passphrase(PASS),
            )
            .unwrap();
        answering
            .send(credential::Choice::Save, exact, Some(proof))
            .expect("normal enrolled Mac sender");
        let start = Instant::now();
        while world.request_state(request) == CredentialRequestState::Open {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "the asking Mac did not save"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        world.with_a(|vault| {
            let saved = vault.credential_request(request).unwrap();
            assert_eq!(saved.state, CredentialRequestState::Saved);
            let item = saved.item_id.unwrap();
            let binding = vault.process_binding(item).unwrap().unwrap();
            assert_eq!(
                vault.reveal(item, &binding.field).unwrap().expose(),
                CLIENT_SECRET
            );
            assert!(!format!("{:?}", vault.recent_activity(100).unwrap()).contains(CLIENT_SECRET));
        });
        let b = world.mac_b();
        let qid = &answering.request().card.card.qid;
        let client_a = world.with_a(|vault| {
            QuestionsClient::from_membership(&questions_membership(vault).unwrap().unwrap())
                .unwrap()
        });
        let posted = client_a.answers(qid, 0, Duration::ZERO).unwrap();
        assert_eq!(
            posted.answers.len(),
            1,
            "changed or unchecked values were never posted"
        );
        let record = &posted.answers[0];
        let plain = record
            .sealed()
            .open(
                &b.keys[0],
                &answer_aad(&world.team, qid, &record.key_id, record.device_id),
            )
            .unwrap();
        let answer = credential::Answer::parse(&plain).unwrap();
        assert_eq!(answer.v, 3);
        assert!(decode_b64u(&answer.signature).unwrap().starts_with(b"AMC2"));
        assert_eq!(answer.values[0].value.expose(), CLIENT_ID);
        assert_eq!(answer.values[1].value.expose(), CLIENT_SECRET);
        drop(worker_b);
    }

    #[test]
    fn a_prepared_mac_credential_save_is_refused_after_origin_root_revocation() {
        use apassy::sync::standalone_authority::{Action, Authority, RootPin, SignedRecord};
        use apassy::sync::{RelayUrl, post_json};
        use serde_json::{Value, json};
        let world = world(true);
        let b = world.mac_b();
        let request = world.credential_request("Synthetic revoked Mac client");
        let card = b.next_credential(&world.vault_id(), &[]);
        let exact = values(CLIENT_SECRET);
        let (action, epoch) = world.with_b(|vault| {
            (
                apassy::questions::mac_credential_proof::can_save(
                    vault,
                    &card,
                    &b.uuid,
                    exact.clone(),
                    now(),
                )
                .unwrap(),
                vault.epoch(),
            )
        });
        let proof = OwnerGate::new(Arc::clone(&world.shared_b), None)
            .authorize(action, OwnerCheck::passphrase(PASS))
            .unwrap();
        let prepared = apassy::questions::mac_credential_proof::prepare_live(
            &world.shared_b,
            &epoch,
            &b.client,
            &card,
            &b.uuid,
            exact,
            Some(proof),
        )
        .unwrap();
        let sender = world.with_a(|vault| vault.trusted_device(&b.uuid).unwrap().unwrap());
        let sender_id = b.client.device_id().unwrap();
        let owner = world.with_a(standalone_sync::owner);
        let root_membership = world.with_a(|vault| questions_membership(vault).unwrap().unwrap());
        let origin = RelayUrl::parse(&world.relay.url).unwrap();
        let post = |path: &str, body: Value| {
            let (status, bytes) = post_json(
                &origin,
                path,
                &serde_json::to_vec(&body).unwrap(),
                Duration::from_secs(5),
            )
            .unwrap();
            assert_eq!(status, 200);
            let envelope: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(envelope["ok"], true);
            envelope["result"].clone()
        };
        let challenge = post(
            "/v1/auth/challenge",
            json!({
                "team_id": world.team, "public_key": encode_b64u(&root_membership.public_key), "standalone_sync": true,
            }),
        );
        let known = &challenge["standalone_authority"];
        let pin: RootPin = serde_json::from_value(known["pin"].clone()).unwrap();
        let records: Vec<SignedRecord> = serde_json::from_value(known["records"].clone()).unwrap();
        assert_eq!(
            known["root_public_key"].as_str(),
            Some(owner.public_key().as_str())
        );
        let mut authority = Authority::bootstrap(pin, &owner.public_key(), &records).unwrap();
        assert!(authority.live_writer(sender_id).is_some());
        let revoke = owner
            .sign_record(
                authority
                    .next_record(Action::Revoke {
                        device_id: sender_id,
                    })
                    .unwrap(),
            )
            .unwrap();
        authority.apply(std::slice::from_ref(&revoke)).unwrap();
        let published = post(
            "/v1/standalone/authority",
            json!({"team_id": world.team, "records": [revoke]}),
        );
        assert_eq!(
            published["records"].as_array().unwrap().len(),
            authority.records().len()
        );
        assert!(authority.live_writer(sender_id).is_none());
        // No generic relay-row or local trusted-row cleanup hides the live root check.
        assert_eq!(
            world.with_a(|vault| vault.trusted_device(&b.uuid).unwrap().unwrap()),
            sender
        );
        assert!(world.relay.devices().contains(&sender_id));
        b.post_credential(&card, &prepared)
            .expect("generic carrier still accepts the bytes");
        let lines = world.wait_credential_lines(1);
        assert!(lines[0].contains("did not count"), "{lines:?}");
        assert_eq!(world.request_state(request), CredentialRequestState::Open);
        assert_eq!(
            world.with_a(|vault| vault.trusted_device(&b.uuid).unwrap().unwrap()),
            sender
        );
        assert!(world.relay.devices().contains(&sender_id));
    }

    /// Another Mac can read the card and dismiss it. A local owner check does not
    /// enroll that Mac for remote Save, so neither checked nor unchecked Save is sent.
    #[test]
    fn a_generic_questions_mac_cannot_offer_remote_save_but_can_dismiss() {
        let world = world(true);
        let vault_id = world.vault_id();
        let b = world.mac_b();
        // This is a genuine Questions-only join, with no protected standalone writer.
        let code = b.client.create_link().unwrap();
        let pending = PendingJoin::request(&code.link, "", "Generic Questions Mac").unwrap();
        let links = b.client.pending_links(Some(&code)).unwrap();
        b.client.confirm_link(&links[0]).unwrap();
        let joined = pending.poll().unwrap().unwrap();
        let member = joined.member();
        let membership = RelayMembership {
            team_id: world.team.clone(),
            relay_url: member.relay_url().into(),
            device_id: member.device_id().unwrap(),
            public_key: member.public_key().to_vec(),
            key_pkcs8: joined.key_pkcs8().unwrap(),
            purposes: BTreeSet::from([MembershipPurpose::Questions]),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        };
        world.with_a(|vault| {
            vault.remove_relay_membership(&world.team).unwrap();
            join_questions_team(vault, &membership, "Generic Questions Mac").unwrap();
        });
        world.worker.forget();
        let key = &b.keys[0];
        let created_at = now();
        let qid = apassy::questions::envelope::new_qid().unwrap();
        let card = credential::Card {
            vault_id: vault_id.clone(),
            team_id: world.team.clone(),
            qid: qid.clone(),
            key_id: key.key_id(),
            to: "member".into(),
            request_id: "7".into(),
            asker: credential::Asker {
                device: b.uuid.clone(),
                relay_device_id: b.client.device_id().unwrap(),
                name: "Synthetic Mac mini".into(),
            },
            vault_name: "vault".into(),
            agent: credential::Agent {
                id: "3".into(),
                name: "codex".into(),
            },
            name: "Synthetic OAuth client".into(),
            purpose: "Sign in with the synthetic provider.".into(),
            where_to_get: "https://console.example.test/keys".into(),
            where_domain: None,
            project: "shop".into(),
            fields: fields().iter().map(credential::CardField::of).collect(),
            created_at,
            expires_at: created_at + credential::LIFETIME,
        };
        let body = serde_json::to_vec(&card).unwrap();
        let signature = b
            .client
            .sign(&credential::body_signature_message("card", &body).unwrap())
            .unwrap();
        let wrapper = credential::SignedBody::new("card", &body, &signature).unwrap();
        let sealed = Sealed::new(
            key,
            &card_aad(&world.team, &qid, &key.key_id(), "member", card.expires_at),
            &serde_json::to_vec(&wrapper).unwrap(),
        )
        .unwrap();
        b.client
            .post_question(&qid, "member", card.expires_at, &sealed)
            .expect("B posts its card");
        let view = wait_for_receiver_view(&world, |view| !view.remote_credentials.is_empty());
        let shown = &view.remote_credentials[0];
        assert_eq!(shown.card.card.fields, card.fields, "the list survives");
        assert!(view.remote.is_empty(), "never a run question");
        let answering = world
            .worker
            .credential_answering(shown.id)
            .expect("answering");
        // No independently enrolled PQ Mac approval identity exists for this route.
        assert_eq!(
            answering
                .send(credential::Choice::Save, values(CLIENT_SECRET), None)
                .unwrap_err(),
            AnswerError::NeedsOwnerCheck
        );
        assert_eq!(
            answering.owner_action(&values(CLIENT_SECRET)).unwrap_err(),
            AnswerError::PostQuantumEnrollmentRequired
        );
        let refused = b
            .client
            .answers(&qid, 0, Duration::from_secs(2))
            .expect("answers");
        assert!(
            refused.answers.is_empty(),
            "a refused Save must send no values"
        );
        answering
            .send(credential::Choice::Dismiss, Vec::new(), None)
            .expect("a Mac can dismiss without granting authority");
        // B can still read the non-authority dismissal signed with A's relay key.
        let answers = b
            .client
            .answers(&qid, 0, Duration::from_secs(2))
            .expect("answers");
        let record = answers.answers.first().expect("an answer");
        let plain = record
            .sealed()
            .open(
                key,
                &answer_aad(&world.team, &qid, &key.key_id(), record.device_id),
            )
            .expect("opens");
        let answer = credential::Answer::parse(&plain).expect("parses");
        let mac_a = world.with_a(|vault| {
            vault
                .trusted_device_by_relay_id(&world.team, record.device_id)
                .unwrap()
                .unwrap()
        });
        let verified = VerifiedCard {
            card: card.clone(),
            body,
            digest: wrapper.digest.clone(),
        };
        answer
            .verify(&verified, &mac_a.sign_key, now())
            .expect("A signed it");
        assert_eq!(answer.kind, credential::Choice::Dismiss);
        assert!(answer.values.is_empty());
        assert!(!format!("{answer:?}").contains(CLIENT_SECRET));
    }
}
