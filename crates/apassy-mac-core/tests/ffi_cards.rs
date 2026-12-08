#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate};
use apassy::host::cards::{Card, CardEnd, CardTicket, FakeCardDesk, PeerGone};
use apassy_mac_core::{ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string};
use serde_json::{Value, json};

const PASS: &str = "synthetic card passphrase";
const WAIT: Duration = Duration::from_secs(8);

struct Client {
    mac: *mut ApassyMac,
    fake: FakeCardDesk,
    gate: OwnerGate,
    checks: Receiver<Value>,
    _dir: tempfile::TempDir,
}

impl Client {
    fn new() -> Self {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let config = json!({"data_dir":dir.path(),"start_broker":false,"log_decisions":false});
        let (mac, fake, gate) = ApassyMac::with_test_cards(&config.to_string()).unwrap();
        let (send, checks) = mpsc::channel();
        fake.capture_checks(move |event| {
            let _ = send.send(serde_json::to_value(event).unwrap());
        });
        let client = Self {
            mac: Box::into_raw(mac),
            fake,
            gate,
            checks,
            _dir: dir,
        };
        assert_eq!(
            client.ok(json!({
                "op":"vault_create","name":"Test","passphrase":PASS,"touch_id":false
            }))["state"],
            "unlocked"
        );
        client
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: this test owns a live handle. The request remains live through the call.
        let reply = unsafe { apassy_mac_call(self.mac, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: the core returns an owned NUL-terminated reply. Free it after decoding.
        let result = unsafe { serde_json::from_slice(CStr::from_ptr(reply).to_bytes()).unwrap() };
        unsafe { apassy_mac_free_string(reply) };
        result
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn snapshot(&self) -> Value {
        self.ok(json!({"op":"cards"}))
    }

    fn allow(&self, id: &Value) -> Value {
        self.ok(json!({"op":"card_answer", "id":id, "answer":"allow"}))
    }

    fn finish(&self, check: &Value, outcome: &str, passphrase: Option<&str>) -> Value {
        self.call(json!({
            "op":"owner_check_finish", "check_id":check["check_id"], "outcome":outcome,
            "passphrase":passphrase,
        }))
    }

    fn event(&self, kind: &str) -> Value {
        let event = self.checks.recv_timeout(WAIT).unwrap();
        assert_eq!(event["type"], kind, "{event}");
        event
    }

    fn post(&self, title: &str, gone: Option<PeerGone>) -> CardTicket {
        wait_for(|| {
            let mut ticket = self.fake.post(Card {
                source: "browser",
                title: title.into(),
                facts: vec!["Page: example.test".into(), "Account: Test account".into()],
                action: OwnerAction::OpenCliSession,
                fresh: true,
                deadline: Instant::now() + WAIT,
                peer_gone: gone.clone(),
            });
            match ticket.try_take() {
                None => Some(ticket),
                Some(CardEnd::Locked) => None, // Host poll has not seen the new vault yet.
                outcome => panic!("Unexpected card result: {outcome:?}"),
            }
        })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: this is the only owner of this handle.
        unsafe { apassy_mac_free(self.mac) };
    }
}

fn wait_for<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "The card did not reach its expected state."
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn cards_peer_hang_up_rejects_late_proof_and_reveals_next_card() {
    let client = Client::new();
    let gone = PeerGone::default();
    let mut first = client.post("First request", Some(gone.clone()));
    let first_id = client.snapshot()["questions"][0]["id"].clone();
    client.allow(&first_id);
    let check = client.event("check");
    assert_eq!(check["subject"], "card");
    assert_eq!(check["question"], first_id);

    let mut second = client.post("Second request", None);
    let rows = client.snapshot()["questions"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["id"], first_id);
    assert_eq!(rows[1]["title"], "Second request");
    assert_eq!(
        client.call(json!({
            "op":"card_answer","id":rows[1]["id"],"answer":"allow"
        }))["error"]["code"],
        "busy"
    );
    assert!(second.try_take().is_none());

    // A held owner check cannot block a different FFI call.
    assert_eq!(client.ok(json!({"op":"session"}))["state"], "unlocked");
    gone.set();
    assert_eq!(client.event("cancel")["check_id"], check["check_id"]);
    assert_eq!(
        client.finish(&check, "passed", None)["error"]["code"],
        "not_found"
    );
    assert!(matches!(first.try_take(), Some(CardEnd::PeerGone)));
    assert!(first.try_take().is_none());
    let proof = client
        .gate
        .authorize(
            OwnerAction::OpenCliSession,
            OwnerCheck::Passphrase(PASS.to_owned().into()),
        )
        .unwrap();
    assert!(
        client
            .fake
            .pending()
            .unwrap()
            .finish(CardEnd::Passed(proof))
    );
    assert!(matches!(second.try_take(), Some(CardEnd::Passed(_))));
}

#[test]
fn cards_lock_ends_the_waiting_card_and_rejects_its_reply() {
    let client = Client::new();
    let mut ticket = client.post("Request", None);
    let id = client.snapshot()["questions"][0]["id"].clone();
    client.allow(&id);
    let check = client.event("check");
    assert_eq!(client.ok(json!({"op":"lock"}))["state"], "locked");
    assert_eq!(client.event("cancel")["check_id"], check["check_id"]);
    assert_eq!(
        client.finish(&check, "passed", None)["error"]["code"],
        "not_found"
    );
    assert!(matches!(ticket.try_take(), Some(CardEnd::Locked)));
    assert_eq!(client.snapshot()["questions"], json!([]));
}

#[test]
fn cards_deny_after_three_incorrect_passphrases() {
    let client = Client::new();
    let mut ticket = client.post("Request", None);
    let id = client.snapshot()["questions"][0]["id"].clone();
    client.allow(&id);
    let check = client.event("check");
    assert_eq!(client.finish(&check, "use_passphrase", None)["ok"], true);
    for failure in 0..3 {
        let check = client.event("check");
        assert_eq!(check["method"], "passphrase");
        if failure > 0 {
            assert_eq!(check["error"], "wrong_passphrase");
        }
        assert_eq!(
            client.finish(&check, "passphrase", Some("synthetic incorrect passphrase"))["ok"],
            true
        );
    }
    assert!(matches!(wait_for(|| ticket.try_take()), CardEnd::Denied));
    assert!(client.checks.try_recv().is_err());
    assert_eq!(client.snapshot()["questions"], json!([]));
}

#[test]
fn cards_accept_the_correct_third_passphrase() {
    let client = Client::new();
    let mut ticket = client.post("Request", None);
    let id = client.snapshot()["questions"][0]["id"].clone();
    client.allow(&id);
    let check = client.event("check");
    assert_eq!(client.finish(&check, "use_passphrase", None)["ok"], true);
    for passphrase in [
        "synthetic incorrect passphrase",
        "synthetic incorrect passphrase",
        PASS,
    ] {
        let check = client.event("check");
        assert_eq!(check["method"], "passphrase");
        assert_eq!(
            client.finish(&check, "passphrase", Some(passphrase))["ok"],
            true
        );
    }
    assert!(matches!(wait_for(|| ticket.try_take()), CardEnd::Passed(_)));
}
