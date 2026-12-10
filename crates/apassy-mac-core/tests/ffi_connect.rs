#![cfg(all(target_os = "macos", debug_assertions))]

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use apassy::connect::{
    self as connect_api, ConnectAccount, ConnectClient, DeviceKeyError, DeviceKeyStore,
    JoinRequest, MemoryKeyStore, account_file, has_pending_join, has_pending_recovery,
};
use apassy::host::owner_prompt::OwnerPromptEvent;
use apassy::sync as relay_api;
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;

use fake_connect::FakeConnect;

const PASS: &str = "Synthetic account test vault";
const WAIT: Duration = Duration::from_secs(12);

#[derive(Default)]
struct Store {
    memory: MemoryKeyStore,
    refuse: AtomicBool,
}

impl DeviceKeyStore for Store {
    fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>, DeviceKeyError> {
        if self.refuse.load(Ordering::SeqCst) {
            Err(DeviceKeyError::Cancelled)
        } else {
            self.memory.read()
        }
    }

    fn store(&self, key: &[u8]) -> Result<(), DeviceKeyError> {
        self.memory.store(key)
    }

    fn delete(&self) -> Result<bool, DeviceKeyError> {
        self.memory.delete()
    }
}

struct Home {
    dir: tempfile::TempDir,
    store: Arc<Store>,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            store: Arc::new(Store::default()),
        }
    }

    fn file(&self) -> PathBuf {
        account_file(self.dir.path())
    }

    fn create(&self, service: &FakeConnect) -> (ConnectAccount, apassy::connect::RecoveryCode) {
        ConnectAccount::create(
            ConnectClient::new(&service.url).unwrap(),
            self.store.as_ref(),
            &self.file(),
            "Synthetic Account",
            "Synthetic Mac",
        )
        .unwrap()
    }

    fn open(&self, service: &FakeConnect) -> Core {
        let config = json!({
            "data_dir": self.dir.path(),
            "start_broker": false,
            "log_decisions": false,
            "updates": false
        });
        let (send_check, checks) = mpsc::channel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let topic_log = Arc::clone(&events);
        let check_log = Arc::clone(&events);
        let handle = ApassyMac::with_test_connect(
            &config.to_string(),
            self.store.clone(),
            service.url.clone(),
            move |topics| {
                topic_log
                    .lock()
                    .unwrap()
                    .push(json!({"topics":topics}).to_string())
            },
            Some(move |event: OwnerPromptEvent<'_>| {
                let wire = serde_json::to_value(event).unwrap();
                check_log.lock().unwrap().push(wire.to_string());
                let _ = send_check.send(wire);
            }),
        )
        .unwrap();
        Core {
            handle: Box::into_raw(handle),
            checks,
            events,
            replies: RefCell::new(Vec::new()),
        }
    }
}

struct Core {
    handle: *mut ApassyMac,
    checks: mpsc::Receiver<Value>,
    events: Arc<Mutex<Vec<String>>>,
    replies: RefCell<Vec<String>>,
}

impl Core {
    fn call(&self, request: Value) -> Value {
        let secret = request["op"] == "account_secret";
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: The core and the input live through the call.
        let reply = unsafe { apassy_mac_call(self.handle, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The reply lives until the call to apassy_mac_free_string.
        let text = unsafe { CStr::from_ptr(reply) }.to_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        if !secret || parsed["ok"] != true {
            self.replies.borrow_mut().push(text.to_owned());
        }
        // SAFETY: This is the last read of the reply.
        unsafe { apassy_mac_free_string(reply) };
        parsed
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert!(
            reply["ok"] == true,
            "Account operation failed with code {}.",
            reply["error"]["code"]
        );
        reply["result"].clone()
    }

    fn vault(&self) -> PathBuf {
        self.ok(json!({"op":"vault_create","name":"Work","passphrase":PASS,"touch_id":false}));
        let status = self.ok(json!({"op":"session"}));
        PathBuf::from(status["vault"]["path"].as_str().unwrap())
    }

    fn snapshot(&self) -> Value {
        self.ok(json!({"op":"account"}))
    }

    fn state(&self, expected: &str) -> Value {
        self.until(|snapshot| snapshot["state"] == expected)
    }

    fn flow(&self, attempt: u64, step: &str) -> Value {
        self.until(|snapshot| {
            snapshot["flow"]["attempt"] == attempt && snapshot["flow"]["step"] == step
        })["flow"]
            .clone()
    }

    fn until(&self, predicate: impl Fn(&Value) -> bool) -> Value {
        let start = Instant::now();
        loop {
            let state = self.snapshot();
            if predicate(&state) {
                return state;
            }
            // The snapshot holds no secret.
            assert!(
                start.elapsed() < WAIT,
                "Account op timed out with the snapshot {state}."
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn start(&self, request: Value) -> u64 {
        self.ok(request)["attempt"].as_u64().unwrap()
    }

    fn check(&self, attempt: u64, method: &str) -> Value {
        loop {
            let check = self.checks.recv_timeout(WAIT).expect("owner check");
            if check["subject"] == "account" && check["attempt"] == attempt {
                assert_eq!(check["method"], method);
                assert_eq!(check["fresh"], true);
                return check;
            }
        }
    }

    fn answer(&self, check: &Value, outcome: &str, passphrase: Option<&str>) -> Value {
        self.call(json!({
            "op":"owner_check_finish",
            "check_id":check["check_id"],
            "outcome":outcome,
            "passphrase":passphrase
        }))
    }

    fn pass(&self, attempt: u64) {
        let check = self.check(attempt, "touch_id");
        assert_eq!(self.answer(&check, "passed", None)["ok"], true);
    }

    fn cancel(&self, attempt: u64) {
        self.ok(json!({"op":"account_cancel","attempt":attempt}));
    }

    fn secret(&self, attempt: u64, kind: &str) -> Zeroizing<String> {
        Zeroizing::new(
            self.ok(json!({"op":"account_secret","attempt":attempt,"kind":kind}))["code"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    }

    fn no_leak(&self, code: &str) {
        assert!(!code.is_empty());
        for text in self
            .replies
            .borrow()
            .iter()
            .chain(self.events.lock().unwrap().iter())
        {
            assert!(
                !text.contains(code),
                "An account reply or event contains a secret."
            );
            assert!(
                !text.contains(PASS),
                "An account reply or event contains the vault passphrase."
            );
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: Core owns the only handle. Its callbacks live through free.
        unsafe { apassy_mac_free(self.handle) };
    }
}

fn wait_until(predicate: impl Fn() -> bool) {
    let start = Instant::now();
    while !predicate() {
        assert!(
            start.elapsed() < WAIT,
            "The fake service did not reach the expected state."
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_recovery_code_leaves_once_and_stays_unseen_until_acknowledged() {
    let service = FakeConnect::start();
    let home = Home::new();
    let core = home.open(&service);
    core.vault();
    assert_eq!(core.state("none")["can_recover"], true);

    let attempt = core.start(json!({"op":"account_create","name":"Account","device":"This Mac"}));
    core.flow(attempt, "show_code");
    let code = core.secret(attempt, "recovery_code");
    assert_eq!(
        core.call(json!({"op":"account_secret","attempt":attempt,"kind":"recovery_code"}))["error"]
            ["code"],
        "not_found"
    );
    core.state("open");
    assert_eq!(core.snapshot()["recovery"], "unseen");
    core.ok(json!({"op":"account_recovery_seen","attempt":attempt}));
    core.flow(attempt, "done");
    assert_eq!(core.snapshot()["recovery"], "ok");
    core.no_leak(&code);
}

#[test]
fn cancel_and_lock_erase_the_code_and_leave_the_unseen_notice() {
    let service = FakeConnect::start();
    let home = Home::new();
    let core = home.open(&service);
    core.vault();
    core.state("none");
    let attempt = core.start(json!({"op":"account_create","name":"Account","device":"This Mac"}));
    core.flow(attempt, "show_code");
    core.cancel(attempt);
    assert_eq!(
        core.call(json!({"op":"account_secret","attempt":attempt,"kind":"recovery_code"}))["ok"],
        false
    );
    assert_eq!(core.state("open")["recovery"], "unseen");

    let rotation = core.start(json!({"op":"account_new_code"}));
    core.pass(rotation);
    core.flow(rotation, "show_code");
    core.ok(json!({"op":"lock"}));
    assert_eq!(
        core.call(json!({"op":"account_secret","attempt":rotation,"kind":"recovery_code"}))["ok"],
        false
    );
    assert!(core.state("locked")["flow"].is_null());
    core.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(core.state("open")["recovery"], "unseen");
}

#[test]
fn sign_out_offline_changes_nothing() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let account_id = account.state().account_id.clone();
    let core = home.open(&service);
    core.vault();
    let state = core.state("open");
    let device = state["devices"][0]["id"].clone();
    assert_eq!(
        core.call(json!({"op":"account_device_remove","device":device}))["error"]["code"],
        "invalid_input"
    );
    let file = std::fs::read(home.file()).unwrap();
    let devices = service.live_devices(&account_id);
    service.answer_route_error("GET /v1/account", 502, "offline");
    let attempt = core.start(json!({"op":"account_sign_out"}));
    core.pass(attempt);
    assert_eq!(core.flow(attempt, "failed")["error"]["code"], "network");
    assert!(home.store.memory.has_key());
    assert!(std::fs::read(home.file()).unwrap() == file);
    assert_eq!(service.live_devices(&account_id), devices);
    assert_eq!(core.snapshot()["account_id"], account_id);

    service.clear_route_errors();
    let attempt = core.start(json!({"op":"account_sign_out"}));
    core.pass(attempt);
    core.flow(attempt, "done");
    core.state("none");
    assert!(!home.store.memory.has_key());
    assert!(!home.file().exists());
}

#[test]
fn a_refused_key_can_sign_in_and_a_removed_key_stays_until_forget() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let device = account.state().device_id.clone();
    home.store.refuse.store(true, Ordering::SeqCst);
    let core = home.open(&service);
    core.vault();
    core.state("signed_out");

    home.store.refuse.store(false, Ordering::SeqCst);
    core.ok(json!({"op":"account_sign_in"}));
    core.state("open");
    core.ok(json!({"op":"lock"}));
    service.revoke(&device);
    core.ok(json!({"op":"unlock","passphrase":PASS}));
    core.state("removed");
    assert!(home.file().exists() && home.store.memory.has_key());

    let attempt = core.start(json!({"op":"account_forget"}));
    core.flow(attempt, "done");
    core.state("none");
    assert!(!home.file().exists() && !home.store.memory.has_key());
}

#[test]
fn account_plans_checkout_and_portal_use_the_fake_service() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let account_id = &account.state().account_id;
    let core = home.open(&service);
    core.vault();
    core.state("open");
    assert_eq!(core.snapshot()["plan"]["status"], "none");
    let attempt = core.start(json!({"op":"account_plans"}));
    let offers = core.flow(attempt, "choose")["plans"]
        .as_array()
        .unwrap()
        .clone();
    assert!(offers.iter().all(|plan| plan["id"] == "personal"));
    assert!(offers.iter().any(|plan| plan["interval"] == "month"));
    assert!(offers.iter().any(|plan| plan["interval"] == "year"));

    let request = json!({"op":"account_checkout","plan":"personal","interval":"month"});
    let attempt = core.start(request.clone());
    let open = core.flow(attempt, "open_url");
    assert!(
        open["url"]
            .as_str()
            .unwrap()
            .starts_with("https://checkout.stripe.com/")
    );
    let waiting = core.flow(attempt, "waiting");
    assert_eq!(open["url"], waiting["url"]);
    assert_eq!(core.start(request), attempt);
    assert_eq!(
        core.call(json!({"op":"account_checkout","plan":"personal","interval":"year"}))["error"]["code"],
        "busy"
    );
    let checkout = service.checkouts();
    assert_eq!(checkout.len(), 1);
    assert!(service.complete_checkout(&checkout[0].0));
    core.flow(attempt, "done");
    assert_eq!(core.snapshot()["plan"]["status"], "active");

    let attempt = core.start(json!({"op":"account_portal"}));
    let portal = core.flow(attempt, "open_url");
    assert!(
        portal["url"]
            .as_str()
            .unwrap()
            .starts_with("https://billing.stripe.com/")
    );
    core.cancel(attempt);
    assert!(core.snapshot()["flow"].is_null());

    for status in ["pending", "past_due", "read_only", "suspended", "trialing"] {
        service.set_plan(
            account_id,
            json!({"plan":"personal","status":status,"entitled":false}),
        );
        core.ok(json!({"op":"account_refresh"}));
        core.until(|s| s["plan"]["status"] == status);
    }
}

#[test]
fn a_slow_account_request_leaves_session_reads_available() {
    let service = FakeConnect::start();
    let home = Home::new();
    home.create(&service);
    let core = home.open(&service);
    core.vault();
    core.state("open");
    let reads_answer_fast = || {
        for op in ["session", "account"] {
            let now = Instant::now();
            core.ok(json!({"op":op}));
            assert!(
                now.elapsed() < Duration::from_millis(200),
                "{op} waited for Connect"
            );
        }
    };

    // A refresh of the account waits at Connect.
    let count = service.count("GET /v1/account");
    service.slow_next_answers("GET /v1/account", 2, Duration::from_secs(3));
    core.ok(json!({"op":"account_refresh"}));
    wait_until(|| service.count("GET /v1/account") > count);
    reads_answer_fast();
    thread::sleep(Duration::from_millis(500));
    reads_answer_fast();

    // A new recovery code waits at Connect after the approved owner check.
    let count = service.count("POST /v1/account/recovery");
    service.slow_next_answers("POST /v1/account/recovery", 1, Duration::from_secs(3));
    // The held refresh ends first; until then the desk answers busy.
    let attempt = loop {
        let reply = core.call(json!({"op":"account_new_code"}));
        if reply["ok"] == true {
            break reply["result"]["attempt"].as_u64().unwrap();
        }
        assert_eq!(reply["error"]["code"], "busy");
        thread::sleep(Duration::from_millis(50));
    };
    core.pass(attempt);
    wait_until(|| service.count("POST /v1/account/recovery") > count);
    reads_answer_fast();
    core.flow(attempt, "show_code");
    core.cancel(attempt);
}

fn candidate(core: &Core, service: &FakeConnect, other: &Home) -> (u64, JoinRequest) {
    let link = core.start(json!({"op":"account_link"}));
    core.flow(link, "show_code");
    let code = core.secret(link, "link_code");
    assert_eq!(
        core.call(json!({"op":"account_secret","attempt":link,"kind":"link_code"}))["ok"],
        false
    );
    let joined = JoinRequest::start(
        ConnectClient::new(&service.url).unwrap(),
        other.store.as_ref(),
        &other.file(),
        &code,
        "Second Mac",
    )
    .unwrap();
    core.no_leak(&code);
    (link, joined)
}

#[test]
fn link_words_require_explicit_confirmation_and_a_refusal_sends_no_confirmation() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let account_id = &account.state().account_id;
    let core = home.open(&service);
    core.vault();
    core.state("open");

    let other = Home::new();
    let (attempt, joined) = candidate(&core, &service, &other);
    let pending = core.flow(attempt, "compare");
    assert_eq!(
        pending["words"],
        json!(joined.words().split_whitespace().collect::<Vec<_>>())
    );
    assert_eq!(pending["join"]["device"], "Second Mac");
    assert_eq!(service.live_devices(account_id).len(), 1);
    let join = pending["join"]["id"].as_str().unwrap();
    core.ok(json!({"op":"account_link_refuse","attempt":attempt,"join":join}));
    core.flow(attempt, "done");
    assert_eq!(service.count("POST /v1/account/devices/pending/"), 1);
    assert_eq!(service.live_devices(account_id).len(), 1);

    let (attempt, joined) = candidate(&core, &service, &other);
    let pending = core.flow(attempt, "compare");
    assert_eq!(
        pending["words"],
        json!(joined.words().split_whitespace().collect::<Vec<_>>())
    );
    core.ok(json!({"op":"account_link_confirm","attempt":attempt,"join":pending["join"]["id"]}));
    core.pass(attempt);
    core.flow(attempt, "done");
    let verified = core.until(|s| s["devices"].as_array().unwrap().len() == 2);
    let other_id = verified["devices"][1]["id"].clone();
    assert_eq!(verified["devices"][1]["removable"], true);
    let remove = core.start(json!({"op":"account_device_remove","device":other_id}));
    core.pass(remove);
    core.flow(remove, "done");
    core.until(|s| s["devices"].as_array().unwrap().len() == 1);
    assert_eq!(service.live_devices(account_id).len(), 1);
}

#[derive(Clone, Copy, Debug)]
enum FreshAction {
    Confirm,
    Remove,
    SignOut,
    Recover,
    NewCode,
    Delete,
    ForgetOld,
}

impl FreshAction {
    const ALL: [Self; 7] = [
        Self::Confirm,
        Self::Remove,
        Self::SignOut,
        Self::Recover,
        Self::NewCode,
        Self::Delete,
        Self::ForgetOld,
    ];

    fn calls(self, service: &FakeConnect) -> usize {
        match self {
            Self::Confirm => service.count("POST /v1/account/devices/pending/"),
            Self::Remove | Self::SignOut => service.count("DELETE /v1/account/devices/"),
            Self::Recover => service.count("POST /v1/account/recover"),
            Self::NewCode => service.count("POST /v1/account/recovery"),
            Self::Delete => service.count("DELETE /v1/account"),
            Self::ForgetOld => service.log().len(),
        }
    }

    fn prepare(
        self,
        core: &Core,
        service: &FakeConnect,
        other: &Home,
        recovery: Option<(String, Zeroizing<String>)>,
    ) -> u64 {
        match self {
            Self::Confirm | Self::Remove => {
                let (link, _) = candidate(core, service, other);
                let pending = core.flow(link, "compare");
                core.ok(json!({"op":"account_link_confirm","attempt":link,"join":pending["join"]["id"]}));
                if matches!(self, Self::Confirm) {
                    return link;
                }
                core.pass(link);
                core.flow(link, "done");
                let snapshot = core.until(|s| s["devices"].as_array().unwrap().len() == 2);
                core.start(
                    json!({"op":"account_device_remove","device":snapshot["devices"][1]["id"]}),
                )
            }
            Self::SignOut => core.start(json!({"op":"account_sign_out"})),
            Self::Recover => {
                let (id, code) = recovery.unwrap();
                core.start(json!({"op":"account_recover","account_id":id,"code":&*code,"device":"Recovery Mac"}))
            }
            Self::NewCode => core.start(json!({"op":"account_new_code"})),
            Self::Delete => core.start(json!({"op":"account_delete"})),
            Self::ForgetOld => core.start(json!({"op":"account_forget"})),
        }
    }
}

#[derive(Clone, Copy)]
enum Refusal {
    Cancelled,
    WrongPassphrase,
    Expired,
    Locked,
    Changed,
}

fn refusal_matrix(refusal: Refusal) {
    if matches!(refusal, Refusal::Expired) {
        // nextest runs each test in its own process.
        apassy::host::connect_account::desk::limit_owner_checks_for_tests(Some(
            Duration::from_secs(2),
        ));
    }
    for case in FreshAction::ALL {
        let service = FakeConnect::start();
        let home = Home::new();
        let other = Home::new();
        let recovery = match case {
            FreshAction::Recover => {
                let (account, code) = other.create(&service);
                service.revoke(&account.state().device_id);
                Some((account.state().account_id.clone(), code.words()))
            }
            FreshAction::ForgetOld => {
                std::fs::create_dir_all(home.file().parent().unwrap()).unwrap();
                std::fs::write(home.file(), "{}").unwrap();
                None
            }
            _ => {
                home.create(&service);
                None
            }
        };
        let core = home.open(&service);
        core.vault();
        core.state(match case {
            FreshAction::Recover => "none",
            FreshAction::ForgetOld => "old",
            _ => "open",
        });
        let attempt = case.prepare(&core, &service, &other, recovery);
        let check = core.check(attempt, "touch_id");
        let before = case.calls(&service);
        match refusal {
            Refusal::Cancelled => {
                core.cancel(attempt);
                core.until(|s| s["flow"].is_null());
                loop {
                    let event = core.checks.recv_timeout(WAIT).unwrap();
                    if event["type"] == "cancel" && event["check_id"] == check["check_id"] {
                        break;
                    }
                }
                assert_eq!(core.answer(&check, "passed", None)["ok"], false);
            }
            Refusal::WrongPassphrase => {
                assert_eq!(core.answer(&check, "use_passphrase", None)["ok"], true);
                let typed = core.check(attempt, "passphrase");
                assert_eq!(
                    core.answer(&typed, "passphrase", Some("Synthetic wrong passphrase"))["ok"],
                    true
                );
                let wrong = core.check(attempt, "passphrase");
                assert_eq!(wrong["error"], "wrong_passphrase");
                assert_eq!(core.answer(&wrong, "cancelled", None)["ok"], true);
                core.flow(attempt, "failed");
            }
            Refusal::Expired => {
                assert_eq!(
                    core.flow(attempt, "failed")["error"]["code"],
                    "expired",
                    "{case:?}"
                );
                assert_eq!(core.answer(&check, "passed", None)["ok"], false);
            }
            Refusal::Locked => {
                core.ok(json!({"op":"lock"}));
                core.state("locked");
                let _ = core.answer(&check, "passed", None);
                assert!(core.snapshot()["flow"].is_null());
            }
            Refusal::Changed => {
                match case {
                    FreshAction::Recover | FreshAction::ForgetOld => {
                        std::fs::create_dir_all(home.file().parent().unwrap()).unwrap();
                        std::fs::write(home.file(), "{ \"updated\": true }").unwrap();
                    }
                    FreshAction::Confirm => service.rename_pending_joins("Changed during check"),
                    _ => {
                        let path = home.file();
                        let mut contents: Value =
                            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                        contents["name"] = json!("Account with a new name");
                        std::fs::write(path, serde_json::to_vec(&contents).unwrap()).unwrap();
                    }
                }
                assert_eq!(core.answer(&check, "passed", None)["ok"], true);
                assert_eq!(
                    core.flow(attempt, "failed")["error"]["code"],
                    "changed",
                    "{case:?}"
                );
            }
        }
        assert_eq!(case.calls(&service), before, "{case:?}");
    }
}

#[test]
fn every_fresh_action_stops_when_cancelled() {
    refusal_matrix(Refusal::Cancelled);
}

#[test]
fn every_fresh_action_stops_after_a_wrong_passphrase() {
    refusal_matrix(Refusal::WrongPassphrase);
}

#[test]
fn every_fresh_action_stops_when_its_check_expires() {
    refusal_matrix(Refusal::Expired);
}

#[test]
fn every_fresh_action_stops_when_the_vault_locks() {
    refusal_matrix(Refusal::Locked);
}

#[test]
fn every_fresh_action_stops_when_its_data_changes() {
    refusal_matrix(Refusal::Changed);
}

#[test]
fn an_unknown_connect_refusal_is_unavailable_without_the_server_text() {
    let service = FakeConnect::start();
    let home = Home::new();
    home.create(&service);
    let core = home.open(&service);
    core.vault();
    core.state("open");

    let message = "Synthetic service canary";
    service.answer_route_error("GET /v1/plans", 418, message);
    let attempt = core.start(json!({"op":"account_plans"}));
    assert_eq!(core.flow(attempt, "failed")["error"]["code"], "unavailable");
    core.no_leak(message);
}

#[test]
fn quitting_keeps_a_pending_join_and_the_next_core_can_finish_it() {
    let service = FakeConnect::start();
    let owner = Home::new();
    let joiner = Home::new();
    owner.create(&service);
    let core = owner.open(&service);
    core.vault();
    core.state("open");

    let link = core.start(json!({"op":"account_link"}));
    core.flow(link, "show_code");
    let code = core.secret(link, "link_code");
    let join = joiner.open(&service);
    let path = join.vault();
    join.state("none");
    let attempt = join.start(json!({"op":"account_join","code":&*code,"device":"Joining Mac"}));
    let words = join.flow(attempt, "compare")["words"].clone();
    assert_eq!(words.as_array().unwrap().len(), 6);
    join.no_leak(&code);
    drop(join);
    assert!(has_pending_join(&joiner.file()));

    let join = joiner.open(&service);
    join.ok(json!({"op":"vault_open","path":path}));
    join.ok(json!({"op":"unlock","passphrase":PASS}));
    let restored = join.until(|snapshot| snapshot["flow"]["step"] == "compare");
    let restored_attempt = restored["flow"]["attempt"].as_u64().unwrap();
    assert_eq!(restored["flow"]["words"], words);
    let compare = core.flow(link, "compare");
    assert_eq!(compare["words"], words);
    core.ok(json!({"op":"account_link_confirm","attempt":link,"join":compare["join"]["id"]}));
    core.pass(link);
    core.flow(link, "done");
    let finished = join.flow(restored_attempt, "done");
    assert_eq!(finished["has_remote_vaults"], false);
    join.state("open");
    assert!(!has_pending_join(&joiner.file()));
}

#[test]
fn an_unanswered_recovery_resumes_after_restart() {
    let service = FakeConnect::start();
    let former = Home::new();
    let (account, recovery) = former.create(&service);
    let words = recovery.words();
    let id = &account.state().account_id;
    service.revoke(&account.state().device_id);

    let home = Home::new();
    let core = home.open(&service);
    let path = core.vault();
    core.state("none");
    // Connect takes the recovery, but no answer arrives.
    service.lose_next_answers("POST /v1/account/recover", 50);
    let attempt = core.start(
        json!({"op":"account_recover","account_id":id,"code":&*words,"device":"Recovered Mac"}),
    );
    core.pass(attempt);
    core.flow(attempt, "failed");
    assert!(has_pending_recovery(&home.file()));
    core.no_leak(&words);
    drop(core);

    service.keep_answers();
    let core = home.open(&service);
    core.ok(json!({"op":"vault_open","path":path}));
    core.ok(json!({"op":"unlock","passphrase":PASS}));
    core.state("open");
    assert!(!has_pending_recovery(&home.file()));
    core.no_leak(&words);
}

#[test]
fn a_wrong_recovery_code_is_invalid_input() {
    let service = FakeConnect::start();
    let former = Home::new();
    let (account, _) = former.create(&service);
    let id = account.state().account_id.clone();
    service.revoke(&account.state().device_id);
    let wrong = apassy::connect::RecoveryCode::generate().unwrap().words();

    let home = Home::new();
    let core = home.open(&service);
    core.vault();
    core.state("none");
    let attempt = core.start(
        json!({"op":"account_recover","account_id":id,"code":&*wrong,"device":"Recovered Mac"}),
    );
    core.pass(attempt);
    let flow = core.flow(attempt, "failed");
    assert_eq!(flow["error"]["code"], "invalid_input", "{flow}");
    assert!(!has_pending_recovery(&home.file()));
    core.state("none");
    core.no_leak(&wrong);
}

#[derive(Clone, Copy)]
enum JoinCancel {
    Waiting,
    Confirmed,
    Offline,
}

fn cancel_join_during_poll(outcome: JoinCancel) {
    use apassy::broker::approvals::{OwnerCheck, OwnerGate};
    use apassy::vault::Vault;

    let service = FakeConnect::start();
    let owner = Home::new();
    let joiner = Home::new();
    let (mut account, _) = owner.create(&service);
    let account_id = account.state().account_id.clone();
    let link = account.start_link().unwrap();
    let core = joiner.open(&service);
    core.vault();
    core.state("none");
    let attempt =
        core.start(json!({"op":"account_join","code":link.code(),"device":"Joining Mac"}));
    let words = core.flow(attempt, "compare")["words"].clone();
    // Prepare the other device's proof first: the passphrase check is slow.
    let confirm = matches!(outcome, JoinCancel::Confirmed).then(|| {
        let row = account.pending_joins(&link).unwrap().pop().unwrap();
        let path = owner.dir.path().join("proof.db");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let epoch = vault.epoch();
        let gate = OwnerGate::new(Arc::new(Mutex::new(Some(vault))), None);
        let proof = gate
            .authorize(row.owner_action(&account_id), OwnerCheck::passphrase(PASS))
            .unwrap();
        (row, proof, epoch)
    });
    // The next poll waits at Connect. Its answer reflects the state after the delay.
    let polls = service.count("POST /v1/account/challenge");
    service.slow_next_answers("POST /v1/account/challenge", 1, Duration::from_secs(2));
    wait_until(|| service.count("POST /v1/account/challenge") > polls);
    if let Some((row, proof, epoch)) = confirm {
        account.confirm_join(&link, &row, proof, &epoch).unwrap();
    }
    if matches!(outcome, JoinCancel::Offline) {
        // A 502 is not tried again, so the cancel has ended when the test continues.
        service.answer_route_error("POST /v1/account/devices/join/cancel", 502, "offline");
    }
    core.cancel(attempt);
    assert!(core.snapshot()["flow"].is_null());

    if matches!(outcome, JoinCancel::Confirmed) {
        core.state("open");
        assert!(!has_pending_join(&joiner.file()));
        assert_eq!(service.count("POST /v1/account/devices/join/cancel"), 0);
    } else {
        wait_until(|| service.count("POST /v1/account/devices/join/cancel") == 1);
        if matches!(outcome, JoinCancel::Offline) {
            assert!(has_pending_join(&joiner.file()));
            service.clear_route_errors();
            let next =
                core.start(json!({"op":"account_join","code":link.code(),"device":"Joining Mac"}));
            assert_ne!(next, attempt);
            assert_eq!(core.flow(next, "compare")["words"], words);
        } else {
            wait_until(|| !has_pending_join(&joiner.file()));
        }
    }
}

#[test]
fn cancel_during_a_waiting_join_poll_cancels_the_pending_request() {
    cancel_join_during_poll(JoinCancel::Waiting);
}

#[test]
fn cancel_during_a_confirmed_join_keeps_the_account() {
    cancel_join_during_poll(JoinCancel::Confirmed);
}

#[test]
fn an_offline_join_cancel_stops_polls_until_a_new_visit() {
    cancel_join_during_poll(JoinCancel::Offline);
}

#[test]
fn a_core_without_an_account_store_says_accounts_are_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let config = CString::new(
        json!({
            "data_dir": dir.path(),
            "start_broker": false,
            "log_decisions": false,
            "updates": false
        })
        .to_string(),
    )
    .unwrap();
    let config_ptr = config.as_ptr();
    // SAFETY: The configuration lives through the call. No callbacks are given.
    let handle = unsafe { apassy_mac_new(config_ptr, None, None, ptr::null_mut()) };
    assert!(!handle.is_null());
    let call = |request: Value| -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: The handle and the input live through the call.
        let reply = unsafe { apassy_mac_call(handle, request.as_ptr()) };
        // SAFETY: The reply lives until it is freed here.
        let text = unsafe { CStr::from_ptr(reply) };
        let parsed = serde_json::from_str(text.to_str().unwrap()).unwrap();
        // SAFETY: This is the last read of the reply.
        unsafe { apassy_mac_free_string(reply) };
        parsed
    };
    let snapshot = call(json!({"op":"account"}));
    assert_eq!(snapshot["result"]["state"], "unsupported");
    assert!(snapshot["result"]["flow"].is_null());
    let create = call(json!({"op":"account_create","name":"Account","device":"This Mac"}));
    assert_eq!(create["ok"], false);
    assert!(!account_file(dir.path()).exists());
    // SAFETY: No call is running and the handle is not used again.
    unsafe { apassy_mac_free(handle) };
}

#[test]
fn an_unreachable_service_keeps_the_last_known_account() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let account_id = account.state().account_id.clone();
    let core = home.open(&service);
    core.vault();
    let open = core.state("open");
    let checked = open["checked_at"].clone();

    service.answer_route_error("GET /v1/account", 502, "offline");
    core.ok(json!({"op":"account_refresh"}));
    let unreachable = core.state("unreachable");
    assert_eq!(unreachable["account_id"], account_id);
    assert_eq!(unreachable["checked_at"], checked);
    assert_eq!(unreachable["devices"], open["devices"]);
    assert!(home.store.memory.has_key() && home.file().exists());

    service.clear_route_errors();
    core.ok(json!({"op":"account_refresh"}));
    core.state("open");
}

#[test]
fn checkout_polling_stops_when_the_attempt_is_cancelled() {
    let service = FakeConnect::start();
    let home = Home::new();
    home.create(&service);
    let core = home.open(&service);
    core.vault();
    core.state("open");

    let attempt = core.start(json!({"op":"account_checkout","plan":"personal","interval":"year"}));
    core.flow(attempt, "open_url");
    core.flow(attempt, "waiting");
    // The desk reads the plan every few seconds while the payment waits.
    let before = service.count("GET /v1/account");
    wait_until(|| service.count("GET /v1/account") > before);
    core.cancel(attempt);
    assert!(core.snapshot()["flow"].is_null());
    // A read that started before the cancel can still end. Then nothing follows.
    thread::sleep(Duration::from_millis(500));
    let after = service.count("GET /v1/account");
    let quiet = Instant::now();
    while quiet.elapsed() < Duration::from_secs(4) {
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(service.count("GET /v1/account"), after);

    // After a cancel a new attempt can make a new payment page.
    let next = core.start(json!({"op":"account_checkout","plan":"personal","interval":"year"}));
    assert_ne!(next, attempt);
    core.flow(next, "open_url");
    assert_eq!(service.checkouts().len(), 2);
}

/// The feed reads the account's vaults at Connect for each new account session.
/// The desk itself reads them only at the end of a join (`desk_reads`).
fn feed_reads_after(core: &Core, service: &FakeConnect, desk_reads: usize, step: impl FnOnce()) {
    // Let a read of the earlier session end first.
    let mut settled = service.count("GET /v1/account/vaults");
    loop {
        thread::sleep(Duration::from_millis(300));
        let now = service.count("GET /v1/account/vaults");
        if now == settled {
            break;
        }
        settled = now;
    }
    step();
    core.state("open");
    wait_until(|| service.count("GET /v1/account/vaults") > settled + desk_reads);
}

#[test]
fn the_feed_follows_each_account_change_without_a_restart() {
    use apassy::broker::approvals::{OwnerCheck, OwnerGate};
    use apassy::vault::Vault;

    let service = FakeConnect::start();
    let home = Home::new();
    let core = home.open(&service);
    core.vault();
    core.state("none");

    // Create.
    feed_reads_after(&core, &service, 0, || {
        let attempt = core.start(json!({"op":"account_create","name":"First","device":"This Mac"}));
        core.flow(attempt, "show_code");
        core.cancel(attempt);
    });

    // Sign out, then create a second account.
    let attempt = core.start(json!({"op":"account_sign_out"}));
    core.pass(attempt);
    core.flow(attempt, "done");
    core.state("none");
    feed_reads_after(&core, &service, 0, || {
        let attempt =
            core.start(json!({"op":"account_create","name":"Second","device":"This Mac"}));
        core.flow(attempt, "show_code");
        core.cancel(attempt);
    });

    // Delete, then join an account of another device.
    let attempt = core.start(json!({"op":"account_delete"}));
    core.pass(attempt);
    core.flow(attempt, "done");
    core.state("none");
    let owner = Home::new();
    let (mut account, _) = owner.create(&service);
    let account_id = account.state().account_id.clone();
    let link = account.start_link().unwrap();
    feed_reads_after(&core, &service, 1, || {
        let attempt =
            core.start(json!({"op":"account_join","code":link.code(),"device":"This Mac"}));
        core.flow(attempt, "compare");
        let row = account.pending_joins(&link).unwrap().pop().unwrap();
        let path = owner.dir.path().join("proof.db");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let epoch = vault.epoch();
        let gate = OwnerGate::new(Arc::new(Mutex::new(Some(vault))), None);
        let proof = gate
            .authorize(row.owner_action(&account_id), OwnerCheck::passphrase(PASS))
            .unwrap();
        account.confirm_join(&link, &row, proof, &epoch).unwrap();
        core.flow(attempt, "done");
    });

    // Removed elsewhere and forgotten here, then create a new account.
    let this = core.state("open")["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|device| device["this"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    service.revoke(&this);
    core.ok(json!({"op":"lock"}));
    core.ok(json!({"op":"unlock","passphrase":PASS}));
    core.state("removed");
    let attempt = core.start(json!({"op":"account_forget"}));
    core.flow(attempt, "done");
    core.state("none");
    feed_reads_after(&core, &service, 0, || {
        let attempt = core.start(json!({"op":"account_create","name":"Third","device":"This Mac"}));
        core.flow(attempt, "show_code");
        core.cancel(attempt);
    });
}

#[test]
fn a_delete_that_connect_did_not_take_keeps_the_account_open() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let account_id = account.state().account_id.clone();
    let core = home.open(&service);
    core.vault();
    core.state("open");

    // A 502 is not tried again.
    service.answer_route_error("DELETE /v1/account", 502, "bad_gateway");
    let attempt = core.start(json!({"op":"account_delete"}));
    core.pass(attempt);
    let failed = core.flow(attempt, "failed");
    assert_eq!(failed["error"]["code"], "network");
    assert_eq!(
        failed["error"]["text"],
        "Apassy Connect cannot be reached. Try again later."
    );
    let open = core.state("open");
    assert_eq!(open["account_id"], account_id);
    assert!(home.store.memory.has_key() && home.file().exists());

    service.clear_route_errors();
    let attempt = core.start(json!({"op":"account_delete"}));
    core.pass(attempt);
    core.flow(attempt, "done");
    core.state("none");
    assert!(!home.store.memory.has_key() && !home.file().exists());
}

#[test]
fn other_people_in_the_group_refuse_the_delete_with_their_code() {
    let service = FakeConnect::start();
    let home = Home::new();
    let (account, _) = home.create(&service);
    let account_id = account.state().account_id.clone();
    let group = service.make_group(&account_id, "family");
    service.answer_group(Some(json!({
        "group_id": group, "kind": "family", "role": "owner", "owner_account": account_id,
        "included": 4, "quantity": 4, "members": [
            {"account_id": account_id, "name": "Synthetic", "role": "owner", "state": "active",
             "joined_at": 1_790_000_000},
            {"account_id": "acct_synthetic_other", "name": "Synthetic", "role": "member",
             "state": "active", "joined_at": 1_790_000_000},
        ],
    })));
    let core = home.open(&service);
    core.vault();
    core.until(|snapshot| snapshot["state"] == "open" && snapshot["group"] == "Family");

    let attempt = core.start(json!({"op":"account_delete"}));
    let failed = core.flow(attempt, "failed");
    assert_eq!(failed["error"]["code"], "group_not_empty", "{failed}");
    assert_eq!(core.state("open")["account_id"], account_id);
    assert!(home.store.memory.has_key() && home.file().exists());
}

#[test]
fn sign_out_without_a_device_list_says_that_connect_cannot_be_reached() {
    let service = FakeConnect::start();
    let home = Home::new();
    home.create(&service);
    // Offline since the start: the desk never read the device list.
    service.answer_route_error("GET /v1/account", 502, "bad_gateway");
    let core = home.open(&service);
    core.vault();
    core.state("unreachable");
    let file = std::fs::read(home.file()).unwrap();

    let attempt = core.start(json!({"op":"account_sign_out"}));
    let failed = core.flow(attempt, "failed");
    assert_eq!(failed["error"]["code"], "network");
    assert!(
        failed["error"]["text"]
            .as_str()
            .unwrap()
            .contains("This Mac is still signed in.")
    );
    assert!(
        core.checks.try_recv().is_err(),
        "no owner check without a device list"
    );
    assert!(home.store.memory.has_key());
    assert!(std::fs::read(home.file()).unwrap() == file);
}
