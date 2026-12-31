#![cfg(all(target_os = "macos", debug_assertions))]

//! Requests without a code through the C interface (connect-requests-v1; mac-core-v1
//! devices.md, `requests_*`): the real embedded relay as this Mac's node, a fake Tailscale
//! command line, the in-process fake Connect, and a synced folder that carries the records as a
//! real sync does. Synthetic values only; nothing leaves the loopback.

use std::ffi::{CStr, CString};
use std::fs::Permissions;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apassy::broker::SharedVault;
use apassy::broker::access_once::{self, RemoteAccessAnswer};
use apassy::broker::approvals::{
    OwnerAction, OwnerAuthError, OwnerCheck, OwnerGate, PendingRun, QuestionInfo,
};
use apassy::companion::digest::question_digest_v2_hex;
use apassy::connect::{
    AccountSigner, ConnectAccount, ConnectClient, JoinPoll, JoinRequest, MemoryKeyStore,
    account_file, key_fingerprint,
};
use apassy::contracts::CredentialKind;
use apassy::host::node::register_test_remote_node;
use apassy::host::owner_prompt::OwnerPromptEvent;
use apassy::node::NodeOptions;
use apassy::node::funnel::{CliOutput, TailscaleCli};
use apassy::node::master_key::NoKeychain;
use apassy::questions::access_request as access;
use apassy::questions::envelope::{Choice, answer_string};
use apassy::relay::membership::{
    adopt_node_team, adopt_questions_team, new_device_uuid, new_questions_team,
    questions_membership,
};
use apassy::relay::requests::{
    Account, SignedOffer, SwitchState, WatchReport, ask_id, ask_key, close_ask, open_for_watch,
    prepare_grant, publish_route, revoke_watch, seal_for_watch, take_route, watch_switch,
    write_ask, write_grant,
};
use apassy::sync::{self as relay_api, DeviceKey, FolderSync, Pin, SyncConfig};
use apassy::vault::{
    EnvDelivery, Field, ItemDraft, MembershipPurpose, RelayMembership, SecretValue, TrustedDevice,
    TrustedDeviceKind, Vault,
};
use apassy::vaults::{Registry, SyncLink, now};
use apassy_mac_core::{ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string};
use apassy_relay::embedded::EmbeddedRelay;
use serde_json::{Value, json};
use tempfile::TempDir;

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;
#[path = "../../../tests/common/fake_relay.rs"]
mod fake_relay;

use fake_connect::FakeConnect;
use fake_relay::FakeRelay;

const PASS: &str = "Synthetic requests vault pass";
const PHONE: &str = "Synthetic iPhone";
const WATCH: &str = "Synthetic Watch";
const IPV4: &str = "100.64.9.9";
const DNS: &str = "mac.example.ts.net";
const WAIT: Duration = Duration::from_secs(20);

/// Tailscale without an interface on this computer, so the front uses Serve in TCP mode.
#[derive(Default)]
struct FakeTailscale {
    serve: Mutex<Option<(String, String)>>,
}

impl TailscaleCli for FakeTailscale {
    fn run(&self, args: &[&str]) -> Option<CliOutput> {
        let stdout = match args {
            ["status", "--json"] => json!({
                "BackendState": "Running", "TailscaleIPs": [IPV4],
                "Self": {"DNSName": format!("{DNS}."), "TailscaleIPs": [IPV4]},
            }),
            ["serve", "status", "--json"] => match self.serve.lock().unwrap().as_ref() {
                Some((port, target)) => {
                    json!({"TCP": {port: {"TCPForward": target, "ProxyProtocol": 1}}})
                }
                None => json!({}),
            },
            ["serve", "--bg", tcp, _, target] => {
                *self.serve.lock().unwrap() = Some((
                    tcp.trim_start_matches("--tcp=").to_owned(),
                    target.trim_start_matches("tcp://").to_owned(),
                ));
                json!({})
            }
            ["serve", _, "off"] => {
                *self.serve.lock().unwrap() = None;
                json!({})
            }
            _ => json!({}),
        };
        Some(CliOutput {
            success: true,
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }
}

fn private_dir() -> TempDir {
    // A short path: the agent service has a socket in it.
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap()
}

fn key() -> DeviceKey {
    DeviceKey::generate().unwrap()
}

fn copy_of(key: &DeviceKey) -> DeviceKey {
    DeviceKey::from_pkcs8(key.pkcs8().unwrap().clone()).unwrap()
}

/// The iPhone of the account: its account key, what it knows of the account, and its keys.
struct Phone {
    signer: AccountSigner,
    account: Account,
    device_id: String,
    sign: DeviceKey,
    answer: DeviceKey,
}

impl Phone {
    fn fingerprint(&self) -> String {
        key_fingerprint(self.signer.public_key())
    }

    fn offer(&self, answer: &DeviceKey) -> SignedOffer {
        let answer = Some(answer.public_key());
        SignedOffer::new(TrustedDeviceKind::Iphone, PHONE, &self.sign, answer, now()).unwrap()
    }

    fn ask(&self, vault: &mut Vault, offer: &SignedOffer) {
        write_ask(vault, &self.account, &self.signer, offer, now()).unwrap();
    }
}

struct World {
    core: Core,
    dir: TempDir,
    connect: FakeConnect,
    phone: Phone,
    mac_id: String,
    /// The synced copy of the vault.
    copy: PathBuf,
    others: TempDir,
}

/// The account of this Mac in `dir`, and an iPhone that joined it.
fn account(connect: &FakeConnect, dir: &Path, store: &MemoryKeyStore) -> (String, Phone) {
    let client = || ConnectClient::new(&connect.url).unwrap();
    let (mut mac, _) = ConnectAccount::create(
        client(),
        store,
        &account_file(dir),
        "Synthetic Account",
        "Synthetic Mac",
    )
    .unwrap();
    let phone_dir = tempfile::tempdir().unwrap();
    let phone_store = MemoryKeyStore::new();
    let link = mac.start_link().unwrap();
    let mut join = JoinRequest::start_on(
        client(),
        &phone_store,
        &account_file(phone_dir.path()),
        link.code(),
        PHONE,
        "iphone",
    )
    .unwrap();
    let mut owner = Vault::create(&phone_dir.path().join("owner.db"), PASS).unwrap();
    owner.unlock(PASS).unwrap();
    let slot: SharedVault = Arc::new(Mutex::new(Some(owner)));
    let gate = OwnerGate::new(Arc::clone(&slot), None);
    let pending = mac.pending_joins(&link).unwrap();
    let action = pending[0].owner_action(&mac.state().account_id);
    let proof = gate
        .authorize(action, OwnerCheck::passphrase(PASS))
        .unwrap();
    let epoch = slot.lock().unwrap().as_ref().unwrap().epoch();
    mac.confirm_join(&link, &pending[0], proof, &epoch).unwrap();
    let JoinPoll::Confirmed(joined) = join.poll().unwrap() else {
        panic!("The iPhone is no device of the account.");
    };
    let phone = Phone {
        signer: AccountSigner::open(&phone_store).unwrap().unwrap(),
        account: Account::from(joined.state()),
        device_id: joined.state().device_id.clone(),
        sign: key(),
        answer: key(),
    };
    (mac.state().device_id.clone(), phone)
}

impl World {
    /// An unlocked app whose vault syncs through a folder. `seed` prepares the vault.
    fn new(seed: impl FnOnce(&mut Vault, &Phone)) -> Self {
        let connect = FakeConnect::start();
        let dir = private_dir();
        let store = Arc::new(MemoryKeyStore::new());
        let (mac_id, phone) = account(&connect, dir.path(), &store);

        let path = dir.path().join("Personal.apassy");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        vault.set_cloud_tailnet_port(Some(port)).unwrap();
        seed(&mut vault, &phone);
        let mut registry = Registry::new();
        let id = registry.add("Personal", &path, now()).unwrap();
        registry.mark_opened(&id, now()).unwrap();
        let folder = dir.path().join("folder");
        let sync = FolderSync::new(SyncConfig::in_data_dir(dir.path(), &path, &folder, &id));
        let report = sync.enable(&mut vault, "Personal").unwrap();
        registry.entry_mut(&id).unwrap().sync =
            Some(SyncLink::new(&id, &folder, &report.file_name));
        registry.save(dir.path()).unwrap();
        drop(vault);

        register_test_remote_node(
            dir.path(),
            NodeOptions {
                backend: Arc::new(EmbeddedRelay::default()),
                cli: Arc::new(FakeTailscale::default()),
                keys: Arc::new(NoKeychain),
                data_dir: dir.path().join("node"),
            },
        );
        let core = Core::open(dir.path(), id, store, &connect);
        core.ok(json!({"op":"unlock","passphrase":PASS}));
        wait_for(|| (core.ok(json!({"op":"account"}))["state"] == "open").then_some(()));
        Self {
            core,
            copy: folder.join(&report.file_name),
            dir,
            connect,
            phone,
            mac_id,
            others: private_dir(),
        }
    }

    /// The vault of another device: the synced copy after a push of this Mac.
    fn other_copy(&self) -> Vault {
        self.core.sync_now();
        let file = self
            .others
            .path()
            .join(format!("{}.db", new_device_uuid().unwrap()));
        let (mut vault, _) = Vault::adopt_sync_copy(&self.copy, &file, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    }

    /// Another device changes the vault, and the sync brings it to this Mac.
    fn sync_from_other_device(&self, change: impl FnOnce(&mut Vault)) {
        let mut vault = self.other_copy();
        change(&mut vault);
        let push = self.others.path().join("push.apassy");
        vault.write_sync_copy(&push, PHONE).unwrap();
        std::fs::rename(&push, &self.copy).unwrap();
        self.core.sync_now();
    }

    fn devices(&self) -> Value {
        self.core.ok(json!({"op":"devices"}))
    }

    fn devices_when(&self, ready: impl Fn(&Value) -> bool) -> Value {
        wait_for(|| {
            let snapshot = self.devices();
            ready(&snapshot).then_some(snapshot)
        })
    }

    /// The one ask, after Connect listed the devices of the account.
    fn shown_ask(&self) -> Value {
        let snapshot = self.devices_when(|snapshot| {
            snapshot["asks"].as_array().unwrap().len() == 1
                && (!snapshot["asks"][0]["account_device"].is_null()
                    || !rows(snapshot, "account:").is_empty())
        });
        snapshot["asks"][0].clone()
    }

    /// The vault file after the app closed it. The folder stays as long as the last part.
    fn close(self) -> (Vault, Phone, TempDir) {
        let Self {
            core, dir, phone, ..
        } = self;
        drop(core);
        let mut vault = Vault::open(&dir.path().join("Personal.apassy")).unwrap();
        vault.unlock(PASS).unwrap();
        (vault, phone, dir)
    }
}

fn allow(ask: &Value) -> Value {
    json!({
        "op":"requests_allow", "ask":ask["id"], "fingerprint":ask["fingerprint"],
        "revision":ask["revision"],
    })
}

fn rows(snapshot: &Value, prefix: &str) -> Vec<Value> {
    snapshot["devices"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["id"].as_str().unwrap().starts_with(prefix))
        .cloned()
        .collect()
}

fn wait_for<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(result) = read() {
            return result;
        }
        assert!(Instant::now() < deadline, "Expected state did not arrive.");
        std::thread::sleep(Duration::from_millis(40));
    }
}

struct Core {
    handle: *mut ApassyMac,
    vault: String,
    checks: Receiver<Value>,
}

fn call(handle: *mut ApassyMac, request: &Value) -> Value {
    let request = CString::new(request.to_string()).unwrap();
    // SAFETY: The core and the input live through the call.
    let reply = unsafe { apassy_mac_call(handle, request.as_ptr()) };
    assert!(!reply.is_null());
    // SAFETY: The reply lives until the call to apassy_mac_free_string.
    let parsed = serde_json::from_slice(unsafe { CStr::from_ptr(reply) }.to_bytes());
    // SAFETY: Nothing reads the reply after this.
    unsafe { apassy_mac_free_string(reply) };
    parsed.unwrap()
}

impl Core {
    fn open(dir: &Path, vault: String, store: Arc<MemoryKeyStore>, connect: &FakeConnect) -> Self {
        let config = json!({
            "data_dir": dir, "host_home": dir, "start_broker": true, "log_decisions": false,
            "updates": false,
        });
        let (send, checks) = mpsc::channel();
        let handle = ApassyMac::with_test_connect(
            &config.to_string(),
            store,
            connect.url.clone(),
            |_| {},
            Some(move |event: OwnerPromptEvent<'_>| {
                let _ = send.send(serde_json::to_value(&event).unwrap());
            }),
        )
        .unwrap();
        Self {
            handle: Box::into_raw(handle),
            vault,
            checks,
        }
    }

    fn call(&self, request: Value) -> Value {
        call(self.handle, &request)
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{}", reply["error"]);
        reply["result"].clone()
    }

    fn sync_now(&self) {
        let reply = wait_for(|| {
            let reply = self.call(json!({"op":"sync_now","vault":self.vault}));
            (reply["error"]["code"] != "busy").then_some(reply)
        });
        assert_eq!(reply["ok"], true, "{reply}");
    }

    /// The core refuses `request` with `code` and asks the owner for nothing.
    fn refused(&self, request: Value, code: &str) {
        while self.checks.try_recv().is_ok() {}
        let reply = self.call(request);
        assert_eq!(reply["error"]["code"], code, "{reply}");
        while let Ok(event) = self.checks.try_recv() {
            assert_ne!(event["type"], "check", "An owner check for a dead end.");
        }
    }

    fn next_check(&self) -> Value {
        loop {
            let event = self.checks.recv_timeout(WAIT).expect("An owner check.");
            if event["type"] == "check" {
                assert_eq!(event["subject"], "devices");
                assert_eq!(event["fresh"], true);
                return event;
            }
        }
    }

    /// Run `request` with an owner check that passes. `meanwhile` runs while the check is on
    /// the screen.
    fn allowed(&self, request: Value, meanwhile: impl FnOnce()) -> Value {
        let address = self.handle as usize;
        std::thread::scope(|scope| {
            let op = scope.spawn(move || call(address as *mut ApassyMac, &request));
            let mut check = self.next_check();
            meanwhile();
            loop {
                let touch_id = check["method"] == "touch_id";
                let outcome = if touch_id {
                    "use_passphrase"
                } else {
                    "passphrase"
                };
                self.ok(json!({
                    "op":"owner_check_finish", "check_id":check["check_id"], "outcome":outcome,
                    "passphrase":(!touch_id).then_some(PASS),
                }));
                if !touch_id {
                    return op.join().unwrap();
                }
                check = self.next_check();
            }
        })
    }

    /// The owner cancels the check of `request`.
    fn cancelled(&self, request: Value) {
        let address = self.handle as usize;
        let reply = std::thread::scope(|scope| {
            let op = scope.spawn(move || call(address as *mut ApassyMac, &request));
            let check = self.next_check();
            self.ok(json!({
                "op":"owner_check_finish", "check_id":check["check_id"], "outcome":"cancelled",
            }));
            op.join().unwrap()
        });
        assert_eq!(reply["error"]["code"], "cancelled", "{reply}");
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: This test owns the handle, and all calls returned.
        unsafe { apassy_mac_free(self.handle) };
    }
}

/// The owner allows the ask that the list showed: the iPhone gets one row with its account
/// device, and its own copy of the vault takes the route with the key that waited.
#[test]
fn the_owner_allows_the_ask_that_the_list_showed() {
    let w = World::new(|vault, phone| phone.ask(vault, &phone.offer(&phone.answer)));
    let ask = w.shown_ask();
    assert_eq!(ask["name"], PHONE);
    assert_eq!(ask["kind"], "iphone");
    assert_eq!(ask["existing"], false);
    assert_eq!(ask["fingerprint"], w.phone.fingerprint());
    assert_eq!(ask["account_device"], w.phone.device_id);
    let snapshot = w.devices();
    assert_eq!(snapshot["asks"][0]["account_device"], w.phone.device_id);
    assert!(
        rows(&snapshot, "account:").is_empty(),
        "the ask is the one row of the iPhone: {snapshot}"
    );
    assert_eq!(
        w.core.ok(json!({"op":"requests_here"})),
        json!({"state":"this_mac","waiting_for":null})
    );

    // Only the ask with both words of its row, and no owner check for anything else.
    for field in ["ask", "fingerprint", "revision"] {
        let mut request = allow(&ask);
        request.as_object_mut().unwrap().remove(field);
        w.core.refused(request, "invalid_input");
    }
    for (field, value) in [
        ("ask", "0123456789abcdef".to_owned()),
        ("fingerprint", "0000 0000 0000".to_owned()),
        ("revision", "0".repeat(64)),
    ] {
        let mut request = allow(&ask);
        request[field] = json!(value);
        w.core.refused(request, "changed");
    }
    w.core.cancelled(allow(&ask));
    assert!(rows(&w.devices(), "q:").is_empty());

    let reply = w.core.allowed(allow(&ask), || {});
    assert_eq!(reply, json!({"ok":true,"result":{}}));
    let snapshot = w.devices_when(|snapshot| {
        rows(snapshot, "q:")
            .iter()
            .any(|row| !row["account_device"].is_null())
    });
    assert!(snapshot["asks"].as_array().unwrap().is_empty());
    assert_eq!(snapshot["devices"][0]["account_device"], w.mac_id);
    let paired = rows(&snapshot, "q:");
    assert_eq!(paired.len(), 1);
    assert_eq!(paired[0]["requests"], "on");
    assert_eq!(paired[0]["account_device"], w.phone.device_id);
    assert!(
        rows(&snapshot, "account:").is_empty(),
        "one row for the iPhone"
    );
    // The same ask again is no ask any more.
    w.core.refused(allow(&ask), "changed");

    let mut copy = w.other_copy();
    let phone = &w.phone;
    copy.set_requests_ask_key(
        &phone.account.origin,
        phone.sign.public_key(),
        phone.sign.pkcs8().unwrap(),
    )
    .unwrap();
    assert!(take_route(&mut copy, &phone.account, now()).unwrap());
    let member = questions_membership(&copy).unwrap().unwrap();
    assert_eq!(member.public_key, phone.sign.public_key());
    assert!(member.pin.is_some());
    assert_eq!(
        paired[0]["id"],
        format!("q:{}:{}", member.team_id, member.device_id)
    );
}

/// While the owner reads the check, a sync brings an ask with the same id, name, and
/// fingerprint, and another answer key. Nothing is allowed. The owner must see the new one.
#[test]
fn an_ask_that_changes_during_the_owner_check_is_not_allowed() {
    let w = World::new(|vault, phone| phone.ask(vault, &phone.offer(&phone.answer)));
    let ask = w.shown_ask();
    let other = key();
    let reply = w.core.allowed(allow(&ask), || {
        w.sync_from_other_device(|vault| w.phone.ask(vault, &w.phone.offer(&other)));
    });
    assert_eq!(reply["error"]["code"], "changed", "{reply}");
    let snapshot = w.devices_when(|snapshot| snapshot["asks"].as_array().unwrap().len() == 1);
    assert!(rows(&snapshot, "q:").is_empty() && rows(&snapshot, "local:").is_empty());
    let now_shown = snapshot["asks"][0].clone();
    for same in ["id", "name", "fingerprint"] {
        assert_eq!(now_shown[same], ask[same], "{same}");
    }
    assert_ne!(now_shown["revision"], ask["revision"]);

    // The row that the owner saw first is refused before a check, and the new one works.
    w.core.refused(allow(&ask), "changed");
    let reply = w.core.allowed(allow(&now_shown), || {});
    assert_eq!(reply["ok"], true, "{reply}");
    let (vault, phone, _dir) = w.close();
    let device = vault
        .trusted_devices()
        .unwrap()
        .into_iter()
        .find(|device| device.kind == TrustedDeviceKind::Iphone)
        .expect("the iPhone");
    assert_eq!(device.sign_key, phone.sign.public_key());
    assert_eq!(device.answer_key.as_deref(), Some(other.public_key()));
}

/// The ask is taken back, or its device leaves the account, while the owner reads the check.
#[test]
fn an_ask_that_ends_during_the_owner_check_is_not_allowed() {
    for leaves in [false, true] {
        let w = World::new(|vault, phone| phone.ask(vault, &phone.offer(&phone.answer)));
        let ask = w.shown_ask();
        let id = ask["id"].as_str().unwrap().to_owned();
        let reply = w.core.allowed(allow(&ask), || {
            if leaves {
                w.connect.revoke(&w.phone.device_id);
            } else {
                w.sync_from_other_device(|vault| {
                    apassy::relay::requests::close_ask(vault, &id).unwrap();
                });
            }
        });
        assert_eq!(reply["error"]["code"], "changed", "{leaves}: {reply}");
        let (vault, _, _dir) = w.close();
        assert!(
            vault
                .trusted_devices()
                .unwrap()
                .iter()
                .all(|device| device.kind == TrustedDeviceKind::Mac),
            "{leaves}"
        );
    }
}

/// The ask of a watch has the account key of its iPhone. The watch never becomes the iPhone:
/// it has a row of its own without an account device, and only its key opens the handoff.
#[test]
fn a_watch_is_allowed_with_its_own_keys_and_stays_apart_from_its_iphone() {
    let (sign, answer) = (key(), key());
    let offer = SignedOffer::new(
        TrustedDeviceKind::Watch,
        WATCH,
        &sign,
        Some(answer.public_key()),
        now(),
    )
    .unwrap();
    let w = World::new(|vault, phone| phone.ask(vault, &offer));
    let ask = w.shown_ask();
    assert_eq!(ask["kind"], "watch");
    assert_eq!(ask["fingerprint"], w.phone.fingerprint());
    assert!(ask["account_device"].is_null(), "{ask}");
    // The iPhone did not ask: it keeps its own row beside the ask of its watch.
    let phones = rows(&w.devices(), "account:");
    assert_eq!(phones.len(), 1);
    assert_eq!(phones[0]["account_device"], w.phone.device_id);

    let reply = w.core.allowed(allow(&ask), || {});
    assert_eq!(reply["ok"], true, "{reply}");
    let snapshot = w.devices_when(|snapshot| {
        !rows(snapshot, "q:").is_empty() && !rows(snapshot, "account:").is_empty()
    });
    let watches = rows(&snapshot, "q:");
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0]["kind"], "watch");
    assert!(watches[0]["account_device"].is_null());
    assert!(watches[0]["parent"].is_null());
    let phones = rows(&snapshot, "account:");
    assert_eq!(phones.len(), 1);
    assert_eq!(phones[0]["kind"], "iphone");
    assert_eq!(phones[0]["account_device"], w.phone.device_id);
    assert!(phones[0]["requests"].is_null());

    // The iPhone passes the keys on, sealed to the watch.
    let copy = w.other_copy();
    let opened = offer.open(now()).unwrap();
    let text = seal_for_watch(&copy, &w.phone.account, &opened, now()).unwrap();
    assert!(open_for_watch(&text, &w.phone.sign).is_none());
    let (handoff, member) = open_for_watch(&text, &sign).unwrap();
    assert_eq!(
        watches[0]["id"],
        format!("q:{}:{}", member.team_id, member.device_id)
    );
    let own = handoff
        .devices
        .iter()
        .find(|device| device.sign_key == sign.public_key())
        .expect("the row of the watch");
    assert_eq!(own.answer_key.as_deref(), Some(answer.public_key()));
}

/// The iPhone's own view of the synced vault: the key that it asked with, on the route of now.
fn as_phone(vault: &mut Vault, phone: &Phone) {
    vault
        .set_requests_ask_key(
            &phone.account.origin,
            phone.sign.public_key(),
            phone.sign.pkcs8().unwrap(),
        )
        .unwrap();
    assert!(take_route(vault, &phone.account, now()).unwrap());
}

/// Face ID on the iPhone allows the watch: the Mac asks its owner nothing. Off on the iPhone then
/// removes the watch from the vault and from the relay of the Mac, and the Mac confirms both.
#[test]
fn the_grant_of_the_iphone_allows_its_watch_and_off_removes_it() {
    let w = World::new(|vault, phone| phone.ask(vault, &phone.offer(&phone.answer)));
    w.pair();
    while w.core.checks.try_recv().is_ok() {}
    let (sign, answer) = (key(), key());
    let offer = SignedOffer::new(
        TrustedDeviceKind::Watch,
        WATCH,
        &sign,
        Some(answer.public_key()),
        now(),
    )
    .unwrap();
    let report = WatchReport {
        identity: Some(relay_api::sha256_hex(sign.public_key())),
        connected: true,
    };
    let known = &w.phone.account;

    // A signature of another key first: the ask shows, and nothing is allowed.
    w.sync_from_other_device(|vault| {
        as_phone(vault, &w.phone);
        let text = prepare_grant(vault, known, &offer, now()).unwrap();
        let wrong = key().sign(&text.message).unwrap();
        let bad = (text.body.as_str(), wrong.as_slice());
        assert!(write_grant(vault, known, &w.phone.signer, &offer, bad, now()).is_err());
        let signature = w.phone.answer.sign(&text.message).unwrap();
        let good = (text.body.as_str(), signature.as_slice());
        write_grant(vault, known, &w.phone.signer, &offer, good, now()).unwrap();
    });
    let is_watch = |row: &Value| row["kind"] == "watch";
    let snapshot = w.devices_when(|snapshot| rows(snapshot, "q:").iter().any(|row| is_watch(row)));
    assert!(snapshot["asks"].as_array().unwrap().is_empty());
    while let Ok(event) = w.core.checks.try_recv() {
        assert_ne!(event["type"], "check", "the grant replaces the click");
    }
    let mut copy = w.other_copy();
    let (row, team, number) = synced_device(&copy, TrustedDeviceKind::Watch);
    assert_eq!(row.sign_key, sign.public_key());
    assert_eq!(row.answer_key.as_deref(), Some(answer.public_key()));
    assert_eq!(row.name, WATCH);
    assert!(number > 1 && !team.is_empty());
    as_phone(&mut copy, &w.phone);
    let state = |vault: &mut Vault| watch_switch(vault, known, Some(&report), now()).unwrap();
    assert_eq!(state(&mut copy).state, SwitchState::On);

    w.sync_from_other_device(|vault| {
        as_phone(vault, &w.phone);
        revoke_watch(vault, sign.public_key(), now()).unwrap();
        assert_eq!(state(vault).state, SwitchState::Removing);
    });
    w.devices_when(|snapshot| !rows(snapshot, "q:").iter().any(|row| is_watch(row)));
    let copy = wait_for(|| {
        w.devices();
        let mut copy = w.other_copy();
        as_phone(&mut copy, &w.phone);
        (state(&mut copy).state == SwitchState::Off).then_some(copy)
    });
    assert!(copy.trusted_key_removed(sign.public_key()).unwrap());
    let (vault, ..) = w.close();
    let lines: Vec<String> = vault
        .recent_activity(50)
        .unwrap()
        .into_iter()
        .map(|line| line.operation)
        .collect();
    for operation in ["requests-watch-allow", "requests-watch-off"] {
        assert_eq!(
            lines.iter().filter(|line| *line == operation).count(),
            1,
            "{lines:?}"
        );
    }
}

/// A vault whose iPhone was paired through a hosted relay, as 0.5.30 did it. `asked`: the iPhone
/// asked already. Returns the hosted membership of this Mac, and the number and the row of the
/// iPhone.
fn hosted_world(relay: &FakeRelay, asked: bool) -> (World, RelayMembership, u64, String) {
    relay.tell_me("owner");
    let uuid = new_device_uuid().unwrap();
    let mut hosted = None;
    let w = World::new(|vault, phone| {
        let member =
            new_questions_team(&relay.url, &relay.team_code(), "Personal", "Synthetic Mac")
                .unwrap();
        adopt_questions_team(vault, &member, "Synthetic Mac").unwrap();
        let number = relay.add_store_device(&member.team_id, PHONE, phone.sign.public_key());
        vault
            .register_trusted_device(
                &uuid,
                PHONE,
                TrustedDeviceKind::Iphone,
                phone.sign.public_key(),
                Some(phone.answer.public_key()),
            )
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, &member.team_id, number)
            .unwrap();
        if asked {
            phone.ask(vault, &phone.offer(&phone.answer));
        }
        hosted = Some((member, number));
    });
    let (hosted, number) = hosted.unwrap();
    (w, hosted, number, uuid)
}

/// The requests are where they were: the hosted membership with its key, the row of the iPhone
/// with its number there only, and both devices still on the relay.
fn assert_not_moved(w: World, relay: &FakeRelay, hosted: &RelayMembership, uuid: &str) {
    let live = relay.team_devices(&hosted.team_id);
    for key in [&hosted.public_key[..], w.phone.sign.public_key()] {
        assert!(live.iter().any(|(_, known)| known == key), "still there");
    }
    let (vault, phone, _dir) = w.close();
    let member = questions_membership(&vault).unwrap().unwrap();
    assert_eq!(member.team_id, hosted.team_id);
    assert_eq!(member.public_key, hosted.public_key);
    assert_eq!(
        vault.questions_team().unwrap(),
        Some(hosted.team_id.clone())
    );
    assert!(!vault.cloud_node_setting().unwrap().tailnet_on);
    let row = vault.trusted_device(uuid).unwrap().expect("the iPhone");
    assert_eq!(row.sign_key, phone.sign.public_key());
    assert_eq!(
        row.relay_devices.keys().collect::<Vec<_>>(),
        [&hosted.team_id]
    );
}

/// The old relay has a device that did not reach this vault. The move waits before it asks the
/// owner, the list names the device, and the old route stays.
#[test]
fn a_device_that_only_the_old_relay_knows_stops_the_move() {
    let relay = FakeRelay::start();
    let (w, hosted, _, uuid) = hosted_world(&relay, true);
    w.devices_when(|snapshot| snapshot["move"]["ready"] == true);
    relay.add_store_device(&hosted.team_id, "Old iPhone", key().public_key());
    w.core.refused(json!({"op":"requests_move"}), "not_ready");
    let snapshot = w.devices_when(|snapshot| snapshot["move"]["ready"] == false);
    assert_eq!(snapshot["move"]["missing"], json!(["Old iPhone"]));
    assert_not_moved(w, &relay, &hosted, &uuid);
}

/// A device joins the old team while the owner reads the check.
#[test]
fn a_device_that_joins_the_old_team_during_the_check_stops_the_move() {
    let relay = FakeRelay::start();
    let (w, hosted, _, uuid) = hosted_world(&relay, true);
    w.devices_when(|snapshot| snapshot["move"]["ready"] == true);
    let reply = w.core.allowed(json!({"op":"requests_move"}), || {
        relay.add_store_device(&hosted.team_id, "Late iPhone", key().public_key());
    });
    assert_eq!(reply["error"]["code"], "changed", "{reply}");
    assert_not_moved(w, &relay, &hosted, &uuid);
}

/// Without the complete list of the old relay nothing moves: when it does not answer after the
/// owner check, when it does not answer at all, and when this Mac sees only a part of it.
#[test]
fn an_old_relay_without_a_complete_list_stops_the_move() {
    let no_relay = |reply: &Value| {
        let text = reply["error"]["message"].as_str().unwrap();
        assert!(!text.to_lowercase().contains("relay"), "{text}");
    };
    let request = json!({"op":"requests_move"});
    let relay = FakeRelay::start();
    let (w, hosted, _, uuid) = hosted_world(&relay, true);
    w.devices_when(|snapshot| snapshot["move"]["ready"] == true);
    relay.tell_me("member");
    w.core.refused(request.clone(), "devices_unread");
    relay.tell_me("owner");
    let reply = w.core.allowed(request.clone(), || {
        relay.fail_next("GET /v1/devices", 10_000, 403);
    });
    assert_eq!(reply["error"]["code"], "devices_unread", "{reply}");
    no_relay(&reply);
    w.core.refused(request.clone(), "devices_unread");
    no_relay(&w.core.call(request));
    assert_not_moved(w, &relay, &hosted, &uuid);
}

/// The questions team on the node of another Mac, with the key `other` of that Mac.
fn team_of_another_mac(other: &DeviceKey) -> RelayMembership {
    RelayMembership {
        team_id: "t_7k2m5q4x3c".to_owned(),
        // Nothing listens there.
        relay_url: "https://127.0.0.1:9444".to_owned(),
        device_id: 1,
        public_key: other.public_key().to_vec(),
        key_pkcs8: other.pkcs8().unwrap().clone(),
        purposes: [MembershipPurpose::Questions].into_iter().collect(),
        created_at: 0,
        pin: Some(Pin::of_certificate(b"synthetic node").text()),
        alt: Vec::new(),
    }
}

/// The vault names the team `member` of another Mac and its route, and this Mac is not in it.
fn held_by_another_mac(vault: &mut Vault, phone: &Phone, member: &RelayMembership) {
    adopt_node_team(vault, member, "Other Mac").unwrap();
    publish_route(vault, &phone.account, &phone.signer, member, now()).unwrap();
    assert!(vault.remove_relay_membership(&member.team_id).unwrap());
}

/// This Mac asks another Mac. The owner check names no relay, a cancelled check writes no ask, and
/// an ask that was taken back is off.
#[test]
fn this_mac_asks_another_mac_in_the_words_of_connect() {
    let other = key();
    let member = team_of_another_mac(&other);
    let w = World::new(|vault, phone| held_by_another_mac(vault, phone, &member));
    let (ask, here) = (json!({"op":"requests_ask"}), json!({"op":"requests_here"}));
    let off = json!({"state":"off","waiting_for":null});
    assert_eq!(w.core.ok(here.clone()), off);

    let address = w.core.handle as usize;
    let request = ask.clone();
    let reply = std::thread::scope(|scope| {
        let op = scope.spawn(move || call(address as *mut ApassyMac, &request));
        let check = w.core.next_check();
        w.core.ok(json!({
            "op":"owner_check_finish", "check_id":check["check_id"], "outcome":"cancelled",
        }));
        let text = format!("{} {}", check["title"], check["reason"]).to_lowercase();
        assert!(text.contains("requests"), "{text}");
        for word in ["relay", "tailscale", "://"] {
            assert!(!text.contains(word), "{text}");
        }
        op.join().unwrap()
    });
    assert_eq!(reply["error"]["code"], "cancelled", "{reply}");
    assert_eq!(w.core.ok(here.clone()), off);

    let reply = w.core.allowed(ask, || {});
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        w.core.ok(here.clone()),
        json!({"state":"waiting","waiting_for":"approval"})
    );
    assert_eq!(w.core.ok(json!({"op":"requests_ask_cancel"})), json!({}));
    assert_eq!(w.core.ok(here), off);
}

/// This Mac asks through the team of another Mac and has no queue of its own, because only a code
/// paired it. The relay there can still give it an old answer of a watch, so "off" waits for this
/// Mac too. Its own tick confirms the revoke after the sync brought it.
#[test]
fn a_mac_without_a_queue_confirms_a_watch_that_is_off() {
    let other = key();
    let member = team_of_another_mac(&other);
    let (own, sign, answer) = (key(), key(), key());
    let w = World::new(|vault, phone| {
        held_by_another_mac(vault, phone, &member);
        for (kind, name, key, answer, number) in [
            (TrustedDeviceKind::Mac, "Synthetic Mac", &own, None, 2),
            (
                TrustedDeviceKind::Watch,
                WATCH,
                &sign,
                Some(answer.public_key()),
                3,
            ),
        ] {
            let uuid = new_device_uuid().unwrap();
            vault
                .register_trusted_device(&uuid, name, kind, key.public_key(), answer)
                .unwrap();
            vault
                .set_trusted_device_relay_id(&uuid, &member.team_id, number)
                .unwrap();
        }
        vault
            .add_relay_membership(&RelayMembership {
                device_id: 2,
                public_key: own.public_key().to_vec(),
                key_pkcs8: own.pkcs8().unwrap().clone(),
                ..team_of_another_mac(&other)
            })
            .unwrap();
    });
    let waits_for = |vault: &mut Vault| {
        let view = watch_switch(vault, &w.phone.account, None, now()).unwrap();
        assert_eq!(view.state, SwitchState::Removing);
        let mut names = view.waits_for;
        names.sort();
        names
    };
    w.sync_from_other_device(|vault| {
        revoke_watch(vault, sign.public_key(), now()).unwrap();
        assert_eq!(waits_for(vault), ["Other Mac", "Synthetic Mac"]);
    });
    // The other Mac is away, so only its name stays.
    wait_for(|| {
        w.devices();
        (waits_for(&mut w.other_copy()) == ["Other Mac"]).then_some(())
    });
}

/// The owner turned the requests of this Mac off on the other Mac. This Mac asks again with the key
/// that it has: it says that it waits, and the ask can be taken back.
#[test]
fn a_mac_that_was_turned_off_shows_and_takes_back_its_new_ask() {
    let other = key();
    let member = team_of_another_mac(&other);
    let w = World::new(|vault, phone| {
        held_by_another_mac(vault, phone, &member);
        let own = key();
        let uuid = new_device_uuid().unwrap();
        vault
            .register_trusted_device(
                &uuid,
                "Synthetic Mac",
                TrustedDeviceKind::Mac,
                own.public_key(),
                None,
            )
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, &member.team_id, 2)
            .unwrap();
        vault
            .add_relay_membership(&RelayMembership {
                device_id: 2,
                public_key: own.public_key().to_vec(),
                key_pkcs8: own.pkcs8().unwrap().clone(),
                ..team_of_another_mac(&other)
            })
            .unwrap();
        vault.set_requests_on(&uuid, false).unwrap();
    });
    let here = json!({"op":"requests_here"});
    let off = json!({"state":"off","waiting_for":null});
    assert_eq!(w.core.ok(here.clone()), off);
    let reply = w.core.allowed(json!({"op":"requests_ask"}), || {});
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        w.core.ok(here.clone()),
        json!({"state":"waiting","waiting_for":"approval"})
    );
    assert_eq!(w.core.ok(json!({"op":"requests_ask_cancel"})), json!({}));
    assert_eq!(w.core.ok(here), off);
}

/// The questions team of the vault changes while the owner reads the check: that check does not
/// cover the new team, and no ask is written.
#[test]
fn an_ask_for_another_team_than_the_owner_saw_is_not_written() {
    let other = key();
    let member = team_of_another_mac(&other);
    let w = World::new(|vault, phone| held_by_another_mac(vault, phone, &member));
    let reply = w.core.allowed(json!({"op":"requests_ask"}), || {
        w.sync_from_other_device(|vault| vault.set_questions_team("t_7k2m5q4x3d").unwrap());
    });
    assert_eq!(reply["error"]["code"], "changed", "{reply}");
    assert_eq!(w.core.ok(json!({"op":"requests_here"}))["state"], "off");
}

/// This Mac asked another Mac, and it takes the ask back after a sync brought the allowance and
/// before the core took the route. The key stays, and the requests come here.
#[test]
fn a_cancel_after_the_allowance_keeps_this_mac_working() {
    let other = key();
    let member = team_of_another_mac(&other);
    let mut own = None;
    let w = World::new(|vault, phone| {
        held_by_another_mac(vault, phone, &member);
        let key = ask_key(vault, &phone.account.origin).unwrap();
        let offer =
            SignedOffer::new(TrustedDeviceKind::Mac, "Synthetic Mac", &key, None, now()).unwrap();
        phone.ask(vault, &offer);
        own = Some(key.public_key().to_vec());
    });
    let own = own.unwrap();
    assert_eq!(
        w.core.ok(json!({"op":"requests_here"})),
        json!({"state":"waiting","waiting_for":"approval"})
    );
    w.sync_from_other_device(|vault| {
        let uuid = new_device_uuid().unwrap();
        vault
            .register_trusted_device(&uuid, "Synthetic Mac", TrustedDeviceKind::Mac, &own, None)
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, &member.team_id, 2)
            .unwrap();
        close_ask(vault, &ask_id(&own)).unwrap();
    });
    // The answer says nothing about the allowance: the app reads `requests_here`.
    assert_eq!(w.core.ok(json!({"op":"requests_ask_cancel"})), json!({}));
    let here = w.core.ok(json!({"op":"requests_here"}));
    assert_ne!(here["state"], "off", "{here}");
    wait_for(|| (w.core.ok(json!({"op":"requests_here"}))["state"] == "on").then_some(()));
    let (vault, _, _dir) = w.close();
    let now_here = questions_membership(&vault).unwrap().unwrap();
    assert_eq!((now_here.public_key, now_here.device_id), (own, 2));
}

/// A pairing of 0.5.30 through a hosted relay moves to this Mac with the keys and the row that
/// it has, only after the iPhone asked and the owner allowed it.
#[test]
fn a_hosted_pairing_moves_to_this_mac_with_its_keys() {
    let relay = FakeRelay::start();
    let (w, hosted, number, uuid) = hosted_world(&relay, false);
    let hosted_key = hosted.public_key.clone();
    let old_row = format!("q:{}:{number}", hosted.team_id);
    let request = json!({"op":"requests_move"});

    // Before the iPhone asks nothing says which account device it is: no guess by its name.
    let snapshot = w.devices_when(|snapshot| !rows(snapshot, "account:").is_empty());
    assert_eq!(
        snapshot["move"],
        json!({"ready":false,"missing":[PHONE]}),
        "{snapshot}"
    );
    assert!(rows(&snapshot, "q:")[0]["account_device"].is_null());
    w.core.refused(request.clone(), "not_ready");

    w.sync_from_other_device(|vault| w.phone.ask(vault, &w.phone.offer(&w.phone.answer)));
    let snapshot = w.devices_when(|snapshot| snapshot["move"]["ready"] == true);
    assert!(
        snapshot["asks"].as_array().unwrap().is_empty(),
        "a part of the move"
    );
    let paired = rows(&snapshot, "q:");
    assert_eq!(paired[0]["id"], old_row);
    assert_eq!(paired[0]["account_device"], w.phone.device_id);
    assert!(rows(&snapshot, "account:").is_empty());

    w.core.cancelled(request.clone());
    let snapshot = w.devices();
    assert_eq!(snapshot["move"]["ready"], true);
    assert_eq!(rows(&snapshot, "q:")[0]["id"], old_row);

    let reply = w.core.allowed(request.clone(), || {});
    assert_eq!(reply["ok"], true, "{reply}");
    let snapshot = w.devices_when(|snapshot| {
        rows(snapshot, "q:")
            .iter()
            .any(|row| !row["account_device"].is_null())
    });
    assert!(snapshot["move"].is_null());
    let paired = rows(&snapshot, "q:");
    assert_eq!(paired.len(), 1);
    assert_ne!(paired[0]["id"], old_row);
    assert_eq!(paired[0]["requests"], "on");
    assert_eq!(paired[0]["account_device"], w.phone.device_id);
    w.core.refused(request, "changed");

    // The iPhone still has its hosted membership, and takes the route with the same key.
    let mut copy = w.other_copy();
    let phone_key = copy_of(&w.phone.sign);
    let phone_membership = RelayMembership {
        device_id: number,
        public_key: phone_key.public_key().to_vec(),
        key_pkcs8: phone_key.pkcs8().unwrap().clone(),
        ..hosted
    };
    copy.add_relay_membership(&phone_membership).unwrap();
    assert!(take_route(&mut copy, &w.phone.account, now()).unwrap());
    let member = questions_membership(&copy).unwrap().unwrap();
    assert_ne!(member.team_id, phone_membership.team_id);
    assert_eq!(member.public_key, w.phone.sign.public_key());
    assert_eq!(
        paired[0]["id"],
        format!("q:{}:{}", member.team_id, member.device_id)
    );

    let (vault, phone, _dir) = w.close();
    let device = vault.trusted_device(&uuid).unwrap().expect("the same row");
    assert_eq!(device.sign_key, phone.sign.public_key());
    assert_eq!(
        device.answer_key.as_deref(),
        Some(phone.answer.public_key())
    );
    // This Mac is one live row with its new key. The key that it left is trusted no more.
    let macs: Vec<_> = vault
        .trusted_devices()
        .unwrap()
        .into_iter()
        .filter(|device| device.kind == TrustedDeviceKind::Mac)
        .collect();
    assert_eq!(macs.len(), 1);
    let member = questions_membership(&vault).unwrap().unwrap();
    assert_eq!(macs[0].sign_key, member.public_key);
    assert_ne!(member.public_key, hosted_key);
    assert!(vault.trusted_key_removed(&hosted_key).unwrap());
}

impl World {
    /// The owner allows the one ask. Returns the id of the row of the device.
    fn pair(&self) -> String {
        let reply = self.core.allowed(allow(&self.shown_ask()), || {});
        assert_eq!(reply["ok"], true, "{reply}");
        let snapshot = self.devices_when(|snapshot| rows(snapshot, "q:").len() == 1);
        let row = &rows(&snapshot, "q:")[0];
        assert_eq!(row["requests"], "on");
        row["id"].as_str().unwrap().to_owned()
    }

    /// The row `id` of `devices` says `state` for the requests of its device.
    fn requests_are(&self, id: &str, state: &str) {
        self.devices_when(|snapshot| {
            rows(snapshot, id)
                .iter()
                .any(|row| row["id"] == id && row["requests"] == state)
        });
    }

    /// `requests_set` to off: at once, without an owner check.
    fn turn_off(&self, id: &str) {
        while self.core.checks.try_recv().is_ok() {}
        assert_eq!(self.core.ok(switch(id, false)), json!({}));
        while let Ok(event) = self.core.checks.try_recv() {
            assert_ne!(event["type"], "check", "Off needs no owner check.");
        }
        self.requests_are(id, "off");
    }
}

fn switch(id: &str, on: bool) -> Value {
    json!({"op":"requests_set", "id":id, "on":on})
}

/// The paired device of `kind` in the vault of this Mac, its team, and its number there.
fn paired_device(vault: &Vault, kind: TrustedDeviceKind) -> (TrustedDevice, String, u64) {
    let team = questions_membership(vault).unwrap().unwrap().team_id;
    device_in_team(vault, team, kind)
}

/// The paired device of `kind` in a synced copy. The membership of the Mac never syncs, so the
/// team is the questions team that the vault names.
fn synced_device(copy: &Vault, kind: TrustedDeviceKind) -> (TrustedDevice, String, u64) {
    assert!(questions_membership(copy).unwrap().is_none());
    let team = copy.questions_team().unwrap().expect("the synced team");
    device_in_team(copy, team, kind)
}

fn device_in_team(
    vault: &Vault,
    team: String,
    kind: TrustedDeviceKind,
) -> (TrustedDevice, String, u64) {
    let device = vault
        .trusted_devices()
        .unwrap()
        .into_iter()
        .find(|device| device.kind == kind)
        .expect("the paired device");
    let number = device.relay_devices[&team];
    (device, team, number)
}

/// Off works at once and keeps the pairing. On needs a fresh owner check that covers the device
/// as it is after the check.
#[test]
fn the_switch_keeps_the_pairing_and_on_needs_the_owner() {
    let w = World::new(|vault, phone| phone.ask(vault, &phone.offer(&phone.answer)));
    let id = w.pair();

    for field in ["id", "on"] {
        let mut request = switch(&id, false);
        request.as_object_mut().unwrap().remove(field);
        w.core.refused(request, "invalid_input");
    }
    let this_mac = w.devices()["devices"][0]["id"].as_str().unwrap().to_owned();
    for (other, on) in [
        ("q:t_7k2m5q4x3c:99", false),
        ("q:t_7k2m5q4x3c:99", true),
        (this_mac.as_str(), false),
    ] {
        w.core.refused(switch(other, on), "changed");
    }
    w.requests_are(&id, "on");

    w.turn_off(&id);
    // The next sync carries the switch. The row, the keys, and the number stay.
    let copy = w.other_copy();
    let (device, team, number) = synced_device(&copy, TrustedDeviceKind::Iphone);
    assert_eq!(id, format!("q:{team}:{number}"));
    assert_eq!(device.sign_key, w.phone.sign.public_key());
    assert_eq!(
        device.answer_key.as_deref(),
        Some(w.phone.answer.public_key())
    );
    assert!(copy.answering_device(&device.uuid).unwrap().is_none());

    w.core.cancelled(switch(&id, true));
    w.requests_are(&id, "off");
    let reply = w.core.allowed(switch(&id, true), || {});
    assert_eq!(reply, json!({"ok":true,"result":{}}));
    w.requests_are(&id, "on");
    let copy = w.other_copy();
    assert_eq!(
        copy.answering_device(&device.uuid).unwrap().unwrap().uuid,
        device.uuid
    );

    // Another device removes the iPhone while the owner reads the check.
    w.turn_off(&id);
    let reply = w.core.allowed(switch(&id, true), || {
        w.sync_from_other_device(|vault| {
            assert!(vault.remove_trusted_device(&device.uuid).unwrap());
        });
    });
    assert_eq!(reply["error"]["code"], "changed", "{reply}");
    let (vault, _, _dir) = w.close();
    assert!(vault.answering_device(&device.uuid).unwrap().is_none());
    assert!(!vault.requests_on(&device.uuid).unwrap());
}

/// After Off through the interface, the Face ID key of the iPhone makes no proof for a run. The
/// same signature makes one when the requests are on.
#[test]
fn an_iphone_that_the_owner_turned_off_approves_no_run() {
    let w = World::new(|vault, phone| phone.ask(vault, &phone.offer(&phone.answer)));
    w.turn_off(&w.pair());
    let (vault, phone, _dir) = w.close();
    let (device, team, _) = paired_device(&vault, TrustedDeviceKind::Iphone);
    let slot: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let gate = OwnerGate::new(Arc::clone(&slot), None);
    let run = PendingRun {
        id: 123,
        agent: "Synthetic agent".to_owned(),
        command: vec!["true".to_owned()],
        cwd: "/tmp".to_owned(),
        env_names: vec!["SYNTHETIC_KEY".to_owned()],
        purpose: "Synthetic test".to_owned(),
        risk: String::new(),
        user_request: String::new(),
        request_source: String::new(),
        agent_request: String::new(),
        remember: None,
        question: QuestionInfo::default(),
    };
    let (qid, time) = ("oKGio6SlpqeoqaqrrK2urw", now());
    let digest = question_digest_v2_hex(&run);
    let text = answer_string(
        &device.uuid,
        &team,
        qid,
        &Choice::ApproveOnce,
        &digest,
        time,
    )
    .unwrap();
    let signature = phone.answer.sign(text.as_bytes()).unwrap();
    let approve = || {
        let check = OwnerCheck::Remote {
            device_uuid: device.uuid.clone(),
            team_id: team.clone(),
            qid: qid.to_owned(),
            time,
            signature: signature.clone(),
            correction_of: None,
        };
        gate.authorize(OwnerAction::ApproveRun(run.clone()), check)
            .map(drop)
    };
    assert_eq!(approve(), Err(OwnerAuthError::RemoteRejected));
    slot.lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .set_requests_on(&device.uuid, true)
        .unwrap();
    assert_eq!(approve(), Ok(()));
}

/// A new agent asks for one use of the credential `item`. Returns the id of the open request.
/// Each write of the switch ends the open requests, so a test makes the request after it.
fn access_request(vault: &mut Vault, item: u64, agent: &str, cwd: &Path) -> u64 {
    let agent = vault.register_agent(agent).unwrap().0;
    vault.set_agent_sees_all(agent.id, true).unwrap();
    let response = access_once::create(
        vault,
        &agent,
        item,
        "Synthetic watch request",
        cwd.to_str(),
        &access::Scope {
            action: access::Action::Read,
            hosts: vec!["api.example.test".into()],
        },
    );
    assert!(response.ok, "{response:?}");
    let id = response.result.unwrap()["request_id"].as_u64().unwrap();
    let record = vault.scoped_access_request(id).unwrap();
    assert!(vault.access_record_live(&record), "the request is open");
    assert!(record.card.card.offers(access::Choice::AllowOnce));
    id
}

/// An Apple Watch that the owner turned off through the interface keeps both keys, and neither
/// decides an access request: not when the Mac reads the answer, and not when Off comes between
/// the check and the decision.
#[test]
fn a_watch_that_the_owner_turned_off_decides_no_access_request() {
    let (sign, answer) = (key(), key());
    let offer = SignedOffer::new(
        TrustedDeviceKind::Watch,
        WATCH,
        &sign,
        Some(answer.public_key()),
        now(),
    )
    .unwrap();
    let w = World::new(|vault, phone| phone.ask(vault, &offer));
    w.turn_off(&w.pair());
    let (mut vault, _, _dir) = w.close();
    let (watch, _, number) = paired_device(&vault, TrustedDeviceKind::Watch);
    assert_eq!(watch.sign_key, sign.public_key());
    assert_eq!(watch.answer_key.as_deref(), Some(answer.public_key()));

    let item = vault
        .add(ItemDraft {
            title: "Synthetic token".to_owned(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".to_owned(),
                value: SecretValue::new("SYNTH-watch-switch".to_owned()),
                secret: true,
            }],
        })
        .unwrap()
        .id;
    let delivery = EnvDelivery::Placeholder(vec!["api.example.test".into()]);
    vault
        .set_env_binding_with(item, "API_TOKEN", "token", &delivery)
        .unwrap();
    let project = tempfile::tempdir().unwrap();
    let cwd = std::fs::canonicalize(project.path()).unwrap();
    let answers = [
        (access::Choice::Deny, &sign),
        (access::Choice::AllowOnce, &answer),
    ];
    let signed = |vault: &Vault, id: u64, choice: access::Choice, key: &DeviceKey| {
        let card = vault.scoped_access_request(id).unwrap().card;
        let mut reply = access::Answer::prepare(&card, &watch.uuid, choice, now()).unwrap();
        let signature = key.sign(&reply.message(&card).unwrap()).unwrap();
        reply.signature = relay_api::encode_b64u(&signature);
        reply
    };

    let id = access_request(&mut vault, item, "first agent", &cwd);
    for (choice, key) in answers {
        let reply = signed(&vault, id, choice, key);
        assert_eq!(
            RemoteAccessAnswer::verify(&vault, id, reply, number).unwrap_err(),
            access::Error::Identity,
            "{choice:?}"
        );
    }
    assert!(vault.scoped_access_request(id).unwrap().receipt.is_none());

    // On: both keys count again. Off before the decision refuses both.
    vault.set_requests_on(&watch.uuid, true).unwrap();
    let id = access_request(&mut vault, item, "second agent", &cwd);
    let checked = answers.map(|(choice, key)| {
        let reply = signed(&vault, id, choice, key);
        RemoteAccessAnswer::verify(&vault, id, reply, number).unwrap()
    });
    vault.set_requests_on(&watch.uuid, false).unwrap();
    for proof in checked {
        assert_eq!(
            proof.commit(&mut vault).unwrap_err(),
            access::Error::Identity
        );
    }
    assert!(vault.scoped_access_request(id).unwrap().receipt.is_none());
}
