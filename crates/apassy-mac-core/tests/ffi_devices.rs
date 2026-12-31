#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr;
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use apassy::contracts::CredentialKind;
use apassy::questions::QuestionsClient;
use apassy::questions::device_link::{link_device_name, watch_link_device_name};
use apassy::relay::connect::prepare_connect;
use apassy::relay::pairing::PairingChannel;
use apassy::sync::{
    self as relay_api, DeviceKey, FolderSync, PairedLink, PendingJoin, RelayConfig, RelaySync,
    SyncConfig,
};
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy::vaults::{Registry, SyncLink, now};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

mod common;
#[path = "../../../tests/common/fake_relay.rs"]
mod fake_relay;

use common::assert_shape;
use fake_relay::FakeRelay;

const PASS: &str = "Synthetic S7b vault passphrase";
const NEW_PASS: &str = "Synthetic S7b new passphrase";
const WAIT: Duration = Duration::from_secs(20);

unsafe extern "C" fn event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Client keeps the sender alive until the core has stopped.
    let send = unsafe { &*context.cast::<Sender<String>>() };
    // SAFETY: The FFI callback supplies a NUL-terminated string for this call.
    let event = unsafe { CStr::from_ptr(event) };
    let _ = send.send(event.to_string_lossy().into_owned());
}

struct Client {
    core: *mut ApassyMac,
    _send: Box<Sender<String>>,
    events: Receiver<String>,
    secrets: Mutex<Vec<String>>,
}

impl Client {
    fn new(dir: &Path) -> Self {
        Self::start(dir, false)
    }

    /// `broker`: the agent service runs, so this Mac's node can start.
    fn start(dir: &Path, broker: bool) -> Self {
        let config = CString::new(
            json!({
                "data_dir":dir, "host_home":dir, "start_broker":broker, "log_decisions":false,
            })
            .to_string(),
        )
        .unwrap();
        let (send, events) = mpsc::channel();
        let mut send = Box::new(send);
        // SAFETY: config and send live through the call. Client retains send through free.
        let core = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(event),
                Some(event),
                ptr::from_mut(&mut *send).cast(),
            )
        };
        assert!(!core.is_null());
        Self {
            core,
            _send: send,
            events,
            secrets: Mutex::new(vec![
                PASS.to_owned(),
                NEW_PASS.to_owned(),
                "handoff=".to_owned(),
                "apassy_lnk_".to_owned(),
            ]),
        }
    }

    fn check_bytes(&self, bytes: &[u8]) {
        assert!(
            self.secrets.lock().unwrap().iter().all(|secret| {
                bytes
                    .windows(secret.len())
                    .all(|part| part != secret.as_bytes())
            }),
            "A non-secret reply or event exposed pairing data."
        );
    }

    fn call(&self, request: Value) -> Value {
        let response = call(self.core, request, |bytes| self.check_bytes(bytes));
        self.drain();
        response
    }

    fn call_when_sync_is_idle(&self, request: Value) -> Value {
        wait_for(|| {
            let reply = self.call(request.clone());
            (reply["error"]["code"] != "busy").then_some(reply)
        })
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert!(reply["ok"] == true, "Core error: {}", reply["error"]);
        reply["result"].clone()
    }

    fn drain(&self) {
        for event in self.events.try_iter() {
            self.check_bytes(event.as_bytes());
        }
    }

    /// The core refuses `request` with `code`, and it asks the owner for nothing.
    /// Returns the message.
    fn refused(&self, request: Value, code: &str) -> String {
        self.drain();
        let reply = call(self.core, request, |bytes| self.check_bytes(bytes));
        for event in self.events.try_iter() {
            self.check_bytes(event.as_bytes());
            let event: Value = serde_json::from_str(&event).unwrap();
            assert_ne!(event["type"], "check", "An owner check for a dead end.");
        }
        assert_eq!(reply["error"]["code"], code, "{reply}");
        reply["error"]["message"].as_str().unwrap().to_owned()
    }

    fn pass_check(&self, request: Value, cancel: bool) -> Value {
        let address = self.core as usize;
        std::thread::scope(|scope| {
            let op = scope.spawn(move || call(address as *mut ApassyMac, request, |_| {}));
            let deadline = Instant::now() + WAIT;
            while !op.is_finished() {
                let event = match self.events.recv_timeout(Duration::from_millis(100)) {
                    Ok(event) => event,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        assert!(Instant::now() < deadline, "Expected a Devices owner check.");
                        continue;
                    }
                    Err(error) => panic!("The owner-check channel closed: {error}"),
                };
                self.check_bytes(event.as_bytes());
                let check: Value = serde_json::from_str(&event).unwrap();
                if check["type"] != "check" {
                    continue;
                }
                assert_eq!(check["subject"], "devices");
                assert!(check["question"].is_null() && check["item"].is_null());
                let (outcome, passphrase) = if cancel {
                    ("cancelled", None)
                } else if check["method"] == "touch_id" {
                    ("use_passphrase", None)
                } else {
                    assert_eq!(check["method"], "passphrase");
                    ("passphrase", Some(PASS))
                };
                let reply = call(
                    self.core,
                    json!({
                        "op":"owner_check_finish", "check_id":check["check_id"],
                        "outcome":outcome,"passphrase":passphrase,
                    }),
                    |bytes| self.check_bytes(bytes),
                );
                assert_eq!(reply["ok"], true);
                if cancel || passphrase.is_some() {
                    break;
                }
            }
            let reply = op.join().unwrap();
            self.check_bytes(reply.to_string().as_bytes());
            self.drain();
            reply
        })
    }

    fn qr(&self, id: &str) -> Value {
        let reply = call(self.core, json!({"op":"pair_code","pairing":id}), |_| {});
        assert_eq!(reply["ok"], true);
        let link = reply["result"]["link"].as_str().expect("Secret link.");
        let parsed = PairedLink::parse(link).expect("A pairing URL.");
        let handoff = parsed.handoff.as_ref().expect("A handoff.");
        let key = handoff.split('.').nth(2).expect("A handoff key.");
        self.secrets
            .lock()
            .unwrap()
            .extend([parsed.code.to_string(), key.to_owned()]);
        self.drain();
        reply
    }

    fn step(&self, id: &str, step: &str) -> Value {
        wait_for(|| {
            let value = self.ok(json!({"op":"pair_status","pairing":id}));
            (value["step"] == step).then_some(value)
        })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: All scoped calls have finished. The sender is alive through free.
        unsafe { apassy_mac_free(self.core) };
        if !std::thread::panicking() {
            self.drain();
        }
    }
}

fn call(core: *mut ApassyMac, request: Value, check: impl FnOnce(&[u8])) -> Value {
    let request = CString::new(request.to_string()).unwrap();
    // SAFETY: The owning Client lives through this call and keeps callbacks valid.
    let reply = unsafe { apassy_mac_call(core, request.as_ptr()) };
    assert!(!reply.is_null());
    // SAFETY: The reply remains live until free_string below.
    let bytes = unsafe { CStr::from_ptr(reply) }.to_bytes();
    let result = serde_json::from_slice(bytes);
    check(bytes);
    // SAFETY: The test no longer reads the reply.
    unsafe { apassy_mac_free_string(reply) };
    result.expect("A JSON response.")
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

fn seed(dir: &Path, work: impl FnOnce(&mut Vault, &mut Registry, &str, &Path)) -> String {
    let path = dir.join("Personal.apassy");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let mut registry = Registry::new();
    let id = registry.add("Personal", &path, now()).unwrap();
    registry.mark_opened(&id, now()).unwrap();
    work(&mut vault, &mut registry, &id, &path);
    registry.save(dir).unwrap();
    id
}

fn fixture(name: &str) -> Value {
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/devices.json"
    ))
    .unwrap();
    fixtures[name]["response"]["result"].clone()
}

#[test]
fn pairs_phone_and_watch_and_revokes_them_after_the_owner_selects_remove() {
    let relay = FakeRelay::start();
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), |vault, _, _, _| {
        // A saved codeless attempt supplies the FakeRelay URL and tests the same
        // recovery path as a real retry. The core will create the team after the check.
        prepare_connect(vault, &relay.url, "Personal", "Test Mac").unwrap();
    });
    let client = Client::new(dir.path());
    assert_eq!(
        client.call(json!({"op":"devices"}))["error"]["code"],
        "locked"
    );
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(
        client.call(json!({"op":"pair_start","kind":"watch"}))["error"]["code"],
        "unavailable"
    );

    let iphone = json!({"op":"pair_start","kind":"iphone"});
    assert_eq!(
        client.pass_check(iphone.clone(), true)["error"]["code"],
        "cancelled"
    );
    assert!(relay.connect_teams().is_empty());
    let start = client.pass_check(iphone, false)["result"].clone();
    assert_shape(&start, &fixture("pair_start"), "pair_start");
    assert_eq!(relay.connect_teams().len(), 1);
    let pairing = start["pairing"].as_str().unwrap();
    let qr = client.qr(pairing);
    let link = qr["result"]["link"].as_str().unwrap();
    let phone_key = DeviceKey::generate().unwrap();
    let answer = DeviceKey::generate().unwrap();
    let name = link_device_name("Test iPhone", answer.public_key()).unwrap();
    let pending = PendingJoin::request_with_key(
        link,
        &relay.url,
        &name,
        DeviceKey::from_pkcs8(phone_key.pkcs8().unwrap().clone()).unwrap(),
    )
    .unwrap();
    let words = client.step(pairing, "words");
    assert_shape(&words, &fixture("pair_words"), "pair_status");
    assert_eq!(
        words["words"],
        json!(pending.safety.split_whitespace().collect::<Vec<_>>())
    );
    let confirm = json!({"op":"pair_confirm","pairing":pairing});
    assert_eq!(
        client.pass_check(confirm.clone(), true)["error"]["code"],
        "cancelled"
    );
    assert!(pending.poll().unwrap().is_none());
    assert_eq!(client.pass_check(confirm, false)["ok"], true);
    assert_shape(
        &client.step(pairing, "done"),
        &fixture("pair_done"),
        "pair_done",
    );
    let joined = pending.poll().unwrap().unwrap();
    let phone = QuestionsClient::from_member(joined.member());
    let (_, channel) = PairingChannel::parse(link).unwrap();
    let handoff = channel
        .receive(&phone, phone.team_id(), &phone_key, &name)
        .unwrap()
        .unwrap();
    assert!(
        handoff
            .devices
            .iter()
            .any(|device| device.answer_key.as_deref() == Some(answer.public_key()))
    );

    let watch = client.ok(json!({"op":"pair_start","kind":"watch"}));
    let watch_pair = watch["pairing"].as_str().unwrap();
    let watch_qr = client.qr(watch_pair);
    let watch_key = DeviceKey::generate().unwrap();
    let watch_name = watch_link_device_name("Test Watch", watch_key.public_key()).unwrap();
    let waiting_watch = PendingJoin::request(
        watch_qr["result"]["link"].as_str().unwrap(),
        &relay.url,
        &watch_name,
    )
    .unwrap();
    assert_eq!(
        client.step(watch_pair, "words")["words"],
        json!(waiting_watch.safety.split_whitespace().collect::<Vec<_>>())
    );
    assert_eq!(
        client.pass_check(json!({"op":"pair_confirm","pairing":watch_pair}), false)["ok"],
        true
    );
    client.step(watch_pair, "done");

    let phone_id = format!("q:{}:{}", phone.team_id(), phone.device_id().unwrap());
    let joined_watch =
        QuestionsClient::from_member(waiting_watch.poll().unwrap().unwrap().member());
    let watch_id = format!(
        "q:{}:{}",
        joined_watch.team_id(),
        joined_watch.device_id().unwrap()
    );
    let snapshot = wait_for(|| {
        let snapshot = client.ok(json!({"op":"devices"}));
        snapshot["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == phone_id && row["state"] == "ready")
            .then_some(snapshot)
    });
    let rows = snapshot["devices"].as_array().unwrap();
    let watch = rows.iter().find(|row| row["id"] == watch_id).unwrap();
    assert_eq!(watch["answers"], "Access requests: Allow Once and Deny.");
    assert_eq!(watch["parent"], phone_id);
    assert_eq!(rows[0]["state"], "this_mac");

    let remove = relay.hold(
        &format!("DELETE /v1/devices/{}", phone.device_id().unwrap()),
        WAIT,
    );
    assert_eq!(
        client.ok(json!({"op":"device_remove","id":phone_id,"watches":[watch_id]})),
        json!({})
    );
    remove.wait_entered();
    let snapshot = client.ok(json!({"op":"devices"}));
    assert!(
        snapshot["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == phone_id && row["state"] == "removing")
    );
    remove.release();
    wait_for(|| {
        let snapshot = client.ok(json!({"op":"devices"}));
        (snapshot["devices"].as_array().unwrap().len() == 1).then_some(())
    });
    assert_eq!(relay.devices().len(), 1);
    client.drain();
}

#[test]
fn refuses_a_join_replaces_the_code_expires_and_clears_on_cancel() {
    let relay = FakeRelay::start();
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), |vault, _, _, _| {
        prepare_connect(vault, &relay.url, "Personal", "Test Mac").unwrap();
    });
    let client = Client::new(dir.path());
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    let start = client.pass_check(json!({"op":"pair_start","kind":"iphone"}), false);
    let id = start["result"]["pairing"].as_str().unwrap();
    let qr = client.qr(id);
    let link = qr["result"]["link"].as_str().unwrap();
    let answer = DeviceKey::generate().unwrap();
    let name = link_device_name("Refused iPhone", answer.public_key()).unwrap();
    let phone = PendingJoin::request(link, &relay.url, &name).unwrap();
    client.step(id, "words");
    client.ok(json!({"op":"pair_refuse","pairing":id}));
    client.step(id, "refused");
    assert!(phone.poll().is_err());
    relay.advertise_link_expiry(now() + 2);
    let second = client.ok(json!({"op":"pair_new_code","pairing":id}));
    let second_id = second["pairing"].as_str().unwrap();
    assert_ne!(id, second_id);
    assert_eq!(
        client.call(json!({"op":"pair_code","pairing":id}))["error"]["code"],
        "changed"
    );
    client.step(second_id, "expired");
    assert_eq!(
        client.call(json!({"op":"pair_code","pairing":second_id}))["error"]["code"],
        "expired"
    );
    client.ok(json!({"op":"pair_cancel","pairing":second_id}));
    assert_eq!(
        client.call(json!({"op":"pair_status","pairing":second_id}))["error"]["code"],
        "changed"
    );
}

#[test]
fn reports_folder_sync_and_accepts_a_new_sync_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("folder");
    let id = seed(dir.path(), |vault, registry, id, path| {
        let sync = FolderSync::new(SyncConfig::in_data_dir(dir.path(), path, &folder, id));
        let report = sync.enable(vault, "Personal").unwrap();
        registry.entry_mut(id).unwrap().sync = Some(SyncLink::new(id, &folder, &report.file_name));
    });
    let client = Client::new(dir.path());
    let snapshot = client.ok(json!({"op":"sync"}));
    assert_eq!(snapshot["vaults"][0]["kind"], "folder");
    assert_eq!(snapshot["vaults"][0]["can_sync_now"], false);
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    assert_eq!(
        client.call_when_sync_is_idle(json!({"op":"sync_now","vault":id}))["ok"],
        true
    );
    let snapshot = client.ok(json!({"op":"sync"}));
    assert_eq!(snapshot["vaults"][0]["status"], "up_to_date");
    assert_eq!(snapshot["vaults"][0]["can_sync_now"], true);

    let synced_path = folder.join("Personal.apassy");
    let (mut remote, _) =
        Vault::adopt_sync_copy(&synced_path, &dir.path().join("remote.db"), PASS).unwrap();
    remote.unlock(PASS).unwrap();
    remote.change_passphrase(PASS, NEW_PASS).unwrap();
    let push = dir.path().join("remote-push.apassy");
    remote.write_sync_copy(&push, "Test Mac B").unwrap();
    std::fs::rename(push, synced_path).unwrap();
    drop(remote);
    wait_for(|| {
        // A background folder check can replace this status while the file changes.
        let reply = client.call(json!({"op":"sync_now","vault":id}));
        assert_eq!(reply["ok"], false);
        let snapshot = client.ok(json!({"op":"sync"}));
        (snapshot["vaults"][0]["status"] == "needs_passphrase").then_some(())
    });
    let rejected = client.call_when_sync_is_idle(
        json!({"op":"sync_passphrase","vault":id,"passphrase":"synthetic wrong value"}),
    );
    assert_eq!(rejected["error"]["code"], "wrong_passphrase");
    assert_eq!(
        client.call_when_sync_is_idle(
            json!({"op":"sync_passphrase","vault":id,"passphrase":NEW_PASS}),
        )["ok"],
        true
    );
    wait_for(|| {
        let snapshot = client.ok(json!({"op":"sync"}));
        (snapshot["vaults"][0]["status"] == "up_to_date").then_some(())
    });
    client.ok(json!({"op":"lock"}));
    client.ok(json!({"op":"unlock","passphrase":NEW_PASS}));
}

#[test]
fn relay_passphrase_recovery_leaves_other_ffi_calls_available() {
    let relay = FakeRelay::start();
    let remote_dir = tempfile::tempdir().unwrap();
    let remote_path = remote_dir.path().join("Remote.apassy");
    let mut remote = Vault::create(&remote_path, PASS).unwrap();
    remote.unlock(PASS).unwrap();
    let remote_sync = RelaySync::new(RelayConfig::in_data_dir(
        remote_dir.path(),
        &remote_path,
        &relay.url,
        "remote",
    ));
    remote_sync
        .create_team(&mut remote, "Personal", &relay.team_code(), "Other Mac")
        .unwrap();
    let link = remote_sync.create_link(&remote).unwrap();
    let pending = PendingJoin::request(&link.link, "", "Test Mac").unwrap();
    let links = remote_sync.pending_links(&remote, Some(&link)).unwrap();
    remote_sync.confirm_link(&remote, &links[0]).unwrap();
    let joined = pending.poll().unwrap().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let local_path = dir.path().join("Personal.apassy");
    let mut registry = Registry::new();
    let id = registry.add("Personal", &local_path, now()).unwrap();
    let local_sync = RelaySync::new(RelayConfig::in_data_dir(
        dir.path(),
        &local_path,
        &relay.url,
        &id,
    ));
    let download = joined.download(&dir.path().join("sync")).unwrap();
    let (local, adopted) = local_sync.adopt(&joined, &download, PASS).unwrap();
    drop(local);
    registry.entry_mut(&id).unwrap().sync = Some(SyncLink::relay(&id, adopted.link));
    registry.mark_opened(&id, now()).unwrap();
    registry.save(dir.path()).unwrap();

    remote.change_passphrase(PASS, NEW_PASS).unwrap();
    remote
        .add(ItemDraft {
            title: "Change from the other Mac".to_owned(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".to_owned(),
                value: SecretValue::new("Synthetic relay fixture token".to_owned()),
                secret: true,
            }],
        })
        .unwrap();
    assert!(remote_sync.sync(&mut remote).unwrap().pushed);

    let client = Client::new(dir.path());
    client.ok(json!({"op":"unlock","passphrase":PASS}));
    // The sync worker can take its first look while the vault is still locked.
    // Give its next periodic check (30 seconds) time to see the unlocked vault.
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let snapshot = client.ok(json!({"op":"sync"}));
        let status = &snapshot["vaults"][0]["status"];
        if status == "needs_passphrase" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Last relay sync status: {status}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let hold = relay.hold("GET /v1/sync/snapshot", Duration::from_secs(10));
    let address = client.core as usize;
    std::thread::scope(|scope| {
        let recovery = json!({"op":"sync_passphrase","vault":id,"passphrase":NEW_PASS});
        let recover = scope.spawn(move || call(address as *mut ApassyMac, recovery, |_| {}));
        hold.wait_entered();
        let (send, receive) = mpsc::channel();
        scope.spawn(move || {
            let reply = call(address as *mut ApassyMac, json!({"op":"devices"}), |_| {});
            let _ = send.send(reply);
        });
        let reply = receive.recv_timeout(Duration::from_secs(3));
        let recovering = !recover.is_finished();
        hold.release();
        let result = recover.join().unwrap();
        client.check_bytes(result.to_string().as_bytes());
        assert_eq!(result["ok"], true, "Recovery failed: {}", result["error"]);
        let reply = reply.expect("Devices can read while the relay holds its response.");
        client.check_bytes(reply.to_string().as_bytes());
        assert_eq!(reply["ok"], true);
        assert!(recovering);
    });
    wait_for(|| {
        let snapshot = client.ok(json!({"op":"sync"}));
        (snapshot["vaults"][0]["status"] == "up_to_date").then_some(())
    });
    client.ok(json!({"op":"lock"}));
    client.ok(json!({"op":"unlock","passphrase":NEW_PASS}));
}

/// Pairings with this Mac's own node: the real embedded relay, a fake Tailscale command
/// line, and a loopback Connect. The phone runs in this process, so it reaches the node
/// over the local route of the node origin; each test has a port, thus an origin, of its
/// own.
#[cfg(debug_assertions)]
mod this_mac {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::Permissions;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use apassy::connect::set_configured_origin;
    use apassy::host::node::{register_test_remote_connect, register_test_remote_node};
    use apassy::node::NodeOptions;
    use apassy::node::backend::{NodeBackend, NodeConfig, NodeError, NodeTailnet, RunningNode};
    use apassy::node::funnel::{CliOutput, TailscaleCli};
    use apassy::node::master_key::NoKeychain;
    use apassy::node::tunnel::{ConnectSetup, Failure, TunnelAuth, ws};
    use apassy::relay::membership::{adopt_questions_team, new_device_uuid, questions_membership};
    use apassy::vault::{MembershipPurpose, RelayMembership, TrustedDeviceKind};
    use apassy_relay::embedded::EmbeddedRelay;

    use super::*;

    const IPV4: &str = "100.64.9.9";
    const DNS: &str = "mac.example.ts.net";
    const ZONE: &str = "node.example.test";
    /// A relay that nothing answers for: no test asks a real one.
    const NO_RELAY: &str = "http://127.0.0.1:9";
    const REMOVE_FIRST: &str = "To change the route, remove the paired devices first.";

    /// Tailscale without an interface on this computer, so the front uses Serve in TCP
    /// mode.
    #[derive(Default)]
    struct FakeTailscale {
        on: AtomicBool,
        serve: Mutex<Option<(String, String)>>,
    }

    impl TailscaleCli for FakeTailscale {
        fn run(&self, args: &[&str]) -> Option<CliOutput> {
            let stdout = match args {
                ["status", "--json"] if self.on.load(Ordering::SeqCst) => json!({
                    "BackendState": "Running", "TailscaleIPs": [IPV4],
                    "Self": {"DNSName": format!("{DNS}."), "TailscaleIPs": [IPV4]},
                }),
                ["status", "--json"] => {
                    json!({"BackendState": "Stopped", "Self": {"DNSName": ""}})
                }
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
                // A pairing never opens a public route.
                ["funnel", "--bg", ..] => panic!("A pairing turned Funnel on: {args:?}"),
                _ => json!({}),
            };
            Some(CliOutput {
                success: true,
                stdout: stdout.to_string(),
                stderr: String::new(),
            })
        }
    }

    type Pause = (Sender<()>, Receiver<()>);

    /// The embedded relay, whose next start can wait for the test.
    #[derive(Default)]
    struct SlowRelay {
        relay: EmbeddedRelay,
        pause: Mutex<Option<Pause>>,
        starts: AtomicUsize,
    }

    impl NodeBackend for SlowRelay {
        fn start(&self, config: NodeConfig) -> Result<Box<dyn RunningNode>, NodeError> {
            self.start_on_tailnet(config, None)
        }

        fn start_on_tailnet(
            &self,
            config: NodeConfig,
            tailnet: Option<NodeTailnet>,
        ) -> Result<Box<dyn RunningNode>, NodeError> {
            let pause = self.pause.lock().unwrap().take();
            if let Some((entered, release)) = pause {
                entered.send(()).unwrap();
                let _ = release.recv_timeout(WAIT);
            }
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.relay.start_on_tailnet(config, tailnet)
        }
    }

    /// The open tunnels of the loopback Connect, by account token.
    static TUNNELS: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

    /// The one loopback Connect of this process, which is also its configured Connect:
    /// it registers every node, and keeps the WebSocket of a node open.
    fn connect_origin() -> &'static str {
        static ORIGIN: OnceLock<String> = OnceLock::new();
        ORIGIN.get_or_init(|| {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    std::thread::spawn(move || serve_connect(stream));
                }
            });
            set_configured_origin(&origin);
            origin
        })
    }

    fn serve_connect(mut stream: TcpStream) -> Option<()> {
        let mut reader = BufReader::new(stream.try_clone().ok()?);
        let mut first = String::new();
        reader.read_line(&mut first).ok()?;
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).ok()?;
            let Some((name, value)) = line.trim().split_once(':') else {
                break;
            };
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        if first.starts_with("POST /v1/tunnel/nodes ") {
            let mut body = vec![0; headers.get("content-length")?.parse().ok()?];
            reader.read_exact(&mut body).ok()?;
            let request: Value = serde_json::from_slice(&body).ok()?;
            let answer = json!({"ok": true, "result": {
                "node_id": "node_aaaaaaaaaa", "account_id": "acc_aaaaaaaaaa",
                "device_id": "dev_aaaaaaaaaa", "name": request["name"],
                "pin": request["pin"], "public_name": format!("aaaaaaaaaa.{ZONE}"),
                "online": false, "created_at": 1_790_000_000u64,
            }})
            .to_string();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .ok()?;
        } else if first.starts_with("GET /v1/tunnel/node ") {
            let accept = ws::accept_key(headers.get("sec-websocket-key")?);
            let token = headers
                .get("authorization")?
                .trim_start_matches("Bearer ")
                .to_owned();
            write!(
                stream,
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {}\r\n\r\n",
                ws::SUBPROTOCOL
            )
            .ok()?;
            *TUNNELS.lock().unwrap().entry(token.clone()).or_default() += 1;
            let mut bytes = [0; 256];
            while reader.read(&mut bytes).is_ok_and(|read| read > 0) {}
            *TUNNELS.lock().unwrap().entry(token).or_default() -= 1;
        }
        Some(())
    }

    /// The account of one test: a token of its own, and a failure that it can have.
    struct Account {
        token: String,
        failure: Mutex<Option<Failure>>,
    }

    impl Account {
        fn check(&self) -> Result<(), Failure> {
            self.failure.lock().unwrap().clone().map_or(Ok(()), Err)
        }

        fn tunnels(&self) -> usize {
            TUNNELS
                .lock()
                .unwrap()
                .get(&self.token)
                .copied()
                .unwrap_or_default()
        }
    }

    impl TunnelAuth for Account {
        fn origin(&self) -> String {
            connect_origin().to_owned()
        }
        fn with_token(
            &self,
            call: &mut dyn FnMut(&str) -> Result<(), Failure>,
        ) -> Result<(), Failure> {
            self.check()?;
            call(&self.token)
        }
        fn entitled(&self) -> Result<(), Failure> {
            self.check()
        }
        fn has_account(&self) -> bool {
            true
        }
        fn device_id(&self) -> Option<String> {
            None
        }
        fn sign_out(&self) {}
    }

    struct Mac {
        dir: tempfile::TempDir,
        tailscale: Arc<FakeTailscale>,
        account: Arc<Account>,
        /// This Mac has the account.
        connect: bool,
        backend: Arc<SlowRelay>,
        port: u16,
    }

    fn free_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    impl Mac {
        /// `tailscale`: Tailscale is on. `connect`: this Mac has a Connect account.
        fn new(tailscale: bool, connect: bool) -> Self {
            Self::with(tailscale, connect, |_, _, _, _| {})
        }

        fn with(
            tailscale: bool,
            connect: bool,
            work: impl FnOnce(&mut Vault, &mut Registry, &str, &Path),
        ) -> Self {
            let dir = tempfile::Builder::new()
                .permissions(Permissions::from_mode(0o700))
                .tempdir_in("/private/tmp")
                .unwrap();
            let port = free_port();
            seed(dir.path(), |vault, registry, id, path| {
                vault.set_cloud_tailnet_port(Some(port)).unwrap();
                work(vault, registry, id, path);
            });
            let cli = Arc::new(FakeTailscale::default());
            cli.on.store(tailscale, Ordering::SeqCst);
            Self {
                dir,
                tailscale: cli,
                account: Arc::new(Account {
                    token: format!("tok-synthetic-{port}"),
                    failure: Mutex::new(None),
                }),
                connect,
                backend: Arc::new(SlowRelay::default()),
                port,
            }
        }

        /// Start the core with the fakes of this Mac, and unlock the vault.
        fn open(&self) -> Client {
            register_test_remote_node(
                self.dir.path(),
                NodeOptions {
                    backend: self.backend.clone(),
                    cli: self.tailscale.clone(),
                    keys: Arc::new(NoKeychain),
                    data_dir: self.dir.path().join("node"),
                },
            );
            if self.connect {
                let mut setup = ConnectSetup::new(self.account.clone());
                setup.acme = None;
                setup.zone = ZONE.to_owned();
                register_test_remote_connect(self.dir.path(), setup);
            }
            let client = Client::start(self.dir.path(), true);
            client.ok(json!({"op":"unlock","passphrase":PASS}));
            client
        }

        /// Read the vault after the core closed it.
        fn vault<T>(&self, read: impl FnOnce(&Vault) -> T) -> T {
            let mut vault = Vault::open(&self.dir.path().join("Personal.apassy")).unwrap();
            vault.unlock(PASS).unwrap();
            read(&vault)
        }

        fn tailnet_on(&self) -> bool {
            self.vault(|vault| vault.cloud_node_setting().unwrap().tailnet_on)
        }

        /// Tailscale forwards the port of the node to this Mac.
        fn served(&self) -> bool {
            self.tailscale.serve.lock().unwrap().is_some()
        }

        fn starts(&self) -> usize {
            self.backend.starts.load(Ordering::SeqCst)
        }

        /// The route file of the node, as an earlier build or the Remote page wrote it.
        fn public_route(&self, word: &str) {
            let node = self.dir.path().join("node");
            std::fs::create_dir_all(&node).unwrap();
            std::fs::write(node.join("connect-route"), format!("{word}\n")).unwrap();
        }

        fn tailnet_origin(&self) -> String {
            format!("https://{IPV4}:{}", self.port)
        }

        /// The next start of the node waits for the returned sender.
        fn pause_start(&self) -> (Receiver<()>, Sender<()>) {
            let (entered, started) = mpsc::channel();
            let (release, wait) = mpsc::channel();
            *self.backend.pause.lock().unwrap() = Some((entered, wait));
            (started, release)
        }
    }

    fn start(route: &str) -> Value {
        json!({"op":"pair_start","kind":"iphone","route":route})
    }

    fn pair(client: &Client) -> Value {
        client.ok(json!({"op":"devices"}))["pair"].clone()
    }

    fn choices(team: Option<&str>, routes: &[&str], why: Option<(&str, &str)>) -> Value {
        json!({
            "team": team, "routes": routes, "watch": team == Some("relay"),
            "reason": why.map(|(reason, _)| reason), "text": why.map(|(_, text)| text),
        })
    }

    fn free(team: Option<&str>) -> Value {
        choices(team, &["this_mac", "relay"], None)
    }

    /// Make a code after the owner check. Returns the pairing and its routes.
    fn code(client: &Client, route: &str) -> (String, Value) {
        let reply = client.pass_check(start(route), false);
        assert_eq!(reply["ok"], true, "{reply}");
        (
            reply["result"]["pairing"].as_str().unwrap().to_owned(),
            reply["result"]["via"].clone(),
        )
    }

    fn link(client: &Client, pairing: &str) -> PairedLink {
        let reply = client.qr(pairing);
        PairedLink::parse(reply["result"]["link"].as_str().unwrap()).unwrap()
    }

    fn ask(client: &Client, pairing: &str) -> PendingJoin {
        let reply = client.qr(pairing);
        let answer = DeviceKey::generate().unwrap();
        let name = link_device_name("Test iPhone", answer.public_key()).unwrap();
        let pending =
            PendingJoin::request(reply["result"]["link"].as_str().unwrap(), "", &name).unwrap();
        assert_eq!(
            client.step(pairing, "words")["words"],
            json!(pending.safety.split_whitespace().collect::<Vec<_>>())
        );
        pending
    }

    /// An iPhone joins with the code of `pairing`. Returns the ID of its row.
    fn join(client: &Client, pairing: &str) -> String {
        let pending = ask(client, pairing);
        let confirm = json!({"op":"pair_confirm","pairing":pairing});
        assert_eq!(client.pass_check(confirm, false)["ok"], true);
        client.step(pairing, "done");
        let joined = pending.poll().unwrap().unwrap();
        let member = joined.member();
        format!("q:{}:{}", member.team_id(), joined.device_id())
    }

    fn remove(client: &Client, phone: &str) {
        client.ok(json!({"op":"device_remove","id":phone}));
        wait_for(|| {
            let snapshot = client.ok(json!({"op":"devices"}));
            (snapshot["devices"].as_array().unwrap().len() == 1).then_some(())
        });
    }

    /// The hosted membership of a vault on a relay that does not answer.
    fn hosted(vault: &mut Vault) -> RelayMembership {
        let key = DeviceKey::generate().unwrap();
        let member = RelayMembership {
            team_id: "t_hostedaaaa".to_owned(),
            relay_url: NO_RELAY.to_owned(),
            device_id: 1,
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().unwrap().clone(),
            purposes: BTreeSet::from([MembershipPurpose::Questions]),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        };
        adopt_questions_team(vault, &member, "Test Mac").unwrap();
        member
    }

    fn add_phone(vault: &mut Vault, team: &str) -> String {
        let uuid = new_device_uuid().unwrap();
        let (sign, answer) = (
            DeviceKey::generate().unwrap(),
            DeviceKey::generate().unwrap(),
        );
        vault
            .register_trusted_device(
                &uuid,
                "Test iPhone",
                TrustedDeviceKind::Iphone,
                sign.public_key(),
                Some(answer.public_key()),
            )
            .unwrap();
        vault.set_trusted_device_relay_id(&uuid, team, 2).unwrap();
        uuid
    }

    #[test]
    fn pairs_an_iphone_over_tailscale_and_removes_it() {
        let mac = Mac::new(true, false);
        let client = mac.open();
        assert_eq!(pair(&client), free(None));
        let (pairing, via) = code(&client, "this_mac");
        assert_eq!(via, json!(["tailscale"]));
        assert_eq!(client.step(&pairing, "code")["via"], via);
        let shown = link(&client, &pairing);
        assert_eq!(shown.origin, mac.tailnet_origin());
        assert_eq!(shown.alt, [format!("{DNS}:{}", mac.port)]);
        assert!(shown.pin.is_some() && shown.tunnel.is_none());
        assert_eq!(
            pair(&client),
            free(Some("this_mac")),
            "only this Mac is in the team"
        );

        let phone = join(&client, &pairing);
        let snapshot = client.ok(json!({"op":"devices"}));
        assert!(
            snapshot["devices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["id"] == phone && row["removable"] == true)
        );
        assert_eq!(
            snapshot["pair"],
            choices(
                Some("this_mac"),
                &["this_mac"],
                Some(("remove_first", REMOVE_FIRST))
            )
        );
        assert_eq!(client.refused(start("relay"), "remove_first"), REMOVE_FIRST);
        // The team stays on this Mac: a Watch needs the relay, a second iPhone does not
        // ask for the route again.
        client.refused(
            json!({"op":"pair_start","kind":"watch"}),
            "watch_needs_relay",
        );
        let second = client.ok(json!({"op":"pair_start","kind":"iphone"}));
        assert_eq!(second["via"], json!(["tailscale"]));
        client.ok(json!({"op":"pair_cancel","pairing":second["pairing"]}));

        // The iPhone keeps the direct connection after a quit, without an owner check.
        drop(client);
        assert!(!mac.served(), "a quit closes the route");
        assert!(mac.tailnet_on());
        let client = mac.open();
        wait_for(|| mac.served().then_some(()));

        // The last device takes it along: nothing of the pairing stays open.
        remove(&client, &phone);
        assert_eq!(pair(&client), free(Some("this_mac")));
        wait_for(|| (!mac.served()).then_some(()));
        drop(client);
        assert!(!mac.tailnet_on());
    }

    /// The node runs through Connect before the pairing starts, so it has no Tailscale route
    /// yet: the code waits for the node with both, and the node does not start again under
    /// the code.
    #[test]
    fn a_node_that_runs_through_connect_takes_tailscale_before_the_code() {
        for (word, remote_on) in [("on", false), ("connect", true)] {
            let mac = Mac::with(true, true, |vault, _, _, _| {
                vault.set_cloud_route_on(remote_on).unwrap();
            });
            mac.public_route(word);
            let client = mac.open();
            wait_for(|| (mac.account.tunnels() == 1).then_some(()));
            assert!(!mac.served(), "{word}");

            let (pairing, via) = code(&client, "this_mac");
            assert_eq!(via, json!(["tailscale", "connect"]), "{word}");
            let starts = mac.starts();
            let shown = link(&client, &pairing);
            assert_eq!(shown.origin, mac.tailnet_origin(), "{word}");
            assert_eq!(shown.alt, [format!("{DNS}:{}", mac.port)], "{word}");
            assert!(shown.tunnel.is_some(), "{word}");
            // Longer than the poller sleeps at most.
            std::thread::sleep(Duration::from_millis(1_500));
            assert_eq!(mac.starts(), starts, "{word}: no start under the code");
            assert!(client.step(&pairing, "code")["error"].is_null(), "{word}");
            join(&client, &pairing);
        }
    }

    /// Connect refuses this Mac while the node runs with its tunnel: Tailscale is enough.
    #[test]
    fn a_refused_tunnel_does_not_stop_a_pairing_over_tailscale() {
        let mac = Mac::with(true, true, |_, _, _, _| {});
        {
            let mut vault = Vault::open(&mac.dir.path().join("Personal.apassy")).unwrap();
            vault.unlock(PASS).unwrap();
            // The address of an earlier start: the node starts without asking Connect.
            let origin = format!("https://aaaaaaaaaa.{ZONE}:{}", mac.port);
            vault.set_cloud_node_origin(Some(&origin)).unwrap();
        }
        mac.public_route("on");
        *mac.account.failure.lock().unwrap() = Some(Failure::NotEntitled);
        let client = mac.open();
        wait_for(|| (mac.starts() == 1).then_some(()));
        std::thread::sleep(Duration::from_millis(500));
        let (pairing, via) = code(&client, "this_mac");
        assert_eq!(via, json!(["tailscale"]));
        assert_eq!(link(&client, &pairing).origin, mac.tailnet_origin());
        join(&client, &pairing);
    }

    /// A pairing that ends without a device leaves no direct connection behind.
    #[test]
    fn a_pairing_without_a_device_closes_the_direct_connection() {
        let mac = Mac::new(true, false);
        let client = mac.open();
        let (pairing, _) = code(&client, "this_mac");
        assert!(mac.served());
        client.ok(json!({"op":"pair_cancel","pairing":pairing}));
        wait_for(|| (!mac.served()).then_some(()));

        // A quit in the middle of a pairing leaves nothing either.
        code(&client, "this_mac");
        assert!(mac.served());
        drop(client);
        assert!(!mac.tailnet_on());
        let client = mac.open();
        let starts = mac.starts();
        std::thread::sleep(Duration::from_millis(1_500));
        assert_eq!(mac.starts(), starts);
        assert!(!mac.served());
        drop(client);
    }

    /// Settings > Devices says why a paired iPhone cannot reach this Mac, also while remote
    /// access of agents is off, and "Try Again" starts the node.
    #[test]
    fn the_devices_name_a_node_that_does_not_serve_them() {
        let mac = Mac::new(true, false);
        let client = mac.open();
        assert!(client.ok(json!({"op":"devices"}))["problem"].is_null());
        let (pairing, _) = code(&client, "this_mac");
        join(&client, &pairing);
        assert!(client.ok(json!({"op":"devices"}))["problem"].is_null());
        drop(client);

        mac.tailscale.on.store(false, Ordering::SeqCst);
        let client = mac.open();
        let problem = |client: &Client| client.ok(json!({"op":"devices"}))["problem"].clone();
        wait_for(|| {
            (problem(&client) == "Turn on Tailscale, or set up Apassy Connect.").then_some(())
        });
        assert!(client.ok(json!({"op":"remote"}))["problem"]["kind"] != "failed");
        mac.tailscale.on.store(true, Ordering::SeqCst);
        client.ok(json!({"op":"remote_retry"}));
        wait_for(|| (mac.served() && problem(&client).is_null()).then_some(()));
    }

    #[test]
    fn the_devices_name_why_connect_refuses_this_mac() {
        let mac = Mac::new(false, true);
        let client = mac.open();
        let (pairing, _) = code(&client, "this_mac");
        join(&client, &pairing);
        drop(client);
        *mac.account.failure.lock().unwrap() = Some(Failure::NotEntitled);
        let client = mac.open();
        wait_for(|| {
            (client.ok(json!({"op":"devices"}))["problem"]
                == "Turn on Tailscale. Your Connect plan has no remote access.")
                .then_some(())
        });
        let snapshot = client.ok(json!({"op":"devices"}));
        assert_eq!(snapshot["problem_code"], "no_route");
        assert_eq!(snapshot["problem_reason"], "no_plan");
    }

    /// Without Tailscale the code carries Connect alone, and the tunnel stays open for the
    /// iPhone while remote access of agents is off.
    #[test]
    fn pairs_an_iphone_through_connect_alone_and_keeps_its_tunnel() {
        let mac = Mac::new(false, true);
        let client = mac.open();
        let (pairing, via) = code(&client, "this_mac");
        assert_eq!(via, json!(["connect"]));
        let shown = link(&client, &pairing);
        assert_eq!(
            shown.origin,
            format!("https://aaaaaaaaaa.{ZONE}:{}", mac.port)
        );
        assert!(
            shown.pin.is_some() && shown.alt.is_empty(),
            "{:?}",
            shown.alt
        );
        let tunnel = shown.tunnel.expect("The Connect route.");
        assert_eq!(tunnel.node(), "node_aaaaaaaaaa");
        assert!(tunnel.is_through(connect_origin()));

        let phone = join(&client, &pairing);
        assert_eq!(mac.account.tunnels(), 1);
        let remote = client.ok(json!({"op":"remote"}));
        assert_eq!(remote["route_on"], false);
        assert_eq!(remote["running"], false);
        assert!(remote["address"].is_null() && remote["problem"].is_null());
        assert_eq!(remote["connect"]["state"], "off");
        assert!(remote["connect"]["reason"].is_null());

        // The iPhone keeps it in the next session too, without an owner check.
        client.ok(json!({"op":"lock"}));
        wait_for(|| (mac.account.tunnels() == 0).then_some(()));
        client.ok(json!({"op":"unlock","passphrase":PASS}));
        wait_for(|| (mac.account.tunnels() == 1).then_some(()));

        remove(&client, &phone);
        wait_for(|| (mac.account.tunnels() == 0).then_some(()));
    }

    #[test]
    fn a_code_with_both_routes_keeps_its_address_and_pin_as_a_new_code() {
        let mac = Mac::new(true, true);
        let client = mac.open();
        let started = client.pass_check(start("this_mac"), false)["result"].clone();
        assert_shape(&started, &fixture("pair_start_this_mac"), "pair_start");
        assert_eq!(started["via"], json!(["tailscale", "connect"]));
        let pairing = started["pairing"].as_str().unwrap();
        let first = link(&client, pairing);
        assert_eq!(first.origin, mac.tailnet_origin());
        assert_eq!(first.alt, [format!("{DNS}:{}", mac.port)]);
        assert!(first.tunnel.is_some());

        // The owner refuses the device that asks, and makes a new code.
        let refused = ask(&client, pairing);
        client.ok(json!({"op":"pair_refuse","pairing":pairing}));
        client.step(pairing, "refused");
        assert!(refused.poll().is_err());
        let again = client.ok(json!({"op":"pair_new_code","pairing":pairing}));
        assert_shape(&again, &fixture("pair_start_this_mac"), "pair_new_code");
        assert_eq!(again["via"], started["via"]);
        let second = link(&client, again["pairing"].as_str().unwrap());
        assert_ne!(*second.code, *first.code);
        assert_eq!(second.origin, first.origin);
        assert_eq!(second.pin, first.pin);
        assert_eq!(second.alt, first.alt);
        assert_eq!(second.tunnel, first.tunnel);
        join(&client, again["pairing"].as_str().unwrap());
    }

    #[test]
    fn a_hosted_team_with_only_this_mac_moves_to_the_node() {
        let relay = FakeRelay::start();
        let mac = Mac::with(true, false, |vault, _, _, _| {
            prepare_connect(vault, &relay.url, "Personal", "Test Mac").unwrap();
        });
        let client = mac.open();
        let (pairing, via) = code(&client, "relay");
        assert_eq!(via, json!(["relay"]));
        client.ok(json!({"op":"pair_cancel","pairing":pairing}));
        assert_eq!(pair(&client), free(Some("relay")));

        let (pairing, _) = code(&client, "this_mac");
        assert_eq!(link(&client, &pairing).origin, mac.tailnet_origin());
        assert_eq!(pair(&client), free(Some("this_mac")));
        join(&client, &pairing);
        drop(client);
        mac.vault(|vault| {
            let members = vault.relay_memberships().unwrap();
            assert_eq!(members.len(), 1, "the notifications-only team is gone");
            assert_eq!(members[0].relay_url, mac.tailnet_origin());
        });
    }

    /// A relay that syncs the vault goes on when the questions move to the node.
    #[test]
    fn a_hosted_team_that_syncs_the_vault_moves_and_keeps_the_sync() {
        let relay = FakeRelay::start();
        let dir_of = |path: &Path| path.parent().unwrap().to_owned();
        let mac = Mac::with(true, false, |vault, registry, id, path| {
            let sync = RelaySync::new(RelayConfig::in_data_dir(
                &dir_of(path),
                path,
                &relay.url,
                id,
            ));
            let report = sync
                .create_team(vault, "Personal", &relay.team_code(), "Test Mac")
                .unwrap();
            registry.entry_mut(id).unwrap().sync = Some(SyncLink::relay(id, report.link));
        });
        let client = mac.open();
        let (pairing, _) = code(&client, "relay");
        client.ok(json!({"op":"pair_cancel","pairing":pairing}));
        assert_eq!(pair(&client), free(Some("relay")));
        assert!(relay.connect_teams().is_empty(), "the sync team is used");

        let (pairing, _) = code(&client, "this_mac");
        assert_eq!(pair(&client), free(Some("this_mac")));
        client.ok(json!({"op":"pair_cancel","pairing":pairing}));
        assert_eq!(
            client.ok(json!({"op":"sync"}))["vaults"][0]["kind"],
            "relay"
        );
        drop(client);
        mac.vault(|vault| {
            let device = vault.relay_device().unwrap().expect("Relay sync.");
            let member = vault.relay_membership(&device.team_id).unwrap().unwrap();
            assert_eq!(member.purposes, BTreeSet::from([MembershipPurpose::Sync]));
            let questions = questions_membership(vault).unwrap().unwrap();
            assert_eq!(questions.relay_url, mac.tailnet_origin());
        });
    }

    #[test]
    fn a_node_team_with_only_this_mac_goes_to_the_relay_or_stays_as_it_is() {
        let relay = FakeRelay::start();
        let mac = Mac::with(true, false, |vault, _, _, _| {
            prepare_connect(vault, &relay.url, "Personal", "Test Mac").unwrap();
        });
        let client = mac.open();
        let (pairing, _) = code(&client, "this_mac");
        client.ok(json!({"op":"pair_cancel","pairing":pairing}));
        drop(client);
        let (team, pending) = mac.vault(|vault| {
            (
                questions_membership(vault).unwrap().unwrap().team_id,
                vault.pending_connect().unwrap().map(|kept| kept.relay_url),
            )
        });
        // Else the next step would ask a real relay.
        assert_eq!(pending.as_deref(), Some(relay.url.as_str()));

        let client = mac.open();
        relay.fail_next("POST /v1/connect", 2, 502);
        let failed = client.pass_check(start("relay"), false);
        assert_eq!(failed["error"]["code"], "network", "{failed}");
        assert_eq!(pair(&client), free(Some("this_mac")));
        assert!(relay.connect_teams().is_empty());
        drop(client);
        assert_eq!(
            mac.vault(|vault| questions_membership(vault).unwrap().unwrap().team_id),
            team
        );

        let client = mac.open();
        let (_, via) = code(&client, "relay");
        assert_eq!(via, json!(["relay"]));
        assert_eq!(pair(&client), free(Some("relay")));
        assert_eq!(relay.connect_teams().len(), 1);
        drop(client);
        assert!(!mac.tailnet_on());
    }

    /// The relay can know a device that this vault does not: the requests move only after the
    /// relay says that there is none, and no device leaves the relay.
    #[test]
    fn a_hosted_team_does_not_move_past_a_device_that_only_the_relay_knows() {
        let relay = FakeRelay::start();
        let mac = Mac::with(true, false, |vault, _, _, _| {
            prepare_connect(vault, &relay.url, "Personal", "Test Mac").unwrap();
        });
        let client = mac.open();
        let (pairing, _) = code(&client, "relay");
        client.ok(json!({"op":"pair_cancel","pairing":pairing}));
        let team = relay.connect_teams()[0].clone();
        let phone = DeviceKey::generate().unwrap();
        relay.add_store_device(&team, "Test iPhone", phone.public_key());
        let before = relay.team_devices(&team);
        assert_eq!(before.len(), 2);

        let refused = client.pass_check(start("this_mac"), false);
        assert_eq!(refused["error"]["code"], "remove_first", "{refused}");
        relay.fail_next("GET /v1/devices", 1_000, 502);
        let refused = client.pass_check(start("this_mac"), false);
        assert_eq!(refused["error"]["code"], "network", "{refused}");
        assert_eq!(pair(&client)["team"], "relay");
        assert_eq!(relay.team_devices(&team), before);
        drop(client);
        assert!(!mac.tailnet_on());
        mac.vault(|vault| {
            let member = questions_membership(vault).unwrap().unwrap();
            assert_eq!(member.team_id, team);
        });
    }

    /// Each state of the vault has its routes and its reason, and a route that it does not
    /// have asks the owner for nothing.
    #[test]
    fn each_vault_state_has_its_routes_and_its_reason() {
        type Seed = fn(&mut Vault);
        let other_mac: Seed = |vault| vault.set_questions_team("t_otheraaaaa").unwrap();
        let removed_here: Seed = |vault| {
            let member = hosted(vault);
            let uuid = vault
                .trusted_devices()
                .unwrap()
                .into_iter()
                .find(|device| device.sign_key == member.public_key)
                .unwrap()
                .uuid;
            vault.remove_trusted_device_and_rotate(&uuid).unwrap();
        };
        let paired: Seed = |vault| {
            let team = hosted(vault).team_id;
            add_phone(vault, &team);
        };
        let removing: Seed = |vault| {
            let team = hosted(vault).team_id;
            let uuid = add_phone(vault, &team);
            vault.remove_trusted_device_and_rotate(&uuid).unwrap();
        };
        for (seed, team, reason, text) in [
            (
                other_mac,
                None,
                "other_mac",
                "Another computer holds these requests. Add the iPhone there.",
            ),
            (
                removed_here,
                None,
                "removed_here",
                "This Mac was removed. Add it again from another Mac.",
            ),
            (paired, Some("relay"), "remove_first", REMOVE_FIRST),
            (
                removing,
                Some("relay"),
                "removing",
                "A device is still being removed. Try again soon.",
            ),
        ] {
            let mac = Mac::with(true, false, |vault, _, _, _| seed(vault));
            let before = mac.vault(|vault| vault.questions_team().unwrap());
            let client = mac.open();
            let snapshot = client.ok(json!({"op":"devices"}));
            let routes: &[&str] = if team.is_some() { &["relay"] } else { &[] };
            assert_eq!(
                snapshot["pair"],
                choices(team, routes, Some((reason, text)))
            );
            assert_eq!(snapshot["can_add"], team.is_some());
            assert_eq!(
                snapshot["add_note"],
                if team.is_some() {
                    Value::Null
                } else {
                    json!(text)
                }
            );
            assert_eq!(client.refused(start("this_mac"), reason), text);
            drop(client);
            // Nothing moved by itself.
            assert_eq!(mac.vault(|vault| vault.questions_team().unwrap()), before);
            assert!(!mac.tailnet_on());
        }
    }

    /// A route that cannot work says so before the owner touches the sensor.
    #[test]
    fn a_dead_end_names_its_way_out_without_an_owner_check() {
        let refused = |status: u16, code: &str| Failure::Refused {
            status,
            code: code.to_owned(),
        };
        let mac = Mac::new(false, true);
        let client = mac.open();
        for (failure, reason, message) in [
            (
                Failure::NotEntitled,
                "no_plan",
                "Turn on Tailscale. Your Connect plan has no remote access.",
            ),
            (
                Failure::SignedOut,
                "signed_out",
                "Turn on Tailscale. Apassy Connect is signed out.",
            ),
            (
                Failure::Offline("synthetic".to_owned()),
                "offline",
                "Turn on Tailscale. Apassy Connect does not answer.",
            ),
            (
                refused(403, "account_limit"),
                "too_many_macs",
                "Turn on Tailscale. Your Connect account has too many Macs.",
            ),
            (
                Failure::KeyInOtherVault,
                "key_in_other_vault",
                "Turn on Tailscale. The Connect key is in another vault.",
            ),
            (
                Failure::Removed,
                "removed",
                "Turn on Tailscale. This Mac was removed from your Connect account.",
            ),
            (
                Failure::Failed("synthetic".to_owned()),
                "failed",
                "Turn on Tailscale. Apassy Connect did not accept this Mac.",
            ),
        ] {
            *mac.account.failure.lock().unwrap() = Some(failure);
            assert_eq!(client.refused(start("this_mac"), "no_route"), message);
            let error = client.call(start("this_mac"))["error"].clone();
            assert_eq!(error["reason"], reason, "{error}");
        }
        *mac.account.failure.lock().unwrap() = Some(Failure::NoAccount);
        client.refused(start("this_mac"), "connect_setup");
        let error = client.call(start("this_mac"))["error"].clone();
        assert!(error.get("reason").is_none(), "{error}");
        assert_eq!(pair(&client), free(None));
        drop(client);
        assert!(!mac.tailnet_on());

        let mac = Mac::new(false, false);
        let client = mac.open();
        assert_eq!(
            client.refused(start("this_mac"), "connect_setup"),
            "Turn on Tailscale, or set up Apassy Connect."
        );
    }

    #[test]
    fn a_cancelled_owner_check_changes_nothing() {
        let mac = Mac::new(true, false);
        let client = mac.open();
        assert_eq!(
            client.pass_check(start("this_mac"), true)["error"]["code"],
            "cancelled"
        );
        assert_eq!(pair(&client), free(None));
        assert!(mac.tailscale.serve.lock().unwrap().is_none());
        drop(client);
        assert!(!mac.tailnet_on());
        mac.vault(|vault| assert!(vault.relay_memberships().unwrap().is_empty()));
    }

    /// `pair_cancel` without a pairing ends the start that waits, in its owner check and
    /// while the node starts, and leaves the vault as it was.
    #[test]
    fn a_waiting_start_can_be_cancelled() {
        let mac = Mac::new(true, false);
        let client = mac.open();
        let address = client.core as usize;
        // No start waits: nothing happens.
        assert_eq!(client.ok(json!({"op":"pair_cancel"})), json!({}));

        let reply = std::thread::scope(|scope| {
            let waiting =
                scope.spawn(move || call(address as *mut ApassyMac, start("this_mac"), |_| {}));
            wait_check(&client);
            client.ok(json!({"op":"pair_cancel"}));
            waiting.join().unwrap()
        });
        assert_eq!(reply["error"]["code"], "cancelled", "{reply}");

        let (started, release) = mac.pause_start();
        std::thread::scope(|scope| {
            let client = &client;
            let waiting =
                scope.spawn(move || call(client_core(address), start("this_mac"), |_| {}));
            finish_check(client);
            started.recv_timeout(WAIT).unwrap();
            client.ok(json!({"op":"pair_cancel"}));
            let reply = waiting.join().unwrap();
            assert_eq!(reply["error"]["code"], "cancelled", "{reply}");
        });
        release.send(()).unwrap();
        assert_eq!(pair(&client), free(None));
        drop(client);
        assert!(!mac.tailnet_on(), "the route goes off as it was");
    }

    /// A lock and a quit do not wait for a code that is being made.
    #[test]
    fn a_lock_and_a_quit_end_a_waiting_start() {
        for op in ["lock", "prepare_shutdown"] {
            let mac = Mac::new(true, false);
            let client = mac.open();
            let address = client.core as usize;
            let (started, release) = mac.pause_start();
            std::thread::scope(|scope| {
                let waiting =
                    scope.spawn(move || call(client_core(address), start("this_mac"), |_| {}));
                finish_check(&client);
                started.recv_timeout(WAIT).unwrap();
                client.ok(json!({"op":op}));
                let reply = waiting.join().unwrap();
                let code = reply["error"]["code"].as_str().unwrap_or_default();
                assert!(matches!(code, "cancelled" | "changed"), "{op}: {reply}");
            });
            release.send(()).unwrap();
            drop(client);
            mac.vault(|vault| assert!(questions_membership(vault).unwrap().is_none()));
        }
    }

    fn client_core(address: usize) -> *mut ApassyMac {
        address as *mut ApassyMac
    }

    fn wait_check(client: &Client) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let event = client
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("An owner check.");
            client.check_bytes(event.as_bytes());
            let event: Value = serde_json::from_str(&event).unwrap();
            if event["type"] == "check" {
                return event;
            }
        }
    }

    /// Answer the owner check of a start on another thread.
    fn finish_check(client: &Client) {
        loop {
            let check = wait_check(client);
            let touch_id = check["method"] == "touch_id";
            let reply = call(
                client.core,
                json!({
                    "op":"owner_check_finish", "check_id":check["check_id"],
                    "outcome":if touch_id { "use_passphrase" } else { "passphrase" },
                    "passphrase":(!touch_id).then_some(PASS),
                }),
                |bytes| client.check_bytes(bytes),
            );
            assert_eq!(reply["ok"], true);
            if !touch_id {
                return;
            }
        }
    }
}
