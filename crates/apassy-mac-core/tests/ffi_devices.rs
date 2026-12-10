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
#[path = "common/standalone.rs"]
mod standalone;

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
        let config = CString::new(
            json!({
                "data_dir":dir, "host_home":dir, "start_broker":false, "log_decisions":false,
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

fn approval_enrollment(
    link: &str,
    name: &str,
    recipient: &DeviceKey,
) -> apassy::questions::device_link::ApprovalLinkEnrollment {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    let (_, channel) = PairingChannel::parse(link).unwrap();
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
    let mut enrollment = apassy::questions::device_link::ApprovalLinkEnrollment {
        v: 2,
        key_id: apassy::relay::membership::new_device_uuid().unwrap(),
        epoch: 1,
        public_key: relay_api::encode_b64u(key.public_key().as_ref()),
        proof: String::new(),
    };
    let message = channel
        .approval_enrollment_message(
            channel.team_id().unwrap(),
            recipient.public_key(),
            name,
            &enrollment,
        )
        .unwrap();
    let mut signature = vec![0; 3309];
    assert_eq!(key.sign(&message, &mut signature).unwrap(), signature.len());
    enrollment.proof = relay_api::encode_b64u(&signature);
    enrollment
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
    let enrollment = approval_enrollment(link, &name, &phone_key);
    let pending = PendingJoin::request_via_enrolled(
        link,
        &relay.url,
        &name,
        DeviceKey::from_pkcs8(phone_key.pkcs8().unwrap().clone()).unwrap(),
        None,
        &enrollment,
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
        .receive_with_enrollment(
            &phone,
            phone.team_id(),
            &phone_key,
            &name,
            Some(&enrollment),
        )
        .unwrap()
        .unwrap();
    assert!(
        handoff
            .devices
            .iter()
            .any(|device| device.answer_key.as_deref() == Some(answer.public_key()))
    );
    assert_eq!(handoff.owner_approvals.len(), 1);
    assert_eq!(handoff.owner_approvals[0].key_id, enrollment.key_id);

    let watch = client.ok(json!({"op":"pair_start","kind":"watch"}));
    let watch_pair = watch["pairing"].as_str().unwrap();
    let watch_qr = client.qr(watch_pair);
    let watch_key = DeviceKey::generate().unwrap();
    let watch_name = watch_link_device_name("Test Watch", watch_key.public_key()).unwrap();
    let watch_link = watch_qr["result"]["link"].as_str().unwrap();
    let watch_recipient = DeviceKey::generate().unwrap();
    let watch_enrollment = approval_enrollment(watch_link, &watch_name, &watch_recipient);
    let waiting_watch = PendingJoin::request_via_enrolled(
        watch_link,
        &relay.url,
        &watch_name,
        watch_recipient,
        None,
        &watch_enrollment,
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
    let recipient = DeviceKey::generate().unwrap();
    let enrollment = approval_enrollment(link, &name, &recipient);
    let phone =
        PendingJoin::request_via_enrolled(link, &relay.url, &name, recipient, None, &enrollment)
            .unwrap();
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
    standalone::create_team(
        &remote_sync,
        &mut remote,
        PASS,
        "Personal",
        &relay.team_code(),
        "Other Mac",
    )
    .unwrap();
    let joined = standalone::join(&remote_sync, &mut remote, PASS, "Test Mac");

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
