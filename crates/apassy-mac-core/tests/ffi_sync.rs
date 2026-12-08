#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore, account_file};
use apassy::contracts::CredentialKind;
use apassy::host::owner_prompt::OwnerPromptEvent;
use apassy::sync::{self as relay_api, FolderSync, RelayConfig, RelaySync, SyncConfig};
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy::vaults::{Registry, SyncLink, now};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;
#[path = "../../../tests/common/fake_relay.rs"]
mod fake_relay;

use fake_connect::FakeConnect;
use fake_relay::FakeRelay;

impl fake_connect::StoreRelay for fake_relay::FakeRelay {
    fn url(&self) -> String {
        self.url.clone()
    }
    fn set_origin(&self, origin: &str) {
        fake_relay::FakeRelay::set_origin(self, origin);
    }
    fn add_store_team(
        &self,
        team_id: &str,
        name: &str,
        device_name: &str,
        public_key: &[u8],
    ) -> u64 {
        fake_relay::FakeRelay::add_store_team(self, team_id, name, device_name, public_key)
    }
    fn add_store_device(&self, team_id: &str, device_name: &str, public_key: &[u8]) -> u64 {
        fake_relay::FakeRelay::add_store_device(self, team_id, device_name, public_key)
    }
    fn remove_team(&self, team_id: &str) {
        fake_relay::FakeRelay::remove_team(self, team_id);
    }
    fn set_team_sync_bytes(&self, team_id: &str, bytes: u64) {
        fake_relay::FakeRelay::set_team_sync_bytes(self, team_id, bytes);
    }
    fn set_store_guard(&self, guard: fake_connect::StoreGuard) {
        fake_relay::FakeRelay::set_store_guard(self, guard);
    }
}

const PASS: &str = "Synthetic sync controls passphrase";
const WAIT: Duration = Duration::from_secs(12);

struct Client {
    core: *mut ApassyMac,
    checks: mpsc::Receiver<Value>,
}

fn config(dir: &Path) -> String {
    json!({"data_dir":dir, "host_home":dir, "start_broker":false, "log_decisions":false})
        .to_string()
}

impl Client {
    fn new(dir: &Path) -> Self {
        let config = CString::new(config(dir)).unwrap();
        let (_, checks) = mpsc::channel();
        // SAFETY: config lives through the call and no callbacks are registered.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, std::ptr::null_mut()) };
        assert!(!core.is_null());
        Self { core, checks }
    }

    fn connect(dir: &Path, url: &str, keys: Arc<MemoryKeyStore>) -> Self {
        let (send, checks) = mpsc::channel();
        let core = ApassyMac::with_test_connect(
            &config(dir),
            keys,
            url.to_owned(),
            |_| {},
            Some(move |event: OwnerPromptEvent<'_>| {
                let _ = send.send(serde_json::to_value(event).unwrap());
            }),
        )
        .unwrap();
        Self {
            core: Box::into_raw(core),
            checks,
        }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: this live handle and request remain valid through the call.
        let reply = unsafe { apassy_mac_call(self.core, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: Rust returns a NUL-terminated reply. Free it after reading.
        let value = unsafe { CStr::from_ptr(reply) }.to_bytes();
        assert!(
            !value
                .windows(PASS.len())
                .any(|part| part == PASS.as_bytes())
        );
        let parsed = serde_json::from_slice(value);
        // SAFETY: the response is no longer in use.
        unsafe { apassy_mac_free_string(reply) };
        parsed.unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{}", reply["error"]);
        reply["result"].clone()
    }

    fn unlock(&self) {
        self.ok(json!({"op":"unlock", "passphrase":PASS}));
    }

    fn start(&self, request: Value) -> u64 {
        self.ok(request)["attempt"].as_u64().unwrap()
    }

    fn finish(&self, attempt: u64) -> Value {
        wait_for(|| {
            let flow = self.ok(json!({"op":"sync_flow"}));
            (flow["attempt"] == attempt && matches!(flow["step"].as_str(), Some("done" | "failed")))
                .then_some(flow)
        })
    }

    fn folder(&self, id: &str, folder: &Path) -> Value {
        self.finish(self.start(json!({"op":"sync_on", "vault":id, "folder":folder})))
    }

    fn off_check(&self, id: &str) -> Value {
        self.finish(self.start(json!({"op":"sync_off_check", "vault":id})))
    }

    fn row(&self, id: &str) -> Value {
        self.ok(json!({"op":"sync"}))["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()
            .clone()
    }

    fn wait_account(&self, id: &str, reason: Option<&str>) {
        wait_for(|| {
            let options = self.ok(json!({"op":"sync_options", "vault":id}));
            let place = options["places"]
                .as_array()?
                .iter()
                .find(|row| row["id"] == "connect")?;
            (place["reason"].as_str() == reason).then_some(())
        });
    }

    fn owner_check(&self, attempt: u64, pass: bool) {
        self.owner_check_with(attempt, pass, || {});
    }

    fn owner_check_with(&self, attempt: u64, pass: bool, on_check: impl FnOnce()) {
        let mut on_check = Some(on_check);
        let until = Instant::now() + WAIT;
        loop {
            let check = self
                .checks
                .recv_timeout(until.saturating_duration_since(Instant::now()))
                .unwrap();
            if check["type"] != "check" {
                continue;
            }
            assert_eq!(check["attempt"], attempt);
            assert_eq!(check["subject"], "sync");
            assert_eq!(check["fresh"], true);
            if let Some(on_check) = on_check.take() {
                on_check();
            }
            if !pass {
                self.ok(json!({"op":"sync_cancel", "attempt":attempt}));
                return;
            }
            if check["method"] == "touch_id" {
                self.ok(json!({"op":"owner_check_finish", "check_id":check["check_id"], "outcome":"use_passphrase"}));
            } else {
                assert_eq!(check["method"], "passphrase");
                self.ok(json!({"op":"owner_check_finish", "check_id":check["check_id"], "outcome":"passphrase", "passphrase":PASS}));
                return;
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: the tests end all calls before they drop the handle.
        unsafe { apassy_mac_free(self.core) };
    }
}

fn wait_for<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let until = Instant::now() + WAIT;
    loop {
        if let Some(result) = read() {
            return result;
        }
        assert!(
            Instant::now() < until,
            "The expected sync state did not arrive."
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn vault_at(dir: &Path, name: &str) -> (Vault, PathBuf) {
    let path = dir.join(format!("{name}.db"));
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    (vault, path)
}

fn list_vault(dir: &Path, path: &Path, sync: Option<SyncLink>) -> String {
    let mut registry = Registry::read(dir).unwrap().unwrap_or_default();
    let id = registry.add("Work", path, now()).unwrap();
    registry.mark_opened(&id, now()).unwrap();
    registry.entry_mut(&id).unwrap().sync = sync;
    registry.save(dir).unwrap();
    id
}

fn link(dir: &Path, id: &str) -> Option<SyncLink> {
    Registry::read(dir)
        .unwrap()
        .unwrap()
        .get(id)
        .unwrap()
        .sync
        .clone()
}

fn draft(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".to_owned(),
            value: SecretValue::new("Synthetic sync token".to_owned()),
            secret: true,
        }],
    }
}

#[test]
fn turning_on_next_to_another_vault_changes_neither() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("shared-folder");
    let (mut foreign, path) = vault_at(root.path(), "foreign");
    foreign.add(draft("Foreign entry")).unwrap();
    let sync = FolderSync::new(SyncConfig::in_data_dir(
        root.path(),
        &path,
        &folder,
        "foreign",
    ));
    sync.enable(&mut foreign, "Work").unwrap();
    let other_path = folder.join("Work.apassy");
    let original = std::fs::read(&other_path).unwrap();

    let (mut home, path) = vault_at(root.path(), "local");
    home.add(draft("Local entry")).unwrap();
    let local_id = home.sync_identity().unwrap().vault_id;
    drop(home);
    let id = list_vault(root.path(), &path, None);
    let client = Client::new(root.path());
    client.unlock();
    assert_eq!(client.folder(&id, &folder)["step"], "done");
    assert_eq!(std::fs::read(other_path).unwrap(), original);
    let local = link(root.path(), &id).unwrap();
    assert_eq!(local.file, "Work-2.apassy");
    assert_eq!(
        Vault::inspect_sync_copy(&folder.join(local.file), PASS)
            .unwrap()
            .vault_id,
        local_id
    );
}

#[test]
fn a_failed_new_place_keeps_the_old_sync_and_cleans_the_stage() {
    let root = tempfile::tempdir().unwrap();
    let (home, path) = vault_at(root.path(), "local");
    drop(home);
    let id = list_vault(root.path(), &path, None);
    let stage = root
        .path()
        .join("sync")
        .join(format!("{id}.relay-new.json"));
    std::fs::create_dir(stage.parent().unwrap()).unwrap();
    std::fs::write(&stage, "synthetic interrupted attempt").unwrap();
    let client = Client::new(root.path());
    client.unlock();
    let first = client.folder(&id, &root.path().join("available"));
    assert_eq!(first["step"], "done");
    assert!(!stage.exists());
    let saved = link(root.path(), &id).unwrap();
    let old_state = root
        .path()
        .join("sync")
        .join(format!("{}.json", saved.state));
    let unavailable = root.path().join("missing/other-folder");
    assert_eq!(client.folder(&id, &unavailable)["step"], "failed");
    assert_eq!(link(root.path(), &id), Some(saved));
    assert!(old_state.is_file());
    assert_eq!(client.row(&id)["kind"], "folder");
    client.ok(json!({"op":"sync_cancel", "attempt":first["attempt"]}));
    assert_eq!(client.row(&id)["kind"], "folder");
}

#[test]
fn turning_off_with_a_waiting_change_says_so_and_keeps_both_files() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("folder");
    let (mut vault, path) = vault_at(root.path(), "local");
    let sync = FolderSync::new(SyncConfig::in_data_dir(root.path(), &path, &folder, "test"));
    let report = sync.enable(&mut vault, "Work").unwrap();
    vault.add(draft("Pending entry")).unwrap();
    drop(vault);
    let disconnected = root.path().join("disconnected");
    std::fs::rename(&folder, &disconnected).unwrap();
    let id = list_vault(
        root.path(),
        &path,
        Some(SyncLink::new("test", &folder, &report.file_name)),
    );
    let client = Client::new(root.path());
    client.unlock();
    let check = client.off_check(&id);
    assert_eq!(check["waiting_change"], true);
    assert_eq!(check["can_delete"], false);
    let off = client
        .start(json!({"op":"sync_off","vault":id,"delete_copy":false,"attempt":check["attempt"]}));
    assert_eq!(client.finish(off)["step"], "done");
    client.ok(json!({"op":"sync_cancel", "attempt":off}));
    assert_eq!(client.finish(off)["step"], "done");
    assert!(link(root.path(), &id).is_none());
    assert!(path.is_file());
    assert!(disconnected.join(report.file_name).is_file());
    let mut final_vault = Vault::open(&path).unwrap();
    final_vault.unlock(PASS).unwrap();
    assert!(
        final_vault
            .item_refs()
            .unwrap()
            .values()
            .any(|item| item.title == "Pending entry")
    );
}

struct Cloud {
    connect: FakeConnect,
    relay: Arc<FakeRelay>,
    keys: Arc<MemoryKeyStore>,
    account_id: String,
}

fn cloud(dir: &Path, active: bool) -> Cloud {
    let relay = Arc::new(FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let keys = Arc::new(MemoryKeyStore::new());
    let (account, _) = ConnectAccount::create(
        ConnectClient::new(&connect.url).unwrap(),
        keys.as_ref(),
        &account_file(dir),
        "Test Account",
        "Test Mac",
    )
    .unwrap();
    let account_id = account.state().account_id.clone();
    if active {
        connect.entitle(&account_id);
    }
    Cloud {
        connect,
        relay,
        keys,
        account_id,
    }
}

#[test]
fn a_plan_that_cannot_push_leaves_the_folder_sync_on() {
    let root = tempfile::tempdir().unwrap();
    let (home, path) = vault_at(root.path(), "local");
    drop(home);
    let id = list_vault(root.path(), &path, None);
    let cloud = cloud(root.path(), true);
    cloud.connect.set_plan(
        &cloud.account_id,
        json!({
            "plan":"personal","status":"read_only","entitled":false,"interval":"month","quantity":1,
            "renews_at":null,"ends_at":1897400000,"grace_until":null,"read_only_until":1900000000,
            "delete_at":1905200000,"group_id":null
        }),
    );
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    assert_eq!(
        client.folder(&id, &root.path().join("folder"))["step"],
        "done"
    );
    client.wait_account(&id, Some("plan"));
    let saved = link(root.path(), &id);
    let flow = client.finish(client.start(json!({"op":"sync_on", "vault":id, "place":"connect"})));
    assert_eq!(flow["error"]["code"], "plan_needed");
    assert_eq!(link(root.path(), &id), saved);
    assert_eq!(cloud.relay.count("PUT /v1/sync"), 0);
}

#[test]
fn cancel_during_connect_upload_keeps_the_folder_and_session_answers() {
    let root = tempfile::tempdir().unwrap();
    let (home, path) = vault_at(root.path(), "local");
    drop(home);
    let id = list_vault(root.path(), &path, None);
    let cloud = cloud(root.path(), true);
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    assert_eq!(
        client.folder(&id, &root.path().join("folder"))["step"],
        "done"
    );
    client.wait_account(&id, None);
    let saved = link(root.path(), &id);
    let hold = cloud
        .relay
        .hold("PUT /v1/sync/snapshot", Duration::from_secs(8));
    let attempt = client.start(json!({"op":"sync_on", "vault":id, "place":"connect"}));
    hold.wait_entered();
    let before = Instant::now();
    client.ok(json!({"op":"session"}));
    let elapsed = before.elapsed();
    client.ok(json!({"op":"sync_cancel", "attempt":attempt}));
    hold.release();
    let flow = client.finish(attempt);
    assert_eq!(flow["error"]["code"], "cancelled");
    assert_eq!(link(root.path(), &id), saved);
    assert!(
        elapsed < Duration::from_millis(200),
        "session needed {elapsed:?}"
    );
    assert!(
        std::fs::read_dir(root.path().join("sync"))
            .unwrap()
            .flatten()
            .all(|entry| !entry.file_name().to_string_lossy().contains(".relay-new"))
    );
}

#[test]
fn deletion_needs_a_fresh_owner_check_and_keeps_the_local_vault() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (home, path) = vault_at(root.path(), "local");
    drop(home);
    let id = list_vault(root.path(), &path, None);
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    client.wait_account(&id, None);
    let flow = client.finish(client.start(json!({"op":"sync_on", "vault":id, "place":"connect"})));
    assert_eq!(flow["step"], "done", "{flow}");

    let check = client.off_check(&id);
    assert_eq!(check["can_delete"], true);
    let request =
        json!({"op":"sync_off", "vault":id, "delete_copy":true, "attempt":check["attempt"]});
    let off = client.start(request);
    client.owner_check(off, false);
    assert_eq!(client.finish(off)["error"]["code"], "cancelled");
    assert_eq!(client.row(&id)["kind"], "connect");
    assert_eq!(cloud.relay.count("DELETE /v1/sync"), 0);

    let check = client.off_check(&id);
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":true, "attempt":check["attempt"]}),
    );
    client.owner_check(off, true);
    assert_eq!(client.finish(off)["step"], "done");
    assert_eq!(cloud.relay.count("DELETE /v1/sync"), 1);
    assert!(path.is_file());
    assert!(link(root.path(), &id).is_none());
}

#[test]
fn a_restored_vault_does_not_sync_until_turned_on_and_then_merges() {
    let root = tempfile::tempdir().unwrap();
    let (mut original, path) = vault_at(root.path(), "original");
    let folder = root.path().join("folder");
    let sync = FolderSync::new(SyncConfig::in_data_dir(root.path(), &path, &folder, "old"));
    original.add(draft("Before backup")).unwrap();
    let copy = sync.enable(&mut original, "Work").unwrap();
    let restored_path = root.path().join("restored.db");
    original.backup(&restored_path).unwrap();
    original.add(draft("After backup")).unwrap();
    sync.sync(&mut original).unwrap();
    drop(original);

    let id = list_vault(root.path(), &restored_path, None);
    let client = Client::new(root.path());
    client.unlock();
    assert_eq!(client.row(&id)["kind"], "off");
    assert!(link(root.path(), &id).is_none());
    let mut restored = Vault::open(&restored_path).unwrap();
    restored.unlock(PASS).unwrap();
    assert_eq!(restored.item_refs().unwrap().len(), 1);
    drop(restored);

    assert_eq!(client.folder(&id, &folder)["step"], "done");
    assert_eq!(link(root.path(), &id).unwrap().file, copy.file_name);
    let mut restored = Vault::open(&restored_path).unwrap();
    restored.unlock(PASS).unwrap();
    assert!(
        restored
            .item_refs()
            .unwrap()
            .values()
            .any(|item| item.title == "After backup")
    );
}

#[test]
fn plain_relay_can_turn_off_and_then_use_connect() {
    let root = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let cloud = cloud(root.path(), true);
    let (mut home, path) = vault_at(root.path(), "local");
    let sync = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path,
        &relay.url,
        "plain",
    ));
    let report = sync
        .create_team(&mut home, "Work", &relay.team_code(), "Test Mac")
        .unwrap();
    drop(home);
    let id = list_vault(
        root.path(),
        &path,
        Some(SyncLink::relay("plain", report.link)),
    );
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    client.wait_account(&id, Some("relay"));
    let denied =
        client.finish(client.start(json!({"op":"sync_on", "vault":id, "place":"connect"})));
    assert_eq!(denied["error"]["code"], "unavailable");
    assert_eq!(client.row(&id)["kind"], "relay");

    let check = client.off_check(&id);
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":false, "attempt":check["attempt"]}),
    );
    assert_eq!(client.finish(off)["step"], "done");
    let on = client.start(json!({"op":"sync_on", "vault":id, "place":"connect"}));
    assert_eq!(client.finish(on)["step"], "done");
    assert_eq!(client.row(&id)["kind"], "connect");
    assert_eq!(relay.count("DELETE /v1/sync"), 0);
}

#[test]
fn sync_conflicts_lists_the_copy_and_its_original() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("folder");
    let (mut home, path) = vault_at(root.path(), "home");
    let added = home.add(draft("Original title")).unwrap();
    let sync = FolderSync::new(SyncConfig::in_data_dir(
        root.path(),
        &path,
        &folder,
        "first",
    ));
    let file = sync.enable(&mut home, "Work").unwrap().file_name;
    let synced_path = folder.join(&file);
    let remote_path = root.path().join("remote.db");
    let (mut remote, _) = Vault::adopt_sync_copy(&synced_path, &remote_path, PASS).unwrap();
    remote.unlock(PASS).unwrap();
    let remote_item = remote.item_refs().unwrap().into_keys().next().unwrap();
    home.update(added.id, added.revision, draft("Local title"))
        .unwrap();
    remote
        .update(remote_item, added.revision, draft("Remote title"))
        .unwrap();
    let push = root.path().join("remote-push");
    remote.write_sync_copy(&push, "Other test Mac").unwrap();
    std::fs::rename(push, synced_path).unwrap();
    drop(remote);
    drop(home);
    let id = list_vault(
        root.path(),
        &path,
        Some(SyncLink::new("first", &folder, &file)),
    );
    let client = Client::new(root.path());
    client.unlock();
    wait_for(|| {
        let _ = client.call(json!({"op":"sync_now","vault":id}));
        let copies = client.ok(json!({"op":"sync_conflicts"}));
        let copy = copies["copies"].as_array()?.first()?;
        assert_eq!(copy["original"]["id"], added.id);
        let names = [copy["name"].as_str(), copy["original"]["name"].as_str()];
        assert!(names.contains(&Some("Local title")) || names.contains(&Some("Remote title")));
        Some(())
    });
}

#[test]
fn a_head_that_changes_during_the_owner_check_is_not_taken() {
    let root = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let (mut vault, path) = vault_at(root.path(), "local");
    let sync = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path,
        &relay.url,
        "plain",
    ));
    let report = sync
        .create_team(&mut vault, "Work", &relay.team_code(), "Test Mac")
        .unwrap();
    for title in ["Second head", "Third head"] {
        vault.add(draft(title)).unwrap();
        assert!(sync.sync(&mut vault).unwrap().pushed);
    }
    drop(vault);
    relay.roll_back_to(2);
    let id = list_vault(
        root.path(),
        &path,
        Some(SyncLink::relay("plain", report.link)),
    );
    let client = Client::connect(root.path(), &relay.url, Arc::new(MemoryKeyStore::new()));
    client.unlock();
    let choice = wait_for(|| {
        let _ = client.call(json!({"op":"sync_now","vault":id}));
        let choice = client.ok(json!({"op":"sync_choice","vault":id}));
        (choice["kind"] == "refused").then_some(choice)
    });
    assert_eq!(choice["options"], json!(["merge"]));
    let attempt = client
        .start(json!({"op":"sync_resolve","vault":id,"token":choice["token"],"option":"merge"}));
    client.owner_check_with(attempt, true, || relay.roll_back_to(1));
    let flow = client.finish(attempt);
    assert_eq!(flow["error"]["code"], "changed", "{flow}");
    assert_eq!(relay.version(), 1);
    let result = client
        .call(json!({"op":"sync_resolve","vault":id,"token":choice["token"],"option":"merge"}));
    if result["ok"] == true {
        let second = result["result"]["attempt"].as_u64().unwrap();
        assert_eq!(client.finish(second)["error"]["code"], "changed");
    } else {
        assert_eq!(result["error"]["code"], "changed");
    }
}

#[test]
fn a_vault_switch_during_setup_keeps_the_first_link() {
    let root = tempfile::tempdir().unwrap();
    let (first, original) = vault_at(root.path(), "local");
    drop(first);
    let id = list_vault(root.path(), &original, None);
    let (second, other) = vault_at(root.path(), "other");
    drop(second);
    let cloud = cloud(root.path(), true);
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    assert_eq!(
        client.folder(&id, &root.path().join("folder"))["step"],
        "done"
    );
    client.wait_account(&id, None);
    let saved = link(root.path(), &id);
    let hold = cloud
        .relay
        .hold("PUT /v1/sync/snapshot", Duration::from_secs(8));
    let attempt = client.start(json!({"op":"sync_on","vault":id,"place":"connect"}));
    hold.wait_entered();
    client.ok(json!({"op":"vault_open","path":other}));
    hold.release();
    let flow = client.finish(attempt);
    assert_eq!(flow["error"]["code"], "changed", "{flow}");
    assert_eq!(link(root.path(), &id), saved);
    assert_eq!(client.row(&id)["kind"], "folder");
}
