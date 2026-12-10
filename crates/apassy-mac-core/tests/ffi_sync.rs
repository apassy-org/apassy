#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof};
use apassy::connect::{
    AccountSigner, ConnectAccount, ConnectClient, JoinPoll, JoinRequest, MemoryKeyStore,
    account_file,
};
use apassy::contracts::CredentialKind;
use apassy::host::owner_prompt::OwnerPromptEvent;
use apassy::sync::{
    self as relay_api, FolderSync, HeadFields, PendingJoin, RelayConfig, RelaySync, SyncConfig,
    sha256_hex,
};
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
use fake_relay::{FakeRelay, StoredHead};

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
        let until = Instant::now() + WAIT;
        loop {
            let flow = self.ok(json!({"op":"sync_flow"}));
            if flow["attempt"] == attempt
                && matches!(flow["step"].as_str(), Some("done" | "failed"))
            {
                return flow;
            }
            assert!(Instant::now() < until, "The flow did not end: {flow}");
            std::thread::sleep(Duration::from_millis(25));
        }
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
    // A folder on a volume: with the volume gone the engine cannot make the folder
    // again, so the change stays only on this Mac.
    let volume = root.path().join("volume");
    std::fs::create_dir(&volume).unwrap();
    let folder = volume.join("folder");
    let (mut vault, path) = vault_at(root.path(), "local");
    let sync = FolderSync::new(SyncConfig::in_data_dir(root.path(), &path, &folder, "test"));
    let report = sync.enable(&mut vault, "Work").unwrap();
    vault.add(draft("Pending entry")).unwrap();
    drop(vault);
    let disconnected = root.path().join("disconnected");
    std::fs::rename(&volume, &disconnected).unwrap();
    let disconnected = disconnected.join("folder");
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
    drop(client);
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
    original.unlock(PASS).unwrap();
    original.add(draft("After backup")).unwrap();
    sync.sync(&mut original).unwrap();
    drop(original);

    let mut restored = Vault::open(&restored_path).unwrap();
    restored.unlock(PASS).unwrap();
    assert_eq!(restored.item_refs().unwrap().len(), 1);
    drop(restored);
    let synced = std::fs::read(folder.join(&copy.file_name)).unwrap();

    let id = list_vault(root.path(), &restored_path, None);
    let client = Client::new(root.path());
    client.unlock();
    assert_eq!(client.row(&id)["kind"], "off");
    assert!(link(root.path(), &id).is_none());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(std::fs::read(folder.join(&copy.file_name)).unwrap(), synced);

    assert_eq!(client.folder(&id, &folder)["step"], "done");
    assert_eq!(link(root.path(), &id).unwrap().file, copy.file_name);
    drop(client);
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
    let mut seen = Vec::new();
    let until = Instant::now() + WAIT;
    let choice = loop {
        let now = client.call(json!({"op":"sync_now","vault":id}));
        let choice = client.ok(json!({"op":"sync_choice","vault":id}));
        if choice["kind"] == "refused" {
            break choice;
        }
        seen.push((now, client.row(&id), choice));
        assert!(Instant::now() < until, "{:?}", seen.last());
        std::thread::sleep(Duration::from_millis(25));
    };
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
fn a_quit_during_a_connect_upload_returns_at_once_and_keeps_the_folder() {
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
    // The relay holds the upload longer than a quit may take.
    let hold = cloud
        .relay
        .hold("PUT /v1/sync/snapshot", Duration::from_secs(20));
    client.start(json!({"op":"sync_on", "vault":id, "place":"connect"}));
    hold.wait_entered();
    let before = Instant::now();
    drop(client);
    let quit = before.elapsed();
    hold.release();
    eprintln!("A quit during a Connect upload: {quit:?}");
    assert!(quit < Duration::from_secs(5), "the quit took {quit:?}");
    assert_eq!(link(root.path(), &id), saved);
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

fn connect_team(root: &Path, id: &str) -> String {
    link(root, id).unwrap().relay.unwrap().team_id
}

/// Turn on Apassy Connect for a new vault of a fresh host with an active plan.
fn connected(root: &Path, cloud: &Cloud) -> (Client, String, PathBuf) {
    let (home, path) = vault_at(root, "local");
    drop(home);
    let id = list_vault(root, &path, None);
    let client = Client::connect(root, &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    client.wait_account(&id, None);
    let flow = client.finish(client.start(json!({"op":"sync_on", "vault":id, "place":"connect"})));
    assert_eq!(flow["step"], "done", "{flow}");
    (client, id, path)
}

#[test]
fn the_copy_is_deleted_only_while_this_mac_is_the_last_device() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, path) = connected(root.path(), &cloud);
    let team = connect_team(root.path(), &id);

    // The check passed while this Mac was alone; a device joins before the request.
    let check = client.off_check(&id);
    assert_eq!(check["can_delete"], true);
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":true, "attempt":check["attempt"]}),
    );
    client.owner_check_with(off, true, || {
        cloud
            .relay
            .add_store_device(&team, "Synthetic Mac mini", &[4; 65]);
    });
    assert_eq!(client.finish(off)["error"]["code"], "changed");
    assert_eq!(cloud.relay.count("DELETE /v1/sync"), 0);
    assert_eq!(client.row(&id)["kind"], "connect");

    // With two devices the check offers no deletion, and the op refuses it.
    let check = client.off_check(&id);
    assert_eq!(check["last_device"], false);
    assert_eq!(check["can_delete"], false);
    let refused = client
        .call(json!({"op":"sync_off", "vault":id, "delete_copy":true, "attempt":check["attempt"]}));
    assert_eq!(refused["error"]["code"], "changed");
    assert_eq!(cloud.relay.count("DELETE /v1/sync"), 0);
    assert!(path.is_file());
    assert!(link(root.path(), &id).is_some());
}

#[test]
fn a_cancel_after_the_delete_request_is_too_late_and_the_result_is_done() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, path) = connected(root.path(), &cloud);
    let check = client.off_check(&id);
    assert_eq!(check["can_delete"], true);
    let hold = cloud.relay.hold("DELETE /v1/sync", Duration::from_secs(8));
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":true, "attempt":check["attempt"]}),
    );
    client.owner_check(off, true);
    hold.wait_entered();
    client.ok(json!({"op":"sync_cancel", "attempt":off}));
    hold.release();
    let flow = client.finish(off);
    assert_eq!(flow["step"], "done", "{flow}");
    assert_eq!(cloud.relay.count("DELETE /v1/sync"), 1);
    assert!(link(root.path(), &id).is_none());
    assert!(path.is_file());
}

#[test]
fn the_feed_and_worker_follow_each_new_place_without_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, _path) = connected(root.path(), &cloud);
    // The feed gives the new link its signers: Sync Now succeeds through Connect.
    wait_for(|| {
        let reply = client.call(json!({"op":"sync_now", "vault":id}));
        (reply["ok"] == true && client.row(&id)["status"] == "up_to_date").then_some(())
    });
    assert_eq!(client.row(&id)["kind"], "connect");
    assert_eq!(client.row(&id)["can_sync_now"], true);

    // Connect → folder: the folder syncs and Connect gets no more requests.
    let folder = root.path().join("folder");
    assert_eq!(client.folder(&id, &folder)["step"], "done");
    assert_eq!(client.row(&id)["kind"], "folder");
    let requests = cloud.relay.log().len();
    client.ok(json!({"op":"sync_now", "vault":id}));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(cloud.relay.log().len(), requests);
    assert_eq!(relay_api::list_folder_vaults(&folder).unwrap().len(), 1);

    // Folder → off.
    let check = client.off_check(&id);
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":false, "attempt":check["attempt"]}),
    );
    assert_eq!(client.finish(off)["step"], "done");
    assert_eq!(client.row(&id)["kind"], "off");
}

#[test]
fn a_new_passphrase_through_a_plain_relay_is_taken_over_the_host() {
    const NEW: &str = "Synthetic relay new passphrase";
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let (mut vault_a, path_a) = vault_at(other.path(), "a");
    vault_a.add(draft("Alpha")).unwrap();
    let sync_a = RelaySync::new(RelayConfig::in_data_dir(
        other.path(),
        &path_a,
        &relay.url,
        "a",
    ));
    sync_a
        .create_team(
            &mut vault_a,
            "Work",
            &relay.team_code(),
            "Synthetic MacBook",
        )
        .unwrap();
    let code = sync_a.create_link(&vault_a).unwrap();
    let pending = PendingJoin::request(&code.link, "", "Synthetic Mac mini").unwrap();
    let links = sync_a.pending_links(&vault_a, Some(&code)).unwrap();
    sync_a.confirm_link(&vault_a, &links[0]).unwrap();
    let joined = pending.poll().unwrap().unwrap();
    let path = root.path().join("local.db");
    let sync_b = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path,
        &relay.url,
        "plain",
    ));
    let download = joined.download(&root.path().join("sync")).unwrap();
    let (vault_b, report) = sync_b.adopt(&joined, &download, PASS).unwrap();
    drop(vault_b);
    drop(sync_b);
    let id = list_vault(
        root.path(),
        &path,
        Some(SyncLink::relay("plain", report.link)),
    );

    vault_a.change_passphrase(PASS, NEW).unwrap();
    vault_a.add(draft("Beta")).unwrap();
    assert!(sync_a.sync(&mut vault_a).unwrap().pushed);

    let client = Client::new(root.path());
    client.unlock();
    wait_for(|| {
        let _ = client.call(json!({"op":"sync_now", "vault":id}));
        (client.row(&id)["status"] == "needs_passphrase").then_some(())
    });
    client.ok(json!({"op":"sync_passphrase", "vault":id, "passphrase":NEW}));
    wait_for(|| (client.row(&id)["status"] == "up_to_date").then_some(()));
    client.ok(json!({"op":"lock"}));
    assert_eq!(
        client.call(json!({"op":"unlock", "passphrase":PASS}))["ok"],
        false
    );
    client.ok(json!({"op":"unlock", "passphrase":NEW}));
}

// ---- A copy that a removed device left (two devices of one account). ----

fn owner_proof(action: OwnerAction) -> (OwnerProof, [u8; 32]) {
    let dir = tempfile::tempdir().unwrap();
    let (vault, _) = vault_at(dir.path(), "owner");
    let shared: SharedVault = Arc::new(std::sync::Mutex::new(Some(vault)));
    let gate = OwnerGate::new(Arc::clone(&shared), None);
    let proof = gate
        .authorize(action, OwnerCheck::passphrase(PASS))
        .unwrap();
    let epoch = shared.lock().unwrap().as_ref().unwrap().epoch();
    (proof, epoch)
}

struct Departed {
    root: tempfile::TempDir,
    _other: tempfile::TempDir,
    cloud: Cloud,
    id: String,
    team: String,
    signer_a: Arc<AccountSigner>,
    signer_b: Arc<AccountSigner>,
    device_a: u64,
    device_b: u64,
    vault_b: Vault,
}

/// Mac B of the account pushes last and is removed before this Mac (A) took its head.
fn departed() -> Departed {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let mut account_a = ConnectAccount::open(cloud.keys.as_ref(), &account_file(root.path()))
        .unwrap()
        .unwrap();
    let keys_b = MemoryKeyStore::new();
    let link = account_a.start_link().unwrap();
    let mut request = JoinRequest::start(
        ConnectClient::new(&cloud.connect.url).unwrap(),
        &keys_b,
        &account_file(other.path()),
        link.code(),
        "Synthetic Mac mini",
    )
    .unwrap();
    assert!(matches!(request.poll().unwrap(), JoinPoll::Waiting));
    let pending = account_a.pending_joins(&link).unwrap();
    let (proof, epoch) = owner_proof(pending[0].owner_action(&account_a.state().account_id));
    account_a
        .confirm_join(&link, &pending[0], proof, &epoch)
        .unwrap();
    let JoinPoll::Confirmed(account_b) = request.poll().unwrap() else {
        panic!("not confirmed");
    };
    let mut account_b = *account_b;

    let (mut vault_a, path_a) = vault_at(root.path(), "local");
    vault_a.add(draft("Alpha")).unwrap();
    let path_b = other.path().join("b.db");
    std::fs::copy(&path_a, &path_b).unwrap();
    let mut vault_b = Vault::open(&path_b).unwrap();
    vault_b.unlock(PASS).unwrap();
    let sync_a = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path_a,
        &cloud.connect.url,
        "a",
    ));
    let report = sync_a
        .enable_on_connect(&mut vault_a, &mut account_a, "Work")
        .unwrap();
    let team = report.team_id.clone();
    let mut relay_link = report.enable.link;
    relay_link.connect = true;
    let sync_b = RelaySync::new(RelayConfig::in_data_dir(
        other.path(),
        &path_b,
        &cloud.connect.url,
        "b",
    ));
    sync_b
        .enable_on_connect(&mut vault_b, &mut account_b, "Work")
        .unwrap();
    vault_b.add(draft("Beta")).unwrap();
    assert!(sync_b.sync(&mut vault_b).unwrap().pushed);

    let target = account_a
        .view()
        .unwrap()
        .devices
        .into_iter()
        .find(|device| device.device_id == account_b.state().device_id)
        .unwrap();
    let (proof, epoch) = owner_proof(account_a.revoke_action(&target));
    account_a.revoke(&target, proof, &epoch).unwrap();

    let heads = cloud.relay.heads_of(&team);
    let device_a = HeadFields::parse(&heads[0].text).unwrap().device_id;
    let device_b = HeadFields::parse(&heads.last().unwrap().text)
        .unwrap()
        .device_id;
    assert_ne!(device_a, device_b);
    let signer_a = account_a.signer().unwrap();
    let signer_b = account_b.signer().unwrap();
    drop(vault_a);
    drop(account_a);
    let id = list_vault(root.path(), &path_a, Some(SyncLink::relay("a", relay_link)));
    Departed {
        root,
        _other: other,
        cloud,
        id,
        team,
        signer_a,
        signer_b,
        device_a,
        device_b,
        vault_b,
    }
}

/// A head after `last`, signed by `signer` as store device `device_id`. With `vault`,
/// over a real sync copy that merges; without it, over bytes that do not.
fn head_after(
    last: &StoredHead,
    device_id: u64,
    signer: &AccountSigner,
    vault: Option<(&mut Vault, &Path)>,
) -> (StoredHead, Vec<u8>) {
    let bytes = match vault {
        Some((vault, work)) => {
            let path = work.join(format!("forged-{}", last.version + 1));
            vault.write_sync_copy(&path, "Synthetic").unwrap();
            let bytes = std::fs::read(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            bytes
        }
        None => b"synthetic copy".to_vec(),
    };
    let fields = HeadFields {
        version: last.version + 1,
        previous: last.hash(),
        snapshot_sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
        device_id,
        ..HeadFields::parse(&last.text).unwrap()
    };
    let signed = signer.sign_head(fields).unwrap();
    (
        StoredHead {
            version: last.version + 1,
            text: signed.text,
            signature: signed.signature,
            device_id,
        },
        bytes,
    )
}

impl Departed {
    fn client(&self) -> Client {
        let client = Client::connect(
            self.root.path(),
            &self.cloud.connect.url,
            self.cloud.keys.clone(),
        );
        client.unlock();
        client
    }

    fn choice(&self, client: &Client) -> Value {
        wait_for(|| {
            let _ = client.call(json!({"op":"sync_now", "vault":self.id}));
            let choice = client.ok(json!({"op":"sync_choice", "vault":self.id}));
            (choice["kind"] == "departed" && choice["device"] == "Synthetic Mac mini")
                .then_some(choice)
        })
    }

    fn last(&self) -> StoredHead {
        self.cloud
            .relay
            .heads_of(&self.team)
            .last()
            .cloned()
            .unwrap()
    }

    fn titles(&self) -> Vec<String> {
        let path = Registry::read(self.root.path())
            .unwrap()
            .unwrap()
            .get(&self.id)
            .unwrap()
            .path
            .clone();
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let mut titles: Vec<_> = vault
            .item_refs()
            .unwrap()
            .into_values()
            .map(|item| item.title)
            .collect();
        titles.sort();
        titles
    }
}

#[test]
fn another_departed_head_at_the_transport_call_is_changed_and_nothing_merges() {
    let left = departed();
    let client = left.client();
    let choice = left.choice(&client);
    assert_eq!(choice["options"], json!(["merge"]));
    let row = client.row(&left.id);
    assert_eq!(row["status"], "waiting_for_device", "{row}");
    let version = left.last().version;
    let attempt = client.start(
        json!({"op":"sync_resolve", "vault":left.id, "token":choice["token"], "option":"merge"}),
    );
    client.owner_check_with(attempt, true, || {
        let head = head_after(&left.last(), left.device_b, &left.signer_b, None);
        left.cloud.relay.replace_store_from(&left.team, vec![head]);
    });
    let flow = client.finish(attempt);
    assert_eq!(flow["error"]["code"], "changed", "{flow}");
    assert_eq!(left.cloud.relay.version_of(&left.team), version + 1);
    drop(client);
    assert_eq!(left.titles(), ["Alpha"]);
}

#[test]
fn a_live_signer_head_at_the_transport_call_syncs_normally_and_ends_done() {
    let mut left = departed();
    let client = left.client();
    let choice = left.choice(&client);
    let work = tempfile::tempdir().unwrap();
    let attempt = client.start(
        json!({"op":"sync_resolve", "vault":left.id, "token":choice["token"], "option":"merge"}),
    );
    let last = left.last();
    let (device_a, signer_a) = (left.device_a, Arc::clone(&left.signer_a));
    let head = head_after(
        &last,
        device_a,
        &signer_a,
        Some((&mut left.vault_b, work.path())),
    );
    client.owner_check_with(attempt, true, || {
        left.cloud.relay.replace_store_from(&left.team, vec![head]);
    });
    let flow = client.finish(attempt);
    assert_eq!(flow["step"], "done", "{flow}");
    assert!(flow["error"].is_null());
    drop(client);
    assert_eq!(left.titles(), ["Alpha", "Beta"]);
}

#[test]
fn a_restored_vault_stays_off_until_connect_is_turned_on_and_then_merges() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let mut account = ConnectAccount::open(cloud.keys.as_ref(), &account_file(root.path()))
        .unwrap()
        .unwrap();
    let (mut original, path) = vault_at(root.path(), "original");
    original.add(draft("Before backup")).unwrap();
    let restored_path = root.path().join("restored.db");
    original.backup(&restored_path).unwrap();
    original.unlock(PASS).unwrap();
    original.add(draft("After backup")).unwrap();
    let sync = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path,
        &cloud.connect.url,
        "old",
    ));
    let report = sync
        .enable_on_connect(&mut original, &mut account, "Work")
        .unwrap();
    let version = cloud.relay.version_of(&report.team_id);
    drop(original);
    drop(account);

    let id = list_vault(root.path(), &restored_path, None);
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    client.wait_account(&id, None);
    assert_eq!(client.row(&id)["kind"], "off");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(cloud.relay.version_of(&report.team_id), version);

    let flow = client.finish(client.start(json!({"op":"sync_on", "vault":id, "place":"connect"})));
    assert_eq!(flow["step"], "done", "{flow}");
    assert_eq!(connect_team(root.path(), &id), report.team_id);
    drop(client);
    let mut restored = Vault::open(&restored_path).unwrap();
    restored.unlock(PASS).unwrap();
    let titles: Vec<_> = restored
        .item_refs()
        .unwrap()
        .into_values()
        .map(|item| item.title)
        .collect();
    assert!(
        titles.iter().any(|title| title == "After backup"),
        "{titles:?}"
    );
    assert!(titles.iter().any(|title| title == "Before backup"));
}

#[test]
fn sync_cancel_during_the_owner_check_ends_the_check_and_deletes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, path) = connected(root.path(), &cloud);
    let check = client.off_check(&id);
    assert_eq!(check["can_delete"], true);
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":true, "attempt":check["attempt"]}),
    );
    let until = Instant::now() + WAIT;
    let check_id = loop {
        let event = client
            .checks
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .unwrap();
        if event["type"] == "check" {
            assert_eq!(event["attempt"], off);
            break event["check_id"].clone();
        }
    };
    assert_eq!(client.ok(json!({"op":"sync_flow"}))["step"], "owner_check");
    client.ok(json!({"op":"sync_cancel", "attempt":off}));
    let ended = loop {
        let event = client
            .checks
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .unwrap();
        if event["type"] == "cancel" {
            break event;
        }
    };
    assert_eq!(ended["check_id"], check_id);
    let flow = client.finish(off);
    assert_eq!(flow["step"], "failed");
    assert_eq!(flow["error"]["code"], "cancelled");
    assert_eq!(cloud.relay.count("DELETE /v1/sync"), 0);
    assert_eq!(client.row(&id)["kind"], "connect");
    assert!(link(root.path(), &id).is_some());
    assert!(path.is_file());
}

#[test]
fn a_vault_whose_copy_is_shared_with_another_account_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let mut account = ConnectAccount::open(cloud.keys.as_ref(), &account_file(root.path()))
        .unwrap()
        .unwrap();
    let (mut vault, path) = vault_at(root.path(), "local");
    let sync = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path,
        &cloud.connect.url,
        "old",
    ));
    let team = sync
        .enable_on_connect(&mut vault, &mut account, "Work")
        .unwrap()
        .team_id;
    drop(vault);
    drop(sync);
    drop(account);
    // A device of another account is in the copy at Connect: the copy is shared.
    let other_keys = MemoryKeyStore::new();
    let (person, _) = ConnectAccount::create(
        ConnectClient::new(&cloud.connect.url).unwrap(),
        &other_keys,
        &account_file(other.path()),
        "Other Person",
        "Other Mac",
    )
    .unwrap();
    cloud
        .connect
        .list_in_store(&team, &person.state().device_id);
    std::fs::remove_file(root.path().join("sync").join("old.json")).unwrap();

    let id = list_vault(root.path(), &path, None);
    let client = Client::connect(root.path(), &cloud.connect.url, cloud.keys.clone());
    client.unlock();
    client.wait_account(&id, None);
    let requests = cloud.relay.count("PUT /v1/sync");
    let flow = client.finish(client.start(json!({"op":"sync_on", "vault":id, "place":"connect"})));
    assert_eq!(flow["error"]["code"], "unavailable", "{flow}");
    assert_eq!(
        flow["error"]["text"],
        "This vault is shared. You cannot change this here yet."
    );
    assert!(link(root.path(), &id).is_none());
    assert_eq!(cloud.relay.count("PUT /v1/sync"), requests);
}

#[test]
fn turning_off_during_a_relay_round_keeps_sync_off() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, _path) = connected(root.path(), &cloud);
    wait_for(|| {
        let reply = client.call(json!({"op":"sync_now", "vault":id}));
        (reply["ok"] == true && client.row(&id)["status"] == "up_to_date").then_some(())
    });
    let state = root
        .path()
        .join("sync")
        .join(format!("{}.json", link(root.path(), &id).unwrap().state));
    assert!(state.is_file());
    let hold = cloud
        .relay
        .hold("GET /v1/sync/head", Duration::from_secs(3));
    client.ok(json!({"op":"sync_retry", "vault":id}));
    hold.wait_entered();
    let check = client.off_check(&id);
    let off = client.start(
        json!({"op":"sync_off", "vault":id, "delete_copy":false, "attempt":check["attempt"]}),
    );
    let flow = client.finish(off);
    assert_eq!(flow["step"], "done", "{flow}");
    hold.release();
    std::thread::sleep(Duration::from_millis(500));
    assert!(link(root.path(), &id).is_none());
    assert!(!state.exists(), "a round wrote the old state file again");
    assert_eq!(client.row(&id)["kind"], "off");
}

// ---- The caches of the sync desk and the device list after an unlock. ----

/// A plain relay copy that another Mac made, joined by this host in `root`.
fn joined_plain_relay(root: &Path, other: &Path, relay: &FakeRelay) -> (Vault, RelaySync, String) {
    let (mut vault_a, path_a) = vault_at(other, "a");
    vault_a.add(draft("Alpha")).unwrap();
    let sync_a = RelaySync::new(RelayConfig::in_data_dir(other, &path_a, &relay.url, "a"));
    sync_a
        .create_team(
            &mut vault_a,
            "Work",
            &relay.team_code(),
            "Synthetic MacBook",
        )
        .unwrap();
    let code = sync_a.create_link(&vault_a).unwrap();
    let pending = PendingJoin::request(&code.link, "", "Synthetic Mac mini").unwrap();
    let links = sync_a.pending_links(&vault_a, Some(&code)).unwrap();
    sync_a.confirm_link(&vault_a, &links[0]).unwrap();
    let joined = pending.poll().unwrap().unwrap();
    let path = root.join("local.db");
    let sync_b = RelaySync::new(RelayConfig::in_data_dir(root, &path, &relay.url, "plain"));
    let download = joined.download(&root.join("sync")).unwrap();
    let (vault_b, report) = sync_b.adopt(&joined, &download, PASS).unwrap();
    drop(vault_b);
    drop(sync_b);
    let id = list_vault(root, &path, Some(SyncLink::relay("plain", report.link)));
    (vault_a, sync_a, id)
}

#[test]
fn the_choice_for_one_damaged_head_downloads_the_copy_once() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let (mut vault_a, sync_a, id) = joined_plain_relay(root.path(), other.path(), &relay);
    vault_a.add(draft("Beta")).unwrap();
    assert!(sync_a.sync(&mut vault_a).unwrap().pushed);
    relay.corrupt_snapshot(2);

    let client = Client::new(root.path());
    client.unlock();
    wait_for(|| {
        let _ = client.call(json!({"op":"sync_now", "vault":id}));
        let choice = client.ok(json!({"op":"sync_choice", "vault":id}));
        (choice["kind"] == "damaged").then_some(())
    });
    // A flow on the desk worker runs after the refresh that a read queued, and it makes
    // the next read refresh again.
    client.off_check(&id);
    let downloads = relay.count("GET /v1/sync/snapshot");
    for _ in 0..2 {
        let choice = client.ok(json!({"op":"sync_choice", "vault":id}));
        assert_eq!(choice["kind"], "damaged");
        client.off_check(&id);
    }
    assert_eq!(relay.count("GET /v1/sync/snapshot"), downloads);
    assert_eq!(
        client.ok(json!({"op":"sync_choice", "vault":id}))["kind"],
        "damaged"
    );
}

#[test]
fn the_plan_is_read_once_a_minute_and_again_for_a_new_session() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, _) = connected(root.path(), &cloud);
    let plans = || cloud.connect.count("GET /v1/account/plan");
    // The desk refreshes the places at most every 5 seconds; a flow after the read runs
    // after the refresh that the read queued.
    let refresh = || {
        std::thread::sleep(Duration::from_millis(5_200));
        let options = client.ok(json!({"op":"sync_options", "vault":id}));
        client.off_check(&id);
        options
    };
    client.off_check(&id);
    let first = plans();
    assert!(first > 0);
    let options = refresh();
    let connect = options["places"]
        .as_array()
        .unwrap()
        .iter()
        .find(|place| place["id"] == "connect")
        .unwrap();
    assert_eq!(connect["available"], true, "{options}");
    assert_eq!(plans(), first, "the same session within a minute");

    client.ok(json!({"op":"lock"}));
    client.unlock();
    // The account opens for the new session shortly after the unlock.
    let mut asked = false;
    for _ in 0..3 {
        refresh();
        if plans() > first {
            asked = true;
            break;
        }
    }
    assert!(asked, "a new session reads the plan again");
}

#[test]
fn the_last_device_is_known_right_after_turn_on_and_after_an_unlock() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, _) = connected(root.path(), &cloud);
    let check = client.off_check(&id);
    assert_eq!(check["last_device"], true, "{check}");
    // Without the key of the session the check would race the worker and the feed
    // after each unlock, and could answer that another device is left.
    for _ in 0..5 {
        client.ok(json!({"op":"lock"}));
        client.unlock();
        let check = client.off_check(&id);
        assert_eq!(check["last_device"], true, "{check}");
        assert_eq!(check["can_delete"], true, "{check}");
    }
}

// ---- The row states of a relay copy and Sync Now through the relay. ----

/// The head requests of sync rounds, without the long polls of the waiter.
fn head_rounds(relay: &FakeRelay) -> usize {
    relay
        .log()
        .iter()
        .filter(|line| line.starts_with("GET /v1/sync/head") && !line.contains("wait="))
        .count()
}

fn status_becomes(client: &Client, id: &str, status: &str) -> Value {
    wait_for(|| {
        let row = client.row(id);
        (row["status"] == status).then_some(row)
    })
}

/// The head rounds once no round started for a while: the worker pulls again only after
/// `RELAY_PULL_EVERY` (5 minutes) or a new version, which nothing pushes here.
fn quiet_rounds(relay: &FakeRelay) -> usize {
    wait_for(|| {
        let rounds = head_rounds(relay);
        std::thread::sleep(Duration::from_millis(1_500));
        (head_rounds(relay) == rounds).then_some(rounds)
    })
}

#[test]
fn sync_now_on_connect_starts_a_relay_round_and_returns_at_once() {
    let root = tempfile::tempdir().unwrap();
    let cloud = cloud(root.path(), true);
    let (client, id, _) = connected(root.path(), &cloud);
    status_becomes(&client, &id, "up_to_date");
    assert_eq!(client.row(&id)["can_sync_now"], true);
    for _ in 0..2 {
        let rounds = quiet_rounds(&cloud.relay);
        let before = Instant::now();
        client.ok(json!({"op":"sync_now", "vault":id}));
        assert!(before.elapsed() < Duration::from_millis(200));
        // Only Sync Now starts a round within this window.
        let until = Instant::now() + Duration::from_secs(1);
        while head_rounds(&cloud.relay) == rounds {
            assert!(Instant::now() < until, "Sync Now started no relay round.");
            std::thread::sleep(Duration::from_millis(20));
        }
        status_becomes(&client, &id, "up_to_date");
    }

    client.ok(json!({"op":"lock"}));
    let locked = client.call(json!({"op":"sync_now", "vault":id}));
    assert_eq!(locked["error"]["code"], "locked", "{locked}");
}

#[test]
fn the_snapshot_names_the_open_vault_by_its_id() {
    // The list refuses a repeated name (`Registry::parse`), so the vaults differ in name;
    // Swift joins the open vault's row by `current`, never by name.
    let root = tempfile::tempdir().unwrap();
    let mut registry = Registry::default();
    let mut ids = Vec::new();
    for name in ["Work", "Home"] {
        let (mut vault, path) = vault_at(root.path(), name);
        let folder = root.path().join(format!("folder-{name}"));
        let sync = FolderSync::new(SyncConfig::in_data_dir(root.path(), &path, &folder, name));
        let report = sync.enable(&mut vault, name).unwrap();
        drop(vault);
        let id = registry.add(name, &path, now()).unwrap();
        registry.mark_opened(&id, now()).unwrap();
        registry.entry_mut(&id).unwrap().sync =
            Some(SyncLink::new(name, &folder, &report.file_name));
        ids.push(id);
    }
    registry.save(root.path()).unwrap();
    let client = Client::new(root.path());
    let locked = client.ok(json!({"op":"sync"}));
    let current = locked["current"].as_str().unwrap().to_owned();
    assert!(ids.contains(&current), "{locked}");
    client.unlock();
    let snapshot = client.ok(json!({"op":"sync"}));
    assert_eq!(snapshot["current"], current.as_str(), "{snapshot}");
    let rows = snapshot["vaults"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    // Only the open, unlocked vault can sync now.
    for row in rows {
        assert_eq!(
            row["can_sync_now"],
            row["id"] == current.as_str(),
            "{snapshot}"
        );
    }
}

#[test]
fn a_relay_that_cannot_be_reached_is_offline_and_sync_now_tries_again() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let (_vault_a, _sync_a, id) = joined_plain_relay(root.path(), other.path(), &relay);
    let client = Client::new(root.path());
    client.unlock();
    status_becomes(&client, &id, "up_to_date");
    // The waiter's long polls take some of the failures too.
    relay.fail_next("GET /v1/sync/head", 4, 502);
    client.ok(json!({"op":"sync_now", "vault":id}));
    let row = status_becomes(&client, &id, "offline");
    assert_eq!(row["can_sync_now"], true, "{row}");
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/sync-open.json"
    ))
    .unwrap();
    let keys = |row: &Value| row.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    for fixture in fixtures["sync_states"]["response"]["result"]["vaults"]
        .as_array()
        .unwrap()
    {
        assert_eq!(keys(fixture), keys(&row));
    }
    // Sync Now starts again at once, without the wait after a failure.
    wait_for(|| {
        client.ok(json!({"op":"sync_now", "vault":id}));
        std::thread::sleep(Duration::from_millis(200));
        (client.row(&id)["status"] == "up_to_date").then_some(())
    });
}

#[test]
fn a_mac_removed_from_the_copy_says_so_and_offers_no_sync_now() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let relay = FakeRelay::start();
    let (vault_a, sync_a, id) = joined_plain_relay(root.path(), other.path(), &relay);
    let client = Client::new(root.path());
    client.unlock();
    status_becomes(&client, &id, "up_to_date");
    let devices = sync_a.devices(&vault_a).unwrap();
    let this_mac = devices.iter().find(|device| !device.current).unwrap();
    sync_a.remove_device(&vault_a, this_mac.id).unwrap();
    client.ok(json!({"op":"sync_now", "vault":id}));
    let row = status_becomes(&client, &id, "removed");
    assert_eq!(row["can_sync_now"], false, "{row}");
}

#[test]
fn a_move_that_did_not_finish_is_the_state_of_its_row() {
    let root = tempfile::tempdir().unwrap();
    let (home, path) = vault_at(root.path(), "local");
    drop(home);
    let id = list_vault(root.path(), &path, None);
    let record = RelaySync::new(RelayConfig::in_data_dir(
        root.path(),
        &path,
        relay_api::DEFAULT_RELAY_URL,
        &id,
    ))
    .move_record_path();
    std::fs::create_dir_all(record.parent().unwrap()).unwrap();
    std::fs::write(
        &record,
        json!({
            "step":"pushed", "vault_id":"synthetic-vault", "connect_url":"https://connect.invalid",
            "team_id":"team-new", "old_url":"https://relay.invalid", "old_team_id":"team-old"
        })
        .to_string(),
    )
    .unwrap();
    let client = Client::new(root.path());
    client.unlock();
    let row = status_becomes(&client, &id, "unfinished_move");
    assert_eq!(row["text"], "The move to Apassy Connect did not finish.");
    // The same record gives the choice of the row's action.
    wait_for(|| {
        (client.ok(json!({"op":"sync_choice", "vault":id}))["kind"] == "move").then_some(())
    });
    std::fs::remove_file(&record).unwrap();
    // The desk reads the records again on its worker.
    wait_for(|| (client.row(&id)["status"] == "off").then_some(()));
}
