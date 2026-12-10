#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use apassy::broker::approvals::{OwnerCheck, OwnerGate};
use apassy::connect::{
    self as connect_api, ConnectAccount, ConnectClient, JoinPoll, JoinRequest, MemoryKeyStore,
    account_file,
};
use apassy::host::owner_prompt::OwnerPromptEvent;
use apassy::sync::{self as relay_api, RelayConfig, RelaySync};
use apassy::vault::Vault;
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

const PASS: &str = "Synthetic source vault passphrase";
const OTHER: &str = "Synthetic local vault passphrase";
const WAIT: Duration = Duration::from_secs(8);

struct Core(*mut ApassyMac);

// SAFETY: the core handle takes calls from any thread (the app calls it from several
// queues); the test frees it once, after every call returned.
unsafe impl Send for Core {}
// SAFETY: as for Send: the core serializes calls on one handle, and the test frees it once.
unsafe impl Sync for Core {}

impl Core {
    fn new(data: &Path, home: &Path) -> Self {
        let config = CString::new(config(data, home)).unwrap();
        // SAFETY: config is live and no callbacks are registered.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, std::ptr::null_mut()) };
        assert!(!core.is_null());
        Self(core)
    }

    fn connect(
        data: &Path,
        home: &Path,
        keys: Arc<MemoryKeyStore>,
        origin: &str,
        checks: mpsc::Sender<Value>,
    ) -> Self {
        let core = ApassyMac::with_test_connect(
            &config(data, home),
            keys,
            origin.to_owned(),
            |_| {},
            Some(move |event: OwnerPromptEvent<'_>| {
                let _ = checks.send(serde_json::to_value(event).unwrap());
            }),
        )
        .unwrap();
        Self(Box::into_raw(core))
    }

    fn call(&self, request: Value) -> Value {
        let input = CString::new(request.to_string()).unwrap();
        // SAFETY: the handle and input are live. The returned string is freed once.
        unsafe {
            let reply = apassy_mac_call(self.0, input.as_ptr());
            assert!(!reply.is_null());
            let result = serde_json::from_slice(CStr::from_ptr(reply).to_bytes());
            apassy_mac_free_string(reply);
            result.unwrap()
        }
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn status(&self) -> Value {
        self.ok(json!({"op":"open_status"}))
    }

    fn wait(&self, step: &str) -> Value {
        until(|| {
            let status = self.status();
            assert!(step == "failed" || status["step"] != "failed", "{status}");
            (status["step"] == step).then_some(status)
        })
    }

    fn attempt(&self, file: Option<&Path>) -> u64 {
        self.ok(json!({"op":"open_begin", "file":file}))["attempt"]
            .as_u64()
            .unwrap()
    }

    fn choose(&self, attempt: u64, row: &Value) {
        self.ok(json!({"op":"open_choose", "attempt":attempt, "id":row["id"]}));
    }

    fn list_account(&self) -> (u64, Value) {
        let attempt = self.attempt(None);
        assert_eq!(self.wait("choose")["account"], "needs_key");
        self.ok(json!({"op":"open_account", "attempt":attempt}));
        let list = self.wait("choose");
        assert_eq!(list["account"], "open", "{list}");
        (attempt, list)
    }

    fn passphrase(&self, attempt: u64, passphrase: &str) -> Value {
        self.call(json!({"op":"open_passphrase", "attempt":attempt, "passphrase":passphrase}))
    }

    fn create_local(&self, name: &str, passphrase: &str) -> PathBuf {
        let session = self.ok(
            json!({"op":"vault_create", "name":name, "passphrase":passphrase, "touch_id":false}),
        );
        PathBuf::from(session["vault"]["path"].as_str().unwrap())
    }

    fn count(&self) -> usize {
        self.ok(json!({"op":"vaults"}))["vaults"]
            .as_array()
            .unwrap()
            .len()
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and all calls returned.
        unsafe { apassy_mac_free(self.0) };
    }
}

fn config(data: &Path, home: &Path) -> String {
    json!({"data_dir":data,"host_home":home,"start_broker":false,"log_decisions":false}).to_string()
}

fn until<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + WAIT;
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(Instant::now() < end, "The expected result did not arrive.");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn make_dir(path: PathBuf) -> PathBuf {
    fs::create_dir_all(&path).unwrap();
    path
}

fn folder_copy(home: &Path, root: &Path) -> PathBuf {
    let folder = make_dir(home.join("Dropbox/Apassy"));
    let file = folder.join("Work.apassy");
    let mut vault = Vault::create(&root.join("source.db"), PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault.write_sync_copy(&file, "Synthetic MacBook").unwrap();
    file
}

fn contents(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn downloads(data: &Path) -> PathBuf {
    data.join("sync/open-vault-downloads")
}

#[test]
fn the_folder_copy_stays_equal_and_the_old_vault_stays_open_until_adoption() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let bytes = fs::read(&copy).unwrap();
    let folder = copy.parent().unwrap();
    let names = contents(folder);

    let core = Core::new(&data, &home);
    let old = core.create_local("Work", OTHER);
    let registry = fs::read(data.join("vaults.json")).unwrap();
    let vaults = contents(&data.join("vaults"));
    let attempt = core.attempt(None);
    let list = core.wait("choose");
    let row = &list["places"][0];
    assert_eq!(row["name"], "Work");
    assert_eq!(row["place"], "Dropbox");
    assert_eq!(row["state"], "ready");
    assert!(row["at"].is_u64());

    core.choose(attempt, row);
    core.wait("passphrase");
    let response = core.passphrase(attempt, "Synthetic incorrect passphrase");
    assert_eq!(response["error"]["code"], "wrong_passphrase");
    assert_eq!(core.status()["step"], "passphrase");
    assert_eq!(core.count(), 1);
    assert_eq!(fs::read(data.join("vaults.json")).unwrap(), registry);
    assert_eq!(contents(&data.join("vaults")), vaults);
    assert_eq!(contents(&downloads(&data)).len(), 1);

    let session = core.ok(json!({"op":"session"}));
    assert_eq!(session["state"], "unlocked");
    assert_eq!(session["vault"]["path"], json!(old));
    assert_eq!(core.call(json!({"op":"items","query":""}))["ok"], true);

    assert_eq!(core.passphrase(attempt, PASS)["ok"], true);
    core.wait("done");
    assert_eq!(core.count(), 2);
    let session = core.ok(json!({"op":"session"}));
    assert_eq!(session["state"], "unlocked");
    assert_eq!(session["vault"]["name"], "Work 2");
    let new = Path::new(session["vault"]["path"].as_str().unwrap());
    assert!(new.starts_with(data.join("vaults").canonicalize().unwrap()));
    assert_ne!(new, old);
    assert_eq!(contents(folder), names);
    assert_eq!(fs::read(&copy).unwrap(), bytes);
    assert!(contents(&downloads(&data)).is_empty());
}

#[test]
fn the_same_vault_id_from_another_path_uses_the_local_vault() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let second = make_dir(root.path().join("second")).join("Other.apassy");
    fs::copy(&copy, &second).unwrap();
    let core = Core::new(&data, &home);

    let id = core.attempt(Some(&copy));
    core.wait("passphrase");
    assert_eq!(core.passphrase(id, PASS)["ok"], true);
    let local = core.ok(json!({"op":"session"}))["vault"]["path"].clone();
    let id = core.attempt(Some(&second));
    core.wait("passphrase");
    assert_eq!(core.passphrase(id, PASS)["ok"], true);
    assert_eq!(core.count(), 1);
    assert_eq!(core.ok(json!({"op":"session"}))["vault"]["path"], local);

    let id = core.attempt(None);
    let list = core.wait("choose");
    assert_eq!(list["places"][0]["state"], "here");
    core.choose(id, &list["places"][0]);
    core.wait("done");
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "unlocked");
}

#[test]
fn a_locked_vault_without_a_sync_record_stays_equal() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let old = root.path().join("source.db").canonicalize().unwrap();
    let core = Core::new(&data, &home);
    core.ok(json!({"op":"vault_open", "path":old}));
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "locked");
    let bytes = fs::read(&old).unwrap();

    let id = core.attempt(Some(&copy));
    core.wait("passphrase");
    assert_eq!(core.passphrase(id, PASS)["ok"], true);
    assert_eq!(core.count(), 2);
    assert_eq!(fs::read(&old).unwrap(), bytes);
}

#[test]
fn a_placeholder_can_be_cancelled_and_old_downloads_leave_at_start() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let folder = copy.parent().unwrap();
    let placeholder = folder.join(".Work.apassy.icloud");
    fs::rename(&copy, &placeholder).unwrap();
    let stale = make_dir(downloads(&data).join("attempt-crash"));
    fs::write(stale.join("partial"), b"synthetic partial").unwrap();
    // A quit between the staging and the registry save left this vault directory
    // with its marker. A directory without the marker was committed and stays.
    let staged = make_dir(data.join("vaults/adopted-crash"));
    fs::write(staged.join("Work.db"), b"synthetic staged vault").unwrap();
    fs::write(staged.join(".staging"), b"").unwrap();
    let committed = make_dir(data.join("vaults/adopted-kept"));
    fs::write(committed.join("Kept.db"), b"synthetic unlisted vault").unwrap();

    let core = Core::new(&data, &home);
    let attempt = core.attempt(Some(&copy));
    core.wait("waiting");
    assert!(!stale.exists());
    assert!(!staged.exists());
    assert!(committed.join("Kept.db").exists());
    assert_eq!(
        core.call(json!({"op":"open_begin"}))["error"]["code"],
        "busy"
    );
    let started = Instant::now();
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "no_vault");
    assert!(started.elapsed() < Duration::from_millis(200));
    core.ok(json!({"op":"open_cancel", "attempt":attempt}));
    until(|| contents(&downloads(&data)).is_empty().then_some(()));
    assert_eq!(core.status(), Value::Null);
    assert_eq!(core.count(), 0);

    fs::rename(&placeholder, &copy).unwrap();
    let next = core.attempt(Some(&copy));
    assert_ne!(next, attempt);
    core.wait("passphrase");
    assert_eq!(core.passphrase(attempt, PASS)["error"]["code"], "changed");
    core.ok(json!({"op":"open_cancel", "attempt":next}));
}

#[test]
fn a_vault_removed_from_the_list_keeps_its_file() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let adopted = {
        let core = Core::new(&data, &home);
        let id = core.attempt(Some(&copy));
        core.wait("passphrase");
        assert_eq!(core.passphrase(id, PASS)["ok"], true);
        PathBuf::from(
            core.ok(json!({"op":"session"}))["vault"]["path"]
                .as_str()
                .unwrap(),
        )
    };
    let dir = adopted.parent().unwrap();
    assert!(!dir.join(".staging").exists());
    // A marker left in a listed folder (a crash after an older save) goes at the next
    // start of the flow, and the vault stays.
    fs::write(dir.join(".staging"), b"").unwrap();
    {
        let core = Core::new(&data, &home);
        core.attempt(None);
        core.wait("choose");
        assert!(!dir.join(".staging").exists());
        assert!(adopted.exists());
    }
    // "Remove from List" keeps the file on disk.
    let mut registry = apassy::vaults::Registry::read(&data).unwrap().unwrap();
    let id = registry.find_path(&adopted).unwrap().id.clone();
    registry.remove(&id).unwrap();
    registry.save(&data).unwrap();

    let core = Core::new(&data, &home);
    assert_eq!(core.count(), 0);
    core.attempt(None);
    core.wait("choose");
    assert!(adopted.exists());
}

#[test]
fn open_begin_checks_the_file_and_its_folder() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let core = Core::new(&data, &home);

    // Any other file in a synced folder: the first answer says what to do.
    for name in ["Work.db", "Work.txt"] {
        let reply = core.call(json!({"op":"open_begin", "file":copy.with_file_name(name)}));
        assert_eq!(reply["error"]["code"], "synced_folder", "{reply}");
    }
    // A vault file outside a synced folder is not called synced.
    let local = root.path().join("source.db");
    let reply = core.call(json!({"op":"open_begin", "file":local}));
    assert_eq!(reply["error"]["code"], "invalid_input", "{reply}");
    assert!(
        !reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("synced folder")
    );

    // A copy beside the data folder: its folder holds Apassy's own data.
    let beside = root.path().join("Beside.apassy");
    fs::copy(&copy, &beside).unwrap();
    core.attempt(Some(&beside));
    let failed = core.wait("failed");
    assert_eq!(failed["error"]["code"], "invalid_input");
    assert!(
        failed["error"]["text"]
            .as_str()
            .unwrap()
            .contains("own data")
    );
    assert_eq!(core.count(), 0);

    // The extension in another case: folder sync links the exact name.
    let upper = copy.with_file_name("Work.APASSY");
    let reply = core.call(json!({"op":"open_begin", "file":upper}));
    assert_eq!(reply["error"]["code"], "invalid_input", "{reply}");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Rename")
    );

    // A name with a hidden character.
    let hidden = copy.with_file_name("Wo\u{202e}rk.apassy");
    fs::rename(&copy, &hidden).unwrap();
    let id = core.attempt(Some(&hidden));
    core.wait("passphrase");
    assert_eq!(core.passphrase(id, PASS)["ok"], true);
    let vaults = core.ok(json!({"op":"vaults"}));
    assert_eq!(vaults["vaults"][0]["name"], "Work", "{vaults}");
}

#[test]
fn the_session_answers_while_the_commit_stops_the_node() {
    let root = tempfile::tempdir().unwrap();
    let data = make_dir(root.path().join("data"));
    let home = make_dir(root.path().join("home"));
    let copy = folder_copy(&home, root.path());
    let core = Core::new(&data, &home);
    core.create_local("Local", OTHER);
    let id = core.attempt(Some(&copy));
    core.wait("passphrase");

    // A slow node stop: the commit waits here, outside the Host lock.
    let (entered, observed) = mpsc::channel();
    let (release, resume) = mpsc::channel::<()>();
    let resume = Arc::new(Mutex::new(resume));
    apassy::host::sync::open::test_hooks::on_node_stop(Some(Arc::new(move || {
        let _ = entered.send(());
        let _ = resume.lock().unwrap().recv_timeout(WAIT);
    })));
    std::thread::scope(|scope| {
        let adopt = scope.spawn(|| core.passphrase(id, PASS));
        observed.recv_timeout(WAIT).unwrap();
        for op in ["session", "open_status", "vaults"] {
            let start = Instant::now();
            core.ok(json!({"op":op}));
            assert!(
                start.elapsed() < Duration::from_millis(200),
                "{op} waited for the node stop"
            );
        }
        assert_eq!(core.ok(json!({"op":"session"}))["vault"]["name"], "Local");
        release.send(()).unwrap();
        assert_eq!(adopt.join().unwrap()["ok"], true);
    });
    apassy::host::sync::open::test_hooks::on_node_stop(None);
    core.wait("done");
    assert_eq!(core.ok(json!({"op":"session"}))["vault"]["name"], "Work");
}

impl fake_connect::StoreRelay for FakeRelay {
    fn url(&self) -> String {
        self.url.clone()
    }
    fn set_origin(&self, origin: &str) {
        self.set_origin(origin);
    }
    fn add_store_team(&self, team: &str, name: &str, device: &str, key: &[u8]) -> u64 {
        self.add_store_team(team, name, device, key)
    }
    fn add_store_device(&self, team: &str, name: &str, key: &[u8]) -> u64 {
        self.add_store_device(team, name, key)
    }
    fn remove_team(&self, team: &str) {
        self.remove_team(team);
    }
    fn set_team_sync_bytes(&self, team: &str, bytes: u64) {
        self.set_team_sync_bytes(team, bytes);
    }
    fn set_store_guard(&self, guard: fake_connect::StoreGuard) {
        self.set_store_guard(guard);
    }
    fn set_store_sync_verifier(&self, verifier: fake_connect::StoreSyncVerifier) {
        FakeRelay::set_store_sync_verifier(self, verifier);
    }
}

struct Cloud {
    root: tempfile::TempDir,
    relay: Arc<FakeRelay>,
    connect: FakeConnect,
    account: ConnectAccount,
    vault: apassy::broker::SharedVault,
    sync: RelaySync,
    team: String,
}

impl Cloud {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let relay = Arc::new(FakeRelay::start());
        let connect = FakeConnect::with_relay(relay.clone());
        let keys = MemoryKeyStore::new();
        let data = make_dir(root.path().join("source"));
        let path = data.join("Work.db");
        let (mut account, _) = ConnectAccount::create(
            ConnectClient::new(&connect.url).unwrap(),
            &keys,
            &account_file(&data),
            "Synthetic Account",
            "Synthetic MacBook",
        )
        .unwrap();
        connect.entitle(&account.state().account_id);
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let sync = RelaySync::new(RelayConfig::in_data_dir(
            &data,
            &path,
            &connect.url,
            "source",
        ));
        let report = sync
            .enable_on_connect(&mut vault, &mut account, "Work")
            .unwrap();
        let vault = Arc::new(Mutex::new(Some(vault)));
        Self {
            root,
            relay,
            connect,
            account,
            vault,
            sync,
            team: report.team_id,
        }
    }

    fn proof(
        &self,
        action: apassy::broker::approvals::OwnerAction,
    ) -> (apassy::broker::approvals::OwnerProof, [u8; 32]) {
        let gate = OwnerGate::new(self.vault.clone(), None);
        let proof = gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .unwrap();
        let epoch = self.vault.lock().unwrap().as_ref().unwrap().epoch();
        (proof, epoch)
    }

    fn join(&mut self, data: &Path, keys: &MemoryKeyStore, name: &str) -> ConnectAccount {
        let link = self.account.start_link().unwrap();
        let mut join = JoinRequest::start(
            ConnectClient::new(&self.connect.url).unwrap(),
            keys,
            &account_file(data),
            link.code(),
            name,
        )
        .unwrap();
        assert!(matches!(join.poll().unwrap(), JoinPoll::Waiting));
        let pending = self.account.pending_joins(&link).unwrap();
        let (proof, epoch) = self.proof(pending[0].owner_action(&self.account.state().account_id));
        self.account
            .confirm_join(&link, &pending[0], proof, &epoch)
            .unwrap();
        match join.poll().unwrap() {
            JoinPoll::Confirmed(joined) => *joined,
            _ => panic!("The synthetic join did not finish."),
        }
    }

    fn target(&mut self, registered: bool) -> (PathBuf, Arc<MemoryKeyStore>) {
        let data = make_dir(self.root.path().join("target"));
        let keys = Arc::new(MemoryKeyStore::new());
        self.join(&data, &keys, "Synthetic second Mac");
        if registered {
            self.sync
                .register_account_devices(&mut self.account)
                .unwrap();
        }
        (data, keys)
    }

    fn start(&self, data: &Path, keys: Arc<MemoryKeyStore>) -> (Core, mpsc::Receiver<Value>) {
        let home = make_dir(self.root.path().join("home"));
        let (send, receive) = mpsc::channel();
        (
            Core::connect(data, &home, keys, &self.connect.url, send),
            receive,
        )
    }

    fn append_head(&self, signer: &apassy::connect::AccountSigner, device: u64) {
        let snapshot = self.root.path().join("remote-append.apassy");
        self.vault
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .write_sync_copy(&snapshot, "Synthetic head Mac")
            .unwrap();
        let bytes = fs::read(&snapshot).unwrap();
        fs::remove_file(snapshot).unwrap();
        let last = self.relay.heads_of(&self.team).last().unwrap().clone();
        let fields = relay_api::HeadFields {
            version: last.version + 1,
            previous: last.hash(),
            snapshot_sha256: relay_api::sha256_hex(&bytes),
            size: bytes.len() as u64,
            device_id: device,
            ..relay_api::HeadFields::parse_v2(&last.text).unwrap()
        };
        let signed = signer.sign_head(fields).unwrap();
        self.relay.replace_store_from(
            &self.team,
            vec![(
                StoredHead {
                    version: last.version + 1,
                    text: signed.text,
                    signature: signed.signature,
                    device_id: device,
                },
                bytes,
            )],
        );
    }

    fn departed_head(&mut self) -> (Arc<apassy::connect::AccountSigner>, u64) {
        let data = make_dir(self.root.path().join("departed"));
        let keys = MemoryKeyStore::new();
        let member = self.join(&data, &keys, "Synthetic departed Mac");
        self.sync
            .register_account_devices(&mut self.account)
            .unwrap();
        let signer = member.signer().unwrap();
        let number = self
            .relay
            .team_devices(&self.team)
            .iter()
            .find(|(_, key)| key.as_slice() == signer.public_key())
            .unwrap()
            .0;
        self.append_head(&signer, number);
        let id = &member.state().device_id;
        let view = self.account.view().unwrap();
        let device = view
            .devices
            .iter()
            .find(|row| row.device_id == *id)
            .unwrap();
        let (proof, epoch) = self.proof(self.account.revoke_action(device));
        self.account.revoke(device, proof, &epoch).unwrap();
        (signer, number)
    }
}

#[test]
fn first_run_joins_an_account_and_opens_a_connect_vault() {
    let mut cloud = Cloud::new();
    let (data, keys) = cloud.target(true);
    let reads = keys.reads();
    let (core, _) = cloud.start(&data, keys.clone());
    let attempt = core.attempt(None);
    let list = core.wait("choose");
    assert_eq!(list["account"], "needs_key");
    assert!(list["places"].as_array().unwrap().is_empty());
    assert_eq!(
        keys.reads(),
        reads,
        "The list must not open the account key."
    );
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "no_vault");

    core.ok(json!({"op":"open_account", "attempt":attempt}));
    let list = core.wait("choose");
    assert_eq!(list["account"], "open");
    assert_eq!(keys.reads(), reads + 1);
    core.choose(attempt, &list["places"][0]);
    core.wait("passphrase");
    assert_eq!(
        core.passphrase(attempt, OTHER)["error"]["code"],
        "wrong_passphrase"
    );
    assert_eq!(core.count(), 0);
    assert_eq!(contents(&downloads(&data)).len(), 1);
    assert_eq!(core.passphrase(attempt, PASS)["ok"], true);
    core.wait("done");
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "unlocked");
    assert_eq!(core.count(), 1);
    assert_eq!(
        core.ok(json!({"op":"sync"}))["vaults"][0]["kind"],
        "connect"
    );
    assert!(contents(&downloads(&data)).is_empty());
    // The relay learns that this Mac took the copy.
    until(|| (cloud.relay.count("POST /v1/sync/receipt") > 0).then_some(()));
}

#[test]
fn a_store_without_this_device_waits() {
    let mut cloud = Cloud::new();
    let (data, keys) = cloud.target(false);
    let (core, _) = cloud.start(&data, keys);

    let (attempt, list) = core.list_account();
    let row = &list["places"][0];
    assert_eq!(row["state"], "waiting");
    let reply = core.call(json!({"op":"open_choose", "attempt":attempt, "id":row["id"]}));
    assert_eq!(reply["error"]["code"], "not_ready");
    assert_eq!(core.count(), 0);
    assert_eq!(cloud.relay.count("GET /v1/sync/snapshot"), 0);
}

#[test]
fn cancel_or_quit_during_a_connect_download_removes_the_partial_file() {
    for quit in [false, true] {
        let mut cloud = Cloud::new();
        let (data, keys) = cloud.target(true);
        let (core, _) = cloud.start(&data, keys.clone());
        let (entered, release) = cloud
            .connect
            .hold_response_body("GET /v1/sync/snapshot", WAIT);
        let (attempt, list) = core.list_account();
        core.choose(attempt, &list["places"][0]);
        entered.recv_timeout(WAIT).unwrap();

        let start = Instant::now();
        assert_eq!(core.ok(json!({"op":"session"}))["state"], "no_vault");
        assert!(start.elapsed() < Duration::from_millis(200));
        assert_eq!(contents(&downloads(&data)).len(), 1);
        if quit {
            core.ok(json!({"op":"prepare_shutdown"}));
            drop(core);
            assert!(contents(&downloads(&data)).is_empty());
        } else {
            core.ok(json!({"op":"open_cancel", "attempt":attempt}));
            until(|| contents(&downloads(&data)).is_empty().then_some(()));
            assert_eq!(core.status(), Value::Null);
            assert_eq!(core.count(), 0);
            let reads = keys.reads();
            let next = core.attempt(None);
            assert_eq!(core.wait("choose")["account"], "needs_key");
            core.ok(json!({"op":"open_account", "attempt":next}));
            assert_eq!(core.wait("choose")["account"], "open");
            assert_eq!(keys.reads(), reads + 1);
        }
        let _ = release.send(());
    }
}

#[test]
fn a_lock_cancels_a_stalled_connect_response_body() {
    let mut cloud = Cloud::new();
    let (data, keys) = cloud.target(true);
    let (core, _) = cloud.start(&data, keys);
    let (entered, release) = cloud
        .connect
        .hold_response_body("GET /v1/sync/snapshot", WAIT);
    let (attempt, list) = core.list_account();
    core.choose(attempt, &list["places"][0]);
    entered.recv_timeout(WAIT).unwrap();
    let read = Instant::now();
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "no_vault");
    assert!(read.elapsed() < Duration::from_millis(200));
    assert_eq!(contents(&downloads(&data)).len(), 1);
    let locked = Instant::now();
    core.ok(json!({"op":"lock"}));
    until(|| (core.status().is_null() && contents(&downloads(&data)).is_empty()).then_some(()));
    assert!(locked.elapsed() < Duration::from_secs(1));
    assert_eq!(core.count(), 0);
    let _ = release.send(());
}

#[test]
fn unlocking_the_selected_vault_ends_the_start_attempt() {
    let mut cloud = Cloud::new();
    let (data, keys) = cloud.target(true);
    let (core, _) = cloud.start(&data, keys);
    let old = core.create_local("Local", OTHER);
    core.ok(json!({"op":"lock"}));
    let (attempt, list) = core.list_account();
    core.choose(attempt, &list["places"][0]);
    core.wait("passphrase");
    assert_eq!(contents(&downloads(&data)).len(), 1);

    core.ok(json!({"op":"unlock", "passphrase":OTHER}));
    until(|| core.status().is_null().then_some(()));
    until(|| contents(&downloads(&data)).is_empty().then_some(()));
    assert_eq!(core.passphrase(attempt, PASS)["error"]["code"], "changed");
    assert_eq!(
        core.ok(json!({"op":"session"}))["vault"]["path"],
        json!(old)
    );
    assert_eq!(core.count(), 1);
}

fn owner_check(core: &Core, attempt: u64, checks: &mpsc::Receiver<Value>) -> Value {
    core.ok(json!({"op":"open_confirm","attempt":attempt}));
    let check = checks.recv_timeout(WAIT).unwrap();
    assert_eq!(check["subject"], "open");
    assert_eq!(check["attempt"], attempt);
    assert_eq!(check["method"], "touch_id");
    assert_eq!(check["fresh"], true);
    check
}

#[test]
fn a_departed_copy_needs_a_fresh_check_and_the_start_check_refuses_a_passphrase() {
    let mut cloud = Cloud::new();
    let (signer, number) = cloud.departed_head();
    let (data, keys) = cloud.target(true);
    let (core, checks) = cloud.start(&data, keys);
    let (attempt, list) = core.list_account();
    core.choose(attempt, &list["places"][0]);
    core.wait("confirm");
    assert_eq!(cloud.relay.count("GET /v1/sync/snapshot"), 0);

    let check = owner_check(&core, attempt, &checks);
    // No vault: the panel has no passphrase field and no passphrase fallback.
    assert_eq!(check["allow_passphrase"], false);
    let reply = core.call(
        json!({"op":"owner_check_finish","check_id":check["check_id"],
        "outcome":"passphrase", "passphrase":PASS}),
    );
    assert_eq!(reply["error"]["code"], "not_found");
    let reply = core.call(
        json!({"op":"owner_check_finish","check_id":check["check_id"], "outcome":"use_passphrase"}),
    );
    assert_eq!(reply["error"]["code"], "not_found");
    core.ok(json!({"op":"owner_check_finish","check_id":check["check_id"], "outcome":"cancelled"}));
    until(|| (core.status()["error"]["code"] == "cancelled").then_some(()));
    assert_eq!(cloud.relay.count("GET /v1/sync/snapshot"), 0);
    assert_eq!(core.count(), 0);

    let check = owner_check(&core, attempt, &checks);
    cloud.append_head(&signer, number);
    core.ok(json!({"op":"owner_check_finish","check_id":check["check_id"], "outcome":"passed"}));
    assert_eq!(core.wait("failed")["error"]["code"], "changed");
    assert_eq!(cloud.relay.count("GET /v1/sync/snapshot"), 0);
    assert_eq!(core.count(), 0);

    let (attempt, list) = core.list_account();
    core.choose(attempt, &list["places"][0]);
    core.wait("confirm");
    let check = owner_check(&core, attempt, &checks);
    core.ok(json!({"op":"owner_check_finish","check_id":check["check_id"], "outcome":"passed"}));
    core.wait("passphrase");
    assert_eq!(core.passphrase(attempt, PASS)["ok"], true);
    assert_eq!(core.count(), 1);
}

#[test]
fn a_copy_without_earlier_history_needs_a_fresh_check() {
    let mut cloud = Cloud::new();
    let stranger = apassy::connect::AccountSigner::open_or_create(&MemoryKeyStore::new()).unwrap();
    let number =
        cloud
            .relay
            .add_store_device(&cloud.team, "Synthetic stranger", stranger.public_key());
    cloud.append_head(&stranger, number);
    let signer = cloud.account.signer().unwrap();
    let number = cloud
        .relay
        .team_devices(&cloud.team)
        .iter()
        .find(|(_, key)| key.as_slice() == signer.public_key())
        .unwrap()
        .0;
    cloud.append_head(&signer, number);

    let (data, keys) = cloud.target(true);
    let (core, checks) = cloud.start(&data, keys);
    let (attempt, list) = core.list_account();
    core.choose(attempt, &list["places"][0]);
    let status = core.wait("confirm");
    assert!(status["text"].as_str().unwrap().contains("earlier history"));
    assert_eq!(cloud.relay.count("GET /v1/sync/snapshot"), 0);

    let check = owner_check(&core, attempt, &checks);
    core.ok(json!({"op":"owner_check_finish","check_id":check["check_id"], "outcome":"passed"}));
    core.wait("passphrase");
    assert_eq!(core.passphrase(attempt, PASS)["ok"], true);
    assert_eq!(core.count(), 1);
}
