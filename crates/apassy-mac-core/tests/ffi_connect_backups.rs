#![cfg(all(target_os = "macos", debug_assertions))]

//! The backup history and the restore of a version through the C interface, against the
//! in-process fake Connect. Synthetic values only.

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore, account_file};
use apassy::contracts::CredentialKind;
use apassy::host::owner_prompt::OwnerPromptEvent;
use apassy::sync as relay_api;
use apassy::sync::{DeviceKey, HeadFields, NO_PREVIOUS, SignedHead, sha256_hex};
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string};
use serde_json::{Value, json};

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;

use fake_connect::FakeConnect;
use fake_connect::backups::FakeBackup;

const PASS: &str = "Synthetic open vault pass";
const BACKUP_PASS: &str = "Synthetic backup vault pass";
const WRONG_PASS: &str = "Synthetic wrong vault pass";
const SECRET: &str = "SYNTH-ffi-backup-0001";
const TEAM: &str = "t_7k2m5q4x3c";
const FIRST: &str = "bak_aaaaaaaaaa";
const SECOND: &str = "bak_bbbbbbbbbb";
const WAIT: Duration = Duration::from_secs(12);

struct Fixture {
    core: Core,
    connect: FakeConnect,
    dir: tempfile::TempDir,
    vault_id: String,
}

/// An unlocked app with an account that has two versions of a vault that is not on this
/// Mac.
fn fixture() -> Fixture {
    let connect = FakeConnect::start();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryKeyStore::new());
    let (account, _) = ConnectAccount::create(
        ConnectClient::new(&connect.url).unwrap(),
        store.as_ref(),
        &account_file(dir.path()),
        "Synthetic Account",
        "Synthetic Mac",
    )
    .unwrap();
    let account_id = account.state().account_id.clone();
    drop(account);

    let source = tempfile::tempdir().unwrap();
    let mut vault = Vault::create(&source.path().join("source.db"), BACKUP_PASS).unwrap();
    vault.unlock(BACKUP_PASS).unwrap();
    vault
        .add(ItemDraft {
            title: "Synthetic".into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new(SECRET.into()),
                secret: true,
            }],
        })
        .unwrap();
    let vault_id = vault.sync_identity().unwrap().vault_id;
    let key = DeviceKey::generate().unwrap();
    for (version, id) in [(1, FIRST), (2, SECOND)] {
        connect.add_backup(
            &account_id,
            backup_of(&mut vault, source.path(), &key, id, version),
        );
    }
    drop(vault);

    let core = Core::open(dir.path(), store, &connect);
    core.ok(json!({"op":"vault_create","name":"Work","passphrase":PASS,"touch_id":false}));
    core.until("account", |account| account["state"] == "open");
    Fixture {
        core,
        connect,
        dir,
        vault_id,
    }
}

fn backup_of(vault: &mut Vault, dir: &Path, key: &DeviceKey, id: &str, version: u64) -> FakeBackup {
    let path = dir.join(format!("push-{version}.db"));
    vault.write_sync_copy(&path, "Old Mac").unwrap();
    let bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let fields = HeadFields {
        vault_id: vault.sync_identity().unwrap().vault_id,
        version,
        snapshot_sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
        previous: NO_PREVIOUS.to_owned(),
        team_id: TEAM.to_owned(),
        device_id: 1,
        time: 1_790_000_000 + version,
    };
    let head = SignedHead::sign(fields.clone(), key).unwrap();
    FakeBackup {
        backup_id: id.to_owned(),
        vault_id: fields.vault_id,
        name: "Personal".to_owned(),
        team_id: TEAM.to_owned(),
        version,
        size: fields.size,
        snapshot_sha256: fields.snapshot_sha256,
        pushed_at: 1_790_000_100 + version,
        head: head.head_b64u(),
        signature: head.signature_b64u(),
        signer_key: key.public_key_b64u(),
        signer_device: Some("dev_m2k7q3x4ab".to_owned()),
        signer_account: None,
        bytes,
        served_head: None,
    }
}

struct Core {
    handle: *mut ApassyMac,
    events: Arc<Mutex<Vec<String>>>,
    replies: RefCell<Vec<String>>,
}

impl Core {
    fn open(dir: &Path, store: Arc<MemoryKeyStore>, connect: &FakeConnect) -> Self {
        let config = json!({
            "data_dir": dir, "start_broker": false, "log_decisions": false, "updates": false
        });
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&events);
        let handle = ApassyMac::with_test_connect(
            &config.to_string(),
            store,
            connect.url.clone(),
            move |topics| log.lock().unwrap().push(topics.join(",")),
            None::<fn(OwnerPromptEvent<'_>)>,
        )
        .unwrap();
        Self {
            handle: Box::into_raw(handle),
            events,
            replies: RefCell::new(Vec::new()),
        }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: The core and the input live through the call.
        let reply = unsafe { apassy_mac_call(self.handle, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The reply lives until the call to apassy_mac_free_string.
        let text = unsafe { CStr::from_ptr(reply) }
            .to_str()
            .unwrap()
            .to_owned();
        // SAFETY: Nothing reads the reply after this.
        unsafe { apassy_mac_free_string(reply) };
        let parsed = serde_json::from_str(&text).unwrap();
        self.replies.borrow_mut().push(text);
        parsed
    }

    fn ok(&self, request: Value) -> Value {
        let op = request["op"].clone();
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{op}: {}", reply["error"]["code"]);
        reply["result"].clone()
    }

    fn until(&self, op: &str, predicate: impl Fn(&Value) -> bool) -> Value {
        let start = Instant::now();
        loop {
            let value = self.ok(json!({ "op": op }));
            if predicate(&value) {
                return value;
            }
            assert!(start.elapsed() < WAIT, "{op} timed out with {value}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn start(&self, request: Value) -> u64 {
        self.ok(request)["attempt"].as_u64().unwrap()
    }

    fn loaded(&self, attempt: u64) -> Value {
        self.until("backups", |value| {
            value["load"]["attempt"] == attempt && value["load"]["step"] != "working"
        })["load"]
            .clone()
    }

    fn restore(&self, attempt: u64, step: &str) -> Value {
        self.until("backups", |value| {
            value["restore"]["attempt"] == attempt && value["restore"]["step"] == step
        })["restore"]
            .clone()
    }

    fn vaults(&self) -> Vec<Value> {
        self.ok(json!({"op":"vaults"}))["vaults"]
            .as_array()
            .unwrap()
            .clone()
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: Core owns the only handle. Its callbacks live through free.
        unsafe { apassy_mac_free(self.handle) };
    }
}

impl Fixture {
    /// Download `backup` and wait for the passphrase step.
    fn download(&self, backup: &str) -> u64 {
        let attempt = self.begin(backup);
        self.core.restore(attempt, "passphrase");
        attempt
    }

    fn begin(&self, backup: &str) -> u64 {
        self.core
            .start(json!({"op":"backup_restore","vault_id":self.vault_id,"backup_id":backup}))
    }

    fn open(&self, attempt: u64, passphrase: &str) {
        self.core
            .ok(json!({"op":"backup_open","attempt":attempt,"passphrase":passphrase}));
    }

    fn work(&self) -> PathBuf {
        self.dir.path().join("connect").join("restore")
    }

    /// The copies in the work folder go when the last step that uses them ends.
    fn wait_for_no_copies(&self) {
        let start = Instant::now();
        while fs::read_dir(self.work()).is_ok_and(|entries| entries.count() > 0) {
            assert!(start.elapsed() < WAIT, "a copy stays in the work folder");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn vault_files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.path().join("vaults"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".db"))
            .collect();
        names.sort();
        names
    }
}

#[test]
fn a_version_becomes_a_new_locked_vault_without_sync() {
    let f = fixture();
    let core = &f.core;
    let registry = f.dir.path().join("vaults.json");
    let work_entry = |registry: &Path| -> Value {
        let list: Value = serde_json::from_str(&fs::read_to_string(registry).unwrap()).unwrap();
        list["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == "Work")
            .unwrap()
            .clone()
    };
    let before = work_entry(&registry);

    let load = core.loaded(core.start(json!({"op":"backup_vaults"})));
    assert_eq!(load["vaults"][0]["vault_id"], f.vault_id.as_str());
    assert_eq!(load["vaults"][0]["versions"], 2);
    let load = core.loaded(core.start(json!({"op":"backup_versions","vault_id":f.vault_id})));
    let versions = load["history"]["versions"].as_array().unwrap();
    assert_eq!(versions[0]["backup_id"], SECOND, "newest first");
    assert_eq!(versions[1]["pushed_at"], 1_790_000_101_u64);
    assert_eq!(load["history"]["refused"], 0);
    // The app gets nothing that it could show as a verified signer.
    assert!(!load.to_string().contains("signer") && !load.to_string().contains("dev_"));

    let attempt = f.download(FIRST);
    f.open(attempt, WRONG_PASS);
    let again = core.until("backups", |value| {
        value["restore"]["error"]["code"] == "wrong_passphrase"
    });
    assert_eq!(again["restore"]["step"], "passphrase");
    let downloads = format!("GET /v1/account/backups/{}/", f.vault_id);
    assert_eq!(f.connect.count(&downloads), 1);
    f.open(attempt, BACKUP_PASS);
    let done = core.restore(attempt, "done");
    assert_eq!(f.connect.count(&downloads), 1, "no second download");
    assert_eq!(done["restored"]["name"], "Personal (restored)");
    f.wait_for_no_copies();

    // The open vault and its entry are as they were.
    let session = core.ok(json!({"op":"session"}));
    assert_eq!(session["state"], "unlocked");
    assert_eq!(session["vault"]["name"], "Work");
    assert_eq!(work_entry(&registry), before);
    let list: Value = serde_json::from_str(&fs::read_to_string(&registry).unwrap()).unwrap();
    let entry = list["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == done["restored"]["id"])
        .unwrap();
    assert!(entry.get("sync").is_none_or(Value::is_null));
    assert_ne!(list["last_used"], done["restored"]["id"]);
    assert_eq!(f.connect.count("POST /v1/account/vaults"), 0);

    // The new vault opens with the passphrase of the version.
    core.ok(json!({"op":"vault_open","path":entry["path"]}));
    core.ok(json!({"op":"unlock","passphrase":BACKUP_PASS}));
    let items = core.ok(json!({"op":"items","query":"","kind":null}));
    assert!(items.to_string().contains("Synthetic"));

    for text in core
        .replies
        .borrow()
        .iter()
        .chain(core.events.lock().unwrap().iter())
    {
        for secret in [PASS, BACKUP_PASS, WRONG_PASS, SECRET] {
            assert!(!text.contains(secret), "a reply or an event has a secret");
        }
    }
}

#[test]
fn a_lock_and_a_cancel_end_the_restore_and_remove_the_copy() {
    let f = fixture();
    let core = &f.core;
    let attempt = f.download(SECOND);
    assert_eq!(
        core.call(json!({"op":"backup_restore","vault_id":f.vault_id,"backup_id":FIRST}))["error"]
            ["code"],
        "busy"
    );
    core.ok(json!({"op":"lock"}));
    let locked = core.ok(json!({"op":"backups"}));
    assert_eq!(locked["state"], "locked");
    assert!(locked["restore"].is_null() && locked["load"].is_null());
    f.wait_for_no_copies();
    assert_eq!(
        core.call(json!({"op":"backup_vaults"}))["error"]["code"],
        "locked"
    );
    core.ok(json!({"op":"unlock","passphrase":PASS}));
    core.until("account", |account| account["state"] == "open");
    // An attempt of the earlier unlock takes no passphrase.
    assert_eq!(
        core.call(json!({"op":"backup_open","attempt":attempt,"passphrase":BACKUP_PASS}))["error"]
            ["code"],
        "not_found"
    );

    let attempt = f.download(SECOND);
    let cancelled = core.ok(json!({"op":"backup_cancel","attempt":attempt}));
    assert!(cancelled["restored"].is_null());
    f.wait_for_no_copies();
    assert_eq!(core.vaults().len(), 1);
}

#[test]
fn a_cancel_stops_a_download_that_runs_and_its_late_result_changes_nothing() {
    let f = fixture();
    let core = &f.core;
    let route = format!("GET /v1/account/backups/{}/{SECOND}", f.vault_id);
    f.connect
        .slow_next_answers(&route, 1, Duration::from_secs(2));
    let attempt = f.begin(SECOND);
    let start = Instant::now();
    while f.connect.count(&route) == 0 {
        assert!(start.elapsed() < WAIT, "the download did not start");
        thread::sleep(Duration::from_millis(10));
    }
    core.ok(json!({"op":"backup_cancel","attempt":attempt}));
    f.wait_for_no_copies();
    // Another version can start at once.
    let next = f.download(FIRST);
    assert_ne!(next, attempt);
    // A cancel while the copy opens: no vault appears.
    f.open(next, BACKUP_PASS);
    let cancelled = core.ok(json!({"op":"backup_cancel","attempt":next}));
    f.wait_for_no_copies();
    // The answer says whether the cancel came too late.
    let expected = if cancelled["restored"].is_null() {
        1
    } else {
        2
    };
    assert_eq!(core.vaults().len(), expected);
    assert_eq!(f.vault_files().len(), expected);
}

#[test]
fn a_sign_out_ends_the_restore() {
    let f = fixture();
    let attempt = f.download(SECOND);
    fs::remove_file(account_file(f.dir.path())).unwrap();
    // Another unlock without the account: the attempt of the old session is gone.
    f.core.ok(json!({"op":"lock"}));
    f.core.ok(json!({"op":"unlock","passphrase":PASS}));
    let state = f.core.ok(json!({"op":"backups"}));
    assert_eq!(state["state"], "signed_out");
    assert!(state["restore"].is_null());
    f.wait_for_no_copies();
    let refused = f
        .core
        .call(json!({"op":"backup_open","attempt":attempt,"passphrase":BACKUP_PASS}));
    assert_eq!(refused["error"]["code"], "signed_out");
}

#[test]
fn a_vault_list_that_cannot_be_saved_takes_the_new_vault_back() {
    let f = fixture();
    let core = &f.core;
    let attempt = f.download(SECOND);
    // The folder of the vaults and the work folder stay writable; the list does not.
    fs::set_permissions(f.dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    f.open(attempt, BACKUP_PASS);
    let failed = core.until("backups", |value| {
        value["restore"]["step"] != "opening" && !value["restore"]["error"].is_null()
    });
    fs::set_permissions(f.dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(failed["restore"]["error"]["code"], "io");
    assert_eq!(failed["restore"]["step"], "passphrase");
    assert_eq!(f.vault_files().len(), 1, "the new file is gone again");
    assert_eq!(core.vaults().len(), 1);

    // The copy is still good.
    f.open(attempt, BACKUP_PASS);
    core.restore(attempt, "done");
    assert_eq!(core.vaults().len(), 2);
}

#[test]
fn refusals_of_connect_have_their_own_codes() {
    let f = fixture();
    let core = &f.core;
    f.connect.change_backup(SECOND, |backup| backup.size += 1);
    let load = core.loaded(core.start(json!({"op":"backup_versions","vault_id":f.vault_id})));
    assert_eq!(load["history"]["refused"], 1);
    assert_eq!(load["history"]["versions"].as_array().unwrap().len(), 1);
    let damaged = f.begin(SECOND);
    assert_eq!(core.restore(damaged, "failed")["error"]["code"], "damaged");

    f.connect
        .answer_route_error("GET /v1/account/backups", 403, "plan_required");
    let load = core.loaded(core.start(json!({"op":"backup_vaults"})));
    assert_eq!(load["error"]["code"], "plan_required");
    f.connect.clear_route_errors();

    f.connect.without_backups();
    let load = core.loaded(core.start(json!({"op":"backup_vaults"})));
    assert_eq!(load["step"], "failed");
    assert_eq!(load["error"]["code"], "not_supported");
}

#[test]
fn a_start_removes_the_copy_that_a_crash_left() {
    let connect = FakeConnect::start();
    let dir = tempfile::tempdir().unwrap();
    let left = dir.path().join("connect/restore/left");
    fs::create_dir_all(&left).unwrap();
    fs::write(left.join("copy.db"), b"synthetic").unwrap();
    let _core = Core::open(dir.path(), Arc::new(MemoryKeyStore::new()), &connect);
    assert!(!left.exists());
}
