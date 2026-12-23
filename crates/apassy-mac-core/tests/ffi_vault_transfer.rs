#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use apassy::contracts::CredentialKind;
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

const PERSONAL: &str = "synthetic personal passphrase";
const WORK: &str = "synthetic work passphrase";
const SECRET: &str = "synthetic-token-transfer-4419";
const WAIT: Duration = Duration::from_secs(10);

unsafe extern "C" fn on_event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Core owns the sender until apassy_mac_free returns.
    let send = unsafe { &*context.cast::<Sender<String>>() };
    // SAFETY: the core supplies a NUL-terminated string for this callback.
    let text = unsafe { CStr::from_ptr(event) };
    let _ = send.send(text.to_string_lossy().into_owned());
}

struct Core {
    raw: *mut ApassyMac,
    checks: Receiver<String>,
    _send: Box<Sender<String>>,
}

impl Core {
    fn new(dir: &Path) -> Self {
        let config = CString::new(
            json!({"data_dir":dir, "start_broker":false, "log_decisions":false}).to_string(),
        )
        .unwrap();
        let (send, checks) = mpsc::channel();
        let mut send = Box::new(send);
        // SAFETY: config is live, and Core keeps the sender through free.
        let raw = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                None,
                Some(on_event),
                ptr::from_mut(&mut *send).cast(),
            )
        };
        assert!(!raw.is_null());
        Self {
            raw,
            checks,
            _send: send,
        }
    }

    fn call(&self, request: Value) -> Value {
        let input = CString::new(request.to_string()).unwrap();
        // SAFETY: the handle and the input are live. The returned string is freed once.
        let text = unsafe {
            let reply = apassy_mac_call(self.raw, input.as_ptr());
            assert!(!reply.is_null());
            let text = CStr::from_ptr(reply).to_str().unwrap().to_owned();
            apassy_mac_free_string(reply);
            text
        };
        assert!(!text.contains(SECRET), "a reply has a secret");
        serde_json::from_str(&text).unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn place(&self, name: &str) -> Value {
        let status = self.ok(json!({"op":"multi_vault_status"}));
        let vault = status["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vault| vault["name"] == name)
            .unwrap();
        json!({"vault":vault["id"], "unlock_id":vault["unlock_id"]})
    }

    fn titles(&self, name: &str) -> Vec<String> {
        let list = self.ok(json!({
            "op":"multi_vault_items", "query":"", "vault":self.place(name)["vault"]
        }));
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Wait until the attempt leaves the states in which a worker runs.
    fn settled(&self, attempt: &Value) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let view = self.ok(json!({
                "op":"multi_vault_transfer_attempt", "attempt":attempt["attempt"]
            }));
            if ["ready", "done", "failed"].contains(&view["state"].as_str().unwrap()) {
                return view;
            }
            assert!(Instant::now() < deadline, "{view}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn prepare(&self, from: &str, to: &str, item: &Value) -> Value {
        let started = self.ok(json!({
            "op":"multi_vault_transfer_prepare", "source":self.place(from),
            "destination":self.place(to), "item":item["id"], "revision":item["revision"],
            "folder":null
        }));
        self.settled(&started)
    }

    fn confirm(&self, ready: &Value) -> Value {
        self.ok(json!({
            "op":"multi_vault_transfer_confirm", "attempt":ready["attempt"],
            "digest":ready["preview"]["digest"]
        }))
    }

    fn check(&self) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let text = self
                .checks
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("expected an owner check");
            let event: Value = serde_json::from_str(&text).unwrap();
            if event["type"] == "check" {
                return event;
            }
        }
    }

    fn finish(&self, check: &Value, outcome: &str) {
        self.ok(json!({
            "op":"owner_check_finish", "check_id":check["check_id"], "outcome":outcome
        }));
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and all calls returned.
        unsafe { apassy_mac_free(self.raw) };
    }
}

struct Fixture {
    /// Dropped before the directory.
    core: Core,
    /// The credential "Mail" of the active vault "Personal".
    item: Value,
    _dir: tempfile::TempDir,
}

/// "Personal" is active, and "Work" is unlocked beside it.
fn fixture() -> Fixture {
    fixture_with(None)
}

/// `sync` is the sync setting of "Work" in the vault list.
fn fixture_with(sync: Option<Value>) -> Fixture {
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap();
    let core = Core::new(dir.path());
    let create = |name: &str, passphrase: &str| {
        let session = core.ok(json!({
            "op":"vault_create", "name":name, "passphrase":passphrase, "touch_id":false
        }));
        PathBuf::from(session["vault"]["path"].as_str().unwrap())
    };
    let personal = create("Personal", PERSONAL);
    create("Work", WORK);
    // The core holds the file locks. Release them before the test API adds the item.
    drop(core);
    let mut vault = Vault::open(&personal).unwrap();
    vault.unlock(PERSONAL).unwrap();
    vault
        .add(ItemDraft {
            title: "Mail".into(),
            kind: CredentialKind::Login,
            notes: String::new(),
            tags: vec![],
            fields: vec![
                Field {
                    name: "username".into(),
                    value: SecretValue::new("synthetic-user".into()),
                    secret: false,
                },
                Field {
                    name: "password".into(),
                    value: SecretValue::new(SECRET.into()),
                    secret: true,
                },
            ],
        })
        .unwrap();
    drop(vault);
    if let Some(sync) = sync {
        let path = dir.path().join("vaults.json");
        let mut list: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let work = list["vaults"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|vault| vault["name"] == "Work")
            .unwrap();
        work["sync"] = sync;
        std::fs::write(&path, list.to_string()).unwrap();
    }

    let core = Core::new(dir.path());
    core.ok(json!({"op":"vault_open", "path":personal}));
    core.ok(json!({"op":"unlock", "passphrase":PERSONAL}));
    let work = core.place("Work")["vault"].clone();
    core.ok(json!({"op":"multi_vault_unlock", "vault":work, "passphrase":WORK}));
    let item = core.ok(json!({"op":"multi_vault_items", "query":"Mail"}))["items"][0].clone();
    Fixture {
        core,
        item,
        _dir: dir,
    }
}

fn assert_nothing_moved(core: &Core) {
    assert_eq!(core.titles("Personal"), ["Mail"]);
    assert!(core.titles("Work").is_empty());
}

#[test]
fn a_transfer_moves_after_the_owner_check_for_its_plan() {
    let Fixture { core, item, _dir } = fixture();
    let ready = core.prepare("Personal", "Work", &item);
    assert_eq!(ready["state"], "ready", "{ready}");
    assert_eq!(ready["preview"]["title"], "Mail");
    assert_nothing_moved(&core);

    assert_eq!(core.confirm(&ready)["state"], "checking");
    let check = core.check();
    assert_eq!(check["subject"], "transfer");
    assert_eq!(check["attempt"], ready["attempt"]);
    assert_eq!(check["item"], Value::Null);
    assert_eq!(check["title"], "Move a credential to another vault");
    let reason = check["reason"].as_str().unwrap();
    assert!(reason.contains("Mail") && reason.contains("Personal") && reason.contains("Work"));
    assert_nothing_moved(&core);

    core.finish(&check, "passed");
    let done = core.settled(&ready);
    assert_eq!(done["state"], "done", "{done}");
    assert_eq!(done["outcome"]["state"], "moved");
    // Neither vault syncs, so nothing waits.
    assert_eq!(done["sync"], Value::Null);
    assert_eq!(
        core.ok(json!({"op":"multi_vault_transfer_sync"})),
        json!({"waiting":[]})
    );
    assert!(core.titles("Personal").is_empty());
    assert_eq!(core.titles("Work"), ["Mail"]);
    // The plan is used up: a second confirm starts no check.
    assert_eq!(core.confirm(&ready)["state"], "done");
    assert!(
        core.checks
            .recv_timeout(Duration::from_millis(200))
            .is_err()
    );

    let pending = core.ok(json!({
        "op":"multi_vault_transfer_pending", "source":core.place("Personal"),
        "destination":core.place("Work")
    }));
    assert_eq!(pending, json!({"pending":[], "failure":null}));

    // Back from the additional vault to the active one.
    let moved = core.ok(json!({"op":"multi_vault_items", "query":"Mail"}))["items"][0].clone();
    let ready = core.prepare("Work", "Personal", &moved);
    assert_eq!(ready["state"], "ready", "{ready}");
    core.confirm(&ready);
    core.finish(&core.check(), "passed");
    assert_eq!(core.settled(&ready)["state"], "done");
    assert_nothing_moved(&core);
}

#[test]
fn another_digest_uses_the_plan_up_without_a_check() {
    let Fixture { core, item, _dir } = fixture();
    let ready = core.prepare("Personal", "Work", &item);
    let mut other = ready.clone();
    other["preview"]["digest"] = json!("0".repeat(64));
    let refused = core.confirm(&other);
    assert_eq!(refused["state"], "failed");
    assert_eq!(refused["failure"]["code"], "changed");
    assert_eq!(core.confirm(&ready)["state"], "failed");
    assert!(
        core.checks
            .recv_timeout(Duration::from_millis(200))
            .is_err()
    );
    assert_nothing_moved(&core);
}

#[test]
fn a_refused_or_cancelled_check_moves_nothing() {
    let Fixture { core, item, _dir } = fixture();
    let ready = core.prepare("Personal", "Work", &item);
    core.confirm(&ready);
    core.finish(&core.check(), "cancelled");
    let failed = core.settled(&ready);
    assert_eq!(failed["error"]["code"], "cancelled", "{failed}");

    let ready = core.prepare("Personal", "Work", &item);
    core.confirm(&ready);
    let check = core.check();
    // One transfer at a time.
    let busy = core.call(json!({
        "op":"multi_vault_transfer_prepare", "source":core.place("Personal"),
        "destination":core.place("Work"), "item":item["id"], "revision":item["revision"],
        "folder":null
    }));
    assert_eq!(busy["error"]["code"], "busy");
    let stopped = core.ok(json!({
        "op":"multi_vault_transfer_cancel", "attempt":ready["attempt"]
    }));
    assert_eq!(stopped["error"]["code"], "cancelled");
    // A pass that comes after the cancel gives nothing.
    core.call(json!({
        "op":"owner_check_finish", "check_id":check["check_id"], "outcome":"passed"
    }));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(core.settled(&ready)["error"]["code"], "cancelled");
    assert_nothing_moved(&core);
}

#[test]
fn the_lock_of_either_vault_ends_the_attempt() {
    let Fixture { core, item, _dir } = fixture();
    let ready = core.prepare("Personal", "Work", &item);
    core.confirm(&ready);
    let check = core.check();
    let work = core.place("Work")["vault"].clone();
    core.ok(json!({"op":"multi_vault_lock", "vault":work}));
    core.call(json!({
        "op":"owner_check_finish", "check_id":check["check_id"], "outcome":"passed"
    }));
    let failed = core.settled(&ready);
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(failed["failure"]["code"], "locked");
    assert_eq!(failed["failure"]["side"], "destination");

    // A new unlock does not bring an old preview back.
    core.ok(json!({"op":"multi_vault_unlock", "vault":work, "passphrase":WORK}));
    let ready = core.prepare("Personal", "Work", &item);
    core.ok(json!({"op":"multi_vault_lock", "vault":work}));
    core.ok(json!({"op":"multi_vault_unlock", "vault":work, "passphrase":WORK}));
    core.confirm(&ready);
    assert_eq!(core.settled(&ready)["state"], "failed");
    assert_nothing_moved(&core);
}

#[test]
fn stale_input_gets_no_preview() {
    let Fixture { core, item, _dir } = fixture();
    let mut stale = item.clone();
    stale["revision"] = json!(item["revision"].as_u64().unwrap() + 1);
    let failed = core.prepare("Personal", "Work", &stale);
    assert_eq!(failed["failure"]["code"], "changed", "{failed}");
    let failed = core.prepare("Personal", "Personal", &item);
    assert_eq!(failed["failure"]["code"], "same_vault");
}

#[test]
fn a_vault_whose_devices_nobody_can_name_gets_no_preview() {
    let folder = tempfile::tempdir_in("/private/tmp").unwrap();
    for sync in [
        // A device can read the synced folder and never write to it.
        json!({"state":"work", "folder":folder.path(), "file":"Work.apassy"}),
        // A relay without accounts.
        json!({"state":"work", "folder":"", "file":"", "relay":{
            "url":"http://127.0.0.1:9", "team_id":"t_7k2m5q4x3c", "device_id":1
        }}),
    ] {
        let Fixture { core, item, _dir } = fixture_with(Some(sync));
        for (from, to, side) in [
            ("Personal", "Work", "destination"),
            ("Work", "Personal", "source"),
        ] {
            let failed = core.prepare(from, to, &item);
            assert_eq!(failed["state"], "failed", "{failed}");
            assert_eq!(failed["failure"]["code"], "audience");
            assert_eq!(failed["failure"]["side"], side);
            assert_eq!(failed["preview"], Value::Null);
        }
        assert_nothing_moved(&core);
    }
}
