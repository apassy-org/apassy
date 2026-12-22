#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::ptr;

use apassy::contracts::CredentialKind;
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

const PERSONAL: &str = "synthetic personal passphrase";
const WORK: &str = "synthetic work passphrase";
const SECRET: &str = "synthetic-token-multi-vault-7731";

struct Core(*mut ApassyMac);

impl Core {
    fn new(dir: &Path) -> Self {
        let config = CString::new(
            json!({"data_dir":dir, "start_broker":false, "log_decisions":false}).to_string(),
        )
        .unwrap();
        // SAFETY: config is live and no callbacks are registered.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        assert!(!core.is_null());
        Self(core)
    }

    fn raw(&self, request: &Value) -> String {
        let input = CString::new(request.to_string()).unwrap();
        // SAFETY: the handle and the input are live. The returned string is freed once.
        unsafe {
            let reply = apassy_mac_call(self.0, input.as_ptr());
            assert!(!reply.is_null());
            let text = CStr::from_ptr(reply).to_str().unwrap().to_owned();
            apassy_mac_free_string(reply);
            text
        }
    }

    fn call(&self, request: Value) -> Value {
        serde_json::from_str(&self.raw(&request)).unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn error(&self, request: Value) -> String {
        let reply = self.call(request);
        assert_eq!(reply["ok"], false, "{reply}");
        reply["error"]["code"].as_str().unwrap().to_owned()
    }

    fn vault(&self, name: &str) -> Value {
        self.ok(json!({"op":"multi_vault_status"}))["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vault| vault["name"] == name)
            .unwrap()
            .clone()
    }

    fn unlock_work(&self) -> Value {
        self.ok(json!({
            "op":"multi_vault_unlock", "vault":self.vault("Work")["id"], "passphrase":WORK
        }))
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and all calls returned.
        unsafe { apassy_mac_free(self.0) };
    }
}

struct Fixture {
    core: Core,
    work: PathBuf,
    personal_folder: String,
    work_folder: String,
    _dir: tempfile::TempDir,
}

/// Two vaults with the same item ID and the same item name. "Personal" is active and unlocked.
fn fixture() -> Fixture {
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
    let work = create("Work", WORK);
    // The core holds the file locks. Release them before the test API adds the items.
    drop(core);
    let personal_folder = seed(&personal, PERSONAL, "personal@example.test");
    let work_folder = seed(&work, WORK, "work@example.test");

    let core = Core::new(dir.path());
    core.ok(json!({"op":"vault_open", "path":personal}));
    core.ok(json!({"op":"unlock", "passphrase":PERSONAL}));
    Fixture {
        core,
        work,
        personal_folder,
        work_folder,
        _dir: dir,
    }
}

fn seed(path: &Path, passphrase: &str, username: &str) -> String {
    let mut vault = Vault::open(path).unwrap();
    vault.unlock(passphrase).unwrap();
    let folder = vault.create_folder(None, "Shared").unwrap().uuid;
    let field = |name: &str, value: &str, secret| Field {
        name: name.into(),
        value: SecretValue::new(value.into()),
        secret,
    };
    let item = vault
        .add(ItemDraft {
            title: "GitHub".into(),
            kind: CredentialKind::Login,
            notes: String::new(),
            tags: vec![],
            fields: vec![
                field("password", SECRET, true),
                field("username", username, false),
            ],
        })
        .unwrap();
    assert_eq!(item.id, 1, "both vaults use the same item ID");
    vault.add_item_to_folder(item.id, &folder).unwrap();
    folder
}

#[test]
fn the_combined_list_keeps_equal_ids_of_two_vaults_apart() {
    let fixture = fixture();
    let core = &fixture.core;
    let personal = core.vault("Personal");
    let work = core.vault("Work");
    assert_eq!(personal["active"], true);
    assert_eq!(personal["state"], "unlocked");
    assert_eq!(work["state"], "locked");
    assert_eq!(work["unlock_id"], Value::Null);

    // Only the active vault is in the list before the explicit unlock.
    let list = core.ok(json!({"op":"multi_vault_items", "query":""}));
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["vault"], personal["id"]);
    let scope = list["scope"].clone();

    let status = fixture.core.unlock_work();
    assert_ne!(status["scope"], scope);
    let work = core.vault("Work");
    assert_eq!(work["state"], "unlocked");
    assert_eq!(work["active"], false);
    // The active vault and its session did not change.
    let session = core.ok(json!({"op":"session"}));
    assert_eq!(session["vault"]["name"], "Personal");
    assert_eq!(session["unlock_id"], personal["unlock_id"]);

    let text = core.raw(&json!({"op":"multi_vault_items", "query":"github"}));
    assert!(!text.contains(SECRET));
    let list = serde_json::from_str::<Value>(&text).unwrap()["result"].clone();
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], items[1]["id"]);
    assert_ne!(items[0]["vault"], items[1]["vault"]);
    assert_eq!(list["failures"], json!([]));
    for (vault, folder) in [
        (&personal, &fixture.personal_folder),
        (&work, &fixture.work_folder),
    ] {
        let item = items
            .iter()
            .find(|item| item["vault"] == vault["id"])
            .unwrap();
        assert_eq!(item["folders"], json!([folder]));
        let row = list["folders"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["vault"] == vault["id"])
            .unwrap();
        assert_eq!(row["uuid"], json!(folder));
        assert_eq!(row["path"], json!(["Shared"]));
        assert_eq!(row["count"], 1);
    }
    // The search covers the visible identity of every unlocked vault.
    let found = core.ok(json!({"op":"multi_vault_items", "query":"work@example"}));
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["vault"], work["id"]);
}

#[test]
fn a_filter_and_a_detail_read_name_their_vault() {
    let fixture = fixture();
    let core = &fixture.core;
    core.unlock_work();
    let (personal, work) = (core.vault("Personal"), core.vault("Work"));

    let list = core.ok(json!({"op":"multi_vault_items", "query":"", "vault":work["id"]}));
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["vault"], work["id"]);
    let folder = |vault: &Value, folder: &str| json!({"op":"multi_vault_items", "query":"", "vault":vault["id"], "folder":folder});
    let list = core.ok(folder(&work, &fixture.work_folder));
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    // A folder of another vault does not match, and a folder without a vault is refused.
    assert_eq!(
        core.error(folder(&work, &fixture.personal_folder)),
        "not_found"
    );
    assert_eq!(
        core.error(json!({"op":"multi_vault_items", "query":"", "folder":fixture.work_folder})),
        "invalid_input"
    );

    for (vault, username) in [
        (&personal, "personal@example.test"),
        (&work, "work@example.test"),
    ] {
        let request = json!({
            "op":"multi_vault_item", "vault":vault["id"], "id":1, "unlock_id":vault["unlock_id"]
        });
        let text = core.raw(&request);
        assert!(!text.contains(SECRET));
        let item = core.ok(request);
        assert_eq!(item["vault"], vault["id"]);
        assert_eq!(item["username"], username);
        assert_eq!(item["secret_fields"][0]["name"], "password");
    }
    // The unlock of one vault never reads the item of another one.
    assert_eq!(
        core.error(json!({
            "op":"multi_vault_item", "vault":work["id"], "id":1, "unlock_id":personal["unlock_id"]
        })),
        "changed"
    );
}

#[test]
fn a_lock_ends_every_vault_and_an_unlock_restores_only_the_active_one() {
    let fixture = fixture();
    let core = &fixture.core;
    core.unlock_work();
    let work = core.vault("Work");

    assert_eq!(core.ok(json!({"op":"lock"}))["state"], "locked");
    assert!(
        Vault::open(&fixture.work).is_ok(),
        "the lock releases the file"
    );
    let status = core.ok(json!({"op":"multi_vault_status"}));
    assert_eq!(status["scope"], "");
    for vault in status["vaults"].as_array().unwrap() {
        assert_eq!(vault["state"], "locked");
    }
    assert_eq!(
        core.error(json!({"op":"multi_vault_items", "query":""})),
        "locked"
    );
    // No vault unlocks beside a locked active vault.
    assert_eq!(
        core.error(json!({"op":"multi_vault_unlock", "vault":work["id"], "passphrase":WORK})),
        "locked"
    );

    core.ok(json!({"op":"unlock", "passphrase":PERSONAL}));
    assert_eq!(core.vault("Work")["state"], "locked");
    assert_eq!(
        core.error(json!({
            "op":"multi_vault_item", "vault":work["id"], "id":1, "unlock_id":work["unlock_id"]
        })),
        "changed"
    );
}

#[test]
fn one_vault_can_lock_or_become_the_active_vault() {
    let fixture = fixture();
    let core = &fixture.core;
    core.unlock_work();
    let (personal, work) = (core.vault("Personal"), core.vault("Work"));

    assert_eq!(
        core.error(json!({"op":"multi_vault_lock", "vault":personal["id"]})),
        "invalid_input"
    );
    core.ok(json!({"op":"multi_vault_lock", "vault":work["id"]}));
    assert_eq!(core.vault("Work")["state"], "locked");
    assert_eq!(core.vault("Personal")["state"], "unlocked");
    assert_eq!(
        core.error(json!({"op":"multi_vault_items", "query":"", "vault":work["id"]})),
        "changed"
    );

    // The switch opens a file that an additional vault held. It opens locked, as before.
    core.unlock_work();
    let session = core.ok(json!({"op":"vault_open", "path":fixture.work}));
    assert_eq!(session["state"], "locked");
    assert_eq!(session["vault"]["name"], "Work");
    assert_eq!(core.vault("Personal")["state"], "locked");
}

#[test]
fn an_unlocked_vault_becomes_active_without_a_passphrase_and_goes_back() {
    let fixture = fixture();
    let core = &fixture.core;
    core.unlock_work();
    let (personal, work) = (core.vault("Personal"), core.vault("Work"));
    let activate = |vault: &Value| json!({"op":"multi_vault_activate", "vault":vault["id"], "unlock_id":vault["unlock_id"]});

    // Item 1 is in both vaults. The operations of the active vault answer for the right one.
    assert_eq!(
        core.ok(json!({"op":"item", "id":1}))["username"],
        "personal@example.test"
    );
    core.ok(activate(&work));
    let session = core.ok(json!({"op":"session"}));
    assert_eq!(session["state"], "unlocked");
    assert_eq!(session["vault"]["name"], "Work");
    assert_eq!(session["unlock_id"], work["unlock_id"]);
    assert_eq!(
        core.ok(json!({"op":"item", "id":1}))["username"],
        "work@example.test"
    );

    // The earlier vault stays in the list in a new unlock. The one from before is over.
    let status = core.ok(json!({"op":"multi_vault_status"}));
    let active: Vec<_> = status["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vault| vault["active"] == true)
        .map(|vault| &vault["name"])
        .collect();
    assert_eq!(active, ["Work"], "exactly one vault is active");
    let released = core.vault("Personal");
    assert_eq!(released["state"], "unlocked");
    assert_ne!(released["unlock_id"], personal["unlock_id"]);
    let read = |vault: &Value| {
        json!({
            "op":"multi_vault_item", "vault":vault["id"], "id":1, "unlock_id":vault["unlock_id"]
        })
    };
    assert_eq!(
        core.ok(read(&released))["username"],
        "personal@example.test"
    );
    assert_eq!(core.error(read(&personal)), "changed");
    assert_eq!(core.error(activate(&personal)), "changed");
    assert_eq!(core.error(activate(&work)), "changed", "it is active");

    core.ok(activate(&released));
    let session = core.ok(json!({"op":"session"}));
    assert_eq!(session["vault"]["name"], "Personal");
    assert_eq!(core.vault("Work")["state"], "unlocked");
    let list = core.ok(json!({"op":"multi_vault_items", "query":""}));
    assert_eq!(list["items"].as_array().unwrap().len(), 2);

    // One lock ends every vault, whichever is active.
    core.ok(json!({"op":"lock"}));
    assert!(Vault::open(&fixture.work).is_ok());
    assert_eq!(core.vault("Work")["state"], "locked");
    assert_eq!(core.error(activate(&core.vault("Work"))), "invalid_input");
    assert_eq!(core.error(activate(&released)), "locked");
}

#[test]
fn an_additional_unlock_checks_the_vault_and_the_passphrase() {
    let fixture = fixture();
    let core = &fixture.core;
    let (personal, work) = (core.vault("Personal"), core.vault("Work"));
    let unlock = |vault: &Value, passphrase: &str| json!({"op":"multi_vault_unlock", "vault":vault, "passphrase":passphrase});

    assert_eq!(
        core.error(unlock(&work["id"], PERSONAL)),
        "wrong_passphrase"
    );
    assert_eq!(core.vault("Work")["state"], "locked");
    assert!(
        Vault::open(&fixture.work).is_ok(),
        "a refused unlock releases the file"
    );
    assert_eq!(core.error(unlock(&json!("unknown"), WORK)), "not_found");
    assert_eq!(core.error(unlock(&personal["id"], PERSONAL)), "changed");
    core.ok(unlock(&work["id"], WORK));
    assert_eq!(core.error(unlock(&work["id"], WORK)), "changed");
    assert_eq!(
        core.error(json!({"op":"multi_vault_unlock", "vault":work["id"]})),
        "invalid_input"
    );
}

#[test]
fn a_newer_combined_search_cancels_an_older_one() {
    let fixture = fixture();
    let search = |generation: u64| json!({"op":"multi_vault_items", "query":"", "search_generation":generation});
    fixture.core.ok(search(2));
    assert_eq!(fixture.core.error(search(1)), "cancelled");
}
