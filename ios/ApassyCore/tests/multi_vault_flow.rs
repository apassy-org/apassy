//! Several open vaults (design R9, `src/core/multi_vault.rs`) through the JSON calls of the
//! core, as the iPhone app makes them. Synthetic values only.

use std::fs;
use std::path::{Path, PathBuf};

use apassy::vault::Vault;
use apassy_core::Core;
use serde_json::{Value, json};
use tempfile::TempDir;

const HOME_PASS: &str = "synthetic-home-pass";
const WORK_PASS: &str = "synthetic-work-pass";

fn core(dir: &Path, role: &str) -> Core {
    let config = json!({"data_dir": dir, "device_name": "Synthetic iPhone", "role": role});
    Core::new(&config.to_string()).expect("core")
}

/// A call that must work: its result.
fn call(core: &Core, request: Value) -> Value {
    let answer: Value = serde_json::from_str(&core.call(&request.to_string())).expect("json");
    assert_eq!(answer["ok"], true, "{request} -> {answer}");
    answer["result"].clone()
}

/// A call that must fail: its error code.
fn fails(core: &Core, request: Value) -> String {
    let answer: Value = serde_json::from_str(&core.call(&request.to_string())).expect("json");
    assert_eq!(answer["ok"], false, "{request} -> {answer}");
    answer["error"]["code"].as_str().expect("code").to_owned()
}

fn text(value: &Value) -> String {
    value.as_str().expect("text").to_owned()
}

/// A phone with the vaults "Home" (the home vault, unlocked) and "Work" (closed). The one
/// credential of each has the same ID.
struct Phone {
    _root: TempDir,
    dir: PathBuf,
    core: Core,
    home: String,
    work: String,
    item: u64,
}

impl Phone {
    fn new() -> Self {
        let root = TempDir::new().expect("dir");
        let dir = root.path().join("Apassy");
        fs::create_dir_all(&dir).expect("dir");
        let core = core(&dir, "app");
        let mut made = Vec::new();
        for (name, pass) in [("Home", HOME_PASS), ("Work", WORK_PASS)] {
            let vault = call(
                &core,
                json!({"op": "create_local_vault", "name": name, "passphrase": pass}),
            );
            let saved = call(
                &core,
                json!({"op": "save", "id": null, "revision": null, "item": {
                "title": format!("{name} mail"), "kind": "login", "notes": "", "tags": [],
                "fields": [
                    {"name": "username", "value": "synthetic", "secret": false},
                    {"name": "password", "value": format!("synthetic-{name}-value"), "secret": true},
                ]}}),
            );
            made.push((
                text(&vault["vault"]["id"]),
                saved["id"].as_u64().expect("id"),
            ));
        }
        let ((home, item), (work, other)) = (made[0].clone(), made[1].clone());
        assert_eq!(item, other, "the vaults number their credentials alike");
        call(&core, json!({"op": "select", "vault_id": home}));
        call(
            &core,
            json!({"op": "unlock", "passphrase": HOME_PASS, "keep": true}),
        );
        Self {
            _root: root,
            dir,
            core,
            home,
            work,
            item,
        }
    }

    /// The phone with both vaults open; "Home" is active.
    fn both() -> Self {
        let phone = Self::new();
        phone.open_work();
        phone
    }

    fn open_work(&self) {
        call(
            &self.core,
            json!({"op": "multi_vault_unlock", "vault_id": self.work, "passphrase": WORK_PASS}),
        );
    }

    fn activate(&self, id: &str) {
        call(
            &self.core,
            json!({"op": "multi_vault_activate", "vault_id": id}),
        );
    }

    /// `home`, `active`, and the number of the open vaults.
    fn status(&self) -> (String, String, usize) {
        let status = call(&self.core, json!({"op": "multi_vault_status"}));
        (
            text(&status["home"]),
            text(&status["active"]),
            status["open"].as_array().expect("open").len(),
        )
    }

    fn titles(&self, vault: Option<&str>) -> Vec<String> {
        let mut request = json!({"op": "items", "archived": "all"});
        if let Some(vault) = vault {
            request["in_vault"] = json!(vault);
        }
        call(&self.core, request)["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|row| text(&row["title"]))
            .collect()
    }

    fn password(&self, vault: Option<&str>) -> String {
        let mut request = json!({"op": "reveal", "id": self.item, "field": "password"});
        if let Some(vault) = vault {
            request["in_vault"] = json!(vault);
        }
        text(&call(&self.core, request)["value"])
    }

    /// The selected vault in the file that AutoFill reads.
    fn selected_in_file(&self) -> String {
        let file = fs::read_to_string(self.dir.join("phone.json")).expect("phone.json");
        text(&serde_json::from_str::<Value>(&file).expect("json")["selected"])
    }

    /// The core let go of the file of the vault.
    fn is_free(&self, id: &str, pass: &str) -> bool {
        let path = self.dir.join("vaults").join(format!("{id}.apassy"));
        Vault::open(&path).is_ok_and(|mut vault| vault.unlock(pass).is_ok())
    }
}

#[test]
fn an_item_call_reaches_the_vault_that_it_names_before_and_after_a_switch() {
    let phone = Phone::both();
    let (home, work) = (phone.home.clone(), phone.work.clone());
    assert_eq!(phone.status(), (home.clone(), home.clone(), 2));
    assert_eq!(phone.titles(None), ["Home mail"]);
    assert_eq!(phone.titles(Some(&work)), ["Work mail"]);
    assert_eq!(phone.password(Some(&work)), "synthetic-Work-value");

    phone.activate(&work);
    assert_eq!(phone.status(), (home.clone(), work.clone(), 2));
    assert_eq!(phone.password(None), "synthetic-Work-value");
    assert_eq!(phone.password(Some(&home)), "synthetic-Home-value");
    assert_eq!(phone.titles(Some(&home)), ["Home mail"]);

    // The same ID and revision in both: only the named one goes.
    call(
        &phone.core,
        json!({"op": "archive", "id": phone.item, "archived": true, "in_vault": home}),
    );
    let archived = |vault: &str| {
        call(
            &phone.core,
            json!({"op": "items", "archived": "yes", "in_vault": vault}),
        )["items"]
            .as_array()
            .expect("items")
            .len()
    };
    assert_eq!((archived(&home), archived(&work)), (1, 0));
}

#[test]
fn a_call_for_the_active_vault_is_refused_for_another_one() {
    let phone = Phone::both();
    let status = |vault: &str| json!({"op": "sync_status", "in_vault": vault});
    call(&phone.core, status(&phone.home));
    assert_eq!(fails(&phone.core, status(&phone.work)), "wrong_vault");
    phone.activate(&phone.work);
    call(&phone.core, status(&phone.work));
    assert_eq!(fails(&phone.core, status(&phone.home)), "wrong_vault");
    // The owner check names its vault: the passphrase of another one is wrong there.
    let check = |vault: &str, pass: &str| {
        call(
            &phone.core,
            json!({"op": "check_passphrase", "passphrase": pass, "in_vault": vault}),
        )["ok"]
            == json!(true)
    };
    assert!(check(&phone.home, HOME_PASS) && check(&phone.work, WORK_PASS));
    assert!(!check(&phone.home, WORK_PASS));
}

#[test]
fn the_vault_of_autofill_stays_the_home_vault() {
    let phone = Phone::both();
    phone.activate(&phone.work);
    assert_eq!(phone.selected_in_file(), phone.home);
    let extension = core(&phone.dir, "autofill");
    assert_eq!(
        call(&extension, json!({"op": "info"}))["selected"],
        json!(phone.home)
    );
    for op in [
        "multi_vault_status",
        "multi_vault_unlock",
        "multi_vault_activate",
        "multi_vault_lock",
        "multi_vault_sync",
    ] {
        let request = json!({"op": op, "vault_id": phone.work, "passphrase": WORK_PASS});
        assert_eq!(fails(&extension, request), "not_allowed", "{op}");
    }
}

#[test]
fn a_lock_closes_every_vault_and_goes_home() {
    let phone = Phone::both();
    phone.activate(&phone.work);
    call(&phone.core, json!({"op": "lock"}));
    assert_eq!(phone.status(), (phone.home.clone(), phone.home.clone(), 0));
    for vault in [&phone.home, &phone.work] {
        let request = json!({"op": "items", "in_vault": vault});
        assert_eq!(fails(&phone.core, request), "locked");
    }
    assert!(phone.is_free(&phone.home, HOME_PASS));
    assert!(phone.is_free(&phone.work, WORK_PASS));
    assert_eq!(
        call(&phone.core, json!({"op": "resume"}))["unlocked"],
        json!(false)
    );
}

#[test]
fn a_resume_opens_the_home_vault_only() {
    let phone = Phone::both();
    phone.activate(&phone.work);
    call(&phone.core, json!({"op": "suspend"}));
    assert_eq!(phone.status().2, 0);
    assert!(phone.is_free(&phone.home, HOME_PASS));
    assert!(phone.is_free(&phone.work, WORK_PASS));
    assert_eq!(
        call(&phone.core, json!({"op": "resume"}))["unlocked"],
        json!(true)
    );
    assert_eq!(phone.status(), (phone.home.clone(), phone.home.clone(), 1));
    assert_eq!(phone.titles(None), ["Home mail"]);
    let request = json!({"op": "items", "in_vault": phone.work});
    assert_eq!(fails(&phone.core, request), "locked");
}

#[test]
fn another_vault_needs_its_own_passphrase_and_an_open_vault() {
    let phone = Phone::new();
    let unlock = |pass: &str| json!({"op": "multi_vault_unlock", "vault_id": phone.work, "passphrase": pass});
    assert_eq!(fails(&phone.core, unlock(HOME_PASS)), "wrong_passphrase");
    assert_eq!(phone.status().2, 1);
    let request = json!({"op": "multi_vault_activate", "vault_id": phone.work});
    assert_eq!(fails(&phone.core, request), "locked");
    phone.open_work();
    // Open already: the passphrase is still checked, and the vault stays open.
    assert_eq!(fails(&phone.core, unlock(HOME_PASS)), "wrong_passphrase");
    assert_eq!(phone.status().2, 2);
    call(&phone.core, json!({"op": "lock"}));
    assert_eq!(fails(&phone.core, unlock(WORK_PASS)), "locked");
    assert!(phone.is_free(&phone.work, WORK_PASS));
}

#[test]
fn one_vault_closes_alone_but_not_the_home_vault() {
    let phone = Phone::both();
    phone.activate(&phone.work);
    let lock = |vault: &str| json!({"op": "multi_vault_lock", "vault_id": vault});
    assert_eq!(fails(&phone.core, lock(&phone.home)), "invalid_input");
    call(&phone.core, lock(&phone.work));
    assert_eq!(phone.status(), (phone.home.clone(), phone.home.clone(), 1));
    assert_eq!(phone.titles(None), ["Home mail"]);
    assert!(phone.is_free(&phone.work, WORK_PASS));
}

#[test]
fn the_questions_of_an_open_vault_unlock_without_closing_it() {
    let phone = Phone::both();
    let unlock =
        |pass: &str| json!({"op": "questions_unlock", "vault_id": phone.work, "passphrase": pass});
    assert_eq!(fails(&phone.core, unlock(HOME_PASS)), "wrong_passphrase");
    assert_eq!(phone.titles(Some(&phone.work)), ["Work mail"]);
    call(&phone.core, unlock(WORK_PASS));
    assert_eq!(phone.titles(Some(&phone.work)), ["Work mail"]);
    assert_eq!(phone.status(), (phone.home.clone(), phone.home.clone(), 2));
}

#[test]
fn a_removal_of_another_open_vault_keeps_the_home_vault() {
    let phone = Phone::both();
    call(
        &phone.core,
        json!({"op": "remove_vault", "vault_id": phone.work, "delete_only_copy": true}),
    );
    let info = call(&phone.core, json!({"op": "info"}));
    assert_eq!(info["vaults"].as_array().expect("vaults").len(), 1);
    assert_eq!(info["selected"], json!(phone.home));
    assert_eq!(phone.selected_in_file(), phone.home);
    let request = json!({"op": "items", "in_vault": phone.work});
    assert_eq!(fails(&phone.core, request), "no_vault");
}

#[test]
fn a_local_vault_says_that_it_does_not_sync() {
    let phone = Phone::both();
    let sync = |vault: &str| json!({"op": "multi_vault_sync", "vault_id": vault});
    assert_eq!(
        call(&phone.core, sync(&phone.work)),
        json!({"synced": false, "changed": false})
    );
    assert_eq!(fails(&phone.core, sync(&phone.home)), "invalid_input");
}
