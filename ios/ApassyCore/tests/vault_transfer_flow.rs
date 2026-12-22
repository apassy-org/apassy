//! Moving a credential between two open vaults of the iPhone
//! (`src/core/multi_vault/transfer.rs`), through the JSON calls as the app makes them. The
//! vaults are local, so no call needs Connect, except in the tests of who has a vault: those
//! use the in-process fake Connect of the app's tests. Synthetic values only.

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;

/// The fake Connect reads the app's sync module under this name.
use apassy::sync as relay_api;

use std::path::Path;
use std::sync::{Arc, Mutex};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerCheck, OwnerGate};
use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore, account_file};
use apassy::vault::{RelayDevice, Vault};
use apassy_core::Core;
use fake_connect::FakeConnect;
use serde_json::{Value, json};
use tempfile::TempDir;

const PASS: &str = "synthetic-transfer-pass";

fn answer(core: &Core, request: &Value) -> Value {
    serde_json::from_str(&core.call(&request.to_string())).expect("json")
}

fn call(core: &Core, request: Value) -> Value {
    let answer = answer(core, &request);
    assert_eq!(answer["ok"], true, "{request} -> {answer}");
    answer["result"].clone()
}

/// "Work" is active, and "Personal" with one credential is open beside it.
struct Phone {
    core: Core,
    personal: String,
    work: String,
    item: u64,
    revision: u64,
    /// The account key and the Connect address, for a new start of the core.
    keys: Arc<MemoryKeyStore>,
    connect: Option<String>,
    dir: TempDir,
}

fn start(dir: &Path, connect: Option<&str>, keys: &Arc<MemoryKeyStore>) -> Core {
    let mut config = json!({"data_dir": dir, "device_name": "Synthetic iPhone", "role": "app"});
    if let Some(url) = connect {
        config["connect_url"] = json!(url);
    }
    let core = Core::new(&config.to_string()).expect("core");
    let store: Arc<MemoryKeyStore> = Arc::clone(keys);
    assert!(core.set_account_key_store(store));
    core
}

fn phone() -> Phone {
    phone_at(None)
}

fn phone_at(connect: Option<&str>) -> Phone {
    let dir = TempDir::new().expect("dir");
    let keys = Arc::new(MemoryKeyStore::new());
    let core = start(dir.path(), connect, &keys);
    let create = |name: &str| {
        call(
            &core,
            json!({"op": "create_local_vault", "name": name, "passphrase": PASS}),
        )["vault"]["id"]
            .as_str()
            .expect("vault")
            .to_owned()
    };
    let personal = create("Personal");
    let text = format!("STRIPE_SECRET_KEY=sk_live_{}", "EXAMPLE0".repeat(3));
    call(
        &core,
        json!({"op": "add_pasted", "text": text, "folder": null}),
    );
    let work = create("Work");
    call(
        &core,
        json!({"op": "multi_vault_unlock", "vault_id": personal, "passphrase": PASS}),
    );
    let mut phone = Phone {
        core,
        personal,
        work,
        item: 0,
        revision: 0,
        keys,
        connect: connect.map(str::to_owned),
        dir,
    };
    let row = phone.rows(&phone.personal)[0].clone();
    phone.item = row["id"].as_u64().expect("id");
    phone.revision = row["revision"].as_u64().expect("revision");
    phone
}

impl Phone {
    fn rows(&self, vault: &str) -> Vec<Value> {
        call(&self.core, json!({"op": "items", "in_vault": vault}))["items"]
            .as_array()
            .expect("items")
            .clone()
    }

    fn preview_of(&self, source: &str, destination: &str) -> Value {
        call(
            &self.core,
            json!({"op": "vault_transfer_preview", "source_vault": source,
                   "destination_vault": destination, "item_id": self.item,
                   "revision": self.revision, "folder": null}),
        )
    }

    /// The digest of a preview that must work.
    fn preview(&self) -> String {
        let answer = self.preview_of(&self.personal, &self.work);
        assert_eq!(answer["expires_in"], 300, "{answer}");
        answer["preview"]["digest"]
            .as_str()
            .expect("digest")
            .to_owned()
    }

    fn commit(&self, digest: &str) -> Value {
        call(
            &self.core,
            json!({"op": "vault_transfer_commit", "digest": digest}),
        )
    }

    fn cancel(&self, digest: Option<&str>) {
        call(
            &self.core,
            json!({"op": "vault_transfer_cancel", "digest": digest}),
        );
    }

    /// Close every vault, and open the selected one and the `others` again.
    fn reopen(&self, others: &[&str]) {
        call(&self.core, json!({"op": "lock"}));
        call(&self.core, json!({"op": "unlock", "passphrase": PASS}));
        for vault in others {
            call(
                &self.core,
                json!({"op": "multi_vault_unlock", "vault_id": vault, "passphrase": PASS}),
            );
        }
    }

    /// Make "Work" a vault that syncs: `row` in the vault, `team` at `url` in the vault list.
    /// Then start the core again with both vaults open.
    fn sync_work(&mut self, url: &str, team: &str, row: impl FnOnce(&mut Vault)) {
        self.core.shutdown();
        let file = self
            .dir
            .path()
            .join("vaults")
            .join(format!("{}.apassy", self.work));
        let mut vault = Vault::open(&file).expect("open");
        vault.unlock(PASS).expect("unlock");
        row(&mut vault);
        vault.lock().expect("lock");
        drop(vault);

        let list = self.dir.path().join("phone.json");
        let mut phone: Value =
            serde_json::from_slice(&std::fs::read(&list).expect("list")).expect("json");
        let entry = phone["vaults"]
            .as_array_mut()
            .expect("vaults")
            .iter_mut()
            .find(|entry| entry["id"] == self.work.as_str())
            .expect("entry");
        entry["sync_source"] = json!("relay");
        entry["relay_url"] = json!(url);
        entry["team_id"] = json!(team);
        entry["device_id"] = json!(2);
        std::fs::write(&list, phone.to_string()).expect("write");

        self.core = start(self.dir.path(), self.connect.as_deref(), &self.keys);
        self.reopen(&[&self.personal]);
    }

    /// Neither direction works, the failure names "Work", and Connect is not asked.
    fn assert_work_refused(&self, connect: &FakeConnect) {
        let asked = connect.log().len();
        for (source, destination, side) in [
            (&self.personal, &self.work, "destination"),
            (&self.work, &self.personal, "source"),
        ] {
            let answer = self.preview_of(source, destination);
            assert_eq!(answer["failure"]["code"], "audience", "{answer}");
            assert_eq!(answer["failure"]["side"], side, "{answer}");
        }
        assert_eq!(connect.log().len(), asked, "{:?}", connect.log());
        self.assert_untouched();
    }

    fn assert_untouched(&self) {
        assert_eq!(self.rows(&self.personal).len(), 1);
        assert!(self.rows(&self.work).is_empty());
    }
}

#[test]
fn a_confirmed_preview_moves_the_credential_once() {
    let phone = phone();
    let answer = phone.preview_of(&phone.personal, &phone.work);
    let preview = &answer["preview"];
    assert_eq!(preview["item_id"], phone.item);
    assert_eq!(preview["digest"].as_str().expect("digest").len(), 64);
    assert!(!answer.to_string().contains("sk_live_"), "{answer}");
    phone.assert_untouched();

    let digest = preview["digest"].as_str().unwrap();
    let done = phone.commit(digest);
    assert_eq!(done["outcome"]["state"], "moved", "{done}");
    assert!(phone.rows(&phone.personal).is_empty());
    assert_eq!(phone.rows(&phone.work).len(), 1);
    assert_eq!(phone.commit(digest)["failure"]["code"], "changed");
}

#[test]
fn it_moves_out_of_the_active_vault_too() {
    let phone = phone();
    call(
        &phone.core,
        json!({"op": "multi_vault_activate", "vault_id": phone.personal}),
    );
    let digest = phone.preview();
    // The plan is of the two open vaults, not of the one that is active.
    call(
        &phone.core,
        json!({"op": "multi_vault_activate", "vault_id": phone.work}),
    );
    assert_eq!(phone.commit(&digest)["outcome"]["state"], "moved");
}

#[test]
fn another_digest_a_cancel_and_a_new_preview_end_the_plan() {
    let phone = phone();
    let digest = phone.preview();
    assert_eq!(phone.commit(&"0".repeat(64))["failure"]["code"], "changed");
    assert_eq!(phone.commit(&digest)["failure"]["code"], "changed");

    let digest = phone.preview();
    phone.cancel(Some(&digest));
    assert_eq!(phone.commit(&digest)["failure"]["code"], "changed");

    let old = phone.preview();
    let new = phone.preview();
    assert_ne!(old, new);
    // A late cancel of the earlier preview leaves the new one.
    phone.cancel(Some(&old));
    phone.assert_untouched();
    assert_eq!(phone.commit(&new)["outcome"]["state"], "moved");
}

#[test]
fn a_plan_ends_with_the_unlock_of_either_vault() {
    let phone = phone();
    let open_personal = json!({"op": "multi_vault_unlock", "vault_id": phone.personal,
                               "passphrase": PASS});
    let digest = phone.preview();
    call(
        &phone.core,
        json!({"op": "multi_vault_lock", "vault_id": phone.personal}),
    );
    // The close dropped the plan, and a closed vault gets no new one.
    assert_eq!(phone.commit(&digest)["failure"]["code"], "changed");
    let closed = answer(
        &phone.core,
        &json!({"op": "vault_transfer_preview", "source_vault": phone.personal,
                "destination_vault": phone.work, "item_id": phone.item,
                "revision": phone.revision}),
    );
    assert_eq!(closed["error"]["code"], "locked", "{closed}");
    call(&phone.core, open_personal.clone());

    let digest = phone.preview();
    call(&phone.core, json!({"op": "lock"}));
    call(&phone.core, json!({"op": "unlock", "passphrase": PASS}));
    call(&phone.core, open_personal);
    assert_eq!(phone.commit(&digest)["failure"]["code"], "changed");
    phone.assert_untouched();
}

#[test]
fn a_credential_that_changed_needs_a_new_preview() {
    let phone = phone();
    let digest = phone.preview();
    call(
        &phone.core,
        json!({"op": "archive", "in_vault": phone.personal, "id": phone.item, "archived": true}),
    );
    assert_eq!(phone.commit(&digest)["failure"]["code"], "changed");
    assert!(phone.rows(&phone.work).is_empty());
}

#[test]
fn a_transfer_needs_two_vaults_of_this_iphone() {
    let phone = phone();
    let same = phone.preview_of(&phone.personal, &phone.personal);
    assert_eq!(same["failure"]["code"], "same_vault");
    let gone = answer(
        &phone.core,
        &json!({"op": "vault_transfer_preview", "source_vault": phone.personal,
                "destination_vault": "4f1c0a2b9d8e7f6a5b4c3d2e1f0a9b8c", "item_id": phone.item,
                "revision": phone.revision}),
    );
    assert_eq!(gone["error"]["code"], "no_vault");
}

// ---- Who has a vault. ----

const TEAM: &str = "t_7k2m5q4x3c";
const OTHER_TEAM: &str = "t_9x8c7v6b5n";

/// The account of a Mac, with the iPhone as its second device.
struct Mac {
    account: ConnectAccount,
    _dir: TempDir,
}

fn mac_with(connect: &FakeConnect, phone: &Phone) -> Mac {
    let dir = TempDir::new().expect("dir");
    let (mut account, _recovery) = ConnectAccount::create(
        ConnectClient::new(&connect.url).expect("client"),
        &MemoryKeyStore::new(),
        &account_file(dir.path()),
        "Alex",
        "MacBook Pro",
    )
    .expect("create");
    let mut vault = Vault::create(&dir.path().join("owner.db"), PASS).expect("vault");
    vault.unlock(PASS).expect("unlock");
    let epoch = vault.epoch();
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let gate = OwnerGate::new(Arc::clone(&shared), None);

    let link = account.start_link().expect("link");
    call(
        &phone.core,
        json!({"op": "connect_join", "link": link.code()}),
    );
    let pending = account.pending_joins(&link).expect("pending");
    let action = pending[0].owner_action(&account.state().account_id);
    let proof = gate
        .authorize(action, OwnerCheck::passphrase(PASS))
        .expect("owner check");
    account
        .confirm_join(&link, &pending[0], proof, &epoch)
        .expect("confirm");
    let joined = call(&phone.core, json!({"op": "connect_join_poll"}));
    assert_eq!(joined["state"], "confirmed");
    Mac { account, _dir: dir }
}

/// The public key of a device, X9.63.
fn public_key(connect: &FakeConnect) -> Vec<u8> {
    connect.known_keys().pop().expect("a device")
}

/// A vault of a file in iCloud Drive can have readers that never wrote. A sign-in to Connect
/// does not make its list complete.
#[test]
fn a_vault_in_icloud_is_refused_in_both_directions_before_connect_is_asked() {
    let connect = FakeConnect::start();
    let mut phone = phone_at(Some(&connect.url));
    let _mac = mac_with(&connect, &phone);

    let other = TempDir::new().expect("dir");
    let mut cloud = Vault::create(&other.path().join("mac.apassy"), PASS).expect("vault");
    cloud.unlock(PASS).expect("unlock");
    let folder = phone.dir.path().join("icloud-transfer").join("transfer-1");
    std::fs::create_dir(&folder).expect("folder");
    let input = folder.join("input.apassy");
    cloud.write_sync_copy(&input, "Test Mac").expect("copy");
    let imported = call(
        &phone.core,
        json!({"op": "icloud_import", "name": "Cloud", "passphrase": PASS, "input_path": input}),
    );
    assert_eq!(imported["vault"]["sync_source"], "icloud");
    let work = std::mem::replace(
        &mut phone.work,
        imported["vault"]["id"].as_str().expect("vault").to_owned(),
    );
    phone.reopen(&[&phone.personal, &work]);
    phone.assert_work_refused(&connect);

    // Inside the vault every action still works.
    let item = call(
        &phone.core,
        json!({"op": "add_pasted", "in_vault": phone.work, "folder": null,
               "text": format!("OTHER_SECRET_KEY=sk_live_{}", "EXAMPLE1".repeat(3))}),
    )["items"][0]["id"]
        .clone();
    let folder = call(
        &phone.core,
        json!({"op": "folder_create", "in_vault": phone.work, "parent": null, "name": "Launch"}),
    )["folder"]["uuid"]
        .clone();
    call(
        &phone.core,
        json!({"op": "item_folder_add", "in_vault": phone.work, "id": item, "folder": folder}),
    );
    let row = call(
        &phone.core,
        json!({"op": "item", "in_vault": phone.work, "id": item}),
    );
    assert_eq!(row["folders"], json!([folder]));

    // The two local vaults beside it still have complete lists, without Connect.
    let asked = connect.log().len();
    let preview = phone.preview_of(&phone.personal, &work);
    let digest = preview["preview"]["digest"].as_str().expect("digest");
    assert_eq!(phone.commit(digest)["outcome"]["state"], "moved");
    assert_eq!(connect.log().len(), asked);
}

/// A relay without accounts cannot name its readers, also at the address of Connect.
#[test]
fn a_relay_without_accounts_is_refused_before_connect_is_asked() {
    let connect = FakeConnect::start();
    let mut phone = phone_at(Some(&connect.url));
    let _mac = mac_with(&connect, &phone);
    let device = RelayDevice {
        relay_url: connect.url.clone(),
        team_id: TEAM.to_owned(),
        device_id: 2,
        public_key: public_key(&connect),
        key_pkcs8: vec![1u8; 138].into(),
        created_at: 1,
        account_key: false,
    };
    phone.sync_work(&connect.url, TEAM, |vault| {
        vault.set_relay_device(&device).expect("row");
    });
    phone.assert_work_refused(&connect);
}

#[test]
fn a_store_that_does_not_match_is_refused_before_connect_is_asked() {
    let elsewhere = "https://other.example.test".to_owned();
    for (what, listed, at) in [
        ("another team in the vault list", OTHER_TEAM, None),
        ("a store of another Connect", TEAM, Some(elsewhere)),
    ] {
        let connect = FakeConnect::start();
        let mut phone = phone_at(Some(&connect.url));
        let _mac = mac_with(&connect, &phone);
        let url = at.unwrap_or_else(|| connect.url.clone());
        let key = public_key(&connect);
        phone.sync_work(&url, listed, |vault| {
            vault
                .set_account_relay_device(&url, TEAM, 2, &key)
                .expect(what);
        });
        phone.assert_work_refused(&connect);
    }
}

/// A store of this account that its signed list and Connect agree on.
#[test]
fn a_known_store_with_a_complete_list_takes_the_credential() {
    let connect = FakeConnect::start();
    let mut phone = phone_at(Some(&connect.url));
    let mut mac = mac_with(&connect, &phone);
    connect.entitle(&mac.account.state().account_id);
    let store = mac
        .account
        .create_vault_store(&phone.work, "Work")
        .expect("store");
    let key = public_key(&connect);
    phone.sync_work(&connect.url, &store.team_id, |vault| {
        vault
            .set_account_relay_device(&connect.url, &store.team_id, 2, &key)
            .expect("row");
    });

    let asked = connect.count("GET /v1/account/vaults");
    let digest = phone.preview();
    assert!(connect.count("GET /v1/account/vaults") > asked);
    let done = phone.commit(&digest);
    assert_eq!(done["outcome"]["state"], "moved", "{done}");
    assert!(phone.rows(&phone.personal).is_empty());
    assert_eq!(phone.rows(&phone.work).len(), 1);
}

/// Connect does not list the store: a sign-in alone names nobody.
#[test]
fn a_store_that_connect_does_not_list_is_refused() {
    let connect = FakeConnect::start();
    let mut phone = phone_at(Some(&connect.url));
    let _mac = mac_with(&connect, &phone);
    let key = public_key(&connect);
    phone.sync_work(&connect.url, TEAM, |vault| {
        vault
            .set_account_relay_device(&connect.url, TEAM, 2, &key)
            .expect("row");
    });
    let answer = phone.preview_of(&phone.personal, &phone.work);
    assert_eq!(answer["failure"]["code"], "audience", "{answer}");
    assert_eq!(answer["failure"]["side"], "destination", "{answer}");
    phone.assert_untouched();
}
