//! The people and the public links of a vault, the end of a link, and "Move" of one folder of a
//! credential with a review (`src/core/sharing.rs`), through the JSON calls as the iPhone app
//! makes them. The links are made by the app's own Connect client, as a Mac makes them, on the
//! in-process fake Connect of the app's tests. Synthetic values only.

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;

/// The fake Connect reads the app's sync module under this name.
use apassy::sync as relay_api;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof};
use apassy::connect::link::{LinkOptions, LinkTarget, PendingLink};
use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore, account_file};
use apassy::vault::Vault;
use apassy_core::Core;
use fake_connect::FakeConnect;
use serde_json::{Value, json};
use tempfile::TempDir;

const PASS: &str = "synthetic-sharing-pass";

fn answer(core: &Core, request: &Value) -> Value {
    serde_json::from_str(&core.call(&request.to_string())).expect("json")
}

/// A call that must work: its result.
fn call(core: &Core, request: Value) -> Value {
    let answer = answer(core, &request);
    assert_eq!(answer["ok"], true, "{request} -> {answer}");
    answer["result"].clone()
}

/// A call that must fail: its error code.
fn fails(core: &Core, request: Value) -> String {
    let answer = answer(core, &request);
    assert_eq!(answer["ok"], false, "{request} -> {answer}");
    assert!(!answer["error"]["message"].as_str().unwrap().is_empty());
    answer["error"]["code"].as_str().expect("code").to_owned()
}

/// The iPhone of a test with a local vault: "Atlas" > "Billing" and "Infrastructure",
/// "Launch", and one credential in "Billing" and "Launch".
struct Phone {
    dir: TempDir,
    core: Core,
    vault: String,
    atlas: String,
    billing: String,
    infra: String,
    launch: String,
    item: u64,
}

fn phone(connect_url: &str) -> Phone {
    let dir = TempDir::new().expect("dir");
    let config = json!({"data_dir": dir.path(), "device_name": "Synthetic iPhone", "role": "app",
                        "connect_url": connect_url});
    let core = Core::new(&config.to_string()).expect("core");
    assert!(core.set_account_key_store(Arc::new(MemoryKeyStore::new())));
    let vault = call(
        &core,
        json!({"op": "create_local_vault", "name": "Studio", "passphrase": PASS}),
    )["vault"]["id"]
        .as_str()
        .expect("vault")
        .to_owned();
    let folder = |parent: Option<&str>, name: &str| {
        call(
            &core,
            json!({"op": "folder_create", "parent": parent, "name": name}),
        )["folder"]["uuid"]
            .as_str()
            .expect("folder")
            .to_owned()
    };
    let atlas = folder(None, "Atlas");
    let billing = folder(Some(&atlas), "Billing");
    let infra = folder(Some(&atlas), "Infrastructure");
    let launch = folder(None, "Launch");
    let text = format!("STRIPE_SECRET_KEY=sk_live_{}", "EXAMPLE0".repeat(3));
    let item = call(
        &core,
        json!({"op": "add_pasted", "text": text, "folder": billing}),
    )["items"][0]["id"]
        .as_u64()
        .expect("item");
    call(
        &core,
        json!({"op": "item_folder_add", "id": item, "folder": launch}),
    );
    Phone {
        dir,
        core,
        vault,
        atlas,
        billing,
        infra,
        launch,
        item,
    }
}

impl Phone {
    fn review(&self, from: Option<&str>, to: Option<&str>) -> Value {
        json!({"op": "item_move_review", "vault_id": self.vault, "id": self.item,
               "from": from, "to": to})
    }

    fn apply(&self, from: Option<&str>, to: Option<&str>, expected: &Value) -> Value {
        json!({"op": "item_move_apply", "vault_id": self.vault, "id": self.item,
               "from": from, "to": to, "expected": expected})
    }

    fn sharing(&self, target: Value, connect: bool) -> Value {
        call(
            &self.core,
            json!({"op": "sharing", "vault_id": self.vault, "target": target, "connect": connect}),
        )
    }

    fn folders(&self) -> Vec<String> {
        let mut folders: Vec<String> =
            call(&self.core, json!({"op": "item", "id": self.item}))["folders"]
                .as_array()
                .expect("folders")
                .iter()
                .map(|folder| folder.as_str().expect("folder").to_owned())
                .collect();
        folders.sort();
        folders
    }

    /// Change the vault file as another device would, while the core has it closed.
    fn with_file<T>(&self, change: impl FnOnce(&mut Vault) -> T) -> T {
        call(&self.core, json!({"op": "lock"}));
        let file: PathBuf = self
            .dir
            .path()
            .join("vaults")
            .join(format!("{}.apassy", self.vault));
        let mut vault = Vault::open(&file).expect("open");
        vault.unlock(PASS).expect("unlock");
        let result = change(&mut vault);
        vault.lock().expect("lock");
        drop(vault);
        call(&self.core, json!({"op": "unlock", "passphrase": PASS}));
        result
    }
}

fn sorted(folders: &[&String]) -> Vec<String> {
    let mut folders: Vec<String> = folders.iter().map(|folder| (*folder).clone()).collect();
    folders.sort();
    folders
}

/// A Mac with its account, and the owner check of its vault.
struct Mac {
    _dir: TempDir,
    account: ConnectAccount,
    shared: SharedVault,
    gate: OwnerGate,
}

fn mac(connect: &FakeConnect) -> Mac {
    let dir = TempDir::new().expect("dir");
    let store = MemoryKeyStore::new();
    let client = ConnectClient::new(&connect.url).expect("client");
    let (account, _recovery) = ConnectAccount::create(
        client,
        &store,
        &account_file(dir.path()),
        "Alex",
        "MacBook Pro",
    )
    .expect("create");
    let mut vault = Vault::create(&dir.path().join("owner.db"), PASS).expect("vault");
    vault.unlock(PASS).expect("unlock");
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let gate = OwnerGate::new(Arc::clone(&shared), None);
    Mac {
        _dir: dir,
        account,
        shared,
        gate,
    }
}

impl Mac {
    fn proof(&self, action: OwnerAction) -> (OwnerProof, [u8; 32]) {
        let proof = self
            .gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .expect("owner check");
        let epoch = self.shared.lock().unwrap().as_ref().expect("vault").epoch();
        (proof, epoch)
    }

    /// The iPhone joins the account.
    fn add(&mut self, phone: &Phone) {
        let link = self.account.start_link().expect("link");
        call(
            &phone.core,
            json!({"op": "connect_join", "link": link.code()}),
        );
        let pending = self.account.pending_joins(&link).expect("pending");
        let id = self.account.state().account_id.clone();
        let (proof, epoch) = self.proof(pending[0].owner_action(&id));
        self.account
            .confirm_join(&link, &pending[0], proof, &epoch)
            .expect("confirm");
        let joined = call(&phone.core, json!({"op": "connect_join_poll"}));
        assert_eq!(joined["state"], "confirmed");
    }

    /// Make a public link and write its row in the vault of the iPhone, as a sync brings it.
    fn link(&mut self, phone: &Phone, target: LinkTarget) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_secs();
        phone.with_file(|vault| {
            let pending = PendingLink::prepare(
                vault,
                &target,
                self.account.client().origin(),
                &self.account.state().account_id,
                &LinkOptions::default(),
                now,
            )
            .expect("prepare");
            let (proof, epoch) = self.proof(pending.action());
            let created = self
                .account
                .create_public_link(pending, proof, &epoch)
                .map_err(|(error, _)| error)
                .expect("create");
            created.apply(vault).expect("row").uuid
        })
    }
}

#[test]
fn a_reviewed_move_changes_one_folder_and_keeps_the_other() {
    let connect = FakeConnect::start();
    let phone = phone(&connect.url);
    let (from, to) = (Some(phone.billing.as_str()), Some(phone.infra.as_str()));
    let review = call(&phone.core, phone.review(from, to));
    assert_eq!(review["vault_name"], "Studio");
    assert_eq!(review["from"]["path"], json!(["Atlas", "Billing"]));
    assert_eq!(review["to"]["path"], json!(["Atlas", "Infrastructure"]));
    assert_eq!(review["stays"][0]["path"], json!(["Launch"]));
    assert_eq!(review["after"].as_array().unwrap().len(), 2);
    assert_eq!(review["links"], json!([]));
    // A review changes nothing.
    assert_eq!(phone.folders(), sorted(&[&phone.billing, &phone.launch]));

    call(&phone.core, phone.apply(from, to, &review["expected"]));
    assert_eq!(phone.folders(), sorted(&[&phone.infra, &phone.launch]));

    // To no folder: it only leaves this one.
    let review = call(&phone.core, phone.review(to, None));
    assert_eq!(review["to"], Value::Null);
    call(&phone.core, phone.apply(to, None, &review["expected"]));
    assert_eq!(phone.folders(), sorted(&[&phone.launch]));
}

#[test]
fn a_move_that_does_not_match_its_review_changes_nothing() {
    let connect = FakeConnect::start();
    let phone = phone(&connect.url);
    let (from, to) = (Some(phone.billing.as_str()), Some(phone.infra.as_str()));
    let expected = call(&phone.core, phone.review(from, to))["expected"].clone();
    // Another device takes it out of "Launch" meanwhile.
    phone.with_file(|vault| {
        vault
            .remove_item_from_folder(phone.item, &phone.launch)
            .expect("remove");
    });
    assert_eq!(
        fails(&phone.core, phone.apply(from, to, &expected)),
        "conflict"
    );
    assert_eq!(phone.folders(), sorted(&[&phone.billing]));
    // Without the folder that it leaves, a move would replace every folder.
    assert_eq!(fails(&phone.core, phone.review(None, to)), "conflict");
    assert_eq!(
        fails(&phone.core, phone.review(from, from)),
        "invalid_input"
    );
    assert_eq!(
        fails(&phone.core, phone.review(from, Some("gone"))),
        "not_found"
    );
}

#[test]
fn a_call_for_another_vault_changes_nothing() {
    let connect = FakeConnect::start();
    let phone = phone(&connect.url);
    let mut request = phone.review(Some(&phone.billing), None);
    request["vault_id"] = json!("another-vault");
    assert_eq!(fails(&phone.core, request), "wrong_vault");
    let mut request = phone.apply(Some(&phone.billing), None, &json!([]));
    request["vault_id"] = json!("another-vault");
    assert_eq!(fails(&phone.core, request), "wrong_vault");
    let sharing = json!({"op": "sharing", "vault_id": "another-vault", "target": {"kind": "vault"},
                         "connect": true});
    assert_eq!(fails(&phone.core, sharing), "wrong_vault");
    assert_eq!(phone.folders(), sorted(&[&phone.billing, &phone.launch]));
    call(&phone.core, json!({"op": "lock"}));
    assert_eq!(
        fails(&phone.core, phone.review(Some(&phone.billing), None)),
        "locked"
    );
}

#[test]
fn an_iphone_without_an_account_does_not_say_that_nobody_has_the_vault() {
    let connect = FakeConnect::start();
    let phone = phone(&connect.url);
    let local = phone.sharing(json!({"kind": "vault"}), false);
    assert_eq!(local["connect"]["state"], "not_asked");
    assert_eq!(local["connect"]["vault"], Value::Null);
    let asked = phone.sharing(json!({"kind": "vault"}), true);
    assert_eq!(asked["connect"]["state"], "none");
    assert_eq!(asked["connect"]["vault"], Value::Null);
    assert_eq!(asked["name"], "Studio");
    assert_eq!(asked["count"], 1);
}

#[test]
fn a_link_is_listed_by_its_relation_and_the_move_says_that_it_is_a_copy() {
    let connect = FakeConnect::start();
    let phone = phone(&connect.url);
    let mut mac = mac(&connect);
    let to_billing = mac.link(&phone, LinkTarget::Folder(phone.billing.clone()));
    let to_atlas = mac.link(&phone, LinkTarget::Folder(phone.atlas.clone()));
    let to_item = mac.link(&phone, LinkTarget::Item(phone.item));

    let relations = |target: Value| -> Vec<(String, String)> {
        phone.sharing(target, false)["links"]
            .as_array()
            .expect("links")
            .iter()
            .map(|link| {
                (
                    link["uuid"].as_str().unwrap().to_owned(),
                    link["relation"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let item = relations(json!({"kind": "item", "id": phone.item}));
    assert_eq!(item[0], (to_item.clone(), "direct".to_owned()));
    assert!(item.contains(&(to_billing.clone(), "inherited".to_owned())));
    assert!(item.contains(&(to_atlas.clone(), "inherited".to_owned())));
    let atlas = relations(json!({"kind": "folder", "uuid": phone.atlas}));
    assert_eq!(atlas[0], (to_atlas.clone(), "direct".to_owned()));
    assert!(atlas.contains(&(to_billing.clone(), "inside".to_owned())));
    assert!(
        relations(json!({"kind": "folder", "uuid": phone.launch}))
            .contains(&(to_item.clone(), "inside".to_owned()))
    );
    assert_eq!(relations(json!({"kind": "vault"})).len(), 3);

    let review = call(
        &phone.core,
        phone.review(Some(&phone.billing), Some(&phone.infra)),
    );
    let relation = |uuid: &str| {
        review["links"]
            .as_array()
            .unwrap()
            .iter()
            .find(|link| link["uuid"] == uuid)
            .map(|link| link["relation"].as_str().unwrap().to_owned())
    };
    assert_eq!(relation(&to_item).as_deref(), Some("item"));
    assert_eq!(relation(&to_billing).as_deref(), Some("leaves"));
    assert_eq!(relation(&to_atlas).as_deref(), Some("stays"));

    // The key of a link opens it. No answer of these calls has one.
    let answers = format!("{}{review}", phone.sharing(json!({"kind": "vault"}), false));
    assert!(!answers.contains("#v1."), "{answers}");
    assert!(!answers.contains("\"key\""), "{answers}");
}

#[test]
fn a_link_ends_at_connect_first_and_then_in_the_vault() {
    let connect = FakeConnect::start();
    let phone = phone(&connect.url);
    let mut mac = mac(&connect);
    let uuid = mac.link(&phone, LinkTarget::Folder(phone.billing.clone()));
    let revoke = json!({"op": "link_revoke", "vault_id": phone.vault, "uuid": uuid});
    let billing = json!({"kind": "folder", "uuid": phone.billing});

    // Without the account of the maker nothing is revoked and nothing is written.
    assert_eq!(fails(&phone.core, revoke.clone()), "not_allowed");
    assert_eq!(connect.link_bodies().len(), 1);
    assert_eq!(
        phone.sharing(billing.clone(), true)["links"][0]["mine"],
        Value::Null
    );

    mac.add(&phone);
    let shown = phone.sharing(billing.clone(), true);
    assert_eq!(shown["connect"]["state"], "account");
    assert!(shown["connect"]["links_checked_at"].is_u64());
    assert_eq!(shown["connect"]["vault"]["state"], "not_shared");
    assert_eq!(shown["links"][0]["mine"], true);
    assert_eq!(shown["links"][0]["state"], "live");
    assert_eq!(shown["links"][0]["opens"], 0);

    let gone = json!({"op": "link_revoke", "vault_id": phone.vault, "uuid": "no-such-link"});
    assert_eq!(fails(&phone.core, gone), "not_found");
    assert_eq!(connect.link_bodies().len(), 1);

    call(&phone.core, revoke.clone());
    assert!(connect.link_bodies().is_empty());
    assert_eq!(phone.sharing(billing, true)["links"], json!([]));
    // Again: it is over already.
    call(&phone.core, revoke);
}

#[test]
fn the_autofill_extension_reads_and_changes_no_sharing() {
    let dir = TempDir::new().expect("dir");
    let config = json!({"data_dir": dir.path(), "role": "autofill"});
    let core = Core::new(&config.to_string()).expect("core");
    for op in [
        "sharing",
        "link_revoke",
        "item_move_review",
        "item_move_apply",
    ] {
        assert_eq!(fails(&core, json!({"op": op})), "not_allowed", "{op}");
    }
}
