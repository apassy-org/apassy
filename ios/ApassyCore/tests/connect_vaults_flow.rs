//! Opening a vault of the iPhone's own Apassy Connect account from the account, and its sync
//! after it (`src/core/connect_vaults.rs`; connect-account-v1 section 8). The Mac is the app's
//! own Connect client and relay sync. Connect is the in-process fake of the app's tests, with
//! the fake relay behind its vault stores. Synthetic values only; nothing leaves the loopback.

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;
#[path = "../../../tests/common/fake_relay.rs"]
mod fake_relay;
#[path = "common/questions_fixture.rs"]
mod questions_fixture;
#[path = "common/questions_relay.rs"]
mod questions_relay;

/// The fakes read the app's sync module under this name.
use apassy::sync as relay_api;

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerCheck, OwnerGate};
use apassy::connect::{
    AccountSigner, ConnectAccount, ConnectClient, DeviceLink, MemoryKeyStore, account_file,
    signer_policy,
};
use apassy::contracts::CredentialKind;
use apassy::sync::{DeviceKey, HeadFields, RelayConfig, RelaySync, SyncError, sha256_hex};
use apassy::vault::{Field, ItemDraft, SecretValue, TrustedDeviceKind, Vault};
use apassy_core::Core;
use fake_connect::{FakeConnect, StoreGuard, StoreRelay};
use fake_relay::{FakeRelay, StoredHead};
use serde_json::{Value, json};
use tempfile::TempDir;

const PASS: &str = "synthetic-connect-pass";

/// As `tests/common/mod.rs`, which this crate cannot include.
impl StoreRelay for FakeRelay {
    fn url(&self) -> String {
        self.url.clone()
    }
    fn set_origin(&self, origin: &str) {
        FakeRelay::set_origin(self, origin);
    }
    fn add_store_team(
        &self,
        team_id: &str,
        name: &str,
        device_name: &str,
        public_key: &[u8],
    ) -> u64 {
        FakeRelay::add_store_team(self, team_id, name, device_name, public_key)
    }
    fn add_store_device(&self, team_id: &str, device_name: &str, public_key: &[u8]) -> u64 {
        FakeRelay::add_store_device(self, team_id, device_name, public_key)
    }
    fn remove_team(&self, team_id: &str) {
        FakeRelay::remove_team(self, team_id);
    }
    fn set_team_sync_bytes(&self, team_id: &str, bytes: u64) {
        FakeRelay::set_team_sync_bytes(self, team_id, bytes);
    }
    fn set_store_guard(&self, guard: StoreGuard) {
        FakeRelay::set_store_guard(self, guard);
    }
}

fn item(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".to_owned(),
            value: SecretValue::new(format!("SYNTH-{title}")),
            secret: true,
        }],
    }
}

/// The Mac: its account, its vault "Personal" in a store of the account.
struct Mac {
    dir: TempDir,
    account: ConnectAccount,
    vault: Vault,
    sync: RelaySync,
    team: String,
    vault_id: String,
}

struct Phone {
    dir: TempDir,
    core: Core,
}

struct World {
    connect: FakeConnect,
    relay: Arc<FakeRelay>,
    mac: Mac,
    phone: Phone,
}

fn call(core: &Core, request: Value) -> Value {
    let answer: Value = serde_json::from_str(&core.call(&request.to_string())).expect("json");
    assert_eq!(answer["ok"], true, "{} -> {answer}", request["op"]);
    answer["result"].clone()
}

fn fail(core: &Core, request: Value) -> String {
    let answer: Value = serde_json::from_str(&core.call(&request.to_string())).expect("json");
    assert_eq!(answer["ok"], false, "{} -> {answer}", request["op"]);
    answer["error"]["code"].as_str().expect("code").to_owned()
}

fn new_mac(connect: &FakeConnect) -> Mac {
    let dir = TempDir::new().expect("dir");
    let store = MemoryKeyStore::new();
    let client = ConnectClient::new(&connect.url).expect("client");
    let (mut account, _recovery) = ConnectAccount::create(
        client,
        &store,
        &account_file(dir.path()),
        "Synthetic Owner",
        "Synthetic MacBook",
    )
    .expect("account");
    connect.entitle(&account.state().account_id);
    let path = dir.path().join("vault.db");
    let mut vault = Vault::create(&path, PASS).expect("vault");
    vault.unlock(PASS).expect("unlock");
    vault.add(item("Alpha")).expect("add");
    let sync = RelaySync::new(RelayConfig::in_data_dir(
        dir.path(),
        &path,
        &connect.url,
        "vault",
    ));
    let team = sync
        .enable_on_connect(&mut vault, &mut account, "Personal")
        .expect("enable")
        .team_id;
    let vault_id = vault.sync_identity().expect("identity").vault_id;
    Mac {
        dir,
        account,
        vault,
        sync,
        team,
        vault_id,
    }
}

impl Mac {
    /// Save an item and push it.
    fn add(&mut self, title: &str) {
        self.vault.add(item(title)).expect("add");
        assert!(self.sync.sync(&mut self.vault).expect("sync").pushed);
    }

    fn titles(&self) -> Vec<String> {
        let mut titles: Vec<String> = self
            .vault
            .search("")
            .expect("search")
            .into_iter()
            .map(|item| item.title)
            .collect();
        titles.sort();
        titles
    }

    /// As the sync worker of the Mac: the newer devices of the account join the store.
    fn register_devices(&mut self) {
        self.sync
            .register_account_devices(&mut self.account)
            .expect("register");
    }

    /// As the account feed of the Mac after a refresh: the signers of the device list that
    /// verified, and when it was asked, go to the relay sync. Without it the Mac knows only
    /// the devices of the time when it turned the sync on.
    fn hand_over_signers(&mut self) {
        let asked = Instant::now();
        let view = self.account.view().expect("the device list");
        assert!(view.list_verified);
        self.sync
            .set_account_signers(Some(signer_policy(self.account.state())));
        self.sync.note_device_list(asked);
    }

    /// The owner check that adds a device, with a vault of its own.
    fn confirm(&mut self, link: &DeviceLink) {
        let dir = TempDir::new().expect("dir");
        let mut vault = Vault::create(&dir.path().join("owner.db"), PASS).expect("vault");
        vault.unlock(PASS).expect("unlock");
        let slot: SharedVault = Arc::new(Mutex::new(Some(vault)));
        let gate = OwnerGate::new(Arc::clone(&slot), None);
        let pending = self.account.pending_joins(link).expect("pending");
        let action = pending[0].owner_action(&self.account.state().account_id);
        let proof = gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .expect("owner check");
        let epoch = slot.lock().unwrap().as_ref().expect("vault").epoch();
        self.account
            .confirm_join(link, &pending[0], proof, &epoch)
            .expect("confirm");
    }
}

fn new_phone(connect: &FakeConnect) -> Phone {
    let dir = TempDir::new().expect("dir");
    let config = json!({"data_dir": dir.path(), "device_name": "Synthetic iPhone",
                        "role": "app", "connect_url": connect.url});
    let core = Core::new(&config.to_string()).expect("core");
    assert!(core.set_account_key_store(Arc::new(MemoryKeyStore::new())));
    Phone { dir, core }
}

impl Phone {
    fn join(&self, mac: &mut Mac) {
        let link = mac.account.start_link().expect("link");
        call(
            &self.core,
            json!({"op": "connect_join", "link": link.code()}),
        );
        mac.confirm(&link);
        let joined = call(&self.core, json!({"op": "connect_join_poll"}));
        assert_eq!(joined["state"], "confirmed");
    }

    fn rows(&self) -> Vec<Value> {
        let answer = call(&self.core, json!({"op": "connect_vaults"}));
        assert_eq!(answer["signed_in"], true);
        answer["vaults"].as_array().expect("vaults").clone()
    }

    fn download(&self, team: &str) -> Value {
        call(
            &self.core,
            json!({"op": "connect_vault_download", "team_id": team}),
        )
    }

    fn open(&self, team: &str) -> Value {
        self.download(team);
        call(
            &self.core,
            json!({"op": "connect_vault_open", "team_id": team, "passphrase": PASS}),
        )
    }

    fn sync(&self) -> Value {
        call(&self.core, json!({"op": "sync"}))["status"].clone()
    }

    fn titles(&self) -> Vec<String> {
        self.titles_in(json!({"op": "items"}))
    }

    fn titles_in(&self, request: Value) -> Vec<String> {
        let mut titles: Vec<String> = call(&self.core, request)["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|row| row["title"].as_str().expect("title").to_owned())
            .collect();
        titles.sort();
        titles
    }

    fn vault_file(&self, id: &str) -> PathBuf {
        self.dir.path().join("vaults").join(format!("{id}.apassy"))
    }

    fn vault_count(&self) -> usize {
        call(&self.core, json!({"op": "info"}))["vaults"]
            .as_array()
            .expect("vaults")
            .len()
    }

    /// No copy, staged vault, or state of an opening is left.
    fn assert_nothing_staged(&self) {
        assert_eq!(self.staged(), Vec::<String>::new());
    }

    /// Only the checked copy of the last download is left, for another try.
    fn assert_only_the_copy_waits(&self) {
        let staged = self.staged();
        assert!(
            matches!(staged.as_slice(), [copy] if copy.starts_with("sync/.connect-open-")),
            "{staged:?}"
        );
    }

    fn staged(&self) -> Vec<String> {
        let mut staged = Vec::new();
        for folder in ["vaults", "sync"] {
            for entry in fs::read_dir(self.dir.path().join(folder)).expect("folder") {
                let name = entry.expect("entry").file_name();
                let name = name.to_str().expect("name").to_owned();
                if [".new-", "new-", ".connect-open-", "icloud-import-"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
                {
                    staged.push(format!("{folder}/{name}"));
                }
            }
        }
        staged
    }
}

/// The Mac with its store, and an iPhone on the same account that the store holds.
fn world() -> World {
    let relay = Arc::new(FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let mut mac = new_mac(&connect);
    let phone = new_phone(&connect);
    phone.join(&mut mac);
    mac.register_devices();
    mac.hand_over_signers();
    World {
        connect,
        relay,
        mac,
        phone,
    }
}

#[test]
fn a_vault_of_the_account_opens_and_syncs_both_ways_also_after_a_lock() {
    let mut w = world();
    let rows = w.phone.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "Personal");
    assert_eq!(rows[0]["vault_id"], w.mac.vault_id);
    assert_eq!(rows[0]["state"], "ready");

    let opened = w.phone.open(&w.mac.team);
    assert_eq!(opened["unlocked"], true);
    assert_eq!(opened["vault"]["id"], w.mac.vault_id);
    assert_eq!(opened["vault"]["sync_source"], "connect");
    assert_eq!(opened["vault"]["relay_url"], w.connect.url);
    assert_eq!(w.phone.titles(), ["Alpha"]);
    w.phone.assert_nothing_staged();
    assert_eq!(w.phone.rows()[0]["state"], "here");

    // The Mac's change comes here, and the iPhone's goes to the Mac.
    w.mac.add("Beta");
    assert_eq!(w.phone.sync()["state"], "ok");
    assert_eq!(w.phone.titles(), ["Alpha", "Beta"]);
    call(
        &w.phone.core,
        json!({"op": "save", "id": null, "revision": null, "item":
            {"title": "Gamma", "kind": "api_key", "fields": [
                {"name": "service", "value": "synthetic", "secret": false},
                {"name": "token", "value": "SYNTH-gamma", "secret": true}]}}),
    );
    let pushed = w.phone.sync();
    assert_eq!(pushed["state"], "ok");
    assert_eq!(pushed["pushed"], true);
    w.mac.sync.sync(&mut w.mac.vault).expect("the Mac merges");
    assert_eq!(w.mac.titles(), ["Alpha", "Beta", "Gamma"]);

    // A lock takes the account key out of memory; the next session gets it again.
    call(&w.phone.core, json!({"op": "lock"}));
    assert_eq!(fail(&w.phone.core, json!({"op": "sync"})), "locked");
    w.mac.add("Delta");
    call(&w.phone.core, json!({"op": "unlock", "passphrase": PASS}));
    assert_eq!(w.phone.sync()["state"], "ok");
    assert_eq!(w.phone.titles(), ["Alpha", "Beta", "Delta", "Gamma"]);
    let waited = call(&w.phone.core, json!({"op": "sync_wait", "timeout": 1}));
    assert_eq!(waited["changed"], false);

    // The vault list holds no key and no passphrase.
    let list = fs::read_to_string(w.phone.dir.path().join("phone.json")).expect("list");
    assert!(!list.contains(PASS) && !list.contains("key"));
}

/// The names and the JSON types of a value. The rows of a list have one shape.
fn shape(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| (name.clone(), shape(value)))
            .collect(),
        Value::Array(rows) => {
            let mut shapes: Vec<Value> = rows.iter().map(shape).collect();
            shapes.dedup();
            Value::Array(shapes)
        }
        Value::String(_) => json!("string"),
        Value::Number(_) => json!("number"),
        Value::Bool(_) => json!("bool"),
        Value::Null => Value::Null,
    }
}

/// The four calls answer as the examples of the contract (ios-core-v1 section 5.14a), which
/// the Swift side decodes.
#[test]
fn the_calls_answer_in_the_shape_of_the_contract() {
    let cases: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/ios-core-v1/connect-vaults.json"
    ))
    .expect("fixture");
    let w = world();
    let ask = |core: &Core, name: &str| -> Value {
        let mut request = cases[name]["request"].clone();
        if request.get("team_id").is_some() {
            request["team_id"] = json!(w.mac.team);
        }
        serde_json::from_str(&core.call(&request.to_string())).expect("json")
    };
    let signed_out = "connect_vaults_signed_out";
    assert_eq!(
        ask(&new_phone(&w.connect).core, signed_out),
        cases[signed_out]["response"]
    );
    for name in [
        "connect_vaults",
        "connect_vault_download",
        "connect_vault_open_wrong_passphrase",
        "connect_vault_open",
        "connect_vault_cancel",
    ] {
        let answer = ask(&w.phone.core, name);
        let example = &cases[name]["response"];
        assert_eq!(shape(&answer), shape(example), "{name}: {answer}");
        assert_eq!(answer["error"], example["error"], "{name}");
    }
}

#[test]
fn an_iphone_without_an_account_lists_nothing() {
    let connect = FakeConnect::start();
    let phone = new_phone(&connect);
    let answer = call(&phone.core, json!({"op": "connect_vaults"}));
    assert_eq!(answer["signed_in"], false);
    assert_eq!(answer["vaults"], json!([]));
    assert_eq!(
        fail(
            &phone.core,
            json!({"op": "connect_vault_download", "team_id": "t_7k2m5q4x3c"})
        ),
        "removed"
    );
}

#[test]
fn a_store_without_this_iphone_waits_for_the_mac() {
    let relay = Arc::new(FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let mut mac = new_mac(&connect);
    let phone = new_phone(&connect);
    phone.join(&mut mac);
    // The Mac did not add the iPhone to the store yet.
    assert_eq!(phone.rows()[0]["state"], "waiting");
    let team = mac.team.clone();
    let download = json!({"op": "connect_vault_download", "team_id": team});
    assert_eq!(fail(&phone.core, download), "waits_for_device");
    assert_eq!(phone.vault_count(), 0);

    mac.register_devices();
    assert_eq!(phone.rows()[0]["state"], "ready");
    assert_eq!(phone.open(&team)["unlocked"], true);
}

#[test]
fn a_wrong_passphrase_keeps_the_copy_and_a_cancel_or_a_lock_drops_it() {
    let w = world();
    let open = |passphrase: &str| json!({"op": "connect_vault_open", "team_id": w.mac.team, "passphrase": passphrase});
    // Nothing was downloaded.
    assert_eq!(fail(&w.phone.core, open(PASS)), "invalid_input");

    w.phone.download(&w.mac.team);
    assert_eq!(
        fail(&w.phone.core, open("synthetic-wrong-pass")),
        "wrong_passphrase"
    );
    assert_eq!(w.phone.vault_count(), 0);
    call(&w.phone.core, json!({"op": "connect_vault_cancel"}));
    assert_eq!(fail(&w.phone.core, open(PASS)), "invalid_input");
    w.phone.assert_nothing_staged();

    for end in ["lock", "suspend"] {
        w.phone.download(&w.mac.team);
        call(&w.phone.core, json!({"op": end}));
        assert_eq!(fail(&w.phone.core, open(PASS)), "invalid_input");
        w.phone.assert_nothing_staged();
    }

    w.phone.download(&w.mac.team);
    assert_eq!(
        fail(&w.phone.core, open("synthetic-wrong-pass")),
        "wrong_passphrase"
    );
    assert_eq!(call(&w.phone.core, open(PASS))["unlocked"], true);
}

#[test]
fn a_vault_or_a_file_that_is_here_is_never_replaced() {
    let w = world();
    call(
        &w.phone.core,
        json!({"op": "create_local_vault", "name": "Personal", "passphrase": "synthetic-local-pass"}),
    );
    // A file that no entry names.
    let file = w.phone.vault_file(&w.mac.vault_id);
    fs::write(&file, b"synthetic leftover").expect("write");
    w.phone.download(&w.mac.team);
    let open = json!({"op": "connect_vault_open", "team_id": w.mac.team, "passphrase": PASS});
    assert_eq!(fail(&w.phone.core, open.clone()), "io");
    assert_eq!(fs::read(&file).expect("read"), b"synthetic leftover");
    assert_eq!(w.phone.vault_count(), 1);
    fs::remove_file(&file).expect("remove");

    // The copy still waits. The new vault gets a name of its own.
    let opened = call(&w.phone.core, open);
    assert_eq!(opened["vault"]["name"], "Personal 2");
    assert_eq!(w.phone.vault_count(), 2);
    let again = json!({"op": "connect_vault_download", "team_id": w.mac.team});
    assert_eq!(fail(&w.phone.core, again), "exists");
    assert_eq!(w.phone.titles(), ["Alpha"]);
}

/// The next head of the store, signed by `signer` as the store device `number`.
fn head_by(w: &mut World, signer: &AccountSigner, number: u64) -> (StoredHead, Vec<u8>) {
    let last = w.relay.heads_of(&w.mac.team).pop().expect("head");
    let path = w.mac.dir.path().join("forged");
    w.mac
        .vault
        .write_sync_copy(&path, "Synthetic")
        .expect("copy");
    let bytes = fs::read(&path).expect("read");
    fs::remove_file(&path).expect("remove");
    let signed = signer
        .sign_head(HeadFields {
            version: last.version + 1,
            previous: last.hash(),
            snapshot_sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
            device_id: number,
            ..HeadFields::parse(&last.text).expect("fields")
        })
        .expect("sign");
    let head = StoredHead {
        version: last.version + 1,
        text: signed.text,
        signature: signed.signature,
        device_id: number,
    };
    (head, bytes)
}

/// A device that Connect lists in the account and the store, but that no device signed for.
fn planted_device(w: &World) -> (AccountSigner, u64) {
    let signer = AccountSigner::with_key(DeviceKey::generate().expect("key"));
    let account = w.mac.account.state().account_id.clone();
    let device = w
        .connect
        .insert_device(&account, "Planted", signer.public_key());
    let number = w.connect.list_in_store(&w.mac.team, &device);
    (signer, number)
}

#[test]
fn a_copy_that_a_planted_device_signed_is_refused() {
    let mut w = world();
    let (signer, number) = planted_device(&w);
    let forged = head_by(&mut w, &signer, number);
    w.relay.replace_store_from(&w.mac.team, vec![forged]);
    let download = json!({"op": "connect_vault_download", "team_id": w.mac.team});
    assert_eq!(fail(&w.phone.core, download), "damaged");
    assert_eq!(w.phone.vault_count(), 0);
    w.phone.assert_nothing_staged();
}

#[test]
fn a_later_head_of_a_planted_device_is_not_merged() {
    let mut w = world();
    w.phone.open(&w.mac.team);
    assert_eq!(w.phone.sync()["state"], "ok");
    let (signer, number) = planted_device(&w);
    w.mac.vault.add(item("Forged")).expect("add");
    let forged = head_by(&mut w, &signer, number);
    w.relay.replace_store_from(&w.mac.team, vec![forged]);
    // The device list is read again, still does not hold the key, and the head is refused.
    let status = w.phone.sync();
    assert!(
        matches!(status["state"].as_str(), Some("damaged" | "forked_copy")),
        "{status}"
    );
    assert_eq!(w.phone.titles(), ["Alpha"]);
}

/// The Mac turned the sync on before the iPhone joined: it merges nothing of the iPhone until
/// a device list that verified holds its key.
#[test]
fn the_mac_merges_a_new_iphone_only_after_its_verified_list() {
    let relay = Arc::new(FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
    let mut mac = new_mac(&connect);
    let phone = new_phone(&connect);
    phone.join(&mut mac);
    mac.register_devices();
    phone.open(&mac.team);
    call(
        &phone.core,
        json!({"op": "save", "id": null, "revision": null, "item":
            {"title": "Gamma", "kind": "api_key", "fields": [
                {"name": "service", "value": "synthetic", "secret": false},
                {"name": "token", "value": "SYNTH-gamma", "secret": true}]}}),
    );
    assert_eq!(phone.sync()["pushed"], true);

    // The store lists the iPhone, and that alone gives its key no trust.
    assert_eq!(
        mac.sync.sync(&mut mac.vault).unwrap_err(),
        SyncError::ChecksDeviceList
    );
    assert_eq!(mac.titles(), ["Alpha"]);

    mac.hand_over_signers();
    mac.sync.sync(&mut mac.vault).expect("the Mac merges");
    assert_eq!(mac.titles(), ["Alpha", "Gamma"]);
}

/// A device that Connect lists, but that no device of the account signed for, gets no trust
/// from the hand-over: the fresh list ends the wait with a refusal.
#[test]
fn the_mac_refuses_a_planted_device_after_a_fresh_list() {
    let mut w = world();
    let (signer, number) = planted_device(&w);
    let forged = head_by(&mut w, &signer, number);
    w.relay.replace_store_from(&w.mac.team, vec![forged]);
    assert_eq!(
        w.mac.sync.sync(&mut w.mac.vault).unwrap_err(),
        SyncError::ChecksDeviceList
    );
    w.mac.hand_over_signers();
    assert_eq!(
        w.mac.sync.sync(&mut w.mac.vault).unwrap_err(),
        SyncError::Damaged
    );
}

#[test]
fn a_vault_shared_with_other_people_is_listed_and_not_opened() {
    let w = world();
    let other = new_mac(&w.connect);
    let device = other.account.state().device_id.clone();
    w.connect.list_in_store(&w.mac.team, &device);
    // Only the store of the own account shows, not the one of the other account.
    let rows = w.phone.rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["state"], "shared");
    let download = json!({"op": "connect_vault_download", "team_id": w.mac.team});
    assert_eq!(fail(&w.phone.core, download), "not_allowed");
    let foreign = json!({"op": "connect_vault_download", "team_id": other.team});
    assert_eq!(fail(&w.phone.core, foreign), "invalid_input");
}

#[test]
fn an_account_that_left_ends_the_sync_and_keeps_the_vault() {
    let mut w = world();
    w.phone.open(&w.mac.team);
    assert_eq!(w.phone.sync()["state"], "ok");
    call(&w.phone.core, json!({"op": "connect_forget"}));
    w.mac.add("Beta");
    let status = w.phone.sync();
    assert_eq!(status["state"], "removed");
    assert_eq!(w.phone.titles(), ["Alpha"]);

    // The iPhone joins again with a new key: the store holds the earlier one.
    w.phone.join(&mut w.mac);
    assert_eq!(w.phone.sync()["state"], "removed");
    assert_eq!(w.phone.titles(), ["Alpha"]);

    // Removing it asks Connect nothing; then it opens again from the account.
    w.mac.register_devices();
    call(
        &w.phone.core,
        json!({"op": "remove_vault", "vault_id": w.mac.vault_id}),
    );
    assert_eq!(w.phone.open(&w.mac.team)["unlocked"], true);
    assert_eq!(w.phone.titles(), ["Alpha", "Beta"]);
}

#[test]
fn the_account_changed_between_the_download_and_the_passphrase() {
    let w = world();
    w.phone.download(&w.mac.team);
    call(&w.phone.core, json!({"op": "connect_forget"}));
    let open = json!({"op": "connect_vault_open", "team_id": w.mac.team, "passphrase": PASS});
    assert_eq!(fail(&w.phone.core, open), "invalid_input");
    assert_eq!(w.phone.vault_count(), 0);
    w.phone.assert_nothing_staged();
}

#[test]
fn a_connect_vault_syncs_beside_the_active_one() {
    let mut w = world();
    w.phone.open(&w.mac.team);
    let local = call(
        &w.phone.core,
        json!({"op": "create_local_vault", "name": "Local", "passphrase": "synthetic-local-pass"}),
    );
    assert_ne!(local["vault"]["id"], w.mac.vault_id);
    let id = w.mac.vault_id.clone();
    call(
        &w.phone.core,
        json!({"op": "multi_vault_unlock", "vault_id": id, "passphrase": PASS}),
    );
    w.mac.add("Beta");
    let synced = call(
        &w.phone.core,
        json!({"op": "multi_vault_sync", "vault_id": id}),
    );
    assert_eq!(synced["synced"], true);
    assert_eq!(synced["changed"], true);
    assert_eq!(
        w.phone.titles_in(json!({"op": "items", "in_vault": id})),
        ["Alpha", "Beta"]
    );

    // The switch ends its session; as the active vault it gets the key again.
    call(
        &w.phone.core,
        json!({"op": "multi_vault_activate", "vault_id": id}),
    );
    w.mac.add("Gamma");
    assert_eq!(w.phone.sync()["state"], "ok");
    assert_eq!(w.phone.titles(), ["Alpha", "Beta", "Gamma"]);
}

/// The sync row of a vault of the account has no private key: the vault has no questions
/// team, and that is no error.
#[test]
fn a_connect_vault_brings_no_questions_team() {
    let w = world();
    w.phone.open(&w.mac.team);
    let list = call(&w.phone.core, json!({"op": "questions_list"}));
    assert_eq!(list["questions"], json!([]));
}

/// While a vault of the account is active, the questions of another vault still come.
#[test]
fn the_questions_of_another_vault_go_on_beside_an_active_connect_vault() {
    use questions_fixture::{ANSWER_PUBLIC, ASKER, CARD, QID, QUESTION_KEY, TEAM, post};

    let w = world();
    let core = &w.phone.core;
    let created = call(
        core,
        json!({"op": "create_local_vault", "name": "Home", "passphrase": PASS}),
    );
    let home = created["vault"]["id"].as_str().expect("id").to_owned();
    call(core, json!({"op": "lock"}));
    // The question key and the row of the asking Mac, as the sync of that Mac brings them.
    let file = w.phone.vault_file(&home);
    {
        let conn = rusqlite::Connection::open(&file).expect("file");
        conn.pragma_update(None, "key", PASS).expect("key");
        conn.execute(
            "INSERT INTO vault_secret (name, value, updated_at, updated_by) VALUES ('question-key-v1', ?1, 1, 'mac')",
            [QUESTION_KEY.as_slice()],
        )
        .expect("question key");
    }
    let mac_key = DeviceKey::generate().expect("key");
    {
        let mut vault = Vault::open(&file).expect("vault");
        vault.unlock(PASS).expect("unlock");
        vault
            .register_trusted_device(
                ASKER,
                "MacBook Pro",
                TrustedDeviceKind::Mac,
                mac_key.public_key(),
                None,
            )
            .expect("row");
        vault
            .set_trusted_device_relay_id(ASKER, TEAM, 1)
            .expect("relay id");
    }
    call(core, json!({"op": "unlock", "passphrase": PASS}));
    let questions = questions_relay::QuestionsRelay::start(TEAM, mac_key.public_key());
    let (link, _) = questions.link();
    call(
        core,
        json!({"op": "join_attach", "link": link, "answer_key": ANSWER_PUBLIC}),
    );
    questions.confirm_links();
    let attached = call(core, json!({"op": "join_attach_poll"}));
    assert_eq!(attached["state"], "attached");

    w.phone.open(&w.mac.team);
    let info = call(core, json!({"op": "info"}));
    assert_eq!(info["selected"], w.mac.vault_id.as_str());

    // The question comes only now, so the list has to ask the relay of the other vault.
    let expires = questions_relay::now() + 300;
    post(&questions, &QUESTION_KEY, QID, CARD, expires);
    let list = call(core, json!({"op": "questions_list"}));
    assert_eq!(list["status"]["enabled"], false);
    let rows = list["questions"].as_array().expect("questions");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["qid"], QID);
    assert_eq!(rows[0]["vault_id"], home.as_str());
    let vaults = list["vaults"].as_array().expect("vaults");
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0]["vault_id"], home.as_str());
    assert_eq!(vaults[0]["error"], Value::Null);
    call(core, json!({"op": "access_requests_list"}));
    call(core, json!({"op": "credential_requests_list"}));
}

/// The vault that is open, and the one that the app shows.
fn selected(phone: &Phone) -> (String, bool) {
    let info = call(&phone.core, json!({"op": "info"}));
    (
        info["selected"].as_str().expect("selected").to_owned(),
        info["unlocked"].as_bool().expect("unlocked"),
    )
}

fn new_local(phone: &Phone, name: &str) -> String {
    let made = call(
        &phone.core,
        json!({"op": "create_local_vault", "name": name, "passphrase": PASS}),
    );
    made["vault"]["id"].as_str().expect("id").to_owned()
}

/// An opening that fails at any step adds nothing, and the vault that is open stays open. The copy
/// waits for another try.
#[test]
fn an_opening_that_fails_leaves_the_open_vault_as_it_is() {
    let mut w = world();
    let home = new_local(&w.phone, "Home");
    call(
        &w.phone.core,
        json!({"op": "save", "item": {"title": "Kept", "kind": "login", "fields": [
            {"name": "username", "value": "synthetic", "secret": false},
            {"name": "password", "value": "synthetic-value", "secret": true}]}}),
    );
    w.phone.download(&w.mac.team);
    let open = json!({"op": "connect_vault_open", "team_id": w.mac.team, "passphrase": PASS});
    for step in ["marked", "linked", "named", "opened", "list-write"] {
        w.phone.core.set_test_steps(move |name| name != step);
        assert_eq!(fail(&w.phone.core, open.clone()), "io", "{step}");
        assert_eq!(selected(&w.phone), (home.clone(), true), "{step}");
        assert_eq!(w.phone.titles(), ["Kept"], "{step}");
        assert_eq!(w.phone.vault_count(), 1, "{step}");
        assert!(!w.phone.vault_file(&w.mac.vault_id).exists(), "{step}");
        let state = format!("sync/{}.json", w.mac.vault_id);
        assert!(!w.phone.dir.path().join(state).exists(), "{step}");
        w.phone.assert_only_the_copy_waits();
    }
    w.phone.core.set_test_steps(|_| true);
    assert_eq!(call(&w.phone.core, open)["unlocked"], true);
    assert_eq!(selected(&w.phone), (w.mac.vault_id.clone(), true));
    assert_eq!(w.phone.titles(), ["Alpha"]);
    // It syncs with the store of this vault.
    w.mac.add("Beta");
    assert_eq!(w.phone.sync()["state"], "ok");
    assert_eq!(w.phone.titles(), ["Alpha", "Beta"]);
}

/// Another vault is selected while the copy opens: its passphrase is the same one, and still the
/// opening unlocks no other vault than its own.
#[test]
fn a_selection_during_an_opening_gets_no_passphrase() {
    let w = world();
    let first = new_local(&w.phone, "First");
    let _second = new_local(&w.phone, "Second");
    w.phone.download(&w.mac.team);
    let open = json!({"op": "connect_vault_open", "team_id": w.mac.team, "passphrase": PASS});
    for step in ["marked", "named"] {
        let (at_step, reached) = std::sync::mpsc::channel();
        let (go_on, wait) = std::sync::mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        w.phone.core.set_test_steps(move |name| {
            if name == step {
                at_step.send(()).expect("the test");
                wait.lock().unwrap().recv().expect("the test");
            }
            true
        });
        std::thread::scope(|scope| {
            let opening = scope.spawn(|| fail(&w.phone.core, open.clone()));
            reached.recv().expect("the step");
            call(&w.phone.core, json!({"op": "select", "vault_id": first}));
            go_on.send(()).expect("the opening");
            assert_eq!(opening.join().expect("the opening"), "cancelled", "{step}");
        });
        assert_eq!(selected(&w.phone), (first.clone(), false), "{step}");
        assert_eq!(w.phone.vault_count(), 2, "{step}");
        w.phone.assert_only_the_copy_waits();
    }
    w.phone.core.set_test_steps(|_| true);
    assert_eq!(call(&w.phone.core, open)["unlocked"], true);
    assert_eq!(selected(&w.phone), (w.mac.vault_id.clone(), true));
}

/// The app ended while the files of the vault had their names and the list did not: the next start
/// removes both, so the vault can be opened again.
#[test]
fn a_crash_during_an_opening_leaves_no_file_in_the_way() {
    let w = world();
    let Phone { dir, core } = w.phone;
    let file = dir.path().join(format!("vaults/{}.apassy", w.mac.vault_id));
    let state = dir.path().join(format!("sync/{}.json", w.mac.vault_id));
    let meta = {
        fs::write(&file, b"synthetic half-made vault").expect("vault");
        fs::write(&state, b"{}").expect("state");
        fs::metadata(&file).expect("meta")
    };
    use std::os::unix::fs::MetadataExt;
    let marker = dir
        .path()
        .join(format!("sync/icloud-import-{}.json", w.mac.vault_id));
    fs::write(
        &marker,
        json!({"id": w.mac.vault_id, "device": meta.dev(), "inode": meta.ino()}).to_string(),
    )
    .expect("marker");
    core.shutdown();
    drop(core);
    let config = json!({"data_dir": dir.path(), "device_name": "Synthetic iPhone",
                        "role": "app", "connect_url": w.connect.url});
    let _core = Core::new(&config.to_string()).expect("core");
    for left in [&file, &state, &marker] {
        assert!(!left.exists(), "{} is left", left.display());
    }
}
