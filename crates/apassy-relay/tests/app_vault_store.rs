//! The app's sync of a vault through Apassy Connect against this relay (contract
//! connect-account-v1 sections 7.5 and 8; docs/SPEC.md section 33): the real `src/connect`
//! client and the real relay sync of the app (`apassy::sync::RelaySync`) on a relay with the
//! account routes. A second device of the same account gets the vault from the store that
//! lists it, with no link and no local copy; the relay makes no device link for a store;
//! and a device that is behind a head of a device that left waits until a live device
//! signs over it. Each test starts its own relay on a free loopback port in a temporary
//! directory. Synthetic values only.

#[path = "common/relay.rs"]
mod relay;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof};
use apassy::connect::{
    ConnectAccount, ConnectClient, JoinPoll, JoinRequest, MemoryKeyStore, account_file,
    signer_policy,
};
use apassy::contracts::CredentialKind;
use apassy::sync::{RelayConfig as AppRelayConfig, RelaySync, SyncError};
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_relay::api::PlanView;
use apassy_relay::config::{ConnectConfig, ConnectSigningKey, EdgeMode, UpstreamOptions};
use apassy_relay::server::account::Plans;
use apassy_relay::server::store::Store;
use relay::{TestRelay, start_with};

const PASS: &str = "synthetic-connect-pass";

/// The synthetic ML-DSA-65 seed bytes 32 to 63 as a PKCS#8 v1 DER file: the entitlement key.
fn signing_key() -> ConnectSigningKey {
    let pair = aws_lc_rs::signature::PqdsaKeyPair::from_seed(
        &aws_lc_rs::signature::ML_DSA_65_SIGNING,
        &(32u8..64).collect::<Vec<_>>(),
    )
    .unwrap();
    ConnectSigningKey::from_file_bytes(pair.to_pkcs8v1().unwrap().as_ref()).expect("signing key")
}

/// The plans of the tests: every account that a test entitles has Connect Personal.
#[derive(Default)]
struct TestPlans(Mutex<HashMap<String, PlanView>>);

impl Plans for TestPlans {
    fn plan(
        &self,
        _directory: &Store,
        account: &str,
        _now: u64,
    ) -> apassy_relay::error::RelayResult<PlanView> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(account)
            .cloned()
            .unwrap_or_else(PlanView::none))
    }
}

fn entitled() -> PlanView {
    PlanView {
        plan: Some("personal".into()),
        status: "active".into(),
        entitled: true,
        interval: Some("month".into()),
        quantity: Some(1),
        ..PlanView::none()
    }
}

/// A relay with the account routes and the plans of the test.
fn connect() -> (TestRelay, Arc<TestPlans>) {
    let relay = start_with(
        |cfg| {
            cfg.connect = ConnectConfig::accounts(Some(signing_key()));
            cfg.edge = EdgeMode::Off;
        },
        UpstreamOptions::default(),
    );
    let plans = Arc::new(TestPlans::default());
    relay.hub().set_plans(plans.clone());
    (relay, plans)
}

/// One device of the app: its data folder, its key store, its account file, and the
/// relay sync of its vault for the Connect origin.
struct AppDevice {
    _dir: tempfile::TempDir,
    data: PathBuf,
    store: MemoryKeyStore,
    path: PathBuf,
    vault_path: PathBuf,
    sync: RelaySync,
}

fn app_device(origin: &str) -> AppDevice {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("Apassy");
    std::fs::create_dir_all(&data).unwrap();
    let vault_path = data.join("vault.db");
    AppDevice {
        sync: RelaySync::new(AppRelayConfig::in_data_dir(
            &data,
            &vault_path,
            origin,
            "vault",
        )),
        path: account_file(&data),
        store: MemoryKeyStore::new(),
        data,
        vault_path,
        _dir: dir,
    }
}

/// The owner checks of the tests: a vault of their own and its gate.
struct Owner {
    _dir: tempfile::TempDir,
    shared: SharedVault,
    gate: OwnerGate,
}

fn owner() -> Owner {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = Vault::create(&dir.path().join("owner.db"), PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let gate = OwnerGate::new(Arc::clone(&shared), None);
    Owner {
        _dir: dir,
        shared,
        gate,
    }
}

impl Owner {
    fn proof(&self, action: OwnerAction) -> (OwnerProof, [u8; 32]) {
        let proof = self
            .gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .unwrap();
        let epoch = self.shared.lock().unwrap().as_ref().unwrap().epoch();
        (proof, epoch)
    }
}

fn client(relay: &TestRelay) -> ConnectClient {
    ConnectClient::new(&relay.url).unwrap()
}

/// `device` joins the account of `account` with the words and a fresh owner check.
fn join(
    relay: &TestRelay,
    owner: &Owner,
    account: &mut ConnectAccount,
    device: &AppDevice,
    name: &str,
) -> ConnectAccount {
    let link = account.start_link().expect("link");
    let mut request = JoinRequest::start(
        client(relay),
        &device.store,
        &device.path,
        link.code(),
        name,
    )
    .expect("join");
    assert!(matches!(request.poll().expect("poll"), JoinPoll::Waiting));
    let pending = account.pending_joins(&link).expect("pending");
    let (proof, epoch) = owner.proof(pending[0].owner_action(&account.state().account_id));
    account
        .confirm_join(&link, &pending[0], proof, &epoch)
        .expect("confirm");
    match request.poll().expect("poll") {
        JoinPoll::Confirmed(joined) => *joined,
        other => panic!("not confirmed: {other:?}"),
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

fn titles(vault: &Vault) -> Vec<String> {
    let mut titles: Vec<String> = vault
        .search("")
        .unwrap()
        .into_iter()
        .map(|summary| summary.title)
        .collect();
    titles.sort();
    titles
}

/// A vault at `path` that holds the items of the vault at `from` (the same vault id and
/// passphrase), unlocked.
fn copy_of(from: &Path, path: &Path) -> Vault {
    std::fs::copy(from, path).unwrap();
    let mut vault = Vault::open(path).unwrap();
    vault.unlock(PASS).unwrap();
    vault
}

/// The window's hand-over of the account to the relay sync of a vault: the key and the
/// signer policy of the account file.
fn hand_over(device: &AppDevice, account: &ConnectAccount) {
    device
        .sync
        .set_account_signer(Some(account.signer().unwrap()));
    device
        .sync
        .set_account_signers(Some(signer_policy(account.state())));
}

/// Revoke `device_id` from `account` with a fresh owner check.
fn revoke(owner: &Owner, account: &mut ConnectAccount, device_id: &str) {
    let target = account
        .view()
        .unwrap()
        .devices
        .into_iter()
        .find(|device| device.device_id == device_id)
        .expect("the device");
    let (proof, epoch) = owner.proof(account.revoke_action(&target));
    account.revoke(&target, proof, &epoch).expect("revoke");
}

/// A second device of the account, with no copy of the vault, gets it from the store that
/// lists it: a device in the store registers it (`POST /v1/account/vaults/{team}/devices`),
/// then the store join, the download, the adoption with the passphrase, and later syncs in
/// both directions, all against this relay. The relay makes no device link for the store.
#[test]
fn a_second_device_of_the_account_gets_the_vault_from_its_store() {
    let (relay, plans) = connect();
    let owner = owner();
    let a = app_device(&relay.url);
    let b = app_device(&relay.url);
    let (mut account_a, _) = ConnectAccount::create(
        client(&relay),
        &a.store,
        &a.path,
        "Rafal",
        "Synthetic MacBook",
    )
    .expect("create");
    plans
        .0
        .lock()
        .unwrap()
        .insert(account_a.state().account_id.clone(), entitled());
    let mut account_b = join(&relay, &owner, &mut account_a, &b, "Synthetic Mac mini");

    let mut vault_a = Vault::create(&a.vault_path, PASS).unwrap();
    vault_a.unlock(PASS).unwrap();
    vault_a.add(item("Alpha")).unwrap();
    let report = a
        .sync
        .enable_on_connect(&mut vault_a, &mut account_a, "Personal")
        .expect("enable on A");
    assert_eq!(report.registered, vec!["Synthetic Mac mini".to_owned()]);
    let team = report.team_id;
    assert_pq_head_and_classical_write_refused(&relay, &account_a, &team);
    // The relay makes no device link for a vault store.
    assert!(a.sync.create_link(&vault_a).is_err());

    let store = account_b
        .vault_stores()
        .expect("stores")
        .into_iter()
        .find(|store| store.team_id == team)
        .expect("B is in the store");
    assert!(!store.shared);
    let joined = RelaySync::joined_from_store(&mut account_b, &store).expect("joined");
    let download = joined.download(&b.data.join("sync")).expect("download");
    let (vault, _) = b.sync.adopt(&joined, &download, PASS).expect("adopt");
    drop((vault, download, joined));
    hand_over(&b, &account_b);
    let mut vault_b = Vault::open(&b.vault_path).unwrap();
    vault_b.unlock(PASS).unwrap();
    assert_eq!(titles(&vault_b), vec!["Alpha"]);

    vault_a.add(item("Beta")).unwrap();
    assert!(a.sync.sync(&mut vault_a).expect("A").pushed);
    b.sync.sync(&mut vault_b).expect("B merges A");
    assert_eq!(titles(&vault_b), vec!["Alpha", "Beta"]);
    vault_b.add(item("Gamma")).unwrap();
    assert!(b.sync.sync(&mut vault_b).expect("B").pushed);
    a.sync.sync(&mut vault_a).expect("A merges B");
    assert_eq!(titles(&vault_a), vec!["Alpha", "Beta", "Gamma"]);
}

/// A long-lived store: this relay keeps only the newest two heads (the hosted relay keeps
/// 10000), so after maintenance the chain of a new device starts at version 4 of 5. The
/// answer names the oldest kept head, the new device checks every entry from there to the
/// head, and it gets the vault.
#[test]
fn a_new_device_gets_a_store_whose_older_heads_the_relay_dropped() {
    let relay = start_with(
        |cfg| {
            cfg.connect = ConnectConfig::accounts(Some(signing_key()));
            cfg.edge = EdgeMode::Off;
            cfg.limits.kept_heads = 2;
        },
        UpstreamOptions::default(),
    );
    let plans = Arc::new(TestPlans::default());
    relay.hub().set_plans(plans.clone());
    let owner = owner();
    let a = app_device(&relay.url);
    let b = app_device(&relay.url);
    let (mut account_a, _) = ConnectAccount::create(
        client(&relay),
        &a.store,
        &a.path,
        "Rafal",
        "Synthetic MacBook",
    )
    .expect("create");
    plans
        .0
        .lock()
        .unwrap()
        .insert(account_a.state().account_id.clone(), entitled());
    let mut account_b = join(&relay, &owner, &mut account_a, &b, "Synthetic Mac mini");
    let mut vault_a = Vault::create(&a.vault_path, PASS).unwrap();
    vault_a.unlock(PASS).unwrap();
    vault_a.add(item("Alpha")).unwrap();
    let team = a
        .sync
        .enable_on_connect(&mut vault_a, &mut account_a, "Personal")
        .expect("enable on A")
        .team_id;
    for title in ["Beta", "Gamma", "Delta", "Epsilon"] {
        vault_a.add(item(title)).unwrap();
        assert!(a.sync.sync(&mut vault_a).expect("A").pushed);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut kept = Vec::new();
    for core in relay.hub().all() {
        apassy_relay::server::sync::maintenance(&core, now).expect("maintenance");
        let view = core
            .store
            .with(|conn| apassy_relay::server::sync::view(conn, 0))
            .expect("view");
        if view.version > 0 {
            kept.push((view.version, view.chain_from, view.kept_from));
        }
    }
    assert_eq!(
        kept,
        vec![(5, Some(4), Some(4))],
        "the relay dropped versions 1 to 3"
    );
    let store = account_b
        .vault_stores()
        .expect("stores")
        .into_iter()
        .find(|store| store.team_id == team)
        .expect("B is in the store");
    let joined = RelaySync::joined_from_store(&mut account_b, &store).expect("joined");
    // This relay keeps the newest 2 heads (`limits.kept_heads`; the contract says 10000).
    joined.set_kept_heads_for_test(2);
    let download = joined
        .download(&b.data.join("sync"))
        .expect("the kept chain from version 4 to the head");
    let (vault, _) = b.sync.adopt(&joined, &download, PASS).expect("adopt");
    drop((vault, download, joined));
    let mut vault = Vault::open(&b.vault_path).unwrap();
    vault.unlock(PASS).unwrap();
    assert_eq!(
        titles(&vault),
        vec!["Alpha", "Beta", "Delta", "Epsilon", "Gamma"]
    );
}

/// Three devices of one account on this relay; B is behind when C pushes, and A then
/// revokes C. B waits ("Waiting for another device of this account to sync", never
/// "damaged"); A, whose own last head is C's, signs a head of its own over it at its next
/// sync, and B takes the copy again with C's head inside the chain.
#[test]
fn a_device_behind_a_head_of_a_revoked_device_waits_until_a_live_device_signs_over_it() {
    let (relay, plans) = connect();
    let owner = owner();
    let (a, b, c) = (
        app_device(&relay.url),
        app_device(&relay.url),
        app_device(&relay.url),
    );
    let (mut account_a, _) = ConnectAccount::create(
        client(&relay),
        &a.store,
        &a.path,
        "Rafal",
        "Synthetic MacBook",
    )
    .expect("create");
    plans
        .0
        .lock()
        .unwrap()
        .insert(account_a.state().account_id.clone(), entitled());
    let mut account_b = join(&relay, &owner, &mut account_a, &b, "Synthetic Mac mini");
    let mut account_c = join(&relay, &owner, &mut account_a, &c, "Synthetic iMac");

    let mut vault_a = Vault::create(&a.vault_path, PASS).unwrap();
    vault_a.unlock(PASS).unwrap();
    vault_a.add(item("Alpha")).unwrap();
    drop(vault_a);
    let mut vault_b = copy_of(&a.vault_path, &b.vault_path);
    let mut vault_c = copy_of(&a.vault_path, &c.vault_path);
    let mut vault_a = Vault::open(&a.vault_path).unwrap();
    vault_a.unlock(PASS).unwrap();
    a.sync
        .enable_on_connect(&mut vault_a, &mut account_a, "Personal")
        .expect("enable on A");
    b.sync
        .enable_on_connect(&mut vault_b, &mut account_b, "Personal")
        .expect("enable on B");
    c.sync
        .enable_on_connect(&mut vault_c, &mut account_c, "Personal")
        .expect("enable on C");

    // C pushes; A merges it; B is behind. Then A revokes C.
    vault_c.add(item("Gamma")).unwrap();
    assert!(c.sync.sync(&mut vault_c).expect("C").pushed);
    a.sync.sync(&mut vault_a).expect("A merges C");
    let c_id = account_c.state().device_id.clone();
    revoke(&owner, &mut account_a, &c_id);
    hand_over(&a, &account_a);
    account_b.view().expect("B views");
    hand_over(&b, &account_b);

    let waiting = b.sync.sync(&mut vault_b).unwrap_err();
    assert_eq!(waiting, SyncError::WaitsForAccountDevice, "{waiting}");
    assert_eq!(titles(&vault_b), vec!["Alpha"]);
    // A signs over C's head with the same content, once.
    assert!(a.sync.sync(&mut vault_a).expect("A").pushed);
    assert!(!a.sync.sync(&mut vault_a).expect("A again").pushed);
    b.sync.sync(&mut vault_b).expect("B goes on");
    assert_eq!(titles(&vault_b), vec!["Alpha", "Gamma"]);
    // C's store sign-in is refused from the revoke on.
    assert!(c.sync.sync(&mut vault_c).is_err());
}

/// Two devices of one account on this relay; B pushes last, and A revokes B before it
/// merged that head. A waits, and the core names the head (B's key, version, and hash). The
/// owner's "Use the Copy That … Left…" takes it once: A merges it and signs a head of its
/// own over it, which this relay takes, and the next sync is a plain one.
#[test]
fn the_owner_takes_the_copy_that_a_revoked_device_pushed_last() {
    let (relay, plans) = connect();
    let owner = owner();
    let (a, b) = (app_device(&relay.url), app_device(&relay.url));
    let (mut account_a, _) = ConnectAccount::create(
        client(&relay),
        &a.store,
        &a.path,
        "Rafal",
        "Synthetic MacBook",
    )
    .expect("create");
    plans
        .0
        .lock()
        .unwrap()
        .insert(account_a.state().account_id.clone(), entitled());
    let mut account_b = join(&relay, &owner, &mut account_a, &b, "Synthetic Mac mini");

    let mut vault_a = Vault::create(&a.vault_path, PASS).unwrap();
    vault_a.unlock(PASS).unwrap();
    vault_a.add(item("Alpha")).unwrap();
    drop(vault_a);
    let mut vault_b = copy_of(&a.vault_path, &b.vault_path);
    let mut vault_a = Vault::open(&a.vault_path).unwrap();
    vault_a.unlock(PASS).unwrap();
    a.sync
        .enable_on_connect(&mut vault_a, &mut account_a, "Personal")
        .expect("enable on A");
    b.sync
        .enable_on_connect(&mut vault_b, &mut account_b, "Personal")
        .expect("enable on B");

    // B pushes last; A has not merged it. Then A revokes B.
    vault_b.add(item("Beta")).unwrap();
    assert!(b.sync.sync(&mut vault_b).expect("B").pushed);
    let b_id = account_b.state().device_id.clone();
    revoke(&owner, &mut account_a, &b_id);
    hand_over(&a, &account_a);

    assert_eq!(
        a.sync.sync(&mut vault_a).unwrap_err(),
        SyncError::WaitsForAccountDevice
    );
    let head = a.sync.waiting_head().expect("the waiting head");
    assert_eq!(
        head.key,
        account_b.signer().expect("signer").public_key().to_vec()
    );
    // The signed name of B, from the list that A verified at its last view.
    account_a.view().expect("A views");
    assert_eq!(
        account_a
            .verified_list()
            .and_then(|list| list.removed_name(&head.key)),
        Some("Synthetic Mac mini")
    );
    let outcome = a
        .sync
        .use_departed_copy(&mut vault_a, &head)
        .expect("the owner takes the copy");
    assert!(outcome.pushed, "A signs over B's head");
    assert_eq!(titles(&vault_a), vec!["Alpha", "Beta"]);
    assert_eq!(a.sync.waiting_head(), None);
    let again = a.sync.sync(&mut vault_a).expect("a plain sync");
    assert!(!again.pushed);
    assert!(again.merge.is_none());
}

/// Persist a real pre-PQ account shape and its independently held legacy key. No
/// current create request is accepted or current security binding removed here.
fn historical_account(relay: &TestRelay, device: &AppDevice) -> ConnectAccount {
    use apassy::connect::{AccountSigner, AccountState};
    use apassy::sync::{decode_b64u, encode_b64u};
    use sha2::{Digest, Sha256};
    #[derive(serde::Serialize)]
    struct HistoricalCreate<'a> {
        account_id: &'a str,
        name: &'a str,
        device_name: &'a str,
        platform: &'a str,
        public_key: &'a str,
        recovery_key: &'a str,
        signature: &'a str,
        statement: &'a str,
    }
    let signer = AccountSigner::open_or_create(&device.store).unwrap();
    assert!(signer.login_pq_public_key().is_none());
    let origin = client(relay).origin().to_owned();
    let account_id = "acc_legacytest";
    let device_id = "dev_legacytest";
    let name = "Synthetic owner";
    let device_name = "Synthetic Mac";
    let public = signer.public_key_b64u();
    let recovery = apassy_relay::device::RecoveryKey::from_code(&[31; 16])
        .unwrap()
        .public_key_b64();
    let signature = encode_b64u(&signer.sign_account(&origin, &recovery).unwrap());
    let (root_signature, root_hash) = signer.sign_root(&origin, account_id, device_name).unwrap();
    let statement = encode_b64u(&root_signature);
    let historical = HistoricalCreate {
        account_id,
        name,
        device_name,
        platform: "mac",
        public_key: &public,
        recovery_key: &recovery,
        signature: &signature,
        statement: &statement,
    };
    let hash = Sha256::digest(serde_json::to_vec(&historical).unwrap());
    let at = i64::try_from(apassy_relay::now_unix()).unwrap();
    relay.hub().directory.store.tx(|tx| {
        let db = apassy_relay::server::store::db;
        let public_bytes = decode_b64u(&public).unwrap();
        tx.execute("INSERT INTO account (id,name,created_at,recovery_key,create_hash) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![account_id,name,at,apassy_relay::device::decode_recovery_key(&recovery).unwrap(),hash.as_slice()]).map_err(db)?;
        tx.execute("INSERT INTO account_id_used (id,created_at) VALUES (?1,?2)",rusqlite::params![account_id,at]).map_err(db)?;
        tx.execute("INSERT INTO account_device (id,account_id,name,platform,public_key,created_at) VALUES (?1,?2,?3,'mac',?4,?5)",
            rusqlite::params![device_id,account_id,device_name,public_bytes,at]).map_err(db)?;
        tx.execute("INSERT INTO account_key (key_hash,account_id,created_at) VALUES (?1,?2,?3)",
            rusqlite::params![Sha256::digest(&public_bytes).as_slice(),account_id,at]).map_err(db)?;
        tx.execute("INSERT INTO account_list (account_id,version,op,key,name,by_key,signature,hash,created_at) VALUES (?1,1,'root',?2,?3,?2,?4,?5,?6)",
            rusqlite::params![account_id,public_bytes,device_name,root_signature,root_hash,at]).map_err(db)?;
        Ok(())
    }).unwrap();
    let mut state = AccountState::for_root(
        &origin,
        account_id,
        device_id,
        device_name,
        &public,
        u64::try_from(at).unwrap(),
    );
    state.name = Some(name.to_string());
    state.recovery_key = Some(recovery);
    std::fs::create_dir_all(device.path.parent().unwrap()).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            device.path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&device.path)
            .unwrap();
        file.write_all(&serde_json::to_vec_pretty(&state).unwrap())
            .unwrap();
    }
    ConnectAccount::open(&device.store, &device.path)
        .unwrap()
        .unwrap()
}

/// Restore the old store, its genuine P-256 head and encrypted snapshot, and this
/// device's exact local checkpoint. The current write endpoint is never bypassed by
/// a runtime compatibility flag; this function only assembles pre-upgrade test data.
fn historical_store(
    relay: &TestRelay,
    device: &AppDevice,
    account: &ConnectAccount,
    vault: &mut Vault,
) -> String {
    use apassy::sync::{HeadFields, decode_b64u, encode_b64u};
    use apassy_relay::ids::TeamId;
    use apassy_relay::sync_head::{SignedHead, hex, parse_hex};
    let signer = account.signer().unwrap();
    assert!(signer.login_pq_public_key().is_none());
    let state = account.state();
    let team = TeamId::parse("t_legacytest").unwrap();
    let vault_id = vault.sync_identity().unwrap().vault_id;
    let at = apassy_relay::now_unix();
    let sql_at = i64::try_from(at).unwrap();
    let sql_version = i64::try_from(state.list_version + 1).unwrap();
    let message = apassy::connect::device_key::share_list_message(
        &state.origin,
        &state.account_id,
        state.list_version + 1,
        &state.list_head,
        "store",
        "-",
        "-",
        team.as_str(),
        &state.public_key,
    );
    let statement = signer.sign(&message).unwrap();
    let list_hash = apassy::connect::device_key::list_hash(&message);
    relay.hub().create_vault_store(&state.account_id, &state.device_id, signer.public_key(),
        &vault_id, "Personal", &team, |tx| {
            tx.execute("INSERT INTO account_list (account_id,version,op,by_key,signature,hash,created_at,team_id) VALUES (?1,?2,'store',?3,?4,?5,?6,?7)",
                rusqlite::params![state.account_id,sql_version,signer.public_key(),statement,list_hash,sql_at,team.as_str()])
                .map_err(apassy_relay::server::store::db)?;
            Ok(())
        }, at).unwrap();
    vault
        .set_account_relay_device(&state.origin, team.as_str(), 1, signer.public_key())
        .unwrap();
    let snapshot_dir = relay.config.sync_dir(&team);
    std::fs::create_dir_all(&snapshot_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&snapshot_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let snapshot = snapshot_dir.join("1.bin");
    let copy = vault
        .write_sync_copy(&snapshot, &state.device_name)
        .unwrap();
    let size = std::fs::metadata(&snapshot).unwrap().len();
    let fields = HeadFields {
        vault_id: vault_id.clone(),
        version: 1,
        snapshot_sha256: hex(&copy.sha256),
        size,
        previous: "0".repeat(64),
        team_id: team.to_string(),
        device_id: 1,
        time: at,
    };
    let text = fields.text();
    let signature = signer.sign(text.as_bytes()).unwrap();
    let signed =
        SignedHead::from_headers(&encode_b64u(text.as_bytes()), &encode_b64u(&signature)).unwrap();
    assert!(!signed.is_pq());
    assert!(signed.verifies(signer.public_key()));
    let head_hash = hex(&signed.hash());
    relay.hub().team(&team).unwrap().store.tx(|tx| {
        tx.execute("INSERT INTO sync_head (version,vault_id,snapshot_sha256,size,previous_sha256,head_sha256,device_id,head_time,head,signature,pushed_at) VALUES (1,?1,?2,?3,?4,?5,1,?6,?7,?8,?6)",
            rusqlite::params![vault_id,copy.sha256.as_slice(),i64::try_from(size).unwrap(),[0u8;32].as_slice(),parse_hex(&head_hash).unwrap().as_slice(),sql_at,text,signature])
            .map_err(apassy_relay::server::store::db)?;
        Ok(())
    }).unwrap();
    let sync_state: apassy::sync::SyncState = serde_json::from_value(serde_json::json!({
        "format":3,"transport":"relay","file_name":"","vault_id":vault_id,
        "last_file_sha256":hex(&copy.sha256),"last_content":hex(&copy.content),"last_sync_at":at,
        "vault_path":device.vault_path,"relay_url":state.origin,"team_id":team,"device_id":1,
        "last_remote_version":1,"last_head_sha256":head_hash,"store_account":state.account_id,
        "store_key":state.public_key,
    }))
    .unwrap();
    let sync_dir = device.data.join("sync");
    std::fs::create_dir_all(&sync_dir).unwrap();
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(&sync_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(sync_dir.join("vault.json"))
            .unwrap();
        file.write_all(&serde_json::to_vec_pretty(&sync_state).unwrap())
            .unwrap();
    }
    // The historical app had already verified this store entry before the upgrade.
    let mut historical_state = state.clone();
    historical_state.list_version += 1;
    historical_state.list_head = list_hash;
    std::fs::write(
        &device.path,
        serde_json::to_vec_pretty(&historical_state).unwrap(),
    )
    .unwrap();
    assert_eq!(decode_b64u(&state.public_key).unwrap(), signer.public_key());
    team.to_string()
}

#[test]
fn owner_enabled_pq_login_preserves_account_store_and_vault_after_reopen() {
    use apassy::connect::{AccountSigner, DeviceKeyStore};
    let (relay, plans) = connect();
    let owner = owner();
    let a = app_device(&relay.url);
    let account = historical_account(&relay, &a);
    plans
        .0
        .lock()
        .unwrap()
        .insert(account.state().account_id.clone(), entitled());
    let mut vault = Vault::create(&a.vault_path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault.add(item("Before PQ login")).unwrap();
    let historical_team = historical_store(&relay, &a, &account, &mut vault);
    drop(account);
    let mut account = ConnectAccount::open(&a.store, &a.path).unwrap().unwrap();
    account.view().unwrap();
    let anchored = a.sync.state().unwrap().unwrap();
    assert_eq!(anchored.last_remote_version, 1);
    assert_eq!(anchored.team_id.as_deref(), Some(historical_team.as_str()));
    let state_before = account.state().clone();
    let stores_before = account.vault_stores().unwrap();
    let legacy_key_backup = a.store.read().unwrap().unwrap();
    let old_bearer = account.with_token(|_, token| Ok(token.to_owned())).unwrap();
    // Wrong owner action cannot even stage a private key or contact enrollment.
    let (wrong, epoch) = owner.proof(account.new_recovery_code_action());
    assert!(account.enable_pq_login(&a.store, wrong, &epoch).is_err());
    assert_eq!(&*a.store.read().unwrap().unwrap(), &*legacy_key_backup);
    // Fail the second protected-store write: the relay has committed, but this
    // process cannot record the final active marker (the restart/crash boundary).
    struct FailActiveWrite<'a> {
        inner: &'a MemoryKeyStore,
        writes: std::sync::atomic::AtomicUsize,
    }
    impl DeviceKeyStore for FailActiveWrite<'_> {
        fn read(
            &self,
        ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, apassy::connect::DeviceKeyError> {
            self.inner.read()
        }
        fn store(&self, bytes: &[u8]) -> Result<(), apassy::connect::DeviceKeyError> {
            if self
                .writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 1
            {
                return Err(apassy::connect::DeviceKeyError::Failed(
                    "synthetic interrupted activation".into(),
                ));
            }
            self.inner.store(bytes)
        }
        fn delete(&self) -> Result<bool, apassy::connect::DeviceKeyError> {
            self.inner.delete()
        }
    }
    let failing = FailActiveWrite {
        inner: &a.store,
        writes: std::sync::atomic::AtomicUsize::new(0),
    };
    let (proof, epoch) = owner.proof(account.pq_login_action());
    assert!(account.enable_pq_login(&failing, proof, &epoch).is_err());
    let staged_public = AccountSigner::open(&a.store)
        .unwrap()
        .unwrap()
        .login_pq_public_key();
    assert!(staged_public.is_some());
    account.sign_out();
    drop(account);
    let mut account = ConnectAccount::open(&a.store, &a.path).unwrap().unwrap();
    account.sign_in().unwrap();
    // Same-key retry after reopening settles the activation; it never creates
    // another PQ identity and never requires the now-retired legacy bearer.
    let (proof, epoch) = owner.proof(account.pq_login_action());
    account.enable_pq_login(&a.store, proof, &epoch).unwrap();
    assert_eq!(
        account.signer().unwrap().login_pq_public_key(),
        staged_public
    );
    assert!(account.signer().unwrap().login_pq_active());
    let protected = a.store.read().unwrap().unwrap();
    assert!(
        protected.len() <= 1024,
        "wrapped PKCS8 bytes: {}",
        protected.len()
    );
    assert_eq!(account.state().account_id, state_before.account_id);
    assert_eq!(account.state().device_id, state_before.device_id);
    assert_eq!(account.state().public_key, state_before.public_key);
    assert_eq!(account.state().root, state_before.root);
    assert_eq!(account.state().list_head, state_before.list_head);
    assert!(
        account.pq_authority_action(&a.store).is_err(),
        "legacy recovery must be upgraded before the list minimum is installed"
    );
    let (proof, epoch) = owner.proof(account.new_recovery_code_action());
    let rotated = account.new_recovery_code(proof, &epoch).unwrap();
    assert!(rotated.recorded);
    assert!(
        account.pq_authority_action(&a.store).is_err(),
        "unacknowledged recovery code is not an upgrade checkpoint"
    );
    account.recovery_code_seen().unwrap();
    drop(rotated);
    let (proof, epoch) = owner.proof(account.pq_authority_action(&a.store).unwrap());
    account
        .enable_pq_authority(&a.store, proof, &epoch)
        .unwrap();
    let authority = account.state().pq_authority.as_ref().unwrap();
    assert_eq!(authority.checkpoint.version, state_before.list_version);
    assert_eq!(authority.checkpoint.head, state_before.list_head);
    assert_eq!(
        a.sync.state().unwrap().unwrap(),
        anchored,
        "owner checkpoint preserves exact local sync anchor"
    );
    assert_eq!(
        account.vault_stores().unwrap()[0].team_id,
        stores_before[0].team_id
    );
    let (status, _) = relay::call_url(
        &relay.url,
        None,
        "GET",
        "/v1/account",
        Some(&old_bearer),
        None,
    );
    assert_eq!(status, 401);
    // Closing and restoring the same protected document keeps sign-in usable.
    account.sign_out();
    drop(account);
    let mut reopened = ConnectAccount::open(&a.store, &a.path).unwrap().unwrap();
    reopened.sign_in().unwrap();
    assert!(reopened.view().unwrap().list_verified);
    hand_over(&a, &reopened);
    vault.add(item("After PQ login")).unwrap();
    assert!(a.sync.sync(&mut vault).unwrap().pushed);
    assert_eq!(
        a.sync.state().unwrap().unwrap().last_remote_version,
        2,
        "anchored historical v1 is read and extended by the real v2 sync endpoint"
    );
    assert_pq_head_and_classical_write_refused(&relay, &reopened, &historical_team);
    assert_eq!(titles(&vault), vec!["After PQ login", "Before PQ login"]);
    // Restoring only the pre-migration key never silently lowers the relay minimum.
    let old_store = MemoryKeyStore::new();
    old_store.store(&legacy_key_backup).unwrap();
    assert!(
        AccountSigner::open(&old_store)
            .unwrap()
            .unwrap()
            .login_pq_public_key()
            .is_none()
    );
    let mut old = ConnectAccount::open(&old_store, &a.path).unwrap().unwrap();
    assert!(matches!(
        old.sign_in(),
        Err(apassy::connect::ConnectError::KeyLost)
    ));
    // Repeating the owner operation uses exactly the persisted key and identity.
    let public = reopened.signer().unwrap().login_pq_public_key();
    let (proof, epoch) = owner.proof(reopened.pq_login_action());
    reopened.enable_pq_login(&a.store, proof, &epoch).unwrap();
    assert_eq!(reopened.signer().unwrap().login_pq_public_key(), public);
}

#[test]
fn fresh_app_account_requires_both_login_proofs_before_any_token_is_issued() {
    use apassy::connect::DeviceKeyStore;
    use apassy::sync::encode_b64u;
    use serde_json::json;
    let (relay, _) = connect();
    let a = app_device(&relay.url);
    let (mut account, _) = ConnectAccount::create(
        client(&relay),
        &a.store,
        &a.path,
        "Synthetic PQ owner",
        "Synthetic PQ Mac",
    )
    .unwrap();
    let signer = account.signer().unwrap();
    assert!(signer.login_pq_active());
    let authority = account
        .state()
        .pq_authority
        .as_ref()
        .expect("fresh pinned PQ authority");
    assert_eq!(authority.pin.root_identity, account.state().public_key);
    assert_eq!(
        Some(authority.pin.root_public_key.clone()),
        signer.login_pq_public_key()
    );
    let pq_public = signer.login_pq_public_key().unwrap();
    let state = account.state().clone();
    let (status, challenge) = relay::call_url(
        &relay.url,
        None,
        "POST",
        "/v1/account/challenge",
        None,
        Some(&json!({"account_id":state.account_id,"public_key":state.public_key})),
    );
    assert_eq!(status, 200);
    assert_eq!(challenge["result"]["login_pq"]["public_key"], pq_public);
    let nonce = challenge["result"]["nonce"].as_str().unwrap();
    let mut body = json!({"account_id":state.account_id,"public_key":state.public_key,"nonce":nonce,
        "signature":encode_b64u(&signer.sign_sign_in(&state.origin, &state.account_id, nonce).unwrap())});
    let (status, _) = relay::call_url(
        &relay.url,
        None,
        "POST",
        "/v1/account/token",
        None,
        Some(&body),
    );
    assert_eq!(
        status, 401,
        "fresh accounts never bootstrap through a v1 bearer"
    );
    body["pq_signature"] = encode_b64u(
        &signer
            .sign_login_pq(
                false,
                &state.origin,
                &state.account_id,
                &state.device_id,
                nonce,
            )
            .unwrap(),
    )
    .into();
    let (status, granted) = relay::call_url(
        &relay.url,
        None,
        "POST",
        "/v1/account/token",
        None,
        Some(&body),
    );
    assert_eq!(status, 200, "{granted}");
    assert_eq!(granted["result"]["device_id"], state.device_id);
    account.sign_in().unwrap();
    assert!(account.view().unwrap().list_verified);
    assert!(a.store.read().unwrap().unwrap().len() <= 1024);
    account.sign_out();
    let mut reopened = ConnectAccount::open(&a.store, &a.path).unwrap().unwrap();
    reopened.sign_in().unwrap();
    assert_eq!(reopened.state().account_id, state.account_id);
}

/// Exercise the HTTP push route after the real app published its first v2 head.
/// Even a valid P-256 account identity cannot append a classical write.
fn assert_pq_head_and_classical_write_refused(
    relay: &TestRelay,
    account: &ConnectAccount,
    team: &str,
) {
    use apassy::sync::encode_b64u;
    use apassy_relay::sync_head::SignedHead;
    use serde_json::{Value, json};
    let signer = account.signer().unwrap();
    let call = |method: &str, path: &str, token: Option<&str>, body: Option<&Value>| {
        let (status, answer) = relay::call_url(&relay.url, None, method, path, token, body);
        assert_eq!(status, 200, "{method} {path}: {answer}");
        answer["result"].clone()
    };
    let challenge = call(
        "POST",
        "/v1/auth/challenge",
        None,
        Some(&json!({"team_id":team,"public_key":signer.public_key_b64u()})),
    );
    let nonce = challenge["nonce"].as_str().unwrap();
    let signature = signer
        .sign_relay_sign_in(&account.state().origin, team, nonce)
        .unwrap();
    let granted = call(
        "POST",
        "/v1/auth/token",
        None,
        Some(
            &json!({"team_id":team,"public_key":signer.public_key_b64u(),"nonce":nonce,"signature":encode_b64u(&signature)}),
        ),
    );
    let token = granted["token"].as_str().unwrap();
    let before = call("GET", "/v1/sync/head", Some(token), None);
    let strict = SignedHead::from_headers(
        before["head"].as_str().unwrap(),
        before["signature"].as_str().unwrap(),
    )
    .unwrap();
    assert!(strict.is_pq());
    assert!(
        strict.verifies_pq(
            &apassy::sync::decode_b64u(&signer.login_pq_public_key().unwrap()).unwrap()
        )
    );
    let body = b"synthetic classical stale writer";
    let mut fields = strict.head.clone();
    fields.version += 1;
    fields.previous = strict.hash();
    fields.size = body.len() as u64;
    fields.snapshot_sha256 =
        apassy_relay::sync_head::parse_hex(&apassy::sync::sha256_hex(body)).unwrap();
    let text = fields.text();
    let signature = signer.sign(text.as_bytes()).unwrap();
    let stale =
        SignedHead::from_headers(&encode_b64u(text.as_bytes()), &encode_b64u(&signature)).unwrap();
    assert!(stale.verifies(signer.public_key()));
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    let mut response = agent
        .put(format!("{}/v1/sync/snapshot", relay.url))
        .header("Authorization", format!("Bearer {token}"))
        .header(
            "If-Match",
            format!("\"{}\"", before["version"].as_u64().unwrap()),
        )
        .header("Content-Type", "application/octet-stream")
        .header("X-Apassy-Sync-Head", encode_b64u(text.as_bytes()))
        .header("X-Apassy-Sync-Signature", encode_b64u(&signature))
        .send(&body[..])
        .unwrap();
    let status = response.status().as_u16();
    let answer: Value =
        serde_json::from_slice(&response.body_mut().read_to_vec().unwrap()).unwrap();
    assert_eq!(
        (status, answer["error"]["code"].as_str()),
        (403, Some("sync_head_invalid")),
        "{answer}"
    );
    let after = call("GET", "/v1/sync/head", Some(token), None);
    assert_eq!(after["version"], before["version"]);
    assert_eq!(after["head"], before["head"]);
}
