#![cfg(target_os = "macos")]

use apassy::connect as connect_api;
use std::ffi::{CStr, CString};

use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

fn config(dir: &Path) -> String {
    json!({
        "data_dir": dir,
        "host_home": dir,
        "start_broker": false,
        "log_decisions": false,
    })
    .to_string()
}

struct Core(*mut ApassyMac);

impl Core {
    fn new(dir: &std::path::Path) -> Self {
        let config = CString::new(config(dir)).unwrap();
        // SAFETY: config is live and no callbacks are registered.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, std::ptr::null_mut()) };
        assert!(!core.is_null());
        Self(core)
    }

    fn with_connect(cloud: &Cloud) -> Self {
        let core = ApassyMac::with_test_connect(
            &config(cloud.dir.path()),
            cloud.store.clone(),
            cloud.connect.url.clone(),
            |_| {},
            None::<fn(apassy::host::owner_prompt::OwnerPromptEvent<'_>)>,
        )
        .unwrap();
        Self(Box::into_raw(core))
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(&request);
        assert!(
            reply["ok"] == true,
            "{}: {}",
            request["op"],
            reply["error"]["code"]
        );
        reply["result"].clone()
    }

    fn call(&self, request: &Value) -> Value {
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
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and all calls returned.
        unsafe { apassy_mac_free(self.0) };
    }
}

#[test]
fn a_host_with_its_own_data_dir_has_no_keychain_store() {
    let dir = tempfile::tempdir().unwrap();
    let host = host(dir.path(), true);
    assert!(host.connect_session().store().is_none());
    drop(host);

    let synthetic = Arc::new(MemoryKeyStore::new());
    let connect = FakeConnect::start();
    let config = config(dir.path());
    let fake_core = ApassyMac::with_test_connect(
        &config,
        synthetic,
        connect.url.clone(),
        |_| {},
        None::<fn(apassy::host::owner_prompt::OwnerPromptEvent<'_>)>,
    );
    assert!(fake_core.is_some());
}

#[test]
fn the_window_visibility_signal_is_optional_and_checked() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "no_vault");
    for visible in [true, true, false] {
        assert_eq!(
            core.ok(json!({"op":"window_visibility","visible":visible})),
            json!({})
        );
    }
    for request in [
        json!({"op":"window_visibility"}),
        json!({"op":"window_visibility","visible":"yes"}),
    ] {
        assert_eq!(core.call(&request)["error"]["code"], "invalid_input");
    }
}

#[test]
fn the_unlock_id_changes_at_each_unlock_and_is_null_while_locked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Work.db");
    drop(Vault::create(&path, PASS).unwrap());
    let core = Core::new(dir.path());
    assert_eq!(core.ok(json!({"op":"session"}))["unlock_id"], Value::Null);
    assert_eq!(
        core.ok(json!({"op":"vault_open","path":path}))["unlock_id"],
        Value::Null
    );
    let unlocked = core.ok(json!({"op":"unlock","passphrase":PASS}))["unlock_id"].clone();
    assert!(unlocked.as_str().is_some_and(|id| id.len() == 16));
    assert_eq!(core.ok(json!({"op":"session"}))["unlock_id"], unlocked);
    assert_eq!(core.ok(json!({"op":"session"}))["unlock_id"], unlocked);
    assert_eq!(core.ok(json!({"op":"lock"}))["unlock_id"], Value::Null);
    assert_eq!(core.ok(json!({"op":"session"}))["unlock_id"], Value::Null);
    let again = core.ok(json!({"op":"unlock","passphrase":PASS}))["unlock_id"].clone();
    assert!(again.is_string());
    assert_ne!(again, unlocked);
}

#[test]
fn poll_keeps_a_start_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = host(dir.path(), true);
    let account = host.connect_session();
    account.open_for_start();
    let epoch = account.start_epoch().expect("start epoch");
    host.poll();
    assert_eq!(account.start_epoch(), Some(epoch));
}

#[test]
fn open_vault_refuses_a_synced_copy() {
    let dir = tempfile::tempdir().unwrap();
    let copy_folder = dir.path().join("Copies");
    std::fs::create_dir(&copy_folder).unwrap();
    let copy = copy_folder.join("Work.apassy");
    drop(Vault::create(&copy, PASS).unwrap());
    let before = std::fs::read(&copy).unwrap();
    let files = || {
        let mut files: Vec<_> = std::fs::read_dir(&copy_folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        files
    };
    let files_before = files();
    let core = Core::new(dir.path());
    let reply = core.call(&json!({"op":"vault_open","path":copy}));
    assert_eq!(reply["error"]["code"], "synced_copy");
    assert!(std::fs::read(&copy).unwrap() == before);
    assert_eq!(files(), files_before);
    assert_eq!(
        core.call(&json!({"op":"session"}))["result"]["state"],
        "no_vault"
    );
}

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use apassy::{
    broker::approvals::{OwnerCheck, OwnerGate},
    connect::{ConnectAccount, ConnectClient, JoinPoll, JoinRequest, MemoryKeyStore, account_file},
    contracts::CredentialKind,
    host::{ConnectAccess, Host, HostOptions, sync::LockPush},
    sync::{self as relay_api, RelayConfig, RelaySync},
    vault::{Field, ItemDraft, SecretValue, Vault},
    vaults::{Registry, RelayLink, SyncLink, now},
};

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;
#[path = "../../../tests/common/fake_relay.rs"]
mod fake_relay;
#[path = "common/standalone.rs"]
mod standalone;

use fake_connect::FakeConnect;
use fake_relay::FakeRelay;

const PASS: &str = "Synthetic feed vault passphrase";
const WAIT: Duration = Duration::from_secs(25);

fn host(dir: &Path, services: bool) -> Host {
    host_with(dir, services, ConnectAccess::Platform)
}

fn host_with(dir: &Path, services: bool, connect: ConnectAccess) -> Host {
    Host::start(
        Arc::new(|_| {}),
        HostOptions {
            data_dir: dir.to_owned(),
            broker_socket: dir.join("broker.sock"),
            owner_socket: dir.join("owner.sock"),
            browser_socket: dir.join("browser.sock"),
            start_broker: false,
            question_feed: false,
            updates: false,
            services,
            connect,
            ..HostOptions::default()
        },
    )
    .unwrap()
}

struct Cloud {
    dir: tempfile::TempDir,
    connect: FakeConnect,
    relay: Arc<FakeRelay>,
    store: Arc<MemoryKeyStore>,
    path: std::path::PathBuf,
    base: std::path::PathBuf,
    team: String,
    account_id: String,
}

impl Cloud {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(FakeRelay::start());
        let connect = FakeConnect::with_relay(Arc::clone(&relay) as _);
        let store = Arc::new(MemoryKeyStore::new());
        let (mut account, _) = ConnectAccount::create(
            ConnectClient::new(&connect.url).unwrap(),
            &*store,
            &account_file(dir.path()),
            "Test Account",
            "Test Mac",
        )
        .unwrap();
        let account_id = account.state().account_id.clone();
        connect.entitle(&account_id);
        let path = dir.path().join("Work.db");
        drop(Vault::create(&path, PASS).unwrap());
        let base = dir.path().join("base");
        std::fs::copy(&path, &base).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let team = enable(dir.path(), &mut vault, &mut account);
        Self {
            dir,
            connect,
            relay,
            store,
            path,
            base,
            team,
            account_id,
        }
    }

    fn unlocked_host(&self, services: bool) -> Host {
        open_host(
            self.dir.path(),
            &self.path,
            services,
            self.store.clone(),
            &self.connect.url,
        )
    }

    fn unlocked_core(&self) -> Core {
        let core = Core::with_connect(self);
        core.ok(json!({"op":"vault_open","path":self.path}));
        core.ok(json!({"op":"unlock","passphrase":PASS}));
        core
    }

    fn version(&self) -> u64 {
        self.relay.version_of(&self.team)
    }

    fn peer(&self) -> Peer {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Work.db");
        std::fs::copy(&self.base, &path).unwrap();
        let store = Arc::new(MemoryKeyStore::new());
        let mut account = ConnectAccount::open(&*self.store, &account_file(self.dir.path()))
            .unwrap()
            .unwrap();

        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let slot = Arc::new(std::sync::Mutex::new(Some(vault)));
        let gate = OwnerGate::new(Arc::clone(&slot), None);
        let link = account.start_link().unwrap();
        let mut join = JoinRequest::start(
            ConnectClient::new(&self.connect.url).unwrap(),
            &*store,
            &account_file(dir.path()),
            link.code(),
            "Other test Mac",
        )
        .unwrap();
        assert!(matches!(join.poll().unwrap(), JoinPoll::Waiting));
        let pending = account.pending_joins(&link).unwrap();
        let proof = gate
            .authorize(
                pending[0].owner_action(&self.account_id),
                OwnerCheck::passphrase(PASS),
            )
            .unwrap();
        let epoch = slot.lock().unwrap().as_ref().unwrap().epoch();
        account
            .confirm_join(&link, &pending[0], proof, &epoch)
            .unwrap();
        let JoinPoll::Confirmed(mut peer) = join.poll().unwrap() else {
            panic!("Expected a confirmed Mac.");
        };

        let registry = Registry::read(self.dir.path()).unwrap().unwrap();
        let entry = registry.entries().first().unwrap();
        let sync = RelaySync::new(RelayConfig::in_data_dir(
            self.dir.path(),
            &self.path,
            &self.connect.url,
            &entry.id,
        ));
        assert_eq!(
            sync.register_account_devices(&mut account).unwrap().len(),
            1
        );
        let mut vault = slot.lock().unwrap().take().unwrap();
        assert_eq!(enable(dir.path(), &mut vault, &mut peer), self.team);
        Peer { dir, path, store }
    }
}

struct Peer {
    dir: tempfile::TempDir,
    path: std::path::PathBuf,
    store: Arc<MemoryKeyStore>,
}

fn enable(dir: &Path, vault: &mut Vault, account: &mut ConnectAccount) -> String {
    let path = vault.path();
    let mut registry = Registry::default();
    let id = registry.add("Work", path, now()).unwrap();
    let origin = account.client().origin().to_owned();
    let sync = RelaySync::new(RelayConfig::in_data_dir(dir, path, &origin, &id));
    sync.enable_on_connect(vault, account, "Work").unwrap();
    let state = sync.state().unwrap().unwrap();
    let team = state.team_id.unwrap();
    let mut link = RelayLink::new(&origin, &team, state.device_id.unwrap());
    link.connect = true;
    registry.entry_mut(&id).unwrap().sync = Some(SyncLink::relay(&id, link));
    registry.save(dir).unwrap();
    team
}

fn open_host(
    dir: &Path,
    path: &Path,
    services: bool,
    store: Arc<MemoryKeyStore>,
    origin: &str,
) -> Host {
    let mut host = host_with(
        dir,
        services,
        ConnectAccess::Test {
            store,
            origin: origin.to_owned(),
        },
    );
    host.open_vault(path).unwrap();
    host.unlock_vault(PASS).unwrap();
    host
}

fn add(host: &Host, title: &str) {
    host.session()
        .with_vault(|vault| {
            vault
                .add(ItemDraft {
                    title: title.into(),
                    kind: CredentialKind::ApiKey,
                    notes: String::new(),
                    tags: Vec::new(),
                    fields: vec![Field {
                        name: "token".to_owned(),
                        value: SecretValue::new("synthetic feed token".into()),
                        secret: true,
                    }],
                })
                .unwrap();
        })
        .unwrap();
}

fn has_item(host: &Host, title: &str) -> bool {
    host.session()
        .with_vault(|vault| {
            vault
                .search(title)
                .unwrap()
                .iter()
                .any(|item| item.title == title)
        })
        .unwrap_or(false)
}

fn status(host: &Host) -> Value {
    serde_json::to_value(apassy::host::devices::sync(host)).unwrap()["vaults"][0]["status"].clone()
}

fn sync_ready(host: &Host) -> bool {
    host.connect_session().is_open()
        && host
            .sync_notices()
            .get(&host.registry().entries()[0].id)
            .is_some_and(|notice| notice.outcome.is_some())
        && status(host) == "up_to_date"
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "Expected sync state did not arrive."
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn poll_until(host: &mut Host, mut ready: impl FnMut(&Host) -> bool) {
    wait_until(|| {
        host.poll();
        ready(host)
    });
}

#[test]
fn an_existing_connect_vault_syncs_both_ways_without_egui() {
    let cloud = Cloud::new();
    let peer = cloud.peer();
    cloud.relay.answer_polls_at_once(true);
    let mut first = cloud.unlocked_host(true);
    let mut second = open_host(
        peer.dir.path(),
        &peer.path,
        true,
        peer.store,
        &cloud.connect.url,
    );
    add(&first, "First test item");
    wait_until(|| {
        first.poll();
        second.poll();
        has_item(&second, "First test item")
    });
    add(&second, "Second test item");
    wait_until(|| {
        first.poll();
        second.poll();
        has_item(&first, "Second test item")
    });
}

#[test]
fn session_answers_while_connect_delays_refresh() {
    let cloud = Cloud::new();
    let reads = cloud.connect.count("GET /v1/account");
    cloud
        .connect
        .slow_next_answers("GET /v1/account", 1, Duration::from_secs(5));
    let core = cloud.unlocked_core();
    wait_until(|| cloud.connect.count("GET /v1/account") > reads);

    let started = Instant::now();
    assert_eq!(core.ok(json!({"op":"session"}))["state"], "unlocked");
    let elapsed = started.elapsed();
    eprintln!("Session during a slow account refresh: {elapsed:?}");
    assert!(elapsed < Duration::from_millis(200));
}

#[test]
fn locking_during_refresh_discards_its_result_and_the_next_unlock_syncs() {
    let cloud = Cloud::new();
    let reads = cloud.connect.count("GET /v1/account");
    cloud
        .connect
        .slow_next_answers("GET /v1/account", 1, Duration::from_secs(5));
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, |_| {
        cloud.connect.count("GET /v1/account") > reads
    });
    host.lock().unwrap();
    assert!(host.connect_session().signer().is_none());
    host.unlock_vault(PASS).unwrap();
    let version = cloud.version();
    add(&host, "New session item");
    poll_until(&mut host, |_| cloud.version() > version);
}

#[test]
fn a_host_without_services_does_not_refresh_the_account() {
    let cloud = Cloud::new();
    let reads = cloud.connect.count("GET /v1/account");
    let mut host = cloud.unlocked_host(false);
    poll_until(&mut host, |host| host.connect_session().is_open());
    for _ in 0..5 {
        host.poll();
    }
    assert!(host.account_feed().is_none());
    assert_eq!(cloud.connect.count("GET /v1/account"), reads);
}

#[test]
fn a_waiting_change_pushes_after_the_plan_returns() {
    let cloud = Cloud::new();
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, sync_ready);
    cloud.connect.set_plan(
        &cloud.account_id,
        json!({
            "plan":"personal", "status":"read_only", "entitled":false, "interval":"month",
            "quantity":1, "read_only_until":1_900_000_000, "delete_at":1_905_200_000
        }),
    );
    let version = cloud.version();
    add(&host, "Waiting test item");
    host.account_feed().unwrap().wake();
    poll_until(&mut host, |host| status(host) == "read_only");
    assert!(has_item(&host, "Waiting test item"));
    assert_eq!(cloud.version(), version);

    cloud.connect.set_plan(
        &cloud.account_id,
        json!({
            "plan":"personal", "status":"active", "entitled":true, "interval":"month", "quantity":1
        }),
    );
    host.account_feed().unwrap().wake();
    poll_until(&mut host, |_| cloud.version() > version);
}

/// A vault that synced, with a change that waits and no worker sync yet (a change syncs
/// 5 to 8 s after the worker sees it).
fn changed_shared_host(cloud: &Cloud) -> Arc<std::sync::Mutex<Host>> {
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, sync_ready);
    wait_until(|| !host.sync_is_running());
    add(&host, "Saved on this Mac");
    Arc::new(std::sync::Mutex::new(host))
}

/// The three steps of the `lock` op on another thread. Returns how long they took.
fn lock_click(host: &Arc<std::sync::Mutex<Host>>) -> std::thread::JoinHandle<Duration> {
    let host = Arc::clone(host);
    std::thread::spawn(move || {
        let started = Instant::now();
        let push = host
            .lock()
            .unwrap()
            .begin_lock_push()
            .expect("a relay vault pushes at a lock click");
        let result = push.push();
        host.lock().unwrap().finish_lock_push(push, result).unwrap();
        started.elapsed()
    })
}

fn into_host(host: Arc<std::sync::Mutex<Host>>) -> Host {
    Arc::into_inner(host).unwrap().into_inner().unwrap()
}

#[test]
fn a_lock_click_pushes_the_waiting_change_before_the_vault_locks() {
    let cloud = Cloud::new();
    let version = cloud.version();
    let host = changed_shared_host(&cloud);
    lock_click(&host).join().unwrap();
    let host = into_host(host);
    assert!(host.session().is_locked());
    assert!(!host.lock_is_pushing());
    assert!(cloud.version() > version);
}

#[test]
fn reads_answer_locked_at_once_while_a_lock_click_pushes() {
    let cloud = Cloud::new();
    let version = cloud.version();
    let host = changed_shared_host(&cloud);
    let heads = cloud.relay.count("GET /v1/sync/head");
    let gate = cloud
        .relay
        .hold("GET /v1/sync/head", Duration::from_secs(15));
    let locker = lock_click(&host);
    wait_until(|| {
        host.lock().unwrap().lock_is_pushing() && cloud.relay.count("GET /v1/sync/head") > heads
    });

    let started = Instant::now();
    {
        let host = host.lock().unwrap();
        assert!(host.session().is_locked());
        assert_eq!(host.session().epoch(), None);
        assert!(host.session().with_vault(|_| ()).is_none());
    }
    let waited = started.elapsed();
    eprintln!("A read while the lock click pushes: {waited:?}");
    assert!(waited < Duration::from_millis(200));
    // A second click finds the push and returns at once.
    assert!(host.lock().unwrap().begin_lock_push().is_none());

    let took = locker.join().unwrap();
    gate.release();
    eprintln!("Lock click with a held relay request: {took:?}");
    assert!(took >= Duration::from_secs(9) && took <= Duration::from_secs(11));
    let mut host = into_host(host);
    assert!(host.session().is_locked());
    assert!(!host.lock_is_pushing());
    host.unlock_vault(PASS).unwrap();
    assert!(has_item(&host, "Saved on this Mac"));
    poll_until(&mut host, |_| cloud.version() > version);
}

#[test]
fn account_and_open_steps_wait_while_a_lock_click_pushes() {
    use apassy::host::{
        connect_account::desk::{AccountDesk, Action},
        owner_prompt::{OwnerPrompt, OwnerPromptEvent},
        sync::open::OpenDesk,
    };
    let cloud = Cloud::new();
    let version = cloud.version();
    let host = changed_shared_host(&cloud);
    let prompt = Arc::new(OwnerPrompt::new(None::<fn(OwnerPromptEvent<'_>)>));
    let (account, open) = {
        let host = host.lock().unwrap();
        (
            AccountDesk::new(&host, Arc::clone(&prompt)),
            OpenDesk::new(&host, prompt, None),
        )
    };
    let heads = cloud.relay.count("GET /v1/sync/head");
    let gate = cloud
        .relay
        .hold("GET /v1/sync/head", Duration::from_secs(15));
    let locker = lock_click(&host);
    wait_until(|| {
        host.lock().unwrap().lock_is_pushing() && cloud.relay.count("GET /v1/sync/head") > heads
    });

    // The empty vault slot is a vault that locks, not a first run.
    let snapshot = account.snapshot(&host);
    assert_eq!(snapshot.state, "locked");
    assert!(snapshot.devices.is_empty());
    let create = Action::Create {
        name: "Synthetic name".to_owned(),
        device: "Synthetic Mac".to_owned(),
    };
    let Err(refused) = account.begin(&host, create) else {
        panic!("an account step started while a lock click pushes");
    };
    assert_eq!(refused.code, "busy");
    let Err(refused) = open.begin(&host, None) else {
        panic!("an open attempt started while a lock click pushes");
    };
    assert_eq!(refused.code, "busy");
    // The push keeps the account session that it needs.
    assert!(host.lock().unwrap().connect_session().is_open());

    gate.release();
    let took = locker.join().unwrap();
    eprintln!("Lock click with account and open steps refused: {took:?}");
    // The push finished and uploaded the change; the vault is locked in its slot.
    assert!(cloud.version() > version);
    {
        let host = host.lock().unwrap();
        assert!(host.session().is_locked());
        assert!(!host.lock_is_pushing());
    }
    assert_eq!(account.snapshot(&host).state, "locked");
    account.shutdown();
    open.shutdown();
}

#[test]
fn a_quit_ends_the_push_before_a_sign_out_at_once() {
    use apassy::host::{
        connect_account::desk::{AccountDesk, Action},
        owner_prompt::{OwnerPrompt, OwnerPromptEvent},
    };
    let cloud = Cloud::new();
    let host = changed_shared_host(&cloud);
    let prompt = Arc::new(OwnerPrompt::new(None::<fn(OwnerPromptEvent<'_>)>));
    let account = AccountDesk::new(&host.lock().unwrap(), prompt);
    // Sign Out needs the verified device list of the account.
    wait_until(|| account.snapshot(&host).state == "open");
    // The relay holds the push longer than a quit may take.
    let gate = cloud
        .relay
        .hold("GET /v1/sync/head", Duration::from_secs(20));
    assert!(account.begin(&host, Action::SignOut).is_ok());
    gate.wait_entered();

    let started = Instant::now();
    account.shutdown();
    let quit = started.elapsed();
    gate.release();
    eprintln!("A quit during the push before a sign-out: {quit:?}");
    assert!(quit < Duration::from_secs(5), "the quit took {quit:?}");
    // Nothing was signed out.
    assert!(host.lock().unwrap().connect_session().has_account());
}

#[test]
fn a_lock_during_the_push_of_a_lock_click_ends_it() {
    let cloud = Cloud::new();
    let version = cloud.version();
    let host = changed_shared_host(&cloud);
    let puts = cloud.relay.count("PUT /v1/sync/snapshot");
    let gate = cloud
        .relay
        .hold("PUT /v1/sync/snapshot", Duration::from_secs(15));
    let locker = lock_click(&host);
    wait_until(|| cloud.relay.count("PUT /v1/sync/snapshot") > puts);
    assert!(host.lock().unwrap().lock_is_pushing());
    // The timer, the sleep of the Mac, the CLI or a quit locks meanwhile.
    let started = Instant::now();
    host.lock().unwrap().lock().unwrap();
    assert!(started.elapsed() < Duration::from_millis(200));
    assert!(!host.lock().unwrap().lock_is_pushing());
    let took = locker.join().unwrap();
    gate.release();
    eprintln!("Lock click ended by a second lock: {took:?}");
    assert!(took < Duration::from_secs(9));
    let mut host = into_host(host);
    assert!(host.session().is_locked());
    host.unlock_vault(PASS).unwrap();
    assert!(has_item(&host, "Saved on this Mac"));
    poll_until(&mut host, |_| cloud.version() > version);
}

/// A lock click whose step 2 runs on another thread, held here so a test can look at it.
struct HeldPush {
    push: Arc<LockPush>,
    thread: std::thread::JoinHandle<(PushResult, Instant)>,
}

type PushResult = Option<Result<relay_api::SyncOutcome, relay_api::SyncError>>;

fn start_push(host: &Arc<std::sync::Mutex<Host>>) -> HeldPush {
    let push = Arc::new(
        host.lock()
            .unwrap()
            .begin_lock_push()
            .expect("a relay vault pushes at a lock click"),
    );
    let thread = {
        let push = Arc::clone(&push);
        std::thread::spawn(move || (push.push(), Instant::now()))
    };
    HeldPush { push, thread }
}

/// The timer, the sleep of the Mac or the CLI locks (`Host::lock`, as the auto-lock of
/// `Host::poll` does) while the relay holds a request of the push: the vault is locked
/// and back in the shared slot when the lock returns, the relay session of the push is
/// gone, and the push ends at once.
fn a_lock_ends_the_held_push(host: &Arc<std::sync::Mutex<Host>>, relay: &FakeRelay) {
    let heads = relay.count("GET /v1/sync/head");
    let gate = relay.hold("GET /v1/sync/head", Duration::from_secs(15));
    let held = start_push(host);
    wait_until(|| relay.count("GET /v1/sync/head") > heads);
    assert!(held.push.holds_unlocked_vault());
    assert!(held.push.relay_has_session());

    let started = Instant::now();
    host.lock().unwrap().lock().unwrap();
    let waited = started.elapsed();
    eprintln!("A lock during the push of a lock click: {waited:?}");
    assert!(waited < Duration::from_millis(200));
    assert!(!held.push.holds_unlocked_vault());
    assert!(!held.push.relay_has_session());
    {
        let host = host.lock().unwrap();
        assert!(!host.lock_is_pushing());
        assert!(host.session().is_locked());
        assert!(host.session().has_file());
    }

    let (result, ended) = held.thread.join().unwrap();
    gate.release();
    let after = ended.duration_since(started);
    eprintln!("The push ended {after:?} after the lock.");
    assert!(after < Duration::from_secs(2));
    assert!(!matches!(result, Some(Ok(_))));
    let push = Arc::into_inner(held.push).unwrap();
    host.lock().unwrap().finish_lock_push(push, result).unwrap();
    assert!(host.lock().unwrap().session().is_locked());
}

#[test]
fn a_lock_ends_the_push_of_a_lock_click_for_a_connect_store() {
    let cloud = Cloud::new();
    let version = cloud.version();
    let host = changed_shared_host(&cloud);
    a_lock_ends_the_held_push(&host, &cloud.relay);
    let mut host = into_host(host);
    host.unlock_vault(PASS).unwrap();
    assert!(has_item(&host, "Saved on this Mac"));
    poll_until(&mut host, |_| cloud.version() > version);
}

/// A vault store with its own device key, not a Connect account key.
struct OwnKey {
    dir: tempfile::TempDir,
    relay: Arc<FakeRelay>,
    connect: FakeConnect,
    path: std::path::PathBuf,
    team: String,
}

impl OwnKey {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let relay = Arc::new(FakeRelay::start());
        // A Connect service of its own: this store never asks it.
        let connect = FakeConnect::start();
        let path = dir.path().join("Own.db");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let mut registry = Registry::new();
        let id = registry.add("Own", &path, now()).unwrap();
        let sync = RelaySync::new(RelayConfig::in_data_dir(dir.path(), &path, &relay.url, &id));
        let report = standalone::create_team(
            &sync,
            &mut vault,
            PASS,
            "Own",
            &relay.team_code(),
            "Test Mac",
        )
        .unwrap();
        let team = report.link.team_id.clone();
        assert!(!report.link.connect);
        registry.entry_mut(&id).unwrap().sync = Some(SyncLink::relay(&id, report.link));
        registry.save(dir.path()).unwrap();
        drop(vault);
        Self {
            dir,
            relay,
            connect,
            path,
            team,
        }
    }

    fn changed_host(&self) -> Arc<std::sync::Mutex<Host>> {
        let mut host = open_host(
            self.dir.path(),
            &self.path,
            true,
            Arc::new(MemoryKeyStore::new()),
            &self.connect.url,
        );
        poll_until(&mut host, |host| status(host) == "up_to_date");
        wait_until(|| !host.sync_is_running());
        add(&host, "Saved on this Mac");
        Arc::new(std::sync::Mutex::new(host))
    }
}

#[test]
fn a_lock_ends_the_push_of_a_lock_click_for_an_own_key_store() {
    let own = OwnKey::new();
    let version = own.relay.version_of(&own.team);
    let host = own.changed_host();
    assert!(!host.lock().unwrap().connect_session().is_open());
    a_lock_ends_the_held_push(&host, &own.relay);
    host.lock().unwrap().unlock_vault(PASS).unwrap();
    assert!(has_item(&host.lock().unwrap(), "Saved on this Mac"));
    // The next lock click pushes the change.
    lock_click(&host).join().unwrap();
    assert!(own.relay.version_of(&own.team) > version);
}

#[test]
fn an_unlock_during_the_push_of_a_lock_click_answers_busy() {
    let cloud = Cloud::new();
    let host = changed_shared_host(&cloud);
    let heads = cloud.relay.count("GET /v1/sync/head");
    let gate = cloud
        .relay
        .hold("GET /v1/sync/head", Duration::from_secs(15));
    let held = start_push(&host);
    wait_until(|| cloud.relay.count("GET /v1/sync/head") > heads);
    let refused = host.lock().unwrap().unlock_vault(PASS).unwrap_err();
    assert_eq!(refused.code, "busy");
    assert_eq!(refused.message, "Apassy is locking. Try again in a moment.");
    assert!(host.lock().unwrap().begin_touch_id_unlock().is_err());
    host.lock().unwrap().lock().unwrap();
    let (result, _) = held.thread.join().unwrap();
    gate.release();
    let push = Arc::into_inner(held.push).unwrap();
    host.lock().unwrap().finish_lock_push(push, result).unwrap();
    host.lock().unwrap().unlock_vault(PASS).unwrap();
}

#[test]
fn a_push_dropped_without_its_last_step_locks_and_returns_the_vault() {
    let cloud = Cloud::new();
    let host = changed_shared_host(&cloud);
    let push = host.lock().unwrap().begin_lock_push().unwrap();
    // A panic in step 2 drops the push without step 3.
    let dropped = std::thread::spawn(move || {
        let _push = push;
        panic!("synthetic panic during the push");
    })
    .join();
    assert!(dropped.is_err());
    let mut host = into_host(host);
    assert!(!host.lock_is_pushing());
    assert!(host.session().is_locked());
    host.poll();
    assert!(host.session().has_file());
    host.unlock_vault(PASS).unwrap();
    assert!(has_item(&host, "Saved on this Mac"));
}

#[test]
fn a_plain_read_of_the_shares_does_not_start_the_sync_schedule_again() {
    fn read_shares(host: &mut Host) {
        let reads = host.account_feed().unwrap().share_reads();
        host.account_feed().unwrap().wake();
        wait_until(|| {
            host.poll();
            host.account_feed().unwrap().share_reads() > reads
        });
    }
    let cloud = Cloud::new();
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, sync_ready);
    // The first read can bring new shares, which starts the schedule again.
    read_shares(&mut host);
    let generation = host.sync_generation();
    read_shares(&mut host);
    read_shares(&mut host);
    assert_eq!(host.sync_generation(), generation);
}

#[test]
fn an_auto_lock_sends_nothing_to_the_relay_under_the_host_lock() {
    let cloud = Cloud::new();
    let version = cloud.version();
    let host = changed_shared_host(&cloud);
    let mut host = into_host(host);
    let puts = cloud.relay.count("PUT /v1/sync/snapshot");
    let started = Instant::now();
    host.lock().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(cloud.relay.count("PUT /v1/sync/snapshot"), puts);
    host.unlock_vault(PASS).unwrap();
    poll_until(&mut host, |_| cloud.version() > version);
}

#[test]
fn a_lock_stops_the_feed_before_its_next_request() {
    let cloud = Cloud::new();
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, sync_ready);
    first_share_read_done(&mut host);
    let reads = cloud.connect.count("GET /v1/account");
    cloud
        .connect
        .slow_next_answers("GET /v1/account", 1, Duration::from_secs(2));
    host.account_feed().unwrap().wake();
    poll_until(&mut host, |_| {
        cloud.connect.count("GET /v1/account") > reads
    });
    host.lock().unwrap();
    assert!(host.connect_session().signer().is_none());
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(3500) {
        host.poll();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(cloud.connect.count("GET /v1/account"), reads + 1);
    assert!(host.connect_session().with_account(|_| Ok(())).is_err());
}

/// Wait until the feed took the share read of the unlock and runs no job (also none
/// that this read started again), so that no request of an earlier job comes after the
/// count of a test.
fn first_share_read_done(host: &mut Host) {
    wait_until(|| {
        host.poll();
        let feed = host.account_feed().unwrap();
        feed.share_reads() > 0 && feed.is_idle()
    });
}

#[test]
fn a_lock_ends_a_share_read_between_its_requests() {
    let cloud = Cloud::new();
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, sync_ready);
    first_share_read_done(&mut host);
    let stores = cloud.connect.count("GET /v1/account/vaults");
    // The feed's read and the worker's device step both read the stores: whichever
    // comes first waits while the lock comes.
    cloud
        .connect
        .slow_next_answers("GET /v1/account/vaults", 2, Duration::from_secs(2));
    host.account_feed().unwrap().wake();
    poll_until(&mut host, |_| {
        cloud.connect.count("GET /v1/account/vaults") > stores
    });
    let sent = cloud.connect.log().len();
    host.lock().unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(4500) {
        host.poll();
        std::thread::sleep(Duration::from_millis(100));
    }
    // Also the device step of the sync worker (it reads the stores and the account)
    // sends nothing after the lock.
    let log = cloud.connect.log();
    assert_eq!(
        log.len(),
        sent,
        "requests after the lock: {:?}, before it: {:?}",
        &log[sent..],
        &log[sent.saturating_sub(8)..sent]
    );
}

#[test]
fn the_next_policy_refuses_a_later_copy_from_a_removed_device() {
    use apassy::sync::{HeadFields, sha256_hex};
    use fake_relay::StoredHead;

    let cloud = Cloud::new();
    let peer = cloud.peer();
    let removed = ConnectAccount::open(&*peer.store, &account_file(peer.dir.path()))
        .unwrap()
        .unwrap();
    let signer = removed.signer().unwrap();
    let device_id = cloud
        .relay
        .team_devices(&cloud.team)
        .into_iter()
        .find(|(_, key)| key.as_slice() == signer.public_key())
        .unwrap()
        .0;
    cloud.relay.answer_polls_at_once(true);
    let mut host = cloud.unlocked_host(true);
    poll_until(&mut host, sync_ready);

    let account = host.connect_session();
    let (device, action) = account
        .with_account(|account| {
            let device = account
                .view()?
                .devices
                .into_iter()
                .find(|device| device.device_id == removed.state().device_id)
                .unwrap();
            let action = account.revoke_action(&device);
            Ok((device, action))
        })
        .unwrap();
    let epoch = host.session().epoch().unwrap();
    let proof = host
        .owner_gate()
        .authorize(action, OwnerCheck::passphrase(PASS))
        .unwrap();
    account
        .with_account(|account| account.revoke(&device, proof, &epoch))
        .unwrap();
    host.poll();

    let last = cloud.relay.heads_of(&cloud.team).pop().unwrap();
    let bytes = b"Synthetic replacement snapshot".to_vec();
    let fields = HeadFields {
        version: last.version + 1,
        previous: last.hash(),
        snapshot_sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
        device_id,
        ..HeadFields::parse_v2(&last.text).unwrap()
    };
    let signed = signer.sign_head(fields).unwrap();
    let downloads = cloud.relay.count("GET /v1/sync/snapshot");
    cloud.relay.replace_store_from(
        &cloud.team,
        vec![(
            StoredHead {
                version: last.version + 1,
                text: signed.text,
                signature: signed.signature,
                device_id,
            },
            bytes,
        )],
    );
    poll_until(&mut host, |host| status(host) == "problem");
    assert_eq!(cloud.relay.count("GET /v1/sync/snapshot"), downloads);
    assert!(!host.session().is_locked());
}

#[test]
fn open_vault_refuses_an_alias_into_a_registered_sync_folder() {
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("Work.db");
    let folder = dir.path().join("Synced");
    std::fs::create_dir(&folder).unwrap();
    drop(Vault::create(&local, PASS).unwrap());
    let copy = folder.join("Work.db");
    std::fs::copy(&local, &copy).unwrap();
    let alias = dir.path().join("Alias.db");
    std::os::unix::fs::symlink(&copy, &alias).unwrap();
    let mut registry = Registry::default();
    let vault = registry.add("Work", &local, now()).unwrap();
    registry.entry_mut(&vault).unwrap().sync = Some(SyncLink::new(&vault, &folder, "Work.db"));
    registry.save(dir.path()).unwrap();
    let core = Core::new(dir.path());
    let reply = core.call(&json!({"op":"vault_open","path":alias}));
    assert_eq!(reply["error"]["code"], "synced_copy");
    assert_eq!(
        std::fs::read(&local).unwrap().len(),
        std::fs::read(&copy).unwrap().len()
    );
}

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
    fn set_store_sync_verifier(&self, verifier: fake_connect::StoreSyncVerifier) {
        fake_relay::FakeRelay::set_store_sync_verifier(self, verifier);
    }
}
