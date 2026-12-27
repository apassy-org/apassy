#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::Permissions;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use apassy::contracts::CredentialKind;
use apassy::host::node::{register_test_remote_connect, register_test_remote_node};
use apassy::node::NodeOptions;
use apassy::node::backend::{
    AuditRow, CatalogItem, CreatedAgent, NewCloudAgent, NodeAgentId, NodeBackend, NodeConfig,
    NodeError, NodeRunId, NodeSecret, NodeTeamId, PendingRun, RunState, RunningNode, SyncReport,
};
use apassy::node::funnel::{CliOutput, TailscaleCli};
use apassy::node::master_key::NoKeychain;
use apassy::node::tunnel::{ConnectSetup, Failure, TunnelAuth};
use apassy::vault::exceptions::ExceptionKind;
use apassy::vault::{EnvDelivery, Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

const PASS: &str = "Synthetic remote vault passphrase";
const WAIT: Duration = Duration::from_secs(8);
const FAST: Duration = Duration::from_millis(200);
const DNS: &str = "mac.example.ts.net";
type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

#[derive(Default)]
struct FakeCli(
    Mutex<Option<(String, String)>>,
    Mutex<Option<Pause>>,
    Mutex<Option<(String, String)>>,
    AtomicBool,
    AtomicUsize,
    /// How many times Funnel was turned on.
    AtomicUsize,
);

impl TailscaleCli for FakeCli {
    fn run(&self, args: &[&str]) -> Option<CliOutput> {
        if args == ["status", "--json"] {
            self.4.fetch_add(1, Ordering::SeqCst);
        }
        if let ["funnel", "--bg", ..] = args {
            self.5.fetch_add(1, Ordering::SeqCst);
            if self.3.load(Ordering::SeqCst) {
                return Some(CliOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "Funnel is not available on your tailnet.".into(),
                });
            }
            let p = self.1.lock().unwrap().take();
            if let Some((entered, release)) = p {
                entered.send(()).unwrap();
                let _ = release.recv_timeout(WAIT);
            }
        }
        let mut route = self.0.lock().unwrap();
        let stdout = match args {
            ["status", "--json"] => json!({
                "BackendState": "Running", "TailscaleIPs": ["100.64.9.9"], "Self": {"DNSName": format!("{DNS}."), "TailscaleIPs": ["100.64.9.9"]}
            }),
            ["serve", "status", "--json"] => match route.as_ref() {
                Some((port, target)) => {
                    let host = format!("{DNS}:{port}");
                    let mut tcp = json!({port: {"HTTPS": true}});
                    if let Some((p, t)) = self.2.lock().unwrap().as_ref() {
                        tcp[p] = json!({"TCPForward": t, "ProxyProtocol": 1});
                    }
                    json!({
                        "TCP": tcp,
                        "Web": {&host: {"Handlers": {"/": {"Proxy": target}}}},
                        "AllowFunnel": {&host: true}
                    })
                }
                None => match self.2.lock().unwrap().as_ref() {
                    Some((port, target)) => {
                        json!({"TCP": {port: {"TCPForward": target, "ProxyProtocol": 1}}})
                    }
                    None => json!({}),
                },
            },
            ["serve", "--bg", tcp, _, target] => {
                *self.2.lock().unwrap() = Some((
                    tcp.trim_start_matches("--tcp=").into(),
                    target.trim_start_matches("tcp://").into(),
                ));
                json!({})
            }
            ["serve", _, "off"] => {
                *self.2.lock().unwrap() = None;
                json!({})
            }
            ["funnel", "--bg", port, target] => {
                *route = Some((port.trim_start_matches("--https=").into(), (*target).into()));
                json!({})
            }
            ["funnel", _, "off"] => {
                *route = None;
                json!({})
            }
            other => panic!("Unexpected fake Tailscale call: {other:?}"),
        };
        Some(CliOutput {
            success: true,
            stdout: stdout.to_string(),
            stderr: String::new(),
        })
    }
}

#[derive(Default)]
struct Counts {
    starts: AtomicUsize,
    stops: AtomicUsize,
    revocations: Mutex<Vec<u64>>,
    catalog: Mutex<Vec<String>>,
    reject_list: AtomicBool,
    reject_revoke_once: AtomicBool,
    stop_pause: Mutex<Option<Pause>>,
}

#[derive(Default)]
struct FakeBackend {
    counts: Arc<Counts>,
    fail: bool,
    pause: Mutex<Option<Pause>>,
}

impl NodeBackend for FakeBackend {
    fn start(&self, config: NodeConfig) -> Result<Box<dyn RunningNode>, NodeError> {
        self.counts.starts.fetch_add(1, Ordering::SeqCst);
        let pause = self.pause.lock().unwrap().take();
        if let Some((entered, release)) = pause {
            entered.send(()).unwrap();
            let _ = release.recv_timeout(WAIT);
        }
        if self.fail {
            return Err(NodeError::new(
                "test_failure",
                "The test node cannot start.",
            ));
        }
        Ok(Box::new(FakeRunning {
            counts: self.counts.clone(),
            public: config.public_listen,
        }))
    }

    fn start_on_tailnet(
        &self,
        config: NodeConfig,
        _: Option<apassy::node::backend::NodeTailnet>,
    ) -> Result<Box<dyn RunningNode>, NodeError> {
        self.start(config)
    }
}

struct FakeRunning {
    counts: Arc<Counts>,
    public: Option<SocketAddr>,
}

impl RunningNode for FakeRunning {
    fn node_addr(&self) -> SocketAddr {
        ([127, 0, 0, 1], 0).into()
    }
    fn public_addr(&self) -> Option<SocketAddr> {
        self.public
    }
    fn tailnet_addr(&self) -> Option<SocketAddr> {
        Some(([127, 0, 0, 1], 9).into())
    }
    fn local_route_addr(&self) -> Option<SocketAddr> {
        self.tailnet_addr()
    }
    fn create_team(&self, _: &str) -> Result<NodeTeamId, NodeError> {
        Ok(NodeTeamId("synthetic-team".into()))
    }
    fn has_team(&self, team: &NodeTeamId) -> bool {
        team.0 == "synthetic-team"
    }
    fn check_value(&self, _: &NodeSecret) -> Result<(), NodeError> {
        Ok(())
    }
    fn sync_items(&self, _: &NodeTeamId, _: &[CatalogItem]) -> Result<SyncReport, NodeError> {
        Ok(SyncReport::default())
    }
    fn create_agent(&self, _: &NodeTeamId, _: &NewCloudAgent) -> Result<CreatedAgent, NodeError> {
        unreachable!("The fixture creates agents in the vault.")
    }
    fn set_agent_items(
        &self,
        _: &NodeTeamId,
        _: NodeAgentId,
        items: &[String],
    ) -> Result<(), NodeError> {
        if self.counts.reject_list.load(Ordering::SeqCst) {
            return Err(NodeError::new("test_failure", "List refused."));
        }
        *self.counts.catalog.lock().unwrap() = items.to_vec();
        Ok(())
    }
    fn revoke_agent(&self, _: &NodeTeamId, agent: NodeAgentId) -> Result<(), NodeError> {
        if self.counts.reject_revoke_once.swap(false, Ordering::SeqCst) {
            return Err(NodeError::new(
                "test_failure",
                "The test revoke did not reach the node.",
            ));
        }
        self.counts.revocations.lock().unwrap().push(agent.0);
        Ok(())
    }
    fn wait_pending(&self, _: &NodeTeamId, _: Duration) -> Result<Vec<PendingRun>, NodeError> {
        thread::sleep(Duration::from_millis(5));
        Ok(vec![])
    }
    fn release(
        &self,
        _: &NodeTeamId,
        _: NodeRunId,
        _: Vec<NodeSecret>,
        _: Option<&str>,
    ) -> Result<RunState, NodeError> {
        unreachable!("The fake backend has no runs.")
    }
    fn deny(&self, _: &NodeTeamId, _: NodeRunId, _: &str) -> Result<RunState, NodeError> {
        unreachable!("The fake backend has no runs.")
    }
    fn run_state(&self, _: &NodeTeamId, _: NodeRunId) -> Result<RunState, NodeError> {
        unreachable!("The fake backend has no runs.")
    }
    fn recent_audit(
        &self,
        _: &NodeTeamId,
        _: Option<NodeRunId>,
        _: u32,
    ) -> Result<Vec<AuditRow>, NodeError> {
        Ok(vec![])
    }
    fn stop(self: Box<Self>) {
        let pause = self.counts.stop_pause.lock().unwrap().take();
        if let Some((entered, release)) = pause {
            entered.send(()).unwrap();
            let _ = release.recv_timeout(WAIT);
        }
        self.counts.stops.fetch_add(1, Ordering::SeqCst);
    }
}

type EventSender = mpsc::Sender<Value>;

unsafe extern "C" fn event(context: *mut c_void, event: *const c_char) {
    // SAFETY: Client keeps the sender alive through free. The C string stays
    // valid until this callback returns.
    let (sender, bytes) = unsafe { (&*context.cast::<EventSender>(), CStr::from_ptr(event)) };
    if let Ok(value) = serde_json::from_slice(bytes.to_bytes()) {
        let _ = sender.send(value);
    }
}

struct Handle(*mut ApassyMac);

// SAFETY: The FFI permits concurrent calls on a live handle. All test threads
// borrow it in a scope that ends before drop and free.
unsafe impl Sync for Handle {}

impl Handle {
    fn call(&self, request: Value) -> Value {
        self.call_text(request.to_string())
    }

    fn call_text(&self, request: String) -> Value {
        let request = CString::new(request).unwrap();
        // SAFETY: The handle and request stay valid through the call.
        let reply = unsafe { apassy_mac_call(self.0, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The test owns the returned C string until free.
        let parsed = unsafe {
            let parsed = serde_json::from_slice(CStr::from_ptr(reply).to_bytes());
            apassy_mac_free_string(reply);
            parsed
        };
        parsed.unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let result = self.call(request);
        assert_eq!(result["ok"], true, "{result}");
        result["result"].clone()
    }

    fn remote(&self) -> Value {
        self.ok(json!({"op":"remote"}))
    }

    fn wait_remote(&self, ready: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let result = self.remote();
            if ready(&result) {
                return result;
            }
            assert!(Instant::now() < deadline, "Last remote snapshot: {result}");
            thread::sleep(Duration::from_millis(15));
        }
    }

    fn unlock(&self) {
        assert_eq!(
            self.ok(json!({"op":"unlock", "passphrase":PASS}))["state"],
            "unlocked"
        );
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: All callers have returned and the event context is still live.
        unsafe { apassy_mac_free(self.0) };
    }
}

struct Client {
    handle: Handle,
    _sender: Box<EventSender>,
    events: mpsc::Receiver<Value>,
}

impl Client {
    fn new(dir: &Path) -> Self {
        Self::start(dir, true)
    }

    /// `service`: the agent service runs, so the node can start.
    fn start(dir: &Path, service: bool) -> Self {
        let (sender, events) = mpsc::channel();
        let mut sender = Box::new(sender);
        let config = CString::new(
            json!({
                "data_dir":dir, "start_broker":service, "log_decisions":false
            })
            .to_string(),
        )
        .unwrap();
        // SAFETY: The config stays live through new. The sender outlives the handle.
        let handle = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                Some(event),
                Some(event),
                ptr::from_mut(&mut *sender).cast(),
            )
        };
        assert!(!handle.is_null());
        Self {
            handle: Handle(handle),
            _sender: sender,
            events,
        }
    }

    fn answer_enable(&self, outcome: &str) -> Value {
        self.answer_remote(json!({"op":"remote_on"}), outcome)
    }

    fn answer_remote(&self, request: Value, outcome: &str) -> Value {
        thread::scope(|scope| {
            let handle = &self.handle;
            let response = scope.spawn(move || handle.call(request));
            let check = next_check(&self.events);
            assert_eq!(check["subject"], "remote");
            assert_eq!(check["method"], "touch_id");
            handle.ok(json!({
                "op":"owner_check_finish", "check_id":check["check_id"], "outcome":outcome
            }));
            response.join().unwrap()
        })
    }
}

fn next_check(events: &mpsc::Receiver<Value>) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let event = events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap();
        if event["type"] == "check" {
            return event;
        }
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    cli: Arc<FakeCli>,
    backend: Arc<FakeBackend>,
    agents: Vec<u64>,
}

impl Fixture {
    fn new(on: bool, fail: bool, agents: usize) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let mut vault = Vault::create(&dir.path().join("test.vault"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault.set_cloud_route_on(on).unwrap();
        vault.set_cloud_node_team(Some("synthetic-team")).unwrap();
        let agents = (1..=agents)
            .map(|id| {
                vault
                    .add_remote_agent(&format!("Agent {id}"), id as u64, 253_402_300_799, None)
                    .unwrap()
            })
            .collect();

        let backend = Arc::new(FakeBackend {
            fail,
            ..FakeBackend::default()
        });
        let cli = Arc::new(FakeCli::default());
        register_test_remote_node(
            dir.path(),
            NodeOptions {
                backend: backend.clone(),
                cli: cli.clone(),
                keys: Arc::new(NoKeychain),
                data_dir: dir.path().join("node"),
            },
        );
        Self {
            dir,
            cli,
            backend,
            agents,
        }
    }

    fn open(&self) -> Client {
        self.open_with_visibility(true)
    }

    fn open_with_visibility(&self, visible: bool) -> Client {
        let client = Client::new(self.dir.path());
        client
            .handle
            .ok(json!({"op":"vault_open","path":self.dir.path().join("test.vault")}));
        client
            .handle
            .ok(json!({"op":"remote_visibility","visible":visible}));
        client
    }

    fn update_vault(&self, update: impl FnOnce(&mut Vault)) {
        let mut vault = Vault::open(&self.dir.path().join("test.vault")).unwrap();
        vault.unlock(PASS).unwrap();
        update(&mut vault);
        vault.lock().unwrap();
    }

    fn with_credentials() -> Self {
        let fixture = Self::new(true, false, 1);
        fixture.update_vault(|vault| Self::seed_credentials(vault, fixture.agents[0]));
        fixture
    }

    fn seed_credentials(vault: &mut Vault, agent: u64) {
        for index in 1..=2 {
            let id = vault
                .add(ItemDraft {
                    title: format!("Key {index}"),
                    kind: CredentialKind::ApiKey,
                    notes: "private note".into(),
                    tags: Vec::new(),
                    fields: vec![Field {
                        name: "token".into(),
                        value: SecretValue::new("synthetic-value-1234567890".into()),
                        secret: true,
                    }],
                })
                .unwrap()
                .id;
            assert_eq!(id, index);
            vault
                .set_env_binding_with(
                    id,
                    &format!("SYNTH_KEY_{index}"),
                    "token",
                    &EnvDelivery::Placeholder(vec!["api.example.com".into()]),
                )
                .unwrap();
        }
        vault
            .add_agent_exception(agent, 1, ExceptionKind::Only)
            .unwrap();
    }

    fn pause_start(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, started) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        *self.backend.pause.lock().unwrap() = Some((entered, wait));
        (started, release)
    }

    fn stops(&self) -> usize {
        self.backend.counts.stops.load(Ordering::SeqCst)
    }

    fn funnel(&self) -> bool {
        self.cli.0.lock().unwrap().is_some()
    }

    fn wait_stopped(&self, count: usize) {
        let deadline = Instant::now() + WAIT;
        while self.stops() < count || self.funnel() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn remote_credentials_are_atomic_fresh_and_mirrored() {
    let fixture = Fixture::with_credentials();
    let client = fixture.open();
    let handle = &client.handle;
    handle.unlock();
    handle.wait_remote(|state| state["running"] == true);
    let id = fixture.agents[0];
    let read = json!({"op":"remote_credentials","id":id});
    let before = handle.ok(read.clone());
    assert_eq!(
        before["items"],
        json!([
            {"id":1,"name":"Key 1","kind":"api_key","chosen":true,"fixed":false},
            {"id":2,"name":"Key 2","kind":"api_key","chosen":false,"fixed":false}
        ])
    );
    assert!(!before.to_string().contains("synthetic-value"));
    assert!(!before.to_string().contains("private note"));
    let save = |seen: &Value, wanted: Vec<u64>| {
        json!({
            "op":"remote_credentials_save","id":id,"seen":seen["seen"],"wanted":wanted
        })
    };
    let counts = &fixture.backend.counts;
    let initial = counts.catalog.lock().unwrap().clone();
    assert_eq!(initial.len(), 1);
    let mixed = save(&before, vec![2]);
    assert_eq!(
        client.answer_remote(mixed.clone(), "cancelled")["error"]["code"],
        "cancelled"
    );
    assert_eq!(handle.ok(read.clone()), before);
    assert_eq!(client.answer_remote(mixed.clone(), "passed")["ok"], true);
    let after = handle.ok(read.clone());
    assert_eq!(after["items"][0]["chosen"], false);
    assert_eq!(after["items"][1]["chosen"], true);
    let updated = counts.catalog.lock().unwrap().clone();
    assert_eq!(updated.len(), 1);
    assert_ne!(initial, updated);
    assert_eq!(handle.call(mixed)["error"]["code"], "changed");
    assert_eq!(
        handle.call(save(&after, vec![1; 501]))["error"]["code"],
        "invalid_input"
    );
    handle.ok(save(&after, vec![]));
    assert!(counts.catalog.lock().unwrap().is_empty());
    let empty = handle.ok(read.clone());
    counts.reject_list.store(true, Ordering::SeqCst);
    assert_eq!(
        client.answer_remote(save(&empty, vec![1]), "passed")["error"]["code"],
        "sync_failed"
    );
    assert_eq!(handle.ok(read)["items"][0]["chosen"], true);
}

#[test]
fn remote_credentials_update_the_initial_catalog_before_start_finishes() {
    let fixture = Fixture::with_credentials();
    let (entered, started) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    *fixture.cli.1.lock().unwrap() = Some((entered, wait));
    let client = fixture.open();
    let handle = &client.handle;
    handle.unlock();
    started.recv_timeout(WAIT).unwrap();
    let catalog = &fixture.backend.counts.catalog;
    assert_eq!(catalog.lock().unwrap().len(), 1);
    let id = fixture.agents[0];
    let list = handle.ok(json!({"op":"remote_credentials","id":id}));
    handle.ok(json!({"op":"remote_credentials_save","id":id,"seen":list["seen"],"wanted":[]}));
    assert!(catalog.lock().unwrap().is_empty());
    release.send(()).unwrap();
    handle.wait_remote(|state| state["running"] == true);
    assert!(catalog.lock().unwrap().is_empty());
}

#[test]
fn remote_credentials_fence_equal_ids_across_unlocked_vaults() {
    let fixture = Fixture::with_credentials();
    let path = fixture.dir.path().join("Work.vault");
    let id = fixture.agents[0];
    {
        let mut work = Vault::create(&path, PASS).unwrap();
        work.unlock(PASS).unwrap();
        assert_eq!(
            work.add_remote_agent("Agent 1", 1, 253_402_300_799, None)
                .unwrap(),
            id
        );
        Fixture::seed_credentials(&mut work, id);
    }
    let client = Client::new(fixture.dir.path());
    let handle = &client.handle;
    handle.ok(json!({"op":"vault_open","path":path}));
    handle.ok(json!({"op":"vault_open","path":fixture.dir.path().join("test.vault")}));
    handle.unlock();
    handle.wait_remote(|state| state["running"] == true);
    let work = || {
        handle.ok(json!({"op":"multi_vault_status"}))["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vault| vault["active"] == false)
            .unwrap()
            .clone()
    };
    handle.ok(json!({"op":"multi_vault_unlock","vault":work()["id"],"passphrase":PASS}));
    let next = work();
    let unlock = handle.ok(json!({"op":"session"}))["unlock_id"].clone();
    let read = json!({"op":"remote_credentials","id":id});
    let before = handle.ok(read.clone());
    let save = json!({"op":"remote_credentials_save","id":id,"seen":before["seen"],"wanted":[2]});
    thread::scope(|scope| {
        let response = scope.spawn(|| handle.call(save.clone()));
        next_check(&client.events);
        handle.ok(
            json!({"op":"multi_vault_activate","vault":next["id"],"unlock_id":next["unlock_id"]}),
        );
        assert_eq!(response.join().unwrap()["error"]["code"], "changed");
    });
    let fenced = format!("{}{}", json!({"in_vault":unlock}), read);
    assert_eq!(handle.call_text(fenced)["error"]["code"], "changed");
    assert_eq!(handle.call(save)["error"]["code"], "changed");
    let after = handle.ok(read);
    assert_ne!(before["seen"], after["seen"]);
    assert_eq!(before["items"], after["items"]);
}

#[test]
fn remote_credentials_refuse_a_lock_or_removal_during_the_prompt() {
    for lock in [false, true] {
        let fixture = Fixture::with_credentials();
        let client = fixture.open();
        let handle = &client.handle;
        handle.unlock();
        handle.wait_remote(|state| state["running"] == true);
        let id = fixture.agents[0];
        let read = json!({"op":"remote_credentials","id":id});
        let list = handle.ok(read.clone());
        thread::scope(|scope| {
            let response = scope.spawn(|| {
                handle.call(json!({
                    "op":"remote_credentials_save","id":id,"seen":list["seen"],"wanted":[2]
                }))
            });
            let check = next_check(&client.events);
            assert_eq!(handle.ok(read.clone()), list);
            if lock {
                handle.ok(json!({"op":"lock"}));
            } else {
                handle.ok(json!({"op":"remote_agent_remove","id":id}));
            }
            let deadline = Instant::now() + WAIT;
            loop {
                let event = client
                    .events
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap();
                if event["type"] == "cancel" && event["check_id"] == check["check_id"] {
                    break;
                }
            }
            assert_eq!(response.join().unwrap()["error"]["code"], "changed");
        });
        if lock {
            handle.unlock();
            assert_eq!(handle.ok(read)["items"], list["items"]);
        } else {
            assert_eq!(handle.call(read)["error"]["code"], "not_found");
        }
    }
}

#[test]
fn enable_checks_the_owner_and_off_stops_the_node() {
    let fx = Fixture::new(false, false, 0);
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(
        client.answer_enable("cancelled")["error"]["code"],
        "cancelled"
    );
    assert_eq!(handle.remote()["route_on"], false);
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 0);

    assert_eq!(client.answer_enable("passed")["ok"], true);
    let state = handle.wait_remote(|state| state["address"].is_string());
    assert_eq!(state["address"], format!("https://{DNS}:8443/mcp"));
    assert!(fx.funnel());
    handle.ok(json!({"op":"remote_off"}));
    fx.wait_stopped(1);
    handle.wait_remote(|state| state["route_on"] == false && state["loaded"] == true);
}

#[test]
fn a_start_failure_explains_the_problem() {
    let fx = Fixture::new(true, true, 0);
    let client = fx.open();
    client.handle.unlock();
    let state = client
        .handle
        .wait_remote(|state| state["problem"]["kind"] == "failed");
    assert_eq!(state["problem"]["message"], "The test node cannot start.");
    assert_eq!(state["route_on"], true);
    assert_eq!(state["running"], false);
    assert!(!fx.funnel());
}

#[test]
fn remove_revokes_agents_with_the_node_on_and_off() {
    let fx = Fixture::new(true, false, 2);
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    handle.wait_remote(|state| {
        state["running"] == true && state["agents"].as_array().unwrap().len() == 2
    });
    handle.ok(json!({"op":"remote_agent_remove", "id":fx.agents[0]}));
    handle.wait_remote(|state| state["agents"].as_array().unwrap().len() == 1);
    assert!(fx.backend.counts.revocations.lock().unwrap().contains(&1));

    handle.ok(json!({"op":"remote_off"}));
    fx.wait_stopped(1);
    handle.wait_remote(|state| {
        state["route_on"] == false && state["agents"].as_array().unwrap().len() == 1
    });
    handle.ok(json!({"op":"remote_agent_remove", "id":fx.agents[1]}));
    handle.wait_remote(|state| state["agents"].as_array().unwrap().is_empty());
    assert!(!fx.backend.counts.revocations.lock().unwrap().contains(&2));

    assert_eq!(client.answer_enable("passed")["ok"], true);
    handle.wait_remote(|state| state["running"] == true);
    assert!(fx.backend.counts.revocations.lock().unwrap().contains(&2));
}

#[test]
fn slow_start_allows_session_and_lock_then_a_new_unlock_starts_again() {
    let fx = Fixture::new(true, false, 0);
    let (entered, release) = fx.pause_start();
    let client = fx.open();
    let handle = &client.handle;
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 0);
    handle.unlock();
    entered.recv_timeout(WAIT).unwrap();

    let began = Instant::now();
    assert_eq!(handle.ok(json!({"op":"session"}))["state"], "unlocked");
    assert!(began.elapsed() < FAST);
    assert_eq!(handle.ok(json!({"op":"lock"}))["state"], "locked");
    let began = Instant::now();
    assert_eq!(handle.ok(json!({"op":"session"}))["state"], "locked");
    assert!(began.elapsed() < FAST);
    assert_eq!(handle.remote()["unlocked"], false);
    assert!(!fx.funnel());

    handle.unlock();
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 1);
    release.send(()).unwrap();
    handle.wait_remote(|state| state["address"].is_string());
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 2);
    assert_eq!(fx.stops(), 1);
    drop(client);
    fx.wait_stopped(2);
}

#[test]
fn off_during_start_prevents_a_late_route() {
    let fx = Fixture::new(true, false, 0);
    let (entered, release) = fx.pause_start();
    let client = fx.open();
    client.handle.unlock();
    entered.recv_timeout(WAIT).unwrap();
    client.handle.ok(json!({"op":"remote_off"}));
    release.send(()).unwrap();
    fx.wait_stopped(1);
    let state = client.handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(state["route_on"], false);
    assert_eq!(state["running"], false);
    assert!(!fx.funnel());
}

#[test]
fn quit_during_funnel_waits_for_cleanup() {
    let fx = Fixture::new(true, false, 0);
    let (entered, started) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    *fx.cli.1.lock().unwrap() = Some((entered, wait));
    let client = fx.open();
    client.handle.unlock();
    started.recv_timeout(WAIT).unwrap();

    let began = Instant::now();
    thread::scope(|scope| {
        scope.spawn(move || {
            thread::sleep(Duration::from_millis(500));
            release.send(()).unwrap();
        });
        client.handle.ok(json!({"op":"prepare_shutdown"}));
        drop(client);
        assert_eq!(fx.stops(), 1);
        assert!(!fx.funnel());
        assert!(began.elapsed() < Duration::from_secs(10));
    });
}

#[test]
fn recovery_does_not_enable_funnel_for_a_tailnet_only_vault() {
    let fx = Fixture::new(false, false, 0);
    fx.update_vault(|vault| {
        vault.set_cloud_tailnet_on(true).unwrap();
        vault.set_cloud_node_team(Some("lost-team")).unwrap();
    });
    let client = fx.open();
    client.handle.unlock();
    let deadline = Instant::now() + WAIT;
    while fx.cli.2.lock().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "The fake tailnet route did not start."
        );
        thread::sleep(Duration::from_millis(15));
    }
    let state = client.handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(state["route_on"], false);
    assert!(!fx.funnel());
    drop(client);
    fx.update_vault(|vault| {
        let setting = vault.cloud_node_setting().unwrap();
        assert_eq!(setting.team_id.as_deref(), Some("synthetic-team"));
        assert!(!setting.route_on);
    });
}

#[test]
fn off_during_start_with_a_lost_team_stays_off() {
    let fx = Fixture::new(true, false, 0);
    fx.update_vault(|vault| vault.set_cloud_node_team(Some("lost-team")).unwrap());
    let (entered, release) = fx.pause_start();
    let client = fx.open();
    client.handle.unlock();
    entered.recv_timeout(WAIT).unwrap();
    client.handle.ok(json!({"op":"remote_off"}));
    release.send(()).unwrap();
    fx.wait_stopped(1);
    let state = client.handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(state["route_on"], false);
    assert_eq!(state["running"], false);
    drop(client);
    fx.update_vault(|vault| assert!(!vault.cloud_node_setting().unwrap().route_on));
}

#[test]
fn slow_stop_allows_session_in_under_200_ms() {
    let fx = Fixture::new(true, false, 0);
    let client = fx.open();
    client.handle.unlock();
    client
        .handle
        .wait_remote(|remote| remote["running"] == true);
    let (entered, stopping) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    *fx.backend.counts.stop_pause.lock().unwrap() = Some((entered, wait));

    client.handle.ok(json!({"op":"remote_off"}));
    stopping.recv_timeout(WAIT).unwrap();
    let began = Instant::now();
    client.handle.ok(json!({"op":"session"}));
    assert!(began.elapsed() < FAST);
    release.send(()).unwrap();
    fx.wait_stopped(1);
}

#[test]
fn a_failed_revoke_stops_and_restarts_to_deliver_it() {
    let fx = Fixture::new(true, false, 1);
    let client = fx.open();
    client.handle.unlock();
    client
        .handle
        .wait_remote(|remote| remote["running"] == true);
    fx.backend
        .counts
        .reject_revoke_once
        .store(true, Ordering::SeqCst);

    let result = client
        .handle
        .ok(json!({"op":"remote_agent_remove","id":fx.agents[0]}));
    assert_eq!(result["restart"], true);
    client.handle.wait_remote(|remote| {
        remote["running"] == true
            && remote["agents"] == json!([])
            && fx.backend.counts.starts.load(Ordering::SeqCst) >= 2
    });
    assert!(fx.stops() >= 1);
    assert_eq!(*fx.backend.counts.revocations.lock().unwrap(), vec![1]);
}

#[test]
fn passphrase_change_keeps_the_running_route() {
    let fx = Fixture::new(true, false, 0);
    let client = fx.open();
    client.handle.unlock();
    client
        .handle
        .wait_remote(|remote| remote["running"] == true);
    let new = "Synthetic changed remote vault passphrase";
    client
        .handle
        .ok(json!({"op":"change_passphrase","current":PASS,"new":new,"repeat":new}));
    client
        .handle
        .wait_remote(|remote| remote["running"] == true);
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 1);
    assert_eq!(fx.stops(), 0);
}

#[test]
fn an_off_route_checks_tailscale_when_the_agents_page_opens() {
    let fx = Fixture::new(false, false, 0);
    let client = fx.open_with_visibility(false);
    client.handle.unlock();
    client
        .handle
        .wait_remote(|remote| remote["unlocked"] == true);
    // Give the poller at least one chance to read after unlocking.
    thread::sleep(Duration::from_millis(650));
    assert_eq!(fx.cli.4.load(Ordering::SeqCst), 0);
    client
        .handle
        .ok(json!({"op":"remote_visibility","visible":true}));
    client.handle.wait_remote(|remote| remote["loaded"] == true);
    assert!(fx.cli.4.load(Ordering::SeqCst) > 0);
}

#[test]
fn tailnet_running_with_refused_funnel_has_no_public_address() {
    let fx = Fixture::new(true, false, 0);
    fx.update_vault(|vault| vault.set_cloud_tailnet_on(true).unwrap());
    fx.cli.3.store(true, Ordering::SeqCst);
    let client = fx.open();
    client.handle.unlock();

    let remote = client
        .handle
        .wait_remote(|remote| !remote["problem"].is_null());
    assert_eq!(remote["route_on"], true);
    assert_eq!(remote["running"], false);
    assert!(remote["address"].is_null());
    assert!(
        fx.cli.2.lock().unwrap().is_some(),
        "The fake tailnet route started"
    );
}

/// An account whose Connect registers the node and closes every other request: the tunnel
/// never opens, so no address of the Connect route works.
struct FakeConnect {
    origin: String,
    /// Why the account does not work.
    failure: Mutex<Option<Failure>>,
    account: AtomicBool,
}

impl FakeConnect {
    fn start() -> Self {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(WAIT));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut head, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    head.push_str(&line);
                }
                if !head.starts_with("POST /v1/tunnel/nodes ") {
                    continue;
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                let request: Value = serde_json::from_slice(&body).unwrap_or_default();
                let answer = json!({"ok": true, "result": {
                    "node_id": "node_aaaaaaaaaa", "account_id": "acc_aaaaaaaaaa",
                    "device_id": "dev_aaaaaaaaaa", "name": request["name"],
                    "pin": request["pin"], "public_name": "aaaaaaaaaa.node.example.test",
                    "online": false, "created_at": 1_790_000_000u64,
                }})
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                    answer.len()
                );
            }
        });
        Self {
            origin,
            failure: Mutex::new(None),
            account: AtomicBool::new(true),
        }
    }

    fn fail(&self, failure: Option<Failure>) {
        *self.failure.lock().unwrap() = failure;
    }
}

impl TunnelAuth for FakeConnect {
    fn origin(&self) -> String {
        self.origin.clone()
    }
    fn with_token(&self, call: &mut dyn FnMut(&str) -> Result<(), Failure>) -> Result<(), Failure> {
        self.entitled()?;
        call("tok-synthetic")
    }
    fn entitled(&self) -> Result<(), Failure> {
        self.failure.lock().unwrap().clone().map_or(Ok(()), Err)
    }
    fn has_account(&self) -> bool {
        self.account.load(Ordering::SeqCst)
    }
    fn device_id(&self) -> Option<String> {
        None
    }
    fn sign_out(&self) {}
}

fn add_connect(fx: &Fixture) -> Arc<FakeConnect> {
    let connect = Arc::new(FakeConnect::start());
    let mut setup = ConnectSetup::new(connect.clone());
    setup.acme = None;
    setup.zone = "node.example.test".into();
    register_test_remote_connect(fx.dir.path(), setup);
    connect
}

/// The node serves agents through Connect. No address works while the tunnel is closed.
fn wait_on_connect(handle: &Handle) -> Value {
    let state = handle.wait_remote(|state| state["running"] == true && state["route"] == "connect");
    assert!(state["address"].is_null(), "{state}");
    assert!(state["problem"].is_null(), "{state}");
    assert_eq!(state["route_on"], true);
    state
}

#[test]
fn connect_replaces_a_refused_funnel_and_funnel_comes_back_on_request() {
    let fx = Fixture::new(true, false, 0);
    add_connect(&fx);
    fx.cli.3.store(true, Ordering::SeqCst);
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    let refused = handle.wait_remote(|state| state["problem"]["kind"] == "policy");
    assert_eq!(refused["route"], "funnel");
    assert_eq!(refused["connect"]["available"], true);
    assert_eq!(refused["connect"]["state"], "off");

    // Funnel would work now: the choice, not the refusal, keeps it off.
    fx.cli.3.store(false, Ordering::SeqCst);
    handle.ok(json!({"op":"remote_route", "route":"connect"}));
    wait_on_connect(handle);
    assert!(!fx.funnel());

    handle.ok(json!({"op":"remote_route", "route":"funnel"}));
    let state =
        handle.wait_remote(|state| state["address"] == format!("https://{DNS}:8443/mcp").as_str());
    assert_eq!(state["route"], "funnel");
    assert_eq!(state["connect"]["state"], "off");
    assert!(fx.funnel());
}

#[test]
fn the_first_turn_on_saves_its_route_after_the_owner_check() {
    let fx = Fixture::new(false, false, 0);
    add_connect(&fx);
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    let off = handle.wait_remote(|state| state["loaded"] == true);
    assert!(off["route"].is_null());

    for (outcome, ok) in [("cancelled", false), ("passed", true)] {
        thread::scope(|scope| {
            let response =
                scope.spawn(|| handle.call(json!({"op":"remote_on", "route":"connect"})));
            let check = next_check(&client.events);
            handle.ok(json!({
                "op":"owner_check_finish", "check_id":check["check_id"], "outcome":outcome
            }));
            assert_eq!(response.join().unwrap()["ok"], ok);
        });
        if !ok {
            assert!(handle.remote()["route"].is_null());
        }
    }
    wait_on_connect(handle);

    // A new session keeps the route.
    handle.ok(json!({"op":"lock"}));
    fx.wait_stopped(1);
    handle.unlock();
    wait_on_connect(handle);

    // Off is off: no tunnel stays open.
    handle.ok(json!({"op":"remote_off"}));
    fx.wait_stopped(2);
    let state = handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(state["route_on"], false);
    assert_eq!(state["route"], "connect");
    assert_eq!(state["connect"]["state"], "off");
    thread::sleep(Duration::from_millis(650));
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 2);
    assert_eq!(fx.cli.5.load(Ordering::SeqCst), 0);
}

#[test]
fn choosing_connect_during_a_funnel_start_never_turns_funnel_on() {
    let fx = Fixture::new(true, false, 0);
    add_connect(&fx);
    let (started, release) = fx.pause_start();
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    started.recv_timeout(WAIT).unwrap();
    handle.ok(json!({"op":"remote_route", "route":"connect"}));
    release.send(()).unwrap();
    wait_on_connect(handle);
    assert_eq!(fx.cli.5.load(Ordering::SeqCst), 0);
}

#[test]
fn connect_without_an_account_is_refused_and_keeps_funnel() {
    let fx = Fixture::new(true, false, 0);
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    handle.wait_remote(|state| state["address"].is_string());
    let refused = handle.call(json!({"op":"remote_route", "route":"connect"}));
    assert_eq!(refused["error"]["code"], "no_account");
    assert_eq!(handle.remote()["route"], "funnel");
    assert!(fx.funnel());
    assert_eq!(fx.stops(), 0);
}

/// Each reason that Connect does not work has its word, and never a problem of its own or
/// an address. Funnel does not take the place of Connect.
#[test]
fn each_connect_failure_names_its_reason() {
    let refused = |status: u16, code: &str| Failure::Refused {
        status,
        code: code.to_owned(),
    };
    for (failure, reason, shown) in [
        (Failure::NoAccount, "no_account", "not_on_connect"),
        (Failure::NotEntitled, "no_plan", "not_on_connect"),
        (Failure::Removed, "removed", "not_on_connect"),
        (Failure::SignedOut, "signed_out", "reconnecting"),
        (
            Failure::Offline("synthetic".to_owned()),
            "offline",
            "reconnecting",
        ),
        (
            refused(403, "account_limit"),
            "too_many_macs",
            "reconnecting",
        ),
        (
            Failure::KeyInOtherVault,
            "key_in_other_vault",
            "reconnecting",
        ),
        (
            Failure::Failed("synthetic".to_owned()),
            "failed",
            "reconnecting",
        ),
    ] {
        let fx = Fixture::new(true, false, 0);
        let connect = add_connect(&fx);
        connect.fail(Some(failure));
        let client = fx.open();
        let handle = &client.handle;
        handle.unlock();
        handle.wait_remote(|state| state["address"].is_string());
        let funnels = fx.cli.5.load(Ordering::SeqCst);

        handle.ok(json!({"op":"remote_route", "route":"connect"}));
        // The text comes with the end of the start, just after the reason.
        let state = handle.wait_remote(|state| {
            state["connect"]["reason"] == reason
                && state["loaded"] == true
                && state["starting"] == false
                && state["connect"]["why"].is_null() == (shown == "not_on_connect")
        });
        assert_eq!(state["connect"]["state"], shown, "{state}");
        assert_eq!(state["connect"]["available"], true);
        assert!(state["connect"]["certificate"].is_null());
        assert_eq!(state["route"], "connect");
        assert_eq!(state["route_on"], true);
        assert_eq!(state["running"], false);
        assert!(state["address"].is_null() && state["problem"].is_null());
        assert_eq!(fx.cli.5.load(Ordering::SeqCst), funnels);
        assert!(!fx.funnel());

        // The way back: Try Again after the owner settled it.
        if reason == "offline" {
            connect.fail(None);
            handle.ok(json!({"op":"remote_retry"}));
            wait_on_connect(handle);
        }
    }
}

/// The account left this Mac while Connect is the route.
#[test]
fn a_connect_route_without_an_account_says_so() {
    let fx = Fixture::new(true, false, 0);
    let connect = add_connect(&fx);
    connect.fail(Some(Failure::NotEntitled));
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    handle.ok(json!({"op":"remote_route", "route":"connect"}));
    handle.wait_remote(|state| state["connect"]["reason"] == "no_plan");
    connect.account.store(false, Ordering::SeqCst);
    let state = handle.wait_remote(|state| state["connect"]["reason"] == "no_account");
    assert_eq!(state["connect"]["available"], false);
    assert_eq!(state["connect"]["state"], "not_on_connect");
    assert!(state["address"].is_null() && state["problem"].is_null());
}

/// After an unlock the account opens a moment later: that is no failure to show, and the
/// node starts by itself.
#[test]
fn an_account_that_still_opens_is_no_failure() {
    let fx = Fixture::new(true, false, 0);
    let connect = add_connect(&fx);
    connect.fail(Some(Failure::NotReady));
    let client = fx.open();
    let handle = &client.handle;
    handle.unlock();
    handle.ok(json!({"op":"remote_route", "route":"connect"}));
    let state = handle.wait_remote(|state| {
        state["route"] == "connect" && state["loaded"] == true && state["starting"] == false
    });
    assert_eq!(state["connect"]["state"], "connecting", "{state}");
    assert!(state["connect"]["reason"].is_null());
    assert!(state["problem"].is_null());
    connect.fail(None);
    wait_on_connect(handle);
}

/// With remote access off, the node runs for the devices only: its failure is no problem
/// of the agents' route.
#[test]
fn a_failure_is_hidden_while_remote_access_is_off() {
    let fx = Fixture::new(false, true, 0);
    fx.update_vault(|vault| vault.set_cloud_tailnet_on(true).unwrap());
    let client = fx.open();
    client.handle.unlock();
    let deadline = Instant::now() + WAIT;
    while fx.backend.counts.starts.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "The node did not try to start.");
        thread::sleep(Duration::from_millis(15));
    }
    // The poller takes the result of the start.
    thread::sleep(Duration::from_millis(650));
    let state = client.handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(state["route_on"], false);
    assert!(state["problem"].is_null(), "{state}");
    assert_eq!(state["starting"], false);
    assert_eq!(state["running"], false);
    assert!(!fx.funnel());
}

#[test]
fn a_stopped_agent_service_is_named() {
    let fx = Fixture::new(true, false, 0);
    let client = Client::start(fx.dir.path(), false);
    client
        .handle
        .ok(json!({"op":"vault_open","path":fx.dir.path().join("test.vault")}));
    client.handle.unlock();
    let state = client
        .handle
        .wait_remote(|state| state["problem"]["kind"] == "failed");
    assert_eq!(
        state["problem"]["message"],
        "Apassy’s agent service is off. Start the service, then check again."
    );
    assert_eq!(fx.backend.counts.starts.load(Ordering::SeqCst), 0);
}
