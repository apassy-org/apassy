#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::SocketAddr;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use apassy::host::node::register_test_remote_node;
use apassy::node::NodeOptions;
use apassy::node::backend::{
    AuditRow, CatalogItem, CreatedAgent, NewCloudAgent, NodeAgentId, NodeBackend, NodeConfig,
    NodeError, NodeRunId, NodeSecret, NodeTeamId, PendingRun, RunState, RunningNode, SyncReport,
};
use apassy::node::funnel::{CliOutput, TailscaleCli};
use apassy::node::master_key::NoKeychain;
use apassy::vault::Vault;
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

const PASS: &str = "Synthetic remote vault passphrase";
const WAIT: Duration = Duration::from_secs(8);
const FAST: Duration = Duration::from_secs(3);
const DNS: &str = "mac.example.ts.net";

#[derive(Default)]
struct FakeCli(Mutex<Option<(String, String)>>);

impl TailscaleCli for FakeCli {
    fn run(&self, args: &[&str]) -> Option<CliOutput> {
        let mut route = self.0.lock().unwrap();
        let stdout = match args {
            ["status", "--json"] => json!({
                "BackendState": "Running", "Self": {"DNSName": format!("{DNS}.")}
            }),
            ["serve", "status", "--json"] => match route.as_ref() {
                Some((port, target)) => {
                    let host = format!("{DNS}:{port}");
                    json!({
                        "TCP": {port: {"HTTPS": true}},
                        "Web": {&host: {"Handlers": {"/": {"Proxy": target}}}},
                        "AllowFunnel": {&host: true}
                    })
                }
                None => json!({}),
            },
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
}

#[derive(Default)]
struct FakeBackend {
    counts: Arc<Counts>,
    fail: bool,
    pause: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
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
        _: &[String],
    ) -> Result<(), NodeError> {
        Ok(())
    }
    fn revoke_agent(&self, _: &NodeTeamId, agent: NodeAgentId) -> Result<(), NodeError> {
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
        let request = CString::new(request.to_string()).unwrap();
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
        let (sender, events) = mpsc::channel();
        let mut sender = Box::new(sender);
        let config = CString::new(
            json!({
                "data_dir":dir, "start_broker":true, "log_decisions":false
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
        thread::scope(|scope| {
            let handle = &self.handle;
            let response = scope.spawn(move || handle.call(json!({"op":"remote_on"})));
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
            .prefix("remote-")
            .tempdir_in("/private/tmp")
            .unwrap();
        let mut vault = Vault::create(&dir.path().join("test.apassy"), PASS).unwrap();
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
        let client = Client::new(self.dir.path());
        client
            .handle
            .ok(json!({"op":"vault_open","path":self.dir.path().join("test.apassy")}));
        client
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
    assert_eq!(handle.ok(json!({"op":"lock"}))["state"], "locked");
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
    let began = Instant::now();
    client.handle.ok(json!({"op":"remote_off"}));
    assert!(began.elapsed() < FAST);
    release.send(()).unwrap();
    fx.wait_stopped(1);
    let state = client.handle.wait_remote(|state| state["loaded"] == true);
    assert_eq!(state["route_on"], false);
    assert_eq!(state["running"], false);
    assert!(!fx.funnel());
}

#[test]
fn quit_during_start_returns_before_the_backend_and_cleans_up() {
    let fx = Fixture::new(true, false, 0);
    let (entered, release) = fx.pause_start();
    let client = fx.open();
    client.handle.unlock();
    entered.recv_timeout(WAIT).unwrap();

    let began = Instant::now();
    client.handle.ok(json!({"op":"prepare_shutdown"}));
    drop(client);
    assert!(began.elapsed() < FAST);
    release.send(()).unwrap();
    fx.wait_stopped(1);
    assert!(!fx.funnel());
}
