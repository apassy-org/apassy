#![cfg(target_os = "macos")]

use apassy::host::update::{
    BundleInfo, Location, ReleaseRoot, TestInstallJob, ToolError, UpdateSystem, with_test_system,
};
// Reuse the offline signer only in this test executable. No fixture private key or
// signing hook is compiled into the application library.
#[allow(dead_code)]
#[path = "../../../src/host/update/release_signature.rs"]
mod release_signature;
use apassy::owner::owner_store::ENDED_BY_QUIT;
use apassy::vault::{ActivityDecision, NewActivity, Vault};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const TEAM: &str = "ABCDE12345";
const COMMIT: &str = "abcdef0123456789abcdef0123456789abcdef01";
const VERSION: &str = "99.0.0";
const IMAGE: &[u8] = b"Synthetic update image.";
/// A session read while an update operation waits must stay interactive.
const READ_LIMIT: Duration = Duration::from_millis(200);

type ExitCallback = Box<dyn FnOnce() + Send>;
type Gate = (mpsc::Sender<()>, mpsc::Receiver<()>);
type NodeStops = Box<dyn Fn() -> usize + Send + Sync>;

#[derive(Default)]
struct FakeSystem {
    installed: PathBuf,
    fail_fetch: AtomicBool,
    fail_download: AtomicBool,
    fail_launch: AtomicBool,
    read_only: AtomicBool,
    old_macos: AtomicBool,
    invalid_signature: AtomicBool,
    installs: Mutex<Vec<(bool, ExitCallback)>>,
    verify_gate: Mutex<Option<Gate>>,
    download_gate: Mutex<Option<Gate>>,
    launch_gate: Mutex<Option<Gate>>,
    order: Mutex<Vec<&'static str>>,
    /// Counts the stops of a running remote node when a test has one.
    node_stops: Mutex<Option<NodeStops>>,
}

impl UpdateSystem for FakeSystem {
    fn release_roots(&self) -> Result<Vec<ReleaseRoot>, String> {
        Ok(release_signature::test_support::roots()
            .into_iter()
            .map(|root| ReleaseRoot {
                key_id: root.key_id,
                channel: root.channel,
                public_key: root.public_key,
            })
            .collect())
    }

    fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
        assert_eq!(url, "https://updates.invalid/latest.json");
        if self.fail_fetch.load(Ordering::SeqCst) {
            return Err("The synthetic update server did not respond.".to_owned());
        }
        let sha256 = ring::digest::digest(&ring::digest::SHA256, IMAGE)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(release_signature::test_support::signed(
            json!({
                "version": VERSION, "commit": COMMIT, "build": &COMMIT[..7],
                "date": "2026-10-01T00:00:00Z", "file": "Apassy.dmg",
                "size": IMAGE.len(), "sha256": sha256, "notarized": true,
                "arch": "arm64", "minimum_macos": "26.0"
            })
            .to_string()
            .as_bytes(),
        ))
    }

    fn download(
        &self,
        url: &str,
        dest: &Path,
        _: u64,
        progress: &mut dyn FnMut(u64) -> bool,
    ) -> Result<(), String> {
        assert_eq!(url, "https://updates.invalid/download/Apassy.dmg");
        if self.fail_download.load(Ordering::SeqCst) {
            return Err("The synthetic download failed.".to_owned());
        }
        std::fs::write(dest, IMAGE).unwrap();
        assert!(progress(IMAGE.len() as u64));
        if let Some((entered, release)) = self.download_gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(8)).unwrap();
        }
        Ok(())
    }

    fn macos_version(&self) -> Result<String, String> {
        Ok(if self.old_macos.load(Ordering::SeqCst) {
            "25.0".to_owned()
        } else {
            "26.0".to_owned()
        })
    }
    fn running_team(&self) -> Result<Option<String>, String> {
        Ok(Some(TEAM.to_owned()))
    }
    fn location(&self) -> Location {
        Location::Bundle {
            bundle: self.installed.clone(),
            writable: !self.read_only.load(Ordering::SeqCst),
        }
    }
    fn attach(&self, _: &Path, mountpoint: &Path) -> Result<(), String> {
        let contents = mountpoint.join("Apassy.app/Contents");
        std::fs::create_dir_all(&contents).unwrap();
        std::fs::write(contents.join("Info.plist"), b"synthetic plist").unwrap();
        Ok(())
    }
    fn detach(&self, mountpoint: &Path) -> Result<(), String> {
        std::fs::remove_dir_all(mountpoint.join("Apassy.app")).unwrap();
        Ok(())
    }
    fn bundle_info(&self, _: &Path) -> Result<BundleInfo, ToolError> {
        Ok(BundleInfo {
            identifier: "com.wydrox.apassy".to_owned(),
            version: VERSION.to_owned(),
            build_commit: Some(COMMIT.to_owned()),
        })
    }
    fn signing_team(&self, _: &Path) -> Result<Option<String>, String> {
        Ok(Some(TEAM.to_owned()))
    }
    fn code_directory_sha256(&self, _: &Path) -> Result<String, String> {
        Ok("a".repeat(64))
    }
    fn verify_signature(&self, _: &Path, team: &str) -> Result<(), ToolError> {
        assert_eq!(team, TEAM);
        if let Some((entered, release)) = self.verify_gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(8)).unwrap();
        }
        if self.invalid_signature.load(Ordering::SeqCst) {
            return Err(ToolError::Invalid(
                "The synthetic signature changed.".to_owned(),
            ));
        }
        Ok(())
    }
    fn assess(&self, _: &Path) -> Result<(), String> {
        Ok(())
    }
    fn copy_app(&self, from: &Path, to: &Path) -> Result<(), String> {
        std::fs::create_dir_all(to.join("Contents")).unwrap();
        std::fs::copy(
            from.join("Contents/Info.plist"),
            to.join("Contents/Info.plist"),
        )
        .unwrap();
        Ok(())
    }

    fn update_node_stopped(&self, vault_unlocked: bool) {
        self.order.lock().unwrap().push(if vault_unlocked {
            "stop with unlocked vault"
        } else {
            "stop with locked vault"
        });
    }

    fn update_vault_locked(&self) {
        self.order.lock().unwrap().push("lock");
    }

    fn start_installer(
        &self,
        job: &TestInstallJob,
        exited: Option<ExitCallback>,
    ) -> Result<(), String> {
        let node_stops = self
            .node_stops
            .lock()
            .unwrap()
            .as_ref()
            .map(|stops| stops());
        self.order.lock().unwrap().push(match node_stops {
            None => "installer",
            Some(0) => "installer while the node runs",
            Some(1) => "installer after one node stop",
            Some(_) => "installer after more node stops",
        });
        if let Some((entered, release)) = self.launch_gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(8)).unwrap();
        }
        if self.fail_launch.load(Ordering::SeqCst) {
            return Err("The synthetic installer did not start.".to_owned());
        }
        let exited = exited.unwrap_or_else(|| Box::new(|| {}));
        self.installs.lock().unwrap().push((job.relaunch, exited));
        Ok(())
    }
}

struct Client(*mut ApassyMac);

// SAFETY: Client owns the handle and permits free only after all users release it.
unsafe impl Send for Client {}
// SAFETY: The C interface permits simultaneous calls on the same live handle.
unsafe impl Sync for Client {}

impl Client {
    fn new(dir: &Path, enabled: bool) -> Self {
        Self::with_broker(dir, enabled, false)
    }

    fn with_broker(dir: &Path, enabled: bool, broker: bool) -> Self {
        let config = CString::new(
            json!({
                "data_dir": dir, "start_broker": broker, "log_decisions": false, "updates": enabled
            })
            .to_string(),
        )
        .unwrap();
        // SAFETY: config owns the C string for the duration of this call.
        let handle = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        assert!(!handle.is_null());
        Self(handle)
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: the handle and request remain live until the call returns.
        let response = unsafe { apassy_mac_call(self.0, request.as_ptr()) };
        assert!(!response.is_null());
        // SAFETY: the response remains valid until freed below.
        let reply = unsafe { serde_json::from_slice(CStr::from_ptr(response).to_bytes()) };
        // SAFETY: This call owns the output string and has finished reading it.
        unsafe { apassy_mac_free_string(response) };
        reply.unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn wait_for(&self, phase: &str) -> Value {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let state = self.ok(json!({"op":"updates"}));
            if state["state"] == phase {
                return state;
            }
            assert!(
                Instant::now() < deadline,
                "Expected {phase}. Last status {state}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn check(&self) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while self.call(json!({"op":"updates_check"}))["ok"] != true {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The worker is busy until it rechecks a restored stage after start.
    fn download(&self) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while self.call(json!({"op":"updates_download"}))["ok"] != true {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn ready(&self) {
        self.check();
        self.restartable_stage();
    }

    fn restartable_stage(&self) -> Value {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let status = self.ok(json!({"op":"updates"}));
            if status["state"] == "ready" && status["can_restart"] == true {
                return status;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn prepare(&self, automatic: bool) -> Value {
        self.ok(json!({"op":"updates_restart", "step":"prepare", "automatic":automatic}))["ticket"]
            .clone()
    }

    fn lock_vault(&self) {
        self.ok(json!({"op":"vault_create", "name":"Test", "passphrase":"synthetic passphrase", "touch_id":false}));
        self.ok(json!({"op":"lock"}));
        assert_eq!(self.ok(json!({"op":"session"}))["state"], "locked");
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: all uses of the handle end before Client drops.
        unsafe { apassy_mac_free(self.0) };
    }
}

fn temp_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("aup")
        .tempdir_in("/private/tmp")
        .unwrap()
}

fn clients(dir: &Path) -> (Client, Arc<FakeSystem>) {
    let fake = Arc::new(FakeSystem {
        installed: dir.join("Apassy.app"),
        ..FakeSystem::default()
    });
    let client = with_test_system(dir.to_owned(), fake.clone(), || Client::new(dir, true));
    (client, fake)
}

#[test]
fn ready_and_locked_installs_once_even_if_restart_and_quit_overlap() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    assert_eq!(
        client.ok(json!({"op":"updates_busy", "busy":false}))["can_restart"],
        true
    );
    let ticket = client.prepare(true);
    client.ok(json!({"op":"updates_busy", "busy":false}));
    std::thread::scope(|scope| {
        let commit = json!({"op":"updates_restart", "step":"commit", "ticket":ticket});
        let client = &client;
        let first = commit.clone();
        let one = scope.spawn(move || client.call(first));
        let two = scope.spawn(move || client.call(commit));
        client.ok(json!({"op":"prepare_shutdown"}));
        let answers = [one.join().unwrap(), two.join().unwrap()];
        assert_eq!(
            answers.iter().filter(|answer| answer["ok"] == true).count(),
            1
        );
    });
    client.wait_for("restarting");
    drop(client);
    let mut installs = fake.installs.lock().unwrap();
    assert_eq!(installs.len(), 1);
    let (relaunch, exited) = installs.pop().unwrap();
    assert!(relaunch);
    drop(exited);
}

#[test]
fn unknown_busy_and_stale_activity_block_automatic_restart() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    let prep = json!({"op":"updates_restart", "step":"prepare", "automatic":true});
    assert_eq!(client.call(prep.clone())["ok"], false);
    assert_eq!(
        client.ok(json!({"op":"updates_busy", "busy":true}))["can_restart"],
        false
    );
    assert_eq!(client.call(prep.clone())["ok"], false);
    assert_eq!(
        client.ok(json!({"op":"updates_busy", "busy":false}))["can_restart"],
        true
    );
    std::thread::sleep(Duration::from_millis(2050));
    assert_eq!(client.call(prep)["ok"], false);
    client.ok(json!({"op":"updates_busy", "busy":false}));
    let ticket = client.prepare(true);
    client.ok(json!({"op":"updates_busy", "busy":true}));
    assert_eq!(
        client.call(json!({"op":"updates_restart", "step":"commit", "ticket":ticket}))["ok"],
        false
    );
    assert!(fake.installs.lock().unwrap().is_empty());
    client.ok(json!({"op":"updates_set", "auto_install":false}));
}

#[test]
fn verification_does_not_block_session_and_quit_timeout_keeps_the_app_usable() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    let (enter, entered) = mpsc::channel();
    let (release, released) = mpsc::channel();
    *fake.verify_gate.lock().unwrap() = Some((enter, released));
    let ticket = std::thread::scope(|scope| {
        let prepare = scope.spawn(|| client.prepare(false));
        entered.recv_timeout(Duration::from_secs(4)).unwrap();
        let read = Instant::now();
        let session = client.ok(json!({"op":"session"}));
        let took = read.elapsed();
        assert_eq!(session["state"], "locked");
        assert!(took < READ_LIMIT, "The session read took {took:?}.");
        release.send(()).unwrap();
        prepare.join().unwrap()
    });
    client.ok(json!({"op":"updates_restart", "step":"commit", "ticket":ticket}));
    client.wait_for("restarting");
    let (_, exit) = fake.installs.lock().unwrap().pop().unwrap();
    exit();
    let state = client.wait_for("ready");
    assert_eq!(state["can_restart"], true);
    assert!(state["error"].as_str().unwrap().contains("could not quit"));
    assert_eq!(
        client.ok(json!({
            "op":"unlock", "passphrase":"synthetic passphrase"
        }))["state"],
        "unlocked"
    );
    drop(client);
    let mut installs = fake.installs.lock().unwrap();
    assert_eq!(installs.len(), 1);
    assert!(
        !installs.pop().unwrap().0,
        "ordinary quit does not relaunch"
    );
}

#[test]
fn ordinary_quit_installs_the_checked_stage_once_without_relaunch() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    drop(client);
    let mut installs = fake.installs.lock().unwrap();
    assert_eq!(installs.len(), 1);
    let (relaunch, _) = installs.pop().unwrap();
    assert!(!relaunch);
}

#[test]
fn explicit_restart_is_honored_if_quit_seals_admission_after_preparation() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    client.ok(json!({"op":"updates_set", "auto_install":false}));
    client.prepare(false);
    client.ok(json!({"op":"prepare_shutdown"}));
    drop(client);
    let mut installs = fake.installs.lock().unwrap();
    assert_eq!(installs.len(), 1);
    let (relaunch, _) = installs.pop().unwrap();
    assert!(!relaunch);
}

#[test]
fn a_test_bundle_refuses_all_update_actions() {
    let dir = temp_dir();
    for enabled in [false, true] {
        let client = Client::new(dir.path(), enabled);
        assert_eq!(client.ok(json!({"op":"updates"}))["state"], "disabled");
        for request in [
            json!({"op":"updates_check"}),
            json!({"op":"updates_download"}),
            json!({"op":"updates_set", "auto_check":true}),
            json!({"op":"updates_restart", "step":"prepare", "automatic":false}),
            json!({"op":"updates_open"}),
            json!({"op":"updates_later"}),
        ] {
            assert_eq!(client.call(request)["error"]["code"], "unavailable");
        }
        drop(client);
        assert!(!dir.path().join("update").exists());
    }
}

#[test]
fn failed_check_or_download_reports_an_error_and_can_retry() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    fake.fail_fetch.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(8);
    while client.call(json!({"op":"updates_check"}))["ok"] != true {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let failure = client.wait_for("error");
    assert!(
        failure["error"]
            .as_str()
            .unwrap()
            .contains("did not respond")
    );
    fake.fail_fetch.store(false, Ordering::SeqCst);
    fake.fail_download.store(true, Ordering::SeqCst);
    while client.call(json!({"op":"updates_download"}))["ok"] != true {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let failure = client.wait_for("error");
    assert!(
        failure["error"]
            .as_str()
            .unwrap()
            .contains("download failed")
    );
    assert_eq!(failure["retry_download"], true);
    fake.fail_download.store(false, Ordering::SeqCst);
    client.ready();
    assert!(fake.installs.lock().unwrap().is_empty());
    client.ok(json!({"op":"updates_set", "auto_install":false}));
}

#[test]
fn manual_restart_stops_then_locks_the_unlocked_vault_then_starts_the_installer() {
    let dir = temp_dir();
    let path = dir.path().join("wait.vault");
    let pass = "synthetic passphrase";
    let mut vault = Vault::create(&path, pass).unwrap();
    vault.unlock(pass).unwrap();
    let wait = vault
        .start_wait(&NewActivity {
            agent_id: None,
            agent_name: "Test agent".to_owned(),
            item_id: None,
            operation: "Test request".to_owned(),
            decision: ActivityDecision::Deny,
            reason: "Test approval".to_owned(),
        })
        .unwrap();
    drop(vault);

    let (client, fake) = clients(dir.path());
    client.ok(json!({"op":"vault_open", "path":path}));
    assert_eq!(
        client.ok(json!({"op":"unlock", "passphrase":pass}))["state"],
        "unlocked"
    );
    client.ready();
    let ticket = client.prepare(false);
    assert_eq!(client.ok(json!({"op":"session"}))["state"], "unlocked");
    assert!(
        fake.order.lock().unwrap().is_empty(),
        "prepare is non-destructive"
    );
    client.ok(json!({"op":"updates_restart", "step":"commit", "ticket":ticket}));
    assert_eq!(
        *fake.order.lock().unwrap(),
        ["stop with unlocked vault", "lock", "installer"]
    );
    assert_eq!(client.ok(json!({"op":"session"}))["state"], "locked");
    drop(client);
    assert_eq!(fake.installs.lock().unwrap().len(), 1);
    let mut vault = Vault::open(&path).unwrap();
    vault.unlock(pass).unwrap();
    let events = vault.recent_activity(10).unwrap();
    assert!(
        events
            .iter()
            .any(|entry| entry.reason.starts_with(ENDED_BY_QUIT)),
        "{events:?}"
    );
    drop(wait);
}

#[test]
fn a_failed_installer_launch_shows_how_to_continue_and_allows_a_retry() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.ok(json!({"op":"vault_create", "name":"Test", "passphrase":"synthetic passphrase", "touch_id":false}));
    client.ready();
    fake.fail_launch.store(true, Ordering::SeqCst);
    let step = |ticket| json!({"op":"updates_restart", "step":"commit", "ticket":ticket});
    let (enter, entered) = mpsc::channel();
    let (release, released) = mpsc::channel();
    *fake.launch_gate.lock().unwrap() = Some((enter, released));
    std::thread::scope(|scope| {
        let commit = scope.spawn(|| client.call(step(client.prepare(false))));
        entered.recv_timeout(Duration::from_secs(4)).unwrap();
        assert_eq!(client.ok(json!({"op":"updates"}))["state"], "ready");
        release.send(()).unwrap();
        assert_eq!(commit.join().unwrap()["ok"], false);
    });
    let visible = client.wait_for("ready");
    assert_eq!(visible["show_restart_problem"], true);
    let problem = visible["restart_problem"].as_str().unwrap();
    assert!(problem.contains("did not start") && problem.contains("Unlock the vault"));
    assert_eq!(client.ok(json!({"op":"session"}))["state"], "locked");
    assert_eq!(
        client.ok(json!({"op":"unlock", "passphrase":"synthetic passphrase"}))["state"],
        "unlocked"
    );
    fake.fail_launch.store(false, Ordering::SeqCst);
    client.ok(step(client.prepare(false)));
    client.wait_for("restarting");
    drop(client);
    assert_eq!(fake.installs.lock().unwrap().len(), 1);
}

#[test]
fn clear_activity_allows_a_checked_stage_to_restart_after_a_failed_check() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    fake.fail_fetch.store(true, Ordering::SeqCst);
    client.check();
    let status = client.restartable_stage();
    assert!(
        status["error"]
            .as_str()
            .unwrap()
            .contains("did not respond")
    );
    assert_eq!(
        client.ok(json!({"op":"updates_busy", "busy":false}))["can_restart"],
        true
    );
    let ticket = client.prepare(true);
    client.ok(json!({"op":"updates_busy", "busy":false}));
    client.ok(json!({"op":"updates_restart", "step":"commit", "ticket":ticket}));
    client.wait_for("restarting");
    drop(client);
    assert_eq!(fake.installs.lock().unwrap().len(), 1);
}

#[test]
fn preflight_refusal_stops_automatic_attempts_until_a_check() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.lock_vault();
    client.ready();
    fake.read_only.store(true, Ordering::SeqCst);
    let busy = json!({"op":"updates_busy", "busy":false});
    assert_eq!(client.ok(busy.clone())["can_restart"], true);
    let prepare = json!({"op":"updates_restart", "step":"prepare", "automatic":true});
    assert_eq!(client.call(prepare.clone())["ok"], false);
    let status = client.wait_for("ready");
    assert_eq!(status["show_restart_problem"], true);
    assert!(
        status["restart_problem"]
            .as_str()
            .unwrap()
            .contains("cannot replace itself")
    );
    assert_eq!(client.ok(busy.clone())["can_restart"], false);
    client.ok(json!({"op":"updates_later"}));
    assert_eq!(
        client.ok(json!({"op":"updates"}))["show_restart_problem"],
        false
    );
    assert_eq!(client.ok(busy.clone())["can_restart"], false);
    fake.read_only.store(false, Ordering::SeqCst);
    client.ready();
    assert_eq!(client.ok(busy)["can_restart"], true);
    client.ok(json!({"op":"updates_set", "auto_install":false}));
    assert!(fake.installs.lock().unwrap().is_empty());
}

#[test]
fn a_rejected_stage_keeps_its_reason_visible_even_after_the_stage_is_removed() {
    let dir = temp_dir();
    let (client, fake) = clients(dir.path());
    client.ready();
    fake.invalid_signature.store(true, Ordering::SeqCst);
    let response =
        client.call(json!({"op":"updates_restart", "step":"prepare", "automatic":false}));
    assert_eq!(response["ok"], false);
    let status = client.wait_for("error");
    assert_eq!(status["show_banner"], false);
    assert_eq!(status["show_restart_problem"], true);
    assert!(
        status["restart_problem"]
            .as_str()
            .unwrap()
            .contains("signature changed"),
        "{status}"
    );
    assert!(fake.installs.lock().unwrap().is_empty());
}

#[test]
fn session_responds_while_the_download_is_blocked() {
    let dir = temp_dir();
    std::fs::write(dir.path().join("update.json"), r#"{"auto_check":false}"#).unwrap();
    let (client, fake) = clients(dir.path());
    let (enter, entered) = mpsc::channel();
    let (release, released) = mpsc::channel();
    *fake.download_gate.lock().unwrap() = Some((enter, released));
    client.download();
    entered.recv_timeout(Duration::from_secs(8)).unwrap();
    client.wait_for("downloading");
    let read = Instant::now();
    let session = client.ok(json!({"op":"session"}));
    let took = read.elapsed();
    assert_eq!(session["state"], "no_vault");
    assert!(took < READ_LIMIT, "The session read took {took:?}.");
    release.send(()).unwrap();
    client.wait_for("ready");
    client.ok(json!({"op":"updates_set", "auto_install":false}));
}

#[test]
fn an_incompatible_update_has_a_minimum_version_and_no_retry_error() {
    let dir = temp_dir();
    std::fs::write(dir.path().join("update.json"), r#"{"auto_check":false}"#).unwrap();
    let (client, fake) = clients(dir.path());
    fake.old_macos.store(true, Ordering::SeqCst);
    client.download();
    let status = client.wait_for("requires_macos");
    assert_eq!(status["minimum_macos"], "26");
    assert_eq!(status["retry_download"], false);
    assert!(status["error"].is_null());
    assert!(!dir.path().join("update/Apassy.app").exists());
}

#[test]
fn the_previous_installer_result_is_visible_until_dismissed() {
    for (result, ok) in [("ok", true), ("failed: test refusal", false)] {
        let dir = temp_dir();
        let updates = dir.path().join("update");
        std::fs::create_dir(&updates).unwrap();
        std::fs::write(updates.join("install.log"), format!("result: {result}\n")).unwrap();
        let (client, _) = clients(dir.path());
        let status = client.ok(json!({"op":"updates"}));
        assert_eq!(status["show_install_report"], true);
        assert_eq!(status["last_install"]["ok"], ok);
        client.ok(json!({"op":"updates_later"}));
        let hidden = client.ok(json!({"op":"updates"}));
        assert_eq!(hidden["show_install_report"], false);
        assert_eq!(hidden["last_install"], status["last_install"]);
    }
}

/// A running remote node during a manual restart. The fakes are those of `ffi_remote.rs`.
#[cfg(debug_assertions)]
mod remote_node {
    use super::{Client, FakeSystem};
    use apassy::host::node::register_test_remote_node;
    use apassy::host::update::with_test_system;
    use apassy::node::NodeOptions;
    use apassy::node::backend::{
        AuditRow, CatalogItem, CreatedAgent, NewCloudAgent, NodeAgentId, NodeBackend, NodeConfig,
        NodeError, NodeRunId, NodeSecret, NodeTeamId, PendingRun, RunState, RunningNode,
        SyncReport,
    };
    use apassy::node::funnel::{CliOutput, TailscaleCli};
    use apassy::node::master_key::NoKeychain;
    use apassy::vault::Vault;
    use serde_json::json;
    use std::fs::Permissions;
    use std::net::SocketAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    const PASS: &str = "Synthetic remote vault passphrase";
    const WAIT: Duration = Duration::from_secs(8);
    const DNS: &str = "mac.example.ts.net";
    type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>);

    #[derive(Default)]
    struct FakeCli(
        Mutex<Option<(String, String)>>,
        Mutex<Option<Pause>>,
        Mutex<Option<(String, String)>>,
        AtomicBool,
        AtomicUsize,
    );

    impl TailscaleCli for FakeCli {
        fn run(&self, args: &[&str]) -> Option<CliOutput> {
            if args == ["status", "--json"] {
                self.4.fetch_add(1, Ordering::SeqCst);
            }
            if let ["funnel", "--bg", ..] = args {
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
        fn create_agent(
            &self,
            _: &NodeTeamId,
            _: &NewCloudAgent,
        ) -> Result<CreatedAgent, NodeError> {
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

    #[test]
    fn a_restart_stops_the_running_node_once_before_the_installer() {
        // The agent broker, which the node needs, starts only in a private directory.
        let dir = tempfile::Builder::new()
            .prefix("aup")
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let path = dir.path().join("test.vault");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault.set_cloud_route_on(true).unwrap();
        vault.set_cloud_node_team(Some("synthetic-team")).unwrap();
        drop(vault);
        let backend = Arc::new(FakeBackend::default());
        register_test_remote_node(
            dir.path(),
            NodeOptions {
                backend: backend.clone(),
                cli: Arc::new(FakeCli::default()),
                keys: Arc::new(NoKeychain),
                data_dir: dir.path().join("node"),
            },
        );
        let counts = backend.counts.clone();
        let fake = Arc::new(FakeSystem {
            installed: dir.path().join("Apassy.app"),
            node_stops: Mutex::new(Some(Box::new(move || counts.stops.load(Ordering::SeqCst)))),
            ..FakeSystem::default()
        });
        let client = with_test_system(dir.path().to_owned(), fake.clone(), || {
            Client::with_broker(dir.path(), true, true)
        });
        client.ok(json!({"op":"vault_open", "path":path}));
        client.ok(json!({"op":"remote_visibility", "visible":true}));
        assert_eq!(
            client.ok(json!({"op":"unlock", "passphrase":PASS}))["state"],
            "unlocked"
        );
        let deadline = Instant::now() + WAIT;
        loop {
            let remote = client.ok(json!({"op":"remote"}));
            if remote["running"] == true {
                break;
            }
            assert!(Instant::now() < deadline, "Last remote snapshot: {remote}");
            thread::sleep(Duration::from_millis(15));
        }
        let stops = || backend.counts.stops.load(Ordering::SeqCst);
        assert_eq!(stops(), 0);

        client.ready();
        let ticket = client.prepare(false);
        assert_eq!(stops(), 0, "prepare is non-destructive");
        client.ok(json!({"op":"updates_restart", "step":"commit", "ticket":ticket}));
        assert_eq!(
            *fake.order.lock().unwrap(),
            [
                "stop with unlocked vault",
                "lock",
                "installer after one node stop"
            ]
        );
        assert_eq!(client.ok(json!({"op":"session"}))["state"], "locked");
        drop(client);
        assert_eq!(stops(), 1, "the quit does not stop the node again");
        assert_eq!(fake.installs.lock().unwrap().len(), 1);
    }
}
