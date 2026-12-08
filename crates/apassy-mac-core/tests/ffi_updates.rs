#![cfg(target_os = "macos")]

use apassy::host::update::{
    BundleInfo, Location, TestInstallJob, ToolError, UpdateSystem, with_test_system,
};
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

type ExitCallback = Box<dyn FnOnce() + Send>;
type VerifyGate = (mpsc::Sender<()>, mpsc::Receiver<()>);

#[derive(Default)]
struct FakeSystem {
    installed: PathBuf,
    fail_fetch: AtomicBool,
    fail_download: AtomicBool,
    installs: Mutex<Vec<(bool, ExitCallback)>>,
    verify_gate: Mutex<Option<VerifyGate>>,
}

impl UpdateSystem for FakeSystem {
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
        Ok(json!({
            "version": VERSION, "commit": COMMIT, "build": &COMMIT[..7],
            "date": "2026-10-01T00:00:00Z", "file": "Apassy.dmg",
            "size": IMAGE.len(), "sha256": sha256, "notarized": true,
            "arch": "arm64", "minimum_macos": "26.0"
        })
        .to_string()
        .into_bytes())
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
        Ok(())
    }

    fn macos_version(&self) -> Result<String, String> {
        Ok("26.0".to_owned())
    }
    fn running_team(&self) -> Result<Option<String>, String> {
        Ok(Some(TEAM.to_owned()))
    }
    fn location(&self) -> Location {
        Location::Bundle {
            bundle: self.installed.clone(),
            writable: true,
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
    fn verify_signature(&self, _: &Path, team: &str) -> Result<(), ToolError> {
        assert_eq!(team, TEAM);
        if let Some((entered, release)) = self.verify_gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(8)).unwrap();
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

    fn start_installer(
        &self,
        job: &TestInstallJob,
        exited: Option<ExitCallback>,
    ) -> Result<(), String> {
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
        let config = CString::new(
            json!({
                "data_dir": dir, "start_broker": false, "log_decisions": false, "updates": enabled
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

    fn ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while self.call(json!({"op":"updates_check"}))["ok"] != true {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        self.wait_for("ready");
        while self.ok(json!({"op":"updates"}))["can_restart"] != true {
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
        assert_eq!(client.ok(json!({"op":"session"}))["state"], "locked");
        assert!(read.elapsed() < Duration::from_secs(2));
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
    assert!(fake.installs.lock().unwrap().is_empty());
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
