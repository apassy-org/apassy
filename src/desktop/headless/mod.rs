//! The desktop backend without the egui window (ADR 0050). The native Mac window
//! (SwiftUI, `macos/ApassyMac`) links this crate into its own process and drives it
//! with JSON calls through `crates/apassy-desktop-core`.
//!
//! One thread owns the [`DesktopApp`]: it answers each call, and between calls it runs
//! [`DesktopApp::tick`], the step that the egui window runs each frame (broker, node,
//! owner socket, browser, sync, auto-lock), and the polls that the egui views ran while
//! they drew (owner checks, sync, and each area's own `tick`). The owner channel stays
//! in this process: no port and no socket for the window (ADR 0001, ADR 0041).
//!
//! Calls: `{"method": "<name>", ...}`. Answers: `{"ok": true, "result": {...}}` or
//! `{"ok": false, "error": {"code": "...", "message": "..."}}`, as in ios-core-v1 §4.
//! No answer has a secret value. Each area of the window has its own file; `state`
//! carries what every view needs at once (lock, toast, owner check, area summaries).
//!
//! The backend tells the window that something changed through the `wake` callback (an
//! egui repaint request); `state.changes` counts them, so a view reloads only after one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{DesktopApp, RunOptions, StatusKind};

mod agents;
mod bouncer;
mod connect;
mod decisions;
mod devices;
mod organize;
mod owner;
mod settings;
mod share;
mod start;
mod vault;

/// How often the backend steps without a call. The egui window steps at least as often
/// while it repaints for a timer.
const TICK: Duration = Duration::from_millis(100);

/// Called on the backend thread when the window should read `state` again.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// The window's wake until the host stops. Worker threads keep the egui context (and so
/// its repaint callback) past the backend thread; after [`WakeGate::close`] returns, the
/// wake is never called again, so the window may free what it captured.
#[derive(Clone)]
struct WakeGate(Arc<Mutex<Option<Wake>>>);

impl WakeGate {
    fn new(wake: Option<Wake>) -> Self {
        Self(Arc::new(Mutex::new(wake)))
    }

    /// The lock is held during the call: `close` waits for a wake that runs.
    fn wake(&self) {
        if let Some(wake) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            wake();
        }
    }

    fn close(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

enum Job {
    Call(Zeroizing<String>, mpsc::Sender<String>),
    Stop,
}

/// The running backend. Drop stops it as a window close does: waiting runs end, the
/// vault locks, typed secrets are erased.
pub struct Host {
    jobs: mpsc::Sender<Job>,
    thread: Option<JoinHandle<()>>,
    wake: WakeGate,
}

impl Host {
    /// Start the backend on its own thread, with the options of the app binary. `wake`
    /// is never called after the host is dropped.
    pub fn start(options: RunOptions, wake: Option<Wake>) -> Self {
        crate::decision_log::enable(crate::decision_log::default_path());
        let (jobs, inbox) = mpsc::channel::<Job>();
        let wake = WakeGate::new(wake);
        let gate = wake.clone();
        let thread = std::thread::Builder::new()
            .name("apassy-desktop".to_owned())
            .spawn(move || run(options, gate, &inbox))
            .expect("start the desktop thread");
        Self {
            jobs,
            thread: Some(thread),
            wake,
        }
    }

    /// Answer one call. The request is erased after it is read: it can hold a passphrase.
    pub fn call(&self, request: Zeroizing<String>) -> String {
        let (reply, answer) = mpsc::channel();
        if self.jobs.send(Job::Call(request, reply)).is_err() {
            return error("stopped", "Apassy stopped.");
        }
        answer
            .recv()
            .unwrap_or_else(|_| error("stopped", "Apassy stopped."))
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.jobs.send(Job::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.wake.close();
    }
}

/// The repaint requests of the backend: each one is a change for the window.
static CHANGES: AtomicU64 = AtomicU64::new(0);

fn run(options: RunOptions, wake: WakeGate, inbox: &mpsc::Receiver<Job>) {
    let ctx = egui::Context::default();
    ctx.set_request_repaint_callback(move |info| {
        // A delayed request is a timer of a view: the steps of `run` cover it.
        if !info.delay.is_zero() {
            return;
        }
        CHANGES.fetch_add(1, Ordering::Relaxed);
        wake.wake();
    });
    let mut app = DesktopApp::with_context(&ctx, options);
    let started = std::time::Instant::now();
    // The areas keep the context for their calls: the first call may come before a tick.
    tick(&mut app, &ctx);
    loop {
        match inbox.recv_timeout(TICK) {
            Ok(Job::Call(request, reply)) => {
                let _ = reply.send(answer(&mut app, &request));
            }
            Ok(Job::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        tick(&mut app, &ctx);
        settle(&ctx, started);
    }
    app.shut_down_window();
}

/// egui calls the repaint callback again only after a pass, and moves the time of its
/// input (auto-lock reads it) only with a pass: an empty one after each step. The Bouncer
/// cache has its own clock ([`clock`]).
pub(super) fn settle(ctx: &egui::Context, started: std::time::Instant) {
    let input = egui::RawInput {
        time: Some(started.elapsed().as_secs_f64()),
        ..Default::default()
    };
    // No textures to apply: nothing draws.
    ctx.run_ui(input, |_| {}).drop_without_applying_deltas();
}

/// The backend step and the polls of the egui views (`ui::draw`).
fn tick(app: &mut DesktopApp, ctx: &egui::Context) {
    // A step can end an owner check, lock, or set a message without a repaint request of
    // its own (the egui window drew the next frame anyway): wake the window for it.
    let seen = shown(app);
    app.tick(ctx);
    app.poll_owner_flows(ctx);
    app.poll_sync(ctx);
    if let Some(id) = app.sync.adopted_vault.take() {
        app.ui.setup_vault = Some(id);
    }
    start::tick(app, ctx);
    vault::tick(app, ctx);
    decisions::tick(app, ctx);
    agents::tick(app, ctx);
    settings::tick(app, ctx);
    devices::tick(app, ctx);
    connect::tick(app, ctx);
    bouncer::tick(app, ctx);
    connect::flush(app, ctx);
    if shown(app) != seen {
        ctx.request_repaint();
    }
}

/// What the window shows of `state` beside the areas, which wake it themselves.
fn shown(app: &DesktopApp) -> (u64, bool, bool, Value) {
    let session = &app.owner_ui.session;
    (
        app.status_seq,
        session.has_file(),
        session.is_locked(),
        owner::check_state(app),
    )
}

fn answer(app: &mut DesktopApp, request: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(request) else {
        return error("invalid_input", "The call is not JSON.");
    };
    let request = Request(&value);
    let method = request.str("method");
    let result = if method == "state" {
        Ok(state(app))
    } else {
        owner::call(app, method, &request)
            .or_else(|| start::call(app, method, &request))
            .or_else(|| vault::call(app, method, &request))
            .or_else(|| organize::call(app, method, &request))
            .or_else(|| decisions::call(app, method, &request))
            .or_else(|| agents::call(app, method, &request))
            .or_else(|| settings::call(app, method, &request))
            .or_else(|| devices::call(app, method, &request))
            .or_else(|| connect::call(app, method, &request))
            .or_else(|| share::call(app, method, &request))
            .or_else(|| bouncer::call(app, method, &request))
            .unwrap_or_else(|| Err(fail("invalid_input", "Apassy does not know this call.")))
    };
    match result {
        Ok(result) => json!({"ok": true, "result": result}).to_string(),
        Err((code, message)) => error(code, &message),
    }
}

/// The clock of the Bouncer cache (`ui::bouncer_load::refresh_at`), shared by every area:
/// one clock, so one area's refresh never looks stale or new to another.
pub(super) fn clock() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

/// The answer of one call: a result, or an error code and a message for the owner.
pub(super) type Answer = Result<Value, (&'static str, String)>;

/// An error of a call. `code` is one of ios-core-v1 §4, or a code of this window.
pub(super) fn fail(code: &'static str, message: impl Into<String>) -> (&'static str, String) {
    (code, message.into())
}

fn error(code: &str, message: &str) -> String {
    json!({"ok": false, "error": {"code": code, "message": message}}).to_string()
}

pub(super) fn model_error(error: super::ModelError) -> (&'static str, String) {
    (error.code, error.message)
}

/// The fields of one call.
pub(super) struct Request<'a>(&'a Value);

impl Request<'_> {
    /// A text field; empty when it is missing.
    pub(super) fn str(&self, name: &str) -> &str {
        self.0[name].as_str().unwrap_or_default()
    }

    /// A text field that may be absent or null.
    pub(super) fn opt_str(&self, name: &str) -> Option<&str> {
        self.0[name].as_str()
    }

    /// A field that can hold a secret (a passphrase, a value): erased when dropped.
    pub(super) fn secret(&self, name: &str) -> Zeroizing<String> {
        Zeroizing::new(self.str(name).to_owned())
    }

    pub(super) fn u64(&self, name: &str) -> Result<u64, (&'static str, String)> {
        self.0[name]
            .as_u64()
            .ok_or_else(|| fail("invalid_input", format!("The call needs `{name}`.")))
    }

    pub(super) fn bool(&self, name: &str) -> bool {
        self.0[name].as_bool().unwrap_or(false)
    }

    /// The raw field, for a list or an object.
    pub(super) fn get(&self, name: &str) -> &Value {
        &self.0[name]
    }
}

/// The result line without what the window already shows: the detail's note (a reveal),
/// or the vault that it just unlocked.
fn toast_text(status: &str) -> &str {
    if vault::note_shows(status) {
        ""
    } else {
        start::after_unlock(status)
    }
}

/// What every view needs at once. Each area adds its summary under `areas`.
pub(super) fn state(app: &DesktopApp) -> Value {
    let session = &app.owner_ui.session;
    json!({
        "has_vault": session.has_file(),
        "locked": session.is_locked(),
        "vault_name": app.current_vault_name(),
        "changes": CHANGES.load(Ordering::Relaxed),
        "status": {
            "seq": app.status_seq,
            "text": toast_text(&app.status_text),
            "kind": match app.status_kind {
                StatusKind::Neutral => "neutral",
                StatusKind::Ok => "ok",
                StatusKind::Error => "error",
            },
        },
        "owner_check": owner::check_state(app),
        "areas": {
            "start": start::summary(app),
            "vault": vault::summary(app),
            "decisions": decisions::summary(app),
            "agents": agents::summary(app),
            "settings": settings::summary(app),
            "devices": devices::summary(app),
            "connect": connect::summary(app),
            "share": share::summary(app),
            "bouncer": bouncer::summary(app),
        },
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// One call and its answer, for the tests of every area.
    pub(crate) fn call(app: &mut DesktopApp, request: Value) -> Value {
        serde_json::from_str(&answer(app, &request.to_string())).expect("JSON answer")
    }

    /// A new vault in a temporary folder, created and unlocked through the calls.
    pub(crate) fn unlocked_app() -> (DesktopApp, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut app = DesktopApp::new();
        app.load_vault_list(dir.path().to_path_buf(), false);
        let created = call(
            &mut app,
            json!({"method": "create", "name": "Test", "passphrase": PASS}),
        );
        assert_eq!(created["ok"], true, "{created}");
        (app, dir)
    }

    pub(crate) const PASS: &str = "headless-vault-pass-1";

    #[test]
    fn a_vault_round_trip_never_answers_a_secret() {
        let (mut app, _dir) = unlocked_app();
        let secret = "sk_live_headless_secret_value";
        let added = call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Stripe", "secret": secret}),
        );
        assert_eq!(added["ok"], true, "{added}");
        let id = added["result"]["id"].as_u64().expect("id");

        let listed = call(&mut app, json!({"method": "items"}));
        assert_eq!(listed["result"]["items"][0]["name"], "Stripe");
        let detail = call(&mut app, json!({"method": "item", "id": id}));
        assert_eq!(detail["result"]["kind"], "api_key");
        assert!(!detail.to_string().contains(secret));
        assert!(!listed.to_string().contains(secret));
        let state = call(&mut app, json!({"method": "state"}));
        assert!(!state.to_string().contains(secret));

        let locked = call(&mut app, json!({"method": "lock"}));
        assert_eq!(locked["result"]["locked"], true);
        let refused = call(&mut app, json!({"method": "items"}));
        assert_eq!(refused["ok"], false);
        let wrong = call(
            &mut app,
            json!({"method": "unlock", "passphrase": "not the pass 1"}),
        );
        assert_eq!(wrong["ok"], false);
        let unlocked = call(&mut app, json!({"method": "unlock", "passphrase": PASS}));
        assert_eq!(unlocked["result"]["locked"], false, "{unlocked}");

        assert_eq!(call(&mut app, json!({"method": "nope"}))["ok"], false);
        assert!(answer(&mut app, "not json").contains("invalid_input"));
    }

    #[test]
    fn a_check_that_ends_in_a_tick_wakes_the_window() {
        let (mut app, _dir) = unlocked_app();
        let added = call(
            &mut app,
            json!({"method": "add", "kind": "api_key", "name": "Stripe", "secret": "sk_test_wake_value"}),
        );
        let id = added["result"]["id"].as_u64().expect("id");
        let asked = call(&mut app, json!({"method": "reveal", "id": id}));
        assert!(asked["result"]["owner_check"].is_object(), "{asked}");

        let ctx = egui::Context::default();
        let wakes = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&wakes);
        ctx.set_request_repaint_callback(move |info| {
            if info.delay.is_zero() {
                counted.fetch_add(1, Ordering::Relaxed);
            }
        });
        let started = std::time::Instant::now();
        // The first steps wake the window for their own reasons.
        for _ in 0..5 {
            tick(&mut app, &ctx);
            settle(&ctx, started);
        }
        wakes.store(0, Ordering::Relaxed);
        let passed = call(
            &mut app,
            json!({"method": "owner_check_passphrase", "passphrase": PASS}),
        );
        assert_eq!(
            passed["result"]["owner_check"]["running"], "passphrase",
            "{passed}"
        );
        // The check ends on its worker; the step that sees it end wakes the window.
        while app.owner.check.is_some() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the check did not end"
            );
            tick(&mut app, &ctx);
            settle(&ctx, started);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            wakes.load(Ordering::Relaxed) > 0,
            "the window was not woken"
        );
    }

    #[test]
    fn a_closed_wake_gate_never_calls_the_window() {
        let wakes = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&wakes);
        let gate = WakeGate::new(Some(Arc::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
        })));
        let worker = gate.clone();
        worker.wake();
        gate.close();
        worker.wake();
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        WakeGate::new(None).wake();
    }
}
