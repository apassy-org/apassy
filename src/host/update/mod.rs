//! Automatic updates of the macOS app (ADR 0015, `docs/operations/updates.md`).
//!
//! A background thread reads `https://apassy.wyderka.cc/latest.json` shortly after
//! the start and then every 6 hours. For a newer build it downloads the disk image
//! into `<data dir>/update/`, checks its size and SHA-256, attaches it, and checks
//! the app in it: bundle ID, version, Developer ID signature of the same team as
//! the running app, and Gatekeeper (notarization). It copies the app to
//! `<data dir>/update/Apassy.app`. The agent profile denies the data directory.
//!
//! "Restart now", or the next quit when automatic install is on, locks the vault,
//! ends waiting runs, and starts the installer ([`install`]) after a full check of
//! the staged app. The installer replaces the bundle after the app quits and writes
//! its result to `<data dir>/update/install.log`. The next start shows the result.
//!
//! Linux has no published app: the thread does not start, and Settings says so.

mod install;
mod manifest;
#[cfg(target_os = "macos")]
mod native;
#[cfg(all(target_os = "macos", feature = "insecure-test-kdf"))]
pub use install::Job as TestInstallJob;
#[cfg(all(target_os = "macos", feature = "insecure-test-kdf"))]
pub use native::with_test_system;
#[cfg(target_os = "macos")]
pub use native::{BusyReport, Restart, RestartMode, UpdateAction, UpdateStatus};
#[cfg(all(target_os = "macos", feature = "insecure-test-kdf"))]
pub use system::{BundleInfo, Location, ToolError, UpdateSystem};
mod pipeline;
mod release_signature;
#[cfg(all(target_os = "macos", feature = "insecure-test-kdf"))]
pub use release_signature::Root as ReleaseRoot;
mod store;
mod system;
mod version;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use self::pipeline::{Check, Outcome, Urls};
use self::store::UpdateFile;
use self::system::Commands;
#[cfg(not(all(target_os = "macos", feature = "insecure-test-kdf")))]
use self::system::{Location, UpdateSystem};

pub(crate) use self::manifest::BuildIdentity;
#[cfg(feature = "desktop")]
pub(crate) use self::manifest::image_file;
pub(crate) use self::pipeline::Phase;
#[cfg(feature = "desktop")]
pub(crate) use self::pipeline::{CHANGELOG_URL, DOWNLOAD_PAGE_URL};
pub(crate) use self::store::{InstallReport, Staged, StagedKind};

/// Why `install_job` cannot start yet: `codesign` gave no team of the running app,
/// also when the install job read it again. Nothing is dropped; the owner tries
/// again, and the next try reads the team again.
const TEAM_UNKNOWN: &str =
    "Apassy is still checking the signature of this copy. Try again in a moment.";

/// Why there is no install job.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NoJob {
    /// Nothing is proven wrong: a tool gave no answer, or the team of this copy is
    /// not known now. The stage stays, and a later try can pass.
    Later(String),
    /// The stage or this copy cannot install: the reason goes to the owner, and at
    /// quit to `install.log`.
    Refused(String),
}

impl NoJob {
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    fn into_message(self) -> String {
        match self {
            Self::Later(text) | Self::Refused(text) => text,
        }
    }
}

/// Updates exist only for the published macOS app.
pub(crate) const SUPPORTED: bool = cfg!(target_os = "macos");

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) fn should_restart(
    staged: bool,
    auto_install: bool,
    locked: bool,
    agent_busy: bool,
    owner_busy: bool,
    request_busy: bool,
) -> bool {
    staged && auto_install && locked && !agent_busy && !owner_busy && !request_busy
}
#[cfg(any(feature = "desktop", target_os = "macos"))]
impl super::Host {
    /// Apply the same automatic restart policy in both Mac shells.
    pub(crate) fn update_session_allows_restart(
        &self,
        staged: bool,
        auto_install: bool,
        owner_busy: bool,
    ) -> bool {
        let agent_busy = match &self.broker {
            super::BrokerState::Running(handle) => handle.update_busy(),
            _ => false,
        };
        should_restart(
            staged,
            auto_install,
            self.session.is_locked(),
            agent_busy,
            owner_busy,
            self.cli.update_busy() || self.browser.update_busy() || self.platform.update_busy(),
        )
    }
}
/// The first check waits for the start of the window.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(15);
/// The time between two automatic checks.
const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// What the settings and the banner show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateView {
    /// False on Linux.
    pub(crate) supported: bool,
    /// The background thread runs. It does not run in tests and in the smoke test.
    pub(crate) running: bool,
    pub(crate) phase: Phase,
    pub(crate) auto_check: bool,
    pub(crate) auto_install: bool,
    pub(crate) last_check: Option<u64>,
    pub(crate) last_result: Option<String>,
    pub(crate) last_install: Option<InstallReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    Check,
    /// Check and download, also when automatic install is off.
    Download,
}

struct State {
    phase: Phase,
    file: UpdateFile,
    request: Option<Request>,
    stop: bool,
    /// The team of the running app's own signature, as the background thread last
    /// read it: `None` while unknown (not read yet, or `codesign` failed or timed
    /// out), `Some(None)` when `codesign` proved there is no Developer ID team. Only a
    /// proven team is kept for good; anything else is read again at the next check,
    /// and at the next try to install.
    running_team: Option<Option<String>>,
    /// The stage that passed the full check in this process: downloaded and checked,
    /// or restored and checked again by the background thread. An automatic restart
    /// and the install at quit wait for it. A later check of the stage that cannot
    /// run now, or that fails, drops it.
    checked: Option<Staged>,
    working: bool,
    retry_download: bool,
    last_check_failed: bool,
    #[cfg(target_os = "macos")]
    minimum_macos: Option<String>,
    #[cfg(target_os = "macos")]
    native: native::Handoff,
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The files of the updater in the data directory.
#[derive(Debug, Clone)]
struct Paths {
    /// `<data dir>/update`: downloads, the staged app, and the install log.
    dir: PathBuf,
    /// `<data dir>/update.json`.
    file: PathBuf,
}

impl Paths {
    fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("update"),
            file: data_dir.join("update.json"),
        }
    }
}

type Repaint = Arc<dyn Fn() + Send + Sync>;

/// The updater of the desktop app.
#[derive(Clone)]
pub(crate) struct Updater {
    #[cfg(feature = "desktop")]
    pub(crate) attempted_while_locked: bool,
    shared: Arc<Shared>,
    /// `None` until [`Updater::start`]: tests and the smoke test keep it so.
    paths: Option<Paths>,
    sys: Arc<dyn UpdateSystem>,
    build: BuildIdentity,
    running: bool,
    /// The installer has started. A quit does not start it again.
    installer_started: bool,
    /// The commit of the version whose banner the owner hid ("Later"). A newer
    /// version shows the banner again.
    #[cfg(feature = "desktop")]
    pub(crate) banner_hidden: Option<String>,
}

impl Default for Updater {
    fn default() -> Self {
        Self::idle()
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Open a URL or a file with `/usr/bin/open` (`xdg-open` on Linux).
#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) fn open(target: &std::ffi::OsStr) -> Result<(), String> {
    let program = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "xdg-open"
    };
    let mut child = std::process::Command::new(program)
        .arg(target)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| format!("Apassy cannot open {}: {err}", target.to_string_lossy()))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// True when `staged` has a higher version than the running build, so it is worth
/// installing. Another build of the same version is not (ADR 0015).
fn staged_is_newer(staged: &Staged, build: &BuildIdentity) -> bool {
    use std::cmp::Ordering;
    let (Ok(offered), Ok(running)) = (
        version::Version::parse(&staged.version),
        version::Version::parse(&build.version),
    ) else {
        return false;
    };
    offered.cmp(&running) == Ordering::Greater
}

fn keep_attempt(
    attempt: &store::AutoRestartAttempt,
    staged: Option<&Staged>,
    build: &BuildIdentity,
) -> bool {
    staged_is_newer(&attempt.staged, build)
        && staged
            .is_none_or(|s| s.commit == attempt.staged.commit && s.build == attempt.staged.build)
}

// moves into Host in S1
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
fn restart_allowed(
    manual: bool,
    staged: &Staged,
    attempt: Option<&store::AutoRestartAttempt>,
) -> bool {
    manual
        || attempt
            .is_none_or(|a| a.staged.commit != staged.commit || a.staged.build != staged.build)
}

fn attempt_message(staged: &Staged) -> String {
    format!(
        "Apassy couldn't install {} automatically. Choose Restart to update to try again.",
        staged.version
    )
}

impl Updater {
    pub(super) fn notify_ready(
        &self,
        center: Option<&super::notify::NotificationCenter>,
        staged: Option<&Staged>,
    ) {
        let notified = self.shared.lock().file.notified_version.clone();
        if let Some(staged) = staged
            && staged.kind == StagedKind::App
            && notified.as_ref() != Some(&staged.version)
            && let Some(center) = center
        {
            center.update_ready(&staged.version);
            self.change(|file| file.notified_version = Some(staged.version.clone()));
        }
    }

    pub(crate) fn idle() -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    phase: Phase::Idle,
                    file: UpdateFile::default(),
                    request: None,
                    stop: false,
                    running_team: None,
                    checked: None,
                    working: false,
                    retry_download: false,
                    last_check_failed: false,
                    #[cfg(target_os = "macos")]
                    minimum_macos: None,
                    #[cfg(target_os = "macos")]
                    native: native::Handoff::default(),
                }),
                wake: Condvar::new(),
            }),
            paths: None,
            sys: Arc::new(Commands),
            build: BuildIdentity::current(),
            running: false,
            installer_started: false,
            #[cfg(feature = "desktop")]
            attempted_while_locked: false,
            #[cfg(feature = "desktop")]
            banner_hidden: None,
        }
    }

    /// Read the settings and the result of the last install, and start the thread
    /// on macOS. The returned note is the result of the last install, for a toast.
    pub(crate) fn start(
        data_dir: &Path,
        repaint: impl Fn() + Send + Sync + 'static,
    ) -> (Self, Option<Result<String, String>>) {
        let mut updater = Self::idle();
        #[cfg(all(target_os = "macos", feature = "insecure-test-kdf"))]
        let injected = native::test_system(data_dir)
            .map(|sys| updater.sys = sys)
            .is_some();
        #[cfg(not(all(target_os = "macos", feature = "insecure-test-kdf")))]
        let injected = false;
        // The egui development updater keeps its existing behavior. The native
        // app also checks the actual bundle here, independent of the Swift flag.
        #[cfg(all(target_os = "macos", not(feature = "desktop")))]
        if !injected && !system::native_bundle_can_update(data_dir) {
            return (updater, None);
        }
        let note = updater.load(data_dir);
        if SUPPORTED {
            let urls = if injected {
                Urls::for_base("https://updates.invalid")
            } else {
                Urls::current()
            };
            updater.spawn_worker(Arc::new(repaint), urls);
        }
        (updater, note)
    }

    /// Read `update.json` and `install.log`, and drop a staged version that is not
    /// newer than this build.
    fn load(&mut self, data_dir: &Path) -> Option<Result<String, String>> {
        let paths = Paths::new(data_dir);
        let mut file = UpdateFile::load(&paths.file);
        let before = file.clone();
        let log = install::log_path(&paths.dir);
        let report = install::read_result(&log);
        #[cfg(target_os = "macos")]
        let has_new_report = report.is_some();
        let mut note = report.map(|result| {
            let (ok, message) = match result {
                Ok(()) => (
                    true,
                    format!("Apassy is updated to {}.", self.build.version),
                ),
                Err(reason) => (
                    false,
                    format!(
                        "The update did not install: {reason}. Apassy {} still runs. Details: {}",
                        self.build.version,
                        paths.dir.join("install-failed.log").display()
                    ),
                ),
            };
            file.last_install = Some(InstallReport {
                at: unix_now(),
                ok,
                message: message.clone(),
            });
            if ok {
                let _ = std::fs::remove_file(&log);
            } else {
                let _ = std::fs::rename(&log, paths.dir.join("install-failed.log"));
                // A new check downloads and checks the version again.
                if file.auto_restart_attempt.is_none() {
                    file.staged = None;
                }
            }
            if ok { Ok(message) } else { Err(message) }
        });
        // A restored stage keeps only its shape here. The background thread checks it
        // in full, and so does each install job.
        let keep = file.staged.as_ref().is_some_and(|staged| {
            staged_is_newer(staged, &self.build)
                && system::is_team_id(&staged.team)
                && pipeline::staged_present(&paths.dir, staged)
        });
        if !keep {
            file.staged = None;
            pipeline::clean(&paths.dir);
        }
        if file
            .auto_restart_attempt
            .as_ref()
            .is_some_and(|a| !keep_attempt(a, file.staged.as_ref(), &self.build))
        {
            file.auto_restart_attempt = None;
        }
        if let Some(attempt) = &file.auto_restart_attempt {
            note = Some(Err(attempt_message(&attempt.staged)));
        }
        // Only the thread stages a version, and it runs only on macOS.
        let phase = file.staged.clone().map_or(Phase::Idle, Phase::Ready);
        if file != before {
            let _ = file.save(&paths.file);
        }
        {
            let mut state = self.shared.lock();
            state.file = file;
            state.phase = phase;
            #[cfg(target_os = "macos")]
            {
                state.native.show_install_report = has_new_report;
            }
        }
        self.paths = Some(paths);
        note
    }

    fn spawn_worker(&mut self, repaint: Repaint, urls: Urls) {
        let (Some(paths), true) = (self.paths.clone(), SUPPORTED) else {
            return;
        };
        let shared = Arc::clone(&self.shared);
        let sys = Arc::clone(&self.sys);
        let build = self.build.clone();
        shared.lock().working = true;
        let worker_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("apassy-update".to_owned())
            .spawn(move || {
                let shared = worker_shared;
                recheck_restored(&shared, &paths, sys.as_ref());
                shared.lock().working = false;
                repaint();
                worker(&shared, &paths, &build, sys.as_ref(), &urls, &repaint);
            });
        self.running = spawned.is_ok();
        if !self.running {
            shared.lock().working = false;
        }
    }

    pub(crate) fn view(&self) -> UpdateView {
        let state = self.shared.lock();
        UpdateView {
            supported: SUPPORTED,
            running: self.running,
            phase: state.phase.clone(),
            auto_check: state.file.auto_check,
            auto_install: state.file.auto_install,
            last_check: state.file.last_check,
            last_result: state.file.last_result.clone(),
            last_install: state.file.last_install.clone(),
        }
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn build(&self) -> &BuildIdentity {
        &self.build
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn automatic_retry_message(&self, staged: &Staged) -> Option<String> {
        let state = self.shared.lock();
        (!restart_allowed(false, staged, state.file.auto_restart_attempt.as_ref()))
            .then(|| attempt_message(staged))
    }

    /// Fail closed: never quit automatically unless the retry guard is on disk.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn record_automatic_restart(&self, staged: &Staged) -> Result<(), String> {
        let mut state = self.shared.lock();
        if state.file.staged.as_ref() != Some(staged)
            || !restart_allowed(false, staged, state.file.auto_restart_attempt.as_ref())
        {
            return Err("The staged update changed or was already attempted.".to_owned());
        }
        state.file.auto_restart_attempt = Some(store::AutoRestartAttempt {
            staged: staged.clone(),
            at: unix_now(),
        });
        let paths = self.paths.as_ref().ok_or("The updater is not started.")?;
        state
            .file
            .save(&paths.file)
            .map_err(|err| format!("Cannot save the automatic update attempt: {err}"))
    }

    fn change(&self, edit: impl FnOnce(&mut UpdateFile)) {
        let mut state = self.shared.lock();
        edit(&mut state.file);
        if let Some(paths) = &self.paths {
            let _ = state.file.save(&paths.file);
        }
        drop(state);
        self.shared.wake.notify_all();
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn set_auto_check(&self, on: bool) {
        self.change(|file| file.auto_check = on);
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn set_auto_install(&self, on: bool) {
        self.change(|file| file.auto_install = on);
    }

    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    fn request(&self, request: Request) {
        if !self.running {
            return;
        }
        self.shared.lock().request = Some(request);
        self.shared.wake.notify_all();
    }

    /// "Check now".
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn check_now(&self) {
        self.request(Request::Check);
    }

    /// Download and check an available version, also with automatic install off.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn download_now(&self) {
        self.request(Request::Download);
    }

    /// Stop the thread. A download stops at its next progress report.
    pub(crate) fn stop(&self) {
        self.shared.lock().stop = true;
        self.shared.wake.notify_all();
    }

    /// Open the checked disk image in Finder, when Apassy cannot replace itself.
    #[cfg(any(feature = "desktop", target_os = "macos"))]
    pub(crate) fn open_image(&self) -> Result<(), String> {
        let paths = self.paths.as_ref().ok_or("Updates are not running.")?;
        let staged = self
            .shared
            .lock()
            .file
            .staged
            .clone()
            .ok_or("No new version is ready.")?;
        if !staged_is_newer(&staged, &self.build) {
            return Err("The staged image is not newer than this copy.".into());
        }
        pipeline::revalidate_retained_manifest(self.sys.as_ref(), &paths.dir, &staged).map_err(
            |error| match error {
                pipeline::StagedCheck::Mismatch(message)
                | pipeline::StagedCheck::Unavailable(message) => message,
            },
        )?;
        open(pipeline::staged_image(&paths.dir, &staged.version).as_os_str())
    }

    /// The install job for the staged app, or why there is none.
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn install_job(&self, relaunch: bool) -> Result<install::Job, String> {
        self.prepare_install(relaunch).map_err(NoJob::into_message)
    }

    /// The install job for the staged app. Each path that installs comes here: the
    /// install at quit, "Restart now", and the click on the notification. It checks
    /// the staged app in full right before the installer starts
    /// ([`pipeline::revalidate_staged_for_team`]): a newer version than this build,
    /// the build commit and bundle ID in its `Info.plist`, and the signature of the
    /// running app's team. It runs `codesign` and `plutil` on the window's thread,
    /// usually for a few seconds; the window closes next.
    fn prepare_install(&self, relaunch: bool) -> Result<install::Job, NoJob> {
        let refused = |text: &str| NoJob::Refused(text.to_owned());
        let paths = self
            .paths
            .as_ref()
            .ok_or_else(|| refused("Updates are not running in this window."))?;
        let staged = self
            .shared
            .lock()
            .file
            .staged
            .clone()
            .ok_or_else(|| refused("No new version is ready."))?;
        if staged.kind != StagedKind::App
            || !pipeline::staged_present(&paths.dir, &staged)
            || !staged_is_newer(&staged, &self.build)
        {
            return Err(refused(
                "The new version is not ready to install. Check again.",
            ));
        }
        let installed = match self.sys.location() {
            Location::Bundle {
                bundle,
                writable: true,
            } => bundle,
            Location::Bundle { bundle, .. } => {
                return Err(NoJob::Refused(format!(
                    "Apassy cannot replace itself in {}. Download the new version from the site.",
                    bundle.parent().unwrap_or(&bundle).display()
                )));
            }
            Location::NotBundle => return Err(refused(pipeline::NOT_A_BUNDLE)),
        };
        // The installer requires the team of the running app's own signature;
        // `update.json` never chooses it, and its `staged.team` only has to agree. A
        // team that the background thread could not read is read again here, once
        // per try, so a `codesign` that failed once does not block the next try.
        learn_running_team(&self.shared, self.sys.as_ref());
        let team = match self.shared.lock().running_team.clone() {
            Some(Some(team)) => team,
            Some(None) => return Err(NoJob::Later(pipeline::NO_TEAM.to_owned())),
            None => return Err(NoJob::Later(TEAM_UNKNOWN.to_owned())),
        };
        let code_directory_sha256 = match pipeline::revalidate_staged_for_team(
            self.sys.as_ref(),
            &paths.dir,
            &staged,
            &team,
        ) {
            Ok(digest) => digest,
            Err(pipeline::StagedCheck::Mismatch(err)) => {
                return Err(NoJob::Refused(
                    match forget_staged(&self.shared, Some(paths), &staged, &err) {
                        Ok(_) => err,
                        Err(save) => format!("{err} {save}"),
                    },
                ));
            }
            Err(pipeline::StagedCheck::Unavailable(err)) => {
                uncheck_staged(&self.shared, &staged);
                return Err(NoJob::Later(format!(
                    "Apassy cannot check the new version now: {}. Try again in a moment.",
                    err.trim_end_matches('.')
                )));
            }
        };
        Ok(install::Job {
            pid: std::process::id(),
            staged: pipeline::staged_app(&paths.dir),
            installed,
            team,
            code_directory_sha256,
            commit: staged.commit,
            version: staged.version,
            running_version: self.build.version.clone(),
            log: install::log_path(&paths.dir),
            relaunch,
        })
    }

    /// The team of the running app is known: an install can start without a tool.
    fn running_team_known(&self) -> bool {
        self.shared.lock().running_team.is_some()
    }

    /// `staged` passed the full check in this process.
    fn checked(&self, staged: &Staged) -> bool {
        self.shared.lock().checked.as_ref() == Some(staged)
    }

    /// An install can start from `staged` without the owner: it passed the full check
    /// in this process, no later check failed, and the running app's team is known.
    /// A manual restart does not wait for it: its install job checks the stage in full.
    pub(crate) fn automatic_install_ready(&self, staged: &Staged) -> bool {
        self.checked(staged) && self.running_team_known()
    }

    /// Stop the thread, and start the installer. The app must quit next. A check
    /// that runs now stops before it cleans the update folder.
    pub(crate) fn start_install(&mut self, job: &install::Job) -> Result<(), String> {
        if self.installer_started {
            return Ok(());
        }
        self.stop();
        self.sys.start_installer(job, None)?;
        self.installer_started = true;
        Ok(())
    }

    /// At quit: start the installer without a relaunch when automatic install is
    /// on and a version is ready. A failure goes to the log for the next start. It
    /// gives the reason it logged when a staged app did not install and nothing is
    /// proven wrong.
    pub(crate) fn install_at_quit(&mut self) -> Option<String> {
        let paths = self.paths.as_ref()?;
        let (auto_install, staged) = {
            let state = self.shared.lock();
            (state.file.auto_install, state.file.staged.clone())
        };
        // A check that runs now does not stop the install of the staged app. A
        // download of a newer version removed it, so nothing installs then.
        let staged = staged.filter(|staged| {
            staged.kind == StagedKind::App && pipeline::staged_present(&paths.dir, staged)
        })?;
        #[cfg(target_os = "macos")]
        let manual_at_quit = {
            let state = self.shared.lock();
            if state.native.started {
                return None;
            }
            #[cfg(not(feature = "desktop"))]
            if state.minimum_macos.is_some() {
                return None;
            }
            state.native.manual_at_quit.as_ref() == Some(&staged)
        };
        #[cfg(not(target_os = "macos"))]
        let manual_at_quit = false;
        if self.installer_started || (!auto_install && !manual_at_quit) {
            return None;
        }
        // Without the running app's team, or a passed check of the stage in this
        // process (none yet: the app quits before the check at the start ended, or a
        // later one could not run), the install does not start, and nothing is proven
        // wrong: no failure is written, so the next start checks the stage again and
        // offers it.
        let result = if manual_at_quit || self.automatic_install_ready(&staged) {
            self.prepare_install(false)
                .and_then(|job| self.start_install(&job).map_err(NoJob::Refused))
        } else {
            Err(NoJob::Later(
                "Apassy had not finished checking it in this run".to_owned(),
            ))
        };
        match result {
            Ok(()) => None,
            Err(NoJob::Later(reason)) => {
                let note = format!(
                    "Apassy {} did not install at quit: {}. A later quit installs it.",
                    staged.version,
                    reason.trim_end_matches('.')
                );
                tracing::warn!("{note}");
                Some(note)
            }
            Err(NoJob::Refused(err)) => {
                if let Some(paths) = &self.paths {
                    let _ = std::fs::write(
                        install::log_path(&paths.dir),
                        format!("result: failed: {err}\n"),
                    );
                }
                None
            }
        }
    }

    /// An updater with a fake system, for tests.
    #[cfg(test)]
    fn with_system(sys: Arc<dyn UpdateSystem>, build: BuildIdentity, data_dir: &Path) -> Self {
        let mut updater = Self::idle();
        updater.sys = sys;
        updater.build = build;
        let _ = updater.load(data_dir);
        // What the background thread does first.
        if let Some(paths) = updater.paths.clone() {
            recheck_restored(&updater.shared, &paths, updater.sys.as_ref());
        }
        updater
    }

    /// As [`Updater::with_system`], before the background thread did anything.
    #[cfg(test)]
    fn unstarted_with_system(
        sys: Arc<dyn UpdateSystem>,
        build: BuildIdentity,
        data_dir: &Path,
    ) -> Self {
        let mut updater = Self::idle();
        updater.sys = sys;
        updater.build = build;
        let _ = updater.load(data_dir);
        updater
    }

    /// Set the phase, for UI tests.
    #[cfg(test)]
    pub(crate) fn set_phase_for_test(&self, phase: Phase) {
        self.shared.lock().phase = phase;
    }

    /// Set the last results, for UI tests.
    #[cfg(test)]
    pub(crate) fn set_results_for_test(
        &self,
        last_check: u64,
        last_result: &str,
        last_install: Option<InstallReport>,
    ) {
        let mut state = self.shared.lock();
        state.file.last_check = Some(last_check);
        state.file.last_result = Some(last_result.to_owned());
        state.file.last_install = last_install;
    }
}

/// Read the team of the running app on the background thread. A proven team cannot
/// change while the app runs, so it is read once. A `codesign` that fails or times
/// out leaves the team unknown, and "no team" is not kept either: the next check, or
/// install, reads it again without an app restart.
fn learn_running_team(shared: &Shared, sys: &dyn UpdateSystem) {
    if matches!(shared.lock().running_team, Some(Some(_))) {
        return;
    }
    let team = sys.running_team().ok();
    let mut state = shared.lock();
    if !matches!(state.running_team, Some(Some(_))) {
        state.running_team = team;
    }
}

/// The first work of the background thread: read the running app's team, and check a
/// stage restored from `update.json` in full. A proven mismatch drops it and its files,
/// so the next check downloads a new copy; a check that cannot run keeps it without a
/// checked mark, and the next check runs it again.
fn recheck_restored(shared: &Shared, paths: &Paths, sys: &dyn UpdateSystem) {
    learn_running_team(shared, sys);
    let Some(staged) = shared.lock().file.staged.clone() else {
        return;
    };
    if staged.kind != StagedKind::App {
        return;
    }
    match pipeline::revalidate_staged(sys, &paths.dir, &staged) {
        Ok(_) => {
            let mut state = shared.lock();
            if state.file.staged.as_ref() == Some(&staged) {
                state.checked = Some(staged);
            }
        }
        // A failed save still dropped the stage here; removing its files makes the
        // next start drop the copy in `update.json` too.
        Err(pipeline::StagedCheck::Mismatch(err)) => {
            if forget_staged(shared, Some(paths), &staged, &err).unwrap_or(true) {
                pipeline::clean(&paths.dir);
            }
        }
        Err(pipeline::StagedCheck::Unavailable(_)) => uncheck_staged(shared, &staged),
    }
}

/// Drop the checked mark of `staged`: a check of it could not run now. The stage
/// stays for a manual install and for the next check; nothing installs it
/// automatically until a check passes again.
fn uncheck_staged(shared: &Shared, staged: &Staged) {
    let mut state = shared.lock();
    if state.checked.as_ref() == Some(staged) {
        state.checked = None;
    }
}

/// Drop a staged version that is proven not to match, so that no restart offers it
/// again. The next check downloads and checks a new copy; the update folder is cleaned
/// then, or at the next start. `Ok(true)` when `staged` was the saved stage.
///
/// When `update.json` cannot be saved, the stage is dropped in this process all the
/// same, and the error is logged and returned. The copy in `update.json` can then
/// come back at the next start, which checks it in full again, as each install does.
fn forget_staged(
    shared: &Shared,
    paths: Option<&Paths>,
    staged: &Staged,
    err: &str,
) -> Result<bool, String> {
    let mut state = shared.lock();
    if state.checked.as_ref() == Some(staged) {
        state.checked = None;
    }
    if state.file.staged.as_ref() != Some(staged) {
        return Ok(false);
    }
    state.file.staged = None;
    state.file.last_result = Some(format!("The new version was not installed: {err}"));
    if matches!(&state.phase, Phase::Ready(ready) if ready == staged) {
        state.phase = Phase::Error(err.to_owned());
    }
    let Some(paths) = paths else {
        return Ok(true);
    };
    state.file.save(&paths.file).map(|()| true).map_err(|save| {
        let text = format!("Apassy cannot save {}: {save}.", paths.file.display());
        tracing::warn!("forget the staged update: {text}");
        text
    })
}

/// The loop of the background thread.
fn worker(
    shared: &Shared,
    paths: &Paths,
    build: &BuildIdentity,
    sys: &dyn UpdateSystem,
    urls: &Urls,
    repaint: &Repaint,
) {
    let mut next = Instant::now() + FIRST_CHECK_DELAY;
    loop {
        let request = {
            let mut state = shared.lock();
            loop {
                if state.stop {
                    return;
                }
                #[cfg(target_os = "macos")]
                if state.native.reserved {
                    state = shared
                        .wake
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    continue;
                }
                if let Some(request) = state.request.take() {
                    state.working = true;
                    break request;
                }
                let now = Instant::now();
                if state.file.auto_check && now >= next {
                    state.working = true;
                    break Request::Check;
                }
                let wait = if state.file.auto_check {
                    next - now
                } else {
                    Duration::from_secs(3600)
                };
                state = shared
                    .wake
                    .wait_timeout(state, wait)
                    .map_or_else(|err| err.into_inner().0, |(state, _)| state);
            }
        };
        run_once(shared, paths, build, sys, urls, request, repaint.as_ref());
        shared.lock().working = false;
        repaint();
        next = Instant::now() + CHECK_INTERVAL;
    }
}

/// One check. The phase moves through checking, downloading, and verifying, and
/// ends idle, available, ready, or error. `update.json` gets the result.
fn run_once(
    shared: &Shared,
    paths: &Paths,
    build: &BuildIdentity,
    sys: &dyn UpdateSystem,
    urls: &Urls,
    request: Request,
    repaint: &(dyn Fn() + Send + Sync),
) {
    learn_running_team(shared, sys);
    let (download, staged) = {
        let state = shared.lock();
        (
            request == Request::Download || state.file.auto_install,
            state.file.staged.clone(),
        )
    };
    // A stage that the check proves stale is dropped from `update.json` and loses its
    // checked mark at once, before a download, a result, or a quit: neither the
    // install at quit nor a restart can build a job from it.
    // A failed save is logged there, and the save at the end of this check tries again.
    let forget = |stale: &Staged, err: &str| {
        let _ = forget_staged(shared, Some(paths), stale, err);
    };
    // A check of the stage that cannot run now drops its checked mark at once, too: no
    // automatic restart or install at quit starts from it until a check passes again.
    let uncheck = |kept: &Staged| uncheck_staged(shared, kept);
    let check = Check {
        sys,
        build,
        dir: &paths.dir,
        urls,
        download,
        staged: staged.as_ref(),
        forget_staged: &forget,
        unchecked_staged: &uncheck,
    };
    let mut minimum_macos = None;
    let result = pipeline::run_reporting_compatibility(
        &check,
        &mut |phase| {
            let mut state = shared.lock();
            #[cfg(target_os = "macos")]
            if matches!(&phase, Phase::Checking) {
                state.native.problem = None;
                state.native.hide_problem = false;
            }
            state.phase = phase;
            let go_on = !state.stop;
            drop(state);
            repaint();
            go_on
        },
        &mut minimum_macos,
    );
    let mut state = shared.lock();
    if state.stop && result.is_err() {
        // The app quits during the check. The next check starts again.
        return;
    }
    state.file.last_check = Some(unix_now());
    state.last_check_failed = result.is_err();
    #[cfg(target_os = "macos")]
    {
        state.minimum_macos = minimum_macos;
    }
    state.retry_download = download;
    match result {
        Ok(Outcome::UpToDate) => {
            // The server no longer offers a staged version: do not install it.
            state.file.staged = None;
            state.checked = None;
            pipeline::clean(&paths.dir);
            state.phase = Phase::Idle;
            state.file.last_result = Some(format!("Apassy {} is up to date.", build.version));
        }
        Ok(Outcome::Available { manifest, blocked }) => {
            state.file.last_result = Some(format!("Apassy {} is available.", manifest.version));
            state.phase = Phase::Available {
                version: manifest.version,
                blocked,
            };
        }
        Ok(Outcome::Ready(staged)) => {
            if state
                .file
                .auto_restart_attempt
                .as_ref()
                .is_some_and(|a| !keep_attempt(a, Some(&staged), build))
            {
                state.file.auto_restart_attempt = None;
            }
            state.file.last_result = Some(format!("Apassy {} is ready.", staged.version));
            state.file.staged = Some(staged.clone());
            state.checked = Some(staged.clone());
            state.phase = Phase::Ready(staged);
        }
        Err(err) => {
            let kept = state
                .file
                .staged
                .clone()
                .filter(|staged| pipeline::staged_present(&paths.dir, staged));
            state.file.last_result = Some(format!("The last check failed: {err}"));
            // The checked mark survives only for the stage that stays, and only when
            // no check of it failed in this run (`unchecked_staged` dropped it then).
            if state.checked.is_some() && state.checked != kept {
                state.checked = None;
            }
            state.file.staged = kept.clone();
            state.phase = match kept {
                Some(staged) => Phase::Ready(staged),
                None => Phase::Error(err),
            };
        }
    }
    let _ = state.file.save(&paths.file);
    drop(state);
    repaint();
}

#[cfg(test)]
mod tests {
    #[test]
    fn automatic_attempt_blocks_only_the_same_build_and_manual_retries_work() {
        let staged = Staged {
            version: "0.3.1".to_owned(),
            build: "abcdef0".to_owned(),
            commit: "abcdef0123456789".to_owned(),
            kind: StagedKind::App,
            team: "TEAM".to_owned(),
        };
        let attempt = store::AutoRestartAttempt {
            staged: staged.clone(),
            at: 42,
        };
        assert!(!restart_allowed(false, &staged, Some(&attempt)));
        assert!(restart_allowed(true, &staged, Some(&attempt)));
        assert!(restart_allowed(false, &staged, None));
        let mut different = staged.clone();
        different.commit = "newcommit".to_owned();
        assert!(restart_allowed(false, &different, Some(&attempt)));
        assert!(!keep_attempt(&attempt, Some(&different), &running()));
        assert!(keep_attempt(&attempt, Some(&staged), &running()));
        // Missing staged files must not permit re-downloading into a restart loop.
        assert!(keep_attempt(&attempt, None, &running()));
        for version in ["0.3.1", "0.3.2"] {
            let updated = BuildIdentity::from_parts(version, None, None);
            assert!(!keep_attempt(&attempt, Some(&staged), &updated));
        }
    }

    #[test]
    fn failed_automatic_attempt_survives_startup_and_success_clears_it() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        run(&updater, &fake, Request::Check);
        let Phase::Ready(staged) = updater.view().phase else {
            panic!("ready")
        };
        updater
            .record_automatic_restart(&staged)
            .expect("persist attempt");
        let data = temp.path().join("data");
        let mut again = Updater::with_system(fake.clone(), running(), &data);
        assert_eq!(again.load(&data), Some(Err(attempt_message(&staged))));
        assert!(again.automatic_retry_message(&staged).is_some());
        let updated = BuildIdentity::from_parts(&staged.version, None, None);
        let after = Updater::with_system(fake, updated, &data);
        assert!(after.shared.lock().file.auto_restart_attempt.is_none());
        assert!(
            UpdateFile::load(&data.join("update.json"))
                .auto_restart_attempt
                .is_none()
        );
    }

    #[test]
    fn restart_requires_every_safety_condition() {
        for bits in 0u8..64 {
            let b = |n: u8| bits & (1u8 << n) != 0;
            assert_eq!(
                super::should_restart(b(0), b(1), b(2), b(3), b(4), b(5)),
                bits == 7
            );
        }
    }
    use super::manifest::tests::{COMMIT, manifest_json};
    use super::pipeline::tests::{Fake, TEAM, running};
    use super::system::ToolError;
    use super::*;

    fn run(updater: &Updater, fake: &Fake, request: Request) -> Vec<Phase> {
        let phases = Arc::new(Mutex::new(Vec::new()));
        let paths = updater.paths.clone().expect("paths");
        let seen = Arc::clone(&phases);
        let shared = Arc::clone(&updater.shared);
        let repaint = move || {
            let phase = shared.lock().phase.clone();
            let mut seen = seen.lock().expect("phases");
            if seen.last() != Some(&phase) {
                seen.push(phase);
            }
        };
        run_once(
            &updater.shared,
            &paths,
            &updater.build,
            fake,
            &Urls::for_base(pipeline::SITE),
            request,
            &repaint,
        );
        phases.lock().expect("phases").clone()
    }

    fn kinds(phases: &[Phase]) -> Vec<&'static str> {
        let mut names = Vec::new();
        for phase in phases {
            let name = match phase {
                Phase::Idle => "idle",
                Phase::Checking => "checking",
                Phase::Available { .. } => "available",
                Phase::Downloading { .. } => "downloading",
                Phase::Verifying { .. } => "verifying",
                Phase::Ready(_) => "ready",
                Phase::Error(_) => "error",
            };
            if names.last() != Some(&name) {
                names.push(name);
            }
        }
        names
    }

    fn make_updater(temp: &tempfile::TempDir, fake: Fake) -> (Updater, Arc<Fake>) {
        let fake = Arc::new(fake);
        let sys: Arc<dyn UpdateSystem> = fake.clone();
        let updater = Updater::with_system(sys, running(), &temp.path().join("data"));
        (updater, fake)
    }

    /// Idle, checking, downloading, verifying, ready. The result persists, and the
    /// next start shows the ready version again.
    #[test]
    fn the_state_moves_from_idle_to_ready() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        assert_eq!(updater.view().phase, Phase::Idle);
        assert!(!updater.view().running, "no thread in tests");
        let phases = run(&updater, &fake, Request::Check);
        assert_eq!(
            kinds(&phases),
            ["checking", "downloading", "verifying", "ready"]
        );
        let view = updater.view();
        let Phase::Ready(staged) = &view.phase else {
            panic!("ready: {:?}", view.phase);
        };
        assert_eq!(staged.version, "0.3.1");
        assert_eq!(view.last_result.as_deref(), Some("Apassy 0.3.1 is ready."));
        assert!(view.last_check.is_some());

        let again = Updater::with_system(fake.clone(), running(), &temp.path().join("data"));
        assert_eq!(
            again.view().phase,
            view.phase,
            "the ready version survives a restart"
        );
        // A newer running build drops the staged version.
        let newer = BuildIdentity::from_parts("0.3.1", Some(COMMIT), Some("2026-10-03T00:00:00Z"));
        let after = Updater::with_system(fake, newer, &temp.path().join("data"));
        assert_eq!(after.view().phase, Phase::Idle);
        assert!(
            !temp
                .path()
                .join("data")
                .join("update")
                .join("Apassy.app")
                .exists()
        );
    }

    #[test]
    fn the_state_ends_in_an_error_after_a_sha_mismatch() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let mut fake = Fake::new(temp.path());
        fake.image = b"synthetic disk imagX".to_vec();
        let (updater, fake) = make_updater(&temp, fake);
        let phases = run(&updater, &fake, Request::Check);
        assert_eq!(kinds(&phases), ["checking", "downloading", "error"]);
        let view = updater.view();
        assert!(
            matches!(&view.phase, Phase::Error(err) if err.contains("SHA-256")),
            "{:?}",
            view.phase
        );
        assert!(
            view.last_result
                .unwrap_or_default()
                .starts_with("The last check failed")
        );
    }

    #[test]
    fn with_automatic_install_off_a_check_only_reports_the_version() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        updater.set_auto_install(false);
        let phases = run(&updater, &fake, Request::Check);
        assert_eq!(kinds(&phases), ["checking", "available"]);
        assert_eq!(
            updater.view().phase,
            Phase::Available {
                version: "0.3.1".to_owned(),
                blocked: None
            }
        );
        // "Download and install" downloads it anyway.
        let phases = run(&updater, &fake, Request::Download);
        assert_eq!(
            kinds(&phases),
            ["checking", "downloading", "verifying", "ready"]
        );
        // The settings persist.
        let again = Updater::with_system(fake, running(), &temp.path().join("data"));
        assert!(!again.view().auto_install);
        assert!(again.view().auto_check);
    }

    #[test]
    fn an_up_to_date_check_drops_a_version_the_server_no_longer_offers() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        run(&updater, &fake, Request::Check);
        assert!(matches!(updater.view().phase, Phase::Ready(_)));
        let mut rolled_back = Fake::new(temp.path());
        // The server names the running build again.
        let other = super::manifest::tests::OTHER_COMMIT;
        rolled_back.manifest = manifest_json(&[
            ("version", serde_json::json!("0.3.0")),
            ("commit", serde_json::json!(other)),
            ("build", serde_json::json!(&other[..7])),
        ]);
        let phases = run(&updater, &rolled_back, Request::Check);
        assert_eq!(kinds(&phases), ["checking", "idle"]);
        assert_eq!(
            updater.view().last_result.as_deref(),
            Some("Apassy 0.3.0 is up to date.")
        );
        assert!(
            !temp
                .path()
                .join("data")
                .join("update")
                .join("Apassy.app")
                .exists()
        );
    }

    #[test]
    fn a_failed_check_keeps_a_ready_version() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        run(&updater, &fake, Request::Check);
        let mut offline = Fake::new(temp.path());
        offline.fetch_error = Some("offline (synthetic)".to_owned());
        run(&updater, &offline, Request::Check);
        assert!(matches!(updater.view().phase, Phase::Ready(_)));
        assert_eq!(
            updater.view().last_result.as_deref(),
            Some("The last check failed: offline (synthetic)")
        );
    }

    #[test]
    fn the_next_start_shows_the_result_of_the_installer() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let dir = data.join("update");
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("install.log"), "Installing\nresult: ok\n").expect("log");
        let mut updater = Updater::idle();
        let note = updater.load(&data);
        assert_eq!(
            note,
            Some(Ok(format!(
                "Apassy is updated to {}.",
                env!("CARGO_PKG_VERSION")
            )))
        );
        assert!(!dir.join("install.log").exists());
        assert!(updater.view().last_install.is_some_and(|report| report.ok));

        std::fs::write(
            dir.join("install.log"),
            "Installing\nresult: failed: the installed app cannot be moved aside\n",
        )
        .expect("log");
        let mut updater = Updater::idle();
        let note = updater.load(&data).expect("note").expect_err("failed");
        assert!(
            note.contains("the installed app cannot be moved aside"),
            "{note}"
        );
        assert!(dir.join("install-failed.log").exists());
        assert!(!updater.view().last_install.is_some_and(|report| report.ok));
        // Nothing to show on the start after.
        let mut updater = Updater::idle();
        assert_eq!(updater.load(&data), None);
    }

    #[test]
    fn install_needs_a_ready_app_in_a_writable_bundle() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        assert!(updater.install_job(true).is_err(), "nothing is ready");
        run(&updater, &fake, Request::Check);
        let job = updater.install_job(true).expect("job");
        assert_eq!(job.pid, std::process::id());
        assert_eq!(job.team, TEAM);
        assert!(job.relaunch);
        assert!(job.staged.ends_with("update/Apassy.app"));
        assert!(job.installed.ends_with("Applications/Apassy.app"));
        assert!(job.log.ends_with("update/install.log"));

        let mut blocked = Fake::new(temp.path());
        blocked.location = Location::Bundle {
            bundle: PathBuf::from("/Applications/Apassy.app"),
            writable: false,
        };
        let mut other =
            Updater::with_system(Arc::new(blocked), running(), &temp.path().join("data"));
        let err = other.install_job(false).expect_err("not writable");
        assert!(
            err.contains("cannot replace itself in /Applications"),
            "{err}"
        );
        // Automatic install at quit logs the failure for the next start.
        other.install_at_quit();
        assert!(!other.installer_started);
        let log = temp.path().join("data").join("update").join("install.log");
        assert!(
            matches!(install::read_result(&log), Some(Err(reason)) if reason.contains("cannot replace"))
        );

        // Automatic install off: a quit installs nothing and writes nothing.
        std::fs::remove_file(&log).expect("remove");
        other.set_auto_install(false);
        other.install_at_quit();
        assert!(!log.exists());

        // An idle updater (tests, the smoke test) never installs.
        let mut idle = Updater::idle();
        idle.install_at_quit();
        assert!(idle.install_job(true).is_err());
        assert!(!idle.installer_started);
    }

    /// Stage a checked version in a new data folder, and give `update.json`.
    fn staged_once(temp: &tempfile::TempDir) -> PathBuf {
        let (updater, fake) = make_updater(temp, Fake::new(temp.path()));
        run(&updater, &fake, Request::Check);
        assert!(matches!(updater.view().phase, Phase::Ready(_)));
        temp.path().join("data").join("update.json")
    }

    fn forge_team(file_path: &Path, team: &str) {
        let mut file = UpdateFile::load(file_path);
        file.staged.as_mut().expect("staged").team = team.to_owned();
        file.save(file_path).expect("save");
    }

    /// `update.json` cannot choose the team that the installer trusts: a forged
    /// `staged.team` is refused and dropped, even when the staged app is signed by
    /// that forged team, and no signature check runs against that team.
    #[test]
    fn a_forged_staged_team_is_refused_at_install() {
        let forged_team = "ZZZZZ99999";
        let attacker = || {
            let temp_dir = tempfile::TempDir::new().expect("temp dir");
            let file_path = staged_once(&temp_dir);
            forge_team(&file_path, forged_team);
            // The staged bundle is signed by the forged team; the running app is TEAM.
            let mut attacker = Fake::new(temp_dir.path());
            attacker.app_team = Some(forged_team.to_owned());
            (temp_dir, file_path, Arc::new(attacker))
        };

        // The background thread drops it at the start, before the owner can pick it.
        let (temp, file_path, fake) = attacker();
        let started = Updater::with_system(fake.clone(), running(), &temp.path().join("data"));
        let Phase::Error(err) = started.view().phase else {
            panic!("dropped at the start: {:?}", started.view().phase);
        };
        assert!(err.contains(forged_team) && err.contains(TEAM), "{err}");
        assert!(UpdateFile::load(&file_path).staged.is_none(), "dropped");
        assert!(!fake.calls().contains(&"verify".to_owned()));
        assert!(
            started.install_job(true).is_err(),
            "nothing left to install"
        );

        // The window's thread, before that check: only the cached team decides.
        let (temp, file_path, fake) = attacker();
        let restored =
            Updater::unstarted_with_system(fake.clone(), running(), &temp.path().join("data"));
        assert!(
            matches!(&restored.view().phase, Phase::Ready(staged) if staged.team == forged_team),
            "the forged stage is restored as data only"
        );
        learn_running_team(&restored.shared, fake.as_ref());
        let err = restored.install_job(true).expect_err("forged team");
        assert!(err.contains(forged_team) && err.contains(TEAM), "{err}");
        assert_eq!(fake.calls(), ["running_team"], "no tool but the team read");
        assert!(matches!(restored.view().phase, Phase::Error(_)));
        assert!(UpdateFile::load(&file_path).staged.is_none(), "dropped");
        assert!(
            restored.install_job(true).is_err(),
            "nothing left to install"
        );

        // A stage whose team is not a team ID is dropped at the start.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let file_path = staged_once(&temp);
        forge_team(&file_path, "\"; touch /tmp/x");
        let fake = Arc::new(Fake::new(temp.path()));
        let restored = Updater::unstarted_with_system(fake, running(), &temp.path().join("data"));
        assert_eq!(restored.view().phase, Phase::Idle);
    }

    /// Before the background thread read the running app's team, the install at quit
    /// does not start: it logs why, drops nothing, and writes no failure. "Restart
    /// now" reads the team itself, checks the stage in full, and gets a job.
    #[test]
    fn an_install_before_the_start_check_reads_the_team_itself() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let file_path = staged_once(&temp);
        let fake = Arc::new(Fake::new(temp.path()));
        let mut restored = Updater::unstarted_with_system(fake.clone(), running(), &data);
        assert!(matches!(restored.view().phase, Phase::Ready(_)));
        let note = restored.install_at_quit().expect("logged");
        assert!(note.contains("had not finished checking"), "{note}");
        assert!(!restored.installer_started);
        assert!(!data.join("update").join("install.log").exists());
        assert!(fake.calls().is_empty(), "{:?}", fake.calls());
        assert!(UpdateFile::load(&file_path).staged.is_some(), "kept");

        let job = restored.install_job(true).expect("job");
        assert_eq!(job.team, TEAM);
        assert_eq!(job.version, "0.3.1");
        assert_eq!(job.running_version, "0.3.0");
        assert_eq!(
            fake.calls(),
            ["running_team", "verify", "attach", "detach", "assess"],
            "a full check"
        );

        // With automatic install off, a quit logs nothing.
        restored.set_auto_install(false);
        assert_eq!(restored.install_at_quit(), None);

        // A copy without a Developer ID team: refused, and the stage stays.
        let mut unsigned = Fake::new(temp.path());
        unsigned.running_team = None;
        let unsigned = Arc::new(unsigned);
        let restored = Updater::unstarted_with_system(unsigned.clone(), running(), &data);
        assert_eq!(
            restored.install_job(true).expect_err("no team"),
            pipeline::NO_TEAM
        );
        assert!(UpdateFile::load(&file_path).staged.is_some(), "kept");
    }

    /// Each path that installs (the install at quit, "Restart now", the click on the
    /// notification) builds its job in `prepare_install`, which checks the staged
    /// app in full right then. A staged app that changed after the last check (an
    /// older version, another build, a broken `Info.plist`, another team) is refused
    /// and forgotten; at quit the refusal goes to `install.log`.
    #[test]
    fn each_install_checks_the_staged_app_again() {
        type Change = fn(&Fake);
        let cases: [(Change, &str); 5] = [
            (
                |f| {
                    f.bundle_info_answers.lock().expect("answers").push_back(Ok(
                        super::system::BundleInfo {
                            identifier: super::system::BUNDLE_ID.to_owned(),
                            version: "0.2.9".to_owned(),
                            build_commit: Some(COMMIT.to_owned()),
                        },
                    ));
                },
                "version 0.2.9",
            ),
            (
                |f| {
                    f.bundle_info_answers.lock().expect("answers").push_back(Ok(
                        super::system::BundleInfo {
                            identifier: super::system::BUNDLE_ID.to_owned(),
                            version: "0.3.1".to_owned(),
                            build_commit: Some(super::manifest::tests::OTHER_COMMIT.to_owned()),
                        },
                    ));
                },
                "build 0123456",
            ),
            (
                |f| {
                    f.bundle_info_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Invalid(
                            "The Info.plist of the app is not valid (synthetic)".to_owned(),
                        )));
                },
                "Info.plist",
            ),
            (
                |f| {
                    f.signing_team_answers
                        .lock()
                        .expect("answers")
                        .push_back(Ok(Some("ZZZZZ99999".to_owned())));
                },
                "team ZZZZZ99999",
            ),
            (
                |f| {
                    f.verify_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Invalid("not valid (synthetic)".to_owned())));
                },
                "not valid",
            ),
        ];
        for (change, expected) in cases {
            for at_quit in [false, true] {
                let temp = tempfile::TempDir::new().expect("temp dir");
                let data = temp.path().join("data");
                let file_path = staged_once(&temp);
                let fake = Arc::new(Fake::new(temp.path()));
                let mut updater = Updater::with_system(fake.clone(), running(), &data);
                let Phase::Ready(staged) = updater.view().phase else {
                    panic!("{expected}: ready");
                };
                assert!(updater.automatic_install_ready(&staged), "{expected}");
                // The staged bundle changes after the check at the start.
                change(fake.as_ref());
                if at_quit {
                    assert_eq!(updater.install_at_quit(), None, "{expected}");
                    assert!(!updater.installer_started, "{expected}");
                    let log = data.join("update").join("install.log");
                    assert!(
                        matches!(install::read_result(&log), Some(Err(reason)) if reason.contains(expected)),
                        "{expected}: {:?}",
                        install::read_result(&log)
                    );
                } else {
                    let err = updater.install_job(true).expect_err(expected);
                    assert!(err.contains(expected), "{expected}: {err}");
                }
                assert!(UpdateFile::load(&file_path).staged.is_none(), "{expected}");
                assert!(!updater.checked(&staged), "{expected}");
                assert!(updater.install_job(true).is_err(), "{expected}: dropped");
            }
        }

        // A tool that gives no answer at install time refuses for now, keeps the
        // stage, and drops its checked mark.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let file_path = staged_once(&temp);
        let fake = Arc::new(Fake::new(temp.path()));
        let mut updater = Updater::with_system(fake.clone(), running(), &data);
        let Phase::Ready(staged) = updater.view().phase else {
            panic!("ready");
        };
        fake.verify_answers
            .lock()
            .expect("answers")
            .push_back(Err(ToolError::Unavailable(
                "codesign did not finish in time".to_owned(),
            )));
        let err = updater.install_job(true).expect_err("for now");
        assert!(err.contains("cannot check the new version now"), "{err}");
        assert!(UpdateFile::load(&file_path).staged.is_some(), "kept");
        assert!(!updater.automatic_install_ready(&staged));
        let note = updater.install_at_quit().expect("logged");
        assert!(note.contains("0.3.1"), "{note}");
        assert!(!data.join("update").join("install.log").exists());
    }

    /// The background thread checks a restored stage in full. Another bundle ID,
    /// version, build, or signing team, no team, or a signature that `codesign`
    /// refuses is a proven mismatch: the stage and its files are dropped.
    #[test]
    fn a_staged_app_that_changed_since_the_check_is_dropped() {
        type Change = fn(&mut Fake);
        let cases: [(Change, &str); 6] = [
            (|f| f.app_id = "com.example.other".to_owned(), "bundle ID"),
            (|f| f.app_version = "0.3.2".to_owned(), "version 0.3.2"),
            (
                |f| f.app_commit = Some(super::manifest::tests::OTHER_COMMIT.to_owned()),
                "build 0123456",
            ),
            (
                |f| f.app_team = Some("ZZZZZ99999".to_owned()),
                "team ZZZZZ99999",
            ),
            (|f| f.signature_ok = false, "not valid"),
            (|f| f.app_team = None, "no Developer ID"),
        ];
        for (change, expected) in cases {
            let temp = tempfile::TempDir::new().expect("temp dir");
            let data = temp.path().join("data");
            let file_path = staged_once(&temp);
            let mut later = Fake::new(temp.path());
            change(&mut later);
            let later = Updater::with_system(Arc::new(later), running(), &data);
            let Phase::Error(err) = later.view().phase else {
                panic!("{expected}: {:?}", later.view().phase);
            };
            assert!(err.contains(expected), "{expected}: {err}");
            assert!(UpdateFile::load(&file_path).staged.is_none(), "{expected}");
            assert!(later.install_job(false).is_err(), "{expected}");
            assert!(
                !data.join("update").join("Apassy.app").exists(),
                "{expected}: the broken stage is removed"
            );
        }
    }

    /// A fake whose Apassy runs from a folder it cannot replace: an install job from it
    /// fails before the installer starts and writes that failure to `install.log`. A
    /// log proves that the automatic install at quit went past its checks; no log
    /// proves that it stopped before them. No real installer runs.
    fn unreplaceable(temp: &tempfile::TempDir) -> Fake {
        let mut fake = Fake::new(temp.path());
        fake.location = Location::Bundle {
            bundle: PathBuf::from("/Applications/Apassy.app"),
            writable: false,
        };
        fake
    }

    /// The install at quit, and whether it tried an install.
    fn quit_tried_install(updater: &mut Updater, data: &Path) -> bool {
        let log = data.join("update").join("install.log");
        let _ = std::fs::remove_file(&log);
        updater.install_at_quit();
        assert!(!updater.installer_started, "no real installer in tests");
        let tried = log.exists();
        if tried {
            assert!(
                matches!(install::read_result(&log), Some(Err(reason)) if reason.contains("cannot replace")),
                "the job reached the location check"
            );
            std::fs::remove_file(&log).expect("remove");
        }
        tried
    }

    /// A staged app whose signature `codesign` refuses, or in which it finds no team,
    /// stays broken: the start drops it and its files, nothing installs at quit, and
    /// the next check downloads and checks a fresh copy, which then installs. The same
    /// holds when a check in this process finds the checked stage broken.
    #[test]
    fn a_broken_staged_signature_is_dropped_and_downloaded_again() {
        type Change = fn(&mut Fake);
        let broken: [(Change, &str); 3] = [
            (
                |f| {
                    f.verify_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Invalid(
                            "The signature of the new version is not valid (exit 1)".to_owned(),
                        )));
                },
                "not valid",
            ),
            (
                |f| {
                    f.signing_team_answers
                        .lock()
                        .expect("answers")
                        .push_back(Ok(None));
                },
                "no Developer ID",
            ),
            // `plutil` refuses a corrupt Info.plist that is present.
            (
                |f| {
                    f.bundle_info_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Invalid(
                            "The Info.plist of the app is not valid or has no CFBundleIdentifier (exit 1)"
                                .to_owned(),
                        )));
                },
                "Info.plist",
            ),
        ];
        for (change, expected) in broken {
            // At the start.
            let temp = tempfile::TempDir::new().expect("temp dir");
            let data = temp.path().join("data");
            let file_path = staged_once(&temp);
            let mut at_start = unreplaceable(&temp);
            change(&mut at_start);
            let mut restored = Updater::with_system(Arc::new(at_start), running(), &data);
            let Phase::Error(err) = restored.view().phase else {
                panic!("{expected}: {:?}", restored.view().phase);
            };
            assert!(err.contains(expected), "{expected}: {err}");
            assert!(UpdateFile::load(&file_path).staged.is_none(), "{expected}");
            assert!(
                !data.join("update").join("Apassy.app").exists(),
                "{expected}"
            );
            assert!(restored.install_job(true).is_err(), "{expected}");
            assert!(!quit_tried_install(&mut restored, &data), "{expected}");
            let fresh = Fake::new(temp.path());
            let phases = run(&restored, &fresh, Request::Check);
            assert_eq!(
                kinds(&phases),
                ["checking", "downloading", "verifying", "ready"],
                "{expected}: a fresh download"
            );
            let Phase::Ready(staged) = restored.view().phase else {
                panic!("{expected}: ready");
            };
            assert!(restored.automatic_install_ready(&staged), "{expected}");
            assert!(UpdateFile::load(&file_path).staged.is_some(), "{expected}");
            assert!(quit_tried_install(&mut restored, &data), "{expected}");

            // In this process, after the stage passed: the next check finds it broken.
            let temp = tempfile::TempDir::new().expect("temp dir");
            let data = temp.path().join("data");
            let file_path = staged_once(&temp);
            let mut restored =
                Updater::with_system(Arc::new(unreplaceable(&temp)), running(), &data);
            let Phase::Ready(staged) = restored.view().phase else {
                panic!("{expected}: ready at the start");
            };
            assert!(restored.automatic_install_ready(&staged), "{expected}");
            let mut later = Fake::new(temp.path());
            change(&mut later);
            let phases = run(&restored, &later, Request::Check);
            assert_eq!(
                kinds(&phases),
                ["checking", "downloading", "verifying", "ready"],
                "{expected}: forgotten and downloaded again"
            );
            assert_eq!(later.downloads().len(), 1, "{expected}");
            assert!(later.calls().contains(&"download".to_owned()));
            assert!(restored.automatic_install_ready(&staged), "{expected}");
            assert!(UpdateFile::load(&file_path).staged.is_some(), "{expected}");
            assert!(quit_tried_install(&mut restored, &data), "{expected}");
        }
    }

    /// A corrupt Info.plist that is present in the staged app, read by the real
    /// `plutil`: the start drops the stage and its files before `codesign`, nothing
    /// installs at quit, and the next check downloads and checks a fresh copy, which
    /// then installs. macOS only, where `plutil` exists.
    #[test]
    fn a_corrupt_staged_info_plist_is_dropped_and_downloaded_again() {
        if !Path::new("/usr/bin/plutil").exists() {
            return;
        }
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let file_path = staged_once(&temp);
        let app = data.join("update").join("Apassy.app");
        std::fs::write(
            app.join("Contents").join("Info.plist"),
            b"<?xml version=\"1.0\"?><plist><dict><key>CFBundleIdentifier",
        )
        .expect("corrupt");
        let mut at_start = unreplaceable(&temp);
        at_start.real_plist = true;
        let at_start = Arc::new(at_start);
        let mut restored = Updater::with_system(at_start.clone(), running(), &data);
        let Phase::Error(err) = restored.view().phase else {
            panic!("dropped: {:?}", restored.view().phase);
        };
        assert!(err.contains("Info.plist"), "{err}");
        assert!(
            !at_start.calls().contains(&"verify".to_owned()),
            "before codesign"
        );
        assert!(
            UpdateFile::load(&file_path).staged.is_none(),
            "dropped on disk"
        );
        assert!(!app.exists(), "the broken stage is removed");
        assert!(restored.install_job(true).is_err());
        assert!(!quit_tried_install(&mut restored, &data));

        let fresh = Fake::new(temp.path());
        let phases = run(&restored, &fresh, Request::Check);
        assert_eq!(
            kinds(&phases),
            ["checking", "downloading", "verifying", "ready"],
            "a fresh download"
        );
        let Phase::Ready(staged) = restored.view().phase else {
            panic!("ready");
        };
        assert!(restored.automatic_install_ready(&staged));
        assert!(UpdateFile::load(&file_path).staged.is_some());
        assert!(quit_tried_install(&mut restored, &data));
    }

    /// A recheck in this process that cannot run (`codesign` or `plutil` gave no
    /// answer) keeps the stage and downloads nothing, but drops its checked mark: no
    /// automatic restart and no install at quit start from it. The next check that
    /// passes gives the mark back.
    #[test]
    fn a_failed_recheck_blocks_automatic_install_until_a_check_passes() {
        type Change = fn(&mut Fake);
        let transient: [Change; 4] =
            [
                |f| {
                    f.verify_answers.lock().expect("answers").push_back(Err(
                        ToolError::Unavailable("codesign did not finish in time".to_owned()),
                    ));
                },
                |f| {
                    f.signing_team_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err("codesign did not start".to_owned()));
                },
                |f| f.tool_error = Some("plutil did not finish in time".to_owned()),
                // `plutil` was killed while it read the staged Info.plist.
                |f| {
                    f.bundle_info_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Unavailable(
                            "plutil gave no answer (killed)".to_owned(),
                        )));
                },
            ];
        for (index, change) in transient.into_iter().enumerate() {
            let temp = tempfile::TempDir::new().expect("temp dir");
            let data = temp.path().join("data");
            let file_path = staged_once(&temp);
            let mut restored =
                Updater::with_system(Arc::new(unreplaceable(&temp)), running(), &data);
            let Phase::Ready(staged) = restored.view().phase else {
                panic!("{index}: ready at the start");
            };
            assert!(restored.automatic_install_ready(&staged), "{index}");

            let mut later = Fake::new(temp.path());
            change(&mut later);
            let phases = run(&restored, &later, Request::Check);
            assert_eq!(kinds(&phases), ["checking", "ready"], "{index}");
            assert!(!later.calls().contains(&"download".to_owned()), "{index}");
            assert_eq!(
                restored.view().phase,
                Phase::Ready(staged.clone()),
                "{index}"
            );
            assert!(
                restored
                    .view()
                    .last_result
                    .is_some_and(|text| text.starts_with("The last check failed")),
                "{index}"
            );
            assert_eq!(
                UpdateFile::load(&file_path).staged.as_ref(),
                Some(&staged),
                "{index}: kept"
            );
            assert!(!restored.checked(&staged), "{index}: no checked mark");
            assert!(
                !restored.automatic_install_ready(&staged),
                "{index}: no restart"
            );
            assert!(
                !quit_tried_install(&mut restored, &data),
                "{index}: no install at quit"
            );
            assert!(data.join("update").join("Apassy.app").exists(), "{index}");

            // The next check passes: the mark is back, without a download.
            let fixed = Fake::new(temp.path());
            run(&restored, &fixed, Request::Check);
            assert!(!fixed.calls().contains(&"download".to_owned()), "{index}");
            assert!(restored.automatic_install_ready(&staged), "{index}");
            assert!(quit_tried_install(&mut restored, &data), "{index}");
        }

        // A recheck at the start that cannot run leaves no mark either.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        staged_once(&temp);
        let mut at_start = unreplaceable(&temp);
        at_start.tool_error = Some("codesign did not finish in time".to_owned());
        let mut restored = Updater::with_system(Arc::new(at_start), running(), &data);
        let Phase::Ready(staged) = restored.view().phase else {
            panic!("kept at the start");
        };
        assert!(!restored.automatic_install_ready(&staged));
        assert!(!quit_tried_install(&mut restored, &data));
    }

    /// A check that cannot run (a tool that does not start or times out, an unknown or
    /// missing team of this copy) proves nothing: the stage stays. A manual install
    /// is refused for now too, as its job runs the same check; an automatic restart
    /// waits for a full check.
    #[test]
    fn a_staged_app_that_cannot_be_checked_now_stays() {
        type Change = fn(&mut Fake);
        let cases: [(Change, Option<&str>); 5] = [
            (
                |f| f.tool_error = Some("codesign timed out".to_owned()),
                None,
            ),
            // `codesign --verify` times out at the start and at the next check.
            (
                |f| {
                    let mut answers = f.verify_answers.lock().expect("answers");
                    for _ in 0..2 {
                        answers.push_back(Err(ToolError::Unavailable(
                            "codesign did not finish in time".to_owned(),
                        )));
                    }
                },
                None,
            ),
            // `codesign -d` does not start, twice.
            (
                |f| {
                    let mut answers = f.signing_team_answers.lock().expect("answers");
                    for _ in 0..2 {
                        answers.push_back(Err("codesign did not start".to_owned()));
                    }
                },
                None,
            ),
            (
                |f| f.running_team_error = Some("codesign timed out".to_owned()),
                Some(TEAM_UNKNOWN),
            ),
            (|f| f.running_team = None, Some(pipeline::NO_TEAM)),
        ];
        for (index, (change, refused)) in cases.into_iter().enumerate() {
            let temp = tempfile::TempDir::new().expect("temp dir");
            let data = temp.path().join("data");
            let file_path = staged_once(&temp);
            let mut later = Fake::new(temp.path());
            change(&mut later);
            let later = Arc::new(later);
            let restored = Updater::with_system(later.clone(), running(), &data);
            let Phase::Ready(staged) = restored.view().phase else {
                panic!("{index}: kept: {:?}", restored.view().phase);
            };
            assert!(UpdateFile::load(&file_path).staged.is_some(), "{index}");
            assert!(!restored.checked(&staged), "{index}: not checked");
            match refused {
                None => {
                    let err = restored.install_job(true).expect_err("for now");
                    assert!(err.contains("cannot check the new version now"), "{err}");
                }
                Some(message) => {
                    assert_eq!(restored.install_job(true).expect_err("refused"), message);
                }
            }
            assert!(
                UpdateFile::load(&file_path).staged.is_some(),
                "{index}: kept"
            );
            // The next check keeps it too, and downloads nothing.
            let phases = run(&restored, &later, Request::Check);
            assert!(
                matches!(restored.view().phase, Phase::Ready(_)),
                "{index}: {phases:?}"
            );
            assert!(!later.calls().contains(&"download".to_owned()), "{index}");
            assert!(UpdateFile::load(&file_path).staged.is_some(), "{index}");
        }
        // When the tools work again, the next check passes it, and it is checked.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        staged_once(&temp);
        let mut broken = Fake::new(temp.path());
        broken.tool_error = Some("codesign timed out".to_owned());
        let restored = Updater::with_system(Arc::new(broken), running(), &data);
        let Phase::Ready(staged) = restored.view().phase else {
            panic!("kept");
        };
        assert!(!restored.checked(&staged));
        let fixed = Fake::new(temp.path());
        run(&restored, &fixed, Request::Check);
        assert!(restored.checked(&staged));
        assert!(!fixed.calls().contains(&"download".to_owned()));
    }

    /// A restored stage that passes the full check is checked; one downloaded and
    /// checked in this process is too.
    #[test]
    fn a_checked_stage_is_marked_for_an_automatic_restart() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, Fake::new(temp.path()));
        run(&updater, &fake, Request::Check);
        let Phase::Ready(staged) = updater.view().phase else {
            panic!("ready");
        };
        assert!(updater.checked(&staged) && updater.running_team_known());
        let fresh = Arc::new(Fake::new(temp.path()));
        let restored = Updater::with_system(fresh, running(), &temp.path().join("data"));
        assert!(restored.checked(&staged) && restored.running_team_known());
        let unstarted = Updater::unstarted_with_system(
            Arc::new(Fake::new(temp.path())),
            running(),
            &temp.path().join("data"),
        );
        assert!(!unstarted.checked(&staged) && !unstarted.running_team_known());
    }

    /// A check that proves the checked stage stale (here: the staged bundle now says
    /// another version, build, or team) forgets it and its checked mark on disk before
    /// anything else: a quit during the replacement download, a check that only
    /// reports the version, and a failed download leave nothing that an install at
    /// quit, a manual or automatic restart, or the next start could use.
    #[test]
    fn a_stale_stage_found_by_a_check_is_forgotten_at_once() {
        type Change = fn(&mut Fake);
        let stale: [Change; 3] = [
            |f| f.app_version = "0.3.2".to_owned(),
            |f| f.app_commit = Some(super::manifest::tests::OTHER_COMMIT.to_owned()),
            |f| f.app_team = Some("ZZZZZ99999".to_owned()),
        ];
        #[derive(Debug, Clone, Copy)]
        enum Then {
            QuitDuringDownload,
            OnlyReport,
            DownloadFails,
        }
        for change in stale {
            for then in [
                Then::QuitDuringDownload,
                Then::OnlyReport,
                Then::DownloadFails,
            ] {
                let temp = tempfile::TempDir::new().expect("temp dir");
                let data = temp.path().join("data");
                let file_path = data.join("update.json");
                let app = data.join("update").join("Apassy.app");
                let log = data.join("update").join("install.log");
                let (mut updater, fake) = make_updater(&temp, Fake::new(temp.path()));
                run(&updater, &fake, Request::Check);
                let Phase::Ready(staged) = updater.view().phase else {
                    panic!("{then:?}: ready");
                };
                assert!(updater.checked(&staged) && updater.running_team_known());
                let mut later = Fake::new(temp.path());
                change(&mut later);
                let later = Arc::new(later);
                match then {
                    Then::QuitDuringDownload => updater.shared.lock().stop = true,
                    Then::OnlyReport => updater.set_auto_install(false),
                    Then::DownloadFails => {}
                }
                run(&updater, &later, Request::Check);
                let calls = later.calls();
                match then {
                    Then::QuitDuringDownload => {
                        assert!(!calls.contains(&"download".to_owned()), "{calls:?}");
                        // The update folder is not cleaned yet: only the forget guards.
                        assert!(app.exists(), "{then:?}");
                    }
                    Then::OnlyReport => {
                        assert!(!calls.contains(&"download".to_owned()), "{calls:?}");
                        assert!(
                            matches!(updater.view().phase, Phase::Available { blocked: None, .. }),
                            "{then:?}: {:?}",
                            updater.view().phase
                        );
                        assert!(app.exists(), "{then:?}");
                    }
                    Then::DownloadFails => {
                        assert!(calls.contains(&"download".to_owned()), "{calls:?}");
                        assert!(
                            matches!(updater.view().phase, Phase::Error(_)),
                            "{then:?}: {:?}",
                            updater.view().phase
                        );
                    }
                }
                assert!(
                    UpdateFile::load(&file_path).staged.is_none(),
                    "{then:?}: dropped on disk"
                );
                assert!(updater.shared.lock().file.staged.is_none(), "{then:?}");
                assert!(!updater.checked(&staged), "{then:?}: no checked mark");
                assert!(updater.install_job(true).is_err(), "{then:?}: no restart");
                assert!(updater.install_job(false).is_err(), "{then:?}: no restart");
                updater.shared.lock().stop = false;
                updater.set_auto_install(true);
                updater.install_at_quit();
                assert!(!updater.installer_started, "{then:?}: no install at quit");
                assert!(!log.exists(), "{then:?}: nothing to report");
                // The next start has nothing staged, and cleans the update folder.
                let next = Updater::with_system(Arc::new(Fake::new(temp.path())), running(), &data);
                assert_eq!(next.view().phase, Phase::Idle, "{then:?}");
                assert!(!next.checked(&staged), "{then:?}");
                assert!(next.install_job(true).is_err(), "{then:?}");
                assert!(!app.exists(), "{then:?}: cleaned at the start");
            }
        }
    }

    /// A `codesign` of the running app that fails once is not kept as "no team": the
    /// next try to install reads the team again, once per try, and the next check
    /// does too, without an app restart. A proven "no team" is read again too; a
    /// proven team is read once.
    #[test]
    fn a_failed_read_of_the_running_team_is_tried_again() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let file_path = staged_once(&temp);
        let reads = |fake: &Fake| fake.calls().iter().filter(|c| *c == "running_team").count();
        let fake = Fake::new(temp.path());
        fake.running_team_answers
            .lock()
            .expect("answers")
            .push_back(Err(
                "Apassy cannot read the signature of this copy (synthetic exit 1).".to_owned(),
            ));
        let fake = Arc::new(fake);
        let mut restored = Updater::unstarted_with_system(fake.clone(), running(), &data);
        learn_running_team(&restored.shared, fake.as_ref());
        assert!(!restored.running_team_known(), "a failure proves nothing");
        assert!(restored.install_at_quit().is_some());
        assert!(!restored.installer_started);
        assert!(!data.join("update").join("install.log").exists());
        assert!(UpdateFile::load(&file_path).staged.is_some(), "kept");

        // "Restart now" reads it again and gets a job.
        assert_eq!(restored.install_job(true).expect("job").team, TEAM);
        assert!(restored.running_team_known());
        // A proven team is not read again.
        let before = reads(fake.as_ref());
        learn_running_team(&restored.shared, fake.as_ref());
        let _ = restored.install_job(true).expect("job");
        assert_eq!(reads(fake.as_ref()), before);

        // The next check passes the stage without a download.
        run(&restored, &fake, Request::Check);
        let Phase::Ready(staged) = restored.view().phase else {
            panic!("ready: {:?}", restored.view().phase);
        };
        assert!(restored.checked(&staged));
        assert!(!fake.calls().contains(&"download".to_owned()));

        // A read that keeps failing refuses each try for now, with one read per try.
        let mut failing = Fake::new(temp.path());
        failing.running_team_error = Some("codesign timed out (synthetic)".to_owned());
        let failing = Arc::new(failing);
        let restored = Updater::unstarted_with_system(failing.clone(), running(), &data);
        for tries in 1..=3 {
            assert_eq!(
                restored.install_job(true).expect_err("unknown"),
                TEAM_UNKNOWN
            );
            assert_eq!(reads(failing.as_ref()), tries);
        }
        assert!(UpdateFile::load(&file_path).staged.is_some(), "kept");

        // "No team" from `codesign` is not kept for good either.
        let fake = Fake::new(temp.path());
        fake.running_team_answers
            .lock()
            .expect("answers")
            .push_back(Ok(None));
        let fake = Arc::new(fake);
        let restored = Updater::unstarted_with_system(fake.clone(), running(), &data);
        learn_running_team(&restored.shared, fake.as_ref());
        assert_eq!(restored.shared.lock().running_team, Some(None));
        assert_eq!(restored.install_job(true).expect("job").team, TEAM);
        assert!(UpdateFile::load(&file_path).staged.is_some(), "kept");
    }

    /// A failed save of `update.json` while a stage is forgotten is returned and
    /// logged, not ignored. The stage is gone in this process at once; the start check
    /// removes its files, so the next start drops the copy that stayed on disk.
    #[test]
    fn a_failed_save_while_forgetting_a_stage_is_reported() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let file_path = staged_once(&temp);
        let saved = std::fs::read(&file_path).expect("update.json");
        let block_saves = || {
            std::fs::remove_file(&file_path).expect("remove");
            std::fs::create_dir_all(file_path.join("blocked")).expect("dir");
        };
        let unblock_saves = || {
            std::fs::remove_dir_all(&file_path).expect("remove");
            std::fs::write(&file_path, &saved).expect("restore");
        };

        // At install time.
        let fake = Arc::new(Fake::new(temp.path()));
        let updater = Updater::with_system(fake.clone(), running(), &data);
        let Phase::Ready(staged) = updater.view().phase else {
            panic!("ready");
        };
        block_saves();
        fake.signing_team_answers
            .lock()
            .expect("answers")
            .push_back(Ok(Some("ZZZZZ99999".to_owned())));
        let err = updater.install_job(true).expect_err("mismatch");
        assert!(err.contains("team ZZZZZ99999"), "{err}");
        assert!(err.contains("cannot save"), "{err}");
        assert!(updater.shared.lock().file.staged.is_none(), "dropped here");
        assert!(!updater.checked(&staged));
        assert!(matches!(updater.view().phase, Phase::Error(_)));
        assert_eq!(
            updater.install_job(true).expect_err("nothing"),
            "No new version is ready."
        );
        let paths = updater.paths.clone().expect("paths");
        let mut state = updater.shared.lock();
        state.file.staged = Some(staged.clone());
        drop(state);
        assert!(
            forget_staged(&updater.shared, Some(&paths), &staged, "synthetic")
                .expect_err("save failed")
                .contains("cannot save")
        );
        unblock_saves();

        // At the start: the files go, so the copy left in `update.json` is dropped next.
        let mut later = Fake::new(temp.path());
        later.app_version = "0.3.2".to_owned();
        let later = Arc::new(later);
        let restored = Updater::unstarted_with_system(later.clone(), running(), &data);
        block_saves();
        recheck_restored(&restored.shared, &paths, later.as_ref());
        assert!(restored.shared.lock().file.staged.is_none());
        assert!(!data.join("update").join("Apassy.app").exists(), "removed");
        unblock_saves();
        assert!(
            UpdateFile::load(&file_path).staged.is_some(),
            "left on disk"
        );
        let next = Updater::unstarted_with_system(later, running(), &data);
        assert_eq!(next.view().phase, Phase::Idle);
        assert!(
            UpdateFile::load(&file_path).staged.is_none(),
            "dropped next"
        );
    }

    /// A checked image, kept because Apassy cannot replace itself, stays ready at the
    /// next check without a download, also with automatic install off, so the banner
    /// keeps "Open the disk image".
    #[test]
    fn a_checked_image_stays_ready_without_a_download() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let (updater, fake) = make_updater(&temp, unreplaceable(&temp));
        run(&updater, &fake, Request::Check);
        let Phase::Ready(staged) = updater.view().phase else {
            panic!("ready: {:?}", updater.view().phase);
        };
        assert_eq!(staged.kind, StagedKind::Image);
        assert_eq!(fake.downloads().len(), 1);
        for auto_install in [true, false] {
            updater.set_auto_install(auto_install);
            let phases = run(&updater, &fake, Request::Check);
            assert_eq!(kinds(&phases), ["checking", "ready"], "{auto_install}");
            assert_eq!(updater.view().phase, Phase::Ready(staged.clone()));
            assert_eq!(fake.downloads().len(), 1, "{auto_install}: no download");
        }
        let image = pipeline::staged_image(&temp.path().join("data").join("update"), "0.3.1");
        assert!(
            image.is_file(),
            "the image that \"Open the disk image\" opens"
        );
    }

    /// A forged team in the saved stage makes the next check download and check a new
    /// copy, which then installs with the running app's team.
    #[test]
    fn a_forged_staged_team_gets_a_fresh_download() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let data = temp.path().join("data");
        let file_path = staged_once(&temp);
        forge_team(&file_path, "ZZZZZ99999");
        let fresh = Arc::new(Fake::new(temp.path()));
        // Before the start check, so that the check itself meets the forged stage.
        let restored = Updater::unstarted_with_system(fresh.clone(), running(), &data);
        assert!(matches!(restored.view().phase, Phase::Ready(_)));
        let phases = run(&restored, &fresh, Request::Check);
        assert_eq!(
            kinds(&phases),
            ["checking", "downloading", "verifying", "ready"]
        );
        let Phase::Ready(staged) = restored.view().phase else {
            panic!("ready");
        };
        assert_eq!(staged.team, TEAM);
        assert!(restored.checked(&staged));
        assert_eq!(restored.install_job(true).expect("job").team, TEAM);
    }

    #[test]
    fn a_staged_version_is_newer_only_when_it_is_a_later_build() {
        let staged = |version: &str, commit: &str| Staged {
            version: version.to_owned(),
            build: commit[..7].to_owned(),
            commit: commit.to_owned(),
            kind: StagedKind::App,
            team: TEAM.to_owned(),
        };
        let build = BuildIdentity::from_parts("0.3.0", Some(COMMIT), Some("2026-10-01T00:00:00Z"));
        let other = super::manifest::tests::OTHER_COMMIT;
        assert!(staged_is_newer(&staged("0.3.1", COMMIT), &build));
        // Another build of the same version is not worth an install.
        assert!(!staged_is_newer(&staged("0.3.0", other), &build));
        assert!(!staged_is_newer(&staged("0.3.0", COMMIT), &build));
        assert!(!staged_is_newer(&staged("0.2.9", other), &build));
        let dev = BuildIdentity::from_parts("0.3.0", None, None);
        assert!(!staged_is_newer(&staged("0.3.0", other), &dev));
    }
}
