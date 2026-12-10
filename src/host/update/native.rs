//! The native shell runs revalidation and installer launch on its work queue.
use super::{Phase, Staged, StagedKind, Updater, install, pipeline};
use crate::host::{Host, Topic, Waker, companion::Listener, owner_prompt::OwnerPrompt};
use crate::owner::owner_store::ENDED_BY_QUIT;
use serde::Serialize;
use std::path::PathBuf;
#[cfg(feature = "insecure-test-kdf")]
use std::sync::Arc;
use std::sync::MutexGuard;
use std::time::{Duration, Instant};

const BUSY_MAX_AGE: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct Handoff {
    pub(super) reserved: bool,
    pub(super) started: bool,
    pub(super) manual_at_quit: Option<Staged>,
    quit_requested: bool,
    hidden: Option<String>,
    pub(super) show_install_report: bool,
    pub(super) hide_problem: bool,
    pub(super) problem: Option<String>,
}

impl Handoff {
    fn report_problem_after_lock(&mut self, reason: &str) {
        self.problem = Some(format!(
            "{}. Unlock the vault to continue, or select Restart Now to try again.",
            reason.trim_end_matches('.')
        ));
        self.hide_problem = false;
    }
}

#[derive(Clone, Copy)]
pub struct BusyReport {
    at: Instant,
    busy: bool,
}

impl BusyReport {
    pub fn new(busy: Option<bool>) -> Self {
        Self {
            at: Instant::now(),
            busy: busy.unwrap_or(true),
        }
    }

    fn blocks(self) -> bool {
        self.busy || self.at.elapsed() >= BUSY_MAX_AGE
    }
}

#[derive(Serialize)]
pub struct UpdateStatus {
    enabled: bool,
    version: String,
    build: Option<String>,
    build_date: Option<i64>,
    auto_check: bool,
    auto_install: bool,
    last_check: Option<u64>,
    last_result: Option<String>,
    last_install: Option<super::InstallReport>,
    show_install_report: bool,
    restart_problem: Option<String>,
    show_restart_problem: bool,
    #[serde(flatten)]
    phase: UpdatePhase,
    show_banner: bool,
    can_restart: bool,
    retry_download: bool,
    error: Option<String>,
    changelog_url: &'static str,
    download_url: &'static str,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum UpdatePhase {
    Disabled,
    Idle,
    Checking,
    Available {
        offered_version: String,
        blocked: Option<String>,
    },
    Downloading {
        offered_version: String,
        received: u64,
        total: u64,
    },
    Verifying {
        offered_version: String,
    },
    Ready {
        offered_version: String,
    },
    Image {
        offered_version: String,
    },
    Restarting,
    RequiresMacos {
        minimum_macos: String,
    },
    Error,
}

pub enum UpdateAction {
    Check,
    Download,
    Set {
        auto_check: Option<bool>,
        auto_install: Option<bool>,
    },
    Open,
    Later,
}

/// A copy of the updater's handles. Use it after releasing the Host mutex.
pub struct UpdateControls {
    updater: Updater,
    wake: Waker,
}

impl UpdateControls {
    pub fn apply(&self, action: UpdateAction) -> Result<(), String> {
        let updater = &self.updater;
        if !updater.running {
            return Err("Updates are available in the installed app.".to_owned());
        }
        match action {
            UpdateAction::Check | UpdateAction::Download => {
                let download = matches!(action, UpdateAction::Download);
                let mut state = updater.shared.lock();
                if state.working
                    || state.request.is_some()
                    || state.native.reserved
                    || state.native.started
                {
                    return Err("An update operation is active. Try again when it ends.".to_owned());
                }
                state.native.problem = None;
                state.native.hide_problem = false;
                state.phase = Phase::Checking;
                state.request = Some(if download {
                    super::Request::Download
                } else {
                    super::Request::Check
                });
                state.retry_download = download;
                drop(state);
                updater.shared.wake.notify_all();
            }
            UpdateAction::Set {
                auto_check,
                auto_install,
            } => {
                let paths = updater
                    .paths
                    .as_ref()
                    .ok_or("The updater is unavailable.")?;
                let mut state = updater.shared.lock();
                let mut settings = state.file.clone();
                if let Some(value) = auto_check {
                    settings.auto_check = value;
                }
                if let Some(value) = auto_install {
                    settings.auto_install = value;
                }
                settings.save(&paths.file).map_err(|error| {
                    format!("Apassy could not save the update settings ({error}).")
                })?;
                state.file = settings;
                drop(state);
                updater.shared.wake.notify_all();
            }
            UpdateAction::Open => {
                // Capture only a checked image. Open runs outside the Host mutex.
                let _reservation =
                    Reservation::acquire(updater, StagedKind::Image, self.wake.clone())?;
                updater.open_image()?;
            }
            UpdateAction::Later => {
                let mut state = updater.shared.lock();
                state.native.hidden = state.file.staged.as_ref().map(|stage| stage.commit.clone());
                state.native.show_install_report = false;
                state.native.hide_problem = true;
            }
        }
        (self.wake)(Topic::Updates);
        Ok(())
    }
}

impl Host {
    pub fn update_controls(&self) -> UpdateControls {
        UpdateControls {
            updater: self.updates.clone(),
            wake: self.waker.clone(),
        }
    }

    pub fn update_status(&self) -> UpdateStatus {
        let updater = &self.updates;
        let state = updater.shared.lock();
        let enabled = updater.running;
        let mut show_banner = false;
        let mut can_restart = false;
        let mut error = state.native.problem.clone();
        let phase = if !enabled {
            UpdatePhase::Disabled
        } else if state.native.quit_requested {
            UpdatePhase::Restarting
        } else if let Some(minimum) = state.minimum_macos.as_ref()
            && !matches!(
                &state.phase,
                Phase::Checking | Phase::Downloading { .. } | Phase::Verifying { .. }
            )
        {
            error = None;
            UpdatePhase::RequiresMacos {
                minimum_macos: minimum.trim_end_matches(".0").to_owned(),
            }
        } else {
            match &state.phase {
                Phase::Idle => UpdatePhase::Idle,
                Phase::Checking => UpdatePhase::Checking,
                Phase::Available { version, blocked } => UpdatePhase::Available {
                    offered_version: version.clone(),
                    blocked: blocked.clone(),
                },
                Phase::Downloading {
                    version,
                    received,
                    total,
                } => UpdatePhase::Downloading {
                    offered_version: version.clone(),
                    received: *received,
                    total: *total,
                },
                Phase::Verifying { version } => UpdatePhase::Verifying {
                    offered_version: version.clone(),
                },
                Phase::Ready(stage) => {
                    show_banner = state.native.hidden.as_ref() != Some(&stage.commit);
                    can_restart = stage.kind == StagedKind::App
                        && !state.native.reserved
                        && !state.native.started
                        && !state.working
                        && state.request.is_none();
                    if state.last_check_failed {
                        error.get_or_insert_with(|| {
                            state.file.last_result.clone().unwrap_or_default()
                        });
                    }
                    if let Some(attempt) = &state.file.auto_restart_attempt
                        && !super::restart_allowed(false, stage, Some(attempt))
                    {
                        error.get_or_insert_with(|| {
                            format!("The automatic install of Apassy {} did not finish. Select Restart Now to try again.", stage.version)
                        });
                    }
                    let offered_version = stage.version.clone();
                    match stage.kind {
                        StagedKind::App => UpdatePhase::Ready { offered_version },
                        StagedKind::Image => UpdatePhase::Image { offered_version },
                    }
                }
                Phase::Error(message) => {
                    error.get_or_insert_with(|| message.clone());
                    UpdatePhase::Error
                }
            }
        };
        UpdateStatus {
            enabled,
            version: updater.build.version.clone(),
            build: updater
                .build
                .build
                .as_ref()
                .map(|(commit, _)| commit[..7].to_owned()),
            build_date: updater.build.build.as_ref().map(|(_, date)| *date),
            auto_check: state.file.auto_check,
            auto_install: state.file.auto_install,
            last_check: state.file.last_check,
            last_result: state.file.last_result.clone(),
            last_install: state.file.last_install.clone(),
            show_install_report: enabled
                && !state.native.quit_requested
                && state.native.show_install_report,
            restart_problem: state.native.problem.clone(),
            show_restart_problem: state.native.problem.is_some()
                && !state.native.hide_problem
                && !state.native.quit_requested,
            phase,
            show_banner,
            can_restart,
            error,
            retry_download: state.retry_download && state.minimum_macos.is_none(),
            changelog_url: pipeline::CHANGELOG_URL,
            download_url: pipeline::DOWNLOAD_PAGE_URL,
        }
    }

    /// The common restart rule also considers the native owner prompt.
    pub fn update_can_restart(&self, prompt: &OwnerPrompt, busy: Option<BusyReport>) -> bool {
        let updater = &self.updates;
        {
            let state = updater.shared.lock();
            if state.native.problem.is_some()
                || state.native.started
                || state.minimum_macos.is_some()
                || state.working
                || state.request.is_some()
            {
                return false;
            }
        }
        let view = updater.view();
        let Phase::Ready(stage) = view.phase else {
            return false;
        };
        if !updater.running
            || stage.kind != StagedKind::App
            || updater.automatic_retry_message(&stage).is_some()
        {
            return false;
        }
        self.update_session_allows_restart(
            updater.automatic_install_ready(&stage),
            view.auto_install,
            prompt.busy() || busy.is_none_or(BusyReport::blocks),
        )
    }
}

/// Keep the background worker away from the staged files until this attempt ends.
struct Reservation {
    updater: Updater,
    stage: Staged,
    wake: Waker,
}

impl Reservation {
    fn acquire(updater: &Updater, kind: StagedKind, wake: Waker) -> Result<Self, String> {
        if !updater.running {
            return Err("Updates are available in the installed app.".to_owned());
        }
        let mut state = updater.shared.lock();
        if state.working || state.request.is_some() || state.native.reserved || state.native.started
        {
            return Err("An update operation is active. Try again when it ends.".to_owned());
        }
        if state.minimum_macos.is_some() {
            return Err("This update needs a newer version of macOS.".to_owned());
        }
        let Phase::Ready(stage) = &state.phase else {
            return Err("No update is ready.".to_owned());
        };
        if stage.kind != kind || state.file.staged.as_ref() != Some(stage) {
            return Err("No matching update is ready.".to_owned());
        }
        let stage = stage.clone();
        state.native.reserved = true;
        state.native.problem = None;
        state.native.hide_problem = false;
        Ok(Self {
            updater: updater.clone(),
            stage,
            wake,
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.updater.shared.lock().native.reserved = false;
        self.updater.shared.wake.notify_all();
        (self.wake)(Topic::Updates);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RestartMode {
    Manual,
    Automatic,
}

/// The same checked stage remains reserved between verification and the owner's
/// current busy report. A cancelled or expired handoff releases the reservation.
pub struct Restart {
    reservation: Reservation,
    job: install::Job,
    mode: RestartMode,
    epoch: Option<[u8; 32]>,
    path: Option<PathBuf>,
    wake: Waker,
}

impl Restart {
    pub fn prepare<'a, E: From<String>>(
        lock_host: impl Fn() -> Result<MutexGuard<'a, Host>, E>,
        mode: RestartMode,
        prompt: &OwnerPrompt,
        busy: Option<BusyReport>,
    ) -> Result<Self, E> {
        let (updater, wake, epoch, path) = {
            let host = lock_host()?;
            if mode == RestartMode::Automatic && !host.update_can_restart(prompt, busy) {
                return Err("Apassy is busy. The update can wait.".to_owned().into());
            }
            (
                host.updates.clone(),
                host.waker.clone(),
                host.session.epoch(),
                host.session.location().map(PathBuf::from),
            )
        };
        let reservation = Reservation::acquire(&updater, StagedKind::App, wake.clone())?;
        let job = updater.install_job(true).inspect_err(|error| {
            updater.shared.lock().native.problem = Some(error.clone());
        })?;
        Ok(Self {
            reservation,
            job,
            mode,
            epoch,
            path,
            wake,
        })
    }

    /// If AppKit closes admission after a manual request, preserve that request
    /// through the ordinary quit path. That path still revalidates the stage.
    pub fn finish_at_quit(self) {
        if self.mode == RestartMode::Manual {
            let updater = &self.reservation.updater;
            updater.shared.lock().native.manual_at_quit = Some(self.reservation.stage.clone());
            updater.stop();
        }
    }

    fn validate<E: From<String>>(
        &self,
        host: &Host,
        prompt: &OwnerPrompt,
        busy: Option<BusyReport>,
    ) -> Result<(), E> {
        if host.session.epoch() != self.epoch
            || host.session.location() != self.path.as_deref()
            || (self.mode == RestartMode::Automatic && !host.update_can_restart(prompt, busy))
        {
            return Err("Apassy is busy or the vault changed. The update can wait."
                .to_owned()
                .into());
        }
        Ok(())
    }

    pub fn commit<'a, E: From<String>>(
        self,
        lock_host: impl Fn() -> Result<MutexGuard<'a, Host>, E>,
        prompt: &OwnerPrompt,
        busy: impl Fn() -> Option<BusyReport>,
    ) -> Result<(), E> {
        self.stop_and_lock(&lock_host, prompt, &busy)?;
        let updater = &self.reservation.updater;
        if self.mode == RestartMode::Automatic {
            // Save the retry guard before the process starts, without Host held.
            updater
                .record_automatic_restart(&self.reservation.stage)
                .inspect_err(|error| {
                    updater
                        .shared
                        .lock()
                        .native
                        .report_problem_after_lock(error);
                })?;
        }

        // The worker stays paused while the installer waits for this process.
        // If this process is still alive when the installer exits, resume it.
        let wake = self.wake.clone();
        let shared = updater.shared.clone();
        let sys = updater.sys.clone();
        let Self {
            reservation, job, ..
        } = self;
        shared.lock().native.started = true;
        let callback_state = shared.clone();
        let callback_wake = wake.clone();
        let launched = sys.start_installer(
            &job,
            Some(Box::new(move || {
                {
                    let mut state = callback_state.lock();
                    state.native.quit_requested = false;
                    state.native.started = false;
                    state
                        .native
                        .report_problem_after_lock("Apassy could not quit.");
                }
                drop(reservation);
                callback_wake(Topic::Updates);
            })),
        );
        {
            let mut state = shared.lock();
            if let Err(ref error) = launched {
                state.native.started = false;
                state.native.report_problem_after_lock(error);
            } else {
                // The callback can already have run if the installer exited at once.
                state.native.quit_requested = state.native.started;
            }
        }
        wake(Topic::Updates);
        launched.map_err(E::from)
    }

    fn stop_and_lock<'a, E: From<String>>(
        &self,
        lock_host: &impl Fn() -> Result<MutexGuard<'a, Host>, E>,
        prompt: &OwnerPrompt,
        busy: &impl Fn() -> Option<BusyReport>,
    ) -> Result<(), E> {
        {
            let host = lock_host()?;
            self.validate(&host, prompt, busy())?;
        }
        // The manual restart can have unsynced vault changes. Do the sync on
        // this work queue before stopping the node and taking the vault key away.
        let (hook, sync, slot) = {
            let host = lock_host()?;
            let hook = host.sync.hook.clone();
            let sync = if self.epoch.is_some() {
                hook.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .sync
                    .clone()
            } else {
                None
            };
            (hook, sync, host.session.shared_vault())
        };
        // The hook keeps the vault id with its sync since S10-12.
        let synced = sync
            .as_ref()
            .map(|(_, sync)| sync.sync_shared(&slot, |vault| Some(vault.epoch()) == self.epoch));
        let node = {
            let mut host = lock_host()?;
            self.validate(&host, prompt, busy())?;
            // The node records the end of its sessions while the vault is still open, as a lock does.
            host.record_remote_sessions_before_lock();
            // Keep the backend out of the poller until stop and lock end.
            let node = host.node.node.take();
            host.stop_node();
            node
        };
        // The native life cycle stops the node in a task. Node::stop is serialized and does
        // nothing for a stopped node, so this call only waits for that stop, outside Host,
        // and the vault locks after the node.
        if let Some(node) = &node {
            node.stop();
        }

        let (locked, companion) = {
            let mut host = lock_host()?;
            host.node.node = node;
            self.validate(&host, prompt, busy())?;
            // Test the sequence on the native handoff, before taking the vault key away.
            #[cfg(feature = "insecure-test-kdf")]
            self.reservation
                .updater
                .sys
                .update_node_stopped(host.session.epoch().is_some());
            // The sync above ran outside Host. Do not call the same hook again
            // under Host during lock. Restore it for later owner operations.
            let target = {
                let mut shared = hook
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                shared.sync.take()
            };
            let companion = std::mem::take(&mut host.companion);
            let result = host.lock_ending_runs(ENDED_BY_QUIT);
            let mut shared = hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            shared.sync = target;
            if let Some(Ok(outcome)) = synced {
                shared.failure = None;
                shared.outcome = Some(outcome);
            }
            (result, companion)
        };
        if let Listener::Running { mut handle, .. } = companion {
            handle.stop();
        }
        #[cfg(feature = "insecure-test-kdf")]
        if locked.is_ok() {
            self.reservation.updater.sys.update_vault_locked();
        }
        locked.map_err(|error| error.message.into())
    }
}

#[cfg(feature = "insecure-test-kdf")]
pub(super) fn test_system(dir: &std::path::Path) -> Option<Arc<dyn super::UpdateSystem>> {
    TEST_SYSTEM.with_borrow_mut(|test| test.take_if(|(path, _)| path == dir).map(|(_, sys)| sys))
}

#[cfg(feature = "insecure-test-kdf")]
type TestSystem = (PathBuf, Arc<dyn super::UpdateSystem>);

#[cfg(feature = "insecure-test-kdf")]
thread_local! {
    static TEST_SYSTEM: std::cell::RefCell<Option<TestSystem>> = const { std::cell::RefCell::new(None) };
}

/// Only test builds can give one FFI constructor a synthetic updater system.
#[cfg(feature = "insecure-test-kdf")]
pub fn with_test_system<T>(
    dir: PathBuf,
    sys: Arc<dyn super::UpdateSystem>,
    start: impl FnOnce() -> T,
) -> T {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            TEST_SYSTEM.with_borrow_mut(|test| {
                let _ = test.take();
            });
        }
    }
    TEST_SYSTEM.with_borrow_mut(|test| {
        assert!(test.is_none());
        *test = Some((dir, sys));
    });
    let _clear = Clear;
    start()
}
