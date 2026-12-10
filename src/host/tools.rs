//! Command-line tools and native integration setup.

#[cfg(any(feature = "desktop", target_os = "macos"))]
use std::path::Path;

#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) const TOOLS: [&str; 4] = ["apassy", "apassy-mcp", "apassy-hook", "apassy-sandbox"];

#[cfg(any(
    target_os = "macos",
    all(feature = "desktop", any(test, not(target_os = "linux")))
))]
pub(crate) fn links_installed(source: &Path, destination: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    TOOLS.iter().all(|name| {
        let target = source.join(name);
        std::fs::read_link(destination.join(name)).ok().as_deref() == Some(target.as_path())
            && std::fs::metadata(&target).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
    })
}

#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) fn install_in(source: &Path, destination: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    // Validate the entire set before making any links.
    for name in TOOLS {
        let target = source.join(name);
        if !target.is_file() {
            return Err(format!(
                concat!(
                    "The app package is missing {}. Reinstall the complete ",
                    crate::app_package!(),
                    " package."
                ),
                name
            ));
        }
        let metadata = std::fs::metadata(&target)
            .map_err(|e| format!("Cannot check {}: {e}", target.display()))?;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!(
                concat!(
                    "The app tool {} is not executable. Reinstall the complete ",
                    crate::app_package!(),
                    " package."
                ),
                name
            ));
        }
        let link = destination.join(name);
        match std::fs::symlink_metadata(&link) {
            Ok(_) if std::fs::read_link(&link).ok().as_deref() == Some(target.as_path()) => {}
            Ok(_) => {
                return Err(format!(
                    "{} already exists. No commands were replaced. Move that file or choose another installation folder.",
                    link.display()
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot check {}: {e}", link.display())),
        }
    }
    std::fs::create_dir_all(destination)
        .map_err(|e| format!("Cannot create {}: {e}", destination.display()))?;
    let mut created = Vec::new();
    for name in TOOLS {
        let target = source.join(name);
        let link = destination.join(name);
        if std::fs::read_link(&link).ok().as_deref() == Some(target.as_path()) {
            continue;
        }
        if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
            for path in created {
                let _ = std::fs::remove_file(path);
            }
            return Err(format!(
                "Cannot install {}: {e}. No existing commands were replaced.",
                link.display()
            ));
        }
        created.push(link);
    }
    Ok(())
}

pub(crate) mod autofill {
    #![cfg_attr(not(target_os = "macos"), allow(dead_code))]
    use std::path::{Path, PathBuf};

    /// The bundle identifier of the extension.
    pub(crate) const PROVIDER_ID: &str = "com.wydrox.apassy.autofill";
    /// System Settings › General › AutoFill & Passwords. Its extension
    /// (`com.apple.Passwords-Settings.extension`) allows the URL scheme on macOS 27.2.
    pub(crate) const PANE_URL: &str =
        "x-apple.systempreferences:com.apple.Passwords-Settings.extension";
    /// Where the extension is in the app bundle.
    const APPEX: &str = "Contents/PlugIns/ApassyAutoFill.appex";

    /// What macOS does with the provider of this app.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Provider {
        /// macOS offers Apassy in its sheets.
        On,
        /// Registered, but the owner did not turn it on (or turned it off).
        Off,
        /// `pluginkit` did not say, or another copy of Apassy wins.
        Unknown,
        /// This app has no provider (a source build, or a build without its profiles).
        Absent,
    }

    #[cfg(feature = "desktop")]
    impl Provider {
        pub(crate) fn label(self) -> &'static str {
            match self {
                Self::On => "On",
                Self::Off => "Off",
                Self::Unknown | Self::Absent => "Unknown",
            }
        }
    }

    /// The election of the copy of the extension in `bundle`, from the output of
    /// `pluginkit -m -A -D -vvv -i com.wydrox.apassy.autofill`: one line per copy that starts
    /// with `+` (use), `-` (ignore), `!` (use, for a debugger), `=` (another copy wins), `?`,
    /// or nothing, before `com.wydrox.apassy.autofill(version)`, then its `Path = …`.
    pub(crate) fn parse(output: &str, bundle: &Path) -> Provider {
        let ours = bundle.join(APPEX);
        let mut tag = None;
        for line in output.lines() {
            let header = line
                .trim_start_matches(['+', '-', '!', '=', '?'])
                .trim_start();
            if let Some(rest) = header.strip_prefix(PROVIDER_ID)
                && (rest.is_empty() || rest.starts_with('('))
            {
                tag = line.chars().next();
                continue;
            }
            if let Some(path) = line.trim_start().strip_prefix("Path = ")
                && let Some(tag) = tag.take()
                && Path::new(path.trim_end()) == ours
            {
                return match tag {
                    '+' | '!' => Provider::On,
                    '-' | ' ' => Provider::Off,
                    _ => Provider::Unknown,
                };
            }
        }
        Provider::Unknown
    }

    /// The app bundle of the running program, if it has the extension.
    fn bundle() -> Option<PathBuf> {
        let contents =
            crate::browser::install::bundle_contents(&crate::browser::install::program_dir()?)?;
        let bundle = contents.parent()?.to_path_buf();
        bundle.join(APPEX).is_dir().then_some(bundle)
    }

    /// Read the state with `pluginkit`, for at most a few seconds.
    #[cfg(target_os = "macos")]
    pub(crate) fn read() -> Provider {
        let Some(bundle) = bundle() else {
            return Provider::Absent;
        };
        let mut command = std::process::Command::new("/usr/bin/pluginkit");
        command.args(["-m", "-A", "-D", "-v", "-v", "-v", "-i", PROVIDER_ID]);
        command_output(command, std::time::Duration::from_secs(5))
            .map_or(Provider::Unknown, |output| {
                parse(&String::from_utf8_lossy(&output), &bundle)
            })
    }

    #[cfg(target_os = "macos")]
    fn command_output(
        mut command: std::process::Command,
        limit: std::time::Duration,
    ) -> Option<Vec<u8>> {
        use rustix::fs::{OFlags, fcntl_setfl};
        use std::io::{ErrorKind, Read};
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        let mut child = command
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take().expect("piped output");
        let deadline = Instant::now() + limit;
        const MAX_OUTPUT: usize = 256 * 1024;
        if fcntl_setfl(&stdout, OFlags::NONBLOCK).is_ok() {
            let mut output = Vec::new();
            let mut chunk = [0; 4096];
            // `Some(true)`: more data, `Some(false)`: nothing now, `None`: stop.
            let mut read = |output: &mut Vec<u8>| match stdout.read(&mut chunk) {
                Ok(size) if size > 0 && output.len() + size <= MAX_OUTPUT => {
                    output.extend_from_slice(&chunk[..size]);
                    Some(true)
                }
                Ok(0) => Some(false),
                Err(err) if err.kind() == ErrorKind::WouldBlock => Some(false),
                _ => None,
            };
            while Instant::now() < deadline {
                match read(&mut output) {
                    Some(true) => continue,
                    Some(false) => {}
                    None => break,
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        // Data can arrive between the last read and the exit: read
                        // what is left in the pipe.
                        loop {
                            match read(&mut output) {
                                Some(true) => {}
                                Some(false) => return status.success().then_some(output),
                                None => return None,
                            }
                        }
                    }
                    Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        None
    }

    #[cfg(all(test, target_os = "macos"))]
    #[test]
    fn autofill_probe_reads_output_that_ends_with_the_process() {
        use std::process::Command;
        use std::time::Duration;

        // The output arrives at once before the exit, so the poll that sees the exit
        // must still read it.
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "/bin/sleep 0.1; i=0; while [ $i -lt 400 ]; do echo line-$i; i=$((i+1)); done",
        ]);
        let output = command_output(command, Duration::from_secs(5)).expect("output");
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.lines().count(), 400);
        assert_eq!(text.lines().last(), Some("line-399"));
    }

    #[cfg(all(test, target_os = "macos"))]
    #[test]
    fn autofill_probe_has_a_deadline() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        let mut command = Command::new("/bin/sleep");
        command.arg("20");
        let started = Instant::now();
        assert!(command_output(command, Duration::from_millis(50)).is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(all(not(target_os = "macos"), feature = "desktop"))]
    pub(crate) fn read() -> Provider {
        Provider::Absent
    }
}

#[cfg(target_os = "macos")]
pub use mac::ToolsDesk;

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use crate::broker::approvals::{OwnerAction, OwnerAuthError};
    use crate::browser::{install, trust::InstanceIdentity};
    use crate::host::owner_prompt::{OwnerPrompt, PromptContext, authorize_prompted};
    use crate::host::{Host, Topic};
    use crate::native::{AuthCancel, NativeHelper};
    use crate::owner::model::{ModelError, ModelResult};
    use serde_json::{Value, json};
    use std::fs;
    use std::io::{self, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const SOURCE_BUILD: &str = "Open the installed Apassy app to connect a browser. The app must include the browser helper.";
    const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
    const CLI_IDLE: Duration = Duration::from_secs(30 * 60);
    const CLI_MAX: Duration = Duration::from_secs(12 * 60 * 60);

    pub struct ToolsDesk {
        home: Option<PathBuf>,
        temporary_home: bool,
        device_settings: bool,
        program: Option<PathBuf>,
        prompt: Arc<OwnerPrompt>,
        mutation: Mutex<()>,
        /// The Chromium manifest of an older Apassy, removed once per run.
        old_chromium: Mutex<Option<Option<install::OldChromium>>>,
    }

    impl ToolsDesk {
        pub fn new(host: &Host, home: Option<&Path>, prompt: Arc<OwnerPrompt>) -> Self {
            let program = install::program_dir();
            let device_settings = home.is_none()
                && !crate::broker::model_server::isolated_data_dir(&host.vault_list.data_dir)
                && install::Install::current().is_some_and(|app| app.is_installed_app());
            let home_path = if device_settings {
                install::home()
            } else {
                home.filter(|home| {
                    let real = install::home();
                    real.as_deref() != Some(*home)
                        && fs::canonicalize(home).ok().is_some_and(|path| {
                            real.and_then(|real| fs::canonicalize(real).ok()).as_ref()
                                != Some(&path)
                        })
                })
                .map(Path::to_path_buf)
            };
            Self {
                home: home_path,
                temporary_home: home.is_some(),
                device_settings,
                program,
                prompt,
                mutation: Mutex::new(()),
                old_chromium: Mutex::new(None),
            }
        }

        fn browser_host(&self) -> Option<PathBuf> {
            let app = install::Install::at(self.program.as_deref()?)?;
            let host = app.host();
            ((app.is_installed_app() || self.temporary_home)
                && fs::symlink_metadata(&host).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                }))
            .then_some(host)
        }

        /// macOS: an older Apassy also connected Chromium. Its manifest goes, once per
        /// run, as in egui. `Some` when Apassy found one.
        fn retire_old_chromium(&self, host: Option<&Path>) -> Option<install::OldChromium> {
            let home = self.home.as_deref()?;
            // Only an app bundle cleans up after an older Apassy, as in egui.
            host?;
            let mut checked = self
                .old_chromium
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            checked
                .get_or_insert_with(|| install::retire_chromium_manifest(home))
                .clone()
        }

        pub fn snapshot(&self) -> Value {
            let host = self.browser_host();
            let old_chromium = self.retire_old_chromium(host.as_deref());
            let destination = self.home.as_ref().map(|home| home.join(".local/bin"));
            let links = self.program.as_deref().zip(destination.as_deref());
            let installed = links.is_some_and(|(source, dest)| links_installed(source, dest));
            let conflict =
                links.and_then(|(source, dest)| link_conflict(source, dest).ok().flatten());
            let profiles = self.device_settings.then(crate::browser::trust::profiles);
            let profiles_unavailable = matches!(profiles, Some(Err(_)));
            let profiles = profiles
                .and_then(std::result::Result::ok)
                .unwrap_or_default()
                .iter()
                .map(instance)
                .collect::<Vec<_>>();
            let browsers = install::BROWSERS
                .iter()
                .map(|browser| {
                    let (state, path) =
                        self.home.as_deref().map_or(("unavailable", None), |home| {
                            browser_state(home, browser, host.as_deref())
                        });
                    json!({"id": browser.id, "name": browser.name, "state": state, "path": path})
                })
                .collect::<Vec<_>>();
            json!({
                "cli": {
                    "installed": installed, "path": destination,
                    "can_install": links.is_some() && !installed && conflict.is_none(),
                    "conflict": conflict,
                },
                "browser_setup": if host.is_none() { Some(SOURCE_BUILD) }
                    else if self.home.is_none() { Some("Browser setup is unavailable in this session.") }
                    else { None },
                "browsers": browsers, "store_url": install::STORE_URL,
                "can_open_store": self.device_settings,
                "old_chromium": old_chromium.map(|old| json!({
                    "text": install::CHROMIUM_UNSUPPORTED,
                    "path": old.path,
                    "error": old.error,
                })),
                "profiles": profiles, "profiles_unavailable": profiles_unavailable,
            })
        }

        pub fn activity(&self, host: &Host) -> Value {
            let epoch = host.session.epoch();
            let now = Instant::now();
            let sessions = host
                .cli
                .sessions
                .iter()
                .filter(|session| {
                    Some(session.epoch) == epoch
                        && now.saturating_duration_since(session.used) < CLI_IDLE
                        && now.saturating_duration_since(session.opened) < CLI_MAX
                })
                .count();
            json!({
                "cli_sessions": sessions,
                "cli_problem": host.cli.problem,
                "last_request_seconds": host.browser.last_seen.map(|seen| seen.elapsed().as_secs()),
                "browser_problem": host.browser.problem,
                "untrusted": self.device_settings.then_some(host.browser.unsafe_instance.as_ref())
                    .flatten().filter(|identity| identity.valid()).map(instance),
                "can_trust": self.device_settings && epoch.is_some(),
            })
        }

        pub fn autofill(&self) -> Value {
            let provider = if self.device_settings {
                autofill::read()
            } else {
                autofill::Provider::Absent
            };
            let state = match provider {
                autofill::Provider::On => "on",
                autofill::Provider::Off => "off",
                autofill::Provider::Unknown => "unknown",
                autofill::Provider::Absent => "absent",
            };
            json!({"state": state, "settings_url": autofill::PANE_URL})
        }

        fn begin_change(&self) -> ModelResult<std::sync::MutexGuard<'_, ()>> {
            self.mutation
                .try_lock()
                .map_err(|_| error("busy", "A Tools change is active."))
        }

        pub fn install_links(&self) -> ModelResult<()> {
            let _change = self.begin_change()?;
            let home = self.home.as_ref().ok_or_else(no_home)?;
            let source = self.program.as_deref().ok_or_else(|| {
                error("unavailable", "Apassy cannot find the command-line tools.")
            })?;
            let dest = home.join(".local/bin");
            if let Some(path) = link_conflict(source, &dest).map_err(io_error)? {
                return Err(conflict(&path));
            }
            install_in(source, &dest).map_err(|reason| error("io", reason))
        }

        pub fn end_sessions(&self, host: &mut Host) {
            host.cli.sessions.clear();
            host.cli.issued = None;
            (host.waker)(Topic::Tools);
        }

        /// Connect, then open the store page in that browser for "Add to Chrome", as egui
        /// does. Only the installed app in the real home opens a browser. `true`: the
        /// page opened.
        pub fn browser_connect(&self, id: &str) -> ModelResult<bool> {
            self.browser_change(id, true)?;
            Ok(self.open_store(id).is_ok())
        }

        /// Open the store page of the extension in the browser `id`.
        pub fn open_store(&self, id: &str) -> ModelResult<()> {
            let browser =
                install::find(id).ok_or_else(|| error("invalid_input", "Select a browser."))?;
            if !self.device_settings {
                return Err(error(
                    "unavailable",
                    format!(
                        "Open {} in {} and click Add to Chrome.",
                        install::STORE_URL,
                        browser.name
                    ),
                ));
            }
            install::open_store_page(browser).map_err(|_| {
                error(
                    "unavailable",
                    format!(
                        "{} did not open. Open {} in it.",
                        browser.name,
                        install::STORE_URL
                    ),
                )
            })
        }

        pub fn browser_change(&self, id: &str, connect: bool) -> ModelResult<()> {
            let browser =
                install::find(id).ok_or_else(|| error("invalid_input", "Select a browser."))?;
            let _change = self.begin_change()?;
            let host = self
                .browser_host()
                .ok_or_else(|| error("unavailable", SOURCE_BUILD))?;
            let home = self.home.as_deref().ok_or_else(no_home)?;
            let path = install::manifest_path(home, browser);
            let (state, _) = browser_state(home, browser, Some(&host));
            match (connect, state) {
                (true, "connected") | (false, "missing" | "not_connected") => Ok(()),
                (_, "conflict") => Err(conflict(&path)),
                (true, "missing") => Err(error(
                    "unavailable",
                    "Open the browser once before you connect it.",
                )),
                (true, _) => {
                    let folder = path.parent().expect("manifest directory");
                    fs::create_dir_all(folder).map_err(io_error)?;
                    let mut file = tempfile::NamedTempFile::new_in(folder).map_err(io_error)?;
                    file.write_all(install::manifest(&host).as_bytes())
                        .map_err(io_error)?;
                    file.as_file().sync_all().map_err(io_error)?;
                    file.persist_noclobber(&path).map_err(|failure| {
                        if failure.error.kind() == io::ErrorKind::AlreadyExists {
                            conflict(&path)
                        } else {
                            io_error(failure.error)
                        }
                    })?;
                    Ok(())
                }
                (false, "connected") => install::disconnect(home, browser)
                    .map(|_| ())
                    .map_err(io_error),
                _ => Err(error("unavailable", "Browser setup is unavailable.")),
            }
        }

        pub fn remove(&self, identity: &InstanceIdentity) -> ModelResult<()> {
            let _change = self.begin_change()?;
            if !self.device_settings || !identity.valid() {
                return Err(trust_unavailable());
            }
            crate::browser::trust::remove(identity).map_err(|_| trust_unavailable())
        }

        pub fn trust(&self, host: &Mutex<Host>, identity: InstanceIdentity) -> ModelResult<()> {
            let _change = self.begin_change()?;
            if !self.device_settings || !identity.valid() {
                return Err(trust_unavailable());
            }
            let (gate, epoch, slot, helper) = {
                let host = host.lock().map_err(|_| trust_unavailable())?;
                if host.browser.unsafe_instance.as_ref() != Some(&identity) {
                    return Err(changed());
                }
                let epoch = host
                    .session
                    .epoch()
                    .ok_or_else(|| error("vault_locked", "Unlock the vault first."))?;
                let helper = host.helper.clone().ok_or_else(trust_unavailable)?;
                (
                    host.owner_gate(),
                    epoch,
                    host.session.shared_vault(),
                    helper,
                )
            };
            let profiles = helper
                .browser_trust_read()
                .map_err(|_| trust_unavailable())?;
            if profiles.contains(&identity) {
                return Ok(());
            }
            if self.prompt.busy() {
                return Err(error("busy", "An owner check is active."));
            }
            let action = OwnerAction::BrowserDebugging {
                identity: identity.clone(),
                scope: None,
                binding: None,
            };
            let limit = self.prompt.deadline();
            let deadline = Instant::now() + limit;
            let current = || {
                let host = host.lock().map_err(|_| trust_unavailable())?;
                if Instant::now() >= deadline
                    || host.session.epoch() != Some(epoch)
                    || host.browser.unsafe_instance.as_ref() != Some(&identity)
                {
                    return Err(changed());
                }
                Ok(())
            };
            current()?;
            let context = Arc::new(PromptContext {
                attempt: 0,
                subject: "settings",
                question: None,
                item: None,
                deadline: limit,
                still_shown: Box::new(move || {
                    Instant::now() < deadline
                        && slot.lock().is_ok_and(|slot| {
                            slot.as_ref()
                                .is_some_and(|vault| !vault.is_locked() && vault.epoch() == epoch)
                        })
                }),
            });
            let proof = authorize_prompted(
                &self.prompt,
                &gate,
                &action,
                context,
                false,
                &AuthCancel::default(),
                || Ok(()),
            )
            .map_err(|failure| match failure {
                OwnerAuthError::Cancelled => error("cancelled", "The owner check stopped."),
                _ => error("owner_check_failed", "The owner check failed."),
            })?;
            let mut profiles = helper
                .browser_trust_read()
                .map_err(|_| trust_unavailable())?;
            current()?;
            proof.check(&action, &epoch).map_err(|_| changed())?;
            if profiles.contains(&identity) {
                return Ok(());
            }
            profiles.push(identity);
            write_trust(&helper, &profiles)
        }
    }

    fn write_trust(helper: &NativeHelper, profiles: &[InstanceIdentity]) -> ModelResult<()> {
        helper
            .browser_trust_write(profiles)
            .map_err(|_| trust_unavailable())
    }

    fn instance(identity: &InstanceIdentity) -> Value {
        json!({"identity": identity, "description": identity.description()})
    }

    fn link_conflict(source: &Path, destination: &Path) -> io::Result<Option<PathBuf>> {
        for name in TOOLS {
            let path = destination.join(name);
            match fs::symlink_metadata(&path) {
                Ok(_)
                    if fs::read_link(&path).ok().as_deref()
                        == Some(source.join(name).as_path()) => {}
                Ok(_) => return Ok(Some(path)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    fn browser_state(
        home: &Path,
        browser: &install::Browser,
        host: Option<&Path>,
    ) -> (&'static str, Option<PathBuf>) {
        let path = install::manifest_path(home, browser);
        let state = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() <= MAX_MANIFEST_BYTES => {
                if let Some(host) = host
                    && matches!(
                        install::state(home, browser, host),
                        install::State::Connected
                    )
                    && read_manifest(&path) == serde_json::from_str(&install::manifest(host)).ok()
                {
                    "connected"
                } else {
                    "conflict"
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match install::state(home, browser, host.unwrap_or(Path::new(""))) {
                    install::State::Missing => "missing",
                    install::State::NotConnected => "not_connected",
                    _ => "conflict",
                }
            }
            _ => "conflict",
        };
        (state, (state == "conflict").then_some(path))
    }

    fn read_manifest(path: &Path) -> Option<Value> {
        serde_json::from_slice(&fs::read(path).ok()?).ok()
    }

    fn conflict(path: &Path) -> ModelError {
        error(
            "conflict",
            format!("A file already exists at {}.", path.display()),
        )
    }

    fn no_home() -> ModelError {
        error(
            "unavailable",
            "Apassy cannot use a home folder in this session.",
        )
    }

    fn trust_unavailable() -> ModelError {
        error(
            "unavailable",
            "Apassy cannot use the protected browser settings.",
        )
    }

    fn changed() -> ModelError {
        error("changed", "The browser or vault changed. Try again.")
    }

    fn io_error(failure: io::Error) -> ModelError {
        error("io", format!("Apassy could not change the file. {failure}"))
    }

    fn error(code: &'static str, message: impl Into<String>) -> ModelError {
        ModelError {
            code,
            message: message.into(),
        }
    }
}
