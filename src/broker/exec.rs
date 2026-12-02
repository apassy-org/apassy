//! Start one agent process with secrets in its environment (ADR 0006).
//!
//! The process gets a small base environment, the requested `PATH`, and the
//! bound secrets. There is no shell. Output is limited and masked. The masking
//! covers raw values and common JSON, HTML, and percent escapes. It cannot stop
//! a process that uses other encodings or sends a secret. When the main process ends,
//! the broker stops its process group, so no descendant keeps the secrets after the run. A descendant that
//! leaves the group is not stopped.
//!
//! A proxied run (ADR 0011) also gets the variables of its run proxy, and on macOS
//! it starts in a Seatbelt profile that lets it connect only to that proxy. On Linux
//! it starts in a bubblewrap sandbox whose network namespace leads only to that proxy
//! (`crate::isolation::linux`), when bubblewrap can run there. Where seccomp filters
//! do not work, it does not start ([`NoRule::refusal`]).

use std::borrow::Cow;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use std::os::unix::process::CommandExt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::proxy::{LinuxNet, NoRule, RunNetwork};

/// Output bytes kept for each stream. The rest is read and dropped.
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Execution rejects shorter values; the standalone masker uses token boundaries.
const MIN_MASK_BYTES: usize = 4;
const POLL: Duration = Duration::from_millis(50);
/// Time to collect output after the main process ends.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Environment variables copied from the broker process.
const BASE_ENV: [&str; 6] = ["HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG"];
const DEFAULT_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
/// The system Seatbelt front end. Apple marks it deprecated but ships it.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// One environment variable with a secret value. Debug is redacted.
/// The value is erased on drop.
pub struct SecretEnv {
    pub name: String,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for SecretEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretEnv({}=[redacted])", self.name)
    }
}

impl ZeroizeOnDrop for SecretEnv {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
}

/// The network of a proxied run (ADR 0011).
#[derive(Debug, Clone, Copy, Default)]
pub struct Network<'a> {
    /// Variables that point the process at the run proxy. They replace a secret
    /// variable with the same name.
    pub env: &'a [(String, String)],
    /// A Seatbelt profile for the process and its children (macOS).
    pub sandbox_profile: Option<&'a str>,
    /// The bubblewrap sandbox of the process and its children (Linux).
    pub linux: Option<&'a LinuxNet>,
    /// Why the run has no rule although it asked for one (Linux). A reason with a
    /// [`NoRule::refusal`] stops the run before its process starts.
    pub no_rule: Option<&'a NoRule>,
}

impl<'a> From<&'a RunNetwork> for Network<'a> {
    fn from(network: &'a RunNetwork) -> Self {
        Network {
            env: &network.env,
            sandbox_profile: network.sandbox_profile.as_deref(),
            linux: network.linux.as_ref(),
            no_rule: network.no_rule.as_ref(),
        }
    }
}

/// The text of a run that stopped because its Linux sandbox could not be built,
/// for the answer. `None` for every other start error.
pub fn sandbox_refusal(err: &io::Error) -> Option<String> {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<SandboxRefused>())
        .map(|refused| refused.0.clone())
}

/// A Linux sandbox that cannot be built. It holds paths, never a value.
#[derive(Debug)]
struct SandboxRefused(String);

impl std::fmt::Display for SandboxRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SandboxRefused {}

/// Run `command` in `cwd`. `command[0]` is the program. The caller validates the input.
pub fn run(
    command: &[String],
    cwd: &Path,
    path: Option<&str>,
    secrets: &[SecretEnv],
    timeout: Duration,
) -> io::Result<RunOutput> {
    run_with(
        command,
        cwd,
        path,
        secrets,
        &[],
        Network::default(),
        timeout,
    )
}

/// Run `command` with a network setup. `masks` are more values that the output
/// must not show, for example the real values behind placeholders.
/// Nonempty values shorter than four bytes are refused before spawning a process.
pub fn run_with(
    command: &[String],
    cwd: &Path,
    path: Option<&str>,
    secrets: &[SecretEnv],
    masks: &[SecretEnv],
    network: Network<'_>,
    timeout: Duration,
) -> io::Result<RunOutput> {
    run_with_spawn(
        command,
        cwd,
        path,
        secrets,
        masks,
        network,
        timeout,
        |cmd| cmd.spawn(),
    )
}

/// The broker supplies a session-fenced spawn, without its vault mutex held.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_spawn(
    command: &[String],
    cwd: &Path,
    path: Option<&str>,
    secrets: &[SecretEnv],
    masks: &[SecretEnv],
    network: Network<'_>,
    timeout: Duration,
    spawn: impl FnOnce(&mut Command) -> io::Result<std::process::Child>,
) -> io::Result<RunOutput> {
    run_with_codes_spawn(
        command,
        cwd,
        path,
        secrets,
        masks,
        &[],
        network,
        timeout,
        |cmd, prepare| {
            prepare(cmd)?;
            spawn(cmd)
        },
    )
}

/// Parse seeds earlier; the session-fenced caller invokes `prepare` only after
/// acquiring its delivery guard, immediately before spawn. Codes never enter argv.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_codes_spawn(
    command: &[String],
    cwd: &Path,
    path: Option<&str>,
    secrets: &[SecretEnv],
    masks: &[SecretEnv],
    codes: &[(String, crate::otp::Totp)],
    network: Network<'_>,
    timeout: Duration,
    spawn: impl FnOnce(
        &mut Command,
        &mut dyn FnMut(&mut Command) -> io::Result<()>,
    ) -> io::Result<Child>,
) -> io::Result<RunOutput> {
    if secrets
        .iter()
        .chain(masks)
        .any(|secret| !secret.value.is_empty() && secret.value.len() < MIN_MASK_BYTES)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "A secret is shorter than four bytes, so its output cannot be safely masked. The command was not started.",
        ));
    }
    let mut generated = Vec::new();
    let mut prepare = |cmd: &mut Command| -> io::Result<()> {
        if codes.is_empty() {
            return Ok(());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| io::Error::other("System clock is before the Unix epoch."))?;
        for (name, totp) in codes {
            let value = Zeroizing::new(totp.run_code_at(now.as_secs()).0);
            cmd.env(name, value.as_str());
            generated.push(SecretEnv {
                name: name.clone(),
                value,
            });
        }
        Ok(())
    };
    let mut raw = spawn_collect(command, cwd, path, secrets, network, timeout, |cmd| {
        spawn(cmd, &mut prepare)
    })?;
    let all: Vec<&SecretEnv> = secrets.iter().chain(masks).chain(&generated).collect();
    let masked_out = mask_output(&raw.stdout, &all, raw.stdout_cut);
    let masked_err = mask_output(&raw.stderr, &all, raw.stderr_cut);
    // The raw output can contain a secret. Only the masked text leaves.
    raw.stdout.zeroize();
    raw.stderr.zeroize();
    Ok(RunOutput {
        exit_code: raw.exit_code,
        stdout: masked_out,
        stderr: masked_err,
        truncated: raw.truncated,
        timed_out: raw.timed_out,
    })
}

/// The standard output of a capture run (ADR 0025 §6). It becomes a new credential, so
/// Debug never shows it and it is erased on drop. The standard error is read and erased:
/// it never leaves the broker.
pub struct Captured {
    pub exit_code: Option<i32>,
    /// At most [`MAX_OUTPUT_BYTES`]; `truncated` says that there was more.
    pub stdout: Zeroizing<Vec<u8>>,
    pub truncated: bool,
    pub timed_out: bool,
}

impl std::fmt::Debug for Captured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captured")
            .field("exit_code", &self.exit_code)
            .field("stdout", &"[redacted]")
            .field("truncated", &self.truncated)
            .field("timed_out", &self.timed_out)
            .finish()
    }
}

impl ZeroizeOnDrop for Captured {}

/// Capture mode (ADR 0025 §6): run `command` in `cwd` with the base environment and
/// `path` and without a secret, as [`run`] does, and keep the standard output as it
/// came. The caller validates the command. The output is a secret from now on. `arg0`:
/// the name that the program sees as `argv[0]` (else its path).
pub fn capture(
    command: &[String],
    arg0: Option<&std::ffi::OsStr>,
    cwd: &Path,
    path: Option<&str>,
    timeout: Duration,
) -> io::Result<Captured> {
    let mut raw = spawn_collect(
        command,
        cwd,
        path,
        &[],
        Network::default(),
        timeout,
        |cmd| {
            if let Some(arg0) = arg0 {
                std::os::unix::process::CommandExt::arg0(cmd, arg0);
            }
            // A program copy that was just written (`agent_items::stage_program`) can be
            // busy for a moment on Linux while another thread of the broker starts a
            // process: try again a few times.
            let busy = Some(rustix::io::Errno::TXTBSY.raw_os_error());
            let mut tries = 0;
            loop {
                match cmd.spawn() {
                    Err(error) if error.raw_os_error() == busy && tries < 5 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    spawned => return spawned,
                }
            }
        },
    )?;
    raw.stderr.zeroize();
    Ok(Captured {
        exit_code: raw.exit_code,
        stdout: Zeroizing::new(std::mem::take(&mut raw.stdout)),
        truncated: raw.stdout_cut,
        timed_out: raw.timed_out,
    })
}

/// The output of a process as it came. The caller masks or keeps it. Erased on drop.
struct Raw {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// The standard output was longer than [`MAX_OUTPUT_BYTES`].
    stdout_cut: bool,
    /// The standard error was longer than [`MAX_OUTPUT_BYTES`].
    stderr_cut: bool,
    /// A stream was longer than [`MAX_OUTPUT_BYTES`].
    truncated: bool,
    timed_out: bool,
}

impl Drop for Raw {
    fn drop(&mut self) {
        self.stdout.zeroize();
        self.stderr.zeroize();
    }
}

fn spawn_collect(
    command: &[String],
    cwd: &Path,
    path: Option<&str>,
    secrets: &[SecretEnv],
    network: Network<'_>,
    timeout: Duration,
    spawn: impl FnOnce(&mut Command) -> io::Result<std::process::Child>,
) -> io::Result<Raw> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty command"))?;
    let path = path.filter(|p| !p.is_empty()).unwrap_or(DEFAULT_PATH);
    let base_env = || {
        BASE_ENV
            .iter()
            .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(*name), value)))
            .chain([(OsString::from("PATH"), OsString::from(path))])
    };
    // A run that needs the rule and must not start without it (Linux without seccomp
    // filters) stops here, before any process starts.
    if let Some(refusal) = network.no_rule.and_then(NoRule::refusal) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            SandboxRefused(refusal),
        ));
    }
    let mut cmd = match (network.linux, network.sandbox_profile) {
        // Linux: `bwrap … -- program args` with the base environment; the sandbox
        // drops the session variables and sets its own `TMPDIR`. The secrets and the
        // proxy variables follow below, so their values never pass through the
        // sandbox plan. SECURITY: this thread starts bubblewrap and waits for it
        // below, so `--die-with-parent` holds for the whole run.
        (Some(linux), _) => linux
            .command(program, args, cwd, path, base_env().collect())
            .map_err(|err| io::Error::new(err.kind(), SandboxRefused(err.to_string())))?,
        (None, Some(profile)) => {
            // sandbox-exec would read a program name that starts with `-` as an option.
            if program.starts_with('-') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "program name starts with -",
                ));
            }
            let mut cmd = Command::new(SANDBOX_EXEC);
            cmd.arg("-p").arg(profile).arg(program);
            cmd.args(args).env_clear().envs(base_env());
            cmd
        }
        (None, None) => {
            let mut cmd = Command::new(program);
            cmd.args(args).env_clear().envs(base_env());
            cmd
        }
    };
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // A new process group lets the broker stop the child and its children.
        // In a Linux sandbox, stopping the group stops bubblewrap, and then the
        // kernel stops every process of the sandbox (`--die-with-parent`, PID 1).
        .process_group(0);
    for secret in secrets {
        cmd.env(&secret.name, secret.value.as_str());
    }
    for (name, value) in network.env {
        cmd.env(name, value);
    }
    let spawned = spawn(&mut cmd);
    // The command keeps a copy of each value. The standard library cannot erase
    // it, so free it now and not at the end of the run.
    drop(cmd);
    let mut child = spawned?;
    let stdout = spawn_reader(child.stdout.take());
    let stderr = spawn_reader(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            stop_group(&mut child);
            break child.wait().ok();
        }
        thread::sleep(POLL);
    };

    let (out, out_cut) = collect(&stdout, &mut child);
    let (err, err_cut) = collect(&stderr, &mut child);
    // The run ends with the main process. A descendant that stays in the group
    // keeps the secrets in its environment, and a same-user process can read that
    // environment (key-memory review K12, F11). So stop the group.
    stop_group(&mut child);
    Ok(Raw {
        exit_code: status.and_then(|status| status.code()),
        stdout: out,
        stderr: err,
        stdout_cut: out_cut,
        stderr_cut: err_cut,
        truncated: out_cut || err_cut,
        timed_out,
    })
}

type Collected = (Vec<u8>, bool);

fn spawn_reader<R: Read + Send + 'static>(pipe: Option<R>) -> mpsc::Receiver<Collected> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        // Full size at the start, so the buffer does not move and leave copies.
        let mut kept = Vec::with_capacity(MAX_OUTPUT_BYTES);
        let mut cut = false;
        if let Some(mut pipe) = pipe {
            let mut buf = [0u8; 8192];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        let room = MAX_OUTPUT_BYTES.saturating_sub(kept.len());
                        if read > room {
                            cut = true;
                        }
                        kept.extend_from_slice(&buf[..read.min(room)]);
                    }
                }
            }
            buf.zeroize();
        }
        // The run can end before this send. Then nobody reads the output.
        if let Err(mpsc::SendError((mut unread, _))) = tx.send((kept, cut)) {
            unread.zeroize();
        }
    });
    rx
}

/// Wait a short time for a stream. A child that keeps the pipe open is stopped.
fn collect(rx: &mpsc::Receiver<Collected>, child: &mut Child) -> Collected {
    if let Ok(result) = rx.recv_timeout(DRAIN_TIMEOUT) {
        return result;
    }
    stop_group(child);
    rx.recv_timeout(DRAIN_TIMEOUT).unwrap_or((Vec::new(), true))
}

/// Stop the process group. The `kill` program avoids unsafe code in this crate.
fn stop_group(child: &mut Child) {
    let group = format!("-{}", child.id());
    let _ = Command::new("/bin/kill")
        .args(["-KILL", "--", &group])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

/// Mask raw output. A lossy UTF-8 copy can contain a secret, so it is erased.
fn mask_output(raw: &[u8], secrets: &[&SecretEnv], truncated: bool) -> String {
    match String::from_utf8_lossy(raw) {
        Cow::Borrowed(text) => mask_all(text, secrets, truncated),
        Cow::Owned(mut text) => {
            let masked = mask_all(&text, secrets, truncated);
            text.zeroize();
            masked
        }
    }
}

/// Replace secrets with `[apassy:NAME]`, preferring the longest match at each position.
/// Short secrets require token boundaries. Replacement labels are never scanned.
pub fn mask(text: &str, secrets: &[SecretEnv]) -> String {
    let all: Vec<&SecretEnv> = secrets.iter().collect();
    mask_all(text, &all, false)
}

fn mask_all(text: &str, secrets: &[&SecretEnv], truncated: bool) -> String {
    use super::proxy::echo::{Pattern, Step};
    let ordered: Vec<_> = secrets
        .iter()
        .copied()
        .filter(|secret| !secret.value.is_empty())
        .map(|secret| {
            let pattern =
                Pattern::escaped(secret.value.as_bytes(), &vec![b'x'; secret.value.len()]);
            (secret, pattern)
        })
        .collect();
    let mut out = String::new();
    let mut pos = 0;
    let word = |c: char| c.is_alphanumeric() || c == '_';
    while pos < text.len() {
        let matched = ordered
            .iter()
            .rev()
            .filter_map(|(secret, pattern)| {
                let value = secret.value.as_str();
                let rest = &text[pos..];
                let len = if truncated && value.starts_with(rest) {
                    rest.len()
                } else if let Some(pattern) = pattern {
                    match pattern.match_at(text.as_bytes(), pos, !truncated) {
                        Step::Full(len) => len,
                        Step::Partial if truncated => rest.len(),
                        _ => return None,
                    }
                } else if rest.starts_with(value) {
                    value.len()
                } else {
                    return None;
                };
                // Keep the original short-secret token rule, even for longer encodings.
                let clipped = truncated && len == rest.len();
                (clipped
                    || value.len() >= MIN_MASK_BYTES
                    || (!text[..pos].chars().next_back().is_some_and(word)
                        && !text[pos + len..].chars().next().is_some_and(word)))
                .then_some((*secret, len))
            })
            .max_by_key(|(_, len)| *len);
        if let Some((secret, len)) = matched {
            out.push_str(&format!("[apassy:{}]", secret.name));
            pos += len;
        } else {
            let c = text[pos..].chars().next().expect("character boundary");
            out.push(c);
            pos += c.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn output_masks_encoded_echoes_and_clipped_escapes() {
        for (value, echo) in [
            ("synthetic+secret/ending=", "synthetic%2Bsecret%2Fending%3D"),
            ("synthetic+secret/ending=", "synthetic%2bsecret%2fending%3d"),
            (
                "synthetic<&>\"'/secret&",
                "synthetic&lt;&amp;&gt;&quot;&#39;&#x2F;secret&amp;",
            ),
            (
                "synthetic\"\\é€😀\n\u{1}",
                r#"synthetic\"\\\u00e9\u20ac\ud83d\ude00\n\u0001"#,
            ),
        ] {
            let secrets = [secret("TOKEN", value)];
            assert_eq!(
                mask(&format!("value={echo}"), &secrets),
                "value=[apassy:TOKEN]"
            );
            for split in 1..=echo.len() {
                if echo.is_char_boundary(split) {
                    assert_eq!(
                        mask_output(&echo.as_bytes()[..split], &[&secrets[0]], true),
                        "[apassy:TOKEN]",
                        "{echo}, {split}"
                    );
                }
            }
        }
        assert_eq!(
            mask("prefix%2fsuffix / %2F", &[secret("TOKEN", "/")]),
            "prefix%2fsuffix [apassy:TOKEN] [apassy:TOKEN]"
        );
        assert_eq!(
            mask(
                "token&amp;",
                &[secret("SHORT", "token"), secret("LONG", "token&")]
            ),
            "[apassy:LONG]"
        );
        assert_eq!(
            mask(
                "duplicate",
                &[secret("FIRST", "duplicate"), secret("SECOND", "duplicate")]
            ),
            "[apassy:FIRST]"
        );
    }

    #[test]
    fn output_masks_an_encoded_echo_split_between_process_writes() {
        let cwd = tempfile::tempdir().unwrap();
        let out = run_with(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "printf 'synthetic%%2Bsecret'; sleep 0.1; printf '%%2Fending%%3D'".into(),
            ],
            cwd.path(),
            None,
            &[],
            &[secret("TOKEN", "synthetic+secret/ending=")],
            Network::default(),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(out.stdout, "[apassy:TOKEN]");
        assert_eq!(out.exit_code, Some(0));
    }

    #[test]
    fn auto_lock_between_secret_preparation_and_spawn_refuses_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = crate::vault::Vault::create(
            &dir.path().join("test.apassy"),
            "synthetic review passphrase",
        )
        .unwrap();
        vault.unlock("synthetic review passphrase").unwrap();
        let epoch = vault.epoch();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(vault)));
        let marker = dir.path().join("received-secret");
        let command = vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' \"$TOKEN\" > \"$1\"".into(),
            "sh".into(),
            marker.to_str().unwrap().into(),
        ];
        let result = run_with_spawn(
            &command,
            dir.path(),
            None,
            &[secret("TOKEN", "FAKE-review-secret")],
            &[],
            Network::default(),
            Duration::from_secs(2),
            |cmd| {
                // Pause at the actual delivery seam, after Command contains the
                // prepared environment. Model a lock winning the vault mutex.
                shared.lock().unwrap().as_mut().unwrap().lock().unwrap();
                crate::broker::run::spawn_in_session(&shared, epoch, cmd, &mut |_| Ok(()))
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(!marker.exists());
    }

    /// Linux without seccomp filters: a run that needs the network rule is refused
    /// before its process starts, with the cause and the fix. A run that has no rule
    /// for another reason starts without it, as before.
    #[test]
    fn a_run_without_seccomp_filters_is_refused_before_it_starts() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let command = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "touch \"$1\"".to_owned(),
            "sh".to_owned(),
            marker.to_str().unwrap().to_owned(),
        ];
        let run = |no_rule: &NoRule| {
            let network = Network {
                no_rule: Some(no_rule),
                ..Network::default()
            };
            run_with(
                &command,
                dir.path(),
                None,
                &[],
                &[],
                network,
                Duration::from_secs(5),
            )
        };
        let seccomp = NoRule {
            reason: "seccomp_missing",
            detail: "bwrap: prctl(PR_SET_SECCOMP): Invalid argument".to_owned(),
            fix: "Use a Linux kernel with seccomp filters.",
        };
        let err = run(&seccomp).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(sandbox_refusal(&err), seccomp.refusal());
        assert!(!marker.exists(), "the process must never start");
        let bwrap = NoRule {
            reason: "bwrap_missing",
            detail: "bubblewrap is not installed".to_owned(),
            fix: "Install bubblewrap.",
        };
        assert_eq!(run(&bwrap).unwrap().exit_code, Some(0));
        assert!(
            marker.exists(),
            "a run without the rule for another reason starts"
        );
    }

    #[test]
    fn review_short_secret_runs_are_refused_before_any_process_side_effect() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let command = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf 'prefix%ssuffix' \"$TOKEN\"; printf '%s' \"$TOKEN\" >&2; touch \"$1\""
                .to_owned(),
            "sh".to_owned(),
            marker.to_str().unwrap().to_owned(),
        ];
        for value in ["a", "ab", "abc", "é", "€"] {
            let result = run(
                &command,
                dir.path(),
                None,
                &[secret("TOKEN", value)],
                Duration::from_secs(5),
            );
            assert!(result.is_err(), "short value was passed to a process");
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert!(!marker.exists(), "the process must never start");
        }
        // Real proxy values in the additional mask list need the same protection.
        let result = run_with(
            &command,
            dir.path(),
            None,
            &[secret("TOKEN", "placeholder")],
            &[secret("REAL", "ab")],
            Network::default(),
            Duration::from_secs(5),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert!(!marker.exists());
    }

    #[test]
    fn review_short_masking_preserves_words_and_masks_delimited_values() {
        for value in ["a", "ab", "abc", "é", "€", "!"] {
            for (left, right) in [("", ""), ("\"", "\""), ("key=", "\n"), ("[", "]")] {
                assert_eq!(
                    mask(&format!("{left}{value}{right}"), &[secret("TOKEN", value)]),
                    format!("{left}[apassy:TOKEN]{right}")
                );
            }
            // The explicitly documented trade-off: embedded short values remain.
            let word = format!("prefix{value}suffix");
            assert_eq!(mask(&word, &[secret("TOKEN", value)]), word);
        }
        assert_eq!(
            mask("a cat has a name", &[secret("TOKEN", "a")]),
            "[apassy:TOKEN] cat has [apassy:TOKEN] name"
        );
        // Replacements must not be rescanned, even when another secret occurs in them.
        assert_eq!(
            mask(
                "long-secret abc",
                &[
                    secret("LONG", "long-secret"),
                    secret("SHORT", "abc"),
                    secret("LABEL", "apassy")
                ]
            ),
            "[apassy:LONG] [apassy:SHORT]"
        );
    }

    #[test]
    fn audit_short_secrets_are_masked_at_token_boundaries() {
        for value in ["x", "xy", "xyz"] {
            let input = format!("value={value} \"{value}\" prefix{value}suffix");
            assert_eq!(
                mask(&input, &[secret("TOKEN", value)]),
                format!("value=[apassy:TOKEN] \"[apassy:TOKEN]\" prefix{value}suffix")
            );
        }
    }

    use super::*;

    fn secret(name: &str, value: &str) -> SecretEnv {
        SecretEnv {
            name: name.to_owned(),
            value: Zeroizing::new(value.to_owned()),
        }
    }

    fn requires_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn secret_env_value_is_zeroize_on_drop() {
        // Compile-time check. Safe Rust cannot read freed memory to prove the erase.
        requires_zeroize_on_drop::<SecretEnv>();
        requires_zeroize_on_drop::<Zeroizing<String>>();
    }

    #[test]
    fn process_sees_secret_and_output_is_masked() {
        let secrets = [secret("DEMO_TOKEN", "FAKE-value-123")];
        let command = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf 'len=%s\\n' \"${#DEMO_TOKEN}\"; echo \"$DEMO_TOKEN\"; echo \"$DEMO_TOKEN\" >&2; echo \"path=$PATH\"".to_owned(),
        ];
        let out = run(
            &command,
            Path::new("/tmp"),
            Some("/usr/bin:/bin"),
            &secrets,
            Duration::from_secs(10),
        )
        .expect("run");
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.contains("len=14"), "{out:?}");
        assert!(out.stdout.contains("[apassy:DEMO_TOKEN]"));
        assert!(out.stderr.contains("[apassy:DEMO_TOKEN]"));
        assert!(!out.stdout.contains("FAKE-value-123"));
        assert!(!out.stderr.contains("FAKE-value-123"));
        assert!(out.stdout.contains("path=/usr/bin:/bin"));
    }

    #[test]
    fn timeout_stops_the_process_group() {
        let command = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "sleep 30 & sleep 30".to_owned(),
        ];
        let started = Instant::now();
        let out = run(
            &command,
            Path::new("/tmp"),
            None,
            &[],
            Duration::from_millis(300),
        )
        .expect("run");
        assert!(out.timed_out);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    fn process_exists(pid: &str) -> bool {
        Command::new("/bin/kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .expect("kill -0")
            .success()
    }

    #[test]
    fn run_stops_descendants_that_outlive_the_main_process() {
        // The background process has the secret in its environment and closes its
        // output, so the output drain does not wait for it.
        let secrets = [secret("DEMO_TOKEN", "FAKE-background-value")];
        let command = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "sleep 30 >/dev/null 2>&1 & echo $!".to_owned(),
        ];
        let started = Instant::now();
        let out = run(
            &command,
            Path::new("/tmp"),
            None,
            &secrets,
            Duration::from_secs(10),
        )
        .expect("run");
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.timed_out);
        let pid = out.stdout.trim().to_owned();
        assert!(pid.parse::<u32>().is_ok(), "{out:?}");
        // launchd reaps the stopped process a short time after the kill.
        let deadline = Instant::now() + Duration::from_secs(5);
        while process_exists(&pid) {
            assert!(
                Instant::now() < deadline,
                "process {pid} with the secret still runs after the run ended"
            );
            thread::sleep(POLL);
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn environment_has_only_base_names_path_and_bound_secrets() {
        // Control: cargo test gives this process variables that the child must not get.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let secrets = [secret("DEMO_TOKEN", "FAKE-env-value-77")];
        let out = run(
            &["/usr/bin/env".to_owned()],
            Path::new("/tmp"),
            Some("/usr/bin:/bin"),
            &secrets,
            Duration::from_secs(10),
        )
        .expect("run");
        assert_eq!(out.exit_code, Some(0));
        let names: Vec<&str> = out
            .stdout
            .lines()
            .filter_map(|line| line.split_once('=').map(|(name, _)| name))
            .collect();
        assert!(names.contains(&"PATH") && names.contains(&"DEMO_TOKEN"));
        for name in names {
            assert!(
                BASE_ENV.contains(&name) || name == "PATH" || name == "DEMO_TOKEN",
                "unexpected variable {name}"
            );
        }
        assert!(out.stdout.contains("DEMO_TOKEN=[apassy:DEMO_TOKEN]"));
    }

    /// ADR 0025 §6: capture mode keeps the standard output as it came, drops the
    /// standard error, gets no secret, and Debug shows no output.
    #[test]
    fn capture_keeps_stdout_only_and_hides_it_in_debug() {
        let command = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf 'FAKE-captured-4410\\n'; echo FAKE-stderr-4410 >&2; echo \"n=${DEMO_TOKEN:-none}\"".to_owned(),
        ];
        let out = capture(
            &command,
            None,
            Path::new("/tmp"),
            None,
            Duration::from_secs(10),
        )
        .expect("capture");
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.truncated && !out.timed_out);
        assert_eq!(&out.stdout[..], b"FAKE-captured-4410\nn=none\n");
        assert!(!format!("{out:?}").contains("FAKE-captured"));
        let big = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "head -c 70000 /dev/zero | tr '\\0' 'a'".to_owned(),
        ];
        let out =
            capture(&big, None, Path::new("/tmp"), None, Duration::from_secs(10)).expect("big");
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn mask_prefers_longer_values_and_masks_short_tokens() {
        let secrets = [
            secret("A", "abcd"),
            secret("B", "abcdef"),
            secret("C", "xy"),
        ];
        assert_eq!(
            mask("abcdef abcd xy", &secrets),
            "[apassy:B] [apassy:A] [apassy:C]"
        );
    }
    #[test]
    fn six_digit_masks_preserve_unrelated_numbers_and_redact_embedded_matches() {
        let masks = [super::SecretEnv {
            name: "OTP".into(),
            value: zeroize::Zeroizing::new("123456".into()),
        }];
        assert_eq!(
            super::mask(
                "count=42 port=5432 code=123456 total=91234567 other=654321",
                &masks
            ),
            "count=42 port=5432 code=[apassy:OTP] total=9[apassy:OTP]7 other=654321"
        );
    }

    #[test]
    fn generated_codes_reach_only_spawn_environment_and_masked_output() {
        let otp = crate::otp::Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let command = vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' \"$OTP\"; printf '%s' \"$OTP\" >&2".into(),
        ];
        let out = super::run_with_codes_spawn(
            &command,
            std::path::Path::new("/tmp"),
            None,
            &[],
            &[],
            &[("OTP".into(), otp)],
            super::Network::default(),
            std::time::Duration::from_secs(5),
            |cmd, prepare| {
                assert!(cmd.get_envs().all(|(name, _)| name != "OTP"));
                prepare(cmd)?;
                let code = cmd
                    .get_envs()
                    .find(|(n, _)| *n == "OTP")
                    .unwrap()
                    .1
                    .unwrap()
                    .to_str()
                    .unwrap();
                assert_eq!(code.len(), 6);
                assert!(code.chars().all(|c| c.is_ascii_digit()));
                assert!(!format!("{cmd:?}").contains("GEZDGNBV"));
                cmd.spawn()
            },
        )
        .unwrap();
        assert_eq!(out.stdout, "[apassy:OTP]");
        assert_eq!(out.stderr, "[apassy:OTP]");
    }
    #[test]
    fn revoked_session_refuses_before_generating_a_code() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            crate::vault::Vault::create(&dir.path().join("synthetic.db"), "synthetic-code-fence")
                .unwrap();
        vault.unlock("synthetic-code-fence").unwrap();
        let epoch = vault.epoch();
        let shared = std::sync::Arc::new(std::sync::Mutex::new(Some(vault)));
        let prepared = std::cell::Cell::new(false);
        let otp = crate::otp::Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let result = super::run_with_codes_spawn(
            &["true".into()],
            dir.path(),
            None,
            &[],
            &[],
            &[("OTP".into(), otp)],
            super::Network::default(),
            std::time::Duration::from_secs(5),
            |cmd, prepare| {
                shared.lock().unwrap().as_mut().unwrap().lock().unwrap();
                crate::broker::run::spawn_in_session(&shared, epoch, cmd, &mut |cmd| {
                    prepared.set(true);
                    prepare(cmd)
                })
            },
        );
        assert!(result.is_err());
        assert!(
            !prepared.get(),
            "no code may be generated outside the live delivery guard"
        );
    }

    #[test]
    fn generated_code_prefixes_at_both_output_limits_are_masked() {
        let otp = crate::otp::Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let out_pad = MAX_OUTPUT_BYTES - 2;
        let err_pad = MAX_OUTPUT_BYTES - 5;
        let script = format!(
            "printf '%{out_pad}s' '' | tr ' ' x; printf '%s' \"$OTP\"; printf '%{err_pad}s' '' | tr ' ' x >&2; printf '%s' \"$OTP\" >&2"
        );
        let out = run_with_codes_spawn(
            &["/bin/sh".into(), "-c".into(), script],
            Path::new("/tmp"),
            None,
            &[],
            &[],
            &[("OTP".into(), otp)],
            Network::default(),
            Duration::from_secs(5),
            |cmd, prepare| {
                prepare(cmd)?;
                cmd.spawn()
            },
        )
        .unwrap();
        assert!(out.truncated);
        assert_eq!(out.stdout, format!("{}[apassy:OTP]", "x".repeat(out_pad)));
        assert_eq!(out.stderr, format!("{}[apassy:OTP]", "x".repeat(err_pad)));
        let masks = [SecretEnv {
            name: "OTP".into(),
            value: Zeroizing::new("123456".into()),
        }];
        assert_eq!(
            mask("untruncated count=12345", &masks),
            "untruncated count=12345"
        );
    }
}
