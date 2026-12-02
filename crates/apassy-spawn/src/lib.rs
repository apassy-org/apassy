//! Start a macOS helper program suspended, so that its parent can check the running
//! code before the program runs one instruction.
//!
//! The Apassy app checks each native helper before it sends a request byte
//! (`src/native/child_trust.rs`). A check after a normal start is too late: the first
//! image could fork before the check, the fork keeps the pipes, and the first image then
//! `exec`s the genuine helper, which passes the check. This crate removes that window:
//!
//! - [`Process::spawn`] calls `posix_spawn` with `POSIX_SPAWN_START_SUSPENDED`. The
//!   kernel loads and maps the image, attaches its code signature, and stops the process
//!   before its first user instruction (dyld included). `POSIX_SPAWN_CLOEXEC_DEFAULT`
//!   closes every descriptor in the child except the three that the file actions make:
//!   stdin and stdout pipes, and stderr on `/dev/null`. All signals start at their
//!   default action, with an empty mask. The caller gives the full environment; argv is
//!   the program path alone.
//! - Right after the start, the crate watches the process with a kqueue
//!   (`EVFILT_PROC`: exec, fork, signal, exit) and saves its audit token, whose pid
//!   version changes at each `exec`. Between the return of `posix_spawn` and the watch,
//!   another process of the same user could resume the child (`SIGCONT`): the first image
//!   would fork a holder of the pipes and `exec` the genuine helper, started suspended
//!   again (`POSIX_SPAWN_SETEXEC`), before the watch exists. The watch then sees nothing
//!   and the token already names the genuine image. What closes that window does not
//!   depend on time: `exec` carries the kernel's counters of the task over to the new
//!   image, and a process cannot fork or `exec` without system calls and user time. So
//!   [`Process::check_pristine`] refuses a process with any system call (BSD or Mach),
//!   any user time, any child process, or a trace. The test
//!   `a_resume_before_the_watch_is_refused` in `src/tests.rs` runs this attack in that
//!   exact window (a test hook between `posix_spawn` and the watch) and shows that the
//!   watch and the audit token miss it and these counters catch it.
//! - [`Process::check_pristine`] proves that no instruction of the process ran since the
//!   start: the process is still stopped and not traced, the kqueue saw no event, the
//!   audit token is the same, it has no child, and the kernel counted no system call
//!   and no user time for it.
//! - [`Process::cdhash`] reads the kernel's code directory hash of the image, for that
//!   audit token only.
//! - [`Process::resume`] sends `SIGCONT`. Only after this can the program run.
//!
//! The pipes are close-on-exec from their creation (`pipe2` with `O_CLOEXEC`, macOS 27
//! and later), so a child that another thread of this process starts at the same moment
//! cannot inherit them. macOS before 27 has no atomic call for this (no `pipe2`, no
//! `SOCK_CLOEXEC`): there the crate sets the flag right after `pipe`, and a program that
//! another thread starts in that window, by `fork` and `exec` or by `posix_spawn`
//! without `POSIX_SPAWN_CLOEXEC_DEFAULT`, inherits the pipe ends. See
//! [`atomic_close_on_exec`].
//!
//! A [`Process`] is never reaped behind the caller's back: only [`Process::wait`],
//! [`Process::try_wait`], [`Process::kill_and_reap`] and the drop reap it, so its pid
//! names it while the caller holds it. [`Process::kill_and_reap`] and the drop wait a
//! bounded time: a process that does not end in that time (for example one that
//! another tracer holds stopped) stays unreaped, and the call returns.
//!
//! Every `unsafe` block has a `SAFETY` note. The crate is empty on other systems.

#![cfg(target_os = "macos")]

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;
#[cfg(test)]
mod tests;

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, ExitStatus};
use std::time::{Duration, Instant};

/// Length of a code directory hash (`CS_CDHASH_LEN`).
pub const CDHASH_LEN: usize = 20;

/// `CS_OPS_CDHASH` and `CS_OPS_BLOB` of `<sys/codesign.h>` (xnu): stable values that
/// `codesign`, `taskinfo` and the Security framework use. The SDK has no header for them.
const CS_OPS_CDHASH: u32 = 5;
const CS_OPS_BLOB: u32 = 10;
/// `TASK_AUDIT_TOKEN` of `<mach/task_info.h>`, and its size in `natural_t` words.
const TASK_AUDIT_TOKEN: libc::task_flavor_t = 15;
const AUDIT_TOKEN_WORDS: libc::mach_msg_type_number_t = 8;
/// The largest code signature that [`own_signature`] accepts.
const MAX_SIGNATURE: usize = 64 << 20;
/// `PROC_FLAG_TRACED` of `<sys/proc_info.h>`, which the libc crate does not declare.
const PROC_FLAG_TRACED: u32 = 2;

/// `audit_token_t`: eight words, the pid in word 5 and the pid version in word 7.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct AuditToken([u32; 8]);

// libSystem functions that the libc crate does not declare.
unsafe extern "C" {
    fn csops(
        pid: libc::pid_t,
        ops: u32,
        useraddr: *mut libc::c_void,
        usersize: libc::size_t,
    ) -> libc::c_int;
    fn csops_audittoken(
        pid: libc::pid_t,
        ops: u32,
        useraddr: *mut libc::c_void,
        usersize: libc::size_t,
        token: *const AuditToken,
    ) -> libc::c_int;
    fn task_name_for_pid(
        target: libc::mach_port_t,
        pid: libc::pid_t,
        name: *mut libc::mach_port_t,
    ) -> libc::kern_return_t;
    fn mach_task_self() -> libc::mach_port_t;
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

/// One helper process. See the crate documentation.
pub struct Process {
    pid: libc::pid_t,
    /// The audit token right after the start.
    token: AuditToken,
    /// The kqueue that watches the process until the resume.
    watch: Option<OwnedFd>,
    suspended: bool,
    /// Set when the process is reaped. Its pid may then name another process.
    status: Option<ExitStatus>,
    /// The write end of the helper's stdin.
    pub stdin: Option<ChildStdin>,
    /// The read end of the helper's stdout.
    pub stdout: Option<ChildStdout>,
}

impl std::fmt::Debug for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Process")
            .field("pid", &self.pid)
            .field("suspended", &self.suspended)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Process {
    /// Start `program` suspended with exactly the environment `env`. argv is the
    /// program path alone; stdin and stdout are new pipes, stderr is `/dev/null`, and
    /// the child gets no other descriptor. The process runs no instruction until
    /// [`Process::resume`].
    pub fn spawn(program: &Path, env: &[(OsString, OsString)]) -> io::Result<Self> {
        let path = c_string(program.as_os_str())?;
        let mut entries = Vec::with_capacity(env.len());
        for (name, value) in env {
            let name = name.as_bytes();
            if name.is_empty() || name.contains(&b'=') {
                return Err(invalid("an environment name is empty or has '='"));
            }
            let mut entry = name.to_vec();
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            entries
                .push(CString::new(entry).map_err(|_| invalid("a NUL byte in the environment"))?);
        }
        let argv = [path.as_ptr(), std::ptr::null()];
        let mut envp: Vec<*const libc::c_char> = entries.iter().map(|e| e.as_ptr()).collect();
        envp.push(std::ptr::null());
        let null = c_string(OsStr::new("/dev/null"))?;

        let (child_stdin, parent_stdin) = pipe()?;
        let (parent_stdout, child_stdout) = pipe()?;
        let attributes = Attributes::new()?;
        let actions = FileActions::new()?;
        actions.dup2(child_stdin.as_raw_fd(), 0)?;
        actions.dup2(child_stdout.as_raw_fd(), 1)?;
        actions.open(2, &null, libc::O_WRONLY)?;
        // The watch exists before the start, so only `kevent` runs between the start
        // and the watch.
        let watch = kqueue()?;

        let mut pid: libc::pid_t = 0;
        // SAFETY: every pointer is valid for the call: `pid` is a local, the path, argv
        // and envp are NUL-terminated strings in NULL-terminated arrays that live until
        // the end of this function, and the file actions and attributes are initialized.
        let error = unsafe {
            libc::posix_spawn(
                &mut pid,
                path.as_ptr(),
                actions.as_ptr(),
                attributes.as_ptr(),
                argv.as_ptr().cast::<*mut libc::c_char>(),
                envp.as_ptr().cast::<*mut libc::c_char>(),
            )
        };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        let mut process = Self {
            pid,
            token: AuditToken([0; 8]),
            watch: None,
            suspended: true,
            status: None,
            stdin: None,
            stdout: None,
        };
        // From here on, the drop of `process` kills and reaps the child on each error.
        #[cfg(test)]
        tests::hook::before_watch(pid);
        watch_process(&watch, pid)?;
        process.watch = Some(watch);
        process.token = audit_token(pid)?;
        drop(child_stdin);
        drop(child_stdout);
        process.stdin = Some(ChildStdin::from(parent_stdin));
        process.stdout = Some(ChildStdout::from(parent_stdout));
        Ok(process)
    }

    /// The process ID. While this value holds the process, the ID names it.
    pub fn id(&self) -> u32 {
        self.pid.unsigned_abs()
    }

    /// The audit token of the process right after its start, as 32 bytes for
    /// `kSecGuestAttributeAudit`. A later `exec` makes it stale.
    pub fn audit_token(&self) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        for (chunk, word) in bytes.chunks_exact_mut(4).zip(self.token.0) {
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        bytes
    }

    /// True until [`Process::resume`].
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Proves that the process has run no instruction since its start: see the crate
    /// documentation. An `Err` names the first failed test.
    pub fn check_pristine(&self) -> Result<(), String> {
        if !self.suspended || self.status.is_some() {
            return Err("the helper is not a suspended, unreaped process".to_owned());
        }
        let watch = self
            .watch
            .as_ref()
            .ok_or("the helper has no process watch")?;
        if let Some(events) =
            pending_events(watch).map_err(|err| format!("cannot read the process watch: {err}"))?
        {
            return Err(format!(
                "the helper ran before its check (process events {events:#x})"
            ));
        }
        let token = audit_token(self.pid)
            .map_err(|err| format!("cannot read the audit token of the helper: {err}"))?;
        if token != self.token {
            return Err("the helper changed its program before its check".to_owned());
        }
        // `exec` carries these counters over to the new image, so they also cover the
        // time between `posix_spawn` and the watch (`src/tests.rs` shows it).
        let task = task_info(self.pid)
            .map_err(|err| format!("cannot read the task of the helper: {err}"))?;
        if task.pti_syscalls_unix != 0 || task.pti_syscalls_mach != 0 {
            return Err(format!(
                "the helper ran before its check ({} BSD and {} Mach system calls)",
                task.pti_syscalls_unix, task.pti_syscalls_mach
            ));
        }
        if task.pti_total_user != 0 {
            return Err(format!(
                "the helper ran before its check ({} ns of user time)",
                task.pti_total_user
            ));
        }
        let children = child_count(self.pid)
            .map_err(|err| format!("cannot list the children of the helper: {err}"))?;
        if children != 0 {
            return Err(format!(
                "the helper ran before its check ({children} child processes)"
            ));
        }
        let info = bsd_info(self.pid)
            .map_err(|err| format!("cannot read the state of the helper: {err}"))?;
        if info.pbi_status != libc::SSTOP {
            return Err(format!(
                "the helper is not stopped (state {})",
                info.pbi_status
            ));
        }
        if info.pbi_flags & PROC_FLAG_TRACED != 0 {
            return Err("the helper is traced".to_owned());
        }
        // SAFETY: `getpid` has no preconditions.
        let me = unsafe { libc::getpid() };
        if i64::from(info.pbi_ppid) != i64::from(me) {
            return Err("the helper is not a child of this process".to_owned());
        }
        Ok(())
    }

    /// The kernel's code directory hash of the image that the process runs, for the
    /// audit token of the start only: after an `exec` the call fails.
    pub fn cdhash(&self) -> io::Result<[u8; CDHASH_LEN]> {
        if self.status.is_some() {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        let mut hash = [0_u8; CDHASH_LEN];
        // SAFETY: `hash` is writable for `CDHASH_LEN` bytes and `self.token` is a valid
        // audit token for the whole call.
        let result = unsafe {
            csops_audittoken(
                self.pid,
                CS_OPS_CDHASH,
                hash.as_mut_ptr().cast(),
                CDHASH_LEN,
                &self.token,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(hash)
    }

    /// The kernel's copy of the code signature of the image, for the audit token of the
    /// start only.
    pub fn signature(&self) -> io::Result<Vec<u8>> {
        if self.status.is_some() {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        signature(self.pid, Some(&self.token))
    }

    /// Let the process run: `SIGCONT`. Call it only after the checks passed.
    pub fn resume(&mut self) -> io::Result<()> {
        if !self.suspended || self.status.is_some() {
            return Err(invalid("the helper is not a suspended, unreaped process"));
        }
        self.signal(libc::SIGCONT)?;
        self.suspended = false;
        self.watch = None;
        Ok(())
    }

    /// Kill the process (`SIGKILL`, which also ends a stopped process). Does nothing
    /// after the process is reaped. The kill of a child that this process traces waits
    /// for its stop and its exit, at most five seconds each.
    pub fn kill(&mut self) -> io::Result<()> {
        self.kill_by(None)
    }

    /// [`Process::kill`] whose waits end at `cap` at the latest.
    fn kill_by(&mut self, cap: Option<Instant>) -> io::Result<()> {
        if self.status.is_some() {
            return Ok(());
        }
        // A child stopped after `PT_TRACE_ME` does not finish a queued `SIGKILL`
        // until its tracer lets it run. Kill that trace stop through ptrace instead;
        // otherwise `waitpid` reports the stop and a drop would wait forever.
        if bsd_info(self.pid).is_ok_and(|info| {
            info.pbi_status == libc::SSTOP && info.pbi_flags & PROC_FLAG_TRACED != 0
        }) {
            // A ptrace request applies only after the tracer has consumed the stop.
            // The attack can reach its exec stop before our process watch exists, so
            // consume that non-terminal status first. macOS can briefly answer
            // `ECHILD` while it transfers the trace stop to the parent; keep waiting
            // for the actual event instead of returning from `Drop` without reaping.
            if self.consume_trace_stop(cap)?.is_some() {
                return Ok(());
            }
            // SAFETY: this process is the tracee's parent and tracer, `self.pid` is an
            // unreaped child, and `PT_KILL` ignores the address and data arguments.
            if unsafe { libc::ptrace(libc::PT_KILL, self.pid, std::ptr::null_mut(), 0) } == 0 {
                return self.reap_traced_exit(cap);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return self.reap_traced_exit(cap);
            }
            return Err(err);
        }
        match self.signal(libc::SIGKILL) {
            Err(err) if err.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            other => other,
        }
    }

    /// Wait for and consume the trace stop that makes `PT_KILL` legal. Returns an
    /// exit status if the process ended before the stop became waitable.
    fn consume_trace_stop(&mut self, cap: Option<Instant>) -> io::Result<Option<ExitStatus>> {
        let deadline = phase_deadline(cap);
        loop {
            let mut raw = 0;
            // SAFETY: `raw` is a valid place for the status; `self.pid` is the
            // tracee created by this process.
            let result =
                unsafe { libc::waitpid(self.pid, &mut raw, libc::WNOHANG | libc::WUNTRACED) };
            if result == self.pid {
                if libc::WIFSTOPPED(raw) {
                    return Ok(None);
                }
                if !libc::WIFCONTINUED(raw) {
                    let status = ExitStatus::from_raw(raw);
                    self.status = Some(status);
                    self.suspended = false;
                    self.watch = None;
                    return Ok(Some(status));
                }
            } else if result == -1 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted
                    && err.raw_os_error() != Some(libc::ECHILD)
                {
                    return Err(err);
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the traced helper stop did not become waitable",
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Drain the tracee's wait statuses after `PT_KILL`. macOS can briefly answer
    /// `ECHILD` before it posts the terminal status, and can expose that status once to
    /// the tracer and once to the parent. The process is reaped only after a terminal
    /// status has been followed by `ECHILD`.
    fn reap_traced_exit(&mut self, cap: Option<Instant>) -> io::Result<()> {
        let deadline = phase_deadline(cap);
        let mut terminal = None;
        loop {
            let mut raw = 0;
            // SAFETY: `raw` is a valid place for the status; `self.pid` is the
            // tracee created by this process.
            let result =
                unsafe { libc::waitpid(self.pid, &mut raw, libc::WNOHANG | libc::WUNTRACED) };
            if result == self.pid {
                if !libc::WIFSTOPPED(raw) && !libc::WIFCONTINUED(raw) {
                    terminal = Some(ExitStatus::from_raw(raw));
                }
            } else if result == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ECHILD) {
                    if let Some(status) = terminal {
                        self.status = Some(status);
                        self.suspended = false;
                        self.watch = None;
                        return Ok(());
                    }
                } else if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the traced helper did not exit after PT_KILL",
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Kill the process and reap it, waiting at most `limit`. When [`Process::kill`]
    /// fails, a plain `SIGKILL` follows. A process that is not reaped within `limit`
    /// (for example one that another tracer holds stopped) gives
    /// [`io::ErrorKind::TimedOut`] and stays unreaped, so its pid still names it: the
    /// caller can hand it to a thread that calls [`Process::wait`].
    pub fn kill_and_reap(&mut self, limit: Duration) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + limit;
        if let Some(status) = self.status {
            return Ok(status);
        }
        drop(self.stdin.take());
        if self.kill_by(Some(deadline)).is_err() && self.status.is_none() {
            let _ = self.signal(libc::SIGKILL);
        }
        self.reap_until(deadline)
    }

    /// Poll for the exit status until `deadline`. A traced child can briefly have no
    /// waitable status while macOS transfers its `PT_KILL` result, so `ECHILD` and
    /// `EINTR` are not final here.
    fn reap_until(&mut self, deadline: Instant) -> io::Result<ExitStatus> {
        loop {
            match self.reap(libc::WNOHANG | libc::WUNTRACED) {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {}
                Err(err)
                    if err.kind() == io::ErrorKind::Interrupted
                        || err.raw_os_error() == Some(libc::ECHILD) => {}
                Err(err) => return Err(err),
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the helper was not reaped in time",
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Close stdin and wait for the process to exit; reap it. This blocks until the
    /// process ends: to stop a process, use [`Process::kill_and_reap`].
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        loop {
            match self.reap(0)? {
                Some(status) => return Ok(status),
                None => continue,
            }
        }
    }

    /// Reap the process when it has exited.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.reap(libc::WNOHANG)
    }

    fn reap(&mut self, options: libc::c_int) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        let mut raw = 0;
        // SAFETY: `raw` is a valid place for the status; `self.pid` is this child.
        let result = unsafe { libc::waitpid(self.pid, &mut raw, options) };
        if result == -1 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        // A traced child reports its stops to `waitpid` even without `WUNTRACED`: such a
        // report is not an exit, and the process is still there.
        if result == 0 || libc::WIFSTOPPED(raw) || libc::WIFCONTINUED(raw) {
            return Ok(None);
        }
        let status = ExitStatus::from_raw(raw);
        self.status = Some(status);
        self.suspended = false;
        self.watch = None;
        Ok(Some(status))
    }

    fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        // SAFETY: `kill` has no memory preconditions. The process is unreaped (checked by
        // the callers), so `self.pid` names it.
        if unsafe { libc::kill(self.pid, signal) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // At most five seconds: a process that is still not reaped then stays a child
        // of this process, and the drop returns.
        let _ = self.kill_and_reap(Duration::from_secs(5));
    }
}

/// The end of one wait of a traced kill: five seconds from now, or `cap` when sooner.
fn phase_deadline(cap: Option<Instant>) -> Instant {
    let phase = Instant::now() + Duration::from_secs(5);
    cap.map_or(phase, |cap| cap.min(phase))
}

/// The kernel's code directory hash of this process.
pub fn own_cdhash() -> io::Result<[u8; CDHASH_LEN]> {
    let mut hash = [0_u8; CDHASH_LEN];
    // SAFETY: `hash` is writable for `CDHASH_LEN` bytes; `getpid` has no preconditions.
    let result = unsafe {
        csops(
            libc::getpid(),
            CS_OPS_CDHASH,
            hash.as_mut_ptr().cast(),
            CDHASH_LEN,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(hash)
}

/// The kernel's copy of this process's code signature (an embedded signature super
/// blob). It never comes from the file on disk.
pub fn own_signature() -> io::Result<Vec<u8>> {
    // SAFETY: `getpid` has no preconditions.
    signature(unsafe { libc::getpid() }, None)
}

/// `CS_OPS_BLOB` of `pid`, for `token` when given.
fn signature(pid: libc::pid_t, token: Option<&AuditToken>) -> io::Result<Vec<u8>> {
    let call = |buffer: &mut [u8]| {
        let (pointer, size) = (buffer.as_mut_ptr().cast(), buffer.len());
        match token {
            // SAFETY: `buffer` is writable for `size` bytes; `token` is a valid token.
            Some(token) => unsafe { csops_audittoken(pid, CS_OPS_BLOB, pointer, size, token) },
            // SAFETY: `buffer` is writable for `size` bytes.
            None => unsafe { csops(pid, CS_OPS_BLOB, pointer, size) },
        }
    };
    let mut header = [0_u8; 8];
    if call(&mut header) == 0 {
        return Err(invalid("the code signature is too short"));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ERANGE) {
        return Err(err);
    }
    let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if !(header.len()..=MAX_SIGNATURE).contains(&length) {
        return Err(invalid("the code signature has an invalid length"));
    }
    let mut blob = vec![0_u8; length];
    if call(&mut blob) != 0 {
        return Err(io::Error::last_os_error());
    }
    // The short read gives the size of the kernel's buffer (with a zero magic number);
    // the super blob in it can be shorter.
    let inner = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    if blob[..4] != [0xfa, 0xde, 0x0c, 0xc0] || !(8..=length).contains(&inner) {
        return Err(invalid("the kernel returned no code signature super blob"));
    }
    blob.truncate(inner);
    Ok(blob)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn c_string(text: &OsStr) -> io::Result<CString> {
    CString::new(text.as_bytes()).map_err(|_| invalid("a NUL byte in the program path"))
}

/// `pipe2` of libSystem (macOS 27 and later), looked up once.
type Pipe2 = unsafe extern "C" fn(*mut libc::c_int, libc::c_int) -> libc::c_int;

fn pipe2_function() -> Option<Pipe2> {
    static PIPE2: std::sync::OnceLock<Option<Pipe2>> = std::sync::OnceLock::new();
    *PIPE2.get_or_init(|| {
        // SAFETY: the name is a NUL-terminated string; `RTLD_DEFAULT` searches the images
        // that this process loaded.
        let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"pipe2".as_ptr()) };
        if symbol.is_null() {
            return None;
        }
        // SAFETY: a non-null `pipe2` of libSystem has the C signature
        // `int pipe2(int fds[2], int flags)` of `<unistd.h>`.
        Some(unsafe { std::mem::transmute::<*mut libc::c_void, Pipe2>(symbol) })
    })
}

/// True when the pipes of a start are close-on-exec from their creation (`pipe2` with
/// `O_CLOEXEC`). False on macOS before 27: there another thread's `fork` and `exec`, or a
/// `posix_spawn` without `POSIX_SPAWN_CLOEXEC_DEFAULT`, in the short time between `pipe`
/// and `fcntl` passes the pipe ends to that program.
pub fn atomic_close_on_exec() -> bool {
    pipe2_function().is_some()
}

/// A pipe, both ends close-on-exec and above the standard descriptors: a
/// `posix_spawn_file_actions_adddup2` from a descriptor to itself would keep its
/// close-on-exec flag. Returns (read end, write end).
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    let result = match pipe2_function() {
        // SAFETY: `fds` is writable for two descriptors.
        Some(pipe2) => unsafe { pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        // SAFETY: `fds` is writable for two descriptors.
        None => unsafe { libc::pipe(fds.as_mut_ptr()) },
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so both descriptors are new and owned here alone.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((above_stdio(read)?, above_stdio(write)?))
}

/// `fd` with close-on-exec, moved to a number above 2 when needed.
fn above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    let raw = fd.as_raw_fd();
    if raw > 2 {
        // SAFETY: `raw` is an open descriptor owned by `fd`.
        if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        return Ok(fd);
    }
    // SAFETY: `raw` is an open descriptor owned by `fd`; the new descriptor is ours.
    let moved = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if moved == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl` returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

fn kqueue() -> io::Result<OwnedFd> {
    // SAFETY: `kqueue` has no preconditions. A kqueue is never inherited by a child.
    let fd = unsafe { libc::kqueue() };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `fd` is open.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

const WATCHED: u32 = libc::NOTE_EXEC | libc::NOTE_FORK | libc::NOTE_SIGNAL | libc::NOTE_EXIT;

fn proc_event(pid: libc::pid_t, flags: u16) -> libc::kevent {
    libc::kevent {
        ident: pid.unsigned_abs() as libc::uintptr_t,
        filter: libc::EVFILT_PROC,
        flags,
        fflags: WATCHED,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}

fn watch_process(watch: &OwnedFd, pid: libc::pid_t) -> io::Result<()> {
    let change = proc_event(pid, libc::EV_ADD | libc::EV_CLEAR);
    // SAFETY: one valid change, no event list, no timeout pointer.
    let result = unsafe {
        libc::kevent(
            watch.as_raw_fd(),
            &change,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The process events since the watch began, or `None`.
fn pending_events(watch: &OwnedFd) -> io::Result<Option<u32>> {
    let mut events = [proc_event(0, 0); 4];
    let zero = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `events` is writable for 4 events; the zero timeout makes the call poll.
    let count = unsafe {
        libc::kevent(
            watch.as_raw_fd(),
            std::ptr::null(),
            0,
            events.as_mut_ptr(),
            4,
            &zero,
        )
    };
    if count == -1 {
        return Err(io::Error::last_os_error());
    }
    let seen = events
        .iter()
        .take(count.unsigned_abs() as usize)
        .fold(0, |all, event| {
            all | event.fflags | u32::from(event.flags & libc::EV_ERROR != 0)
        });
    Ok((count > 0).then_some(seen))
}

fn audit_token(pid: libc::pid_t) -> io::Result<AuditToken> {
    let mut name: libc::mach_port_t = 0;
    // SAFETY: `name` is a valid place for the port; `mach_task_self` has no preconditions.
    let result = unsafe { task_name_for_pid(mach_task_self(), pid, &mut name) };
    if result != 0 {
        return Err(io::Error::other(format!(
            "task_name_for_pid failed ({result})"
        )));
    }
    let mut token = AuditToken([0; 8]);
    let mut count = AUDIT_TOKEN_WORDS;
    // SAFETY: `token` is writable for `count` words, `name` is a task name port we own.
    let result = unsafe {
        libc::task_info(
            name,
            TASK_AUDIT_TOKEN,
            token.0.as_mut_ptr().cast(),
            &mut count,
        )
    };
    // SAFETY: `name` is a send right that this function got above and releases once.
    unsafe { mach_port_deallocate(mach_task_self(), name) };
    if result != 0 || count != AUDIT_TOKEN_WORDS {
        return Err(io::Error::other(format!("task_info failed ({result})")));
    }
    // Word 5 is the pid: the name port must be the task of `pid`.
    if token.0[5] != pid.unsigned_abs() {
        return Err(io::Error::other("the audit token names another process"));
    }
    Ok(token)
}

/// The number of live or unreaped children of `pid` (at most 16).
fn child_count(pid: libc::pid_t) -> io::Result<usize> {
    let mut pids = [0 as libc::pid_t; 16];
    let size = libc::c_int::try_from(std::mem::size_of_val(&pids)).map_err(|_| invalid("size"))?;
    // SAFETY: `pids` is writable for `size` bytes.
    let count = unsafe { libc::proc_listchildpids(pid, pids.as_mut_ptr().cast(), size) };
    usize::try_from(count).map_err(|_| io::Error::last_os_error())
}

fn task_info(pid: libc::pid_t) -> io::Result<libc::proc_taskinfo> {
    // SAFETY: `proc_taskinfo` is plain data; all zero bytes is a valid value.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    proc_info(pid, libc::PROC_PIDTASKINFO, &mut info)?;
    Ok(info)
}

fn bsd_info(pid: libc::pid_t) -> io::Result<libc::proc_bsdinfo> {
    // SAFETY: `proc_bsdinfo` is plain data; all zero bytes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    proc_info(pid, libc::PROC_PIDTBSDINFO, &mut info)?;
    Ok(info)
}

fn proc_info<T>(pid: libc::pid_t, flavor: libc::c_int, out: &mut T) -> io::Result<()> {
    let size = libc::c_int::try_from(std::mem::size_of::<T>()).map_err(|_| invalid("size"))?;
    // SAFETY: `out` is writable for `size` bytes of plain data.
    let written = unsafe { libc::proc_pidinfo(pid, flavor, 0, (out as *mut T).cast(), size) };
    if written != size {
        return Err(if written <= 0 {
            io::Error::last_os_error()
        } else {
            io::Error::other("short process information")
        });
    }
    Ok(())
}

/// `posix_spawnattr_t` with the flags of a checked start.
struct Attributes(std::cell::UnsafeCell<libc::posix_spawnattr_t>);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut raw: libc::posix_spawnattr_t = std::ptr::null_mut();
        // SAFETY: `raw` is a valid place for the attribute object.
        check(unsafe { libc::posix_spawnattr_init(&mut raw) })?;
        let attributes = Self(std::cell::UnsafeCell::new(raw));
        let flags = libc::POSIX_SPAWN_START_SUSPENDED
            | libc::POSIX_SPAWN_CLOEXEC_DEFAULT
            | libc::POSIX_SPAWN_SETSIGDEF
            | libc::POSIX_SPAWN_SETSIGMASK;
        let flags = libc::c_short::try_from(flags).map_err(|_| invalid("spawn flags"))?;
        // SAFETY: the sets are locals that `sigfillset` and `sigemptyset` initialize
        // before use, and the attribute object is initialized.
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            libc::sigemptyset(&mut none);
            check(libc::posix_spawnattr_setflags(attributes.0.get(), flags))?;
            check(libc::posix_spawnattr_setsigdefault(
                attributes.0.get(),
                &all,
            ))?;
            check(libc::posix_spawnattr_setsigmask(attributes.0.get(), &none))?;
        }
        Ok(attributes)
    }

    fn as_ptr(&self) -> *const libc::posix_spawnattr_t {
        self.0.get()
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialized in `new`, destroyed once.
        unsafe { libc::posix_spawnattr_destroy(self.0.get()) };
    }
}

/// `posix_spawn_file_actions_t`.
struct FileActions(std::cell::UnsafeCell<libc::posix_spawn_file_actions_t>);

impl FileActions {
    fn new() -> io::Result<Self> {
        let mut raw: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
        // SAFETY: `raw` is a valid place for the file actions object.
        check(unsafe { libc::posix_spawn_file_actions_init(&mut raw) })?;
        Ok(Self(std::cell::UnsafeCell::new(raw)))
    }

    fn dup2(&self, from: RawFd, to: RawFd) -> io::Result<()> {
        // SAFETY: the object is initialized; `from` stays open until the spawn.
        check(unsafe { libc::posix_spawn_file_actions_adddup2(self.0.get(), from, to) })
    }

    fn open(&self, fd: RawFd, path: &CString, flags: libc::c_int) -> io::Result<()> {
        // SAFETY: the object is initialized; the library copies `path`.
        check(unsafe {
            libc::posix_spawn_file_actions_addopen(self.0.get(), fd, path.as_ptr(), flags, 0)
        })
    }

    fn as_ptr(&self) -> *const libc::posix_spawn_file_actions_t {
        self.0.get()
    }
}

impl Drop for FileActions {
    fn drop(&mut self) {
        // SAFETY: initialized in `new`, destroyed once.
        unsafe { libc::posix_spawn_file_actions_destroy(self.0.get()) };
    }
}

fn check(error: libc::c_int) -> io::Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}
