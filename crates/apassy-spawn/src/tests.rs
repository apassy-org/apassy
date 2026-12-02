//! The window between the return of `posix_spawn` and the process watch, on real
//! processes. A test hook runs exactly there (`hook::before_watch`), so these tests run
//! the attack of the audit in that window and show what catches it.

use super::support::{
    DESCRIPTORS, FORK_AND_EXEC, Scratch, canary, env, program, program_with, side_file,
};
use super::{Process, audit_token, bsd_info, child_count, pipe, task_info};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// A function that [`Process::spawn`] calls after `posix_spawn` returns and before the
/// watch exists. Per thread, so tests in other threads never see it.
pub(crate) mod hook {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(libc::pid_t)>;

    thread_local! {
        static BEFORE_WATCH: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    pub(crate) fn before_watch(pid: libc::pid_t) {
        let hook = BEFORE_WATCH.with(|slot| slot.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(pid);
            BEFORE_WATCH.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    /// Runs `hook` in the window of each start on this thread until the guard drops.
    pub(crate) fn set(hook: impl FnMut(libc::pid_t) + 'static) -> Guard {
        BEFORE_WATCH.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Guard
    }

    pub(crate) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            BEFORE_WATCH.with(|slot| *slot.borrow_mut() = None);
        }
    }
}

fn alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Wait until `done` holds, for at most five seconds.
fn wait_for(mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// The hook of the attack: another process (`/bin/kill`) resumes the child, and the hook
/// returns only when the planted image has forked its holder and replaced itself with
/// `/bin/cat`, stopped again. Only then does the parent make its watch.
fn resume_and_let_the_attack_finish(exe: &Path) -> impl FnMut(libc::pid_t) + 'static {
    let exe = exe.to_owned();
    move |pid| {
        let before = audit_token(pid).expect("the token of the planted image");
        let status = Command::new("/bin/kill")
            .args(["-CONT", &pid.to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            wait_for(|| {
                canary(&exe) == "ran\n"
                    && audit_token(pid).is_ok_and(|token| token.0[7] != before.0[7])
                    && bsd_info(pid).is_ok_and(|info| info.pbi_status == libc::SSTOP)
            }),
            "the attack did not finish"
        );
    }
}

/// The caller's rule (`src/native/child_trust.rs`): a request byte goes out and an
/// answer is read only after the checks passed. Returns what the parent read.
fn send_only_after_the_check(child: &mut Process) -> Result<String, String> {
    child.check_pristine()?;
    child.resume().map_err(|err| err.to_string())?;
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"SECRET").unwrap();
    drop(stdin);
    let mut answer = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut answer)
        .unwrap();
    Ok(answer)
}

fn the_attack_before_the_watch_is_refused(flags: &[&str], traced: bool) {
    let dir = Scratch::new("prewatch");
    let exe = program_with(&dir.0, "planted", FORK_AND_EXEC, flags);
    let genuine = {
        let cat = Process::spawn(Path::new("/bin/cat"), &env()).unwrap();
        cat.cdhash().unwrap()
    };
    let guard = hook::set(resume_and_let_the_attack_finish(&exe));
    let mut child = Process::spawn(&exe, &env()).unwrap();
    drop(guard);
    let pid = child.pid;

    // What the attack defeats: the watch came too late to see the fork and the exec,
    // the token of the start already names the genuine image, which is stopped again.
    assert_eq!(
        super::pending_events(child.watch.as_ref().unwrap()).unwrap(),
        None
    );
    assert_eq!(audit_token(pid).unwrap().0, child.token.0);
    assert_eq!(child.cdhash().unwrap(), genuine, "the genuine image runs");
    assert_eq!(bsd_info(pid).unwrap().pbi_status, libc::SSTOP);

    // What catches it, each on its own: `exec` kept the counters of the planted image.
    let task = task_info(pid).unwrap();
    assert!(task.pti_syscalls_unix > 0, "no BSD system call counted");
    assert!(task.pti_syscalls_mach > 0, "no Mach system call counted");
    assert!(task.pti_total_user > 0, "no user time counted");
    assert!(child_count(pid).unwrap() > 0, "the holder is not a child");
    let traced_flag = bsd_info(pid).unwrap().pbi_flags & super::PROC_FLAG_TRACED != 0;
    assert_eq!(traced_flag, traced);

    let refused = send_only_after_the_check(&mut child).unwrap_err();
    assert!(refused.contains("ran before its check"), "{refused}");

    // The refusal kills and reaps the child; the holder then reads the end of its
    // stdin and exits. No request byte reached it, and the parent read no answer.
    let mut holders = [0 as libc::pid_t; 4];
    // SAFETY: `holders` is writable for its size in bytes.
    let count = unsafe {
        libc::proc_listchildpids(
            pid,
            holders.as_mut_ptr().cast(),
            size_of_val(&holders) as i32,
        )
    };
    assert!(count >= 1);
    let token = child.token;
    drop(child);
    // The numeric pid can be reused immediately on a busy runner. Prove that the task
    // with the tracee's audit token is gone and that `Process::drop` left no child to
    // reap, instead of asking whether any process now has the same number.
    assert!(
        wait_for(|| !matches!(audit_token(pid), Ok(current) if current == token)),
        "the refused task is still there"
    );
    let mut raw = 0;
    // SAFETY: `raw` is writable and `WNOHANG` does not block.
    let waited = unsafe { libc::waitpid(pid, &mut raw, libc::WNOHANG) };
    let wait_error = std::io::Error::last_os_error();
    assert_eq!(waited, -1, "the refused child was not reaped: {raw:#x}");
    assert_eq!(wait_error.raw_os_error(), Some(libc::ECHILD));
    assert!(wait_for(|| !alive(holders[0])), "the holder kept the pipes");
    assert_eq!(side_file(&exe, ".leak"), "", "a request byte leaked");
}

#[test]
fn a_resume_before_the_watch_is_refused() {
    the_attack_before_the_watch_is_refused(&[], false);
}

#[test]
fn a_traced_exec_before_the_watch_is_refused() {
    the_attack_before_the_watch_is_refused(&["-DTRACE"], true);
}

/// Without the attack, the same hook point changes nothing: a start that waits there
/// is still pristine, so the checks above are not set off by the window itself.
#[test]
fn a_pause_before_the_watch_alone_is_not_refused() {
    let dir = Scratch::new("pause");
    let exe = program(&dir.0, "planted", FORK_AND_EXEC);
    let _guard = hook::set(|_| std::thread::sleep(Duration::from_millis(50)));
    let mut child = Process::spawn(&exe, &env()).unwrap();
    child.check_pristine().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(canary(&exe), "");
}

/// The bounded wait of a stop returns after its limit when the process does not end,
/// so a stuck child never blocks its caller. The process stays unreaped (its pid still
/// names it), and a later stop ends and reaps it.
#[test]
fn a_bounded_wait_gives_up_on_a_process_that_does_not_end() {
    let dir = Scratch::new("bounded");
    let exe = program(&dir.0, "planted", FORK_AND_EXEC);
    let child = Process::spawn(&exe, &env()).unwrap();
    let pid = child.pid;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut child = child;
        let started = Instant::now();
        // No kill: a suspended process never ends by itself.
        let result = child.reap_until(started + Duration::from_millis(200));
        let _ = sender.send((result.map_err(|err| err.kind()), started.elapsed(), child));
    });
    let (result, took, mut child) = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("the bounded wait blocked its caller");
    assert_eq!(result.unwrap_err(), std::io::ErrorKind::TimedOut);
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
    assert!(child.status.is_none());
    assert!(alive(pid), "the process was reaped or ended");
    let status = child.kill_and_reap(Duration::from_secs(5)).unwrap();
    assert!(!status.success());
    // Reaped: a second stop returns the same status at once.
    assert_eq!(child.kill_and_reap(Duration::ZERO).unwrap(), status);
    assert_eq!(canary(&exe), "");
}

/// The open descriptors that `probe` reports for a plain `std` child of this process.
fn descriptors_of(probe: &Path) -> String {
    let out = Command::new(probe).output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    out.split('|').next().unwrap_or_default().to_owned()
}

/// Many starts at once, while other threads start plain children with `std`, as the
/// app does: every new start is pristine (no false refusal of the checks), and no
/// child of another thread gets a pipe end of a start, when `pipe2` exists. Needs a
/// process of its own (nextest, or `--test-threads 1`): other tests' `std` pipes are not
/// atomic either. The runner itself can pass this process descriptors without
/// close-on-exec (a lock of a job queue, for example); a plain child inherits those
/// from the start, so only a descriptor beyond that baseline counts.
#[test]
fn concurrent_starts_are_pristine_and_keep_their_pipes() {
    let dir = Scratch::new("concurrent");
    let target = program(&dir.0, "planted", FORK_AND_EXEC);
    let probe = program(&dir.0, "fds", DESCRIPTORS);
    let baseline = descriptors_of(&probe);
    assert!(baseline.starts_with("0 1 2 "), "{baseline}");
    assert_eq!(
        descriptors_of(&probe),
        baseline,
        "the baseline is not stable"
    );
    let atomic = super::atomic_close_on_exec();
    if atomic {
        let (read, write) = pipe().unwrap();
        for fd in [read.as_raw_fd(), write.as_raw_fd()] {
            // SAFETY: `fd` is open.
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, libc::FD_CLOEXEC);
        }
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let starters: Vec<_> = (0..4)
        .map(|_| {
            let target = target.clone();
            std::thread::spawn(move || {
                for _ in 0..40 {
                    let mut child = Process::spawn(&target, &env()).unwrap();
                    child.check_pristine().unwrap();
                    child.kill().unwrap();
                    child.wait().unwrap();
                }
            })
        })
        .collect();
    // One thread of plain children: `std` makes its own pipes with `pipe` and `fcntl`, so
    // two such threads would pass descriptors to each other.
    let probes = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut inherited = 0_u32;
            let mut runs = 0_u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                inherited += u32::from(descriptors_of(&probe) != baseline);
                runs += 1;
            }
            (inherited, runs)
        })
    };
    for starter in starters {
        starter.join().unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (inherited, runs) = probes.join().unwrap();
    eprintln!("pipe2: {atomic}; {inherited} of {runs} other children inherited a descriptor");
    if atomic {
        assert_eq!(inherited, 0);
    }
    assert_eq!(canary(&target), "", "a start ran before its resume");
}
