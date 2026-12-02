//! Real processes: a suspended start runs no instruction, keeps no descriptor of the
//! parent, and a run before the check is always seen.
#![cfg(target_os = "macos")]

use apassy_spawn::Process;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

mod support;
use support::{DESCRIPTORS, FORK_AND_EXEC, Scratch, canary, env, program};

/// Writes "ran" to argv[0].canary at its first instruction of main, then echoes stdin.
const CANARY: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  (void)argc;
  char path[4096];
  snprintf(path, sizeof path, "%s.canary", argv[0]);
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd >= 0) { write(fd, "ran\n", 4); close(fd); }
  char buffer[256];
  ssize_t count;
  while ((count = read(0, buffer, sizeof buffer)) > 0) write(1, buffer, (size_t)count);
  return 0;
}
"#;

#[test]
fn a_suspended_process_runs_nothing_until_resume() {
    let dir = Scratch::new("suspended");
    let exe = program(&dir.0, "canary", CANARY);
    let mut child = Process::spawn(&exe, &env()).unwrap();
    assert!(child.is_suspended());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(canary(&exe), "", "an instruction ran before the resume");
    child.check_pristine().unwrap();
    // The cdhash of the image is the one codesign reports for the file.
    let shown = Command::new("/usr/bin/codesign")
        .args(["-dvvv"])
        .arg(&exe)
        .output()
        .unwrap();
    let shown = String::from_utf8_lossy(&shown.stderr).into_owned();
    let hex: String = child
        .cdhash()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(shown.contains(&format!("CDHash={hex}")), "{shown}");
    child.resume().unwrap();
    assert!(
        child.check_pristine().is_err(),
        "a resumed process is not pristine"
    );
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"ping\n").unwrap();
    drop(stdin);
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert_eq!(out, "ping\n");
    assert!(child.wait().unwrap().success());
    assert_eq!(canary(&exe), "ran\n");
}

#[test]
fn a_kill_before_resume_leaves_no_trace() {
    let dir = Scratch::new("kill");
    let exe = program(&dir.0, "canary", CANARY);
    let mut child = Process::spawn(&exe, &env()).unwrap();
    child.check_pristine().unwrap();
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(!status.success());
    assert_eq!(canary(&exe), "");
    // After the reap, nothing names the pid any more.
    assert!(child.cdhash().is_err());
    assert!(child.check_pristine().is_err());
    assert!(child.resume().is_err());
    // A drop of a suspended process kills it too.
    let child = Process::spawn(&exe, &env()).unwrap();
    let pid = child.id();
    drop(child);
    assert_eq!(canary(&exe), "");
    let ps = Command::new("/bin/ps")
        .args(["-p", &pid.to_string()])
        .output()
        .unwrap();
    assert!(!ps.status.success(), "the process outlived its drop");
}

#[test]
fn a_kill_by_another_process_before_the_check_is_seen() {
    let dir = Scratch::new("exit");
    let exe = program(&dir.0, "canary", CANARY);
    let mut child = Process::spawn(&exe, &env()).unwrap();
    let kill = Command::new("/bin/kill")
        .args(["-KILL", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(kill.success());
    std::thread::sleep(Duration::from_millis(100));
    assert!(child.check_pristine().is_err());
    assert!(child.cdhash().is_err());
    assert!(!child.wait().unwrap().success());
    assert_eq!(canary(&exe), "");
}

/// The attack of the audit (`support::FORK_AND_EXEC`), resumed by another process
/// after the watch exists but before the check.
#[test]
fn a_resume_by_another_process_before_the_check_is_seen() {
    let dir = Scratch::new("attack");
    let exe = program(&dir.0, "attack", FORK_AND_EXEC);
    let mut child = Process::spawn(&exe, &env()).unwrap();
    let first_hash = child.cdhash().unwrap();
    let cont = Command::new("/bin/kill")
        .args(["-CONT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(cont.success());
    // Wait until the image replaced itself and stopped again.
    let deadline = Instant::now() + Duration::from_secs(5);
    while canary(&exe).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(canary(&exe), "ran\n");
    let err = child.check_pristine().unwrap_err();
    assert!(
        err.contains("ran before its check") || err.contains("changed its program"),
        "{err}"
    );
    // The audit token of the start no longer names the running image.
    assert!(
        child.cdhash().is_err(),
        "the stale token still gave a cdhash"
    );
    assert_ne!(first_hash, [0; 20]);
    drop(child.stdin.take());
    drop(child);
    std::thread::sleep(Duration::from_millis(200));
    let mut leak = exe.as_os_str().to_owned();
    leak.push(".leak");
    assert_eq!(std::fs::read(PathBuf::from(leak)).unwrap_or_default(), b"");
}

#[test]
fn the_child_gets_only_stdio_and_default_signals() {
    let dir = Scratch::new("fds");
    let exe = program(&dir.0, "fds", DESCRIPTORS);
    // A descriptor without close-on-exec in the parent, which a plain fork and exec
    // would pass on.
    let leaked = std::fs::File::open(&exe).unwrap();
    // SAFETY: `leaked` is open for the whole call.
    let flags = unsafe { libc::fcntl(leaked.as_raw_fd(), libc::F_SETFD, 0) };
    assert_eq!(flags, 0);
    // A blocked signal in the parent thread that a child would inherit.
    // SAFETY: the set is initialized before use.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR1);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    let mut child = Process::spawn(&exe, &env()).unwrap();
    child.check_pristine().unwrap();
    child.resume().unwrap();
    drop(child.stdin.take());
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    assert!(child.wait().unwrap().success());
    // Rust ignores SIGPIPE in this process; the child must get the default.
    assert_eq!(out, "0 1 2 | pipe=default mask=empty");
    drop(leaked);
}

#[test]
fn the_environment_is_exactly_the_given_one() {
    let dir = Scratch::new("env");
    let exe = program(
        &dir.0,
        "env",
        "#include <stdio.h>\nextern char **environ;\nint main(void){for(char**e=environ;*e;e++)printf(\"%s;\",*e);return 0;}\n",
    );
    let mut child = Process::spawn(&exe, &[("A".into(), "1".into())]).unwrap();
    child.resume().unwrap();
    let mut out = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child.wait().unwrap();
    assert_eq!(out, "A=1;");
    assert!(Process::spawn(&exe, &[("A=B".into(), "1".into())]).is_err());
    assert!(Process::spawn(&exe, &[("A".into(), "1\0".into())]).is_err());
    assert!(Process::spawn(&dir.0.join("missing"), &env()).is_err());
}

#[test]
fn this_process_reads_its_own_signature_from_the_kernel() {
    let hash = apassy_spawn::own_cdhash().unwrap();
    assert_ne!(hash, [0; 20]);
    let blob = apassy_spawn::own_signature().unwrap();
    assert_eq!(&blob[..4], &[0xfa, 0xde, 0x0c, 0xc0]);
    let length = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    assert_eq!(length, blob.len());
}
