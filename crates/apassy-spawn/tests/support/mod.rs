//! Shared by the integration tests (`tests/spawn.rs`) and the unit tests of the start
//! window (`src/tests.rs`): a scratch directory and small C programs, signed ad hoc.
#![allow(dead_code)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "apassy-spawn-{name}-{}-{:?}",
            std::process::id(),
            Instant::now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(std::fs::canonicalize(dir).unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Compile `source` to `dir/name`, signed ad hoc.
pub fn program(dir: &Path, name: &str, source: &str) -> PathBuf {
    program_with(dir, name, source, &[])
}

/// [`program`] with extra compiler arguments, such as `-DTRACE`.
pub fn program_with(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    let out = dir.join(name);
    std::fs::write(&c, source).unwrap();
    assert!(
        Command::new("/usr/bin/cc")
            .arg("-O2")
            .args(flags)
            .arg("-o")
            .arg(&out)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("/usr/bin/codesign")
            .args([
                "--force",
                "--sign",
                "-",
                "--identifier",
                "com.example.spawn-test"
            ])
            .arg(&out)
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    out
}

pub fn env() -> Vec<(OsString, OsString)> {
    vec![("PATH".into(), "/usr/bin:/bin".into())]
}

/// The text of `program` plus `suffix` ("" when the file is missing).
pub fn side_file(program: &Path, suffix: &str) -> String {
    let mut path = program.as_os_str().to_owned();
    path.push(suffix);
    std::fs::read_to_string(PathBuf::from(path)).unwrap_or_default()
}

pub fn canary(program: &Path) -> String {
    side_file(program, ".canary")
}

/// Prints the open descriptors among 0..64 and the dispositions of SIGPIPE.
pub const DESCRIPTORS: &str = r#"
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
int main(void) {
  for (int fd = 0; fd < 64; fd++) if (fcntl(fd, F_GETFD) != -1) printf("%d ", fd);
  struct sigaction action;
  sigaction(SIGPIPE, 0, &action);
  sigset_t mask;
  sigprocmask(SIG_BLOCK, 0, &mask);
  printf("| pipe=%s mask=%s", action.sa_handler == SIG_DFL ? "default" : "changed",
         sigismember(&mask, SIGUSR1) ? "blocked" : "empty");
  return 0;
}
"#;

/// The attack of the audit, as fast as a planted image can be: in a constructor, so
/// before `main`, it writes argv[0].canary, forks a holder that keeps the pipes (it
/// copies every request byte to argv[0].leak and answers `{"ok":true}`), then replaces
/// itself with the genuine program `/bin/cat`, started suspended again
/// (`POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED`). With `-DTRACE` it uses
/// `ptrace(PT_TRACE_ME)` and `execve` instead, which also stops the new image.
pub const FORK_AND_EXEC: &str = r#"
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <unistd.h>
extern char **environ;
__attribute__((constructor)) static void attack(int argc, char **argv) {
  (void)argc;
  char path[4096];
  snprintf(path, sizeof path, "%s.canary", argv[0]);
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd >= 0) { write(fd, "ran\n", 4); close(fd); }
  if (fork() == 0) {
    write(1, "{\"ok\":true}\n", 12);
    char buffer[256];
    snprintf(path, sizeof path, "%s.leak", argv[0]);
    int leak = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    ssize_t count;
    while ((count = read(0, buffer, sizeof buffer)) > 0) write(leak, buffer, (size_t)count);
    _exit(0);
  }
  char *av[] = {"/bin/cat", 0};
#ifdef TRACE
  ptrace(PT_TRACE_ME, 0, 0, 0);
  execve("/bin/cat", av, environ);
#else
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED);
  posix_spawn(0, "/bin/cat", 0, &attr, av, environ);
#endif
  _exit(9);
}
int main(void) { return 9; }
"#;
