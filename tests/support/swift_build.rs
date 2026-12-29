//! The real Swift programs that several tests start.

use std::fs::{self, File};
use std::path::Path;

/// Make the program `out` with `build`, which gets the path to write to.
///
/// cargo-nextest runs each test in its own process, so a `static` cannot share a program
/// between tests. All processes of one nextest run have the same `NEXTEST_RUN_ID`: the first
/// one builds, and the others wait and use the same program. A program of another run is
/// never used. Without nextest, each call builds.
pub fn once_per_run(out: &Path, build: impl FnOnce(&Path)) {
    let name = out.file_name().expect("file name").to_string_lossy();
    let beside = |suffix: &str| out.with_file_name(format!(".{name}.{suffix}"));
    fs::create_dir_all(out.parent().expect("program directory")).expect("create it");

    // Unlocked when this function returns, or when the process ends.
    let lock = File::create(beside("lock")).expect("create the lock file");
    lock.lock().expect("lock the program");

    let run = std::env::var("NEXTEST_RUN_ID").ok();
    let stamp = beside("run");
    if run.is_some() && out.is_file() && fs::read_to_string(&stamp).ok() == run {
        return;
    }
    // A test that copies `out` always reads a whole program.
    let building = beside("building");
    build(&building);
    let _ = fs::remove_file(&stamp);
    fs::rename(&building, out).expect("put the program in place");
    if let Some(run) = run {
        fs::write(&stamp, run).expect("record the run");
    }
}
