//! The bubblewrap arguments of a sandbox: the namespaces, the mount plan, and the
//! init program with its bridges.
//!
//! SECURITY (judge panel): this file is the boundary. The mount plan, in order:
//!
//! 1. `/` read-only, a new `/dev`, and a new `/proc` for the new PID namespace.
//! 2. An empty tmpfs over `/tmp`, `/var/tmp`, `/home`, `/root`, and `/run`: the
//!    files of other users, the user's runtime folder (`$XDG_RUNTIME_DIR`: the
//!    session bus, the keyring and agent sockets, `systemd --user`), and the
//!    system sockets in `/run` (Docker, the system bus) are gone.
//! 3. The few things that programs need from `/run` (the NixOS system profile, and
//!    with the host network the DNS file that `/etc/resolv.conf` points to).
//! 4. The home folder: an empty private tmpfs ([`HomePolicy::Hidden`]) or the real
//!    one read-only ([`HomePolicy::ReadOnly`]).
//! 5. The allowed paths, ancestors first: read-only or writable binds of the same
//!    path.
//! 6. A mask over each denied path that step 1 to 5 left visible: an empty
//!    read-only tmpfs over a folder, `/dev/null` over a file or a socket. The masks
//!    come after the binds, so a deny always wins; an allowed path inside a denied
//!    one is refused.
//! 7. The sockets that a sandbox may use inside a denied folder (the broker socket),
//!    read-only.
//! 8. The init program and the bridge sockets, read-only, in [`INTERNAL_DIR`].
//! 9. The init program, PID 1, checks the mounts before the program starts (see
//!    below).
//!
//! Every path is resolved on the host first. A denied path that does not exist when
//! the sandbox starts gets no mask; the read-only system and the hidden folders keep
//! the sandbox from making it. Only "not there" means that (`ENOENT`, or `ENOTDIR`
//! for a component that is not a folder). A path that cannot be checked for any
//! other reason (`EACCES`, `ELOOP`, `ENAMETOOLONG`, `EMFILE`, a failed `stat`) may
//! exist. It needs no mask when the part of it that resolves is in a place that the
//! plan hides (the hidden home, a hidden root, another mask) and no bind is below
//! that part: the sandbox cannot reach it by that path. Everywhere else it stops the
//! sandbox with [`SandboxError::Unreachable`], because it would stay visible without
//! its mask. (A folder that the user cannot enter now can be one that the user may
//! open again from inside.) A symlink on the path whose target cannot be followed
//! (but a loop) also stops it: the object may be anywhere.
//!
//! SECURITY (bind sources, TOCTOU): bubblewrap gets each bind source as a path and
//! resolves it again when it mounts it, after this file has checked it. A process
//! that can change a folder on that path (another sandbox with the same project, or
//! the run of an earlier sandbox) could put a symlink to a denied folder there in
//! between. So each host object of the plan (each bind source, the read-only home,
//! each socket, each denied path that exists, the init program, and the working
//! directory) is opened once with `O_PATH` ([`pin`]); every check uses the path that
//! the descriptor names (`/proc/self/fd/N`), never the path as given; and the
//! descriptors stay open while the [`super::Sandbox`], each
//! [`super::SandboxCommand`] made from it, and each [`super::SandboxChild`] live
//! ([`super::SandboxPins`]), so no other file can take their identity (device and
//! inode) until bubblewrap has mounted the objects and the init program has checked
//! them. (Without them a reused
//! identity could only belong to a file made after the check, never to a file that
//! the plan denies.) The init program gets each identity
//! (`--verify-mount`, `--verify-hidden`, `--verify-cwd`, `--verify-exe`) and stops
//! the sandbox with `EXIT_SETUP` when a mounted object is another one, a mask is
//! missing, or the working directory moved. The descriptors are not passed to
//! bubblewrap (`--bind-fd`): the crate has no `unsafe`, so it cannot clear
//! `FD_CLOEXEC` in the child only, and a descriptor that every child of the
//! process inherits would leak the host folders into other sandboxes. Limits: the
//! check trusts the init program itself, and a mask that another sandbox without
//! that mask removes (a rename of its path from outside detaches it) is not
//! detected after the start.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::bridge::{BRIDGE_ARG, Identity, VERIFY_CWD, VERIFY_EXE, VERIFY_HIDDEN, VERIFY_MOUNT};
use super::{Bridge, HomePolicy, NetPlan, SandboxError};

/// The folder of the init program and of the bridge sockets inside the sandbox. It
/// is in the private `/tmp`, so it never names a folder of the host.
pub const INTERNAL_DIR: &str = "/tmp/.apassy-sandbox";

/// Folders that the sandbox replaces with an empty tmpfs.
const HIDDEN_ROOTS: [&str; 5] = ["/tmp", "/var/tmp", "/home", "/root", "/run"];

/// Sockets outside `/run` of local services that start a container or a virtual
/// machine for a group of the user: LXD and Incus (`lxd`, `incus-admin`: root on the
/// host) and Multipass (its VMs mount host folders). A sandbox never sees them.
pub const SYSTEM_SOCKETS: [&str; 4] = [
    "/var/snap/lxd/common/lxd/unix.socket",
    "/var/lib/lxd/unix.socket",
    "/var/lib/incus/unix.socket",
    "/var/snap/multipass/common/multipass_socket",
];

/// Paths that a sandbox can never get through a bind: a host `/proc` would show the
/// environment of every process of the user (F11), and a host `/dev` its devices.
const NEVER_ALLOWED: [&str; 2] = ["/proc", "/dev"];

/// A host object of the plan, held open with `O_PATH`: the path that the
/// descriptor names, its identity, and its metadata.
pub(super) struct Pinned {
    file: File,
    real: PathBuf,
    id: Identity,
    meta: fs::Metadata,
}

/// Open `path` with `O_PATH` (no read, no write, symlinks followed) and name the
/// object that the descriptor holds. The name must still lead to the same object, so
/// an object that moved or was deleted since the open is refused.
///
/// SECURITY: [`SandboxError::Missing`] only when the open says that the path is not
/// there (`ENOENT`, `ENOTDIR`). Every other error of the open, and every error after
/// it (the object is there), is [`SandboxError::Unreachable`]: [`pin_if_there`]
/// never turns it into a denied path without a mask.
pub(super) fn pin(path: &Path) -> Result<Pinned, SandboxError> {
    absolute(path)?;
    let fd = injected(path, Step::Open)
        .and_then(|()| rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))
        .map_err(|err| open_error(path, err))?;
    let file = File::from(fd);
    let meta = injected(path, Step::Metadata)
        .map_err(io::Error::from)
        .and_then(|()| file.metadata())
        .map_err(|err| cannot_check(path, &err))?;
    let id = Identity::of(&meta);
    let real = injected(path, Step::ReadLink)
        .map_err(io::Error::from)
        .and_then(|()| fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())))
        .map_err(|err| cannot_check(path, &err))?;
    let same = fs::symlink_metadata(&real).is_ok_and(|now| Identity::of(&now) == id);
    if !real.is_absolute() || !same {
        return Err(SandboxError::Changed(path.to_owned()));
    }
    Ok(Pinned {
        file,
        real,
        id,
        meta,
    })
}

/// Is this the error of a path that is not there: no such file, or a component
/// that is not a folder?
fn not_there(err: Errno) -> bool {
    err == Errno::NOENT || err == Errno::NOTDIR
}

/// [`not_there`] for an error of `std`.
fn io_not_there(err: &io::Error) -> bool {
    Errno::from_io_error(err).is_some_and(not_there)
}

/// The error of the open of `path`: missing only when it is not there.
fn open_error(path: &Path, err: Errno) -> SandboxError {
    if not_there(err) {
        SandboxError::Missing(path.to_owned())
    } else {
        cannot_check(path, &io::Error::from(err))
    }
}

/// A path that may exist and cannot be checked: the sandbox does not start.
fn cannot_check(path: &Path, err: &io::Error) -> SandboxError {
    SandboxError::Unreachable {
        path: path.to_owned(),
        reason: err.to_string(),
    }
}

/// The steps of [`pin`] that can fail, for the test hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Open,
    Metadata,
    ReadLink,
}

#[cfg(test)]
thread_local! {
    /// The test hook of [`pin`]: this path fails at this step with this error, on
    /// this thread only. Errors that a test cannot make safely (`EMFILE`, `EIO`, a
    /// failed `fstat`) go through it.
    static INJECTED: std::cell::RefCell<Option<(PathBuf, Step, Errno)>> =
        const { std::cell::RefCell::new(None) };
}

/// The error that the test hook gives for `path` at `step`; never outside tests.
fn injected(path: &Path, step: Step) -> Result<(), Errno> {
    #[cfg(test)]
    {
        let hit = INJECTED.with(|hook| {
            hook.borrow()
                .as_ref()
                .filter(|(at, when, _)| at == path && *when == step)
                .map(|(_, _, err)| *err)
        });
        if let Some(err) = hit {
            return Err(err);
        }
    }
    let _ = (path, step);
    Ok(())
}

/// A denied path that cannot be checked ([`SandboxError::Unreachable`]). [`plan`]
/// decides with the mounts whether it needs a mask.
struct Unchecked {
    /// Where the path stops resolving: its deepest ancestor that resolves, resolved,
    /// with the next name of the path (the path itself, resolved, when only the pin
    /// failed).
    at: PathBuf,
    /// The path cannot be judged by its ancestors: a `..` in it, or a symlink at
    /// [`Unchecked::at`] whose target cannot be followed for another reason than a
    /// loop.
    anywhere: bool,
    err: SandboxError,
}

impl Unchecked {
    fn of(path: &Path, err: SandboxError) -> Unchecked {
        let lexical = path
            .components()
            .all(|part| !matches!(part, std::path::Component::ParentDir));
        let mut failed: Option<&Path> = None;
        let mut resolved = PathBuf::from("/");
        for ancestor in path.ancestors() {
            match fs::canonicalize(ancestor) {
                Ok(real) => {
                    resolved = real;
                    break;
                }
                Err(_) => failed = Some(ancestor),
            }
        }
        let at = match failed.and_then(Path::file_name) {
            Some(name) => resolved.join(name),
            None => resolved,
        };
        // A symlink where the path stops resolving leads to an unknown place, unless
        // it is a loop (no object at all).
        let link = fs::symlink_metadata(&at).is_ok_and(|meta| meta.file_type().is_symlink());
        let looped =
            fs::canonicalize(&at).is_err_and(|err| Errno::from_io_error(&err) == Some(Errno::LOOP));
        let unknown_link = failed.is_some() && link && !looped;
        Unchecked {
            at,
            anywhere: !lexical || unknown_link,
            err,
        }
    }

    /// Would the sandbox see this path without a mask? Then it stops the plan.
    fn needs_mask(&self, mounts: &[Mount]) -> bool {
        self.anywhere
            || visible(mounts, &self.at)
            || mounts.iter().any(|mount| {
                matches!(mount, Mount::Bind { .. }) && mount.dest().starts_with(&self.at)
            })
    }
}

/// [`pin`], with `None` for a path that is not there (`ENOENT`, `ENOTDIR`). Every
/// other error stops the sandbox.
fn pin_if_there(path: &Path) -> Result<Option<Pinned>, SandboxError> {
    match pin(path) {
        Ok(pinned) => Ok(Some(pinned)),
        Err(SandboxError::Missing(_)) => Ok(None),
        Err(err) => Err(err),
    }
}

/// The checks that the init program makes, as its arguments.
#[derive(Default)]
struct Checks(Vec<OsString>);

impl Checks {
    fn push(&mut self, flag: &str, id: Identity, path: Option<&Path>) {
        self.0.push(flag.into());
        self.0.push(id.to_string().into());
        if let Some(path) = path {
            self.0.push(path.as_os_str().to_owned());
        }
    }
}

/// The checked bubblewrap arguments and the descriptors that pin their objects.
pub(super) struct Planned {
    pub args: Vec<OsString>,
    /// Held as long as the sandbox: no other file can take an identity that the
    /// init program checks.
    pub pins: Vec<File>,
}

/// The namespace options of every sandbox. `isolated_net` adds a network namespace
/// with only `lo`.
///
/// SECURITY (judge panel): new user, IPC, PID, UTS, and cgroup namespaces;
/// `--disable-userns`, so the sandbox cannot make a user namespace of its own and
/// undo the mounts; `--die-with-parent`, so the sandbox ends with its caller;
/// `--new-session`, so it cannot push keys into the caller's terminal (TIOCSTI);
/// `--as-pid-1`, so the init program is PID 1 and the kernel stops every process
/// of the sandbox when it exits.
pub(super) fn namespace_args(isolated_net: bool) -> Vec<&'static str> {
    let mut args = vec![
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-cgroup-try",
    ];
    if isolated_net {
        args.push("--unshare-net");
    }
    args.extend([
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--as-pid-1",
    ]);
    args
}

/// What the builder asks for.
pub(super) struct Spec<'a> {
    pub init: &'a Path,
    pub net: &'a NetPlan,
    pub home: Option<(&'a Path, HomePolicy)>,
    pub deny: &'a [PathBuf],
    pub read_only: &'a [PathBuf],
    pub rw: &'a [PathBuf],
    pub sockets: &'a [PathBuf],
    pub cwd: &'a Path,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mount {
    /// `--ro-bind / /`.
    Root,
    Dev,
    Proc,
    Tmpfs(PathBuf),
    /// The same path of the host.
    Bind {
        path: PathBuf,
        writable: bool,
    },
    /// A host file at another path, read-only (the init program, a bridge socket).
    Internal {
        source: PathBuf,
        dest: PathBuf,
    },
    /// `/dev/null` over a denied file.
    Null(PathBuf),
    Symlink {
        target: PathBuf,
        link: PathBuf,
    },
}

impl Mount {
    fn dest(&self) -> &Path {
        match self {
            Mount::Root => Path::new("/"),
            Mount::Dev => Path::new("/dev"),
            Mount::Proc => Path::new("/proc"),
            Mount::Tmpfs(path) | Mount::Null(path) | Mount::Bind { path, .. } => path,
            Mount::Internal { dest, .. } => dest,
            Mount::Symlink { link, .. } => link,
        }
    }

    /// Does the sandbox see the host's files below this mount?
    fn shows_host(&self) -> bool {
        matches!(self, Mount::Root | Mount::Bind { .. })
    }

    fn push_args(&self, out: &mut Vec<OsString>) {
        let os = OsStr::new;
        let parts: Vec<&OsStr> = match self {
            Mount::Root => vec![os("--ro-bind"), os("/"), os("/")],
            Mount::Dev => vec![os("--dev"), os("/dev")],
            Mount::Proc => vec![os("--proc"), os("/proc")],
            Mount::Tmpfs(path) => vec![os("--tmpfs"), path.as_os_str()],
            Mount::Bind { path, writable } => {
                let flag = if *writable { "--bind" } else { "--ro-bind" };
                vec![os(flag), path.as_os_str(), path.as_os_str()]
            }
            Mount::Internal { source, dest } => {
                vec![os("--ro-bind"), source.as_os_str(), dest.as_os_str()]
            }
            Mount::Null(path) => vec![os("--ro-bind"), os("/dev/null"), path.as_os_str()],
            Mount::Symlink { target, link } => {
                vec![os("--symlink"), target.as_os_str(), link.as_os_str()]
            }
        };
        out.extend(parts.into_iter().map(OsStr::to_os_string));
    }
}

/// The bubblewrap arguments, up to and including the `--` after which the caller
/// puts the program and its arguments, with the descriptors of their objects.
pub(super) fn plan(spec: &Spec<'_>) -> Result<Planned, SandboxError> {
    let mut pins = Vec::new();
    let mut checks = Checks::default();
    let init = pin(spec.init)?;
    if !init.meta.is_file() {
        return Err(SandboxError::NotAFile(init.real));
    }
    let hidden = hidden_roots()?;
    let home = match spec.home {
        Some((dir, policy)) => home(dir, policy, &hidden)?,
        None => None,
    };
    let read_only = allowed(spec.read_only, &hidden)?;
    let rw = allowed(spec.rw, &hidden)?;
    let mut sockets = Vec::new();
    for path in spec.sockets {
        sockets.push(socket(path)?);
    }
    let (denied, unchecked) = denied(spec.deny)?;
    for pinned in read_only.iter().chain(&rw) {
        let path = &pinned.real;
        if let Some(deny) = denied.iter().find(|deny| path.starts_with(&deny.real)) {
            return Err(SandboxError::InsideDenied {
                path: path.clone(),
                denied: deny.real.clone(),
            });
        }
    }
    let (isolated, bridges) = match spec.net {
        NetPlan::Bridged(bridges) => (true, checked_bridges(bridges)?),
        NetPlan::Host => (false, Vec::new()),
    };
    let cwd = pin(spec.cwd)?;

    let mut mounts = vec![Mount::Root, Mount::Dev, Mount::Proc];
    for root in &hidden {
        mounts.push(Mount::Tmpfs(root.clone()));
    }
    if hidden.iter().any(|root| root == Path::new("/run"))
        && let Some(resolv) = give_back_from_run(&mut mounts, isolated)?
    {
        checks.push(VERIFY_MOUNT, resolv.id, Some(&resolv.real));
        pins.push(resolv.file);
    }
    match home {
        Some(HomeDir::Private(dir)) => mounts.push(Mount::Tmpfs(dir)),
        Some(HomeDir::Shown(pinned)) => {
            mounts.push(Mount::Bind {
                path: pinned.real.clone(),
                writable: false,
            });
            checks.push(VERIFY_MOUNT, pinned.id, Some(&pinned.real));
            pins.push(pinned.file);
        }
        None => {}
    }
    let mut binds: Vec<Mount> = Vec::new();
    for (list, writable) in [(read_only, false), (rw, true)] {
        for pinned in list {
            binds.push(Mount::Bind {
                path: pinned.real.clone(),
                writable,
            });
            checks.push(VERIFY_MOUNT, pinned.id, Some(&pinned.real));
            pins.push(pinned.file);
        }
    }
    // An ancestor first, so a deeper bind is not covered by it.
    binds.sort_by_key(|mount| depth(mount.dest()));
    mounts.extend(binds);

    let mut masked_dirs = Vec::new();
    for pinned in denied {
        let path = pinned.real.clone();
        if !visible(&mounts, &path) {
            continue;
        }
        if pinned.meta.is_dir() {
            mounts.push(Mount::Tmpfs(path.clone()));
            masked_dirs.push(path.clone());
        } else {
            mounts.push(Mount::Null(path.clone()));
        }
        // A socket that the plan binds again over its own mask is shown on purpose.
        if !sockets.iter().any(|socket| socket.real == path) {
            checks.push(VERIFY_HIDDEN, pinned.id, Some(&path));
        }
        pins.push(pinned.file);
    }
    // SECURITY: a denied path that cannot be checked stops the sandbox unless the
    // mounts so far (with the masks) already hide it.
    if let Some(stop) = unchecked.into_iter().find(|path| path.needs_mask(&mounts)) {
        return Err(stop.err);
    }
    for pinned in sockets {
        mounts.push(Mount::Bind {
            path: pinned.real.clone(),
            writable: false,
        });
        checks.push(VERIFY_MOUNT, pinned.id, Some(&pinned.real));
        pins.push(pinned.file);
    }
    let internal = Path::new(INTERNAL_DIR);
    let init_inside = internal.join("init");
    mounts.push(Mount::Internal {
        source: init.real.clone(),
        dest: init_inside.clone(),
    });
    checks.push(VERIFY_EXE, init.id, None);
    pins.push(init.file);
    let mut listen = Vec::new();
    for (index, (inside, pinned)) in bridges.into_iter().enumerate() {
        let dest = internal.join(format!("bridge-{index}.sock"));
        let mut listen_spec = OsString::from(format!("{inside}="));
        listen_spec.push(dest.as_os_str());
        listen.push(listen_spec);
        checks.push(VERIFY_MOUNT, pinned.id, Some(&dest));
        mounts.push(Mount::Internal {
            source: pinned.real.clone(),
            dest,
        });
        pins.push(pinned.file);
    }

    let shows_host = visible(&mounts, &cwd.real);
    let cwd_ok = shows_host
        || matches!(covering(&mounts, &cwd.real), Some(Mount::Tmpfs(dir)) if *dir == cwd.real);
    if !cwd_ok {
        return Err(SandboxError::CwdHidden(cwd.real));
    }
    // A working directory in a private tmpfs (the hidden home itself) is not a host
    // folder, so there is no identity to check.
    if shows_host {
        checks.push(VERIFY_CWD, cwd.id, None);
    }
    pins.push(cwd.file);

    let mut args: Vec<OsString> = namespace_args(isolated)
        .into_iter()
        .map(OsString::from)
        .collect();
    for mount in &mounts {
        mount.push_args(&mut args);
    }
    // The masks become read-only last: a socket mount point inside a masked folder
    // is made first.
    for dir in masked_dirs {
        args.push("--remount-ro".into());
        args.push(dir.into_os_string());
    }
    args.push("--chdir".into());
    args.push(cwd.real.into_os_string());
    args.push(init_inside.into_os_string());
    args.push(BRIDGE_ARG.into());
    args.extend(checks.0);
    for spec in listen {
        args.push("--listen".into());
        args.push(spec);
    }
    args.push("--".into());
    Ok(Planned { args, pins })
}

/// The arguments of [`plan`] only.
#[cfg(test)]
pub(super) fn arguments(spec: &Spec<'_>) -> Result<Vec<OsString>, SandboxError> {
    plan(spec).map(|planned| planned.args)
}

/// The resolved hidden roots that exist. `/tmp` must exist: the sandbox keeps its
/// own files there. A root that cannot be resolved for another reason than "not
/// there" stops the sandbox: it would stay visible.
fn hidden_roots() -> Result<Vec<PathBuf>, SandboxError> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for root in HIDDEN_ROOTS {
        let real = match fs::canonicalize(root) {
            Ok(real) => real,
            Err(err) if io_not_there(&err) && root != "/tmp" => continue,
            Err(err) if io_not_there(&err) => {
                return Err(SandboxError::Missing(PathBuf::from(root)));
            }
            Err(err) => return Err(cannot_check(Path::new(root), &err)),
        };
        let is_dir = fs::metadata(&real)
            .map_err(|err| cannot_check(&real, &err))?
            .is_dir();
        if !is_dir || real == Path::new("/") || roots.contains(&real) {
            continue;
        }
        roots.push(real);
    }
    Ok(roots)
}

/// What programs need from the hidden `/run`: the NixOS system profile (its
/// programs), and with the host network the DNS file of `/etc/resolv.conf`, pinned.
fn give_back_from_run(
    mounts: &mut Vec<Mount>,
    isolated: bool,
) -> Result<Option<Pinned>, SandboxError> {
    for name in ["current-system", "booted-system"] {
        let link = Path::new("/run").join(name);
        if let Ok(target) = fs::read_link(&link) {
            mounts.push(Mount::Symlink { target, link });
        }
    }
    if isolated {
        return Ok(None);
    }
    let Some(resolv) = pin_if_there(Path::new("/etc/resolv.conf"))? else {
        return Ok(None);
    };
    if !resolv.real.starts_with("/run") || !resolv.meta.is_file() {
        return Ok(None);
    }
    mounts.push(Mount::Bind {
        path: resolv.real.clone(),
        writable: false,
    });
    Ok(Some(resolv))
}

fn absolute(path: &Path) -> Result<(), SandboxError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(SandboxError::NotAbsolute(path.to_owned()))
    }
}

/// The home folder: its resolved path for a private tmpfs
/// ([`HomePolicy::Hidden`]), pinned for a read-only bind ([`HomePolicy::ReadOnly`]).
enum HomeDir {
    Private(PathBuf),
    Shown(Pinned),
}

/// The home folder, resolved. `None` when it does not exist. A home that holds a
/// hidden root is refused: a read-only bind of it would show the other users and
/// the host `/tmp` again, and a tmpfs over `/` would hide the system.
fn home(
    dir: &Path,
    policy: HomePolicy,
    hidden: &[PathBuf],
) -> Result<Option<HomeDir>, SandboxError> {
    absolute(dir)?;
    // A private home is only a mount point in the hidden `/home` tmpfs: its path is
    // enough. A read-only home shows the host folder, so it is pinned.
    let found = match policy {
        HomePolicy::Hidden => match fs::canonicalize(dir) {
            Ok(real) => HomeDir::Private(real),
            Err(err) if io_not_there(&err) => return Ok(None),
            // A home that may exist and is not hidden would stay visible.
            Err(err) => return Err(cannot_check(dir, &err)),
        },
        HomePolicy::ReadOnly => match pin_if_there(dir)? {
            Some(pinned) => HomeDir::Shown(pinned),
            None => return Ok(None),
        },
    };
    let real = match &found {
        HomeDir::Private(real) => real.clone(),
        HomeDir::Shown(pinned) => pinned.real.clone(),
    };
    let holds = |root: &PathBuf| match policy {
        HomePolicy::Hidden => root.starts_with(&real) && *root != real,
        HomePolicy::ReadOnly => root.starts_with(&real),
    };
    if real == Path::new("/") || hidden.iter().any(holds) {
        return Err(SandboxError::AboveHidden(real));
    }
    for never in NEVER_ALLOWED {
        if real.starts_with(never) {
            return Err(SandboxError::NeverAllowed(real));
        }
    }
    Ok(Some(found))
}

/// The pinned allowed paths. Each must exist, must not hold a hidden root, and
/// must not be in `/proc`, `/dev`, or [`INTERNAL_DIR`].
fn allowed(paths: &[PathBuf], hidden: &[PathBuf]) -> Result<Vec<Pinned>, SandboxError> {
    let mut out: Vec<Pinned> = Vec::new();
    for path in paths {
        let pinned = pin(path)?;
        let real = &pinned.real;
        if real == Path::new("/") || hidden.iter().any(|root| root.starts_with(real)) {
            return Err(SandboxError::AboveHidden(pinned.real));
        }
        if NEVER_ALLOWED.iter().any(|never| real.starts_with(never))
            || real.starts_with(INTERNAL_DIR)
        {
            return Err(SandboxError::NeverAllowed(pinned.real));
        }
        if !out.iter().any(|seen| seen.real == pinned.real) {
            out.push(pinned);
        }
    }
    Ok(out)
}

/// A socket that the sandbox may use, pinned.
fn socket(path: &Path) -> Result<Pinned, SandboxError> {
    let pinned = pin(path)?;
    if !pinned.meta.file_type().is_socket() {
        return Err(SandboxError::NotASocket(pinned.real));
    }
    let real = &pinned.real;
    if NEVER_ALLOWED.iter().any(|never| real.starts_with(never)) || real.starts_with(INTERNAL_DIR) {
        return Err(SandboxError::NeverAllowed(pinned.real));
    }
    Ok(pinned)
}

/// The pinned denied paths that exist, with [`SYSTEM_SOCKETS`], ancestors first,
/// and the paths that cannot be checked. A path that is not there (`ENOENT`,
/// `ENOTDIR`) is skipped. A path that cannot be checked for another reason
/// ([`SandboxError::Unreachable`]) is an [`Unchecked`]: [`plan`] stops on it where a
/// mask would be needed. Any other error stops the sandbox here.
fn denied(paths: &[PathBuf]) -> Result<(Vec<Pinned>, Vec<Unchecked>), SandboxError> {
    let mut out: Vec<Pinned> = Vec::new();
    let mut unchecked = Vec::new();
    for path in paths {
        absolute(path)?;
    }
    let system = SYSTEM_SOCKETS.iter().map(PathBuf::from);
    for path in paths.iter().cloned().chain(system) {
        let pinned = match pin_if_there(&path) {
            Ok(Some(pinned)) => pinned,
            Ok(None) => continue,
            Err(err @ SandboxError::Unreachable { .. }) => {
                unchecked.push(Unchecked::of(&path, err));
                continue;
            }
            Err(err) => return Err(err),
        };
        if pinned.real != Path::new("/") && !out.iter().any(|seen| seen.real == pinned.real) {
            out.push(pinned);
        }
    }
    out.sort_by_key(|pinned| depth(&pinned.real));
    Ok((out, unchecked))
}

/// The bridges with their pinned sockets.
fn checked_bridges(bridges: &[Bridge]) -> Result<Vec<(u16, Pinned)>, SandboxError> {
    let mut out: Vec<(u16, Pinned)> = Vec::new();
    for bridge in bridges {
        if bridge.inside == 0 || out.iter().any(|(seen, _)| *seen == bridge.inside) {
            return Err(SandboxError::BadPort(bridge.inside));
        }
        out.push((bridge.inside, socket(&bridge.outside)?));
    }
    Ok(out)
}

fn depth(path: &Path) -> usize {
    path.components().count()
}

/// The last mount at or above `path`.
fn covering<'m>(mounts: &'m [Mount], path: &Path) -> Option<&'m Mount> {
    mounts
        .iter()
        .rev()
        .find(|mount| path.starts_with(mount.dest()))
}

/// Does the sandbox see the host's `path` through the mounts so far?
fn visible(mounts: &[Mount], path: &Path) -> bool {
    covering(mounts, path).is_some_and(Mount::shows_host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolation::linux::test_dir::TestDir;
    use std::os::unix::net::UnixListener;

    fn strings(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    /// The index of the first `flag a b…` sequence in `args`.
    fn find(args: &[String], seq: &[&str]) -> Option<usize> {
        args.windows(seq.len())
            .position(|window| window.iter().zip(seq).all(|(a, b)| a == b))
    }

    fn spec<'a>(
        init: &'a Path,
        net: &'a NetPlan,
        cwd: &'a Path,
        home: Option<(&'a Path, HomePolicy)>,
        lists: &'a [Vec<PathBuf>; 4],
    ) -> Spec<'a> {
        Spec {
            init,
            net,
            home,
            deny: &lists[0],
            read_only: &lists[1],
            rw: &lists[2],
            sockets: &lists[3],
            cwd,
        }
    }

    fn canonical(path: &Path) -> String {
        fs::canonicalize(path)
            .expect("canonical")
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn namespace_flags_come_first_and_isolate_the_network() {
        let dir = TestDir::new("bwrap-ns");
        let project = dir.mkdir("project");
        let lists = [vec![], vec![], vec![project.clone()], vec![]];
        let net = NetPlan::Bridged(Vec::new());
        let args = strings(
            &arguments(&spec(Path::new("/bin/sh"), &net, &project, None, &lists)).expect("args"),
        );
        assert_eq!(
            &args[..10],
            &[
                "--unshare-user",
                "--unshare-ipc",
                "--unshare-pid",
                "--unshare-uts",
                "--unshare-cgroup-try",
                "--unshare-net",
                "--disable-userns",
                "--die-with-parent",
                "--new-session",
                "--as-pid-1",
            ]
        );
        assert_eq!(&args[10..13], &["--ro-bind", "/", "/"]);
        assert!(find(&args, &["--dev", "/dev"]).is_some());
        assert!(find(&args, &["--proc", "/proc"]).is_some());
        assert!(find(&args, &["--tmpfs", "/tmp"]).is_some());
        assert!(find(&args, &["--tmpfs", "/run"]).is_some());
        // The init program and its marker, its checks, then `--` ends the arguments.
        let init = find(&args, &["/tmp/.apassy-sandbox/init", BRIDGE_ARG]).expect("init");
        assert!(
            args[init + 2..args.len() - 1]
                .iter()
                .all(|arg| !arg.starts_with("--") || arg.starts_with("--verify-"))
        );
        assert_eq!(args.last().map(String::as_str), Some("--"));

        let host = NetPlan::Host;
        let args = strings(
            &arguments(&spec(Path::new("/bin/sh"), &host, &project, None, &lists)).expect("args"),
        );
        assert!(!args.iter().any(|arg| arg == "--unshare-net"));
        assert!(args.iter().any(|arg| arg == "--as-pid-1"));
    }

    /// SECURITY (judge panel): denies come after every bind, sockets after the
    /// denies, and the masks become read-only last.
    #[test]
    fn the_mount_order_puts_denies_after_binds_and_sockets_after_denies() {
        let dir = TestDir::new("bwrap-order");
        let home = dir.mkdir("home");
        let project = dir.mkdir("home/work/project");
        let ssh = dir.mkdir("home/.ssh");
        let data = dir.mkdir("home/.local/share/apassy");
        let vault = dir.file("home/.local/share/apassy/vault.db", "x");
        let socket_path = data.join("broker.sock");
        let _listener = UnixListener::bind(&socket_path).expect("socket");
        let lists = [
            vec![ssh.clone(), data.clone(), vault.clone()],
            vec![],
            vec![project.clone()],
            vec![socket_path.clone()],
        ];
        let net = NetPlan::Bridged(Vec::new());
        let args = strings(
            &arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                &project,
                Some((&home, HomePolicy::ReadOnly)),
                &lists,
            ))
            .expect("args"),
        );
        let home_s = canonical(&home);
        let project_s = canonical(&project);
        let ssh_s = canonical(&ssh);
        let data_s = canonical(&data);
        let socket_s = canonical(&socket_path);
        let home_bind = find(&args, &["--ro-bind", &home_s, &home_s]).expect("home bind");
        let project_bind = find(&args, &["--bind", &project_s, &project_s]).expect("project");
        let ssh_mask = find(&args, &["--tmpfs", &ssh_s]).expect("ssh mask");
        let data_mask = find(&args, &["--tmpfs", &data_s]).expect("data mask");
        let socket_bind = find(&args, &["--ro-bind", &socket_s, &socket_s]).expect("socket");
        let remount = find(&args, &["--remount-ro", &data_s]).expect("remount");
        assert!(home_bind < project_bind);
        assert!(project_bind < ssh_mask && project_bind < data_mask);
        assert!(data_mask < socket_bind);
        assert!(socket_bind < remount);
        // The vault is in the masked data folder: it needs no mask of its own.
        let vault_s = canonical(&vault);
        assert!(find(&args, &["--ro-bind", "/dev/null", &vault_s]).is_none());
        // The home tmpfs hides /home first.
        let homes = find(&args, &["--tmpfs", "/home"]);
        if Path::new("/home").is_dir() && fs::canonicalize("/home").ok() == Some("/home".into()) {
            assert!(homes.expect("/home hidden") < home_bind);
        }
    }

    /// With the home hidden, a denied path in it is already gone: no mask, and no
    /// mount point that bubblewrap would have to make.
    #[test]
    fn denied_paths_in_a_hidden_home_need_no_mask() {
        let dir = TestDir::new("bwrap-hidden-home");
        let home = dir.mkdir("home");
        let project = dir.mkdir("home/project");
        let ssh = dir.mkdir("home/.ssh");
        let lists = [vec![ssh.clone()], vec![], vec![project.clone()], vec![]];
        let net = NetPlan::Bridged(Vec::new());
        let args = strings(
            &arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                &project,
                Some((&home, HomePolicy::Hidden)),
                &lists,
            ))
            .expect("args"),
        );
        let home_s = canonical(&home);
        let ssh_s = canonical(&ssh);
        let home_tmpfs = find(&args, &["--tmpfs", &home_s]).expect("home tmpfs");
        let project_s = canonical(&project);
        let project_bind = find(&args, &["--bind", &project_s, &project_s]).expect("project");
        assert!(home_tmpfs < project_bind);
        assert!(find(&args, &["--tmpfs", &ssh_s]).is_none());

        // The same deny with the home itself writable (a run in the home folder)
        // gets its mask.
        let lists = [vec![ssh.clone()], vec![], vec![home.clone()], vec![]];
        let args = strings(
            &arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                &home,
                Some((&home, HomePolicy::Hidden)),
                &lists,
            ))
            .expect("args"),
        );
        assert!(find(&args, &["--tmpfs", &ssh_s]).is_some());
    }

    #[test]
    fn an_allowed_path_inside_a_denied_path_is_refused() {
        let dir = TestDir::new("bwrap-inside");
        let data = dir.mkdir("data");
        let inner = dir.mkdir("data/project");
        for list in [1, 2] {
            let mut lists = [vec![data.clone()], vec![], vec![], vec![]];
            lists[list].push(inner.clone());
            let net = NetPlan::Bridged(Vec::new());
            let err = arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists,
            ))
            .expect_err("inside a denied folder");
            assert!(matches!(err, SandboxError::InsideDenied { .. }), "{err:?}");
        }
        // Equal paths too.
        let lists = [vec![data.clone()], vec![], vec![data.clone()], vec![]];
        let net = NetPlan::Host;
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::InsideDenied { .. })
        ));
    }

    /// SECURITY (judge panel): a bind of `/`, of a folder that holds a hidden root,
    /// or of the host `/proc` would undo the plan.
    #[test]
    fn an_allowed_path_above_a_hidden_root_or_in_proc_is_refused() {
        let net = NetPlan::Host;
        // `/var` holds a hidden root only when `/var/tmp` (or `/home`) is a real
        // folder under it.
        let var_holds_hidden = ["/var/tmp", "/home"].iter().any(|root| {
            fs::canonicalize(root).is_ok_and(|real| real.is_dir() && real.starts_with("/var"))
        });
        for path in ["/", "/var", "/proc", "/proc/self", "/dev", "/tmp"] {
            if !Path::new(path).exists() || (path == "/var" && !var_holds_hidden) {
                continue;
            }
            let lists = [vec![], vec![PathBuf::from(path)], vec![], vec![]];
            let err = arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists,
            ))
            .expect_err(path);
            assert!(
                matches!(
                    err,
                    SandboxError::AboveHidden(_) | SandboxError::NeverAllowed(_)
                ),
                "{path}: {err:?}"
            );
        }
        let lists = [vec![], vec![], vec![], vec![]];
        for home in ["/", "/var"] {
            if home == "/var" && !var_holds_hidden {
                continue;
            }
            let err = arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                Some((Path::new(home), HomePolicy::Hidden)),
                &lists,
            ))
            .expect_err(home);
            assert!(
                matches!(err, SandboxError::AboveHidden(_)),
                "{home}: {err:?}"
            );
        }
        if Path::new("/tmp").is_dir() {
            let err = arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                Some((Path::new("/tmp"), HomePolicy::ReadOnly)),
                &lists,
            ))
            .expect_err("a read-only home of /tmp");
            assert!(matches!(err, SandboxError::AboveHidden(_)), "{err:?}");
        }
    }

    #[test]
    fn relative_and_missing_paths_are_refused() {
        let net = NetPlan::Host;
        let lists = [vec![], vec![], vec![PathBuf::from("project")], vec![]];
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::NotAbsolute(_))
        ));
        let lists = [vec![PathBuf::from("relative")], vec![], vec![], vec![]];
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::NotAbsolute(_))
        ));
        let lists = [
            vec![],
            vec![],
            vec![PathBuf::from("/no/such/apassy/path")],
            vec![],
        ];
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::Missing(_))
        ));
        let lists = [vec![], vec![], vec![], vec![]];
        assert!(matches!(
            arguments(&spec(
                Path::new("/no/such/init"),
                &net,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::Missing(_))
        ));
        // A denied path that does not exist is fine: there is nothing to hide.
        let lists = [
            vec![PathBuf::from("/no/such/apassy/vault.db")],
            vec![],
            vec![],
            vec![],
        ];
        assert!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists
            ))
            .is_ok()
        );
    }

    #[test]
    fn a_bridge_needs_a_socket_and_a_unique_port() {
        let dir = TestDir::new("bwrap-bridge");
        let socket_path = dir.path().join("b.sock");
        let _listener = UnixListener::bind(&socket_path).expect("socket");
        let file = dir.file("not-a-socket", "x");
        let lists = [vec![], vec![], vec![], vec![]];
        let good = Bridge {
            inside: 8443,
            outside: socket_path.clone(),
        };
        let net = NetPlan::Bridged(vec![good.clone()]);
        let args = strings(
            &arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists,
            ))
            .expect("args"),
        );
        let socket_s = canonical(&socket_path);
        assert!(
            find(
                &args,
                &["--ro-bind", &socket_s, "/tmp/.apassy-sandbox/bridge-0.sock"]
            )
            .is_some()
        );
        assert!(
            find(
                &args,
                &["--listen", "8443=/tmp/.apassy-sandbox/bridge-0.sock", "--"]
            )
            .is_some()
        );

        let twice = NetPlan::Bridged(vec![good.clone(), good.clone()]);
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &twice,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::BadPort(8443))
        ));
        let zero = NetPlan::Bridged(vec![Bridge {
            inside: 0,
            outside: socket_path.clone(),
        }]);
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &zero,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::BadPort(0))
        ));
        let not_socket = NetPlan::Bridged(vec![Bridge {
            inside: 1,
            outside: file,
        }]);
        assert!(matches!(
            arguments(&spec(
                Path::new("/bin/sh"),
                &not_socket,
                Path::new("/"),
                None,
                &lists
            )),
            Err(SandboxError::NotASocket(_))
        ));
    }

    #[test]
    fn the_working_directory_must_be_visible() {
        let dir = TestDir::new("bwrap-cwd");
        let home = dir.mkdir("home");
        let elsewhere = dir.mkdir("home/elsewhere");
        let project = dir.mkdir("home/project");
        let lists = [vec![], vec![], vec![project.clone()], vec![]];
        let net = NetPlan::Bridged(Vec::new());
        let err = arguments(&spec(
            Path::new("/bin/sh"),
            &net,
            &elsewhere,
            Some((&home, HomePolicy::Hidden)),
            &lists,
        ))
        .expect_err("a working directory in the hidden home");
        assert!(matches!(err, SandboxError::CwdHidden(_)), "{err:?}");
        // The private home itself and the project are fine.
        for cwd in [&home, &project] {
            arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                cwd,
                Some((&home, HomePolicy::Hidden)),
                &lists,
            ))
            .expect("visible working directory");
        }
    }

    fn identity(path: &Path) -> String {
        Identity::of(&fs::metadata(path).expect("stat")).to_string()
    }

    /// SECURITY (bind sources): each host object of the plan has a check for the
    /// init program, with the identity of the object that was checked, between the
    /// init marker and the bridges.
    #[test]
    fn each_host_object_of_the_plan_gets_a_check_for_the_init_program() {
        let dir = TestDir::new("bwrap-checks");
        let home = dir.mkdir("home");
        let project = dir.mkdir("home/project");
        let docs = dir.mkdir("docs");
        let ssh = dir.mkdir("home/.ssh");
        let token = dir.file("home/token.txt", "x");
        let socket_path = dir.path().join("b.sock");
        let _listener = UnixListener::bind(&socket_path).expect("socket");
        let lists = [
            vec![ssh.clone(), token.clone()],
            vec![docs.clone()],
            vec![project.clone()],
            vec![socket_path.clone()],
        ];
        let net = NetPlan::Bridged(vec![Bridge {
            inside: 8443,
            outside: socket_path.clone(),
        }]);
        let planned = plan(&spec(
            Path::new("/bin/sh"),
            &net,
            &project,
            Some((&home, HomePolicy::ReadOnly)),
            &lists,
        ))
        .expect("plan");
        let args = strings(&planned.args);
        let marker = find(&args, &["/tmp/.apassy-sandbox/init", BRIDGE_ARG]).expect("init");
        let listen = find(&args, &["--listen"]).expect("listen");
        let at = |seq: &[&str]| {
            let found = find(&args, seq).unwrap_or_else(|| panic!("missing {seq:?} in {args:?}"));
            assert!(
                marker < found && found < listen,
                "{seq:?} is not an init check"
            );
        };
        for path in [&home, &project, &docs, &socket_path] {
            at(&[VERIFY_MOUNT, &identity(path), &canonical(path)]);
        }
        at(&[
            VERIFY_MOUNT,
            &identity(&socket_path),
            "/tmp/.apassy-sandbox/bridge-0.sock",
        ]);
        for path in [&ssh, &token] {
            at(&[VERIFY_HIDDEN, &identity(path), &canonical(path)]);
        }
        at(&[VERIFY_CWD, &identity(&project)]);
        at(&[VERIFY_EXE, &identity(Path::new("/bin/sh"))]);
        // The plan holds a descriptor for each object it checks.
        assert!(planned.pins.len() >= 9, "{}", planned.pins.len());
    }

    /// SECURITY (bind sources): the checks use the object that the descriptor
    /// holds, and a later swap of the path is another identity.
    #[test]
    fn a_pin_names_the_object_that_it_holds() {
        let dir = TestDir::new("bwrap-pin");
        let target = dir.mkdir("real");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let pinned = pin(&link).expect("pin");
        assert_eq!(pinned.real, fs::canonicalize(&target).expect("canonical"));
        assert_eq!(pinned.id.to_string(), identity(&target));
        assert!(pinned.meta.is_dir());

        let other = dir.mkdir("other");
        fs::remove_file(&link).expect("unlink");
        std::os::unix::fs::symlink(&other, &link).expect("swap");
        assert_ne!(pinned.id.to_string(), identity(&link));

        assert!(matches!(
            pin(Path::new("relative")),
            Err(SandboxError::NotAbsolute(_))
        ));
        assert!(matches!(
            pin(&dir.path().join("missing")),
            Err(SandboxError::Missing(_))
        ));
    }

    /// Sets the test hook of [`pin`] for one path and clears it when dropped, also
    /// when the test fails.
    struct Inject;

    impl Inject {
        fn at(path: &Path, step: Step, err: Errno) -> Inject {
            INJECTED.with(|hook| *hook.borrow_mut() = Some((path.to_owned(), step, err)));
            Inject
        }
    }

    impl Drop for Inject {
        fn drop(&mut self) {
            INJECTED.with(|hook| *hook.borrow_mut() = None);
        }
    }

    /// SECURITY: only "not there" (`ENOENT`, `ENOTDIR`) is a missing path. A denied
    /// path that may exist, cannot be checked (a symlink loop, a name too long, no
    /// permission), and would be visible stops the plan: before, it was skipped and
    /// got no mask.
    #[test]
    fn a_denied_path_that_cannot_be_checked_stops_the_plan() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = TestDir::new("bwrap-unreachable");
        let project = dir.mkdir("project");
        let file = dir.file("file", "x");
        let net = NetPlan::Host;
        let plan_with = |deny: &Path| {
            let lists = [vec![deny.to_owned()], vec![], vec![project.clone()], vec![]];
            plan(&spec(Path::new("/bin/sh"), &net, &project, None, &lists)).map(|p| p.args)
        };
        // Not there: no mask needed, the plan goes on.
        for missing in [dir.path().join("missing"), file.join("child")] {
            assert!(
                matches!(pin(&missing), Err(SandboxError::Missing(_))),
                "{}",
                missing.display()
            );
            plan_with(&missing).expect("a path that is not there needs no mask");
        }
        // A symlink loop (ELOOP) and a name longer than NAME_MAX (ENAMETOOLONG) in
        // the writable project, which the sandbox sees.
        let a = project.join("loop-a");
        let b = project.join("loop-b");
        symlink(&b, &a).expect("symlink");
        symlink(&a, &b).expect("symlink");
        let long = project.join("x".repeat(300));
        for (path, what) in [(&a, "ELOOP"), (&long, "ENAMETOOLONG")] {
            let err = pin(path).err().expect(what);
            assert!(
                matches!(&err, SandboxError::Unreachable { path: at, .. } if at == path),
                "{what}: {err:?}"
            );
            let err = plan_with(path).expect_err(what);
            assert!(
                matches!(&err, SandboxError::Unreachable { path: at, .. } if at == path),
                "{what}: {err:?}"
            );
        }
        // No permission (EACCES): a folder of the user that it may open again.
        // Root passes every permission check, so the case needs another user.
        if !rustix::process::geteuid().is_root() {
            let locked = dir.mkdir("project/locked");
            let secret = dir.file("project/locked/secret", "x");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("lock");
            let result = plan_with(&secret);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("unlock");
            let err = result.expect_err("EACCES");
            assert!(
                matches!(err, SandboxError::Unreachable { .. }),
                "EACCES: {err:?}"
            );
        }
    }

    /// A denied path that cannot be checked needs no mask where the plan hides it
    /// anyway: in the hidden home and in a hidden root (`/tmp`), as before the pins.
    /// The same paths with the home read-only stop the plan. A symlink in the hidden
    /// home whose target cannot be followed stops it too: the target may be visible.
    #[test]
    fn a_denied_path_that_cannot_be_checked_in_a_hidden_place_needs_no_mask() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = TestDir::new("bwrap-unreachable-hidden");
        let home = dir.mkdir("home");
        let project = dir.mkdir("home/project");
        let a = home.join(".loop-a");
        let b = home.join(".loop-b");
        symlink(&b, &a).expect("symlink");
        symlink(&a, &b).expect("symlink");
        let long = home.join("x".repeat(300));
        let in_tmp = dir.path().join("loop-c");
        symlink(&in_tmp, &in_tmp).expect("symlink");
        let net = NetPlan::Host;
        let plan_with = |deny: &Path, policy: Option<HomePolicy>| {
            let lists = [vec![deny.to_owned()], vec![], vec![project.clone()], vec![]];
            let home = policy.map(|policy| (home.as_path(), policy));
            plan(&spec(Path::new("/bin/sh"), &net, &project, home, &lists)).map(|p| p.args)
        };
        for path in [&a, &long] {
            assert!(matches!(pin(path), Err(SandboxError::Unreachable { .. })));
            let args = strings(&plan_with(path, Some(HomePolicy::Hidden)).expect("hidden home"));
            assert!(
                !args.iter().any(|arg| arg == text(path)),
                "no mask in a hidden home: {args:?}"
            );
            let err = plan_with(path, Some(HomePolicy::ReadOnly)).expect_err("read-only home");
            assert!(matches!(err, SandboxError::Unreachable { .. }), "{err:?}");
        }
        // `/tmp` is a hidden root; the test folder is in it.
        if canonical(dir.path()).starts_with("/tmp/") {
            plan_with(&in_tmp, None).expect("a hidden root needs no mask");
        }
        // The project is visible: the same loop there stops the plan (control).
        let c = project.join("loop-d");
        symlink(&c, &c).expect("symlink");
        assert!(matches!(
            plan_with(&c, Some(HomePolicy::Hidden)),
            Err(SandboxError::Unreachable { .. })
        ));
        if !rustix::process::geteuid().is_root() {
            let locked = dir.mkdir("home/.locked");
            let secret = dir.file("home/.locked/secret", "x");
            let outside = dir.mkdir("outside");
            let behind = dir.file("outside/secret", "x");
            let link = home.join(".link");
            symlink(&behind, &link).expect("symlink");
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("lock");
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o000)).expect("lock");
            let hidden = plan_with(&secret, Some(HomePolicy::Hidden));
            let shown = plan_with(&secret, Some(HomePolicy::ReadOnly));
            let through_link = plan_with(&link.join("x"), Some(HomePolicy::Hidden));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).expect("unlock");
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o700)).expect("unlock");
            hidden.expect("EACCES in a hidden home needs no mask");
            assert!(matches!(shown, Err(SandboxError::Unreachable { .. })));
            assert!(
                matches!(through_link, Err(SandboxError::Unreachable { .. })),
                "a symlink to a place that cannot be followed: {through_link:?}"
            );
        }
    }

    fn text(path: &Path) -> &str {
        path.to_str().expect("UTF-8 test path")
    }

    /// SECURITY: every failure of a pin of a denied path but "not there" stops the
    /// plan, at each step: the open (`EMFILE`, `ENFILE`, `ENOMEM`, `EACCES`,
    /// `ELOOP`), the `fstat`, and the name of the descriptor, where even `ENOENT`
    /// is not "not there" (the object is open). The test hook makes the errors that
    /// a test cannot make safely, such as a full descriptor table.
    #[test]
    fn each_failure_of_a_pin_but_not_there_fails_closed() {
        let dir = TestDir::new("bwrap-injected");
        let project = dir.mkdir("project");
        let secret = dir.mkdir("project/.secret");
        let secret_s = canonical(&secret);
        let net = NetPlan::Host;
        let lists = [vec![secret.clone()], vec![], vec![project.clone()], vec![]];
        let run = || plan(&spec(Path::new("/bin/sh"), &net, &project, None, &lists));
        // Control: without the hook the denied folder gets its mask.
        let args = strings(&run().expect("plan").args);
        assert!(find(&args, &["--tmpfs", &secret_s]).is_some(), "{args:?}");

        for (step, err) in [
            (Step::Open, Errno::MFILE),
            (Step::Open, Errno::NFILE),
            (Step::Open, Errno::NOMEM),
            (Step::Open, Errno::ACCESS),
            (Step::Open, Errno::LOOP),
            (Step::Open, Errno::NAMETOOLONG),
            (Step::Metadata, Errno::IO),
            (Step::Metadata, Errno::NOENT),
            (Step::ReadLink, Errno::NOENT),
            (Step::ReadLink, Errno::ACCESS),
        ] {
            let _hook = Inject::at(&secret, step, err);
            match run() {
                Err(SandboxError::Unreachable { path, reason }) => {
                    assert_eq!(path, secret, "{step:?} {err:?}");
                    assert!(!reason.is_empty());
                }
                Err(other) => panic!("{step:?} {err:?}: {other:?}"),
                Ok(_) => panic!("{step:?} {err:?}: the plan went on without the mask"),
            }
        }
        // Not there at the open: the path is skipped, with no mask.
        for err in [Errno::NOENT, Errno::NOTDIR] {
            let _hook = Inject::at(&secret, Step::Open, err);
            let args = strings(&run().expect("not there").args);
            assert!(find(&args, &["--tmpfs", &secret_s]).is_none(), "{err:?}");
        }
        // An allowed path that cannot be checked is not reported as missing either.
        let _hook = Inject::at(&project, Step::Open, Errno::MFILE);
        assert!(matches!(run(), Err(SandboxError::Unreachable { .. })));
    }

    /// An allowed symlink into a denied folder is the denied folder: refused.
    #[test]
    fn an_allowed_symlink_into_a_denied_folder_is_refused() {
        let dir = TestDir::new("bwrap-link-in");
        let data = dir.mkdir("data");
        let inner = dir.mkdir("data/inner");
        let link = dir.path().join("project");
        std::os::unix::fs::symlink(&inner, &link).expect("symlink");
        let lists = [vec![data.clone()], vec![], vec![link.clone()], vec![]];
        let net = NetPlan::Host;
        let err = arguments(&spec(
            Path::new("/bin/sh"),
            &net,
            Path::new("/"),
            None,
            &lists,
        ))
        .expect_err("a symlink into a denied folder");
        assert!(matches!(err, SandboxError::InsideDenied { .. }), "{err:?}");
    }

    #[test]
    fn a_denied_file_gets_dev_null_and_a_denied_folder_an_empty_tmpfs() {
        let dir = TestDir::new("bwrap-masks");
        let visible_dir = dir.mkdir("shown");
        let secret_dir = dir.mkdir("shown/secret");
        let secret_file = dir.file("shown/token.txt", "x");
        let lists = [
            vec![secret_dir.clone(), secret_file.clone()],
            vec![visible_dir.clone()],
            vec![],
            vec![],
        ];
        let net = NetPlan::Host;
        let args = strings(
            &arguments(&spec(
                Path::new("/bin/sh"),
                &net,
                Path::new("/"),
                None,
                &lists,
            ))
            .expect("args"),
        );
        let file_s = canonical(&secret_file);
        let dir_s = canonical(&secret_dir);
        assert!(find(&args, &["--ro-bind", "/dev/null", &file_s]).is_some());
        assert!(find(&args, &["--tmpfs", &dir_s]).is_some());
        assert!(find(&args, &["--remount-ro", &dir_s]).is_some());
    }
}
