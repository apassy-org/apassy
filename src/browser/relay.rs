//! The native messaging host: it passes each message of the extension to the browser
//! socket of the app (ADR 0021, contract section 1).
//!
//! The browser starts the host with the origin of the extension as its first
//! argument. The host accepts only [`EXTENSION_ORIGIN`]. Each message is a 32-bit length
//! in the byte order of the Mac, then that many bytes of JSON. The host checks the size
//! and that the message is a JSON object, sends it as one line on a new connection, and
//! returns the line of the app. It keeps nothing: the buffer of a response with a
//! password is erased after the write, and the output has no buffer of its own.
//!
//! The origin argument is not proof of the caller. Before a [guarded
//! command](super::wire::GUARDED_COMMANDS) (passkeys, one-time codes) the host runs
//! the caller check ([`super::caller::check_browser_parent`]); a failed check answers
//! `unsupported` and the app never sees the request.
//!
//! Before the host writes any request to the socket, or reads any answer, it
//! authenticates the app at the other end of that connection ([`check_server`]): every
//! command, login lists, suggestions and `status` included, because the host has no
//! answer of its own. A failed check answers `unsupported` and no byte of the request is
//! written. The check names the process of the connected stream, never a path:
//!
//! - macOS: the signed guard in mode `socket-server` gets a copy of the connected
//!   stream as its standard input and proves from `LOCAL_PEERTOKEN` that the peer is
//!   the signed Apassy app of the same Apassy.app and team, of this user
//!   ([`super::caller::check_server`]). A missing, unsigned or refusing guard refuses.
//! - Linux: the kernel's credentials of the connection and procfs
//!   (`caller_linux.rs`): this user and group, a stable live process named `apassy`
//!   without a tracer, and the executable `/usr/bin/apassy` when the kernel shows it.
//!   The packaged app is not dumpable, so the kernel hides its executable; that case
//!   passes under the same-user limit of ADR 0045. It does not authenticate the app
//!   against a hostile non-dumpable process of the same user.
//!
//! As a second, path-based check the socket must also be a socket of this user in a
//! real directory of this user with mode 0700, as the app makes it. On Linux the app is
//! checked again after its answer ([`super::caller::confirm_server`]).
//!
//! Debug and test builds only: a fake app of the tests passes with the explicit hook
//! [`FIXTURE_APP_ENV`], and only on the socket that [`super::wire::SOCKET_ENV`] names.
//! A release build reads neither variable.
//!
//! [`serve`] (the program) also reads the input while it waits for the app. When the
//! browser closes the input (the extension disconnected the port: the page went away,
//! the request was cancelled, or its deadline passed), the host shuts down the
//! connection to the app at once, so the app closes its owner dialog, and exits.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use zeroize::Zeroizing;

use super::caller::{ServerSeen, ServerUse};
use super::wire::{
    EXTENSION_ORIGIN, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, Peek, Response, WireError,
    is_guarded_command,
};

/// An owner check waits up to 180 s for Touch ID. The app answers after it.
const READ_TIMEOUT: Duration = Duration::from_secs(240);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// The most messages that wait while the host waits for the app. The extension sends
/// one message per port, so more is a broken or hostile sender.
const MAX_QUEUED: usize = 4;

/// Exit status when the caller is not the Apassy extension.
pub const EXIT_WRONG_CALLER: i32 = 2;
/// Exit status when the browser sends a message that is too long or cut off.
pub const EXIT_BAD_FRAME: i32 = 1;

/// The caller check of a guarded command.
type Gate<'a> = &'a dyn Fn() -> Result<(), WireError>;

/// The check of the app at the other end of the socket, before any request is written
/// to it. It gets the connected stream, the socket path and what the request can carry.
type ServerGate<'a> = &'a dyn Fn(&UnixStream, &Path, ServerUse) -> Result<ServerSeen, WireError>;

/// Debug and test builds only: set to `1`, with [`super::wire::SOCKET_ENV`] naming the
/// socket, the host accepts the fake app of a test on that socket ([`check_fixture_server`]).
/// A release build never reads it.
pub const FIXTURE_APP_ENV: &str = "APASSY_BROWSER_FIXTURE_APP";

/// The check of the app that the program uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerCheck {
    /// [`check_server`]: the only check of a release build.
    Platform,
    /// [`check_fixture_server`], for the fake app of a test.
    #[cfg(any(debug_assertions, test))]
    Fixture,
}

impl ServerCheck {
    /// The check for `socket`: [`ServerCheck::Platform`], unless a debug or test build
    /// has the hook and `socket` is the one that its override names.
    fn for_socket(socket: &Path) -> Self {
        #[cfg(any(debug_assertions, test))]
        if fixture_allowed(
            std::env::var_os(FIXTURE_APP_ENV).as_deref(),
            super::wire::socket_override().as_deref(),
            socket,
        ) {
            return Self::Fixture;
        }
        let _ = socket;
        Self::Platform
    }

    fn gate(self) -> ServerGate<'static> {
        match self {
            Self::Platform => &check_server,
            #[cfg(any(debug_assertions, test))]
            Self::Fixture => &check_fixture_server,
        }
    }
}

/// The fake app is allowed only with the hook set to exactly `1` and on the socket that
/// the debug override names.
#[cfg(any(debug_assertions, test))]
fn fixture_allowed(
    hook: Option<&std::ffi::OsStr>,
    overridden: Option<&Path>,
    socket: &Path,
) -> bool {
    hook == Some(std::ffi::OsStr::new("1")) && overridden == Some(socket)
}

/// The program `apassy-browser-host`.
pub fn main() -> i32 {
    let socket = super::wire::default_socket_path();
    let server = ServerCheck::for_socket(&socket).gate();
    // Copies of file descriptors 0 and 1 without the buffers of `Stdin` and `Stdout`, so
    // no buffer keeps a copy of a password: a save sends one, a fill gets one.
    let (Ok(stdin), Ok(stdout)) = (
        io::stdin().as_fd().try_clone_to_owned(),
        io::stdout().as_fd().try_clone_to_owned(),
    ) else {
        return EXIT_BAD_FRAME;
    };
    serve_with(
        std::env::args_os(),
        std::fs::File::from(stdin),
        std::fs::File::from(stdout),
        &socket,
        &super::caller::check_browser_parent_for_app,
        server,
    )
}

/// Serve the browser until it closes the input, one message after the other. Returns
/// the exit status. The input is read only between answers, so the host notices a
/// closed input only after the current answer; the program uses [`serve`].
pub fn run(
    args: impl IntoIterator<Item = OsString>,
    mut input: impl Read,
    mut output: impl Write,
    socket: &Path,
) -> i32 {
    run_with(
        args,
        &mut input,
        &mut output,
        socket,
        &super::caller::check_browser_parent_for_app,
        &check_server,
    )
}

/// Unit-test host path: keep the real browser-parent check, but accept the fake app
/// that owns the test socket after the socket and peer checks pass.
#[cfg(all(test, feature = "vault"))]
pub(crate) fn run_fixture(
    args: impl IntoIterator<Item = OsString>,
    mut input: impl Read,
    mut output: impl Write,
    socket: &Path,
) -> i32 {
    run_with(
        args,
        &mut input,
        &mut output,
        socket,
        &super::caller::check_browser_parent_for_app,
        &check_fixture_server,
    )
}

fn run_with(
    args: impl IntoIterator<Item = OsString>,
    mut input: impl Read,
    mut output: impl Write,
    socket: &Path,
    gate: Gate<'_>,
    server: ServerGate<'_>,
) -> i32 {
    if let Err(status) = check_args(args) {
        return status;
    }
    loop {
        let message = match read_frame(&mut input) {
            Ok(Some(message)) => message,
            Ok(None) => return 0,
            Err(_) => return EXIT_BAD_FRAME,
        };
        let answer = answer_with(&message, socket, gate, server, None);
        if write_frame(&mut output, &answer).is_err() {
            return 0;
        }
    }
}

/// Like [`run`], but a thread reads the input while the host waits for the app. When
/// the input ends, or a message is too long or cut off, the host shuts down the
/// connection to the app at once, answers nothing more, and returns: 0 for the end of
/// the input, [`EXIT_BAD_FRAME`] for a bad message. Messages that waited are dropped
/// unanswered, because the browser no longer listens.
///
/// The reading thread ends with the input. In the program it ends with the process.
pub fn serve(
    args: impl IntoIterator<Item = OsString>,
    input: impl Read + Send + 'static,
    output: impl Write,
    socket: &Path,
) -> i32 {
    serve_with(
        args,
        input,
        output,
        socket,
        &super::caller::check_browser_parent_for_app,
        &check_server,
    )
}

fn serve_with(
    args: impl IntoIterator<Item = OsString>,
    mut input: impl Read + Send + 'static,
    mut output: impl Write,
    socket: &Path,
    gate: Gate<'_>,
    server: ServerGate<'_>,
) -> i32 {
    if let Err(status) = check_args(args) {
        return status;
    }
    let watch = Arc::new(Watch::default());
    let (sender, receiver) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(MAX_QUEUED);
    let reader = Arc::clone(&watch);
    let spawned = std::thread::Builder::new()
        .name("apassy-browser-host-input".to_owned())
        .spawn(move || {
            loop {
                match read_frame(&mut input) {
                    Ok(Some(message)) => match sender.try_send(message) {
                        Ok(()) => {}
                        Err(TrySendError::Full(_)) => return reader.close(EXIT_BAD_FRAME),
                        Err(TrySendError::Disconnected(_)) => return,
                    },
                    Ok(None) => return reader.close(0),
                    Err(_) => return reader.close(EXIT_BAD_FRAME),
                }
            }
        });
    if spawned.is_err() {
        return EXIT_BAD_FRAME;
    }
    loop {
        let next = receiver.recv();
        if let Some(status) = watch.closed() {
            return status;
        }
        let Ok(message) = next else {
            // The reader ended without a status: it cannot happen, but end cleanly.
            return watch.closed().unwrap_or(0);
        };
        let answer = answer_with(&message, socket, gate, server, Some(&watch));
        drop(message);
        if let Some(status) = watch.closed() {
            return status;
        }
        if write_frame(&mut output, &answer).is_err() {
            return 0;
        }
    }
}

fn check_args(args: impl IntoIterator<Item = OsString>) -> Result<(), i32> {
    let mut args = args.into_iter().skip(1);
    if args.next().as_deref() != Some(EXTENSION_ORIGIN.as_ref()) {
        eprintln!("apassy-browser-host: only the Apassy browser extension can start this program.");
        return Err(EXIT_WRONG_CALLER);
    }
    Ok(())
}

/// The state that the input thread shares with the host: whether the input ended, and
/// the connection to the app that waits for an answer.
#[derive(Default)]
struct Watch {
    state: Mutex<WatchState>,
}

#[derive(Default)]
struct WatchState {
    /// The exit status, once the input ended or broke.
    closed: Option<i32>,
    /// A copy of the connection to the app, while the host waits on it.
    stream: Option<UnixStream>,
}

impl Watch {
    fn lock(&self) -> std::sync::MutexGuard<'_, WatchState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closed(&self) -> Option<i32> {
        self.lock().closed
    }

    /// The input ended: shut down the current connection, so the blocked read of the
    /// host returns and the app sees the hang-up.
    fn close(&self, status: i32) {
        let mut state = self.lock();
        state.closed.get_or_insert(status);
        if let Some(stream) = state.stream.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Watch `stream` while the host waits on it. False when the input already ended.
    fn attach(&self, stream: &UnixStream) -> bool {
        let mut state = self.lock();
        if state.closed.is_some() {
            return false;
        }
        match stream.try_clone() {
            Ok(copy) => {
                state.stream = Some(copy);
                true
            }
            Err(_) => false,
        }
    }

    fn detach(&self) {
        self.lock().stream = None;
    }
}

/// Detaches the connection from the watch when the exchange ends, on every path.
struct Attached<'a>(Option<&'a Watch>);

impl Drop for Attached<'_> {
    fn drop(&mut self) {
        if let Some(watch) = self.0 {
            watch.detach();
        }
    }
}

/// The answer to one message, for the fake app of a unit test.
#[cfg(all(test, feature = "vault"))]
fn answer(
    message: &[u8],
    socket: &Path,
    gate: Gate<'_>,
    watch: Option<&Watch>,
) -> Zeroizing<Vec<u8>> {
    answer_with(message, socket, gate, &check_fixture_server, watch)
}

/// The answer to one message: the line of the app, or an error of the host.
fn answer_with(
    message: &[u8],
    socket: &Path,
    gate: Gate<'_>,
    server: ServerGate<'_>,
    watch: Option<&Watch>,
) -> Zeroizing<Vec<u8>> {
    let Some(mut line) = request_line(message) else {
        return encode(&Response::error(
            "bad_request",
            "The request is not a JSON object.",
        ));
    };
    #[derive(serde::Deserialize)]
    struct Gesture {
        #[serde(default)]
        trusted_gesture: bool,
        #[serde(default)]
        owner_window_host: u32,
        #[serde(default)]
        host_connection: Option<String>,
    }
    let gesture = match serde_json::from_slice::<Gesture>(&line) {
        Ok(g) if g.owner_window_host == 0 && g.host_connection.is_none() => g,
        _ => {
            return encode(&Response::error(
                "bad_request",
                "A browser cannot supply host provenance.",
            ));
        }
    };
    let peek = serde_json::from_slice::<Peek>(&line);
    // Independent of the guarded list: every request goes only to a checked app.
    let use_ = ServerUse::of(match &peek {
        Ok(Peek { cmd: Some(cmd) }) => Some(cmd.as_str()),
        _ => None,
    });
    match peek {
        Ok(Peek { cmd: Some(cmd) }) if is_guarded_command(&cmd) => {
            if let Err(error) = gate() {
                return encode(&Response::from(error));
            }
            if gesture.trusted_gesture {
                // Append inside the checked object without parsing/copying secrets.
                let end = line.iter().rposition(|b| *b == b'}').expect("JSON object");
                line.truncate(end);
                line.extend_from_slice(b",\"owner_window_host\":1}");
            }
        }
        Ok(_) => {}
        Err(_) => {
            return encode(&Response::error(
                "bad_request",
                "The request is not valid browser wire JSON.",
            ));
        }
    }
    // Normal passkey packets need no bypass field. Their random request ID also
    // binds a later owner-approved retry on this same native connection.
    #[derive(serde::Deserialize)]
    struct PasskeyBinding {
        cmd: String,
        rid: String,
        #[serde(default)]
        bypass_nonce: Option<String>,
    }
    if let Ok(binding) = serde_json::from_slice::<PasskeyBinding>(&line)
        && matches!(binding.cmd.as_str(), "passkey_get" | "passkey_create")
        && binding.bypass_nonce.is_none()
        && super::wire::is_request_id(&binding.rid)
    {
        let end = line.iter().rposition(|b| *b == b'}').expect("JSON object");
        line.truncate(end);
        // is_request_id restricts the value to UUID characters.
        line.extend_from_slice(format!(",\"bypass_nonce\":\"{}\"}}", binding.rid).as_bytes());
    }
    // One ID per native-messaging process, never supplied by the extension.
    // Together with the random nonce this binds retries to the same open port.
    if let Ok(Peek { cmd: Some(cmd) }) = serde_json::from_slice::<Peek>(&line)
        && matches!(
            cmd.as_str(),
            "passkey_get" | "passkey_create" | "fill_code" | "bypass_request"
        )
    {
        static CONNECTION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let connection = CONNECTION.get_or_init(|| {
            format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            )
        });
        let end = line.iter().rposition(|b| *b == b'}').expect("JSON object");
        line.truncate(end);
        line.extend_from_slice(format!(",\"host_connection\":\"{connection}\"}}").as_bytes());
    }
    match exchange(socket, &line, server, use_, watch) {
        Ok(answer) => answer,
        Err(error) => encode(&Response::from(error)),
    }
}

/// The check of the app at the other end of the connected `stream` (module docs). Fails
/// closed: any error refuses.
pub fn check_server(
    stream: &UnixStream,
    socket: &Path,
    use_: ServerUse,
) -> Result<ServerSeen, WireError> {
    check_socket_place(socket).map_err(|_| super::caller::unverified_server())?;
    super::caller::check_server(stream, use_)
}

/// Debug and test builds: the fake app of a test, on the socket that the debug override
/// names ([`ServerCheck::for_socket`]). The socket and directory check still runs, and
/// on Linux the kernel's user of the connection must be this user. It proves nothing
/// about the program, so a release build has no such check.
#[cfg(any(debug_assertions, test))]
fn check_fixture_server(
    stream: &UnixStream,
    socket: &Path,
    _use: ServerUse,
) -> Result<ServerSeen, WireError> {
    check_socket_place(socket).map_err(|_| super::caller::unverified_server())?;
    #[cfg(target_os = "linux")]
    {
        let peer = rustix::net::sockopt::socket_peercred(stream)
            .map_err(|_| super::caller::unverified_server())?;
        if peer.uid != rustix::process::geteuid() {
            return Err(super::caller::unverified_server());
        }
    }
    let _ = stream;
    Ok(ServerSeen::default())
}

/// The socket is a socket of this user, in a real directory of this user that only this
/// user can enter (mode 0700, as `crate::broker::server::prepare_directory` makes it).
/// A path check only: it runs beside the check of the connection, never instead of it.
fn check_socket_place(socket: &Path) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let refused = || io::Error::new(io::ErrorKind::PermissionDenied, "unverified socket");
    let uid = rustix::process::geteuid().as_raw();
    let parent = socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(refused)?;
    let directory = std::fs::symlink_metadata(parent)?;
    if !directory.file_type().is_dir() || directory.uid() != uid || directory.mode() & 0o077 != 0 {
        return Err(refused());
    }
    let file = std::fs::symlink_metadata(socket)?;
    if !file.file_type().is_socket() || file.uid() != uid {
        return Err(refused());
    }
    Ok(())
}

/// The message as one line for the socket, when it is a JSON object. The check parses
/// without a copy of any value (`IgnoredAny`), because a save has a password. A JSON
/// string cannot hold a raw line break, so each line break is white space between
/// tokens and becomes a space.
fn request_line(message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    serde_json::from_slice::<serde::de::IgnoredAny>(message).ok()?;
    let first = message.iter().find(|byte| !byte.is_ascii_whitespace())?;
    if *first != b'{' {
        return None;
    }
    let mut line = Zeroizing::new(Vec::with_capacity(message.len() + 32));
    line.extend(message.iter().map(|byte| match byte {
        b'\n' | b'\r' => b' ',
        other => *other,
    }));
    Some(line)
}

/// Send one line to the app and read its line back. The app is checked on the connected
/// stream after the connection and before any byte is written, and on Linux again after
/// its answer, before the answer is passed on.
fn exchange(
    socket: &Path,
    line: &[u8],
    server: ServerGate<'_>,
    use_: ServerUse,
    watch: Option<&Watch>,
) -> Result<Zeroizing<Vec<u8>>, WireError> {
    let cancelled = || WireError::new("cancelled", "The browser closed the request.");
    if watch.is_some_and(|watch| watch.closed().is_some()) {
        return Err(cancelled());
    }
    let mut stream = UnixStream::connect(socket).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            WireError::new("not_running", "Open Apassy to fill logins.")
        }
        _ => WireError::new(
            "not_running",
            format!("Apassy cannot be reached: {err}. Open Apassy to fill logins."),
        ),
    })?;
    // From here the input thread can shut the connection down. Then the read below
    // ends at once, and the app sees the hang-up.
    let _attached = Attached(watch);
    if watch.is_some_and(|watch| !watch.attach(&stream)) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(cancelled());
    }
    let seen = match server(&stream, socket, use_) {
        Ok(seen) => seen,
        Err(error) => {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(error);
        }
    };
    // The browser may have closed the request while the check ran: nothing is sent.
    if watch.is_some_and(|watch| watch.closed().is_some()) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(cancelled());
    }
    let failed = |err: io::Error| {
        WireError::new(
            "stopped",
            format!("The connection to Apassy failed: {err}. Nothing was filled."),
        )
    };
    stream
        .set_read_timeout(Some(READ_TIMEOUT))
        .map_err(failed)?;
    stream
        .set_write_timeout(Some(WRITE_TIMEOUT))
        .map_err(failed)?;
    let mut request = Zeroizing::new(Vec::with_capacity(line.len() + 1));
    request.extend_from_slice(line);
    request.push(b'\n');
    stream.write_all(&request).map_err(failed)?;
    stream.flush().map_err(failed)?;
    // The line can hold a password. The buffer has its full size from the start, so it
    // never moves to a larger allocation, and it is erased on drop. No reader buffer
    // keeps a copy.
    let mut answer = Zeroizing::new(vec![0u8; MAX_RESPONSE_BYTES + 1]);
    let mut filled = 0;
    let end = loop {
        if filled == answer.len() {
            return Err(WireError::new(
                "bad_response",
                "The answer of Apassy is too large.",
            ));
        }
        match stream.read(&mut answer[filled..]) {
            Ok(0) => {
                return Err(WireError::new(
                    "stopped",
                    "Apassy stopped before it answered. Nothing was filled.",
                ));
            }
            Ok(count) => {
                if let Some(at) = answer[filled..filled + count]
                    .iter()
                    .position(|byte| *byte == b'\n')
                {
                    break filled + at;
                }
                filled += count;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(WireError::new(
                    "timeout",
                    "Apassy did not answer in time. Nothing was filled.",
                ));
            }
            Err(err) => return Err(failed(err)),
        }
    };
    answer.truncate(end);
    // The answer is passed on only from the app that the check saw (Linux).
    if let Err(error) = super::caller::confirm_server(&stream, &seen) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(error);
    }
    Ok(answer)
}

fn encode(response: &Response) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(serde_json::to_vec(response).unwrap_or_else(|_| {
        br#"{"ok":false,"code":"stopped","message":"The host failed.","data":{"type":"none"}}"#
            .to_vec()
    }))
}

/// Read one message. `None` when the browser closed the input between messages.
pub fn read_frame(input: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut length = [0u8; 4];
    let mut filled = 0;
    while filled < length.len() {
        match input.read(&mut length[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled += count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the message is too long",
        ));
    }
    // The message of a save has a password.
    let mut message = Zeroizing::new(vec![0u8; length]);
    input.read_exact(&mut message)?;
    Ok(Some(message))
}

/// Write one message: its length in the byte order of the Mac, then the bytes.
pub fn write_frame(output: &mut impl Write, message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the message is too long"))?;
    output.write_all(&length.to_ne_bytes())?;
    output.write_all(message)?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn frame(message: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(&mut out, message).unwrap();
        out
    }

    fn frames(mut bytes: &[u8]) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        while let Some(message) = read_frame(&mut bytes).unwrap() {
            out.push(serde_json::from_slice(&message).unwrap());
        }
        out
    }

    fn args(origin: &str) -> Vec<OsString> {
        vec![
            OsString::from("apassy-browser-host"),
            OsString::from(origin),
        ]
    }

    #[test]
    fn another_caller_gets_nothing() {
        let mut out = Vec::new();
        let status = run(
            args("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"),
            Cursor::new(frame(br#"{"v":1,"cmd":"status"}"#)),
            &mut out,
            Path::new("/nonexistent/browser.sock"),
        );
        assert_eq!(status, EXIT_WRONG_CALLER);
        assert!(out.is_empty());
        let status = run(
            vec![OsString::from("apassy-browser-host")],
            Cursor::new(Vec::new()),
            &mut out,
            Path::new("/nonexistent/browser.sock"),
        );
        assert_eq!(status, EXIT_WRONG_CALLER);
    }

    #[test]
    fn no_app_gives_not_running() {
        let mut out = Vec::new();
        let status = run(
            args(EXTENSION_ORIGIN),
            Cursor::new(frame(br#"{"v":1,"cmd":"status"}"#)),
            &mut out,
            Path::new("/nonexistent/browser.sock"),
        );
        assert_eq!(status, 0);
        let answers = frames(&out);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0]["code"], "not_running");
    }

    #[test]
    fn a_message_that_is_not_an_object_is_refused_by_the_host() {
        let mut out = Vec::new();
        let mut input = frame(b"[1,2]");
        input.extend(frame(b"not json"));
        run(
            args(EXTENSION_ORIGIN),
            Cursor::new(input),
            &mut out,
            Path::new("/nonexistent/browser.sock"),
        );
        let answers = frames(&out);
        assert_eq!(answers.len(), 2);
        assert!(answers.iter().all(|a| a["code"] == "bad_request"));
    }

    #[test]
    fn the_fixture_app_needs_the_hook_and_the_debug_socket_override() {
        use std::ffi::OsStr;
        let socket = Path::new("/tmp/apassy-test/browser.sock");
        let other = Path::new("/home/owner/.local/share/apassy/browser.sock");
        assert!(fixture_allowed(Some(OsStr::new("1")), Some(socket), socket));
        for (hook, overridden, used) in [
            (None, Some(socket), socket),
            (Some(OsStr::new("0")), Some(socket), socket),
            (Some(OsStr::new("yes")), Some(socket), socket),
            (Some(OsStr::new("")), Some(socket), socket),
            // The default path of the data folder is never a fixture.
            (Some(OsStr::new("1")), None, other),
            // The host uses another socket than the override names.
            (Some(OsStr::new("1")), Some(socket), other),
        ] {
            assert!(
                !fixture_allowed(hook, overridden, used),
                "{hook:?} {overridden:?} {used:?}"
            );
        }
        // Without the hook in the environment of this test, the program check is used.
        if std::env::var_os(FIXTURE_APP_ENV).is_none() {
            assert_eq!(ServerCheck::for_socket(socket), ServerCheck::Platform);
            assert_eq!(ServerCheck::for_socket(other), ServerCheck::Platform);
        }
    }

    #[test]
    fn the_host_refuses_without_a_verified_app_and_never_reaches_a_missing_one() {
        // `run` always uses the program check; no app gives not_running, as before.
        let mut out = Vec::new();
        run(
            args(EXTENSION_ORIGIN),
            Cursor::new(frame(
                br#"{"v":1,"cmd":"logins","url":"https://a.example"}"#,
            )),
            &mut out,
            Path::new("/nonexistent/browser.sock"),
        );
        assert_eq!(frames(&out)[0]["code"], "not_running");
    }

    #[test]
    fn a_request_line_is_one_line_of_the_same_json() {
        let line = request_line(b"{\"v\":1,\n \"cmd\":\"status\"}\r\n").unwrap();
        assert!(!line.contains(&b'\n') && !line.contains(&b'\r'));
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["cmd"], "status");
        assert!(request_line(b"[1]").is_none());
        assert!(
            request_line(b"{\"a\":\"x\ny\"}").is_none(),
            "a raw line break in a string"
        );
        assert!(request_line(b"{} {}").is_none());
    }

    #[test]
    fn a_long_or_cut_message_closes_the_host() {
        let mut too_long = ((MAX_REQUEST_BYTES + 1) as u32).to_ne_bytes().to_vec();
        too_long.extend(vec![b' '; 16]);
        let status = run(
            args(EXTENSION_ORIGIN),
            Cursor::new(too_long),
            Vec::new(),
            Path::new("/nonexistent/browser.sock"),
        );
        assert_eq!(status, EXIT_BAD_FRAME);
        let mut cut = frame(br#"{"v":1,"cmd":"status"}"#);
        cut.truncate(10);
        let status = run(
            args(EXTENSION_ORIGIN),
            Cursor::new(cut),
            Vec::new(),
            Path::new("/nonexistent/browser.sock"),
        );
        assert_eq!(status, EXIT_BAD_FRAME);
    }

    /// Tests with a socket of a fake app. `tempfile` comes with the vault feature.
    #[cfg(feature = "vault")]
    mod with_app {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::thread;
        use std::time::Duration;

        use super::*;

        /// A temporary folder that only this user can enter, as the app makes the
        /// folder of its socket: the host checks it.
        fn private_dir() -> tempfile::TempDir {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            dir
        }

        #[test]
        fn each_message_goes_to_the_app_on_its_own_connection() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = thread::spawn(move || {
                let mut seen = Vec::new();
                for _ in 0..2 {
                    let (stream, _) = listener.accept().unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut line = Vec::new();
                    BufReader::new(stream).read_until(b'\n', &mut line).unwrap();
                    let request: serde_json::Value = serde_json::from_slice(&line).unwrap();
                    seen.push(request["cmd"].as_str().unwrap().to_owned());
                    writer
                        .write_all(
                            b"{\"ok\":true,\"code\":\"ok\",\"message\":\"Done.\",\"data\":{\"type\":\"none\"}}\n",
                        )
                        .unwrap();
                }
                seen
            });
            let mut input = frame(br#"{"v":1,"cmd":"status"}"#);
            input.extend(frame(br#"{"v":1,"cmd":"show"}"#));
            let mut out = Vec::new();
            let status = run_with(
                args(EXTENSION_ORIGIN),
                Cursor::new(input),
                &mut out,
                &socket,
                &|| Ok(()),
                &check_fixture_server,
            );
            assert_eq!(status, 0);
            assert_eq!(server.join().unwrap(), vec!["status", "show"]);
            let answers = frames(&out);
            assert_eq!(answers.len(), 2);
            assert!(answers.iter().all(|a| a["ok"] == true));
        }

        #[test]
        fn an_app_that_closes_without_an_answer_gives_stopped() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut line = Vec::new();
                BufReader::new(stream).read_until(b'\n', &mut line).unwrap();
            });
            let mut out = Vec::new();
            run_with(
                args(EXTENSION_ORIGIN),
                Cursor::new(frame(br#"{"v":1,"cmd":"status"}"#)),
                &mut out,
                &socket,
                &|| Ok(()),
                &check_fixture_server,
            );
            server.join().unwrap();
            assert_eq!(frames(&out)[0]["code"], "stopped");
        }

        const PASSKEY_GET: &[u8] = br#"{"v":1,"cmd":"passkey_get","rid":"00000000-0000-4000-8000-000000000000","origin":"https://example.com","rp_id":"example.com","client_data_json":"e30=","allowed":[]}"#;

        #[test]
        fn every_window_command_requires_the_host_caller_check_and_cannot_forge_its_marker() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let checks = std::cell::Cell::new(0);
            let refuse = || {
                checks.set(checks.get() + 1);
                Err(WireError::new("unsupported", "Synthetic caller refused."))
            };
            for cmd in [
                "fill",
                "save",
                "create",
                "update",
                "fill_code",
                "passkey_get",
                "passkey_create",
            ] {
                for gesture in [false, true] {
                    let packet = serde_json::to_vec(&serde_json::json!({
                        "v": 1, "cmd": cmd, "trusted_gesture": gesture,
                    }))
                    .unwrap();
                    let before = checks.get();
                    let response: serde_json::Value =
                        serde_json::from_slice(&answer(&packet, &socket, &refuse, None)).unwrap();
                    assert_eq!(response["code"], "unsupported", "{cmd}");
                    assert_eq!(checks.get(), before + 1, "{cmd}");
                    assert!(listener.accept().is_err());
                }
                let forged = serde_json::to_vec(&serde_json::json!({
                    "v": 1, "cmd": cmd, "trusted_gesture": true, "owner_window_host": 1,
                }))
                .unwrap();
                let response: serde_json::Value =
                    serde_json::from_slice(&answer(&forged, &socket, &refuse, None)).unwrap();
                assert_eq!(response["code"], "bad_request", "{cmd}");
                assert!(listener.accept().is_err());
            }
        }

        #[test]
        fn a_guarded_command_reaches_the_app_only_after_the_caller_check() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let refuse: Gate<'_> = &|| Err(WireError::new("unsupported", "No."));
            let refused = answer(PASSKEY_GET, &socket, refuse, None);
            let refused: serde_json::Value = serde_json::from_slice(&refused).unwrap();
            assert_eq!(refused["code"], "unsupported");
            assert!(listener.accept().is_err(), "the app saw a refused request");
            // The legacy commands need no caller check.
            let server = thread::spawn(move || {
                listener.set_nonblocking(false).unwrap();
                let mut seen = Vec::new();
                for _ in 0..2 {
                    let (stream, _) = listener.accept().unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut line = Vec::new();
                    BufReader::new(stream).read_until(b'\n', &mut line).unwrap();
                    let request: serde_json::Value = serde_json::from_slice(&line).unwrap();
                    if request["cmd"] == "passkey_get" {
                        assert_eq!(request["bypass_nonce"], request["rid"]);
                        assert!(request["host_connection"].as_str().is_some());
                    } else {
                        assert!(request.get("bypass_nonce").is_none());
                    }
                    seen.push(request["cmd"].as_str().unwrap().to_owned());
                    writer
                        .write_all(b"{\"ok\":true,\"code\":\"ok\",\"message\":\"\",\"data\":{\"type\":\"none\"}}\n")
                        .unwrap();
                }
                seen
            });
            let checks = std::cell::Cell::new(0);
            let allow = || {
                checks.set(checks.get() + 1);
                Ok(())
            };
            answer(br#"{"v":1,"cmd":"status"}"#, &socket, &allow, None);
            assert_eq!(checks.get(), 0);
            answer(PASSKEY_GET, &socket, &allow, None);
            assert_eq!(checks.get(), 1);
            assert_eq!(server.join().unwrap(), vec!["status", "passkey_get"]);
            // A command that cannot be read is answered by the host.
            let bad = answer(br#"{"v":1,"cmd":7}"#, &socket, &allow, None);
            let bad: serde_json::Value = serde_json::from_slice(&bad).unwrap();
            assert_eq!(bad["code"], "bad_request");
        }

        const SAVE: &[u8] = br#"{"v":1,"cmd":"save","url":"https://a.example/login","title":"Synthetic","username":"synthetic","password":"relay-save-canary-0123456789"}"#;
        const UPDATE: &[u8] = br#"{"v":1,"cmd":"update","url":"https://a.example/login","item":1,"username":"synthetic","password":"relay-update-canary-0123456789"}"#;

        /// A fake app that takes one connection and returns every byte it got, without
        /// an answer. It reads until the host closes the connection.
        fn record_one(listener: UnixListener) -> thread::JoinHandle<Vec<u8>> {
            let all = record(listener, 1);
            thread::spawn(move || all.join().unwrap().concat())
        }

        /// Like [`record_one`] for `count` connections, one after the other.
        fn record(listener: UnixListener, count: usize) -> thread::JoinHandle<Vec<Vec<u8>>> {
            thread::spawn(move || {
                (0..count)
                    .map(|_| {
                        let (mut stream, _) = listener.accept().unwrap();
                        // macOS refuses the option (EINVAL) on a connection that the
                        // host already shut down: that is the refusal this records.
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let mut all = Vec::new();
                        let _ = stream.read_to_end(&mut all);
                        all
                    })
                    .collect()
            })
        }

        /// Every command of the wire, and a request whose command the host cannot name.
        const ALL_COMMANDS: &[&str] = &[
            "agent_wait",
            "agent_blocked",
            "agent_poll",
            "bypass_status",
            "bypass_request",
            "bypass_end",
            "status",
            "show",
            "logins",
            "fill",
            "suggestions",
            "update",
            "save",
            "create",
            "passkey_get",
            "passkey_create",
            "fill_code",
            "no_such_command",
        ];

        #[test]
        fn every_request_goes_only_to_an_app_that_passes_the_server_check() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let allow: Gate<'_> = &|| Ok(());
            let uses = std::cell::RefCell::new(Vec::new());
            let refuse = |_: &UnixStream, _: &Path, use_: ServerUse| {
                uses.borrow_mut().push(use_);
                Err(crate::browser::caller::unverified_server())
            };
            let mut packets: Vec<Vec<u8>> = ALL_COMMANDS
                .iter()
                .map(|cmd| {
                    serde_json::to_vec(&serde_json::json!({
                        "v": 1, "cmd": cmd, "rid": "00000000-0000-4000-8000-000000000000",
                        "url": "https://a.example/login", "item": 1, "username": "synthetic",
                        "password": "relay-canary-0123456789",
                    }))
                    .unwrap()
                })
                .collect();
            packets.push(SAVE.to_vec());
            packets.push(UPDATE.to_vec());
            packets.push(br#"{"v":1}"#.to_vec());
            for packet in &packets {
                let listener = UnixListener::bind(&socket).unwrap();
                let server = record_one(listener);
                let before = uses.borrow().len();
                let response: serde_json::Value =
                    serde_json::from_slice(&answer_with(packet, &socket, allow, &refuse, None))
                        .unwrap();
                let shown = String::from_utf8_lossy(packet).into_owned();
                assert_eq!(response["code"], "unsupported", "{shown}: {response}");
                assert!(
                    response["message"]
                        .as_str()
                        .unwrap()
                        .contains("cannot verify the app"),
                    "{response}"
                );
                assert_eq!(uses.borrow().len(), before + 1, "{shown}");
                let seen = server.join().unwrap();
                assert!(
                    seen.is_empty(),
                    "the unverified app got bytes for {shown}: {seen:?}"
                );
                std::fs::remove_file(&socket).unwrap();
            }
            // Only the four commands without a credential are checked as `Status`.
            let status: Vec<_> = ALL_COMMANDS
                .iter()
                .zip(uses.borrow().iter())
                .filter(|(_, use_)| **use_ == ServerUse::Status)
                .map(|(cmd, _)| *cmd)
                .collect();
            assert_eq!(status, ["bypass_status", "bypass_end", "status", "show"]);
            assert!(
                uses.borrow()[ALL_COMMANDS.len()..]
                    .iter()
                    .all(|use_| *use_ == ServerUse::Credentials),
                "save, update and a request without a command"
            );
            // An app that passes gets the line; this one closes without an answer.
            let listener = UnixListener::bind(&socket).unwrap();
            let server = thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut line = Vec::new();
                BufReader::new(stream).read_until(b'\n', &mut line).unwrap();
                line
            });
            let pass = |_: &UnixStream, _: &Path, _: ServerUse| Ok(ServerSeen::default());
            let response: serde_json::Value =
                serde_json::from_slice(&answer_with(SAVE, &socket, allow, &pass, None)).unwrap();
            assert_eq!(response["code"], "stopped", "{response}");
            let seen = server.join().unwrap();
            assert!(seen.starts_with(b"{\"v\":1,\"cmd\":\"save\""), "{seen:?}");
        }

        #[test]
        fn the_program_check_refuses_a_planted_app_of_the_same_user() {
            // A same-user socket of this test program in a correct 0700 folder: the
            // place passes, the program does not. macOS: this test program is in no
            // Apassy.app, so it has no guard (and a debug guard of the environment is
            // unsigned and refuses). Linux: the kernel names this test program as the
            // listener, which is not /usr/bin/apassy.
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = record(listener, 3);
            for use_ in [ServerUse::Status, ServerUse::Credentials] {
                let stream = UnixStream::connect(&socket).unwrap();
                let refused = check_server(&stream, &socket, use_).unwrap_err();
                assert_eq!(refused.code, "unsupported", "{use_:?}");
                // The fixture check of a test passes on the same socket.
                assert!(check_fixture_server(&stream, &socket, use_).is_ok());
            }
            // Through the host: the planted app never sees a byte.
            let response: serde_json::Value = serde_json::from_slice(&answer_with(
                br#"{"v":1,"cmd":"status"}"#,
                &socket,
                &|| Ok(()),
                &check_server,
                None,
            ))
            .unwrap();
            assert_eq!(response["code"], "unsupported", "{response}");
            let seen = server.join().unwrap();
            assert!(seen.iter().all(Vec::is_empty), "{seen:?}");
        }

        #[test]
        fn the_server_check_refuses_an_open_directory_and_a_link() {
            use std::os::unix::fs::PermissionsExt;
            let dir = private_dir();
            let open = dir.path().join("open");
            std::fs::create_dir(&open).unwrap();
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
            let socket = open.join("browser.sock");
            let _listener = UnixListener::bind(&socket).unwrap();
            let stream = UnixStream::connect(&socket).unwrap();
            type Check = fn(&UnixStream, &Path, ServerUse) -> Result<ServerSeen, WireError>;
            for check in [check_server as Check, check_fixture_server] {
                let refused = check(&stream, &socket, ServerUse::Status).unwrap_err();
                assert_eq!(refused.code, "unsupported");
            }

            let closed = dir.path().join("closed");
            std::fs::create_dir(&closed).unwrap();
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
            let socket = closed.join("browser.sock");
            let _listener = UnixListener::bind(&socket).unwrap();
            let link = closed.join("link.sock");
            std::os::unix::fs::symlink(&socket, &link).unwrap();
            let stream = UnixStream::connect(&link).unwrap();
            assert!(
                check_fixture_server(&stream, &link, ServerUse::Status).is_err(),
                "a link to a socket"
            );
            assert!(check_server(&stream, &link, ServerUse::Status).is_err());
        }

        #[test]
        fn a_request_closed_during_the_server_check_sends_nothing() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = record_one(listener);
            let watch = Watch::default();
            // The browser closes the port while the check runs; the check passes.
            let slow = |_: &UnixStream, _: &Path, _: ServerUse| {
                watch.close(0);
                Ok(ServerSeen::default())
            };
            let response: serde_json::Value = serde_json::from_slice(&answer_with(
                SAVE,
                &socket,
                &|| Ok(()),
                &slow,
                Some(&watch),
            ))
            .unwrap();
            assert_eq!(response["code"], "cancelled", "{response}");
            assert!(server.join().unwrap().is_empty());
        }

        #[test]
        fn the_end_of_the_input_shuts_down_the_waiting_connection() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let (got_line, line_seen) = std::sync::mpsc::channel();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = Vec::new();
                let mut byte = [0u8; 1];
                while byte[0] != b'\n' {
                    stream.read_exact(&mut byte).unwrap();
                    line.push(byte[0]);
                }
                got_line.send(()).unwrap();
                // Like an open owner dialog: wait for an answer that never comes, but
                // watch the connection.
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                let started = std::time::Instant::now();
                let read = stream.read(&mut byte);
                (matches!(read, Ok(0)), started.elapsed())
            });
            let (mut browser, host_input) = UnixStream::pair().unwrap();
            browser.write_all(&frame(PASSKEY_GET)).unwrap();
            let host = {
                let socket = socket.clone();
                thread::spawn(move || {
                    let mut out = Vec::new();
                    let status = serve_with(
                        args(EXTENSION_ORIGIN),
                        host_input,
                        &mut out,
                        &socket,
                        &|| Ok(()),
                        &check_fixture_server,
                    );
                    (status, out)
                })
            };
            line_seen.recv_timeout(Duration::from_secs(10)).unwrap();
            drop(browser);
            let (hang_up, waited) = server.join().unwrap();
            assert!(hang_up, "the app did not see the hang-up");
            assert!(waited < Duration::from_secs(10), "{waited:?}");
            let (status, out) = host.join().unwrap();
            assert_eq!(status, 0);
            assert!(out.is_empty(), "nothing is written for a closed request");
        }

        #[test]
        fn a_bad_frame_while_waiting_cancels_and_exits() {
            let dir = private_dir();
            let socket = dir.path().join("browser.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                let mut all = Vec::new();
                // The line, then the end of the connection.
                stream.read_to_end(&mut all).is_ok() && all.ends_with(b"\n")
            });
            let (mut browser, host_input) = UnixStream::pair().unwrap();
            browser
                .write_all(&frame(
                    br#"{"v":1,"cmd":"fill","url":"https://a.example","item":1}"#,
                ))
                .unwrap();
            let host = {
                let socket = socket.clone();
                thread::spawn(move || {
                    serve_with(
                        args(EXTENSION_ORIGIN),
                        host_input,
                        Vec::new(),
                        &socket,
                        &|| Ok(()),
                        &check_fixture_server,
                    )
                })
            };
            thread::sleep(Duration::from_millis(100));
            browser
                .write_all(&((MAX_REQUEST_BYTES + 1) as u32).to_ne_bytes())
                .unwrap();
            assert!(server.join().unwrap());
            assert_eq!(host.join().unwrap(), EXIT_BAD_FRAME);
        }
    }
}
