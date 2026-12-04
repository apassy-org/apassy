//! The owner socket of the desktop app (ADR 0017), and the browser socket (ADR 0021).
//!
//! A thread accepts connections on the socket. Each connection has one request. The
//! thread hands the request to the UI thread and waits for the response: the UI thread
//! owns the vault session, the owner check dialog, and the command-line sessions. The
//! socket directory has mode `0700`, and the socket has mode `0600`. The owner socket has
//! no peer-credential check (ADR 0010). A wire can check the peer of some requests
//! ([`LineWire::check_peer`]), and watch the connection while the UI thread works on
//! them ([`LineWire::watch`]): when the peer hangs up, the request is cancelled
//! ([`PeerGone`]), and the UI thread closes its dialog.
//!
//! [`LineWire`] names the request and the response of one socket. Both sockets have one
//! line of JSON in each direction.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::broker::server::{prepare_directory, remove_stale_socket};
pub(crate) use crate::browser::caller::PeerSeen;
#[cfg(feature = "host")]
use crate::owner::wire::MAX_REQUEST_BYTES;
use crate::owner::wire::{Request, Response};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_POLL: Duration = Duration::from_millis(50);
/// Touch ID waits up to 180 s. The client waits 240 s.
pub(crate) const REPLY_TIMEOUT: Duration = Duration::from_secs(230);

/// The request and the response of one socket.
pub(crate) trait LineWire: 'static {
    type Request: Send + 'static;
    type Response: Serialize + Send + 'static;
    /// The middle of the thread names, for example `owner`.
    const NAME: &'static str;
    const MAX_REQUEST_BYTES: usize;
    const MAX_CONNECTIONS: usize;
    /// The answer when all connections are in use.
    const BUSY: &'static str;

    /// Parse one request line. An error is the response to send.
    fn parse(line: &[u8]) -> Result<Self::Request, Self::Response>;
    fn error(code: &'static str, message: &'static str) -> Self::Response;

    /// Check the program at the other end of the connection before the UI thread sees
    /// the request. An error is the response to send. The default accepts every peer.
    /// What the check saw goes to [`Self::check_peer_again`].
    fn check_peer(
        _stream: &UnixStream,
        _request: &Self::Request,
    ) -> Result<PeerSeen, Self::Response> {
        Ok(PeerSeen::default())
    }

    /// Check the peer again after the UI thread answered, before the answer is written,
    /// with what [`Self::check_peer`] saw. An error is the response to send instead, and
    /// the answer is dropped. The default checks nothing.
    fn check_peer_again(_stream: &UnixStream, _seen: &PeerSeen) -> Result<(), Self::Response> {
        Ok(())
    }

    /// The hang-up state of a request that ends when its peer hangs up. The socket
    /// thread sets it, and wakes the UI thread, when the peer closes the connection or
    /// sends more bytes while the request waits. `None`: the request is not watched.
    fn watch(_request: &Self::Request) -> Option<PeerGone> {
        None
    }
}

/// Set when the peer of a watched request hung up. The UI thread reads it.
#[derive(Debug, Clone, Default)]
pub(crate) struct PeerGone(Arc<AtomicBool>);

impl PeerGone {
    pub(crate) fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// How often the socket thread looks at the connection of a watched request.
const WATCH_POLL: Duration = Duration::from_millis(100);

/// The owner wire (ADR 0017): `owner.sock`, hosted by the window only.
#[cfg(feature = "host")]
pub(crate) struct OwnerWire;

#[cfg(feature = "host")]
impl LineWire for OwnerWire {
    type Request = Request;
    type Response = Response;
    const NAME: &'static str = "owner";
    const MAX_REQUEST_BYTES: usize = MAX_REQUEST_BYTES;
    const MAX_CONNECTIONS: usize = 8;
    const BUSY: &'static str = "Apassy has too many command-line connections.";

    fn parse(line: &[u8]) -> Result<Request, Response> {
        serde_json::from_slice::<Request>(line).map_err(|_| {
            Response::error("bad_request", "The request is not valid owner wire JSON.")
        })
    }

    fn error(code: &'static str, message: &'static str) -> Response {
        Response::error(code, message)
    }
}

/// One request for the UI thread, with the way back to its connection.
pub(crate) struct Envelope<Req = Request, Resp = Response> {
    pub(crate) request: Req,
    pub(crate) reply: Sender<Resp>,
}

/// The envelope of a request on the socket of `W`.
pub(crate) type WireEnvelope<W> = Envelope<<W as LineWire>::Request, <W as LineWire>::Response>;

/// The running owner socket. Drop stops the accept loop and removes the socket file.
pub(crate) struct OwnerSocket {
    /// Open connections, for the window's busy state.
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    active: Arc<AtomicUsize>,
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for OwnerSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerSocket")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl OwnerSocket {
    #[cfg(feature = "host")]
    // moves into Host in S1
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.active.load(Ordering::SeqCst) != 0
    }
    #[cfg(feature = "desktop")]
    pub(crate) fn socket_path(&self) -> &Path {
        &self.socket
    }

    pub(crate) fn stop(&mut self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

impl Drop for OwnerSocket {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the owner socket. Requests go to the returned receiver. `wake` tells the UI
/// thread that a request waits, also when the window is hidden.
#[cfg(feature = "host")]
pub(crate) fn start(
    socket: &Path,
    wake: impl Fn() + Send + Sync + 'static,
) -> io::Result<(OwnerSocket, Receiver<Envelope>)> {
    start_line::<OwnerWire>(socket, wake)
}

/// Start the socket of `W`. Requests go to the returned receiver.
pub(crate) fn start_line<W: LineWire>(
    socket: &Path,
    wake: impl Fn() + Send + Sync + 'static,
) -> io::Result<(OwnerSocket, Receiver<WireEnvelope<W>>)> {
    prepare_directory(socket)?;
    remove_stale_socket(socket)?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let (sender, inbox) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let active = Arc::new(AtomicUsize::new(0));
    let thread_active = Arc::clone(&active);
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
    let thread = thread::Builder::new()
        .name(format!("apassy-{}-socket", W::NAME))
        .spawn(move || accept_loop::<W>(&listener, &sender, &wake, &thread_stop, &thread_active))?;
    Ok((
        OwnerSocket {
            #[cfg(feature = "host")]
            active,
            socket: socket.to_path_buf(),
            stop,
            thread: Some(thread),
        },
        inbox,
    ))
}

fn accept_loop<W: LineWire>(
    listener: &UnixListener,
    sender: &Sender<WireEnvelope<W>>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    stop: &AtomicBool,
    active: &Arc<AtomicUsize>,
) {
    while !stop.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(_) => {
                thread::sleep(ACCEPT_POLL);
                continue;
            }
        };
        if stream.set_nonblocking(false).is_err() {
            continue;
        }
        if active.fetch_add(1, Ordering::SeqCst) >= W::MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let mut stream = stream;
            let _ = write_response(&mut stream, &W::error("busy", W::BUSY));
            continue;
        }
        let sender = sender.clone();
        let wake = Arc::clone(wake);
        let slot = Arc::clone(active);
        let spawned = thread::Builder::new()
            .name(format!("apassy-{}-conn", W::NAME))
            .spawn(move || {
                let _ = serve::<W>(stream, &sender, &*wake);
                slot.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn serve<W: LineWire>(
    stream: UnixStream,
    sender: &Sender<WireEnvelope<W>>,
    wake: &dyn Fn(),
) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    // The line can hold a session token, a passphrase, or item secrets.
    let mut line = Zeroizing::new(Vec::new());
    (&mut reader)
        .take(W::MAX_REQUEST_BYTES as u64)
        .read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        return write_response(
            &mut writer,
            &W::error("bad_request", "The request is too long or incomplete."),
        );
    }
    let parsed = W::parse(&line);
    line.zeroize();
    let request = match parsed {
        Ok(request) => request,
        Err(response) => return write_response(&mut writer, &response),
    };
    let seen = match W::check_peer(&writer, &request) {
        Ok(seen) => seen,
        Err(response) => return write_response(&mut writer, &response),
    };
    let response = match W::watch(&request) {
        None => ask_ui::<W>(sender, wake, request),
        Some(gone) => match ask_ui_watching::<W>(sender, wake, request, &reader, &gone) {
            Some(response) => response,
            // The peer is gone: nobody reads an answer.
            None => return Ok(()),
        },
    };
    if let Err(refusal) = W::check_peer_again(&writer, &seen) {
        drop(response);
        return write_response(&mut writer, &refusal);
    }
    write_response(&mut writer, &response)
}

/// [`ask_ui`] for a watched request. While the UI thread works, the connection is read
/// without blocking: an end of input, an error, or any byte after the request line
/// sets `gone`, wakes the UI thread, and returns `None`.
fn ask_ui_watching<W: LineWire>(
    sender: &Sender<WireEnvelope<W>>,
    wake: &dyn Fn(),
    request: W::Request,
    reader: &BufReader<UnixStream>,
    gone: &PeerGone,
) -> Option<W::Response> {
    let (reply, answer) = mpsc::channel();
    if sender.send(Envelope { request, reply }).is_err() {
        return Some(W::error("stopped", "Apassy is stopping. Nothing changed."));
    }
    wake();
    let started = std::time::Instant::now();
    loop {
        match answer.recv_timeout(WATCH_POLL) {
            Ok(response) => return Some(response),
            Err(RecvTimeoutError::Disconnected) => {
                return Some(W::error(
                    "stopped",
                    "Apassy stopped before it answered. Nothing changed.",
                ));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if peer_left(reader) {
            gone.set();
            wake();
            return None;
        }
        if started.elapsed() >= REPLY_TIMEOUT {
            gone.set();
            wake();
            return Some(W::error(
                "timeout",
                "Apassy did not answer in time. Nothing was signed or filled.",
            ));
        }
    }
}

/// True when the peer closed the connection, or sent bytes after its one request line.
/// The read does not block. The stream is blocking again after the call.
fn peer_left(reader: &BufReader<UnixStream>) -> bool {
    if !reader.buffer().is_empty() {
        return true;
    }
    let stream = reader.get_ref();
    if stream.set_nonblocking(true).is_err() {
        return true;
    }
    let mut byte = [0u8; 1];
    let left = match (&*stream).read(&mut byte) {
        Ok(_) => true,
        Err(err) => !matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ),
    };
    byte.zeroize();
    stream.set_nonblocking(false).is_err() || left
}

/// Hand the request to the UI thread and wait for its response.
fn ask_ui<W: LineWire>(
    sender: &Sender<WireEnvelope<W>>,
    wake: &dyn Fn(),
    request: W::Request,
) -> W::Response {
    let (reply, answer) = mpsc::channel();
    if sender.send(Envelope { request, reply }).is_err() {
        return W::error("stopped", "Apassy is stopping. Nothing changed.");
    }
    wake();
    match answer.recv_timeout(REPLY_TIMEOUT) {
        Ok(response) => response,
        Err(RecvTimeoutError::Timeout) => W::error(
            "timeout",
            "Apassy did not answer in time. If an owner check is open, it can still finish in the app.",
        ),
        Err(RecvTimeoutError::Disconnected) => W::error(
            "stopped",
            "Apassy stopped before it answered. Nothing changed.",
        ),
    }
}

/// A response buffer starts with this size, so a response with a secret does not move
/// to a larger allocation and leave a copy behind. A larger response is not secret.
const RESPONSE_CAPACITY: usize = 256 * 1024;

fn write_response(stream: &mut UnixStream, response: &impl Serialize) -> io::Result<()> {
    // The response can hold a new token, or the password of a fill.
    let mut bytes = Zeroizing::new(Vec::with_capacity(RESPONSE_CAPACITY));
    serde_json::to_writer(&mut *bytes, response).map_err(io::Error::other)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()
}
