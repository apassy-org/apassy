//! Unix socket server for agent requests.
//!
//! The socket directory must have mode `0700`. The socket has mode `0600`.
//! There is no peer-credential check in this phase (ADR 0004).

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustix::io::Errno;
use rustix::net::{SendFlags, send};
use zeroize::{Zeroize, Zeroizing};

use super::SharedVault;
use super::approvals::ApprovalQueue;
use super::bouncer::BouncerClient;
use super::decide::BrokerContext;
use super::http::TlsClient;
use super::model_server::{ModelGate, ModelServer};
use super::prompts::{self, PromptStore};
use crate::agent::wire::{MAX_LINE_BYTES, WireRequest, WireResponse};

const MAX_CONNECTIONS: usize = 16;
const MAX_REQUESTS_PER_CONNECTION: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a question waits for the owner (ADR 0025 §3e: 5 minutes).
pub const QUESTION_WAIT: Duration = Duration::from_secs(300);
const ACCEPT_POLL: Duration = Duration::from_millis(50);

/// Broker settings. [`BrokerOptions::platform`] gives the desktop defaults.
#[derive(Debug, Clone)]
pub struct BrokerOptions {
    pub tls: TlsClient,
    pub approval_timeout: Duration,
    pub run_timeout: Duration,
    pub bouncer: Option<BouncerClient>,
    /// The hook before each model request: the setting of Settings > Agents and the
    /// model server that Apassy starts. `None`: the broker asks the model directly.
    pub model_gate: Option<Arc<dyn ModelGate>>,
    /// Host transcript directories for the check of hook prompts (goal item B6).
    pub transcript_roots: Vec<PathBuf>,
}

impl BrokerOptions {
    /// macOS trust store, 300 s for a question to the owner (ADR 0025 §3e), 300 s for a
    /// process, and the
    /// bouncer at `APASSY_BOUNCER_URL` or the default local address.
    pub fn platform() -> io::Result<Self> {
        let mut options = Self::with_tls(TlsClient::platform()?);
        options.bouncer = BouncerClient::from_env().ok();
        Ok(options)
    }

    pub fn with_tls(tls: TlsClient) -> Self {
        Self {
            tls,
            approval_timeout: QUESTION_WAIT,
            run_timeout: Duration::from_secs(300),
            bouncer: None,
            model_gate: None,
            transcript_roots: prompts::default_transcript_roots(),
        }
    }
}

/// Running broker. Drop stops the accept loop, ends every waiting run, and removes
/// the socket file.
#[derive(Debug)]
pub struct BrokerHandle {
    /// Requests in flight; the desktop app waits for zero before an automatic update.
    #[cfg_attr(not(all(feature = "desktop", feature = "vault")), allow(dead_code))]
    active: Arc<AtomicUsize>,
    socket: PathBuf,
    approvals: Arc<ApprovalQueue>,
    approval_timeout: Duration,
    bouncer_url: Option<String>,
    /// The context of the requests, for the in-process callers of the broker: the host
    /// of the Mac's own node (`broker::evaluate_cloud`). Boxed: the handle stays small in
    /// the state enums of the desktop.
    context: Box<BrokerContext>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl BrokerHandle {
    #[cfg_attr(not(all(feature = "desktop", feature = "vault")), allow(dead_code))]
    pub(crate) fn update_busy(&self) -> bool {
        self.active.load(Ordering::SeqCst) != 0 || !self.approvals.pending().is_empty()
    }
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// Runs that wait for the owner. The desktop app shows them.
    pub fn approvals(&self) -> &Arc<ApprovalQueue> {
        &self.approvals
    }

    /// How long a run waits for the owner before it times out.
    pub fn approval_timeout(&self) -> Duration {
        self.approval_timeout
    }

    /// Address of the bouncer, if one is set.
    pub fn bouncer_url(&self) -> Option<&str> {
        self.bouncer_url.as_deref()
    }

    /// The context that the broker decides with: the shared vault, the approval queue
    /// of this broker, the bouncer, and the time limits. The host of the Mac's own node
    /// decides cloud runs with it (`broker::evaluate_cloud`).
    pub fn context(&self) -> BrokerContext {
        BrokerContext::clone(&self.context)
    }

    /// Stop the broker. A waiting run ends with `approval_invalidated`. An approval
    /// from this broker is not valid in a later broker (goal item V3).
    pub fn stop(&mut self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        self.approvals.close();
        // The accept loop polls the stop flag. It does not need the socket path to exist.
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.socket);
    }
}

impl Drop for BrokerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the broker on `socket` with the macOS trust store for TLS.
/// The parent directory is created with mode `0700` if absent.
/// The command analysis also uses the owner's local rule packs. If one does not load,
/// every run waits for the owner (see `packs::activate_local_dir`).
pub fn start(vault: SharedVault, socket: &Path) -> io::Result<BrokerHandle> {
    let _ = super::packs::activate_local_dir(&super::packs::default_local_dir());
    start_with(vault, socket, BrokerOptions::platform()?)
}

/// Start the broker as [`start`] does, with the model server of Settings > Agents: the
/// address of `bouncer.json` (`APASSY_BOUNCER_URL` wins) and its hook before each model
/// request.
pub fn start_with_model_server(
    vault: SharedVault,
    socket: &Path,
    server: &Arc<ModelServer>,
) -> io::Result<BrokerHandle> {
    let _ = match server.data_dir() {
        Some(dir) => super::packs::activate_for_data_dir(dir),
        None => super::packs::activate_local_dir(&super::packs::default_local_dir()),
    };
    let mut options = BrokerOptions::with_tls(TlsClient::platform()?);
    options.bouncer = server.client().ok();
    options.model_gate = Some(Arc::clone(server) as Arc<dyn ModelGate>);
    start_with(vault, socket, options)
}

/// Start the broker with a specific TLS client and default timeouts.
pub fn start_with_tls(
    vault: SharedVault,
    socket: &Path,
    tls: TlsClient,
) -> io::Result<BrokerHandle> {
    start_with(vault, socket, BrokerOptions::with_tls(tls))
}

/// Start the broker with specific options. Tests use short timeouts.
pub fn start_with(
    vault: SharedVault,
    socket: &Path,
    options: BrokerOptions,
) -> io::Result<BrokerHandle> {
    let approvals = Arc::new(ApprovalQueue::new());
    let approval_timeout = options.approval_timeout;
    let bouncer_url = options.bouncer.as_ref().map(|b| b.url().to_owned());
    let ctx = BrokerContext {
        vault,
        tls: options.tls,
        approvals: Arc::clone(&approvals),
        approval_timeout: options.approval_timeout,
        run_timeout: options.run_timeout,
        bouncer: options.bouncer,
        model_gate: options.model_gate,
        prompts: Arc::new(PromptStore::new(options.transcript_roots)),
        program_dir: socket
            .parent()
            .map(|dir| dir.join(super::agent_items::PROGRAM_DIR))
            .unwrap_or_default(),
    };
    let operations = Arc::new(super::operations::Operations::new()?);
    prepare_directory(socket)?;
    remove_stale_socket(socket)?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    // This broker owns the socket now, so no other broker of this folder runs: the
    // program copies of runs that a stop ended go (`agent_items::stage_program`).
    super::agent_items::clear_programs(&ctx.program_dir);
    listener.set_nonblocking(true)?;
    let stop = Arc::new(AtomicBool::new(false));
    let active = Arc::new(AtomicUsize::new(0));
    let thread_stop = Arc::clone(&stop);
    let thread_active = Arc::clone(&active);
    let context = Box::new(ctx.clone());
    let thread = thread::Builder::new()
        .name("apassy-broker".to_owned())
        .spawn(move || accept_loop(&listener, &ctx, &thread_stop, &thread_active, &operations))?;
    Ok(BrokerHandle {
        active,
        socket: socket.to_path_buf(),
        approvals,
        approval_timeout,
        bouncer_url,
        context,
        stop,
        thread: Some(thread),
    })
}

pub(crate) fn prepare_directory(socket: &Path) -> io::Result<()> {
    let parent = socket
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no socket directory"))?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the socket directory is not a real directory",
                ));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the socket directory must have mode 0700",
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn remove_stale_socket(socket: &Path) -> io::Result<()> {
    match fs::symlink_metadata(socket) {
        Ok(meta) if meta.file_type().is_socket() => {
            if UnixStream::connect(socket).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another Apassy broker uses this socket",
                ));
            }
            fs::remove_file(socket)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "a file that is not a socket is at the socket path",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn accept_loop(
    listener: &UnixListener,
    ctx: &BrokerContext,
    stop: &Arc<AtomicBool>,
    active: &Arc<AtomicUsize>,
    operations: &Arc<super::operations::Operations>,
) {
    while !stop.load(Ordering::SeqCst) {
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
                continue;
            }
            Err(_) => {
                thread::sleep(ACCEPT_POLL);
                continue;
            }
        };
        if stream.set_nonblocking(false).is_err() {
            continue;
        }
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            let mut stream = stream;
            let _ = write_response(
                &mut stream,
                &WireResponse::failure("busy", "The broker has too many connections."),
            );
            continue;
        }
        let ctx = ctx.clone();
        let operations = Arc::clone(operations);
        let slot = Arc::clone(active);
        let conn_stop = Arc::clone(stop);
        let spawned = thread::Builder::new()
            .name("apassy-broker-conn".to_owned())
            .spawn(move || {
                let _ = serve_connection(stream, &ctx, &conn_stop, &operations);
                slot.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            // The closure did not run, so release its slot here.
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

fn serve_connection(
    stream: UnixStream,
    ctx: &BrokerContext,
    stop: &AtomicBool,
    operations: &super::operations::Operations,
) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    rustix::net::sockopt::set_socket_nosigpipe(&stream, true)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    // The line has the agent token. Full size at the start, so it does not move and
    // leave copies. `Zeroizing` erases it also after an early return.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE_BYTES));
    for _ in 0..MAX_REQUESTS_PER_CONNECTION {
        // A stopped broker answers the request in progress, then closes the connection.
        if stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        line.zeroize();
        let read = (&mut reader)
            .take(MAX_LINE_BYTES as u64)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        if line.last() != Some(&b'\n') {
            write_response(
                &mut writer,
                &WireResponse::failure(
                    "bad_request",
                    "The request line is too long or incomplete.",
                ),
            )?;
            return Ok(());
        }
        let response = match serde_json::from_slice::<WireRequest>(&line) {
            Ok(request) => {
                operations.handle_connection(ctx, &request, &|| peer_disconnected(&writer))
            }
            Err(_) => WireResponse::failure(
                "bad_request",
                "The request is not valid wire version 0 JSON.",
            ),
        };
        // FLOW-07: count other locked refusals so the desktop app can tell the owner.
        // Runs that wait signal when they enter the unlock queue.
        if response
            .error
            .as_ref()
            .is_some_and(|error| error.code == "vault_locked")
        {
            ctx.approvals.note_locked_request();
        }
        line.zeroize();
        write_response(&mut writer, &response)?;
    }
    Ok(())
}

fn peer_disconnected(stream: &UnixStream) -> bool {
    // A zero-byte send checks the write side without sending data, blocking,
    // raising SIGPIPE, or treating a peer that only closed its write side as gone.
    #[cfg(target_vendor = "apple")]
    let flags = SendFlags::DONTWAIT;
    #[cfg(not(target_vendor = "apple"))]
    let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
    matches!(
        send(stream, &[], flags),
        Err(Errno::PIPE | Errno::CONNRESET | Errno::NOTCONN)
    )
}

fn write_response(stream: &mut UnixStream, response: &WireResponse) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(response).map_err(io::Error::other)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlock_wait_detects_disconnect_and_preserves_a_reading_peer() {
        let (server, agent) = UnixStream::pair().unwrap();
        #[cfg(target_vendor = "apple")]
        rustix::net::sockopt::set_socket_nosigpipe(&server, true).unwrap();
        assert!(!peer_disconnected(&server));
        agent.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(!peer_disconnected(&server));
        drop(agent);
        assert!(peer_disconnected(&server));
    }
}
