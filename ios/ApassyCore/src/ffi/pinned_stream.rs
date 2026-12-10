//! Watch ciphertext-pipe callbacks. Native code never receives inner HTTP plaintext.
use super::*;
use apassy::sync::{PinnedStreamTransport, TunnelPipe};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

type Open = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type ReadFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize, u64) -> isize;
type WriteFn = unsafe extern "C" fn(*mut c_void, *const u8, usize, u64) -> isize;
type EndFn = unsafe extern "C" fn(*mut c_void);

struct NativeOpener {
    context: *mut c_void,
    open: Open,
    read: ReadFn,
    write: WriteFn,
    cancel: EndFn,
    release: EndFn,
}
// SAFETY: installation requires process-lifetime thread-safe callbacks/context.
unsafe impl Send for NativeOpener {}
unsafe impl Sync for NativeOpener {}

struct Callbacks {
    handle: *mut c_void,
    read: ReadFn,
    write: WriteFn,
    cancel: EndFn,
    release: EndFn,
}
// SAFETY: the returned host handle supports concurrent cancellation, and is retained
// until the last Arc (including the request cancellation closure) is dropped.
unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}
impl Callbacks {
    fn cancel(&self) {
        // SAFETY: this Arc keeps handle alive through the callback.
        unsafe { (self.cancel)(self.handle) }
    }
}
impl Drop for Callbacks {
    fn drop(&mut self) {
        // SAFETY: the last Arc owns the one release of the host's retained handle.
        unsafe { (self.release)(self.handle) }
    }
}
struct Pipe {
    callbacks: Arc<Callbacks>,
    read_ms: AtomicU64,
    write_ms: AtomicU64,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.callbacks.cancel();
    }
}
impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        // SAFETY: callback may write only into this borrowed slice, until return.
        let count = unsafe {
            (self.callbacks.read)(
                self.callbacks.handle,
                out.as_mut_ptr(),
                out.len(),
                self.read_ms.load(Ordering::Relaxed),
            )
        };
        count_checked(count, out.len())
    }
}
impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        // SAFETY: callback borrows bytes for this call and never retains its pointer.
        let count = unsafe {
            (self.callbacks.write)(
                self.callbacks.handle,
                bytes.as_ptr(),
                bytes.len(),
                self.write_ms.load(Ordering::Relaxed),
            )
        };
        count_checked(count, bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn count_checked(count: isize, maximum: usize) -> io::Result<usize> {
    usize::try_from(count)
        .ok()
        .filter(|n| *n <= maximum)
        .ok_or_else(|| io::ErrorKind::ConnectionAborted.into())
}
impl TunnelPipe for Pipe {
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.read_ms.store(
            timeout.as_millis().clamp(1, 120_000) as u64,
            Ordering::Relaxed,
        );
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.write_ms.store(
            timeout.as_millis().clamp(1, 120_000) as u64,
            Ordering::Relaxed,
        );
        Ok(())
    }
    fn closer(&self) -> Arc<dyn Fn() + Send + Sync> {
        let callbacks = Arc::clone(&self.callbacks);
        Arc::new(move || callbacks.cancel())
    }
}
impl PinnedStreamTransport for NativeOpener {
    fn open(
        &self,
        origin: &str,
        pin: apassy::net::Pin,
        timeout: Duration,
    ) -> Result<Box<dyn TunnelPipe>, HttpError> {
        let metadata = CString::new(
            serde_json::json!({"origin":origin,"pin":pin.text(),
            "timeout_ms":timeout.as_millis().clamp(1,120_000) as u64})
            .to_string(),
        )
        .map_err(|_| HttpError::Protocol)?;
        // SAFETY: metadata lives through this nonblocking call; installed callbacks live forever.
        let handle = unsafe { (self.open)(self.context, metadata.as_ptr()) };
        if handle.is_null() {
            return Err(HttpError::Connect);
        }
        Ok(Box::new(Pipe {
            callbacks: Arc::new(Callbacks {
                handle,
                read: self.read,
                write: self.write,
                cancel: self.cancel,
                release: self.release,
            }),
            read_ms: AtomicU64::new(30_000),
            write_ms: AtomicU64::new(30_000),
        }))
    }
}

/// Install the Watch's ciphertext carrier before creating a core.
///
/// # Safety
/// All callbacks/context are thread-safe and process-lived. `open` returns an owned
/// handle without network I/O; NULL refuses the exact origin/pin. I/O callbacks copy
/// only the supplied capacity, never retain buffers, return -1 on failure, and honor
/// timeout, cancellation and carrier expiry. `cancel` is idempotent and interrupts I/O;
/// `release` frees the handle once, after all callbacks and cancellation closures end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_core_set_pinned_stream_transport(
    open: Option<Open>,
    read: Option<ReadFn>,
    write: Option<WriteFn>,
    cancel: Option<EndFn>,
    release: Option<EndFn>,
    context: *mut c_void,
) -> bool {
    let (Some(open), Some(read), Some(write), Some(cancel), Some(release)) =
        (open, read, write, cancel, release)
    else {
        return false;
    };
    catch_unwind(AssertUnwindSafe(|| {
        apassy::sync::set_pinned_stream_transport(Box::new(NativeOpener {
            context,
            open,
            read,
            write,
            cancel,
            release,
        }))
    }))
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apassy_relay::server::tls_carrier::{PATH, STEP_PATH, StagedCarrier};
    use serde_json::{Value, json};
    use std::collections::VecDeque;
    use std::net::TcpListener;
    use std::sync::Mutex;

    struct Context {
        gateway: Arc<StagedCarrier>,
        origin: String,
        pin: String,
    }
    struct MockPipe {
        gateway: Arc<StagedCarrier>,
        state: Mutex<MockState>,
    }
    #[derive(Default)]
    struct MockState {
        session: Option<String>,
        sequence: u64,
        received: VecDeque<u8>,
        sent: usize,
        read: usize,
    }

    impl MockPipe {
        fn step(&self, bytes: &[u8], wait_ms: u64) -> io::Result<()> {
            let mut state = self.state.lock().unwrap();
            if state.session.is_none() {
                let reply = self.gateway.handle("POST", PATH, &[], br#"{"version":1}"#);
                assert_eq!(reply.status, 201);
                let value: Value = serde_json::from_slice(&reply.body).unwrap();
                state.session = Some(value["session"].as_str().unwrap().to_owned());
            }
            assert!(
                !bytes
                    .windows(b"synthetic-private-value".len())
                    .any(|part| part == b"synthetic-private-value"),
                "plaintext escaped the Rust/native ciphertext boundary"
            );
            let body = serde_json::to_vec(&json!({"version":1,"session":state.session,
                "sequence":state.sequence,"send_b64u":apassy::sync::encode_b64u(bytes),
                "receive_max":65536,"wait_ms":wait_ms}))
            .unwrap();
            let reply = self.gateway.handle("POST", STEP_PATH, &[], &body);
            if reply.status != 200 {
                return Err(io::Error::other("carrier refused"));
            }
            let duplicate = self.gateway.handle("POST", STEP_PATH, &[], &body);
            assert_eq!(duplicate.status, reply.status);
            assert_eq!(
                duplicate.body, reply.body,
                "uncertain POST replay must not repeat TLS writes"
            );
            let value: Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(value["sequence"], state.sequence);
            state.sequence += 1;
            let received =
                apassy::sync::decode_b64u(value["received_b64u"].as_str().unwrap()).unwrap();
            state.sent += bytes.len();
            state.read += received.len();
            assert_eq!(value["sent_total"], state.sent);
            assert_eq!(value["received_total"], state.read);
            state.received.extend(received);
            Ok(())
        }
    }
    unsafe extern "C" fn open(context: *mut c_void, metadata: *const c_char) -> *mut c_void {
        // SAFETY: this test keeps Context and metadata live through the callback.
        let context = unsafe { &*context.cast::<Context>() };
        let metadata: Value =
            serde_json::from_slice(unsafe { CStr::from_ptr(metadata) }.to_bytes()).unwrap();
        if metadata["origin"] != context.origin || metadata["pin"] != context.pin {
            return std::ptr::null_mut();
        }
        Box::into_raw(Box::new(MockPipe {
            gateway: Arc::clone(&context.gateway),
            state: Mutex::default(),
        }))
        .cast()
    }
    unsafe extern "C" fn read(
        handle: *mut c_void,
        out: *mut u8,
        capacity: usize,
        timeout: u64,
    ) -> isize {
        // SAFETY: NativeOpener retains the box; output is borrowed for this callback.
        let pipe = unsafe { &*handle.cast::<MockPipe>() };
        let needs_read = pipe.state.lock().unwrap().received.is_empty();
        if needs_read && pipe.step(&[], timeout.clamp(1, 3000)).is_err() {
            return -1;
        }
        let mut state = pipe.state.lock().unwrap();
        let count = capacity.min(state.received.len());
        if count == 0 {
            return -1;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(out, count) };
        for byte in out {
            *byte = state.received.pop_front().unwrap();
        }
        count as isize
    }
    unsafe extern "C" fn write(
        handle: *mut c_void,
        bytes: *const u8,
        count: usize,
        _: u64,
    ) -> isize {
        // SAFETY: NativeOpener owns the handle and borrows this input until return.
        let pipe = unsafe { &*handle.cast::<MockPipe>() };
        let bytes = unsafe { std::slice::from_raw_parts(bytes, count) };
        if pipe.step(bytes, 1).is_ok() {
            count as isize
        } else {
            -1
        }
    }
    unsafe extern "C" fn cancel(_: *mut c_void) {}
    unsafe extern "C" fn release(handle: *mut c_void) {
        // SAFETY: NativeOpener invokes release once after all other references end.
        let pipe = unsafe { Box::from_raw(handle.cast::<MockPipe>()) };
        let session = pipe.state.lock().unwrap().session.clone();
        if let Some(session) = session {
            let body = serde_json::to_vec(&json!({"version":1,"session":session})).unwrap();
            assert_eq!(pipe.gateway.handle("DELETE", PATH, &[], &body).status, 204);
        }
    }

    #[test]
    fn native_ciphertext_callbacks_carry_real_strict_tls_through_the_mock_http_carrier() {
        let identity =
            apassy::net::NodeCertificate::generate("Synthetic Watch carrier target").unwrap();
        let pin = identity.pin;
        let tls = apassy::net::tls_front::server_config(&identity.der, &identity.key).unwrap();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let gateway = Arc::new(StagedCarrier::new(target.local_addr().unwrap()).unwrap());
        let server = std::thread::spawn(move || {
            let (mut socket, _) = target.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut tls = apassy::net::tls_front::TlsSide::new(tls).unwrap();
            let mut plain = Vec::new();
            let mut buffer = [0; 65536];
            loop {
                let count = socket.read(&mut buffer).unwrap();
                assert!(count > 0);
                tls.receive(&buffer[..count], &mut plain).unwrap();
                if plain.windows(4).any(|p| p == b"\r\n\r\n") {
                    assert!(!tls.is_handshaking());
                    assert!(
                        String::from_utf8_lossy(&plain)
                            .contains("X-Apassy-Device: synthetic-private-value")
                    );
                    tls.send(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .unwrap();
                    let mut wire = Vec::new();
                    tls.outgoing(&mut wire);
                    socket.write_all(&wire).unwrap();
                    break;
                }
                let mut wire = Vec::new();
                tls.outgoing(&mut wire);
                socket.write_all(&wire).unwrap();
            }
        });
        let mut context = Context {
            gateway,
            origin: "https://relay.example.test".to_owned(),
            pin: pin.text(),
        };
        let transport = NativeOpener {
            context: (&mut context as *mut Context).cast(),
            open,
            read,
            write,
            cancel,
            release,
        };
        assert!(
            transport
                .open("https://other.example.test", pin, Duration::from_secs(5))
                .is_err()
        );
        let pipe = transport
            .open(&context.origin, pin, Duration::from_secs(5))
            .unwrap();
        let (status, body) = apassy::sync::companion_exchange(
            "relay.example.test",
            443,
            pin,
            "GET",
            "/v1/status",
            &[(
                "X-Apassy-Device".to_owned(),
                "synthetic-private-value".to_owned(),
            )],
            &[],
            pipe,
        )
        .unwrap();
        assert_eq!(status, 200);
        assert_eq!(&*body, b"{}");
        server.join().unwrap();
    }
}
