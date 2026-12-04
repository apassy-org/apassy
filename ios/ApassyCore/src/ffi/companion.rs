//! Narrow companion transport ABI. The host supplies TCP bytes; never HTTP/TLS trust.
use super::*;
use apassy::sync::TunnelPipe;
use serde::Deserialize;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

type PipeRead = unsafe extern "C" fn(*mut c_void, *mut u8, usize, u64) -> isize;
type PipeWrite = unsafe extern "C" fn(*mut c_void, *const u8, usize, u64) -> isize;
type PipeClose = unsafe extern "C" fn(*mut c_void);

struct Callbacks {
    context: *mut c_void,
    read: PipeRead,
    write: PipeWrite,
    close: PipeClose,
}
// SAFETY: the ABI requires thread-safe callbacks and a context alive until return.
unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}
impl Callbacks {
    fn close(&self) {
        // SAFETY: context and callback remain live for this entire synchronous call.
        unsafe { (self.close)(self.context) }
    }
}
struct Pipe {
    callbacks: Arc<Callbacks>,
    read_ms: AtomicU64,
    write_ms: AtomicU64,
}
impl Drop for Pipe {
    fn drop(&mut self) {
        self.callbacks.close();
    }
}
impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        // SAFETY: only this callback borrows the live output slice, for this call.
        let count = unsafe {
            (self.callbacks.read)(
                self.callbacks.context,
                out.as_mut_ptr(),
                out.len(),
                self.read_ms.load(Ordering::Relaxed),
            )
        };
        checked_count(count, out.len())
    }
}
impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // SAFETY: the callback borrows these bytes only until it returns.
        let count = unsafe {
            (self.callbacks.write)(
                self.callbacks.context,
                bytes.as_ptr(),
                bytes.len(),
                self.write_ms.load(Ordering::Relaxed),
            )
        };
        checked_count(count, bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn checked_count(count: isize, maximum: usize) -> io::Result<usize> {
    usize::try_from(count)
        .ok()
        .filter(|n| *n <= maximum)
        .ok_or_else(|| io::ErrorKind::ConnectionAborted.into())
}
impl TunnelPipe for Pipe {
    fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.read_ms
            .store(timeout.as_millis().clamp(1, 5000) as u64, Ordering::Relaxed);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.write_ms
            .store(timeout.as_millis().clamp(1, 5000) as u64, Ordering::Relaxed);
        Ok(())
    }
    fn closer(&self) -> Arc<dyn Fn() + Send + Sync> {
        let callbacks = Arc::clone(&self.callbacks);
        Arc::new(move || callbacks.close())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    host: String,
    port: u16,
    pin: String,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body_b64u: String,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.body_b64u.zeroize();
        for (_, value) in &mut self.headers {
            value.zeroize();
        }
    }
}

/// Run one companion exchange over a host TCP connection, synchronously. An answer
/// uses the same erase/free convention as core_call. No core pointer or vault access.
///
/// # Safety
/// `json` is NUL terminated. Callbacks/context are thread-safe and live until return.
/// Read/write must copy at most capacity bytes, never retain a buffer, return -1 on
/// error, and enforce cancellation, timeout_ms, and a five-second total deadline.
/// Only TLS ciphertext crosses these callbacks. `close` is idempotent.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_companion_exchange(
    json: *const c_char,
    read: Option<PipeRead>,
    write: Option<PipeWrite>,
    close: Option<PipeClose>,
    context: *mut c_void,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(
        || -> Result<(u16, Zeroizing<Vec<u8>>), HttpError> {
            if json.is_null() || context.is_null() {
                return Err(HttpError::Protocol);
            }
            let (Some(read), Some(write), Some(close)) = (read, write, close) else {
                return Err(HttpError::Protocol);
            };
            let pipe = Pipe {
                callbacks: Arc::new(Callbacks {
                    context,
                    read,
                    write,
                    close,
                }),
                read_ms: AtomicU64::new(5000),
                write_ms: AtomicU64::new(5000),
            };
            // SAFETY: the ABI requires a live NUL-terminated request for this call.
            let bytes = unsafe { CStr::from_ptr(json) }.to_bytes();
            if bytes.len() > 40 * 1024 {
                return Err(HttpError::Protocol);
            }
            let request: Request =
                serde_json::from_slice(bytes).map_err(|_| HttpError::Protocol)?;
            let pin = apassy::net::pin::parse(&request.pin).ok_or(HttpError::Protocol)?;
            let body = Zeroizing::new(
                apassy::sync::decode_b64u(&request.body_b64u).ok_or(HttpError::Protocol)?,
            );
            apassy::sync::companion_exchange(
                &request.host,
                request.port,
                pin,
                &request.method,
                &request.path,
                &request.headers,
                &body,
                Box::new(pipe),
            )
        },
    ));
    let answer = match result {
        Ok(Ok((status, body))) => {
            serde_json::json!({"status":status,"body_b64u":apassy::sync::encode_b64u(&body)})
        }
        Ok(Err(HttpError::PinMismatch)) => serde_json::json!({"error":"pin_mismatch"}),
        Ok(Err(HttpError::Connect)) => serde_json::json!({"error":"tls"}),
        _ => serde_json::json!({"error":"connection"}),
    };
    into_c(answer.to_string())
}
