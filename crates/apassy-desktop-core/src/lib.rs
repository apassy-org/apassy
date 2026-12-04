//! The C interface of the desktop backend for the native Mac window (ADR 0050). The only
//! `unsafe` code of the crate: it reads the caller's C strings, hands out the backend as
//! an opaque pointer, and frees the answers. The calls are in `apassy::desktop::headless`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use apassy::desktop::RunOptions;
use apassy::desktop::headless::{Host, Wake};
use apassy::node::backend::NodeBackend;
use zeroize::{Zeroize, Zeroizing};

/// The window's callback: called on the backend thread when the window should read
/// `state` again. It must return quickly and must not call back into the backend.
pub type WakeCallback = extern "C" fn(context: *mut c_void);

struct WakeContext(*mut c_void);

// SAFETY: the window passes a context that it keeps alive and that it allows to be used
// from any thread (`apassy_desktop_start`). The backend only hands it back to `wake`.
unsafe impl Send for WakeContext {}
// SAFETY: as above; the backend never reads or writes through the pointer.
unsafe impl Sync for WakeContext {}

/// Harden the process and start the backend: broker, node, owner socket, and the last
/// vault, locked. NULL when it could not start. Call once, on any thread. `wake` may be
/// NULL; `context` is passed back to it and must stay valid until [`apassy_desktop_stop`]
/// returns.
#[unsafe(no_mangle)]
pub extern "C" fn apassy_desktop_start(
    wake: Option<WakeCallback>,
    context: *mut c_void,
) -> *mut Host {
    // Key-memory review F6: no core file, before anything reads a secret.
    if apassy::harden::harden_process().is_err() {
        return std::ptr::null_mut();
    }
    let context = WakeContext(context);
    let wake: Option<Wake> = wake.map(|wake| -> Wake {
        Arc::new(move || {
            let context = &context;
            wake(context.0);
        })
    });
    let started = catch_unwind(AssertUnwindSafe(|| {
        let node: Arc<dyn NodeBackend> = Arc::new(apassy_relay::embedded::EmbeddedRelay::default());
        Host::start(RunOptions { node: Some(node) }, wake)
    }));
    match started {
        Ok(host) => Box::into_raw(Box::new(host)),
        Err(_) => std::ptr::null_mut(),
    }
}

/// One call (JSON in, JSON out). The answer is never NULL; free it with
/// [`apassy_desktop_free_string`].
///
/// # Safety
///
/// `host` comes from [`apassy_desktop_start`] and is not freed; `request` is a valid
/// NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_desktop_call(
    host: *const Host,
    request: *const c_char,
) -> *mut c_char {
    let answer = if host.is_null() || request.is_null() {
        error("internal", "Apassy is not started.")
    } else {
        // SAFETY: the caller passes a live host and a valid NUL-terminated string.
        let (host, request) = unsafe { (&*host, CStr::from_ptr(request)) };
        match request.to_str() {
            Ok(text) => {
                let request = Zeroizing::new(text.to_owned());
                catch_unwind(AssertUnwindSafe(|| host.call(request))).unwrap_or_else(|_| {
                    error("internal", "Apassy failed. This is a bug in Apassy.")
                })
            }
            Err(_) => error("invalid_input", "The call is not UTF-8."),
        }
    };
    CString::new(answer)
        .unwrap_or_else(|_| CString::from(c"{\"ok\":false}"))
        .into_raw()
}

/// Erase an answer and free it.
///
/// # Safety
///
/// `answer` comes from [`apassy_desktop_call`] and is freed once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_desktop_free_string(answer: *mut c_char) {
    if answer.is_null() {
        return;
    }
    // SAFETY: the pointer came from `CString::into_raw` in `apassy_desktop_call`.
    let mut bytes = unsafe { CString::from_raw(answer) }.into_bytes();
    bytes.zeroize();
}

/// Stop the backend as a window close does: waiting runs end, the vault locks, typed
/// secrets are erased.
///
/// # Safety
///
/// `host` comes from [`apassy_desktop_start`] and is freed once, after every call ended.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_desktop_stop(host: *mut Host) {
    if host.is_null() {
        return;
    }
    // SAFETY: the pointer came from `Box::into_raw` in `apassy_desktop_start`.
    let host = unsafe { Box::from_raw(host) };
    let _ = catch_unwind(AssertUnwindSafe(move || drop(host)));
}

fn error(code: &str, message: &str) -> String {
    format!("{{\"ok\":false,\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\"}}}}")
}
