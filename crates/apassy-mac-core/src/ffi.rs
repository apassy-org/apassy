//! C entry points and the lifetime of pointers that cross the interface.

use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use serde_json::json;
use zeroize::Zeroize;

use crate::{MacCore, ops};

/// Opaque pointer to the Mac host.
pub struct ApassyMac(MacCore);

pub type ApassyMacEvent = Option<unsafe extern "C" fn(*mut c_void, *const c_char)>;
pub type ApassyMacOwnerCheck = Option<unsafe extern "C" fn(*mut c_void, *const c_char)>;

struct EventCallback {
    call: ApassyMacEvent,
    context: *mut c_void,
}

// SAFETY: the C caller keeps this context alive and permits its use on a Rust thread.
// Rust never dereferences it. Only the poll thread invokes the callback.
unsafe impl Send for EventCallback {}

impl EventCallback {
    fn send(&self, topics: &[&str]) {
        if let Some(call) = self.call {
            let event = json!({"topics": topics}).to_string();
            let event = CString::new(event).expect("JSON has no NUL bytes");
            // SAFETY: the caller keeps the callback and its context valid through free.
            // The C string stays alive until the callback returns.
            unsafe { call(self.context, event.as_ptr()) };
        }
    }
}

/// Start the Mac host. A bad configuration returns NULL.
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated string. The callback and
/// context must remain valid on the poll thread until `apassy_mac_free` returns.
/// The callback must return promptly, without a synchronous call into this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_mac_new(
    config_json: *const c_char,
    on_event: ApassyMacEvent,
    _on_owner_check: ApassyMacOwnerCheck,
    ctx: *mut c_void,
) -> *mut ApassyMac {
    if config_json.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the caller supplies a valid NUL-terminated string.
    let Ok(config) = unsafe { CStr::from_ptr(config_json) }.to_str() else {
        return ptr::null_mut();
    };
    let event = EventCallback {
        call: on_event,
        context: ctx,
    };
    match catch_unwind(AssertUnwindSafe(|| {
        MacCore::new(config, move |topics| event.send(topics))
    })) {
        Ok(Some(core)) => Box::into_raw(Box::new(ApassyMac(core))),
        _ => ptr::null_mut(),
    }
}

/// Send a request. Free the answer with `apassy_mac_free_string`.
///
/// # Safety
/// `mac` must be NULL or a live handle from `apassy_mac_new`. `request_json` must
/// be NULL or a valid NUL-terminated string. Free must wait until all calls end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_mac_call(
    mac: *mut ApassyMac,
    request_json: *const c_char,
) -> *mut c_char {
    let response = catch_unwind(AssertUnwindSafe(|| {
        if mac.is_null() {
            return ops::reply(Err(ops::Error::internal()));
        }
        if request_json.is_null() {
            return ops::reply(Err(ops::Error::invalid_input()));
        }
        // SAFETY: the caller supplies a live handle and a valid C string. We only
        // take a shared reference. MacCore uses a mutex to serialize Host access.
        let (mac, request) = unsafe { (&*mac, CStr::from_ptr(request_json)) };
        let result = request
            .to_str()
            .map_err(|_| ops::Error::invalid_input())
            .and_then(|request| ops::call(&mac.0, request));
        ops::reply(result)
    }))
    .unwrap_or_else(|_| ops::reply(Err(ops::Error::internal())));
    CString::new(response)
        .expect("JSON has no NUL bytes")
        .into_raw()
}

/// Erase and free a reply. NULL is permitted.
///
/// # Safety
/// A non-NULL pointer must come from `apassy_mac_call`. The caller must not change
/// the string or free it more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_mac_free_string(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: the pointer came from `CString::into_raw` and is still live.
        let answer = unsafe { CString::from_raw(s) };
        answer.into_bytes_with_nul().zeroize();
    }
}

/// Stop the Mac host and free the handle. NULL is permitted.
///
/// # Safety
/// A non-NULL pointer must come from `apassy_mac_new`. Call free only once and
/// after all calls have finished. Do not free the handle from a callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_mac_free(mac: *mut ApassyMac) {
    if !mac.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: the caller owns this live handle and all calls have finished.
            drop(unsafe { Box::from_raw(mac) });
        }));
    }
}
