//! The C interface of the desktop backend for the native Mac window (ADR 0050). The only
//! `unsafe` code of the crate: it reads the caller's C strings, hands out the backend as
//! an opaque pointer, and frees the answers. The calls are in `apassy::desktop::headless`.
//!
//! The window's executable is also the `apassy` command line (`Apassy.app/Contents/MacOS/
//! apassy`, ADR 0050 stage 5): with arguments, the app calls [`apassy_desktop_cli_main`].

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use apassy::desktop::RunOptions;
use apassy::desktop::headless::{Host, Wake};
use apassy::node::backend::NodeBackend;
use zeroize::{Zeroize, Zeroizing};

// The owner diagnostics and the terminal owner commands of `crates/apassy-app`: the same
// files, so the window's command line and the egui app's stay the same.
#[path = "../../apassy-app/src/owner.rs"]
mod owner;
#[path = "../../../src/owner_diagnostics.rs"]
mod owner_diagnostics;

/// The window's callback: called on the backend thread when the window should read
/// `state` again. It must return quickly and must not call back into the backend.
pub type WakeCallback = extern "C" fn(context: *mut c_void);

struct WakeContext(*mut c_void);

// SAFETY: the window passes a context that it allows to be used from any thread and keeps
// alive until `apassy_desktop_stop` returns (`apassy_desktop_start`). The backend only hands
// it back to `wake`, and never after the `Host` is dropped (`Host::start`), which
// `apassy_desktop_stop` does before it returns: worker threads that outlive the host find
// the wake gone.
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
    owner_diagnostics::install();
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

/// The command line of the app's main executable: `main` of `crates/apassy-app` without
/// the window (macOS, features `window`, `node`, `owner`). Hardens the process first. The
/// owner commands (`apassy owner`), the node commands (`serve`, `up`, `pair`, `team`),
/// `--smoke-test`, `--notify-check STEP` (scripts/build-app.sh, scripts/n1-check.sh), and
/// every other command of the owner command line (`apassy::cli::run`, `setup` included).
/// Returns the exit status; the caller exits with it.
///
/// # Safety
///
/// `argv` holds `argc` valid NUL-terminated strings, the program name first, as `main`
/// receives them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_desktop_cli_main(argc: c_int, argv: *const *const c_char) -> c_int {
    // Key-memory review F6 and ADR 0011 stage 6: no core file, before anything reads a secret.
    apassy::harden::harden_process_or_exit("apassy");
    let count = usize::try_from(argc).unwrap_or(0);
    let mut args = Vec::with_capacity(count.saturating_sub(1));
    for index in 1..count {
        // SAFETY: the caller passes `argc` valid NUL-terminated strings in `argv`.
        let arg = unsafe { *argv.add(index) };
        if arg.is_null() {
            break;
        }
        // SAFETY: as above; `arg` is not NULL.
        match unsafe { CStr::from_ptr(arg) }.to_str() {
            Ok(text) => args.push(text.to_owned()),
            Err(_) => {
                eprintln!("apassy: an argument is not UTF-8.");
                return 2;
            }
        }
    }
    // A panic must not unwind into Swift: it ends as the Rust program's does.
    catch_unwind(AssertUnwindSafe(|| cli_main(args))).unwrap_or(101)
}

/// `main` of `crates/apassy-app` after the hardening, minus the window.
fn cli_main(args: Vec<String>) -> c_int {
    if args.first().is_some_and(|arg| arg == "owner") {
        return owner::run(&args[1..]);
    }
    // macOS with the window: `status` and `doctor` stay owner commands.
    if matches!(
        args.first().map(String::as_str),
        Some("serve" | "up" | "pair" | "team")
    ) {
        return apassy_relay::node::main(args);
    }
    owner_diagnostics::install();
    if args.len() == 1 && args[0] == "--smoke-test" {
        return match apassy::desktop::smoke_test() {
            Ok(()) => {
                eprintln!(
                    "smoke-test: desktop model check passed. This check does not open a window."
                );
                eprintln!(
                    "smoke-test: owner vault round trip passed. No real credentials were used."
                );
                0
            }
            Err(err) => {
                eprintln!("smoke-test failed: {err}");
                1
            }
        };
    }
    // Goal item N1: scripts/n1-check.sh runs the notifier through the signed app.
    if args.len() == 2 && args[0] == "--notify-check" {
        return apassy::native::check::run_notify_check(&args[1]);
    }
    apassy::cli::run(args)
}

fn error(code: &str, message: &str) -> String {
    format!("{{\"ok\":false,\"error\":{{\"code\":\"{code}\",\"message\":\"{message}\"}}}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `apassy_desktop_cli_main` with `words` as `argv`, the program name first.
    fn run(words: &[&[u8]]) -> c_int {
        let strings: Vec<CString> = words
            .iter()
            .map(|word| CString::new(*word).unwrap())
            .collect();
        let pointers: Vec<*const c_char> = strings.iter().map(|text| text.as_ptr()).collect();
        let count = c_int::try_from(pointers.len()).unwrap();
        // SAFETY: `pointers` holds `count` NUL-terminated strings that outlive the call.
        unsafe { apassy_desktop_cli_main(count, pointers.as_ptr()) }
    }

    #[test]
    fn the_command_line_answers_without_a_window() {
        assert_eq!(run(&[b"apassy", b"--version"]), 0);
        assert_eq!(run(&[b"apassy", b"--help"]), 0);
        assert_eq!(run(&[b"apassy", b"owner", b"--help"]), 0);
        assert_ne!(run(&[b"apassy", b"no-such-command"]), 0);
    }

    #[test]
    fn an_argument_that_is_not_utf8_is_refused() {
        assert_eq!(run(&[b"apassy", b"\xff"]), 2);
    }
}
