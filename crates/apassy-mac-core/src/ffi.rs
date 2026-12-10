//! C entry points and the lifetime of pointers that cross the interface.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use apassy::host::owner_prompt::OwnerPromptEvent;
use serde_json::json;
use zeroize::Zeroize;

use crate::{MacCore, command, ops};

/// Set Unix process defaults before the app starts.
#[unsafe(no_mangle)]
pub extern "C" fn apassy_mac_harden() {
    // Swift entered the process in place of Rust's Unix runtime. Use the same
    // disposition so writes to closed pipes return BrokenPipe.
    // SAFETY: SIG_IGN is the system-defined disposition, not a Rust callback.
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
        std::process::abort();
    }
    for fd in libc::STDIN_FILENO..=libc::STDERR_FILENO {
        // SAFETY: F_GETFD checks an integer descriptor and takes no argument.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
            continue;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
            std::process::abort();
        }
        // SAFETY: the path is NUL-terminated and O_RDWR needs no mode argument.
        let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR) };
        // The lowest free descriptor must be fd. Abort if opening it fails or
        // another thread changes the descriptor table during startup.
        if null != fd {
            std::process::abort();
        }
    }
    apassy::harden::harden_process_or_exit("apassy");
}

/// Run a command before AppKit starts. Return -1 to open the window.
///
/// # Safety
/// For a positive `argc`, a non-null `argv` must point to an array of at least
/// `argc` initialized pointers, including the program name. Each non-null
/// pointer must point to a valid NUL-terminated string for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_mac_command(argc: c_int, argv: *const *const c_char) -> c_int {
    command_exit(|| {
        // SAFETY: the caller supplies the argument array and strings.
        unsafe { run_argv(argc, argv) }
    })
}

fn command_exit(run: impl FnOnce() -> c_int + std::panic::UnwindSafe) -> c_int {
    // Match Rust main's exit code on panic. An unwind must not cross Swift's ABI.
    let code = catch_unwind(run).unwrap_or(101);
    // Swift's exit does not run Rust's stdout cleanup.
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    code
}

unsafe fn run_argv(argc: c_int, argv: *const *const c_char) -> c_int {
    if argc < 1 || argv.is_null() {
        return command::invalid_arguments();
    }
    // SAFETY: the caller supplies argc initialized pointers.
    let argv = unsafe { std::slice::from_raw_parts(argv, argc as usize) };
    if argv[0].is_null() {
        return command::invalid_arguments();
    }
    let args = argv[1..]
        .iter()
        .map(|&arg| {
            if arg.is_null() {
                return None;
            }
            // SAFETY: the caller supplies a valid C string for each non-null pointer.
            unsafe { CStr::from_ptr(arg) }
                .to_str()
                .ok()
                .map(str::to_owned)
        })
        .collect::<Option<Vec<_>>>();
    let Some(args) = args else {
        return command::invalid_arguments();
    };
    command::run(args)
}

/// Opaque pointer to the Mac host.
pub struct ApassyMac(MacCore);

#[cfg(debug_assertions)]
impl ApassyMac {
    /// Start a temporary core with a fake account store and Connect origin.
    pub fn with_test_connect(
        config: &str,
        store: std::sync::Arc<dyn apassy::connect::DeviceKeyStore>,
        origin: String,
        emit: impl FnMut(&[&str]) + Send + 'static,
        owner_check: Option<impl Fn(OwnerPromptEvent<'_>) + Send + Sync + 'static>,
    ) -> Option<Box<Self>> {
        let access = apassy::host::ConnectAccess::Test { store, origin };
        MacCore::new_with_connect(config, emit, owner_check, None, Some(access))
            .map(|core| Box::new(Self(core)))
    }

    /// Start a temporary host for a Rust socket integration test. The handle can
    /// go through the normal C calls. The gate can issue proof for this host only.
    pub fn with_test_cards(
        config: &str,
    ) -> Option<(
        Box<Self>,
        apassy::host::cards::FakeCardDesk,
        apassy::broker::approvals::OwnerGate,
    )> {
        let (desk, fake) = apassy::host::cards::CardDesk::fake();
        let core = MacCore::new(config, |_| {}, None::<fn(OwnerPromptEvent<'_>)>, Some(desk))?;
        let gate = crate::lock_host(&core.host).ok()?.owner_gate();
        Some((Box::new(Self(core)), fake, gate))
    }
}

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

struct OwnerCallback {
    call: unsafe extern "C" fn(*mut c_void, *const c_char),
    context: *mut c_void,
}

// SAFETY: the C caller permits the callback and its context to be used on Rust
// worker threads through free. Rust never dereferences the context.
unsafe impl Send for OwnerCallback {}
// SAFETY: the C caller supplies a callback and context safe for worker calls.
// The callback can receive a new check and a cancel for an older ID independently.
unsafe impl Sync for OwnerCallback {}

impl OwnerCallback {
    fn send(&self, event: OwnerPromptEvent<'_>) {
        let event = serde_json::to_string(&event).expect("owner check JSON");
        let event = CString::new(event).expect("JSON has no NUL bytes");
        // SAFETY: the callback context remains valid through free. The C string
        // remains valid until the callback returns.
        unsafe { (self.call)(self.context, event.as_ptr()) };
    }
}

/// Start the Mac host. A bad configuration returns NULL.
///
/// # Safety
/// `config_json` must be NULL or a valid NUL-terminated string. The callbacks and
/// context must remain valid on the poll and owner check threads until
/// `apassy_mac_free` returns. The callbacks must return promptly, without a
/// synchronous call into this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_mac_new(
    config_json: *const c_char,
    on_event: ApassyMacEvent,
    on_owner_check: ApassyMacOwnerCheck,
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
        let owner = on_owner_check.map(|call| OwnerCallback { call, context: ctx });
        MacCore::new(
            config,
            move |topics| event.send(topics),
            owner.map(|owner| move |event: OwnerPromptEvent<'_>| owner.send(event)),
            None,
        )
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
    let response = if mac.is_null() {
        ops::reply(Err(ops::Error::internal()))
    } else if request_json.is_null() {
        ops::reply(Err(ops::Error::invalid_input()))
    } else {
        // SAFETY: the caller supplies a live handle and a valid C string. We only
        // take a shared reference. MacCore uses a mutex to serialize Host access.
        let (mac, request) = unsafe { (&*mac, CStr::from_ptr(request_json)) };
        catch_unwind(AssertUnwindSafe(|| {
            let result = request
                .to_str()
                .map_err(|_| ops::Error::invalid_input())
                .and_then(|request| ops::call(&mac.0, request));
            ops::reply(result)
        }))
        .unwrap_or_else(|_| {
            mac.0.wake_after_panic();
            ops::reply(Err(ops::Error::internal()))
        })
    };
    response.into_raw()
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
        drop(wipe_reply(answer));
    }
}

fn wipe_reply(answer: CString) -> Vec<u8> {
    let mut bytes = answer.into_bytes_with_nul();
    bytes.as_mut_slice().zeroize();
    bytes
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

#[cfg(all(test, debug_assertions))]
#[path = "ffi_scaffold_tests.rs"]
mod scaffold_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn secret_reply_keeps_its_allocation_and_is_wiped_before_free() {
        let json = br#"{"ok":true,"result":{"value":"sample secret"}}"#;
        let mut reply = ops::SecretReply::new(json.len());
        reply.json_mut().copy_from_slice(json);
        let allocation = reply.json_mut().as_ptr();
        let pointer = ops::reply(Ok(ops::Reply::Secret(reply))).into_raw();
        assert_eq!(pointer.cast_const().cast::<u8>(), allocation);
        // SAFETY: the test owns this live pointer from CString::into_raw.
        let answer = unsafe { CString::from_raw(pointer) };
        let wiped = wipe_reply(answer);
        assert_eq!(wiped.as_ptr(), allocation);
        assert_eq!(wiped.len(), json.len() + 1);
        assert!(wiped.iter().all(|byte| *byte == 0));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn temporary_ffi_hosts_can_use_the_fake_card_desk() {
        use apassy::broker::approvals::{OwnerAction, OwnerCheck};
        use apassy::host::cards::{Card, CardEnd};
        use std::time::Instant;

        assert!(ApassyMac::with_test_cards(r#"{"start_broker":false}"#).is_none());
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let (mac, fake, gate) = ApassyMac::with_test_cards(
            &json!({"data_dir":dir.path(),"start_broker":false,"log_decisions":false}).to_string(),
        )
        .unwrap();
        let passphrase = "synthetic-passphrase";
        let action = OwnerAction::OpenCliSession;
        let mut ticket = {
            let mut host = mac.0.host.lock().unwrap();
            host.create_vault("Test", passphrase.to_owned().into(), false)
                .unwrap();
            host.poll();
            host.cards().post(Card {
                source: "cli",
                title: action.touch_id_title().into(),
                facts: vec![],
                action: action.clone(),
                fresh: true,
                deadline: Instant::now() + Duration::from_secs(30),
                peer_gone: None,
            })
        };
        let proof = gate
            .authorize(action, OwnerCheck::Passphrase(passphrase.to_owned().into()))
            .unwrap();
        assert!(fake.pending().unwrap().finish(CardEnd::Passed(proof)));
        assert!(matches!(ticket.try_take(), Some(CardEnd::Passed(_))));
    }

    #[test]
    fn free_locks_the_active_vault_and_stops_sockets_with_a_shared_host() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let core = MacCore::new(
            &json!({"data_dir":dir.path(),"start_broker":true,"log_decisions":false}).to_string(),
            |_| {},
            None::<fn(OwnerPromptEvent<'_>)>,
            None,
        )
        .unwrap();
        let session = ops::reply(ops::call(
            &core,
            r#"{"op":"vault_create","name":"Test","passphrase":"test-passphrase","touch_id":false}"#,
        ));
        let session: serde_json::Value = serde_json::from_slice(session.as_bytes()).unwrap();
        assert_eq!(session["result"]["state"], "unlocked");
        let path = std::path::Path::new(session["result"]["vault"]["path"].as_str().unwrap());
        let shared_host = std::sync::Arc::clone(&core.host);
        let slot = shared_host.lock().unwrap().session().shared_vault();
        let sockets =
            ["broker.sock", "owner.sock", "browser.sock"].map(|name| dir.path().join(name));
        for socket in &sockets {
            assert!(
                std::os::unix::net::UnixStream::connect(socket).is_ok(),
                "{socket:?}"
            );
        }
        let is_locked = || {
            slot.lock()
                .unwrap()
                .as_ref()
                .is_none_or(apassy::vault::Vault::is_locked)
        };
        assert!(!is_locked());
        // SAFETY: this test owns the handle. All calls on the handle have ended.
        unsafe { apassy_mac_free(Box::into_raw(Box::new(ApassyMac(core)))) };
        assert!(is_locked());
        assert!(shared_host.lock().unwrap().session().is_locked());
        assert!(apassy::vault::Vault::open(path).unwrap().is_locked());
        for socket in &sockets {
            assert!(!socket.exists(), "{socket:?}");
        }
    }

    #[test]
    fn an_operation_panic_locks_the_vault_and_the_poller_keeps_running() {
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let (send, events) = std::sync::mpsc::channel();
        let core = MacCore::new(
            &json!({"data_dir":dir.path(),"start_broker":false}).to_string(),
            move |topics| {
                if topics.contains(&"session") {
                    let _ = send.send(());
                }
            },
            None::<fn(OwnerPromptEvent<'_>)>,
            None,
        )
        .unwrap();
        let mut mac = ApassyMac(core);
        let mut call = |request: &CStr| -> serde_json::Value {
            // SAFETY: the handle and request remain valid for the call.
            let reply = unsafe { apassy_mac_call(&mut mac, request.as_ptr()) };
            assert!(!reply.is_null());
            // SAFETY: the reply is a live NUL-terminated string from this call.
            let answer = unsafe { CStr::from_ptr(reply) }.to_bytes();
            let parsed = serde_json::from_slice(answer);
            // SAFETY: this test owns the reply and has finished reading it.
            unsafe { apassy_mac_free_string(reply) };
            parsed.unwrap()
        };

        assert_eq!(
            call(c"{\"op\":\"vault_create\",\"name\":\"Test\",\"passphrase\":\"test-passphrase\",\"touch_id\":false}")
                ["result"]["state"],
            "unlocked"
        );
        events.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(call(c"{\"op\":\"panic\"}")["error"]["code"], "internal");
        assert_eq!(call(c"{\"op\":\"session\"}")["result"]["state"], "locked");
        events.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(call(c"{\"op\":\"lock\"}")["result"]["state"], "locked");
        assert_eq!(
            call(c"{\"op\":\"unlock\",\"passphrase\":\"test-passphrase\"}")["result"]["state"],
            "unlocked"
        );
    }
}

#[cfg(test)]
mod entry_tests {
    use super::*;

    #[test]
    fn argv_opens_the_window_only_for_system_launch_arguments() {
        let scratch = tempfile::tempdir().unwrap();
        let socket = scratch.path().join("owner.sock");
        let socket = socket.to_str().unwrap();
        let cases: &[(&[&str], c_int)] = &[
            (&[], -1),
            (&["-psn_0_12345"], -1),
            (&["-NSDocumentRevisionsDebugMode", "YES"], -1),
            (
                &["-AppleLanguages", "(en)", "-NSFoo", "bar", "-psn_0_12345"],
                -1,
            ),
            (
                &["-ApassyFakeCore", "YES"],
                if cfg!(debug_assertions) { -1 } else { 2 },
            ),
            (&["-ApassyFakeCore", "NO"], 2),
            (&["-NSDocumentRevisionsDebugMode"], 2),
            (&["-AppleLanguages", "--help"], 0),
            (&["-NSFoo", "YES", "owner", "--help"], 0),
            (&["-psn_0_1", "lock", "--socket", socket], 3),
            (&["-NS"], 2),
            (&["-Apple"], 2),
            (&["-psn_"], 2),
            (&["-NSFoo", "-1"], -1),
            (&["no-such-command", "-psn_0_12345"], 2),
        ];
        for &(args, expected) in cases {
            let strings: Vec<_> = std::iter::once("apassy")
                .chain(args.iter().copied())
                .map(|arg| CString::new(arg).unwrap())
                .collect();
            let argv: Vec<_> = strings.iter().map(|arg| arg.as_ptr()).collect();
            // SAFETY: argv and its strings remain valid until the call returns.
            let result = unsafe { apassy_mac_command(argv.len() as c_int, argv.as_ptr()) };
            assert_eq!(result, expected, "{args:?}");
        }
    }

    #[test]
    fn invalid_argv_returns_usage() {
        let valid = [c"apassy".as_ptr()];
        let null_program = [ptr::null()];
        let null_argument = [c"apassy".as_ptr(), ptr::null()];
        let invalid_argument = [c"apassy".as_ptr(), c"\xff".as_ptr()];
        for (argc, argv) in [
            (0, valid.as_ptr()),
            (1, ptr::null()),
            (1, null_program.as_ptr()),
            (2, null_argument.as_ptr()),
            (2, invalid_argument.as_ptr()),
        ] {
            // SAFETY: each non-null array has argc entries with valid C strings
            // or null pointers. Invalid UTF-8 is permitted in a C string.
            assert_eq!(unsafe { apassy_mac_command(argc, argv) }, 2);
        }
    }

    #[test]
    fn a_command_panic_returns_the_rust_main_exit_code() {
        assert_eq!(command_exit(|| panic!("synthetic command panic")), 101);
    }

    #[test]
    fn hardening_ignores_sigpipe_but_a_child_gets_the_default() {
        use std::os::unix::process::ExitStatusExt;

        // SAFETY: SIG_DFL is the system-defined disposition. Nextest runs this
        // test in its own process.
        let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        assert_ne!(previous, libc::SIG_ERR);
        apassy_mac_harden();
        let (reader, mut writer) = io::pipe().expect("create pipe");
        drop(reader);
        assert_eq!(
            writer.write_all(b"test").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "kill -s PIPE $$; exit 99"])
            .status()
            .expect("run sh");
        assert_eq!(child.signal(), Some(libc::SIGPIPE));
    }

    #[test]
    fn core_dump_limit_is_zero_in_the_child() {
        apassy_mac_harden();
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "ulimit -c; ulimit -H -c"])
            .output()
            .expect("run sh");
        assert!(child.status.success());
        assert_eq!(child.stdout, b"0\n0\n");
    }
}
