#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::ptr;

use apassy::browser::install;
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

struct Core(*mut ApassyMac);

impl Core {
    fn new(home: &Path) -> Self {
        let config = CString::new(
            json!({
                "data_dir":home.join("data"), "host_home":home,
                "start_broker":false, "log_decisions":false,
            })
            .to_string(),
        )
        .unwrap();
        // SAFETY: config is a live C string for this call and no callbacks are installed.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        assert!(!core.is_null());
        Self(core)
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: this test owns both the core and the request until the call returns.
        let reply = unsafe { apassy_mac_call(self.0, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: reply is a live C string from Apassy. Copy its data before freeing it.
        let value = unsafe { serde_json::from_slice(CStr::from_ptr(reply).to_bytes()) }.unwrap();
        // SAFETY: this test owns reply and will no longer use it.
        unsafe { apassy_mac_free_string(reply) };
        value
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: all FFI calls finished and this test owns the handle.
        unsafe { apassy_mac_free(self.0) };
    }
}

fn temp_home() -> tempfile::TempDir {
    tempfile::Builder::new().tempdir_in("/private/tmp").unwrap()
}

#[test]
fn a_source_build_cannot_connect_a_browser() {
    let dir = temp_home();
    let core = Core::new(dir.path());
    let browser = install::find("helium").unwrap();
    let manifest = install::manifest_path(dir.path(), browser);
    let status = core.ok(json!({"op":"tools"}));
    assert!(
        status["browser_setup"]
            .as_str()
            .unwrap()
            .contains("installed Apassy")
    );
    let reply = core.call(json!({"op":"tools_browser_connect","id":"helium"}));
    assert_eq!(reply["error"]["code"], "unavailable");
    assert!(!manifest.exists());
    assert_eq!(core.ok(json!({"op":"tools_autofill"}))["state"], "absent");
}

#[test]
fn bundle_tools_write_only_to_a_temporary_home() {
    let Some(home) = std::env::var_os("APASSY_FFI_TOOLS_HOME") else {
        let temp = temp_home();
        let program = temp.path().join("Fixture.app/Contents/MacOS");
        let home = temp.path().join("home");
        fs::create_dir_all(&program).unwrap();
        fs::create_dir(&home).unwrap();
        let fixture = program.join("ffi-tools");
        fs::copy(std::env::current_exe().unwrap(), &fixture).unwrap();
        for name in [
            "apassy",
            "apassy-mcp",
            "apassy-hook",
            "apassy-sandbox",
            "apassy-browser-host",
        ] {
            let path = program.join(name);
            fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let status = Command::new(fixture)
            .args([
                "--exact",
                "bundle_tools_write_only_to_a_temporary_home",
                "--nocapture",
            ])
            .env("APASSY_FFI_TOOLS_HOME", &home)
            .env("APASSY_NATIVE_HELPER", temp.path().join("no-helper"))
            .env(
                "APASSY_NATIVE_KEYCHAIN_HELPER",
                temp.path().join("no-keychain"),
            )
            .env("APASSY_NATIVE_NOTIFIER", temp.path().join("no-notifier"))
            .status()
            .unwrap();
        assert!(status.success());
        return;
    };
    let home = Path::new(&home);
    let core = Core::new(home);
    let program = install::program_dir().unwrap();
    let expected = program.join("apassy-browser-host");
    let browser = install::find("helium").unwrap();
    let manifest = install::manifest_path(home, browser);

    // An older Apassy also connected Chromium. The snapshot removes its manifest once.
    let chromium = home
        .join("Library/Application Support/Chromium/NativeMessagingHosts/com.wydrox.apassy.json");
    fs::create_dir_all(chromium.parent().unwrap()).unwrap();
    fs::write(
        &chromium,
        install::manifest(Path::new(
            "/Applications/Old Apassy.app/Contents/MacOS/apassy-browser-host",
        )),
    )
    .unwrap();
    let status = core.ok(json!({"op":"tools"}));
    assert!(!chromium.exists());
    assert_eq!(status["old_chromium"]["path"], json!(chromium));
    assert_eq!(status["can_open_store"], false);
    assert!(
        status["old_chromium"]["text"]
            .as_str()
            .unwrap()
            .contains("Chromium")
    );
    let activity = core.ok(json!({"op":"tools_activity"}));
    assert!(
        activity
            .as_object()
            .unwrap()
            .contains_key("browser_problem")
    );

    fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    fs::write(&manifest, b"existing manifest").unwrap();
    for op in ["tools_browser_connect", "tools_browser_disconnect"] {
        let reply = core.call(json!({"op":op,"id":"helium"}));
        assert_eq!(reply["error"]["code"], "conflict");
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains(manifest.to_str().unwrap())
        );
        assert_eq!(fs::read(&manifest).unwrap(), b"existing manifest");
    }
    fs::remove_file(&manifest).unwrap();
    // A temporary home never opens a real browser.
    let connected = core.ok(json!({"op":"tools_browser_connect","id":"helium"}));
    assert_eq!(connected["store_opened"], false);
    let store = core.call(json!({"op":"tools_browser_open_store","id":"helium"}));
    assert_eq!(store["error"]["code"], "unavailable");
    assert!(
        store["error"]["message"]
            .as_str()
            .unwrap()
            .contains(install::STORE_URL)
    );
    let actual: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(actual["path"], json!(expected));
    assert_eq!(
        actual["allowed_origins"],
        json!([apassy::browser::wire::EXTENSION_ORIGIN])
    );
    assert_eq!(actual["name"], apassy::browser::wire::HOST_NAME);
    assert_eq!(actual["type"], "stdio");
    let status = core.ok(json!({"op":"tools"}));
    let helium = status["browsers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "helium")
        .unwrap();
    assert_eq!(helium["state"], "connected");
    core.ok(json!({"op":"tools_browser_disconnect","id":"helium"}));
    assert!(!manifest.exists());

    let destination = home.join(".local/bin");
    fs::create_dir_all(&destination).unwrap();
    let conflict = destination.join("apassy-hook");
    symlink("/synthetic/other-program", &conflict).unwrap();
    let reply = core.call(json!({"op":"tools_install_links"}));
    assert_eq!(reply["error"]["code"], "conflict");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains(conflict.to_str().unwrap())
    );
    assert_eq!(
        fs::read_link(&conflict).unwrap(),
        Path::new("/synthetic/other-program")
    );
    assert!(!destination.join("apassy").exists());
    fs::remove_file(conflict).unwrap();
    for _ in 0..2 {
        core.ok(json!({"op":"tools_install_links"}));
    }
    for name in ["apassy", "apassy-mcp", "apassy-hook", "apassy-sandbox"] {
        assert_eq!(
            fs::read_link(destination.join(name)).unwrap(),
            program.join(name)
        );
    }
    assert_eq!(core.ok(json!({"op":"tools"}))["cli"]["installed"], true);
}
