#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString};

use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

struct Core(*mut ApassyMac);

impl Core {
    fn new(dir: &std::path::Path) -> Self {
        let config = CString::new(
            json!({
                "data_dir": dir,
                "host_home": dir,
                "start_broker": false,
                "log_decisions": false,
            })
            .to_string(),
        )
        .unwrap();
        // SAFETY: config is live and no callbacks are registered.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, std::ptr::null_mut()) };
        assert!(!core.is_null());
        Self(core)
    }

    fn call(&self, request: &Value) -> Value {
        let input = CString::new(request.to_string()).unwrap();
        // SAFETY: the handle and input are live. The returned string is freed once.
        unsafe {
            let reply = apassy_mac_call(self.0, input.as_ptr());
            assert!(!reply.is_null());
            let result = serde_json::from_slice(CStr::from_ptr(reply).to_bytes());
            apassy_mac_free_string(reply);
            result.unwrap()
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and all calls returned.
        unsafe { apassy_mac_free(self.0) };
    }
}

#[test]
fn the_new_operations_return_unavailable_until_their_services_are_installed() {
    let dir = tempfile::tempdir().unwrap();
    let core = Core::new(dir.path());
    for file in [
        include_str!("../../../docs/contracts/mac-core-v1/fixtures/connect.json"),
        include_str!("../../../docs/contracts/mac-core-v1/fixtures/sync-open.json"),
    ] {
        let fixtures: Value = serde_json::from_str(file).unwrap();
        for (name, fixture) in fixtures.as_object().unwrap() {
            if name.starts_with("error_") {
                continue;
            }
            let reply = core.call(&fixture["request"]);
            assert_eq!(reply["error"]["code"], "unavailable", "{name}");
        }
    }
    assert_eq!(core.call(&json!({"op":"sync"}))["ok"], true);
    assert_eq!(core.call(&json!({"op":"devices"}))["ok"], true);
}
