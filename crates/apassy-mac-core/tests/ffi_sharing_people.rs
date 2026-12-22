#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString};
use std::ptr;

use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

struct Client {
    handle: *mut ApassyMac,
    _dir: tempfile::TempDir,
}

impl Client {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = CString::new(
            json!({"data_dir":dir.path(),"start_broker":false,"log_decisions":false}).to_string(),
        )
        .unwrap();
        // SAFETY: Config lives through the call. There are no callbacks.
        let handle = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        assert!(!handle.is_null());
        Self { handle, _dir: dir }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: Client owns the handle and the C string lives through the call.
        let reply = unsafe { apassy_mac_call(self.handle, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The reply lives until it is freed below.
        let parsed = serde_json::from_str(unsafe { CStr::from_ptr(reply) }.to_str().unwrap());
        // SAFETY: Free the reply once, after the last read.
        unsafe { apassy_mac_free_string(reply) };
        parsed.unwrap()
    }

    fn error(&self, request: Value, code: &str) {
        let response = self.call(request);
        assert_eq!(response["error"]["code"], code, "{response}");
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: Client owns the handle.
        unsafe { apassy_mac_free(self.handle) };
    }
}

#[test]
fn people_need_an_open_vault_and_an_account() {
    let c = Client::new();
    c.error(json!({"op":"people"}), "no_vault");
    c.call(json!({
        "op":"vault_create","name":"R9","passphrase":"Synthetic R9 passphrase","touch_id":false
    }));
    let people = c.call(json!({"op":"people"}));
    assert_eq!(
        people["result"],
        json!({
            "account":"none","scope":"none","checked_at":null,"refreshing":false,"error":null,
            "people":[],"invite":null,"offers":[],"step":null
        })
    );
    c.error(json!({"op":"people_refresh"}), "no_account");
    c.error(json!({"op":"people_share","account_id":"a1"}), "no_account");
    c.error(json!({"op":"people_stop","account_id":"a1"}), "no_account");
    c.error(
        json!({"op":"people_accept","code":"synthetic"}),
        "no_account",
    );
    c.error(
        json!({"op":"people_join","team_id":"t1","owner":"a1"}),
        "no_account",
    );
    c.error(
        json!({"op":"people_confirm","attempt":1,"matches":true}),
        "not_found",
    );
    c.error(json!({"op":"people_code_copy","attempt":1}), "not_found");
    c.error(
        json!({"op":"people_share","account_id":"a1","extra":1}),
        "invalid_input",
    );
    c.call(json!({"op":"lock"}));
    c.error(json!({"op":"people"}), "locked");
}
