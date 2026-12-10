#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

mod common;
use common::assert_shape;

const SECRET: &str = "Synthetic S9 secret canary";
const PASS: &str = "Synthetic S9 vault passphrase";

struct Client {
    handle: *mut ApassyMac,
    checks: Box<AtomicUsize>,
    _dir: tempfile::TempDir,
}

unsafe extern "C" fn owner_check(context: *mut c_void, _: *const c_char) {
    // SAFETY: Client keeps the counter alive until apassy_mac_free returns.
    unsafe { &*context.cast::<AtomicUsize>() }.fetch_add(1, Ordering::SeqCst);
}

impl Client {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = CString::new(
            json!({
                "data_dir":dir.path(),"start_broker":false,"log_decisions":false
            })
            .to_string(),
        )
        .unwrap();
        let mut checks = Box::new(AtomicUsize::new(0));
        // SAFETY: Config lives through the call and Client owns the callback context.
        let handle = unsafe {
            apassy_mac_new(
                config.as_ptr(),
                None,
                Some(owner_check),
                ptr::from_mut(&mut *checks).cast(),
            )
        };
        assert!(!handle.is_null());
        Self {
            handle,
            checks,
            _dir: dir,
        }
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: Client owns the handle and the C string lives through the call.
        let reply = unsafe { apassy_mac_call(self.handle, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: The reply lives until Client frees the C string.
        let raw = unsafe { CStr::from_ptr(reply) }.to_str().unwrap();
        let hex: String = SECRET.bytes().map(|byte| format!("{byte:02x}")).collect();
        let safe = ![SECRET, PASS, "#v1.", hex.as_str()]
            .iter()
            .any(|needle| raw.contains(needle));
        let parsed = serde_json::from_str(raw);
        // SAFETY: Free the reply once, after the last read.
        unsafe { apassy_mac_free_string(reply) };
        assert!(safe, "A sharing reply contains a secret.");
        parsed.unwrap()
    }

    fn ok(&self, request: Value) -> Value {
        let response = self.call(request);
        assert_eq!(response["ok"], true, "{response}");
        response["result"].clone()
    }

    fn error(&self, request: Value, code: &str) {
        assert_eq!(self.call(request)["error"]["code"], code);
    }

    fn folder(&self, name: &str, parent: Option<&str>) -> String {
        self.ok(json!({"op":"folder_create","name":name,"parent":parent}))["uuid"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: Client owns the handle and its callback context is still alive.
        unsafe { apassy_mac_free(self.handle) };
    }
}

#[test]
fn folders_filter_items_and_keep_undo_in_one_session() {
    let c = Client::new();
    c.error(json!({"op":"folders"}), "no_vault");
    c.ok(json!({"op":"vault_create","name":"S9","passphrase":PASS,"touch_id":false}));
    let hex: String = SECRET.bytes().map(|byte| format!("{byte:02x}")).collect();
    let item = c.ok(json!({
        "op":"item_create","draft":{"kind":"api_key","name":"S9 credential"},"secrets":{"token":hex}
    }))["id"]
        .as_u64()
        .unwrap();
    let work = c.folder("Work", None);
    let ops = c.folder("Ops", Some(&work));
    let billing = c.folder("Billing", None);
    c.ok(json!({"op":"folder_rename","uuid":billing,"name":"Payments"}));
    c.ok(json!({"op":"folder_move","uuid":billing,"parent":ops}));
    let leaf = c.folder("Leaf", Some(&billing));
    c.error(
        json!({"op":"folder_create","name":"Too deep","parent":leaf}),
        "invalid_input",
    );
    c.error(
        json!({"op":"folder_create","name":"a".repeat(65),"parent":null}),
        "invalid_input",
    );
    c.error(
        json!({"op":"folder_create","name":"Work","parent":null}),
        "exists",
    );
    c.error(
        json!({"op":"folder_move","uuid":work,"parent":leaf}),
        "invalid_input",
    );

    let verify_path = |path: Value| {
        let reply = c.ok(json!({"op":"item_folders","id":item}));
        assert_eq!(reply["folders"][0]["path"], path);
    };
    let add = c.ok(json!({"op":"folder_items_change","changes":[{"id":item,"add":leaf}]}));
    verify_path(json!(["Work", "Ops", "Payments", "Leaf"]));
    assert_eq!(
        c.ok(json!({"op":"items","query":"","folder":work}))["items"][0]["id"],
        item
    );
    c.error(json!({"op":"folder_items_change","changes":[{"id":item,"move":{"from":billing,"to":work}}]}), "conflict");
    let moved = c.ok(
        json!({"op":"folder_items_change","changes":[{"id":item,"move":{"from":leaf,"to":ops}}]}),
    );
    verify_path(json!(["Work", "Ops"]));
    let removed = c.ok(json!({"op":"folder_items_change","changes":[{"id":item,"remove":ops}]}));
    assert_eq!(
        c.ok(json!({"op":"items","query":"","folder":work}))["items"],
        json!([])
    );
    c.error(json!({"op":"folder_undo","undo":moved["undo"]}), "conflict");
    c.ok(json!({"op":"folder_undo","undo":removed["undo"]}));
    verify_path(json!(["Work", "Ops"]));
    assert_eq!(c.ok(json!({"op":"folder_delete","uuid":ops}))["moved"], 1);
    verify_path(json!(["Work"]));

    let row = c.ok(json!({"op":"folders"}));
    let fixtures: Value = serde_json::from_str(include_str!(
        "../../../docs/contracts/mac-core-v1/fixtures/sharing.json"
    ))
    .unwrap();
    let expected = &fixtures["folders"]["response"]["result"];
    assert_shape(&row["folders"][0], &expected["folders"][0], "folder");
    assert_eq!(row["max_depth"], expected["max_depth"]);
    assert_eq!(row["max_name_bytes"], expected["max_name_bytes"]);

    c.ok(json!({"op":"lock"}));
    c.error(json!({"op":"folder_undo","undo":add["undo"]}), "not_found");
    assert_eq!(c.checks.load(Ordering::SeqCst), 0);
}

#[test]
fn links_without_account_make_no_owner_check_and_requests_are_strict() {
    let c = Client::new();
    c.ok(json!({"op":"vault_create","name":"S9","passphrase":PASS,"touch_id":false}));
    let folder = c.folder("Work", None);
    let links = c.ok(json!({"op":"links","target":{"folder":folder}}));
    assert_eq!(
        links,
        json!({"account":"none","connect":null,"links":[],"unknown":[]})
    );
    c.error(json!({
        "op":"link_create","target":{"folder":folder},"expires_in":604800,"one_time":false,"emails":null
    }), "no_account");
    c.error(json!({"op":"links_refresh"}), "no_account");
    c.error(
        json!({"op":"links","target":{"item":1,"folder":folder}}),
        "invalid_input",
    );
    c.error(
        json!({"op":"folder_items_change","changes":[{"id":1,"add":folder,"remove":folder}]}),
        "invalid_input",
    );
    c.error(
        json!({"op":"folder_items_change","changes":[{"id":1,"move":{"unknown":true}}]}),
        "invalid_input",
    );
    c.error(
        json!({"op":"link_revoke","uuid":folder,"link_id":"00000000000000000000000000000000"}),
        "invalid_input",
    );
    c.error(json!({"op":"folders","extra":true}), "invalid_input");
    assert_eq!(c.checks.load(Ordering::SeqCst), 0);
}
