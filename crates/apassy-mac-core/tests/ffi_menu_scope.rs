#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::ptr;

use apassy::contracts::CredentialKind;
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

const PASS: &str = "synthetic vault passphrase";

struct Core(*mut ApassyMac);

impl Core {
    fn new(dir: &Path) -> Self {
        let config = CString::new(
            json!({"data_dir":dir, "start_broker":false, "log_decisions":false}).to_string(),
        )
        .unwrap();
        // SAFETY: config is live and no callbacks are registered.
        let core = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        assert!(!core.is_null());
        Self(core)
    }

    fn call(&self, request: Value) -> Value {
        let input = CString::new(request.to_string()).unwrap();
        // SAFETY: the handle and the input are live. The returned string is freed once.
        unsafe {
            let reply = apassy_mac_call(self.0, input.as_ptr());
            assert!(!reply.is_null());
            let value = serde_json::from_slice(CStr::from_ptr(reply).to_bytes()).unwrap();
            apassy_mac_free_string(reply);
            value
        }
    }

    fn ok(&self, request: Value) -> Value {
        let reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].clone()
    }

    fn open(&self, path: &Path) {
        self.ok(json!({"op":"vault_open","path":path}));
    }

    fn unlock(&self) {
        self.ok(json!({"op":"unlock","passphrase":PASS}));
    }

    fn menu(&self) -> Value {
        self.ok(json!({"op":"menu","since":0,"scope":true}))
    }

    fn search(&self) -> Value {
        self.ok(json!({"op":"quick_search","query":"","scope":true}))
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and all calls returned.
        unsafe { apassy_mac_free(self.0) };
    }
}

/// A vault file with the same file name and the same item number in each folder.
fn vault(dir: &Path, folder: &str) -> PathBuf {
    let folder = dir.join(folder);
    std::fs::create_dir(&folder).unwrap();
    let path = folder.join("Personal.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let item = vault
        .add(ItemDraft {
            title: "Test key".into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new("synthetic-menu-scope-token".into()),
                secret: true,
            }],
        })
        .unwrap();
    assert_eq!(item.id, 1, "both vaults use the same item ID");
    path
}

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap()
}

#[test]
fn the_scope_names_the_vault_and_the_unlock_of_the_rows() {
    let dir = directory();
    let first = vault(dir.path(), "first");
    let second = vault(dir.path(), "second");
    let core = Core::new(dir.path());

    assert_eq!(core.menu()["scope"], Value::Null);
    core.open(&first);
    assert_eq!(core.menu()["scope"], Value::Null);
    core.unlock();

    let session = core.ok(json!({"op":"session"}));
    let rows = core.search();
    let scope = rows["scope"].clone();
    assert_eq!(
        scope,
        json!({"path":session["vault"]["path"], "unlock_id":session["unlock_id"]})
    );
    assert!(scope["unlock_id"].is_string());
    assert_eq!(core.menu()["scope"], scope);

    // Another vault with the same item number and the same file name.
    core.open(&second);
    assert_eq!(core.menu()["scope"], Value::Null);
    core.unlock();
    let other = core.search();
    assert_eq!(other["results"][0]["id"], rows["results"][0]["id"]);
    assert_ne!(other["scope"]["path"], scope["path"]);
    assert_ne!(other["scope"]["unlock_id"], scope["unlock_id"]);

    // The first vault again: the same file, another unlock.
    core.open(&first);
    core.unlock();
    let again = core.menu()["scope"].clone();
    assert_eq!(again["path"], scope["path"]);
    assert_ne!(again["unlock_id"], scope["unlock_id"]);

    core.ok(json!({"op":"lock"}));
    assert_eq!(core.menu()["scope"], Value::Null);
}

#[test]
fn a_request_without_the_flag_gets_no_scope() {
    let dir = directory();
    let path = vault(dir.path(), "first");
    let core = Core::new(dir.path());
    core.open(&path);
    core.unlock();
    for request in [
        json!({"op":"menu","since":0}),
        json!({"op":"quick_search","query":""}),
    ] {
        assert!(core.ok(request).get("scope").is_none());
    }
}
