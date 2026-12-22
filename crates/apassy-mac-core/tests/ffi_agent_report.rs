#![cfg(target_os = "macos")]

use std::ffi::{CStr, CString};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::ptr;

use apassy::broker::model_server::{BouncerSettings, SETTINGS_FILE, StartMode};
use apassy::vault::{
    DecidedBy, DecisionEntry, DecisionMeta, LoggedDecision, RequestKind, RequestSource, Vault,
};
use apassy_mac_core::{
    ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string, apassy_mac_new,
};
use serde_json::{Value, json};

mod common;
use common::assert_shape;

const PASS: &str = "synthetic vault passphrase";
const DAY: u64 = 86_400;
const TODAY: u64 = 1_799_971_200;

struct Client(*mut ApassyMac);

impl Client {
    fn new(dir: &Path) -> Self {
        let config = CString::new(
            json!({"data_dir": dir, "host_home": dir, "start_broker": false, "log_decisions": false})
                .to_string(),
        )
        .unwrap();
        // SAFETY: config is NUL terminated and lives through the call.
        let mac = unsafe { apassy_mac_new(config.as_ptr(), None, None, ptr::null_mut()) };
        assert!(!mac.is_null());
        Self(mac)
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: this test owns the live handle and a NUL-terminated request.
        let reply = unsafe { apassy_mac_call(self.0, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: the reply is NUL terminated and valid until free.
        let value = serde_json::from_slice(unsafe { CStr::from_ptr(reply) }.to_bytes()).unwrap();
        // SAFETY: this test owns the reply and has finished reading it.
        unsafe { apassy_mac_free_string(reply) };
        value
    }

    fn ok(&self, request: Value) -> Value {
        let mut reply = self.call(request);
        assert_eq!(reply["ok"], true, "{reply}");
        reply["result"].take()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: this test owns the handle and has ended every call.
        unsafe { apassy_mac_free(self.0) };
    }
}

fn decision(agent_id: u64, at: u64, asked: bool) -> DecisionEntry {
    DecisionEntry {
        at,
        agent_id,
        agent_name: "Test agent".into(),
        project_dir: "/synthetic/project".into(),
        cwd_rel: String::new(),
        items: Vec::new(),
        user_request: "synthetic user request".into(),
        user_request_source: RequestSource::Agent,
        command: vec!["synthetic-command".into()],
        purpose: "synthetic purpose".into(),
        env_names: Vec::new(),
        declarations: Vec::new(),
        rule_flags: Vec::new(),
        known_safe: false,
        model_facts: Vec::new(),
        pattern: String::new(),
        grant_asks: false,
        asked,
        decision: LoggedDecision::Allow,
        decided_by: if asked {
            DecidedBy::Owner
        } else {
            DecidedBy::Model
        },
        remembered: false,
        policy: String::new(),
        note: String::new(),
        instruction: String::new(),
    }
}

#[test]
fn agent_report_has_the_decisions_of_each_day_and_needs_an_unlocked_vault() {
    let dir = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .unwrap();
    BouncerSettings {
        start: StartMode::Off,
        ..Default::default()
    }
    .save(&dir.path().join(SETTINGS_FILE))
    .unwrap();
    let path = dir.path().join("test.vault");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    let (agent, _) = vault.register_agent("Test agent").unwrap();
    for (at, asked, request) in [
        (TODAY - 10, false, RequestKind::Run),
        (TODAY + 10, true, RequestKind::Run),
        // A browser fill is not a run.
        (TODAY + 20, false, RequestKind::BrowserFill),
    ] {
        vault
            .record_decision_with(
                &decision(agent.id, at, asked),
                &DecisionMeta {
                    request,
                    wait_ms: asked.then_some(8_000),
                },
            )
            .unwrap();
    }
    drop(vault);

    let client = Client::new(dir.path());
    let request = json!({"op":"agent_report","days":[TODAY - DAY, TODAY],"until":TODAY + 100});
    assert_eq!(client.call(request.clone())["error"]["code"], "no_vault");
    client.ok(json!({"op":"vault_open","path":path}));
    assert_eq!(client.call(request.clone())["error"]["code"], "locked");
    client.ok(json!({"op":"unlock","passphrase":PASS}));

    let report = client.ok(request);
    let row = |runs: u64, asked: u64| {
        json!({
            "id": agent.id, "name": "Test agent", "source": "local", "runs": runs,
            "asked": asked, "denied": 0, "allowed_without_asking": runs - asked,
        })
    };
    let expected = json!({
        "total": {
            "since": TODAY - DAY, "until": TODAY + 100, "complete": true,
            "runs": 2, "asked": 1, "denied": 0, "allowed_without_asking": 1,
            "median_answer_ms": 8_000, "owner_answers": 1, "agents": [row(2, 1)],
        },
        "days": [
            {
                "since": TODAY - DAY, "until": TODAY, "complete": true,
                "runs": 1, "asked": 0, "denied": 0, "allowed_without_asking": 1,
                "median_answer_ms": null, "owner_answers": 0, "agents": [row(1, 0)],
            },
            {
                "since": TODAY, "until": TODAY + 100, "complete": true,
                "runs": 1, "asked": 1, "denied": 0, "allowed_without_asking": 0,
                "median_answer_ms": 8_000, "owner_answers": 1, "agents": [row(1, 1)],
            },
        ],
    });
    assert_shape(&report, &expected, "agent_report");
    assert_eq!(report, expected);
    // The report has figures only: no command, purpose, user request, or project.
    assert!(!report.to_string().contains("synthetic"));

    for invalid in [
        json!({"op":"agent_report"}),
        json!({"op":"agent_report","days":[],"until":TODAY}),
        json!({"op":"agent_report","days":[TODAY, TODAY],"until":TODAY + 1}),
        json!({"op":"agent_report","days":[TODAY],"until":TODAY}),
    ] {
        assert_eq!(client.call(invalid)["error"]["code"], "invalid_input");
    }
    client.ok(json!({"op":"lock"}));
    let locked = json!({"op":"agent_report","days":[TODAY],"until":TODAY + 1});
    assert_eq!(client.call(locked)["error"]["code"], "locked");
}
