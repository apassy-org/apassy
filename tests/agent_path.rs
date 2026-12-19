#![cfg(feature = "vault")]

//! Thin agent path (ADR 0004): vault, broker socket, synthetic service, MCP adapter.
//! Synthetic tokens only. This does not prove OS isolation. See tests/isolation.
//!
//! ADR 0025 §3: a connector use without a rule that asks starts only while a bouncer
//! runs, so the brokers here have a fake bouncer. The model does not decide a
//! connector use, so the fake bouncer gets no request.

use crate::common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apassy::agent::client;
use apassy::agent::wire::{Action, WireResponse};
use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, PendingRun};
use apassy::broker::bouncer::BouncerClient;
use apassy::broker::http::TlsClient;
use apassy::broker::model_server::ModelGate;
use apassy::broker::{self, BrokerOptions, SharedVault};
use apassy::contracts::CredentialKind;
use apassy::vault::usage::{UseDecidedBy, UseOutcome};
use apassy::vault::{ActivityDecision, Field, ItemDraft, SecretValue, Vault, VaultErrorKind};
use serde_json::{Value, json};
use tempfile::TempDir;

const PASS: &str = "agent-path-pass-ok";
const SERVICE_TOKEN: &str = "FAKE-SERVICE-TOKEN-4417-canary";
const OP_SUMMARY: &str = "get_sales_summary";
const OP_JOB: &str = "get_report_job_status";

struct DevService {
    child: Child,
    base_url: String,
}

impl Drop for DevService {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_dev_service() -> DevService {
    let mut child = Command::new(env!("CARGO_BIN_EXE_apassy-dev-reporting"))
        .env("APASSY_DEV_REPORTING_TOKEN", SERVICE_TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start synthetic service");
    let stdout = child.stdout.take().expect("service stdout");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read listen line");
    let addr = line
        .trim()
        .strip_prefix("listening on ")
        .expect("listen line")
        .to_owned();
    DevService {
        child,
        base_url: format!("http://{addr}"),
    }
}

struct Fixture {
    dir: TempDir,
    vault: SharedVault,
    socket: PathBuf,
    item_id: u64,
    agent_id: u64,
    token: String,
    _service: Option<DevService>,
    broker: broker::BrokerHandle,
}

fn api_item() -> ItemDraft {
    ItemDraft {
        title: "Reporting staging key".to_owned(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![Field {
            name: "token".to_owned(),
            value: SecretValue::new(SERVICE_TOKEN.to_owned()),
            secret: true,
        }],
    }
}

/// Broker options with a running fake bouncer. A use that waits for the owner by
/// mistake fails after one second, not after the default wait.
fn options(tls: TlsClient) -> BrokerOptions {
    let bouncer = common::fake_bouncer(&[]);
    let mut options = BrokerOptions::with_tls(tls);
    options.bouncer = Some(BouncerClient::new(&bouncer.url).expect("bouncer url"));
    options.approval_timeout = Duration::from_secs(1);
    options
}

fn fixture() -> Fixture {
    let service = start_dev_service();
    let base_url = service.base_url.clone();
    build_fixture(
        &base_url,
        options(TlsClient::platform().expect("platform TLS")),
        Some(service),
    )
}

fn build_fixture(base_url: &str, options: BrokerOptions, service: Option<DevService>) -> Fixture {
    let dir = TempDir::new().expect("temp dir");
    let vault_dir = dir.path().join("vault");
    std::fs::create_dir(&vault_dir).expect("vault dir");
    let mut vault = Vault::create(&vault_dir.join("vault.db"), PASS).expect("create");
    vault.unlock(PASS).expect("unlock");
    let item = vault.add(api_item()).expect("add item");
    vault
        .set_destination(item.id, "reporting-api-v0", base_url)
        .expect("destination");
    let (agent, token) = vault.register_agent("Test agent").expect("register");
    vault
        .set_grant(agent.id, item.id, OP_SUMMARY, true)
        .expect("grant");
    let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let socket = dir.path().join("run").join("broker.sock");
    let handle = broker::start_with(Arc::clone(&shared), &socket, options).expect("start broker");
    Fixture {
        vault: shared,
        socket,
        item_id: item.id,
        agent_id: agent.id,
        token: token.expose().to_owned(),
        _service: service,
        broker: handle,
        dir,
    }
}

fn summary_params(project: &str) -> BTreeMap<String, String> {
    [
        ("project_id", project),
        ("period_start", "2026-09-01"),
        ("period_end", "2026-09-30"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

fn call(
    fx: &Fixture,
    token: &str,
    operation: &str,
    params: BTreeMap<String, String>,
) -> WireResponse {
    client::send(
        &fx.socket,
        token,
        Action::Call {
            item_id: fx.item_id,
            operation: operation.to_owned(),
            params,
        },
    )
    .expect("broker answer")
}

fn error_code(response: &WireResponse) -> &str {
    assert!(!response.ok, "expected a refusal: {response:?}");
    response
        .error
        .as_ref()
        .map_or("", |error| error.code.as_str())
}

fn assert_no_secret(value: &impl std::fmt::Debug) {
    let text = format!("{value:?}");
    assert!(!text.contains(SERVICE_TOKEN), "secret leaked: {text}");
}

fn with_vault<T>(fx: &Fixture, f: impl FnOnce(&mut Vault) -> T) -> T {
    let mut guard = fx.vault.lock().expect("vault mutex");
    f(guard.as_mut().expect("open vault"))
}

#[test]
fn permitted_call_returns_only_permitted_fields() {
    let fx = fixture();
    let list = client::send(&fx.socket, &fx.token, Action::ListAccess).expect("list");
    assert!(list.ok, "{list:?}");
    let result = list.result.clone().expect("list result");
    assert_eq!(result["items"][0]["item_id"], json!(fx.item_id));
    assert_eq!(result["items"][0]["operations"][0]["name"], OP_SUMMARY);
    assert_eq!(
        result["items"][0]["operations"].as_array().map(Vec::len),
        Some(1)
    );
    assert_no_secret(&list);

    let response = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert!(response.ok, "{response:?}");
    let output = response.result.clone().expect("output");
    assert_eq!(output["total_amount"], "12840.50");
    assert_eq!(output["order_count"], 318);
    assert!(output.get("internal_debug_note").is_none());
    assert_no_secret(&response);

    let activity = with_vault(&fx, |vault| vault.recent_activity(10).expect("activity"));
    assert_eq!(activity[0].decision, ActivityDecision::Allow);
    assert_eq!(activity[0].operation, OP_SUMMARY);
    assert_eq!(activity[0].agent_id, Some(fx.agent_id));
    assert_no_secret(&activity);
}

/// The bouncer is off in Settings > Agents: the gate refuses each model request.
#[derive(Debug)]
struct OffGate;

impl ModelGate for OffGate {
    fn before_model(&self) -> Result<(), String> {
        Err("the bouncer is off in Settings.".to_owned())
    }
}

/// The first waiting use, within 5 seconds.
fn waiting(fx: &Fixture) -> PendingRun {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(run) = fx.broker.approvals().pending().into_iter().next() {
            return run;
        }
        assert!(Instant::now() < end, "no use waits");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// ADR 0025 §3: without a running bouncer, each connector use waits for the owner, as
/// a run does. No model set: the use waits until the (short) owner time limit. The
/// gate of Settings > Agents refuses: the use waits, and the owner approves it.
#[test]
fn a_connector_use_without_a_running_bouncer_waits_for_the_owner() {
    let service = start_dev_service();
    let base_url = service.base_url.clone();
    let mut no_model = BrokerOptions::with_tls(TlsClient::platform().expect("TLS"));
    no_model.approval_timeout = Duration::from_millis(300);
    let fx = build_fixture(&base_url, no_model, Some(service));
    let timed_out = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&timed_out), "approval_timeout");
    assert_no_secret(&timed_out);
    let uses = with_vault(&fx, |vault| vault.item_uses(fx.item_id, 5)).expect("uses");
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0].outcome, UseOutcome::TimedOut);
    assert_eq!(uses[0].decided_by, UseDecidedBy::Owner);
    drop(fx);

    let service = start_dev_service();
    let base_url = service.base_url.clone();
    let bouncer = common::fake_bouncer(&[]);
    let mut off = BrokerOptions::with_tls(TlsClient::platform().expect("TLS"));
    off.bouncer = Some(BouncerClient::new(&bouncer.url).expect("bouncer url"));
    off.model_gate = Some(Arc::new(OffGate));
    off.approval_timeout = Duration::from_secs(5);
    let fx = build_fixture(&base_url, off, Some(service));
    let handle = std::thread::spawn({
        let socket = fx.socket.clone();
        let token = fx.token.clone();
        let item_id = fx.item_id;
        move || {
            client::send(
                &socket,
                &token,
                Action::Call {
                    item_id,
                    operation: OP_SUMMARY.to_owned(),
                    params: summary_params("project-a-synthetic"),
                },
            )
            .expect("broker answer")
        }
    });
    let pending = waiting(&fx);
    assert_eq!(pending.command[0], "apassy_use_credential");
    // The question of the real connector producer (`src/broker/decide.rs`) carries the
    // declared action of its operation, is certain of it, and is no mail or capture
    // (relay-questions-v1 section 22.4): the watch policy reads these.
    let declared = apassy::broker::profile::find(&pending.command[1])
        .and_then(|profile| profile.operation(&pending.command[2]))
        .expect("the operation of the question");
    assert_eq!(pending.command[2], OP_SUMMARY);
    assert_eq!(pending.question.action, declared.action);
    assert!(pending.question.action_known);
    assert!(!pending.question.mail && !pending.question.capture);
    let policy = apassy::questions::watch_run::RunPolicy::of(&pending.question)
        .expect("a connector question has a policy");
    assert!(policy.action_known);
    assert!(policy.flags.is_empty(), "{policy:?}");
    assert!(
        pending.question.why.contains("No bouncer runs")
            && pending.question.why.contains("off in Settings"),
        "{}",
        pending.question.why
    );
    let proof = OwnerGate::new(Arc::clone(&fx.vault), None)
        .authorize(
            OwnerAction::ApproveRun(pending),
            OwnerCheck::passphrase(PASS),
        )
        .expect("owner check");
    assert_eq!(fx.broker.approvals().approve(proof), Ok(()));
    let approved = handle.join().expect("call thread");
    assert!(approved.ok, "{approved:?}");
    assert_eq!(
        approved.result.as_ref().expect("result")["order_count"],
        318
    );
    assert_no_secret(&approved);
    let uses = with_vault(&fx, |vault| vault.item_uses(fx.item_id, 5)).expect("uses");
    assert_eq!(uses[0].outcome, UseOutcome::Allowed);
    assert_eq!(uses[0].decided_by, UseDecidedBy::Owner);
    // The model does not decide a connector use.
    assert!(bouncer.bodies.lock().expect("bodies").is_empty());
    // Assert the decision path above, rather than timing fixture startup,
    // SQLCipher derivation, TLS setup and teardown on a shared CI runner.
}

/// With a running bouncer, a use without a rule that asks starts without a question,
/// and the model is not asked.
#[test]
fn a_connector_use_with_a_running_bouncer_starts_without_the_model() {
    let service = start_dev_service();
    let base_url = service.base_url.clone();
    let bouncer = common::fake_bouncer(&[]);
    let mut running = BrokerOptions::with_tls(TlsClient::platform().expect("TLS"));
    running.bouncer = Some(BouncerClient::new(&bouncer.url).expect("bouncer url"));
    running.approval_timeout = Duration::from_secs(1);
    let fx = build_fixture(&base_url, running, Some(service));
    let response = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert!(response.ok, "{response:?}");
    assert!(fx.broker.approvals().pending().is_empty());
    assert!(bouncer.bodies.lock().expect("bodies").is_empty());
    let uses = with_vault(&fx, |vault| vault.item_uses(fx.item_id, 5)).expect("uses");
    assert_eq!(uses[0].outcome, UseOutcome::Allowed);
    assert_eq!(uses[0].decided_by, UseDecidedBy::Bouncer);
}

#[test]
fn a_connector_never_sends_a_totp_setup_uri_even_with_a_grant_and_bouncer() {
    // No service is needed: refuse before connecting, even when the connector
    // has an existing token grant and would otherwise run automatically.
    let fx = build_fixture(
        "http://127.0.0.1:9",
        options(TlsClient::platform().expect("TLS")),
        None,
    );
    let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    with_vault(&fx, |vault| {
        let revision = vault.details(fx.item_id).unwrap().summary.revision;
        let mut draft = api_item();
        draft.fields[0].value = SecretValue::new(format!(
            "otpauth://totp/Synthetic?secret={seed}&issuer=Synthetic"
        ));
        vault.update(fx.item_id, revision, draft).unwrap();
        assert!(vault.process_binding(fx.item_id).unwrap().is_none());
    });
    let response = call(&fx, &fx.token, OP_SUMMARY, summary_params("synthetic"));
    assert_eq!(error_code(&response), "setup_key_refused");
    assert!(fx.broker.approvals().pending().is_empty());
    let evidence = with_vault(&fx, |vault| {
        format!("{response:?} {:?}", vault.recent_activity(10).unwrap())
    });
    assert!(!evidence.contains(seed));
    assert!(!evidence.contains("otpauth://"));
}

#[test]
fn refusals_are_specific_and_recorded() {
    let fx = fixture();
    let no_grant = call(
        &fx,
        &fx.token,
        OP_JOB,
        BTreeMap::from([("job_id".into(), "job-1".into())]),
    );
    assert_eq!(error_code(&no_grant), "not_granted");

    let mut injected = summary_params("project-a-synthetic");
    injected.insert("url".into(), "http://evil.invalid".into());
    assert_eq!(
        error_code(&call(&fx, &fx.token, OP_SUMMARY, injected)),
        "invalid_params"
    );

    let traversal = summary_params("../admin");
    assert_eq!(
        error_code(&call(&fx, &fx.token, OP_SUMMARY, traversal)),
        "invalid_params"
    );

    let echo = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("echo-token-canary"),
    );
    assert_eq!(error_code(&echo), "output_blocked");
    assert_no_secret(&echo);

    let bad_token = "apassy_agt_0000000000000000000000000000000000000000000000000000000000000000";
    let unknown = call(
        &fx,
        bad_token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&unknown), "unauthenticated");

    let activity = with_vault(&fx, |vault| vault.recent_activity(20).expect("activity"));
    let denies = activity
        .iter()
        .filter(|entry| entry.decision == ActivityDecision::Deny)
        .count();
    assert!(denies >= 4, "{activity:?}");
    assert!(
        activity
            .iter()
            .any(|entry| entry.decision == ActivityDecision::Error)
    );
    assert_no_secret(&activity);
}

#[test]
fn revoke_lock_and_destination_rules() {
    let fx = fixture();
    with_vault(&fx, |vault| vault.lock().expect("lock"));
    let locked = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&locked), "vault_locked");
    with_vault(&fx, |vault| vault.unlock(PASS).expect("unlock"));

    with_vault(&fx, |vault| {
        vault
            .set_destination(fx.item_id, "reporting-api-v0", "http://10.0.0.1:80")
            .expect("store plain remote destination");
    });
    let remote = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&remote), "destination_not_permitted");

    with_vault(&fx, |vault| {
        vault.revoke_agent(fx.agent_id).expect("revoke")
    });
    let revoked = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&revoked), "unauthenticated");
    let grants = with_vault(&fx, |vault| {
        vault.grants_for_agent(fx.agent_id).expect("grants")
    });
    assert!(grants.is_empty());
}

#[test]
fn delete_item_removes_links_and_restore_revokes_agents() {
    let fx = fixture();
    let backup = fx.dir.path().join("backup.db");
    with_vault(&fx, |vault| vault.backup(&backup).expect("backup"));
    let restored_path = fx.dir.path().join("restored.db");
    let mut restored = Vault::restore(&backup, &restored_path, PASS).expect("restore");
    restored.unlock(PASS).expect("unlock restored");
    let agents = restored.list_agents().expect("agents");
    assert_eq!(agents.len(), 1);
    assert!(agents[0].revoked, "restore must revoke agents");
    assert!(restored.authenticate_agent(&fx.token).is_err());
    assert!(
        restored
            .grants_for_agent(fx.agent_id)
            .expect("grants")
            .is_empty()
    );

    with_vault(&fx, |vault| {
        vault.unlock(PASS).expect("unlock after backup");
        let revision = vault.details(fx.item_id).expect("details").summary.revision;
        vault.delete(fx.item_id, revision).expect("delete");
        assert!(
            vault
                .grants_for_agent(fx.agent_id)
                .expect("grants")
                .is_empty()
        );
        assert!(
            vault
                .destination(fx.item_id)
                .expect("destination")
                .is_none()
        );
    });
}

/// Goal item V4 on the connector path: a restored item with a connector waits for the
/// owner review. The item delete removes the review mark.
#[test]
fn restored_connector_waits_for_the_owner_review() {
    let fx = fixture();
    let backup = fx.dir.path().join("connector.bak");
    with_vault(&fx, |vault| vault.backup(&backup).expect("backup"));
    let mut restored =
        Vault::restore(&backup, &fx.dir.path().join("connector.db"), PASS).expect("restore");
    restored.unlock(PASS).expect("unlock");
    assert_eq!(
        restored.items_needing_review().expect("review"),
        vec![fx.item_id]
    );
    let (agent, token) = restored.register_agent("Test agent").expect("register");
    restored
        .set_grant(agent.id, fx.item_id, OP_SUMMARY, true)
        .expect("grant");
    let token = token.expose().to_owned();
    let slot: SharedVault = Arc::new(Mutex::new(Some(restored)));
    let socket = fx.dir.path().join("run2").join("broker.sock");
    let _broker = broker::start_with(
        Arc::clone(&slot),
        &socket,
        options(TlsClient::platform().expect("TLS")),
    )
    .expect("broker");
    let request = || Action::Call {
        item_id: fx.item_id,
        operation: OP_SUMMARY.to_owned(),
        params: summary_params("project-a-synthetic"),
    };
    let refused = client::send(&socket, &token, request()).expect("answer");
    assert_eq!(error_code(&refused), "review_required");
    let list = client::send(&socket, &token, Action::ListAccess).expect("list");
    assert_eq!(
        list.result.as_ref().expect("result")["items"][0]["owner_review_needed"],
        true
    );
    slot.lock()
        .expect("slot")
        .as_mut()
        .expect("open")
        .confirm_review(fx.item_id)
        .expect("confirm");
    let ok = client::send(&socket, &token, request()).expect("answer");
    assert!(ok.ok, "{ok:?}");
    assert_no_secret(&ok);

    // A second restore marks the item again. A delete removes the mark with the item.
    let mut again =
        Vault::restore(&backup, &fx.dir.path().join("connector-2.db"), PASS).expect("restore");
    again.unlock(PASS).expect("unlock");
    assert!(again.needs_review(fx.item_id).expect("review"));
    let revision = again.details(fx.item_id).expect("details").summary.revision;
    again.delete(fx.item_id, revision).expect("delete");
    assert!(again.items_needing_review().expect("review").is_empty());
}

/// Move every token issue time back by `days`. The vault connection is closed while a raw
/// SQLCipher connection writes. Tests only: this stands in for the passage of time.
fn age_tokens(fx: &Fixture, days: i64) {
    with_vault(fx, |vault| vault.lock().expect("lock"));
    let conn =
        rusqlite::Connection::open(fx.dir.path().join("vault").join("vault.db")).expect("raw open");
    crate::common::key_raw(&conn, PASS).expect("key");
    conn.execute(
        "UPDATE agent SET token_issued_at = token_issued_at - ?1",
        [days * 86_400],
    )
    .expect("age tokens");
    conn.close().map_err(|(_, err)| err).expect("close");
    with_vault(fx, |vault| vault.unlock(PASS).expect("unlock"));
}

/// Goal item P1: a token expires after the token lifetime (default 30 days). The owner
/// can change the lifetime and rotate a token. A restore still revokes every agent.
#[test]
fn tokens_expire_and_rotation_replaces_them() {
    let fx = fixture();
    let params = || summary_params("project-a-synthetic");
    let agent = with_vault(&fx, |vault| {
        assert_eq!(vault.token_lifetime_days().expect("lifetime"), 30);
        vault.list_agents().expect("agents").remove(0)
    });
    assert_eq!(agent.token_expires_at - agent.token_issued_at, 30 * 86_400);
    with_vault(&fx, |vault| {
        for bad in [0, 366] {
            let err = vault.set_token_lifetime_days(bad).unwrap_err();
            assert_eq!(err.kind(), VaultErrorKind::InvalidInput);
        }
        vault.set_token_lifetime_days(7).expect("lifetime");
        let agent = vault.list_agents().expect("agents").remove(0);
        assert_eq!(agent.token_expires_at - agent.token_issued_at, 7 * 86_400);
    });

    age_tokens(&fx, 6);
    assert!(call(&fx, &fx.token, OP_SUMMARY, params()).ok);
    age_tokens(&fx, 2);
    let expired = call(&fx, &fx.token, OP_SUMMARY, params());
    assert_eq!(error_code(&expired), "token_expired");
    let message = &expired.error.as_ref().expect("error").message;
    assert!(message.contains("expired on"), "{message}");
    assert!(message.contains("Rotate token"), "{message}");
    let list = client::send(&fx.socket, &fx.token, Action::ListAccess).expect("list");
    assert_eq!(error_code(&list), "token_expired");
    with_vault(&fx, |vault| {
        let err = vault.authenticate_agent(&fx.token).unwrap_err();
        assert_eq!(err.kind(), VaultErrorKind::Expired);
        assert_eq!(
            vault.identify_agent(&fx.token).expect("identify").id,
            fx.agent_id
        );
        let activity = vault.recent_activity(1).expect("activity");
        assert_eq!(activity[0].agent_name, "Test agent");
        assert_eq!(activity[0].decision, ActivityDecision::Deny);
        assert!(activity[0].reason.contains("expired"));
    });

    // The lifetime applies to every token from its issue time.
    with_vault(&fx, |vault| {
        vault.set_token_lifetime_days(30).expect("lifetime")
    });
    assert!(call(&fx, &fx.token, OP_SUMMARY, params()).ok);
    with_vault(&fx, |vault| {
        vault.set_token_lifetime_days(7).expect("lifetime")
    });
    assert_eq!(
        error_code(&call(&fx, &fx.token, OP_SUMMARY, params())),
        "token_expired"
    );

    // Rotation gives a new token with a new issue time. The old token stops working.
    let rotated = with_vault(&fx, |vault| {
        vault
            .rotate_agent_token(fx.agent_id)
            .expect("rotate")
            .expose()
            .to_owned()
    });
    assert_ne!(rotated, fx.token);
    assert_eq!(
        error_code(&call(&fx, &fx.token, OP_SUMMARY, params())),
        "unauthenticated"
    );
    let ok = call(&fx, &rotated, OP_SUMMARY, params());
    assert!(ok.ok, "the grants stay after a rotation: {ok:?}");
    assert_no_secret(&ok);
    let agent = with_vault(&fx, |vault| vault.list_agents().expect("agents").remove(0));
    assert!(!agent.token_expired_at(agent.token_issued_at));
    assert_eq!(agent.token_expires_at - agent.token_issued_at, 7 * 86_400);

    // A restore still revokes every agent, also after a rotation.
    let backup = fx.dir.path().join("rotated.bak");
    with_vault(&fx, |vault| vault.backup(&backup).expect("backup"));
    let mut restored =
        Vault::restore(&backup, &fx.dir.path().join("rotated.db"), PASS).expect("restore");
    restored.unlock(PASS).expect("unlock restored");
    assert_eq!(
        restored.authenticate_agent(&rotated).unwrap_err().kind(),
        VaultErrorKind::NotFound
    );
    assert!(restored.list_agents().expect("agents")[0].revoked);
    assert_eq!(
        restored.rotate_agent_token(fx.agent_id).unwrap_err().kind(),
        VaultErrorKind::InvalidInput,
        "a revoked agent cannot rotate"
    );
    assert_eq!(
        restored.rotate_agent_token(999).unwrap_err().kind(),
        VaultErrorKind::NotFound
    );
}

#[test]
fn mcp_adapter_explains_an_expired_token() {
    let fx = fixture();
    with_vault(&fx, |vault| {
        vault.set_token_lifetime_days(1).expect("lifetime")
    });
    age_tokens(&fx, 2);
    let mut mcp = McpProcess::start(&fx.socket, &fx.token);
    let reply = mcp.request(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "apassy_list_access", "arguments": {}}
    }));
    assert_eq!(reply["result"]["isError"], true, "{reply}");
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(
        text.starts_with("token_expired: The Apassy agent token expired."),
        "{text}"
    );
    assert_eq!(
        reply["result"]["structuredContent"]["code"],
        "token_expired"
    );
    assert!(text.contains("Rotate token"), "{text}");
    assert!(!text.contains(&fx.token));
    assert!(!reply.to_string().contains(SERVICE_TOKEN));
}

struct McpProcess {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl McpProcess {
    fn start(socket: &Path, token: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_apassy-mcp"))
            .env("APASSY_AGENT_TOKEN", token)
            .env("APASSY_BROKER_SOCKET", socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start adapter");
        let stdout = BufReader::new(child.stdout.take().expect("adapter stdout"));
        Self { child, stdout }
    }

    fn request(&mut self, message: &Value) -> Value {
        let stdin = self.child.stdin.as_mut().expect("adapter stdin");
        writeln!(stdin, "{message}").expect("write request");
        stdin.flush().expect("flush");
        let mut line = String::new();
        self.stdout.read_line(&mut line).expect("read reply");
        serde_json::from_str(&line).expect("reply JSON")
    }
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn mcp_adapter_process_round_trip() {
    let fx = fixture();
    let mut mcp = McpProcess::start(&fx.socket, &fx.token);
    let init = mcp.request(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
    }));
    assert_eq!(init["result"]["serverInfo"]["name"], "apassy");
    let tools = mcp.request(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let tools = tools["result"]["tools"].as_array().expect("tool list");
    assert_eq!(tools.len(), 16);
    for name in [
        "apassy_fill_in_browser",
        "apassy_prepare_mail_task",
        "apassy_mail_task_status",
        "apassy_send_task_mail",
    ] {
        assert!(tools.iter().any(|tool| tool["name"] == name), "{name}");
    }

    let reply = mcp.request(&json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "apassy_use_credential", "arguments": {
            "item_id": fx.item_id,
            "operation": OP_SUMMARY,
            "params": {"project_id": "project-a-synthetic", "period_start": "2026-09-01", "period_end": "2026-09-30"}
        }}
    }));
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    assert_eq!(
        reply["result"]["structuredContent"]["result"]["order_count"],
        318
    );
    assert!(!reply.to_string().contains(SERVICE_TOKEN));

    let refused = mcp.request(&json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "apassy_use_credential", "arguments": {
            "item_id": fx.item_id, "operation": OP_JOB, "params": {"job_id": "job-1"}
        }}
    }));
    assert_eq!(refused["result"]["isError"], true);
    let text = refused["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.starts_with("not_granted"), "{text}");
}

/// Same-user control, then the sandboxed adapter. Skipped where `sandbox-exec` is absent.
/// This is a fixture profile. It is not the product isolation profile.
#[test]
fn sandboxed_adapter_uses_broker_but_cannot_read_vault() {
    let sandbox = Path::new("/usr/bin/sandbox-exec");
    if !sandbox.exists() {
        eprintln!("SKIP: sandbox-exec is not available. This is not isolation evidence.");
        return;
    }
    let fx = fixture();
    let vault_dir = std::fs::canonicalize(fx.dir.path().join("vault")).expect("vault dir");
    let vault_file = vault_dir.join("vault.db");
    let quoted = vault_dir
        .display()
        .to_string()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let profile = format!(
        "(version 1)(allow default)(deny file-read* (subpath \"{quoted}\"))(deny file-write* (subpath \"{quoted}\"))(deny network-outbound (remote ip))"
    );

    let control = Command::new("/bin/cat")
        .arg(&vault_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("control read");
    assert!(
        control.success(),
        "a same-user process can read the vault file"
    );

    let blocked = Command::new(sandbox)
        .args(["-p", &profile, "/bin/cat"])
        .arg(&vault_file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("sandboxed read");
    assert!(!blocked.success(), "the sandbox must refuse the vault file");

    let mut child = Command::new(sandbox)
        .args(["-p", &profile])
        .arg(env!("CARGO_BIN_EXE_apassy-mcp"))
        .env("APASSY_AGENT_TOKEN", &fx.token)
        .env("APASSY_BROKER_SOCKET", &fx.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start sandboxed adapter");
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut mcp = McpProcess { child, stdout };
    let reply = mcp.request(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "apassy_use_credential", "arguments": {
            "item_id": fx.item_id,
            "operation": OP_SUMMARY,
            "params": {"project_id": "project-a-synthetic", "period_start": "2026-09-01", "period_end": "2026-09-30"}
        }}
    }));
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    assert_eq!(
        reply["result"]["structuredContent"]["result"]["order_count"],
        318
    );
    assert!(!reply.to_string().contains(SERVICE_TOKEN));
}

// ---- HTTPS destinations (ADR 0005). The test CA exists only in a temporary directory. ----

struct TestPki {
    _dir: TempDir,
    ca: Vec<u8>,
    leaf: Vec<u8>,
    key: Vec<u8>,
}

/// Make a test CA and a leaf certificate for DNS name `localhost` with the system `openssl`.
fn make_test_pki() -> Option<TestPki> {
    let openssl = Path::new("/usr/bin/openssl");
    if !openssl.exists() {
        return None;
    }
    let dir = TempDir::new().expect("pki dir");
    let run = |args: &[&str]| {
        let status = Command::new(openssl)
            .args(args)
            .current_dir(dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run openssl");
        assert!(status.success(), "openssl {args:?}");
    };
    std::fs::write(
        dir.path().join("leaf.ext"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
    )
    .expect("write ext");
    run(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        "ca.key",
    ]);
    run(&[
        "req",
        "-x509",
        "-new",
        "-key",
        "ca.key",
        "-subj",
        "/CN=Apassy Test CA",
        "-days",
        "2",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-out",
        "ca.pem",
    ]);
    run(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        "leaf.key",
    ]);
    run(&[
        "req",
        "-new",
        "-key",
        "leaf.key",
        "-subj",
        "/CN=localhost",
        "-out",
        "leaf.csr",
    ]);
    // LibreSSL signs with SHA-1 by default. macOS refuses SHA-1 certificates.
    run(&[
        "x509",
        "-req",
        "-sha256",
        "-in",
        "leaf.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "2",
        "-extfile",
        "leaf.ext",
        "-out",
        "leaf.pem",
    ]);
    run(&["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
    run(&[
        "x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der",
    ]);
    run(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        "leaf.key",
        "-outform",
        "DER",
        "-out",
        "leaf.key.der",
    ]);
    let read = |name: &str| std::fs::read(dir.path().join(name)).expect("read pki file");
    Some(TestPki {
        ca: read("ca.der"),
        leaf: read("leaf.der"),
        key: read("leaf.key.der"),
        _dir: dir,
    })
}

/// A TLS reporting service on 127.0.0.1. It counts requests that reach the HTTP layer.
struct TlsService {
    port: u16,
    requests: Arc<std::sync::atomic::AtomicUsize>,
    authorized: Arc<std::sync::atomic::AtomicUsize>,
}

fn start_tls_service(pki: &TestPki) -> TlsService {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(pki.leaf.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key.clone())),
        )
        .expect("server cert");
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS service");
    let port = listener.local_addr().expect("addr").port();
    let requests = Arc::new(AtomicUsize::new(0));
    let authorized = Arc::new(AtomicUsize::new(0));
    let (req_count, auth_count) = (Arc::clone(&requests), Arc::clone(&authorized));
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let conn = rustls::ServerConnection::new(Arc::clone(&config)).expect("server conn");
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => break,
                }
            }
            if !head.ends_with(b"\r\n\r\n") {
                continue; // The handshake failed. No request arrived.
            }
            req_count.fetch_add(1, Ordering::SeqCst);
            let text = String::from_utf8_lossy(&head);
            if !text.contains(&format!("Authorization: Bearer {SERVICE_TOKEN}")) {
                let _ = tls.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
                continue;
            }
            auth_count.fetch_add(1, Ordering::SeqCst);
            let response: &[u8] = if text.contains("/projects/redirect-me/") {
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.invalid/\r\nContent-Length: 0\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n1c\r\n{\"project_id\":\"project-a-syn\r\n4f\r\nthetic\",\"currency\":\"EUR\",\"total_amount\":\"99.00\",\"order_count\":7,\"extra\":\"drop\"}\r\n0\r\n\r\n"
            };
            let _ = tls.write_all(response);
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(&mut tls.sock);
        }
    });
    TlsService {
        port,
        requests,
        authorized,
    }
}

fn test_root_client(pki: &TestPki) -> TlsClient {
    TlsClient::with_extra_roots(vec![rustls::pki_types::CertificateDer::from(
        pki.ca.clone(),
    )])
    .expect("TLS client with test root")
}

#[test]
fn https_destination_with_trusted_test_root() {
    let Some(pki) = make_test_pki() else {
        eprintln!("SKIP: /usr/bin/openssl is not available.");
        return;
    };
    let service = start_tls_service(&pki);
    let fx = build_fixture(
        &format!("https://localhost:{}", service.port),
        options(test_root_client(&pki)),
        None,
    );
    let response = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert!(response.ok, "{response:?}");
    let output = response.result.clone().expect("output");
    assert_eq!(output["project_id"], "project-a-synthetic");
    assert_eq!(output["order_count"], 7);
    assert!(output.get("extra").is_none());
    assert_no_secret(&response);
    assert_eq!(
        service.authorized.load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    let redirect = call(&fx, &fx.token, OP_SUMMARY, summary_params("redirect-me"));
    assert_eq!(error_code(&redirect), "destination_error");
}

#[test]
fn https_refuses_untrusted_or_mismatched_certificates_before_the_request() {
    use std::sync::atomic::Ordering;
    let Some(pki) = make_test_pki() else {
        eprintln!("SKIP: /usr/bin/openssl is not available.");
        return;
    };
    let service = start_tls_service(&pki);

    // The macOS trust store does not trust the test CA.
    let untrusted = build_fixture(
        &format!("https://localhost:{}", service.port),
        options(TlsClient::platform().expect("platform TLS")),
        None,
    );
    let refused = call(
        &untrusted,
        &untrusted.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&refused), "tls_failed");

    // The certificate names DNS localhost, not the IP address.
    let mismatch = build_fixture(
        &format!("https://127.0.0.1:{}", service.port),
        options(test_root_client(&pki)),
        None,
    );
    let refused = call(
        &mismatch,
        &mismatch.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&refused), "tls_failed");

    assert_eq!(
        service.requests.load(Ordering::SeqCst),
        0,
        "no HTTP request, and so no token, may reach the service after a failed TLS check"
    );
    let activity = with_vault(&mismatch, |vault| {
        vault.recent_activity(5).expect("activity")
    });
    assert_eq!(activity[0].decision, ActivityDecision::Error);
}

/// Schema 10: an archived connector item is refused and hidden from the access list.
/// Back from the archive, the call works again. The history records each step.
#[test]
fn an_archived_connector_is_refused_until_it_comes_back() {
    use apassy::vault::ItemEventKind;

    let fx = fixture();
    with_vault(&fx, |vault| {
        vault.set_archived(fx.item_id, true).expect("archive");
        // A second archive changes nothing and records nothing.
        vault.set_archived(fx.item_id, true).expect("archive again");
    });
    let refused = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert_eq!(error_code(&refused), "item_archived");
    let list = client::send(&fx.socket, &fx.token, Action::ListAccess).expect("list");
    assert_eq!(
        list.result.as_ref().expect("result")["items"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    with_vault(&fx, |vault| {
        vault.set_archived(fx.item_id, false).expect("unarchive");
    });
    let ok = call(
        &fx,
        &fx.token,
        OP_SUMMARY,
        summary_params("project-a-synthetic"),
    );
    assert!(ok.ok, "{ok:?}");
    with_vault(&fx, |vault| {
        let kinds: Vec<_> = vault
            .item_events(fx.item_id, 10)
            .expect("history")
            .iter()
            .map(|event| event.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                ItemEventKind::Unarchived,
                ItemEventKind::Archived,
                ItemEventKind::OperationAllowed,
                ItemEventKind::Connector,
                ItemEventKind::Created,
            ]
        );
        let log = vault.item_activity(fx.item_id, 10).expect("log");
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].decision, ActivityDecision::Allow);
        assert_eq!(log[1].decision, ActivityDecision::Deny);
        assert!(log[1].reason.contains("archived"), "{}", log[1].reason);
    });
}
