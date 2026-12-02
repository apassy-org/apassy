//! Synthetic MCP connections and a disposable broker/vault. No host configuration,
//! owner data, keychain, running application, or provider is used.
use super::*;
use crate::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, PendingRun};
use crate::broker::http::TlsClient;
use crate::broker::{self, BrokerHandle, BrokerOptions, SharedVault};
use crate::contracts::CredentialKind;
use crate::vault::{Field, ItemDraft, SecretValue, Vault};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;
use tempfile::TempDir;

const PASS: &str = "synthetic-mcp-passphrase";
const SECRET: &str = "FAKE-mcp-vault-canary-73109";
const UNRELATED: &str = "FAKE-unrelated-output-canary-88902";
/// How often the adapter of a test connection repeats its progress note.
const CADENCE: Duration = Duration::from_millis(25);

fn mail_params(prepare: bool) -> Value {
    if prepare {
        json!({"name":TOOL_PREPARE_MAIL_TASK,"arguments":{
            "item_id":7,"recipients":["one@example.test"],"subject":"Synthetic subject",
            "body":"Synthetic body","ttl_minutes":15,"purpose":"Synthetic mail task",
            "cwd":"/synthetic/project","idempotency_key":"synthetic-mail-prepare"
        },"_meta":{"progressToken":"synthetic-mail"}})
    } else {
        json!({"name":TOOL_SEND_TASK_MAIL,"arguments":{
            "task_id":"synthetic-task","recipient":"one@example.test",
            "cwd":"/synthetic/project","user_request":"Send the approved message",
            "idempotency_key":"synthetic-mail-send"
        },"_meta":{"progressToken":"synthetic-mail"}})
    }
}

#[test]
fn mail_only_process_binding_is_outer_wire_context_and_never_tool_output() {
    use crate::agent::wire::{WireRequest, is_mail_process_session};
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("mail-process-stub.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let stub = std::thread::spawn(move || {
        let mut binding = None;
        for index in 0..5 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            io::BufReader::new(&stream).read_line(&mut line).unwrap();
            let request: WireRequest = serde_json::from_str(&line).unwrap();
            if index < 3 {
                let session = request.host_session.as_deref().unwrap();
                assert!(is_mail_process_session(session));
                if let Some(previous) = binding.as_deref() {
                    assert_eq!(session, previous);
                } else {
                    binding = Some(session.to_owned());
                }
                assert!(
                    !serde_json::to_string(&request.action)
                        .unwrap()
                        .contains(session)
                );
            } else {
                assert!(matches!(
                    request.action,
                    Action::ListAccess | Action::OperationStatus { .. }
                ));
                assert!(
                    request.host_session.is_none(),
                    "ordinary requests keep original context"
                );
            }
            serde_json::to_writer(
                &mut stream,
                &WireResponse::success(json!({"state":"synthetic"})),
            )
            .unwrap();
            stream.write_all(b"\n").unwrap();
        }
        binding.unwrap()
    });
    let config = AdapterConfig {
        socket,
        token: Some("synthetic-token".into()),
        host_session: None,
    };
    let mut responses = Vec::new();
    for params in [
        mail_params(true),
        mail_params(false),
        json!({"name":TOOL_MAIL_TASK_STATUS,"arguments":{"task_id":"synthetic-task","cwd":"/synthetic/project"}}),
        json!({"name":TOOL_LIST_ACCESS}),
        json!({"name":TOOL_LIST_ACCESS,"arguments":{"operation_id":"0123456789abcdef0123456789abcdef"}}),
    ] {
        let result = call_tool(&config, &params);
        assert_eq!(result["isError"], false);
        responses.push(result);
    }
    let binding = stub.join().unwrap();
    assert!(
        !serde_json::to_string(&responses)
            .unwrap()
            .contains(&binding)
    );
}

#[test]
fn mail_mcp_forwards_only_typed_local_tracked_actions_and_retains_receipt() {
    use crate::agent::wire::WireRequest;
    use std::os::unix::net::UnixListener;
    for prepare in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mail-stub.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let stub = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            io::BufReader::new(&stream).read_line(&mut line).unwrap();
            let request: WireRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(
                request.host_session.as_deref(),
                Some("synthetic-mail-session")
            );
            let Action::Tracked {
                operation_id,
                idempotency_key,
                action,
            } = &request.action
            else {
                panic!("mail mutation must be tracked")
            };
            assert!(valid_operation_id(operation_id));
            assert_eq!(
                idempotency_key.as_deref(),
                Some(if prepare {
                    "synthetic-mail-prepare"
                } else {
                    "synthetic-mail-send"
                })
            );
            let mut expected = mail_params(prepare)["arguments"].clone();
            expected.as_object_mut().unwrap().remove("idempotency_key");
            expected["kind"] = json!(if prepare {
                "prepare_mail_task"
            } else {
                "send_task_mail"
            });
            assert_eq!(serde_json::to_value(action).unwrap(), expected);
            let result =
                json!({"task_id":"synthetic-task","state":if prepare {"pending"} else {"sent"}});
            let mut response = WireResponse::success(result);
            response.operation_id = Some(operation_id.clone());
            serde_json::to_writer(&mut stream, &response).unwrap();
            stream.write_all(b"\n").unwrap();
        });
        let mut host = Host::new(AdapterConfig {
            socket,
            token: Some("synthetic-mail-token".into()),
            host_session: Some("synthetic-mail-session".into()),
        });
        host.call(1, mail_params(prepare));
        let operation = host.operation();
        let response = host.reply(1);
        assert_eq!(response["isError"], false);
        assert_eq!(response["structuredContent"]["operation_id"], operation);
        assert_eq!(
            response["structuredContent"]["result"]["task_id"],
            "synthetic-task"
        );
        stub.join().unwrap();
    }
}

#[test]
fn mail_mcp_preserves_pending_prepare_on_loss_and_routes_explicit_cancellation() {
    use crate::agent::wire::WireRequest;
    use std::os::unix::net::UnixListener;
    for (prepare, explicit) in [(true, false), (true, true), (false, true)] {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("mail-cancel-stub.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (arrived, received) = std::sync::mpsc::channel();
        let stub = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            io::BufReader::new(&stream).read_line(&mut line).unwrap();
            let request: WireRequest = serde_json::from_str(&line).unwrap();
            let Action::Tracked { operation_id, .. } = &request.action else {
                panic!("untracked mail")
            };
            arrived.send(operation_id.clone()).unwrap();
            // A dropped response must leave an asynchronous prepare intact.
            let original = explicit.then_some(stream);
            listener.set_nonblocking(true).unwrap();
            let deadline =
                Instant::now() + Duration::from_millis(if explicit { 3000 } else { 300 });
            while Instant::now() < deadline {
                if let Ok((mut cancellation, _)) = listener.accept() {
                    let mut line = String::new();
                    io::BufReader::new(&cancellation)
                        .read_line(&mut line)
                        .unwrap();
                    let cancellation_request: WireRequest = serde_json::from_str(&line).unwrap();
                    assert_eq!(
                        cancellation_request.action,
                        Action::CancelOperation {
                            operation_id: operation_id.clone()
                        }
                    );
                    let response = WireResponse::success(json!({
                        "may_have_run":false,"cancellation_requested":true,"state":"completed"
                    }));
                    serde_json::to_writer(&mut cancellation, &response).unwrap();
                    cancellation.write_all(b"\n").unwrap();
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(original);
            false
        });
        let mut host = Host::new(AdapterConfig {
            socket,
            token: Some("synthetic-mail-token".into()),
            host_session: None,
        });
        host.call(1, mail_params(prepare));
        let operation = received.recv_timeout(Duration::from_secs(3)).unwrap();
        if explicit {
            host.cancel(1);
        }
        let response = host.reply(1);
        assert_eq!(response["isError"], true);
        assert_eq!(response["structuredContent"]["operation_id"], operation);
        assert_eq!(
            response["structuredContent"]["code"],
            if explicit {
                "cancelled"
            } else {
                "protocol_error"
            }
        );
        assert_eq!(stub.join().unwrap(), explicit);
    }
}

struct Fixture {
    dir: TempDir,
    vault: SharedVault,
    broker: BrokerHandle,
    token: String,
    item: u64,
    agent: u64,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(&dir.path().join("vault.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Synthetic key".into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: vec![],
                fields: vec![Field {
                    name: "token".into(),
                    value: SecretValue::new(SECRET.into()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        vault
            .set_env_binding(item, "SYNTHETIC_KEY", "token")
            .unwrap();
        let (agent, token) = vault.register_agent("Synthetic MCP host").unwrap();
        vault.set_agent_sees_all(agent.id, true).unwrap();
        let vault = Arc::new(Mutex::new(Some(vault)));
        let mut options = BrokerOptions::with_tls(TlsClient::platform().unwrap());
        options.approval_timeout = Duration::from_secs(10);
        options.run_timeout = Duration::from_secs(5);
        let broker = broker::start_with(
            Arc::clone(&vault),
            &dir.path().join("run/broker.sock"),
            options,
        )
        .unwrap();
        Self {
            dir,
            vault,
            broker,
            token: token.expose().into(),
            item,
            agent: agent.id,
        }
    }

    fn connect(&self) -> Host {
        Host::new(AdapterConfig {
            socket: self.broker.socket_path().to_owned(),
            token: Some(self.token.clone()),
            host_session: Some("synthetic-session".into()),
        })
    }

    fn run(&self, script: &str) -> Value {
        json!({"name":TOOL_RUN_WITH_SECRETS, "arguments":{"items":[self.item], "command":["/bin/sh","-c",script], "cwd":self.dir.path().display().to_string(), "purpose":"Test synthetic concurrency", "user_request":"Run the synthetic test", "idempotency_key":"synthetic-run-key"}, "_meta":{"progressToken":"synthetic-progress"}})
    }

    fn pending(&self) -> PendingRun {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(run) = self.broker.approvals().pending().into_iter().next() {
                return run;
            }
            assert!(Instant::now() < end, "owner question did not appear");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn approve(&self) {
        let proof = OwnerGate::new(Arc::clone(&self.vault), None)
            .authorize(
                OwnerAction::ApproveRun(self.pending()),
                OwnerCheck::passphrase(PASS),
            )
            .unwrap();
        self.broker.approvals().approve(proof).unwrap();
    }

    fn status(&self, id: &str) -> Value {
        client::send(
            self.broker.socket_path(),
            &self.token,
            Action::OperationStatus {
                operation_id: id.into(),
            },
        )
        .unwrap()
        .result
        .unwrap()
    }

    fn completed(&self, id: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let status = self.status(id);
            if status["state"] == "completed" {
                return status;
            }
            assert!(Instant::now() < end, "operation did not complete");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

struct Host {
    input: UnixStream,
    output: io::BufReader<UnixStream>,
    thread: Option<JoinHandle<io::Result<()>>>,
    seen: Vec<Value>,
}

impl Host {
    fn new(config: AdapterConfig) -> Self {
        let (input, server_input) = UnixStream::pair().unwrap();
        let (output, server_output) = UnixStream::pair().unwrap();
        server_output
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        output
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let thread = std::thread::spawn(move || {
            serve(
                &config,
                io::BufReader::new(server_input),
                server_output,
                CADENCE,
            )
        });
        Self {
            input,
            output: io::BufReader::new(output),
            thread: Some(thread),
            seen: Vec::new(),
        }
    }

    fn send(&mut self, message: Value) {
        serde_json::to_writer(&mut self.input, &message).unwrap();
        self.input.write_all(b"\n").unwrap();
    }

    fn call(&mut self, id: u64, params: Value) {
        self.send(json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":params}));
    }

    fn next(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(
            self.output.read_line(&mut line).unwrap(),
            0,
            "adapter closed early"
        );
        let message = serde_json::from_str(&line).unwrap();
        self.seen.push(message);
        self.seen.last().unwrap().clone()
    }

    fn reply(&mut self, id: u64) -> Value {
        loop {
            let message = self.next();
            if message["id"] == id {
                return message["result"].clone();
            }
        }
    }

    fn operation(&mut self) -> String {
        loop {
            let message = self.next();
            if message["method"] == "notifications/progress" {
                return message["params"]["operation_id"].as_str().unwrap().into();
            }
        }
    }

    fn cancel(&mut self, id: u64) {
        self.send(
            json!({"jsonrpc":"2.0", "method":"notifications/cancelled", "params":{"requestId":id}}),
        );
    }

    fn close(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.input.shutdown(Shutdown::Write).unwrap();
            thread.join().unwrap().unwrap();
        }
    }
}
impl Drop for Host {
    fn drop(&mut self) {
        self.close()
    }
}

#[test]
fn scoped_access_operation_cancellation_withdraws_the_card() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(
        1,
        json!({"name":TOOL_REQUEST_ACCESS,"arguments":{
            "item_id":fx.item,"reason":"Read synthetic status",
            "cwd":fx.dir.path().display().to_string(),
            "scope":{"action":"read","hosts":["api.example.test"]}
        }}),
    );
    let response = host.reply(1);
    assert_eq!(response["isError"], false, "{response}");
    let id = response["structuredContent"]["result"]["request_id"]
        .as_u64()
        .unwrap();
    let operation = response["structuredContent"]["operation_id"]
        .as_str()
        .unwrap();
    // A completed asynchronous call survives disconnect; explicit cancellation
    // of its retained operation must still withdraw the card and any allowance.
    host.close();
    assert_eq!(
        fx.vault
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .access_status(fx.agent, id)
            .unwrap()
            .state,
        "open"
    );
    let cancelled = client::send(
        fx.broker.socket_path(),
        &fx.token,
        Action::CancelOperation {
            operation_id: operation.into(),
        },
    )
    .unwrap();
    assert!(cancelled.ok, "{cancelled:?}");
    let guard = fx.vault.lock().unwrap();
    let vault = guard.as_ref().unwrap();
    let record = vault.scoped_access_request(id).unwrap();
    assert_eq!(record.state, "invalidated");
    assert!(record.cancelled);
    assert_eq!(
        record.receipt.unwrap().outcome,
        crate::questions::access_request::Outcome::Invalidated
    );
    assert_eq!(
        vault.access_status(fx.agent, id).unwrap().permit,
        "unavailable"
    );
}

#[test]
fn scoped_access_distinguishes_explicit_mcp_cancellation_from_a_lost_response() {
    use crate::agent::wire::WireRequest;
    use std::os::unix::net::UnixListener;
    for explicit in [false, true] {
        let fx = Fixture::new();
        let socket = fx.dir.path().join("adapter-proxy.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let broker = fx.broker.socket_path().to_owned();
        let token = fx.token.clone();
        let (created, received) = std::sync::mpsc::channel();
        let proxy = std::thread::spawn(move || {
            let (original, _) = listener.accept().unwrap();
            let mut line = String::new();
            io::BufReader::new(&original).read_line(&mut line).unwrap();
            let request: WireRequest = serde_json::from_str(&line).unwrap();
            let response = client::send(&broker, &token, request.action.clone()).unwrap();
            assert!(response.ok);
            created
                .send(response.result.unwrap()["request_id"].as_u64().unwrap())
                .unwrap();
            // Keep the original response pending for explicit cancellation, or
            // drop it to model a lost response after the request committed.
            let original = explicit.then_some(original);
            listener.set_nonblocking(true).unwrap();
            let deadline =
                Instant::now() + Duration::from_millis(if explicit { 2000 } else { 300 });
            while Instant::now() < deadline {
                if let Ok((mut cancellation, _)) = listener.accept() {
                    let mut line = String::new();
                    io::BufReader::new(&cancellation)
                        .read_line(&mut line)
                        .unwrap();
                    let request: WireRequest = serde_json::from_str(&line).unwrap();
                    assert!(matches!(request.action, Action::CancelOperation { .. }));
                    let response = client::send(&broker, &token, request.action.clone()).unwrap();
                    serde_json::to_writer(&mut cancellation, &response).unwrap();
                    cancellation.write_all(b"\n").unwrap();
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(original);
            false
        });
        let mut host = Host::new(AdapterConfig {
            socket,
            token: Some(fx.token.clone()),
            host_session: None,
        });
        host.call(
            1,
            json!({"name":TOOL_REQUEST_ACCESS,"arguments":{
                "item_id":fx.item,"reason":"Synthetic abandoned request",
                "cwd":fx.dir.path().display().to_string(),
                "scope":{"action":"read","hosts":["api.example.test"]}
            }}),
        );
        let id = received.recv_timeout(Duration::from_secs(3)).unwrap();
        if explicit {
            host.cancel(1);
        }
        assert_eq!(host.reply(1)["isError"], true);
        assert_eq!(proxy.join().unwrap(), explicit);
        let guard = fx.vault.lock().unwrap();
        let record = guard.as_ref().unwrap().scoped_access_request(id).unwrap();
        assert_eq!(record.cancelled, explicit);
        assert_eq!(record.state, if explicit { "invalidated" } else { "open" });
    }
}

#[test]
fn read_completes_while_run_waits_and_cancellation_withdraws_question() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(1, fx.run("printf should-not-run"));
    let id = host.operation();
    fx.pending();
    host.call(2, json!({"name":TOOL_LIST_ACCESS}));
    let read = host.reply(2);
    assert_eq!(read["isError"], false);
    assert!(!fx.broker.approvals().pending().is_empty());
    host.cancel(1);
    let cancelled = host.reply(1);
    assert_eq!(cancelled["structuredContent"]["code"], "cancelled");
    assert!(fx.broker.approvals().pending().is_empty());
    let status = fx.completed(&id);
    assert_eq!(status["may_have_run"], false);
    assert_eq!(status["outcome"]["code"], "cancelled");
    assert!(!format!("{:?}", host.seen).contains(SECRET));
}

#[test]
fn execution_cancellation_is_honest_and_reconnect_retrieves_final_outcome() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(
        1,
        fx.run(&format!(
            "printf '%s' \"$SYNTHETIC_KEY\"; printf '{UNRELATED}'; sleep 1; exit 7"
        )),
    );
    let id = host.operation();
    fx.approve();
    let end = Instant::now() + Duration::from_secs(5);
    while fx.status(&id)["state"] != "executing" {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(5));
    }
    host.cancel(1);
    let cancelled = host.reply(1);
    assert_eq!(
        cancelled["structuredContent"]["code"],
        "cancellation_requested"
    );
    host.close();
    let status = fx.completed(&id);
    assert_eq!(status["outcome"]["result"]["exit_code"], 7);
    assert_eq!(status["may_have_run"], true);
    let mut reconnect = fx.connect();
    reconnect.call(
        2,
        json!({"name":TOOL_LIST_ACCESS, "arguments":{"operation_id":id}}),
    );
    let response = reconnect.reply(2);
    assert_eq!(response["structuredContent"]["result"], status);
    for payload in [response.to_string(), format!("{:?}", host.seen)] {
        assert!(!payload.contains(SECRET));
        assert!(!payload.contains(UNRELATED));
    }
}

#[test]
fn progress_repeats_without_arguments_and_eof_withdraws_question() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    // The clock starts before the call: the notes that the adapter wrote while the
    // question appeared wait in the socket, and the test reads them at once.
    let started = Instant::now();
    host.call(1, fx.run("printf secret-argument-canary"));
    let id = host.operation();
    fx.pending();
    let mut values = Vec::new();
    while values.len() < 3 {
        let message = host.next();
        if message["method"] == "notifications/progress" {
            assert_eq!(message["params"]["progressToken"], "synthetic-progress");
            assert!(!message.to_string().contains("secret-argument-canary"));
            assert!(!message.to_string().contains(SECRET));
            values.push(message["params"]["progress"].as_u64().unwrap());
        }
    }
    assert!(values.windows(2).all(|v| v[0] < v[1]));
    // Note n (the first is 0) leaves the adapter n cadences after the call at the
    // earliest: the notes repeat at their pace, not in a burst.
    let last = u32::try_from(*values.last().unwrap()).unwrap();
    assert!(started.elapsed() >= CADENCE * last, "{values:?}");
    let closing = Instant::now();
    host.close();
    assert!(
        closing.elapsed() < Duration::from_secs(3),
        "EOF shutdown stalled on progress output"
    );
    assert!(fx.broker.approvals().pending().is_empty());
    assert_eq!(fx.completed(&id)["outcome"]["code"], "cancelled");
}

#[test]
fn idempotent_retry_reuses_outcome_and_different_arguments_are_refused() {
    let fx = Fixture::new();
    let args = json!({"name":TOOL_GENERATE_CREDENTIAL, "arguments":{"name":"Synthetic generated password", "cwd":fx.dir.path().display().to_string(), "idempotency_key":"synthetic-generate-key"}});
    let mut host = fx.connect();
    host.call(1, args.clone());
    let first = host.reply(1);
    assert_eq!(first["isError"], false, "{first}");
    let id = first["structuredContent"]["operation_id"].as_str().unwrap();
    host.close();
    let mut host = fx.connect();
    host.call(2, args.clone());
    let second = host.reply(2);
    assert_eq!(second["structuredContent"]["operation_id"], id);
    assert_eq!(
        second["structuredContent"]["result"]["outcome"]["result"]["item_id"],
        first["structuredContent"]["result"]["item_id"]
    );
    let mut different = args;
    different["arguments"]["name"] = json!("Different password");
    host.call(3, different);
    assert_eq!(
        host.reply(3)["structuredContent"]["code"],
        "idempotency_conflict"
    );
    let guard = fx.vault.lock().unwrap();
    assert_eq!(
        guard
            .as_ref()
            .unwrap()
            .items_created_by(fx.agent, 0)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn inflight_replay_does_not_take_over_owner_question_and_other_agents_cannot_read_receipt() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    let args = fx.run("exit 0");
    host.call(1, args.clone());
    let id = host.operation();
    let question = fx.pending();
    host.call(2, args);
    let replay = host.reply(2);
    assert_eq!(replay["structuredContent"]["operation_id"], id);
    assert_eq!(fx.pending().id, question.id);
    let other_token = fx
        .vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .register_agent("Other synthetic agent")
        .unwrap()
        .1;
    let other = client::send(
        fx.broker.socket_path(),
        other_token.expose(),
        Action::OperationStatus {
            operation_id: id.clone(),
        },
    )
    .unwrap();
    assert_eq!(other.error.unwrap().code, "operation_not_found");
    let other_cancel = client::send(
        fx.broker.socket_path(),
        other_token.expose(),
        Action::CancelOperation {
            operation_id: id.clone(),
        },
    )
    .unwrap();
    assert_eq!(other_cancel.error.unwrap().code, "operation_not_found");
    assert_eq!(fx.status(&id)["state"], "waiting_for_owner");
    host.cancel(1);
    assert_eq!(host.reply(1)["structuredContent"]["code"], "cancelled");
}

#[test]
fn cancellation_before_submission_is_fenced_and_binds_the_retry_key() {
    let fx = Fixture::new();
    let id = "00000000000000000000000000000001";
    let cancelled = client::send(
        fx.broker.socket_path(),
        &fx.token,
        Action::CancelOperation {
            operation_id: id.into(),
        },
    )
    .unwrap();
    assert_eq!(cancelled.result.unwrap()["may_have_run"], false);
    let action = Action::GenerateCredential {
        name: "Synthetic cancelled generation".into(),
        length: None,
        alphabet: None,
        cwd: Some(fx.dir.path().display().to_string()),
        folder: None,
    };
    let tracked = |id: &str, action: Action| Action::Tracked {
        operation_id: id.into(),
        idempotency_key: Some("cancelled-key".into()),
        action: Box::new(action),
    };
    let response = client::send(
        fx.broker.socket_path(),
        &fx.token,
        tracked(id, action.clone()),
    )
    .unwrap();
    assert_eq!(response.result.unwrap()["outcome"]["code"], "cancelled");
    let repeated = client::send(
        fx.broker.socket_path(),
        &fx.token,
        tracked("00000000000000000000000000000002", action),
    )
    .unwrap();
    assert_eq!(repeated.operation_id.as_deref(), Some(id));
    let different = client::send(
        fx.broker.socket_path(),
        &fx.token,
        tracked(
            "00000000000000000000000000000003",
            Action::GenerateCredential {
                name: "Different".into(),
                length: None,
                alphabet: None,
                cwd: None,
                folder: None,
            },
        ),
    )
    .unwrap();
    assert_eq!(different.error.unwrap().code, "idempotency_conflict");
    assert!(
        fx.vault
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .items_created_by(fx.agent, 0)
            .unwrap()
            .is_empty()
    );

    // A cancelled retry id cannot replace an existing key binding: after a call with
    // another key ran, a cancel of a new id and a retry with that id get the original.
    let action = Action::GenerateCredential {
        name: "Synthetic original receipt".into(),
        length: None,
        alphabet: None,
        cwd: Some(fx.dir.path().display().to_string()),
        folder: None,
    };
    let original = "ffffffffffffffffffffffffffffffff";
    let retry = "00000000000000000000000000000004";
    let send = |action| client::send(fx.broker.socket_path(), &fx.token, action).unwrap();
    let tracked = |id: &str| Action::Tracked {
        operation_id: id.into(),
        idempotency_key: Some("original-key".into()),
        action: Box::new(action.clone()),
    };
    assert!(send(tracked(original)).ok);
    assert!(
        send(Action::CancelOperation {
            operation_id: retry.into()
        })
        .ok
    );
    let response = send(tracked(retry));
    assert_eq!(response.operation_id.as_deref(), Some(original));
    assert_eq!(response.result.unwrap()["outcome"]["ok"], true);
    assert_eq!(
        send(tracked("00000000000000000000000000000005"))
            .operation_id
            .as_deref(),
        Some(original)
    );
}

#[test]
fn bounded_dispatch_reserves_a_read_slot_and_keeps_descriptions_available() {
    use std::os::unix::net::UnixListener;
    use std::sync::{Barrier, mpsc};
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("synthetic.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let barrier = Arc::new(Barrier::new(4));
    let release = Arc::clone(&barrier);
    let (accepted, ready) = mpsc::channel();
    let broker = std::thread::spawn(move || {
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                io::BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let request: super::super::wire::WireRequest = serde_json::from_str(&line).unwrap();
                if matches!(request.action, Action::Tracked { .. }) {
                    accepted.send(()).unwrap();
                    let release = Arc::clone(&release);
                    scope.spawn(move || {
                        release.wait();
                        serde_json::to_writer(
                            &mut stream,
                            &WireResponse::success(json!({"item_id":1})),
                        )
                        .unwrap();
                        stream.write_all(b"\n").unwrap();
                    });
                } else {
                    assert_eq!(request.action, Action::ListAccess);
                    serde_json::to_writer(
                        &mut stream,
                        &WireResponse::success(json!({"catalog":[]})),
                    )
                    .unwrap();
                    stream.write_all(b"\n").unwrap();
                }
            }
        })
    });
    let mut host = Host::new(AdapterConfig {
        socket,
        token: Some("synthetic-token".into()),
        host_session: None,
    });
    for id in 1..=3 {
        host.call(id, json!({"name":TOOL_GENERATE_CREDENTIAL, "arguments":{"name":"Synthetic held mutation"}}));
    }
    for _ in 0..3 {
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
    }
    host.call(
        4,
        json!({"name":TOOL_GENERATE_CREDENTIAL, "arguments":{"name":"Synthetic refused mutation"}}),
    );
    assert_eq!(host.reply(4)["structuredContent"]["code"], "busy");
    host.call(5, json!({"name":TOOL_LIST_ACCESS}));
    assert_eq!(host.reply(5)["isError"], false);
    host.send(json!({"jsonrpc":"2.0", "id":6, "method":"tools/list"}));
    let listed = host.reply(6);
    let tools = listed["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 16);
    assert!(
        tools
            .iter()
            .any(|tool| tool["name"] == TOOL_FILL_IN_BROWSER)
    );
    host.call(1, json!({"name":TOOL_LIST_ACCESS}));
    assert_eq!(host.next()["error"]["code"], -32600);
    barrier.wait();
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(host.next()["id"].as_u64().unwrap());
    }
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 2, 3]);
    broker.join().unwrap();
}

#[test]
fn cancelling_a_credential_request_dismisses_its_owner_inbox_entry() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(1, json!({"name":TOOL_ASK_OWNER_FOR_CREDENTIAL, "arguments":{"name":"Synthetic missing credential", "purpose":"Test cancellation", "fields":[{"name":"Key","secret":true}], "cwd":fx.dir.path().display().to_string()}, "_meta":{"progressToken":8}}));
    let id = host.operation();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if fx
            .vault
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .agent_credential_requests(fx.agent)
            .unwrap()
            .iter()
            .any(|r| r.state == crate::vault::agent_items::CredentialRequestState::Open)
        {
            break;
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(5));
    }
    host.cancel(1);
    assert_eq!(host.reply(1)["structuredContent"]["code"], "cancelled");
    assert_eq!(fx.completed(&id)["outcome"]["code"], "cancelled");
    let guard = fx.vault.lock().unwrap();
    assert!(
        guard
            .as_ref()
            .unwrap()
            .agent_credential_requests(fx.agent)
            .unwrap()
            .iter()
            .all(|r| r.state != crate::vault::agent_items::CredentialRequestState::Open)
    );
}

#[test]
fn stdin_eof_drains_a_short_mutation_before_cancelling_remaining_waits() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(1, json!({"name":TOOL_GENERATE_CREDENTIAL, "arguments":{"name":"Synthetic EOF credential", "cwd":fx.dir.path().display().to_string()}}));
    host.close();
    let reply = host.reply(1);
    assert_eq!(reply["isError"], false, "{reply}");
    assert!(reply["structuredContent"]["result"]["item_id"].is_u64());
    assert!(fx.broker.approvals().pending().is_empty());
}

#[test]
fn one_agent_cannot_fill_the_receipt_table_with_cancellation_tombstones() {
    let fx = Fixture::new();
    for n in 0..256 {
        let response = client::send(
            fx.broker.socket_path(),
            &fx.token,
            Action::CancelOperation {
                operation_id: format!("{n:032x}"),
            },
        )
        .unwrap();
        if !response.ok {
            break;
        }
    }
    let other_token = fx
        .vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .register_agent("Other synthetic agent")
        .unwrap()
        .1;
    let response = client::send(
        fx.broker.socket_path(),
        other_token.expose(),
        Action::Tracked {
            operation_id: "ffffffffffffffffffffffffffffffff".into(),
            idempotency_key: None,
            action: Box::new(Action::GenerateCredential {
                name: "Other agent remains usable".into(),
                length: None,
                alphabet: None,
                cwd: Some(fx.dir.path().display().to_string()),
                folder: None,
            }),
        },
    )
    .unwrap();
    assert!(response.ok, "{response:?}");
}

#[test]
fn per_agent_active_limit_leaves_capacity_for_another_agent() {
    let fx = Fixture::new();
    let mut workers = Vec::new();
    for n in 1..=3 {
        let socket = fx.broker.socket_path().to_owned();
        let token = fx.token.clone();
        let action = Action::Tracked {
            operation_id: format!("{n:032x}"),
            idempotency_key: None,
            action: Box::new(Action::AskOwnerForCredential {
                name: "Synthetic shared owner request".into(),
                purpose: "Test admission".into(),
                fields: Some(vec![crate::agent::wire::RequestFieldSpec {
                    name: "Token".into(),
                    env_name: None,
                    secret: true,
                    kind: None,
                }]),
                where_to_get: None,
                cwd: Some(fx.dir.path().display().to_string()),
                folder: None,
            }),
        };
        workers.push(std::thread::spawn(move || {
            client::send(&socket, &token, action).unwrap()
        }));
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let response = client::send(
                fx.broker.socket_path(),
                &fx.token,
                Action::OperationStatus {
                    operation_id: format!("{n:032x}"),
                },
            )
            .unwrap();
            if response
                .result
                .is_some_and(|r| r["state"] == "waiting_for_owner")
            {
                break;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let response = client::send(
        fx.broker.socket_path(),
        &fx.token,
        Action::Tracked {
            operation_id: "ffffffffffffffffffffffffffffffff".into(),
            idempotency_key: None,
            action: Box::new(Action::GenerateCredential {
                name: "Must be refused while three calls wait".into(),
                length: None,
                alphabet: None,
                cwd: Some(fx.dir.path().display().to_string()),
                folder: None,
            }),
        },
    )
    .unwrap();
    let other_token = fx
        .vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .register_agent("Other active agent")
        .unwrap()
        .1;
    let other = client::send(
        fx.broker.socket_path(),
        other_token.expose(),
        Action::Tracked {
            operation_id: "dddddddddddddddddddddddddddddddd".into(),
            idempotency_key: None,
            action: Box::new(Action::GenerateCredential {
                name: "Other agent works during waits".into(),
                length: None,
                alphabet: None,
                cwd: Some(fx.dir.path().display().to_string()),
                folder: None,
            }),
        },
    )
    .unwrap();
    // Clean up even on the unfixed implementation.
    for n in 1..=3 {
        client::send(
            fx.broker.socket_path(),
            &fx.token,
            Action::CancelOperation {
                operation_id: format!("{n:032x}"),
            },
        )
        .unwrap();
    }
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(response.error.map(|e| e.code).as_deref(), Some("busy"));
    assert!(other.ok, "{other:?}");
    let other_token = fx
        .vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .register_agent("Other synthetic agent")
        .unwrap()
        .1;
    assert!(
        client::send(
            fx.broker.socket_path(),
            other_token.expose(),
            Action::CancelOperation {
                operation_id: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into()
            }
        )
        .unwrap()
        .ok
    );
}

#[test]
fn simultaneous_identical_keys_execute_one_command_and_keys_are_agent_scoped() {
    let fx = Fixture::new();
    let mut params = fx.run("printf x >> once.txt");
    params["arguments"]
        .as_object_mut()
        .unwrap()
        .remove("idempotency_key");
    let action = run_action(&params["arguments"]).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut workers = Vec::new();
    for n in 1..=2 {
        let barrier = Arc::clone(&barrier);
        let socket = fx.broker.socket_path().to_owned();
        let token = fx.token.clone();
        let action = action.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            client::send(
                &socket,
                &token,
                Action::Tracked {
                    operation_id: format!("{n:032x}"),
                    idempotency_key: Some("racing-key".into()),
                    action: Box::new(action),
                },
            )
            .unwrap()
        }));
    }
    barrier.wait();
    fx.pending();
    fx.approve();
    let results: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    assert!(results.iter().all(|r| r.ok));
    assert_eq!(results[0].operation_id, results[1].operation_id);
    fx.completed(results[0].operation_id.as_deref().unwrap());
    assert_eq!(std::fs::read(fx.dir.path().join("once.txt")).unwrap(), b"x");
    let other_token = fx
        .vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .register_agent("Other synthetic agent")
        .unwrap()
        .1;
    let other = client::send(
        fx.broker.socket_path(),
        other_token.expose(),
        Action::Tracked {
            operation_id: "ffffffffffffffffffffffffffffffff".into(),
            idempotency_key: Some("racing-key".into()),
            action: Box::new(Action::GenerateCredential {
                name: "Independent same key".into(),
                length: None,
                alphabet: None,
                cwd: Some(fx.dir.path().display().to_string()),
                folder: None,
            }),
        },
    )
    .unwrap();
    assert!(other.ok);
    assert_ne!(other.operation_id, results[0].operation_id);
}

#[test]
fn vault_lock_ends_owner_wait_and_previous_session_receipts_are_unavailable() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(1, fx.run("printf forbidden > after-lock.txt"));
    let id = host.operation();
    fx.pending();
    fx.vault.lock().unwrap().as_mut().unwrap().lock().unwrap();
    assert_eq!(
        host.reply(1)["structuredContent"]["code"],
        "approval_invalidated"
    );
    assert!(fx.broker.approvals().pending().is_empty());
    fx.vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .unlock(PASS)
        .unwrap();
    let response = client::send(
        fx.broker.socket_path(),
        &fx.token,
        Action::OperationStatus { operation_id: id },
    )
    .unwrap();
    assert_eq!(response.error.unwrap().code, "operation_not_found");
    assert!(!fx.dir.path().join("after-lock.txt").exists());
}

#[test]
fn hosts_without_optional_notifications_and_legacy_brokers_fail_safely() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(1, json!({"name": TOOL_GENERATE_CREDENTIAL, "arguments": {"name":"No optional notifications", "cwd": fx.dir.path().display().to_string()}}));
    assert_eq!(host.reply(1)["isError"], false);
    assert!(
        host.seen
            .iter()
            .all(|m| m["method"] != "notifications/progress")
    );
    // Legacy binaries send untracked v0 requests and receive no new wire fields.
    let legacy = client::send(fx.broker.socket_path(), &fx.token, Action::ListAccess).unwrap();
    assert!(legacy.ok);
    assert!(
        serde_json::to_value(legacy)
            .unwrap()
            .get("operation_id")
            .is_none()
    );
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("legacy.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let fake = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        io::BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["action"]["kind"],
            "tracked"
        );
        stream.write_all(b"{\"ok\":false,\"error\":{\"code\":\"bad_request\",\"message\":\"legacy parser refused\"}}\n").unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            listener.accept().is_err(),
            "adapter must never replay an untracked mutation"
        );
    });
    let config = AdapterConfig {
        socket,
        token: Some("synthetic-legacy-token".into()),
        host_session: None,
    };
    assert_eq!(
        call_tool(
            &config,
            &json!({"name":TOOL_GENERATE_CREDENTIAL,"arguments":{"name":"Refused by old broker"}})
        )["isError"],
        true
    );
    fake.join().unwrap();
}

#[test]
fn replacing_the_vault_does_not_expose_receipts_to_the_same_numeric_agent_id() {
    let fx = Fixture::new();
    let mut host = fx.connect();
    host.call(1, json!({"name":TOOL_GENERATE_CREDENTIAL, "arguments":{"name":"First vault receipt", "cwd":fx.dir.path().display().to_string()}}));
    let reply = host.reply(1);
    let id = reply["structuredContent"]["operation_id"].as_str().unwrap();
    let mut other = Vault::create(&fx.dir.path().join("other.db"), PASS).unwrap();
    other.unlock(PASS).unwrap();
    let (agent, token) = other.register_agent("Same ID in another vault").unwrap();
    assert_eq!(agent.id, fx.agent);
    *fx.vault.lock().unwrap() = Some(other);
    let response = client::send(
        fx.broker.socket_path(),
        token.expose(),
        Action::OperationStatus {
            operation_id: id.into(),
        },
    )
    .unwrap();
    assert_eq!(response.error.unwrap().code, "operation_not_found");
}

#[cfg(feature = "desktop")]
#[test]
fn auto_lock_access_fence_ends_an_inflight_owner_wait() {
    let fx = Fixture::new();
    let expired = Arc::new(AtomicBool::new(false));
    let fence = Arc::clone(&expired);
    fx.vault
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .set_access_expiry(Some(Arc::new(move || fence.load(Ordering::SeqCst))));
    let mut host = fx.connect();
    host.call(1, fx.run("printf forbidden > after-expiry.txt"));
    host.operation();
    fx.pending();
    expired.store(true, Ordering::SeqCst);
    assert_eq!(
        host.reply(1)["structuredContent"]["code"],
        "approval_invalidated"
    );
    assert!(fx.broker.approvals().pending().is_empty());
    assert!(!fx.dir.path().join("after-expiry.txt").exists());
}
