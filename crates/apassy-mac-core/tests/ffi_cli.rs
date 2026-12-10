#![cfg(all(target_os = "macos", debug_assertions))]

use std::ffi::{CStr, CString};
use std::fs::Permissions;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof};
use apassy::contracts::CredentialKind;
use apassy::host::cards::{CardEnd, FakeCard, FakeCardDesk};
use apassy::owner::client;
use apassy::owner::owner_store::detail_field_name;
use apassy::owner::wire::{
    Command, Data, OWNER_WIRE_VERSION, Request, Response, SecretText, VariableInput, VaultState,
};
use apassy::vault::{Field, ItemDraft, SecretValue, Vault};
use apassy_mac_core::{ApassyMac, apassy_mac_call, apassy_mac_free, apassy_mac_free_string};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PASS: &str = "synthetic cli vault passphrase";
const NEXT_PASS: &str = "synthetic replacement passphrase";
const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const ITEM: &str = "CLI test account";
const WAIT: Duration = Duration::from_secs(8);

struct Fixture {
    mac: *mut ApassyMac,
    cards: FakeCardDesk,
    gate: OwnerGate,
    socket: PathBuf,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self::with_prefix(".tmp")
    }

    fn with_prefix(prefix: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")
            .unwrap();
        let path = dir.path().join("cli.vault");
        make_vault(&path, ITEM);
        let config = json!({
            "data_dir": dir.path(),
            "host_home": dir.path(),
            "start_broker": false,
            "log_decisions": false,
        });
        let (mac, cards, gate) = ApassyMac::with_test_cards(&config.to_string()).unwrap();
        let fixture = Self {
            mac: Box::into_raw(mac),
            cards,
            gate,
            socket: dir.path().join("owner.sock"),
            dir,
        };
        assert!(fixture.socket.exists(), "the owner socket did not start");
        fixture.open(&path);
        fixture.unlock();
        fixture
    }

    fn call(&self, request: Value) -> Value {
        let request = CString::new(request.to_string()).unwrap();
        // SAFETY: self owns the live handle and request is valid through the call.
        let reply = unsafe { apassy_mac_call(self.mac, request.as_ptr()) };
        assert!(!reply.is_null());
        // SAFETY: the call returned an owned, non-null C string that stays live until the
        // free below. The bytes are copied out before it.
        let bytes = unsafe { CStr::from_ptr(reply) }.to_bytes().to_vec();
        // SAFETY: the string came from apassy_mac_call and is freed once, after its last use.
        unsafe { apassy_mac_free_string(reply) };
        let result: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["ok"], true, "{result}");
        result["result"].clone()
    }

    fn open(&self, path: &Path) {
        self.call(json!({"op":"vault_open","path":path}));
    }

    fn unlock(&self) {
        self.call(json!({"op":"unlock","passphrase":PASS}));
    }

    fn session(&self) -> Value {
        self.call(json!({"op":"session"}))
    }

    fn send(&self, session: Option<&SecretText>, command: Command) -> Response {
        client::send(&self.socket, session, command).unwrap()
    }

    fn begin(&self, session: Option<&SecretText>, command: Command) -> UnixStream {
        self.begin_version(OWNER_WIRE_VERSION, session, command)
    }

    fn begin_version(&self, v: u32, session: Option<&SecretText>, command: Command) -> UnixStream {
        let request = Request {
            v,
            session: session.map(|secret| SecretText::new(secret.expose().to_owned())),
            command,
        };
        let mut line = Zeroizing::new(serde_json::to_vec(&request).unwrap());
        line.push(b'\n');
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        stream.write_all(&line).unwrap();
        stream
    }

    fn pending(&self) -> FakeCard {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(card) = self.cards.pending() {
                assert_eq!(card.card().source, "cli");
                return card;
            }
            assert!(Instant::now() < deadline, "the owner card did not open");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn proof(&self, card: &FakeCard) -> OwnerProof {
        self.gate
            .authorize(card.card().action.clone(), OwnerCheck::passphrase(PASS))
            .unwrap()
    }

    fn pass(&self, card: FakeCard) {
        let proof = self.proof(&card);
        assert!(card.finish(CardEnd::Passed(proof)));
    }

    fn login(&self) -> SecretText {
        let stream = self.begin(None, Command::Login);
        let card = self.pending();
        assert_eq!(card.card().action, OwnerAction::OpenCliSession);
        assert!(card.card().fresh);
        self.pass(card);
        let reply = read(stream);
        assert!(reply.ok);
        let Data::Session {
            token,
            idle_minutes,
        } = reply.data
        else {
            panic!("expected an owner session");
        };
        assert_eq!(idle_minutes, 30);
        assert!(token.expose().starts_with("apassy_cli_"));
        token
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // SAFETY: self owns the handle and no C calls are active.
        unsafe { apassy_mac_free(self.mac) };
    }
}

fn make_vault(path: &Path, title: &str) {
    let mut vault = Vault::create(path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault
        .add(ItemDraft {
            title: title.into(),
            kind: CredentialKind::Login,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![
                Field {
                    name: "username".into(),
                    value: SecretValue::new("test@example.invalid".to_owned()),
                    secret: false,
                },
                Field {
                    name: "password".into(),
                    value: SecretValue::new("synthetic-login-password".to_owned()),
                    secret: true,
                },
                Field {
                    name: detail_field_name("OTP"),
                    value: SecretValue::new(SEED.to_owned()),
                    secret: true,
                },
            ],
        })
        .unwrap();
}

fn read(stream: UnixStream) -> Response {
    let mut line = Zeroizing::new(Vec::new());
    BufReader::new(stream).read_until(b'\n', &mut line).unwrap();
    serde_json::from_slice(&line).unwrap()
}

fn list() -> Command {
    Command::ItemList {
        query: String::new(),
        archived: false,
    }
}

fn backup(path: &Path) -> Command {
    Command::Backup {
        path: path.display().to_string(),
    }
}

#[test]
fn status_login_item_list_code_and_lock_use_owner_socket() {
    let fixture = Fixture::new();
    let status = fixture.send(None, Command::Status);
    let Data::Status(status) = status.data else {
        panic!("expected status")
    };
    assert_eq!(status.vault, VaultState::Unlocked);
    assert!(!status.session);
    assert_eq!(fixture.send(None, list()).code, "session_required");

    let session = fixture.login();
    let rows = fixture.send(Some(&session), list());
    let Data::Items { items } = rows.data else {
        panic!("expected items")
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, ITEM);

    let stream = fixture.begin(
        Some(&session),
        Command::Code {
            item: ITEM.into(),
            copy: false,
        },
    );
    let card = fixture.pending();
    assert!(
        matches!(card.card().action, OwnerAction::CliCode { item_id, copy: false, .. } if item_id == items[0].id)
    );
    assert!(
        card.card()
            .facts
            .iter()
            .any(|fact| fact == &format!("Credential: {ITEM}"))
    );
    assert!(card.card().facts.iter().all(|fact| !fact.contains(SEED)));
    fixture.pass(card);
    let response = read(stream);
    let Data::Code {
        code: Some(code),
        seconds_left,
        copied: false,
    } = response.data
    else {
        panic!("expected code, got {}", response.code);
    };
    assert!(code.expose().len() == 6 && code.expose().bytes().all(|byte| byte.is_ascii_digit()));
    assert!((1..=30).contains(&seconds_left));

    assert!(fixture.send(None, Command::Lock).ok);
    assert_eq!(fixture.session()["state"], "locked");
    fixture.unlock();
    assert_eq!(
        fixture.send(Some(&session), list()).code,
        "session_required"
    );
}

#[test]
fn cli_oversized_binding_batch_is_refused_before_a_card() {
    let fixture = Fixture::new();
    let session = fixture.login();
    let variables = (0..201)
        .map(|item_id| VariableInput {
            item_id,
            name: format!("CREDENTIAL_{item_id}"),
        })
        .collect();
    let reply = fixture.send(Some(&session), Command::ItemBindVariables { variables });
    assert!(!reply.ok);
    assert_eq!(reply.code, "invalid_input");
    assert_eq!(
        reply.message,
        "Split the batch into groups of at most 200 variables."
    );
    assert!(fixture.cards.pending().is_none());
}

#[test]
fn bad_version_is_refused_before_a_card() {
    let fixture = Fixture::new();
    assert_eq!(
        read(fixture.begin_version(OWNER_WIRE_VERSION + 1, None, Command::Login)).code,
        "bad_version"
    );
    assert!(fixture.cards.pending().is_none());
}

#[test]
fn denied_card_issues_no_session() {
    let fixture = Fixture::new();
    let stream = fixture.begin(None, Command::Login);
    assert!(fixture.pending().finish(CardEnd::Denied));
    let response = read(stream);
    assert_eq!(response.code, "cancelled");
    assert!(matches!(response.data, Data::None));
    fixture.login();
}

#[test]
fn expired_card_issues_no_session() {
    let fixture = Fixture::new();
    let stream = fixture.begin(None, Command::Login);
    let card = fixture.pending();
    assert!(card.card().deadline > Instant::now());
    assert!(card.finish(CardEnd::Expired));
    let response = read(stream);
    assert_eq!(response.code, "expired");
    assert!(matches!(response.data, Data::None));
    fixture.login();
}

#[test]
fn disconnected_client_cannot_pass_its_card() {
    let fixture = Fixture::new();
    let stream = fixture.begin(None, Command::Login);
    let card = fixture.pending();
    let proof = fixture.proof(&card);
    drop(stream);
    let deadline = Instant::now() + WAIT;
    let peer = card.card().peer_gone.as_ref().unwrap();
    while !peer.is_set() {
        assert!(
            Instant::now() < deadline,
            "the socket did not detect the disconnect"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!card.finish(CardEnd::Passed(proof)));
    fixture.login();
}

#[test]
fn a_lock_cancels_the_pending_card() {
    let fixture = Fixture::new();
    let stream = fixture.begin(None, Command::Login);
    let card = fixture.pending();
    let proof = fixture.proof(&card);
    assert!(fixture.send(None, Command::Lock).ok);
    assert!(!card.finish(CardEnd::Passed(proof)));
    assert_eq!(read(stream).code, "vault_locked");
    fixture.unlock();
    fixture.login();
}

#[test]
fn second_client_gets_busy_while_the_first_card_waits() {
    let fixture = Fixture::new();
    let stream = fixture.begin(None, Command::Login);
    let card = fixture.pending();
    assert_eq!(read(fixture.begin(None, Command::Login)).code, "busy");
    fixture.pass(card);
    assert!(matches!(read(stream).data, Data::Session { .. }));
}

#[test]
fn lock_and_unlock_refuse_a_backup_pass_from_the_old_epoch() {
    let fixture = Fixture::new();
    let session = fixture.login();
    let path = fixture.dir.path().join("old-epoch.apassy");
    let stream = fixture.begin(Some(&session), backup(&path));
    let card = fixture.pending();
    let proof = fixture.proof(&card);
    assert_eq!(fixture.call(json!({"op":"lock"}))["state"], "locked");
    fixture.unlock();
    assert!(!card.finish(CardEnd::Passed(proof)));
    assert_eq!(read(stream).code, "vault_locked");
    assert!(!path.exists());
}

#[test]
fn settings_rekey_refuses_an_old_cli_backup_card() {
    let fixture = Fixture::new();
    let session = fixture.login();
    let path = fixture.dir.path().join("old-passphrase.apassy");
    let stream = fixture.begin(Some(&session), backup(&path));
    let card = fixture.pending();
    let proof = fixture.proof(&card);

    fixture
        .call(json!({"op":"change_passphrase","current":PASS,"new":NEXT_PASS,"repeat":NEXT_PASS}));
    card.finish(CardEnd::Passed(proof));

    assert_eq!(read(stream).code, "vault_locked");
    assert!(!path.exists());
    assert!(fixture.send(None, Command::Lock).ok);
    assert_eq!(
        fixture.call(json!({"op":"unlock","passphrase":NEXT_PASS}))["state"],
        "unlocked"
    );
}

#[test]
fn a_second_backup_is_busy_and_the_first_locks_the_vault() {
    let fixture = Fixture::new();
    let session = fixture.login();
    let path = fixture.dir.path().join("backup.apassy");
    let stream = fixture.begin(Some(&session), backup(&path));
    let card = fixture.pending();
    let second = fixture.dir.path().join("second.apassy");
    assert_eq!(
        read(fixture.begin(Some(&session), backup(&second))).code,
        "busy"
    );
    fixture.pass(card);
    assert!(read(stream).ok);
    assert_eq!(fixture.session()["state"], "locked");
    assert!(path.is_file());
    assert!(!second.exists());
}

#[test]
fn session_answers_while_cli_verifies_the_passphrase_and_switch_prevents_commit() {
    // This directory keeps the normal SQLCipher KDF count. The other tests use
    // the reduced count in their default tempfile directories.
    let fixture = Fixture::with_prefix("apassy-cli-kdf-");
    let session = fixture.login();
    let second = fixture.dir.path().join("second.vault");
    make_vault(&second, "Other vault credential");

    let change = || {
        fixture.begin(
            Some(&session),
            Command::ChangePassphrase {
                current: SecretText::new(PASS.into()),
                new: SecretText::new(NEXT_PASS.into()),
            },
        )
    };
    let first = change();
    let second_change = change();
    std::thread::scope(|scope| {
        let (send, replies) = std::sync::mpsc::channel();
        for stream in [first, second_change] {
            let send = send.clone();
            scope.spawn(move || {
                send.send(read(stream)).unwrap();
            });
        }
        // The socket threads can enqueue either request first. The busy reply
        // shows that one mutation is active before the FFI call.
        assert_eq!(replies.recv_timeout(WAIT).unwrap().code, "busy");
        assert_eq!(fixture.session()["state"], "unlocked");
        fixture.open(&second);
        assert_eq!(replies.recv_timeout(WAIT).unwrap().code, "vault_locked");
    });
    fixture.unlock();
    assert_eq!(fixture.session()["state"], "unlocked");
}

#[test]
fn logout_ends_only_the_named_session() {
    let fixture = Fixture::new();
    let first = fixture.login();
    let second = fixture.login();
    assert!(fixture.send(Some(&first), Command::Logout).ok);
    assert_eq!(fixture.send(Some(&first), list()).code, "session_required");
    assert!(fixture.send(Some(&second), list()).ok);
}

#[test]
fn a_successful_cli_rekey_ends_sessions() {
    let fixture = Fixture::new();
    let session = fixture.login();
    let response = read(fixture.begin(
        Some(&session),
        Command::ChangePassphrase {
            current: SecretText::new(PASS.into()),
            new: SecretText::new(NEXT_PASS.into()),
        },
    ));
    assert!(response.ok, "{}", response.code);
    assert_eq!(
        fixture.send(Some(&session), list()).code,
        "session_required"
    );
    assert!(fixture.send(None, Command::Lock).ok);
    assert_eq!(
        fixture.call(json!({"op":"unlock","passphrase":NEXT_PASS}))["state"],
        "unlocked"
    );
}
