#![cfg(all(feature = "host", feature = "vault"))]

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use apassy::connect::link::{LinkOptions, LinkTarget};
use apassy::connect::{ConnectAccount, ConnectClient, MemoryKeyStore, account_file};
use apassy::host::owner_prompt::{OwnerPrompt, OwnerPromptEvent, PromptOutcome};
use apassy::host::sharing::{RevokeLink, SharingDesk};
use apassy::host::{Host, HostOptions, Topic};
use apassy::owner::model::ItemDraft;
use apassy::owner::owner_store::SecretForm;
use apassy::vault::{ItemEventKind, Vault};
use serde::Serialize;
use serde_json::Value;

use crate::common::fake_connect::FakeConnect;

const PASS: &str = "Synthetic S9 host passphrase";
const SECRET: &str = "Synthetic S9 host credential";
const WAIT: Duration = Duration::from_secs(8);
const POST: &str = "POST /v1/account/links";
const LIST: &str = "GET /v1/account/links";

struct Fixture {
    host: Host,
    desk: SharingDesk,
    fake: FakeConnect,
    prompt: Arc<OwnerPrompt>,
    checks: mpsc::Receiver<Value>,
    events: mpsc::Receiver<Topic>,
    item: u64,
    _dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        #[cfg(unix)]
        std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (send, events) = mpsc::channel();
        let mut host = Host::start(
            Arc::new(move |topic| {
                let _ = send.send(topic);
            }),
            HostOptions {
                data_dir: data.to_owned(),
                broker_socket: data.join("broker.sock"),
                owner_socket: data.join("owner.sock"),
                browser_socket: data.join("browser.sock"),
                start_broker: false,
                updates: false,
                question_feed: false,
                ..HostOptions::default()
            },
        )
        .unwrap();
        let mut vault = Vault::create(&data.join("s9-test.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        *host.session().shared_vault().lock().unwrap() = Some(vault);
        let mut secrets = SecretForm::default();
        secrets.token.push_str(SECRET);
        let item = host
            .item_create(
                &ItemDraft {
                    name: "Synthetic key".into(),
                    ..ItemDraft::default()
                },
                &secrets,
            )
            .unwrap()
            .id;
        let fake = FakeConnect::start();
        let keys = Arc::new(MemoryKeyStore::new());
        let client = ConnectClient::new(&fake.url).unwrap();
        let (mut account, _) =
            ConnectAccount::create(client, &*keys, &account_file(data), "S9", "Fixture").unwrap();
        account.set_sleeper(Arc::new(|_| {}));
        account.recovery_code_seen().unwrap();

        let connect = host.connect_session();
        connect.configure(Some(keys), Some(data.to_owned()));
        let epoch = host.session().epoch();
        let _ = connect.follow(epoch);
        assert!(connect.install(account, epoch));

        let (send, checks) = mpsc::channel();
        let prompt = Arc::new(OwnerPrompt::new(Some(
            move |event: OwnerPromptEvent<'_>| {
                let _ = send.send(wire(event));
            },
        )));
        let desk = SharingDesk::new(&host, Arc::clone(&prompt));
        Self {
            host,
            desk,
            fake,
            prompt,
            checks,
            events,
            item,
            _dir: dir,
        }
    }

    fn create(&self) -> u64 {
        wire(
            self.desk
                .create(
                    &self.host,
                    LinkTarget::Item(self.item),
                    LinkOptions::default(),
                )
                .unwrap(),
        )["attempt"]
            .as_u64()
            .unwrap()
    }

    fn check(&self, attempt: u64) -> String {
        let check = self.checks.recv_timeout(WAIT).unwrap();
        assert_eq!(check["attempt"], attempt);
        assert_eq!(check["subject"], "sharing");
        assert_eq!(check["fresh"], true);
        assert_eq!(check["item"], self.item);
        assert!(check["question"].is_null());
        check["check_id"].as_str().unwrap().to_owned()
    }

    fn pass(&self, attempt: u64) {
        assert!(
            self.prompt
                .finish(&self.check(attempt), PromptOutcome::Passed)
        );
    }

    fn wait<T>(&self, check: impl Fn() -> Option<T>) -> T {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(value) = check() {
                return value;
            }
            self.events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap();
        }
    }

    fn result(&self, attempt: u64) -> Value {
        self.wait(|| {
            let view = wire(self.desk.attempt(&self.host, attempt).unwrap());
            matches!(view["state"].as_str(), Some("done" | "failed")).then_some(view)
        })
    }

    fn links(&self) -> Value {
        wire(self.desk.links(&self.host, None).unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.desk.shutdown();
        self.host.shutdown();
    }
}

fn wire(value: impl Serialize) -> Value {
    let serialized = serde_json::to_string(&value).unwrap();
    assert!(!serialized.contains(SECRET) && !serialized.contains("#v1."));
    serde_json::from_str(&serialized).unwrap()
}

#[test]
fn creates_a_row_and_history_then_revokes_without_an_owner_check() {
    let f = Fixture::new();
    let attempt = f.create();
    f.pass(attempt);
    let made = f.result(attempt);
    assert_eq!(made["outcome"], "created");
    let uuid = made["link"].as_str().unwrap();
    let list = f.links();
    assert_eq!(list["links"][0]["uuid"], uuid);
    assert_eq!(list["links"][0]["state"], "live");
    assert_eq!(
        f.host
            .session()
            .with_vault(|vault| vault.item_events(f.item, 10).unwrap()[0].kind),
        Some(ItemEventKind::LinkCreated)
    );
    let attempt = wire(
        f.desk
            .revoke(&f.host, RevokeLink::Vault(uuid.into()))
            .unwrap(),
    );
    assert_eq!(
        f.result(attempt["attempt"].as_u64().unwrap())["outcome"],
        "revoked"
    );
    assert!(f.checks.try_recv().is_err());
    assert_eq!(f.links()["links"].as_array().unwrap().len(), 0);
    assert!(f.fake.link_bodies().is_empty());
}

#[test]
fn cancels_before_send() {
    let f = Fixture::new();
    let attempt = f.create();
    let check = f.check(attempt);
    f.desk.cancel(&f.host, attempt).unwrap();
    let _ = f.prompt.finish(&check, PromptOutcome::Passed);
    f.desk.shutdown();
    assert_eq!(f.result(attempt)["code"], "cancelled");
    assert_eq!(f.fake.count(POST), 0);
}

#[test]
fn retries_the_same_body_after_a_lost_answer() {
    let f = Fixture::new();
    f.fake.lose_next_answers(POST, 1);
    let attempt = f.create();
    f.pass(attempt);
    assert_eq!(f.result(attempt)["retry"], true);
    assert_eq!(
        wire(f.desk.retry(&f.host, attempt).unwrap())["attempt"],
        attempt
    );
    assert_eq!(f.result(attempt)["outcome"], "created");
    let bodies: Vec<_> = f
        .fake
        .bodies()
        .iter()
        .filter_map(|body| serde_json::from_str::<Value>(body).ok())
        .filter(|body| body.get("sealed").is_some())
        .collect();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0], bodies[1]);
    assert!(f.checks.try_recv().is_err());
}

#[test]
fn checks_cached_limit_mail_and_route_support_before_the_owner_check() {
    let f = Fixture::new();
    f.fake.set_link_limit(Some(0));
    f.desk.refresh(&f.host).unwrap();
    f.wait(|| (f.links()["connect"]["limit"] == 0).then_some(()));
    let create = |options| {
        f.desk
            .create(&f.host, LinkTarget::Item(f.item), options)
            .err()
            .unwrap()
            .code
    };
    assert_eq!(create(LinkOptions::default()), "link_limit");
    f.fake.set_link_limit(None);
    f.fake.set_link_mail(false);
    f.desk.refresh(&f.host).unwrap();
    f.wait(|| (f.links()["connect"]["mail"] == false).then_some(()));
    assert_eq!(
        create(LinkOptions {
            emails: Some(vec!["ada@example.com".into()]),
            ..LinkOptions::default()
        }),
        "mail_unavailable"
    );
    f.fake.set_links_marker(false);
    f.fake.answer_route_error(LIST, 404, "not_found");
    f.desk.refresh(&f.host).unwrap();
    f.wait(|| (f.links()["connect"]["no_links"] == true).then_some(()));
    assert_eq!(create(LinkOptions::default()), "no_links");
    let requests = f.fake.count(LIST);
    f.desk.refresh(&f.host).unwrap();
    assert_eq!(f.fake.count(LIST), requests);
    assert!(f.checks.try_recv().is_err());
}

#[test]
fn revokes_a_link_if_the_vault_locks_during_send() {
    let mut f = Fixture::new();
    f.fake.slow_next_answers(POST, 1, Duration::from_secs(2));
    let attempt = f.create();
    f.pass(attempt);
    let deadline = Instant::now() + WAIT;
    while f.fake.count(POST) == 0 {
        assert!(
            Instant::now() < deadline,
            "Expected a POST to the fake relay."
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    f.host.lock().unwrap();
    f.desk.tick(&f.host);
    let result = f.result(attempt);
    assert_eq!(result["code"], "not_saved");
    assert_eq!(
        result["message"],
        "The link was not saved in the vault, so Apassy revoked it."
    );
    assert!(f.fake.link_bodies().is_empty());
}

#[test]
fn starts_the_owner_check_while_the_link_list_refreshes() {
    let f = Fixture::new();
    f.fake.slow_next_answers(LIST, 1, Duration::from_secs(2));
    f.desk.refresh(&f.host).unwrap();
    assert_eq!(f.desk.refresh(&f.host).unwrap_err().code, "busy");
    let attempt = f.create();
    let check = f.check(attempt);
    assert!(f.links()["connect"].is_null());
    f.wait(|| (!f.links()["connect"].is_null()).then_some(()));
    assert!(f.prompt.finish(&check, PromptOutcome::Passed));
    assert_eq!(f.result(attempt)["outcome"], "created");
    assert_eq!(f.fake.count(POST), 1);
    assert_eq!(f.links()["connect"]["live"], 1);
}
