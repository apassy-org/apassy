//! Two Macs of one owner answer each other's requests, each Mac from its own queue
//! (connect-requests-v1 section 7.1). Synthetic values only: two vaults that sync through a
//! folder, a fake relay behind a pinned TLS front as the node of each Mac, and for each Mac the
//! questions waiter and the cards of the native app. A passphrase stands in for Touch ID.
//! Nothing leaves the loopback.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::thread::JoinHandle;

use super::*;
use crate::agent::wire::RequestFieldSpec;
use crate::broker::action_kind::ActionKind;
use crate::broker::approvals::{
    AnswerKind, ApprovalOutcome, CheckMethod, OwnerCheck, OwnerGate, PendingRun, QuestionInfo,
    QuestionItem, QuestionRefusal, Settled,
};
use crate::broker::project::Project;
use crate::connect::AccountSigner;
use crate::contracts::CredentialKind;
use crate::host::fake_relay::FakeRelay;
use crate::net::certificate::NodeCertificate;
use crate::net::tls_front::{Front, FrontHandle, FrontLimits, FrontOptions};
use crate::questions::access_request::{Outcome, Scope};
use crate::questions::client::QuestionRecord;
use crate::questions::{
    AnswerError, QuestionsClient, QuestionsConfig, QuestionsWorker, open_question, prepare_answer,
    send_answer,
};
use crate::relay::membership::{
    adopt_node_team, join_questions_team, new_device_uuid, new_questions_team_at,
    primary_membership, questions_membership,
};
use crate::relay::requests::{Account, link_device, publish_queue, serves_own_queue};
use crate::sync::{DeviceKey, FolderSync, RelayUrl, SyncConfig, TlsTrust};
use crate::vault::agent_items::{CredentialRequestState, NewCredentialRequest, RequestOutcome};
use crate::vault::request_fields::normalize_fields;
use crate::vault::{
    AgentSummary, EnvDelivery, Field, ItemDraft, MembershipPurpose, RelayMembership,
    TrustedDeviceKind,
};

const PASS: &str = "synthetic-two-macs-pass";
const HOST: &str = "api.example.test";
const ITEM: &str = "Synthetic token";
const ORIGIN: &str = "https://connect.example.test";
/// The Connect route that a queue record must name. No test process has a dialer for it.
const DIAL: &str = "wss://connect.example.test/v1/tunnel/dial/node_k7m2q4x3ca";
const WAIT: Duration = Duration::from_secs(30);

fn now() -> u64 {
    crate::vaults::now()
}

fn wait_for<T>(what: &str, mut read: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + WAIT;
    loop {
        if let Some(value) = read() {
            return value;
        }
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Ten polls of the asking Mac: an answer that counts would have taken effect.
fn pause() {
    std::thread::sleep(Duration::from_secs(1));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Run,
    Credential,
    Access,
}

const KINDS: [Kind; 3] = [Kind::Run, Kind::Credential, Kind::Access];

/// A request that waits on the Mac that asked.
enum Asked {
    Run(JoinHandle<Result<Settled, QuestionRefusal>>),
    Credential(u64),
    Access(u64),
}

/// One Mac: its copy of the vault, its own agent, and its waiter.
struct Mac {
    name: &'static str,
    vault: SharedVault,
    queue: Arc<ApprovalQueue>,
    worker: QuestionsWorker,
    sync: FolderSync,
    account: Account,
    agent: AgentSummary,
    item: u64,
    folder: tempfile::TempDir,
}

impl Mac {
    /// `vault` is open. The agent is registered here only: agents do not sync.
    fn start(name: &'static str, mut vault: Vault, sync: FolderSync, account: &Account) -> Self {
        let item = vault.search(ITEM).unwrap()[0].id;
        if vault.process_binding(item).unwrap().is_none() {
            let delivery = EnvDelivery::Placeholder(vec![HOST.into()]);
            vault
                .set_env_binding_with(item, "API_TOKEN", "token", &delivery)
                .unwrap();
        }
        let agent = vault.register_agent(&format!("agent of {name}")).unwrap().0;
        vault.set_agent_sees_all(agent.id, true).unwrap();
        let vault: SharedVault = Arc::new(Mutex::new(Some(vault)));
        let queue = Arc::new(ApprovalQueue::new());
        Self {
            name,
            worker: worker(name, &vault, &queue, account),
            vault,
            queue,
            sync,
            account: account.clone(),
            agent,
            item,
            folder: tempfile::tempdir().unwrap(),
        }
    }

    /// The app starts again.
    fn restart(&mut self) {
        self.worker = worker(self.name, &self.vault, &self.queue, &self.account);
    }

    fn with<T>(&self, work: impl FnOnce(&mut Vault) -> T) -> T {
        work(self.vault.lock().unwrap().as_mut().unwrap())
    }

    fn ask(&self, kind: Kind) -> Asked {
        match kind {
            Kind::Run => Asked::Run(self.ask_run_of(&self.agent)),
            Kind::Credential => Asked::Credential(self.ask_credential()),
            Kind::Access => Asked::Access(self.ask_access()),
        }
    }

    fn ask_run_of(&self, agent: &AgentSummary) -> JoinHandle<Result<Settled, QuestionRefusal>> {
        let run = PendingRun {
            id: 0,
            agent: agent.name.clone(),
            command: vec!["npm".into(), "run".into(), "report".into()],
            cwd: "/tmp/synthetic-shop".into(),
            env_names: vec!["API_TOKEN".into()],
            purpose: "Read the synthetic report.".into(),
            risk: String::new(),
            user_request: String::new(),
            request_source: String::new(),
            agent_request: String::new(),
            remember: None,
            question: QuestionInfo {
                item_ids: vec![self.item],
                project: Some(Project {
                    key: "/tmp/synthetic-shop/.git".into(),
                    label: "synthetic-shop".into(),
                    root: "/tmp/synthetic-shop".into(),
                }),
                action: ActionKind::Change,
                items: vec![QuestionItem {
                    item_id: self.item,
                    name: ITEM.into(),
                    production: false,
                    unconfirmed: false,
                    always_ask: false,
                }],
                valid_answers: vec![AnswerKind::Once],
                ..QuestionInfo::default()
            },
        };
        let (queue, agent) = (Arc::clone(&self.queue), agent.id);
        let epoch = self.with(|vault| vault.epoch());
        std::thread::spawn(move || {
            queue.wait_for_question(run, agent, epoch, [0; 32], WAIT * 3, || true)
        })
    }

    fn ask_credential(&self) -> u64 {
        let field = |name: &str, secret| RequestFieldSpec {
            name: name.into(),
            env_name: None,
            secret,
            kind: None,
        };
        let fields = normalize_fields(&[field("Client ID", false), field("Client secret", true)]);
        self.with(|vault| {
            let id = vault
                .open_credential_request(&NewCredentialRequest {
                    agent_id: self.agent.id,
                    agent_name: self.agent.name.clone(),
                    project_key: String::new(),
                    project_label: "shop".into(),
                    name: "Synthetic OAuth client".into(),
                    purpose: "Sign in with the synthetic provider.".into(),
                    where_to_get: "https://console.example.test/keys".into(),
                    folder: None,
                })
                .unwrap();
            vault.remember_request_fields(id, &fields.unwrap(), now() + 300);
            id
        })
    }

    /// A new agent asks each time: an agent with an open permit gets that one back.
    fn ask_access(&self) -> u64 {
        self.with(|vault| {
            let name = format!("access agent of {}", self.name);
            let agent = vault.register_agent(&name).unwrap().0;
            vault.set_agent_sees_all(agent.id, true).unwrap();
            let response = access_once::create(
                vault,
                &agent,
                self.item,
                "Read the synthetic status.",
                self.folder.path().to_str(),
                &Scope {
                    action: Action::Read,
                    hosts: vec![HOST.into()],
                },
            );
            assert!(response.ok, "{response:?}");
            let result = response.result.unwrap();
            assert_eq!(result["new"], true);
            result["request_id"].as_u64().unwrap()
        })
    }

    /// The cards that the native app shows, from the vault, the queue, and the waiter.
    fn cards(&self) -> Vec<LocalCard> {
        let epoch = self.with(|vault| vault.epoch());
        Inputs {
            vault: Arc::clone(&self.vault),
            approvals: Some(Arc::clone(&self.queue)),
            node: None,
            remote: Some((self.worker.view(), self.worker.answer_source())),
        }
        .collect(epoch)
    }

    /// The cards of the other Mac.
    fn remote_cards(&self) -> Vec<LocalCard> {
        let mut cards = self.cards();
        cards.retain(|(_, target, _)| target.device().is_some());
        cards
    }

    fn remote_card(&self) -> LocalCard {
        wait_for("a card of the other Mac", || self.remote_cards().pop())
    }

    fn remote_card_of(&self, kind: Kind) -> LocalCard {
        wait_for("a card of that kind of the other Mac", || {
            let mut cards = self.remote_cards();
            cards.retain(|(_, target, _)| {
                let Target::Remote { kind: shown, .. } = target else {
                    return false;
                };
                kind == match shown {
                    RemoteKind::Run(_) => Kind::Run,
                    RemoteKind::Credential(_) => Kind::Credential,
                    RemoteKind::Access(..) => Kind::Access,
                }
            });
            cards.pop()
        })
    }

    /// The access card of this Mac itself.
    fn own_card(&self) -> LocalCard {
        let mut cards = self.cards();
        cards.retain(|(_, target, _)| target.device().is_none());
        cards.pop().expect("a card of this Mac")
    }

    /// The owner check of this Mac for `card`, and the vault session that it holds for.
    fn check(&self, card: &LocalCard) -> (OwnerProof, [u8; 32]) {
        let proof = OwnerGate::new(Arc::clone(&self.vault), None)
            .authorize(card.0.action.clone(), OwnerCheck::passphrase(PASS))
            .expect("the owner check of this Mac");
        (proof, self.with(|vault| vault.epoch()))
    }

    /// Allow without an owner check, and with the check of another action, sends nothing.
    fn refuses_without_its_owner_check(&self, (card, target, _): &LocalCard) {
        let epoch = self.with(|vault| vault.epoch());
        let Target::Remote {
            source, id, kind, ..
        } = target
        else {
            panic!("a card of the other Mac");
        };
        let refused = match kind {
            RemoteKind::Run(_) => {
                let answer = source.run(*id).unwrap();
                answer.send(RunChoice::ApproveOnce, None).map(drop)
            }
            RemoteKind::Credential(_) => {
                use crate::questions::credential_request::Choice::Save;
                let answer = source.credential(*id).unwrap();
                answer.send(Save, Vec::new(), None).map(drop)
            }
            RemoteKind::Access(..) => source.access(*id, Choice::AllowOnce, None, epoch).map(drop),
        };
        assert_eq!(refused, Err(AnswerError::NeedsOwnerCheck));
        let other = OwnerGate::new(Arc::clone(&self.vault), None)
            .authorize(OwnerAction::OpenCliSession, OwnerCheck::passphrase(PASS))
            .unwrap();
        let refused = target.apply_answer(&card.action, epoch, Some(other), values(target));
        assert!(refused.is_err());
    }

    /// The owner answers a card here; Allow only with the owner check of this Mac.
    fn answer(&self, shown: &LocalCard, allow: bool) -> Result<(), &'static str> {
        let (card, target, _) = shown;
        if allow {
            let (proof, epoch) = self.check(shown);
            target.apply_answer(&card.action, epoch, Some(proof), values(target))
        } else {
            let epoch = self.with(|vault| vault.epoch());
            target.apply_answer(&card.action, epoch, None, Vec::new())
        }
    }

    /// The owner denies a request of this Mac on this Mac.
    fn deny_here(&self, asked: &Asked) {
        match asked {
            Asked::Run(_) => {
                let run = self.queue.pending().pop().expect("a waiting run");
                assert!(self.queue.deny(run.id));
            }
            Asked::Credential(id) => self.with(|vault| {
                vault
                    .settle_credential_request(*id, RequestOutcome::Dismissed)
                    .unwrap();
            }),
            Asked::Access(id) => self.with(|vault| {
                access_once::local_answer(vault, *id, Choice::Deny, None).unwrap();
            }),
        }
    }

    /// The request still waits, and nothing was allowed.
    fn assert_waits(&self, asked: &Asked) {
        match asked {
            Asked::Run(waiting) => assert!(!waiting.is_finished(), "the run of {}", self.name),
            Asked::Credential(id) => assert_eq!(
                self.with(|vault| vault.credential_request(*id).unwrap().state),
                CredentialRequestState::Open
            ),
            Asked::Access(id) => {
                let record = self.with(|vault| vault.scoped_access_request(*id).unwrap());
                assert_eq!((record.state.as_str(), record.receipt), ("open", None));
            }
        }
    }

    /// The access requests of this Mac that an answer allowed.
    fn permits(&self) -> usize {
        let requests = self.with(|vault| vault.scoped_access_requests().unwrap());
        requests
            .iter()
            .filter(|request| {
                let receipt = request.receipt.as_ref();
                receipt.is_some_and(|receipt| receipt.outcome == Outcome::AllowedOnce)
            })
            .count()
    }

    /// The answer took effect on this Mac, for this request.
    fn assert_answered(&self, asked: Asked, allowed: bool) {
        match asked {
            Asked::Run(waiting) => {
                let settled = waiting.join().unwrap().expect("an answer");
                if allowed {
                    assert_eq!(settled.outcome, ApprovalOutcome::Approved);
                    assert_eq!(settled.method, Some(CheckMethod::Remote));
                } else {
                    assert_eq!(settled.outcome, ApprovalOutcome::Denied);
                }
            }
            Asked::Credential(id) => {
                let state = wait_for("the end of the credential request", || {
                    let state = self.with(|vault| vault.credential_request(id).unwrap().state);
                    (state != CredentialRequestState::Open).then_some(state)
                });
                let expected = if allowed {
                    CredentialRequestState::Saved
                } else {
                    CredentialRequestState::Dismissed
                };
                assert_eq!(state, expected);
            }
            Asked::Access(id) => {
                let receipt = wait_for("the end of the access request", || {
                    self.with(|vault| vault.scoped_access_request(id).unwrap().receipt)
                });
                let (outcome, permit) = if allowed {
                    (Outcome::AllowedOnce, "available")
                } else {
                    (Outcome::Denied, "unavailable")
                };
                assert_eq!(receipt.outcome, outcome);
                let status = self.with(|vault| {
                    let card = vault.scoped_access_request(id).unwrap().card.card;
                    let agent = card.agent.id.parse().unwrap();
                    vault.access_status(agent, id).unwrap()
                });
                assert_eq!(status.permit, permit);
            }
        }
    }
}

fn worker(
    name: &str,
    vault: &SharedVault,
    queue: &Arc<ApprovalQueue>,
    account: &Account,
) -> QuestionsWorker {
    let worker = QuestionsWorker::start(
        Arc::clone(queue),
        Arc::clone(vault),
        OwnerGate::new(Arc::clone(vault), None),
        QuestionsConfig {
            tick: Duration::from_millis(20),
            device_name: name.to_owned(),
            feed: false,
            short_poll_every: Duration::from_millis(50),
            access_every: Duration::from_millis(100),
            ..QuestionsConfig::default()
        },
    );
    let account = account.clone();
    worker.set_account(move || Some(account.clone()));
    worker
}

/// What this Mac knew when a test failed.
impl Drop for Mac {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}: {:?}", self.name, self.worker.view());
        }
    }
}

/// The values that the owner types for a credential card; none for the other kinds.
fn values(target: &Target) -> Vec<SecretValue> {
    let Target::Remote {
        kind: RemoteKind::Credential(fields),
        ..
    } = target
    else {
        return Vec::new();
    };
    (0..fields.len())
        .map(|index| SecretValue::new(format!("SYNTH-remote-value-{index}")))
        .collect()
}

/// A node: a fake relay behind the pinned TLS front of the product, on the loopback.
struct NodeRelay {
    relay: FakeRelay,
    front: Option<FrontHandle>,
    url: RelayUrl,
}

impl NodeRelay {
    fn start() -> Self {
        let relay = FakeRelay::start();
        let target = relay.url.strip_prefix("http://").unwrap().parse().unwrap();
        let certificate = NodeCertificate::generate("Synthetic node").unwrap();
        let pin = certificate.pin;
        let mut options = FrontOptions::new(
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
            0,
            certificate,
            target,
        );
        options.allow_loopback_bind = true;
        options.allow_test_peers = true;
        options.limits = FrontLimits {
            max_connections: 256,
            max_per_peer: 256,
            new_per_peer_per_minute: 100_000,
            ..FrontLimits::default()
        };
        let front = Front::start(options).unwrap();
        let origin = format!("https://127.0.0.1:{}", front.bound()[0].port());
        relay.set_origin(&origin);
        Self {
            relay,
            front: Some(front),
            url: RelayUrl::parse_with_trust(&origin, TlsTrust::Pinned(pin)).unwrap(),
        }
    }

    /// A team of this node with one device, which no other device of the test uses.
    fn team(&self) -> RelayMembership {
        let code = self.relay.team_code();
        new_questions_team_at(&self.url, &code, "Personal", "Node").unwrap()
    }

    /// The device with the key `key` joins `team`.
    fn join(&self, team: &RelayMembership, name: &str, key: &DeviceKey) -> RelayMembership {
        RelayMembership {
            device_id: self
                .relay
                .add_store_device(&team.team_id, name, key.public_key()),
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().unwrap().clone(),
            team_id: team.team_id.clone(),
            relay_url: team.relay_url.clone(),
            purposes: team.purposes.clone(),
            created_at: team.created_at,
            pin: team.pin.clone(),
            alt: team.alt.clone(),
        }
    }

    /// The questions on this node, open or not.
    fn posted(&self) -> usize {
        self.relay.questions_posted()
    }
}

/// The iPhone in the team of one Mac.
struct Phone {
    client: QuestionsClient,
    team: String,
}

impl Phone {
    fn new(membership: &RelayMembership) -> Self {
        Self {
            client: QuestionsClient::from_membership(membership).unwrap(),
            team: membership.team_id.clone(),
        }
    }

    fn open(&self) -> Vec<QuestionRecord> {
        let mut list = self.client.list(0, Duration::ZERO).unwrap().questions;
        list.retain(|question| question.state == "open");
        list
    }
}

/// The Mac mini holds the questions team of the vault on its node. The owner allowed an iPhone
/// and the MacBook there once. The MacBook asks through its own queue on its own node
/// (connect-requests-v1 section 7.1). The two vaults sync through a folder.
struct World {
    mini: Mac,
    book: Mac,
    mini_node: NodeRelay,
    book_node: NodeRelay,
    phone_uuid: String,
    phone_at_mini: Phone,
    phone_at_book: Phone,
    _dir: tempfile::TempDir,
}

fn world() -> World {
    world_with(true)
}

/// The same two Macs, but the MacBook joined the questions team with a code. No link of the
/// account names it, so it serves no queue of its own and asks through the questions team
/// (connect-requests-v1 section 7.1, "Start").
fn world_with_a_code() -> World {
    let w = world_with(false);
    for mac in [&w.mini, &w.book] {
        mac.with(|vault| {
            assert!(vault.own_queue_membership().unwrap().is_none());
            let asks_through = questions_membership(vault).unwrap().unwrap();
            let primary = primary_membership(vault).unwrap().unwrap();
            assert_eq!(asks_through.team_id, primary.team_id);
        });
    }
    w
}

fn world_with(own_queue: bool) -> World {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("synced");
    std::fs::create_dir(&folder).unwrap();
    let place = |name: &str| {
        let data = dir.path().join(name);
        std::fs::create_dir(&data).unwrap();
        let path = data.join("vault.db");
        let sync = FolderSync::new(SyncConfig::in_data_dir(&data, &path, &folder, "vault"));
        (path, sync)
    };
    let (path, mini_sync) = place("mini");
    let mut vault = Vault::create(&path, PASS).unwrap();
    vault.unlock(PASS).unwrap();
    vault
        .add(ItemDraft {
            title: ITEM.into(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![Field {
                name: "token".into(),
                value: SecretValue::new("SYNTH-two-macs-token".into()),
                secret: true,
            }],
        })
        .unwrap();
    let key = || DeviceKey::generate().unwrap();
    let (mini_key, book_key, phone_key, phone_answer) = (key(), key(), key(), key());

    // The questions team on the node of the Mac mini.
    let mini_node = NodeRelay::start();
    let team = mini_node.team();
    let mini_member = mini_node.join(&team, "Mac mini", &mini_key);
    adopt_node_team(&mut vault, &mini_member, "Mac mini").unwrap();
    let phone_member = mini_node.join(&team, "Synthetic iPhone", &phone_key);
    let book_member = mini_node.join(&team, "MacBook", &book_key);
    let mut row = |name: &str, kind, key: &DeviceKey, answer: Option<&DeviceKey>, number| {
        let uuid = new_device_uuid().unwrap();
        let answer = answer.map(DeviceKey::public_key);
        vault
            .register_trusted_device(&uuid, name, kind, key.public_key(), answer)
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, &team.team_id, number)
            .unwrap();
        uuid
    };
    let phone_uuid = row(
        "Synthetic iPhone",
        TrustedDeviceKind::Iphone,
        &phone_key,
        Some(&phone_answer),
        phone_member.device_id,
    );
    // A Mac that a code pairs writes its row itself.
    let book_uuid = own_queue.then(|| {
        row(
            "MacBook",
            TrustedDeviceKind::Mac,
            &book_key,
            None,
            book_member.device_id,
        )
    });
    let (mini_signer, book_signer) = (
        AccountSigner::with_key(key()),
        AccountSigner::with_key(key()),
    );
    let account = Account {
        origin: ORIGIN.into(),
        account_id: "acc_k7m2q4x3ca".into(),
        known: [&mini_signer, &book_signer]
            .map(|signer| signer.public_key().to_vec())
            .into(),
    };
    if let Some(uuid) = &book_uuid {
        let key = book_signer.public_key();
        link_device(&mut vault, &account, &mini_signer, uuid, key, now()).unwrap();
    }
    let file = mini_sync.enable(&mut vault, "Personal").unwrap().file_name;

    // The MacBook takes the synced vault, and names its own queue in it.
    let (_, book_sync) = place("book");
    let (mut replica, _) = book_sync.adopt(&file, PASS).unwrap();
    replica.unlock(PASS).unwrap();
    assert!(replica.relay_memberships().unwrap().is_empty());
    if own_queue {
        replica.add_relay_membership(&book_member).unwrap();
    } else {
        join_questions_team(&mut replica, &book_member, "MacBook").unwrap();
    }
    let serves = serves_own_queue(&replica, &account, &book_signer).unwrap();
    assert_eq!(serves, own_queue);
    let book_node = NodeRelay::start();
    // Each fake relay counts its teams from the same number, and a real one gives a random id.
    book_node.team();
    let own_team = book_node.team();
    assert_ne!(own_team.team_id, team.team_id);
    let own = RelayMembership {
        purposes: BTreeSet::from([MembershipPurpose::RequestsMac]),
        alt: vec![DIAL.into()],
        ..book_node.join(&own_team, "MacBook", &book_key)
    };
    let mini_there = book_node.join(&own_team, "Mac mini", &mini_key);
    let phone_there = book_node.join(&own_team, "Synthetic iPhone", &phone_key);
    let numbers = BTreeMap::from([
        (mini_key.public_key().to_vec(), mini_there.device_id),
        (phone_key.public_key().to_vec(), phone_there.device_id),
    ]);
    if own_queue {
        replica.set_own_queue_membership(&own).unwrap();
        publish_queue(&mut replica, &account, &book_signer, &own, &numbers, now()).unwrap();
    }
    book_sync.sync(&mut replica).unwrap();
    mini_sync.sync(&mut vault).unwrap();

    let asks_through = |vault: &Vault| questions_membership(vault).unwrap().unwrap().team_id;
    assert_eq!(asks_through(&vault), team.team_id);
    let book_team = if own_queue { &own_team } else { &team };
    assert_eq!(asks_through(&replica), book_team.team_id);
    World {
        mini: Mac::start("Mac mini", vault, mini_sync, &account),
        book: Mac::start("MacBook", replica, book_sync, &account),
        mini_node,
        book_node,
        phone_uuid,
        phone_at_mini: Phone::new(&phone_member),
        phone_at_book: Phone::new(if own_queue {
            &phone_there
        } else {
            &phone_member
        }),
        _dir: dir,
    }
}

impl World {
    /// Both directions: (the Mac that asks, the Mac that answers).
    fn directions(&self) -> [(&Mac, &Mac); 2] {
        [(&self.book, &self.mini), (&self.mini, &self.book)]
    }

    /// The iPhone in the team that `asks` posts to.
    fn phone(&self, asks: &Mac) -> &Phone {
        if asks.name == self.book.name {
            &self.phone_at_book
        } else {
            &self.phone_at_mini
        }
    }

    /// The node that has the requests of `asks`.
    fn node(&self, asks: &Mac) -> &NodeRelay {
        if self.phone(asks).team == self.phone_at_mini.team {
            &self.mini_node
        } else {
            &self.book_node
        }
    }

    /// The iPhone denies the run `record` of `asks`.
    fn phone_denies(&self, asks: &Mac, record: &QuestionRecord) -> Result<(), AnswerError> {
        let phone = self.phone(asks);
        let (key, devices) = asks.with(|vault| {
            let mut devices = vault.trusted_devices().unwrap();
            // The iPhone reads the number of the asking Mac from the record of the queue.
            for device in &mut devices {
                if device.name == asks.name {
                    let number = record.from_device_id;
                    device.relay_devices.insert(phone.team.clone(), number);
                }
            }
            (vault.question_key().unwrap().unwrap(), devices)
        });
        let keys = [key];
        let opened = open_question(record, &phone.team, &keys, &devices, now()).unwrap();
        let answer = prepare_answer(&opened, &self.phone_uuid, RunChoice::Deny, now()).unwrap();
        let signature = phone.client.sign(answer.text.as_bytes()).unwrap();
        send_answer(&phone.client, &opened, &answer, &signature, &keys).map(drop)
    }

    /// Bring the changes of `from` to the other Mac.
    fn sync(&self, from: &Mac) {
        for mac in [from, &self.mini, &self.book] {
            mac.with(|vault| mac.sync.sync(vault).unwrap());
        }
    }

    /// Wait until no card is left on a Mac or on the iPhone.
    fn settled(&self) {
        wait_for("each card leaves", || {
            (self.mini.remote_cards().is_empty()
                && self.book.remote_cards().is_empty()
                && self.phone_at_mini.open().is_empty()
                && self.phone_at_book.open().is_empty())
            .then_some(())
        });
    }
}

/// The MacBook asks through its own queue and the Mac mini through the questions team. Each of
/// them shows the run, the credential request, and the scoped access request of the other one,
/// and answers it. Allow needs the owner check of the answering Mac for exactly that card.
#[test]
fn each_mac_answers_the_requests_of_the_other_one() {
    let w = world();
    let mut posted = (0, 0);
    for (asks, answers) in w.directions() {
        for kind in KINDS {
            for allow in [true, false] {
                let case = format!("{kind:?} of {}, allow {allow}", asks.name);
                let asked = asks.ask(kind);
                let card = answers.remote_card();
                assert_eq!(card.1.device(), Some(asks.name), "{case}");
                assert!(asks.remote_cards().is_empty(), "{case}: not its own");
                assert_eq!(w.phone(asks).open().len(), 1, "{case}: the iPhone too");
                if asks.name == "MacBook" {
                    posted.1 += 1;
                } else {
                    posted.0 += 1;
                }
                let counts = (w.mini_node.posted(), w.book_node.posted());
                assert_eq!(counts, posted, "{case}: only the queue of the asking Mac");
                if allow {
                    answers.refuses_without_its_owner_check(&card);
                    asks.assert_waits(&asked);
                }
                answers.answer(&card, allow).expect(&case);
                asks.assert_answered(asked, allow);
                w.settled();
            }
        }
    }
}

/// An answer counts on the asking Mac, for one request of one agent. The other requests of that
/// Mac, the same request of the answering Mac, and the agents and grants of both stay as they
/// were.
#[test]
fn an_answer_counts_for_one_request_of_one_agent() {
    let w = world();
    for (asks, answers) in w.directions() {
        let second = asks.with(|vault| {
            let agent = vault.register_agent("second agent").unwrap().0;
            vault.set_agent_sees_all(agent.id, true).unwrap();
            agent
        });
        let agents = |mac: &Mac| {
            mac.with(|vault| {
                let agents = vault.list_agents().unwrap();
                agents
                    .into_iter()
                    .filter(|agent| !agent.name.starts_with("access agent"))
                    .map(|agent| {
                        let grants = vault.exec_grants_for_agent(agent.id).unwrap().len();
                        (agent.name, grants)
                    })
                    .collect::<Vec<_>>()
            })
        };
        let before = (agents(asks), agents(answers));
        let run = asks.ask_run_of(&asks.agent);
        let other = asks.ask_run_of(&second);
        let own = answers.ask_run_of(&answers.agent);
        let agent = asks.agent.name.clone();
        let (card, _) = wait_for("both cards of the other Mac", || {
            let (mut mine, mut rest): (Vec<_>, Vec<_>) = answers
                .remote_cards()
                .into_iter()
                .partition(|card| card.2.request.as_ref().unwrap().agent == agent);
            mine.pop().zip(rest.pop())
        });
        answers.answer(&card, true).unwrap();
        asks.assert_answered(Asked::Run(run), true);
        pause();
        assert_eq!(asks.queue.pending().len(), 1, "the run of the second agent");
        assert_eq!(asks.queue.pending()[0].agent, "second agent");
        assert_eq!(answers.queue.pending().len(), 1, "its own run");
        for (mac, waiting) in [(asks, other), (answers, own)] {
            assert!(mac.queue.deny(mac.queue.pending()[0].id));
            mac.assert_answered(Asked::Run(waiting), false);
        }
        w.settled();

        // A scoped permit is of the agent that asked, and only on its Mac.
        let access = asks.ask_access();
        let own = answers.ask_access();
        let card = answers.remote_card();
        answers.answer(&card, true).unwrap();
        asks.assert_answered(Asked::Access(access), true);
        assert!(asks.with(|vault| vault.access_status(second.id, access).is_err()));
        pause();
        answers.assert_waits(&Asked::Access(own));
        assert_eq!((agents(asks), agents(answers)), before);
        // The owner ends it here, so the next direction starts clean.
        let local = answers.own_card();
        answers.answer(&local, false).unwrap();
        w.settled();
        asks.with(|vault| vault.revoke_agent(second.id).unwrap());
    }
}

/// The first answer wins: of the asking Mac, or of the iPhone. The card that the other Mac still
/// has on its screen changes nothing after it.
#[test]
fn the_first_answer_wins() {
    let w = world();
    for (asks, answers) in w.directions() {
        for kind in KINDS {
            let asked = asks.ask(kind);
            let card = answers.remote_card();
            asks.deny_here(&asked);
            let _ = answers.answer(&card, true);
            asks.assert_answered(asked, false);
            pause();
            assert_eq!(asks.permits(), 0, "{kind:?} of {}", asks.name);
            w.settled();
        }
        // The iPhone denies; then the Mac wants to allow.
        let asked = asks.ask(Kind::Run);
        let card = answers.remote_card();
        let phone = w.phone(asks);
        let deny = |record: &QuestionRecord| w.phone_denies(asks, record);
        let record = phone.open().pop().unwrap();
        deny(&record).unwrap();
        let _ = answers.answer(&card, true);
        asks.assert_answered(asked, false);
        w.settled();

        // The Mac allows; then the iPhone wants to deny.
        let asked = asks.ask(Kind::Run);
        let card = answers.remote_card();
        let record = phone.open().pop().unwrap();
        answers.answer(&card, true).unwrap();
        asks.assert_answered(asked, true);
        w.settled();
        assert!(deny(&record).is_err(), "already answered");
    }
}

/// The owner removes the answering Mac, or turns its requests off, on the Mac that asks. A card
/// that it still shows gives no answer, before the change synced and after it.
#[test]
fn a_mac_that_was_removed_or_turned_off_answers_nothing() {
    for removed in [true, false] {
        for direction in [0, 1] {
            let w = world();
            let (asks, answers) = w.directions()[direction];
            let case = format!("{} asks, removed {removed}", asks.name);
            let uuid = asks.with(|vault| {
                let devices = vault.trusted_devices().unwrap();
                let device = devices
                    .into_iter()
                    .find(|device| device.name == answers.name);
                device.unwrap().uuid
            });
            // A run goes out before the other kinds, so it comes last.
            let asked = [Kind::Credential, Kind::Access, Kind::Run].map(|kind| {
                let asked = asks.ask(kind);
                (asked, answers.remote_card_of(kind))
            });
            asks.with(|vault| {
                if removed {
                    assert!(vault.remove_trusted_device_and_rotate(&uuid).unwrap());
                } else {
                    vault.set_requests_on(&uuid, false).unwrap();
                }
            });
            for (_, card) in &asked {
                let _ = answers.answer(card, true);
            }
            pause();
            for (request, _) in &asked {
                // A change of the devices ends an open access request by itself.
                if !matches!(request, Asked::Access(_)) {
                    asks.assert_waits(request);
                }
            }
            assert_eq!(asks.permits(), 0, "{case}");

            w.sync(asks);
            if removed {
                wait_for("the cards leave the removed Mac", || {
                    answers.remote_cards().is_empty().then_some(())
                });
            }
            // A new request after the change, of the kind that the change ended. A waiting run
            // would hold it back.
            asks.deny_here(&asked[2].0);
            let access = asks.ask_access();
            pause();
            for card in answers.remote_cards() {
                let _ = answers.answer(&card, true);
            }
            pause();
            asks.assert_waits(&Asked::Access(access));
            assert_eq!(asks.permits(), 0, "{case}");
        }
    }
}

/// A Mac with its requests off shows nothing of the other Mac, and after on it answers again.
#[test]
fn a_mac_that_was_turned_off_shows_nothing_until_it_is_on() {
    for direction in [0, 1] {
        let w = world();
        let (asks, answers) = w.directions()[direction];
        let uuid = asks.with(|vault| {
            let devices = vault.trusted_devices().unwrap();
            let device = devices
                .into_iter()
                .find(|device| device.name == answers.name);
            device.unwrap().uuid
        });
        let set = |on| {
            asks.with(|vault| vault.set_requests_on(&uuid, on).unwrap());
            w.sync(asks);
        };
        set(false);
        // The readers look at the vault every two seconds.
        std::thread::sleep(Duration::from_secs(3));
        let asked = asks.ask(Kind::Run);
        wait_for("the iPhone gets it", || {
            (w.phone(asks).open().len() == 1).then_some(())
        });
        pause();
        let shown = answers.remote_cards().len();
        set(true);
        let card = answers.remote_card();
        answers.answer(&card, true).unwrap();
        asks.assert_answered(asked, true);
        assert_eq!(shown, 0, "{} was off and showed the request", answers.name);
    }
}

/// A locked Mac shows nothing and answers nothing, and shows the request again after an unlock.
#[test]
fn a_locked_mac_answers_nothing() {
    let w = world();
    for (asks, answers) in w.directions() {
        for kind in KINDS {
            let case = format!("{kind:?} of {}", asks.name);
            let asked = asks.ask(kind);
            let card = answers.remote_card();
            let (proof, epoch) = answers.check(&card);
            answers.with(|vault| vault.lock().unwrap());
            let late = card
                .1
                .apply_answer(&card.0.action, epoch, Some(proof), values(&card.1));
            assert!(late.is_err(), "{case}: a check from before the lock");
            wait_for("the cards of the locked Mac", || {
                let view = answers.worker.view();
                (view.remote.is_empty()
                    && view.remote_credentials.is_empty()
                    && view.remote_access.is_empty())
                .then_some(())
            });
            pause();
            asks.assert_waits(&asked);
            answers.with(|vault| vault.unlock(PASS).unwrap());
            let card = answers.remote_card();
            answers.answer(&card, true).expect(&case);
            asks.assert_answered(asked, true);
            w.settled();
        }
    }
}

/// An answer to a Mac that locked has no effect, also after its unlock. The lock settles nothing
/// (relay-questions-v1 section 12.3), so the iPhone shows that request until it expires.
#[test]
fn a_mac_that_locked_takes_no_answer() {
    for direction in [0, 1] {
        let w = world();
        let (asks, answers) = w.directions()[direction];
        let asked = asks.ask(Kind::Run);
        let card = answers.remote_card();
        let before = w.phone(asks).open().pop().unwrap();
        asks.with(|vault| vault.lock().unwrap());
        let _ = answers.answer(&card, true);
        pause();
        asks.assert_waits(&asked);
        asks.with(|vault| vault.unlock(PASS).unwrap());
        pause();
        // In the app the lock ends the run: this fixture has no host, so the owner denies it.
        asks.assert_waits(&asked);
        asks.deny_here(&asked);
        asks.assert_answered(asked, false);
        let open = w.phone(asks).open();
        assert!(open.iter().any(|question| question.qid == before.qid));
    }
}

/// The Mac mini is away, with its node: the MacBook still asks through its own queue, the iPhone
/// gets the request there, and the Mac mini answers it after it came back. An answer to a Mac
/// whose node is away says so and has no effect.
#[test]
fn a_mac_that_is_away_holds_back_no_request() {
    let mut w = world();
    w.mini.worker.stop();
    drop(w.mini_node.front.take());
    // A saved credential ends an open access request, so the answer to that one comes first.
    let kinds = [Kind::Run, Kind::Access, Kind::Credential];
    let asked = kinds.map(|kind| (kind, w.book.ask(kind)));
    wait_for("the iPhone gets a request", || {
        (!w.phone_at_book.open().is_empty()).then_some(())
    });
    assert!(w.mini.remote_cards().is_empty());
    w.mini.restart();
    let mut asked = asked.into_iter();
    // The relay takes one request of the lower priority at a time.
    let (_, run) = asked.next().unwrap();
    let card = w.mini.remote_card();
    w.mini.answer(&card, true).unwrap();
    w.book.assert_answered(run, true);
    for (kind, waiting) in asked {
        let card = w.mini.remote_card_of(kind);
        w.mini.answer(&card, true).unwrap();
        w.book.assert_answered(waiting, true);
    }

    let asked = w.book.ask(Kind::Run);
    let card = w.mini.remote_card_of(Kind::Run);
    drop(w.book_node.front.take());
    assert!(w.mini.answer(&card, true).is_err());
    w.book.assert_waits(&asked);
    w.book.deny_here(&asked);
    w.book.assert_answered(asked, false);
}

/// The switch of the Mac `answers` in Settings › Devices of the Mac `asks` (`requests_set`), and
/// the next sync. The row has the switch also when only a code paired that Mac.
fn switch(w: &World, asks: &Mac, answers: &Mac, on: bool) {
    let uuid = other_mac(asks, answers);
    asks.with(|vault| vault.set_requests_on(&uuid, on).unwrap());
    w.sync(asks);
}

/// The device behind the row that `requests_set` takes in Settings › Devices of `asks`.
fn other_mac(asks: &Mac, answers: &Mac) -> String {
    let member = answers.with(|vault| primary_membership(vault).unwrap().unwrap());
    let id = format!("q:{}:{}", member.team_id, member.device_id);
    let row = asks.with(|vault| crate::host::devices::other_device(vault, &id).unwrap());
    assert_eq!(row.name, answers.name);
    row.uuid
}

/// The refused answers in Activity of `mac`.
fn refusals(mac: &Mac) -> usize {
    let lines = mac.with(|vault| vault.recent_activity(500).unwrap());
    lines
        .iter()
        .filter(|line| {
            line.reason.contains("did not count")
                || line.reason.starts_with("An access answer was refused")
        })
        .count()
}

/// No answer allowed or denied the request. Off ends an open access request by itself.
fn assert_not_answered(asks: &Mac, asked: &Asked) {
    if let Asked::Access(id) = asked {
        let receipt = asks.with(|vault| vault.scoped_access_request(*id).unwrap().receipt);
        assert!(receipt.is_none_or(|receipt| receipt.answered_by.is_none()));
    } else {
        asks.assert_waits(asked);
    }
    assert_eq!(asks.permits(), 0);
}

/// The number of answers that reached the relay for a card of `asks`.
fn sent(w: &World, asks: &Mac, (_, target, _): &LocalCard) -> usize {
    let Target::Remote { qid, .. } = target else {
        panic!("a card of the other Mac");
    };
    w.node(asks).relay.answer_count(qid)
}

/// `to` answers each kind of request of `from`, and the iPhone gets it too.
fn answers_each_kind(w: &World, from: &Mac, to: &Mac) {
    for kind in KINDS {
        for allow in [true, false] {
            let case = format!("{kind:?} of {}, allow {allow}", from.name);
            let asked = from.ask(kind);
            let card = to.remote_card();
            assert_eq!(card.1.device(), Some(from.name), "{case}");
            assert_eq!(w.phone(from).open().len(), 1, "{case}: the iPhone too");
            to.answer(&card, allow).expect(&case);
            from.assert_answered(asked, allow);
            w.settled();
        }
    }
}

/// Off does not stop the requests of the Mac that is off (connect-requests-v1 section 9): the
/// other Mac, the iPhone, and that Mac itself answer them.
fn a_mac_that_is_off_still_asks(make: fn() -> World) {
    for direction in [0, 1] {
        let w = make();
        let (other, off) = w.directions()[direction];
        switch(&w, other, off, false);
        answers_each_kind(&w, off, other);

        let asked = off.ask(Kind::Run);
        other.remote_card();
        let record = w.phone(off).open().pop().unwrap();
        w.phone_denies(off, &record).unwrap();
        off.assert_answered(asked, false);
        w.settled();

        let Asked::Run(waiting) = off.ask(Kind::Run) else {
            unreachable!();
        };
        other.remote_card();
        let run = off.queue.pending().pop().expect("a waiting run");
        let proof = OwnerGate::new(Arc::clone(&off.vault), None)
            .authorize(OwnerAction::ApproveRun(run), OwnerCheck::passphrase(PASS))
            .unwrap();
        off.queue.approve(proof).unwrap();
        let settled = waiting.join().unwrap().expect("an answer on this Mac");
        assert_eq!(settled.outcome, ApprovalOutcome::Approved);
        assert_ne!(settled.method, Some(CheckMethod::Remote));
        w.settled();
        let asked = off.ask(Kind::Access);
        other.remote_card();
        off.answer(&off.own_card(), true).unwrap();
        off.assert_answered(asked, true);
        w.settled();

        switch(&w, other, off, true);
        answers_each_kind(&w, off, other);
        answers_each_kind(&w, other, off);
    }
}

#[test]
fn a_mac_that_is_off_still_asks_through_its_own_queue() {
    a_mac_that_is_off_still_asks(world);
}

#[test]
fn a_mac_that_a_code_paired_still_asks_while_it_is_off() {
    a_mac_that_is_off_still_asks(world_with_a_code);
}

/// An answer that was sent before Off, and that the asking Mac reads after it, does not count.
#[test]
fn an_answer_from_before_off_does_not_count_after_it() {
    for make in [world, world_with_a_code] {
        for direction in [0, 1] {
            let w = make();
            let (asks, answers) = w.directions()[direction];
            for kind in KINDS {
                for allow in [true, false] {
                    let case = format!("{kind:?} of {}, allow {allow}", asks.name);
                    let uuid = other_mac(asks, answers);
                    let asked = asks.ask(kind);
                    let card = answers.remote_card();
                    let before = refusals(asks);
                    // The asking Mac cannot judge an answer while its vault is in use here.
                    asks.with(|vault| {
                        answers.answer(&card, allow).expect(&case);
                        assert_eq!(sent(&w, asks, &card), 1, "{case}");
                        vault.set_requests_on(&uuid, false).unwrap();
                    });
                    if let Asked::Access(id) = &asked {
                        wait_for("the end of the request", || {
                            let request =
                                asks.with(|vault| vault.scoped_access_request(*id).unwrap());
                            (request.state != "open").then_some(())
                        });
                    } else {
                        wait_for("the refusal", || (refusals(asks) > before).then_some(()));
                    }
                    pause();
                    assert_not_answered(asks, &asked);
                    if kind != Kind::Access {
                        asks.deny_here(&asked);
                        asks.assert_answered(asked, false);
                    }
                    switch(&w, asks, answers, true);
                    w.settled();
                }
            }
        }
    }
}

/// Off did not reach the Mac that is off: its answers go out, and the asking Mac refuses each
/// one. The request stays open for the iPhone.
#[test]
fn the_asking_mac_refuses_a_mac_that_does_not_know_that_it_is_off() {
    for make in [world, world_with_a_code] {
        for direction in [0, 1] {
            let w = make();
            let (asks, answers) = w.directions()[direction];
            let uuid = other_mac(asks, answers);
            asks.with(|vault| vault.set_requests_on(&uuid, false).unwrap());
            for kind in KINDS {
                for allow in [true, false] {
                    let case = format!("{kind:?} of {}, allow {allow}", asks.name);
                    let asked = asks.ask(kind);
                    let card = answers.remote_card();
                    let before = refusals(asks);
                    answers.answer(&card, allow).expect(&case);
                    assert_eq!(sent(&w, asks, &card), 1, "{case}");
                    wait_for("the refusal", || (refusals(asks) > before).then_some(()));
                    asks.assert_waits(&asked);
                    assert_eq!(asks.permits(), 0, "{case}");
                    assert_eq!(w.phone(asks).open().len(), 1, "{case}: for the iPhone");
                    asks.deny_here(&asked);
                    asks.assert_answered(asked, false);
                    w.settled();
                }
            }
        }
    }
}

/// A Mac that knows that it is off sends no answer from the moment of the sync: an asking Mac of
/// version 0.5.31 or earlier would accept it. The cards leave it, and no new one comes until On.
fn a_mac_that_is_off_sends_and_shows_nothing(make: fn() -> World) {
    for direction in [0, 1] {
        let w = make();
        let (asks, answers) = w.directions()[direction];
        // A run goes out before the other kinds, so it comes last.
        let asked = [Kind::Credential, Kind::Access, Kind::Run].map(|kind| {
            let asked = asks.ask(kind);
            (asked, answers.remote_card_of(kind))
        });
        switch(&w, asks, answers, false);
        let mut went_out = Vec::new();
        for (_, card) in &asked {
            for allow in [false, true] {
                if answers.answer(card, allow).is_ok() || sent(&w, asks, card) > 0 {
                    went_out.push(format!("{:?}, allow {allow}", card.0.action));
                }
            }
        }
        // The readers look at the vault every two seconds.
        std::thread::sleep(Duration::from_secs(5));
        let left = answers.remote_cards().len();
        for (request, _) in &asked {
            assert_not_answered(asks, request);
            if !matches!(request, Asked::Access(_)) {
                asks.deny_here(request);
            }
        }
        wait_for("the iPhone has none", || {
            w.phone(asks).open().is_empty().then_some(())
        });

        let mut came = Vec::new();
        for kind in KINDS {
            let new = asks.ask(kind);
            wait_for("the iPhone gets it", || {
                (w.phone(asks).open().len() == 1).then_some(())
            });
            pause();
            if !answers.remote_cards().is_empty() {
                came.push(kind);
            }
            asks.deny_here(&new);
            asks.assert_answered(new, false);
            w.settled();
        }

        // On shows a request that came before it, and all kinds work again.
        let waiting = asks.ask(Kind::Run);
        wait_for("the iPhone gets it", || {
            (w.phone(asks).open().len() == 1).then_some(())
        });
        switch(&w, asks, answers, true);
        let card = answers.remote_card();
        answers.answer(&card, true).unwrap();
        asks.assert_answered(waiting, true);
        w.settled();
        answers_each_kind(&w, asks, answers);

        let found = (went_out, left, came);
        let none = (Vec::new(), 0, Vec::new());
        assert_eq!(found, none, "{} was off: sent, left, came", answers.name);
    }
}

#[test]
fn a_mac_with_its_own_queue_sends_and_shows_nothing_while_it_is_off() {
    a_mac_that_is_off_sends_and_shows_nothing(world);
}

#[test]
fn a_mac_that_a_code_paired_sends_and_shows_nothing_while_it_is_off() {
    a_mac_that_is_off_sends_and_shows_nothing(world_with_a_code);
}
