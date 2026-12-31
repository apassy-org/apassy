#![cfg(feature = "vault")]

//! Approvals through Apassy Connect (plan s7 unit M5; contracts node-pairing-v1 section
//! 7a and connect-tunnel-v1 section 3.3). Synthetic values only; no network beyond the
//! loopback.
//!
//! The node is the in-process fake relay behind the real TLS front of a node
//! (`apassy::net::tls_front`) with a new self-signed node certificate. Its origin is a
//! closed port on the loopback: the tailnet address does not answer. The pairing code
//! carries the Connect route as its last alternative; the simulated iPhone core joins
//! with the same calls as `ios/ApassyCore` (`PendingJoin::request_via` with its dialer,
//! `PairingChannel::receive`), and its dialer stands in for the Connect dial: a byte pipe
//! to the node's TLS front, inside which the client runs the pinned TLS of the pin.
//!
//! - A code with both routes pairs the iPhone over the dial when the tailnet address is
//!   unreachable; the code without the route is the code of today.
//! - The handoff (its AAD text, the safety words, and the question key it carries) is the
//!   same through the dial.
//! - "Move Approvals to Connect" keeps the hosted membership and its devices until the
//!   first question went round through the new route, and only then takes them off.
//! - A revoke on the node holds at the next request of the iPhone through the dial.
//! - A second Mac serves its own requests while the first one is away ([`second_mac`]): there
//!   the host, its node, and the dial are the ones of the product.

use crate::common::fake_relay;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apassy::net::certificate::NodeCertificate;
use apassy::net::pin::Pin;
use apassy::net::tls_front::{Front, FrontHandle, FrontLimits, FrontOptions};
use apassy::questions::QuestionsClient;
use apassy::questions::QuestionsError;
use apassy::questions::device_link::link_device_name;
use apassy::questions::envelope::{Sealed, new_qid};
use apassy::relay::membership::{
    adopt_questions_team, finish_move_to_connect, leave_hosted_team, move_questions_keeping_hosted,
    new_questions_team, new_questions_team_at, questions_membership, register_linked_device,
    retiring_questions_membership,
};
use apassy::relay::pairing::PairingChannel;
use apassy::sync::{
    DEFAULT_RELAY_URL, DeviceKey, HttpError, NodeRoute, PairedLink, PendingJoin, RelayUrl,
    TlsTrust, TunnelDialer, TunnelPipe, TunnelRoute,
};
use apassy::vault::{QuestionKey, RelayMembership, Vault};
use fake_relay::FakeRelay;
use tempfile::TempDir;

const PASS: &str = "synthetic-connect-pairing-pass";
const NODE: &str = "node_k7m2q4x3ca";
const IPHONE: &str = "Synthetic iPhone";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The bytes of a dial: a TCP stream to the node's TLS front.
struct TcpPipe(TcpStream);

impl Read for TcpPipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for TcpPipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl TunnelPipe for TcpPipe {
    fn set_read_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.0.set_read_timeout(Some(timeout))
    }
    fn set_write_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.0.set_write_timeout(Some(timeout))
    }
    fn closer(&self) -> Arc<dyn Fn() + Send + Sync> {
        let stream = self.0.try_clone().expect("clone");
        Arc::new(move || {
            let _ = stream.shutdown(Shutdown::Both);
        })
    }
}

/// The Connect dial of the simulated iPhone core: it counts its dials and the routes
/// that reached the node.
struct Dialer {
    front: SocketAddr,
    dials: AtomicUsize,
    reached: Mutex<Vec<NodeRoute>>,
}

impl TunnelDialer for Dialer {
    fn direct_first(&self, _url: &RelayUrl) -> bool {
        true
    }
    fn reached(&self, _url: &RelayUrl, route: NodeRoute) {
        self.reached.lock().unwrap().push(route);
    }
    fn direct_failed(&self, _url: &RelayUrl) {}
    fn dial(
        &self,
        route: &TunnelRoute,
        _deadline: Instant,
    ) -> Result<Box<dyn TunnelPipe>, HttpError> {
        assert_eq!(route.node(), NODE, "the dial names the node of the code");
        self.dials.fetch_add(1, Ordering::SeqCst);
        let stream = TcpStream::connect(self.front).map_err(|_| HttpError::Connect)?;
        Ok(Box::new(TcpPipe(stream)))
    }
}

/// The node: the fake relay behind a TLS front with a node certificate, its origin at a
/// closed port (the tailnet address that does not answer), the pin, and the front.
struct Node {
    relay: FakeRelay,
    _front: FrontHandle,
    front: SocketAddr,
    origin: String,
    pin: Pin,
}

fn node() -> Node {
    let relay = FakeRelay::start();
    let target: SocketAddr = relay
        .url
        .strip_prefix("http://")
        .expect("plain fake relay")
        .parse()
        .expect("loopback address");
    let certificate = NodeCertificate::generate("Synthetic Studio").expect("certificate");
    let pin = certificate.pin;
    let mut options = FrontOptions::new(
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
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
    let front_handle = Front::start(options).expect("front");
    let front = front_handle.bound()[0];
    // A port that nothing listens on: the tailnet address of the code.
    let closed = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        listener.local_addr().expect("addr").port()
    };
    let origin = format!("https://127.0.0.1:{closed}");
    relay.set_origin(&origin);
    Node {
        relay,
        _front: front_handle,
        front,
        origin,
        pin,
    }
}

/// The Connect route of the node through the configured Connect origin of this build.
fn route() -> TunnelRoute {
    TunnelRoute::new(&apassy::connect::configured_origin(), NODE).expect("route")
}

/// This Mac's way to its own node: the origin with the front as an alternative (the Mac
/// reaches its node locally; the code never names that destination).
fn mac_url(node: &Node) -> RelayUrl {
    RelayUrl::parse_with_trust(&node.origin, TlsTrust::Pinned(node.pin))
        .expect("origin")
        .alternatives(&[format!("127.0.0.1:{}", node.front.port())])
        .expect("alternative")
}

/// The address that the code names: the origin, the pin, and the Connect route.
fn advertised(node: &Node, with_route: bool) -> RelayUrl {
    let url = RelayUrl::parse_with_trust(&node.origin, TlsTrust::Pinned(node.pin)).expect("url");
    if with_route {
        url.with_tunnel(Some(route())).expect("route")
    } else {
        url
    }
}

/// A Mac vault, unlocked, with a question key and this Mac in the team of `membership`.
fn mac_vault(root: &TempDir, membership: &RelayMembership) -> Vault {
    let mut vault = Vault::create(&root.path().join("mac.db"), PASS).expect("create");
    vault.unlock(PASS).expect("unlock");
    adopt_questions_team(&mut vault, membership, "Synthetic Mac").expect("adopt");
    vault
}

/// What the simulated iPhone core keeps after its join: its client of the team, its
/// relay key, and the handoff it received.
struct Phone {
    client: QuestionsClient,
    device_id: u64,
    handoff: apassy::relay::pairing::Handoff,
    aad_text: String,
}

/// The pairing of an iPhone with the code `link` (with the ADR 0032 handoff) shown by
/// the Mac whose client of the node team is `mac`: the iPhone joins through `dialer`, the
/// Mac confirms with the same safety words and registers it, and sends the handoff; the
/// iPhone reads it. Returns the iPhone.
fn pair(
    vault: &mut Vault,
    mac: &QuestionsClient,
    code: &apassy::sync::LinkCode,
    raw: &str,
    dialer: Arc<Dialer>,
) -> Phone {
    let channel = PairingChannel::generate(raw).expect("channel");
    let link = channel.link(raw);
    // The iPhone: the grammar, the handoff, and the join through its transport.
    let (aad_text, phone_channel) = PairingChannel::parse(&link).expect("handoff");
    let answer = DeviceKey::generate().expect("answer key");
    let name = link_device_name(IPHONE, answer.public_key()).expect("name");
    let key = DeviceKey::generate().expect("key");
    let pending = PendingJoin::request_via(
        &link,
        DEFAULT_RELAY_URL,
        &name,
        key,
        Some(dialer as Arc<dyn TunnelDialer>),
    )
    .expect("request through the dial");
    // The Mac: the same words, then the confirmation and the row of the iPhone.
    let links = mac.pending_links(Some(code)).expect("links");
    assert_eq!(links.len(), 1);
    // The six words of the handoff (ADR 0032), as the add sheet shows them.
    assert_eq!(
        channel.mac_safety(mac.team_id(), &links[0].public_key, &links[0].device_name),
        Some(pending.safety.clone()),
        "both devices show the same words"
    );
    let device = mac.confirm_link(&links[0]).expect("confirm");
    register_linked_device(
        vault,
        mac.team_id(),
        device.id,
        &links[0].device_name,
        &links[0].public_key,
    )
    .expect("register")
    .expect("an iPhone row");
    let sealed = channel
        .seal(vault, mac.team_id(), &links[0].public_key)
        .expect("seal");
    channel.send(mac, now() + 300, &sealed).expect("send");
    // The iPhone: confirmed, then the handoff through the dial.
    let joined = pending.poll().expect("poll").expect("confirmed");
    let phone_key = DeviceKey::from_pkcs8(joined.key_pkcs8().expect("key")).expect("key");
    assert_eq!(
        phone_channel.phone_safety(mac.team_id(), &phone_key, &name),
        channel.mac_safety(mac.team_id(), phone_key.public_key(), &name),
        "both devices compute the same words"
    );
    let client = QuestionsClient::from_member(joined.member());
    let handoff = phone_channel
        .receive(&client, mac.team_id(), &phone_key, &name)
        .expect("receive")
        .expect("the handoff");
    Phone {
        client,
        device_id: device.id,
        handoff,
        aad_text: aad_text.to_owned(),
    }
}

/// A sealed card or answer of the contract's shape: the key of the vault, random bytes.
fn sealed(key: &QuestionKey, what: &[u8]) -> Sealed {
    Sealed::new(key, b"synthetic aad", what).expect("seal")
}

/// Node-pairing-v1 section 7a and plan s7 unit M5: the code of a node on Connect carries
/// the route beside the tailnet address; the iPhone pairs through the dial when the
/// tailnet address does not answer, and the handoff is the handoff of today: the same
/// words, the AAD text of the link as written, and the question key of the vault.
#[test]
fn a_code_with_both_routes_pairs_an_iphone_through_the_dial() {
    let root = TempDir::new().expect("dir");
    let node = node();
    let membership =
        new_questions_team_at(&mac_url(&node), &node.relay.team_code(), "Personal", "Mac")
            .expect("node team");
    let mut vault = mac_vault(&root, &membership);
    let mac = QuestionsClient::from_membership(&membership).expect("client");
    let code = mac.create_link().expect("link");

    // Without the route the code is the code of today: an older iPhone app reads it.
    let plain = code
        .for_origin(&advertised(&node, false), Some("Studio"))
        .expect("plain");
    assert!(!plain.link.contains("node="), "{}", plain.link.as_str());
    assert!(!plain.link.contains("wss://"), "{}", plain.link.as_str());

    let routed = code
        .for_origin(&advertised(&node, true), Some("Studio"))
        .expect("routed");
    let raw = routed.link.as_str().to_owned();
    assert!(
        raw.contains(&format!("&alt={}&node={NODE}", route().text())),
        "{raw}"
    );
    let read = PairedLink::parse(&raw).expect("the grammar reads it");
    assert_eq!(read.origin, node.origin);
    assert_eq!(read.pin, Some(node.pin));
    // The fragment never reaches a server: the node saw no pin and no route.
    let dialer = Arc::new(Dialer {
        front: node.front,
        dials: AtomicUsize::new(0),
        reached: Mutex::new(Vec::new()),
    });
    let phone = pair(&mut vault, &mac, &routed, &raw, Arc::clone(&dialer));
    assert!(dialer.dials.load(Ordering::SeqCst) > 0, "through the dial");
    assert!(
        dialer
            .reached
            .lock()
            .unwrap()
            .iter()
            .all(|route| *route == NodeRoute::Tunnel),
        "every connection went through Connect: {:?}",
        dialer.reached.lock().unwrap()
    );
    assert!(
        !node
            .relay
            .log()
            .iter()
            .any(|line| line.contains("pin=") || line.contains("node=") || line.contains(NODE)),
        "the fragment stays on the devices"
    );
    // The AAD text is the link as written, with the route: the words cover it.
    assert_eq!(phone.aad_text, raw);
    // The question key transfer: the key and the rows of the vault, unchanged.
    let (key, at, by) = vault.question_key_for_handoff().expect("key");
    assert_eq!(
        phone.handoff.question_key.as_slice(),
        key.bytes().as_slice()
    );
    assert_eq!(phone.handoff.key_updated_at, at);
    assert_eq!(phone.handoff.key_updated_by, by);
    assert_eq!(phone.handoff.team_id, membership.team_id);
    assert!(
        phone
            .handoff
            .devices
            .iter()
            .any(|device| device.name == IPHONE)
    );
    // A question of the Mac reaches the iPhone through the dial with the same bytes.
    let qid = new_qid().expect("qid");
    let card = sealed(&key, b"synthetic card");
    mac.post_question(&qid, "member", now() + 300, &card)
        .expect("post");
    let listed = phone.client.list(0, Duration::ZERO).expect("list");
    let question = listed
        .questions
        .iter()
        .find(|question| question.qid == qid)
        .expect("the iPhone sees the question");
    assert_eq!(
        question.ciphertext, card.ciphertext,
        "the digest input is unchanged"
    );
    assert_eq!(question.nonce, card.nonce);
}

/// Connect-requests-v1: an iPhone of the account asks through the vault, the Mac adds its exact
/// key to the team on its node, and the iPhone reaches the node through the dial and reads a
/// question. No code goes from one device to the other, and no other team is made.
#[test]
fn an_account_iphone_joins_without_a_code_and_reads_through_the_dial() {
    use apassy::connect::AccountSigner;
    use apassy::relay::requests::{
        Account, SignedOffer, ask_key, existing_device, open_asks, publish_route, take_route,
        write_ask,
    };
    use apassy::sync::{RelayMember, membership_relay_url};
    use apassy::vault::TrustedDeviceKind;

    let root = TempDir::new().expect("dir");
    let node = node();
    let membership =
        new_questions_team_at(&mac_url(&node), &node.relay.team_code(), "Personal", "Mac")
            .expect("node team");
    let mut mac_vault = mac_vault(&root, &membership);
    let mac = QuestionsClient::from_membership(&membership).expect("client");
    let signer = || AccountSigner::with_key(DeviceKey::generate().expect("key"));
    let (mac_signer, phone_signer) = (signer(), signer());
    let account = Account {
        origin: apassy::connect::configured_origin()
            .trim_end_matches('/')
            .to_owned(),
        account_id: "acc_k7m2q4x3ca".to_owned(),
        known: vec![
            mac_signer.public_key().to_vec(),
            phone_signer.public_key().to_vec(),
        ],
    };

    // The copy of the vault on the iPhone. The test carries the rows that a sync would.
    let mut phone_vault =
        Vault::create(&root.path().join("phone.db"), PASS).expect("create the copy");
    phone_vault.unlock(PASS).expect("unlock");
    let identity = mac_vault.sync_identity().expect("identity").vault_id;
    phone_vault
        .adopt_replica_identity(&identity)
        .expect("the same vault");

    // The iPhone asks.
    let answer = DeviceKey::generate().expect("answer key");
    let key = ask_key(&mut phone_vault, &account.origin).expect("key");
    let offer = SignedOffer::new(
        TrustedDeviceKind::Iphone,
        IPHONE,
        &key,
        Some(answer.public_key()),
        now(),
    )
    .expect("offer");
    write_ask(&mut phone_vault, &account, &phone_signer, &offer, now()).expect("ask");
    for (name, value) in phone_vault
        .requests_records("requests-ask-v1:")
        .expect("asks")
    {
        mac_vault
            .write_requests_record(&format!("requests-ask-v1:{name}"), &value)
            .expect("carry");
    }

    // The Mac: exactly these keys, and a second try adds no second device.
    let ask = open_asks(&mac_vault, &account, now())
        .expect("asks")
        .pop()
        .expect("one ask");
    assert_eq!(ask.offer.sign_key, key.public_key());
    assert_eq!(existing_device(&mac_vault, &ask.offer).expect("row"), None);
    let name = link_device_name(IPHONE, answer.public_key()).expect("name");
    let number = mac.enroll_key(&name, &ask.offer.sign_key).expect("enroll");
    assert_eq!(
        mac.enroll_key(&name, &ask.offer.sign_key).expect("again"),
        number
    );
    assert_eq!(node.relay.devices().len(), 2);
    register_linked_device(
        &mut mac_vault,
        mac.team_id(),
        number,
        &name,
        &ask.offer.sign_key,
    )
    .expect("register")
    .expect("a row");
    let mut shared = membership;
    shared.alt = vec![route().text()];
    publish_route(&mut mac_vault, &account, &mac_signer, &shared, now()).expect("route");

    // The sync back.
    phone_vault
        .set_questions_team(mac.team_id())
        .expect("the team");
    for device in mac_vault.trusted_devices().expect("rows") {
        phone_vault
            .register_trusted_device(
                &device.uuid,
                &device.name,
                device.kind,
                &device.sign_key,
                device.answer_key.as_deref(),
            )
            .expect("row");
        phone_vault
            .set_trusted_device_relay_id(
                &device.uuid,
                mac.team_id(),
                device.relay_devices[mac.team_id()],
            )
            .expect("number");
    }
    let route_record = mac_vault
        .read_vault_secret("requests-team-v1")
        .expect("read")
        .expect("the route");
    phone_vault
        .write_requests_record("requests-team-v1", &route_record)
        .expect("carry");

    // The iPhone takes the route and reads through the dial.
    assert!(take_route(&mut phone_vault, &account, now()).expect("take"));
    let member = questions_membership(&phone_vault)
        .expect("read")
        .expect("a membership");
    assert_eq!(member.device_id, number);
    assert_eq!(member.pin, Some(node.pin.text()));
    let dialer = Arc::new(Dialer {
        front: node.front,
        dials: AtomicUsize::new(0),
        reached: Mutex::new(Vec::new()),
    });
    let url = membership_relay_url(&member)
        .expect("address")
        .with_dialer(Arc::clone(&dialer) as Arc<dyn TunnelDialer>);
    let phone = QuestionsClient::from_member(
        RelayMember::with_url(
            url,
            &member.team_id,
            member.device_id,
            member.key_pkcs8.clone(),
        )
        .expect("member"),
    );
    let question_key = mac_vault.question_key().expect("read").expect("key");
    let qid = new_qid().expect("qid");
    let card = sealed(&question_key, b"synthetic card");
    mac.post_question(&qid, "member", now() + 300, &card)
        .expect("post");
    let listed = phone
        .list(0, Duration::ZERO)
        .expect("list through the dial");
    assert!(
        listed
            .questions
            .iter()
            .any(|question| question.qid == qid && question.ciphertext == card.ciphertext)
    );
    assert!(dialer.dials.load(Ordering::SeqCst) > 0, "through the dial");
}

/// Plan s7 section 5 and unit M5: "Move Approvals to Connect". After the iPhone paired
/// through the code with the route, the vault asks through the node team while the
/// hosted membership and its devices stay; they leave the hosted relay only after the
/// first question went round through the new route. A revoke on the node holds at the
/// next request of the iPhone.
#[test]
fn the_move_to_connect_retires_the_hosted_path_only_after_the_first_round_trip() {
    let root = TempDir::new().expect("dir");
    let hosted = FakeRelay::start();
    let hosted_membership = new_questions_team(
        &hosted.url,
        &hosted.team_code(),
        "Personal",
        "Synthetic Mac",
    )
    .expect("hosted team");
    let mut vault = mac_vault(&root, &hosted_membership);
    let hosted_team = hosted_membership.team_id.clone();
    let hosted_devices = hosted.team_devices(&hosted_team).len();
    assert!(hosted_devices >= 1);

    // The node team of the move, and the iPhone pairs through the dial. The fake relays
    // number their teams alike: a first team on the node gives it another id.
    let node = node();
    new_questions_team_at(&mac_url(&node), &node.relay.team_code(), "Other", "Mac")
        .expect("a first node team");
    let membership =
        new_questions_team_at(&mac_url(&node), &node.relay.team_code(), "Personal", "Mac")
            .expect("node team");
    let mac = QuestionsClient::from_membership(&membership).expect("client");
    let code = mac.create_link().expect("link");
    let routed = code
        .for_origin(&advertised(&node, true), Some("Studio"))
        .expect("routed");
    let raw = routed.link.as_str().to_owned();
    // The move keeps the hosted path; the node team needs the vault's question key and
    // this Mac's row first, as the window's move does.
    move_questions_keeping_hosted(&mut vault, &membership, &hosted_team, "Synthetic Mac")
        .expect("move");
    let dialer = Arc::new(Dialer {
        front: node.front,
        dials: AtomicUsize::new(0),
        reached: Mutex::new(Vec::new()),
    });
    let phone = pair(&mut vault, &mac, &routed, &raw, dialer);
    assert_eq!(
        questions_membership(&vault).unwrap().unwrap().team_id,
        membership.team_id,
        "the questions go through the node team"
    );
    // Before the round trip: the hosted membership and its devices stay.
    let kept = retiring_questions_membership(&vault)
        .unwrap()
        .expect("the hosted path stays");
    assert_eq!(kept.team_id, hosted_team);
    assert_eq!(hosted.team_devices(&hosted_team).len(), hosted_devices);
    assert_eq!(hosted.count("DELETE /v1/devices"), 0);

    // The first round trip through the new route: the Mac asks, the iPhone answers
    // through the dial, the Mac reads the answer.
    let (key, _, _) = vault.question_key_for_handoff().expect("key");
    let qid = new_qid().expect("qid");
    mac.post_question(&qid, "member", now() + 300, &sealed(&key, b"card"))
        .expect("post");
    phone
        .client
        .post_answer(&qid, &sealed(&key, b"answer"))
        .expect("the iPhone answers through the dial");
    let answers = mac.answers(&qid, 0, Duration::ZERO).expect("answers");
    assert_eq!(answers.answers.len(), 1, "the round trip went through");

    // Only now: the hosted devices leave and the membership goes.
    assert!(leave_hosted_team(&kept), "every other device left");
    assert!(hosted.count("DELETE /v1/devices") >= 1);
    finish_move_to_connect(&mut vault).expect("finish");
    assert!(retiring_questions_membership(&vault).unwrap().is_none());
    assert!(vault.relay_membership(&hosted_team).unwrap().is_none());
    assert_eq!(
        questions_membership(&vault).unwrap().unwrap().team_id,
        membership.team_id
    );

    // A revoke on the node: the next request of the iPhone through the dial is refused.
    mac.remove_device(phone.device_id).expect("revoke");
    let refused = phone.client.list(0, Duration::ZERO).unwrap_err();
    assert!(
        matches!(refused, QuestionsError::Removed),
        "the next request: {refused:?}"
    );
}

/// Connect-requests-v1 with two Macs, each part the one of the product. The MacBook is a real
/// `Host` in a process of its own: its device tick runs `settle`, which starts its node and
/// serves its queue. This process is the first Mac until it goes away, the iPhone, and a
/// Connect on the loopback that carries the dial of the iPhone to the tunnel of the MacBook.
///
/// Two processes: the node of a Mac gives its origin a local route in its process, so an iPhone
/// in the same process would never dial.
#[cfg(all(feature = "host", unix, debug_assertions))]
mod second_mac {
    use std::collections::{BTreeMap, BTreeSet};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::MutexGuard;
    use std::sync::atomic::AtomicU32;
    use std::thread::{self, JoinHandle};

    use apassy::connect::dial::{DialAccount, DialState, Transport};
    use apassy::connect::{
        AccountSigner, AccountState, ConnectError, DeviceKeyStore, MemoryKeyStore, account_file,
    };
    use apassy::host::devices::Devices;
    use apassy::host::node::{register_test_remote_connect, register_test_remote_node};
    use apassy::host::{ConnectAccess, Host, HostOptions};
    use apassy::node::NodeOptions;
    use apassy::node::backend::{
        AuditRow, CatalogItem, CreatedAgent, NewCloudAgent, NodeAgentId, NodeBackend, NodeConfig,
        NodeError, NodeRunId, NodeSecret, NodeTailnet, NodeTeamId, PendingRun, RunState,
        RunningNode, SyncReport,
    };
    use apassy::node::funnel::{CliOutput, TailscaleCli};
    use apassy::node::master_key::NoKeychain;
    use apassy::node::tunnel::frame::{self, CLOSE, Kind, OPEN, RESET};
    use apassy::node::tunnel::ws::{self, Message};
    use apassy::node::tunnel::{ConnectSetup, Failure, TunnelAuth};
    use apassy::relay::requests::{Account, link_device, mac_queues, own_queue, serves_own_queue};
    use apassy::sync::post_json;
    use apassy::vault::{MembershipPurpose, TrustedDeviceKind};
    use apassy::vaults::Registry;
    use serde_json::{Value, json};

    use super::*;

    const MINI: &str = "0b7e5c3a-9d1f-4a2b-8c6d-4e0f1a2b3c4d";
    const BOOK: &str = "1c8f6d4b-0e2a-4b3c-9d7e-5f1a2b3c4d5e";
    const PHONE: &str = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    /// The node of the MacBook at Connect. The one of the first Mac is [`NODE`].
    const BOOK_NODE: &str = "node_aaaaaaaaaa";
    const ZONE: &str = "node.example.test";
    const TOKEN: &str = "tok-synthetic-second-mac";
    const MAC_RECORDS: &str = "requests-mac-v1:";
    const TEST: &str = "connect_pairing::second_mac::a_second_mac_serves_its_own_requests_while_the_first_one_is_away";
    /// Set in the process of the MacBook: its data directory.
    const MACBOOK_DIR: &str = "APASSY_TEST_SECOND_MAC_DIR";
    /// What the MacBook gives the iPhone in place of a sync, in its data directory.
    const HANDOFF: &str = "test-handoff.json";
    const ACCOUNT_KEY: &str = "test-account-key";
    /// The tick of the devices looks every 10 s, and the node starts between two looks.
    const WAIT: Duration = Duration::from_secs(60);

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn wait_for<T>(what: &str, check: impl FnMut() -> Option<T>) -> T {
        wait_up_to(WAIT, what, check)
    }

    fn wait_up_to<T>(most: Duration, what: &str, mut check: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + most;
        loop {
            if let Some(value) = check() {
                return value;
            }
            assert!(Instant::now() < end, "timed out: {what}");
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn shared_key() -> QuestionKey {
        QuestionKey::from_bytes([7; 32])
    }

    // ---- Connect: the registration of a node, its tunnel, and the dial to it. ----

    type Writer = Arc<Mutex<TcpStream>>;

    #[derive(Default)]
    struct Routes {
        /// The WebSocket of the node of the MacBook.
        node: Mutex<Option<Writer>>,
        /// The open dials by stream.
        dials: Mutex<BTreeMap<u32, Writer>>,
        last_stream: AtomicU32,
        /// The dials that reached the node.
        carried: AtomicUsize,
    }

    struct Connect {
        origin: String,
        routes: Arc<Routes>,
    }

    impl Connect {
        fn start() -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
            let origin = format!("http://{}", listener.local_addr().expect("addr"));
            let routes = Arc::new(Routes::default());
            let served = Arc::clone(&routes);
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let routes = Arc::clone(&served);
                    thread::spawn(move || routes.serve(stream));
                }
            });
            Self { origin, routes }
        }
    }

    fn answer(stream: &mut TcpStream, status: u16, body: &Value) -> Option<()> {
        let body = body.to_string();
        write!(
            stream,
            "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .ok()
    }

    fn refuse(stream: &mut TcpStream, status: u16, code: &str) -> Option<()> {
        let body = json!({"ok": false, "error": {"code": code, "message": "synthetic"}});
        answer(stream, status, &body)
    }

    impl Routes {
        fn serve(&self, mut stream: TcpStream) -> Option<()> {
            // Byte by byte: what follows the head is a body or a WebSocket.
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).ok()?;
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).ok()?;
            let mut lines = head.split("\r\n");
            let mut first = lines.next()?.split(' ');
            let (method, path) = (first.next()?, first.next()?);
            let headers: Vec<(&str, &str)> = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name.trim(), value.trim()))
                .collect();
            let header = |wanted: &str| {
                headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                    .map(|(_, value)| *value)
            };
            if header("authorization") != Some(format!("Bearer {TOKEN}").as_str()) {
                return refuse(&mut stream, 401, "unauthenticated");
            }
            if (method, path) == ("POST", "/v1/tunnel/nodes") {
                let mut body = vec![0; header("content-length")?.parse().ok()?];
                stream.read_exact(&mut body).ok()?;
                let asked: Value = serde_json::from_slice(&body).ok()?;
                let label = BOOK_NODE.strip_prefix("node_")?;
                let view = json!({"ok": true, "result": {
                    "node_id": BOOK_NODE, "account_id": "acc_k7m2q4x3ca",
                    "device_id": "dev_k7m2q4x3ca", "name": asked["name"], "pin": asked["pin"],
                    "public_name": format!("{label}.{ZONE}"), "online": false,
                    "created_at": 1_790_000_000u64,
                }});
                return answer(&mut stream, 200, &view);
            }
            let dialled = path.strip_prefix("/v1/tunnel/dial/");
            if dialled.is_none() && path != "/v1/tunnel/node" {
                return refuse(&mut stream, 404, "not_found");
            }
            let node = lock(&self.node).clone();
            // Only the MacBook has a tunnel: the first Mac is away.
            if dialled.is_some() && (dialled != Some(BOOK_NODE) || node.is_none()) {
                return refuse(&mut stream, 503, "tunnel_offline");
            }
            let accept = ws::check_upgrade(method, headers.iter().copied()).ok()?;
            write!(
                stream,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {}\r\n\r\n",
                ws::SUBPROTOCOL
            )
            .ok()?;
            let writer: Writer = Arc::new(Mutex::new(stream.try_clone().ok()?));
            match node.filter(|_| dialled.is_some()) {
                Some(node) => self.carry_dial(stream, &writer, &node),
                None => self.carry_node(stream, &writer),
            }
        }

        /// The frames of the node: the bytes of a stream go to its dial.
        fn carry_node(&self, stream: TcpStream, node: &Writer) -> Option<()> {
            *lock(&self.node) = Some(Arc::clone(node));
            let mut reader = ws::Reader::server(stream, frame::MAX_MESSAGE);
            loop {
                let bytes = match reader.read_message() {
                    Ok(Message::Binary(bytes)) => bytes,
                    Ok(Message::Ping(payload)) => {
                        send(node, ws::OP_PONG, &payload)?;
                        continue;
                    }
                    Ok(Message::Pong(_)) => continue,
                    _ => break,
                };
                let part = frame::decode(&bytes).ok()?;
                if part.is_window() {
                    continue;
                }
                let dial = lock(&self.dials).get(&part.stream).cloned();
                if let Some(dial) = dial
                    && !part.payload.is_empty()
                {
                    let _ = send(&dial, ws::OP_BINARY, &part.payload);
                    let read = u32::try_from(part.payload.len()).ok()?;
                    let credit = frame::window(part.stream, part.kind, read);
                    send(node, ws::OP_BINARY, &credit)?;
                }
                if part.flags & (CLOSE | RESET) != 0
                    && let Some(dial) = lock(&self.dials).remove(&part.stream)
                {
                    let end = ws::close_payload(ws::close::NORMAL);
                    let _ = send(&dial, ws::OP_CLOSE, &end);
                }
            }
            *lock(&self.node) = None;
            Some(())
        }

        /// One dial: its bytes are a stream of the tunnel of the node.
        fn carry_dial(&self, stream: TcpStream, dial: &Writer, node: &Writer) -> Option<()> {
            let id = {
                // The numbers of the streams grow in the order in which the node sees them.
                let mut node = lock(node);
                let id = self.last_stream.fetch_add(1, Ordering::SeqCst) + 1;
                lock(&self.dials).insert(id, Arc::clone(dial));
                let open = frame::encode(id, Kind::Device, OPEN, b"");
                ws::write_frame(&mut *node, ws::OP_BINARY, &open, None).ok()?;
                id
            };
            self.carried.fetch_add(1, Ordering::SeqCst);
            let mut reader = ws::Reader::server(stream, 1024 * 1024);
            loop {
                match reader.read_message() {
                    Ok(Message::Binary(bytes)) => {
                        for part in bytes.chunks(frame::MAX_PAYLOAD) {
                            let data = frame::encode(id, Kind::Device, 0, part);
                            send(node, ws::OP_BINARY, &data)?;
                        }
                    }
                    Ok(Message::Ping(payload)) => send(dial, ws::OP_PONG, &payload)?,
                    Ok(Message::Pong(_)) => {}
                    _ => break,
                }
            }
            if lock(&self.dials).remove(&id).is_some() {
                let reset = frame::encode(id, Kind::Device, RESET, b"");
                send(node, ws::OP_BINARY, &reset)?;
            }
            Some(())
        }
    }

    fn send(to: &Writer, opcode: u8, payload: &[u8]) -> Option<()> {
        ws::write_frame(&mut *lock(to), opcode, payload, None).ok()
    }

    /// The account of the iPhone, for its dial.
    struct PhoneAccount(String);

    impl DialAccount for PhoneAccount {
        fn with_dial_token(
            &self,
            call: &mut dyn FnMut(&str, &str) -> Result<(), ConnectError>,
        ) -> Result<Option<()>, ConnectError> {
            call(&self.0, TOKEN).map(Some)
        }
    }

    // ---- The node of the MacBook: the relay is the fake one, the rest is the product. ----

    struct Backend(Arc<FakeRelay>);

    impl NodeBackend for Backend {
        fn start(&self, _config: NodeConfig) -> Result<Box<dyn RunningNode>, NodeError> {
            Err(NodeError::new(
                "not_supported",
                "The node needs its device origin.",
            ))
        }

        fn start_on_tailnet(
            &self,
            config: NodeConfig,
            tailnet: Option<NodeTailnet>,
        ) -> Result<Box<dyn RunningNode>, NodeError> {
            let Some(tailnet) = tailnet else {
                return self.start(config);
            };
            self.0.set_origin(&tailnet.node_origin);
            Ok(Box::new(RelayNode(Arc::clone(&self.0))))
        }
    }

    struct RelayNode(Arc<FakeRelay>);

    /// The team of the cloud agents, which this test does not use.
    const AGENTS: &str = "t_agentteama";

    fn no_agents<T>() -> Result<T, NodeError> {
        Err(NodeError::new("not_supported", "This node has no agents."))
    }

    impl RunningNode for RelayNode {
        fn node_addr(&self) -> SocketAddr {
            self.0
                .url
                .strip_prefix("http://")
                .and_then(|addr| addr.parse().ok())
                .expect("the address of the fake relay")
        }
        fn public_addr(&self) -> Option<SocketAddr> {
            None
        }
        fn tailnet_addr(&self) -> Option<SocketAddr> {
            Some(self.node_addr())
        }
        fn local_route_addr(&self) -> Option<SocketAddr> {
            Some(self.node_addr())
        }
        fn create_team(&self, _name: &str) -> Result<NodeTeamId, NodeError> {
            Ok(NodeTeamId(AGENTS.to_owned()))
        }
        fn has_team(&self, team: &NodeTeamId) -> bool {
            team.0 == AGENTS || self.0.has_team(&team.0)
        }
        fn create_device_team(
            &self,
            name: &str,
            device_name: &str,
            public_key_b64u: &str,
        ) -> Result<(NodeTeamId, u64), NodeError> {
            let failed = || NodeError::new("relay_error", "The fake relay made no team.");
            let body = json!({
                "code": self.0.team_code(), "team": name, "owner": "owner",
                "device_name": device_name, "public_key": public_key_b64u,
            });
            let url = RelayUrl::parse(&self.0.url).map_err(|_| failed())?;
            let (_, answer) = post_json(
                &url,
                "/v1/teams",
                body.to_string().as_bytes(),
                Duration::from_secs(10),
            )
            .map_err(|_| failed())?;
            let answer: Value = serde_json::from_slice(&answer).map_err(|_| failed())?;
            let team = answer["result"]["team_id"].as_str().ok_or_else(failed)?;
            let device = answer["result"]["device_id"].as_u64().ok_or_else(failed)?;
            Ok((NodeTeamId(team.to_owned()), device))
        }
        fn check_value(&self, _value: &NodeSecret) -> Result<(), NodeError> {
            Ok(())
        }
        fn sync_items(
            &self,
            _team: &NodeTeamId,
            _items: &[CatalogItem],
        ) -> Result<SyncReport, NodeError> {
            Ok(SyncReport::default())
        }
        fn create_agent(
            &self,
            _team: &NodeTeamId,
            _agent: &NewCloudAgent,
        ) -> Result<CreatedAgent, NodeError> {
            no_agents()
        }
        fn set_agent_items(
            &self,
            _team: &NodeTeamId,
            _agent: NodeAgentId,
            _items: &[String],
        ) -> Result<(), NodeError> {
            no_agents()
        }
        fn revoke_agent(&self, _team: &NodeTeamId, _agent: NodeAgentId) -> Result<(), NodeError> {
            no_agents()
        }
        fn wait_pending(
            &self,
            _team: &NodeTeamId,
            timeout: Duration,
        ) -> Result<Vec<PendingRun>, NodeError> {
            thread::sleep(timeout.min(Duration::from_millis(100)));
            Ok(Vec::new())
        }
        fn release(
            &self,
            _team: &NodeTeamId,
            _run: NodeRunId,
            _values: Vec<NodeSecret>,
            _reason: Option<&str>,
        ) -> Result<RunState, NodeError> {
            no_agents()
        }
        fn deny(
            &self,
            _team: &NodeTeamId,
            _run: NodeRunId,
            _reason: &str,
        ) -> Result<RunState, NodeError> {
            no_agents()
        }
        fn run_state(&self, _team: &NodeTeamId, _run: NodeRunId) -> Result<RunState, NodeError> {
            no_agents()
        }
        fn recent_audit(
            &self,
            _team: &NodeTeamId,
            _run: Option<NodeRunId>,
            _limit: u32,
        ) -> Result<Vec<AuditRow>, NodeError> {
            Ok(Vec::new())
        }
        fn stop(self: Box<Self>) {}
    }

    struct NoTailscale;

    impl TailscaleCli for NoTailscale {
        fn run(&self, _args: &[&str]) -> Option<CliOutput> {
            None
        }
    }

    struct MacAccount(String);

    impl TunnelAuth for MacAccount {
        fn origin(&self) -> String {
            self.0.clone()
        }
        fn with_token(
            &self,
            call: &mut dyn FnMut(&str) -> Result<(), Failure>,
        ) -> Result<(), Failure> {
            call(TOKEN)
        }
        fn entitled(&self) -> Result<(), Failure> {
            Ok(())
        }
        fn has_account(&self) -> bool {
            true
        }
        fn device_id(&self) -> Option<String> {
            None
        }
        fn sign_out(&self) {}
    }

    /// The process of the MacBook. Nothing here writes its queue: only the tick of the host.
    fn macbook(dir: &Path) {
        let origin = apassy::connect::configured_origin();
        let relay = Arc::new(FakeRelay::start());
        // A real relay gives a team a random id. Each fake one counts from the same number, so
        // without this team the queue would get the id of the questions team of the first Mac.
        new_questions_team(&relay.url, &relay.team_code(), "Other", "Mac").expect("another team");
        register_test_remote_node(
            dir,
            NodeOptions {
                backend: Arc::new(Backend(Arc::clone(&relay))),
                keys: Arc::new(NoKeychain),
                cli: Arc::new(NoTailscale),
                data_dir: dir.join("node"),
            },
        );
        let mut setup = ConnectSetup::new(Arc::new(MacAccount(origin.clone())));
        setup.acme = None;
        setup.zone = ZONE.to_owned();
        register_test_remote_connect(dir, setup);
        let store = MemoryKeyStore::new();
        store
            .store(&std::fs::read(dir.join(ACCOUNT_KEY)).expect("the account key"))
            .expect("store");
        let mut host = Host::start(
            Arc::new(|_| {}),
            HostOptions {
                data_dir: dir.to_owned(),
                broker_socket: dir.join("broker.sock"),
                owner_socket: dir.join("owner.sock"),
                browser_socket: dir.join("browser.sock"),
                updates: false,
                question_feed: false,
                connect: ConnectAccess::Test {
                    store: Arc::new(store),
                    origin,
                },
                ..HostOptions::default()
            },
        )
        .expect("the host");
        host.remote_control();
        let shared = host.session().shared_vault();
        lock(&shared)
            .as_mut()
            .expect("the last vault")
            .unlock(PASS)
            .expect("unlock");
        let primary = lock(&shared)
            .as_ref()
            .and_then(|vault| questions_membership(vault).expect("read"))
            .expect("the questions team of the first Mac");

        let devices = Devices::default();
        let own = wait_for("settle serves the own queue", || {
            host.poll();
            devices.tick(&host);
            let slot = lock(&shared);
            own_queue(slot.as_ref().expect("vault")).expect("read")
        });
        assert_ne!(own.membership.team_id, primary.team_id);
        assert_eq!(own.membership.public_key, primary.public_key);
        assert_eq!(
            own.membership.purposes,
            BTreeSet::from([MembershipPurpose::RequestsMac])
        );
        assert_eq!(own.numbers.len(), 3, "both Macs and the iPhone");
        assert_eq!(relay.team_devices(&own.membership.team_id).len(), 3);
        let (asks, records) = {
            let slot = lock(&shared);
            let vault = slot.as_ref().expect("vault");
            assert_eq!(
                vault.questions_team().expect("read"),
                Some(primary.team_id),
                "the first Mac keeps the questions team"
            );
            let records: BTreeMap<String, String> = vault
                .requests_records(MAC_RECORDS)
                .expect("the record")
                .into_iter()
                .map(|(name, value)| (name, String::from_utf8(value.to_vec()).expect("text")))
                .collect();
            (
                questions_membership(vault)
                    .expect("read")
                    .expect("a membership"),
                records,
            )
        };
        assert_eq!(asks.team_id, own.membership.team_id);

        let client = QuestionsClient::from_membership(&asks).expect("client");
        let qid = new_qid().expect("qid");
        client
            .post_question(
                &qid,
                "member",
                now() + 300,
                &sealed(&shared_key(), b"synthetic card"),
            )
            .expect("post");
        let handoff = json!({"qid": qid, "team": asks.team_id, "records": records});
        std::fs::write(dir.join("handoff.new"), handoff.to_string()).expect("write");
        std::fs::rename(dir.join("handoff.new"), dir.join(HANDOFF)).expect("rename");

        let from = wait_for("the answer of the iPhone", || {
            host.poll();
            devices.tick(&host);
            let answers = client.answers(&qid, 0, Duration::ZERO).expect("answers");
            answers.answers.first().map(|answer| answer.device_id)
        });
        let device = lock(&shared)
            .as_ref()
            .expect("vault")
            .trusted_device_by_relay_id(&asks.team_id, from)
            .expect("read")
            .expect("a device of the queue");
        assert_eq!(device.uuid, PHONE);
        client.close();
        host.shutdown();
    }

    // ---- The first Mac, and what the sync gave the other two devices. ----

    /// A new 0600 file, in a 0700 directory as the product makes it.
    fn save_private(path: &Path, bytes: &[u8]) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path.parent().expect("a directory"))
            .expect("the private directory");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| file.write_all(bytes))
            .expect("write");
    }

    fn start_macbook(dir: &Path, origin: &str) -> JoinHandle<Output> {
        let mut command = Command::new(std::env::current_exe().expect("test program"));
        command
            .args([TEST, "--exact", "--nocapture", "--test-threads=1"])
            .env(MACBOOK_DIR, dir)
            .env("APASSY_CONNECT_URL", origin)
            // Nothing of the person who runs the tests.
            .env("HOME", dir);
        thread::spawn(move || command.output().expect("spawn the MacBook"))
    }

    fn text(output: &Output) -> String {
        format!(
            "{:?}\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// The owner allowed a MacBook once on the first Mac. With the first Mac away, the MacBook
    /// makes its own queue on its own node, and an iPhone reads and answers there through the
    /// Connect dial with the key that it has already.
    #[test]
    fn a_second_mac_serves_its_own_requests_while_the_first_one_is_away() {
        if let Some(dir) = std::env::var_os(MACBOOK_DIR) {
            macbook(&PathBuf::from(dir));
            return;
        }
        let root = TempDir::new().expect("dir");
        let dir = root.path().join("book");
        std::fs::create_dir(&dir).expect("the data directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let connect = Connect::start();

        // The first Mac added the keys of the other two to the team on its node.
        let mini = node();
        let mut shared = new_questions_team_at(
            &mac_url(&mini),
            &mini.relay.team_code(),
            "Personal",
            "Mac mini",
        )
        .expect("node team");
        let key = || DeviceKey::generate().expect("key");
        let (book_key, phone_key, answer) = (key(), key(), key());
        let first = QuestionsClient::from_membership(&shared).expect("client");
        let book_number = first
            .enroll_key("MacBook", book_key.public_key())
            .expect("the MacBook");
        let phone_name = link_device_name(IPHONE, answer.public_key()).expect("name");
        let phone_number = first
            .enroll_key(&phone_name, phone_key.public_key())
            .expect("the iPhone");
        first.close();
        shared.alt.push(
            TunnelRoute::new(&connect.origin, NODE)
                .expect("the route of the first Mac")
                .text(),
        );

        let open = |path: &Path, identity: Option<&str>, key: &DeviceKey, number: u64| {
            let mut vault = Vault::create(path, PASS).expect("create");
            vault.unlock(PASS).expect("unlock");
            if let Some(identity) = identity {
                vault
                    .adopt_replica_identity(identity)
                    .expect("the same vault");
            }
            for (uuid, name, kind, sign, answer, number) in [
                (
                    MINI,
                    "Mac mini",
                    TrustedDeviceKind::Mac,
                    shared.public_key.as_slice(),
                    None,
                    shared.device_id,
                ),
                (
                    BOOK,
                    "MacBook",
                    TrustedDeviceKind::Mac,
                    book_key.public_key(),
                    None,
                    book_number,
                ),
                (
                    PHONE,
                    IPHONE,
                    TrustedDeviceKind::Iphone,
                    phone_key.public_key(),
                    Some(answer.public_key()),
                    phone_number,
                ),
            ] {
                vault
                    .register_trusted_device(uuid, name, kind, sign, answer)
                    .expect("row");
                vault
                    .set_trusted_device_relay_id(uuid, &shared.team_id, number)
                    .expect("number");
            }
            vault.set_questions_team(&shared.team_id).expect("team");
            vault
                .add_relay_membership(&RelayMembership {
                    team_id: shared.team_id.clone(),
                    relay_url: shared.relay_url.clone(),
                    device_id: number,
                    public_key: key.public_key().to_vec(),
                    key_pkcs8: key.pkcs8().expect("key").clone(),
                    purposes: BTreeSet::from([MembershipPurpose::Questions]),
                    created_at: shared.created_at,
                    pin: shared.pin.clone(),
                    alt: shared.alt.clone(),
                })
                .expect("membership");
            vault
        };
        let book_path = dir.join("Personal.apassy");
        let mut book_vault = open(&book_path, None, &book_key, book_number);
        let identity = book_vault.sync_identity().expect("identity").vault_id;
        let mut phone_vault = open(
            &root.path().join("phone.db"),
            Some(&identity),
            &phone_key,
            phone_number,
        );

        // The account of the MacBook, and the link that the first Mac wrote when the owner
        // allowed exactly this account key.
        let store = MemoryKeyStore::new();
        let book_signer = AccountSigner::open_or_create(&store).expect("the account key");
        let mini_signer = AccountSigner::with_key(key());
        let mut state = AccountState::for_root(
            &connect.origin,
            "acc_k7m2q4x3ca",
            "dev_k7m2q4x3ca",
            "MacBook",
            &book_signer.public_key_b64u(),
            now(),
        );
        state.known.push(mini_signer.public_key_b64u());
        save_private(
            &account_file(&dir),
            &serde_json::to_vec(&state).expect("the account"),
        );
        let account_key = store.read().expect("read").expect("the account key");
        save_private(&dir.join(ACCOUNT_KEY), &account_key);
        let account = Account::from(&state);
        assert!(
            !serves_own_queue(&book_vault, &account, &book_signer).expect("read"),
            "not before the owner allowed it on the first Mac"
        );
        link_device(
            &mut book_vault,
            &account,
            &mini_signer,
            BOOK,
            book_signer.public_key(),
            now(),
        )
        .expect("link");
        drop(book_vault);
        let mut registry = Registry::new();
        let id = registry.add("Personal", &book_path, now()).expect("add");
        registry.mark_opened(&id, now()).expect("opened");
        registry.save(&dir).expect("the vault list");

        // The first Mac goes away before the MacBook starts: no address and no tunnel of it
        // answers.
        drop(mini);
        let away = Transport::new(Arc::new(PhoneAccount(connect.origin.clone())), true);
        let member = questions_membership(&phone_vault)
            .expect("read")
            .expect("the membership of the iPhone");
        let first = QuestionsClient::from_member(away.member(&member).expect("member"));
        assert!(first.list(0, Duration::ZERO).is_err(), "the first Mac");

        let book = start_macbook(&dir, &connect.origin);
        // Longer than the MacBook waits itself, so that its own failure shows.
        let handoff = wait_up_to(WAIT * 2, "the queue of the MacBook", || {
            // Its process ends only after the answer of the iPhone.
            let ended = book.is_finished();
            let handoff = std::fs::read(dir.join(HANDOFF)).ok();
            (handoff.is_some() || ended).then_some(handoff)
        });
        let Some(handoff) = handoff else {
            panic!("{}", text(&book.join().expect("the MacBook")));
        };
        let handoff: Value = serde_json::from_slice(&handoff).expect("the handoff");
        let (qid, team) = (
            handoff["qid"].as_str().expect("qid"),
            handoff["team"].as_str().expect("team"),
        );
        for (name, value) in handoff["records"].as_object().expect("records") {
            phone_vault
                .write_requests_record(
                    &format!("{MAC_RECORDS}{name}"),
                    value.as_str().expect("a record").as_bytes(),
                )
                .expect("carry");
        }

        let queues = mac_queues(&phone_vault, &account, now()).expect("queues");
        assert_eq!(queues.len(), 1);
        let queue = &queues[0];
        assert_eq!(queue.mac.uuid, BOOK);
        assert_eq!(queue.membership.team_id, team);
        assert_ne!(queue.membership.team_id, shared.team_id);
        assert_eq!(queue.membership.public_key, phone_key.public_key());
        assert_eq!(
            queue.membership.alt,
            [TunnelRoute::new(&connect.origin, BOOK_NODE)
                .expect("route")
                .text()],
            "the dial is the only way that the record names beside the origin"
        );
        wait_for("the tunnel of the MacBook", || {
            lock(&connect.routes.node).is_some().then_some(())
        });
        let transport = Transport::new(Arc::new(PhoneAccount(connect.origin.clone())), true);
        let phone =
            QuestionsClient::from_member(transport.member(&queue.membership).expect("member"));
        let listed = phone
            .list(0, Duration::ZERO)
            .expect("list through the dial");
        let question = listed
            .questions
            .iter()
            .find(|question| question.qid == qid)
            .expect("the question of the MacBook");
        assert_eq!(
            queue.mac.relay_devices.get(team),
            Some(&question.from_device_id)
        );
        phone
            .post_answer(qid, &sealed(&shared_key(), b"synthetic answer"))
            .expect("answer through the dial");
        assert!(transport.dials() > 0, "a dial reached Connect");
        assert!(transport.dial_route(), "the node answered through it");
        assert_eq!(transport.dial_state(), DialState::Connected);
        assert!(connect.routes.carried.load(Ordering::SeqCst) > 0);

        let output = book.join().expect("the MacBook");
        assert!(output.status.success(), "{}", text(&output));
        // A wrong test name runs nothing and succeeds.
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed"),
            "{}",
            text(&output)
        );

        // Off for the iPhone ends the queue for it, as it ends the questions team.
        phone_vault.set_requests_on(PHONE, false).expect("off");
        assert!(
            mac_queues(&phone_vault, &account, now())
                .expect("queues")
                .is_empty()
        );
    }
}
