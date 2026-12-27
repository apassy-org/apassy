//! Tests of the tailnet route of the node service (plan S2–S3, unit N4) with the fake
//! node of `tests.rs`, the real TLS front on the loopback (the test hook of
//! `Node::with_test_tailnet`), and a fake Tailscale command line. All values are
//! synthetic.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::funnel::tests::{FakeCli, serve_443_only};
use super::master_key::tests::FakeKeys;
use super::tests::{FakeBackend, FakeState, PASS, registering_setup, synthetic_vault};
use super::{MoveState, Node, NodeOptions, PublicRoute, tailnet};
use crate::broker::SharedVault;
use crate::broker::approvals::ApprovalQueue;
use crate::broker::decide::BrokerContext;
use crate::broker::http::TlsClient;
use crate::broker::prompts::PromptStore;
use crate::relay::membership::questions_membership;
use crate::sync::{DeviceKey, RelayUrl};
use crate::vault::{MembershipPurpose, RelayMembership, TrustedDeviceKind, Vault};

struct Fixture {
    _dir: tempfile::TempDir,
    vault: SharedVault,
    backend: FakeBackend,
    cli: Arc<FakeCli>,
    node: Arc<Node>,
    broker: BrokerContext,
    port: u16,
}

fn free_port() -> u16 {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    probe.local_addr().unwrap().port()
}

/// An unlocked vault with the tailnet route on (the public route off) on a free port.
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, _) = synthetic_vault(&dir);
    let port = free_port();
    vault.set_cloud_tailnet_on(true).unwrap();
    vault.set_cloud_tailnet_port(Some(port)).unwrap();
    let vault: SharedVault = Arc::new(Mutex::new(Some(vault)));
    let backend = FakeBackend::default();
    let cli = Arc::new(FakeCli::connected(serve_443_only()));
    let node = Arc::new(
        Node::new(NodeOptions {
            backend: Arc::new(backend.clone()),
            keys: Arc::new(FakeKeys::empty()),
            cli: cli.clone(),
            data_dir: dir.path().join("node"),
        })
        .with_test_tailnet(),
    );
    let broker = BrokerContext {
        vault: Arc::clone(&vault),
        tls: TlsClient::platform().unwrap(),
        approvals: Arc::new(ApprovalQueue::new()),
        approval_timeout: Duration::from_secs(20),
        run_timeout: Duration::from_secs(20),
        bouncer: None,
        model_gate: None,
        prompts: Arc::new(PromptStore::new(Vec::new())),
        program_dir: std::path::PathBuf::new(),
    };
    Fixture {
        _dir: dir,
        vault,
        backend,
        cli,
        node,
        broker,
        port,
    }
}

impl Fixture {
    fn with_vault<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> T {
        f(self.vault.lock().unwrap().as_mut().unwrap())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.backend.state.lock().unwrap()
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn start(&self) {
        self.node.start(&self.vault, self.broker.clone()).unwrap();
    }

    fn tailscale(&self, on: bool) {
        self.node
            .test_tailnet_off
            .store(!on, std::sync::atomic::Ordering::SeqCst);
    }

    fn devices_wanted(&self) -> bool {
        self.with_vault(|vault| self.node.devices_wanted(vault))
    }

    /// An iPhone in the team of `team`: its trusted device row.
    fn add_phone(&self, team: &RelayMembership) -> String {
        let phone = DeviceKey::generate().unwrap();
        let answer = DeviceKey::generate().unwrap();
        let uuid = crate::relay::membership::new_device_uuid().unwrap();
        self.with_vault(|vault| {
            vault
                .register_trusted_device(
                    &uuid,
                    "Synthetic iPhone",
                    TrustedDeviceKind::Iphone,
                    phone.public_key(),
                    Some(answer.public_key()),
                )
                .unwrap();
            vault
                .set_trusted_device_relay_id(&uuid, &team.team_id, 2)
                .unwrap();
        });
        uuid
    }

    /// The running node serves devices through Connect, and nothing public.
    fn assert_devices_only(&self) {
        let running = super::lock(&self.node.running);
        let running = running.as_ref().expect("the node runs");
        assert!(running.tunnel.is_some() && !running.connect_agents);
        assert_eq!(running.connect_origin, None);
        assert!(running.connect_targets.device.is_some());
        assert_eq!(running.connect_targets.public, None);
    }
}

/// The tunnel serves the paired devices of this node while remote access of agents is
/// off: for another device in the team, for a pairing in progress, and never without a
/// Connect account or for an empty team.
#[test]
fn the_tunnel_runs_for_a_paired_device_or_a_pairing_only() {
    let fx = fixture();
    fx.start();
    let team = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert!(!fx.devices_wanted(), "no account");
    fx.node.set_connect(Some(registering_setup()));
    assert!(!fx.devices_wanted(), "an empty team");
    fx.node.stop();
    fx.start();
    assert!(fx.node.connect_status().tunnel.is_none());

    // A pairing opens it, also a second one, and the last end closes it.
    let epoch = fx.with_vault(|vault| vault.epoch());
    let first = fx.node.hold_pairing(epoch);
    let second = fx.node.hold_pairing(epoch);
    drop(first);
    assert!(fx.devices_wanted());
    drop(second);
    assert!(!fx.devices_wanted());
    // A hold of another vault session is none.
    let other = fx.node.hold_pairing([7; 32]);
    assert!(!fx.devices_wanted());
    drop(other);

    // An iPhone in the team keeps it, with the route of the agents off.
    let uuid = fx.add_phone(&team);
    assert!(fx.devices_wanted());
    fx.node.stop();
    fx.start();
    fx.assert_devices_only();
    let status = fx.node.connect_status();
    assert!(status.devices && !status.on);
    assert_eq!(fx.state().public_listen, None);
    assert_eq!(fx.node.status(&fx.vault).url, None);
    #[cfg(feature = "host")]
    assert_eq!(fx.node.remote_mcp_url(), None);
    fx.node.stop();

    // The same beside Funnel: agents reach the node through Funnel only.
    fx.with_vault(|vault| vault.set_cloud_route_on(true).unwrap());
    fx.start();
    fx.assert_devices_only();
    assert!(fx.state().public_listen.is_some());
    assert!(fx.state().public_origins.is_empty());
    assert!(fx.state().public_url.starts_with("https://mac.example"));
    fx.node.stop();
    fx.with_vault(|vault| vault.set_cloud_route_on(false).unwrap());

    // The iPhone was removed: the node runs until it revoked the iPhone.
    fx.with_vault(|vault| vault.remove_trusted_device_and_rotate(&uuid).unwrap());
    assert!(fx.devices_wanted());
    fx.with_vault(|vault| {
        vault
            .confirm_relay_revocation(&uuid, &team.team_id, 2)
            .unwrap()
    });
    assert!(!fx.devices_wanted());
    // Locked: nothing.
    fx.add_phone(&team);
    fx.with_vault(|vault| vault.lock().unwrap());
    assert!(!fx.devices_wanted());
}

/// The origin of a team is the identity of its devices: it stays while Tailscale goes and
/// comes back, and the node takes the Tailscale route by itself when it is back.
#[test]
fn a_team_keeps_its_origin_while_tailscale_goes_and_comes_back() {
    let fx = fixture();
    fx.node.set_connect(Some(registering_setup()));
    fx.start();
    let origin = fx.origin();
    let team = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    fx.add_phone(&team);
    fx.node.stop();

    fx.tailscale(false);
    fx.start();
    assert!(!fx.node.tailnet_running());
    assert_eq!(fx.node.pairing_origin().as_deref(), Some(origin.as_str()));
    fx.assert_devices_only();
    assert!(!fx.node.maintain(), "Tailscale is still off");
    assert!(fx.node.is_running());
    let same = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!((same.team_id, same.pin), (team.team_id, team.pin.clone()));

    fx.tailscale(true);
    let epoch = fx.with_vault(|vault| vault.epoch());
    let hold = fx.node.hold_pairing(epoch);
    assert!(!fx.node.maintain(), "not during a pairing");
    drop(hold);
    assert!(fx.node.maintain(), "the node starts again with Tailscale");
    fx.start();
    assert!(fx.node.tailnet_running());
    assert_eq!(fx.node.node_origin().as_deref(), Some(origin.as_str()));
    assert_eq!(fx.node.status(&fx.vault).tailnet.pin, team.pin);
    assert!(fx.node.connect_status().devices);
    fx.node.stop();

    // A pairing code takes Tailscale at once.
    #[cfg(feature = "host")]
    {
        fx.tailscale(false);
        fx.start();
        fx.node.take_tailnet();
        assert!(fx.node.is_running(), "Tailscale is still off");
        fx.tailscale(true);
        fx.node.take_tailnet();
        assert!(!fx.node.is_running());
        fx.start();
        fx.node.take_tailnet();
        assert!(fx.node.tailnet_running(), "the node has the route");
        fx.node.stop();
    }

    // Without a Connect account a missing Tailscale still fails the start.
    fx.node.set_connect(None);
    fx.tailscale(false);
    let failure = fx.node.start(&fx.vault, fx.broker.clone()).unwrap_err();
    assert_eq!(failure.code, "no_tailscale");
}

/// A Mac without Tailscale pairs through Connect: the origin is the public name with the
/// node port, the vault keeps it, and it stays when Tailscale comes.
#[test]
fn a_team_made_through_connect_alone_keeps_its_origin_with_tailscale() {
    let fx = fixture();
    fx.node.set_connect(Some(registering_setup()));
    fx.tailscale(false);
    let failure = fx.node.start(&fx.vault, fx.broker.clone()).unwrap_err();
    assert_eq!(failure.code, "no_tailscale", "nothing needs Connect yet");
    let epoch = fx.with_vault(|vault| vault.epoch());
    let hold = fx.node.hold_pairing(epoch);
    fx.start();
    let origin = format!("https://aaaaaaaaaa.node.example.test:{}", fx.port);
    assert_eq!(fx.node.pairing_origin().as_deref(), Some(origin.as_str()));
    assert_eq!(
        fx.with_vault(|vault| vault.cloud_node_setting().unwrap().node_origin),
        Some(origin.clone())
    );
    let team = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(team.relay_url, origin);
    fx.add_phone(&team);
    drop(hold);
    fx.tailscale(true);
    assert!(fx.node.maintain());
    fx.start();
    assert_eq!(fx.node.node_origin().as_deref(), Some(origin.as_str()));
    let status = fx.node.status(&fx.vault);
    assert_eq!(status.tailnet.questions_team, Some(team.team_id));
    assert!(
        status
            .warnings
            .iter()
            .all(|warning| !warning.contains("Tailscale address")),
        "a name is no address that changed: {:?}",
        status.warnings
    );
    fx.node.stop();
}

/// A team belongs to this node when it has the pin of its certificate, also when an
/// earlier build kept another origin in the vault; its origin is never overwritten.
#[test]
fn a_team_with_the_pin_of_this_node_is_its_own_and_keeps_the_origin() {
    let fx = fixture();
    fx.start();
    let origin = fx.origin();
    let team = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    fx.node.stop();
    let other = free_port();
    fx.with_vault(|vault| {
        vault
            .set_cloud_node_origin(Some(&format!("https://127.0.0.1:{other}")))
            .unwrap();
        vault.set_cloud_tailnet_port(Some(other)).unwrap();
    });
    let own = |fx: &Fixture| {
        fx.with_vault(|vault| fx.node.own_questions_team(vault))
            .map(|team| team.team_id)
    };
    assert_eq!(own(&fx), Some(team.team_id.clone()));
    fx.start();
    assert_eq!(fx.node.node_origin().as_deref(), Some(origin.as_str()));
    let status = fx.node.status(&fx.vault);
    assert_eq!(
        status.tailnet.bound,
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, other))]
    );
    assert_eq!(
        fx.with_vault(|vault| vault.cloud_node_setting().unwrap().node_origin),
        Some(origin)
    );
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.contains("If an iPhone cannot connect, pair it again.")),
        "{:?}",
        status.warnings
    );
    let again = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(again.team_id, team.team_id);
    fx.node.stop();

    // A team of another node is not this Mac's.
    fx.with_vault(|vault| {
        vault
            .set_membership_trust(
                &team.team_id,
                Some(&crate::net::pin::Pin::of_certificate(b"another node").text()),
                &[],
            )
            .unwrap();
        vault
            .set_cloud_node_origin(Some("https://100.64.0.9:8444"))
            .unwrap();
    });
    assert_eq!(own(&fx), None);
}

/// The node lost its directory: a new team takes the place of the one in the vault in one
/// step, and the vault never names a team that this Mac is not in.
#[test]
fn a_node_that_lost_its_team_makes_a_new_one_without_a_conflict() {
    let fx = fixture();
    fx.start();
    let first = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    fx.state().teams.retain(|team| *team != first.team_id);
    let second = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_ne!(second.team_id, first.team_id);
    fx.with_vault(|vault| {
        let kept = questions_membership(vault).unwrap().unwrap();
        assert_eq!(kept.team_id, second.team_id);
        assert_eq!(
            vault.questions_team().unwrap(),
            Some(second.team_id.clone())
        );
        assert!(vault.relay_membership(&first.team_id).unwrap().is_none());
    });
    fx.node.stop();
}

/// The agents' side of the tunnel opens for the owner's choice only, beside the devices.
#[test]
fn the_agents_route_adds_the_public_side_to_the_tunnel() {
    let fx = fixture();
    fx.node.set_connect(Some(registering_setup()));
    fx.node.save_public_route(PublicRoute::Connect).unwrap();
    fx.with_vault(|vault| vault.set_cloud_route_on(true).unwrap());
    fx.start();
    {
        let running = super::lock(&fx.node.running);
        let running = running.as_ref().unwrap();
        assert!(running.connect_agents);
        assert!(running.connect_targets.public.is_some());
        assert_eq!(
            running.connect_origin.as_deref(),
            Some("https://aaaaaaaaaa.node.example.test")
        );
    }
    assert!(!fx.node.maintain());
    fx.node.stop();
}

fn local_route(origin: &str) -> Option<SocketAddr> {
    crate::sync::relay_http::local_route_for_test(&RelayUrl::parse(origin).unwrap())
}

#[test]
fn the_tailnet_route_starts_without_funnel_and_a_lock_stops_the_front_before_the_relay() {
    let fx = fixture();
    // No cloud agent: the tailnet route alone wants the node.
    let epoch = fx.with_vault(|vault| vault.epoch());
    assert_eq!(fx.with_vault(|vault| Node::wanted(vault)), Some(epoch));
    fx.start();
    assert!(fx.node.is_running() && fx.node.tailnet_running());
    let origin = fx.origin();
    assert_eq!(fx.node.node_origin().as_deref(), Some(origin.as_str()));
    {
        let state = fx.state();
        let tailnet = state.tailnet.as_ref().expect("the tailnet route");
        assert_eq!(tailnet.node_origin, origin);
        assert!(!tailnet.tailnet_agents);
        assert_eq!(
            tailnet.push_gateway.as_deref(),
            Some(tailnet::DEFAULT_PUSH_GATEWAY)
        );
        // No public listener, and the node origin is the only origin.
        assert_eq!(state.public_listen, None);
        assert_eq!(state.public_url, origin);
    }
    // No Funnel command ran.
    assert!(
        fx.cli.calls().iter().all(|call| !call.contains("funnel")),
        "{:?}",
        fx.cli.calls()
    );
    let status = fx.node.status(&fx.vault);
    assert_eq!(status.url, None, "no MCP URL without the public route");
    let route = status.tailnet;
    assert!(route.on && route.running);
    assert_eq!(route.origin.as_deref(), Some(origin.as_str()));
    assert_eq!(
        route.bound,
        vec![SocketAddr::from((Ipv4Addr::LOCALHOST, fx.port))]
    );
    assert!(!route.serve_fallback);
    let pin = route.pin.clone().expect("a pin");
    assert_eq!(pin.len(), 43);
    assert_eq!(route.pin_words.as_deref().unwrap().split(' ').count(), 6);
    assert_eq!(route.questions_team, None);
    assert_eq!(
        fx.with_vault(|vault| vault.cloud_node_setting().unwrap().node_origin),
        Some(origin.clone())
    );
    // The Mac's own clients go to the relay's tailnet listener, plain.
    let target = fx
        .state()
        .tailnet_listener
        .as_ref()
        .unwrap()
        .local_addr()
        .unwrap();
    assert_eq!(local_route(&origin), Some(target));

    // A lock: the front stops first, then the relay, then the local route goes.
    fx.state().watch_at_stop = Some((route.bound[0], origin.clone()));
    fx.with_vault(|vault| vault.lock().unwrap());
    fx.node.stop();
    assert!(!fx.node.is_running());
    assert_eq!(
        fx.state().seen_at_stop,
        Some((false, true)),
        "at the relay's stop the front was closed and the local route still set"
    );
    assert_eq!(local_route(&origin), None);
    assert!(std::net::TcpStream::connect(route.bound[0]).is_err());
    assert_eq!(fx.with_vault(|vault| Node::wanted(vault)), None);

    // An unlock starts it again with the same certificate.
    fx.with_vault(|vault| vault.unlock(PASS).unwrap());
    fx.start();
    let again = fx.node.status(&fx.vault).tailnet;
    assert_eq!(again.pin.as_deref(), Some(pin.as_str()));
    fx.node.set_tailnet(&fx.vault, false).unwrap();
    assert!(!fx.node.is_running());
    assert_eq!(local_route(&origin), None);
    assert_eq!(fx.with_vault(|vault| Node::wanted(vault)), None);
}

#[test]
fn the_questions_team_is_made_once_and_reused_after_a_restart() {
    let fx = fixture();
    fx.start();
    let origin = fx.origin();
    let pin = fx.node.status(&fx.vault).tailnet.pin.unwrap();
    let first = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(first.relay_url, origin);
    assert_eq!(first.pin.as_deref(), Some(pin.as_str()));
    assert!(first.alt.is_empty(), "the loopback stand-in has none");
    assert_eq!(
        first.purposes,
        BTreeSet::from([MembershipPurpose::Questions])
    );
    let kept = fx.with_vault(|vault| questions_membership(vault).unwrap().unwrap());
    assert_eq!(kept.team_id, first.team_id);
    assert_eq!(kept.pin.as_deref(), Some(pin.as_str()));
    assert_eq!(
        fx.with_vault(|vault| vault.questions_team().unwrap()),
        Some(first.team_id.clone())
    );
    // This Mac is a trusted device of the team.
    let mac = fx.with_vault(|vault| {
        crate::relay::membership::this_device(vault, &kept)
            .unwrap()
            .unwrap()
    });
    assert_eq!(mac.kind, TrustedDeviceKind::Mac);
    // A second call keeps the team.
    let second = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(second.team_id, first.team_id);
    assert_eq!(fx.state().device_teams.len(), 1);

    // A restart: the same origin, pin, and team.
    fx.node.stop();
    fx.start();
    let status = fx.node.status(&fx.vault).tailnet;
    assert_eq!(status.pin.as_deref(), Some(pin.as_str()));
    assert_eq!(
        status.questions_team.as_deref(),
        Some(first.team_id.as_str())
    );
    assert_eq!(status.devices.len(), 1);
    assert!(status.devices[0].this_mac);
    let third = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(third.team_id, first.team_id);
    assert_eq!(fx.state().device_teams.len(), 1);
    fx.node.stop();
}

#[test]
fn after_a_certificate_replacement_the_team_and_its_links_take_the_new_pin() {
    let fx = fixture();
    fx.start();
    let old_pin = fx.node.status(&fx.vault).tailnet.pin.unwrap();
    let first = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(first.pin.as_deref(), Some(old_pin.as_str()));
    fx.node.stop();
    // The certificate is lost while the relay directory and the team stay: the next
    // start makes a new one, and the pin changes.
    let front = fx._dir.path().join("node").join(tailnet::FRONT_DIR);
    std::fs::remove_file(front.join(crate::net::certificate::CERT_FILE)).unwrap();
    fx.start();
    let new_pin = fx.node.status(&fx.vault).tailnet.pin.unwrap();
    assert_ne!(new_pin, old_pin);
    // The same team, with the pin that the front serves now, in the vault too.
    let again = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert_eq!(again.team_id, first.team_id);
    assert_eq!(again.pin.as_deref(), Some(new_pin.as_str()));
    let kept = fx.with_vault(|vault| questions_membership(vault).unwrap().unwrap());
    assert_eq!(kept.pin.as_deref(), Some(new_pin.as_str()));
    // A pairing link is built from that membership (`Node::pairing_client`): it
    // carries the new pin.
    let url = crate::sync::membership_relay_url(&kept).unwrap();
    assert_eq!(url.pin().map(|pin| pin.text()), Some(new_pin));
    fx.node.stop();
}

#[test]
fn revoke_removes_the_device_on_the_node_and_its_row_and_refuses_this_mac() {
    let fx = fixture();
    fx.start();
    let team = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    // An iPhone of the team: a device on the node and its trusted device row.
    let phone = DeviceKey::generate().unwrap();
    let answer = DeviceKey::generate().unwrap();
    fx.state()
        .device_teams
        .get_mut(&team.team_id)
        .unwrap()
        .push(crate::node::backend::NodeDevice {
            id: 2,
            name: "Synthetic iPhone".to_owned(),
            member_id: 1,
            member_name: "owner".to_owned(),
            role: "owner".to_owned(),
            key_holder: false,
            created_at: 1,
            last_seen_at: Some(2),
            push: true,
        });
    let uuid = crate::relay::membership::new_device_uuid().unwrap();
    fx.with_vault(|vault| {
        vault
            .register_trusted_device(
                &uuid,
                "Synthetic iPhone",
                TrustedDeviceKind::Iphone,
                phone.public_key(),
                Some(answer.public_key()),
            )
            .unwrap();
        vault
            .set_trusted_device_relay_id(&uuid, &team.team_id, 2)
            .unwrap();
    });
    let before = fx.with_vault(|vault| vault.ensure_question_key().unwrap().key_id());
    // A request with an absent or mismatched mapping must not claim success.
    assert_eq!(
        fx.node.revoke_device(&fx.vault, 3, &uuid).unwrap_err().code,
        "not_found"
    );
    assert_eq!(
        fx.node
            .revoke_device(&fx.vault, 2, "missing-uuid")
            .unwrap_err()
            .code,
        "not_found"
    );
    assert!(fx.state().revoked_devices.is_empty());
    assert!(
        fx.with_vault(|vault| vault.trusted_device(&uuid).unwrap())
            .is_some()
    );
    assert_eq!(
        fx.with_vault(|vault| vault.question_key().unwrap().unwrap().key_id()),
        before
    );
    // A lock/unlock during the relay call changes the epoch. Completion must fail
    // visibly and leave the new session untouched.
    let epoch = fx.with_vault(|vault| vault.epoch());
    fx.with_vault(|vault| {
        vault.lock().unwrap();
        vault.unlock(PASS).unwrap();
    });
    assert_eq!(
        Node::finish_device_revoke(&fx.vault, epoch, &uuid)
            .unwrap_err()
            .code,
        "vault_locked"
    );
    assert!(
        fx.with_vault(|vault| vault.trusted_device(&uuid).unwrap())
            .is_some()
    );
    assert_eq!(
        fx.with_vault(|vault| vault.question_key().unwrap().unwrap().key_id()),
        before
    );
    // Restart the route for the new vault epoch before the normal revoke.
    fx.node.stop();
    fx.start();
    let status = fx.node.status(&fx.vault).tailnet;
    let shown = status.devices.iter().find(|device| device.id == 2).unwrap();
    assert_eq!(shown.kind, Some(TrustedDeviceKind::Iphone));
    assert!(shown.push && !shown.this_mac);

    let own = fx
        .node
        .revoke_device(&fx.vault, team.device_id, &uuid)
        .unwrap_err();
    assert_eq!(own.code, "conflict");
    fx.node.revoke_device(&fx.vault, 2, &uuid).unwrap();
    assert_ne!(
        fx.with_vault(|vault| vault.question_key().unwrap().unwrap().key_id()),
        before
    );
    assert_eq!(fx.state().revoked_devices, vec![(team.team_id.clone(), 2)]);
    assert!(
        fx.with_vault(|vault| vault.trusted_device_by_relay_id(&team.team_id, 2).unwrap())
            .is_none()
    );
    fx.node.stop();
}

#[test]
fn the_tailnet_off_refuses_the_team_and_the_move() {
    let fx = fixture();
    fx.with_vault(|vault| vault.set_cloud_tailnet_on(false).unwrap());
    assert_eq!(fx.with_vault(|vault| Node::wanted(vault)), None);
    assert_eq!(
        fx.node
            .ensure_questions_team(&fx.vault, "Synthetic Mac")
            .unwrap_err()
            .code,
        "tailnet_off"
    );
    assert_eq!(
        fx.node
            .move_approvals(&fx.vault, "Synthetic Mac")
            .unwrap_err()
            .code,
        "tailnet_off"
    );
    assert_eq!(fx.node.move_state(), MoveState::Idle);
    // The default port and gateway.
    let status = fx.node.status(&fx.vault).tailnet;
    assert!(!status.on && !status.running);
    assert_eq!(status.port, fx.port);
    assert_eq!(status.push_gateway, tailnet::DEFAULT_PUSH_GATEWAY);
    assert!(fx.node.set_tailnet_port(&fx.vault, Some(8443)).is_err());
    fx.node.set_tailnet_port(&fx.vault, None).unwrap();
    assert_eq!(fx.node.status(&fx.vault).tailnet.port, 8444);
}

/// A pairing in progress takes the tailnet route without the setting. The setting goes off
/// with the last device of the team, and never under a pairing or before the revocation.
#[cfg(feature = "host")]
#[test]
fn the_tailnet_route_lives_as_long_as_a_device_or_a_pairing() {
    let fx = fixture();
    let on = |fx: &Fixture| fx.with_vault(|vault| vault.cloud_node_setting().unwrap().tailnet_on);
    let release = |fx: &Fixture| fx.with_vault(|vault| fx.node.release_tailnet(vault));
    release(&fx);
    assert!(on(&fx), "without a team it is the choice of the owner");
    fx.with_vault(|vault| vault.set_cloud_tailnet_on(false).unwrap());
    let epoch = fx.with_vault(|vault| vault.epoch());
    let hold = fx.node.hold_pairing(epoch);
    assert_eq!(
        fx.with_vault(|vault| fx.node.wanted_here(vault)),
        Some(epoch)
    );
    fx.start();
    assert!(fx.node.tailnet_running());
    let team = fx
        .node
        .ensure_questions_team(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert!(!on(&fx));
    fx.with_vault(|vault| vault.set_cloud_tailnet_on(true).unwrap());
    release(&fx);
    assert!(on(&fx), "a pairing is in progress");
    let uuid = fx.add_phone(&team);
    drop(hold);
    release(&fx);
    assert!(on(&fx), "an iPhone uses it");
    fx.with_vault(|vault| vault.remove_trusted_device_and_rotate(&uuid).unwrap());
    release(&fx);
    assert!(on(&fx), "the node must still revoke the iPhone");
    fx.with_vault(|vault| {
        vault
            .confirm_relay_revocation(&uuid, &team.team_id, 2)
            .unwrap()
    });
    release(&fx);
    assert!(!on(&fx));
    assert!(!fx.with_vault(|vault| fx.node.tailnet_wanted(vault)));
    fx.node.stop();
}

/// "Move approvals to this Mac": a vault whose questions go through a hosted
/// notifications-only team (the in-process fake relay) moves them to a team on the node;
/// the hosted membership goes and the hosted relay gets the `DELETE`.
#[cfg(feature = "desktop")]
#[test]
fn move_approvals_ends_with_no_hosted_membership_and_a_delete_on_the_hosted_relay() {
    use crate::desktop::fake_relay::FakeRelay;
    use crate::relay::membership::{adopt_questions_team, new_questions_team};

    let fx = fixture();
    let hosted_relay = FakeRelay::start();
    let hosted = new_questions_team(
        &hosted_relay.url,
        &hosted_relay.team_code(),
        "Synthetic vault",
        "Synthetic Mac",
    )
    .unwrap();
    let hosted_team = hosted.team_id.clone();
    fx.with_vault(|vault| adopt_questions_team(vault, &hosted, "Synthetic Mac").unwrap());
    fx.start();
    let status = fx.node.status(&fx.vault).tailnet;
    assert_eq!(
        status.questions_elsewhere.as_deref(),
        Some(hosted_relay.url.as_str())
    );
    // A node team cannot be made beside the hosted one: the move does it.
    assert_eq!(
        fx.node
            .ensure_questions_team(&fx.vault, "Synthetic Mac")
            .unwrap_err()
            .code,
        "conflict"
    );
    let start = fx.node.move_approvals(&fx.vault, "Synthetic Mac").unwrap();
    assert_eq!(start.hosted_team, hosted_team);
    assert_eq!(
        fx.node.move_state(),
        MoveState::Pairing {
            team_id: start.team_id.clone(),
            hosted_team: hosted_team.clone(),
        }
    );
    // Until the end the questions still go through the hosted team.
    assert_eq!(
        fx.with_vault(|vault| questions_membership(vault).unwrap().unwrap().team_id),
        hosted_team
    );
    let done = fx.node.finish_move(&fx.vault, "Synthetic Mac").unwrap();
    assert_eq!(done.team_id, start.team_id);
    assert_eq!(fx.node.move_state(), MoveState::Idle);
    let now = fx.with_vault(|vault| questions_membership(vault).unwrap().unwrap());
    assert_eq!(now.team_id, start.team_id);
    assert_eq!(now.relay_url, fx.origin());
    assert!(now.pin.is_some());
    assert!(
        fx.with_vault(|vault| vault.relay_membership(&hosted_team).unwrap())
            .is_none(),
        "no hosted membership is left"
    );
    assert_eq!(
        fx.with_vault(|vault| vault.questions_team().unwrap()),
        Some(start.team_id.clone())
    );
    assert!(
        hosted_relay
            .log()
            .iter()
            .any(|line| line.starts_with("DELETE /v1/devices/")),
        "{:?}",
        hosted_relay.log()
    );
    let status = fx.node.status(&fx.vault).tailnet;
    assert_eq!(status.questions_elsewhere, None);
    assert_eq!(
        status.questions_team.as_deref(),
        Some(start.team_id.as_str())
    );
    // A second end has nothing to do.
    assert_eq!(
        fx.node
            .finish_move(&fx.vault, "Synthetic Mac")
            .unwrap_err()
            .code,
        "not_found"
    );
    fx.node.stop();
}

/// The move of a team that only this Mac is in: a device that joined the hosted team
/// meanwhile keeps its place there.
#[cfg(feature = "desktop")]
#[test]
fn a_move_of_this_mac_alone_removes_no_other_device_from_the_hosted_relay() {
    use crate::desktop::fake_relay::FakeRelay;
    use crate::relay::membership::{adopt_questions_team, new_questions_team};

    let fx = fixture();
    let relay = FakeRelay::start();
    let hosted = new_questions_team(
        &relay.url,
        &relay.team_code(),
        "Synthetic vault",
        "Synthetic Mac",
    )
    .unwrap();
    fx.with_vault(|vault| adopt_questions_team(vault, &hosted, "Synthetic Mac").unwrap());
    let phone = DeviceKey::generate().unwrap();
    let other = relay.add_store_device(&hosted.team_id, "Synthetic iPhone", phone.public_key());
    fx.start();
    fx.node.move_approvals(&fx.vault, "Synthetic Mac").unwrap();
    fx.node
        .finish_move_alone(&fx.vault, "Synthetic Mac")
        .unwrap();
    assert!(
        relay
            .team_devices(&hosted.team_id)
            .iter()
            .any(|(id, _)| *id == other)
    );
    let kept = |id: u64| format!("DELETE /v1/devices/{id}");
    let log = relay.log();
    assert!(
        log.iter()
            .any(|line| line.starts_with(&kept(hosted.device_id))),
        "{log:?}"
    );
    assert!(
        !log.iter().any(|line| line.starts_with(&kept(other))),
        "{log:?}"
    );
    fx.node.stop();
}

/// A Mac that another Mac allowed gets one team of its own on its node, with the relay key that
/// it has. The questions team of the vault stays, and the tunnel runs for the queue.
#[test]
fn an_own_queue_is_one_team_beside_the_questions_team_of_another_mac() {
    let fx = fixture();
    fx.start();
    let tunnel = || {
        crate::sync::TunnelRoute::new(&crate::connect::configured_origin(), "node_k7m2q4x3ca")
            .unwrap()
    };
    let queue = || {
        fx.node
            .own_queue_team(&fx.vault, "Synthetic MacBook", tunnel())
    };
    assert_eq!(queue().unwrap_err().code, "conflict", "no other Mac");

    const PRIMARY: &str = "t_7k2m5q4x3c";
    let key = crate::sync::DeviceKey::generate().unwrap();
    fx.with_vault(|vault| {
        vault
            .add_relay_membership(&crate::vault::RelayMembership {
                team_id: PRIMARY.to_owned(),
                relay_url: "https://100.64.0.9:8444".to_owned(),
                device_id: 3,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().unwrap().clone(),
                purposes: BTreeSet::from([MembershipPurpose::Questions]),
                created_at: 0,
                pin: Some(crate::net::pin::Pin::of_certificate(b"another node").text()),
                alt: Vec::new(),
            })
            .unwrap();
        vault.set_questions_team(PRIMARY).unwrap();
    });
    let (client, url, first) = queue().unwrap();
    client.close();
    assert_eq!(first.public_key, key.public_key());
    assert_eq!(first.relay_url, fx.origin());
    assert_eq!(
        first.purposes,
        BTreeSet::from([MembershipPurpose::RequestsMac])
    );
    assert!(url.tunnel().is_some());
    let (client, _, second) = queue().unwrap();
    client.close();
    assert_eq!(second.team_id, first.team_id);
    assert_eq!(fx.state().device_teams.len(), 1);
    fx.with_vault(|vault| {
        assert_eq!(vault.questions_team().unwrap().as_deref(), Some(PRIMARY));
        // Without a record the queue is not in use yet.
        let asks = questions_membership(vault).unwrap().unwrap();
        assert_eq!(asks.team_id, PRIMARY);
        assert!(fx.node.own_questions_team(vault).is_none());
    });

    fx.node.set_connect(Some(registering_setup()));
    let epoch = fx.with_vault(|vault| vault.epoch());
    assert!(!fx.devices_wanted());
    assert!(fx.node.want_own_queue(Some(epoch)));
    assert!(!fx.node.want_own_queue(Some(epoch)), "no change");
    assert!(fx.devices_wanted());
    assert!(fx.node.want_own_queue(Some([7; 32])));
    assert!(!fx.devices_wanted(), "another vault session");
    fx.node.stop();
}
