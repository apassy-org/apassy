//! The requests of a vault through the Apassy Connect account, without a code
//! (`src/core/requests.rs`; connect-requests-v1). The iPhone core opens the vault of its account
//! and syncs it through the in-process fake Connect with the fake relay behind it; the Mac is
//! the app's own Connect client, vault, and relay sync. Synthetic values only.

#[path = "../../../tests/common/fake_connect.rs"]
mod fake_connect;
#[path = "../../../tests/common/fake_relay.rs"]
mod fake_relay;

/// The fakes read the app's sync module under this name.
use apassy::sync as relay_api;

use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerCheck, OwnerGate};
use apassy::connect::{
    AccountSigner, ConnectAccount, ConnectClient, MemoryKeyStore, account_file, key_fingerprint,
    signer_policy,
};
use apassy::relay::membership::{adopt_node_team, new_device_uuid};
use apassy::relay::requests::{
    Account, Ask, SignedOffer, close_ask, open_asks, publish_removals, publish_route,
};
use apassy::sync::{DeviceKey, Pin, RelayConfig, RelaySync, decode_b64u, encode_b64u, sha256_hex};
use apassy::vault::{MembershipPurpose, RelayMembership, TrustedDeviceKind, Vault};
use apassy_core::Core;
use fake_connect::{FakeConnect, StoreGuard, StoreRelay};
use fake_relay::FakeRelay;
use serde_json::{Value, json};
use tempfile::TempDir;

const PASS: &str = "synthetic-connect-pass";
const WATCH: &str = "Synthetic Watch";
const TEAM: &str = "t_7k2m5q4x3c";

/// As `tests/common/mod.rs`, which this crate cannot include.
impl StoreRelay for FakeRelay {
    fn url(&self) -> String {
        self.url.clone()
    }
    fn set_origin(&self, origin: &str) {
        FakeRelay::set_origin(self, origin);
    }
    fn add_store_team(
        &self,
        team_id: &str,
        name: &str,
        device_name: &str,
        public_key: &[u8],
    ) -> u64 {
        FakeRelay::add_store_team(self, team_id, name, device_name, public_key)
    }
    fn add_store_device(&self, team_id: &str, device_name: &str, public_key: &[u8]) -> u64 {
        FakeRelay::add_store_device(self, team_id, device_name, public_key)
    }
    fn remove_team(&self, team_id: &str) {
        FakeRelay::remove_team(self, team_id);
    }
    fn set_team_sync_bytes(&self, team_id: &str, bytes: u64) {
        FakeRelay::set_team_sync_bytes(self, team_id, bytes);
    }
    fn set_store_guard(&self, guard: StoreGuard) {
        FakeRelay::set_store_guard(self, guard);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn key() -> DeviceKey {
    DeviceKey::generate().expect("key")
}

struct World {
    _connect: FakeConnect,
    dir: TempDir,
    account: ConnectAccount,
    vault: Vault,
    sync: RelaySync,
    phone: Core,
    phone_keys: Arc<MemoryKeyStore>,
}

impl World {
    /// The Mac with a vault in a store of its account, and an iPhone of the account that opened
    /// the vault.
    fn new() -> Self {
        let relay = Arc::new(FakeRelay::start());
        let connect = FakeConnect::with_relay(relay as _);
        let dir = TempDir::new().expect("dir");
        let (mut account, _recovery) = ConnectAccount::create(
            ConnectClient::new(&connect.url).expect("client"),
            &MemoryKeyStore::new(),
            &account_file(dir.path()),
            "Synthetic Owner",
            "Synthetic MacBook",
        )
        .expect("account");
        connect.entitle(&account.state().account_id);
        let path = dir.path().join("vault.db");
        let mut vault = Vault::create(&path, PASS).expect("vault");
        vault.unlock(PASS).expect("unlock");
        let sync = RelaySync::new(RelayConfig::in_data_dir(
            dir.path(),
            &path,
            &connect.url,
            "vault",
        ));
        let team = sync
            .enable_on_connect(&mut vault, &mut account, "Personal")
            .expect("enable")
            .team_id;

        let config = json!({"data_dir": dir.path().join("phone"), "role": "app",
                            "device_name": "Synthetic iPhone", "connect_url": connect.url});
        std::fs::create_dir(dir.path().join("phone")).expect("the folder of the iPhone");
        let phone = Core::new(&config.to_string()).expect("core");
        let phone_keys = Arc::new(MemoryKeyStore::new());
        assert!(phone.set_account_key_store(phone_keys.clone()));
        let mut world = Self {
            _connect: connect,
            dir,
            account,
            vault,
            sync,
            phone,
            phone_keys,
        };
        world.join();
        world
            .sync
            .register_account_devices(&mut world.account)
            .expect("register");
        world.hand_over_signers();
        world.call(json!({"op": "connect_vault_download", "team_id": team}));
        let opened =
            world.call(json!({"op": "connect_vault_open", "team_id": team, "passphrase": PASS}));
        assert_eq!(opened["unlocked"], true);
        world
    }

    /// As the account feed of the Mac after a refresh: the signers of the device list that
    /// verified, and when it was asked, go to the relay sync. Without it the Mac knows only
    /// the devices of the time when it turned the sync on.
    fn hand_over_signers(&mut self) {
        let asked = Instant::now();
        let view = self.account.view().expect("the device list");
        assert!(view.list_verified);
        self.sync
            .set_account_signers(Some(signer_policy(self.account.state())));
        self.sync.note_device_list(asked);
    }

    fn join(&mut self) {
        let link = self.account.start_link().expect("link");
        self.call(json!({"op": "connect_join", "link": link.code()}));
        let mut owner = Vault::create(&self.dir.path().join("owner.db"), PASS).expect("vault");
        owner.unlock(PASS).expect("unlock");
        let slot: SharedVault = Arc::new(Mutex::new(Some(owner)));
        let gate = OwnerGate::new(Arc::clone(&slot), None);
        let pending = self.account.pending_joins(&link).expect("pending");
        let action = pending[0].owner_action(&self.account.state().account_id);
        let proof = gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .expect("owner check");
        let epoch = slot.lock().unwrap().as_ref().expect("vault").epoch();
        self.account
            .confirm_join(&link, &pending[0], proof, &epoch)
            .expect("confirm");
        let joined = self.call(json!({"op": "connect_join_poll"}));
        assert_eq!(joined["state"], "confirmed");
    }

    fn call(&self, request: Value) -> Value {
        let answer: Value =
            serde_json::from_str(&self.phone.call(&request.to_string())).expect("json");
        assert_eq!(answer["ok"], true, "{} -> {answer}", request["op"]);
        answer["result"].clone()
    }

    fn fail(&self, request: Value) -> String {
        let answer: Value =
            serde_json::from_str(&self.phone.call(&request.to_string())).expect("json");
        assert_eq!(answer["ok"], false, "{} -> {answer}", request["op"]);
        answer["error"]["code"].as_str().expect("code").to_owned()
    }

    fn state(&self) -> Value {
        self.call(json!({"op": "requests_state"}))
    }

    /// The iPhone pushes, then the Mac takes it and pushes what it has.
    fn sync_to_mac(&mut self) {
        assert_eq!(
            self.call(json!({"op": "sync"}))["status"]["state"],
            "ok",
            "the iPhone syncs"
        );
        self.sync.sync(&mut self.vault).expect("the Mac syncs");
    }

    fn sync_to_phone(&mut self) {
        self.sync.sync(&mut self.vault).expect("the Mac syncs");
        assert_eq!(self.call(json!({"op": "sync"}))["status"]["state"], "ok");
    }

    /// The asks that the Mac would show.
    fn asks(&mut self) -> Vec<Ask> {
        self.account.view().expect("the device list");
        let account = Account::from(self.account.state());
        open_asks(&self.vault, &account, now()).expect("asks")
    }

    /// What the Mac writes when the owner allows `ask`: its row with a number in the team of this
    /// Mac's node, and the route. Nothing answers at the address of the route.
    fn allow(&mut self, ask: &Ask) {
        let key = key();
        let member = RelayMembership {
            team_id: TEAM.to_owned(),
            relay_url: "https://127.0.0.1:9444".to_owned(),
            device_id: 1,
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().expect("pkcs8").clone(),
            purposes: [MembershipPurpose::Questions].into_iter().collect(),
            created_at: 0,
            pin: Some(Pin::of_certificate(b"synthetic node").text()),
            alt: Vec::new(),
        };
        adopt_node_team(&mut self.vault, &member, "Synthetic MacBook").expect("the team");
        let account = Account::from(self.account.state());
        let signer = self.account.signer().expect("signer");
        publish_route(&mut self.vault, &account, &signer, &member, now()).expect("the route");
        let uuid = new_device_uuid().expect("uuid");
        self.vault
            .register_trusted_device(
                &uuid,
                &ask.offer.name,
                ask.offer.kind,
                &ask.offer.sign_key,
                ask.offer.answer_key.as_deref(),
            )
            .expect("the row");
        self.vault
            .set_trusted_device_relay_id(&uuid, TEAM, 2)
            .expect("the number");
        close_ask(&mut self.vault, &ask.id).expect("close");
    }

    /// The public account key of the iPhone.
    fn phone_key(&self) -> Vec<u8> {
        AccountSigner::open(self.phone_keys.as_ref())
            .expect("open")
            .expect("a key")
            .public_key()
            .to_vec()
    }
}

/// The offer of a watch as `watch_requests_offer` gives it.
fn watch_offer(key: &DeviceKey, answer: &DeviceKey) -> String {
    let answer = Some(answer.public_key());
    let offer =
        SignedOffer::new(TrustedDeviceKind::Watch, WATCH, key, answer, now()).expect("offer");
    serde_json::to_string(&offer).expect("json")
}

/// The iPhone shows the fingerprint that the Mac reads from the ask, and it tells the wait for
/// the owner from the wait for the next sync.
#[test]
fn the_iphone_asks_and_knows_what_it_waits_for() {
    let mut w = World::new();
    let state = w.state();
    assert_eq!(state["state"], "off", "{state}");
    assert!(state["waiting_for"].is_null(), "{state}");

    let answer = key();
    let ask = json!({"op": "requests_ask", "answer_key": encode_b64u(answer.public_key())});
    let state = w.call(ask.clone());
    assert_eq!(state["state"], "waiting", "{state}");
    assert_eq!(state["waiting_for"], "approval", "{state}");
    assert_eq!(state["asked"], true, "{state}");
    let state = w.call(json!({"op": "requests_ask_cancel"}));
    assert_eq!(state["state"], "off", "{state}");
    assert!(state["waiting_for"].is_null(), "{state}");
    w.sync_to_mac();
    assert!(w.asks().is_empty());

    w.call(ask);
    w.sync_to_mac();
    let ask = w.asks().pop().expect("the ask of the iPhone");
    assert_eq!(ask.account_key, w.phone_key());
    assert_eq!(
        w.call(json!({"op": "connect_status"}))["key_fingerprint"],
        key_fingerprint(&ask.account_key),
        "both devices show the same fingerprint"
    );

    // A Mac allowed the iPhone, and its route did not come yet.
    w.vault
        .register_trusted_device(
            &new_device_uuid().expect("uuid"),
            &ask.offer.name,
            ask.offer.kind,
            &ask.offer.sign_key,
            ask.offer.answer_key.as_deref(),
        )
        .expect("the row");
    close_ask(&mut w.vault, &ask.id).expect("close");
    w.sync_to_phone();
    let state = w.state();
    assert_eq!(state["state"], "waiting", "{state}");
    assert_eq!(state["waiting_for"], "sync", "{state}");
    assert_eq!(state["paired"], true, "{state}");
    assert_eq!(state["asked"], false, "{state}");

    // A cancel now takes nothing back: the key of the allowed row stays.
    let after = w.call(json!({"op": "requests_ask_cancel"}));
    assert_eq!(after, state);
    assert_eq!(w.state(), state);
}

/// The iPhone takes its ask back while the owner allows it on the Mac. The allowance wins with the
/// next sync, and the iPhone still has the key that the Mac allowed.
#[test]
fn a_cancel_that_crosses_the_allowance_keeps_the_iphone_working() {
    let mut w = World::new();
    let answer = key();
    w.call(json!({"op": "requests_ask", "answer_key": encode_b64u(answer.public_key())}));
    w.sync_to_mac();
    let ask = w.asks().pop().expect("the ask of the iPhone");

    let state = w.call(json!({"op": "requests_ask_cancel"}));
    assert_eq!(state["state"], "off", "{state}");
    assert_eq!(state["asked"], false, "{state}");
    w.allow(&ask);
    w.sync_to_phone();
    let on = w.state();
    assert_eq!(on["state"], "on", "{on}");
    assert_eq!(on["paired"], true, "{on}");
    assert_eq!(on["asked"], false, "{on}");

    // One more round, and one more cancel, change nothing.
    w.sync_to_mac();
    w.sync_to_phone();
    assert_eq!(w.call(json!({"op": "requests_ask_cancel"})), on);
    assert!(w.asks().is_empty());
    let row = w
        .vault
        .trusted_devices()
        .expect("devices")
        .into_iter()
        .find(|device| device.kind == TrustedDeviceKind::Iphone)
        .expect("the iPhone");
    assert_eq!(row.sign_key, ask.offer.sign_key);
    // The owner still turns the requests off here.
    let off = w.call(json!({"op": "requests_set", "on": false}));
    assert_eq!(off["state"], "off", "{off}");
    assert_eq!(off["paired"], true, "{off}");
}

/// The ask of a watch reaches the Mac with the account key of the iPhone and the keys of the
/// watch, and the iPhone takes it back only with the offer of that watch.
#[test]
fn the_iphone_takes_the_ask_of_its_watch_back() {
    let mut w = World::new();
    let (sign, answer) = (key(), key());
    let offer = watch_offer(&sign, &answer);
    let cancel = |offer: &str| json!({"op": "requests_watch_cancel", "offer": offer});
    assert_eq!(w.call(cancel(&offer)), json!({"cancelled": false}));

    w.call(json!({"op": "requests_watch_ask", "offer": offer}));
    w.sync_to_mac();
    let ask = w.asks().pop().expect("the ask of the watch");
    assert_eq!(ask.offer.kind, TrustedDeviceKind::Watch);
    assert_eq!(ask.offer.sign_key, sign.public_key());
    assert_eq!(ask.offer.answer_key.as_deref(), Some(answer.public_key()));
    assert_eq!(ask.account_key, w.phone_key());
    // The iPhone itself asked for nothing.
    assert_eq!(w.state()["state"], "off");
    assert_eq!(
        w.fail(json!({"op": "requests_watch_handoff", "offer": offer})),
        "not_ready"
    );

    // Another answer key, another watch, and a text that no watch signed.
    assert_eq!(w.fail(cancel(&watch_offer(&sign, &key()))), "not_allowed");
    let stranger = watch_offer(&key(), &key());
    assert_eq!(w.call(cancel(&stranger)), json!({"cancelled": false}));
    let forged = offer.replace(WATCH, "Synthetic Match");
    assert_ne!(forged, offer);
    assert_eq!(w.fail(cancel(&forged)), "invalid_input");
    w.sync_to_mac();
    assert_eq!(w.asks().len(), 1, "the ask stays");

    assert_eq!(w.call(cancel(&offer)), json!({"cancelled": true}));
    assert_eq!(w.call(cancel(&offer)), json!({"cancelled": false}));
    w.sync_to_mac();
    assert!(w.asks().is_empty());
}

/// The Mac refuses the watch: the iPhone says so instead of "not ready", also for a watch that the
/// vault trusts already, and a new ask waits again.
#[test]
fn a_refused_watch_is_not_allowed_until_the_iphone_asks_again() {
    let mut w = World::new();
    let offer = watch_offer(&key(), &key());
    let ask = json!({"op": "requests_watch_ask", "offer": offer});
    let handoff = json!({"op": "requests_watch_handoff", "offer": offer});
    assert_eq!(w.fail(handoff.clone()), "not_ready", "no ask yet");
    for _ in 0..2 {
        w.call(ask.clone());
        w.sync_to_mac();
        assert_eq!(w.fail(handoff.clone()), "not_ready");
        let open = w.asks().pop().expect("the ask of the watch");
        close_ask(&mut w.vault, &open.id).expect("the Mac refuses");
        w.sync_to_phone();
        assert_eq!(w.fail(handoff.clone()), "not_allowed");
    }
    w.call(ask);
    w.sync_to_mac();
    let open = w.asks().pop().expect("the ask of the watch");
    w.allow(&open);
    w.sync_to_phone();
    assert!(w.call(handoff.clone())["handoff"].is_string());

    // The owner turned the watch off on the Mac. It asks again, and the Mac refuses.
    let watch = (w.vault.trusted_devices().expect("devices").into_iter())
        .find(|device| device.kind == TrustedDeviceKind::Watch)
        .expect("the row of the watch");
    w.vault.set_requests_on(&watch.uuid, false).expect("off");
    w.sync_to_phone();
    w.call(json!({"op": "requests_watch_ask", "offer": offer}));
    w.sync_to_mac();
    assert_eq!(w.fail(handoff.clone()), "not_ready");
    let open = w.asks().pop().expect("the ask of the watch");
    close_ask(&mut w.vault, &open.id).expect("the Mac refuses");
    w.sync_to_phone();
    assert_eq!(w.fail(handoff), "not_allowed");
}

/// The whole way of a watch: its offer, the ask of the iPhone, the owner on the Mac, the sealed
/// handoff, and the replica. The iPhone gives no handoff while it is locked, and its own requests
/// stay as they were.
#[test]
fn a_watch_connects_with_the_handoff_of_its_iphone() {
    let mut w = World::new();
    let watch = |name: &str| {
        let dir = w.dir.path().join(name);
        std::fs::create_dir(&dir).expect("the folder of the watch");
        // The Connect origin is one for the process, so it is that of the iPhone.
        let config = json!({"data_dir": dir, "role": "watch", "device_name": WATCH,
                            "connect_url": w._connect.url});
        Core::new(&config.to_string()).expect("core")
    };
    let (watch, stranger) = (watch("watch"), watch("other-watch"));
    let run = |core: &Core, request: Value| -> Value {
        serde_json::from_str(&core.call(&request.to_string())).expect("json")
    };
    let answer = encode_b64u(key().public_key());
    let offer = json!({"op": "watch_requests_offer", "answer_key": answer,
                       "passphrase": "synthetic-watch-replica-pass"});
    let offered = run(&watch, offer.clone());
    assert_eq!(offered["ok"], true, "{offered}");
    assert_eq!(run(&stranger, offer)["ok"], true);
    let offer = offered["result"]["offer"].clone();

    w.call(json!({"op": "requests_watch_ask", "offer": offer}));
    w.sync_to_mac();
    let ask = w.asks().pop().expect("the ask of the watch");
    let handoff = json!({"op": "requests_watch_handoff", "offer": offer});
    assert_eq!(w.fail(handoff.clone()), "not_ready");
    w.allow(&ask);
    w.sync_to_phone();
    let sealed = w.call(handoff.clone())["handoff"].clone();
    assert_eq!(w.state()["state"], "off", "the iPhone asked for nothing");
    w.call(json!({"op": "lock"}));
    assert_eq!(w.fail(handoff), "locked");

    let apply = json!({"op": "watch_requests_apply", "handoff": sealed, "answer_key": answer,
                       "passphrase": "synthetic-watch-replica-pass"});
    let refused = run(&stranger, apply.clone());
    assert_eq!(refused["error"]["code"], "invalid_input", "{refused}");
    let attached = run(&watch, apply);
    assert_eq!(attached["result"]["state"], "attached", "{attached}");
    assert_eq!(
        attached["result"]["vault"]["id"],
        w.vault.sync_identity().expect("identity").vault_id
    );
    let status = run(&watch, json!({"op": "watch_status", "answer_key": answer}));
    assert_eq!(status["result"]["state"], "ready", "{status}");
    assert_eq!(status["result"]["own"]["answer_key_matches"], true);
}

/// The switch of the iPhone app from off to on and back: new keys of the watch, the text for Face
/// ID, the grant, the handoff, and the end that waits for the Mac. The Mac side of the grant is in
/// `crates/apassy-mac-core/tests/ffi_requests.rs`.
#[test]
fn the_switch_turns_a_watch_on_and_off() {
    let mut w = World::new();
    let dir = w.dir.path().join("watch");
    std::fs::create_dir(&dir).expect("the folder of the watch");
    let config = json!({"data_dir": dir, "role": "watch", "device_name": WATCH,
                        "connect_url": w._connect.url});
    let watch = Core::new(&config.to_string()).expect("core");
    let on_watch = |request: Value| -> Value {
        serde_json::from_str(&watch.call(&request.to_string())).expect("json")
    };
    let state =
        |w: &World, report: Value| w.call(json!({"op": "requests_watch_state", "report": report}));
    let shown = state(&w, Value::Null);
    assert_eq!(shown["state"], "off", "{shown}");
    assert_eq!(shown["unavailable"], "not_on", "{shown}");

    let phone_answer = key();
    let answer_key = encode_b64u(phone_answer.public_key());
    w.call(json!({"op": "requests_ask", "answer_key": answer_key}));
    w.sync_to_mac();
    let ask = w.asks().pop().expect("the ask of the iPhone");
    w.allow(&ask);
    w.sync_to_phone();
    assert_eq!(w.state()["state"], "on");
    assert!(state(&w, Value::Null)["unavailable"].is_null());

    // New keys, and the exact text for Face ID.
    let watch_answer = encode_b64u(key().public_key());
    let fresh = || {
        on_watch(json!({"op": "watch_forget"}));
        let offered = on_watch(
            json!({"op": "watch_requests_offer", "answer_key": watch_answer,
                                      "passphrase": "synthetic-watch-replica-pass"}),
        );
        offered["result"]["offer"].clone()
    };
    let identity_of = |offer: &Value| {
        let signed: SignedOffer = serde_json::from_str(offer.as_str().unwrap()).unwrap();
        json!(sha256_hex(&signed.open(now()).expect("offer").sign_key))
    };
    let (first, offer) = (fresh(), fresh());
    let identity = identity_of(&offer);
    assert_ne!(identity_of(&first), identity, "every attempt is new");
    let grant = w.call(json!({"op": "requests_watch_grant", "offer": offer}));
    assert_eq!(grant["watch"], WATCH);
    assert_eq!(grant["mac"], "Synthetic MacBook");
    let message = decode_b64u(grant["message"].as_str().unwrap()).unwrap();
    let on = |key: &DeviceKey, body: &Value| {
        let signature = encode_b64u(&key.sign(&message).unwrap());
        json!({"op": "requests_watch_on", "offer": offer, "body": body, "signature": signature})
    };
    // A refused Face ID gives no signature, and another key is not the one of this iPhone.
    assert_eq!(w.fail(on(&key(), &grant["body"])), "invalid_input");
    let other = grant["body"].as_str().unwrap().replace(WATCH, "Other");
    assert_eq!(w.fail(on(&phone_answer, &json!(other))), "invalid_input");
    assert_eq!(state(&w, Value::Null)["state"], "off");
    w.call(on(&phone_answer, &grant["body"]));
    let report = |connected: bool| json!({"identity": identity, "connected": connected});
    assert_eq!(state(&w, report(false))["state"], "asking");
    assert_eq!(
        w.fail(json!({"op": "requests_watch_grant", "offer": offer})),
        "already_exists"
    );

    // What a Mac writes after it took the grant.
    w.sync_to_mac();
    let ask = w.asks().pop().expect("the ask of the watch");
    let uuid = new_device_uuid().expect("uuid");
    let (sign, answer) = (&ask.offer.sign_key, ask.offer.answer_key.as_deref());
    w.vault
        .register_trusted_device(&uuid, WATCH, TrustedDeviceKind::Watch, sign, answer)
        .expect("the row");
    w.vault
        .set_trusted_device_relay_id(&uuid, TEAM, 3)
        .expect("the number");
    close_ask(&mut w.vault, &ask.id).expect("close");
    w.sync_to_phone();
    assert_eq!(state(&w, report(false))["state"], "allowed");
    let sealed = w.call(json!({"op": "requests_watch_handoff", "offer": offer}))["handoff"].clone();
    let attached = on_watch(json!({"op": "watch_requests_apply", "handoff": sealed,
                                   "answer_key": watch_answer,
                                   "passphrase": "synthetic-watch-replica-pass"}));
    assert_eq!(attached["ok"], true, "{attached}");
    let status = on_watch(json!({"op": "watch_status"}))["result"].clone();
    assert_eq!(status["identity"], identity, "{status}");
    assert_eq!(state(&w, report(true))["state"], "on");
    let seen = |paired: bool, report: Value| json!({"op": "requests_watch_seen", "paired": paired, "report": report});
    assert_eq!(w.call(seen(true, report(true))), json!({"ended": false}));
    // A version of the watch app without an identity ends nothing.
    let older = json!({"connected": true});
    assert_eq!(w.call(seen(true, older)), json!({"ended": false}));

    // No watch is paired with the iPhone any more.
    assert_eq!(w.call(seen(false, Value::Null)), json!({"ended": true}));
    let shown = state(&w, report(true));
    assert_eq!(shown["state"], "removing", "{shown}");
    assert_eq!(shown["waits_for"], json!(["Synthetic MacBook"]));
    w.sync_to_mac();
    assert!(w.vault.trusted_key_removed(sign).expect("revoked"));
    w.vault.remove_trusted_device(&uuid).expect("remove");
    w.sync_to_phone();
    assert_eq!(
        state(&w, Value::Null)["state"],
        "removing",
        "no word of the Mac"
    );
    let account = Account::from(w.account.state());
    let signer = w.account.signer().expect("signer");
    let member = w.vault.relay_membership(TEAM).unwrap().expect("the team");
    let gone = [sha256_hex(sign)];
    publish_removals(&mut w.vault, &account, &signer, &member, &gone, now()).expect("the word");
    w.sync_to_phone();
    let shown = state(&w, report(true));
    assert_eq!(shown["state"], "off", "{shown}");
    assert!(shown["unavailable"].is_null(), "{shown}");
    assert_eq!(
        w.fail(json!({"op": "requests_watch_grant", "offer": offer})),
        "already_exists",
        "the keys never come back"
    );
    assert_ne!(identity_of(&fresh()), identity);
}
