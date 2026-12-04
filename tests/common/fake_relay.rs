//! An in-process fake of the Apassy relay for the sync tests (contract relay-sync-v1).
//!
//! It speaks plain HTTP/1.1 on 127.0.0.1, one thread per connection, and keeps
//! everything in memory: teams, devices, link codes, tokens, heads, and snapshots. It
//! checks legacy signatures with `ring` and strict standalone signatures against an
//! owner-root registry precommitted at creation. Account stores use the independently
//! authenticated fixture account mapping. This is a protocol fake, not the relay crate.
//!
//! Test hooks change its state the way a broken or hostile relay would: roll back to an
//! older version, replace the newest heads with a forged chain, damage a snapshot, run a
//! push of another Mac in the middle of a push, lower the size limit, answer slowly,
//! fail the next requests, or answer every long poll at once.
//!
//! It also speaks the question endpoints (relay-questions-v1, section 10) and the feed
//! endpoints (relay-feed-v1, section 10), and does not read the envelopes: it checks
//! their shape and size, stores them as they came, and gives the hooks to expire a
//! question, to replay an action, to act as an old relay or Worker, and to read what the
//! app sent.
//!
//! The chain answer returns the oldest 256 strict standalone heads (1000 legacy
//! heads) after `since`, with the signers of the page and their historical metadata.
//!
//! The integration tests (`tests/common/mod.rs`, for the relay and sync modules of
//! `tests/it.rs`) and the headless app tests (`src/desktop/ui/sync_tests.rs`,
//! `src/desktop/ui/settings_tests.rs`, `src/desktop/sync_worker.rs`) include this file.
//! Each names the sync module of the app `relay_api` in the parent module:
//! `apassy::sync` in the integration tests, `crate::sync` in the library.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::relay_api::standalone_authority::{Authority, RootPin, Scope, SignedRecord};
use super::relay_api::standalone_bootstrap::RootProposal;
use super::relay_api::{
    HeadFields, NO_PREVIOUS, decode_b64u, encode_b64u, safety_words, sha256_hex,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::{Value, json};

/// The size limit of the real relay: 64 MiB.
pub const SYNC_BYTES: u64 = 67_108_864;

type Hook = Box<dyn FnOnce() + Send>;

/// A gate of [`FakeRelay::hold`]: requests that start with its prefix wait at the gate
/// until the test releases it, or at most for its bound.
pub struct Hold {
    state: Mutex<(usize, bool)>,
    changed: Condvar,
    most: Duration,
}

impl Hold {
    fn new(most: Duration) -> Self {
        Self {
            state: Mutex::new((0, false)),
            changed: Condvar::new(),
            most,
        }
    }

    fn is_released(&self) -> bool {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1
    }

    /// A request waits here: until the release, or at most the bound of the hold.
    fn pass(&self) {
        let end = Instant::now() + self.most;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 += 1;
        self.changed.notify_all();
        while !state.1 {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Wait until a request waits at the gate (at most 30 s).
    pub fn wait_entered(&self) {
        let end = Instant::now() + Duration::from_secs(30);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.0 == 0 {
            let left = end.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no request came to the hold");
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Open the gate: the waiting requests and every later one go on.
    pub fn release(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.changed.notify_all();
    }
}

/// The failure of a scripted `403 feed_rate` ([`FakeRelay::rate_feed_reads`]): no real
/// status, so `fail_next` keeps its plain statuses.
const FEED_RATE: u16 = 1403;
/// Scripted `410 free_connect_ended` for [`FakeRelay::fail_next`] (plan s7 unit M5): the
/// hosted relay ended the free path of a team.
#[allow(dead_code)]
pub const FREE_CONNECT_ENDED: u16 = 1410;
/// Scripted `410 hosted_retired` for [`FakeRelay::fail_next`]: the hosted relay serves
/// Apassy Connect only.
#[allow(dead_code)]
pub const HOSTED_RETIRED: u16 = 2410;

#[derive(Clone)]
struct Device {
    id: u64,
    name: String,
    public_key: Vec<u8>,
    live: bool,
}

#[derive(Clone, PartialEq, Eq)]
enum LinkState {
    Pending,
    Confirmed,
    Refused,
}

#[derive(Clone)]
struct Link {
    id: u64,
    code: String,
    device_name: String,
    public_key: Vec<u8>,
    safety: String,
    state: LinkState,
    expires_at: u64,
    standalone_enrollment: Option<Value>,
    approval_enrollment: Option<super::relay_api::ApprovalLinkEnrollment>,
}

fn standalone_link_digest(value: Option<&Value>) -> Option<String> {
    value
        .filter(|v| !v.is_null())
        .and_then(|v| {
            serde_json::from_value::<super::relay_api::StandalonePairEnrollment>(v.clone()).ok()
        })
        .and_then(|e| e.digest())
}

/// One head on the relay: its b64u text and signature, and the device that pushed it.
#[derive(Clone)]
pub struct StoredHead {
    pub version: u64,
    pub text: String,
    pub signature: Vec<u8>,
    pub device_id: u64,
}

impl StoredHead {
    pub fn hash(&self) -> String {
        sha256_hex(self.text.as_bytes())
    }
}

#[derive(Default)]
struct Team {
    standalone_root: Option<RootProposal>,
    authority: Option<Authority>,
    strict_store: bool,
    name: String,
    devices: Vec<Device>,
    codes: Vec<String>,
    links: Vec<Link>,
    heads: Vec<StoredHead>,
    snapshots: BTreeMap<u64, Vec<u8>>,
    receipts: BTreeMap<u64, u64>,
    questions: Vec<FakeQuestion>,
    question_seq: u64,
    /// The push token of each device (`PUT /v1/push/token`, relay-questions-v1 section
    /// 10.8): one per device, the body as it came.
    push_tokens: BTreeMap<u64, Value>,
    /// The feed of each device (relay-feed-v1 section 10), one per device.
    feeds: BTreeMap<u64, FakeFeed>,
    feed_change: u64,
    feed_actions: Vec<FakeAction>,
    feed_action_seq: u64,
    /// The `sync_bytes` of a Connect team (`POST /v1/connect`), from the relay's
    /// setting when it was made; `None` for a team of a team code (the relay's
    /// `max_bytes`). `Some(0)`: a push and a receipt are 403 `plan_required`.
    sync_bytes: Option<u64>,
    /// The head view serves no head below this version in its chain (a relay that cut
    /// the history it serves, [`FakeRelay::cut_chain_below`]).
    cut_below: u64,
}

/// The feed of one device: the envelope as the text that came.
#[derive(Clone)]
struct FakeFeed {
    seq: u64,
    change: u64,
    key_id: String,
    nonce: String,
    ciphertext: String,
    updated_at: u64,
    /// When the relay took it, for the 10 s limit.
    put_at: std::time::Instant,
}

/// One action of the feed (relay-feed-v1 section 10.6).
#[derive(Clone)]
struct FakeAction {
    action_id: String,
    seq: u64,
    from_device: u64,
    to_device: u64,
    key_id: String,
    nonce: String,
    ciphertext: String,
    created_at: u64,
    expires_at: u64,
    /// `open`, `settled`, or `expired`.
    state: String,
    outcome: Option<String>,
    settled_at: Option<u64>,
    /// The settle envelope: key id, nonce, ciphertext.
    settle: Option<(String, String, String)>,
}

/// One answer to a question: the envelope as the text that came.
#[derive(Clone)]
struct FakeAnswer {
    id: u64,
    device_id: u64,
    key_id: String,
    nonce: String,
    ciphertext: String,
    at: u64,
}

/// One question of a team. The nonce and the ciphertext are the b64u text that came.
#[derive(Clone)]
struct FakeQuestion {
    qid: String,
    device_id: u64,
    to: String,
    key_id: String,
    nonce: String,
    ciphertext: String,
    created_at: u64,
    expires_at: u64,
    seq: u64,
    /// `open`, `settled`, or `expired`.
    state: String,
    settled_at: Option<u64>,
    /// The settle envelope: key id, nonce, ciphertext.
    settle: Option<(String, String, String)>,
    answers: Vec<FakeAnswer>,
}

impl Team {
    fn version(&self) -> u64 {
        self.heads.last().map_or(0, |head| head.version)
    }

    fn device(&self, id: u64) -> Option<&Device> {
        self.devices
            .iter()
            .find(|device| device.id == id && device.live)
    }
}

#[derive(Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementClaim {
    team_id: String,
    device_id: u64,
    public_key: String,
    authority_head: String,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementProof {
    team_id: String,
    device_id: u64,
    public_key: String,
    authority_head: String,
    nonce: String,
    signature: String,
}
impl RetirementClaim {
    // Challenge shape validation deliberately makes no existence lookup.
    fn valid(&self, origin: &str) -> bool {
        use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
        if Scope::new(origin, &self.team_id).is_err()
            || self.device_id == 0
            || self.device_id > i64::MAX as u64
            || self.authority_head.len() != 64
            || !self
                .authority_head
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        let Some(public) = decode_b64u(&self.public_key)
            .filter(|key| key.len() == 65 && key[0] == 4 && encode_b64u(key) == self.public_key)
        else {
            return false;
        };
        let Ok(own) = EphemeralPrivateKey::generate(&ECDH_P256, &ring::rand::SystemRandom::new())
        else {
            return false;
        };
        agree_ephemeral(own, &UnparsedPublicKey::new(&ECDH_P256, public), |_| ()).is_ok()
    }
    fn rate_key(&self) -> String {
        format!("{}:{}:{}", self.team_id, self.device_id, self.public_key)
    }
}

#[derive(Default)]
struct Relay {
    origin: String,
    team_codes: Vec<String>,
    connect_keys: BTreeMap<Vec<u8>, String>,
    /// `APASSY_RELAY_CONNECT_SYNC_BYTES`: the `sync_bytes` of each new Connect team. 0,
    /// as the relay's default: a push to a Connect team is 403 `plan_required`.
    connect_sync_bytes: u64,
    connect_recovery: bool,
    connect_challenge_patch: Option<Value>,
    link_expiry_override: Option<u64>,
    connect_nonces: BTreeMap<String, Vec<u8>>,
    teams: BTreeMap<String, Team>,
    tokens: BTreeMap<String, (String, u64)>,
    nonces: BTreeMap<String, (String, Vec<u8>)>,
    strict_nonces: BTreeSet<String>,
    strict_tokens: BTreeSet<String>,
    retirement_nonces: BTreeMap<String, (RetirementClaim, u64)>,
    retirement_rates: BTreeMap<String, (u64, u32)>,
    next_team: u64,
    next_device: u64,
    next_link: u64,
    next_secret: u64,
    max_bytes: u64,
    log: Vec<String>,
    before_put: Option<Hook>,
    /// Runs after the relay made the next answer of `GET /v1/feed/actions` that holds an
    /// action, before the answer goes.
    after_actions: Option<Hook>,
    stopped: bool,
    /// Requests that start with the prefix wait this long before the answer.
    delays: Vec<(String, Duration)>,
    /// Requests that start with the prefix wait at the gate before the answer.
    holds: Vec<(String, Arc<Hold>)>,
    /// The next requests that start with the prefix fail with this status.
    failures: Vec<(String, usize, u16)>,
    /// A long poll answers at once, as a second poll of one device does.
    polls_at_once: bool,
    /// The `since` of the last head request.
    last_since: Option<u64>,
    /// The next requests that start with the prefix get no answer after the relay did
    /// them: the answer is lost on the network.
    lost_answers: Vec<(String, usize)>,
    /// The seconds that a new access token lasts; 0 is the relay's 900.
    token_seconds: u64,
    /// The id of the last answer to a question (one count for the relay).
    next_answer: u64,
    /// The body of each request that had one, as text.
    bodies: Vec<String>,
    /// The shortest time between two accepted feeds of one device; the relay's is 10 s.
    feed_every: Duration,
    /// A Worker older than relay-feed-v1: a `PUT /v1/feed` body over this gets `413`.
    feed_body_limit: Option<usize>,
    /// A relay without team schema 6: every `/v1/feed` route answers `404`.
    no_feed: bool,
    /// At most this many feeds in one answer of `GET /v1/feed`, then `more: true`.
    feed_page: Option<usize>,
    /// A relay that answers every `PUT /v1/feed` with `409 seq_not_newer`.
    feed_not_newer: bool,
    /// The next feed reads (`GET /v1/feed`) get `403 feed_rate` (a scripted answer).
    feed_rate_next: usize,
    /// The vault stores of Apassy Connect ([`FakeRelay::add_store_team`]): relay-sync-v1
    /// teams of kind `account` that the fake Connect makes.
    store_teams: std::collections::BTreeSet<String>,
    /// Whether a device link of a store may add the key (connect-account-v1 section 8:
    /// a device of the same account, or of a member of the same group). `false` is
    /// `403 not_in_group` at the confirmation.
    store_guard: Option<StoreGuard>,
    store_sync_verifier: Option<StoreSyncVerifier>,
}

/// The check of [`FakeRelay::set_store_guard`]: the store, the key of the device that a
/// link would add, and the device id it would get.
pub type StoreGuard = Arc<dyn Fn(&str, &[u8], u64) -> bool + Send + Sync>;
/// Account-side authenticated writer resolver, never a request-supplied key.
pub type StoreSyncVerifier = Arc<dyn Fn(&str, u64, &[u8], &str, &[u8]) -> bool + Send + Sync>;

/// A running fake relay. It stops when dropped.
pub struct FakeRelay {
    /// The origin, `http://127.0.0.1:<port>`.
    pub url: String,
    shared: Arc<(Mutex<Relay>, Condvar)>,
}

fn lock(relay: &Mutex<Relay>) -> MutexGuard<'_, Relay> {
    relay.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key)
        .verify(message, signature)
        .is_ok()
}

/// 64 lowercase hex characters that differ for each call.
fn secret_hex(counter: u64) -> String {
    sha256_hex(format!("fake-relay-secret-{counter}-{}", now()).as_bytes())
}

impl FakeRelay {
    /// Start a fake relay on a free port of 127.0.0.1.
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake relay");
        let url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("addr").port()
        );
        let shared = Arc::new((
            Mutex::new(Relay {
                origin: url.clone(),
                next_device: 1,
                next_link: 1,
                max_bytes: SYNC_BYTES,
                feed_every: Duration::from_secs(10),
                ..Relay::default()
            }),
            Condvar::new(),
        ));
        let server = Arc::clone(&shared);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if lock(&server.0).stopped {
                    return;
                }
                let server = Arc::clone(&server);
                std::thread::spawn(move || handle(&server, stream));
            }
        });
        Self { url, shared }
    }

    /// Add an operator team code: `apassy_tcd_<64 hex>`.
    /// Synthetic screenshot helper: return the newest unconsumed link, never a real team.
    pub fn latest_device_link(&self) -> Option<String> {
        let relay = lock(&self.shared.0);
        let code = relay.teams.values().find_map(|team| team.codes.last())?;
        Some(format!("{}/link#{code}", self.url))
    }

    pub fn advertise_link_expiry(&self, expires_at: u64) {
        lock(&self.shared.0).link_expiry_override = Some(expires_at);
    }
    pub fn alter_connect_challenge(&self, patch: Value) {
        lock(&self.shared.0).connect_challenge_patch = Some(patch);
    }
    /// The relay's `APASSY_RELAY_CONNECT_SYNC_BYTES`: the `sync_bytes` of each Connect
    /// team made from now on (0: no relay sync, `plan_required`).
    pub fn set_connect_sync_bytes(&self, bytes: u64) {
        lock(&self.shared.0).connect_sync_bytes = bytes;
    }
    /// `admin limits <team> --sync-bytes <bytes>` for one team.
    pub fn set_team_sync_bytes(&self, team_id: &str, bytes: u64) {
        lock(&self.shared.0)
            .teams
            .get_mut(team_id)
            .expect("team")
            .sync_bytes = Some(bytes);
    }
    /// A vault store of Apassy Connect (plan s7 unit M3): a relay-sync-v1 team `team_id`
    /// (the id that the client made) named `name` with the account key `public_key` as
    /// its device 1 of its kind, made by the fake Connect on `POST /v1/account/vaults`.
    /// Returns the device id.
    pub fn add_store_team(
        &self,
        team_id: &str,
        name: &str,
        device_name: &str,
        public_key: &[u8],
    ) -> u64 {
        let mut relay = lock(&self.shared.0);
        let team_id = team_id.to_owned();
        let device_id = relay.next_device;
        relay.next_device += 1;
        relay.teams.insert(
            team_id.clone(),
            Team {
                strict_store: true,
                name: name.to_owned(),
                devices: vec![Device {
                    id: device_id,
                    name: device_name.to_owned(),
                    public_key: public_key.to_vec(),
                    live: true,
                }],
                ..Team::default()
            },
        );
        relay.store_teams.insert(team_id);
        device_id
    }

    /// Add the account key `public_key` to the store `team_id` (`POST
    /// /v1/account/vaults/{team}/devices` of the fake Connect). Returns its device id.
    pub fn add_store_device(&self, team_id: &str, device_name: &str, public_key: &[u8]) -> u64 {
        let mut relay = lock(&self.shared.0);
        let device_id = relay.next_device;
        relay.next_device += 1;
        relay
            .teams
            .get_mut(team_id)
            .expect("store")
            .devices
            .push(Device {
                id: device_id,
                name: device_name.to_owned(),
                public_key: public_key.to_vec(),
                live: true,
            });
        device_id
    }

    /// The device ids and keys of the live devices of `team_id`.
    pub fn team_devices(&self, team_id: &str) -> Vec<(u64, Vec<u8>)> {
        lock(&self.shared.0)
            .teams
            .get(team_id)
            .map(|team| {
                team.devices
                    .iter()
                    .filter(|device| device.live)
                    .map(|device| (device.id, device.public_key.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Delete the store `team_id` with its heads and snapshots.
    pub fn remove_team(&self, team_id: &str) {
        let mut relay = lock(&self.shared.0);
        relay.teams.remove(team_id);
        relay.store_teams.remove(team_id);
    }

    /// Whether `team_id` is a team of this relay.
    pub fn has_team(&self, team_id: &str) -> bool {
        lock(&self.shared.0).teams.contains_key(team_id)
    }

    /// The current version of the team `team_id` (0 without a copy or without the team).
    pub fn version_of(&self, team_id: &str) -> u64 {
        lock(&self.shared.0)
            .teams
            .get(team_id)
            .map_or(0, Team::version)
    }

    /// The heads of the team `team_id`, oldest first.
    pub fn heads_of(&self, team_id: &str) -> Vec<StoredHead> {
        lock(&self.shared.0)
            .teams
            .get(team_id)
            .map(|team| team.heads.clone())
            .unwrap_or_default()
    }

    /// The check of a device link of a store ([`StoreGuard`]).
    pub fn set_store_guard(&self, guard: StoreGuard) {
        lock(&self.shared.0).store_guard = Some(guard);
    }
    pub fn set_store_sync_verifier(&self, verifier: StoreSyncVerifier) {
        lock(&self.shared.0).store_sync_verifier = Some(verifier);
    }

    /// The ids of the Connect teams that the relay made.
    pub fn connect_teams(&self) -> Vec<String> {
        lock(&self.shared.0)
            .connect_keys
            .values()
            .cloned()
            .collect()
    }
    pub fn support_connect_recovery(&self) {
        lock(&self.shared.0).connect_recovery = true;
    }

    pub fn team_code(&self) -> String {
        let mut relay = lock(&self.shared.0);
        relay.next_secret += 1;
        let code = format!("apassy_tcd_{}", secret_hex(relay.next_secret));
        relay.team_codes.push(code.clone());
        code
    }

    /// The origin that the challenge reports (a relay behind another address).
    pub fn set_origin(&self, origin: &str) {
        lock(&self.shared.0).origin = origin.to_owned();
    }

    /// The seconds that each new access token lasts (the relay's: 900).
    pub fn set_token_lifetime(&self, seconds: u64) {
        lock(&self.shared.0).token_seconds = seconds;
    }

    /// The size limit of a push (`sync_bytes`).
    pub fn set_max_bytes(&self, bytes: u64) {
        lock(&self.shared.0).max_bytes = bytes;
    }

    /// Run `hook` when the next push arrives, before the relay looks at it: another Mac
    /// pushes in the middle.
    pub fn on_next_put(&self, hook: impl FnOnce() + Send + 'static) {
        lock(&self.shared.0).before_put = Some(Box::new(hook));
    }

    /// Run `hook` after the relay made the next answer of `GET /v1/feed/actions` that
    /// holds an action, before it sends it: the Mac locks while the answer is on its way.
    pub fn on_next_actions(&self, hook: impl FnOnce() + Send + 'static) {
        lock(&self.shared.0).after_actions = Some(Box::new(hook));
    }

    /// Answer each request that starts with `prefix` (`"GET /v1/sync/snapshot"`) after
    /// `delay`: a slow transfer.
    pub fn delay(&self, prefix: &str, delay: Duration) {
        lock(&self.shared.0).delays.push((prefix.to_owned(), delay));
    }

    /// Hold each request that starts with `prefix` before the answer until the returned
    /// gate is released, or at most `most`: a slow transfer that the test ends.
    pub fn hold(&self, prefix: &str, most: Duration) -> Arc<Hold> {
        let hold = Arc::new(Hold::new(most));
        lock(&self.shared.0)
            .holds
            .push((prefix.to_owned(), Arc::clone(&hold)));
        hold
    }

    /// Fail the next `count` requests that start with `prefix` with `status`: 502 is a
    /// text body (a Worker without a relay), 429 has `Retry-After: 2`, others a JSON
    /// error.
    pub fn fail_next(&self, prefix: &str, count: usize, status: u16) {
        lock(&self.shared.0)
            .failures
            .push((prefix.to_owned(), count, status));
    }

    /// Do the next `count` requests that start with `prefix`, then close the connection
    /// without an answer: the answer is lost on the network.
    pub fn lose_next_answers(&self, prefix: &str, count: usize) {
        lock(&self.shared.0)
            .lost_answers
            .push((prefix.to_owned(), count));
    }

    /// Answer every long poll at once, as the relay does for a second poll of one
    /// device or while it stops.
    pub fn answer_polls_at_once(&self, at_once: bool) {
        lock(&self.shared.0).polls_at_once = at_once;
    }

    /// Damage the stored bytes of `version`: its head no longer matches them.
    pub fn corrupt_snapshot(&self, version: u64) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        let bytes = team.snapshots.get_mut(&version).expect("snapshot");
        bytes[0] ^= 0xff;
    }

    /// The receipts of the only team: device id and the version it merged.
    pub fn receipts(&self) -> BTreeMap<u64, u64> {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id].receipts.clone()
    }

    /// The pending links of the only team.
    pub fn pending_links(&self) -> usize {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id]
            .links
            .iter()
            .filter(|link| link.state == LinkState::Pending)
            .count()
    }

    /// Each request so far: `METHOD path`.
    pub fn log(&self) -> Vec<String> {
        lock(&self.shared.0).log.clone()
    }

    /// The `since` of the last head request (`GET /v1/sync/head?since=N`).
    pub fn last_since(&self) -> Option<u64> {
        lock(&self.shared.0).last_since
    }

    /// The number of requests that start with `prefix` (`"PUT /v1/sync/snapshot"`).
    pub fn count(&self, prefix: &str) -> usize {
        self.log()
            .iter()
            .filter(|line| line.starts_with(prefix))
            .count()
    }

    /// The only team.
    fn team_id(&self) -> String {
        lock(&self.shared.0)
            .teams
            .keys()
            .next()
            .cloned()
            .expect("a team")
    }

    /// The current version of the only team.
    pub fn version(&self) -> u64 {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id].version()
    }

    /// The heads of the only team, oldest first.
    pub fn heads(&self) -> Vec<StoredHead> {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id].heads.clone()
    }

    /// The store `team_id` serves the chain of its head view only from `version` on: the
    /// heads below are kept, and no device can read them.
    pub fn cut_chain_below(&self, team_id: &str, version: u64) {
        lock(&self.shared.0)
            .teams
            .get_mut(team_id)
            .expect("store")
            .cut_below = version;
    }

    /// The store `team_id` after the relay dropped its heads below `version`, as the
    /// maintenance of a long-lived store does: the head answer starts its chain and its
    /// `kept_from` there.
    pub fn prune_store_below(&self, team_id: &str, version: u64) {
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(team_id).expect("store");
        team.heads.retain(|head| head.version >= version);
        team.snapshots.retain(|stored, _| *stored >= version);
    }

    /// The store `team_id` restored from an older backup: every head after `version` goes.
    pub fn roll_back_store(&self, team_id: &str, version: u64) {
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(team_id).expect("store");
        team.heads.retain(|head| head.version <= version);
        team.snapshots.retain(|stored, _| *stored <= version);
    }

    /// A relay restored from an older backup: every head after `version` goes.
    pub fn roll_back_to(&self, version: u64) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        team.heads.retain(|head| head.version <= version);
        team.snapshots.retain(|stored, _| *stored <= version);
    }

    /// A forged history: the heads from `heads[0].version` on are replaced, with their
    /// snapshots. The heads are trusted as they are.
    pub fn replace_from(&self, heads: Vec<(StoredHead, Vec<u8>)>) {
        let id = self.team_id();
        let first = heads.first().expect("a head").0.version;
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        team.heads.retain(|head| head.version < first);
        team.snapshots.retain(|stored, _| *stored < first);
        for (head, bytes) in heads {
            team.snapshots.insert(head.version, bytes);
            team.heads.push(head);
        }
        self.shared.1.notify_all();
    }

    /// A forged history of the store `team_id`: the heads from `heads[0].version` on are
    /// replaced, with their snapshots. The heads are trusted as they are.
    pub fn replace_store_from(&self, team_id: &str, heads: Vec<(StoredHead, Vec<u8>)>) {
        let first = heads.first().expect("a head").0.version;
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(team_id).expect("store");
        team.heads.retain(|head| head.version < first);
        team.snapshots.retain(|stored, _| *stored < first);
        for (head, bytes) in heads {
            team.snapshots.insert(head.version, bytes);
            team.heads.push(head);
        }
        self.shared.1.notify_all();
    }

    /// The body of each request that had one, in the order they came (a snapshot push
    /// is read as lossy text).
    pub fn request_bodies(&self) -> Vec<String> {
        lock(&self.shared.0).bodies.clone()
    }

    /// Expire every open question of every team now: its `expires_at` is the present, its
    /// state `expired`, and it gets a new `seq`. The long polls wake.
    pub fn expire_questions(&self) {
        let mut relay = lock(&self.shared.0);
        for team in relay.teams.values_mut() {
            let at = now();
            for index in 0..team.questions.len() {
                if team.questions[index].state == "open" {
                    team.question_seq += 1;
                    let question = &mut team.questions[index];
                    question.expires_at = at;
                    question.state = "expired".to_owned();
                    question.seq = team.question_seq;
                }
            }
        }
        drop(relay);
        self.shared.1.notify_all();
    }

    /// The state (`open`, `settled`, `expired`) of the question `qid` in any team.
    pub fn question_state(&self, qid: &str) -> Option<String> {
        lock(&self.shared.0)
            .teams
            .values()
            .flat_map(|team| team.questions.iter())
            .find(|question| question.qid == qid)
            .map(|question| question.state.clone())
    }

    /// The number of answers stored for the question `qid` (0 when it is unknown).
    pub fn answer_count(&self, qid: &str) -> usize {
        lock(&self.shared.0)
            .teams
            .values()
            .flat_map(|team| team.questions.iter())
            .find(|question| question.qid == qid)
            .map_or(0, |question| question.answers.len())
    }

    /// The number of questions posted in all teams.
    pub fn questions_posted(&self) -> usize {
        lock(&self.shared.0)
            .teams
            .values()
            .map(|team| team.questions.len())
            .sum()
    }

    /// The push tokens of every team: team id, device id, and the body of the `PUT`.
    pub fn push_tokens(&self) -> Vec<(String, u64, Value)> {
        lock(&self.shared.0)
            .teams
            .iter()
            .flat_map(|(team_id, team)| {
                team.push_tokens
                    .iter()
                    .map(move |(device, body)| (team_id.clone(), *device, body.clone()))
            })
            .collect()
    }

    /// The shortest time between two accepted feeds of one device (the relay's: 10 s).
    pub fn set_feed_every(&self, every: Duration) {
        lock(&self.shared.0).feed_every = every;
    }

    /// Act as a Worker older than relay-feed-v1: a `PUT /v1/feed` body over `limit`
    /// bytes gets `413`.
    pub fn set_feed_body_limit(&self, limit: Option<usize>) {
        lock(&self.shared.0).feed_body_limit = limit;
    }

    /// The next `count` feed reads (`GET /v1/feed`) get `403 feed_rate`, as from a relay
    /// whose read budget of the minute the device used up (relay-feed-v1 section 10.2).
    pub fn rate_feed_reads(&self, count: usize) {
        lock(&self.shared.0).feed_rate_next = count;
    }

    /// Act as a relay without team schema 6: every `/v1/feed` route answers `404`.
    pub fn set_no_feed(&self, no_feed: bool) {
        lock(&self.shared.0).no_feed = no_feed;
    }

    /// The stored feed of `device_id` in the only team: its `seq`, `key_id`, nonce, and
    /// ciphertext (b64u text).
    pub fn feed_of(&self, device_id: u64) -> Option<(u64, String, String, String)> {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id]
            .feeds
            .get(&device_id)
            .map(|feed| {
                (
                    feed.seq,
                    feed.key_id.clone(),
                    feed.nonce.clone(),
                    feed.ciphertext.clone(),
                )
            })
    }

    /// A stored feed of `device_id` with another `seq`: a relay that serves it with a
    /// `seq` that the Mac did not choose, or a feed of an earlier run with a clock ahead.
    pub fn set_feed_seq(&self, device_id: u64, seq: u64) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        team.feed_change += 1;
        let change = team.feed_change;
        if let Some(feed) = team.feeds.get_mut(&device_id) {
            feed.seq = seq;
            feed.change = change;
        }
        drop(relay);
        self.shared.1.notify_all();
    }

    /// A relay that works with a holder of the question key serves another envelope as
    /// the feed of `device_id`, at the `seq` that it stores: one that this holder sealed
    /// with the key, the AAD of that device and `seq`, and false content. The long polls
    /// wake.
    pub fn plant_feed(&self, device_id: u64, key_id: &str, nonce: &str, ciphertext: &str) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        team.feed_change += 1;
        let change = team.feed_change;
        let feed = team.feeds.get_mut(&device_id).expect("a feed");
        feed.key_id = key_id.to_owned();
        feed.nonce = nonce.to_owned();
        feed.ciphertext = ciphertext.to_owned();
        feed.change = change;
        drop(relay);
        self.shared.1.notify_all();
    }

    /// A hostile relay replays the action `action_id`: open again, with a new `seq` and
    /// without its settle. The long polls wake.
    pub fn reopen_feed_action(&self, action_id: &str) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        team.feed_action_seq += 1;
        let seq = team.feed_action_seq;
        if let Some(action) = team
            .feed_actions
            .iter_mut()
            .find(|action| action.action_id == action_id)
        {
            action.seq = seq;
            action.state = "open".to_owned();
            action.outcome = None;
            action.settled_at = None;
            action.settle = None;
            action.expires_at = now() + 300;
        }
        drop(relay);
        self.shared.1.notify_all();
    }

    /// At most `page` feeds in one answer of `GET /v1/feed`, then `more: true` (section
    /// 10.4). `None`: every feed.
    pub fn set_feed_page(&self, page: Option<usize>) {
        lock(&self.shared.0).feed_page = page;
    }

    /// A hostile relay answers every `PUT /v1/feed` with `409 seq_not_newer`.
    pub fn set_feed_not_newer(&self, not_newer: bool) {
        lock(&self.shared.0).feed_not_newer = not_newer;
    }

    /// A hostile relay keeps the `seq` of the feed of `device_id` and serves other
    /// bytes with it: the envelope of another feed (its ciphertext with one bit flipped).
    pub fn swap_feed_bytes(&self, device_id: u64) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        team.feed_change += 1;
        let change = team.feed_change;
        let feed = team.feeds.get_mut(&device_id).expect("a feed");
        let mut bytes = decode_b64u(&feed.ciphertext).expect("b64u");
        bytes[0] ^= 1;
        feed.ciphertext = encode_b64u(&bytes);
        feed.change = change;
        drop(relay);
        self.shared.1.notify_all();
    }

    /// A hostile relay puts `count` open actions to `to_device` "from" `from_device`
    /// whose envelopes open with no key: random bytes. Returns their ids.
    pub fn inject_garbage_actions(
        &self,
        to_device: u64,
        from_device: u64,
        count: usize,
    ) -> Vec<String> {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        let at = now();
        let mut ids = Vec::new();
        for index in 0..count {
            let digest = sha256_hex(format!("garbage-{index}-{at}").as_bytes());
            let mut raw = [0u8; 16];
            for (byte, pair) in raw.iter_mut().zip(digest.as_bytes().chunks(2)) {
                *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            let action_id = encode_b64u(&raw);
            team.feed_action_seq += 1;
            team.feed_actions.push(FakeAction {
                action_id: action_id.clone(),
                seq: team.feed_action_seq,
                from_device,
                to_device,
                key_id: "630dcd2966c43366".to_owned(),
                nonce: encode_b64u(&raw[..12]),
                ciphertext: encode_b64u(digest.as_bytes()),
                created_at: at,
                expires_at: at + 300,
                state: "open".to_owned(),
                outcome: None,
                settled_at: None,
                settle: None,
            });
            ids.push(action_id);
        }
        drop(relay);
        self.shared.1.notify_all();
        ids
    }

    /// A hostile relay serves a damaged copy of the open action `action_id` first: the
    /// copy gets the next `seq`, and the real one the `seq` after it.
    pub fn bad_copy_first(&self, action_id: &str) {
        let id = self.team_id();
        let mut relay = lock(&self.shared.0);
        let team = relay.teams.get_mut(&id).expect("team");
        let at = team
            .feed_actions
            .iter()
            .position(|action| action.action_id == action_id)
            .expect("the action");
        let mut bad = team.feed_actions[at].clone();
        let mut bytes = decode_b64u(&bad.ciphertext).expect("b64u");
        bytes[0] ^= 1;
        bad.ciphertext = encode_b64u(&bytes);
        team.feed_action_seq += 1;
        bad.seq = team.feed_action_seq;
        team.feed_action_seq += 1;
        team.feed_actions[at].seq = team.feed_action_seq;
        team.feed_actions.insert(at, bad);
        drop(relay);
        self.shared.1.notify_all();
    }

    /// The state and the clear outcome of the action `action_id`.
    pub fn feed_action_state(&self, action_id: &str) -> Option<(String, Option<String>)> {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id]
            .feed_actions
            .iter()
            .find(|action| action.action_id == action_id)
            .map(|action| (action.state.clone(), action.outcome.clone()))
    }

    /// The live device ids of the only team.
    pub fn devices(&self) -> Vec<u64> {
        let id = self.team_id();
        lock(&self.shared.0).teams[&id]
            .devices
            .iter()
            .filter(|device| device.live)
            .map(|device| device.id)
            .collect()
    }
}

impl Drop for FakeRelay {
    fn drop(&mut self) {
        lock(&self.shared.0).stopped = true;
        self.shared.1.notify_all();
        // Wake the accept loop so that it sees the stop.
        let _ = TcpStream::connect(self.url.trim_start_matches("http://"));
    }
}

/// One request.
struct Incoming {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Incoming {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

/// An answer: a status, headers, and a body.
struct Outgoing {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn ok(result: Value) -> Outgoing {
    Outgoing {
        status: 200,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(&json!({"ok": true, "result": result})).unwrap(),
    }
}

fn fail(status: u16, code: &str) -> Outgoing {
    Outgoing {
        status,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(
            &json!({"ok": false, "error": {"code": code, "message": format!("synthetic {code}")}}),
        )
        .unwrap(),
    }
}

fn read_request(stream: &TcpStream) -> Option<Incoming> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.trim_end().split(' ');
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 || line == "\r\n" {
            break;
        }
        let (name, value) = line.trim_end().split_once(':')?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).ok()?;
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), query),
        None => (target.clone(), ""),
    };
    let query = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    Some(Incoming {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn handle(shared: &Arc<(Mutex<Relay>, Condvar)>, mut stream: TcpStream) {
    let Some(request) = read_request(&stream) else {
        return;
    };
    let line = format!("{} {}", request.method, request.path);
    let (delay, hold, failure, lost) = {
        let mut relay = lock(&shared.0);
        relay.log.push(line.clone());
        if !request.body.is_empty() {
            relay
                .bodies
                .push(String::from_utf8_lossy(&request.body).into_owned());
        }
        let lost = relay
            .lost_answers
            .iter_mut()
            .find(|(prefix, left)| *left > 0 && line.starts_with(prefix.as_str()))
            .map(|(_, left)| *left -= 1)
            .is_some();
        let delay = relay
            .delays
            .iter()
            .find(|(prefix, _)| line.starts_with(prefix.as_str()))
            .map(|(_, delay)| *delay);
        let hold = relay
            .holds
            .iter()
            .find(|(prefix, hold)| line.starts_with(prefix.as_str()) && !hold.is_released())
            .map(|(_, hold)| Arc::clone(hold));
        let mut failure = relay
            .failures
            .iter_mut()
            .find(|(prefix, left, _)| *left > 0 && line.starts_with(prefix.as_str()))
            .map(|(_, left, status)| {
                *left -= 1;
                *status
            });
        if failure.is_none() && line == "GET /v1/feed" && relay.feed_rate_next > 0 {
            relay.feed_rate_next -= 1;
            failure = Some(FEED_RATE);
        }
        (delay, hold, failure, lost)
    };
    if let Some(hold) = hold {
        hold.pass();
    }
    if let Some(delay) = delay {
        std::thread::sleep(delay);
    }
    let answer = match failure {
        Some(502) => Outgoing {
            status: 502,
            headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
            body: b"relay unreachable".to_vec(),
        },
        Some(429) => {
            let mut answer = fail(429, "rate_limited");
            answer
                .headers
                .push(("Retry-After".to_owned(), "2".to_owned()));
            answer
        }
        Some(503) => fail(503, "busy"),
        Some(FEED_RATE) => fail(403, "feed_rate"),
        Some(FREE_CONNECT_ENDED) => fail(410, "free_connect_ended"),
        Some(HOSTED_RETIRED) => fail(410, "hosted_retired"),
        Some(status) => fail(status, "relay_error"),
        None => route(shared, &request),
    };
    if line == "GET /v1/feed/actions"
        && String::from_utf8_lossy(&answer.body).contains("\"action_id\"")
    {
        let hook = lock(&shared.0).after_actions.take();
        if let Some(hook) = hook {
            hook();
        }
    }
    if lost {
        return;
    }
    let mut head = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        answer.status,
        answer.body.len()
    );
    for (name, value) in &answer.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&answer.body);
    let _ = stream.flush();
}

/// The team and the device of the bearer token, when the device is live.
fn caller(relay: &Relay, request: &Incoming) -> Option<(String, u64)> {
    let token = request.header("authorization")?.strip_prefix("Bearer ")?;
    let (team, device) = relay.tokens.get(token)?.clone();
    relay.teams.get(&team)?.device(device)?;
    Some((team, device))
}

/// The signers of `devices`: the key, and for a removed device the newest version it
/// pushed.
fn signers(team: &Team, devices: &[u64]) -> Vec<Value> {
    let mut ids = devices.to_vec();
    ids.sort_unstable();
    ids.dedup();
    ids.iter()
        .filter_map(|id| team.devices.iter().find(|device| device.id == *id))
        .map(|device| {
            let mut signer = json!({"device_id": device.id,
                                    "public_key": encode_b64u(&device.public_key)});
            if !device.live {
                signer["removed"] = json!(true);
                if let Some(last) = team
                    .heads
                    .iter()
                    .filter(|head| head.device_id == device.id)
                    .map(|head| head.version)
                    .max()
                {
                    signer["last_version"] = json!(last);
                }
            }
            signer
        })
        .collect()
}

fn head_view(team: &Team, since: u64) -> Value {
    let version = team.version();
    let receipts: Vec<Value> = team
        .receipts
        .iter()
        .map(|(device, merged)| json!({"device_id": device, "device_name": "", "version": merged, "at": now()}))
        .collect();
    let Some(current) = team.heads.last() else {
        return json!({"version": 0, "chain": [], "receipts": receipts});
    };
    let page: Vec<&StoredHead> = team
        .heads
        .iter()
        .filter(|head| head.version > since && head.version >= team.cut_below)
        .take(if team.authority.is_some() || team.strict_store {
            256
        } else {
            1000
        })
        .collect();
    let mut signed: Vec<u64> = page.iter().map(|head| head.device_id).collect();
    signed.push(current.device_id);
    let chain: Vec<Value> = page
        .iter()
        .map(|head| {
            json!({"version": head.version, "head": encode_b64u(head.text.as_bytes()),
                   "signature": encode_b64u(&head.signature), "device_id": head.device_id,
                   "pushed_at": now()})
        })
        .collect();
    let mut view = json!({
        "version": version,
        "head": encode_b64u(current.text.as_bytes()),
        "signature": encode_b64u(&current.signature),
        "device_id": current.device_id,
        "device_name": "",
        "pushed_at": now(),
        "chain": chain,
        "receipts": receipts,
        "signers": signers(team, &signed),
    });
    if let Some(first) = page.first() {
        view["chain_from"] = json!(first.version);
    }
    if let Some(oldest) = team.heads.first() {
        view["kept_from"] = json!(oldest.version);
    }
    view
}

fn device_view(device: &Device, current: u64) -> Value {
    json!({"id": device.id, "member_id": 1, "member_name": "owner", "name": device.name,
           "public_key": encode_b64u(&device.public_key), "key_holder": device.id == 1,
           "created_at": now(), "last_seen_at": now(), "current": device.id == current})
}

fn route(shared: &Arc<(Mutex<Relay>, Condvar)>, request: &Incoming) -> Outgoing {
    let (mutex, changed) = &**shared;
    let segments: Vec<&str> = request.path.trim_start_matches('/').split('/').collect();
    match (request.method.as_str(), segments.as_slice()) {
        ("POST", ["v1", "connect", "challenge"]) => {
            let body = request.json();
            let mut relay = lock(mutex);
            if !relay.connect_recovery {
                return fail(404, "not_found");
            }
            let Some(public) = body["public_key"].as_str().and_then(decode_b64u) else {
                return fail(400, "invalid_request");
            };
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).expect("synthetic nonce");
            let nonce = encode_b64u(&bytes);
            relay.connect_nonces.insert(nonce.clone(), public);
            let mut result = json!({"nonce":nonce, "origin":relay.origin, "expires_at": now()+60});
            if let Some(patch) = &relay.connect_challenge_patch {
                for (key, value) in patch.as_object().expect("test object") {
                    result[key] = value.clone();
                }
            }
            ok(result)
        }
        ("POST", ["v1", "teams"] | ["v1", "connect"]) => {
            let body = request.json();
            let mut relay = lock(mutex);
            let connect = request.path == "/v1/connect";
            let Some(public_text) = body["public_key"].as_str() else {
                return fail(400, "invalid_request");
            };
            let Some(public_key) = decode_b64u(public_text) else {
                return fail(400, "invalid_request");
            };
            if connect {
                if body["standalone_sync"] == true {
                    let Ok(root) =
                        serde_json::from_value::<RootProposal>(body["standalone_root"].clone())
                    else {
                        return fail(400, "invalid_request");
                    };
                    if !super::relay_api::standalone_bootstrap::verify_codeless_bootstrap(
                        &root,
                        public_text,
                        body["team"].as_str().unwrap_or_default(),
                        body["device_name"].as_str().unwrap_or_default(),
                        body["recovery_nonce"].as_str(),
                        body["standalone_signature"].as_str().unwrap_or_default(),
                    ) {
                        return fail(401, "unauthenticated");
                    }
                    if let Some(team_id) = relay.connect_keys.get(&public_key) {
                        if relay.teams[team_id].standalone_root.as_ref() != Some(&root) {
                            return fail(409, "connect_key_used");
                        }
                    }
                }
                let mut message =
                    format!("apassy-relay connect v1\0{}\0{public_text}", relay.origin)
                        .into_bytes();
                if let Some(nonce) = body["recovery_nonce"].as_str() {
                    if !relay.connect_recovery
                        || relay.connect_nonces.remove(nonce).as_deref() != Some(&public_key)
                    {
                        return fail(401, "unauthenticated");
                    }
                    message.extend_from_slice(b"\0recovery\0");
                    message.extend_from_slice(nonce.as_bytes());
                }
                let signature = body["signature"]
                    .as_str()
                    .and_then(decode_b64u)
                    .unwrap_or_default();
                if body["v"] != 1 || !verify(&public_key, &message, &signature) {
                    return fail(400, "invalid_request");
                }
                if let Some(team_id) = relay.connect_keys.get(&public_key) {
                    if body["recovery_nonce"].is_string() {
                        let device_id = relay.teams[team_id].devices[0].id;
                        return ok(
                            json!({"team_id":team_id, "device_id":device_id, "kind":"connect"}),
                        );
                    }
                    return fail(409, "connect_key_used");
                }
                if body["recovery_nonce"].is_string() {
                    return fail(409, "connect_key_used");
                }
            } else {
                let code = body["code"].as_str().unwrap_or_default();
                let Some(at) = relay.team_codes.iter().position(|known| known == code) else {
                    return fail(403, "invite_invalid");
                };
                relay.team_codes.remove(at);
            }
            relay.next_team += 1;
            // A relay team id: `t_` and 10 characters of `a-z2-7`.
            let team_id: String = format!("t_fake{:06}", relay.next_team)
                .chars()
                .map(|ch| match ch.to_digit(10) {
                    Some(digit) => char::from(b'a' + digit as u8),
                    None => ch,
                })
                .collect();
            let device_id = relay.next_device;
            relay.next_device += 1;
            if connect {
                relay
                    .connect_keys
                    .insert(public_key.clone(), team_id.clone());
            }
            let sync_bytes = connect.then_some(relay.connect_sync_bytes);
            relay.teams.insert(
                team_id.clone(),
                Team {
                    sync_bytes,
                    standalone_root: serde_json::from_value(body["standalone_root"].clone()).ok(),
                    name: body["team"].as_str().unwrap_or_default().to_owned(),
                    devices: vec![Device {
                        id: device_id,
                        name: body["device_name"].as_str().unwrap_or_default().to_owned(),
                        public_key,
                        live: true,
                    }],
                    ..Team::default()
                },
            );
            ok(
                json!({"team_id": team_id, "member_id": 1, "device_id": device_id, "kind": if connect { "connect" } else { "operator" }}),
            )
        }
        ("POST", ["v1", "standalone", "retirement", "challenge"]) => {
            if request.header("authorization").is_some() {
                return fail(401, "unauthenticated");
            }
            let Ok(claim) = serde_json::from_slice::<RetirementClaim>(&request.body) else {
                return fail(400, "invalid_request");
            };
            let mut relay = lock(mutex);
            if !claim.valid(&relay.origin) {
                return fail(401, "unauthenticated");
            }
            let time = now();
            relay
                .retirement_nonces
                .retain(|_, (_, expiry)| *expiry > time);
            relay
                .retirement_rates
                .retain(|_, (expiry, _)| *expiry > time);
            let rate_key = claim.rate_key();
            if (relay.retirement_rates.len() >= 1000
                && !relay.retirement_rates.contains_key(&rate_key))
                || relay.retirement_nonces.len() >= 1000
            {
                return fail(503, "busy");
            }
            let count = relay
                .retirement_rates
                .entry(rate_key)
                .or_insert((time + 60, 0));
            if count.1 >= 30 {
                return fail(429, "rate_limited");
            }
            count.1 += 1;
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes).expect("synthetic retirement nonce");
            let nonce = encode_b64u(&bytes);
            relay
                .retirement_nonces
                .insert(nonce.clone(), (claim, time + 60));
            ok(json!({"nonce": nonce, "expires_at": time + 60}))
        }
        ("POST", ["v1", "standalone", "retirement"]) => {
            if request.header("authorization").is_some() {
                return fail(401, "unauthenticated");
            }
            let Ok(proof) = serde_json::from_slice::<RetirementProof>(&request.body) else {
                return fail(400, "invalid_request");
            };
            let claim = RetirementClaim {
                team_id: proof.team_id,
                device_id: proof.device_id,
                public_key: proof.public_key,
                authority_head: proof.authority_head,
            };
            let mut relay = lock(mutex);
            if !claim.valid(&relay.origin) {
                return fail(401, "unauthenticated");
            }
            let time = now();
            let Some((issued, expiry)) = relay.retirement_nonces.get(&proof.nonce) else {
                return fail(401, "unauthenticated");
            };
            if issued != &claim || *expiry <= time || *expiry > time + 60 {
                return fail(401, "unauthenticated");
            }
            relay.retirement_nonces.remove(&proof.nonce);
            let Some(team) = relay
                .teams
                .get(&claim.team_id)
                .filter(|team| !team.strict_store)
            else {
                return fail(401, "unauthenticated");
            };
            let Some(authority) = &team.authority else {
                return fail(401, "unauthenticated");
            };
            if authority
                .writer(claim.device_id)
                .is_none_or(|writer| writer.identity != claim.public_key)
                || !authority.verify_retirement_request(
                    claim.device_id,
                    &claim.authority_head,
                    &proof.nonce,
                    &proof.signature,
                )
            {
                return fail(401, "unauthenticated");
            }
            let Some(device) = team
                .devices
                .iter()
                .find(|device| device.id == claim.device_id)
            else {
                return fail(401, "unauthenticated");
            };
            if device.live {
                return fail(409, "conflict");
            }
            let Some(record) = authority.records().iter().find(|record| matches!(record.record.action, super::relay_api::standalone_authority::Action::Revoke { device_id } if device_id == claim.device_id)) else { return fail(401, "unauthenticated"); };
            ok(json!({"record": record}))
        }
        ("POST", ["v1", "standalone", "authority"]) => {
            let body = request.json();
            let mut relay = lock(mutex);
            let team_id = body["team_id"].as_str().unwrap_or_default();
            let Some(team) = relay.teams.get_mut(team_id) else {
                return fail(401, "unauthenticated");
            };
            let Some(root) = &team.standalone_root else {
                return fail(403, "standalone_enrollment_required");
            };
            let Ok(records) = serde_json::from_value::<Vec<SignedRecord>>(body["records"].clone())
            else {
                return fail(400, "invalid_request");
            };
            let candidate = if let Some(known) = &team.authority {
                let mut next = known.clone();
                if next.apply(&records).is_err() {
                    return fail(409, "conflict");
                }
                next
            } else {
                let Ok(scope) = Scope::new(&root.origin, team_id) else {
                    return fail(400, "invalid_request");
                };
                let Ok(pin) = RootPin::new(scope, root.epoch, &root.root_sha256) else {
                    return fail(400, "invalid_request");
                };
                if pin.root_sha256 != root.root_sha256 {
                    return fail(403, "forbidden");
                }
                let Ok(next) = Authority::bootstrap(pin, &root.root_public_key, &records) else {
                    return fail(403, "forbidden");
                };
                next
            };
            for record in candidate.records() {
                let writer = match &record.record.action {
                    super::relay_api::standalone_authority::Action::Bootstrap {
                        writer, ..
                    }
                    | super::relay_api::standalone_authority::Action::Add { writer } => {
                        Some(writer)
                    }
                    _ => None,
                };
                if let Some(writer) = writer {
                    if !team.devices.iter().any(|d| {
                        d.id == writer.device_id && encode_b64u(&d.public_key) == writer.identity
                    }) {
                        return fail(403, "forbidden");
                    }
                }
            }
            // The signed registry ends sync authority. It does not delete the
            // generic device row: the caller subsequently performs that cleanup
            // through DELETE /devices/{id}, as the real relay does.
            let result = json!({"pin":candidate.pin(), "root_public_key":candidate.root_public_key(), "records":candidate.records()});
            team.authority = Some(candidate);
            changed.notify_all();
            ok(result)
        }
        ("POST", ["v1", "auth", "challenge"]) => {
            if request.header("authorization").is_some() {
                return fail(401, "unauthenticated");
            }
            let body = request.json();
            let mut relay = lock(mutex);
            let team_id = body["team_id"].as_str().unwrap_or_default().to_owned();
            let Some(public_key) = body["public_key"].as_str().and_then(decode_b64u) else {
                return fail(400, "invalid_request");
            };
            let Some(team) = relay.teams.get(&team_id) else {
                return fail(401, "unauthenticated");
            };
            let live = team
                .devices
                .iter()
                .any(|device| device.live && device.public_key == public_key);
            if !live {
                return match team.links.iter().find(|link| link.public_key == public_key) {
                    Some(link) if link.state == LinkState::Pending => fail(403, "join_pending"),
                    Some(link) if link.state == LinkState::Refused => fail(403, "join_refused"),
                    _ => fail(401, "unauthenticated"),
                };
            }
            let standalone = if body["standalone_sync"] == true {
                let Some(authority) = &team.authority else {
                    return fail(403, "standalone_enrollment_required");
                };
                let id = team
                    .devices
                    .iter()
                    .find(|d| d.live && d.public_key == public_key)
                    .unwrap()
                    .id;
                if authority.live_writer(id).is_none() {
                    return fail(403, "standalone_enrollment_required");
                }
                Some((
                    id,
                    authority.head_hash().to_owned(),
                    json!({"pin":authority.pin(),"root_public_key":authority.root_public_key(),"records":authority.records()}),
                ))
            } else {
                None
            };
            relay.next_secret += 1;
            let nonce: Vec<u8> = decode_hex(&secret_hex(relay.next_secret));
            let nonce = encode_b64u(&nonce);
            relay.nonces.insert(nonce.clone(), (team_id, public_key));
            if standalone.is_some() {
                relay.strict_nonces.insert(nonce.clone());
            }
            let origin = relay.origin.clone();
            let mut result = json!({"nonce": nonce, "expires_at": now() + 60, "origin": origin});
            if let Some((id, head, envelope)) = standalone {
                result["device_id"] = json!(id);
                result["authority_head"] = json!(head);
                result["standalone_authority"] = envelope;
            }
            ok(result)
        }
        ("POST", ["v1", "auth", "token"]) => {
            let body = request.json();
            let mut relay = lock(mutex);
            let nonce = body["nonce"].as_str().unwrap_or_default().to_owned();
            let Some((team_id, public_key)) = relay.nonces.remove(&nonce) else {
                return fail(401, "unauthenticated");
            };
            let strict = relay.strict_nonces.remove(&nonce);
            if strict != (body["standalone_sync"] == true) {
                return fail(401, "unauthenticated");
            }
            let public_b64u = encode_b64u(&public_key);
            let message = format!(
                "apassy-relay sign-in v1\0{}\0{team_id}\0{public_b64u}\0{nonce}",
                relay.origin
            );
            let signature = body["signature"]
                .as_str()
                .and_then(decode_b64u)
                .unwrap_or_default();
            if body["team_id"] != json!(team_id)
                || body["public_key"] != json!(public_b64u)
                || !verify(&public_key, message.as_bytes(), &signature)
            {
                return fail(401, "unauthenticated");
            }
            let device_id = relay.teams[&team_id]
                .devices
                .iter()
                .find(|device| device.live && device.public_key == public_key)
                .map(|device| device.id)
                .expect("live device");
            if body["standalone_sync"] == true {
                let Some(authority) = &relay.teams[&team_id].authority else {
                    return fail(403, "standalone_enrollment_required");
                };
                if !authority.verify_login(
                    device_id,
                    &nonce,
                    body["standalone_authority_head"]
                        .as_str()
                        .unwrap_or_default(),
                    body["standalone_signature"].as_str().unwrap_or_default(),
                ) {
                    return fail(401, "unauthenticated");
                }
            }
            relay.next_secret += 1;
            let token = format!("apassy_acc_{team_id}_{}", secret_hex(relay.next_secret));
            relay
                .tokens
                .insert(token.clone(), (team_id.clone(), device_id));
            if strict {
                relay.strict_tokens.insert(token.clone());
            }
            let team = relay.teams[&team_id].name.clone();
            let lifetime = match relay.token_seconds {
                0 => 900,
                seconds => seconds,
            };
            ok(
                json!({"token": token, "expires_at": now() + lifetime, "team_id": team_id,
                      "team": team, "member_id": 1, "member_name": "owner", "role": "owner",
                      "device_id": device_id, "key_holder": device_id == 1}),
            )
        }
        ("POST", ["v1", "devices", "link"]) => {
            if request.header("authorization").is_some() {
                return fail(401, "unauthenticated");
            }
            let body = request.json();
            let mut relay = lock(mutex);
            let code = body["code"].as_str().unwrap_or_default().to_owned();
            let Some(team_id) = code
                .strip_prefix("apassy_lnk_")
                .and_then(|rest| rest.get(..12))
                .map(str::to_owned)
            else {
                return fail(403, "forbidden");
            };
            let Some(public_key) = body["public_key"].as_str().and_then(decode_b64u) else {
                return fail(400, "invalid_request");
            };
            let approval_enrollment = match body.get("approval_enrollment") {
                None | Some(Value::Null) => None,
                Some(value) => match serde_json::from_value::<
                    super::relay_api::ApprovalLinkEnrollment,
                >(value.clone())
                {
                    Ok(enrollment)
                        if enrollment.valid_shape()
                            && serde_json::to_vec(&enrollment).is_ok_and(|bytes| {
                                bytes.len()
                                    <= super::relay_api::ApprovalLinkEnrollment::MAX_JSON_BYTES
                            }) =>
                    {
                        Some(enrollment)
                    }
                    _ => return fail(400, "invalid_request"),
                },
            };
            let device_name = body["device_name"].as_str().unwrap_or_default().to_owned();
            relay.next_link += 1;
            let id = relay.next_link;
            let expiry = relay.link_expiry_override.unwrap_or_else(|| now() + 600);
            let Some(team) = relay.teams.get_mut(&team_id) else {
                return fail(403, "forbidden");
            };
            let Some(at) = team.codes.iter().position(|known| *known == code) else {
                // The same code with the same key again (a retry after a network
                // error) gets the same answer.
                let Some(link) = team.links.iter().find(|link| {
                    link.code == code
                        && link.public_key == public_key
                        && matches!(link.state, LinkState::Pending | LinkState::Confirmed)
                        && link.expires_at > now()
                }) else {
                    return fail(403, "forbidden");
                };
                if link.device_name != device_name
                    || link.approval_enrollment != approval_enrollment
                    || standalone_link_digest(link.standalone_enrollment.as_ref())
                        != standalone_link_digest(body.get("standalone_enrollment"))
                {
                    return fail(409, "conflict");
                }
                if link.state == LinkState::Confirmed {
                    let Some(device) = team
                        .devices
                        .iter()
                        .find(|d| d.public_key == link.public_key && d.live)
                    else {
                        return fail(403, "forbidden");
                    };
                    if team.authority.as_ref().is_some_and(|a| {
                        a.writer(device.id).is_some() && a.live_writer(device.id).is_none()
                    }) {
                        return fail(403, "forbidden");
                    }
                }
                let name = team.name.clone();
                return ok(json!({"id": link.id, "team_id": team_id, "team": name,
                          "safety": link.safety, "expires_at": link.expires_at, "by": "owner"}));
            };
            team.codes.remove(at);
            let safety = safety_words(&team_id, &code, &public_key);
            team.links.push(Link {
                id,
                code: code.clone(),
                device_name,
                public_key,
                safety: safety.clone(),
                state: LinkState::Pending,
                expires_at: expiry,
                standalone_enrollment: body.get("standalone_enrollment").cloned(),
                approval_enrollment,
            });
            let name = team.name.clone();
            ok(
                json!({"id": id, "team_id": team_id, "team": name, "safety": safety,
                      "expires_at": expiry, "by": "owner"}),
            )
        }
        ("POST", ["v1", "devices", "link", "cancel"]) => {
            if request.header("authorization").is_some() {
                return fail(401, "unauthenticated");
            }
            let body = request.json();
            let mut relay = lock(mutex);
            let code = body["code"].as_str().unwrap_or_default().to_owned();
            let public_key = body["public_key"]
                .as_str()
                .and_then(decode_b64u)
                .unwrap_or_default();
            let found = relay.teams.values_mut().find_map(|team| {
                team.links
                    .iter_mut()
                    .find(|link| link.code == code && link.public_key == public_key)
            });
            match found {
                Some(link) if link.state == LinkState::Confirmed => fail(409, "conflict"),
                Some(link) => {
                    link.state = LinkState::Refused;
                    ok(json!({"id": link.id}))
                }
                None => fail(403, "forbidden"),
            }
        }
        (method, ["v1", ..]) => {
            let mut relay = lock(mutex);
            let Some((team_id, device_id)) = caller(&relay, request) else {
                return fail(401, "unauthenticated");
            };
            if segments.get(1) == Some(&"sync") && relay.teams[&team_id].authority.is_some() {
                let strict = request
                    .header("authorization")
                    .and_then(|s| s.strip_prefix("Bearer "))
                    .is_some_and(|token| relay.strict_tokens.contains(token));
                if !strict {
                    return fail(403, "standalone_enrollment_required");
                }
                if relay.teams[&team_id]
                    .authority
                    .as_ref()
                    .is_some_and(|authority| authority.live_writer(device_id).is_none())
                {
                    return fail(401, "unauthenticated");
                }
            }
            match (method, &segments[1..]) {
                ("GET", ["devices"]) => {
                    let team = &relay.teams[&team_id];
                    let devices: Vec<Value> = team
                        .devices
                        .iter()
                        .filter(|device| device.live)
                        .map(|device| device_view(device, device_id))
                        .collect();
                    ok(json!(devices))
                }
                ("DELETE", ["devices", id]) => {
                    let id: u64 = id.parse().unwrap_or(0);
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    // Cleanup cannot itself revoke a strict writer. The preceding
                    // root-signed registry update must already have removed it.
                    if team
                        .authority
                        .as_ref()
                        .is_some_and(|authority| authority.live_writer(id).is_some())
                    {
                        return fail(409, "conflict");
                    }
                    // As the relay: the last device of the (one) owner stays.
                    let others = team
                        .devices
                        .iter()
                        .filter(|device| device.live && device.id != id)
                        .count();
                    if others == 0 {
                        return fail(409, "conflict");
                    }
                    match team
                        .devices
                        .iter_mut()
                        .find(|device| device.id == id && device.live)
                    {
                        Some(device) => {
                            device.live = false;
                            relay.tokens.retain(|_, (_, device)| *device != id);
                            // A revoked device's feed goes at the revocation.
                            let team = relay.teams.get_mut(&team_id).expect("team");
                            if team.feeds.remove(&id).is_some() {
                                team.feed_change += 1;
                            }
                            changed.notify_all();
                            ok(json!({"id": id}))
                        }
                        None => fail(404, "not_found"),
                    }
                }
                // A vault store of an account serves relay sync only, as the relay does
                // (connect-account-v1 section 8): its devices come from the account, never
                // from a device link.
                (_, ["devices", "links", ..]) if relay.store_teams.contains(&team_id) => {
                    fail(403, "forbidden")
                }
                ("POST", ["devices", "links"]) => {
                    relay.next_secret += 1;
                    let code = format!("apassy_lnk_{team_id}_{}", secret_hex(relay.next_secret));
                    relay
                        .teams
                        .get_mut(&team_id)
                        .expect("team")
                        .codes
                        .push(code.clone());
                    ok(
                        json!({"secret": code, "expires_at": relay.link_expiry_override.unwrap_or_else(|| now() + 600)}),
                    )
                }
                ("GET", ["devices", "links"]) => {
                    let links: Vec<Value> = relay.teams[&team_id]
                        .links
                        .iter()
                        .filter(|link| link.state == LinkState::Pending)
                        .map(|link| {
                            json!({"id": link.id, "device_name": link.device_name,
                                   "public_key": encode_b64u(&link.public_key),
                                   "standalone_enrollment": link.standalone_enrollment,
                                   "approval_enrollment": link.approval_enrollment,
                                   "created_at": link.expires_at.saturating_sub(600), "expires_at": link.expires_at})
                        })
                        .collect();
                    ok(json!(links))
                }
                ("POST", ["devices", "links", id, action]) => {
                    let id: u64 = id.parse().unwrap_or(0);
                    let words = request.json()["safety"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    let next = relay.next_device;
                    // A store adds only a device of the account or of its group.
                    let refused = relay
                        .store_guard
                        .clone()
                        .filter(|_| relay.store_teams.contains(&team_id))
                        .zip(
                            relay.teams[&team_id]
                                .links
                                .iter()
                                .find(|link| link.id == id)
                                .map(|link| link.public_key.clone()),
                        )
                        .is_some_and(|(guard, key)| !guard(&team_id, &key, next));
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    let Some(link) = team.links.iter_mut().find(|link| {
                        link.id == id
                            && matches!(link.state, LinkState::Pending | LinkState::Confirmed)
                            && link.expires_at > now()
                    }) else {
                        return fail(409, "conflict");
                    };
                    if *action == "refuse" {
                        if link.state != LinkState::Pending {
                            return fail(409, "conflict");
                        }
                        link.state = LinkState::Refused;
                        return ok(json!({}));
                    }
                    if words != link.safety {
                        return fail(409, "conflict");
                    }
                    if let Some(enrollment) = &link.approval_enrollment {
                        let body = request.json();
                        if enrollment.digest().as_deref()
                            != body["approval_enrollment_digest"].as_str()
                        {
                            return fail(409, "conflict");
                        }
                    }
                    if let Some(digest) =
                        standalone_link_digest(link.standalone_enrollment.as_ref())
                    {
                        if request.json()["approval_enrollment_digest"].as_str()
                            != Some(digest.as_str())
                        {
                            return fail(409, "conflict");
                        }
                    }
                    if link.state == LinkState::Confirmed {
                        return match team
                            .devices
                            .iter()
                            .find(|d| d.public_key == link.public_key && d.live)
                        {
                            Some(d) => ok(device_view(d, 0)),
                            None => fail(409, "conflict"),
                        };
                    }
                    if refused {
                        return fail(403, "not_in_group");
                    }
                    link.state = LinkState::Confirmed;
                    let device = Device {
                        id: next,
                        name: link.device_name.clone(),
                        public_key: link.public_key.clone(),
                        live: true,
                    };
                    let view = device_view(&device, 0);
                    team.devices.push(device);
                    relay.next_device += 1;
                    ok(view)
                }
                ("GET", ["sync", "head"]) => {
                    let since: u64 = request
                        .query
                        .get("since")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    let wait: u64 = request
                        .query
                        .get("wait")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    if wait > 25 {
                        return fail(400, "invalid_request");
                    }
                    relay.last_since = Some(since);
                    if wait > 0 && !relay.polls_at_once {
                        let (guard, _) = changed
                            .wait_timeout_while(relay, Duration::from_secs(wait), |relay| {
                                !relay.stopped && relay.teams[&team_id].version() == since
                            })
                            .unwrap_or_else(PoisonError::into_inner);
                        relay = guard;
                    }
                    ok(head_view(&relay.teams[&team_id], since))
                }
                ("GET", ["sync", "snapshot"]) => {
                    let version: u64 = request
                        .query
                        .get("version")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    let team = &relay.teams[&team_id];
                    let (Some(bytes), Some(head)) = (
                        team.snapshots.get(&version),
                        team.heads.iter().find(|head| head.version == version),
                    ) else {
                        return fail(404, "not_found");
                    };
                    Outgoing {
                        status: 200,
                        headers: vec![
                            (
                                "Content-Type".to_owned(),
                                "application/octet-stream".to_owned(),
                            ),
                            ("ETag".to_owned(), format!("\"{version}\"")),
                            (
                                "X-Apassy-Sync-Head".to_owned(),
                                encode_b64u(head.text.as_bytes()),
                            ),
                            (
                                "X-Apassy-Sync-Signature".to_owned(),
                                encode_b64u(&head.signature),
                            ),
                        ],
                        body: bytes.clone(),
                    }
                }
                ("PUT", ["sync", "snapshot"]) => {
                    if let Some(hook) = relay.before_put.take() {
                        drop(relay);
                        hook();
                        relay = lock(mutex);
                    }
                    put(&mut relay, &team_id, device_id, request, changed)
                }
                ("POST", ["sync", "receipt"]) => {
                    let version = request.json()["version"].as_u64().unwrap_or(0);
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    if team.sync_bytes == Some(0) {
                        return fail(403, "plan_required");
                    }
                    if version > team.version() {
                        return fail(409, "conflict");
                    }
                    team.receipts.insert(device_id, version);
                    ok(json!({"version": version, "at": now()}))
                }
                ("DELETE", ["sync"]) => {
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    let current = team.version();
                    if request.header("if-match") != Some(&format!("\"{current}\"")) {
                        return fail(412, "precondition_failed");
                    }
                    team.heads.clear();
                    team.snapshots.clear();
                    team.receipts.clear();
                    changed.notify_all();
                    ok(json!({"last_version": current}))
                }
                ("POST", ["questions"]) => {
                    post_question(&mut relay, &team_id, device_id, request, changed)
                }
                ("GET", ["questions"]) => {
                    list_questions(relay, &team_id, device_id, request, changed)
                }
                ("POST", ["questions", qid, "answers"]) => {
                    post_answer(&mut relay, &team_id, device_id, qid, request, changed)
                }
                ("GET", ["questions", qid, "answers"]) => {
                    list_answers(relay, &team_id, device_id, qid, request, changed)
                }
                ("POST", ["questions", qid, "settle"]) => {
                    settle_question(&mut relay, &team_id, device_id, qid, request, changed)
                }
                // One token per device, replaced on each call (section 10.8).
                ("PUT", ["push", "token"]) => {
                    let body = request.json();
                    let token_ok = body["token"].as_str().is_some_and(|token| {
                        (32..=200).contains(&token.len())
                            && token
                                .bytes()
                                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    });
                    if !token_ok
                        || !matches!(
                            body["environment"].as_str(),
                            Some("development" | "production")
                        )
                    {
                        return fail(400, "invalid_request");
                    }
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    team.push_tokens.insert(device_id, body);
                    ok(json!({"device_id": device_id, "updated_at": now()}))
                }
                ("DELETE", ["push", "token"]) => {
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    team.push_tokens.remove(&device_id);
                    ok(json!({"device_id": device_id}))
                }
                // A relay without team schema 6 (relay-feed-v1 section 14.2).
                (_, ["feed", ..]) if relay.no_feed => fail(404, "not_found"),
                ("PUT", ["feed"]) => put_feed(&mut relay, &team_id, device_id, request, changed),
                ("GET", ["feed"]) => list_feeds(relay, &team_id, request, changed),
                ("DELETE", ["feed"]) => {
                    let team = relay.teams.get_mut(&team_id).expect("team");
                    if team.feeds.remove(&device_id).is_some() {
                        team.feed_change += 1;
                    }
                    let change = team.feed_change;
                    for action in team
                        .feed_actions
                        .iter_mut()
                        .filter(|action| action.to_device == device_id && action.state == "open")
                    {
                        action.state = "expired".to_owned();
                    }
                    changed.notify_all();
                    ok(json!({"device_id": device_id, "change": change}))
                }
                ("POST", ["feed", "actions"]) => {
                    post_feed_action(&mut relay, &team_id, device_id, request, changed)
                }
                ("GET", ["feed", "actions"]) => {
                    list_feed_actions(relay, &team_id, device_id, request, changed)
                }
                ("POST", ["feed", "actions", action_id, "settle"]) => {
                    settle_feed_action(&mut relay, &team_id, device_id, action_id, request, changed)
                }
                ("GET", ["feed", "actions", action_id]) => {
                    feed_action_status(relay, &team_id, device_id, action_id, request, changed)
                }
                _ => fail(404, "not_found"),
            }
        }
        _ => fail(404, "not_found"),
    }
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap_or(0))
        .collect()
}

/// `PUT /v1/sync/snapshot` with the checks of the contract, in their order.
fn put(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let length = request.body.len() as u64;
    // A Connect team without vault sync: before the size (SPEC 26.4).
    let team_bytes = relay.teams.get(team_id).and_then(|team| team.sync_bytes);
    if team_bytes == Some(0) {
        return fail(403, "plan_required");
    }
    if length > team_bytes.unwrap_or(relay.max_bytes).min(relay.max_bytes) {
        return fail(413, "payload_too_large");
    }
    let account_store = relay.store_teams.contains(team_id);
    let account_verifier = relay.store_sync_verifier.clone();
    let team = relay.teams.get_mut(team_id).expect("team");
    let current = team.version();
    let Some(text) = request
        .header("x-apassy-sync-head")
        .and_then(decode_b64u)
        .and_then(|bytes| String::from_utf8(bytes).ok())
    else {
        return fail(400, "invalid_request");
    };
    let Some(signature) = request
        .header("x-apassy-sync-signature")
        .and_then(decode_b64u)
    else {
        return fail(400, "invalid_request");
    };
    let Some(fields) = HeadFields::parse_v2(&text).or_else(|| HeadFields::parse(&text)) else {
        return fail(400, "invalid_request");
    };
    if request.header("if-match") != Some(&format!("\"{current}\"")) {
        let mut answer = fail(412, "precondition_failed");
        answer
            .headers
            .push(("ETag".to_owned(), format!("\"{current}\"")));
        return answer;
    }
    let device = team.device(device_id).cloned().expect("live device");
    let previous = team
        .heads
        .last()
        .map_or(NO_PREVIOUS.to_owned(), StoredHead::hash);
    let same_vault = team.heads.last().is_none_or(|head| {
        HeadFields::parse_v2(&head.text)
            .or_else(|| HeadFields::parse(&head.text))
            .is_some_and(|last| last.vault_id == fields.vault_id)
    });
    let valid_signature = if account_store {
        account_verifier
            .is_some_and(|verify| verify(team_id, device_id, &device.public_key, &text, &signature))
    } else {
        match &team.authority {
            Some(authority) => authority.verify_head(&super::relay_api::SignedHead {
                fields: fields.clone(),
                text: text.clone(),
                signature: signature.clone(),
            }),
            None => verify(&device.public_key, text.as_bytes(), &signature),
        }
    };
    if fields.team_id != team_id
        || fields.device_id != device_id
        || !valid_signature
        || fields.version != current + 1
        || fields.previous != previous
        || !same_vault
        || fields.size != length
        || fields.snapshot_sha256 != sha256_hex(&request.body)
    {
        return fail(403, "sync_head_invalid");
    }
    team.snapshots.insert(fields.version, request.body.clone());
    team.snapshots
        .retain(|version, _| *version + 1 >= fields.version);
    team.heads.push(StoredHead {
        version: fields.version,
        text,
        signature,
        device_id,
    });
    changed.notify_all();
    let mut view = head_view(team, fields.version);
    view["chain"] = json!([]);
    ok(view)
}

/// The ciphertext limits of the contract (section 15): card, answer, settle.
const CARD_BYTES: usize = 32_784;
const ANSWER_BYTES: usize = 8_208;
const SETTLE_BYTES: usize = 1_040;
/// Open questions of a team (`open_questions`) and answers of a device to a question.
const OPEN_QUESTIONS: usize = 20;
/// The open questions of one device and of one member (relay feat/questions 9851d33).
const OPEN_PER_DEVICE: usize = 10;
const OPEN_PER_MEMBER: usize = 15;
const ANSWERS_PER_DEVICE: usize = 3;
/// The answers of one question, of all devices.
const ANSWERS_PER_QUESTION: usize = 20;

type Fields = serde_json::Map<String, Value>;

/// The envelope of a body whose shape is right: texts as they came, and the size of the
/// decoded ciphertext.
struct Envelope {
    key_id: String,
    nonce: String,
    ciphertext: String,
    size: usize,
}

/// Every open question whose time has come becomes `expired`, with a new `seq`.
fn expire_due(team: &mut Team) {
    let at = now();
    for index in 0..team.questions.len() {
        if team.questions[index].state == "open" && at >= team.questions[index].expires_at {
            team.question_seq += 1;
            let question = &mut team.questions[index];
            question.state = "expired".to_owned();
            question.seq = team.question_seq;
        }
    }
}

/// The body as a JSON object with exactly `keys`.
fn exact_object(request: &Incoming, keys: &[&str]) -> Option<Fields> {
    let Value::Object(map) = serde_json::from_slice::<Value>(&request.body).ok()? else {
        return None;
    };
    (map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))).then_some(map)
}

/// `v`, `key_id`, `nonce`, and `ciphertext` of a body, in their forms.
fn envelope(map: &Fields) -> Option<Envelope> {
    if map["v"].as_u64() != Some(1) {
        return None;
    }
    let key_id = map["key_id"].as_str()?;
    if key_id.len() != 16
        || !key_id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let nonce = map["nonce"].as_str()?;
    if decode_b64u(nonce)?.len() != 12 {
        return None;
    }
    let ciphertext = map["ciphertext"].as_str()?;
    let size = decode_b64u(ciphertext)?.len();
    if size == 0 {
        return None;
    }
    Some(Envelope {
        key_id: key_id.to_owned(),
        nonce: nonce.to_owned(),
        ciphertext: ciphertext.to_owned(),
        size,
    })
}

/// A question id: 22 characters of `A-Za-z0-9-_`.
fn valid_qid(qid: &str) -> bool {
    qid.len() == 22
        && qid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// A number of the query: 0 when absent, `None` when it is not a number.
fn query_number(request: &Incoming, name: &str) -> Option<u64> {
    match request.query.get(name) {
        None => Some(0),
        Some(value) => value.parse().ok(),
    }
}

fn question_view(team: &Team, question: &FakeQuestion) -> Value {
    let name = team
        .devices
        .iter()
        .find(|device| device.id == question.device_id)
        .map_or("", |device| device.name.as_str());
    let mut view = json!({
        "qid": question.qid, "seq": question.seq, "to": question.to,
        "from_device_id": question.device_id, "from_device_name": name,
        "key_id": question.key_id, "nonce": question.nonce,
        "ciphertext": question.ciphertext, "created_at": question.created_at,
        "expires_at": question.expires_at, "state": question.state,
    });
    if let (Some(at), Some((key_id, nonce, ciphertext))) = (question.settled_at, &question.settle) {
        view["settled_at"] = json!(at);
        view["settle"] = json!({"key_id": key_id, "nonce": nonce, "ciphertext": ciphertext});
    }
    view
}

/// `POST /v1/questions`.
fn post_question(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let keys = [
        "v",
        "qid",
        "to",
        "expires_at",
        "key_id",
        "nonce",
        "ciphertext",
    ];
    let Some(map) = exact_object(request, &keys) else {
        return fail(400, "invalid_request");
    };
    let Some(card) = envelope(&map) else {
        return fail(400, "invalid_request");
    };
    let at = now();
    let (Some(qid), Some(to), Some(expires_at)) = (
        map["qid"].as_str().filter(|qid| valid_qid(qid)),
        map["to"]
            .as_str()
            .filter(|to| matches!(*to, "member" | "approvers")),
        map["expires_at"]
            .as_u64()
            .filter(|expires| *expires > at + 10 && *expires <= at + 600),
    ) else {
        return fail(400, "invalid_request");
    };
    if card.size > CARD_BYTES {
        return fail(413, "payload_too_large");
    }
    // Questions to the approvers wait for shared vaults: the relay refuses them.
    if to == "approvers" {
        return fail(403, "not_routed");
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_due(team);
    if team.questions.iter().any(|question| question.qid == qid) {
        return fail(409, "conflict");
    }
    let open = team
        .questions
        .iter()
        .filter(|question| question.state == "open")
        .count();
    let of_device = team
        .questions
        .iter()
        .filter(|question| question.state == "open" && question.device_id == device_id)
        .count();
    // One member (the owner) holds every device of the fake.
    if open >= OPEN_QUESTIONS || open >= OPEN_PER_MEMBER || of_device >= OPEN_PER_DEVICE {
        return fail(403, "too_many_questions");
    }
    team.question_seq += 1;
    let seq = team.question_seq;
    team.questions.push(FakeQuestion {
        qid: qid.to_owned(),
        device_id,
        to: to.to_owned(),
        key_id: card.key_id,
        nonce: card.nonce,
        ciphertext: card.ciphertext,
        created_at: at,
        expires_at,
        seq,
        state: "open".to_owned(),
        settled_at: None,
        settle: None,
        answers: Vec::new(),
    });
    changed.notify_all();
    ok(json!({"qid": qid, "seq": seq, "created_at": at, "expires_at": expires_at}))
}

/// Nothing in the list of `device_id` after `since`: the long poll goes on.
fn no_new_question(relay: &mut Relay, team_id: &str, device_id: u64, since: u64) -> bool {
    let Some(team) = relay.teams.get_mut(team_id) else {
        return false;
    };
    expire_due(team);
    !team
        .questions
        .iter()
        .any(|question| question.device_id != device_id && question.seq > since)
}

/// `GET /v1/questions?since=N&wait=S`.
fn list_questions<'a>(
    mut relay: MutexGuard<'a, Relay>,
    team_id: &str,
    device_id: u64,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let (Some(since), Some(wait)) = (
        query_number(request, "since"),
        query_number(request, "wait"),
    ) else {
        return fail(400, "invalid_request");
    };
    if wait > 25 {
        return fail(400, "invalid_request");
    }
    if let Some(team) = relay.teams.get_mut(team_id) {
        expire_due(team);
    }
    if wait > 0 && !relay.polls_at_once {
        let (guard, _) = changed
            .wait_timeout_while(relay, Duration::from_secs(wait), |relay| {
                !relay.stopped && no_new_question(relay, team_id, device_id, since)
            })
            .unwrap_or_else(PoisonError::into_inner);
        relay = guard;
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_due(team);
    let mut list: Vec<&FakeQuestion> = team
        .questions
        .iter()
        .filter(|question| question.device_id != device_id && question.seq > since)
        .collect();
    list.sort_by_key(|question| question.seq);
    let questions: Vec<Value> = list
        .iter()
        .take(100)
        .map(|question| question_view(team, question))
        .collect();
    ok(json!({"seq": team.question_seq, "questions": questions}))
}

/// `POST /v1/questions/{qid}/answers`, with the codes in the order of section 10.2.
fn post_answer(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    qid: &str,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let Some(map) = exact_object(request, &["v", "key_id", "nonce", "ciphertext"]) else {
        return fail(400, "invalid_request");
    };
    let Some(answer) = envelope(&map) else {
        return fail(400, "invalid_request");
    };
    if answer.size > ANSWER_BYTES {
        return fail(413, "payload_too_large");
    }
    let id = relay.next_answer + 1;
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_due(team);
    let Some(question) = team
        .questions
        .iter_mut()
        .find(|question| question.qid == qid)
    else {
        return fail(404, "not_found");
    };
    if question.device_id == device_id {
        return fail(403, "not_routed");
    }
    match question.state.as_str() {
        "settled" => return fail(409, "question_settled"),
        "expired" => return fail(409, "question_expired"),
        _ => {}
    }
    if answer.key_id != question.key_id {
        return fail(400, "invalid_request");
    }
    let given = question
        .answers
        .iter()
        .filter(|stored| stored.device_id == device_id)
        .count();
    if given >= ANSWERS_PER_DEVICE || question.answers.len() >= ANSWERS_PER_QUESTION {
        return fail(403, "too_many_answers");
    }
    let at = now();
    question.answers.push(FakeAnswer {
        id,
        device_id,
        key_id: answer.key_id,
        nonce: answer.nonce,
        ciphertext: answer.ciphertext,
        at,
    });
    relay.next_answer = id;
    changed.notify_all();
    ok(json!({"id": id, "at": at}))
}

/// No answer after `after` and the question still open: the long poll goes on.
fn no_new_answer(relay: &mut Relay, team_id: &str, qid: &str, after: u64) -> bool {
    let Some(team) = relay.teams.get_mut(team_id) else {
        return false;
    };
    expire_due(team);
    team.questions
        .iter()
        .find(|question| question.qid == qid)
        .is_some_and(|question| {
            question.state == "open" && !question.answers.iter().any(|answer| answer.id > after)
        })
}

/// `GET /v1/questions/{qid}/answers?after=N&wait=S`.
fn list_answers<'a>(
    mut relay: MutexGuard<'a, Relay>,
    team_id: &str,
    device_id: u64,
    qid: &str,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let (Some(after), Some(wait)) = (
        query_number(request, "after"),
        query_number(request, "wait"),
    ) else {
        return fail(400, "invalid_request");
    };
    if wait > 25 {
        return fail(400, "invalid_request");
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_due(team);
    let asked = team
        .questions
        .iter()
        .any(|question| question.qid == qid && question.device_id == device_id);
    if !asked {
        return fail(404, "not_found");
    }
    if wait > 0 && !relay.polls_at_once {
        let (guard, _) = changed
            .wait_timeout_while(relay, Duration::from_secs(wait), |relay| {
                !relay.stopped && no_new_answer(relay, team_id, qid, after)
            })
            .unwrap_or_else(PoisonError::into_inner);
        relay = guard;
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_due(team);
    let Some(question) = team.questions.iter().find(|question| question.qid == qid) else {
        return fail(404, "not_found");
    };
    let answers: Vec<Value> = question
        .answers
        .iter()
        .filter(|answer| answer.id > after)
        .map(|answer| {
            json!({"id": answer.id, "device_id": answer.device_id, "member_id": 1,
                   "role": "owner", "key_id": answer.key_id, "nonce": answer.nonce,
                   "ciphertext": answer.ciphertext, "at": answer.at})
        })
        .collect();
    ok(
        json!({"state": question.state, "expires_at": question.expires_at,
              "answers": answers}),
    )
}

/// `POST /v1/questions/{qid}/settle`.
fn settle_question(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    qid: &str,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let Some(map) = exact_object(request, &["v", "key_id", "nonce", "ciphertext"]) else {
        return fail(400, "invalid_request");
    };
    let Some(settle) = envelope(&map) else {
        return fail(400, "invalid_request");
    };
    if settle.size > SETTLE_BYTES {
        return fail(413, "payload_too_large");
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_due(team);
    let Some(index) = team
        .questions
        .iter()
        .position(|question| question.qid == qid && question.device_id == device_id)
    else {
        return fail(404, "not_found");
    };
    let question = &mut team.questions[index];
    let sent = (settle.key_id, settle.nonce, settle.ciphertext);
    match question.state.as_str() {
        "settled" => {
            return if question.settle.as_ref() == Some(&sent) {
                ok(json!({"qid": qid, "state": "settled", "settled_at": question.settled_at}))
            } else {
                fail(409, "question_settled")
            };
        }
        "expired" => return fail(409, "question_expired"),
        _ => {}
    }
    if sent.0 != question.key_id {
        return fail(400, "invalid_request");
    }
    let at = now();
    team.question_seq += 1;
    let question = &mut team.questions[index];
    question.state = "settled".to_owned();
    question.settled_at = Some(at);
    question.settle = Some(sent);
    question.seq = team.question_seq;
    changed.notify_all();
    ok(json!({"qid": qid, "state": "settled", "settled_at": at}))
}

// ---- The feed (relay-feed-v1, section 10). ----

/// The ciphertext limits of relay-feed-v1 section 6.3: feed, action, settle.
const FEED_BYTES: usize = 262_144;
// Exact ciphertext ceiling of the production feed action route: original field
// budget + b64u(APQ2 || ML-DSA-65) - legacy DER text + AEAD tag.
const ACTION_BYTES: usize = 4096 + ((4 + 3309) * 4 + 2) / 3 - 96 + 16;
const FEED_SETTLE_BYTES: usize = 1_040;
const MAX_FEED_SEQ: u64 = 9_007_199_254_740_991;

/// Every open action whose time has come becomes `expired`.
fn expire_actions(team: &mut Team) {
    let at = now();
    for action in &mut team.feed_actions {
        if action.state == "open" && at >= action.expires_at {
            action.state = "expired".to_owned();
        }
    }
}

/// `PUT /v1/feed`, with the codes in the order of section 10.2: 400, 413, 409, 403.
fn put_feed(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    if relay
        .feed_body_limit
        .is_some_and(|limit| request.body.len() > limit)
    {
        return fail(413, "payload_too_large");
    }
    let Some(map) = exact_object(request, &["v", "seq", "key_id", "nonce", "ciphertext"]) else {
        return fail(400, "invalid_request");
    };
    let Some(feed) = envelope(&map) else {
        return fail(400, "invalid_request");
    };
    let Some(seq) = map["seq"]
        .as_u64()
        .filter(|seq| (1..=MAX_FEED_SEQ).contains(seq))
    else {
        return fail(400, "invalid_request");
    };
    if feed.size > FEED_BYTES {
        return fail(413, "payload_too_large");
    }
    if relay.feed_not_newer {
        return fail(409, "seq_not_newer");
    }
    let every = relay.feed_every;
    let team = relay.teams.get_mut(team_id).expect("team");
    if let Some(stored) = team.feeds.get(&device_id) {
        if seq <= stored.seq {
            return fail(409, "seq_not_newer");
        }
        if stored.put_at.elapsed() < every {
            return fail(403, "feed_limit");
        }
    }
    team.feed_change += 1;
    let change = team.feed_change;
    let at = now();
    team.feeds.insert(
        device_id,
        FakeFeed {
            seq,
            change,
            key_id: feed.key_id,
            nonce: feed.nonce,
            ciphertext: feed.ciphertext,
            updated_at: at,
            put_at: std::time::Instant::now(),
        },
    );
    changed.notify_all();
    ok(json!({"device_id": device_id, "seq": seq, "change": change, "updated_at": at}))
}

/// No feed after the change `since`: the long poll goes on.
fn no_new_feed(relay: &Relay, team_id: &str, since: u64) -> bool {
    relay
        .teams
        .get(team_id)
        .is_some_and(|team| !team.feeds.values().any(|feed| feed.change > since))
}

/// `GET /v1/feed?since=N&wait=S`: the feeds of the member (one owner in the fake).
fn list_feeds<'a>(
    mut relay: MutexGuard<'a, Relay>,
    team_id: &str,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let (Some(since), Some(wait)) = (
        query_number(request, "since"),
        query_number(request, "wait"),
    ) else {
        return fail(400, "invalid_request");
    };
    if wait > 25 {
        return fail(400, "invalid_request");
    }
    if wait > 0 && !relay.polls_at_once {
        let (guard, _) = changed
            .wait_timeout_while(relay, Duration::from_secs(wait), |relay| {
                !relay.stopped && no_new_feed(relay, team_id, since)
            })
            .unwrap_or_else(PoisonError::into_inner);
        relay = guard;
    }
    let team = &relay.teams[team_id];
    let mut feeds: Vec<(&u64, &FakeFeed)> = team
        .feeds
        .iter()
        .filter(|(_, feed)| feed.change > since)
        .collect();
    feeds.sort_by_key(|(_, feed)| feed.change);
    let more = relay.feed_page.is_some_and(|page| feeds.len() > page);
    if let Some(page) = relay.feed_page {
        feeds.truncate(page.max(1));
    }
    let present: Vec<u64> = team.feeds.keys().copied().collect();
    let feeds: Vec<Value> = feeds
        .iter()
        .map(|(device, feed)| {
            let name = team
                .devices
                .iter()
                .find(|known| known.id == **device)
                .map_or("", |known| known.name.as_str());
            json!({"device_id": device, "device_name": name, "seq": feed.seq,
                   "change": feed.change, "key_id": feed.key_id, "nonce": feed.nonce,
                   "ciphertext": feed.ciphertext, "updated_at": feed.updated_at})
        })
        .collect();
    ok(json!({"change": team.feed_change, "more": more, "present": present, "feeds": feeds}))
}

/// `POST /v1/feed/actions`: 400, 413, 403 `not_routed`, 404 (no feed), 409 `conflict`.
fn post_feed_action(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let keys = [
        "v",
        "action_id",
        "to_device",
        "key_id",
        "nonce",
        "ciphertext",
    ];
    let Some(map) = exact_object(request, &keys) else {
        return fail(400, "invalid_request");
    };
    let Some(action) = envelope(&map) else {
        return fail(400, "invalid_request");
    };
    let (Some(action_id), Some(to_device)) = (
        map["action_id"].as_str().filter(|id| valid_qid(id)),
        map["to_device"].as_u64(),
    ) else {
        return fail(400, "invalid_request");
    };
    if action.size > ACTION_BYTES {
        return fail(413, "payload_too_large");
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_actions(team);
    if to_device == device_id || team.device(to_device).is_none() {
        return fail(403, "not_routed");
    }
    if !team.feeds.contains_key(&to_device) {
        return fail(404, "not_found");
    }
    if team
        .feed_actions
        .iter()
        .any(|known| known.action_id == action_id)
    {
        return fail(409, "conflict");
    }
    team.feed_action_seq += 1;
    let seq = team.feed_action_seq;
    let at = now();
    team.feed_actions.push(FakeAction {
        action_id: action_id.to_owned(),
        seq,
        from_device: device_id,
        to_device,
        key_id: action.key_id,
        nonce: action.nonce,
        ciphertext: action.ciphertext,
        created_at: at,
        expires_at: at + 300,
        state: "open".to_owned(),
        outcome: None,
        settled_at: None,
        settle: None,
    });
    changed.notify_all();
    ok(json!({"action_id": action_id, "seq": seq, "created_at": at, "expires_at": at + 300}))
}

/// No open action to `device_id` after `after`: the long poll goes on.
fn no_new_action(relay: &mut Relay, team_id: &str, device_id: u64, after: u64) -> bool {
    let Some(team) = relay.teams.get_mut(team_id) else {
        return false;
    };
    expire_actions(team);
    !team
        .feed_actions
        .iter()
        .any(|action| action.to_device == device_id && action.state == "open" && action.seq > after)
}

/// `GET /v1/feed/actions?after=N&wait=S`: the target only.
fn list_feed_actions<'a>(
    mut relay: MutexGuard<'a, Relay>,
    team_id: &str,
    device_id: u64,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let (Some(after), Some(wait)) = (
        query_number(request, "after"),
        query_number(request, "wait"),
    ) else {
        return fail(400, "invalid_request");
    };
    if wait > 25 {
        return fail(400, "invalid_request");
    }
    if wait > 0 && !relay.polls_at_once {
        let (guard, _) = changed
            .wait_timeout_while(relay, Duration::from_secs(wait), |relay| {
                !relay.stopped && no_new_action(relay, team_id, device_id, after)
            })
            .unwrap_or_else(PoisonError::into_inner);
        relay = guard;
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_actions(team);
    let mut open: Vec<&FakeAction> = team
        .feed_actions
        .iter()
        .filter(|action| {
            action.to_device == device_id && action.state == "open" && action.seq > after
        })
        .collect();
    open.sort_by_key(|action| action.seq);
    let actions: Vec<Value> = open
        .iter()
        .take(20)
        .map(|action| {
            json!({"action_id": action.action_id, "seq": action.seq,
                   "from_device_id": action.from_device, "key_id": action.key_id,
                   "nonce": action.nonce, "ciphertext": action.ciphertext,
                   "created_at": action.created_at, "expires_at": action.expires_at})
        })
        .collect();
    ok(json!({"seq": team.feed_action_seq, "actions": actions}))
}

/// `POST /v1/feed/actions/{action_id}/settle`: the target only.
fn settle_feed_action(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    action_id: &str,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let Some(map) = exact_object(request, &["v", "outcome", "key_id", "nonce", "ciphertext"])
    else {
        return fail(400, "invalid_request");
    };
    let Some(settle) = envelope(&map) else {
        return fail(400, "invalid_request");
    };
    let Some(outcome) = map["outcome"]
        .as_str()
        .filter(|outcome| matches!(*outcome, "applied" | "refused" | "stale"))
    else {
        return fail(400, "invalid_request");
    };
    if settle.size > FEED_SETTLE_BYTES {
        return fail(413, "payload_too_large");
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_actions(team);
    let Some(action) = team
        .feed_actions
        .iter_mut()
        .find(|action| action.action_id == action_id && action.to_device == device_id)
    else {
        return fail(404, "not_found");
    };
    let sent = (settle.key_id, settle.nonce, settle.ciphertext);
    match action.state.as_str() {
        "settled" => {
            return if action.settle.as_ref() == Some(&sent)
                && action.outcome.as_deref() == Some(outcome)
            {
                ok(
                    json!({"action_id": action_id, "state": "settled", "outcome": outcome,
                          "settled_at": action.settled_at}),
                )
            } else {
                fail(409, "action_settled")
            };
        }
        "expired" => return fail(409, "action_expired"),
        _ => {}
    }
    let at = now();
    action.state = "settled".to_owned();
    action.outcome = Some(outcome.to_owned());
    action.settled_at = Some(at);
    action.settle = Some(sent);
    changed.notify_all();
    ok(json!({"action_id": action_id, "state": "settled", "outcome": outcome, "settled_at": at}))
}

/// The state of the action `action_id` of the sender `device_id`, after the expiry.
fn sent_action_state(
    relay: &mut Relay,
    team_id: &str,
    device_id: u64,
    action_id: &str,
) -> Option<String> {
    let team = relay.teams.get_mut(team_id)?;
    expire_actions(team);
    team.feed_actions
        .iter()
        .find(|action| action.action_id == action_id && action.from_device == device_id)
        .map(|action| action.state.clone())
}

/// `GET /v1/feed/actions/{action_id}?wait=S`: the sender only.
fn feed_action_status<'a>(
    mut relay: MutexGuard<'a, Relay>,
    team_id: &str,
    device_id: u64,
    action_id: &str,
    request: &Incoming,
    changed: &Condvar,
) -> Outgoing {
    let Some(wait) = query_number(request, "wait").filter(|wait| *wait <= 25) else {
        return fail(400, "invalid_request");
    };
    if sent_action_state(&mut relay, team_id, device_id, action_id).is_none() {
        return fail(404, "not_found");
    }
    if wait > 0 && !relay.polls_at_once {
        let (guard, _) = changed
            .wait_timeout_while(relay, Duration::from_secs(wait), |relay| {
                !relay.stopped
                    && sent_action_state(relay, team_id, device_id, action_id).as_deref()
                        == Some("open")
            })
            .unwrap_or_else(PoisonError::into_inner);
        relay = guard;
    }
    let team = relay.teams.get_mut(team_id).expect("team");
    expire_actions(team);
    let Some(action) = team
        .feed_actions
        .iter()
        .find(|action| action.action_id == action_id && action.from_device == device_id)
    else {
        return fail(404, "not_found");
    };
    let mut view = json!({"action_id": action.action_id, "to_device": action.to_device,
                          "state": action.state, "created_at": action.created_at,
                          "expires_at": action.expires_at});
    if let (Some(outcome), Some(at), Some((key_id, nonce, ciphertext))) =
        (&action.outcome, action.settled_at, &action.settle)
    {
        view["outcome"] = json!(outcome);
        view["settled_at"] = json!(at);
        view["settle"] = json!({"key_id": key_id, "nonce": nonce, "ciphertext": ciphertext});
    }
    ok(view)
}
