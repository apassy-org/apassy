//! The Connect scenes of the tour (`APASSY_TOUR_SCENE`, scripts/screenshots-linux.sh):
//! the real window against the in-process fake Connect of the tests
//! (`tests/common/fake_connect.rs`) and its fake relay, on 127.0.0.1, never the network.
//! The other people and devices are accounts of this process with keys in memory:
//! "Alex" (the owner of a family) and "Ola" (a member). Synthetic names and values only.
//!
//! - `connect-owner`: this computer is Alex's: an account with a family, Ola in it, a
//!   second device. The tour turns on Apassy Connect sync in the window and shares the
//!   vault with Ola; Ola answers here ([`Scene::hook`]).
//! - `connect-member`: this computer is Ola's. Alex shares a vault from this process.
//! - `start-join`: no vault and no account: the start screen › Apassy Connect.
//! - `start-connect`: no vault; this computer is a device of Alex's account, whose
//!   vault is in Apassy Connect.
//! - `connect-links`: this computer is Alex's, an account without a plan: the Share
//!   sheet of a credential and of a folder, a public link made through the owner check,
//!   the refusals of the sheet (the most live links, a relay that sends no e-mail codes,
//!   a relay without the links routes), and Settings › Connect › Public Links with two
//!   links that another vault of this computer made ("Links not in this vault (2)").

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use apassy::broker::SharedVault;
use apassy::broker::approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof};
use apassy::connect::account::{JoinPoll, JoinRequest};
use apassy::connect::link::{LinkOptions, LinkTarget, PendingLink};
use apassy::connect::{
    ConnectAccount, ConnectClient, MemoryKeyStore, ShareLink, ShareNames, SharePeerJoin,
    account_file,
};
use apassy::sync::{RelayConfig, RelaySync};
use apassy::vault::Vault;
use eframe::egui;
use serde_json::json;
use tempfile::TempDir;

use super::fake_connect::{FakeConnect, StoreGuard, StoreRelay, StoreSyncVerifier};
use super::fake_relay::FakeRelay;
use super::{PASS, item_draft};

/// The scenes, in the order of a full run.
pub const SCENES: &[&str] = &[
    "connect-owner",
    "connect-member",
    "start-join",
    "start-connect",
    "connect-recover",
    "connect-links",
];

/// The fake relay keeps the vault stores of the fake Connect, as in tests/common/mod.rs.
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
    fn set_store_sync_verifier(&self, verifier: StoreSyncVerifier) {
        FakeRelay::set_store_sync_verifier(self, verifier);
    }
}

/// An owner check of a person of this process: a scratch vault with the tour passphrase.
struct Owner {
    _dir: TempDir,
    shared: SharedVault,
    gate: OwnerGate,
}

impl Owner {
    fn new() -> Self {
        let dir = TempDir::new().expect("dir");
        let mut vault = Vault::create(&dir.path().join("owner.db"), PASS).expect("vault");
        vault.unlock(PASS).expect("unlock");
        let shared: SharedVault = Arc::new(Mutex::new(Some(vault)));
        let gate = OwnerGate::new(Arc::clone(&shared), None);
        Self {
            _dir: dir,
            shared,
            gate,
        }
    }

    fn proof(&self, action: OwnerAction) -> (OwnerProof, [u8; 32]) {
        let proof = self
            .gate
            .authorize(action, OwnerCheck::passphrase(PASS))
            .expect("owner check");
        let epoch = self
            .shared
            .lock()
            .expect("vault")
            .as_ref()
            .expect("vault")
            .epoch();
        (proof, epoch)
    }
}

/// A device of a person of this process, with its own data folder.
struct Peer {
    dir: TempDir,
    /// The key store of the account: it lives as long as the account.
    _keys: MemoryKeyStore,
    account: ConnectAccount,
    owner: Owner,
}

impl Peer {
    fn data(&self) -> PathBuf {
        self.dir.path().join("Apassy")
    }

    fn id(&self) -> String {
        self.account.state().account_id.clone()
    }
}

/// A scene: the fake services and the people of this process.
pub struct Scene {
    pub connect: FakeConnect,
    _relay: Arc<FakeRelay>,
    /// The other person: Ola in `connect-owner`, Alex in `connect-member` and `start-*`.
    other: Option<Peer>,
    /// The id of the account of this computer.
    this_account: Option<String>,
    /// The store that Alex's vault syncs through, when Alex is in this process.
    team: Option<String>,
    /// The last text that the window copied (the share code of the sheet).
    pub copied: Option<String>,
    /// The share code that Alex made in this process (`connect-member`).
    pub code: Option<ShareLink>,
    /// Ola's answer to the share code of the window (`connect-owner`).
    answer: Option<SharePeerJoin>,
    /// The device link that Alex made for this computer (`start-join`).
    link: Option<apassy::connect::DeviceLink>,
    /// The account id and the recovery code of Alex's account, whose every device is lost,
    /// as the Copy button of a code copies them (`connect-recover`).
    recovery: Option<String>,
}

fn client(connect: &FakeConnect) -> ConnectClient {
    ConnectClient::new(&connect.url).expect("client")
}

/// A person of this process: an account with a key in memory, entitled.
fn peer(connect: &FakeConnect, name: &str, device: &str) -> Peer {
    let dir = TempDir::new().expect("dir");
    let data = dir.path().join("Apassy");
    std::fs::create_dir_all(&data).expect("data");
    let keys = MemoryKeyStore::new();
    let (account, _code) =
        ConnectAccount::create(client(connect), &keys, &account_file(&data), name, device)
            .expect("account");
    connect.entitle(&account.state().account_id);
    Peer {
        dir,
        _keys: keys,
        account,
        owner: Owner::new(),
    }
}

/// The account of this computer, in its data folder, with the key store of the window.
fn this_account(connect: &FakeConnect, data: &Path, name: &str, device: &str) -> ConnectAccount {
    let store = apassy::connect::key_file::platform_store(data).expect("key store");
    let (account, _code) = ConnectAccount::create(
        client(connect),
        store.as_ref(),
        &account_file(data),
        name,
        device,
    )
    .expect("account of this computer");
    connect.entitle(&account.state().account_id);
    account
}

/// Join `device` to the account of `by` (the add of a device: link, join, confirm).
fn join(
    connect: &FakeConnect,
    by: &mut ConnectAccount,
    owner: &Owner,
    store: &dyn apassy::connect::DeviceKeyStore,
    path: &Path,
    device: &str,
    platform: &'static str,
) -> ConnectAccount {
    let link = by.start_link().expect("link");
    let mut request =
        JoinRequest::start_on(client(connect), store, path, link.code(), device, platform)
            .expect("join");
    assert!(matches!(request.poll().expect("poll"), JoinPoll::Waiting));
    let pending = by.pending_joins(&link).expect("pending");
    let id = by.state().account_id.clone();
    let (proof, epoch) = owner.proof(pending[0].owner_action(&id));
    by.confirm_join(&link, &pending[0], proof, &epoch)
        .expect("confirm");
    match request.poll().expect("poll") {
        JoinPoll::Confirmed(joined) => *joined,
        other => panic!("not confirmed: {other:?}"),
    }
}

/// Alex in this process, with a family and the vault "Family" in Apassy Connect.
fn alex_with_store(connect: &FakeConnect) -> (Peer, String) {
    let mut alex = peer(connect, "Alex", "Alex's MacBook Pro");
    connect.make_group(&alex.id(), "family");
    let data = alex.data();
    let vault_path = data.join("vault.db");
    let sync = RelaySync::new(RelayConfig::in_data_dir(
        &data,
        &vault_path,
        &connect.url,
        "vault",
    ));
    let mut vault = Vault::create(&vault_path, PASS).expect("vault");
    vault.unlock(PASS).expect("unlock");
    for title in ["Garden gate code", "Streaming service", "Home router"] {
        vault.add(item_draft(title)).expect("item");
    }
    let team = sync
        .enable_on_connect(&mut vault, &mut alex.account, "Family")
        .expect("enable on Connect")
        .team_id;
    vault.lock().expect("lock");
    (alex, team)
}

/// Set up `name` before the window opens. `None` for a name that is no scene.
pub fn setup(name: &str) -> Option<Scene> {
    if !SCENES.contains(&name) {
        return None;
    }
    let relay = Arc::new(FakeRelay::start());
    let connect = FakeConnect::with_relay(Arc::clone(&relay) as Arc<dyn StoreRelay>);
    // New accounts and joins of the window go to the fake (an account keeps the origin
    // that it was made at).
    apassy::connect::client::set_configured_origin(&connect.url);
    let data = apassy::paths::data_dir();
    std::fs::create_dir_all(&data).expect("data dir");
    let mut scene = Scene {
        connect,
        _relay: relay,
        other: None,
        this_account: None,
        team: None,
        copied: None,
        code: None,
        answer: None,
        link: None,
        recovery: None,
    };
    let connect = &scene.connect;
    match name {
        "connect-owner" => {
            let mut alex = this_account(connect, &data, "Alex", "Linux desktop");
            let a_id = alex.state().account_id.clone();
            connect.make_group(&a_id, "family");
            // A second device of Alex's account: an iPhone.
            let owner = Owner::new();
            let phone = TempDir::new().expect("dir");
            let phone_keys = MemoryKeyStore::new();
            let _phone = join(
                connect,
                &mut alex,
                &owner,
                &phone_keys,
                &account_file(phone.path()),
                "Alex's iPhone",
                "iphone",
            );
            let ola = peer(connect, "Ola", "Ola's MacBook Air");
            connect.add_member(&a_id, &ola.id());
            scene.this_account = Some(a_id);
            scene.other = Some(ola);
            std::mem::forget(phone);
        }
        "connect-member" => {
            let ola = this_account(connect, &data, "Ola", "Linux desktop");
            let o_id = ola.state().account_id.clone();
            let (alex, team) = alex_with_store(connect);
            connect.add_member(&alex.id(), &o_id);
            scene.this_account = Some(o_id);
            scene.team = Some(team);
            scene.other = Some(alex);
        }
        "connect-links" => {
            let mut alex = this_account(connect, &data, "Alex", "Linux desktop");
            let account_id = alex.state().account_id.clone();
            // Two live links of the account that another vault of this computer holds:
            // Settings lists them under "Links not in this vault (2)". The second shows
            // once and lasts a day, so the two rows differ.
            let other = Owner::new();
            let origin = alex.client().origin().to_owned();
            let once = LinkOptions {
                expires_in: 86_400,
                one_time: true,
                ..LinkOptions::default()
            };
            for (title, options) in [("Old router", LinkOptions::default()), ("Lab VPN", once)] {
                let pending = {
                    let mut guard = other.shared.lock().expect("vault");
                    let vault = guard.as_mut().expect("vault");
                    let id = vault.add(item_draft(title)).expect("item").id;
                    PendingLink::prepare(
                        vault,
                        &LinkTarget::Item(id),
                        &origin,
                        &account_id,
                        &options,
                        now(),
                    )
                    .expect("link")
                };
                let (proof, epoch) = other.proof(pending.action());
                alex.create_public_link(pending, proof, &epoch)
                    .map_err(|(error, _)| error)
                    .expect("link of another vault");
            }
            scene.this_account = Some(account_id);
        }
        "start-join" => scene.other = Some(peer(connect, "Alex", "Alex's MacBook Pro")),
        "start-connect" => {
            // Alex's vault goes to Apassy Connect after this computer joined, so its
            // store lists this computer.
            let mut alex = peer(connect, "Alex", "Alex's MacBook Pro");
            let store = apassy::connect::key_file::platform_store(&data).expect("key store");
            let this = join(
                connect,
                &mut alex.account,
                &alex.owner,
                store.as_ref(),
                &account_file(&data),
                "Linux desktop",
                "linux",
            );
            scene.this_account = Some(this.state().account_id.clone());
            scene.other = Some(alex);
        }
        "connect-recover" => {
            // Alex's account with two vault copies at Connect; its only device is lost.
            let dir = TempDir::new().expect("dir");
            let keys = MemoryKeyStore::new();
            let (account, code) = ConnectAccount::create(
                client(connect),
                &keys,
                &account_file(&dir.path().join("Apassy")),
                "Alex",
                "Alex's MacBook Pro",
            )
            .expect("account");
            let id = account.state().account_id.clone();
            let device = account.state().device_id.clone();
            connect.entitle(&id);
            connect.store_without_entry(&id, &device, "t_familyaaaa", "Family");
            connect.store_without_entry(&id, &device, "t_workaaaaaa", "Work");
            connect.revoke(&device);
            scene.recovery = Some(format!(
                "Account ID: {id}\nRecovery Code: {}",
                code.words().as_str()
            ));
        }
        _ => unreachable!(),
    }
    println!("scene {name} on {}", scene.connect.url);
    Some(scene)
}

impl Scene {
    /// A step of the tour that acts for the other person or on the fake (`scene NAME`).
    pub fn hook(&mut self, hook: &str) {
        let names = ShareNames {
            vaults: BTreeMap::new(),
            stores: BTreeMap::new(),
            people: BTreeMap::new(),
        };
        match hook {
            // Ola answers the share code that the window copied.
            "member-answers" => {
                let code = self.copied.clone().expect("the window copied no code");
                let ola = self.other.as_mut().expect("Ola");
                self.answer = Some(ola.account.accept_code(code.trim()).expect("answer"));
            }
            // Ola compares the words and accepts the share.
            "member-accepts" => {
                let ola = self.other.as_mut().expect("Ola");
                let answer = self.answer.take().expect("an answer");
                let action = ola.account.accept_action(&answer, &names).expect("action");
                let (proof, epoch) = ola.owner.proof(action);
                ola.account
                    .accept_share(&answer, &names, proof, &epoch)
                    .expect("accept");
            }
            // Ola joins every vault that is offered.
            "member-joins" => {
                let ola = self.other.as_mut().expect("Ola");
                let status = ola.account.refresh_shares(&[]).expect("refresh");
                let a_id = self.this_account.clone().expect("Alex");
                for offer in &status.offers {
                    let team = offer.team_id.clone();
                    let (proof, epoch) = ola
                        .owner
                        .proof(ola.account.join_action(&team, &a_id, &names));
                    ola.account
                        .join_shared_store(&team, &a_id, &[], &names, proof, &epoch)
                        .expect("join");
                }
            }
            // Alex makes a share code for this computer's account (`connect-member`).
            "owner-shares" => {
                let o_id = self.this_account.clone().expect("Ola");
                let team = self.team.clone().expect("store");
                let alex = self.other.as_mut().expect("Alex");
                self.code = Some(alex.account.start_share(&o_id, &team).expect("share code"));
            }
            // Alex confirms the words of the answer of this computer.
            "owner-confirms" => {
                let alex = self.other.as_mut().expect("Alex");
                let link = self.code.take().expect("a share code");
                let requests = alex.account.share_requests(&link).expect("requests");
                let request = requests.first().expect("an answer of this computer");
                let action = alex
                    .account
                    .share_action(&link, request, &names)
                    .expect("action");
                let (proof, epoch) = alex.owner.proof(action);
                alex.account
                    .confirm_share(&link, request, &names, proof, &epoch)
                    .expect("confirm");
            }
            // Alex makes a link to add this computer to the account (`start-join`).
            "owner-link" => {
                let alex = self.other.as_mut().expect("Alex");
                self.link = Some(alex.account.start_link().expect("link"));
            }
            // Alex sees the join of this computer and confirms it.
            "owner-confirms-join" => {
                let alex = self.other.as_mut().expect("Alex");
                let link = self.link.as_ref().expect("a link");
                let pending = alex.account.pending_joins(link).expect("pending");
                let request = pending.first().expect("the join of this computer");
                let id = alex.id();
                let (proof, epoch) = alex.owner.proof(request.owner_action(&id));
                alex.account
                    .confirm_join(link, request, proof, &epoch)
                    .expect("confirm");
            }
            // Alex puts the vault "Family" in Apassy Connect (`start-connect`).
            "owner-store" => {
                let alex = self.other.as_mut().expect("Alex");
                let data = alex.data();
                let vault_path = data.join("vault.db");
                let sync = RelaySync::new(RelayConfig::in_data_dir(
                    &data,
                    &vault_path,
                    &self.connect.url,
                    "vault",
                ));
                let mut vault = Vault::create(&vault_path, PASS).expect("vault");
                vault.unlock(PASS).expect("unlock");
                vault.add(item_draft("Garden gate code")).expect("item");
                self.team = Some(
                    sync.enable_on_connect(&mut vault, &mut alex.account, "Family")
                        .expect("enable")
                        .team_id,
                );
                vault.lock().expect("lock");
            }
            // The plan of this computer's account in another state.
            "plan-past-due" => self.plan(json!({"plan": "family", "status": "past_due",
                "entitled": true, "interval": "month", "quantity": 4, "renews_at": null,
                "ends_at": null, "grace_until": now() + 7 * 86_400, "read_only_until": null,
                "delete_at": null})),
            "plan-read-only" => self.plan(json!({"plan": "family", "status": "read_only",
                "entitled": false, "interval": "month", "quantity": 4, "renews_at": null,
                "ends_at": null, "grace_until": null, "read_only_until": now() + 55 * 86_400,
                "delete_at": now() + 113 * 86_400})),
            "plan-active" => self.plan(json!({"plan": "family", "status": "active",
                "entitled": true, "interval": "month", "quantity": 4,
                "renews_at": now() + 30 * 86_400, "ends_at": null, "grace_until": null,
                "read_only_until": null, "delete_at": null})),
            // The stores of the account cannot be read (the start screen › Apassy Connect).
            "stores-error" => {
                self.connect
                    .answer_route_error("GET /v1/account/vaults", 503, "unavailable");
            }
            // The refusals of the Share sheet (`connect-links`): the account has its most
            // live links (the one of the window and the two of another vault), ...
            "links-limit" => self.connect.set_link_limit(Some(3)),
            // ... the relay sends no e-mail codes, ...
            "links-no-mail" => {
                self.connect.set_link_limit(Some(25));
                self.connect.set_link_mail(false);
            }
            // ... and a relay without the links routes (a plain 404 on each).
            "links-off" => {
                self.connect.set_link_mail(true);
                self.connect.set_links_marker(false);
                for prefix in ["GET /v1/account/links", "POST /v1/account/links"] {
                    self.connect.answer_route_error(prefix, 404, "not_found");
                }
            }
            // A device row that the signed list does not hold.
            "unlisted-device" => {
                let id = self.this_account.clone().expect("account");
                self.connect
                    .insert_device(&id, "Unknown MacBook", &[7u8; 65]);
            }
            other => panic!("unknown scene hook {other}"),
        }
    }

    /// The share code or the device link that Alex made, for a paste in the window.
    pub fn code_text(&self) -> String {
        self.code
            .as_ref()
            .map(|link| link.code().to_owned())
            .or_else(|| self.link.as_ref().map(|link| link.code().to_owned()))
            .expect("owner-shares or owner-link first")
    }

    /// The account id and the recovery code of `connect-recover`.
    pub fn recovery_text(&self) -> Option<String> {
        self.recovery.clone()
    }

    fn plan(&self, plan: serde_json::Value) {
        let id = self.this_account.clone().expect("account");
        self.connect.set_plan(&id, plan);
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The rows of the Settings list (points of the 1100 x 760 window).
const SETTINGS_X: f32 = 366.0;
const VAULT_ROW: f32 = 70.0;
const SECURITY_ROW: f32 = 118.0;
const DEVICES_ROW: f32 = 166.0;
const CONNECT_ROW: f32 = 214.0;
const TOOLS_ROW: f32 = 310.0;
/// Settings › Connect of `connect-links`: the disclosure "Links not in this vault (2)"
/// under the one link of the vault, and the Revoke of the first link in it, open.
const LINKS_GROUP: (f32, f32) = (640.0, 586.0);
const LINKS_REVOKE: (f32, f32) = (1031.0, 620.0);

/// The steps of a scene after the unlock (or the start, for `start-*`). Positions are in
/// points of the 1100 x 760 window of scripts/screenshots-linux.sh; they were read from
/// snaps of a live tour (`APASSY_TOUR_LIVE`). A Shot that misses its state shows the
/// state it reached: check each image.
pub(crate) fn steps(name: &str) -> Vec<super::Step> {
    use super::Step::*;
    let cmd = egui::Modifiers::COMMAND;
    let enter = || Key(egui::Key::Enter, egui::Modifiers::NONE);
    let escape = || Key(egui::Key::Escape, egui::Modifiers::NONE);
    let bottom = || Scroll(800.0, 450.0, -3000.0);
    let top = || Scroll(800.0, 450.0, 3000.0);
    let settings = [Key(egui::Key::Comma, cmd), Wait(1.5)];
    let mut steps = Vec::new();
    match name {
        "linux" => {
            steps.extend(settings);
            steps.extend([
                Click(SETTINGS_X, VAULT_ROW),
                Wait(1.0),
                Shot("linux-settings-vault"),
                Click(SETTINGS_X, SECURITY_ROW),
                Wait(1.0),
                Pages("linux-settings-security"),
                Click(SETTINGS_X, DEVICES_ROW),
                Wait(1.5),
                Pages("linux-settings-devices"),
                Click(SETTINGS_X, CONNECT_ROW),
                Wait(1.5),
                Pages("linux-settings-connect-none"),
                Click(SETTINGS_X, TOOLS_ROW),
                Wait(2.0),
                Pages("linux-settings-tools"),
            ]);
        }
        "connect-owner" => {
            steps.extend(settings);
            let pass = || [Type(super::PASS), enter(), Wait(4.0)];
            // A lock and an unlock: the window reads the account again (its plan).
            let relock = || {
                [
                    Key(egui::Key::L, cmd),
                    Wait(2.0),
                    Type(super::PASS),
                    enter(),
                    Wait(4.0),
                    Key(egui::Key::Comma, cmd),
                    Wait(1.5),
                    Click(SETTINGS_X, VAULT_ROW),
                    Wait(3.0),
                ]
            };
            steps.extend([
                // Settings › Vault › Sync: the picker, the relay sheet, then "Apassy
                // Connect" of the picker, which opens the sheet on that choice.
                Click(SETTINGS_X, VAULT_ROW),
                Wait(3.0),
                Click(950.0, 268.0),
                Wait(1.0),
                Shot("sync-picker"),
                Click(891.0, 330.0),
                Wait(1.5),
                Shot("sync-setup-default"),
                escape(),
                Wait(1.0),
                Click(950.0, 268.0),
                Wait(1.0),
                Click(900.0, 360.0),
                Wait(1.5),
                Shot("sync-setup-connect"),
                Click(860.0, 464.0),
                Wait(5.0),
                Shot("sync-connect-on"),
                // Settings › Connect: the account (the family before the devices).
                Click(SETTINGS_X, CONNECT_ROW),
                Wait(3.0),
                Pages("connect-live-account"),
                top(),
                Wait(1.0),
                // The rows of the pane have no fixed place: Revoke… of the first other
                // device, then the button of its alert, by name.
                Connect("revoke"),
                Wait(1.5),
                Shot("connect-live-revoke"),
                Connect("go"),
                Wait(2.0),
                Shot("owner-check-revoke"),
                escape(),
                // Shared Vaults lists the new store after its next read (every 60 s).
                Wait(58.0),
                bottom(),
                Wait(1.0),
                Shot("share-section"),
                Connect("share-with"),
                Wait(1.5),
                Shot("share-pick"),
                Click(721.0, 436.0),
                Wait(3.0),
                Shot("share-code"),
                // Copy the code: Ola answers it from this process.
                Click(726.0, 410.0),
                Wait(1.0),
                Hook("member-answers"),
                Wait(7.0),
                Shot("share-words-owner"),
                Click(717.0, 464.0),
                Wait(2.0),
                Shot("owner-check-share"),
            ]);
            steps.extend(pass());
            steps.extend([
                Shot("share-done"),
                Click(732.0, 410.0),
                Wait(1.0),
                bottom(),
                Wait(1.0),
                Shot("share-not-compared"),
                Hook("member-accepts"),
                // The section reads the lists again every 60 s while it shows.
                Wait(63.0),
                bottom(),
                Wait(1.0),
                Shot("share-not-joined"),
                Hook("member-joins"),
                Wait(63.0),
                bottom(),
                Wait(1.0),
                Shot("share-syncs"),
                Connect("share-stop"),
                Wait(1.5),
                Shot("share-stop"),
                // Stop Sharing… asks the owner first; Escape cancels both.
                Click(704.0, 440.0),
                Wait(2.0),
                Shot("owner-check-stop"),
                escape(),
                Wait(1.0),
                escape(),
                Wait(1.0),
                // "New Recovery Code…": the button of the line of a code that nobody saw
                // (else the item of the ⋯ menu of the Account row).
                Connect("new-recovery"),
                Wait(2.0),
                Shot("owner-check-recovery"),
            ]);
            steps.extend(pass());
            steps.extend([
                Shot("recovery-new-code"),
                // "I Saved It": the sheet of the code does not close with Escape.
                Click(721.0, 504.0),
                Wait(1.0),
                // The plan past due: the Sync row after a lock and an unlock.
                Hook("plan-past-due"),
            ]);
            steps.extend(relock());
            steps.extend([
                Click(589.0, 315.0),
                Wait(4.0),
                Shot("sync-connect-past-due"),
                Hook("plan-active"),
            ]);
        }
        "connect-links" => {
            let pass = || [Type(super::PASS), enter(), Wait(4.0)];
            steps.extend([
                Wait(3.0),
                Connect("link-item"),
                Wait(1.5),
                Shot("link-sheet"),
                Connect("link-form"),
                Wait(1.0),
                Shot("link-sheet-form"),
                Connect("link-emails"),
                Wait(1.0),
                Shot("link-sheet-emails"),
                Connect("link-anyone"),
                Connect("link-create"),
                Wait(1.5),
                Shot("link-owner-check"),
            ]);
            steps.extend(pass());
            steps.extend([
                Shot("link-sheet-made"),
                escape(),
                Wait(1.0),
                Connect("link-folder"),
                Wait(1.5),
                Shot("link-sheet-folder"),
                escape(),
                Wait(1.0),
                // The refusals: each new sheet asks Connect for its list again.
                Hook("links-limit"),
                Connect("link-item"),
                Wait(2.5),
                Shot("link-error-limit"),
                escape(),
                Wait(1.0),
                Hook("links-no-mail"),
                Connect("link-folder"),
                Wait(2.5),
                Connect("link-form"),
                Connect("link-emails"),
                Wait(1.0),
                Shot("link-error-no-email"),
                escape(),
                Wait(1.0),
            ]);
            steps.extend(settings);
            steps.extend([
                Click(SETTINGS_X, CONNECT_ROW),
                Wait(3.0),
                Pages("link-settings"),
                top(),
                Wait(1.0),
                // "Links not in this vault (2)" open, then the Revoke of its first link.
                Click(LINKS_GROUP.0, LINKS_GROUP.1),
                Wait(1.0),
                Shot("link-settings-unknown-open"),
                Click(LINKS_REVOKE.0, LINKS_REVOKE.1),
                Wait(1.0),
                Shot("link-settings-revoke-confirm"),
                // Last: a relay without the links routes. The window asks such a relay
                // again only after a while, so nothing after this needs the list.
                Key(egui::Key::Num1, cmd),
                Wait(1.0),
                Hook("links-off"),
                Connect("link-item"),
                Wait(2.5),
                Shot("link-error-no-links"),
                escape(),
                Wait(1.0),
            ]);
        }
        "connect-member" => {
            steps.extend(settings);
            steps.extend([
                Click(SETTINGS_X, CONNECT_ROW),
                Wait(3.0),
                Pages("connect-live-member"),
                bottom(),
                Wait(1.0),
                Hook("owner-shares"),
                // Accept Shared Vault… is the button under the group.
                Connect("share-accept"),
                Wait(1.5),
                Shot("share-accept-empty"),
                PasteCode,
                Wait(1.0),
                Shot("share-accept-code"),
                Click(721.0, 429.0),
                Wait(4.0),
                Shot("share-words-member"),
                Click(690.0, 465.0),
                Wait(2.0),
                Shot("owner-check-accept"),
                Type(super::PASS),
                enter(),
                Wait(4.0),
                Shot("share-accepted"),
                escape(),
                Hook("owner-confirms"),
                Wait(63.0),
                bottom(),
                Wait(1.0),
                Shot("share-offer-join"),
                Connect("share-join"),
                Wait(2.0),
                Shot("owner-check-join"),
                Type(super::PASS),
                enter(),
                Wait(6.0),
                bottom(),
                Wait(1.0),
                Shot("share-joined"),
                // Leave… of the joined vault (Download… is at the trailing edge of its row).
                Connect("share-leave"),
                Wait(1.5),
                Shot("share-leave"),
                // Leave… asks the owner first; Escape cancels both.
                Click(724.0, 440.0),
                Wait(2.0),
                Shot("owner-check-leave"),
                escape(),
                Wait(1.0),
                escape(),
                Wait(1.0),
                // The vault menu › Use a vault from Apassy Connect…, with a vault open.
                Click(100.0, 723.0),
                Wait(1.0),
                Shot("vault-menu"),
                Click(120.0, 643.0),
                Wait(4.0),
                Shot("open-connect-list"),
                Click(685.0, 464.0),
                Wait(6.0),
                Shot("open-connect-passphrase"),
            ]);
        }
        "start-connect" => steps.extend([
            Wait(1.0),
            Shot("start-screen"),
            Click(550.0, 466.0),
            Wait(1.5),
            Click(612.0, 350.0),
            Wait(4.0),
            Shot("start-connect-empty"),
            Hook("owner-store"),
            Click(390.0, 481.0),
            Wait(4.0),
            Shot("start-connect-list"),
            Click(685.0, 464.0),
            Wait(6.0),
            Shot("start-connect-passphrase"),
            Click(371.0, 552.0),
            Wait(2.0),
            Shot("start-connect-after-cancel"),
            Click(380.0, 244.0),
            Wait(1.5),
            Hook("stores-error"),
            Click(550.0, 466.0),
            Wait(1.5),
            Click(612.0, 350.0),
            Wait(5.0),
            Shot("start-connect-error"),
        ]),
        "connect-recover" => {
            steps.extend(settings);
            steps.extend([
                Click(SETTINGS_X, CONNECT_ROW),
                Wait(2.0),
                Pages("connect-recover-none"),
                top(),
                Connect("recover"),
                Wait(1.0),
                Shot("connect-recover-sheet-empty"),
                Connect("recover-fill"),
                Wait(1.0),
                Shot("connect-recover-sheet"),
                Connect("recover-go"),
                Wait(1.5),
                Shot("owner-check-recover"),
                Type(super::PASS),
                enter(),
                Wait(5.0),
                Shot("connect-recover-code"),
                Connect("saved"),
                Wait(4.0),
                Pages("connect-recover-account"),
            ]);
        }
        "start-join" => steps.extend([
            Wait(1.0),
            Click(550.0, 466.0),
            Wait(1.5),
            Click(612.0, 350.0),
            Wait(3.0),
            Shot("start-connect-join"),
            Hook("owner-link"),
            Click(550.0, 460.0),
            Wait(1.5),
            Shot("start-join-code-empty"),
            PasteCode,
            Wait(1.0),
            Shot("start-join-code"),
            Click(721.0, 429.0),
            Wait(4.0),
            Shot("start-join-words"),
            Hook("owner-confirms-join"),
            Wait(8.0),
            Shot("start-join-added"),
            Click(732.0, 435.0),
            Wait(4.0),
            Shot("start-join-after"),
        ]),
        _ => steps.extend([Wait(2.0), Shot(leak(&format!("{name}-start")))]),
    }
    steps
}

fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}
