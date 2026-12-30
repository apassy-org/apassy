//! The backup versions of the vault stores (connect-account-v1 section 17, docs/SPEC.md
//! section 39): a recovery gives the new device the encrypted versions and nothing else;
//! only the account that made the store reads them; a recovery that cannot keep a vault
//! deletes nothing; the deletions take the versions too; the order is the one of the pushes,
//! whatever the clock says. Free loopback ports, temporary
//! directories, and synthetic values only.

#[path = "common/connect.rs"]
mod connect;
#[path = "common/fake_stripe.rs"]
mod fake_stripe;
#[path = "common/relay.rs"]
mod relay;

use apassy_relay::device::{self, DeviceKey};
use apassy_relay::hostkeys::decode_b64;
use apassy_relay::server::{backups, sync};
use apassy_relay::sync_head::SignedHead;
use connect::{Connect, Dev, Pusher, now, send, start, store_add_body};
use serde_json::{Value, json};

const VAULT: &str = "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77";
const OTHER_VAULT: &str = "1f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77";
const LIST: &str = "/v1/account/backups";

fn of_vault(vault: &str) -> String {
    format!("{LIST}/{vault}")
}

/// An account with one vault store and a push of each of `bodies`.
struct Owner {
    dev: Dev,
    team: String,
    store_device: u64,
    store_token: String,
    pusher: Pusher,
}

fn owner(c: &Connect, bodies: &[&[u8]]) -> Owner {
    owner_on(c, "connect_personal_month", 1, bodies)
}

fn owner_on(c: &Connect, plan: &str, people: u32, bodies: &[&[u8]]) -> Owner {
    let dev = c.account("Rafal");
    c.subscribe(&dev, plan, people);
    let (team, store_device) = c.store(&dev, VAULT);
    let store_token = c.store_token(&team, &dev);
    let mut owner = Owner {
        pusher: Pusher::new(&team, VAULT),
        dev,
        team,
        store_device,
        store_token,
    };
    for body in bodies {
        owner.push(c, body);
    }
    owner
}

impl Owner {
    fn push(&mut self, c: &Connect, body: &[u8]) {
        let answer = c.try_push(
            &self.pusher,
            &self.store_token,
            self.store_device,
            &self.dev,
            body,
        );
        assert_eq!(answer.status, 200, "{}", answer.body);
        self.pusher.pushed(self.store_device, body);
    }

    /// `DELETE /v1/sync`: the next push is version 1 again.
    fn reset(&mut self, c: &Connect) {
        let answer = send(
            &c.relay.url,
            "DELETE",
            "/v1/sync",
            &self.store_token,
            &[("If-Match", format!("\"{}\"", self.pusher.version))],
            Vec::new(),
        );
        assert_eq!(answer.status, 200, "{}", answer.body);
        self.pusher = Pusher::new(&self.team, VAULT);
    }
}

/// The bytes of every version in the order of the list, newest first; the list of the
/// vaults names the time of the first one.
fn contents(c: &Connect, dev: &Dev) -> Vec<String> {
    let all = versions(c, dev);
    let vaults = c.ok("GET", LIST, Some(&dev.token), None);
    assert_eq!(vaults[0]["newest_at"], all[0]["pushed_at"]);
    all.iter()
        .map(|view| {
            let answer = download(c, &dev.token, view);
            assert_eq!(answer.status, 200, "{}", answer.body);
            String::from_utf8(answer.bytes).unwrap()
        })
        .collect()
}

/// The same relay after a stop and a start.
fn restart(c: Connect) -> Connect {
    let Connect { relay, stripe, .. } = c;
    Connect::around(relay.restart(), stripe)
}

fn versions(c: &Connect, dev: &Dev) -> Vec<Value> {
    c.ok("GET", &of_vault(VAULT), Some(&dev.token), None)
        .as_array()
        .unwrap()
        .clone()
}

fn path_of(view: &Value) -> String {
    format!(
        "{}/{}",
        of_vault(view["vault_id"].as_str().unwrap()),
        view["backup_id"].as_str().unwrap()
    )
}

fn download(c: &Connect, token: &str, view: &Value) -> connect::Answer {
    send(&c.relay.url, "GET", &path_of(view), token, &[], Vec::new())
}

fn file_of(c: &Connect, view: &Value) -> std::path::PathBuf {
    c.relay
        .config
        .vault_backups_dir()
        .join(format!("{}.bin", view["backup_id"].as_str().unwrap()))
}

/// Replaces a file by a new one. A version is a hard link to its snapshot, so a write in
/// place would change both.
fn replace(path: &std::path::Path, bytes: &[u8]) {
    std::fs::remove_file(path).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// The files of `vault-backups/`.
fn files(c: &Connect) -> usize {
    std::fs::read_dir(c.relay.config.vault_backups_dir()).map_or(0, |entries| entries.count())
}

fn revoke_self(c: &Connect, dev: &Dev) {
    let (status, answer) = c.revoke(dev, &dev.id, &dev.key.public_key_b64());
    assert_eq!(status, 200, "{answer}");
}

#[test]
fn a_recovery_gives_the_versions_back_and_no_store_device_or_sync() {
    let c = start();
    let mut a = owner(&c, &[b"version one", b"version two"]);
    let old_team = a.team.clone();
    let before = versions(&c, &a.dev);
    let recovered = c.recover(&a.dev);
    // No store and no device of before: only the recovering device.
    assert_eq!(
        c.ok("GET", "/v1/account/vaults", Some(&recovered.token), None),
        json!([])
    );
    let view = c.ok("GET", "/v1/account", Some(&recovered.token), None);
    assert_eq!(view["devices"].as_array().unwrap().len(), 1);
    assert!(
        c.rows("SELECT id FROM team WHERE kind = 'account'")
            .is_empty()
    );
    assert_eq!(c.pull(&a.store_token, 2).0, 401);
    c.fails(
        "GET",
        LIST,
        Some(&a.dev.token),
        None,
        401,
        "unauthenticated",
    );
    // The versions are the same ones, readable by the new device.
    let vaults = c.ok("GET", LIST, Some(&recovered.token), None);
    assert_eq!(vaults.as_array().unwrap().len(), 1);
    assert_eq!(vaults[0]["vault_id"], VAULT);
    assert_eq!(vaults[0]["store"], Value::Null);
    assert_eq!(vaults[0]["versions"], 2);
    let after = versions(&c, &recovered);
    assert_eq!(after, before);
    for (view, body) in after.iter().zip([b"version two", b"version one"]) {
        let answer = download(&c, &recovered.token, view);
        assert_eq!((answer.status, answer.bytes.as_slice()), (200, &body[..]));
        // The answer carries the head that the lost device signed, for these bytes.
        let (head, signature) = (
            view["head"].as_str().unwrap(),
            view["signature"].as_str().unwrap(),
        );
        assert_eq!(answer.headers["x-apassy-sync-head"], head);
        assert_eq!(answer.headers["x-apassy-sync-signature"], signature);
        let signed = SignedHead::from_headers(head, signature).unwrap();
        let key = decode_b64(view["signer"]["public_key"].as_str().unwrap(), 65).unwrap();
        assert!(signed.verifies(&key));
        assert_eq!(key, a.dev.key.public_key());
        assert_eq!(signed.head.vault_id, VAULT);
        assert_eq!(signed.head.size, body.len() as u64);
        assert_eq!(view["signer"]["device_id"], a.dev.id.as_str());
    }
    // Sync starts again only with a new store, at version 1; the history goes on.
    let (team, device) = c.store(&recovered, VAULT);
    assert_ne!(team, old_team);
    a.store_token = c.store_token(&team, &recovered);
    a.store_device = device;
    a.pusher = Pusher::new(&team, VAULT);
    a.dev = recovered;
    a.push(&c, b"version three");
    let all = versions(&c, &a.dev);
    assert_eq!(all.len(), 3);
    assert_eq!(
        (&all[0]["version"], &all[0]["team_id"]),
        (&json!(1), &json!(team))
    );
    assert_eq!(all[1..], before[..]);
}

#[test]
fn only_a_live_device_of_the_owner_with_a_plan_reads_the_versions() {
    let c = start();
    let a = owner(&c, &[b"secret bytes"]);
    let view = versions(&c, &a.dev).remove(0);
    let path = path_of(&view);
    let stranger = c.account("Bob");
    // Without a plan: the rule of a pull.
    for path in [LIST, &of_vault(VAULT), &path] {
        c.fails(
            "GET",
            path,
            Some(&stranger.token),
            None,
            403,
            "plan_required",
        );
        c.fails("GET", path, None, None, 401, "unauthenticated");
        // The token of the store is not one of the account.
        c.fails(
            "GET",
            path,
            Some(&a.store_token),
            None,
            403,
            "account_required",
        );
    }
    // With one: another account's version is the 404 of one that does not exist.
    c.subscribe(&stranger, "connect_personal_month", 1);
    assert_eq!(c.ok("GET", LIST, Some(&stranger.token), None), json!([]));
    for path in [of_vault(VAULT), path.clone()] {
        c.fails("GET", &path, Some(&stranger.token), None, 404, "not_found");
    }
    c.fails(
        "DELETE",
        &of_vault(VAULT),
        Some(&stranger.token),
        None,
        404,
        "not_found",
    );
    // The id counts only with its vault.
    let elsewhere = path.replace(VAULT, OTHER_VAULT);
    c.fails(
        "GET",
        &elsewhere,
        Some(&a.dev.token),
        None,
        404,
        "not_found",
    );
    // A revoked device reads nothing from the revoke on.
    revoke_self(&c, &a.dev);
    c.fails(
        "GET",
        &path,
        Some(&a.dev.token),
        None,
        401,
        "unauthenticated",
    );
}

#[test]
fn a_shared_store_gives_versions_to_its_owner_only() {
    let c = start();
    let mut a = owner_on(&c, "connect_family_month", 4, &[b"from the owner"]);
    let member = c.account("Ola");
    c.add_member(&a.dev, &member);
    c.share_store(&a.dev, &member, &a.team);
    let added = c.ok(
        "POST",
        &format!("/v1/account/vaults/{}/devices", a.team),
        Some(&a.dev.token),
        Some(&store_add_body(&member)),
    );
    c.join_store(&member, &a.dev, &a.team);
    let device = added["store_device_id"].as_u64().unwrap();
    let token = c.store_token(&a.team, &member);
    let body = b"from the member";
    assert_eq!(
        c.try_push(&a.pusher, &token, device, &member, body).status,
        200
    );
    a.pusher.pushed(device, body);
    // The owner sees who signed; the member sees nothing, also after its own recovery.
    let all = versions(&c, &a.dev);
    assert_eq!(all[0]["signer"]["account_id"], member.account.as_str());
    assert_eq!(all[1]["signer"]["account_id"], a.dev.account.as_str());
    let path = path_of(&all[0]);
    let recovered = c.recover(&member);
    assert_eq!(c.ok("GET", LIST, Some(&recovered.token), None), json!([]));
    c.fails("GET", &path, Some(&recovered.token), None, 404, "not_found");
    assert_eq!(download(&c, &a.dev.token, &all[0]).bytes, body);
    // The recovery of the owner keeps the member's change, and gives the member nothing.
    let owner = c.recover(&a.dev);
    assert_eq!(versions(&c, &owner), all);
    assert_eq!(download(&c, &owner.token, &all[0]).bytes, body);
    assert_eq!(
        c.ok("GET", "/v1/account/vaults", Some(&recovered.token), None),
        json!([])
    );
}

#[test]
fn a_recovery_that_cannot_keep_a_vault_deletes_nothing_and_works_later() {
    let c = start();
    let a = owner(&c, &[b"the only version"]);
    let view = versions(&c, &a.dev).remove(0);
    let team = apassy_relay::ids::TeamId::parse(&a.team).unwrap();
    let snapshot = c.relay.config.sync_dir(&team).join("1.bin");
    // Neither the snapshot nor its version can be read.
    std::fs::remove_file(&snapshot).unwrap();
    std::fs::remove_file(file_of(&c, &view)).unwrap();
    revoke_self(&c, &a.dev);
    let key = DeviceKey::generate().unwrap();
    let body = c.recover_body(&a.dev, &key);
    c.fails(
        "POST",
        "/v1/account/recover",
        None,
        Some(&body),
        500,
        "relay_error",
    );
    assert_eq!(
        c.rows("SELECT id FROM team WHERE kind = 'account'"),
        std::slice::from_ref(&a.team)
    );
    assert!(c.relay.config.team_path(&team).exists());
    // The operator puts the snapshot back: the same body recovers, and a repeat of it
    // answers the same.
    std::fs::write(&snapshot, b"the only version").unwrap();
    let first = c.ok("POST", "/v1/account/recover", None, Some(&body));
    assert_eq!(first["deleted_stores"], 1);
    assert_eq!(
        c.ok("POST", "/v1/account/recover", None, Some(&body)),
        first
    );
    let mut recovered = Dev {
        key,
        account: a.dev.account.clone(),
        id: first["device_id"].as_str().unwrap().to_string(),
        token: String::new(),
    };
    recovered.token = c.sign_in(&recovered);
    let view = versions(&c, &recovered).remove(0);
    assert_eq!(
        download(&c, &recovered.token, &view).bytes,
        b"the only version"
    );
}

/// Two different recoveries at once: one wins, and the other one deletes nothing of it.
#[test]
fn of_two_recoveries_at_once_one_wins() {
    let c = start();
    let a = owner(&c, &[b"version one"]);
    revoke_self(&c, &a.dev);
    let bodies = [
        c.recover_body(&a.dev, &DeviceKey::generate().unwrap()),
        c.recover_body(&a.dev, &DeviceKey::generate().unwrap()),
    ];
    let mut statuses: Vec<u16> = std::thread::scope(|scope| {
        let calls: Vec<_> = bodies
            .iter()
            .map(|body| scope.spawn(|| c.call("POST", "/v1/account/recover", None, Some(body)).0))
            .collect();
        calls.into_iter().map(|call| call.join().unwrap()).collect()
    });
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 403]);
    assert_eq!(c.rows("SELECT id FROM vault_backup").len(), 1);
}

#[test]
fn a_damaged_version_is_never_served_and_is_taken_again() {
    let c = start();
    let a = owner(&c, &[b"version one"]);
    let view = versions(&c, &a.dev).remove(0);
    let file = file_of(&c, &view);
    replace(&file, b"VERSION ONE");
    let answer = download(&c, &a.dev.token, &view);
    assert_eq!(
        (answer.status, answer.body["error"]["code"].as_str()),
        (500, Some("relay_error"))
    );
    // A recovery hashes the version, and takes it again from the store.
    let recovered = c.recover(&a.dev);
    let again = versions(&c, &recovered);
    assert_eq!(again.len(), 1);
    assert_ne!(again[0]["backup_id"], view["backup_id"]);
    assert_eq!(
        download(&c, &recovered.token, &again[0]).bytes,
        b"version one"
    );
}

#[test]
fn the_deletions_take_the_versions_and_the_reset_of_sync_keeps_them() {
    let c = start();
    let mut a = owner(&c, &[b"version one"]);
    // `DELETE /v1/sync` is a reset of the live copy: the version stays.
    a.reset(&c);
    assert_eq!(versions(&c, &a.dev).len(), 1);
    a.push(&c, b"version one again");
    assert_eq!((versions(&c, &a.dev).len(), files(&c)), (2, 2));
    // While the store is there, its versions go only with it.
    let vault = of_vault(VAULT);
    c.fails("DELETE", &vault, Some(&a.dev.token), None, 409, "conflict");
    c.ok(
        "DELETE",
        &format!("/v1/account/vaults/{}", a.team),
        Some(&a.dev.token),
        None,
    );
    c.fails("GET", &vault, Some(&a.dev.token), None, 404, "not_found");
    assert_eq!(files(&c), 0);
    // After a recovery the owner deletes them alone, once.
    let (team, device) = c.store(&a.dev, VAULT);
    a.store_token = c.store_token(&team, &a.dev);
    (a.team, a.store_device) = (team.clone(), device);
    a.pusher = Pusher::new(&team, VAULT);
    a.push(&c, b"version two");
    let recovered = c.recover(&a.dev);
    assert_eq!(
        c.ok("DELETE", &vault, Some(&recovered.token), Some(&json!({}))),
        json!({"vault_id": VAULT, "deleted": 1})
    );
    c.fails(
        "DELETE",
        &vault,
        Some(&recovered.token),
        None,
        404,
        "not_found",
    );
    assert_eq!(files(&c), 0);
}

/// The versions of a vault without a store go with the account too.
#[test]
fn deleting_the_account_takes_every_version() {
    let c = start();
    let a = owner(&c, &[b"version one"]);
    let recovered = c.recover(&a.dev);
    assert_eq!(files(&c), 1);
    c.ok(
        "DELETE",
        "/v1/account",
        Some(&recovered.token),
        Some(&json!({})),
    );
    assert!(c.rows("SELECT id FROM vault_backup").is_empty());
    assert_eq!(files(&c), 0);
}

#[test]
fn the_pass_takes_what_a_push_left_out_and_sweeps_files_without_a_row() {
    let c = start();
    let a = owner(&c, &[b"version one"]);
    let hub = c.relay.hub();
    // A store from before the versions: its file is an orphan, and it has no row.
    c.edit_directory("DELETE FROM vault_backup;");
    backups::maintain(&hub, now()).unwrap();
    let views = versions(&c, &a.dev);
    assert_eq!((views.len(), files(&c)), (1, 2));
    // A second pass takes nothing again; the orphan goes after an hour, a named file stays.
    backups::maintain(&hub, now() + 7200).unwrap();
    assert_eq!((versions(&c, &a.dev), files(&c)), (views.clone(), 1));
    assert_eq!(download(&c, &a.dev.token, &views[0]).bytes, b"version one");
}

/// The pass stages version 1, a push stores version 2, and only then the pass writes its
/// row: the last row is the older version, and version 2 stays the newest everywhere.
#[test]
fn a_pass_that_ends_after_a_newer_push_does_not_make_the_older_version_the_newest() {
    let c = start();
    let mut a = owner(&c, &[b"version one"]);
    let team = apassy_relay::ids::TeamId::parse(&a.team).unwrap();
    let core = c.relay.hub().team(&team).unwrap();
    c.edit_directory("DELETE FROM vault_backup;");
    let staged = backups::stage(&core).unwrap().unwrap();
    a.push(&c, b"version two");
    backups::commit_staged(&core, staged).unwrap();
    assert_eq!(
        c.rows("SELECT CAST(version AS TEXT) FROM vault_backup ORDER BY seq"),
        ["2", "1"]
    );
    // Fixed times: the pushes in one second, a second apart, and with a clock that went back
    // a second and a year between them.
    for first in [1_700_000_000, 1_699_999_999, 1_700_000_001, 1_731_536_000] {
        c.edit_directory(&format!(
            "UPDATE vault_backup SET name = 'first', pushed_at = {first} WHERE version = 1;
             UPDATE vault_backup SET name = 'second', pushed_at = 1700000000 WHERE version = 2;"
        ));
        let all = versions(&c, &a.dev);
        let order: Vec<_> = all.iter().map(|view| view["version"].as_u64()).collect();
        assert_eq!(order, [Some(2), Some(1)]);
        let vaults = c.ok("GET", LIST, Some(&a.dev.token), None);
        assert_eq!(
            (
                &vaults[0]["name"],
                &vaults[0]["newest_at"],
                &vaults[0]["versions"]
            ),
            (&json!("second"), &json!(1_700_000_000), &json!(2))
        );
        for (view, body) in all.iter().zip([b"version two", b"version one"]) {
            assert_eq!(download(&c, &a.dev.token, view).bytes, body);
        }
    }
}

/// `DELETE /v1/sync` starts the versions again: the next push is the newest one, in the
/// same second, after a step back of the clock, after a restart, and after a recovery.
#[test]
fn a_push_after_a_reset_is_the_newest_whatever_the_clock_says() {
    let c = start();
    let mut a = owner(&c, &[b"one", b"two"]);
    a.reset(&c);
    a.push(&c, b"three");
    let expected = ["three", "two", "one"];
    for step in [0, 1, -1, -31_536_000] {
        c.edit_directory(&format!(
            "UPDATE vault_backup SET pushed_at = 1700000000 + seq * {step};"
        ));
        assert_eq!(contents(&c, &a.dev), expected, "{step}");
    }
    // The order is on the disk, and the pass at the start changes nothing.
    let before = versions(&c, &a.dev);
    let c = restart(c);
    a.dev.token = c.sign_in(&a.dev);
    a.store_token = c.store_token(&a.team, &a.dev);
    backups::maintain(&c.relay.hub(), now()).unwrap();
    assert_eq!(versions(&c, &a.dev), before);
    // The oldest version goes, not the one with the oldest time (all are of one day).
    c.edit_directory("UPDATE vault_backup SET pushed_at = 32503680000 - seq;");
    a.push(&c, b"four");
    a.push(&c, b"five");
    assert_eq!(contents(&c, &a.dev)[..3], ["five", "four", "three"]);
    // A recovery keeps the order, and a new store goes on with it.
    let recovered = c.recover(&a.dev);
    assert_eq!(contents(&c, &recovered)[..3], ["five", "four", "three"]);
    let (team, device) = c.store(&recovered, VAULT);
    a.store_token = c.store_token(&team, &recovered);
    a.store_device = device;
    a.pusher = Pusher::new(&team, VAULT);
    a.team = team;
    a.dev = recovered;
    c.edit_directory("UPDATE vault_backup SET pushed_at = 32503680000;");
    a.push(&c, b"six");
    assert_eq!(contents(&c, &a.dev)[..3], ["six", "five", "four"]);
}

/// A version staged before a reset and written after the push that followed it stays older,
/// although its version is higher and its row is the last one.
#[test]
fn a_version_staged_before_a_reset_stays_older_than_the_push_after_it() {
    let c = start();
    let mut a = owner(&c, &[b"one", b"two"]);
    let team = apassy_relay::ids::TeamId::parse(&a.team).unwrap();
    let core = c.relay.hub().team(&team).unwrap();
    c.edit_directory("DELETE FROM vault_backup WHERE version = 2;");
    let staged = backups::stage(&core).unwrap().unwrap();
    a.reset(&c);
    a.push(&c, b"three");
    backups::commit_staged(&core, staged).unwrap();
    drop(core);
    c.edit_directory("UPDATE vault_backup SET pushed_at = 1700000000;");
    assert_eq!(
        c.rows("SELECT CAST(version AS TEXT) FROM vault_backup ORDER BY seq"),
        ["1", "1", "2"]
    );
    assert_eq!(contents(&c, &a.dev), ["three", "two", "one"]);
}

/// The same head again after a reset is one version: it keeps its id and becomes the newest,
/// also when only the pass sees the push. An older stage of it moves nothing back.
#[test]
fn the_same_head_after_a_reset_becomes_the_newest_version() {
    let c = start();
    let mut a = owner(&c, &[b"one"]);
    let team = apassy_relay::ids::TeamId::parse(&a.team).unwrap();
    let core = c.relay.hub().team(&team).unwrap();
    let id = versions(&c, &a.dev)[0]["backup_id"].clone();
    let staged = backups::stage(&core).unwrap().unwrap();
    a.push(&c, b"two");
    a.reset(&c);
    a.push(&c, b"one");
    backups::commit_staged(&core, staged).unwrap();
    assert_eq!(contents(&c, &a.dev), ["one", "two"]);
    assert_eq!(versions(&c, &a.dev)[0]["backup_id"], id);
    assert_eq!(files(&c), 2);
    // As if the push had not stored its version: the row still has the place of the first.
    c.edit_directory("UPDATE vault_backup SET push_order = 1 WHERE version = 1;");
    assert_eq!(contents(&c, &a.dev), ["two", "one"]);
    backups::maintain(&c.relay.hub(), now()).unwrap();
    assert_eq!(contents(&c, &a.dev), ["one", "two"]);
    assert_eq!((&versions(&c, &a.dev)[0]["backup_id"], files(&c)), (&id, 2));
}

/// A `relay.db` from before `push_order`: the rows get their order at open, not from the
/// times, and a version that a slow writer added last goes before the one that names it.
#[test]
fn a_directory_from_before_the_push_order_gets_it_at_open() {
    let c = start();
    let mut a = owner(&c, &[b"1", b"22"]);
    a.reset(&c);
    a.push(&c, b"333");
    let ids = |c: &Connect, dev: &Dev| -> Vec<Value> {
        versions(c, dev)
            .iter()
            .map(|view| view["backup_id"].clone())
            .collect()
    };
    let before = ids(&c, &a.dev);
    c.edit_directory(
        "UPDATE vault_backup SET seq = 10 WHERE size = 1;
         UPDATE vault_backup SET seq = 11 WHERE size = 3;
         UPDATE vault_backup SET pushed_at = 1700000000 - seq;
         ALTER TABLE vault_backup DROP COLUMN push_order;",
    );
    let c = restart(c);
    a.dev.token = c.sign_in(&a.dev);
    a.store_token = c.store_token(&a.team, &a.dev);
    assert_eq!(contents(&c, &a.dev), ["333", "22", "1"]);
    // The pass gives the current version the place of its push, and takes nothing again.
    backups::maintain(&c.relay.hub(), now()).unwrap();
    assert_eq!(ids(&c, &a.dev), before);
    assert_eq!(
        c.rows("SELECT CAST(size AS TEXT) FROM vault_backup WHERE push_order > 0"),
        ["3"]
    );
    assert_eq!(files(&c), 3);
    a.push(&c, b"4444");
    assert_eq!(contents(&c, &a.dev)[..3], ["4444", "333", "22"]);
}

#[test]
fn the_backup_of_the_relay_holds_the_versions_of_a_recovered_account() {
    let c = start();
    let a = owner(&c, &[b"version one"]);
    let recovered = c.recover(&a.dev);
    let view = versions(&c, &recovered).remove(0);
    let name = format!("vault-backups/{}.bin", view["backup_id"].as_str().unwrap());
    let manifest = c.relay.hub().backup(now()).unwrap();
    assert!(
        manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|file| file["name"] == name.as_str()),
        "{manifest}"
    );
    let mut restored = c.relay.config.clone();
    restored.data_dir = manifest["dir"].as_str().unwrap().into();
    sync::verify_restored(&restored).unwrap();
    let copy = restored.data_dir.join(&name);
    assert_eq!(std::fs::read(&copy).unwrap(), b"version one");
    replace(&copy, b"VERSION ONE");
    assert!(sync::verify_restored(&restored).is_err());
}

#[test]
fn a_wrong_recovery_code_reaches_no_version_and_deletes_nothing() {
    let c = start();
    let a = owner(&c, &[b"version one"]);
    revoke_self(&c, &a.dev);
    let key = DeviceKey::generate().unwrap();
    let mut body = c.recover_body(&a.dev, &key);
    body["recovery_signature"] = json!(apassy_relay::hostkeys::encode_b64(
        &device::RecoveryKey::from_code(&[1u8; 16])
            .unwrap()
            .sign(b"another message")
    ));
    c.fails(
        "POST",
        "/v1/account/recover",
        None,
        Some(&body),
        403,
        "forbidden",
    );
    assert_eq!(
        c.rows("SELECT id FROM team WHERE kind = 'account'"),
        [a.team]
    );
    assert_eq!(files(&c), 1);
}
