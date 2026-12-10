#![cfg(feature = "vault")]

//! Sync copies of schema 17 (before folders) and schema 18 (before trusted devices) on
//! Macs of schema 20: adoption on a new Mac, a new passphrase, the folder, and the
//! relay. Synthetic values only.
//!
//! Schema 19 adds three tables and drops `relay_device`; schema 18 adds tables and one
//! column of the local `agent` table. Schema 20 adds a local evaluation-scope table.
//! A current copy without the parts of the later
//! schemas ([`SCHEMA19_ONLY`], [`SCHEMA18_ONLY`]) is the copy that the app of the earlier
//! schema pushed, except the two version marks and the content digest. The fixture
//! changes the tables and the marks, and stores a new digest. The digest is a copy of the app's algorithm
//! (`content_digest` in `src/vault/sync.rs`); each fixture first checks the copy against
//! the digest that the app stored.
//!
//! The merge itself (the values of schema 18 of this vault, a mixed file, a header-only
//! change) is in `vault::merge::schema17_tests`.

use crate::common::fake_relay;

use std::fs;
use std::path::{Path, PathBuf};

use apassy::contracts::CredentialKind;
use apassy::sync::{
    DeviceKey, FolderSync, HeadFields, JoinedDevice, PendingJoin, RelayConfig, RelaySync,
    SignedHead, SyncConfig, sha256_hex,
};
use apassy::vault::{Field, ItemDraft, SecretValue, SyncScope, Vault, VaultErrorKind};
use fake_relay::{FakeRelay, StoredHead};
use ring::digest;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use tempfile::TempDir;

const PASS: &str = "synthetic-upgrade-pass";
const NEW_PASS: &str = "synthetic-upgrade-new-pass";
const WRONG: &str = "synthetic-upgrade-wrong";
const CURRENT: i64 = apassy::vault::SCHEMA_VERSION;
/// Schema 18: folders, before trusted devices. Never released.
const MID: i64 = 18;
const OLD: i64 = 17;

/// Fixture rollback of schema 38 refuses to erase owner authority or a restore barrier.
const SCHEMA38_ONLY: &str = "
CREATE TEMP TABLE no_active_approval (n INTEGER CHECK(n = 0));
INSERT INTO no_active_approval SELECT
    (SELECT count(*) FROM owner_approval_key) +
    (SELECT count(*) FROM owner_approval_restore WHERE device_uuid = '*') +
    (SELECT count(*) FROM standalone_sync_restore);
DROP TABLE no_active_approval;
DROP TABLE owner_approval_key;
DROP TABLE owner_approval_restore;
DROP TABLE standalone_sync_restore;
";

/// What a file of schema 35 has and a file of schema 34 has not (`src/vault/schema35.rs`):
/// the public links, and several folders per credential with tombstones. The way back
/// keeps the first live folder of each credential. The rebuilt `item_folder` has no triggers; the step to 35
/// makes them again when the file migrates.
const SCHEMA35_ONLY: &str = "
DROP TABLE public_link;
CREATE TABLE item_folder_v34 (item_id INTEGER PRIMARY KEY, folder_uuid TEXT NOT NULL);
INSERT INTO item_folder_v34 (item_id, folder_uuid)
    SELECT f.item_id, f.folder_uuid FROM item_folder f
    WHERE f.removed_at IS NULL AND NOT EXISTS (
        SELECT 1 FROM item_folder g
        WHERE g.item_id = f.item_id AND g.removed_at IS NULL
            AND (g.added_at, g.folder_uuid) < (f.added_at, f.folder_uuid)
    );
DROP TABLE item_folder;
ALTER TABLE item_folder_v34 RENAME TO item_folder;
";

/// What a copy of schema 19 has and a copy of schema 18 has not; `relay_device` comes
/// back (empty in a pushed copy) with the DDL of schema 16.
const SCHEMA19_ONLY: &str = "
DROP TABLE trusted_device; DROP TABLE item_home; DROP TABLE relay_membership;
CREATE TABLE relay_device (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    relay_url TEXT NOT NULL,
    team_id TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    key_pkcs8 BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
";

/// What a copy of schema 18 has and a copy of schema 17 has not.
const SCHEMA18_ONLY: &str = "
DROP TABLE folder; DROP TABLE item_folder; DROP TABLE item_policy;
DROP TABLE declaration_source; DROP TABLE shared_vault; DROP TABLE item_share;
DROP TABLE vault_secret; DROP TABLE agent_exception; DROP TABLE owner_answer;
DROP TABLE item_use; DROP TABLE item_origin; DROP TABLE credential_request;
DROP TABLE correction; DROP TABLE owner_interaction;
ALTER TABLE agent DROP COLUMN note;
";

// ---- Fixture: a copy of schema 17 ----

/// The content digest of a sync copy: the algorithm of `content_digest` in
/// `src/vault/sync.rs` ("apassy-sync-content-v1"), over `main`.
fn content_digest(conn: &Connection) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"apassy-sync-content-v1\0");
    let mut tables = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT type, name, tbl_name, sql FROM main.sqlite_schema ORDER BY type, name")
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            ctx.update(b"S");
            for index in 0..4 {
                hash_value(&mut ctx, row.get_ref(index).unwrap());
            }
            let kind: String = row.get(0).unwrap();
            let name: String = row.get(1).unwrap();
            if kind == "table" && name != "sync_meta" {
                tables.push(name);
            }
        }
    }
    for table in tables {
        ctx.update(b"T");
        hash_value(&mut ctx, ValueRef::Text(table.as_bytes()));
        let sql = format!(
            "SELECT * FROM main.\"{}\" ORDER BY rowid",
            table.replace('"', "\"\"")
        );
        let mut stmt = conn.prepare(&sql).unwrap();
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            ctx.update(b"R");
            for index in 0..columns {
                hash_value(&mut ctx, row.get_ref(index).unwrap());
            }
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

fn hash_value(ctx: &mut digest::Context, value: ValueRef<'_>) {
    let len = |bytes: &[u8]| (bytes.len() as u64).to_be_bytes();
    match value {
        ValueRef::Null => ctx.update(b"n"),
        ValueRef::Integer(n) => {
            ctx.update(b"i");
            ctx.update(&n.to_be_bytes());
        }
        ValueRef::Real(x) => {
            ctx.update(b"r");
            ctx.update(&x.to_bits().to_be_bytes());
        }
        ValueRef::Text(bytes) => {
            ctx.update(b"t");
            ctx.update(&len(bytes));
            ctx.update(bytes);
        }
        ValueRef::Blob(bytes) => {
            ctx.update(b"b");
            ctx.update(&len(bytes));
            ctx.update(bytes);
        }
    }
}

fn open_raw(path: &Path, passphrase: &str) -> Connection {
    let conn = Connection::open(path).unwrap();
    crate::common::key_raw(&conn, passphrase).unwrap();
    conn
}

/// The version in the header and in `vault_meta` of the closed file at `path`.
fn versions(path: &Path, passphrase: &str) -> (i64, i64) {
    let conn = open_raw(path, passphrase);
    let header = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    let meta = conn
        .query_row(
            "SELECT schema_version FROM vault_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    conn.close().map_err(|(_, e)| e).unwrap();
    (header, meta)
}

/// Give the closed sync copy at `path` (current schema, written by the app) the version
/// marks of `version`; an earlier version also loses the parts of the later schemas.
/// `digest`: store the content digest of the changed rows, as the push of that app does;
/// else the old digest stays. The stored digest must be the one of this copy of the
/// algorithm.
fn set_schema(path: &Path, passphrase: &str, version: i64, digest: bool) {
    let conn = open_raw(path, passphrase);
    let marks: (i64, i64) = conn
        .query_row(
            "SELECT (SELECT user_version FROM pragma_user_version), schema_version
             FROM vault_meta WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        marks,
        (CURRENT, CURRENT),
        "the app writes the current schema"
    );
    let stored: Vec<u8> = conn
        .query_row(
            "SELECT content_digest FROM sync_meta WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        stored,
        content_digest(&conn),
        "the test digest is the algorithm of the app"
    );
    if version < 38 {
        // Never synthesize an older copy by erasing an enrollment or restore barrier.
        conn.execute_batch(SCHEMA38_ONLY).unwrap();
    }
    if version < 37 {
        conn.execute_batch(
            "DROP TABLE answer_clock;
             DELETE FROM owner_answer WHERE expires_at IS NOT NULL OR unlock_id IS NOT NULL;
             ALTER TABLE owner_answer DROP COLUMN unlock_id;
             ALTER TABLE owner_answer DROP COLUMN expires_at;",
        )
        .unwrap();
    }
    if version < 36 {
        // Schema 36: the programs that the owner allowed (`src/vault/schema36.rs`).
        conn.execute_batch(
            "DROP TRIGGER program_approval_agent_revoke;
             DROP TRIGGER program_approval_agent_delete;
             DROP TABLE program_approval;",
        )
        .unwrap();
    }
    if version < 35 {
        // Schema 35: several folders per credential and public links.
        conn.execute_batch(SCHEMA35_ONLY).unwrap();
    }
    if version < 34 {
        // Schema 34: the key source of relay memberships (`src/vault/schema34.rs`).
        conn.execute_batch("ALTER TABLE relay_membership DROP COLUMN key_source;")
            .unwrap();
    }
    if version < 32 {
        // Schema 32: short-lived credentials and member keys (`src/vault/schema32.rs`).
        // Their sync and bouncer scope triggers go with the tables.
        conn.execute_batch("DROP TABLE member_key; DROP TABLE short_lived;")
            .unwrap();
    }
    if version < 29 {
        // Schema 29: the host of the bouncer brain (`src/vault/schema29.rs`).
        conn.execute_batch(
            "DROP TABLE bouncer_host;
             ALTER TABLE model_candidate DROP COLUMN origin;
             ALTER TABLE model_candidate DROP COLUMN job_host;
             ALTER TABLE model_candidate DROP COLUMN job_id;
             ALTER TABLE model_candidate DROP COLUMN uploaded_to;
             ALTER TABLE model_activation DROP COLUMN heads_sha256;",
        )
        .unwrap();
    }
    if version < 28 {
        // Schema 28: the pinned trust of a relay membership (`src/vault/schema28.rs`).
        conn.execute_batch(
            "ALTER TABLE cloud_node DROP COLUMN push_gateway;
             ALTER TABLE cloud_node DROP COLUMN node_origin;
             ALTER TABLE cloud_node DROP COLUMN tailnet_port;
             ALTER TABLE cloud_node DROP COLUMN tailnet_on;
             ALTER TABLE relay_membership DROP COLUMN alt;
             ALTER TABLE relay_membership DROP COLUMN pin;",
        )
        .unwrap();
    }
    if version < 27 {
        // Schema 27: the Bouncer figures (`src/vault/schema27.rs`).
        conn.execute_batch(
            "DROP INDEX item_use_decision; DROP INDEX cloud_run_decision; DROP TABLE cloud_run;
             ALTER TABLE cloud_agent DROP COLUMN connected_with; ALTER TABLE cloud_agent DROP COLUMN client_id;
             ALTER TABLE decision_log DROP COLUMN wait_ms; ALTER TABLE decision_log DROP COLUMN request;",
        )
        .unwrap();
    }
    if version < 26 {
        // Schema 26: the cloud agents of the node (`src/vault/schema26.rs`).
        conn.execute_batch(
            "DROP TABLE cloud_node; DROP TABLE cloud_item; DROP TABLE cloud_agent;
             ALTER TABLE agent DROP COLUMN kind;",
        )
        .unwrap();
    }
    if version < 23 {
        conn.execute_batch("ALTER TABLE owner_answer DROP COLUMN includes_codes; ALTER TABLE owner_answer DROP COLUMN includes_values")
            .unwrap();
    }
    if version < 22 {
        conn.execute_batch("DROP TABLE access_request_v1; DROP TABLE access_request_creation; DROP TABLE access_request_clock").unwrap();
    }
    if version < 21 {
        conn.execute_batch("DROP TABLE relay_connect_pending")
            .unwrap();
    }
    if version < 20 {
        let names: Vec<String> = conn.prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'bouncer_scope_%'").unwrap()
            .query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        for name in names {
            conn.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
        }
        conn.execute_batch("DROP TABLE bouncer_scope").unwrap();
    }
    if version < 19 {
        conn.execute_batch(SCHEMA19_ONLY).unwrap();
    }
    if version < MID {
        conn.execute_batch(SCHEMA18_ONLY).unwrap();
    }
    conn.execute_batch(&format!(
        "UPDATE vault_meta SET schema_version = {version} WHERE id = 1;
         PRAGMA user_version = {version};"
    ))
    .unwrap();
    if digest {
        let new = content_digest(&conn);
        assert_ne!(new.as_slice(), stored.as_slice(), "vault_meta is content");
        conn.execute(
            "UPDATE sync_meta SET content_digest = ?1 WHERE id = 1",
            [new.as_slice()],
        )
        .unwrap();
    }
    conn.close().map_err(|(_, e)| e).unwrap();
    assert_eq!(versions(path, passphrase), (version, version));
}

fn sha(path: &Path) -> String {
    apassy::sync::file_sha256(path).unwrap()
}

fn item(title: &str, token: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::ApiKey,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![
            Field {
                name: "service".to_owned(),
                value: SecretValue::new("synthetic-service".to_owned()),
                secret: false,
            },
            Field {
                name: "token".to_owned(),
                value: SecretValue::new(token.to_owned()),
                secret: true,
            },
        ],
    }
}

fn titles(vault: &Vault) -> Vec<String> {
    let mut titles: Vec<String> = vault
        .search("")
        .unwrap()
        .into_iter()
        .map(|summary| summary.title)
        .collect();
    titles.sort();
    titles
}

fn token(vault: &Vault, title: &str) -> String {
    let found = vault.search("").unwrap();
    let matches: Vec<_> = found.iter().filter(|item| item.title == title).collect();
    assert_eq!(matches.len(), 1, "one item {title}");
    vault
        .reveal(matches[0].id, "token")
        .unwrap()
        .expose()
        .to_owned()
}

fn content(vault: &Vault) -> [u8; 32] {
    vault.sync_content(&SyncScope::vault()).unwrap()
}

/// Mac A with two items, unlocked, and a sync copy of it with schema 17 marks.
fn mac_a_and_old_copy(root: &Path) -> (Vault, PathBuf) {
    let mut a = Vault::create(&root.join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    a.add(item("Alpha", "SYNTH-alpha")).unwrap();
    a.add(item("Beta", "SYNTH-beta")).unwrap();
    let copy = root.join("old-copy.apassy");
    a.write_sync_copy(&copy, "Mac A").unwrap();
    set_schema(&copy, PASS, OLD, true);
    (a, copy)
}

// ---- Vault: adopt and new passphrase ----

#[test]
fn a_new_mac_adopts_a_schema17_copy_without_a_change_to_the_copy() {
    let root = TempDir::new().unwrap();
    let (mut a, copy) = mac_a_and_old_copy(root.path());
    let before = sha(&copy);
    let identity = Vault::inspect_sync_copy(&copy, PASS).unwrap();
    assert_eq!(identity.vault_id, a.sync_identity().unwrap().vault_id);

    let (mut b, adopted) = Vault::adopt_sync_copy(&copy, &root.path().join("b.db"), PASS).unwrap();
    assert_eq!(adopted.schema, OLD);
    assert!(adopted.outdated());
    assert_eq!(adopted.identity, identity);
    assert_eq!(sha(&copy), before, "the source copy does not change");
    assert_eq!(versions(&copy, PASS), (OLD, OLD));
    b.unlock(PASS).unwrap();
    // The migration adds no edit: the same records, the same synced content.
    assert_eq!(adopted.content, content(&a));
    assert_eq!(content(&b), content(&a));
    assert_eq!(titles(&b), ["Alpha", "Beta"]);
    assert_eq!(token(&b, "Beta"), "SYNTH-beta");
    b.lock().unwrap();
    assert_eq!(versions(b.path(), PASS), (CURRENT, CURRENT));
    b.unlock(PASS).unwrap();

    // The copy of B is the current schema; A takes it with no change and no conflict.
    let b_copy = root.path().join("b-copy.apassy");
    b.write_sync_copy(&b_copy, "Mac B").unwrap();
    assert_eq!(versions(&b_copy, PASS), (CURRENT, CURRENT));
    let report = a.merge_from(&b_copy, &SyncScope::vault()).unwrap();
    assert!(!report.changed_local());
    assert!(report.conflicts.is_empty());
    assert!(!report.remote_outdated());
    assert_eq!(report.remote_schema, CURRENT);
    // The old copy again: nothing to take, but it is outdated.
    let report = a.merge_from(&copy, &SyncScope::vault()).unwrap();
    assert!(!report.changed_local());
    assert!(report.remote_outdated());
    assert_eq!(titles(&a), ["Alpha", "Beta"]);
    assert!(a.conflict_copies().unwrap().is_empty());
    assert_eq!(sha(&copy), before);
}

#[test]
fn schema17_adoption_keeps_the_key_digest_and_schema_checks() {
    let root = TempDir::new().unwrap();
    let (mut a, copy) = mac_a_and_old_copy(root.path());
    let refuse = |source: &Path, passphrase: &str, kind: VaultErrorKind| {
        let before = sha(source);
        assert_eq!(
            Vault::inspect_sync_copy(source, passphrase)
                .unwrap_err()
                .kind(),
            kind
        );
        let dest = root.path().join("refused.db");
        let failed = Vault::adopt_sync_copy(source, &dest, passphrase).map(|_| ());
        assert_eq!(failed.unwrap_err().kind(), kind);
        assert!(!dest.exists(), "a refused copy makes no vault file");
        assert_eq!(sha(source), before, "the source does not change");
    };

    refuse(&copy, WRONG, VaultErrorKind::WrongKeyOrCorrupt);

    // The marks of schema 17 without the digest of a push.
    let stale = root.path().join("stale.apassy");
    a.write_sync_copy(&stale, "Mac A").unwrap();
    set_schema(&stale, PASS, OLD, false);
    refuse(&stale, PASS, VaultErrorKind::WrongKeyOrCorrupt);

    // Schemas beyond the supported 16..=19 range still fail with a valid digest.
    for version in [CURRENT + 1, 15] {
        let path = root.path().join(format!("v{version}.apassy"));
        a.write_sync_copy(&path, "Mac A").unwrap();
        set_schema(&path, PASS, version, true);
        refuse(&path, PASS, VaultErrorKind::UnsupportedSchema);
    }

    // The schema 17 copy still adopts after the refusals.
    let (_, adopted) = Vault::adopt_sync_copy(&copy, &root.path().join("b.db"), PASS).unwrap();
    assert!(adopted.outdated());
}

#[test]
fn a_new_passphrase_comes_from_a_schema17_copy() {
    let root = TempDir::new().unwrap();
    let mut a = Vault::create(&root.path().join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    a.add(item("Alpha", "SYNTH-alpha")).unwrap();
    let seed = root.path().join("seed.apassy");
    a.write_sync_copy(&seed, "Mac A").unwrap();
    let (mut old, _) = Vault::adopt_sync_copy(&seed, &root.path().join("old.db"), PASS).unwrap();
    old.unlock(PASS).unwrap();
    old.change_passphrase(PASS, NEW_PASS).unwrap();
    old.unlock(NEW_PASS).unwrap();
    let copy = root.path().join("old-push.apassy");
    old.write_sync_copy(&copy, "Old Mac").unwrap();
    set_schema(&copy, NEW_PASS, OLD, true);
    let before = sha(&copy);

    let wrong = a.take_passphrase_of_copy_report(&copy, WRONG).unwrap_err();
    assert!(!wrong.rekeyed);
    Vault::verify_passphrase_at(a.path(), PASS).unwrap();
    a.take_passphrase_of_copy(&copy, NEW_PASS).unwrap();
    assert!(!a.is_locked());
    Vault::verify_passphrase_at(a.path(), NEW_PASS).unwrap();
    assert!(Vault::verify_passphrase_at(a.path(), PASS).is_err());
    assert_eq!(sha(&copy), before);
    assert_eq!(token(&a, "Alpha"), "SYNTH-alpha");
}

// ---- Folder sync ----

fn folder_sync(root: &Path, mac: &str, vault_path: &Path, folder: &Path) -> FolderSync {
    let data = root.join(mac);
    fs::create_dir_all(&data).unwrap();
    FolderSync::new(SyncConfig::in_data_dir(&data, vault_path, folder, "vault"))
}

#[test]
fn folder_sync_adopts_a_schema17_file_and_a_new_passphrase_replaces_it() {
    let root = TempDir::new().unwrap();
    let folder = root.path().join("Dropbox").join("Apassy");
    fs::create_dir_all(&folder).unwrap();
    let mut a = Vault::create(&root.path().join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    a.add(item("Alpha", "SYNTH-alpha")).unwrap();
    let sync_a = folder_sync(root.path(), "a-data", a.path(), &folder);
    let name = sync_a.enable(&mut a, "Personal").unwrap().file_name;
    let file = folder.join(&name);
    // An old Mac pushed this file: schema 17.
    set_schema(&file, PASS, OLD, true);
    let before = sha(&file);

    // A new Mac adopts it.
    let c_path = root.path().join("c.db");
    let sync_c = folder_sync(root.path(), "c-data", &c_path, &folder);
    let (mut c, report) = sync_c.adopt(&name, PASS).unwrap();
    assert_eq!(
        report.identity.vault_id,
        a.sync_identity().unwrap().vault_id
    );
    assert_eq!(sha(&file), before, "adoption reads the file only");
    c.unlock(PASS).unwrap();
    assert_eq!(content(&c), content(&a));
    assert!(sync_c.sync(&mut c).unwrap().pushed);
    assert_eq!(versions(&file, PASS), (CURRENT, CURRENT));
    assert!(!sync_c.sync(&mut c).unwrap().pushed);
    // An edit on the new Mac goes up with the current schema.
    c.add(item("Gamma", "SYNTH-gamma")).unwrap();
    assert!(sync_c.sync(&mut c).unwrap().pushed);
    assert_eq!(versions(&file, PASS), (CURRENT, CURRENT));
    let outcome = sync_a.sync(&mut a).unwrap();
    let merge = outcome.merge.unwrap();
    assert_eq!((merge.inserted, merge.updated), (1, 0));
    assert!(!merge.remote_outdated());
    assert!(!outcome.pushed);

    // The old Mac changes the passphrase and pushes schema 17 again.
    let (mut old, _) = Vault::adopt_sync_copy(&file, &root.path().join("old.db"), PASS).unwrap();
    old.unlock(PASS).unwrap();
    old.change_passphrase(PASS, NEW_PASS).unwrap();
    old.unlock(NEW_PASS).unwrap();
    let push = root.path().join("old-push.apassy");
    old.write_sync_copy(&push, "Old Mac").unwrap();
    set_schema(&push, NEW_PASS, OLD, true);
    fs::rename(&push, &file).unwrap();
    assert!(
        sync_a.sync(&mut a).is_err(),
        "the key of A does not open it"
    );
    let outcome = sync_a.take_new_passphrase(&mut a, NEW_PASS).unwrap();
    let merge = outcome.merge.unwrap();
    assert!(!merge.changed_local());
    assert!(merge.remote_outdated());
    assert!(outcome.pushed, "the same content, but an earlier schema");
    assert_eq!(versions(&file, NEW_PASS), (CURRENT, CURRENT));
    assert_eq!(titles(&a), ["Alpha", "Gamma"]);
    let again = sync_a.sync(&mut a).unwrap();
    assert!(again.merge.is_none());
    assert!(!again.pushed);
}

// ---- Relay ----

struct Mac {
    data: PathBuf,
    vault_path: PathBuf,
    sync: RelaySync,
}

fn mac(root: &TempDir, name: &str, url: &str) -> Mac {
    let data = root.path().join(name).join("Apassy");
    fs::create_dir_all(&data).unwrap();
    let vault_path = data.join("vault.db");
    Mac {
        sync: RelaySync::new(RelayConfig::in_data_dir(&data, &vault_path, url, "vault")),
        data,
        vault_path,
    }
}

fn join(a: &Mac, vault_a: &Vault, device_name: &str) -> JoinedDevice {
    let code = a.sync.create_link(vault_a).unwrap();
    let pending = PendingJoin::request(&code.link, "", device_name).unwrap();
    assert!(pending.poll().unwrap().is_none());
    let links = a.sync.pending_links(vault_a, Some(&code)).unwrap();
    a.sync.confirm_link(vault_a, &links[0]).unwrap();
    pending.poll().unwrap().unwrap()
}

/// Mac A made the team; Mac B, the old Mac, joined. Both are unlocked.
struct Team {
    root: TempDir,
    relay: FakeRelay,
    a: Mac,
    vault_a: Vault,
    vault_b: Vault,
}

fn team() -> Team {
    let root = TempDir::new().unwrap();
    let relay = FakeRelay::start();
    let a = mac(&root, "a", &relay.url);
    let b = mac(&root, "b", &relay.url);
    let mut vault_a = Vault::create(&a.vault_path, PASS).unwrap();
    vault_a.unlock(PASS).unwrap();
    vault_a.add(item("Alpha", "SYNTH-alpha")).unwrap();
    a.sync
        .create_team(
            &mut vault_a,
            "Personal",
            &relay.team_code(),
            "Synthetic MacBook",
        )
        .unwrap();
    let joined = join(&a, &vault_a, "Synthetic old Mac");
    let download = joined.download(&b.data.join("sync")).unwrap();
    let (mut vault_b, _) = b.sync.adopt(&joined, &download, PASS).unwrap();
    vault_b.unlock(PASS).unwrap();
    Team {
        root,
        relay,
        a,
        vault_a,
        vault_b,
    }
}

/// The old Mac pushes its vault as a schema 17 copy: the next version, signed with its
/// device key.
fn old_mac_push(team: &mut Team) {
    let path = team.root.path().join("old-push.apassy");
    team.vault_b.write_sync_copy(&path, "Old Mac").unwrap();
    set_schema(&path, PASS, OLD, true);
    let bytes = fs::read(&path).unwrap();
    let heads = team.relay.heads();
    let last = heads.last().unwrap();
    let row = team.vault_b.relay_device().unwrap().unwrap();
    let key = DeviceKey::from_pkcs8(row.key_pkcs8).unwrap();
    let fields = HeadFields {
        version: last.version + 1,
        previous: last.hash(),
        snapshot_sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
        device_id: row.device_id,
        ..HeadFields::parse(&last.text).unwrap()
    };
    let signed = SignedHead::sign(fields, &key).unwrap();
    team.relay.replace_from(vec![(
        StoredHead {
            version: last.version + 1,
            text: signed.text,
            signature: signed.signature,
            device_id: row.device_id,
        },
        bytes,
    )]);
}

#[test]
fn a_schema17_relay_copy_is_replaced_also_with_the_same_content_and_after_a_failed_push() {
    let mut t = team();
    old_mac_push(&mut t);
    assert_eq!(t.relay.version(), 2);
    let puts = t.relay.count("PUT /v1/sync/snapshot");

    // The first push fails: the next sync pushes without a new download.
    t.relay.fail_next("PUT /v1/sync/snapshot", 1, 500);
    assert!(t.a.sync.sync(&mut t.vault_a).is_err());
    assert_eq!(t.relay.version(), 2);
    assert!(
        t.a.sync.local_changed(&t.vault_a).unwrap(),
        "an upgrade waits"
    );
    let downloads = t.relay.count("GET /v1/sync/snapshot");
    let outcome = t.a.sync.sync(&mut t.vault_a).unwrap();
    assert!(outcome.pushed, "the same content, but an earlier schema");
    assert!(outcome.merge.is_none());
    assert_eq!(t.relay.count("GET /v1/sync/snapshot"), downloads);
    assert_eq!(t.relay.version(), 3);
    assert!(t.relay.count("PUT /v1/sync/snapshot") > puts);
    let again = t.a.sync.sync(&mut t.vault_a).unwrap();
    assert!(!again.pushed);
    assert!(again.merge.is_none());

    // Another Mac of schema 20 reads version 3 with the current schema.
    let c = mac(&t.root, "c", &t.relay.url);
    let joined = join(&t.a, &t.vault_a, "Synthetic Mac mini");
    let download = joined.download(&c.data.join("sync")).unwrap();
    let (mut vault_c, _) = c.sync.adopt(&joined, &download, PASS).unwrap();
    vault_c.unlock(PASS).unwrap();
    assert_eq!(titles(&vault_c), ["Alpha"]);
    assert_eq!(content(&vault_c), content(&t.vault_a));
    let outcome = c.sync.sync(&mut vault_c).unwrap();
    assert!(!outcome.pushed, "a current copy needs no upgrade");
    assert_eq!(t.relay.version(), 3);
}

#[test]
fn a_schema17_relay_copy_merges_an_edit_and_the_schema_in_the_report() {
    let mut t = team();
    let alpha = t.vault_b.search("").unwrap()[0].clone();
    t.vault_b
        .update(
            alpha.id,
            alpha.revision,
            item("Alpha", "SYNTH-alpha-old-mac"),
        )
        .unwrap();
    old_mac_push(&mut t);
    let outcome = t.a.sync.sync(&mut t.vault_a).unwrap();
    let merge = outcome.merge.unwrap();
    assert_eq!((merge.inserted, merge.updated), (0, 1));
    assert!(merge.conflicts.is_empty());
    assert_eq!(merge.remote_schema, OLD);
    assert!(merge.remote_outdated());
    assert!(outcome.pushed);
    assert_eq!(t.relay.version(), 3);
    assert_eq!(token(&t.vault_a, "Alpha"), "SYNTH-alpha-old-mac");
    assert!(t.vault_a.conflict_copies().unwrap().is_empty());
}

#[test]
fn a_new_mac_adopts_a_schema17_relay_copy_and_its_first_sync_upgrades_it() {
    let mut t = team();
    old_mac_push(&mut t);
    let c = mac(&t.root, "c", &t.relay.url);
    let joined = join(&t.a, &t.vault_a, "Synthetic Mac mini");
    let download = joined.download(&c.data.join("sync")).unwrap();
    // A wrong passphrase makes no file; the download stays for the next try.
    assert!(c.sync.adopt(&joined, &download, WRONG).is_err());
    assert!(!c.vault_path.exists());
    let (mut vault_c, report) = c.sync.adopt(&joined, &download, PASS).unwrap();
    assert_eq!(
        report.identity.vault_id,
        t.vault_a.sync_identity().unwrap().vault_id
    );
    vault_c.unlock(PASS).unwrap();
    assert_eq!(titles(&vault_c), ["Alpha"]);
    assert_eq!(content(&vault_c), content(&t.vault_b));

    let downloads = t.relay.count("GET /v1/sync/snapshot");
    let outcome = c.sync.sync(&mut vault_c).unwrap();
    assert!(outcome.pushed, "the adopted copy was outdated");
    assert!(outcome.merge.is_none());
    assert_eq!(t.relay.count("GET /v1/sync/snapshot"), downloads);
    assert_eq!(t.relay.version(), 3);
    assert!(!c.sync.sync(&mut vault_c).unwrap().pushed);

    // Mac A merges version 3: the current schema, the same records.
    let outcome = t.a.sync.sync(&mut t.vault_a).unwrap();
    let merge = outcome.merge.unwrap();
    assert_eq!(merge.remote_schema, CURRENT);
    assert!(!merge.changed_local());
    assert!(!outcome.pushed);
}

// ---- Schema 18 values and a copy of schema 17 ----

fn id_of(vault: &Vault, title: &str) -> u64 {
    let found = vault.search("").unwrap();
    let matches: Vec<_> = found.iter().filter(|item| item.title == title).collect();
    assert_eq!(matches.len(), 1, "one item {title}");
    matches[0].id
}

/// Mac A puts a credential in a folder with "Always ask"; an old Mac (schema 17) changes
/// another one and adds one. Its copy merges: the edit and the new credential come, the
/// folder and "Always ask" of Mac A stay. Mac A then writes a copy of schema 18 that
/// replaces the old one, and a new Mac gets the folder and the policy from it.
#[test]
fn a_17_copy_merges_and_is_replaced_by_an_18_copy() {
    let root = TempDir::new().unwrap();
    let (mut a, copy) = mac_a_and_old_copy(root.path());
    let (mut old, adopted) =
        Vault::adopt_sync_copy(&copy, &root.path().join("old.db"), PASS).unwrap();
    assert!(adopted.outdated());
    old.unlock(PASS).unwrap();

    let acme = a.create_folder(None, "Acme").unwrap();
    let alpha = id_of(&a, "Alpha");
    a.set_item_folder(alpha, Some(&acme.uuid)).unwrap();
    a.set_always_ask(alpha, true).unwrap();
    let beta = id_of(&old, "Beta");
    let revision = old.details(beta).unwrap().summary.revision;
    old.update(beta, revision, item("Beta", "SYNTH-beta-old-mac"))
        .unwrap();
    old.add(item("Gamma", "SYNTH-gamma")).unwrap();
    let push = root.path().join("old-push.apassy");
    old.write_sync_copy(&push, "Old Mac").unwrap();
    set_schema(&push, PASS, OLD, true);
    let before = sha(&push);

    let report = a.merge_from(&push, &SyncScope::vault()).unwrap();
    assert_eq!((report.inserted, report.updated, report.deleted), (1, 1, 0));
    assert!(report.conflicts.is_empty());
    assert_eq!(report.remote_schema, OLD);
    assert!(report.remote_outdated());
    assert_eq!(sha(&push), before, "the merge reads the copy only");
    assert_eq!(versions(&push, PASS), (OLD, OLD));
    assert_eq!(titles(&a), ["Alpha", "Beta", "Gamma"]);
    assert_eq!(token(&a, "Beta"), "SYNTH-beta-old-mac");
    assert_eq!(a.item_folder(alpha).unwrap(), Some(acme.uuid.clone()));
    assert!(a.always_ask(alpha).unwrap());
    let gamma = id_of(&a, "Gamma");
    assert_eq!(a.item_folder(gamma).unwrap(), None);
    assert!(!a.always_ask(gamma).unwrap());

    // The copy of schema 18 replaces the old one.
    let current = root.path().join("a-copy.apassy");
    a.write_sync_copy(&current, "Mac A").unwrap();
    assert_eq!(versions(&current, PASS), (CURRENT, CURRENT));
    let (mut b, adopted) =
        Vault::adopt_sync_copy(&current, &root.path().join("b.db"), PASS).unwrap();
    assert!(!adopted.outdated());
    b.unlock(PASS).unwrap();
    assert_eq!(content(&b), content(&a));
    let b_alpha = id_of(&b, "Alpha");
    assert_eq!(b.item_folder(b_alpha).unwrap(), Some(acme.uuid.clone()));
    assert!(b.always_ask(b_alpha).unwrap());
    assert_eq!(b.folder_path(Some(&acme.uuid)).unwrap(), ["Acme"]);

    // The old copy again: nothing to take, and it is still outdated.
    let again = a.merge_from(&push, &SyncScope::vault()).unwrap();
    assert!(!again.changed_local());
    assert!(again.remote_outdated());
    assert!(a.always_ask(alpha).unwrap());
    assert_eq!(content(&b), content(&a));
}

// ---- Schema 19 values and a copy of schema 18 ----

fn point(fill: u8) -> Vec<u8> {
    let mut key = vec![0x04];
    key.extend_from_slice(&[fill; 64]);
    key
}

/// Mac A registers a trusted device and makes Alpha a mirror; then its copy goes out as
/// schema 18 (the app of schema 18 has no trusted devices and no homes). A Mac of
/// schema 18 changes Alpha, adds Gamma, and makes a folder. Its copy merges: the edit,
/// the new credential, and the folder come; the trusted device and the home of Mac A
/// stay, also on the credential that the old copy replaced. Mac A then writes a copy of
/// schema 20 that replaces the old one, and a new Mac gets the device and the home.
#[test]
fn an_18_copy_merges_and_is_replaced_by_a_19_copy() {
    let root = TempDir::new().unwrap();
    let mut a = Vault::create(&root.path().join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    a.add(item("Alpha", "SYNTH-alpha")).unwrap();
    a.add(item("Beta", "SYNTH-beta")).unwrap();
    let device = a
        .register_trusted_device(
            "mac-a-device",
            "Synthetic MacBook",
            apassy::vault::TrustedDeviceKind::Mac,
            &point(1),
            None,
        )
        .unwrap();
    let alpha = id_of(&a, "Alpha");
    let home = apassy::vault::ItemHome {
        shared_vault_uuid: "5a".repeat(16),
        home_uuid: "6b".repeat(16),
    };
    a.set_item_home(alpha, &home).unwrap();
    let copy = root.path().join("mid-copy.apassy");
    a.write_sync_copy(&copy, "Mac A").unwrap();
    set_schema(&copy, PASS, MID, true);
    let (mut old, adopted) =
        Vault::adopt_sync_copy(&copy, &root.path().join("old.db"), PASS).unwrap();
    assert_eq!(adopted.schema, MID);
    assert!(adopted.outdated());
    old.unlock(PASS).unwrap();
    assert!(
        old.trusted_devices().unwrap().is_empty(),
        "an 18 copy has none"
    );
    assert_eq!(old.item_home(id_of(&old, "Alpha")).unwrap(), None);

    let old_alpha = id_of(&old, "Alpha");
    let revision = old.details(old_alpha).unwrap().summary.revision;
    old.update(old_alpha, revision, item("Alpha", "SYNTH-alpha-old-mac"))
        .unwrap();
    old.add(item("Gamma", "SYNTH-gamma")).unwrap();
    let old_folder = old.create_folder(None, "Old folder").unwrap();
    let push = root.path().join("old-push.apassy");
    old.write_sync_copy(&push, "Old Mac").unwrap();
    set_schema(&push, PASS, MID, true);
    let before = sha(&push);

    let report = a.merge_from(&push, &SyncScope::vault()).unwrap();
    assert_eq!((report.inserted, report.updated, report.deleted), (1, 1, 0));
    assert!(report.conflicts.is_empty());
    assert_eq!(report.folders, 1, "the folder of schema 18 comes");
    assert_eq!(report.remote_schema, MID);
    assert!(report.remote_outdated());
    assert_eq!(sha(&push), before, "the merge reads the copy only");
    assert_eq!(versions(&push, PASS), (MID, MID));
    assert_eq!(titles(&a), ["Alpha", "Beta", "Gamma"]);
    assert_eq!(token(&a, "Alpha"), "SYNTH-alpha-old-mac");
    assert_eq!(a.item_home(alpha).unwrap(), Some(home.clone()));
    assert_eq!(a.trusted_devices().unwrap(), std::slice::from_ref(&device));
    assert_eq!(a.folders().unwrap()[0].uuid, old_folder.uuid);
    assert_eq!(a.item_home(id_of(&a, "Gamma")).unwrap(), None);

    // The current copy replaces the old one.
    let current = root.path().join("a-copy.apassy");
    a.write_sync_copy(&current, "Mac A").unwrap();
    assert_eq!(versions(&current, PASS), (CURRENT, CURRENT));
    let (mut b, adopted) =
        Vault::adopt_sync_copy(&current, &root.path().join("b.db"), PASS).unwrap();
    assert!(!adopted.outdated());
    b.unlock(PASS).unwrap();
    assert_eq!(content(&b), content(&a));
    assert_eq!(b.item_home(id_of(&b, "Alpha")).unwrap(), Some(home.clone()));
    assert_eq!(b.trusted_devices().unwrap(), [device]);
    assert!(b.relay_memberships().unwrap().is_empty());

    // The old copy again: nothing to take, and it is still outdated.
    let again = a.merge_from(&push, &SyncScope::vault()).unwrap();
    assert!(!again.changed_local());
    assert!(again.remote_outdated());
    assert_eq!(a.item_home(alpha).unwrap(), Some(home));
    assert_eq!(content(&b), content(&a));
}

/// The schema before schema 29 in the migration chain (`src/vault/schema29.rs`,
/// `PREVIOUS_SCHEMA_VERSION`). Change it with that constant when the step is renumbered.
const BEFORE_29: i64 = 28;

/// Schema 29 (ADR 0035, plan 0035 C2): the host of the bouncer brain is local. A pushed
/// copy has no row of `bouncer_host` and no bearer. A copy of the previous schema merges
/// and keeps the host of this Mac. A device refuses a copy of a later schema, as a device
/// of the previous schema refuses a copy of 29 (`UnsupportedSchema`).
#[test]
fn a_pushed_copy_has_no_bouncer_host_row_and_a_later_copy_is_refused() {
    const BEARER: &str = "SYNTH-sync-bearer-0123456789abcdef";
    let root = TempDir::new().unwrap();
    let mut a = Vault::create(&root.path().join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    a.add(item("Alpha", "SYNTH-alpha")).unwrap();
    let host = apassy::vault::BouncerHostChange {
        kind: apassy::vault::BouncerHostKind::OwnServer,
        url: "https://brain.synthetic.ts.net".to_owned(),
        bearer: Some(SecretValue::new(BEARER.to_owned())),
        consent_version: apassy::vault::HOSTING_CONSENT_VERSION,
    };
    for role in apassy::vault::BouncerHostRole::ALL {
        a.set_bouncer_host(role, &host, 1_700_000_000).unwrap();
    }

    // The pushed copy: the table is there and empty, and the bearer is in no byte of it.
    let copy = root.path().join("a-copy.apassy");
    a.write_sync_copy(&copy, "Mac A").unwrap();
    assert_eq!(versions(&copy, PASS), (CURRENT, CURRENT));
    let conn = open_raw(&copy, PASS);
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM bouncer_host", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0, "a pushed copy carries no host row");
    conn.close().map_err(|(_, e)| e).unwrap();
    let (mut b, adopted) = Vault::adopt_sync_copy(&copy, &root.path().join("b.db"), PASS).unwrap();
    assert!(!adopted.outdated());
    b.unlock(PASS).unwrap();
    for role in apassy::vault::BouncerHostRole::ALL {
        assert_eq!(b.bouncer_host(role).unwrap(), None, "{role:?}");
        assert!(b.bouncer_host_bearer(role).unwrap().is_none());
    }
    assert_eq!(titles(&b), ["Alpha"]);

    // A copy of the previous schema merges; the host of this Mac stays.
    b.add(item("Beta", "SYNTH-beta")).unwrap();
    let old = root.path().join("b-old.apassy");
    b.write_sync_copy(&old, "Mac B").unwrap();
    set_schema(&old, PASS, BEFORE_29, true);
    let report = a.merge_from(&old, &SyncScope::vault()).unwrap();
    assert_eq!(report.remote_schema, BEFORE_29);
    assert!(report.remote_outdated());
    assert_eq!(titles(&a), ["Alpha", "Beta"]);
    // A copy of schema 27, before the pinned trust of schema 28, merges too.
    b.add(item("Gamma", "SYNTH-gamma")).unwrap();
    let older = root.path().join("b-27.apassy");
    b.write_sync_copy(&older, "Mac B").unwrap();
    set_schema(&older, PASS, 27, true);
    let report = a.merge_from(&older, &SyncScope::vault()).unwrap();
    assert_eq!(report.remote_schema, 27);
    assert_eq!(titles(&a), ["Alpha", "Beta", "Gamma"]);
    let kept = a
        .bouncer_host(apassy::vault::BouncerHostRole::Hosting)
        .unwrap()
        .expect(concat!("the host of this ", apassy::computer!(), " stays"));
    assert_eq!(kept.url, "https://brain.synthetic.ts.net");
    assert_eq!(
        a.bouncer_host_bearer(apassy::vault::BouncerHostRole::Hosting)
            .unwrap()
            .unwrap()
            .expose(),
        BEARER
    );

    // A copy of a later schema is refused for adoption and for a merge, and the copy
    // does not change.
    let later = root.path().join("later.apassy");
    a.write_sync_copy(&later, "Mac A").unwrap();
    set_schema(&later, PASS, CURRENT + 1, true);
    let before = sha(&later);
    assert_eq!(
        Vault::adopt_sync_copy(&later, &root.path().join("c.db"), PASS)
            .unwrap_err()
            .kind(),
        VaultErrorKind::UnsupportedSchema
    );
    assert_eq!(
        a.merge_from(&later, &SyncScope::vault())
            .unwrap_err()
            .kind(),
        VaultErrorKind::UnsupportedSchema
    );
    assert_eq!(sha(&later), before);
    // Schema 28 (the pinned trust of a membership) is right before 29, so no number
    // between them is left to refuse; the copies of 28 and 27 merged above.
    const { assert!(BEFORE_29 + 1 == 29) };
}

/// The schema before schema 32 in the migration chain (`src/vault/schema32.rs`,
/// `PREVIOUS_SCHEMA_VERSION`). Change it with that constant when the step is renumbered.
const BEFORE_32: i64 = 29;
/// The schema of `short_lived` and `member_key`.
const SCHEMA_32: i64 = 32;

const AWS_KEY_ID: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

fn aws_pair(title: &str) -> ItemDraft {
    ItemDraft {
        title: title.to_owned(),
        kind: CredentialKind::Custom,
        notes: String::new(),
        tags: Vec::new(),
        fields: vec![
            Field {
                name: "access_key_id".to_owned(),
                value: SecretValue::new(AWS_KEY_ID.to_owned()),
                secret: false,
            },
            Field {
                name: "secret_access_key".to_owned(),
                value: SecretValue::new(AWS_SECRET.to_owned()),
                secret: true,
            },
        ],
    }
}

/// Schema 32 (plan s6 unit D): the source rows and member keys sync with their item and
/// hold no secret. A row that is off keeps its settings on the other Mac, and the switch
/// syncs. A copy of the previous schema has no such rows: it merges, and this Mac keeps
/// its source (way C stays on). The numbers between the previous schema and 32 belong to
/// no build and are refused, as a device of the previous schema refuses a copy of 32.
#[test]
fn short_lived_settings_sync_and_hold_no_secret() {
    let root = TempDir::new().unwrap();
    let mut a = Vault::create(&root.path().join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    let source = a.add(aws_pair("AWS source")).unwrap().id;
    let member = a.add(aws_pair("AWS member key")).unwrap().id;
    let settings = r#"{"region":"eu-central-1","services":["s3"]}"#;
    let (mut a, _) = crate::common::make_source(
        a,
        PASS,
        source,
        apassy::vault::ShortLivedKind::AwsSts,
        settings,
        1_700_000_000,
    );
    a.set_short_lived_enabled(source, false, 1_700_000_100)
        .unwrap();
    a.add_member_key(
        &apassy::vault::NewMemberKey {
            item_id: member,
            source_item_id: source,
            team_id: "team-synthetic".to_owned(),
            member_id: 2,
            manager: apassy::vault::KeyManagerKind::AwsIam,
            remote_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
        },
        1_700_000_200,
    )
    .unwrap();

    // The pushed copy has both rows, and no column of them holds the secret.
    let copy = root.path().join("a-copy.apassy");
    a.write_sync_copy(&copy, "Mac A").unwrap();
    assert_eq!(versions(&copy, PASS), (CURRENT, CURRENT));
    let conn = open_raw(&copy, PASS);
    for sql in [
        "SELECT kind || settings || enabled FROM short_lived",
        "SELECT source_uuid || team_id || member_id || manager || remote_id FROM member_key",
    ] {
        let rows: Vec<String> = conn
            .prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows.len(), 1, "{sql}");
        for row in rows {
            assert!(!row.contains(AWS_SECRET), "{sql}");
        }
    }
    conn.close().map_err(|(_, e)| e).unwrap();

    // Mac B adopts it: the source is off with its settings, the member key is linked.
    let (mut b, adopted) = Vault::adopt_sync_copy(&copy, &root.path().join("b.db"), PASS).unwrap();
    assert!(!adopted.outdated());
    b.unlock(PASS).unwrap();
    let b_source = id_of(&b, "AWS source");
    let b_member = id_of(&b, "AWS member key");
    let row = b.short_lived(b_source).unwrap().expect("synced row");
    assert!(!row.enabled);
    assert_eq!(row.settings_json, settings);
    let key = b.member_key(b_member).unwrap().expect("synced member key");
    assert_eq!(key.source_item_id, Some(b_source));
    assert_eq!(key.member_id, 2);
    assert_eq!(content(&b), content(&a));

    // The switch syncs back.
    b.set_short_lived_enabled(b_source, true, 1_700_000_300)
        .unwrap();
    let back = root.path().join("b-copy.apassy");
    b.write_sync_copy(&back, "Mac B").unwrap();
    a.merge_from(&back, &SyncScope::vault()).unwrap();
    assert!(a.short_lived(source).unwrap().unwrap().enabled);
    assert_eq!(content(&a), content(&b));

    // A copy of the previous schema has no rows of 32; this Mac keeps its own.
    b.add(item("Beta", "SYNTH-beta")).unwrap();
    let old = root.path().join("b-old.apassy");
    b.write_sync_copy(&old, "Mac B").unwrap();
    set_schema(&old, PASS, BEFORE_32, true);
    let report = a.merge_from(&old, &SyncScope::vault()).unwrap();
    assert_eq!(report.remote_schema, BEFORE_32);
    assert!(report.remote_outdated());
    assert!(titles(&a).contains(&"Beta".to_owned()));
    let kept = a.short_lived(source).unwrap().expect("way C stays");
    assert!(kept.enabled);
    assert_eq!(kept.settings_json, settings);
    assert!(a.member_key(member).unwrap().is_some());

    // No build has a schema between the previous one and 32. (The loop ran to CURRENT
    // and so wanted schema 32 refused; it never ran while the AWS item of this test could
    // not be added.)
    for gap in (BEFORE_32 + 1)..SCHEMA_32 {
        let path = root.path().join(format!("gap-{gap}.apassy"));
        a.write_sync_copy(&path, "Mac A").unwrap();
        set_schema(&path, PASS, gap, true);
        assert_eq!(
            a.merge_from(&path, &SyncScope::vault()).unwrap_err().kind(),
            VaultErrorKind::UnsupportedSchema,
            "{gap}"
        );
    }
}

/// Way C is a safety switch: when one Mac turns it off and another Mac edits the same
/// credential at the same time, the merge keeps it on, on both Macs, as "Always ask".
#[test]
fn a_concurrent_edit_keeps_way_c_on() {
    let root = TempDir::new().unwrap();
    let mut a = Vault::create(&root.path().join("a.db"), PASS).unwrap();
    a.unlock(PASS).unwrap();
    let source = a.add(aws_pair("AWS source")).unwrap().id;
    let (mut a, _) = crate::common::make_source(
        a,
        PASS,
        source,
        apassy::vault::ShortLivedKind::AwsSts,
        "{}",
        1_700_000_000,
    );
    let copy = root.path().join("seed.apassy");
    a.write_sync_copy(&copy, "Mac A").unwrap();
    let (mut b, _) = Vault::adopt_sync_copy(&copy, &root.path().join("b.db"), PASS).unwrap();
    b.unlock(PASS).unwrap();
    let b_source = id_of(&b, "AWS source");

    // Mac A turns way C off; Mac B renames the credential, without seeing A's change.
    a.set_short_lived_enabled(source, false, 1_700_000_100)
        .unwrap();
    let revision = b.details(b_source).unwrap().summary.revision;
    b.update(b_source, revision, aws_pair("AWS source renamed"))
        .unwrap();

    let from_b = root.path().join("b-copy.apassy");
    b.write_sync_copy(&from_b, "Mac B").unwrap();
    a.merge_from(&from_b, &SyncScope::vault()).unwrap();
    let from_a = root.path().join("a-copy.apassy");
    a.write_sync_copy(&from_a, "Mac A").unwrap();
    b.merge_from(&from_a, &SyncScope::vault()).unwrap();

    for (vault, id) in [(&a, source), (&b, b_source)] {
        let row = vault.short_lived(id).unwrap().expect("the source stays");
        assert!(row.enabled, "way C stays on after a concurrent edit");
    }
}
