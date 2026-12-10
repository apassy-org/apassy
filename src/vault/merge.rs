//! Record-level sync of the credentials (schema 14, ADR 0014).
//!
//! The unit of sync is a credential: the item row with its tags, fields, archive state,
//! declaration, environment variable, and connector. Each item has a stable `uuid`,
//! `updated_at` (Unix milliseconds), `updated_by` (the random device ID of the vault
//! file that changed it), and a version vector `clock` (device ID to a count of its
//! changes). SQL triggers keep the time and the device: an insert gives a random UUID,
//! and each change of the item or of one of its child rows sets them. A delete leaves a
//! tombstone. So each write path of the app is covered without an edit. Before each
//! merge and each push, [`stamp`] counts each change since the last stamp in the clock of
//! this device.
//!
//! A merge compares clocks. A copy whose clock the local one contains is old: it changes
//! nothing, so an old copy cannot undo a newer change. A copy whose clock contains the
//! local one is newer: it replaces the credential. Two clocks that each have a change
//! the other lacks are a conflict: the later change (time, then device ID) wins, and the
//! other version stays as an archived conflict copy.
//!
//! Everything else stays on each Mac ([`LOCAL_TABLES`]): agents, grants, rules,
//! activity, learning data, requests, waits, review marks, and the sync bookkeeping. A
//! pushed copy has none of their rows.
//!
//! A merge reads the other copy through `ATTACH` on the open connection, without a key
//! argument: SQLCipher then uses the key of the vault. A copy that another Mac rekeyed
//! does not open, and the app asks for the new passphrase.
//!
//! A credential is in any number of folders (schema 35). Each `item_folder` row is one
//! membership with its own version and a tombstone (`removed_at`) when it ended, and it
//! merges on its own ([`merge_folder_rows`]): the later of the add and the removal wins
//! with all its values, `added_at` included, and a removal wins a tie, so every device
//! agrees on the first folder. A change of a membership does not change the version of
//! the credential, so a folder change on one device and an edit of the credential on
//! another make no conflict copy. So two removals on two devices both hold, a membership of a
//! folder that another device deleted stays gone, and concurrent moves of one credential
//! from "Work" to "Home" and from "Work" to "Bills" leave it in "Home" and "Bills". Between
//! two copies of schema 35 the folders are no part of a conflict of the credential. The
//! content hash counts the live memberships: a credential in no folder or one folder has
//! the hash of schema 34, where the folder was part of the credential; a copy of schema 34
//! still merges that way ([`keep_local_v35`], [`set_folder_rows`]).
//!
//! Folders, shared vaults, and vault secrets (schema 18), trusted devices (schema 19), and
//! public links (schema 35) are not credentials. Their rows sync one by one: the later
//! `(updated_at, updated_by)` wins ([`merge_lww`]). A deleted folder keeps its row with `deleted_at`, so the delete
//! reaches the other Macs and wins over an older edit. A removed trusted device and a
//! revoked public link win over any edit, also a later one: they stay removed.
//!
//! A copy of an earlier schema ([`OLDEST_UPGRADABLE_SCHEMA`] 16 to
//! [`UPGRADABLE_SCHEMA`] 18) passes the checks of its own schema first. It has none of
//! the rows of the later schemas, so the merge keeps the values of this vault for its
//! records in memory ([`keep_local_v18`], [`keep_local_v19`]), takes none of those
//! tables from it, and the copy does not change. Schema 16 ordinary `passkey_*` fields
//! also get the deterministic free names of the local schema-17 migration in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::digest;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use super::sync::{SyncIdentity, content_digest, hash_value, read_sync_row, to_hex};
use super::types::{SCHEMA_VERSION, VaultErrorKind, VaultResult, err};
use super::{
    FOLDER_SCHEMA_VERSION, MAX_ITEM_EVENTS, TRUSTED_DEVICE_SCHEMA_VERSION, Vault, agents, history,
    schema18, schema19, schema32, schema35, schema36, schema37, verify_expected_columns_in,
};

/// Child tables of a credential in schema 14. Their triggers come with schema 14.
const CHILD_TABLES_V14: [&str; 6] = [
    "item_tag",
    "item_field",
    "item_archive",
    "declaration",
    "env_binding",
    "destination",
];

/// Tables of a credential besides the item row. Each row names its item in `item_id`.
pub(super) const CHILD_TABLES: [&str; 11] = [
    CHILD_TABLES_V14[0],
    CHILD_TABLES_V14[1],
    CHILD_TABLES_V14[2],
    CHILD_TABLES_V14[3],
    CHILD_TABLES_V14[4],
    CHILD_TABLES_V14[5],
    schema18::CHILD_TABLES_V18[0],
    schema18::CHILD_TABLES_V18[1],
    schema18::CHILD_TABLES_V18[2],
    schema18::CHILD_TABLES_V18[3],
    schema19::CHILD_TABLES_V19[0],
];

/// Tables that stay on each Mac. A pushed copy keeps only the default companion setting, and a merge never
/// reads them from another copy.
pub const LOCAL_TABLES: [&str; 43] = [
    "agent",
    "grant_rule",
    "activity",
    "activity_item",
    "exec_grant",
    "run_log",
    "restore_review",
    "access_request",
    "decision_log",
    "remembered_pattern",
    "calibration",
    "waiting_run",
    "model_candidate",
    "shadow_decision",
    "model_activation",
    "suggestion_outcome",
    "sync_stamp",
    "sync_device",
    "companion_setting",
    "companion_certificate",
    "companion_device",
    "relay_membership",
    "relay_connect_pending",
    "access_request_v1",
    "access_request_creation",
    "access_request_clock",
    "agent_exception",
    "owner_answer",
    "answer_clock",
    "bouncer_scope",
    "item_use",
    "item_origin",
    "credential_request",
    "correction",
    "owner_interaction",
    "cloud_agent",
    "cloud_item",
    "cloud_node",
    "cloud_run",
    "bouncer_host",
    "program_approval",
    "owner_approval_restore",
    "standalone_sync_restore",
];

/// Tables whose rows sync. `vault_meta` syncs as the one row of the file; its token
/// lifetime is set to the default in a pushed copy, because it is a setting of each Mac.
pub const SYNCED_TABLES: [&str; 26] = [
    "vault_meta",
    "item",
    "item_tag",
    "item_field",
    "item_archive",
    "declaration",
    "env_binding",
    "destination",
    "item_event",
    "sync_meta",
    "sync_tombstone",
    "sync_peer",
    "sqlite_sequence",
    "folder",
    "item_folder",
    "item_policy",
    "declaration_source",
    "shared_vault",
    "item_share",
    "vault_secret",
    "trusted_device",
    "item_home",
    "short_lived",
    "member_key",
    "public_link",
    "owner_approval_key",
];

/// History events of a credential that sync. The others (a reveal, agent access, a
/// restore, a review) are about this Mac and stay on it.
pub const SYNCED_EVENT_KINDS: [&str; 11] = [
    "created",
    "tracked",
    "edited",
    "archived",
    "unarchived",
    "declaration",
    "variable",
    "variable_removed",
    "connector",
    "connector_removed",
    "moved",
];

/// The previous schema. Schemas 20 through 23 add only local authority/state;
/// older copies preserve synced semantics and acquire no code authority. Schema 24
/// adds the kind `watch` to `trusted_device` (ADR 0039): an older copy has only `mac`
/// and `iphone` rows, which the table of this schema takes as they are. Schema 25 adds
/// passkey formats and optional passkey fields (`passkey.rs`): an older copy has only
/// ES256 passkeys without them, which this schema reads as they are. Schema 26 adds
/// only local tables and a local column (the cloud agents of the node, `schema26.rs`):
/// a copy has none of their rows. Schema 27 adds local columns and a local table (the
/// figures of the Bouncer section, `schema27.rs`): a copy has none of their rows either.
/// Schema 28 adds only columns of a local table (the pin and the alternatives of a relay
/// membership, `schema28.rs`): a copy has none of its rows either. Schema 29 adds only a
/// local table and columns of local tables (the host of the bouncer brain,
/// `schema29.rs`): a copy has none of their rows either. Schema 32 adds two synced child
/// tables of a credential (short-lived credentials and member keys, `schema32.rs`): a
/// copy of an earlier schema has none of their rows, so its records keep the rows of this
/// vault ([`keep_local_v32`]). Schema 34 adds only a column of a local table (the account
/// key source of relay memberships, `schema34.rs`): a copy has none of its rows either.
/// Schema 35 gives a credential several folders and adds the synced table of public
/// links (`schema35.rs`): a copy of an earlier schema has at most one folder per
/// credential, so a record whose folder is one of the folders here keeps the folders of
/// this vault ([`keep_local_v35`]), and it has no link rows. Schemas 36 and 37 add
/// local state only. The expiry of an owner answer stays with the answer on this device.
pub(super) const UPGRADABLE_SCHEMA: i64 = schema37::ANSWER_EXPIRY_SCHEMA_VERSION;

/// The earliest supported copy: schema 16, written by the released 0.3.x apps.
/// Its ordinary reserved-name fields need the same conversion as a local migration.
pub(super) const OLDEST_UPGRADABLE_SCHEMA: i64 = super::RELAY_DEVICE_SCHEMA_VERSION;

// Reserved-field conversion and [`keep_local_v18`]/[`keep_local_v19`] cover 16 to 19.
// Schemas 20 through 23 add local state only, schema 24 only widens a `CHECK` of a
// synced table, schema 25 only adds values of reserved item fields, schemas 26, 27, 28,
// 29, 34, 36, and 37 add local state only, [`keep_local_v32`] covers 32, and
// [`keep_local_v35`] covers 35; future synced schemas require another merge step.
const _: () =
    assert!(super::schema29::PREVIOUS_SCHEMA_VERSION == super::schema28::NODE_TRUST_SCHEMA_VERSION);
const _: () = assert!(super::schema29::PREVIOUS_SCHEMA_VERSION == OLDEST_UPGRADABLE_SCHEMA + 12);

/// The steps of the chain after the contiguous run of 16 to 28, in order. Numbers between
/// them belong to no build (other plans hold them). A step that lands in a gap is added
/// here with its own module.
const LATER_SCHEMAS: [i64; 7] = [
    super::schema29::BOUNCER_HOST_SCHEMA_VERSION,
    super::schema32::SHORT_LIVED_SCHEMA_VERSION,
    super::schema34::ACCOUNT_KEY_SCHEMA_VERSION,
    schema35::MULTI_FOLDER_SCHEMA_VERSION,
    schema36::PROGRAM_APPROVAL_SCHEMA_VERSION,
    schema37::ANSWER_EXPIRY_SCHEMA_VERSION,
    super::schema38::OWNER_APPROVAL_SCHEMA_VERSION,
];
// Main schema 37 adds local expiry state; schema 38 (and the unpublished
// candidate layout of 37) adds monotonic synced owner-approval enrollment.
const _: () =
    assert!(schema37::PREVIOUS_SCHEMA_VERSION == schema36::PROGRAM_APPROVAL_SCHEMA_VERSION);
// The schema before this one is the last of the later steps before it.
const _: () = assert!(LATER_SCHEMAS[5] == UPGRADABLE_SCHEMA);
const _: () = assert!(LATER_SCHEMAS[6] == SCHEMA_VERSION);

/// Whether a merge, a check, or an adoption takes a copy of `version`: this schema or
/// one of the earlier schemas that it upgrades. A number between two steps of the chain
/// belongs to no build, so it is refused.
pub(super) fn is_mergeable_schema(version: i64) -> bool {
    (OLDEST_UPGRADABLE_SCHEMA..=super::schema29::PREVIOUS_SCHEMA_VERSION).contains(&version)
        || LATER_SCHEMAS.contains(&version)
}

/// A table whose rows sync one by one.
struct LwwTable {
    table: &'static str,
    /// The key column.
    key: &'static str,
    /// The other columns.
    columns: &'static [&'static str],
    /// The schema that added the table: a copy of an earlier schema has no rows.
    since: i64,
    /// A row with `deleted_at` wins over a row without, whatever their times.
    removal_wins: bool,
}

/// Tables whose rows sync one by one (schema 18, 19, and 35). The later
/// `(updated_at, updated_by)` wins.
const LWW_TABLES: [LwwTable; 5] = [
    LwwTable {
        table: "folder",
        key: "uuid",
        columns: &[
            "parent_uuid",
            "name",
            "position",
            "created_at",
            "updated_at",
            "updated_by",
            "deleted_at",
        ],
        since: FOLDER_SCHEMA_VERSION,
        // A deleted folder stays deleted (ios-core-v1 section 5.11): a later edit of its
        // row on another device, for example a delete of its parent there that moves it,
        // never brings it back.
        removal_wins: true,
    },
    LwwTable {
        table: "shared_vault",
        key: "uuid",
        columns: &[
            "name",
            "color",
            "relay_url",
            "team_id",
            "created_at",
            "updated_at",
            "updated_by",
            "deleted_at",
        ],
        since: FOLDER_SCHEMA_VERSION,
        removal_wins: false,
    },
    LwwTable {
        table: "vault_secret",
        key: "name",
        columns: &["value", "updated_at", "updated_by"],
        since: FOLDER_SCHEMA_VERSION,
        removal_wins: false,
    },
    LwwTable {
        table: "trusted_device",
        key: "uuid",
        columns: &[
            "name",
            "kind",
            "relay_devices",
            "sign_key",
            "answer_key",
            "created_at",
            "updated_at",
            "updated_by",
            "deleted_at",
        ],
        since: TRUSTED_DEVICE_SCHEMA_VERSION,
        removal_wins: true,
    },
    // A revoked link stays revoked: a later edit on another device never opens it again.
    LwwTable {
        table: "public_link",
        key: "uuid",
        columns: &[
            "link_id",
            "root_kind",
            "root_uuid",
            "name",
            "key",
            "origin",
            "account_id",
            "expires_at",
            "one_time",
            "access",
            "addresses",
            "created_at",
            "updated_at",
            "updated_by",
            "deleted_at",
        ],
        since: schema35::MULTI_FOLDER_SCHEMA_VERSION,
        removal_wins: true,
    },
];

/// The historical retention horizon. Deletion knowledge now stays indefinitely;
/// time alone cannot establish that an offline replica has seen a deletion.
pub const TOMBSTONE_DAYS: i64 = 180;

/// The alias of the other copy during a merge.
const REMOTE: &str = "sync_remote";
/// A synced creation event records the origin without a schema change. Its UUID binds
/// the copy UUID to the origin UUID; no editable item text establishes this relation.
pub(super) const CONFLICT_ORIGIN_PREFIX: &str = "apassy:conflict-origin:v1:";
/// The alias of the copy that a push strips.
pub(super) const PUSH: &str = "sync_push";

/// Tables and columns added in schema version 14 (ADR 0014). The UUIDs of existing rows
/// come from Rust ([`add_schema_v14`]), then [`triggers_sql`] runs.
const SCHEMA_V14_SQL: &str = "
ALTER TABLE item ADD COLUMN uuid TEXT;
ALTER TABLE item ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE item ADD COLUMN updated_by TEXT NOT NULL DEFAULT '';
ALTER TABLE item ADD COLUMN clock TEXT NOT NULL DEFAULT '';
ALTER TABLE item_event ADD COLUMN uuid TEXT;
CREATE TABLE sync_tombstone (
    uuid TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL,
    deleted_by TEXT NOT NULL,
    clock TEXT NOT NULL DEFAULT ''
);
CREATE TABLE sync_stamp (
    uuid TEXT PRIMARY KEY,
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL
);
CREATE TABLE sync_device (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    applying INTEGER NOT NULL DEFAULT 0 CHECK (applying IN (0, 1))
);
CREATE TABLE sync_peer (
    device_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    seen_at INTEGER NOT NULL
);
INSERT INTO sync_device (id, device_id, device_name) VALUES (1, lower(hex(randomblob(16))), '');
";

pub(super) const SCHEMA_V14_COLUMNS: [&str; 6] = [
    "SELECT uuid, updated_at, updated_by, clock FROM item LIMIT 0",
    "SELECT uuid FROM item_event LIMIT 0",
    "SELECT uuid, deleted_at, deleted_by, clock FROM sync_tombstone LIMIT 0",
    "SELECT uuid, updated_at, updated_by FROM sync_stamp LIMIT 0",
    "SELECT id, device_id, device_name, applying FROM sync_device LIMIT 0",
    "SELECT device_id, name, seen_at FROM sync_peer LIMIT 0",
];

/// Now in Unix milliseconds, in SQL.
const NOW_MS: &str = "CAST(ROUND((julianday('now') - 2440587.5) * 86400000.0) AS INTEGER)";
/// The device ID of this vault file, in SQL.
const DEVICE: &str = "COALESCE((SELECT device_id FROM sync_device WHERE id = 1), '')";
/// True unless a merge applies rows of another copy, in SQL.
const NOT_APPLYING: &str = "COALESCE((SELECT applying FROM sync_device WHERE id = 1), 0) = 0";

/// The triggers of schema 14.
fn triggers_sql() -> String {
    let mut sql = format!(
        "
CREATE UNIQUE INDEX item_uuid ON item(uuid);
CREATE UNIQUE INDEX item_event_uuid ON item_event(uuid);
CREATE TRIGGER item_sync_insert AFTER INSERT ON item WHEN NEW.uuid IS NULL BEGIN
    UPDATE item SET uuid = lower(hex(randomblob(16))), updated_at = {NOW_MS},
        updated_by = {DEVICE} WHERE id = NEW.id;
END;
CREATE TRIGGER item_sync_update AFTER UPDATE ON item
WHEN NEW.updated_at = OLD.updated_at AND {NOT_APPLYING} BEGIN
    UPDATE item SET updated_at = {NOW_MS}, updated_by = {DEVICE} WHERE id = NEW.id;
END;
CREATE TRIGGER item_sync_delete AFTER DELETE ON item
WHEN OLD.uuid IS NOT NULL AND {NOT_APPLYING} BEGIN
    INSERT OR REPLACE INTO sync_tombstone (uuid, deleted_at, deleted_by, clock)
        VALUES (OLD.uuid, {NOW_MS}, {DEVICE}, OLD.clock);
END;
CREATE TRIGGER item_event_sync_insert AFTER INSERT ON item_event WHEN NEW.uuid IS NULL BEGIN
    UPDATE item_event SET uuid = lower(hex(randomblob(16))) WHERE id = NEW.id;
END;
"
    );
    sql.push_str(&child_triggers_sql(&CHILD_TABLES_V14));
    sql.push_str(
        "
UPDATE vault_meta SET schema_version = 14 WHERE id = 1;
PRAGMA user_version = 14;
",
    );
    sql
}

/// The triggers of child tables: a change of a child row is a change of its credential.
pub(super) fn child_triggers_sql(tables: &[&str]) -> String {
    let mut sql = String::new();
    for table in tables {
        sql.push_str(&format!(
            "
CREATE TRIGGER {table}_sync_insert AFTER INSERT ON {table} WHEN {NOT_APPLYING} BEGIN
    UPDATE item SET updated_at = {NOW_MS}, updated_by = {DEVICE} WHERE id = NEW.item_id;
END;
CREATE TRIGGER {table}_sync_update AFTER UPDATE ON {table} WHEN {NOT_APPLYING} BEGIN
    UPDATE item SET updated_at = {NOW_MS}, updated_by = {DEVICE}
        WHERE id IN (NEW.item_id, OLD.item_id);
END;
CREATE TRIGGER {table}_sync_delete AFTER DELETE ON {table} WHEN {NOT_APPLYING} BEGIN
    UPDATE item SET updated_at = {NOW_MS}, updated_by = {DEVICE} WHERE id = OLD.item_id;
END;
"
        ));
    }
    sql
}

/// A record UUID from `parts`: 32 hexadecimal characters of a SHA-256. Two copies of the
/// same vault agree on it.
fn derived_uuid(parts: &[&str]) -> String {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"apassy-record-v1");
    for part in parts {
        ctx.update(b"\0");
        ctx.update(part.as_bytes());
    }
    to_hex(&ctx.finish().as_ref()[..16])
}

/// Add schema version 14 in the migration or create transaction. Existing items and
/// history events get UUIDs from the vault ID, the table, and the row ID, so two copies
/// of the same vault give each record the same UUID. Existing items count as stamped,
/// with an empty clock: the two copies agree on them.
pub(super) fn add_schema_v14(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    let storage = |_| err(VaultErrorKind::Storage);
    tx.execute_batch(SCHEMA_V14_SQL).map_err(storage)?;
    let vault_id: String = tx
        .query_row("SELECT vault_id FROM sync_meta WHERE id = 1", [], |row| {
            row.get(0)
        })
        .map_err(storage)?;
    for table in ["item", "item_event"] {
        let ids: Vec<i64> = {
            let mut stmt = tx
                .prepare(&format!("SELECT id FROM {table} WHERE uuid IS NULL"))
                .map_err(storage)?;
            stmt.query_map([], |row| row.get(0))
                .map_err(storage)?
                .collect::<Result<_, _>>()
                .map_err(storage)?
        };
        for id in ids {
            let uuid = derived_uuid(&[&vault_id, table, &id.to_string()]);
            tx.execute(
                &format!("UPDATE {table} SET uuid = ?1 WHERE id = ?2"),
                (uuid, id),
            )
            .map_err(storage)?;
        }
    }
    tx.execute(
        "INSERT INTO sync_stamp (uuid, updated_at, updated_by)
         SELECT uuid, updated_at, updated_by FROM item",
        [],
    )
    .map_err(storage)?;
    tx.execute_batch(&triggers_sql()).map_err(storage)
}

/// Give a vault file its own device row. A copy from another Mac has none: a pushed
/// copy leaves it out. A file that has the row is not written, so an unlock stays a read.
pub(super) fn ensure_device(conn: &Connection) -> VaultResult<()> {
    let present: i64 = conn
        .query_row("SELECT count(*) FROM sync_device WHERE id = 1", [], |row| {
            row.get(0)
        })
        .map_err(|_| err(VaultErrorKind::Storage))?;
    if present > 0 {
        return preserve_legacy_conflict_origins(conn);
    }
    conn.execute(
        "INSERT OR IGNORE INTO sync_device (id, device_id, device_name)
         VALUES (1, lower(hex(randomblob(16))), '')",
        [],
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    preserve_legacy_conflict_origins(conn)
}

/// A new device ID, for a restored file: it is a new copy, not the old writer.
pub(super) fn new_device(conn: &Connection) -> VaultResult<()> {
    ensure_device(conn)?;
    conn.execute(
        "UPDATE sync_device SET device_id = lower(hex(randomblob(16))) WHERE id = 1",
        [],
    )
    .map(|_| ())
    .map_err(|_| err(VaultErrorKind::Storage))
}

/// What a sync covers: which records, which file, and which key. Now there is one
/// scope, the whole vault with the key of the vault. A later scope (a shared collection
/// with its own file and its own random key) adds a variant here; the merge takes the
/// scope and does not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncScope {
    kind: ScopeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScopeKind {
    /// Every credential. The copy has the key of the vault: `ATTACH` without a key.
    Vault,
}

impl SyncScope {
    /// Every credential of the vault, in one file with the key of the vault.
    pub fn vault() -> Self {
        Self {
            kind: ScopeKind::Vault,
        }
    }

    /// The name of the scope, for the state of a sync.
    pub fn id(&self) -> &'static str {
        match self.kind {
            ScopeKind::Vault => "vault",
        }
    }

    /// The SQL condition on the item alias `i` for the records of the scope.
    fn item_filter(&self) -> &'static str {
        match self.kind {
            ScopeKind::Vault => "1",
        }
    }

    /// Attach the copy at `path` as `alias` with the key of the scope.
    fn attach(&self, conn: &Connection, path: &Path, alias: &str) -> VaultResult<()> {
        let path = path
            .to_str()
            .ok_or_else(|| err(VaultErrorKind::InvalidInput))?;
        match self.kind {
            ScopeKind::Vault => conn
                .execute(&format!("ATTACH DATABASE ?1 AS {alias}"), [path])
                .map(|_| ())
                .map_err(|_| err(VaultErrorKind::WrongKeyOrCorrupt)),
        }
    }

    /// Attach the copy at `path` as `alias` with the key of `passphrase`, for a copy
    /// under another passphrase than the vault.
    fn attach_with(
        &self,
        conn: &Connection,
        path: &Path,
        alias: &str,
        passphrase: &str,
    ) -> VaultResult<()> {
        // A test copy with the reduced KDF gets its raw key (`test_kdf::attach_key`).
        #[cfg(feature = "insecure-test-kdf")]
        let raw_key = super::test_kdf::attach_key(path, passphrase);
        #[cfg(feature = "insecure-test-kdf")]
        let passphrase = raw_key.as_deref().map_or(passphrase, String::as_str);
        let path = path
            .to_str()
            .ok_or_else(|| err(VaultErrorKind::InvalidInput))?;
        match self.kind {
            ScopeKind::Vault => conn
                .execute(
                    &format!("ATTACH DATABASE ?1 AS {alias} KEY ?2"),
                    [path, passphrase],
                )
                .map(|_| ())
                .map_err(|_| err(VaultErrorKind::WrongKeyOrCorrupt)),
        }
    }
}

fn detach(conn: &Connection, alias: &str) {
    let _ = conn.execute_batch(&format!("DETACH DATABASE {alias}"));
}

/// A version: the time in milliseconds, then the device ID for a tie. It picks the
/// winner of a conflict and marks a local change for [`stamp`].
type Version = (i64, String);

/// A version vector: for each device ID, the count of its changes to a record.
type Clock = BTreeMap<String, u64>;

/// How two clocks relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    Equal,
    /// The first clock has every change of the second, and more.
    Newer,
    /// The second clock has every change of the first, and more.
    Older,
    /// Each clock has a change that the other lacks.
    Concurrent,
}

/// Read a clock: `device=count` pairs separated by `;`. A bad pair is left out.
fn parse_clock(text: &str) -> Clock {
    text.split(';')
        .filter_map(|pair| {
            let (device, count) = pair.split_once('=')?;
            let count: u64 = count.parse().ok()?;
            (!device.is_empty()).then(|| (device.to_owned(), count))
        })
        .collect()
}

/// Write a clock in the order of the device IDs, so equal clocks are equal text.
fn clock_text(clock: &Clock) -> String {
    clock
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(device, count)| format!("{device}={count}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn compare(a: &Clock, b: &Clock) -> Order {
    let (mut a_more, mut b_more) = (false, false);
    for device in a.keys().chain(b.keys()) {
        let (x, y) = (
            a.get(device).copied().unwrap_or(0),
            b.get(device).copied().unwrap_or(0),
        );
        a_more |= x > y;
        b_more |= y > x;
    }
    match (a_more, b_more) {
        (false, false) => Order::Equal,
        (true, false) => Order::Newer,
        (false, true) => Order::Older,
        (true, true) => Order::Concurrent,
    }
}

/// The clock with every change of both.
fn joined(a: &Clock, b: &Clock) -> Clock {
    let mut out = a.clone();
    for (device, count) in b {
        let entry = out.entry(device.clone()).or_insert(0);
        *entry = (*entry).max(*count);
    }
    out
}

/// One credential of a copy, with its child rows.
struct Record {
    id: i64,
    uuid: String,
    updated_at: i64,
    updated_by: String,
    clock: Clock,
    title: String,
    kind: String,
    notes: String,
    tags: Vec<String>,
    fields: Vec<(String, Zeroizing<String>, i64)>,
    archived_at: Option<i64>,
    declaration: Option<[String; 6]>,
    env: Option<(String, String, Option<String>)>,
    destination: Option<(String, String)>,
    /// Schema 18 and 35: the live memberships by folder UUID, as stored (one can name a
    /// folder that is gone), each with its `added_at` (Unix milliseconds; in a copy before
    /// schema 35 the `updated_at` of the item). The time is not content; the set is.
    folders: BTreeMap<String, i64>,
    /// Schema 18: "Always ask" for the item.
    always_ask: bool,
    /// Schema 18: the sources of the declaration values (environment, risk, scope,
    /// reversibility).
    sources: Option<[String; 4]>,
    /// Schema 18: the shared vaults of the item, in UUID order.
    shares: Vec<String>,
    /// Schema 19: the shared vault and the home credential of a mirror.
    home: Option<(String, String)>,
    /// Schema 32: the source row (way C), when the item is a source.
    short_lived: Option<ShortLivedRow>,
    /// Schema 32: the member key row, when the item is a key of one member.
    member_key: Option<MemberKeyRow>,
}

/// The `short_lived` row of a record. Its times are not content: two copies with the
/// same kind, settings, and switch hold the same source.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShortLivedRow {
    kind: String,
    settings: String,
    enabled: i64,
    created_at: i64,
    updated_at: i64,
}

/// The `member_key` row of a record. Its time is not content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MemberKeyRow {
    source_uuid: String,
    team_id: String,
    member_id: i64,
    manager: String,
    remote_id: String,
    created_at: i64,
}

impl Record {
    fn version(&self) -> Version {
        (self.updated_at, self.updated_by.clone())
    }

    /// SHA-256 of the content: everything but the row ID and the version. The archive
    /// counts as on or off. The values of schema 18 and of schema 19 count only when one
    /// is set, so a credential without them has the hash of the earlier schema. A
    /// credential in no folder or one folder has the hash of schema 34: the folder is
    /// the folder of schema 18. Two or more folders add the part `v35` with every UUID
    /// in order; the part of schema 18 then names the first of them.
    fn content_hash(&self) -> [u8; 32] {
        self.hash(true)
    }

    /// [`Record::content_hash`]; without `folders`, as if the credential were in none.
    fn hash(&self, folders: bool) -> [u8; 32] {
        let no_folders = BTreeMap::new();
        let folder_set = if folders { &self.folders } else { &no_folders };
        let first_folder = folder_set.keys().next();
        let mut ctx = digest::Context::new(&digest::SHA256);
        let mut text = |value: &str| {
            ctx.update(&u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
            ctx.update(value.as_bytes());
        };
        text(&self.title);
        text(&self.kind);
        text(&self.notes);
        text(&self.tags.len().to_string());
        for tag in &self.tags {
            text(tag);
        }
        text(&self.fields.len().to_string());
        for (name, value, secret) in &self.fields {
            text(name);
            text(value);
            text(&secret.to_string());
        }
        text(if self.archived_at.is_some() { "1" } else { "0" });
        match &self.declaration {
            Some(values) => {
                text("d");
                for value in values {
                    text(value);
                }
            }
            None => text("-"),
        }
        match &self.env {
            Some((name, field, hosts)) => {
                text("e");
                text(name);
                text(field);
                text(hosts.as_deref().unwrap_or("\u{0}"));
            }
            None => text("-"),
        }
        match &self.destination {
            Some((profile, url)) => {
                text("c");
                text(profile);
                text(url);
            }
            None => text("-"),
        }
        if first_folder.is_some()
            || self.always_ask
            || self.sources.is_some()
            || !self.shares.is_empty()
        {
            text("v18");
            match first_folder {
                Some(folder) => {
                    text("f");
                    text(folder);
                }
                None => text("-"),
            }
            text(if self.always_ask { "1" } else { "0" });
            match &self.sources {
                Some(values) => {
                    text("s");
                    for value in values {
                        text(value);
                    }
                }
                None => text("-"),
            }
            text(&self.shares.len().to_string());
            for share in &self.shares {
                text(share);
            }
        }
        if let Some((shared_vault, home)) = &self.home {
            text("v19");
            text(shared_vault);
            text(home);
        }
        if self.short_lived.is_some() || self.member_key.is_some() {
            text("v32");
            match &self.short_lived {
                Some(row) => {
                    text("l");
                    text(&row.kind);
                    text(&row.settings);
                    text(&row.enabled.to_string());
                }
                None => text("-"),
            }
            match &self.member_key {
                Some(row) => {
                    text("k");
                    text(&row.source_uuid);
                    text(&row.team_id);
                    text(&row.member_id.to_string());
                    text(&row.manager);
                    text(&row.remote_id);
                }
                None => text("-"),
            }
        }
        if folder_set.len() > 1 {
            text("v35");
            text(&folder_set.len().to_string());
            for folder in folder_set.keys() {
                text(folder);
            }
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    }
}

fn storage<E>(_: E) -> super::VaultError {
    err(VaultErrorKind::Storage)
}

/// Rows of `sql` as a map from the first column (an item ID) to the rest.
fn grouped<T>(
    conn: &Connection,
    sql: &str,
    row: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<(i64, T)>,
) -> VaultResult<BTreeMap<i64, Vec<T>>> {
    let mut map: BTreeMap<i64, Vec<T>> = BTreeMap::new();
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let rows = stmt.query_map([], row).map_err(storage)?;
    for pair in rows {
        let (id, value) = pair.map_err(storage)?;
        map.entry(id).or_default().push(value);
    }
    Ok(map)
}

/// The credentials of the scope in `schema` of schema `version`, by UUID. A copy before
/// schema 18 has no folder, policy, declaration source, or share rows, and a copy before
/// schema 19 has no home rows: its records have none.
fn load_records(
    conn: &Connection,
    schema: &str,
    scope: &SyncScope,
    version: i64,
) -> VaultResult<BTreeMap<String, Record>> {
    let filter = scope.item_filter();
    let v18 = version >= FOLDER_SCHEMA_VERSION;
    let v19 = version >= TRUSTED_DEVICE_SCHEMA_VERSION;
    let v32 = version >= schema32::SHORT_LIVED_SCHEMA_VERSION;
    let v35 = version >= schema35::MULTI_FOLDER_SCHEMA_VERSION;
    // Folder rows: one per credential before schema 35, any number since.
    let mut folders = if v18 {
        let sql = if v35 {
            format!(
                "SELECT item_id, folder_uuid, added_at FROM {schema}.item_folder
                 WHERE removed_at IS NULL ORDER BY item_id, folder_uuid"
            )
        } else {
            format!(
                "SELECT f.item_id, f.folder_uuid, COALESCE(i.updated_at, 0)
                 FROM {schema}.item_folder f LEFT JOIN {schema}.item i ON i.id = f.item_id
                 ORDER BY f.item_id, f.folder_uuid"
            )
        };
        grouped(conn, &sql, |row| {
            Ok((
                row.get(0)?,
                (row.get::<_, String>(1)?, row.get::<_, i64>(2)?),
            ))
        })?
    } else {
        BTreeMap::new()
    };
    let mut shares = if v18 {
        grouped(
            conn,
            &format!(
                "SELECT item_id, shared_vault_uuid FROM {schema}.item_share
                 ORDER BY item_id, shared_vault_uuid"
            ),
            |row| Ok((row.get(0)?, row.get::<_, String>(1)?)),
        )?
    } else {
        BTreeMap::new()
    };
    let mut tags = grouped(
        conn,
        &format!("SELECT item_id, tag FROM {schema}.item_tag ORDER BY item_id, position, rowid"),
        |row| Ok((row.get(0)?, row.get::<_, String>(1)?)),
    )?;
    let mut fields = grouped(
        conn,
        &format!(
            "SELECT item_id, name, value, secret FROM {schema}.item_field
             ORDER BY item_id, position, rowid"
        ),
        |row| {
            Ok((
                row.get(0)?,
                (
                    row.get::<_, String>(1)?,
                    Zeroizing::new(row.get::<_, String>(2)?),
                    row.get::<_, i64>(3)?,
                ),
            ))
        },
    )?;
    // The one-to-one rows (each keyed by `item_id`) come with the item row in one
    // statement: the digest runs at each sync and each check for a change, and each
    // statement costs more than its rows.
    // The folders come from their own statement above (several rows per credential
    // since schema 35); the column keeps its place.
    let (v18_columns, v18_joins) = if v18 {
        (
            "NULL, p.always_ask, s.environment, s.risk, s.scope, s.reversibility",
            format!(
                "LEFT JOIN {schema}.item_policy p ON p.item_id = i.id
                 LEFT JOIN {schema}.declaration_source s ON s.item_id = i.id"
            ),
        )
    } else {
        ("NULL, NULL, NULL, NULL, NULL, NULL", String::new())
    };
    let (v19_columns, v19_joins) = if v19 {
        (
            "h.shared_vault_uuid, h.home_uuid",
            format!("LEFT JOIN {schema}.item_home h ON h.item_id = i.id"),
        )
    } else {
        ("NULL, NULL", String::new())
    };
    let (v32_columns, v32_joins) = if v32 {
        (
            "sl.kind, sl.settings, sl.enabled, sl.created_at, sl.updated_at,
             mk.source_uuid, mk.team_id, mk.member_id, mk.manager, mk.remote_id, mk.created_at",
            format!(
                "LEFT JOIN {schema}.short_lived sl ON sl.item_id = i.id
                 LEFT JOIN {schema}.member_key mk ON mk.item_id = i.id"
            ),
        )
    } else {
        (
            "NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL",
            String::new(),
        )
    };
    let mut records = BTreeMap::new();
    let mut stmt = conn
        .prepare(&format!(
            "SELECT i.id, i.uuid, i.updated_at, i.updated_by, i.title, i.kind, i.notes, i.clock,
                 a.archived_at,
                 d.project, d.environment, d.risk, d.scope, d.reversibility, d.provider,
                 e.env_name, e.field, e.placeholder_hosts,
                 x.profile, x.base_url,
                 {v18_columns}, {v19_columns}, {v32_columns}
             FROM {schema}.item i
             LEFT JOIN {schema}.item_archive a ON a.item_id = i.id
             LEFT JOIN {schema}.declaration d ON d.item_id = i.id
             LEFT JOIN {schema}.env_binding e ON e.item_id = i.id
             LEFT JOIN {schema}.destination x ON x.item_id = i.id
             {v18_joins}
             {v19_joins}
             {v32_joins}
             WHERE i.uuid IS NOT NULL AND ({filter})"
        ))
        .map_err(storage)?;
    let mut rows = stmt.query([]).map_err(storage)?;
    while let Some(row) = rows.next().map_err(storage)? {
        let id: i64 = row.get(0).map_err(storage)?;
        let uuid: String = row.get(1).map_err(storage)?;
        let text = |index: usize| row.get::<_, Option<String>>(index).map_err(storage);
        let declaration = match [
            text(9)?,
            text(10)?,
            text(11)?,
            text(12)?,
            text(13)?,
            text(14)?,
        ] {
            [Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)] => Some([a, b, c, d, e, f]),
            _ => None,
        };
        let env = match (text(15)?, text(16)?) {
            (Some(name), Some(field)) => Some((name, field, text(17)?)),
            _ => None,
        };
        let destination = match (text(18)?, text(19)?) {
            (Some(profile), Some(url)) => Some((profile, url)),
            _ => None,
        };
        let number = |index: usize| row.get::<_, Option<i64>>(index).map_err(storage);
        let short_lived = match (text(28)?, text(29)?, number(30)?, number(31)?, number(32)?) {
            (Some(kind), Some(settings), Some(enabled), Some(created_at), Some(updated_at)) => {
                Some(ShortLivedRow {
                    kind,
                    settings,
                    enabled,
                    created_at,
                    updated_at,
                })
            }
            _ => None,
        };
        let member_key = match (
            text(33)?,
            text(34)?,
            number(35)?,
            text(36)?,
            text(37)?,
            number(38)?,
        ) {
            (
                Some(source_uuid),
                Some(team_id),
                Some(member_id),
                Some(manager),
                Some(remote_id),
                Some(created_at),
            ) => Some(MemberKeyRow {
                source_uuid,
                team_id,
                member_id,
                manager,
                remote_id,
                created_at,
            }),
            _ => None,
        };
        let sources = match [text(22)?, text(23)?, text(24)?, text(25)?] {
            [Some(a), Some(b), Some(c), Some(d)] => Some([a, b, c, d]),
            _ => None,
        };
        let record = Record {
            id,
            uuid: uuid.clone(),
            updated_at: row.get(2).map_err(storage)?,
            updated_by: row.get(3).map_err(storage)?,
            clock: parse_clock(&row.get::<_, String>(7).map_err(storage)?),
            title: row.get(4).map_err(storage)?,
            kind: row.get(5).map_err(storage)?,
            notes: row.get(6).map_err(storage)?,
            tags: tags.remove(&id).unwrap_or_default(),
            fields: fields.remove(&id).unwrap_or_default(),
            archived_at: row.get(8).map_err(storage)?,
            declaration,
            env,
            destination,
            folders: folders
                .remove(&id)
                .unwrap_or_default()
                .into_iter()
                .collect(),
            always_ask: row.get::<_, Option<i64>>(21).map_err(storage)? == Some(1),
            sources,
            shares: shares.remove(&id).unwrap_or_default(),
            home: match (text(26)?, text(27)?) {
                (Some(shared_vault), Some(home)) => Some((shared_vault, home)),
                _ => None,
            },
            short_lived,
            member_key,
        };
        records.insert(uuid, record);
    }
    Ok(records)
}

/// A tombstone: the time and the device of the delete, and the clock of the record with
/// the delete counted.
#[derive(Debug, Clone)]
struct Tombstone {
    deleted_at: i64,
    deleted_by: String,
    clock: Clock,
}

/// Tombstones in `schema`, by UUID.
fn load_tombstones(conn: &Connection, schema: &str) -> VaultResult<BTreeMap<String, Tombstone>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT uuid, deleted_at, deleted_by, clock FROM {schema}.sync_tombstone"
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                Tombstone {
                    deleted_at: row.get(1)?,
                    deleted_by: row.get(2)?,
                    clock: parse_clock(&row.get::<_, String>(3)?),
                },
            ))
        })
        .map_err(storage)?;
    rows.collect::<Result<_, _>>().map_err(storage)
}

fn event_kinds_sql() -> String {
    SYNCED_EVENT_KINDS
        .iter()
        .map(|kind| format!("'{kind}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// SHA-256 of the synced content of the scope in `schema`: each credential with its
/// version, the tombstones, the synced history events, the rows of the folders, shared
/// vaults, and vault secrets (schema 18), the rows of the trusted devices (schema 19),
/// and the rows of the public links (schema 35). Local data (agents, activity, and the
/// others) is not in it, so agent use does not count as a change.
pub(super) fn sync_content_digest(
    conn: &Connection,
    schema: &str,
    scope: &SyncScope,
    version: i64,
) -> VaultResult<[u8; 32]> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"apassy-sync-records-v1");
    for (uuid, record) in load_records(conn, schema, scope, version)? {
        ctx.update(b"\0r");
        ctx.update(uuid.as_bytes());
        ctx.update(&record.updated_at.to_be_bytes());
        ctx.update(record.updated_by.as_bytes());
        ctx.update(b"\0");
        ctx.update(clock_text(&record.clock).as_bytes());
        ctx.update(b"\0");
        ctx.update(&record.content_hash());
    }
    for (uuid, tomb) in load_tombstones(conn, schema)? {
        ctx.update(b"\0t");
        ctx.update(uuid.as_bytes());
        ctx.update(&tomb.deleted_at.to_be_bytes());
        ctx.update(tomb.deleted_by.as_bytes());
        ctx.update(b"\0");
        ctx.update(clock_text(&tomb.clock).as_bytes());
    }
    let mut stmt = conn
        .prepare(&format!(
            "SELECT uuid FROM {schema}.item_event
             WHERE uuid IS NOT NULL AND kind IN ({}) ORDER BY uuid",
            event_kinds_sql()
        ))
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(storage)?;
    for uuid in rows {
        ctx.update(b"\0e");
        ctx.update(uuid.map_err(storage)?.as_bytes());
    }
    drop(stmt);
    // The tables of each schema in their own pass, so the digest of a vault without rows
    // of a later table is the digest of the earlier schema.
    for (since, tag) in [
        (FOLDER_SCHEMA_VERSION, b"\0w"),
        (TRUSTED_DEVICE_SCHEMA_VERSION, b"\0d"),
        (schema35::MULTI_FOLDER_SCHEMA_VERSION, b"\0p"),
    ] {
        if version < since {
            continue;
        }
        let tables: Vec<&LwwTable> = LWW_TABLES.iter().filter(|t| t.since == since).collect();
        let width = tables.iter().map(|t| t.columns.len()).max().unwrap_or(0);
        let selects: Vec<String> = tables
            .iter()
            .map(|t| {
                let mut values: Vec<&str> = t.columns.to_vec();
                values.resize(width, "NULL");
                format!(
                    "SELECT '{}', {}, {} FROM {schema}.{}",
                    t.table,
                    t.key,
                    values.join(", "),
                    t.table
                )
            })
            .collect();
        let mut stmt = conn
            .prepare(&format!("{} ORDER BY 1, 2", selects.join(" UNION ALL ")))
            .map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            ctx.update(tag);
            for index in 0..width + 2 {
                hash_value(&mut ctx, row.get_ref(index).map_err(storage)?);
            }
        }
    }
    if super::schema38::has_owner_approval_schema(conn, schema, version)? {
        let mut stmt = conn.prepare(&format!("SELECT device_uuid,enrollment,sign_key,answer_key,kind FROM {schema}.owner_approval_key ORDER BY device_uuid")).map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            ctx.update(b"\0owner-approval-v2");
            for i in 0..5 {
                hash_value(&mut ctx, row.get_ref(i).map_err(storage)?);
            }
        }
    }
    // Schema 35: every membership row with its version and tombstone, by credential
    // UUID, so two copies that differ only in the version of a row do not look the same.
    if version >= schema35::MULTI_FOLDER_SCHEMA_VERSION {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT i.uuid, f.folder_uuid, f.added_at, f.updated_at, f.updated_by,
                     f.removed_at
                 FROM {schema}.item_folder f JOIN {schema}.item i ON i.id = f.item_id
                 WHERE i.uuid IS NOT NULL AND ({})
                 ORDER BY 1, 2",
                scope.item_filter()
            ))
            .map_err(storage)?;
        let mut rows = stmt.query([]).map_err(storage)?;
        while let Some(row) = rows.next().map_err(storage)? {
            ctx.update(b"\0m");
            for index in 0..6 {
                hash_value(&mut ctx, row.get_ref(index).map_err(storage)?);
            }
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Ok(out)
}

/// Check an attached copy: the SQLCipher page checks, the SQLite integrity, the schema
/// version and columns, and the digest of the last push (it catches a file that mixes
/// pages of different copies). Returns its sync record and its schema version.
///
/// A copy of an earlier schema (16, 17, or 18) gets the checks of its schema: its columns,
/// and the stored digest of its own content. The version in the header and in
/// `vault_meta` must agree, so a copy of schema 19 with the header of schema 18 fails.
fn check_attached(conn: &Connection, alias: &str) -> VaultResult<(SyncIdentity, i64)> {
    let damaged = |_| err(VaultErrorKind::Damaged);
    let mut problem = false;
    conn.pragma_query(Some(alias), "cipher_integrity_check", |_| {
        problem = true;
        Ok(())
    })
    .map_err(|_| err(VaultErrorKind::WrongKeyOrCorrupt))?;
    if problem {
        return Err(err(VaultErrorKind::Damaged));
    }
    let integrity: String = conn
        .query_row(&format!("PRAGMA {alias}.integrity_check"), [], |row| {
            row.get(0)
        })
        .map_err(damaged)?;
    if integrity != "ok" {
        return Err(err(VaultErrorKind::Damaged));
    }
    let version: i64 = conn
        .query_row(&format!("PRAGMA {alias}.user_version"), [], |row| {
            row.get(0)
        })
        .map_err(damaged)?;
    if !is_mergeable_schema(version) {
        return Err(err(VaultErrorKind::UnsupportedSchema));
    }
    verify_expected_columns_in(conn, alias, version)?;
    let (identity, stored) = read_sync_row(conn, alias)?;
    match stored {
        Some(stored) if stored.as_slice() == content_digest(conn, alias)?.as_slice() => {
            Ok((identity, version))
        }
        None if identity.generation == 0 => Ok((identity, version)),
        _ => Err(err(VaultErrorKind::Damaged)),
    }
}

/// Give records from before schema 18 the schema 18 values of this vault, in memory.
///
/// A copy of schema 16 or 17 cannot hold a folder, "Always ask", the sources of a declaration,
/// or a share. So each of its records keeps the values of the same credential here, and a
/// credential that is new here gets none. The merge then compares the same values on both
/// sides: the upgrade makes no conflict, and an old copy never drops "Always ask".
fn keep_local_v18(remote: &mut BTreeMap<String, Record>, local: &BTreeMap<String, Record>) {
    for (uuid, record) in remote.iter_mut() {
        if let Some(ours) = local.get(uuid) {
            record.folders.clone_from(&ours.folders);
            record.always_ask = ours.always_ask;
            record.sources.clone_from(&ours.sources);
            record.shares.clone_from(&ours.shares);
        }
    }
}

/// Give the records of a copy before schema 19 the home of this vault, in memory, as
/// [`keep_local_v18`] does for the values of schema 18: a copy of schema 16, 17, or 18
/// cannot hold the home of a mirror.
fn keep_local_v19(remote: &mut BTreeMap<String, Record>, local: &BTreeMap<String, Record>) {
    for (uuid, record) in remote.iter_mut() {
        if let Some(ours) = local.get(uuid) {
            record.home.clone_from(&ours.home);
        }
    }
}

/// Give the records of a copy before schema 32 the source row and the member key row of
/// this vault, in memory, as [`keep_local_v18`] does for the values of schema 18: a copy
/// of an earlier schema cannot hold them. So an old copy never turns way C off, and the
/// upgrade makes no conflict.
fn keep_local_v32(remote: &mut BTreeMap<String, Record>, local: &BTreeMap<String, Record>) {
    for (uuid, record) in remote.iter_mut() {
        if let Some(ours) = local.get(uuid) {
            record.short_lived.clone_from(&ours.short_lived);
            record.member_key.clone_from(&ours.member_key);
        }
    }
}

/// Give the records of a copy before schema 35 the folders of this vault, in memory, where
/// the copy cannot tell them apart: a copy of an earlier schema holds at most one folder
/// per credential, as part of the credential. When the one folder of the copy is one of
/// several live folders here, the record takes the folders of this vault, so the upgrade
/// makes no conflict and an older device never takes a credential out of its other
/// folders. A record in no folder, or in a folder that is not one of these, keeps the
/// folder of the copy: where the version of the copy wins (it is newer, or the later
/// change of a conflict), the credential is then in that folder alone, or in none, as on
/// the older device ([`set_folder_rows`] with the version of the record); where the
/// version here wins, its folders stay.
fn keep_local_v35(remote: &mut BTreeMap<String, Record>, local: &BTreeMap<String, Record>) {
    for (uuid, record) in remote.iter_mut() {
        if let Some(ours) = local.get(uuid)
            && ours.folders.len() > 1
            && record.folders.len() == 1
            && record
                .folders
                .keys()
                .all(|folder| ours.folders.contains_key(folder))
        {
            record.folders.clone_from(&ours.folders);
        }
    }
}

/// Remove the local data from the attached copy `alias`, shrink it, and store the digest
/// of its content. The copy is then what the other Macs get.
pub(super) fn strip_attached(conn: &mut Connection, alias: &str) -> VaultResult<()> {
    conn.execute_batch(&format!("PRAGMA {alias}.secure_delete = ON"))
        .map_err(storage)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    for table in LOCAL_TABLES {
        tx.execute(&format!("DELETE FROM {alias}.{table}"), [])
            .map_err(storage)?;
    }
    // A new Mac needs a valid setting row. Never export this Mac's enabled state or port.
    tx.execute(
        &format!("INSERT INTO {alias}.companion_setting (id, enabled, port) VALUES (1, 0, ?1)"),
        [super::companion::DEFAULT_COMPANION_PORT],
    )
    .map_err(storage)?;
    tx.execute(
        &format!(
            "DELETE FROM {alias}.item_event WHERE uuid IS NULL OR kind NOT IN ({})",
            event_kinds_sql()
        ),
        [],
    )
    .map_err(storage)?;
    tx.execute(
        &format!("UPDATE {alias}.vault_meta SET token_lifetime_days = 30"),
        [],
    )
    .map_err(storage)?;
    let names = LOCAL_TABLES
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");
    tx.execute(
        &format!("DELETE FROM {alias}.sqlite_sequence WHERE name IN ({names})"),
        [],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)?;
    conn.execute_batch(&format!("VACUUM {alias}"))
        .map_err(storage)?;
    let digest = content_digest(conn, alias)?;
    conn.execute(
        &format!("UPDATE {alias}.sync_meta SET content_digest = ?1 WHERE id = 1"),
        [digest.as_slice()],
    )
    .map(|_| ())
    .map_err(storage)
}

/// A credential that a merge kept twice: the other version is an archived copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictCopy {
    /// The title of the credential.
    pub title: String,
    /// The title of the archived copy: "<title> (conflict copy, <device>)".
    pub copy_title: String,
    /// The device whose version became the copy.
    pub device: String,
}

/// What a merge did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeReport {
    /// Credentials that came from the other copy.
    pub inserted: usize,
    /// Credentials that took the version of the other copy.
    pub updated: usize,
    /// Credentials that a tombstone of the other copy deleted.
    pub deleted: usize,
    /// Credentials that both sides changed: the other version is an archived copy.
    pub conflicts: Vec<ConflictCopy>,
    /// Variable names that another credential of this Mac has already. The incoming
    /// credential came without its variable.
    pub skipped_variables: Vec<String>,
    /// Rows of folders, shared vaults, and vault secrets (schema 18), of trusted
    /// devices (schema 19), and of public links and folder memberships (schema 35) that
    /// took the version of the other copy.
    pub folders: usize,
    /// Link ids (schema 35) that two link rows with different UUIDs held. The merge kept
    /// one of them by a fixed rule: a revoked row first, then the smallest UUID.
    pub link_collisions: Vec<String>,
    /// UUIDs of link rows of the other copy that this vault refused: a row that fails a
    /// check of the table does not merge and stops nothing else.
    pub refused_links: Vec<String>,
    /// The sync record of the other copy.
    pub remote: SyncIdentity,
    /// The synced-content digest of the other copy, as the copy holds it (before an
    /// upgrade of its schema).
    pub remote_content: [u8; 32],
    /// The schema version of the other copy: [`SCHEMA_VERSION`], 18 for a copy before
    /// trusted devices, 17 before folders, or 16 before reserved passkey fields.
    pub remote_schema: i64,
}

impl MergeReport {
    /// Whether the merge changed the credentials or the folders of this vault.
    pub fn changed_local(&self) -> bool {
        self.inserted + self.updated + self.deleted + self.conflicts.len() + self.folders > 0
    }

    /// Whether the other copy has an earlier schema than this vault. Then the caller
    /// writes a new copy, also when the content is the same: the copy of the current
    /// schema replaces it. The merge never changes the other copy.
    pub fn remote_outdated(&self) -> bool {
        self.remote_schema < SCHEMA_VERSION
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

fn now_secs() -> i64 {
    now_ms() / 1000
}

/// "<title> (conflict copy, <device>)", within the longest title.
fn copy_title(title: &str, device: &str) -> String {
    let suffix = format!(" (conflict copy, {device})");
    let room = super::types::MAX_TITLE_BYTES.saturating_sub(suffix.len());
    let mut head = String::new();
    for ch in title.chars() {
        if head.len() + ch.len_utf8() > room {
            break;
        }
        head.push(ch);
    }
    let mut out = format!("{}{suffix}", head.trim_end());
    while out.len() > super::types::MAX_TITLE_BYTES {
        out.pop();
    }
    out
}

/// The readable name of `device_id`, from the device list of the vault.
fn device_label(tx: &rusqlite::Transaction<'_>, device_id: &str) -> VaultResult<String> {
    let own: Option<(String, String)> = tx
        .query_row(
            "SELECT device_id, device_name FROM sync_device WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    if let Some((id, name)) = own
        && id == device_id
        && !name.is_empty()
    {
        return Ok(name);
    }
    let name: Option<String> = tx
        .query_row(
            "SELECT name FROM sync_peer WHERE device_id = ?1",
            [device_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?;
    Ok(name
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "another device".to_owned()))
}

/// Write the child rows of `record` for the item `id` of this vault. A variable name that
/// another credential has already is left out and reported.
fn write_children(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    record: &Record,
    with_settings: bool,
    report: &mut MergeReport,
) -> VaultResult<()> {
    for (position, tag) in record.tags.iter().enumerate() {
        tx.execute(
            "INSERT INTO item_tag (item_id, position, tag) VALUES (?1, ?2, ?3)",
            (id, i64::try_from(position).map_err(storage)?, tag),
        )
        .map_err(storage)?;
    }
    for (position, (name, value, secret)) in record.fields.iter().enumerate() {
        tx.execute(
            "INSERT INTO item_field (item_id, position, name, value, secret)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (
                id,
                i64::try_from(position).map_err(storage)?,
                name,
                value.as_str(),
                secret,
            ),
        )
        .map_err(storage)?;
    }
    // The folder rows have versions of their own: [`set_folder_rows`] and
    // [`merge_folder_rows`] write them.
    if !with_settings {
        return Ok(());
    }
    if record.always_ask {
        tx.execute(
            "INSERT INTO item_policy (item_id, always_ask) VALUES (?1, 1)",
            [id],
        )
        .map_err(storage)?;
    }
    if let Some([environment, risk, scope, reversibility]) = &record.sources {
        tx.execute(
            "INSERT INTO declaration_source (item_id, environment, risk, scope, reversibility)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            (id, environment, risk, scope, reversibility),
        )
        .map_err(storage)?;
    }
    for share in &record.shares {
        tx.execute(
            "INSERT INTO item_share (item_id, shared_vault_uuid) VALUES (?1, ?2)",
            (id, share),
        )
        .map_err(storage)?;
    }
    // A conflict copy is not a mirror: only the credential has the home.
    if let Some((shared_vault, home)) = &record.home {
        tx.execute(
            "INSERT INTO item_home (item_id, shared_vault_uuid, home_uuid) VALUES (?1, ?2, ?3)",
            (id, shared_vault, home),
        )
        .map_err(storage)?;
    }
    // A conflict copy has no variable, so it is neither a source nor a member key.
    if let Some(row) = &record.short_lived {
        tx.execute(
            "INSERT INTO short_lived (item_id, kind, settings, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                id,
                row.kind,
                row.settings,
                row.enabled,
                row.created_at,
                row.updated_at
            ],
        )
        .map_err(storage)?;
    }
    if let Some(row) = &record.member_key {
        tx.execute(
            "INSERT INTO member_key
                 (item_id, source_uuid, team_id, member_id, manager, remote_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                id,
                row.source_uuid,
                row.team_id,
                row.member_id,
                row.manager,
                row.remote_id,
                row.created_at
            ],
        )
        .map_err(storage)?;
    }
    if let Some(at) = record.archived_at {
        tx.execute(
            "INSERT INTO item_archive (item_id, archived_at) VALUES (?1, ?2)",
            (id, at),
        )
        .map_err(storage)?;
    }
    if let Some([project, environment, risk, scope, reversibility, provider]) = &record.declaration
    {
        tx.execute(
            "INSERT INTO declaration (item_id, project, environment, risk, scope,
                 reversibility, provider) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            (
                id,
                project,
                environment,
                risk,
                scope,
                reversibility,
                provider,
            ),
        )
        .map_err(storage)?;
    }
    if let Some((name, field, hosts)) = &record.env {
        let taken: Option<i64> = tx
            .query_row(
                // Empty names are automatic settings. Each device derives their
                // runtime name from its local item ID, so they do not conflict.
                "SELECT item_id FROM env_binding
                 WHERE ?1 != '' AND env_name = ?1 AND item_id != ?2",
                (name, id),
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        if taken.is_some() {
            report.skipped_variables.push(name.clone());
        } else {
            tx.execute(
                "INSERT INTO env_binding (item_id, env_name, field, placeholder_hosts)
                 VALUES (?1, ?2, ?3, ?4)",
                (id, name, field, hosts),
            )
            .map_err(storage)?;
        }
    }
    if let Some((profile, url)) = &record.destination {
        tx.execute(
            "INSERT INTO destination (item_id, profile, base_url) VALUES (?1, ?2, ?3)",
            (id, profile, url),
        )
        .map_err(storage)?;
    }
    Ok(())
}

/// Delete the child rows of the item `id` before the rows of another version. The folder
/// rows stay: each has its own version ([`set_folder_rows`], [`merge_folder_rows`]).
fn delete_children(tx: &rusqlite::Transaction<'_>, id: i64) -> VaultResult<()> {
    for table in CHILD_TABLES
        .into_iter()
        .chain(schema32::CHILD_TABLES_V32)
        .filter(|table| *table != "item_folder")
    {
        tx.execute(&format!("DELETE FROM {table} WHERE item_id = ?1"), [id])
            .map_err(storage)?;
    }
    Ok(())
}

/// Insert the credential `record` of the other copy. `by_row`: the copy has folder rows of
/// schema 35, which [`merge_folder_rows`] takes after the credentials; else the folder of
/// the record becomes a row with the version of the record.
fn insert_record(
    tx: &rusqlite::Transaction<'_>,
    record: &Record,
    by_row: bool,
    report: &mut MergeReport,
) -> VaultResult<i64> {
    tx.execute(
        "INSERT INTO item (uuid, title, kind, notes, revision, updated_at, updated_by, clock)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7)",
        (
            &record.uuid,
            &record.title,
            &record.kind,
            &record.notes,
            record.updated_at,
            &record.updated_by,
            clock_text(&record.clock),
        ),
    )
    .map_err(storage)?;
    let id = tx.last_insert_rowid();
    write_children(tx, id, record, true, report)?;
    if !by_row {
        set_folder_rows(tx, id, &record.folders, &record.version())?;
    }
    set_stamp(tx, &record.uuid, &record.version())?;
    Ok(id)
}

/// Make `folders` the live memberships of the item `id`, as writes with `version` that
/// follow the rule of [`merge_folder_rows`]: a row changes only where `version` is later
/// than its own, so the change of a credential of a copy of schema 34 never lowers the
/// version of a row. A live row that is not in `folders` gets its tombstone; a folder of
/// it without a live row gets one, with its `added_at`. A row that stays live keeps its
/// values. For a credential of a copy of schema 34, whose one folder is part of the
/// credential, and for a conflict copy; every device that takes the same version writes
/// the same rows. Returns the count of rows that changed.
fn set_folder_rows(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    folders: &BTreeMap<String, i64>,
    version: &Version,
) -> VaultResult<usize> {
    let rows: Vec<(String, i64, String, bool)> = {
        let mut stmt = tx
            .prepare(
                "SELECT folder_uuid, updated_at, updated_by, removed_at IS NOT NULL
                 FROM item_folder WHERE item_id = ?1",
            )
            .map_err(storage)?;
        stmt.query_map([id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?
    };
    let (at, by) = version;
    let later = |row_at: i64, row_by: &str| (*at, by.as_str()) > (row_at, row_by);
    let mut changed = 0;
    for (folder, row_at, row_by, removed) in &rows {
        if !removed && !folders.contains_key(folder) && later(*row_at, row_by) {
            changed += tx
                .execute(
                    "UPDATE item_folder SET removed_at = ?1, updated_at = ?1, updated_by = ?2
                     WHERE item_id = ?3 AND folder_uuid = ?4",
                    (at, by, id, folder),
                )
                .map_err(storage)?;
        }
    }
    for (folder, added_at) in folders {
        match rows.iter().find(|(uuid, _, _, _)| uuid == folder) {
            Some((_, _, _, false)) => {}
            Some((_, row_at, row_by, true)) => {
                if later(*row_at, row_by) {
                    changed += tx
                        .execute(
                            "UPDATE item_folder SET removed_at = NULL, added_at = ?1,
                                 updated_at = ?2, updated_by = ?3
                             WHERE item_id = ?4 AND folder_uuid = ?5",
                            (added_at, at, by, id, folder),
                        )
                        .map_err(storage)?;
                }
            }
            None => {
                changed += tx
                    .execute(
                        "INSERT INTO item_folder
                             (item_id, folder_uuid, added_at, updated_at, updated_by)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        (id, folder, added_at, at, by),
                    )
                    .map_err(storage)?;
            }
        }
    }
    Ok(changed)
}

/// One membership row of a copy of schema 35.
struct FolderRow {
    item_uuid: String,
    folder: String,
    added_at: i64,
    updated_at: i64,
    updated_by: String,
    removed_at: Option<i64>,
}

/// Take the membership rows of the other copy (schema 35), each on its own, for the
/// credentials of the scope that this vault has after the merge of the credentials. Each
/// row is one register: the later `(updated_at, updated_by)` wins with all its values,
/// `added_at` included, and at the same version a removal wins. The order is total, so
/// every device ends with the same rows and the same first folder. Returns the count of
/// rows that changed.
fn merge_folder_rows(tx: &rusqlite::Transaction<'_>, scope: &SyncScope) -> VaultResult<usize> {
    let remote: Vec<FolderRow> = {
        let mut stmt = tx
            .prepare(&format!(
                "SELECT i.uuid, f.folder_uuid, f.added_at, f.updated_at, f.updated_by,
                     f.removed_at
                 FROM {REMOTE}.item_folder f JOIN {REMOTE}.item i ON i.id = f.item_id
                 WHERE i.uuid IS NOT NULL AND ({})
                 ORDER BY i.uuid, f.folder_uuid",
                scope.item_filter()
            ))
            .map_err(storage)?;
        stmt.query_map([], |row| {
            Ok(FolderRow {
                item_uuid: row.get(0)?,
                folder: row.get(1)?,
                added_at: row.get(2)?,
                updated_at: row.get(3)?,
                updated_by: row.get(4)?,
                removed_at: row.get(5)?,
            })
        })
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?
    };
    let ids: BTreeMap<String, i64> = {
        let mut stmt = tx
            .prepare("SELECT uuid, id FROM item WHERE uuid IS NOT NULL")
            .map_err(storage)?;
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(storage)?
            .collect::<Result<_, _>>()
            .map_err(storage)?
    };
    let mut changed = 0;
    for theirs in remote {
        // A credential that this vault does not keep (deleted here) takes no row.
        let Some(&id) = ids.get(&theirs.item_uuid) else {
            continue;
        };
        let ours: Option<(i64, String, Option<i64>)> = tx
            .query_row(
                "SELECT updated_at, updated_by, removed_at FROM item_folder
                 WHERE item_id = ?1 AND folder_uuid = ?2",
                (id, &theirs.folder),
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(storage)?;
        let Some((updated_at, updated_by, removed_at)) = ours else {
            tx.execute(
                "INSERT INTO item_folder
                     (item_id, folder_uuid, added_at, updated_at, updated_by, removed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                (
                    id,
                    &theirs.folder,
                    theirs.added_at,
                    theirs.updated_at,
                    &theirs.updated_by,
                    theirs.removed_at,
                ),
            )
            .map_err(storage)?;
            changed += 1;
            continue;
        };
        let theirs_version = (theirs.updated_at, theirs.updated_by.as_str());
        let ours_version = (updated_at, updated_by.as_str());
        let take = theirs_version > ours_version
            || (theirs_version == ours_version
                && theirs.removed_at.is_some()
                && removed_at.is_none());
        if take {
            changed += tx
                .execute(
                    "UPDATE item_folder SET added_at = ?1, updated_at = ?2, updated_by = ?3,
                         removed_at = ?4
                     WHERE item_id = ?5 AND folder_uuid = ?6",
                    (
                        theirs.added_at,
                        theirs.updated_at,
                        &theirs.updated_by,
                        theirs.removed_at,
                        id,
                        &theirs.folder,
                    ),
                )
                .map_err(storage)?;
        }
    }
    Ok(changed)
}

/// Replace the local credential `local` with the content and the version of `record`,
/// with `clock`. The revision grows, so an open edit form refuses its stale save.
/// `by_row`: as at [`insert_record`]; the folder rows of a copy of schema 35 merge on
/// their own.
fn replace_record(
    tx: &rusqlite::Transaction<'_>,
    local: &Record,
    record: &Record,
    clock: &Clock,
    by_row: bool,
    report: &mut MergeReport,
) -> VaultResult<()> {
    delete_children(tx, local.id)?;
    tx.execute(
        "UPDATE item SET title = ?1, kind = ?2, notes = ?3, revision = revision + 1,
             updated_at = ?4, updated_by = ?5, clock = ?6 WHERE id = ?7",
        (
            &record.title,
            &record.kind,
            &record.notes,
            record.updated_at,
            &record.updated_by,
            clock_text(clock),
            local.id,
        ),
    )
    .map_err(storage)?;
    set_stamp(tx, &record.uuid, &record.version())?;
    write_children(tx, local.id, record, true, report)?;
    if !by_row {
        set_folder_rows(tx, local.id, &record.folders, &record.version())?;
    }
    // As at "remove variable": without a variable, the process grants go.
    let has_env: Option<i64> = tx
        .query_row(
            "SELECT item_id FROM env_binding WHERE item_id = ?1",
            [local.id],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?;
    if local.env.is_some() && has_env.is_none() {
        tx.execute("DELETE FROM exec_grant WHERE item_id = ?1", [local.id])
            .map_err(storage)?;
    }
    Ok(())
}

/// Delete the local credential `id` as a delete by the owner does: its child rows, its
/// agent links and grants, its history, and the item.
fn delete_record(tx: &rusqlite::Transaction<'_>, id: i64) -> VaultResult<()> {
    tx.execute("DELETE FROM item_field WHERE item_id = ?1", [id])
        .map_err(storage)?;
    tx.execute("DELETE FROM item_tag WHERE item_id = ?1", [id])
        .map_err(storage)?;
    agents::delete_item_links(tx, id)?;
    schema18::forget_item(tx, id)?;
    schema19::forget_item(tx, id)?;
    schema32::forget_item(tx, id)?;
    history::forget_item(tx, id)?;
    tx.execute("DELETE FROM item WHERE id = ?1", [id])
        .map_err(storage)?;
    Ok(())
}

/// Take the rows of `table` from the other copy where they are later: the greater
/// `(updated_at, updated_by)` wins. A deleted row keeps its key with `deleted_at` and the
/// time of the delete, so it wins over an older edit, and a later edit wins over it.
/// With `removal_wins`, a deleted row wins over a live one whatever their times, and the
/// times decide between two rows of the same state; the order is total, so the copies
/// agree. A copy before the schema of the table has no such rows. Returns the count of
/// rows taken.
fn merge_lww(
    tx: &rusqlite::Transaction<'_>,
    lww: &LwwTable,
    remote_version: i64,
) -> VaultResult<usize> {
    if remote_version < lww.since {
        return Ok(0);
    }
    let LwwTable {
        table,
        key,
        columns,
        ..
    } = lww;
    let all = columns.join(", ");
    let set = columns
        .iter()
        .map(|column| format!("{column} = excluded.{column}"))
        .collect::<Vec<_>>()
        .join(", ");
    let later = format!(
        "(excluded.updated_at, excluded.updated_by) > ({table}.updated_at, {table}.updated_by)"
    );
    let take = if lww.removal_wins {
        format!(
            "(excluded.deleted_at IS NOT NULL AND {table}.deleted_at IS NULL)
             OR ((excluded.deleted_at IS NULL) = ({table}.deleted_at IS NULL) AND {later})"
        )
    } else {
        later
    };
    tx.execute(
        &format!(
            "INSERT INTO main.{table} ({key}, {all})
             SELECT {key}, {all} FROM {REMOTE}.{table} WHERE true
             ON CONFLICT({key}) DO UPDATE SET {set}
             WHERE {take}"
        ),
        [],
    )
    .map_err(storage)
}

/// What the merge of `trusted_device` reads of one row.
struct DeviceSide {
    relay_devices: String,
    removed: bool,
    updated_at: i64,
    updated_by: String,
}

/// The relay device numbers of a `trusted_device` row, for the merge: `None` when the
/// text is no JSON object of numbers. An entry of a bad shape (a team ID that is no
/// relay team ID, the number 0, or a number past an SQLite integer) is left out.
fn merge_relay_devices(text: &str) -> Option<BTreeMap<String, u64>> {
    let map: BTreeMap<String, u64> = serde_json::from_str(text).ok()?;
    Some(
        map.into_iter()
            .filter(|(team, id)| {
                super::relay_device::valid_team_id(team) && *id >= 1 && i64::try_from(*id).is_ok()
            })
            .collect(),
    )
}

/// The relay device numbers that the removed row `removed` keeps when it wins over the row
/// `other` of the same device, or `None` when the removed row stays as it is.
///
/// - `other` is live, of any version: the removed row keeps every number of both rows. A
///   number that a live row learned while another device removed the device (a join of
///   another team, a new number in a team) is a relay authority that still needs a
///   revocation; without it no device would ever revoke it. A version is no causal order
///   (a number learned at 10:00 on a device that has not yet seen a removal at 10:01 is
///   concurrent with it), so the union grows whatever the versions are.
/// - `other` is removed at the same version: the two come from one write, which merges with
///   live rows gave different numbers. They join, so a copy that took a number from a live
///   row passes it on.
/// - `other` is removed at another version: the later row wins whole in [`merge_lww`], so a
///   number that a confirmation ([`super::trusted_device::clear_removed_relay_id`]) took out
///   never comes back from another removed row.
///
/// When both rows name a number in one team, the row with the later
/// `(updated_at, updated_by)` gives it, and between rows of one version the greater
/// number: the order is total, so every device keeps the same one.
///
/// Known limit: a live row from before a confirmed revocation (a device that has seen
/// neither the removal nor the confirmation) brings the confirmed number back, and the
/// relay is asked once more to revoke a number it already revoked, which changes nothing
/// there. Telling it apart from a concurrent number needs a record of the confirmed
/// `(team, number)` pairs in the schema.
///
/// Known limit, accepted: a race can drop a number that only a joined row holds. A
/// confirmation written on a copy that has not merged the joined row yet is the later
/// version, so it wins whole, and that number is no longer a pending revocation. The
/// device stays removed: it cannot ask or answer (no live row) and cannot read new
/// questions (the question key changed), but the relay keeps that number until it is
/// revoked there. A copy that still holds the live row brings the number back at its
/// next merge. `None` also when the removed row cannot be read.
fn removed_wins_relay_devices(removed: &DeviceSide, other: &DeviceSide) -> Option<String> {
    use std::cmp::Ordering;
    let order = (other.updated_at, other.updated_by.as_str())
        .cmp(&(removed.updated_at, removed.updated_by.as_str()));
    if other.removed && order != Ordering::Equal {
        return None;
    }
    let mut union = merge_relay_devices(&removed.relay_devices)?;
    for (team, id) in merge_relay_devices(&other.relay_devices).unwrap_or_default() {
        let take = match union.get(&team) {
            None => true,
            Some(ours) => match order {
                Ordering::Greater => true,
                Ordering::Equal => id > *ours,
                Ordering::Less => false,
            },
        };
        if take {
            union.insert(team, id);
        }
    }
    serde_json::to_string(&union).ok()
}

/// The `updated_at` of a removed row whose relay device numbers a merge joined: 1 ms
/// after the later of the two rows; `updated_by` stays the device that removed it. It
/// comes from the two rows only, not from the clock, so each side of a merge writes the
/// same version, and a confirmation made after the merge
/// ([`super::trusted_device::clear_removed_relay_id`], at the clock of its device) is
/// still the later version.
fn joined_version(removed: &DeviceSide, other: &DeviceSide) -> i64 {
    removed.updated_at.max(other.updated_at).saturating_add(1)
}

/// Merge the trusted devices of the other copy (schema 19): [`merge_lww`] with
/// `removal_wins`, so a removal wins over any edit and the later version decides between
/// two rows of one state. When a removed row wins over a live row of the same device,
/// here or in the copy, the removed row keeps the relay device numbers of both rows
/// ([`removed_wins_relay_devices`]). Two removed rows of different versions never join
/// their numbers: a confirmation of a relay writes a later version
/// ([`super::trusted_device::clear_removed_relay_id`]), and the number that it took out
/// never comes back. Two removed rows of one version with different numbers join, so a
/// copy that took a number from a live row passes it on.
///
/// A removed row whose numbers change this way is written as a new version
/// ([`joined_version`]): one later than both rows, the same on each side of the merge,
/// so two copies that merge each other agree at once. A device of 0.5.22 takes a row of
/// another copy only at a later version, never at the same one: it takes the joined row
/// whole, and the copies do not send each other the vault again and again. Returns the
/// count of row writes.
fn merge_trusted_devices(
    tx: &rusqlite::Transaction<'_>,
    lww: &LwwTable,
    remote_version: i64,
) -> VaultResult<usize> {
    if remote_version < lww.since {
        return Ok(0);
    }
    let mut stmt = tx
        .prepare(&format!(
            "SELECT m.uuid,
                    m.relay_devices, m.deleted_at IS NOT NULL, m.updated_at, m.updated_by,
                    r.relay_devices, r.deleted_at IS NOT NULL, r.updated_at, r.updated_by
             FROM main.trusted_device AS m JOIN {REMOTE}.trusted_device AS r ON r.uuid = m.uuid
             WHERE (m.deleted_at IS NULL) != (r.deleted_at IS NULL)
                OR (m.deleted_at IS NOT NULL AND r.deleted_at IS NOT NULL
                    AND m.updated_at = r.updated_at AND m.updated_by = r.updated_by
                    AND m.relay_devices != r.relay_devices)"
        ))
        .map_err(storage)?;
    let mixed: Vec<(String, DeviceSide, DeviceSide)> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                DeviceSide {
                    relay_devices: row.get(1)?,
                    removed: row.get(2)?,
                    updated_at: row.get(3)?,
                    updated_by: row.get(4)?,
                },
                DeviceSide {
                    relay_devices: row.get(5)?,
                    removed: row.get(6)?,
                    updated_at: row.get(7)?,
                    updated_by: row.get(8)?,
                },
            ))
        })
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?;
    drop(stmt);
    let mut written = merge_lww(tx, lww, remote_version)?;
    for (uuid, ours, theirs) in mixed {
        // The removed row wins; of two removed rows of one version, the row here stays.
        let (removed, other) = if ours.removed {
            (&ours, &theirs)
        } else {
            (&theirs, &ours)
        };
        let Some(union) = removed_wins_relay_devices(removed, other) else {
            continue;
        };
        // The removed row is the one here now. When its numbers change, it changes as a
        // new version.
        written += tx
            .execute(
                "UPDATE main.trusted_device SET relay_devices = ?1, updated_at = ?2
                 WHERE uuid = ?3 AND deleted_at IS NOT NULL
                   AND updated_at = ?4 AND updated_by = ?5 AND relay_devices != ?1",
                rusqlite::params![
                    union,
                    joined_version(removed, other),
                    uuid,
                    removed.updated_at,
                    removed.updated_by
                ],
            )
            .map_err(storage)?;
    }
    Ok(written)
}

/// What the merge of `public_link` reads of one row.
struct LinkMeta {
    link_id: String,
    updated_at: i64,
    updated_by: String,
    revoked: bool,
}

/// The rows of `public_link` in `schema`, by UUID.
fn link_rows(
    tx: &rusqlite::Transaction<'_>,
    schema: &str,
) -> VaultResult<BTreeMap<String, LinkMeta>> {
    let mut stmt = tx
        .prepare(&format!(
            "SELECT uuid, link_id, updated_at, updated_by, deleted_at IS NOT NULL
             FROM {schema}.public_link"
        ))
        .map_err(storage)?;
    stmt.query_map([], |row| {
        Ok((
            row.get(0)?,
            LinkMeta {
                link_id: row.get(1)?,
                updated_at: row.get(2)?,
                updated_by: row.get(3)?,
                revoked: row.get(4)?,
            },
        ))
    })
    .map_err(storage)?
    .collect::<Result<_, _>>()
    .map_err(storage)
}

/// Merge the public links of the other copy (schema 35). First each UUID on its own, as
/// [`merge_lww`] with `removal_wins`: a revoked row wins over a live one, else the later
/// `(updated_at, updated_by)`. Then each link id once (`UNIQUE`): when rows of two UUIDs
/// hold one link id, a revoked row wins, then the smallest UUID; a losing row here is
/// deleted and a losing row of the copy is not taken (`link_collisions`). Each link id
/// writes in a savepoint: a row of the copy that fails a check of the table is not taken,
/// the rows here stay, and the merge goes on (`refused_links`). Every device takes the
/// same rows by the same total order. Returns the count of rows written.
fn merge_public_links(
    tx: &rusqlite::Transaction<'_>,
    remote_version: i64,
    report: &mut MergeReport,
) -> VaultResult<usize> {
    let Some(lww) = LWW_TABLES.iter().find(|lww| lww.table == "public_link") else {
        return Ok(0);
    };
    if remote_version < lww.since {
        return Ok(0);
    }
    let local = link_rows(tx, "main")?;
    let remote = link_rows(tx, REMOTE)?;
    let takes = |theirs: &LinkMeta, ours: &LinkMeta| {
        (theirs.revoked && !ours.revoked)
            || (theirs.revoked == ours.revoked
                && (theirs.updated_at, theirs.updated_by.as_str())
                    > (ours.updated_at, ours.updated_by.as_str()))
    };
    // The state of each UUID after the merge of its own rows, and whether it comes from
    // the copy.
    let mut candidates: BTreeMap<&str, (&LinkMeta, bool)> = local
        .iter()
        .map(|(uuid, meta)| (uuid.as_str(), (meta, false)))
        .collect();
    for (uuid, theirs) in &remote {
        match local.get(uuid) {
            Some(ours) if !takes(theirs, ours) => {}
            _ => {
                candidates.insert(uuid.as_str(), (theirs, true));
            }
        }
    }
    let mut groups: BTreeMap<&str, Vec<(&str, &LinkMeta, bool)>> = BTreeMap::new();
    for (uuid, (meta, from_copy)) in &candidates {
        groups
            .entry(meta.link_id.as_str())
            .or_default()
            .push((uuid, meta, *from_copy));
    }
    let columns = lww.columns.join(", ");
    let set = lww
        .columns
        .iter()
        .map(|column| format!("{column} = excluded.{column}"))
        .collect::<Vec<_>>()
        .join(", ");
    let upsert = format!(
        "INSERT INTO main.public_link (uuid, {columns})
         SELECT uuid, {columns} FROM {REMOTE}.public_link WHERE uuid = ?1
         ON CONFLICT(uuid) DO UPDATE SET {set}"
    );
    let mut written = 0;
    for (link_id, rows) in groups {
        let Some(&(winner, _, winner_from_copy)) = rows
            .iter()
            .min_by_key(|(uuid, meta, _)| (!meta.revoked, *uuid))
        else {
            continue;
        };
        if rows.len() > 1 {
            report.link_collisions.push(link_id.to_owned());
        }
        let losers_here: Vec<&str> = rows
            .iter()
            .map(|(uuid, _, _)| *uuid)
            .filter(|uuid| {
                *uuid != winner && local.get(*uuid).is_some_and(|ours| ours.link_id == link_id)
            })
            .collect();
        if !winner_from_copy && losers_here.is_empty() {
            continue;
        }
        tx.execute_batch("SAVEPOINT public_link_merge")
            .map_err(storage)?;
        let mut result: rusqlite::Result<usize> = Ok(0);
        for loser in &losers_here {
            result = result.and_then(|count| {
                tx.execute("DELETE FROM main.public_link WHERE uuid = ?1", [loser])
                    .map(|deleted| count + deleted)
            });
        }
        if winner_from_copy {
            result = result.and_then(|count| {
                tx.execute(&upsert, [winner])
                    .map(|upserted| count + upserted)
            });
        }
        match result {
            Ok(count) => {
                tx.execute_batch("RELEASE public_link_merge")
                    .map_err(storage)?;
                written += count;
            }
            Err(_) => {
                tx.execute_batch("ROLLBACK TO public_link_merge; RELEASE public_link_merge")
                    .map_err(storage)?;
                report.refused_links.push(winner.to_owned());
            }
        }
    }
    Ok(written)
}

fn conflict_origin_event_uuid(copy: &str, origin: &str) -> String {
    derived_uuid(&["conflict-origin-v1", copy, origin])
}

pub(super) fn verified_conflict_origin<'a>(
    copy: &str,
    detail: &'a str,
    event_uuid: &str,
) -> Option<&'a str> {
    let origin = detail.strip_prefix(CONFLICT_ORIGIN_PREFIX)?;
    (origin.len() == 32
        && origin.bytes().all(|byte| byte.is_ascii_hexdigit())
        && origin != copy
        && event_uuid == conflict_origin_event_uuid(copy, origin))
    .then_some(origin)
}

fn record_conflict_origin(conn: &Connection, id: i64, copy: &str, origin: &str) -> VaultResult<()> {
    let event_uuid = conflict_origin_event_uuid(copy, origin);
    let present: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM item_event WHERE uuid = ?1)",
            [&event_uuid],
            |row| row.get(0),
        )
        .map_err(storage)?;
    if present {
        return Ok(());
    }
    conn.execute(
        "INSERT OR IGNORE INTO item_event (item_id, at, kind, detail, uuid)
         VALUES (?1, ?2, 'created', ?3, ?4)",
        (
            id,
            now_secs(),
            format!("{CONFLICT_ORIGIN_PREFIX}{origin}"),
            event_uuid,
        ),
    )
    .map(|_| ())
    .map_err(storage)
}

/// Read only sync metadata, never fields or secret values. Older unmodified copies
/// are recognized by the exact UUID derivation, independently of their title.
fn conflict_origins(conn: &Connection, include_legacy: bool) -> VaultResult<BTreeMap<i64, String>> {
    let mut origins = BTreeMap::new();
    let mut stmt = conn
        .prepare(
            "SELECT e.item_id, i.uuid, e.detail, e.uuid
             FROM item_event e JOIN item i ON i.id = e.item_id
             WHERE e.kind = 'created' AND e.detail LIKE 'apassy:conflict-origin:v1:%'",
        )
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(storage)?;
    for row in rows {
        let (id, copy, detail, event_uuid) = row.map_err(storage)?;
        let Some(origin) = verified_conflict_origin(&copy, &detail, &event_uuid) else {
            continue;
        };
        origins.insert(id, origin.to_owned());
    }
    if !include_legacy {
        return Ok(origins);
    }
    let mut stmt = conn
        .prepare(
            "SELECT i.id, i.uuid, i.clock, i.updated_at, i.updated_by FROM item i
             JOIN item_archive a ON a.item_id = i.id
             WHERE i.title LIKE '% (conflict copy, %)'",
        )
        .map_err(storage)?;
    let records: Vec<(i64, String, String, i64, String)> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?;
    if records.iter().all(|(id, ..)| origins.contains_key(id)) {
        return Ok(origins);
    }
    let mut stmt = conn
        .prepare("SELECT uuid FROM item UNION SELECT uuid FROM sync_tombstone")
        .map_err(storage)?;
    let candidates: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?;
    for (id, copy, clock, at, by) in records {
        if origins.contains_key(&id) || clock.is_empty() || by.is_empty() {
            continue;
        }
        let clock = clock_text(&parse_clock(&clock));
        let at = at.to_string();
        if let Some(origin) = candidates.iter().find(|origin| {
            **origin != copy && derived_uuid(&["conflict", origin, &clock, &at, &by]) == copy
        }) {
            origins.insert(id, origin.clone());
        }
    }
    Ok(origins)
}

/// Upgrade verified legacy copies before an edit can change their version metadata.
/// Existing files keep their schema and normal unlocks with no copies stay read-only.
fn preserve_legacy_conflict_origins(conn: &Connection) -> VaultResult<()> {
    for (id, origin) in conflict_origins(conn, true)? {
        let copy: String = conn
            .query_row("SELECT uuid FROM item WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .map_err(storage)?;
        record_conflict_origin(conn, id, &copy, &origin)?;
    }
    Ok(())
}

/// Keep `loser` as an archived credential "<title> (conflict copy, <device>)", without
/// its agent settings, so no variable or connector is there twice. Its UUID, version, and
/// clock come from the loser, so each Mac that sees the conflict makes the same copy.
fn keep_conflict_copy(
    tx: &rusqlite::Transaction<'_>,
    loser: &Record,
    report: &mut MergeReport,
) -> VaultResult<()> {
    let device = device_label(tx, &loser.updated_by)?;
    let copy_title = copy_title(&loser.title, &device);
    report.conflicts.push(ConflictCopy {
        title: loser.title.clone(),
        copy_title: copy_title.clone(),
        device,
    });
    let clock = clock_text(&loser.clock);
    let uuid = derived_uuid(&[
        "conflict",
        &loser.uuid,
        &clock,
        &loser.updated_at.to_string(),
        &loser.updated_by,
    ]);
    let exists: Option<i64> = tx
        .query_row("SELECT id FROM item WHERE uuid = ?1", [&uuid], |row| {
            row.get(0)
        })
        .optional()
        .map_err(storage)?;
    if let Some(id) = exists {
        record_conflict_origin(tx, id, &uuid, &loser.uuid)?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO item (uuid, title, kind, notes, revision, updated_at, updated_by, clock)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7)",
        (
            &uuid,
            &copy_title,
            &loser.kind,
            &loser.notes,
            loser.updated_at,
            &loser.updated_by,
            &clock,
        ),
    )
    .map_err(storage)?;
    let id = tx.last_insert_rowid();
    write_children(tx, id, loser, false, report)?;
    // The copy stays in the live folders of the version it keeps.
    set_folder_rows(tx, id, &loser.folders, &loser.version())?;
    set_stamp(tx, &uuid, &loser.version())?;
    tx.execute(
        "INSERT INTO item_archive (item_id, archived_at) VALUES (?1, ?2)",
        (id, now_secs()),
    )
    .map_err(storage)?;
    record_conflict_origin(tx, id, &uuid, &loser.uuid)?;
    Ok(())
}

fn set_applying(tx: &rusqlite::Transaction<'_>, on: bool) -> VaultResult<()> {
    tx.execute(
        "UPDATE sync_device SET applying = ?1 WHERE id = 1",
        [i64::from(on)],
    )
    .map(|_| ())
    .map_err(storage)
}

/// Record that `version` of `uuid` is counted in its clock: it is not a local change.
fn set_stamp(tx: &rusqlite::Transaction<'_>, uuid: &str, version: &Version) -> VaultResult<()> {
    tx.execute(
        "INSERT INTO sync_stamp (uuid, updated_at, updated_by) VALUES (?1, ?2, ?3)
         ON CONFLICT(uuid) DO UPDATE SET updated_at = excluded.updated_at,
             updated_by = excluded.updated_by",
        (uuid, version.0, &version.1),
    )
    .map(|_| ())
    .map_err(storage)
}

/// Count each local change since the last stamp in the clock of this device: a
/// credential or a tombstone whose version differs from its stamp. Runs in the
/// transaction of a merge or a push, with `applying` on, so the change of the clock does
/// not count as a change of the credential.
fn stamp(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    let own: String = tx
        .query_row(
            "SELECT device_id FROM sync_device WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .map_err(storage)?;
    for (table, at, by) in [
        ("item", "updated_at", "updated_by"),
        ("sync_tombstone", "deleted_at", "deleted_by"),
    ] {
        let changed: Vec<(String, i64, String, String)> = {
            let mut stmt = tx
                .prepare(&format!(
                    "SELECT t.uuid, t.{at}, t.{by}, t.clock FROM {table} t
                     LEFT JOIN sync_stamp s ON s.uuid = t.uuid
                     WHERE t.uuid IS NOT NULL AND (s.uuid IS NULL
                         OR s.updated_at != t.{at} OR s.updated_by != t.{by})"
                ))
                .map_err(storage)?;
            stmt.query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(storage)?
            .collect::<Result<_, _>>()
            .map_err(storage)?
        };
        for (uuid, at_value, by_value, clock) in changed {
            let mut clock = parse_clock(&clock);
            *clock.entry(own.clone()).or_insert(0) += 1;
            tx.execute(
                &format!("UPDATE {table} SET clock = ?1 WHERE uuid = ?2"),
                (clock_text(&clock), &uuid),
            )
            .map_err(storage)?;
            set_stamp(tx, &uuid, &(at_value, by_value))?;
        }
    }
    tx.execute(
        "DELETE FROM sync_stamp WHERE uuid NOT IN (SELECT uuid FROM item WHERE uuid IS NOT NULL)
             AND uuid NOT IN (SELECT uuid FROM sync_tombstone)",
        [],
    )
    .map_err(storage)?;
    Ok(())
}

/// Stamp the local changes in their own transaction, before a push.
pub(super) fn stamp_conn(conn: &mut Connection) -> VaultResult<()> {
    ensure_device(conn)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    set_applying(&tx, true)?;
    stamp(&tx)?;
    set_applying(&tx, false)?;
    tx.commit().map_err(storage)
}

/// Record every credential and tombstone as stamped, for a vault made from a copy: its
/// content is the copy, not a change of this device.
pub(super) fn mark_seen(conn: &mut Connection) -> VaultResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    tx.execute("DELETE FROM sync_stamp", []).map_err(storage)?;
    tx.execute(
        "INSERT INTO sync_stamp (uuid, updated_at, updated_by)
         SELECT uuid, updated_at, updated_by FROM item WHERE uuid IS NOT NULL
         UNION ALL SELECT uuid, deleted_at, deleted_by FROM sync_tombstone",
        [],
    )
    .map_err(storage)?;
    tx.commit().map_err(storage)
}

/// Merge the attached copy `REMOTE` into the vault, in one transaction.
fn merge_attached(conn: &mut Connection, scope: &SyncScope) -> VaultResult<MergeReport> {
    ensure_device(conn)?;
    let (remote_identity, remote_schema) = check_attached(conn, REMOTE)?;
    let remote_content = sync_content_digest(conn, REMOTE, scope, remote_schema)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    let (local_identity, _) = read_sync_row(&tx, "main")?;
    if local_identity.vault_id != remote_identity.vault_id {
        return Err(err(VaultErrorKind::OtherVault));
    }
    set_applying(&tx, true)?;
    stamp(&tx)?;
    let mut report = MergeReport {
        inserted: 0,
        updated: 0,
        deleted: 0,
        conflicts: Vec::new(),
        skipped_variables: Vec::new(),
        folders: 0,
        link_collisions: Vec::new(),
        refused_links: Vec::new(),
        remote: remote_identity,
        remote_content,
        remote_schema,
    };
    // Device names first, for the titles of conflict copies.
    tx.execute(
        &format!(
            "INSERT INTO sync_peer (device_id, name, seen_at)
             SELECT device_id, name, seen_at FROM {REMOTE}.sync_peer WHERE true
             ON CONFLICT(device_id) DO UPDATE SET name = excluded.name,
                 seen_at = excluded.seen_at WHERE excluded.seen_at > sync_peer.seen_at"
        ),
        [],
    )
    .map_err(storage)?;
    let local = load_records(&tx, "main", scope, SCHEMA_VERSION)?;
    let mut remote = load_records(&tx, REMOTE, scope, remote_schema)?;
    if remote_schema < super::PASSKEY_SCHEMA_VERSION {
        // Original bytes and digest have already passed check_attached. Convert only
        // the records we compare/apply; remote_content remains the original digest.
        for record in remote.values_mut() {
            let renames = super::passkey::legacy_field_renames(
                record.fields.iter().map(|(name, _, _)| name.as_str()),
            );
            let mut renames = renames.into_iter();
            for (name, _, _) in &mut record.fields {
                if !name.starts_with(super::PASSKEY_FIELD_PREFIX) {
                    continue;
                }
                if let Some((old, new)) = renames.next() {
                    if let Some((_, field, _)) = &mut record.env
                        && *field == old
                    {
                        field.clone_from(&new);
                    }
                    *name = new;
                }
            }
        }
    }
    if remote_schema < FOLDER_SCHEMA_VERSION {
        keep_local_v18(&mut remote, &local);
    }
    if remote_schema < TRUSTED_DEVICE_SCHEMA_VERSION {
        keep_local_v19(&mut remote, &local);
    }
    if remote_schema < schema32::SHORT_LIVED_SCHEMA_VERSION {
        keep_local_v32(&mut remote, &local);
    }
    if remote_schema < schema35::MULTI_FOLDER_SCHEMA_VERSION {
        keep_local_v35(&mut remote, &local);
    }
    // Folders, shared vaults, vault secrets, trusted devices, and public links: the later
    // row wins.
    for lww in LWW_TABLES.iter().filter(|lww| lww.table != "public_link") {
        if lww.table == "trusted_device" {
            report.folders += merge_trusted_devices(&tx, lww, remote_schema)?;
        } else {
            report.folders += merge_lww(&tx, lww, remote_schema)?;
        }
    }
    // Suite activation is monotonic. Old snapshots contain no rows; they cannot
    // erase a pin. Two incompatible enrollments for one UUID fail closed instead of
    // letting an LWW timestamp choose a weaker or attacker-controlled identity.
    if super::schema38::has_owner_approval_schema(&tx, REMOTE, remote_schema)? {
        let conflict: bool = tx.query_row(&format!("SELECT EXISTS(SELECT 1 FROM main.owner_approval_key m JOIN {REMOTE}.owner_approval_key r USING(device_uuid) WHERE m.enrollment != r.enrollment OR m.sign_key != r.sign_key OR m.answer_key != r.answer_key OR m.kind != r.kind)"), [], |r| r.get(0)).map_err(storage)?;
        if conflict {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        report.folders += tx.execute(&format!("INSERT INTO main.owner_approval_key SELECT * FROM {REMOTE}.owner_approval_key WHERE true ON CONFLICT(device_uuid) DO NOTHING"), []).map_err(storage)?;
    }
    let links = merge_public_links(&tx, remote_schema, &mut report)?;
    report.folders += links;
    let local_tombs = load_tombstones(&tx, "main")?;
    let remote_tombs = load_tombstones(&tx, REMOTE)?;
    // A copy of schema 35 has membership rows with versions of their own: they merge row
    // by row after the credentials, and the folders are no part of a conflict of a
    // credential. In a copy of an earlier schema the one folder is part of the credential.
    let by_row = remote_schema >= schema35::MULTI_FOLDER_SCHEMA_VERSION;
    let differs = |ours: &Record, theirs: &Record| {
        if by_row {
            ours.hash(false) != theirs.hash(false)
        } else {
            ours.content_hash() != theirs.content_hash()
        }
    };
    let uuids: BTreeSet<&String> = local.keys().chain(remote.keys()).collect();
    for uuid in uuids {
        match (local.get(uuid), remote.get(uuid)) {
            (None, Some(theirs)) => {
                // A local delete that saw this version of the record keeps it deleted.
                let deleted_here = local_tombs.get(uuid).is_some_and(|tomb| {
                    matches!(
                        compare(&tomb.clock, &theirs.clock),
                        Order::Newer | Order::Equal
                    )
                });
                let exists: Option<i64> = tx
                    .query_row("SELECT id FROM item WHERE uuid = ?1", [uuid], |row| {
                        row.get(0)
                    })
                    .optional()
                    .map_err(storage)?;
                if !deleted_here && exists.is_none() {
                    insert_record(&tx, theirs, by_row, &mut report)?;
                    tx.execute("DELETE FROM sync_tombstone WHERE uuid = ?1", [uuid])
                        .map_err(storage)?;
                    report.inserted += 1;
                }
            }
            (Some(ours), None) => {
                // A delete on the other side that saw this version deletes the
                // credential. A change here that the delete did not see keeps it.
                if remote_tombs.get(uuid).is_some_and(|tomb| {
                    matches!(
                        compare(&tomb.clock, &ours.clock),
                        Order::Newer | Order::Equal
                    )
                }) {
                    delete_record(&tx, ours.id)?;
                    report.deleted += 1;
                }
            }
            (Some(ours), Some(theirs)) => match compare(&ours.clock, &theirs.clock) {
                // The same version, or an older copy: nothing to take.
                Order::Equal | Order::Newer => {}
                Order::Older => {
                    replace_record(&tx, ours, theirs, &theirs.clock, by_row, &mut report)?;
                    report.updated += 1;
                }
                Order::Concurrent => {
                    // Divergent policy/credential edits invalidate local evaluation authority,
                    // including when a stricter remote record loses the conflict.
                    if differs(ours, theirs) {
                        tx.execute("DELETE FROM bouncer_scope WHERE item_id = ?1", [ours.id])
                            .map_err(storage)?;
                    }
                    let clock = joined(&ours.clock, &theirs.clock);
                    let later = ours.version().max(theirs.version());
                    if !differs(ours, theirs) {
                        tx.execute(
                            "UPDATE item SET updated_at = ?1, updated_by = ?2, clock = ?3
                             WHERE id = ?4",
                            (later.0, &later.1, clock_text(&clock), ours.id),
                        )
                        .map_err(storage)?;
                        set_stamp(&tx, uuid, &later)?;
                    } else if theirs.version() > ours.version() {
                        keep_conflict_copy(&tx, ours, &mut report)?;
                        replace_record(&tx, ours, theirs, &clock, by_row, &mut report)?;
                        report.updated += 1;
                    } else {
                        keep_conflict_copy(&tx, theirs, &mut report)?;
                        tx.execute(
                            "UPDATE item SET clock = ?1 WHERE id = ?2",
                            (clock_text(&clock), ours.id),
                        )
                        .map_err(storage)?;
                    }
                    // "Always ask" is a safety flag: after edits on both sides it stays
                    // on when either side has it on. Both Macs get the same result.
                    if ours.always_ask || theirs.always_ask {
                        tx.execute(
                            "INSERT INTO item_policy (item_id, always_ask) VALUES (?1, 1)
                             ON CONFLICT(item_id) DO UPDATE SET always_ask = 1",
                            [ours.id],
                        )
                        .map_err(storage)?;
                    }
                    // Keep an enabled source even when the winning edit has no row.
                    // Conflict copies remain archived credentials without source rows.
                    match (&ours.short_lived, &theirs.short_lived) {
                        (Some(a), Some(b))
                            if a.kind == b.kind && (a.enabled == 1 || b.enabled == 1) =>
                        {
                            tx.execute(
                                "UPDATE short_lived SET enabled = 1 WHERE item_id = ?1 AND kind = ?2",
                                (ours.id, &a.kind),
                            ).map_err(storage)?;
                        }
                        (Some(row), None) | (None, Some(row)) if row.enabled == 1 => {
                            tx.execute(
                                "INSERT INTO short_lived (item_id, kind, settings, enabled, created_at, updated_at)
                                 VALUES (?1, ?2, ?3, 1, ?4, ?5)
                                 ON CONFLICT(item_id) DO UPDATE SET enabled = 1",
                                rusqlite::params![ours.id, row.kind, row.settings, row.created_at, row.updated_at],
                            ).map_err(storage)?;
                        }
                        _ => {}
                    }
                }
            },
            (None, None) => {}
        }
    }
    if by_row {
        report.folders += merge_folder_rows(&tx, scope)?;
    }
    // Tombstones join clocks and take the maximum metadata independently. Both
    // operations are associative, commutative, and idempotent, including under
    // clock skew; the digest must converge just as the deletion decision does.
    for (uuid, theirs) in &remote_tombs {
        let live: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM item WHERE uuid = ?1)",
                [uuid],
                |row| row.get(0),
            )
            .map_err(storage)?;
        if live {
            // A newer or concurrent record survived the delete. Do not replace its
            // stamp with tombstone metadata: that would invent a local edit on the
            // next merge, even when replaying the very same remote copy.
            continue;
        }
        let tomb = match local_tombs.get(uuid) {
            None => theirs.clone(),
            Some(ours) => {
                let later = (ours.deleted_at, &ours.deleted_by)
                    .max((theirs.deleted_at, &theirs.deleted_by));
                Tombstone {
                    deleted_at: later.0,
                    deleted_by: later.1.clone(),
                    clock: joined(&ours.clock, &theirs.clock),
                }
            }
        };
        tx.execute(
            "INSERT OR REPLACE INTO sync_tombstone (uuid, deleted_at, deleted_by, clock)
                 VALUES (?1, ?2, ?3, ?4)",
            (
                uuid,
                tomb.deleted_at,
                &tomb.deleted_by,
                clock_text(&tomb.clock),
            ),
        )
        .map_err(storage)?;
        set_stamp(&tx, uuid, &(tomb.deleted_at, tomb.deleted_by))?;
    }
    tx.execute(
        "DELETE FROM sync_tombstone WHERE uuid IN (SELECT uuid FROM item WHERE uuid IS NOT NULL)",
        [],
    )
    .map_err(storage)?;
    // Wall-clock age cannot prove that offline replicas saw a deletion.
    // Keep deletion knowledge until replica-aware compaction is available.
    merge_events(&tx)?;
    preserve_legacy_conflict_origins(&tx)?;
    set_applying(&tx, false)?;
    tx.commit().map_err(storage)?;
    Ok(report)
}

/// Add the synced history events of the other copy that this vault does not have, for
/// the credentials that are here. Then keep the newest events of each credential.
fn merge_events(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    let rows: Vec<(String, String, i64, String, String)> = {
        let mut stmt = tx
            .prepare(&format!(
                "SELECT e.uuid, i.uuid, e.at, e.kind, e.detail
                 FROM {REMOTE}.item_event e JOIN {REMOTE}.item i ON i.id = e.item_id
                 WHERE e.uuid IS NOT NULL AND i.uuid IS NOT NULL AND e.kind IN ({})",
                event_kinds_sql()
            ))
            .map_err(storage)?;
        stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .map_err(storage)?
        .collect::<Result<_, _>>()
        .map_err(storage)?
    };
    let mut touched = BTreeSet::new();
    for (event_uuid, item_uuid, at, kind, detail) in rows {
        let item: Option<i64> = tx
            .query_row("SELECT id FROM item WHERE uuid = ?1", [&item_uuid], |row| {
                row.get(0)
            })
            .optional()
            .map_err(storage)?;
        let Some(item) = item else {
            continue;
        };
        let added = tx
            .execute(
                "INSERT INTO item_event (item_id, at, kind, detail, uuid)
                 SELECT ?1, ?2, ?3, ?4, ?5
                 WHERE NOT EXISTS (SELECT 1 FROM item_event WHERE uuid = ?5)",
                (item, at, kind, detail, &event_uuid),
            )
            .map_err(storage)?;
        if added > 0 {
            touched.insert(item);
        }
    }
    let keep = i64::try_from(MAX_ITEM_EVENTS).map_err(storage)?;
    for item in touched {
        tx.execute(
            "DELETE FROM item_event WHERE item_id = ?1
                 AND NOT (kind = 'created' AND detail LIKE 'apassy:conflict-origin:v1:%')
                 AND id NOT IN (SELECT id FROM item_event WHERE item_id = ?1
                     AND NOT (kind = 'created' AND detail LIKE 'apassy:conflict-origin:v1:%')
                     ORDER BY at DESC, id DESC LIMIT ?2)",
            (item, keep),
        )
        .map_err(storage)?;
    }
    Ok(())
}

impl Vault {
    /// Conflict copies by local item ID. The value is the original local item ID, or
    /// `None` when that item was deleted. A title never establishes the relation.
    /// Restored copies remain in this map; callers can filter by archive state.
    pub fn conflict_copies(&self) -> VaultResult<BTreeMap<u64, Option<u64>>> {
        let conn = self.conn_ref()?;
        conflict_origins(conn, false)?
            .into_iter()
            .map(|(copy, origin)| {
                let id: Option<i64> = conn
                    .query_row("SELECT id FROM item WHERE uuid = ?1", [&origin], |row| {
                        row.get(0)
                    })
                    .optional()
                    .map_err(storage)?;
                Ok((
                    super::to_public_id(copy)?,
                    id.map(super::to_public_id).transpose()?,
                ))
            })
            .collect()
    }

    /// The sync UUID of each item by local item ID: the name of the item on every device
    /// of the vault (`item.uuid`, 32 lowercase hex characters). The local ID is per
    /// device; the UUID is not. An item without a UUID is left out.
    pub fn item_uuids(&self) -> VaultResult<BTreeMap<u64, String>> {
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare("SELECT id, uuid FROM item WHERE uuid IS NOT NULL ORDER BY id")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(storage)?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (id, uuid) = row.map_err(storage)?;
            out.insert(super::to_public_id(id)?, uuid);
        }
        Ok(out)
    }

    /// The synced-content digest of the scope: each credential with its version, the
    /// tombstones, and the synced history. A change of local data (agents, activity) does
    /// not change it. The vault must be unlocked.
    pub fn sync_content(&self, scope: &SyncScope) -> VaultResult<[u8; 32]> {
        sync_content_digest(self.conn_ref()?, "main", scope, SCHEMA_VERSION)
    }

    /// Check a copy at `path` with the key of this vault and return its sync record. The
    /// copy does not change. A copy that does not open with the key (another vault, or a
    /// passphrase that changed on another Mac) is `WrongKeyOrCorrupt`; a copy that opens
    /// but fails a check is `Damaged`. A copy of schema 16, 17, or 18 gets the checks of its
    /// schema; a copy of another earlier or a later schema is `UnsupportedSchema`.
    pub fn check_sync_copy(&self, path: &Path, scope: &SyncScope) -> VaultResult<SyncIdentity> {
        let conn = self.conn_ref()?;
        scope.attach(conn, path, REMOTE)?;
        let result = check_attached(conn, REMOTE).map(|(identity, _)| identity);
        detach(conn, REMOTE);
        result
    }

    /// Merge the copy at `path` into this vault, record by record (ADR 0014). The vault
    /// must be unlocked. The copy is a local file, never a file in a synced folder. It
    /// must pass the checks of [`Vault::check_sync_copy`] and have the vault ID of this
    /// vault (`OtherVault`). A copy of schema 16 or 17 merges with the folders, policies, and
    /// shares of this vault, and a copy of schema 16, 17, or 18 with its homes and trusted
    /// devices; the report says so ([`MergeReport::remote_outdated`]).
    pub fn merge_from(&mut self, path: &Path, scope: &SyncScope) -> VaultResult<MergeReport> {
        self.require_unlocked()?;
        let conn = self.conn_mut()?;
        scope.attach(conn, path, REMOTE)?;
        let result = merge_attached(conn, scope);
        if result.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        detach(conn, REMOTE);
        result
    }

    /// [`Vault::merge_from`] for a copy under another passphrase: `passphrase` opens
    /// the copy only, and the vault keeps its own passphrase. A wrong passphrase is
    /// `WrongKeyOrCorrupt`, and nothing changes.
    pub fn merge_from_with_passphrase(
        &mut self,
        path: &Path,
        scope: &SyncScope,
        passphrase: &str,
    ) -> VaultResult<MergeReport> {
        self.require_unlocked()?;
        super::types::validate_unlock_passphrase(passphrase)?;
        let conn = self.conn_mut()?;
        scope.attach_with(conn, path, REMOTE, passphrase)?;
        let result = merge_attached(conn, scope);
        if result.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        detach(conn, REMOTE);
        result
    }

    /// The random device ID of this vault file, for the versions of its changes.
    pub fn sync_device_id(&self) -> VaultResult<String> {
        self.conn_ref()?
            .query_row(
                "SELECT device_id FROM sync_device WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::to_sql_id;

    const PASS: &str = "synthetic-conflict-pass";

    pub(super) fn draft(title: &str, value: &str) -> super::super::ItemDraft {
        super::super::ItemDraft {
            title: title.to_owned(),
            kind: crate::contracts::CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![super::super::Field {
                name: "token".to_owned(),
                value: super::super::SecretValue::new(value.to_owned()),
                secret: true,
            }],
        }
    }

    fn edit(vault: &mut Vault, id: u64, title: &str, value: &str) {
        let revision = vault.details(id).unwrap().summary.revision;
        vault.update(id, revision, draft(title, value)).unwrap();
    }

    #[test]
    fn short_lived_one_sided_conflicts_keep_enabled_sources() {
        // Exercise each winner, each source side, and disabled rows (unchanged).
        for source_on_a in [false, true] {
            for a_wins in [false, true] {
                for enabled in [false, true] {
                    let dir = tempfile::tempdir().unwrap();
                    let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
                    a.unlock(PASS).unwrap();
                    let id = a.add(draft("Seed", "SYNTH-seed")).unwrap().id;
                    let seed = dir.path().join("seed.db");
                    a.write_sync_copy(&seed, "Mac A").unwrap();
                    let (mut b, _) =
                        Vault::adopt_sync_copy(&seed, &dir.path().join("b.db"), PASS).unwrap();
                    b.unlock(PASS).unwrap();
                    let b_id = b.search("").unwrap()[0].id;
                    edit(&mut a, id, "A", "SYNTH-a");
                    edit(&mut b, b_id, "B", "SYNTH-b");
                    let source = if source_on_a { &a } else { &b };
                    let source_id = if source_on_a { id } else { b_id };
                    source.conn_ref().unwrap().execute(
                        "INSERT INTO short_lived (item_id, kind, settings, enabled, created_at, updated_at)
                         VALUES (?1, 'aws_sts', '{}', ?2, 1, 2)",
                        (to_sql_id(source_id).unwrap(), i64::from(enabled)),
                    ).unwrap();
                    // Deterministic conflict winner independent of wall-clock timing.
                    for (vault, at) in [
                        (&a, if a_wins { 20 } else { 10 }),
                        (&b, if a_wins { 10 } else { 20 }),
                    ] {
                        vault
                            .conn_ref()
                            .unwrap()
                            .execute("UPDATE item SET updated_at = ?1", [at])
                            .unwrap();
                    }
                    let from_b = dir.path().join("from-b.db");
                    b.write_sync_copy(&from_b, "Mac B").unwrap();
                    let report = a.merge_from(&from_b, &SyncScope::vault()).unwrap();
                    assert_eq!(report.conflicts.len(), 1);
                    let from_a = dir.path().join("from-a.db");
                    a.write_sync_copy(&from_a, "Mac A").unwrap();
                    b.merge_from(&from_a, &SyncScope::vault()).unwrap();
                    for (vault, item) in [(&a, id), (&b, b_id)] {
                        let row: Option<i64> = vault
                            .conn_ref()
                            .unwrap()
                            .query_row(
                                "SELECT enabled FROM short_lived WHERE item_id = ?1",
                                [to_sql_id(item).unwrap()],
                                |r| r.get(0),
                            )
                            .optional()
                            .unwrap();
                        let expected = if enabled {
                            Some(1)
                        } else if source_on_a == a_wins {
                            Some(0)
                        } else {
                            None
                        };
                        assert_eq!(
                            row, expected,
                            "source_on_a={source_on_a}, a_wins={a_wins}, enabled={enabled}"
                        );
                        for copy in vault.conflict_copies().unwrap().keys() {
                            assert!(vault.is_archived(*copy).unwrap());
                            assert!(vault.short_lived(*copy).unwrap().is_none());
                        }
                    }
                }
            }
        }
    }

    /// Two actual device versions of one credential, with a merge-created copy.
    fn conflict_world() -> (tempfile::TempDir, Vault, Vault, u64, u64) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let origin = a.add(draft("Alpha", "SYNTH-seed")).unwrap().id;
        let seed = dir.path().join("seed.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let (mut b, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("b.db"), PASS).unwrap();
        b.unlock(PASS).unwrap();
        edit(&mut a, origin, "Alpha", "SYNTH-a");
        edit(&mut b, origin, "Alpha", "SYNTH-b");
        let remote = dir.path().join("remote.db");
        b.write_sync_copy(&remote, "Mac B").unwrap();
        let report = a.merge_from(&remote, &SyncScope::vault()).unwrap();
        assert_eq!(report.conflicts.len(), 1);
        let copies = a.conflict_copies().unwrap();
        assert_eq!(copies.len(), 1);
        let (&copy, &related) = copies.first_key_value().unwrap();
        assert_eq!(related, Some(origin));
        assert!(a.is_archived(copy).unwrap());
        let events = a.item_events(copy, MAX_ITEM_EVENTS).unwrap();
        assert!(events.iter().any(|event| {
            event.kind == super::super::ItemEventKind::Created
                && event.detail == "Sync kept this conflict copy."
        }));
        assert!(
            events
                .iter()
                .all(|event| !event.detail.contains(CONFLICT_ORIGIN_PREFIX))
        );
        assert_ne!(
            a.reveal(copy, "token").unwrap().expose(),
            a.reveal(origin, "token").unwrap().expose()
        );
        (dir, a, b, origin, copy)
    }

    #[test]
    fn a_copy_under_another_passphrase_merges_with_it_and_the_vault_keeps_its_own() {
        const OTHER: &str = "synthetic-other-copy-pass";
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        a.add(draft("Alpha", "SYNTH-alpha")).unwrap();
        let seed = dir.path().join("seed.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let (mut b, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("b.db"), PASS).unwrap();
        b.unlock(PASS).unwrap();
        b.change_passphrase(PASS, OTHER).unwrap();
        b.add(draft("Beta", "SYNTH-beta")).unwrap();
        let remote = dir.path().join("remote.db");
        b.write_sync_copy(&remote, "Mac B").unwrap();
        let scope = SyncScope::vault();
        assert_eq!(
            a.merge_from(&remote, &scope).unwrap_err().kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        assert_eq!(
            a.merge_from_with_passphrase(&remote, &scope, "synthetic-wrong-pass")
                .unwrap_err()
                .kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        let report = a
            .merge_from_with_passphrase(&remote, &scope, OTHER)
            .unwrap();
        assert_eq!(report.inserted, 1);
        let mut titles: Vec<String> = a.search("").unwrap().into_iter().map(|s| s.title).collect();
        titles.sort();
        assert_eq!(titles, ["Alpha", "Beta"]);
        a.lock().unwrap();
        assert_eq!(
            a.unlock(OTHER).unwrap_err().kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        a.unlock(PASS).unwrap();
    }

    #[test]
    fn conflict_metadata_ignores_user_text_and_invalid_event_proof() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("fake.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let origin = vault.add(draft("Alpha", "SYNTH-original")).unwrap().id;
        let fake = vault
            .add(draft("Alpha (conflict copy, Mac A)", "SYNTH-fake"))
            .unwrap()
            .id;
        vault.set_archived(fake, true).unwrap();
        let origin_uuid: String = vault
            .conn_ref()
            .unwrap()
            .query_row(
                "SELECT uuid FROM item WHERE id = ?1",
                [origin as i64],
                |row| row.get(0),
            )
            .unwrap();
        // Even a marker-looking detail cannot establish the relation without its
        // deterministic event UUID. Ordinary item text never reaches this channel.
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "INSERT INTO item_event (item_id, at, kind, detail)
                 VALUES (?1, 1, 'created', ?2)",
                (
                    fake as i64,
                    format!("{CONFLICT_ORIGIN_PREFIX}{origin_uuid}"),
                ),
            )
            .unwrap();
        vault.lock().unwrap();
        vault.unlock(PASS).unwrap();
        assert!(vault.conflict_copies().unwrap().is_empty());
        assert_eq!(vault.reveal(fake, "token").unwrap().expose(), "SYNTH-fake");
    }

    #[test]
    fn conflict_metadata_survives_sync_reopen_rename_restore_and_origin_deletion() {
        let (dir, mut a, mut b, origin, copy) = conflict_world();
        edit(&mut a, origin, "Original renamed", "SYNTH-original-renamed");
        edit(&mut a, copy, "Saved other version", "SYNTH-copy-renamed");
        a.set_archived(copy, false).unwrap();
        assert_eq!(a.conflict_copies().unwrap().get(&copy), Some(&Some(origin)));

        let pushed = dir.path().join("renamed.db");
        a.write_sync_copy(&pushed, "Mac A").unwrap();
        b.merge_from(&pushed, &SyncScope::vault()).unwrap();
        let related = b.conflict_copies().unwrap();
        assert_eq!(related.len(), 1);
        let (&b_copy, &b_origin) = related.first_key_value().unwrap();
        assert_eq!(
            b.details(b_copy).unwrap().summary.title,
            "Saved other version"
        );
        assert_eq!(
            b.details(b_origin.unwrap()).unwrap().summary.title,
            "Original renamed"
        );
        assert!(!b.is_archived(b_copy).unwrap());
        let before = b.sync_content(&SyncScope::vault()).unwrap();
        b.lock().unwrap();
        b.unlock(PASS).unwrap();
        assert_eq!(b.conflict_copies().unwrap(), related);
        assert_eq!(b.sync_content(&SyncScope::vault()).unwrap(), before);

        let backup = dir.path().join("backup.db");
        b.backup(&backup).unwrap();
        b.unlock(PASS).unwrap();
        let mut restored = Vault::restore(&backup, &dir.path().join("restored.db"), PASS).unwrap();
        restored.unlock(PASS).unwrap();
        assert_eq!(restored.conflict_copies().unwrap(), related);

        let revision = a.details(origin).unwrap().summary.revision;
        a.delete(origin, revision).unwrap();
        assert_eq!(a.conflict_copies().unwrap().get(&copy), Some(&None));
        let deleted = dir.path().join("deleted.db");
        a.write_sync_copy(&deleted, "Mac A").unwrap();
        b.merge_from(&deleted, &SyncScope::vault()).unwrap();
        assert_eq!(b.conflict_copies().unwrap().get(&b_copy), Some(&None));
        let b_push = dir.path().join("b-converged.db");
        b.write_sync_copy(&b_push, "Mac B").unwrap();
        a.merge_from(&b_push, &SyncScope::vault()).unwrap();
        assert_eq!(
            a.sync_content(&SyncScope::vault()).unwrap(),
            b.sync_content(&SyncScope::vault()).unwrap()
        );
    }

    #[test]
    fn conflict_metadata_upgrades_unmodified_legacy_copies_before_edits() {
        let (_dir, mut a, _b, origin, copy) = conflict_world();
        a.conn_ref()
            .unwrap()
            .execute(
                "DELETE FROM item_event WHERE detail LIKE 'apassy:conflict-origin:v1:%'",
                [],
            )
            .unwrap();
        assert!(a.conflict_copies().unwrap().is_empty());
        // Unlock verifies the original copy UUID, then saves the stable marker.
        a.lock().unwrap();
        a.unlock(PASS).unwrap();
        assert_eq!(a.conflict_copies().unwrap().get(&copy), Some(&Some(origin)));
        edit(&mut a, copy, "Renamed legacy copy", "SYNTH-legacy");
        a.set_archived(copy, false).unwrap();
        a.lock().unwrap();
        a.unlock(PASS).unwrap();
        assert_eq!(a.conflict_copies().unwrap().get(&copy), Some(&Some(origin)));
    }

    #[test]
    fn conflict_metadata_survives_local_and_merge_history_pruning() {
        let (dir, mut a, mut b, origin, copy) = conflict_world();
        for index in 0..MAX_ITEM_EVENTS + 5 {
            history::record(
                a.conn_ref().unwrap(),
                copy as i64,
                super::super::ItemEventKind::Edited,
                &format!("synthetic-{index}"),
            )
            .unwrap();
        }
        assert_eq!(a.conflict_copies().unwrap().get(&copy), Some(&Some(origin)));
        let push = dir.path().join("many-events.db");
        a.write_sync_copy(&push, "Mac A").unwrap();
        b.merge_from(&push, &SyncScope::vault()).unwrap();
        let related = b.conflict_copies().unwrap();
        assert_eq!(related.len(), 1);
        let (&b_copy, &b_origin) = related.first_key_value().unwrap();
        assert!(b_origin.is_some());
        let events = b.item_events(b_copy, MAX_ITEM_EVENTS).unwrap();
        assert_eq!(events.len(), MAX_ITEM_EVENTS);
        assert!(events.iter().all(|event| !event.detail.contains("SYNTH-")));
    }

    #[test]
    fn derived_uuids_are_stable_and_distinct() {
        let a = derived_uuid(&["vault", "item", "1"]);
        assert_eq!(a, derived_uuid(&["vault", "item", "1"]));
        assert_ne!(a, derived_uuid(&["vault", "item", "2"]));
        assert_ne!(a, derived_uuid(&["vault", "item_event", "1"]));
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn clocks_order_and_join() {
        let a = parse_clock("aa=2;bb=1");
        let b = parse_clock("aa=1;bb=1");
        assert_eq!(compare(&a, &b), Order::Newer);
        assert_eq!(compare(&b, &a), Order::Older);
        assert_eq!(compare(&a, &a), Order::Equal);
        let c = parse_clock("bb=2");
        assert_eq!(compare(&a, &c), Order::Concurrent);
        assert_eq!(clock_text(&joined(&a, &c)), "aa=2;bb=2");
        assert_eq!(compare(&parse_clock(""), &Clock::new()), Order::Equal);
        assert_eq!(clock_text(&parse_clock("x=1;bad;=3;y=q")), "x=1");
    }

    #[test]
    fn conflict_titles_fit_and_name_the_device() {
        assert_eq!(
            copy_title("Stripe", "Mac mini"),
            "Stripe (conflict copy, Mac mini)"
        );
        let long = copy_title(&"ż".repeat(100), "Studio");
        assert!(long.len() <= super::super::types::MAX_TITLE_BYTES);
        assert!(long.ends_with(" (conflict copy, Studio)"), "{long}");
    }

    /// A record for the hash vectors: the folders and "Always ask" vary.
    fn vector_record(folders: &[&str], always_ask: bool) -> Record {
        Record {
            id: 1,
            uuid: "00112233445566778899aabbccddeeff".to_owned(),
            updated_at: 1,
            updated_by: "dev".to_owned(),
            clock: Clock::new(),
            title: "Stripe".to_owned(),
            kind: "api_key".to_owned(),
            notes: "n".to_owned(),
            tags: vec!["t".to_owned()],
            fields: vec![(
                "token".to_owned(),
                Zeroizing::new("SYNTH-golden".to_owned()),
                1,
            )],
            archived_at: None,
            declaration: None,
            env: None,
            destination: None,
            folders: folders
                .iter()
                .enumerate()
                .map(|(at, uuid)| ((*uuid).to_owned(), i64::try_from(at).unwrap() * 1000))
                .collect(),
            always_ask,
            sources: None,
            shares: Vec::new(),
            home: None,
            short_lived: None,
            member_key: None,
        }
    }

    const WORK: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HOME: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Make the closed sync copy at `path` a copy of schema 34, as a device of that build
    /// writes it: the way back of schema 35, then the digest of its content.
    fn make_schema34_copy(path: &Path) {
        let conn = Connection::open_with_flags(path, super::super::OPEN_EXISTING).unwrap();
        super::super::apply_key(&conn, PASS).unwrap();
        conn.execute_batch(&schema36::downgrade_sql()).unwrap();
        conn.execute_batch(&schema35::downgrade_sql()).unwrap();
        let digest = content_digest(&conn, "main").unwrap();
        conn.execute(
            "UPDATE sync_meta SET content_digest = ?1 WHERE id = 1",
            [digest.as_slice()],
        )
        .unwrap();
        super::super::close_conn(conn).unwrap();
    }

    /// The content hash of each record of the closed copy at `path`, read as `version`.
    fn hashes_of_copy(vault: &Vault, path: &Path, version: i64) -> BTreeMap<String, [u8; 32]> {
        let conn = vault.conn_ref().unwrap();
        SyncScope::vault().attach(conn, path, REMOTE).unwrap();
        let records = load_records(conn, REMOTE, &SyncScope::vault(), version).unwrap();
        detach(conn, REMOTE);
        records
            .into_iter()
            .map(|(uuid, record)| (uuid, record.content_hash()))
            .collect()
    }

    fn local_hashes(vault: &Vault) -> BTreeMap<String, [u8; 32]> {
        load_records(
            vault.conn_ref().unwrap(),
            "main",
            &SyncScope::vault(),
            SCHEMA_VERSION,
        )
        .unwrap()
        .into_iter()
        .map(|(uuid, record)| (uuid, record.content_hash()))
        .collect()
    }

    #[test]
    fn a_copy_of_schema_34_with_one_folder_has_the_same_hash() {
        // The hashes that the build of schema 34 computes for these records. They come
        // from a probe test (`zz_golden_probe`, removed again) added to this module at
        // commit 801dd97e (main before schema 35, version 0.5.20), with the four records
        // of `vector_record` in the `Record` and the `content_hash` of that commit; it
        // printed `to_hex(&record.content_hash())`, run with `cargo test --all-features
        // --lib zz_golden_probe -- --nocapture` on devbox-x86.
        for (folders, always_ask, schema34) in [
            (
                &[][..],
                false,
                "9a974474c4ba669437745ae2678e2cab107d650847a9f1d1de108086d5afa05d",
            ),
            (
                &[WORK][..],
                false,
                "6f9e1b8f54d29fb55e069f119b934d899b19a0ee9b501ee55379fd724af07db7",
            ),
            (
                &[][..],
                true,
                "911a948d4fa93b3420b69ab6da1633f5b5f009b0e006314557578920ecf60fb0",
            ),
            (
                &[WORK][..],
                true,
                "5d8cd4267c5a5a8e5174e34daf922a76d9ff3f186cd7fb52ad53134a81377935",
            ),
        ] {
            let record = vector_record(folders, always_ask);
            assert_eq!(
                to_hex(&record.content_hash()),
                schema34,
                "{folders:?} {always_ask}"
            );
        }
        // The time a folder was added is not content.
        let mut later = vector_record(&[WORK], false);
        later.folders.insert(WORK.to_owned(), 99);
        assert_eq!(
            later.content_hash(),
            vector_record(&[WORK], false).content_hash()
        );
        // Two folders are another content, whatever their order of adding.
        let two = vector_record(&[WORK, HOME], false).content_hash();
        assert_ne!(two, vector_record(&[WORK], false).content_hash());
        assert_ne!(two, vector_record(&[HOME], false).content_hash());
        assert_eq!(two, vector_record(&[HOME, WORK], false).content_hash());

        // A copy that a device of schema 34 writes of the same vault: each record has the
        // hash of this schema, and the merge changes nothing.
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let mail = a.add(draft("Mail", "SYNTH-mail")).unwrap().id;
        a.add(draft("Top", "SYNTH-top")).unwrap();
        let work = a.create_folder(None, "Work").unwrap();
        a.set_item_folder(mail, Some(&work.uuid)).unwrap();
        a.set_always_ask(mail, true).unwrap();
        let copy = dir.path().join("copy34.db");
        a.write_sync_copy(&copy, "Mac A").unwrap();
        make_schema34_copy(&copy);
        assert_eq!(
            hashes_of_copy(&a, &copy, schema35::PREVIOUS_SCHEMA_VERSION),
            local_hashes(&a)
        );
        let before = a.sync_content(&SyncScope::vault()).unwrap();
        let report = a.merge_from(&copy, &SyncScope::vault()).unwrap();
        assert_eq!(report.remote_schema, schema35::PREVIOUS_SCHEMA_VERSION);
        assert!(report.remote_outdated());
        assert!(report.conflicts.is_empty());
        assert!(!report.changed_local());
        assert_eq!(a.sync_content(&SyncScope::vault()).unwrap(), before);
        assert_eq!(
            a.item_folders(mail).unwrap(),
            std::slice::from_ref(&work.uuid)
        );
    }

    /// Two devices of one vault: Mac A with the credential "Mail" and the folders of
    /// `names`, and Mac B that took a copy of it. Returns the two vaults, the ID of "Mail"
    /// on each, and the folder UUIDs.
    fn two_macs(names: &[&str]) -> (tempfile::TempDir, Vault, Vault, u64, u64, Vec<String>) {
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let mail = a.add(draft("Mail", "SYNTH-mail")).unwrap().id;
        let folders: Vec<String> = names
            .iter()
            .map(|name| a.create_folder(None, name).unwrap().uuid)
            .collect();
        let seed = dir.path().join("seed.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let (mut b, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("b.db"), PASS).unwrap();
        b.unlock(PASS).unwrap();
        let b_mail = b.search("").unwrap()[0].id;
        (dir, a, b, mail, b_mail, folders)
    }

    /// One sync round: Mac A merges the copy of Mac B, then Mac B the copy of Mac A.
    /// Returns the report of Mac A.
    fn exchange(dir: &tempfile::TempDir, a: &mut Vault, b: &mut Vault) -> MergeReport {
        // A copy goes to a new file each round: `write_sync_copy` never replaces one.
        let (from_b, from_a) = (dir.path().join("from-b.db"), dir.path().join("from-a.db"));
        for old in [&from_b, &from_a] {
            let _ = std::fs::remove_file(old);
        }
        b.write_sync_copy(&from_b, "Mac B").expect("copy of Mac B");
        let report = a
            .merge_from(&from_b, &SyncScope::vault())
            .expect("merge on Mac A");
        a.write_sync_copy(&from_a, "Mac A").expect("copy of Mac A");
        b.merge_from(&from_a, &SyncScope::vault())
            .expect("merge on Mac B");
        assert_eq!(
            a.sync_content(&SyncScope::vault()).unwrap(),
            b.sync_content(&SyncScope::vault()).unwrap(),
            "both devices hold the same content"
        );
        report
    }

    fn sorted(mut folders: Vec<String>) -> Vec<String> {
        folders.sort();
        folders
    }

    /// A step of the clock, so two changes on two devices have an order.
    fn tick() {
        std::thread::sleep(std::time::Duration::from_millis(3));
    }

    #[test]
    fn a_copy_of_schema_34_keeps_the_other_folders_of_a_credential() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let mail = a.add(draft("Mail", "SYNTH-mail")).unwrap().id;
        let work = a.create_folder(None, "Work").unwrap().uuid;
        let home = a.create_folder(None, "Home").unwrap().uuid;
        a.set_item_folder(mail, Some(&work)).unwrap();
        // The older device takes the vault while the credential is in one folder.
        let seed = dir.path().join("seed.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let (mut old, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("old.db"), PASS).unwrap();
        old.unlock(PASS).unwrap();
        // Here the credential goes into a second folder; there its title changes later.
        a.add_item_to_folder(mail, &home).unwrap();
        tick();
        let old_id = old.search("").unwrap()[0].id;
        edit(&mut old, old_id, "Mail (old Mac)", "SYNTH-mail");
        let copy = dir.path().join("old-copy.db");
        old.write_sync_copy(&copy, "Old Mac").unwrap();
        make_schema34_copy(&copy);
        let report = a.merge_from(&copy, &SyncScope::vault()).unwrap();
        // The folder change here did not change the version of the credential, so the
        // later edit of the old device is no conflict: it wins, and the credential stays
        // in both folders.
        assert!(report.conflicts.is_empty());
        assert_eq!(a.details(mail).unwrap().summary.title, "Mail (old Mac)");
        assert_eq!(a.item_folders(mail).unwrap(), [work.clone(), home.clone()]);
    }

    #[test]
    fn a_move_on_a_device_of_schema_34_moves_the_credential() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let mail = a.add(draft("Mail", "SYNTH-mail")).unwrap().id;
        let work = a.create_folder(None, "Work").unwrap().uuid;
        let home = a.create_folder(None, "Home").unwrap().uuid;
        let bills = a.create_folder(None, "Bills").unwrap().uuid;
        a.set_item_folder(mail, Some(&work)).unwrap();
        let seed = dir.path().join("seed.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let (mut old, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("old.db"), PASS).unwrap();
        old.unlock(PASS).unwrap();
        a.add_item_to_folder(mail, &home).unwrap();
        tick();
        // The older device moves it to a folder that is not one of these, and edits it.
        let old_id = old.search("").unwrap()[0].id;
        old.set_item_folder(old_id, Some(&bills)).unwrap();
        edit(&mut old, old_id, "Mail (old Mac)", "SYNTH-mail");
        let copy = dir.path().join("old-copy.db");
        old.write_sync_copy(&copy, "Old Mac").unwrap();
        make_schema34_copy(&copy);
        let report = a.merge_from(&copy, &SyncScope::vault()).unwrap();
        // Its version is the later one (the folder change here did not change the version
        // of the credential), so the credential is in "Bills" alone, as on the older
        // device, without a conflict copy.
        assert!(report.conflicts.is_empty());
        assert_eq!(a.item_folders(mail).unwrap(), std::slice::from_ref(&bills));
        assert!(a.conflict_copies().unwrap().is_empty());
        // The ended memberships keep tombstones with the version of that record.
        let tombstones: i64 = a
            .conn_ref()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM item_folder f JOIN item i ON i.id = f.item_id
                 WHERE f.item_id = ?1 AND f.removed_at = i.updated_at",
                [to_sql_id(mail).unwrap()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tombstones, 2);
    }

    #[test]
    fn two_macs_add_one_credential_to_two_folders() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work", "Home"]);
        let (work, home) = (&folders[0], &folders[1]);
        // At the same time: Mac A adds the credential to "Work", Mac B to "Home".
        a.add_item_to_folder(mail, work).unwrap();
        b.add_item_to_folder(b_mail, home).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty(), "no conflict copy for folders");
        assert!(report.changed_local());
        assert_eq!(a.search("").unwrap().len(), 1);
        let both = sorted(vec![work.clone(), home.clone()]);
        assert_eq!(sorted(a.item_folders(mail).unwrap()), both);
        assert_eq!(sorted(b.item_folders(b_mail).unwrap()), both);
        // A copy that Mac A merged already changes nothing.
        let again = exchange(&dir, &mut a, &mut b);
        assert!(!again.changed_local());
    }

    #[test]
    fn two_removals_on_two_devices_both_hold() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work", "Home"]);
        let (work, home) = (&folders[0], &folders[1]);
        a.add_item_to_folder(mail, work).unwrap();
        a.add_item_to_folder(mail, home).unwrap();
        exchange(&dir, &mut a, &mut b);
        assert_eq!(b.item_folders(b_mail).unwrap().len(), 2);
        // Mac A takes it out of "Work", Mac B out of "Home", at the same time.
        tick();
        a.remove_item_from_folder(mail, work).unwrap();
        b.remove_item_from_folder(b_mail, home).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty());
        assert!(a.item_folders(mail).unwrap().is_empty());
        assert!(b.item_folders(b_mail).unwrap().is_empty());
    }

    #[test]
    fn concurrent_moves_leave_the_credential_in_both_destinations() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work", "Home", "Bills"]);
        let (work, home, bills) = (&folders[0], &folders[1], &folders[2]);
        a.set_item_folder(mail, Some(work)).unwrap();
        exchange(&dir, &mut a, &mut b);
        // Mac A moves it from "Work" to "Home", Mac B from "Work" to "Bills".
        tick();
        a.move_item(mail, Some(work), Some(home)).unwrap();
        b.move_item(b_mail, Some(work), Some(bills)).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty(), "a move is no conflict copy");
        let both = sorted(vec![home.clone(), bills.clone()]);
        assert_eq!(sorted(a.item_folders(mail).unwrap()), both);
        assert_eq!(sorted(b.item_folders(b_mail).unwrap()), both);
    }

    #[test]
    fn a_membership_of_a_folder_deleted_on_the_other_device_stays_gone() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work", "Home"]);
        let (work, home) = (&folders[0], &folders[1]);
        a.add_item_to_folder(mail, work).unwrap();
        exchange(&dir, &mut a, &mut b);
        // Mac A deletes "Work" while Mac B adds the credential to "Home".
        tick();
        a.delete_folder(work).unwrap();
        b.add_item_to_folder(b_mail, home).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty());
        for (vault, id) in [(&a, mail), (&b, b_mail)] {
            assert_eq!(vault.item_folders(id).unwrap(), std::slice::from_ref(home));
            let row: (Option<i64>,) = vault
                .conn_ref()
                .unwrap()
                .query_row(
                    "SELECT removed_at FROM item_folder WHERE item_id = ?1 AND folder_uuid = ?2",
                    (to_sql_id(id).unwrap(), work),
                    |row| Ok((row.get(0)?,)),
                )
                .unwrap();
            assert!(
                row.0.is_some(),
                "the membership of the deleted folder ended"
            );
        }
        assert!(
            b.folder_path(Some(work)).is_err(),
            "the folder is gone there too"
        );
    }

    /// ADR 0047 §2: Mac A deletes "Bills" (in "Personal") while Mac B adds "Power" to
    /// it. After the merge "Power" is in "Personal" on both, as the delete put the other
    /// credential of "Bills" there, also when "Personal" is deleted after it, and the
    /// content hashes agree. The next change of its folders writes the membership there.
    #[test]
    fn a_credential_added_to_a_folder_deleted_on_the_other_device_ends_in_its_parent() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Personal"]);
        let personal = &folders[0];
        let bills = a.create_folder(Some(personal), "Bills").unwrap().uuid;
        let power = a.add(draft("Power", "SYNTH-power")).unwrap().id;
        a.add_item_to_folder(mail, &bills).unwrap();
        exchange(&dir, &mut a, &mut b);
        let b_power = b
            .search("")
            .unwrap()
            .into_iter()
            .find(|item| item.title == "Power")
            .unwrap()
            .id;
        tick();
        a.delete_folder(&bills).unwrap();
        b.add_item_to_folder(b_power, &bills).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty());
        assert_eq!(local_hashes(&a), local_hashes(&b));
        for (vault, mail, power) in [(&a, mail, power), (&b, b_mail, b_power)] {
            assert_eq!(
                vault.item_folders(mail).unwrap(),
                std::slice::from_ref(personal)
            );
            assert_eq!(
                vault.item_folders(power).unwrap(),
                std::slice::from_ref(personal),
                "not under No folder"
            );
            assert_eq!(
                sorted_ids(vault.items_in_folder(Some(personal), false).unwrap()),
                sorted_ids(vec![mail, power])
            );
            assert!(!vault.items_in_folder(None, false).unwrap().contains(&power));
            let index = vault.folder_index().unwrap();
            assert_eq!(index.folders(power), std::slice::from_ref(personal));
        }
        // A later change of its folders on Mac B ends the row of the deleted folder.
        tick();
        let home = b.create_folder(None, "Home").unwrap().uuid;
        b.add_item_to_folder(b_power, &home).unwrap();
        b.remove_item_from_folder(b_power, personal).unwrap();
        assert_eq!(
            b.item_folders(b_power).unwrap(),
            std::slice::from_ref(&home)
        );
        exchange(&dir, &mut a, &mut b);
        assert_eq!(a.item_folders(power).unwrap(), std::slice::from_ref(&home));
        // A chain of deleted folders: "Old" in "Personal" in "Archive". Mac A deletes
        // "Old", then "Personal", while Mac B adds "Power" to "Old" and makes "New" in
        // "Personal". Both end in "Archive", the nearest live folder.
        tick();
        let archive = a.create_folder(None, "Archive").unwrap().uuid;
        a.move_folder(personal, Some(&archive)).unwrap();
        let old = a.create_folder(Some(personal), "Old").unwrap().uuid;
        exchange(&dir, &mut a, &mut b);
        tick();
        a.delete_folder(&old).unwrap();
        a.delete_folder(personal).unwrap();
        b.add_item_to_folder(b_power, &old).unwrap();
        let new = b.create_folder(Some(personal), "New").unwrap().uuid;
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty());
        assert_eq!(local_hashes(&a), local_hashes(&b));
        let in_archive = sorted(vec![home.clone(), archive.clone()]);
        for (vault, mail, power) in [(&a, mail, power), (&b, b_mail, b_power)] {
            assert_eq!(
                vault.item_folders(mail).unwrap(),
                std::slice::from_ref(&archive)
            );
            assert_eq!(sorted(vault.item_folders(power).unwrap()), in_archive);
            let parent = vault
                .folders()
                .unwrap()
                .into_iter()
                .find(|folder| folder.uuid == new)
                .map(|folder| folder.parent);
            assert_eq!(parent, Some(Some(archive.clone())));
        }
    }

    /// A deleted folder stays deleted: Mac A deletes "Bills" (in "Personal") while Mac B
    /// deletes "Personal", which moves "Bills" to the top level there with a later row.
    #[test]
    fn a_folder_deleted_on_one_device_stays_deleted_when_the_other_moves_it() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Personal"]);
        let personal = &folders[0];
        let bills = a.create_folder(Some(personal), "Bills").unwrap().uuid;
        a.add_item_to_folder(mail, &bills).unwrap();
        exchange(&dir, &mut a, &mut b);
        tick();
        a.delete_folder(&bills).unwrap();
        tick();
        b.delete_folder(personal).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty());
        assert_eq!(local_hashes(&a), local_hashes(&b));
        for (vault, id) in [(&a, mail), (&b, b_mail)] {
            assert!(
                vault.folders().unwrap().is_empty(),
                "both folders stay deleted"
            );
            assert!(vault.item_folders(id).unwrap().is_empty());
        }
    }

    /// "Power" is in "Personal" only through the row of "Bills", which Mac A deleted
    /// while Mac B added "Power" to it. Mac A then adds "Power" to "Home", and after it
    /// Mac B takes it out of "Personal": the removal holds, as with a row of "Personal".
    #[test]
    fn a_removal_through_a_deleted_folder_holds_against_an_earlier_add() {
        let (dir, mut a, mut b, _mail, _b_mail, folders) = two_macs(&["Personal", "Home"]);
        let (personal, home) = (&folders[0], &folders[1]);
        let bills = a.create_folder(Some(personal), "Bills").unwrap().uuid;
        let power = a.add(draft("Power", "SYNTH-power")).unwrap().id;
        exchange(&dir, &mut a, &mut b);
        let b_power = b
            .search("")
            .unwrap()
            .into_iter()
            .find(|item| item.title == "Power")
            .unwrap()
            .id;
        tick();
        a.delete_folder(&bills).unwrap();
        b.add_item_to_folder(b_power, &bills).unwrap();
        exchange(&dir, &mut a, &mut b);
        assert_eq!(
            b.item_folders(b_power).unwrap(),
            std::slice::from_ref(personal)
        );
        tick();
        a.add_item_to_folder(power, home).unwrap();
        tick();
        b.remove_item_from_folder(b_power, personal).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty());
        assert_eq!(local_hashes(&a), local_hashes(&b));
        assert_eq!(a.item_folders(power).unwrap(), std::slice::from_ref(home));
        assert_eq!(b.item_folders(b_power).unwrap(), std::slice::from_ref(home));
    }

    fn sorted_ids(mut ids: Vec<u64>) -> Vec<u64> {
        ids.sort_unstable();
        ids
    }

    #[test]
    fn the_first_folder_agrees_across_devices() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work", "Home"]);
        let (work, home) = (&folders[0], &folders[1]);
        // Mac A adds "Work" first; Mac B adds "Home", then "Work".
        a.add_item_to_folder(mail, work).unwrap();
        tick();
        b.add_item_to_folder(b_mail, home).unwrap();
        tick();
        b.add_item_to_folder(b_mail, work).unwrap();
        assert_eq!(b.item_folder(b_mail).unwrap(), Some(home.clone()));
        exchange(&dir, &mut a, &mut b);
        // The later version of the row of "Work" (Mac B's) wins with its `added_at`, so
        // "Home" is first on both.
        assert_eq!(a.item_folders(mail).unwrap(), [home.clone(), work.clone()]);
        assert_eq!(
            b.item_folders(b_mail).unwrap(),
            [home.clone(), work.clone()]
        );
        let mut catalogs = [&a, &b]
            .map(|vault| vault.catalog().unwrap().remove(0))
            .into_iter();
        let (on_a, on_b) = (catalogs.next().unwrap(), catalogs.next().unwrap());
        assert_eq!(on_a.folder, ["Home"]);
        assert_eq!(
            (on_a.folder, on_a.more_folders),
            (on_b.folder, on_b.more_folders)
        );
    }

    /// Write the link row `l1` on `vault`: live with a key, or revoked without one.
    fn link(vault: &Vault, at: i64, revoked: bool, name: &str) {
        let (key, deleted) = if revoked {
            (Vec::new(), Some(2))
        } else {
            (vec![9u8; 32], None)
        };
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "INSERT INTO public_link
                     (uuid, link_id, root_kind, root_uuid, name, key, origin, account_id,
                      expires_at, one_time, access, addresses, created_at, updated_at,
                      updated_by, deleted_at)
                 VALUES ('l1', 'd4e59a0011f71c40fb1dfdb1a8446660', 'item', 'root', ?1, ?2,
                         'https://connect.example.test', 'acc_synthetic01', 3600, 0, 'anyone',
                         '', 1, ?3, 'dev', ?4)
                 ON CONFLICT(uuid) DO UPDATE SET name = excluded.name, key = excluded.key,
                     updated_at = excluded.updated_at, deleted_at = excluded.deleted_at",
                rusqlite::params![name, key, at, deleted],
            )
            .unwrap();
    }

    fn link_state(vault: &Vault) -> (String, Option<i64>, i64) {
        vault
            .conn_ref()
            .unwrap()
            .query_row(
                "SELECT name, deleted_at, length(key) FROM public_link WHERE uuid = 'l1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }

    #[test]
    fn a_revoked_link_stays_revoked_whichever_device_revoked_it() {
        for a_revokes in [true, false] {
            let (dir, mut a, mut b, _, _, _) = two_macs(&[]);
            link(&a, 1000, false, "Shared");
            let report = exchange(&dir, &mut a, &mut b);
            assert_eq!(report.folders, 0);
            assert_eq!(link_state(&b), ("Shared".to_owned(), None, 32));
            // One device revokes it; the other renames it later.
            let (revoker, editor) = if a_revokes { (&a, &b) } else { (&b, &a) };
            link(revoker, 2000, true, "Shared");
            link(editor, 3000, false, "Renamed");
            exchange(&dir, &mut a, &mut b);
            for vault in [&a, &b] {
                assert_eq!(
                    link_state(vault),
                    ("Shared".to_owned(), Some(2), 0),
                    "a_revokes {a_revokes}"
                );
            }
        }
    }

    #[test]
    fn a_folder_change_and_an_edit_on_another_device_make_no_conflict_copy() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work"]);
        // Mac B edits the title; a moment later Mac A only adds the credential to "Work".
        edit(&mut b, b_mail, "Mail renamed on B", "SYNTH-mail");
        tick();
        a.add_item_to_folder(mail, &folders[0]).unwrap();
        let report = exchange(&dir, &mut a, &mut b);
        assert!(report.conflicts.is_empty(), "a folder change is no edit");
        assert!(a.conflict_copies().unwrap().is_empty());
        for (vault, id) in [(&a, mail), (&b, b_mail)] {
            assert_eq!(
                vault.details(id).unwrap().summary.title,
                "Mail renamed on B"
            );
            assert_eq!(
                vault.item_folders(id).unwrap(),
                std::slice::from_ref(&folders[0])
            );
        }
    }

    #[test]
    fn the_first_folder_stays_after_a_sync_with_no_change_elsewhere() {
        let (dir, mut a, mut b, mail, b_mail, folders) = two_macs(&["Work", "Home"]);
        let (work, home) = (&folders[0], &folders[1]);
        a.add_item_to_folder(mail, work).unwrap();
        tick();
        a.remove_item_from_folder(mail, work).unwrap();
        exchange(&dir, &mut a, &mut b);
        tick();
        a.add_item_to_folder(mail, home).unwrap();
        tick();
        a.add_item_to_folder(mail, work).unwrap();
        let before = a.item_folders(mail).unwrap();
        assert_eq!(before, [home.clone(), work.clone()]);
        exchange(&dir, &mut a, &mut b);
        assert_eq!(a.item_folders(mail).unwrap(), before);
        assert_eq!(b.item_folders(b_mail).unwrap(), before);
    }

    /// Write a link row of `link_id` with `uuid` on `vault`, live or revoked.
    fn put_link(vault: &Vault, uuid: &str, link_id: &str, revoked: bool) {
        let (key, deleted) = if revoked {
            (Vec::new(), Some(2))
        } else {
            (vec![9u8; 32], None)
        };
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "INSERT INTO public_link
                     (uuid, link_id, root_kind, root_uuid, name, key, origin, account_id,
                      expires_at, one_time, access, addresses, created_at, updated_at,
                      updated_by, deleted_at)
                 VALUES (?1, ?2, 'item', 'root', 'n', ?3, 'https://connect.example.test',
                         'acc_synthetic01', 3600, 0, 'anyone', '', 1, 5, 'dev', ?4)",
                rusqlite::params![uuid, link_id, key, deleted],
            )
            .unwrap();
    }

    /// The link rows of `vault`: (uuid, link_id, revoked).
    fn links(vault: &Vault) -> Vec<(String, String, bool)> {
        vault
            .conn_ref()
            .unwrap()
            .prepare("SELECT uuid, link_id, deleted_at IS NOT NULL FROM public_link ORDER BY uuid")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    const SHARED_LINK_ID: &str = "d4e59a0011f71c40fb1dfdb1a8446660";

    #[test]
    fn one_link_id_under_two_uuids_merges_and_keeps_one_row() {
        // Live and live: the smallest UUID wins. A revoke on the larger UUID wins over a
        // live row on the smaller one.
        for (revoke_l2, winner) in [(false, "l1"), (true, "l2")] {
            let (dir, mut a, mut b, _, b_mail, _) = two_macs(&[]);
            put_link(&a, "l1", SHARED_LINK_ID, false);
            put_link(&b, "l2", SHARED_LINK_ID, revoke_l2);
            // An unrelated change on Mac B that Mac A must still get.
            edit(&mut b, b_mail, "Mail on B", "SYNTH-mail");
            let report = exchange(&dir, &mut a, &mut b);
            assert_eq!(report.link_collisions, [SHARED_LINK_ID]);
            assert!(report.refused_links.is_empty());
            assert_eq!(
                a.search("").unwrap()[0].title,
                "Mail on B",
                "the rest arrived"
            );
            for vault in [&a, &b] {
                assert_eq!(
                    links(vault),
                    [(winner.to_owned(), SHARED_LINK_ID.to_owned(), revoke_l2)],
                    "revoke_l2 {revoke_l2}"
                );
            }
        }
    }

    #[test]
    fn three_devices_with_one_link_id_end_with_the_revoked_row() {
        let (dir, mut a, mut b, _, _, _) = two_macs(&[]);
        let seed = dir.path().join("seed-c.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let (mut c, _) = Vault::adopt_sync_copy(&seed, &dir.path().join("c.db"), PASS).unwrap();
        c.unlock(PASS).unwrap();
        put_link(&a, "l1", SHARED_LINK_ID, false);
        put_link(&b, "l2", SHARED_LINK_ID, false);
        put_link(&c, "l3", SHARED_LINK_ID, true);
        // A and B first (l1 wins there), then each with C, in two orders.
        exchange(&dir, &mut a, &mut b);
        assert_eq!(links(&b)[0].0, "l1");
        exchange(&dir, &mut b, &mut c);
        exchange(&dir, &mut c, &mut a);
        exchange(&dir, &mut a, &mut b);
        let expected = [("l3".to_owned(), SHARED_LINK_ID.to_owned(), true)];
        for vault in [&a, &b, &c] {
            assert_eq!(links(vault), expected);
        }
    }

    #[test]
    fn a_link_row_that_fails_a_check_here_is_refused_and_stops_nothing() {
        let (dir, mut a, mut b, _, b_mail, _) = two_macs(&[]);
        edit(&mut b, b_mail, "Mail on B", "SYNTH-mail");
        let copy = dir.path().join("loose.db");
        b.write_sync_copy(&copy, "Mac B").unwrap();
        // A copy whose table has no checks (a writer that is not this build), with a row
        // of an origin that this build never stores.
        let conn = Connection::open_with_flags(&copy, super::super::OPEN_EXISTING).unwrap();
        super::super::apply_key(&conn, PASS).unwrap();
        conn.execute_batch(
            "ALTER TABLE public_link RENAME TO public_link_strict;
             CREATE TABLE public_link (uuid TEXT PRIMARY KEY, link_id TEXT, root_kind TEXT,
                 root_uuid TEXT, name TEXT, key BLOB, origin TEXT, account_id TEXT,
                 expires_at INTEGER, one_time INTEGER, access TEXT, addresses TEXT,
                 created_at INTEGER, updated_at INTEGER, updated_by TEXT, deleted_at INTEGER);
             DROP TABLE public_link_strict;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO public_link VALUES ('bad', ?1, 'item', 'root', 'n', ?2,
                 'http://evil.example', 'acc_synthetic01', 3600, 0, 'anyone', '', 1, 5, 'dev',
                 NULL)",
            rusqlite::params![SHARED_LINK_ID, vec![9u8; 32]],
        )
        .unwrap();
        let digest = content_digest(&conn, "main").unwrap();
        conn.execute(
            "UPDATE sync_meta SET content_digest = ?1 WHERE id = 1",
            [digest.as_slice()],
        )
        .unwrap();
        super::super::close_conn(conn).unwrap();
        let report = a.merge_from(&copy, &SyncScope::vault()).unwrap();
        assert_eq!(report.refused_links, ["bad"]);
        assert!(links(&a).is_empty());
        assert_eq!(
            a.search("").unwrap()[0].title,
            "Mail on B",
            "the rest arrived"
        );
    }

    // Random changes on three devices, and a device of schema 34 that only pushes, then a
    // full exchange in two orders: every device ends with the same content (the fuzz of
    // the review of PR #166, kept as a regression test).

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
        }
    }

    type RowDump = Vec<(String, String, i64, i64, String, Option<i64>)>;

    fn id_by_uuid(v: &Vault, uuid: &str) -> Option<u64> {
        v.conn_ref()
            .unwrap()
            .query_row("SELECT id FROM item WHERE uuid = ?1", [uuid], |r| {
                r.get::<_, i64>(0)
            })
            .optional()
            .unwrap()
            .map(|id| u64::try_from(id).unwrap())
    }

    fn rows_dump(v: &Vault) -> RowDump {
        v.conn_ref()
            .unwrap()
            .prepare(
                "SELECT i.uuid, f.folder_uuid, f.added_at, f.updated_at, f.updated_by,
                     f.removed_at
                 FROM item_folder f JOIN item i ON i.id = f.item_id ORDER BY 1, 2",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn merge_copy(dir: &Path, into: &mut Vault, from: &mut Vault, from_old: bool, n: &mut u32) {
        *n += 1;
        let copy = dir.join(format!("c{n}.db"));
        from.write_sync_copy(&copy, "peer").unwrap();
        if from_old {
            make_schema34_copy(&copy);
        }
        into.merge_from(&copy, &SyncScope::vault())
            .unwrap_or_else(|e| panic!("merge failed: {e:?}"));
        let _ = std::fs::remove_file(&copy);
    }

    fn pair_mut(vs: &mut [Vault], i: usize, j: usize) -> (&mut Vault, &mut Vault) {
        assert_ne!(i, j);
        if i < j {
            let (l, r) = vs.split_at_mut(j);
            (&mut l[i], &mut r[0])
        } else {
            let (l, r) = vs.split_at_mut(i);
            (&mut r[0], &mut l[j])
        }
    }

    /// The world of the fuzz: random changes and syncs, then a full exchange (and, with
    /// `reverse_final`, the same from a snapshot in another order). Returns the digest and
    /// the folder rows of each device.
    fn fuzz_world(
        seed: u64,
        steps: usize,
        edits: bool,
        with_old: bool,
        reverse_final: bool,
    ) -> (Vec<[u8; 32]>, Vec<RowDump>) {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("d0.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let mut item_uuids = Vec::new();
        for n in 0..3 {
            let id = a.add(draft(&format!("I{n}"), "SYNTH-x")).unwrap().id;
            let uuid: String = a
                .conn_ref()
                .unwrap()
                .query_row(
                    "SELECT uuid FROM item WHERE id = ?1",
                    [to_sql_id(id).unwrap()],
                    |r| r.get(0),
                )
                .unwrap();
            item_uuids.push(uuid);
        }
        let work = a.create_folder(None, "Work").unwrap().uuid;
        let home = a.create_folder(None, "Home").unwrap().uuid;
        let bills = a.create_folder(None, "Bills").unwrap().uuid;
        let sub = a.create_folder(Some(&work), "Sub").unwrap().uuid;
        let folders = [work.clone(), home, bills, sub];
        let first = id_by_uuid(&a, &item_uuids[0]).unwrap();
        a.set_item_folder(first, Some(&work)).unwrap();
        let seed_path = dir.path().join("seed.db");
        a.write_sync_copy(&seed_path, "D0").unwrap();
        let mut vs = vec![a];
        let total = if with_old { 4 } else { 3 };
        for d in 1..total {
            let (mut v, _) =
                Vault::adopt_sync_copy(&seed_path, &dir.path().join(format!("d{d}.db")), PASS)
                    .unwrap();
            v.unlock(PASS).unwrap();
            vs.push(v);
        }
        let old = with_old.then_some(3usize);
        let mut n = 0u32;
        for _ in 0..steps {
            let d = rng.below(total);
            let is_old = old == Some(d);
            let item_uuid = item_uuids[rng.below(item_uuids.len())].clone();
            let f = folders[rng.below(folders.len())].clone();
            let g = folders[rng.below(folders.len())].clone();
            let r = rng.below(100);
            if rng.below(3) == 0 {
                tick();
            }
            let Some(id) = id_by_uuid(&vs[d], &item_uuid) else {
                continue;
            };
            if is_old {
                // A device of schema 34: one folder per credential; it pushes, never pulls.
                if r < 50 {
                    let folder = (rng.below(4) != 0).then_some(f.as_str());
                    let _ = vs[d].set_item_folder(id, folder);
                } else if r < 70 && edits {
                    let rev = vs[d].details(id).unwrap().summary.revision;
                    let title = format!("old-{}", rng.below(1000));
                    let _ = vs[d].update(id, rev, draft(&title, "SYNTH-x"));
                } else {
                    let e = rng.below(3);
                    let (into, from) = pair_mut(&mut vs, e, d);
                    merge_copy(dir.path(), into, from, true, &mut n);
                }
                continue;
            }
            match r {
                0..=17 => {
                    let _ = vs[d].add_item_to_folder(id, &f);
                }
                18..=31 => {
                    let _ = vs[d].remove_item_from_folder(id, &f);
                }
                32..=39 => {
                    let folder = (rng.below(3) != 0).then_some(f.as_str());
                    let _ = vs[d].set_item_folder(id, folder);
                }
                40..=49 => {
                    let to = (rng.below(3) != 0).then_some(g.as_str());
                    let _ = vs[d].move_item(id, Some(f.as_str()), to);
                }
                50..=54 if edits => {
                    let rev = vs[d].details(id).unwrap().summary.revision;
                    let title = format!("t-{}", rng.below(1000));
                    let _ = vs[d].update(id, rev, draft(&title, "SYNTH-x"));
                }
                55..=56 => {
                    let _ = vs[d].delete_folder(&f);
                }
                57..=58 => {
                    let rev = vs[d].details(id).unwrap().summary.revision;
                    let _ = vs[d].delete(id, rev);
                }
                59..=62 => {
                    if let Ok(moves) = vs[d].move_items_to_folder(&[id], Some(g.as_str()))
                        && rng.below(2) == 0
                    {
                        let _ = vs[d].undo_item_folder_moves(&moves);
                    }
                }
                _ => {
                    let mut e = rng.below(total);
                    if e == d {
                        e = (e + 1) % total;
                    }
                    let e_old = old == Some(e);
                    let (into, from) = pair_mut(&mut vs, d, e);
                    merge_copy(dir.path(), into, from, e_old, &mut n);
                }
            }
        }
        // The old device updates: its file goes back to 34 and migrates.
        if let Some(o) = old {
            let mut v = vs.remove(o);
            v.lock().unwrap();
            let path = dir.path().join(format!("d{o}.db"));
            drop(v);
            let conn = Connection::open_with_flags(&path, super::super::OPEN_EXISTING).unwrap();
            super::super::apply_key(&conn, PASS).unwrap();
            conn.execute_batch(&schema36::downgrade_sql()).unwrap();
            conn.execute_batch(&schema35::downgrade_sql()).unwrap();
            super::super::close_conn(conn).unwrap();
            let mut v = Vault::open(&path).unwrap();
            v.unlock(PASS).unwrap();
            vs.insert(o, v);
        }
        let mut pairs: Vec<(usize, usize)> = Vec::new();
        for i in 0..total {
            for j in 0..total {
                if i != j {
                    pairs.push((i, j));
                }
            }
        }
        let mut snap: Vec<Vault> = Vec::new();
        if reverse_final {
            for (i, v) in vs.iter_mut().enumerate() {
                v.lock().unwrap();
                let to = dir.path().join(format!("s{i}.db"));
                std::fs::copy(dir.path().join(format!("d{i}.db")), &to).unwrap();
                v.unlock(PASS).unwrap();
                let mut c = Vault::open(&to).unwrap();
                c.unlock(PASS).unwrap();
                snap.push(c);
            }
        }
        for _ in 0..3 {
            for &(i, j) in &pairs {
                let (into, from) = pair_mut(&mut vs, i, j);
                merge_copy(dir.path(), into, from, false, &mut n);
            }
        }
        let mut digests: Vec<[u8; 32]> = vs
            .iter()
            .map(|v| v.sync_content(&SyncScope::vault()).unwrap())
            .collect();
        let mut dumps: Vec<RowDump> = vs.iter().map(rows_dump).collect();
        if reverse_final {
            let mut order: Vec<(usize, usize)> = Vec::new();
            for i in (1..total).rev() {
                order.push((i - 1, i));
            }
            for i in 1..total {
                order.push((i, i - 1));
            }
            let mut rev = pairs.clone();
            rev.reverse();
            order.extend(rev.iter().copied().chain(rev.iter().copied()));
            for &(i, j) in &order {
                let (into, from) = pair_mut(&mut snap, i, j);
                merge_copy(dir.path(), into, from, false, &mut n);
            }
            digests.extend(
                snap.iter()
                    .map(|v| v.sync_content(&SyncScope::vault()).unwrap()),
            );
            dumps.extend(snap.iter().map(rows_dump));
        }
        (digests, dumps)
    }

    #[test]
    fn random_folder_changes_converge_in_any_order() {
        for seed in 200..=203u64 {
            let (d, dumps) = fuzz_world(seed, 50, false, false, true);
            assert!(d.iter().all(|x| *x == d[0]), "seed {seed}: {dumps:#?}");
        }
    }

    #[test]
    fn random_folder_changes_with_a_device_of_schema_34_converge_in_any_order() {
        for seed in 300..=302u64 {
            let (d, dumps) = fuzz_world(seed, 50, false, true, true);
            assert!(d.iter().all(|x| *x == d[0]), "seed {seed}: {dumps:#?}");
        }
    }

    #[test]
    fn random_folder_changes_converge() {
        for seed in 1..=2u64 {
            let (d, dumps) = fuzz_world(seed, 60, false, false, false);
            assert!(d.iter().all(|x| *x == d[0]), "seed {seed}: {dumps:#?}");
        }
    }

    #[test]
    fn random_folder_changes_and_edits_with_a_device_of_schema_34_converge() {
        for seed in 100..=104u64 {
            let (d, dumps) = fuzz_world(seed, 60, true, true, false);
            assert!(d.iter().all(|x| *x == d[0]), "seed {seed}: {dumps:#?}");
        }
    }

    #[test]
    fn every_table_is_synced_or_local() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("t.db"), "synthetic-table-pass").unwrap();
        vault.unlock("synthetic-table-pass").unwrap();
        let conn = vault.conn_ref().unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        let names: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for name in names {
            assert!(
                SYNCED_TABLES.contains(&name.as_str()) || LOCAL_TABLES.contains(&name.as_str()),
                "table {name} must be in SYNCED_TABLES or LOCAL_TABLES"
            );
        }
    }
}

/// Copies of an installed app before folders (schema 17). The copies are real sync
/// copies of the same vault, made old the way that app wrote them: without the tables
/// and the column of schema 18.
#[cfg(test)]
mod schema17_tests {
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use super::super::{
        DeclarationSource, DeclarationSources, Field, ItemDraft, OPEN_EXISTING, OPEN_READONLY,
        SecretValue, apply_key, close_conn,
    };
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::sync::{FolderSync, SyncConfig};

    const PASS: &str = "synthetic-schema17-pass";
    const OTHER: &str = "synthetic-schema17-other";

    /// What a copy of schema 18 has and a copy of schema 17 has not (after
    /// [`schema19::DOWNGRADE_TO_18_SQL`]).
    const DOWNGRADE_SQL: &str = "
        DROP TABLE folder; DROP TABLE item_folder; DROP TABLE item_policy;
        DROP TABLE declaration_source; DROP TABLE shared_vault; DROP TABLE item_share;
        DROP TABLE vault_secret; DROP TABLE agent_exception; DROP TABLE owner_answer;
        DROP TABLE item_use; DROP TABLE item_origin; DROP TABLE credential_request;
        DROP TABLE correction; DROP TABLE owner_interaction;
        ALTER TABLE agent DROP COLUMN note;
        UPDATE vault_meta SET schema_version = 17 WHERE id = 1;
        PRAGMA user_version = 17;";

    fn field(name: &str, value: &str, secret: bool) -> Field {
        Field {
            name: name.to_owned(),
            value: SecretValue::new(value.to_owned()),
            secret,
        }
    }

    fn login(password: &str) -> ItemDraft {
        ItemDraft {
            title: "Mail".to_owned(),
            kind: CredentialKind::Login,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![
                field("username", "synthetic-user", false),
                field("password", password, true),
            ],
        }
    }

    fn api_key(title: &str, token: &str) -> ItemDraft {
        ItemDraft {
            title: title.to_owned(),
            kind: CredentialKind::ApiKey,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![field("token", token, true)],
        }
    }

    fn sha(path: &Path) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(digest::digest(&digest::SHA256, &fs::read(path).unwrap()).as_ref());
        out
    }

    /// Run `sql` on the closed file at `path` with the test key. `digest` stores a new
    /// content digest, as a push does.
    fn raw(path: &Path, sql: &str, digest: bool) {
        let conn = Connection::open_with_flags(path, OPEN_EXISTING).unwrap();
        apply_key(&conn, PASS).unwrap();
        conn.execute_batch(sql).unwrap();
        if digest {
            let stored = content_digest(&conn, "main").unwrap();
            conn.execute(
                "UPDATE sync_meta SET content_digest = ?1 WHERE id = 1",
                [stored.as_slice()],
            )
            .unwrap();
        }
        close_conn(conn).unwrap();
    }

    /// The version in the header and in `vault_meta`.
    fn versions(path: &Path) -> (i64, i64) {
        let conn = Connection::open_with_flags(path, OPEN_READONLY).unwrap();
        apply_key(&conn, PASS).unwrap();
        let header = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        let meta = conn
            .query_row("SELECT schema_version FROM vault_meta", [], |row| {
                row.get(0)
            })
            .unwrap();
        close_conn(conn).unwrap();
        (header, meta)
    }

    /// Make the closed sync copy at `path` a copy of schema 17 with the digest of a push.
    fn make_schema17(path: &Path) {
        raw(path, &super::super::schema20::downgrade_sql(), false);
        raw(path, schema19::DOWNGRADE_TO_18_SQL, false);
        raw(path, DOWNGRADE_SQL, true);
    }

    fn adopt(seed: &Path, path: &Path) -> Vault {
        let (mut vault, _) = Vault::adopt_sync_copy(seed, path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    }

    fn id_of(vault: &Vault, title: &str) -> u64 {
        let found = vault.search("").unwrap();
        assert_eq!(found.iter().filter(|item| item.title == title).count(), 1);
        found.iter().find(|item| item.title == title).unwrap().id
    }

    fn edit(vault: &mut Vault, id: u64, draft: ItemDraft) {
        let revision = vault.details(id).unwrap().summary.revision;
        vault.update(id, revision, draft).unwrap();
    }

    /// Mac A and Mac B have schema 18; an old Mac still pushes schema 17 copies.
    struct World {
        dir: tempfile::TempDir,
        a: Vault,
        b: Vault,
        old: Vault,
    }

    fn world() -> World {
        let dir = tempfile::TempDir::new().unwrap();
        let mut a = Vault::create(&dir.path().join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        a.add(login("SYNTH-password")).unwrap();
        a.add(api_key("Stripe", "SYNTH-stripe")).unwrap();
        let seed = dir.path().join("seed.db");
        a.write_sync_copy(&seed, "Mac A").unwrap();
        let b = adopt(&seed, &dir.path().join("b.db"));
        let old = adopt(&seed, &dir.path().join("old.db"));
        World { dir, a, b, old }
    }

    /// A push of the old Mac: a schema 17 copy.
    fn old_push(world: &mut World, name: &str) -> std::path::PathBuf {
        let path = world.dir.path().join(name);
        world.old.write_sync_copy(&path, "Old Mac").unwrap();
        make_schema17(&path);
        assert_eq!(versions(&path), (17, 17));
        path
    }

    fn signal_sources() -> DeclarationSources {
        DeclarationSources {
            environment: DeclarationSource::Signal,
            ..DeclarationSources::default()
        }
    }

    #[test]
    fn a_schema17_copy_merges_and_keeps_the_folder_and_policy_of_this_vault() {
        let mut w = world();
        let scope = SyncScope::vault();
        // The same content: nothing to take, but the copy is old.
        let same = old_push(&mut w, "same.db");
        let before = sha(&same);
        let content = w.a.sync_content(&scope).unwrap();
        let report = w.a.merge_from(&same, &scope).unwrap();
        assert!(!report.changed_local());
        assert!(report.remote_outdated());
        assert_eq!(report.remote_schema, 17);
        assert_eq!(w.a.sync_content(&scope).unwrap(), content);
        assert_eq!(sha(&same), before);
        assert_eq!(versions(&same), (17, 17));

        // Mac A puts the login in a folder with "Always ask"; then the old Mac changes the
        // password and adds a credential. The old Mac never saw the folder: a conflict,
        // and the later change of the old Mac wins.
        let work = w.a.create_folder(None, "Work").unwrap();
        let mail = id_of(&w.a, "Mail");
        w.a.set_item_folder(mail, Some(&work.uuid)).unwrap();
        w.a.set_always_ask(mail, true).unwrap();
        w.a.set_declaration_sources(mail, &signal_sources())
            .unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let old_mail = id_of(&w.old, "Mail");
        edit(&mut w.old, old_mail, login("SYNTH-password-old-mac"));
        w.old.add(api_key("Gamma", "SYNTH-gamma")).unwrap();
        let changed = old_push(&mut w, "changed.db");
        let before = sha(&changed);
        let report = w.a.merge_from(&changed, &scope).unwrap();
        assert_eq!((report.inserted, report.updated, report.deleted), (1, 1, 0));
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.folders, 0, "a schema 17 copy has no folder rows");
        assert!(report.remote_outdated());
        assert_eq!(sha(&changed), before);
        let mail = id_of(&w.a, "Mail");
        assert_eq!(
            w.a.reveal(mail, "password").unwrap().expose(),
            "SYNTH-password-old-mac"
        );
        assert_eq!(w.a.item_folder(mail).unwrap(), Some(work.uuid.clone()));
        assert!(w.a.always_ask(mail).unwrap(), "an old copy never drops it");
        assert_eq!(w.a.declaration_sources(mail).unwrap(), signal_sources());
        let gamma = id_of(&w.a, "Gamma");
        assert_eq!(w.a.item_folder(gamma).unwrap(), None);
        assert!(!w.a.always_ask(gamma).unwrap());
        let (&copy, _) = w.a.conflict_copies().unwrap().first_key_value().unwrap();
        assert!(w.a.is_archived(copy).unwrap());
        assert_eq!(w.a.item_folder(copy).unwrap(), Some(work.uuid.clone()));
        // A second merge of the same copy changes nothing.
        let again = w.a.merge_from(&changed, &scope).unwrap();
        assert!(!again.changed_local());

        // Mac A writes the current schema; the other updated Mac takes all of it.
        let push = w.dir.path().join("a-push.db");
        w.a.write_sync_copy(&push, "Mac A").unwrap();
        assert_eq!(versions(&push), (SCHEMA_VERSION, SCHEMA_VERSION));
        let report = w.b.merge_from(&push, &scope).unwrap();
        // The folder row, and the memberships of the credential and of its conflict copy.
        assert_eq!(report.folders, 3);
        assert!(report.changed_local());
        assert!(!report.remote_outdated());
        let mail = id_of(&w.b, "Mail");
        assert_eq!(w.b.item_folder(mail).unwrap(), Some(work.uuid.clone()));
        assert!(w.b.always_ask(mail).unwrap());
        assert_eq!(w.b.folder_path(Some(&work.uuid)).unwrap(), ["Work"]);
        assert_eq!(
            w.a.sync_content(&scope).unwrap(),
            w.b.sync_content(&scope).unwrap()
        );
    }

    /// "Always ask" is a safety flag: after concurrent edits of one credential it stays on
    /// when either side has it on, whichever side wins the conflict.
    #[test]
    fn a_concurrent_edit_never_drops_always_ask() {
        let mut w = world();
        let scope = SyncScope::vault();
        let dir = w.dir.path().to_path_buf();
        let push = |vault: &mut Vault, name: &str, device: &str| {
            let path = dir.join(name);
            vault.write_sync_copy(&path, device).unwrap();
            path
        };

        // The other side wins: Mac A turns "Always ask" on for the login, then Mac B
        // changes the password later without it.
        let mail_a = id_of(&w.a, "Mail");
        w.a.set_always_ask(mail_a, true).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let mail_b = id_of(&w.b, "Mail");
        edit(&mut w.b, mail_b, login("SYNTH-password-mac-b"));
        let from_b = push(&mut w.b, "b-1.db", "Mac B");
        let report = w.a.merge_from(&from_b, &scope).unwrap();
        assert_eq!(report.conflicts.len(), 1);
        let mail_a = id_of(&w.a, "Mail");
        assert_eq!(
            w.a.reveal(mail_a, "password").unwrap().expose(),
            "SYNTH-password-mac-b",
            "the later edit wins"
        );
        assert!(w.a.always_ask(mail_a).unwrap(), "the winner without it");

        // This side wins: Mac B turns "Always ask" on for the API key, then Mac A changes
        // the token later without it.
        let stripe_b = id_of(&w.b, "Stripe");
        w.b.set_always_ask(stripe_b, true).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let stripe_a = id_of(&w.a, "Stripe");
        edit(&mut w.a, stripe_a, api_key("Stripe", "SYNTH-stripe-mac-a"));
        let from_b = push(&mut w.b, "b-2.db", "Mac B");
        let report = w.a.merge_from(&from_b, &scope).unwrap();
        assert_eq!(report.conflicts.len(), 1);
        let stripe_a = id_of(&w.a, "Stripe");
        assert_eq!(
            w.a.reveal(stripe_a, "token").unwrap().expose(),
            "SYNTH-stripe-mac-a"
        );
        assert!(w.a.always_ask(stripe_a).unwrap(), "the loser had it");

        // Mac B takes the result of Mac A: both Macs agree, both flags on.
        let from_a = push(&mut w.a, "a-1.db", "Mac A");
        w.b.merge_from(&from_a, &scope).unwrap();
        assert!(w.b.always_ask(id_of(&w.b, "Mail")).unwrap());
        assert!(w.b.always_ask(id_of(&w.b, "Stripe")).unwrap());
        assert_eq!(
            w.a.sync_content(&scope).unwrap(),
            w.b.sync_content(&scope).unwrap()
        );
    }

    #[test]
    fn schema17_copies_keep_every_check_and_other_schemas_fail() {
        let mut w = world();
        let scope = SyncScope::vault();
        let content = w.a.sync_content(&scope).unwrap();
        let refuse = |a: &mut Vault, path: &Path, kind: VaultErrorKind| {
            let before = sha(path);
            assert_eq!(a.merge_from(path, &scope).unwrap_err().kind(), kind);
            assert_eq!(a.check_sync_copy(path, &scope).unwrap_err().kind(), kind);
            assert_eq!(sha(path), before);
        };

        // A changed row without the digest of a push.
        let mixed = old_push(&mut w, "mixed.db");
        raw(
            &mixed,
            "UPDATE item SET title = 'Changed' WHERE title = 'Mail';",
            false,
        );
        refuse(&mut w.a, &mixed, VaultErrorKind::Damaged);

        // A copy of schema 19 with the header of schema 18, and in `vault_meta` too: it
        // has no `relay_device` table.
        let header19 = w.dir.path().join("header19.db");
        w.old.write_sync_copy(&header19, "Old Mac").unwrap();
        raw(&header19, "PRAGMA user_version = 18;", false);
        refuse(&mut w.a, &header19, VaultErrorKind::UnsupportedSchema);
        raw(
            &header19,
            "UPDATE vault_meta SET schema_version = 18;",
            true,
        );
        refuse(&mut w.a, &header19, VaultErrorKind::UnsupportedSchema);

        // A copy of schema 18 with the header of schema 17.
        let header = w.dir.path().join("header.db");
        w.old.write_sync_copy(&header, "Old Mac").unwrap();
        raw(&header, &super::super::schema20::downgrade_sql(), false);
        raw(&header, schema19::DOWNGRADE_TO_18_SQL, true);
        raw(&header, "PRAGMA user_version = 17;", false);
        refuse(&mut w.a, &header, VaultErrorKind::UnsupportedSchema);
        // ... and in `vault_meta` too, without a new digest.
        raw(&header, "UPDATE vault_meta SET schema_version = 17;", false);
        refuse(&mut w.a, &header, VaultErrorKind::Damaged);

        // A later and an older schema, each with a valid digest.
        for version in [SCHEMA_VERSION + 1, OLDEST_UPGRADABLE_SCHEMA - 1] {
            let path = w.dir.path().join(format!("v{version}.db"));
            w.old.write_sync_copy(&path, "Old Mac").unwrap();
            raw(
                &path,
                &format!(
                    "UPDATE vault_meta SET schema_version = {version};
                     PRAGMA user_version = {version};"
                ),
                true,
            );
            refuse(&mut w.a, &path, VaultErrorKind::UnsupportedSchema);
        }

        // Another vault with the same passphrase, and a copy of this vault under another
        // key.
        let other = w.dir.path().join("other.db");
        let mut foreign = Vault::create(&other, PASS).unwrap();
        foreign.unlock(PASS).unwrap();
        foreign.add(api_key("Foreign", "SYNTH-foreign")).unwrap();
        let foreign_copy = w.dir.path().join("foreign.db");
        foreign.write_sync_copy(&foreign_copy, "Foreign").unwrap();
        make_schema17(&foreign_copy);
        // The key of the vault does not open it (another salt). The passphrase does,
        // and the vault ID refuses it.
        refuse(&mut w.a, &foreign_copy, VaultErrorKind::WrongKeyOrCorrupt);
        let before = sha(&foreign_copy);
        assert_eq!(
            w.a.merge_from_with_passphrase(&foreign_copy, &scope, PASS)
                .unwrap_err()
                .kind(),
            VaultErrorKind::OtherVault
        );
        assert_eq!(sha(&foreign_copy), before);
        let rekeyed = old_push(&mut w, "rekeyed.db");
        raw(&rekeyed, &format!("PRAGMA rekey = '{OTHER}';"), false);
        refuse(&mut w.a, &rekeyed, VaultErrorKind::WrongKeyOrCorrupt);

        assert_eq!(w.a.sync_content(&scope).unwrap(), content);
    }

    /// The real folder sync: enable links to a schema 17 file and writes schema 18, also
    /// with the same content; a later old push merges once and is replaced once.
    #[test]
    fn folder_sync_links_a_schema17_file_and_replaces_it_with_the_current_schema() {
        let mut w = world();
        let folder = w.dir.path().join("Dropbox").join("Apassy");
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("Personal.apassy");
        w.old.write_sync_copy(&file, "Old Mac").unwrap();
        make_schema17(&file);
        let data = w.dir.path().join("a-data");
        fs::create_dir_all(&data).unwrap();
        let sync = FolderSync::new(SyncConfig::in_data_dir(&data, w.a.path(), &folder, "vault"));
        let content = w.a.sync_content(&SyncScope::vault()).unwrap();
        let enabled = sync.enable(&mut w.a, "Personal").unwrap();
        assert!(enabled.linked);
        assert!(enabled.outcome.pushed);
        let merge = enabled.outcome.merge.unwrap();
        assert!(!merge.changed_local());
        assert!(merge.remote_outdated());
        assert_eq!(w.a.sync_content(&SyncScope::vault()).unwrap(), content);
        assert_eq!(versions(&file), (SCHEMA_VERSION, SCHEMA_VERSION));
        let again = sync.sync(&mut w.a).unwrap();
        assert!(again.merge.is_none());
        assert!(!again.pushed);

        // The old Mac pushes a change in schema 17 through the folder.
        let stripe = id_of(&w.old, "Stripe");
        edit(&mut w.old, stripe, api_key("Stripe", "SYNTH-stripe-folder"));
        let pushed = old_push(&mut w, "old-folder-push.db");
        fs::rename(&pushed, &file).unwrap();
        let outcome = sync.sync(&mut w.a).unwrap();
        let merge = outcome.merge.unwrap();
        assert_eq!((merge.inserted, merge.updated), (0, 1));
        assert!(merge.conflicts.is_empty());
        assert!(outcome.pushed);
        assert_eq!(versions(&file), (SCHEMA_VERSION, SCHEMA_VERSION));
        let stripe = id_of(&w.a, "Stripe");
        assert_eq!(
            w.a.reveal(stripe, "token").unwrap().expose(),
            "SYNTH-stripe-folder"
        );
        let again = sync.sync(&mut w.a).unwrap();
        assert!(again.merge.is_none());
        assert!(!again.pushed);

        // The other updated Mac reads the file of the current schema.
        let local = w.dir.path().join("b-local.db");
        fs::copy(&file, &local).unwrap();
        let report = w.b.merge_from(&local, &SyncScope::vault()).unwrap();
        assert!(report.conflicts.is_empty());
        assert!(!report.remote_outdated());
        assert_eq!(
            w.a.sync_content(&SyncScope::vault()).unwrap(),
            w.b.sync_content(&SyncScope::vault()).unwrap()
        );
    }
}

/// Frozen released-schema coverage: these files are created from the SQL of 0.3.6,
/// not from current tables with an older version number.
#[cfg(test)]
mod schema16_tests {
    use super::super::{OPEN_EXISTING, apply_key, close_conn};
    use super::*;
    use std::fs;

    const PASS: &str = "synthetic-schema16-passphrase";
    const UUID: &str = "22222222222222222222222222222222";
    const OLD_DEVICE: &str = "33333333333333333333333333333333";

    fn sha(path: &Path) -> Vec<u8> {
        digest::digest(&digest::SHA256, &fs::read(path).unwrap())
            .as_ref()
            .to_vec()
    }

    fn mutate(path: &Path, sql: &str, refresh_digest: bool) {
        let conn = Connection::open_with_flags(path, OPEN_EXISTING).unwrap();
        apply_key(&conn, PASS).unwrap();
        conn.execute_batch(sql).unwrap();
        if refresh_digest {
            let stored = content_digest(&conn, "main").unwrap();
            conn.execute(
                "UPDATE sync_meta SET content_digest = ?1",
                [stored.as_slice()],
            )
            .unwrap();
        }
        close_conn(conn).unwrap();
    }

    fn fixture(path: &Path) {
        let conn = Connection::open(path).unwrap();
        apply_key(&conn, PASS).unwrap();
        conn.execute_batch(include_str!("../../tests/vault_schema16_fixture.sql"))
            .unwrap();
        // Ordinary fields in schema 16 can have any passkey_* name. The first free
        // custom label collides, so the reserved field must become '(2)'.
        let collision = format!("x_{}", super::super::sync::to_hex(b"passkey_key"));
        conn.execute_batch(&format!(
            "UPDATE sync_device SET applying = 1;
             INSERT INTO item (id, title, kind, notes, revision, uuid, updated_at, updated_by, clock)
                 VALUES (1, 'Legacy login', 'login', '', 1, '{UUID}', 1000, '{OLD_DEVICE}', '{OLD_DEVICE}=1');
             INSERT INTO item_field VALUES (1, 0, 'username', 'synthetic-user', 0);
             INSERT INTO item_field VALUES (1, 1, 'password', 'synthetic-password', 1);
             INSERT INTO item_field VALUES (1, 2, 'passkey_key', 'synthetic-ordinary-secret', 1);
             INSERT INTO item_field VALUES (1, 3, '{collision}', 'synthetic-existing-label', 0);
             INSERT INTO env_binding (item_id, env_name, field) VALUES (1, 'LEGACY_SECRET', 'passkey_key');
             DELETE FROM sync_device;
             UPDATE sync_meta SET generation = 1, pushed_by = 'Released Mac', pushed_at = 1;"
        )).unwrap();
        let stored = content_digest(&conn, "main").unwrap();
        conn.execute(
            "UPDATE sync_meta SET content_digest = ?1",
            [stored.as_slice()],
        )
        .unwrap();
        assert_eq!(
            conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            16
        );
        close_conn(conn).unwrap();
    }

    fn adopt(source: &Path, destination: &Path) -> Vault {
        let (mut vault, adopted) = Vault::adopt_sync_copy(source, destination, PASS).unwrap();
        assert_eq!(adopted.schema, 16);
        assert!(adopted.outdated());
        vault.unlock(PASS).unwrap();
        vault
    }

    fn record(vault: &Vault) -> Record {
        load_records(
            vault.conn_ref().unwrap(),
            "main",
            &SyncScope::vault(),
            SCHEMA_VERSION,
        )
        .unwrap()
        .remove(UUID)
        .unwrap()
    }

    #[test]
    fn schema16_snapshot_check_adopt_merge_keeps_binding_and_clocks() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("released.db");
        fixture(&source);
        let before = sha(&source);
        let identity = Vault::inspect_sync_copy(&source, PASS).unwrap();
        let mut local = adopt(&source, &dir.path().join("local.db"));
        assert_eq!(
            local.check_sync_copy(&source, &SyncScope::vault()).unwrap(),
            identity
        );
        let migrated = record(&local);
        assert_eq!(migrated.clock, parse_clock(&format!("{OLD_DEVICE}=1")));
        assert_eq!(
            (migrated.updated_at, migrated.updated_by.as_str()),
            (1000, OLD_DEVICE)
        );
        let renamed = format!("x_{}", super::super::sync::to_hex(b"passkey_key (2)"));
        assert_eq!(migrated.env.as_ref().unwrap().1, renamed);
        assert_eq!(
            local.reveal(1, &renamed).unwrap().expose(),
            "synthetic-ordinary-secret"
        );
        assert!(
            local.passkey_info(1).is_err(),
            "ordinary legacy data must never become a passkey"
        );
        let content = local.sync_content(&SyncScope::vault()).unwrap();
        for _ in 0..2 {
            let report = local.merge_from(&source, &SyncScope::vault()).unwrap();
            assert_eq!(report.remote_schema, 16);
            assert!(report.remote_outdated());
            assert!(!report.changed_local());
            assert!(report.conflicts.is_empty());
            assert_eq!(local.sync_content(&SyncScope::vault()).unwrap(), content);
        }
        assert_eq!(sha(&source), before);
    }

    #[test]
    fn schema16_concurrent_conflict_keeps_current_policy_home_and_both_values() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("released.db");
        fixture(&source);
        let mut local = adopt(&source, &dir.path().join("local.db"));
        let folder = local.create_folder(None, "Current folder").unwrap();
        local.set_item_folder(1, Some(&folder.uuid)).unwrap();
        local.set_always_ask(1, true).unwrap();
        local.conn_ref().unwrap().execute(
            "INSERT INTO item_home (item_id, shared_vault_uuid, home_uuid) VALUES (1, 'synthetic-share', 'synthetic-home')", []
        ).unwrap();
        // The old device edits after its own first push, without seeing local changes.
        mutate(&source, &format!(
            "UPDATE item_field SET value = 'synthetic-new-secret' WHERE name = 'passkey_key';
             UPDATE item SET updated_at = 9000000000000, updated_by = '{OLD_DEVICE}', clock = '{OLD_DEVICE}=2';"
        ), true);
        let before = sha(&source);
        let report = local.merge_from(&source, &SyncScope::vault()).unwrap();
        assert_eq!(report.updated, 1);
        assert_eq!(report.conflicts.len(), 1);
        let winner = record(&local);
        assert_eq!(
            winner.folders.keys().collect::<Vec<_>>(),
            [&folder.uuid],
            "the one folder of this vault"
        );
        assert!(winner.always_ask);
        assert_eq!(
            winner.home,
            Some(("synthetic-share".into(), "synthetic-home".into()))
        );
        let renamed = format!("x_{}", super::super::sync::to_hex(b"passkey_key (2)"));
        assert_eq!(winner.env.as_ref().unwrap().1, renamed);
        assert_eq!(
            local.reveal(1, &renamed).unwrap().expose(),
            "synthetic-new-secret"
        );
        let all = load_records(
            local.conn_ref().unwrap(),
            "main",
            &SyncScope::vault(),
            SCHEMA_VERSION,
        )
        .unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.values().any(|r| {
            r.archived_at.is_some()
                && r.fields
                    .iter()
                    .any(|(n, v, _)| n == &renamed && v.as_str() == "synthetic-ordinary-secret")
        }));
        let content = local.sync_content(&SyncScope::vault()).unwrap();
        let again = local.merge_from(&source, &SyncScope::vault()).unwrap();
        assert!(!again.changed_local());
        assert_eq!(local.sync_content(&SyncScope::vault()).unwrap(), content);
        assert_eq!(sha(&source), before);
    }

    #[test]
    fn schema16_corrupt_future_and_foreign_snapshots_still_fail() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("released.db");
        fixture(&source);
        let mut local = adopt(&source, &dir.path().join("local.db"));
        let baseline = local.sync_content(&SyncScope::vault()).unwrap();
        let future_sql = format!(
            "PRAGMA user_version = {0}; UPDATE vault_meta SET schema_version = {0};",
            crate::vault::SCHEMA_VERSION + 1
        );
        for (name, sql, digest, expected) in [
            (
                "changed",
                "UPDATE item_field SET value = 'changed' WHERE name = 'passkey_key';",
                false,
                VaultErrorKind::Damaged,
            ),
            (
                "missing",
                "DROP TABLE env_binding;",
                true,
                VaultErrorKind::UnsupportedSchema,
            ),
            (
                "future",
                future_sql.as_str(),
                true,
                VaultErrorKind::UnsupportedSchema,
            ),
            (
                "foreign",
                "UPDATE sync_meta SET vault_id = '99999999-9999-4999-8999-999999999999';",
                true,
                VaultErrorKind::OtherVault,
            ),
        ] {
            let path = dir.path().join(format!("{name}.db"));
            fs::copy(&source, &path).unwrap();
            mutate(&path, sql, digest);
            let before = sha(&path);
            assert_eq!(
                local
                    .merge_from(&path, &SyncScope::vault())
                    .unwrap_err()
                    .kind(),
                expected,
                "{name}"
            );
            if name != "foreign" {
                assert!(local.check_sync_copy(&path, &SyncScope::vault()).is_err());
                assert!(Vault::inspect_sync_copy(&path, PASS).is_err());
                assert!(
                    Vault::adopt_sync_copy(
                        &path,
                        &dir.path().join(format!("{name}-adopt.db")),
                        PASS
                    )
                    .is_err()
                );
            }
            assert_eq!(sha(&path), before);
            assert_eq!(local.sync_content(&SyncScope::vault()).unwrap(), baseline);
        }
        assert!(Vault::inspect_sync_copy(&source, "synthetic-wrong-passphrase").is_err());
    }

    #[test]
    fn schema16_copy_passphrase_paths_validate_original_and_keep_source_unchanged() {
        const OTHER: &str = "synthetic-schema16-other-passphrase";
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("released.db");
        fixture(&source);
        let before = sha(&source);
        let mut local = adopt(&source, &dir.path().join("local.db"));
        local.change_passphrase(PASS, OTHER).unwrap();
        assert_eq!(
            local
                .merge_from(&source, &SyncScope::vault())
                .unwrap_err()
                .kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        assert_eq!(
            local
                .merge_from_with_passphrase(&source, &SyncScope::vault(), OTHER)
                .unwrap_err()
                .kind(),
            VaultErrorKind::WrongKeyOrCorrupt
        );
        let report = local
            .merge_from_with_passphrase(&source, &SyncScope::vault(), PASS)
            .unwrap();
        assert_eq!(report.remote_schema, 16);
        assert!(!report.changed_local());
        local.lock().unwrap();
        local.unlock(OTHER).unwrap();
        local.take_passphrase_of_copy(&source, PASS).unwrap();
        local.lock().unwrap();
        local.unlock(PASS).unwrap();
        assert_eq!(sha(&source), before);
    }

    #[test]
    fn schema16_newer_record_uses_the_same_renaming_as_local_migration() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("released.db");
        fixture(&source);
        let mut local = adopt(&source, &dir.path().join("local.db"));
        // A new record and an updated old record exercise both insert and replace.
        mutate(&source, &format!(
            "UPDATE item SET updated_at = 2000, clock = '{OLD_DEVICE}=2';
             INSERT INTO item (id, title, kind, notes, revision, uuid, updated_at, updated_by, clock)
               VALUES (2, 'New legacy', 'custom', '', 1, '44444444444444444444444444444444', 2000, '{OLD_DEVICE}', '{OLD_DEVICE}=1');
             INSERT INTO item_field VALUES (2, 0, 'passkey_rp_id', 'ordinary-value', 0);
             INSERT INTO item_field VALUES (2, 1, 'passkey_rp_id', 'second-ordinary-value', 0);"
        ), true);
        let expected = adopt(&source, &dir.path().join("expected.db"));
        let report = local.merge_from(&source, &SyncScope::vault()).unwrap();
        assert_eq!(
            (report.inserted, report.updated, report.conflicts.len()),
            (1, 1, 0)
        );
        assert_eq!(
            local.sync_content(&SyncScope::vault()).unwrap(),
            expected.sync_content(&SyncScope::vault()).unwrap()
        );
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::vault::TrustedDeviceKind;

    const PASS: &str = "synthetic-review-pass";

    fn pair(dir: &Path) -> (Vault, Vault) {
        let mut a = Vault::create(&dir.join("a.db"), PASS).unwrap();
        a.unlock(PASS).unwrap();
        let seed = dir.join("seed.db");
        a.write_sync_copy(&seed, "A").unwrap();
        let (mut b, _) = Vault::adopt_sync_copy(&seed, &dir.join("b.db"), PASS).unwrap();
        b.unlock(PASS).unwrap();
        (a, b)
    }

    fn tomb(vault: &mut Vault, uuid: &str, at: i64, by: &str, clock: &str) {
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO sync_tombstone VALUES (?1, ?2, ?3, ?4)",
                (uuid, at, by, clock),
            )
            .unwrap();
        mark_seen(vault.conn_mut().unwrap()).unwrap();
    }

    fn merge_both(dir: &Path, a: &mut Vault, b: &mut Vault) {
        let a_copy = dir.join("a-copy.db");
        let b_copy = dir.join("b-copy.db");
        // A copy is written as a new file: a test that merges twice in one directory
        // writes over the copies of the merge before.
        for copy in [&a_copy, &b_copy] {
            let _ = std::fs::remove_file(copy);
        }
        a.write_sync_copy(&a_copy, "A").unwrap();
        b.write_sync_copy(&b_copy, "B").unwrap();
        a.merge_from(&b_copy, &SyncScope::vault()).unwrap();
        b.merge_from(&a_copy, &SyncScope::vault()).unwrap();
        let digest = a.sync_content(&SyncScope::vault()).unwrap();
        assert_eq!(digest, b.sync_content(&SyncScope::vault()).unwrap());
        // Replaying either original input cannot change the union.
        a.merge_from(&b_copy, &SyncScope::vault()).unwrap();
        b.merge_from(&a_copy, &SyncScope::vault()).unwrap();
        assert_eq!(digest, a.sync_content(&SyncScope::vault()).unwrap());
        assert_eq!(digest, b.sync_content(&SyncScope::vault()).unwrap());
        for copy in [&a_copy, &b_copy] {
            let _ = std::fs::remove_file(copy);
        }
    }

    #[test]
    fn review_deletions_converge_including_metadata_and_digest() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        let clocks = ["A=1", "A=2", "B=1", "A=1;B=1"];
        for (i, ca) in clocks.iter().enumerate() {
            for (j, cb) in clocks.iter().enumerate() {
                let uuid = format!("deleted-{i}-{j}");
                // Clock skew: the causally older delete can have a later timestamp.
                tomb(&mut a, &uuid, 2, "A", ca);
                tomb(&mut b, &uuid, 1, "B", cb);
            }
        }
        merge_both(dir.path(), &mut a, &mut b);
        assert_eq!(
            load_tombstones(a.conn_ref().unwrap(), "main")
                .unwrap()
                .len(),
            16
        );
    }

    #[test]
    fn review_delete_record_clock_table_and_new_identity() {
        let cases = [
            ("A=1", false),    // stale record
            ("A=2", false),    // deletion saw this exact version
            ("A=3", true),     // same UUID, causally newer recreation
            ("A=1;B=1", true), // edit unseen by the deleting replica
        ];
        for (clock, survives) in cases {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair(dir.path());
            let id = b
                .add(super::tests::draft("Recreated", "SYNTH-recreated"))
                .unwrap()
                .id;
            let uuid = b.item_uuids().unwrap()[&id].clone();
            let conn = b.conn_mut().unwrap();
            conn.execute_batch("UPDATE sync_device SET applying = 1")
                .unwrap();
            // A high form revision alone is not a sync version: vector clocks rule.
            conn.execute(
                "UPDATE item SET clock = ?1, revision = 99 WHERE id = ?2",
                (clock, i64::try_from(id).unwrap()),
            )
            .unwrap();
            conn.execute_batch("UPDATE sync_device SET applying = 0")
                .unwrap();
            mark_seen(conn).unwrap();
            tomb(&mut a, &uuid, 1, "A", "A=2");
            merge_both(dir.path(), &mut a, &mut b);
            assert_eq!(!a.search("").unwrap().is_empty(), survives, "{clock}");
            assert_eq!(
                load_tombstones(a.conn_ref().unwrap(), "main")
                    .unwrap()
                    .is_empty(),
                survives
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        tomb(&mut a, "deleted-identity", 1, "A", "A=2");
        b.add(super::tests::draft("Recreated", "SYNTH-new-id"))
            .unwrap();
        merge_both(dir.path(), &mut a, &mut b);
        assert_eq!(a.search("").unwrap().len(), 1);
        assert_eq!(
            load_tombstones(a.conn_ref().unwrap(), "main")
                .unwrap()
                .len(),
            1
        );
    }

    const TEAM: &str = "t_7k2m5q4x3c";
    const OTHER: &str = "t_aaaaaaaaaa";

    fn p256(fill: u8) -> Vec<u8> {
        let mut point = vec![0x04];
        point.extend_from_slice(&[fill; 64]);
        point
    }

    /// The stored relay numbers and version of the trusted device `uuid`, live or removed.
    fn device_row(vault: &Vault, uuid: &str) -> (BTreeMap<String, u64>, i64, String, bool) {
        let (text, at, by, removed): (String, i64, String, bool) = vault
            .conn_ref()
            .unwrap()
            .query_row(
                "SELECT relay_devices, updated_at, updated_by, deleted_at IS NOT NULL
                 FROM trusted_device WHERE uuid = ?1",
                [uuid],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        (serde_json::from_str(&text).unwrap(), at, by, removed)
    }

    fn set_version(vault: &mut Vault, uuid: &str, at: i64) {
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "UPDATE trusted_device SET updated_at = ?1 WHERE uuid = ?2",
                rusqlite::params![at, uuid],
            )
            .unwrap();
    }

    /// Two vaults that both hold the live iPhone `phone-1` with the number 7 in `TEAM`.
    fn pair_with_phone(dir: &Path) -> (Vault, Vault) {
        let (mut a, mut b) = pair(dir);
        a.register_trusted_device(
            "phone-1",
            "Phone",
            TrustedDeviceKind::Iphone,
            &p256(5),
            None,
        )
        .unwrap();
        a.set_trusted_device_relay_id("phone-1", TEAM, 7).unwrap();
        merge_both(dir, &mut a, &mut b);
        assert_eq!(
            device_row(&b, "phone-1").0,
            BTreeMap::from([(TEAM.to_owned(), 7)])
        );
        (a, b)
    }

    fn pending(vault: &Vault, team: &str) -> Vec<(String, u64)> {
        vault
            .pending_relay_revocations(team)
            .unwrap()
            .into_iter()
            .map(|p| (p.uuid, p.relay_device_id))
            .collect()
    }

    #[test]
    fn a_removal_keeps_a_relay_number_learned_concurrently_on_the_live_row() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair_with_phone(dir.path());
        // A removes the iPhone; B, before it sees the removal, learns its number in
        // another team.
        assert!(a.remove_trusted_device("phone-1").unwrap());
        b.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
        let (_, removed_at, removed_by, _) = device_row(&a, "phone-1");
        // The live edit is the later version: removal still wins.
        set_version(&mut b, "phone-1", removed_at + 1_000);
        merge_both(dir.path(), &mut a, &mut b);
        let both = BTreeMap::from([(TEAM.to_owned(), 7), (OTHER.to_owned(), 3)]);
        for vault in [&a, &b] {
            let (map, at, by, removed) = device_row(vault, "phone-1");
            assert!(removed);
            assert_eq!(map, both);
            // The joined row is a new version, 1 ms after the later row, by the remover.
            assert_eq!((at, by.as_str()), (removed_at + 1_001, removed_by.as_str()));
            assert_eq!(pending(vault, TEAM), [("phone-1".to_owned(), 7)]);
            assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
            assert!(vault.trusted_device("phone-1").unwrap().is_none());
        }

        // The other order of versions: an earlier live edit gives the same union.
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair_with_phone(dir.path());
        assert!(a.remove_trusted_device("phone-1").unwrap());
        b.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
        let (_, removed_at, ..) = device_row(&a, "phone-1");
        set_version(&mut b, "phone-1", removed_at - 1);
        merge_both(dir.path(), &mut a, &mut b);
        for vault in [&a, &b] {
            let (map, at, _, removed) = device_row(vault, "phone-1");
            assert!(removed);
            assert_eq!(map, both);
            assert_eq!(at, removed_at + 1);
            assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
        }
    }

    #[test]
    fn two_removed_rows_never_bring_back_a_confirmed_number() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair_with_phone(dir.path());
        a.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
        assert!(a.remove_trusted_device("phone-1").unwrap());
        merge_both(dir.path(), &mut a, &mut b);
        assert_eq!(pending(&b, TEAM), [("phone-1".to_owned(), 7)]);
        // A relay confirms the revocation in TEAM on A; B still has the older removed
        // row with both numbers.
        assert!(a.confirm_relay_revocation("phone-1", TEAM, 7).unwrap());
        merge_both(dir.path(), &mut a, &mut b);
        for vault in [&a, &b] {
            let (map, _, _, removed) = device_row(vault, "phone-1");
            assert!(removed);
            assert_eq!(map, BTreeMap::from([(OTHER.to_owned(), 3)]));
            assert!(pending(vault, TEAM).is_empty());
            assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
        }
        // A later confirmation of the other team: the later removed row wins whole, and
        // no confirmed number comes back.
        assert!(a.confirm_relay_revocation("phone-1", OTHER, 3).unwrap());
        merge_both(dir.path(), &mut a, &mut b);
        for vault in [&a, &b] {
            assert!(device_row(vault, "phone-1").0.is_empty());
            assert!(pending(vault, OTHER).is_empty());
        }
    }

    #[test]
    fn a_removal_and_a_new_number_in_one_team_keep_the_later_number() {
        for live_later in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair_with_phone(dir.path());
            a.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
            merge_both(dir.path(), &mut a, &mut b);
            assert!(a.remove_trusted_device("phone-1").unwrap());
            // B learns a new number in TEAM and a number in a third team.
            b.set_trusted_device_relay_id("phone-1", TEAM, 9).unwrap();
            b.set_trusted_device_relay_id("phone-1", "t_bbbbbbbbbb", 4)
                .unwrap();
            let (_, removed_at, ..) = device_row(&a, "phone-1");
            let live_at = if live_later {
                removed_at + 1_000
            } else {
                removed_at - 1
            };
            set_version(&mut b, "phone-1", live_at);
            merge_both(dir.path(), &mut a, &mut b);
            // Every number of both rows stays; in one team the later row gives it.
            let team_number = if live_later { 9 } else { 7 };
            let expected = BTreeMap::from([
                (TEAM.to_owned(), team_number),
                (OTHER.to_owned(), 3),
                ("t_bbbbbbbbbb".to_owned(), 4),
            ]);
            for vault in [&a, &b] {
                let (map, at, _, removed) = device_row(vault, "phone-1");
                assert!(removed, "{live_later}");
                assert_eq!(map, expected, "{live_later}");
                assert_eq!(at, removed_at.max(live_at) + 1, "{live_later}");
            }
        }
    }

    #[test]
    fn a_unioned_removed_row_survives_a_sync_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair_with_phone(dir.path());
        assert!(a.remove_trusted_device("phone-1").unwrap());
        b.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
        // Only B merges A's removal; A then takes B's merged copy, and a third device
        // adopts A's copy.
        let a_copy = dir.path().join("a-copy.db");
        a.write_sync_copy(&a_copy, "A").unwrap();
        b.merge_from(&a_copy, &SyncScope::vault()).unwrap();
        let b_copy = dir.path().join("b-copy.db");
        b.write_sync_copy(&b_copy, "B").unwrap();
        a.merge_from(&b_copy, &SyncScope::vault()).unwrap();
        assert_eq!(
            a.sync_content(&SyncScope::vault()).unwrap(),
            b.sync_content(&SyncScope::vault()).unwrap()
        );
        let round = dir.path().join("round.db");
        a.write_sync_copy(&round, "A").unwrap();
        let (mut c, _) = Vault::adopt_sync_copy(&round, &dir.path().join("c.db"), PASS).unwrap();
        c.unlock(PASS).unwrap();
        let both = BTreeMap::from([(TEAM.to_owned(), 7), (OTHER.to_owned(), 3)]);
        for vault in [&a, &b, &c] {
            let (map, _, _, removed) = device_row(vault, "phone-1");
            assert!(removed);
            assert_eq!(map, both);
            assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
        }
        // A confirmation on the third device syncs back and ends the revocation there.
        assert!(c.confirm_relay_revocation("phone-1", OTHER, 3).unwrap());
        let c_copy = dir.path().join("c-copy.db");
        c.write_sync_copy(&c_copy, "C").unwrap();
        a.merge_from(&c_copy, &SyncScope::vault()).unwrap();
        assert!(pending(&a, OTHER).is_empty());
        assert_eq!(pending(&a, TEAM), [("phone-1".to_owned(), 7)]);
    }

    /// Write the copy of `from` and merge it into `into`.
    fn relay_copy(dir: &Path, from: &mut Vault, into: &mut Vault) {
        let copy = dir.join("relay-copy.db");
        let _ = std::fs::remove_file(&copy);
        from.write_sync_copy(&copy, "X").unwrap();
        into.merge_from(&copy, &SyncScope::vault()).unwrap();
    }

    /// One merge each way, `a` into `b` first or `b` into `a` first; then the copies agree.
    fn sync_in_order(dir: &Path, a: &mut Vault, b: &mut Vault, a_first: bool) {
        if a_first {
            relay_copy(dir, a, b);
            relay_copy(dir, b, a);
        } else {
            relay_copy(dir, b, a);
            relay_copy(dir, a, b);
        }
        assert_eq!(
            a.sync_content(&SyncScope::vault()).unwrap(),
            b.sync_content(&SyncScope::vault()).unwrap(),
            "a_first: {a_first}"
        );
    }

    fn set_row(vault: &mut Vault, uuid: &str, relay_devices: &str, at: i64, by: &str) {
        vault
            .conn_ref()
            .unwrap()
            .execute(
                "UPDATE trusted_device SET relay_devices = ?1, updated_at = ?2, updated_by = ?3
                 WHERE uuid = ?4",
                rusqlite::params![relay_devices, at, by, uuid],
            )
            .unwrap();
    }

    #[test]
    fn a_live_add_before_an_unseen_removal_stays_pending_in_either_merge_order() {
        for a_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair_with_phone(dir.path());
            // 10:01 on A: the iPhone is removed. 10:00 on B, which has not seen it: the
            // iPhone joins another team.
            assert!(a.remove_trusted_device("phone-1").unwrap());
            b.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
            let (_, removed_at, removed_by, _) = device_row(&a, "phone-1");
            set_version(&mut b, "phone-1", removed_at - 60_000);
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            let both = BTreeMap::from([(TEAM.to_owned(), 7), (OTHER.to_owned(), 3)]);
            for vault in [&a, &b] {
                let (map, at, by, removed) = device_row(vault, "phone-1");
                assert!(removed, "{a_first}");
                assert_eq!(map, both, "{a_first}");
                assert_eq!((at, by.as_str()), (removed_at + 1, removed_by.as_str()));
                assert_eq!(pending(vault, TEAM), [("phone-1".to_owned(), 7)]);
                assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
                assert!(vault.trusted_device("phone-1").unwrap().is_none());
            }
        }
    }

    #[test]
    fn a_stale_live_row_asks_once_more_for_a_confirmed_revocation() {
        for a_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair_with_phone(dir.path());
            a.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
            merge_both(dir.path(), &mut a, &mut b);
            // B keeps the live row with both numbers and sees neither the removal nor the
            // confirmation of TEAM.
            assert!(a.remove_trusted_device("phone-1").unwrap());
            assert!(a.confirm_relay_revocation("phone-1", TEAM, 7).unwrap());
            let (_, confirmed_at, confirmed_by, _) = device_row(&a, "phone-1");
            assert!(device_row(&b, "phone-1").1 < confirmed_at);
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            // Known limit: the union cannot tell the old number from a concurrent one, so
            // the relay is asked once more to revoke it. The removal still wins.
            let both = BTreeMap::from([(TEAM.to_owned(), 7), (OTHER.to_owned(), 3)]);
            for vault in [&a, &b] {
                let (map, at, by, removed) = device_row(vault, "phone-1");
                assert!(removed, "{a_first}");
                assert_eq!(map, both, "{a_first}");
                assert_eq!((at, by.as_str()), (confirmed_at + 1, confirmed_by.as_str()));
                assert_eq!(pending(vault, TEAM), [("phone-1".to_owned(), 7)]);
                assert!(vault.trusted_device("phone-1").unwrap().is_none());
            }
            // The second confirmation ends it: both copies now hold removed rows, and a
            // later removed row never takes the number back.
            assert!(a.confirm_relay_revocation("phone-1", TEAM, 7).unwrap());
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            for vault in [&a, &b] {
                assert_eq!(
                    device_row(vault, "phone-1").0,
                    BTreeMap::from([(OTHER.to_owned(), 3)])
                );
                assert!(pending(vault, TEAM).is_empty(), "{a_first}");
                assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
            }
        }
    }

    #[test]
    fn a_live_row_of_the_removal_version_joins_its_numbers() {
        for a_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair_with_phone(dir.path());
            assert!(a.remove_trusted_device("phone-1").unwrap());
            let (_, removed_at, removed_by, _) = device_row(&a, "phone-1");
            // No write makes it, but the rule is total: in one team the greater number.
            set_row(
                &mut b,
                "phone-1",
                &format!(r#"{{"{TEAM}":9,"{OTHER}":3}}"#),
                removed_at,
                &removed_by,
            );
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            let joined = BTreeMap::from([(TEAM.to_owned(), 9), (OTHER.to_owned(), 3)]);
            for vault in [&a, &b] {
                let (map, at, _, removed) = device_row(vault, "phone-1");
                assert!(removed, "{a_first}");
                assert_eq!(map, joined, "{a_first}");
                assert_eq!(at, removed_at + 1);
            }
        }
    }

    #[test]
    fn a_later_live_row_keeps_its_new_authority_in_either_merge_order() {
        for a_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair_with_phone(dir.path());
            assert!(a.remove_trusted_device("phone-1").unwrap());
            b.set_trusted_device_relay_id("phone-1", OTHER, 3).unwrap();
            let (_, removed_at, removed_by, _) = device_row(&a, "phone-1");
            set_version(&mut b, "phone-1", removed_at + 1_000);
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            let both = BTreeMap::from([(TEAM.to_owned(), 7), (OTHER.to_owned(), 3)]);
            for vault in [&a, &b] {
                let (map, at, by, removed) = device_row(vault, "phone-1");
                assert!(removed, "{a_first}");
                assert_eq!(map, both, "{a_first}");
                assert_eq!((at, by.as_str()), (removed_at + 1_001, removed_by.as_str()));
                assert_eq!(pending(vault, TEAM), [("phone-1".to_owned(), 7)]);
                assert_eq!(pending(vault, OTHER), [("phone-1".to_owned(), 3)]);
            }
            // A confirmation of the new number ends it on both sides, and it stays out.
            assert!(a.confirm_relay_revocation("phone-1", OTHER, 3).unwrap());
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            for vault in [&a, &b] {
                assert_eq!(
                    device_row(vault, "phone-1").0,
                    BTreeMap::from([(TEAM.to_owned(), 7)])
                );
                assert!(pending(vault, OTHER).is_empty(), "{a_first}");
            }
        }
    }

    #[test]
    fn removed_rows_of_one_version_converge_in_either_merge_order() {
        for a_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (mut a, mut b) = pair_with_phone(dir.path());
            assert!(a.remove_trusted_device("phone-1").unwrap());
            merge_both(dir.path(), &mut a, &mut b);
            let (_, at, by, _) = device_row(&a, "phone-1");
            // One write, which two merges gave different numbers.
            set_row(
                &mut a,
                "phone-1",
                &format!(r#"{{"{TEAM}":7,"{OTHER}":3}}"#),
                at,
                &by,
            );
            set_row(
                &mut b,
                "phone-1",
                &format!(r#"{{"{TEAM}":9,"t_bbbbbbbbbb":4}}"#),
                at,
                &by,
            );
            sync_in_order(dir.path(), &mut a, &mut b, a_first);
            let joined = BTreeMap::from([
                (TEAM.to_owned(), 9),
                (OTHER.to_owned(), 3),
                ("t_bbbbbbbbbb".to_owned(), 4),
            ]);
            for vault in [&a, &b] {
                let (map, row_at, row_by, removed) = device_row(vault, "phone-1");
                assert!(removed, "{a_first}");
                assert_eq!(map, joined, "{a_first}");
                assert_eq!((row_at, row_by.as_str()), (at + 1, by.as_str()));
            }
        }
    }

    /// The `trusted_device` merge of 0.5.22 (plain [`merge_lww`] with `removal_wins`): a
    /// row of `from` replaces the row of `into` when it is removed and that one is live,
    /// or when both are in one state and it is the later version; a row of a new UUID is
    /// added. It never joins relay numbers and never takes a row of the same version.
    fn merge_as_0_5_22(from: &Vault, into: &mut Vault) {
        const COLUMNS: &str = "uuid, name, kind, relay_devices, sign_key, answer_key, \
                               created_at, updated_at, updated_by, deleted_at";
        let rows: Vec<Vec<rusqlite::types::Value>> = {
            let conn = from.conn_ref().unwrap();
            let mut stmt = conn
                .prepare(&format!("SELECT {COLUMNS} FROM trusted_device"))
                .unwrap();
            stmt.query_map([], |row| {
                (0..10)
                    .map(|index| row.get(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let conn = into.conn_ref().unwrap();
        for row in rows {
            conn.execute(
                &format!(
                    "INSERT INTO trusted_device ({COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(uuid) DO UPDATE SET name = excluded.name,
                         kind = excluded.kind, relay_devices = excluded.relay_devices,
                         sign_key = excluded.sign_key, answer_key = excluded.answer_key,
                         created_at = excluded.created_at, updated_at = excluded.updated_at,
                         updated_by = excluded.updated_by, deleted_at = excluded.deleted_at
                     WHERE (excluded.deleted_at IS NOT NULL
                            AND trusted_device.deleted_at IS NULL)
                        OR ((excluded.deleted_at IS NULL) = (trusted_device.deleted_at IS NULL)
                            AND (excluded.updated_at, excluded.updated_by)
                                > (trusted_device.updated_at, trusted_device.updated_by))"
                ),
                rusqlite::params_from_iter(row),
            )
            .unwrap();
        }
    }

    /// A device of this version (A) and one of 0.5.22 (O): A removes the iPhone while O,
    /// before it sees the removal, learns its number in another team. In one round each
    /// merges the copy that the other had before the round: O, by its rule, takes the
    /// removed row as it was; A joins the numbers. The joined row is a later version, so
    /// in the next round O takes it whole; then the copies agree, and a further round
    /// changes nothing, so neither device sends the vault to the other again.
    #[test]
    fn a_joined_removal_reaches_a_0_5_22_device_without_a_sync_loop() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut old) = pair_with_phone(dir.path());
        assert!(a.remove_trusted_device("phone-1").unwrap());
        old.set_trusted_device_relay_id("phone-1", OTHER, 3)
            .unwrap();
        let (_, removed_at, removed_by, _) = device_row(&a, "phone-1");
        let (_, live_at, ..) = device_row(&old, "phone-1");
        let old_copy = dir.path().join("old-copy.db");
        let round = |a: &mut Vault, old: &mut Vault| {
            let _ = std::fs::remove_file(&old_copy);
            old.write_sync_copy(&old_copy, "O").unwrap();
            merge_as_0_5_22(a, old);
            a.merge_from(&old_copy, &SyncScope::vault()).unwrap();
        };
        round(&mut a, &mut old);
        let both = BTreeMap::from([(TEAM.to_owned(), 7), (OTHER.to_owned(), 3)]);
        assert_eq!(device_row(&a, "phone-1").0, both);
        assert_ne!(
            a.sync_content(&SyncScope::vault()).unwrap(),
            old.sync_content(&SyncScope::vault()).unwrap(),
            "O took the removed row as it was"
        );
        round(&mut a, &mut old);
        let digest = a.sync_content(&SyncScope::vault()).unwrap();
        assert_eq!(
            digest,
            old.sync_content(&SyncScope::vault()).unwrap(),
            "the 0.5.22 device took the joined row"
        );
        let joined_at = removed_at.max(live_at) + 1;
        for vault in [&a, &old] {
            assert_eq!(
                device_row(vault, "phone-1"),
                (both.clone(), joined_at, removed_by.clone(), true)
            );
        }
        round(&mut a, &mut old);
        assert_eq!(digest, a.sync_content(&SyncScope::vault()).unwrap());
        assert_eq!(digest, old.sync_content(&SyncScope::vault()).unwrap());
        let _ = std::fs::remove_file(&old_copy);
    }

    #[test]
    fn audit_old_tombstone_still_blocks_a_stale_replica() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::create(&dir.path().join("local.db"), "synthetic-audit-pass").unwrap();
        vault.unlock("synthetic-audit-pass").unwrap();
        let id = vault
            .add(crate::vault::ItemDraft {
                title: "Synthetic".into(),
                kind: crate::contracts::CredentialKind::ApiKey,
                notes: String::new(),
                tags: vec![],
                fields: vec![crate::vault::Field {
                    name: "token".into(),
                    value: crate::vault::SecretValue::new("synthetic-token".into()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        let stale = dir.path().join("stale.db");
        vault.backup(&stale).unwrap();
        vault.unlock("synthetic-audit-pass").unwrap();
        let rev = vault.details(id).unwrap().summary.revision;
        vault.delete(id, rev).unwrap();
        vault
            .conn_ref()
            .unwrap()
            .execute("UPDATE sync_tombstone SET deleted_at = 1", [])
            .unwrap();
        let scope = SyncScope::vault();
        // The first merge must preserve deletion knowledge, as must the next one.
        for _ in 0..2 {
            vault
                .merge_from_with_passphrase(&stale, &scope, "synthetic-audit-pass")
                .unwrap();
            assert!(vault.search("").unwrap().is_empty());
            let count: i64 = vault
                .conn_ref()
                .unwrap()
                .query_row("SELECT count(*) FROM sync_tombstone", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1);
        }
    }
}
