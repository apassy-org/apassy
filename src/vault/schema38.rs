//! Device-local scoped grants, mutation counters, and answer submission guards.

use super::{VaultErrorKind, VaultResult, types::err};

pub(super) const VERSION: i64 = 38;
pub(super) const COLUMNS: [&str; 4] = [
    "SELECT id, expires_at FROM scoped_access_grant LIMIT 0",
    "SELECT entity, entity_id, generation FROM access_scope_generation LIMIT 0",
    "SELECT id, high_water FROM scoped_access_clock LIMIT 0",
    "SELECT device, qid, digest, expires_at, attempts, state, sent_at
     FROM scoped_access_answer_guard LIMIT 0",
];

// Only authority and credential content changes invalidate consent. Sync stamps,
// display names, other metadata and writes of the same policy do not.
const SCOPED_MUTATIONS: &[(&str, &str, &str, &str)] = &[
    (
        "agent",
        "agent",
        "id",
        "id token token_issued_at revoked_at see_all kind",
    ),
    (
        "agent_exception",
        "agent",
        "agent_id",
        "agent_id item_id kind",
    ),
    (
        "exec_grant",
        "agent",
        "agent_id",
        "agent_id item_id project_dir mode any_folder rule",
    ),
    (
        "grant_rule",
        "agent",
        "agent_id",
        "agent_id item_id operation",
    ),
    ("item", "item", "id", "id uuid title kind notes revision"),
    ("destination", "item", "item_id", "item_id profile base_url"),
    (
        "env_binding",
        "item",
        "item_id",
        "item_id env_name field placeholder_hosts",
    ),
    (
        "declaration",
        "item",
        "item_id",
        "item_id project environment risk scope reversibility provider",
    ),
    (
        "declaration_source",
        "item",
        "item_id",
        "item_id environment risk scope reversibility",
    ),
    ("item_policy", "item", "item_id", "item_id always_ask"),
    (
        "item_field",
        "item",
        "item_id",
        "item_id position name value secret",
    ),
    ("item_archive", "item", "item_id", "item_id"),
    ("restore_review", "item", "item_id", "item_id"),
    (
        "trusted_device",
        "global",
        "",
        "uuid kind relay_devices sign_key answer_key deleted_at",
    ),
    (
        "relay_membership",
        "global",
        "",
        "team_id relay_url device_id public_key key_pkcs8 purposes pin alt key_source",
    ),
    ("vault_secret", "global", "", "name value"),
];
const SETTINGS_MUTATIONS: &[(&str, &str)] = &[
    ("vault_meta", "token_lifetime_days"),
    ("sync_meta", "vault_id"),
];

pub(super) fn add_schema(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    let mut sql = String::from(
        "CREATE TABLE scoped_access_grant (
             id INTEGER PRIMARY KEY,
             expires_at INTEGER CHECK (expires_at IS NULL OR expires_at > 0));
         CREATE TABLE scoped_access_clock (
             id INTEGER PRIMARY KEY CHECK(id=1), high_water INTEGER NOT NULL);
         CREATE TABLE access_scope_generation (
             entity TEXT NOT NULL, entity_id INTEGER NOT NULL, generation INTEGER NOT NULL,
             PRIMARY KEY(entity, entity_id));
         CREATE TABLE scoped_access_answer_guard (
             device TEXT NOT NULL, qid TEXT NOT NULL, digest TEXT NOT NULL,
             expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 3),
             state TEXT NOT NULL CHECK(state IN ('sending','ready','sent','unconfirmed')),
             sent_at INTEGER CHECK((state = 'sent') = (sent_at IS NOT NULL)),
             PRIMARY KEY(device, qid));
         CREATE TRIGGER scoped_access_parent_deleted AFTER DELETE ON access_request BEGIN
             DELETE FROM scoped_access_grant WHERE id=OLD.id;
         END;",
    );
    for &(table, entity, id, columns) in SCOPED_MUTATIONS {
        for (event, rows) in [
            ("INSERT", &["NEW"][..]),
            ("UPDATE", &["OLD", "NEW"][..]),
            ("DELETE", &["OLD"][..]),
        ] {
            sql.push_str(&format!(
                "CREATE TRIGGER access_scope_{table}_{event} AFTER {event} ON {table}"
            ));
            if event == "UPDATE" {
                let changed = columns
                    .split_whitespace()
                    .map(|column| format!("OLD.{column} IS NOT NEW.{column}"))
                    .collect::<Vec<_>>()
                    .join(" OR ");
                sql.push_str(&format!(" WHEN {changed}"));
            }
            sql.push_str(" BEGIN ");
            for row in rows {
                let identity = if id.is_empty() {
                    "0".into()
                } else {
                    format!("{row}.{id}")
                };
                sql.push_str(&format!(
                    "INSERT INTO access_scope_generation(entity,entity_id,generation)
                        VALUES('{entity}',{identity},1) ON CONFLICT(entity,entity_id)
                        DO UPDATE SET generation=generation+1;"
                ));
            }
            sql.push_str(" END;");
        }
    }
    // Ordinary metadata writes do not revoke authority; these exact vault
    // policy columns do. Inserts/deletes occur only at initialization/restore,
    // which already create a different epoch.
    for &(table, column) in SETTINGS_MUTATIONS {
        sql.push_str(&format!("CREATE TRIGGER access_scope_{table}_UPDATE AFTER UPDATE OF {column} ON {table}
                WHEN OLD.{column} IS NOT NEW.{column} BEGIN
                INSERT INTO access_scope_generation(entity,entity_id,generation) VALUES('global',0,1)
                ON CONFLICT(entity,entity_id) DO UPDATE SET generation=generation+1; END;"));
    }

    sql.push_str("UPDATE vault_meta SET schema_version=38 WHERE id=1; PRAGMA user_version=38;");
    tx.execute_batch(&sql)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    super::verify_expected_columns_in(tx, "main", VERSION)
}

/// A divergent remote credential lost the merge and its fields were not applied.
pub(super) fn invalidate_item(tx: &rusqlite::Transaction<'_>, item: i64) -> VaultResult<()> {
    tx.execute(
        "INSERT INTO access_scope_generation(entity,entity_id,generation) VALUES('item',?1,1)
         ON CONFLICT(entity,entity_id) DO UPDATE SET generation=generation+1",
        [item],
    )
    .map(|_| ())
    .map_err(|_| err(VaultErrorKind::Storage))
}

/// Remove the local-only schema additions from a stripped sync copy.
pub(super) fn remove_local_schema_sql(schema: &str) -> String {
    let mut sql = String::new();
    for &(table, _, _, _) in SCOPED_MUTATIONS {
        for event in ["INSERT", "UPDATE", "DELETE"] {
            sql.push_str(&format!(
                "DROP TRIGGER IF EXISTS {schema}.access_scope_{table}_{event};"
            ));
        }
    }
    for &(table, _) in SETTINGS_MUTATIONS {
        sql.push_str(&format!(
            "DROP TRIGGER IF EXISTS {schema}.access_scope_{table}_UPDATE;"
        ));
    }
    sql.push_str(&format!(
        "DROP TRIGGER IF EXISTS {schema}.scoped_access_parent_deleted;
         DROP TABLE IF EXISTS {schema}.scoped_access_grant;
         DROP TABLE IF EXISTS {schema}.scoped_access_clock;
         DROP TABLE IF EXISTS {schema}.scoped_access_answer_guard;
         DROP TABLE IF EXISTS {schema}.access_scope_generation;"
    ));
    sql
}
