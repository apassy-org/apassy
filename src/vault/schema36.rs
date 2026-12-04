//! Schema version 36: the programs that the owner allowed for a capture (owner decision
//! D2 of 2026-12-02; contract vault-v1, schema 36).
//!
//! - `program_approval` (local, [`super::merge::LOCAL_TABLES`]: a pushed copy carries
//!   none of its rows) holds one row for each agent, project, program path, and known
//!   command shape: the size and the SHA-256 of the program file that the owner allowed
//!   with "Allow This Program". A capture of that agent in that project with that shape
//!   then runs without a question while the program has that content
//!   (`broker::agent_items`). A program with another content asks again.
//! - The revoke and the delete of the agent delete its rows (triggers), so an agent that
//!   connects again starts without them.
//!
//! Schema 36 follows [`PREVIOUS_SCHEMA_VERSION`]: a vault of an earlier schema runs the
//! steps before it and then this one, in one migration. A failure rolls the whole
//! migration back and the file keeps its old version. A device of the previous schema or
//! earlier refuses a copy of schema 36 (`UnsupportedSchema`).
//!
//! The way back ([`downgrade_sql`], for the fixtures and the rollback notes) drops the
//! table and its triggers: an older build asks for each such program again.
//!
//! The number lives in [`PROGRAM_APPROVAL_SCHEMA_VERSION`] only, and the step before it in
//! [`PREVIOUS_SCHEMA_VERSION`], so a release coordinator that renumbers this step changes
//! those two constants.

use rusqlite::Transaction;

use super::types::{SCHEMA_VERSION, VaultErrorKind, VaultResult, err};
use super::verify_expected_columns_in;

/// The schema version of the programs that the owner allowed.
pub(super) const PROGRAM_APPROVAL_SCHEMA_VERSION: i64 = 36;
/// The newest schema before this one in the migration chain.
pub(super) const PREVIOUS_SCHEMA_VERSION: i64 = super::schema35::MULTI_FOLDER_SCHEMA_VERSION;

const _: () = assert!(SCHEMA_VERSION >= PROGRAM_APPROVAL_SCHEMA_VERSION);
const _: () = assert!(PREVIOUS_SCHEMA_VERSION < PROGRAM_APPROVAL_SCHEMA_VERSION);

/// The table and its triggers.
const SCHEMA_V36_SQL: &str = "
CREATE TABLE program_approval (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id INTEGER NOT NULL,
    project_key TEXT NOT NULL,
    project_label TEXT NOT NULL,
    path TEXT NOT NULL CHECK (length(path) > 0),
    shape TEXT NOT NULL CHECK (length(shape) > 0),
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 BLOB NOT NULL CHECK (length(sha256) = 32),
    approved_at INTEGER NOT NULL,
    UNIQUE (agent_id, project_key, path, shape)
);
CREATE TRIGGER program_approval_agent_revoke AFTER UPDATE OF revoked_at ON agent
WHEN NEW.revoked_at IS NOT NULL BEGIN
    DELETE FROM program_approval WHERE agent_id = OLD.id;
END;
CREATE TRIGGER program_approval_agent_delete AFTER DELETE ON agent BEGIN
    DELETE FROM program_approval WHERE agent_id = OLD.id;
END;
";

/// What `verify_expected_columns_in` reads for schema 36 and later.
pub(super) const COLUMNS: [&str; 1] = ["SELECT id, agent_id, project_key, project_label, path, \
     shape, size, sha256, approved_at FROM program_approval LIMIT 0"];

/// The version marks of `version` in `vault_meta` and in the header.
fn marks_sql(version: i64) -> String {
    format!(
        "UPDATE vault_meta SET schema_version = {version} WHERE id = 1;
         PRAGMA user_version = {version};"
    )
}

/// Add schema version 36 in the migration or create transaction. Then the columns of
/// schema 36 are checked in the same transaction.
pub(super) fn add_schema_v36(tx: &Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch(SCHEMA_V36_SQL)
        .map_err(|_| err(VaultErrorKind::Storage))?;
    tx.execute_batch(&marks_sql(PROGRAM_APPROVAL_SCHEMA_VERSION))
        .map_err(|_| err(VaultErrorKind::Storage))?;
    verify_expected_columns_in(tx, "main", PROGRAM_APPROVAL_SCHEMA_VERSION)
}

/// The way back to the previous schema, for test fixtures and for the rollback notes:
/// the table and its triggers go.
#[cfg(test)]
pub(super) fn downgrade_sql() -> String {
    let mut sql = super::schema37::downgrade_sql();
    sql.push_str(
        "
DROP TRIGGER program_approval_agent_revoke;
DROP TRIGGER program_approval_agent_delete;
DROP TABLE program_approval;
",
    );
    sql.push_str(&marks_sql(PREVIOUS_SCHEMA_VERSION));
    sql
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;
    use crate::vault::{OPEN_EXISTING, Vault, apply_key, close_conn};

    const PASS: &str = "synthetic-schema36-pass";

    fn version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }

    fn raw(path: &std::path::Path) -> Connection {
        let conn = Connection::open_with_flags(path, OPEN_EXISTING).unwrap();
        apply_key(&conn, PASS).unwrap();
        conn
    }

    fn has_table(conn: &Connection, name: &str) -> bool {
        conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [name],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    }

    #[test]
    fn a_previous_vault_moves_to_36_with_an_empty_table() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("previous.db");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault.lock().unwrap();
        drop(vault);
        let conn = raw(&path);
        conn.execute_batch(&downgrade_sql()).unwrap();
        assert_eq!(version(&conn), PREVIOUS_SCHEMA_VERSION);
        assert!(!has_table(&conn, "program_approval"));
        close_conn(conn).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let conn = vault.conn_ref().unwrap();
        assert_eq!(version(conn), SCHEMA_VERSION);
        assert!(has_table(conn, "program_approval"));
        let rows: i64 = conn
            .query_row("SELECT count(*) FROM program_approval", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn the_table_refuses_a_digest_of_another_length() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("new.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let conn = vault.conn_ref().unwrap();
        for (path, digest) in [("/bin/x", vec![1u8; 31]), ("", vec![1u8; 32])] {
            assert!(
                conn.execute(
                    "INSERT INTO program_approval
                         (agent_id, project_key, project_label, path, shape, size, sha256,
                          approved_at)
                     VALUES (1, 'k', 'p', ?1, 'gh auth token', 1, ?2, 1)",
                    rusqlite::params![path, digest],
                )
                .is_err(),
                "{path}"
            );
        }
    }

    #[test]
    fn a_failed_migration_keeps_the_previous_schema() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("previous.db");
        let vault = Vault::create(&path, PASS).unwrap();
        drop(vault);
        let conn = raw(&path);
        conn.execute_batch(&downgrade_sql()).unwrap();
        // A table of that name already there makes the unlock fail, and the file keeps
        // the previous schema.
        conn.execute_batch("CREATE TABLE program_approval (id INTEGER);")
            .unwrap();
        close_conn(conn).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        assert_eq!(
            vault.unlock(PASS).unwrap_err().kind(),
            VaultErrorKind::Storage
        );
        drop(vault);
        let conn = raw(&path);
        assert_eq!(version(&conn), PREVIOUS_SCHEMA_VERSION);
        conn.execute_batch("DROP TABLE program_approval;").unwrap();
        close_conn(conn).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        assert_eq!(version(vault.conn_ref().unwrap()), SCHEMA_VERSION);
    }

    #[test]
    fn copies_of_the_previous_schema_still_merge_and_the_table_stays_local() {
        assert!(crate::vault::merge::LOCAL_TABLES.contains(&"program_approval"));
        for version in [PREVIOUS_SCHEMA_VERSION, SCHEMA_VERSION] {
            assert!(
                crate::vault::merge::is_mergeable_schema(version),
                "{version}"
            );
        }
        assert!(!crate::vault::merge::is_mergeable_schema(
            SCHEMA_VERSION + 1
        ));
    }
}
