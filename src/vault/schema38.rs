//! Schema 38: immutable, synced owner-approval suite enrollment. Older readers reject
//! this schema. A legacy snapshot cannot remove an enrollment; revocation remains in
//! trusted_device. A restored backup retains every enrollment present in that backup.
//! Separate local restore barriers suspend remote approvals and standalone sync until
//! their respective fresh owner-confirmed enrollment completes; neither barrier syncs.
use super::types::{VaultErrorKind, VaultResult, err};
use rusqlite::{Connection, Transaction};
pub(super) const OWNER_APPROVAL_SCHEMA_VERSION: i64 = 38;
pub(super) const COLUMNS: [&str; 3] = [
    "SELECT device_uuid, enrollment, sign_key, answer_key, kind FROM owner_approval_key LIMIT 0",
    "SELECT device_uuid FROM owner_approval_restore LIMIT 0",
    "SELECT id FROM standalone_sync_restore LIMIT 0",
];
pub(super) fn add_schema_v38(tx: &Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch(
        "CREATE TABLE owner_approval_key (
      device_uuid TEXT PRIMARY KEY NOT NULL,
      enrollment TEXT NOT NULL,
      sign_key BLOB NOT NULL CHECK(length(sign_key) = 65),
      answer_key BLOB NOT NULL CHECK(length(answer_key) = 65),
      kind TEXT NOT NULL CHECK(kind IN ('iphone', 'watch'))
    );
    CREATE TABLE owner_approval_restore (device_uuid TEXT PRIMARY KEY NOT NULL);
    CREATE TABLE standalone_sync_restore (id INTEGER PRIMARY KEY CHECK(id = 1));
    UPDATE vault_meta SET schema_version = 38 WHERE id = 1;
    PRAGMA user_version = 38;",
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    super::verify_expected_columns_in(tx, "main", OWNER_APPROVAL_SCHEMA_VERSION)
}
/// The unpublished candidate also used version 37. Accept only either complete
/// layout; guessing from the version alone could silently omit synced authority.
/// Mixed and partial shapes fail before a migration or a sync can change anything.
pub(super) fn is_dev37(conn: &Connection, schema: &str) -> VaultResult<bool> {
    let unsupported = |_| err(VaultErrorKind::UnsupportedSchema);
    let pq_tables: i64 = conn.query_row(
        &format!("SELECT count(*) FROM {schema}.sqlite_master WHERE type = 'table' AND name IN ('owner_approval_key', 'owner_approval_restore', 'standalone_sync_restore')"),
        [], |row| row.get(0),
    ).map_err(unsupported)?;
    let clock: i64 = conn.query_row(
        &format!("SELECT count(*) FROM {schema}.sqlite_master WHERE type = 'table' AND name = 'answer_clock'"),
        [], |row| row.get(0),
    ).map_err(unsupported)?;
    let mut stmt = conn
        .prepare(&format!("PRAGMA {schema}.table_info(owner_answer)"))
        .map_err(unsupported)?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(unsupported)?;
    let mut expiry_columns = 0;
    for name in names {
        if matches!(
            name.map_err(unsupported)?.as_str(),
            "expires_at" | "unlock_id"
        ) {
            expiry_columns += 1;
        }
    }
    let (dev, columns): (bool, &[&str]) = match (pq_tables, clock, expiry_columns) {
        (3, 0, 0) => (true, &COLUMNS),
        (0, 1, 2) => (false, &super::schema37::COLUMNS),
        _ => return Err(err(VaultErrorKind::UnsupportedSchema)),
    };
    for sql in columns {
        let sql = sql.replacen(" FROM ", &format!(" FROM {schema}."), 1);
        drop(conn.prepare(&sql).map_err(unsupported)?);
    }
    Ok(dev)
}

pub(super) fn has_owner_approval_schema(
    conn: &Connection,
    schema: &str,
    version: i64,
) -> VaultResult<bool> {
    if version >= OWNER_APPROVAL_SCHEMA_VERSION {
        Ok(true)
    } else if version == super::schema37::ANSWER_EXPIRY_SCHEMA_VERSION {
        is_dev37(conn, schema)
    } else {
        Ok(false)
    }
}

/// Keep all candidate authority and restore barriers in place. The caller owns an
/// immediate transaction, so failure also rolls back the added upstream columns.
pub(super) fn migrate_dev37(tx: &Transaction<'_>) -> VaultResult<()> {
    super::schema37::add_expiry_columns(tx)?;
    tx.execute_batch(
        "UPDATE vault_meta SET schema_version = 38 WHERE id = 1;
         PRAGMA user_version = 38;",
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    super::verify_expected_columns_in(tx, "main", OWNER_APPROVAL_SCHEMA_VERSION)
}

/// Fixture-only rollback refuses to erase an activation, even for an older reader.
#[cfg(test)]
pub(super) fn downgrade_sql() -> String {
    "CREATE TEMP TABLE no_active_approval (n INTEGER CHECK(n = 0));
     INSERT INTO no_active_approval SELECT (SELECT count(*) FROM owner_approval_key) + (SELECT count(*) FROM owner_approval_restore WHERE device_uuid = '*') + (SELECT count(*) FROM standalone_sync_restore);
     DROP TABLE no_active_approval;
     DROP TABLE owner_approval_key;
     DROP TABLE owner_approval_restore;
     DROP TABLE standalone_sync_restore;
     UPDATE vault_meta SET schema_version = 37 WHERE id = 1;
     PRAGMA user_version = 37;"
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{OPEN_EXISTING, Vault, apply_key, close_conn};
    use std::path::Path;

    const PASS: &str = "synthetic-schema38-pass";
    // Reproduce the actual unpublished candidate's layout, leaving its authority
    // tables intact. This is a fixture conversion, never a production downgrade.
    const DEV37: &str = "DROP TABLE answer_clock;
        ALTER TABLE owner_answer DROP COLUMN unlock_id;
        ALTER TABLE owner_answer DROP COLUMN expires_at;
        UPDATE vault_meta SET schema_version = 37 WHERE id = 1;
        PRAGMA user_version = 37;";

    fn raw(path: &Path) -> Connection {
        let conn = Connection::open_with_flags(path, OPEN_EXISTING).unwrap();
        apply_key(&conn, PASS).unwrap();
        conn
    }

    fn enrollment(conn: &Connection) {
        conn.execute(
            "INSERT INTO owner_approval_key VALUES ('phone', 'synthetic-enrollment', ?1, ?2, 'iphone')",
            rusqlite::params![vec![1u8; 65], vec![2u8; 65]],
        ).unwrap();
    }

    fn assert_enrollment(conn: &Connection) {
        let row: (String, Vec<u8>, Vec<u8>, String) = conn.query_row(
            "SELECT enrollment, sign_key, answer_key, kind FROM owner_approval_key WHERE device_uuid = 'phone'",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).unwrap();
        assert_eq!(
            row,
            (
                "synthetic-enrollment".into(),
                vec![1u8; 65],
                vec![2u8; 65],
                "iphone".into()
            )
        );
    }

    #[test]
    fn candidate37_migrates_without_losing_enrollment_or_restore_barriers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.db");
        drop(Vault::create(&path, PASS).unwrap());
        let conn = raw(&path);
        enrollment(&conn);
        conn.execute_batch(
            "INSERT INTO owner_approval_restore VALUES ('*'), ('phone');
            INSERT INTO standalone_sync_restore VALUES (1);",
        )
        .unwrap();
        conn.execute_batch(DEV37).unwrap();
        assert!(is_dev37(&conn, "main").unwrap());
        let digest = crate::vault::sync::content_digest(&conn, "main").unwrap();
        close_conn(conn).unwrap();

        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        let conn = vault.conn_ref().unwrap();
        assert_eq!(super::super::read_user_version(conn).unwrap(), 38);
        assert_enrollment(conn);
        assert_eq!(
            conn.query_row("SELECT count(*) FROM owner_approval_restore", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM standalone_sync_restore", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        super::super::verify_expected_columns(conn, 38).unwrap();
        assert_eq!(
            crate::vault::sync::content_digest(conn, "main").unwrap(),
            digest
        );
    }

    #[test]
    fn candidate37_sync_checks_and_merges_its_enrollment_without_rewriting_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.db");
        let copy = dir.path().join("candidate-sync.db");
        let mut vault = Vault::create(&path, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        enrollment(vault.conn_ref().unwrap());
        vault.write_sync_copy(&copy, "synthetic").unwrap();
        let conn = raw(&copy);
        let digest = crate::vault::sync::content_digest(&conn, "main").unwrap();
        conn.execute_batch(DEV37).unwrap();
        assert_eq!(
            crate::vault::sync::content_digest(&conn, "main").unwrap(),
            digest
        );
        close_conn(conn).unwrap();
        let original = std::fs::read(&copy).unwrap();
        vault
            .conn_ref()
            .unwrap()
            .execute("DELETE FROM owner_approval_key", [])
            .unwrap();
        vault
            .merge_from(&copy, &crate::vault::SyncScope::vault())
            .unwrap();
        assert_enrollment(vault.conn_ref().unwrap());
        assert_eq!(std::fs::read(&copy).unwrap(), original);
    }

    #[test]
    fn partial_or_mixed37_layouts_are_refused_without_changes() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local.db");
        let mut vault = Vault::create(&local, PASS).unwrap();
        vault.unlock(PASS).unwrap();
        for (index, conversion) in [
            // Both complete layouts under 37 are ambiguous.
            "UPDATE vault_meta SET schema_version = 37; PRAGMA user_version = 37;".to_owned(),
            format!("{DEV37} DROP TABLE standalone_sync_restore;"),
            format!("{} DROP TABLE answer_clock;", downgrade_sql()),
            format!(
                "{} ALTER TABLE owner_answer DROP COLUMN unlock_id;",
                downgrade_sql()
            ),
        ]
        .iter()
        .enumerate()
        {
            let path = dir.path().join(format!("invalid-{index}.db"));
            vault.write_sync_copy(&path, "synthetic").unwrap();
            let conn = raw(&path);
            conn.execute_batch(conversion).unwrap();
            close_conn(conn).unwrap();
            let original = std::fs::read(&path).unwrap();
            let mut invalid = Vault::open(&path).unwrap();
            assert_eq!(
                invalid.unlock(PASS).unwrap_err().kind(),
                VaultErrorKind::UnsupportedSchema
            );
            drop(invalid);
            assert_eq!(
                vault
                    .merge_from(&path, &crate::vault::SyncScope::vault())
                    .unwrap_err()
                    .kind(),
                VaultErrorKind::UnsupportedSchema
            );
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
    }

    #[test]
    fn failed_candidate37_migration_rolls_back_expiry_and_keeps_authority() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("candidate.db");
        drop(Vault::create(&path, PASS).unwrap());
        let conn = raw(&path);
        enrollment(&conn);
        conn.execute_batch(DEV37).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER reject38 BEFORE UPDATE OF schema_version ON vault_meta
            WHEN NEW.schema_version = 38 BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
        close_conn(conn).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        assert_eq!(
            vault.unlock(PASS).unwrap_err().kind(),
            VaultErrorKind::Storage
        );
        drop(vault);
        let conn = raw(&path);
        assert_eq!(super::super::read_user_version(&conn).unwrap(), 37);
        assert!(is_dev37(&conn, "main").unwrap());
        assert_enrollment(&conn);
        close_conn(conn).unwrap();
    }
}
