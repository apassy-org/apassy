//! Schema 37: immutable, synced owner-approval suite enrollment. Older readers reject
//! this schema. A legacy snapshot cannot remove an enrollment; revocation remains in
//! trusted_device. A restored backup retains every enrollment present in that backup.
use super::types::{VaultErrorKind, VaultResult, err};
use rusqlite::Transaction;
pub(super) const OWNER_APPROVAL_SCHEMA_VERSION: i64 = 37;
pub(super) const COLUMNS: [&str; 2] = [
    "SELECT device_uuid, enrollment, sign_key, answer_key, kind FROM owner_approval_key LIMIT 0",
    "SELECT device_uuid FROM owner_approval_restore LIMIT 0",
];
pub(super) fn add_schema_v37(tx: &Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch(
        "CREATE TABLE owner_approval_key (
      device_uuid TEXT PRIMARY KEY NOT NULL,
      enrollment TEXT NOT NULL,
      sign_key BLOB NOT NULL CHECK(length(sign_key) = 65),
      answer_key BLOB NOT NULL CHECK(length(answer_key) = 65),
      kind TEXT NOT NULL CHECK(kind IN ('iphone', 'watch'))
    );
    CREATE TABLE owner_approval_restore (device_uuid TEXT PRIMARY KEY NOT NULL);
    UPDATE vault_meta SET schema_version = 37 WHERE id = 1;
    PRAGMA user_version = 37;",
    )
    .map_err(|_| err(VaultErrorKind::Storage))?;
    super::verify_expected_columns_in(tx, "main", OWNER_APPROVAL_SCHEMA_VERSION)
}
/// Fixture-only rollback refuses to erase an activation, even for an older reader.
#[cfg(test)]
pub(super) fn downgrade_sql() -> String {
    "CREATE TEMP TABLE no_active_approval (n INTEGER CHECK(n = 0));
     INSERT INTO no_active_approval SELECT (SELECT count(*) FROM owner_approval_key) + (SELECT count(*) FROM owner_approval_restore WHERE device_uuid = '*');
     DROP TABLE no_active_approval;
     DROP TABLE owner_approval_key;
     DROP TABLE owner_approval_restore;
     UPDATE vault_meta SET schema_version = 36 WHERE id = 1;
     PRAGMA user_version = 36;"
        .into()
}
