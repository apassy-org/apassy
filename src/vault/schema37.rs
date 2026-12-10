//! Schema 37 adds the expiry of a remembered answer (ADR 0025, 2026-12-04).
//! The answers stay local to this vault. Existing rows get two NULL values (Always).

use rusqlite::Transaction;

use super::answers::DAY_SECONDS;
use super::types::{VaultErrorKind, VaultResult, err};
use super::verify_expected_columns_in;

pub(super) const ANSWER_EXPIRY_SCHEMA_VERSION: i64 = 37;
pub(super) const PREVIOUS_SCHEMA_VERSION: i64 = super::schema36::PROGRAM_APPROVAL_SCHEMA_VERSION;

pub(super) const COLUMNS: [&str; 2] = [
    "SELECT expires_at, unlock_id FROM owner_answer LIMIT 0",
    "SELECT id, high_water FROM answer_clock LIMIT 0",
];

pub(super) fn add_expiry_columns(tx: &Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch(&format!(
        "ALTER TABLE owner_answer ADD COLUMN expires_at INTEGER
             CHECK (expires_at IS NULL OR
                    (typeof(expires_at) = 'integer' AND expires_at > created_at AND
                     expires_at - created_at <= {DAY_SECONDS}));
         ALTER TABLE owner_answer ADD COLUMN unlock_id BLOB
             CHECK (unlock_id IS NULL OR
                    (typeof(unlock_id) = 'blob' AND length(unlock_id) = 32 AND expires_at IS NULL));
         CREATE TABLE answer_clock (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             high_water INTEGER NOT NULL CHECK (typeof(high_water) = 'integer' AND high_water >= 0)
         );"
    ))
    .map_err(|_| err(VaultErrorKind::Storage))
}

pub(super) fn add_schema_v37(tx: &Transaction<'_>) -> VaultResult<()> {
    add_expiry_columns(tx)?;
    tx.execute_batch(&format!(
        "UPDATE vault_meta SET schema_version = {ANSWER_EXPIRY_SCHEMA_VERSION} WHERE id = 1;
         PRAGMA user_version = {ANSWER_EXPIRY_SCHEMA_VERSION};"
    ))
    .map_err(|_| err(VaultErrorKind::Storage))?;
    verify_expected_columns_in(tx, "main", ANSWER_EXPIRY_SCHEMA_VERSION)
}

/// Remove timed authority before removing its columns, including in test fixtures.
#[cfg(test)]
pub(super) fn downgrade_sql() -> String {
    let mut sql = super::schema38::downgrade_sql();
    sql.push_str(&format!(
        "DROP TABLE answer_clock;
         DELETE FROM owner_answer WHERE expires_at IS NOT NULL OR unlock_id IS NOT NULL;
         ALTER TABLE owner_answer DROP COLUMN unlock_id;
         ALTER TABLE owner_answer DROP COLUMN expires_at;
         UPDATE vault_meta SET schema_version = {PREVIOUS_SCHEMA_VERSION} WHERE id = 1;
         PRAGMA user_version = {PREVIOUS_SCHEMA_VERSION};"
    ));
    sql
}
