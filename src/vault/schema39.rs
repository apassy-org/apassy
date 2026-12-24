//! Schema version 39: the keys of this device that open with the vault (ADR 0052).
//!
//! `device_secret` keeps the account device key of Apassy Connect and the master key of
//! the node on the Mac. Before, both were Keychain items with a macOS prompt of their
//! own. The passphrase of the vault protects them now, so an unlock of Apassy is enough.
//!
//! The table is local ([`super::merge::LOCAL_TABLES`]): a sync copy has neither its rows
//! nor the table, and an adopted copy has no row. A backup is the owner's own file and
//! keeps the rows, as it keeps `relay_membership`.

use rusqlite::{OptionalExtension, Transaction};
use zeroize::Zeroizing;

use super::types::{VaultErrorKind, VaultResult, err};
use super::{Vault, agents, verify_expected_columns_in};

pub(super) const VERSION: i64 = 39;
pub(super) const COLUMNS: [&str; 1] = ["SELECT name, value, created_at FROM device_secret LIMIT 0"];

/// The longest value that a row keeps. A P-256 document of `ring` has 138 bytes.
const MAX_SECRET_BYTES: usize = 512;

/// A key of this device that the vault keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSecret {
    /// The account device key of Apassy Connect, PKCS#8.
    ConnectKey,
    /// The master key of the node, 32 bytes.
    NodeKey,
}

impl DeviceSecret {
    fn name(self) -> &'static str {
        match self {
            Self::ConnectKey => "connect-account-device-key",
            Self::NodeKey => "node-master-key",
        }
    }
}

pub(super) fn add_schema(tx: &Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch(&format!(
        "CREATE TABLE device_secret (
             name TEXT PRIMARY KEY
                 CHECK (name IN ('connect-account-device-key', 'node-master-key')),
             value BLOB NOT NULL
                 CHECK (typeof(value) = 'blob' AND length(value) BETWEEN 1 AND {MAX_SECRET_BYTES}),
             created_at INTEGER NOT NULL
         );
         UPDATE vault_meta SET schema_version = {VERSION} WHERE id = 1;
         PRAGMA user_version = {VERSION};"
    ))
    .map_err(|_| err(VaultErrorKind::Storage))?;
    verify_expected_columns_in(tx, "main", VERSION)
}

/// Remove the table from a stripped sync copy, which keeps an earlier schema.
pub(super) fn remove_local_schema_sql(schema: &str) -> String {
    format!("DROP TABLE IF EXISTS {schema}.device_secret;")
}

impl Vault {
    /// The key `secret` of this device, or `None` when this vault does not keep it.
    pub fn device_secret(&self, secret: DeviceSecret) -> VaultResult<Option<Zeroizing<Vec<u8>>>> {
        self.conn_ref()?
            .query_row(
                "SELECT value FROM device_secret WHERE name = ?1",
                [secret.name()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map(|value| value.map(Zeroizing::new))
            .map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Keep `value` as the key `secret` of this device, in place of an earlier one.
    pub fn set_device_secret(&mut self, secret: DeviceSecret, value: &[u8]) -> VaultResult<()> {
        if value.is_empty() || value.len() > MAX_SECRET_BYTES {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let now = agents::to_sql_time(agents::now_unix())?;
        self.conn_mut()?
            .execute(
                "INSERT INTO device_secret (name, value, created_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value,
                     created_at = excluded.created_at",
                rusqlite::params![secret.name(), value, now],
            )
            .map(|_| ())
            .map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Forget the key `secret` of this device. True when this vault kept one.
    pub fn delete_device_secret(&mut self, secret: DeviceSecret) -> VaultResult<bool> {
        self.conn_mut()?
            .execute("DELETE FROM device_secret WHERE name = ?1", [secret.name()])
            .map(|rows| rows > 0)
            .map_err(|_| err(VaultErrorKind::Storage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{OPEN_EXISTING, OPEN_READONLY, apply_key, close_conn};

    const PASS: &str = "synthetic-schema39-pass";

    fn vault(dir: &tempfile::TempDir) -> Vault {
        let mut vault = Vault::create(&dir.path().join("vault.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    }

    #[test]
    fn a_key_opens_only_with_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        assert!(
            vault
                .device_secret(DeviceSecret::ConnectKey)
                .unwrap()
                .is_none()
        );
        vault
            .set_device_secret(DeviceSecret::ConnectKey, &[1; 138])
            .unwrap();
        vault
            .set_device_secret(DeviceSecret::ConnectKey, &[2; 138])
            .unwrap();
        vault
            .set_device_secret(DeviceSecret::NodeKey, &[3; 32])
            .unwrap();
        vault.lock().unwrap();
        assert!(vault.device_secret(DeviceSecret::ConnectKey).is_err());
        vault.unlock(PASS).unwrap();
        let read =
            |vault: &Vault, secret| vault.device_secret(secret).unwrap().map(|key| key.to_vec());
        assert_eq!(read(&vault, DeviceSecret::ConnectKey), Some(vec![2; 138]));
        assert!(
            vault
                .delete_device_secret(DeviceSecret::ConnectKey)
                .unwrap()
        );
        assert!(
            !vault
                .delete_device_secret(DeviceSecret::ConnectKey)
                .unwrap()
        );
        assert_eq!(read(&vault, DeviceSecret::NodeKey), Some(vec![3; 32]));
        for bad in [&[][..], &[0; MAX_SECRET_BYTES + 1][..]] {
            assert!(vault.set_device_secret(DeviceSecret::NodeKey, bad).is_err());
        }
    }

    #[test]
    fn a_vault_of_schema_38_gets_the_table() {
        let dir = tempfile::tempdir().unwrap();
        let mut before = vault(&dir);
        let path = before.path().to_path_buf();
        before.lock().unwrap();
        drop(before);
        let conn = rusqlite::Connection::open_with_flags(&path, OPEN_EXISTING).unwrap();
        apply_key(&conn, PASS).unwrap();
        conn.execute_batch(&format!(
            "{} UPDATE vault_meta SET schema_version = 38 WHERE id = 1; PRAGMA user_version = 38;",
            remove_local_schema_sql("main")
        ))
        .unwrap();
        close_conn(conn).unwrap();
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        vault
            .set_device_secret(DeviceSecret::NodeKey, &[7; 32])
            .unwrap();
    }

    #[test]
    fn a_sync_copy_has_no_key_and_no_table() {
        assert!(crate::vault::merge::LOCAL_TABLES.contains(&"device_secret"));
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        vault
            .set_device_secret(DeviceSecret::ConnectKey, &[5; 138])
            .unwrap();
        let copy = dir.path().join("copy.apassy");
        vault.write_sync_copy(&copy, "Test Mac").unwrap();
        let conn = rusqlite::Connection::open_with_flags(&copy, OPEN_READONLY).unwrap();
        apply_key(&conn, PASS).unwrap();
        let tables: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'device_secret'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
        close_conn(conn).unwrap();
        assert!(
            vault
                .device_secret(DeviceSecret::ConnectKey)
                .unwrap()
                .is_some()
        );
    }
}
