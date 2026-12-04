//! Local restore barrier for standalone sync writers. Hardware-bound key availability
//! does not distinguish an original vault from its officially restored backup on the
//! same machine. Restore marks only the new file; it never changes the protected key
//! store or the active original. Normal sync does not merge this local table.
use super::types::err;
use super::{MembershipPurpose, Vault, VaultErrorKind, VaultResult};
use rusqlite::TransactionBehavior;

impl Vault {
    /// Whether this file requires fresh owner-confirmed standalone writer enrollment.
    /// Account-backed sync has its own authority and must not consult this barrier.
    pub fn standalone_sync_requires_enrollment(&self) -> VaultResult<bool> {
        self.conn_ref()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM standalone_sync_restore WHERE id = 1)",
                [],
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Only call after a fresh owner-confirmed standalone bootstrap/join/migration
    /// has completed authenticated server readback and protected-key persistence.
    /// Finding an existing protected item or merely exporting a migration proposal
    /// is not enrollment. The exact effective membership must match that ceremony.
    pub(crate) fn complete_standalone_sync_reenrollment(
        &mut self,
        origin: &str,
        team: &str,
        device_id: u64,
        public_key: &[u8],
    ) -> VaultResult<()> {
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let members = super::trusted_device::load_memberships(&tx, Some(team))?;
        if !members.iter().any(|m| {
            m.purposes.contains(&MembershipPurpose::Sync)
                && m.relay_url == origin
                && !m.uses_account_key()
                && m.device_id == device_id
                && m.public_key == public_key
        }) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        tx.execute("DELETE FROM standalone_sync_restore WHERE id = 1", [])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::DeviceKey;
    use crate::vault::{RelayDevice, SyncScope};
    const PASS: &str = "synthetic-standalone-restore-pass";
    const TEAM: &str = "t_7k2m5q4x3c";

    #[test]
    fn standalone_same_host_restore_blocks_only_the_copy_until_verified_reenrollment() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut original = Vault::create(&dir.path().join("original.db"), PASS).unwrap();
        original.unlock(PASS).unwrap();
        let key = DeviceKey::generate().unwrap();
        original
            .set_relay_device(&RelayDevice {
                relay_url: "https://relay.example.test".into(),
                team_id: TEAM.into(),
                device_id: 7,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().unwrap().clone(),
                created_at: 0,
                account_key: false,
            })
            .unwrap();
        original.conn_ref().unwrap().execute("INSERT INTO vault_secret(name,value,updated_at,updated_by) VALUES ('synthetic-preserved-data',?1,1,'test')", [b"SYNTH-retained".as_slice()]).unwrap();
        let backup = dir.path().join("backup.db");
        original.backup(&backup).unwrap();
        original.unlock(PASS).unwrap();
        let mut restored = Vault::restore(&backup, &dir.path().join("restored.db"), PASS).unwrap();
        restored.unlock(PASS).unwrap();
        // Both vaults can find exactly the same protected-key lookup identity on this
        // host. The extra local barrier, not key loss, is what distinguishes them.
        for vault in [&original, &restored] {
            let row = vault.relay_device().unwrap().unwrap();
            assert_eq!(row.team_id, TEAM);
            assert_eq!(row.device_id, 7);
            assert_eq!(row.public_key, key.public_key());
            let value: Vec<u8> = vault
                .conn_ref()
                .unwrap()
                .query_row(
                    "SELECT value FROM vault_secret WHERE name='synthetic-preserved-data'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(value, b"SYNTH-retained");
        }
        assert!(!original.standalone_sync_requires_enrollment().unwrap());
        assert!(restored.standalone_sync_requires_enrollment().unwrap());
        let sync = dir.path().join("delayed-sync.db");
        original
            .write_sync_copy(&sync, "synthetic-original")
            .unwrap();
        restored.merge_from(&sync, &SyncScope::vault()).unwrap();
        restored.lock().unwrap();
        restored.unlock(PASS).unwrap();
        assert!(restored.standalone_sync_requires_enrollment().unwrap());
        assert!(!original.standalone_sync_requires_enrollment().unwrap());
        assert!(
            restored
                .complete_standalone_sync_reenrollment(
                    "https://relay.example.test",
                    TEAM,
                    8,
                    key.public_key()
                )
                .is_err()
        );
        assert!(restored.standalone_sync_requires_enrollment().unwrap());
        assert!(
            restored
                .complete_standalone_sync_reenrollment(
                    "https://other.example.test",
                    TEAM,
                    7,
                    key.public_key()
                )
                .is_err()
        );
        restored
            .complete_standalone_sync_reenrollment(
                "https://relay.example.test",
                TEAM,
                7,
                key.public_key(),
            )
            .unwrap();
        assert!(!restored.standalone_sync_requires_enrollment().unwrap());
        assert!(!original.standalone_sync_requires_enrollment().unwrap());
        // Completing sync enrollment cannot reactivate phone/Watch approvals.
        let suspended: bool = restored
            .conn_ref()
            .unwrap()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM owner_approval_restore WHERE device_uuid='*')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(suspended);
    }

    #[test]
    fn standalone_restore_barrier_cannot_be_cleared_by_account_membership() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = Vault::create(&dir.path().join("account.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let key = DeviceKey::generate().unwrap();
        vault
            .set_relay_device(&RelayDevice {
                relay_url: "https://relay.example.test".into(),
                team_id: TEAM.into(),
                device_id: 7,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().unwrap().clone(),
                created_at: 0,
                account_key: false,
            })
            .unwrap();
        vault.conn_ref().unwrap().execute_batch("UPDATE relay_membership SET key_source='account',key_pkcs8=X''; INSERT INTO standalone_sync_restore VALUES(1);").unwrap();
        assert!(vault.relay_device().unwrap().unwrap().uses_account_key());
        assert!(
            vault
                .complete_standalone_sync_reenrollment(
                    "https://relay.example.test",
                    TEAM,
                    7,
                    key.public_key()
                )
                .is_err()
        );
        assert!(vault.standalone_sync_requires_enrollment().unwrap());
    }
}
