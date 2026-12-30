//! Local, SQLCipher-encrypted Connect staging. Commit the key before any network write.
//! Schema 21 adds no synced data. An adopted/exported copy never carries this key.
use super::types::err;
use super::{Vault, VaultErrorKind, VaultResult};
use rusqlite::OptionalExtension;
use zeroize::Zeroizing;

pub(super) const COLUMNS: [&str; 1] = [
    "SELECT id, relay_url, team_name, device_name, key_pkcs8, team_id, device_id FROM relay_connect_pending LIMIT 0",
];

pub(super) fn add_schema(tx: &rusqlite::Transaction<'_>) -> VaultResult<()> {
    tx.execute_batch(
        "CREATE TABLE relay_connect_pending (
        id INTEGER PRIMARY KEY CHECK (id = 1), relay_url TEXT NOT NULL,
        team_name TEXT NOT NULL, device_name TEXT NOT NULL, key_pkcs8 BLOB NOT NULL,
        team_id TEXT, device_id INTEGER);
        UPDATE vault_meta SET schema_version = 21 WHERE id = 1; PRAGMA user_version = 21;",
    )
    .map_err(|_| err(VaultErrorKind::Storage))
}

/// A recoverable creation attempt. Debug never prints its key.
pub struct PendingConnect {
    pub relay_url: String,
    pub team_name: String,
    pub device_name: String,
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    pub created: Option<(String, u64)>,
}

impl std::fmt::Debug for PendingConnect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingConnect")
            .field("relay_url", &self.relay_url)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl Vault {
    pub fn pending_connect(&self) -> VaultResult<Option<PendingConnect>> {
        self.conn_ref()?.query_row(
            "SELECT relay_url, team_name, device_name, key_pkcs8, team_id, device_id FROM relay_connect_pending WHERE id = 1", [],
            |row| {
                let team: Option<String> = row.get(4)?;
                let device: Option<i64> = row.get(5)?;
                Ok(PendingConnect { relay_url: row.get(0)?, team_name: row.get(1)?, device_name: row.get(2)?,
                    key_pkcs8: Zeroizing::new(row.get(3)?), created: team.zip(device.and_then(|n| u64::try_from(n).ok())) })
            }).optional().map_err(|_| err(VaultErrorKind::Storage))
    }

    /// Insert only: an ambiguous attempt is never replaced by a fresh key or origin.
    pub fn keep_pending_connect(&mut self, pending: &PendingConnect) -> VaultResult<()> {
        self.conn_mut()?.execute(
            "INSERT INTO relay_connect_pending (id, relay_url, team_name, device_name, key_pkcs8) VALUES (1, ?1, ?2, ?3, ?4)",
            (&pending.relay_url, &pending.team_name, &pending.device_name, pending.key_pkcs8.as_slice()))
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok(())
    }

    /// Keep the response before adoption. Re-enabling uses this identity without creating a team.
    pub fn keep_connect_result(&mut self, membership: &super::RelayMembership) -> VaultResult<()> {
        let changed = self.conn_mut()?.execute(
            "UPDATE relay_connect_pending SET team_id = ?1, device_id = ?2 WHERE id = 1 AND relay_url = ?3 AND key_pkcs8 = ?4",
            (&membership.team_id, i64::try_from(membership.device_id).map_err(|_| err(VaultErrorKind::InvalidInput))?, &membership.relay_url, membership.key_pkcs8.as_slice()))
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if changed != 1 {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        Ok(())
    }
}

impl Vault {
    /// Preserve the sync version of the key when handing it to a confirmed device.
    pub fn question_key_for_handoff(&self) -> VaultResult<(super::QuestionKey, i64, String)> {
        let key = self
            .question_key()?
            .ok_or_else(|| err(VaultErrorKind::NotFound))?;
        let (at, by) = self
            .conn_ref()?
            .query_row(
                "SELECT updated_at, updated_by FROM vault_secret WHERE name = 'question-key-v1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        Ok((key, at, by))
    }

    /// Import only a QR-authenticated handoff for the same iCloud vault, after confirmed join.
    /// Keep original sync versions and never revive a removed key or row. All writes commit together.
    ///
    /// `replaces`: the device key of the questions-only membership that this pairing replaces,
    /// of this team or of another one. The caller proved that this exact key was removed: by
    /// its tombstone in this vault, or by the answer of its relay. Another key, or a
    /// membership with another purpose, is `InvalidInput`, and nothing changes.
    pub fn adopt_question_handoff(
        &mut self,
        handoff: &crate::relay::pairing::Handoff,
        membership: &super::RelayMembership,
        answer_key: &[u8],
        replaces: Option<&[u8]>,
    ) -> VaultResult<()> {
        let recipient = membership.public_key.as_slice();
        let device_id = membership.device_id;
        let invalid = || err(VaultErrorKind::InvalidInput);
        if !membership.is_valid()
            || membership.purposes
                != std::collections::BTreeSet::from([super::MembershipPurpose::Questions])
            || handoff.team_id != membership.team_id
            || handoff.v != 1
            || handoff.vault_id != self.sync_identity()?.vault_id
            || handoff.recipient != recipient
            || handoff.question_key.len() != 32
            || handoff.key_updated_at < 0
            || handoff.devices.len() > 50
            || !handoff.devices.iter().any(|d| {
                d.sign_key == recipient
                    && d.answer_key.as_deref() == Some(answer_key)
                    && d.relay_devices.get(&handoff.team_id) == Some(&device_id)
            })
        {
            return Err(invalid());
        }
        let tx = self
            .conn_mut()?
            .transaction()
            .map_err(|_| err(VaultErrorKind::Storage))?;
        for device in &handoff.devices {
            if !crate::relay::membership::valid_device_uuid(&device.uuid)
                || device.name.trim().is_empty()
                || device.name.len() > 64
                || device.name.chars().any(char::is_control)
                || device.sign_key.len() != 65
                || device.sign_key[0] != 4
                || device
                    .answer_key
                    .as_ref()
                    .is_some_and(|k| k.len() != 65 || k[0] != 4)
                || device
                    .relay_devices
                    .get(&handoff.team_id)
                    .is_none_or(|id| *id == 0 || i64::try_from(*id).is_err())
                || device.relay_devices.len() > 10
                || device.relay_devices.iter().any(|(t, id)| {
                    !super::relay_device::valid_team_id(t)
                        || *id == 0
                        || i64::try_from(*id).is_err()
                })
                || device.updated_at < 0
                || super::trusted_device::key_removed(&tx, &device.sign_key)?
                || device
                    .answer_key
                    .as_ref()
                    .is_some_and(|k| super::trusted_device::key_removed(&tx, k).unwrap_or(true))
                || super::requests::watch_keys_revoked(
                    &tx,
                    device.kind,
                    &device.sign_key,
                    device.answer_key.as_deref(),
                )?
            {
                return Err(invalid());
            }
            let deleted: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM trusted_device WHERE uuid = ?1 AND deleted_at IS NOT NULL)", [&device.uuid], |r| r.get(0)).map_err(|_| err(VaultErrorKind::Storage))?;
            if deleted {
                return Err(invalid());
            }
            let relay_devices =
                serde_json::to_string(&device.relay_devices).map_err(|_| invalid())?;
            tx.execute("INSERT INTO trusted_device (uuid, name, kind, relay_devices, sign_key, answer_key, created_at, updated_at, updated_by)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(uuid) DO UPDATE SET name=excluded.name, kind=excluded.kind, relay_devices=excluded.relay_devices,
                    sign_key=excluded.sign_key, answer_key=excluded.answer_key, updated_at=excluded.updated_at, updated_by=excluded.updated_by
                WHERE trusted_device.deleted_at IS NULL AND (trusted_device.updated_at, trusted_device.updated_by) < (excluded.updated_at, excluded.updated_by)",
                rusqlite::params![device.uuid, device.name, device.kind.as_str(), relay_devices, device.sign_key, device.answer_key,
                    i64::try_from(device.created_at).map_err(|_| invalid())?, device.updated_at, device.updated_by]).map_err(|_| err(VaultErrorKind::Storage))?;
        }
        let newer: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM vault_secret WHERE name = 'question-key-v1' AND value != ?1 AND (updated_at, updated_by) > (?2, ?3))",
            rusqlite::params![handoff.question_key.as_slice(), handoff.key_updated_at, handoff.key_updated_by], |r| r.get(0)).map_err(|_| err(VaultErrorKind::Storage))?;
        if newer {
            return Err(invalid());
        }
        tx.execute("INSERT INTO vault_secret (name, value, updated_at, updated_by) VALUES ('question-key-v1', ?1, ?2, ?3)
            ON CONFLICT(name) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by
            WHERE (vault_secret.updated_at, vault_secret.updated_by) <= (excluded.updated_at, excluded.updated_by)",
            rusqlite::params![handoff.question_key.as_slice(), handoff.key_updated_at, handoff.key_updated_by]).map_err(|_| err(VaultErrorKind::Storage))?;
        if let Some(public_key) = replaces {
            super::trusted_device::delete_removed_membership(&tx, public_key)?;
        }
        // Trust belongs to this pairing, alongside the local membership, not the
        // synced handoff. Dropping it makes a node replica use system trust on reopen.
        tx.execute("INSERT INTO relay_membership (team_id, relay_url, device_id, public_key, key_pkcs8, purposes, created_at, pin, alt)
            VALUES (?1, ?2, ?3, ?4, ?5, '[\"questions\"]', ?6, ?7, ?8)",
            rusqlite::params![membership.team_id, membership.relay_url, i64::try_from(device_id).map_err(|_| invalid())?,
                membership.public_key, membership.key_pkcs8.as_slice(), super::agents::to_sql_time(super::agents::now_unix())?,
                membership.pin, serde_json::to_string(&membership.alt).map_err(|_| invalid())?])
            .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }
}

/// Whether `id` is a sync vault ID: UUID text in lowercase (`sync::new_vault_id`).
fn valid_replica_vault_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

impl Vault {
    /// Give this new, empty vault the sync identity `vault_id` of another vault: the
    /// questions-only replica of an Apple Watch (ADR 0039 section 4), which then adopts
    /// the question handoff of that vault ([`Self::adopt_question_handoff`] checks the
    /// identity). The replica never syncs, so it never meets a copy of that vault.
    ///
    /// Refused (`InvalidInput`) unless the vault holds no item, no relay membership (relay
    /// sync is one too) and no question key, and was never pushed (generation 0). All
    /// checks and the change are in one transaction.
    pub fn adopt_replica_identity(&mut self, vault_id: &str) -> VaultResult<()> {
        let invalid = || err(VaultErrorKind::InvalidInput);
        if !valid_replica_vault_id(vault_id) {
            return Err(invalid());
        }
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| err(VaultErrorKind::Storage))?;
        let (identity, digest) = super::sync::read_sync_row(&tx, "main")?;
        if identity.generation != 0
            || identity.pushed_at.is_some()
            || !identity.pushed_by.is_empty()
            || digest.is_some()
        {
            return Err(invalid());
        }
        let used: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM item)
                    OR EXISTS(SELECT 1 FROM relay_membership)
                    OR EXISTS(SELECT 1 FROM vault_secret WHERE name = 'question-key-v1')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| err(VaultErrorKind::Storage))?;
        if used {
            return Err(invalid());
        }
        tx.execute(
            "UPDATE sync_meta SET vault_id = ?1 WHERE id = 1",
            [vault_id],
        )
        .map_err(|_| err(VaultErrorKind::Storage))?;
        tx.commit().map_err(|_| err(VaultErrorKind::Storage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schema20_upgrades_without_recreating_existing_scopes_or_a_pending_identity() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("synthetic-schema20.apassy");
        let pass = "synthetic-connect-migration";
        let mut vault = Vault::create(&file, pass).unwrap();
        vault.unlock(pass).unwrap();
        vault.lock().unwrap();
        let conn = rusqlite::Connection::open(&file).unwrap();
        conn.pragma_update(None, "key", pass).unwrap();
        #[cfg(feature = "insecure-test-kdf")]
        crate::vault::test_kdf::match_vault_kdf(&conn).unwrap();
        conn.execute_batch(&super::super::schema27::downgrade_to_25_sql())
            .unwrap();
        conn.execute_batch(super::super::access_once::DOWNGRADE_TO_21_SQL)
            .unwrap();
        conn.execute_batch("ALTER TABLE owner_answer DROP COLUMN includes_codes; ALTER TABLE owner_answer DROP COLUMN includes_values; DROP TABLE relay_connect_pending; UPDATE vault_meta SET schema_version=20; PRAGMA user_version=20;").unwrap();
        conn.close().unwrap();
        vault.unlock(pass).unwrap();
        assert!(vault.pending_connect().unwrap().is_none());
        let version: i64 = vault
            .conn_ref()
            .unwrap()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, super::super::types::SCHEMA_VERSION);
        let count: i64 = vault
            .conn_ref()
            .unwrap()
            .query_row("SELECT count(*) FROM bouncer_scope", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    const REPLICA_PASS: &str = "synthetic-replica-pass";
    const REPLICA_ID: &str = "0f1e2d3c-4b5a-4968-8776-655443322110";

    fn new_vault(dir: &tempfile::TempDir, name: &str) -> Vault {
        let mut vault = Vault::create(&dir.path().join(name), REPLICA_PASS).unwrap();
        vault.unlock(REPLICA_PASS).unwrap();
        vault
    }

    #[test]
    fn an_empty_vault_takes_the_identity_of_the_vault_it_answers_for() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = new_vault(&dir, "synthetic-replica.apassy");
        let before = vault.sync_identity().unwrap();
        assert_ne!(before.vault_id, REPLICA_ID);
        vault.adopt_replica_identity(REPLICA_ID).unwrap();
        let after = vault.sync_identity().unwrap();
        assert_eq!(after.vault_id, REPLICA_ID);
        assert_eq!(after.generation, 0);
        // The identity stays after a lock.
        vault.lock().unwrap();
        vault.unlock(REPLICA_PASS).unwrap();
        assert_eq!(vault.sync_identity().unwrap().vault_id, REPLICA_ID);
    }

    #[test]
    fn a_used_vault_or_a_bad_id_keeps_its_identity() {
        use crate::contracts::CredentialKind;
        use crate::vault::{Field, ItemDraft, SecretValue};
        let dir = tempfile::tempdir().unwrap();
        let refused = |vault: &mut Vault, id: &str| {
            let before = vault.sync_identity().unwrap().vault_id;
            assert_eq!(
                vault.adopt_replica_identity(id).unwrap_err().kind(),
                VaultErrorKind::InvalidInput,
                "{id}"
            );
            assert_eq!(vault.sync_identity().unwrap().vault_id, before);
        };
        let mut fresh = new_vault(&dir, "synthetic-fresh.apassy");
        for bad in [
            "",
            "0F1E2D3C-4B5A-4968-8776-655443322110",
            "0f1e2d3c4b5a49688776655443322110",
            "0f1e2d3c-4b5a-4968-8776-65544332211",
            "../../0f1e2d3c-4b5a-4968-8776-6554433",
        ] {
            refused(&mut fresh, bad);
        }
        let mut with_item = new_vault(&dir, "synthetic-item.apassy");
        with_item
            .add(ItemDraft {
                title: "Synthetic login".into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: vec![],
                fields: vec![Field {
                    name: "token".into(),
                    value: SecretValue::new("SYNTHETIC-NOT-A-LIVE-KEY-0039".into()),
                    secret: true,
                }],
            })
            .unwrap();
        refused(&mut with_item, REPLICA_ID);
        let mut member = new_vault(&dir, "synthetic-member.apassy");
        let key = crate::sync::DeviceKey::generate().unwrap();
        member
            .add_relay_membership(&super::super::RelayMembership {
                team_id: "t_7k2m5q4x3c".to_owned(),
                relay_url: "https://relay.example.test".to_owned(),
                device_id: 2,
                public_key: key.public_key().to_vec(),
                key_pkcs8: key.pkcs8().unwrap().clone(),
                purposes: std::collections::BTreeSet::from([
                    super::super::MembershipPurpose::Questions,
                ]),
                created_at: 0,
                pin: None,
                alt: Vec::new(),
            })
            .unwrap();
        refused(&mut member, REPLICA_ID);
        let mut pushed = new_vault(&dir, "synthetic-pushed.apassy");
        pushed
            .write_sync_copy(&dir.path().join("synthetic-push.db"), "Synthetic Mac")
            .unwrap();
        refused(&mut pushed, REPLICA_ID);
    }

    // ---- The pairing that replaces a removed one. ----

    const HOSTED: &str = "t_7k2m5q4x3c";
    const NODE: &str = "t_n5d2t3m4x7";

    fn membership(
        team: &str,
        key: &crate::sync::DeviceKey,
        purposes: &[super::super::MembershipPurpose],
    ) -> super::super::RelayMembership {
        super::super::RelayMembership {
            team_id: team.to_owned(),
            relay_url: "https://relay.example.test".to_owned(),
            device_id: 2,
            public_key: key.public_key().to_vec(),
            key_pkcs8: key.pkcs8().unwrap().clone(),
            purposes: purposes.iter().copied().collect(),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        }
    }

    /// The handoff of the Mac for the device `key` of `team`, with its answer key.
    fn handoff(
        vault: &Vault,
        team: &str,
        key: &crate::sync::DeviceKey,
        answer: &[u8],
    ) -> crate::relay::pairing::Handoff {
        crate::relay::pairing::Handoff {
            v: 1,
            vault_id: vault.sync_identity().unwrap().vault_id,
            team_id: team.to_owned(),
            recipient: key.public_key().to_vec(),
            question_key: Zeroizing::new(vec![7; 32]),
            key_updated_at: 5,
            key_updated_by: "mac".to_owned(),
            devices: vec![crate::vault::TrustedDevice {
                uuid: "7a2d1f3b-4c5e-4f60-9a1b-2c3d4e5f6a7b".to_owned(),
                name: "Synthetic iPhone".to_owned(),
                kind: crate::vault::TrustedDeviceKind::Iphone,
                relay_devices: [(team.to_owned(), 2)].into_iter().collect(),
                sign_key: key.public_key().to_vec(),
                answer_key: Some(answer.to_vec()),
                created_at: 1,
                updated_at: 1,
                updated_by: "mac".to_owned(),
            }],
        }
    }

    #[test]
    fn a_new_pairing_replaces_only_the_questions_membership_of_the_proved_key() {
        use super::super::MembershipPurpose::{Questions, Sync};
        use crate::sync::DeviceKey;
        let dir = tempfile::tempdir().unwrap();
        let answer = DeviceKey::generate().unwrap();
        for (at, team) in [HOSTED, NODE].into_iter().enumerate() {
            let mut vault = new_vault(&dir, &format!("synthetic-replace-{at}.apassy"));
            let old = DeviceKey::generate().unwrap();
            let new = DeviceKey::generate().unwrap();
            vault
                .add_relay_membership(&membership(HOSTED, &old, &[Questions]))
                .unwrap();
            let next = membership(team, &new, &[Questions]);
            let given = handoff(&vault, team, &new, answer.public_key());
            let key_of = |vault: &Vault| {
                let kept = vault.relay_memberships().unwrap();
                assert_eq!(kept.len(), 1);
                (kept[0].team_id.clone(), kept[0].public_key.clone())
            };
            let old_kept = (HOSTED.to_owned(), old.public_key().to_vec());
            let refused = |vault: &mut Vault, key: &[u8]| {
                let handed =
                    vault.adopt_question_handoff(&given, &next, answer.public_key(), Some(key));
                assert_eq!(handed.unwrap_err().kind(), VaultErrorKind::InvalidInput);
                let plain = vault.replace_removed_membership(key, &next);
                assert_eq!(plain.unwrap_err().kind(), VaultErrorKind::InvalidInput);
                assert_eq!(key_of(vault), old_kept);
                assert!(vault.trusted_devices().unwrap().is_empty());
                assert!(vault.question_key().unwrap().is_none());
            };
            // Another key than the proved one, also the new one.
            refused(&mut vault, new.public_key());
            refused(&mut vault, answer.public_key());
            // The right key, but the membership carries the sync of the vault.
            for purposes in [&[Questions, Sync][..], &[Sync][..]] {
                vault
                    .set_membership_purposes(HOSTED, &purposes.iter().copied().collect())
                    .unwrap();
                refused(&mut vault, old.public_key());
            }
            vault
                .set_membership_purposes(HOSTED, &[Questions].into_iter().collect())
                .unwrap();
            // A handoff that fails its checks keeps the old membership.
            let mut foreign = handoff(&vault, team, &new, answer.public_key());
            foreign.vault_id = REPLICA_ID.to_owned();
            assert!(
                vault
                    .adopt_question_handoff(
                        &foreign,
                        &next,
                        answer.public_key(),
                        Some(old.public_key())
                    )
                    .is_err()
            );
            assert_eq!(key_of(&vault), old_kept);
            // The new membership cannot be stored: the deletion goes back too.
            let mut bad = membership(team, &new, &[Questions]);
            bad.device_id = 0;
            assert!(
                vault
                    .replace_removed_membership(old.public_key(), &bad)
                    .is_err()
            );
            assert_eq!(key_of(&vault), old_kept);
            // The proved key, of the same team or of another one.
            vault
                .adopt_question_handoff(&given, &next, answer.public_key(), Some(old.public_key()))
                .unwrap();
            let now = (team.to_owned(), new.public_key().to_vec());
            assert_eq!(key_of(&vault), now);
            // And back on the plain path.
            let third = DeviceKey::generate().unwrap();
            vault
                .replace_removed_membership(
                    new.public_key(),
                    &membership(HOSTED, &third, &[Questions]),
                )
                .unwrap();
            assert_eq!(
                key_of(&vault),
                (HOSTED.to_owned(), third.public_key().to_vec())
            );
        }
    }
}
