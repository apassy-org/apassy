//! The question key of the vault (stage 5, contract relay-questions-v1 section 5.1).
//!
//! The key seals the questions and the answers that go through the relay. It is 32
//! random bytes in the synced `vault_secret` row `question-key-v1`, so every device that
//! holds the vault gets it through its sync, and the row merges last-writer-wins by
//! `(updated_at, updated_by)` like the other rows of `vault_secret`. The first Mac that
//! turns "Send questions through the relay" on makes it ([`Vault::ensure_question_key`]).
//!
//! The key never leaves the vault in clear: it is never sent to the relay, never logged,
//! and lives in a [`Zeroizing`] buffer while Apassy holds it. The wire names it by its
//! `key_id` ([`question_key_id`]). Removing a trusted device writes a new key
//! ([`Vault::remove_trusted_device_and_rotate`]) in the same transaction as the removal,
//! so no commit has the removal without the new key; the questions already posted keep
//! the key that sealed them in the memory of the asking Mac until they end.
//!
//! **Relay revocations.** A removed device keeps, in its removed row, the device number
//! that it had in each relay team. A number left there is a revocation on that relay that
//! no relay confirmed yet ([`Vault::pending_relay_revocations`]): the app revokes the
//! device until the relay confirms it (a `2xx` of `DELETE /v1/devices/{id}`, or an owner
//! of the team that no longer sees it live; a `404` alone is no confirmation) and only
//! then takes the number out ([`Vault::confirm_relay_revocation`]). The record is in the
//! synced row, so it survives a quit or a failed call, and any Mac of the team can finish
//! it; a retry is idempotent. A number or key that a live trusted device holds is never a
//! pending revocation.

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use super::types::{VaultErrorKind, VaultResult, err};
use super::{TrustedDeviceKind, Vault};

/// The `vault_secret` row of the question key.
pub const QUESTION_KEY_NAME: &str = "question-key-v1";
/// The `vault_secret` row that names the questions team of the vault (its team ID), so a
/// second Mac joins that team instead of making another one.
pub const QUESTIONS_TEAM_NAME: &str = "questions-team-v1";
/// The length of the question key.
pub const QUESTION_KEY_BYTES: usize = 32;

/// A relay revocation that no relay confirmed yet: the removed trusted device `uuid`
/// still has the device number `relay_device_id` in the relay team `team_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRelayRevocation {
    pub uuid: String,
    pub name: String,
    pub kind: TrustedDeviceKind,
    /// The relay key of the removed device.
    pub sign_key: Vec<u8>,
    pub team_id: String,
    pub relay_device_id: u64,
}

/// The question key: 32 bytes, erased on drop. Debug is redacted.
#[derive(Clone)]
pub struct QuestionKey(Zeroizing<[u8; QUESTION_KEY_BYTES]>);

impl std::fmt::Debug for QuestionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuestionKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl QuestionKey {
    /// A key from its bytes, for a test vector or a key that a device already holds.
    pub fn from_bytes(bytes: [u8; QUESTION_KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The key bytes. Never print them.
    pub fn bytes(&self) -> &[u8; QUESTION_KEY_BYTES] {
        &self.0
    }

    /// The name of the key on the wire: `hex(SHA-256(key)[0..8])`.
    pub fn key_id(&self) -> String {
        question_key_id(self.bytes())
    }
}

/// `hex(SHA-256(key)[0..8])`: 16 lowercase hex characters.
pub fn question_key_id(key: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, key);
    super::to_hex(&digest.as_ref()[..8])
}

fn storage<E>(_: E) -> super::VaultError {
    err(VaultErrorKind::Storage)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// The stored key, or `None`. A row of another length is `Storage`.
fn read_key(conn: &Connection) -> VaultResult<Option<(QuestionKey, i64)>> {
    let row: Option<(Vec<u8>, i64)> = conn
        .query_row(
            "SELECT value, updated_at FROM vault_secret WHERE name = ?1",
            [QUESTION_KEY_NAME],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(storage)?;
    let Some((value, updated_at)) = row else {
        return Ok(None);
    };
    let value = Zeroizing::new(value);
    let bytes: [u8; QUESTION_KEY_BYTES] = value
        .as_slice()
        .try_into()
        .map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(Some((QuestionKey::from_bytes(bytes), updated_at)))
}

/// The version (`updated_at`) of the stored key row, without reading the key: a rotation
/// needs only the version, so a damaged key never blocks one.
fn key_version(conn: &Connection) -> VaultResult<Option<i64>> {
    conn.query_row(
        "SELECT updated_at FROM vault_secret WHERE name = ?1",
        [QUESTION_KEY_NAME],
        |row| row.get(0),
    )
    .optional()
    .map_err(storage)
}

/// Write `key` as a new version of the row after `previous`, by this device.
fn write_key(conn: &Connection, key: &QuestionKey, previous: Option<i64>) -> VaultResult<()> {
    write_secret(conn, QUESTION_KEY_NAME, key.bytes().as_slice(), previous)
}

/// Write the `vault_secret` row `name` as a new version after `previous`, by this device.
pub(super) fn write_secret(
    conn: &Connection,
    name: &str,
    value: &[u8],
    previous: Option<i64>,
) -> VaultResult<()> {
    let device: Option<String> = conn
        .query_row(
            "SELECT device_id FROM sync_device WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(storage)?;
    let at = match previous {
        Some(previous) => now_ms().max(previous.saturating_add(1)),
        None => now_ms(),
    };
    conn.execute(
        "INSERT INTO vault_secret (name, value, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(name) DO UPDATE SET value = excluded.value,
             updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        rusqlite::params![name, value, at, device.unwrap_or_default()],
    )
    .map_err(storage)?;
    Ok(())
}

fn random_key() -> VaultResult<QuestionKey> {
    let mut bytes = Zeroizing::new([0u8; QUESTION_KEY_BYTES]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| err(VaultErrorKind::Storage))?;
    Ok(QuestionKey(bytes))
}

impl Vault {
    /// The question key of the vault, or `None` when no Mac made one yet.
    pub fn question_key(&self) -> VaultResult<Option<QuestionKey>> {
        Ok(read_key(self.conn_ref()?)?.map(|(key, _)| key))
    }

    /// The question key; a new random key when the vault has none.
    pub fn ensure_question_key(&mut self) -> VaultResult<QuestionKey> {
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if let Some((key, _)) = read_key(&tx)? {
            return Ok(key);
        }
        let key = random_key()?;
        write_key(&tx, &key, None)?;
        tx.commit().map_err(storage)?;
        Ok(key)
    }

    /// Write a new random question key, also when the vault has none or its key is
    /// damaged. A new question uses it; the devices get it through the sync.
    pub fn rotate_question_key(&mut self) -> VaultResult<QuestionKey> {
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let previous = key_version(&tx)?;
        let key = random_key()?;
        write_key(&tx, &key, previous)?;
        tx.commit().map_err(storage)?;
        Ok(key)
    }

    /// The team ID of the questions team of the vault, when a Mac made or joined one
    /// (`vault_secret` row [`QUESTIONS_TEAM_NAME`]). A row of a bad shape is no team.
    pub fn questions_team(&self) -> VaultResult<Option<String>> {
        let value: Option<Vec<u8>> = self
            .conn_ref()?
            .query_row(
                "SELECT value FROM vault_secret WHERE name = ?1",
                [QUESTIONS_TEAM_NAME],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        Ok(value
            .and_then(|value| String::from_utf8(value).ok())
            .filter(|team| super::relay_device::valid_team_id(team)))
    }

    /// Name `team_id` as the questions team of the vault. The same team changes nothing.
    /// `InvalidInput`: a team ID of a bad shape.
    pub fn set_questions_team(&mut self, team_id: &str) -> VaultResult<()> {
        if !super::relay_device::valid_team_id(team_id) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        if self.questions_team()?.as_deref() == Some(team_id) {
            return Ok(());
        }
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let previous: Option<i64> = tx
            .query_row(
                "SELECT updated_at FROM vault_secret WHERE name = ?1",
                [QUESTIONS_TEAM_NAME],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        write_secret(&tx, QUESTIONS_TEAM_NAME, team_id.as_bytes(), previous)?;
        tx.commit().map_err(storage)
    }

    /// Remove a trusted device (Settings > Devices) and, when it was live and the vault
    /// has a question key, write a new key: the removed device cannot read the next
    /// questions. Returns whether a live device was removed.
    ///
    /// The removal and the new key are one immediate transaction: when the key cannot be
    /// written, the device stays live and nothing changes, so a removed device never
    /// keeps the key of the next questions. The new key needs only the version of the
    /// stored row, never its value: a damaged key is replaced in the same commit, so it
    /// never keeps a compromised device live. Its relay device numbers stay in the
    /// removed row as pending relay revocations ([`Vault::pending_relay_revocations`]).
    pub fn remove_trusted_device_and_rotate(&mut self, uuid: &str) -> VaultResult<bool> {
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if !super::trusted_device::tombstone_device(&tx, uuid)? {
            return Ok(false);
        }
        if let Some(previous) = key_version(&tx)? {
            write_key(&tx, &random_key()?, Some(previous))?;
        }
        tx.commit().map_err(storage)?;
        Ok(true)
    }

    /// The removed trusted devices whose device in the relay team `team_id` no relay
    /// confirmed revoked yet, by removal time and UUID. A number that a live trusted
    /// device holds in that team, or a removed row with the relay key of a live device,
    /// is never a pending revocation: revoking it would revoke the live device. A removed
    /// row that cannot be read is left out, and the others stay
    /// ([`Vault::unreadable_removed_devices`]).
    pub fn pending_relay_revocations(
        &self,
        team_id: &str,
    ) -> VaultResult<Vec<PendingRelayRevocation>> {
        let conn = self.conn_ref()?;
        let live = self.trusted_devices()?;
        let held: BTreeSet<u64> = live
            .iter()
            .filter_map(|device| device.relay_devices.get(team_id).copied())
            .collect();
        let live_keys: BTreeSet<&[u8]> = live.iter().map(|d| d.sign_key.as_slice()).collect();
        let (removed, _) = super::trusted_device::removed_devices(conn)?;
        Ok(removed
            .into_iter()
            .filter_map(|device| {
                let relay_device_id = *device.relay_devices.get(team_id)?;
                if held.contains(&relay_device_id) || live_keys.contains(device.sign_key.as_slice())
                {
                    return None;
                }
                Some(PendingRelayRevocation {
                    uuid: device.uuid,
                    name: device.name,
                    kind: device.kind,
                    sign_key: device.sign_key,
                    team_id: team_id.to_owned(),
                    relay_device_id,
                })
            })
            .collect())
    }

    /// The device number in the relay team `team_id` that the removed trusted device
    /// `uuid` still names, also one that is no pending revocation because a live device
    /// holds it. `None`: no removed device `uuid`, or no number of that team left.
    pub fn removed_relay_number(&self, uuid: &str, team_id: &str) -> VaultResult<Option<u64>> {
        Ok(super::trusted_device::removed_devices(self.conn_ref()?)?
            .0
            .into_iter()
            .find(|device| device.uuid == uuid)
            .and_then(|device| device.relay_devices.get(team_id).copied()))
    }

    /// How many removed trusted devices cannot be read (a value or a kind of a bad
    /// shape). They are left out of [`Vault::pending_relay_revocations`]: their relay
    /// revocation is skipped, and the others still go.
    pub fn unreadable_removed_devices(&self) -> VaultResult<usize> {
        Ok(super::trusted_device::removed_devices(self.conn_ref()?)?.1)
    }

    /// The relay of the team `team_id` confirmed that the device `relay_device_id` of the
    /// removed trusted device `uuid` is revoked: the pending revocation ends, as a new
    /// version of the removed row that syncs. Returns whether it was pending. The same
    /// confirmation again, a live device, or another number changes nothing.
    pub fn confirm_relay_revocation(
        &mut self,
        uuid: &str,
        team_id: &str,
        relay_device_id: u64,
    ) -> VaultResult<bool> {
        let conn = self.conn_mut()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if !super::trusted_device::clear_removed_relay_id(&tx, uuid, team_id, relay_device_id)? {
            return Ok(false);
        }
        tx.commit().map_err(storage)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::TrustedDeviceKind;

    const PASS: &str = "synthetic-question-pass";

    fn unlocked(dir: &tempfile::TempDir) -> Vault {
        let mut vault = Vault::create(&dir.path().join("q.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    }

    #[test]
    fn the_contract_key_gives_its_key_id() {
        let mut bytes = [0u8; 32];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = at as u8;
        }
        assert_eq!(question_key_id(&bytes), "630dcd2966c43366");
        let key = QuestionKey::from_bytes(bytes);
        assert_eq!(key.key_id(), "630dcd2966c43366");
        let debug = format!("{key:?}");
        assert!(
            debug.contains("630dcd2966c43366") && !debug.contains("[0, 1"),
            "{debug}"
        );
    }

    #[test]
    fn ensure_makes_one_key_and_rotate_replaces_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        assert!(vault.question_key().unwrap().is_none());
        let first = vault.ensure_question_key().unwrap();
        assert_eq!(vault.ensure_question_key().unwrap().bytes(), first.bytes());
        assert_eq!(
            vault.question_key().unwrap().unwrap().bytes(),
            first.bytes()
        );
        let second = vault.rotate_question_key().unwrap();
        assert_ne!(second.bytes(), first.bytes());
        assert_ne!(second.key_id(), first.key_id());
        assert_eq!(
            vault.question_key().unwrap().unwrap().bytes(),
            second.bytes()
        );
        vault.lock().unwrap();
        assert_eq!(
            vault.question_key().unwrap_err().kind(),
            VaultErrorKind::Locked
        );
    }

    #[test]
    fn the_questions_team_is_named_in_the_vault() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        assert_eq!(vault.questions_team().unwrap(), None);
        vault.set_questions_team("t_7k2m5q4x3c").unwrap();
        assert_eq!(
            vault.questions_team().unwrap().as_deref(),
            Some("t_7k2m5q4x3c")
        );
        vault.set_questions_team("t_7k2m5q4x3c").unwrap();
        assert_eq!(
            vault.set_questions_team("team").unwrap_err().kind(),
            VaultErrorKind::InvalidInput
        );
        vault.set_questions_team("t_aaaaaaaaaa").unwrap();
        assert_eq!(
            vault.questions_team().unwrap().as_deref(),
            Some("t_aaaaaaaaaa")
        );
    }

    #[test]
    fn removing_a_device_rotates_the_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        let mut point = vec![0x04];
        point.extend_from_slice(&[5u8; 64]);
        vault
            .register_trusted_device("phone-1", "Phone", TrustedDeviceKind::Iphone, &point, None)
            .unwrap();
        // No key yet: a removal makes none.
        assert!(vault.remove_trusted_device_and_rotate("phone-1").unwrap());
        assert!(vault.question_key().unwrap().is_none());
        // The removed key never registers again: the next phone has its own.
        point[1] = 6;
        vault
            .register_trusted_device("phone-2", "Phone", TrustedDeviceKind::Iphone, &point, None)
            .unwrap();
        let before = vault.ensure_question_key().unwrap();
        assert!(!vault.remove_trusted_device_and_rotate("nobody").unwrap());
        assert_eq!(
            vault.question_key().unwrap().unwrap().bytes(),
            before.bytes()
        );
        assert!(vault.remove_trusted_device_and_rotate("phone-2").unwrap());
        assert_ne!(
            vault.question_key().unwrap().unwrap().bytes(),
            before.bytes()
        );
    }

    fn p256(fill: u8) -> Vec<u8> {
        let mut point = vec![0x04];
        point.extend_from_slice(&[fill; 64]);
        point
    }

    #[test]
    fn a_failed_key_write_keeps_the_device_and_the_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        vault
            .register_trusted_device(
                "phone-1",
                "Phone",
                TrustedDeviceKind::Iphone,
                &p256(5),
                None,
            )
            .unwrap();
        let before = vault.ensure_question_key().unwrap();
        // The write of the new key fails inside the transaction of the removal.
        vault
            .conn_mut()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_key BEFORE UPDATE ON vault_secret
                 BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END;",
            )
            .unwrap();
        assert_eq!(
            vault
                .remove_trusted_device_and_rotate("phone-1")
                .unwrap_err()
                .kind(),
            VaultErrorKind::Storage
        );
        // One commit or none: the device is still live, its key not removed, and the
        // question key is the old one.
        assert!(vault.trusted_device("phone-1").unwrap().is_some());
        assert!(!vault.trusted_key_removed(&p256(5)).unwrap());
        assert_eq!(
            vault.question_key().unwrap().unwrap().bytes(),
            before.bytes()
        );
        vault
            .conn_mut()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_key;")
            .unwrap();
        assert!(vault.remove_trusted_device_and_rotate("phone-1").unwrap());
        assert!(vault.trusted_device("phone-1").unwrap().is_none());
        assert_ne!(
            vault.question_key().unwrap().unwrap().bytes(),
            before.bytes()
        );
    }

    #[test]
    fn a_damaged_key_never_keeps_a_removed_device_live() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        vault
            .register_trusted_device(
                "phone-1",
                "Phone",
                TrustedDeviceKind::Iphone,
                &p256(5),
                None,
            )
            .unwrap();
        vault.ensure_question_key().unwrap();
        let version = |vault: &Vault| -> i64 {
            vault
                .conn_ref()
                .unwrap()
                .query_row(
                    "SELECT updated_at FROM vault_secret WHERE name = ?1",
                    [QUESTION_KEY_NAME],
                    |row| row.get(0),
                )
                .unwrap()
        };
        vault
            .conn_mut()
            .unwrap()
            .execute(
                "UPDATE vault_secret SET value = x'0102' WHERE name = ?1",
                [QUESTION_KEY_NAME],
            )
            .unwrap();
        let before = version(&vault);
        assert_eq!(
            vault.question_key().unwrap_err().kind(),
            VaultErrorKind::Storage
        );
        // The removal needs only the version of the key row: the compromised device goes,
        // and a fresh key replaces the damaged one in the same commit.
        assert!(vault.remove_trusted_device_and_rotate("phone-1").unwrap());
        assert!(vault.trusted_device("phone-1").unwrap().is_none());
        assert!(vault.trusted_key_removed(&p256(5)).unwrap());
        let key = vault.question_key().unwrap().expect("a fresh key");
        assert_eq!(key.bytes().len(), QUESTION_KEY_BYTES);
        assert!(version(&vault) > before, "a new version that syncs");
        // A rotation of a damaged key works the same way.
        vault
            .conn_mut()
            .unwrap()
            .execute(
                "UPDATE vault_secret SET value = x'03' WHERE name = ?1",
                [QUESTION_KEY_NAME],
            )
            .unwrap();
        let rotated = vault.rotate_question_key().unwrap();
        assert_eq!(
            vault.question_key().unwrap().unwrap().bytes(),
            rotated.bytes()
        );
    }

    #[test]
    fn a_relay_number_of_a_live_device_is_never_a_pending_revocation() {
        const TEAM: &str = "t_7k2m5q4x3c";
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        for (uuid, fill, id) in [("old-1", 5, 7), ("old-2", 6, 8), ("new-1", 9, 7)] {
            vault
                .register_trusted_device(
                    uuid,
                    "Device",
                    TrustedDeviceKind::Iphone,
                    &p256(fill),
                    None,
                )
                .unwrap();
            if uuid != "new-1" {
                vault.set_trusted_device_relay_id(uuid, TEAM, id).unwrap();
            }
        }
        assert!(vault.remove_trusted_device_and_rotate("old-1").unwrap());
        assert!(vault.remove_trusted_device_and_rotate("old-2").unwrap());
        assert_eq!(vault.pending_relay_revocations(TEAM).unwrap().len(), 2);
        // A live device now holds number 7 of the team: the removed row that names 7 is
        // no revocation, so no Mac revokes the live device.
        vault.set_trusted_device_relay_id("new-1", TEAM, 7).unwrap();
        assert_eq!(
            vault
                .pending_relay_revocations(TEAM)
                .unwrap()
                .iter()
                .map(|p| (p.uuid.as_str(), p.relay_device_id))
                .collect::<Vec<_>>(),
            [("old-2", 8)]
        );
    }

    /// A removed row that cannot be read is skipped and counted: it never hides the
    /// pending revocations of the other removed devices.
    #[test]
    fn an_unreadable_removed_row_never_hides_the_other_revocations() {
        const TEAM: &str = "t_7k2m5q4x3c";
        let dir = tempfile::TempDir::new().unwrap();
        let mut vault = unlocked(&dir);
        for (uuid, fill, id) in [("old-1", 5, 7), ("old-2", 6, 8), ("old-3", 7, 9)] {
            vault
                .register_trusted_device(
                    uuid,
                    "Device",
                    TrustedDeviceKind::Iphone,
                    &p256(fill),
                    None,
                )
                .unwrap();
            vault.set_trusted_device_relay_id(uuid, TEAM, id).unwrap();
            assert!(vault.remove_trusted_device_and_rotate(uuid).unwrap());
        }
        assert_eq!(vault.unreadable_removed_devices().unwrap(), 0);
        vault.damage_trusted_device_for_test("old-2");
        assert_eq!(
            vault
                .pending_relay_revocations(TEAM)
                .unwrap()
                .iter()
                .map(|p| (p.uuid.as_str(), p.relay_device_id))
                .collect::<Vec<_>>(),
            [("old-1", 7), ("old-3", 9)]
        );
        assert_eq!(vault.unreadable_removed_devices().unwrap(), 1);
        assert_eq!(vault.removed_relay_number("old-3", TEAM).unwrap(), Some(9));
        assert_eq!(vault.removed_relay_number("old-2", TEAM).unwrap(), None);
        assert!(vault.confirm_relay_revocation("old-3", TEAM, 9).unwrap());
        assert_eq!(vault.pending_relay_revocations(TEAM).unwrap().len(), 1);
    }

    #[test]
    fn a_removed_device_keeps_its_relay_numbers_until_each_relay_confirms() {
        const TEAM: &str = "t_7k2m5q4x3c";
        const OTHER: &str = "t_aaaaaaaaaa";
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("q.db");
        let mut vault = unlocked(&dir);
        vault.ensure_question_key().unwrap();
        for (uuid, fill, id) in [("phone-1", 5, 7), ("watch-1", 6, 8), ("phone-2", 9, 9)] {
            let kind = if uuid.starts_with("watch") {
                TrustedDeviceKind::Watch
            } else {
                TrustedDeviceKind::Iphone
            };
            vault
                .register_trusted_device(uuid, "Device", kind, &p256(fill), None)
                .unwrap();
            vault.set_trusted_device_relay_id(uuid, TEAM, id).unwrap();
        }
        vault
            .set_trusted_device_relay_id("phone-1", OTHER, 3)
            .unwrap();
        // A live device is no pending revocation, and its number cannot be confirmed away.
        assert!(vault.pending_relay_revocations(TEAM).unwrap().is_empty());
        assert!(!vault.confirm_relay_revocation("phone-2", TEAM, 9).unwrap());
        assert_eq!(
            vault
                .trusted_device("phone-2")
                .unwrap()
                .unwrap()
                .relay_devices[TEAM],
            9
        );

        // An iPhone and its watch go together: each is pending on its own.
        assert!(vault.remove_trusted_device_and_rotate("phone-1").unwrap());
        assert!(vault.remove_trusted_device_and_rotate("watch-1").unwrap());
        let pending = vault.pending_relay_revocations(TEAM).unwrap();
        assert_eq!(
            pending
                .iter()
                .map(|p| (p.uuid.as_str(), p.relay_device_id, p.kind))
                .collect::<Vec<_>>(),
            [
                ("phone-1", 7, TrustedDeviceKind::Iphone),
                ("watch-1", 8, TrustedDeviceKind::Watch)
            ]
        );
        assert_eq!(pending[0].sign_key, p256(5));
        assert_eq!(vault.pending_relay_revocations(OTHER).unwrap().len(), 1);

        // A restart keeps them: the record is in the vault, not in memory.
        vault.lock().unwrap();
        drop(vault);
        let mut vault = Vault::open(&path).unwrap();
        vault.unlock(PASS).unwrap();
        assert_eq!(vault.pending_relay_revocations(TEAM).unwrap().len(), 2);

        // A wrong number confirms nothing; the right one ends the revocation of that team
        // only, once, as a new version of the removed row.
        let version = |vault: &Vault, uuid: &str| -> i64 {
            vault
                .conn_ref()
                .unwrap()
                .query_row(
                    "SELECT updated_at FROM trusted_device WHERE uuid = ?1",
                    [uuid],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let before = version(&vault, "phone-1");
        assert!(!vault.confirm_relay_revocation("phone-1", TEAM, 8).unwrap());
        assert!(vault.confirm_relay_revocation("phone-1", TEAM, 7).unwrap());
        assert!(!vault.confirm_relay_revocation("phone-1", TEAM, 7).unwrap());
        assert!(version(&vault, "phone-1") > before);
        assert_eq!(
            vault
                .pending_relay_revocations(TEAM)
                .unwrap()
                .iter()
                .map(|p| p.uuid.as_str())
                .collect::<Vec<_>>(),
            ["watch-1"]
        );
        assert_eq!(vault.pending_relay_revocations(OTHER).unwrap().len(), 1);
        // The removal stays final.
        assert!(vault.trusted_device("phone-1").unwrap().is_none());
        assert!(vault.trusted_key_removed(&p256(5)).unwrap());
        assert_eq!(
            vault
                .register_trusted_device(
                    "phone-1",
                    "Phone",
                    TrustedDeviceKind::Iphone,
                    &p256(10),
                    None
                )
                .unwrap_err()
                .kind(),
            VaultErrorKind::AlreadyExists
        );
    }
}
