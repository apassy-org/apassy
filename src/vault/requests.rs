//! The Connect requests of the vault (contract connect-requests-v1): the synced records
//! with the prefix `requests-` in `vault_secret`, the switch that turns the requests of one
//! device off, and the local key of a device that waits for a Mac.
//!
//! A record is an ordinary `vault_secret` row, so it syncs last-writer-wins and reaches the
//! devices that hold the open vault, and nobody else. No row is ever deleted: a record that
//! ended is overwritten. This module checks names and sizes only; what a record says, and
//! who signed it, is `crate::relay::requests`.
//!
//! **Off is not a removal.** A device whose requests are off keeps its trusted device row,
//! its keys, and its relay device number. Its answers are refused
//! ([`Vault::answering_device`]) until the owner turns them on again. A record that cannot
//! be read counts as off.
//!
//! **A revoke is final.** [`Vault::revoke_watch_keys`] writes one record for each key of an Apple
//! Watch. The record counts by its name alone: whatever its value says, and however old the copy
//! is that a sync brings, the key is revoked. No code writes anything else under that name, so no
//! order of the syncs takes a revoke back. A revoked key answers nothing from then on, also while
//! its trusted row is still live, and it never registers again. It counts for an Apple Watch only:
//! a revoke with the key of an iPhone or a Mac says nothing about that device
//! (`watch_keys_revoked`), and the owner removes such a device where it is trusted.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use super::trusted_device;
use super::types::{VaultErrorKind, VaultResult, err};
use super::{MembershipPurpose, RelayMembership, TrustedDevice, TrustedDeviceKind, Vault};

/// The prefix of every record of connect-requests-v1.
const PREFIX: &str = "requests-";
/// The switch of one device: this prefix and the UUID of its trusted device row.
const OFF_PREFIX: &str = "requests-off-v1:";
/// The revoke of one key: this prefix and the hex SHA-256 of the key.
const REVOKE_PREFIX: &str = "requests-revoke-v1:";
/// The value of the revoke of a relay key and of an answer key. It only sorts the two.
const REVOKED_RELAY_KEY: &[u8] = br#"{"v":1,"revoked":"relay"}"#;
const REVOKED_ANSWER_KEY: &[u8] = br#"{"v":1,"revoked":"answer"}"#;
/// The longest name of a record.
const MAX_NAME_BYTES: usize = 96;
/// The longest value of a record.
pub const MAX_REQUESTS_RECORD_BYTES: usize = 8 * 1024;
/// The most records that one read takes.
const MAX_RECORDS: usize = 256;

fn storage<E>(_: E) -> super::VaultError {
    err(VaultErrorKind::Storage)
}

fn valid_name(name: &str) -> bool {
    name.len() > PREFIX.len()
        && name.len() <= MAX_NAME_BYTES
        && name.starts_with(PREFIX)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-:".contains(&byte))
}

/// The switch record of a device.
#[derive(serde::Serialize, serde::Deserialize)]
struct Off {
    v: u8,
    off: bool,
}

/// A device that the owner allowed ([`Vault::allow_requests`]).
pub(crate) struct AllowedDevice<'a> {
    /// The live row with exactly these keys, else a new UUID.
    pub uuid: &'a str,
    /// The name of a new row.
    pub name: &'a str,
    pub kind: TrustedDeviceKind,
    pub sign_key: &'a [u8],
    pub answer_key: Option<&'a [u8]>,
    pub team_id: &'a str,
    pub relay_device_id: u64,
}

impl Vault {
    /// Write the record `name` as a new version of its row. The same value changes nothing,
    /// so a repeated step ends no scoped access. `InvalidInput`: a name without the prefix
    /// `requests-` or of a bad form, or a value longer than [`MAX_REQUESTS_RECORD_BYTES`].
    pub fn write_requests_record(&mut self, name: &str, value: &[u8]) -> VaultResult<()> {
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        write_record(&tx, name, value)?;
        tx.commit().map_err(storage)
    }

    /// The owner allowed `device`: its trusted row, its number in the team, its requests on,
    /// and `records` (name and value), in one transaction. After an error nothing changed.
    /// A live row `uuid` keeps its name and its other numbers; without one the device is new.
    ///
    /// - `InvalidInput`: the live row `uuid` has another kind or another key, or a value has
    ///   a bad shape.
    /// - `AlreadyExists`: a key is of a removed device, another live row has the relay key, or
    ///   another live device has this number in the team.
    pub(crate) fn allow_requests(
        &mut self,
        device: &AllowedDevice<'_>,
        records: &[(String, Vec<u8>)],
    ) -> VaultResult<()> {
        let devices = self.trusted_devices()?;
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        for key in [Some(device.sign_key), device.answer_key]
            .into_iter()
            .flatten()
        {
            if trusted_device::key_removed(&tx, key)? {
                return Err(err(VaultErrorKind::AlreadyExists));
            }
        }
        if watch_keys_revoked(&tx, device.kind, device.sign_key, device.answer_key)? {
            return Err(err(VaultErrorKind::AlreadyExists));
        }
        match trusted_device::live_device(&tx, device.uuid)? {
            Some(row) => {
                if row.kind != device.kind
                    || row.sign_key != device.sign_key
                    || row.answer_key.as_deref() != device.answer_key
                {
                    return Err(err(VaultErrorKind::InvalidInput));
                }
            }
            None => {
                if devices.iter().any(|row| row.sign_key == device.sign_key) {
                    return Err(err(VaultErrorKind::AlreadyExists));
                }
                trusted_device::write_device(
                    &tx,
                    device.uuid,
                    device.name,
                    device.kind,
                    device.sign_key,
                    device.answer_key,
                )?;
            }
        }
        trusted_device::write_relay_number(
            &tx,
            &devices,
            device.uuid,
            device.team_id,
            device.relay_device_id,
        )?;
        write_switch(&tx, device.uuid, true)?;
        for (name, value) in records {
            write_record(&tx, name, value)?;
        }
        tx.commit().map_err(storage)
    }

    /// Write `records` (name and value) in one transaction. After an error nothing changed.
    pub(crate) fn write_requests_records(
        &mut self,
        records: &[(String, Vec<u8>)],
    ) -> VaultResult<()> {
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        for (name, value) in records {
            write_record(&tx, name, value)?;
        }
        tx.commit().map_err(storage)
    }

    /// Revoke exactly the keys of one Apple Watch, with `records` in the same transaction. It
    /// needs no owner check and no signature: it only takes authority away, and a device with the
    /// open vault can remove a trusted device already. `InvalidInput`: `sign_key` is a key of a
    /// live iPhone or Mac. An `answer_key` of one is left out.
    pub(crate) fn revoke_watch_keys(
        &mut self,
        sign_key: &[u8],
        answer_key: Option<&[u8]>,
        records: &[(String, Vec<u8>)],
    ) -> VaultResult<()> {
        if self.key_of_another_kind(sign_key)? {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let mut all = vec![(revoke_name(sign_key), REVOKED_RELAY_KEY.to_vec())];
        if let Some(key) = answer_key
            && !self.key_of_another_kind(key)?
        {
            all.push((revoke_name(key), REVOKED_ANSWER_KEY.to_vec()));
        }
        all.extend_from_slice(records);
        self.write_requests_records(&all)
    }

    /// Whether `key` is a key of a live trusted device that is no Apple Watch.
    pub(crate) fn key_of_another_kind(&self, key: &[u8]) -> VaultResult<bool> {
        Ok(self.trusted_devices()?.iter().any(|device| {
            device.kind != TrustedDeviceKind::Watch
                && (device.sign_key == key || device.answer_key.as_deref() == Some(key))
        }))
    }

    /// Whether `device` is an Apple Watch with a revoked key.
    pub(crate) fn watch_revoked(&self, device: &TrustedDevice) -> VaultResult<bool> {
        device_revoked(self.conn_ref()?, device)
    }

    /// Whether a revoke of `key` is in the vault ([`Vault::revoke_watch_keys`]). It says something
    /// about a watch only.
    pub fn key_revoked(&self, key: &[u8]) -> VaultResult<bool> {
        key_revoked(self.conn_ref()?, key)
    }

    /// The hex SHA-256 of each revoked relay key, by name. An unknown value counts too.
    pub(crate) fn revoked_relay_keys(&self) -> VaultResult<Vec<String>> {
        Ok(self
            .requests_records(REVOKE_PREFIX)?
            .into_iter()
            .filter(|(_, value)| value.as_slice() != REVOKED_ANSWER_KEY)
            .map(|(id, _)| id)
            .collect())
    }

    /// Remove each live Apple Watch with a revoked key and make a new question key
    /// ([`Vault::remove_trusted_device_and_rotate`]). Its numbers stay as relay revocations to
    /// confirm. Returns the removed devices.
    #[cfg(any(feature = "host", test))]
    pub(crate) fn remove_revoked_watches(&mut self) -> VaultResult<Vec<TrustedDevice>> {
        let mut out = Vec::new();
        for device in self.trusted_devices()? {
            if device_revoked(self.conn_ref()?, &device)?
                && self.remove_trusted_device_and_rotate(&device.uuid)?
            {
                out.push(device);
            }
        }
        Ok(out)
    }

    /// The records whose name begins with `prefix`, by name: the part after the prefix and
    /// the value. A value that is too long is left out. `InvalidInput`: a prefix that is no
    /// record name.
    pub fn requests_records(&self, prefix: &str) -> VaultResult<Vec<(String, Zeroizing<Vec<u8>>)>> {
        if !valid_name(prefix) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(
                "SELECT name, value FROM vault_secret
                 WHERE substr(name, 1, length(?1)) = ?1 AND length(value) <= ?2
                 ORDER BY updated_at DESC, name LIMIT ?3",
            )
            .map_err(storage)?;
        let rows = stmt
            .query_map(
                rusqlite::params![
                    prefix,
                    i64::try_from(MAX_REQUESTS_RECORD_BYTES).map_err(storage)?,
                    i64::try_from(MAX_RECORDS).map_err(storage)?
                ],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .map_err(storage)?;
        let mut out = Vec::new();
        for row in rows {
            let (name, value) = row.map_err(storage)?;
            out.push((name[prefix.len()..].to_owned(), Zeroizing::new(value)));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Turn the requests of the live trusted device `uuid` on or off. Its row, its keys, and
    /// its relay device number stay. `NotFound`: no live device `uuid`.
    pub fn set_requests_on(&mut self, uuid: &str, on: bool) -> VaultResult<()> {
        if self.trusted_device(uuid)?.is_none() {
            return Err(err(VaultErrorKind::NotFound));
        }
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        write_switch(&tx, uuid, on)?;
        tx.commit().map_err(storage)
    }

    /// Whether the requests of the device `uuid` are on: it has no switch record, or its
    /// record says so. A watch with a revoked key is off, whatever the switch says and also
    /// before a Mac removed its row.
    pub fn requests_on(&self, uuid: &str) -> VaultResult<bool> {
        let conn = self.conn_ref()?;
        if let Some(device) = trusted_device::live_device(conn, uuid)?
            && device_revoked(conn, &device)?
        {
            return Ok(false);
        }
        Ok(self
            .read_vault_secret(&off_name(uuid))?
            .is_none_or(|value| says_on(&value)))
    }

    /// The live trusted device `uuid` when it may answer the questions of the vault now:
    /// [`Vault::trusted_device`] with its requests on. Every check of a remote answer uses
    /// it, also right before the answer takes effect.
    pub fn answering_device(&self, uuid: &str) -> VaultResult<Option<TrustedDevice>> {
        match self.trusted_device(uuid)? {
            Some(device) if self.requests_on(uuid)? => Ok(Some(device)),
            _ => Ok(None),
        }
    }

    /// The live trusted devices that may answer now ([`Vault::answering_device`]).
    pub fn answering_devices(&self) -> VaultResult<Vec<TrustedDevice>> {
        let mut out = Vec::new();
        for device in self.trusted_devices()? {
            if self.requests_on(&device.uuid)? {
                out.push(device);
            }
        }
        Ok(out)
    }

    /// The key of this device that waits for a Mac to allow its requests, or `None`.
    pub fn requests_ask_key(&self) -> VaultResult<Option<RelayMembership>> {
        Ok(self
            .relay_membership(super::REQUESTS_ASK_TEAM)?
            .filter(|row| row.purposes.contains(&MembershipPurpose::RequestsAsk)))
    }

    /// Keep the key that waits for a Mac. An earlier one is replaced.
    pub fn set_requests_ask_key(
        &mut self,
        origin: &str,
        public_key: &[u8],
        key_pkcs8: &Zeroizing<Vec<u8>>,
    ) -> VaultResult<()> {
        self.remove_relay_membership(super::REQUESTS_ASK_TEAM)?;
        self.add_relay_membership(&RelayMembership {
            team_id: super::REQUESTS_ASK_TEAM.to_owned(),
            relay_url: origin.to_owned(),
            device_id: 1,
            public_key: public_key.to_vec(),
            key_pkcs8: key_pkcs8.clone(),
            purposes: BTreeSet::from([MembershipPurpose::RequestsAsk]),
            created_at: 0,
            pin: None,
            alt: Vec::new(),
        })
    }

    /// This Mac's membership in the team of its own requests queue, or `None`. Whether the
    /// queue is in use is `crate::relay::requests::own_queue`.
    pub fn own_queue_membership(&self) -> VaultResult<Option<RelayMembership>> {
        Ok(self
            .relay_memberships()?
            .into_iter()
            .find(|row| row.purposes.contains(&MembershipPurpose::RequestsMac)))
    }

    /// Keep `membership` as the membership of this Mac's own requests queue, in place of an
    /// earlier one, in one transaction. `InvalidInput`: it has another purpose.
    pub(crate) fn set_own_queue_membership(
        &mut self,
        membership: &RelayMembership,
    ) -> VaultResult<()> {
        if membership.purposes != BTreeSet::from([MembershipPurpose::RequestsMac]) {
            return Err(err(VaultErrorKind::InvalidInput));
        }
        let old = self.own_queue_membership()?.map(|row| row.team_id);
        let tx = self
            .conn_mut()?
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if let Some(old) = old {
            tx.execute("DELETE FROM relay_membership WHERE team_id = ?1", [old])
                .map_err(storage)?;
        }
        trusted_device::insert_membership(&tx, membership)?;
        tx.commit().map_err(storage)
    }

    /// Forget the membership of this Mac's own requests queue. Returns whether there was one.
    pub(crate) fn forget_own_queue(&mut self) -> VaultResult<bool> {
        match self.own_queue_membership()? {
            Some(own) => self.remove_relay_membership(&own.team_id),
            None => Ok(false),
        }
    }

    /// Forget the key that waits for a Mac once its device was removed: such a key is never
    /// used again. Any other key stays, because a Mac can have allowed it before its row comes
    /// with a sync, and only this device has it. Returns whether a key went.
    pub fn forget_requests_ask_key(&mut self) -> VaultResult<bool> {
        match self.requests_ask_key()? {
            Some(waiting) if self.trusted_key_removed(&waiting.public_key)? => {
                self.remove_relay_membership(super::REQUESTS_ASK_TEAM)
            }
            _ => Ok(false),
        }
    }
}

fn revoke_name(key: &[u8]) -> String {
    format!("{REVOKE_PREFIX}{}", crate::sync::sha256_hex(key))
}

/// Whether a revoke of `key` is in the vault. The name alone counts.
fn key_revoked(conn: &Connection, key: &[u8]) -> VaultResult<bool> {
    Ok(read_record(conn, &revoke_name(key))?.is_some())
}

/// Whether these are the keys of an Apple Watch and one of them is revoked.
pub(super) fn watch_keys_revoked(
    conn: &Connection,
    kind: TrustedDeviceKind,
    sign_key: &[u8],
    answer_key: Option<&[u8]>,
) -> VaultResult<bool> {
    Ok(kind == TrustedDeviceKind::Watch
        && (key_revoked(conn, sign_key)?
            || match answer_key {
                Some(key) => key_revoked(conn, key)?,
                None => false,
            }))
}

fn device_revoked(conn: &Connection, device: &TrustedDevice) -> VaultResult<bool> {
    watch_keys_revoked(
        conn,
        device.kind,
        &device.sign_key,
        device.answer_key.as_deref(),
    )
}

/// The value and the version of the record `name`.
fn read_record(conn: &Connection, name: &str) -> VaultResult<Option<(Vec<u8>, i64)>> {
    conn.query_row(
        "SELECT value, updated_at FROM vault_secret WHERE name = ?1",
        [name],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .optional()
    .map_err(storage)
}

/// [`Vault::write_requests_record`] inside the caller's transaction.
fn write_record(conn: &Connection, name: &str, value: &[u8]) -> VaultResult<()> {
    if !valid_name(name) || value.is_empty() || value.len() > MAX_REQUESTS_RECORD_BYTES {
        return Err(err(VaultErrorKind::InvalidInput));
    }
    let stored = read_record(conn, name)?;
    if stored.as_ref().is_some_and(|(old, _)| old == value) {
        return Ok(());
    }
    super::questions::write_secret(conn, name, value, stored.map(|(_, at)| at))
}

/// Write the switch of the device `uuid` inside the caller's transaction. A device without a
/// switch record is on already.
fn write_switch(conn: &Connection, uuid: &str, on: bool) -> VaultResult<()> {
    let name = off_name(uuid);
    if on && read_record(conn, &name)?.is_none() {
        return Ok(());
    }
    let value = serde_json::to_vec(&Off { v: 1, off: !on }).map_err(storage)?;
    write_record(conn, &name, &value)
}

/// A UUID of an older build can hold capital letters: the name of the record is lowercase.
fn off_name(uuid: &str) -> String {
    format!("{OFF_PREFIX}{}", uuid.to_ascii_lowercase())
}

fn says_on(value: &[u8]) -> bool {
    serde_json::from_slice::<Off>(value).is_ok_and(|record| record.v == 1 && !record.off)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "synthetic-requests-pass";
    const PHONE: &str = "6f1c0e2a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

    fn vault(dir: &tempfile::TempDir) -> Vault {
        let mut vault = Vault::create(&dir.path().join("requests.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    }

    fn point(fill: u8) -> Vec<u8> {
        let mut key = vec![fill; 65];
        key[0] = 4;
        key
    }

    /// Off keeps the row, both keys, and the relay number; on gives the answers back.
    #[test]
    fn off_keeps_the_trust_and_the_keys() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        vault
            .register_trusted_device(
                PHONE,
                "Synthetic iPhone",
                TrustedDeviceKind::Iphone,
                &point(1),
                Some(&point(2)),
            )
            .unwrap();
        vault
            .set_trusted_device_relay_id(PHONE, "t_7k2m5q4x3c", 2)
            .unwrap();
        let before = vault.trusted_device(PHONE).unwrap().unwrap();
        assert!(vault.answering_device(PHONE).unwrap().is_some());

        vault.set_requests_on(PHONE, false).unwrap();
        assert_eq!(vault.answering_device(PHONE).unwrap(), None);
        assert!(vault.answering_devices().unwrap().is_empty());
        assert_eq!(vault.trusted_device(PHONE).unwrap().unwrap(), before);
        assert!(!vault.trusted_key_removed(&point(1)).unwrap());

        vault.set_requests_on(PHONE, true).unwrap();
        assert_eq!(vault.answering_device(PHONE).unwrap(), Some(before));
        assert_eq!(vault.answering_devices().unwrap().len(), 1);
        assert_eq!(
            vault.set_requests_on("nobody", false).unwrap_err().kind(),
            VaultErrorKind::NotFound
        );
    }

    /// The last write fails: neither a new device nor a paired one keeps a part of it.
    #[test]
    fn a_failed_last_write_of_an_allowance_changes_nothing() {
        const TEAM: &str = "t_7k2m5q4x3c";
        const ASK: &str = "requests-ask-v1:1";
        const LINK: &str = "requests-device-v1:1";
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        vault
            .register_trusted_device(
                PHONE,
                "Paired iPhone",
                TrustedDeviceKind::Iphone,
                &point(1),
                Some(&point(2)),
            )
            .unwrap();
        vault.set_trusted_device_relay_id(PHONE, TEAM, 2).unwrap();
        vault.set_requests_on(PHONE, false).unwrap();
        vault.write_requests_record(ASK, b"open").unwrap();
        let before = vault.trusted_devices().unwrap();
        vault
            .conn_mut()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER synthetic_full BEFORE INSERT ON vault_secret
                 WHEN NEW.name = 'requests-ask-v1:1'
                 BEGIN SELECT RAISE(ABORT, 'synthetic'); END;",
            )
            .unwrap();
        let records = [
            (LINK.to_owned(), b"link".to_vec()),
            (ASK.to_owned(), b"closed".to_vec()),
        ];
        let (paired, answer) = (point(1), point(2));
        let (fresh, fresh_answer) = (point(3), point(4));
        let device = |new: bool| AllowedDevice {
            uuid: if new { "new-1" } else { PHONE },
            name: "Synthetic iPhone",
            kind: TrustedDeviceKind::Iphone,
            sign_key: if new { &fresh } else { &paired },
            answer_key: Some(if new { &fresh_answer } else { &answer }),
            team_id: TEAM,
            relay_device_id: if new { 8 } else { 9 },
        };
        for new in [true, false] {
            assert!(vault.allow_requests(&device(new), &records).is_err());
            assert_eq!(vault.trusted_devices().unwrap(), before);
            assert!(!vault.requests_on(PHONE).unwrap());
            assert!(vault.read_vault_secret(LINK).unwrap().is_none());
            let ask = vault.read_vault_secret(ASK).unwrap().unwrap();
            assert_eq!(ask.as_slice(), b"open");
        }

        // The same steps pass once the write does; the paired row keeps its name.
        vault
            .conn_mut()
            .unwrap()
            .execute_batch("DROP TRIGGER synthetic_full;")
            .unwrap();
        for new in [true, false] {
            vault.allow_requests(&device(new), &records).unwrap();
        }
        let row = vault.answering_device(PHONE).unwrap().unwrap();
        assert_eq!(row.name, "Paired iPhone");
        assert_eq!(row.relay_devices.get(TEAM), Some(&9));
        let row = vault.answering_device("new-1").unwrap().unwrap();
        assert_eq!(row.relay_devices.get(TEAM), Some(&8));
        let ask = vault.read_vault_secret(ASK).unwrap().unwrap();
        assert_eq!(ask.as_slice(), b"closed");

        // A removal is final.
        vault.remove_trusted_device("new-1").unwrap();
        let again = AllowedDevice {
            uuid: "new-2",
            ..device(true)
        };
        assert_eq!(
            vault.allow_requests(&again, &records).unwrap_err().kind(),
            VaultErrorKind::AlreadyExists
        );
        assert_eq!(vault.trusted_devices().unwrap().len(), 1);
    }

    #[test]
    fn a_switch_that_cannot_be_read_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        vault
            .register_trusted_device(PHONE, "Phone", TrustedDeviceKind::Iphone, &point(1), None)
            .unwrap();
        for value in [&b"{"[..], b"{\"v\":2,\"off\":false}", b"{\"v\":1}"] {
            vault
                .write_requests_record(&off_name(PHONE), value)
                .unwrap();
            assert_eq!(vault.answering_device(PHONE).unwrap(), None);
            assert!(vault.answering_devices().unwrap().is_empty());
        }
    }

    /// The waiting key is no questions membership, and another key replaces it.
    #[test]
    fn the_waiting_key_is_never_a_questions_membership() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        for _ in 0..2 {
            let key = crate::sync::DeviceKey::generate().unwrap();
            vault
                .set_requests_ask_key(
                    "https://connect.example.test",
                    key.public_key(),
                    key.pkcs8().unwrap(),
                )
                .unwrap();
            assert_eq!(
                vault.requests_ask_key().unwrap().unwrap().public_key,
                key.public_key()
            );
        }
        assert!(
            crate::relay::membership::questions_membership(&vault)
                .unwrap()
                .is_none()
        );
        assert!(vault.relay_device().unwrap().is_none());
    }

    /// A Mac can have allowed the waiting key already: only the key of a removed device goes.
    #[test]
    fn only_the_waiting_key_of_a_removed_device_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        assert!(!vault.forget_requests_ask_key().unwrap());
        let key = crate::sync::DeviceKey::generate().unwrap();
        vault
            .set_requests_ask_key(
                "https://connect.example.test",
                key.public_key(),
                key.pkcs8().unwrap(),
            )
            .unwrap();
        assert!(!vault.forget_requests_ask_key().unwrap(), "no Mac answered");
        vault
            .register_trusted_device(
                PHONE,
                "Phone",
                TrustedDeviceKind::Iphone,
                key.public_key(),
                None,
            )
            .unwrap();
        assert!(
            !vault.forget_requests_ask_key().unwrap(),
            "a Mac allowed it"
        );
        assert!(vault.requests_ask_key().unwrap().is_some());

        vault.remove_trusted_device(PHONE).unwrap();
        assert!(vault.forget_requests_ask_key().unwrap());
        assert!(vault.requests_ask_key().unwrap().is_none());
    }

    #[test]
    fn only_a_requests_name_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = vault(&dir);
        for name in ["question-key-v1", "requests-", "requests-A", "requests-a b"] {
            assert_eq!(
                vault.write_requests_record(name, b"x").unwrap_err().kind(),
                VaultErrorKind::InvalidInput,
                "{name}"
            );
        }
        let long = vec![b'x'; MAX_REQUESTS_RECORD_BYTES + 1];
        assert!(
            vault
                .write_requests_record("requests-ask-v1:1", &long)
                .is_err()
        );
        vault
            .write_requests_record("requests-ask-v1:1", b"one")
            .unwrap();
        vault
            .write_requests_record("requests-ask-v1:1", b"two")
            .unwrap();
        let records = vault.requests_records("requests-ask-v1:").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            (records[0].0.as_str(), records[0].1.as_slice()),
            ("1", &b"two"[..])
        );
    }
}
