//! A new, separate vault from a backup version of Apassy Connect (connect-account-v1
//! section 17.3).
//!
//! The version is the sync copy of a push. An adoption ([`Vault::adopt_sync_copy`]) makes
//! another device of the *same* vault from it. A restore must not: after the loss of every
//! device nobody vouches for the devices, teams, and shares that the copy names. So the
//! restored vault gets a new vault ID and a new device ID, and everything in the copy that
//! gives another device or account a right, or names a store, a team, or a link, goes.
//!
//! All of that happens in a staged file in a private work folder. The vault appears at
//! its destination in one step that never replaces a file, so no half-prepared vault and
//! no vault with the old trust is ever there.

use std::path::Path;

use rusqlite::{Connection, TransactionBehavior};

use super::types::{VaultError, VaultErrorKind, VaultResult, err};
use super::{
    Vault, acquire_sidecar_lock, agents, canonical_existing_db, canonical_new_target, close_conn,
    fresh_epoch, merge, open_working_conn, refuse_sqlite_companions, request_fields, sync,
    validate_encrypted_source_with, verify_vault_schema,
};

/// Synced tables that hold trust, or a tie to a team, a store, an account, or a device.
/// The tables that stay on each device ([`merge::LOCAL_TABLES`]) have no rows in a pushed
/// copy; [`agents::prepare_restored`] and the adoption clear their rights all the same.
const TIED_TABLES: [&str; 7] = [
    "trusted_device",
    "item_share",
    "item_home",
    "shared_vault",
    "member_key",
    "public_link",
    "sync_peer",
];

fn storage(_: rusqlite::Error) -> VaultError {
    err(VaultErrorKind::Storage)
}

impl Vault {
    /// Make the restored vault of the backup `copy` in the new file `staged` and return
    /// its new vault ID. `source_vault_id` is the vault ID of the verified head; the copy
    /// must hold that vault (`OtherVault`).
    ///
    /// `WrongKeyOrCorrupt` means a wrong passphrase, and `Damaged` a copy that opens with
    /// it and fails a check. The caller removes the folder of `staged` after an error.
    pub(crate) fn stage_backup(
        copy: &Path,
        staged: &Path,
        passphrase: &str,
        source_vault_id: &str,
    ) -> VaultResult<String> {
        let (adopted, report) = match Self::adopt_sync_copy(copy, staged, passphrase) {
            Ok(adopted) => adopted,
            // The checks of a sync copy have one kind for both causes.
            Err(error) if error.kind() == VaultErrorKind::WrongKeyOrCorrupt => {
                validate_encrypted_source_with(copy, passphrase, verify_vault_schema)?;
                return Err(err(VaultErrorKind::Damaged));
            }
            Err(error) => return Err(error),
        };
        // The file lock goes with it: the steps below open the file themselves.
        drop(adopted);
        if report.identity.vault_id != source_vault_id {
            return Err(err(VaultErrorKind::OtherVault));
        }
        // Each push raises the generation, so this is no pushed copy: its local tables
        // could hold the keys and the agents of another device.
        if report.identity.generation == 0 {
            return Err(err(VaultErrorKind::Damaged));
        }
        let vault_id = sync::new_vault_id()?;
        let mut conn = open_working_conn(staged, passphrase)?;
        let result = agents::prepare_restored(&mut conn)
            .and_then(|()| cut_ties(&mut conn, &vault_id))
            // The removed keys leave the free pages too.
            .and_then(|()| conn.execute_batch("VACUUM").map_err(storage));
        let closed = close_conn(conn);
        result.and(closed)?;
        validate_encrypted_source_with(staged, passphrase, verify_vault_schema)?;
        Ok(vault_id)
    }

    /// Move the finished vault file `staged` to the new path `destination` and open it
    /// locked. The move is one step and never replaces a file (`AlreadyExists`). Both
    /// paths must be on one file system.
    pub(crate) fn install_staged(staged: &Path, destination: &Path) -> VaultResult<Self> {
        let source = canonical_existing_db(staged)?;
        refuse_sqlite_companions(&source, VaultErrorKind::InvalidInput)?;
        let dest = canonical_new_target(destination)?;
        let lock_file = acquire_sidecar_lock(&dest)?;
        let epoch = fresh_epoch()?;
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            source.as_path(),
            rustix::fs::CWD,
            dest.as_path(),
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            err(if error == rustix::io::Errno::EXIST {
                VaultErrorKind::AlreadyExists
            } else {
                VaultErrorKind::Io
            })
        })?;
        if dest
            .parent()
            .is_none_or(|parent| sync::sync_dir(parent).is_err())
        {
            let _ = std::fs::remove_file(&dest);
            return Err(err(VaultErrorKind::Io));
        }
        Ok(Self {
            path: dest,
            _lock_file: lock_file,
            conn: None,
            epoch,
            instance: Default::default(),
            delivery: Default::default(),
            access_once: Default::default(),
            request_memory: Default::default(),
            session_cleanup: Vec::new(),
            #[cfg(feature = "host")]
            access_expiry: None,
        })
    }

    /// Remove the file of a vault that was just installed and that no list names yet.
    pub(crate) fn remove_installed(self) -> VaultResult<()> {
        let path = self.path.clone();
        // The lock is still held, so no other process of Apassy has the vault open.
        let removed = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(super::sidecar_path(&path));
        drop(self);
        removed.map_err(|_| err(VaultErrorKind::Io))
    }
}

/// Give the vault the ID `vault_id` and no sync history, and remove what ties it to the
/// devices, teams, shares, and links of the source vault, in one transaction.
fn cut_ties(conn: &mut Connection, vault_id: &str) -> VaultResult<()> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(storage)?;
    // The triggers of the child tables count no change of a credential meanwhile.
    merge::set_applying(&tx, true)?;
    // A short-lived credential makes new credentials for agents: the owner looks first.
    tx.execute(
        "INSERT OR REPLACE INTO restore_review (item_id, restored_at)
         SELECT item_id, CAST(strftime('%s', 'now') AS INTEGER) FROM short_lived",
        [],
    )
    .map_err(storage)?;
    for table in TIED_TABLES {
        tx.execute(&format!("DELETE FROM {table}"), [])
            .map_err(storage)?;
    }
    // The question key and the questions team go. The one kind of row that stays is the
    // owner's own setting of a credential: which variable each field gets. A new kind of
    // secret goes until someone decides that it may stay.
    tx.execute(
        "DELETE FROM vault_secret WHERE substr(name, 1, length(?1)) <> ?1",
        [request_fields::FIELD_ENV_PREFIX],
    )
    .map_err(storage)?;
    let changed = tx
        .execute(
            "UPDATE sync_meta SET vault_id = ?1, generation = 0, pushed_by = '',
                 pushed_at = NULL, content_digest = NULL WHERE id = 1",
            [vault_id],
        )
        .map_err(storage)?;
    if changed != 1 {
        return Err(err(VaultErrorKind::Storage));
    }
    merge::set_applying(&tx, false)?;
    tx.commit().map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::CredentialKind;
    use crate::vault::{Field, ItemDraft, SecretValue};

    const PASS: &str = "synthetic-backup-pass";

    fn count(vault: &Vault, sql: &str) -> i64 {
        vault
            .conn_ref()
            .unwrap()
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    }

    /// A vault with one credential and a row in every table that ties it to others.
    fn tied_vault(dir: &Path) -> Vault {
        let mut vault = Vault::create(&dir.join("source.db"), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        let item = vault
            .add(ItemDraft {
                title: "Synthetic".into(),
                kind: CredentialKind::ApiKey,
                notes: String::new(),
                tags: Vec::new(),
                fields: vec![Field {
                    name: "token".into(),
                    value: SecretValue::new("SYNTH-backup-0001".into()),
                    secret: true,
                }],
            })
            .unwrap()
            .id;
        vault.ensure_question_key().unwrap();
        vault
            .conn_ref()
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO trusted_device (uuid, name, kind, sign_key, created_at, updated_at, updated_by)
                     VALUES ('phone-1', 'Phone', 'iphone', x'04', 1, 1, 'd');
                 INSERT INTO shared_vault (uuid, name, relay_url, team_id, created_at, updated_at, updated_by)
                     VALUES ('shared-1', 'Family', 'https://relay.example.test', 't_7k2m5q4x3c', 1, 1, 'd');
                 INSERT INTO item_share (item_id, shared_vault_uuid) VALUES ({item}, 'shared-1');
                 INSERT INTO item_home (item_id, shared_vault_uuid, home_uuid)
                     VALUES ({item}, 'shared-1', 'home-1');
                 INSERT INTO member_key (item_id, source_uuid, team_id, member_id, manager, remote_id, created_at)
                     VALUES ({item}, 'source-1', 't_7k2m5q4x3c', 1, 'aws_iam', 'remote-1', 1);
                 INSERT INTO short_lived (item_id, kind, created_at, updated_at)
                     VALUES ({item}, 'aws_sts', 1, 1);
                 INSERT INTO vault_secret (name, value, updated_at, updated_by)
                     VALUES ('field-env-v1:synthetic', x'7b7d', 1, 'd');"
            ))
            .unwrap();
        vault
    }

    #[test]
    fn a_staged_backup_has_a_new_identity_and_no_ties() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = tied_vault(dir.path());
        let copy = dir.path().join("copy.db");
        source.write_sync_copy(&copy, "Old Mac").unwrap();
        let old = source.sync_identity().unwrap().vault_id;
        let staged = dir.path().join("staged.db");
        let new = Vault::stage_backup(&copy, &staged, PASS, &old).unwrap();
        assert_ne!(new, old);
        let destination = dir.path().join("restored.db");
        let mut restored = Vault::install_staged(&staged, &destination).unwrap();
        assert!(!staged.exists() && restored.is_locked());
        restored.unlock(PASS).unwrap();

        let identity = restored.sync_identity().unwrap();
        assert_eq!(identity.vault_id, new);
        assert_eq!((identity.generation, identity.pushed_at), (0, None));
        assert_ne!(
            restored.sync_device_id().unwrap(),
            source.sync_device_id().unwrap()
        );
        for table in TIED_TABLES {
            assert!(
                table == "public_link"
                    || count(&source, &format!("SELECT count(*) FROM {table}")) > 0,
                "{table} is part of the test"
            );
            assert_eq!(
                count(&restored, &format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        for table in ["agent", "relay_membership", "device_secret", "exec_grant"] {
            assert_eq!(
                count(&restored, &format!("SELECT count(*) FROM {table}")),
                0,
                "{table}"
            );
        }
        // The question key is gone, and the owner's field setting is not.
        assert!(restored.question_key().unwrap().is_none());
        assert_eq!(count(&restored, "SELECT count(*) FROM vault_secret"), 1);
        let items = restored.search("").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            restored.reveal(items[0].id, "token").unwrap().expose(),
            "SYNTH-backup-0001"
        );
        assert!(restored.needs_review(items[0].id).unwrap());
        // Cutting the ties is no edit of a credential.
        let version = "SELECT updated_at FROM item";
        assert_eq!(count(&restored, version), count(&source, version));
        assert_eq!(count(&restored, "SELECT applying FROM sync_device"), 0);
    }

    #[test]
    fn a_refused_backup_makes_no_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = tied_vault(dir.path());
        let copy = dir.path().join("copy.db");
        source.write_sync_copy(&copy, "Old Mac").unwrap();
        let old = source.sync_identity().unwrap().vault_id;
        let kind = |copy: &Path, name: &str, pass: &str, id: &str| {
            let staged = dir.path().join(name);
            let kind = Vault::stage_backup(copy, &staged, pass, id)
                .unwrap_err()
                .kind();
            (kind, staged.exists())
        };
        assert_eq!(
            kind(&copy, "wrong.db", "synthetic-other-pass", &old),
            (VaultErrorKind::WrongKeyOrCorrupt, false)
        );
        let other = "0f3c2a10-5b7e-4d9a-8c21-6f0e4b1d9a77";
        assert_eq!(
            kind(&copy, "other.db", PASS, other).0,
            VaultErrorKind::OtherVault
        );
        let mut bytes = std::fs::read(&copy).unwrap();
        let at = bytes.len() - 2048;
        bytes[at] ^= 0x5a;
        let damaged = dir.path().join("damaged.db");
        std::fs::write(&damaged, &bytes).unwrap();
        assert_eq!(
            kind(&damaged, "staged-damaged.db", PASS, &old),
            (VaultErrorKind::Damaged, false)
        );
        // A vault file that nobody pushed is no backup version.
        let raw = dir.path().join("raw.db");
        let mut never_pushed = Vault::create(&raw, PASS).unwrap();
        never_pushed.unlock(PASS).unwrap();
        let id = never_pushed.sync_identity().unwrap().vault_id;
        drop(never_pushed);
        assert_eq!(
            kind(&raw, "staged-raw.db", PASS, &id).0,
            VaultErrorKind::Damaged
        );
    }

    #[test]
    fn an_install_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = tied_vault(dir.path());
        let copy = dir.path().join("copy.db");
        source.write_sync_copy(&copy, "Old Mac").unwrap();
        let old = source.sync_identity().unwrap().vault_id;
        let staged = dir.path().join("staged.db");
        Vault::stage_backup(&copy, &staged, PASS, &old).unwrap();
        let taken = dir.path().join("taken.db");
        std::fs::write(&taken, b"mine").unwrap();
        assert_eq!(
            Vault::install_staged(&staged, &taken).unwrap_err().kind(),
            VaultErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(&taken).unwrap(), b"mine");
        // The staged vault is still whole: another name works.
        let free = dir.path().join("free.db");
        let vault = Vault::install_staged(&staged, &free).unwrap();
        vault.remove_installed().unwrap();
        assert!(!free.exists() && !dir.path().join("free.db.lock").exists());
    }
}
