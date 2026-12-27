//! The backup versions of the vault stores of an account (connect-account-v1 section 17,
//! docs/SPEC.md section 39).
//!
//! Relay sync keeps one live copy of a vault: a bad change reaches it as fast as a good
//! one, and a recovery of the account deletes the store. So Connect also keeps earlier
//! versions, apart from the store: the exact bytes of a push (SQLCipher ciphertext that
//! only the passphrase of the vault opens), with the signed head and the key that signed
//! it. They belong to the account that made the store, never to an account that it is
//! shared with. A version gives no device, grant, share, or store back: it is read-only
//! data for a restore on a device.
//!
//! The rows are `vault_backup` in `relay.db`; the bytes are `vault-backups/<id>.bin`. A
//! snapshot file is never changed in place, so a version is a hard link to it (a copy
//! where the file system has none). The order keeps the two apart safely: a file is there
//! before its row, and a row goes before its file. What a stop in between leaves is a file
//! without a row, which `sweep` removes.
//!
//! Lock order: `Core::sync_commit`, then the team store; the directory only after
//! `sync_commit` is free (`Hub::backup` takes the directory first).

use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{PoisonError, RwLock};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::api::{BackupSigner, BackupVaultView, BackupView, TeamKind, VaultBackupsDeleted};
use crate::config::RelayConfig;
use crate::error::{RelayError, RelayResult, codes};
use crate::hostkeys::encode_b64;
use crate::ids::TeamId;
use crate::secret::is_connect_id;
use crate::server::Core;
use crate::server::account::{AccountCaller, actor, conflict, new_id, plan_required, to_value};
use crate::server::directory::TeamRow;
use crate::server::hub::Hub;
use crate::server::store::{Store, db, to_i, to_u};

/// The newest versions of a vault that are always kept.
pub const KEEP_NEWEST: usize = 3;
/// Also kept: the newest version of each of the last days (UTC) that have one.
pub const KEEP_DAYS: usize = 7;
/// The bytes of all versions of one account. Over it the oldest versions go first; the
/// newest version of a vault that has a store never goes.
pub const MAX_ACCOUNT_BYTES: u64 = 1024 * 1_048_576;
/// The versions of one account, with the same rule.
pub const MAX_ACCOUNT_VERSIONS: usize = 1000;
/// The downloads of one account at once; they also count in `sync_transfers_total`.
pub const DOWNLOADS_PER_ACCOUNT: usize = 2;
/// A file without a row is swept after this time: its row may be on its way.
const ORPHAN_SECS: u64 = 3600;

/// What happens to the versions of a vault when its store is deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum History {
    /// A recovery of the account: the versions are what it recovers.
    Keep,
    /// The owner deletes the store or the account, or the data of an ended plan goes.
    Delete,
}

fn path_of(config: &RelayConfig, id: &str) -> PathBuf {
    config.vault_backups_dir().join(format!("{id}.bin"))
}

/// The backup id of a file name, or `None` for any other name.
fn id_of_name(name: &str) -> Option<&str> {
    name.strip_suffix(".bin")
        .filter(|id| is_connect_id(id, "bak_"))
}

// ---- Taking a version. ----

/// The current head of a store, as its team file holds it.
struct Current {
    version: u64,
    size: u64,
    snapshot_sha256: Vec<u8>,
    head_sha256: Vec<u8>,
    head: String,
    signature: Vec<u8>,
    store_device: i64,
    public_key: Vec<u8>,
    pushed_at: i64,
    /// The place of the push among all pushes of the store (`vault_backup.push_order`).
    order: i64,
}

/// The current head. Its `order` is the id of the last `sync_pushed` row of the audit: a
/// push writes that row in the transaction of its head, and no row of a team's audit ever
/// goes. So a later push has a higher one, also after `DELETE /v1/sync` started the versions
/// again, after a restart, and after a step back of the clock.
fn current(conn: &Connection) -> RelayResult<Option<Current>> {
    conn.query_row(
        "SELECT h.version, h.size, h.snapshot_sha256, h.head_sha256, h.head, h.signature, \
         h.device_id, (SELECT d.public_key FROM device d WHERE d.id = h.device_id), h.pushed_at, \
         coalesce((SELECT a.id FROM audit a WHERE a.action = 'sync_pushed' \
           ORDER BY a.id DESC LIMIT 1), 0) \
         FROM sync_head h ORDER BY h.version DESC LIMIT 1",
        [],
        |row| {
            Ok(Current {
                version: to_u(row.get(0)?),
                size: to_u(row.get(1)?),
                snapshot_sha256: row.get(2)?,
                head_sha256: row.get(3)?,
                head: row.get(4)?,
                signature: row.get(5)?,
                store_device: row.get(6)?,
                public_key: row.get(7)?,
                pushed_at: row.get(8)?,
                order: row.get(9)?,
            })
        },
    )
    .optional()
    .map_err(db)
}

/// A version whose file is in place and whose row is not written yet.
pub struct Staged {
    id: String,
    current: Current,
}

fn cannot_store() -> RelayError {
    RelayError::internal("A backup version cannot be stored.")
}

/// Puts the file of `current` in place under a new id: a hard link, else a copy.
fn stage_file(config: &RelayConfig, team: &TeamId, current: Current) -> RelayResult<Staged> {
    let dir = config.vault_backups_dir();
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(_) => return Err(cannot_store()),
    }
    let source = config
        .sync_dir(team)
        .join(format!("{}.bin", current.version));
    let meta = fs::symlink_metadata(&source).map_err(|_| cannot_store())?;
    if !meta.is_file() || meta.len() != current.size {
        return Err(RelayError::internal(
            "The snapshot of a vault store does not match its head.",
        ));
    }
    let id = new_id("bak_")?;
    let target = path_of(config, &id);
    if fs::hard_link(&source, &target).is_err()
        && let Err(error) = crate::server::store::copy_private(&source, &target)
    {
        let _ = fs::remove_file(&target);
        return Err(error);
    }
    if File::open(&dir).and_then(|dir| dir.sync_all()).is_err() {
        let _ = fs::remove_file(&target);
        return Err(cannot_store());
    }
    Ok(Staged { id, current })
}

/// Stages the current version of the store of `core`. The caller holds `sync_commit`, so
/// no push or delete changes the file meanwhile. `None` for a store without a version.
pub fn stage(core: &Core) -> RelayResult<Option<Staged>> {
    core.store
        .with(current)?
        .map(|current| stage_file(&core.config, &core.team, current))
        .transpose()
}

/// Writes the row of a staged version and drops the versions that the limits do not keep.
/// The file goes again when the store is gone or the version is there already. A version
/// that is there from an earlier push (the same head again after `DELETE /v1/sync`, or a row
/// from before `push_order`) keeps its id and its file and takes the place of this push. The
/// caller does not hold `sync_commit`.
fn commit(
    config: &RelayConfig,
    directory: &Store,
    files: &RwLock<()>,
    team: &TeamId,
    staged: Staged,
) -> RelayResult<()> {
    let Staged { id, current } = staged;
    let written = directory.tx(|tx| {
        let store: Option<(String, String, String)> = tx
            .query_row(
                "SELECT account_id, vault_id, name FROM team WHERE id = ?1 AND kind = 'account'",
                params![team.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(db)?;
        let Some((account, vault, name)) = store else {
            return Ok(None);
        };
        if let Some(row) = row_of_head(tx, &current.head_sha256)? {
            if row.order >= current.order {
                return Ok(None);
            }
            // `seq` moves only for a push again: a row from before `push_order` is the same
            // push, so it stays where it is among the other vaults of the account.
            tx.execute(
                "UPDATE vault_backup SET name = ?2, pushed_at = ?3, push_order = ?4, \
                 seq = CASE WHEN push_order > 0 \
                   THEN (SELECT max(seq) + 1 FROM vault_backup) ELSE seq END \
                 WHERE id = ?1",
                params![row.id, name, current.pushed_at, current.order],
            )
            .map_err(db)?;
            let mut dropped = prune(
                tx,
                &account,
                &row.id,
                MAX_ACCOUNT_BYTES,
                MAX_ACCOUNT_VERSIONS,
            )?;
            dropped.push(id.clone());
            return Ok(Some(dropped));
        }
        // The account device behind the store device, while the store still maps it.
        let signer: Option<(String, String)> = tx
            .query_row(
                "SELECT device_id, account_id FROM account_store_device \
                 WHERE team_id = ?1 AND store_device = ?2",
                params![team.as_str(), current.store_device],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db)?;
        let (signer_device, signer_account) = signer.unzip();
        tx.execute(
            "INSERT INTO vault_backup (id, account_id, vault_id, name, team_id, version, size, \
             snapshot_sha256, head_sha256, head, signature, signer_key, signer_device, \
             signer_account, pushed_at, push_order) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                id,
                account,
                vault,
                name,
                team.as_str(),
                to_i(current.version),
                to_i(current.size),
                current.snapshot_sha256,
                current.head_sha256,
                current.head,
                current.signature,
                current.public_key,
                signer_device,
                signer_account,
                current.pushed_at,
                current.order
            ],
        )
        .map_err(db)?;
        prune(tx, &account, &id, MAX_ACCOUNT_BYTES, MAX_ACCOUNT_VERSIONS).map(Some)
    });
    match written {
        Ok(Some(dropped)) => {
            remove_files(config, files, &dropped);
            Ok(())
        }
        Ok(None) => {
            remove_files(config, files, std::slice::from_ref(&id));
            Ok(())
        }
        Err(error) => {
            remove_files(config, files, std::slice::from_ref(&id));
            Err(error)
        }
    }
}

/// `commit` for the open store `core`.
pub fn commit_staged(core: &Core, staged: Staged) -> RelayResult<()> {
    commit(
        &core.config,
        &core.relay_store,
        &core.backup_files,
        &core.team,
        staged,
    )
}

/// The row of a version, as far as a check of it needs it.
struct Kept {
    id: String,
    size: u64,
    snapshot_sha256: Vec<u8>,
    order: i64,
}

/// The version with the head hash `head`.
fn row_of_head(conn: &Connection, head: &[u8]) -> RelayResult<Option<Kept>> {
    conn.query_row(
        "SELECT id, size, snapshot_sha256, coalesce(push_order, 0) FROM vault_backup \
         WHERE head_sha256 = ?1",
        params![head],
        |row| {
            Ok(Kept {
                id: row.get(0)?,
                size: to_u(row.get(1)?),
                snapshot_sha256: row.get(2)?,
                order: row.get(3)?,
            })
        },
    )
    .optional()
    .map_err(db)
}

/// Deletes the files of versions whose rows are gone. While an operator backup copies
/// files (`Hub::backup` holds the write side) they stay, and `sweep` removes them.
fn remove_files(config: &RelayConfig, files: &RwLock<()>, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let Ok(_shared) = files.try_read() else {
        return;
    };
    for id in ids {
        let _ = fs::remove_file(path_of(config, id));
    }
}

// ---- What is kept. ----

/// The versions of the account `?1` with their `place`, 1 for the newest: the order of the
/// pushes, never of `pushed_at` (the clock can step back) or of `version` (`DELETE /v1/sync`
/// starts it again). In one store it is `push_order`. Between stores, whose `push_order` do
/// not compare, it is `seq`, the order of the rows. A row is written after `sync_commit` is
/// free, so a slow writer can add an older version last: such a row counts as written with
/// the first newer version of its store (`written`). A store gets no row once it is gone, so
/// every version of a new store of a vault is newer than those of the store before it.
const ORDERED: &str = "(SELECT v.*, row_number() OVER \
     (ORDER BY v.written DESC, v.pushed DESC, v.seq DESC) AS place \
     FROM (SELECT r.*, coalesce(r.push_order, 0) AS pushed, min(r.seq) OVER \
     (PARTITION BY r.team_id ORDER BY coalesce(r.push_order, 0) DESC, r.seq DESC \
     ROWS UNBOUNDED PRECEDING) AS written \
     FROM vault_backup r WHERE r.account_id = ?1) v)";

/// Deletes the rows that the limits do not keep, and answers their ids. For each vault the
/// newest `KEEP_NEWEST` versions and the newest one of each of the last `KEEP_DAYS` days
/// with a version stay. Then, over `max_bytes` or `max_versions` for the account, the
/// oldest versions go that are not the newest of their vault, then the newest ones of
/// vaults without a store. The newest version of a vault with a store always stays, and so
/// does `written`, the version of this commit, also when newer ones were written before it:
/// the pass and a recovery look for it after the commit. The next commit takes it.
fn prune(
    conn: &Connection,
    account: &str,
    written: &str,
    max_bytes: u64,
    max_versions: usize,
) -> RelayResult<Vec<String>> {
    struct Row {
        id: String,
        vault: String,
        size: u64,
        day: i64,
        live: bool,
        newest: bool,
    }
    let mut rows = {
        let mut statement = conn
            .prepare(&format!(
                "SELECT b.id, b.vault_id, b.size, b.pushed_at / 86400, \
                 EXISTS(SELECT 1 FROM team t WHERE t.kind = 'account' \
                   AND t.account_id = b.account_id AND t.vault_id = b.vault_id) \
                 FROM {ORDERED} b ORDER BY b.place"
            ))
            .map_err(db)?;
        statement
            .query_map(params![account], |row| {
                Ok(Row {
                    id: row.get(0)?,
                    vault: row.get(1)?,
                    size: to_u(row.get(2)?),
                    day: row.get(3)?,
                    live: row.get(4)?,
                    newest: false,
                })
            })
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)?
    };
    let mut dropped = Vec::new();
    // The versions seen of each vault, newest first, and the days that keep one.
    let mut seen: std::collections::HashMap<String, (usize, Vec<i64>)> =
        std::collections::HashMap::new();
    rows.retain_mut(|row| {
        let (count, days) = seen.entry(row.vault.clone()).or_default();
        row.newest = *count == 0;
        *count += 1;
        let of_day = days.len() < KEEP_DAYS && !days.contains(&row.day);
        if of_day {
            days.push(row.day);
        }
        let keep = *count <= KEEP_NEWEST || of_day || row.id == written;
        if !keep {
            dropped.push(row.id.clone());
        }
        keep
    });
    let mut bytes: u64 = rows.iter().map(|row| row.size).sum();
    let mut count = rows.len();
    let older = rows
        .iter()
        .rev()
        .filter(|row| !row.newest && row.id != written);
    let retired = rows.iter().rev().filter(|row| row.newest && !row.live);
    for row in older.chain(retired) {
        if bytes <= max_bytes && count <= max_versions {
            break;
        }
        bytes = bytes.saturating_sub(row.size);
        count -= 1;
        dropped.push(row.id.clone());
    }
    for id in &dropped {
        conn.execute("DELETE FROM vault_backup WHERE id = ?1", params![id])
            .map_err(db)?;
    }
    Ok(dropped)
}

// ---- Keeping up, and the recovery. ----

/// True for a regular file of `size` bytes, and with `hash` also of that SHA-256.
fn intact(path: &Path, size: u64, hash: Option<&[u8]>) -> bool {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == size) {
        return false;
    }
    match hash {
        None => true,
        Some(hash) => File::open(path)
            .and_then(|mut file| sha256(&mut file))
            .is_ok_and(|found| found.as_slice() == hash),
    }
}

fn sha256(file: &mut File) -> std::io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(&buffer[..read]);
    }
}

/// Makes sure that the current version of the store `row` is a backup version, at the place
/// of its push: a push whose version was not stored, and a store from before this module.
/// With `deep` the bytes of the version are hashed too. A version whose file is damaged is
/// taken again.
fn ensure(hub: &Hub, row: &TeamRow, deep: bool) -> RelayResult<()> {
    let config = &hub.config;
    let directory = &hub.directory.store;
    let core = hub.team(&row.id);
    let read = || match &core {
        Some(core) => core.store.with(current),
        // Out of service (it could not be opened, or a deletion stopped halfway).
        None => Store::open_read_only_for(config, &config.team_path(&row.id), &row.file_key)?
            .with(current),
    };
    let good = |head: &[u8], order: i64| -> RelayResult<bool> {
        let Some(kept) = directory.with(|conn| row_of_head(conn, head))? else {
            return Ok(false);
        };
        let id = kept.id;
        let hash = deep.then_some(kept.snapshot_sha256.as_slice());
        if intact(&path_of(config, &id), kept.size, hash) {
            // A row of an earlier push of the same head: `commit` moves it.
            return Ok(kept.order >= order);
        }
        directory.with(|conn| {
            conn.execute("DELETE FROM vault_backup WHERE id = ?1", params![id])
                .map(drop)
                .map_err(db)
        })?;
        remove_files(config, &hub.backup_files, std::slice::from_ref(&id));
        Ok(false)
    };
    let Some(found) = read()? else {
        return Ok(());
    };
    if good(&found.head_sha256, found.order)? {
        return Ok(());
    }
    let staged = {
        let _commit = core.as_ref().map(|core| {
            core.sync_commit
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        });
        // Again under the lock: a push may have moved the head.
        read()?
            .map(|current| stage_file(config, &row.id, current))
            .transpose()?
    };
    let Some(staged) = staged else {
        return Ok(());
    };
    let (head, order) = (staged.current.head_sha256.clone(), staged.current.order);
    commit(config, directory, &hub.backup_files, &row.id, staged)?;
    if deep && !good(&head, order)? {
        return Err(RelayError::internal(
            "The snapshot of a vault store is damaged.",
        ));
    }
    Ok(())
}

/// Before a recovery deletes the stores of `account`: the current version of each is a
/// checked backup version. A store that cannot be read goes on only when an intact version
/// of its vault is there; else the recovery stops here, before anything is deleted.
pub(crate) fn preserve(hub: &Hub, account: &str) -> RelayResult<()> {
    let stores =
        hub.directory.teams()?.into_iter().filter(|row| {
            row.kind == TeamKind::Account && row.account_id.as_deref() == Some(account)
        });
    for row in stores {
        let Err(error) = ensure(hub, &row, true) else {
            continue;
        };
        let vault = row.vault_id.as_deref().unwrap_or_default();
        let versions = hub
            .directory
            .store
            .with(|conn| rows_of(conn, account, vault))?;
        if !versions
            .iter()
            .any(|(id, size, hash)| intact(&path_of(&hub.config, id), *size, Some(hash.as_slice())))
        {
            eprintln!(
                "apassy-relay: a recovery stopped: vault store {} has no backup version and cannot be read: {}",
                row.id, error.message
            );
            return Err(RelayError::internal(
                "A vault copy of this account cannot be kept, so the account is not recovered. Nothing was deleted.",
            ));
        }
        eprintln!(
            "apassy-relay: the current version of vault store {} cannot be kept at a recovery; its earlier backup versions stay: {}",
            row.id, error.message
        );
    }
    Ok(())
}

/// The id, size, and hash of each version of a vault, newest first.
fn rows_of(
    conn: &Connection,
    account: &str,
    vault: &str,
) -> RelayResult<Vec<(String, u64, Vec<u8>)>> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT id, size, snapshot_sha256 FROM {ORDERED} WHERE vault_id = ?2 ORDER BY place"
        ))
        .map_err(db)?;
    statement
        .query_map(params![account, vault], |row| {
            Ok((row.get(0)?, to_u(row.get(1)?), row.get(2)?))
        })
        .map_err(db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db)
}

/// The maintenance pass (`account::maintain`, at start and then once an hour): the current
/// version of each store that has no backup version yet, and the files without a row.
pub fn maintain(hub: &Hub, now: u64) -> RelayResult<()> {
    for row in hub.directory.teams()? {
        if row.kind == TeamKind::Account
            && let Err(error) = ensure(hub, &row, false)
        {
            eprintln!(
                "apassy-relay: vault store {} has no backup of its current version: {}",
                row.id, error.message
            );
        }
    }
    sweep(hub, now)
}

/// Removes the files that no row names, an hour after they came.
fn sweep(hub: &Hub, now: u64) -> RelayResult<()> {
    let Ok(entries) = fs::read_dir(hub.config.vault_backups_dir()) else {
        return Ok(());
    };
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = id_of_name(&name) else {
            continue;
        };
        // `ctime`: a hard link has the `mtime` of its snapshot.
        let old = entry
            .metadata()
            .is_ok_and(|meta| now.saturating_sub(to_u(meta.ctime())) > ORPHAN_SECS);
        if old && !exists(hub, id)? {
            orphans.push(id.to_string());
        }
    }
    remove_files(&hub.config, &hub.backup_files, &orphans);
    Ok(())
}

fn exists(hub: &Hub, id: &str) -> RelayResult<bool> {
    hub.directory.store.with(|conn| {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM vault_backup WHERE id = ?1)",
            params![id],
            |row| row.get(0),
        )
        .map_err(db)
    })
}

// ---- Deletion. ----

/// Deletes the rows of a vault (`None`: of every vault) of `account` in the caller's
/// transaction. The caller deletes the files after the commit (`forget_files`).
pub(crate) fn delete_rows(
    conn: &Connection,
    account: &str,
    vault: Option<&str>,
) -> RelayResult<Vec<String>> {
    let ids = {
        let mut statement = conn
            .prepare(
                "SELECT id FROM vault_backup WHERE account_id = ?1 AND (?2 IS NULL OR vault_id = ?2)",
            )
            .map_err(db)?;
        statement
            .query_map(params![account, vault], |row| row.get(0))
            .map_err(db)?
            .collect::<Result<Vec<String>, _>>()
            .map_err(db)?
    };
    conn.execute(
        "DELETE FROM vault_backup WHERE account_id = ?1 AND (?2 IS NULL OR vault_id = ?2)",
        params![account, vault],
    )
    .map_err(db)?;
    Ok(ids)
}

/// The second half of `delete_rows`, after the commit.
pub(crate) fn forget_files(hub: &Hub, ids: &[String]) {
    remove_files(&hub.config, &hub.backup_files, ids);
}

/// Every version of `account` goes, also of vaults that have no store any more.
pub(crate) fn delete_account(hub: &Hub, account: &str) -> RelayResult<()> {
    let ids = hub
        .directory
        .store
        .tx(|tx| delete_rows(tx, account, None))?;
    forget_files(hub, &ids);
    Ok(())
}

// ---- The routes. ----

fn missing() -> RelayError {
    RelayError::not_found("backup")
}

/// The versions are read under the rule of a pull of the store.
fn check_plan(hub: &Hub, caller: &AccountCaller, now: u64) -> RelayResult<()> {
    if hub
        .accounts
        .plans()
        .plan(&hub.directory.store, &caller.account, now)?
        .can_pull()
    {
        Ok(())
    } else {
        Err(plan_required())
    }
}

/// `GET /v1/account/backups`: the vaults of the caller's account that have a version.
pub(crate) fn vaults(hub: &Hub, caller: &AccountCaller, now: u64) -> RelayResult<Value> {
    check_plan(hub, caller, now)?;
    let views = hub.directory.store.with(|conn| {
        // `name` and `pushed_at` are of the row of `min(place)`, the newest one: SQLite
        // takes the bare columns of a query with one `min()` from the row that has it.
        let mut statement = conn
            .prepare(&format!(
                "SELECT b.vault_id, b.name, b.pushed_at, count(*), sum(b.size), min(b.place), \
                 (SELECT t.id FROM team t WHERE t.kind = 'account' \
                   AND t.account_id = b.account_id AND t.vault_id = b.vault_id) \
                 FROM {ORDERED} b GROUP BY b.vault_id ORDER BY min(b.place)"
            ))
            .map_err(db)?;
        statement
            .query_map(params![caller.account], |row| {
                Ok(BackupVaultView {
                    vault_id: row.get(0)?,
                    name: row.get(1)?,
                    newest_at: to_u(row.get(2)?),
                    versions: to_u(row.get(3)?),
                    bytes: to_u(row.get(4)?),
                    store: row.get(6)?,
                })
            })
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)
    })?;
    to_value(&views)
}

/// `GET /v1/account/backups/{vault_id}`: the versions of one vault, newest first.
pub(crate) fn versions(
    hub: &Hub,
    caller: &AccountCaller,
    vault: &str,
    now: u64,
) -> RelayResult<Value> {
    check_plan(hub, caller, now)?;
    let views = hub.directory.store.with(|conn| {
        let mut statement = conn
            .prepare(&format!(
                "SELECT id, vault_id, name, team_id, version, size, snapshot_sha256, pushed_at, \
                 head, signature, signer_key, signer_device, signer_account FROM {ORDERED} \
                 WHERE vault_id = ?2 ORDER BY place"
            ))
            .map_err(db)?;
        statement
            .query_map(params![caller.account, vault], |row| {
                Ok(BackupView {
                    backup_id: row.get(0)?,
                    vault_id: row.get(1)?,
                    name: row.get(2)?,
                    team_id: row.get(3)?,
                    version: to_u(row.get(4)?),
                    size: to_u(row.get(5)?),
                    snapshot_sha256: crate::sync_head::hex(&row.get::<_, Vec<u8>>(6)?),
                    pushed_at: to_u(row.get(7)?),
                    head: encode_b64(row.get::<_, String>(8)?.as_bytes()),
                    signature: encode_b64(&row.get::<_, Vec<u8>>(9)?),
                    signer: BackupSigner {
                        public_key: encode_b64(&row.get::<_, Vec<u8>>(10)?),
                        device_id: row.get(11)?,
                        account_id: row.get(12)?,
                    },
                })
            })
            .map_err(db)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db)
    })?;
    if views.is_empty() {
        return Err(missing());
    }
    to_value(&views)
}

/// `DELETE /v1/account/backups/{vault_id}`: the versions of a vault without a store. With
/// a store it is 409: the versions go with the deletion of the store.
pub(crate) fn delete(
    hub: &Hub,
    caller: &AccountCaller,
    vault: &str,
    now: u64,
) -> RelayResult<Value> {
    let ids = hub.directory.store.tx(|tx| {
        let live: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM team WHERE kind = 'account' \
                 AND account_id = ?1 AND vault_id = ?2)",
                params![caller.account, vault],
                |row| row.get(0),
            )
            .map_err(db)?;
        if live {
            return Err(conflict(
                "This vault still syncs through Connect. Delete its vault store: its backup versions go with it.",
            ));
        }
        let ids = delete_rows(tx, &caller.account, Some(vault))?;
        if ids.is_empty() {
            return Err(missing());
        }
        hub.directory.audit.write_on(
            tx,
            now,
            &actor(&caller.account),
            "vault_backups_deleted",
            None,
            &json!({"device_id": caller.device, "versions": ids.len()}),
        )?;
        Ok(ids)
    })?;
    forget_files(hub, &ids);
    to_value(&VaultBackupsDeleted {
        vault_id: vault.to_string(),
        deleted: ids.len() as u64,
    })
}

/// One download: a place of the account and of the relay, free again on drop.
pub struct DownloadSlot<'a> {
    hub: &'a Hub,
    account: String,
}

impl<'a> DownloadSlot<'a> {
    fn take(hub: &'a Hub, account: &str) -> RelayResult<Self> {
        let busy = || {
            RelayError::new(
                codes::BUSY,
                "The snapshot transfers are in use. Try again in a moment.",
            )
        };
        let mut open = hub.accounts.backup_downloads();
        if open.get(account).copied().unwrap_or(0) >= DOWNLOADS_PER_ACCOUNT {
            return Err(busy());
        }
        let max = hub.config.limits.sync_transfers_total;
        hub.sync_transfers
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                (active < max).then_some(active + 1)
            })
            .map_err(|_| busy())?;
        *open.entry(account.to_string()).or_insert(0) += 1;
        Ok(Self {
            hub,
            account: account.to_string(),
        })
    }
}

impl Drop for DownloadSlot<'_> {
    fn drop(&mut self) {
        self.hub.sync_transfers.fetch_sub(1, Ordering::Relaxed);
        let mut open = self.hub.accounts.backup_downloads();
        if let Some(count) = open.get_mut(&self.account) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.account);
            }
        }
    }
}

/// An open version, checked against its hash, for the answer of a download.
pub struct Download<'a> {
    pub file: File,
    pub version: u64,
    /// The head text and its signature, b64u.
    pub head: String,
    pub signature: String,
    /// Held until the answer is sent.
    pub slot: DownloadSlot<'a>,
}

/// `GET /v1/account/backups/{vault_id}/{backup_id}`. A version of another account is the
/// 404 of one that does not exist. The bytes are hashed before the first one is sent.
pub(crate) fn open<'a>(
    hub: &'a Hub,
    caller: &AccountCaller,
    vault: &str,
    id: &str,
    now: u64,
) -> RelayResult<Download<'a>> {
    check_plan(hub, caller, now)?;
    let slot = DownloadSlot::take(hub, &caller.account)?;
    let (version, size, hash, head, signature, mut file) = hub.directory.store.with(|conn| {
        let (version, size, hash, head, signature) = conn
            .query_row(
                "SELECT version, size, snapshot_sha256, head, signature FROM vault_backup \
                 WHERE id = ?1 AND account_id = ?2 AND vault_id = ?3",
                params![id, caller.account, vault],
                |row| {
                    Ok((
                        to_u(row.get(0)?),
                        to_u(row.get(1)?),
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?
            .ok_or_else(missing)?;
        // Opened while the row is there: a version that goes now is still readable.
        let file = File::open(path_of(&hub.config, id))
            .map_err(|_| RelayError::internal("The backup version cannot be read."))?;
        Ok((version, size, hash, head, signature, file))
    })?;
    let same = file.metadata().is_ok_and(|meta| meta.len() == size)
        && sha256(&mut file).is_ok_and(|found| found.as_slice() == hash)
        && file.seek(SeekFrom::Start(0)).is_ok();
    if !same {
        eprintln!("apassy-relay: the file of backup version {id} is damaged");
        return Err(RelayError::internal(
            "This backup version is damaged. Use another one.",
        ));
    }
    hub.directory.audit.write(
        &hub.directory.store,
        now,
        &actor(&caller.account),
        "vault_backup_fetched",
        None,
        &json!({"backup_id": id, "device_id": caller.device}),
    )?;
    Ok(Download {
        file,
        version,
        head: encode_b64(head.as_bytes()),
        signature: encode_b64(&signature),
        slot,
    })
}

// ---- The operator's backup. ----

/// A version for a backup of the relay: its file name relative to the data directory, its
/// size, and its hash.
pub(crate) struct BackupFile {
    pub name: String,
    pub size: u64,
    pub sha256: Vec<u8>,
}

/// Every version that `relay.db` names.
pub(crate) fn files(conn: &Connection) -> RelayResult<Vec<BackupFile>> {
    let mut statement = conn
        .prepare("SELECT id, size, snapshot_sha256 FROM vault_backup ORDER BY seq")
        .map_err(db)?;
    statement
        .query_map([], |row| {
            Ok(BackupFile {
                name: format!(
                    "{}/{}.bin",
                    crate::config::VAULT_BACKUPS_DIR,
                    row.get::<_, String>(0)?
                ),
                size: to_u(row.get(1)?),
                sha256: row.get(2)?,
            })
        })
        .map_err(db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db)
}

/// Checks that every one of `files` is in `dir` with its size and hash.
pub(crate) fn verify_files(files: &[BackupFile], dir: &Path) -> RelayResult<()> {
    for file in files {
        if !intact(
            &dir.join(&file.name),
            file.size,
            Some(file.sha256.as_slice()),
        ) {
            return Err(RelayError::internal(format!(
                "{} is missing or damaged.",
                file.name
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    /// The tables that `prune` reads; the vault `live` has a store.
    fn directory() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE team (id TEXT, kind TEXT, account_id TEXT, vault_id TEXT);
             CREATE TABLE vault_backup (seq INTEGER PRIMARY KEY, id TEXT, account_id TEXT,
               vault_id TEXT, team_id TEXT DEFAULT 't', version INTEGER DEFAULT 1,
               size INTEGER, pushed_at INTEGER, push_order INTEGER);
             INSERT INTO team VALUES ('t', 'account', 'a', 'live');",
        )
        .unwrap();
        conn
    }

    fn add(conn: &Connection, id: &str, account: &str, vault: &str, size: i64, at: i64) {
        conn.execute(
            "INSERT INTO vault_backup (id, account_id, vault_id, size, pushed_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, account, vault, size, at],
        )
        .unwrap();
    }

    fn left(conn: &Connection) -> Vec<String> {
        let mut statement = conn
            .prepare("SELECT id FROM vault_backup ORDER BY seq")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Many pushes of one day do not push the versions of the days before out.
    #[test]
    fn the_newest_versions_and_one_of_each_day_stay() {
        let conn = directory();
        for day in 0..10 {
            for push in 0..5 {
                add(
                    &conn,
                    &format!("{day}.{push}"),
                    "a",
                    "live",
                    1,
                    day * DAY + push,
                );
                prune(&conn, "a", "", u64::MAX, usize::MAX).unwrap();
            }
        }
        assert_eq!(
            left(&conn),
            [
                "3.4", "4.4", "5.4", "6.4", "7.4", "8.4", "9.2", "9.3", "9.4"
            ]
        );
    }

    #[test]
    fn the_limits_of_an_account_take_the_oldest_and_never_the_newest_of_a_store() {
        let conn = directory();
        add(&conn, "retired-1", "a", "retired", 10, 0);
        add(&conn, "retired-2", "a", "retired", 10, DAY);
        add(&conn, "live-1", "a", "live", 10, 2 * DAY);
        add(&conn, "live-2", "a", "live", 10, 3 * DAY);
        add(&conn, "other", "b", "live", 10, 0);
        // The versions of another account do not count and do not go.
        assert!(prune(&conn, "a", "", 40, 4).unwrap().is_empty());
        assert_eq!(prune(&conn, "a", "", 30, 4).unwrap(), ["retired-1"]);
        assert_eq!(prune(&conn, "a", "", 30, 2).unwrap(), ["live-1"]);
        assert_eq!(prune(&conn, "a", "", 5, 4).unwrap(), ["retired-2"]);
        assert!(prune(&conn, "a", "", 5, 0).unwrap().is_empty());
        assert_eq!(left(&conn), ["live-2", "other"]);
    }

    /// `add` for a version of the store `team` of the vault `live`: `push` is its version
    /// and its place among the pushes of the store.
    fn add_version(conn: &Connection, id: &str, team: &str, push: (i64, i64), at: i64) {
        add(conn, id, "a", "live", 1, at);
        conn.execute(
            "UPDATE vault_backup SET team_id = ?2, version = ?3, push_order = ?4 WHERE id = ?1",
            params![id, team, push.0, push.1],
        )
        .unwrap();
    }

    fn newest_first(conn: &Connection) -> Vec<String> {
        conn.prepare(&format!("SELECT id FROM {ORDERED} ORDER BY place"))
            .unwrap()
            .query_map(params!["a"], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// The row of an older push comes last: it is the one that goes, also when all pushes
    /// are of one second or the clock went back between them.
    #[test]
    fn a_version_written_late_does_not_take_the_place_of_a_newer_one() {
        for step in [0, 1, -1] {
            let conn = directory();
            for version in [2, 3, 4, 1] {
                add_version(
                    &conn,
                    &format!("v{version}"),
                    "t",
                    (version, 10 * version),
                    DAY + step * version,
                );
            }
            assert_eq!(newest_first(&conn), ["v4", "v3", "v2", "v1"]);
            // The commit that writes it leaves it; the next one takes it.
            assert!(
                prune(&conn, "a", "v1", u64::MAX, usize::MAX)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(prune(&conn, "a", "", u64::MAX, usize::MAX).unwrap(), ["v1"]);
            // The limits of the account leave the newest push, not the newest row.
            assert_eq!(prune(&conn, "a", "", 0, 0).unwrap(), ["v2", "v3"]);
            assert_eq!(left(&conn), ["v4"]);
        }
    }

    /// A new store of the vault starts at version 1 again: in the same second it is still
    /// newer than every version of the store before it, whose own order stays.
    #[test]
    fn in_one_second_the_later_store_is_newer_than_a_higher_version() {
        let conn = directory();
        add_version(&conn, "old-9", "before", (9, 90), DAY);
        add_version(&conn, "old-8", "before", (8, 80), DAY);
        add_version(&conn, "new-1", "t", (1, 2), DAY);
        assert_eq!(newest_first(&conn), ["new-1", "old-9", "old-8"]);
    }

    /// `DELETE /v1/sync` starts the versions of a store again, and the clock steps back at
    /// the same time: the pushes since are the newest, and the limits take the ones before.
    #[test]
    fn after_a_reset_and_a_step_back_of_the_clock_the_new_pushes_stay() {
        let conn = directory();
        for version in 1..=4 {
            let id = format!("old-{version}");
            add_version(&conn, &id, "t", (version, version), 2 * DAY + version);
            prune(&conn, "a", &id, u64::MAX, usize::MAX).unwrap();
        }
        for version in 1..=3 {
            let id = format!("new-{version}");
            add_version(&conn, &id, "t", (version, 10 + version), 2 * DAY - version);
            prune(&conn, "a", &id, u64::MAX, usize::MAX).unwrap();
        }
        // The last three, and the newest one of the day before the step back.
        assert_eq!(newest_first(&conn), ["new-3", "new-2", "new-1", "old-4"]);
        assert_eq!(
            prune(&conn, "a", "", 0, 0).unwrap(),
            ["old-4", "new-1", "new-2"]
        );
    }

    /// The versions of two vaults interleave in the order of their pushes, and a row from
    /// before `push_order` (below 0) is older than every push since.
    #[test]
    fn the_vaults_of_an_account_share_one_order() {
        let conn = directory();
        add_version(&conn, "early", "t", (7, -1), 9 * DAY);
        add_version(&conn, "t-1", "t", (1, 50), DAY);
        add_version(&conn, "u-1", "u", (1, 3), DAY);
        add_version(&conn, "t-2", "t", (2, 51), DAY);
        assert_eq!(newest_first(&conn), ["t-2", "u-1", "t-1", "early"]);
    }

    #[test]
    fn only_a_backup_id_names_a_file() {
        assert_eq!(id_of_name("bak_abcdefgh23.bin"), Some("bak_abcdefgh23"));
        for bad in ["bak_abcdefgh23", "bak_abc.bin", "1.bin", "../x.bin"] {
            assert_eq!(id_of_name(bad), None, "{bad}");
        }
    }
}
