//! Bounded public peer-authority blobs. The small account file atomically commits
//! their content hashes; the account lock covers both hydration and replacement.
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{ConnectError, account::AccountState, device_key::list_hash, list_authority, trust};
use serde::{Deserialize, Serialize};

const MAX_PEER_BYTES: usize = 1024 * 1024;
const MAX_ACCOUNT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerBlob {
    origin: String,
    account_id: String,
    authority: Option<list_authority::State>,
    left: Vec<list_authority::DeviceBinding>,
}

fn directory(path: &Path) -> PathBuf {
    path.with_file_name("trust-cache")
}
fn blob_path(path: &Path, hash: &str) -> Result<PathBuf, ConnectError> {
    if !trust::valid_list_hash(hash) {
        return Err(ConnectError::Local);
    }
    Ok(directory(path).join(format!("{hash}.json")))
}

pub(super) fn lock(path: &Path) -> Result<File, ConnectError> {
    let parent = path.parent().ok_or(ConnectError::Local)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|_| ConnectError::Local)?;
    let meta = fs::symlink_metadata(parent).map_err(|_| ConnectError::Local)?;
    if !meta.is_dir() {
        return Err(ConnectError::Local);
    }
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|_| ConnectError::Local)?;
    }
    let lock_path = path.with_file_name("trust-cache.lock");
    if fs::symlink_metadata(&lock_path).is_ok_and(|meta| !meta.is_file()) {
        return Err(ConnectError::Local);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)
        .map_err(|_| ConnectError::Local)?;
    file.try_lock()
        .map_err(|_| ConnectError::AccountFileUnreadable)?;
    Ok(file)
}

/// The caller holds the account lock until every committed hash has been hydrated.
pub(super) fn hydrate(state: &mut AccountState, path: &Path) -> Result<(), ConnectError> {
    if state.peers.iter().any(|peer| peer.pq_cache.is_some())
        && !fs::symlink_metadata(directory(path)).is_ok_and(|meta| meta.is_dir())
    {
        return Err(ConnectError::Local);
    }
    for peer in &mut state.peers {
        let Some(hash) = &peer.pq_cache else {
            continue;
        };
        let path = blob_path(path, hash)?;
        let meta = fs::symlink_metadata(&path).map_err(|_| ConnectError::AccountFileUnreadable)?;
        if !meta.is_file()
            || meta.permissions().mode() & 0o077 != 0
            || meta.len() > MAX_PEER_BYTES as u64
        {
            return Err(ConnectError::Local);
        }
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| file.take(MAX_PEER_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|_| ConnectError::AccountFileUnreadable)?;
        if bytes.len() > MAX_PEER_BYTES || list_hash(&bytes) != *hash {
            return Err(ConnectError::NotVerified);
        }
        let blob: PeerBlob = serde_json::from_slice(&bytes).map_err(|_| ConnectError::Local)?;
        if blob.origin != state.origin
            || blob.account_id != peer.account_id
            || blob.left.len() > super::share::MAX_PEER_LEFT
            || blob
                .authority
                .as_ref()
                .is_some_and(|authority| !authority.is_valid(&state.origin, &peer.account_id))
        {
            return Err(ConnectError::NotVerified);
        }
        peer.pq_authority = blob.authority;
        peer.pq_left = blob.left;
        // The serialized reference is an I/O detail; runtime equality compares trust.
        peer.pq_cache = None;
    }
    Ok(())
}

fn references(value: &serde_json::Value) -> BTreeSet<String> {
    value
        .get("peers")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|peer| peer.get("pq_cache").and_then(serde_json::Value::as_str))
        .filter(|hash| trust::valid_list_hash(hash))
        .map(str::to_owned)
        .collect()
}

/// Prune only this module's hash-named regular files while holding the account lock.
/// Unknown files and symlinks are never traversed or removed.
fn prune(path: &Path, keep: &BTreeSet<String>) -> Result<(), ConnectError> {
    match fs::symlink_metadata(directory(path)) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(ConnectError::Local),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ConnectError::Local),
    }
    let rows = match fs::read_dir(directory(path)) {
        Ok(rows) => rows,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(ConnectError::Local),
    };
    for row in rows {
        let row = row.map_err(|_| ConnectError::Local)?;
        let name = row.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let temporary = name.ends_with(".json.new");
        let Some(hash) = name
            .strip_suffix(".json.new")
            .or_else(|| name.strip_suffix(".json"))
        else {
            continue;
        };
        if trust::valid_list_hash(hash)
            && (temporary || !keep.contains(hash))
            && row.file_type().is_ok_and(|kind| kind.is_file())
        {
            fs::remove_file(row.path()).map_err(|_| ConnectError::Local)?;
        }
    }
    Ok(())
}

/// Serialize compact account metadata and write every referenced blob durably first.
/// Existing hash-named immutable blobs need neither rewriting nor reading on refresh.
pub(super) fn encode(state: &AccountState, path: &Path) -> Result<Vec<u8>, ConnectError> {
    let mut value = serde_json::to_value(state).map_err(|_| ConnectError::Local)?;
    let previous = File::open(path).and_then(|file| {
        let mut bytes = Vec::new();
        file.take(MAX_ACCOUNT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    let old = match previous {
        Ok(bytes) if bytes.len() <= MAX_ACCOUNT_BYTES => {
            if state.disk_revision.borrow().as_deref() != Some(list_hash(&bytes).as_str()) {
                return Err(ConnectError::Conflict);
            }
            Some(
                serde_json::from_slice::<serde_json::Value>(&bytes)
                    .map_err(|_| ConnectError::Local)?,
            )
        }
        Ok(_) => return Err(ConnectError::Local),
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && state.disk_revision.borrow().is_none() =>
        {
            None
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConnectError::Conflict);
        }
        Err(_) => return Err(ConnectError::AccountFileUnreadable),
    };
    // Recover orphan blobs from a crash before the previous account-file commit.
    prune(path, &old.as_ref().map(references).unwrap_or_default())?;
    let rows = value
        .get_mut("peers")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or(ConnectError::Local)?;
    for (peer, row) in state.peers.iter().zip(rows) {
        if peer.pq_authority.is_none() && peer.pq_left.is_empty() {
            row.as_object_mut()
                .ok_or(ConnectError::Local)?
                .remove("pq_cache");
            continue;
        }
        let blob = PeerBlob {
            origin: state.origin.clone(),
            account_id: peer.account_id.clone(),
            authority: peer.pq_authority.clone(),
            left: peer.pq_left.clone(),
        };
        let bytes = serde_json::to_vec(&blob).map_err(|_| ConnectError::Local)?;
        if bytes.len() > MAX_PEER_BYTES {
            return Err(ConnectError::Local);
        }
        let hash = list_hash(&bytes);
        let target = blob_path(path, &hash)?;
        match fs::symlink_metadata(&target) {
            Ok(meta)
                if meta.is_file()
                    && meta.len() == bytes.len() as u64
                    && meta.permissions().mode() & 0o077 == 0 => {}
            Ok(_) => return Err(ConnectError::Local),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                super::account::write_private(&target, &bytes)?
            }
            Err(_) => return Err(ConnectError::Local),
        }
        row.as_object_mut()
            .ok_or(ConnectError::Local)?
            .insert("pq_cache".into(), serde_json::Value::String(hash));
    }
    if directory(path).exists() {
        File::open(directory(path))
            .and_then(|dir| dir.sync_all())
            .map_err(|_| ConnectError::Local)?;
    }
    let bytes = serde_json::to_vec(&value).map_err(|_| ConnectError::Local)?;
    if bytes.len() > MAX_ACCOUNT_BYTES {
        return Err(ConnectError::Local);
    }
    Ok(bytes)
}

/// Called only after the account file rename and directory fsync completed.
pub(super) fn committed(path: &Path, bytes: &[u8]) -> Result<(), ConnectError> {
    let value = serde_json::from_slice(bytes).map_err(|_| ConnectError::Local)?;
    prune(path, &references(&value))
}

/// Remove only generated public cache blobs after an explicit account forget.
/// The caller still holds the stable account lock.
pub(super) fn forgotten(path: &Path) -> Result<(), ConnectError> {
    prune(path, &BTreeSet::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::{AccountSigner, MemoryKeyStore};
    use crate::sync::encode_b64u;

    fn state() -> AccountState {
        let store = MemoryKeyStore::new();
        let signer = AccountSigner::open_or_create(&store).unwrap();
        AccountState::for_root(
            "https://connect.example.test",
            "acc_k7m2q4x3ca",
            "dev_k7m2q4x3ca",
            "Synthetic",
            &signer.public_key_b64u(),
            1,
        )
    }

    fn add_peer(state: &mut AccountState, bindings: usize) {
        let left: Vec<_> = (0..bindings)
            .map(|seed| list_authority::DeviceBinding {
                identity: state.public_key.clone(),
                public_key: encode_b64u(&vec![
                    seed as u8;
                    super::super::device_key::LOGIN_PQ_PUBLIC_BYTES
                ]),
            })
            .collect();
        state.peers.push(serde_json::from_value(serde_json::json!({
            "account_id":crate::connect::words::new_account_id().unwrap(), "root":state.root,
            "via":null,"name":"","list_version":0,"list_head":"","known":[],"left":[],"suspended":false,
            "pq_left":left
        })).unwrap());
    }

    #[test]
    fn large_peer_history_stays_out_of_the_small_account_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.json");
        let mut state = state();
        for _ in 0..super::super::share::MAX_PEERS {
            add_peer(&mut state, super::super::share::MAX_PEER_LEFT);
        }
        state.save(&path).unwrap();
        let account_bytes = fs::read(&path).unwrap();
        assert!(account_bytes.len() < 128 * 1024);
        assert!(!String::from_utf8_lossy(&account_bytes).contains("pq_left"));
        let cache_bytes: u64 = fs::read_dir(directory(&path))
            .unwrap()
            .map(|row| row.unwrap().metadata().unwrap().len())
            .sum();
        assert!(cache_bytes > MAX_ACCOUNT_BYTES as u64);
        assert_eq!(AccountState::load(&path).unwrap().unwrap(), state);
    }

    #[test]
    fn stale_snapshot_cannot_overwrite_a_committed_revision_or_new_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.json");
        let mut current = state();
        current.save(&path).unwrap();
        let stale = current.clone();
        current.name = Some("Updated locally".into());
        current.save(&path).unwrap();
        assert_eq!(stale.save(&path), Err(ConnectError::Conflict));
        assert_eq!(AccountState::load(&path).unwrap().unwrap(), current);
        let held = lock(&path).unwrap();
        assert_eq!(
            AccountState::load(&path),
            Err(ConnectError::AccountFileUnreadable)
        );
        drop(held);
        assert_eq!(AccountState::load(&path).unwrap().unwrap(), current);
    }

    #[test]
    fn uncommitted_blob_writes_leave_the_previous_snapshot_recoverable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.json");
        let mut committed = state();
        add_peer(&mut committed, 1);
        committed.save(&path).unwrap();
        let bytes = fs::read(&path).unwrap();
        let mut interrupted = committed.clone();
        interrupted.peers[0].pq_left[0].public_key =
            encode_b64u(&vec![91; super::super::device_key::LOGIN_PQ_PUBLIC_BYTES]);
        let guard = lock(&path).unwrap();
        let _uncommitted_account = encode(&interrupted, &path).unwrap();
        drop(guard); // Simulate process exit before account rename.
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(AccountState::load(&path).unwrap().unwrap(), committed);
        committed.save(&path).unwrap();
        assert_eq!(fs::read_dir(directory(&path)).unwrap().count(), 1);
    }

    #[test]
    fn failed_new_blob_write_preserves_committed_metadata_and_previous_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.json");
        let mut committed = state();
        add_peer(&mut committed, 1);
        committed.save(&path).unwrap();
        let original = fs::read(&path).unwrap();
        let mut changed = committed.clone();
        changed.peers[0].pq_left[0].public_key =
            encode_b64u(&vec![72; super::super::device_key::LOGIN_PQ_PUBLIC_BYTES]);
        let peer = &changed.peers[0];
        let bytes = serde_json::to_vec(&PeerBlob {
            origin: changed.origin.clone(),
            account_id: peer.account_id.clone(),
            authority: peer.pq_authority.clone(),
            left: peer.pq_left.clone(),
        })
        .unwrap();
        fs::create_dir(blob_path(&path, &list_hash(&bytes)).unwrap()).unwrap();
        assert_eq!(changed.save(&path), Err(ConnectError::Local));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(AccountState::load(&path).unwrap().unwrap(), committed);
    }

    #[test]
    fn cache_substitution_is_rejected_before_any_signer_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.json");
        let mut committed = state();
        add_peer(&mut committed, 1);
        committed.save(&path).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let hash = value["peers"][0]["pq_cache"].as_str().unwrap();
        let cache = blob_path(&path, hash).unwrap();
        let mut bytes = fs::read(&cache).unwrap();
        bytes[0] ^= 1;
        fs::write(cache, bytes).unwrap();
        assert_eq!(AccountState::load(&path), Err(ConnectError::NotVerified));
    }
}
