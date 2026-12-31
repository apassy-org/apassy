//! A new vault file and its removal, safe against a crash (contract section 5.1b).
//!
//! `phone.json` is the commit of both. A **marker** in `sync/` names one exact file (vault
//! ID, device, inode) before the first change that a crash could leave half done:
//!
//! - `icloud-import-<id>.json`: a new vault file is about to get its name. The iCloud import
//!   and `create_local_vault` use it. A file that the list does not name goes at the next
//!   start; a file in the list stays.
//! - `remove-<id>.json`: a vault is about to go. When the list does not name it any more, or
//!   its file is gone, the next start finishes the removal. Else the vault stays.
//!
//! Recovery never removes another file that took the same name, and keeps the marker while
//! a file cannot go.
//!
//! Lock order: `opening`, `switching`, the vault, `beside`, then the list.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde::{Deserialize, Serialize};

use apassy::vault::Vault;

use super::config::{Paths, PhoneList, VaultEntry, Written, sync_dir, valid_id};
use super::errors::{CoreError, CoreResult};
use super::icloud::{changed_selection, random_token};
use super::{Core, guard, sidecar};

const MAX_MARKER_BYTES: u64 = 4096;

/// A failure point of the tests: false makes the step fail.
pub(super) type Steps = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Durable proof that a call owns one exact file.
#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    device: u64,
    inode: u64,
}

impl Record {
    fn of(id: &str, file: &Path) -> CoreResult<Self> {
        let (device, inode) = match fs::symlink_metadata(file) {
            Ok(meta) if meta.is_file() => (meta.dev(), meta.ino()),
            // A vault whose file is lost can still leave the list. No file has inode 0.
            Err(error) if error.kind() == ErrorKind::NotFound => (0, 0),
            _ => return Err(CoreError::io()),
        };
        Ok(Self {
            id: id.to_owned(),
            device,
            inode,
        })
    }

    /// Remove the vault file with its lock file when it is the recorded one. False when a
    /// file could not go. Another file under this name stays.
    fn remove_file(&self, file: &Path) -> bool {
        match fs::symlink_metadata(file) {
            Ok(meta) if self.is(&meta) => unlink(file) && unlink(&sidecar(file)),
            Ok(_) => true,
            Err(error) if error.kind() == ErrorKind::NotFound => unlink(&sidecar(file)),
            Err(_) => false,
        }
    }

    fn is(&self, meta: &fs::Metadata) -> bool {
        meta.is_file() && meta.dev() == self.device && meta.ino() == self.inode
    }

    /// Remove every file of a vault that is out of the list. False when one could not go.
    fn delete_vault(&self, paths: &Paths) -> bool {
        let file = paths.vault_file(&self.id);
        if fs::symlink_metadata(&file).is_ok_and(|meta| !self.is(&meta)) {
            // Another vault file took the name: nothing here is of this removal any more.
            return true;
        }
        let sync = paths.data_dir.join("sync");
        let mut gone = self.remove_file(&file);
        gone &= super::request_history::remove(&paths.data_dir, &self.id).is_ok();
        gone &= unlink(&sync.join(format!("{}.json", self.id)));
        // The work files of this vault only (`.<state name>.relay.<purpose>`): another
        // vault may sync, or a join may hold its download.
        let prefix = format!(".{}.relay.", self.id);
        match fs::read_dir(&sync) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with(&prefix))
                    {
                        gone &= unlink(&entry.path());
                    }
                }
            }
            Err(_) => gone = false,
        }
        gone && sync_dir(&paths.data_dir.join("vaults")).is_ok() && sync_dir(&sync).is_ok()
    }
}

/// Remove a file. A file that is not there is removed already.
fn unlink(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(error) => error.kind() == ErrorKind::NotFound,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MarkerKind {
    /// The name is the one of the first iCloud imports, so every version recovers it.
    Publish,
    Remove,
}

impl MarkerKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Publish => "icloud-import-",
            Self::Remove => "remove-",
        }
    }
}

/// A marker on the disk, locked while its call runs. It stays there until [`Self::end`].
pub(super) struct Marker {
    path: PathBuf,
    record: Record,
    _lock: File,
}

impl Marker {
    pub(super) fn new(paths: &Paths, kind: MarkerKind, id: &str, file: &Path) -> CoreResult<Self> {
        let sync = paths.data_dir.join("sync");
        let path = sync.join(format!("{}{id}.json", kind.prefix()));
        let record = Record::of(id, file)?;
        // The prefix "new-" goes at the next start (`clear_unfinished_joins`).
        let temporary = sync.join(format!("new-marker-{}", random_token()?));
        let written = (|| -> CoreResult<File> {
            let mut lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(|_| CoreError::io())?;
            lock.try_lock().map_err(|_| CoreError::io())?;
            let bytes = serde_json::to_vec(&record).map_err(|_| CoreError::io())?;
            lock.write_all(&bytes)
                .and_then(|()| lock.sync_all())
                .map_err(|_| CoreError::io())?;
            // Publish a complete marker while its inode is already locked. Startup never
            // sees an incomplete or temporarily unlocked active marker.
            fs::hard_link(&temporary, &path).map_err(|error| match error.kind() {
                ErrorKind::AlreadyExists => CoreError::new(
                    "busy",
                    "Another change of this vault needs to finish first.",
                ),
                _ => CoreError::io(),
            })?;
            Ok(lock)
        })();
        let _ = fs::remove_file(&temporary);
        let marker = Self {
            path,
            record,
            _lock: written?,
        };
        if sync_dir(&sync).is_err() {
            marker.end();
            return Err(CoreError::io());
        }
        Ok(marker)
    }

    /// The change is complete, or nothing of it is left.
    pub(super) fn end(self) {
        end_marker(&self.path);
    }

    pub(super) fn delete_vault(&self, paths: &Paths) -> bool {
        self.record.delete_vault(paths)
    }
}

fn end_marker(path: &Path) {
    // A marker that stays is read again at the next start, and does no harm there.
    if unlink(path)
        && let Some(dir) = path.parent()
    {
        let _ = sync_dir(dir);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Recovery {
    /// Before the core reads the list: a recovery may still change it.
    Start,
    /// While the core runs: only files that the list does not name.
    Running,
}

/// Finish what a crash, or a file that could not go, left behind. The app process only.
pub(super) fn recover_unfinished(paths: &Paths, when: Recovery) {
    let Ok(entries) = fs::read_dir(paths.data_dir.join("sync")) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some((kind, id)) = name.to_str().and_then(|name| {
            [MarkerKind::Publish, MarkerKind::Remove]
                .into_iter()
                .find_map(|kind| {
                    let id = name.strip_prefix(kind.prefix())?.strip_suffix(".json")?;
                    Some((kind, id))
                })
        }) else {
            continue;
        };
        if !valid_id(id) || !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let Ok(mut marker) = OpenOptions::new().read(true).write(true).open(&path) else {
            continue;
        };
        if marker.try_lock().is_err() {
            continue;
        }
        let mut bytes = Vec::new();
        let read = (&mut marker)
            .take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut bytes);
        let record = serde_json::from_slice::<Record>(&bytes)
            .ok()
            .filter(|record| {
                read.is_ok() && bytes.len() as u64 <= MAX_MARKER_BYTES && record.id == id
            });
        // A damaged marker proves nothing, so it removes nothing.
        let Some(record) = record else {
            end_marker(&path);
            continue;
        };
        // Read after taking the marker lock: a call can commit the list while this core
        // waits for the marker.
        let Ok(mut list) = PhoneList::load(&paths.data_dir) else {
            continue;
        };
        let listed = list.get(id).is_some();
        let file = paths.vault_file(id);
        let done = match kind {
            // The sync state of a Connect vault goes with its file, never with another one.
            MarkerKind::Publish => {
                listed
                    || (record.remove_file(&file)
                        && (fs::symlink_metadata(&file).is_ok() || unlink(&state_file(paths, id))))
            }
            MarkerKind::Remove if !listed => record.delete_vault(paths),
            MarkerKind::Remove => match fs::symlink_metadata(&file) {
                // The removal did not get to the list: the vault stays.
                Ok(_) => true,
                Err(error) if error.kind() == ErrorKind::NotFound && when == Recovery::Start => {
                    list.remove(id);
                    list.commit(&paths.data_dir).is_ok() && record.delete_vault(paths)
                }
                Err(_) => false,
            },
        };
        if done {
            end_marker(&path);
        }
    }
}

/// The relay sync state of the vault `id`.
pub(super) fn state_file(paths: &Paths, id: &str) -> PathBuf {
    paths.data_dir.join("sync").join(format!("{id}.json"))
}

/// A closed new vault under a private name. It goes with its lock file when this drops.
pub(super) struct StagedVault(PathBuf);

impl StagedVault {
    pub(super) fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn remove(&self) -> bool {
        unlink(&self.0) && unlink(&sidecar(&self.0))
    }
}

impl Drop for StagedVault {
    fn drop(&mut self) {
        self.remove();
    }
}

/// A new vault file on its way into the list. Without a commit the file goes again, and the
/// marker stays while it cannot.
struct Publishing {
    file: PathBuf,
    /// The relay sync state that this call put beside the file.
    state: Option<PathBuf>,
    marker: Option<Marker>,
}

impl Publishing {
    fn commit(mut self) {
        if let Some(marker) = self.marker.take() {
            marker.end();
        }
    }

    /// The list on the disk is not known: the next start decides with the marker.
    fn leave(mut self) {
        self.marker = None;
    }
}

impl Drop for Publishing {
    fn drop(&mut self) {
        if let Some(marker) = self.marker.take()
            && self.state.as_deref().is_none_or(unlink)
            && marker.record.remove_file(&self.file)
        {
            marker.end();
        }
    }
}

/// The locks and selections that a new vault started under.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Session {
    closes: u64,
    ends: u64,
}

impl Core {
    /// The failure points of a new vault, of a removal, and of an iCloud publication, for
    /// tests: `steps` gets the name of each step and answers whether it works. It may also
    /// end the process. The app never sets it, and the JSON calls cannot.
    #[doc(hidden)]
    pub fn set_test_steps(&self, steps: impl Fn(&str) -> bool + Send + Sync + 'static) {
        *guard(&self.steps) = Some(Arc::new(steps));
    }

    pub(super) fn step(&self, name: &str) -> CoreResult<()> {
        let steps = guard(&self.steps).clone();
        if steps.is_none_or(|steps| steps(name)) {
            Ok(())
        } else {
            Err(CoreError::io())
        }
    }

    /// Write the list. An error means that the old list is still in place.
    pub(super) fn commit_list(&self, list: &PhoneList) -> CoreResult<Written> {
        self.step("list-write")?;
        let written = list.commit(&self.paths.data_dir)?;
        Ok(match self.step("list-written") {
            Ok(()) => written,
            Err(_) => Written::Unsure,
        })
    }

    pub(super) fn new_vault_session(&self) -> Session {
        let _slot = guard(&self.vault);
        Session {
            closes: self.closes.load(Ordering::SeqCst),
            ends: self.ends.load(Ordering::SeqCst),
        }
    }

    pub(super) fn check_session(&self, session: Session) -> CoreResult<()> {
        if self.closes.load(Ordering::SeqCst) == session.closes
            && self.ends.load(Ordering::SeqCst) == session.ends
        {
            Ok(())
        } else {
            Err(changed_selection())
        }
    }

    /// A vault on this iPhone only: the same file as a Mac makes, its own vault ID, no relay.
    pub(super) fn create_local_vault(
        &self,
        name: &str,
        passphrase: &str,
    ) -> CoreResult<VaultEntry> {
        // The rule of the Mac (`src/vaults.rs`).
        let name = apassy::vaults::check_name(name).map_err(|_| {
            CoreError::invalid(format!(
                "Type a name of 1 to {} characters.",
                apassy::vaults::MAX_NAME_CHARS
            ))
        })?;
        if passphrase.len() < apassy::vault::MIN_PASSPHRASE_BYTES {
            return Err(CoreError::invalid(format!(
                "The passphrase needs at least {} characters.",
                apassy::vault::MIN_PASSPHRASE_BYTES
            )));
        }
        let session = self.new_vault_session();
        // The prefix ".new-" goes at the next start (`clear_unfinished_joins`).
        let path = self.paths.new_vault_file(&random_token()?);
        let staged = StagedVault::new(path.clone());
        let id = {
            // A lock and a suspend wait for the key derivation, so no file lock outlives them.
            let _opening = guard(&self.opening);
            self.check_session(session)?;
            let mut vault = Vault::create(&path, passphrase)?;
            vault.unlock(passphrase)?;
            let id = vault.sync_identity()?.vault_id;
            vault.lock()?;
            id
        };
        if !valid_id(&id) {
            return Err(CoreError::internal("The new vault has no valid ID."));
        }
        self.step("staged")?;
        self.publish_new_vault(staged, VaultEntry::local(id, &name), passphrase, session)
    }

    /// Give the closed vault `staged` its name, open it there, and make it the selected one.
    /// The list is the commit: until then the open vault, its kept passphrase, the vaults
    /// beside it, the questions, the relay, and a waiting iCloud sync stay as they are, and an
    /// error leaves no file.
    pub(super) fn publish_new_vault(
        &self,
        staged: StagedVault,
        entry: VaultEntry,
        passphrase: &str,
        session: Session,
    ) -> CoreResult<VaultEntry> {
        self.publish_vault(staged, None, entry, passphrase, &|| {
            self.check_session(session)
        })
    }

    /// As [`Self::publish_new_vault`], for a vault with a relay too: `state` is its staged sync
    /// state. `still_wanted` says whether the call goes on; it runs under the vault mutex, and
    /// takes no vault, list, or questions mutex.
    pub(super) fn publish_vault(
        &self,
        staged: StagedVault,
        state: Option<&Path>,
        entry: VaultEntry,
        passphrase: &str,
        still_wanted: &dyn Fn() -> CoreResult<()>,
    ) -> CoreResult<VaultEntry> {
        let file = self.paths.vault_file(&entry.id);
        // Drops last: the vault is closed when its file goes.
        let mut publishing = Publishing {
            marker: Some(Marker::new(
                &self.paths,
                MarkerKind::Publish,
                &entry.id,
                &staged.0,
            )?),
            file: file.clone(),
            state: None,
        };
        self.step("marked")?;
        // An exclusive link: no rename may replace an existing vault.
        fs::hard_link(&staged.0, &file).map_err(|_| CoreError::io())?;
        self.step("linked")?;
        if !staged.remove() {
            return Err(CoreError::io());
        }
        sync_dir(&self.paths.data_dir.join("vaults"))?;
        if let Some(staged) = state {
            let state = state_file(&self.paths, &entry.id);
            fs::hard_link(staged, &state).map_err(|_| CoreError::io())?;
            publishing.state = Some(state);
            sync_dir(&self.paths.data_dir.join("sync"))?;
        }
        self.step("named")?;

        let _opening = guard(&self.opening);
        still_wanted()?;
        // Opened under its final name: SQLite makes the journal next to the name that it knows.
        let mut vault = Vault::open(&file)?;
        vault.unlock(passphrase)?;
        self.step("opened")?;
        let _switching = self.switch_active()?;
        let mut slot = guard(&self.vault);
        still_wanted()?;
        // Its relay sync, before the commit: from there on nothing can fail.
        let relay = self.relay_of(&entry)?;
        if guard(&self.list).get(&entry.id).is_some() {
            return Err(CoreError::invalid("This vault is on this iPhone already."));
        }
        // The new vault is the selected one and the one of AutoFill. The vault mutex keeps
        // every other change of the list away until it is in memory too.
        let mut next = guard(&self.list).clone();
        next.put(entry.clone());
        let written = self.commit_list(&next)?;
        if written == Written::Unsure
            && !PhoneList::load(&self.paths.data_dir)
                .is_ok_and(|list| list.get(&entry.id).is_some())
        {
            publishing.leave();
            return Err(CoreError::io());
        }
        // While a power loss can bring the earlier list back, the marker stays: the next start
        // removes a file that this list does not name.
        if written == Written::Durable
            || self.step("list-synced").is_ok() && sync_dir(&self.paths.data_dir).is_ok()
        {
            publishing.commit();
        } else {
            publishing.leave();
        }

        // The vault that was open closes as after a selection: its questions stay, a kept
        // passphrase and the vaults beside it go. Its context first: it takes the vault that
        // the list in memory selects.
        if let Some(previous) = slot.as_ref().filter(|vault| !vault.is_locked()) {
            let _ = self.questions_capture(previous);
        }
        *guard(&self.list) = next;
        let ended = self.questions_switch();
        if let Some(mut previous) = slot.take() {
            let _ = previous.lock();
        }
        self.closes.fetch_add(1, Ordering::SeqCst);
        self.close_beside();
        *guard(&self.kept) = None;
        *guard(&self.icloud_pending) = None;
        // The keys of the earlier sync leave memory, as in `close`: the core can keep a clone.
        let earlier = std::mem::replace(&mut *guard(&self.relay), relay);
        if let Some(earlier) = earlier {
            earlier.forget();
        }
        *guard(&self.status) = super::sync::Memory::default();
        let vault = slot.insert(vault);
        let _ = self.questions_capture(vault);
        self.feed_capture(vault);
        drop(slot);
        ended.finish();
        Ok(entry)
    }
}
