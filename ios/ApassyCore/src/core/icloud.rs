//! iCloud transports closed encrypted snapshots. Swift owns file coordination and
//! bookmarks; this module never opens a provider URL. A prepare merges locally, but
//! only a completion after coordinated publication can report a completed sync.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;

use apassy::vault::{MergeReport, SyncCopy, SyncScope, Vault, VaultErrorKind};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::config::{PhoneList, VaultEntry, Written, valid_id};
use super::local_vault::{Recovery, StagedVault, recover_unfinished};
use super::sync::{Merged, Status, StatusAnswer, VaultAnswer};
use super::wire::{Secret, ok, params};
use super::{Core, CoreError, CoreResult, guard, now};

/// Bound disk use and provider input before SQLCipher opens it.
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

/// What a token completes. One waits at a time, so a new prepare ends every earlier one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    /// A sync of a vault that has its iCloud file.
    Sync,
    /// The first iCloud file of a vault that is only on this iPhone.
    Publish,
}

pub(super) struct Pending {
    operation: Operation,
    token: String,
    vault_id: String,
    closes: u64,
    epoch: [u8; 32],
    content: [u8; 32],
    pushed: bool,
    merged: Merged,
}

#[derive(Deserialize)]
struct Import {
    input_path: PathBuf,
    name: String,
    passphrase: Secret,
}

#[derive(Deserialize)]
struct Prepare {
    vault_id: String,
    input_path: PathBuf,
    output_path: PathBuf,
    #[serde(default)]
    passphrase: Option<Secret>,
}

#[derive(Serialize)]
struct Prepared {
    token: String,
    input_sha256: String,
    output_sha256: Option<String>,
    write_required: bool,
    rekeyed: bool,
}

#[derive(Deserialize)]
struct Complete {
    vault_id: String,
    token: String,
}

#[derive(Deserialize)]
struct PublishPrepare {
    vault_id: String,
    output_path: PathBuf,
    passphrase: Secret,
}

#[derive(Serialize)]
struct PublishPrepared {
    token: String,
    output_sha256: String,
}

#[derive(Deserialize)]
struct PublishAttach {
    vault_id: String,
    input_path: PathBuf,
    output_path: PathBuf,
}

#[derive(Serialize)]
struct Published<'a> {
    vault: &'a VaultEntry,
    status: Status,
}

/// Private temporary files disappear on every return, including an error.
struct WorkDir(PathBuf);

impl WorkDir {
    fn new(root: &Path) -> CoreResult<Self> {
        let path = root.join(format!(".core-{}", random_token()?));
        fs::create_dir(&path).map_err(|_| CoreError::io())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .map_err(|_| CoreError::io())?;
        Ok(Self(path))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn random_token() -> CoreResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| CoreError::io())?;
    Ok(hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(DIGITS[usize::from(byte >> 4)] as char);
        value.push(DIGITS[usize::from(byte & 15)] as char);
    }
    value
}

fn too_large() -> CoreError {
    CoreError::new("too_large", "The vault file is larger than 64 MiB.")
}

fn occupied() -> CoreError {
    CoreError::new("occupied", "Another file has this name.")
}

pub(super) fn changed_selection() -> CoreError {
    CoreError::new(
        "cancelled",
        "The vault selection or lock state changed. Try again.",
    )
}

impl Core {
    pub(super) fn icloud_call(&self, op: &str, request: &str) -> CoreResult<String> {
        match op {
            "icloud_import" => {
                let input: Import = params(request)?;
                let entry = self.icloud_import(input)?;
                Ok(ok(&VaultAnswer { vault: &entry }))
            }
            "icloud_sync_prepare" => {
                let input: Prepare = params(request)?;
                self.icloud_prepare(input).map(|answer| ok(&answer))
            }
            "icloud_sync_complete" => {
                let input: Complete = params(request)?;
                self.icloud_complete(input)?;
                Ok(ok(&StatusAnswer {
                    status: self.status(),
                }))
            }
            "icloud_publish_prepare" => {
                let input: PublishPrepare = params(request)?;
                self.icloud_publish_prepare(input).map(|answer| ok(&answer))
            }
            "icloud_publish_attach" => {
                let input: PublishAttach = params(request)?;
                self.icloud_publish_attach(input).map(|answer| ok(&answer))
            }
            "icloud_publish_complete" => {
                let input: Complete = params(request)?;
                let entry = self.icloud_publish_complete(input)?;
                Ok(ok(&Published {
                    vault: &entry,
                    status: self.status(),
                }))
            }
            _ => Err(CoreError::invalid("This iCloud call is not known.")),
        }
    }

    fn transfer_root(&self) -> CoreResult<PathBuf> {
        let path = self.paths.data_dir.join("icloud-transfer");
        let meta = fs::symlink_metadata(&path).map_err(|_| CoreError::io())?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(CoreError::invalid(
                "The transfer folder must be a private folder.",
            ));
        }
        fs::canonicalize(path).map_err(|_| CoreError::io())
    }

    /// A path can use the configured data directory or its canonical form. Every
    /// component below the transfer root must be literal and free of symlinks.
    fn transfer_path(&self, path: &Path, input: bool) -> CoreResult<PathBuf> {
        let root = self.transfer_root()?;
        let configured = self.paths.data_dir.join("icloud-transfer");
        let relative = path
            .strip_prefix(&root)
            .or_else(|_| path.strip_prefix(&configured))
            .map_err(|_| CoreError::invalid("Use a file in the private transfer folder."))?;
        if !path.is_absolute()
            || relative.as_os_str().is_empty()
            || relative
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(CoreError::invalid("The transfer path is not valid."));
        }
        let parts: Vec<_> = relative.components().collect();
        let mut checked = root;
        for (index, part) in parts.iter().enumerate() {
            checked.push(part.as_os_str());
            let final_part = index + 1 == parts.len();
            match fs::symlink_metadata(&checked) {
                Ok(meta) if !final_part && meta.is_dir() && !meta.file_type().is_symlink() => {}
                Ok(meta)
                    if final_part
                        && input
                        && meta.is_file()
                        && !meta.file_type().is_symlink()
                        && meta.nlink() == 1 =>
                {
                    if meta.len() > MAX_SNAPSHOT_BYTES {
                        return Err(too_large());
                    }
                }
                Err(error)
                    if final_part && !input && error.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    return Err(CoreError::invalid(
                        "The input must be a regular private file. The output must be a new file.",
                    ));
                }
            }
        }
        Ok(checked)
    }

    /// Copy the caller's snapshot to a core-owned file. Hash the actual bytes used by
    /// SQLCipher. Reject SQLite companions instead of silently losing WAL content.
    fn take_snapshot(&self, input: &Path, target: &Path) -> CoreResult<String> {
        let checked = self.transfer_path(input, true)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut companion = checked.as_os_str().to_os_string();
            companion.push(suffix);
            match fs::symlink_metadata(PathBuf::from(companion)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(CoreError::invalid("Use a closed encrypted vault snapshot.")),
            }
        }
        let before = fs::symlink_metadata(&checked).map_err(|_| CoreError::io())?;
        let mut source = File::open(&checked).map_err(|_| CoreError::io())?;
        let opened = source.metadata().map_err(|_| CoreError::io())?;
        if before.dev() != opened.dev()
            || before.ino() != opened.ino()
            || opened.nlink() != 1
            || !opened.is_file()
        {
            return Err(CoreError::invalid("The transfer file changed. Try again."));
        }
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(target)
            .map_err(|_| CoreError::io())?;
        let mut hash = Context::new(&SHA256);
        let mut bytes = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let count = source.read(&mut bytes).map_err(|_| CoreError::io())?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > MAX_SNAPSHOT_BYTES {
                return Err(too_large());
            }
            output
                .write_all(&bytes[..count])
                .map_err(|_| CoreError::io())?;
            hash.update(&bytes[..count]);
        }
        output.sync_all().map_err(|_| CoreError::io())?;
        Ok(hex(hash.finish().as_ref()))
    }

    fn icloud_import(&self, input: Import) -> CoreResult<VaultEntry> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(CoreError::invalid("Type a name of 1 to 64 bytes."));
        }
        // The existing selected vault stays unchanged on every failure.
        let session = self.new_vault_session();
        recover_unfinished(&self.paths, Recovery::Running);
        let work = WorkDir::new(&self.transfer_root()?)?;
        let snapshot = work.0.join("input.apassy");
        self.take_snapshot(&input.input_path, &snapshot)?;
        let identity = Vault::inspect_sync_copy(&snapshot, input.passphrase.expose())?;
        let id = identity.vault_id;
        if !valid_id(&id) {
            return Err(CoreError::new(
                "damaged",
                "The copy has an invalid vault ID.",
            ));
        }
        if guard(&self.list).get(&id).is_some() {
            return Err(CoreError::invalid("This vault is on this iPhone already."));
        }

        // A generation-zero raw Mac vault is accepted by inspect_sync_copy. Adopt
        // only after a private export strips ALL local tables, not only device keys.
        let staging = work.0.join("raw.apassy");
        let (mut raw, _) = Vault::adopt_sync_copy(&snapshot, &staging, input.passphrase.expose())?;
        raw.unlock(input.passphrase.expose())?;
        let stripped = work.0.join("stripped.apassy");
        raw.write_sync_copy(&stripped, &self.device_name)?;
        drop(raw);

        let staged_file = work.0.join("phone.apassy");
        let staged = StagedVault::new(staged_file.clone());
        let (staged_vault, _) =
            Vault::adopt_sync_copy(&stripped, &staged_file, input.passphrase.expose())?;
        drop(staged_vault);
        let entry = VaultEntry {
            sync_source: Some("icloud".to_owned()),
            ..VaultEntry::local(id, name)
        };
        self.publish_new_vault(staged, entry, input.passphrase.expose(), session)
    }

    fn icloud_prepare(&self, input: Prepare) -> CoreResult<Prepared> {
        let closes = self.with_vault(|vault| {
            let entry = self.selected()?;
            if entry.id != input.vault_id
                || !entry.is_icloud()
                || vault.sync_identity()?.vault_id != input.vault_id
            {
                return Err(CoreError::invalid("Select this iCloud vault before sync."));
            }
            *guard(&self.icloud_pending) = None;
            Ok(self.closes.load(Ordering::SeqCst))
        })?;
        let work = WorkDir::new(&self.transfer_root()?)?;
        let snapshot = work.0.join("input.apassy");
        let input_sha256 = self.take_snapshot(&input.input_path, &snapshot)?;
        let output = self.transfer_path(&input.output_path, false)?;
        let mut rekeyed = false;
        let result = self.with_vault_mut(|vault| {
            if self.closes.load(Ordering::SeqCst) != closes {
                return Err(changed_selection());
            }
            let entry = self.selected()?;
            if entry.id != input.vault_id || !entry.is_icloud()
                || vault.sync_identity()?.vault_id != input.vault_id
            {
                return Err(CoreError::invalid("Select this iCloud vault before sync."));
            }
            // A new attempt makes every earlier prepare token invalid.
            *guard(&self.icloud_pending) = None;
            if let Some(passphrase) = input.passphrase.as_ref() {
                let changed = vault.take_passphrase_of_copy_report(&snapshot, passphrase.expose());
                rekeyed = changed.as_ref().map_or_else(|failure| failure.rekeyed, |()| true);
                if rekeyed {
                    let mut kept = guard(&self.kept);
                    if kept.is_some() {
                        *kept = Some(Zeroizing::new(passphrase.expose().to_owned()));
                    }
                }
                changed.map_err(|failure| CoreError::from(failure.error))?;
            }
            let scope = SyncScope::vault();
            let merge = vault.merge_from(&snapshot, &scope).map_err(|error| {
                if error.kind() == VaultErrorKind::WrongKeyOrCorrupt {
                    CoreError::new("needs_passphrase", "The iCloud copy needs its passphrase. Check the file and type the passphrase.")
                } else { error.into() }
            })?;
            if merge.changed_local() {
                let mut memory = guard(&self.status);
                memory.version = memory.version.saturating_add(1);
            }
            let prepared = self.after_merge(
                vault,
                Operation::Sync,
                merge,
                input_sha256,
                (&input.output_path, &output),
            )?;
            let mut memory = guard(&self.status);
            memory.state = Some("pending");
            memory.message = Some("The iCloud Drive file still needs a check.".to_owned());
            memory.pushed = false;
            Ok(Prepared { rekeyed, ..prepared })
        });
        result.map_err(|mut error| {
            error.rekeyed = rekeyed;
            error
        })
    }

    /// The vault holds everything of the snapshot now: write the output when the file needs
    /// it, and keep the token of `operation`. `output` is the path of the call and its checked
    /// form.
    fn after_merge(
        &self,
        vault: &mut Vault,
        operation: Operation,
        merge: MergeReport,
        input_sha256: String,
        output: (&Path, &Path),
    ) -> CoreResult<Prepared> {
        let mut content = vault.sync_content(&SyncScope::vault())?;
        // A snapshot of an earlier schema gets a copy of the current schema, also
        // with the same content. The input snapshot itself never changes.
        let write_required = content != merge.remote_content || merge.remote_outdated();
        let output_sha256 = if write_required {
            // Recheck the absent destination after the merge and key derivation.
            self.transfer_path(output.0, false)?;
            let copy = self.write_output(vault, output.1)?;
            content = copy.content;
            Some(hex(&copy.sha256))
        } else {
            None
        };
        let token = random_token()?;
        *guard(&self.icloud_pending) = Some(Pending {
            operation,
            token: token.clone(),
            vault_id: vault.sync_identity()?.vault_id,
            closes: self.closes.load(Ordering::SeqCst),
            epoch: vault.epoch(),
            content,
            pushed: write_required,
            merged: Merged {
                inserted: merge.inserted,
                updated: merge.updated,
                deleted: merge.deleted,
                conflicts: merge.conflicts.len(),
            },
        });
        Ok(Prepared {
            token,
            input_sha256,
            output_sha256,
            write_required,
            rekeyed: false,
        })
    }

    /// The stripped encrypted copy of `vault` at `output`, within the size limit.
    fn write_output(&self, vault: &mut Vault, output: &Path) -> CoreResult<SyncCopy> {
        let copy = vault.write_sync_copy(output, &self.device_name)?;
        if fs::metadata(output).map_err(|_| CoreError::io())?.len() > MAX_SNAPSHOT_BYTES {
            let _ = fs::remove_file(output);
            return Err(too_large());
        }
        Ok(copy)
    }

    // ---- The first iCloud file of a vault that is only on this iPhone. ----

    /// The selected vault is `id`, and it has no sync of any kind.
    fn require_unpublished(&self, vault: &Vault, id: &str) -> CoreResult<()> {
        let entry = self.selected()?;
        if entry.id != id || !entry.is_only_copy() || vault.sync_identity()?.vault_id != id {
            return Err(CoreError::invalid(
                "Select a vault that is only on this iPhone.",
            ));
        }
        Ok(())
    }

    /// Write the first copy, and prove that it opens alone with the passphrase and has the
    /// vault and its content. The vault stays a local one until the completion.
    fn icloud_publish_prepare(&self, input: PublishPrepare) -> CoreResult<PublishPrepared> {
        let closes = self.with_vault(|vault| {
            self.require_unpublished(vault, &input.vault_id)?;
            *guard(&self.icloud_pending) = None;
            Ok(self.closes.load(Ordering::SeqCst))
        })?;
        let passphrase = input.passphrase.expose();
        Vault::verify_passphrase_at(&self.paths.vault_file(&input.vault_id), passphrase).map_err(
            |error| match error.kind() {
                VaultErrorKind::InvalidInput => VaultErrorKind::WrongKeyOrCorrupt.into(),
                kind => CoreError::from(kind),
            },
        )?;
        let work = WorkDir::new(&self.transfer_root()?)?;
        let output = self.transfer_path(&input.output_path, false)?;
        let (copy, epoch) = self.with_vault_mut(|vault| {
            if self.closes.load(Ordering::SeqCst) != closes {
                return Err(changed_selection());
            }
            self.require_unpublished(vault, &input.vault_id)?;
            Ok((self.write_output(vault, &output)?, vault.epoch()))
        })?;
        let checked = {
            // A lock and a suspend wait for this file too.
            let _opening = guard(&self.opening);
            Vault::adopt_sync_copy(&output, &work.0.join("check.apassy"), passphrase)
                .map(|(_, adopted)| adopted)
        };
        let whole = checked.is_ok_and(|adopted| {
            adopted.identity.vault_id == input.vault_id && adopted.content == copy.content
        });
        if !whole {
            let _ = fs::remove_file(&output);
            return Err(CoreError::new(
                "damaged",
                "The encrypted copy did not pass its check.",
            ));
        }
        let token = random_token()?;
        self.with_vault(|vault| {
            if self.closes.load(Ordering::SeqCst) != closes || vault.epoch() != epoch {
                return Err(changed_selection());
            }
            *guard(&self.icloud_pending) = Some(Pending {
                operation: Operation::Publish,
                token: token.clone(),
                vault_id: input.vault_id,
                closes,
                epoch,
                content: copy.content,
                pushed: true,
                merged: Merged::default(),
            });
            Ok(())
        })?;
        Ok(PublishPrepared {
            token,
            output_sha256: hex(&copy.sha256),
        })
    }

    /// The destination has a file already, from an earlier try or from another device. The
    /// same vault under the same key merges, both sides of a conflict stay, and the key never
    /// changes here. Every other file is `occupied`: the app takes the next free name.
    fn icloud_publish_attach(&self, input: PublishAttach) -> CoreResult<Prepared> {
        let closes = self.with_vault(|vault| {
            self.require_unpublished(vault, &input.vault_id)?;
            *guard(&self.icloud_pending) = None;
            Ok(self.closes.load(Ordering::SeqCst))
        })?;
        let work = WorkDir::new(&self.transfer_root()?)?;
        let snapshot = work.0.join("input.apassy");
        let input_sha256 = self
            .take_snapshot(&input.input_path, &snapshot)
            .map_err(|error| match error.code {
                "too_large" => occupied(),
                _ => error,
            })?;
        let output = self.transfer_path(&input.output_path, false)?;
        self.with_vault_mut(|vault| {
            if self.closes.load(Ordering::SeqCst) != closes {
                return Err(changed_selection());
            }
            self.require_unpublished(vault, &input.vault_id)?;
            let merge = vault
                .merge_from(&snapshot, &SyncScope::vault())
                .map_err(|error| match error.kind() {
                    VaultErrorKind::WrongKeyOrCorrupt
                    | VaultErrorKind::OtherVault
                    | VaultErrorKind::Damaged
                    | VaultErrorKind::UnsupportedSchema
                    | VaultErrorKind::InvalidInput => occupied(),
                    kind => kind.into(),
                })?;
            if merge.changed_local() {
                let mut memory = guard(&self.status);
                memory.version = memory.version.saturating_add(1);
            }
            self.after_merge(
                vault,
                Operation::Publish,
                merge,
                input_sha256,
                (&input.output_path, &output),
            )
        })
    }

    /// Swift read the published file back: the vault is an iCloud vault from now on. The list
    /// is the commit; without it the vault stays a local one, whole and open.
    fn icloud_publish_complete(&self, input: Complete) -> CoreResult<VaultEntry> {
        self.with_vault(|vault| {
            let prepared = self.take_pending(Operation::Publish, &input)?;
            self.require_unpublished(vault, &prepared.vault_id)?;
            if self.closes.load(Ordering::SeqCst) != prepared.closes
                || vault.epoch() != prepared.epoch
            {
                return Err(changed_selection());
            }
            let unchanged = vault.sync_content(&SyncScope::vault())? == prepared.content;
            let is_icloud = |list: &PhoneList| {
                list.get(&prepared.vault_id)
                    .is_some_and(VaultEntry::is_icloud)
            };
            let connect = |list: &mut PhoneList| {
                if let Some(entry) = list
                    .vaults
                    .iter_mut()
                    .find(|entry| entry.id == prepared.vault_id)
                {
                    entry.sync_source = Some("icloud".to_owned());
                }
            };
            let mut next = self.list_for_file();
            connect(&mut next);
            if self.commit_list(&next)? == Written::Unsure
                && !PhoneList::load(&self.paths.data_dir).is_ok_and(|list| is_icloud(&list))
            {
                return Err(CoreError::io());
            }
            let entry = {
                let mut list = guard(&self.list);
                connect(&mut list);
                list.get(&prepared.vault_id)
                    .cloned()
                    .ok_or_else(CoreError::no_vault)?
            };
            self.record_file(&prepared, unchanged);
            Ok(entry)
        })
    }

    /// Take the waiting preparation of `input`. Another token leaves it.
    fn take_pending(&self, operation: Operation, input: &Complete) -> CoreResult<Pending> {
        let mut pending = guard(&self.icloud_pending);
        let Some(prepared) = pending.as_ref() else {
            return Err(changed_selection());
        };
        if prepared.operation != operation
            || prepared.token != input.token
            || prepared.vault_id != input.vault_id
        {
            return Err(CoreError::invalid("This sync token is not valid."));
        }
        pending.take().ok_or_else(changed_selection)
    }

    /// The status after a checked publication. A later change is still a pending one.
    fn record_file(&self, prepared: &Pending, unchanged: bool) {
        let mut memory = guard(&self.status);
        memory.state = Some(if unchanged { "ok" } else { "pending" });
        memory.message = Some(
            if unchanged {
                "The iCloud Drive file is up to date."
            } else {
                "New changes on this iPhone still need sync."
            }
            .to_owned(),
        );
        memory.last_sync_at = Some(now());
        memory.pushed = prepared.pushed;
        memory.merged = Some(prepared.merged.clone());
    }

    fn icloud_complete(&self, input: Complete) -> CoreResult<()> {
        self.with_vault(|vault| {
            let prepared = self.take_pending(Operation::Sync, &input)?;
            let entry = self.selected()?;
            if entry.id != prepared.vault_id
                || !entry.is_icloud()
                || self.closes.load(Ordering::SeqCst) != prepared.closes
                || vault.epoch() != prepared.epoch
            {
                return Err(changed_selection());
            }
            let current = vault.sync_content(&SyncScope::vault())?;
            self.record_file(&prepared, current == prepared.content);
            Ok(())
        })
    }
}
