//! Snapshots and atomic replacements for agent host configuration files.

use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use super::SetupError;

pub(super) struct Snapshot {
    path: PathBuf,
    target: PathBuf,
    home: Option<PathBuf>,
    original: Option<Original>,
    stage: &'static str,
}

struct Original {
    file: File,
    bytes: Zeroizing<Vec<u8>>,
    metadata: Metadata,
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn file_stamp(metadata: &Metadata) -> FileStamp {
    FileStamp {
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
        size: metadata.len(),
        modified: (metadata.mtime(), metadata.mtime_nsec()),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    }
}

/// Read a file that must not be a link. `None` means that it does not exist.
pub(super) fn read_regular(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    Ok(read_original(path)?.map(|original| original.bytes))
}

fn read_original(path: &Path) -> io::Result<Option<Original>> {
    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other(
            "The host configuration is not a regular file.",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes)?;
    if file_stamp(&metadata) != file_stamp(&file.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "The file changed during the read.",
        ));
    }
    Ok(Some(Original {
        file,
        bytes,
        metadata,
    }))
}

// Resolve the target without requiring a new file or its parent to exist yet.
// A dangling link is an error. It must never become a regular file on save.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match fs::symlink_metadata(path) {
            Err(missing) if missing.kind() == io::ErrorKind::NotFound => {
                let parent = path
                    .parent()
                    .ok_or_else(|| io::Error::other("Missing parent."))?;
                let name = path
                    .file_name()
                    .ok_or_else(|| io::Error::other("Missing file name."))?;
                let parent = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
                Ok(resolve(parent)?.join(name))
            }
            _ => Err(error),
        },
        Err(error) => Err(error),
    }
}

impl Snapshot {
    pub(super) fn read(
        path: PathBuf,
        home: Option<&Path>,
        stage: &'static str,
        follow_links: bool,
    ) -> Result<Self, SetupError> {
        let target = resolve(&path).map_err(|error| SetupError::from(error).at_stage(stage))?;
        if home.is_some_and(|home| !target.starts_with(home)) {
            return Err(
                SetupError::new("The file is outside the temporary home.").at_stage("config_write")
            );
        }
        if !follow_links && fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_symlink()) {
            return Err(
                SetupError::new("An Apassy file is a symbolic link.").at_stage("config_write")
            );
        }
        if fs::symlink_metadata(&target).is_ok_and(|meta| !meta.is_file()) {
            return Err(
                SetupError::new("The host configuration is not a regular file.").at_stage(stage),
            );
        }
        let original = read_original(&target).map_err(|error| {
            let code = if error.kind() == io::ErrorKind::WouldBlock {
                "config_changed"
            } else {
                stage
            };
            SetupError::from(error).at_stage(code)
        })?;
        Ok(Self {
            path,
            target,
            home: home.map(Path::to_path_buf),
            original,
            stage,
        })
    }

    pub(super) fn text(&self) -> Result<Option<&str>, SetupError> {
        self.original
            .as_ref()
            .map(|original| {
                std::str::from_utf8(&original.bytes).map_err(|_| {
                    SetupError::new("The host configuration is not valid UTF-8.")
                        .at_stage(self.stage)
                })
            })
            .transpose()
    }

    pub(super) fn bytes(&self) -> Option<&[u8]> {
        self.original
            .as_ref()
            .map(|original| original.bytes.as_slice())
    }

    fn verify(&self) -> Result<(), SetupError> {
        let changed = || {
            SetupError::new("The host file changed during setup. Try again.")
                .at_stage("config_changed")
        };
        let target = resolve(&self.path).map_err(|_| changed())?;
        if target != self.target
            || self
                .home
                .as_ref()
                .is_some_and(|home| !target.starts_with(home))
        {
            return Err(changed());
        }
        let current = match fs::symlink_metadata(&target) {
            Ok(meta) => Some(meta),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(changed()),
        };
        match (&self.original, &current) {
            (None, None) => Ok(()),
            (Some(old), Some(current)) if file_stamp(&old.metadata) == file_stamp(current) => {
                Ok(())
            }
            _ => Err(changed()),
        }
    }

    fn backup_path(&self) -> PathBuf {
        let mut name = self.target.file_name().expect("file name").to_os_string();
        name.push(".before-apassy");
        self.target.with_file_name(name)
    }
}

fn save_backup(temp: NamedTempFile, backup: &Path) -> io::Result<Option<FileStamp>> {
    match temp.persist_noclobber(backup) {
        Ok(file) => Ok(Some(file_stamp(&file.metadata()?))),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
                )
                .open(backup)?;
            let meta = file.metadata()?;
            if !meta.is_file() || meta.uid() != rustix::process::geteuid().as_raw() {
                return Err(io::Error::other(
                    "The existing configuration copy is not a regular file owned by you.",
                ));
            }
            if meta.mode() & 0o7777 != 0o600 {
                file.set_permissions(Permissions::from_mode(0o600))?;
            }
            Ok(None)
        }
        Err(error) => Err(error.error),
    }
}

fn replacement(
    parent: &Path,
    bytes: &[u8],
    mode: u32,
    original: Option<&File>,
) -> io::Result<NamedTempFile> {
    let mut temp = NamedTempFile::new_in(parent)?;
    #[cfg(target_os = "macos")]
    if let Some(original) = original {
        use std::io::Seek;
        use std::os::fd::AsRawFd;

        // On macOS fs::copy to an existing regular file uses fcopyfile with
        // COPYFILE_ALL, which includes COPYFILE_XATTR and COPYFILE_ACL. Use the
        // open descriptor as the source, so a change of path cannot change it.
        let mut source_file = original;
        source_file.rewind()?;
        let source = Path::new("/dev/fd").join(original.as_raw_fd().to_string());
        fs::copy(source, temp.path())?;
        temp.as_file().set_len(0)?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = original;
    temp.write_all(bytes)?;
    temp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

pub(super) struct Change {
    snapshot: Snapshot,
    file: Option<NamedTempFile>,
    stamp: Option<FileStamp>,
    backup: Option<NamedTempFile>,
    saved_backup: Option<FileStamp>,
    stage: &'static str,
}

impl Change {
    pub(super) fn prepare(
        snapshot: Snapshot,
        bytes: &[u8],
        mode: u32,
        backup: bool,
        stage: &'static str,
    ) -> Result<Self, SetupError> {
        snapshot.verify()?;
        let stage_error = |error| SetupError::from(error).at_stage(stage);
        let mut change = Self {
            snapshot,
            file: None,
            stamp: None,
            backup: None,
            saved_backup: None,
            stage,
        };
        let parent = change.snapshot.target.parent().expect("file parent");
        let mode = if let Some(old) = &change.snapshot.original {
            if old.bytes.as_slice() == bytes {
                return Ok(change);
            }
            if old.metadata.permissions().readonly() {
                return Err(SetupError::new("The host file is read-only.").at_stage(stage));
            }
            if backup {
                change.backup =
                    Some(replacement(parent, &old.bytes, 0o600, None).map_err(stage_error)?);
                old.metadata.mode() & 0o7777
            } else {
                mode
            }
        } else {
            mode
        };
        fs::create_dir_all(parent).map_err(stage_error)?;
        let original = change
            .snapshot
            .original
            .as_ref()
            .filter(|_| backup)
            .map(|old| &old.file);
        change.file = Some(replacement(parent, bytes, mode, original).map_err(stage_error)?);
        Ok(change)
    }

    pub(super) fn verify(&self) -> Result<(), SetupError> {
        self.snapshot.verify()
    }

    fn apply(&mut self) -> Result<(), SetupError> {
        let write_error = |error| SetupError::from(error).at_stage(self.stage);
        self.snapshot.verify()?;
        let Some(file) = &self.file else {
            return Ok(());
        };
        if let Some(backup) = self.backup.take() {
            self.saved_backup =
                save_backup(backup, &self.snapshot.backup_path()).map_err(write_error)?;
            self.snapshot.verify()?;
        }
        // A newly created path can use an exclusive install. Existing paths use
        // rename after the last snapshot check on the destination filesystem.
        if self.snapshot.original.is_none() {
            fs::hard_link(file.path(), &self.snapshot.target).map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    SetupError::from(error).at_stage("config_changed")
                } else {
                    write_error(error)
                }
            })?;
        } else {
            fs::rename(file.path(), &self.snapshot.target).map_err(write_error)?;
        }
        self.stamp = Some(file_stamp(&file.as_file().metadata().map_err(write_error)?));
        Ok(())
    }

    fn rollback(&self) -> io::Result<()> {
        let path = &self.snapshot.target;
        if let Some(stamp) = &self.stamp {
            if file_stamp(&fs::symlink_metadata(path)?) != *stamp {
                return Err(io::Error::other("The host file changed after the write."));
            }
            if let Some(old) = &self.snapshot.original {
                let temp = replacement(
                    path.parent().expect("file parent"),
                    &old.bytes,
                    old.metadata.mode() & 0o7777,
                    Some(&old.file),
                )?;
                fs::rename(temp.path(), path)?;
            } else {
                fs::remove_file(path)?;
            }
        }
        if let Some(stamp) = &self.saved_backup {
            let backup = self.snapshot.backup_path();
            if file_stamp(&fs::symlink_metadata(&backup)?) != *stamp {
                return Err(io::Error::other(
                    "The configuration copy changed after the write.",
                ));
            }
            fs::remove_file(backup)?;
        }
        Ok(())
    }
}

pub(super) fn commit(
    mut files: Vec<Change>,
    before_apply: impl Fn(usize) -> io::Result<()>,
    finish: impl FnOnce() -> Result<(), SetupError>,
) -> Result<(), SetupError> {
    // Check every destination before the first change. Check each one again
    // immediately before its replacement.
    let mut destinations = std::collections::BTreeSet::new();
    for file in &files {
        if !destinations.insert(&file.snapshot.target) {
            return Err(
                SetupError::new("Two host files have the same target.").at_stage("config_conflict")
            );
        }
        file.snapshot.verify()?;
    }
    let result = (|| {
        for (index, file) in files.iter_mut().enumerate() {
            before_apply(index)?;
            file.apply()?;
        }
        finish()
    })();
    if result.is_err() {
        let mut failed = false;
        for file in files.iter().rev() {
            failed |= file.rollback().is_err();
        }
        if failed {
            return Err(
                SetupError::new("Setup failed. A host file changed after the save.")
                    .at_stage("rollback_failed"),
            );
        }
    }
    result
}
