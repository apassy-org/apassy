//! The master key of the node without a window (plan D8).
//!
//! The key opens the relay directory (`relay.db`) and seals the key of the node
//! certificate (`apassy::net::sealed_key`, HKDF info `apassy-node-front-v1`). It is 64
//! lowercase hex characters (32 random bytes). Where it comes from, in order:
//!
//! 1. a systemd credential: `$CREDENTIALS_DIRECTORY/apassy-node-key`, when systemd gives
//!    the service one (`LoadCredentialEncrypted=`, unit L2);
//! 2. the encrypted credential `master.key.cred` in the node directory, which `apassy up`
//!    makes with `systemd-creds --user encrypt` where systemd can decrypt it for a user
//!    service (systemd 256 or later): outside the service, `serve` opens it with
//!    `systemd-creds --user decrypt`;
//! 3. the file `master.key` in the node directory, mode 0600, made at the first start.
//!
//! `seal` turns 3 into 2: it encrypts the key, checks that the credential gives the same
//! key back, and only then removes the plain file. A plain file that cannot be removed
//! is no encrypted success: while it still holds the key, `seal` removes the new
//! credential again and says why. A plain file that changed meanwhile (another key, a
//! link) keeps the credential, the one place of the key then, and `seal` fails with
//! the mixed state that the next start refuses. A credential is bound to this machine
//! (its systemd host key, and its TPM2 when it has one): back it up as the guide says.
//!
//! A start with the key from `master.key.cred` (1 with that file beside it, or 2) that
//! finds a `master.key` left beside it (a crash inside `seal`) removes that file only
//! when it holds the same key. Any other `master.key` stays, and the start fails with a
//! message that names it.
//!
//! The key is never printed, logged, or put into an error. Who can read the node
//! directory as this user can be the node: the file is a convenience of a user service,
//! not a defence against that user (docs/operations/linux-node.md, "What the node holds").

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use zeroize::Zeroizing;

use super::NodeCliError;
use crate::secret::SecretString;

/// The name of the systemd credential.
pub const CREDENTIAL_NAME: &str = "apassy-node-key";
/// The key file in the node directory.
pub const KEY_FILE: &str = "master.key";
/// The encrypted key in the node directory (`systemd-creds --user encrypt`).
pub const CREDENTIAL_FILE: &str = "master.key.cred";
/// The option of `systemd-creds` that names the credential (and so binds it to it).
const NAME_OPTION: &str = "--name=apassy-node-key";
/// The first systemd whose user service manager decrypts credentials
/// (`LoadCredentialEncrypted=` in a user unit, `systemd-creds --user`).
pub const MIN_SYSTEMD_FOR_USER_CREDENTIALS: u32 = 256;
/// Where `systemd-creds` is looked for.
const SYSTEMD_CREDS_PATHS: [&str; 3] = [
    "/usr/bin/systemd-creds",
    "/bin/systemd-creds",
    "/usr/local/bin/systemd-creds",
];
/// The key's length in hex characters.
pub const KEY_HEX_CHARS: usize = 64;

/// Where the master key of a node comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "path", rename_all = "kebab-case")]
pub enum KeySource {
    /// A systemd credential (`$CREDENTIALS_DIRECTORY/apassy-node-key`).
    Credential(PathBuf),
    /// The encrypted credential `master.key.cred` of the node directory, read outside
    /// the service.
    Encrypted(PathBuf),
    /// The 0600 file `master.key` of the node directory.
    File(PathBuf),
}

impl KeySource {
    /// `credential` or `file`, as `status` shows it.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Credential(_) => "credential",
            Self::Encrypted(_) => "encrypted",
            Self::File(_) => "file",
        }
    }

    pub fn path(&self) -> &Path {
        match self {
            Self::Credential(path) | Self::Encrypted(path) | Self::File(path) => path,
        }
    }
}

/// The source that `load_or_make` uses for `node_dir`, without reading a key:
/// `credentials_dir` is the value of `$CREDENTIALS_DIRECTORY`.
pub fn source_for(node_dir: &Path, credentials_dir: Option<&Path>) -> KeySource {
    if let Some(dir) = credentials_dir {
        let path = dir.join(CREDENTIAL_NAME);
        if fs::symlink_metadata(&path).is_ok() {
            return KeySource::Credential(path);
        }
    }
    let encrypted = node_dir.join(CREDENTIAL_FILE);
    if fs::symlink_metadata(&encrypted).is_ok() {
        return KeySource::Encrypted(encrypted);
    }
    KeySource::File(node_dir.join(KEY_FILE))
}

/// `$CREDENTIALS_DIRECTORY`, when systemd set it to an absolute path.
pub fn credentials_dir() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn bad_key(source: &KeySource) -> NodeCliError {
    NodeCliError::failed(format!(
        "The node key {} is not 64 hex characters. Restore it from a backup; a new key cannot open the node's teams.",
        source.path().display()
    ))
}

/// Reads the key text of a file: one line of 64 lowercase hex characters.
fn read_key(path: &Path, source: &KeySource, private: bool) -> Result<SecretString, NodeCliError> {
    let fail = |why: &str| NodeCliError::failed(format!("{}: {why}.", path.display()));
    let meta = fs::metadata(path).map_err(|_| fail("cannot be read"))?;
    if !meta.is_file() {
        return Err(fail("not a plain file"));
    }
    if private && meta.mode() & 0o077 != 0 {
        return Err(fail(
            "other users can read it; run `chmod 600` on it, then start the node again",
        ));
    }
    let mut text = Zeroizing::new(String::new());
    fs::File::open(path)
        .and_then(|file| file.take(256).read_to_string(&mut text))
        .map_err(|_| fail("cannot be read"))?;
    parse_key(&text, source)
}

/// The key of `text`: 64 lowercase hex characters, with white space around.
fn parse_key(text: &str, source: &KeySource) -> Result<SecretString, NodeCliError> {
    let key = text.trim();
    if key.len() != KEY_HEX_CHARS
        || !key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad_key(source));
    }
    Ok(SecretString::new(key.to_owned()))
}

/// A new key: 32 random bytes as lowercase hex.
fn new_key() -> Result<Zeroizing<String>, NodeCliError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes)
        .map_err(|_| NodeCliError::failed("No random bytes for the node key."))?;
    let mut text = Zeroizing::new(String::with_capacity(KEY_HEX_CHARS));
    for &byte in bytes.iter() {
        text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        text.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    Ok(text)
}

/// Compare two texts in a time that does not depend on where they differ.
fn same_text(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Removes a file. Tests give one that fails.
type Unlink<'a> = &'a dyn Fn(&Path) -> std::io::Result<()>;

/// The device and inode of a file, to remove only the file that was read.
fn file_id(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn mixed(plain: &Path, why: &str) -> String {
    format!(
        "the node key is encrypted ({CREDENTIAL_FILE}), but the plaintext key file {} {why}",
        plain.display()
    )
}

/// What `check_plain` found at the plain key file.
enum Plain {
    /// No file.
    Missing,
    /// A plain file that holds the key: its id, as it was read.
    Holds((u64, u64)),
}

/// Whether `plain` is a plain file (no link) that holds `key`. `Err`: why it is not.
/// Nothing is changed.
fn check_plain(plain: &Path, key: &str) -> Result<Plain, &'static str> {
    let meta = match fs::symlink_metadata(plain) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Plain::Missing),
        Err(_) => return Err("cannot be read"),
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("is not a plain file");
    }
    let mut file = fs::File::open(plain).map_err(|_| "cannot be read")?;
    let opened = file.metadata().map_err(|_| "cannot be read")?;
    if !opened.is_file() || file_id(&opened) != file_id(&meta) {
        return Err("changed while Apassy read it");
    }
    let mut text = Zeroizing::new(String::new());
    // Not UTF-8, or longer than a key with white space: not this key.
    let read = Read::by_ref(&mut file).take(256).read_to_string(&mut text);
    if read.is_err() || !same_text(text.trim(), key) {
        return Err("holds another key");
    }
    Ok(Plain::Holds(file_id(&opened)))
}

/// Why `clear_leftover` left the plain file.
struct Leftover {
    message: String,
    /// The plain file was checked to hold the key, and only its removal failed: it
    /// still is a copy of the key. Else it may hold anything, or be gone.
    same_key: bool,
}

/// A `master.key` at `plain` beside an encrypted key `key`: removed when it holds the
/// same key; else an error, and the file stays as it is. No file is fine.
fn clear_leftover(plain: &Path, key: &str, unlink: Unlink<'_>) -> Result<(), Leftover> {
    let keep = |why: &str| Leftover {
        message: mixed(
            plain,
            &format!(
                "{why}. Apassy leaves it as it is: check it, move it out of the node directory, then start the node again"
            ),
        ),
        same_key: false,
    };
    let opened = match check_plain(plain, key).map_err(keep)? {
        Plain::Missing => return Ok(()),
        Plain::Holds(id) => id,
    };
    match fs::symlink_metadata(plain) {
        Ok(now) if now.is_file() && file_id(&now) == opened => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        _ => return Err(keep("changed while Apassy removed it")),
    }
    match unlink(plain) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Leftover {
                message: mixed(
                    plain,
                    &format!(
                        "cannot be removed ({}). Remove it, then start the node again",
                        error.kind()
                    ),
                ),
                same_key: true,
            });
        }
    }
    sync_dir(plain);
    Ok(())
}

/// The removal or rename of a file in the directory of `path` survives a crash; if
/// not, the next start finds the old state again.
fn sync_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

/// The master key of the node in `node_dir` (a directory of mode 0700): the systemd
/// credential when `credentials_dir` has it, else `master.key`, made with mode 0600 when
/// it is missing and `make` is true.
pub fn load(
    node_dir: &Path,
    credentials_dir: Option<&Path>,
    make: bool,
) -> Result<(SecretString, KeySource), NodeCliError> {
    load_with(
        node_dir,
        credentials_dir,
        make,
        &SystemdCreds::find,
        &|path| fs::remove_file(path),
    )
}

fn load_with(
    node_dir: &Path,
    credentials_dir: Option<&Path>,
    make: bool,
    find_tool: &dyn Fn() -> Option<SystemdCreds>,
    unlink: Unlink<'_>,
) -> Result<(SecretString, KeySource), NodeCliError> {
    let source = source_for(node_dir, credentials_dir);
    let plain = node_dir.join(KEY_FILE);
    match &source {
        KeySource::Credential(path) => {
            // systemd makes the credential file readable by the service only.
            let key = read_key(path, &source, false)?;
            // With `master.key.cred` beside it, systemd decrypted that file: a plain
            // key file is a leftover. Without it, the credential may come from any file
            // of the unit, so the plain file is not touched.
            if fs::symlink_metadata(node_dir.join(CREDENTIAL_FILE)).is_ok() {
                clear_leftover(&plain, key.expose(), unlink)
                    .map_err(|leftover| NodeCliError::failed(leftover.message))?;
            }
            Ok((key, source))
        }
        KeySource::Encrypted(path) => {
            let outside = |why: String| {
                NodeCliError::failed(format!(
                    "The node key is encrypted ({}) and cannot be opened here: {why}. Start the node with `systemctl --user start {}`.",
                    path.display(),
                    super::service::NODE_UNIT
                ))
            };
            let tool =
                find_tool().ok_or_else(|| outside("systemd-creds is not installed".to_owned()))?;
            let text = tool.decrypt(path).map_err(outside)?;
            let key = parse_key(&text, &source)?;
            clear_leftover(&plain, key.expose(), unlink)
                .map_err(|leftover| NodeCliError::failed(leftover.message))?;
            Ok((key, source))
        }
        KeySource::File(path) => match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(NodeCliError::failed(format!(
                "{}: a link, not the key file.",
                path.display()
            ))),
            Ok(_) => {
                let key = read_key(path, &source, true)?;
                Ok((key, source))
            }
            Err(error) if error.kind() == ErrorKind::NotFound && make => {
                let key = new_key()?;
                let written = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .and_then(|mut file| {
                        file.write_all(key.as_bytes())?;
                        file.write_all(b"\n")?;
                        file.sync_all()
                    });
                if written.is_err() {
                    let _ = fs::remove_file(path);
                    return Err(NodeCliError::failed(format!(
                        "The node key {} cannot be written.",
                        path.display()
                    )));
                }
                Ok((SecretString::new(key.as_str().to_owned()), source))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Err(NodeCliError::failed(
                format!("The node has no key yet ({}).", path.display()),
            )),
            Err(_) => Err(NodeCliError::failed(format!(
                "{} cannot be read.",
                path.display()
            ))),
        },
    }
}

/// `load` with `$CREDENTIALS_DIRECTORY`, making the key file at the first start.
pub fn load_or_make(node_dir: &Path) -> Result<(SecretString, KeySource), NodeCliError> {
    load(node_dir, credentials_dir().as_deref(), true)
}

/// For `apassy up`: an encrypted key stays as it is (it is not opened), else the key
/// file is made at the first start. Never a second key.
pub fn ensure(node_dir: &Path) -> Result<KeySource, NodeCliError> {
    let source = source_for(node_dir, None);
    if matches!(source, KeySource::Encrypted(_)) {
        return Ok(source);
    }
    load(node_dir, None, true).map(|(_, source)| source)
}

/// The `systemd-creds` program. Tests give a fake one with `at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdCreds {
    program: PathBuf,
}

/// The first line of the error output of a program, without control characters.
fn first_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().find(|line| !line.trim().is_empty());
    match line {
        Some(line) => super::printable(line.trim()),
        None => "no message".to_owned(),
    }
}

impl SystemdCreds {
    /// `systemd-creds` at one of the usual paths.
    pub fn find() -> Option<Self> {
        SYSTEMD_CREDS_PATHS
            .iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
            .map(Self::at)
    }

    pub fn at(program: PathBuf) -> Self {
        Self { program }
    }

    /// The systemd version of `systemd-creds --version` (`systemd 256 (256.5-1)`).
    pub fn version(&self) -> Option<u32> {
        let output = Command::new(&self.program)
            .arg("--version")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut words = text.lines().next()?.split_whitespace();
        if words.next()? != "systemd" {
            return None;
        }
        words.next()?.parse().ok()
    }

    /// `Ok(())` when a user service can load a credential that this program encrypts.
    pub fn check_user_credentials(&self) -> Result<(), String> {
        match self.version() {
            Some(version) if version >= MIN_SYSTEMD_FOR_USER_CREDENTIALS => Ok(()),
            Some(version) => Err(format!(
                "systemd {version} cannot decrypt a credential for a user service (that needs systemd {MIN_SYSTEMD_FOR_USER_CREDENTIALS})"
            )),
            None => Err("systemd-creds gives no version".to_owned()),
        }
    }

    /// `systemd-creds --user --name=apassy-node-key encrypt - <output>`, the key on stdin.
    pub fn encrypt(&self, key: &str, output: &Path) -> Result<(), String> {
        let mut child = Command::new(&self.program)
            .args(["--user", NAME_OPTION, "encrypt", "-"])
            .arg(output)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("systemd-creds cannot run: {}", error.kind()))?;
        let written = child
            .stdin
            .take()
            .ok_or(ErrorKind::BrokenPipe)
            .and_then(|mut stdin| {
                stdin
                    .write_all(key.as_bytes())
                    .map_err(|error| error.kind())
            });
        let result = child
            .wait_with_output()
            .map_err(|error| format!("systemd-creds failed: {}", error.kind()))?;
        if !result.status.success() {
            return Err(format!(
                "systemd-creds encrypt failed: {}",
                first_line(&result.stderr)
            ));
        }
        written.map_err(|kind| format!("systemd-creds took no key: {kind}"))
    }

    /// `systemd-creds --user --name=apassy-node-key decrypt <input> -`: the key text.
    pub fn decrypt(&self, input: &Path) -> Result<Zeroizing<String>, String> {
        let output = Command::new(&self.program)
            .args(["--user", NAME_OPTION, "decrypt"])
            .arg(input)
            .arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| format!("systemd-creds cannot run: {}", error.kind()))?;
        let stdout = Zeroizing::new(output.stdout);
        if !output.status.success() {
            return Err(format!(
                "systemd-creds decrypt failed: {}",
                first_line(&output.stderr)
            ));
        }
        if stdout.len() > 256 {
            return Err("the credential is not a node key".to_owned());
        }
        String::from_utf8(stdout.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| "the credential is not a node key".to_owned())
    }
}

/// Encrypts the key file of `node_dir` into `master.key.cred` with `tool`, checks that
/// the credential gives the same key back, then removes `master.key`. An encrypted key
/// stays as it is; a `master.key` left beside it goes when it holds the same key.
/// `Err`: why the plain file stays. Nothing else changed then, unless the message says
/// that the new credential stays (the plain file changed, or the credential could not
/// be removed again): a mixed state that the next start refuses or finishes. The key
/// is never left in neither file.
pub fn seal(node_dir: &Path, tool: &SystemdCreds) -> Result<KeySource, String> {
    seal_with(node_dir, tool, &|path| fs::remove_file(path))
}

fn seal_with(
    node_dir: &Path,
    tool: &SystemdCreds,
    unlink: Unlink<'_>,
) -> Result<KeySource, String> {
    let target = node_dir.join(CREDENTIAL_FILE);
    let plain_file = node_dir.join(KEY_FILE);
    if fs::symlink_metadata(&target).is_ok() {
        // Encrypted already. A plain file beside it (an earlier `seal` stopped) goes
        // only when the credential gives the same key.
        if fs::symlink_metadata(&plain_file).is_ok() {
            let text = tool.decrypt(&target).map_err(|why| {
                mixed(
                    &plain_file,
                    &format!("stays: the credential cannot be checked: {why}"),
                )
            })?;
            let source = KeySource::Encrypted(target.clone());
            let key = parse_key(&text, &source).map_err(|error| error.message)?;
            clear_leftover(&plain_file, key.expose(), unlink)
                .map_err(|leftover| leftover.message)?;
        }
        return Ok(KeySource::Encrypted(target));
    }
    tool.check_user_credentials()?;
    let (key, source) =
        load_with(node_dir, None, true, &|| None, unlink).map_err(|error| error.message)?;
    let KeySource::File(plain) = source else {
        return Err("the key is not the key file".to_owned());
    };
    make_credential(node_dir, tool, key.expose(), &target)?;
    // Only now: the credential is in place and gives the key back. The plain file must
    // go too. When it cannot, but still holds the key, the credential goes again, so
    // that the plain file stays the one key as before. When it changed (another key, a
    // link, gone unreadable), the credential is the one place of the key: it stays, and
    // the next start refuses the mixed state until the owner moves the file away.
    match clear_leftover(&plain, key.expose(), unlink) {
        Ok(()) => Ok(KeySource::Encrypted(target)),
        Err(leftover) if leftover.same_key => Err(roll_back(
            node_dir,
            tool,
            key.expose(),
            &plain,
            &target,
            unlink,
            &leftover.message,
        )),
        Err(leftover) => Err(format!(
            "{}; the new credential stays: it holds the node key",
            leftover.message
        )),
    }
}

/// Encrypts `key` into `target` through a temporary file: private, checked to give the
/// same key back, and only then renamed into place. `Err`: nothing is in place.
fn make_credential(
    node_dir: &Path,
    tool: &SystemdCreds,
    key: &str,
    target: &Path,
) -> Result<(), String> {
    let temporary = node_dir.join(format!(".{CREDENTIAL_FILE}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&temporary);
    let made = (|| {
        tool.encrypt(key, &temporary)?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("the credential cannot be made private: {}", error.kind()))?;
        let back = tool.decrypt(&temporary)?;
        if !same_text(back.trim(), key) {
            return Err("the credential does not give the same key back".to_owned());
        }
        fs::rename(&temporary, target)
            .map_err(|error| format!("the credential cannot be saved: {}", error.kind()))
    })();
    if let Err(why) = made {
        let _ = fs::remove_file(&temporary);
        return Err(why);
    }
    sync_dir(target);
    Ok(())
}

/// After `seal` could not remove a plain file that held the key: removes the new
/// credential again, but only while the plain file still holds the key, so that the
/// key is never in neither. A plain file that changed meanwhile keeps the credential
/// (made again if it went already). The message of the error `why`, with what happened.
fn roll_back(
    node_dir: &Path,
    tool: &SystemdCreds,
    key: &str,
    plain: &Path,
    target: &Path,
    unlink: Unlink<'_>,
    why: &str,
) -> String {
    let holds = || matches!(check_plain(plain, key), Ok(Plain::Holds(_)));
    if !holds() {
        return format!(
            "{why}; it changed since, so the new credential stays: it holds the node key, and the next start refuses the plaintext file until it is moved away"
        );
    }
    match unlink(target) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return format!(
                "{why}; the new credential {} cannot be removed either ({}): remove the plaintext key file, then run `{} up` again",
                target.display(),
                error.kind(),
                super::PROGRAM
            );
        }
    }
    sync_dir(target);
    if holds() {
        return format!("{why}; the new credential was removed again");
    }
    // The plain file changed between the check and the removal: the credential is
    // needed again, as it was.
    match make_credential(node_dir, tool, key, target) {
        Ok(()) => format!(
            "{why}; it changed while the new credential was removed, so the credential was made again: it holds the node key, and the next start refuses the plaintext file until it is moved away"
        ),
        Err(error) => format!(
            "{why}; it changed while the new credential was removed, and the credential cannot be made again ({error}): the node key may be lost, do not start the node before you check {}",
            plain.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_key_file_is_made_once_with_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let (first, source) = load(dir.path(), None, true).unwrap();
        assert_eq!(source, KeySource::File(dir.path().join(KEY_FILE)));
        assert_eq!(source.label(), "file");
        assert_eq!(first.len(), KEY_HEX_CHARS);
        let mode = fs::metadata(dir.path().join(KEY_FILE)).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        let (again, _) = load(dir.path(), None, true).unwrap();
        assert_eq!(first.expose(), again.expose());
    }

    #[test]
    fn a_key_that_others_can_read_or_a_bad_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        load(dir.path(), None, true).unwrap();
        let path = dir.path().join(KEY_FILE);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(dir.path(), None, true).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "not hex\n").unwrap();
        let error = load(dir.path(), None, true).unwrap_err();
        assert!(!error.message.contains("not hex"), "{}", error.message);
        let empty = tempfile::tempdir().unwrap();
        assert!(load(empty.path(), None, false).is_err());
        assert!(!empty.path().join(KEY_FILE).exists());
    }

    /// A fake `systemd-creds` of systemd `version`: it "encrypts" by mapping the hex
    /// digits to other letters and refuses arguments other than those of `SystemdCreds`.
    fn fake_creds(dir: &Path, version: u32) -> SystemdCreds {
        let program = dir.join("systemd-creds");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = --version ]; then echo 'systemd {version} ({version}.1-1)'; exit 0; fi\n\
             [ \"$1\" = --user ] && [ \"$2\" = --name=apassy-node-key ] || exit 9\n\
             case \"$3\" in\n\
             encrypt) [ \"$4\" = - ] || exit 9; {{ printf 'FAKECRED:'; tr '0-9a-f' 'g-v'; }} > \"$5\" ;;\n\
             decrypt) [ \"$5\" = - ] || exit 9; cut -c10- \"$4\" | tr 'g-v' '0-9a-f' ;;\n\
             *) exit 9 ;;\n\
             esac\n"
        );
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        SystemdCreds::at(program)
    }

    #[test]
    fn seal_encrypts_the_key_and_removes_the_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        assert_eq!(tool.version(), Some(257));
        assert_eq!(NAME_OPTION, format!("--name={CREDENTIAL_NAME}"));
        let (key, _) = load(dir.path(), None, true).unwrap();
        let source = seal(dir.path(), &tool).unwrap();
        let encrypted = dir.path().join(CREDENTIAL_FILE);
        assert_eq!(source, KeySource::Encrypted(encrypted.clone()));
        assert_eq!(source.label(), "encrypted");
        assert!(!dir.path().join(KEY_FILE).exists());
        let sealed = fs::read_to_string(&encrypted).unwrap();
        assert!(
            !sealed.contains(key.expose()),
            "the credential holds the plain key"
        );
        assert_eq!(fs::metadata(&encrypted).unwrap().mode() & 0o777, 0o600);
        assert_eq!(tool.decrypt(&encrypted).unwrap().trim(), key.expose());
        assert_eq!(source_for(dir.path(), None), source);
        // `up` again: the encrypted key stays, and no second key file is made.
        assert_eq!(ensure(dir.path()).unwrap(), source);
        assert_eq!(seal(dir.path(), &tool).unwrap(), source);
        assert!(!dir.path().join(KEY_FILE).exists());
        // Under the service, the decrypted credential wins.
        let credentials = tempfile::tempdir().unwrap();
        fs::write(credentials.path().join(CREDENTIAL_NAME), key.expose()).unwrap();
        let (found, source) = load(dir.path(), Some(credentials.path()), true).unwrap();
        assert_eq!(found.expose(), key.expose());
        assert_eq!(source.label(), "credential");
        // No temporary file is left.
        let names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [CREDENTIAL_FILE]);
    }

    #[test]
    fn an_old_systemd_or_a_failing_tool_keeps_the_plain_file() {
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let old = fake_creds(bin.path(), 255);
        let why = seal(dir.path(), &old).unwrap_err();
        assert!(why.contains("systemd 255"), "{why}");
        // No key is made by a refused seal; `ensure` makes the 0600 file.
        assert!(!dir.path().join(KEY_FILE).exists());
        let source = ensure(dir.path()).unwrap();
        assert_eq!(source.label(), "file");
        let mode = fs::metadata(dir.path().join(KEY_FILE)).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        let broken = bin.path().join("broken");
        fs::write(
            &broken,
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'systemd 256'; exit 0; fi\necho 'No TPM2 and no host key' >&2\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o755)).unwrap();
        let why = seal(dir.path(), &SystemdCreds::at(broken)).unwrap_err();
        assert!(why.contains("No TPM2"), "{why}");
        assert!(dir.path().join(KEY_FILE).exists());
        assert!(!dir.path().join(CREDENTIAL_FILE).exists());
        assert_eq!(source_for(dir.path(), None).label(), "file");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    fn refuse_unlink(_: &Path) -> std::io::Result<()> {
        Err(std::io::Error::from(ErrorKind::PermissionDenied))
    }

    /// Refuses to remove the plain key file only.
    fn refuse_plain(path: &Path) -> std::io::Result<()> {
        if path.file_name() == Some(std::ffi::OsStr::new(KEY_FILE)) {
            return refuse_unlink(path);
        }
        fs::remove_file(path)
    }

    /// The credential in `dir` gives `key` back.
    fn credential_holds(dir: &Path, tool: &SystemdCreds, key: &str) -> bool {
        tool.decrypt(&dir.join(CREDENTIAL_FILE))
            .is_ok_and(|text| text.trim() == key)
    }

    /// The credential is in place, but the plain file cannot be removed: no encrypted
    /// success. The credential goes again and the plain file stays the key.
    #[test]
    fn seal_with_a_failed_removal_keeps_one_plain_key() {
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        let (key, _) = load(dir.path(), None, true).unwrap();
        let why = seal_with(dir.path(), &tool, &refuse_plain).unwrap_err();
        assert!(why.contains("cannot be removed"), "{why}");
        assert!(why.contains("removed again"), "{why}");
        assert!(!why.contains(key.expose()), "no key in the message");
        assert!(dir.path().join(KEY_FILE).exists());
        assert!(!dir.path().join(CREDENTIAL_FILE).exists());
        assert_eq!(source_for(dir.path(), None).label(), "file");
        let (again, _) = load(dir.path(), None, false).unwrap();
        assert_eq!(again.expose(), key.expose());
        // A seal that can remove it succeeds.
        assert_eq!(seal(dir.path(), &tool).unwrap().label(), "encrypted");
        assert!(!dir.path().join(KEY_FILE).exists());
    }

    /// Neither file can be removed: both hold the key, and the message says so. The
    /// next start that can remove the plain file finishes the seal.
    #[test]
    fn seal_that_cannot_remove_either_file_keeps_both_copies() {
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        let (key, _) = load(dir.path(), None, true).unwrap();
        let why = seal_with(dir.path(), &tool, &refuse_unlink).unwrap_err();
        assert!(why.contains("cannot be removed either"), "{why}");
        assert!(!why.contains(key.expose()), "no key in the message");
        assert!(credential_holds(dir.path(), &tool, key.expose()));
        assert_eq!(
            fs::read_to_string(dir.path().join(KEY_FILE))
                .unwrap()
                .trim(),
            key.expose()
        );
        let find = || Some(tool.clone());
        let remove = |path: &Path| fs::remove_file(path);
        let (found, source) = load_with(dir.path(), None, false, &find, &remove).unwrap();
        assert_eq!(
            (found.expose(), source.label()),
            (key.expose(), "encrypted")
        );
        assert!(!dir.path().join(KEY_FILE).exists());
    }

    /// The plain file cannot be removed, and it holds another key by the time of the
    /// roll back: the credential is then the one place of the key, so it stays, and the
    /// next start refuses the mixed state.
    #[test]
    fn seal_keeps_the_credential_when_the_plain_file_changes_before_the_roll_back() {
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        let (key, _) = load(dir.path(), None, true).unwrap();
        let other = "ab".repeat(32);
        let unlink = |path: &Path| -> std::io::Result<()> {
            if path.file_name() == Some(std::ffi::OsStr::new(KEY_FILE)) {
                fs::write(path, &other)?;
                return refuse_unlink(path);
            }
            panic!("the credential must not be removed: {}", path.display());
        };
        let why = seal_with(dir.path(), &tool, &unlink).unwrap_err();
        assert!(why.contains("cannot be removed"), "{why}");
        assert!(why.contains("the new credential stays"), "{why}");
        assert!(
            !why.contains(key.expose()) && !why.contains(&other),
            "{why}"
        );
        assert!(credential_holds(dir.path(), &tool, key.expose()));
        assert_eq!(
            fs::read_to_string(dir.path().join(KEY_FILE)).unwrap(),
            other
        );
        // Fail closed: the next start names the file and changes nothing.
        let find = || Some(tool.clone());
        let remove = |path: &Path| fs::remove_file(path);
        let error = load_with(dir.path(), None, false, &find, &remove).unwrap_err();
        assert!(error.message.contains("another key"), "{}", error.message);
        assert_eq!(
            fs::read_to_string(dir.path().join(KEY_FILE)).unwrap(),
            other
        );
        assert!(credential_holds(dir.path(), &tool, key.expose()));
    }

    /// The plain file changes after it was checked and while the credential is removed
    /// again: the credential is made again, so the key is never in neither file.
    #[test]
    fn seal_makes_the_credential_again_when_the_plain_file_changes_during_the_roll_back() {
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        let (key, _) = load(dir.path(), None, true).unwrap();
        let other = "ab".repeat(32);
        let plain_path = dir.path().join(KEY_FILE);
        let unlink = |path: &Path| -> std::io::Result<()> {
            if path.file_name() == Some(std::ffi::OsStr::new(KEY_FILE)) {
                return refuse_unlink(path);
            }
            fs::remove_file(path)?;
            // Another process replaces the plain file right after.
            let swapped = dir.path().join("swap");
            fs::write(&swapped, &other)?;
            fs::rename(&swapped, &plain_path)
        };
        let why = seal_with(dir.path(), &tool, &unlink).unwrap_err();
        assert!(why.contains("made again"), "{why}");
        assert!(!why.contains(key.expose()), "{why}");
        assert!(credential_holds(dir.path(), &tool, key.expose()));
        assert_eq!(fs::read_to_string(&plain_path).unwrap(), other);
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let find = || Some(tool.clone());
        let remove = |path: &Path| fs::remove_file(path);
        assert!(load_with(dir.path(), None, false, &find, &remove).is_err());
        assert!(credential_holds(dir.path(), &tool, key.expose()));
    }

    /// A fake `systemd-creds` whose `encrypt` also runs `hook` (with `$NODE` the node
    /// directory): another process that changes the plain file while `seal` runs.
    fn fake_creds_hook(bin: &Path, node: &Path, hook: &str) -> SystemdCreds {
        let program = bin.join("systemd-creds");
        let script = format!(
            "#!/bin/sh\n\
             NODE='{node}'\n\
             if [ \"$1\" = --version ]; then echo 'systemd 257 (257.1-1)'; exit 0; fi\n\
             [ \"$1\" = --user ] && [ \"$2\" = --name=apassy-node-key ] || exit 9\n\
             case \"$3\" in\n\
             encrypt) [ \"$4\" = - ] || exit 9; {{ printf 'FAKECRED:'; tr '0-9a-f' 'g-v'; }} > \"$5\"; {hook} ;;\n\
             decrypt) [ \"$5\" = - ] || exit 9; cut -c10- \"$4\" | tr 'g-v' '0-9a-f' ;;\n\
             *) exit 9 ;;\n\
             esac\n",
            node = node.display()
        );
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        SystemdCreds::at(program)
    }

    /// The plain file changes between the read of the key and its removal: the
    /// credential that holds the read key stays, and nothing else is removed.
    #[test]
    fn seal_keeps_the_credential_when_the_plain_file_changes_while_it_seals() {
        let other = "ab".repeat(32);
        for (hook, expect) in [
            (
                format!("printf '{other}' > \"$NODE/{KEY_FILE}\""),
                "another key",
            ),
            (
                format!("rm -f \"$NODE/{KEY_FILE}\"; ln -s /dev/null \"$NODE/{KEY_FILE}\""),
                "not a plain file",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let bin = tempfile::tempdir().unwrap();
            let tool = fake_creds_hook(bin.path(), dir.path(), &hook);
            let (key, _) = load(dir.path(), None, true).unwrap();
            let unlink = |path: &Path| -> std::io::Result<()> {
                panic!("nothing may be removed: {}", path.display())
            };
            let why = seal_with(dir.path(), &tool, &unlink).unwrap_err();
            assert!(why.contains(expect), "{why}");
            assert!(why.contains("the new credential stays"), "{why}");
            assert!(!why.contains(key.expose()), "{why}");
            assert!(credential_holds(dir.path(), &tool, key.expose()), "{hook}");
            assert!(fs::symlink_metadata(dir.path().join(KEY_FILE)).is_ok());
        }
        // Removed meanwhile: the credential is the one key, and the seal succeeded.
        let dir = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds_hook(
            bin.path(),
            dir.path(),
            &format!("rm -f \"$NODE/{KEY_FILE}\""),
        );
        let (key, _) = load(dir.path(), None, true).unwrap();
        assert_eq!(seal(dir.path(), &tool).unwrap().label(), "encrypted");
        assert!(credential_holds(dir.path(), &tool, key.expose()));
        assert!(!dir.path().join(KEY_FILE).exists());
    }

    /// The fake credential of `key` in `dir`, as `seal` makes it.
    fn sealed(dir: &Path, tool: &SystemdCreds, key: &str) {
        let target = dir.join(CREDENTIAL_FILE);
        tool.encrypt(key, &target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn plain(dir: &Path, text: &str) {
        let path = dir.join(KEY_FILE);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// `seal` stopped between the credential and the removal: the next start with the
    /// encrypted key, or under the service, removes the plain file of the same key.
    #[test]
    fn an_interrupted_seal_is_finished_at_the_next_start() {
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        let key = "cd".repeat(32);
        let find = || Some(tool.clone());
        let remove = |path: &Path| fs::remove_file(path);

        let dir = tempfile::tempdir().unwrap();
        sealed(dir.path(), &tool, &key);
        plain(dir.path(), &format!("{key}\n"));
        let (found, source) = load_with(dir.path(), None, true, &find, &remove).unwrap();
        assert_eq!(found.expose(), key);
        assert_eq!(source.label(), "encrypted");
        assert!(!dir.path().join(KEY_FILE).exists());

        // Under the service: the decrypted credential, with the file beside it.
        let dir = tempfile::tempdir().unwrap();
        sealed(dir.path(), &tool, &key);
        plain(dir.path(), &key);
        let credentials = tempfile::tempdir().unwrap();
        fs::write(credentials.path().join(CREDENTIAL_NAME), &key).unwrap();
        let (_, source) = load(dir.path(), Some(credentials.path()), true).unwrap();
        assert_eq!(source.label(), "credential");
        assert!(!dir.path().join(KEY_FILE).exists());

        // `seal` again (`up`) finishes it too.
        let dir = tempfile::tempdir().unwrap();
        sealed(dir.path(), &tool, &key);
        plain(dir.path(), &key);
        assert_eq!(seal(dir.path(), &tool).unwrap().label(), "encrypted");
        assert!(!dir.path().join(KEY_FILE).exists());

        // The same key, but the removal fails: the start fails and names the file.
        let dir = tempfile::tempdir().unwrap();
        sealed(dir.path(), &tool, &key);
        plain(dir.path(), &key);
        let error = load_with(dir.path(), None, true, &find, &refuse_unlink).unwrap_err();
        assert!(
            error.message.contains("cannot be removed"),
            "{}",
            error.message
        );
        assert!(error.message.contains(KEY_FILE), "{}", error.message);
        assert!(dir.path().join(KEY_FILE).exists());
        let why = seal_with(dir.path(), &tool, &refuse_unlink).unwrap_err();
        assert!(why.contains("cannot be removed"), "{why}");
        assert!(
            dir.path().join(CREDENTIAL_FILE).exists(),
            "the credential stays"
        );
    }

    /// A plain file beside the encrypted key that is another key, no key, or a link is
    /// never removed: the start fails until the owner moves it away.
    #[test]
    fn a_mismatched_plain_file_beside_the_credential_is_kept() {
        let bin = tempfile::tempdir().unwrap();
        let tool = fake_creds(bin.path(), 257);
        let key = "ef".repeat(32);
        let find = || Some(tool.clone());
        let remove = |path: &Path| fs::remove_file(path);
        for other in ["ab".repeat(32), "not a key".to_owned(), String::new()] {
            let dir = tempfile::tempdir().unwrap();
            sealed(dir.path(), &tool, &key);
            plain(dir.path(), &other);
            let error = load_with(dir.path(), None, true, &find, &remove).unwrap_err();
            assert!(error.message.contains("another key"), "{}", error.message);
            assert!(!error.message.contains(&key), "no key in the message");
            assert_eq!(
                fs::read_to_string(dir.path().join(KEY_FILE)).unwrap(),
                other
            );
            let why = seal(dir.path(), &tool).unwrap_err();
            assert!(why.contains("another key"), "{why}");
            assert!(dir.path().join(KEY_FILE).exists());
            // Under the service too.
            let credentials = tempfile::tempdir().unwrap();
            fs::write(credentials.path().join(CREDENTIAL_NAME), &key).unwrap();
            assert!(load(dir.path(), Some(credentials.path()), true).is_err());
            assert!(dir.path().join(KEY_FILE).exists());
        }
        let dir = tempfile::tempdir().unwrap();
        sealed(dir.path(), &tool, &key);
        let target = tempfile::tempdir().unwrap();
        let elsewhere = target.path().join("key");
        fs::write(&elsewhere, &key).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(KEY_FILE)).unwrap();
        let error = load_with(dir.path(), None, true, &find, &remove).unwrap_err();
        assert!(
            error.message.contains("not a plain file"),
            "{}",
            error.message
        );
        assert!(fs::symlink_metadata(dir.path().join(KEY_FILE)).is_ok());
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), key);

        // A credential from the unit without `master.key.cred`: the plain file is not a
        // leftover, and stays.
        let dir = tempfile::tempdir().unwrap();
        plain(dir.path(), &"ab".repeat(32));
        let credentials = tempfile::tempdir().unwrap();
        fs::write(credentials.path().join(CREDENTIAL_NAME), &key).unwrap();
        let (found, _) = load(dir.path(), Some(credentials.path()), true).unwrap();
        assert_eq!(found.expose(), key);
        assert!(dir.path().join(KEY_FILE).exists());
    }

    #[test]
    fn a_systemd_credential_wins() {
        let dir = tempfile::tempdir().unwrap();
        let credentials = tempfile::tempdir().unwrap();
        let key = "ab".repeat(32);
        fs::write(credentials.path().join(CREDENTIAL_NAME), format!("{key}\n")).unwrap();
        let (found, source) = load(dir.path(), Some(credentials.path()), true).unwrap();
        assert_eq!(found.expose(), key);
        assert_eq!(source.label(), "credential");
        assert!(!dir.path().join(KEY_FILE).exists());
        // Without the credential file, the node falls back to its own file.
        let other = tempfile::tempdir().unwrap();
        let (_, source) = load(dir.path(), Some(other.path()), true).unwrap();
        assert_eq!(source.label(), "file");
    }
}
