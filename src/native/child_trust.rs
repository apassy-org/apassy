//! The app checks each native helper process before it sends the first request byte
//! (ADR 0010).
//!
//! The helpers check their parent (`native/ApassyHelper/Caller.swift`). This module is
//! the other direction. A program that replaced a helper in a writable copy of
//! Apassy.app must not get the unlock key of a `keychain_store` request, and its
//! `{"ok":true}` must not count as a passed Touch ID check.
//!
//! For each helper process the client:
//! 1. Gets the anchor once: the running app proves its own team. `SecCodeCopySelf`
//!    and `SecCodeCheckValidity` check the running app against
//!    `anchor apple generic and identifier "com.wydrox.apassy" and certificate
//!    leaf[subject.OU] = "<team>"`. The team text comes from `/usr/bin/codesign` on the
//!    bundle. That text is only a candidate: the check of the running code makes it a
//!    fact, so a changed file on disk can only make the check fail. The bundle path
//!    comes from `SecCodeCopyPath` of the running app.
//! 2. Before the start, checks the file: it is the expected helper path inside this
//!    bundle, with no symlink in the path; a regular file; executable; without set-id
//!    bits; not writable by group or others; owned by root or by the owner of the bundle;
//!    a Mach-O file. These checks are only hygiene. Step 3 catches a file that changes
//!    after them.
//! 3. The start is suspended (`crates/apassy-spawn`): `posix_spawn` with
//!    `POSIX_SPAWN_START_SUSPENDED` and `POSIX_SPAWN_CLOEXEC_DEFAULT`, so the image runs
//!    no instruction and the child holds only its stdin, stdout and stderr. Then, before
//!    the resume and before the first request byte:
//!    - the kernel's code object of that exact image (`SecCodeCopyGuestWithAttributes`
//!      with the audit token of the start) must pass `anchor apple generic and
//!      identifier "<helper id>" and certificate leaf[subject.OU] = "<team>"`, at the
//!      expected path (`SecCodeCopyPath`);
//!    - its kernel code directory hash must be the one that the running app sealed for
//!      that helper: `files2` of `Contents/_CodeSignature/CodeResources`, read again for
//!      each start, whose SHA-256 must equal special slot 3 of the running app's code
//!      directory. That code directory comes from the kernel (`CS_OPS_BLOB`), checked
//!      against the kernel's cdhash of this process. So an older or other helper of the
//!      same team fails, and a changed file on disk can only make the check fail;
//!    - the process must still be pristine: stopped and not traced, no exec, fork,
//!      signal or exit event, the same audit token, no child, and no system call or user
//!      time counted. `exec` keeps those counters, so this also holds when another
//!      process resumed it before the watch existed. So no other process resumed it
//!      before the check.
//!    Only then the client resumes it (`SIGCONT`). On any failure it kills and reaps the
//!    suspended child. The checks run in this process with the system Security
//!    framework and the kernel: no file path names the verifier.
//!
//! This file uses `std`, `security-framework`, `core-foundation`, `sha2` and
//! `apassy-spawn`, and no `unsafe`.

// Other systems never get an anchor, so most of this module is unused there.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io::Read;
use std::path::{Path, PathBuf};

/// Signing identifier and bundle ID of the Apassy app.
pub(crate) const APP_IDENTIFIER: &str = "com.wydrox.apassy";
/// Default bundle ID of the keychain helper (`KEYCHAIN_APP_ID` in `scripts/build-app.sh`).
const DEFAULT_KEYCHAIN_IDENTIFIER: &str = "com.wydrox.apassy.keychain";

/// The helper programs of the bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// `Contents/MacOS/apassy-helper`, signed as `com.wydrox.apassy.helper`.
    Helper,
    /// `ApassyKeychain.app`, signed with its bundle ID.
    Keychain,
    /// `ApassyNotify.app`, signed with its bundle ID.
    Notifier,
}

impl Role {
    /// The signing identifier that the helper must have.
    pub(crate) fn identifier(self) -> &'static str {
        match self {
            Self::Helper => "com.wydrox.apassy.helper",
            // `scripts/build-app.sh` reads the same variable; empty means the default.
            // The ID is fixed at compile time, not read from the bundle, so the expected
            // identity stays in the signed program. A bundle signed with another ID fails
            // the script's `apassy --notify-check keychain` run.
            Self::Keychain => match option_env!("APASSY_KEYCHAIN_BUNDLE_ID") {
                Some(id) if !id.is_empty() => id,
                _ => DEFAULT_KEYCHAIN_IDENTIFIER,
            },
            Self::Notifier => "com.wydrox.apassy.notify",
        }
    }

    /// The program, relative to the app bundle.
    pub(crate) fn program(self) -> &'static str {
        match self {
            Self::Helper => "Contents/MacOS/apassy-helper",
            Self::Keychain => "Contents/Helpers/ApassyKeychain.app/Contents/MacOS/ApassyKeychain",
            Self::Notifier => "Contents/Helpers/ApassyNotify.app/Contents/MacOS/ApassyNotify",
        }
    }

    /// The code that the Security framework names for the running program: the
    /// file itself, or its nested app bundle. Relative to the app bundle.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Helper => "Contents/MacOS/apassy-helper",
            Self::Keychain => "Contents/Helpers/ApassyKeychain.app",
            Self::Notifier => "Contents/Helpers/ApassyNotify.app",
        }
    }
}

/// Who must have signed the helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Signer {
    /// A team ID that the running app has proved for itself.
    Team(String),
    /// Tests only: a whole requirement, for a fixture signed by Apple.
    #[cfg(test)]
    Requirement(String),
}

/// The app bundle and the signer that every helper must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Anchor {
    /// The canonical path of the app bundle.
    app: PathBuf,
    signer: Signer,
    /// SHA-256 of the running app's sealed resource directory: special slot 3 of its
    /// code directory, read from the kernel. Immutable for the life of the process.
    resources: [u8; 32],
    /// Tests only: a wait between the start and the check of the running code.
    #[cfg(test)]
    pause: std::time::Duration,
}

impl Anchor {
    /// Tests only: an anchor for a fixture bundle at `app`, sealed ad hoc. The seal
    /// comes the production way: the kernel's signature of the bundle's main program,
    /// started suspended and never resumed.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn for_tests(app: &Path, signer: Signer) -> Self {
        let app = std::fs::canonicalize(app).expect("the fixture bundle exists");
        let main = apassy_spawn::Process::spawn(&app.join("Contents/MacOS/apassy"), &[])
            .expect("start the fixture app suspended");
        let resources = resource_slot(
            &main.signature().expect("the fixture signature"),
            &main.cdhash().expect("the fixture cdhash"),
        )
        .expect("the fixture app has sealed resources");
        drop(main);
        Self {
            app,
            signer,
            resources,
            pause: std::time::Duration::ZERO,
        }
    }

    /// Tests only: wait `pause` after the start, before the check.
    #[cfg(test)]
    pub(crate) fn with_pause(mut self, pause: std::time::Duration) -> Self {
        self.pause = pause;
        self
    }

    /// The anchor of the running app: its bundle and its proved team. Cached for the
    /// process after the first success.
    #[cfg(target_os = "macos")]
    pub(crate) fn of_running_app() -> Result<Self, String> {
        use security_framework::os::macos::code_signing::{Flags, SecCode, SecRequirement};
        use std::sync::{Mutex, PoisonError};

        static CACHE: Mutex<Option<Anchor>> = Mutex::new(None);
        if let Some(anchor) = CACHE.lock().unwrap_or_else(PoisonError::into_inner).clone() {
            return Ok(anchor);
        }
        let me = SecCode::for_self(Flags::NONE)
            .map_err(|err| format!("this app cannot read its own code signature: {err}"))?;
        let app = me
            .path(Flags::NONE)
            .ok()
            .and_then(|url| url.to_path())
            .and_then(|path| std::fs::canonicalize(path).ok())
            .ok_or_else(|| "this app cannot find its own bundle".to_owned())?;
        if app.extension().and_then(|ext| ext.to_str()) != Some("app") {
            return Err(format!(
                "this app does not run from an app bundle ({})",
                app.display()
            ));
        }
        let team = candidate_team(&app)?;
        let requirement: SecRequirement = requirement(APP_IDENTIFIER, &team)?
            .parse()
            .map_err(|err| format!("cannot build the app requirement: {err}"))?;
        me.check_validity(Flags::NONE, &requirement)
            .map_err(|err| {
                format!("this app is not {APP_IDENTIFIER} signed by team {team}: {err}")
            })?;
        let cdhash = apassy_spawn::own_cdhash()
            .map_err(|err| format!("this app cannot read its own cdhash: {err}"))?;
        let signature = apassy_spawn::own_signature()
            .map_err(|err| format!("this app cannot read its own code signature: {err}"))?;
        let resources = resource_slot(&signature, &cdhash)?;
        let anchor = Self {
            app,
            signer: Signer::Team(team),
            resources,
            #[cfg(test)]
            pause: std::time::Duration::ZERO,
        };
        *CACHE.lock().unwrap_or_else(PoisonError::into_inner) = Some(anchor.clone());
        Ok(anchor)
    }

    /// Other systems have no Apple code signatures, so the check fails closed.
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn of_running_app() -> Result<Self, String> {
        Err("the native helpers run only in Apassy.app on macOS".to_owned())
    }

    /// The code requirement of the helper `role`.
    fn requirement(&self, role: Role) -> Result<String, String> {
        match &self.signer {
            Signer::Team(team) => requirement(role.identifier(), team),
            #[cfg(test)]
            Signer::Requirement(text) => Ok(text.clone()),
        }
    }

    /// Step 2: `program` is the file of the helper `role` in this bundle, and it
    /// looks like one.
    pub(crate) fn check_program(&self, role: Role, program: &Path) -> Result<(), String> {
        let expected = self.app.join(role.program());
        let name = program
            .file_name()
            .ok_or_else(|| format!("{} has no file name", program.display()))?;
        // Canonical folder, literal last part: a symlink in a folder of the path
        // changes the folder, and a symlink as the last part fails `check_file`.
        let folder = program
            .parent()
            .and_then(|folder| std::fs::canonicalize(folder).ok())
            .ok_or_else(|| format!("cannot resolve the folder of {}", program.display()))?;
        if folder.join(name) != expected {
            return Err(format!(
                "{} is not the {} of this app ({})",
                program.display(),
                role.identifier(),
                expected.display()
            ));
        }
        let owner = std::fs::metadata(&self.app)
            .map(|meta| std::os::unix::fs::MetadataExt::uid(&meta))
            .map_err(|err| format!("cannot read the app bundle: {err}"))?;
        check_file(program, Some(owner), true)
    }

    /// Step 3: the suspended `process` is the helper `role` that this running app
    /// sealed, signed by the anchor's signer, and it has run no instruction. Call it
    /// before the resume.
    #[cfg(target_os = "macos")]
    pub(crate) fn check_suspended(
        &self,
        role: Role,
        process: &apassy_spawn::Process,
    ) -> Result<(), String> {
        use core_foundation::base::TCFType;
        use core_foundation::data::CFData;
        use security_framework::os::macos::code_signing::{
            Flags, GuestAttributes, SecCode, SecRequirement,
        };

        #[cfg(test)]
        if !self.pause.is_zero() {
            std::thread::sleep(self.pause);
        }
        if !process.is_suspended() {
            return Err("the helper runs already".to_owned());
        }
        let requirement: SecRequirement = self
            .requirement(role)?
            .parse()
            .map_err(|err| format!("cannot build the helper requirement: {err}"))?;
        // The audit token names this image only: after an exec, the lookup fails.
        let token = CFData::from_buffer(&process.audit_token());
        let mut attributes = GuestAttributes::new();
        attributes.set_audit_token(token.as_concrete_TypeRef());
        let code = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE)
            .map_err(|err| format!("cannot find the code of the helper process: {err}"))?;
        code.check_validity(Flags::NONE, &requirement)
            .map_err(|err| {
                format!(
                    "the running helper is not {} signed by this app's team: {err}",
                    role.identifier()
                )
            })?;
        let path = code
            .path(Flags::NONE)
            .ok()
            .and_then(|url| url.to_path())
            .and_then(|path| std::fs::canonicalize(path).ok())
            .ok_or_else(|| "cannot find the path of the running helper".to_owned())?;
        let expected = self.app.join(role.code());
        if path != expected {
            return Err(format!(
                "the running helper is {}, not {}",
                path.display(),
                expected.display()
            ));
        }
        let sealed = self.sealed_cdhash(role)?;
        let running = process
            .cdhash()
            .map_err(|err| format!("cannot read the cdhash of the helper: {err}"))?;
        if running != sealed {
            return Err(format!(
                "the running helper is not the {} that this app sealed",
                role.identifier()
            ));
        }
        // Last, so that a resume by another process during the checks above is seen.
        process.check_pristine()
    }

    /// The cdhash that the running app sealed for `role`: read the resource directory
    /// now, and accept it only when it is the one of the running app.
    #[cfg(target_os = "macos")]
    fn sealed_cdhash(&self, role: Role) -> Result<[u8; 20], String> {
        const LIMIT: u64 = 16 << 20;
        let path = self.app.join("Contents/_CodeSignature/CodeResources");
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut bytes))
            .map_err(|err| format!("cannot read the sealed resources of this app: {err}"))?;
        if bytes.len() as u64 > LIMIT || sha256(&bytes) != self.resources {
            return Err("the sealed resources on disk are not the running app's".to_owned());
        }
        let key = role
            .code()
            .strip_prefix("Contents/")
            .ok_or("invalid helper path")?;
        plist::nested_cdhash(&bytes, key)
    }
}

#[cfg(target_os = "macos")]
fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut out = [0_u8; 32];
    out.copy_from_slice(&Sha256::digest(bytes));
    out
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Special slot 3 (the resource directory) of the SHA-256 code directory in the
/// embedded signature `signature` whose cdhash is `cdhash`.
#[cfg(target_os = "macos")]
pub(crate) fn resource_slot(signature: &[u8], cdhash: &[u8; 20]) -> Result<[u8; 32], String> {
    const SUPER_BLOB: u32 = 0xfade_0cc0;
    const CODE_DIRECTORY: u32 = 0xfade_0c02;
    const SHA256: u8 = 2;
    let bad = || "the code signature of this app is malformed".to_owned();
    if be32(signature, 0) != Some(SUPER_BLOB) {
        return Err(bad());
    }
    let count = be32(signature, 8).ok_or_else(bad)? as usize;
    for index in 0..count.min(64) {
        let entry = 12 + index * 8;
        let kind = be32(signature, entry).ok_or_else(bad)?;
        if kind != 0 && !(0x1000..=0x1004).contains(&kind) {
            continue;
        }
        let offset = be32(signature, entry + 4).ok_or_else(bad)? as usize;
        if be32(signature, offset) != Some(CODE_DIRECTORY) {
            return Err(bad());
        }
        let length = be32(signature, offset + 4).ok_or_else(bad)? as usize;
        let cd = signature
            .get(offset..offset.checked_add(length).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        if cd.len() < 40 || cd[37] != SHA256 || cd[36] != 32 {
            continue;
        }
        if sha256(cd)[..20] != cdhash[..] {
            continue;
        }
        let hash_offset = be32(cd, 16).ok_or_else(bad)? as usize;
        let special = be32(cd, 24).ok_or_else(bad)?;
        if special < 3 {
            return Err("this app has no sealed resources".to_owned());
        }
        let start = hash_offset.checked_sub(3 * 32).ok_or_else(bad)?;
        let slot = cd.get(start..start + 32).ok_or_else(bad)?;
        if slot.iter().all(|b| *b == 0) {
            return Err("this app has no sealed resources".to_owned());
        }
        let mut out = [0_u8; 32];
        out.copy_from_slice(slot);
        return Ok(out);
    }
    Err("no code directory of this app matches its cdhash".to_owned())
}

/// A small reader for the XML property list that `codesign` writes as
/// `CodeResources`. The caller authenticates the bytes first, so the reader only needs
/// to be exact, not forgiving: anything unexpected fails.
mod plist {
    pub(super) enum Node {
        Dict(Vec<(String, Node)>),
        Data(Vec<u8>),
        Other,
    }

    struct Reader<'a> {
        text: &'a str,
        at: usize,
    }

    enum Tag<'a> {
        Open(&'a str),
        Close(&'a str),
        Empty(&'a str),
    }

    impl<'a> Reader<'a> {
        /// The next tag; skips white space, the XML declaration, the DOCTYPE and comments.
        fn tag(&mut self) -> Result<Tag<'a>, String> {
            let text = self.text;
            loop {
                let rest = &text[self.at..];
                let skipped = rest.len() - rest.trim_start().len();
                self.at += skipped;
                let rest = &text[self.at..];
                if !rest.starts_with('<') {
                    return Err("unexpected text in the sealed resources".to_owned());
                }
                if rest.starts_with("<?") || rest.starts_with("<!DOCTYPE") {
                    let end = rest.find('>').ok_or("unterminated declaration")?;
                    self.at += end + 1;
                    continue;
                }
                if rest.starts_with("<!--") {
                    let end = rest.find("-->").ok_or("unterminated comment")?;
                    self.at += end + 3;
                    continue;
                }
                if rest.starts_with("<!") {
                    return Err("unexpected markup in the sealed resources".to_owned());
                }
                let end = rest.find('>').ok_or("unterminated tag")?;
                let inner = &rest[1..end];
                self.at += end + 1;
                let name = |s: &'a str| s.split_whitespace().next().unwrap_or("");
                return Ok(if let Some(closed) = inner.strip_prefix('/') {
                    Tag::Close(name(closed))
                } else if let Some(empty) = inner.strip_suffix('/') {
                    Tag::Empty(name(empty))
                } else {
                    Tag::Open(name(inner))
                });
            }
        }

        /// The text up to the closing tag `name`.
        fn text_until(&mut self, name: &str) -> Result<&'a str, String> {
            let text = self.text;
            let rest = &text[self.at..];
            let end = rest.find('<').ok_or("unterminated element")?;
            self.at += end;
            match self.tag()? {
                Tag::Close(closed) if closed == name => Ok(&rest[..end]),
                _ => Err(format!("malformed <{name}> in the sealed resources")),
            }
        }

        fn value(&mut self, tag: Tag<'a>, depth: usize) -> Result<Node, String> {
            if depth > 32 {
                return Err("the sealed resources nest too deeply".to_owned());
            }
            match tag {
                Tag::Empty("dict") => Ok(Node::Dict(Vec::new())),
                Tag::Empty("data") => Ok(Node::Data(Vec::new())),
                Tag::Empty("array" | "true" | "false" | "string") => Ok(Node::Other),
                Tag::Open("dict") => {
                    let mut entries: Vec<(String, Node)> = Vec::new();
                    loop {
                        match self.tag()? {
                            Tag::Close("dict") => return Ok(Node::Dict(entries)),
                            Tag::Open("key") => {
                                let key = unescape(self.text_until("key")?)?;
                                if entries.iter().any(|(k, _)| *k == key) {
                                    return Err("a key repeats in the sealed resources".into());
                                }
                                let next = self.tag()?;
                                let value = self.value(next, depth + 1)?;
                                entries.push((key, value));
                            }
                            _ => return Err("malformed <dict> in the sealed resources".into()),
                        }
                    }
                }
                Tag::Open("array") => loop {
                    match self.tag()? {
                        Tag::Close("array") => return Ok(Node::Other),
                        next => {
                            self.value(next, depth + 1)?;
                        }
                    }
                },
                Tag::Open("data") => {
                    let text: String = self
                        .text_until("data")?
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    super::super::base64::decode(&text)
                        .map(Node::Data)
                        .ok_or_else(|| "invalid <data> in the sealed resources".to_owned())
                }
                Tag::Open(name @ ("string" | "integer" | "real" | "date")) => {
                    unescape(self.text_until(name)?)?;
                    Ok(Node::Other)
                }
                _ => Err("unexpected element in the sealed resources".to_owned()),
            }
        }
    }

    fn unescape(text: &str) -> Result<String, String> {
        if !text.contains('&') {
            return Ok(text.to_owned());
        }
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('&') {
            out.push_str(&rest[..at]);
            let end = rest[at..].find(';').ok_or("invalid entity")? + at;
            out.push(match &rest[at + 1..end] {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                _ => return Err("invalid entity in the sealed resources".to_owned()),
            });
            rest = &rest[end + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    pub(super) fn parse(bytes: &[u8]) -> Result<Node, String> {
        let text = std::str::from_utf8(bytes).map_err(|_| "the sealed resources are not UTF-8")?;
        let mut reader = Reader { text, at: 0 };
        if !matches!(reader.tag()?, Tag::Open("plist")) {
            return Err("the sealed resources are not a property list".to_owned());
        }
        let first = reader.tag()?;
        let root = reader.value(first, 0)?;
        if !matches!(reader.tag()?, Tag::Close("plist")) || !text[reader.at..].trim().is_empty() {
            return Err("extra content in the sealed resources".to_owned());
        }
        Ok(root)
    }

    fn get<'n>(node: &'n Node, key: &str) -> Option<&'n Node> {
        match node {
            Node::Dict(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// `files2[key].cdhash`: the cdhash of nested code `key`, relative to `Contents`.
    pub(crate) fn nested_cdhash(bytes: &[u8], key: &str) -> Result<[u8; 20], String> {
        let root = parse(bytes)?;
        let entry = get(&root, "files2")
            .and_then(|files| get(files, key))
            .ok_or_else(|| format!("this app did not seal {key} as nested code"))?;
        match get(entry, "cdhash") {
            Some(Node::Data(hash)) if hash.len() == 20 => {
                let mut out = [0_u8; 20];
                out.copy_from_slice(hash);
                Ok(out)
            }
            _ => Err(format!("this app sealed no cdhash for {key}")),
        }
    }
}

/// `anchor apple generic and identifier "<identifier>" and certificate leaf[subject.OU]
/// = "<team>"`: an Apple-issued certificate of the team (Developer ID or Apple
/// Development) and the exact signing identifier. Refuses text that could change the
/// requirement.
pub(crate) fn requirement(identifier: &str, team: &str) -> Result<String, String> {
    let identifier_ok = !identifier.is_empty()
        && identifier.len() <= 128
        && identifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if !identifier_ok {
        return Err("invalid signing identifier".to_owned());
    }
    if !is_team_id(team) {
        return Err("invalid team ID".to_owned());
    }
    Ok(format!(
        "anchor apple generic and identifier \"{identifier}\" and certificate leaf[subject.OU] = \"{team}\""
    ))
}

/// A team ID: 10 characters, uppercase letters and digits.
fn is_team_id(text: &str) -> bool {
    text.len() == 10
        && text
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// The `TeamIdentifier=` line of `codesign -d --verbose=2` output.
fn team_from_codesign(output: &str) -> Option<String> {
    let team = output
        .lines()
        .find_map(|line| line.strip_prefix("TeamIdentifier="))?
        .trim();
    is_team_id(team).then(|| team.to_owned())
}

/// The team that the signature of `app` names on disk. Only a candidate: see step 1.
#[cfg(target_os = "macos")]
fn candidate_team(app: &Path) -> Result<String, String> {
    let output = std::process::Command::new("/usr/bin/codesign")
        .args(["-d", "--verbose=2"])
        .arg(app)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| format!("cannot run codesign: {err}"))?;
    // codesign prints the details on stderr.
    let text = String::from_utf8_lossy(&output.stderr);
    team_from_codesign(&text).ok_or_else(|| "this app has no team signature".to_owned())
}

/// The checks of a helper file before its start. `owner`: the file must belong to root
/// or to this user ID. `mach_o`: the file must start with a Mach-O magic number.
pub(crate) fn check_file(program: &Path, owner: Option<u32>, mach_o: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let shown = program.display();
    let meta =
        std::fs::symlink_metadata(program).map_err(|err| format!("cannot read {shown}: {err}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let mode = meta.mode();
    if mode & 0o100 == 0 {
        return Err(format!("{shown} is not executable"));
    }
    if mode & 0o6000 != 0 {
        return Err(format!("{shown} has a set-user-ID or set-group-ID bit"));
    }
    if mode & 0o022 != 0 {
        return Err(format!("{shown} is writable by its group or by others"));
    }
    if let Some(owner) = owner
        && meta.uid() != 0
        && meta.uid() != owner
    {
        return Err(format!("{shown} belongs to another user"));
    }
    if mach_o {
        let mut magic = [0_u8; 4];
        std::fs::File::open(program)
            .and_then(|mut file| file.read_exact(&mut magic))
            .map_err(|err| format!("cannot read {shown}: {err}"))?;
        // 64-bit Mach-O (little-endian), and universal files (32- and 64-bit offsets).
        let known = [
            [0xcf, 0xfa, 0xed, 0xfe],
            [0xca, 0xfe, 0xba, 0xbe],
            [0xca, 0xfe, 0xba, 0xbf],
        ];
        if !known.contains(&magic) {
            return Err(format!("{shown} is not a Mach-O program"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirement_text_is_exact_and_refuses_injection() {
        assert_eq!(
            requirement("com.wydrox.apassy.helper", "ABCDE12345").unwrap(),
            "anchor apple generic and identifier \"com.wydrox.apassy.helper\" and certificate leaf[subject.OU] = \"ABCDE12345\""
        );
        for (id, team) in [
            ("com.wydrox.apassy.helper\" or anchor trusted", "ABCDE12345"),
            ("", "ABCDE12345"),
            ("com.wydrox apassy", "ABCDE12345"),
            ("com.wydrox.apassy.helper", "abcde12345"),
            ("com.wydrox.apassy.helper", "ABCDE1234"),
            ("com.wydrox.apassy.helper", "ABCDE1234\""),
        ] {
            assert!(requirement(id, team).is_err(), "{id:?} {team:?}");
        }
    }

    #[test]
    fn codesign_team_line_is_parsed_strictly() {
        let output = "Executable=/A/Apassy.app/Contents/MacOS/apassy\nIdentifier=com.wydrox.apassy\nTeamIdentifier=7S3F9767BM\n";
        assert_eq!(team_from_codesign(output).as_deref(), Some("7S3F9767BM"));
        assert_eq!(team_from_codesign("TeamIdentifier=not set\n"), None);
        assert_eq!(team_from_codesign("Identifier=x\n"), None);
    }

    #[test]
    fn roles_name_distinct_codes_inside_the_bundle() {
        for role in [Role::Helper, Role::Keychain, Role::Notifier] {
            assert!(role.program().starts_with(role.code()), "{role:?}");
            assert!(
                role.identifier().starts_with("com.wydrox.apassy."),
                "{role:?}"
            );
        }
        assert_eq!(Role::Keychain.identifier(), DEFAULT_KEYCHAIN_IDENTIFIER);
    }
}

#[cfg(test)]
mod plist_tests {
    use super::plist::nested_cdhash;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>files</key>
	<dict/>
	<key>files2</key>
	<dict>
		<key>Helpers/ApassyKeychain.app</key>
		<dict>
			<key>cdhash</key>
			<data>
			aXBsk4FpDFyzAhpy15EmcEAnCSU=
			</data>
			<key>requirement</key>
			<string>cdhash H"69706c9381690c5cb3021a72d791267040270925" &amp; more</string>
		</dict>
		<key>Resources/a.txt</key>
		<dict>
			<key>hash2</key>
			<data>AAAA</data>
		</dict>
	</dict>
	<key>rules2</key>
	<dict>
		<key>MacOS/apassy-helper</key>
		<dict><key>cdhash</key><data>aXBsk4FpDFyzAhpy15EmcEAnCSU=</data></dict>
		<key>^.*</key>
		<true/>
		<key>weight</key>
		<real>20</real>
		<key>list</key>
		<array><string>x</string><integer>1</integer></array>
	</dict>
</dict>
</plist>
"#;

    #[test]
    fn the_cdhash_comes_from_files2_only() {
        assert_eq!(
            nested_cdhash(SAMPLE.as_bytes(), "Helpers/ApassyKeychain.app").unwrap()[..4],
            [0x69, 0x70, 0x6c, 0x93]
        );
        // A key elsewhere in the plist is not a sealed nested code.
        assert!(nested_cdhash(SAMPLE.as_bytes(), "MacOS/apassy-helper").is_err());
        // An entry without a 20-byte cdhash.
        assert!(nested_cdhash(SAMPLE.as_bytes(), "Resources/a.txt").is_err());
    }

    #[test]
    fn malformed_or_ambiguous_plists_fail() {
        let repeated = SAMPLE.replace("Resources/a.txt", "Helpers/ApassyKeychain.app");
        assert!(nested_cdhash(repeated.as_bytes(), "Helpers/ApassyKeychain.app").is_err());
        for broken in [
            SAMPLE.replace("</plist>", ""),
            SAMPLE.replace("<data>AAAA</data>", "<data>A!AA</data>"),
            SAMPLE.replace("<true/>", "<![CDATA[x]]>"),
            SAMPLE.replace("</plist>", "</plist><plist/>"),
            SAMPLE.replace("&amp;", "&bogus;"),
        ] {
            assert!(nested_cdhash(broken.as_bytes(), "Helpers/ApassyKeychain.app").is_err());
        }
    }

    #[test]
    fn a_code_directory_without_the_running_cdhash_has_no_slot() {
        // A super blob with one SHA-256 code directory; its cdhash is computed here.
        let mut cd = vec![0_u8; 44 + 3 * 32];
        cd[..4].copy_from_slice(&0xfade_0c02_u32.to_be_bytes());
        let length = cd.len() as u32;
        cd[4..8].copy_from_slice(&length.to_be_bytes());
        cd[16..20].copy_from_slice(&(44_u32 + 3 * 32).to_be_bytes()); // hash offset
        cd[24..28].copy_from_slice(&3_u32.to_be_bytes()); // special slots
        cd[36] = 32;
        cd[37] = 2;
        cd[44..76].copy_from_slice(&[7; 32]); // slot 3
        let mut blob = Vec::new();
        blob.extend_from_slice(&0xfade_0cc0_u32.to_be_bytes());
        blob.extend_from_slice(&((20 + cd.len()) as u32).to_be_bytes());
        blob.extend_from_slice(&1_u32.to_be_bytes());
        blob.extend_from_slice(&0_u32.to_be_bytes());
        blob.extend_from_slice(&20_u32.to_be_bytes());
        blob.extend_from_slice(&cd);
        #[cfg(target_os = "macos")]
        {
            let mut cdhash = [0_u8; 20];
            cdhash.copy_from_slice(&super::sha256(&cd)[..20]);
            assert_eq!(super::resource_slot(&blob, &cdhash).unwrap(), [7; 32]);
            assert!(super::resource_slot(&blob, &[0; 20]).is_err());
            assert!(super::resource_slot(&blob[..30], &cdhash).is_err());
        }
        let _ = blob;
    }
}

/// Test fixtures: small Mach-O programs and ad hoc sealed bundles.
#[cfg(all(test, target_os = "macos"))]
pub(crate) mod fixtures {
    use super::Role;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// Appends each stdin byte to `<argv[0]>.stdin` and echoes it on stdout. So a
    /// test sees each byte that reached the program, and an echoed request line comes
    /// back without an `ok` field. `VARIANT` makes another code with the same behavior.
    const ECHO_C: &str = r#"
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#ifndef VARIANT
#define VARIANT 0
#endif
int variant = VARIANT;
int main(int argc, char **argv) {
  (void)argc;
  char path[4096];
  snprintf(path, sizeof path, "%s.stdin", argv[0]);
  int log = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
  char buffer[4096];
  ssize_t count;
  while ((count = read(0, buffer, sizeof buffer)) > 0) {
    if (log >= 0 && write(log, buffer, (size_t)count) != count) return 2 + variant;
    if (write(1, buffer, (size_t)count) != count) return 1;
  }
  return 0;
}
"#;

    /// The attack image: at its first instruction it writes `<argv[0]>.canary`, forks a
    /// child that copies stdin to `<argv[0]>.leak`, puts `<argv[0]>.genuine` back over
    /// its own path, and replaces itself with it, suspended again.
    const ATTACK_C: &str = r#"
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
  (void)argc;
  char path[4096], genuine[4096];
  snprintf(path, sizeof path, "%s.canary", argv[0]);
  int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd >= 0) { write(fd, "ran\n", 4); close(fd); }
  if (fork() == 0) {
    snprintf(path, sizeof path, "%s.leak", argv[0]);
    int leak = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    char buffer[256];
    ssize_t count;
    while ((count = read(0, buffer, sizeof buffer)) > 0) write(leak, buffer, (size_t)count);
    return 0;
  }
  snprintf(genuine, sizeof genuine, "%s.genuine", argv[0]);
  rename(genuine, argv[0]);
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC | POSIX_SPAWN_START_SUSPENDED);
  char *av[] = {argv[0], 0};
  posix_spawn(0, argv[0], 0, &attr, av, environ);
  return 9;
}
"#;

    fn build(source: &str, dest: &Path, identifier: &str, define: &[&str]) {
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let c = dest.with_extension("c");
        std::fs::write(&c, source).unwrap();
        let built = Command::new("/usr/bin/cc")
            .args(define)
            .arg("-o")
            .arg(dest)
            .arg(&c)
            .stderr(Stdio::null())
            .status()
            .expect("run cc");
        assert!(built.success(), "cc failed");
        std::fs::remove_file(&c).unwrap();
        sign(dest, identifier);
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn sign(path: &Path, identifier: &str) {
        let signed = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--identifier", identifier])
            .arg(path)
            .stderr(Stdio::null())
            .status()
            .expect("run codesign");
        assert!(signed.success(), "codesign failed for {}", path.display());
    }

    /// Build the echo program at `dest`, signed ad hoc as `identifier`, mode 0755.
    pub(crate) fn echo_program(dest: &Path, identifier: &str) {
        build(ECHO_C, dest, identifier, &[]);
    }

    /// Another code with the same identifier: same team, other cdhash.
    pub(crate) fn echo_variant(dest: &Path, identifier: &str) {
        build(ECHO_C, dest, identifier, &["-DVARIANT=1"]);
    }

    /// The attack image at `dest`, signed ad hoc as `identifier`.
    pub(crate) fn attack_program(dest: &Path, identifier: &str) {
        build(ATTACK_C, dest, identifier, &[]);
    }

    fn info_plist(contents: &Path, executable: &str, identifier: &str) {
        std::fs::write(
            contents.join("Info.plist"),
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                 <key>CFBundleExecutable</key><string>{executable}</string>\
                 <key>CFBundleIdentifier</key><string>{identifier}</string></dict></plist>\n"
            ),
        )
        .unwrap();
    }

    /// Sign the nested bundle of `role` (when it has one) and seal `app` ad hoc: its
    /// `CodeResources` then holds the cdhash of each helper that is there now.
    pub(crate) fn seal(app: &Path) {
        for role in [Role::Keychain, Role::Notifier] {
            let bundle = app.join(role.code());
            let program = app.join(role.program());
            if program.exists() {
                let name = program.file_name().unwrap().to_str().unwrap().to_owned();
                info_plist(&bundle.join("Contents"), &name, role.identifier());
                sign(&bundle, role.identifier());
            }
        }
        let main = app.join("Contents/MacOS/apassy");
        if !main.exists() {
            echo_program(&main, super::APP_IDENTIFIER);
        }
        info_plist(&app.join("Contents"), "apassy", super::APP_IDENTIFIER);
        sign(app, super::APP_IDENTIFIER);
    }

    /// The bytes that reached the echo program at `program`.
    pub(crate) fn received(program: &Path) -> Vec<u8> {
        side_file(program, "stdin")
    }

    /// `<program>.<suffix>`, or nothing.
    pub(crate) fn side_file(program: &Path, suffix: &str) -> Vec<u8> {
        let mut log = program.as_os_str().to_owned();
        log.push(".");
        log.push(suffix);
        std::fs::read(PathBuf::from(log)).unwrap_or_default()
    }
}

/// Tests with real processes, the real Security framework and the kernel.
#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::fixtures::{attack_program, echo_program, echo_variant, received, seal, side_file};
    use super::*;
    use apassy_spawn::Process;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    const HELPER_ID: &str = "com.wydrox.apassy.helper";

    /// A sealed fixture bundle `<dir>/<name>.app` with the echo program as the helper.
    fn bundle(dir: &Path, name: &str, identifier: &str) -> (PathBuf, PathBuf) {
        let app = dir.join(format!("{name}.app"));
        let program = app.join(Role::Helper.program());
        echo_program(&program, identifier);
        seal(&app);
        (app, program)
    }

    fn start(program: &Path) -> Process {
        Process::spawn(program, &[]).expect("start the fixture suspended")
    }

    /// The identifier part of the helper requirement alone: an ad hoc fixture has
    /// no Apple anchor and no team.
    fn identifier_only() -> Signer {
        Signer::Requirement(format!("identifier \"{HELPER_ID}\""))
    }

    fn team() -> Signer {
        Signer::Team("ABCDE12345".to_owned())
    }

    fn other_file(program: &Path, build: impl Fn(&Path)) {
        let next = program.with_extension("next");
        build(&next);
        std::fs::rename(&next, program).unwrap();
    }

    #[test]
    fn the_seal_from_the_kernel_is_the_resource_directory_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (app, _) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        let disk = std::fs::read(app.join("Contents/_CodeSignature/CodeResources")).unwrap();
        assert_eq!(anchor.resources, sha256(&disk));
        // The test program itself has no sealed resources.
        let me = resource_slot(
            &apassy_spawn::own_signature().unwrap(),
            &apassy_spawn::own_cdhash().unwrap(),
        );
        assert!(me.is_err());
    }

    #[test]
    fn a_sealed_fixture_passes_and_gets_bytes_only_after_the_resume() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        anchor.check_program(Role::Helper, &program).unwrap();
        let mut child = start(&program);
        anchor.check_suspended(Role::Helper, &child).unwrap();
        assert!(received(&program).is_empty());
        child.resume().unwrap();
        // A resumed child is no longer a candidate for the check.
        assert!(anchor.check_suspended(Role::Helper, &child).is_err());
        child.stdin.take().unwrap().write_all(b"x\n").unwrap();
        child.wait().unwrap();
        assert_eq!(received(&program), b"x\n");
    }

    #[test]
    fn an_ad_hoc_or_foreign_helper_fails_the_requirement() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, team());
        let child = start(&program);
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        drop(child);
        assert!(err.contains("not com.wydrox.apassy.helper"), "{err}");
        echo_program(&program, "com.example.other");
        seal(&app);
        let anchor = Anchor::for_tests(&app, identifier_only());
        let child = start(&program);
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        drop(child);
        assert!(err.contains("not com.wydrox.apassy.helper"), "{err}");
        assert!(received(&program).is_empty());
    }

    #[test]
    fn same_identifier_other_code_is_not_the_sealed_helper() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        // An older or other build with the same identifier and team: valid, not sealed.
        other_file(&program, |next| echo_variant(next, HELPER_ID));
        anchor.check_program(Role::Helper, &program).unwrap();
        let child = start(&program);
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        drop(child);
        assert!(err.contains("that this app sealed"), "{err}");
        // A new seal on disk for that code is not the seal of the running app.
        seal(&app);
        let child = start(&program);
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        drop(child);
        assert!(err.contains("not the running app's"), "{err}");
        assert!(received(&program).is_empty());
    }

    #[test]
    fn a_file_swapped_back_after_the_start_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        let genuine = program.with_extension("genuine");
        std::fs::copy(&program, &genuine).unwrap();
        other_file(&program, |next| echo_variant(next, HELPER_ID));
        // The kernel loads the other code; the genuine file is back before the check.
        let child = start(&program);
        std::fs::rename(&genuine, &program).unwrap();
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        drop(child);
        assert!(
            err.contains("sealed") || err.contains("not com.wydrox"),
            "{err}"
        );
        // The file of the audit race: replaced after the file check, before the start.
        anchor.check_program(Role::Helper, &program).unwrap();
        std::fs::remove_file(&program).unwrap();
        std::fs::write(&program, "#!/bin/sh\nexec /bin/cat\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let child = start(&program);
        assert!(anchor.check_suspended(Role::Helper, &child).is_err());
        drop(child);
        assert!(received(&program).is_empty());
    }

    #[test]
    fn a_malicious_first_image_never_runs_and_never_gets_a_byte() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        std::fs::rename(&program, program.with_extension("genuine")).unwrap();
        attack_program(&program, HELPER_ID);
        let mut child = start(&program);
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        assert!(err.contains("sealed"), "{err}");
        drop(child.stdin.take());
        drop(child);
        std::thread::sleep(Duration::from_millis(200));
        assert!(side_file(&program, "canary").is_empty(), "the image ran");
        assert!(side_file(&program, "leak").is_empty());
    }

    #[test]
    fn a_resume_by_another_process_before_the_check_fails_with_a_genuine_image() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        let genuine = program.with_extension("genuine");
        std::fs::rename(&program, &genuine).unwrap();
        attack_program(&program, HELPER_ID);
        let mut child = start(&program);
        // Another process of this user resumes the attack image before the check. It
        // forks, puts the genuine file back, and execs it suspended.
        let cont = std::process::Command::new("/bin/kill")
            .args(["-CONT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(cont.success());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while genuine.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !genuine.exists(),
            "the attack did not restore the genuine file"
        );
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        assert!(
            err.contains("code of the helper process")
                || err.contains("ran before its check")
                || err.contains("changed its program")
                || err.contains("cdhash"),
            "{err}"
        );
        drop(child.stdin.take());
        drop(child);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(side_file(&program, "canary"), b"ran\n");
        assert!(
            side_file(&program, "leak").is_empty(),
            "the fork got a byte"
        );
        assert!(received(&program).is_empty());
    }

    #[test]
    fn the_running_code_must_be_at_the_expected_path() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let (_, elsewhere) = bundle(dir.path(), "Other", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        assert!(anchor.check_program(Role::Helper, &elsewhere).is_err());
        let child = start(&elsewhere);
        let err = anchor.check_suspended(Role::Helper, &child).unwrap_err();
        drop(child);
        assert!(err.contains("Other.app"), "{err}");
        // Another role of the same bundle has another expected path.
        let child = start(&program);
        let err = anchor.check_suspended(Role::Keychain, &child).unwrap_err();
        drop(child);
        assert!(err.contains("ApassyKeychain.app"), "{err}");
    }

    #[test]
    fn a_child_killed_before_the_check_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor =
            Anchor::for_tests(&app, identifier_only()).with_pause(Duration::from_millis(200));
        let child = start(&program);
        let killed = std::process::Command::new("/bin/kill")
            .args(["-KILL", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(killed.success());
        // Not reaped, so the pid stays this child's (a zombie) during the check.
        assert!(anchor.check_suspended(Role::Helper, &child).is_err());
    }

    #[test]
    fn an_unbundled_or_unsigned_running_program_has_no_anchor() {
        // The test program is not Apassy.app signed by a team.
        assert!(Anchor::of_running_app().is_err());
    }

    #[test]
    fn file_checks_refuse_links_scripts_and_loose_modes() {
        let dir = tempfile::tempdir().unwrap();
        let (app, program) = bundle(dir.path(), "Apassy", HELPER_ID);
        let anchor = Anchor::for_tests(&app, identifier_only());
        anchor.check_program(Role::Helper, &program).unwrap();
        for mode in [0o775, 0o757, 0o644, 0o4755] {
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                anchor.check_program(Role::Helper, &program).is_err(),
                "{mode:o}"
            );
        }
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let real = dir.path().join("real-helper");
        std::fs::rename(&program, &real).unwrap();
        std::os::unix::fs::symlink(&real, &program).unwrap();
        let err = anchor.check_program(Role::Helper, &program).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        std::fs::remove_file(&program).unwrap();
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = anchor.check_program(Role::Helper, &program).unwrap_err();
        assert!(err.contains("not a Mach-O"), "{err}");
        // A symlinked folder moves the program out of the bundle.
        let folder = dir.path().join("real-macos");
        std::fs::create_dir(&folder).unwrap();
        std::fs::rename(&real, folder.join("apassy-helper")).unwrap();
        let macos = app.join("Contents/MacOS");
        std::fs::remove_dir_all(&macos).unwrap();
        std::os::unix::fs::symlink(&folder, &macos).unwrap();
        assert!(anchor.check_program(Role::Helper, &program).is_err());
    }
}
