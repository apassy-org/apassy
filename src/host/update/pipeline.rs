//! One update check: read `latest.json`, compare it with the running build,
//! download the image, check it, and stage the new app.
//!
//! Phases: [`Phase::Checking`], then for a newer version [`Phase::Downloading`] and
//! [`Phase::Verifying`]. The caller turns the [`Outcome`] or the error into the last
//! phase: idle, available, ready, or error.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::manifest::{BuildIdentity, IMAGE_FILE, Manifest, ManifestError, image_file, is_newer};
use super::store::{Staged, StagedKind, private_dir};
use super::system::{BUNDLE_ID, Location, ToolError, UpdateSystem};

/// The site of Apassy.
pub(crate) const SITE: &str = "https://apassy.wyderka.cc";
/// The changes of each version.
#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) const CHANGELOG_URL: &str = "https://apassy.wyderka.cc/changelog";
/// The download buttons of the site.
#[cfg(any(feature = "desktop", target_os = "macos"))]
pub(crate) const DOWNLOAD_PAGE_URL: &str = "https://apassy.wyderka.cc/#download";

/// The staged app in the update folder.
pub(crate) fn staged_app(dir: &Path) -> PathBuf {
    dir.join("Apassy.app")
}

/// The checked image of `version` in the update folder, when Apassy cannot replace
/// itself: `Apassy-<version>.dmg`, whatever name `latest.json` gives.
pub(crate) fn staged_image(dir: &Path, version: &str) -> PathBuf {
    dir.join(image_file(version))
}

/// The download of the image of `version` while it runs.
fn image_part(dir: &Path, version: &str) -> PathBuf {
    dir.join(format!("{}.part", image_file(version)))
}

/// An image or a partial download in the update folder: the names of 0.3.0 to
/// 0.4.1 (`Apassy.dmg`, `Apassy.dmg.part`) and the versioned names from 0.5.0.
fn is_image_name(name: &str) -> bool {
    let name = name.strip_suffix(".part").unwrap_or(name);
    name == IMAGE_FILE || (name.starts_with("Apassy-") && name.ends_with(".dmg"))
}

/// True when the files of `staged` are in `dir`.
pub(crate) fn staged_present(dir: &Path, staged: &Staged) -> bool {
    match staged.kind {
        StagedKind::App => fs::symlink_metadata(staged_app(dir)).is_ok_and(|meta| meta.is_dir()),
        StagedKind::Image => fs::symlink_metadata(staged_image(dir, &staged.version))
            .is_ok_and(|meta| meta.is_file()),
    }
}

/// The addresses of `latest.json` and of the folder of the images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Urls {
    pub(crate) manifest: String,
    /// `<base>/download`, without a slash at the end.
    pub(crate) download: String,
}

impl Urls {
    pub(crate) fn for_base(base: &str) -> Self {
        let base = base.trim_end_matches('/');
        Self {
            manifest: format!("{base}/latest.json"),
            download: format!("{base}/download"),
        }
    }

    /// The address of the image that `latest.json` names. The manifest check allows
    /// only [`IMAGE_FILE`] or the versioned name, so `file` is never a path.
    pub(crate) fn image(&self, file: &str) -> String {
        format!("{}/{file}", self.download)
    }

    /// The release server. A debug build takes another HTTPS server from
    /// `APASSY_UPDATE_BASE`, for development. A release build does not contain
    /// this code. Either way, a new version must pass every check of the image.
    pub(crate) fn current() -> Self {
        #[cfg(debug_assertions)]
        if let Some(base) = std::env::var("APASSY_UPDATE_BASE")
            .ok()
            .filter(|base| valid_override(base))
        {
            return Self::for_base(&base);
        }
        // A private release candidate has a build-time origin, never an unsigned
        // manifest-selected origin or a release-build environment override.
        if let Some(base) = option_env!("APASSY_RELEASE_BASE")
            && valid_override(base)
            && super::release_signature::provisioned_roots()
                .is_ok_and(|roots| roots.iter().all(|root| root.channel == "private-staging"))
        {
            return Self::for_base(base);
        }
        Self::for_base(SITE)
    }
}

/// An HTTPS origin without a path, query, or space.
#[cfg_attr(not(debug_assertions), allow(dead_code))]
fn valid_override(base: &str) -> bool {
    base.strip_prefix("https://").is_some_and(|rest| {
        let rest = rest.trim_end_matches('/');
        !rest.is_empty()
            && rest.len() <= 200
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    })
}

/// The phase of the updater.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Phase {
    Idle,
    Checking,
    /// A newer version. `blocked` says why this copy cannot install it: the owner
    /// then downloads it from the site. Without `blocked`, the owner can start the
    /// download (automatic install is off).
    Available {
        version: String,
        blocked: Option<String>,
    },
    Downloading {
        version: String,
        received: u64,
        total: u64,
    },
    Verifying {
        version: String,
    },
    Ready(Staged),
    Error(String),
}

/// The end of a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    UpToDate,
    Available {
        manifest: Manifest,
        blocked: Option<String>,
    },
    Ready(Staged),
}

/// Why this copy cannot install a new version.
pub(crate) const NOT_A_BUNDLE: &str = "This copy of Apassy does not run from an app bundle, so it cannot install a new version. Download it from the site.";
pub(crate) const NO_TEAM: &str = "This copy of Apassy has no Developer ID signature, so it cannot check that a new version comes from the same developer. Download it from the site.";

/// The input of one check.
pub(crate) struct Check<'a> {
    pub(crate) sys: &'a dyn UpdateSystem,
    pub(crate) build: &'a BuildIdentity,
    /// The update folder, `<data dir>/update`.
    pub(crate) dir: &'a Path,
    pub(crate) urls: &'a Urls,
    /// Download a newer version. When false, the check only reports it.
    pub(crate) download: bool,
    /// The version that is staged already, if any.
    pub(crate) staged: Option<&'a Staged>,
    /// Gets the staged app and the reason as soon as the check proves that the app
    /// no longer matches ([`StagedCheck::Mismatch`]), before the check goes on to a
    /// result, a download, or a stop. The caller forgets the stage and its checked
    /// mark for good there, so that no install, at quit or by a restart, starts
    /// from it. A check that cannot run ([`StagedCheck::Unavailable`]) does not call
    /// it.
    pub(crate) forget_staged: &'a dyn Fn(&Staged, &str),
    /// Gets the staged app when its check cannot run now
    /// ([`StagedCheck::Unavailable`]). The stage stays, but the caller drops its
    /// checked mark: no automatic install starts from it until a later check passes.
    pub(crate) unchecked_staged: &'a dyn Fn(&Staged),
}

/// Run one check. `report` gets each phase. It returns false to stop a download:
/// the app quits.
#[cfg(test)]
pub(crate) fn run(
    check: &Check<'_>,
    report: &mut dyn FnMut(Phase) -> bool,
) -> Result<Outcome, String> {
    run_reporting_compatibility(check, report, &mut None)
}

pub(super) fn run_reporting_compatibility(
    check: &Check<'_>,
    report: &mut dyn FnMut(Phase) -> bool,
    minimum_macos: &mut Option<String>,
) -> Result<Outcome, String> {
    let _ = report(Phase::Checking);
    let bytes = check.sys.fetch(&check.urls.manifest)?;
    let macos = check.sys.macos_version()?;
    let manifest =
        Manifest::parse_verified(&bytes, &macos, &check.sys.release_roots()?).map_err(|err| {
            if let ManifestError::NeedsMacos(needed) = &err {
                *minimum_macos = Some(needed.clone());
            }
            err.to_string()
        })?;
    if !is_newer(&manifest, check.build) {
        return Ok(Outcome::UpToDate);
    }
    // `update.json` is not a source of trust: the staged app is checked again here, off
    // the window's thread. One that no longer matches (another team than the running
    // app's, bundle ID, version, build, signer) is forgotten at once, through
    // `forget_staged`, and then downloaded and checked again. A check that cannot run
    // now keeps it for the next check, without its checked mark (`unchecked_staged`),
    // and downloads nothing.
    if let Some(staged) = check.staged
        && staged.version == manifest.version
        && staged.commit == manifest.commit
        && staged_present(check.dir, staged)
    {
        match staged.kind {
            // Apassy never installs from an image: the owner opens it. An image whose
            // size and SHA-256 still match `latest.json` stays ready, also with
            // automatic install off; another one is downloaded again.
            StagedKind::Image => {
                if image_matches(check.dir, staged, &manifest) {
                    return Ok(Outcome::Ready(staged.clone()));
                }
            }
            StagedKind::App => match revalidate_staged(check.sys, check.dir, staged) {
                Ok(_) => return Ok(Outcome::Ready(staged.clone())),
                Err(StagedCheck::Mismatch(err)) => (check.forget_staged)(staged, err.as_str()),
                Err(StagedCheck::Unavailable(err)) => {
                    (check.unchecked_staged)(staged);
                    return Err(err);
                }
            },
        }
    }
    let writable = match check.sys.location() {
        Location::NotBundle => {
            return Ok(Outcome::Available {
                manifest,
                blocked: Some(NOT_A_BUNDLE.to_owned()),
            });
        }
        Location::Bundle { writable, .. } => writable,
    };
    let Some(team) = check.sys.running_team()? else {
        return Ok(Outcome::Available {
            manifest,
            blocked: Some(NO_TEAM.to_owned()),
        });
    };
    if !check.download {
        return Ok(Outcome::Available {
            manifest,
            blocked: None,
        });
    }
    let kind = download_and_verify(check, &manifest, &team, writable, report)?;
    // The local state is never trusted: retain the original signed manifest and
    // exact image so restored stages and every install re-verify both.
    fs::write(check.dir.join("release-manifest.json"), &bytes)
        .map_err(|err| format!("Cannot retain signed release manifest: {err}"))?;
    Ok(Outcome::Ready(Staged {
        version: manifest.version,
        build: manifest.build,
        commit: manifest.commit,
        kind,
        team,
    }))
}

/// True when the staged image of `staged` has the size and the SHA-256 that
/// `manifest` gives.
fn image_matches(dir: &Path, staged: &Staged, manifest: &Manifest) -> bool {
    let image = staged_image(dir, &staged.version);
    fs::metadata(&image).is_ok_and(|meta| meta.len() == manifest.size)
        && sha256_file(&image).is_ok_and(|digest| digest == manifest.sha256)
}

/// Remove what an earlier check left in the update folder: each image and partial
/// download, under the old and the versioned names. A mount folder is removed only
/// when it is empty, so a volume that is still attached stays.
pub(crate) fn clean(dir: &Path) {
    let _ = fs::remove_dir_all(dir.join("Apassy.app.part"));
    let _ = fs::remove_dir_all(staged_app(dir));
    let _ = fs::remove_file(dir.join("release-manifest.json"));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("mount-") || name.starts_with("recheck-") {
                let _ = fs::remove_dir(entry.path());
            } else if is_image_name(&name) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// The SHA-256 of a file, in lowercase hex.
pub(crate) fn sha256_file(path: &Path) -> io::Result<String> {
    use std::fmt::Write as _;

    let mut file = fs::File::open(path)?;
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    let mut hex = String::with_capacity(64);
    for byte in context.finish().as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn download_and_verify(
    check: &Check<'_>,
    manifest: &Manifest,
    team: &str,
    writable: bool,
    report: &mut dyn FnMut(Phase) -> bool,
) -> Result<StagedKind, String> {
    let dir = check.dir;
    let version = manifest.version.clone();
    let total = manifest.size;
    // The app quits, maybe to install the staged version: keep it.
    if !report(Phase::Downloading {
        version: version.clone(),
        received: 0,
        total,
    }) {
        return Err("The download stopped.".to_owned());
    }
    private_dir(dir).map_err(|err| format!("Apassy cannot make {}: {err}", dir.display()))?;
    clean(dir);
    let part = image_part(dir, &manifest.version);
    let url = check.urls.image(&manifest.file);
    let downloaded = check.sys.download(&url, &part, total, &mut |received| {
        report(Phase::Downloading {
            version: version.clone(),
            received,
            total,
        })
    });
    let checked = downloaded.and_then(|()| {
        let size = fs::metadata(&part)
            .map_err(|err| format!("The download is missing: {err}"))?
            .len();
        if size != total {
            return Err(format!(
                "The download has {size} bytes, but the update information says {total}. Apassy deleted it."
            ));
        }
        let digest =
            sha256_file(&part).map_err(|err| format!("Apassy cannot read the download: {err}"))?;
        if digest != manifest.sha256 {
            return Err(
                "The SHA-256 of the download does not match the update information. Apassy deleted it."
                    .to_owned(),
            );
        }
        Ok(())
    });
    if let Err(err) = checked {
        let _ = fs::remove_file(&part);
        return Err(err);
    }
    let image = staged_image(dir, &manifest.version);
    fs::rename(&part, &image).map_err(|err| format!("Apassy cannot keep the download: {err}"))?;
    let _ = report(Phase::Verifying {
        version: version.clone(),
    });
    let result = verify_image(check, manifest, team, &image, writable);
    match &result {
        Err(_) => {
            let _ = fs::remove_file(&image);
        }
        Ok(StagedKind::Image) | Ok(StagedKind::App) => {}
    }
    result
}

/// Attach the image at a private folder in the update folder, check the app in it,
/// and detach it. The image stays attached only while the check runs.
fn verify_image(
    check: &Check<'_>,
    manifest: &Manifest,
    team: &str,
    image: &Path,
    writable: bool,
) -> Result<StagedKind, String> {
    let mount = tempfile::Builder::new()
        .prefix("mount-")
        .tempdir_in(check.dir)
        .map_err(|err| format!("Apassy cannot make a folder for the disk image: {err}"))?;
    check.sys.attach(image, mount.path())?;
    let result = check_app(
        check,
        manifest,
        team,
        &mount.path().join("Apassy.app"),
        writable,
    );
    let detached = check.sys.detach(mount.path());
    if detached.is_err() {
        // Never remove files under a volume that is still attached.
        let _ = mount.keep();
    }
    let kind = result?;
    detached?;
    Ok(kind)
}

/// The build identity in the signed `Info.plist` of the new app must be the build
/// of `latest.json`. The version is checked apart: only a higher version gets this
/// far (ADR 0015).
fn check_build(manifest: &Manifest, info: &super::system::BundleInfo) -> Result<(), String> {
    if info.build_commit.as_deref() != Some(manifest.commit.as_str()) {
        let commit = info.build_commit.as_deref().unwrap_or("missing");
        return Err(format!(
            "The app in the disk image is build {}, but the update information says {}.",
            commit.get(..7).unwrap_or(commit),
            manifest.build
        ));
    }
    Ok(())
}

/// Why [`revalidate_staged`] did not pass a staged app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StagedCheck {
    /// The saved stage and the staged bundle do not agree with this copy or with each
    /// other: another team than the running app's, no bundle folder or
    /// `Info.plist`, an `Info.plist` that `plutil` refuses (malformed, or without the
    /// bundle ID or version), another bundle ID, version, build, or signing team, no
    /// team at all, or a signature that `codesign --verify` refuses. It stays so: the stage
    /// is dropped, and the next check downloads a new copy.
    Mismatch(String),
    /// A tool (`codesign`, `plutil`) did not start, did not finish in time, or was
    /// killed, or this copy has no Developer ID team: nothing is proven about the
    /// stage, so it stays, but nothing installs it automatically until a later check
    /// passes. The installer checks the signature again against the running app's
    /// team.
    Unavailable(String),
}

/// Check a staged app in full: the background thread runs it for a stage restored
/// from `update.json` and before it reuses a stage. It reads the team of the running
/// app's own signature with `codesign`, and then runs [`revalidate_staged_for_team`].
/// It gives the team that the installer must require.
pub(crate) fn revalidate_staged(
    sys: &dyn UpdateSystem,
    dir: &Path,
    staged: &Staged,
) -> Result<String, StagedCheck> {
    use StagedCheck::{Mismatch, Unavailable};
    if staged.kind != StagedKind::App {
        return Err(Mismatch(
            "The new version is not ready to install. Check again.".to_owned(),
        ));
    }
    let Some(team) = sys.running_team().map_err(Unavailable)? else {
        return Err(Unavailable(NO_TEAM.to_owned()));
    };
    revalidate_staged_for_team(sys, dir, staged, &team)?;
    Ok(team)
}

/// Check a staged app in full against `team`, the team of the running app's own
/// signature, never `update.json`: a restored or edited `staged.team` that differs
/// is a mismatch. The staged bundle must still be a real folder with the bundle ID,
/// version, and build of `staged`, signed by that team, and pass `codesign --verify`
/// for it. It runs `codesign` and `plutil`, which can take minutes when a tool hangs.
/// The install job runs it too, right before the installer starts.
pub(crate) fn revalidate_staged_for_team(
    sys: &dyn UpdateSystem,
    dir: &Path,
    staged: &Staged,
    team: &str,
) -> Result<String, StagedCheck> {
    use StagedCheck::{Mismatch, Unavailable};
    if staged.kind != StagedKind::App {
        return Err(Mismatch(
            "The new version is not ready to install. Check again.".to_owned(),
        ));
    }
    check_staged_team(staged, team).map_err(Mismatch)?;
    let app = staged_app(dir);
    let is_dir = fs::symlink_metadata(&app).is_ok_and(|meta| meta.is_dir());
    let has_plist = fs::symlink_metadata(app.join("Contents").join("Info.plist"))
        .is_ok_and(|meta| meta.is_file());
    if !is_dir || !has_plist {
        return Err(Mismatch(
            "The new version is not ready to install. Check again.".to_owned(),
        ));
    }
    // A malformed `Info.plist`, or one without the bundle ID or version, stays so: a
    // mismatch. Only a `plutil` that gave no answer leaves the stage for later.
    let info = sys.bundle_info(&app).map_err(|err| match err {
        ToolError::Invalid(text) => Mismatch(format!(
            "{}. Apassy does not install it.",
            text.trim_end_matches('.')
        )),
        ToolError::Unavailable(text) => Unavailable(text),
    })?;
    if info.identifier != BUNDLE_ID {
        return Err(Mismatch(format!(
            "The staged app has the bundle ID {}, not {BUNDLE_ID}. Apassy does not install it.",
            info.identifier
        )));
    }
    if info.version != staged.version {
        return Err(Mismatch(format!(
            "The staged app has version {}, not {}. Apassy does not install it. Check again.",
            info.version, staged.version
        )));
    }
    if info.build_commit.as_deref() != Some(staged.commit.as_str()) {
        let commit = info.build_commit.as_deref().unwrap_or("missing");
        return Err(Mismatch(format!(
            "The staged app is build {}, not {}. Apassy does not install it. Check again.",
            commit.get(..7).unwrap_or(commit),
            staged.build
        )));
    }
    // An error here is a `codesign` that gave no answer; `None` is its answer.
    match sys.signing_team(&app).map_err(Unavailable)? {
        Some(signed) if signed == team => {}
        Some(signed) => {
            return Err(Mismatch(format!(
                "The staged app is signed by team {signed}, not by team {team} of this copy. Apassy does not install it."
            )));
        }
        None => {
            return Err(Mismatch(
                "The staged app has no Developer ID signature. Apassy does not install it."
                    .to_owned(),
            ));
        }
    }
    // A refusal by `codesign --verify` stays so for this bundle: a mismatch. Only a
    // `codesign` that gave no answer leaves the stage for a later check.
    sys.verify_signature(&app, team).map_err(|err| match err {
        ToolError::Invalid(text) => Mismatch(format!(
            "{}. Apassy does not install it.",
            text.trim_end_matches('.')
        )),
        ToolError::Unavailable(text) => Unavailable(text),
    })?;
    let digest = revalidate_release(sys, dir, staged)?;
    sys.assess(&app).map_err(Unavailable)?;
    Ok(digest)
}

/// Re-authenticate the manifest and image, then compare the staged app to that
/// exact image. A second Apple-signed app with the same version/commit is not an
/// acceptable substitute for the artifact authorized by the PQ release signer.
fn revalidate_release(
    sys: &dyn UpdateSystem,
    dir: &Path,
    staged: &Staged,
) -> Result<String, StagedCheck> {
    use StagedCheck::{Mismatch, Unavailable};
    let manifest = revalidate_retained_manifest(sys, dir, staged)?;
    let mount = tempfile::Builder::new()
        .prefix("recheck-")
        .tempdir_in(dir)
        .map_err(|e| Unavailable(format!("Cannot create release recheck folder: {e}")))?;
    sys.attach(&staged_image(dir, &manifest.version), mount.path())
        .map_err(Unavailable)?;
    let source = mount.path().join("Apassy.app");
    let same = same_bundle(&staged_app(dir), &source);
    // Capture the install identity from the read-only authenticated image, never
    // from a mutable staged bundle after comparison.
    let digest = sys.code_directory_sha256(&source);
    let detached = sys.detach(mount.path());
    if detached.is_err() {
        let _ = mount.keep();
    }
    detached.map_err(Unavailable)?;
    if !same.map_err(|e| Mismatch(format!("Cannot compare the staged release: {e}")))? {
        return Err(Mismatch(
            "The staged app differs from the post-quantum signed disk image.".into(),
        ));
    }
    digest.map_err(Unavailable)
}

/// Recheck the retained proof and exact image also before manually opening it.
pub(crate) fn revalidate_retained_manifest(
    sys: &dyn UpdateSystem,
    dir: &Path,
    staged: &Staged,
) -> Result<Manifest, StagedCheck> {
    use StagedCheck::{Mismatch, Unavailable};
    let mut bytes = Vec::new();
    fs::File::open(dir.join("release-manifest.json"))
        .and_then(|file| {
            file.take(super::manifest::MAX_MANIFEST_BYTES + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| Mismatch("The signed release manifest is missing. Check again.".into()))?;
    let manifest = Manifest::parse_verified(
        &bytes,
        &sys.macos_version().map_err(Unavailable)?,
        &sys.release_roots().map_err(Mismatch)?,
    )
    .map_err(|error| Mismatch(error.to_string()))?;
    if manifest.version != staged.version
        || manifest.commit != staged.commit
        || manifest.build != staged.build
    {
        return Err(Mismatch(
            "The stage differs from the signed release identity.".into(),
        ));
    }
    if !image_matches(dir, staged, &manifest) {
        return Err(Mismatch(
            "The retained image differs from the signed release digest.".into(),
        ));
    }
    Ok(manifest)
}

/// Compare names, types, permissions, symlink targets and every regular file's
/// digest without following symlinks. Ignore ownership and extended attributes:
/// those change during copying; Apple codesign and Gatekeeper are checked apart.
fn same_bundle(left: &Path, right: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let lm = fs::symlink_metadata(left)?;
    let rm = fs::symlink_metadata(right)?;
    if lm.file_type() != rm.file_type()
        || lm.permissions().mode() & 0o777 != rm.permissions().mode() & 0o777
    {
        return Ok(false);
    }
    if lm.is_symlink() {
        return Ok(fs::read_link(left)? == fs::read_link(right)?);
    }
    if lm.is_file() {
        return Ok(lm.len() == rm.len() && sha256_file(left)? == sha256_file(right)?);
    }
    if !lm.is_dir() {
        return Ok(false);
    }
    let names = |path: &Path| -> io::Result<Vec<std::ffi::OsString>> {
        let mut names = fs::read_dir(path)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    };
    let names_left = names(left)?;
    if names_left != names(right)? {
        return Ok(false);
    }
    for name in names_left {
        if !same_bundle(&left.join(&name), &right.join(&name))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The saved `staged.team` must be `team`, the team of the running app. Cheap: the
/// window's thread uses it before an install.
pub(crate) fn check_staged_team(staged: &Staged, team: &str) -> Result<(), String> {
    if staged.team == team {
        return Ok(());
    }
    Err(format!(
        "The saved update names team {}, not team {team} of this copy. Apassy does not install it. Check again.",
        printable_team(&staged.team)
    ))
}

/// A team text from `update.json` for a message: at most 10 letters and digits.
fn printable_team(team: &str) -> String {
    let text: String = team
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(10)
        .collect();
    if text.is_empty() {
        "(none)".to_owned()
    } else {
        text
    }
}

fn check_app(
    check: &Check<'_>,
    manifest: &Manifest,
    team: &str,
    app: &Path,
    writable: bool,
) -> Result<StagedKind, String> {
    let sys = check.sys;
    let is_dir = fs::symlink_metadata(app).is_ok_and(|meta| meta.is_dir());
    if !is_dir {
        return Err("The disk image has no Apassy.app.".to_owned());
    }
    let info = sys.bundle_info(app).map_err(String::from)?;
    if info.identifier != BUNDLE_ID {
        return Err(format!(
            "The app in the disk image has the bundle ID {}, not {BUNDLE_ID}.",
            info.identifier
        ));
    }
    if info.version != manifest.version {
        return Err(format!(
            "The app in the disk image has version {}, but the update information says {}.",
            info.version, manifest.version
        ));
    }
    check_build(manifest, &info)?;
    match sys.signing_team(app)? {
        Some(signed) if signed == team => {}
        Some(signed) => {
            return Err(format!(
                "The new version is signed by team {signed}, not by team {team} of this copy. Apassy does not install it."
            ));
        }
        None => {
            return Err("The new version has no Developer ID signature.".to_owned());
        }
    }
    sys.verify_signature(app, team).map_err(String::from)?;
    sys.assess(app)?;
    if !writable {
        return Ok(StagedKind::Image);
    }
    let part = check.dir.join("Apassy.app.part");
    let _ = fs::remove_dir_all(&part);
    sys.copy_app(app, &part)?;
    if let Err(err) = sys.verify_signature(&part, team) {
        let _ = fs::remove_dir_all(&part);
        return Err(err.into());
    }
    let staged = staged_app(check.dir);
    let _ = fs::remove_dir_all(&staged);
    fs::rename(&part, &staged).map_err(|err| {
        let _ = fs::remove_dir_all(&part);
        format!("Apassy cannot keep the new version: {err}")
    })?;
    Ok(StagedKind::App)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::manifest::tests::{COMMIT, OTHER_COMMIT, manifest_json};
    use super::super::system::BundleInfo;
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    pub(crate) const TEAM: &str = "ABCDE12345";

    /// A fake system. Its disk image is a folder; `attach` copies it to the mount
    /// point.
    pub(crate) struct Fake {
        pub(crate) manifest: Vec<u8>,
        pub(crate) authenticate_fixture: bool,
        pub(crate) image: Vec<u8>,
        pub(crate) location: Location,
        pub(crate) running_team: Option<String>,
        pub(crate) app_id: String,
        pub(crate) app_version: String,
        pub(crate) app_commit: Option<String>,
        pub(crate) app_team: Option<String>,
        pub(crate) signature_ok: bool,
        pub(crate) gatekeeper_ok: bool,
        pub(crate) fetch_error: Option<String>,
        /// `running_team` fails with this, as a `codesign` that did not finish.
        pub(crate) running_team_error: Option<String>,
        /// The next answers of `running_team`, in order, before `running_team_error`
        /// and `running_team`: a `codesign` that fails once and then works.
        pub(crate) running_team_answers: Mutex<VecDeque<Result<Option<String>, String>>>,
        /// `bundle_info`, `signing_team`, and `verify_signature` fail with this, as
        /// tools that did not finish.
        pub(crate) tool_error: Option<String>,
        /// The next answers of `signing_team`, in order, before the others: a
        /// staged bundle that is broken once, or a `codesign` that times out once.
        pub(crate) signing_team_answers: Mutex<VecDeque<Result<Option<String>, String>>>,
        /// The next answers of `bundle_info`, in order, before the others: a staged
        /// `Info.plist` that is corrupt once, or a `plutil` that times out once.
        pub(crate) bundle_info_answers: Mutex<VecDeque<Result<BundleInfo, ToolError>>>,
        /// `bundle_info` runs the real `plutil` on the file, after the answers.
        pub(crate) real_plist: bool,
        /// The next answers of `verify_signature`, in order, before the others.
        pub(crate) verify_answers: Mutex<VecDeque<Result<(), ToolError>>>,
        pub(crate) calls: Mutex<Vec<String>>,
        /// The address of each download.
        pub(crate) downloads: Mutex<Vec<String>>,
    }

    impl Fake {
        pub(crate) fn new(dir: &Path) -> Self {
            let image = b"synthetic disk image".to_vec();
            let digest = {
                let path = dir.join("digest-probe");
                fs::write(&path, &image).expect("write");
                let digest = sha256_file(&path).expect("hash");
                fs::remove_file(&path).expect("remove");
                digest
            };
            Self {
                authenticate_fixture: true,
                manifest: manifest_json(&[
                    ("size", serde_json::json!(image.len())),
                    ("sha256", serde_json::json!(digest)),
                ]),
                image,
                location: Location::Bundle {
                    bundle: dir.join("Applications").join("Apassy.app"),
                    writable: true,
                },
                running_team: Some(TEAM.to_owned()),
                app_id: BUNDLE_ID.to_owned(),
                app_version: "0.3.1".to_owned(),
                app_commit: Some(COMMIT.to_owned()),
                app_team: Some(TEAM.to_owned()),
                signature_ok: true,
                gatekeeper_ok: true,
                fetch_error: None,
                running_team_error: None,
                running_team_answers: Mutex::new(VecDeque::new()),
                tool_error: None,
                signing_team_answers: Mutex::new(VecDeque::new()),
                bundle_info_answers: Mutex::new(VecDeque::new()),
                real_plist: false,
                verify_answers: Mutex::new(VecDeque::new()),
                calls: Mutex::new(Vec::new()),
                downloads: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn call(&self, name: &str) {
            self.calls.lock().expect("calls").push(name.to_owned());
        }

        pub(crate) fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls").clone()
        }

        pub(crate) fn downloads(&self) -> Vec<String> {
            self.downloads.lock().expect("downloads").clone()
        }
    }

    impl UpdateSystem for Fake {
        fn release_roots(&self) -> Result<Vec<super::super::release_signature::Root>, String> {
            Ok(super::super::release_signature::test_support::roots())
        }

        fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
            self.call("fetch");
            assert!(url.starts_with("https://"));
            match &self.fetch_error {
                Some(err) => Err(err.clone()),
                None => {
                    // Already-signed bytes are passed through to exercise forged proofs.
                    let value: Result<serde_json::Value, _> =
                        serde_json::from_slice(&self.manifest);
                    match value {
                        Ok(value)
                            if self.authenticate_fixture
                                && value.get("release_proof").is_none() =>
                        {
                            Ok(super::super::release_signature::test_support::signed(
                                &self.manifest,
                            ))
                        }
                        _ => Ok(self.manifest.clone()),
                    }
                }
            }
        }

        fn download(
            &self,
            url: &str,
            dest: &Path,
            max_bytes: u64,
            progress: &mut dyn FnMut(u64) -> bool,
        ) -> Result<(), String> {
            self.call("download");
            self.downloads
                .lock()
                .expect("downloads")
                .push(url.to_owned());
            let name = dest.file_name().expect("name").to_string_lossy();
            assert!(
                name.starts_with("Apassy-") && name.ends_with(".dmg.part"),
                "{name}"
            );
            let bytes = &self.image[..self.image.len().min(max_bytes as usize + 1)];
            let half = bytes.len() / 2;
            fs::write(dest, &bytes[..half]).expect("write");
            if !progress(half as u64) {
                return Err("The download stopped.".to_owned());
            }
            fs::write(dest, bytes).expect("write");
            let _ = progress(bytes.len() as u64);
            Ok(())
        }

        fn macos_version(&self) -> Result<String, String> {
            Ok("15.4".to_owned())
        }

        fn running_team(&self) -> Result<Option<String>, String> {
            self.call("running_team");
            if let Some(answer) = self
                .running_team_answers
                .lock()
                .expect("answers")
                .pop_front()
            {
                return answer;
            }
            if let Some(err) = &self.running_team_error {
                return Err(err.clone());
            }
            Ok(self.running_team.clone())
        }

        fn location(&self) -> Location {
            self.location.clone()
        }

        fn attach(&self, image: &Path, mountpoint: &Path) -> Result<(), String> {
            self.call("attach");
            assert_eq!(fs::read(image).expect("image"), self.image);
            let app = mountpoint.join("Apassy.app").join("Contents");
            fs::create_dir_all(&app).expect("app");
            fs::write(app.join("Info.plist"), b"synthetic").expect("plist");
            Ok(())
        }

        fn detach(&self, mountpoint: &Path) -> Result<(), String> {
            self.call("detach");
            fs::remove_dir_all(mountpoint.join("Apassy.app")).expect("detach");
            Ok(())
        }

        fn bundle_info(&self, app: &Path) -> Result<BundleInfo, ToolError> {
            if let Some(answer) = self
                .bundle_info_answers
                .lock()
                .expect("answers")
                .pop_front()
            {
                return answer;
            }
            if self.real_plist {
                return super::super::system::Commands.bundle_info(app);
            }
            if let Some(err) = &self.tool_error {
                return Err(ToolError::Unavailable(err.clone()));
            }
            Ok(BundleInfo {
                identifier: self.app_id.clone(),
                version: self.app_version.clone(),
                build_commit: self.app_commit.clone(),
            })
        }

        fn code_directory_sha256(&self, _app: &Path) -> Result<String, String> {
            Ok("a".repeat(64))
        }

        fn signing_team(&self, _app: &Path) -> Result<Option<String>, String> {
            if let Some(answer) = self
                .signing_team_answers
                .lock()
                .expect("answers")
                .pop_front()
            {
                return answer;
            }
            if let Some(err) = &self.tool_error {
                return Err(err.clone());
            }
            Ok(self.app_team.clone())
        }

        fn verify_signature(&self, _app: &Path, team: &str) -> Result<(), ToolError> {
            self.call("verify");
            if let Some(answer) = self.verify_answers.lock().expect("answers").pop_front() {
                return answer;
            }
            if let Some(err) = &self.tool_error {
                return Err(ToolError::Unavailable(err.clone()));
            }
            if self.signature_ok && self.app_team.as_deref() == Some(team) {
                Ok(())
            } else {
                Err(ToolError::Invalid(
                    "The signature of the new version is not valid (synthetic)".to_owned(),
                ))
            }
        }

        fn assess(&self, _app: &Path) -> Result<(), String> {
            self.call("assess");
            if self.gatekeeper_ok {
                Ok(())
            } else {
                Err("Gatekeeper does not accept the new version (synthetic).".to_owned())
            }
        }

        fn copy_app(&self, from: &Path, to: &Path) -> Result<(), String> {
            self.call("copy");
            fs::create_dir_all(to.join("Contents")).expect("copy");
            fs::copy(
                from.join("Contents").join("Info.plist"),
                to.join("Contents").join("Info.plist"),
            )
            .expect("copy");
            Ok(())
        }
    }

    pub(crate) fn running() -> BuildIdentity {
        BuildIdentity::from_parts("0.3.0", Some(OTHER_COMMIT), Some("2026-10-01T00:00:00Z"))
    }

    fn check_with(
        fake: &Fake,
        dir: &Path,
        download: bool,
        staged: Option<&Staged>,
    ) -> (Result<Outcome, String>, Vec<Phase>) {
        let build = running();
        let urls = Urls::for_base(SITE);
        let forget = |_: &Staged, _: &str| fake.call("forget");
        let uncheck = |_: &Staged| fake.call("uncheck");
        let check = Check {
            sys: fake,
            build: &build,
            dir,
            urls: &urls,
            download,
            staged,
            forget_staged: &forget,
            unchecked_staged: &uncheck,
        };
        let mut phases = Vec::new();
        let result = run(&check, &mut |phase| {
            phases.push(phase);
            true
        });
        (result, phases)
    }

    /// The names of the phases, with repeated download progress folded.
    fn names(phases: &[Phase]) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = Vec::new();
        for phase in phases {
            let name = match phase {
                Phase::Idle => "idle",
                Phase::Checking => "checking",
                Phase::Available { .. } => "available",
                Phase::Downloading { .. } => "downloading",
                Phase::Verifying { .. } => "verifying",
                Phase::Ready(_) => "ready",
                Phase::Error(_) => "error",
            };
            if names.last() != Some(&name) {
                names.push(name);
            }
        }
        names
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    #[test]
    fn macos_compatibility_is_reported_only_after_release_authentication() {
        for authenticated in [false, true] {
            let temp = tempfile::TempDir::new().unwrap();
            let mut fake = Fake::new(temp.path());
            fake.authenticate_fixture = authenticated;
            let mut manifest: serde_json::Value = serde_json::from_slice(&fake.manifest).unwrap();
            manifest["minimum_macos"] = "99.0".into();
            fake.manifest = serde_json::to_vec(&manifest).unwrap();
            let build = running();
            let dir = temp.path().join("update");
            let urls = Urls::for_base(SITE);
            let check = Check {
                sys: &fake,
                build: &build,
                dir: &dir,
                urls: &urls,
                download: true,
                staged: None,
                forget_staged: &|_, _| panic!("no stage"),
                unchecked_staged: &|_| panic!("no stage"),
            };
            let mut minimum = None;
            assert!(run_reporting_compatibility(&check, &mut |_| true, &mut minimum).is_err());
            assert_eq!(minimum.as_deref(), authenticated.then_some("99.0"));
            assert!(!fake.calls().contains(&"download".to_owned()));
        }
    }

    #[test]
    fn pq_authentication_rejects_unsigned_and_tampered_releases_before_download() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut fake = Fake::new(temp.path());
        fake.authenticate_fixture = false;
        let dir = temp.path().join("update");
        let original = fake.manifest.clone();
        assert!(check_with(&fake, &dir, true, None).0.is_err());
        assert!(!fake.calls().contains(&"download".to_owned()));
        let signed = super::super::release_signature::test_support::signed(&original);
        let value: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        for field in ["version", "commit", "sha256", "arch", "file"] {
            let mut forged = value.clone();
            forged[field] = "attacker-modified".into();
            fake.manifest = super::super::release_signature::canonical(&forged).unwrap();
            assert!(check_with(&fake, &dir, true, None).0.is_err(), "{field}");
            assert!(!fake.calls().contains(&"download".to_owned()));
        }
        fake.manifest = signed;
        assert!(matches!(
            check_with(&fake, &dir, true, None).0,
            Ok(Outcome::Ready(_))
        ));
    }

    #[test]
    fn install_recheck_requires_the_signed_manifest_exact_image_and_exact_bundle() {
        for attack in ["manifest", "image", "bundle"] {
            let temp = tempfile::TempDir::new().unwrap();
            let fake = Fake::new(temp.path());
            let dir = temp.path().join("update");
            let Ok(Outcome::Ready(staged)) = check_with(&fake, &dir, true, None).0 else {
                panic!("stage");
            };
            assert!(revalidate_staged(&fake, &dir, &staged).is_ok());
            match attack {
                "manifest" => {
                    fs::write(dir.join("release-manifest.json"), &fake.manifest).unwrap();
                }
                "image" => {
                    fs::write(staged_image(&dir, &staged.version), b"forged image").unwrap();
                }
                "bundle" => {
                    fs::write(
                        staged_app(&dir).join("Contents/Info.plist"),
                        b"forged but fake codesign still accepts",
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    revalidate_staged(&fake, &dir, &staged),
                    Err(StagedCheck::Mismatch(_))
                ),
                "{attack}"
            );
        }
    }

    #[test]
    fn a_newer_version_is_downloaded_checked_and_staged() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let fake = Fake::new(temp.path());
        let (result, phases) = check_with(&fake, &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        assert_eq!(names(&phases), ["checking", "downloading", "verifying"]);
        let progress: Vec<u64> = phases
            .iter()
            .filter_map(|phase| match phase {
                Phase::Downloading { received, .. } => Some(*received),
                _ => None,
            })
            .collect();
        assert_eq!(progress, [0, 10, 20], "progress of the download");
        assert_eq!(staged.version, "0.3.1");
        assert_eq!(staged.commit, COMMIT);
        assert_eq!(staged.kind, StagedKind::App);
        assert_eq!(staged.team, TEAM);
        // The image of the old name in latest.json, as for apps before 0.5.0.
        assert_eq!(
            fake.downloads(),
            ["https://apassy.wyderka.cc/download/Apassy.dmg"]
        );
        // The authenticated image and manifest are retained for install rechecks.
        assert_eq!(
            files(&dir),
            ["Apassy-0.3.1.dmg", "Apassy.app", "release-manifest.json"]
        );
        assert!(staged_present(&dir, &staged));
        assert_eq!(
            fake.calls(),
            [
                "fetch",
                "running_team",
                "download",
                "attach",
                "verify",
                "assess",
                "copy",
                "verify",
                "detach"
            ]
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&dir).expect("dir").permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "the update folder is private");

        // A second check finds the same version staged and downloads nothing.
        let (result, phases) = check_with(&fake, &dir, true, Some(&staged));
        assert_eq!(result, Ok(Outcome::Ready(staged)));
        assert_eq!(names(&phases), ["checking"]);
        assert_eq!(fake.calls().iter().filter(|c| *c == "download").count(), 1);

        // Another build of the same version (a newer date, a valid image) is up to
        // date: nothing downloads.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.manifest = manifest_json(&[
            ("version", serde_json::json!("0.3.0")),
            ("size", serde_json::json!(fake.image.len())),
            ("sha256", serde_json::json!(digest_of(&fake.image))),
        ]);
        fake.app_version = "0.3.0".to_owned();
        let (result, _) = check_with(&fake, &dir, true, None);
        assert!(
            matches!(result, Ok(Outcome::UpToDate)),
            "same version, other build: {result:?}"
        );
        assert!(
            !fake.calls().contains(&"download".to_owned()),
            "same version, other build: no download"
        );
        assert!(
            files(&dir).is_empty(),
            "same version, other build: no files"
        );

        // A release without the exact build commit is never installable.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.app_commit = None;
        let (result, _) = check_with(&fake, &dir, true, None);
        assert!(result.is_err(), "app without a build commit: {result:?}");
    }

    /// A quit during a check stops it before it touches the update folder.
    #[test]
    fn a_stop_keeps_the_update_folder() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        fs::create_dir_all(staged_app(&dir)).expect("staged");
        let fake = Fake::new(temp.path());
        let build = running();
        let urls = Urls::for_base(SITE);
        let check = Check {
            sys: &fake,
            build: &build,
            dir: &dir,
            urls: &urls,
            download: true,
            staged: None,
            forget_staged: &|_, _| panic!("nothing is staged"),
            unchecked_staged: &|_| panic!("nothing is staged"),
        };
        let result = run(&check, &mut |phase| {
            !matches!(phase, Phase::Downloading { .. })
        });
        assert_eq!(result, Err("The download stopped.".to_owned()));
        assert_eq!(files(&dir), ["Apassy.app"]);
        assert!(!fake.calls().contains(&"download".to_owned()));
    }

    /// A staged app that is proven not to match is handed to `forget_staged` before
    /// the check reports a result, downloads, or stops; one that cannot be checked
    /// now is not.
    #[test]
    fn a_stale_stage_is_forgotten_before_anything_else() {
        type Change = fn(&mut Fake);
        let mismatches: [Change; 8] = [
            |f| f.app_id = "com.example.other".to_owned(),
            |f| f.app_version = "0.3.2".to_owned(),
            |f| f.app_commit = Some(OTHER_COMMIT.to_owned()),
            |f| f.app_team = Some("ZZZZZ99999".to_owned()),
            |f| {
                f.running_team_answers
                    .lock()
                    .expect("answers")
                    .push_back(Ok(Some("YYYYY88888".to_owned())));
            },
            // `codesign` refuses the staged bundle, or finds no team in it.
            |f| {
                f.verify_answers
                    .lock()
                    .expect("answers")
                    .push_back(Err(ToolError::Invalid("invalid (synthetic)".to_owned())));
            },
            |f| {
                f.signing_team_answers
                    .lock()
                    .expect("answers")
                    .push_back(Ok(None));
            },
            // `plutil` refuses a corrupt staged Info.plist.
            |f| {
                f.bundle_info_answers
                    .lock()
                    .expect("answers")
                    .push_back(Err(ToolError::Invalid(
                        "The Info.plist of the app is not valid (synthetic)".to_owned(),
                    )));
            },
        ];
        for (index, change) in mismatches.into_iter().enumerate() {
            for download in [false, true] {
                let temp = tempfile::TempDir::new().expect("temp dir");
                let dir = temp.path().join("update");
                let fake = Fake::new(temp.path());
                let (result, _) = check_with(&fake, &dir, true, None);
                let Ok(Outcome::Ready(staged)) = result else {
                    panic!("ready: {result:?}");
                };
                let mut later = Fake::new(temp.path());
                change(&mut later);
                let (result, _) = check_with(&later, &dir, download, Some(&staged));
                let calls = later.calls();
                let forgot = calls.iter().position(|c| c == "forget");
                let forgot = forgot.unwrap_or_else(|| panic!("{index}/{download}: {calls:?}"));
                assert_eq!(
                    calls.iter().filter(|c| *c == "forget").count(),
                    1,
                    "{index}/{download}"
                );
                assert!(!calls.contains(&"uncheck".to_owned()), "{index}");
                if download {
                    let downloaded = calls.iter().position(|c| c == "download");
                    assert!(
                        downloaded.is_some_and(|at| forgot < at),
                        "{index}: forgotten before the download: {calls:?}"
                    );
                    // When only the stage was broken (a one-time answer), the fresh
                    // copy passes its checks and is staged again.
                    if index >= 4 {
                        assert!(
                            matches!(&result, Ok(Outcome::Ready(fresh)) if *fresh == staged),
                            "{index}: {result:?}"
                        );
                        assert!(staged_present(&dir, &staged), "{index}");
                    }
                } else {
                    assert!(
                        matches!(result, Ok(Outcome::Available { .. })),
                        "{index}: {result:?}"
                    );
                    assert!(!calls.contains(&"download".to_owned()), "{index}");
                }
            }
        }

        // A stop at the start of the replacement download: forgotten first.
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let (result, _) = check_with(&Fake::new(temp.path()), &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        let mut later = Fake::new(temp.path());
        later.app_version = "0.3.2".to_owned();
        let build = running();
        let urls = Urls::for_base(SITE);
        let forgotten = Mutex::new(Vec::new());
        let forget = |stale: &Staged, err: &str| {
            forgotten
                .lock()
                .expect("forgotten")
                .push((stale.clone(), err.to_owned()));
        };
        let check = Check {
            sys: &later,
            build: &build,
            dir: &dir,
            urls: &urls,
            download: true,
            staged: Some(&staged),
            forget_staged: &forget,
            unchecked_staged: &|_| panic!("the stage is stale"),
        };
        let result = run(&check, &mut |phase| {
            !matches!(phase, Phase::Downloading { .. })
        });
        assert_eq!(result, Err("The download stopped.".to_owned()));
        let forgotten = forgotten.into_inner().expect("forgotten");
        assert_eq!(forgotten.len(), 1);
        assert_eq!(forgotten[0].0, staged);
        assert!(
            forgotten[0].1.contains("version 0.3.2"),
            "{}",
            forgotten[0].1
        );

        // A check that cannot run now forgets nothing, drops the checked mark, and
        // stops with an error.
        let unavailable: [Change; 5] =
            [
                |f| f.tool_error = Some("codesign timed out".to_owned()),
                |f| f.running_team_error = Some("codesign timed out".to_owned()),
                |f| {
                    f.verify_answers.lock().expect("answers").push_back(Err(
                        ToolError::Unavailable("codesign did not finish in time".to_owned()),
                    ));
                },
                |f| {
                    f.signing_team_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err("codesign did not finish in time".to_owned()));
                },
                |f| {
                    f.bundle_info_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Unavailable(
                            "plutil did not finish in time".to_owned(),
                        )));
                },
            ];
        let (result, _) = check_with(&Fake::new(temp.path()), &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        for (index, change) in unavailable.into_iter().enumerate() {
            let mut later = Fake::new(temp.path());
            change(&mut later);
            let (result, _) = check_with(&later, &dir, true, Some(&staged));
            assert!(result.is_err(), "{index}: {result:?}");
            let calls = later.calls();
            assert!(!calls.contains(&"forget".to_owned()), "{index}: {calls:?}");
            assert!(
                !calls.contains(&"download".to_owned()),
                "{index}: {calls:?}"
            );
            assert_eq!(
                calls.iter().filter(|c| *c == "uncheck").count(),
                1,
                "{index}: {calls:?}"
            );
            assert!(staged_present(&dir, &staged), "{index}: kept");
        }
        // Once the tools answer again, the kept stage passes without a download.
        let fixed = Fake::new(temp.path());
        let (result, _) = check_with(&fixed, &dir, true, Some(&staged));
        assert_eq!(result, Ok(Outcome::Ready(staged)));
        assert!(!fixed.calls().contains(&"download".to_owned()));
        assert!(!fixed.calls().contains(&"uncheck".to_owned()));
    }

    /// `revalidate_staged` maps each answer: a refusal or a missing team of the staged
    /// bundle is a mismatch, a tool that gave no answer is unavailable.
    #[test]
    fn a_broken_staged_signature_is_a_mismatch_and_a_silent_tool_is_not() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let (result, _) = check_with(&Fake::new(temp.path()), &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        assert_eq!(
            revalidate_staged(&Fake::new(temp.path()), &dir, &staged),
            Ok(TEAM.to_owned())
        );
        type Change = fn(&mut Fake);
        let cases: [(Change, bool, &str); 9] = [
            (|f| f.signature_ok = false, true, "not valid"),
            (|f| f.app_team = None, true, "no Developer ID"),
            (
                |f| {
                    f.verify_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Invalid(
                            "The signature of the new version is not valid (exit 3)".to_owned(),
                        )));
                },
                true,
                "exit 3",
            ),
            (
                |f| f.app_team = Some("ZZZZZ99999".to_owned()),
                true,
                "team ZZZZZ99999",
            ),
            (
                |f| {
                    f.verify_answers.lock().expect("answers").push_back(Err(
                        ToolError::Unavailable("codesign did not finish in time".to_owned()),
                    ));
                },
                false,
                "in time",
            ),
            (
                |f| {
                    f.signing_team_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err("codesign did not start".to_owned()));
                },
                false,
                "did not start",
            ),
            (
                |f| f.tool_error = Some("plutil did not finish in time".to_owned()),
                false,
                "plutil",
            ),
            // A corrupt Info.plist that is present: `plutil` refuses it for good.
            (
                |f| {
                    f.bundle_info_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Invalid(
                            "The Info.plist of the app is not valid or has no CFBundleIdentifier (exit 1)"
                                .to_owned(),
                        )));
                },
                true,
                "Info.plist",
            ),
            (
                |f| {
                    f.bundle_info_answers
                        .lock()
                        .expect("answers")
                        .push_back(Err(ToolError::Unavailable(
                            "plutil gave no answer (killed)".to_owned(),
                        )));
                },
                false,
                "killed",
            ),
        ];
        for (change, mismatch, expected) in cases {
            let mut fake = Fake::new(temp.path());
            change(&mut fake);
            let result = revalidate_staged(&fake, &dir, &staged);
            match result {
                Err(StagedCheck::Mismatch(text)) if mismatch => {
                    assert!(text.contains(expected), "{expected}: {text}");
                }
                Err(StagedCheck::Unavailable(text)) if !mismatch => {
                    assert!(text.contains(expected), "{expected}: {text}");
                }
                other => panic!("{expected}: {other:?}"),
            }
        }
        // A staged bundle without its Info.plist is broken for good.
        fs::remove_file(staged_app(&dir).join("Contents").join("Info.plist")).expect("plist");
        assert!(matches!(
            revalidate_staged(&Fake::new(temp.path()), &dir, &staged),
            Err(StagedCheck::Mismatch(_))
        ));
    }

    #[test]
    fn the_same_or_an_older_build_is_up_to_date() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        for version in ["0.3.0", "0.2.9", "0.3.0-rc.1"] {
            fake.manifest = manifest_json(&[
                ("version", serde_json::json!(version)),
                ("date", serde_json::json!("2026-09-30T00:00:00Z")),
            ]);
            let (result, phases) = check_with(&fake, &dir, true, None);
            assert_eq!(result, Ok(Outcome::UpToDate), "{version}");
            assert_eq!(names(&phases), ["checking"]);
        }
        assert!(!fake.calls().contains(&"download".to_owned()));
        assert!(!dir.exists(), "nothing is written for an up-to-date check");
    }

    #[test]
    fn a_sha_mismatch_deletes_the_download() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.image = b"synthetic disk imagE".to_vec();
        let (result, phases) = check_with(&fake, &dir, true, None);
        let err = result.expect_err("mismatch");
        assert!(err.contains("SHA-256"), "{err}");
        assert_eq!(names(&phases), ["checking", "downloading"]);
        assert!(files(&dir).is_empty(), "{:?}", files(&dir));
        assert!(!fake.calls().contains(&"attach".to_owned()));
    }

    #[test]
    fn a_size_mismatch_deletes_the_download() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.image = b"short".to_vec();
        let (result, _) = check_with(&fake, &dir, true, None);
        let err = result.expect_err("mismatch");
        assert!(err.contains("5 bytes") && err.contains("says 20"), "{err}");
        assert!(files(&dir).is_empty());

        // A longer download stops at the size of the manifest plus one byte.
        fake.image = b"synthetic disk image and more".to_vec();
        let (result, _) = check_with(&fake, &dir, true, None);
        let err = result.expect_err("mismatch");
        assert!(err.contains("21 bytes"), "{err}");
        assert!(files(&dir).is_empty());
    }

    /// Each failed check of the app in the image ends in an error, detaches the
    /// image, and deletes it.
    #[test]
    fn an_app_that_fails_a_check_is_refused() {
        type Change = fn(&mut Fake);
        let cases: [(Change, &str); 7] = [
            (
                |fake| fake.app_id = "com.example.other".to_owned(),
                "bundle ID",
            ),
            (
                |fake| fake.app_version = "0.3.2".to_owned(),
                "version 0.3.2",
            ),
            (
                |fake| fake.app_commit = Some(OTHER_COMMIT.to_owned()),
                "build 0123456",
            ),
            (
                |fake| fake.app_team = Some("ZZZZZ99999".to_owned()),
                "team ZZZZZ99999",
            ),
            (|fake| fake.app_team = None, "no Developer ID"),
            (|fake| fake.signature_ok = false, "signature"),
            (|fake| fake.gatekeeper_ok = false, "Gatekeeper"),
        ];
        for (change, expected) in cases {
            let temp = tempfile::TempDir::new().expect("temp dir");
            let dir = temp.path().join("update");
            let mut fake = Fake::new(temp.path());
            change(&mut fake);
            let (result, phases) = check_with(&fake, &dir, true, None);
            let err = result.expect_err(expected);
            assert!(err.contains(expected), "{expected}: {err}");
            assert_eq!(names(&phases), ["checking", "downloading", "verifying"]);
            assert!(files(&dir).is_empty(), "{expected}: {:?}", files(&dir));
            let calls = fake.calls();
            assert_eq!(
                calls.last().map(String::as_str),
                Some("detach"),
                "{expected}"
            );
            assert!(!calls.contains(&"copy".to_owned()), "{expected}");
        }
    }

    fn digest_of(bytes: &[u8]) -> String {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let path = temp.path().join("bytes");
        fs::write(&path, bytes).expect("write");
        sha256_file(&path).expect("hash")
    }

    #[test]
    fn a_copy_that_cannot_install_only_reports_the_version() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.running_team = None;
        let (result, _) = check_with(&fake, &dir, true, None);
        let Ok(Outcome::Available { manifest, blocked }) = result else {
            panic!("available: {result:?}");
        };
        assert_eq!(manifest.version, "0.3.1");
        assert_eq!(blocked.as_deref(), Some(NO_TEAM));

        fake.location = Location::NotBundle;
        let (result, _) = check_with(&fake, &dir, true, None);
        assert!(
            matches!(&result, Ok(Outcome::Available { blocked: Some(text), .. }) if text == NOT_A_BUNDLE),
            "{result:?}"
        );
        assert!(!fake.calls().contains(&"download".to_owned()));

        // Automatic install off: the check reports the version and downloads nothing.
        let fake = Fake::new(temp.path());
        let (result, _) = check_with(&fake, &dir, false, None);
        assert!(
            matches!(&result, Ok(Outcome::Available { blocked: None, .. })),
            "{result:?}"
        );
        assert!(!fake.calls().contains(&"download".to_owned()));
    }

    #[test]
    fn a_folder_that_apassy_cannot_write_keeps_the_checked_image() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.location = Location::Bundle {
            bundle: PathBuf::from("/Applications/Apassy.app"),
            writable: false,
        };
        let (result, _) = check_with(&fake, &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        assert_eq!(staged.kind, StagedKind::Image);
        // The local image has the version in its name, also when latest.json uses
        // the old name.
        assert_eq!(files(&dir), ["Apassy-0.3.1.dmg", "release-manifest.json"]);
        assert_eq!(
            fs::read(staged_image(&dir, "0.3.1")).expect("image"),
            fake.image
        );
        assert!(staged_present(&dir, &staged));
        assert!(!fake.calls().contains(&"copy".to_owned()));
        assert!(fake.calls().contains(&"assess".to_owned()), "checked first");
    }

    /// A checked image stage that still matches `latest.json` is ready again at the
    /// next check, without a download, also when the check only reports versions
    /// (automatic install off). An image whose bytes changed is downloaded again.
    #[test]
    fn a_checked_image_stage_is_reused_without_a_download() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.location = Location::Bundle {
            bundle: PathBuf::from("/Applications/Apassy.app"),
            writable: false,
        };
        let (result, _) = check_with(&fake, &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        assert_eq!(staged.kind, StagedKind::Image);
        for download in [true, false] {
            let (result, phases) = check_with(&fake, &dir, download, Some(&staged));
            assert_eq!(result, Ok(Outcome::Ready(staged.clone())), "{download}");
            assert_eq!(names(&phases), ["checking"], "{download}");
        }
        assert_eq!(fake.downloads().len(), 1, "one download");
        let calls = fake.calls();
        assert!(!calls.contains(&"forget".to_owned()), "{calls:?}");
        assert!(!calls.contains(&"uncheck".to_owned()), "{calls:?}");

        // Changed bytes: downloaded and checked again.
        fs::write(staged_image(&dir, "0.3.1"), b"synthetic disk imagX").expect("write");
        let (result, _) = check_with(&fake, &dir, true, Some(&staged));
        assert_eq!(result, Ok(Outcome::Ready(staged.clone())));
        assert_eq!(fake.downloads().len(), 2, "downloaded again");
        assert_eq!(
            fs::read(staged_image(&dir, "0.3.1")).expect("image"),
            fake.image
        );
    }

    /// A `latest.json` with the versioned name: the app downloads that file and keeps
    /// the image under the same name.
    #[test]
    fn a_versioned_image_is_downloaded_by_its_name() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.manifest = manifest_json(&[
            ("file", serde_json::json!("Apassy-0.3.1.dmg")),
            ("size", serde_json::json!(fake.image.len())),
            ("sha256", serde_json::json!(digest_of(&fake.image))),
        ]);
        fake.location = Location::Bundle {
            bundle: PathBuf::from("/Applications/Apassy.app"),
            writable: false,
        };
        let (result, _) = check_with(&fake, &dir, true, None);
        let Ok(Outcome::Ready(staged)) = result else {
            panic!("ready: {result:?}");
        };
        assert_eq!(
            fake.downloads(),
            ["https://apassy.wyderka.cc/download/Apassy-0.3.1.dmg"]
        );
        assert_eq!(staged.kind, StagedKind::Image);
        assert_eq!(files(&dir), ["Apassy-0.3.1.dmg", "release-manifest.json"]);
        assert!(staged_present(&dir, &staged));

        // A staged image under the old name of 0.4.1 is not the staged version.
        fs::rename(staged_image(&dir, "0.3.1"), dir.join("Apassy.dmg")).expect("rename");
        assert!(!staged_present(&dir, &staged));
    }

    #[test]
    fn errors_of_the_check_are_reported() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        let mut fake = Fake::new(temp.path());
        fake.fetch_error = Some("Apassy cannot reach the update server (synthetic).".to_owned());
        let (result, _) = check_with(&fake, &dir, true, None);
        assert_eq!(
            result,
            Err("Apassy cannot reach the update server (synthetic).".to_owned())
        );
        fake.fetch_error = None;
        fake.manifest = manifest_json(&[("arch", serde_json::json!("x86_64"))]);
        let (result, _) = check_with(&fake, &dir, true, None);
        assert!(result.expect_err("arch").contains("\"arch\""));
    }

    #[test]
    fn stale_files_are_cleaned_before_a_download() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let dir = temp.path().join("update");
        fs::create_dir_all(dir.join("mount-old")).expect("mount");
        fs::create_dir_all(dir.join("mount-busy").join("Apassy.app")).expect("busy");
        fs::create_dir_all(dir.join("Apassy.app.part")).expect("part");
        // The names of 0.3.0 to 0.4.1, and the versioned names.
        fs::write(dir.join("Apassy.dmg.part"), b"old").expect("part");
        fs::write(dir.join("Apassy.dmg"), b"old").expect("image");
        fs::write(dir.join("Apassy-0.3.0.dmg"), b"old").expect("image");
        fs::write(dir.join("Apassy-0.3.1.dmg.part"), b"old").expect("part");
        fs::write(dir.join("install.log"), b"result: ok\n").expect("log");
        fs::write(dir.join("install-failed.log"), b"result: failed\n").expect("log");
        clean(&dir);
        assert_eq!(
            files(&dir),
            ["install-failed.log", "install.log", "mount-busy"]
        );
    }

    #[test]
    fn sha256_of_a_file() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let path = temp.path().join("abc");
        fs::write(&path, b"abc").expect("write");
        assert_eq!(
            sha256_file(&path).expect("hash"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn only_https_origins_override_the_server() {
        assert!(valid_override("https://localhost:8443"));
        assert!(valid_override("https://updates.example.com/"));
        for bad in [
            "http://localhost:8787",
            "https://",
            "https://host/path",
            "https://host?x",
            "https://user@host",
            "file:///tmp",
        ] {
            assert!(!valid_override(bad), "{bad}");
        }
        let urls = Urls::for_base("https://apassy.wyderka.cc/");
        assert_eq!(urls.manifest, "https://apassy.wyderka.cc/latest.json");
        assert_eq!(urls.download, "https://apassy.wyderka.cc/download");
        assert_eq!(
            urls.image("Apassy.dmg"),
            "https://apassy.wyderka.cc/download/Apassy.dmg"
        );
        assert_eq!(
            urls.image("Apassy-0.5.0.dmg"),
            "https://apassy.wyderka.cc/download/Apassy-0.5.0.dmg"
        );
    }
}
