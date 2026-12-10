# Automatic updates

Date: 2026-09-28.
Scope: the macOS app from <https://apassy.wyderka.cc>. Decision: [ADR 0015](../adr/0015-automatic-updates.md). Release pipeline: [release](release.md).

## 1. What the app does

- About 15 seconds after the start, and then every 6 hours while it runs, the app reads <https://apassy.wyderka.cc/latest.json>.
- When `latest.json` names a newer build, the app downloads the image that `latest.json` names (`/download/<file>`), checks it, and keeps the new app in `~/Library/Application Support/Apassy/update/Apassy.app`.
- The main window then shows "Apassy X is ready." with "Restart now". Settings > Updates shows the same.
- "Restart now" locks the vault, ends each run that waits for you (as a quit does), installs the new version, and opens it.
- Without "Restart now", the new version installs when you quit Apassy. It opens at your next start.
- The next start shows the result of the install in a message and in Settings > Updates.

The app never installs an older version, or another build of the same version. The install job and the installer each refuse it (section 5).

## 2. Settings > Updates

| Control | Default | What it does |
| --- | --- | --- |
| Version | | The version, the build (the first 7 digits of the commit), and the build date. A local build says "development build". |
| Check for updates automatically | on | The check at the start and every 6 hours. Off: only "Check now" checks. |
| Download and install automatically | on | A check downloads a new version, and a quit installs it. Off: a check only reports the version; "Download now" downloads it, and only "Restart now" installs it. |
| Check now | | One check at once. |
| Last check | | The time and the result of the last check. |
| Last install | | The result of the last install. |
| What's new in Apassy | | Opens <https://apassy.wyderka.cc/changelog>. |

The settings and the last results are in `~/Library/Application Support/Apassy/update.json`, mode `0600`. The file has no secret.

On Linux, Settings says that updates are available only for the macOS app. The app does not check.

## 3. Which build is newer

- A higher version is newer. The app compares versions as Semantic Versioning does: `0.3.0-rc.1` < `0.3.0` < `0.3.1`.
- Another build of the same version is not newer. Each green CI run on `main` publishes a new image on the site, but an installed app updates only when the version number in `Cargo.toml` goes up. So a merge without a version change reaches no installed app.
- A lower version is never newer.

## 4. The checks

`latest.json`:

- HTTPS only, at most 16 KiB, with `/usr/bin/curl` and the macOS trust store.
- `version` has the form `1.2.3` or `1.2.3-rc.1`. `commit` has 40 lowercase hex digits, and `build` is its start. `date` is `YYYY-MM-DDTHH:MM:SSZ`.
- `file` is `Apassy.dmg`, or `Apassy-<version>.dmg` with exactly the `version` of `latest.json`. Any other name, version, or path is refused. The app downloads `/download/<file>`. Apps 0.3.0 to 0.4.1 accept only `Apassy.dmg`, so the release keeps that name in `latest.json` for now ([release](release.md#image-names)). `size` is more than 0 and at most 1 GiB. `sha256` has 64 lowercase hex digits.
- `notarized` is `true`. `arch` is `arm64`. `minimum_macos` is not later than the macOS of this Mac.
- The app ignores unknown fields, so a release can add one.

The disk image:

1. The size and the SHA-256 match `latest.json`. Otherwise the app deletes the file.
2. `hdiutil attach -nobrowse -readonly -noautoopen` at a private folder in `update/`.
3. `Apassy.app` in the image has the bundle ID `com.wydrox.apassy` and the version of `latest.json`.
4. The build in its signed `Info.plist` (`ApassyBuildCommit`) is the commit of `latest.json`.
5. It has a Developer ID signature of the same team as the running app, and `codesign --verify --deep --strict` passes against `identifier "com.wydrox.apassy" and anchor apple generic` with the Developer ID certificate fields and that team.
6. Gatekeeper accepts it: `spctl --assess --type exec`. This needs notarization.
7. `ditto` copies it to `update/Apassy.app`, and the signature check runs on the copy. Then the app detaches and deletes the image.

When the running app has no Developer ID signature (an ad hoc build, or a build from source that `scripts/build-app.sh` or `scripts/install.sh` signed with an "Apple Development" certificate), or does not run from an app bundle, the app does not download. A build from source updates when you run the installer again: a release of another team could never pass step 5 for it, and one download every 6 hours for nothing is a waste. Settings shows the version and "Open the download page".

## 5. The install

The team comes from the running app's own signature: `codesign -d` on the running bundle. It is not a constant in the code, and `latest.json` and `update.json` never choose it. The background thread reads it after the start, and again at each check until it has a team. When that read failed, or found no team, the next install try reads it again, once per try.

Each path that installs runs the same full check of the staged copy right before it starts the installer: the install at quit, "Restart now", and the click on the notification (`pipeline::revalidate_staged_for_team`, hardening of 2026-12-01). `update/Apassy.app` must be a real folder with bundle ID `com.wydrox.apassy`. Its `Info.plist` must have the staged version, which must be higher than the running version, and the staged build commit (`ApassyBuildCommit`) when it has one. It must have a Developer ID signature of the running app's team and pass `codesign --verify`. The `staged.team` in `update.json` must be that team too. The check runs `plutil` and `codesign` on the window's thread, usually for a few seconds, and the window closes next.

- A proven mismatch forgets the stage, shows "The new version was not installed: …", and the next check downloads again. At quit, the reason also goes to `update/install.log`.
- A tool that gives no answer, or a team that cannot be read now, refuses for now and keeps the stage. Try again, or let the next check pass it.
- The install at quit also waits for a passed check of the stage in this run of the app. A quit before the check at the start ends installs nothing, writes no failure, and logs why. A later quit installs it.
- When `update.json` cannot be saved, the app logs the error and drops the stage in memory. The next start checks the saved copy again in full.

A stage restored from `update.json` is kept at the start only when its version is higher than the running one, its team is a valid team ID, and its files are present. The background thread then checks it in full.

The installer gets the team and the version from this check. Before it starts the script, the app refuses a job whose version is not higher than the running version. The script then requires that the version in the staged `Info.plist` is that version. It does not compare versions itself.

The installer is a constant `/bin/sh` script (`src/desktop/update/install.rs`). The app passes the paths as arguments. The script:

1. waits until the app has quit (at most 2 minutes),
2. checks `update/Apassy.app` again with `codesign --verify --deep --strict` and the same requirement, and that its `Info.plist` has the checked version,
3. moves the installed bundle aside, moves the new one into place (`ditto` when it is on another volume), checks it again, and removes the old one. A failure puts the old bundle back.
4. writes the result to `update/install.log`,
5. opens the new app after "Restart now". An install at quit does not open it.

The next start reads the log. After a failure, the log stays as `update/install-failed.log`, and the next check downloads the version again.

When Apassy cannot replace itself (the folder is not writable, the bundle belongs to another user, or macOS runs the app from a translocated or read-only place), the app keeps the checked disk image in `update/Apassy-<version>.dmg`, whatever name `latest.json` gives. The banner says "Apassy X is downloaded", names the image, and has "Open the disk image". Quit Apassy and drag the new app to Applications. The next checks keep the image without a download while its size and SHA-256 match `latest.json`, also with automatic install off.

## 6. Files

In `~/Library/Application Support/Apassy/` (the agent profile denies the whole folder, [isolation](isolation.md)):

| File | What it is |
| --- | --- |
| `update.json` | The settings and the last results. |
| `update/Apassy-<version>.dmg.part` | A download in progress. |
| `update/mount-*` | The mount point of the image during the check. |
| `update/Apassy.app` | The checked new version. |
| `update/Apassy-<version>.dmg` | The checked image, when Apassy cannot replace itself. |
| `update/install.log` | The log of the last install, until the next start reads it. |
| `update/install-failed.log` | The log of the last failed install. |

Before a download, and when no version is staged, the app removes every image and partial download in `update/`: the versioned names, and `Apassy.dmg` and `Apassy.dmg.part` of 0.3.0 to 0.4.1.

## 7. Development

The assembler sets the same build commit and date in the executable and in the
signed plist for both Mac UI variants. The disk image takes its minimum macOS
version from that plist. For the SwiftUI test variant, the minimum is 26.0.

A debug build takes another HTTPS server from `APASSY_UPDATE_BASE`, for example `https://localhost:8443`. It reads `<base>/latest.json` and `<base>/download/<file>` (`Apassy.dmg` or `Apassy-<version>.dmg`). A release build does not have this code. Every check of the image still applies.

Tests (no network; a fake system and test doubles of the tools):

```
cargo test --locked --features desktop,vault --lib update
```

Two manual tests run the real tools on macOS with a throwaway image of a notarized app of another developer. The Apassy requirement refuses it:

```
APASSY_UPDATE_PROBE_APP=/Applications/<an app>.app \
  cargo test --locked --features desktop,vault --lib real_ -- --ignored
```

| File (`src/desktop/`) | What its tests show |
| --- | --- |
| `update/version.rs` | Version order with pre-releases, and invalid versions. |
| `update/manifest.rs` | Each field of `latest.json` that is not valid refuses it. The newer-build rule. |
| `update/pipeline.rs` | Check, download, and staging. A SHA-256 or size mismatch, and each failed check of the app, delete the image. Only a higher version downloads. A copy without a team only reports the version. A folder that Apassy cannot write keeps the image. |
| `update/store.rs` | `update.json` defaults, atomic write, mode `0600`. |
| `update/install.rs` | The installer body with test doubles: it waits for the process, replaces the bundle, refuses a bad staged app, a staged app of another version, a version that is not higher, or bad arguments, and treats paths as data. |
| `update/mod.rs` | The state: idle, checking, downloading, verifying, then ready or error. The install result at the next start. Each path that installs checks the stage again. |
| `ui/updates.rs` | Settings > Updates in each phase, and the banner. |

## 8. Limits

- An app before 0.3.0 has no updater. Install 0.3.0 from the site once.
- The tests do not install a real signed release. A release build checks the whole path.
- The app does not verify the signature of the disk image itself. The SHA-256 of `latest.json`, the Developer ID team, and notarization of the app decide.
- A quit during the check of an image can leave the image attached until the next restart of the Mac.
- The banner shows only when the vault is unlocked. A quit installs the version also when the vault is locked.
