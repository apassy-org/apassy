# Release and download site

Date: 2026-10-09.

Each push to `main` that passes CI, names a released version (see [Release eligibility](#release-eligibility)), and has a version strictly newer than public `latest.json` publishes a signed and notarized `Apassy-<version>.dmg`. <https://apassy.wyderka.cc/download> redirects to it, for example `/download/Apassy-0.5.0.dmg`. The same image stays at `/download/Apassy.dmg` for apps before 0.5.0 ([Image names](#image-names)). A push that changes only `site/` or `design/` runs no CI, so it publishes no new build.
The site is a static Astro page in `site/`, served by a Cloudflare Worker on the same domain.

After “Re-run failed jobs”, automatic releases and manual `ci_run_id` dispatches still require the latest CI attempt to be successful for this repository’s push to `main` at the exact release commit. Release resolves the highest available artifact-producing attempt from GitHub’s run artifacts and attempt jobs, requires a successful `release-binaries` job and upload step, and an artifact created during that step (GitHub records the two times with different clocks in whole seconds, so 5 seconds of slack apply on each side: the artifact of 0.5.26 has a time 1 second after the end of its step), downloads by artifact ID, and verifies the manifest against that producing attempt (which can be earlier than the latest attempt). API errors, ambiguous results, and mismatched identities stop the release.

## The native Mac app is the release (from 0.5.24)

Date: 2026-12-10. ADR 0050, slice S10.

From 0.5.24, a release publishes the SwiftUI app of `mac/`, not the egui window. Nothing else in
the release path changes: the same `release.yml` jobs, secrets, signing, notarization,
attestations, SBOM, `latest.json`, and image names.

- CI job `release-binaries` (`macos-26`, Xcode 26.3, pinned XcodeGen) runs on every push to `main`
  and on a manual CI run, independent of the Mac path filter and of PR reuse. It runs
  `APASSY_MAC_UI=swiftui scripts/build-app.sh --check-commands` with an ad hoc signature, then
  `scripts/ci-release-artifact.py create` and `verify`. It then builds the app again from the
  artifact with `APASSY_PREBUILT_DIR`, the release path with an ad hoc signature, and only then
  uploads `apassy-release-COMMIT-ATTEMPT`.
  The job, step, and artifact names stay, because `scripts/ci-release-run.py` selects them.
- On a pull request, `mac-app` checks Debug, Swift tests, relinking and the
  Rust bridge. To check a Release build before merging, run CI manually on the
  candidate branch. The signing workflow accepts only the build from `main`.
- Release job `macos` runs on `macos-26` with `APASSY_MAC_UI=swiftui`. It refuses an egui artifact,
  builds `Apassy.app` from the verified files, and checks `CFBundleIdentifier` `com.wydrox.apassy`,
  `CFBundleExecutable` `apassy`, `CFBundleName` `Apassy`, `ApassyMacUI` `swiftui`, the build
  commit, and the version. Xcode names its own product `Apassy Next.app`. The release copies only
  its executable and resource bundle into `Apassy.app`, with `packaging/Info.plist`.
- `latest.json` gets `minimum_macos` from `LSMinimumSystemVersion` of the app
  (`scripts/build-dmg.sh`). For the SwiftUI app this is `26.0`. A step checks that both match.
- The job `ready` refuses a manual run with `mac_ui=egui`. egui stays only as a
  `provider-check` choice until slice S11 removes it.

Upgrade from 0.5.23 (checked against the code of tag `v0.5.23`):

- On macOS 26, the 0.5.23 updater installs the SwiftUI app. It checks the bundle ID, the version,
  `ApassyBuildCommit`, the Developer ID team, the code requirement, and `spctl`. It reads no other
  `Info.plist` key and has no list of files in the bundle.
- On macOS 15, the 0.5.23 updater refuses the manifest before the version comparison and downloads
  nothing. Settings › Updates shows "The last check failed." with "The new version of Apassy needs
  macOS 26.0 or later." in red, at each check (15 s after start, then every 6 hours). These Macs stay
  on 0.5.23. Their data does not change.
- The SwiftUI app uses the same data folder, vault list, Keychain items, sockets, native
  messaging manifest, AutoFill App Group, `~/.local/bin` links, and agent wrappers and configs as
  the egui app. It keeps "Show agents on my other devices" off when `feed_off` is set in `ui.json`.
  It does not read the other view settings of `ui.json` (sidebar, open folders, list order).
- The core of 0.5.24 upgrades a vault from schema 36 (0.5.23) to schema 37 when it opens it, in
  either UI. Going back to 0.5.23 is then not a plain reinstall.

## Coordinated six-component release policy

From 0.5.5, every release uses one new version for all six components: iOS app,
macOS app, Linux CLI (from 0.5.17 the Linux node `apassy`, with `apassy-team` as its
alias; see [Linux node packages](#linux-node-packages)), browser extension, relay, and website. Bump
every component even if its code did not change. A same-version rebuild is not a
new release: installed clients compare versions and do not receive it as an update.
The production Mac workflow checks the public `latest.json` before entering the
signing job, and again inside the serialized release job. An equal version skips
signing/publication. A lower proposed version, an unreachable manifest (including
404), malformed JSON/version, or missing exact public source commit fails closed.
Only a strictly higher SemVer precedence proceeds; build metadata alone is equal.
Prereleases sort below the corresponding stable version. Existing exact-CI,
artifact/source, and current-`main` checks still apply.

`release-versions.json` records the shared version and the six required components.
Update it together with both app/core Cargo manifests and their lockfile, iOS
`MARKETING_VERSION`, extension manifest, and the dated changelog. The website keeps
deriving `VERSION` from the first dated changelog section; its npm package has no
separate product version. The relay is the crate `crates/apassy-relay` of this
workspace (ADR 0037): update its Cargo package (the workspace `Cargo.lock` follows)
the edge Worker package in `crates/apassy-relay/deploy/worker`, and the push
gateway package in `crates/apassy-relay/deploy/push-gateway`. Both
`apassy-relay` and the Linux `apassy-team` binary inherit the crate version, and so
does the Linux node: its commands are in the relay crate, `apassy --version` prints
the relay crate's version, and `packaging/linux/build.sh` names the packages with it.
The app crate `crates/apassy-app`, which the packages install as `apassy`, must have
the same version.

Before merging a release candidate, select its branch in **Actions → CI → Run workflow**
and enable `ios_ui`. Confirm that both iPhone groups, the combined `ios-app`
check and `extension-browser` pass for the candidate commit. This is a manual
pre-release check. For review pictures or the embedded Watch app, see
[iPhone checks](xcode-cloud.md#github-actions).

Before publication, use Python 3.12 to check the exact release commit:

```sh
python3 scripts/check-release-versions.py
```

CI runs the same check on every change, the relay and the Linux node included. The
old `--relay-checkout` option now fails with a message. The
existing eligibility helper remains separate: populated `Unreleased` entries still
skip production signing and deployment without failing that helper. Neither source
consistency nor eligibility proves that any component was published.

iOS `CURRENT_PROJECT_VERSION` / `APASSY_IOS_BUILD` is an upload build number, not
the shared marketing version. Before upload, read App Store Connect and choose a
valid higher build number; a build-number increment alone does not replace the
marketing-version bump. Keep the iOS 26 deployment target and required toolchain.

The iPhone and watch app declare `ITSAppUsesNonExemptEncryption = NO` (since
2026-11-04): App Store Connect needs no documentation for standard algorithms outside
France, so a processed build needs no encryption answer and goes to the TestFlight
group directly ([export-compliance.md](../store/app-store/export-compliance.md)
section 2). If a build still stops in "Missing Compliance", it is not delivered: find
out why before you report the TestFlight group.

Read back all six destinations after delivery: the signed macOS download and
`latest.json` (including hashes/source), processed TestFlight marketing version and
build in the intended group, public extension listing/package, public Linux node
packages (both tarballs and both `.deb`s), the public Linux vault packages (both
tarballs and both `.deb`s, [Linux vault packages](#linux-vault-packages)) and the old
`apassy-team` binary with their checksums and `--version`, running relay
version/source, and live website and changelog. A submitted extension awaiting store review is pending, not published.
Do not report the release complete until all six are live at the shared version.
If a destination is blocked, report its actual version and the exact unfinished
step; retain the shared target version for the remaining deliveries.

## Linux node packages

Date: 2026-11-03. Plan: [implementation plan S2–S3](../design/implementation-plan-s2-s3.md), D8, unit L3. Guide: [the node on Linux](linux-node.md).

The `linux-cli` component of `release-versions.json` is the Linux node from 0.5.17: `crates/apassy-app` built with `--no-default-features --features node` (no window, no eframe), installed as `apassy`. `relay-image.yml` builds it on the `image-*` tag with the relay image:

| Job | Runner | What |
| --- | --- | --- |
| `linux-node (x86_64)` | `ubuntu-24.04`, in `rust:1.97.0-bullseye` | `apassy-<version>-linux-x86_64.tar.gz`, `apassy_<version>_amd64.deb`, `SHA256SUMS-node-x86_64`, `release-linux-x86_64.json`, `dpkg-deb --info` and `--contents`, the SBOM; also the old `apassy-team-linux-x86_64` with `SHA256SUMS-linux` and `release-linux.json` (artifact `apassy-team-linux-x86_64`, as before) |
| `linux-node (aarch64)` | `ubuntu-24.04-arm`, in the same bullseye image (arm64) | `apassy-<version>-linux-aarch64.tar.gz`, `apassy_<version>_arm64.deb`, and the same files for aarch64 |
| `linux-node-verify` | both runners, without a container | `packaging/linux/verify.sh --containers`: the checksums; the `.deb` installs on Ubuntu 24.04, `apassy --version` and `apassy-team --version` print the version, `systemd-analyze verify` accepts the packaged unit and the unit of `apassy up --print-unit` with an encrypted key, the `.deb` removes; `install.sh` installs the tarball from a `file://` directory; the `.deb` installs and the tarball runs in `debian:11-slim` and `debian:12-slim` |
| `linux-node-sums` | `ubuntu-24.04` | `SHA256SUMS-node` of the four packages (artifact `apassy-node-sha256sums`) |

- Both machines build in Debian 11 (glibc 2.31), and `build.sh --max-glibc 2.31` refuses a newer requirement. If the bullseye image has no arm64 variant at its pinned digest, the aarch64 job fails at its first step: then pin the arm64 digest of `rust:1.97.0-bullseye` in a `matrix.image` value, or build aarch64 on the bare `ubuntu-24.04-arm` runner with `--max-glibc 2.39` and say so in the download note (plan L3).
- `build.sh` takes the version from `crates/apassy-relay/Cargo.toml` and checks `apassy --version` against it. The `.deb` `Depends` is computed from the binary: `libc6 (>= <newest GLIBC symbol>)` and `libgcc-s1`; any other shared library stops the build. The tarball and the `.deb` are reproducible from the commit time (`SOURCE_DATE_EPOCH`).
- Package contents. The tarball `apassy-<version>-linux-<arch>/`: `apassy`, `apassy-team` (a shell shim that runs `apassy team`), `apassy-node.service` (the unit template), `LICENSE`, `NOTICE`, `README.md`, `licenses/`. The `.deb`: `/usr/bin/apassy`, `/usr/bin/apassy-team`, `/usr/lib/systemd/user/apassy-node.service`, `/usr/share/doc/apassy/{copyright,NOTICE,README.md,licenses/}`; its `postinst` only prints the next step, `apassy up`, for the user.
- The PR CI job `linux-node` (`ci.yml`) builds the node without the window, fails when `cargo tree` resolves eframe for it, runs `shellcheck` on the scripts and `install.sh`, and packages and verifies its debug build with the same scripts (without the Debian containers: that build needs Ubuntu 24.04's glibc).
- Test the workflow on a test tag before the release tag (plan L3): the owner pushes `image-test-<version>-<n>` on the release commit. The tag builds artifacts only; deployment stays a separate step.

To stage `/dl/` for the Worker deploy, download the artifacts of the run (`gh run download RUN_ID -n apassy-node-linux-x86_64 -n apassy-node-linux-aarch64 -n apassy-node-sha256sums -n apassy-vault-linux-x86_64 -n apassy-vault-linux-aarch64 -n apassy-vault-sha256sums -n apassy-team-linux-x86_64 -n apassy-team-darwin-arm64`), copy the four node packages, the four vault packages and both team CLIs into `crates/apassy-relay/deploy/worker/public/dl/`, write `dl/SHA256SUMS` with all ten lines (`SHA256SUMS-node`, `SHA256SUMS-vault`, `SHA256SUMS-linux`, `SHA256SUMS-darwin`), and `dl/release.json` with `version`, `commit`, `artifacts` (the two team CLIs, as before), `node` and `vault` (each a map from a package's file name to its `sha256` and `size`). The Worker build (`verify-assets.mjs`) and `check-public-assets.py` refuse a staging that misses one of them or has a file over 25 MiB, and `check-public-assets.py` reads every file back from the public origin. `install.sh` picks the single `apassy-<x.y.z>-linux-<arch>.tar.gz` of `SHA256SUMS` on Linux, the team CLI on macOS, and with `APASSY_COMPONENT=vault` the single `apassy-vault_<x.y.z>_<deb arch>.deb` (or, with `APASSY_VAULT_FORMAT=tar`, the vault tarball).

## Linux vault packages

Date: 2026-11-10. Decision: [ADR 0045](../adr/0045-linux-vault-passkeys.md); unit L6. Guide: [Linux vault](linux-vault.md). Evidence: [linux-acceptance-2026-11.md](../reviews/linux-acceptance-2026-11.md), "Release packages".

`apassy-vault` is the Linux desktop: the window, the owner commands, the node commands and the browser host, from `crates/apassy-app` (default features) and `apassy-browser-host`. It is delivered with the `linux-cli` component at the shared release version (`release-versions.json`; `build-vault.sh` reads it and requires the app crate and `apassy --version` to agree). `relay-image.yml` builds it on the `image-*` tag beside the node; the node jobs are unchanged:

| Job | Runner | What |
| --- | --- | --- |
| `linux-vault (x86_64)` | `ubuntu-24.04`, in `rust:1.97.0-bullseye` (the node's image and digest) | `packaging/linux/build-vault-release.sh`: `apassy-vault-<version>-linux-x86_64.tar.gz`, `apassy-vault_<version>_amd64.deb`, `SHA256SUMS-vault-x86_64`, `release-vault-linux-x86_64.json`, `dpkg-deb --info` and `--contents`, `file`, `ldd` and `readelf --version-info` of both executables, the SBOM; attested |
| `linux-vault (aarch64)` | `ubuntu-24.04-arm`, the same image (arm64) | the same files for aarch64 (`_arm64.deb`) |
| `linux-vault-verify` | both runners | `packaging/linux/verify-vault.sh --containers`: the checksums and deb fields; the `.deb` installs on Ubuntu 24.04, `apassy owner create` refuses piped input, the `.deb` removes; `install.sh` installs the tarball twice from a `file://` directory; then in minimal `debian:12-slim`, `debian:13-slim`, `ubuntu:22.04` and `ubuntu:24.04` containers `apt-get install --no-install-recommends` resolves the dependencies, `ldd -r` finds every library and symbol version, the tarball's `apassy --version` runs, and the window maps on an Xvfb display of the runner |
| `linux-vault-sums` | `ubuntu-24.04` | `SHA256SUMS-vault` of the four packages (artifact `apassy-vault-sha256sums`) |

- glibc: built against glibc 2.31; `build-vault.sh --max-glibc 2.31` refuses a newer GLIBC symbol version in either executable, and `Depends` carries `libc6 (>= <newest symbol>)`. Debian 11 and Ubuntu 20.04 have glibc 2.31 too, but are not tested; `install.sh` refuses them (override `APASSY_ALLOW_UNSUPPORTED=1`).
- `Depends`: the executables link only glibc and libgcc_s; the window loads the rest at run time. Observed with `LD_DEBUG` under Xvfb in the four minimal containers: on X11 libX11, libX11-xcb, libxcb, libXcursor, libXi, libxkbcommon and libxkbcommon-x11, and GLX through libGL (Mesa via `libgl1`); on Wayland winit and glutin load libwayland-client, -cursor, -egl, libxkbcommon and libEGL. `Suggests`: `libsecret-tools`, `polkitd | policykit-1`, `xdg-desktop-portal`. No `Recommends`.
- Size: each package must be at most 25 MiB, the largest file that Workers static assets (the relay Worker's `/dl/`) serve; `build-vault-release.sh` and `verify-assets.mjs` refuse a larger one. If a package outgrows it, move the vault packages to the downloads bucket of the site (R2) and change `install.sh` and both checks, instead of splitting files.
- The PR CI jobs `linux-vault-package` and `linux-vault-verify` (`ci.yml`) run the same script and the same checks on every pull request, from its head commit (the package records that commit, not the merge commit), and upload `apassy-vault-linux-<arch>`. They are not downloads.
- Test the workflow on an `image-test-<version>-<n>` tag before the release tag, as for the node.
- Read back after the Worker deploy (part of "verify each delivered artifact"): `check-public-assets.py --version <version> --commit <commit>` fetches all ten `/dl/` files and compares their bytes with the staging; then, on a disposable Linux machine (a devbox), the published package itself:

  ```sh
  mkdir v && cd v
  curl -fsSLO https://apassy-relay.wyderka.cc/dl/SHA256SUMS
  curl -fsSLO https://apassy-relay.wyderka.cc/dl/apassy-vault_<version>_amd64.deb
  grep ' apassy-vault_<version>_amd64.deb$' SHA256SUMS | sha256sum -c
  dpkg-deb --field apassy-vault_<version>_amd64.deb Version Depends
  docker run --rm -v "$PWD:/v:ro" debian:12-slim sh -c \
    'apt-get update -q && apt-get install -y -q --no-install-recommends /v/apassy-vault_<version>_amd64.deb && apassy --version'
  ```

  `apassy --version` must print `apassy <version>`. Repeat for `arm64` on an arm64 machine and for the tarballs (`tar -xzf`, `usr/bin/apassy --version`), and run `curl -fsSL https://apassy-relay.wyderka.cc/install.sh -o i.sh && sudo env APASSY_COMPONENT=vault APASSY_INSTALL_AS_ROOT=1 sh i.sh` in a fresh `ubuntu:22.04` container.

## 0.5.17 coordinated release

0.5.17 collects the release branch `release/0.5.17`: the Mac as the node on your
tailnet (pinned TLS front, node words, approvals through the node, Move Approvals,
Settings › Devices), the Linux node (`apassy serve`, `up`, `pair`, `status`,
`doctor`, the systemd user service, the `.tar.gz` and `.deb` packages), the push
gateway Worker, the bouncer brain on your own server, WebSocket and the Linux sandbox
in the run proxy, the encoded-echo fix of the Mac proxy (present in 0.5.16), the
codeless relay copy on the hosted relay, the D14 notice of the free relay paths, and
the groundwork of temporary credentials (`LEASES_IN_RUNS` is false) and Apassy
Connect. All six components move to 0.5.17. The vault schema goes from 27 to 34
(28, 29, 32, 34), relay team schema to 8, and the relay directory to 1005. The Linux
CLI component is the Linux node from this release: publish the four node packages
with both team CLIs ([Linux node packages](#linux-node-packages)).

- Relay: build the image with `relay-image.yml` (tag `image-release-0.5.17`; test it
  first with an `image-test-0.5.17-<n>` tag) and deploy it only after the owner
  approves the exact image and backup. Set `APASSY_RELAY_CONNECT_SYNC_BYTES` only
  after the disk check of relay `docs/OPERATIONS.md` section 20.6; the relay deploys
  before the apps. Teams made before it need `admin limits <id> --sync-bytes`.
- Push gateway: not live until the owner sets its DNS name, gateway key and APNs
  secrets, and deploys the Worker with the `LimitCounter` migration
  ([push-gateway.md](push-gateway.md)). Until then a node sends no push.
- TestFlight: the notification extensions need the App IDs
  `com.wydrox.apassy.companion.notifications` and
  `com.wydrox.apassy.companion.watchkitapp.notifications` with their profiles
  (`APASSY_IOS_NOTIFICATIONS_PROFILE`, `APASSY_IOS_WATCH_NOTIFICATIONS_PROFILE`).
  `ITSAppUsesNonExemptEncryption` stays NO.
- Attestations: before the release tag, run `release.yml` with
  `ci_run_id=provider-check` and push an `image-test-*` tag to prove the attestation steps.

State on 2026-11-04: prepared, not published. The version bump and the changelog
are on `r17/version-bump` (from `release/0.5.17`). No component is live at 0.5.17
and there is no tag `v0.5.17`.

## 0.5.16 coordinated release

0.5.16 collects the work on main since 0.5.15 (Apple Watch, passkey PRF and
large blob, full Credential Exchange import, Find duplicates, Agents and
Decisions of every Mac, the decision log) and the release branch: remote agents
through the Mac's node and the MCP authorization flow, the Bouncer section, the
fixes for the over-asking bouncer and the idle CPU, the review fixes, and the
iPhone demo with the App Store package. All six components move to 0.5.16; the
relay, the Linux CLI and the extension come from 0.5.14. The vault schema goes
to 27, relay team schema to 7, and the relay directory to 1004. Build the relay
image with `relay-image.yml` (tag `image-release-0.5.16`) and deploy it only
after the owner approves the exact image and backup.

State on 2026-11-03: prepared, not published. The version bump and the changelog
are on `r16/version-bump` (from `release/0.5.16`). No component is live at 0.5.16
and there is no tag `v0.5.16`.

## 0.5.15 coordinated release

0.5.15 fixes the Touch ID panel for vault unlock (#80): the LSUIElement keychain
helper fell back to the macOS dialog in 0.5.14. All six components move to
0.5.15; only macOS changes functionally. The vault schema stays at 23. Build the
relay image with `relay-image.yml` (tag `image-release-0.5.15`) and deploy it only
after the owner approves the exact image and backup.

State on 2026-11-03: only the macOS download (`latest.json` 0.5.15, 4fd3f9f) and the website went out at 0.5.15. TestFlight 0.5.15 (29895036) is an internal test build from 70e1bac0 with the watch app, not a release. The relay, the Linux CLI and the extension stay at 0.5.14. There is no tag `v0.5.15`. The open components go straight to 0.5.16 ([release plan](../design/release-plan-0.5.16.md)).

## 0.5.14 coordinated release

0.5.14 collects the Touch ID panel (#54), the relay as a crate of this workspace
(#66, ADR 0037) and the CI queueing changes (#68) into one release of all six
components. The vault schema stays at 23. It is the first relay built from this
repository: build the image and both team CLIs with `relay-image.yml` (tag
`image-release-0.5.14`), and deploy it only after the owner approves the exact image
and backup. The hosted image sets `APASSY_RELAY_TEAM_VAULTS=0`.

## 0.5.13 coordinated release

The owner approved a coordinated 0.5.13 release of all six components on 2026-11-02:
macOS (global Touch ID window, bouncer owner prompt, remote answer kinds, update
restart, remote-debugging bypass, agent browser fills), iOS on TestFlight (Face ID
window, new answer buttons), the browser extension on the Chrome Web Store, the relay
and the Linux CLI (version alignment, no protocol or schema change), and the website.
The vault schema stays at 23. Run the version checker with the relay release checkout
before publication, and report the release complete only when all six are live.

## 0.5.12 staged app release

The owner approved the bouncer reason headline and privacy-safe route counters for
0.5.12. Merging the release PR publishes the Mac download and in-app auto-update.
The vault schema stays at 23: Macs on 0.5.11 and the iPhone on TestFlight 0.5.10
keep syncing. No TestFlight update is needed. Relay stays at 0.5.9. The Chrome
Web Store extension update follows separately (0.5.10 is in review); this is not
yet a completed six-component release.

## 0.5.11 staged app release

The owner approved the owner window fixes and browser refusal explanations for
0.5.11. Merging the release PR publishes the Mac download and in-app auto-update.
The vault schema stays at 23: Macs on 0.5.10 and the iPhone on TestFlight 0.5.10
keep syncing. No TestFlight update is needed. Relay stays at 0.5.9. The Chrome
Web Store extension update follows separately (0.5.10 is in review); this is not
yet a completed six-component release.

## 0.5.10 staged app release

The owner approved merging the 0.5.10 release PR to publish the Mac download and
in-app auto-update. Relay needs no change and stays at 0.5.9. TestFlight and Chrome
Web Store uploads follow separately; this is not yet a completed six-component
release. A 0.5.10 Mac converts the vault to schema 23 at unlock. Older apps
(0.5.9 and earlier, Mac or iPhone) cannot read it. Keep an encrypted pre-upgrade
backup and shared-vault clients closed. Update every Mac to 0.5.10 and the iPhone
to TestFlight 0.5.10 before resuming sync.

## 0.5.9 staged app release

The owner approved merging the 0.5.9 release PR to publish the Mac download and
in-app auto-update. Relay 0.5.9 is already live. TestFlight and Chrome Web Store
uploads follow separately; this is not yet a completed six-component release.
Schema 21 adds only local encrypted Connect staging. Unlock migrates schemas
1–20; sync merge retains schema 16–21 support. Keep an encrypted backup and
shared-vault clients closed until every Mac and iPhone runs 0.5.9 before syncing.

## 0.5.8 staged app release

Owner decision for 0.5.8: prepare the app repository and extension only. Leave
relay, edge Worker and Linux CLI unchanged; no relay deploy is authorized.
This is an explicit exception to coordinated delivery, not a completed
six-component release. `release-versions.json` retains all six target components;
its checker has no per-component exception contract. App CI invokes it without
`--require-relay`; neither `ci-release-ready.py` nor `release.yml` requires a
matching relay checkout/version. No publication gate has been weakened.

Keep the release PR in draft. Merging an eligible dated 0.5.8 changelog to main
can publish the Mac automatically after CI. Install the exact candidate's
schema-20 TestFlight 0.5.8 build on the owner's iPhone before that merge.
Keep all clients of the shared vault closed, preserve an encrypted backup, then
update every Mac to 0.5.8 before resuming unlock/sync. Successful unlock migrates
the local vault to schema 20; sync can publish schema 20 without an edit. Older
iPhones and Macs cannot read it. Upload the verified CWS ZIP after the Mac update.
Refresh the provisional changelog date (2026-10-31) on the actual merge day.

The 0.5.8 extension probes native app status for each trusted action. Only a
stable version at least 0.5.8 receives `trusted_gesture`; unknown/older apps
receive the legacy request and perform their normal fresh owner check. New apps
still require both a trusted gesture and native-host provenance to reuse a
window. Old extensions remain on the fresh-check path.

## How it works

| Part | File | What it does |
| --- | --- | --- |
| Site | `site/src/pages/index.astro` | The home page, one component per section in `site/src/components`. Light or dark from the system setting. The design follows [t3.codes](https://t3.codes), as the footer says. |
| Changelog page | `site/src/pages/changelog.astro` | Renders `CHANGELOG.md` at `/changelog`. Links to `docs/...` go to GitHub. |
| Pricing page | `site/src/pages/pricing.astro`, `site/src/lib/plans.ts` | The plans of [plans](../product/plans.md). `plans.ts` is the one source of the prices on the site (EUR cents, VAT included). `CONNECT_STATUS` is `"coming"` until stage 7 of ADR 0037 ships: the page says "Coming" and has no buy button. The site workflow runs `scripts/check-site-plans.py`, which checks the prices against the table of plans.md section 3 and, once it exists, `tests/fixtures/connect-billing-v1/plans.json`. |
| Connect pages | `site/src/pages/connect/{done,cancel,join}.astro` | The return pages of a Connect checkout (text only: "Apassy on your Mac shows your plan in a moment. You can close this page."; the Mac app registers no URL scheme) and the invite page of a family or team (Settings › Connect › Join a Family or Team). No secret, no API call. `site/public/_headers` sends `Referrer-Policy: no-referrer`, `no-store`, and `noindex` for `/connect/*`. |
| Legal pages | `site/src/pages/{terms,imprint,privacy-connect}.astro`, `site/src/layouts/Legal.astro`, `site/src/lib/legal.ts` | Drafts of the terms (with the right of withdrawal, the consent to start at once, and the refunds), the imprint, and the privacy update for Connect. Each says "Draft — not yet in force", has `noindex`, and is not linked from the footer. The owner gives the facts in `legal.ts`; a missing one shows `OWNER-TEXT-NEEDED`. A page without `draft` fails the build while it shows that marker. |
| Site version | `site/src/lib/site.ts` | `VERSION` is the first dated release section of `CHANGELOG.md`, not the version of `Cargo.toml`. The site never advertises a version that is not released. |
| Installer | `scripts/install.sh`, served at `/install.sh` (`site/src/pages/install.sh.ts`, `site/public/_headers`) | Builds the newest release from source, signs it with the Apple Development identity of the person who runs it, and installs it in `/Applications`. Until `/latest.json` exists, the "Coming soon for macOS" button opens a note with its command. |
| Screenshots | `scripts/screenshots.sh [OUT_DIR]` | Takes one image of each view (`ui-*.png`) and `docs/images/app-*.png` from the real app with synthetic data (`examples/screenshots.rs`). The README and the site use the `app-*.png` images. |
| Screenshots on Linux | `scripts/screenshots-linux.sh OUT_DIR`, `scripts/ui-review/on-devbox.sh` | The same tour under Xvfb with software rendering: the frames of the Connect and Devices mockups from the demo build, and the vault scenes of `examples/screenshots/scenes.rs` against the fake Connect of the tests. `scripts/ui-review/` renders the mockup panels with a headless Chromium and writes a page with each mockup next to its screenshot. |
| Worker | `site/worker/index.ts` | Serves the files of the site. Adds `/download` (302 to the versioned image of `latest.json`), `/download/Apassy-<version>.dmg`, `/download/Apassy.dmg`, and `/latest.json` from the R2 bucket `apassy-downloads`. |
| Site workflow | `.github/workflows/site.yml` | On a change in `site/` or in a file that the site builds from or checks against (`scripts/install.sh`, `scripts/check-site-plans.py`, `docs/product/plans.md`, `tests/fixtures/connect-billing-v1/`, `Cargo.toml`, `CHANGELOG.md`, `docs/images/`): the plan check, type check, and build. On `main`, for an eligible released version: `wrangler deploy`. Makes the bucket on the first deploy. |
| Release workflow | `.github/workflows/release.yml` | After each green CI run of a push to `main`: check that the version is released, verify the CI binaries, sign, notarize, and upload. |
| Release eligibility | `scripts/ci-release-ready.py` | Decides whether `Cargo.toml` names a released version of `CHANGELOG.md`. Runs in the job `ready`, before any signing. |
| Disk image | `scripts/build-dmg.sh`, `scripts/layout-dmg.sh` | Packages `target/Apassy.app` into `target/dist/Apassy-<version>.dmg` (the version of `Cargo.toml`), saves the Finder install window, and writes `target/dist/latest.json`. |

Before the owner adds the Apple secrets, the release workflow publishes nothing and shows a warning. If only some of the Apple secrets exist, the workflow fails. Without `CLOUDFLARE_API_TOKEN`, the site workflow builds the site and skips the deploy with a warning. The site then says "Coming soon for macOS", because `/latest.json` does not exist.

### Source releases

A GitHub source release does not prove that an installer is available. For 0.3.2, the release tag is `0.3.2`. The compatibility tag `v0.3.2` points to the same commit, because existing copies of `scripts/install.sh` select tags with a `v` prefix.

Before a source release, push the release commit to `main` and check CI on that exact commit. Then create both tags and the GitHub release. A tag push does not start app CI or publish a disk image. If release credentials are absent, the release notes must state that the release contains source code only. Do not attach an Apple Development build as a public installer.

The release workflow first runs the job `ready` on `ubuntu-24.04`, then the job `macos` on `macos-26`. See [Release eligibility](#release-eligibility) for `ready`. The job `macos` does these steps:

1. It checks that the commit is still the head of `main`. CI runs finish in any order, and an older commit must not replace a newer image.
2. It verifies the successful CI run through the GitHub API. The run must be a push to `main` in this repository for the same commit. It downloads that run's SwiftUI release artifact and checks its UI, commit, build date, run ID, attempt, version, architecture, and file hashes. Only then can it import the Developer ID certificate into a temporary keychain. The signing job compiles neither Rust nor the Mac project.
3. If the bucket has `models/apassy-base-v1.safetensors`, it downloads the bouncer brain checkpoint. `scripts/build-app.sh` checks it against `tools/basemodel/manifest.json`. Without it, the app ships without the bouncer brain checkpoint, and the run shows a warning.
4. It selects Xcode 26.3 (`/Applications/Xcode_26.3.app`, macOS SDK 26.2). See [Xcode and SDK](#xcode-and-sdk).
5. If the secret `MACOS_KEYCHAIN_PROFILE` is set, it embeds the keychain profile for Touch ID unlock. See [Touch ID unlock](#touch-id-unlock).
6. It decodes the two provider profiles `MACOS_AUTOFILL_PROFILE` and `MACOS_PROVIDER_APP_PROFILE` into private files, and sets `APASSY_REQUIRE_PROVIDER=1`. See [AutoFill provider profiles](#autofill-provider-profiles).
7. `scripts/build-app.sh` checks the binary artifact again, builds the native helpers and the AutoFill provider, and signs the app with the hardened runtime and a secure timestamp. It runs all existing bundle and signature checks. With `APASSY_REQUIRE_PROVIDER=1`, the build stops if the provider is not in the app. The program and the signed `Info.plist` use the commit and build date from CI ([updates](updates.md)). A step then checks the bundle ID, executable, name, `ApassyMacUI`, build commit, and version of the app.
8. `scripts/build-dmg.sh --notarize` checks the provider in the app and in the mounted image, notarizes the app, staples it, makes the disk image `Apassy-<version>.dmg`, signs it, notarizes it, and staples it. `spctl` must accept both. The script stops when the version of the app is not the version of `Cargo.toml`, or has build metadata (`+...`), which the image name cannot carry, or when the app names another build commit than the checkout. A step checks that `minimum_macos` of `latest.json` is `LSMinimumSystemVersion` of the app.
9. It checks the head of `main` again. If the commit still matches, it writes `macos-binaries.json` from the app in the disk image and attests the image, `latest.json`, and `macos-binaries.json`, and the SBOM of the image ([Attestations and SBOMs](#attestations-and-sboms)). A failed attestation uploads nothing. Then it reads the version of the `latest.json` in the bucket, uploads the image as `Apassy-<version>.dmg` and as `Apassy.dmg`, then uploads `latest.json`. Then it deletes the versioned image of the previous `latest.json`, unless that is the image it just uploaded. A failed delete is a warning, not a failure. The run summary names the versioned URL and shows `latest.json`.

The bucket keeps only the latest build: `Apassy-<version>.dmg`, the same bytes as `Apassy.dmg`, and `latest.json`. The Worker serves only these keys. Other keys, such as `models/`, stay private. Both image keys download as `Apassy-<version>.dmg` (`Content-Disposition`). The upload sets `Cache-Control: no-cache` on each key, and the Worker passes it on, so the app and the site get a new `latest.json` at once. The redirect of `/download` has `Cache-Control: no-store`.

`latest.json`. The site reads `version` and `build`. The app checks every field before an update ([updates](updates.md)) and ignores fields it does not know. `file` stays `Apassy.dmg` ([Image names](#image-names)):

```json
{
  "version": "0.1.0",
  "build": "e710914",
  "commit": "e710914de97c988f775bf180ab1f9f43c2ee20ee",
  "date": "2026-09-28T10:58:05Z",
  "file": "Apassy.dmg",
  "size": 111033131,
  "sha256": "…",
  "notarized": true,
  "minimum_macos": "26.0",
  "arch": "arm64"
}
```

`minimum_macos` is `LSMinimumSystemVersion` of the app: `26.0` for the SwiftUI app from 0.5.24, `15.0` for the egui releases before it.

### Image names

Date: 2026-10-12.

From 0.5.0, the disk image has the version in its name: `Apassy-<version>.dmg`. Apps 0.3.0 to 0.4.1 accept only `"file": "Apassy.dmg"` in `latest.json`, and they download only `/download/Apassy.dmg`. So that they still update:

- `latest.json` keeps `"file": "Apassy.dmg"`.
- The bucket has the same image under the key `Apassy.dmg`, and the Worker serves it at `/download/Apassy.dmg`.

Apps from 0.5.0 accept `"file"` equal to `Apassy.dmg` or to `Apassy-<version>.dmg` with the exact `version` of `latest.json`, and they download `/download/<file>`. They keep the checked image as `update/Apassy-<version>.dmg` ([updates](updates.md)).

`/download` reads the version of `latest.json` and redirects to `/download/Apassy-<version>.dmg`. When `latest.json` cannot be read, or the versioned key is not in the bucket (a release before 0.5.0), it redirects to `/download/Apassy.dmg`. The Worker serves only `/download/Apassy-MAJOR.MINOR.PATCH[-PRE].dmg`. Other names get the 404 page.

Later step, not done yet. Decision ([D17](../design/implementation-plan-misc.md#d17-latestjson-keeps-apassydmg-0015-1)): keep `Apassy.dmg` until the condition holds. **Condition:** no request for `/latest.json` with a user agent `Apassy/0.3.*` or `Apassy/0.4.*` for 90 days. At each release preparation, read this from Cloudflare's request analytics (read-only, aggregate; no new logging) and note the result in the release record. If the analytics cannot show 90 days, keep it. When the condition holds, one release can change `latest.json` to `"file": "Apassy-<version>.dmg"` (in `scripts/build-dmg.sh`). After that release, the workflow can stop uploading `Apassy.dmg`, the Worker can drop `/download/Apassy.dmg` and the fallback of `/download`, and the bucket key `Apassy.dmg` can go. An app before 0.5.0 then no longer updates itself: its owner downloads the new version from the site once.

## CI duration and binary artifacts

CI can run quality checks, the advisory check and test compilation at the same time.
The [component selection rules](checks.md#configured-ci) apply to pull requests.
The account has five macOS runners, the [standard macOS concurrency limit](https://docs.github.com/en/actions/reference/limits#job-concurrency-limits-for-github-hosted-runners) for Free, Pro, and Team plans, shared by all runs and workflows.
A ready pull request can use up to five Macs at once. For Rust,
`test-build-macos` finishes before the two test groups start. Both groups
can run alongside `macos`, `mac-app` and `ios-build`. The Linux groups
can start as soon as their own build finishes. The extension's Node tests run on Linux.
Pull requests skip UI tests and screenshots.

A manual run with `ios_ui` or `ios_scenes` uses one Mac for `ios-build`,
then two Macs for the `ios-ui` groups. The final `ios-app` check runs on Linux.
CI limits each run to five concurrent Macs. Outside pull requests, when a run
would need a sixth, `extension-browser` and `macos` take turns. With iPhone UI
tests, the two macOS Rust test groups also take turns, as do `mac-app` and
`release-binaries` when both run. Other workflows can still occupy available machines.
The `mac-app` job builds the debug static library for the Swift app. The `macos`
job builds it only when the app job does not cover it.
On a draft, the only macOS jobs are `mac-app` and `ios-build` when they apply. This run records no evidence for main (below).
`extension-browser` runs on `macos-15` on pushes to `main` and manual runs. The Intel runner took twice as long, and a save offer test failed on its timing (run `51571137900`).
Only a push to `main` or a manual run builds the unsigned release binaries.
On 2026-11-02, fourteen pull request runs in one hour each queued their macOS jobs for 9 to 36 minutes, while their Linux jobs started at once.
Open a pull request as a draft while you still push to it, and mark it ready (`gh pr ready`) when it is complete. The ready event runs all PR checks selected for the change.

Since November 2026 GitHub has had [too few arm64 Macs](https://github.com/orgs/community/discussions/211885): it cancels a job that gets no runner, usually after 15 minutes, with "The job was not acquired by Runner of type hosted even after multiple attempts". From 23 to 24 December 2026, 30 of 100 macOS job attempts here ended this way, each while the account had a free place.
The workflow `ci-rerun.yml` checks the newest CI run of each open pull request or push to `main`.
It runs after CI finishes with a failure or cancellation, with a scheduled check every ten minutes
in case the event did not fire. It allows up to six attempts. Every unsuccessful job must have
the GitHub annotation that no runner took it. A test failure, a timeout or a manual cancellation
stops automatic retries. To inspect the decisions, run
`python3 scripts/ci-rerun-unassigned.py --repository apassy-org/apassy --dry-run`.

The workflow never reruns Release. GitHub may not start Release after an automatic rerun
of a `main` run turns green. When Release is missing for a release commit, start it by hand
with the `ci_run_id` of that run.

The existing `macos` and `linux` checks remain. Release waits for the complete CI workflow to succeed.

The test groups run the Rust tests of the apassy package with [cargo-nextest](https://nexte.st), version 0.9.150, which `scripts/ci-install-nextest.sh` installs after it checks the SHA-256 of the release archive.
The jobs `test-build-linux` and `test-build-macos` each build a nextest archive with
`--all-features --all-targets`. Every group checks out the same sources and downloads
its system's archive from the same workflow run. The build jobs keep these test
artifacts for two days, including for retries. Once an archive expires, rerun its
build and dependent jobs together. These test artifacts never enter Release.

Each group runs `cargo nextest run` with the CI profile and a partition
`slice:K/N`, with N = 2 on macOS and 4 on Linux. Each selected test belongs
to one slice on its system. On PRs, Linux also covers portable cases omitted
from the Mac run. Manual runs keep the full suite on both systems.
nextest runs each test in its own process, so the tests do not share process-wide state (the active rule packs, the live-wait registry, the relay rate limits, the sync workers).
A Linux group runs eight tests at a time and a macOS group six: twice the processors of the runner, because many tests wait for a timeout, a child process, or a socket.
The processors are still the limit: under nextest the tests keep all of them busy, so more groups, not more threads, make a group shorter.
A test that uses a resource outside its process (a fixed port, a fixed path, an environment-dependent location, the Keychain) runs in the `serial` test group of `.config/nextest.toml`, one at a time.
On macOS, the native helper tests (`it::native_helper::`) are in it: they build the Swift helper and notifier into fixed paths.
nextest stops a test after five minutes. In CI it runs a failed test once more and reports a test that then passes as FLAKY: on a busy runner a test can miss a deadline of a few seconds. A FLAKY test needs a fix, not the retry.
The `linux` and `macos` jobs run `cargo test --features vault --doc` separately.

The two `relay (K)` jobs share a separate Linux archive from `relay-build` for the
relay and iPhone vault core (`ios/ApassyCore`). These crates use the vault feature
without the desktop feature. The build job also runs both crates' doc tests,
the app crate tests and the relay end-to-end script.
The `linux` job runs Clippy for both crates.
The vault core has no macOS code; the `macos` job keeps the Swift and Xcode checks.

Measured on 2026-11-02 with cached dependencies. Before nextest (draft run `41513326199`, main run `41516182416`): a Linux test group took 10.9 minutes (9.2 of them serial tests with `--test-threads=1`), the `relay` job 8 minutes, the `macos` job 5.6 to 7.4 minutes, and a macOS test group 11.8 to 12.6 minutes.
With nextest (draft run `41532251208`, and manual run `41531190255` for macOS): the Linux test groups took 2.7 to 4.5 minutes (about one minute of it the build), the `relay (K)` jobs 2.8 and 4.0 minutes, the `linux` job 2.2 minutes, the `macos` job 3.1 minutes, and the macOS test groups 4.3 and 6.2 minutes.

Rust dependency caches separate the OS, architecture, compiler, Cargo configuration, lockfile, and job group.
The release build has its own cache. Only `main` can save shared caches. Pull requests only restore them.
The separate `ci-ios-cache.yml` workflow builds the Simulator and macOS slices of the
iPhone core on relevant pushes to `main` when the dependency cache is missing.
It shares a key with `ios-build` that also identifies the Xcode build, Simulator SDK
and core build script. Neither CI nor Release waits for the cache workflow.
After eviction, an SDK update or a missed runner, select **Actions → CI iPhone cache → Run workflow**
on `main` to rebuild the cache. Other branches skip the job.
On a cache miss the iPhone job builds from the locked dependencies as usual.
The advisory job caches the pinned `cargo-audit` executable and refreshes the advisory database on each run.
On a qualifying main push, test and advisory results are reused as described below.

The production artifact contains the five executables of the SwiftUI app (the Swift
executable `apassy` and the Rust tools), the files of the Swift resource bundle, and `manifest.json`.
Schema 2 records the UI and the SHA-256 and size of each file.
The verifier requires the requested UI. It accepts schema 1 for egui.
Its name is `apassy-release-COMMIT-ATTEMPT`, and GitHub retains it for seven days.
Release selects it from a specific successful CI run; it never selects the newest artifact by name alone.
Pull request artifacts cannot enter the release process.
A manual Release run requires `ci_run_id` for a successful push to `main` at the selected commit.
If that attempt has no artifact, or the artifact expired, rerun all CI jobs for the current main commit first.
The manual path does not bypass CI or build replacement binaries.

The target is less than ten minutes from a push to public availability, with cached dependencies.
CI run `37786303163` took 13 minutes 9 seconds with six macOS jobs and no saved caches from this configuration.
The library test job waited 6 minutes 51 seconds, then ran for 6 minutes 17 seconds.
The five-job configuration reduces competition for macOS slots. Its duration still requires measurement.
The first run, a dependency change, runner queues, or notarization delays can take longer.
Confirm the target with live CI and Release timings before treating it as a release time guarantee.
The artifact tools require Python 3.11 or later; CI selects Python 3.12.

## Reusing PR CI on main

Only a push to `main` may reuse a completed, successful CI run from a merged PR
whose head repository is this repository. The new `reuse-pr` job records
`github.sha` (the synthetic PR merge commit), its Git tree, PR head, run ID, and
attempt in a seven-day `ci-tested-tree-RUN-ATTEMPT` artifact, schema 2 with
`"suite": "full"`. Only a ready PR for which the component selector returns
`full=true` records it. Drafts and runs that skip component groups provide no
evidence for reuse. Recording happens in
the PR run itself; that entire run must subsequently succeed. After "Re-run failed
jobs", the evidence of an earlier attempt counts, because every attempt tests the same
commit; the newest evidence of the run is used. The lookup checks
the exact workflow ID/path, run and attempt, GitHub's artifact SHA-256 digest,
and the tested commit's tree and merge parent through the Git API. The tested
tree must equal `git rev-parse HEAD^{tree}` on the main push. PR head SHA alone
is never evidence of what was tested.

A draft PR run skips macOS jobs; it is never evidence. Missing, expired,
malformed, ambiguous, failed, fork, or API evidence runs the full suite. The lookup
reads every CI run of the PR head: it ignores cancelled runs, runs in which the only
problem was a job without a runner, and draft runs without evidence, and every other
run must have succeeded. Exactly one run with evidence must
remain; multiple associated PRs or several full runs are conservatively treated as
ambiguous. A changed main tree also runs the full suite.
Existing job names stay stable; reused jobs show as skipped, and the successful
push run remains the Release gate. The lookup job alone adds `actions: read` and `checks: read`.
Its summary links the reuse decision to the source run ID and exact tree.

The main push always runs `extension-browser` because PR evidence excludes UI tests.
It also runs `release-binaries`. Its binaries embed
`APASSY_BUILD_COMMIT` (also consumed by `src/host/update/manifest.rs`), so adopting
PR binaries would misidentify the published main commit. Release continues to
verify the exact push run, attempt, commit, artifact digest, and binary manifest;
no signing, notarization, or upload logic changes.

To force the full suite, run **CI**, not Release, with `workflow_dispatch` on main:
`gh workflow run ci.yml --ref main`. Manual CI runs never reuse PR results and do
not automatically publish (Release accepts push CI runs only). A main push with a tree that lacks matching evidence runs all checks and
produces the usual publishable push artifact.

Measured on 2026-11-01 via `gh run view --json jobs`: push CI
[41311544688](https://github.com/apassy-org/apassy/actions/runs/41311544688) spent 7m00s
in `macos`, 9m23s–10m01s in macOS test shards, 12m55s in the longest Linux shard,
and 3m11s in `release-binaries`. Its eleven reusable jobs totalled 74m28s of runner
time. With a matching tree, the critical path would be about 3m11s plus lookup
and queue overhead instead of 12m57s: roughly 9m46s saved before Release.
PR CI [41309938571](https://github.com/apassy-org/apassy/actions/runs/41309938571)
also showed queue sensitivity: its macOS jobs started up to 9m27s after creation.
These are estimates from existing jobs, not measurements of the new path; runner
queues, mutable dependencies and advisory data can change. Reuse does not refresh
RustSec advisories; dispatch a full CI run when a fresh advisory check is needed.

## Release eligibility

Every green CI run of a push to `main` starts the release workflow, and the site derives its version from the repository. So a version in `Cargo.toml` that is not ready to ship must not reach the signing job. The job `ready` runs `scripts/ci-release-ready.py` on `Cargo.toml` and `CHANGELOG.md` of the commit that passed CI, before the job `macos` starts. The job `macos` needs `ready` and runs only when it answers `production=true`.

A version is eligible only when all of these hold:

- `Cargo.toml` has a plain package version, such as `0.3.6`.
- The first section of `CHANGELOG.md` below the intro that is not `## [Unreleased]` is `## [VERSION] - YYYY-MM-DD` for exactly that version, with a real date. A newer release section, a missing date, a different version, a yanked marker, or any other `##` heading there makes the version ineligible.
- Every `## [Unreleased]` section above that release is empty. A standard empty heading is allowed. A single line of text, list item, or subsection under it is not.

Any other state, including a file that cannot be parsed, skips the production release. A skip is not an error: the job `ready` ends green, the job `macos` is skipped, and the run shows a notice with the reason. No secret is read, nothing is signed, and nothing is uploaded. This applies to a manual run with `ci_run_id` as well. To release a version, move its entries from `Unreleased` into a dated section, and set the same version in `Cargo.toml`, in one commit.

A skipped run is still a green CI on `main`. The existing checks for the exact head of `main`, the same CI run, and the artifact stay as they are.

The job `provider-check` does not depend on `ready`. It is a test build of a branch and never publishes.

The site workflow also runs the eligibility helper before deployment. An ineligible version still gets a site check and build, but no Cloudflare deployment, including a manual run on `main`. The existing public site stays unchanged. `VERSION` in `site/src/lib/site.ts` is the first dated release section of `CHANGELOG.md`. While `Cargo.toml` names a version that has no dated section, the site still shows the last released version and `/latest.json` is unchanged.

## Relay releases

Use `crates/apassy-relay/docs/OPERATIONS.md` (ADR 0037; the production deployment
files stay in the archived private `apassy-org/apassy-relay`). Build images
and CLI artifacts in GitHub CI; never build or run development/test containers
on the production VPS. Production deployment requires separate owner approval of
the exact image and backup. Historical schema-17 vault and schema-4 relay deploy
instructions do not describe the 0.5.8 rollout. Vault schema 20 is independent of
the relay protocol and database schema; 0.5.8 needs no relay migration.

## Attestations and SBOMs

Date: 2026-11-03. Decision: [ADR 0037](../adr/0037-own-relay-open-source.md) section 8 ("Proof, not
promises"); plan: [implementation-plan-misc](../design/implementation-plan-misc.md) D11 and M20.

Each release artifact gets a GitHub build provenance attestation (SLSA provenance, signed with the
workflow's Sigstore certificate) and an SPDX JSON SBOM made by syft. The SBOM is attested to the
artifact too. The composite action `.github/actions/attest` does the three steps: SBOM
(`anchore/sbom-action`, syft pinned), `actions/attest-build-provenance`, and `actions/attest` with
the SBOM. Only the jobs that attest have `id-token: write` and `attestations: write`.

| Artifact | Workflow (job) | Provenance subjects | SBOM: what syft scans, attested to | Proof files (Actions artifact) |
| --- | --- | --- | --- | --- |
| Mac disk image | `release.yml` (`macos`, after notarization, before the R2 upload) | `Apassy-<version>.dmg`, `latest.json`, `macos-binaries.json` | the app of the disk image and `Cargo.lock`, to the image | `apassy-proof-macos-<version>`: `macos-binaries.json`, `Apassy-<version>.spdx.json`, `latest.json` (90 days) |
| Mac test build | `release.yml` (`provider-check`) | the same, source ref is the branch | the same | in `apassy-provider-test-<sha>-<attempt>` (3 days) |
| Relay image | `relay-image.yml` (`image`) | `relay-image.tar.gz`, `relay-image.release.json` | the image `apassy-relay:release-<version>`, to the tarball | `relay-image.spdx.json` in `relay-image` (7 days) |
| Linux node | `relay-image.yml` (`linux-node`, x86_64 and aarch64) | `apassy-<version>-linux-<arch>.tar.gz`, `apassy_<version>_<deb arch>.deb`, `release-linux-<arch>.json` | the stripped `apassy` and the workspace `Cargo.lock`, to both packages | `apassy-node-linux-<arch>.spdx.json` in `apassy-node-linux-<arch>` (7 days) |
| Linux vault | `relay-image.yml` (`linux-vault`, x86_64 and aarch64) | `apassy-vault-<version>-linux-<arch>.tar.gz`, `apassy-vault_<version>_<deb arch>.deb`, `release-vault-linux-<arch>.json` | the stripped `apassy` and `apassy-browser-host` and the workspace `Cargo.lock`, to both packages | `apassy-vault-linux-<arch>.spdx.json` in `apassy-vault-linux-<arch>` (7 days) |
| Old Linux CLI | `relay-image.yml` (`linux-node`, x86_64) | `apassy-team-linux-x86_64`, `release-linux.json` | the binary and the workspace `Cargo.lock`, to the binary | `apassy-team-linux-x86_64.spdx.json` in `apassy-team-linux-x86_64` (7 days) |
| Darwin CLI | `relay-image.yml` (`darwin-cli`) | `apassy-team-darwin-arm64`, `release-darwin.json` | the same, to the binary | `apassy-team-darwin-arm64.spdx.json` in `apassy-team-darwin-arm64` (7 days) |
| Extension zip | `extension-package.yml` (`package`, on a change of `extension/` on `main`, or by hand) | `apassy-extension-<version>.zip` | every file of the zip with its SHA-256, to the zip | `apassy-extension-<version>`: zip, `.sha256`, `.spdx.json` (90 days) |
| iPhone build record | `ios-build-record.yml` (by hand on `main`) | `apassy-ios-<version>-<build>.json` | the commit's `Cargo.lock` and its resolved Swift packages (none today: the app has only local packages), to the record | `apassy-ios-<version>-<build>` (90 days) |

`macos-binaries.json` (`scripts/macos-binaries.py`) lists each Mach-O file of `Apassy.app` in the
disk image with two SHA-256 values: `sha256` of the file as shipped, and `sha256_unsigned` after
`codesign --remove-signature` on a copy. The extension workflow builds the zip twice, the second
time at another path with another umask and time zone, and fails when the two SHA-256 values
differ. The iPhone record is a signed claim, not a check a user can repeat: the App Store re-signs
and encrypts the app. `scripts/ios-testflight.sh` writes it to `target/ios/build-record.json`
(version, build, commit, Xcode, SDK, the `.ipa` SHA-256 when the export kept one, and the Mach-O
digests of the archive). `ios-build-record.yml` accepts only the record of an uploaded build, at
most 64 KiB, whose commit is on `main` and whose version is `MARKETING_VERSION` of that commit.

A failed attestation or SBOM step stops the job. In `release.yml` that means nothing is uploaded
to R2.

### Owner steps at each release

1. Upload the extension zip of the `extension-package.yml` run of the release commit to the
   Chrome Web Store, not a local build: `gh run download RUN_ID -n apassy-extension-<version>`.
   The local and CI zips of one commit are the same bytes, so a local build gives the same SHA-256.
2. After the TestFlight upload, when the commit is on `main`, publish the iPhone record:

   ```sh
   gh workflow run ios-build-record.yml --ref main -f record="$(cat target/ios/build-record.json)"
   ```

3. Download the proof files (`gh run download RUN_ID -n NAME` for each Actions artifact of the
   table; the relay and CLI artifacts expire after 7 days) and attach them, the extension zip
   included, to the GitHub release `v<version>`:

   ```sh
   gh release upload v<version> macos-binaries.json Apassy-<version>.spdx.json \
     apassy-extension-<version>.zip apassy-extension-<version>.spdx.json \
     relay-image.spdx.json relay-image.release.json \
     apassy-<version>-linux-x86_64.tar.gz apassy-<version>-linux-aarch64.tar.gz \
     apassy_<version>_amd64.deb apassy_<version>_arm64.deb SHA256SUMS-node \
     release-linux-x86_64.json release-linux-aarch64.json \
     apassy-node-linux-x86_64.spdx.json apassy-node-linux-aarch64.spdx.json \
     apassy-vault-<version>-linux-x86_64.tar.gz apassy-vault-<version>-linux-aarch64.tar.gz \
     apassy-vault_<version>_amd64.deb apassy-vault_<version>_arm64.deb SHA256SUMS-vault \
     release-vault-linux-x86_64.json release-vault-linux-aarch64.json \
     apassy-vault-linux-x86_64.spdx.json apassy-vault-linux-aarch64.spdx.json \
     apassy-team-linux-x86_64.spdx.json apassy-team-darwin-arm64.spdx.json \
     apassy-ios-<version>-<build>.json apassy-ios-<version>-<build>.spdx.json
   ```

### How a user verifies an artifact

Use the GitHub CLI (`gh attestation verify`; `gh` must be logged in to any GitHub account).
Always give the signer workflow and the
source ref or commit. `--repo` alone also accepts a test build of a branch (`provider-check`),
which is attested too.

The repository moved from `wydrox/apassy` to `apassy-org/apassy` on 2026-11-27. Builds up to
0.5.20 were attested before the move, and their attestations stay with the account `wydrox`:
`--repo apassy-org/apassy` does not find them. For such a build, replace `--repo apassy-org/apassy`
with `--owner wydrox`, and `apassy-org/apassy` in `--signer-workflow` with `wydrox/apassy`. For
example, `gh attestation verify latest.json --owner wydrox --signer-workflow
wydrox/apassy/.github/workflows/release.yml --source-ref refs/heads/main` verifies the
`latest.json` of 0.5.20.

```sh
# The Mac disk image, downloaded from https://apassy.wyderka.cc/download
gh attestation verify Apassy-0.5.16.dmg --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners

# latest.json and macos-binaries.json: the same command with that file.

# Its SBOM: the same command with the SPDX predicate type. --format json prints the SBOM.
gh attestation verify Apassy-0.5.16.dmg --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/release.yml \
  --source-ref refs/heads/main --predicate-type https://spdx.dev/Document/v2.3

# The extension zip of the GitHub release
gh attestation verify apassy-extension-0.5.16.zip --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/extension-package.yml \
  --source-ref refs/heads/main

# The Linux node packages, the Linux CLI, and the relay image tarball: the commit is in
# release-linux-<arch>.json, release-linux.json, and relay-image.release.json. The
# source ref is the image-* tag.
gh attestation verify apassy_0.5.17_amd64.deb --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/relay-image.yml \
  --source-digest COMMIT
gh attestation verify apassy-vault_0.5.20_amd64.deb --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/relay-image.yml \
  --source-digest COMMIT
gh attestation verify apassy-team-linux-x86_64 --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/relay-image.yml \
  --source-digest COMMIT
gh attestation verify relay-image.tar.gz --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/relay-image.yml \
  --source-digest COMMIT

# The iPhone build record; then compare its commit and version with the release
gh attestation verify apassy-ios-0.5.16-BUILD.json --repo apassy-org/apassy \
  --signer-workflow apassy-org/apassy/.github/workflows/ios-build-record.yml \
  --source-ref refs/heads/main
```

To check that the notarized app contains the attested binaries: mount the disk image, and for
each entry of the verified `macos-binaries.json`, check that `shasum -a 256` of
`Apassy.app/<path>` in the mounted volume is `sha256`; a copy of the file after
`codesign --remove-signature` must have `sha256_unsigned`. `scripts/verify-release.py` (plan M22)
will run these checks, and the extension and record checks, in one command.

## One-time setup

### 1. Apple

1. A Developer ID Application certificate. Only the Account Holder of the team can make it: developer.apple.com > Certificates > "+" > "Developer ID Application". Install it, then export it with its private key from Keychain Access as a `.p12` file with a password.
2. An App Store Connect API key for the notary service: App Store Connect > Users and Access > Integrations > Team Keys > "+", role "Developer". Download `AuthKey_<KEY_ID>.p8` (only once), and note the key ID and the issuer ID.

### 2. Cloudflare

1. The zone `wyderka.cc` must be in the Cloudflare account. `apassy.wyderka.cc` must have no DNS record: the deploy adds the custom domain and its record.
2. Make an API token from the template "Edit Cloudflare Workers". Limit it to the account and the zone `wyderka.cc`. It needs Account > Workers Scripts > Edit, Account > Workers R2 Storage > Edit, and Zone > Workers Routes > Edit. If the deploy cannot add the custom domain, add Zone > DNS > Edit.
3. Note the account ID: `npx wrangler whoami`, or the dashboard > Workers & Pages, right column.

### 3. GitHub secrets

Run these from the repository root. `gh` asks for a value when there is no input file.

```
base64 -i DeveloperID.p12 | gh secret set MACOS_CERTIFICATE_P12
gh secret set MACOS_CERTIFICATE_PASSWORD
gh secret set APPLE_API_KEY_P8 < AuthKey_<KEY_ID>.p8
gh secret set APPLE_API_KEY_ID
gh secret set APPLE_API_ISSUER_ID
gh secret set CLOUDFLARE_API_TOKEN
gh secret set CLOUDFLARE_ACCOUNT_ID
base64 -i Apassy_AutoFill_Developer_ID.provisionprofile | gh secret set MACOS_AUTOFILL_PROFILE
base64 -i Apassy_App_Developer_ID.provisionprofile | gh secret set MACOS_PROVIDER_APP_PROFILE
```

The release workflow stops with a list of the missing secrets. `MACOS_AUTOFILL_PROFILE` and `MACOS_PROVIDER_APP_PROFILE` are required: see [AutoFill provider profiles](#autofill-provider-profiles). `MACOS_KEYCHAIN_PROFILE` is optional: see [Touch ID unlock](#touch-id-unlock).

### 4. First run

1. Actions > Site > "Run workflow" on `main`. This makes the bucket and deploys the site.
2. Optional: upload the bouncer brain checkpoint once. Use the checkpoint with the SHA-256 in `tools/basemodel/manifest.json`:

   ```
   cd site && npx wrangler login
   npx wrangler r2 object put apassy-downloads/models/apassy-base-v1.safetensors --remote \
     --file "$HOME/Library/Application Support/Apassy/laya/models/apassy-base-v1.safetensors"
   ```

3. Actions > Release > "Run workflow" on `main`, or push to `main`.

## Touch ID unlock

Touch ID has two uses (goal items A2 to A4). Confirming an owner action needs no setup. Unlocking the vault needs a Keychain item with biometric access control, and the keychain helper (`Contents/Helpers/ApassyKeychain.app`) can only write it with the entitlement `keychain-access-groups`. macOS starts a program with that entitlement only when its bundle has a matching provisioning profile (see [native app](native-app.md)). Without the profile, the helper answers `keychain_unavailable`, and the app offers only the passphrase.

The code is ready. Touch ID unlock is paused by the owner (ADR 0010, fourth round). To turn it on for the published app:

1. In the team of the Developer ID certificate: developer.apple.com > Identifiers > "+" > App IDs > macOS, bundle ID `com.wydrox.apassy.keychain` (explicit), no capabilities. The keychain group `<TEAM_ID>.com.wydrox.apassy` must be in the keychain groups of the profile, usually as `<TEAM_ID>.*`. The build checks it.
2. Profiles > "+" > Distribution > "Developer ID". Select the App ID and the Developer ID Application certificate. Download the `.provisionprofile` file.
3. Add it as a secret:

   ```
   base64 -i Apassy_Keychain_Developer_ID.provisionprofile | gh secret set MACOS_KEYCHAIN_PROFILE
   ```

4. Run the release workflow. `scripts/build-app.sh` checks the profile (team, App ID, expiry, keychain group, certificate), embeds it, and signs the helper with `packaging/ApassyKeychain.entitlements`. With the secret set, a profile that does not fit stops the build (`APASSY_REQUIRE_KEYCHAIN=1`). The build log ends with `Keychain: enabled (team <TEAM_ID>, group <TEAM_ID>.com.wydrox.apassy)`.
5. In the app: Settings > Security > type the passphrase > "Turn on Touch ID unlock", and touch the sensor.

A Developer ID profile is valid on every Mac. For a local build on this Mac only, `scripts/build-app.sh --provision` gets a development profile through Xcode ([native app](native-app.md), owner steps).

## AutoFill provider profiles

The AutoFill extension offers Apassy for passkeys, passwords, and one-time codes ([Mac passkeys](mac-passkeys.md)). Its entitlement is restricted. macOS stops a program that has the entitlement without a matching profile. So the release needs two Developer ID profiles. Both secrets are required. The release workflow never publishes an app without the provider.

| Secret | App ID | Capability |
| --- | --- | --- |
| `MACOS_AUTOFILL_PROFILE` | `com.wydrox.apassy.autofill` | AutoFill Credential Provider |
| `MACOS_PROVIDER_APP_PROFILE` | `com.wydrox.apassy` | AutoFill Credential Provider |

1. In the team of the Developer ID certificate (`7S3F9767BM`): developer.apple.com > Identifiers. Add the App ID `com.wydrox.apassy.autofill` (explicit). Add the capability "AutoFill Credential Provider" to it. Add the same capability to the App ID `com.wydrox.apassy`.
2. Profiles > "+" > Distribution > "Developer ID". Make one profile for each App ID. Select the Developer ID Application certificate that signs the release. Download both `.provisionprofile` files.
3. Add each file as a secret with `base64 -i FILE | gh secret set NAME`, as in [GitHub secrets](#3-github-secrets).
4. Run the release workflow. The workflow decodes each secret into a private file in `RUNNER_TEMP`, checks that the file is a signed profile, and removes it at the end. It does not print the bytes.

What checks the profiles:

- `scripts/build-credential-provider.sh` checks team, App ID, expiry, AutoFill capability, and certificate. `scripts/build-app.sh` calls it.
- With `APASSY_REQUIRE_PROVIDER=1`, `scripts/build-app.sh` stops unless the app has `PlugIns/ApassyAutoFill.appex`, `MacOS/apassy-credential-bridge`, and the profile of the main app. Without a valid profile and without the flag, the build leaves the provider out and shows a warning. This is for a local build only.
- `scripts/build-dmg.sh` checks the provider again in `target/Apassy.app` and in the mounted copy. It checks the layout, the signatures, the AutoFill entitlement of the main app and of the extension, the declared capabilities, and the embedded profiles (team, AutoFill entitlement, expiry). With the flag, a missing part is an error. Without the flag, an app with no provider part is packaged as a development image, and an app with only a part of the provider is an error.

A profile expires. Make a new profile before the expiry date and replace the secret. After expiry, the release fails.

## Xcode and SDK

The SwiftUI app needs macOS 26 (`LSMinimumSystemVersion` 26.0). The provider uses macOS 26 APIs (`ASOneTimeCode…`) behind availability checks; its deployment target stays macOS 15, but the code needs the macOS 26 SDK to compile. The release job `macos`, the CI jobs `release-binaries` and `mac-app`, and a SwiftUI `provider-check` run on `macos-26` ([image list](https://github.com/actions/runner-images/blob/main/images/macos/macos-26-Readme.md)). An egui `provider-check` runs on `macos-15`.

Each of these jobs selects `/Applications/Xcode_26.3.app` with `DEVELOPER_DIR`, and checks that the SDK is 26 or later. If the runner image no longer has this Xcode, the job fails early with the list of installed Xcode versions. Change `XCODE_APP` in the step "Select Xcode 26" then, in `ci.yml` and `release.yml` together: the CI artifact and the release must use the same Xcode.

## Test build of a branch

To test the signed provider without a release, start the job `provider-check` of the release workflow by hand:

```sh
gh workflow run release.yml --ref BRANCH -f ci_run_id=provider-check
gh workflow run release.yml --ref BRANCH -f ci_run_id=provider-check -f mac_ui=egui
```

The job uses `swiftui` on macOS 26 by default, the UI of a release. An `egui` test build uses
macOS 15. A manual run that selects `mac_ui=egui` requires `ci_run_id=provider-check` on a branch
other than `main`; the job `ready` refuses it for a release.

The value `provider-check` of `ci_run_id` is a switch. It only works for a branch of this repository that is not `main`. The job builds the exact commit of the branch (Rust included), signs it with a private, temporary keychain, embeds the profiles, notarizes the app and the image, attests the image like a release (with the branch as the source ref), and keeps `Apassy-<version>.dmg`, `test-build.json` (image name, commit, SHA-256, SDK, run), `latest.json`, `macos-binaries.json`, and the SBOM as a GitHub Actions artifact for 3 days. It does not use R2, the site, or the CI artifact, and the job `macos` does not run. The artifact is test output. It is not a release, and it does not prove that macOS lists Apassy as a provider. That needs a manual check on a Mac.

## App icon

`packaging/AppIcon.svg` is the dark app icon of the brand on the macOS icon grid. `scripts/make-icon.sh` renders `packaging/AppIcon.icns` from it with the tools of macOS. `scripts/build-app.sh` copies the icon into the app, the notifier (the icon of each notification), and the keychain helper (the icon of its Touch ID prompt). Run the script after a change to the SVG, and commit both files.

## Local builds

A disk image with the development certificate. Gatekeeper on another Mac blocks it:

```
scripts/build-app.sh
scripts/build-dmg.sh
```

The disk image contains a 720 × 480 install window with the Apassy background.
Finder shows the app and the Applications link as 96-pixel icons.
The native labels stay below the icons.
`swift scripts/render-dmg-background.swift` creates the PNG and the TIFF with two image sizes for Retina displays.
The build copies `packaging/dmg-background.tiff` into the hidden `.background` folder.
It saves the layout in a writable image, then compresses the image before it signs it.
The app signature, notarization steps, and download manifest use the same release checks.

The build needs Finder and a macOS desktop session.
If macOS asks for Automation access, permit the terminal or runner to control Finder.
A CI runner without a desktop session cannot save the layout.
The build stops with an error and gives instructions.
It does not publish an image without the layout.
Use `scripts/layout-dmg.sh --check` to check Finder access before a build.
After a change to the background, open a new image and check both icon positions and the native labels.

A notarized image, with a Developer ID certificate in the login keychain. Save the notary credentials once with `xcrun notarytool store-credentials apassy`:

```
APASSY_SIGN_IDENTITY="Developer ID Application" scripts/build-app.sh
APASSY_NOTARY_PROFILE=apassy scripts/build-dmg.sh --notarize
```

The site:

```
cd site
npm ci
npm run dev       # the page only, http://localhost:4321
npm run preview   # the page and the Worker, with a local bucket, http://localhost:8787
```

For `npm run preview`, put test files in the local bucket with `npx wrangler r2 object put apassy-downloads/Apassy-<version>.dmg --file <file> --local`, the same for `Apassy.dmg`, and for a `latest.json` with that version.

## Limits

- Without `MACOS_AUTOFILL_PROFILE` and `MACOS_PROVIDER_APP_PROFILE`, the release workflow fails. A local build without the profiles has no AutoFill extension. See [AutoFill provider profiles](#autofill-provider-profiles).
- The workflow checks files, signatures, and notarization. It cannot show that macOS registers the extension. A release needs a manual check on a Mac: System Settings > General > AutoFill & Passwords must list Apassy.
- Without `MACOS_KEYCHAIN_PROFILE`, the published app cannot unlock with Touch ID. See [Touch ID unlock](#touch-id-unlock).
- The app runs on Apple silicon only: from 0.5.24 with macOS 26 or later, before with macOS 15 or later. The Linux button of the site opens a note with the team CLI `apassy-team` for Linux (x86-64), which the relay serves at `/dl/` with `SHA256SUMS` (relay OPERATIONS section 18); the note says that the app needs macOS, because the isolation of agents uses macOS Seatbelt. From 0.5.17 `/dl/` also serves the Linux node packages for x86_64 and aarch64 ([Linux node packages](#linux-node-packages)); the note of the site is the website's to change.
- From 0.3.0, the app reads `latest.json`, downloads a newer build, and installs it at "Restart now" or at the next quit ([updates](updates.md), [ADR 0015](../adr/0015-automatic-updates.md)). An app before 0.3.0 does not update itself: install 0.3.0 from the site once. A copy without a Developer ID signature (an ad hoc build, or a build from source signed with Apple Development), or one outside an app bundle, only shows the new version and the download page. A build from source updates when its owner runs `scripts/install.sh` again.
- The updater trusts the Developer ID team and Apple notarization, not the site. Each green CI run on `main` that names a released version strictly newer than public `latest.json` can publish a new image on the site. Installed apps install only a higher version: bump all six components and the files named in the coordinated release policy above to release. Each installed app with automatic install on then gets it within about 6 hours.
