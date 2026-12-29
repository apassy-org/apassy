# Xcode Cloud

Two products use Xcode Cloud: the iPhone app's Simulator tests (below) and the macOS
quality pilot (after it). GitHub CI checks the iPhone app too, without the watch app.

## Coverage

| What | GitHub CI, iPhone checks | Xcode Cloud, `Apassy iOS tests` |
| --- | --- | --- |
| Starts on | Relevant pull requests including drafts, CI pushes to `main` and manual CI runs | Manual branch builds only |
| Tools | Xcode 26.6, iOS 26 Simulator SDK | Xcode 27, one iPhone 17 Simulator with the latest iOS |
| iPhone app, AutoFill and notification extensions | Compiled from a temporary project | Compiled from the committed project |
| UI tests | Manual runs only, on two separate Macs | Manual runs only |
| Vault core | Simulator and macOS slices, dev profile | Simulator and watch Simulator slices, release profile |
| App models, multi-vault preview and real multi-vault and sharing bridge tests | Yes, on macOS | No |
| Apple Watch app and its extension | **No** | Compiled only |

## GitHub Actions

`scripts/ci-ios-app.sh` generates `ApassyCompanionCI` from the XcodeGen spec. It omits
the two watch targets because the runner lacks the watchOS 27 SDK. By default,
`ios-build` prepares the vault core, runs the model and bridge tests,
and compiles the app and its extensions for a generic arm64 Simulator destination.
It does not boot a Simulator, compile UI tests or upload a test build.

The PR bridge checks select `PreviewMultiVaultTests`, `CoreMultiVaultTests` and
`CoreSharingTests`. They do not use the `questions_macs` fixture, so the PR
build skips that example. The full core build on `main` and manual runs still
prepares it for `CoreMultiVaultQuestionsTests`.

For a release candidate or an on-demand UI check, open **Actions → CI → Run workflow**
and select the branch. Choose `ios_ui` for all UI tests or `ios_scenes` to include
the review pictures too. Either option runs the other CI jobs as well.
In these runs, `ios-build` builds the app and UI tests once and packages the Simulator products and
`.xctestrun` file together. Both `ios-ui` jobs download that build from the same
workflow run. Each uses `test-without-building` on its own Mac. The jobs can run
in parallel, but each waits for GitHub to assign it a runner.

The `flows` group runs `ConnectUITests`, `RequestsUITests` and `LibraryUITests`.
The `rest` group runs every other class, including new ones. The groups reflect the
measured test durations. When a group regularly takes longer than the other,
check the times in the job log before moving a class.

Both modes run all UI tests against synthetic vaults. Each group exports its
results as JSON. The final `ios-app` job on Linux checks that every test in the
Swift sources passed exactly once in its assigned group. To diagnose a test
failure, download `ios-ui-tests-<shard>-<attempt>` and open the group's
`.xcresult` bundle in Xcode.

Check the result of the entire CI run. If the build or either group fails,
GitHub skips the final `ios-app` check. The intermediate `ios-test-build`,
`ios-evidence-flows` and `ios-evidence-rest` artifacts stay available for two
days. A retry of one group within the same workflow run can reuse the build
and the other group's results. Once either artifact expires, start a new
full run to regenerate the inputs for both groups.

- Functional runs (`APASSY_IOS_SCENES=0`) skip the review images and the appearance
  switches used to capture them. XCTest still
  collects failure diagnostics.
- A manual run with `ios_scenes`
  produces `ios-design-scenes-<attempt>` (`APASSY_IOS_SCENES=1`). A successful
  capture must include all 47 expected images. If verification fails, the
  combined artifact keeps the available images. If a group fails before
  verification, look in its `ios-evidence-<shard>` artifact instead.

The committed Xcode scheme and Xcode Cloud keep their original capture behavior.

Changes confined to the Watch app, UI tests or Xcode Cloud hooks skip the iPhone PR checks.
Rust source edits confined to `src/` also skip them. A change to the shared
`Cargo.lock` starts them because it can change dependencies linked into the app.
Use Xcode Cloud to verify the committed project, including its embedded Watch app.
Simulator checks cannot verify Face ID, the Secure Enclave, push delivery or signing
on a physical device.

## iPhone and Apple Watch Simulator tests

**What runs.** One Test action of the shared scheme `ApassyCompanion` on one iPhone
Simulator: the UI tests of `ApassyCompanionUITests` (synthetic preview vault
only). The same build compiles the embedded Apple Watch app (`ApassyWatch`) for the watch
Simulator. The `ApassyWatch` scheme has no test target, so the workflow has no watch Test
action. The watch rules and models are tested on macOS in `ApassyVaultKitTests`.

**The hook.** `ios/ApassyCompanion/ci_scripts/ci_post_clone.sh` builds the vault core,
which is not committed and which `ios/ApassyVaultKit` needs before Xcode can resolve it:

- It does nothing unless `CI_WORKFLOW` is exactly `Apassy iOS tests`. It also does nothing
  in the second test phase (`test-without-building`, which has no source). It refuses
  other actions, such as archive, and any project other than `ApassyCompanion.xcodeproj`.
- It installs the Rust version from `rust-toolchain.toml` the same way as the macOS pilot:
  the rustup 1.28.2 bootstrap with a pinned SHA-256, and a temporary `CARGO_HOME` and
  `RUSTUP_HOME`. It uses no sudo and changes no shell profile.
- It runs `cargo fetch --locked`, then `scripts/build-ios-core.sh sim watchsim` offline:
  release profile, with `CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=false` for Xcode 27.
  The core is not stripped.
- It checks that the XCFramework contains `ios-arm64-simulator` and
  `watchos-arm64-simulator`. These are the only slices the Simulator build links. Without
  device slices this workflow cannot archive.

Each step logs `apassy-ios-tests: START <step>` and `END <step>: exit <n>, <s> s`, and has
a time limit: 5 or 10 minutes for downloads, 30 minutes for the core build. The hook uses
no secrets, no signing and no uploads. GitHub CI tests it with inert tools in
`scripts/tests/test_ci_ios_tests_hook.py`.

**Cost.** This is an estimate; nothing has been measured. One run takes about 20 to 30
compute minutes: 1 to 2 for Rust, 5 to 8 for the two core slices (nothing is cached),
4 to 6 to build for testing, and 7 to 12 for the UI tests. The 25 free hours a month cover
about 50 to 75 runs. Each extra Simulator destination adds another test phase.

### Create the workflow (once, in Xcode)

1. Open `ios/ApassyCompanion/ApassyCompanion.xcodeproj` in Xcode 27, signed in to the
   account of team `7S3F9767BM`.
2. Choose Integrate › Create Workflow…, then select the product `ApassyCompanion`. Xcode
   links it to the existing App Store Connect app. Do not start the build that Xcode
   suggests: edit the workflow first.
3. At "Grant Access", grant access to `apassy-org/apassy`. On GitHub, allow the Xcode
   Cloud app for that repository only. The repository moved from `wydrox/apassy`, so the
   pilot's access may not cover it.
4. Enter these settings, then save:

| Setting | Value |
| --- | --- |
| Name | `Apassy iOS tests`, exactly. The hook checks this name. |
| Environment | The latest Xcode 27 release and the macOS version it recommends. Clean: off. No environment variables. |
| Start condition | Manual Start for any branch. |
| Remove | Branch Changes and Pull Request Changes. |
| Action | Test, platform iOS, scheme `ApassyCompanion`, Use Scheme Settings, Required to Pass. Destination: one iPhone 17 Simulator with the latest iOS release. |
| Do not add | Build, Analyze or Archive actions (remove the Archive action that Xcode suggests), a watch Test action, TestFlight or App Store distribution, or post-actions. |

5. Start the first build with Manual Start on the branch that contains the hook. In the
   build log, check the `apassy-ios-tests:` lines and the test result.

Xcode may add `ApassyCompanion.xcodeproj/xcshareddata/xcodecloud/manifest.json`. It holds
identifiers, not credentials: commit it, as for the pilot. Start a build by hand to
check the committed project and embedded Watch app.

## Manual macOS quality pilot

Status: one manual Cloud pilot passed on
`c6f416653580cf511e548199a469c81282ddc69a` on 2026-11-05. The framework was discovered,
the helper completed all 25 recorded steps, and the framework Build succeeded.
GitHub `macos` remains active. This package publishes no app and replaces no
required GitHub check.

## Measured pilot

Product `ApassyCIPilot`, workflow `Apassy macOS quality pilot`, Build 1 ran on
arm64 after a 15-second queue. The helper took 161.242 seconds; the native report
rounded active Build time to 3 minutes. Expected and actual source SHAs matched.
The host used Xcode 27.2 (27B52), macOS 27.2 (26B123), macOS/watch SDK 27.2 and
the pinned Rust 1.97.0 toolchain. Complete exported logs contained exactly one
matching JSON receipt and the subsequent `BUILD SUCCEEDED` result. Compute-hour
consumption was not exposed in the inspected native reports or logs.

GitHub run [42020717024](https://github.com/apassy-org/apassy/actions/runs/42020717024)
ran the same helper successfully on that exact source SHA: 202.807 seconds,
arm64, Xcode 16.4, macOS SDK 15.5 and watch SDK 11.5. Cloud included four extra
bootstrap steps. SDK versions and cache conditions differ, so these raw durations
do not establish a clean speedup. The pilot proves execution of this quality
contract, not equivalence of the other macOS runtime tests or release steps.

Build 1 completed with one traditional-headermap configuration warning. The
project now explicitly sets `ALWAYS_SEARCH_USER_PATHS=NO`; this setting and the
shared Cloud product manifest were recorded after the measured pilot. No second
Cloud run was performed. Cloud execution evidence applies to the SHA above;
GitHub validates subsequent commits separately.

Local evidence is retained outside build directories at
`/Users/rafalw/Dev/apassy-ci-cloud-evidence/2026-11-05/`: `cloud-build-1-quality.json`,
`cloud-build-1-report.md`, exported `cloud-build-1-logs.zip` and
`cloud-build-1-xcresult.zip`, plus `github-head-c6f4166-quality.json`.

## Coverage and identity

The audit baseline is `773f02c2aff5456354776f9ef0bb60e4161800e1`. All existing CI
job identifiers remain. New `portable` uses Ubuntu 24.04, Node 22, Python 3.12 and
Rust 1.97.0/rustfmt. It runs with exactly the existing `reuse-pr` dependency and
reuse condition, including drafts. Whole-workflow success remains necessary for
PR evidence reuse and release consumption. No changes to reuse selection, release,
runner types of existing jobs, Rust test shards, or caches are included.

Moved from `macos`: extension version equality (Python TOML/JSON instead of
`plutil`), Cargo format, P0 Node models, CI-helper/extension-package/notary-retry
Python fixtures, isolated torch-free brain tests and dry-run bench, coordinated
version checks/tests, and whitespace check. The Python helper tests use mocks,
inert Mach-O bytes and temporary repositories; the notary tests fake `xcrun`.
The extension packager already supports Linux. Brain tests run in the same fresh
venv with only pinned FastAPI/httpx; optional torch/MPS tests still lack those
dependencies. No Linux skip is credited as Apple coverage. Local execution of
brain/model tests is outside this package's verification.

`tests/isolation/test_fixture_boundary.py` retains both existing invocations,
including **macOS sandbox-exec** through the shared helper. Helium Playwright now runs
in `extension-browser` on macOS, and `extension` runs the Node fixtures on Linux.
The unrelated Mach-O test file
`test_build_ios_core.py` is not in the migrated discovery patterns.

Both GitHub `macos` and Cloud invoke `scripts/ci-macos-quality.sh`. The shared
contract fetches with `--locked`, then preserves:

1. Swift helper typecheck, Swift 5, warnings as errors.
2. Full Clippy, all features/targets, warnings denied.
3. Desktop-without-vault compile check.
4. Additional app-crate Clippy, all targets, warnings denied.
5. Vault doc/compile-fail tests.
6. Both existing watch targets installed; watch simulator core compile without
   default features.
7. Existing Python fixture boundary tests, including sandbox-exec on macOS.

All Cargo quality commands retain `--offline --locked` after fetch. Rust is
explicitly selected as 1.97.0; Cloud installs the same rustfmt/clippy and watch
targets. Cloud supplements GitHub for these commands; the other macOS Rust runtime test
groups, Helium, signing and release validation are outside the pilot. The boundary
script is executed on both providers, but Cloud sandbox results remain unmeasured.

`APASSY_CI_EXPECTED_SHA` must contain exactly 40 lowercase hex characters matching
`git rev-parse HEAD`. Missing, abbreviated, mismatched, or tracked-dirty source
fails before tooling or fetch. GitHub supplies `github.sha`, which for PRs is
usually the **synthetic merge commit**. Comparing a Cloud PR head against that
merge commit is invalid. For the pilot choose a commit present in remote source
control and independently confirm both providers checked out that exact commit.
A main push that reuses PR evidence has not executed the quality helper at that
main SHA; it is not an identical-SHA timing baseline. Root must obtain an actual
GitHub helper run for the selected SHA, or record the comparison as unavailable.
Do not dispatch GitHub Actions as part of code preparation.

## Exact service configuration (root-owned, manual)

- Product: `ApassyCIPilot`, inert macOS framework; bundle ID
  `pl.wyderka.apassy.cipilot`. It is a CI container, not an app/upload deliverable.
- Project/container: `native/ApassyCIPilot/ApassyCIPilot.xcodeproj` (committed).
- Shared scheme: `ApassyCIPilot`; configuration `Release`; platform macOS.
- Workflow name, exactly: `Apassy macOS quality pilot`.
- Environment: nonsecret `APASSY_CI_EXPECTED_SHA=<selected full SHA>`.
- Start conditions: **none** (no branch changes, PR changes, tags or schedule).
  Start one build manually for the chosen remote branch/commit after checking
  its identity. If onboarding proposes an automatic first run, stop and edit the
  workflow before starting it; do not accept an unintended default workflow.
- Actions: exactly **one Build** for the shared scheme, macOS destination.
  No Analyze, Test, Archive, TestFlight, App Store or other distribution action;
  no post-actions. No certificates or signing credentials for this pilot.
- Project settings disable code signing and skip installation. Archive capability
  exists in the scheme because Apple lists it as a discovery requirement; this
  does not configure an Archive workflow action. The hook rejects anything other
  than `CI_XCODEBUILD_ACTION=build` for this workflow and exact project path.
- Select and record an available explicit Xcode/macOS version; compare with the
  GitHub run's logged Xcode and SDK versions. GitHub `macos-15` does not pin Xcode.
  Do not infer parity from runner labels.

Only `native/ApassyCIPilot/ci_scripts/ci_pre_xcodebuild.sh` is introduced, adjacent
to this project. It uses Apple's `CI_PRIMARY_REPOSITORY_PATH`,
`CI_PROJECT_FILE_PATH`, `CI_WORKFLOW` and `CI_XCODEBUILD_ACTION`; other workflow
names do no work. The pilot changed no iOS hook or project; the iPhone tests hook
is described above. The pre-build script
requires the primary checkout to be available and fails if it cannot access it.

The helper uses Python supplied by Xcode/macOS and a fresh temporary, user-writable
`CARGO_HOME`/`RUSTUP_HOME`. It downloads the rustup 1.28.2 bootstrap for the measured
host architecture from the official versioned archive into that location
(120-second download timeout), verifies its pinned SHA-256 before execution,
disables rustup self-updates, and installs pinned tooling without sudo or
modifying shell startup files, and runs quality before Xcode builds the inert
framework. The bootstrap digests were read from the official archive's `.sha256`
files for `aarch64-apple-darwin` and `x86_64-apple-darwin`. Networking and toolchain
availability remain measured pilot risks.
No dependency cache is added. Cold Cloud vs cached GitHub timings must be labeled.

The actual account accepted this unsigned framework in team `7S3F9767BM` without
an app upload, signing or distribution. The Xcode onboarding UI states that
build/test-only products require Xcode 27 or later. The workflow was saved with
only Manual Start - Branch and one Build action; its initial Branch Changes
condition was removed before the first build. The committed Cloud manifest binds
the project to the discovered product; it contains identifiers, not credentials.

## One-run procedure and evidence

1. Review and commit the package, open a draft PR, and choose the remote source
   SHA. Record a GitHub run ID/attempt with
   actual helper execution at the same SHA. Set the Cloud expected-SHA variable.
2. Configure the manual workflow above; review action count/start conditions.
   Check account quota/billing before starting; no availability or free quota is
   assumed. Start **one** manual build. No automatic retries.
3. Budget at most **40 minutes** for tooling, metadata, dependency fetch and
   quality combined; the helper terminates the active process group on timeout
   with status 124. Allow at most **50 minutes of active build time** including
   checkout and the framework Build. Root cancels at that outer bound if needed;
   queue time is recorded separately. Service-level cancellation can truncate
   evidence and must not be called a successful result.
4. In Xcode's Report navigator or App Store Connect's Xcode Cloud build report,
   open/download the build logs. Save the complete pre-xcodebuild log and the
   line prefixed `APASSY_CI_RECEIPT_JSON=`. Strip only that prefix and save the rest
   as `cloud-quality.json`. Do the same for GitHub's shared-helper step. Record
   Cloud workflow/build identifiers, action result, source SHA, elapsed/queue
   time and any reported compute consumption beside the receipts.
5. Compare actual/expected SHAs, metadata (uname/architecture, selected Xcode and
   macOS/watch SDK, rustc/cargo/clippy/rustfmt), ordered quality step names, exit
   statuses and timings. Require every quality step plus the framework action
   to succeed. Investigate any missing receipt, timeout, identity/SDK mismatch,
   warning or failure. Do not rerun or reduce coverage to obtain success.

The receipt is bounded to 24 KiB, written locally to `APASSY_CI_RECEIPT` (default
system temporary directory), and printed as one JSON line on success **and**
ordinary failure. Each attempted command records elapsed seconds and exit status;
execution stops at the first failure and preserves its status. Missing later
steps are not passes. Forced cancellation, missing Python/checkout, or a hook
scope failure can prevent receipt creation: preserve that log and mark incomplete.
The receipt describes the helper only; read the subsequent framework Build result
separately. These are build logs, not a coverage report or performance guarantee.

Apple explicitly says files created by custom scripts are deleted and excluded
from downloadable artifacts. The JSON **log line** is the evidence transport;
no persistence claim is made for the local JSON file or rustup directories. No
upload, xcresult injection or external storage is used.

The root review independently matched the exported log receipt against the JSON,
verified the exact SHA and ordered successful steps, and checked framework Build
success. GitHub macOS stays authoritative and active. This quality pilot does not
establish ARM runtime test equivalence for other jobs. Local fixture checks prove
the script boundaries; the Cloud export is the execution evidence for the measured
SHA. Quota/compute consumption and performance under repeated load remain unknown.

## Primary references

Read for this preparation (2026-11-05):

- [Apple: Writing custom build scripts](https://developer.apple.com/documentation/xcode/writing-custom-build-scripts): hook names/location, workflow scoping, no sudo, log output, and custom files excluded from artifacts.
- [Apple: Environment variable reference](https://developer.apple.com/documentation/xcode/environment-variable-reference): repository/project paths, workflow name and action values.
- [Apple: Setting up your project](https://developer.apple.com/documentation/xcode/setting-up-your-project-to-use-xcode-cloud): stable committed project, shared scheme/archive capability, account and signing requirements.
- [Apple: Configuring your first workflow](https://developer.apple.com/documentation/xcode/configuring-your-first-xcode-cloud-workflow): onboarding, environment/actions, and build reports.
- [Rust: Manual installation](https://rust-lang.github.io/rustup/installation/other): versioned bootstrap archives and checksum files.

Read for the iPhone tests (2026-12-02):

- [Apple: Configuring your Xcode Cloud workflow's actions](https://developer.apple.com/documentation/xcode/configuring-your-xcode-cloud-workflow-s-actions): a Test action builds for testing with the source, then runs the tests without it.
- [Apple: Configuring start conditions](https://developer.apple.com/documentation/xcode/configuring-start-conditions): pull request changes, Files and Folders custom conditions, Manual Start.
