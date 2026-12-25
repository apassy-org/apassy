#!/usr/bin/env bash
# The iPhone checks of GitHub CI (job `ios-app` in .github/workflows/ci.yml;
# docs/operations/xcode-cloud.md, "Coverage"). One phase for each CI step:
#
#   scripts/ci-ios-app.sh core      # the real vault core: iOS Simulator and macOS slices
#   scripts/ci-ios-app.sh models    # swift test: the app models, preview and core bridge
#   scripts/ci-ios-app.sh build     # build the app, its two extensions, and the UI tests
#   scripts/ci-ios-app.sh ui-tests  # run the UI tests on one iPhone Simulator (iOS 26)
#   scripts/ci-ios-app.sh scenes    # export the pictures of the design scenes from its results
#
# The runner has no watchOS 27 SDK, and the shipping project embeds the Apple Watch app. The
# build phase therefore generates a throwaway project, ApassyCompanionCI, from a copy of
# project.yml without the two watch targets. Every other line of the spec stays as it is.
# This proves nothing about the watch app.
#
# It writes the throwaway project into the checkout and restores tracked files there, so it
# runs on a disposable GitHub runner only.
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ]; then
    echo "ci-ios-app: this script changes the checkout; it runs on a GitHub Actions runner only." >&2
    exit 1
fi

cd "$(dirname "$0")/.."
work="${RUNNER_TEMP:?}"
app=ios/ApassyCompanion
derived="$work/ios-dd"
results="$work/ios-ui-tests.xcresult"
scenes="$work/ios-design-scenes"

# Write the spec of the throwaway project next to project.yml: its paths are relative.
# Fail when project.yml no longer has the expected form.
write_spec() {
    python3 -I - "$app/project.yml" "$app/ApassyCompanionCI.yml" <<'PYTHON'
import re
import sys

source, destination = sys.argv[1:]
with open(source, encoding="utf-8") as stream:
    spec = stream.read()


def replace_once(pattern, replacement, what):
    global spec
    spec, count = re.subn(pattern, replacement, spec, flags=re.M)
    if count != 1:
        sys.exit(f"ci-ios-app: expected {what} once in project.yml, found {count}")


replace_once(r"^name: ApassyCompanion\n", "name: ApassyCompanionCI\n", "the project name")
replace_once(r"^      - target: ApassyWatch\n        embed: true\n", "", "the embedded watch app")
for target in ("ApassyWatch", "ApassyWatchNotifications"):
    replace_once(rf"^  {target}:\n(?:(?:    .*)?\n)+", "", f"the target {target}")

for line in spec.splitlines():
    if not line.lstrip().startswith("#") and re.search(r"ApassyWatch|platform: watchOS", line):
        sys.exit(f"ci-ios-app: a watch reference is left in the spec: {line.strip()}")
with open(destination, "w", encoding="utf-8") as stream:
    stream.write(spec)
PYTHON
}

# The UDID of one available iPhone: the newest iOS 26 runtime that the SDK supports, and
# iPhone 17 when that runtime has one.
pick_simulator() {
    local sdk
    sdk=$(xcrun --sdk iphonesimulator --show-sdk-version)
    xcrun simctl list devices available --json | python3 -I -c '
import json, re, sys
sdk = tuple(int(part) for part in sys.argv[1].split(".")[:2])
found = []
for runtime, devices in json.load(sys.stdin)["devices"].items():
    match = re.search(r"\.iOS-(\d+)-(\d+)", runtime)
    if not match:
        continue
    version = (int(match[1]), int(match[2]))
    if version[0] != 26 or version > sdk:
        continue
    for device in devices:
        if device["name"].startswith("iPhone"):
            found.append((version, device["name"] == "iPhone 17", device["name"], device["udid"]))
if not found:
    sys.exit(f"ci-ios-app: no available iPhone Simulator with iOS 26 for SDK {sys.argv[1]}")
version, _, name, udid = max(found)
print(f"ci-ios-app: {name}, iOS {version[0]}.{version[1]}, {udid}", file=sys.stderr)
print(udid)
' "$sdk"
}

phase_core() {
    cargo fetch --locked
    # Offline after the locked fetch, so the build uses exactly Cargo.lock. The dev profile is
    # enough here: the UI tests use the preview vault. The macOS slice is for swift test.
    CARGO_NET_OFFLINE=true APASSY_CORE_PROFILE=dev bash scripts/build-ios-core.sh sim mac
}

phase_models() {
    swift test --package-path "$app/ModelTests"
    # A filter that matches nothing passes, so check first that the suite exists.
    local tests suite
    tests=$(swift test list --package-path ios/ApassyVaultKit)
    for suite in PreviewMultiVaultTests CoreMultiVaultTests CoreSharingTests; do
        if ! grep -q "$suite" <<<"$tests"; then
            echo "::error::ios/ApassyVaultKit has no $suite."
            exit 1
        fi
    done
    swift test --package-path ios/ApassyVaultKit --skip-build \
        --filter 'PreviewMultiVaultTests|CoreMultiVaultTests|CoreSharingTests'
}

phase_build() {
    write_spec
    xcodegen generate --spec "$app/ApassyCompanionCI.yml"
    # XcodeGen also writes the Info.plist and entitlements files. Build with the committed ones.
    git diff --stat -- "$app"
    git restore -- "$app"
    local simulator
    simulator=$(pick_simulator)
    echo "$simulator" >"$work/ios-simulator"
    # Signed to run locally (no team, no secrets): the Simulator needs the entitlements.
    xcodebuild build-for-testing -quiet \
        -project "$app/ApassyCompanionCI.xcodeproj" -scheme ApassyCompanion \
        -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$derived" \
        COMPILER_INDEX_STORE_ENABLE=NO
}

phase_ui_tests() {
    local simulator status=0
    simulator=$(cat "$work/ios-simulator")
    xcrun simctl bootstatus "$simulator" -b
    xcodebuild test-without-building \
        -project "$app/ApassyCompanionCI.xcodeproj" -scheme ApassyCompanion \
        -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$derived" \
        -parallel-testing-enabled NO -test-timeouts-enabled YES \
        -maximum-test-execution-time-allowance 300 \
        -resultBundlePath "$results" || status=$?
    if [ "$status" -ne 0 ]; then
        return "$status"
    fi
    xcrun xcresulttool get test-results summary --path "$results" --compact | python3 -I -c '
import json, sys
summary = json.load(sys.stdin)
counts = {key: summary.get(key) for key in ("totalTestCount", "passedTests", "failedTests", "skippedTests")}
print("ci-ios-app: UI tests", counts)
if not counts["passedTests"]:
    sys.exit("ci-ios-app: no UI test ran")
'
}

# The pictures of DesignScenesUITests as `21-ios-list-dark.png`, and the one list of Requests as
# `one-list-waiting.png`, for a person to compare with the
# design. After failed UI tests it exports what there is. Only when they passed must none be missing.
phase_scenes() {
    if [ ! -d "$results" ]; then
        echo "ci-ios-app: no UI test results, so no pictures"
        return 0
    fi
    rm -rf "$work/ios-attachments" "$scenes"
    mkdir -p "$scenes"
    xcrun xcresulttool export attachments --path "$results" --output-path "$work/ios-attachments"
    python3 -I - "$work/ios-attachments" "$scenes" "${UI_TESTS_OUTCOME:-success}" <<'PYTHON'
import json
import re
import shutil
import sys
from pathlib import Path

source, destination, outcome = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
expected = {
    f"{scene}-{appearance}"
    for scene in (
        "01-ios-options 05-ios-move 06-ios-folder 07-ios-vault 09-ios-stripe 10-ios-share 11-ios-card "
        "12-ios-passport 13-ios-file 14-ios-keys 15-ios-request 16-ios-risk 17-ios-ssh 18-ios-note "
        "19-ios-folderaccess 20-ios-vaultaccess 21-ios-list 22-ios-pull 23-ios-refresh 24-ios-search "
        "25-ios-search-recents"
    ).split()
    for appearance in ("dark", "light")
}
# RequestsUITests and VaultTabsUITests make these once, in the appearance of the Simulator.
expected |= {"one-list-waiting", "one-list-nothing-waits", "one-list-earlier-day"}
expected |= {"search-largest-text", "agents-settings"}
found = set()
for test in json.loads((source / "manifest.json").read_text(encoding="utf-8")):
    for attachment in test.get("attachments", []):
        # XCTest adds "_<index>_<UUID>.png" to the name of the attachment.
        name = re.sub(r"(_\d+_[0-9A-Fa-f-]{36})?\.png$", "", attachment.get("suggestedHumanReadableName", ""))
        if name in expected:
            shutil.copyfile(source / attachment["exportedFileName"], destination / f"{name}.png")
            found.add(name)
print(f"ci-ios-app: {len(found)} of {len(expected)} pictures of the design scenes")
missing = sorted(expected - found)
if missing:
    print("ci-ios-app: missing: " + ", ".join(missing))
    if outcome == "success":
        sys.exit(1)
PYTHON
}

case "${1:-}" in
core) phase_core ;;
models) phase_models ;;
build) phase_build ;;
ui-tests) phase_ui_tests ;;
scenes) phase_scenes ;;
*)
    echo "usage: scripts/ci-ios-app.sh core|models|build|ui-tests|scenes" >&2
    exit 2
    ;;
esac
