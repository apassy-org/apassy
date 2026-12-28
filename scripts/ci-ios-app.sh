#!/usr/bin/env bash
# The iPhone checks of GitHub CI (job `ios-app` in .github/workflows/ci.yml;
# docs/operations/xcode-cloud.md, "Coverage"). One phase for each CI step:
#
#   scripts/ci-ios-app.sh core      # the real vault core: iOS Simulator and macOS slices
#   scripts/ci-ios-app.sh models    # swift test: the app models, preview and core bridge
#   scripts/ci-ios-app.sh build     # build the app, its two extensions, and the UI tests
#   scripts/ci-ios-app.sh ui-tests  # run the UI tests in two shards, each on its own iPhone Simulator (iOS 26)
#   scripts/ci-ios-app.sh scenes    # export the pictures of the design scenes from its results
#
# APASSY_IOS_SCENES=1 (the default) makes the pictures of the design scenes for a review. With 0, a
# routine run, every UI test and every check still runs, but without those pictures and without the
# changes of the appearance for them. Give build, ui-tests and scenes the same value.
#
# The runner has no watchOS 27 SDK, and the shipping project embeds the Apple Watch app. The
# build phase therefore generates a throwaway project, ApassyCompanionCI, from a copy of
# project.yml without the two watch targets. With APASSY_IOS_SCENES=0 it also compiles the UI tests
# without the review pictures. Every other line of the spec stays as it is, so
# Xcode and Xcode Cloud are not affected. This proves nothing about the watch app.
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
results="$work/ios-ui-tests" # one result bundle for each shard: flows.xcresult and rest.xcresult
scenes="$work/ios-design-scenes"
pictures="${APASSY_IOS_SCENES:-1}"
# Group suites by their recorded CI durations. `flows` runs the three listed below.
# `rest` runs every other suite, so a new suite needs no change here.
shards=(flows rest)
flows_suites=(ConnectUITests RequestsUITests LibraryUITests)
case "$pictures" in
0 | 1) ;;
*)
    echo "ci-ios-app: APASSY_IOS_SCENES must be 0 or 1, not '$pictures'" >&2
    exit 2
    ;;
esac

# Write the spec of the throwaway project next to project.yml: its paths are relative.
# Fail when project.yml no longer has the expected form.
write_spec() {
    python3 -I - "$app/project.yml" "$app/ApassyCompanionCI.yml" "$pictures" <<'PYTHON'
import re
import sys

source, destination, pictures = sys.argv[1:]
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
if pictures == "0":
    # The UI test target only: the app under test is the same in both modes.
    replace_once(
        r"^        TEST_TARGET_NAME: ApassyCompanion\n",
        "        TEST_TARGET_NAME: ApassyCompanion\n"
        "        SWIFT_ACTIVE_COMPILATION_CONDITIONS: $(inherited) APASSY_NO_REVIEW_PICTURES\n",
        "the settings of the UI tests",
    )

for line in spec.splitlines():
    if not line.lstrip().startswith("#") and re.search(r"ApassyWatch|platform: watchOS", line):
        sys.exit(f"ci-ios-app: a watch reference is left in the spec: {line.strip()}")
with open(destination, "w", encoding="utf-8") as stream:
    stream.write(spec)
PYTHON
}

# The pictures are compiled in or out, so a later phase cannot change the choice of the build.
check_mode() {
    local built
    built=$(cat "$work/ios-scenes-mode")
    if [ "$built" != "$pictures" ]; then
        echo "ci-ios-app: built with APASSY_IOS_SCENES=$built, but this phase has $pictures" >&2
        return 1
    fi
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
    echo "$pictures" >"$work/ios-scenes-mode"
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

# One shard: run_shard NAME SIMULATOR XCTESTRUN SELECTION... It runs beside the other shard, so it has
# its own derived data and result bundle. The products of the build are only read.
run_shard() {
    local shard=$1 simulator=$2 testrun=$3 status=0 started=$SECONDS
    shift 3
    echo "ci-ios-app: shard $shard starts on $simulator"
    # pipefail keeps the status of xcodebuild. awk marks each line, because the two logs are mixed.
    xcodebuild test-without-building -xctestrun "$testrun" \
        -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$work/ios-dd-$shard" \
        -parallel-testing-enabled NO -test-timeouts-enabled YES \
        -maximum-test-execution-time-allowance 300 \
        -resultBundlePath "$results/$shard.xcresult" "$@" 2>&1 |
        LC_ALL=C awk -v shard="$shard" '{ print "[" shard "] " $0; fflush() }' || status=$?
    echo "ci-ios-app: shard $shard ended with status $status after $((SECONDS - started)) s"
    return "$status"
}

phase_ui_tests() {
    local simulator second suite shard flows_pid rest_pid flows_status=0 rest_status=0
    local testruns only=() skip=()
    check_mode
    testruns=("$derived"/Build/Products/*.xctestrun)
    if [ "${#testruns[@]}" -ne 1 ] || [ ! -f "${testruns[0]}" ]; then
        echo "ci-ios-app: expected one .xctestrun of the build, found: ${testruns[*]}" >&2
        return 1
    fi
    for suite in "${flows_suites[@]}"; do
        only+=("-only-testing:ApassyCompanionUITests/$suite")
        skip+=("-skip-testing:ApassyCompanionUITests/$suite")
    done

    simulator=$(cat "$work/ios-simulator")
    # The first boot migrates the data for a minute or more. Do it once; the clone copies the result.
    # simctl clones only a Simulator that is shut down.
    xcrun simctl bootstatus "$simulator" -b
    xcrun simctl shutdown "$simulator"
    second=$(xcrun simctl clone "$simulator" "Apassy UI tests 2")
    # Both must be ready before the first test, so that neither shard waits for its Simulator.
    xcrun simctl boot "$simulator"
    xcrun simctl boot "$second"
    xcrun simctl bootstatus "$simulator" -b
    xcrun simctl bootstatus "$second" -b

    rm -rf "$results"
    mkdir -p "$results"
    run_shard flows "$simulator" "${testruns[0]}" "${only[@]}" &
    flows_pid=$!
    run_shard rest "$second" "${testruns[0]}" "${skip[@]}" &
    rest_pid=$!
    # Wait for both, so a failure in one shard does not lose the results of the other.
    wait "$flows_pid" || flows_status=$?
    wait "$rest_pid" || rest_status=$?
    echo "ci-ios-app: UI test shards ended: flows $flows_status, rest $rest_status"
    if [ "$flows_status" -ne 0 ]; then
        return "$flows_status"
    fi
    if [ "$rest_status" -ne 0 ]; then
        return "$rest_status"
    fi

    for shard in "${shards[@]}"; do
        xcrun xcresulttool get test-results summary --path "$results/$shard.xcresult" --compact \
            >"$work/ios-ui-summary-$shard.json"
        xcrun xcresulttool get test-results tests --path "$results/$shard.xcresult" --compact \
            >"$work/ios-ui-cases-$shard.json"
    done
    check_ui_results
}

# Every test of the sources ran and passed. xcodebuild can succeed without a test that a lost runner
# never started, so compare the results of both shards with the names in UITests, not with a fixed
# number. Each test must be in one shard only, and the counts of each bundle must agree with its tests.
check_ui_results() {
    python3 -I - "$app/UITests" "$work" "${shards[@]}" "${flows_suites[@]}" <<'PYTHON'
import json
import re
import sys
from pathlib import Path

sources, work = Path(sys.argv[1]), Path(sys.argv[2])
flows, rest, *flow_suites = sys.argv[3:]
expected = set()
for source in sorted(sources.glob("*.swift")):
    suite = None
    for line in source.read_text(encoding="utf-8").splitlines():
        if match := re.match(r"(?:@?\w+ )*(?:class|extension|struct|enum) (\w+)", line):
            suite = match[1]
        elif match := re.match(r"\s+(?:@?\w+ )*func (test\w*)\(\)", line):
            expected.add(f"{suite}/{match[1]}")


def test_cases(node):
    if node.get("nodeType") == "Test Case":
        return [(node.get("nodeIdentifier", node["name"]).removesuffix("()"), node.get("result"))]
    return [case for child in node.get("children", []) for case in test_cases(child)]


ran = {}
problems = []
for shard in (flows, rest):
    summary, tree = (
        json.loads((work / f"ios-ui-{kind}-{shard}.json").read_text(encoding="utf-8"))
        for kind in ("summary", "cases")
    )
    cases = [case for node in tree["testNodes"] for case in test_cases(node)]
    if not cases:
        problems.append(f"shard {shard}: no UI tests ran")
    for name, result in cases:
        assigned = flows if name.split("/")[0] in flow_suites else rest
        if shard != assigned:
            problems.append(f"{name} ran in {shard}, expected {assigned}")
        ran.setdefault(name, []).append(result)
    keys = ("totalTestCount", "passedTests", "failedTests", "skippedTests", "expectedFailures")
    counts = {key: summary.get(key) for key in keys}
    suites = ", ".join(sorted({name.split("/")[0] for name, _ in cases}))
    print(f"ci-ios-app: shard {shard}: {len(cases)} UI tests of {suites or 'no suite'}, {counts}")
    if counts != dict(zip(keys, (len(cases), len(cases), 0, 0, 0))):
        problems.append(f"shard {shard}: expected {len(cases)} passed tests and nothing else")
print(f"ci-ios-app: {len(ran)} UI tests ran, {len(expected)} in the sources")
if not expected:
    problems.append("no UI test in the sources")
if missing := sorted(expected - ran.keys()):
    problems.append("did not run: " + ", ".join(missing))
if unknown := sorted(ran.keys() - expected):
    problems.append("not found in the sources: " + ", ".join(unknown))
if repeated := sorted(name for name, found in ran.items() if len(found) > 1):
    problems.append("ran more than once: " + ", ".join(repeated))
if bad := sorted(name for name, found in ran.items() if set(found) != {"Passed"}):
    problems.append("did not pass: " + ", ".join(bad))
if problems:
    sys.exit("\n".join(f"ci-ios-app: {problem}" for problem in problems))
PYTHON
}

# The pictures of DesignScenesUITests as `21-ios-list-dark.png`, and the one list of Requests as
# `one-list-waiting.png`, for a person to compare with the design. Both shards make pictures.
# After failed UI tests it exports what there is, also when one result bundle is missing or damaged.
# Only when the UI tests passed must nothing be missing.
phase_scenes() {
    local shard lost=0
    if [ "$pictures" = 0 ]; then
        echo "ci-ios-app: a routine run (APASSY_IOS_SCENES=0) makes no pictures"
        return 0
    fi
    if [ ! -d "$results" ]; then
        echo "ci-ios-app: no UI test results, so no pictures" >&2
        if [ "${UI_TESTS_OUTCOME:-success}" = success ]; then
            return 1
        fi
        return 0
    fi
    check_mode
    rm -rf "$work/ios-attachments" "$scenes"
    mkdir -p "$scenes" "$work/ios-attachments"
    for shard in "${shards[@]}"; do
        if [ ! -d "$results/$shard.xcresult" ] ||
            ! xcrun xcresulttool export attachments --path "$results/$shard.xcresult" \
                --output-path "$work/ios-attachments/$shard"; then
            echo "ci-ios-app: no attachments from shard $shard" >&2
            lost=1
        fi
    done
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
# The other UI suites make these once, in the appearance of the Simulator.
expected |= {"one-list-waiting", "one-list-nothing-waits", "one-list-earlier-day"}
expected |= {"search-largest-text", "agents-settings"}
found = set()
for manifest in sorted(source.glob("*/manifest.json")):
    for test in json.loads(manifest.read_text(encoding="utf-8")):
        for attachment in test.get("attachments", []):
            # XCTest adds "_<index>_<UUID>.png" to the name of the attachment.
            name = attachment.get("suggestedHumanReadableName", "")
            name = re.sub(r"(_\d+_[0-9A-Fa-f-]{36})?\.png$", "", name)
            if name in expected:
                shutil.copyfile(manifest.parent / attachment["exportedFileName"], destination / f"{name}.png")
                found.add(name)
print(f"ci-ios-app: {len(found)} of {len(expected)} pictures of the design scenes")
missing = sorted(expected - found)
if missing:
    print("ci-ios-app: missing: " + ", ".join(missing))
    if outcome == "success":
        sys.exit(1)
PYTHON
    if [ "$lost" -ne 0 ] && [ "${UI_TESTS_OUTCOME:-success}" = success ]; then
        return 1
    fi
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
