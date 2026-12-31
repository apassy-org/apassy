#!/usr/bin/env bash
# The iPhone checks of GitHub CI (.github/workflows/ci.yml; docs/operations/xcode-cloud.md,
# "Coverage"). One phase for each CI step:
#
#   scripts/ci-ios-app.sh core      # the real vault core: iOS Simulator and macOS slices
#   scripts/ci-ios-app.sh models    # swift test: the app models, preview and core bridge
#   scripts/ci-ios-app.sh app       # pull requests: only compile the app and its extensions
#   scripts/ci-ios-app.sh build     # build the app and the UI tests once, into ios-test-build.tar
#   scripts/ci-ios-app.sh ui-tests  # run one shard of the UI tests on one iPhone Simulator (iOS 26)
#   scripts/ci-ios-app.sh scenes    # export the pictures of the design scenes of that shard
#   scripts/ci-ios-app.sh verify    # check the evidence of both shards; needs no Xcode, runs on Linux
#
# A pull request runs core, models and app. A manual run with UI tests runs the others instead of app.
#
# Each shard has its own macOS runner: two Simulators on one hosted Mac are slower than one. The
# runners share only files in $RUNNER_TEMP, which the workflow carries between them:
#
#   ios-test-build.tar      from build to ui-tests
#   ios-evidence/<shard>/   from ui-tests and scenes to verify
#
# APASSY_IOS_SHARD=flows or rest selects the shard; ui-tests and scenes need it.
#
# APASSY_IOS_SCENES=1 (the default) makes the pictures of the design scenes for a review. With 0, a
# routine run, every UI test and every check still runs, but without those pictures and without the
# changes of the appearance for them. Give build, ui-tests, scenes and verify the same value.
#
# The runner has no watchOS 27 SDK, and the shipping project embeds the Apple Watch app. The
# app and build phases therefore generate a throwaway project, ApassyCompanionCI, from a copy of
# project.yml without the two watch targets. With APASSY_IOS_SCENES=0, build also compiles the UI
# tests without the review pictures. Every other line of the spec stays as it is, so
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
products=ios-dd/Build/Products # in $work
bundle="$work/ios-test-build.tar"
results="$work/ios-ui-tests" # the result bundle of the shard: <shard>.xcresult
evidence="$work/ios-evidence"
scenes="$work/ios-design-scenes"
pictures="${APASSY_IOS_SCENES:-1}"
# Group suites by their recorded CI durations. `flows` runs the three listed below.
# `rest` runs every other suite, so a new suite needs no change here.
flows_suites=(ConnectUITests RequestsUITests LibraryUITests)
case "$pictures" in
0 | 1) ;;
*)
    echo "ci-ios-app: APASSY_IOS_SCENES must be 0 or 1, not '$pictures'" >&2
    exit 2
    ;;
esac

shard="${APASSY_IOS_SHARD:-}"
case "${1:-}:$shard" in
ui-tests:flows | ui-tests:rest | scenes:flows | scenes:rest) ;;
ui-tests:* | scenes:*)
    echo "ci-ios-app: APASSY_IOS_SHARD must be flows or rest, not '$shard'" >&2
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

# The one .xctestrun of the build. Its paths are relative to its folder, so it works on another runner.
find_testrun() {
    local testruns
    testruns=("$work/$products"/*.xctestrun)
    if [ "${#testruns[@]}" -ne 1 ] || [ ! -f "${testruns[0]}" ]; then
        echo "ci-ios-app: expected one .xctestrun of the build, found: ${testruns[*]}" >&2
        return 1
    fi
    echo "${testruns[0]}"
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
    local options=()
    # The models phase does not run CoreMultiVaultQuestionsTests, the only user of this example.
    if [ "${GITHUB_EVENT_NAME:-}" = pull_request ]; then
        options=(--without-questions-macs)
    fi
    CARGO_NET_OFFLINE=true APASSY_CORE_PROFILE=dev \
        bash scripts/build-ios-core.sh ${options[@]+"${options[@]}"} sim mac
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

generate_project() {
    write_spec
    xcodegen generate --spec "$app/ApassyCompanionCI.yml"
    # XcodeGen also writes the Info.plist and entitlements files. Build with the committed ones.
    git diff --stat -- "$app"
    git restore -- "$app"
}

# The `build` action of the scheme has the app and its extensions; the UI tests are only in its test
# action. The generic destination needs no Simulator. The vault core has an arm64 slice only, and the
# Swift packages do not have the EXCLUDED_ARCHS of the project. Nothing runs this app: no signing.
phase_app() {
    generate_project
    xcodebuild build -quiet \
        -project "$app/ApassyCompanionCI.xcodeproj" -scheme ApassyCompanion \
        -destination 'generic/platform=iOS Simulator' -derivedDataPath "$derived" \
        ARCHS=arm64 CODE_SIGNING_ALLOWED=NO COMPILER_INDEX_STORE_ENABLE=NO \
        COMPILATION_CACHE_ENABLE_CACHING=YES COMPILATION_CACHE_CAS_PATH="$work/xcode-cas"
}

phase_build() {
    rm -f "${work:?}/ios-test-build.tar"
    generate_project
    echo "$pictures" >"$work/ios-scenes-mode"
    local simulator
    simulator=$(pick_simulator)
    # Signed to run locally (no team, no secrets): the Simulator needs the entitlements.
    xcodebuild build-for-testing -quiet \
        -project "$app/ApassyCompanionCI.xcodeproj" -scheme ApassyCompanion \
        -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$derived" \
        COMPILER_INDEX_STORE_ENABLE=NO
    pack_build
}

# What another runner needs to run the tests: the .xctestrun, the apps and other runtime products, and
# the mode. The top-level compiler products are linked into the apps already, so leave them out.
pack_build() {
    local testrun path contents
    testrun=$(find_testrun)
    contents=(ios-scenes-mode "$products/${testrun##*/}")
    for path in "$work/$products/Debug-iphonesimulator"/*; do
        case "$path" in
        *.a | *.o | *.swiftmodule | *.dSYM) ;;
        *) contents+=("$products/Debug-iphonesimulator/${path##*/}") ;;
        esac
    done
    # Without COPYFILE_DISABLE, the tar of macOS adds a ._ file for each extended attribute.
    COPYFILE_DISABLE=1 tar -cf "$bundle.part" -C "$work" "${contents[@]}"
    mv "$bundle.part" "$bundle"
}

phase_ui_tests() {
    local testrun simulator suite kind selection=() status=0 lost=0 started
    rm -rf "${work:?}/ios-dd" "${work:?}/ios-scenes-mode" "${work:?}/ios-ui-tests" "${work:?}/ios-evidence"
    mkdir -p "$results" "$evidence/$shard"
    tar -xpf "$bundle" -C "$work"
    check_mode
    testrun=$(find_testrun)
    for suite in "${flows_suites[@]}"; do
        if [ "$shard" = flows ]; then
            selection+=("-only-testing:ApassyCompanionUITests/$suite")
        else
            selection+=("-skip-testing:ApassyCompanionUITests/$suite")
        fi
    done
    simulator=$(pick_simulator)
    # The first boot migrates the data for a minute or more, so the first test must not wait for it.
    xcrun simctl bootstatus "$simulator" -b
    # Nor for the first installation: on a slow runner it took longer than the 60 seconds that a test
    # waits for the app to open. This proves nothing, so the tests still install and open the app.
    xcrun simctl install "$simulator" "$work/$products/Debug-iphonesimulator/ApassyCompanion.app"

    started=$SECONDS
    xcodebuild test-without-building -xctestrun "$testrun" \
        -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$work/ios-dd-$shard" \
        -parallel-testing-enabled NO -test-timeouts-enabled YES \
        -maximum-test-execution-time-allowance 300 \
        -resultBundlePath "$results/$shard.xcresult" "${selection[@]}" || status=$?
    echo "ci-ios-app: shard $shard ended with status $status after $((SECONDS - started)) s"

    # Also after a failure, for the diagnosis. The status and the mode let verify refuse this evidence.
    echo "$status" >"$evidence/$shard/xcodebuild-status"
    cp "$work/ios-scenes-mode" "$evidence/$shard/scenes-mode"
    for kind in summary tests; do
        if xcrun xcresulttool get test-results "$kind" --path "$results/$shard.xcresult" --compact \
            >"$work/ios-$kind.part"; then
            mv "$work/ios-$kind.part" "$evidence/$shard/$kind.json"
        else
            echo "ci-ios-app: no $kind from the results of shard $shard" >&2
            lost=1
        fi
    done
    if [ "$status" -ne 0 ]; then
        return "$status"
    fi
    return "$lost"
}

# The names of the review pictures. DesignScenesUITests makes each scene in both appearances.
review_pictures() {
    local scene
    for scene in 01-ios-options 05-ios-move 06-ios-folder 07-ios-vault 09-ios-stripe 10-ios-share \
        11-ios-card 12-ios-passport 13-ios-file 14-ios-keys 15-ios-request 16-ios-risk 17-ios-ssh \
        18-ios-note 19-ios-folderaccess 20-ios-vaultaccess 21-ios-list 22-ios-pull 23-ios-refresh \
        24-ios-search 25-ios-search-recents; do
        echo "$scene-dark"
        echo "$scene-light"
    done
    # The other UI suites make these once, in the appearance of the Simulator.
    printf '%s\n' one-list-waiting one-list-nothing-waits one-list-earlier-day search-largest-text \
        agents-settings
}

# The review pictures of this shard, as `21-ios-list-dark.png`. After failed UI tests it exports what
# there is. It cannot know which pictures the other shard has, so verify looks for missing ones.
phase_scenes() {
    local attachments="$work/ios-attachments" destination="$evidence/$shard/pictures" status=0
    if [ "$pictures" = 0 ]; then
        echo "ci-ios-app: a routine run (APASSY_IOS_SCENES=0) makes no pictures"
        return 0
    fi
    check_mode
    rm -rf "${work:?}/ios-attachments" "${work:?}/ios-evidence/${shard:?}/pictures"
    mkdir -p "$destination"
    if [ ! -d "$results/$shard.xcresult" ]; then
        echo "ci-ios-app: no UI test results of shard $shard, so no pictures" >&2
        return 1
    fi
    xcrun xcresulttool export attachments --path "$results/$shard.xcresult" \
        --output-path "$attachments" || status=$?
    # A failed export can still have some of the pictures.
    python3 -I - "$attachments" "$destination" "$(review_pictures)" <<'PYTHON'
import json
import re
import shutil
import sys
from pathlib import Path

source, destination, expected = Path(sys.argv[1]), Path(sys.argv[2]), set(sys.argv[3].split())
try:
    tests = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
except (OSError, ValueError) as error:
    sys.exit(f"ci-ios-app: no list of the attachments: {error}")
found = set()
problems = []
for test in tests:
    for attachment in test.get("attachments", []):
        # XCTest adds "_<index>_<UUID>.png" to the name of the attachment.
        name = attachment.get("suggestedHumanReadableName", "")
        name = re.sub(r"(_\d+_[0-9A-Fa-f-]{36})?\.png$", "", name)
        if name not in expected:
            continue
        try:
            shutil.copyfile(source / attachment["exportedFileName"], destination / f"{name}.png")
            found.add(name)
        except (OSError, KeyError) as error:
            problems.append(f"ci-ios-app: picture {name} is lost: {error!r}")
print(f"ci-ios-app: {len(found)} pictures of the design scenes in this shard")
if problems:
    sys.exit("\n".join(problems))
PYTHON
    return "$status"
}

# Every test of the sources ran and passed. xcodebuild can succeed without a test that a lost runner
# never started, so compare the results of both shards with the names in UITests, not with a fixed
# number. Each test must be in its own shard only, and the counts must agree with the tests.
# A review run must have every picture. The pictures that exist are collected also when a check fails.
phase_verify() {
    rm -rf "${work:?}/ios-design-scenes"
    python3 -I - "$app/UITests" "$evidence" "$scenes" "$pictures" "${flows_suites[*]}" \
        "$(review_pictures)" <<'PYTHON'
import json
import re
import shutil
import sys
from pathlib import Path

sources, evidence, scenes = (Path(argument) for argument in sys.argv[1:4])
mode = sys.argv[4]
flow_suites, expected_pictures = (set(argument.split()) for argument in sys.argv[5:7])
shards = ("flows", "rest")
problems = []

if mode == "1":
    scenes.mkdir(parents=True)
    collected = set()
    for shard in shards:
        for name in sorted(expected_pictures):
            picture = evidence / shard / "pictures" / f"{name}.png"
            if not picture.is_file():
                continue
            with picture.open("rb") as stream:
                if stream.read(8) != b"\x89PNG\r\n\x1a\n":
                    problems.append(f"shard {shard}: {name}.png is not a PNG file")
                    continue
            shutil.copyfile(picture, scenes / picture.name)
            collected.add(name)
    print(f"ci-ios-app: {len(collected)} of {len(expected_pictures)} pictures of the design scenes")
    if missing := sorted(expected_pictures - collected):
        problems.append("missing pictures: " + ", ".join(missing))

expected = set()
for source in sorted(sources.glob("*.swift")):
    suite = None
    for line in source.read_text(encoding="utf-8").splitlines():
        if match := re.match(r"(?:@?\w+ )*(?:class|extension|struct|enum) (\w+)", line):
            suite = match[1]
        elif match := re.match(r"\s+(?:@?\w+ )*func (test\w*)\(\)", line):
            expected.add(f"{suite}/{match[1]}")
if not expected:
    problems.append("no UI test in the sources")
if absent := sorted(flow_suites - {name.split("/")[0] for name in expected}):
    problems.append("suites of shard flows without a test in the sources: " + ", ".join(absent))


def test_cases(node):
    if node.get("nodeType") == "Test Case":
        return [(node.get("nodeIdentifier", node["name"]).removesuffix("()"), node.get("result"))]
    return [case for child in node.get("children", []) for case in test_cases(child)]


ran = {}
keys = ("totalTestCount", "passedTests", "failedTests", "skippedTests", "expectedFailures")
for shard in shards:
    folder = evidence / shard
    try:
        status = (folder / "xcodebuild-status").read_text(encoding="utf-8").strip()
        built = (folder / "scenes-mode").read_text(encoding="utf-8").strip()
        summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
        tree = json.loads((folder / "tests.json").read_text(encoding="utf-8"))
        counts = {key: summary.get(key) for key in keys}
        cases = [case for node in tree["testNodes"] for case in test_cases(node)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        problems.append(f"shard {shard}: missing or damaged evidence: {error!r}")
        continue
    if status != "0":
        problems.append(f"shard {shard}: xcodebuild ended with status {status}")
    if built != mode:
        problems.append(f"shard {shard}: ran with APASSY_IOS_SCENES={built}, but verify has {mode}")
    if not cases:
        problems.append(f"shard {shard}: no UI tests ran")
    for name, result in cases:
        assigned = "flows" if name.split("/")[0] in flow_suites else "rest"
        if shard != assigned:
            problems.append(f"{name} ran in {shard}, expected {assigned}")
        ran.setdefault(name, []).append(result)
    suites = ", ".join(sorted({name.split("/")[0] for name, _ in cases}))
    print(f"ci-ios-app: shard {shard}: {len(cases)} UI tests of {suites or 'no suite'}, {counts}")
    if counts != dict(zip(keys, (len(cases), len(cases), 0, 0, 0))):
        problems.append(f"shard {shard}: expected {len(cases)} passed tests and nothing else")
print(f"ci-ios-app: {len(ran)} UI tests ran, {len(expected)} in the sources")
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

case "${1:-}" in
core) phase_core ;;
models) phase_models ;;
app) phase_app ;;
build) phase_build ;;
ui-tests) phase_ui_tests ;;
scenes) phase_scenes ;;
verify) phase_verify ;;
*)
    echo "usage: scripts/ci-ios-app.sh core|models|app|build|ui-tests|scenes|verify" >&2
    exit 2
    ;;
esac
