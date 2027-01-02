#!/usr/bin/env bash
# The UX tour of the iPhone app (ios/ApassyCompanion/UXTour): pictures and accessibility data of every
# screen in an iPhone Simulator, with synthetic data only. It proves no release; ci-ios-app.sh does.
#
#   scripts/ux-tour.sh build          # the app and the tour, into $RUNNER_TEMP/ux-tour-build.tar
#   scripts/ux-tour.sh run Suite 1/2  # run one part of a suite; evidence in $RUNNER_TEMP/ux-evidence
#
# On a disposable GitHub runner only: build writes a throwaway project into the checkout.
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" != true ]; then
    echo "ux-tour: this script changes the checkout; it runs on a GitHub Actions runner only." >&2
    exit 1
fi
cd "$(dirname "$0")/.."
work="${RUNNER_TEMP:?}"
app=ios/ApassyCompanion
products=ux-dd/Build/Products

pick_simulator() {
    xcrun simctl list devices available --json | python3 -I -c '
import json, re, sys
found = []
for runtime, devices in json.load(sys.stdin)["devices"].items():
    match = re.search(r"\.iOS-26-(\d+)$", runtime)
    for device in devices if match else []:
        if device["name"] == "iPhone 17":
            found.append((int(match[1]), device["udid"]))
if not found:
    sys.exit("ux-tour: no iPhone 17 with iOS 26")
print(max(found)[1])'
}

build() {
    if [ ! -d ios/ApassyCore/build/ApassyCore.xcframework ]; then
        APASSY_CORE_PROFILE=dev bash scripts/build-ios-core.sh sim
    fi
    # The runner has no watchOS 27 SDK: a copy of the spec without the watch, and with the tour.
    python3 -I - "$app/project.yml" "$app/ApassyCompanionTour.yml" <<'PYTHON'
import re
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    spec = stream.read()
for pattern, replacement in [
    (r"^name: ApassyCompanion\n", "name: ApassyCompanionTour\n"),
    (r"^      - target: ApassyWatch\n        embed: true\n", ""),
    (r"^  ApassyWatch:\n(?:(?:    .*)?\n)+", ""),
    (r"^  ApassyWatchNotifications:\n(?:(?:    .*)?\n)+", ""),
    (r"^      - path: UITests\n", "      - path: UITests\n      - path: UXTour\n"),
]:
    spec, count = re.subn(pattern, replacement, spec, flags=re.M)
    if count != 1:
        sys.exit(f"ux-tour: expected {pattern!r} once in project.yml, found {count}")
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    stream.write(spec)
PYTHON
    xcodegen generate --spec "$app/ApassyCompanionTour.yml"
    git restore -- "$app"
    xcodebuild build-for-testing -quiet \
        -project "$app/ApassyCompanionTour.xcodeproj" -scheme ApassyCompanion \
        -destination "platform=iOS Simulator,id=$(pick_simulator)" -derivedDataPath "$work/ux-dd" \
        COMPILER_INDEX_STORE_ENABLE=NO
    (
        cd "$work"
        paths=("$products"/*.xctestrun)
        for path in "$products"/Debug-iphonesimulator/*; do
            case "$path" in *.a | *.o | *.swiftmodule | *.dSYM) ;; *) paths+=("$path") ;; esac
        done
        COPYFILE_DISABLE=1 tar -cf ux-tour-build.tar "${paths[@]}"
    )
}

run() {
    local simulator test selection=() status=0
    tar -xpf "$work/ux-tour-build.tar" -C "$work"
    # The tests of a part are neighbours in the order of Xcode, so a test that must be last stays last.
    while IFS= read -r test; do
        selection+=("-only-testing:ApassyCompanionUITests/$1/$test")
    done < <(python3 -I - "$app/UXTour" "$1" "$2" <<'PYTHON'
import re
import sys
from pathlib import Path

folder, suite, (part, parts) = sys.argv[1], sys.argv[2], map(int, sys.argv[3].split("/"))
current, tests = None, []
for source in sorted(Path(folder).glob("*.swift")):
    for line in source.read_text(encoding="utf-8").splitlines():
        if match := re.match(r"(?:@?\w+ )*(?:class|extension|struct|enum) (\w+)", line):
            current = match[1]
        elif (match := re.match(r"\s+func (test\w*)\(\)", line)) and current == suite:
            tests.append(match[1])
tests.sort()
chosen = tests[len(tests) * (part - 1) // parts : len(tests) * part // parts]
print(f"ux-tour: {suite} {part}/{parts}: {len(chosen)} of {len(tests)} tests", file=sys.stderr)
print("\n".join(chosen))
PYTHON
    )
    if [ "${#selection[@]}" -eq 0 ]; then
        echo "ux-tour: no tests in $1 $2" >&2
        return 1
    fi
    simulator=$(pick_simulator)
    xcrun simctl bootstatus "$simulator" -b
    xcrun simctl status_bar "$simulator" override --time 09:41 --batteryState charged --batteryLevel 100 \
        --wifiBars 3 --cellularBars 4
    xcrun simctl install "$simulator" "$work/$products/Debug-iphonesimulator/ApassyCompanion.app"
    xcodebuild test-without-building -xctestrun "$(ls "$work/$products"/*.xctestrun)" \
        -destination "platform=iOS Simulator,id=$simulator" -derivedDataPath "$work/ux-dd-run" \
        -parallel-testing-enabled NO -test-timeouts-enabled YES \
        -maximum-test-execution-time-allowance 600 \
        -resultBundlePath "$work/ux.xcresult" "${selection[@]}" || status=$?
    mkdir -p "$work/ux-evidence"
    xcrun xcresulttool get test-results tests --path "$work/ux.xcresult" --compact >"$work/ux-evidence/tests-$1-${2%/*}.json"
    xcrun xcresulttool export attachments --path "$work/ux.xcresult" --output-path "$work/ux-attachments"
    python3 -I - "$work/ux-attachments" "$work/ux-evidence" <<'PYTHON'
import json
import re
import shutil
import sys
from pathlib import Path

source, destination = Path(sys.argv[1]), Path(sys.argv[2])
count = 0
for test in json.loads((source / "manifest.json").read_text(encoding="utf-8")):
    for attachment in test.get("attachments", []):
        name = attachment.get("suggestedHumanReadableName", "")
        match = re.match(r"(.+?)_\d+_[0-9A-Fa-f-]{36}\.(png|json)$", name)
        if match and ("~" in match[1] or match[1].startswith("missed-")):
            shutil.copyfile(source / attachment["exportedFileName"], destination / f"{match[1]}.{match[2]}")
            count += 1
print(f"ux-tour: {count} files of evidence")
PYTHON
    return "$status"
}

case "${1:-}" in
build) build ;;
run)
    shift
    run "$@"
    ;;
*)
    echo "usage: scripts/ux-tour.sh build | run Suite 1/2" >&2
    exit 2
    ;;
esac
