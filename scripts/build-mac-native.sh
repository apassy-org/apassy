#!/bin/bash
# Build the native Mac window (ADR 0050): the Rust desktop backend as a static library
# (crates/apassy-desktop-core), then macos/ApassyMac/build/Apassy Preview.app.
#
#   scripts/build-mac-native.sh              # release backend, Release app
#   APASSY_CORE_PROFILE=dev scripts/build-mac-native.sh
#   APASSY_MAC_SCHEME=Apassy scripts/build-mac-native.sh
#                                            # the shipped app, macos/ApassyMac/build/Apassy.app
#                                            # (com.wydrox.apassy, executable `apassy`), signed
#                                            # ad hoc: scripts/build-app.sh takes its executable
#   APASSY_MAC_CONFIGURATION=Debug APASSY_CORE_PROFILE=dev scripts/build-mac-native.sh
#                                            # a Debug app on the real backend: its snapshot
#                                            # (-ApassySnapshot) and self-test (-ApassySelfTest)
#
# A dev backend honors APASSY_DEBUG_DATA_DIR (src/paths.rs): use it to try the window on a
# synthetic vault. A release backend opens the owner's real data folder, so the window
# starts only while the egui Apassy app is closed. The app is signed ad hoc: no Touch ID
# helper and no Keychain unlock yet; the passphrase works.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

profile=${APASSY_CORE_PROFILE:-release}
scheme=${APASSY_MAC_SCHEME:-ApassyMac}
configuration=${APASSY_MAC_CONFIGURATION:-Release}
case "$configuration" in
    Release | Debug) ;;
    *) echo "build-mac-native: APASSY_MAC_CONFIGURATION must be Release or Debug" >&2; exit 2 ;;
esac
case "$scheme" in
    ApassyMac) product="Apassy Preview" ;;
    Apassy) product=Apassy ;;
    *) echo "build-mac-native: APASSY_MAC_SCHEME must be ApassyMac or Apassy" >&2; exit 2 ;;
esac
dir=$([ "$profile" = dev ] && echo debug || echo "$profile")
target=aarch64-apple-darwin
export MACOSX_DEPLOYMENT_TARGET=15.0
# Only for the --target crates and the build scripts, not the host proc-macros: see the wrapper.
export RUSTC_WRAPPER="$root/scripts/rustc-target-deployment.sh"
app="$root/macos/ApassyMac"
out="$app/build"
mkdir -p "$out"

target_dir=$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
# rustc prints the system libraries of a static library only when it links it: touch the
# crate so that the line is there on every run.
touch crates/apassy-desktop-core/src/lib.rs
cargo rustc -p apassy-desktop-core --locked --profile "$profile" --target "$target" \
    --crate-type staticlib -- --print native-static-libs 2>"$out/rustc.log" || {
    cat "$out/rustc.log" >&2
    exit 1
}
libs=$(sed -n 's/.*native-static-libs: //p' "$out/rustc.log" | tail -1)
[ -n "$libs" ] || { echo "build-mac-native: rustc printed no native-static-libs" >&2; exit 1; }
cp "$target_dir/$target/$dir/libapassy_desktop.a" "$out/libapassy_desktop.a"

# A dev backend honors APASSY_DEBUG_DATA_DIR: the self-test needs one (SelfTest.swift).
conditions=APASSY_FFI
[ "$profile" = dev ] && conditions="$conditions APASSY_DEV_CORE"
cat >"$out/Native.generated.xcconfig" <<XCCONFIG
// Written by scripts/build-mac-native.sh. Do not edit.
OTHER_LDFLAGS = \$(inherited) \$(PROJECT_DIR)/build/libapassy_desktop.a $libs
SWIFT_INCLUDE_PATHS = \$(inherited) \$(PROJECT_DIR)/../../crates/apassy-desktop-core/include
SWIFT_ACTIVE_COMPILATION_CONDITIONS = \$(inherited) $conditions
XCCONFIG

xcodebuild -project "$app/ApassyMac.xcodeproj" -scheme "$scheme" -configuration "$configuration" \
    -derivedDataPath "$out/DerivedData" build | tail -1
rm -rf "${out:?}/$product.app"
cp -R "$out/DerivedData/Build/Products/$configuration/$product.app" "$out/"
echo "build-mac-native: $out/$product.app ($configuration, $profile backend)"
