#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

profile=${1:-debug}
if [[ $# -gt 1 || ( "$profile" != debug && "$profile" != release ) ]]; then
    echo "Usage: $0 [debug|release]" >&2
    exit 2
fi

export MACOSX_DEPLOYMENT_TARGET=26.0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export APASSY_MAC_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || true)"
export APASSY_BUILD_COMMIT APASSY_BUILD_DATE
target=aarch64-apple-darwin
host_features=host,vault
core=crates/apassy-mac-core
output=${APASSY_MAC_CORE_BUILD_DIR:-"$core/build"}
mkdir -p "$output"

debug_clipboard=0
if [[ "$profile" == debug ]]; then
    sdk=$(xcrun --sdk macosx --show-sdk-path)
    xcrun --sdk macosx swiftc -sdk "$sdk" -O -swift-version 5 -warnings-as-errors \
        -D APASSY_HELPER_DEBUG_CLIPBOARD -target "arm64-apple-macos$MACOSX_DEPLOYMENT_TARGET" \
        -framework AppKit -framework LocalAuthenticationEmbeddedUI \
        -o "$output/apassy-helper" native/ApassyHelper/*.swift
    debug_clipboard=1
fi

args=(--locked -p apassy-mac-core --lib --target "$target")
if [[ "$profile" == release ]]; then
    args+=(--release)
    # Release builds must exclude the test features, including through dependencies.
    features=$(cargo tree --locked -p apassy-mac-core -p apassy --features "$host_features" \
        --target "$target" -e normal,build,features -i apassy)
    if ! grep -Fq 'apassy feature "host"' <<<"$features"; then
        echo "Cargo did not report the apassy host feature." >&2
        exit 1
    fi
    if grep -Eq 'apassy feature "(test-clipboard|insecure-test-kdf)"' <<<"$features"; then
        echo "The Mac release build includes a test feature." >&2
        exit 1
    fi
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
# Both Cargo commands build apassy. Keep its compile-time environment the same.
APASSY_MAC_DEBUG_CLIPBOARD="$debug_clipboard" cargo rustc --color never "${args[@]}" \
    -- --print native-static-libs 2>&1 | tee "$log"
flags=$(sed -n 's/^note: native-static-libs: //p' "$log")
if [[ -z "$flags" ]]; then
    echo "Rust did not report native-static-libs." >&2
    exit 1
fi

cp "$CARGO_TARGET_DIR/$target/$profile/libapassy_mac_core.a" "$output/"
cp "$core/include/apassy_mac_core.h" "$core/include/module.modulemap" "$output/"
printf '%s\n' "$flags" > "$output/link-flags.txt"

helpers=(apassy-mcp apassy-hook apassy-sandbox)
helper_args=(--locked -p apassy --features "$host_features" --target "$target")
if [[ "$profile" == release ]]; then
    helper_args+=(--release)
    helpers+=(apassy-browser-host)
fi
for helper in "${helpers[@]}"; do
    helper_args+=(--bin "$helper")
done
APASSY_MAC_DEBUG_CLIPBOARD="$debug_clipboard" cargo build "${helper_args[@]}"
for helper in "${helpers[@]}"; do
    install -m 0755 "$CARGO_TARGET_DIR/$target/$profile/$helper" "$output/$helper"
done
