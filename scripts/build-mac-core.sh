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
target=aarch64-apple-darwin
args=(--locked -p apassy-mac-core --lib --target "$target")
if [[ "$profile" == release ]]; then
    args+=(--release)
fi

log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo rustc --color never "${args[@]}" -- --print native-static-libs 2>&1 | tee "$log"
flags=$(sed -n 's/^note: native-static-libs: //p' "$log")
if [[ -z "$flags" ]]; then
    echo "Rust did not report native-static-libs." >&2
    exit 1
fi

core=crates/apassy-mac-core
mkdir -p "$core/build"
cp "$CARGO_TARGET_DIR/$target/$profile/libapassy_mac_core.a" "$core/build/"
cp "$core/include/apassy_mac_core.h" "$core/include/module.modulemap" "$core/build/"
printf '%s\n' "$flags" > "$core/build/link-flags.txt"
