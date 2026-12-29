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
APASSY_MAC_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || true)"
export APASSY_MAC_COMMIT
export APASSY_BUILD_COMMIT APASSY_BUILD_DATE
target=aarch64-apple-darwin
host_features=host,vault
core=crates/apassy-mac-core
output=${APASSY_MAC_CORE_BUILD_DIR:-"$core/build"}
mkdir -p "$output"

# Debug builds in GitHub CI run this script several times, also from Xcode, and start from a
# cache (.github/actions/apple-build-cache). Xcode sets SDKROOT, which makes Cargo run the
# C build scripts again. Without it, rustc and cc find the same SDK with xcrun.
ci_debug=0
if [[ "${GITHUB_ACTIONS:-}" == true && "$profile" == debug ]]; then
    ci_debug=1
    unset SDKROOT
fi

# Everything that shapes the Debug helper: its flags, the compiler, the SDK and the sources.
helper_identity() {
    {
        printf '%s\n' "${helper_flags[@]}"
        xcrun --sdk macosx swiftc --version
        xcrun --sdk macosx --show-sdk-build-version
        shasum -a 256 native/ApassyHelper/*.swift
    } | shasum -a 256 | cut -d ' ' -f 1
}

debug_clipboard=0
if [[ "$profile" == debug ]]; then
    sdk=$(xcrun --sdk macosx --show-sdk-path)
    helper_flags=(-sdk "$sdk" -O -swift-version 5 -warnings-as-errors
        -D APASSY_HELPER_DEBUG_CLIPBOARD -target "arm64-apple-macos$MACOSX_DEPLOYMENT_TARGET"
        -framework AppKit -framework LocalAuthenticationEmbeddedUI)
    helper="$output/apassy-helper"
    stamp="$helper.stamp"
    identity=
    if [[ "$ci_debug" == 1 ]]; then
        identity=$(helper_identity)
    fi
    # The stamp also has the hash of the program, so a damaged or replaced one is built again.
    if [[ -n "$identity" && -x "$helper" && -f "$stamp" &&
        "$(cat "$stamp")" == "$identity $(shasum -a 256 <"$helper")" ]]; then
        echo "build-mac-core: the Debug helper is up to date"
    else
        rm -f "$stamp"
        xcrun --sdk macosx swiftc "${helper_flags[@]}" -o "$helper" native/ApassyHelper/*.swift
        if [[ -n "$identity" ]]; then
            printf '%s\n' "$identity $(shasum -a 256 <"$helper")" >"$stamp"
        fi
    fi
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
if [[ "$profile" == release ]]; then
    helper_args=(--locked -p apassy --features "$host_features" --target "$target" --release)
    helpers+=(apassy-browser-host)
else
    # With apassy-mac-core selected too, Cargo gives the shared dependencies the features of
    # the command above, and reuses its apassy library. Without it, it compiles a second one.
    helper_args=(--locked -p apassy-mac-core -p apassy
        --features "apassy/${host_features//,/,apassy/}" --target "$target")
fi
for helper in "${helpers[@]}"; do
    helper_args+=(--bin "$helper")
done
APASSY_MAC_DEBUG_CLIPBOARD="$debug_clipboard" cargo build "${helper_args[@]}"
for helper in "${helpers[@]}"; do
    install -m 0755 "$CARGO_TARGET_DIR/$target/$profile/$helper" "$output/$helper"
done
