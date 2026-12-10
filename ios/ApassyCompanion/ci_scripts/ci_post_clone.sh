#!/bin/bash
# Xcode Cloud post-clone hook of the iPhone app (docs/operations/xcode-cloud.md, "iPhone and
# Apple Watch Simulator tests"). It builds the two Simulator slices of the vault core that the
# Test action of the ApassyCompanion scheme links: iOS Simulator (the app, its extensions and
# the UI tests) and watchOS Simulator (the embedded Apple Watch app). The XCFramework is not
# committed, and ios/ApassyVaultKit cannot resolve without it.
#
# It acts only for the workflow "Apassy iOS tests". No secrets, signing, uploads or sudo, and no
# change to shell startup files: Rust goes to a temporary CARGO_HOME/RUSTUP_HOME.
set -euo pipefail

workflow="Apassy iOS tests"
log() { printf 'apassy-ios-tests: %s\n' "$*"; }

if [[ "${CI_WORKFLOW:-}" != "$workflow" ]]; then
  log "workflow '${CI_WORKFLOW:-}' is not '$workflow'; no work."
  exit 0
fi

# This workflow executes repository-controlled Simulator tests, including PRs.
# Never let Xcode Cloud workflow variables provision official installer trust.
unset APASSY_FIRST_PARTY_SERVICE_IDENTITIES APASSY_CONNECT_SERVICE_IDENTITY APASSY_PROVISIONED_RELEASE APASSY_WATCH_CARRIER_JSON

# A Test action clones and builds for testing, then runs the tests in a second environment
# without the source. The core is needed only in the first.
action=${CI_XCODEBUILD_ACTION:-}
case "$action" in
  test-without-building)
    log "test-without-building has no source checkout; no work."
    exit 0
    ;;
  build-for-testing | build | "") ;;
  *)
    log "action '$action' is not supported: this workflow runs Simulator tests only." >&2
    exit 1
    ;;
esac

root=${CI_PRIMARY_REPOSITORY_PATH:?apassy-ios-tests: CI_PRIMARY_REPOSITORY_PATH is not set}
project="$root/ios/ApassyCompanion/ApassyCompanion.xcodeproj"
if [[ "${CI_PROJECT_FILE_PATH:-}" != "$project" ]]; then
  log "project '${CI_PROJECT_FILE_PATH:-}' is not '$project'." >&2
  exit 1
fi
[[ -f "$root/scripts/build-ios-core.sh" && -f "$root/rust-toolchain.toml" ]] || {
  log "the checkout at $root has no scripts/build-ios-core.sh or rust-toolchain.toml." >&2
  exit 1
}

# The Rust version of the repository (rust-toolchain.toml), as GitHub CI and the macOS pilot.
rust=$(sed -n 's/^channel *= *"\([0-9][0-9.]*\)"$/\1/p' "$root/rust-toolchain.toml")
[[ "$rust" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  log "no pinned Rust version in rust-toolchain.toml." >&2
  exit 1
}

# step NAME SECONDS COMMAND...: run COMMAND in its own process group; stop the whole group
# after SECONDS (exit 124).
step() {
  local name=$1 limit=$2 status=0 begin=$SECONDS
  shift 2
  log "START $name"
  python3 -I -c '
import os, signal, subprocess, sys
limit = int(sys.argv[1])
child = subprocess.Popen(sys.argv[2:], start_new_session=True)
try:
    code = child.wait(timeout=limit)
except subprocess.TimeoutExpired:
    os.killpg(child.pid, signal.SIGKILL)
    child.wait()
    print(f"timed out after {limit} s", file=sys.stderr)
    sys.exit(124)
sys.exit(code if code >= 0 else 128 - code)
' "$limit" "$@" || status=$?
  log "END $name: exit $status, $((SECONDS - begin)) s"
  return "$status"
}

log "action ${action:-unset}, commit ${CI_COMMIT:-unknown}, Rust $rust, host $(uname -m)"

# The rustup 1.28.2 bootstrap and its SHA-256, the same as the macOS pilot
# (scripts/ci-macos-quality.sh), from the .sha256 files of the official versioned archive.
case "$(uname -m)" in
  arm64)
    host=aarch64-apple-darwin
    digest=20ef5516c31b1ac2290084199ba77dbbcaa1406c45c1d978ca68558ef5964ef5
    ;;
  x86_64)
    host=x86_64-apple-darwin
    digest=9c331076f62b4d0edeae63d9d1c9442d5fe39b37b05025ec8d41c5ed35486496
    ;;
  *)
    log "unknown host architecture $(uname -m)." >&2
    exit 1
    ;;
esac

tooling=$(mktemp -d "${TMPDIR:-/tmp}/apassy-ios-rust.XXXXXX")
export CARGO_HOME="$tooling/cargo" RUSTUP_HOME="$tooling/rustup"
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_TERM_COLOR=never CARGO_TERM_PROGRESS_WHEN=never
export CARGO_HTTP_TIMEOUT=60 CARGO_NET_RETRY=3

installer="$tooling/rustup-init"
step download-rustup 300 curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
  --max-time 120 --retry 2 -o "$installer" \
  "https://static.rust-lang.org/rustup/archive/1.28.2/$host/rustup-init"
actual=$(shasum -a 256 "$installer" | cut -d ' ' -f 1)
if [[ "$actual" != "$digest" ]]; then
  log "rustup bootstrap checksum mismatch: $actual" >&2
  exit 1
fi
chmod 700 "$installer"
step install-rustup 300 "$installer" -y --no-modify-path --profile minimal --default-toolchain none
step disable-rustup-self-update 60 rustup set auto-self-update disable
# rust-toolchain.toml lists clippy and rustfmt; install them too, so rustup never fetches
# them later without a time limit.
step install-rust 600 rustup toolchain install "$rust" --profile minimal \
  --component clippy --component rustfmt \
  --target aarch64-apple-ios-sim --target aarch64-apple-watchos-sim
export RUSTUP_TOOLCHAIN="$rust"
step rust-version 60 rustc -V

cd "$root"
step cargo-fetch 600 cargo fetch --locked
# Offline after the locked fetch, so the build uses exactly Cargo.lock. Xcode 27's strip breaks
# release proc macros; keep them unstripped. build-ios-core.sh never strips the core itself.
step build-core 1800 env CARGO_NET_OFFLINE=true CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=false \
  APASSY_CORE_PROFILE=release bash scripts/build-ios-core.sh sim watchsim

framework="$root/ios/ApassyCore/build/ApassyCore.xcframework"
for library in ios-arm64-simulator watchos-arm64-simulator; do
  [[ -f "$framework/$library/libapassy_core.a" ]] || {
    log "missing $library in $framework." >&2
    exit 1
  }
done
log "core ready: $framework (ios-arm64-simulator, watchos-arm64-simulator)"
