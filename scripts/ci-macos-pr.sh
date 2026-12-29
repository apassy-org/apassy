#!/usr/bin/env bash
# The macOS Rust checks of a ready pull request, on one runner.
#
#   APASSY_PR_ROOT=true|false APASSY_PR_MACOS=true|false bash scripts/ci-macos-pr.sh
#
# The values are the groups `rust` and `macos` of scripts/ci_apple_changes.py. Any value
# but `false`, also an empty one, runs the checks of that group.
#
# Linux runs all portable tests of the same pull request. This script runs the tests that
# need macOS: the sandbox, the Keychain, the native helpers, the browser caller, and the
# clipboard. main and manual runs do not use it: they run the whole suite on macOS
# (scripts/ci-nextest.sh) and all checks of the job macos.
#
# The tests build without the feature `desktop`, the egui window: 30% of the root package.
# The Mac app does not ship it. Linux tests it in each pull request, and main on macOS. That
# includes the tests with a `desktop` gate in the modules below, such as native_auth_cancel::gate.
#
# Costly checks of a narrow area run only when the pull request changes that area. That
# needs the merge commit and its parents (actions/checkout with fetch-depth: 2). Without
# them, every check runs. The workflow installs Rust 1.97.0 with Clippy and cargo-nextest,
# and runs `cargo fetch --locked` first. bash 3.2 must be able to run this file.
set -euo pipefail

fail() {
  echo "::error::ci-macos-pr: $*" >&2
  exit 1
}

# Test name prefixes (module::test) of the library that depend on macOS code. Plain text
# only: scripts/tests/test_ci_macos_pr.py checks that each prefix finds a test, and that
# each test with a macOS-only `cfg` in src/ and tests/ is selected.
LIB_TESTS=(
  # Signed helpers, their identity checks, Keychain and Touch ID commands, session lock.
  native::
  connect::device_key::
  connect::key_file::
  harden::
  paths::
  # The browser check, the native messaging host, and the socket of the app.
  browser::caller::
  browser::install::
  browser::wire::
  cli::browser::
  clipboard::
  # The sandbox rule of a run, and captures that must not reach the Keychain or protected files.
  broker::agent_items::
  broker::approvals::tests::macos_
  broker::model_server::tests::build_app_ships_the_local_checkpoint_
  broker::model_server::tests::launch_agents_
  broker::proxy::network::
  # Host code that only the Mac app has.
  host::auto_lock::
  host::browser::service_tests::
  host::engine::
  host::notices::
  host::owner_cli::
  host::session::
  host::settings::mac::
  host::sync::open::
  host::tools::
  host::update::
  node::tests::a_backup_records_
  node::tests::a_vault_switch_records_
  sync::cloud::
  sync::folder::
  # The bash 3.2 of macOS.
  cli::completions::tests::the_documented_bash_line_works_in_the_bash_of_macos
)

# The same for the integration test program (tests/it.rs).
IT_TESTS=(
  # sandbox-exec with the product profile, and the network rule of a run.
  isolation_profile::
  agent_run::a_placeholder_variable_gets_a_placeholder_and_the_run_proxy
  run_proxy::a_client_that_ignores_the_trust_file_
  run_proxy::curl_gets_the_real_value_only_at_the_service
  run_proxy::on_macos_
  agent_path::sandboxed_adapter_uses_broker_but_cannot_read_vault
  # Folder names as macOS has them.
  folder_sync::status_reports_duplicates_and_names
  # The real Swift helper and notifier, and the cancel of a native prompt.
  native_helper::
  native_auth_cancel::
)

# These build the Swift browser guard. They run when its code or its callers change.
GUARD_TESTS=(browser_passkeys::)

# The features of apassy in the tests of the C interface (crates/apassy-mac-core/Cargo.toml).
# With the same ones here, one compiled library serves both.
FEATURES=apassy/host,apassy/vault,apassy/insecure-test-kdf,apassy/test-clipboard

# The C interface: the bridge of the platform services, the session, and the browser.
FFI_SMOKE=(ffi_browser ffi_platform ffi_session)

[[ $# -eq 0 ]] || fail "this script takes no arguments"
[[ "$(uname -s)" == Darwin ]] || fail "these checks need macOS"
[[ "${GITHUB_EVENT_NAME:-}" == pull_request ]] ||
  fail "only for pull requests; main and manual runs use the full checks"
root_group="${APASSY_PR_ROOT:-}"
macos_group="${APASSY_PR_MACOS:-}"
[[ "$root_group" != false || "$macos_group" != false ]] ||
  fail "no group is selected, so nothing would be checked"

cd "$(dirname "${BASH_SOURCE[0]}")/.."

guard=false
watch=false
helper=false
ffi=none # none, smoke, or all
ffi_tests=()

select_everything() {
  guard=true
  watch=true
  helper=true
  ffi=all
}

ffi_smoke() {
  [[ "$ffi" == all ]] || ffi=smoke
}

# The tests of one area: ffi_NAME.rs and ffi_NAME_*.rs. Without one, all of them run.
ffi_area() {
  local file found=false
  for file in "crates/apassy-mac-core/tests/ffi_$1.rs" "crates/apassy-mac-core/tests/ffi_$1"_*.rs; do
    [[ -f "$file" ]] || continue
    file="${file##*/}"
    ffi_tests+=("${file%.rs}")
    found=true
  done
  if [[ "$found" == true ]]; then ffi_smoke; else ffi=all; fi
}

select_for() {
  local path="$1" name
  case "$path" in
    # git quotes a path with unusual characters, so the rules below cannot read it.
    '"'*)
      select_everything
      return
      ;;
    # A build file, or the checks themselves: try each kind of check. For the C interface,
    # smoke tests do, because its code did not change.
    scripts/ci-macos-pr.sh | .github/workflows/ci.yml | .config/nextest.toml | Cargo.toml | */Cargo.toml | Cargo.lock | build.rs | */build.rs | rust-toolchain | \
      rust-toolchain.toml | .cargo/*)
      guard=true
      watch=true
      helper=true
      ffi_smoke
      ;;
  esac
  case "$path" in
    native/ApassyBrowserGuard/* | src/browser/* | src/bin/apassy-browser-host.rs | \
      tests/browser_passkeys.rs)
      guard=true
      ;;
  esac
  case "$path" in
    native/ApassyHelper/*) helper=true ;;
  esac
  case "$path" in
    # SQLCipher with CommonCrypto, and the calls of the Watch.
    ios/ApassyCore/* | src/vault/*) watch=true ;;
  esac
  case "$path" in
    crates/apassy-mac-core/Cargo.toml) ;; # a build file, above
    crates/apassy-mac-core/src/ops/mod.rs | crates/apassy-mac-core/include/*) ffi_smoke ;;
    crates/apassy-mac-core/src/ops/multi_vault_tests.rs) ffi_area multi_vault ;;
    crates/apassy-mac-core/src/ops/items.rs)
      ffi_area item_edit
      ffi_area open_vault
      ;;
    crates/apassy-mac-core/src/ops/*)
      name="${path#crates/apassy-mac-core/src/ops/}"
      name="${name%%/*}"
      name="${name%.rs}"
      ffi_area "$name"
      if [[ "$name" == devices ]]; then ffi_area sync; fi
      ;;
    crates/apassy-mac-core/tests/ffi_*.rs)
      name="${path##*/ffi_}"
      ffi_area "${name%.rs}"
      ;;
    crates/apassy-mac-core/src/command.rs | crates/apassy-app/src/argv.rs | crates/apassy-app/src/owner.rs)
      ffi_area cli
      ;;
    crates/apassy-mac-core/src/*.rs) ffi_smoke ;;
    # Shared test code, contract examples, and every new place.
    crates/apassy-mac-core/* | docs/contracts/mac-core-v1/fixtures/*) ffi=all ;;
    # Security code behind the C interface.
    src/native/* | src/browser/* | src/clipboard.rs | src/connect/device_key.rs | \
      src/connect/key_file.rs | src/host/session.rs | src/host/unlock.rs)
      ffi_smoke
      ;;
  esac
}

# HEAD^2 exists only when HEAD is the merge commit of the pull request. For any other
# commit, HEAD^1 would hide the earlier commits of the branch.
if git rev-parse --verify --quiet 'HEAD^2^{commit}' >/dev/null &&
  changed="$(git diff --name-only --no-renames --no-relative --no-ext-diff 'HEAD^1' HEAD --)"; then
  while IFS= read -r path; do
    [[ -z "$path" ]] || select_for "$path"
  done <<<"$changed"
else
  echo "::warning::ci-macos-pr: cannot compare HEAD with the base of the pull request; every check runs"
  select_everything
fi
echo "Groups: root=${root_group:-unset} macos=${macos_group:-unset}"
echo "Checks by changed files: guard=$guard helper=$helper watch=$watch ffi=$ffi"

run() {
  printf '+ %s\n' "$*"
  "$@"
}

# nextest fails when a selection has no test, also without the option.
nextest() {
  run cargo +1.97.0 nextest run --profile ci --offline --locked --no-tests fail "$@"
}

join() {
  local IFS='|'
  printf '%s' "$*"
}

if [[ "$macos_group" != false ]]; then
  if [[ "$helper" == true ]]; then
    run xcrun --sdk macosx swiftc -typecheck -swift-version 5 -warnings-as-errors native/ApassyHelper/*.swift
  fi
  # The only crate with the system calls of a suspended start. One test at a time: a test
  # counts the descriptors that other children inherit.
  run cargo +1.97.0 clippy --offline --locked -p apassy-spawn --all-targets -- \
    -D warnings -D clippy::undocumented_unsafe_blocks -D unsafe_op_in_unsafe_fn
  nextest -p apassy-spawn --test-threads 1
fi

# The test programs of the C interface to run.
ffi_programs=()
if [[ "$macos_group" != false && "$ffi" != none ]]; then
  if [[ "$ffi" == all ]]; then
    for file in crates/apassy-mac-core/tests/ffi_*.rs; do
      file="${file##*/}"
      ffi_programs+=("${file%.rs}")
    done
  else
    while IFS= read -r name; do
      ffi_programs+=("$name")
    done < <(printf '%s\n' "${FFI_SMOKE[@]}" ${ffi_tests[@]+"${ffi_tests[@]}"} | LC_ALL=C sort -u)
  fi
fi
ffi_targets=()
for name in ${ffi_programs[@]+"${ffi_programs[@]}"}; do ffi_targets+=(--test "$name"); done

if [[ "$root_group" != false ]]; then
  if [[ "$guard" == true ]]; then IT_TESTS+=("${GUARD_TESTS[@]}"); fi
  packages=(-p apassy)
  filter="(binary_id(=apassy) & test(/^($(join "${LIB_TESTS[@]}"))/)) | (binary_id(=apassy::it) & test(/^($(join "${IT_TESTS[@]}"))/)) | binary_id(=apassy::bin/apassy-sandbox)"
  if [[ ${#ffi_targets[@]} -gt 0 ]]; then
    # In the same command, so that Cargo compiles apassy once for both.
    packages+=(-p apassy-mac-core)
    filter+=" | package(=apassy-mac-core)"
  fi
  # Cargo also builds the programs that the integration tests start. No examples, and no
  # test programs of the other binaries. Six at a time: these tests start sandboxes and
  # wait for processes, sockets and files.
  NEXTEST_TEST_THREADS=6 \
    nextest "${packages[@]}" --features "$FEATURES" --lib --bin apassy-sandbox --test it \
    ${ffi_targets[@]+"${ffi_targets[@]}"} -E "$filter"
fi

if [[ "$macos_group" != false ]]; then
  if [[ "$watch" == true ]]; then
    # Only this package, so that no other one turns on OpenSSL.
    APASSY_TEST_WATCH_CIPHER_PROVIDER=commoncrypto \
      nextest -p apassy-core --no-default-features --test watch_flow
  fi
  if [[ "$root_group" == false && ${#ffi_targets[@]} -gt 0 ]]; then
    nextest -p apassy-mac-core --lib "${ffi_targets[@]}"
  fi
fi
