#!/usr/bin/env bash
# Compile the Rust tests of a CI suite once, and run slices of them on other runners.
#
#   bash scripts/ci-nextest.sh archive SUITE PATH
#   bash scripts/ci-nextest.sh run     SUITE PATH INDEX COUNT
#
# SUITE is `root` (the apassy package, all features and targets) or `relay`
# (apassy-relay and apassy-core, default features). PATH is an absolute .tar.zst path
# under RUNNER_TEMP. INDEX counts from 1.
#
# The tests hold absolute paths from compile time (CARGO_BIN_EXE_*,
# CARGO_TARGET_TMPDIR, CARGO_MANIFEST_DIR). So `run` extracts the archive to the same
# `target` of the same checkout path, and never compiles. The archive holds a receipt:
# suite, commit, platform, workspace path, and nextest version. `run` stops before the
# first test when one of them differs. The receipt finds mistakes, not attacks: use
# only an archive that the same workflow run made.
#
# Every run executes the whole suite. A pull request makes no archive on macOS:
# scripts/ci-macos-pr.sh runs its macOS tests.
set -euo pipefail

fail() {
  echo "::error::ci-nextest: $*" >&2
  exit 1
}

usage() {
  echo "usage: ci-nextest.sh archive SUITE PATH | run SUITE PATH INDEX COUNT" >&2
  exit 2
}

[[ $# -ge 1 ]] || usage
mode="$1"
case "$mode" in
  archive) [[ $# -eq 3 ]] || usage ;;
  run) [[ $# -eq 5 ]] || usage ;;
  *) usage ;;
esac
suite="$2"
archive="$3"

case "$suite" in
  root) selection=(--all-features --all-targets) ;;
  relay) selection=(-p apassy-relay -p apassy-core) ;;
  *) fail "unknown suite '$suite' (root or relay)" ;;
esac

[[ -n "${RUNNER_TEMP:-}" ]] || fail "RUNNER_TEMP is not set"
case "$archive" in
  *..*) fail "the archive path must not contain '..': $archive" ;;
  "${RUNNER_TEMP%/}"/*.tar.zst) ;;
  *) fail "the archive must be an absolute .tar.zst path under RUNNER_TEMP: $archive" ;;
esac

# These move the build output, so the paths inside the tests would not match.
for name in CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR CARGO_BUILD_TARGET; do
  [[ -z "${!name:-}" ]] || fail "$name is set; the tests need the default target directory"
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
[[ ! -L target ]] || fail "$root/target is a symbolic link"

receipt=target/apassy-ci-nextest/receipt.txt
commit="$(git rev-parse HEAD)" || fail "cannot read the commit of $root"
platform="$(uname -s)-$(uname -m)"
nextest="$(cargo nextest --version)" || fail "cargo-nextest does not run"
expected="suite=$suite
commit=$commit
platform=$platform
workspace=$root
nextest=${nextest%%$'\n'*}"

if [[ "$mode" == archive ]]; then
  mkdir -p "$(dirname "$receipt")" "$(dirname "$archive")"
  printf '%s\n' "$expected" >"$receipt"
  rm -f "$archive"
  work="$(mktemp -d "${RUNNER_TEMP%/}/ci-nextest.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  cat >"$work/nextest.toml" <<'TOML'
[profile.default]
archive.include = [
  { path = "apassy-ci-nextest/receipt.txt", relative-to = "target", on-missing = "error" },
]
TOML
  cargo nextest archive --offline --locked "${selection[@]}" \
    --tool-config-file "apassy-ci:$work/nextest.toml" --archive-file "$archive"
  [[ -s "$archive" ]] || fail "cargo-nextest made no archive at $archive"
  ls -lh "$archive"
  exit 0
fi

index="$4"
count="$5"
[[ "$index" =~ ^[1-9][0-9]{0,2}$ && "$count" =~ ^[1-9][0-9]{0,2}$ ]] ||
  fail "INDEX and COUNT must be whole numbers from 1: $index/$count"
((index <= count)) || fail "INDEX $index is larger than COUNT $count"
[[ -s "$archive" ]] || fail "no archive at $archive"

# Files of another build could hide a file that the archive lacks.
if [[ -e target ]] && [[ ! -d target || -n "$(ls -A target)" ]]; then
  fail "$root/target is not empty; run the archive in a fresh checkout without a restored build cache"
fi
# Cargo makes this directory (CARGO_TARGET_TMPDIR) when it builds; the archive lacks it.
mkdir -p target/tmp

# Extract, but start no test program, so that the receipt is checked first. This is the
# only extraction: `nextest run` below reads the metadata files that it leaves.
status=0
cargo nextest list --archive-file "$archive" --extract-to "$root" --extract-overwrite \
  --list-type binaries-only >/dev/null || status=$?
if [[ -f "$receipt" ]]; then
  actual="$(cat "$receipt")"
  if [[ "$actual" != "$expected" ]]; then
    printf 'archive:\n%s\n\nthis runner:\n%s\n' "$actual" "$expected" >&2
    fail "the archive does not match this checkout"
  fi
fi
if ((status != 0)); then
  echo "::error::ci-nextest: cannot extract $archive (exit $status)" >&2
  exit "$status"
fi
[[ -f "$receipt" ]] || fail "the archive has no receipt; make it with 'ci-nextest.sh archive'"

# Without --binaries-metadata, nextest would compile the tests.
binaries=target/nextest/binaries-metadata.json
metadata=target/nextest/cargo-metadata.json
for file in "$binaries" "$metadata"; do
  [[ -s "$file" ]] || fail "the archive has no $file"
done

arguments=(--profile ci --binaries-metadata "$binaries" --cargo-metadata "$metadata"
  --target-dir-remap "$root/target" --partition "slice:$index/$count")

exec cargo nextest run "${arguments[@]}"
