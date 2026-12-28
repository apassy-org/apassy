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
set -euo pipefail

fail() {
  echo "::error::ci-nextest: $*" >&2
  exit 1
}

usage() {
  echo "usage: ci-nextest.sh archive SUITE PATH | run SUITE PATH INDEX COUNT" >&2
  exit 2
}

# Tests that a macOS runner leaves out in a pull request, because the Linux slices of
# the same pull request run them. Each one is a pure function of its input or of files
# in the repository: no platform code, process, network, clock, vault, or cryptography.
# The names are exact, so a new test runs on both systems until someone adds it here.
# Keep out each test that protects secrets. scripts/tests/test_ci_nextest.py checks
# that each name exists and that its file has no platform code.
PORTABLE_ROOT_TESTS=(
  action_kind::commands_are_classified_by_hard_rules
  action_kind::unknown_commands_are_never_read
  action_kind::analysis_can_only_raise_the_kind
  action_kind::names_round_trip_and_the_more_dangerous_kind_wins
  action_kind::only_a_certain_read_is_a_read
  action_kind::neutral_flags_keep_a_read_and_other_flags_raise_it
  action_kind::git_path_global_options_keep_read_classification_precise
  action_kind::git_path_global_options_do_not_hide_writes_or_code_execution
  action_kind::git_path_global_options_do_not_hide_shell_marks_or_output_files
  action_kind::the_fallback_is_never_certain
  action_kind::a_rule_gives_a_certain_kind
  action_kind::the_analysis_can_make_a_certain_kind_uncertain
  action_kind::printing_the_environment_is_never_a_read
  analysis_replay::analysis_matches_golden_replay
  contracts::frozen_ui_types_use_snake_case_and_version_one
  contracts::credential_metadata_accepts_five_kinds_without_secrets
  contracts::credential_metadata_rejects_unknown_fields_invalid_ids_and_zero_versions
  contracts::rule_draft_accepts_covered_clauses_and_unresolved_issues
  contracts::rule_draft_rejects_uncovered_and_mismatched_clauses
  contracts::rule_draft_enforces_clause_count_usage_limit_and_issue_detail_bounds
  contracts::activation_requires_matching_confirmation_and_resolved_clauses
  contracts::agent_request_accepts_named_operations_and_registered_destinations
  contracts::agent_request_rejects_urls_sql_credentials_and_conversation
  contracts::agent_request_rejects_unsupported_kinds_and_invalid_bounds
  contracts::canonical_request_json_is_deterministic_and_is_not_a_digest
  contracts::bound_digest_rejects_invalid_lengths_and_does_not_hash
  contracts::event_and_decision_envelopes_are_bounded
  detect::every_pack_prefix_names_its_provider_variable_and_hosts
  detect::a_key_gets_the_title_and_line_of_the_mockup
  detect::a_stripe_test_key_is_a_development_key
  detect::a_value_without_a_signal_is_a_custom_credential_with_default_sources
  detect::a_dotenv_file_gives_one_item_for_each_line
  detect::a_single_key_value_line_is_one_entry
  detect::a_postgres_url_is_split_into_fields
  detect::mongodb_srv_redis_and_amqp_urls
  detect::an_otpauth_link_is_a_one_time_password
  detect::the_suggestion_form_lists_the_signal_fields
  detect::a_short_key_with_equals_is_a_raw_value_not_a_key_value_line
  detect::a_single_line_is_key_value_for_a_variable_style_key_a_provider_variable_or_export
  detect::a_multi_line_dotenv_takes_lowercase_keys_and_needs_every_line_to_be_an_assignment
)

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
if [[ "$suite" == root && "$platform" == Darwin-* && "${GITHUB_EVENT_NAME:-}" == pull_request ]]; then
  names=""
  for name in "${PORTABLE_ROOT_TESTS[@]}"; do
    names+="${names:+ | }test(=$name)"
  done
  arguments+=(-E "not (binary_id(=apassy::it) & ($names))")
  echo "Pull request on macOS: ${#PORTABLE_ROOT_TESTS[@]} portable tests run only in the Linux slices."
fi

exec cargo nextest run "${arguments[@]}"
