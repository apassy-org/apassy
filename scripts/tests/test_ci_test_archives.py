"""CI builds each partitioned test suite once, and a pull request runs only the jobs it needs.

Evaluates the conditions of ci.yml. No network, no build.
"""
from pathlib import Path
import re
import subprocess
import sys
import unittest

from test_ci_apple_workflow import (CI, FULL_MACOS, PRODUCERS, SELECTED, all_runs, code, condition, context, evaluate,
                                    field, runs, step_runs)
from test_ci_release_workflow import job, step

# Consumer: suite, artifact, matrix key and values, the slice argument, the number of slices.
SUITES = {
    'tests': ('root', 'nextest-root-linux', 'shard', [0, 1, 2, 3], '"$((TEST_SHARD + 1))"', 4),
    'tests-macos': ('root', 'nextest-root-macos', 'shard', [0, 1], '"$((TEST_SHARD + 1))"', 2),
    'relay': ('relay', 'nextest-relay-linux', 'slice', [1, 2], '"$SLICE"', 2),
}
RUN_STEP = {'tests': 'Run test group', 'tests-macos': 'Run test group',
            'relay': 'Run the relay and iPhone vault core tests'}
# reuse-pr has no condition: every run has it.
JOBS = [name for name in re.findall(r'^  ([a-z0-9-]+):\n', CI.split('\njobs:\n')[1], re.M) if name != 'reuse-pr']


class SelectionTests(unittest.TestCase):
    def test_the_selector_prints_every_output_that_the_workflow_reads(self):
        # Without its arguments, the script cannot judge the change and selects everything.
        script = Path(__file__).parents[1] / 'ci_apple_changes.py'
        lines = subprocess.run([sys.executable, str(script)], check=True, capture_output=True, text=True).stdout
        read = set(re.findall(r'steps\.apple-paths\.outputs\.(\w+)', CI))
        self.assertEqual(read, {'mac', 'ios', 'full', *SELECTED})
        self.assertEqual(sorted(lines.splitlines()), sorted(f'{name}=true' for name in read))

    def test_a_pull_request_skips_exactly_the_jobs_it_does_not_need(self):
        before = {name for name in JOBS if runs(name, context('pull_request', draft=False, mac=True, ios=True))}
        self.assertLessEqual(set().union(*SELECTED.values()), before)
        for output, jobs in SELECTED.items():
            values = context('pull_request', draft=False, mac=True, ios=True, skip=[output])
            with self.subTest(output=output):
                self.assertEqual(before - {name for name in JOBS if runs(name, values)}, jobs)
        # Either of two outputs selects the job macos.
        values = context('pull_request', draft=False, mac=True, ios=True, skip=['rust', 'macos'])
        self.assertEqual(before - {name for name in JOBS if runs(name, values)}, SELECTED['rust'] | {'macos'})

    def test_portable_and_audit_always_run_on_a_pull_request(self):
        for draft in (True, False):
            values = context('pull_request', draft=draft, skip=SELECTED, full=False)
            self.assertEqual({name for name in JOBS if runs(name, values)},
                             {'portable', 'audit'})

    def test_a_missing_output_or_a_failed_lookup_runs_the_job(self):
        for result in ('success', 'failure'):
            values = context('pull_request', draft=False, result=result)
            values.update({f'needs.reuse-pr.outputs.{name}-changed': '' for name in SELECTED})
            for jobs in SELECTED.values():
                # linux-vault-verify has no `if`, so GitHub skips it after a failed reuse-pr.
                for name in jobs - ({'linux-vault-verify'} if result == 'failure' else set()):
                    self.assertTrue(runs(name, values), name)
            self.assertTrue(runs('macos', values))

    def test_other_events_ignore_the_selection(self):
        for event in ('push', 'workflow_dispatch'):
            for jobs in SELECTED.values():
                for name in jobs:
                    self.assertTrue(runs(name, context(event, skip=SELECTED)), name)
        for jobs in SELECTED.values():
            for name in jobs:
                self.assertFalse(runs(name, context('push', reuse='true')), name)

    def test_main_reuses_no_macos_result(self):
        """A pull request runs a short macOS check, so its evidence covers the Linux jobs only."""
        values = context('push', reuse='true', skip=SELECTED)
        self.assertEqual({name for name in JOBS if runs(name, values)}, FULL_MACOS)

    def test_only_a_full_run_of_a_ready_pull_request_records_evidence(self):
        for name in ('Record the actual synthetic merge tree', 'Save PR tree evidence'):
            text = step(job(CI, 'reuse-pr'), name)
            for values, expected in ((context('pull_request', draft=False), True),
                                     (context('pull_request', draft=False, full=False), False),
                                     (context('pull_request', draft=True), False), (context('push'), False)):
                self.assertEqual(step_runs(text, values), expected)
            values = context('pull_request', draft=False)
            values['steps.apple-paths.outputs.full'] = ''
            self.assertFalse(step_runs(text, values))


class ArchiveTests(unittest.TestCase):
    def test_a_build_that_did_not_succeed_skips_its_tests(self):
        for name, producer in PRODUCERS.items():
            for result in ('success', 'failure', 'cancelled', 'skipped'):
                for lookup in ('success', 'failure'):
                    values = {**context('push', result=lookup), f'needs.{producer}.result': result}
                    with self.subTest(name=name, result=result, lookup=lookup):
                        self.assertEqual(bool(evaluate(condition(job(CI, name)), values)), result == 'success')

    def test_a_cancelled_run_starts_no_tests(self):
        for name, producer in PRODUCERS.items():
            values = {**context('push'), f'needs.{producer}.result': 'success', 'cancelled()': True}
            self.assertFalse(evaluate(condition(job(CI, name)), values))

    def test_the_tests_run_whenever_their_build_runs(self):
        for values in all_runs():
            for name, producer in PRODUCERS.items():
                self.assertEqual(runs(name, values), runs(producer, values))

    def test_the_macos_archive_is_for_main_and_manual_runs(self):
        for values in all_runs():
            for name in ('test-build-macos', 'tests-macos'):
                with self.subTest(name=name, values=values):
                    self.assertEqual(runs(name, values), values['github.event_name'] != 'pull_request')

    def test_the_archive_goes_from_the_build_to_its_tests(self):
        for name, (suite, artifact, *_) in SUITES.items():
            with self.subTest(name=name):
                build, tests = job(CI, PRODUCERS[name]), job(CI, name)
                self.assertRegex(tests, rf'(?m)^    needs: .*\b{PRODUCERS[name]}\b')
                path = f'"$RUNNER_TEMP/{artifact}.tar.zst"'
                self.assertIn(f'ci-nextest.sh archive {suite} {path}\n', step(build, 'Build the test archive'))
                save, get = step(build, 'Save the test archive'), step(tests, 'Get the test archive')
                self.assertEqual((field(save, 'name'), field(get, 'name')), (artifact, artifact))
                self.assertEqual(field(save, 'path'), f'${{{{ runner.temp }}}}/{artifact}.tar.zst')
                self.assertEqual(field(get, 'path'), '${{ runner.temp }}')
                self.assertEqual(field(save, 'if-no-files-found'), 'error')
                self.assertEqual(field(save, 'compression-level'), '0')
                self.assertIn(path, step(tests, RUN_STEP[name]))
        self.assertEqual(len({artifact for _, artifact, *_ in SUITES.values()}), len(SUITES))

    def test_a_rerun_finds_the_archive_of_an_earlier_attempt(self):
        for name, producer in PRODUCERS.items():
            save = step(job(CI, producer), 'Save the test archive')
            self.assertNotIn('run_attempt', save)
            self.assertEqual(field(save, 'overwrite'), 'true')
            for text in ('run-id:', 'github-token:', 'repository:'):
                self.assertNotIn(text, job(CI, name))
            for text in (job(CI, name), job(CI, producer)):
                self.assertNotIn('continue-on-error', text)

    def test_every_slice_runs_once(self):
        for name, (suite, artifact, key, values, index, count) in SUITES.items():
            text = job(CI, name)
            self.assertIn(f'        {key}: {values}\n', text)
            self.assertIn('      fail-fast: false\n', text)
            self.assertIn(f'run: bash scripts/ci-nextest.sh run {suite} "$RUNNER_TEMP/{artifact}.tar.zst" '
                          f'{index} {count}\n', step(text, RUN_STEP[name]))
            self.assertEqual(len(values), count)

    def test_the_tests_compile_nothing(self):
        for name in PRODUCERS:
            text = code(job(CI, name))
            self.assertNotIn('rust-cache', text)
            self.assertNotRegex(text, r'\bcargo (?:build|test|nextest|fetch|run)\b')

    def test_both_sides_use_the_same_system_and_tools(self):
        for name, producer in PRODUCERS.items():
            build, tests = job(CI, producer), job(CI, name)
            for pattern in (r'(?m)^    runs-on: .*', r'rustup toolchain install .*',
                            r'bash scripts/ci-install-nextest\.sh'):
                found = re.findall(pattern, build)
                self.assertEqual((len(found), found), (1, re.findall(pattern, tests)))

    def test_only_main_saves_the_cache_of_a_build(self):
        for producer in PRODUCERS.values():
            self.assertEqual(field(step(job(CI, producer), 'Cache Rust dependencies'), 'save-if'),
                             "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}")

    def test_the_check_names_stay(self):
        for name, shown in (('tests', 'tests (ubuntu-24.04, ${{ matrix.shard }})'),
                            ('tests-macos', 'tests (macos-15, ${{ matrix.shard }})'),
                            ('relay', 'relay (${{ matrix.slice }})')):
            self.assertIn(f'    name: {shown}\n', job(CI, name))

    def test_the_other_relay_checks_run_after_the_upload(self):
        build = job(CI, 'relay-build')
        saved = build.index('- name: Save the test archive\n')
        for name in ('Run the relay and iPhone vault core doc tests', 'Run the app crate tests',
                     'Run the relay end-to-end script'):
            self.assertNotIn('        if:', step(build, name))
            self.assertGreater(build.index(f'- name: {name}\n'), saved)


if __name__ == '__main__':
    unittest.main()
