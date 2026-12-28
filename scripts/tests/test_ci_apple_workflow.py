"""The macOS part of CI: path outputs, the five-runner limit, the iPhone cache and pictures.

Evaluates the expressions of the workflow files for each kind of run. No network, no build.
"""
from collections import Counter
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

from test_ci_release_workflow import job, step

ROOT = Path(__file__).parents[2]
CI = (ROOT / '.github/workflows/ci.yml').read_text()
CACHE = (ROOT / '.github/workflows/ci-ios-cache.yml').read_text()
RERUN = (ROOT / '.github/workflows/ci-rerun.yml').read_text()
CORE_STEP = 'Build the iPhone vault core (Simulator and macOS)'
MAC_BUILD_STEP = 'Build the Mac app static library'


def code(text):
    """The text without its comment lines."""
    return ''.join(line for line in text.splitlines(True) if not line.lstrip().startswith('#'))


def evaluate(expression, values):
    """The value of a GitHub expression that uses only these operators and names."""
    expression = ' '.join(expression.split())
    for name, value in {'always()': True, 'cancelled()': False, **values}.items():
        expression = expression.replace(name, repr(value))
    expression = expression.replace('&&', ' and ').replace('||', ' or ')
    expression = re.sub(r'!(?!=)', ' not ', expression)
    return eval(expression.strip(), {'__builtins__': {}})  # The text is from this repository.


def condition(job_text):
    """The `if` of a job, on one line or folded."""
    folded = re.search(r'^    if: >-\n((?:      .*\n)+)', job_text, re.M)
    return folded.group(1) if folded else re.search(r'^    if: (.*)\n', job_text, re.M).group(1)


def context(event, draft=None, mac=False, ios=False, scenes=False, capture=None, result='success'):
    text = {True: 'true', False: 'false'}
    values = {
        'github.event_name': event, 'github.event.pull_request.draft': draft,
        'inputs.ios_scenes': capture, 'needs.reuse-pr.result': result,
        'needs.reuse-pr.outputs.reuse': '',
        'steps.apple-paths.outputs.mac': text[mac], 'steps.apple-paths.outputs.ios': text[ios],
        'needs.reuse-pr.outputs.mac-app-changed': text[mac],
        'needs.reuse-pr.outputs.ios-app-changed': text[ios],
        'needs.reuse-pr.outputs.ios-scenes-changed': text[scenes],
    }
    cap = re.search(r'^      cap-macos: \$\{\{ (.*) \}\}\n', job(CI, 'reuse-pr'), re.M).group(1)
    values['needs.reuse-pr.outputs.cap-macos'] = text[bool(evaluate(cap, values))]
    return values


def macos_groups(values):
    """How many macOS jobs of a run share each concurrency group."""
    groups = Counter()
    for name in ('extension', 'macos', 'mac-app', 'ios-app', 'release-binaries'):
        text = job(CI, name)
        if not evaluate(condition(text), values):
            continue
        group = re.search(r'^      group: ci-\$\{\{ github\.run_id \}\}-\$\{\{ (.*) \}\}\n', text, re.M)
        groups[evaluate(group.group(1), values) if group else name] += 1
    if not values['github.event.pull_request.draft']:
        groups.update(['tests-0', 'tests-1'])
    return groups


class PathTests(unittest.TestCase):
    def outputs(self, event, before=''):
        script = textwrap.dedent(
            code(step(job(CI, 'reuse-pr'), 'Check for Mac and iPhone app changes')).split('run: |\n')[1])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            env = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1',
                       GITHUB_EVENT_NAME=event, GITHUB_OUTPUT=str(root / 'output'))

            def git(*args):
                return subprocess.check_output(
                    ['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', *args],
                    cwd=root, env=env, text=True).strip()
            git('init', '-q')
            (root / 'scripts').mkdir()
            (root / 'scripts/ci_apple_changes.py').write_text(
                'import sys\nprint("args=" + " ".join(sys.argv[1:]))\n')
            git('add', 'scripts')
            git('commit', '-qm', 'one')
            first = git('rev-parse', 'HEAD')
            git('commit', '-qm', 'two', '--allow-empty')
            env['BEFORE'] = first if before == 'first' else before
            subprocess.run(['bash', '-e', '-c', script], cwd=root, env=env, check=True, capture_output=True)
            return (root / 'output').read_text().replace(first, 'FIRST').splitlines()

    def test_the_diff_starts_at_the_base_of_the_event(self):
        self.assertEqual(self.outputs('pull_request'), ['args=HEAD^1 HEAD'])
        self.assertEqual(self.outputs('workflow_dispatch'), ['args=HEAD^1 HEAD'])
        self.assertEqual(self.outputs('push', 'first'), ['args=FIRST HEAD'])

    def test_an_absent_base_counts_as_a_change_of_everything(self):
        for before in ('', '0' * 40):
            self.assertEqual(self.outputs('push', before), ['mac=true', 'ios=true', 'scenes=true'])

    def test_the_job_passes_the_three_outputs_on(self):
        text = job(CI, 'reuse-pr')
        self.assertIn('fetch-depth: 2\n', text)
        for output, name in (('mac-app-changed', 'mac'), ('ios-app-changed', 'ios'),
                             ('ios-scenes-changed', 'scenes')):
            self.assertIn(f'      {output}: ${{{{ steps.apple-paths.outputs.{name} }}}}\n', text)


class RunnerLimitTests(unittest.TestCase):
    def test_no_run_asks_for_more_than_five_macos_runners(self):
        for mac in (True, False):
            for ios in (True, False):
                runs = [context('pull_request', draft=False, mac=mac, ios=ios),
                        context('pull_request', draft=True, mac=mac, ios=ios),
                        context('push', mac=mac, ios=ios),
                        context('workflow_dispatch', mac=mac, ios=ios, capture=False),
                        context('workflow_dispatch', mac=mac, ios=ios, capture=True)]
                for values in runs:
                    groups = macos_groups(values)
                    with self.subTest(values=values):
                        self.assertLessEqual(len(groups), 5)
                        # GitHub cancels a third job of a group.
                        self.assertLessEqual(max(groups.values(), default=0), 2)

    def test_only_a_run_that_needs_six_runners_waits(self):
        full = macos_groups(context('pull_request', draft=False, mac=True, ios=True))
        self.assertEqual((full['short-macos'], sum(full.values())), (2, 6))
        for mac, ios in ((True, False), (False, True), (False, False)):
            groups = macos_groups(context('pull_request', draft=False, mac=mac, ios=ios))
            self.assertEqual(set(groups.values()), {1})

    def test_a_waiting_job_is_never_cancelled_by_the_group(self):
        for name in ('extension', 'macos', 'mac-app', 'ios-app'):
            self.assertIn('      cancel-in-progress: false\n', job(CI, name))

    def test_a_manual_run_does_not_cancel_the_main_run(self):
        self.assertIn("github.event_name == 'workflow_dispatch' && format('manual-{0}', github.sha)",
                      CI.split('\njobs:\n')[0])


class MacCoreTests(unittest.TestCase):
    def test_exactly_one_job_builds_the_debug_core(self):
        text = step(job(CI, 'macos'), MAC_BUILD_STEP)
        build = re.search(r'^        if: (.*)\n', text, re.M).group(1)
        self.assertIn('run: scripts/build-mac-core.sh debug\n', text)
        self.assertIn('scripts/build-mac-core.sh debug\n', step(job(CI, 'mac-app'), MAC_BUILD_STEP))
        for mac in (True, False):
            values = context('pull_request', draft=False, mac=mac)
            self.assertNotEqual(evaluate(build, values), evaluate(condition(job(CI, 'mac-app')), values))
        # A failed reuse-pr skips mac-app, whatever its outputs say.
        self.assertTrue(evaluate(build, context('pull_request', draft=False, mac=True, result='failure')))

    def test_the_rust_checks_of_the_core_always_run(self):
        self.assertNotIn('        if:', step(job(CI, 'macos'), 'Lint and test the Mac app C interface'))


class IosAppTests(unittest.TestCase):
    def setUp(self):
        self.job = job(CI, 'ios-app')

    def scenes(self, **values):
        expression = re.search(r'^      APASSY_IOS_SCENES: \$\{\{ (.*) \}\}\n', self.job, re.M).group(1)
        return evaluate(expression, context(**values))

    def test_pictures_need_a_ready_scene_change_or_a_manual_request(self):
        self.assertEqual(self.scenes(event='pull_request', draft=False, ios=True, scenes=True), '1')
        self.assertEqual(self.scenes(event='workflow_dispatch', capture=True), '1')
        self.assertEqual(self.scenes(event='pull_request', draft=True, ios=True, scenes=True), '0')
        self.assertEqual(self.scenes(event='pull_request', draft=False, ios=True), '0')

    def test_the_job_runs_for_drafts_and_never_for_a_push(self):
        runs = condition(self.job)
        self.assertTrue(evaluate(runs, context('pull_request', draft=True, ios=True)))
        self.assertTrue(evaluate(runs, context('workflow_dispatch', capture=True)))
        self.assertFalse(evaluate(runs, context('workflow_dispatch', ios=True, capture=False)))
        self.assertFalse(evaluate(runs, context('push', ios=True, scenes=True)))

    def test_only_the_picture_steps_depend_on_the_pictures(self):
        gate = "env.APASSY_IOS_SCENES == '1'"
        for name in ('Export the pictures of the design scenes', 'Save the pictures of the design scenes'):
            self.assertIn(gate, step(self.job, name))
        self.assertEqual(self.job.count(gate), 2)
        diagnostics = step(self.job, 'Save the UI test results after a failure')
        self.assertIn('        if: failure()\n', diagnostics)
        self.assertIn('          path: ${{ runner.temp }}/ios-ui-tests/\n', diagnostics)
        self.assertEqual(self.job.count('ci-ios-app.sh ui-tests'), 1)
        self.assertEqual(self.job.count('ci-ios-app.sh build'), 1)
        self.assertIn('    timeout-minutes: 75\n', self.job)
        self.assertIn('        timeout-minutes: 55\n',
                      step(self.job, 'Run two groups of UI tests on separate iPhone Simulators'))


class IosCacheTests(unittest.TestCase):
    def setUp(self):
        self.app, self.cache = job(CI, 'ios-app'), job(CACHE, 'core')
        self.restore = step(self.app, 'Restore Rust dependencies')
        self.save = step(self.cache, 'Cache Rust dependencies')

    def test_only_main_can_warm_the_cache(self):
        self.assertIn('          save-if: false\n', self.restore)
        save = re.search(r'^          save-if: \$\{\{ (.*) \}\}\n', self.save, re.M).group(1)
        for ref in ('refs/heads/main', 'refs/heads/other', 'refs/tags/main', 'refs/pull/42/merge'):
            for event in ('push', 'workflow_dispatch', 'pull_request'):
                values = {'github.ref': ref, 'github.event_name': event}
                with self.subTest(ref=ref, event=event):
                    self.assertEqual(evaluate(condition(self.cache), values), ref == 'refs/heads/main')
                    self.assertEqual(evaluate(save, values), ref == 'refs/heads/main' and event != 'pull_request')
        events = CACHE.split('\non:\n')[1].split('\npermissions:')[0]
        self.assertEqual(re.findall(r'^  (\w+):', events, re.M), ['workflow_dispatch', 'push'])
        self.assertIn('    branches: [main]\n', events)
        for path in ('Cargo.lock', '"**/Cargo.toml"', 'rust-toolchain.toml', '".cargo/**"',
                     'scripts/build-ios-core.sh', 'scripts/ci-ios-app.sh', '.github/workflows/ci-ios-cache.yml'):
            self.assertIn(f'      - {path}\n', events)

    def test_both_jobs_compute_the_same_key(self):
        for name in ('Select Xcode 26.6', 'Install Rust 1.97.0'):
            self.assertEqual(code(step(self.app, name)), code(step(self.cache, name)))
        pattern = r'uses: Swatinem/rust-cache@[0-9a-f]{40}|shared-key: .*|cache-bin: .*'
        self.assertEqual(re.findall(pattern, self.restore), re.findall(pattern, self.save))
        self.assertEqual(len(re.findall(pattern, self.save)), 3)
        self.assertIn('    runs-on: macos-26\n', self.app)
        self.assertIn('    runs-on: macos-26\n', self.cache)
        command = '        run: rustup run 1.97.0 bash scripts/ci-ios-app.sh core\n'
        self.assertIn(command, step(self.app, CORE_STEP))
        self.assertIn(command, step(self.cache, CORE_STEP))

    def test_the_cache_workflow_is_small_and_has_no_trust(self):
        self.assertIn('\npermissions:\n  contents: read\n\n', CACHE)
        self.assertIn('    timeout-minutes: 30\n', self.cache)
        for text in ('secrets.', 'write', 'upload-artifact', 'APASSY_SIGN'):
            self.assertNotIn(text, CACHE)
        self.assertEqual(re.findall(r'ci-ios-app\.sh (\w\S*)', code(self.cache)), ['core'])


class RerunTests(unittest.TestCase):
    def test_a_completed_failure_or_cancellation_starts_the_sweep(self):
        runs = condition(job(RERUN, 'rerun'))
        for conclusion, expected in (('failure', True), ('cancelled', True), ('success', False)):
            values = {'github.event_name': 'workflow_run', 'github.event.workflow_run.conclusion': conclusion}
            self.assertEqual(evaluate(runs, values), expected)
        self.assertTrue(evaluate(runs, {'github.event_name': 'schedule',
                                        'github.event.workflow_run.conclusion': None}))
        self.assertIn('    types: [completed]\n', RERUN)

    def test_the_fallback_runs_every_ten_minutes(self):
        minutes = [int(value) for value in re.search(r'cron: "([\d,]+) \* \* \* \*"', RERUN).group(1).split(',')]
        self.assertEqual([b - a for a, b in zip(minutes, minutes[1:])], [10] * 5)


if __name__ == '__main__':
    unittest.main()
