"""The macOS part of CI: path outputs, the five-runner limit, the iPhone jobs and their cache.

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
SHARDS = ['flows', 'rest']
# The path outputs that only pull requests use, and the jobs that each one selects.
SELECTED = {
    'rust': {'test-build-linux', 'test-build-macos', 'tests', 'tests-macos'},
    'macos': {'macos'}, 'linux': {'linux'}, 'relay': {'relay-build', 'relay'},
    'worker': {'relay-worker'}, 'node': {'linux-node'},
    'vault': {'linux-vault', 'linux-vault-package', 'linux-vault-verify'},
    'isolation': {'linux-isolation'}, 'extension': {'extension'},
}
# The jobs that run the tests of an archive, and the job that builds it.
PRODUCERS = {'tests': 'test-build-linux', 'tests-macos': 'test-build-macos', 'relay': 'relay-build'}


def code(text):
    """The text without its comment lines."""
    return ''.join(line for line in text.splitlines(True) if not line.lstrip().startswith('#'))


def evaluate(expression, values):
    """The value of a GitHub expression that uses only these operators and names."""
    expression = ' '.join(expression.split())
    values = {'always()': True, 'cancelled()': False, **values}
    # The longest name first: `outputs.mac` is also the start of `outputs.macos`.
    for name in sorted(values, key=len, reverse=True):
        expression = expression.replace(name, repr(values[name]))
    expression = expression.replace('&&', ' and ').replace('||', ' or ')
    expression = re.sub(r'!(?!=)', ' not ', expression)
    return eval(expression.strip(), {'__builtins__': {}, 'false': False, 'true': True})


def condition(job_text):
    """The `if` of a job, on one line or folded."""
    folded = re.search(r'^    if: >-\n((?:      .*\n)+)', job_text, re.M)
    return folded.group(1) if folded else re.search(r'^    if: (.*)\n', job_text, re.M).group(1)


def context(event, draft=None, mac=False, ios=False, ui=None, capture=None, shots=None, reuse='',
            result='success', skip=(), full=True):
    """`ui`, `capture` and `shots` are the inputs of a manual run; other events have none.
    `skip` has the names of SELECTED that the change does not need."""
    text = {True: 'true', False: 'false'}
    values = {
        'github.event_name': event, 'github.event.pull_request.draft': draft,
        'inputs.ios_ui': ui, 'inputs.ios_scenes': capture, 'inputs.extension_screenshots': shots,
        'needs.reuse-pr.result': result,
        'needs.reuse-pr.outputs.reuse': reuse,
        'steps.apple-paths.outputs.mac': text[mac], 'steps.apple-paths.outputs.ios': text[ios],
        'needs.reuse-pr.outputs.mac-app-changed': text[mac],
        'needs.reuse-pr.outputs.ios-app-changed': text[ios],
        'steps.apple-paths.outputs.full': text[full],
        **{f'needs.reuse-pr.outputs.{name}-changed': text[name not in skip] for name in SELECTED},
    }
    for name in ('cap-macos', 'cap-tests'):
        cap = re.search(rf'^      {name}: \$\{{\{{ (.*) \}}\}}\n', job(CI, 'reuse-pr'), re.M).group(1)
        values[f'needs.reuse-pr.outputs.{name}'] = text[bool(evaluate(cap, values))]
    return values


def all_runs():
    """Every kind of run, with and without changes to each app."""
    for mac in (True, False):
        for ios in (True, False):
            yield context('pull_request', draft=False, mac=mac, ios=ios)
            yield context('pull_request', draft=True, mac=mac, ios=ios)
            for skip in (['rust'], ['macos'], ['rust', 'macos']):
                yield context('pull_request', draft=False, mac=mac, ios=ios, skip=skip)
            yield context('push', mac=mac, ios=ios)
            yield context('push', mac=mac, ios=ios, reuse='true')
            for ui in (True, False):
                for capture in (True, False):
                    yield context('workflow_dispatch', mac=mac, ios=ios, ui=ui, capture=capture)


def runs(name, values):
    """A job runs: its `if` holds, and so does that of the job before it."""
    text = job(CI, name)
    if name == 'ios-app':
        return runs('ios-ui', values)
    if name == 'linux-vault-verify':
        return runs('linux-vault-package', values)
    if name in PRODUCERS:
        producer = PRODUCERS[name]
        result = 'success' if runs(producer, values) else 'skipped'
        values = {f'needs.{producer}.result': result, **values}
    return bool(evaluate(condition(text), values)) and (name != 'ios-ui' or runs('ios-build', values))


def step_runs(step_text, values):
    """The `if` of a step, with or without the expression marks."""
    folded = re.search(r'^        if: >-\n((?:          .*\n)+?)(?=        \S)', step_text, re.M)
    if folded:
        return bool(evaluate(folded.group(1), values))
    found = re.search(r'^        if: (?:\$\{\{ )?(.*?)(?: \}\})?\n', step_text, re.M)
    return not found or bool(evaluate(found.group(1), values))


def concurrency_group(job_text, values, default):
    """The name of the concurrency group of a job, or `default` for a job without one."""
    group = re.search(r'^    concurrency:\n      group: (.*)\n', job_text, re.M)
    if not group:
        return default
    values = {'github.run_id': 7, **values}
    return re.sub(r'\$\{\{ (.*?) \}\}', lambda match: str(evaluate(match[1], values)), group.group(1))


def shards(job_text):
    """The values of `shard` in the matrix of a job."""
    return re.search(r'^        shard: \[(.*)\]\n', job_text, re.M).group(1).split(', ')


def field(step_text, name):
    """One value under `with:` or `env:` of a step."""
    return re.search(rf'^          {re.escape(name)}: (.*)\n', step_text, re.M).group(1)


def matrix_groups(values, name):
    """The concurrency group of each job of one test matrix."""
    if not runs(name, values):
        return []
    text = job(CI, name)
    return [concurrency_group(text, {**values, 'matrix.shard': int(shard)}, f'{name}-{shard}')
            for shard in shards(text)]


def macos_groups(values, ios_stage='ios-ui', test_stage='tests-macos'):
    """How many macOS jobs of a run share each concurrency group.

    ios-ui needs ios-build, and tests-macos needs test-build-macos, so a run has the jobs
    of one stage of each pair at a time.
    """
    groups = Counter()
    for name in ('extension-browser', 'macos', 'mac-app', 'release-binaries'):
        text = job(CI, name)
        if evaluate(condition(text), values):
            groups[concurrency_group(text, values, name)] += 1
    if test_stage == 'tests-macos':
        groups.update(matrix_groups(values, test_stage))
    elif runs(test_stage, values):
        groups[test_stage] += 1
    if runs(ios_stage, values):
        stage = job(CI, ios_stage)
        for shard in shards(stage) if 'matrix:' in stage else ['']:
            groups[concurrency_group(stage, {**values, 'matrix.shard': shard}, ios_stage + shard)] += 1
    return groups


class PathTests(unittest.TestCase):
    def outputs(self, event, before=''):
        script = textwrap.dedent(
            code(step(job(CI, 'reuse-pr'), 'Check which jobs the changes need')).split('run: |\n')[1])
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
            self.assertEqual(self.outputs('push', before),
                             [f'{name}=true' for name in ('mac', 'ios', *SELECTED, 'full')])

    def test_the_job_passes_the_outputs_on(self):
        text = job(CI, 'reuse-pr')
        self.assertIn('fetch-depth: 2\n', text)
        for output, name in (('mac-app-changed', 'mac'), ('ios-app-changed', 'ios'),
                             *((f'{name}-changed', name) for name in SELECTED)):
            self.assertIn(f'      {output}: ${{{{ steps.apple-paths.outputs.{name} }}}}\n', text)


class RunnerLimitTests(unittest.TestCase):
    def test_no_run_asks_for_more_than_five_macos_runners(self):
        for values in all_runs():
            for ios_stage in ('ios-build', 'ios-ui'):
                for test_stage in ('test-build-macos', 'tests-macos'):
                    groups = macos_groups(values, ios_stage, test_stage)
                    with self.subTest(values=values, ios_stage=ios_stage, test_stage=test_stage):
                        self.assertLessEqual(len(groups), 5)
                        # GitHub cancels a third job of a group.
                        self.assertLessEqual(max(groups.values(), default=0), 2)

    def test_no_macos_job_of_a_pull_request_waits_for_another(self):
        """Both macOS Rust groups run at the same time."""
        for mac in (True, False):
            for ios in (True, False):
                values = context('pull_request', draft=False, mac=mac, ios=ios)
                for test_stage in ('test-build-macos', 'tests-macos'):
                    self.assertEqual(set(macos_groups(values, 'ios-build', test_stage).values()), {1})
                self.assertEqual(len(set(matrix_groups(values, 'tests-macos'))), 2)

    def test_jobs_wait_only_when_the_run_needs_more_than_five_runners(self):
        for values in all_runs():
            groups = macos_groups(values)
            with self.subTest(values=values):
                self.assertEqual(len(groups), min(5, sum(groups.values())))

    def test_the_number_of_macos_jobs_of_each_run(self):
        for values, expected in (
                (context('pull_request', draft=False, mac=True, ios=True), 5),
                (context('pull_request', draft=False, ios=True), 4),
                (context('pull_request', draft=False, mac=True), 4),
                (context('pull_request', draft=False), 3),
                (context('pull_request', draft=True, mac=True, ios=True), 2),
                (context('push', mac=True, ios=True), 6),
                (context('push', mac=True, ios=True, reuse='true'), 2),
                (context('workflow_dispatch', ui=False, capture=False), 5),
                (context('workflow_dispatch', ui=True, capture=False), 7),
                (context('workflow_dispatch', ui=False, capture=True), 7),
                (context('workflow_dispatch', mac=True, ui=True, capture=False), 8)):
            with self.subTest(values=values):
                self.assertEqual(max(sum(macos_groups(values, stage).values())
                                     for stage in ('ios-build', 'ios-ui')), expected)

    def test_the_count_above_knows_every_macos_job(self):
        names = re.findall(r'^  ([a-z0-9-]+):\n', CI.split('\njobs:\n')[1], re.M)
        self.assertEqual({name for name in names if re.search(r'macos-\d', code(job(CI, name)))},
                         {'extension-browser', 'macos', 'mac-app', 'ios-build', 'ios-ui', 'test-build-macos',
                          'tests-macos', 'release-binaries'})
        self.assertNotIn('self-hosted', code(CI))

    def test_linux_test_groups_never_wait(self):
        for values in all_runs():
            groups = matrix_groups(values, 'tests')
            expected = 4 if runs('test-build-linux', values) else 0
            self.assertEqual((len(groups), len(set(groups))), (expected, expected))
        # Neither for a macOS runner.
        for name in ('test-build-linux', 'tests', 'relay-build', 'relay'):
            self.assertNotRegex(job(CI, name), r'(?m)^    needs: .*macos')
            self.assertNotIn('    concurrency:\n', job(CI, name))

    def test_a_waiting_job_is_never_cancelled_by_the_group(self):
        for name in ('extension-browser', 'macos', 'mac-app', 'tests-macos', 'release-binaries'):
            self.assertIn('      cancel-in-progress: false\n', job(CI, name))

    def test_a_manual_run_does_not_cancel_the_main_run(self):
        self.assertIn("github.event_name == 'workflow_dispatch' && format('manual-{0}', github.sha)",
                      CI.split('\njobs:\n')[0])


class NoUiTestsOnPullRequestsTests(unittest.TestCase):
    """The owner's rule: no automatic UI tests in pull requests, draft or ready."""

    def test_no_ui_command_runs_in_a_pull_request(self):
        ui = r'ci-ios-app\.sh (?:build|ui-tests|scenes|verify)|npm test|playwright|[Hh]elium|simctl|ios-test-build'
        jobs = re.findall(r'^  ([a-z0-9-]+):\n', CI.split('\njobs:\n')[1], re.M)
        found = set()
        for name in jobs:
            text = code(job(CI, name))
            if not re.search(ui, text):
                continue
            found.add(name)
            for draft in (True, False):
                values = context('pull_request', draft=draft, mac=True, ios=True)
                if not runs(name, values):
                    continue
                for text_of_step in re.split(r'(?m)^(?=      - )', text)[1:]:
                    if re.search(ui, text_of_step):
                        self.assertFalse(step_runs(text_of_step, values), f'{name}: {text_of_step}')
        self.assertEqual(found, {'extension-browser', 'ios-build', 'ios-ui', 'ios-app'})

    def test_the_browser_tests_run_on_main_and_in_manual_runs(self):
        for values in all_runs():
            with self.subTest(values=values):
                self.assertEqual(runs('extension-browser', values), values['github.event_name'] != 'pull_request')
        # Also when main reuses the evidence of a pull request, or the lookup job failed.
        self.assertTrue(runs('extension-browser', context('push', reuse='true')))
        self.assertTrue(runs('extension-browser', context('push', result='failure')))
        browser = job(CI, 'extension-browser')
        self.assertNotIn('        if:', step(browser, 'Run extension Playwright tests in isolated Helium profiles'))

    def test_the_node_tests_of_the_extension_need_no_mac(self):
        text = job(CI, 'extension')
        self.assertIn('    runs-on: ubuntu-24.04\n', text)
        self.assertIn('run: node --test fixtures/login-journey/*.unit.mjs fixtures/passkey-bridge/*.unit.mjs '
                      'fixtures/passkey-rp/unit-checks.mjs\n', step(text, 'Run extension Node models'))
        for draft in (True, False):
            self.assertTrue(runs('extension', context('pull_request', draft=draft)))
        self.assertTrue(runs('extension', context('push')))
        self.assertFalse(runs('extension', context('push', reuse='true')))

    def test_the_extension_screenshots_need_a_request(self):
        for name in ('Capture extension review screenshots', 'Upload extension review screenshots'):
            text = step(job(CI, 'extension-browser'), name)
            for values, expected in ((context('push'), False), (context('workflow_dispatch', shots=False), False),
                                     (context('workflow_dispatch', shots=True), True)):
                self.assertEqual(step_runs(text, values), expected)

    def test_each_manual_input_is_an_optional_switch(self):
        inputs = CI.split('\n    inputs:\n')[1].split('\n  push:\n')[0]
        self.assertEqual(re.findall(r'^      (\w+):$', inputs, re.M), ['ios_ui', 'ios_scenes', 'extension_screenshots'])
        self.assertEqual((inputs.count('type: boolean'), inputs.count('default: false')), (3, 3))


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


class IosJobTests(unittest.TestCase):
    def setUp(self):
        self.build, self.ui, self.app = (job(CI, name) for name in ('ios-build', 'ios-ui', 'ios-app'))

    def scenes(self, **values):
        expression = re.search(r'^      APASSY_IOS_SCENES: \$\{\{ (.*) \}\}\n', self.build, re.M).group(1)
        return evaluate(expression, context(**values))

    def test_pictures_need_a_manual_request(self):
        for ui in (True, False):
            self.assertEqual(self.scenes(event='workflow_dispatch', ui=ui, capture=True), '1')
            self.assertEqual(self.scenes(event='workflow_dispatch', ui=ui, capture=False), '0')
        for draft in (True, False):
            self.assertEqual(self.scenes(event='pull_request', draft=draft, ios=True), '0')

    def test_each_kind_of_run_has_its_iphone_jobs(self):
        names = ('ios-build', 'ios-ui', 'ios-app')
        for values, expected in (
                (context('pull_request', draft=True, ios=True), (True, False, False)),
                (context('pull_request', draft=False, ios=True), (True, False, False)),
                (context('pull_request', draft=False), (False, False, False)),
                (context('push', ios=True), (False, False, False)),
                (context('workflow_dispatch', ios=True, ui=False, capture=False), (False, False, False)),
                (context('workflow_dispatch', ui=True, capture=False), (True, True, True)),
                (context('workflow_dispatch', ui=False, capture=True), (True, True, True))):
            with self.subTest(values=values):
                self.assertEqual(tuple(runs(name, values) for name in names), expected)

    def test_a_pull_request_only_compiles_the_app(self):
        manual = ['Build the iPhone app, its extensions, and the UI tests', 'Save the test build']
        for values, compiled in ((context('pull_request', draft=False, ios=True), True),
                                 (context('workflow_dispatch', ui=True, capture=False), False)):
            self.assertEqual(step_runs(step(self.build, 'Build the iPhone app and its extensions'), values), compiled)
            for name in manual:
                self.assertEqual(step_runs(step(self.build, name), values), not compiled)
        for name in (CORE_STEP, 'Test the iPhone models, multi-vault preview and core bridge'):
            self.assertNotIn('        if:', step(self.build, name))

    def test_every_job_uses_the_mode_of_the_build(self):
        self.assertIn('    outputs:\n', self.build)
        self.assertIn('      scenes: ${{ env.APASSY_IOS_SCENES }}\n', self.build)
        for text in (self.ui, self.app):
            self.assertIn('      APASSY_IOS_SCENES: ${{ needs.ios-build.outputs.scenes }}\n', text)

    def test_a_job_that_did_not_succeed_skips_the_next_ones(self):
        # A job condition, such as always(), could pass without the UI tests. It could also
        # fail after a job without a runner, and then ci-rerun.yml would not rerun the run.
        self.assertIn('    needs: ios-build\n', self.ui)
        self.assertIn('    needs: [ios-build, ios-ui]\n', self.app)
        self.assertEqual(condition(self.ui), "github.event_name == 'workflow_dispatch'")
        self.assertNotRegex(self.app, r'(?m)^    if:')
        for text in (self.build, self.ui, self.app):
            self.assertNotIn('continue-on-error', text)
            self.assertNotIn('secrets.', text)
            self.assertNotIn('permissions:', text)

    def test_one_build_serves_two_runners(self):
        phases = [re.findall(r'ci-ios-app\.sh (\w\S*)', code(text)) for text in (self.build, self.ui, self.app)]
        self.assertEqual(phases, [['core', 'models', 'app', 'build'], ['ui-tests', 'scenes'], ['verify']])
        self.assertEqual(shards(self.ui), SHARDS)
        self.assertIn('      fail-fast: false\n', self.ui)
        self.assertIn('      APASSY_IOS_SHARD: ${{ matrix.shard }}\n', self.ui)
        self.assertIn('    runs-on: macos-26\n', self.ui)
        self.assertIn('    runs-on: ubuntu-24.04\n', self.app)
        xcode = '          XCODE_APP: /Applications/Xcode_26.6.app\n'
        for text in (self.build, self.ui):
            self.assertIn(xcode, step(text, 'Select Xcode 26.6'))
        self.assertIn('        timeout-minutes: 55\n',
                      step(self.ui, 'Run one group of UI tests on an iPhone Simulator'))

    def test_the_build_goes_to_the_ui_tests(self):
        save, get = step(self.build, 'Save the test build'), step(self.ui, 'Get the test build')
        self.assertEqual(field(save, 'name'), field(get, 'name'))
        self.assertEqual(field(save, 'path'), '${{ runner.temp }}/ios-test-build.tar')
        self.assertEqual(field(get, 'path'), '${{ runner.temp }}')
        self.assertEqual(field(save, 'if-no-files-found'), 'error')

    def test_the_evidence_of_each_group_goes_to_the_final_check(self):
        save = step(self.ui, 'Save the evidence of this group')
        for shard in SHARDS:
            get = step(self.app, f'Get the evidence of the group {shard}')
            self.assertEqual(field(get, 'name'), field(save, 'name').replace('${{ matrix.shard }}', shard))
            self.assertEqual(field(get, 'path') + '/', field(save, 'path').replace('${{ matrix.shard }}', shard))
            self.assertNotIn('        if:', get)
        self.assertNotIn('        if:', step(self.app, 'Check the UI tests and pictures of both groups'))
        # Also after failed UI tests; a success without files is an error.
        runs = re.search(r'^        if: \$\{\{ (.*) \}\}\n', save, re.M).group(1)
        missing = field(save, 'if-no-files-found')[len('${{ '):-len(' }}')]
        for outcome, saved, on_missing in (('success', True, 'error'), ('failure', True, 'warn'),
                                           ('skipped', False, 'warn')):
            values = {'steps.ui-tests.outcome': outcome}
            self.assertEqual(evaluate(runs, values), saved)
            self.assertEqual(evaluate(missing, values), on_missing)

    def test_a_rerun_of_one_job_finds_the_artifacts_of_the_others(self):
        for save in (step(self.build, 'Save the test build'), step(self.ui, 'Save the evidence of this group')):
            self.assertNotIn('run_attempt', save)
            self.assertEqual(field(save, 'overwrite'), 'true')
            self.assertEqual(field(save, 'retention-days'), '2')
        # Without these, the download reads the artifacts of its own run only.
        for text in (self.ui, self.app):
            for name in ('run-id:', 'github-token:', 'repository:'):
                self.assertNotIn(name, text)

    def test_the_artifact_actions_are_pinned_to_one_version(self):
        for action in ('upload-artifact', 'download-artifact'):
            versions = set(re.findall(rf'uses: actions/{action}@(.*)', CI))
            self.assertEqual(len(versions), 1)
            self.assertRegex(versions.pop(), r'^[0-9a-f]{40} # v')

    def test_only_the_picture_steps_depend_on_the_pictures(self):
        gate = "env.APASSY_IOS_SCENES == '1'"
        export = step(self.ui, 'Export the pictures of the design scenes')
        save = step(self.app, 'Save the pictures of the design scenes')
        self.assertIn(f"!cancelled() && {gate} && steps.ui-tests.outcome != 'skipped'", export)
        self.assertIn('        id: verify\n', step(self.app, 'Check the UI tests and pictures of both groups'))
        self.assertIn('!cancelled()', save)
        self.assertEqual([text.count(gate) for text in (self.build, self.ui, self.app)], [0, 1, 1])
        self.assertEqual(field(save, 'name'), 'ios-design-scenes-${{ github.run_attempt }}')
        self.assertEqual(field(save, 'path'), '${{ runner.temp }}/ios-design-scenes/*.png')
        runs = re.search(r'^        if: \$\{\{ (.*) \}\}\n', save, re.M).group(1)
        missing = field(save, 'if-no-files-found')[len('${{ '):-len(' }}')]
        for outcome in ('success', 'failure', 'skipped'):
            for mode in ('0', '1'):
                values = {'steps.verify.outcome': outcome, 'env.APASSY_IOS_SCENES': mode}
                self.assertEqual(evaluate(runs, values), mode == '1' and outcome != 'skipped')
                self.assertEqual(evaluate(missing, values), 'error' if outcome == 'success' else 'warn')

    def test_a_failure_keeps_the_result_bundle_of_its_group(self):
        save = step(self.ui, 'Save the UI test results after a failure')
        self.assertIn('        if: failure()\n', save)
        self.assertEqual(field(save, 'name'), 'ios-ui-tests-${{ matrix.shard }}-${{ github.run_attempt }}')
        self.assertEqual(field(save, 'path'), '${{ runner.temp }}/ios-ui-tests/')


class IosCacheTests(unittest.TestCase):
    def setUp(self):
        self.build, self.cache = job(CI, 'ios-build'), job(CACHE, 'core')
        self.restore = step(self.build, 'Restore Rust dependencies')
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
            self.assertEqual(code(step(self.build, name)), code(step(self.cache, name)))
        pattern = r'uses: Swatinem/rust-cache@[0-9a-f]{40}|shared-key: .*|cache-bin: .*'
        self.assertEqual(re.findall(pattern, self.restore), re.findall(pattern, self.save))
        self.assertEqual(len(re.findall(pattern, self.save)), 3)
        self.assertIn('    runs-on: macos-26\n', self.build)
        self.assertIn('    runs-on: macos-26\n', self.cache)
        command = '        run: rustup run 1.97.0 bash scripts/ci-ios-app.sh core\n'
        self.assertIn(command, step(self.build, CORE_STEP))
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
