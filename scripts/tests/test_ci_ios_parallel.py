"""scripts/ci-ios-app.sh with inert tools: the two shards of the UI tests, the review pictures, and
the check of the results. Never a Simulator, Xcode, XcodeGen or the network."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/ci-ios-app.sh'
APP = 'ios/ApassyCompanion'
UITESTS = ROOT / APP / 'UITests'
CONDITION = 'APASSY_NO_REVIEW_PICTURES'
UDID = '00000000-0000-0000-0000-000000000017'
CLONE = '00000000-0000-0000-0000-000000000018'
FLOWS = ['ConnectUITests', 'RequestsUITests', 'LibraryUITests']
SOURCE = '''import XCTest

/// func testInAComment() is no test.
@MainActor
final class ConnectUITests: XCTestCase {
    func testOne() {
    }
    func testTwo() throws {
    }
    private func helper() {}
}

final class AgentsUITests: XCTestCase {
    @MainActor func testOne() async throws {
    }
}
'''
FLOWS_CASES = ('ConnectUITests/testOne()', 'ConnectUITests/testTwo()')
REST_CASES = ('AgentsUITests/testOne()',)


def summary(total, passed, failed=0, skipped=0, expected=0):
    return {'totalTestCount': total, 'passedTests': passed, 'failedTests': failed, 'skippedTests': skipped,
            'expectedFailures': expected}


def cases(names, **results):
    """The tree of `xcresulttool get test-results tests`. `results` has other results by method name."""
    suites = {}
    for name in names:
        suite, method = name.split('/')
        suites.setdefault(suite, []).append({
            'nodeType': 'Test Case', 'name': method, 'nodeIdentifier': name,
            'result': results.get(method.removesuffix('()'), 'Passed'),
        })
    return {'testNodes': [{'nodeType': 'Test Plan', 'name': 'ApassyCompanion', 'children': [
        {'nodeType': 'UI test bundle', 'name': 'ApassyCompanionUITests', 'children': [
            {'nodeType': 'Test Suite', 'name': suite, 'children': children} for suite, children in suites.items()]}]}]}


class IosParallelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'repository'
        (self.root / 'scripts').mkdir(parents=True)
        shutil.copy2(SCRIPT, self.root / 'scripts')
        (self.root / APP / 'UITests').mkdir(parents=True)
        shutil.copy2(ROOT / APP / 'project.yml', self.root / APP)
        (self.root / APP / 'UITests/SomeUITests.swift').write_text(SOURCE)
        self.work = self.base / 'work'
        self.work.mkdir()
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        log = '''printf '%s %s\\n' "${0##*/}" "$*" >> "$CALLS"\n'''
        for name in ['git', 'xcodegen']:
            self.tool(name, log)
        # A shard passes only while the other one runs too: each waits for the start of the other.
        self.tool('xcodebuild', log + '''if [ "$1" = build-for-testing ]; then
    mkdir -p "$RUNNER_TEMP/ios-dd/Build/Products"
    touch "$RUNNER_TEMP/ios-dd/Build/Products/Apassy.xctestrun"
    exit 0
fi
while [ "$1" != -resultBundlePath ]; do shift; done
mkdir "$2" || exit 98
shard=$(basename "$2" .xcresult)
case "$shard" in flows) other=rest status=${FLOWS_STATUS:-0} ;; *) other=flows status=${REST_STATUS:-0} ;; esac
for _ in $(seq 100); do
    [ ! -d "$RUNNER_TEMP/ios-ui-tests/$other.xcresult" ] || break
    sleep 0.1
done
[ -d "$RUNNER_TEMP/ios-ui-tests/$other.xcresult" ] || exit 99
[ "$shard" != "${SLOW_SHARD:-}" ] || sleep 1
echo "finished $shard" >> "$CALLS"
exit "$status"
''')
        self.tool('xcrun', log + '''shard=
output=
previous=
for argument in "$@"; do
    case "$previous" in
    --path) shard=$(basename "$argument" .xcresult) ;;
    --output-path) output=$argument ;;
    esac
    previous=$argument
done
case "$*" in
*--show-sdk-version) echo 26.5 ;;
'simctl list devices available --json') cat "$FIXTURES/devices.json" ;;
'simctl clone '*) echo "$CLONE" ;;
'simctl bootstatus '"$CLONE"*) exit "${CLONE_BOOT_STATUS:-0}" ;;
'xcresulttool get test-results summary '*) cat "$FIXTURES/summary-$shard.json" ;;
'xcresulttool get test-results tests '*) cat "$FIXTURES/cases-$shard.json" ;;
'xcresulttool export attachments '*) cp -R "$FIXTURES/attachments-$shard" "$output" ;;
esac
''')
        self.fixtures = self.base / 'fixtures'
        self.fixtures.mkdir()
        self.fixture('devices', {'devices': {'com.apple.CoreSimulator.SimRuntime.iOS-26-5': [
            {'name': 'iPhone 17', 'udid': UDID}]}})
        self.results('flows', FLOWS_CASES)
        self.results('rest', REST_CASES)
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}', CALLS=str(self.base / 'calls'),
                        FIXTURES=str(self.fixtures), CLONE=CLONE, RUNNER_TEMP=str(self.work), GITHUB_ACTIONS='true')
        for name in ['APASSY_IOS_SCENES', 'UI_TESTS_OUTCOME', 'FLOWS_STATUS', 'REST_STATUS', 'SLOW_SHARD',
                     'CLONE_BOOT_STATUS']:
            self.env.pop(name, None)

    def tool(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\n' + body)
        path.chmod(0o755)

    def fixture(self, name, value):
        (self.fixtures / f'{name}.json').write_text(json.dumps(value))

    def results(self, shard, names, counts=None, **other):
        """The results of one shard: all `names` passed, but for `counts` and `other`, see `cases`."""
        self.fixture(f'summary-{shard}', summary(len(names), len(names)) if counts is None else counts)
        self.fixture(f'cases-{shard}', cases(names, **other))

    def run_phase(self, phase, scenes=None, **changes):
        env = dict(self.env, **changes)
        if scenes is not None:
            env['APASSY_IOS_SCENES'] = scenes
        return subprocess.run(['bash', str(self.root / 'scripts/ci-ios-app.sh'), phase], env=env,
                              capture_output=True, text=True, timeout=30)

    def passes(self, phase, scenes=None, **changes):
        result = self.run_phase(phase, scenes, **changes)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def calls(self, start=''):
        path = self.base / 'calls'
        lines = path.read_text().splitlines() if path.exists() else []
        return [line for line in lines if line.startswith(start)]

    def spec(self, scenes):
        self.passes('build', scenes)
        return (self.root / APP / 'ApassyCompanionCI.yml').read_text()

    # The throwaway spec

    def test_only_a_routine_run_compiles_the_ui_tests_without_pictures(self):
        routine = self.spec('0')
        setting = f'        SWIFT_ACTIVE_COMPILATION_CONDITIONS: $(inherited) {CONDITION}\n'
        self.assertEqual(routine.count(CONDITION), 1)
        self.assertIn(setting, routine[routine.index('\n  ApassyCompanionUITests:\n'):])
        review = self.spec('1')
        self.assertNotIn(CONDITION, review)
        self.assertEqual(routine.replace(setting, ''), review)
        self.assertEqual(self.spec(None), review, 'Without the variable, the pictures are on')

    def test_the_shipping_project_is_not_changed(self):
        source = (ROOT / APP / 'project.yml').read_text()
        self.passes('build', '0')
        self.assertEqual((self.root / APP / 'project.yml').read_text(), source)
        self.assertNotIn(CONDITION, source)
        self.assertNotIn(CONDITION, (ROOT / APP / 'ApassyCompanion.xcodeproj/project.pbxproj').read_text())

    def test_a_changed_project_spec_stops_the_build(self):
        path = self.root / APP / 'project.yml'
        source = path.read_text()
        for line in ['      - target: ApassyWatch\n        embed: true\n',
                     '        TEST_TARGET_NAME: ApassyCompanion\n']:
            with self.subTest(line=line):
                self.assertEqual(source.count(line), 1)
                path.write_text(source.replace(line, ''))
                self.assertNotEqual(self.run_phase('build', '0').returncode, 0)
                self.assertEqual(self.calls('xcodebuild'), [])

    # The mode

    def test_an_unknown_mode_is_refused_before_any_tool(self):
        for scenes in ['2', 'yes', 'true', ' 1']:
            with self.subTest(scenes=scenes):
                self.assertEqual(self.run_phase('build', scenes).returncode, 2)
                self.assertEqual(self.calls(), [])

    def test_the_later_phases_need_the_mode_of_the_build(self):
        self.passes('build', '0')
        result = self.run_phase('ui-tests', '1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('built with APASSY_IOS_SCENES=0', result.stderr)
        self.assertEqual(self.calls('xcodebuild test-without-building'), [])
        self.passes('ui-tests', '0')
        self.assertNotEqual(self.run_phase('scenes', '1').returncode, 0)

    # The run

    def shard_runs(self):
        """The one test call of each shard: flows, rest."""
        runs = self.calls('xcodebuild test-without-building')
        self.assertEqual(len(runs), 2)
        return [next(run for run in runs if f'/ios-ui-tests/{shard}.xcresult' in run) for shard in ('flows', 'rest')]

    def test_one_build_and_two_shards_at_the_same_time(self):
        self.passes('build', '0')
        self.passes('ui-tests', '0')
        self.assertEqual(len(self.calls('xcodebuild build-for-testing')), 1)
        runs = self.shard_runs()
        for run, shard, udid in zip(runs, ('flows', 'rest'), (UDID, CLONE)):
            self.assertIn(f' -xctestrun {self.work}/ios-dd/Build/Products/Apassy.xctestrun ', run)
            self.assertIn(f' -destination platform=iOS Simulator,id={udid} ', run)
            self.assertIn(f' -derivedDataPath {self.work}/ios-dd-{shard} ', run)
            self.assertIn(' -parallel-testing-enabled NO -test-timeouts-enabled YES '
                          '-maximum-test-execution-time-allowance 300 ', run)
            for flag in ['-project', '-scheme', '-retry-tests-on-failure', '-test-iterations', '-worker-count']:
                self.assertNotIn(flag, run)

    def test_the_shards_select_complementary_suites(self):
        self.passes('build', '0')
        self.passes('ui-tests', '0')
        flows, rest = self.shard_runs()
        selection = r'-(only|skip)-testing:ApassyCompanionUITests/(\w+)(?= |$)'
        self.assertEqual(re.findall(selection, flows), [('only', suite) for suite in FLOWS])
        self.assertEqual(re.findall(selection, rest), [('skip', suite) for suite in FLOWS])
        sources = '\n'.join(path.read_text() for path in UITESTS.glob('*.swift'))
        for suite in FLOWS:
            self.assertRegex(sources, rf'\bclass {suite}: XCTestCase\b', 'A renamed suite spoils the balance')

    def test_both_simulators_are_ready_before_the_first_test(self):
        """The clone copies the migrated data of the first boot, and simctl clones no booted Simulator."""
        self.passes('build', '0')
        self.passes('ui-tests', '0')
        self.assertEqual([call.split()[2:4] for call in self.calls('xcrun simctl') if ' list ' not in call], [
            ['bootstatus', UDID], ['shutdown', UDID], ['clone', UDID], ['boot', UDID], ['boot', CLONE],
            ['bootstatus', UDID], ['bootstatus', CLONE]])
        calls = self.calls()
        self.assertLess(calls.index(f'xcrun simctl bootstatus {CLONE} -b'),
                        min(calls.index(run) for run in self.shard_runs()))

    def test_no_test_starts_without_both_simulators(self):
        self.passes('build', '0')
        self.assertEqual(self.run_phase('ui-tests', '0', CLONE_BOOT_STATUS='7').returncode, 7)
        self.assertEqual(self.calls('xcodebuild test-without-building'), [])

    def test_the_products_must_have_exactly_one_test_run(self):
        self.passes('build', '0')
        products = self.work / 'ios-dd/Build/Products'
        (products / 'Second.xctestrun').touch()
        self.refused('expected one .xctestrun')
        for path in products.iterdir():
            path.unlink()
        self.refused('expected one .xctestrun')
        self.assertEqual(self.calls('xcodebuild test-without-building'), [])

    def test_a_failed_shard_keeps_its_status_and_waits_for_the_other(self):
        self.passes('build', '0')
        for failed, slow in [('flows', 'rest'), ('rest', 'flows')]:
            with self.subTest(failed=failed):
                (self.base / 'calls').unlink()
                result = self.run_phase('ui-tests', '0', SLOW_SHARD=slow, **{f'{failed.upper()}_STATUS': '65'})
                self.assertEqual(result.returncode, 65, result.stdout + result.stderr)
                self.assertEqual(self.calls('finished'), [f'finished {failed}', f'finished {slow}'])
                self.assertRegex(result.stdout, rf'shard {failed} ended with status 65 after \d+ s')
                self.assertRegex(result.stdout, rf'shard {slow} ended with status 0 after \d+ s')
                for shard in ('flows', 'rest'):
                    self.assertTrue((self.work / f'ios-ui-tests/{shard}.xcresult').is_dir())

    # The results

    def refused(self, message):
        result = self.run_phase('ui-tests', '0')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_complete_results_pass(self):
        self.passes('build', '0')
        output = self.passes('ui-tests', '0').stdout
        self.assertIn('shard flows: 2 UI tests of ConnectUITests', output)
        self.assertIn('shard rest: 1 UI tests of AgentsUITests', output)
        self.assertIn('3 UI tests ran, 3 in the sources', output)

    def test_a_lost_test_of_either_shard_is_named(self):
        self.passes('build', '0')
        self.results('flows', FLOWS_CASES[:1])
        self.refused('did not run: ConnectUITests/testTwo')
        self.results('flows', FLOWS_CASES)
        self.results('rest', ())
        self.refused('did not run: AgentsUITests/testOne')

    def test_a_test_in_both_shards_is_refused(self):
        self.passes('build', '0')
        self.results('rest', REST_CASES + FLOWS_CASES[:1])
        self.refused('ran more than once: ConnectUITests/testOne')

    def test_complete_results_in_the_wrong_shards_are_refused(self):
        self.passes('build', '0')
        self.results('flows', FLOWS_CASES[:1])
        self.results('rest', REST_CASES + FLOWS_CASES[1:])
        self.refused('ConnectUITests/testTwo ran in rest, expected flows')
        self.results('flows', ())
        self.results('rest', REST_CASES + FLOWS_CASES)
        self.refused('shard flows: no UI tests ran')

    def test_no_test_at_all_fails(self):
        self.passes('build', '0')
        for shard in ('flows', 'rest'):
            self.fixture(f'summary-{shard}', summary(0, 0))
            self.fixture(f'cases-{shard}', {'testNodes': []})
        self.refused('did not run: AgentsUITests/testOne, ConnectUITests/testOne, ConnectUITests/testTwo')

    def test_failed_skipped_and_expected_failures_are_refused(self):
        self.passes('build', '0')
        for result, counts in [('Failed', {'failed': 1}), ('Skipped', {'skipped': 1}),
                               ('Expected Failure', {'expected': 1})]:
            with self.subTest(result=result):
                self.results('flows', FLOWS_CASES, summary(2, 1, **counts), testTwo=result)
                self.refused('did not pass: ConnectUITests/testTwo')

    def test_incomplete_counts_are_refused(self):
        self.passes('build', '0')
        for shard, names in [('flows', FLOWS_CASES), ('rest', REST_CASES)]:
            count = len(names)
            for counts in [summary(count + 1, count), summary(count, count - 1), {}]:
                with self.subTest(shard=shard, counts=counts):
                    self.results(shard, names, counts)
                    self.refused(f'shard {shard}: expected {count} passed tests and nothing else')
            self.results(shard, names)

    def test_an_unknown_test_is_refused(self):
        self.passes('build', '0')
        self.results('rest', REST_CASES + ('ThirdUITests/testOne()',))
        self.refused('not found in the sources: ThirdUITests/testOne')

    def test_the_check_finds_every_test_of_the_real_sources(self):
        """Two ways to count: each `func test` in the sources must be a name that the check expects."""
        shutil.rmtree(self.root / APP / 'UITests')
        shutil.copytree(UITESTS, self.root / APP / 'UITests')
        count = sum(len(re.findall(r'^[^/\n]*\bfunc test\w*\(', path.read_text(), re.M))
                    for path in UITESTS.glob('*.swift'))
        self.assertGreater(count, 0)
        self.passes('build', '0')
        self.assertIn(f'{count} in the sources', self.run_phase('ui-tests', '0').stdout)

    # The pictures

    def test_a_routine_run_exports_nothing(self):
        self.passes('build', '0')
        self.passes('ui-tests', '0')
        self.passes('scenes', '0')
        self.assertEqual(self.calls('xcrun xcresulttool export'), [])

    def pictures(self):
        """Every picture that the sources make for the export."""
        design = (UITESTS / 'DesignScenesUITests.swift').read_text()
        scenes = set(re.findall(r'"(\d\d-ios-[a-z-]+)"', design))
        return sorted({f'{scene}-{look}' for scene in scenes for look in ('dark', 'light')} | {
            'one-list-waiting', 'one-list-nothing-waits', 'one-list-earlier-day', 'search-largest-text',
            'agents-settings'})

    def export_fixture(self, shard, names):
        folder = self.fixtures / f'attachments-{shard}'
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        attachments = []
        for index, name in enumerate(names):
            (folder / f'{index}.png').write_bytes(b'png')
            attachments.append({
                'exportedFileName': f'{index}.png',
                'suggestedHumanReadableName': f'{name}_0_{UDID}.png'})
        (folder / 'manifest.json').write_text(json.dumps([{'attachments': attachments}]))

    def test_missing_results_fail_export_after_successful_ui_tests(self):
        self.assertNotEqual(self.run_phase('scenes', '1', UI_TESTS_OUTCOME='success').returncode, 0)
        self.passes('scenes', '1', UI_TESTS_OUTCOME='failure')
        self.assertEqual(self.calls('xcrun xcresulttool export'), [])

    def test_a_review_run_needs_all_47_pictures(self):
        names = self.pictures()
        self.assertEqual(len(names), 47)
        self.passes('build', '1')
        self.passes('ui-tests', '1')
        # Both shards have a file 0.png, so the exports must not share a folder.
        self.export_fixture('flows', names[:5])
        self.export_fixture('rest', names[5:])
        self.assertIn('47 of 47 pictures', self.passes('scenes', '1').stdout)
        self.assertEqual(sorted(path.stem for path in (self.work / 'ios-design-scenes').iterdir()), names)
        self.export_fixture('flows', names[1:5])
        result = self.run_phase('scenes', '1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'missing: {names[0]}', result.stdout)
        self.passes('scenes', '1', UI_TESTS_OUTCOME='failure')

    def test_one_lost_bundle_keeps_the_pictures_of_the_other(self):
        names = self.pictures()
        self.passes('build', '1')
        self.passes('ui-tests', '1')
        for lost, kept in [('flows', 'rest'), ('rest', 'flows')]:
            for damage in ['export', 'bundle']:
                with self.subTest(lost=lost, damage=damage):
                    bundle = self.work / f'ios-ui-tests/{lost}.xcresult'
                    # Even with all pictures in the other bundle, a success needs both.
                    self.export_fixture(kept, names)
                    self.export_fixture(lost, [])
                    if damage == 'export':
                        shutil.rmtree(self.fixtures / f'attachments-{lost}')
                    else:
                        bundle.rmdir()
                    result = self.passes('scenes', '1', UI_TESTS_OUTCOME='failure')
                    self.assertIn(f'no attachments from shard {lost}', result.stderr)
                    self.assertEqual(len(list((self.work / 'ios-design-scenes').iterdir())), 47)
                    self.assertNotEqual(self.run_phase('scenes', '1').returncode, 0)
                    bundle.mkdir(exist_ok=True)

    def test_the_sources_make_review_pictures_only_behind_the_switch(self):
        support = (UITESTS / 'UITestSupport.swift').read_text()
        self.assertRegex(support, rf'#if {CONDITION}\n\s+static let areOn = false\n'
                                  r'\s+#else\n\s+static let areOn = true\n')
        guard = 'guard ReviewPictures.areOn else { return }'
        makers = []
        for path in sorted(UITESTS.glob('*.swift')):
            for function in re.split(r'(?m)^(?=    (?:@?\w+ )*func )', path.read_text())[1:]:
                name = re.search(r'func (\w+)', function)[1]
                body = function.split('\n    }\n')[0]
                for call in ['XCTAttachment(', 'app.setAppearance(']:
                    if call in body:
                        makers.append(name)
                        # The prompt of iOS is a proof of a failure, not a picture for a review.
                        if name != 'assertNoSystemSavePasswordPrompt':
                            self.assertIn(guard, body[:body.index(call)], f'{path.name}: {name}')
        self.assertIn('keepScreenshot', makers)
        self.assertIn('capture', makers)


if __name__ == '__main__':
    unittest.main()
