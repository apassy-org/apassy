"""scripts/ci-ios-app.sh with inert tools: the parallel UI tests, the review pictures, and the check of
the results. Never a Simulator, Xcode, XcodeGen or the network."""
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
SOURCE = '''import XCTest

/// func testInAComment() is no test.
@MainActor
final class FirstUITests: XCTestCase {
    func testOne() {
    }
    func testTwo() throws {
    }
    private func helper() {}
}

final class SecondUITests: XCTestCase {
    @MainActor func testOne() async throws {
    }
}
'''
CASES = ('FirstUITests/testOne()', 'FirstUITests/testTwo()', 'SecondUITests/testOne()')


def summary(total=3, passed=3, failed=0, skipped=0, expected=0):
    return {'totalTestCount': total, 'passedTests': passed, 'failedTests': failed, 'skippedTests': skipped,
            'expectedFailures': expected}


def cases(names=CASES, **results):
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
        self.tool('xcodebuild', log + '''case "$1" in
test-without-building) mkdir -p "$RUNNER_TEMP/ios-ui-tests.xcresult"; exit "${UI_STATUS:-0}" ;;
esac
''')
        self.tool('xcrun', log + '''case "$*" in
*--show-sdk-version) echo 26.5 ;;
'simctl list devices available --json') cat "$FIXTURES/devices.json" ;;
'xcresulttool get test-results summary '*) cat "$FIXTURES/summary.json" ;;
'xcresulttool get test-results tests '*) cat "$FIXTURES/cases.json" ;;
'xcresulttool export attachments '*) cp -R "$FIXTURES/attachments" "$RUNNER_TEMP/ios-attachments" ;;
esac
''')
        self.fixtures = self.base / 'fixtures'
        self.fixtures.mkdir()
        self.fixture('devices', {'devices': {'com.apple.CoreSimulator.SimRuntime.iOS-26-5': [
            {'name': 'iPhone 17', 'udid': UDID}]}})
        self.fixture('summary', summary())
        self.fixture('cases', cases())
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}', CALLS=str(self.base / 'calls'),
                        FIXTURES=str(self.fixtures), RUNNER_TEMP=str(self.work), GITHUB_ACTIONS='true')
        for name in ['APASSY_IOS_SCENES', 'UI_TESTS_OUTCOME', 'UI_STATUS']:
            self.env.pop(name, None)

    def tool(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\n' + body)
        path.chmod(0o755)

    def fixture(self, name, value):
        (self.fixtures / f'{name}.json').write_text(json.dumps(value))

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

    def test_the_ci_scheme_is_parallel_in_both_modes(self):
        for scenes in ['0', '1', None]:
            with self.subTest(scenes=scenes):
                self.assertIn('    scheme:\n      testTargets:\n        - name: ApassyCompanionUITests\n'
                              '          parallelizable: true\n', self.spec(scenes))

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
        for line in ['      testTargets: [ApassyCompanionUITests]\n', '        TEST_TARGET_NAME: ApassyCompanion\n']:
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

    def test_one_build_and_two_parallel_workers_without_retries(self):
        self.passes('build', '0')
        self.passes('ui-tests', '0')
        self.assertEqual(len(self.calls('xcodebuild build-for-testing')), 1)
        runs = self.calls('xcodebuild test-without-building')
        self.assertEqual(len(runs), 1)
        self.assertIn(' -parallel-testing-enabled YES -parallel-testing-worker-count 2 ', runs[0])
        self.assertIn(f'platform=iOS Simulator,id={UDID}', runs[0])
        for flag in ['-retry-tests-on-failure', '-test-iterations', '-skip-testing', '-only-testing']:
            self.assertNotIn(flag, runs[0])
        # The clones copy the migrated data of the first boot; the source must not run beside them.
        order = [self.calls().index(call) for call in
                 [f'xcrun simctl bootstatus {UDID} -b', f'xcrun simctl shutdown {UDID}', runs[0]]]
        self.assertEqual(order, sorted(order))

    def test_a_failed_run_keeps_its_status(self):
        self.passes('build', '0')
        self.assertEqual(self.run_phase('ui-tests', '0', UI_STATUS='65').returncode, 65)

    # The results

    def refused(self, message):
        result = self.run_phase('ui-tests', '0')
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_complete_results_pass(self):
        self.passes('build', '0')
        self.assertIn('3 in the sources', self.passes('ui-tests', '0').stdout)

    def test_a_lost_test_is_named(self):
        self.passes('build', '0')
        self.fixture('summary', summary(total=2, passed=2))
        self.fixture('cases', cases(CASES[:2]))
        self.refused('did not run: SecondUITests/testOne')

    def test_no_test_at_all_fails(self):
        self.passes('build', '0')
        self.fixture('summary', summary(total=0, passed=0))
        self.fixture('cases', {'testNodes': []})
        self.refused('did not run: FirstUITests/testOne, FirstUITests/testTwo, SecondUITests/testOne')

    def test_failed_skipped_and_expected_failures_are_refused(self):
        self.passes('build', '0')
        for result, counts in [('Failed', {'failed': 1}), ('Skipped', {'skipped': 1}),
                               ('Expected Failure', {'expected': 1})]:
            with self.subTest(result=result):
                self.fixture('summary', summary(passed=2, **counts))
                self.fixture('cases', cases(testTwo=result))
                self.refused('did not pass: FirstUITests/testTwo')

    def test_incomplete_counts_are_refused(self):
        self.passes('build', '0')
        for counts in [summary(total=4), summary(passed=2), {}]:
            with self.subTest(counts=counts):
                self.fixture('summary', counts)
                self.refused('expected 3 passed tests and nothing else')

    def test_an_unknown_test_is_refused(self):
        self.passes('build', '0')
        self.fixture('cases', cases(CASES + ('ThirdUITests/testOne()',)))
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

    def export_fixture(self, names):
        folder = self.fixtures / 'attachments'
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
        self.export_fixture(names)
        self.assertIn('47 of 47 pictures', self.passes('scenes', '1').stdout)
        self.assertEqual(sorted(path.stem for path in (self.work / 'ios-design-scenes').iterdir()), names)
        self.export_fixture(names[1:])
        result = self.run_phase('scenes', '1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'missing: {names[0]}', result.stdout)
        self.passes('scenes', '1', UI_TESTS_OUTCOME='failure')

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
