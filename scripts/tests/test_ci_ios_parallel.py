"""scripts/ci-ios-app.sh with inert tools: one build, a runner for each shard of the UI tests, the
review pictures, and the check of the evidence. Never a Simulator, Xcode, XcodeGen or the network."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/ci-ios-app.sh'
APP = 'ios/ApassyCompanion'
UITESTS = ROOT / APP / 'UITests'
CONDITION = 'APASSY_NO_REVIEW_PICTURES'
UDID = '00000000-0000-0000-0000-000000000017'
SHARDS = ('flows', 'rest')
PNG = b'\x89PNG\r\n\x1a\n'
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

final class RequestsUITests: XCTestCase {
    func testOne() {
    }
}

final class LibraryUITests: XCTestCase {
    func testOne() {
    }
}

final class AgentsUITests: XCTestCase {
    @MainActor func testOne() async throws {
    }
}
'''
FLOWS_CASES = ('ConnectUITests/testOne()', 'ConnectUITests/testTwo()', 'RequestsUITests/testOne()',
               'LibraryUITests/testOne()')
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
        # The build, each shard and the check have their own machine: nothing but the carried files is shared.
        self.machines = {name: self.base / f'runner-{name}' for name in ('build', *SHARDS, 'linux')}
        for path in self.machines.values():
            path.mkdir()
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        log = '''printf '%s %s\\n' "${0##*/}" "$*" >> "$CALLS"\n'''
        for name in ['git', 'xcodegen']:
            self.tool(name, log)
        self.tool('xcodebuild', log + '''if [ "$1" = build-for-testing ]; then
    products="$RUNNER_TEMP/ios-dd/Build/Products"
    app="$products/Debug-iphonesimulator/ApassyCompanion.app"
    mkdir -p "$app" "$products/Debug-iphonesimulator/Core.swiftmodule" "$RUNNER_TEMP/ios-dd/Logs"
    [ -n "${NO_TESTRUN:-}" ] || touch "$products/Apassy.xctestrun"
    touch "$app/ApassyCompanion"
    chmod 755 "$app/ApassyCompanion"
    [ -L "$app/link" ] || ln -s ApassyCompanion "$app/link"
    touch "$products/Debug-iphonesimulator/Core.o" "$products/Debug-iphonesimulator/libcore.a"
    exit "${BUILD_STATUS:-0}"
fi
[ "$1" != build ] || exit "${BUILD_STATUS:-0}"
while [ "$1" != -resultBundlePath ]; do shift; done
[ -n "${NO_BUNDLE:-}" ] || mkdir "$2" || exit 98
exit "${TEST_STATUS:-0}"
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
'simctl bootstatus '*) exit "${BOOT_STATUS:-0}" ;;
'simctl install '*) exit "${INSTALL_STATUS:-0}" ;;
'xcresulttool get test-results summary '*) cat "$FIXTURES/summary-$shard.json" ;;
'xcresulttool get test-results tests '*) cat "$FIXTURES/tests-$shard.json" ;;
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
                        FIXTURES=str(self.fixtures), GITHUB_ACTIONS='true')
        for name in ['APASSY_IOS_SCENES', 'APASSY_IOS_SHARD', 'NO_TESTRUN', 'BUILD_STATUS', 'NO_BUNDLE',
                     'TEST_STATUS', 'BOOT_STATUS']:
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
        self.fixture(f'tests-{shard}', cases(names, **other))

    def run_phase(self, phase, scenes=None, shard=None, **changes):
        machine = shard if shard in SHARDS else 'linux' if phase == 'verify' else 'build'
        env = dict(self.env, RUNNER_TEMP=str(self.machines[machine]), **changes)
        if scenes is not None:
            env['APASSY_IOS_SCENES'] = scenes
        if shard is not None:
            env['APASSY_IOS_SHARD'] = shard
        return subprocess.run(['bash', str(self.root / 'scripts/ci-ios-app.sh'), phase], env=env,
                              capture_output=True, text=True, timeout=30)

    def passes(self, phase, scenes=None, shard=None, **changes):
        result = self.run_phase(phase, scenes, shard, **changes)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def build(self, scenes='0'):
        """Build once and carry the archive to the runner of each shard."""
        self.passes('build', scenes)
        for shard in SHARDS:
            shutil.copy2(self.machines['build'] / 'ios-test-build.tar', self.machines[shard])

    def evidence(self, shard, machine=None):
        return self.machines[machine or shard] / 'ios-evidence' / shard

    def carry(self, scenes='0'):
        """Evidence on the Linux runner as ui-tests writes it, from the current fixtures."""
        for shard in SHARDS:
            folder = self.evidence(shard, 'linux')
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir(parents=True)
            (folder / 'xcodebuild-status').write_text('0\n')
            (folder / 'scenes-mode').write_text(f'{scenes}\n')
            for kind in ('summary', 'tests'):
                shutil.copy2(self.fixtures / f'{kind}-{shard}.json', folder / f'{kind}.json')

    def refused(self, message, scenes='0'):
        result = self.run_phase('verify', scenes)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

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

    # The build of a pull request

    def test_a_pull_request_compiles_the_app_without_ui_tests_or_a_simulator(self):
        self.passes('app', '0')
        self.assertEqual(self.calls('xcrun'), [], 'No Simulator is selected or started')
        builds = self.calls('xcodebuild')
        self.assertEqual(len(builds), 1)
        self.assertTrue(builds[0].startswith('xcodebuild build -quiet '))
        self.assertIn(f' -project {APP}/ApassyCompanionCI.xcodeproj -scheme ApassyCompanion ', builds[0])
        self.assertIn(' -destination generic/platform=iOS Simulator ', builds[0])
        self.assertIn(' ARCHS=arm64 CODE_SIGNING_ALLOWED=NO ', builds[0])
        self.assertEqual(list(self.machines['build'].iterdir()), [], 'Nothing to upload')
        self.assertNotIn('ApassyWatch', ''.join(
            line for line in (self.root / APP / 'ApassyCompanionCI.yml').read_text().splitlines(True)
            if not line.lstrip().startswith('#')))

    def test_a_failed_compile_fails_the_phase(self):
        self.assertEqual(self.run_phase('app', '0', BUILD_STATUS='65').returncode, 65)

    def test_the_build_action_of_the_scheme_has_no_ui_tests(self):
        """`xcodebuild build` compiles the build action only, so a pull request skips the UI tests."""
        scheme = ElementTree.parse(
            ROOT / APP / 'ApassyCompanion.xcodeproj/xcshareddata/xcschemes/ApassyCompanion.xcscheme').getroot()

        def targets(action):
            return [item.get('BlueprintName') for item in scheme.find(action).iter('BuildableReference')]
        self.assertEqual(targets('BuildAction'), ['ApassyCompanion'])
        self.assertIn('ApassyCompanionUITests', targets('TestAction'))
        # XcodeGen writes the scheme of the throwaway project from these lines.
        self.assertIn('    scheme:\n      testTargets: [ApassyCompanionUITests]\n',
                      (ROOT / APP / 'project.yml').read_text())

    # The mode

    def test_an_unknown_mode_is_refused_before_any_tool(self):
        for scenes in ['2', 'yes', 'true', ' 1']:
            with self.subTest(scenes=scenes):
                self.assertEqual(self.run_phase('build', scenes).returncode, 2)
                self.assertEqual(self.calls(), [])

    def test_the_later_phases_need_the_mode_of_the_build(self):
        self.build('0')
        self.passes('ui-tests', '0', 'rest')
        for phase, shard in (('ui-tests', 'flows'), ('scenes', 'rest')):
            result = self.run_phase(phase, '1', shard)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('built with APASSY_IOS_SCENES=0', result.stderr)
        self.assertEqual(len(self.calls('xcodebuild test-without-building')), 1)
        self.assertEqual(self.calls('xcrun xcresulttool export'), [])
        self.carry('0')
        self.refused('shard rest: ran with APASSY_IOS_SCENES=0, but verify has 1', '1')

    def test_the_phases_of_a_shard_need_its_name(self):
        for phase in ('ui-tests', 'scenes'):
            for shard in (None, '', 'both', 'flows rest'):
                with self.subTest(phase=phase, shard=shard):
                    result = self.run_phase(phase, '0', shard)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn('APASSY_IOS_SHARD must be flows or rest', result.stderr)
        self.assertEqual(self.calls(), [])

    def test_the_script_runs_on_a_github_runner_only(self):
        for phase in ('build', 'verify'):
            self.assertEqual(self.run_phase(phase, '0', GITHUB_ACTIONS='').returncode, 1)
        self.assertEqual(self.calls(), [])

    # The archive of the build

    def test_the_archive_has_what_the_tests_need_and_no_more(self):
        self.build()
        products = 'ios-dd/Build/Products'
        app = f'{products}/Debug-iphonesimulator/ApassyCompanion.app'
        with tarfile.open(self.machines['build'] / 'ios-test-build.tar') as archive:
            self.assertEqual(sorted(archive.getnames()), sorted([
                'ios-scenes-mode', f'{products}/Apassy.xctestrun', app, f'{app}/ApassyCompanion', f'{app}/link']))
        self.passes('ui-tests', '0', 'rest')
        unpacked = self.machines['rest'] / app
        self.assertTrue(os.access(unpacked / 'ApassyCompanion', os.X_OK))
        self.assertEqual(os.readlink(unpacked / 'link'), 'ApassyCompanion')

    def test_a_failed_build_leaves_no_archive(self):
        for changes in ({'BUILD_STATUS': '65'}, {'NO_TESTRUN': '1'}):
            with self.subTest(changes=changes):
                self.passes('build', '0')
                shutil.rmtree(self.machines['build'] / 'ios-dd')
                self.assertNotEqual(self.run_phase('build', '0', **changes).returncode, 0)
                self.assertFalse((self.machines['build'] / 'ios-test-build.tar').exists())

    def test_no_test_starts_without_a_good_archive(self):
        self.assertNotEqual(self.run_phase('ui-tests', '0', 'flows').returncode, 0)
        archive = self.machines['flows'] / 'ios-test-build.tar'
        archive.write_bytes(b'damaged' * 200)
        self.assertNotEqual(self.run_phase('ui-tests', '0', 'flows').returncode, 0)
        source = self.base / 'source'
        products = source / 'ios-dd/Build/Products'
        products.mkdir(parents=True)
        (source / 'ios-scenes-mode').write_text('0\n')
        for names in ((), ('First', 'Second')):
            for name in names:
                (products / f'{name}.xctestrun').touch()
            with tarfile.open(archive, 'w') as stream:
                for name in ('ios-scenes-mode', 'ios-dd'):
                    stream.add(source / name, name)
            result = self.run_phase('ui-tests', '0', 'flows')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('expected one .xctestrun', result.stderr)
        self.assertEqual(self.calls('xcodebuild'), [])

    # The run

    def shard_run(self, shard):
        """The one test call of the shard."""
        runs = [run for run in self.calls('xcodebuild test-without-building')
                if f'/ios-ui-tests/{shard}.xcresult' in run]
        self.assertEqual(len(runs), 1)
        return runs[0]

    def test_one_build_and_one_simulator_for_each_shard(self):
        self.build()
        for shard in SHARDS:
            before = len(self.calls())
            self.passes('ui-tests', '0', shard)
            calls = self.calls()[before:]
            run = self.shard_run(shard)
            boot = f'xcrun simctl bootstatus {UDID} -b'
            work = self.machines[shard]
            install = (f'xcrun simctl install {UDID} '
                       f'{work}/ios-dd/Build/Products/Debug-iphonesimulator/ApassyCompanion.app')
            self.assertEqual([call for call in calls if call.startswith('xcrun simctl') and ' list ' not in call],
                             [boot, install])
            self.assertLess(calls.index(install), calls.index(run))
            self.assertIn(f' -xctestrun {work}/ios-dd/Build/Products/Apassy.xctestrun ', run)
            self.assertIn(f' -destination platform=iOS Simulator,id={UDID} ', run)
            self.assertIn(f' -derivedDataPath {work}/ios-dd-{shard} ', run)
            self.assertIn(' -parallel-testing-enabled NO -test-timeouts-enabled YES '
                          '-maximum-test-execution-time-allowance 300 ', run)
            for flag in ['-project', '-scheme', '-retry-tests-on-failure', '-test-iterations', '-worker-count']:
                self.assertNotIn(flag, run)
            self.assertEqual([path.name for path in (work / 'ios-evidence').iterdir()], [shard])
        self.assertEqual(len(self.calls('xcodebuild build-for-testing')), 1)
        self.assertEqual(len(self.calls('xcodebuild test-without-building')), 2)

    def test_the_shards_select_complementary_suites(self):
        self.build()
        selection = r'-(only|skip)-testing:ApassyCompanionUITests/(\w+)(?= |$)'
        for shard, kind in (('flows', 'only'), ('rest', 'skip')):
            self.passes('ui-tests', '0', shard)
            self.assertEqual(re.findall(selection, self.shard_run(shard)), [(kind, suite) for suite in FLOWS])
        sources = '\n'.join(path.read_text() for path in UITESTS.glob('*.swift'))
        for suite in FLOWS:
            self.assertRegex(sources, rf'\bclass {suite}: XCTestCase\b', 'A renamed suite spoils the balance')

    def test_no_test_starts_without_a_simulator(self):
        self.build()
        for failure in ({'BOOT_STATUS': '7'}, {'INSTALL_STATUS': '7'}):
            with self.subTest(failure=failure):
                self.assertEqual(self.run_phase('ui-tests', '0', 'flows', **failure).returncode, 7)
                self.assertEqual(self.calls('xcodebuild test-without-building'), [])

    def test_a_failed_shard_keeps_its_status_and_its_evidence(self):
        self.build()
        for shard in SHARDS:
            with self.subTest(shard=shard):
                result = self.run_phase('ui-tests', '0', shard, TEST_STATUS='65')
                self.assertEqual(result.returncode, 65, result.stdout + result.stderr)
                self.assertRegex(result.stdout, rf'shard {shard} ended with status 65 after \d+ s')
                self.assertTrue((self.machines[shard] / f'ios-ui-tests/{shard}.xcresult').is_dir())
                self.assertEqual(sorted(path.name for path in self.evidence(shard).iterdir()),
                                 ['scenes-mode', 'summary.json', 'tests.json', 'xcodebuild-status'])
                self.assertEqual((self.evidence(shard) / 'xcodebuild-status').read_text(), '65\n')

    def test_a_shard_without_readable_results_fails(self):
        self.build()
        for kind in ('summary', 'tests'):
            with self.subTest(kind=kind):
                self.results('rest', REST_CASES)
                (self.fixtures / f'{kind}-rest.json').unlink()
                result = self.run_phase('ui-tests', '0', 'rest')
                self.assertEqual(result.returncode, 1)
                self.assertIn(f'no {kind} from the results of shard rest', result.stderr)
                self.assertFalse((self.evidence('rest') / f'{kind}.json').exists())
                # The status of xcodebuild stays the first reason.
                self.assertEqual(self.run_phase('ui-tests', '0', 'rest', TEST_STATUS='65').returncode, 65)

    # The check of the evidence

    def test_the_phases_work_together_in_both_modes(self):
        names = self.pictures()
        # Both shards have a file 0.png.
        self.export_fixture('flows', names[:5])
        self.export_fixture('rest', names[5:])
        for scenes in ('0', '1'):
            with self.subTest(scenes=scenes):
                self.build(scenes)
                for shard in SHARDS:
                    self.passes('ui-tests', scenes, shard)
                    self.passes('scenes', scenes, shard)
                    target = self.evidence(shard, 'linux')
                    shutil.rmtree(target, ignore_errors=True)
                    shutil.copytree(self.evidence(shard), target)
                before = self.calls()
                self.passes('verify', scenes)
                self.assertEqual(self.calls(), before, 'verify uses no tool of Apple')
                folder = self.machines['linux'] / 'ios-design-scenes'
                found = sorted(path.stem for path in folder.iterdir()) if folder.exists() else []
                self.assertEqual(found, names if scenes == '1' else [])

    def test_missing_or_damaged_evidence_is_refused(self):
        for shard in SHARDS:
            message = f'shard {shard}: missing or damaged evidence'
            for name in ('summary.json', 'tests.json', 'xcodebuild-status', 'scenes-mode'):
                with self.subTest(shard=shard, missing=name):
                    self.carry()
                    (self.evidence(shard, 'linux') / name).unlink()
                    self.refused(message)
            for name in ('summary.json', 'tests.json'):
                for text in ('', '{"testNodes": [', '[]', 'null'):
                    with self.subTest(shard=shard, damaged=name, text=text):
                        self.carry()
                        (self.evidence(shard, 'linux') / name).write_text(text)
                        self.refused(message)
            with self.subTest(shard=shard):
                self.carry()
                shutil.rmtree(self.evidence(shard, 'linux'))
                self.refused(message)

    def test_a_failed_xcodebuild_is_refused_with_complete_results(self):
        self.carry()
        (self.evidence('rest', 'linux') / 'xcodebuild-status').write_text('65\n')
        self.refused('shard rest: xcodebuild ended with status 65')

    def test_a_suite_of_flows_must_be_in_the_sources(self):
        (self.root / APP / 'UITests/SomeUITests.swift').write_text(SOURCE.replace('LibraryUITests', 'OtherUITests'))
        self.carry()
        self.refused('suites of shard flows without a test in the sources: LibraryUITests')

    def test_complete_results_pass(self):
        self.carry()
        output = self.passes('verify', '0').stdout
        self.assertIn('shard flows: 4 UI tests of ConnectUITests, LibraryUITests, RequestsUITests', output)
        self.assertIn('shard rest: 1 UI tests of AgentsUITests', output)
        self.assertIn('5 UI tests ran, 5 in the sources', output)

    def test_a_lost_test_of_either_shard_is_named(self):
        self.results('flows', FLOWS_CASES[:1] + FLOWS_CASES[2:])
        self.carry()
        self.refused('did not run: ConnectUITests/testTwo')
        self.results('flows', FLOWS_CASES)
        self.results('rest', ())
        self.carry()
        self.refused('did not run: AgentsUITests/testOne')

    def test_a_test_in_both_shards_is_refused(self):
        self.results('rest', REST_CASES + FLOWS_CASES[:1])
        self.carry()
        self.refused('ran more than once: ConnectUITests/testOne')

    def test_complete_results_in_the_wrong_shards_are_refused(self):
        self.results('flows', FLOWS_CASES[:1] + FLOWS_CASES[2:])
        self.results('rest', REST_CASES + FLOWS_CASES[1:2])
        self.carry()
        self.refused('ConnectUITests/testTwo ran in rest, expected flows')
        self.results('flows', ())
        self.results('rest', REST_CASES + FLOWS_CASES)
        self.carry()
        self.refused('shard flows: no UI tests ran')

    def test_no_test_at_all_fails(self):
        for shard in SHARDS:
            self.fixture(f'summary-{shard}', summary(0, 0))
            self.fixture(f'tests-{shard}', {'testNodes': []})
        self.carry()
        self.refused('did not run: AgentsUITests/testOne, ConnectUITests/testOne, ConnectUITests/testTwo, '
                     'LibraryUITests/testOne, RequestsUITests/testOne')

    def test_failed_skipped_and_expected_failures_are_refused(self):
        for result, counts in [('Failed', {'failed': 1}), ('Skipped', {'skipped': 1}),
                               ('Expected Failure', {'expected': 1})]:
            with self.subTest(result=result):
                self.results('flows', FLOWS_CASES, summary(4, 3, **counts), testTwo=result)
                self.carry()
                self.refused('did not pass: ConnectUITests/testTwo')

    def test_incomplete_counts_are_refused(self):
        for shard, names in [('flows', FLOWS_CASES), ('rest', REST_CASES)]:
            count = len(names)
            for counts in [summary(count + 1, count), summary(count, count - 1), {}]:
                with self.subTest(shard=shard, counts=counts):
                    self.results(shard, names, counts)
                    self.carry()
                    self.refused(f'shard {shard}: expected {count} passed tests and nothing else')
            self.results(shard, names)

    def test_an_unknown_test_is_refused(self):
        self.results('rest', REST_CASES + ('ThirdUITests/testOne()',))
        self.carry()
        self.refused('not found in the sources: ThirdUITests/testOne')

    def test_the_check_finds_every_test_of_the_real_sources(self):
        """Two ways to count: each `func test` in the sources must be a name that the check expects."""
        shutil.rmtree(self.root / APP / 'UITests')
        shutil.copytree(UITESTS, self.root / APP / 'UITests')
        count = sum(len(re.findall(r'^[^/\n]*\bfunc test\w*\(', path.read_text(), re.M))
                    for path in UITESTS.glob('*.swift'))
        self.assertGreater(count, 0)
        self.carry()
        self.assertIn(f'{count} in the sources', self.run_phase('verify', '0').stdout)

    # The pictures

    def test_a_routine_run_exports_nothing(self):
        self.build('0')
        for shard in SHARDS:
            self.passes('ui-tests', '0', shard)
            self.passes('scenes', '0', shard)
            self.assertFalse((self.evidence(shard) / 'pictures').exists())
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
            (folder / f'{index}.png').write_bytes(PNG)
            attachments.append({
                'exportedFileName': f'{index}.png',
                'suggestedHumanReadableName': f'{name}_0_{UDID}.png'})
        (folder / 'manifest.json').write_text(json.dumps([{'attachments': attachments}]))

    def test_a_failed_shard_exports_the_pictures_that_it_has(self):
        names = self.pictures()
        self.build('1')
        self.assertEqual(self.run_phase('ui-tests', '1', 'rest', TEST_STATUS='65').returncode, 65)
        self.export_fixture('rest', names[:3] + ['a-failure'])
        self.passes('scenes', '1', 'rest')
        folder = self.evidence('rest') / 'pictures'
        self.assertEqual(sorted(path.stem for path in folder.iterdir()), names[:3])
        # One lost file does not lose the others.
        (self.fixtures / 'attachments-rest/0.png').unlink()
        result = self.run_phase('scenes', '1', 'rest')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'picture {names[0]} is lost', result.stderr)
        self.assertEqual(sorted(path.stem for path in folder.iterdir()), names[1:3])

    def test_a_shard_without_a_readable_bundle_fails_the_export(self):
        self.build('1')
        self.passes('ui-tests', '1', 'flows')
        self.assertNotEqual(self.run_phase('scenes', '1', 'flows').returncode, 0, 'The export fails')
        self.export_fixture('flows', [])
        (self.fixtures / 'attachments-flows/manifest.json').write_text('[')
        self.assertNotEqual(self.run_phase('scenes', '1', 'flows').returncode, 0, 'The manifest is damaged')
        self.assertEqual(self.run_phase('ui-tests', '1', 'flows', TEST_STATUS='70', NO_BUNDLE='1').returncode, 70)
        result = self.run_phase('scenes', '1', 'flows')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no UI test results of shard flows', result.stderr)

    def carry_pictures(self, shard, names):
        folder = self.evidence(shard, 'linux') / 'pictures'
        folder.mkdir()
        for name in names:
            (folder / f'{name}.png').write_bytes(PNG)
        return folder

    def test_a_review_run_needs_all_47_pictures(self):
        names = self.pictures()
        self.assertEqual(len(names), 47)
        self.carry('1')
        flows = self.carry_pictures('flows', names[:5])
        self.carry_pictures('rest', names[5:])
        self.assertIn('47 of 47 pictures', self.passes('verify', '1').stdout)
        final = self.machines['linux'] / 'ios-design-scenes'
        self.assertEqual(sorted(path.stem for path in final.iterdir()), names)
        (flows / f'{names[0]}.png').write_bytes(b'')
        self.refused(f'shard flows: {names[0]}.png is not a PNG file', '1')
        (flows / f'{names[0]}.png').unlink()
        self.refused(f'missing pictures: {names[0]}', '1')
        self.assertEqual(sorted(path.stem for path in final.iterdir()), names[1:])

    def test_one_lost_shard_keeps_the_pictures_of_the_other(self):
        names = self.pictures()
        for lost, kept in [('flows', 'rest'), ('rest', 'flows')]:
            with self.subTest(lost=lost):
                self.carry('1')
                shutil.rmtree(self.evidence(lost, 'linux'))
                # Even with all pictures in the other shard, a success needs both.
                self.carry_pictures(kept, names)
                self.refused(f'shard {lost}: missing or damaged evidence', '1')
                self.assertEqual(len(list((self.machines['linux'] / 'ios-design-scenes').iterdir())), 47)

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
