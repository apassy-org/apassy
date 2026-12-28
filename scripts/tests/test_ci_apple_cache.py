"""The build cache of the Apple apps: exact inputs, trusted writers, no reused test programs."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
ACTION = ROOT / '.github/actions/apple-build-cache'
SPEC = importlib.util.spec_from_file_location('apple_build_cache', ACTION / 'cache.py')
cache = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cache)

TOOLS = {'rustc': 'rustc 1.97.0', 'swift': 'Swift 6.2', 'xcode': 'Build 1', 'arch': 'arm64', 'macosx sdk': '26A1'}
OLD = 1_700_000_000_123_456_789
FILES = {
    'Cargo.toml': 'workspace',
    'Cargo.lock': 'lock',
    'src/lib.rs': 'root crate',
    'crates/apassy-mac-core/src/lib.rs': 'mac core',
    'crates/apassy-mac-core/tests/ffi.rs': 'mac core test',
    'crates/apassy-relay/deploy/worker/index.js': 'worker',
    'crates/apassy-relay/deploy/worker/public/share.js': 'share page',
    'ios/ApassyCore/src/lib.rs': 'ios core',
    'ios/ApassyCore/include/ApassyCoreFFI/apassy_core.h': 'header',
    'ios/ApassyVaultKit/Package.swift': 'vault kit',
    'ios/ApassyCompanion/Sources/Models/Model.swift': 'model',
    'ios/ApassyCompanion/Sources/Views/Screen.swift': 'screen',
    'ios/ApassyCompanion/ModelTests/Package.swift': 'model tests',
    'mac/ApassyMacKit/Package.swift': 'mac kit',
    'mac/Apassy/Screen.swift': 'mac screen',
    'mac/project.yml': 'mac project',
    'scripts/mac-project.sh': 'project generator',
    '.github/actions/setup-xcodegen/action.yml': 'pinned generator',
    '.github/actions/attest/action.yml': 'other action',
    'native/ApassyHelper/main.swift': 'helper',
    'docs/readme.md': 'text',
}
LINK = 'ios/ApassyCompanion/ModelTests/Sources/AppModels/Model.swift'


class CacheCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='apassy-apple-cache-')
        self.addCleanup(directory.cleanup)
        base = Path(directory.name).resolve()
        self.root, self.temp = base / 'checkout', base / 'runner-temp'
        self.temp.mkdir()
        self.checkout()
        self.github_output = base / 'output'
        environment = {
            'PATH': os.environ['PATH'], 'RUNNER_TEMP': str(self.temp),
            'GITHUB_WORKSPACE': str(self.root), 'GITHUB_OUTPUT': str(self.github_output),
        }
        patches = (mock.patch.dict(os.environ, environment, clear=True),
                   mock.patch.object(cache, 'toolchain', lambda root, app: dict(TOOLS)))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def checkout(self):
        """A fresh checkout: the same files, with new modification times."""
        shutil.rmtree(self.root, ignore_errors=True)
        for name, text in FILES.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')
        link = self.root / LINK
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to('../../../Sources/Models/Model.swift')
        subprocess.run(['git', 'init', '-q', '.'], cwd=self.root, check=True)
        subprocess.run(['git', 'add', '-A'], cwd=self.root, check=True)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def key(self, app, part, tools=TOOLS):
        return cache.key(self.root, app, part, cache.read_inputs(self.root, app, part), tools)

    def run_command(self, command, app, **hits):
        self.github_output.write_text('', encoding='utf-8')
        log = io.StringIO()
        with mock.patch.dict(os.environ, hits), contextlib.redirect_stdout(log):
            self.assertEqual(cache.main([command, app]), 0)
        lines = self.github_output.read_text(encoding='utf-8').splitlines()
        return dict(line.split('=', 1) for line in lines), log.getvalue()

    def age(self, *names):
        for name in names:
            os.utime(self.root / name, ns=(OLD, OLD))

    def modified(self, name):
        return (self.root / name).stat().st_mtime_ns


class KeyTests(CacheCase):
    def test_same_content_has_the_same_key_after_a_new_checkout(self):
        before = {(app, part): self.key(app, part) for app in cache.APPS for part in cache.PARTS}
        self.age('src/lib.rs', 'mac/ApassyMacKit/Package.swift')
        self.assertEqual(before, {pair: self.key(*pair) for pair in before})
        self.assertEqual(len(set(before.values())), 4, 'the apps and parts must not share a key')

    def test_each_input_changes_only_the_keys_of_its_parts(self):
        everywhere = {('mac', 'rust'), ('ios', 'rust')}
        cases = {
            'Cargo.lock': everywhere,
            'src/lib.rs': everywhere,
            'crates/apassy-relay/deploy/worker/public/share.js': everywhere,
            'crates/apassy-mac-core/src/lib.rs': {('mac', 'rust')},
            'native/ApassyHelper/main.swift': {('mac', 'rust')},
            # The Xcode wiring: an old key would skip the relink check of a pull request.
            'mac/project.yml': {('mac', 'rust')},
            'scripts/mac-project.sh': {('mac', 'rust')},
            '.github/actions/setup-xcodegen/action.yml': {('mac', 'rust')},
            '.github/actions/attest/action.yml': set(),
            'ios/ApassyCore/src/lib.rs': {('ios', 'rust')},
            'ios/ApassyCore/include/ApassyCoreFFI/apassy_core.h': {('ios', 'swift')},
            'ios/ApassyVaultKit/Package.swift': {('ios', 'swift')},
            # Only through the symbolic link in ModelTests.
            'ios/ApassyCompanion/Sources/Models/Model.swift': {('ios', 'swift')},
            'mac/ApassyMacKit/Package.swift': {('mac', 'swift')},
            'ios/ApassyCompanion/Sources/Views/Screen.swift': set(),
            'mac/Apassy/Screen.swift': set(),
            'crates/apassy-mac-core/tests/ffi.rs': set(),
            'crates/apassy-relay/deploy/worker/index.js': set(),
            'docs/readme.md': set(),
        }
        pairs = [(app, part) for app in cache.APPS for part in cache.PARTS]
        before = {pair: self.key(*pair) for pair in pairs}
        for name, expected in cases.items():
            with self.subTest(name):
                self.write(name, 'changed')
                changed = {pair for pair in pairs if self.key(*pair) != before[pair]}
                self.write(name, FILES[name])
                self.assertEqual(changed, expected)

    def test_a_new_or_deleted_source_changes_the_key(self):
        before = self.key('mac', 'rust')
        self.write('src/new.rs', '')
        subprocess.run(['git', 'add', 'src/new.rs'], cwd=self.root, check=True)
        self.assertNotEqual(self.key('mac', 'rust'), before)
        subprocess.run(['git', 'rm', '-qf', 'src/new.rs'], cwd=self.root, check=True)
        self.assertEqual(self.key('mac', 'rust'), before)

    def test_every_tool_fact_and_build_setting_changes_the_key(self):
        before = self.key('ios', 'rust')
        for name in TOOLS:
            with self.subTest(name):
                self.assertNotEqual(self.key('ios', 'rust', {**TOOLS, name: 'other'}), before)
        for name in ('RUSTFLAGS', 'CARGO_INCREMENTAL', 'CARGO_PROFILE_DEV_DEBUG', 'CFLAGS',
                     'MACOSX_DEPLOYMENT_TARGET', 'APASSY_BUILD_COMMIT'):
            with self.subTest(name), mock.patch.dict(os.environ, {name: '1'}):
                self.assertNotEqual(self.key('ios', 'rust'), before)
        # A commit alone keeps the key: Cargo tracks it. Other variables have no effect.
        with mock.patch.dict(os.environ, {'APASSY_MAC_COMMIT': 'abc', 'GITHUB_TOKEN': 'x'}):
            self.assertEqual(self.key('ios', 'rust'), before)

    def test_the_path_of_the_checkout_is_in_the_key(self):
        before = self.key('mac', 'rust')
        moved = self.root.with_name('elsewhere')
        self.root.rename(moved)
        self.root = moved
        self.assertNotEqual(self.key('mac', 'rust'), before)

    def test_the_inputs_exist_in_this_repository(self):
        tracked = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, check=True, stdout=subprocess.PIPE,
                                 text=True).stdout.split('\0')
        for app, spec in cache.APPS.items():
            for part in cache.PARTS:
                for rule in spec[part]['inputs'] + spec[part]['unused']:
                    if rule == 'rust-toolchain':  # the other name of the toolchain file
                        continue
                    with self.subTest(app=app, part=part, rule=rule):
                        self.assertTrue(any(cache.holds(rule, path) for path in tracked))


class RoundTripTests(CacheCase):
    def build(self, app):
        """What a finished build leaves on main."""
        self.write('target/debug/deps/libdependency.rlib', 'compiled')
        if app == 'mac':
            self.write('crates/apassy-mac-core/build/Debug/apassy-helper', 'helper program').chmod(0o755)
            self.write('crates/apassy-mac-core/build/Debug/apassy-helper.stamp', 'stamp')
            self.write('crates/apassy-mac-core/build/Debug/apassy-mcp', 'program of this commit')
        for name in cache.APPS[app]['swift']['required']:
            self.write(f'{name}/arm64/debug/Kit.build/Kit.o', 'object')
            self.write(f'{name}/arm64/debug/KitTests.xctest/Contents/MacOS/KitTests', 'linked program')
            (self.root / name / 'debug').symlink_to('arm64/debug')

    def save_and_check_out(self, app):
        self.build(app)
        self.age('src/lib.rs', 'mac/ApassyMacKit/Package.swift', 'ios/ApassyVaultKit/Package.swift',
                 'ios/ApassyCompanion/Sources/Models/Model.swift', 'mac/Apassy/Screen.swift')
        keys, _ = self.run_command('keys', app)
        saved, _ = self.run_command('stage', app)
        self.assertEqual(saved, {'save-rust': 'true', 'save-swift': 'true'})
        self.checkout()
        return keys

    def test_an_exact_restore_brings_back_builds_and_times(self):
        for app in cache.APPS:
            with self.subTest(app):
                saved = self.save_and_check_out(app)
                staged = self.temp / 'kept'
                (self.temp / 'apassy-apple-cache').rename(staged)
                keys, _ = self.run_command('keys', app)
                self.assertEqual(keys, saved)
                staged.rename(self.temp / 'apassy-apple-cache')
                hits, _ = self.run_command('activate', app, RUST_HIT='true', SWIFT_HIT='true')
                self.assertEqual(hits, {'core-hit': 'true', 'swift-hit': 'true'})
                self.assertTrue((self.root / 'target/debug/deps/libdependency.rlib').is_file())
                self.assertEqual(self.modified('src/lib.rs'), OLD)
                # Not an input, so its time stays new.
                self.assertNotEqual(self.modified('mac/Apassy/Screen.swift'), OLD)
                for name in cache.APPS[app]['swift']['required']:
                    self.assertTrue((self.root / name / 'debug').is_symlink())
                    self.assertTrue((self.root / name / 'debug/Kit.build/Kit.o').is_file())
                    self.assertEqual(list((self.root / name).glob('**/KitTests.xctest/Contents/MacOS/*')), [])
                if app == 'mac':
                    output = self.root / 'crates/apassy-mac-core/build/Debug'
                    self.assertTrue(os.access(output / 'apassy-helper', os.X_OK))
                    self.assertFalse((output / 'apassy-mcp').exists(), 'cargo output must come from this run')
                    self.assertEqual(self.modified('mac/ApassyMacKit/Package.swift'), OLD)
                else:
                    self.assertEqual(self.modified('ios/ApassyCompanion/Sources/Models/Model.swift'), OLD)

    def test_a_cache_miss_changes_nothing(self):
        self.save_and_check_out('mac')
        self.write('target/from-rust-cache', 'dependency')
        before = self.modified('src/lib.rs')
        hits, _ = self.run_command('activate', 'mac', RUST_HIT='', SWIFT_HIT='false')
        self.assertEqual(hits, {'core-hit': 'false', 'swift-hit': 'false'})
        self.assertTrue((self.root / 'target/from-rust-cache').is_file())
        self.assertEqual(self.modified('src/lib.rs'), before)

    def test_a_restored_part_of_other_inputs_is_refused(self):
        self.save_and_check_out('mac')
        self.write('src/lib.rs', 'changed after the save')
        self.write('target/from-rust-cache', 'dependency')
        hits, log = self.run_command('activate', 'mac', RUST_HIT='true', SWIFT_HIT='true')
        self.assertEqual(hits, {'core-hit': 'false', 'swift-hit': 'true'})
        self.assertIn('::warning::', log)
        self.assertTrue((self.root / 'target/from-rust-cache').is_file())
        self.assertNotEqual(self.modified('src/lib.rs'), OLD)

    def test_a_damaged_part_is_a_miss(self):
        for damage in ('no list', 'broken list', 'no build'):
            with self.subTest(damage):
                self.save_and_check_out('mac')
                part = self.temp / 'apassy-apple-cache/rust'
                if damage == 'no list':
                    (part / 'inputs.json').unlink()
                elif damage == 'broken list':
                    (part / 'inputs.json').write_text(json.dumps([1]), encoding='utf-8')
                else:
                    shutil.rmtree(part / '0')
                hits, _ = self.run_command('activate', 'mac', RUST_HIT='true', SWIFT_HIT='')
                self.assertEqual(hits, {'core-hit': 'false', 'swift-hit': 'false'})
                self.assertFalse((self.root / 'target').exists())

    def test_a_failure_during_the_move_leaves_no_partial_build(self):
        self.save_and_check_out('mac')
        with mock.patch.object(cache.os, 'utime', side_effect=OSError('disk')):
            hits, _ = self.run_command('activate', 'mac', RUST_HIT='true', SWIFT_HIT='')
        self.assertEqual(hits['core-hit'], 'false')
        self.assertFalse((self.root / 'target').exists())

    def test_nothing_is_saved_twice_too_large_or_without_a_build(self):
        saved, _ = self.run_command('stage', 'mac')
        self.assertEqual(saved, {'save-rust': 'false', 'save-swift': 'false'})
        self.build('mac')
        saved, _ = self.run_command('stage', 'mac', RUST_HIT='true')
        self.assertEqual(saved, {'save-rust': 'false', 'save-swift': 'true'})
        with mock.patch.object(cache, 'MAX_BYTES', 1):
            saved, _ = self.run_command('stage', 'mac')
        self.assertEqual(saved, {'save-rust': 'false', 'save-swift': 'false'})

    def test_another_target_directory_is_an_error(self):
        with mock.patch.dict(os.environ, CARGO_TARGET_DIR='/elsewhere'), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cache.main(['keys', 'mac']), 1)


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.text = (ACTION / 'action.yml').read_text(encoding='utf-8')
        self.steps = self.text.split('\n    - name: ')[1:]

    def test_only_a_push_to_main_writes_and_nothing_matches_loosely(self):
        self.assertNotRegex(self.text, r'(?m)^\s*restore-keys:')
        writers = [step for step in self.steps if 'uses: actions/cache/save@' in step]
        self.assertEqual(len(writers), 2)
        for step in writers:
            condition = ' '.join(step.split('uses:')[0].split())
            self.assertIn("inputs.phase == 'save' && github.event_name == 'push' && "
                          "github.ref == 'refs/heads/main' && steps.stage.outputs.save-", condition)
        self.assertNotIn('||', ''.join(writers))

    def test_actions_are_pinned_as_in_ci(self):
        workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        used = set(re.findall(r'uses: (\S+)', self.text))
        self.assertEqual({name.split('@')[0] for name in used}, {'actions/cache/restore', 'actions/cache/save'})
        for name in used:
            self.assertRegex(name, r'@[0-9a-f]{40}$')
            self.assertIn(name, workflow)

    def test_inputs_reach_the_shell_only_as_variables(self):
        for step in self.steps:
            if '\n      run:' in step:
                self.assertNotIn('${{', step.split('\n      run:', 1)[1])
        self.assertNotIn('secrets.', self.text)


@unittest.skipUnless(shutil.which('shasum'), 'requires shasum')
class MacCoreScriptTests(unittest.TestCase):
    """scripts/build-mac-core.sh with stub tools."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='apassy-mac-core-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for name in ('scripts', 'tools', 'native/ApassyHelper', 'crates/apassy-mac-core/include'):
            (self.root / name).mkdir(parents=True)
        shutil.copyfile(ROOT / 'scripts/build-mac-core.sh', self.root / 'scripts/build-mac-core.sh')
        for name in ('apassy_mac_core.h', 'module.modulemap'):
            (self.root / 'crates/apassy-mac-core/include' / name).write_text(name, encoding='utf-8')
        self.source = self.root / 'native/ApassyHelper/main.swift'
        self.source.write_text('one', encoding='utf-8')
        self.tool('xcrun', '''
case "$*" in
*--show-sdk-path*) echo /sdk ;;
*--show-sdk-build-version*) echo "${FAKE_SDK:-26A1}" ;;
*--version*) echo "Swift 6.2" ;;
*)
    echo compile >>"$LOG"
    while [ $# -gt 0 ]; do
        if [ "$1" = -o ]; then printf 'helper' >"$2"; chmod +x "$2"; fi
        shift
    done
    ;;
esac
''')
        self.tool('cargo', '''
echo "cargo $1 commit=$APASSY_MAC_COMMIT sdkroot=${SDKROOT:-none}" >>"$LOG"
out="$CARGO_TARGET_DIR/aarch64-apple-darwin/debug"
mkdir -p "$out"
for name in libapassy_mac_core.a apassy-mcp apassy-hook apassy-sandbox; do echo "$APASSY_MAC_COMMIT" >"$out/$name"; done
echo "note: native-static-libs: -lSystem" >&2
''')
        self.tool('git', 'echo "${FAKE_COMMIT:-aaa}"\n')

    def tool(self, name, text):
        path = self.root / 'tools' / name
        path.write_text('#!/usr/bin/env bash\nset -eu\n' + text, encoding='utf-8')
        path.chmod(0o755)

    def build(self, **extra):
        log = self.root / 'log'
        log.write_text('', encoding='utf-8')
        environment = {'PATH': f'{self.root / "tools"}:{os.environ["PATH"]}', 'LOG': str(log),
                       'SDKROOT': '/xcode-sdk', **extra}
        subprocess.run(['bash', str(self.root / 'scripts/build-mac-core.sh'), 'debug'], env=environment,
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return log.read_text(encoding='utf-8').splitlines()

    def test_ci_compiles_the_helper_only_after_a_change_and_always_runs_cargo(self):
        helper = self.root / 'crates/apassy-mac-core/build/apassy-helper'
        cargo = ['cargo rustc commit=aaa sdkroot=none', 'cargo build commit=aaa sdkroot=none']
        self.assertEqual(self.build(GITHUB_ACTIONS='true'), ['compile', *cargo])
        self.assertEqual(self.build(GITHUB_ACTIONS='true'), cargo)
        self.assertEqual(self.build(GITHUB_ACTIONS='true', FAKE_SDK='26A2')[0], 'compile')
        self.source.write_text('two', encoding='utf-8')
        self.assertEqual(self.build(GITHUB_ACTIONS='true')[0], 'compile')
        helper.write_text('replaced', encoding='utf-8')
        self.assertEqual(self.build(GITHUB_ACTIONS='true')[0], 'compile')
        self.assertEqual(helper.read_text(encoding='utf-8'), 'helper')

    def test_a_debug_build_selects_both_packages_for_the_helpers(self):
        """Without apassy-mac-core, Cargo compiles a second apassy library with other dependencies."""
        cargo = self.root / 'tools/cargo'
        cargo.write_text(cargo.read_text(encoding='utf-8').replace(
            'set -eu\n', 'set -eu\necho "arguments $*" >>"$LOG"\n'), encoding='utf-8')
        library, helpers = (line for line in self.build(GITHUB_ACTIONS='true') if line.startswith('arguments '))
        self.assertIn(' -p apassy-mac-core --lib ', library)
        self.assertIn(' -p apassy-mac-core -p apassy --features apassy/host,apassy/vault ', helpers)

    def test_a_new_commit_replaces_every_cargo_output(self):
        self.build(GITHUB_ACTIONS='true')
        self.build(GITHUB_ACTIONS='true', FAKE_COMMIT='bbb')
        for name in ('libapassy_mac_core.a', 'apassy-mcp', 'apassy-hook', 'apassy-sandbox'):
            path = self.root / 'crates/apassy-mac-core/build' / name
            self.assertEqual(path.read_text(encoding='utf-8'), 'bbb\n')

    def test_a_local_build_always_compiles_the_helper(self):
        for _ in range(2):
            lines = self.build()
            self.assertEqual(lines[0], 'compile')
            self.assertIn('sdkroot=/xcode-sdk', lines[1])


class IosCoreScriptTests(unittest.TestCase):
    """scripts/ci-ios-app.sh core and scripts/build-ios-core.sh with stub tools."""

    EXAMPLE = 'build aarch64-apple-darwin example'
    SLICES = ['build aarch64-apple-ios-sim lib', 'build aarch64-apple-darwin lib']

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='apassy-ios-core-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for name in ('scripts', 'tools', 'temp', 'ios/ApassyCore/include'):
            (self.root / name).mkdir(parents=True)
        for name in ('ci-ios-app.sh', 'build-ios-core.sh'):
            shutil.copyfile(ROOT / 'scripts' / name, self.root / 'scripts' / name)
        self.tool('cargo', '''
case "$1" in
metadata) printf '{"target_directory":"%s/target"}' "$ROOT"; exit 0 ;;
fetch) exit 0 ;;
esac
kind=lib
while [ $# -gt 0 ]; do
    case "$1" in
    --target) target=$2 ;;
    --profile) profile=$2 ;;
    --example) kind=example ;;
    esac
    shift
done
if [ "$profile" = dev ]; then profile=debug; fi
out="$ROOT/target/$target/$profile"
mkdir -p "$out/examples"
echo "build $target $kind" >>"$LOG"
if [ "$kind" = example ]; then echo macs >"$out/examples/questions_macs"; else echo lib >"$out/libapassy_core.a"; fi
''')
        self.tool('rustup', "printf '%s\\n' aarch64-apple-ios-sim aarch64-apple-darwin\n")
        self.tool('xcodebuild', 'echo "xcframework $(printf \'%s\\n\' "$@" | grep -c libapassy_core.a)" >>"$LOG"\n')
        self.helper = self.root / 'ios/ApassyCore/build/questions-macs'

    def tool(self, name, text):
        path = self.root / 'tools' / name
        path.write_text('#!/usr/bin/env bash\nset -eu\n' + text, encoding='utf-8')
        path.chmod(0o755)

    def run_script(self, *command, **extra):
        """The exit status and the calls of the tools, from a clean output directory."""
        shutil.rmtree(self.helper.parent, ignore_errors=True)
        log = self.root / 'log'
        log.write_text('', encoding='utf-8')
        environment = {'PATH': f'{self.root / "tools"}:{os.environ["PATH"]}', 'LOG': str(log),
                       'ROOT': str(self.root), 'RUNNER_TEMP': str(self.root / 'temp'), **extra}
        result = subprocess.run(['bash', str(self.root / 'scripts' / command[0]), *command[1:]], env=environment,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return result.returncode, log.read_text(encoding='utf-8').splitlines()

    def test_a_pull_request_builds_both_slices_without_the_questions_example(self):
        result = self.run_script('ci-ios-app.sh', 'core', GITHUB_ACTIONS='true', GITHUB_EVENT_NAME='pull_request')
        self.assertEqual(result, (0, [*self.SLICES, 'xcframework 2']))
        self.assertFalse(self.helper.exists())

    def test_main_and_manual_ci_runs_build_the_questions_example(self):
        for event in ('push', 'workflow_dispatch', ''):
            with self.subTest(event):
                result = self.run_script('ci-ios-app.sh', 'core', GITHUB_ACTIONS='true', GITHUB_EVENT_NAME=event)
                self.assertEqual(result, (0, [*self.SLICES, self.EXAMPLE, 'xcframework 2']))
                self.assertTrue(self.helper.is_file())

    def test_the_build_script_skips_the_example_only_with_the_option(self):
        # The environment of a pull request alone changes nothing.
        for extra in ({}, {'APASSY_CORE_PROFILE': 'dev'},
                      {'APASSY_CORE_PROFILE': 'dev', 'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_NAME': 'pull_request'}):
            with self.subTest(extra):
                result = self.run_script('build-ios-core.sh', 'sim', 'mac', **extra)
                self.assertEqual(result, (0, [*self.SLICES, self.EXAMPLE, 'xcframework 2']))
                self.assertTrue(self.helper.is_file())

    def test_a_release_build_refuses_the_option(self):
        self.assertEqual(self.run_script('build-ios-core.sh', '--without-questions-macs', 'sim', 'mac'), (2, []))

    def test_the_models_phase_does_not_run_the_suite_of_the_example(self):
        script = (ROOT / 'scripts/ci-ios-app.sh').read_text(encoding='utf-8')
        suites = re.search(r"--filter '([^']+)'", script)[1]
        self.assertIsNone(re.search(suites, 'ApassyVaultCoreTests.CoreMultiVaultQuestionsTests/test'))


if __name__ == '__main__':
    unittest.main()
