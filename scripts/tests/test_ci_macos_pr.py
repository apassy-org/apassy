"""Check scripts/ci-macos-pr.sh with a fake cargo and xcrun: nothing compiles, no test runs.

The selection is compared with the real sources, so a renamed or a new macOS test fails here.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/ci-macos-pr.sh'
MAC_CORE = 'crates/apassy-mac-core'
SMOKE = ['ffi_browser', 'ffi_platform', 'ffi_session']
FEATURES = ['host', 'vault', 'insecure-test-kdf', 'test-clipboard']
FFI_FILTER = ' | package(=apassy-mac-core)'

FAKE_TOOL = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
with open(os.environ['CALLS'], 'a') as calls:
    calls.write(json.dumps({'tool': name, 'args': sys.argv[1:],
                            'cipher': os.environ.get('APASSY_TEST_WATCH_CIPHER_PROVIDER')}) + '\n')
sys.exit(23 if os.environ.get('FAIL_MATCH', 'never-match') in ' '.join([name, *sys.argv[1:]]) else 0)
'''

# Tests without a macOS-only `cfg` that Linux skips or cannot verify, and the browser service
# tests, which crashed only on macOS. No gate shows them, so they are listed here.
RUNTIME_LIB_TESTS = ['cli::completions::tests::the_documented_bash_line_works_in_the_bash_of_macos']
RUNTIME_LIB_MODULES = ['host::browser::service_tests::']
RUNTIME_IT_TESTS = ['agent_path::sandboxed_adapter_uses_broker_but_cannot_read_vault',
                    'folder_sync::status_reports_duplicates_and_names']

CFG_START = re.compile(r'\s*#!?\[cfg\(')
CFG_TOKEN = re.compile(r'\w+(?:\s*=\s*"[^"]*")?|[(),]')
MODULE = re.compile(r'(\s*)(?:pub(?:\([^)]*\))? )?mod (\w+)( \{|;)$')
FUNCTION = re.compile(r'\s*(?:pub(?:\([^)]*\))? )?fn (\w+)')


# The features of the root package that scripts/ci-macos-pr.sh leaves out. Linux has all of them.
WITHOUT = ('desktop', 'storage-probe')


def cfg_holds(tokens, system):
    """Evaluate one `cfg` predicate for the tests of a pull request on `macos` or `linux`."""
    name, _, value = (part.strip(' "') for part in tokens.pop(0).partition('='))
    if tokens and tokens[0] == '(':
        tokens.pop(0)
        values = []
        while tokens[0] != ')':
            if tokens[0] == ',':
                tokens.pop(0)
            else:
                values.append(cfg_holds(tokens, system))
        tokens.pop(0)
        return {'all': all, 'any': any, 'not': lambda found: not found[0]}[name](values)
    if name == 'target_os':
        return value == system
    if name == 'target_vendor':
        return (value == 'apple') == (system == 'macos')
    if name == 'feature':
        return system == 'linux' or value not in WITHOUT
    # The same on both systems, so these never make a test macOS-only.
    if name in ('test', 'debug_assertions', 'unix', 'target_arch'):
        return True
    raise ValueError(f'unknown cfg predicate: {name}')


def mac_only(attribute):
    """Whether the attribute is a `cfg` that holds on macOS and not on Linux."""
    if not CFG_START.match(attribute):
        return False
    tokens = CFG_TOKEN.findall(attribute)[2:]  # without `cfg` and its parenthesis
    return cfg_holds(list(tokens), 'macos') and not cfg_holds(list(tokens), 'linux')


def builds_on_mac(attribute):
    """Whether the macOS build of a pull request compiles what the attribute stands on."""
    return not CFG_START.match(attribute) or cfg_holds(CFG_TOKEN.findall(attribute)[2:], 'macos')


def joined_attributes(source):
    """The lines of the source, with each `cfg` that rustfmt broke over lines as one line."""
    lines, pending = [], ''
    for line in source.splitlines():
        if not pending and not CFG_START.match(line):
            lines.append(line)
            continue
        pending += line
        if pending.count('(') == pending.count(')'):
            lines.append(pending)
            pending = ''
    if pending:
        raise ValueError(f'unfinished cfg: {pending[:80]}')
    return lines


def scan(source, module, mac=False, built=False):
    """The tests of one rustfmt-formatted file as (name, macOS only), and its macOS-only files.

    With `built`, only the tests that the macOS build of a pull request compiles.
    """
    tests, gated_files, attributes, stack = [], set(), [], []
    lines = joined_attributes(source)
    if built and not all(builds_on_mac(line) for line in lines if line.startswith('#![')):
        return tests, gated_files
    mac = mac or any(mac_only(line) for line in lines if line.startswith('#!['))
    for line in lines:
        if stack and line == stack[-1][0] + '}':
            stack.pop()
        if re.match(r'\s*#\[', line):
            attributes.append(line)
            continue
        if re.match(r'\s*//', line):
            continue
        only_mac = any(mac_only(text) for text in attributes)
        compiled = all(builds_on_mac(text) for text in attributes)
        path = [module, *(name for _, name, _, _ in stack)]
        inherited = mac or any(gate for _, _, gate, _ in stack)
        if found := MODULE.fullmatch(line):
            if found[3] == ' {':
                stack.append((found[1], found[2], only_mac, compiled))
            elif only_mac:
                gated_files.add('::'.join([*path, found[2]]))
        elif (found := FUNCTION.match(line)) and any(text.strip() == '#[test]' for text in attributes):
            if not built or compiled and all(gate for _, _, _, gate in stack):
                tests.append(('::'.join([*path, found[1]]), only_mac or inherited))
        attributes = []
    return tests, gated_files


def library_tests():
    files, gated, found = {}, set(), []
    for path in sorted((ROOT / 'src').rglob('*.rs')):
        parts = path.relative_to(ROOT / 'src').with_suffix('').parts
        # The module desktop needs the feature of its name.
        if parts[0] in ('bin', 'lib', 'main', 'desktop'):
            continue
        files['::'.join(parts[:-1] if parts[-1] == 'mod' else parts)] = path.read_text()
    for module, source in files.items():
        gated |= scan(source, module)[1]
    for module, source in files.items():
        only_mac = any(module == name or module.startswith(name + '::') for name in gated)
        found += scan(source, module, only_mac, built=True)[0]
    return found


def integration_tests():
    found = []
    for path in sorted([*(ROOT / 'tests').glob('*.rs'), ROOT / 'tests/isolation/product_profile.rs']):
        module = 'isolation_profile' if path.stem == 'product_profile' else path.stem
        if module != 'it':
            found += scan(path.read_text(), module, built=True)[0]
    return found


class MacPullRequestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.repo, tools, self.calls_file = base / 'repo', base / 'bin', base / 'calls'
        for directory in (self.repo / 'scripts', self.repo / 'native/ApassyHelper', tools):
            directory.mkdir(parents=True)
        shutil.copy2(SCRIPT, self.repo / 'scripts')
        (self.repo / 'native/ApassyHelper/main.swift').write_text('// fixture\n')
        for path in (ROOT / MAC_CORE / 'tests').glob('ffi_*.rs'):
            self.write(path.relative_to(ROOT))
        for name, text in [('cargo', FAKE_TOOL), ('xcrun', FAKE_TOOL), ('uname', '#!/bin/sh\necho "$FAKE_OS"\n')]:
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('APASSY_', 'CARGO', 'GITHUB', 'GIT_', 'NEXTEST'))}
        self.env.update(PATH=f'{tools}:{os.environ["PATH"]}', CALLS=str(self.calls_file), FAKE_OS='Darwin',
                        GITHUB_EVENT_NAME='pull_request', APASSY_PR_ROOT='true', APASSY_PR_MACOS='true')
        self.git('init', '-q', '-b', 'main')
        self.commit()

    def write(self, name):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('a') as file:
            file.write('# changed\n')  # also a comment in the copied script

    def git(self, *args):
        subprocess.run(['git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', *args],
                       cwd=self.repo, check=True, capture_output=True)

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', 'fixture')

    def pull_request(self, *paths, remove=()):
        """Check out a merge commit, with one commit for each path, as GitHub does."""
        self.git('checkout', '-q', '-B', 'change', 'main')
        for path in paths:
            self.write(path)
            self.commit()
        for path in remove:
            (self.repo / path).unlink()
            self.commit()
        if not paths and not remove:
            self.commit()
        self.git('checkout', '-q', '-B', 'merge', 'main')
        self.git('merge', '-q', '--no-ff', '-m', 'merge', 'change')

    def run_script(self, *args, **changes):
        self.calls_file.unlink(missing_ok=True)
        return subprocess.run(['bash', str(self.repo / 'scripts/ci-macos-pr.sh'), *args], cwd=self.repo.parent,
                              env=dict(self.env, **changes), capture_output=True, text=True, timeout=30)

    def calls(self):
        if not self.calls_file.exists():
            return []
        return [json.loads(line) for line in self.calls_file.read_text().splitlines()]

    def checks(self, *args, **changes):
        """The calls of a successful run, by package; `lint` and `helper` for the others."""
        result = self.run_script(*args, **changes)
        self.assertEqual(result.returncode, 0, result.stderr)
        found = {}
        for call in self.calls():
            arguments = call['args']
            if call['tool'] == 'xcrun':
                name = 'helper'
            elif arguments[1] == 'clippy':
                name = 'lint'
            else:
                self.assertEqual(arguments[:9], ['+1.97.0', 'nextest', 'run', '--profile', 'ci', '--offline',
                                                 '--locked', '--no-tests', 'fail'])
                self.assertEqual(arguments[9], '-p')
                name = arguments[10]
                if arguments[11:13] == ['-p', 'apassy-mac-core']:
                    # One command for both packages: split it, with the options of each.
                    del arguments[11:13]
                    self.assertEqual(arguments[-1][-len(FFI_FILTER):], FFI_FILTER)
                    arguments[-1] = arguments[-1][:-len(FFI_FILTER)]
                    programs = arguments.index('it') + 1
                    found['apassy-mac-core'] = {**call, 'args': [*arguments[:11], '--lib', *arguments[programs:-2]]}
                    del arguments[programs:-2]
            self.assertNotIn(name, found)
            found[name] = call
        return found

    def selection(self, checks):
        """The name prefixes of each test program in the filter of the root package."""
        arguments = checks['apassy']['args']
        self.assertEqual(arguments[11:-1], ['--features', ','.join(f'apassy/{name}' for name in FEATURES),
                                            '--lib', '--bin', 'apassy-sandbox', '--test', 'it', '-E'])
        expression = re.fullmatch(
            r'\(binary_id\(=apassy\) & test\(/\^\(([a-z0-9_:|]+)\)/\)\) \| '
            r'\(binary_id\(=apassy::it\) & test\(/\^\(([a-z0-9_:|]+)\)/\)\) \| '
            r'binary_id\(=apassy::bin/apassy-sandbox\)', arguments[-1])
        self.assertIsNotNone(expression, arguments[-1])
        return [group.split('|') for group in expression.groups()]

    def ffi(self, checks):
        """`all`, or the test programs, or nothing."""
        if MAC_CORE.split('/')[1] not in checks:
            return []
        arguments = checks['apassy-mac-core']['args'][11:]
        self.assertEqual(arguments[0], '--lib')
        self.assertEqual(set(arguments[1::2]), {'--test'})
        programs = arguments[2::2]
        everything = sorted(path.stem for path in (self.repo / MAC_CORE / 'tests').glob('ffi_*.rs'))
        return 'all' if programs == everything else programs

    def test_an_ordinary_change_runs_only_the_focused_checks(self):
        self.pull_request('src/broker/run.rs')
        checks = self.checks()
        self.assertEqual(list(checks), ['lint', 'apassy-spawn', 'apassy'])
        self.assertEqual(checks['apassy-spawn']['args'][11:], ['--test-threads', '1'])
        self.assertIn('clippy::undocumented_unsafe_blocks', checks['lint']['args'])
        self.assertNotIn('browser_passkeys::', self.selection(checks)[1])

    def test_each_group_runs_its_own_checks(self):
        self.pull_request('Cargo.lock')
        mac = ['helper', 'lint', 'apassy-spawn', 'apassy-core', 'apassy-mac-core']
        self.assertEqual(list(self.checks(APASSY_PR_ROOT='false')), mac)
        self.assertEqual(list(self.checks(APASSY_PR_MACOS='false')), ['apassy'])

    def test_only_false_turns_a_group_off(self):
        self.pull_request('src/broker/run.rs')
        for value in ('', 'False', 'no', '0'):
            with self.subTest(value=value):
                checks = self.checks(APASSY_PR_ROOT=value, APASSY_PR_MACOS=value)
                self.assertEqual(list(checks), ['lint', 'apassy-spawn', 'apassy'])
        self.env.pop('APASSY_PR_ROOT')
        self.env.pop('APASSY_PR_MACOS')
        self.assertEqual(list(self.checks()), ['lint', 'apassy-spawn', 'apassy'])

    def test_a_wrong_use_runs_nothing_and_fails(self):
        self.pull_request('src/broker/run.rs')
        for args, changes in [(('root',), {}), ((), {'FAKE_OS': 'Linux'}),
                              ((), {'APASSY_PR_ROOT': 'false', 'APASSY_PR_MACOS': 'false'}),
                              *(((), {'GITHUB_EVENT_NAME': event}) for event in ('push', 'workflow_dispatch', ''))]:
            with self.subTest(args=args, changes=changes):
                self.assertEqual(self.run_script(*args, **changes).returncode, 1)
                self.assertEqual(self.calls(), [])

    def test_a_failed_check_fails_the_run(self):
        self.pull_request('Cargo.lock')
        for match in ('xcrun', ' clippy ', '-p apassy-spawn --test-threads', '-p apassy ', '-p apassy-core'):
            with self.subTest(match=match):
                self.assertEqual(self.run_script(FAIL_MATCH=match).returncode, 23)
        self.assertEqual(self.run_script(FAIL_MATCH='-p apassy-mac-core', APASSY_PR_ROOT='false').returncode, 23)

    def test_the_root_package_has_the_features_of_the_c_interface(self):
        """Then one compiled library serves both. Cargo adds the features of the dev-dependency."""
        manifest = (ROOT / MAC_CORE / 'Cargo.toml').read_text()
        lines = re.findall(r'^apassy = \{.*features = \[(.*)\] \}$', manifest, re.M)
        self.assertEqual(len(lines), 2)
        self.assertEqual(sorted(re.findall(r'"([^"]+)"', ' '.join(lines))), sorted(FEATURES))

    def test_without_the_merge_commit_every_check_runs(self):
        # An ordinary commit, then a merge commit whose parents the checkout does not have.
        self.write('README.md')
        self.commit()
        everything = ['helper', 'lint', 'apassy-spawn', 'apassy-mac-core', 'apassy', 'apassy-core']
        self.pull_request('README.md')
        merge = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=self.repo, text=True)
        for name, prepare in [('plain commit', lambda: self.git('checkout', '-q', 'main')),
                              ('shallow', lambda: (self.repo / '.git/shallow').write_text(merge))]:
            with self.subTest(name):
                self.git('checkout', '-q', 'merge')
                prepare()
                checks = self.checks()
                self.assertEqual(list(checks), everything)
                self.assertEqual(self.ffi(checks), 'all')
                self.assertIn('browser_passkeys::', self.selection(checks)[1])

    def test_a_path_that_git_quotes_runs_every_check(self):
        self.pull_request('src/n\u00e4me.rs')
        self.assertEqual(self.ffi(self.checks()), 'all')

    def test_costly_checks_follow_the_changed_files(self):
        ffi = MAC_CORE + '/src/'
        for path, guard, watch, expected in [
            ('docs/product/plans.md', False, False, []),
            ('src/vault/mod.rs', False, True, []),
            ('ios/ApassyCore/src/core/watch.rs', False, True, []),
            ('native/ApassyBrowserGuard/main.swift', True, False, []),
            ('src/browser/caller.rs', True, False, SMOKE),
            ('tests/browser_passkeys.rs', True, False, []),
            ('src/native/child_trust.rs', False, False, SMOKE),
            ('src/clipboard.rs', False, False, SMOKE),
            ('crates/apassy-spawn/Cargo.toml', True, True, SMOKE),
            ('scripts/ci-macos-pr.sh', True, True, SMOKE),
            ('.github/workflows/ci.yml', True, True, SMOKE),
            (ffi + 'ffi.rs', False, False, SMOKE),
            (ffi + 'ops/cards.rs', False, False, sorted([*SMOKE, 'ffi_cards'])),
            (ffi + 'ops/sharing.rs', False, False, sorted([*SMOKE, 'ffi_sharing', 'ffi_sharing_people'])),
            (ffi + 'ops/devices/open.rs', False, False, sorted([*SMOKE, 'ffi_devices', 'ffi_sync'])),
            (ffi + 'ops/items.rs', False, False, sorted([*SMOKE, 'ffi_item_edit', 'ffi_open_vault'])),
            (ffi + 'ops/multi_vault_tests.rs', False, False, sorted([*SMOKE, 'ffi_multi_vault'])),
            (ffi + 'command.rs', False, False, sorted([*SMOKE, 'ffi_cli'])),
            (MAC_CORE + '/tests/ffi_updates.rs', False, False, sorted([*SMOKE, 'ffi_updates'])),
            (ffi + 'ops/something_new.rs', False, False, 'all'),
            (MAC_CORE + '/tests/common/mod.rs', False, False, 'all'),
            ('docs/contracts/mac-core-v1/fixtures/cards.json', False, False, 'all'),
        ]:
            with self.subTest(path=path):
                # The later commit must not hide the first one.
                self.pull_request(path, 'README.md')
                checks = self.checks()
                self.assertEqual('browser_passkeys::' in self.selection(checks)[1], guard)
                self.assertEqual('apassy-core' in checks, watch)
                self.assertEqual(self.ffi(checks), expected)
                if watch:
                    call = checks['apassy-core']
                    self.assertEqual(call['args'][11:], ['--no-default-features', '--test', 'watch_flow'])
                    self.assertEqual(call['cipher'], 'commoncrypto')
        self.pull_request('native/ApassyHelper/main.swift')
        self.assertEqual(self.checks()['helper']['args'][-2:], ['-warnings-as-errors', 'native/ApassyHelper/main.swift'])

    def test_a_deleted_test_and_a_wide_change_run_the_whole_interface(self):
        self.pull_request(remove=[MAC_CORE + '/tests/ffi_updates.rs'])
        self.assertEqual(self.ffi(self.checks()), 'all')
        # A narrower file after a wide one does not narrow the selection.
        self.pull_request(MAC_CORE + '/src/ops/cards.rs', MAC_CORE + '/tests/common/mod.rs', 'src/native/mod.rs')
        self.assertEqual(self.ffi(self.checks()), 'all')

    def test_the_selected_programs_exist(self):
        # The script finds the programs by this name.
        for path in (ROOT / MAC_CORE / 'tests').glob('*.rs'):
            self.assertTrue(path.name.startswith('ffi_'), path.name)
        for name in SMOKE:
            self.assertIn('#[test]', (ROOT / MAC_CORE / f'tests/{name}.rs').read_text())
        self.assertIn('#[test]', (ROOT / 'ios/ApassyCore/tests/watch_flow.rs').read_text())
        self.assertIn('#[test]', (ROOT / 'src/bin/apassy-sandbox.rs').read_text())
        self.assertTrue(list((ROOT / 'native/ApassyHelper').glob('*.swift')))

    def test_the_scanner_finds_each_form_of_a_mac_only_gate(self):
        for predicate, expected in [
            ('target_os = "macos"', True),
            ('not(target_os = "linux")', True),
            ('not(any(target_os = "linux", target_os = "android"))', True),
            ('all(feature = "vault", not(target_os = "linux"))', True),
            ('all(feature = "desktop", not(target_os = "linux"))', False),  # main runs it
            ('all(feature = "vault", any(target_os = "macos", target_os = "ios"))', True),
            ('not(all(target_os = "linux", feature = "session-bus"))', True),
            ('not(not(target_vendor = "apple"))', True),
            ('target_os = "linux"', False),
            ('not(target_os = "macos")', False),
            ('any(target_os = "macos", target_os = "linux")', False),
            ('any(test, not(target_os = "linux"))', False),
            ('all(target_os = "macos", not(feature = "desktop"))', True),
            ('all(unix, test)', False),
        ]:
            broken = predicate.replace('(', '(\n    ').replace(', ', ',\n    ')
            for text in (predicate, broken):
                with self.subTest(predicate=text):
                    gate = f'#[cfg({text})]\n'
                    sources = [gate + '#[test]\nfn case() {}\n', '#[test]\n' + gate + 'fn case() {}\n']
                    for source in sources:
                        self.assertEqual(scan(source, 'm')[0], [('m::case', expected)])
                    nested = gate + 'mod inner {\n    #[test]\n    fn case() {}\n}\n#[test]\nfn after() {}\n'
                    self.assertEqual(scan(nested, 'm')[0], [('m::inner::case', expected), ('m::after', False)])
                    self.assertEqual(scan(gate + 'mod file;\n', 'm')[1], {'m::file'} if expected else set())
                    inner = f'#![cfg({text})]\n#[test]\nfn case() {{}}\n'
                    self.assertEqual(scan(inner, 'm')[0], [('m::case', expected)])
        with self.assertRaises(ValueError):
            scan('#[cfg(new_predicate)]\n#[test]\nfn case() {}\n', 'm')

    def test_the_scanner_leaves_out_what_the_mac_build_does_not_compile(self):
        test = '#[test]\nfn case() {}\n'
        nested = 'mod inner {\n    #[test]\n    fn case() {}\n}\n'
        for predicate, expected in [('feature = "desktop"', False), ('all(unix, feature = "desktop")', False),
                                    ('target_os = "linux"', False), ('feature = "vault"', True),
                                    ('target_os = "macos"', True)]:
            for source in (f'#![cfg({predicate})]\n{test}', f'#[cfg({predicate})]\n{test}',
                           f'#[cfg({predicate})]\n{nested}'):
                with self.subTest(source=source):
                    self.assertEqual(len(scan(source, 'm', built=True)[0]), int(expected))
                    self.assertEqual(len(scan(source, 'm')[0]), 1)

    def test_tests_that_need_macos_only_at_run_time_stay_selected(self):
        self.pull_request('src/broker/run.rs')
        library, integration = self.selection(self.checks())
        for names, prefixes, tests in [(RUNTIME_LIB_TESTS, library, library_tests()),
                                       (RUNTIME_IT_TESTS, integration, integration_tests())]:
            for name in names:
                with self.subTest(name=name):
                    self.assertIn(name, [found for found, _ in tests])
                    self.assertTrue(name.startswith(tuple(prefixes)))
        for module in RUNTIME_LIB_MODULES:
            self.assertIn(module, library)

    def test_every_prefix_finds_a_test_and_every_mac_only_test_is_selected(self):
        self.pull_request('Cargo.lock')
        for prefixes, tests in zip(self.selection(self.checks()), (library_tests(), integration_tests())):
            self.assertEqual(len(prefixes), len(set(prefixes)))
            for prefix in prefixes:
                with self.subTest(prefix=prefix):
                    self.assertTrue(any(name.startswith(prefix) for name, _ in tests))
            only_mac = [name for name, mac in tests if mac]
            self.assertGreater(len(only_mac), 10)
            self.assertEqual([name for name in only_mac if not name.startswith(tuple(prefixes))], [])


if __name__ == '__main__':
    unittest.main()
