"""Check scripts/ci-nextest.sh with a fake cargo: nothing compiles and no test runs."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/ci-nextest.sh'

# `archive` stores the receipt as the archive, and `list` extracts it again.
FAKE_CARGO = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
if args == ['nextest', '--version']:
    print('cargo-nextest ' + os.environ.get('FAKE_VERSION', '0.9.150') + '\nrelease: x')
    sys.exit(0)
entry = {'args': args, 'tmp': pathlib.Path('target/tmp').is_dir(),
         'threads': os.environ.get('NEXTEST_TEST_THREADS')}
if '--tool-config-file' in args:
    config = args[args.index('--tool-config-file') + 1].split(':', 1)[1]
    entry['config'] = pathlib.Path(config).read_text()
with open(os.environ['CALLS'], 'a') as calls:
    calls.write(json.dumps(entry) + '\n')
command = args[1]
receipt = pathlib.Path('target/apassy-ci-nextest/receipt.txt')
code = int(os.environ.get('FAIL_' + command.upper(), '0'))
if code:
    sys.exit(code)
if command in ('archive', 'list'):
    archive = pathlib.Path(args[args.index('--archive-file') + 1])
if command == 'archive' and 'NO_OUTPUT' not in os.environ:
    archive.write_text(receipt.read_text())
if command == 'list' and 'NO_RECEIPT' not in os.environ:
    receipt.parent.mkdir(parents=True)
    receipt.write_text(archive.read_text())
if command == 'list':
    pathlib.Path('target/nextest').mkdir()
    for name in ('binaries-metadata.json', 'cargo-metadata.json'):
        if name != os.environ.get('NO_METADATA'):
            pathlib.Path('target/nextest', name).write_text('{}')
'''

FAKE_UNAME = '''#!/bin/sh
if [ "$1" = -s ]; then echo "$FAKE_OS"; else echo "$FAKE_ARCH"; fi
'''


class NextestArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.repo = base / 'repo'
        (self.repo / 'scripts').mkdir(parents=True)
        shutil.copy2(SCRIPT, self.repo / 'scripts')
        self.git('init', '-q')
        self.git('add', '.')
        self.commit()
        self.runner_temp = base / 'runner temp'
        self.runner_temp.mkdir()
        self.archive = self.runner_temp / 'tests.tar.zst'
        self.calls_file = base / 'calls'
        tools = base / 'bin'
        tools.mkdir()
        for name, text in [('cargo', FAKE_CARGO), ('uname', FAKE_UNAME)]:
            (tools / name).write_text(text)
            (tools / name).chmod(0o755)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(('CARGO', 'NEXTEST', 'GITHUB', 'FAIL_', 'GIT_'))}
        self.env.update(PATH=f'{tools}:{os.environ["PATH"]}', CALLS=str(self.calls_file),
                        RUNNER_TEMP=str(self.runner_temp), FAKE_OS='Linux', FAKE_ARCH='x86_64')

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.repo, check=True, capture_output=True)

    def commit(self):
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-q', '--allow-empty', '-m', 'fixture')

    def script(self, *args, **changes):
        return subprocess.run(['bash', str(self.repo / 'scripts/ci-nextest.sh'), *map(str, args)],
                              cwd=self.runner_temp, env=dict(self.env, **changes),
                              capture_output=True, text=True, timeout=30)

    def calls(self):
        if not self.calls_file.exists():
            return []
        return [json.loads(line) for line in self.calls_file.read_text().splitlines()]

    def commands(self):
        return [call['args'][1] for call in self.calls()]

    def make_archive(self, suite='root', **changes):
        """Build an archive, then leave the checkout as a fresh consumer has it."""
        result = self.script('archive', suite, self.archive, **changes)
        self.assertEqual(result.returncode, 0, result.stderr)
        shutil.rmtree(self.repo / 'target')
        self.calls_file.unlink()

    def run_slice(self, suite='root', index=1, count=4, **changes):
        return self.script('run', suite, self.archive, index, count, **changes)

    def test_archive_compiles_once_with_the_selection_of_the_suite(self):
        for suite, selection in [('root', ['--all-features', '--all-targets']),
                                 ('relay', ['-p', 'apassy-relay', '-p', 'apassy-core'])]:
            with self.subTest(suite=suite):
                self.calls_file.unlink(missing_ok=True)
                result = self.script('archive', suite, self.archive)
                self.assertEqual(result.returncode, 0, result.stderr)
                [call] = self.calls()
                args = call['args']
                self.assertEqual(args[:-4], ['nextest', 'archive', '--offline', '--locked', *selection])
                self.assertEqual(args[-2:], ['--archive-file', str(self.archive)])
                self.assertIn('path = "apassy-ci-nextest/receipt.txt"', call['config'])
                self.assertIn('on-missing = "error"', call['config'])
                self.assertIn(f'suite={suite}\n', self.archive.read_text())
                self.assertIn(f'workspace={self.repo}\n', self.archive.read_text())
                self.assertEqual(list(self.runner_temp.iterdir()), [self.archive])

    def test_run_extracts_once_to_the_checkout_and_never_compiles(self):
        self.make_archive('relay')
        result = self.run_slice('relay', 2, 2, NEXTEST_TEST_THREADS='8')
        self.assertEqual(result.returncode, 0, result.stderr)
        extract, run = self.calls()
        self.assertEqual(extract['args'], [
            'nextest', 'list', '--archive-file', str(self.archive), '--extract-to', str(self.repo),
            '--extract-overwrite', '--list-type', 'binaries-only'])
        self.assertEqual(run['args'], [
            'nextest', 'run', '--profile', 'ci',
            '--binaries-metadata', 'target/nextest/binaries-metadata.json',
            '--cargo-metadata', 'target/nextest/cargo-metadata.json',
            '--target-dir-remap', str(self.repo / 'target'), '--partition', 'slice:2/2'])
        self.assertTrue(extract['tmp'] and run['tmp'])
        self.assertEqual(run['threads'], '8')

    def test_failures_keep_their_exit_code(self):
        self.assertEqual(self.script('archive', 'root', self.archive, FAIL_ARCHIVE='101').returncode, 101)
        self.assertFalse(self.archive.exists())
        self.assertNotEqual(self.script('archive', 'root', self.archive, NO_OUTPUT='1').returncode, 0)
        self.make_archive()
        self.assertEqual(self.run_slice(FAIL_RUN='100').returncode, 100)
        shutil.rmtree(self.repo / 'target')
        self.calls_file.unlink()
        self.assertEqual(self.run_slice(FAIL_LIST='96').returncode, 96)
        self.assertEqual(self.commands(), ['list'])

    def test_a_mismatch_stops_before_the_tests(self):
        for name, suite, changes in [
            ('suite', 'relay', {}),
            ('platform', 'root', {'FAKE_ARCH': 'aarch64'}),
            ('nextest', 'root', {'FAKE_VERSION': '0.9.151'}),
        ]:
            with self.subTest(name):
                self.make_archive()
                result = self.run_slice(suite, **changes)
                self.assertEqual(result.returncode, 1)
                self.assertIn('does not match this checkout', result.stderr)
                self.assertEqual(self.commands(), ['list'])
                shutil.rmtree(self.repo / 'target')

    def test_another_commit_or_checkout_path_stops_before_the_tests(self):
        self.make_archive()
        self.commit()
        self.assertIn('does not match this checkout', self.run_slice().stderr)
        shutil.rmtree(self.repo / 'target')
        self.make_archive()
        moved = self.repo.with_name('moved')
        self.repo.rename(moved)
        self.repo = moved
        self.assertIn('does not match this checkout', self.run_slice().stderr)
        self.assertEqual(self.commands(), ['list'])

    def test_an_archive_without_a_receipt_is_refused(self):
        self.make_archive()
        result = self.run_slice(NO_RECEIPT='1')
        self.assertEqual(result.returncode, 1)
        self.assertIn('no receipt', result.stderr)
        self.assertEqual(self.commands(), ['list'])

    def test_missing_nextest_metadata_stops_before_the_tests(self):
        for name in ('binaries-metadata.json', 'cargo-metadata.json'):
            with self.subTest(name):
                self.make_archive()
                result = self.run_slice(NO_METADATA=name)
                self.assertEqual(result.returncode, 1)
                self.assertIn(f'the archive has no target/nextest/{name}', result.stderr)
                self.assertEqual(self.commands(), ['list'])
                shutil.rmtree(self.repo / 'target')

    def test_leftover_build_files_are_refused(self):
        self.make_archive()
        (self.repo / 'target/debug').mkdir(parents=True)
        result = self.run_slice()
        self.assertEqual(result.returncode, 1)
        self.assertIn('not empty', result.stderr)
        self.assertEqual(self.calls(), [])

    def test_bad_arguments_and_environment_are_refused(self):
        self.make_archive()
        good = str(self.archive)
        for args in [(), ('build', 'root', good), ('archive', 'root'), ('archive', 'mac', good),
                     ('archive', 'root', 'tests.tar.zst'), ('archive', 'root', '/elsewhere/a.tar.zst'),
                     ('archive', 'root', f'{self.runner_temp}/../a.tar.zst'),
                     ('archive', 'root', f'{self.runner_temp}/a.zip'),
                     ('run', 'root', good), ('run', 'root', good, '0', '4'),
                     ('run', 'root', good, '5', '4'), ('run', 'root', good, 'x', '4'),
                     ('run', 'root', good, '08', '9'),
                     ('run', 'root', f'{self.runner_temp}/missing.tar.zst', '1', '4')]:
            with self.subTest(args=args):
                self.assertNotEqual(self.script(*args).returncode, 0)
        for changes in [{'RUNNER_TEMP': ''}, {'CARGO_TARGET_DIR': '/x'}, {'CARGO_BUILD_TARGET': 'x'}]:
            with self.subTest(changes=changes):
                self.assertNotEqual(self.run_slice(**changes).returncode, 0)
        self.assertEqual(self.calls(), [])

    def run_arguments(self, suite, system, event):
        changes = {'FAKE_OS': system, 'GITHUB_EVENT_NAME': event}
        self.make_archive(suite, **changes)
        result = self.run_slice(suite, 1, 2, **changes)
        self.assertEqual(result.returncode, 0, result.stderr)
        args = self.calls()[-1]['args']
        shutil.rmtree(self.repo / 'target')
        return args

    def test_only_the_root_suite_of_a_mac_pull_request_is_filtered(self):
        for suite, system, event in [('root', 'Linux', 'pull_request'), ('root', 'Darwin', 'push'),
                                     ('root', 'Darwin', 'workflow_dispatch'), ('root', 'Darwin', ''),
                                     ('relay', 'Darwin', 'pull_request')]:
            with self.subTest(suite=suite, system=system, event=event):
                self.assertNotIn('-E', self.run_arguments(suite, system, event))
        args = self.run_arguments('root', 'Darwin', 'pull_request')
        self.assertIn('slice:1/2', args)
        self.assertEqual(args.count('-E'), 1)

    def test_the_filter_names_existing_tests_without_platform_code(self):
        args = self.run_arguments('root', 'Darwin', 'pull_request')
        expression = args[args.index('-E') + 1]
        match = re.fullmatch(r'not \(binary_id\(=apassy::it\) & \((.+)\)\)', expression)
        self.assertIsNotNone(match, expression)
        names = []
        for term in match.group(1).split(' | '):
            exact = re.fullmatch(r'test\(=([a-z0-9_]+)::([a-z0-9_]+)\)', term)
            self.assertIsNotNone(exact, term)
            names.append(exact.groups())
        self.assertEqual(len(names), len(set(names)))
        platform_code = re.compile(
            r'target_os|target_family|target_vendor|target_arch|cfg!?\((not\()?(unix|windows)|'
            r'std::(process|os|thread)|Command::new|tempfile')
        for module in sorted({module for module, _ in names}):
            source = (ROOT / f'tests/{module}.rs').read_text()
            with self.subTest(module=module):
                self.assertIsNone(platform_code.search(source))
            for name in [name for owner, name in names if owner == module]:
                with self.subTest(module=module, name=name):
                    # Column 0: a test of the module itself, with no other attribute.
                    self.assertRegex(source, rf'(?m)^#\[test\]\nfn {name}\(\)')


if __name__ == '__main__':
    unittest.main()
