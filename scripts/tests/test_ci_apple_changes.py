"""The job selection of CI, on real git diffs in small temporary repositories."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/ci_apple_changes.py'
SPEC = importlib.util.spec_from_file_location('apple_changes', SCRIPT)
changes = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(changes)

NONE, MAC, IOS, BOTH = set(), {'mac'}, {'ios'}, {'mac', 'ios'}
ALL = BOTH
GROUPS = {'rust', 'macos', 'linux', 'relay', 'worker', 'node', 'vault', 'isolation', 'extension'}
RELAY = 'crates/apassy-relay'
APP = 'ios/ApassyCompanion'
KIT = 'ios/ApassyVaultKit/Sources'
WORKFLOW = '''name: CI
# About the triggers.
on:
  pull_request:
    types: [opened]
permissions:
  contents: read

jobs:
  reuse-pr:
    runs-on: ubuntu-24.04
    steps:
      - run: echo select

  # The Mac app.
  mac-app:
    needs: reuse-pr
    runs-on: macos-26
    steps:
      - run: |
          case "$1" in
            *) echo mac && true ;;
          esac

  ios-build:
    needs: [reuse-pr]
    runs-on: macos-26
    steps:
      - run: echo ios

  # The advisories.
  audit:
    needs: reuse-pr
    steps:
      - run: python3 scripts/check-site-plans.py
      - run: cargo audit

  linux:
    needs: reuse-pr
    steps:
      - run: cargo clippy
'''


class PathTests(unittest.TestCase):
    def check(self, expected, *paths):
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(changes.path_changes(path), expected)

    def test_unrelated_files(self):
        self.check(NONE, 'README.md', 'docs/operations/checks.md', 'scripts/check-site-plans.py',
                   '.cargo/audit.toml', 'scripts/tests/test_ci_release_workflow.py', 'site/src/a.astro',
                   'extension-tests/tests/a.mjs', f'{RELAY}/deploy/worker/src/index.ts',
                   f'{RELAY}/deploy/push-gateway/src/gateway.ts',
                   '.github/workflows/release.yml', 'mac/README.md', 'ios/README.md',
                   'crates/apassy-relay/docs/diagram.svg', 'macros/a.rs', 'Cargo.toml.bak')

    def test_mac_inputs(self):
        self.check(MAC, 'mac/Apassy/MainWindow.swift', 'mac/project.yml', 'src/vault/mod.rs',
                   'crates/apassy-mac-core/src/ffi.rs', 'crates/apassy-app/src/owner.rs',
                   'crates/apassy-relay/src/server/links.rs', 'native/ApassyHelper/Auth.swift',
                   'packaging/Info.plist', 'packaging/AppIcon.icns', 'sandbox/apassy-agent-host.sb',
                   'extension/manifest.json', 'tools/basemodel/manifest.json', 'scripts/build-app.sh',
                   'scripts/build-credential-provider.sh', 'scripts/mac-project.sh',
                   'docs/contracts/mac-core-v1/fixtures/menu.json', f'{RELAY}/deploy/worker/public/share.js')

    def test_linux_only_sources(self):
        self.check(NONE, 'src/native/linux.rs', 'src/native/linux/session_bus.rs',
                   'src/isolation/linux/bwrap.rs', 'src/browser/caller_linux.rs', 'src/clipboard/x11.rs',
                   'packaging/linux/build.sh', 'packaging/linux/deb/postinst')
        # Their gates, shared code, and the Linux files that the relay crate embeds.
        self.check(MAC, 'src/native/mod.rs', 'src/native/session_lock.rs', 'src/clipboard.rs',
                   'src/browser/caller.rs', 'src/isolation/mod.rs', 'src/native/linux_new.rs',
                   'packaging/linux/apassy-node.service', 'packaging/linux/apassy-team')

    def test_shared_build_inputs(self):
        self.check(BOTH, 'Cargo.lock', 'Cargo.toml', 'rust-toolchain.toml', '.cargo/config.toml',
                   'crates/apassy-spawn/Cargo.toml', 'crates/apassy-relay/vendor/tiny_http/Cargo.toml',
                   'tests/fixtures/vault-transfer/wire.json')
        self.check(ALL, '.github/actions/setup-xcodegen/action.yml', '.github/actions/apple-build-cache/action.yml',
                   'scripts/ci_apple_changes.py')

    def test_ios_inputs(self):
        self.check(IOS, f'{APP}/Sources/Models/WatchSessionDelegate.swift', f'{APP}/Sources/Vault/VaultTransferWire.swift',
                   f'{APP}/ModelTests/Tests/AppModelsTests/A.swift', f'{APP}/AutoFill/AutoFillModel.swift',
                   'ios/ApassyCore/src/lib.rs', 'ios/ApassyCore/Cargo.toml', f'{KIT}/ApassyVaultKit/Models.swift',
                   'ios/ApassyVaultKit/Package.swift', 'scripts/build-ios-core.sh',
                   'licenses/THIRD-PARTY-NOTICES.md', 'tests/fixtures/credential-request-v1/card-body.json')

    def test_ios_app_sources(self):
        self.check(IOS, f'{APP}/Sources/Views/Pairing/QRScannerView.swift',
                   f'{APP}/Sources/Views/Shared/CodeScannerPanel.swift', f'{APP}/Sources/Views/Shared/R9.swift',
                   f'{APP}/Sources/Demo/AppShell.swift', f'{APP}/Sources/Previews/PreviewData.swift',
                   f'{APP}/Sources/ApassyCompanionApp.swift', f'{APP}/Sources/Vault/CredentialLooks.swift',
                   f'{APP}/Resources/Assets.xcassets/AccentColor.colorset/Contents.json',
                   f'{APP}/project.yml', f'{APP}/Info.plist',
                   f'{APP}/ApassyCompanion.xcodeproj/project.pbxproj', 'scripts/ci-ios-app.sh',
                   f'{KIT}/ApassyVaultDemo/DemoVault.swift', f'{KIT}/ApassyVaultKit/SharingPreview.swift',
                   f'{KIT}/ApassyVaultKit/PreviewVaultService+DesignScenes.swift',
                   f'{APP}/Sources/NewArea/A.swift', 'ios/NewKit/A.swift')

    def test_ios_text_and_models(self):
        kit = 'ios/ApassyCompanionKit/Sources/ApassyCompanionKit'
        self.check(IOS, f'{APP}/Sources/Vault/VaultText.swift', f'{APP}/Sources/Vault/SharingText.swift',
                   f'{APP}/Sources/Vault/R9Template.swift', f'{APP}/Sources/Vault/SearchRecents.swift',
                   f'{APP}/Sources/Models/Decisions.swift', f'{APP}/Sources/Models/AppModel.swift',
                   f'{APP}/Sources/Vault/VaultModel.swift', f'{kit}/Presentation.swift', f'{kit}/TextRules.swift',
                   f'{kit}/Transport.swift')

    def test_ui_tests_do_not_start_the_ios_build(self):
        """A pull request does not compile them."""
        self.check(NONE, f'{APP}/UITests/DesignScenesUITests.swift', f'{APP}/UITests/New/A.swift')
        self.check(IOS, f'{APP}/UITestsNew.swift')

    def test_watch_app_is_not_built_by_ios_build(self):
        self.check(NONE, f'{APP}/Watch/Sources/App/WatchLaunch.swift', f'{APP}/Watch/Info.plist',
                   f'{APP}/ci_scripts/ci_post_clone.sh')
        self.check(IOS, f'{APP}/Sources/Models/AppleWatchLink.swift', f'{APP}/WatchLink.swift')

    def test_each_listed_path_exists(self):
        """A moved input must not leave a stale entry behind."""
        optional = {'rust-toolchain', 'build.rs', '.gitattributes'}
        for name in {*changes.EVERYTHING, *changes.SHARED_BUILD, *changes.SHARED_UNUSED, *changes.MAC_INPUTS,
                     *changes.MAC_UNUSED, *changes.MAC_EMBEDDED, *changes.IOS_INPUTS, *changes.IOS_UNUSED} - optional:
            with self.subTest(name=name):
                path = ROOT / name
                self.assertTrue(path.is_dir() if name.endswith('/') else path.is_file())


class GroupTests(unittest.TestCase):
    def check(self, expected, *paths):
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(changes.path_groups(path), expected)

    def test_unknown_and_shared_paths_select_every_group(self):
        self.check(GROUPS, 'new-directory/a.txt', 'notes.md', 'ios/NewKit/A.swift', 'crates/new/src/lib.rs', '-docs',
                   'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo/config.toml', '.config/nextest.toml',
                   'ios/ApassyCore/Cargo.toml', 'mac/build.rs', 'crates/apassy-mac-core/Cargo.toml',
                   'crates/apassy-spawn/src/lib.rs', f'{RELAY}/vendor/tiny_http/src/lib.rs', 'release-versions.json',
                   'tests/fixtures/connect-billing-v1/plans.json', 'tests/common/fake_relay.rs',
                   'tests/isolation/test_fixture_boundary.py', 'packs/git.json', 'sandbox/apassy-agent-host.sb',
                   'tools/basemodel/manifest.json', 'licenses/THIRD-PARTY-NOTICES.md', 'LICENSE')

    def test_ci_files(self):
        self.check(GROUPS, changes.WORKFLOW, 'scripts/ci_apple_changes.py', 'scripts/ci-install-nextest.sh',
                   'scripts/ci-reuse-pr.py', 'scripts/ci-macos-quality.sh', 'scripts/ci-macos-pr.sh',
                   'scripts/build-app.sh', '.github/actions/setup-xcodegen/action.yml',
                   '.github/actions/apple-build-cache/action.yml')
        self.check({'rust'}, '.github/workflows/release.yml', 'scripts/ci-ios-app.sh')
        self.check(NONE, 'scripts/check-site-plans.py', 'scripts/tests/test_ci_release_workflow.py', '.cargo/audit.toml')

    def test_documents(self):
        self.check(NONE, 'README.md', 'docs/adr/0001.md', 'docs/operations/checks.md', 'site/src/a.astro',
                   f'{RELAY}/docs/SPEC.md', f'{RELAY}/README.md', 'packaging/linux/acceptance/README.md')
        self.check({'rust'}, 'docs/contracts/connect-account-v1.md', 'docs/product/plans.md', 'docs/operations/cli.md')
        self.check({'rust', 'macos'}, 'docs/contracts/mac-core-v1/fixtures/cards.json')
        self.check({'relay'}, f'{RELAY}/docs/OPERATIONS.md')

    def test_swift(self):
        self.check(NONE, 'mac/Apassy/MainWindow.swift', 'mac/ApassyMacKit/Package.swift',
                   f'{APP}/Sources/Models/AppModel.swift', f'{KIT}/ApassyVaultKit/Models.swift')
        self.check({'rust'}, 'mac/Apassy/main.swift', f'{APP}/Sources/Vault/VaultText.swift',
                   'ios/ApassyCompanionKit/Tests/ApassyCompanionKitTests/Vectors.swift')
        self.check({'rust', 'macos'}, 'native/ApassyHelper/Auth.swift', 'native/ApassyNotify/main.swift')
        self.check(GROUPS, 'native/ApassyBrowserGuard/main.swift')

    def test_rust(self):
        self.check(GROUPS - {'worker', 'extension'}, 'src/vault/mod.rs', 'src/native/linux.rs')
        self.check({'rust', 'macos', 'linux', 'vault', 'isolation'}, 'tests/contracts.rs', 'tests/it.rs')
        self.check({'macos', 'linux', 'relay'}, 'ios/ApassyCore/src/lib.rs')
        self.check({'macos'}, 'crates/apassy-mac-core/src/ffi.rs')
        self.check(GROUPS - {'worker', 'extension', 'isolation'}, 'crates/apassy-app/src/owner.rs')

    def test_relay_and_worker(self):
        self.check({'macos', 'linux', 'relay', 'node', 'vault'}, f'{RELAY}/src/server/links.rs')
        self.check(GROUPS, f'{RELAY}/src/server/tunnel/ws.rs', f'{RELAY}/src/server/smtp_transport.rs',
                   f'{RELAY}/src/bin/apassy-team.rs', f'{RELAY}/deploy/worker/public/install.sh', f'{RELAY}/Dockerfile')
        self.check({'linux', 'relay'}, f'{RELAY}/tests/e2e.rs', f'{RELAY}/scripts/e2e.sh')
        self.check({'worker'}, f'{RELAY}/deploy/worker/src/index.ts', f'{RELAY}/deploy/worker/package-lock.json',
                   f'{RELAY}/deploy/push-gateway/src/gateway.ts')
        self.check({'rust', 'worker'}, f'{RELAY}/deploy/worker/src/apns.ts')

    def test_extension(self):
        self.check({'rust', 'vault', 'extension'}, 'extension/background.js', 'extension/manifest.json')
        self.check({'extension'}, 'extension-tests/fixtures/login-journey/save.unit.mjs')
        self.check({'vault', 'extension'}, 'extension-tests/fixtures/passkey-rp/core-checks.mjs',
                   'extension-tests/package-lock.json')

    def test_linux_packages(self):
        self.check({'node'}, 'packaging/linux/build.sh', 'packaging/linux/deb/postinst')
        self.check({'vault'}, 'packaging/linux/build-vault.sh', 'packaging/linux/VAULT.md')
        self.check({'node', 'vault'}, 'packaging/linux/tarball.sh')
        self.check(GROUPS, 'packaging/linux/apassy-team', 'packaging/linux/apassy-node.service',
                   'packaging/linux/new.sh')

    def test_each_rule_names_known_groups_and_existing_paths(self):
        for inputs, groups in changes.GROUP_RULES:
            self.assertLessEqual(set(groups), GROUPS)
            self.assertIsInstance(inputs, tuple)
            for name in inputs:
                with self.subTest(name=name):
                    path = ROOT / name
                    self.assertTrue(path.is_dir() if name.endswith('/') else path.is_file())

    def test_files_that_rust_names_select_the_tests_that_read_them(self):
        """A new include_str! of a document or a Swift file must get a rule.

        Finds only whole paths in one string literal, not paths that code puts together.
        """
        owners = (('src', 'rust'), ('tests', 'rust'), (f'{RELAY}/src', 'relay'), (f'{RELAY}/tests', 'relay'),
                  ('crates/apassy-app', 'relay'), ('crates/apassy-mac-core/src', 'macos'),
                  ('crates/apassy-mac-core/tests', 'macos'), ('ios/ApassyCore/src', 'relay'),
                  ('ios/ApassyCore/tests', 'relay'))
        literal = re.compile(r'"/?((?:\.\./)*[\w.-]+(?:/[\w.+-]+)+)"')
        found = set()
        for directory, group in owners:
            package = ROOT if directory in ('src', 'tests') else ROOT.joinpath(*directory.split('/')[:2])
            for source in sorted((ROOT / directory).rglob('*.rs')):
                for name in literal.findall(source.read_text(encoding='utf-8')):
                    for base in (source.parent, package):
                        target = Path(os.path.normpath(base / name))
                        if not target.is_file() or ROOT not in target.parents:
                            continue
                        path = target.relative_to(ROOT).as_posix()
                        found.add(path)
                        with self.subTest(source=source.relative_to(ROOT).as_posix(), path=path):
                            self.assertIn(group, changes.path_groups(path))
        # The search itself works.
        self.assertLessEqual({'docs/operations/cli.md', 'docs/product/plans.md', 'mac/Apassy/main.swift',
                              f'{RELAY}/deploy/worker/src/apns.ts', f'{RELAY}/docs/OPERATIONS.md'}, found)


class WorkflowTests(unittest.TestCase):
    def check(self, expected, old, new, text=WORKFLOW):
        self.assertEqual(text.count(old), 1, old)
        self.assertEqual(changes.workflow_changes(text, text.replace(old, new)), expected)

    def test_unrelated_jobs(self):
        self.check(NONE, 'check-site-plans.py', 'check-site-plans.py --strict')
        self.check(NONE, 'cargo clippy', 'cargo clippy --all-targets')
        # The first and the last line of a job, next to its neighbours.
        self.check(NONE, '  audit:\n    needs: reuse-pr\n', '  audit:\n    timeout-minutes: 5\n    needs: reuse-pr\n')
        self.check(NONE, '      - run: cargo audit\n', '      - run: cargo audit\n      - run: echo done\n')
        self.check(NONE, WORKFLOW[WORKFLOW.index('  # The advisories.'):WORKFLOW.index('  linux:')], '')

    def test_apple_jobs(self):
        self.check(MAC, 'echo mac', 'echo changed')
        self.check(IOS, 'echo ios', 'echo changed')
        self.check(IOS, '      - run: echo ios\n', '      - run: echo ios\n      - run: echo last\n')
        self.check(MAC, '  mac-app:\n', '  mac-app:\n    timeout-minutes: 5\n')
        # A deeper comment can be script text, so it counts for its own job only.
        self.check(MAC, '          esac\n', '          esac\n          # note\n')

    def test_comments_between_jobs_and_job_order(self):
        self.check(NONE, '  # The advisories.', '  # Advisories of RustSec.\n')
        self.check(NONE, '# About the triggers.', '# Triggers.')
        start, end = WORKFLOW.index('  # The advisories.'), WORKFLOW.index('  linux:')
        moved = WORKFLOW[:start] + WORKFLOW[end:] + '\n' + WORKFLOW[start:end]
        self.assertEqual(changes.workflow_changes(WORKFLOW, moved), NONE)

    def test_common_settings_and_unknown_jobs(self):
        self.check(ALL, 'contents: read', 'contents: write')
        self.check(ALL, 'types: [opened]', 'types: [opened, reopened]')
        self.check(ALL, 'echo select', 'echo other')
        self.check(ALL, '  linux:\n', '  brand-new:\n    steps: []\n  linux:\n')
        self.check(ALL, '  linux:\n', '  linux-renamed:\n')
        self.assertEqual(changes.workflow_changes(WORKFLOW, WORKFLOW + 'env:\n  A: b\n'), ALL)

    def test_a_job_that_an_apple_job_needs(self):
        text = WORKFLOW.replace('needs: [reuse-pr]', 'needs: [reuse-pr, audit]')
        self.check(IOS, 'cargo audit', 'cargo audit --quiet', text)

    def test_yaml_that_can_hide_a_change(self):
        cases = {
            'anchor': ('    steps:\n      - run: cargo clippy', '    steps: &shared\n      - run: cargo clippy'),
            'alias item': ('- run: cargo clippy', '- *shared'),
            'flow alias': ('[opened]', '[opened, *shared]'),
            'merge key': ('  linux:\n', '  linux:\n    <<: {timeout-minutes: 5}\n'),
            'quoted job': ('  linux:\n', '  "linux":\n'),
            'flow job': ('  linux:\n', '  other: {runs-on: x}\n  linux:\n'),
            'duplicate job': ('  linux:\n', '  audit:\n'),
            'odd job indent': ('  linux:\n', ' linux:\n'),
            'tab': ('  linux:\n', '  \tlinux:\n'),
            'two jobs keys': ('  linux:\n', 'jobs:\n  linux:\n'),
            'carriage return': ('- run: cargo clippy', '- run: cargo clippy\r  mac-app:'),
            'line separator': ('- run: cargo clippy', '- run: cargo clippy\u2028'),
            'no plain jobs key': ('\njobs:\n', '\n"jobs":\n'),
            'needs on more lines': ('needs: [reuse-pr]', 'needs:\n      - audit'),
        }
        for name, (old, new) in cases.items():
            with self.subTest(name):
                self.assertEqual(WORKFLOW.count(old), 1)
                changed = WORKFLOW.replace(old, new)
                # As unsafe when it was there before an edit of another job.
                for before, after in ((WORKFLOW, changed), (changed, changed + '      - run: more\n')):
                    with self.assertRaises(changes.Ambiguous):
                        changes.workflow_changes(before, after)

    def test_the_real_workflow_stays_readable(self):
        """An anchor or a new form in ci.yml would silently select everything each time."""
        text = (ROOT / changes.WORKFLOW).read_text(encoding='utf-8')
        jobs = changes.split_workflow(text)[1]
        self.assertLessEqual({'reuse-pr', *changes.APPLE_JOBS}, jobs.keys())
        self.assertEqual(jobs.keys() - changes.APPLE_JOBS.keys() - {'reuse-pr'}, changes.OTHER_JOBS)
        for job in ('audit', 'linux', 'relay-worker', 'extension', 'extension-browser', 'macos', 'test-build-macos',
                    'tests-macos', 'release-binaries', 'ios-ui', 'ios-app'):
            with self.subTest(job=job):
                self.check(NONE, f'\n  {job}:\n', f'\n  {job}:\n    continue-on-error: true\n', text)
        self.check(MAC, '\n  mac-app:\n', '\n  mac-app:\n    continue-on-error: true\n', text)
        self.check(IOS, '\n  ios-build:\n', '\n  ios-build:\n    continue-on-error: true\n', text)
        self.check(ALL, '\n  reuse-pr:\n', '\n  reuse-pr:\n    continue-on-error: true\n', text)


class GitTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
                        GIT_AUTHOR_NAME='CI', GIT_AUTHOR_EMAIL='ci@example.invalid',
                        GIT_COMMITTER_NAME='CI', GIT_COMMITTER_EMAIL='ci@example.invalid')
        for name in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE'):
            self.env.pop(name, None)
        self.git('init', '-q')
        self.write(changes.WORKFLOW, WORKFLOW)
        self.write('mac/Apassy/A.swift', 'let mac = 1\n')
        self.write(f'{APP}/Sources/Views/A.swift', 'let view = 1\n')
        self.write('scripts/check-site-plans.py', 'print(1)\n')
        self.commit()

    def git(self, *args):
        return subprocess.run(('git', *args), cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'change')

    def check(self, expected, *args, groups=NONE, cwd=None):
        """The literal lines in their order, and status 0 in every case."""
        result = subprocess.run((sys.executable, str(SCRIPT), *(args or ('HEAD^1', 'HEAD'))), env=self.env,
                                cwd=cwd or self.repo, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        selected = expected | groups | ({'full'} if groups == GROUPS else set())
        lines = ''.join(f'{name}={str(name in selected).lower()}\n' for name in (
            'mac', 'ios', 'rust', 'macos', 'linux', 'relay', 'worker', 'node', 'vault', 'isolation', 'extension', 'full'))
        self.assertEqual(result.stdout, lines, result.stderr)
        return result.stderr

    def test_audit_only_pull_request(self):
        """PR #295: the audit job, its script and its test start no Apple app. ci.yml starts each group."""
        self.write(changes.WORKFLOW, WORKFLOW.replace('cargo audit', 'cargo audit --deny warnings'))
        self.write('.cargo/audit.toml', '[advisories]\n')
        self.write('scripts/check-site-plans.py', 'print(2)\n')
        self.write('scripts/tests/test_ci_release_workflow.py', 'print(3)\n')
        self.commit()
        self.assertEqual(self.check(NONE, groups=GROUPS), '')

    def test_merge_commit_holds_the_whole_pull_request(self):
        main = self.git('rev-parse', '--abbrev-ref', 'HEAD')
        self.git('checkout', '-q', '-b', 'pr')
        self.write('mac/Apassy/B.swift', 'let b = 1\n')
        self.commit()
        self.write('docs/a.txt', 'last commit\n')
        self.commit()
        self.git('checkout', '-q', main)
        self.write(f'{APP}/Sources/Views/B.swift', 'only on main\n')
        self.commit()
        self.git('merge', '-q', '--no-ff', '-m', 'merge', 'pr')
        self.check(MAC)

    def test_deletion_and_rename_count_at_the_old_path(self):
        (self.repo / 'mac/Apassy/A.swift').unlink()
        self.commit()
        self.check(MAC)
        (self.repo / 'docs').mkdir()
        self.git('mv', f'{APP}/Sources/Views/A.swift', 'docs/A.swift')
        self.commit()
        self.git('config', 'diff.renames', 'true')
        self.check(IOS)

    def test_groups_of_a_pull_request_add_up(self):
        self.write(f'{RELAY}/deploy/worker/src/index.ts', 'x\n')
        self.write('extension-tests/tests/a.spec.mjs', 'x\n')
        self.write('docs/a.md', 'x\n')
        self.commit()
        self.check(NONE, groups={'worker', 'extension'})
        # A move out of a component still runs its tests, and so does a deletion.
        self.git('mv', f'{RELAY}/deploy/worker/src/index.ts', 'docs/index.ts')
        self.commit()
        self.check(NONE, groups={'worker'})
        (self.repo / 'extension-tests/tests/a.spec.mjs').unlink()
        self.commit()
        self.check(NONE, groups={'extension'})
        # One unknown path is enough for everything.
        self.write('docs/a.md', 'y\n')
        self.write('unknown/a', 'x\n')
        self.commit()
        self.check(NONE, groups=GROUPS)

    def test_unusual_file_names(self):
        for name in ('mac/new\nline.swift', 'mac/tab\t"quote".swift', 'mac/zażółć 🍏.swift', 'mac/ -- .swift'):
            with self.subTest(name=name):
                self.write(name, 'x\n')
                self.commit()
                self.check(MAC)
        # A name that only contains an Apple path, also after a line break.
        self.write('docs/x\nmac/a.swift', 'x\n')
        self.commit()
        self.check(NONE)
        self.write('-docs', 'x\n')
        self.commit()
        self.check(NONE, groups=GROUPS)

    def test_run_from_a_subdirectory(self):
        self.write(f'{APP}/Sources/Models/A.swift', 'x\n')
        self.commit()
        self.git('config', 'diff.relative', 'true')
        self.check(IOS, cwd=self.repo / 'mac')

    def test_every_error_selects_everything(self):
        for args in (('', 'HEAD'), ('0' * 40, 'HEAD'), ('missing', 'HEAD'), ('--help', 'HEAD'), ('HEAD',)):
            with self.subTest(args=args):
                self.assertIn('selecting every check', self.check(ALL, *args, groups=GROUPS))
        self.git('rm', '-q', changes.WORKFLOW)
        self.commit()
        self.assertIn('selecting every check', self.check(ALL, groups=GROUPS))

    def test_ambiguous_workflow_selects_everything(self):
        self.write(changes.WORKFLOW, WORKFLOW.replace('- run: cargo audit', '- *shared'))
        self.commit()
        self.assertIn('Ambiguous', self.check(ALL, groups=GROUPS))

    def test_no_change(self):
        self.check(NONE, 'HEAD', 'HEAD')


if __name__ == '__main__':
    unittest.main()
