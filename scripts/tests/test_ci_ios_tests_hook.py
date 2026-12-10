"""The Xcode Cloud hook of the iPhone tests, with inert tools: never the network, Cargo or Xcode."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / 'ios/ApassyCompanion/ci_scripts/ci_post_clone.sh'
WORKFLOW = 'Apassy iOS tests'
ARM_DIGEST = '20ef5516c31b1ac2290084199ba77dbbcaa1406c45c1d978ca68558ef5964ef5'
SLICES = ('ios-arm64-simulator', 'watchos-arm64-simulator')


class IosTestsHookTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / 'repository'
        (self.root / 'scripts').mkdir(parents=True)
        shutil.copy2(ROOT / 'rust-toolchain.toml', self.root)
        self.write_core_script('touch')
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        log = '''printf '%s %s\\n' "${0##*/}" "$*" >> "$CALLS"\n'''
        for name in ['cargo', 'rustc', 'rustup']:
            self.tool(name, log)
        self.tool('uname', 'if [ "$1" = -m ]; then echo arm64; else echo Darwin; fi\n')
        # The installer the stub downloads only records that it ran.
        self.tool('curl', log + '''while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then printf '#!/bin/bash\\nprintf "rustup-init %%s\\\\n" "$*" >> "$CALLS"\\n' > "$2"; exit 0; fi
    shift
done
exit 1
''')
        (self.base / 'tmp').mkdir()
        self.env = dict(os.environ, PATH=f'{self.bin}:{os.environ["PATH"]}', CALLS=str(self.base / 'calls'),
                        TMPDIR=str(self.base / 'tmp'), CI_WORKFLOW=WORKFLOW,
                        CI_XCODEBUILD_ACTION='build-for-testing', CI_PRIMARY_REPOSITORY_PATH=str(self.root),
                        CI_PROJECT_FILE_PATH=str(self.root / 'ios/ApassyCompanion/ApassyCompanion.xcodeproj'))
        for name in ['CARGO_HOME', 'RUSTUP_HOME', 'RUSTUP_TOOLCHAIN', 'APASSY_CORE_PROFILE']:
            self.env.pop(name, None)

    def tool(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\n' + body)
        path.chmod(0o755)

    def write_core_script(self, mode):
        """A stand-in for scripts/build-ios-core.sh: records its arguments and environment."""
        framework = self.root / 'ios/ApassyCore/build/ApassyCore.xcframework'
        slices = {'touch': SLICES, 'partial': SLICES[:1], 'fail': ()}[mode]
        lines = ['#!/bin/bash',
                 'printf "build-ios-core %s pwd=%s offline=%s strip=%s profile=%s toolchain=%s\\n" "$*" "$PWD" '
                 '"$CARGO_NET_OFFLINE" "$CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP" "$APASSY_CORE_PROFILE" '
                 '"$RUSTUP_TOOLCHAIN" >> "$CALLS"']
        for library in slices:
            lines += [f'mkdir -p "{framework}/{library}"', f'touch "{framework}/{library}/libapassy_core.a"']
        if mode == 'fail':
            lines.append('exit 7')
        script = self.root / 'scripts/build-ios-core.sh'
        script.write_text('\n'.join(lines) + '\n')
        script.chmod(0o755)

    def run_hook(self, **changes):
        env = dict(self.env, **changes)
        for name, value in changes.items():
            if value is None:
                env.pop(name)
        return subprocess.run([str(HOOK)], cwd=HOOK.parent, env=env, capture_output=True, text=True, timeout=30)

    def calls(self):
        path = self.base / 'calls'
        return path.read_text().splitlines() if path.exists() else []

    def test_hook_is_an_executable_bash_script(self):
        self.assertTrue(os.access(HOOK, os.X_OK))
        self.assertTrue(HOOK.read_text().startswith('#!/bin/bash\n'))

    def test_other_workflows_do_nothing(self):
        for workflow in [None, '', 'Apassy macOS quality pilot', 'Apassy iOS tests ', 'apassy ios tests']:
            with self.subTest(workflow=workflow):
                result = self.run_hook(CI_WORKFLOW=workflow, CI_PRIMARY_REPOSITORY_PATH=None)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('no work', result.stdout)
                self.assertEqual(self.calls(), [])

    def test_test_phase_without_source_does_nothing(self):
        result = self.run_hook(CI_XCODEBUILD_ACTION='test-without-building',
                               CI_PRIMARY_REPOSITORY_PATH=str(self.base / 'absent'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls(), [])

    def test_other_actions_projects_and_checkouts_are_refused_before_tooling(self):
        pilot = str(self.root / 'native/ApassyCIPilot/ApassyCIPilot.xcodeproj')
        for changes in [{'CI_XCODEBUILD_ACTION': 'archive'}, {'CI_XCODEBUILD_ACTION': 'analyze'},
                        {'CI_PROJECT_FILE_PATH': pilot}, {'CI_PROJECT_FILE_PATH': None},
                        {'CI_PRIMARY_REPOSITORY_PATH': None}]:
            with self.subTest(changes=changes):
                result = self.run_hook(**changes)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.calls(), [])
        (self.root / 'rust-toolchain.toml').unlink()
        self.assertNotEqual(self.run_hook().returncode, 0)
        self.assertEqual(self.calls(), [])

    def test_tampered_bootstrap_is_not_executed(self):
        result = self.run_hook()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('checksum mismatch', result.stderr)
        self.assertEqual([call.split()[0] for call in self.calls()], ['curl'])

    def test_builds_only_the_simulator_slices_with_pinned_rust(self):
        self.tool('shasum', f'echo "{ARM_DIGEST}  $3"\n')
        result = self.run_hook()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.calls()
        self.assertTrue(calls[0].startswith('curl --proto =https --tlsv1.2 --fail'))
        self.assertIn('--max-time 120', calls[0])
        self.assertTrue(calls[0].endswith(
            'https://static.rust-lang.org/rustup/archive/1.28.2/aarch64-apple-darwin/rustup-init'))
        self.assertEqual(calls[1:], [
            'rustup-init -y --no-modify-path --profile minimal --default-toolchain none',
            'rustup set auto-self-update disable',
            'rustup toolchain install 1.97.0 --profile minimal --component clippy --component rustfmt '
            '--target aarch64-apple-ios-sim --target aarch64-apple-watchos-sim',
            'rustc -V',
            'cargo fetch --locked',
            f'build-ios-core sim watchsim pwd={self.root} offline=true strip=false profile=release toolchain=1.97.0',
        ])
        self.assertIn('core ready', result.stdout)
        for name in ['download-rustup', 'install-rust', 'cargo-fetch', 'build-core']:
            self.assertIn(f'apassy-ios-tests: END {name}: exit 0', result.stdout)

    def test_simulator_tests_cannot_inherit_official_installer_trust(self):
        self.tool('shasum', f'echo "{ARM_DIGEST}  $3"\n')
        script = self.root / 'scripts/build-ios-core.sh'
        script.write_text(script.read_text() + '\n' +
                          '[ "${APASSY_FIRST_PARTY_SERVICE_IDENTITIES-unset}" = unset ] && '
                          '[ "${APASSY_CONNECT_SERVICE_IDENTITY-unset}" = unset ] && '
                          '[ "${APASSY_PROVISIONED_RELEASE-unset}" = unset ] && '
                          '[ "${APASSY_WATCH_CARRIER_JSON-unset}" = unset ]\n')
        result = self.run_hook(APASSY_FIRST_PARTY_SERVICE_IDENTITIES='untrusted test input',
                               APASSY_CONNECT_SERVICE_IDENTITY='untrusted test input',
                               APASSY_PROVISIONED_RELEASE='1', APASSY_WATCH_CARRIER_JSON='untrusted test input')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_core_build_failure_keeps_its_status(self):
        self.tool('shasum', f'echo "{ARM_DIGEST}  $3"\n')
        self.write_core_script('fail')
        result = self.run_hook()
        self.assertEqual(result.returncode, 7)
        self.assertIn('apassy-ios-tests: END build-core: exit 7', result.stdout)

    def test_missing_watch_slice_fails(self):
        self.tool('shasum', f'echo "{ARM_DIGEST}  $3"\n')
        self.write_core_script('partial')
        result = self.run_hook()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing watchos-arm64-simulator', result.stderr)


if __name__ == '__main__':
    unittest.main()
