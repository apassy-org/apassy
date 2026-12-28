"""A release publishes the SwiftUI Mac app (ADR 0050, slice S10).

CI builds the SwiftUI Release files on every push to main, and Release signs and
publishes them. scripts/ci-release-run.py finds the artifact by the job, step, and
artifact names, so a rename here breaks the release. No network, no build.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).parents[2]
CI = (ROOT / '.github/workflows/ci.yml').read_text()
RELEASE = (ROOT / '.github/workflows/release.yml').read_text()


def job(workflow: str, name: str) -> str:
    """The text of one top-level job of a workflow: from `  name:` to the next job."""
    match = re.search(rf'^  {re.escape(name)}:\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)', workflow, re.M | re.S)
    if not match:
        raise AssertionError(f'no job {name}')
    return match.group(1)


def step(job_text: str, name: str) -> str:
    """The text of one step of a job, from `- name: NAME` to the next step."""
    match = re.search(rf'^      - name: {re.escape(name)}\n(.*?)(?=^      - |\Z)', job_text, re.M | re.S)
    if not match:
        raise AssertionError(f'no step {name}')
    return match.group(1)


class CiReleaseArtifactTests(unittest.TestCase):
    def setUp(self):
        self.job = job(CI, 'release-binaries')

    def test_every_push_builds_the_swiftui_artifact(self):
        # No dependency on reuse-pr: neither PR reuse nor the Mac path filter skips it.
        self.assertIn("    if: github.event_name != 'pull_request'\n", self.job)
        self.assertNotIn('needs:', self.job)
        self.assertNotIn('mac-app-changed', self.job)
        self.assertIn('    runs-on: macos-26\n', self.job)
        self.assertIn('      APASSY_MAC_UI: swiftui\n', self.job)
        self.assertIn('/Applications/Xcode_26.3.app', self.job)
        self.assertIn('uses: ./.github/actions/setup-xcodegen', self.job)

    def test_the_artifact_comes_from_the_checked_swiftui_release_build(self):
        build = step(self.job, 'Build the SwiftUI release bundle')
        self.assertIn("APASSY_SIGN_IDENTITY: '-'", build)
        self.assertIn('run: scripts/build-app.sh --check-commands', build)
        self.assertNotIn('cargo build', self.job)
        record = step(self.job, 'Record the artifact identity and hashes')
        self.assertIn('ci-release-artifact.py create', record)
        self.assertIn('ci-release-artifact.py verify', record)
        self.assertIn('--directory "$RUNNER_TEMP/apassy-release"', record)

    def test_the_release_path_assembles_the_artifact_before_upload(self):
        assemble = step(self.job, 'Assemble the app again from the artifact')
        self.assertIn('APASSY_PREBUILT_DIR: ${{ runner.temp }}/apassy-release', assemble)
        self.assertIn('run: scripts/build-app.sh', assemble)
        self.assertLess(self.job.index('Assemble the app again from the artifact'),
                        self.job.index('Save the unsigned release binaries'))

    def test_the_names_match_the_release_run_selector(self):
        selector = (ROOT / 'scripts/ci-release-run.py').read_text()
        self.assertIn('job["name"] == "release-binaries"', selector)
        self.assertIn('step["name"] == "Save the unsigned release binaries"', selector)
        self.assertIn(r'r"apassy-release-([0-9a-f]{40})-([1-9][0-9]*)"', selector)
        upload = step(self.job, 'Save the unsigned release binaries')
        self.assertIn('name: apassy-release-${{ github.sha }}-${{ github.run_attempt }}', upload)
        self.assertIn('path: ${{ runner.temp }}/apassy-release/', upload)

    def test_only_release_binaries_builds_the_release_app(self):
        mac_app = job(CI, 'mac-app')
        for name in ('Build the Mac app static library', 'Test ApassyMacKit', 'Build Apassy Next (Debug)',
                     'Test the Swift to Rust connection'):
            self.assertNotIn('        if:', step(mac_app, name))
        # Main always checks the relink. A pull request skips it only with the Rust and Xcode wiring of main.
        relink = step(mac_app, 'Check that a Rust change links Apassy Next again')
        self.assertIn("if: github.event_name != 'pull_request' || "
                      "steps.wiring.outputs.changed != 'false'\n", relink)
        self.assertNotIn('-configuration Release', mac_app)
        jobs = re.findall(r'^  ([a-z0-9-]+):\n', CI.split('\njobs:\n')[1], re.M)
        for text in ('scripts/build-app.sh', 'ci-release-artifact.py'):
            self.assertEqual([name for name in jobs if text in job(CI, name)], ['release-binaries'])


class ReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.macos = job(RELEASE, 'macos')

    def test_production_builds_the_swiftui_app_on_macos_26(self):
        self.assertIn('    runs-on: macos-26\n', self.macos)
        self.assertIn('      APASSY_MAC_UI: swiftui\n', self.macos)
        self.assertIn('XCODE_APP: /Applications/Xcode_26.3.app', self.macos)
        verify = step(self.macos, 'Verify the binaries before signing')
        self.assertIn('ci-release-artifact.py verify', verify)

    def test_production_keeps_the_identity_of_the_released_app(self):
        identity = step(self.macos, 'Check the identity of the SwiftUI app')
        for line in ('check CFBundleIdentifier com.wydrox.apassy', 'check CFBundleExecutable apassy',
                     'check CFBundleName Apassy', 'check ApassyMacUI swiftui',
                     'check ApassyBuildCommit "$COMMIT"',
                     'check CFBundleShortVersionString "$RELEASE_VERSION"'):
            self.assertIn(line, identity)
        self.assertIn('target/dist/Apassy-${{ needs.ready.outputs.version }}.dmg', self.macos)
        self.assertIn('"$mount/Apassy.app"', self.macos)

    def test_minimum_macos_comes_from_the_app(self):
        check = step(self.macos, 'Check minimum_macos of latest.json')
        self.assertIn('LSMinimumSystemVersion', check)
        self.assertNotRegex(check, r'"[0-9]+\.[0-9]+"')
        dmg = (ROOT / 'scripts/build-dmg.sh').read_text()
        self.assertIn('MIN_MACOS="$(plutil -extract LSMinimumSystemVersion raw', dmg)
        self.assertIn('"minimum_macos": "$MIN_MACOS"', dmg)

    def test_the_proofs_and_signatures_stay(self):
        for name in ('Verify the source CI run', 'Import the Developer ID certificate',
                     'Get the provider profiles', 'Notarize and package the disk image',
                     'Record the Mach-O files of the app in the disk image',
                     'Attest the disk image, latest.json, and macos-binaries.json',
                     'Check main again before publication', 'Upload to R2'):
            step(self.macos, name)

    def test_egui_is_only_a_provider_check_choice(self):
        self.assertNotIn('Refuse SwiftUI for production', RELEASE)
        ready = job(RELEASE, 'ready')
        refuse = step(ready, 'Refuse egui for a release')
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.mac_ui == 'egui'", refuse)
        self.assertIn("(inputs.mac_ui == 'egui' && inputs.ci_run_id != 'provider-check')", ready)
        self.assertRegex(RELEASE, r"mac_ui:\n(?:.*\n)*?        default: swiftui\n")
        provider = job(RELEASE, 'provider-check')
        self.assertIn("runs-on: ${{ inputs.mac_ui == 'egui' && 'macos-15' || 'macos-26' }}", provider)
        self.assertIn("APASSY_MAC_UI: ${{ inputs.mac_ui || 'swiftui' }}", provider)


if __name__ == '__main__':
    unittest.main()
