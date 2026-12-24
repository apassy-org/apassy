"""The required result of the iPhone UI tests, with inert checks; no network."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location('ios_cloud', ROOT / 'scripts/ci-ios-cloud.py')
cloud = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cloud)


def check(source, conclusion='success', at='2026-12-24T10:00:00Z'):
    return dict(app={'slug': source[0]}, name=source[1], conclusion=conclusion, completed_at=at,
                status='completed' if conclusion else 'in_progress', html_url='https://example.test')


class JudgeTests(unittest.TestCase):
    def state(self, *checks):
        return cloud.judge(list(checks))[0]

    def test_a_missing_result_is_not_green(self):
        self.assertEqual(self.state(), 'waiting')
        self.assertEqual(self.state(check(('github-actions', 'linux'))), 'waiting')
        self.assertEqual(self.state(check(cloud.CLOUD, 'cancelled')), 'waiting')

    def test_xcode_cloud_decides(self):
        self.assertEqual(self.state(check(cloud.CLOUD)), 'green')
        for conclusion in ('failure', 'action_required', 'timed_out', 'neutral'):
            self.assertEqual(self.state(check(cloud.CLOUD, conclusion)), 'red')

    def test_a_manual_run_counts_only_without_a_cloud_result(self):
        self.assertEqual(self.state(check(cloud.MANUAL)), 'green')
        self.assertEqual(self.state(check(cloud.CLOUD, 'cancelled'), check(cloud.MANUAL)), 'green')
        self.assertEqual(self.state(check(cloud.CLOUD, 'action_required'), check(cloud.MANUAL)), 'red')

    def test_the_newest_result_counts(self):
        old, new = '2026-12-24T09:00:00Z', '2026-12-24T11:00:00Z'
        self.assertEqual(self.state(check(cloud.CLOUD, 'action_required', old),
                                    check(cloud.CLOUD, 'success', new)), 'green')
        self.assertEqual(self.state(check(cloud.CLOUD, 'success', old),
                                    check(cloud.CLOUD, 'action_required', new)), 'red')
        self.assertEqual(self.state(check(cloud.CLOUD, 'success', old),
                                    check(cloud.CLOUD, None, None)), 'waiting')

    def test_another_app_cannot_give_the_cloud_result(self):
        self.assertEqual(self.state(check(('github-actions', cloud.CLOUD[1]))), 'waiting')


class WaitTests(unittest.TestCase):
    def wait(self, *answers):
        now, answers = [0], list(answers)

        def get(path):
            answer = answers.pop(0) if len(answers) > 1 else answers[0]
            if isinstance(answer, Exception):
                raise answer
            return {'check_runs': answer}
        with mock.patch('builtins.print'):
            return cloud.wait(['a'], get, 300, 60, lambda: now[0],
                              lambda pause: now.__setitem__(0, now[0] + pause))

    def test_it_waits_for_the_result(self):
        self.assertEqual(self.wait([], [check(cloud.CLOUD, None, None)], [check(cloud.CLOUD)]), 0)
        self.assertEqual(self.wait([], [check(cloud.CLOUD, 'action_required')]), 1)

    def test_no_result_fails_at_the_end(self):
        self.assertEqual(self.wait([]), 1)

    def test_an_api_error_is_tried_again_and_never_green(self):
        error = subprocess.CalledProcessError(1, 'gh')
        self.assertEqual(self.wait(error, [check(cloud.CLOUD)]), 0)
        self.assertEqual(self.wait(error), 1)


class SameFilesTests(unittest.TestCase):
    def test_only_commits_with_the_same_iphone_files_count(self):
        with tempfile.TemporaryDirectory() as folder:
            def git(*args):
                return subprocess.check_output(
                    ['git', '-c', 'user.name=t', '-c', 'user.email=t@example.test',
                     '-c', 'commit.gpgsign=false', '-C', folder, *args], text=True).strip()

            def commit(path, text):
                file = Path(folder, path)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text)
                git('add', '-A')
                git('commit', '-qm', path)
                return git('rev-parse', 'HEAD')
            git('init', '-q')
            commit('scripts/build-ios-core.sh', '1')
            base = commit('ios/a', '1')
            commit('ios/a', '2')
            app = commit('ios/a', '3')
            docs = commit('docs/a', '1')
            with mock.patch.object(cloud, 'git', lambda *args: git(*args).split()):
                self.assertEqual(cloud.same_files(base, docs), [docs, app])
                self.assertTrue(cloud.changes_app(base, docs))
                self.assertFalse(cloud.changes_app(app, docs))
                notes = commit('ios/README.md', '1')
                self.assertFalse(cloud.changes_app(app, notes))
                # main moves on with another iPhone file: not a change of this pull request.
                git('checkout', '-qb', 'main2', app)
                other = commit('ios/b', '1')
                self.assertFalse(cloud.changes_app(other, docs))


class WorkflowTests(unittest.TestCase):
    def test_the_names_match(self):
        text = (ROOT / '.github/workflows/ios-ui-tests.yml').read_text()
        self.assertIn(f'\n  {cloud.MANUAL[1]}:\n', text)
        self.assertIn('on:\n  workflow_dispatch:\n\n', text)
        hook = (ROOT / 'ios/ApassyCompanion/ci_scripts/ci_post_clone.sh').read_text()
        self.assertIn('workflow="Apassy iOS tests"', hook)
        self.assertIn('Apassy iOS tests', cloud.CLOUD[1])
        self.assertNotIn('    paths:', (ROOT / '.github/workflows/ios-cloud.yml').read_text())


if __name__ == '__main__':
    unittest.main()
