"""Isolated fixtures for the rerun of jobs without a runner; no network."""
import copy
import datetime
import importlib.util
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location('rerun', ROOT / 'scripts/ci-rerun-unassigned.py')
rerun = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rerun)

REPO = 'apassy-org/apassy'
HEAD = 'b' * 40
LOST = 'The job was not acquired by Runner of type hosted even after multiple attempts'
NOW = datetime.datetime(2026, 12, 24, 12, tzinfo=datetime.timezone.utc)


def job(number, name, conclusion='success', runner='GitHub Actions 1', steps=1):
    return dict(id=number, name=name, status='completed', conclusion=conclusion,
                runner_name=runner, steps=[{}] * steps)


class RerunTests(unittest.TestCase):
    def setUp(self):
        self.run = dict(id=12, run_attempt=1, path=rerun.WORKFLOW, event='pull_request',
                        head_sha=HEAD, head_branch='feat/x', status='completed', conclusion='failure',
                        repository={'full_name': REPO}, head_repository={'full_name': REPO})
        self.jobs = [job(1, 'linux'), job(2, 'ios-app', 'skipped', '', 0),
                     job(3, 'macos', 'cancelled', '', 0)]
        self.notes = {3: [LOST]}
        self.pulls = [{'head': {'sha': HEAD}}]
        self.newest = 12
        self.tip = HEAD
        self.reruns = []

    def get(self, path):
        if path.startswith('actions/workflows/ci.yml/runs?status=completed'):
            return {'workflow_runs': [copy.deepcopy(self.run)]}
        if path.startswith('actions/workflows/ci.yml/runs?branch=feat%2Fx&event='):
            return {'workflow_runs': [{'id': self.newest}]}
        if path.startswith('actions/runs/12/jobs?'):
            return {'total_count': len(self.jobs), 'jobs': self.jobs}
        if path == 'actions/runs/12':
            return copy.deepcopy(self.run)
        if path.startswith('check-runs/'):
            number = int(path.split('/')[1])
            return [{'message': text} for text in self.notes.get(number, [])]
        if path.startswith('pulls?state=open&head=apassy-org:feat%2Fx&'):
            return self.pulls
        if path == 'git/ref/heads/feat/x':
            return {'object': {'sha': self.tip}}
        raise KeyError(path)

    def decision(self, **changes):
        self.run.update(changes)
        return rerun.decide(self.run, REPO, self.get)[0]

    def test_a_job_without_a_runner_is_rerun(self):
        self.assertTrue(self.decision())
        self.assertEqual(rerun.decide(self.run, REPO, self.get)[1], 'no runner took: macos')

    def test_a_real_failure_is_never_rerun(self):
        for conclusion in ['failure', 'timed_out', None]:
            with self.subTest(conclusion=conclusion):
                self.jobs[0] = job(1, 'linux', conclusion)
                self.assertFalse(self.decision())

    def test_a_cancelled_job_is_not_rerun_without_the_annotation(self):
        self.notes[3] = ['The run was canceled by @someone.']
        self.assertFalse(self.decision())
        self.notes[3] = []
        self.assertFalse(self.decision())

    def test_one_job_cancelled_on_purpose_stops_the_rerun(self):
        self.jobs.append(job(4, 'extension', 'cancelled', '', 0))
        self.assertFalse(self.decision())
        self.jobs[-1] = job(4, 'extension', 'cancelled')
        self.assertFalse(self.decision())

    def test_a_job_that_ran_is_not_a_lost_job(self):
        self.jobs[2] = job(3, 'macos', 'cancelled')
        self.assertFalse(self.decision())

    def test_a_truncated_job_list_reruns_nothing(self):
        get = self.get
        self.get = lambda path: ({'total_count': 101, 'jobs': self.jobs}
                                 if '/jobs?' in path else get(path))
        with self.assertRaises(ValueError):
            self.decision()

    def test_an_old_run_never_cancels_the_run_of_a_newer_commit(self):
        self.newest = 13
        self.assertFalse(self.decision())
        self.newest = 12
        self.pulls = [{'head': {'sha': 'c' * 40}}]
        self.assertFalse(self.decision())

    def test_a_closed_pull_request_is_left_alone(self):
        self.pulls = []
        self.assertFalse(self.decision())

    def test_a_push_run_must_be_at_the_head_of_its_branch(self):
        self.assertTrue(self.decision(event='push'))
        self.tip = 'c' * 40
        self.assertFalse(self.decision())

    def test_the_attempts_are_limited(self):
        self.assertTrue(self.decision(run_attempt=rerun.MAX_ATTEMPTS - 1))
        self.assertFalse(self.decision(run_attempt=rerun.MAX_ATTEMPTS))

    def test_other_runs_are_left_alone(self):
        for changes in [dict(conclusion='success'), dict(status='in_progress', conclusion=None),
                        dict(path='.github/workflows/release.yml'),
                        dict(event='schedule'), dict(event='workflow_dispatch'),
                        dict(head_repository={'full_name': 'fork/apassy'})]:
            with self.subTest(changes=changes):
                original = copy.deepcopy(self.run)
                self.assertFalse(self.decision(**changes))
                self.run = original

    def test_a_rerun_that_a_person_started_is_not_repeated(self):
        get = self.get
        self.get = lambda path: (dict(self.run, status='queued', run_attempt=2)
                                 if path == 'actions/runs/12' else get(path))
        self.assertFalse(self.decision())

    def test_the_sweep_reruns_and_reports(self):
        lines, errors = rerun.sweep(REPO, self.get, self.reruns.append, NOW)
        self.assertEqual((self.reruns, errors), ([12], 0))
        self.assertIn('RERUN 12', lines[0])

    def test_an_api_error_is_reported(self):
        def refuse(run_id):
            raise subprocess.CalledProcessError(1, 'gh')
        lines, errors = rerun.sweep(REPO, self.get, refuse, NOW)
        self.assertEqual(errors, 1)
        self.assertIn('ERROR 12', lines[0])


class WorkflowTests(unittest.TestCase):
    def test_the_workflow_runs_the_code_of_main_and_only_for_ci(self):
        text = (ROOT / '.github/workflows/ci-rerun.yml').read_text()
        self.assertIn('    workflows: [CI]\n', text)
        self.assertIn('          ref: main\n', text)
        self.assertIn('permissions: {}\n', text)
        self.assertNotIn('secrets.', text)

    def test_a_draft_uses_no_macos_rust_jobs(self):
        text = (ROOT / '.github/workflows/ci.yml').read_text()
        def header(name):
            return text.split(f'\n  {name}:\n')[1].split('    steps:\n')[0]

        self.assertIn('&& !github.event.pull_request.draft &&\n', header('macos'))
        # No pull request builds the macOS test archive, draft or ready.
        self.assertIn("    if: always() && !cancelled() && github.event_name != 'pull_request'\n",
                      header('test-build-macos'))
        # Without its build, tests-macos does not run.
        self.assertIn("&& needs.test-build-macos.result == 'success'\n", header('tests-macos'))
        self.assertIn("github.event_name != 'pull_request'", header('extension-browser'))
        self.assertIn('runs-on: ubuntu-24.04', header('extension'))
        for name in ('test-build-linux', 'tests'):
            self.assertIn('runs-on: ubuntu-24.04', header(name))
            self.assertNotIn('pull_request.draft', header(name))


if __name__ == '__main__':
    unittest.main()
