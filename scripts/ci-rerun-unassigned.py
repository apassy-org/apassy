#!/usr/bin/env python3
"""Rerun the CI jobs that GitHub cancelled because no hosted runner took them.

Reads the CI runs of the last day. It reruns a run only when every job that did not
succeed never got a runner. A failed test is never repeated.
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_unassigned import only_unassigned  # noqa: E402

WORKFLOW = '.github/workflows/ci.yml'
# One attempt waits 15 minutes or more for a runner, so the attempts are not close together.
MAX_ATTEMPTS = 6
WINDOW = datetime.timedelta(hours=24)
REPLACED = 'closed, or a newer commit or run replaced it'


def newest(run, get):
    """The run is the newest one of its branch and event."""
    branch = quote(run['head_branch'], safe='')
    runs = get(f"actions/workflows/ci.yml/runs?branch={branch}&event={run['event']}&per_page=1")
    return [item['id'] for item in runs['workflow_runs']] == [run['id']]


def current(run, repository, get):
    """The result of the run still matters.

    The runs of one pull request share a concurrency group that cancels the older
    run. A rerun of an old run would thus cancel the run of the newest commit. A push
    in the second between this check and the rerun can still lose its run.
    """
    branch = quote(run['head_branch'], safe='')
    if run['event'] == 'pull_request':
        owner = repository.split('/')[0]
        pulls = get(f'pulls?state=open&head={owner}:{branch}&per_page=100')
        heads = [pull['head']['sha'] for pull in pulls]
    else:
        heads = [get(f'git/ref/heads/{quote(run["head_branch"])}')['object']['sha']]
    return heads == [run['head_sha']] and newest(run, get)


def decide(run, repository, get):
    """(rerun, reason) for one completed run."""
    if (run['repository']['full_name'] != repository
            or run['head_repository']['full_name'] != repository or run['path'] != WORKFLOW):
        return False, 'not a CI run of this repository'
    # A person watches a manual run, and it can be on a tag.
    if run['event'] not in ('pull_request', 'push'):
        return False, 'not a pull request or a push'
    if run['status'] != 'completed' or run['conclusion'] not in ('failure', 'cancelled'):
        return False, 'nothing to rerun'
    if run['run_attempt'] >= MAX_ATTEMPTS:
        return False, f'{MAX_ATTEMPTS} attempts are enough; rerun it by hand'
    if not current(run, repository, get):
        return False, REPLACED
    jobs = only_unassigned(run, get)
    if not jobs:
        return False, 'a job failed or was cancelled on purpose'
    # A push or a person can start a run during the lookup.
    if not current(run, repository, get):
        return False, REPLACED
    latest = get(f"actions/runs/{run['id']}")
    if (latest['status'], latest['run_attempt']) != (run['status'], run['run_attempt']):
        return False, 'the run changed during the lookup'
    return True, 'no runner took: ' + ', '.join(jobs)


def sweep(repository, get, rerun, now):
    """Handle each run on its own: an API error in one does not stop the others."""
    since = (now - WINDOW).strftime('%Y-%m-%dT%H:%M:%SZ')
    runs, page = [], 1
    while True:
        batch = get(f'actions/workflows/ci.yml/runs?status=completed&created=%3E%3D{since}'
                    f'&per_page=100&page={page}')['workflow_runs']
        runs += batch
        if len(batch) < 100:
            break
        page += 1
    lines, errors = [], 0
    for run in runs:
        if run['conclusion'] not in ('failure', 'cancelled'):
            continue
        name = f"{run['id']} ({run['event']}, {run['head_sha'][:8]}, attempt {run['run_attempt']})"
        try:
            again, reason = decide(run, repository, get)
            if again:
                rerun(run['id'])
        except (KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
            errors += 1
            lines.append(f'ERROR {name}: {type(error).__name__}: {error}')
            continue
        lines.append(f"{'RERUN' if again else 'skip'} {name}: {reason}")
    return lines, errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', default=os.environ.get('GITHUB_REPOSITORY'))
    parser.add_argument('--dry-run', action='store_true', help='rerun nothing')
    args = parser.parse_args()
    if not args.repository:
        parser.error('--repository is required')
    base = f'repos/{args.repository}/'

    def get(path):
        return json.loads(subprocess.check_output(['gh', 'api', base + path], timeout=30))

    def rerun(run_id):
        if not args.dry_run:
            subprocess.run(['gh', 'api', '-X', 'POST', '--silent',
                            f'{base}actions/runs/{run_id}/rerun-failed-jobs'], check=True, timeout=30)

    lines, errors = sweep(args.repository, get, rerun, datetime.datetime.now(datetime.timezone.utc))
    report = '\n'.join(lines) or 'No failed or cancelled CI run in the last day.'
    print(report)
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a') as stream:
            stream.write(f'```\n{report}\n```\n')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
