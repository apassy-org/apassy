#!/usr/bin/env python3
"""Record PR merge-tree evidence and conservatively select it for main CI reuse.

Only a ready PR with full=true from the component selector records evidence.
Drafts and partial runs record none. The evidence covers the Linux jobs only: a PR
runs a short macOS check and no UI tests, so ci.yml runs every macOS job on main also
when it reuses a PR run.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_unassigned import only_unassigned  # noqa: E402

WORKFLOW = '.github/workflows/ci.yml'
SCHEMA = 2
FULL_SUITE = 'full'


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output(['git', *args], text=True, timeout=20).strip()


def api(path, raw=False):
    # gh handles GitHub's authenticated artifact redirect without exposing tokens.
    data = subprocess.check_output(['gh', 'api', path], timeout=30)
    return data if raw else json.loads(data)


def bounded_list(data, key=None):
    items = data[key] if key else data
    # Deliberately decline rather than make an incomplete candidate selection.
    require(len(items) < 100, 'candidate list may be truncated')
    if key:
        require(data['total_count'] == len(items), 'incomplete API response')
    return items


def validate_run(run, repository, workflow_id, head):
    require(run['repository']['full_name'] == repository, 'foreign repository')
    require(run['head_repository']['full_name'] == repository, 'fork run')
    require(run['path'] == WORKFLOW and run['workflow_id'] == workflow_id,
            'different workflow')
    require(run['event'] == 'pull_request', 'not a PR run')
    require(run['head_sha'] == head, 'different PR head')
    require(run['status'] == 'completed' and run['conclusion'] == 'success',
            'PR run did not complete successfully')
    require(type(run['run_attempt']) is int and run['run_attempt'] > 0, 'bad attempt')


def evidence_artifact(run, get):
    """(attempt, artifact) of the newest evidence of a run, or None: a draft run
    records no evidence.

    "Re-run failed jobs" does not repeat the successful job that records the evidence,
    so it can come from an earlier attempt. Each attempt of a run tests the same commit.
    """
    artifacts = bounded_list(get(f"actions/runs/{run['id']}/artifacts?per_page=100"), 'artifacts')
    found = {}
    for artifact in artifacts:
        match = re.fullmatch(rf"ci-tested-tree-{run['id']}-([1-9][0-9]*)", artifact['name'])
        if match:
            attempt = int(match[1])
            require(attempt <= run['run_attempt'], 'evidence of a later attempt')
            require(attempt not in found, 'ambiguous artifact')
            found[attempt] = artifact
    return max(found.items()) if found else None


def evidence(run, attempt, artifact, repository, tree, get):
    require(artifact['expired'] is False and artifact['size_in_bytes'] < 65536,
            'expired or oversized artifact')
    data = get(f"actions/artifacts/{artifact['id']}/zip", raw=True)
    require(artifact['digest'] == 'sha256:' + hashlib.sha256(data).hexdigest(),
            'artifact digest mismatch')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(archive.namelist() == ['tested-tree.json'], 'unexpected artifact contents')
        require(archive.getinfo('tested-tree.json').file_size < 16384, 'oversized evidence')
        record = json.loads(archive.read('tested-tree.json'))
    expected = {'schema': SCHEMA, 'suite': FULL_SUITE, 'repository': repository,
                'workflow': WORKFLOW, 'run_id': str(run['id']),
                'run_attempt': str(attempt), 'head_sha': run['head_sha'], 'tree': tree}
    require(all(record.get(k) == v for k, v in expected.items()), 'conflicting tree evidence')
    tested = record['tested_sha']
    require(re.fullmatch('[0-9a-f]{40}', tested) is not None, 'invalid tested commit')
    # Independent Git object verification: never mistake workflow_run.head_sha for
    # the synthetic merge commit checked out under github.sha.
    commit = get(f'git/commits/{tested}')
    require(commit['sha'] == tested and commit['tree']['sha'] == tree, 'tested tree mismatch')
    require(len(commit['parents']) == 2 and commit['parents'][1]['sha'] == run['head_sha'],
            'tested commit is not the PR merge commit')
    return tested


def select(repository, commit, tree, get):
    workflow = get('actions/workflows/ci.yml')
    require(workflow['path'] == WORKFLOW, 'different workflow path')
    pulls = bounded_list(get(f'commits/{commit}/pulls?per_page=100'))
    require(len(pulls) == 1, 'missing or ambiguous associated PR')
    pr = pulls[0]
    require(pr['merged_at'] and pr['base']['ref'] == 'main', 'PR not merged into main')
    require(pr['base']['repo']['full_name'] == repository and
            pr['head']['repo']['full_name'] == repository, 'fork PR')
    head = pr['head']['sha']
    runs = bounded_list(get(f'actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}&per_page=100'),
                        'workflow_runs')
    candidates = []
    for listed in runs:
        run = get(f"actions/runs/{listed['id']}")
        require(run['id'] == listed['id'], 'conflicting run ID')
        # A cancelled run, such as a draft run superseded when the PR became ready,
        # decides nothing. Every other run of this head must have succeeded.
        if run.get('status') == 'completed' and run.get('conclusion') == 'cancelled':
            continue
        # Nor does a run in which the only problem was a job without a runner.
        if (run.get('status') == 'completed' and run.get('conclusion') == 'failure'
                and only_unassigned(run, get)):
            continue
        validate_run(run, repository, workflow['id'], head)
        found = evidence_artifact(run, get)
        if found is not None:
            candidates.append((run, *found))
    # Only full-suite runs record evidence. Two of them are conservatively
    # ambiguous, even if they might agree.
    require(len(candidates) == 1, 'missing or conflicting candidate runs')
    run, attempt, artifact = candidates[0]
    evidence(run, attempt, artifact, repository, tree, get)
    # A rerun starting during the lookup invalidates our evidence.
    require(get(f"actions/runs/{run['id']}") == run, 'candidate changed during lookup')
    return str(run['id'])


def decide(event, ref, repository, commit, tree, get):
    if event != 'push' or ref != 'refs/heads/main':
        return False, 'only pushes to main can reuse PR CI'
    try:
        return True, select(repository, commit, tree, get)
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            subprocess.SubprocessError, zipfile.BadZipFile) as error:
        return False, f'full suite required: {error}'


def make_record(env, event, repository, commit, tree):
    """The evidence of a full-suite PR run. A draft run skips the macOS tests."""
    require(env['GITHUB_EVENT_NAME'] == 'pull_request', 'only PR runs record evidence')
    pull = event['pull_request']
    require(pull.get('draft') is False, 'a draft PR run does not run the full suite')
    return dict(schema=SCHEMA, suite=FULL_SUITE, repository=repository, workflow=WORKFLOW,
                run_id=env['GITHUB_RUN_ID'], run_attempt=env['GITHUB_RUN_ATTEMPT'],
                tested_sha=commit, tree=tree, head_sha=pull['head']['sha'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['record', 'select'])
    parser.add_argument('--record', type=Path)
    args = parser.parse_args()
    env = os.environ
    repository = env['GITHUB_REPOSITORY']
    commit = git('rev-parse', 'HEAD')
    require(commit == env['GITHUB_SHA'], 'checkout differs from event commit')
    tree = git('rev-parse', f'{commit}^{{tree}}')
    if args.mode == 'record':
        event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_text())
        record = make_record(env, event, repository, commit, tree)
        args.record.write_text(json.dumps(record) + '\n')
        return
    get = lambda path, **kw: api(f'repos/{repository}/{path}', **kw)
    reuse, reason = decide(env['GITHUB_EVENT_NAME'], env['GITHUB_REF'], repository, commit, tree, get)
    with open(env['GITHUB_OUTPUT'], 'a') as stream:
        stream.write(f"reuse={'true' if reuse else 'false'}\n")
    message = f'Reusing successful PR CI run {reason} for tree {tree}' if reuse else reason
    print(message)
    with open(env['GITHUB_STEP_SUMMARY'], 'a') as stream:
        stream.write(message + '\n')


if __name__ == '__main__':
    main()
