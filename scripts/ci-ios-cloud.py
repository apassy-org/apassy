#!/usr/bin/env python3
"""Require a green result of the iPhone UI tests, which Xcode Cloud runs, for a pull request.

Xcode Cloud starts no build for some commits and shows nothing then, so a missing result
must not look green. The manual workflow ios-ui-tests.yml counts in that case. A result of an
earlier commit of the pull request counts when the iPhone files are the same.
"""

import argparse
import json
import os
import subprocess
import sys
import time

CLOUD = ('xcode-cloud', 'ApassyCompanion | Apassy iOS tests | Test - iOS')
MANUAL = ('github-actions', 'ios-ui-tests')
FILES = ('ios', 'scripts/build-ios-core.sh')
HELP = ('Start the workflow "Apassy iOS tests" for this branch in App Store Connect, or run '
        '`gh workflow run ios-ui-tests.yml --ref BRANCH`. When it is green, rerun this job.')


def git(*args):
    return subprocess.check_output(['git', *args], text=True, timeout=60).split()


def changes_app(base, head):
    """The pull request changes the iPhone app. Not a `paths` filter of the workflow: GitHub
    reads only the first files of a large pull request, and the check would then be absent."""
    return bool(git('diff', '--name-only', '--no-renames', f'{base}...{head}', '--',
                    *FILES, ':(exclude,glob)**/*.md'))


def same_files(base, head):
    """The commits of the pull request with the iPhone files of `head`, newest first."""
    def files(commit):
        return git('rev-parse', *(f'{commit}:{path}' for path in FILES))
    wanted = files(head)
    commits = git('rev-list', '--max-count=50', f'{base}..{head}')
    return [commit for commit in commits if files(commit) == wanted]


def judge(checks):
    """(state, detail): 'green', 'red' or 'waiting'. The newest result decides, and the
    manual run counts only when Xcode Cloud has no result: it uses an older iOS."""
    for source in (CLOUD, MANUAL):
        runs = [check for check in checks if (check['app']['slug'], check['name']) == source]
        if any(check['status'] != 'completed' for check in runs):
            return 'waiting', f'{source[1]} runs'
        # A cancelled or skipped run says nothing about the code.
        done = [check for check in runs if check['conclusion'] not in ('cancelled', 'skipped')]
        if done:
            newest = max(done, key=lambda check: check['completed_at'])
            state = 'green' if newest['conclusion'] == 'success' else 'red'
            return state, f"{source[1]}: {newest['conclusion']}, {newest['html_url']}"
    return 'waiting', 'no result yet'


def wait(commits, get, limit, pause, clock=time.monotonic, sleep=time.sleep):
    """0 when the tests are green. A failed lookup is tried again until the time is up."""
    end = clock() + limit
    while True:
        try:
            checks = [check for commit in commits
                      for check in get(f'commits/{commit}/check-runs?per_page=100')['check_runs']]
            state, detail = judge(checks)
        except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
            state, detail = 'waiting', f'{type(error).__name__}: {error}'
        print(f'{state}: {detail}', flush=True)
        if state == 'green':
            return 0
        if state == 'red':
            print(f'::error::The iPhone UI tests failed. {detail}')
            return 1
        if clock() + pause > end:
            print(f'::error::No green result of the iPhone UI tests ({detail}). {HELP}')
            return 1
        sleep(pause)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', default=os.environ.get('GITHUB_REPOSITORY'))
    parser.add_argument('--base', required=True, help='the base branch or commit')
    parser.add_argument('--head', required=True, help='the head commit of the pull request')
    parser.add_argument('--minutes', type=float, default=50)
    args = parser.parse_args()
    if not args.repository:
        parser.error('--repository is required')

    def get(path):
        return json.loads(subprocess.check_output(
            ['gh', 'api', f'repos/{args.repository}/{path}'], timeout=30))

    if not changes_app(args.base, args.head):
        print('This pull request does not change the iPhone app.')
        return 0
    commits = same_files(args.base, args.head)
    print('Commits with these iPhone files: ' + ' '.join(commit[:8] for commit in commits))
    return wait(commits, get, args.minutes * 60, 60)


if __name__ == '__main__':
    sys.exit(main())
