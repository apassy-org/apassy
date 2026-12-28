#!/usr/bin/env python3
"""Select the Apple jobs of ci.yml that a change needs.

    python3 scripts/ci_apple_changes.py BASE HEAD >>"$GITHUB_OUTPUT"

Prints exactly three lines, each `true` or `false`:

    mac=     the job mac-app: the Swift Mac app and the Rust code that it links
    ios=     ios-build, both ios-ui groups and the final ios-app check
    scenes=  the pictures of the design scenes too (implies ios)

Every doubt selects all three: an unknown commit, a git error, or a workflow that this
script cannot split into jobs. The exit status is then still 0, with the reason on
stderr. Draft, push and manual rules belong to the workflow, not here.
"""
import re
import subprocess
import sys

MAC, IOS, SCENES = 'mac', 'ios', 'scenes'
ALL = frozenset({MAC, IOS, SCENES})
WORKFLOW = '.github/workflows/ci.yml'

# In each path list, a name that ends with "/" is a directory; any other name is one file.

# This script, and the action that makes both Xcode projects.
EVERYTHING = ('scripts/ci_apple_changes.py', '.github/actions/setup-xcodegen/')

# Both apps build from the one Cargo workspace. A dependency that only Linux names can
# still move a shared version in Cargo.lock (rustix did, for the iPhone build), so the
# lockfile, the manifests and the toolchain always select both apps.
SHARED_BUILD = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'rust-toolchain', '.cargo/',
                'build.rs', '.gitattributes')
# Read by cargo-audit only (the job audit).
SHARED_UNUSED = ('.cargo/audit.toml',)

MAC_INPUTS = (
    'mac/', 'src/', 'crates/apassy-app/', 'crates/apassy-mac-core/', 'crates/apassy-relay/',
    'crates/apassy-spawn/', 'native/', 'sandbox/', 'extension/', 'tools/', 'packaging/',
    'scripts/build-mac-core.sh', 'scripts/build-app.sh', 'scripts/build-credential-provider.sh',
    'scripts/mac-project.sh', 'scripts/check-mac-app-commands.sh', 'scripts/ci-release-artifact.py',
    # Read by the tests of ApassyMacKit.
    'docs/contracts/mac-core-v1/fixtures/', 'tests/fixtures/vault-transfer/',
)
# Rust modules behind cfg(target_os = "linux") (some also in cfg(test), which mac-app does
# not build). A change of the gate itself is in the parent module, which is not listed.
# src/native/session_lock.rs is shared code.
MAC_UNUSED = (
    'src/browser/caller_linux.rs', 'src/clipboard/linux.rs', 'src/clipboard/wayland.rs',
    'src/clipboard/x11.rs', 'src/isolation/linux/', 'src/native/linux.rs', 'src/native/linux/',
    'packaging/linux/', 'crates/apassy-relay/docs/',
)
# The relay crate, which the Mac app links, embeds these two Linux files.
MAC_EMBEDDED = ('packaging/linux/apassy-node.service', 'packaging/linux/apassy-team')

# Not src/: the Linux jobs lint and test apassy-core with the shared Rust code.
IOS_INPUTS = (
    'ios/', 'scripts/build-ios-core.sh', 'scripts/ci-ios-app.sh',
    # Bundled in the app, its Markdown files too.
    'licenses/',
    # Read by ModelTests.
    'tests/fixtures/credential-request-v1/', 'tests/fixtures/vault-transfer/',
)
# ios-build does not build the watch app or run the Xcode Cloud hook.
IOS_UNUSED = ('ios/ApassyCompanion/Watch/', 'ios/ApassyCompanion/ci_scripts/')

# Models also provide text, icons and ordering for the captured screens. Include
# new files in Sources by default. Exclude only known nonvisual inputs there.
SCENE_INPUTS = ('ios/', 'scripts/ci-ios-app.sh')
SCENE_UNUSED = (
    'ios/ApassyCore/', 'ios/ApassyCompanionKit/', 'ios/ApassyVaultKit/',
    'ios/ApassyCompanion/ModelTests/', 'ios/ApassyCompanion/Sources/Models/WatchSessionDelegate.swift',
    'ios/ApassyCompanion/Sources/Vault/VaultTransferWire.swift', 'ios/ApassyCompanion/Sources/PushRegistrar.swift',
    'ios/ApassyCompanion/AutoFill/', 'ios/ApassyCompanion/Notifications/',
    'ios/ApassyCompanion/Privacy/', 'ios/ApassyCompanion/Apassy.entitlements',
)
# The kits supply display text and the preview vault that fills the scenes.
SCENE_DATA = re.compile(
    r'ios/ApassyCompanionKit/Sources/ApassyCompanionKit/(Presentation|TextRules)\.swift'
    r'|ios/ApassyVaultKit/Sources/(ApassyVaultDemo/.*|.*Preview[^/]*)', re.S)

# The jobs of ci.yml by effect. A job in neither list selects everything, and so does
# any change outside the jobs (triggers, permissions, env, concurrency).
APPLE_JOBS = {
    'mac-app': {MAC},
    'ios-build': {IOS, SCENES},
    'ios-ui': {IOS, SCENES},
    'ios-app': {IOS, SCENES},
}
OTHER_JOBS = frozenset({
    'extension', 'macos', 'portable', 'linux', 'relay', 'relay-worker', 'linux-node', 'linux-vault',
    'linux-vault-package', 'linux-vault-verify', 'audit', 'tests', 'linux-isolation',
    'release-binaries',
})
JOB = re.compile(r'  ([A-Za-z_][A-Za-z0-9_-]*):[ ]*(#.*)?')
# An anchor, alias or merge key where YAML can start a value: it can carry an edit from
# one job into another. Not `&&`, or the `*)` of a shell case.
SHARED_NODE = re.compile(r'(?:^|[:\-?\[{,])[ \t]*[&*][^\s&*,\[\]{})]|<<[ \t]*:', re.M)
# YAML ends a line at these too (or Python and YAML disagree about them).
ODD_BREAK = re.compile('[\r\x0b\x0c\x85\u2028\u2029\ufeff]')


class Ambiguous(Exception):
    """The change cannot be judged, so it selects everything."""


def within(path, inputs):
    return any(path.startswith(name) if name.endswith('/') else path == name for name in inputs)


def split_workflow(text):
    """The text outside the jobs, and the text of each job.

    Only the plain form of ci.yml passes: `jobs:` once, and each job name alone on its
    line, indented by two spaces. Block scalars in a job are indented deeper, so a
    script line can never look like a job name.
    """
    if ODD_BREAK.search(text) or SHARED_NODE.search(text):
        raise Ambiguous('the workflow has an anchor, an alias or an unusual line break')
    common, jobs, job, in_jobs, seen_jobs = [], {}, None, False, False
    for line in text.split('\n'):
        indent = len(line) - len(line.lstrip(' '))
        # A comment between jobs belongs to no job. A deeper one can be script text.
        if line[indent:indent + 1] == '#' and indent <= (2 if in_jobs else 0):
            continue
        if line.strip() and indent == 0:
            in_jobs = line.rstrip() == 'jobs:'
            if in_jobs and seen_jobs:
                raise Ambiguous('the workflow has two jobs keys')
            seen_jobs = seen_jobs or in_jobs
            job = None
        elif in_jobs and line.strip() and indent <= 2:
            match = JOB.fullmatch(line)
            if not match or match[1] in jobs:
                raise Ambiguous(f'unexpected line between jobs: {line!r}')
            job = jobs[match[1]] = []
        elif in_jobs and line.strip() and job is None:
            raise Ambiguous(f'unexpected line before the first job: {line!r}')
        (common if job is None else job).append(line)
    if not jobs:
        raise Ambiguous('the workflow has no jobs')
    # Blank lines at the end of a job only separate it from the next one.
    return '\n'.join(common).rstrip(), {name: '\n'.join(lines).rstrip() for name, lines in jobs.items()}


def needed_jobs(section):
    """The job names in `needs:` of a job, in the one-line forms only."""
    names = set()
    for value in re.findall(r'^    needs:(.*)$', section, re.M):
        value = value.strip()
        if not value or value.startswith('[') and not value.endswith(']'):
            raise Ambiguous('needs of an Apple job is not on one line')
        names.update(re.findall(r'[A-Za-z0-9_-]+', value))
    return names


def workflow_changes(old, new):
    """The outputs that a change of ci.yml from `old` to `new` selects."""
    old_common, old_jobs = split_workflow(old)
    new_common, new_jobs = split_workflow(new)
    if old_common != new_common:
        return ALL
    selected = set()
    for name in old_jobs.keys() | new_jobs.keys():
        if old_jobs.get(name) == new_jobs.get(name):
            continue
        if name in APPLE_JOBS:
            selected |= APPLE_JOBS[name]
        elif name not in OTHER_JOBS:
            return ALL  # reuse-pr, or a job that this script does not know
        for apple_job, outputs in APPLE_JOBS.items():
            if name in needed_jobs(new_jobs.get(apple_job, '')):
                selected |= outputs
    return selected


def path_changes(path):
    """The outputs that a change of one file selects; ci.yml is judged separately."""
    if within(path, EVERYTHING):
        return ALL
    selected = set()
    manifest = path.startswith('crates/') and path.endswith('/Cargo.toml')
    if manifest or (within(path, SHARED_BUILD) and path not in SHARED_UNUSED):
        selected |= {MAC, IOS}
    if within(path, MAC_EMBEDDED) or (
            within(path, MAC_INPUTS) and not within(path, MAC_UNUSED) and not path.endswith(('.md', '.mdx'))):
        selected.add(MAC)
    if within(path, IOS_INPUTS) and not within(path, IOS_UNUSED) and (
            path.startswith('licenses/') or not path.endswith('.md')):
        selected.add(IOS)
        if SCENE_DATA.fullmatch(path) or (within(path, SCENE_INPUTS) and not within(path, SCENE_UNUSED)):
            selected.add(SCENES)
    return selected


def git(*args):
    return subprocess.run(('git', *args), check=True, stdout=subprocess.PIPE).stdout


def select(base, head):
    base, head = (git('rev-parse', '--verify', '--end-of-options', f'{name}^{{commit}}').decode().strip()
                  for name in (base, head))
    # Without renames, a moved file counts at its old and its new path. -z: no quoting.
    output = git('diff', '--name-only', '--no-renames', '--no-relative', '--no-ext-diff', '-z', base, head, '--')
    paths = [name.decode('utf-8', 'surrogateescape') for name in output.split(b'\0') if name]
    selected = set()
    for path in paths:
        selected |= path_changes(path)
    if WORKFLOW in paths and selected != ALL:
        # Fails, and so selects everything, when either commit has no ci.yml.
        old, new = (git('cat-file', 'blob', f'{commit}:{WORKFLOW}').decode('utf-8') for commit in (base, head))
        selected |= workflow_changes(old, new)
    return selected


def main(args):
    try:
        base, head = args
        selected = select(base, head)
    except Exception as error:  # Never skip a check because this script failed.
        print(f'ci_apple_changes: {error!r}; selecting every Apple check', file=sys.stderr)
        selected = ALL
    print('\n'.join(f'{name}={"true" if name in selected else "false"}' for name in (MAC, IOS, SCENES)))


if __name__ == '__main__':
    main(sys.argv[1:])
