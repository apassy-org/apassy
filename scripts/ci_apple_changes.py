#!/usr/bin/env python3
"""Select the jobs of ci.yml that a change needs.

    python3 scripts/ci_apple_changes.py BASE HEAD >>"$GITHUB_OUTPUT"

Prints one line for each output, always in this order, each `true` or `false`:

    mac=        the job mac-app: the Swift Mac app and the Rust code that it links
    ios=        ios-build: core, model and bridge tests, and the app build
    rust=       the tests of the root package on Linux, and its part of the job macos
    macos=      the native part of the job macos: the Mac app C interface, the Watch core
    linux=      linux: Clippy, doc tests, rule packs
    relay=      relay: tests of the relay, the iPhone core and the app crate, and e2e.sh
    worker=     relay-worker: the edge Worker and the push gateway
    node=       linux-node: the build and the packages of the Linux node
    vault=      linux-vault, linux-vault-package and linux-vault-verify
    isolation=  linux-isolation
    extension=  extension: the Node tests of the browser extension
    full=       every group from rust to extension is true. Only then can a ready pull
                request record evidence, and main reuses it for the Linux jobs only

The jobs portable and audit always run, so no output names them. The iPhone UI tests and
pictures are for manual runs only, so no change selects them. Main and manual runs do every
macOS job whatever this script prints: the outputs limit pull requests only.

mac and ios list their inputs. The groups work the other way: GROUP_RULES lists the paths
that need fewer groups, and any other path selects every group. Every doubt selects
everything: an unknown commit, a git error, or a workflow that this script cannot split
into jobs. The exit status is then still 0, with the reason on stderr. Draft, push and
manual rules belong to the workflow, not here.
"""
import re
import subprocess
import sys

MAC, IOS = 'mac', 'ios'
ALL = frozenset({MAC, IOS})
WORKFLOW = '.github/workflows/ci.yml'

RUST, MACOS, LINUX, RELAY, WORKER = 'rust', 'macos', 'linux', 'relay', 'worker'
NODE, VAULT, ISOLATION, EXTENSION = 'node', 'vault', 'isolation', 'extension'
FULL = 'full'
GROUP_ORDER = (RUST, MACOS, LINUX, RELAY, WORKER, NODE, VAULT, ISOLATION, EXTENSION)
GROUPS = frozenset(GROUP_ORDER)

# In each path list, a name that ends with "/" is a directory; any other name is one file.

# This script, and the actions that make both Xcode projects and restore both app builds.
EVERYTHING = ('scripts/ci_apple_changes.py', '.github/actions/setup-xcodegen/',
              '.github/actions/apple-build-cache/')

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
# Rust modules behind cfg(target_os = "linux") and deployment code outside the Mac build.
# A change of the gate itself is in the parent module, which is not listed.
# src/native/session_lock.rs is shared code.
MAC_UNUSED = (
    'src/browser/caller_linux.rs', 'src/clipboard/linux.rs', 'src/clipboard/wayland.rs',
    'src/clipboard/x11.rs', 'src/isolation/linux/', 'src/native/linux.rs', 'src/native/linux/',
    'packaging/linux/', 'crates/apassy-relay/docs/',
    'crates/apassy-relay/deploy/worker/', 'crates/apassy-relay/deploy/push-gateway/',
)
# The relay crate linked by the Mac app embeds the service, shim and public share page.
MAC_EMBEDDED = ('packaging/linux/apassy-node.service', 'packaging/linux/apassy-team',
                'crates/apassy-relay/deploy/worker/public/')

# Not src/: the Linux jobs lint and test apassy-core with the shared Rust code.
IOS_INPUTS = (
    'ios/', 'scripts/build-ios-core.sh', 'scripts/ci-ios-app.sh',
    # Bundled in the app, its Markdown files too.
    'licenses/',
    # Read by ModelTests.
    'tests/fixtures/credential-request-v1/', 'tests/fixtures/vault-transfer/',
)
# On a pull request, ios-build does not build the watch app or the UI tests, or run the
# Xcode Cloud hook.
IOS_UNUSED = ('ios/ApassyCompanion/Watch/', 'ios/ApassyCompanion/UITests/', 'ios/ApassyCompanion/ci_scripts/')

# These files can change any Rust build, wherever they are.
BUILD_FILES = frozenset({'Cargo.toml', 'Cargo.lock', 'build.rs', 'rust-toolchain', 'rust-toolchain.toml'})
# One test program (tests/it.rs) holds these files; tests/common/ and tests/fixtures/ are shared
# with other crates, so they are not in a rule.
ROOT_TEST = re.compile(r'tests/[^/]+\.rs')
ROOT_TEST_GROUPS = frozenset({RUST, MACOS, LINUX, VAULT, ISOLATION})

# The first rule that holds a path decides. A path in no rule selects every group, so a new
# directory runs everything until somebody adds it here. Before you add or narrow a rule,
# search for readers of the path: include_str!, #[path], CARGO_MANIFEST_DIR, the scripts of
# each job, and the Node tests. Tests read some documents and Swift sources too.
GROUP_RULES = (
    # no_shipped_build_enables_the_reduced_kdf (src/vault/test_kdf.rs) reads every workflow and
    # every scripts/*.sh.
    ((WORKFLOW,), GROUPS),
    (('.github/workflows/',), {RUST}),
    (('scripts/build-ios-core.sh', 'scripts/ci-ios-app.sh', 'scripts/ios-testflight.sh'), {RUST}),
    # The jobs portable and audit run these.
    (('scripts/tests/', 'scripts/check_zbus.py', 'scripts/check-site-plans.py',
      'scripts/check-release-versions.py', '.cargo/audit.toml'), ()),

    # Documents that Rust tests read, then all others.
    (('docs/contracts/mac-core-v1/fixtures/',), {RUST, MACOS}),
    (('docs/contracts/', 'docs/product/plans.md', 'docs/operations/cli.md'), {RUST}),
    (('docs/', 'design/', 'site/', 'deploy/plugins/', 'README.md', 'AGENTS.md', 'CHANGELOG.md',
      'CONTRIBUTING.md', 'SECURITY.md'), ()),

    # Swift: mac-app and ios-build check it. Tests of the root package read three files.
    (('mac/Apassy/main.swift', 'ios/ApassyCompanion/Sources/Vault/VaultText.swift',
      'ios/ApassyCompanionKit/Tests/ApassyCompanionKitTests/Vectors.swift'), {RUST}),
    (('mac/', 'ios/ApassyCompanion/', 'ios/ApassyCompanionKit/', 'ios/ApassyVaultKit/', 'ios/README.md'), ()),
    (('ios/ApassyCore/',), {MACOS, LINUX, RELAY}),
    # Linux tests of src/browser/ embed the browser guard; tests on macOS compile the rest.
    (('native/ApassyBrowserGuard/',), GROUPS),
    (('native/',), {RUST, MACOS}),

    # Desktop tests embed extension files, and the vault package ships the directory.
    (('extension/',), {RUST, VAULT, EXTENSION}),
    # linux-vault installs these packages and runs core-checks.mjs.
    (('extension-tests/fixtures/passkey-rp/', 'extension-tests/package.json',
      'extension-tests/package-lock.json'), {VAULT, EXTENSION}),
    (('extension-tests/',), {EXTENSION}),

    # The relay embeds the share page, and the package checks run install.sh.
    (('crates/apassy-relay/deploy/worker/public/',), GROUPS),
    # tests/contracts.rs embeds apns.ts.
    (('crates/apassy-relay/deploy/worker/src/apns.ts',), {RUST, WORKER}),
    (('crates/apassy-relay/deploy/worker/', 'crates/apassy-relay/deploy/push-gateway/'), {WORKER}),
    # A relay test embeds OPERATIONS.md.
    (('crates/apassy-relay/docs/OPERATIONS.md',), {RELAY}),
    (('crates/apassy-relay/docs/', 'crates/apassy-relay/README.md', 'crates/apassy-relay/CHANGELOG.md',
      'crates/apassy-relay/AGENTS.md'), ()),
    # The root package compiles the first two, and one of its tests reads each program.
    (('crates/apassy-relay/src/server/tunnel/', 'crates/apassy-relay/src/server/smtp_transport.rs',
      'crates/apassy-relay/src/bin/'), GROUPS),
    (('crates/apassy-relay/src/',), {MACOS, LINUX, RELAY, NODE, VAULT}),
    (('crates/apassy-relay/tests/', 'crates/apassy-relay/examples/', 'crates/apassy-relay/scripts/e2e.sh'),
     {LINUX, RELAY}),

    (('crates/apassy-app/',), {RUST, MACOS, LINUX, RELAY, NODE, VAULT}),
    (('crates/apassy-mac-core/',), {MACOS}),
    # Every Rust job compiles the root library.
    (('src/',), GROUPS - {WORKER, EXTENSION}),

    # apassy-node.service and apassy-team are embedded in the relay, so they are in no rule.
    (('packaging/linux/build.sh', 'packaging/linux/verify.sh', 'packaging/linux/README.md',
      'packaging/linux/deb/'), {NODE}),
    (('packaging/linux/build-vault.sh', 'packaging/linux/build-vault-release.sh',
      'packaging/linux/install-vault.sh', 'packaging/linux/verify-vault.sh', 'packaging/linux/VAULT.md',
      'packaging/linux/apassy.desktop', 'packaging/linux/com.wydrox.apassy.json',
      'packaging/linux/com.wydrox.apassy.policy'), {VAULT}),
    (('packaging/linux/tarball.sh', 'packaging/linux/NOTICE'), {NODE, VAULT}),
    # Run by hand on a devbox.
    (('packaging/linux/acceptance/',), ()),
)

# The jobs of ci.yml by their effect on mac and ios; a change of ci.yml selects every group.
# A job in neither list selects both, and so does any change outside the jobs (triggers,
# permissions, env, concurrency).
APPLE_JOBS = {
    'mac-app': {MAC},
    'ios-build': {IOS},
}
OTHER_JOBS = frozenset({
    'extension', 'extension-browser', 'macos', 'portable', 'linux', 'relay', 'relay-worker',
    'linux-node', 'linux-vault', 'linux-vault-package', 'linux-vault-verify', 'audit', 'tests', 'linux-isolation',
    'release-binaries',
    # Each builds the tests that other jobs run.
    'test-build-linux', 'relay-build',
    # Main and manual runs only.
    'test-build-macos', 'tests-macos',
    # Manual runs only: no pull request runs them.
    'ios-ui', 'ios-app',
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
    """The Apple outputs that a change of ci.yml from `old` to `new` selects."""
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
    """The Apple outputs that a change of one file selects; ci.yml is judged separately."""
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
    return selected


def path_groups(path):
    """The groups that a change of one file selects: every group for an unknown path."""
    if path.rsplit('/', 1)[-1] in BUILD_FILES:
        return GROUPS
    if ROOT_TEST.fullmatch(path):
        return ROOT_TEST_GROUPS
    for inputs, groups in GROUP_RULES:
        if within(path, inputs):
            return frozenset(groups)
    return GROUPS


def git(*args):
    return subprocess.run(('git', *args), check=True, stdout=subprocess.PIPE).stdout


def select(base, head):
    base, head = (git('rev-parse', '--verify', '--end-of-options', f'{name}^{{commit}}').decode().strip()
                  for name in (base, head))
    # Without renames, a moved file counts at its old and its new path. -z: no quoting.
    output = git('diff', '--name-only', '--no-renames', '--no-relative', '--no-ext-diff', '-z', base, head, '--')
    paths = [name.decode('utf-8', 'surrogateescape') for name in output.split(b'\0') if name]
    selected, groups = set(), set()
    for path in paths:
        selected |= path_changes(path)
        groups |= path_groups(path)
    if WORKFLOW in paths and selected != ALL:
        # Fails, and so selects everything, when either commit has no ci.yml.
        old, new = (git('cat-file', 'blob', f'{commit}:{WORKFLOW}').decode('utf-8') for commit in (base, head))
        selected |= workflow_changes(old, new)
    return selected | groups


def main(args):
    try:
        base, head = args
        selected = select(base, head)
    except Exception as error:  # Never skip a check because this script failed.
        print(f'ci_apple_changes: {error!r}; selecting every check', file=sys.stderr)
        selected = ALL | GROUPS
    if GROUPS <= selected:
        selected = selected | {FULL}
    print('\n'.join(f'{name}={"true" if name in selected else "false"}' for name in (MAC, IOS, *GROUP_ORDER, FULL)))


if __name__ == '__main__':
    main(sys.argv[1:])
