#!/usr/bin/env python3
"""The exact build cache of the Apple apps in CI. See action.yml.

    cache.py keys APP       print the key and the staging path of both parts
    cache.py activate APP   move the restored parts into the checkout
    cache.py stage APP      copy the finished builds to the staging paths

Each app has two parts: `rust` (the Cargo target directory) and `swift` (.build of the Swift
test packages). The key of a part has the content of its inputs, the toolchain, the SDKs, the
architecture, the build settings and the path of the checkout.

Cargo and the Swift driver compare modification times, and a fresh checkout changes them all.
So a part also records the content and the time of each input at the save. `activate` gives an
input its recorded time only when its content is the same. A file that a build reads but that
is missing from the inputs keeps its new time: Cargo then builds again, so a gap in the list
costs time and cannot give an old result. The commit is not in the key: Cargo tracks
APASSY_MAC_COMMIT and builds the crate that embeds it again.

Linked Swift test programs are never reused: `activate` removes them, so SwiftPM links them
again with the Rust library of this run.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

VERSION = 1
PARTS = ('rust', 'swift')
MAX_BYTES = 5 * 1024 ** 3  # uncompressed; a larger part is not saved
MAC_OUTPUT = 'crates/apassy-mac-core/build/Debug/'

# A name that ends with "/" is a directory. The longest name that holds a path decides.
RUST_INPUTS = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain', 'rust-toolchain.toml', '.cargo/config.toml',
               'src/', 'crates/', 'packs/', 'sandbox/', 'crates/apassy-relay/deploy/worker/public/',
               'packaging/linux/apassy-node.service', 'packaging/linux/apassy-team')
RUST_UNUSED = ('crates/apassy-app/tests/', 'crates/apassy-mac-core/tests/', 'crates/apassy-relay/tests/',
               'crates/apassy-spawn/tests/', 'crates/apassy-relay/deploy/', 'crates/apassy-relay/docs/')
APPS = {
    'mac': {
        'sdks': ('macosx',),
        'rust': {
            # The last three make the Xcode project: a change of its wiring must run the relink check.
            'inputs': RUST_INPUTS + ('native/ApassyHelper/', 'scripts/build-mac-core.sh', 'mac/project.yml',
                                     'scripts/mac-project.sh', '.github/actions/setup-xcodegen/'),
            'unused': RUST_UNUSED,
            'required': ('target',),
            # The script copies its other outputs from target in every run.
            'optional': (MAC_OUTPUT + 'apassy-helper', MAC_OUTPUT + 'apassy-helper.stamp'),
        },
        'swift': {
            'inputs': ('mac/ApassyMacKit/',),
            'unused': (),
            'required': ('mac/ApassyMacKit/.build',),
            'optional': (),
        },
    },
    'ios': {
        'sdks': ('iphonesimulator', 'macosx'),
        'rust': {
            # tests/common: the example questions_macs compiles it.
            'inputs': RUST_INPUTS + ('ios/ApassyCore/', 'ios/ApassyCore/tests/common/', 'tests/common/',
                                     'tests/fixtures/connect-billing-v1/', 'scripts/build-ios-core.sh',
                                     'scripts/ci-ios-app.sh'),
            'unused': RUST_UNUSED + ('crates/apassy-app/', 'crates/apassy-mac-core/', 'ios/ApassyCore/tests/',
                                     'ios/ApassyCore/include/'),
            'required': ('target',),
            'optional': (),
        },
        'swift': {
            'inputs': ('ios/ApassyCompanionKit/', 'ios/ApassyVaultKit/', 'ios/ApassyCompanion/ModelTests/',
                       'ios/ApassyCore/include/', 'scripts/ci-ios-app.sh'),
            'unused': (),
            'required': ('ios/ApassyCompanion/ModelTests/.build', 'ios/ApassyVaultKit/.build'),
            'optional': (),
        },
    },
}
# Settings that change compiled code. Only their hash is in the key.
SETTINGS = re.compile(
    r'(CARGO_(ENCODED_RUSTFLAGS|INCREMENTAL|BUILD_.*|PROFILE_.*|TARGET_.*)|RUSTFLAGS|RUSTC.*|'
    r'(CC|CXX|AR|CFLAGS|CXXFLAGS|CPPFLAGS|LDFLAGS)(_.*)?|SDKROOT|OPENSSL_.*|.*_DEPLOYMENT_TARGET|'
    r'APASSY_BUILD_(COMMIT|DATE)|APASSY_RELEASE_COMMIT|APASSY_CORE_PROFILE)')


def output(root, *command):
    return subprocess.run(command, cwd=root, check=True, stdout=subprocess.PIPE, text=True).stdout


def toolchain(root, app):
    """Everything outside the checkout that shapes the compiled files."""
    found = {
        'rustc': output(root, 'rustc', '-vV'),
        'swift': output(root, 'xcrun', 'swiftc', '--version'),
        'xcode': output(root, 'xcodebuild', '-version'),
        'macos': output(root, 'sw_vers'),
        'arch': platform.machine(),
        'developer-dir': os.environ.get('DEVELOPER_DIR', ''),
    }
    for sdk in APPS[app]['sdks']:
        for question in ('--show-sdk-path', '--show-sdk-build-version'):
            found[f'{sdk} {question}'] = output(root, 'xcrun', '--sdk', sdk, question)
    return found


def holds(rule, path):
    return path.startswith(rule) if rule.endswith('/') else path == rule


def select(tracked, spec):
    """The tracked paths that the rules of a part select."""
    chosen = []
    for path in tracked:
        used = max((len(rule) for rule in spec['inputs'] if holds(rule, path)), default=0)
        unused = max((len(rule) for rule in spec['unused'] if holds(rule, path)), default=0)
        if used > unused:
            chosen.append(path)
    return chosen


def read_inputs(root, app, part):
    """{path: [content id, modification time in ns, or None for a symbolic link]}"""
    tracked = [name for name in output(root, 'git', 'ls-files', '-z').split('\0') if name]
    known = set(tracked)
    pending = select(tracked, APPS[app][part])
    if not pending:
        raise ValueError(f'no {part} inputs of {app}')
    base = os.path.realpath(root)
    found = {}
    while pending:
        path = pending.pop()
        if path in found:
            continue
        full = Path(root, path)
        if full.is_symlink():
            found[path] = ['link ' + os.readlink(full), None]
            # The packages compile sources of the apps through links.
            target = os.path.relpath(os.path.realpath(full), base)
            if target in known:
                pending.append(target)
            else:
                inside = [name for name in tracked if name.startswith(target + '/')]
                if not inside:
                    raise ValueError(f'{path} links to a file that is not tracked')
                pending.extend(inside)
            continue
        status = full.stat()
        kind = 'program' if status.st_mode & 0o100 else 'file'
        found[path] = [f'{kind} {hashlib.sha256(full.read_bytes()).hexdigest()}', status.st_mtime_ns]
    return found


def contents(inputs):
    return {path: content for path, (content, _) in inputs.items()}


def key(root, app, part, inputs, tools):
    here = Path(__file__).resolve().parent
    facts = {
        'version': VERSION,
        'action': [hashlib.sha256((here / name).read_bytes()).hexdigest() for name in ('action.yml', 'cache.py')],
        'app': app,
        'part': part,
        'profile': 'debug',
        'checkout': os.path.realpath(root),
        'tools': tools,
        'settings': {name: value for name, value in os.environ.items() if SETTINGS.fullmatch(name)},
        'inputs': contents(inputs),
    }
    digest = hashlib.sha256(json.dumps(facts, sort_keys=True).encode()).hexdigest()
    return f'apassy-apple-{app}-{part}-v{VERSION}-{digest}'


def staging(part):
    return Path(os.environ['RUNNER_TEMP'], 'apassy-apple-cache', part)


def remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.is_symlink() or path.exists():
        path.unlink()


def clone(source, destination):
    """Copy with links and times. On APFS, `cp -c` shares the blocks, so it needs no space."""
    if sys.platform == 'darwin':
        subprocess.run(['cp', '-cRpP', str(source), str(destination)], check=True)
    elif source.is_dir():
        shutil.copytree(source, destination, symlinks=True)
    else:
        shutil.copy2(source, destination)


def size(path):
    total = 0
    for folder, _, files in os.walk(path):
        total += sum(os.lstat(os.path.join(folder, name)).st_size for name in files)
    return total


def unlink_test_programs(build):
    """Remove the linked programs of the test bundles, and keep the compiled modules."""
    removed = 0
    for folder, _, files in os.walk(build):
        if folder.endswith('.xctest/Contents/MacOS'):
            for name in files:
                os.unlink(os.path.join(folder, name))
                removed += 1
    return removed


def stage(root, app, part):
    """Fill the staging directory of a part. Return False when there is a reason not to save."""
    spec, place = APPS[app][part], staging(part)
    remove(place)
    for name in spec['required']:
        path = Path(root, name)
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f'{name} is not a directory')
    total = sum(size(Path(root, name)) for name in spec['required'])
    if total > MAX_BYTES:
        print(f'::warning::The {part} build of {app} has {total} bytes, too many for the cache.')
        return False
    place.mkdir(parents=True)
    inputs = read_inputs(root, app, part)
    for index, name in enumerate(spec['required'] + spec['optional']):
        if Path(root, name).exists():
            clone(Path(root, name), place / str(index))
    (place / 'inputs.json').write_text(json.dumps(inputs, sort_keys=True), encoding='utf-8')
    print(f'{app} {part}: {total} bytes to save')
    return True


def activate(root, app, part):
    """Move a restored part into the checkout. Raise before any change when it does not fit."""
    spec, place = APPS[app][part], staging(part)
    saved = json.loads((place / 'inputs.json').read_text(encoding='utf-8'))
    current = read_inputs(root, app, part)
    if contents(saved) != contents(current):
        raise ValueError('the inputs are not the same')
    for index in range(len(spec['required'])):
        path = place / str(index)
        if path.is_symlink() or not path.is_dir():
            raise ValueError(f'{spec["required"][index]} is missing')
    names = spec['required'] + spec['optional']
    try:
        for index, name in enumerate(names):
            destination = Path(root, name)
            remove(destination)
            if (place / str(index)).exists():
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(place / str(index)), str(destination))
        if part == 'swift':
            for name in spec['required']:
                print(f'{name}: {unlink_test_programs(Path(root, name))} test programs to link again')
        # Last: with new times, every tool builds again.
        for path, (_, modified) in saved.items():
            if modified is not None:
                os.utime(Path(root, path), ns=(modified, modified))
    except Exception:
        for name in names:
            remove(Path(root, name))
        raise


def emit(**values):
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        for name, value in values.items():
            line = f'{name.replace("_", "-")}={value}'
            print(line)
            stream.write(line + '\n')


def main(arguments):
    if len(arguments) != 2 or arguments[0] not in ('keys', 'activate', 'stage') or arguments[1] not in APPS:
        print('usage: cache.py keys|activate|stage mac|ios', file=sys.stderr)
        return 2
    command, app = arguments
    root = Path(os.environ['GITHUB_WORKSPACE'])
    # The parts name `target`, so a build in another directory would save nothing useful.
    if os.path.realpath(os.environ.get('CARGO_TARGET_DIR') or root / 'target') != os.path.realpath(root / 'target'):
        print('::error::The Apple build cache needs the default Cargo target directory.')
        return 1
    if command == 'keys':
        tools = toolchain(root, app)
        for part in PARTS:
            remove(staging(part))
            emit(**{f'{part}_key': key(root, app, part, read_inputs(root, app, part), tools),
                    f'{part}_path': staging(part)})
        return 0
    for part in PARTS:
        hit = os.environ.get(f'{part.upper()}_HIT') == 'true'
        done = False
        # A cache problem costs time, not the job: the build steps run in any case.
        try:
            if command == 'activate' and hit:
                activate(root, app, part)
                done = True
            elif command == 'stage' and not hit:
                done = stage(root, app, part)
        except (OSError, ValueError, TypeError, AttributeError, shutil.Error, subprocess.CalledProcessError) as error:
            print(f'::warning::No {part} build cache for {app}: {error}')
        if command == 'activate':
            remove(staging(part))
            emit(**{'core_hit' if part == 'rust' else 'swift_hit': str(done).lower()})
        else:
            emit(**{f'save_{part}': str(done).lower()})
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
