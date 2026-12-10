#!/usr/bin/env python3
"""Copy or check the fixed macOS release artifact. Never execute its files."""

import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys

try:
    import tomllib
except ModuleNotFoundError:
    raise SystemExit("ci-release-artifact: Python 3.11 or later is required")


ROOT = Path(__file__).resolve().parent.parent
BINARIES = ("apassy", "apassy-mcp", "apassy-hook", "apassy-sandbox", "apassy-browser-host")
SWIFT_BUNDLE = "ApassyMacKit_ApassyMacKit.bundle"
SWIFT_RESOURCES = (
    f"{SWIFT_BUNDLE}/Contents/Info.plist",
    f"{SWIFT_BUNDLE}/Contents/Resources/Assets.car",
    f"{SWIFT_BUNDLE}/Contents/Resources/LICENSE-lucide",
)
# The build target of an egui binary, when it has another name: the main executable
# `apassy` of the bundle is the app crate's `apassy-app` (the window with the Mac's own
# node, ADR 0037). The root `apassy` target in target/release is not shipped.
BUILD_NAMES = {"apassy": "apassy-app"}
MANIFEST = "manifest.json"
PLATFORM = {"os": "macos", "architecture": "arm64"}
MANIFEST_FIELDS = {"schema", "commit", "date", "run_id", "run_attempt", "version", "platform", "files"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_text(value, pattern, name):
    require(isinstance(value, str) and re.fullmatch(pattern, value) is not None,
            f"invalid {name}")
    return value


def identity(commit, run_id, run_attempt, date=None):
    result = {
        "commit": valid_text(commit, r"[0-9a-f]{40}", "commit"),
        "run_id": valid_text(run_id, r"[1-9][0-9]*", "run ID"),
        "run_attempt": valid_text(run_attempt, r"[1-9][0-9]*", "run attempt"),
    }
    if date is not None:
        valid_text(date, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", "date")
        datetime.datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ")
        result["date"] = date
    return result


def package_version():
    with (ROOT / "Cargo.toml").open("rb") as stream:
        version = tomllib.load(stream)["package"]["version"]
    return valid_text(version, r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", "package version")


def check_host():
    require(platform.system() == "Darwin" and platform.machine() == "arm64",
            "the release artifact requires a macOS arm64 host")


def check_directory(directory):
    # Do not resolve first: that would hide a symlink at the supplied path.
    raw = os.fspath(directory)
    require(not any(ord(character) < 32 or ord(character) == 127 for character in raw),
            "directory contains a control character")
    path = Path(os.path.abspath(raw))
    require(not path.is_symlink() and path.is_dir(), "directory is missing or is a symlink")
    return path


def read_regular(path, max_size=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                f"not a single regular file: {path.name}")
        if max_size is not None:
            require(info.st_size <= max_size, f"file is too large: {path.name}")
        data = stream.read() if max_size is None else stream.read(max_size + 1)
        require(max_size is None or len(data) <= max_size, f"file is too large: {path.name}")
        return data


def binary_metadata(name, data):
    # Mach-O 64-bit, little endian, CPU_TYPE_ARM64, MH_EXECUTE.
    require(len(data) >= 32 and data[:8] == bytes.fromhex("cffaedfe0c000001")
            and data[12:16] == bytes.fromhex("02000000"),
            f"not a macOS arm64 executable: {name}")
    return file_metadata(data)


def file_metadata(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def resource_names(ui):
    require(ui in ("egui", "swiftui"), "APASSY_MAC_UI must be egui or swiftui")
    return SWIFT_RESOURCES if ui == "swiftui" else ()


def check_entries(directory, names):
    """Check the exact set of entries and reject symlinks in resource paths."""
    entries = {}
    for name in names:
        parent, _, child = name.partition("/")
        entries.setdefault(parent, [])
        if child:
            entries[parent].append(child)
    require({entry.name for entry in directory.iterdir()} == set(entries),
            f"unexpected artifact entries in {directory.name}")
    for name, children in entries.items():
        if children:
            check_entries(check_directory(directory / name), children)


def check_embedded_identity(data, expected):
    for key in ("commit", "date"):
        require(expected[key].encode("ascii") in data,
                f"apassy does not contain the build {key}")


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate manifest key: {key}")
        result[key] = value
    return result


def verify(directory, commit, run_id, run_attempt, date=None, github_env=None, ui="egui"):
    check_host()
    resources = resource_names(ui)
    # run_attempt is the API-resolved producing attempt, which may precede the
    # latest successful CI attempt after a partial rerun. Match it exactly.
    expected = identity(commit, run_id, run_attempt, date)
    directory = check_directory(directory)
    manifest_data = read_regular(directory / MANIFEST, max_size=16384)
    manifest = json.loads(manifest_data, object_pairs_hook=no_duplicate_keys)
    require(isinstance(manifest, dict), "invalid manifest fields")
    schema = manifest.get("schema")
    require(type(schema) is int and schema in (1, 2), "invalid manifest schema")
    required_fields = MANIFEST_FIELDS if schema == 1 else MANIFEST_FIELDS | {"ui"}
    require(set(manifest) == required_fields, "invalid manifest fields")
    require(manifest.get("ui", "egui") == ui, "artifact ui does not match APASSY_MAC_UI")
    names = (*BINARIES, *resources)
    check_entries(directory, (*names, MANIFEST))
    identity(manifest["commit"], manifest["run_id"], manifest["run_attempt"], manifest["date"])
    for key, value in expected.items():
        require(manifest[key] == value, f"artifact {key} does not match the selected CI build")
    require(manifest["version"] == package_version(), "artifact version does not match Cargo.toml")
    require(manifest["platform"] == PLATFORM, "artifact platform does not match macOS arm64")
    require(isinstance(manifest["files"], dict) and set(manifest["files"]) == set(names),
            "manifest must name exactly the files for the selected Mac UI")
    for name in names:
        metadata = manifest["files"][name]
        require(isinstance(metadata, dict) and set(metadata) == {"sha256", "size"},
                f"invalid metadata: {name}")
        valid_text(metadata["sha256"], r"[0-9a-f]{64}", f"SHA-256 for {name}")
        require(type(metadata["size"]) is int and metadata["size"] > 0,
                f"invalid size: {name}")
        data = read_regular(directory / name)
        actual = binary_metadata(name, data) if name in BINARIES else file_metadata(data)
        require(metadata == actual, f"artifact hash or size mismatch: {name}")
        if name == "apassy":
            check_embedded_identity(data, manifest)
    # Validate every output value before permissions or the environment change.
    env_text = "".join(f"{key}={value}\n" for key, value in {
        "APASSY_PREBUILT_DIR": str(directory),
        "APASSY_BUILD_COMMIT": manifest["commit"],
        "APASSY_BUILD_DATE": manifest["date"],
        "APASSY_PREBUILT_RUN_ID": manifest["run_id"],
        "APASSY_PREBUILT_RUN_ATTEMPT": manifest["run_attempt"],
    }.items())
    with contextlib.ExitStack() as stack:
        env_stream = None
        if github_env is not None:
            require(not Path(github_env).is_symlink(), "GITHUB_ENV must not be a symlink")
            descriptor = os.open(github_env, os.O_WRONLY | os.O_APPEND | os.O_CREAT
                                 | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
            env_stream = stack.enter_context(os.fdopen(descriptor, "a", encoding="utf-8"))
            info = os.fstat(env_stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    "GITHUB_ENV must be a single regular file")
        binaries = []
        for name in BINARIES:
            stream = stack.enter_context(os.fdopen(os.open(directory / name, os.O_RDONLY
                                                          | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"))
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    f"not a single regular file: {name}")
            require(binary_metadata(name, stream.read()) == manifest["files"][name],
                    f"artifact changed during verification: {name}")
            binaries.append(stream)
        # Artifact downloads remove execute permission. No file executes here.
        for stream in binaries:
            os.fchmod(stream.fileno(), 0o755)
        if env_stream is not None:
            env_stream.write(env_text)
    return manifest


def create(directory, commit, date, run_id, run_attempt, ui="egui"):
    check_host()
    resources = resource_names(ui)
    manifest = {"schema": 2, "ui": ui, **identity(commit, run_id, run_attempt, date),
                "version": package_version(), "platform": PLATFORM, "files": {}}
    if ui == "swiftui":
        app = check_directory(ROOT / "target" / "Apassy.app")
        app_contents = check_directory(app / "Contents")
        source = check_directory(app_contents / "MacOS")
        resource_dir = check_directory(app_contents / "Resources")
        check_entries(check_directory(resource_dir / SWIFT_BUNDLE),
                      [name.removeprefix(f"{SWIFT_BUNDLE}/") for name in resources])
        contents = {name: read_regular(source / name) for name in BINARIES}
        contents.update({name: read_regular(resource_dir / name) for name in resources})
    else:
        source = check_directory(ROOT / "target" / "release")
        contents = {name: read_regular(source / BUILD_NAMES.get(name, name)) for name in BINARIES}
    for name, data in contents.items():
        require(data, f"empty artifact file: {name}")
        manifest["files"][name] = binary_metadata(name, data) if name in BINARIES else file_metadata(data)
    check_embedded_identity(contents["apassy"], manifest)
    path = Path(directory)
    require(not any(ord(character) < 32 or ord(character) == 127 for character in str(path)),
            "directory contains a control character")
    path.mkdir(parents=True, exist_ok=True)
    path = check_directory(path)
    require(not any(path.iterdir()), "output directory must be empty")
    for name, data in contents.items():
        destination = path / name
        destination.parent.mkdir(exist_ok=True, parents=True)
        with destination.open("xb") as stream:
            stream.write(data)
        destination.chmod(0o755 if name in BINARIES else 0o644)
    with (path / MANIFEST).open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("create", "verify"):
        subparser = commands.add_parser(command)
        subparser.add_argument("--directory", required=True)
        subparser.add_argument("--commit", required=True)
        subparser.add_argument("--run-id", required=True)
        subparser.add_argument("--run-attempt", required=True)
        subparser.add_argument("--date", required=command == "create")
        if command == "verify":
            subparser.add_argument("--github-env")
    args = vars(parser.parse_args())
    command = args.pop("command")
    try:
        manifest = globals()[command](**args, ui=os.environ.get("APASSY_MAC_UI", "egui"))
    except (OSError, ValueError, KeyError, TypeError, tomllib.TOMLDecodeError) as error:
        print(f"ci-release-artifact: {error}", file=sys.stderr)
        return 1
    print(f"ci-release-artifact: {command} passed for {manifest['commit']} (run {manifest['run_id']}/{manifest['run_attempt']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
