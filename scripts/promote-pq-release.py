#!/usr/bin/env python3
"""Verify an offline-signed, already-notarized release; publish only with --publish.

No signing keys are read. The exact DMG from Release is never rebuilt or re-signed.
Run from a clean checkout of the approved main commit on macOS, with exclusive
operator control of public release promotion. See RELEASE-MANIFEST.md.
"""
import argparse
import contextlib
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


trust = load_module("release_trust", "release-trust.py")
service_trust = load_module("service_trust", "service-trust.py")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path, limit=None):
    require(path.is_file() and not path.is_symlink(), f"Missing or nonregular artifact: {path.name}")
    require(limit is None or path.stat().st_size <= limit, f"Artifact too large: {path.name}")
    return path


def read_json(path):
    return json.loads(regular(path, 65536).read_bytes(), object_pairs_hook=trust.unique)


def check_service_trust(record, canonical_identities):
    require(record == service_trust.evidence(canonical_identities),
            "Staged service identities differ from the independently approved service pins")


def check_metadata(stage, signed, unsigned, trust_record, roots_bytes, args):
    """Credential-free checks; crypto verification follows in the shared Rust tool."""
    expected = {"schema", "repository", "commit", "version", "release_run_id", "release_run_attempt", "ci_run_id", "ci_artifact_attempt"}
    require(isinstance(stage, dict) and set(stage) == expected and stage["schema"] == 1, "Invalid staging identity")
    for key in ("repository", "commit", "version", "release_run_id"):
        require(stage[key] == getattr(args, key), f"Staged {key} differs from independently approved release")
    for key in ("release_run_id", "release_run_attempt", "ci_run_id", "ci_artifact_attempt"):
        require(isinstance(stage[key], str) and re.fullmatch(r"[1-9][0-9]*", stage[key]), f"Invalid {key}")
    require(trust_record == trust.validate_roots(roots_bytes), "Build trust differs from independently authenticated production roots")
    require(isinstance(signed, dict) and isinstance(unsigned, dict) and "release_proof" not in unsigned, "Invalid original unsigned metadata")
    require("release_proof" in signed, "Unsigned metadata cannot cross the public promotion boundary")
    payload = dict(signed)
    payload.pop("release_proof")
    require(payload == unsigned, "The signature is for different metadata, not this exact staged release")
    require(unsigned.get("version") == args.version and unsigned.get("commit") == args.commit, "Wrong artifact version/commit")
    require(unsigned.get("arch") == "arm64" and unsigned.get("notarized") is True, "Wrong platform or missing notarization declaration")


def run(command, capture=False, cwd=ROOT):
    return subprocess.run([str(x) for x in command], cwd=cwd, check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def outputs(path):
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)


def check_source(args, stage, work):
    require(run(["git", "rev-parse", "HEAD"], True).strip() == args.commit, "Checkout is not the approved commit")
    require(not run(["git", "status", "--porcelain", "--untracked-files=no"], True).strip(), "Tracked checkout must be clean")
    main = run(["git", "ls-remote", f"https://github.com/{args.repository}", "refs/heads/main"], True).split()
    require(main and main[0] == args.commit, "Approved commit is no longer main")
    # Tags are read from the selected repository, never a possibly different origin.
    run(["git", "fetch", "--tags", f"https://github.com/{args.repository}"])
    ready = work / "ready.outputs"
    run([sys.executable, "scripts/ci-release-ready.py", "--cargo", "Cargo.toml", "--changelog", "CHANGELOG.md", "--github-output", ready])
    require(outputs(ready).get("production") == "true" and outputs(ready).get("version") == args.version, "Source is not an eligible dated release")
    run([sys.executable, "scripts/check-release-versions.py", "--release"])
    ci = work / "ci.outputs"
    run([sys.executable, "scripts/ci-release-run.py", "--repository", args.repository, "--commit", args.commit,
         "--run-id", stage["ci_run_id"], "--github-output", ci])
    require(outputs(ci).get("artifact_attempt") == stage["ci_artifact_attempt"], "CI artifact-producing attempt differs from staged evidence")
    release = json.loads(run(["gh", "api", f"repos/{args.repository}/actions/runs/{args.release_run_id}"], True))
    require(release.get("path") == ".github/workflows/release.yml" and release.get("head_branch") == "main"
            and release.get("head_sha") == args.commit and release.get("conclusion") == "success"
            and str(release.get("run_attempt")) == stage["release_run_attempt"]
            and release.get("repository", {}).get("full_name") == args.repository,
            "Staging Release run is not the successful approved main workflow attempt")


def check_newer(args, work):
    out = work / "newer.outputs"
    out.unlink(missing_ok=True)
    run([sys.executable, "scripts/ci-release-newer.py", "--version", args.version, "--github-output", out])
    result = outputs(out)
    require(result.get("production") == "true", "Same-version or older publication is forbidden")
    return result["public_version"]


def apple_checks(args, work, image, canonical_identities):
    mount = work / "mount"
    mount.mkdir()
    run(["xcrun", "stapler", "validate", image])
    run(["spctl", "--assess", "--type", "open", "--context", "context:primary-signature", image])
    run(["hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", mount, image])
    try:
        app = mount / "Apassy.app"
        requirement = ('identifier "com.wydrox.apassy" and anchor apple generic and '
                       'certificate 1[field.1.2.840.113635.100.6.2.6] exists and '
                       'certificate leaf[field.1.2.840.113635.100.6.1.13] exists and '
                       f'certificate leaf[subject.OU] = "{args.expected_team}"')
        run(["codesign", "--verify", "--deep", "--strict", "-R", f"={requirement}", app])
        run(["spctl", "--assess", "--type", "exec", app])
        run(["xcrun", "stapler", "validate", app])
        for field, expected in (("CFBundleShortVersionString", args.version), ("ApassyBuildCommit", args.commit)):
            require(run(["plutil", "-extract", field, "raw", "-o", "-", app / "Contents/Info.plist"], True).strip() == expected, f"Wrong embedded {field}")
        embedded_roots = work / "embedded-trust.json"
        run([sys.executable, "scripts/release-trust.py", "--roots", args.roots, "--binary", app / "Contents/MacOS/apassy", "--output", embedded_roots])
        require(read_json(embedded_roots) == read_json(work / "release-trust.json"), "App roots differ from attested build")
        service_trust.embedded(app / "Contents/MacOS/apassy", canonical_identities)
        actual = work / "actual-macos-binaries.json"
        run([sys.executable, "-I", "scripts/macos-binaries.py", app, "--version", args.version, "--commit", args.commit, "--output", actual])
        require(read_json(actual) == read_json(work / "macos-binaries.json"), "Mounted Mach-O files differ from original attested image")
    finally:
        # Never recursively clean a still-attached volume on a detach failure.
        try:
            run(["hdiutil", "detach", mount])
        except subprocess.CalledProcessError:
            run(["hdiutil", "detach", "-force", mount])


def promote(args):
    require(sys.version_info[:2] == (3, 12), "Use Python 3.12 for the release/version checks")
    require(platform.system() == "Darwin", "Promotion requires macOS for real Apple verification")
    for value, pattern, label in ((args.commit, r"[0-9a-f]{40}", "commit"), (args.repository, r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", "repository"),
                                  (args.release_run_id, r"[1-9][0-9]*", "run ID"), (args.version, r"[0-9]+\.[0-9]+\.[0-9]+", "version"),
                                  (args.expected_team, r"[A-Z0-9]{10}", "Developer ID team")):
        require(re.fullmatch(pattern, value), f"Invalid {label}")
    require(args.tool.is_absolute() and os.access(args.tool, os.X_OK), "Use an absolute trusted release-manifest executable")
    stage = read_json(args.stage / "stage.json")
    roots_bytes = regular(args.roots, 32768).read_bytes()
    canonical_identities = service_trust.canonical_identities(
        regular(args.identities, service_trust.MAX_BYTES).read_bytes()
    )
    check_service_trust(read_json(args.stage / "service-trust.json"), canonical_identities)
    check_metadata(stage, read_json(args.signed_manifest), read_json(args.stage / "latest.unsigned.json"),
                   read_json(args.stage / "release-trust.json"), roots_bytes, args)
    # A private copy is verified and published. Inputs changing later cannot alter it.
    work = Path(tempfile.mkdtemp(prefix="apassy-promotion-"))
    try:
        attested_files = (f"Apassy-{args.version}.dmg", "latest.unsigned.json", "release-trust.json",
                          "service-trust.json", "stage.json", "macos-binaries.json")
        for name in attested_files:
            shutil.copyfile(regular(args.stage / name), work / name)
        shutil.copyfile(args.signed_manifest, work / "latest.json")
        (work / "roots.json").write_bytes(roots_bytes)
        args.roots = work / "roots.json"
        stage = read_json(work / "stage.json")
        check_service_trust(read_json(work / "service-trust.json"), canonical_identities)
        check_metadata(stage, read_json(work / "latest.json"), read_json(work / "latest.unsigned.json"),
                       read_json(work / "release-trust.json"), regular(args.roots, 32768).read_bytes(), args)
        image = work / f"Apassy-{args.version}.dmg"
        for name in attested_files:
            run(["gh", "attestation", "verify", work / name, "--repo", args.repository, "--signer-workflow",
                 f"{args.repository}/.github/workflows/release.yml", "--source-ref", "refs/heads/main", "--source-digest", args.commit,
                 "--deny-self-hosted-runners"])
        verify = [args.tool, "verify", args.roots, work / "latest.json", image, args.version, args.commit]
        run(verify)
        check_source(args, stage, work)
        check_newer(args, work)
        apple_checks(args, work, image, canonical_identities)
        if not args.publish:
            print("Verified exact offline-signed release. Nothing uploaded. Re-run with --publish under exclusive operator promotion control.")
            return
        # All checks repeat on each invocation; no unsigned file enters these puts.
        main = run(["git", "ls-remote", f"https://github.com/{args.repository}", "refs/heads/main"], True).split()
        require(main and main[0] == args.commit, "Main changed during verification")
        previous = check_newer(args, work)
        run(verify)
        wrangler = ["npx", "--no-install", "wrangler", "r2", "object"]
        for key in (image.name, "Apassy.dmg"):
            run(wrangler + ["put", f"apassy-downloads/{key}", "--file", image, "--remote", "--content-type", "application/x-apple-diskimage",
                            "--content-disposition", f'attachment; filename="{image.name}"', "--cache-control", "no-cache"], cwd=ROOT / "site")
        run(wrangler + ["put", "apassy-downloads/latest.json", "--file", work / "latest.json", "--remote",
                        "--content-type", "application/json", "--cache-control", "no-cache"], cwd=ROOT / "site")
        # Verify live bytes, not just successful upload commands.
        live = work / "live"
        live.mkdir()
        for url, destination in (("latest.json", live / "latest.json"), (f"download/{image.name}", live / image.name)):
            run(["curl", "--fail", "--silent", "--show-error", "--proto", "=https", "--max-time", "600",
                 "--header", "Cache-Control: no-cache", "--output", destination, f"https://apassy.wyderka.cc/{url}"])
        run([args.tool, "verify", args.roots, live / "latest.json", live / image.name, args.version, args.commit])
        if previous != args.version:
            try:
                run(wrangler + ["delete", f"apassy-downloads/Apassy-{previous}.dmg", "--remote"], cwd=ROOT / "site")
            except subprocess.CalledProcessError:
                print(f"Warning: previous image Apassy-{previous}.dmg remains; publication readback succeeded.")
        print("Published and read back the exact PQ-signed macOS artifacts. This does not complete the other five release components.")
    finally:
        # A failed detach may leave a mounted read-only filesystem. Preserve it and
        # its parent rather than recursively deleting through a live mount.
        mount = work / "mount"
        if mount.exists() and os.path.ismount(mount):
            print(f"Mount remains attached; preserved temporary evidence at {work}")
        else:
            shutil.rmtree(work)


@contextlib.contextmanager
def promotion_lock():
    """Serialize promotions on the designated operator Mac, across checkouts."""
    path = Path(tempfile.gettempdir()) / f"apassy-public-promotion-{os.getuid()}.lock"
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(descriptor)
        require(info.st_uid == os.getuid() and info.st_nlink == 1, "Unsafe promotion lock file")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Another public promotion is running on this operator Mac") from None
        yield
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("roots", "identities", "signed-manifest", "stage", "tool"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("version", "commit", "repository", "release-run-id", "expected-team"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--publish", action="store_true", help="write public R2 objects only after every check passes")
    args = parser.parse_args()
    for name in ("roots", "identities", "signed_manifest", "stage", "tool"):
        setattr(args, name, getattr(args, name).absolute())
    with promotion_lock() if args.publish else contextlib.nullcontext():
        promote(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"promote-pq-release: {error}")
