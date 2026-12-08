#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 PATH_TO_APP_EXECUTABLE" >&2
    exit 2
fi

fixture="$(dirname "$0")/../crates/apassy-app/tests/fixtures/entry-point.tsv"
exec python3 - "$1" "$fixture" <<'PY'
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time


def stop(signum, _frame):
    raise SystemExit(128 + signum)


def close_child(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def command(args, env, **options):
    return subprocess.run([apassy, *args], env=env, timeout=30, **options)


def check_broken_pipe(env):
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as pipe:
        command(["completions", "bash"], env, stdout=pipe, check=True)


def check_export(env, scratch, descriptor):
    # The mock owner responds with a synthetic export without a final newline.
    # The plain stdout case then also checks that Swift exit flushes Rust output.
    payload = b'{"test":"export"}'
    socket_path = scratch / f"export-{descriptor}.sock"
    output = scratch / f"export-{descriptor}.jsonl"
    args = [apassy, "decisions", "export", "--socket", socket_path]
    if descriptor is not None:
        args += ["--output", output]
        if descriptor == 1:
            args += ["--json"]
    with socket.socket(socket.AF_UNIX) as server:
        server.settimeout(10)
        server.bind(os.fspath(socket_path))
        server.listen(1)
        # The test runner is single threaded. Close the descriptor after Popen
        # arranges its pipes and before it executes the app.
        close_fd = None if descriptor is None else lambda: os.close(descriptor)
        child = subprocess.Popen(
            args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            preexec_fn=close_fd, start_new_session=True,
        )
        with child:
            try:
                connection, _ = server.accept()
                with connection, connection.makefile("rb") as request:
                    connection.settimeout(5)
                    assert json.loads(request.readline())["command"]["cmd"] == "decision_export"
                    response = {
                        "ok": True, "code": "ok", "message": "Synthetic export.",
                        "data": {"type": "export", "jsonl": payload.decode()},
                    }
                    connection.sendall(json.dumps(response).encode() + b"\n")
                stdout, stderr = child.communicate(timeout=10)
                if child.returncode != 0:
                    sys.exit(f"The export with descriptor {descriptor} exited with "
                             f"{child.returncode}.\n{stderr.decode(errors='replace')}")
                actual = stdout if descriptor is None else output.read_bytes()
                if actual != payload:
                    sys.exit(f"The export with descriptor {descriptor} has incorrect bytes.")
            finally:
                close_child(child)


def window_socket(pid, scratch):
    # Only use a Unix socket listed by lsof for this exact child PID. Release
    # creates an apassy-next UUID directory in /private/tmp.
    result = subprocess.run(
        ["/usr/sbin/lsof", "-nP", "-a", "-U", "-p", str(pid), "-Fn"],
        capture_output=True, text=True, timeout=5,
    )
    for line in result.stdout.splitlines():
        if line == f"n{scratch}/owner.sock":
            return scratch
        match = re.fullmatch(
            r"n(/private/tmp/apassy-next-[0-9a-fA-F-]{36})/owner\.sock", line
        )
        if match:
            directory = Path(match.group(1))
            if directory.is_dir() and not directory.is_symlink() and directory.stat().st_uid == os.getuid():
                return directory
    return None


def check_window(env, scratch):
    log_path = scratch / "app.log"
    with log_path.open("w") as log, subprocess.Popen(
        [apassy, "-NSDocumentRevisionsDebugMode", "YES", "-NSFoo", "-1"],
        env=env, stdout=log, stderr=subprocess.STDOUT,
    ) as child:
        data = None
        try:
            deadline = time.monotonic() + 15
            while child.poll() is None and time.monotonic() < deadline:
                data = window_socket(child.pid, scratch)
                if data is not None:
                    break
                time.sleep(0.1)
            if data is None:
                sys.exit("The app did not open its temporary owner socket.\n"
                         + log_path.read_text(errors="replace"))
            try:
                code = child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            else:
                sys.exit(f"The app exited with {code}.\n{log_path.read_text(errors='replace')}")
        finally:
            close_child(child)
            if data is not None and data != scratch:
                shutil.rmtree(data)


signal.signal(signal.SIGHUP, stop)
signal.signal(signal.SIGTERM, stop)

apassy = Path(sys.argv[1]).resolve(strict=True)
with (apassy.parents[1] / "Info.plist").open("rb") as info:
    plist = plistlib.load(info)
if "ApassyMacUI" in plist:
    sys.exit("Use a test bundle without the ApassyMacUI key.")
if os.environ.get("CI") != "true" and plist.get("CFBundleIdentifier") in (None, "", "com.wydrox.apassy"):
    sys.exit("Outside CI, use a test bundle with a different bundle ID from com.wydrox.apassy.")

with tempfile.TemporaryDirectory(prefix="apassy-cli-", dir="/private/tmp") as scratch:
    scratch = Path(scratch)
    env = {
        "HOME": os.fspath(scratch),
        "TMPDIR": os.fspath(scratch),
        "APASSY_DEBUG_DATA_DIR": os.fspath(scratch),
        "APASSY_OWNER_SOCKET": os.fspath(scratch / "owner.sock"),
    }
    for row in Path(sys.argv[2]).read_text().splitlines():
        code, expected, args = row.split("\t")
        result = command(args.split(), env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if result.returncode != int(code) or any(
            part not in result.stdout for part in expected.split("|")
        ):
            sys.exit(f"apassy {args} exited with {result.returncode}.\n{result.stdout}")

    malformed = command([b"\xff"], env, capture_output=True)
    if malformed.returncode != 2 or malformed.stderr != b"apassy: Invalid command arguments. Run apassy --help.\n":
        sys.exit("The app did not reject a non-UTF-8 argument.")

    command(["--help"], env, stdout=subprocess.DEVNULL, check=True)
    times = []
    for _ in range(5):
        start = time.monotonic()
        command(["--help"], env, stdout=subprocess.DEVNULL, check=True)
        times.append((time.monotonic() - start) * 1000)
    print(f"apassy --help median after warm-up: {statistics.median(times):.1f} ms", flush=True)

    check_broken_pipe(env)
    for descriptor in (None, 1, 2):
        check_export(env, scratch, descriptor)
    check_window(env, scratch)

print("The Mac app command checks passed.")
PY
