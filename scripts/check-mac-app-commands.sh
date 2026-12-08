#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 PATH_TO_APP_EXECUTABLE" >&2
    exit 2
fi

fixture="$(dirname "$0")/../crates/apassy-app/tests/fixtures/entry-point.tsv"
exec python3 - "$1" "$fixture" <<'PY'
from pathlib import Path
import plistlib
import signal
import subprocess
import sys
import tempfile
import time


def stop(signum, _frame):
    raise SystemExit(128 + signum)


signal.signal(signal.SIGHUP, stop)
signal.signal(signal.SIGTERM, stop)

apassy = Path(sys.argv[1]).resolve(strict=True)
with (apassy.parents[1] / "Info.plist").open("rb") as info:
    if "ApassyMacUI" in plistlib.load(info):
        sys.exit("Use a test bundle without the ApassyMacUI key.")

with tempfile.TemporaryDirectory(prefix="apassy-cli-", dir="/private/tmp") as scratch:
    # Debug uses the explicit directory. Release without ApassyMacUI uses its
    # own temporary directory. CLI calls use this scratch home and socket.
    env = {
        "HOME": scratch,
        "TMPDIR": scratch,
        "APASSY_DEBUG_DATA_DIR": scratch,
        "APASSY_OWNER_SOCKET": f"{scratch}/owner.sock",
    }
    for row in Path(sys.argv[2]).read_text().splitlines():
        code, expected, args = row.split("\t")
        start = time.monotonic()
        result = subprocess.run(
            [apassy, *args.split()], env=env, timeout=30,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        elapsed_ms = (time.monotonic() - start) * 1000
        if args == "--help":
            print(f"apassy --help: {elapsed_ms:.1f} ms", flush=True)
        if result.returncode != int(code) or any(
            part not in result.stdout for part in expected.split("|")
        ):
            sys.exit(f"apassy {args} exited with {result.returncode}.\n{result.stdout}")

    log_path = Path(scratch) / "app.log"
    with log_path.open("w") as log:
        child = subprocess.Popen(
            [apassy, "-NSDocumentRevisionsDebugMode", "YES"],
            env=env, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            code = child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        else:
            sys.exit(f"The app exited with {code}.\n{log_path.read_text(errors='replace')}")
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()

print("The Mac app command checks passed.")
PY
