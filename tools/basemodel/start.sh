#!/bin/bash
# Start the local bouncer model (goal B8).
#
# With a base-model checkpoint, start tools/basemodel/serve.py. The server
# checks the checkpoint and the base weights against manifest.json and answers
# with the model version apassy-base-v1+<hash8>.
# Without a checkpoint, start the stock zero-shot laya-serve.
#
# Checkpoint search order:
#   1. APASSY_BASE_MODEL (a path)
#   2. $APASSY_LAYA_DIR/models/apassy-base-v1.safetensors
#   3. /Applications/Apassy.app/Contents/Resources/models/apassy-base-v1.safetensors
#
# Environment: LAYA_HOST (default 127.0.0.1), LAYA_PORT (default 8770),
# APASSY_LAYA_DIR (default ~/Library/Application Support/Apassy/laya).
# APASSY_PARENT_PIPE=1: Apassy started this script with a pipe as stdin and keeps the
# other end. The server stops when the pipe closes: when Apassy quits, crashes, or is
# killed. A LaunchAgent or a start in Terminal does not set it.
# See docs/operations/bouncer.md section 1.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
LAYA_DIR="${APASSY_LAYA_DIR:-$HOME/Library/Application Support/Apassy/laya}"
export LAYA_HOST="${LAYA_HOST:-127.0.0.1}"
export LAYA_PORT="${LAYA_PORT:-8770}"
# Uploaded head sets (docs/contracts/bouncer-brain-v1.md) live in the data directory,
# never next to a checkpoint inside the signed Apassy.app.
export APASSY_HEADS_DIR="${APASSY_HEADS_DIR:-$LAYA_DIR/heads}"

# With APASSY_PARENT_PIPE=1, wait in the background for the end of stdin, then stop this
# process group (the server after `exec` keeps this PID), and SIGKILL it after 5 seconds.
watch_parent() {
  [ "${APASSY_PARENT_PIPE:-}" = 1 ] || return 0
  (
    trap '' TERM
    cat >/dev/null || true
    kill -TERM -- "-$$" 2>/dev/null || kill -TERM "$$" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      kill -0 "$$" 2>/dev/null || exit 0
      sleep 0.5
    done
    kill -KILL -- "-$$" 2>/dev/null || true
  ) <&0 &
}

CKPT="${APASSY_BASE_MODEL:-}"
if [ -z "$CKPT" ]; then
  for candidate in "$LAYA_DIR/models/apassy-base-v1.safetensors" \
      "/Applications/Apassy.app/Contents/Resources/models/apassy-base-v1.safetensors"; do
    if [ -f "$candidate" ]; then CKPT="$candidate"; break; fi
  done
fi

if [ -n "$CKPT" ]; then
  [ -f "$CKPT" ] || { echo "start: APASSY_BASE_MODEL does not exist: $CKPT" >&2; exit 1; }
  echo "start: base model $CKPT on $LAYA_HOST:$LAYA_PORT" >&2
  watch_parent
  exec "$LAYA_DIR/.venv/bin/python" "$HERE/serve.py" --checkpoint "$CKPT"
fi
echo "start: no base-model checkpoint. Zero-shot laya-serve on $LAYA_HOST:$LAYA_PORT" >&2
watch_parent
LAYA_MODELS=english exec "$LAYA_DIR/.venv/bin/laya-serve"
