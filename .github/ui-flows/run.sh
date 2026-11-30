#!/bin/bash
# The flow tests of the desktop app (the part `flows` of UI screenshots), without the
# internet: this script starts run_flows.py in a new network namespace that has the
# loopback interface and one private address with no route out. A window of a flow can
# then reach only the test relay and the test Connect of its own process on 127.0.0.1;
# no hosted service (the relay, Connect, the update server) can be reached, whatever a
# flow clicks. run_flows.py checks this at its start and does not run otherwise.
#
# Usage: run.sh SHOTS_DIR LOGS_DIR
#   APASSY_TOUR_BIN  the tour example (cargo build --all-features --example screenshots)
#   FLOWS_ONLY       names of flows, to run only these (also only.txt in this folder)
#   LABEL            the label of the job: with shards/LABEL.txt, only the flows named there
# Needs sudo without a password (a GitHub runner), Xvfb, xdotool, ImageMagick,
# tesseract and xclip.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?usage: run.sh SHOTS_DIR LOGS_DIR}"
logs="${2:?usage: run.sh SHOTS_DIR LOGS_DIR}"
[ -x "${APASSY_TOUR_BIN:-}" ] || { echo "APASSY_TOUR_BIN is not an executable" >&2; exit 1; }
mkdir -p "$out" "$logs"
# One job of several: shards/LABEL.txt names the flows of the job with this label.
if [ -z "${FLOWS_ONLY:-}" ] && [ -f "$here/shards/${LABEL:-}.txt" ]; then
  FLOWS_ONLY="$(grep -v '^#' "$here/shards/$LABEL.txt" | tr '\n' ' ')"
  echo "flows of $LABEL: $FLOWS_ONLY"
fi

# Inside the namespace, as root: the loopback interface, and a pair of linked interfaces
# with a private address, so the app finds an address of a local network as on a real
# computer. There is no default route. Then the flows run as the user of this script.
inside='
  set -e
  ip link set lo up
  ip link add flows0 type veth peer name flows1 2>/dev/null \
    && ip addr add 192.168.77.10/24 dev flows0 && ip link set flows0 up && ip link set flows1 up \
    || echo "no private address in the namespace: loopback only"
  exec "$@"
'
exec sudo unshare --net -- bash -c "$inside" flows \
  sudo -u "$(id -un)" env "PATH=$PATH" "HOME=$HOME" "LANG=C.UTF-8" \
  "APASSY_TOUR_BIN=$APASSY_TOUR_BIN" "FLOWS_ONLY=${FLOWS_ONLY:-}" \
  python3 -I "$here/run_flows.py" --flows "$here" --out "$out" --logs "$logs" --offline
