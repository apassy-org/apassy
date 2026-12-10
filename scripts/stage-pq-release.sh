#!/bin/bash
# Prepare a verified, unpublished release directory. Never signs or uploads.
set -euo pipefail
if [ "$#" -ne 6 ]; then
  echo 'usage: stage-pq-release.sh ROOTS.json SIGNED.json Apassy-VERSION.dmg VERSION COMMIT NEW_OUTPUT_DIRECTORY' >&2
  exit 2
fi
ROOTS="$1"; MANIFEST="$2"; IMAGE="$3"; VERSION="$4"; COMMIT="$5"; OUT="$6"
TOOL="${APASSY_RELEASE_MANIFEST_TOOL:-}"
case "$TOOL" in /*) ;; *) echo 'Set APASSY_RELEASE_MANIFEST_TOOL to the absolute path of the audited release-manifest binary.' >&2; exit 2 ;; esac
[ -x "$TOOL" ] || { echo 'Release verification tool is missing.' >&2; exit 2; }
[ ! -e "$OUT" ] || { echo 'Output already exists; refusing to overwrite a staged release.' >&2; exit 2; }
"$TOOL" verify "$ROOTS" "$MANIFEST" "$IMAGE" "$VERSION" "$COMMIT"
umask 077
mkdir "$OUT"
cp "$IMAGE" "$OUT/Apassy-$VERSION.dmg"
cp "$MANIFEST" "$OUT/latest.json"
# Recheck destination bytes, so a change during copying is not a successful stage.
"$TOOL" verify "$ROOTS" "$OUT/latest.json" "$OUT/Apassy-$VERSION.dmg" "$VERSION" "$COMMIT"
printf '%s\n' 'Prepared verified files only. Nothing uploaded, deployed, notarized or configured.'
