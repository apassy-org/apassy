#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v xcodegen >/dev/null 2>&1; then
    printf '%s\n' "XcodeGen is missing. Run 'brew install xcodegen'." >&2
    exit 1
fi

xcodegen generate --spec mac/project.yml
