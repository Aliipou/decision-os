#!/usr/bin/env bash
# Write (or with --check, compare) Principles.lean: every file under formal/ must stand alone.
set -euo pipefail
cd "$(dirname "$0")/../.."
t=$(mktemp); trap 'rm -f "$t"' EXIT
cat formal/core-v2/CoreV2.lean formal/cell/Cell.lean formal/cell/Principles.lean.in > "$t"
if [ "${1:-}" = --check ]; then cmp "$t" formal/cell/Principles.lean && echo "Principles.lean is up to date"
else cp "$t" formal/cell/Principles.lean; fi
