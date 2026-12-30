#!/usr/bin/env bash
# Advisory exceptions must not outlive their date, and the reason they are safe
# must stay true. The rules live in scripts/check_advisory_expiry.py (TOML parsed
# with tomllib, workflows with a strict YAML subset parser; fails closed on any
# parse doubt):
#  - every deny.toml ignore has exactly one "EXPIRES YYYY-MM-DD"; fail on/after it;
#  - every cargo audit ignore (--ignore ID, --ignore=ID, audit.toml) is in deny.toml;
#  - while RUSTSEC-2026-0620 is ignored: the fiat dalek backend is a real rustflags
#    entry in .cargo/config.toml and in every other rustflags entry, no avx512/avx10,
#    no target-cpu outside the allowlist anywhere in the repo, and every nightly
#    workflow job sets RUSTFLAGS with the fiat cfg.
# Self-test: scripts/test-advisory-guard-mutants.sh.
# Usage: check-advisory-expiry.sh [today as yyyy-mm-dd]
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
here="$(cd "$(dirname "$0")" && pwd)"
for py in python3 python; do
  if command -v "$py" >/dev/null 2>&1 &&
     "$py" -c 'import sys, tomllib; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
    exec "$py" -I "$here/check_advisory_expiry.py" "$root" "$@"
  fi
done
echo "advisory-expiry: Python 3.11+ (tomllib) not found; failing closed" >&2
exit 1
