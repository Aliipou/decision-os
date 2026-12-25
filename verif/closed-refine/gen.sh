#!/usr/bin/env bash
# Writes the tables the Rust refinement tests read, from the Lean definitions the theorems use.
#   verif/closed-refine/gen.sh            write them
#   verif/closed-refine/gen.sh --check    fail if a committed table is not what Lean computes
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
cp "$root/formal/stack/Closed.lean" "$root/verif/closed-refine/Gen.lean" "$work/"
cd "$work"
lean -o Closed.olean Closed.lean >/dev/null
run() { LEAN_PATH="$work" lean --run Gen.lean "$1"; }
run mint > mint.tsv; run escape > escape.tsv; run jcs > jcs.tsv
rc=0
place() {
  if [ "${mode:-}" = check ]; then
    cmp -s "$1" "$root/$2" && echo "$2: up to date" || { echo "$2: STALE"; rc=1; }
  else mkdir -p "$root/$(dirname "$2")"; cp "$1" "$root/$2"; echo "$2: $(wc -l < "$1") rows"; fi
}
[ "${1:-}" = --check ] && mode=check
place mint.tsv crates/dos-kernel/tests/lean/mint.tsv
place escape.tsv crates/dos-core/tests/lean/escape.tsv
place jcs.tsv crates/dos-core/tests/lean/jcs.tsv
exit $rc
