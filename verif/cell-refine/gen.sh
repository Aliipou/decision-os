#!/usr/bin/env bash
# Write (or with --check, compare) the table the Rust test reads, from the Lean definition.
set -euo pipefail
cd "$(dirname "$0")/../.."
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
cat formal/cell/Cell.lean verif/cell-refine/Gen.lean > "$t/Table.lean"
(cd "$t" && lean --run Table.lean) > "$t/allowed.tsv"
out=crates/dos-cell/tests/lean/allowed.tsv
if [ "${1:-}" = --check ]; then cmp "$t/allowed.tsv" "$out" && echo "allowed.tsv is up to date"
else mkdir -p "$(dirname "$out")"; cp "$t/allowed.tsv" "$out"; wc -l "$out"; fi
