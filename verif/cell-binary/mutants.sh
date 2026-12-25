#!/usr/bin/env bash
# The binary proof must fail on each wrong version of `allowed`. The last one is wrong only for
# clocks near 2^64, which no table would catch.   mutants.sh PYTHON_WITH_ANGR
set -euo pipefail
cd "$(dirname "$0")/../.."
f=crates/dos-cell/src/lib.rs; keep=$(mktemp); cp $f "$keep"; trap 'cp "$keep" $f; rm "$keep"' EXIT
bin=${CARGO_TARGET_DIR:-target}/release/examples/probe
check() { cargo build -q --release -p dos-cell --example probe 2>/dev/null; "$1" verif/cell-binary/prove.py "$bin" | tail -1; }
check "$1" | grep ' 0 differ'
for m in 's/a\.seq == used/a.seq >= used/' 's/now < a\.exp/now <= a.exp/' 's/&& consented && exists/\&\& (consented || a.seq == 77) \&\& exists/' 's/now\.saturating_add(ttl)/now.wrapping_add(ttl)/'; do
  cp "$keep" $f; sed -i "$m" $f; cmp -s "$keep" $f && { echo "no change: $m"; exit 1; }
  out=$(check "$1" || true)
  if [[ $out =~ \ [1-9][0-9]*\ differ ]]; then echo "killed   $m"; else echo "SURVIVED $m: $out"; exit 1; fi
done
