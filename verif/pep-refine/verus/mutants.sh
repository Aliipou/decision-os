#!/usr/bin/env bash
# LOCAL: every mutant of verif/pep-refine/mutate.py must make Verus report a verification error
# (a compile error is NOT a kill). Usage: VERUS=... RUSTC=... PY=python bash mutants.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../../../crates/dos-pep/src"
out="${OUT:-$here/out}"; mkdir -p "$out"
"$RUSTC" --edition 2021 --crate-type rlib --crate-name dos_core "$here/fake/dos_core.rs" -o "$out/libdos_core.rlib" || exit 2
killed=0; n=0
for m in $("${PY:-python3}" "$here/../mutate.py" --list); do
  n=$((n+1)); d="$out/mut_$m"; rm -rf "$d"; mkdir -p "$d"
  cp "$src/gate.rs" "$src/code.rs" "$d/"
  "${PY:-python3}" "$here/../mutate.py" "$m" "$d/gate.rs" > /dev/null || { echo "INVALID  $m (pattern)"; continue; }
  printf '#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]\n#![allow(unused)]\nmod code;\nmod gate;\n' > "$d/lib.rs"
  "$VERUS" "$d/lib.rs" --crate-type=lib --edition=2024 --crate-name dos_pep -L "$out" \
    --extern "dos_core=$out/libdos_core.rlib" > "$d/verus.log" 2>&1
  res=$(grep -E "verification results:: [0-9]+ verified, [0-9]+ errors" "$d/verus.log" | tail -1)
  first=$(grep -m1 -E "^error" "$d/verus.log")
  if echo "$res" | grep -qE ", [1-9][0-9]* errors"; then killed=$((killed+1)); echo "KILLED   $m  '$res'  first: $first"
  elif [ -n "$res" ]; then echo "SURVIVED $m  '$res'"
  else echo "INVALID  $m (no verification verdict)  first: $first"; fi
done
echo "verus mutants killed $killed/$n"
[ "$killed" = "$n" ]
