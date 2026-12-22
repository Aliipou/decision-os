#!/usr/bin/env bash
# Wires CoreV2 + FdkSpec (lib FdkModel) and every extracted variant (lib V_<variant>: DosConsent/,
# DosCore/, Refinement.lean) into the Aeneas Lean project. The only edits are import prefixes.
set -euo pipefail
cd "$HOME/aeneas/backends/lean"
mkdir -p fdkmodel
cp "$GITHUB_WORKSPACE/formal/core-v2/CoreV2.lean" "$GITHUB_WORKSPACE/formal/fdk-aeneas/FdkSpec.lean" fdkmodel/
grep -q "lean_lib FdkModel" lakefile.lean || printf '\nlean_lib FdkModel where\n  srcDir := "fdkmodel"\n  roots := #[`CoreV2, `FdkSpec]\n' >> lakefile.lean
prefix() {  # the module prefix Aeneas used, read from the generated Funs.lean
  grep -m1 -oE '^import [A-Za-z0-9_]+\.Types' "$1" | sed -E 's/^import ([^.]+)\.Types/\1/'
}
for v in original $(python3 "$GITHUB_WORKSPACE/verif-inputs/fdk/mutate.py" --list); do
  lib="V_$v"; rm -rf "$lib"; mkdir -p "$lib/DosConsent" "$lib/DosCore"
  if [ ! -f "$HOME/out/$v/consent/Funs.lean" ] || [ ! -f "$HOME/out/$v/core/Funs.lean" ]; then
    echo "variant $v: no extraction, lib not wired"; continue
  fi
  p1=$(prefix "$HOME/out/$v/consent/Funs.lean"); p2=$(prefix "$HOME/out/$v/core/Funs.lean")
  cp "$HOME/out/$v"/consent/*.lean "$lib/DosConsent/"; cp "$HOME/out/$v"/core/*.lean "$lib/DosCore/"
  rm -f "$lib"/*/*_Template.lean
  sed -i -E "s/^import $p1\./import $lib.DosConsent./" "$lib"/DosConsent/*.lean
  sed -i -E "s/^import $p2\./import $lib.DosCore./" "$lib"/DosCore/*.lean
  sed -E "s/^import V\./import $lib./" "$GITHUB_WORKSPACE/formal/fdk-aeneas/Refinement.lean" > "$lib/Refinement.lean"
  grep -q "lean_lib $lib " lakefile.lean || printf '\nlean_lib %s where\n  globs := #[.submodules `%s]\n' "$lib" "$lib" >> lakefile.lean
  echo "variant $v: prefixes $p1 / $p2 -> $lib"
done
tail -40 lakefile.lean
