#!/usr/bin/env bash
# Wires CoreV2 + FdkSpec + FdkJudge (lib FdkModel) and every extracted variant (lib V_<variant>: DosConsent/,
# DosCore/, Refinement.lean) into the Aeneas Lean project. The only edits are import prefixes.
set -euo pipefail
trap 'echo "wire.sh: FAILED at line $LINENO: $BASH_COMMAND" >&2' ERR
cd "$HOME/aeneas/backends/lean"
mkdir -p fdkmodel
cp "$GITHUB_WORKSPACE/formal/core-v2/CoreV2.lean" "$GITHUB_WORKSPACE/formal/fdk-aeneas/FdkSpec.lean" \
  "$GITHUB_WORKSPACE/formal/fdk-aeneas/FdkJudge.lean" fdkmodel/
# The Lake config may be lakefile.lean or lakefile.toml, depending on the Aeneas rev.
if [ -f lakefile.lean ]; then LAKE=lakefile.lean; elif [ -f lakefile.toml ]; then LAKE=lakefile.toml; else
  echo "wire.sh: no lakefile.lean / lakefile.toml in $PWD" >&2; ls >&2; exit 1; fi
echo "lake config: $LAKE"
add_lib() {  # add_lib NAME LEAN_BODY TOML_BODY: append a lean_lib once
  if grep -qE "(lean_lib $1( |$)|name = \"$1\")" "$LAKE"; then return 0; fi
  if [ "$LAKE" = lakefile.lean ]; then printf '\nlean_lib %s where\n%s\n' "$1" "$2" >> "$LAKE"
  else printf '\n[[lean_lib]]\nname = "%s"\n%s\n' "$1" "$3" >> "$LAKE"; fi
}
add_lib FdkModel '  srcDir := "fdkmodel"
  roots := #[`CoreV2, `FdkSpec, `FdkJudge]' 'srcDir = "fdkmodel"
roots = ["CoreV2", "FdkSpec", "FdkJudge"]'
prefix() {  # the module prefix Aeneas used, read from the generated Funs.lean. Aeneas at the
  # pinned rev emits Lean module-system headers (`module`, `public import X.Types`); older revs
  # emit `import X.Types`. Both are accepted; anything else is reported, not silently fatal.
  local p
  p=$(sed -nE 's/^(public )?import ([A-Za-z0-9_]+)\.Types.*/\2/p' "$1" | head -1)
  if [ -z "$p" ]; then
    echo "wire.sh: no 'import <Prefix>.Types' line in $1; its imports:" >&2
    grep -nE '^(public )?import ' "$1" >&2 || true
    return 1
  fi
  echo "$p"
}
for v in original $(python3 "$GITHUB_WORKSPACE/verif-inputs/fdk/mutate.py" --list); do
  lib="V_$v"; rm -rf "$lib"; mkdir -p "$lib/DosConsent" "$lib/DosCore"
  if [ ! -f "$HOME/out/$v/consent/Funs.lean" ] || [ ! -f "$HOME/out/$v/core/Funs.lean" ]; then
    echo "variant $v: no extraction, lib not wired"; continue
  fi
  p1=$(prefix "$HOME/out/$v/consent/Funs.lean"); p2=$(prefix "$HOME/out/$v/core/Funs.lean")
  cp "$HOME/out/$v"/consent/*.lean "$lib/DosConsent/"; cp "$HOME/out/$v"/core/*.lean "$lib/DosCore/"
  rm -f "$lib"/*/*_Template.lean
  sed -i -E "s/^(public )?import $p1\./\1import $lib.DosConsent./" "$lib"/DosConsent/*.lean
  sed -i -E "s/^(public )?import $p2\./\1import $lib.DosCore./" "$lib"/DosCore/*.lean
  if grep -nE "^(public )?import ($p1|$p2)\." "$lib"/*/*.lean; then
    echo "wire.sh: variant $v: an import was not rewritten" >&2; exit 1
  fi
  sed -E "s/^import V\./import $lib./" "$GITHUB_WORKSPACE/formal/fdk-aeneas/Refinement.lean" > "$lib/Refinement.lean"
  add_lib "$lib" "  globs := #[.submodules \`$lib]" "globs = [\"$lib.+\"]"
  echo "variant $v: prefixes $p1 / $p2 -> $lib"
done
tail -40 "$LAKE"
