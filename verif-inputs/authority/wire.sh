#!/usr/bin/env bash
# Wires Authority + AuthCore (lib AuthModel) and every extracted variant (lib V_<variant>:
# DosAuthority/, Refinement.lean) into the Aeneas Lean project. The only edits are import prefixes.
set -euo pipefail
trap 'echo "wire.sh: FAILED at line $LINENO: $BASH_COMMAND" >&2' ERR
cd "$HOME/aeneas/backends/lean"
mkdir -p authmodel
cp "$GITHUB_WORKSPACE/formal/authority/Authority.lean" "$GITHUB_WORKSPACE/formal/authority-aeneas/AuthCore.lean" authmodel/
if [ -f lakefile.lean ]; then LAKE=lakefile.lean; elif [ -f lakefile.toml ]; then LAKE=lakefile.toml; else
  echo "wire.sh: no lakefile.lean / lakefile.toml in $PWD" >&2; ls >&2; exit 1; fi
echo "lake config: $LAKE"
add_lib() {  # add_lib NAME LEAN_BODY TOML_BODY: append a lean_lib once
  if grep -qE "(lean_lib $1( |$)|name = \"$1\")" "$LAKE"; then return 0; fi
  if [ "$LAKE" = lakefile.lean ]; then printf '\nlean_lib %s where\n%s\n' "$1" "$2" >> "$LAKE"
  else printf '\n[[lean_lib]]\nname = "%s"\n%s\n' "$1" "$3" >> "$LAKE"; fi
}
add_lib AuthModel '  srcDir := "authmodel"
  roots := #[`Authority, `AuthCore]' 'srcDir = "authmodel"
roots = ["Authority", "AuthCore"]'
prefix() {  # the module prefix Aeneas used, read from the generated Funs.lean (`public import X.Types`
  # at the pinned rev, `import X.Types` on older revs)
  local p
  p=$(sed -nE 's/^(public )?import ([A-Za-z0-9_]+)\.Types.*/\2/p' "$1" | head -1)
  if [ -z "$p" ]; then
    echo "wire.sh: no 'import <Prefix>.Types' line in $1; its imports:" >&2
    grep -nE '^(public )?import ' "$1" >&2 || true
    return 1
  fi
  echo "$p"
}
for v in original $(python3 "$GITHUB_WORKSPACE/verif-inputs/authority/mutate.py" --list); do
  lib="V_$v"; rm -rf "$lib"; mkdir -p "$lib/DosAuthority"
  if [ ! -f "$HOME/out/$v/auth/Funs.lean" ]; then
    echo "variant $v: no extraction, lib not wired"; continue
  fi
  p=$(prefix "$HOME/out/$v/auth/Funs.lean")
  cp "$HOME/out/$v"/auth/*.lean "$lib/DosAuthority/"
  rm -f "$lib"/DosAuthority/*_Template.lean
  sed -i -E "s/^(public )?import $p\./\1import $lib.DosAuthority./" "$lib"/DosAuthority/*.lean
  if grep -nE "^(public )?import $p\." "$lib"/DosAuthority/*.lean; then
    echo "wire.sh: variant $v: an import was not rewritten" >&2; exit 1
  fi
  sed -E "s/^import V\./import $lib./" "$GITHUB_WORKSPACE/formal/authority-aeneas/Refinement.lean" > "$lib/Refinement.lean"
  add_lib "$lib" "  globs := #[.submodules \`$lib]" "globs = [\"$lib.+\"]"
  echo "variant $v: prefix $p -> $lib"
done
tail -30 "$LAKE"
