#!/usr/bin/env bash
# Lean axiom gate. Asks Lean itself which declarations a file defines, never the file's text.
#
# For each .lean file:
#   1. compile it to an .olean as module ProofGateUnderTest (a file that does not elaborate fails);
#   2. elaborate a generated checker that imports that module and walks the module's own
#      constants (env.header.moduleData), running Lean.collectAxioms on every one of them
#      (theorems, defs, instances, auxiliary declarations, declared axioms);
#   3. fail if any declaration depends on an axiom other than propext, Classical.choice,
#      Quot.sound (sorryAx, Lean.ofReduceBool from native_decide, a custom `axiom`, ...) unless
#      the pair "<declaration> <axiom>" is in the committed allowlist;
#   4. fail if the file has zero user theorems or fewer than its committed floor;
#   5. re-check every declaration of the compiled module with the kernel (leanchecker, shipped
#      with and pinned by the Lean toolchain), so a declaration added with kernel checking
#      switched off (set_option debug.skipKernelTC, run_cmd addDecl) fails;
#   6. belt and braces: refuse source that turns kernel checks off or runs meta code
#      (debug.* options, run_cmd/run_elab/run_meta, addDecl, #eval).
# A pass needs BOTH exit code 0 from Lean AND the checker's own "PROOF-GATE OK" line, so a
# checker that never ran cannot pass.
#
# Usage:
#   lean-axiom-gate.sh --floors FILE --allowlist FILE --all DIR   every DIR/**/*.lean; each needs a floor
#   lean-axiom-gate.sh --floor N --allowlist FILE FILE.lean...    explicit floor (self-tests)
set -uo pipefail

floors="" allowlist="" floor="" all="" scan=1
files=()
while [ $# -gt 0 ]; do
  case "$1" in
    --floors) floors="$2"; shift 2 ;;
    --allowlist) allowlist="$2"; shift 2 ;;
    --floor) floor="$2"; shift 2 ;;
    --all) all="$2"; shift 2 ;;
    --no-source-scan) scan=0; shift ;;   # self-test only: prove the kernel re-check alone rejects
    *) files+=("$1"); shift ;;
  esac
done
[ -n "$allowlist" ] && [ -f "$allowlist" ] || { echo "PROOF-GATE: --allowlist FILE is required" >&2; exit 2; }
if [ -n "$all" ]; then
  [ -n "$floors" ] && [ -f "$floors" ] || { echo "PROOF-GATE: --all needs --floors FILE" >&2; exit 2; }
  mapfile -t files < <(find "$all" -name '*.lean' -not -path '*/.lake/*' | sort)
fi
[ ${#files[@]} -gt 0 ] || { echo "PROOF-GATE FAIL: no .lean files to check" >&2; exit 1; }

# Allowlist: "<declaration> <axiom>" per line, # comments. Rendered as a Lean list literal.
allow_lean="$(grep -vE '^\s*(#|$)' "$allowlist" | awk '{printf "%s(`%s, `%s)", (NR>1?", ":""), $1, $2}')"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
libdir="$(lean --print-libdir)"
leanchecker="$(lean --print-prefix)/bin/leanchecker"
[ -e "$leanchecker" ] || [ -e "$leanchecker.exe" ] || { echo "PROOF-GATE FAIL: leanchecker not found at $leanchecker" >&2; exit 1; }
fail=0
total=0

for f in "${files[@]}"; do
  echo "== $f"
  if [ -n "$floor" ]; then
    min="$floor"
  else
    min="$(awk -v p="$f" '!/^\s*#/ && $1==p {print $2}' "$floors")"
    if ! [[ "$min" =~ ^[0-9]+$ ]]; then
      echo "PROOF-GATE FAIL: $f has no theorem floor in $floors (add '<path> <min theorems>')" >&2
      fail=1; continue
    fi
  fi
  if [ "$min" -lt 1 ]; then min=1; fi   # zero theorems is never a pass

  if [ $scan -eq 1 ] && grep -nE 'debug\.skipKernelTC|set_option[[:space:]]+debug\.|\brun_(cmd|elab|meta|tac)\b|\baddDecl\b|#eval' "$f" >&2; then
    echo "PROOF-GATE FAIL: $f turns kernel checks off or runs meta code (lines above)" >&2
    fail=1; continue
  fi

  rm -rf "$work/src" "$work/lib"; mkdir -p "$work/src" "$work/lib"
  cp "$f" "$work/src/ProofGateUnderTest.lean"
  if ! lean -R "$work/src" -o "$work/lib/ProofGateUnderTest.olean" "$work/src/ProofGateUnderTest.lean"; then
    echo "PROOF-GATE FAIL: $f does not elaborate" >&2
    fail=1; continue
  fi

  leanpath="$work/lib:$libdir"
  if command -v cygpath >/dev/null 2>&1; then leanpath="$(cygpath -w "$work/lib");$libdir"; fi  # Git Bash on Windows
  # Kernel re-check of every declaration the module adds (not --fresh: the toolchain's own
  # Init/Lean .oleans are trusted; everything this file contributes is replayed).
  if ! kout="$(cd "$work" && LEAN_PATH="$leanpath" "$leanchecker" ProofGateUnderTest 2>&1)"; then
    echo "$kout"
    echo "PROOF-GATE FAIL: $f fails the kernel re-check (leanchecker)" >&2
    fail=1; continue
  fi
  echo "PROOF-GATE KERNEL OK: leanchecker replayed every declaration of $f"

  cat > "$work/Check.lean" <<EOF
import Lean
import ProofGateUnderTest
open Lean Elab Command

def proofGateStd : List Name := [\`\`propext, \`\`Classical.choice, \`\`Quot.sound]
def proofGateAllow : List (Name × Name) := [$allow_lean]
def proofGateFloor : Nat := $min

#eval show CommandElabM Unit from do
  let env ← getEnv
  let some (_, md) := (env.header.moduleNames.zip env.header.moduleData).find? (·.1 == \`ProofGateUnderTest)
    | throwError "PROOF-GATE FAIL: module ProofGateUnderTest not found"
  let mut thms : Nat := 0
  let mut bad : Nat := 0
  for ci in md.constants do
    let n := ci.name
    let axs ← collectAxioms n
    let line ← match (← findDeclarationRanges? n) with
      | some r => pure (some r.range.pos.line)
      | none => pure none
    -- A user theorem: a theorem with a source position that is not a Prop-valued structure field.
    let userThm := (ci matches .thmInfo _) && line.isSome && !env.isProjectionFn n
    if userThm then
      thms := thms + 1
      logInfo m!"PROOF-GATE THEOREM {n} line {line.getD 0} axioms {axs.toList}"
    let offending := axs.toList.filter fun a => !(proofGateStd.contains a) && !(proofGateAllow.contains (n, a))
    if !offending.isEmpty then
      bad := bad + 1
      logError m!"PROOF-GATE FAIL: {n} (line {line.getD 0}) depends on non-standard axioms {offending}"
  let mut ok := true
  if bad > 0 then
    ok := false
    logError m!"PROOF-GATE FAIL: {bad} declaration(s) depend on non-standard axioms"
  if thms < proofGateFloor then
    ok := false
    logError m!"PROOF-GATE FAIL: {thms} theorem(s), below the floor of {proofGateFloor}"
  if ok then
    logInfo m!"PROOF-GATE OK theorems={thms} floor={proofGateFloor} constants={md.constants.size}"
EOF

  out="$(cd "$work" && LEAN_PATH="$leanpath" lean Check.lean 2>&1)"; rc=$?
  echo "$out" | sed -E 's/^[^ ]*Check\.lean:[0-9]+:[0-9]+: //'
  if [ $rc -ne 0 ] || ! echo "$out" | grep -qE 'PROOF-GATE OK theorems=[1-9][0-9]*'; then
    echo "PROOF-GATE FAIL: $f (lean exit $rc)" >&2
    fail=1; continue
  fi
  n="$(echo "$out" | grep -oE 'PROOF-GATE OK theorems=[0-9]+' | grep -oE '[0-9]+$')"
  total=$((total + n))
done

echo "PROOF-GATE files=${#files[@]} theorems=$total result=$([ $fail -eq 0 ] && echo pass || echo FAIL)"
exit $fail
