#!/usr/bin/env bash
# Historical red-team regressions of formal/stack (rt/f1-stack b01ec6f, rounds 1-8).
#
# Each RedTeam*.lean.in is a set of counterexamples (concrete Impl/traces) against the formal/stack
# revision it attacked. They import an older `Stack` (and `Pep` / `Audit`), so they do not build
# against the current model. Regressions.lean restates every attack against the current model and
# proves it refuted. This script checks the other half: every original counterexample still proves
# against the exact model it attacked. So the history the refutations rely on is machine-checked,
# not just text.
#
# For each line of targets.txt: concatenate the imported modules as they were at the target commit
# (`git show <commit>:formal/<module>`), followed by the red-team file with its `import` lines
# removed, into one standalone file. Then run the same axiom gate as every formal file on it
# (scripts/proof-gates/lean-axiom-gate.sh: elaborates, kernel replay with leanchecker, only
# propext/Classical.choice/Quot.sound, no meta code). Finally require that the gate reports every
# theorem the red-team file declares, by its full name.
#
# Needs: lean (and leanchecker) on PATH, a full-history checkout (fetch-depth: 0).
# Usage: bash formal/stack/redteam/check.sh
set -uo pipefail
root="$(git rev-parse --show-toplevel)" || exit 1
cd "$root"
here=formal/stack/redteam
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0
rounds=0

while read -r file target mods; do
  case "$file" in ''|'#'*) continue ;; esac
  rounds=$((rounds + 1))
  src="$here/$file"
  base="$(basename "$file" .lean.in)"
  out="$work/$base.lean"
  [ -f "$src" ] || { echo "REDTEAM FAIL: $src missing" >&2; fail=1; continue; }
  git cat-file -e "$target^{commit}" 2>/dev/null \
    || { echo "REDTEAM FAIL: target $target not in history (fetch-depth: 0?)" >&2; fail=1; continue; }
  : > "$out"
  for m in $mods; do
    if ! git show "$target:formal/$m" >> "$out"; then
      echo "REDTEAM FAIL: formal/$m not at $target" >&2; fail=1; continue 2
    fi
    printf '\n' >> "$out"
  done
  grep -vE '^import ' "$src" >> "$out"

  ns="$(grep -m1 -oE '^namespace [A-Za-z0-9_]+' "$src" | awk '{print $2}')"
  mapfile -t thms < <(grep -oE '^(theorem|lemma) [A-Za-z0-9_.]+' "$src" | awk '{print $2}')
  echo "== $file against formal/stack @ $target ($mods): ${#thms[@]} theorems in namespace $ns"
  if [ -z "$ns" ] || [ "${#thms[@]}" -eq 0 ]; then
    echo "REDTEAM FAIL: $file has no namespace or no theorems" >&2; fail=1; continue
  fi

  log="$work/$base.gate.log"
  bash scripts/proof-gates/lean-axiom-gate.sh --floor "${#thms[@]}" \
    --allowlist formal/axiom-allowlist.txt "$out" > "$log" 2>&1
  rc=$?
  grep -E 'PROOF-GATE (OK|FAIL|KERNEL)|error' "$log" || true
  if [ $rc -ne 0 ]; then
    cat "$log"
    echo "REDTEAM FAIL: $file does not pass the axiom gate against $target" >&2
    fail=1; continue
  fi
  for t in "${thms[@]}"; do
    if ! grep -qE "PROOF-GATE THEOREM $ns\.$t line" "$log"; then
      echo "REDTEAM FAIL: $file: theorem $ns.$t not reported by the gate" >&2
      fail=1
    fi
  done
  echo "REDTEAM OK: $file (${#thms[@]} theorems) against $target"
done < "$here/targets.txt"

if [ "$rounds" -ne 8 ]; then
  echo "REDTEAM FAIL: expected 8 rounds in targets.txt, found $rounds" >&2
  fail=1
fi
echo "REDTEAM rounds=$rounds result=$([ $fail -eq 0 ] && echo pass || echo FAIL)"
exit $fail
