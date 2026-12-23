#!/usr/bin/env bash
# Self-test of the formal-stack CI gate (formal-stack.yml): the same checks the workflow runs on
# Stack.lean must FAIL on a copy where one theorem's proof is replaced by `sorry`, and on a copy
# where one theorem is dropped (demoted to a def, so the expected count is no longer met). The
# unmodified file must pass. Each case asserts the exit code AND the expected message.
#   usage: bash formal/stack/selftest.sh   (from the repository root; needs `lean` on PATH)
set -eo pipefail
root="$(pwd)"
gate="$root/scripts/proof-gates/lean-axiom-gate.sh"
allow="$root/formal/axiom-allowlist.txt"
floor="$(awk '$1=="formal/stack/Stack.lean" {print $2}' "$root/formal/theorem-floors.txt")"
[[ "$floor" =~ ^[0-9]+$ ]] || { echo "SELF-TEST FAILED: no floor for Stack.lean" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail=0

# 1. a theorem's proof replaced by sorry
mkdir -p "$work/sorry"
target='theorem lenC_length : LengthAnchor lenC := fun _ _ => Iff.rfl'
[ "$(grep -cF "$target" formal/stack/Stack.lean)" = 1 ] || { echo "SELF-TEST FAILED: sorry target not found once" >&2; exit 1; }
sed "s/^theorem lenC_length : LengthAnchor lenC := fun _ _ => Iff.rfl$/theorem lenC_length : LengthAnchor lenC := sorry/" \
  formal/stack/Stack.lean > "$work/sorry/Stack.lean"
[ "$(grep -c 'LengthAnchor lenC := sorry' "$work/sorry/Stack.lean")" = 1 ] || { echo "SELF-TEST FAILED: sorry not injected" >&2; exit 1; }
rc=0; out="$(bash "$gate" --floor "$floor" --allowlist "$allow" "$work/sorry/Stack.lean" 2>&1)" || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -qE 'lenC_length.*depends on non-standard axioms .*sorryAx'; then
  echo "SELF-TEST ok: sorry in lenC_length rejected by the axiom gate (exit $rc)"
else
  echo "$out" | tail -20; echo "SELF-TEST FAILED: sorry was not rejected by the axiom gate" >&2; fail=1
fi
if grep -nE '\b(sorry|admit)\b' "$work/sorry/Stack.lean" >/dev/null; then
  echo "SELF-TEST ok: sorry in lenC_length caught by the sorry/admit grep"
else
  echo "SELF-TEST FAILED: the sorry grep missed it" >&2; fail=1
fi

# 2. a theorem dropped from the count
mkdir -p "$work/drop"
sed 's/^theorem len_not_chain : /def len_not_chain : /' formal/stack/Stack.lean > "$work/drop/Stack.lean"
[ "$(grep -c '^def len_not_chain : ' "$work/drop/Stack.lean")" = 1 ] || { echo "SELF-TEST FAILED: drop not injected" >&2; exit 1; }
rc=0; out="$(bash "$gate" --floor "$floor" --allowlist "$allow" "$work/drop/Stack.lean" 2>&1)" || rc=$?
if [ "$rc" -ne 0 ] && echo "$out" | grep -qE "below the floor of $floor"; then
  echo "SELF-TEST ok: dropped theorem rejected (below the floor of $floor, exit $rc)"
else
  echo "$out" | tail -20; echo "SELF-TEST FAILED: dropped theorem was not rejected" >&2; fail=1
fi

# 3. control: the unmodified file passes with exactly the expected count
rc=0; out="$(bash "$gate" --floor "$floor" --allowlist "$allow" formal/stack/Stack.lean 2>&1)" || rc=$?
if [ "$rc" -eq 0 ] && echo "$out" | grep -qE "PROOF-GATE OK theorems=$floor floor=$floor"; then
  echo "SELF-TEST ok: unmodified Stack.lean accepted (theorems=$floor)"
else
  echo "$out" | tail -20; echo "SELF-TEST FAILED: control Stack.lean not accepted with theorems=$floor" >&2; fail=1
fi

[ $fail -eq 0 ] && echo "SELF-TEST formal-stack: all cases behaved as expected"
exit $fail
