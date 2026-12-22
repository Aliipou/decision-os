#!/usr/bin/env bash
# Self-test of lean-axiom-gate.sh: the gate must REJECT each bad fixture, for the expected
# reason (non-zero exit AND the expected message), and must ACCEPT the control fixture.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
gate="$here/lean-axiom-gate.sh"
fx="$here/fixtures/lean"
allow="$here/fixtures/empty-allowlist.txt"
fail=0

expect_reject() {  # fixture, expected message (regex), [extra gate flags]
  local out rc
  out="$(bash "$gate" --floor 1 --allowlist "$allow" ${3:-} "$fx/$1" 2>&1)"; rc=$?
  if [ $rc -ne 0 ] && echo "$out" | grep -qE "$2"; then
    echo "SELF-TEST ok: $1 rejected (exit $rc; matched '$2')"
  else
    echo "$out"
    echo "SELF-TEST FAILED: $1 was not rejected for '$2' (exit $rc)" >&2
    fail=1
  fi
}

expect_reject Sorry.lean            'depends on non-standard axioms .*sorryAx'
expect_reject CustomAxiom.lean      'depends on non-standard axioms .*AxiomFixture\.magic'
expect_reject NamespaceComment.lean 'depends on non-standard axioms .*Hidden\.cheat'
expect_reject NativeDecide.lean     'depends on non-standard axioms .*native_decide'
expect_reject NoTheorems.lean       '0 theorem\(s\), below the floor'
# Verifier's bypass (draft PR #41, copied unchanged): debug.skipKernelTC + run_cmd addDecl adds
# a theorem of False that collectAxioms reports as axiom-free. Rejected by the source scan,
# and, with the scan switched off, by the kernel re-check alone.
expect_reject SkipKernel.lean       'turns kernel checks off or runs meta code'
expect_reject SkipKernel.lean       'fails the kernel re-check' --no-source-scan

out="$(bash "$gate" --floor 3 --allowlist "$allow" "$fx/Good.lean" 2>&1)"; rc=$?
if [ $rc -eq 0 ] && echo "$out" | grep -q 'PROOF-GATE OK theorems=3'; then
  echo "SELF-TEST ok: Good.lean accepted (3 theorems)"
else
  echo "$out"; echo "SELF-TEST FAILED: control fixture Good.lean was not accepted" >&2; fail=1
fi
out="$(bash "$gate" --floor 4 --allowlist "$allow" "$fx/Good.lean" 2>&1)"; rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q 'below the floor of 4'; then
  echo "SELF-TEST ok: Good.lean rejected with floor 4 (floor enforced)"
else
  echo "$out"; echo "SELF-TEST FAILED: floor 4 on a 3-theorem file was not enforced" >&2; fail=1
fi

[ $fail -eq 0 ] && echo "SELF-TEST lean-axiom-gate: all fixtures behaved as expected"
exit $fail
