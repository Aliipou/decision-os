#!/usr/bin/env bash
# Apalache gate for formal/persistence/SpentStore.tla.
#
#   scripts/apalache/run.sh <path-to-apalache-mc> [bounded-length]
#
# Every check states its expected outcome. A check expected to hold passes only on
# exit 0 AND the line "The outcome is: NoError". A check expected to fail (witness
# queries and violated-invariant fixtures) passes only on exit 12 AND
# "The outcome is: Error". Anything else (type error, parse error, crash, timeout,
# a fixture that did not actually change the model) fails the gate.
set -uo pipefail

APA="${1:?usage: run.sh <apalache-mc> [length]}"
LEN="${2:-12}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SPEC_DIR="$ROOT/formal/persistence"
SPEC="SpentStore.tla"
WORK="$(mktemp -d)"
LOGS="${APALACHE_LOGS:-$ROOT/apalache-logs}"
mkdir -p "$LOGS"
fail=0
results=()

run() { # name expect(hold|fail) dir spec args...
  local name="$1" expect="$2" dir="$3" spec="$4"; shift 4
  local log="$LOGS/$name.log" rc
  echo "::group::$name (expect: $expect)"
  ( cd "$dir" && "$APA" check --out-dir="$WORK/out-$name" "$@" "$spec" ) >"$log" 2>&1
  rc=$?
  grep -E "The outcome is|Checker reports|EXITCODE|violated|rror" "$log" | tail -8
  echo "::endgroup::"
  local ok=0
  if [ "$expect" = hold ]; then
    [ "$rc" -eq 0 ] && grep -q "The outcome is: NoError" "$log" && ok=1
  else
    [ "$rc" -eq 12 ] && grep -q "The outcome is: Error" "$log" && ok=1
  fi
  if [ "$ok" -eq 1 ]; then
    results+=("PASS  $name (expected $expect, exit $rc)")
  else
    results+=("FAIL  $name (expected $expect, exit $rc)  -> $log")
    fail=1
  fi
}

# Make a violated-invariant fixture: a copy of the model with one guard removed.
# The sed expression must change the file, or the fixture would silently be the
# correct model and "expected fail" could never be observed for the right reason.
mutant() { # name sed-expr
  local d="$WORK/fixture-$1"
  mkdir -p "$d"
  sed -e "$2" "$SPEC_DIR/$SPEC" >"$d/$SPEC"
  if cmp -s "$SPEC_DIR/$SPEC" "$d/$SPEC"; then
    echo "fixture $1: sed expression did not change the model" >&2
    results+=("FAIL  fixture-$1 (no-op mutation)")
    fail=1
  fi
  FIX_DIR="$d"
}

M="--init=Init --next=Next"

# 1. Bounded symbolic check of SpendOnce, every trace of LEN steps.
run bounded hold "$SPEC_DIR" "$SPEC" $M --inv=SpendOnce --length="$LEN"

# 2. Inductive invariant: base, step, and IndInv => SpendOnce. Unbounded.
run inductive-base hold "$SPEC_DIR" "$SPEC" $M --inv=IndInv --length=0
run inductive-step hold "$SPEC_DIR" "$SPEC" --init=IndInv --next=Next --inv=IndInv --length=1
run inductive-implies-safety hold "$SPEC_DIR" "$SPEC" --init=IndInv --next=Next --inv=SpendOnce --length=0

# 3. Non-vacuity: each witness invariant must be VIOLATED.
run witness-released fail "$SPEC_DIR" "$SPEC" $M --inv=NeverReleased --length=4
run witness-refused-after-spend fail "$SPEC_DIR" "$SPEC" $M --inv=NeverRefusedAfterSpend --length=6

# 4. Self-test fixtures: each broken model must be caught.
mutant purge-unguarded 's/^PurgeGuard == .*/PurgeGuard == TRUE/'
run fixture-purge-unguarded-bounded fail "$FIX_DIR" "$SPEC" $M --inv=SpendOnce --length="$LEN"
run fixture-purge-unguarded-inductive fail "$FIX_DIR" "$SPEC" --init=IndInv --next=Next --inv=IndInv --length=1
mutant nondurable 's/^\(  \/\\ row.\) = row$/\1 = ABSENT/'
run fixture-nondurable-bounded fail "$FIX_DIR" "$SPEC" $M --inv=SpendOnce --length="$LEN"

echo
echo "== Apalache gate summary (length=$LEN)"
printf '%s\n' "${results[@]}"
if [ "${#results[@]}" -ne 9 ]; then
  echo "expected 9 results, got ${#results[@]}" >&2
  fail=1
fi
exit "$fail"
