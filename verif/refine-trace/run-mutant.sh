#!/usr/bin/env bash
# Trace-validation self-test on REAL code: reintroduce RT-4 (purge deletes before it
# raises the durable mark: verif/methods-ef/mutants/m1-rt4-purge-before-mark.patch) and
# require that TLC REJECTS the recorded traces of the mutated FileSpentStore.
# Needs DOS_TLA2TOOLS. Reverts the patch on exit.
set -eo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
p=verif/methods-ef/mutants/m1-rt4-purge-before-mark.patch
git apply "$p"
trap 'git apply -R "$p"' EXIT
log="$(mktemp)"
set +e
DOS_TRACE_ONLY=C DOS_TRACE_REQUIRE=1 cargo test -p dos-lincheck --test trace_refinement --locked 2>&1 | tee "$log"
rc_c="${PIPESTATUS[0]}"
DOS_EF_ONLY=file.purge.after_delete DOS_TRACE_REQUIRE=1 cargo test -p dos-lincheck --test crash_matrix --locked 2>&1 | tee -a "$log"
rc_m="${PIPESTATUS[0]}"
set -e
fail=0
if grep -qE 'error(\[E[0-9]+\])?: (could not compile|aborting)' "$log"; then
  echo "::error::RT-4 mutant did not compile: not a valid kill"; fail=1
fi
if [ "$rc_c" -eq 0 ] || ! grep -q 'base trace not accepted: Rejected' "$log"; then
  echo "::error::RT-4 mutant: the recorded trace of the mutated store was NOT rejected"; fail=1
fi
if [ "$rc_m" -eq 0 ] || ! grep -q 'trace REJECTED by SpentStoreDurable' "$log"; then
  echo "::error::RT-4 mutant: no crash-matrix trace was rejected"; fail=1
fi
rm -f "$log"
[ "$fail" -eq 0 ] && echo "RT-4 mutant KILLED by trace validation (real store traces rejected)"
exit "$fail"
