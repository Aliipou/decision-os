#!/usr/bin/env bash
# Mutant gate for verif/methods-ef: each deliberately reintroduced bug must make its
# test FAIL. A mutant that survives (its test passes) fails this script.
# Usage: verif/methods-ef/run-mutants.sh [m1|m2|m3|m4 ...]   (default: all)
# Needs a clean tree for the patched files; each patch is reverted after its run.
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
dir=verif/methods-ef/mutants
# RUSTFLAGS replaces .cargo/config.toml's rustflags, so the fiat backend flag is repeated.
LOOM_FLAGS='--cfg loom --cfg curve25519_dalek_backend="fiat"'

run_m1() { # RT-4 purge-before-mark: crash matrix purge rows
  DOS_EF_ONLY=file.purge.after_delete cargo test -p dos-lincheck --test crash_matrix --locked
}
run_m2() { # sqlite non-atomic spend: linearizability on sqlite
  DOS_LIN_RUNS="${DOS_LIN_RUNS:-12}" cargo test -p dos-lincheck --test linearizability --locked -- sqlite_store_histories_are_linearizable
}
run_m3() { # load+store instance mark: loom
  RUSTFLAGS="$LOOM_FLAGS" cargo test -p dos-pep --test loom_pep --release --locked -- instance_mark_is_monotone
}
run_m4() { # no re-check at the raised mark: loom
  RUSTFLAGS="$LOOM_FLAGS" cargo test -p dos-pep --test loom_pep --release --locked -- recheck_at_the_raised_mark
}

declare -A patch=(
  [m1]=m1-rt4-purge-before-mark.patch
  [m2]=m2-sqlite-nonatomic-spend.patch
  [m3]=m3-pep-mark-load-store.patch
  [m4]=m4-pep-no-recheck.patch
)
which=("$@")
[ "${#which[@]}" -eq 0 ] && which=(m1 m2 m3 m4)
survived=0
for m in "${which[@]}"; do
  p="$dir/${patch[$m]}"
  echo "::group::mutant $m ($p)"
  git apply "$p"
  log="$(mktemp)"
  set +e
  "run_$m" 2>&1 | tee "$log"
  rc="${PIPESTATUS[0]}"
  set -e
  git apply -R "$p"
  if [ "$rc" -eq 0 ]; then
    echo "::error::mutant $m SURVIVED: its test passed with the bug reintroduced"
    survived=1
  elif grep -qE 'error(\[E[0-9]+\])?: (could not compile|aborting)' "$log"; then
    echo "::error::mutant $m did not compile: not a valid kill"
    survived=1
  else
    echo "mutant $m KILLED (exit $rc)"
  fi
  rm -f "$log"
  echo "::endgroup::"
done
exit "$survived"
