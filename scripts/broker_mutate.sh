#!/usr/bin/env bash
# Apply one named mutant of the broker in place (refine/broker, formal/broker-core/README.md).
# Every replacement must match exactly once, so a refactor cannot silently turn a mutant
# into the identity.
set -euo pipefail
core=crates/dos-broker/src/pure.rs
io=crates/dos-broker/src/control.rs
sub() { # file from to
  "${PY:-python3}" - "$1" "$2" "$3" <<'PY'
import sys
p, a, b = sys.argv[1:4]
s = open(p, encoding="utf-8").read()
n = s.count(a)
if n != 1:
    sys.exit(f"mutant pattern found {n} times (need 1) in {p}: {a!r}")
open(p, "w", encoding="utf-8").write(s.replace(a, b))
PY
}
case "${1:?mutant name}" in
  # Core (killed by Verus and Kani): an unknown tool is forwarded.
  unknown_to_forward) sub "$core" 'return Disposition::Defer;' 'return Disposition::Forward;' ;;
  # Core: only the two heads are compared, no ancestor walk.
  no_ancestor_walk) sub "$core" 'if chain_contains(root, h) || chain_contains(home, r0) {' 'if same(r0, h) {' ;;
  # Core: identity compared on one field only (the file index, not the volume).
  identity_index_only) sub "$core" 'a.vol == b.vol && a.idx == b.idx' 'a.idx == b.idx' ;;
  # I/O (killed by the RT spelling test on Windows): identities are hashes of the
  # canonical path TEXT, and UNC paths are accepted -- the pre-fix S1 comparison.
  path_text_compare)
    sub "$io" 'Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}' '_ => {}'
    sub "$io" '.map(|a| id_of_path(a, code))' '.map(|a| { use std::hash::{Hash, Hasher}; let _ = code; let mut h = std::collections::hash_map::DefaultHasher::new(); a.hash(&mut h); Ok::<Id, BrokerError>(Id { vol: 0, idx: h.finish() }) })'
    sub "$io" 'if !root.is(handle) {' 'if false && !root.is(handle) {'
    ;;
  *) echo "unknown mutant $1" >&2; exit 2 ;;
esac
git --no-pager diff --stat