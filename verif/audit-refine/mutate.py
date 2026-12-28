#!/usr/bin/env python3
"""Apply one named mutant to crates/dos-audit/src/chain.rs (in place, or to the path given).

Each mutant is an exact text replacement that must match EXACTLY ONCE, so a refactor of chain.rs
cannot silently turn a mutant into the identity (the script exits 2 instead). Used by both proof
jobs of .github/workflows/refine-audit.yml (Aeneas/Lean and Verus): every mutant must break BOTH.

usage: mutate.py <name> [path]      mutate.py --list
"""
import pathlib
import sys

COVERED = "        Key::Seq | Key::PrevHash | Key::Sig | Key::Kid | Key::Other => true,"

# name -> list of (from, to); every `from` must occur exactly once.
MUTANTS = {
    # --- the three the task names ---
    # drop the prev-hash check: an entry that does not chain to its predecessor is accepted
    "drop_prev_check": [("            if !p.same(prev) {", "            if false && !p.same(prev) {")],
    # skip one field in hash_of: `seq` is no longer hashed (a moved entry keeps its hash)
    "hash_skips_seq": [(COVERED, "        Key::Seq => false,\n"
                                 "        Key::PrevHash | Key::Sig | Key::Kid | Key::Other => true,")],
    # off-by-one seq: entry n must carry seq n + 1
    "seq_off_by_one": [("            if s != index {", "            if s != index + 1 {")],
    # --- the rest of the chain logic ---
    "hash_skips_prev": [(COVERED, "        Key::PrevHash => false,\n"
                                  "        Key::Seq | Key::Sig | Key::Kid | Key::Other => true,")],
    "hash_skips_body": [(COVERED, "        Key::Other => false,\n"
                                  "        Key::Seq | Key::PrevHash | Key::Sig | Key::Kid => true,")],
    "drop_seq_check": [("            if s != index {", "            if false && s != index {")],
    "drop_hash_check": [("                if c.same(stored) || line.legacy_ok {",
                         "                if true || c.same(stored) || line.legacy_ok {")],
    "anchor_hash_ignored": [("                if a.hash.same(stored) {", "                if true || a.hash.same(stored) {")],
    "no_truncation_check": [("            if hit {\n                Ok(n)", "            if true || hit {\n                Ok(n)")],
    "walk_starts_at_one": [("    let mut i: usize = 0;\n    let mut stopped = false;",
                            "    let mut i: usize = 1;\n    let mut stopped = false;")],
    "walk_skips_last": [("    while i < lines.len() && !stopped {", "    while i + 1 < lines.len() && !stopped {")],
    # --- round 2: append, tail head and rollback poisoning (Verus; chain.rs tail_head etc.) ---
    # ignore rollback failure: a failed rollback no longer poisons the sink
    "ignore_rollback_failure": [("    poisoned || !rolled_back\n}", "    poisoned\n}")],
    # the poison flag is not checked: a poisoned sink appends again
    "poison_not_checked": [("    !poisoned\n}", "    true\n}")],
    # accept a seq gap in the tail: the last line may skip seqs after the one before it
    "tail_accepts_seq_gap": [("p.seq == u64::MAX || p.seq + 1 != t.seq ||", "p.seq == u64::MAX || p.seq + 1 > t.seq ||")],
    # skip the prev-hash check in the tail: a spliced last line is continued
    "tail_skips_prev_check": [(" || !p.hash.same(&t.prev) {", " {")],
    # off-by-one next seq: the append reuses the last seq
    "next_seq_off_by_one": [("                Ok((t.seq + 1, &t.hash))", "                Ok((t.seq, &t.hash))")],
    # off-by-one in the truncation/anchor check: the anchored entry is checked one line late
    "anchor_off_by_one": [("            if a.seq == i {\n                if a.hash.same(stored) {",
                           "            if i > 0 && a.seq == i - 1 {\n                if a.hash.same(stored) {")],
}


def main() -> int:
    if sys.argv[1:] == ["--list"]:
        print(" ".join(MUTANTS))
        return 0
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in MUTANTS:
        print(__doc__)
        return 2
    path = pathlib.Path(sys.argv[2] if len(sys.argv) == 3 else "crates/dos-audit/src/chain.rs")
    s = path.read_text(encoding="utf-8")
    for old, new in MUTANTS[sys.argv[1]]:
        n = s.count(old)
        if n != 1:
            print(f"mutant {sys.argv[1]}: pattern found {n} times (need 1): {old!r}")
            return 2
        s = s.replace(old, new)
    path.write_text(s, encoding="utf-8", newline="\n")
    print(f"mutant {sys.argv[1]} applied to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
