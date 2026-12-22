#!/usr/bin/env python3
"""Apply one named mutant to crates/dos-pep/src/gate.rs (in place, or to the path given).

Each mutant is an exact text replacement that must match EXACTLY ONCE, so a refactor of gate.rs
cannot silently turn a mutant into the identity (the script exits 2 instead). Used by both proof
jobs of .github/workflows/refine-pep.yml (Aeneas/Lean and Verus): every mutant must break BOTH.

usage: mutate.py <name> [path]      mutate.py --list
"""
import pathlib
import sys

ROW21 = """    // 21
    match p.any_revoked() {"""

# name -> list of (from, to); every `from` must occur exactly once.
MUTANTS = {
    # --- the three the task names ---
    # drop the spent check: a replay ("already spent") is granted
    "no_spent_check": [("Ok(Spend::AlreadySpent) => Err(Code::AlreadySpent),",
                        "Ok(Spend::AlreadySpent) => Ok(effective),")],
    # skip the store-down refusal: an unavailable store grants
    "skip_store_down": [("Err(StoreError::Unavailable) => Err(Code::SpentStoreUnavailable),",
                         "Err(StoreError::Unavailable) => Ok(effective),")],
    # reorder: the spend (row 25) moves before rows 21 to 24 (the token is burnt on refused calls,
    # and spent before the intent entry is durable)
    "reorder_spend_first": [
        (ROW21, "    // 25 (moved)\n    let spend = p.try_spend(expires_at);\n" + ROW21),
        ("    match p.try_spend(expires_at) {\n        Ok(Spend::First) => Ok(effective),",
         "    match spend {\n        Ok(Spend::First) => Ok(effective),"),
    ],
    # reorder: rows 15 and 16 swapped (DEFER is reported as DENY)
    "reorder_defer_deny": [
        ("""    if is_defer(effective) {
        return Err(Code::VerdictDefer);
    }
    if !permits(effective) {
        return Err(Code::VerdictDeny);
    }""", """    if !permits(effective) {
        return Err(Code::VerdictDeny);
    }
    if is_defer(effective) {
        return Err(Code::VerdictDefer);
    }"""),
    ],
    # --- the rest of the security logic ---
    "no_expiry": [("    if now >= expires_at {", "    if false && now >= expires_at {")],
    "expiry_boundary": [("    if now >= expires_at {", "    if now > expires_at {")],
    "no_verdict_deny": [("    if !permits(effective) {", "    if false && !permits(effective) {")],
    "deny_not_absorbing": [("        Verdict::Deny => Verdict::Deny,\n        Verdict::Defer => match b {",
                            "        Verdict::Deny => b,\n        Verdict::Defer => match b {")],
    "fold_skips_last": [("    while i < evaluators.len() {", "    while i + 1 < evaluators.len() {")],
    "no_revoked": [("        Some(true) => return Err(Code::Revoked),", "        Some(true) => {}")],
    "no_stale_epoch": [("            if f.epoch < m {", "            if false && f.epoch < m {")],
    "ignore_intent_failure": [("    if !p.intent(effective) {", "    if !p.intent(effective) && false {")],
    "no_limit_owed": [("    let limit_owed = is_limit(f.signed) || is_limit(authority) || any_limit;",
                       "    let limit_owed = false;")],
    "no_contain": [("    if is_contain(effective) && !f.contain_ok {",
                    "    if false && is_contain(effective) && !f.contain_ok {")],
    "clock_goes_back": [("    if high >= now { high } else { now }\n}", "    if high >= now { now } else { high }\n}")],
}


def main() -> int:
    if sys.argv[1:] == ["--list"]:
        print(" ".join(MUTANTS))
        return 0
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in MUTANTS:
        print(__doc__)
        return 2
    path = pathlib.Path(sys.argv[2] if len(sys.argv) == 3 else "crates/dos-pep/src/gate.rs")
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
