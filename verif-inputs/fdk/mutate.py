#!/usr/bin/env python3
"""Apply one named mutant of the legitimacy layer to the tree at ROOT (status/refine-fdk.md).

Usage: python3 mutate.py <name> [ROOT]     (ROOT defaults to the repo root)
       python3 mutate.py --list
Each mutant is ONE exact replacement in shipped code; the pattern must occur exactly once, or the
script fails (so a refactor cannot silently turn a mutant into a no-op). CI requires every mutant
to break BOTH the Lean refinement proof (Aeneas) and the Verus proof.
"""
import pathlib
import sys

LEGIT = "crates/dos-consent/src/legit.rs"
VERDICT = "crates/dos-core/src/verdict.rs"

MUTANTS = {
    # DENY made overridable: a person's valid consent cancels their own signed waiver.
    "deny_overridable": (LEGIT,
        "            PersonScan::Read(rs) => {\n                if has_inalienable(rs) {\n                    true\n                } else {\n                    any_inalienable(tl)",
        "            PersonScan::Read(rs) => {\n                if has_inalienable(rs) && !has_valid(rs) {\n                    true\n                } else {\n                    any_inalienable(tl)"),
    # The record-level waiver rule (E-B7) dropped: only an inalienable ACTION is DENY.
    "drop_waiver": (LEGIT,
        "    if any_inalienable(persons) {\n        return GateOutcome::DenyInalienable;\n    }\n",
        ""),
    # Stale before the waiver (the pre-E-B7 order): an unreadable source hides a signed waiver.
    "flip_stale_order": (LEGIT,
        "    if any_inalienable(persons) {\n        return GateOutcome::DenyInalienable;\n    }\n    if !current || any_stale(persons) {\n        return GateOutcome::DeferStale;\n    }\n",
        "    if !current || any_stale(persons) {\n        return GateOutcome::DeferStale;\n    }\n    if any_inalienable(persons) {\n        return GateOutcome::DenyInalienable;\n    }\n"),
    # A signed waiver classified as an ordinary refusal (DEFER instead of DENY).
    "waiver_misclassified": (LEGIT,
        "        Refusal::InalienableRight => RecClass::Inalienable,\n",
        "        Refusal::InalienableRight => RecClass::Other,\n"),
    # DENY no longer absorbing in the verdict lattice (E2E-15): Deny ranked with Defer.
    "meet_deny_rank": (VERDICT,
        "            Verdict::Defer => 3,\n            Verdict::Deny => 4,\n        }\n    }\n}",
        "            Verdict::Defer => 3,\n            Verdict::Deny => 3,\n        }\n    }\n}"),
    # E-F3-1 regression: the reason is the FIRST failing person's again (order-dependent).
    "missing_reason_first": (LEGIT,
        "                    match missing_reason(tl) {\n                        Missing::Disavowed => Missing::Disavowed,\n                        _ => Missing::Missing,\n                    }",
        "                    Missing::Missing"),
    # The record judge forgets that a consent not terminable at will touches an inalienable right.
    "judge_drop_not_terminable": (LEGIT,
        "    if f.inalienable_class || !f.at_will || waives {",
        "    if f.inalienable_class || waives {"),
    # The record judge ignores a covering disavowal.
    "judge_ignore_disavowal": (LEGIT,
        "            if d.received <= now && scope {\n                return Some(Refusal::ConsentDisavowed);",
        "            if d.received <= now && scope {\n                return None;"),
    # The per-act term cap is one millisecond too long.
    "judge_act_cap_off_by_one": (LEGIT,
        "        len_within(since, upto, 86_400_000) && max_uses == 1",
        "        len_within(since, upto, 86_400_001) && max_uses == 1"),
}


def main() -> int:
    if sys.argv[1:] == ["--list"]:
        print(" ".join(MUTANTS))
        return 0
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in MUTANTS:
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[2] if len(sys.argv) == 3 else pathlib.Path(__file__).resolve().parents[2])
    rel, old, new = MUTANTS[sys.argv[1]]
    path = root / rel
    src = path.read_text(encoding="utf-8")
    n = src.count(old)
    if n != 1:
        print(f"mutant {sys.argv[1]}: pattern occurs {n} times in {rel} (need exactly 1)", file=sys.stderr)
        return 1
    path.write_text(src.replace(old, new), encoding="utf-8", newline="\n")
    print(f"mutant {sys.argv[1]}: applied to {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
