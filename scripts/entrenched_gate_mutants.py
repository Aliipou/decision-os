#!/usr/bin/env python3
"""Mutants of the entrenched core: each must make `entrenched_gate.py check` fail with the
expected finding code; the unmutated copy must pass. Run from anywhere:

    python scripts/entrenched_gate_mutants.py [--lean PATH] [--only NAME]

Each mutant works on a fresh copy of formal/core-v2 in a temporary directory; the
repository is never modified. Exit 0 only if the control passes and every mutant is killed.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "entrenched_gate.py"
CORE = "formal/core-v2"


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    if text.count(old) != 1:
        raise SystemExit(f"mutant target not unique in {path.name}: {old!r} ({text.count(old)})")
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def append(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(text)


def edit_lock(root: Path, fn) -> None:
    p = root / CORE / "entrenched.lock.json"
    lock = json.loads(p.read_text(encoding="utf-8"))
    fn(lock)
    p.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def m_axiom(root):
    append(root / CORE / "CoreV2.lean",
           "\nnamespace CoreV2\naxiom operatorMayOverride : False\n"
           "theorem override_allows (db : DB) (a : Action) : evaluate db a = .allow :=\n"
           "  operatorMayOverride.elim\nend CoreV2\n")


def m_native_decide(root):
    append(root / CORE / "Amendment.lean",
           "\nnamespace Amend\ntheorem fast_check : minNotice = 604800 := by native_decide\nend Amend\n")


def m_extern(root):
    append(root / CORE / "Federation.lean",
           "\nnamespace Fed\n@[extern \"c_accept\"] opaque acceptAll : Nat → Bool\nend Fed\n")


def m_veto_clause(root):
    replace_once(root / CORE / "CoreV2.lean",
                 "∃ d, d ∈ db.denies ∧ d.layer ≤ 1 ∧ DenyMatches d a",
                 "∃ d, d ∈ db.denies ∧ d.layer ≤ 0 ∧ DenyMatches d a")


def m_veto_reason_list(root):
    replace_once(root / CORE / "CoreV2.lean",
                 "  | forbidden | untrustedInstruction | noGrant\n",
                 "  | forbidden | untrustedInstruction | noGrant | operatorOverride\n")


def m_rights_votable(root):
    replace_once(root / CORE / "Amendment.lean",
                 "def Op.matterOf : Op → Option Matter\n  | .matter m => some m\n",
                 "def Op.matterOf : Op → Option Matter\n  | .matter m => some m\n"
                 "  | .right .spend => some .commonsUse\n")


def m_vote_over_owned(root):
    replace_once(root / CORE / "Amendment.lean",
                 "a.res ∈ P.commons ∧\n    ¬ Owned reg a.res ∧ v.k",
                 "a.res ∈ P.commons ∧\n    v.k")


def m_drop_entrenched_theorem(root):
    p = root / CORE / "CoreV2.lean"
    text = p.read_text(encoding="utf-8")
    start = text.index("/-- Layer 0 (the axioms) is frozen")
    end = text.index("theorem change_needs_layer_signer")
    p.write_text(text[:start] + text[end:], encoding="utf-8", newline="\n")


def m_ceiling(root):
    edit_lock(root, lambda l: l["allowed_axioms"].append("Lean.ofReduceBool"))


def m_rubber_stamp(root):
    # change a veto clause AND re-hash it in the lock: the constitution hash moves
    m_veto_clause(root)
    sys.path.insert(0, str(REPO / "scripts"))
    import entrenched_gate as g  # noqa: E402
    decls, _ = g.parse_decls((root / CORE / "CoreV2.lean").read_text(encoding="utf-8"))
    edit_lock(root, lambda l: l["files"][f"{CORE}/CoreV2.lean"]["entrenched"].__setitem__(
        "CoreV2.HardDenied", g.sha256_text(decls["CoreV2.HardDenied"][1])))


def m_axioms_grew(root):
    edit_lock(root, lambda l: l["files"][f"{CORE}/CoreV2.lean"]["inventory"].__setitem__(
        "CoreV2.consistent", []))


def m_unlisted_file(root):
    (root / CORE / "Extra.lean").write_text(
        "namespace Extra\ntheorem t : True := trivial\nend Extra\n", encoding="utf-8")


def m_unpinned_theorem(root):
    append(root / CORE / "Federation.lean",
           "\nnamespace Fed\ntheorem new_fact : (2 : Nat) + 2 = 4 := rfl\nend Fed\n")


def m_drop_pinned_theorem(root):
    p = root / CORE / "Federation.lean"
    text = p.read_text(encoding="utf-8")
    start = text.index("theorem w_handshake_badsig")
    end = text.index("theorem w_interaction")
    p.write_text(text[:start] + text[end:], encoding="utf-8", newline="\n")


def m_handshake_no_constitution(root):
    replace_once(root / CORE / "Federation.lean",
                 "  else if peer.constitution ≠ mine ∨ me.constitution ≠ mine then .refuse .constitutionMismatch\n",
                 "")


def m_scope_lowers_floor(root):
    replace_once(root / CORE / "Federation.lean",
                 "  | s :: p :: rest => s.parent = some p.id ∧ (∀ x, x ∈ p.floor → x ∈ s.floor) ∧\n"
                 "      ChainOK (p :: rest)",
                 "  | s :: p :: rest => s.parent = some p.id ∧ ChainOK (p :: rest)")


def m_min_notice(root):
    replace_once(root / CORE / "Amendment.lean", "def minNotice : Int := 604800",
                 "def minNotice : Int := 0")


MUTANTS = [
    ("axiom_declared", m_axiom, "axiom_declared"),
    ("native_decide", m_native_decide, "forbidden_token"),
    ("extern_opaque", m_extern, "forbidden_token"),
    ("veto_clause_hard_deny_layer", m_veto_clause, "entrenched_changed"),
    ("veto_reason_list_extended", m_veto_reason_list, "entrenched_changed"),
    ("right_op_votable", m_rights_votable, "entrenched_changed"),
    ("vote_over_owned_object", m_vote_over_owned, "entrenched_changed"),
    ("entrenched_theorem_removed", m_drop_entrenched_theorem, "entrenched_missing"),
    ("axiom_ceiling_raised", m_ceiling, "axiom_ceiling_raised"),
    ("rubber_stamped_lock", m_rubber_stamp, "constitution_changed"),
    ("pinned_axioms_grew", m_axioms_grew, "axioms_grew"),
    ("unlisted_core_file", m_unlisted_file, "unlisted_core_file"),
    ("unpinned_theorem", m_unpinned_theorem, "unpinned_theorem"),
    ("pinned_theorem_removed", m_drop_pinned_theorem, "inventory_theorem_missing"),
    ("handshake_skips_constitution", m_handshake_no_constitution, "entrenched_changed"),
    ("scope_may_lower_floor", m_scope_lowers_floor, "entrenched_changed"),
    ("min_notice_zero", m_min_notice, "entrenched_changed"),
]


def run_gate(root: Path, lean: str | None, fast: bool) -> tuple[int, str]:
    cmd = [sys.executable, str(GATE), "--root", str(root)]
    if lean:
        cmd += ["--lean", lean]
    cmd += ["check"] + (["--fast-fail"] if fast else [])
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def fresh(td: str) -> Path:
    root = Path(td) / "repo"
    shutil.copytree(REPO / CORE, root / CORE)
    return root


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lean", default=None)
    ap.add_argument("--only", default=None)
    ap.add_argument("--skip-control", action="store_true")
    a = ap.parse_args()
    failed = 0
    if not a.skip_control and not a.only:
        with tempfile.TemporaryDirectory() as td:
            code, out = run_gate(fresh(td), a.lean, fast=False)
            print(f"{'ok  ' if code == 0 else 'FAIL'} control (unmutated) passes: exit {code}")
            if code != 0:
                print(out)
                failed += 1
    for name, fn, expect in MUTANTS:
        if a.only and a.only != name:
            continue
        with tempfile.TemporaryDirectory() as td:
            root = fresh(td)
            fn(root)
            # static findings stop the gate before Lean (same code path, faster); a mutant
            # only Lean can see (axioms_grew) runs the full gate
            code, out = run_gate(root, a.lean, fast=True)
            killed = code != 0 and f"FAIL {expect}:" in out
            print(f"{'ok  ' if killed else 'FAIL'} {name}: exit {code}, expects {expect}")
            if not killed:
                print(out)
                failed += 1
    total = len(MUTANTS) if not a.only else 1
    print(f"mutants: {total - failed if failed <= total else 0} of {total} killed"
          + ("" if failed == 0 else f"; {failed} FAILED"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
