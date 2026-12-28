"""Reviewer tests: each must FAIL (gate exits 0) on the current gate. They assert the gate rejects.
Static tests use --fast-fail (no Lean). Full tests (names *_full) also run Lean."""
import shutil, subprocess, sys, tempfile, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GATE = REPO / "scripts" / "entrenched_gate.py"
CORE = "formal/core-v2"


def gate(mutate, fast=True):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "repo"
        shutil.copytree(REPO / CORE, root / CORE)
        mutate(root / CORE)
        cmd = [sys.executable, str(GATE), "--root", str(root), "check"] + (["--fast-fail"] if fast else [])
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout + p.stderr


def edit(p, old, new):
    t = p.read_text(encoding="utf-8")
    assert t.count(old) == 1, old
    p.write_text(t.replace(old, new), encoding="utf-8", newline="\n")


def before_end_amend(core, add):
    f = core / "Amendment.lean"
    s = f.read_text(encoding="utf-8")
    i = s.rindex("\nend Amend")
    f.write_text(s[:i] + "\n" + add + s[i:], encoding="utf-8", newline="\n")


class T(unittest.TestCase):
    def test_string_decoy_hides_entrenched_change(self):
        # Lean sees a string literal; the gate sees a column-0 `def minNotice` and hashes that
        def m(core):
            edit(core / "Amendment.lean", "def minNotice : Int := 604800", "def minNotice : Int := 0")
            before_end_amend(core, 'def decoy : String := "\ndef minNotice : Int := 604800\n"')
        code, out = gate(m)
        self.assertNotEqual(code, 0, "gate accepted minNotice := 0\n" + out)

    def test_instance_changes_entrenched_meaning_no_text_change(self):
        # a column-0 `local instance` before an entrenched def changes what 604800 means
        def m(core):
            edit(core / "Amendment.lean", "def minNotice : Int := 604800",
                 "local instance : OfNat Int 604800 := ⟨0⟩\n\ndef minNotice : Int := 604800")
        code, out = gate(m)
        self.assertNotEqual(code, 0, "gate accepted an OfNat override\n" + out)

    def test_string_opens_block_comment_hides_axiom(self):
        def m(core):
            before_end_amend(core, 'def s1 : String := "/-"\naxiom evil : False\ndef s2 : String := "-/"')
        code, out = gate(m)
        self.assertNotEqual(code, 0, "gate accepted a hidden axiom\n" + out)

    def test_indented_axiom(self):
        def m(core):
            before_end_amend(core, '  axiom evil : False')
        code, out = gate(m)
        self.assertNotEqual(code, 0, "gate accepted an indented axiom\n" + out)

    def test_attribute_with_bracket_in_string_hides_axiom(self):
        def m(core):
            before_end_amend(core, '@[deprecated "a]b"] axiom evil : False')
        code, out = gate(m)
        self.assertNotEqual(code, 0, "gate accepted an axiom with odd attribute\n" + out)

    def test_attribute_extern_command(self):
        def m(core):
            before_end_amend(core, 'def f (n : Nat) : Nat := n\nattribute [extern "c_f"] f')
        code, out = gate(m)
        self.assertNotEqual(code, 0, "gate accepted attribute [extern]\n" + out)

    def test_string_decoy_full(self):
        def m(core):
            edit(core / "Amendment.lean", "def minNotice : Int := 604800", "def minNotice : Int := 0")
            before_end_amend(core, 'def decoy : String := "\ndef minNotice : Int := 604800\n"')
        code, out = gate(m, fast=False)
        self.assertNotEqual(code, 0, "FULL gate (with Lean) accepted minNotice := 0\n" + out[-800:])

    def test_instance_full(self):
        def m(core):
            edit(core / "Amendment.lean", "def minNotice : Int := 604800",
                 "local instance : OfNat Int 604800 := ⟨0⟩\n\ndef minNotice : Int := 604800")
        code, out = gate(m, fast=False)
        self.assertNotEqual(code, 0, "FULL gate accepted OfNat override\n" + out[-800:])


if __name__ == "__main__":
    unittest.main()
