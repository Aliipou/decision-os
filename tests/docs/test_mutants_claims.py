"""Mutant docs: overclaims and bad markers that test_claims.py should catch but does not."""
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_claims as tc  # noqa: E402


def forbidden_hits(text: str) -> list[str]:
    s = tc.strip_quoted(text)
    return [n for pat, n in tc.FORBIDDEN for _ in re.finditer(pat, s, flags=re.I)]


OVERCLAIMS = [
    "The kernel is formally guaranteed to refuse every unsafe call.",
    "The gateway cannot be bypassed.",
    "The proofs show the system is mathematically proven correct.",
    "Decision OS is guaranteed safe.",
    "It is impossible for an agent to escape the policy.",
    "The design is provably secure.",
    "The PEP is fully formally verified end to end.",
    "The audit log is tamper-proof.",
    "Every call is 100% safe.",
]


@pytest.mark.parametrize("text", OVERCLAIMS)
def test_overclaim_variants_are_flagged(text: str) -> None:
    assert forbidden_hits(text), f"overclaim not flagged: {text!r}"


def test_overclaim_after_blockquote_marker_is_flagged() -> None:
    assert forbidden_hits("> The system is fully verified and provably safe."), "blockquote hides overclaim"


def test_stray_quote_does_not_hide_following_overclaim() -> None:
    text = 'He said "hello.\nThe system is provably safe.\nLater: "bye".'
    assert forbidden_hits(text), "an unbalanced quote hid an overclaim"


def test_missing_theorem_name_is_flagged(tmp_path: Path) -> None:
    doc = tmp_path / "d.md"
    lean = tmp_path / "X.lean"
    lean.write_text("theorem real_one : True := trivial\n", encoding="utf-8")
    doc.write_text("| inv | ev |\n|---|---|\n| a | [`X.lean`](X.lean) `real_one` `ghost_thm` |\n", encoding="utf-8")
    missing = [n for s, n in tc.cited_identifiers(doc) if not tc.declared(s, n)]
    assert missing == ["ghost_thm"]


def test_theorem_in_comment_or_other_decl_is_not_counted(tmp_path: Path) -> None:
    lean = tmp_path / "X.lean"
    lean.write_text("-- theorem ghost_thm : True := trivial\n/-\ntheorem ghost2 : True := trivial\n-/\n", encoding="utf-8")
    assert not tc.declared(lean, "ghost2"), "name inside a block comment counted as declared"


@pytest.mark.parametrize(
    "marker",
    ["planned (Z9)", "planned (A, Z)", "planned (workstream Q)", "planned, workstream Q", "planned (PR #99999999)", "planned, workstream"],
)
def test_bogus_planned_marker_is_flagged_by_suite(marker: str, tmp_path: Path) -> None:
    doc = tmp_path / "d.md"
    doc.write_text(f"| h | evidence |\n|---|---|\n| row | {marker} |\n", encoding="utf-8")
    # run the suite's own checks on the mutant doc: at least one must fail
    failed = False
    for fn in (tc.test_planned_markers_name_a_workstream, tc.test_evidence_cells_have_link_or_planned):
        try:
            fn(doc)
        except AssertionError:
            failed = True
    assert failed, f"suite accepted bogus marker {marker!r}"
