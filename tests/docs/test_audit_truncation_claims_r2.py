"""Round-2 review: the audit-truncation hedge of AXIOM_TABLE / README-draft must hold in every
document. AXIOM_TABLE says tail truncation is visible only against the anchor, which today sits
next to the log, so an attacker who rewrites both is not detected. POLICY-BRIEF and
POSITION-PAPER still state the unhedged version."""
import re
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"
FILES = [DOCS / "README-draft.md", DOCS / "AXIOM_TABLE.md", DOCS / "ASSUMPTIONS.md", DOCS / "DEVIATIONS.md"] + sorted(
    (DOCS / "vision").glob("*.md")
)
CLAIM = re.compile(r"\b(truncation|deletion|deleting|deleted)\b", re.I)
LOGWORD = re.compile(r"\b(audit|log|record)\b", re.I)
VISIBLE = re.compile(r"\b(visible|shows?|detect\w*|evident)\b", re.I)
HEDGE = re.compile(
    r"not detected|only against|next to the log|separate host|AnchorSink|planned|cannot|does not stop|not yet|needs? (an )?anchor",
    re.I,
)


def test_every_truncation_or_deletion_claim_about_the_log_carries_the_anchor_hedge():
    bad = []
    for p in FILES:
        for para in re.split(r"\n\s*\n", p.read_text(encoding="utf-8").replace("\r\n", "\n")):
            flat = " ".join(para.split())
            for sent in re.split(r"(?<=[.;])\s|\s-\s|\s\*\*", flat):
                if CLAIM.search(sent) and LOGWORD.search(sent) and VISIBLE.search(sent) and not HEDGE.search(sent):
                    bad.append(f"{p.name}: {sent[:160]}")
    assert not bad, "unhedged claim that the audit log makes truncation/deletion visible:\n" + "\n".join(bad)
