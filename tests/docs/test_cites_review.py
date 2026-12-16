"""Review tests: book citations must match the book text (C:\\Users\\admin\\theory-read\\part-N.md)."""
import re
from pathlib import Path

import pytest

BOOK = Path(r"C:\Users\admin\theory-read")
ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"

pytestmark = pytest.mark.skipif(not BOOK.exists(), reason="book text not available")


def lines(n: int) -> list[str]:
    return (BOOK / f"part-{n}.md").read_text(encoding="utf-8").split("\n")


def norm(s: str) -> str:
    s = s.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    s = re.sub(r"\s+", " ", s.lower())
    return re.sub(r"[^a-z0-9' ]", "", s)


def window(n: int, a: int, b: int, pad: int = 2) -> str:
    ls = lines(n)
    return norm(" ".join(ls[max(a - 1 - pad, 0) : b + pad]))


# "quote" (part-N Lx-y)  or  ("quote", part-N Lx) -- the quote is followed by its cite
QUOTE_CITE = re.compile(r"[\"\u201c]([^\"\u201d]{12,200})[\"\u201d]\s*,?\s*\(?(?:[^()\n\"]{0,12})?part-(\d) L(\d+)(?:-(\d+))?", re.S)


def all_docs() -> list[Path]:
    return [DOCS / n for n in ("ASSUMPTIONS.md", "DEVIATIONS.md", "AXIOM_TABLE.md", "README-draft.md")] + sorted(
        (DOCS / "vision").glob("*.md")
    )


def test_every_quote_is_in_the_cited_lines() -> None:
    bad = []
    for p in all_docs():
        text = p.read_text(encoding="utf-8").replace("\r\n", "\n")
        for m in QUOTE_CITE.finditer(text):
            parts = [norm(x) for x in m.group(1).split("...") if norm(x)]
            n, a = int(m.group(2)), int(m.group(3))
            b = int(m.group(4) or a)
            w = window(n, a, b)
            if not all(x.strip() in w for x in parts):
                bad.append(f"{p.name}: {m.group(1)!r} not at part-{n} L{a}-{b}")
    assert not bad, "\n".join(bad)


def test_equal_per_capita_quote_exists_in_book() -> None:
    text = (DOCS / "vision" / "THEORY.md").read_text(encoding="utf-8")
    assert '"equal per-capita access' in text
    book = norm(" ".join(lines(4)))
    assert "equal percapita access to shared wealth" not in book.replace("-", ""), "sanity"
    assert norm("equal per-capita access to shared wealth") in book, "quoted phrase is not in the book"


def test_a01_cite_supports_god_owns_every_person() -> None:
    text = (DOCS / "ASSUMPTIONS.md").read_text(encoding="utf-8")
    row = next(r for r in text.split("\n") if r.startswith("| A0.1 |"))
    cites = re.findall(r"part-(\d) L(\d+)", row)
    assert cites
    ok = any("owned by god" in window(int(n), int(l), int(l), pad=3) for n, l in cites)
    assert ok, f"no cited line of A0.1 says a human is owned by God: {cites} (the passage is part-8 L3719)"


def test_h4_cite_supports_agents_are_instruments() -> None:
    text = (DOCS / "ASSUMPTIONS.md").read_text(encoding="utf-8")
    row = next(r for r in text.split("\n") if r.startswith("| H4 |"))
    n, a, b = re.search(r"part-(\d) L(\d+)-(\d+)", row).groups()
    w = window(int(n), int(a), int(b), pad=1)
    assert re.search(r"\b(machine|machines|ai|artificial|agent|tool|instrument)\b", w), (
        f"part-{n} L{a}-{b} says nothing about agents/machines"
    )

