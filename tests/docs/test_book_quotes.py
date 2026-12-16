"""H (docs): every quotation in the governance documents is real.

For every quoted phrase of two or more words (straight or curly double quotes, or curly single
quotes; inside inline code too, since a backticked quotation is still a quotation; no length cap
within a paragraph):

- if a book cite `part-N Lx[-y][, Lz...]` follows it in the same table cell or paragraph
  (before the next quotation), every `...`-separated piece of the quote must appear in the
  cited lines (two lines of slack either side, for wrapping);
- otherwise the phrase must appear somewhere in the book, or be a listed external quotation
  whose source is named in the same document.

Skipped when the book text is not on this machine (it is not part of the repository).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

BOOK = Path(r"C:\Users\admin\theory-read")
ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"

pytestmark = pytest.mark.skipif(not (BOOK / "part-1.md").exists(), reason="book text not available")

# Quotations that are not from the book: phrase -> source that must be named in the same doc.
EXTERNAL = {
    "every man has a property in his own person": "Second Treatise",
    "enough, and as good": "Second Treatise",
}

# A quotation runs to the matching close mark within one paragraph (single line breaks allowed,
# blank lines not). Curly single quotes close only on a right quote not followed by a letter,
# so apostrophes ("don’t") do not end the quotation.
QUOTE = re.compile(
    r"[\"\u201c]((?:[^\"\u201d\n]|\n(?![ \t]*\n))+?)[\"\u201d]"
    r"|\u2018((?:[^\u2018\u2019\n]|\u2019(?=[A-Za-z])|\n(?![ \t]*\n))+?)\u2019(?![A-Za-z])"
)
OPEN = re.compile(r"[\"\u201c\u2018]")
CITE = re.compile(r"part-(\d) (L\d+(?:-\d+)?(?:, L\d+(?:-\d+)?)*)")


def norm(s: str) -> str:
    s = s.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    s = re.sub(r"\s+", " ", s.lower())
    return re.sub(r"[^a-z0-9' ]", "", s)


_LINES: dict[int, list[str]] = {}


def book_lines(n: int) -> list[str]:
    if n not in _LINES:
        _LINES[n] = (BOOK / f"part-{n}.md").read_text(encoding="utf-8").split("\n")
    return _LINES[n]


def window(n: int, a: int, b: int, pad: int = 2) -> str:
    return norm(" ".join(book_lines(n)[max(a - 1 - pad, 0) : b + pad]))


def in_book_anywhere(pieces: list[str]) -> bool:
    return any(all(p in norm(" ".join(book_lines(n))) for p in pieces) for n in range(1, 9))


def docs() -> list[Path]:
    return [DOCS / n for n in ("ASSUMPTIONS.md", "DEVIATIONS.md", "AXIOM_TABLE.md", "README-draft.md")] + sorted(
        (DOCS / "vision").glob("*.md")
    )


def quotes(path: Path) -> list[tuple[str, re.Match[str] | None]]:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    # Inline code: drop it unless it holds a quotation, which is then checked like any other.
    text = re.sub(r"`([^`\n]*)`", lambda m: m.group(1) if OPEN.search(m.group(1)) else " ", text)
    out = []
    for m in QUOTE.finditer(text):
        q = m.group(1) if m.group(1) is not None else m.group(2)
        if len(q.split()) < 2:
            continue
        after = text[m.end() : m.end() + 220]
        nxt = OPEN.search(after)
        seg = re.split(r"\n\n|\|", after[: nxt.start()] if nxt else after)[0]
        out.append((q, CITE.search(seg)))
    return out


FILES = docs()


@pytest.mark.parametrize("path", FILES, ids=[p.name for p in FILES])
def test_every_quotation_is_real(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    bad = []
    for q, cite in quotes(path):
        pieces = [norm(x).strip() for x in q.split("...") if norm(x).strip()]
        if cite:
            n = int(cite.group(1))
            ranges = [(int(a), int(b or a)) for a, b in re.findall(r"L(\d+)(?:-(\d+))?", cite.group(2))]
            if not any(all(p in window(n, a, b) for p in pieces) for a, b in ranges):
                bad.append(f"{q!r} not at {cite.group(0)}")
        elif norm(q).strip() in {norm(k) for k in EXTERNAL}:
            src = next(v for k, v in EXTERNAL.items() if norm(k) == norm(q).strip())
            if src not in text:
                bad.append(f"{q!r}: external quote without its source {src!r}")
        elif not in_book_anywhere(pieces):
            bad.append(f"{q!r}: no cite and not in the book")
    assert not bad, f"{path.name}:\n" + "\n".join(bad)


def test_quotations_are_found_at_all() -> None:
    n = sum(1 for p in FILES for q, c in quotes(p) if c)
    assert n >= 60, f"only {n} cited quotations parsed"
