"""Round-2 review: corrected version of test_equal_per_capita_quote_exists_in_book.
The round-1 test asserted the same normalised string both absent (line 57) and present (line 58),
and looked for a phrase THEORY.md no longer contains. Corrected: the phrase THEORY.md now quotes
about per-capita is in the book at the cited lines."""
import re
from pathlib import Path

BOOK = Path(r"C:\Users\admin\theory-read")
DOCS = Path(__file__).resolve().parents[2] / "docs"


def norm(s):
    s = s.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    s = re.sub(r"\s+", " ", s.lower())
    return re.sub(r"[^a-z0-9' ]", "", s)


def test_per_capita_quote_in_theory_is_in_book_at_cited_lines():
    text = (DOCS / "vision" / "THEORY.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r'"([^"]*per-capita[^"]*)"\s*\(part-4 L(\d+)-(\d+)\)', text)
    assert m, "THEORY.md no longer quotes a per-capita phrase with a part-4 cite"
    a, b = int(m.group(2)), int(m.group(3))
    lines = (BOOK / "part-4.md").read_text(encoding="utf-8").split("\n")
    w = norm(" ".join(lines[a - 3 : b + 2]))
    assert norm(m.group(1)) in w, "quoted phrase is not at the cited lines"
