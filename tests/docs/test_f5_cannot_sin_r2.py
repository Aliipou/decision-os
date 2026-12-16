"""Round-2: ASSUMPTIONS F5 puts "cannot sin" in quotation marks beside book cites
(part-5 L2142-2143, L2293-2294). test_book_quotes only checks quotations of 3+ words, so it
misses this. The phrase is not in the book at the cited lines (the book says "does not sin",
part-5 L2482, which is not cited)."""
import re
from pathlib import Path

BOOK = Path(r"C:\Users\admin\theory-read")
DOCS = Path(__file__).resolve().parents[2] / "docs"


def norm(s):
    s = s.replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r"[^a-z0-9' ]", "", re.sub(r"\s+", " ", s.lower()))


def test_f5_quoted_phrase_is_in_the_cited_lines():
    row = next(r for r in (DOCS / "ASSUMPTIONS.md").read_text(encoding="utf-8").split("\n") if r.startswith("| F5 |"))
    quoted = re.findall(r'"([^"]+)"', row)
    assert quoted, "F5 no longer quotes anything"
    lines = (BOOK / "part-5.md").read_text(encoding="utf-8").split("\n")
    cited = [(int(a), int(b or a)) for a, b in re.findall(r"L(\d+)(?:-(\d+))?", row)]
    win = norm(" ".join(" ".join(lines[max(a - 3, 0) : b + 2]) for a, b in cited))
    for q in quoted:
        assert norm(q) in win, f'quoted phrase "{q}" is not at the cited lines of part-5'
