"""H (docs): claims discipline for the governance documents.

Checks, for docs/ASSUMPTIONS.md, docs/DEVIATIONS.md, docs/AXIOM_TABLE.md,
docs/README-draft.md and docs/vision/*.md:

1. No forbidden claim wording outside quotations and code ("complete", "AGI",
   "aligned" except "not aligned", "fully verified", "provably safe", ...).
2. Every relative markdown link resolves to an existing file.
3. Every identifier written in backticks right after a link to a .lean or .rs file, in the
   same table cell, is declared in that file (theorem/lemma/def, or fn).
4. Every cell of an "evidence" column has a link or a `planned (X)` marker.
5. Every "planned (...)" marker names workstreams A-G or an open PR.
6. The registers carry the required rows: A0 items, free will, competence, hereafter in
   ASSUMPTIONS; D1-D5 and E36-E42, each with a book line cite and a status, in DEVIATIONS;
   every ASSUMPTIONS row says how it is checked (model / code / nothing).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"


def doc_files() -> list[Path]:
    files = [DOCS / n for n in ("ASSUMPTIONS.md", "DEVIATIONS.md", "AXIOM_TABLE.md", "README-draft.md")]
    files += sorted((DOCS / "vision").glob("*.md"))
    return files


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8").replace("\r\n", "\n")


def ids(files: list[Path]) -> list[str]:
    return [str(f.relative_to(ROOT)).replace("\\", "/") for f in files]


FILES = doc_files()

FORBIDDEN = [
    (r"\bcomplete\b", "complete"),
    (r"\bcompleteness\b", "completeness"),
    (r"\bAGI\b", "AGI"),
    (r"(?<!\bnot )\baligned\b", "aligned (use 'contained')"),
    (r"\bfully (verified|proved|proven)\b", "fully verified"),
    (r"\bprovably safe\b", "provably safe"),
    (r"\bformally verified\b", "formally verified (say: model checked in Lean)"),
    (r"\bguarantees? (safety|alignment)\b", "guarantees safety"),
    (r"\bbug[- ]free\b", "bug-free"),
]


def strip_quoted(text: str) -> str:
    """Remove fenced code, inline code and quoted text (quotations of the book or of claims
    we reject are allowed to contain forbidden words)."""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"`[^`\n]*`", " ", text)
    # a quotation may wrap onto the next line, but not run on for a paragraph
    text = re.sub(r"\"[^\"]{0,400}?\"", " ", text)
    text = re.sub(r"“[^”]{0,400}?”", " ", text)
    text = re.sub(r"(?m)^>.*$", " ", text)
    return text


@pytest.mark.parametrize("path", FILES, ids=ids(FILES))
def test_no_forbidden_claim_wording(path: Path) -> None:
    text = strip_quoted(read(path))
    hits = []
    for pat, name in FORBIDDEN:
        for m in re.finditer(pat, text, flags=re.I):
            line = text.count("\n", 0, m.start()) + 1
            hits.append(f"{name} at line {line}")
    assert not hits, f"{path.name}: forbidden claim wording: {hits}"


LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


@pytest.mark.parametrize("path", FILES, ids=ids(FILES))
def test_links_resolve(path: Path) -> None:
    broken = []
    for m in LINK.finditer(read(path)):
        target = m.group(1)
        if re.match(r"^[a-z]+:", target) or target.startswith("#"):
            continue
        target = target.split("#", 1)[0]
        if not (path.parent / target).resolve().exists():
            broken.append(target)
    assert not broken, f"{path.name}: broken links: {broken}"


TOKEN = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)|`([^`]+)`")
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def table_rows(text: str) -> list[list[str]]:
    rows = []
    for line in text.split("\n"):
        s = line.strip()
        if s.startswith("|") and s.endswith("|") and not re.match(r"^\|[\s:|-]+\|$", s):
            rows.append([c.strip() for c in s.strip("|").split("|")])
    return rows


def declared(src: Path, name: str) -> bool:
    body = src.read_text(encoding="utf-8")
    if src.suffix == ".lean":
        pat = rf"(?m)^\s*(theorem|lemma|def|abbrev|structure|inductive)\s+{re.escape(name)}\b"
    else:
        pat = rf"\bfn\s+{re.escape(name)}\b"
    return re.search(pat, body) is not None


def cited_identifiers(path: Path) -> list[tuple[Path, str]]:
    out = []
    for row in table_rows(read(path)):
        for cell in row:
            current: Path | None = None
            for m in TOKEN.finditer(cell):
                if m.group(1) is not None:
                    t = (path.parent / m.group(1).split("#", 1)[0]).resolve()
                    current = t if t.suffix in (".lean", ".rs") and t.exists() else None
                elif current is not None and IDENT.match(m.group(2)):
                    out.append((current, m.group(2)))
    return out


@pytest.mark.parametrize("path", FILES, ids=ids(FILES))
def test_cited_theorems_and_tests_exist(path: Path) -> None:
    missing = [f"{src.name}:{name}" for src, name in cited_identifiers(path) if not declared(src, name)]
    assert not missing, f"{path.name}: cited but not declared: {missing}"


def test_cited_identifiers_are_found_at_all() -> None:
    """Guard against the parser silently finding nothing (a vacuous pass)."""
    n = sum(len(cited_identifiers(p)) for p in FILES)
    assert n >= 30, f"only {n} cited identifiers parsed"


PLANNED_OK = re.compile(r"planned \((?:[A-G](?:, ?[A-G])*|PR #\d+)\)")


@pytest.mark.parametrize("path", FILES, ids=ids(FILES))
def test_evidence_cells_have_link_or_planned(path: Path) -> None:
    bad = []
    lines = read(path).split("\n")
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if s.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|$", lines[i + 1].strip()):
            header = [c.strip().lower() for c in s.strip("|").split("|")]
            col = header.index("evidence") if "evidence" in header else None
            j = i + 2
            while j < len(lines) and lines[j].strip().startswith("|"):
                if col is not None:
                    cells = [c.strip() for c in lines[j].strip().strip("|").split("|")]
                    cell = cells[col] if col < len(cells) else ""
                    if not (LINK.search(cell) or PLANNED_OK.search(cell)):
                        bad.append(f"line {j + 1}: {cell!r}")
                j += 1
            i = j
        else:
            i += 1
    assert not bad, f"{path.name}: evidence cell without link or planned (X): {bad}"


@pytest.mark.parametrize("path", FILES, ids=ids(FILES))
def test_planned_markers_name_a_workstream(path: Path) -> None:
    text = re.sub(r"`[^`\n]*`", " ", read(path))
    bad = [m.group(0) for m in re.finditer(r"planned \([^)]*\)", text) if not PLANNED_OK.fullmatch(m.group(0))]
    assert not bad, f"{path.name}: planned marker without workstream A-G or PR: {bad}"


def test_assumptions_register_has_required_rows() -> None:
    text = read(DOCS / "ASSUMPTIONS.md")
    for rid in ["A0.1", "A0.2", "A0.3", "A0.4", "A0.5", "A0.6", "H1", "H2", "H3", "H4", "R1", "F1", "E2", "E3"]:
        assert f"| {rid} |" in text, f"missing assumption row {rid}"
    low = text.lower()
    for topic in ["uninterpreted", "free-willing", "competent to review a defer", "hereafter", "no kernel symbol"]:
        assert topic in low or topic.replace("no kernel symbol", "no god") in low, f"missing topic {topic}"


def test_every_assumption_row_says_how_it_is_checked() -> None:
    rows = table_rows(read(DOCS / "ASSUMPTIONS.md"))
    checked = 0
    header: list[str] | None = None
    for row in rows:
        low = [c.lower() for c in row]
        if "how checked" in low:
            header = low
            continue
        if header is None or not re.match(r"^[A-Z]\d", row[0]):
            continue
        cell = row[header.index("how checked")].lower()
        assert re.match(r"^(model|code|nothing)\b", cell), f"row {row[0]}: how-checked cell {cell!r}"
        checked += 1
    assert checked >= 30, f"only {checked} assumption rows checked"


def test_deviations_have_cites_and_status() -> None:
    rows = table_rows(read(DOCS / "DEVIATIONS.md"))
    seen = {}
    for row in rows:
        m = re.match(r"^(D[1-5]|E3[6-9]|E4[0-2])\b", row[0])
        if m:
            seen[m.group(1)] = " | ".join(row)
    want = [f"D{i}" for i in range(1, 6)] + [f"E{i}" for i in range(36, 43)]
    assert sorted(seen) == sorted(want), f"rows found: {sorted(seen)}"
    for rid, line in seen.items():
        assert re.search(r"part-\d L\d+", line) or re.search(r"\bsee D[1-5]\b", line), f"{rid}: no book line cite"
        assert re.search(r"\b(owner-accepted|provisional)\b", line), f"{rid}: no status"
