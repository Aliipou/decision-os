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

# A forbidden word is allowed when it is plainly negated or hedged right before it
# ("not aligned", "cannot be guaranteed", "no guarantee"). Python lookbehinds are fixed
# width, so each negation form is its own lookbehind.
NEG = "".join(
    rf"(?<!\b{w} )"
    for w in ("not", "no", "never", "nor", "without", "cannot be", "can not be", "not be", "can't be",
              "is not", "are not", "not a", "never be", "no claim of")
)

# Overclaim families, not a fixed list of phrases.
FORBIDDEN = [
    (NEG + r"\bcomplete\b", "complete"),
    (NEG + r"\bcompleteness\b", "completeness"),
    (r"\bAGI\b", "AGI"),
    (NEG + r"\baligned\b", "aligned (use 'contained')"),
    (NEG + r"\bguarantee(s|d|ing)?\b", "guarantee*"),
    (NEG + r"\b(cannot|can ?not|can't) be (bypassed|escaped|circumvented|evaded|defeated|broken|forged|subverted)\b",
     "cannot be bypassed/escaped"),
    (NEG + r"\bimpossible\b", "impossible"),
    (NEG + r"\bprovabl[ey]\b", "provably"),
    (NEG + r"\bmathematically\b", "mathematically proven"),
    (NEG + r"\b(fully|formally|completely|entirely|totally)\s+(formally\s+)?(verified|proved|proven|guaranteed)\b",
     "fully/formally verified (say: model checked in Lean)"),
    (NEG + r"\btamper[- ]?proof\b", "tamper-proof (say: tamper-evident)"),
    (NEG + r"\bun(breakable|hackable|bypassable)\b", "unbreakable"),
    (r"\b100\s?%", "100%"),
    (NEG + r"\b(is|are|always|completely|totally|perfectly|fully|absolutely)\s+(secure|safe)\b", "secure/safe as an absolute"),
    (NEG + r"\bbug[- ]free\b", "bug-free"),
    # "proven correct", "verified correct end to end", "proved the system secure": a proof verb
    # followed, within a few words, by an absolute quality.
    (NEG + r"\b(prov(e|ed|en|es)|verified|certified)\s+(\w+\s+){0,3}?(correct|secure|safe|sound|bug[- ]free|flawless)\b",
     "proven correct/secure (say what was checked, by what, for which model)"),
    (NEG + r"\b(fool|bullet|attack|hack|exploit)[- ]?proof\b|\b(airtight|watertight|ironclad|infallible|flawless|unfailing)\b",
     "foolproof/airtight"),
    # "no agent can escape", "nothing could bypass"
    (r"\b(no|nothing|nobody|no one)\s+(\w+\s+){0,4}?(can|could|will|may|is able to)\s+(ever\s+)?"
     r"(escape|bypass|circumvent|evade|defeat|subvert|break|forge|fool|get past)\b",
     "no X can escape (say what is enforced, and where)"),
    # "cannot fail", "will never fail", "can't be wrong"
    (r"\b(cannot|can ?not|can't|could not|couldn't|will never|never|won't|will not)\s+(ever\s+)?"
     r"(fail|err|be wrong|be compromised|go wrong|malfunction)\b(?!\s+(open|closed|to\b))",
     "cannot fail"),
]

QUOTED = re.compile(r"\"([^\"\n]{0,300}(?:\n[^\"\n]{0,300})?)\"|“([^”\n]{0,300}(?:\n[^”\n]{0,300})?)”")
SENTENCE_BREAK = re.compile(r"[^.]\.\s+[A-Z]")


def strip_quoted(text: str) -> str:
    """Remove fenced code, inline code, exempt quotations and attributed book blockquotes.

    Quotations of the book or of claims we reject may contain forbidden words. A quotation is
    exempt only if (1) it is short, wraps at most one line and contains no sentence break, so an
    unbalanced quote mark cannot swallow the prose after it, and (2) it is attributed: a book
    cite (`part-N Lx`) follows it in the same sentence or table cell, or a negation or rejection
    word ("not", "never", "reject", "avoid", ...) comes shortly before it. A quotation that the
    document itself asserts ('we say "X"') is checked like prose. A blockquote is exempt only
    when it carries a book cite (`part-N Lx`).

    Inline code is removed only when it holds no quotation mark: a quotation in backticks is
    still a quotation."""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"`([^`\n]*)`", lambda m: m.group(1) if re.search(r"[\"\u201c\u201d]", m.group(1)) else " ", text)

    def drop(m: re.Match[str]) -> str:
        inner = m.group(1) if m.group(1) is not None else m.group(2)
        if SENTENCE_BREAK.search(inner):
            return m.group(0)
        after = re.split(r"(?<=[.;])\s|\||\n\n", text[m.end() : m.end() + 160])[0]
        before = text[max(m.start() - 60, 0) : m.start()]
        cited = re.search(r"\bpart-\d,? L\d+", after) is not None
        rejected = re.search(QUOTE_REJECT, before, flags=re.I) is not None
        return " " if (cited or rejected) else m.group(0)

    text = QUOTED.sub(drop, text)
    text = re.sub(r"(?m)^>.*\bpart-\d L\d+.*$", " ", text)
    return text


# Words that, shortly before a quotation, mark it as a phrase the document does not assert.
QUOTE_REJECT = (
    r"(\b(not|never|no|nor|without|avoid\w*|reject\w*|instead of|rather than|drop\w*|replace\w*|"
    r"forbid\w*|ban\w*|retract\w*|overclaim\w*|wrong|false)\b[^.\n]{0,40}"
    r"|\b(book|author|text|he|she|they|others|critics|vendors|marketing)\s+(says?|said|calls?|called|claims?|writes?|wrote)\b[^.\n]{0,30}"
    r"|\b(the|a)\s+(word|phrase|term)\s*)$"
)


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


def without_comments(src: Path) -> str:
    body = src.read_text(encoding="utf-8")
    if src.suffix == ".lean":
        body = re.sub(r"/-.*?-/", " ", body, flags=re.S)
        return re.sub(r"--[^\n]*", " ", body)
    body = re.sub(r"/\*.*?\*/", " ", body, flags=re.S)
    return re.sub(r"//[^\n]*", " ", body)


def declared(src: Path, name: str) -> bool:
    body = without_comments(src)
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

# Real pull requests of Aliipou/decision-os on 2026-12-16 (gh pr list --state all).
# A `planned (PR #n)` marker must name an OPEN one; any `PR #n` must name a real one.
OPEN_PRS = {2, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 23, 26, 27, 28, 29}
CLOSED_OR_MERGED_PRS = {1, 3, 4, 5, 6, 20, 21, 22, 24, 25, 30, 31, 32}
PLANNED_WORKSTREAM = re.compile(r"\bplanned\b[,:;]?[^|.\n]{0,60}?\bworkstreams?\b(.{0,12})")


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
    for m in re.finditer(r"planned \(PR #(\d+)\)", text):
        if int(m.group(1)) not in OPEN_PRS:
            bad.append(f"{m.group(0)} (not an open PR)")
    for m in PLANNED_WORKSTREAM.finditer(text):
        if not re.match(r"^\s*\(?[A-G](?![A-Za-z0-9])", m.group(1)):
            bad.append(m.group(0).strip())
    for m in re.finditer(r"\bPR #(\d+)", text):
        if int(m.group(1)) not in OPEN_PRS | CLOSED_OR_MERGED_PRS:
            bad.append(f"PR #{m.group(1)} (no such PR)")
    assert not bad, f"{path.name}: planned marker without workstream A-G or an open PR: {bad}"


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
