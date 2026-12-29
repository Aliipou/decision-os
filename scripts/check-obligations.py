#!/usr/bin/env python3
"""Proof-obligation registry checker for assurance/obligations.toml.

The registry is the machine form of assurance/PROOF_OBLIGATIONS.md (which is GENERATED from it).
This script fails (exit 1) when the registry and the repository disagree:

  1. schema: unknown/missing fields, bad level or status, duplicate ids, not exactly 15
     priorities, a priority on a row that is not OPEN/PARTIAL/FALSIFIED/ASSUMED;
  2. theorem: an evidence entry names a theorem in a file of THIS checkout (ref = "HEAD") and
     the file (comments and strings stripped) declares no such name. This is checked for rows
     of every status. A PROVED / REFINED row needs at least one such checkable local theorem,
     or evidence on another ref/repo, which is checked with --remote;
  3. sha: an evidence entry with a `blob` whose file's git blob id (CRLF normalised to LF)
     no longer matches;
  4. markers: a `sorry`, `admit`, `axiom`, Rocq `Admitted`/`Axiom`/`Parameter`/`Hypothesis`,
     TLA+ `ASSUME`, Verus `#[verifier::external*]` / `assume_specification` / `assume(`,
     `kani::stub`, `kani::assume` or `#[ignore` found under formal/, crates/, oracle/, verif/
     (comments and strings stripped) with no row whose `marker` covers it, or a marker row
     whose marker is gone or whose count changed;
  5. render: assurance/PROOF_OBLIGATIONS.md differs from what this script renders.

Usage:
  check-obligations.py                 check this checkout (exit 0 = consistent)
  check-obligations.py --write         re-render PROOF_OBLIGATIONS.md, then check
  check-obligations.py --remote        also check evidence and markers on other refs and repos
                                       (refs must be fetched; other repos via --repo NAME=PATH)
  check-obligations.py --list-markers  print every marker found (to write rows)
  check-obligations.py --self-test     planted cases; exit 0 only if every case behaves
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

LEVELS = {
    "L0": "theory and axioms",
    "L1": "stack model F1",
    "L2": "per-layer models",
    "L3": "code refinement per layer",
    "L4": "links between layers at real call sites",
    "L5": "protocol and crypto",
    "L6": "deployment, environment and verification toolchain",
    "L7": "concurrency and crash",
}
STATUSES = ["PROVED", "REFINED", "MODEL-ONLY", "TESTED", "PARTIAL", "ASSUMED", "OPEN", "FALSIFIED"]
ROW_FIELDS = {
    "id": True, "statement": True, "level": True, "layer": True, "status": True,
    "evidence": False, "ci": False, "proof_sha": False, "shipped_sha": False,
    "falsify": True, "next": True, "owner": False, "sources": False, "marker": False,
    "priority": False, "note": False,
}
EV_FIELDS = {"file", "theorem", "repo", "ref", "blob", "note"}
MARKER_FIELDS = {"file", "kind", "name", "count", "repo", "ref"}
SCAN_ROOTS = ("formal", "crates", "oracle", "verif")
SKIP_PARTS = {"target", ".lake", "node_modules", ".git"}
REG = Path("assurance/obligations.toml")
DOC = Path("assurance/PROOF_OBLIGATIONS.md")

# ---------------------------------------------------------------- comment/string stripping


def strip_lean(src: str) -> str:
    out, i, n, depth = [], 0, len(src), 0
    while i < n:
        if depth:
            if src.startswith("/-", i):
                depth += 1; i += 2; continue
            if src.startswith("-/", i):
                depth -= 1; i += 2; continue
            out.append("\n" if src[i] == "\n" else " "); i += 1; continue
        if src.startswith("/-", i):
            depth = 1; i += 2; continue
        if src.startswith("--", i):
            j = src.find("\n", i); i = n if j < 0 else j; continue
        if src[i] == "'":
            m = re.match(r"'(?:\\.|[^\\'\n])'", src[i:i + 6])
            if m and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
                out.append("' '"); i += m.end(); continue
        if src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append('""' + "\n" * src[i:j + 1].count("\n")); i = j + 1; continue
        out.append(src[i]); i += 1
    return "".join(out)


def strip_rocq(src: str) -> str:
    out, i, n, depth = [], 0, len(src), 0
    while i < n:
        if src.startswith("(*", i):
            depth += 1; i += 2; continue
        if depth and src.startswith("*)", i):
            depth -= 1; i += 2; continue
        if depth:
            out.append("\n" if src[i] == "\n" else " "); i += 1; continue
        if src[i] == '"':
            j = src.find('"', i + 1)
            seg = src[i:(n if j < 0 else j + 1)]
            out.append('""' + "\n" * seg.count("\n")); i = n if j < 0 else j + 1; continue
        out.append(src[i]); i += 1
    return "".join(out)


def strip_c_like(src: str) -> str:
    """Rust: // and /* */ comments, "..." and r#"..."# strings, char literals."""
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i); i = n if j < 0 else j; continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2); seg = src[i:(n if j < 0 else j + 2)]
            out.append("\n" * seg.count("\n")); i = n if j < 0 else j + 2; continue
        if src[i] == "'":
            # char literal 'x', '\x', '\u{..}'; a lifetime ('a) is left alone
            m = re.match(r"'(?:\\u\{[0-9a-fA-F]+\}|\\.|[^\\'\n])'", src[i:i + 12])
            if m:
                out.append("' '"); i += m.end(); continue
        if src[i] == "r" and re.match(r'r#*"', src[i:i + 8]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            hashes = len(re.match(r'r(#*)"', src[i:]).group(1))
            end = '"' + "#" * hashes
            j = src.find(end, i + 2 + hashes)
            seg = src[i:(n if j < 0 else j + len(end))]
            out.append('""' + "\n" * seg.count("\n")); i = n if j < 0 else j + len(end); continue
        if src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append('""' + "\n" * src[i:j + 1].count("\n")); i = j + 1; continue
        out.append(src[i]); i += 1
    return "".join(out)


def strip_tla(src: str) -> str:
    out, i, n, depth = [], 0, len(src), 0
    while i < n:
        if src.startswith("(*", i):
            depth += 1; i += 2; continue
        if depth and src.startswith("*)", i):
            depth -= 1; i += 2; continue
        if depth:
            out.append("\n" if src[i] == "\n" else " "); i += 1; continue
        if src.startswith("\\*", i):
            j = src.find("\n", i); i = n if j < 0 else j; continue
        out.append(src[i]); i += 1
    return "".join(out)


def strip_for(rel: str, text: str) -> str:
    if rel.endswith((".lean", ".lean.in")):
        return strip_lean(text)
    if rel.endswith(".v"):
        return strip_rocq(text)
    if rel.endswith(".tla"):
        return strip_tla(text)
    if rel.endswith(".rs"):
        return strip_c_like(text)
    return text

# ---------------------------------------------------------------- markers


LEAN_RX = [
    ("sorry", re.compile(r"\bsorry\b"), None),
    ("admit", re.compile(r"\badmit\b"), None),
    ("axiom", re.compile(r"^[ \t]*(?:@\[[^\]]*\][ \t]*)?(?:(?:private|protected|noncomputable|unsafe)[ \t]+)*axiom[ \t]+([^\s:({\[]+)", re.M), 1),
]
ROCQ_RX = [
    ("admit", re.compile(r"\b(?:Admitted|admit)\s*\."), None),
    ("axiom", re.compile(r"^\s*(?:Local\s+|Global\s+)?(?:Axiom|Axioms|Conjecture)\s+([^\s:]+)", re.M), 1),
    ("parameter", re.compile(r"^\s*(?:Local\s+|Global\s+)?(?:Parameter|Parameters|Hypothesis|Hypotheses|Variable)\s+([^\s:]+)", re.M), 1),
]
TLA_RX = [("tla_assume", re.compile(r"^\s*ASSUME\b\s*([A-Za-z_][A-Za-z0-9_]*)?", re.M), 1)]
RUST_RX = [
    ("verus_external", re.compile(r"verifier::external\w*|verus_verify\s*\(\s*external\w*"), None),
    ("assume_specification", re.compile(r"\bassume_specification\b"), None),
    ("verus_assume", re.compile(r"(?<![\w:])assume\s*\("), None),
    ("kani_stub", re.compile(r"kani::stub\b"), None),
    ("kani_assume", re.compile(r"kani::assume\s*\("), None),
    ("ignore", re.compile(r"#\[ignore\b"), None),
]


def scan_text(rel: str, text: str):
    """Yield (file, kind, name) per occurrence."""
    if rel.endswith((".lean", ".lean.in")):
        rx = LEAN_RX
    elif rel.endswith(".v"):
        rx = ROCQ_RX
    elif rel.endswith(".tla"):
        rx = TLA_RX
    elif rel.endswith(".rs"):
        rx = RUST_RX
    else:
        return
    body = strip_for(rel, text)
    for kind, r, grp in rx:
        for m in r.finditer(body):
            name = (m.group(grp) or "") if grp else ""
            yield rel, kind, name


def scan_tree(root: Path):
    found = Counter()
    for top in SCAN_ROOTS:
        base = root / top
        if not base.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_PARTS]
            for fn in filenames:
                if not fn.endswith((".lean", ".v", ".tla", ".rs", ".lean.in")):
                    continue
                p = Path(dirpath) / fn
                rel = p.relative_to(root).as_posix()
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for key in scan_text(rel, text):
                    found[key] += 1
    return found

# ---------------------------------------------------------------- git helpers


def blob_id(data: bytes) -> str:
    data = data.replace(b"\r\n", b"\n")
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def git(repo: Path, *args: str) -> tuple[int, bytes]:
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    except OSError:
        return 127, b""
    return p.returncode, p.stdout


def read_ev(root: Path, repos: dict, ev: dict, remote: bool):
    """Return (bytes|None, where, checkable)."""
    repo = ev.get("repo", "decision-os")
    ref = ev.get("ref", "HEAD")
    f = ev["file"]
    if repo == "decision-os" and ref == "HEAD":
        p = root / f
        return (p.read_bytes() if p.is_file() else None), f, True
    if not remote:
        return None, f"{repo}@{ref}:{f}", False
    rpath = root if repo == "decision-os" else repos.get(repo)
    if rpath is None:
        return None, f"{repo}@{ref}:{f} (no --repo {repo}=PATH)", False
    rc, out = git(Path(rpath), "show", f"{ref}:{f}")
    if rc != 0:
        rc2, _ = git(Path(rpath), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        if rc2 != 0:
            return None, f"{repo}@{ref}:{f} (ref not available here)", False
        return None, f"{repo}@{ref}:{f}", True
    return out, f"{repo}@{ref}:{f}", True


DECL = (r"(?:theorem|lemma|def|abbrev|structure|inductive|class|instance|opaque|axiom|fn|proof\s+fn|spec\s+fn"
        r"|Lemma|Theorem|Definition|Fixpoint|Corollary|Proposition|rule)")


def has_decl(text: str, theorem: str) -> bool:
    last = theorem.split(".")[-1].split("::")[-1]
    rx = re.compile(r"\b" + DECL + r"\s+(?:[\w.]*\.)?" + re.escape(last) + r"(?![\w'.])")
    if rx.search(text):
        return True
    # TLA+ operator definitions: `Name ==` or `Name(args) ==`
    return re.search(r"^\s*" + re.escape(last) + r"\s*(?:\([^)]*\))?\s*==", text, re.M) is not None

# ---------------------------------------------------------------- render


def esc(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ").strip()


def ev_str(ev: dict) -> str:
    loc = ev["file"]
    if ev.get("repo", "decision-os") != "decision-os" or ev.get("ref", "HEAD") != "HEAD":
        loc = f'{ev.get("repo", "decision-os")}@{ev.get("ref", "HEAD")}:{ev["file"]}'
    s = f"`{loc}`"
    if ev.get("theorem"):
        s += f" `{ev['theorem']}`"
    if ev.get("blob"):
        s += f" (blob {ev['blob'][:10]})"
    if ev.get("note"):
        s += f" ({ev['note']})"
    return s


def render(reg: dict) -> str:
    rows = reg["row"]
    meta = reg["meta"]
    L = ["# Proof obligations: Decision OS + Sluicegate", "",
         "<!-- GENERATED by scripts/check-obligations.py --write from assurance/obligations.toml. Do not edit by hand. -->", ""]
    L += meta.get("intro", "").strip().splitlines()
    L += ["", "## Summary: rows per status and level", ""]
    counts = defaultdict(Counter)
    for r in rows:
        counts[r["level"]][r["status"]] += 1
    L.append("| Level | " + " | ".join(STATUSES) + " | total |")
    L.append("|---|" + "---|" * (len(STATUSES) + 1))
    tot = Counter()
    for lv in LEVELS:
        c = counts[lv]
        tot.update(c)
        L.append(f"| {lv} {LEVELS[lv]} | " + " | ".join(str(c[s]) for s in STATUSES) + f" | {sum(c.values())} |")
    L.append("| **all** | " + " | ".join(f"**{tot[s]}**" for s in STATUSES) + f" | **{sum(tot.values())}** |")
    L += ["", "## The 15 most important open items (OPEN / PARTIAL / FALSIFIED) for \"nothing can escape\", in priority order", ""]
    for r in sorted((r for r in rows if r.get("priority")), key=lambda r: r["priority"]):
        L.append(f"{r['priority']}. **{r['id']}** [{r['status']}, {r['level']} {esc(r['layer'])}]: {esc(r['statement'])} "
                 f"Next: {esc(r['next'])}")
    L.append("")
    L += meta.get("legend", "").strip().splitlines()
    L.append("")
    for lv, title in LEVELS.items():
        sel = [r for r in rows if r["level"] == lv]
        L += [f"## {lv}: {title} ({len(sel)} rows)", "",
              "| id | statement | layer | status | evidence | proof sha / shipped sha | falsified by | next step | owner decision |",
              "|---|---|---|---|---|---|---|---|---|"]
        for r in sel:
            ev = "; ".join(ev_str(e) for e in r.get("evidence", []))
            if r.get("ci"):
                ev = (ev + "; " if ev else "") + "CI: " + r["ci"]
            if r.get("marker"):
                m = r["marker"]
                ev = (ev + "; " if ev else "") + (f"marker `{m['kind']}` {m.get('name') or ''} x{m.get('count', 1)} in "
                                                  f"`{m.get('repo', 'decision-os')}@{m.get('ref', 'HEAD')}:{m['file']}`")
            if r.get("sources"):
                ev = (ev + "; " if ev else "") + "sources: " + ", ".join(r["sources"])
            if r.get("note"):
                ev = (ev + "; " if ev else "") + "note: " + r["note"]
            shas = f"{r.get('proof_sha', '-')} / {r.get('shipped_sha', '-')}"
            L.append(f"| {r['id']} | {esc(r['statement'])} | {esc(r['layer'])} | {r['status']} | {esc(ev) or '-'} | {esc(shas)} | "
                     f"{esc(r['falsify'])} | {esc(r['next'])} | {esc(r.get('owner', '') or '-')} |")
        L.append("")
    return "\n".join(L).rstrip() + "\n"

# ---------------------------------------------------------------- check


def check(root: Path, repos: dict, remote: bool, write: bool, out=print) -> int:
    errs: list[str] = []
    warns: list[str] = []
    try:
        reg = tomllib.loads((root / REG).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        out(f"FAIL registry unreadable: {e}")
        return 1
    rows = reg.get("row", [])
    if "meta" not in reg:
        errs.append("schema: [meta] table missing")
        reg["meta"] = {}
    seen = set()
    for r in rows:
        rid = r.get("id", "<no id>")
        for k, req in ROW_FIELDS.items():
            if req and not str(r.get(k, "")).strip():
                errs.append(f"schema: {rid}: field `{k}` missing or empty")
        for k in r:
            if k not in ROW_FIELDS:
                errs.append(f"schema: {rid}: unknown field `{k}`")
        if rid in seen:
            errs.append(f"schema: duplicate id {rid}")
        seen.add(rid)
        if r.get("level") not in LEVELS:
            errs.append(f"schema: {rid}: bad level {r.get('level')!r}")
        if r.get("status") not in STATUSES:
            errs.append(f"schema: {rid}: bad status {r.get('status')!r}")
        for ev in r.get("evidence", []):
            if "file" not in ev:
                errs.append(f"schema: {rid}: evidence without file")
            for k in ev:
                if k not in EV_FIELDS:
                    errs.append(f"schema: {rid}: unknown evidence field `{k}`")
        if "marker" in r:
            for k in r["marker"]:
                if k not in MARKER_FIELDS:
                    errs.append(f"schema: {rid}: unknown marker field `{k}`")
            for k in ("file", "kind"):
                if k not in r["marker"]:
                    errs.append(f"schema: {rid}: marker without `{k}`")
    prios = [r["priority"] for r in rows if "priority" in r]
    if sorted(prios) != list(range(1, 16)):
        errs.append(f"schema: priorities must be exactly 1..15, got {sorted(prios)}")
    for r in rows:
        if "priority" in r and r.get("status") not in ("OPEN", "PARTIAL", "FALSIFIED", "ASSUMED"):
            errs.append(f"schema: {r['id']}: priority row must be OPEN/PARTIAL/FALSIFIED/ASSUMED, is {r.get('status')}")
    if errs:
        for e in errs:
            out("FAIL " + e)
        out("check-obligations: FAIL")
        return 1

    # theorems and shas
    for r in rows:
        rid, status = r["id"], r["status"]
        checked_local = 0
        has_remote = False
        for ev in r.get("evidence", []):
            is_local = ev.get("repo", "decision-os") == "decision-os" and ev.get("ref", "HEAD") == "HEAD"
            has_remote |= not is_local
            data, where, checkable = read_ev(root, repos, ev, remote)
            if not checkable:
                continue
            if data is None:
                errs.append(f"evidence: {rid}: file not found: {where}")
                continue
            if ev.get("theorem"):
                text = strip_for(ev["file"], data.decode("utf-8", errors="replace"))
                if not has_decl(text, ev["theorem"]):
                    errs.append(f"theorem: {rid}: `{ev['theorem']}` not declared in {where}")
                elif is_local:
                    checked_local += 1
            if ev.get("blob") and blob_id(data) != ev["blob"]:
                errs.append(f"sha: {rid}: {where} blob is {blob_id(data)}, registry says {ev['blob']}")
        if status in ("PROVED", "REFINED") and checked_local == 0:
            if not has_remote:
                errs.append(f"theorem: {rid}: {status} row cites no checkable theorem")
            elif not remote:
                warns.append(f"{rid}: {status} evidence is on another ref/repo; checked only with --remote")

    # markers in this checkout
    found = scan_tree(root)
    by_file_kind = defaultdict(Counter)
    for (f, k, n), c in found.items():
        by_file_kind[(f, k)][n] += c
    claimed = set()
    for r in rows:
        m = r.get("marker")
        if not m:
            continue
        if m.get("repo", "decision-os") != "decision-os" or m.get("ref", "HEAD") != "HEAD":
            if remote:
                data, where, checkable = read_ev(root, repos, {"file": m["file"], "repo": m.get("repo", "decision-os"),
                                                               "ref": m.get("ref", "HEAD")}, True)
                if checkable:
                    if data is None:
                        errs.append(f"marker: {r['id']}: {where} not found")
                    else:
                        got = sum(1 for (_, k, n) in scan_text(m["file"], data.decode("utf-8", "replace"))
                                  if k == m["kind"] and ("name" not in m or n == m["name"]))
                        if got != m.get("count", 1):
                            errs.append(f"marker: {r['id']}: {where} has {got} `{m['kind']}` {m.get('name', '')}, "
                                        f"registry says {m.get('count', 1)}")
            continue
        named = "name" in m   # name present (even "") = exactly that name; absent = every name of that kind
        claimed.add((m["file"], m["kind"], m["name"] if named else None))
        have = by_file_kind[(m["file"], m["kind"])]
        got = have[m["name"]] if named else sum(have.values())
        if got == 0:
            errs.append(f"marker: {r['id']}: no `{m['kind']}` {m.get('name', '')} in {m['file']} any more (stale row)")
        elif got != m.get("count", 1):
            errs.append(f"marker: {r['id']}: {m['file']} has {got} `{m['kind']}` {m.get('name', '')}, registry says {m.get('count', 1)}")
    for (f, k, n), c in sorted(found.items()):
        if (f, k, n) in claimed or (f, k, None) in claimed:
            continue
        errs.append(f"marker: unregistered `{k}` {n} x{c} in {f} (add a row with marker = {{file, kind, name, count}})")

    # render
    want = render(reg)
    docp = root / DOC
    if write:
        docp.parent.mkdir(parents=True, exist_ok=True)
        docp.write_text(want, encoding="utf-8", newline="\n")
    have_doc = docp.read_text(encoding="utf-8").replace("\r\n", "\n") if docp.is_file() else ""
    if have_doc != want:
        errs.append(f"render: {DOC} is out of date (run scripts/check-obligations.py --write)")

    for w in warns:
        out("note " + w)
    for e in errs:
        out("FAIL " + e)
    st = Counter(r["status"] for r in rows)
    out(f"obligations: {len(rows)} rows; " + ", ".join(f"{s} {st[s]}" for s in STATUSES)
        + f"; markers in tree {sum(found.values())} ({len(found)} keys); remote={'on' if remote else 'off'}")
    out("check-obligations: " + ("FAIL" if errs else "ok"))
    return 1 if errs else 0

# ---------------------------------------------------------------- self-test


def _row(i, status="OPEN"):
    return (f'\n[[row]]\nid = "T-{i:02d}"\nstatement = "s"\nlevel = "L1"\nlayer = "x"\nstatus = "{status}"\n'
            f'falsify = "f"\nnext = "n"\npriority = {i}\n')


def _make(tmp: Path, spec: dict, files: dict, render_doc=True):
    rows = [_row(i, spec.get("prio_status", "OPEN") if i == 1 else "OPEN") for i in range(1, 16)]
    for k, v in spec.items():
        if isinstance(k, int):
            status, extra = v
            rows.append(f'\n[[row]]\nid = "X-{k:02d}"\nstatement = "s"\nlevel = "L2"\nlayer = "x"\n'
                        f'status = "{status}"\nfalsify = "f"\nnext = "n"\n{extra}\n')
    rows += spec.get("more", [])
    txt = '[meta]\nintro = "t"\nlegend = "t"\n' + "".join(rows)
    if spec.get("drop"):
        txt = txt.replace("priority = 15\n", "")
    (tmp / "assurance").mkdir(parents=True, exist_ok=True)
    (tmp / REG).write_text(txt, encoding="utf-8")
    for rel, content in files.items():
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content.encode("utf-8"))
    if render_doc:
        (tmp / DOC).write_text(render(tomllib.loads(txt)), encoding="utf-8", newline="\n")


MARK_ROW = ('\n[[row]]\nid = "M-1"\nstatement = "s"\nlevel = "L5"\nlayer = "x"\nstatus = "ASSUMED"\nfalsify = "f"\n'
            'next = "n"\nmarker = { file = "formal/B.lean", kind = "axiom", name = "magic", count = 1 }\n')


def self_test() -> int:
    lean_ok = "theorem good_thm : True := trivial\n-- a comment mentioning sorry and axiom foo\n/- block: admit -/\n"
    blob_ok = blob_id(lean_ok.encode())

    def proved(f, t, blob=""):
        return ("PROVED", f'evidence = [{{ file = "{f}", theorem = "{t}"' + (f', blob = "{blob}"' if blob else "") + " }]")

    cases = [
        # name, spec, files, render_doc, expect_ok, expected substring in the output
        ("clean tree passes", {1: proved("formal/A.lean", "Ns.good_thm", blob_ok)}, {"formal/A.lean": lean_ok}, True, True, "check-obligations: ok"),
        ("CRLF checkout has the same blob", {1: proved("formal/A.lean", "good_thm", blob_ok)}, {"formal/A.lean": lean_ok.replace("\n", "\r\n")}, True, True, "check-obligations: ok"),
        ("PROVED row whose theorem is missing fails", {1: proved("formal/A.lean", "missing_thm")}, {"formal/A.lean": lean_ok}, True, False, "not declared"),
        ("a theorem named only in a comment does not count", {1: proved("formal/A.lean", "foo")}, {"formal/A.lean": lean_ok}, True, False, "not declared"),
        ("PROVED row citing a missing file fails", {1: proved("formal/Nope.lean", "good_thm")}, {}, True, False, "file not found"),
        ("PROVED row with no theorem fails", {1: ("PROVED", "")}, {}, True, False, "cites no checkable theorem"),
        ("cited file sha moved fails", {1: proved("formal/A.lean", "good_thm", "0" * 40)}, {"formal/A.lean": lean_ok}, True, False, "blob is"),
        ("unregistered sorry fails", {}, {"formal/B.lean": "theorem t : 1 = 1 := by sorry\n"}, True, False, "unregistered `sorry`"),
        ("unregistered admit fails", {}, {"formal/B.lean": "theorem t : 1 = 1 := by admit\n"}, True, False, "unregistered `admit`"),
        ("unregistered axiom fails", {}, {"formal/B.lean": "axiom magic : False\n"}, True, False, "unregistered `axiom` magic"),
        ("private axiom with an attribute fails", {}, {"formal/B.lean": "@[simp] private axiom cheat : 1 = 2\n"}, True, False, "unregistered `axiom` cheat"),
        ("a sorry in a generated .lean.in template fails", {}, {"formal/stack/X.lean.in": "theorem t : True := by sorry\n"}, True, False, "unregistered `sorry`"),
        ("a sorry under verif/ fails", {}, {"verif/x/R.lean": "theorem t : True := by sorry\n"}, True, False, "unregistered `sorry`"),
        ("registered axiom passes", {"more": [MARK_ROW]}, {"formal/B.lean": "axiom magic : False\n"}, True, True, "check-obligations: ok"),
        ("a second copy of a registered axiom fails (count)", {"more": [MARK_ROW]},
         {"formal/B.lean": "axiom magic : False\nnamespace X\naxiom magic : False\nend X\n"}, True, False, "registry says 1"),
        ("stale marker row fails", {"more": [MARK_ROW]}, {"formal/B.lean": "theorem t : True := trivial\n"}, True, False, "stale row"),
        ("Rocq Admitted fails", {}, {"formal/iris/x.v": "Lemma l : True.\nProof. Admitted.\n"}, True, False, "unregistered `admit`"),
        ("Rocq Parameter fails", {}, {"formal/iris/x.v": "Parameter p : nat.\n"}, True, False, "unregistered `parameter` p"),
        ("Rocq axiom inside a comment passes", {}, {"formal/iris/x.v": "(* Axiom fake : False. *)\nLemma l : True. Proof. exact I. Qed.\n"}, True, True, "check-obligations: ok"),
        ("TLA ASSUME fails", {}, {"formal/x/M.tla": "---- MODULE M ----\nASSUME N \\in Nat\n====\n"}, True, False, "unregistered `tla_assume` N"),
        ("an unnamed ASSUME is not covered by a named ASSUME row", {"more": ['\n[[row]]\nid = "M-2"\nstatement = "s"\nlevel = "L5"\nlayer = "x"\nstatus = "ASSUMED"\nfalsify = "f"\nnext = "n"\nmarker = { file = "formal/x/M.tla", kind = "tla_assume", name = "N", count = 1 }\n']},
         {"formal/x/M.tla": "---- MODULE M ----\nASSUME N \\in Nat\nASSUME \\A k : k = k\n====\n"}, True, False, "unregistered `tla_assume`  x1"),
        ("TLA ASSUME in a comment passes", {}, {"formal/x/M.tla": "---- MODULE M ----\n\\* ASSUME N \\in Nat\n(* ASSUME K *)\n====\n"}, True, True, "check-obligations: ok"),
        ("Verus external_body in a crate fails", {}, {"crates/c/src/lib.rs": "#[verifier::external_body]\nfn f() {}\n"}, True, False, "unregistered `verus_external`"),
        ("attribute-style Verus external_body fails", {}, {"crates/c/src/lib.rs": "#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]\nfn f() {}\n"}, True, False, "unregistered `verus_external`"),
        ("assume_specification fails", {}, {"crates/c/src/lib.rs": "assume_specification[ f ] (x: u8) -> u8;\n"}, True, False, "unregistered `assume_specification`"),
        ("Verus assume( fails", {}, {"crates/c/src/lib.rs": "proof fn p() { assume(false); }\n"}, True, False, "unregistered `verus_assume`"),
        ("kani::stub fails", {}, {"crates/c/src/lib.rs": "#[kani::stub(a, b)]\nfn h() {}\n"}, True, False, "unregistered `kani_stub`"),
        ("new #[ignore] test fails", {}, {"crates/c/tests/t.rs": "#[test]\n#[ignore]\nfn t() {}\n"}, True, False, "unregistered `ignore`"),
        ("a marker in a Rust comment or string passes", {}, {"crates/c/src/lib.rs": "// kani::stub(x)\nfn f() { let _ = \"assume(\"; }\n"}, True, True, "check-obligations: ok"),
        ("a char literal with a quote does not hide a later marker", {}, {"crates/c/tests/t.rs": "fn a() { let _ = '\"'; }\n#[ignore]\nfn t() {}\n"}, True, False, "unregistered `ignore`"),
        ("a raw string with quotes does not hide a later marker", {}, {"crates/c/src/l.rs": "fn a() { let _ = r#\"x\"y\"#; }\n#[verifier::external_body]\nfn f() {}\n"}, True, False, "unregistered `verus_external`"),
        ("a Lean sorry inside a string passes", {}, {"formal/S.lean": "def s : String := \"sorry\"\n"}, True, True, "check-obligations: ok"),
        ("proof-gate fixtures are outside the scan", {}, {"scripts/proof-gates/fixtures/lean/S.lean": "axiom x : False\n"}, True, True, "check-obligations: ok"),
        ("PROVED theorem on another ref is skipped offline and flagged", {1: ("PROVED", 'evidence = [{ file = "formal/Z.lean", theorem = "z", ref = "origin/x" }]')}, {}, True, True, "checked only with --remote"),
        ("rendered doc out of date fails", {}, {}, False, False, "out of date"),
        ("bad status fails", {1: ("DONE", "")}, {}, True, False, "bad status"),
        ("unknown row field fails", {1: ("OPEN", 'colour = "red"')}, {}, True, False, "unknown field `colour`"),
        ("missing priority fails", {"drop": True}, {}, True, False, "priorities"),
        ("a PROVED row cannot be a top-15 item", {"prio_status": "PROVED"}, {}, True, False, "priority row must be"),
    ]
    failures = 0
    for name, spec, files, render_doc, expect_ok, needle in cases:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _make(tmp, spec, files, render_doc)
            lines: list[str] = []
            rc = check(tmp, {}, remote=False, write=False, out=lines.append)
            text = "\n".join(lines)
            ok = (rc == 0) == expect_ok and needle in text
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'}  {name}  (exit {rc}, expected {'0' if expect_ok else '1'})")
            if not ok:
                print("      " + text.replace("\n", "\n      "))
    print(f"self-test: {len(cases) - failures}/{len(cases)} cases behave as planted")
    return 1 if failures else 0

# ---------------------------------------------------------------- main


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--remote", action="store_true")
    ap.add_argument("--repo", action="append", default=[], help="NAME=PATH of another repo (e.g. sluicegate=../sluicegate)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--list-markers", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    root = Path(a.root) if a.root else Path(__file__).resolve().parent.parent
    if a.list_markers:
        for (f, k, n), c in sorted(scan_tree(root).items()):
            print(f"{k}\t{n}\t{c}\t{f}")
        return 0
    repos = dict(x.split("=", 1) for x in a.repo)
    return check(root, repos, a.remote, a.write)


if __name__ == "__main__":
    sys.exit(main())
