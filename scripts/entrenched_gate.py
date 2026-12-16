#!/usr/bin/env python3
"""Entrenched-core gate for Formal Core v2 (decision E42, design/amendment.md).

The lock file formal/core-v2/entrenched.lock.json pins
  * the axiom ceiling: the only axioms any theorem may use (propext, Quot.sound,
    Classical.choice; the gate refuses a lock that allows anything else);
  * the entrenched declarations: for each one, the SHA-256 of its normalized source text
    (definitions in full, theorems by statement and proof). These are the veto clauses,
    the closed veto-reason list, rights non-votability, the handshake and scope rules;
  * the `#print axioms` inventory: every theorem of every core file with the axioms it uses.

Commands
  check              fail (exit 1) if any of these holds:
                       an `axiom` declaration, `sorry`, `admit`, `native_decide`,
                       `implemented_by` or `extern` in a core file;
                       a core .lean file that the lock does not list;
                       an entrenched declaration missing or with a different hash;
                       a file that does not elaborate;
                       a theorem that uses an axiom outside the ceiling;
                       a pinned theorem missing, or using an axiom it did not use when pinned;
                       a theorem not in the inventory (run `update-inventory`).
  update-inventory   add new theorems to the inventory. Refuses if `check` finds anything
                     other than unpinned theorems. Never changes an entrenched hash, so the
                     constitution hash stays the same.
  pin --rfc ID       recompute every entrenched hash and the inventory. This is a change of
                     the entrenched core, i.e. a new constitution (new hash, federation peers
                     on the old one refuse). Only through docs/RFC-PROCESS.md with the
                     owner's approval.
  hash               print the constitution hash.

The constitution hash is SHA-256 over the canonical JSON (sorted keys, no spaces, UTF-8) of
{"format", "allowed_axioms", "entrenched"}; the inventory is not part of it, so adding a
theorem is a conservative extension and keeps the hash.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

LOCK_REL = "formal/core-v2/entrenched.lock.json"
# The constitution hash, pinned a second time so that editing the lock alone is caught:
# changing the core needs both files changed, which is the visible RFC diff.
CONSTITUTION_REL = "formal/core-v2/CONSTITUTION"
CORE_DIR_REL = "formal/core-v2"
FORMAT = "dos-entrenched/v1"
# Hard ceiling, independent of the lock: a lock that allows more is refused.
AXIOM_CEILING = frozenset({"propext", "Quot.sound", "Classical.choice"})

DECL_RE = re.compile(
    r"^(?:@\[[^\]]*\]\s*)?(?:(?:private|protected|noncomputable|partial|unsafe)\s+)*"
    r"(def|abbrev|theorem|lemma|structure|inductive|instance|axiom|opaque|class|example)\b"
    r"\s*([^\s:({\[]*)"
)
FORBIDDEN_TOKENS = [
    (re.compile(r"\bsorry\b"), "sorry"),
    (re.compile(r"\badmit\b"), "admit"),
    (re.compile(r"\bnative_decide\b"), "native_decide"),
    (re.compile(r"\bimplemented_by\b"), "implemented_by"),
    (re.compile(r"@\[\s*extern\b"), "extern"),
]


class Finding:
    def __init__(self, code: str, detail: str, unpinned_only: bool = False):
        self.code = code
        self.detail = detail
        self.unpinned_only = unpinned_only

    def __str__(self) -> str:
        return f"{self.code}: {self.detail}"


def strip_comments(text: str) -> str:
    """Remove Lean comments (nested block comments, line comments). Strings in these files
    never contain comment markers; a string that did would only make the gate stricter."""
    out = []
    i, n, depth = 0, len(text), 0
    while i < n:
        if text.startswith("/-", i):
            depth += 1
            i += 2
            continue
        if depth > 0 and text.startswith("-/", i):
            depth -= 1
            i += 2
            continue
        if depth > 0:
            if text[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if text.startswith("--", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def parse_decls(text: str) -> tuple[dict[str, tuple[str, str]], list[tuple[str, str]]]:
    """Return ({qualified name: (kind, normalized text)}, [(kind, name)] in order).
    Comments are removed first, so documentation changes do not change a hash."""
    code = strip_comments(text)
    lines = code.split("\n")
    ns: list[str] = []
    decls: dict[str, tuple[str, str]] = {}
    order: list[tuple[str, str]] = []
    cur: tuple[str, str, list[str]] | None = None

    def close():
        nonlocal cur
        if cur is not None:
            kind, name, body = cur
            while body and not body[-1].strip():
                body.pop()
            norm = "\n".join(l.rstrip() for l in body)
            if name:
                decls[name] = (kind, norm)
            order.append((kind, name))
            cur = None

    for line in lines:
        if line and not line[0].isspace():
            close()
            m_ns = re.match(r"^namespace\s+(\S+)", line)
            m_end = re.match(r"^end(?:\s+(\S+))?\s*$", line)
            m_sec = re.match(r"^section\b", line)
            if m_ns:
                ns.append(m_ns.group(1))
                continue
            if m_sec:
                ns.append("")
                continue
            if m_end:
                if ns:
                    ns.pop()
                continue
            m = DECL_RE.match(line)
            if m:
                kind, raw = m.group(1), m.group(2)
                prefix = ".".join(p for p in ns if p)
                name = f"{prefix}.{raw}" if (raw and prefix) else raw
                cur = (kind, name, [line])
            continue
        if cur is not None:
            cur[2].append(line)
    close()
    return decls, order


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def constitution_hash(lock: dict) -> str:
    body = {
        "format": lock.get("format"),
        "allowed_axioms": sorted(lock.get("allowed_axioms", [])),
        "entrenched": {f: lock["files"][f]["entrenched"] for f in sorted(lock.get("files", {}))},
    }
    return hashlib.sha256(canonical(body)).hexdigest()


def find_lean(arg: str | None) -> str:
    if arg:
        return arg
    env = os.environ.get("LEAN")
    if env:
        return env
    home = Path.home() / ".elan" / "bin" / ("lean.exe" if os.name == "nt" else "lean")
    return str(home) if home.exists() else "lean"


def run_lean(lean: str, path: Path) -> tuple[int, str]:
    p = subprocess.run([lean, str(path)], capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return p.returncode, (p.stdout or "") + (p.stderr or "")


AX_DEP = re.compile(r"'([^']+)' depends on axioms: \[([^\]]*)\]", re.S)
AX_NONE = re.compile(r"'([^']+)' does not depend on any axioms")


def print_axioms(lean: str, src: Path, names: list[str]) -> tuple[dict[str, list[str]] | None, str]:
    text = src.read_text(encoding="utf-8")
    extra = "".join(f"\n#print axioms {n}" for n in names)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / (src.stem + "_axioms.lean")
        tmp.write_text(text + "\n" + extra + "\n", encoding="utf-8")
        code, out = run_lean(lean, tmp)
    if code != 0:
        return None, out
    res: dict[str, list[str]] = {}
    for m in AX_DEP.finditer(out):
        res[m.group(1)] = sorted(a.strip() for a in m.group(2).replace("\n", " ").split(",") if a.strip())
    for m in AX_NONE.finditer(out):
        res[m.group(1)] = []
    return res, out


def analyse(root: Path, lean: str, lock: dict, fast_fail: bool = False,
            check_constitution: bool = True) -> tuple[list[Finding], dict[str, dict[str, list[str]]]]:
    findings: list[Finding] = []
    observed: dict[str, dict[str, list[str]]] = {}

    if check_constitution:
        cpath = root / CONSTITUTION_REL
        pinned = cpath.read_text(encoding="utf-8").strip() if cpath.exists() else ""
        if pinned != constitution_hash(lock):
            findings.append(Finding("constitution_changed",
                                    f"{CONSTITUTION_REL} pins {pinned or '(missing)'}, "
                                    f"the lock hashes to {constitution_hash(lock)}"))

    if lock.get("format") != FORMAT:
        findings.append(Finding("lock_format", f"expected {FORMAT}"))
    allowed = set(lock.get("allowed_axioms", []))
    if not allowed <= AXIOM_CEILING:
        findings.append(Finding("axiom_ceiling_raised",
                                f"lock allows {sorted(allowed - AXIOM_CEILING)} beyond the ceiling"))
    allowed &= AXIOM_CEILING

    files = lock.get("files", {})
    core_dir = root / CORE_DIR_REL
    on_disk = sorted(p.relative_to(root).as_posix() for p in core_dir.glob("*.lean"))
    for f in on_disk:
        if f not in files:
            findings.append(Finding("unlisted_core_file", f))

    for rel, spec in sorted(files.items()):
        path = root / rel
        if not path.exists():
            findings.append(Finding("core_file_missing", rel))
            continue
        text = path.read_text(encoding="utf-8")
        code_only = strip_comments(text)
        for rx, tok in FORBIDDEN_TOKENS:
            if rx.search(code_only):
                findings.append(Finding("forbidden_token", f"{rel}: {tok}"))
        decls, order = parse_decls(text)
        for kind, name in order:
            if kind == "axiom":
                findings.append(Finding("axiom_declared", f"{rel}: {name}"))
        for name, h in sorted(spec.get("entrenched", {}).items()):
            if name not in decls:
                findings.append(Finding("entrenched_missing", f"{rel}: {name}"))
            elif sha256_text(decls[name][1]) != h:
                findings.append(Finding("entrenched_changed", f"{rel}: {name}"))
        inv = spec.get("inventory", {})
        for kind, n in order:
            if kind in ("theorem", "lemma") and n and n not in inv:
                findings.append(Finding("unpinned_theorem", f"{rel}: {n}", unpinned_only=True))
        for n in sorted(inv):
            if n not in decls:
                findings.append(Finding("inventory_theorem_missing", f"{rel}: {n}"))

    if fast_fail and findings:
        return findings, observed

    for rel, spec in sorted(files.items()):
        path = root / rel
        if not path.exists():
            continue
        decls, order = parse_decls(path.read_text(encoding="utf-8"))
        rc, out = run_lean(lean, path)
        if rc != 0:
            findings.append(Finding("lean_failed", f"{rel}:\n{out[-2000:]}"))
            continue
        theorems = [n for k, n in order if k in ("theorem", "lemma") and n]
        names = sorted(set(theorems) | set(spec.get("entrenched", {}).keys()) & set(decls))
        ax, out = print_axioms(lean, path, names)
        if ax is None:
            findings.append(Finding("print_axioms_failed", f"{rel}:\n{out[-2000:]}"))
            continue
        observed[rel] = {n: ax[n] for n in theorems if n in ax}
        for n in names:
            if n not in ax:
                findings.append(Finding("print_axioms_missing", f"{rel}: {n}"))
                continue
            bad = sorted(set(ax[n]) - allowed)
            if bad:
                findings.append(Finding("axiom_not_allowed", f"{rel}: {n} uses {bad}"))
        inv = spec.get("inventory", {})
        for n, pinned in sorted(inv.items()):
            if n in ax and not set(ax[n]) <= set(pinned):
                findings.append(Finding("axioms_grew",
                                        f"{rel}: {n} pinned {pinned}, now {ax[n]}"))
    return findings, observed


def load_lock(root: Path) -> dict:
    return json.loads((root / LOCK_REL).read_text(encoding="utf-8"))


def write_lock(root: Path, lock: dict) -> None:
    (root / LOCK_REL).write_text(json.dumps(lock, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                                 encoding="utf-8", newline="\n")


def cmd_check(root: Path, lean: str, fast_fail: bool = False) -> int:
    lock = load_lock(root)
    findings, _ = analyse(root, lean, lock, fast_fail=fast_fail)
    for f in findings:
        print(f"FAIL {f}")
    n_ent = sum(len(s.get("entrenched", {})) for s in lock.get("files", {}).values())
    n_inv = sum(len(s.get("inventory", {})) for s in lock.get("files", {}).values())
    print(f"constitution {constitution_hash(lock)}")
    if findings:
        print(f"entrenched gate: FAILED ({len(findings)} findings)")
        return 1
    print(f"entrenched gate: ok ({n_ent} entrenched declarations, {n_inv} pinned theorems)")
    return 0


def cmd_update_inventory(root: Path, lean: str) -> int:
    lock = load_lock(root)
    findings, observed = analyse(root, lean, lock)
    hard = [f for f in findings if not f.unpinned_only]
    if hard:
        for f in hard:
            print(f"FAIL {f}")
        print("update-inventory refused: fix the findings above (an entrenched change needs `pin`)")
        return 1
    added = 0
    for rel, theorems in observed.items():
        inv = lock["files"][rel].setdefault("inventory", {})
        for n, ax in theorems.items():
            if n not in inv:
                inv[n] = ax
                added += 1
    write_lock(root, lock)
    print(f"inventory: {added} theorems added; constitution {constitution_hash(lock)} unchanged")
    return 0


def cmd_pin(root: Path, lean: str, rfc: str) -> int:
    lock = load_lock(root)
    old = constitution_hash(lock)
    lock["format"] = FORMAT
    lock["allowed_axioms"] = sorted(AXIOM_CEILING & set(lock.get("allowed_axioms", AXIOM_CEILING)))
    for rel, spec in lock["files"].items():
        decls, _ = parse_decls((root / rel).read_text(encoding="utf-8"))
        missing = [n for n in spec.get("entrenched", {}) if n not in decls]
        if missing:
            print(f"pin refused: {rel} lacks entrenched {missing}")
            return 1
        spec["entrenched"] = {n: sha256_text(decls[n][1]) for n in sorted(spec.get("entrenched", {}))}
        spec["inventory"] = {}
    lock["pinned_by"] = rfc
    findings, observed = analyse(root, lean, lock, check_constitution=False)
    hard = [f for f in findings if not f.unpinned_only]
    if hard:
        for f in hard:
            print(f"FAIL {f}")
        print("pin refused")
        return 1
    for rel, theorems in observed.items():
        lock["files"][rel]["inventory"] = dict(sorted(theorems.items()))
    write_lock(root, lock)
    (root / CONSTITUTION_REL).write_text(constitution_hash(lock) + "\n", encoding="utf-8", newline="\n")
    print(f"pinned by {rfc}: constitution {old} -> {constitution_hash(lock)}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default=None, help="repository root (default: this script's repo)")
    ap.add_argument("--lean", default=None, help="lean binary (default: $LEAN, ~/.elan/bin/lean, lean)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--fast-fail", action="store_true",
                   help="stop before running Lean if the static checks already fail")
    sub.add_parser("update-inventory")
    p = sub.add_parser("pin")
    p.add_argument("--rfc", required=True)
    sub.add_parser("hash")
    a = ap.parse_args(argv)
    root = Path(a.root) if a.root else Path(__file__).resolve().parent.parent
    lean = find_lean(a.lean)
    if a.cmd == "check":
        return cmd_check(root, lean, a.fast_fail)
    if a.cmd == "update-inventory":
        return cmd_update_inventory(root, lean)
    if a.cmd == "pin":
        return cmd_pin(root, lean, a.rfc)
    print(constitution_hash(load_lock(root)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
