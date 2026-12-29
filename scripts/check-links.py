#!/usr/bin/env python3
"""check-links: tie proofs/LINKS.toml to the shipped code and to the Lean link theorems.

Fails (exit 1) when:
  1. a row's caller or callee file is missing, or its git blob sha (git hash-object of the
     working-tree file) differs from the sha recorded in LINKS.toml;
  2. a row's call-site line no longer occurs in the caller file the recorded number of times;
  3. SIDE PATH: a proved entry point (the [[guard]] patterns: constructing the PEP, minting,
     spending, the audit sink, the authority chain check) is used in non-test Rust code outside
     its own crate at a line that is neither a row's call site nor a listed [[side_path]]
     (an unlisted caller), or a listed side path / call site is gone (the list is exact);
  4. a link theorem named by a row with a Lean status is not declared in its file, the link
     files contain sorry/admit, the generated link files are stale (formal/links/assemble.py
     --check), or (with --lean) `#print axioms` shows an axiom outside propext,
     Classical.choice, Quot.sound for any named link theorem or the composed theorem;
  5. a layer or row claims PROVED/REFINED for code while its proof target sha differs from the
     shipped sha (or the target file does not exist in the shipped tree).

Usage:
  python scripts/check-links.py [--root DIR] [--lean PATH_TO_LEAN] [--quiet]
  python scripts/check-links.py --self-test [--lean PATH]   # planted mutants, each must fail
"""
import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import tomllib
except ImportError:  # Python < 3.11
    print("check-links: needs Python 3.11+ (tomllib)", file=sys.stderr)
    sys.exit(2)

STD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
CODE_CLAIMS = {"PROVED", "REFINED"}
STATUS_WORDS = {"PROVED", "REFINED", "MODEL-ONLY", "TESTED", "ASSUMED", "OPEN"}


def blob(root: pathlib.Path, rel: str) -> str | None:
    p = root / rel
    if not p.is_file():
        return None
    r = subprocess.run(["git", "hash-object", "--path", rel, str(p)], cwd=root,
                       capture_output=True, text=True)
    if r.returncode != 0:
        # outside a git work tree (self-test copies): hash the bytes the way git does
        import hashlib
        data = p.read_bytes().replace(b"\r\n", b"\n")
        return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    return r.stdout.strip()


def lines_of(root: pathlib.Path, rel: str) -> list[str]:
    return (root / rel).read_bytes().decode("utf-8").replace("\r\n", "\n").split("\n")


def non_test_lines(root: pathlib.Path, rel: str):
    """(lineno, text) of a Rust file, stopping at the first `#[cfg(test)]` (the repository keeps
    unit-test modules at the end of a file; files under tests/ are not scanned at all)."""
    for i, t in enumerate(lines_of(root, rel), 1):
        if t.strip().startswith("#[cfg(test)]"):
            return
        yield i, t


def rust_sources(root: pathlib.Path):
    for p in sorted((root / "crates").glob("*/src/**/*.rs")):
        yield p.relative_to(root).as_posix()


class Report:
    def __init__(self, quiet: bool):
        self.fails: list[str] = []
        self.notes: list[str] = []
        self.quiet = quiet

    def fail(self, msg: str):
        self.fails.append(msg)

    def note(self, msg: str):
        self.notes.append(msg)


def check(root: pathlib.Path, lean: str | None, quiet: bool) -> Report:
    rep = Report(quiet)
    cfg = tomllib.loads((root / "proofs" / "LINKS.toml").read_text(encoding="utf-8"))
    links = cfg.get("link", [])
    layers = cfg.get("layer", [])
    sides = cfg.get("side_path", [])
    guards = cfg.get("guard", [])

    # 1 + 2: rows
    listed_sites: set[tuple[str, str]] = set()
    for row in links:
        rid = row["id"]
        st = row.get("status", "")
        if st not in STATUS_WORDS:
            rep.fail(f"{rid}: status {st!r} is not one of {sorted(STATUS_WORDS)}")
        for side in ("caller", "callee"):
            f, want = row[f"{side}_file"], row[f"{side}_blob"]
            got = blob(root, f)
            if got is None:
                rep.fail(f"{rid}: {side} file {f} does not exist")
            elif got != want:
                rep.fail(f"{rid}: {side} file {f} blob {got} != recorded {want} (code moved: "
                         f"re-check the link and update LINKS.toml)")
        f = row["caller_file"]
        if (root / f).is_file():
            site = row["call_site"].strip()
            n = sum(1 for t in lines_of(root, f) if t.strip() == site)
            want_n = row.get("call_site_count", 1)
            if n != want_n:
                rep.fail(f"{rid}: call site {site!r} occurs {n} times in {f}, expected {want_n}")
        listed_sites.add((f, row["call_site"].strip()))
        for extra in row.get("also_sites", []):
            listed_sites.add((f, extra.strip()))
            if (root / f).is_file() and not any(t.strip() == extra.strip() for t in lines_of(root, f)):
                rep.fail(f"{rid}: mapping line {extra.strip()!r} no longer in {f}")
        # 5 (rows)
        if st in CODE_CLAIMS:
            tgt = row.get("proof_target_blob")
            if not tgt or tgt != row["callee_blob"]:
                rep.fail(f"{rid}: claims {st} but proof target blob {tgt} != shipped callee blob "
                         f"{row['callee_blob']}")

    for s in sides:
        f = s["file"]
        if not (root / f).is_file() or not any(t.strip() == s["line"].strip() for t in lines_of(root, f)):
            rep.fail(f"side path {s['id']}: line {s['line'].strip()!r} no longer in {f} "
                     f"(the list is exact: remove the entry or fix it)")
        listed_sites.add((f, s["line"].strip()))
        if s.get("status") not in STATUS_WORDS:
            rep.fail(f"side path {s['id']}: bad status {s.get('status')!r}")

    # 6: every row and layer cites obligation ids of the registry (assurance/obligations.toml,
    # PR #54); ids are checked against it when it is present in the tree
    reg = root / cfg["meta"].get("obligations_registry", "assurance/obligations.toml")
    known = None
    if reg.is_file():
        known = {r["id"] for r in tomllib.loads(reg.read_text(encoding="utf-8")).get("row", [])}
    else:
        rep.note(f"{reg.relative_to(root).as_posix()} not in this tree: obligation ids checked for shape only")
    for kind, items in (("link", links), ("layer", layers)):
        for it in items:
            obs = it.get("obligations", [])
            if not obs:
                rep.fail(f"{kind} {it.get('id', it.get('name'))}: cites no obligation id")
            for o in obs:
                if not re.fullmatch(r"L[0-3]-[A-Za-z0-9-]+", o):
                    rep.fail(f"{kind} {it.get('id', it.get('name'))}: bad obligation id {o!r}")
                elif known is not None and o not in known:
                    rep.fail(f"{kind} {it.get('id', it.get('name'))}: obligation {o} not in the registry")

    # 3: side-path scan
    for g in guards:
        pat = re.compile(g["pattern"])
        own = g["crate_dir"].rstrip("/") + "/"
        for rel in rust_sources(root):
            if rel.startswith(own):
                continue
            for i, t in non_test_lines(root, rel):
                if t.lstrip().startswith("//"):
                    continue
                if pat.search(t) and (rel, t.strip()) not in listed_sites:
                    rep.fail(f"UNLISTED CALLER of {g['name']} ({g['pattern']}): {rel}:{i}: "
                             f"{t.strip()}  (add a [[link]] row or a [[side_path]] entry)")

    # 5 (layers)
    for L in layers:
        st = L.get("refinement_status", "")
        if st not in STATUS_WORDS:
            rep.fail(f"layer {L['name']}: refinement_status {st!r} not a status word")
        for t in L.get("proof_target", []):
            shipped = blob(root, t["file"])
            same = shipped == t["blob"]
            if st in CODE_CLAIMS and not same:
                rep.fail(f"layer {L['name']}: claims {st} but its proof ran on {t['file']} blob "
                         f"{t['blob']}, shipped is {shipped}")
            elif not same:
                rep.note(f"layer {L['name']} ({st}): proof target {t['file']} {t['blob'][:12]} "
                         f"!= shipped {str(shipped)[:12] if shipped else 'ABSENT'}")

    # 4: Lean
    lean_rows = [r for r in links if r.get("link_theorem")]
    files = sorted({r["link_file"] for r in lean_rows} | {cfg["meta"]["composed_file"]})
    texts = {}
    for f in files:
        p = root / f
        if not p.is_file():
            rep.fail(f"link file {f} missing")
            continue
        texts[f] = p.read_text(encoding="utf-8")
    for f in sorted((root / "formal" / "links").glob("*.lean*")):
        code = re.sub(r"/-.*?-/", "", f.read_text(encoding="utf-8"), flags=re.S)
        code = re.sub(r"--[^\n]*", "", code)
        if re.search(r"\b(sorry|admit)\b", code) or re.search(r"^\s*axiom\s", code, re.M):
            rep.fail(f"{f.relative_to(root).as_posix()}: contains sorry/admit/axiom")
    names = []
    for r in lean_rows:
        for th in r["link_theorem"].split(","):
            th = th.strip()
            names.append(th)
            short = th.split(".")[-1]
            if r["link_file"] in texts and not re.search(
                    rf"^\s*(theorem|lemma)\s+{re.escape(short)}\b", texts[r["link_file"]], re.M):
                rep.fail(f"{r['id']}: link theorem {th} not declared in {r['link_file']}")
    names.append(cfg["meta"]["composed_theorem"])
    asm = root / "formal" / "links" / "assemble.py"
    if asm.is_file():
        a = subprocess.run([sys.executable, str(asm), "--check"], cwd=root, capture_output=True, text=True)
        if a.returncode != 0:
            rep.fail("formal/links/assemble.py --check: generated link files are stale\n" + a.stderr)
    if lean:
        comp = root / cfg["meta"]["composed_file"]
        with tempfile.TemporaryDirectory() as td:
            src = pathlib.Path(td) / "LinksAxioms.lean"
            body = comp.read_text(encoding="utf-8")
            body += "\n" + "\n".join(f"#print axioms {n}" for n in sorted(set(names))) + "\n"
            src.write_text(body, encoding="utf-8")
            r = subprocess.run([lean, str(src)], capture_output=True, text=True, cwd=td)
            out = r.stdout + r.stderr
            if r.returncode != 0 or re.search(r": error", out):
                rep.fail("Lean: the composed link file does not elaborate:\n" + out[-3000:])
            else:
                for n in sorted(set(names)):
                    m = re.search(rf"'{re.escape(n)}' depends on axioms: \[([^\]]*)\]", out)
                    m0 = re.search(rf"'{re.escape(n)}' does not depend on any axioms", out)
                    if m0:
                        continue
                    if not m:
                        rep.fail(f"Lean: no #print axioms answer for {n}")
                        continue
                    axs = {x.strip() for x in m.group(1).replace("\n", " ").split(",") if x.strip()}
                    bad = axs - STD_AXIOMS
                    if bad:
                        rep.fail(f"Lean: {n} depends on non-standard axioms {sorted(bad)}")
                    else:
                        rep.note(f"axioms {n}: {sorted(axs)}")
    else:
        rep.note("Lean step skipped (no --lean): #print axioms not run")
    return rep


def run(root: pathlib.Path, lean: str | None, quiet: bool) -> int:
    rep = check(root, lean, quiet)
    if not quiet:
        for n in rep.notes:
            print("note:", n)
    for f in rep.fails:
        print("FAIL:", f)
    cfg = tomllib.loads((root / "proofs" / "LINKS.toml").read_text(encoding="utf-8"))
    counts: dict[str, int] = {}
    for r in cfg.get("link", []):
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print(f"CHECK-LINKS rows={len(cfg.get('link', []))} side_paths={len(cfg.get('side_path', []))} "
          f"status={dict(sorted(counts.items()))} result={'fail' if rep.fails else 'pass'}")
    return 1 if rep.fails else 0


# ---------------------------------------------------------------- self-test (planted mutants)

def copy_tree(root: pathlib.Path, dst: pathlib.Path):
    for rel in ["proofs", "formal/links", "formal/stack/Closed.lean"]:
        s = root / rel
        d = dst / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        if s.is_dir():
            shutil.copytree(s, d)
        else:
            shutil.copy2(s, d)
    for p in (root / "crates").glob("*/src/**/*.rs"):
        d = dst / p.relative_to(root)
        d.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, d)


def mutate(path: pathlib.Path, old: str, new: str):
    t = path.read_bytes().decode("utf-8")
    if old not in t:
        raise SystemExit(f"self-test: mutant anchor not found in {path}: {old!r}")
    path.write_bytes(t.replace(old, new, 1).encode("utf-8"))


MUTANTS = [
    # (name, file, old, new, needs_lean, expected substring of a failure message)
    ("drop_check_at_call_site", "crates/dos-pep/src/lib.rs",
     "        let checked = check::run(self.keys, self.revocations, req, now, ctx.as_deref())\n"
     "            .map_err(|code| self.refuse(code, now, &digests))?;",
     "        let checked = check::run_unchecked(req, now);", False, "call site"),
    ("spend_at_caller_time", "crates/dos-pep/src/lib.rs",
     ".try_spend_at(req.token_id, checked.expires_at, now);",
     ".try_spend_at(req.token_id, checked.expires_at, req.now_unix_ms);", False, "call site"),
    ("unlisted_pep_caller", "crates/dos-ui/src/server.rs",
     "use dos_audit::", "fn sneak() { let _p = dos_pep::Pep::new(&K, &R, &S, &A); }\nuse dos_audit::", False, "UNLISTED CALLER"),
    ("unlisted_mint_caller", "crates/dos-llm/src/lib.rs",
     "\n", "\nfn sneak2(m: &M) { let _ = m.mint(&p, &[], None, &[], &n, &t, 0); }\n", False, "UNLISTED CALLER"),
    ("unlisted_store_spend", "crates/dos-cli/src/lib.rs",
     "\n", "\nfn sneak3(s: &S) { let _ = s.try_spend(\"x\", 1); }\n", False, "UNLISTED CALLER"),
    ("authority_bypass_caller", "crates/dos-llm/src/gate.rs",
     "\n", "\nfn sneak4() { let _ = dos_authority::chain::validate_chain(&[], 0); }\n", False, "UNLISTED CALLER"),
    ("link_theorem_sorry", "formal/links/Links.lean.in",
     "  ⟨(rust_clock_admissible st t).1, (rust_clock_admissible st t).2.1,\n"
     "    auth_dos_oblig S env rightOf R chain _ a h⟩",
     "  sorry", False, "sorry"),
    ("link_theorem_missing", "proofs/LINKS.toml",
     'link_theorem = "Links.link_check_store, ', 'link_theorem = "Links.link_check_store_gone, ', False, "not declared"),
    ("claim_refined_on_other_sha", "proofs/LINKS.toml",
     'refinement_status = "OPEN"  # pep', 'refinement_status = "REFINED"  # pep', False, "claims REFINED"),
    ("link_theorem_custom_axiom", "formal/links/Links.lean.in",
     "namespace Links\n", "namespace Links\n\naxiom planted : False\n", False, "axiom"),
]


def self_test(root: pathlib.Path, lean: str | None) -> int:
    print("== base")
    if run(root, lean, True) != 0:
        print("SELF-TEST FAIL: the base does not pass, mutants would prove nothing")
        return 1
    with tempfile.TemporaryDirectory() as td:
        dst = pathlib.Path(td)
        copy_tree(root, dst)
        rep = check(dst, None, True)
        if rep.fails:
            print("SELF-TEST FAIL: the unmutated copy fails, so a kill would prove nothing:")
            for f in rep.fails:
                print("   ", f)
            return 1
        print("  control: unmutated copy passes")
    killed = 0
    for name, rel, old, new, needs_lean, why in MUTANTS:
        with tempfile.TemporaryDirectory() as td:
            dst = pathlib.Path(td)
            copy_tree(root, dst)
            mutate(dst / rel, old, new)
            if rel.startswith("formal/links/") and rel.endswith(".in"):
                # regenerate as a developer would, so only the sorry/axiom checks can catch it
                subprocess.run([sys.executable, str(dst / "formal/links/assemble.py")],
                               cwd=dst, capture_output=True)
            rep = check(dst, lean if needs_lean else None, True)
            ok = any(why in f for f in rep.fails)
            killed += ok
            print(f"  {'killed' if ok else 'SURVIVED'}  {name}: {rep.fails[0][:150] if rep.fails else ''}")
    print(f"SELF-TEST {killed}/{len(MUTANTS)} killed")
    return 0 if killed == len(MUTANTS) else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    ap.add_argument("--lean", type=str, default=None)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    root = a.root.resolve()
    if a.self_test:
        return self_test(root, a.lean)
    return run(root, a.lean, a.quiet)


if __name__ == "__main__":
    sys.exit(main())
