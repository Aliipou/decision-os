#!/usr/bin/env python3
"""Lines of workspace Rust code linked into a binary: the trusted computing base of the process
that holds the keys (design/keyd-split.md section 5).

Usage: python3 scripts/tcb-count.py PACKAGE [PACKAGE...]   (run from the repo root)

For each package: the closure of its *normal* dependencies (no dev, no build deps) from
`cargo metadata --offline`, restricted to workspace members, and for each member crate:
  raw   = all lines of every .rs file under src/
  code  = raw minus blank lines, // comment lines, and #[cfg(test)] / #[cfg(kani)] items
Third-party crates (ed25519-dalek, sha2, rusqlite/sqlite, serde_json, std) are listed by
name and not counted: they are trusted in every layout and the split does not change that.
"""
import json
import os
import re
import subprocess
import sys

TEST_ATTR = re.compile(r"^\s*#\[cfg\((test|kani)\)\]")


def code_lines(text):
    lines = text.splitlines()
    out = 0
    i = 0
    while i < len(lines):
        line = lines[i]
        if TEST_ATTR.match(line):
            # Skip the attributed item: up to its matching closing brace (or a `;` item).
            depth = 0
            started = False
            i += 1
            while i < len(lines):
                l = lines[i]
                depth += l.count("{") - l.count("}")
                if "{" in l:
                    started = True
                i += 1
                if (started and depth <= 0) or (not started and l.rstrip().endswith(";")):
                    break
            continue
        s = line.strip()
        if s and not s.startswith("//"):
            out += 1
        i += 1
    return out


def count_crate(src_dir):
    raw = code = 0
    for root, _, files in os.walk(src_dir):
        for f in files:
            if f.endswith(".rs"):
                with open(os.path.join(root, f), encoding="utf-8") as fh:
                    t = fh.read()
                raw += len(t.splitlines())
                code += code_lines(t)
    return raw, code


def main():
    pkgs = sys.argv[1:]
    if not pkgs:
        print(__doc__)
        return 2
    meta = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked"]
            + (["--offline"] if os.environ.get("KEYD_SPLIT_OFFLINE") else []),
            check=True,
            capture_output=True,
        ).stdout
    )
    members = set(meta["workspace_members"])
    by_id = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    name_to_id = {by_id[m]["name"]: m for m in members}

    def closure(root):
        seen, stack = set(), [root]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for d in nodes[cur]["deps"]:
                kinds = {k["kind"] for k in d["dep_kinds"]}
                if None in kinds:  # normal dependency
                    stack.append(d["pkg"])
        return seen

    for name in pkgs:
        ids = closure(name_to_id[name])
        ws = sorted(by_id[i]["name"] for i in ids if i in members)
        ext = sorted({by_id[i]["name"] for i in ids if i not in members})
        total_raw = total_code = 0
        print(f"== {name}: {len(ws)} workspace crates linked")
        for c in ws:
            src = os.path.join(os.path.dirname(by_id[name_to_id[c]]["manifest_path"]), "src")
            raw, code = count_crate(src)
            total_raw += raw
            total_code += code
            print(f"   {c:20s} raw {raw:6d}  code {code:6d}")
        print(f"   {'TOTAL':20s} raw {total_raw:6d}  code {total_code:6d}")
        print(f"   third-party crates (not counted): {len(ext)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
