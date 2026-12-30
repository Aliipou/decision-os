#!/usr/bin/env bash
# Run Verus on the REAL dos-audit crate (crate root crates/dos-audit/src/lib.rs, real dos-core and
# sha2). The specs live in crates/dos-audit/src/chain.rs behind cfg(verus_keep_ghost); every other
# item of the crate is external to Verus by default (not verified, not trusted by the proof
# beyond the `Digest` contract (same = equality), see design/refine-audit.md).
# Usage (repo root): VERUS_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu bash verif/audit-refine/verus/verus_real.sh
# The rlib of each direct dependency is taken from cargo's own JSON artifact messages.
set -euo pipefail
TC="${VERUS_TOOLCHAIN:?set VERUS_TOOLCHAIN to the toolchain named in verus version.json}"
json="$(mktemp)"
cargo "+$TC" build -p dos-audit --lib --locked --message-format=json > "$json"
mapfile -t args < <(python3 - "$json" <<'PY'
import json, os, sys
want = {"dos_core", "sha2"}
found, dirs = {}, set()
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") != "compiler-artifact":
        continue
    name = m["target"]["name"].replace("-", "_")
    for f in m["filenames"]:
        if f.endswith((".rlib", ".rmeta", ".so", ".dll", ".dylib")):
            dirs.add(os.path.dirname(f))
        if name in want and f.endswith(".rlib"):
            found[name] = f
missing = sorted(want - set(found))
if missing:
    sys.exit("missing rlibs for direct dependencies: %s" % missing)
for d in sorted(dirs):
    print("-L"); print("dependency=" + d)
for n in sorted(found):
    print("--extern"); print("%s=%s" % (n, found[n]))
PY
)
[ "${#args[@]}" -gt 0 ] || { echo "no dependency arguments computed" >&2; exit 2; }
set -x
verus crates/dos-audit/src/lib.rs --crate-type=lib --crate-name dos_audit --edition=2024 "${args[@]}" "$@"
