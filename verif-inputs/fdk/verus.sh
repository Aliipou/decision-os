#!/usr/bin/env bash
# Verus on the legitimacy layer of the tree at ROOT (default: repo root). The crate root
# verif-inputs/fdk-verus/lib.rs mounts the SHIPPED files (legit.rs, error.rs, verdict.rs) by #[path];
# the specs and proofs are inside those files (cfg(verus_keep_ghost)). Needs `verus` on PATH (official
# release) and its pinned toolchain. Prints Verus' "verification results" line; exit = Verus' exit.
set -euo pipefail
root="$(cd "${1:-$(dirname "$0")/../..}" && pwd)"
cd "$root/verif-inputs/fdk-verus"
exec "${VERUS:-verus}" lib.rs --crate-type=lib --edition=2021 --crate-name fdk_verus
