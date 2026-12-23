#!/usr/bin/env bash
# Verus on the authority attenuation core of the tree at ROOT (default: repo root). The crate root
# verif-inputs/authority-verus/lib.rs mounts the SHIPPED attn.rs by #[path]; the specs and proofs are
# inside it (cfg(verus_keep_ghost)). Needs `verus` on PATH (official release) and its pinned
# toolchain. Prints Verus' "verification results" line; exit = Verus' exit.
set -euo pipefail
root="$(cd "${1:-$(dirname "$0")/../..}" && pwd)"
cd "$root/verif-inputs/authority-verus"
exec "${VERUS:-verus}" lib.rs --crate-type=lib --edition=2021 --crate-name authority_verus
