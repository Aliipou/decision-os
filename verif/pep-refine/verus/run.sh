#!/usr/bin/env bash
# Usage: VERUS=/path/to/verus RUSTC=/path/to/verus-pinned/rustc bash run.sh [crate root] [extra verus args]
# Builds the dos-core stand-in with the Verus-pinned rustc, then runs Verus on the harness.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${OUT:-$here/out}"; mkdir -p "$out"
root="${1:-$here/lib.rs}"; shift || true
"$RUSTC" --edition 2021 --crate-type rlib --crate-name dos_core "$here/fake/dos_core.rs" -o "$out/libdos_core.rlib"
"$VERUS" "$root" --crate-type=lib --edition=2024 --crate-name dos_pep -L "$out" \
  --extern "dos_core=$out/libdos_core.rlib" "$@"
