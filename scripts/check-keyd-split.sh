#!/usr/bin/env bash
# The untrusted relay must not link any crate that holds or uses a secret
# (design/keyd-split.md section 4). Fails if `cargo tree` shows one in dos-relay's normal
# dependencies, or if the positive control (dos-keyd links dos-kernel) does not hold.
set -euo pipefail
# Locally without network: KEYD_SPLIT_OFFLINE=1.
off=${KEYD_SPLIT_OFFLINE:+--offline}
forbidden='^(dos-kernel|dos-pep|dos-store|dos-audit|dos-authority|dos-decision|dos-gateway|dos-ui|rusqlite) '
tree=$(cargo tree -p dos-relay -e normal --prefix none --locked $off)
if hits=$(printf '%s\n' "$tree" | grep -E "$forbidden"); then
  echo "dos-relay links key-holding crates:"; printf '%s\n' "$hits" | sort -u; exit 1
fi
if ! cargo tree -p dos-keyd -e normal --prefix none --locked $off | grep -q '^dos-kernel '; then
  echo "positive control failed: dos-keyd does not link dos-kernel"; exit 1
fi
echo "ok: dos-relay links none of the key-holding crates"
