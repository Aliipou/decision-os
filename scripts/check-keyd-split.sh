#!/usr/bin/env bash
# The keyd split (design/keyd-split.md section 4, decision D-05):
#  - the untrusted relay links no crate that holds or uses a secret, nor the executor;
#  - the executor links no minter (it verifies and runs; it cannot sign a decision);
#  - positive controls: dos-keyd links dos-kernel and dos-executor links dos-pep, so the
#    checks can see a crate when it is there.
set -euo pipefail
# Locally without network: KEYD_SPLIT_OFFLINE=1.
off=${KEYD_SPLIT_OFFLINE:+--offline}
tree_of() { cargo tree -p "$1" -e normal --prefix none --locked $off; }
forbidden='^(dos-kernel|dos-pep|dos-store|dos-audit|dos-authority|dos-decision|dos-gateway|dos-ui|dos-executor|dos-keyd|rusqlite) '
if hits=$(tree_of dos-relay | grep -E "$forbidden"); then
  echo "dos-relay links key-holding crates:"; printf '%s\n' "$hits" | sort -u; exit 1
fi
if hits=$(tree_of dos-executor | grep -E '^(dos-kernel|dos-keyd|dos-decision|dos-authority|dos-gateway|dos-ui) '); then
  echo "dos-executor links a minter or policy crate:"; printf '%s\n' "$hits" | sort -u; exit 1
fi
if ! tree_of dos-keyd | grep -q '^dos-kernel '; then
  echo "positive control failed: dos-keyd does not link dos-kernel"; exit 1
fi
if ! tree_of dos-executor | grep -q '^dos-pep '; then
  echo "positive control failed: dos-executor does not link dos-pep"; exit 1
fi
echo "ok: dos-relay links no key-holding crate; dos-executor links no minter"
