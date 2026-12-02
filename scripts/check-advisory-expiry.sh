#!/usr/bin/env bash
# Advisory exceptions must not outlive their date, and the reason they are safe
# must stay true.
#  1. Every ignore in deny.toml carries "EXPIRES yyyy-mm-dd"; fail once it passed.
#  2. Every id ignored by cargo audit in a workflow is also in deny.toml.
#  3. RUSTSEC-2026-0620 is safe only while no build selects the AVX-512 backend of
#     curve25519-dalek: no avx512 / target-cpu=native in configs or workflows, the
#     fiat backend stays in .cargo/config.toml, and every nightly job sets it too.
# Usage: check-advisory-expiry.sh [today as yyyy-mm-dd]  (argument for the self-test)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
today="${1:-$(date -u +%Y-%m-%d)}"
bad=0
err() { echo "advisory-expiry: $*"; bad=1; }

ids="$(sed -n '/^ignore = \[/,/^\]/p' deny.toml | grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' | sort -u || true)"
for id in $ids; do
  line="$(grep -E "id = \"$id\"" deny.toml || true)"
  d="$(grep -oE 'EXPIRES [0-9]{4}-[0-9]{2}-[0-9]{2}' <<<"$line" | awk '{print $2}' || true)"
  if [ -z "$d" ]; then err "$id has no 'EXPIRES yyyy-mm-dd' in its reason"; continue; fi
  if [[ "$d" < "$today" ]] || [[ "$d" == "$today" ]]; then err "$id expired on $d (today $today)"; fi
done

for id in $(grep -ohE -- '--ignore RUSTSEC-[0-9]{4}-[0-9]{4}' .github/workflows/rust-strict.yml | awk '{print $2}' | sort -u); do
  grep -qx "$id" <<<"$ids" || err "cargo audit ignores $id but deny.toml does not"
done

if grep -qx RUSTSEC-2026-0620 <<<"$ids"; then
  hits="$(grep -rnE 'avx512|target-cpu=native' .cargo Cargo.toml crates/*/Cargo.toml .github/workflows 2>/dev/null | grep -v 'check-advisory-expiry' || true)"
  [ -z "$hits" ] || err "AVX-512 or target-cpu=native found while RUSTSEC-2026-0620 is ignored: $hits"
  grep -q "curve25519_dalek_backend=\"fiat\"" .cargo/config.toml || err ".cargo/config.toml no longer selects the fiat backend"
  for wf in .github/workflows/*.yml; do
    case "$wf" in *oracle-*) continue ;; esac
    if grep -q 'rust-toolchain@nightly' "$wf" && ! grep -q 'curve25519_dalek_backend=\\"fiat\\"\|curve25519_dalek_backend="fiat"' "$wf"; then
      err "$wf uses nightly without forcing the fiat dalek backend"
    fi
  done
fi

[ "$bad" = 0 ] && echo "advisory exceptions: ok (${ids:-none}; today $today)"
exit "$bad"
