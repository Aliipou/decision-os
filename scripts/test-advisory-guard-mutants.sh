#!/usr/bin/env bash
# Reviewer mutants for scripts/check-advisory-expiry.sh (PR #6 review). Each mutant breaks the
# stated guarantee (no expiry bypass, AVX-512 never selected); the guard must exit non-zero.
# Prints MISSED for each mutant the guard passes; exits 1 if any was missed. Slow on Windows.
# The two "sanity" mutants must be caught (they validate this harness).
set -u
src="$(cd "$(dirname "$0")/.." && pwd)"
missed=0
run() { # name, mutation-command (run inside the copy)
  local name="$1" cmd="$2" t
  t="$(mktemp -d)"
  (cd "$src" && git ls-files -- .cargo .github scripts deny.toml Cargo.toml "crates/*/Cargo.toml" fuzz | tar -cf - -T - 2>/dev/null) | tar -xf - -C "$t"
  (cd "$t" && git init -q . && git -c user.email=a@b -c user.name=n add -A >/dev/null 2>&1; eval "$cmd")
  if (cd "$t" && bash scripts/check-advisory-expiry.sh >/dev/null 2>&1); then
    echo "MISSED: $name"; missed=$((missed+1))
  else
    echo "caught: $name"
  fi
  rm -rf "$t"
}
run sanity-expired "sed -i s/2027-01-31/2026-01-01/ deny.toml"
run sanity-avx512 "printf '# avx512\n' >> .cargo/config.toml"
run fiat-only-in-comment "printf '# curve25519_dalek_backend=\"fiat\"\n[build]\nrustflags=[\"-C\",\"target-cpu=x86-64\"]\n' > .cargo/config.toml"
run icelake-target-cpu "printf '\n[target.x86_64-unknown-linux-gnu]\nrustflags=[\"-C\",\"target-cpu=icelake-server\"]\n' >> .cargo/config.toml"
run fuzz-manifest-simd "mkdir -p fuzz/.cargo; printf '[build]\nrustflags=[\"-C\",\"target-feature=+avx512ifma,+avx512vl\"]\n' > fuzz/.cargo/config.toml"
run nightly-via-rustup-no-fiat "printf 'name: x\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: rustup toolchain install nightly && cargo +nightly test\n' > .github/workflows/extra.yml"
run nightly-action-fiat-in-comment "printf 'name: x\non: push\n# curve25519_dalek_backend=\"fiat\"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@nightly\n      - run: cargo +nightly test\n' > .github/workflows/extra.yml"
run double-expires "sed -i 's/EXPIRES 2027-01-31/EXPIRES 2027-01-31; EXPIRES 2099-01-01/' deny.toml"
run audit-ignore-eq-form "sed -i 's/--ignore RUSTSEC-2026-0620/--ignore RUSTSEC-2026-0620 --ignore=RUSTSEC-2099-0001/' .github/workflows/rust-strict.yml"
run audit-toml-ignore "printf '[advisories]\nignore=[\"RUSTSEC-2099-0001\"]\n' > .cargo/audit.toml"
echo "missed=$missed"
[ "$missed" -eq 0 ]
