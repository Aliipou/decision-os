# Engineering standards and the gates that enforce them

Every rule below is checked by a machine. A rule without a gate is a wish.
The CI workflow is `.github/workflows/rust-strict.yml` unless noted.
Rule numbers refer to the ground rules in `RUST_REWRITE.md`; the checklist is
`docs/agents/CHECKLIST.md`.

| Gate | Enforces | CI job | Run locally |
| --- | --- | --- | --- |
| Ed25519 strict only | Rule 4: `verify_strict` only. Bans the dalek `Verifier` trait, `verify_batch`, `verify_prehashed` and a dalek-field `.verify(` in non-test code. | `policy` | `bash scripts/check-rust-policy.sh` |
| No unsafe | Rule 3: `unsafe_code = "forbid"` in `[workspace.lints.rust]`, `[lints] workspace = true` in every crate, `#![forbid(unsafe_code)]` in `dos-core` and `dos-pep`. | `policy` | `bash scripts/check-rust-policy.sh` |
| Pure core crates | Rule 3: `dos-core` and `dos-pep` use no system clock, `std::fs`, `std::net`, `std::process`, `std::env` or `chrono` outside `#[cfg(test)]`. | `policy` | `bash scripts/check-rust-policy.sh` |
| No debug leftovers | `dbg!`, `todo!`, `unimplemented!` in non-test code; `TODO` or `FIXME` without an issue reference (`#123` or `issues/123`). | `policy` | `bash scripts/check-rust-policy.sh` |
| Policy self-test | The policy script itself: each rule must fail on a fake tree with one violation, and allowed look-alikes must pass. | `policy` | `bash scripts/test-check-rust-policy.sh` |
| cargo-deny | Supply chain for our workspace: advisories (yanked denied, unmaintained in the workspace), license allowlist, wildcard dependencies denied, multiple versions warned, crates.io only, no git dependencies. Config: `deny.toml`. | `deny` | `cargo deny --manifest-path Cargo.toml check` |
| cargo-audit | RustSec advisories for the root `Cargo.lock`, warnings are errors. | `audit` | `cargo audit --file Cargo.lock --deny warnings` |
| Three-OS tests | CHECKLIST: Windows, macOS and Linux. `cargo test --workspace --locked` on all three, with the toolchain pinned by `rust-toolchain.toml`. | `test` | `cargo test --workspace --locked` |
| Docs build | `cargo doc --workspace --no-deps` with `RUSTDOCFLAGS=-D warnings`, so broken intra-doc links fail. | `doc` | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` |
| MSRV | `rust-version` in `Cargo.toml` is real: the workspace builds with exactly that toolchain. | `msrv` | `RUSTUP_TOOLCHAIN=<rust-version> cargo build --workspace --all-targets --locked` |
| Fuzz smoke | Rule 3: no panic on untrusted input. Each target in `fuzz/fuzz_targets` runs 60 s with a 2 GB RSS limit; any crash fails the job and uploads the artifact. `fuzz-conformance` runs too but does not block until it is known to build. | `fuzz` | `cargo +nightly fuzz run <target> -- -max_total_time=60 -rss_limit_mb=2048` (from `fuzz/`; needs `cargo install cargo-fuzz`) |

Gates that predate this file and live in other workflows:

| Gate | Enforces | Where | Run locally |
| --- | --- | --- | --- |
| Frozen paths | Agent kit, oracle and append-only vectors and findings do not change on a branch. | `protected.yml`, `scripts/check-protected.sh` | `bash scripts/check-protected.sh` |
| Conformance | Rule 2 and 6: every vector through every adapter, no skipped vector. | `conformance.yml` | `conformance/run.sh --all` |
| Formal | Rule 7: Lean files elaborate without `sorry`, Kani harnesses pass. | `formal.yml` | see `formal/audit/README.md` |
| Fast gate | Rule 2: `cargo fmt --check`, clippy with `-D warnings`, tests. | `scripts/gate-fast.sh` | `bash scripts/gate-fast.sh` |

## Adding an exception

- A cargo-deny or cargo-audit advisory exception goes in `deny.toml` with the
  advisory id, a written reason and an expiry date. No bare ignores.
- A policy script false positive is fixed in the script and given a case in
  `scripts/test-check-rust-policy.sh`, never silenced in the code under test.

## Known limits

- The policy script reads text, not the syntax tree. It blanks comments,
  string literals and `#[cfg(test)]` items, but a macro that generates a banned
  call is not seen. Clippy (`unwrap_used`, `panic`, `indexing_slicing`, `todo`,
  `unimplemented`) covers the language-level cases.
- Fuzzing for 60 seconds is a smoke test, not coverage. Long runs belong in a
  scheduled job.
