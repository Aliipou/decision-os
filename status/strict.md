# strict: machine-enforced Rust standards

## What changed
- `scripts/check-rust-policy.sh` and `scripts/test-check-rust-policy.sh` (4 rule groups, 25 self-test cases).
- `deny.toml` for the root workspace.
- `.github/workflows/rust-strict.yml`: policy, deny, audit, test (3 OS), doc, msrv, fuzz.
- `docs/STANDARDS.md`: every gate, the rule it enforces, how to run it.
- `publish = false` added to `dos-audit` and `dos-store` (they have path-only dependencies, so
  cargo-deny `wildcards = "deny"` flagged them as public crates). No other source change.

## Evidence
Policy self-test (Git Bash, Windows): `passed 25, failed 0`
```
ok   clean-tree (exit 0)
ok   a-trait-import (exit 1, ed25519-strict)
ok   a-field-verify (exit 1, ed25519-strict)
ok   a-verify-batch (exit 1, ed25519-strict)
ok   b-no-lint-inherit (exit 1, unsafe)
ok   b-no-workspace-forbid (exit 1, unsafe)
ok   b-core-no-attribute (exit 1, unsafe)
ok   c-systemtime / c-instant / c-fs / c-net / c-process / c-env / c-chrono-dep (exit 1, core-purity)
ok   d-dbg / d-todo-macro / d-unimplemented (exit 1, debug-macros)
ok   d-todo-comment / d-fixme-comment (exit 1, todo-issue)
ok   ok-todo-with-issue, ok-fs-in-cfg-test, ok-violation-in-comment-and-string,
     ok-fs-outside-core, ok-verify-strict, ok-fs-in-tests-dir (exit 0)
passed 25, failed 0
```
Policy on the real tree: `check-rust-policy: ok` (zero findings, zero false positives; about 40 s on Windows
because of process spawn cost, much faster on Linux).

cargo-deny 0.22.2 (prebuilt binary, local): first run failed `bans` (wildcard on dos-audit and dos-store,
fixed with `publish = false`); after the fix `advisories ok, bans ok, licenses ok, sources ok`.
cargo-audit 0.23.0 (prebuilt, local): `Loaded 1571 security advisories ... Scanning Cargo.lock for
vulnerabilities (104 crate dependencies)`, no findings.

Licenses in Cargo.lock (cargo metadata): Apache-2.0, MIT, BSD-3-Clause, Unicode-3.0, Zlib, Unlicense,
Apache-2.0 WITH LLVM-exception; BSD-1-Clause, BSL-1.0, LGPL-2.1-or-later appear only as the unused side of an OR.

fmt: `cargo fmt --all` no changes. clippy `--workspace --all-targets --no-deps -- -D warnings -A clippy::chunks_exact_to_as_chunks`: exit 0
(one pre-existing cargo warning: unused `repository` key in `workspace.package`).

## Real violations found in the current tree
None for the policy script. The only fix was `publish = false` (above).

## NOT done / never run
- `rust-strict.yml` has never run on GitHub. Not machine-validated as YAML (no parser available; Python unusable,
  no node yaml library); `git diff --check` clean and read by hand. Jobs never run: policy, deny, audit, test
  (ubuntu, macos, windows), doc, msrv, fuzz (fuzz and fuzz-conformance).
- Not run locally: `cargo test` on macOS or Linux, `cargo doc -D warnings`, MSRV job, any fuzz target
  (needs nightly and cargo-fuzz; disk). `fuzz-conformance` is `continue-on-error` until it is known to build.
- The `test` job may fail on macOS or Windows for reasons not seen here (for example tests that call python).
- cargo-deny `multiple-versions` is `warn` only.
