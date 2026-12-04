# Status: e15-owned (`verify_chain` owned-only, ESCALATION E15)

Branch `task/e15-owned` from `origin/rust/integrate` (7c82417). Owner decision 2026-12-02.

## What changed

- `crates/dos-authority/src/chain.rs`: `verify_chain` takes `&A: TrustAnchors` (was
  `&K: KeyStore`); `verify_chain_owned` removed; `RootTrust` carries kind and domain
  unconditionally and step 2b `check_owner` always runs. `verify_inner` stays private
  (single caller).
- `pdp.rs`: `BuiltinPdp::decide` takes anchors; `decide_owned` removed.
- `lib.rs`: re-export only `verify_chain`; crate docs with a `compile_fail,E0277` doctest
  (a `KeyStore`-only caller does not compile) and a passing twin with `TrustAnchors`.
- `anchor.rs`: docs; Kani harness `owner_check_accepts_exactly_human_covered_roots`.
- Tests: `tests/common/mod.rs` `Keys` is also `TrustAnchors` (human, domain `*`, or
  `owned_by(kind, domain)`); `owner_domain.rs` uses `verify_chain`/`decide`,
  `legacy_path_is_unchanged` replaced by `no_unscoped_path_remains` (asserts `*` accepts,
  narrow domain / machine / empty domain refuse), property renamed
  `owned_implies_star_domain_and_machine_never` (adds: `*` human always accepts); new
  `tests/redteam_owned.rs` (11 attacks).
- `formal/authority/Authority.lean`: additive only (rule 7). `verifyOwned` models Rust
  `verify_chain`, new `grantsOwned` models `decide`; `verify` and `grants` stay unchanged as
  the chain checks without step 2b. Added `verifyOwned_verify`, `verifyOwned_of_verify_false`,
  `grantsOwned_grants`, `grantsOwned_within_root`, `grants_within_domain`,
  `root_outside_domain_refused`, `*_owned_invalid`, and `witness_owned_*` (one refused witness
  per guard).
- Conformance vectors: none touched. No vector area covers chain verification
  (`conformance/vectors/{audit,install,jcs,llm,meet,policy,selftest,sign}`; the `policy`
  `pdp-*` vectors are the policy PDP, not capability chains), so nothing encodes the old
  behaviour and nothing needs `supersedes`.
- Callers: no other crate depends on dos-authority (`grep -rln "dos-authority\|dos_authority"`
  outside the crate: only `.github/workflows/formal.yml`). dos-pep, dos-gateway, dos-cli
  unchanged.

## Evidence

All run on 2026-12-04 in `C:\Users\admin\dos-wt\e15-owned`, toolchain 1.96.0-x86_64-pc-windows-gnu, `-j 2`.
The shared target dir is also used by other worktrees that have their own `dos-authority`,
which made cargo reuse a stale rlib, so the checks below used a separate profile directory
inside the same target dir (`CARGO_PROFILE_E15_INHERITS=dev`, `--profile e15`).

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --profile e15 -j 2 --workspace --all-targets --no-deps -- -D warnings`: `Finished`, exit 0.
- `cargo test --profile e15 --no-fail-fast -p dos-authority -p dos-pep -p dos-gateway -p dos-cli`:
  dos-authority attenuation 16, chain 34, owner_domain 18, pdp 24, props 6, redteam 31,
  redteam_owned 11 passed, doctests 1 passed (the `compile_fail,E0277` one and its passing
  twin); dos-gateway 2+4+7+8 passed; dos-pep 10+5+6+12+6 passed; dos-cli e2e 16 tests. The first
  e2e run had 10 failures because `dos-exec-fake-mcp.exe` was not built for the profile
  (`cargo build --profile e15 --workspace --bins` fixed it), then 1 timing failure
  (`a_planted_approval_does_not_pre_approve_a_call`, "no approval requested") while other
  builds loaded the machine; the rerun `cargo test --profile e15 -p dos-cli --test e2e` gave
  `test result: ok. 16 passed; 0 failed`. dos-cli does not depend on dos-authority.
- Mutants of `anchor.rs::check_owner`, each run with `cargo test -p dos-authority`:
  empty-domain guard removed: 12 failing lines; human guard removed: 17; domain coverage
  removed: 25. The file was restored after each (diff unchanged).
- Lean (`& C:\Users\admin\.elan\bin\lean.exe`, 4.36.0): `formal/authority/Authority.lean`,
  `audit/Audit.lean`, `audit/Verdict.lean`, `pep/Pep.lean` each exit 0. On scratch copies in
  `%TEMP%` with `#print axioms` for every theorem (8, 12, 21, 45 theorems): no axiom outside
  `propext`, `Quot.sound`, `Classical.choice`, no `sorryAx`. `git diff` of Authority.lean
  removes only doc comment lines: no theorem statement is edited or deleted.
- Callers: `grep` over crates, conformance, tests, fuzz, scripts and workflows finds no use of
  dos-authority outside the crate (only the Kani step in `formal.yml`), so dos-pep,
  dos-gateway, dos-cli and the conformance adapters needed no change.

## Not done / open

- Kani is not available locally; CI (`formal.yml`) is the first check of the new Kani harness
  (`anchor.rs::proofs`).
- The protocol's independent red-team and verifier agents have not run; the red-team tests
  here were written by the implementer.
- `spec/INVARIANT_MAP.md` has no OWNER-DOMAIN row (unchanged here; invariant text changes
  need the owner).
