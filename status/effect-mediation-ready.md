# Status: effect-mediation-ready

Branch `infra/effect-mediation-ready`. Goal: make the code ready for effect mediation, so
the PEP's refusals are pinned by conformance vectors that are checked against the oracle,
and the axioms the PEP enforces have tests that try to break them.

## What changed

- `executor` conformance area. Rust: `crates/dos-core-adapter/src/areas/executor.rs` runs
  one `dos_pep::Pep::execute` per case (fixed signing seed, stub key store, revocation,
  spent store, audit sink and effect, chosen by the case). 37 vectors in
  `conformance/vectors/executor/`, one per refusal code (31) plus 6 runs.
- Oracle: `conformance/adapters/oracle-decision-os-min/executor_area.py` runs the same
  request through the frozen oracle's `decision_os_min/execute.py` `Executor.execute`. The
  translation (signing with the oracle kernel, ISO expiry, a fixed clock, one pinned key)
  is documented at the top of that file. The oracle manifest now requires `executor`.
- `conformance/gen/executor_from_oracle.py` runs every executor vector through the oracle.
  Where the oracle answers `expected`, nothing is added. Where it does not, the vector gets
  `oracle_expected` (the oracle's answer) and a written `divergence`. A difference with no
  written reason fails the script. `--check` writes nothing.
- `crates/dos-pep/tests/axiom_breakers.rs`: 4 tests (binding to another action, replay,
  an evaluator raising DENY, a dropped LIMIT obligation). They pin current behaviour.
- `executor_table.rs` writes a vector only when its file does not exist (it used to
  rewrite), so the oracle fields are never stripped.

Where `expected` comes from: the Rust refusal codes of `design/pep.md`. The oracle has no
such codes, so it cannot author them. What comes from the oracle is whether the effect runs
and why not, for every vector, in CI (the oracle adapter) and in the generator.

## Oracle against Rust (ESCALATION E-EXEC)

16 agree. 21 differ, each with a reason: 8 where the oracle runs the effect and Rust
refuses (kid, version, not-before, presented token, revocation (2), epoch, live LIMIT
obligation), 12 where both refuse for a different reason, 1 where both run the effect
(`effect-panicked`). No case where the oracle refuses and Rust runs the effect.

## Evidence (Windows, 1.96.0 GNU toolchain, 2026-12-14)

```
cargo test --locked -p dos-core-adapter -p dos-pep
  dos-core-adapter unittests: 9 passed (includes executor_vectors_match_the_refusal_table)
  dos-pep attacks 10, axiom_breakers 4, crash 5, props 6, redteam_pep 12, refusals 6: all passed
cargo test --locked -p dos-conformance --no-fail-fast
  effect_mediation_profile 8 passed; redteam_runner 16 passed, 4 failed (rt_h3, rt_h10,
  rt_h11 x2: the Windows-only environment failures listed in docs/PROJECT.md section 3)
dos-conformance --adapter dos-core-adapter.exe --area executor --require executor
  summary: 37 cases (ok 37, FAIL 0, ...)  result: PASS
dos-conformance --adapter python -I -B adapter.py --oracle --area selftest --area meet --area executor
  summary: 160 cases (ok 160, FAIL 0, ...)  result: PASS
dos-conformance --adapter dos-core-adapter.exe (all areas, --case-timeout 180)
  summary: 832 cases (ok 825, FAIL 0, unsupported 1, superseded 6)
  the unsupported case is install/json-symlinked-file: Windows without symlink rights, unchanged by this branch
python -B -I conformance/gen/executor_from_oracle.py --check
  37 vectors: oracle agrees 16, differs 21 (each with a reason); would change 0
cargo clippy --locked -p dos-core-adapter -p dos-pep --all-targets -- -D warnings: clean
scripts/check-rust-policy.sh: ok; scripts/check-protected.sh: unchanged
```

## Not done

- The fingerprint area is not here. PR #11 (`task/e13-pep`) adds it with 66 vectors
  generated from the oracle, which is the owner's E13.2 decision. This branch's earlier
  hand-written fingerprint vectors were parked on the local branch
  `wip/fingerprint-handwritten` and not pushed.
- KNOWN_GAPS CS-1 is only partly met: of the five DM-1 paths only the non-object decision
  has a vector, and the vectors check the refusal code, not the audit entry.
- No red-team or verifier round on this branch. The axiom-breaker tests were not run
  against mutants.
- The gateway still decides with `PolicyEngine`; an MCP allow is not yet a signed one-time
  spend through the PEP (`effect_mediation_profile.rs`, commit 4b796fd, records that gap).
