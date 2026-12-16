# Status: workstream G, amendment and federation (`ws/amend`)

Branch `ws/amend`, worktree `D:\dos-wt\amend`, based on `task/td3-td8-td9` (PR #25, Formal Core v2
Lean). Not pushed.

## Done

- Lean: `formal/core-v2/Amendment.lean`, `formal/core-v2/Federation.lean` (exit 0, no sorry,
  only standard axioms; see the gate).
- Entrenched-core gate: `scripts/entrenched_gate.py`, lock + `CONSTITUTION`, CI workflow
  `.github/workflows/entrenched.yml`, mutant script (17 of 17 killed).
- Rust crate `crates/dos-govern`: amendment bundles and verifier, Lean witness generation and
  runner, votable domains, transition clarity gate, plural issuers, handshake, nested scopes,
  pledges/exit, export/import verification.
- Docs: `design/amendment.md`, `design/federation.md`, `docs/RFC-PROCESS.md`.

## Evidence

See the commit message of the crate commit and the report; commands:

```
python scripts/entrenched_gate.py check
python scripts/entrenched_gate_mutants.py
cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-govern
DOS_LEAN=<lean> cargo test -p dos-govern -- --ignored     (real Lean witness)
python scripts/govern_mutants.py                          (Rust mutants)
```