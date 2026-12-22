# Decision OS

Security infrastructure for AI agents. Before an agent's action touches the world, Decision OS
signs a decision bound to that one exact action. An executor runs the effect only with that
decision and a single-use token. Every outcome, permit or refusal, goes into one tamper-evident
audit log. A gateway puts this in front of every MCP server and model API an agent uses, so
policy, authority and consent are checked on the call path, not in the prompt.

This repository is the Rust rewrite. The plan is `RUST_REWRITE.md`; the way work is done is
`CLAUDE.md`. The Rust workspace (`crates/dos-*`), its Lean models (`formal/`) and its CI are on
branch [`rust/integrate`](https://github.com/Aliipou/decision-os/tree/rust/integrate)
(draft PR [#2](https://github.com/Aliipou/decision-os/pull/2)). `main` holds the spec, the
docs and the frozen reference oracles.

## How it fits the stack

Freedom Theory → FDK (legitimacy) → Sluicegate (authority kernel) → **Decision OS (signed
decisions, PEP, gateway)** → audit.

- [Freedom Theory](https://github.com/Aliipou/freedom-theory) is the normative floor (A1-A7:
  ownership, consent, exit). It is by **Mohammad Ali Jannat Khah Doust** (CC BY 4.0).
- [FDK](https://github.com/Aliipou/freedom-decision-kernel) turns it into a DENY-only
  legitimacy check.
- [Sluicegate](https://github.com/Aliipou/sluicegate) checks signed, attenuated capability
  chains: who may act on what.
- Decision OS binds both verdicts to one action, spends the decision once at the PEP, and
  records the outcome in the audit chain.

The software (FDK, Sluicegate, Decision OS) is engineered by Ali Pourrahim. The theory and
every normative claim it carries belong to its author.

## What is achieved and verified

Each line names its evidence. CI runs open with `gh run view <id> -R Aliipou/decision-os`.

- **Formal proofs in CI.** On `rust/integrate` @ `4b6f03a9`, run
  [49837660708](https://github.com/Aliipou/decision-os/actions/runs/49837660708) is green:
  - job `lean` (Lean 4.36.0) elaborates every `formal/**/*.lean` file. It fails on
    `sorry`/`admit` and on any axiom other than `propext`, `Quot.sound` and `Classical.choice`.
    The models are `formal/pep/Pep.lean`, `formal/authority/Authority.lean`,
    `formal/audit/Audit.lean` and `formal/core-v2/CoreV2.lean`.
  - job `kani` (Kani 0.68.0) runs 20 bounded harnesses on the **real Rust code**: 11 on the
    verdict lattice in `dos-core/src/verdict.rs` (for example `deny_is_absorbing` and
    `meet_does_not_amplify`) and 9 in `dos-authority` (for example
    `rights_subset_does_not_amplify`).
- **Implementation tests.** Run
  [46209544177](https://github.com/Aliipou/decision-os/actions/runs/46209544177)
  (`rust-strict` @ `7c824178`: tests on 3 OSes, cargo-deny, cargo-audit, fuzz smoke) is green.
  It is the closure evidence for KNOWN_GAPS SG-1..SG-14 and DM-1..DM-6 (`spec/KNOWN_GAPS.md`).
  It covers, among others:
  - replay and concurrent double-spend: one decision gives at most one effect, also across
    processes that share a store (`dos-pep/tests/attacks.rs`, `dos-store/tests/multiprocess.rs`);
  - no effect after any DENY input (proptest `effect_runs_only_if_every_input_permits`);
  - a payload swapped after signing, a decision re-signed by an untrusted key, a version
    downgrade and reuse for another action are all refused (`dos-pep/tests/attacks.rs`,
    `refusals.rs`);
  - RFC 8785 canonicalization, checked against 106 JCS vectors (`dos-core/tests/canon_vectors.rs`).
- **Conformance.** The AE-1..AE-10 profile and the conformance vectors pass on `4b6f03a9`
  (runs [49837661162](https://github.com/Aliipou/decision-os/actions/runs/49837661162) and
  [49837661049](https://github.com/Aliipou/decision-os/actions/runs/49837661049)).
- **End-to-end theorem (in review).** A stack-wide Lean theorem, `no_unauthorized_effect`,
  states that every real effect carries a signed, non-DENY decision for that exact action, with
  an earlier authority check, exactly one granted spend, and an audit entry or a reconciliation
  record. Lean checks it with the single axiom `propext`. It is proved from one obligation per
  layer. Six of them (FDK, authority, PEP, persistence, fail-closed, audit) are discharged by
  the existing models. When any one hypothesis is weakened to `True`, the proof no longer
  checks. The branch is in review and not yet published.
- **Assurance baseline (in review).** All 104 end-to-end gaps from the owner's brief are
  inventoried with their evidence: 19 TESTED, 43 PARTIALLY_VERIFIED, 2 ASSUMED, 39 OPEN and
  1 OUT_OF_SCOPE. No E2E claim is marked PROVED, because no model is yet linked to the Rust
  code by a refinement proof.

## Verification status

**A proof is valid only for the exact implementation and assumptions it covers.**

The three columns are independent:
- **MODEL_PROVED**: the Lean model of the layer meets its obligation.
- **IMPLEMENTATION_REFINED**: the Rust code is proved to refine that model.
- **END_TO_END_COMPOSED**: the obligation is a hypothesis of the proved top theorem. This says
  nothing about whether the layer meets it.

| Layer | MODEL_PROVED | IMPLEMENTATION_REFINED | END_TO_END_COMPOSED | Evidence on the implementation today |
|---|---|---|---|---|
| FDK legitimacy (CoreV2 semantics) | yes: `CoreV2.lean`, in CI (run 49837660708) | no (no Rust CoreV2 yet) | yes (in review) | Lean model only |
| Authority chain (`dos-authority`) | yes: `Authority.lean`, in CI | no | yes (in review) | 9 bounded Kani harnesses on the real helpers; `chain.rs` tests (run 46209544177) |
| Authority chain (Sluicegate `dag.rs`) | yes: Lean `ChainBundle.chainOk_sound` (lab branch, checked locally) | no; Aeneas refinement in progress | yes (in review) | see [Sluicegate](https://github.com/Aliipou/sluicegate) |
| Decision signing | no: obligation OPEN; Ed25519 EUF-CMA is a named hypothesis | no | yes, as a hypothesis (in review) | sign vectors SG-8..SG-10, strict verify (run 46209544177) |
| PEP and single-use spend | yes: `Pep.lean`, in CI | no | yes (in review) | Kani `deny_is_absorbing` on the real `verdict.rs`; replay and spend-race tests |
| Persistence / atomic spend | holds trivially in the model; concurrency is not modelled | no | yes (in review) | `spend_drop_reopen_is_already_spent`, `multiprocess.rs` `spend_race` |
| Fail-closed | yes (model wrappers and `Pep.store_down_refuses`) | no | yes (in review) | `every_refusal_path_refuses_with_its_code_and_audits` |
| Canonicalization / fingerprint | no: obligation OPEN; collision resistance is a hypothesis | no | yes, as a hypothesis (in review) | 106 JCS vectors, fuzz target `canon` |
| Executor | no: obligation OPEN | no | yes, as a hypothesis (in review) | proxy tests (`dos-exec`) |
| Complete mediation | no: the model can only assume it | no | yes, as a hypothesis (in review) | OPEN; the OS-level boundary is in progress |
| Audit | yes: `Audit.lean`, in CI | no | yes (in review) | `dos-audit` and `crash.rs` tests |

The model files marked "in CI" pass run 49837660708. The proofs that they discharge each stack
obligation are part of the end-to-end theorem in review.

Two obligations are shown to be necessary, not only used, by checked counterexamples. Without
mediation, a reachable trace has an unauthorized effect. Without fail-closed, a timed-out check
that answers ALLOW reaches a resource whose owner never consented.

## In review and in progress

In review (2026-12-22):
- [PR #16](https://github.com/Aliipou/decision-os/pull/16): safety fixes from the theory audit,
  including a built-in gateway self-protection deny. Approved by an independent verifier;
  waiting for green CI.
- [PR #35](https://github.com/Aliipou/decision-os/pull/35): consent v2 (durable clock, shared
  use log, rule order). Approved by an independent verifier; waiting for CI.
- The end-to-end theorem and the assurance baseline (above).

In progress (not done):
- Aeneas refinement of the real Sluicegate `dag.rs` (`validate_chain`) to its Lean model.
- Verus directly on `dag.rs`.
- The OS-level execution boundary (MEDIATION-01), so that an agent cannot reach a tool or the
  OS except through the PEP.
- A swap to a verified crypto library (libcrux) is planned.

## Known limitations and trusted base

The guarantees rest on the following. Each is stated so that it can be checked.
- **Cryptography.** Ed25519 is assumed EUF-CMA secure, and SHA-256 collision resistant. Both
  are named hypotheses of the Lean theorem, not axioms.
- **Execution boundary.** Until the OS-level boundary lands, complete mediation is an
  assumption. Nothing yet stops an agent that already has direct tool or OS access.
- **OS, store and clock.** The OS kernel and file system, the spent-token store (one host;
  multi-node is out of scope), and the caller's clock are trusted.
- **Compiler and tools.** rustc/LLVM, the Lean 4.36.0 kernel, and Kani 0.68.0 with CBMC are
  trusted. Kani results are bounded.
- **Models and code.** Every MODEL_PROVED row is about a Lean model. No layer is
  IMPLEMENTATION_REFINED yet; that refinement is the next milestone.

Open items are tracked in `spec/KNOWN_GAPS.md` and `ESCALATION.md`.

## Reproduce

```bash
# docs tests on main
python -m pytest tests/docs -q

# CI evidence
gh run view 49837660708 -R Aliipou/decision-os   # lean + kani
gh run view 46209544177 -R Aliipou/decision-os   # rust-strict

# on rust/integrate
git checkout rust/integrate
cargo test --workspace
cargo test -p dos-pep --test attacks
cargo test -p dos-store --test multiprocess
lean formal/pep/Pep.lean                                 # Lean 4.36.0
cargo kani -p dos-core && cargo kani -p dos-authority    # Linux
```

## Layout

| Path | What |
|---|---|
| `oracle/decision-os-min/` | The Python kernel, executor and gateway (shipped as `decision-os-min`). Frozen reference. |
| `oracle/sluicegate-py/` | sluicegate: capability authority, Rust TCB, Lean and TLA+ models. Frozen reference. |
| `oracle/contracts-spec/` | The Authority Enforcement Profile (AE-1..AE-10) and its conformance suite. Frozen reference. |
| `spec/` | The normative spec. `spec/KNOWN_GAPS.md` lists every gap found in the oracles and what Rust must do instead. |
| `crates/`, `formal/`, `conformance/` | The Rust implementation, the Lean models and the conformance vectors, on `rust/integrate`. |
| `docs/` | `docs/INDEX.md` maps all documentation, including the oracles' own. |

The oracles are imported with their full history and are not edited. Each one's CI runs
unchanged from its directory (`.github/workflows/oracle-*.yml`), and the AE conformance suite
runs against every implementation (`ae-conformance.yml`).

## License

Apache-2.0 (see each oracle's `LICENSE` for the imported code).
