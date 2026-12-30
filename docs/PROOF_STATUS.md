# Proof status, layer by layer

Checked on 2026-12-30 against `rust/integrate` @ `40b281a` and the CI logs named below.
**A proof is valid only for the exact code and assumptions it covers.**

**Short answer: every layer has a proof task, but the work is not finished.** The model of the
whole stack is proved. Three layers also have a proof on their Rust code, but only on branches
that are not merged. No layer that ships today has a full proof of its Rust code, and no code
proof is connected to the top theorem yet.

## The four levels

| Level | Meaning |
|---|---|
| Model | A Lean model of the layer has the property |
| Bounded | Kani checks the property on the real Rust code, for inputs up to a fixed size |
| Code | The real Rust code is proved to match the model, for all inputs (Verus, or Aeneas and Lean) |
| Linked | The code proof replaces the model inside the top theorem |

## What CI proves on `rust/integrate` today

| Check | Result | Run |
|---|---|---|
| Lean 4.36.0, 9 files | 915 theorems, no `sorry`, standard axioms only | [52677888472](https://github.com/Aliipou/decision-os/actions/runs/52677888472) |
| Kani, real code | 20 of 20 harnesses verified (11 `dos-core`, 9 `dos-authority`) | same run |
| Top theorem is not vacuous | 15 of 15 weakened hypotheses break the proof | [52677888300](https://github.com/Aliipou/decision-os/actions/runs/52677888300) |

The top theorem, `Stack.no_unauthorized_effect`, says that in the model every effect was
legitimate, authorized, spent once and audited. For the composed model, these are still
hypotheses: decision signing, the executor, canonical form, complete mediation, no late remote
effect, and unforgeable Ed25519 signatures. It also assumes no hash collision in the run.

## Decision OS layers

| Layer | Model | Bounded | Code | Linked | Next step |
|---|---|---|---|---|---|
| Verdict lattice (`dos-core`) | yes | yes, up to 4 inputs | on `refine/fdk` | no | merge that branch |
| Enforcement point (`dos-pep`) | yes | PR #7 | **CI green on `refine/pep`**: Verus and Aeneas, 15 of 15 Lean mutants killed | no | update the branch, open a PR |
| Authority chain (`dos-authority`) | yes | yes | **CI green on `refine/authority`**: Verus and Aeneas, 4 of 4 mutants killed | no | open a PR; then use the chain on the live path |
| Legitimacy and consent (`dos-consent`) | yes | one harness, not run in CI | **CI green on `refine/fdk`**: Verus and Aeneas, 9 of 9 mutants killed | no | update the branch, open a PR |
| Audit log (`dos-audit`) | yes | PR #55, red | PR #55, red | no | fix PR #55 |
| Token store (`dos-store`) | yes | no | no; recorded runs are checked against the TLA+ model in PR #59 | no | merge #59, then prove the code |
| Decision signing (`dos-kernel`) | PR #53 | no | tests only | no | finish #53 |
| Canonical form (`dos-core`) | PR #53 | no | tests, 106 vectors, fuzzing | no | finish #53 |
| Policy decisions (`dos-decision`) | no | no | no | no | write the proof after the open policy fixes |
| Revocation registry | PR #38 | no | no | no | PR #38 was rejected in review; fix it first |
| Broker (`dos-broker`) | no | PR #50 | PR #50: Verus | no | blocked by #18 and #49 |
| Separate key process | no | PR #57, no result yet | no | no | finish #57 |
| Executor and proxy (`dos-exec`) | PR #53 | no | tests only | no | after the proxy fixes |
| Complete mediation | PR #53, if 11 deployment facts hold | no | attack tests in CI under systemd | no | OS sandbox (#37), then a check on a real machine |

"Tests only" is not a proof.

Three facts limit what the table means:
- The refinement branches change the crates they prove. Their proofs say nothing about
  `rust/integrate` until they are merged.
- On the live path the enforcement point receives the policy verdict as its authority input. The
  signed delegation chain of `dos-authority` is not called there. PR #56 records this as a
  checked counterexample.
- The default MCP path still forwards calls without the enforcement point. PR #60 removes it.

## Sluicegate layers

The code is in [Aliipou/sluicegate](https://github.com/Aliipou/sluicegate).

| Layer | State | Where |
|---|---|---|
| Delegation chain (`validate_chain`) | Verus and Aeneas proofs exist; the PR's mutant check is red | PR #37 |
| Engine (`verify_with`, `verify_consent`) | in progress, red CI | PR #40, on protocol v2 (#39, #44) |
| RefinedRust as a third method | no proof; the tool does not accept the code yet | PR #38 |
| Call gate, sandbox limits | no code proof | planned |

## What stays an assumption

Ed25519 and SHA-256, the Rust compiler, the CPU, the OS kernel and file system, and the proof
tools themselves. A verified crypto library, a protocol proof in Tamarin and reproducible builds
are planned. They make this list smaller, not empty.

## When a layer counts as finished

1. The proof is about the file that ships: same git blob, checked in CI.
2. It is a code proof for all inputs, and it also covers panics and endless loops.
3. Breaking the code on purpose breaks the proof.
4. It is linked at the real call site and feeds the top theorem.
5. Someone other than the author reviewed it.

No layer meets all five today. PR #54 adds the full list of proof obligations (317 rows) and a CI
check for it. Once merged, that list is the source of truth and this page is its summary.
