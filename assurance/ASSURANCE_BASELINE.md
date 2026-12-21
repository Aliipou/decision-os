# Assurance baseline: E2E-01 .. E2E-104

Built on 2026-12-22 (task F0). This is an inventory, not a verification run: no build, test or prover was run for it. Every status comes from an artifact listed in `EVIDENCE_REGISTRY.md` (EV-nn). A status was never raised from memory, and no status was raised on an agent's word.

Source of the gap list: the owner's brief (Persian), lines 461-765. The titles below are translated. Priorities come from the brief's table (lines 701-705):
- P0: 15, 16, 22, 39, 47, 48, 52, 56, 66, 84, 86.
- P1: 17-21, 30-38, 40-46, 49-55, 57-65, 67-74, 87-94.
- P2: 75-83, 95-104.
- Research: 1-14.
- The brief gives no priority to 23-29 or 85. They are marked `unassigned`.

## Status rules

| Status | Meaning here |
|---|---|
| PROVED | A machine-checked proof of the claim as stated, with tool output (CI run URL, or a status doc quoting exit code and commit). |
| MODEL_CHECKED | Exhaustive or bounded model checking of the claim as stated, with tool output as above. |
| TESTED | Tests of the claim on the implementation, passing in a CI run that can be opened. |
| PARTIALLY_VERIFIED | Some evidence covers only part of the claim. Examples: a model without refinement, a test on one host, an unmerged branch, local-only evidence, evidence that conflicts with the code, or a CI run that cannot be opened. |
| ASSUMED | Stated as an assumption in a ledger; nothing checks it. |
| OPEN | No evidence for the claim. |
| FALSIFIED | A counterexample exists and is unresolved. |
| OUT_OF_SCOPE | Not decidable by engineering evidence. |

The suffix `(local, unpushed)` means the evidence exists only in a local branch on the owner's machine.

Several components have PROVED or MODEL_CHECKED results. Examples are the Lean models in CI and Kani on `dos-core` verdict meet. No E2E claim gets either status, because each claim is stated about the running system, and no model is linked to the code by a refinement proof (E2E-86). The component results show up as partial evidence in the rows below.

## Counts (computed from the table below)

| Area | TESTED | PARTIALLY_VERIFIED | ASSUMED | OPEN | OUT_OF_SCOPE |
|---|---:|---:|---:|---:|---:|
| 1 Theory to logic | 0 | 4 | 0 | 1 | 1 |
| 2 Theory to FDK | 0 | 2 | 0 | 6 | 0 |
| 3 FDK to Sluicegate | 2 | 4 | 0 | 1 | 0 |
| 4 Crypto and identity | 2 | 2 | 2 | 2 | 0 |
| 5 Delegation chain | 6 | 2 | 0 | 1 | 0 |
| 6 Decision and signature | 5 | 2 | 0 | 1 | 0 |
| 7 PEP and execute-once | 3 | 6 | 0 | 0 | 0 |
| 8 Executor and effect | 1 | 4 | 0 | 5 | 0 |
| 9 Audit and forensics | 0 | 6 | 0 | 3 | 0 |
| 10 Multi-agent and distributed | 0 | 2 | 0 | 7 | 0 |
| 11 Formal and implementation | 0 | 6 | 0 | 5 | 0 |
| 12 Operational and ecosystem | 0 | 3 | 0 | 7 | 0 |
| **Total (104)** | **19** | **43** | **2** | **39** | **1** |

No row is PROVED, MODEL_CHECKED or FALSIFIED.

P0 items:
- E2E-47, 48 and 52 are TESTED.
- E2E-15, 16, 22, 39, 66 and 84 are PARTIALLY_VERIFIED.
- E2E-56 (complete mediation) and E2E-86 (refinement) are OPEN.

## Abbreviations

- **DOS@RI**: `Aliipou/decision-os`, branch `rust/integrate` (draft PR #2). The head is `4b6f03a9`. The KNOWN_GAPS closure evidence is at `7c824178`.
- **DOS@main**: `Aliipou/decision-os` `main` `a5273d99`. It holds docs and the frozen oracles only.
- **SG**: `Aliipou/sluicegate` `main` `811abdd8`. The DOS oracle copy is `oracle/sluicegate-py` at `c731f31`.
- **LAB**: `Aliipou/sg-rust-verif-lab`, branch `ci/verification` `cac26bc`. The brief calls this repo private, but `gh api repos/Aliipou/sg-rust-verif-lab` returns `"private": false, "visibility": "public"`.
- **FDK**: `Aliipou/freedom-decision-kernel` `5de945ef`. **FT**: `Aliipou/freedom-theory` `49dc6625`.
- **Repro, Rust**: `cargo +1.96.0-x86_64-pc-windows-gnu test -p <crate> --test <file>`, with the environment from AGENT-BRIEF. **Repro, CI**: `gh run view <id> -R <repo>`.

## Table

| ID | Claim (English) | Prio | Spec location | Implementation location | Verification method | Proof/test artifact | Reproduce | Assumptions | Status |
|---|---|---|---|---|---|---|---|---|---|
| **1. Theory to formal logic** | | | | | | | | | |
| E2E-01 | A1-A7 are fully linked to Lean definitions | Research | FT `for-philosophers/06-axioms.md` | DOS `docs/AXIOM_TABLE.md`@ws/docs 77a718f; DOS@RI `formal/core-v2/CoreV2.lean` | traceability doc | EV-25 (ws/docs); DOS@RI `spec/INVARIANT_MAP.md` (A1..A7 "dropped from the core ... needs Ali") | read the docs | none | PARTIALLY_VERIFIED (local, unpushed). The only map is in a local branch. On RI, the A1..A7 mapping is an open owner question. |
| E2E-02 | Every theorem can be traced to the axioms it derives from | Research | none | DOS@RI `formal/**/*.lean` | Lean `#print axioms` CI guard (standard Lean axioms only) | EV-03 | `gh run view 49837660708 -R Aliipou/decision-os` | none | PARTIALLY_VERIFIED. The guard traces Lean axioms, not theory axioms A1..A7. No theorem-to-axiom table exists. |
| E2E-03 | Consistency and independence of the axioms | Research | none | SG `formal/lean4/FreedomKernel/A0FiniteModel.lean`@ws/a0-model 3061f15 | finite model (consistency witness) | EV-25 (sluicegate `ws/a0-model`, ws/docs status) | not recorded | finite model is faithful | PARTIALLY_VERIFIED (local, unpushed). A consistency witness is claimed for A0 only. Independence is not studied. |
| E2E-04 | Ambiguous definitions (ownership, consent, authority) are made precise | Research | DOS `docs/ASSUMPTIONS.md`@ws/docs 77a718f (34 assumption rows) | none | none | EV-25 | none | none | OPEN. The assumption rows exist only locally, and no disambiguation was checked. |
| E2E-05 | Axioms are kept separate from results (no assumption presented as proved) | Research | SG `ASSUMPTIONS.md` (proved-vs-open table); DOS `docs/ASSUMPTIONS.md` (local) | Lean files | Lean axiom guard; Iris `Print Assumptions` | EV-03, EV-09, EV-25 | see EV | none | PARTIALLY_VERIFIED. Mechanised for Lean and Rocq axioms only. |
| E2E-06 | Normative validity of the axioms | Research | FT | none | needs independent philosophical review; Lean cannot decide it (brief line 488) | none | none | none | OUT_OF_SCOPE (for engineering evidence) |
| **2. Theory to FDK** | | | | | | | | | |
| E2E-07 | A1-A7 are mapped to executable rules (traceability matrix) | Research | FDK README | FDK `formal/Fdk.lean`, `rust/` | none found | FDK tree at 5de945ef has no traceability matrix | none | none | OPEN |
| E2E-08 | The translation of axioms into predicates is correct (formal refinement) | Research | none | FDK `formal/Fdk.lean` | none | none | none | none | OPEN |
| E2E-09 | The implementation cannot drop or weaken a theoretical axiom | Research | DOS `design/constitution.md` (task/constitution) | DOS `dos-decision/src/constitution.rs`@task/constitution 37ae394 (pushed, no PR) | unit tests (status doc) | EV-26 | none | none | OPEN. Layer-0 axioms are compiled in on an unmerged branch, and no preservation argument exists. |
| E2E-10 | Behaviour for undetermined cases (DEFER semantics) | Research | DOS@RI `spec/core-v2-decisive.md`, `spec/formal-core-v2.md` | DOS@RI `formal/core-v2/CoreV2.lean`; `dos-core/src/defer.rs`@task/constitution | Lean (CI), Rust unit tests on a branch | EV-03; EV-26 | `gh run view 49837660708 -R Aliipou/decision-os` | none | PARTIALLY_VERIFIED. Lean model in CI. Typed DEFER in Rust exists only on an unmerged branch. |
| E2E-11 | The legitimacy rules are consistent (conflict analysis) | Research | none | DOS `constitution.rs` (`rule_conflict` DEFER) @task/constitution | none | EV-26 | none | none | OPEN |
| E2E-12 | Coverage of ethical domains (standing, commons, children, animals, future generations) | Research | FDK README | none | none | FDK README states these are intentionally unresolved | none | none | OPEN |
| E2E-13 | Consent detection is correct (authenticity, coercion) | Research | LAB `status/CONSENT_TRUST_ANCHOR_DESIGN.md`; DOS `spec/consent-v2.md`@ws/consent | LAB `tcb/consent.rs`@1a9b9ee; DOS `crates/dos-consent`@ws/consent 6f14a3b | lib tests, engine_conformance, Lean `consentOk_bridge` (status doc) | EV-08; EV-25 | see EV-08 | Ed25519 (E2E-23) | PARTIALLY_VERIFIED (local, unpushed for DOS). Authenticity is covered by the consent trust anchor. Coercion is not addressed. |
| E2E-14 | FDK is theoretically independent (vs Nozick, Pettit, Sen) | Research | FDK README "Independence status: REOPENED" | none | research | FDK README@5de945ef | none | none | OPEN |
| **3. FDK to Sluicegate (legitimacy to authority)** | | | | | | | | | |
| E2E-15 | No path turns a legitimacy DENY into PERMIT (DENY is absorbing) | P0 | DOS@RI `spec/INVARIANT_MAP.md` U-LATTICE, U-VETO | DOS@RI `dos-core/src/verdict.rs`, `dos-pep/src/check.rs` | Kani on the real code (`deny_is_absorbing`, `meet_does_not_amplify`); Lean `formal/pep/Pep.lean`, `formal/audit/Verdict.lean`; proptest `effect_runs_only_if_every_input_permits` | EV-03 (lean+kani success @4b6f03a9); EV-01 (tests @7c824178) | `gh run view 49837660708 -R Aliipou/decision-os`; `cargo test -p dos-pep --test props` | the effect is reachable only through the PEP (E2E-56) | PARTIALLY_VERIFIED. The lattice is model-checked on the real code. The whole-path claim rests on complete mediation (OPEN), and this audit did not establish whether the FDK legitimacy result is a PEP input in Rust. Lean composition does not state per-input obligations (PROJECT.md §6, E14). |
| E2E-16 | Authority never amplifies authority (non-amplification) | P0 | U-ATTEN, U-VETO | DOS@RI `dos-authority/src/chain.rs`, `cap.rs`; `dos-core/src/verdict.rs` | Kani (bounded, real helpers: `rights_subset_does_not_amplify`, `meet_does_not_amplify`); Lean `formal/authority/Authority.lean` (27 theorems, model); tests `chain.rs` | EV-03; EV-01 | as E2E-15; `cargo test -p dos-authority --test chain` | none | PARTIALLY_VERIFIED. Unbounded only in the Lean model, with no refinement (E2E-86). |
| E2E-17 | Owner identity is bound to the capability | P1 | DOS ESCALATION E15 | DOS@RI `dos-authority` `verify_chain_owned`; PR #13 (task/e15-owned 8f94ff5) makes it owned-only | tests `owner_domain.rs`; Kani `owner_check_accepts_exactly_human_covered_roots` (PR #13) | EV-04; EV-26 | `cargo test -p dos-authority --test owner_domain` | none | PARTIALLY_VERIFIED. On RI the un-owned `verify_chain` path still exists. PR #13 is unmerged. |
| E2E-18 | A resource is linked to valid ownership (resource provenance) | P1 | DOS `design/registry.md`@ws/registry | DOS `crates/dos-registry`@ws/registry 8ca2214 | tests and Lean (status doc) | EV-25 | not re-run | none | PARTIALLY_VERIFIED (local, unpushed) |
| E2E-19 | No authority is created without a valid origin (authority provenance) | P1 | U-CHAIN | DOS@RI `dos-authority/src/chain.rs` (root = configured trust anchor) | tests `chain.rs` (SG-6, SG-7, reordered chain) | EV-01 | `cargo test -p dos-authority --test chain` | trust anchors configured correctly | TESTED |
| E2E-20 | The composition fails closed when the two layers disagree | P1 | U-VETO | DOS@RI `dos-exec`, `dos-pep` | tests `proxy.rs:573 engine_error_refuses`, `refusals.rs:446` (SG-13 closure) | EV-01 | `cargo test -p dos-exec --test proxy` | none | TESTED |
| E2E-21 | A legitimacy result cannot be reused in another context (context binding) | P1 | INVARIANT_MAP crosswalk DM M5 to U-SIG + U-VETO | none identified | none | none | none | none | OPEN. The crosswalk is a mapping only. No test binds a legitimacy result to its context. |
| **4. Cryptography and identity** | | | | | | | | | |
| E2E-22 | The capability model refines real signatures (cryptographic refinement) | P0 | SG `ASSUMPTIONS.md`; DOS@RI `spec/sign.md` | DOS@RI `dos-core/src/sign.rs`; SG PR #23 (t5-t6, model-level "signed chain implies abstract chain", unmerged) | sign vectors (SG-8, SG-9, SG-10); Lean model with an explicit `ed25519_euf_cma` axiom (PR #23, not re-checked) | EV-01; EV-28 | `cargo test -p dos-core --test sign_vectors` | EUF-CMA of Ed25519 (E2E-23) | PARTIALLY_VERIFIED. The implementation is tested. The model-level link exists only on an unmerged sluicegate PR. There is no refinement from the DOS model to the signatures. |
| E2E-23 | Ed25519 is secure | unassigned | SG `ASSUMPTIONS.md` (explicit axiom); LAB `formal/iris/theories/Axioms.v` `sig_ok_spec` | DOS `verify_strict` everywhere (rule 4) | assumption; strictness by vectors | EV-09; EV-01 | see EV | Ed25519 EUF-CMA | ASSUMED. The strict-verify implementation is tested (SG-8). |
| E2E-24 | SHA-256 is collision-resistant | unassigned | LAB `status/I1.md` (theorems hold for any H; interpretation needs CR) | `dos-core` fingerprint | assumption | EV-09 | none | SHA-256 CR | ASSUMED |
| E2E-25 | Key lifecycle: generation, rotation, revocation, destruction | unassigned | U-SIG (`kid` lookup) | DOS@RI `dos-core/src/sign.rs` | `kid` vectors only | EV-01 | none | none | OPEN. Only lookup by `kid` is tested. No rotation, revocation or destruction protocol exists. |
| E2E-26 | Key compromise, recovery and root-key compromise | unassigned | DOS `spec/nosuper.md`@ws/nosuper (k-of-n minting) | `dos-core/src/quorum.rs`@ws/nosuper 06d8941 | tests (status doc) | EV-25 | none | none | OPEN. k-of-n minting exists locally. No compromise-recovery protocol exists. |
| E2E-27 | No algorithm confusion (explicit algorithm and version in the signing contract) | unassigned | U-SIG; KNOWN_GAPS SG-9, DM-4 | DOS@RI `dos-core/src/sign.rs` (domain tag, `v`, `kid`) | sign vectors | EV-01 | `cargo test -p dos-core --test sign_vectors` | one algorithm (Ed25519) | TESTED |
| E2E-28 | The signature is bound to identity, resource, action and version | unassigned | U-BIND, U-SIG | DOS@RI `dos-core` fingerprint and sign; `dos-pep` | tests `attacks.rs`, `refusals.rs` (SG-3, SG-9, DM-4) | EV-01 | `cargo test -p dos-pep --test attacks` | none | TESTED |
| E2E-29 | No unintended trust transfer across domains | unassigned | DOS E15 owner domain; `design/federation.md`@ws/amend | `owner_domain.rs` (RI); `crates/dos-govern`@ws/amend 0869c00 | tests | EV-04; EV-25 | `cargo test -p dos-authority --test owner_domain` | none | PARTIALLY_VERIFIED. Domain scoping is tested. Federation exists only locally. |
| **5. Delegation and capability chain** | | | | | | | | | |
| E2E-30 | No authority increase in an unbounded delegation chain | P1 | U-ATTEN | DOS@RI `dos-authority`; old SG `tcb/dag.rs` | Lean `Authority.lean` (CI); Rocq/Iris I1 (unbounded, model of old dag.rs); Verus T9 (copy); Kani bounded | EV-03; EV-09; EV-17; EV-10 | see EV | `sig_ok_spec` oracle | PARTIALLY_VERIFIED. Models only, with no refinement. The Kani-on-real-dag.rs run cannot be opened (EV-10). |
| E2E-31 | Delegation cycles are excluded | P1 | U-CHAIN | DOS@RI `dos-authority/src/chain.rs:175` | test `chain.rs:276 duplicated_link_refused_as_cycle` | EV-04 | `cargo test -p dos-authority --test chain` | none | TESTED |
| E2E-32 | The depth limit is correct for deep chains | P1 | U-CHAIN; KNOWN_GAPS SG-7 | `dos-authority/src/chain.rs` | test `sg7_chain_at_bound_passes_and_bound_plus_one_refused` | EV-01 | as above | none | TESTED. The depth budget of E16 is on PR #10 (unmerged). |
| E2E-33 | Revocation propagates (root, intermediate, leaf) | P1 | U-REVOKE; SG-1 | `dos-authority`, `dos-pep` | test `sg1_revoked_leaf_middle_and_root_each_refuse` | EV-01 | as above | revocation store is trusted | TESTED |
| E2E-34 | Stale revocation state cannot be used (trusted epoch source) | P1 | U-EPOCH, U-REVOKE | `dos-pep` `RevocationSource`; `StalenessBound`@ws/revocation c082b5d | test `epoch_comes_from_trusted_source`; freshness (local) | EV-01; EV-25 | `cargo test -p dos-pep --test attacks` | none | PARTIALLY_VERIFIED. The trusted source is tested. Freshness and staleness bounds exist only locally (ws/revocation). |
| E2E-35 | Capability identity is computed from the signed content | P1 | SG-2 | `dos-authority` | test `sg2_ids_are_computed_from_the_body` | EV-01 | as above | SHA-256 CR | TESTED |
| E2E-36 | The parent in a chain cannot be swapped (parent binding) | P1 | U-CHAIN | `dos-authority/src/chain.rs` | tests `reordered_chain_refused`, SG-6 | EV-01 | as above | none | TESTED |
| E2E-37 | A grant cannot be replayed in a different context | P1 | U-BIND, U-ONCE | `dos-pep` | test `decision_for_one_action_cannot_authorize_another` | EV-01 | `cargo test -p dos-pep --test attacks` | none | TESTED |
| E2E-38 | Concurrent delegations stay consistent | P1 | none | none | none | none | none | none | OPEN |
| **6. Decision and signature** | | | | | | | | | |
| E2E-39 | The decision is bound to the exact action (fingerprint correctness) | P0 | U-BIND; `spec/MODEL.md` | DOS@RI `dos-core` fingerprint (884fc3f) | tests (SG-3); 64 fingerprint vectors only on PR #11 (task/e13-pep d7d3b9a) | EV-01; EV-22 | `cargo test -p dos-pep --test attacks` | JCS (E2E-41) | PARTIALLY_VERIFIED. The `fingerprint` conformance area is not on RI (PROJECT.md §5). |
| E2E-40 | The payload cannot change after signing | P1 | U-BIND | `dos-pep` | test `swapping_the_transformed_payload_after_signing_is_refused` | EV-01 | as above | none | TESTED |
| E2E-41 | Canonicalization conforms to RFC 8785 | P1 | `spec/canon.md`; U-CANON | `dos-core` canon | 106 `jcs` vectors (`canon_vectors.rs`), fuzz `canon` | EV-01; EV-04 (fuzz smoke success) | `cargo test -p dos-core --test canon_vectors` | none | TESTED |
| E2E-42 | A decision cannot be signed with the wrong context | P1 | U-BIND | `dos-pep` | tests `attacks.rs:26`, `:34` | EV-01 | as above | none | TESTED |
| E2E-43 | Decision versions are protected against downgrade | P1 | DM-4 | `dos-pep`, `dos-authority` (cap v2, PR #10) | `refusals.rs` BadVersion rows | EV-01 | `cargo test -p dos-pep --test refusals` | none | TESTED |
| E2E-44 | Only an authorised issuer can issue a decision | P1 | U-SIG; SG-10 | `dos-pep` | test `decision_resigned_by_untrusted_key_is_refused` | EV-01 | as above | key set configured correctly | TESTED |
| E2E-45 | No two contradictory decisions are issued | P1 | none | none | none | none | none | none | OPEN |
| E2E-46 | The decision is bound to a valid capability (cross-layer binding) | P1 | U-BIND (fingerprint includes capability) | `dos-pep`; Minter on PR #17 (draft) | tests (U-BIND) | EV-01; EV-26 | none | none | PARTIALLY_VERIFIED. No test shows a decision refused for a revoked or expired capability at decision time end to end. The trusted-path Minter is a draft. |
| **7. PEP and execute-once** | | | | | | | | | |
| E2E-47 | Replay is prevented (single-use token) | P0 | U-ONCE | DOS@RI `dos-pep`, `dos-store` | tests `replay_through_a_second_pep_sharing_the_store`, `spend_drop_reopen_is_already_spent`, proptest `replays_run_the_effect_at_most_once`; Lean `Pep.lean` (model) | EV-01; EV-03 | `cargo test -p dos-pep --test attacks`; `-p dos-store --test durability` | the spent store is trusted | TESTED |
| E2E-48 | Concurrent double-spend is prevented (atomic spend) | P0 | U-ONCE | `dos-store` (file, sqlite) | `multiprocess.rs spend_race`; `sixteen_threads_one_decision_exactly_one_effect`; `rt_hold_concurrent_replay_runs_the_effect_once` | EV-01 | `cargo test -p dos-store --test multiprocess` | one host and one store (multi-node is E2E-77) | TESTED |
| E2E-49 | No race between verify and execute (TOCTOU) | P1 | U-BIND | `dos-pep/src/check.rs` | the PEP recomputes the fingerprint of the payload it runs (tested) | EV-01 | as above | none | PARTIALLY_VERIFIED. No test covers external state changing between verify and effect. |
| E2E-50 | Expiry is checked correctly (trusted time semantics) | P1 | U-EXPIRY | `dos-pep`; bounded clock step on PR #11 | test `clock_moved_backwards_cannot_revive_expired_token` | EV-01; EV-22 | `cargo test -p dos-pep --test attacks` | the caller's clock is honest | PARTIALLY_VERIFIED. The clock source is trusted, not checked. The E13 bounded step is unmerged. |
| E2E-51 | Checks run in the correct order (refusal-order invariant) | P1 | `dos-pep/src/check.rs:3` ("first failing row is the refusal code") | `check.rs` | `refusals.rs` gives one row per code | EV-01 | `cargo test -p dos-pep --test refusals` | none | PARTIALLY_VERIFIED. Each code is tested. No test found asserts precedence when several checks fail. |
| E2E-52 | No action runs after DENY (effect exclusion) | P0 | U-DENY, U-VETO | `dos-pep` | proptest `effect_runs_only_if_every_input_permits`; `every_refusal_path_refuses_with_its_code_and_audits`; Lean `Pep.lean` | EV-01; EV-03 | `cargo test -p dos-pep --test props` | the effect is reachable only through the PEP (E2E-56) | TESTED (at the PEP boundary) |
| E2E-53 | Audit is written even on failure (mandatory audit) | P1 | U-AUDIT; DM-1, CS-1 | `dos-pep`, `dos-audit` | tests `refusals.rs:446`, `crash.rs:32`; the executor conformance area is missing (CS-1); PR #29 open | EV-01; KNOWN_GAPS CS-1 | as above | none | PARTIALLY_VERIFIED. Unit tests pass. CS-1 (per-path vectors) is open. |
| E2E-54 | Crash between spend and effect | P1 | U-AUDIT, U-ONCE | `dos-pep` | `crash.rs` (`failed_spend_after_intent...`, `panicking_effect_is_caught...`) | EV-01 | `cargo test -p dos-pep --test crash` | none | PARTIALLY_VERIFIED. The tests inject in-process failures. No process-kill or power-loss test exists. |
| E2E-55 | Crash after the effect and before audit (effect/audit atomicity) | P1 | U-AUDIT (E13.1: intent and outcome entries) | `dos-pep`; write-ahead check @ws/audit-wal 2328c80 | `crash.rs:45 outcome_write_failure_does_not_unrun_the_effect_but_is_reported`; WAL (local) | EV-01; EV-25 | as above | none | PARTIALLY_VERIFIED (local, unpushed for WAL). There is no reconciliation of an unknown outcome against the real effect. |
| **8. Executor and real effect** | | | | | | | | | |
| E2E-56 | The PEP cannot be bypassed (complete mediation) | P0 | U-MEDIATE | `dos-exec` (stdio MCP proxy), `dos-llm`; broker PR #18 (draft); OS boundary `task/os-boundary` (no commits beyond 4b6f03a) | proxy tests; AE conformance (AE-9) | EV-04; EV-06 | `cargo test -p dos-exec` | the agent has no direct tool or OS access | OPEN. The proxy gates every `tools/call` (tested). The INVARIANT_MAP check (`mcp` vectors) does not exist (PROJECT.md §5). Nothing prevents an agent from reaching a tool or the OS directly. |
| E2E-57 | Tools cannot be run directly (execution boundary enforcement) | P1 | `design/broker.md`@task/broker | `crates/dos-broker`@a6627d5 (PR #18, draft) | tests (status doc) | EV-26 | not re-run | none | PARTIALLY_VERIFIED. Draft PR, unmerged. |
| E2E-58 | The action cannot change between approval and execution | P1 | U-BIND | `dos-pep` | same tests as E2E-40 | EV-01 | as E2E-40 | none | TESTED |
| E2E-59 | Subprocesses are governed (OS-level enforcement) | P1 | none on RI | `task/os-boundary` (no commits) | none | none | none | none | OPEN |
| E2E-60 | Syscalls are governed (seccomp / sandbox) | P1 | SG `seccomp.rs` | SG oracle only; nothing in DOS Rust | SG seccomp CI | EV-29 (DOS run 49837661062 "oracle sluicegate Seccomp enforcement" success) | `gh run view 49837661062 -R Aliipou/decision-os` | Linux only | PARTIALLY_VERIFIED. Tested in the frozen oracle, absent from the shipped Rust. |
| E2E-61 | No escape from the WASM sandbox (host-function security) | P1 | SG sandbox | SG `sandbox` feature (wasmtime 50.0.4 on SG main 811abdd8) | SG sandbox CI | EV-07; KNOWN_GAPS SG-16 | `gh run view 49628603650 -R Aliipou/sluicegate` | wasmtime correct | PARTIALLY_VERIFIED. Host functions have not been reviewed. RUSTSEC-2026-0620 is time-boxed, not fixed. |
| E2E-62 | No ambient access (capability isolation) | P1 | broker (cap-std root); `isolation.rs`@ws/nosuper | PR #18 draft; ws/nosuper | tests (status docs) | EV-26; EV-25 | none | none | PARTIALLY_VERIFIED (local, unpushed for isolation) |
| E2E-63 | No side effect outside the controlled path (effect confinement) | P1 | none | none | none | none | none | none | OPEN |
| E2E-64 | Multi-step execution has defined semantics | P1 | none | none | none | none | none | none | OPEN |
| E2E-65 | No partial or duplicate execution (idempotency and recovery) | P1 | E13.1 `unknown_outcomes` | `dos-pep` | none for idempotency | none | none | none | OPEN |
| **9. Audit and forensic integrity** | | | | | | | | | |
| E2E-66 | Each decision matches its execution event (decision-execution correlation) | P0 | U-AUDIT (intent and outcome entries) | `dos-pep/src/audit.rs`, `dos-audit` | tests that audit entries carry reason and outcome (`refusals.rs:446`, `crash.rs`) | EV-01 | `cargo test -p dos-pep --test crash` | none | PARTIALLY_VERIFIED. The entries exist, but no verifier joins effects to decisions. CS-1 is open. |
| E2E-67 | Audit matches the real effect (effect attestation) | P1 | none | none | none | none | none | none | OPEN |
| E2E-68 | Logs cannot be deleted (append-only persistence) | P1 | U-CHAIN-LOG | `dos-audit`; hard-link refusal on PR #12 | `audit.rs:175 reorder_delete_insert_detected`, `audit` vectors; Lean `Audit.lean` (model) | EV-01; EV-03; EV-23 (PR #12 CI red) | `cargo test -p dos-audit --test audit` | none | PARTIALLY_VERIFIED. Deletion is detected, not prevented. PR #12 is red. |
| E2E-69 | The audit chain cannot fork (concurrent writers) | P1 | U-CHAIN-LOG | `dos-audit`; lock (ESCALATION E17-LOCK) | fork vectors | EV-01 | as above | none | PARTIALLY_VERIFIED. A fork is detected. Writer exclusion is a file lock with an open Windows race (E17-LOCK). |
| E2E-70 | Truncation is detected (external anchoring) | P1 | U-CHAIN-LOG; DM-5 | `dos-audit` anchors; Remote/Tlog anchors on PR #12 | `tail_truncation_needs_anchor`, `h10_...` | EV-01; EV-23 | as above | the anchor is not rolled back (accepted limit E-A1) | PARTIALLY_VERIFIED. File anchor tested. External anchor on PR #12, whose CI run 47670843879 is red. |
| E2E-71 | Event times can be trusted (trusted timestamps) | P1 | none | none | none | none | none | none | OPEN |
| E2E-72 | Recovery after a crash | P1 | none | `dos-audit` `.pending` handling (PR #12) | none on RI | EV-23 | none | none | OPEN |
| E2E-73 | Secrets are not exposed (audit redaction) | P1 | payload minimisation @ws/audit-wal | ws/audit-wal 2328c80 | tests (commit) | EV-25 | none | none | PARTIALLY_VERIFIED (local, unpushed) |
| E2E-74 | The decision chain can be reconstructed (forensic replay) | P1 | U-CHAIN-LOG | `dos-cli` audit verify | `dos-cli/tests/e2e.rs:191` (chain verify only) | EV-01 | `cargo test -p dos-cli --test e2e` | none | PARTIALLY_VERIFIED. The chain verifies, but no replay of decisions exists. |
| **10. Multi-agent and distributed** | | | | | | | | | |
| E2E-75 | Authority is consistent across agents (global invariants) | P2 | SG `formal/lean4/FreedomKernel/MultiAgent.lean` | SG `multi_agent` | Lean (model) in the oracle formal CI | EV-05 | `gh run view 49837660854 -R Aliipou/decision-os` | none | PARTIALLY_VERIFIED. Model of the oracle only. Nothing in DOS Rust. |
| E2E-76 | Revocation across replicas | P2 | none | none | none | none | none | none | OPEN |
| E2E-77 | No double-spend across nodes (distributed atomicity) | P2 | U-ONCE | single-host store only | none multi-node | none | none | none | OPEN |
| E2E-78 | Behaviour under network partition | P2 | U-ONCE ("an unavailable spent store refuses") | `dos-pep` | fail-closed store test only | EV-01 | none | none | OPEN |
| E2E-79 | Stale state is handled (consistency model) | P2 | `StalenessBound`@ws/revocation | local | none | EV-25 | none | none | OPEN |
| E2E-80 | Clock skew is handled (temporal consistency) | P2 | E13 bounded clock step | PR #11 | none on RI | EV-22 | none | none | OPEN |
| E2E-81 | No split-brain (leadership / quorum) | P2 | none | none | none | none | none | none | OPEN |
| E2E-82 | Spawning an agent does not multiply authority | P2 | SG `verify_spawn` | SG (PR #16, merged c731f31) | SG tests in CI | EV-07 (SG CI c731f31 success) | `gh run view 43660186653 -R Aliipou/sluicegate` | none | PARTIALLY_VERIFIED. Oracle only. Nothing in DOS Rust. |
| E2E-83 | Recovery when an agent is removed or fails | P2 | none | none | none | none | none | none | OPEN |
| **11. Formal verification and implementation** | | | | | | | | | |
| E2E-84 | Theorems are traced to source code | P0 | DOS@RI `spec/INVARIANT_MAP.md`, `docs/PROJECT.md` §6 | none | doc review | DOS@RI docs | none | none | PARTIALLY_VERIFIED. Invariants are mapped to checks. No theorem-to-function map exists. |
| E2E-85 | Each invariant is covered by a test | unassigned | INVARIANT_MAP "Check" column | crates | doc review | DOS@RI `spec/INVARIANT_MAP.md` (some checks name vector areas that do not exist: `executor`, `mcp`, `authority`, `attenuation`) | none | none | PARTIALLY_VERIFIED |
| E2E-86 | The model refines to Rust (refinement proof) | P0 | DOS@RI `formal/README.md` (route: differential, then Aeneas, then Verus) | none | none (differential and trace validation only) | PROJECT.md §6 "There is no refinement proof yet"; SG README "no refinement proof from TLA+ to Rust"; EV-19 (T8 trace validation); EV-12 (Aeneas, no theorem) | none | none | OPEN |
| E2E-87 | Verus is connected to the real dag.rs (source correspondence) | P1 | sluicegate PR #20 `status/T9.md` | `formal/verus/src/main.rs`@fbf442c (hand copy) | Verus on the copy; correspondence by review | EV-17 | `verus --triggers-mode silent src/main.rs` (WSL) | none | OPEN. The proof is on a copy. dag.rs changed afterwards (R1/R2 expiry and delegate right, content hash, in LAB cac26bc). APPROACHES.md: Verus models the previous check set. |
| E2E-88 | Iris/RefinedRust is connected to the implementation (verified refinement) | P1 | LAB `status/I1.md`, `REFINEDRUST.md` | LAB `formal/iris` (HeapLang model); `ci/refinedrust-real` 967b152 | Rocq (model); RefinedRust (no output; real-spec CI failed) | EV-09; EV-13 | see EV | `sig_ok_spec` | OPEN |
| E2E-89 | Each theorem's assumptions are recorded (assumption ledger) | P1 | SG `ASSUMPTIONS.md`; LAB `I1-print-assumptions.txt`; DOS `docs/ASSUMPTIONS.md` (local) | none | Lean axiom guard (CI); Rocq Print Assumptions | EV-03; EV-09; EV-25 | see EV | none | PARTIALLY_VERIFIED. The ledgers are scattered, and the DOS ledger is local only. |
| E2E-90 | No vacuous or ineffective proofs (proof quality checks) | P1 | SG PR #14 ("no vacuous theorems" guard) | SG formal CI; LAB mutants and covers | guard plus mutants | EV-07; EV-09; EV-10 | see EV | none | PARTIALLY_VERIFIED. No vacuity or mutant gate exists for the DOS Lean or Kani. |
| E2E-91 | Results can be reproduced independently (reproducible verification) | P1 | none | CI workflows | public CI | EV-03 (DOS, public); EV-10 and EV-11 (LAB runs cannot be opened, or were never started for billing) | see EV | none | PARTIALLY_VERIFIED. The DOS Lean and Kani runs are reproducible. The sluicegate-lab evidence is not. |
| E2E-92 | Code cannot change without the proofs re-running (CI proof gate) | P1 | DOS@RI `.github/workflows/formal.yml` | CI | workflow on `rust/integrate` | EV-03 | none | none | PARTIALLY_VERIFIED. The gate runs on RI, not on main. Whether it is a required check is not established. LAB `verification.yml` never started on its own repo. |
| E2E-93 | The proof matches the shipped binary (artifact provenance) | P1 | none | none | none | none | none | none | OPEN |
| E2E-94 | The tools' trusted computing base is reviewed (toolchain trust) | P1 | versions pinned (Lean 4.36.0, Kani 0.68.0) | none | none | EV-03 | none | none | OPEN |
| **12. Operational security and ecosystem trust** | | | | | | | | | |
| E2E-95 | Independent security audit | P2 | none | none | none | none | none | none | OPEN |
| E2E-96 | Vulnerability disclosure process | P2 | `oracle/*/SECURITY.md` only | none | none | DOS@RI tree | none | none | PARTIALLY_VERIFIED. No SECURITY.md at the DOS root was found on RI. |
| E2E-97 | Dependencies are secure (supply-chain verification) | P2 | KNOWN_GAPS SG-16 | `rust-strict.yml` cargo-deny and cargo-audit | CI gate | EV-04 (deny and audit success @4b6f03a9) | `gh run view 49837661040 -R Aliipou/decision-os` | the RUSTSEC-2026-0620 ignore is time-boxed | PARTIALLY_VERIFIED. The gate is green only with an ignore. SG-16 is open. |
| E2E-98 | Reproducible builds | P2 | none | none | none | none | none | none | OPEN |
| E2E-99 | Signed releases | P2 | RUST_REWRITE Phase 5 | none | none | PROJECT.md §7 "not done" | none | none | OPEN |
| E2E-100 | Production load testing | P2 | none | none | crypto microbench only (not committed) | PROJECT.md §4.1 | none | none | OPEN |
| E2E-101 | Failure recovery is measured (operational resilience) | P2 | none | none | none | none | none | none | OPEN |
| E2E-102 | Independent red-team assessment | P2 | `findings/*` (internal agent red teams) | none | none | none | none | none | OPEN. No independent party is involved. |
| E2E-103 | Reference deployment | P2 | none | none | none | none | none | none | OPEN |
| E2E-104 | Interoperability with external systems is shown (conformance) | P2 | `oracle/contracts-spec` AE profile; E16 APS facets | AE conformance; PR #10 | CI | EV-06 | `gh run view 49837661162 -R Aliipou/decision-os` | none | PARTIALLY_VERIFIED |

## Conflicts recorded (evidence that disagrees)

1. Verus T9 has three conflicting records:
   - `Aliipou/sg-verus-lab` `t9-verus` `54c305c` `status/T9.md` says "BLOCKED ... never run through verus".
   - `Aliipou/sluicegate` `t9-verus` `fbf442c` (PR #20) says "9 verified, 0 errors".
   - LAB `APPROACHES.md` says the Verus model covers the check set from before 2026-11-22. The real dag.rs has changed since then.
2. The Kani run on the real dag.rs:
   - `status/KANI_REAL_DAG.md` cites runs 44972106627 and 44972730638 on `alexanderthenth/sg-verification`. That repo returns HTTP 404 to this account.
   - All 7 `verification` runs on `Aliipou/sg-rust-verif-lab` failed before starting ("recent account payments have failed", run 44975233130).
   - The verified claim therefore cannot be checked from any accessible run.
3. The TLC gate:
   - The oracle formal CI is green (EV-05).
   - KNOWN_GAPS OR-2 says the inherited TLC check "accepts any 'distinct states' line".
4. sluicegate `main` `811abdd8` is not the dag.rs the lab verified:
   - The content-hash parent lookup and R1/R2 (expiry and delegate right) exist only in LAB `cac26bc`. That is about 196 changed lines in `tcb/dag.rs`.
   - The public product branch does not carry the verified fixes.
5. The brief calls `sg-rust-verif-lab` private, but GitHub reports it as public.
6. PROJECT.md (2026-11-29) says the Lean "CI is pending". Run 49837660708 shows the lean job green on `4b6f03a9`. The run is newer and is the one used here.
