# Status: F1/F2 stack spec (`formal/f1-stack`)

Branch `formal/f1-stack`, based on `origin/rust/integrate` @ 4b6f03a (local, unpushed).
Design: `design/f1-stack.md`. **A proof is valid only for the exact implementation and
assumptions it covers.** Every "DISCHARGED" below is a MODEL proof at the cited commit and
file. It is never an implementation proof.

## The theorem

`Stack.no_unauthorized_effect` (formal/stack/Stack.lean):

```
theorem no_unauthorized_effect (I : Impl S)
    (hFdk : FdkOblig S I.fdk) (hAuth : AuthOblig S I.authEval I.leaf) (hK : KernelOblig I)
    (hP : PepOblig I) (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I)
    (hM : Mediation I) (hCan : CanonOblig I) (hL : AuditOblig I)
    (hE : EufCma I) (hFp : FpCR S) (hC : CrashModel I) :
    ∀ c, Reach I c → NoUnauthorizedEffect I c
```

`NoUnauthorizedEffect`: for every effect `a` (any `EffectKind`) at any position of the trace,
there is a decision `d` with all of the following:
- the effect carries `d`'s token, `d.fp = fp a`, and `sign d` happened earlier;
- `d.legit ≠ DENY`, `d.legit` permits, and `Legit S a` holds (ownership and consent);
- an earlier fault-free accepting authority check of `a` exists, and it is `AuthGood`: the leaf
  grants `a` and is within an anchored root;
- an earlier fault-free granted spend of `d` exists, and `GrantedOnce`: no other grant of that
  token exists anywhere in the trace;
- exactly one matching audit entry exists in the log, OR a reconciliation record exists.

In addition, no effect carries the token of a signed decision whose legitimacy is DENY or
whose legitimacy, authority or overall verdict does not permit.

## Commands run (Lean 4.36.0 = `~/.elan/toolchains/leanprover--lean4---v4.36.0/bin/lean`)

| Command | Exit | Output |
|---|---|---|
| baseline `lean formal/{pep/Pep,authority/Authority,audit/Audit,core-v2/CoreV2}.lean` | 0,0,0,0 | (none) |
| `lean formal/stack/Stack.lean` | 0 | warnings only |
| `#print axioms Stack.no_unauthorized_effect` | 0 | `'Stack.no_unauthorized_effect' depends on axioms: [propext]` |
| CI-equivalent axiom loop over all 35 theorems of Stack.lean | 0 | 35 lines; no non-standard axiom; 0 `sorryAx` |
| `python formal/stack/assemble.py` then `lean formal/stack/Discharge.lean` | 0 | 0 errors |
| `#print axioms StackDischarge.model_no_unauthorized_effect` | 0 | `[propext, Classical.choice, Quot.sound]` (also `fdk_core_oblig`, `pep_oblig`, `audit_oblig`; `auth_dos_oblig`: `[propext, Quot.sound]`) |
| `python formal/stack/assemble.py --check` | 0 | `Discharge.lean is up to date` |
| `python formal/stack/assemble.py --sg D:/sg-wt/refine-aeneas/formal/lean4/FreedomKernel --lean14 <lean 4.14.0>` | 0 | `'StackSg.sg_auth_oblig' depends on axioms: [propext, Classical.choice, Quot.sound]`, `'StackSg.sg_nonvacuous' depends on axioms: [propext, Quot.sound]` |
| `grep -rnE '\b(sorry\|admit)\b' --include='*.lean' formal` | 1 | no match |
| mutation: each of the 13 hypotheses weakened to `True` in turn | 1 (x13) | every mutant fails to prove (below) |

No `axiom` declaration anywhere. EUF-CMA, fingerprint collision resistance and the crash model
are hypotheses (`EufCma`, `FpCR`, `CrashModel`).

Mutation output, first error per mutant (script in the scratch dir; it cuts Stack.lean before
section 11 and replaces one binder by `(h : True)`):

```
weaken-to-True (hFdk : FdkOblig S I.fdk)                  exit=1 first_error=error: Function expected at
weaken-to-True (hAuth : AuthOblig S I.authEval I.leaf)    exit=1 first_error=error: Function expected at
weaken-to-True (hK : KernelOblig I)                       exit=1 first_error=error: Application type mismatch
weaken-to-True (hP : PepOblig I)                          exit=1 first_error=error: Application type mismatch
weaken-to-True (hPer : PersistOblig I)                    exit=1 first_error=error: Application type mismatch
weaken-to-True (hFC : FailClosed I)                       exit=1 first_error=error: Application type mismatch
weaken-to-True (hX : ExecOblig I)                         exit=1 first_error=error: Application type mismatch
weaken-to-True (hM : Mediation I)                         exit=1 first_error=error: Function expected at
weaken-to-True (hCan : CanonOblig I)                      exit=1 first_error=error: Function expected at
weaken-to-True (hL : AuditOblig I)                        exit=1 first_error=error: Application type mismatch
weaken-to-True (hE : EufCma I)                            exit=1 first_error=error: Application type mismatch
weaken-to-True (hFp : FpCR S)                             exit=1 first_error=error: Function expected at
weaken-to-True (hC : CrashModel I)                        exit=1 first_error=error: Invalid rewrite argument
```

These show that each hypothesis is used. They do not show that it is needed. Two obligations are
shown to be needed by concrete counterexamples, checked in Stack.lean:
- `Stack.without_mediation`: with a direct path, a reachable trace violates the property.
- `Stack.without_failclosed`: a timed-out FDK and authority check answering ALLOW leads to an
  effect on resource 8, which belongs to a person who never consented.

Non-vacuity (Stack.lean section 11):
- `demo_safe`: all 13 hypotheses hold together in a concrete stack.
- `demo_permitted`: request, legit, auth, sign, spend and execWal reach an effect with exactly
  one audit entry.
- `demo_denied`: a DENY decision is signed in a reachable trace, the PEP refuses it, and no
  reachable configuration has an effect with its token.

For the discharged layers: `fdk_nonvacuous` (CoreV2 `db0`/`a0`: ALLOW, and DENY with no grant),
`auth_nonvacuous` (`Authority.witness_grants`, `witness_amplifying_rejected`), `pep_nonvacuous`
(`Pep.witness_first_granted`, `witness_replay_refused`), and `StackSg.sg_nonvacuous` (accepts at
t=50, refuses at t=101 and under a fault).

## Per-obligation status

Sources of the model proofs:
- decision-os @ 4b6f03a: `formal/pep/Pep.lean` (sha256 745fea25...), `formal/authority/Authority.lean`
  (cf75a10a...), `formal/audit/Audit.lean` (c7c5d07c...), `formal/core-v2/CoreV2.lean` (424a09dd...).
- sluicegate `refine/aeneas-validate-chain` @ 845411e (lab branch, unmerged, worktree clean):
  `formal/lean4/FreedomKernel/Chain.lean` (3c726a3f...) and `ChainBundle.lean` (727f7921...).

The three statuses are independent. MODEL_PROVED means the Lean model of the layer meets the
obligation. IMPLEMENTATION_REFINED means the Rust code is proved to refine that model; it is
false for all of them. END_TO_END_COMPOSED means the obligation is plugged into the proved top
theorem.

| Obligation | Status | Model proof (exact) | Rust that must refine it | Existing evidence (F0) |
|---|---|---|---|---|
| `AuthOblig` (Sluicegate chain) | DISCHARGED (model) | `StackSg.sg_auth_oblig` from `ChainBundle.chainOk_sound` + `Chain.noExcess_bits`, sluicegate 845411e, Lean 4.14 | sluicegate `authgate-kernel/src/tcb/dag.rs::validate_chain`, `tcb/engine.rs::verify` (layer 2 `capOk`) | SG Verus/Iris on older dag.rs (proof drift, reviewer); E2E-16 |
| `AuthOblig` (dos-authority) | DISCHARGED (model) | `StackDischarge.auth_dos_oblig` from `Authority.chain_narrower_root`, `last_cons_mem`, `covers_trans`, `empty_chain_grants_nothing`, plus NEW `verify_trusted`; decision-os 4b6f03a | `crates/dos-authority/src/chain.rs::verify_chain`, `check_attenuation`, `cap.rs::covers`, `pdp.rs::BuiltinPdp::decide` | Kani `rights_subset_does_not_amplify` etc. (never run locally), tests `chain.rs`; EV-03 |
| `KernelOblig` (decision signing) | OPEN | none | no Rust issuer of signed decisions on RI (only `dos-core/src/sign.rs::SigningKey::sign`, `VerifyingKey::verify`); the issuer is outside Rust | sign vectors SG-8..10; E2E-22 |
| `EufCma` (hypothesis) | HYPOTHESIS | none (sluicegate PR #23 has a model-level `ed25519_euf_cma`, unmerged) | `dos-core/src/sign.rs` (strict verify) | E2E-22/23 |
| `FdkOblig` (legitimacy) | DISCHARGED (model, CoreV2 semantics) | `StackDischarge.fdk_core_oblig` from `CoreV2.evaluate_allow_iff`; decision-os 4b6f03a | no Rust implementation of CoreV2 yet (spec/formal-core-v2.md is a spec); FDK repo `formal/Fdk.lean` not linked | E2E-07/08 OPEN; E2E-15 note |
| `PepOblig` | DISCHARGED (model) | `StackDischarge.pep_oblig` from `Pep.final_permitting`, `Pep.step_held`, `Pep.held_refuses`, `Pep.store_down_refuses`, NEW `grant_held`; decision-os 4b6f03a | `crates/dos-pep/src/check.rs::run`, `lib.rs::Pep::execute`, `dos-core/src/verdict.rs::meet`, `compose_with` | Kani `deny_is_absorbing` (EV-03), proptests `effect_runs_only_if_every_input_permits`, `replays_run_the_effect_at_most_once` (EV-01) |
| `PersistOblig` + atomic spend | MODEL TRIVIAL, real obligation OPEN | `persist_model` holds only because `Pep.State` is the store; concurrency is not modelled in Pep.lean | `crates/dos-store/src/{file,sqlite,memory}.rs::try_spend`, `file.rs::open` (recovery) | tests `spend_drop_reopen_is_already_spent`, `multiprocess.rs spend_race`, `sixteen_threads_one_decision_exactly_one_effect` (E2E-47/48 TESTED) |
| `FailClosed` | DISCHARGED (model wrappers) | `failclosed_model`; the storage path uses `Pep.store_down_refuses` | `dos-pep/src/check.rs::run` error paths, `dos-store` errors, `dos-core/src/sign.rs::verify` errors, `dos-gateway/src/engine.rs::decide` | tests `every_refusal_path_refuses_with_its_code_and_audits` |
| `ExecOblig` | OPEN | none | `crates/dos-exec/src/proxy.rs::Proxy::run` (`tools/call` gating), `dos-pep/src/lib.rs::Pep::execute` (fingerprint compare) | proxy tests; E2E-39 |
| `CanonOblig` + `FpCR` (hypothesis) | OPEN / HYPOTHESIS | none | `crates/dos-core/src/canon.rs::to_jcs`, `canonicalize`, `fingerprint.rs::view`; Python oracle canon | 64 fingerprint vectors only on PR #11; E2E-39/41 |
| `Mediation` (E2E-56) | OPEN, assumption | none: the model can only assume it | OS boundary (Q1, `task/os-boundary`): sandbox, broker (PR #18), no direct tool/network access; `dos-exec/src/launch.rs`, `strict.rs` | E2E-56 OPEN |
| `AuditOblig` | DISCHARGED (model) | `StackDischarge.audit_oblig`; log state valid by `Audit.append_valid` (so `fork_free` and `anchor_binds` apply); decision-os 4b6f03a | `crates/dos-audit/src/sink.rs::FileSink::append`, `dos-pep/src/audit.rs::intent`, `outcome`, `unknown_outcomes` (reconciliation) | crash tests `crash.rs`; E2E-66 |
| `CrashModel` (hypothesis) | HYPOTHESIS | none | write-ahead intent in `dos-pep/src/audit.rs::intent` before the effect; fsync in `dos-audit` sink | `crash.rs` tests |

```yaml
# Independent statuses per layer. IMPLEMENTATION_REFINED is false everywhere: no layer has a
# refinement proof from Rust to its model (E2E-86).
f1_stack:
  base: decision-os rust/integrate@4b6f03a
  top_theorem: Stack.no_unauthorized_effect
  layers:
    chain_sluicegate:  {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  proof: "StackSg.sg_auth_oblig @ sluicegate 845411e (lab, Lean 4.14, local check only)"}
    chain_dos_authority: {MODEL_PROVED: true, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.auth_dos_oblig @ 4b6f03a"}
    signing:           {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  note: "KernelOblig OPEN; EufCma hypothesis"}
    fdk_legitimacy:    {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  proof: "StackDischarge.fdk_core_oblig (CoreV2) @ 4b6f03a; FDK repo not linked"}
    pep_spend:         {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  proof: "StackDischarge.pep_oblig @ 4b6f03a"}
    persistence:       {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  note: "model-trivial only; concurrency not modelled"}
    fail_closed:       {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  proof: "StackDischarge.failclosed_model (wrappers + Pep.store_down_refuses)"}
    executor:          {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  note: "ExecOblig OPEN"}
    mediation:         {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  note: "assumption until Q1"}
    canonicalization:  {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  note: "CanonOblig OPEN; FpCR hypothesis"}
    audit:             {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  proof: "StackDischarge.audit_oblig @ 4b6f03a"}
    crash_model:       {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true,  note: "named hypothesis"}
  composed_over_models: "StackDischarge.model_no_unauthorized_effect (FDK, dos-authority, PEP, persistence, fail-closed, audit plugged in; open: kernel, exec, mediation, canon; hypotheses: EufCma, FpCR, CrashModel)"
```

END_TO_END_COMPOSED = true means only that the obligation is a hypothesis of a proved
composition. It says nothing about whether the layer meets it.

## F3 task list (order: chain → signing → FDK → PEP → persistence → executor → audit → composition)

1. **F3-chain**: refine sluicegate `dag.rs::validate_chain` to `ChainBundle.chainOk`.
   Method: Aeneas, on the round-2 extraction at 845411e. First reconcile with dag.rs on
   sluicegate main (the reviewer reports a relabelled/shadowed-parent difference; P0).
   Second step: dos-authority `chain.rs::verify_chain` to `Authority.verify`, with Aeneas, or
   with Verus if Aeneas cannot translate the iterator code.
2. **F3-signing** (OPEN obligation `KernelOblig`): write the Rust issuer, or name the existing
   one, that signs a decision only from a recorded legitimacy verdict and authority check of the
   same fingerprint, with a fresh token id. Prove it with Verus (pre/postconditions on the issue
   function). `EufCma`: link `dos-core/src/sign.rs::verify` (strict) to the symbolic hypothesis
   by reduction. That needs a model proof, not a Rust tool.
3. **F3-fdk**: implement or locate the Rust CoreV2 `evaluate`, and refine it to
   `CoreV2.evaluate` with Aeneas. Link the FDK repository's `Fdk.lean` to `FdkOblig`
   (E2E-07/08).
4. **F3-pep**: refine `dos-pep/src/check.rs::run` and `lib.rs::Pep::execute` to
   `StackDischarge.pepSpend`/`Pep.final`, using Aeneas for the pure verdict part (Kani on
   `verdict.rs` already exists) and Verus for `execute`'s control flow.
5. **F3-persistence** (`PersistOblig`, atomic spend): prove `dos-store` `try_spend` (file,
   sqlite) linearizable and durable across reopen. Method: Kani for the bounded single-process
   logic, plus a TLA+/model for the multi-process test-and-set. Multi-node is out of scope
   (E2E-77).
6. **F3-executor** (OPEN `ExecOblig`; `Mediation` assumption): prove that
   `dos-exec/src/proxy.rs::Proxy::run` runs a `tools/call` only for a granted decision whose
   fingerprint it recomputes, once per token. Method: Verus. `Mediation` is discharged by Q1
   (the OS boundary), not by a code proof. `CanonOblig`: prove that `dos-core/src/canon.rs::to_jcs`
   and `fingerprint.rs::view` agree with the Python oracle, using Kani on bounded values plus
   cross-language vectors.
7. **F3-audit**: refine `dos-audit/src/sink.rs::FileSink::append` to `Audit.mk`/`append_valid`
   (Aeneas). Prove that `dos-pep/src/audit.rs::intent` is written before the effect and that
   `unknown_outcomes` is complete for reconciliation (Verus). Discharge `CrashModel` against
   fsync semantics (documented assumption).
8. **F3-composition**: once the per-layer refinements exist, instantiate
   `Stack.no_unauthorized_effect` with the refined Rust models (E2E-86), replacing
   `StackDischarge.modelImpl`.

## Not done

- No obligation is IMPLEMENTATION_REFINED. That is F3.
- The Sluicegate discharge is not in decision-os CI. It needs a sluicegate checkout and
  Lean 4.14, and was checked locally only.
- CI's per-file axiom loop prefixes theorem names with the file's first namespace, so in
  `Discharge.lean` it checks only the `Stack.*` theorems. The discharge theorems print their
  axioms through explicit `#print axioms` lines at the end of the file.
- Fact changes (revocation, consent withdrawal) during a trace, and expiry between the
  authority check and the effect, are not stated at stack level (design doc, "Modelling
  choices").

## Owner questions

1. Which component issues signed decisions on the Rust path? No Rust issuer was found on RI.
   `KernelOblig` has no refiner.
2. Is CoreV2 the intended "FDK legitimacy verdict" at stack level, or should the obligation
   target the FDK repository's `Fdk.lean`?
3. Should `Discharge.lean` (generated, 4129 lines) stay committed and CI-checked, or should CI
   run `assemble.py --check` and build it?
