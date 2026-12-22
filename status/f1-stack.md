# Status: F1/F2 stack spec (`formal/f1-stack`), revision 2

Branch `formal/f1-stack`, based on `origin/rust/integrate` @ 4b6f03a (local, unpushed).
Design, obligation table and assumption ledger: `design/f1-stack.md`. **A proof is valid only
for the exact implementation and assumptions it covers.** Every "DISCHARGED" below is a MODEL
proof at the cited commit and file. It is never an implementation proof.

Revision 2 answers the red-team `rt/f1-stack` b1ed8a5 (RT-1..RT-4 and eight arguments).

## The theorem

`Stack.no_unauthorized_effect` (formal/stack/Stack.lean):

```
theorem no_unauthorized_effect (I : Impl S)
    (hFdk : FdkOblig S I.fdk) (hAuth : AuthOblig S I.authEval I.leaf) (hK : KernelOblig I)
    (hP : PepOblig I) (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I)
    (hM : Mediation I) (hCan : CanonOblig I) (hL : AuditOblig I) (hE : EufCma I) :
    ∀ c, Reach I c → FpNoCollision I c.tr → NoUnauthorizedEffect I c
```

`NoUnauthorizedEffect`: for every effect `a` at any position of the trace there is a decision
`d` with all of the following:
- the effect carries `d`'s token, `d.fp = fp a`, and `sign d` happened earlier;
- Legitimate: `d.legit ≠ DENY`, `d.legit` permits, and `Legit S a` (ownership and consent);
- Authorized and SpentOnce: earlier, `pre = s ++ spend pid d te none true :: auth a cr te none true :: q`;
  that is, `d` was granted at PEP clock `te`, in the same call as a fault-free accepting
  authority check of `a` at `te`, with `te < d.exp`, `authEval (revs q) cr te a none = true`
  and `AuthValid (leaf cr) a te (revs q)` (grants, anchored, unexpired at `te`, no link revoked
  in the revocation state before the grant); `GrantedOnce`; and no earlier effect carries `d.tok`;
- Audited: exactly one matching audit entry, OR a pending record in the durable reconciliation
  store.

In addition, no effect carries the token of a signed decision that does not permit.

Audited, completed (decision E-F1-1): `Stack.pending_until_audited`, `Stack.recon_resolves`,
`Stack.eventually_audited`, `Stack.auditFail_needs_fault`.

## Commands run (Lean 4.37.0 = `lean +leanprover/lean4:v4.37.0`; also 4.36.0, the CI pin)

| Command | Exit | Output |
|---|---|---|
| `lean formal/stack/Stack.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors (warnings: deprecations, unused simp args) |
| `lean formal/pep/PepDurable.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors |
| `python formal/stack/assemble.py` then `lean formal/stack/Discharge.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors |
| `python formal/stack/assemble.py --check` | 0 | `Discharge.lean is up to date` |
| CI-equivalent axiom loop, Stack.lean (4.37.0) | 0 | 53 theorems, 53 printed, no non-standard axiom, 0 `sorryAx` |
| CI-equivalent axiom loop, PepDurable.lean (4.37.0) | 0 | 20 theorems, 20 printed, no non-standard axiom, 0 `sorryAx` |
| `#print axioms Stack.no_unauthorized_effect` | 0 | 4.37.0: `[propext, Classical.choice]`; 4.36.0: `[propext]` |
| `#print axioms` of `eventually_audited`, `rt1_*`, `rt2_*`, `rt3_*` | 0 | `[propext, Classical.choice, Quot.sound]` |
| `#print axioms PepDurable.rt4_restart_double_grant_refused`, `rt4_purge_crash_window_refused` | 0 | `does not depend on any axioms` |
| Discharge.lean trailing `#print axioms` (model_no_unauthorized_effect, fdk_core_oblig, auth_dos_oblig, auth_revoked_refuses, pep_oblig, persist_model, audit_oblig, pep_nonvacuous) | 0 | each `[propext, Classical.choice, Quot.sound]` |
| `python formal/stack/assemble.py --sg D:/sg-wt/refine-aeneas/formal/lean4/FreedomKernel --lean14 <lean 4.14.0> --out <scratch>` (sluicegate 87b219a) | 0 | `'StackSg.sg_auth_oblig' depends on axioms: [propext, Classical.choice, Quot.sound]`, `'StackSg.sg_nonvacuous' depends on axioms: [propext, Quot.sound]`, `lean14 exit=0` |
| `grep -rnE '\b(sorry\|admit)\b' --include='*.lean' formal` | 1 | no match |
| mutation: each of the 11 hypotheses, and `FpNoCollision`, weakened to `True` in turn | 1 (x12) | every mutant fails to prove (below) |

No `axiom` declaration anywhere. EUF-CMA and collision resistance are hypotheses (`EufCma`,
`FpNoCollision`).

Mutation output, first error per mutant (script `f1mut.py` in the scratch dir; it cuts
Stack.lean before section 10b and replaces one binder by `True`):

```
weaken-to-True (hFdk : FdkOblig S I.fdk)                  exit=1 first_error=: Function expected at
weaken-to-True (hAuth : AuthOblig S I.authEval I.leaf)    exit=1 first_error=: Function expected at
weaken-to-True (hK : KernelOblig I)                       exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hP : PepOblig I)                          exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hPer : PersistOblig I)                    exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hFC : FailClosed I)                       exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hX : ExecOblig I)                         exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hM : Mediation I)                         exit=1 first_error=: Function expected at
weaken-to-True (hCan : CanonOblig I)                      exit=1 first_error=: Function expected at
weaken-to-True (hL : AuditOblig I)                        exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hE : EufCma I)                            exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (FpNoCollision I c.tr)                     exit=1 first_error=: Function expected at
```

These show that each hypothesis is used. Necessity is shown by concrete counterexamples:
`Stack.without_mediation`, `Stack.without_failclosed`, `PepDurable.rt4_without_durable_mark`
(a restart that loses the mark grants a token twice), and `rt2_*` (the instance `expI` shows
that the grant-time check is what excludes the stale chain).

Non-vacuity: `demo_safe` (all hypotheses hold together); `demo_permitted` (request, legit,
auth, sign, spend with grant-time authority at clock 5, prepare, write-ahead audit entry,
effect; log `[(1, 7)]`, empty reconciliation store); `demo_denied`. For the discharged layers:
`fdk_nonvacuous`, `auth_nonvacuous`, `auth_revoked_refuses`, `pep_nonvacuous` (durable PEP:
first spend granted; after purge and restart the replay is refused),
`PepDurable.witness_fresh_after_restart`, `StackSg.sg_nonvacuous` (accepts at t=50; refuses at
t=101, under a fault, and with the leaf revoked).

## Red-team theorems, re-proved REFUTED

| RedTeam.lean | Now |
|---|---|
| `rt1_expired_token_effect` | `Stack.rt1_expired_token_effect_refuted` (the same statement, negated), `rt1_expired_spend_refused` |
| `rt2_stale_authority_effect` (instance `expI`, copied) | `Stack.rt2_stale_authority_effect_refuted`, `rt2_every_grant_within_chain_validity` |
| `rt3_recon_only` | `Stack.rt3_recon_only_refuted`: an audit failure needs a fault; the red-team's state (effect, empty log) is a pending durable record, and one `auditOk` step reaches log `[(1, 7)]`, empty store |
| `rt4_restart_double_grant` | `PepDurable.rt4_restart_double_grant_refused` (the same trace: grant at 0, purge at 11, restart to -1000, replay at 0: refused), `rt4_purge_crash_window_refused` |
| `rt4_persist_fails` | `PepDurable.rt4_persist_holds` (restart keeps `Held`); the pre-fix restart is `rt4_without_durable_mark` |

## Per-obligation status

Sources of the model proofs: decision-os @ 4b6f03a (`formal/pep/Pep.lean`,
`formal/authority/Authority.lean`, `formal/audit/Audit.lean`, `formal/core-v2/CoreV2.lean`),
and this branch's `formal/pep/PepDurable.lean`. Sluicegate `refine/aeneas-validate-chain` @
87b219a (lab branch): `formal/lean4/FreedomKernel/Chain.lean`, `ChainBundle.lean`.

The three statuses are independent. MODEL_PROVED means the Lean model of the layer meets the
obligation. IMPLEMENTATION_REFINED means a machine-checked proof that the Rust refines that
model has run in CI. END_TO_END_COMPOSED means the obligation is a hypothesis of the proved top
theorem.

| Obligation | Status | Model proof (exact) | Refinement theorems (in progress or done) |
|---|---|---|---|
| `AuthOblig` (Sluicegate chain) | DISCHARGED (model) | `StackSg.sg_auth_oblig` (sluicegate 87b219a, Lean 4.14) | sluicegate `formal/aeneas-real/Refinement.lean`: `validate_chain_refines`, `validate_chain_complete`, `validate_chain_spec` (dag.rs = `chainOk`; CI per sluicegate status). Revocation conjunct: no refinement (open) |
| `AuthOblig` (dos-authority) | DISCHARGED (model) | `StackDischarge.auth_dos_oblig`, `auth_revoked_refuses` | none (open) |
| `KernelOblig` | OPEN | none | none; no Rust issuer on RI |
| `EufCma` | HYPOTHESIS (A-EUF) | none | sluicegate PR #23 model-level `ed25519_euf_cma` (unmerged) |
| `FdkOblig` | DISCHARGED (model, CoreV2) | `StackDischarge.fdk_core_oblig` | refine/fdk 2ecc9f0: `Refinement.rust_refines_decideN`, `gate_core_refines`, `gate_core_complete` (needs CI), Verus 86 verified; decideN to CoreV2 link open |
| `PepOblig` | DISCHARGED (model, durable clock) | `StackDischarge.pep_oblig` | refine/pep 5327f33: `PepTable.table_grant_unexpired`, `table_expired_refused`, `table_grant_permitting`, `table_held_refuses`, `table_keeps_held`; `Refinement.admit_grant_iff`, `admit_grant_unexpired`, `admit_keeps_held` (Aeneas part needs CI). Must be rebased on fix/pep-durable-clock (clock and `try_spend_at`) |
| `PersistOblig` | DISCHARGED (model) | `StackDischarge.persist_model` = `PepDurable.restart_held` | fix/pep-durable-clock b7231d8 + working tree (Rust fix in progress; tests only) |
| `FailClosed` | DISCHARGED (model wrappers) | `StackDischarge.failclosed_model` | refine/pep `table_store_down` |
| `ExecOblig` | OPEN | none | none |
| `CanonOblig` | OPEN | none | none |
| `FpNoCollision` | HYPOTHESIS (A-CR) | none | none |
| `Mediation` | OPEN here; discharge target named | none in this repo | PR #37 task/os-boundary f492d29: `Boundary.confined_permitted_not_world`, `confined_external_effects_via_pep(_r3)` (unmerged; not mechanically linked to Stack.lean) |
| `AuditOblig` | DISCHARGED (model) | `StackDischarge.audit_oblig` | none (open) |

```yaml
f1_stack:
  revision: 2
  base: decision-os rust/integrate@4b6f03a
  top_theorem: Stack.no_unauthorized_effect
  layers:
    chain_sluicegate:    {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackSg.sg_auth_oblig @ sluicegate 87b219a (Lean 4.14, local); revocation wrapper unrefined"}
    chain_dos_authority: {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.auth_dos_oblig"}
    signing:             {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, note: "KernelOblig OPEN; EufCma hypothesis A-EUF"}
    fdk_legitimacy:      {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.fdk_core_oblig (CoreV2)"}
    pep_spend:           {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.pep_oblig (PepDurable)"}
    persistence:         {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.persist_model; A-ATOM, A-DUR open"}
    fail_closed:         {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.failclosed_model"}
    executor:            {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, note: "ExecOblig OPEN (local fingerprint check only)"}
    mediation:           {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, note: "boundary property; discharge target PR #37"}
    canonicalization:    {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, note: "CanonOblig OPEN; FpNoCollision hypothesis A-CR"}
    audit:               {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.audit_oblig; Audited completed under A-FAIR"}
  composed_over_models: "StackDischarge.model_no_unauthorized_effect (open: kernel, exec, mediation, canon; hypotheses: EufCma, FpNoCollision)"
```

IMPLEMENTATION_REFINED stays false everywhere in this file: no refinement theorem is composed
into `no_unauthorized_effect` yet (bar item 9), and the refinements named above are in progress.

## Not done

- No refinement is composed into the top theorem (F3-composition).
- The Sluicegate discharge is not in decision-os CI (needs a sluicegate checkout and Lean 4.14).
- CI's axiom loop prefixes names with the file's first namespace, so in Discharge.lean it checks
  only the `Stack.*` theorems; the discharge theorems print their axioms explicitly at the end.
- `Mediation` is not mechanically linked to PR #37's Boundary.lean (unmerged, separate model).
- The red-team's `RedTeam.lean` itself is not added (it imports compiled modules); its theorems
  are re-proved as above.

## Owner questions

1. Which component issues signed decisions on the Rust path? `KernelOblig` has no refiner.
2. Is CoreV2 the intended stack-level legitimacy, or the FDK repository's `Fdk.lean`?
3. E-F1-1 (ESCALATION.md): accept "pending durable record + resolution theorems + A-FAIR" as
   Audited, or require the effect to be gated on the audit entry (write-ahead only)?
