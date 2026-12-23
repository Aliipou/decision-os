# Status: F1/F2 stack spec (`formal/f1-stack`), revision 9

Branch `formal/f1-stack`, based on `origin/rust/integrate` @ 4b6f03a (local, unpushed).
Design, obligation table and assumption ledger: `design/f1-stack.md`. **A proof is valid only
for the exact implementation and assumptions it covers.** Every "DISCHARGED" below is a MODEL
proof at the cited commit and file. It is never an implementation proof.

Revision 2 answers the red-team `rt/f1-stack` b1ed8a5 (RT-1..RT-4 and eight arguments).
Revision 3 answers red-team round 2, `rt/f1-stack` 3bf213c (RT2-1, RT2-2, A-FAIR, chain at
grant time, Mediation, the mutation claim). Revision 4 answers round 3, `rt/f1-stack` 4dd8a69
(RT3-1 refuted; scope, log shape, alarm durability in the ledger). Revision 5 answers round 4,
`rt/f1-stack` 5f2c913 (RT4-1 refuted by `mark_raise`; RT4-2 refuted by the failed-write clause of
`AuditOblig`, with a Rust finding A-ROLLBACK; A-ANCHOR = `AnchorDetects`; A-TIMEOUT =
`NoLateRemote`). Revision 6 answers round 5, `rt/f1-stack` 27da88b (RT5-1 refuted by
`mark_store`/`vol_raise` and the in-memory mark `pVol`; the truncation adversary `Reach.truncate`
with `AnchorDetects` as hypothesis `hD`; `NoLateRemote` described as a declared bit; all earlier
red-team attacks refuted in `Regressions.lean`). Revision 7 answers round 6, `rt/f1-stack`
881c9ee (RT6-1 refuted: hypothesis `TamperDetects`, adversary `Reach.rewrite`, hash-chain
discharge with interior verification; `reg_rt5_1` on the exact RedTeam5 trace; A-VOLATILE code
fix pending on fix/pep-clock-floor). Revision 8 answers round 7, `rt/f1-stack` cdbd2e4
(RT7-1 refuted: `Audit.Model.inj` removed, per-log `Audit.NoCollision`, hypothesis
`TamperDetectsUpTo`, per-run `JNoCollision`, model instantiated at `Fin (2^256)`; `Reach.insert`;
`demo_anchor` labelled a perfect-oracle anchor). Revision 9 answers round 8, `rt/f1-stack`
63f15c0 (RT8-1 refuted: the free field `jColl` is removed; `Impl` carries a hash model `jH`,
`Impl.jColl := jH.Coll` is defined, the anchor hypothesis is `ChainAnchor I` (verification
implies equal chain digests under `jH`); a length anchor is a chain digest only for a hash with
an explicit collision, and then `JNoCollision` fails on RedTeam8's trace; `JNoCollision` is
described as the collision-game assumption, the same shape as `FpNoCollision`).

## The theorem

`Stack.no_unauthorized_effect` (formal/stack/Stack.lean):

```
theorem no_unauthorized_effect (I : Impl S)
    (hFdk : FdkOblig S I.fdk) (hAuth : AuthOblig S I.authEval I.leaf) (hK : KernelOblig I)
    (hP : PepOblig I) (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I)
    (hT : NoLateRemote I) (hD : ChainAnchor I) (hM : Mediation I) (hCan : CanonOblig I) (hL : AuditOblig I) (hE : EufCma I) :
    ∀ c, Reach I c → FpNoCollision I c.tr → JNoCollision I c.tr → NoUnauthorizedEffect I c
```

`NoUnauthorizedEffect`: for every effect `a` at any position of the trace there is a decision
`d` with all of the following:
- the effect carries `d`'s token, `d.fp = fp a`, and `sign d` happened earlier;
- Legitimate: `d.legit ≠ DENY`, `d.legit` permits, and `Legit S a` (ownership and consent);
- Authorized and SpentOnce: earlier, `pre = s ++ spend pid d t none true :: auth a cr te none true :: q`;
  that is, `d` was granted to a call at caller time `t`, in the same call as a fault-free
  accepting authority check of `a` at the call's PEP clock `te`, with `Ev.crash ∉ s` (permit
  lifetime, A-SYNC), `t ≤ te < d.exp`, `authEval (revs q) cr te a none = true`
  and `AuthValid (leaf cr) a te (revs q)` (grants, anchored, unexpired at `te`, no link revoked
  in the revocation state before the grant); `GrantedOnce`; and no earlier effect carries `d.tok`;
- Audited ∨ Alarm (E-F1-1 revised): exactly one matching audit entry, OR an open alarm (a
  pending record in the durable reconciliation store). No liveness is claimed.

In addition, no effect carries the token of a signed decision that does not permit, and no
clock rollback: every grant's token is unexpired at the caller time of every earlier grant
(RT4-1), of every earlier call that reached the store (RT5-1, durable mark), and of every earlier
call without a storage fault since the last crash (RT5-1, in-memory mark; A-VOLATILE).

Alarm reading (E-F1-1 revised): `Stack.audited_or_alarm`, `Stack.alarm_survives_crash`,
`Stack.pending_until_audited`, `Stack.auditFail_needs_fault`; possibility only (not liveness):
`Stack.recon_resolves`, `Stack.resolution_possible`. Liveness returns with task T-RECON.

## Commands run (Lean 4.37.0 = `lean +leanprover/lean4:v4.37.0`; also 4.36.0, the CI pin)

| Command | Exit | Output |
|---|---|---|
| `lean formal/stack/Stack.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors (warnings: deprecations, unused simp args) |
| `lean formal/pep/PepDurable.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors |
| `python formal/stack/assemble.py` then `lean formal/stack/Discharge.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors |
| `lean formal/stack/Regressions.lean` (4.37.0 / 4.36.0) | 0 / 0 | 0 errors; 15 trailing `#print axioms` (incl. `reg_rt8_1_tamper_hypothesis_is_a_label`), all standard, 0 `sorryAx` (`reg_rt4_restart_double_grant`: no axioms) |
| `python formal/stack/assemble.py --check` | 0 | `Discharge.lean is up to date`, `Regressions.lean is up to date` |
| CI-equivalent axiom loop, Stack.lean (4.37.0 / 4.36.0) | 0 / 0 | 116 theorems, 116 printed, no non-standard axiom, 0 `sorryAx` |
| Discharge.lean trailing `#print axioms` (4.37.0 / 4.36.0) | 0 / 0 | 16 printed, all standard (incl. `journal_chain_anchor`, `journalJH_coll_is_audit_coll`, `journal_tamper_detects`, `hash_tamper_detects`, `model_no_unauthorized_effect_sha256`, `rt7_1_refuted`), 0 `sorryAx` |
| `#print axioms` of `clock_bound`, `clock_mono`, `rt5_1_no_refused_rollback` / `rt5_1_*_refuted`, `without_refused_mark_raise`, `without_anchor_detects` / `truncate_blocked` | 0 | `[propext, Classical.choice]` / `[propext, Classical.choice, Quot.sound]` / no axioms |
| CI-equivalent axiom loop, PepDurable.lean (4.37.0) | 0 | 20 theorems, 20 printed, no non-standard axiom, 0 `sorryAx` |
| `#print axioms Stack.no_unauthorized_effect` | 0 | `[propext, Classical.choice, Quot.sound]` on 4.37.0 and 4.36.0; `rt8_1_refuted`, `chain_upto`, `JHash.coll_of_digest`, `length_chain_coll`, `lenC_chain`: the same; `length_chain_broken`, `length_not_chain`: `[propext]` |
| `#print axioms` of `resolution_possible`, `without_*` (6), `rt1_*`, `rt2_*`, `rt3_*` | 0 | `[propext, Classical.choice, Quot.sound]`; `audited_or_alarm`, `rt2_1_grant_before_expiry_at_caller_time`: `[propext, Classical.choice]`; `rt2_2_crash_kills_permit`: no axioms |
| `#print axioms StackDischarge.rust_clock_admissible` (now the `clock` field of `pep_oblig`) | 0 | `[propext]` |
| `#print axioms Stack.rt3_1_te_below_mark_refuted` / `rt3_1_clock_above_mark` | 0 | `[propext, Classical.choice, Quot.sound]` / no axioms |
| `#print axioms PepDurable.rt4_restart_double_grant_refused`, `rt4_purge_crash_window_refused` | 0 | `does not depend on any axioms` |
| Discharge.lean trailing `#print axioms` (model_no_unauthorized_effect, fdk_core_oblig, auth_dos_oblig, auth_revoked_refuses, pep_oblig, persist_model, audit_oblig, pep_nonvacuous) | 0 | each `[propext, Classical.choice, Quot.sound]` |
| `python formal/stack/assemble.py --sg D:/sg-wt/refine-aeneas/formal/lean4/FreedomKernel --lean14 <lean 4.14.0> --out <scratch>` (sluicegate 87b219a; revision 3: the two FreedomKernel files extracted with `git show 87b219a:…`, because the `refine-aeneas` worktree has moved to 80b28ed plus uncommitted edits, where `chainOk_sound`'s shape changed and the bridge no longer builds) | 0 | `'StackSg.sg_auth_oblig' depends on axioms: [propext, Classical.choice, Quot.sound]`, `'StackSg.sg_nonvacuous' depends on axioms: [propext, Quot.sound]`, `lean14 exit=0` |
| `grep -rnE '\b(sorry\|admit)\b' --include='*.lean' formal` | 1 | no match |
| mutation: each of the 13 hypotheses, `FpNoCollision` and `JNoCollision`, weakened to `True` in turn | 1 (x15) | every mutant fails to prove (below) |

No `axiom` declaration anywhere. EUF-CMA and collision resistance are hypotheses (`EufCma`,
`FpNoCollision`, `JNoCollision`). `FpNoCollision` and `JNoCollision` are COLLISION-GAME
assumptions of the same shape (the run contains no collision of the fingerprint hash, resp. of
the journal hash model `jH`). The theorem says nothing about an adversary that finds a hash
collision; that case is reduced to the collision resistance of the hash (ledger A-CR).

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
weaken-to-True (hT : NoLateRemote I)                      exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hD : ChainAnchor I)                       exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hM : Mediation I)                         exit=1 first_error=: Function expected at
weaken-to-True (hCan : CanonOblig I)                      exit=1 first_error=: Function expected at
weaken-to-True (hL : AuditOblig I)                        exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (hE : EufCma I)                            exit=1 first_error=: Application type mismatch: The argument
weaken-to-True (FpNoCollision I c.tr)                     exit=1 first_error=: Function expected at
```

These show ONLY that each hypothesis is used, not that it is necessary. Necessity is claimed
only where a counterexample exists: an instance meeting every OTHER obligation (and
`FpNoCollision`), violating one, reaching `¬ NoUnauthorizedEffect`:
`Stack.without_pep_clock` (PepOblig's clock clause), `Stack.without_pep_record` (PepOblig's
spent-record clause), `Stack.without_auth_oblig`, `Stack.without_durable_mark` (PersistOblig, at
stack level; also `PepDurable.rt4_without_durable_mark`), `Stack.without_mediation`,
`Stack.without_failclosed` (the last two do not bundle the other obligations). For `FdkOblig`,
`KernelOblig`, `ExecOblig`, `CanonOblig`, `AuditOblig`, `EufCma` and `FpNoCollision` no necessity
is claimed.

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

Round 2 (RedTeam2.lean, 3bf213c):

| RedTeam2.lean | Now |
|---|---|
| `rt2_1_stale_clock_grants_expired` | REFUTED: `Stack.rt2_1_stale_clock_refuted` (no reachable grant of `dOk` to a call at caller time 10^9), `rt2_1_grant_before_expiry_at_caller_time` (general); the stale store fails `PepOblig` (`without_pep_clock`) |
| RedTeam4 `rt4_1_clock_rollback` | REFUTED: `Stack.rt4_1_clock_rollback_refuted` (no reachable trace grants `dOk` at caller time 0 after a grant at 2000), `rt4_1_no_rollback`, `mark_bound`; necessity `without_mark_raise` |
| RedTeam4 `rt4_2_failed_write_duplicates` | REFUTED in the model: `Stack.rt4_2_failed_write_duplicates_refuted` (`lossyI` violates `AuditOblig`). RUST FINDING A-ROLLBACK: `FileSink::append_locked` ignores a failing `set_len` rollback, so the Rust can still produce the duplicate; no test covers it |
| RedTeam3 `rt3_1_te_below_mark` | REFUTED: `Stack.rt3_1_te_below_mark_refuted` (the call at caller time 0 on a store with mark 60 runs at clock 60; once the mark passes the chain's expiry every spend is refused), `rt3_1_clock_above_mark` |
| RedTeam5 `rt5_1_refused_call_ignored` | REFUTED: `refMarkI` fails `PepOblig.vol_raise`; `Stack.rt5_1_refused_call_ignored_refuted`, `rt5_1_store_refusal_refuted`, `clock_bound`, `clock_mono`; necessity `without_refused_mark_raise`. Across a crash a call refused before the store leaves no mark (A-VOLATILE, assumed as Rust behaves) |
| RedTeam6 `rt6_1_length_anchor_misses_rewrite` | REFUTED: `Stack.rt6_1_length_anchor_misses_rewrite_refuted` (length anchor fails `TamperDetects`; the rewritten journal fails the demo anchor; `log_written`), `rewrite_blocked`; necessity `without_tamper_detects`; discharge `StackDischarge.hash_tamper_detects` |
| RedTeam7 `rt7_1_no_audit_model_over_finite_hash` | REFUTED: `Audit.model_exists_sha256`, `StackDischarge.rt7_1_refuted`, `model_no_unauthorized_effect_sha256` (the composed theorem at `Fin (2^256)`); `hash_tamper_detects` under the per-log `NoCollision`; per-run `JNoCollision`; `no_tamper_event`; `Reach.insert`, necessity `without_anchor_insert` |
| RedTeam8 `rt8_1_tamper_hypothesis_is_a_label`, `lenT_safe` | REFUTED: `lenT` no longer typechecks (no `jColl` field; `Impl.jColl := jH.Coll`); hypothesis `ChainAnchor`; `Stack.rt8_1_refuted`: a length anchor that is a chain digest makes every same-length rewrite a `jH` collision (`length_chain_coll`) and forces an explicit hash collision (`length_chain_broken`); no collision-free `jH` allows it (`length_not_chain`); on RedTeam8's trace over the constant hash `lenC`, `JNoCollision` fails, so the theorem does not speak about it; `Regressions.reg_rt8_1_tamper_hypothesis_is_a_label` |
| all rounds 1-8 | restated against the current model and REFUTED in `formal/stack/Regressions.lean` (`Regressions.reg_*`, CI-checked, `assemble.py --check`) |
| `rt2_2_effect_after_expiry` | DECIDED, not refuted (A-SYNC): `Stack.rt2_2_effect_after_mark_raise_in_semantics` (the trace is reachable and satisfies the property, with Authorized at the grant instant, clock 5 < 100); the permit cannot cross a crash (`Ev.crash ∉ s`, `rt2_2_crash_kills_permit`) |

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
| `JNoCollision` | HYPOTHESIS (A-CR), collision game for the journal hash model `jH` (same shape as `FpNoCollision`) | none | none |
| `ChainAnchor` | DISCHARGED (model) | `StackDischarge.journal_chain_anchor` (anchor = chain digest of `journalJH M`) | `dos-audit` anchor verification (open) |
| `Mediation` | ASSUMPTION (A-MED), not discharged: a restatement of PR #37's claim, kept explicit until #37 merges | none in this repo | PR #37 task/os-boundary f492d29: `Boundary.confined_permitted_not_world`, `confined_external_effects_via_pep(_r3)` (unmerged; not mechanically linked to Stack.lean) |
| `AuditOblig` | DISCHARGED (model) | `StackDischarge.audit_oblig` | none (open) |

```yaml
f1_stack:
  revision: 9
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
    mediation:           {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, note: "explicit assumption A-MED until PR #37 merges"}
    canonicalization:    {MODEL_PROVED: false, IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, note: "CanonOblig OPEN; FpNoCollision hypothesis A-CR"}
    audit:               {MODEL_PROVED: true,  IMPLEMENTATION_REFINED: false, END_TO_END_COMPOSED: true, proof: "StackDischarge.audit_oblig; Audited ∨ Alarm (no liveness; T-RECON)"}
  composed_over_models: "StackDischarge.model_no_unauthorized_effect (open: kernel, exec, mediation, canon; hypotheses: EufCma, FpNoCollision)"
```

IMPLEMENTATION_REFINED stays false everywhere in this file: no refinement theorem is composed
into `no_unauthorized_effect` yet (bar item 9), and the refinements named above are in progress.

## Not done

- No refinement is composed into the top theorem (F3-composition).
- The Sluicegate discharge is not in decision-os CI (needs a sluicegate checkout and Lean 4.14). `.github/workflows/formal-stack.yml` skips it and says so.

## CI (`.github/workflows/formal-stack.yml`)

On pushes to main and PRs touching `formal/**`, Lean 4.36.0, `bash -eo pipefail` on every step:
`assemble.py --check`; sorry/admit grep; build of Audit, Stack, PepDurable, Discharge,
Regressions; the repository axiom gate (`scripts/proof-gates/lean-axiom-gate.sh`: only
propext/Classical.choice/Quot.sound, kernel replay by leanchecker, theorem counts from
`formal/theorem-floors.txt`, set to the exact counts 10/116/20/387/161); the 15 mutants
(`formal/stack/mutants.py`: `base` writes `base_proof_ok` only on a clean base build after the
gate passed; `run` counts a kill only for a one-line mutant whose first error is at or after the
theorem's line, at a line where the base has no error); self-test `formal/stack/selftest.sh`
(the gate rejects Stack.lean with `lenC_length` replaced by `sorry`, and with `len_not_chain`
dropped; the unmodified file passes with exactly 116 theorems). The new files are also listed in
`formal/theorem-floors.txt`, which the existing `formal.yml` gate (`--all formal`) requires.
- CI's axiom loop prefixes names with the file's first namespace, so in Discharge.lean it checks
  only the `Stack.*` theorems; the discharge theorems print their axioms explicitly at the end.
- `Mediation` is an assumption: not mechanically linked to PR #37's Boundary.lean (unmerged).
- Liveness of Audited: dropped; task T-RECON (Rust reconciler for `unknown_outcomes`).
- G-CHAIN-RACE (S3): the chain is valid at the PEP clock read `te`, not re-checked at the
  store's mark at the spend (cross-process race only, per #42's verifier).
- RedTeam2.lean and RedTeam3.lean are not added (they import compiled modules).
- Scope: `dos_pep::execute` path only; the shipped proxy applies after #17 + the E33 flip (A-SYNC).
- Not modelled: effect-closure timeout with the remote side running (A-TIMEOUT); intents as
  log entries (A-LOGSHAPE); log truncation (A-ANCHOR, dos-audit anchoring).
- The red-team's `RedTeam.lean` itself is not added (it imports compiled modules); its theorems
  are re-proved as above.

## Owner questions

1. Which component issues signed decisions on the Rust path? `KernelOblig` has no refiner.
2. Is CoreV2 the intended stack-level legitimacy, or the FDK repository's `Fdk.lean`?
3. E-F1-1 (ESCALATION.md, revised): the alarm reading is now in force; approve task T-RECON
   (Rust reconciler), after which the liveness version returns.
