# F1/F2: stack-wide specification of "No Unauthorized Effect" (revision 2)

**A proof is valid only for the exact implementation and assumptions it covers.** Everything
below is a statement about Lean models at named commits. None of it is a proof about the Rust
code. A model proof is never reported as an implementation proof (see the three independent
statuses in `status/f1-stack.md`).

Revision 2 answers the red-team of `rt/f1-stack` b1ed8a5 (`formal/stack/RedTeam.lean`): four
proven findings (RT-1..RT-4) and eight arguments. Each is fixed in the model or recorded as an
explicit assumption in the ledger below. Every red-team theorem is re-proved as REFUTED against
the new model.

## What is proved

Target (ROADMAP-2): `∀ e, Executed(e) ⇒ Legitimate(e) ∧ Authorized(e) ∧ SpentOnce(e) ∧ Audited(e)`.

`Stack.no_unauthorized_effect`: for every implementation `I` meeting the eleven hypotheses
(table below), every reachable configuration `c` whose trace has no fingerprint collision
satisfies `NoUnauthorizedEffect I c`. For every effect `a` in the trace there is a signed
decision `d` earlier in the trace such that:

| Conjunct | Exact content |
|---|---|
| bound | the effect carries `d.tok`; `d.fp = fp a`; `sign d` precedes the effect |
| Legitimate | `d.legit` permits (not DENY), and `Legit S a` (owner is the principal or consented) |
| Authorized | the grant of `d` at PEP clock `te` immediately follows, in the same call, an authority check of `a` at the same `te` that accepted fault-free, under the revocation list of the trace before the grant; and `AuthValid`: the chain grants `a`, is within an anchored root, `te < chain expiry`, no link revoked |
| SpentOnce | that grant precedes the effect; `te < d.exp` (unexpired at grant, under the PEP clock, which is at or above the durable mark); `GrantedOnce` (no other grant of `d.tok` anywhere); no earlier effect carries `d.tok` |
| Audited | exactly one matching audit entry `(tok, fp a)` in the log, OR `(tok, fp a)` is a pending record in the durable reconciliation store |

Also: no effect carries the token of a signed decision that does not permit.

Audited is completed by three theorems (decision E-F1-1 in ESCALATION.md):
`pending_until_audited` (a pending record leaves the store only as an audit entry),
`recon_resolves` / `eventually_audited` (fault-free reconcile steps alone reach a state where
every effect so far has exactly one audit entry), and `auditFail_needs_fault` (a write is
reported failed only under a fault). Under weak fairness of the reconciler (ledger A-FAIR),
every effect is eventually audited exactly once.

## Files

| File | What | Checked with |
|---|---|---|
| `formal/stack/Stack.lean` | machine, obligations, `no_unauthorized_effect`, Audited theorems, demo instance, necessity counterexamples, RT-1..3 refuted | Lean 4.37.0 and 4.36.0, plain `lean`, standalone (CI `formal.yml`) |
| `formal/pep/PepDurable.lean` | NEW: the durable-clock PEP of fix/pep-durable-clock; RT-4 refuted; necessity of the durable mark | same, standalone (CI) |
| `formal/stack/Discharge.lean.in` | discharge of FDK, authority (time + revocation), PEP (durable clock), persistence, fail-closed and audit by the DOS models; `StackDischarge.model_no_unauthorized_effect` | assembled, then Lean 4.37.0 / 4.36.0 |
| `formal/stack/Discharge.lean` | GENERATED: Stack.lean + CoreV2.lean + Authority.lean + Pep.lean + PepDurable.lean + Audit.lean + Discharge.lean.in, byte for byte | standalone (CI) |
| `formal/stack/SgBridge.lean.in` | discharge of `AuthOblig` by the Sluicegate chain model | assembled with FreedomKernel at sluicegate 87b219a, Lean 4.14.0 (local only) |
| `formal/stack/assemble.py` | the assembler; `--check` fails if Discharge.lean is stale | python |

No lake build step is needed: every file is standalone. The red-team's `RedTeam.lean` imports
compiled modules, so it is not added to `formal/` (CI's loop would fail on it); its theorems are
re-proved in Stack.lean (RT-1..3) and PepDurable.lean (RT-4).

## The model (revision 2)

Configuration `Cfg`: the trace; the PEP store `pep` (durable); the audit log `log` (durable); the
reconciliation store `recon` (durable); `ready`, the permits the PEP handed to the executor
(volatile); and `staged`, the prepared actions whose effect has not run (volatile).

Transitions: `request`, `legit`, `revoke` (any capability, any time), `auth` (decision-time
check, adversary-chosen time), `sign`, `spend`, `tick` (any other store op: purge, clock, store
down), `crash` (at any time: loses `ready` and `staged`; the store recovers by `pRecover`),
`prepare`, `effect`, `auditOk`, `auditFail`, `agent`.

- `spend`: any PEP process presents any decision whose signature the adversary knows, for any
  action and credential, at any caller time `t`, under any fault. The call's clock is
  `te = pNow pep t` (Rust: `max(t, in-memory mark, durable mark)`). The authority layer is
  consulted AT `te` under the current revocation list: `av = authEval (revs tr) cr te a f`.
  The event pair `auth a cr te f av`, `spend pid d te f g` is recorded. A grant hands one permit
  `d` to the executor.
- The executor works in three separate steps. `prepare` consumes the permit and writes the
  durable pending record `(tok, fp)`. `auditOk` writes a pending record to the sink and resolves
  it. `effect` runs a prepared action. Write-ahead audit is prepare, auditOk, effect. "Effect,
  then the audit write fails" is prepare, effect, auditFail. A crash between any two steps is
  just the `crash` step.
- `auditFail` is taken only when the sink's write returns false (`lWrite … = (l, false)`).
- `agent`: the agent performs any operation the OS boundary permits. If the operation has a
  direct world effect (`world op = some a`), that is an effect with no token.

## Obligation table: what each layer's refinement must provide

| Name | Layer | Statement (abridged) | Model discharge | What the Rust refinement must provide |
|---|---|---|---|---|
| `FdkOblig` | FDK legitimacy | fault-free permitting verdict ⇒ `Legit` | `StackDischarge.fdk_core_oblig` (CoreV2) | refine/fdk: `Refinement.rust_refines_decideN`, `gate_core_refines` / `gate_core_complete` (extracted gate = `decideN`; needs CI); the link from decideN to CoreV2 `evaluate` (open) |
| `AuthOblig` | Sluicegate / dos-authority chain | fault-free accept under revocation list `R` at `t` ⇒ `AuthValid` (grants, anchored, `t < exp`, no link in `R`) | `StackDischarge.auth_dos_oblig` (expiry and revocation from `Authority.verify_parts`); `StackSg.sg_auth_oblig` | sluicegate `Refinement.validate_chain_refines` / `validate_chain_complete` (dag.rs = `chainOk`, CI, 87b219a); the engine's revocation check refined to the bridge's revocation conjunct (open); dos-authority `verify_chain` to `Authority.verify` (open) |
| `KernelOblig` | decision signing | signed body bound to the fp of an action with a legitimacy event; a permitting authority verdict backed by an auth event; fresh token | none (OPEN) | the issuer (owner question 1) |
| `PepOblig` | PEP spend | fault-free grant ⇒ kernel signature, every verdict permits, grant-time authority verdict true, action fp = decision fp, `pNow < exp`; `pMark ≤ pNow`; a grant creates the record; `Held` (record OR `exp ≤ durable mark`) survives every op; held ⇒ refused | `StackDischarge.pep_oblig` from `Pep.final_permitting`, `PepDurable.grant_unexpired`, `now_ge_mark`, `grant_held`, `step_held`, `held_refuses` | refine/pep: `PepTable.table_grant_unexpired`, `table_expired_refused`, `table_grant_permitting`, `table_held_refuses`, `table_keeps_held`, `Refinement.admit_grant_iff`, `admit_grant_unexpired`, `admit_keeps_held` (CI). It must be rebased on fix/pep-durable-clock, so that the clock it refines is `max(now, high_water, durable mark)` (today `clock_max_eq` covers only the in-memory mark) and the store operation is `try_spend_at` |
| `PersistOblig` | persistence | `Held` survives restart (records AND durable mark) | `StackDischarge.persist_model` = `PepDurable.restart_held` | fix/pep-durable-clock store tests (`dos-store/tests/clock.rs`, `dos-pep/tests/durable_clock.rs`, `rt4_restart_replay.rs`); a proof that the file/sqlite mark write is durable and in one transaction with the records (TLA+/Loom, open) |
| `FailClosed` | failure semantics | any fault ⇒ FDK DENY, authority false, no grant | `StackDischarge.failclosed_model` | refine/pep store-down/unavailable rows (`table_store_down`); the FDK and chain fault paths (open) |
| `ExecOblig` | executor | local check: `fpExec a = d.fp` | none (OPEN) | `dos-exec/src/proxy.rs`, `dos-pep/src/lib.rs::execute` (fingerprint compare; the effect closure runs once per `Permit`) |
| `Mediation` | OS boundary | a permitted operation has no direct world effect | none in this repo | PR #37 (task/os-boundary f492d29): `Boundary.confined_permitted_not_world`, main result `confined_external_effects_via_pep` / `confined_external_effects_via_pep_r3` under `Enforces` / `EnforcesR3` (kernel enforcement is ledger A-OS) |
| `CanonOblig` | canonicalization | `fpExec = S.fp` | none (OPEN) | `dos-core/src/canon.rs`, `fingerprint.rs` against the oracle |
| `AuditOblig` | audit sink | the log starts empty; a successful write appends exactly the entry; a fault-free write succeeds | `StackDischarge.audit_oblig` (hash chain valid by `Audit.append_valid`) | `dos-audit/src/sink.rs::FileSink::append` refined to `Audit.mk` (open); `dos-pep/src/audit.rs::intent` is the durable pending record written before the effect, and `unknown_outcomes` is the reconciler (open) |
| `EufCma` | signatures | symbolic: `kSign` injective and disjoint from adversary keys | hypothesis | ledger A-EUF |
| `FpNoCollision` | hash | no fp collision among the trace's actions | hypothesis of the theorem, per trace | ledger A-CR |

Removed in revision 2: `CrashModel` (crash windows are now transitions), `FpCR` (replaced by
`FpNoCollision`), `Spec.kind` and `EffectKind`.

## Assumption ledger

Only these assumptions remain. Items marked IRREDUCIBLE are on the owner's irreducible ledger
(MASTERPIECE-BAR.md). The others are LIMITING PARTS, to be replaced.

| Id | Assumption | Where it enters | Status |
|---|---|---|---|
| A-EUF | EUF-CMA of Ed25519, in symbolic form: the kernel signature is injective on bodies and no adversary key produces it | `EufCma` | IRREDUCIBLE in substance (EUF-CMA). The symbolic form (injectivity) is stronger than EUF-CMA; the planned replacement is a trace form ("no forgery in this run"), like A-CR |
| A-CR | collision resistance of JCS + SHA-256, as the per-run outcome "no collision among the actions of this trace" | `FpNoCollision` | IRREDUCIBLE (collision resistance, bounded adversary, one run) |
| A-OS | the OS kernel enforces the confinement primitives (Landlock ABI 3, seccomp, uids) | discharge of `Mediation` by PR #37 | IRREDUCIBLE |
| A-ATOM | the spent store's `try_spend_at` (records + durable mark) is one linearizable transaction, also across processes that share the store | semantics of the `spend` step | LIMITING: open (TLA+/Loom, F3-persistence) |
| A-DUR | the durable mark and the records survive a crash (fsync/rename for the file store, `synchronous=FULL` for sqlite) | `PersistOblig` in Rust | LIMITING: the model proves the rule; the Rust needs a durability proof or fault-injection evidence |
| A-FAIR | weak fairness of the reconciler, and a sink that is eventually up | completes Audited (E-F1-1) | LIMITING: a liveness property, not provable in this safety model. Operationally an unresolved pending record is a durable alarm |
| A-REVFRESH | the revocation set the authority check reads is the current revocation state at the call (no propagation delay) | `spend` passes `revs tr` | LIMITING: open. With a delayed revocation list, the theorem's "unrevoked at te" is relative to the delayed list |
| A-1EXP | one expiry per token id (Pep.lean's assumption) | discharged at stack level by `KernelOblig` (fresh tokens) and `EufCma` | not an assumption of the stack theorem |
| OUT-KEY | key rotation and key compromise | not modelled | OUT OF SCOPE: one kernel key `kSign` for the whole run. A compromised kernel key means `aSign = kSign`, which `EufCma` excludes |
| OUT-MULTI | multi-effect actions | one token authorizes at most one effect (`prepare` consumes the single permit) | LIMIT: an action with several effects needs one decision per effect, or a model of effect groups |
| OUT-NODE | several PEP instances with separate stores (multi-node, E2E-77) | not modelled | OUT OF SCOPE |
| OUT-FACTS | ownership and consent changing during a trace | `Spec.owner` and `Consents` are fixed per trace | LIMIT: legitimacy is checked at decision time; consent withdrawal after signing is not stated at stack level |

## Red-team findings and arguments: what changed

| Item | Change | Lean |
|---|---|---|
| RT-1: expiry not in the claim | the conclusion has `te < d.exp`; `PepOblig.grant` requires `pNow st t < exp`; the spend event records `te = pNow` | `rt1_expired_token_effect_refuted`, `rt1_expired_spend_refused` |
| RT-2: stale authority | authority is consulted at grant time `te` under `revs tr`; `AuthOblig` yields `te < exp` and no revoked link | `rt2_stale_authority_effect_refuted`, `rt2_every_grant_within_chain_validity`, `StackDischarge.auth_revoked_refuses` |
| RT-3: recon forever | durable store `recon`, resolving step `auditOk`, `auditFail` only on a failing write | `rt3_recon_only_refuted`, `pending_until_audited`, `recon_resolves`, `eventually_audited`, `auditFail_needs_fault` |
| RT-4: clock not durable | `Held` = record OR `exp ≤ durable mark`; a durable PEP model; restart keeps the mark | `PepDurable.rt4_restart_double_grant_refused`, `rt4_purge_crash_window_refused`, `rt4_persist_holds`, `rt4_without_durable_mark` |
| CrashModel deletes a transition | executor split into prepare / auditOk / effect; a crash at any point | `inv_reach` (cases `crash`, `prepare`, `effect`) |
| ExecOblig assumes global atomicity | weakened to the local fingerprint check; once per token comes from the single permit | `ExecOblig`, `Inv.ready`, `Inv.staged` |
| Mediation = the conclusion | a boundary property, `permits op → world op = none` | `Mediation`, `without_mediation` |
| FpCR is total injectivity | the trace assumption `FpNoCollision` | hypothesis of `no_unauthorized_effect` |
| held_tick "never forget" | `keep_tick` on `Held`; GC drops what is below the durable mark | `PepOblig.keep_tick`, `PepDurable.step_held` (`purge`, `dropBelow`) |
| Spec.kind unused | removed, together with the "all effect kinds" claim | |
| Key rotation/compromise | ledger OUT-KEY | |
| Multi-effect actions | ledger OUT-MULTI | |

## Two approaches for the file layout, and the choice

Unchanged from revision 1: **B, a standalone abstract Stack.lean plus assembled discharge
files.** A Lake package importing every model would need a CI change. It also cannot import the
Lean 4.14 Sluicegate models, would pin a private lab branch, and would write `.lake` output on a
full disk. The new PEP model is its own standalone file (`formal/pep/PepDurable.lean`), which
`assemble.py` concatenates into Discharge.lean.

## Modelling choices that limit what is proved

- The abstraction functions (`Impl.leaf`, `pHas`, `pMark`) are supplied by the implementation.
  Their faithfulness to the Rust is part of each layer's refinement, not of this proof.
- The grant-time authority check is part of the `spend` step: the PEP's authority input is the
  authority layer's function, evaluated at the PEP's clock. In Rust the PEP receives
  `req.authority` per call (`Pep.final`'s authority argument). That the gateway computes it at
  the PEP's clock is a gateway obligation of the refinement.
- Times are integers. The PEP clock (`pNow`) is the only clock the conclusion uses.
- The decision-time `auth` step keeps an adversary-chosen time; the theorem does not rely on it.
- `FpNoCollision` quantifies over the actions that appear in the trace's legitimacy checks,
  authority checks and effects.
