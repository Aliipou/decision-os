# F1/F2: stack-wide specification of "No Unauthorized Effect" (revision 8)

**A proof is valid only for the exact implementation and assumptions it covers.** Everything
below is a statement about Lean models at named commits. None of it is a proof about the Rust
code. A model proof is never reported as an implementation proof (see the three independent
statuses in `status/f1-stack.md`).

Revision 2 answers the red-team of `rt/f1-stack` b1ed8a5 (`formal/stack/RedTeam.lean`): four
proven findings (RT-1..RT-4) and eight arguments. Each is fixed in the model or recorded as an
explicit assumption in the ledger below. Every red-team theorem is re-proved as REFUTED against
the new model.

Revision 3 answers red-team round 2 (`rt/f1-stack` 3bf213c, `formal/stack/RedTeam2.lean`):
RT2-1 (stale PEP clock), RT2-2 (permit lifetime), the unformalized fairness of E-F1-1 (now the
ALARM reading), the chain-at-grant-time race (an S3 gap, below), Mediation stated plainly as an
assumption, and necessity counterexamples for the security-critical obligations.

Revision 5 answers red-team round 4 (`rt/f1-stack` 5f2c913, `RedTeam4.lean`): RT4-1 (clock
rollback: a store that never raises its mark) is refuted by `PepOblig.mark_raise` (a grant raises
the durable mark to its clock, in the same transaction, as `try_spend_at` does) plus mark
monotonicity (`mark_spend`, `mark_tick`, `PersistOblig`'s second part); `NoUnauthorizedEffect`
gains a third conjunct (every grant's token is unexpired at every earlier grant's caller time),
proved through `mark_bound`; `without_mark_raise` shows the clause is necessary. RT4-2 (a sink that
appends and then reports failure) is refuted by a fourth `AuditOblig` clause (a failed write
leaves the entries unchanged); `auditFail` now keeps the returned log. A-ANCHOR is the named
predicate `AnchorDetects`; A-TIMEOUT is the named hypothesis `NoLateRemote`
(`without_no_late_remote`).

Revision 9 answers red-team round 8 (`rt/f1-stack` 63f15c0, `RedTeam8.lean`). RT8-1 (S3):
`jColl` was a free field of `Impl`, so `RedTeam8.lenT` (the length anchor with `jColl` set to
"different journal of the same length") met `TamperDetectsUpTo` by definition and the top
theorem applied to it. The anchor's quality is now an obligation over a hash model the
implementation carries: `Impl` has `Hash` and `jH : JHash _ Hash` (genesis and entry hash
`h position previous record`); `Impl.jColl` is DEFINED as `jH.Coll` (a hash call of the chain over
one journal and one over the other with equal output and different inputs); the `jColl` field is
gone. The top theorem's anchor hypothesis is `hD : ChainAnchor I` (a journal verifies against the
anchor of `l` only if its chain digest (length, head hash) under `jH` equals that of `l`), and
`chain_upto` derives `TamperDetectsUpTo I.jAnchor I.jVerify I.jColl` from it through
`JHash.coll_of_digest` (two different journals with equal digests yield a collision of `jH`; the
`Audit.fork_free` induction, now in `Stack.lean`). `lenT` no longer typechecks. Its expressible
form `lenC` (length anchor over the constant hash) meets `ChainAnchor`, but then
`length_chain_coll` makes every same-length rewrite a collision of `jH`, `length_chain_broken`
gives an explicit collision of the hash on two one-record inputs (the collision game is won with
probability 1), `length_not_chain` shows no collision-free hash model makes the length anchor a
chain digest, and on RedTeam8's trace `JNoCollision lenC` fails, so the theorem says nothing about
that trace (`rt8_1_refuted`, `Regressions.reg_rt8_1_tamper_hypothesis_is_a_label`). The model
discharge sets `jH := journalJH M` (the audit entry hash over the encoded record) with the chain
digest as anchor (`journal_chain_anchor`); a collision of `journalJH M` is a collision of
`M.h` (`journalJH_coll_is_audit_coll`). `JNoCollision` is stated as what it is: the
COLLISION-GAME assumption for the journal hash, the same shape as `FpNoCollision`. The theorem
says nothing about an adversary that finds hash collisions; that case is reduced to the
collision resistance of the hash (ledger A-CR).

Revision 8 answers red-team round 7 (`rt/f1-stack` cdbd2e4, `RedTeam7.lean`). RT7-1 (S2):
`Audit.Model.inj` asserted total injectivity of the entry hash over an unbounded domain, so no
model existed at a finite hash size and the anchor discharge (and `model_no_unauthorized_effect`)
were unsatisfiable at SHA-256 size. The field is removed. Collision resistance is now PER LOG
(`Audit.NoCollision`, the hypothesis of `fork_free` / `anchor_binds`) and PER RUN, as was done for
`FpCR` → `FpNoCollision`. The top theorem's anchor hypothesis is `TamperDetectsUpTo I.jAnchor
I.jVerify I.jColl` (a different journal verifies only through a collision `jColl`), and the
theorem assumes `JNoCollision I c.tr` (no journal the adversary presented in this run collides;
tamper steps are recorded as `Ev.tamper`). The model discharge is `hash_tamper_detects` (any
`Audit.Model`); `Audit.model_exists_sha256` and `StackDischarge.rt7_1_refuted` /
`model_no_unauthorized_effect_sha256` instantiate it at `Fin (2^256)`. The adversary gains
`Reach.insert` (a longer journal, e.g. a duplicated entry), refuted through the same step
mechanism (`no_tamper_event`; necessity `without_anchor_insert`). `demo_anchor` is labelled a
PERFECT-ORACLE anchor: it shows satisfiability only; the evidence is the hash discharge.

Revision 7 answers red-team round 6 (`rt/f1-stack` 881c9ee, `RedTeam6.lean`): RT6-1 (S3, a
length anchor satisfies `AnchorDetects` but a same-length rewrite of the journal, an alarm turned
into an audit entry nobody wrote, verifies). The hypothesis of the top theorem is now
`TamperDetects I.jAnchor I.jVerify` (every journal different from the anchored one fails
verification); the adversary gains `Reach.rewrite` (same-length edits); the model discharge is a
hash chain with interior verification (`StackDischarge.hash_tamper_detects`, from
`Audit.fork_free`, i.e. the entry hash's collision resistance), not a length anchor. RT6-1 is
refuted (`rt6_1_length_anchor_misses_rewrite_refuted`, `log_written`) and `without_tamper_detects`
shows the strengthening is necessary. `Regressions.reg_rt5_1_*` now restates RedTeam5's exact
trace. A-VOLATILE is confirmed as Rust behaviour; code fix pending (fix/pep-clock-floor).

Revision 6 answers red-team round 5 (`rt/f1-stack` 27da88b, `RedTeam5.lean`). RT5-1 (S2,
`mark_raise` covered grants only, so a call refused by a fault left no mark) is refuted by the
in-memory mark `Impl.pVol` and three new `PepOblig` fields: `mark_store` (every fault-free call
that passed the pre-store checks `PreOk` raises the DURABLE mark to its clock, granted or refused,
as `try_spend_at` does also for `AlreadySpent`), `vol_raise` (every call without a storage fault
raises the IN-MEMORY mark, as `clock()` does) and `vol_spend`/`vol_tick` (monotone until a
crash); `clock` also bounds `pVol`. `NoUnauthorizedEffect` gains two no-rollback conjuncts (via
`clock_bound`); `clock_mono` gives the per-call form; `without_refused_mark_raise` shows the
clause is necessary. What is ASSUMED instead (ledger A-VOLATILE): across a crash, a call refused
BEFORE the store leaves no mark. A-ANCHOR (S3) is now a hypothesis of the top theorem: the
adversary step `Reach.truncate` rolls the journal (alarms, which Rust derives from the log, plus
audit entries) back to any strictly shorter journal that verifies against its anchor; the
hypothesis `AnchorDetects I.jAnchor I.jVerify` rules it out (`without_anchor_detects`: necessary).
`NoLateRemote` is described as what it is (a declared bit, A-TIMEOUT). Every earlier red-team
attack is ported to the current model and refuted in `formal/stack/Regressions.lean`.

Revision 4 answers red-team round 3 (`rt/f1-stack` 4dd8a69, `RedTeam3.lean`): RT3-1 (`te`
below the store's mark) is refuted by restoring `te = pNow pep t` with the obligation
`PepOblig.clock` (`t ≤ te ∧ mark ≤ te`), discharged by `StackDischarge.rust_clock_admissible`.
Scope, log shape and alarm durability are stated in the ledger (A-SYNC, A-TIMEOUT, A-LOGSHAPE,
A-ANCHOR). The cross-process race G-CHAIN-RACE is now outside the model (S3 gap).

## What is proved

Target (ROADMAP-2): `∀ e, Executed(e) ⇒ Legitimate(e) ∧ Authorized(e) ∧ SpentOnce(e) ∧ Audited(e)`.
Revision 3 proves the weaker, honest Audited: `Audited(e) ∨ AlarmRaised(e)` (E-F1-1 revised).

`Stack.no_unauthorized_effect`: for every implementation `I` meeting the thirteen hypotheses
(table below), every reachable configuration `c` whose trace has no fingerprint collision
satisfies `NoUnauthorizedEffect I c`. For every effect `a` in the trace there is a signed
decision `d` earlier in the trace such that:

| Conjunct | Exact content |
|---|---|
| bound | the effect carries `d.tok`; `d.fp = fp a`; `sign d` precedes the effect |
| Legitimate | `d.legit` permits (not DENY), and `Legit S a` (owner is the principal or consented) |
| Authorized | the grant of `d` to a call at caller time `t` immediately follows, in the same call, an authority check of `a` at the call's PEP clock `te` (`t ≤ te`) that accepted fault-free, under the revocation list of the trace before the grant; and `AuthValid`: the chain grants `a`, is within an anchored root, `te < chain expiry`, no link revoked. A fact AT THE GRANT INSTANT (A-SYNC) |
| SpentOnce | that grant precedes the effect; `t ≤ te < d.exp` (unexpired at the caller's time and the PEP clock; the store also refused unless its own durable mark was `< d.exp`); `GrantedOnce` (no other grant of `d.tok` anywhere); no earlier effect carries `d.tok` |
| permit lifetime | no `crash` between the grant and the effect (the permit is volatile, single-use, and dies with its process) |
| Audited ∨ Alarm | exactly one matching audit entry `(tok, fp a)` in the log, OR the alarm `(tok, fp a)` is open: a pending record in the durable reconciliation store |

Also: no effect carries the token of a signed decision that does not permit. No clock rollback:
every grant's token is unexpired at the caller time of every earlier grant (RT4-1), of every
earlier call that reached the store, granted or refused (RT5-1, durable mark), and of every
earlier call without a storage fault since the last crash (RT5-1, in-memory mark).

The alarm reading (E-F1-1, revised in revision 3): `audited_or_alarm` states the disjunction
on its own; `alarm_survives_crash` (the alarm is durable); `pending_until_audited` (an alarm
closes only by becoming exactly its audit entry); the alarm list is the store itself, the model of
the intents without an outcome that `dos_pep::unknown_outcomes` lists (visible);
`auditFail_needs_fault` (a write is reported failed only under a fault). NO liveness is claimed:
no Rust code resolves pending records today. `recon_resolves` / `resolution_possible` show only
that resolution is always possible (fault-free reconcile steps close every alarm). The liveness
version returns after task T-RECON (a Rust reconciler that re-writes outcomes for
`unknown_outcomes`, plus a fairness argument for it).

Necessity (section 12b of Stack.lean). Weakening a hypothesis to `True` and watching the proof
break (status file) shows only that the hypothesis is USED. Necessity is shown by
counterexamples: an instance that meets every other obligation (and `FpNoCollision`), violates
one, and reaches a configuration where `NoUnauthorizedEffect` is false:

| Theorem | Obligation dropped | What goes wrong |
|---|---|---|
| `without_pep_clock` | `PepOblig.grant`'s clock clause (RT2-1's stale store) | token with expiry 100 granted to a call at caller time 500, effect runs |
| `without_pep_record` | `PepOblig.refuse` (spent records ignored) | one token granted twice, two effects |
| `without_auth_oblig` | `AuthOblig` (check accepts what the chain does not grant) | effect whose chain scope is resource 9, action on resource 7 |
| `without_durable_mark` | `PersistOblig` (restart loses the mark; all of `PepOblig` holds) | grant, effect, GC, crash, second grant, second effect |
| `without_mediation` | `Mediation` | a permitted operation has a direct world effect |
| `without_failclosed` | `FailClosed` | a timed-out FDK answers ALLOW, illegitimate effect |
| `without_mark_raise` | `PepOblig.mark_raise` (store never raises its mark, RT4-1) | grant at caller time 2000, then expiry-100 token granted at caller time 0, effect runs |
| `without_no_late_remote` | `NoLateRemote` | an effect runs after the crash of the process that held its permit |
| `without_refused_mark_raise` | `PepOblig.vol_raise` (mark raised on grants only, RT5-1; every other `PepOblig` field and `mark_raise` hold) | call at 2000 refused by a timeout, then expiry-100 token granted at caller time 0, effect runs |
| `without_anchor_detects` | `TamperDetects` (verifier accepts any journal, h04) | effect pending audit; the adversary truncates the journal: neither audited nor alarmed |
| `without_anchor_insert` | `TamperDetectsUpTo`, hence `ChainAnchor` (`forgeI`, `forge_not_chain`), with the `insert` step | the adversary duplicates an audit entry: two entries, no alarm |
| `without_tamper_detects` | `TamperDetects`, hence `ChainAnchor` (`len_not_chain`), with `AnchorDetects`, `JNoCollision` (injective demo hash) and every other obligation holding (length anchor, RT6-1) | a same-length rewrite replaces the alarm of a pending effect by a bogus one (property false), or forges an audit entry nobody wrote |

The other hypotheses (`FdkOblig`, `KernelOblig`, `ExecOblig`, `CanonOblig`, `AuditOblig`,
`EufCma`, `FpNoCollision`) are shown USED only; no necessity counterexample is claimed for them.

## Files

| File | What | Checked with |
|---|---|---|
| `formal/stack/Stack.lean` | machine, obligations, `no_unauthorized_effect`, Audited theorems, demo instance, necessity counterexamples, RT-1..3 refuted | Lean 4.37.0 and 4.36.0, plain `lean`, standalone (CI `formal.yml`) |
| `formal/pep/PepDurable.lean` | NEW: the durable-clock PEP of fix/pep-durable-clock; RT-4 refuted; necessity of the durable mark | same, standalone (CI) |
| `formal/stack/Discharge.lean.in` | discharge of FDK, authority (time + revocation), PEP (durable clock), persistence, fail-closed and audit by the DOS models; `StackDischarge.model_no_unauthorized_effect` | assembled, then Lean 4.37.0 / 4.36.0 |
| `formal/stack/Discharge.lean` | GENERATED: Stack.lean + CoreV2.lean + Authority.lean + Pep.lean + PepDurable.lean + Audit.lean + Discharge.lean.in, byte for byte | standalone (CI) |
| `formal/stack/SgBridge.lean.in` | discharge of `AuthOblig` by the Sluicegate chain model | assembled with FreedomKernel at sluicegate 87b219a, Lean 4.14.0 (local only) |
| `formal/stack/Regressions.lean.in` | every earlier red-team attack (RedTeam1-5) restated against the current model and refuted (`Regressions.reg_*`) | assembled |
| `formal/stack/Regressions.lean` | GENERATED: Stack.lean + PepDurable.lean + Regressions.lean.in | standalone (CI), Lean 4.37.0 / 4.36.0 |
| `formal/stack/assemble.py` | the assembler; `--check` fails if Discharge.lean or Regressions.lean is stale | python |

No lake build step is needed: every file is standalone. The red-team's `RedTeam.lean` imports
compiled modules, so it is not added to `formal/` (CI's loop would fail on it); its theorems are
re-proved in Stack.lean (RT-1..3) and PepDurable.lean (RT-4), and every attack of rounds 1-5 is
restated and refuted in one file, `Regressions.lean`, which CI checks.

## The model (revision 2)

Configuration `Cfg`: the trace; the PEP store `pep` (durable); the audit log `log` (durable); the
reconciliation store `recon` (durable); `ready`, the permits the PEP handed to the executor
(volatile); and `staged`, the prepared actions whose effect has not run (volatile).

Transitions: `request`, `legit`, `revoke` (any capability, any time), `auth` (decision-time
check, adversary-chosen time), `sign`, `spend`, `tick` (any other store op: purge, clock, store
down), `crash` (at any time: loses `ready` and `staged`; the store recovers by `pRecover`),
`prepare`, `effect`, `auditOk`, `auditFail`, `agent`.

- `spend`: any PEP process presents any decision whose signature the adversary knows, for any
  action and credential, at any caller time `t`, under any fault, in ONE atomic step. The call's
  PEP clock is `te = pNow pep t`; `PepOblig.clock` requires `t ≤ te` and `pMark ≤ te` (RT2-1,
  RT3-1), which Rust's `Pep::clock` = `max(now, in-memory mark, durable mark)` meets
  (`StackDischarge.rust_clock_admissible`, used as `pep_oblig`'s `clock` field). The store must
  also refuse on its own mark (`PepOblig.grant` gives `pMark st < exp`). The cross-process race
  in which another process's purge raises the mark between Rust's clock read and
  `try_spend_at` is not modelled (G-CHAIN-RACE). The authority layer is
  consulted AT `te` under the current revocation list: `av = authEval (revs tr) cr te a f`.
  The event pair `auth a cr te f av`, `spend pid d t f g` is recorded (`t` = caller time). A
  grant hands one permit `d` to the executor.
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
| `PepOblig` | PEP spend | fault-free grant at PEP clock `te` ⇒ kernel signature, every verdict permits, grant-time authority verdict true, action fp = decision fp, `te < exp` AND durable mark `< exp`; `clock`: `t ≤ pNow st t ∧ pMark st ≤ pNow st t`; `mark_raise`: a grant raises the mark to `te`; `mark_store`: every fault-free call that passed the pre-store checks raises the durable mark to `te`, granted or refused (RT5-1); `vol_raise`: every call without a storage fault raises the in-memory mark `pVol` to `te` (`clock()`); `clock` also bounds `pVol`; `mark_spend`/`mark_tick`/`vol_spend`/`vol_tick`: the marks never decrease; a grant creates the record; `Held` (record OR `exp ≤ durable mark`) survives every op; held ⇒ refused | `StackDischarge.pep_oblig` from `Pep.final_permitting`, `PepDurable.grant_unexpired`, `rust_clock_admissible` (clock), `grant_held`, `step_held`, `held_refuses` | refine/pep: `PepTable.table_grant_unexpired`, `table_expired_refused`, `table_grant_permitting`, `table_held_refuses`, `table_keeps_held`, `Refinement.admit_grant_iff`, `admit_grant_unexpired`, `admit_keeps_held` (CI). It must be rebased on fix/pep-durable-clock, so that the clock it refines is `max(now, high_water, durable mark)` (today `clock_max_eq` covers only the in-memory mark) and the store operation is `try_spend_at` |
| `PersistOblig` | persistence | `Held` survives restart (records AND durable mark); the mark does not decrease across a restart | `StackDischarge.persist_model` = `PepDurable.restart_held` | fix/pep-durable-clock store tests (`dos-store/tests/clock.rs`, `dos-pep/tests/durable_clock.rs`, `rt4_restart_replay.rs`); a proof that the file/sqlite mark write is durable and in one transaction with the records (TLA+/Loom, open) |
| `FailClosed` | failure semantics | any fault ⇒ FDK DENY, authority false, no grant | `StackDischarge.failclosed_model` | refine/pep store-down/unavailable rows (`table_store_down`); the FDK and chain fault paths (open) |
| `ExecOblig` | executor | local check: `fpExec a = d.fp` | none (OPEN) | `dos-exec/src/proxy.rs`, `dos-pep/src/lib.rs::execute` (fingerprint compare; the effect closure runs once per `Permit`) |
| `NoLateRemote` | executor timeouts (A-TIMEOUT) | `lateRemote = false`: a DECLARED BIT of the implementation, not a model of executor behaviour; with `true` a crash keeps the staged actions | none (OPEN) | `dos_pep::execute`: the effect closure completes (or is cancelled) before `execute` returns; a remote operation must not outlive the call |
| `Mediation` | OS boundary | a permitted operation has no direct world effect | NONE: an explicit ASSUMPTION (A-MED). It restates PR #37's claim; nothing here proves it | PR #37 (task/os-boundary f492d29): `Boundary.confined_permitted_not_world`, main result `confined_external_effects_via_pep` / `confined_external_effects_via_pep_r3` under `Enforces` / `EnforcesR3` (kernel enforcement is ledger A-OS) |
| `CanonOblig` | canonicalization | `fpExec = S.fp` | none (OPEN) | `dos-core/src/canon.rs`, `fingerprint.rs` against the oracle |
| `AuditOblig` | audit sink | the log starts empty; a successful write appends exactly the entry; a fault-free write succeeds; a FAILED write leaves the entries unchanged (RT4-2; Rust: A-ROLLBACK finding) | `StackDischarge.audit_oblig` (hash chain valid by `Audit.append_valid`) | `dos-audit/src/sink.rs::FileSink::append` refined to `Audit.mk` (open); `dos-pep/src/audit.rs::intent` is the durable pending record written before the effect, and `unknown_outcomes` is the reconciler (open) |
| `ChainAnchor` (+ per-run `JNoCollision`) | audit anchor (A-ANCHOR) | `ChainAnchor I`: a journal verifies against the anchor of `l` only if its chain digest (length, head hash) under the implementation's hash model `I.jH` equals that of `l` (revision 9, RT8-1). `chain_upto` derives `TamperDetectsUpTo I.jAnchor I.jVerify I.jColl` with `I.jColl := I.jH.Coll` DEFINED (equal hash output, different inputs), not chosen; with the per-run collision-game assumption `JNoCollision` this disables `Reach.truncate`, `Reach.rewrite` and `Reach.insert` | `StackDischarge.journal_chain_anchor` (anchor = chain digest of `journalJH M`, the audit entry hash over the encoded record; holds for every hash model, instantiated at `Fin (2^256)`); `journal_tamper_detects` via `chain_upto`; `journalJH_coll_is_audit_coll` (a journal collision is a collision of `M.h`); Audit-vocabulary cross-check `hash_tamper_detects` (interior verification `Audit.Valid`, `Audit.fork_free` under the per-log `NoCollision`). The demo's `demo_anchor` is a PERFECT-ORACLE anchor (the journal itself), not evidence | `dos-audit` anchor verification (`tail_truncation_needs_anchor`); the anchor kept out of band (h04) |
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
| A-CR | collision resistance of JCS + SHA-256, as the per-run outcome "no collision among the actions of this trace", and of the audit entry hash, as "no journal the adversary presented in this run yields a collision of the implementation's hash model `jH` with the anchored one" (RT7-1; `Audit.Model` no longer has a total-injectivity field; RT8-1: the collision predicate is `jH.Coll`, defined from the hash model, not a free label) | `FpNoCollision`, `JNoCollision`, `Audit.NoCollision` | IRREDUCIBLE: these are COLLISION-GAME assumptions, one per hash, both of the same shape (the run contains no collision). The theorem says nothing about an adversary that finds a hash collision (a run with a collision is outside its hypotheses); that case is reduced to the collision resistance of the hash, the probability that a bounded adversary wins the collision game. A degenerate hash loses the game outright: `Stack.length_chain_broken` (the length anchor read as a chain digest forces an explicit collision) |
| A-OS | the OS kernel enforces the confinement primitives (Landlock ABI 3, seccomp, uids) | discharge of `Mediation` by PR #37 | IRREDUCIBLE |
| A-ATOM | the spent store's `try_spend_at` (records + durable mark) is one linearizable transaction, also across processes that share the store | semantics of the `spend` step | LIMITING: open (TLA+/Loom, F3-persistence) |
| A-DUR | the durable mark and the records survive a crash (fsync/rename for the file store, `synchronous=FULL` for sqlite) | `PersistOblig` in Rust | LIMITING: the model proves the rule; the Rust needs a durability proof or fault-injection evidence |
| A-MED | complete mediation: an operation the OS boundary permits has no direct world effect | `Mediation`, hypothesis of the top theorem | LIMITING: an explicit assumption until PR #37 (`confined_external_effects_via_pep`) merges and a bridge proves `Mediation` for the boundary model; `without_mediation` shows it is necessary |
| A-SYNC | SCOPE: the theorem covers the `dos_pep::execute` path only. The shipped `dos-exec` proxy `release()` does not call dos-pep at all (the mediation gap), so the theorem applies to the shipped gateway only after #17 lands AND the E33 trusted-default flip (owner decided YES). On that path the effect runs synchronously with its grant (the effect closure runs inside the `execute` call that spent the token) | RT2-2: Authorized/SpentOnce are stated at the grant instant | DECIDED: the model proves the permit cannot cross a crash (`Ev.crash ∉ s`) and is used once. Expiry or revocation AFTER the grant instant does not retract a running call, in the model and in Rust. A re-check at the effect was not chosen: Rust does not do it, and it would only shrink the window (the effect itself takes time) |
| G-CHAIN-RACE | S3 GAP: the chain's expiry and revocation are evaluated at the clock read `te`, before `try_spend_at` raises the mark. #42's verifier: `clock()` clamps `now` up to the durable mark before `check::run`, so the gap is only a cross-process race (another process's purge raises the mark between the read and the spend) | NOT MODELLED: `Reach.spend` is atomic, `te = pNow pep t ≥ pMark pep` at the spend (revision 3 tried a free `te`; RT3-1 showed it admits `te` below the mark of the same store) | OPEN, S3: in Rust, Authorized holds at `te`, which may lie below the mark at the spend when another process purges in between; the token itself is still refused on the raised mark. Closing it needs a re-check of the chain at the spend's mark inside the store transaction, or a two-step model (clock read, then spend) |
| A-TIMEOUT | NAMED HYPOTHESIS `NoLateRemote I` (`I.lateRemote = false`): no effect takes place after the executing process crashed, i.e. no remote side keeps running past its call. HONEST READING: `lateRemote` is a constant Bool field of the implementation, i.e. a DECLARED capability, not a behavioural model of executors, timeouts or remote calls; the hypothesis only says "the implementation declares it has none", and nothing in the model checks that declaration against executor code. With `lateRemote = true` a crash keeps the staged actions | hypothesis `hT` of `no_unauthorized_effect` | LIMITING: open for Rust (`dos_pep::execute` runs the closure under `catch_unwind`; a closure that starts a remote operation and returns on timeout violates it). Necessary: `without_no_late_remote` (effect after the crash of the permit's process) |
| A-LOGSHAPE | the abstraction `lEntries` maps the Rust audit log to its OUTCOME entries with `ran = true`, one (token, fp) each; intent entries (written for every attempt, refused replays included) and `ran = false` outcomes are filtered out. "Exactly one audit entry" means exactly one ran-outcome per (token, fp) | `AuditOblig`, `Audited ∨ Alarm` | LIMITING: the abstraction is part of the audit refinement (open). Intents are not modelled explicitly |
| A-ANCHOR | NAMED PREDICATE `AnchorDetects anchorOf verify`: against the anchor of a log, every strictly shorter log fails verification | the alarm: in Rust it is DERIVED from the log (intents with no outcome), modelled as the separate durable store `recon` | Model: DISCHARGED for the hash chain by `StackDischarge.anchor_detects_model` (`Audit.truncation_visible`, anchor = (length, head hash)); non-vacuity `Stack.length_anchor_detects`. Rust evidence: `dos-audit/tests/audit.rs::tail_truncation_needs_anchor` (truncated log verifies without the anchor, fails `Truncated` with it). LIMIT: `tests/redteam2.rs::h04_anchor_rollback_with_matching_truncation_verifies`: an attacker who rolls the anchor back together with the log is not detected, so the anchor must live out of band. Revision 7: the hypothesis is `TamperDetects` (any different journal fails), with an adversary `Reach.rewrite` step for same-length edits (RT6-1); discharged by the hash chain with interior verification `StackDischarge.hash_tamper_detects`; `without_tamper_detects` shows a length anchor (which meets `AnchorDetects`) is not enough. Revision 6: a HYPOTHESIS of the top theorem (`hD`), used: the adversary step `Reach.truncate` replaces the journal (`journal`: alarms, then audit entries; truncating the log drops the alarms derived from it) by any strictly shorter journal that verifies against the anchor, and `hD` rules it out; necessary by `without_anchor_detects`. Model discharge `StackDischarge.journal_anchor_detects`. LIMITS: the alarm/log link is this abstraction, not a refinement of the Rust log; a same-length rewrite is not a `truncate` step (content integrity is the hash chain, `Audit.anchor_binds`) |
| A-VOLATILE | RT5-1 residue: the in-memory mark is volatile. Across a crash, a call refused BEFORE the store (fault after `clock()`, failed checks) leaves no mark; a call with a storage fault at the clock's durable read raises no mark at all. A later call with an earlier caller time can then be granted a token that expired before the refused call's time | `vol_raise` (no crash, `f ≠ storage`), `mark_store` (reached the store) | ASSUMED, as Rust behaves (confirmed real Rust behaviour): `high_water` is in memory, and only `try_spend_at` writes the durable mark. CODE FIX PENDING (fix/pep-clock-floor: a PEP wall-clock floor); once it lands the model drops A-VOLATILE |
| A-ROLLBACK | RUST FINDING (RT4-2): `dos-audit/src/sink.rs::FileSink::append_locked` rolls a failed append back with `let _ = f.set_len(len)`, ignoring the error. If `set_len` (or the following `sync_all`) fails, `append` returns `Err` while the line stays in the log: exactly the hidden duplicate ran-outcome entry RT4-2 describes. `AuditOblig`'s fourth clause (failed write ⇒ entries unchanged) is therefore NOT met by the Rust in that path | `AuditOblig` | OPEN: no dos-audit test covers a failing rollback (MISSING test). Fix options: return a distinct "poisoned" error and refuse further appends until verification, or make the entry visible to `unknown_outcomes` as a duplicate |
| A-FAIR | (retired from the theorem) weak fairness of a reconciler, and a sink that is eventually up | would give liveness of Audited | NOT USED: E-F1-1 now uses the alarm reading. Returns with task T-RECON (a Rust reconciler for `unknown_outcomes`) |
| A-REVFRESH | the revocation set the authority check reads is the current revocation state at the call (no propagation delay) | `spend` passes `revs tr` | LIMITING: open. With a delayed revocation list, the theorem's "unrevoked at te" is relative to the delayed list |
| A-1EXP | one expiry per token id (Pep.lean's assumption) | discharged at stack level by `KernelOblig` (fresh tokens) and `EufCma` | not an assumption of the stack theorem |
| OUT-KEY | key rotation and key compromise | not modelled | OUT OF SCOPE: one kernel key `kSign` for the whole run. A compromised kernel key means `aSign = kSign`, which `EufCma` excludes |
| OUT-MULTI | multi-effect actions | one token authorizes at most one effect (`prepare` consumes the single permit) | LIMIT: an action with several effects needs one decision per effect, or a model of effect groups |
| OUT-NODE | several PEP instances with separate stores (multi-node, E2E-77) | not modelled | OUT OF SCOPE |
| OUT-FACTS | ownership and consent changing during a trace | `Spec.owner` and `Consents` are fixed per trace | LIMIT: legitimacy is checked at decision time; consent withdrawal after signing is not stated at stack level |

## Red-team findings and arguments: what changed

| Item | Change | Lean |
|---|---|---|
| RT-1: expiry not in the claim | the conclusion has `te < d.exp`; `PepOblig.grant` requires `te < exp` at the PEP clock (revision 2: `pNow`; revision 3: any `te ≥ t`) | `rt1_expired_token_effect_refuted`, `rt1_expired_spend_refused` |
| RT-2: stale authority | authority is consulted at grant time `te` under `revs tr`; `AuthOblig` yields `te < exp` and no revoked link | `rt2_stale_authority_effect_refuted`, `rt2_every_grant_within_chain_validity`, `StackDischarge.auth_revoked_refuses` |
| RT-3: recon forever | durable store `recon`, resolving step `auditOk`, `auditFail` only on a failing write | `rt3_recon_only_refuted`, `pending_until_audited`, `recon_resolves`, `resolution_possible` (was `eventually_audited`), `auditFail_needs_fault` |
| RT-4: clock not durable | `Held` = record OR `exp ≤ durable mark`; a durable PEP model; restart keeps the mark | `PepDurable.rt4_restart_double_grant_refused`, `rt4_purge_crash_window_refused`, `rt4_persist_holds`, `rt4_without_durable_mark` |
| CrashModel deletes a transition | executor split into prepare / auditOk / effect; a crash at any point | `inv_reach` (cases `crash`, `prepare`, `effect`) |
| ExecOblig assumes global atomicity | weakened to the local fingerprint check; once per token comes from the single permit | `ExecOblig`, `Inv.ready`, `Inv.staged` |
| Mediation = the conclusion | a boundary property, `permits op → world op = none` | `Mediation`, `without_mediation` |
| FpCR is total injectivity | the trace assumption `FpNoCollision` | hypothesis of `no_unauthorized_effect` |
| held_tick "never forget" | `keep_tick` on `Held`; GC drops what is below the durable mark | `PepOblig.keep_tick`, `PepDurable.step_held` (`purge`, `dropBelow`) |
| Spec.kind unused | removed, together with the "all effect kinds" claim | |
| Key rotation/compromise | ledger OUT-KEY | |
| Multi-effect actions | ledger OUT-MULTI | |
| RT2-1: stale PEP clock | the PEP clock `te ≥ t` (caller time) is a precondition of `spend`; `PepOblig.grant` needs `te < exp` and mark `< exp`; the spend event records `t` | `rt2_1_stale_clock_refuted`, `rt2_1_grant_before_expiry_at_caller_time`, `without_pep_clock` (stale store fails `PepOblig`) |
| RT2-2: permit has no lifetime | A-SYNC: synchronous effect, `Ev.crash ∉ s` in the conclusion; the red-team's trace is within the stated semantics | `rt2_2_effect_after_mark_raise_in_semantics`, `rt2_2_crash_kills_permit`, `Live` |
| A-FAIR not formalized | alarm reading, liveness claim dropped, task T-RECON | `audited_or_alarm`, `alarm_survives_crash`, `resolution_possible` |
| chain at grant time | ledger G-CHAIN-RACE (S3); revision 3's free `te` was withdrawn in revision 4 | `Reach.spend`, `PepOblig.grant` |
| Mediation a restatement | ledger A-MED | `Mediation` docstring |
| RT3-1: `te` below the store's mark | `te = pNow pep t`, `PepOblig.clock`, discharged by `rust_clock_admissible` | `rt3_1_te_below_mark_refuted`, `rt3_1_clock_above_mark` |
| A-SYNC scope (shipped proxy bypasses dos-pep) | ledger A-SYNC scope; A-TIMEOUT | |
| audit count vs intents per attempt | ledger A-LOGSHAPE (outcome entries) | `lEntries` docstring |
| alarm derived from a truncatable log | ledger A-ANCHOR | `Alarm` docstring |
| RT4-1: clock rollback (`noMarkI`) | `PepOblig.mark_raise`, `mark_spend`, `mark_tick`, `PersistOblig` mark part; third conjunct of `NoUnauthorizedEffect` | `rt4_1_clock_rollback_refuted`, `rt4_1_no_rollback`, `mark_bound`, `without_mark_raise`, `StackDischarge.spend_mark` |
| RT4-2: failed write appends (`lossyI`) | `AuditOblig` fourth clause; `auditFail` keeps the returned log; Rust finding A-ROLLBACK | `rt4_2_failed_write_duplicates_refuted` |
| A-ANCHOR prose | named predicate `AnchorDetects`, model discharge, Rust test named | `anchor_detects_model`, `length_anchor_detects` |
| A-TIMEOUT prose | named hypothesis `NoLateRemote` | `without_no_late_remote` |
| RT5-1: mark raised on grants only (`refMarkI`) | `Impl.pVol`, `PreOk`, `PepOblig.mark_store`, `vol_raise`, `vol_spend`, `vol_tick`; `clock` bounds `pVol`; fourth and fifth conjuncts of `NoUnauthorizedEffect`; `StackDischarge.volRaise` (refused calls raise `vol`) | `rt5_1_refused_call_ignored_refuted`, `rt5_1_store_refusal_refuted`, `rt5_1_no_refused_rollback`, `clock_bound`, `clock_mono`, `without_refused_mark_raise`, `Regressions.reg_rt5_1_refused_call_ignored` |
| A-ANCHOR outside the theorem, no truncation step | `Reach.truncate`, `journal`, `Impl.jAnchor`/`jVerify`, hypothesis `hD` | `truncate_blocked`, `without_anchor_detects`, `StackDischarge.journal_anchor_detects` |
| `NoLateRemote` is a constant bit | ledger A-TIMEOUT states it as a declared capability | |
| RT6-1: length anchor passes a same-length rewrite | `TamperDetects` replaces `AnchorDetects` as `hD`; `Reach.rewrite`; hash-chain discharge with interior verification | `rt6_1_length_anchor_misses_rewrite_refuted`, `rewrite_blocked`, `log_written`, `without_tamper_detects`, `StackDischarge.hash_tamper_detects`, `Regressions.reg_rt6_1_*` |
| `reg_rt5_1` weaker than the original trace | restated on RedTeam5's exact trace (`rt5Trace`), shown reachable on `refMarkI`; the crash variant is A-VOLATILE | `Regressions.reg_rt5_1_refused_call_ignored` |
| RT7-1: `Audit.Model.inj` unsatisfiable at a finite hash | field removed; per-log `Audit.NoCollision`; hypothesis `TamperDetectsUpTo`; per-run `JNoCollision`; `Ev.tamper`; `Reach.insert` | `Audit.model_exists_sha256`, `StackDischarge.rt7_1_refuted`, `model_no_unauthorized_effect_sha256`, `hash_tamper_detects`, `no_tamper_event`, `without_anchor_insert`, `Regressions.reg_rt7_1_*` |
| RT8-1: `jColl` a free field, so `TamperDetectsUpTo` held for the length anchor by definition (`lenT`) | field removed; `Impl.Hash`, `Impl.jH : JHash`; `Impl.jColl := jH.Coll` defined; hypothesis `hD : ChainAnchor I`; `chain_upto`, `JHash.coll_of_digest`; Discharge `journalJH`, `journal_chain_anchor` | `rt8_1_refuted`, `length_chain_coll`, `length_chain_broken`, `length_not_chain`, `lenC_chain`, `Regressions.reg_rt8_1_tamper_hypothesis_is_a_label` |
| RedTeam1-4 stopped building | every attack restated and refuted in `Regressions.lean`, checked by CI and `assemble.py --check` | `Regressions.reg_*` |
| "weakening breaks the proof" overclaimed | necessity counterexamples; the claim is softened for the rest | section 12b |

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
- Times are integers. The conclusion uses the caller's time `t` and the PEP clock `te ≥ t` of the
  granting call.
- The decision-time `auth` step keeps an adversary-chosen time; the theorem does not rely on it.
- `FpNoCollision` quantifies over the actions that appear in the trace's legitimacy checks,
  authority checks and effects.
