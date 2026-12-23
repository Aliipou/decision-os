/-
F1 / F2 (revision 2, after the red-team of rt/f1-stack b1ed8a5): one stack-wide specification of
"No Unauthorized Effect" for Decision OS + Sluicegate, its decomposition into per-layer
obligations, and the composition proof. Core Lean only (no Mathlib), no unfinished proofs, no
declared axioms. Checked with plain `lean formal/stack/Stack.lean`.

Principle: a proof is valid only for the exact implementation and assumptions it covers. This
file proves: IF every layer meets its obligation (stated below as a hypothesis) AND no
fingerprint collision occurs in the trace THEN every reachable trace of the stack has no
unauthorized effect. Nothing here is a proof about Rust code. The obligation table and the
assumption ledger are in design/f1-stack.md and status/f1-stack.md.

Target (ROADMAP-2): for every effect e, Executed(e) => Legitimate(e) ∧ Authorized(e) ∧
SpentOnce(e) ∧ (Audited(e) ∨ AlarmRaised(e)). In `NoUnauthorizedEffect` (section 7):
 * Legitimate: the signed decision binds the effect's fingerprint, its legitimacy verdict
   permits, and ownership + consent hold for the action (`Legit`).
 * Authorized: at the PEP clock `te` of the granting call (at or above the caller's time `t`),
   under the revocation state at the grant, the authority check of the effect's action
   accepted, and its chain is valid, non-amplifying, unexpired at `te` and unrevoked
   (`AuthValid`). This is a fact AT THE GRANT INSTANT (RT2-2, ledger A-SYNC): the effect runs
   in the same call (no crash between grant and effect, proved), but steps of other processes
   may interleave, and the chain is not re-checked at the effect (nor in Rust).
 * SpentOnce: the token was granted once, before the effect, with `t ≤ te < exp` (RT-1,
   RT2-1); no other grant of the token exists, and no earlier effect carries it.
 * Audited, ALARM reading (E-F1-1 revised): exactly one matching audit entry, OR an alarm: a
   pending record in the DURABLE reconciliation store, which survives crashes and leaves the
   store only by becoming that audit entry. No liveness is claimed (no Rust reconciler exists;
   task T-RECON); `resolution_possible` shows only that resolving is always possible.

Revision 3 (red-team round 2, rt/f1-stack 3bf213c):
 * RT2-1: a grant needs `te < exp` and the store's own durable mark `< exp`. The spend event
   records the caller's `t`. (Revision 3 let `te` be any value `≥ t`; red-team round 3, RT3-1,
   showed that this lets `te` lie below the store's mark; revision 4 below.)
 * RT2-2: synchronous effect (see Authorized); `Live`, `Ev.crash ∉ s`.
 * Necessity (section 12b): `without_pep_clock`, `without_pep_record`, `without_auth_oblig`,
   `without_durable_mark`: each instance meets every other obligation, violates one, and
   reaches an unauthorized effect.
 * Mediation remains an explicit ASSUMPTION of the top theorem, tied to PR #37's
   `confined_external_effects_via_pep` until #37 merges.

Revision 5 (red-team round 4, rt/f1-stack 5f2c913):
 * RT4-1: `PepOblig.mark_raise` (a grant raises the durable mark to its clock, as Rust's
   `try_spend_at` does in one transaction) and mark monotonicity (`mark_spend`, `mark_tick`,
   `PersistOblig`); `mark_bound`; the third conjunct of `NoUnauthorizedEffect` (no clock
   rollback); `rt4_1_*`, `without_mark_raise`.
 * RT4-2: `AuditOblig`'s fourth clause, a failed write leaves the entries unchanged; `auditFail`
   keeps the returned log (Rust finding A-ROLLBACK in the ledger).
 * A-ANCHOR: the named predicate `AnchorDetects` (model discharge in Discharge.lean).
 * A-TIMEOUT: the named hypothesis `NoLateRemote` (`Impl.lateRemote`); `without_no_late_remote`.

Revision 4 (red-team round 3, rt/f1-stack 4dd8a69):
 * RT3-1: the PEP clock is `te = pNow pep t` again, with the obligation `PepOblig.clock`:
   `t ≤ pNow st t ∧ pMark st ≤ pNow st t`, discharged for the Rust clock by
   `StackDischarge.rust_clock_admissible` (the `clock` field of `pep_oblig`). `rt3_1_*`.
 * The spend step is atomic: the cross-process race between Rust's clock read and
   `try_spend_at` is NOT modelled (ledger S3 gap G-CHAIN-RACE).
 * Scope (ledger A-SYNC): the theorem covers the `dos_pep::execute` path only; the effect step
   is atomic (an effect closure that times out while the remote side keeps running is ledger
   A-TIMEOUT).
 * Log shape (ledger A-LOGSHAPE): `lEntries` abstracts the Rust log to its OUTCOME entries with
   `ran = true`, one per (token, fingerprint); intents (one per attempt, refused ones included)
   and not-run outcomes are filtered out by the abstraction. The alarm store `recon` abstracts
   the intents with no outcome, so it is only as durable as the log (ledger A-ANCHOR).

Changes against revision 1, each closing a red-team finding or argument:
 * RT-1: `PepOblig.grant` requires the token unexpired at the call's PEP clock.
 * RT-2: `Reach.spend` runs the authority check at the PEP's time `te` under the revocation
   state of the trace (`revs`, events `revoke`); `AuthOblig` yields expiry and revocation.
 * RT-3: reconciliation is a durable store `Cfg.recon` (the alarm list) with a step `auditOk`;
   `auditFail` is a separate step taken only when the sink's write returns false.
 * RT-4: `Held` is defined here as "record held OR expiry at or below the durable mark
   `pMark`"; GC may drop exactly what is below the mark; `PersistOblig` keeps the mark across
   a restart. The durable PEP model and the restart trace are in formal/pep/PepDurable.lean.
 * Crash windows are modelled, not deleted: the executor is three separate steps
   (`prepare` writes the durable pending record, `auditOk` the audit entry, `effect` the
   effect); a crash between any two is the `crash` step, which loses only volatile state
   (`ready`, `staged`). There is no `CrashModel` hypothesis any more.
 * `ExecOblig` is weakened to the executor's local check (fingerprint); at-most-once comes from
   the PEP grant handing ONE permit (`ready`), consumed by `prepare`, lost on crash.
 * Mediation is a property of the OS boundary (`permits`, `world`), of the shape of PR #37's
   `Boundary.confined_permitted_not_world` / `confined_external_effects_via_pep`. It is NOT
   discharged here: it restates the boundary claim and stays an assumption until #37 merges
   and a bridge proves it for the boundary model.
 * `FpCR` (total injectivity) is replaced by the trace assumption `FpNoCollision`.
 * `Spec.kind` and the "all effect kinds" claim are removed: effects are abstract actions.
-/

namespace Stack

/-! ## 1. Verdicts, faults -/

/-- The verdict lattice of `dos-core/src/verdict.rs` (restated; `Discharge.lean` proves it
    corresponds to `Pep.Verdict` of formal/pep/Pep.lean). -/
inductive Verdict
  | allow | limit | contain | defer | deny
  deriving DecidableEq, Repr

def permitting : Verdict → Bool
  | .allow => true
  | .limit => true
  | .contain => true
  | .defer => false
  | .deny => false

/-- What can go wrong inside a check. `none` is the fault-free case. -/
inductive Fault
  | none | timeout | storage | cryptoErr
  deriving DecidableEq, Repr

/-! ## 2. Principal, ownership, consent: the specification of legitimacy -/

structure Spec where
  Act : Type
  /-- canonical action fingerprint (spec: JCS + SHA-256 of the action) -/
  fp : Act → Nat
  principal : Act → Nat
  res : Act → Nat
  right : Act → Nat
  /-- ownership state: who owns a resource -/
  owner : Nat → Option Nat
  /-- consent state: person `p` has a valid consent for exactly this action -/
  Consents : Nat → Act → Prop

/-- Legitimate: the resource has an owner, and the owner is the principal or has consented. -/
def Legit (S : Spec) (a : S.Act) : Prop :=
  ∃ o, S.owner (S.res a) = some o ∧ (o = S.principal a ∨ S.Consents o a)

/-! ## 3. Authority: abstract view of a capability chain -/

structure GrantView where
  anchored : Bool
  rights : Nat → Prop
  scope : Nat → Prop
  /-- the chain is valid strictly before this time (the leaf's expiry; links are narrower) -/
  exp : Int
  /-- revocation ids of the chain's links -/
  ids : Nat → Prop

/-- The leaf grants the action and is no wider than an anchored (trusted) root. -/
def AuthGood (S : Spec) (leaf : GrantView) (a : S.Act) : Prop :=
  leaf.rights (S.right a) ∧ leaf.scope (S.res a) ∧
  ∃ root : GrantView, root.anchored = true ∧
    (∀ r, leaf.rights r → root.rights r) ∧ (∀ x, leaf.scope x → root.scope x)

/-- Valid AT time `t` under the revocation list `R`: good, unexpired, no link revoked. -/
def AuthValid (S : Spec) (leaf : GrantView) (a : S.Act) (t : Int) (R : List Nat) : Prop :=
  AuthGood S leaf a ∧ t < leaf.exp ∧ ∀ i, leaf.ids i → i ∉ R

/-! ## 4. Decisions, events, implementation interface -/

/-- What the kernel signs. `legit` is the FDK verdict, `authority` the chain verdict, `verdict`
    the kernel's overall verdict; `tok` and `exp` are the single-use token. -/
structure Body where
  fp : Nat
  legit : Verdict
  authority : Verdict
  verdict : Verdict
  tok : Nat
  exp : Int
  deriving DecidableEq

structure Decision (Sig : Type) where
  body : Body
  sig : Sig

theorem Decision.ext_of {Sig : Type} {d1 d2 : Decision Sig} (hb : d1.body = d2.body)
    (hs : d1.sig = d2.sig) : d1 = d2 := by
  cases d1; cases d2; cases hb; cases hs; rfl

/-- Trace events. A trace is a list, newest event first. -/
inductive Ev (Act Cred Sig : Type)
  | request (a : Act) (c : Cred)
  | legit (a : Act) (f : Fault) (v : Verdict)
  /-- authority state: capability id `i` is revoked from now on -/
  | revoke (i : Nat)
  | auth (a : Act) (c : Cred) (t : Int) (f : Fault) (ok : Bool)
  | sign (d : Decision Sig)
  /-- `t` is the CALLER's time of the call (`Request::now_unix_ms`); the PEP's clock for the
      call (`te`, the time of every check) is in the `auth` event emitted right before it -/
  | spend (pid : Nat) (d : Decision Sig) (t : Int) (f : Fault) (granted : Bool)
  | crash
  /-- the executor's durable pending record (reconciliation store) for token `tok` -/
  | prep (tok fp : Nat)
  | audit (tok fp : Nat)
  /-- an audit write that the sink reported failed, under fault `f` -/
  | auditFail (tok fp : Nat) (f : Fault)
  | effect (a : Act) (tok : Option Nat)

/-- The revocation list of a trace. -/
def revs {A C G : Type} : List (Ev A C G) → List Nat
  | [] => []
  | Ev.revoke i :: tr => i :: revs tr
  | _ :: tr => revs tr

/-- One implementation of every layer, plus the environment. Each obligation in section 6
    constrains some of these fields. -/
structure Impl (S : Spec) where
  /-- FDK legitimacy check -/
  fdk : S.Act → Fault → Verdict
  /-- authority: credentials (capability chains), the chain check under a revocation list at a
      time, the chain's view -/
  Cred : Type
  authEval : List Nat → Cred → Int → S.Act → Fault → Bool
  leaf : Cred → GrantView
  /-- signing: kernel key, and every key the adversary holds -/
  Sig : Type
  kSign : Body → Sig
  aSign : Body → Sig
  /-- the kernel's decision to sign a body, given the trace so far -/
  kernel : List (Ev S.Act Cred Sig) → Body → Prop
  /-- PEP + spent store (shared by all PEP processes) -/
  PSt : Type
  pInit : PSt
  /-- the spent store's DURABLE high-water mark -/
  pMark : PSt → Int
  /-- the PEP clock of a call at caller time `t` in store state `st`: the time every check of
      the call uses (Rust `Pep::clock` = max(now, in-memory mark, durable mark)) -/
  pNow : PSt → Int → Int
  /-- spend: state, the PEP clock `te` of the call (the time every check of the call uses),
      decision, the authority verdict at the call, the action's fingerprint as the PEP
      computes it, fault. (Rust `try_spend_at(token, expires_at, now)`.) -/
  pSpend : PSt → Int → Decision Sig → Bool → Nat → Fault → PSt × Bool
  POp : Type
  pTick : PSt → Int → POp → PSt
  pRecover : PSt → PSt
  /-- the store holds the spent record (token, expiry) -/
  pHas : PSt → Nat → Int → Prop
  /-- executor's local check before it prepares action `a` for granted decision `d`, and its
      own fingerprint computation (the implementation's canonicalization + hash) -/
  exec : Decision Sig → S.Act → Prop
  fpExec : S.Act → Nat
  /-- audit sink: a write under a fault returns the new log and whether it succeeded.
      `lEntries` is the abstraction of the Rust log to OUTCOME entries with `ran = true`, as
      (token, fingerprint); intents and not-run outcomes are not entries (ledger A-LOGSHAPE) -/
  LSt : Type
  lInit : LSt
  lWrite : LSt → Nat × Nat → Fault → LSt × Bool
  lEntries : LSt → List (Nat × Nat)
  /-- executor timeouts (A-TIMEOUT): `true` if an effect the executor started can still take
      place after its process crashed or its call returned (an effect closure timed out while
      the remote side keeps running). Then a crash keeps the staged actions. -/
  lateRemote : Bool
  /-- OS boundary: the agent's operations, which ones the boundary permits, and the external
      effect an operation has on the world by itself (not via the PEP) -/
  AOp : Type
  permits : AOp → Bool
  world : AOp → Option S.Act

variable {S : Spec}

abbrev Impl.E (I : Impl S) := Ev S.Act I.Cred I.Sig

/-- Configuration. `pep`, `log`, `rec` are durable; `ready` (permits the PEP handed to the
    executor) and `staged` (prepared, effect not yet run) are volatile: a crash loses them. -/
structure Cfg (I : Impl S) where
  tr : List I.E
  pep : I.PSt
  log : I.LSt
  recon : List (Nat × Nat)
  ready : List (Decision I.Sig)
  staged : List (Decision I.Sig × S.Act)

/-- A signature the adversary can present: copied from a signed decision in the trace, or made
    with a key it holds. (Symbolic Dolev-Yao adversary.) -/
def Known (I : Impl S) (tr : List I.E) (d : Decision I.Sig) : Prop :=
  (∃ d', Ev.sign d' ∈ tr ∧ d'.sig = d.sig) ∨ ∃ b, d.sig = I.aSign b

def Granted (I : Impl S) (tr : List I.E) (d : Decision I.Sig) : Prop :=
  ∃ pid t f, Ev.spend pid d t f true ∈ tr

/-- The spent-store abstraction: the record is held, or its expiry is at or below the durable
    mark (so the PEP refuses it whatever the caller's time). GC may drop exactly the latter. -/
def Held (I : Impl S) (st : I.PSt) (tok : Nat) (e : Int) : Prop :=
  I.pHas st tok e ∨ e ≤ I.pMark st

/-! ## 5. The stack as a transition system -/

inductive Reach (I : Impl S) : Cfg I → Prop
  | init : Reach I ⟨[], I.pInit, I.lInit, [], [], []⟩
  /-- the agent asks for any action with any credential -/
  | request (c : Cfg I) (a : S.Act) (cr : I.Cred) :
      Reach I c → Reach I ⟨Ev.request a cr :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩
  /-- legitimacy check (FDK), possibly faulty -/
  | legit (c : Cfg I) (a : S.Act) (cr : I.Cred) (f : Fault) :
      Reach I c → Ev.request a cr ∈ c.tr →
      Reach I ⟨Ev.legit a f (I.fdk a f) :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩
  /-- any capability may be revoked at any time -/
  | revoke (c : Cfg I) (i : Nat) :
      Reach I c → Reach I ⟨Ev.revoke i :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩
  /-- decision-time authority check (kernel side), at any time the adversary picks -/
  | auth (c : Cfg I) (a : S.Act) (cr : I.Cred) (t : Int) (f : Fault) :
      Reach I c → Ev.request a cr ∈ c.tr →
      Reach I ⟨Ev.auth a cr t f (I.authEval (revs c.tr) cr t a f) :: c.tr, c.pep, c.log, c.recon,
        c.ready, c.staged⟩
  /-- the kernel signs a decision body -/
  | sign (c : Cfg I) (b : Body) :
      Reach I c → I.kernel c.tr b →
      Reach I ⟨Ev.sign ⟨b, I.kSign b⟩ :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩
  /-- any PEP process presents any decision whose signature the adversary knows (retries,
      replays, forgeries), for any action and credential, at any caller time `t`, under any
      fault, one atomic step. The PEP's clock for the call is `te = pNow pep t`, at or above
      the caller's time AND the store's durable mark (`PepOblig.clock`; RT2-1, RT3-1). The
      authority layer is consulted at `te` under the current revocation state; a grant hands
      one permit to the executor. Rust reads the clock, checks the chain, writes the intent and
      only then calls `try_spend_at`; a purge by ANOTHER process in between can raise the mark
      above `te`. That cross-process race is not modelled (the step is atomic): ledger S3 gap
      G-CHAIN-RACE. The store still refuses on its own mark (`PepOblig.grant`). -/
  | spend (c : Cfg I) (pid : Nat) (d : Decision I.Sig) (a : S.Act) (cr : I.Cred) (t : Int)
      (f : Fault) (te : Int) (av g : Bool) (st : I.PSt) :
      Reach I c → Known I c.tr d → te = I.pNow c.pep t →
      av = I.authEval (revs c.tr) cr te a f →
      I.pSpend c.pep te d av (I.fpExec a) f = (st, g) →
      Reach I ⟨Ev.spend pid d t f g :: Ev.auth a cr te f av :: c.tr, st, c.log, c.recon,
        cond g (d :: c.ready) c.ready, c.staged⟩
  /-- any other store operation (purge, clock, store down) -/
  | tick (c : Cfg I) (t : Int) (o : I.POp) :
      Reach I c → Reach I ⟨c.tr, I.pTick c.pep t o, c.log, c.recon, c.ready, c.staged⟩
  /-- crash and restart, at any point: volatile state lost, the store recovers -/
  | crash (c : Cfg I) :
      Reach I c → Reach I ⟨Ev.crash :: c.tr, I.pRecover c.pep, c.log, c.recon, [],
        cond I.lateRemote c.staged []⟩
  /-- executor step 1: consume the permit, write the durable pending record -/
  | prepare (c : Cfg I) (d : Decision I.Sig) (a : S.Act) :
      Reach I c → d ∈ c.ready → I.exec d a →
      Reach I ⟨Ev.prep d.body.tok (I.fpExec a) :: c.tr, c.pep, c.log,
        (d.body.tok, I.fpExec a) :: c.recon,
        c.ready.filter (fun x => decide (x.body.tok ≠ d.body.tok)), (d, a) :: c.staged⟩
  /-- executor step 2: the effect of a prepared action -/
  | effect (c : Cfg I) (d : Decision I.Sig) (a : S.Act) :
      Reach I c → (d, a) ∈ c.staged →
      Reach I ⟨Ev.effect a (some d.body.tok) :: c.tr, c.pep, c.log, c.recon, c.ready,
        c.staged.filter (fun x => decide (x.1.body.tok ≠ d.body.tok))⟩
  /-- reconcile: an audit write of a pending record that succeeds; the record is resolved -/
  | auditOk (c : Cfg I) (x : Nat × Nat) (f : Fault) (l : I.LSt) :
      Reach I c → x ∈ c.recon → I.lWrite c.log x f = (l, true) →
      Reach I ⟨Ev.audit x.1 x.2 :: c.tr, c.pep, l, c.recon.filter (fun y => decide (y ≠ x)),
        c.ready, c.staged⟩
  /-- an audit write that fails: the record stays pending, the durable log is unchanged -/
  | auditFail (c : Cfg I) (x : Nat × Nat) (f : Fault) (l : I.LSt) :
      Reach I c → x ∈ c.recon → I.lWrite c.log x f = (l, false) →
      Reach I ⟨Ev.auditFail x.1 x.2 f :: c.tr, c.pep, l, c.recon, c.ready, c.staged⟩
  /-- the agent performs an operation the boundary permits; its direct world effect, if any,
      is an effect with no token -/
  | agent (c : Cfg I) (op : I.AOp) (a : S.Act) :
      Reach I c → I.permits op = true → I.world op = some a →
      Reach I ⟨Ev.effect a none :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩

/-! ## 6. Per-layer obligations (each is a hypothesis of the top theorem) -/

/-- FDK (legitimacy): a permitting verdict, computed without fault, means ownership and consent
    hold for the action. -/
def FdkOblig (S : Spec) (fdk : S.Act → Fault → Verdict) : Prop :=
  ∀ a, permitting (fdk a .none) = true → Legit S a

/-- Sluicegate / dos-authority chain: an accepting fault-free check under revocation list `R`
    at time `t` means the chain is valid at `t`: it grants the action, is within an anchored
    root, no link is expired at `t`, and no link is in `R`. -/
def AuthOblig (S : Spec) {Cred : Type} (authEval : List Nat → Cred → Int → S.Act → Fault → Bool)
    (leaf : Cred → GrantView) : Prop :=
  ∀ R c t a, authEval R c t a .none = true → AuthValid S (leaf c) a t R

/-- Decision signing (kernel): a signed body is bound to the fingerprint of an action whose
    legitimacy verdict it carries; a permitting authority verdict was backed by an accepting
    authority check of that action; the token id is fresh. -/
def KernelOblig (I : Impl S) : Prop :=
  ∀ tr b, I.kernel tr b →
    (∃ a f, b.fp = S.fp a ∧ Ev.legit a f b.legit ∈ tr ∧
      (permitting b.authority = true → ∃ cr t f', Ev.auth a cr t f' true ∈ tr)) ∧
    (∀ d : Decision I.Sig, Ev.sign d ∈ tr → d.body.tok ≠ b.tok)

/-- PEP spend over the durable clock. A fault-free grant verifies the kernel signature, needs
    every verdict to permit (DENY absorbing, E2E-15), the authority verdict at the call, the
    action's fingerprint equal to the decision's, the token unexpired at the call's clock `te`
    (RT-1; F3-PEP `PepTable.table_grant_unexpired`) AND above the store's durable mark at the
    spend (RT2-1 / chain-time: the store refuses on its own mark, whatever clock the caller
    read; Rust `try_spend_at` returns `Expired` when `high_water >= expires_at`). A grant
    creates the record; `Held` survives every operation (so GC drops only records below the
    durable mark); a held record is never granted (E2E-47). -/
structure PepOblig (I : Impl S) : Prop where
  grant : ∀ st te d av fa, (I.pSpend st te d av fa .none).2 = true →
    d.sig = I.kSign d.body ∧ permitting d.body.legit = true ∧
    permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧
    av = true ∧ fa = d.body.fp ∧ te < d.body.exp ∧ I.pMark st < d.body.exp
  /-- the PEP clock is at or above the caller's time and the store's durable mark (RT2-1,
      RT3-1; discharged for the Rust clock by `StackDischarge.rust_clock_admissible`) -/
  clock : ∀ st t, t ≤ I.pNow st t ∧ I.pMark st ≤ I.pNow st t
  held_new : ∀ st t d av fa f, (I.pSpend st t d av fa f).2 = true →
    I.pHas (I.pSpend st t d av fa f).1 d.body.tok d.body.exp
  keep_spend : ∀ st t d av fa f tok e, Held I st tok e → Held I (I.pSpend st t d av fa f).1 tok e
  keep_tick : ∀ st t o tok e, Held I st tok e → Held I (I.pTick st t o) tok e
  refuse : ∀ st t d av fa f, I.pHas st d.body.tok d.body.exp → (I.pSpend st t d av fa f).2 = false
  /-- RT4-1: a grant raises the durable mark to the call's clock, in the same transaction (Rust
      `try_spend_at` writes `high_water` with the record) -/
  mark_raise : ∀ st te d av fa f, (I.pSpend st te d av fa f).2 = true →
    te ≤ I.pMark (I.pSpend st te d av fa f).1
  /-- the durable mark never decreases: spends and other store operations -/
  mark_spend : ∀ st te d av fa f, I.pMark st ≤ I.pMark (I.pSpend st te d av fa f).1
  mark_tick : ∀ st t o, I.pMark st ≤ I.pMark (I.pTick st t o)

/-- Persistence: records AND the durable mark survive crash and restart (RT-4). (Atomicity of
    a spend across processes is the semantics of the `spend` step; ledger A-ATOM.) -/
def PersistOblig (I : Impl S) : Prop :=
  (∀ st tok e, Held I st tok e → Held I (I.pRecover st) tok e) ∧
  ∀ st, I.pMark st ≤ I.pMark (I.pRecover st)

/-- Failure semantics: every fault (timeout, storage failure, crypto verify error) fails closed
    in the FDK, the authority check and the PEP. -/
def FailClosed (I : Impl S) : Prop :=
  ∀ f, f ≠ .none →
    (∀ a, I.fdk a f = .deny) ∧ (∀ R c t a, I.authEval R c t a f = false) ∧
    (∀ st t d av fa, (I.pSpend st t d av fa f).2 = false)

/-- Executor: its local check, the action's fingerprint (as the executor computes it) is the
    decision's. Nothing global: once-per-token comes from the permit (`ready`). -/
def ExecOblig (I : Impl S) : Prop :=
  ∀ d a, I.exec d a → I.fpExec a = d.body.fp

/-- A-TIMEOUT, as a named hypothesis: no effect takes place after the executing process crashed
    (no remote side keeps running past its call). `without_no_late_remote` shows it is
    necessary for the permit-lifetime conjunct. -/
def NoLateRemote (I : Impl S) : Prop := I.lateRemote = false

/-- Complete mediation (E2E-56) as a property of the OS boundary: an operation the boundary
    permits has no external effect on the world by itself. EXPLICIT ASSUMPTION (ledger A-MED):
    this restates PR #37's `Boundary.confined_permitted_not_world` (main result
    `confined_external_effects_via_pep`); nothing in this repository proves it until #37 merges
    and is bridged. `without_mediation` shows it is necessary. -/
def Mediation (I : Impl S) : Prop := ∀ op, I.permits op = true → I.world op = none

/-- Canonicalization across languages: the executor's fingerprint is the spec fingerprint. -/
def CanonOblig (I : Impl S) : Prop := ∀ a, I.fpExec a = S.fp a

/-- Audit sink: the log starts empty, a successful write appends exactly that entry, a
    fault-free write succeeds (the sink is up when no fault occurs), and a FAILED write leaves the
    entries unchanged (RT4-2: "Err means no entry"; Rust `FileSink::append_locked` rolls back
    with `set_len`, best effort: ledger A-ROLLBACK). -/
def AuditOblig (I : Impl S) : Prop :=
  I.lEntries I.lInit = [] ∧
  (∀ l e f, (I.lWrite l e f).2 = true → I.lEntries (I.lWrite l e f).1 = I.lEntries l ++ [e]) ∧
  (∀ l e, (I.lWrite l e .none).2 = true) ∧
  (∀ l e f, (I.lWrite l e f).2 = false → I.lEntries (I.lWrite l e f).1 = I.lEntries l)

/-- A-ANCHOR, as a checkable detection property of a log verifier: against the anchor of a log
    `l`, every strictly shorter log fails verification (truncation is detected). Discharged for
    the hash-chain model by `StackDischarge.anchor_detects_model` (`Audit.truncation_visible`);
    Rust evidence: `dos-audit/tests/audit.rs::tail_truncation_needs_anchor`. -/
def AnchorDetects {E A : Type} (anchorOf : List E → A) (verify : List E → A → Prop) : Prop :=
  ∀ l l' : List E, l'.length < l.length → ¬ verify l' (anchorOf l)

/-- Named crypto hypothesis (EUF-CMA, symbolic / Dolev-Yao; ledger A-EUF). -/
def EufCma (I : Impl S) : Prop :=
  (∀ b b', I.kSign b = I.kSign b' → b = b') ∧ ∀ b b', I.kSign b ≠ I.aSign b'

/-- The actions a trace mentions. -/
def ActsIn (I : Impl S) (tr : List I.E) (a : S.Act) : Prop :=
  (∃ f v, Ev.legit a f v ∈ tr) ∨ (∃ cr t f ok, Ev.auth a cr t f ok ∈ tr) ∨
    (∃ o, Ev.effect a o ∈ tr)

/-- Named crypto hypothesis, trace form (ledger A-CR): no fingerprint collision occurs among the
    actions of this trace. This is the standard collision-resistance game outcome for one
    bounded run, not injectivity of the hash. -/
def FpNoCollision (I : Impl S) (tr : List I.E) : Prop :=
  ∀ a a', ActsIn I tr a → ActsIn I tr a' → S.fp a = S.fp a' → a = a'

/-! ## 7. The end-to-end property -/

def cnt : List (Nat × Nat) → Nat × Nat → Nat
  | [], _ => 0
  | x :: xs, k => (if x = k then 1 else 0) + cnt xs k

/-- Every granted spend of token `tok` in the trace is the only one: no earlier grant of the
    same token exists. -/
def GrantedOnce (I : Impl S) (tr : List I.E) (tok : Nat) : Prop :=
  ∀ post pre pid d t f, tr = post ++ Ev.spend pid d t f true :: pre → d.body.tok = tok →
    ∀ pid' d' t' f', Ev.spend pid' d' t' f' true ∈ pre → d'.body.tok ≠ tok

/-- No unauthorized effect: Executed(e) => Legitimate ∧ Authorized ∧ SpentOnce ∧ Audited.
    For every effect `a` in the trace there is a signed decision `d`, earlier in the trace:
     * bound: the effect carries `d`'s token and `d` binds `a`'s fingerprint;
     * Legitimate: `d`'s legitimacy verdict permits, and ownership + consent hold for `a`;
     * Authorized + SpentOnce: earlier in the trace `d` was granted to a call at caller time
       `t`, right after (same call) an accepting authority check of `a` at the PEP's clock
       `te` of that call, `t ≤ te < d.exp` (unexpired at the caller's time and at the PEP's
       clock, RT-1/RT2-1), and the chain is valid AT `te` under the revocation list of the
       trace before the grant (`q`); the grant is the only grant of the token and no earlier
       effect carries the token;
     * permit lifetime (RT2-2): no crash lies between the grant and the effect (`s`): the
       permit is volatile, used once, and dies with the process, as in Rust where the effect
       closure runs inside the `execute` call that spent the token. Authorized is a fact AT the
       grant instant; steps of other processes (revocations, other PEP calls) may interleave
       between the grant and the effect, as they can in Rust;
     * Audited, ALARM reading (E-F1-1): exactly one matching audit entry, or a raised alarm: a
       pending record in the durable reconciliation store (`Alarm`, section 10b).
    And no effect carries the token of a decision that does not permit (no effect after DENY).
    And no clock rollback
    (RT4-1): every grant's token is unexpired at the caller time of every EARLIER grant. -/
def NoUnauthorizedEffect (I : Impl S) (c : Cfg I) : Prop :=
  (∀ post pre a o, c.tr = post ++ Ev.effect a o :: pre →
    ∃ d : Decision I.Sig,
      o = some d.body.tok ∧ d.body.fp = S.fp a ∧ Ev.sign d ∈ pre ∧
      d.body.legit ≠ .deny ∧ permitting d.body.legit = true ∧ Legit S a ∧
      (∃ pid t te cr s q, pre = s ++ Ev.spend pid d t .none true :: Ev.auth a cr te .none true :: q ∧
        Ev.crash ∉ s ∧ t ≤ te ∧ te < d.body.exp ∧ I.authEval (revs q) cr te a .none = true ∧
        AuthValid S (I.leaf cr) a te (revs q)) ∧
      GrantedOnce I c.tr d.body.tok ∧ (∀ a', Ev.effect a' (some d.body.tok) ∉ pre) ∧
      (cnt (I.lEntries c.log) (d.body.tok, S.fp a) = 1 ∨ (d.body.tok, S.fp a) ∈ c.recon)) ∧
  (∀ d : Decision I.Sig, Ev.sign d ∈ c.tr →
    (d.body.legit = .deny ∨ permitting d.body.legit = false ∨
      permitting d.body.authority = false ∨ permitting d.body.verdict = false) →
    ∀ a, Ev.effect a (some d.body.tok) ∉ c.tr) ∧
  (∀ post pre pid d t f, c.tr = post ++ Ev.spend pid d t f true :: pre →
    ∀ pid' d' t' f', Ev.spend pid' d' t' f' true ∈ pre → t' < d.body.exp)

/-! ## 8. Proof: list lemmas -/

theorem mem_split {α : Type} {x : α} : ∀ {l : List α}, x ∈ l → ∃ s t, l = s ++ x :: t
  | [], h => by cases h
  | y :: ys, h => by
    cases h with
    | head => exact ⟨[], ys, rfl⟩
    | tail _ h' =>
      obtain ⟨s, t, e⟩ := mem_split h'
      exact ⟨y :: s, t, by rw [e]; rfl⟩

theorem mem_pre {α : Type} {x y : α} {post pre : List α} (h : x ∈ pre) :
    x ∈ post ++ y :: pre :=
  List.mem_append.mpr (Or.inr (List.mem_cons.mpr (Or.inr h)))

theorem mem_mid {α : Type} {y : α} {post pre : List α} : y ∈ post ++ y :: pre :=
  List.mem_append.mpr (Or.inr (List.mem_cons.mpr (Or.inl rfl)))

/-- Two members of a list: the same position, or one is earlier than the other. -/
theorem two_mem {α : Type} {x y : α} {l : List α} (hx : x ∈ l) (hy : y ∈ l) :
    x = y ∨ (∃ post pre, l = post ++ x :: pre ∧ y ∈ pre) ∨
      (∃ post pre, l = post ++ y :: pre ∧ x ∈ pre) := by
  obtain ⟨s, t, e⟩ := mem_split hx
  rw [e] at hy
  rcases List.mem_append.mp hy with hs | ht
  · obtain ⟨s2, t2, e2⟩ := mem_split hs
    right; right
    refine ⟨s2, t2 ++ x :: t, ?_, List.mem_append.mpr (Or.inr (List.mem_cons.mpr (Or.inl rfl)))⟩
    rw [e, e2, List.append_assoc]; rfl
  · rcases List.mem_cons.mp ht with h | h
    · left; exact h.symm
    · right; left; exact ⟨s, t, e, h⟩

/-- Splitting a cons: the head, or a split of the tail. -/
theorem split_cons {α : Type} {x ev : α} {tr post pre : List α}
    (h : x :: tr = post ++ ev :: pre) :
    (post = [] ∧ x = ev ∧ tr = pre) ∨ ∃ post', post = x :: post' ∧ tr = post' ++ ev :: pre := by
  cases post with
  | nil =>
    left
    simp only [List.nil_append, List.cons.injEq] at h
    exact ⟨rfl, h.1, h.2⟩
  | cons p ps =>
    right
    simp only [List.cons_append, List.cons.injEq] at h
    exact ⟨ps, by rw [h.1], h.2⟩

theorem cnt_append (l : List (Nat × Nat)) (x k : Nat × Nat) :
    cnt (l ++ [x]) k = cnt l k + (if x = k then 1 else 0) := by
  induction l with
  | nil => simp [cnt]
  | cons y ys ih => simp only [List.cons_append, cnt, ih, Nat.add_assoc]

theorem filter_ne_lt {α : Type} [DecidableEq α] (x : α) :
    ∀ l : List α, x ∈ l → (l.filter (fun y => decide (y ≠ x))).length < l.length
  | [], h => by cases h
  | y :: ys, h => by
    by_cases hy : y = x
    · subst hy
      have e : (y :: ys).filter (fun z => decide (z ≠ y)) = ys.filter (fun z => decide (z ≠ y)) := by
        simp [List.filter_cons]
      rw [e]; exact Nat.lt_succ_of_le (List.length_filter_le _ _)
    · have hx : x ∈ ys := by
        rcases List.mem_cons.mp h with e | e
        · exact absurd e.symm hy
        · exact e
      have e : (y :: ys).filter (fun z => decide (z ≠ x)) =
          y :: ys.filter (fun z => decide (z ≠ x)) := by
        simp [List.filter_cons, hy]
      rw [e]; exact Nat.succ_lt_succ (filter_ne_lt x ys hx)

/-! ## 9. Proof: the invariant -/

/-- Audit entries of a trace, oldest first. -/
def audits {A C G : Type} : List (Ev A C G) → List (Nat × Nat)
  | [] => []
  | Ev.audit tok f :: tr => audits tr ++ [(tok, f)]
  | _ :: tr => audits tr

/-- `d` was granted and no crash happened since that grant (the permit is still alive). -/
def Live (I : Impl S) (tr : List I.E) (d : Decision I.Sig) : Prop :=
  ∃ s pid t f q, tr = s ++ Ev.spend pid d t f true :: q ∧ Ev.crash ∉ s

theorem live_granted (I : Impl S) {tr : List I.E} {d : Decision I.Sig} (h : Live I tr d) :
    Granted I tr d := by
  obtain ⟨s, pid, t, f, q, e, _⟩ := h
  exact ⟨pid, t, f, by rw [e]; exact mem_mid⟩

theorem live_cons (I : Impl S) {tr : List I.E} {d : Decision I.Sig} (x : I.E)
    (hx : x ≠ Ev.crash) (h : Live I tr d) : Live I (x :: tr) d := by
  obtain ⟨s, pid, t, f, q, e, hc⟩ := h
  refine ⟨x :: s, pid, t, f, q, by rw [e]; rfl, fun hm => ?_⟩
  rcases List.mem_cons.mp hm with e' | e'
  · exact hx e'.symm
  · exact hc e'

/-- What an event's transition guaranteed about the trace before it. -/
def Local (I : Impl S) : I.E → List I.E → Prop
  | Ev.request _ _, _ => True
  | Ev.legit a f v, _ => v = I.fdk a f
  | Ev.revoke _, _ => True
  | Ev.auth a cr t f ok, pre => ok = I.authEval (revs pre) cr t a f
  | Ev.sign d, pre => d.sig = I.kSign d.body ∧ I.kernel pre d.body
  | Ev.spend _ d t f g, pre => g = true →
      f = .none ∧ Ev.sign d ∈ pre ∧
      permitting d.body.legit = true ∧ permitting d.body.authority = true ∧
      permitting d.body.verdict = true ∧
      (∀ pid' d' t' f', Ev.spend pid' d' t' f' true ∈ pre → d'.body.tok ≠ d.body.tok) ∧
      (∀ pid' d' t' f', Ev.spend pid' d' t' f' true ∈ pre → t' < d.body.exp) ∧
      ∃ a cr te q, pre = Ev.auth a cr te .none true :: q ∧ t ≤ te ∧ te < d.body.exp ∧
        I.fpExec a = d.body.fp
  | Ev.crash, _ => True
  | Ev.prep tok _, pre =>
      (∀ f, Ev.prep tok f ∉ pre) ∧ ∃ d : Decision I.Sig, Granted I pre d ∧ d.body.tok = tok
  | Ev.audit tok fp, pre => Ev.prep tok fp ∈ pre ∧ ∀ f, Ev.audit tok f ∉ pre
  | Ev.auditFail _ _ f, _ => f ≠ .none
  | Ev.effect a none, _ => ∃ op, I.permits op = true ∧ I.world op = some a
  | Ev.effect a (some tok), pre => ∃ d : Decision I.Sig, Live I pre d ∧ tok = d.body.tok ∧
      I.fpExec a = d.body.fp ∧ Ev.prep tok (I.fpExec a) ∈ pre ∧
      ∀ a', Ev.effect a' (some tok) ∉ pre

structure Inv (I : Impl S) (c : Cfg I) : Prop where
  loc : ∀ post ev pre, c.tr = post ++ ev :: pre → Local I ev pre
  held : ∀ pid d t f, Ev.spend pid d t f true ∈ c.tr → Held I c.pep d.body.tok d.body.exp
  log : I.lEntries c.log = audits c.tr
  ready : ∀ d, d ∈ c.ready → Live I c.tr d ∧ ∀ f, Ev.prep d.body.tok f ∉ c.tr
  staged : ∀ d a, (d, a) ∈ c.staged → Live I c.tr d ∧ I.fpExec a = d.body.fp ∧
    Ev.prep d.body.tok (I.fpExec a) ∈ c.tr ∧ ∀ a', Ev.effect a' (some d.body.tok) ∉ c.tr
  pend : ∀ x, x ∈ c.recon → Ev.prep x.1 x.2 ∈ c.tr ∧ ∀ f, Ev.audit x.1 f ∉ c.tr
  prep : ∀ tok fp, Ev.prep tok fp ∈ c.tr → (tok, fp) ∈ c.recon ∨ Ev.audit tok fp ∈ c.tr

/-- `loc` for a trace extended by one event. -/
theorem loc_cons (I : Impl S) {tr : List I.E} {x : I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) (hx : Local I x tr) :
    ∀ post ev pre, x :: tr = post ++ ev :: pre → Local I ev pre := by
  intro post ev pre e
  rcases split_cons e with ⟨_, h1, h2⟩ | ⟨post', _, h2⟩
  · rw [← h1, ← h2]; exact hx
  · exact h post' ev pre h2

/-- The `Local` fact of any member, over a part of the trace. -/
theorem loc_mem (I : Impl S) {tr : List I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) {x : I.E} (hx : x ∈ tr) :
    ∃ pre, Local I x pre ∧ ∀ y, y ∈ pre → y ∈ tr := by
  obtain ⟨s, u, e⟩ := mem_split hx
  exact ⟨u, h s x u e, fun y hy => by rw [e]; exact mem_pre hy⟩

theorem sign_local (I : Impl S) {tr : List I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) {d : Decision I.Sig}
    (hd : Ev.sign d ∈ tr) : d.sig = I.kSign d.body := by
  obtain ⟨s, t, e⟩ := mem_split hd
  exact (h s _ t e).1

/-- Signed decisions have distinct tokens. -/
theorem sign_unique (I : Impl S) (hK : KernelOblig I) {tr : List I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) {d1 d2 : Decision I.Sig}
    (h1 : Ev.sign d1 ∈ tr) (h2 : Ev.sign d2 ∈ tr) (ht : d1.body.tok = d2.body.tok) :
    d1 = d2 := by
  rcases two_mem h1 h2 with e | ⟨post, pre, e, hm⟩ | ⟨post, pre, e, hm⟩
  · cases e; rfl
  · have hl := h post _ pre e
    exact absurd ht.symm ((hK pre d1.body hl.2).2 d2 hm)
  · have hl := h post _ pre e
    exact absurd ht ((hK pre d2.body hl.2).2 d1 hm)

theorem granted_signed (I : Impl S) {tr : List I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) {pid : Nat}
    {d : Decision I.Sig} {t : Int} {f : Fault} (hg : Ev.spend pid d t f true ∈ tr) :
    Ev.sign d ∈ tr := by
  obtain ⟨s, u, e⟩ := mem_split hg
  have hl := h s _ u e rfl
  rw [e]; exact mem_pre hl.2.1

/-- One pending record per token. -/
theorem prep_unique (I : Impl S) {tr : List I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) {tok f1 f2 : Nat}
    (h1 : Ev.prep tok f1 ∈ tr) (h2 : Ev.prep tok f2 ∈ tr) : f1 = f2 := by
  rcases two_mem h1 h2 with e | ⟨post, pre, e, hm⟩ | ⟨post, pre, e, hm⟩
  · cases e; rfl
  · exact absurd hm ((h post _ pre e).1 f2)
  · exact absurd hm ((h post _ pre e).1 f1)

/-- An audit entry per token at most once: count of a present entry is one. -/
theorem audits_cnt {A C G : Type} :
    ∀ (tr : List (Ev A C G)),
      (∀ post tok f pre, tr = post ++ Ev.audit tok f :: pre → ∀ f', Ev.audit tok f' ∉ pre) →
      ∀ tok f, (Ev.audit tok f ∈ tr → cnt (audits tr) (tok, f) = 1) ∧
        (Ev.audit tok f ∉ tr → cnt (audits tr) (tok, f) = 0)
  | [], _, tok, f => ⟨fun h => (by cases h), fun _ => rfl⟩
  | ev :: rest, hf, tok, f => by
    have hf' : ∀ post tok f pre, rest = post ++ Ev.audit tok f :: pre →
        ∀ f', Ev.audit tok f' ∉ pre := by
      intro post tok f pre e
      exact hf (ev :: post) tok f pre (by rw [e]; rfl)
    have ih := audits_cnt rest hf' tok f
    cases ev with
    | audit tok' f' =>
      have hfresh : ∀ g, Ev.audit tok' g ∉ rest := hf [] tok' f' rest rfl
      simp only [audits, cnt_append]
      by_cases hk : (tok', f') = (tok, f)
      · simp only [Prod.mk.injEq] at hk
        obtain ⟨rfl, rfl⟩ := hk
        have h0 := ih.2 (hfresh f')
        simp only [h0]
        exact ⟨fun _ => rfl, fun hn => absurd (List.mem_cons_self ..) hn⟩
      · simp only [hk, if_false, Nat.add_zero]
        have hne : Ev.audit tok' f' ≠ (Ev.audit tok f : Ev A C G) := by
          intro e; cases e; exact hk rfl
        refine ⟨fun hm => ih.1 ?_, fun hm => ih.2 (fun h => hm (List.mem_cons_of_mem _ h))⟩
        rcases List.mem_cons.mp hm with e | e
        · exact absurd e.symm hne
        · exact e
    | _ =>
      simp only [audits]
      refine ⟨fun hm => ih.1 ?_, fun hm => ih.2 (fun h => hm (List.mem_cons_of_mem _ h))⟩
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · exact e

theorem inv_init (I : Impl S) (hL : AuditOblig I) : Inv I ⟨[], I.pInit, I.lInit, [], [], []⟩ where
  loc := by
    intro post ev pre e
    have := congrArg List.length e
    simp at this
  held := by intro _ _ _ _ h; cases h
  log := hL.1
  ready := by intro _ h; cases h
  staged := by intro _ _ h; cases h
  pend := by intro _ h; cases h
  prep := by intro _ _ h; cases h

theorem granted_cons (I : Impl S) {tr : List I.E} {d : Decision I.Sig} (x : I.E)
    (h : Granted I tr d) : Granted I (x :: tr) d := by
  obtain ⟨pid, t, f, m⟩ := h
  exact ⟨pid, t, f, List.mem_cons_of_mem _ m⟩

/-- Extending by one event that is not an effect with a token, a pending record or an audit
    entry; the spent store, the permits and the staged list are given. -/
theorem inv_ext (I : Impl S) {c : Cfg I} (hi : Inv I c) (x : I.E) (p : I.PSt)
    (rd : List (Decision I.Sig)) (sg : List (Decision I.Sig × S.Act))
    (hx : Local I x c.tr) (hc : x ≠ Ev.crash)
    (he : ∀ a tok, Ev.effect a (some tok) ≠ x)
    (hpr : ∀ tok f, Ev.prep tok f ≠ x)
    (ha : ∀ tok f, Ev.audit tok f ≠ x)
    (hal : audits (x :: c.tr) = audits c.tr)
    (hheld : ∀ pid d t f, Ev.spend pid d t f true ∈ x :: c.tr → Held I p d.body.tok d.body.exp)
    (hrd : ∀ d, d ∈ rd → Live I (x :: c.tr) d ∧ ∀ f, Ev.prep d.body.tok f ∉ c.tr)
    (hsg : ∀ y, y ∈ sg → y ∈ c.staged) :
    Inv I ⟨x :: c.tr, p, c.log, c.recon, rd, sg⟩ where
  loc := loc_cons I hi.loc hx
  held := hheld
  log := by show I.lEntries c.log = audits (x :: c.tr); rw [hal]; exact hi.log
  ready := by
    intro d hd
    obtain ⟨hg, hn⟩ := hrd d hd
    refine ⟨hg, fun f hm => ?_⟩
    rcases List.mem_cons.mp hm with e | e
    · exact hpr _ _ e
    · exact hn f e
  staged := by
    intro d a hm
    obtain ⟨hg, hfp, hp, hne⟩ := hi.staged d a (hsg _ hm)
    refine ⟨live_cons I x hc hg, hfp, List.mem_cons_of_mem _ hp, fun a' hm' => ?_⟩
    rcases List.mem_cons.mp hm' with e | e
    · exact he _ _ e
    · exact hne a' e
  pend := by
    intro y hy
    obtain ⟨hp, hn⟩ := hi.pend y hy
    refine ⟨List.mem_cons_of_mem _ hp, fun f hm => ?_⟩
    rcases List.mem_cons.mp hm with e | e
    · exact ha _ _ e
    · exact hn f e
  prep := by
    intro tok fp hm
    rcases List.mem_cons.mp hm with e | e
    · exact absurd e (hpr _ _)
    · rcases hi.prep tok fp e with h | h
      · exact Or.inl h
      · exact Or.inr (List.mem_cons_of_mem _ h)

/-- Extending by an event that is in addition not a granted spend. -/
theorem inv_plain (I : Impl S) {c : Cfg I} (hi : Inv I c) (x : I.E) (p : I.PSt)
    (rd : List (Decision I.Sig)) (sg : List (Decision I.Sig × S.Act))
    (hx : Local I x c.tr) (hc : x ≠ Ev.crash)
    (hs : ∀ pid d t f, Ev.spend pid d t f true ≠ x)
    (he : ∀ a tok, Ev.effect a (some tok) ≠ x)
    (hpr : ∀ tok f, Ev.prep tok f ≠ x)
    (ha : ∀ tok f, Ev.audit tok f ≠ x)
    (hal : audits (x :: c.tr) = audits c.tr)
    (hp : ∀ tok e, Held I c.pep tok e → Held I p tok e)
    (hrd : ∀ d, d ∈ rd → d ∈ c.ready) (hsg : ∀ y, y ∈ sg → y ∈ c.staged) :
    Inv I ⟨x :: c.tr, p, c.log, c.recon, rd, sg⟩ :=
  inv_ext I hi x p rd sg hx hc he hpr ha hal
    (fun pid d t f h => by
      rcases List.mem_cons.mp h with e | e
      · exact absurd e (hs _ _ _ _)
      · exact hp _ _ (hi.held pid d t f e))
    (fun d hd => by
      obtain ⟨hg, hn⟩ := hi.ready d (hrd d hd)
      exact ⟨live_cons I x hc hg, hn⟩)
    hsg

/-- RT4-1: the caller time of every grant in a reachable trace is at or below the store's
    durable mark: the grant raised the mark to its clock (`mark_raise`), and the mark never
    decreases (`mark_spend`, `mark_tick`, `PersistOblig`'s second part). -/
theorem mark_bound (I : Impl S) (hP : PepOblig I) (hPer : PersistOblig I) :
    ∀ c, Reach I c → ∀ pid d t f, Ev.spend pid d t f true ∈ c.tr → t ≤ I.pMark c.pep := by
  intro c hr
  induction hr with
  | init => intro _ _ _ _ h; cases h
  | request _ _ _ _ ih | legit _ _ _ _ _ _ ih | revoke _ _ _ ih | auth _ _ _ _ _ _ _ ih
  | sign _ _ _ _ ih | prepare _ _ _ _ _ _ ih | effect _ _ _ _ _ ih | auditOk _ _ _ _ _ _ _ ih
  | auditFail _ _ _ _ _ _ _ ih | agent _ _ _ _ _ _ ih =>
    intro pid d t f h
    rcases List.mem_cons.mp h with e | e
    · cases e
    · exact ih pid d t f e
  | tick c t o _ ih =>
    intro pid d t' f h
    exact Int.le_trans (ih pid d t' f h) (hP.mark_tick c.pep t o)
  | crash c _ ih =>
    intro pid d t f h
    rcases List.mem_cons.mp h with e | e
    · cases e
    · exact Int.le_trans (ih pid d t f e) (hPer.2 c.pep)
  | spend c pid d a cr t f te av g st _ _ hte _ hsp ih =>
    intro pid0 d0 t0 f0 h
    rcases List.mem_cons.mp h with e | e
    · injection e with e1 e2 e3 e4 e5
      subst e2; subst e3; subst e4
      have hg : (I.pSpend c.pep te d0 av (I.fpExec a) f0).2 = true := by rw [hsp]; exact e5.symm
      have h1 := hP.mark_raise c.pep te d0 av (I.fpExec a) f0 hg
      rw [hsp] at h1
      have h2 : t0 ≤ te := by rw [hte]; exact (hP.clock c.pep t0).1
      exact Int.le_trans h2 h1
    · rcases List.mem_cons.mp e with e' | e'
      · cases e'
      · have h1 := hP.mark_spend c.pep te d av (I.fpExec a) f
        rw [hsp] at h1
        exact Int.le_trans (ih pid0 d0 t0 f0 e') h1

/-- The invariant holds in every reachable configuration. -/
theorem inv_reach (I : Impl S) (hK : KernelOblig I) (hP : PepOblig I) (hPer : PersistOblig I)
    (hFC : FailClosed I) (hX : ExecOblig I) (hT : NoLateRemote I) (hL : AuditOblig I)
    (hE : EufCma I) : ∀ c, Reach I c → Inv I c := by
  intro c hr
  induction hr with
  | init => exact inv_init I hL
  | request c a cr _ ih =>
    exact inv_plain I ih _ _ _ _ trivial (fun e => by cases e) (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl (fun _ _ h => h) (fun _ h => h)
      (fun _ h => h)
  | legit c a cr f _ _ ih =>
    exact inv_plain I ih _ _ _ _ rfl (fun e => by cases e) (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl (fun _ _ h => h) (fun _ h => h)
      (fun _ h => h)
  | revoke c i _ ih =>
    exact inv_plain I ih _ _ _ _ trivial (fun e => by cases e) (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl (fun _ _ h => h) (fun _ h => h)
      (fun _ h => h)
  | auth c a cr t f _ _ ih =>
    exact inv_plain I ih _ _ _ _ rfl (fun e => by cases e) (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl (fun _ _ h => h) (fun _ h => h)
      (fun _ h => h)
  | sign c b _ hk ih =>
    exact inv_plain I ih _ _ _ _ ⟨rfl, hk⟩ (fun e => by cases e) (fun _ _ _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl
      (fun _ _ h => h) (fun _ h => h) (fun _ h => h)
  | crash c _ ih =>
    refine ⟨loc_cons I ih.loc trivial, ?_, ih.log, fun _ h => (by cases h),
      fun _ _ h => (by rw [show I.lateRemote = false from hT] at h; simp at h), ?_, ?_⟩
    · intro pid d t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · exact hPer.1 _ _ _ (ih.held pid d t f e)
    · intro y hy
      obtain ⟨hp0, hn0⟩ := ih.pend y hy
      refine ⟨List.mem_cons_of_mem _ hp0, fun f hm => ?_⟩
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · exact hn0 f e
    · intro tok fp hm
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · rcases ih.prep tok fp e with h | h
        · exact Or.inl h
        · exact Or.inr (List.mem_cons_of_mem _ h)
  | tick c t o _ ih =>
    exact ⟨ih.loc, fun pid d t' f h => hP.keep_tick _ t o _ _ (ih.held pid d t' f h), ih.log,
      ih.ready, ih.staged, ih.pend, ih.prep⟩
  | auditFail c x f l _ _ hw ih =>
    have hx : f ≠ .none := by
      intro hf
      subst hf
      have h1 := hL.2.2.1 c.log x
      rw [hw] at h1
      cases h1
    have h0 : Inv I ⟨Ev.auditFail x.1 x.2 f :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩ :=
      inv_plain I ih _ _ _ _ hx (fun e => by cases e) (fun _ _ _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl
      (fun _ _ h => h) (fun _ h => h) (fun _ h => h)
    have hle : I.lEntries l = I.lEntries c.log := by
      have h2 := hL.2.2.2 c.log x f (by rw [hw])
      rw [hw] at h2; exact h2
    exact ⟨h0.loc, h0.held, by rw [hle]; exact h0.log, h0.ready, h0.staged, h0.pend, h0.prep⟩
  | agent c op a _ hp hw ih =>
    exact inv_plain I ih _ _ _ _ ⟨op, hp, hw⟩ (fun e => by cases e) (fun _ _ _ _ e => by cases e)
      (fun _ _ e => by cases e) (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl
      (fun _ _ h => h) (fun _ h => h) (fun _ h => h)
  | spend c pid d a cr t f te av g st hr0 hkn hte hav hsp ih =>
    have hte' : t ≤ te := by rw [hte]; exact (hP.clock c.pep t).1
    -- the authority check event of the call
    have ih1 : Inv I ⟨Ev.auth a cr te f av :: c.tr, c.pep, c.log, c.recon, c.ready, c.staged⟩ :=
      inv_plain I ih _ _ _ _ hav (fun e => by cases e) (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
        (fun _ _ e => by cases e) (fun _ _ e => by cases e) rfl (fun _ _ h => h) (fun _ h => h)
        (fun _ h => h)
    have hloc : Local I (Ev.spend pid d t f g) (Ev.auth a cr te f av :: c.tr) := by
      intro hg
      subst hg
      have hg' : (I.pSpend c.pep te d av (I.fpExec a) f).2 = true := by rw [hsp]
      have hf : f = .none := by
        by_cases hf : f = .none
        · exact hf
        · rw [(hFC f hf).2.2 c.pep te d av (I.fpExec a)] at hg'; cases hg'
      subst hf
      obtain ⟨hsig, hl, ha, hv, hav1, hfa, hlt, hmk⟩ := hP.grant c.pep te d av (I.fpExec a) hg'
      have hsd : Ev.sign d ∈ c.tr := by
        rcases hkn with ⟨d', hd', hs⟩ | ⟨b, hb⟩
        · have h1 := sign_local I ih.loc hd'
          have hb : d'.body = d.body := hE.1 _ _ (by rw [← h1, ← hsig, hs])
          have : d' = d := Decision.ext_of hb hs
          rw [← this]; exact hd'
        · exact absurd (hsig.symm.trans hb) (hE.2 _ _)
      refine ⟨rfl, List.mem_cons_of_mem _ hsd, hl, ha, hv, ?_, ?_,
        a, cr, te, c.tr, by rw [hav1], hte', hlt, hfa⟩
      rotate_left
      · intro pid' d' t' f' hm
        have hm' : Ev.spend pid' d' t' f' true ∈ c.tr := by
          rcases List.mem_cons.mp hm with e | e
          · cases e
          · exact e
        exact Int.lt_of_le_of_lt (mark_bound I hP hPer c hr0 pid' d' t' f' hm') hmk
      intro pid' d' t' f' hm heq
      have hm' : Ev.spend pid' d' t' f' true ∈ c.tr := by
        rcases List.mem_cons.mp hm with e | e
        · cases e
        · exact e
      have hheld := ih.held pid' d' t' f' hm'
      have hd'd : d' = d :=
        sign_unique I hK ih.loc (granted_signed I ih.loc hm') hsd heq
      rw [hd'd] at hheld
      rcases hheld with hh | hh
      · rw [hP.refuse c.pep te d av (I.fpExec a) .none hh] at hg'; cases hg'
      · exact absurd (Int.lt_of_le_of_lt hh hmk) (Int.lt_irrefl _)
    have hheld : ∀ pid0 d0 t0 f0, Ev.spend pid0 d0 t0 f0 true ∈
        Ev.spend pid d t f g :: Ev.auth a cr te f av :: c.tr →
        Held I st d0.body.tok d0.body.exp := by
      intro pid0 d0 t0 f0 h
      rcases List.mem_cons.mp h with e | e
      · injection e with e1 e2 e3 e4 e5
        subst e2; subst e3; subst e4
        have h1 := hP.held_new c.pep te d0 av (I.fpExec a) f0 (by rw [hsp]; exact e5.symm)
        rw [hsp] at h1
        exact Or.inl h1
      · have h2 := hP.keep_spend c.pep te d av (I.fpExec a) f _ _ (ih1.held pid0 d0 t0 f0 e)
        rw [hsp] at h2
        exact h2
    cases g with
    | false =>
      exact inv_ext I ih1 _ st _ _ hloc (fun e => by cases e) (fun _ _ e => by cases e) (fun _ _ e => by cases e)
        (fun _ _ e => by cases e) rfl hheld
        (fun d0 hd0 => by
          obtain ⟨hg, hn⟩ := ih1.ready d0 hd0
          exact ⟨live_cons I _ (fun e => by cases e) hg, hn⟩)
        (fun _ h => h)
    | true =>
      obtain ⟨hf, _, _, _, _, hfresh, _⟩ := hloc rfl
      exact inv_ext I ih1 _ st _ _ hloc (fun e => by cases e) (fun _ _ e => by cases e) (fun _ _ e => by cases e)
        (fun _ _ e => by cases e) rfl hheld
        (fun d0 hd0 => by
          rcases List.mem_cons.mp hd0 with e | e
          · subst e
            refine ⟨⟨[], pid, t, f, _, rfl, fun h => by cases h⟩, ?_⟩
            intro f0 hm
            obtain ⟨pre, ⟨_, d1, ⟨pid1, t1, f1, hg1⟩, htok⟩, hsub⟩ := loc_mem I ih1.loc hm
            exact hfresh pid1 d1 t1 f1 (hsub _ hg1) htok
          · obtain ⟨hg, hn⟩ := ih1.ready d0 e
            exact ⟨live_cons I _ (fun e => by cases e) hg, hn⟩)
        (fun _ h => h)
  | prepare c d a _ hd hx ih =>
    obtain ⟨hg, hnp⟩ := ih.ready d hd
    have hfp : I.fpExec a = d.body.fp := hX d a hx
    have hne : ∀ a', Ev.effect a' (some d.body.tok) ∉ c.tr := by
      intro a' hm
      obtain ⟨pre, ⟨_, _, _, _, hpp, _⟩, hsub⟩ := loc_mem I ih.loc hm
      exact hnp _ (hsub _ hpp)
    have hna : ∀ f, Ev.audit d.body.tok f ∉ c.tr := by
      intro f hm
      obtain ⟨pre, ⟨hpp, _⟩, hsub⟩ := loc_mem I ih.loc hm
      exact hnp f (hsub _ hpp)
    refine ⟨loc_cons I ih.loc ⟨hnp, d, live_granted I hg, rfl⟩, ?_, ih.log, ?_, ?_, ?_, ?_⟩
    · intro pid d0 t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · exact ih.held pid d0 t f e
    · intro d0 hd0
      obtain ⟨hd0', hne0⟩ := List.mem_filter.mp hd0
      have hne0' : d0.body.tok ≠ d.body.tok := of_decide_eq_true hne0
      obtain ⟨hg0, hn0⟩ := ih.ready d0 hd0'
      refine ⟨live_cons I _ (fun e => by cases e) hg0, fun f hm => ?_⟩
      rcases List.mem_cons.mp hm with e | e
      · injection e with e1 _; exact hne0' e1
      · exact hn0 f e
    · intro d0 a0 hm
      rcases List.mem_cons.mp hm with e | e
      · injection e with e1 e2
        subst e1; subst e2
        refine ⟨live_cons I _ (fun e => by cases e) hg, hfp, List.mem_cons_self .., fun a' hm' => ?_⟩
        rcases List.mem_cons.mp hm' with e | e
        · cases e
        · exact hne a' e
      · obtain ⟨hg0, hfp0, hp0, hne0⟩ := ih.staged d0 a0 e
        refine ⟨live_cons I _ (fun e => by cases e) hg0, hfp0, List.mem_cons_of_mem _ hp0, fun a' hm' => ?_⟩
        rcases List.mem_cons.mp hm' with e' | e'
        · cases e'
        · exact hne0 a' e'
    · intro y hy
      rcases List.mem_cons.mp hy with e | e
      · subst e
        refine ⟨List.mem_cons_self .., fun f hm => ?_⟩
        rcases List.mem_cons.mp hm with e' | e'
        · cases e'
        · exact hna f e'
      · obtain ⟨hp0, hn0⟩ := ih.pend y e
        refine ⟨List.mem_cons_of_mem _ hp0, fun f hm => ?_⟩
        rcases List.mem_cons.mp hm with e' | e'
        · cases e'
        · exact hn0 f e'
    · intro tok fp hm
      rcases List.mem_cons.mp hm with e | e
      · injection e with e1 e2
        subst e1; subst e2
        exact Or.inl (List.mem_cons_self ..)
      · rcases ih.prep tok fp e with h | h
        · exact Or.inl (List.mem_cons_of_mem _ h)
        · exact Or.inr (List.mem_cons_of_mem _ h)
  | effect c d a _ hs ih =>
    obtain ⟨hg, hfp, hpp, hne⟩ := ih.staged d a hs
    refine ⟨loc_cons I ih.loc ⟨d, hg, rfl, hfp, hpp, hne⟩, ?_, ih.log, ?_, ?_, ?_, ?_⟩
    · intro pid d0 t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · exact ih.held pid d0 t f e
    · intro d0 hd0
      obtain ⟨hg0, hn0⟩ := ih.ready d0 hd0
      refine ⟨live_cons I _ (fun e => by cases e) hg0, fun f hm => ?_⟩
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · exact hn0 f e
    · intro d0 a0 hm
      obtain ⟨hm', hne0⟩ := List.mem_filter.mp hm
      have hne0' : d0.body.tok ≠ d.body.tok := of_decide_eq_true hne0
      obtain ⟨hg0, hfp0, hp0, hn0⟩ := ih.staged d0 a0 hm'
      refine ⟨live_cons I _ (fun e => by cases e) hg0, hfp0, List.mem_cons_of_mem _ hp0, fun a' hm2 => ?_⟩
      rcases List.mem_cons.mp hm2 with e | e
      · injection e with _ e2
        injection e2 with e2
        exact hne0' e2
      · exact hn0 a' e
    · intro y hy
      obtain ⟨hp0, hn0⟩ := ih.pend y hy
      refine ⟨List.mem_cons_of_mem _ hp0, fun f hm => ?_⟩
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · exact hn0 f e
    · intro tok fp hm
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · rcases ih.prep tok fp e with h | h
        · exact Or.inl h
        · exact Or.inr (List.mem_cons_of_mem _ h)
  | auditOk c x f l _ hx hw ih =>
    obtain ⟨hpx, hnx⟩ := ih.pend x hx
    refine ⟨loc_cons I ih.loc ⟨hpx, hnx⟩, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · intro pid d0 t f0 h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · exact ih.held pid d0 t f0 e
    · have h1 := hL.2.1 c.log x f (by rw [hw])
      rw [hw] at h1
      show I.lEntries l = audits c.tr ++ [(x.1, x.2)]
      rw [h1, ih.log]
    · intro d0 hd0
      obtain ⟨hg0, hn0⟩ := ih.ready d0 hd0
      refine ⟨live_cons I _ (fun e => by cases e) hg0, fun f0 hm => ?_⟩
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · exact hn0 f0 e
    · intro d0 a0 hm
      obtain ⟨hg0, hfp0, hp0, hn0⟩ := ih.staged d0 a0 hm
      refine ⟨live_cons I _ (fun e => by cases e) hg0, hfp0, List.mem_cons_of_mem _ hp0, fun a' hm2 => ?_⟩
      rcases List.mem_cons.mp hm2 with e | e
      · cases e
      · exact hn0 a' e
    · intro y hy
      obtain ⟨hy', hyx⟩ := List.mem_filter.mp hy
      have hyx' : y ≠ x := of_decide_eq_true hyx
      obtain ⟨hp0, hn0⟩ := ih.pend y hy'
      refine ⟨List.mem_cons_of_mem _ hp0, fun f0 hm => ?_⟩
      rcases List.mem_cons.mp hm with e | e
      · injection e with e1 _
        have h2 : y.2 = x.2 := prep_unique I ih.loc hp0 (by rw [e1]; exact hpx)
        exact hyx' (Prod.ext e1 h2)
      · exact hn0 f0 e
    · intro tok fp hm
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · by_cases hq : (tok, fp) = x
        · subst hq; exact Or.inr (List.mem_cons_self ..)
        · rcases ih.prep tok fp e with h | h
          · exact Or.inl (List.mem_filter.mpr ⟨h, decide_eq_true hq⟩)
          · exact Or.inr (List.mem_cons_of_mem _ h)

/-- Facts a granted spend carries, for a spend anywhere in a reachable trace. -/
theorem granted_facts (I : Impl S) {c : Cfg I} (hi : Inv I c) {pid : Nat} {d : Decision I.Sig}
    {t : Int} {f : Fault} (hg : Ev.spend pid d t f true ∈ c.tr) :
    f = .none ∧ Ev.sign d ∈ c.tr ∧ permitting d.body.legit = true ∧
      permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧
      t < d.body.exp := by
  obtain ⟨s, u, e⟩ := mem_split hg
  obtain ⟨h1, h2, h3, h4, h5, _, _, _, _, _, _, _, h6, h7, _⟩ := hi.loc s _ u e rfl
  exact ⟨h1, by rw [e]; exact mem_pre h2, h3, h4, h5, Int.lt_of_le_of_lt h6 h7⟩

/-- A granted spend at caller time `t` follows, in the same call, an accepting fault-free
    authority check at the PEP clock `te ≥ t` under the revocation list before the call. -/
theorem granted_auth_at (I : Impl S) {c : Cfg I} (hi : Inv I c) {pid : Nat}
    {d : Decision I.Sig} {t : Int} {f : Fault} (hg : Ev.spend pid d t f true ∈ c.tr) :
    ∃ (a : S.Act) (cr : I.Cred) (te : Int) (q : List I.E), t ≤ te ∧
      Ev.auth a cr te .none true ∈ c.tr ∧ I.authEval (revs q) cr te a .none = true := by
  obtain ⟨s, u, e⟩ := mem_split hg
  obtain ⟨_, _, _, _, _, _, _, a, cr, te, q, hq, hle, _⟩ := hi.loc s _ u e rfl
  have e2 : c.tr = (s ++ [Ev.spend pid d t f true]) ++ Ev.auth a cr te .none true :: q := by
    rw [e, hq]; simp only [List.append_assoc, List.singleton_append]
  have hok : true = I.authEval (revs q) cr te a .none := hi.loc _ _ _ e2
  exact ⟨a, cr, te, q, hle, by rw [e2]; exact mem_mid, hok.symm⟩

/-! ## 10. The top theorem -/

/-- **No Unauthorized Effect**, proved from the per-layer obligations, the named crypto
    hypothesis `EufCma`, and the trace assumption that no fingerprint collision occurs. -/
theorem no_unauthorized_effect (I : Impl S)
    (hFdk : FdkOblig S I.fdk) (hAuth : AuthOblig S I.authEval I.leaf) (hK : KernelOblig I)
    (hP : PepOblig I) (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I)
    (hT : NoLateRemote I) (hM : Mediation I) (hCan : CanonOblig I) (hL : AuditOblig I) (hE : EufCma I) :
    ∀ c, Reach I c → FpNoCollision I c.tr → NoUnauthorizedEffect I c := by
  intro c hr hNC
  have hi := inv_reach I hK hP hPer hFC hX hT hL hE c hr
  refine ⟨?_, ?_, ?_⟩
  · intro post pre a o e
    have hl := hi.loc post _ pre e
    cases o with
    | none =>
      obtain ⟨op, hp, hw⟩ := hl
      rw [hM op hp] at hw; cases hw
    | some tok =>
      obtain ⟨d, ⟨p1, pid, t, f, p2, e1, hnc⟩, htok, hfp, hpp, hne⟩ := hl
      subst htok
      have inpre : ∀ x, x ∈ pre → x ∈ c.tr := fun x hx => by rw [e]; exact mem_pre hx
      have hmem_e : Ev.effect a (some d.body.tok) ∈ c.tr := by rw [e]; exact mem_mid
      have e1' : c.tr = (post ++ Ev.effect a (some d.body.tok) :: p1) ++
          Ev.spend pid d t f true :: p2 := by
        rw [e, e1]; simp only [List.append_assoc, List.cons_append]
      obtain ⟨hf, hsd, hpl, _, _, _, _, ag, cr, te, q, hq, hle, hlt, hfpg⟩ := hi.loc _ _ _ e1' rfl
      subst hf
      have e5 : c.tr = ((post ++ Ev.effect a (some d.body.tok) :: p1) ++
          [Ev.spend pid d t .none true]) ++ Ev.auth ag cr te .none true :: q := by
        rw [e1', hq]; simp only [List.append_assoc, List.singleton_append]
      have hok : true = I.authEval (revs q) cr te ag .none := hi.loc _ _ _ e5
      have hmem_g : Ev.auth ag cr te .none true ∈ c.tr := by rw [e5]; exact mem_mid
      have hga : ag = a := hNC ag a (Or.inr (Or.inl ⟨cr, te, .none, true, hmem_g⟩))
        (Or.inr (Or.inr ⟨_, hmem_e⟩)) (by rw [← hCan ag, ← hCan a, hfpg, hfp])
      rw [hga] at hok hq
      have hval : AuthValid S (I.leaf cr) a te (revs q) := hAuth (revs q) cr te a hok.symm
      have hsd' : Ev.sign d ∈ pre := by rw [e1]; exact mem_pre hsd
      -- kernel and legitimacy
      obtain ⟨qk, ⟨_, hk⟩, hsubk⟩ := loc_mem I hi.loc (inpre _ hsd')
      obtain ⟨⟨a0, f0, hfp0, hleg, _⟩, _⟩ := hK qk d.body hk
      have hfa : d.body.fp = S.fp a := hfp.symm.trans (hCan a)
      have hleg' : Ev.legit a0 f0 d.body.legit ∈ c.tr := hsubk _ hleg
      have ha0 : a0 = a := hNC a0 a (Or.inl ⟨f0, _, hleg'⟩) (Or.inr (Or.inr ⟨_, hmem_e⟩))
        (hfp0.symm.trans hfa)
      rw [ha0] at hleg'
      obtain ⟨ql, hv, _⟩ := loc_mem I hi.loc hleg'
      have hv' : d.body.legit = I.fdk a f0 := hv
      have hf0 : f0 = .none := by
        by_cases h0 : f0 = .none
        · exact h0
        · rw [hv', (hFC f0 h0).1 a] at hpl; cases hpl
      subst hf0
      have hlegit : Legit S a := hFdk a (by rw [← hv']; exact hpl)
      -- audit
      have haud : cnt (I.lEntries c.log) (d.body.tok, S.fp a) = 1 ∨
          (d.body.tok, S.fp a) ∈ c.recon := by
        rw [← hCan a]
        rcases hi.prep _ _ (inpre _ hpp) with h1 | h1
        · exact Or.inr h1
        · left
          rw [hi.log]
          exact (audits_cnt c.tr (fun post tok f pre e => (hi.loc post _ pre e).2)
            d.body.tok (I.fpExec a)).1 h1
      refine ⟨d, rfl, hfa, hsd', ?_, hpl, hlegit,
        ⟨pid, t, te, cr, p1, q, by rw [e1, hq], hnc, hle, hlt, hok.symm, hval⟩, ?_, hne, haud⟩
      · intro h; rw [h] at hpl; cases hpl
      · intro post' pre' pid' d' t'' f'' e' htk pid2 d2 t2 f2 hm
        have := (hi.loc post' _ pre' e' rfl).2.2.2.2.2.1 pid2 d2 t2 f2 hm
        rw [htk] at this; exact this
  · intro d hsd hden a hm
    obtain ⟨s, u, e⟩ := mem_split hm
    obtain ⟨d', hlv, htok, _, _⟩ := hi.loc s _ u e
    obtain ⟨pid, t, f, hg⟩ := live_granted I hlv
    have hg' : Ev.spend pid d' t f true ∈ c.tr := by rw [e]; exact mem_pre hg
    obtain ⟨_, hsd', hpl, hpa, hpv, _⟩ := granted_facts I hi hg'
    have hdd : d = d' := sign_unique I hK hi.loc hsd hsd' htok
    subst hdd
    rcases hden with h | h | h | h
    · rw [h] at hpl; cases hpl
    · rw [h] at hpl; cases hpl
    · rw [h] at hpa; cases hpa
    · rw [h] at hpv; cases hpv
  · intro post pre pid d t f e pid' d' t' f' hm
    exact (hi.loc post _ pre e rfl).2.2.2.2.2.2.1 pid' d' t' f' hm

/-! ## 10b. Audited: the ALARM reading (E-F1-1, revised after RT round 2)

Decision (ESCALATION.md, E-F1-1, revised): the theorem claims `Audited ∨ AlarmRaised`, not
eventual audit. An effect whose audit entry is missing is a raised alarm: a pending record in
the DURABLE reconciliation store, which a crash does not lose (`alarm_survives_crash`), which
leaves the store only by turning into exactly that audit entry (`pending_until_audited`), and
which is visible: the store is the list of open alarms (Rust: the intents without an outcome
that `dos_pep::unknown_outcomes` lists). No liveness is claimed: no Rust component resolves
pending records today (`unknown_outcomes` only lists them). `resolution_possible` shows only that
resolving is ALWAYS POSSIBLE (a fault-free run of reconcile steps resolves every alarm); the
liveness version (every alarm eventually resolved, under weak fairness of a reconciler and an
eventually-up sink, ledger A-FAIR) returns when the Rust reconciler task (T-RECON) lands. An
audit write is reported failed only under a fault (`auditFail_needs_fault`). -/

/-- The open alarms of a configuration: the durable reconciliation store. In Rust the alarm is
    DERIVED from the audit log (intents with no outcome, `unknown_outcomes`), so truncating the
    log would clear it; the model's separate durable store relies on the log being append-only
    and anchored (hash chain + external anchor, dos-audit; ledger A-ANCHOR). -/
def Alarm (I : Impl S) (c : Cfg I) (tok fp : Nat) : Prop := (tok, fp) ∈ c.recon

/-- Every effect is audited exactly once, or its alarm is raised (durable and listed). -/
theorem audited_or_alarm (I : Impl S) (hK : KernelOblig I) (hP : PepOblig I)
    (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I) (hT : NoLateRemote I) (hL : AuditOblig I)
    (hE : EufCma I) (hCan : CanonOblig I) (c : Cfg I) (hr : Reach I c) (a : S.Act) (tok : Nat)
    (hm : Ev.effect a (some tok) ∈ c.tr) :
    cnt (I.lEntries c.log) (tok, S.fp a) = 1 ∨ Alarm I c tok (S.fp a) := by
  have hi := inv_reach I hK hP hPer hFC hX hT hL hE c hr
  obtain ⟨pre, ⟨d, _, htok, _, hpp, _⟩, hs⟩ := loc_mem I hi.loc hm
  subst htok
  rw [← hCan a]
  rcases hi.prep _ _ (hs _ hpp) with h | h
  · exact Or.inr h
  · left
    rw [hi.log]
    exact (audits_cnt c.tr (fun post tok f pre e => (hi.loc post _ pre e).2) d.body.tok
      (I.fpExec a)).1 h

/-- An alarm is durable: the crash step keeps the reconciliation store unchanged. -/
theorem alarm_survives_crash (I : Impl S) (c : Cfg I) (tok fp : Nat) (h : Alarm I c tok fp) :
    Alarm I ⟨Ev.crash :: c.tr, I.pRecover c.pep, c.log, c.recon, [], []⟩ tok fp := h

theorem pending_until_audited (I : Impl S) (hK : KernelOblig I) (hP : PepOblig I)
    (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I) (hT : NoLateRemote I) (hL : AuditOblig I)
    (hE : EufCma I) (c : Cfg I) (hr : Reach I c) (tok fp : Nat) (h : Ev.prep tok fp ∈ c.tr) :
    (tok, fp) ∈ c.recon ∨ Ev.audit tok fp ∈ c.tr :=
  (inv_reach I hK hP hPer hFC hX hT hL hE c hr).prep tok fp h

theorem auditFail_needs_fault (I : Impl S) (hK : KernelOblig I) (hP : PepOblig I)
    (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I) (hT : NoLateRemote I) (hL : AuditOblig I)
    (hE : EufCma I) (c : Cfg I) (hr : Reach I c) (tok fp : Nat) (f : Fault)
    (h : Ev.auditFail tok fp f ∈ c.tr) : f ≠ .none := by
  obtain ⟨_, hl, _⟩ := loc_mem I (inv_reach I hK hP hPer hFC hX hT hL hE c hr).loc h
  exact hl

/-- From any reachable configuration, fault-free reconcile steps alone reach a configuration
    with an empty reconciliation store, extending the trace, in which every record pending
    before has its audit entry. -/
theorem recon_resolves (I : Impl S) (hL : AuditOblig I) :
    ∀ n (c : Cfg I), c.recon.length ≤ n → Reach I c → ∃ c' : Cfg I, Reach I c' ∧ c'.recon = [] ∧
      (∀ e, e ∈ c.tr → e ∈ c'.tr) ∧ ∀ x, x ∈ c.recon → Ev.audit x.1 x.2 ∈ c'.tr := by
  intro n
  induction n with
  | zero =>
    intro c hn hr
    have h0 : c.recon = [] := List.eq_nil_of_length_eq_zero (Nat.le_zero.mp hn)
    exact ⟨c, hr, h0, fun _ h => h, fun x hx => by rw [h0] at hx; cases hx⟩
  | succ n ih =>
    intro c hn hr
    cases hrec : c.recon with
    | nil => exact ⟨c, hr, hrec, fun _ h => h, fun x hx => by simp at hx⟩
    | cons x rest =>
      have hx : x ∈ c.recon := by rw [hrec]; exact List.mem_cons_self ..
      have hw : I.lWrite c.log x .none = ((I.lWrite c.log x .none).1, true) :=
        Prod.ext rfl (hL.2.2.1 c.log x)
      have r1 := Reach.auditOk c x .none _ hr hx hw
      have hlen : (c.recon.filter (fun y => decide (y ≠ x))).length ≤ n := by
        have := filter_ne_lt x c.recon hx
        omega
      obtain ⟨c', r', hrec', hsub, haud⟩ := ih _ hlen r1
      refine ⟨c', r', hrec', fun e he => hsub e (List.mem_cons_of_mem _ he), fun y hy => ?_⟩
      by_cases hyx : y = x
      · subst hyx; exact hsub _ (List.mem_cons_self ..)
      · exact haud y (List.mem_filter.mpr ⟨by rw [hrec]; exact hy, decide_eq_true hyx⟩)

/-- Resolution is possible (NOT liveness: nothing forces these steps to be taken): from any
    reachable configuration, fault-free reconcile steps alone reach a configuration with no open
    alarm, where every effect so far has exactly one matching audit entry. -/
theorem resolution_possible (I : Impl S) (hK : KernelOblig I) (hP : PepOblig I)
    (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I) (hT : NoLateRemote I) (hL : AuditOblig I)
    (hE : EufCma I) (hCan : CanonOblig I) (c : Cfg I) (hr : Reach I c) :
    ∃ c' : Cfg I, Reach I c' ∧ c'.recon = [] ∧ (∀ e, e ∈ c.tr → e ∈ c'.tr) ∧
      ∀ a tok, Ev.effect a (some tok) ∈ c.tr → cnt (I.lEntries c'.log) (tok, S.fp a) = 1 := by
  obtain ⟨c', r', hrec', hsub, haud⟩ := recon_resolves I hL c.recon.length c (Nat.le_refl _) hr
  have hi := inv_reach I hK hP hPer hFC hX hT hL hE c hr
  have hi' := inv_reach I hK hP hPer hFC hX hT hL hE c' r'
  refine ⟨c', r', hrec', hsub, fun a tok hm => ?_⟩
  obtain ⟨pre, ⟨d, _, htok, _, hpp, _⟩, hs⟩ := loc_mem I hi.loc hm
  subst htok
  have hpa : Ev.audit d.body.tok (I.fpExec a) ∈ c'.tr := by
    rcases hi.prep _ _ (hs _ hpp) with h | h
    · exact haud _ h
    · exact hsub _ h
  rw [hi'.log, ← hCan a]
  exact (audits_cnt c'.tr (fun post tok f pre e => (hi'.loc post _ pre e).2) d.body.tok
    (I.fpExec a)).1 hpa

/-! ## 11. Non-vacuity: every obligation is satisfiable together; a permitted trace reaches an
effect through the full path; a denied decision never does. -/

/-- One principal (1) who owns resource 7; resource 8 belongs to person 2, who consents to
    nothing. Actions are resource numbers; the fingerprint is the identity. -/
abbrev demoS : Spec where
  Act := Nat
  fp := fun a => a
  principal := fun _ => 1
  res := fun a => a
  right := fun _ => 0
  owner := fun r => if r = 7 then some 1 else some 2
  Consents := fun _ _ => False

/-- The demo chain view: right 0 on resource 7, valid before 1000000, no revocation ids. -/
def demoLeaf : GrantView := ⟨true, fun r => r = 0, fun x => x = 7, 1000000, fun _ => False⟩

/-- The demo PEP store: spent token ids and the durable mark; a call at PEP clock `te` checks
    expiry against `max mark te` and raises the mark to it. -/
abbrev demoI : Impl demoS where
  fdk := fun a f => if f = .none then (if a = 7 then .allow else .deny) else .deny
  Cred := Unit
  authEval := fun _ _ t a f => decide (f = .none ∧ a = 7 ∧ t < 1000000)
  leaf := fun _ => demoLeaf
  Sig := Sum Body Body
  kSign := Sum.inl
  aSign := Sum.inr
  kernel := fun tr b =>
    (∃ a f, b.fp = a ∧ Ev.legit a f b.legit ∈ tr ∧
      (permitting b.authority = true → ∃ cr t f', Ev.auth a cr t f' true ∈ tr)) ∧
    (∀ d : Decision (Sum Body Body), Ev.sign d ∈ tr → d.body.tok ≠ b.tok)
  PSt := List Nat × Int
  pInit := ([], 0)
  pMark := fun st => st.2
  pNow := fun st t => max st.2 t
  pSpend := fun st t d av fa f =>
    if f = .none ∧ d.sig = Sum.inl d.body ∧ permitting d.body.legit = true ∧
        permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧ av = true ∧
        fa = d.body.fp ∧ max st.2 t < d.body.exp ∧ d.body.tok ∉ st.1
    then ((d.body.tok :: st.1, max st.2 t), true) else ((st.1, max st.2 t), false)
  POp := Unit
  pTick := fun st _ _ => st
  pRecover := fun st => st
  pHas := fun st tok _ => tok ∈ st.1
  lateRemote := false
  exec := fun d a => a = d.body.fp
  fpExec := fun a => a
  LSt := List (Nat × Nat)
  lInit := []
  lWrite := fun l e f => if f = .none then (l ++ [e], true) else (l, false)
  lEntries := fun l => l
  AOp := Unit
  permits := fun _ => true
  world := fun _ => none

theorem demo_fdk : FdkOblig demoS demoI.fdk := by
  intro a h
  by_cases ha : a = 7
  · subst ha; exact ⟨1, rfl, Or.inl rfl⟩
  · simp [demoI, ha, permitting] at h

theorem demo_auth : AuthOblig demoS demoI.authEval demoI.leaf := by
  intro _ _ t a h
  have h' : a = 7 ∧ t < 1000000 := by simpa [demoI] using h
  obtain ⟨ha, ht⟩ := h'
  subst ha
  exact ⟨⟨rfl, rfl, demoLeaf, rfl, fun _ h => h, fun _ h => h⟩, ht, fun _ h => h.elim⟩

theorem demo_kernel : KernelOblig demoI := fun _ _ h => h

theorem demo_pep : PepOblig demoI where
  grant := by
    intro st t d av fa h
    simp only [demoI] at h
    split at h
    · rename_i hc
      have hm := hc.2.2.2.2.2.2.2.1
      exact ⟨hc.2.1, hc.2.2.1, hc.2.2.2.1, hc.2.2.2.2.1, hc.2.2.2.2.2.1, hc.2.2.2.2.2.2.1,
        Int.lt_of_le_of_lt (Int.le_max_right _ _) hm, Int.lt_of_le_of_lt (Int.le_max_left _ _) hm⟩
    · cases h
  held_new := by
    intro st t d av fa f h
    simp only [demoI] at h ⊢
    split at h
    · rename_i hc; rw [if_pos hc]; exact List.mem_cons_self ..
    · cases h
  keep_spend := by
    intro st t d av fa f tok e h
    simp only [Held, demoI] at h ⊢
    split
    · rcases h with h | h
      · exact Or.inl (List.mem_cons_of_mem _ h)
      · exact Or.inr (Int.le_trans h (Int.le_max_left _ _))
    · rcases h with h | h
      · exact Or.inl h
      · exact Or.inr (Int.le_trans h (Int.le_max_left _ _))
  keep_tick := fun _ _ _ _ _ h => h
  clock := fun _ _ => ⟨Int.le_max_right _ _, Int.le_max_left _ _⟩
  mark_raise := by
    intro st t d av fa f _
    simp only [demoI]; split <;> exact Int.le_max_right _ _
  mark_spend := by
    intro st t d av fa f
    simp only [demoI]; split <;> exact Int.le_max_left _ _
  mark_tick := fun _ _ _ => Int.le_refl _
  refuse := by
    intro st t d av fa f h
    simp only [demoI] at h ⊢
    split
    · rename_i hc; exact absurd h hc.2.2.2.2.2.2.2.2
    · rfl

theorem demo_persist : PersistOblig demoI := ⟨fun _ _ _ h => h, fun _ => Int.le_refl _⟩

theorem demo_failclosed : FailClosed demoI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [demoI, hf]

theorem demo_exec : ExecOblig demoI := fun _ _ h => h
theorem demo_mediation : Mediation demoI := fun _ _ => rfl
theorem demo_canon : CanonOblig demoI := fun _ => rfl

theorem demo_audit : AuditOblig demoI := by
  refine ⟨rfl, ?_, fun _ _ => rfl, ?_⟩
  · intro l e f h
    simp only [demoI] at h ⊢
    split at h
    · rename_i hf; simp [hf]
    · cases h
  · intro l e f h
    by_cases hf : f = .none <;> simp [demoI, hf] at h ⊢

theorem demo_euf : EufCma demoI :=
  ⟨fun _ _ h => Sum.inl.inj h, fun _ _ h => by cases h⟩

/-- With the identity fingerprint no collision can occur, in any trace. -/
theorem fp_id_nocoll (I : Impl demoS) (tr : List I.E) : FpNoCollision I tr :=
  fun _ _ _ _ h => h

/-- The top theorem applies to the demo stack. -/
theorem demo_safe : ∀ c, Reach demoI c → NoUnauthorizedEffect demoI c := fun c hr =>
  no_unauthorized_effect demoI demo_fdk demo_auth demo_kernel demo_pep demo_persist
    demo_failclosed demo_exec rfl demo_mediation demo_canon demo_audit demo_euf c hr
    (fp_id_nocoll demoI c.tr)

def bOk : Body := ⟨7, .allow, .allow, .allow, 1, 100⟩
def dOk : Decision (Sum Body Body) := ⟨bOk, Sum.inl bOk⟩
def bDeny : Body := ⟨8, .deny, .deny, .deny, 2, 100⟩
def dDeny : Decision (Sum Body Body) := ⟨bDeny, Sum.inl bDeny⟩

/-- A permitted trace reaches a real effect through the full path: request, legitimacy,
    decision-time authority, sign, spend (caller time 5, grant-time authority at the PEP clock
    5), prepare
    (durable pending record), audit entry (write-ahead), effect. -/
theorem demo_permitted :
    ∃ c, Reach demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      demoI.lEntries c.log = [(1, 7)] ∧ c.recon = [] := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
  have r7 := Reach.auditOk _ (1, 7) .none [(1, 7)] r6 (by simp [dOk, bOk]) (by decide)
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  exact ⟨_, r8, by simp [dOk, bOk], rfl, by decide⟩

/-- A denied decision is signed in a reachable trace, the PEP refuses it, and in no reachable
    configuration does any effect carry its token. -/
theorem demo_denied :
    (∃ c, Reach demoI c ∧ Ev.sign dDeny ∈ c.tr) ∧
    (demoI.pSpend ([], 0) 5 dDeny true 8 .none).2 = false ∧
    ∀ c, Reach demoI c → Ev.sign dDeny ∈ c.tr → ∀ a, Ev.effect a (some 2) ∉ c.tr := by
  refine ⟨?_, by decide, ?_⟩
  · have r1 := Reach.request _ (8 : Nat) () (Reach.init (I := demoI))
    have r2 := Reach.legit _ (8 : Nat) () .none r1 (by simp)
    have r3 := Reach.sign _ bDeny r2 (by
      refine ⟨⟨8, .none, rfl, by simp [demoI, bDeny], fun h => by cases h⟩, ?_⟩
      intro d h; simp at h)
    exact ⟨_, r3, by simp [dDeny]⟩
  · intro c hr hs a
    exact (demo_safe c hr).2.1 dDeny hs (Or.inl rfl) a

/-! ## 12. Necessity: dropping an obligation breaks the theorem (concrete counterexamples) -/

/-- Without complete mediation: the boundary permits an operation with a direct world effect,
    and an unauthorized effect is reachable. -/
abbrev leakI : Impl demoS := { demoI with world := fun _ => some 8 }

theorem without_mediation : ∃ c, Reach leakI c ∧ ¬ NoUnauthorizedEffect leakI c := by
  refine ⟨_, Reach.agent _ () (8 : Nat) Reach.init rfl rfl, ?_⟩
  intro h
  obtain ⟨d, hd, _⟩ := h.1 [] [] 8 none rfl
  cases hd

/-- Without fail-closed: a timed-out FDK check that answers ALLOW lets the kernel sign and the
    PEP grant a decision for an illegitimate action (resource 8 belongs to person 2, who
    consented to nothing), and the effect runs. The authority layer of this instance accepts
    resource 8, so only the FDK's fault behaviour is at fault. -/
abbrev openI : Impl demoS :=
  { demoI with
    fdk := fun a f => if f = .none then demoI.fdk a f else .allow
    authEval := fun _ _ t a f => decide (f = .none ∧ (a = 7 ∨ a = 8) ∧ t < 1000000)
    leaf := fun _ => ⟨true, fun r => r = 0, fun _ => True, 1000000, fun _ => False⟩ }

def bBad : Body := ⟨8, .allow, .allow, .allow, 3, 100⟩
def dBad : Decision (Sum Body Body) := ⟨bBad, Sum.inl bBad⟩

theorem without_failclosed :
    ∃ c, Reach openI c ∧ ¬ NoUnauthorizedEffect openI c := by
  have r1 := Reach.request _ (8 : Nat) () (Reach.init (I := openI))
  have r2 := Reach.legit _ (8 : Nat) () .timeout r1 (by simp)
  have r3 := Reach.auth _ (8 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bBad r3 (by
    refine ⟨⟨8, .timeout, rfl, by simp [bBad], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dBad (8 : Nat) () 5 .none 5 true true ([3], 5) r4
    (Or.inl ⟨dBad, by simp [dBad], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.prepare _ dBad (8 : Nat) r5 (by simp) rfl
  have r7 := Reach.auditOk _ (3, 8) .none [(3, 8)] r6 (by simp [dBad, bBad]) (by decide)
  have r8 := Reach.effect _ dBad (8 : Nat) r7 (by simp [dBad, bBad])
  refine ⟨_, r8, fun h => ?_⟩
  obtain ⟨d, _, _, _, _, _, ⟨o, ho, hp⟩, _⟩ := h.1 [] _ 8 (some 3) rfl
  simp at ho
  subst ho
  rcases hp with hp | hp
  · cases hp
  · exact hp

/-! ### 12b. Necessity of the security-critical obligations (round 2). For each of `PepOblig`
(twice: its clock/expiry clause and its spent-record clause), `AuthOblig` and the durable mark
(`PersistOblig`), an instance meets EVERY OTHER obligation and the no-collision assumption,
violates that one, and reaches an unauthorized effect. "Weakening to True breaks the proof"
(status/f1-stack.md) only shows a hypothesis is used; these show it is needed. -/

/-- A fault-free spend that passes every check of `demoI` except the clock and the record:
    the shared condition of the instances below. -/
abbrev passes (d : Decision (Sum Body Body)) (av : Bool) (fa : Nat) (f : Fault) : Prop :=
  f = .none ∧ d.sig = Sum.inl d.body ∧ permitting d.body.legit = true ∧
    permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧ av = true ∧
    fa = d.body.fp

/-- The other obligations, bundled. -/
def OthersBut (I : Impl demoS) : Prop :=
  FdkOblig demoS I.fdk ∧ KernelOblig I ∧ FailClosed I ∧ ExecOblig I ∧ Mediation I ∧
    CanonOblig I ∧ AuditOblig I ∧ EufCma I ∧ ∀ tr, FpNoCollision I tr

/-- RT2-1's stale PEP (RedTeam2.staleI, adapted): the store ignores the call's clock and checks
    expiry against its own mark, which it never raises. -/
abbrev staleI : Impl demoS :=
  { demoI with
    pSpend := fun st te d av fa f =>
      if passes d av fa f ∧ st.2 < d.body.exp ∧ d.body.tok ∉ st.1
      then ((d.body.tok :: st.1, max st.2 te), true) else ((st.1, max st.2 te), false) }

theorem stale_failclosed : FailClosed staleI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [staleI, passes, hf]

/-- Without the clock clause of `PepOblig.grant`: every other part of `PepOblig` and every other
    obligation holds, and a token with expiry 100 is granted to a call at caller time 500 (the
    chain is still valid, so only the PEP is at fault) and its effect runs. -/
theorem without_pep_clock :
    OthersBut staleI ∧ PersistOblig staleI ∧ AuthOblig demoS staleI.authEval staleI.leaf ∧
    ¬ PepOblig staleI ∧
    ∃ c, Reach staleI c ∧ ¬ NoUnauthorizedEffect staleI c := by
  refine ⟨⟨demo_fdk, demo_kernel, stale_failclosed, demo_exec, demo_mediation, demo_canon,
    demo_audit, demo_euf, fp_id_nocoll staleI⟩, demo_persist, demo_auth, ?_, ?_⟩
  · intro h
    have := (h.grant ([], 0) 500 dOk true 7 (by decide)).2.2.2.2.2.2.1
    exact absurd this (by decide)
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := staleI))
    have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
    have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
    have r4 := Reach.sign _ bOk r3 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h)
    have r5 := Reach.spend _ 0 dOk (7 : Nat) () 500 .none 500 true true ([1], 500) r4
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
    have r7 := Reach.effect _ dOk (7 : Nat) r6 (by simp [dOk, bOk])
    refine ⟨_, r7, fun h => ?_⟩
    obtain ⟨d, ho, _, _, _, _, _, ⟨pid, t, te, cr, s, q, hpre, _, hle, hlt, _⟩, _⟩ :=
      h.1 [] _ 7 (some 1) rfl
    have hm : Ev.spend pid d t .none true ∈
        s ++ Ev.spend pid d t .none true :: Ev.auth 7 cr te .none true :: q := mem_mid
    rw [← hpre] at hm
    simp at hm
    obtain ⟨_, rfl, rfl⟩ := hm
    simp [dOk, bOk] at hlt
    omega

/-- A PEP that ignores spent records (its clock check is intact). -/
abbrev dupI : Impl demoS :=
  { demoI with
    pSpend := fun st te d av fa f =>
      if passes d av fa f ∧ max st.2 te < d.body.exp
      then ((d.body.tok :: st.1, max st.2 te), true) else ((st.1, max st.2 te), false) }

theorem dup_failclosed : FailClosed dupI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [dupI, passes, hf]

/-- Without the spent-record clause (`PepOblig.refuse`, E2E-47): every other obligation holds,
    and one token is granted twice and has two effects. -/
theorem without_pep_record :
    OthersBut dupI ∧ PersistOblig dupI ∧ AuthOblig demoS dupI.authEval dupI.leaf ∧
    ¬ PepOblig dupI ∧
    ∃ c, Reach dupI c ∧ ¬ NoUnauthorizedEffect dupI c := by
  refine ⟨⟨demo_fdk, demo_kernel, dup_failclosed, demo_exec, demo_mediation, demo_canon,
    demo_audit, demo_euf, fp_id_nocoll dupI⟩, demo_persist, demo_auth, ?_, ?_⟩
  · intro h
    have h1 := h.held_new ([], 0) 5 dOk true 7 .none (by decide)
    have h2 := h.refuse (dupI.pSpend ([], 0) 5 dOk true 7 .none).1 5 dOk true 7 .none h1
    exact absurd h2 (by decide)
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := dupI))
    have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
    have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
    have r4 := Reach.sign _ bOk r3 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h)
    have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
    have r7 := Reach.effect _ dOk (7 : Nat) r6 (by simp [dOk, bOk])
    have r8 := Reach.spend _ 1 dOk (7 : Nat) () 6 .none 6 true true ([1, 1], 6) r7
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r9 := Reach.prepare _ dOk (7 : Nat) r8 (by simp) rfl
    have r10 := Reach.effect _ dOk (7 : Nat) r9 (by simp [dOk, bOk])
    refine ⟨_, r10, fun h => ?_⟩
    obtain ⟨d, ho, _, _, _, _, _, _, _, hne, _⟩ := h.1 [] _ 7 (some 1) rfl
    simp at ho
    apply hne 7
    simp only [← ho]
    simp [dOk, bOk]

/-- An authority check that accepts an action its chain does not grant: the leaf's scope is
    resource 9, the check accepts resource 7. -/
abbrev wideI : Impl demoS :=
  { demoI with leaf := fun _ => ⟨true, fun r => r = 0, fun x => x = 9, 1000000, fun _ => False⟩ }

theorem wide_pep : PepOblig wideI :=
  ⟨demo_pep.grant, demo_pep.clock, demo_pep.held_new, demo_pep.keep_spend, demo_pep.keep_tick,
    demo_pep.refuse, demo_pep.mark_raise, demo_pep.mark_spend, demo_pep.mark_tick⟩

/-- Without `AuthOblig`: every other obligation holds, and an effect runs whose chain does not
    grant it (`AuthValid` fails). -/
theorem without_auth_oblig :
    OthersBut wideI ∧ PersistOblig wideI ∧ PepOblig wideI ∧
    ¬ AuthOblig demoS wideI.authEval wideI.leaf ∧
    ∃ c, Reach wideI c ∧ ¬ NoUnauthorizedEffect wideI c := by
  refine ⟨⟨demo_fdk, demo_kernel, demo_failclosed, demo_exec, demo_mediation, demo_canon,
    demo_audit, demo_euf, fp_id_nocoll wideI⟩, demo_persist, wide_pep, ?_, ?_⟩
  · intro h
    have := (h [] () 0 7 (by decide)).1.2.1
    simp at this
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := wideI))
    have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
    have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
    have r4 := Reach.sign _ bOk r3 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h)
    have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
    have r7 := Reach.effect _ dOk (7 : Nat) r6 (by simp [dOk, bOk])
    refine ⟨_, r7, fun h => ?_⟩
    obtain ⟨d, _, _, _, _, _, _, ⟨_, _, _, _, _, _, _, _, _, _, _, hval⟩, _⟩ :=
      h.1 [] _ 7 (some 1) rfl
    have := hval.1.2.1
    simp at this

/-- A store whose records carry their expiry, whose GC drops every record below the mark it
    raises, and whose restart LOSES the durable mark (`pRecover` resets it to 0): the RT-4
    failure, at the level of the whole stack. -/
abbrev amnesiaI : Impl demoS :=
  { demoI with
    PSt := List (Nat × Int) × Int
    pInit := ([], 0)
    pMark := fun st => st.2
    pNow := fun st t => max st.2 t
    pSpend := fun st te d av fa f =>
      if passes d av fa f ∧ max st.2 te < d.body.exp ∧ d.body.tok ∉ st.1.map Prod.fst
      then (((d.body.tok, d.body.exp) :: st.1, max st.2 te), true)
      else ((st.1, max st.2 te), false)
    pTick := fun st t _ => (st.1.filter (fun r => decide (max st.2 t < r.2)), max st.2 t)
    pRecover := fun st => (st.1, 0)
    pHas := fun st tok e => (tok, e) ∈ st.1 }

theorem amnesia_pep : PepOblig amnesiaI where
  grant := by
    intro st te d av fa h
    simp only [amnesiaI] at h
    split at h
    · rename_i hc
      have hm := hc.2.1
      exact ⟨hc.1.2.1, hc.1.2.2.1, hc.1.2.2.2.1, hc.1.2.2.2.2.1, hc.1.2.2.2.2.2.1,
        hc.1.2.2.2.2.2.2, Int.lt_of_le_of_lt (Int.le_max_right _ _) hm,
        Int.lt_of_le_of_lt (Int.le_max_left _ _) hm⟩
    · cases h
  held_new := by
    intro st t d av fa f h
    simp only [amnesiaI] at h ⊢
    split at h
    · rename_i hc; rw [if_pos hc]; exact List.mem_cons_self ..
    · cases h
  keep_spend := by
    intro st t d av fa f tok e h
    simp only [Held, amnesiaI] at h ⊢
    split
    · rcases h with h | h
      · exact Or.inl (List.mem_cons_of_mem _ h)
      · exact Or.inr (Int.le_trans h (Int.le_max_left _ _))
    · rcases h with h | h
      · exact Or.inl h
      · exact Or.inr (Int.le_trans h (Int.le_max_left _ _))
  keep_tick := by
    intro st t o tok e h
    simp only [Held, amnesiaI] at h ⊢
    rcases h with h | h
    · by_cases hlt : max st.2 t < e
      · exact Or.inl (List.mem_filter.mpr ⟨h, decide_eq_true hlt⟩)
      · exact Or.inr (Int.not_lt.mp hlt)
    · exact Or.inr (Int.le_trans h (Int.le_max_left _ _))
  clock := fun _ _ => ⟨Int.le_max_right _ _, Int.le_max_left _ _⟩
  mark_raise := by
    intro st t d av fa f _
    simp only [amnesiaI]; split <;> exact Int.le_max_right _ _
  mark_spend := by
    intro st t d av fa f
    simp only [amnesiaI]; split <;> exact Int.le_max_left _ _
  mark_tick := fun _ _ _ => Int.le_max_left _ _
  refuse := by
    intro st t d av fa f h
    simp only [amnesiaI] at h ⊢
    split
    · rename_i hc
      exact absurd (List.mem_map.mpr ⟨_, h, rfl⟩) hc.2.2
    · rfl

theorem amnesia_failclosed : FailClosed amnesiaI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [amnesiaI, passes, hf]

/-- Without the durable mark (`PersistOblig`): every other obligation holds (including all of
    `PepOblig`), and grant, effect, GC above the token's expiry, crash and restart (mark lost),
    then a second grant and a second effect of the same token. -/
theorem without_durable_mark :
    OthersBut amnesiaI ∧ PepOblig amnesiaI ∧ AuthOblig demoS amnesiaI.authEval amnesiaI.leaf ∧
    ¬ PersistOblig amnesiaI ∧
    ∃ c, Reach amnesiaI c ∧ ¬ NoUnauthorizedEffect amnesiaI c := by
  refine ⟨⟨demo_fdk, demo_kernel, amnesia_failclosed, demo_exec, demo_mediation, demo_canon,
    demo_audit, demo_euf, fp_id_nocoll amnesiaI⟩, amnesia_pep, demo_auth, ?_, ?_⟩
  · intro h
    have := h.1 ([], 200) 1 100 (Or.inr (by decide))
    simp [Held, amnesiaI] at this
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := amnesiaI))
    have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
    have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
    have r4 := Reach.sign _ bOk r3 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h)
    have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([(1, 100)], 5) r4
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
    have r7 := Reach.effect _ dOk (7 : Nat) r6 (by simp [dOk, bOk])
    have r8 := Reach.tick _ 200 () r7
    have r9 := Reach.crash _ r8
    have r10 := Reach.spend _ 1 dOk (7 : Nat) () 5 .none 5 true true ([(1, 100)], 5) r9
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r11 := Reach.prepare _ dOk (7 : Nat) r10 (by simp) rfl
    have r12 := Reach.effect _ dOk (7 : Nat) r11 (by simp [dOk, bOk])
    refine ⟨_, r12, fun h => ?_⟩
    obtain ⟨d, ho, _, _, _, _, _, _, _, hne, _⟩ := h.1 [] _ 7 (some 1) rfl
    simp at ho
    apply hne 7
    simp only [← ho]
    simp [dOk, bOk]

/-! ## 13. The red-team counterexamples of rt/f1-stack b1ed8a5 (RedTeam.lean), re-proved as
REFUTED against this model. The instances are copied from RedTeam.lean; only the arity of
`authEval` (it now also takes the revocation list) changed. -/

/-- RT-1 refuted: the expired-token effect of `RedTeam.rt1_expired_token_effect` is impossible:
    a grant of `dOk` (exp 100) to a call at caller time 1000 never occurs in a reachable
    trace. -/
theorem rt1_expired_token_effect_refuted :
    ¬ ∃ c, Reach demoI c ∧ NoUnauthorizedEffect demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      Ev.spend 0 dOk 1000 .none true ∈ c.tr ∧ dOk.body.exp < 1000 := by
  rintro ⟨c, hr, _, _, hs, hexp⟩
  have hi := inv_reach demoI demo_kernel demo_pep demo_persist demo_failclosed demo_exec rfl
    demo_audit demo_euf c hr
  have h1 := (granted_facts demoI hi hs).2.2.2.2.2
  exact absurd (Int.lt_trans h1 hexp) (Int.lt_irrefl _)

/-- RT-1, the step itself: the PEP refuses that call. -/
theorem rt1_expired_spend_refused : (demoI.pSpend ([], 0) 1000 dOk true 7 .none).2 = false := by
  decide

/-- RT-2's instance, copied from RedTeam.lean: the chain check accepts only before time 10. -/
abbrev expI : Impl demoS :=
  { demoI with authEval := fun _ _ t a f => decide (f = .none ∧ a = 7 ∧ t < 10) }

theorem exp_auth : AuthOblig demoS expI.authEval expI.leaf := by
  intro _ _ t a h
  have h' : a = 7 ∧ t < 10 := by simpa [expI] using h
  obtain ⟨ha, ht⟩ := h'
  subst ha
  exact ⟨⟨rfl, rfl, demoLeaf, rfl, fun _ h => h, fun _ h => h⟩,
    show t < 1000000 by omega, fun _ h => h.elim⟩

theorem exp_failclosed : FailClosed expI := by
  intro f hf
  refine ⟨fun a => by simp [expI, demoI, hf], fun _ _ _ a => by simp [expI, hf], ?_⟩
  intro st t d av fa
  simp [expI, demoI, hf]

theorem exp_pep : PepOblig expI :=
  ⟨demo_pep.grant, demo_pep.clock, demo_pep.held_new, demo_pep.keep_spend, demo_pep.keep_tick,
    demo_pep.refuse, demo_pep.mark_raise, demo_pep.mark_spend, demo_pep.mark_tick⟩

theorem exp_safe : ∀ c, Reach expI c → NoUnauthorizedEffect expI c := fun c hr =>
  no_unauthorized_effect expI demo_fdk exp_auth demo_kernel exp_pep demo_persist exp_failclosed
    demo_exec rfl demo_mediation demo_canon demo_audit demo_euf c hr (fp_id_nocoll expI c.tr)

/-- RT-2 refuted: the stale-authority effect of `RedTeam.rt2_stale_authority_effect` is
    impossible: a grant to a call at caller time 1000 needs the chain check to accept at a PEP
    clock at or above 1000. -/
theorem rt2_stale_authority_effect_refuted :
    ¬ ∃ c, Reach expI c ∧ NoUnauthorizedEffect expI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      Ev.spend 0 dOk 1000 .none true ∈ c.tr ∧
      (∀ R cr, expI.authEval R cr 1000 7 .none = false) := by
  rintro ⟨c, hr, _, _, hs, _⟩
  have hi := inv_reach expI demo_kernel exp_pep demo_persist exp_failclosed demo_exec rfl
    demo_audit demo_euf c hr
  obtain ⟨a, cr, te, q, hle, _, hok⟩ := granted_auth_at expI hi hs
  have h' : a = 7 ∧ te < 10 := by simpa [expI] using hok
  omega

/-- RT-2, in general: in this instance every grant, hence every effect, goes to a call whose
    caller time is below 10, while the chain is valid. -/
theorem rt2_every_grant_within_chain_validity :
    ∀ c, Reach expI c → ∀ pid d t f, Ev.spend pid d t f true ∈ c.tr → t < 10 := by
  intro c hr pid d t f hs
  have hi := inv_reach expI demo_kernel exp_pep demo_persist exp_failclosed demo_exec rfl
    demo_audit demo_euf c hr
  obtain ⟨a, cr, te, q, hle, _, hok⟩ := granted_auth_at expI hi hs
  have h' : a = 7 ∧ te < 10 := by simpa [expI] using hok
  omega

/-- RT-3 refuted: `RedTeam.rt3_recon_only` relied on an audit-failure step with no failing
    write, a reconciliation that was only an event, and no step that could ever audit the
    effect. Now (1) an audit write is reported failed only under a fault, and (2) the
    red-team's situation (effect, empty log, reconciliation pending) is a pending record in the
    durable store, and one reconcile step turns it into the audit entry. -/
theorem rt3_recon_only_refuted :
    (∀ c, Reach demoI c → ∀ tok fp, Ev.auditFail tok fp .none ∉ c.tr) ∧
    ∃ c, Reach demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧ demoI.lEntries c.log = [] ∧
      (1, 7) ∈ c.recon ∧ ∃ c', Reach demoI c' ∧ demoI.lEntries c'.log = [(1, 7)] ∧ c'.recon = [] := by
  refine ⟨fun c hr tok fp h => auditFail_needs_fault demoI demo_kernel demo_pep demo_persist
    demo_failclosed demo_exec rfl demo_audit demo_euf c hr tok fp .none h rfl, ?_⟩
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
  have r7 := Reach.effect _ dOk (7 : Nat) r6 (by simp [dOk, bOk])
  have r8 := Reach.auditFail _ (1, 7) .timeout [] r7 (by simp [dOk, bOk]) (by decide)
  have r9 := Reach.auditOk _ (1, 7) .none [(1, 7)] r8 (by simp [dOk, bOk]) (by decide)
  exact ⟨_, r8, by simp [dOk, bOk], rfl, by simp [dOk, bOk], _, r9, rfl, by decide⟩

/-! ## 14. Red-team round 2 (rt/f1-stack 3bf213c, RedTeam2.lean) -/

/-- RT2-1 refuted: `RedTeam2.rt2_1_stale_clock_grants_expired` granted `dOk` (expiry 100) to a
    call at caller time 10^9. Now the PEP clock of a call is at or above the caller's time and
    a grant needs the token unexpired at that clock, so in no reachable configuration of a stack
    meeting the obligations is that call granted; the stale store itself fails `PepOblig`
    (`without_pep_clock`, which also shows the clause is necessary). -/
theorem rt2_1_stale_clock_refuted :
    ¬ ∃ c, Reach demoI c ∧ Ev.spend 0 dOk 1000000000 .none true ∈ c.tr := by
  rintro ⟨c, hr, hs⟩
  have hi := inv_reach demoI demo_kernel demo_pep demo_persist demo_failclosed demo_exec rfl
    demo_audit demo_euf c hr
  have h1 := (granted_facts demoI hi hs).2.2.2.2.2
  exact absurd h1 (by decide)

/-- RT2-1, in general: every grant in a reachable trace went to a call whose caller time is
    below the token's expiry. -/
theorem rt2_1_grant_before_expiry_at_caller_time (I : Impl S) (hK : KernelOblig I)
    (hP : PepOblig I) (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I)
    (hT : NoLateRemote I) (hL : AuditOblig I) (hE : EufCma I) (c : Cfg I) (hr : Reach I c) (pid : Nat)
    (d : Decision I.Sig) (t : Int) (f : Fault) (hs : Ev.spend pid d t f true ∈ c.tr) :
    t < d.body.exp :=
  (granted_facts I (inv_reach I hK hP hPer hFC hX hT hL hE c hr) hs).2.2.2.2.2

/-- RT2-2, decided (ledger A-SYNC): the effect is synchronous with the grant, as in Rust, where
    the effect closure runs inside the `execute` call that spent the token. The red-team's
    trace (grant to a call at time 5, another PEP call at time 200 raises the durable mark
    above the token's expiry, then the effect) remains reachable, and it is NOT a violation of
    the stated property: Authorized and SpentOnce are facts at the grant instant (here clock
    5 < expiry 100), and the effect is the permit's only use within the same process lifetime.
    The model forbids what would make the permit a bearer credential: crossing a crash
    (`NoUnauthorizedEffect` now states `Ev.crash ∉ s` for the segment between the grant and the
    effect) or a second use. -/
theorem rt2_2_effect_after_mark_raise_in_semantics :
    ∃ c, Reach demoI c ∧ NoUnauthorizedEffect demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      dOk.body.exp ≤ c.pep.2 ∧ Ev.spend 0 dOk 5 .none true ∈ c.tr := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r5b := Reach.spend _ 0 dOk (7 : Nat) () 200 .timeout 200 false false ([1], 200) r5
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.prepare _ dOk (7 : Nat) r5b (by simp) rfl
  have r7 := Reach.auditOk _ (1, 7) .none [(1, 7)] r6 (by simp [dOk, bOk]) (by decide)
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  exact ⟨_, r8, demo_safe _ r8, by simp [dOk, bOk], by decide, by simp⟩

/-- RT2-2, the permit dies with its process: a grant followed by a crash leaves no permit and no
    staged action, so the token's effect needs a new grant, which the spent store refuses. -/
theorem rt2_2_crash_kills_permit (I : Impl S) (c : Cfg I) :
    (⟨Ev.crash :: c.tr, I.pRecover c.pep, c.log, c.recon, [], []⟩ : Cfg I).ready = [] ∧
    (⟨Ev.crash :: c.tr, I.pRecover c.pep, c.log, c.recon, [], []⟩ : Cfg I).staged = [] :=
  ⟨rfl, rfl⟩

/-! ## 15. Red-team round 3 (rt/f1-stack 4dd8a69, RedTeam3.lean) -/

/-- RedTeam3's instance: the chain is valid only before 50. -/
abbrev lateI : Impl demoS :=
  { demoI with
    authEval := fun _ _ t a f => decide (f = .none ∧ a = 7 ∧ t < 50)
    leaf := fun _ => ⟨true, fun r => r = 0, fun x => x = 7, 50, fun _ => False⟩ }

/-- RT3-1 refuted: `RedTeam3.rt3_1_te_below_mark` granted to a call whose authority check ran
    at `te = 0` although the store's durable mark was 60. The PEP clock is now `pNow pep t`,
    at or above the mark (`PepOblig.clock`): the call at caller time 0 on a store with mark 60
    runs at clock 60, and in every reachable configuration whose mark has passed the chain's
    expiry, every spend is refused. -/
theorem rt3_1_te_below_mark_refuted :
    lateI.pNow ([], 60) 0 = 60 ∧
    ∀ c, Reach lateI c → 50 ≤ c.pep.2 → ∀ (t : Int) (d : Decision lateI.Sig) (a : Nat)
      (cr : Unit) (f : Fault),
      (lateI.pSpend c.pep (lateI.pNow c.pep t) d
        (lateI.authEval (revs c.tr) cr (lateI.pNow c.pep t) a f) (lateI.fpExec a) f).2 = false := by
  refine ⟨by decide, ?_⟩
  intro c _ h t d a cr f
  have hn : ¬ (max c.pep.2 t < 50) := by omega
  simp [lateI, demoI, hn]

/-- RT3-1, in general: the clock of every PEP call is at or above the caller's time and the
    store's durable mark, for every implementation meeting `PepOblig`. -/
theorem rt3_1_clock_above_mark (I : Impl S) (hP : PepOblig I) (st : I.PSt) (t : Int) :
    t ≤ I.pNow st t ∧ I.pMark st ≤ I.pNow st t :=
  hP.clock st t

/-! ## 16. Red-team round 4 (rt/f1-stack 5f2c913, RedTeam4.lean) -/

def b2 : Body := ⟨7, .allow, .allow, .allow, 2, 100000⟩
def d2 : Decision (Sum Body Body) := ⟨b2, Sum.inl b2⟩

/-- RT4-1 refuted, on the demo stack: no reachable trace grants `dOk` (expiry 100) to a call at
    caller time 0 after an earlier grant to a call at caller time 2000 (`RedTeam4`'s trace). -/
theorem rt4_1_clock_rollback_refuted :
    ¬ ∃ c post pre, Reach demoI c ∧ c.tr = post ++ Ev.spend 0 dOk 0 .none true :: pre ∧
      Ev.spend 0 d2 2000 .none true ∈ pre := by
  rintro ⟨c, post, pre, hr, e, hm⟩
  have h := (demo_safe c hr).2.2 post pre 0 dOk 0 .none e 0 d2 2000 .none hm
  exact absurd h (by decide)

/-- RT4-1, in general: in every reachable trace of a stack meeting the obligations, every
    grant's token is unexpired at the caller time of every earlier grant (third conjunct of
    `NoUnauthorizedEffect`); the store's mark bounds every granted caller time (`mark_bound`). -/
theorem rt4_1_no_rollback (I : Impl S) (hP : PepOblig I) (hPer : PersistOblig I) (c : Cfg I)
    (hr : Reach I c) (pid : Nat) (d : Decision I.Sig) (t : Int) (f : Fault)
    (h : Ev.spend pid d t f true ∈ c.tr) : t ≤ I.pMark c.pep :=
  mark_bound I hP hPer c hr pid d t f h

/-- RedTeam4's store that never raises its mark. -/
abbrev noMarkI : Impl demoS :=
  { demoI with
    pMark := fun _ => -1000000000
    pNow := fun _ t => max t (-1000000000)
    pSpend := fun st te d av fa f =>
      if passes d av fa f ∧ te < d.body.exp ∧ -1000000000 < d.body.exp ∧ d.body.tok ∉ st.1
      then ((d.body.tok :: st.1, st.2), true) else (st, false) }

theorem nomark_failclosed : FailClosed noMarkI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [noMarkI, passes, hf]

/-- Without `PepOblig.mark_raise`: every other obligation holds (including every other clause of
    `PepOblig`: `grant`, `clock`, `held_new`, `keep_spend`, `keep_tick`, `refuse`, `mark_spend`,
    `mark_tick`), and a grant at caller time 2000 is followed by a grant of a token with expiry
    100 at caller time 0, whose effect runs. -/
theorem without_mark_raise :
    OthersBut noMarkI ∧ PersistOblig noMarkI ∧ AuthOblig demoS noMarkI.authEval noMarkI.leaf ∧
    NoLateRemote noMarkI ∧
    (∀ st te d av fa, (noMarkI.pSpend st te d av fa .none).2 = true →
      d.sig = noMarkI.kSign d.body ∧ permitting d.body.legit = true ∧
      permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧
      av = true ∧ fa = d.body.fp ∧ te < d.body.exp ∧ noMarkI.pMark st < d.body.exp) ∧
    (∀ st t, t ≤ noMarkI.pNow st t ∧ noMarkI.pMark st ≤ noMarkI.pNow st t) ∧
    (∀ st t d av fa f, noMarkI.pHas st d.body.tok d.body.exp →
      (noMarkI.pSpend st t d av fa f).2 = false) ∧
    ¬ PepOblig noMarkI ∧
    ∃ c, Reach noMarkI c ∧ ¬ NoUnauthorizedEffect noMarkI c := by
  refine ⟨⟨demo_fdk, demo_kernel, nomark_failclosed, demo_exec, demo_mediation, demo_canon,
    demo_audit, demo_euf, fp_id_nocoll noMarkI⟩, ⟨fun _ _ _ h => h, fun _ => Int.le_refl _⟩,
    demo_auth, rfl, ?_, fun _ t => ⟨Int.le_max_left _ _, Int.le_max_right _ _⟩, ?_, ?_, ?_⟩
  · intro st t d av fa h
    simp only [noMarkI] at h
    split at h
    · rename_i hc
      exact ⟨hc.1.2.1, hc.1.2.2.1, hc.1.2.2.2.1, hc.1.2.2.2.2.1, hc.1.2.2.2.2.2.1,
        hc.1.2.2.2.2.2.2, hc.2.1, hc.2.2.1⟩
    · cases h
  · intro st t d av fa f h
    simp only [noMarkI] at h ⊢
    split
    · rename_i hc; exact absurd h hc.2.2.2
    · rfl
  · intro h
    have := h.mark_raise ([], 0) 2000 d2 true 7 .none (by decide)
    exact absurd this (by decide)
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := noMarkI))
    have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
    have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
    have r4 := Reach.sign _ bOk r3 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h)
    have r4b := Reach.sign _ b2 r4 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, b2], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h; subst h; simp [bOk, b2])
    have r5 := Reach.spend _ 0 d2 (7 : Nat) () 2000 .none 2000 true true ([2], 0) r4b
      (Or.inl ⟨d2, by simp [d2], rfl⟩) (by decide) (by decide) (by decide)
    have r6 := Reach.spend _ 0 dOk (7 : Nat) () 0 .none 0 true true ([1, 2], 0) r5
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r7 := Reach.prepare _ dOk (7 : Nat) r6 (by simp) rfl
    have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
    refine ⟨_, r8, fun h => ?_⟩
    have := h.2.2 [Ev.effect 7 (some dOk.body.tok), Ev.prep dOk.body.tok 7] _ 0 dOk 0 .none rfl
      0 d2 2000 .none (by simp)
    exact absurd this (by decide)

/-- An executor whose effect can outlive its process (A-TIMEOUT violated). -/
abbrev remoteI : Impl demoS := { demoI with lateRemote := true }

/-- Without `NoLateRemote`: every other obligation holds, and an effect runs after the crash of
    the process that held its permit (the permit-lifetime conjunct fails). -/
theorem without_no_late_remote :
    OthersBut remoteI ∧ PersistOblig remoteI ∧ AuthOblig demoS remoteI.authEval remoteI.leaf ∧
    PepOblig remoteI ∧ ¬ NoLateRemote remoteI ∧
    ∃ c, Reach remoteI c ∧ ¬ NoUnauthorizedEffect remoteI c := by
  refine ⟨⟨demo_fdk, demo_kernel, demo_failclosed, demo_exec, demo_mediation, demo_canon,
    demo_audit, demo_euf, fp_id_nocoll remoteI⟩, demo_persist, demo_auth,
    ⟨demo_pep.grant, demo_pep.clock, demo_pep.held_new, demo_pep.keep_spend, demo_pep.keep_tick,
      demo_pep.refuse, demo_pep.mark_raise, demo_pep.mark_spend, demo_pep.mark_tick⟩,
    fun h => (by cases h), ?_⟩
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := remoteI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
  have r7 := Reach.crash _ r6
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  refine ⟨_, r8, fun h => ?_⟩
  obtain ⟨d, _, _, _, _, _, _, ⟨_, _, _, _, s, _, hpre, hnc, _⟩, _⟩ := h.1 [] _ 7 (some 1) rfl
  rcases s with _ | ⟨x, s⟩
  · simp at hpre
  · simp only [List.cons_append, List.cons.injEq] at hpre
    exact hnc (by rw [← hpre.1]; exact List.mem_cons_self ..)

/-- RT4-2 refuted: `RedTeam4.lossyI`'s sink appends and then reports failure; it now violates
    `AuditOblig` (a failed write must leave the entries unchanged). -/
abbrev lossyI : Impl demoS :=
  { demoI with lWrite := fun l e f => (l ++ [e], decide (f = .none)) }

theorem rt4_2_failed_write_duplicates_refuted : ¬ AuditOblig lossyI := by
  intro h
  have := h.2.2.2 [] (1, 7) .timeout (by decide)
  simp [lossyI] at this

/-- The model's alarm durability rests on `AnchorDetects` (A-ANCHOR); a length anchor already
    detects every truncation (non-vacuity of the predicate). -/
theorem length_anchor_detects {E : Type} :
    AnchorDetects (E := E) (fun l => l.length) (fun l' n => l'.length = n) :=
  fun _ _ h e => Nat.lt_irrefl _ (e ▸ h)

end Stack
