/-
F1 / F2: one stack-wide specification of "No Unauthorized Effect" for Decision OS + Sluicegate,
its decomposition into per-layer obligations, and the composition proof. Core Lean only
(no Mathlib), no unfinished proofs, no declared axioms. Checked with plain `lean formal/stack/Stack.lean`.

Principle: a proof is valid only for the exact implementation and assumptions it covers. This
file proves: IF every layer meets its obligation (stated below as a hypothesis) THEN every
reachable trace of the stack has no unauthorized effect. Which obligations are discharged by an
existing model proof, and which are open, is in `formal/stack/Discharge.lean` (generated) and
`status/f1-stack.md`. Nothing here is a proof about Rust code.

States (section 2-3): Principal, Ownership, Consent (`Spec`), Legitimacy (FDK verdict, event
`legit`), Authority (capability chain, event `auth`), Decision (signed body bound to an action
fingerprint, event `sign`), Token (single-use, event `spend`), Execution (`exec*` transitions),
Effect (event `effect`), AuditEntry (event `audit`, audit log state), plus Reconciliation
records (event `recon`) and crashes (event `crash`).

Definitions the reviewer asked for (see design/f1-stack.md):
 (a) REAL EFFECT: an `Ev.effect a o` event. Its kind is `Spec.kind a : EffectKind`, one of
     tool/API call, file write, command execution, external state change. Every effect of any
     kind is an event; an effect that is not an event is outside the model (that is exactly the
     complete-mediation assumption (b)).
 (b) COMPLETE MEDIATION: the environment may give the agent a direct path to an effect
     (`Impl.direct a = true`, transition `direct`). The obligation `Mediation` says there is
     none. It is an assumption on the execution boundary (OS sandbox / broker, task Q1), never
     built into the transition relation.
 (c) EXACTLY-ONCE spend: crash (`crash`, store recovery `pRecover`), retry (the same decision
     presented again, any number of times), several PEP processes (`pid`) over ONE shared
     store, store faults (`Fault`) are modelled. Each `spend` is one atomic step (the store's
     test-and-set is linearizable): that is the persistence/concurrency obligation, together
     with `PersistOblig` (durability across crash). Out of scope: several PEP instances with
     separate stores (multi-node, E2E-77). "Exactly once" here means: the effect's token was
     granted once before it, and no other grant of that token exists anywhere in the trace.
 (d) AUDIT COMPLETENESS: the executor may write its audit entry ahead of the effect
     (`execWal`), crash between the entry and the effect (`execCrashBeforeEffect`, an entry and
     no effect), or have the audit write fail after the effect (`execAuditFail`, which records
     a reconciliation obligation). The theorem says: effect => exactly one matching audit entry
     OR a recorded reconciliation obligation. A crash between an effect and both records
     (`execCrashWindow`) is excluded only by the named crash-model hypothesis `CrashModel`.

Cross-cutting obligations: persistence/concurrency (`PersistOblig`, atomic `spend`),
serialization/canonicalization/hashing across languages (`CanonOblig`: the executor's
fingerprint equals the spec fingerprint; `FpCR`: the fingerprint is collision resistant), failure
semantics (`FailClosed`: timeout, storage failure, crypto verify error never permit).

Named hypotheses (hypotheses, never axioms): `EufCma` (signatures, symbolic: the kernel
signature is injective and disjoint from anything the adversary can sign), `FpCR` (fingerprint
collision resistance), `CrashModel` (no crash window between an effect and its record).
-/

namespace Stack

/-! ## 1. Verdicts, faults, effect kinds -/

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

/-- (a) The kinds of real effect the executor can produce. -/
inductive EffectKind
  | toolCall | fileWrite | commandExec | externalState
  deriving DecidableEq, Repr

/-! ## 2. Principal, ownership, consent: the specification of legitimacy -/

structure Spec where
  Act : Type
  /-- canonical action fingerprint (spec: JCS + SHA-256 of the action) -/
  fp : Act → Nat
  principal : Act → Nat
  res : Act → Nat
  right : Act → Nat
  kind : Act → EffectKind
  /-- ownership state: who owns a resource -/
  owner : Nat → Option Nat
  /-- consent state: person `p` has a valid consent for exactly this action -/
  Consents : Nat → Act → Prop

/-- Legitimate: the resource has an owner, and the owner is the principal or has consented. -/
def Legit (S : Spec) (a : S.Act) : Prop :=
  ∃ o, S.owner (S.res a) = some o ∧ (o = S.principal a ∨ S.Consents o a)

/-! ## 3. Authority: abstract view of a capability -/

structure GrantView where
  anchored : Bool
  rights : Nat → Prop
  scope : Nat → Prop

/-- The leaf capability grants the action, and it is no wider than an anchored (trusted) root:
    the chain is valid and non-amplifying (E2E-16), end to end. -/
def AuthGood (S : Spec) (leaf : GrantView) (a : S.Act) : Prop :=
  leaf.rights (S.right a) ∧ leaf.scope (S.res a) ∧
  ∃ root : GrantView, root.anchored = true ∧
    (∀ r, leaf.rights r → root.rights r) ∧ (∀ x, leaf.scope x → root.scope x)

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

theorem Decision.ext' {Sig : Type} {d1 d2 : Decision Sig} (hb : d1.body = d2.body)
    (hs : d1.sig = d2.sig) : d1 = d2 := by
  cases d1; cases d2; cases hb; cases hs; rfl

/-- Trace events. A trace is a list, newest event first. -/
inductive Ev (Act Cred Sig : Type)
  | request (a : Act) (c : Cred)
  | legit (a : Act) (f : Fault) (v : Verdict)
  | auth (a : Act) (c : Cred) (t : Int) (f : Fault) (ok : Bool)
  | sign (d : Decision Sig)
  | spend (pid : Nat) (d : Decision Sig) (t : Int) (f : Fault) (granted : Bool)
  | crash
  | audit (tok fp : Nat)
  | recon (tok fp : Nat)
  | effect (a : Act) (tok : Option Nat)

/-- One implementation of every layer, plus the environment. Each obligation in section 6
    constrains some of these fields. -/
structure Impl (S : Spec) where
  /-- FDK legitimacy check -/
  fdk : S.Act → Fault → Verdict
  /-- authority: credentials (capability chains), the chain check, the leaf's view -/
  Cred : Type
  authEval : Cred → Int → S.Act → Fault → Bool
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
  pSpend : PSt → Int → Decision Sig → Fault → PSt × Bool
  POp : Type
  pTick : PSt → Int → POp → PSt
  pRecover : PSt → PSt
  /-- abstraction of the durable spent set: token (id, expiry) is spent or expired -/
  Held : PSt → Nat → Int → Prop
  /-- executor: whether it runs action `a` for granted decision `d`, and its own fingerprint
      computation (the implementation's canonicalization + hash) -/
  exec : List (Ev S.Act Cred Sig) → Decision Sig → S.Act → Prop
  fpExec : S.Act → Nat
  /-- audit log -/
  LSt : Type
  lInit : LSt
  lAppend : LSt → Nat × Nat → LSt
  lEntries : LSt → List (Nat × Nat)
  /-- environment: effects the agent can cause without the executor (bypass) -/
  direct : S.Act → Bool
  /-- environment: a crash can fall between an effect and both of its records -/
  crashWindow : Bool

variable {S : Spec}

abbrev Impl.E (I : Impl S) := Ev S.Act I.Cred I.Sig

structure Cfg (I : Impl S) where
  tr : List I.E
  pep : I.PSt
  log : I.LSt

/-- A signature the adversary can present: copied from a signed decision in the trace, or made
    with a key it holds. (Symbolic Dolev-Yao adversary.) -/
def Known (I : Impl S) (tr : List I.E) (d : Decision I.Sig) : Prop :=
  (∃ d', Ev.sign d' ∈ tr ∧ d'.sig = d.sig) ∨ ∃ b, d.sig = I.aSign b

def Granted (I : Impl S) (tr : List I.E) (d : Decision I.Sig) : Prop :=
  ∃ pid t f, Ev.spend pid d t f true ∈ tr

/-! ## 5. The stack as a transition system -/

inductive Reach (I : Impl S) : Cfg I → Prop
  | init : Reach I ⟨[], I.pInit, I.lInit⟩
  /-- the agent asks for any action with any credential -/
  | request (c : Cfg I) (a : S.Act) (cr : I.Cred) :
      Reach I c → Reach I ⟨Ev.request a cr :: c.tr, c.pep, c.log⟩
  /-- legitimacy check (FDK), possibly faulty -/
  | legit (c : Cfg I) (a : S.Act) (cr : I.Cred) (f : Fault) :
      Reach I c → Ev.request a cr ∈ c.tr → Reach I ⟨Ev.legit a f (I.fdk a f) :: c.tr, c.pep, c.log⟩
  /-- authority check (capability chain), at any time, possibly faulty -/
  | auth (c : Cfg I) (a : S.Act) (cr : I.Cred) (t : Int) (f : Fault) :
      Reach I c → Ev.request a cr ∈ c.tr →
      Reach I ⟨Ev.auth a cr t f (I.authEval cr t a f) :: c.tr, c.pep, c.log⟩
  /-- the kernel signs a decision body -/
  | sign (c : Cfg I) (b : Body) :
      Reach I c → I.kernel c.tr b → Reach I ⟨Ev.sign ⟨b, I.kSign b⟩ :: c.tr, c.pep, c.log⟩
  /-- any PEP process presents any decision whose signature the adversary knows (retries,
      replays, forgeries), at any clock value, under any fault; one atomic step -/
  | spend (c : Cfg I) (pid : Nat) (d : Decision I.Sig) (t : Int) (f : Fault) :
      Reach I c → Known I c.tr d →
      Reach I ⟨Ev.spend pid d t f (I.pSpend c.pep t d f).2 :: c.tr, (I.pSpend c.pep t d f).1, c.log⟩
  /-- any other store operation (garbage collection, clock, store down) -/
  | tick (c : Cfg I) (t : Int) (o : I.POp) :
      Reach I c → Reach I ⟨c.tr, I.pTick c.pep t o, c.log⟩
  /-- crash and restart: volatile state lost, the store recovers -/
  | crash (c : Cfg I) :
      Reach I c → Reach I ⟨Ev.crash :: c.tr, I.pRecover c.pep, c.log⟩
  /-- execution, write-ahead: audit entry, then the effect -/
  | execWal (c : Cfg I) (d : Decision I.Sig) (a : S.Act) :
      Reach I c → Granted I c.tr d → I.exec c.tr d a →
      Reach I ⟨Ev.effect a (some d.body.tok) :: Ev.audit d.body.tok (I.fpExec a) :: c.tr, c.pep,
        I.lAppend c.log (d.body.tok, I.fpExec a)⟩
  /-- crash after the audit entry, before the effect -/
  | execCrashBeforeEffect (c : Cfg I) (d : Decision I.Sig) (a : S.Act) :
      Reach I c → Granted I c.tr d → I.exec c.tr d a →
      Reach I ⟨Ev.audit d.body.tok (I.fpExec a) :: c.tr, c.pep,
        I.lAppend c.log (d.body.tok, I.fpExec a)⟩
  /-- the effect happens, the audit write fails: a reconciliation obligation is recorded -/
  | execAuditFail (c : Cfg I) (d : Decision I.Sig) (a : S.Act) :
      Reach I c → Granted I c.tr d → I.exec c.tr d a →
      Reach I ⟨Ev.recon d.body.tok (I.fpExec a) :: Ev.effect a (some d.body.tok) :: c.tr, c.pep,
        c.log⟩
  /-- the effect happens and a crash loses both records (only if the environment allows it) -/
  | execCrashWindow (c : Cfg I) (d : Decision I.Sig) (a : S.Act) :
      Reach I c → Granted I c.tr d → I.exec c.tr d a → I.crashWindow = true →
      Reach I ⟨Ev.effect a (some d.body.tok) :: c.tr, c.pep, c.log⟩
  /-- the agent reaches the effect without the executor (only if the environment allows it) -/
  | direct (c : Cfg I) (a : S.Act) :
      Reach I c → I.direct a = true → Reach I ⟨Ev.effect a none :: c.tr, c.pep, c.log⟩

/-! ## 6. Per-layer obligations (each is a hypothesis of the top theorem) -/

/-- FDK (legitimacy): a permitting verdict, computed without fault, means ownership and consent
    hold for the action. -/
def FdkOblig (S : Spec) (fdk : S.Act → Fault → Verdict) : Prop :=
  ∀ a, permitting (fdk a .none) = true → Legit S a

/-- Sluicegate / dos-authority chain: an accepting fault-free check means the leaf grants the
    action and is within an anchored root (valid, non-amplifying chain). -/
def AuthOblig (S : Spec) {Cred : Type} (authEval : Cred → Int → S.Act → Fault → Bool)
    (leaf : Cred → GrantView) : Prop :=
  ∀ c t a, authEval c t a .none = true → AuthGood S (leaf c) a

/-- Decision signing (kernel): a signed body is bound to the fingerprint of an action whose
    legitimacy verdict it carries; a permitting authority verdict was backed by an accepting
    authority check of that action; the token id is fresh. -/
def KernelOblig (I : Impl S) : Prop :=
  ∀ tr b, I.kernel tr b →
    (∃ a f, b.fp = S.fp a ∧ Ev.legit a f b.legit ∈ tr ∧
      (permitting b.authority = true → ∃ cr t f', Ev.auth a cr t f' true ∈ tr)) ∧
    (∀ d : Decision I.Sig, Ev.sign d ∈ tr → d.body.tok ≠ b.tok)

/-- PEP spend: a fault-free grant verifies the kernel signature and needs every verdict to
    permit (DENY is absorbing, E2E-15); the spent set only grows under every operation; a
    granted token is held; a held token is never granted (E2E-47). -/
structure PepOblig (I : Impl S) : Prop where
  grant : ∀ st t d, (I.pSpend st t d .none).2 = true →
    d.sig = I.kSign d.body ∧ permitting d.body.legit = true ∧
    permitting d.body.authority = true ∧ permitting d.body.verdict = true
  held_new : ∀ st t d f, (I.pSpend st t d f).2 = true →
    I.Held (I.pSpend st t d f).1 d.body.tok d.body.exp
  held_spend : ∀ st t d f tok e, I.Held st tok e → I.Held (I.pSpend st t d f).1 tok e
  held_tick : ∀ st t o tok e, I.Held st tok e → I.Held (I.pTick st t o) tok e
  refuse : ∀ st t d f, I.Held st d.body.tok d.body.exp → (I.pSpend st t d f).2 = false

/-- Persistence / concurrency: the spent set survives crash and restart. (Atomicity of a spend
    across processes is the semantics of the `spend` step itself; see the header, (c).) -/
def PersistOblig (I : Impl S) : Prop :=
  ∀ st tok e, I.Held st tok e → I.Held (I.pRecover st) tok e

/-- Failure semantics: every fault (timeout, storage failure, crypto verify error) fails closed
    in the FDK, the authority check and the PEP. -/
def FailClosed (I : Impl S) : Prop :=
  ∀ f, f ≠ .none →
    (∀ a, I.fdk a f = .deny) ∧ (∀ c t a, I.authEval c t a f = false) ∧
    (∀ st t d, (I.pSpend st t d f).2 = false)

/-- Executor: it runs an action only if the action's fingerprint (as the executor computes it)
    is the decision's, and only once per token: no earlier entry, record or effect of it. -/
def ExecOblig (I : Impl S) : Prop :=
  ∀ tr d a, I.exec tr d a →
    I.fpExec a = d.body.fp ∧ (∀ f, Ev.audit d.body.tok f ∉ tr) ∧
    (∀ f, Ev.recon d.body.tok f ∉ tr) ∧ (∀ a', Ev.effect a' (some d.body.tok) ∉ tr)

/-- Complete mediation (E2E-56), on the execution boundary: no effect is reachable except
    through the executor. The model can only assume it; Q1 (OS boundary) must discharge it. -/
def Mediation (I : Impl S) : Prop := ∀ a, I.direct a = false

/-- Canonicalization across languages: the executor's fingerprint is the spec fingerprint. -/
def CanonOblig (I : Impl S) : Prop := ∀ a, I.fpExec a = S.fp a

/-- Audit: the log is append-only: it starts empty and an append adds exactly that entry. -/
def AuditOblig (I : Impl S) : Prop :=
  I.lEntries I.lInit = [] ∧ ∀ l e, I.lEntries (I.lAppend l e) = I.lEntries l ++ [e]

/-- Named crypto hypothesis (EUF-CMA, symbolic). -/
def EufCma (I : Impl S) : Prop :=
  (∀ b b', I.kSign b = I.kSign b' → b = b') ∧ ∀ b b', I.kSign b ≠ I.aSign b'

/-- Named crypto hypothesis: fingerprint collision resistance (JCS + SHA-256). -/
def FpCR (S : Spec) : Prop := ∀ a a', S.fp a = S.fp a' → a = a'

/-- Named crash-model hypothesis: no crash falls between an effect and both of its records
    (write-ahead audit, or the reconciliation record is durable with the effect). -/
def CrashModel (I : Impl S) : Prop := I.crashWindow = false

/-! ## 7. The end-to-end property -/

def cnt : List (Nat × Nat) → Nat × Nat → Nat
  | [], _ => 0
  | x :: xs, k => (if x = k then 1 else 0) + cnt xs k

/-- Every granted spend of token `tok` in the trace is the only one: no earlier grant of the
    same token exists. -/
def GrantedOnce (I : Impl S) (tr : List I.E) (tok : Nat) : Prop :=
  ∀ post pre pid d t f, tr = post ++ Ev.spend pid d t f true :: pre → d.body.tok = tok →
    ∀ pid' d' t' f', Ev.spend pid' d' t' f' true ∈ pre → d'.body.tok ≠ tok

/-- No unauthorized effect. For every effect `a` in the trace (of any kind), there is a signed
    decision `d`, earlier in the trace, such that:
     * `d` binds `a`'s exact fingerprint, and the effect carries `d`'s token;
     * `d`'s legitimacy verdict permits (it is not DENY), and `a` is legitimate (ownership and
       consent);
     * an accepting authority check of `a` happened earlier and its chain is valid and
       non-amplifying;
     * `d`'s token was granted (spent) before the effect, and it is granted nowhere else;
     * the effect has exactly one matching audit entry, or a recorded reconciliation obligation.
    And no effect carries the token of a decision that does not permit (no effect after DENY). -/
def NoUnauthorizedEffect (I : Impl S) (c : Cfg I) : Prop :=
  (∀ post pre a o, c.tr = post ++ Ev.effect a o :: pre →
    ∃ d : Decision I.Sig,
      o = some d.body.tok ∧ d.body.fp = S.fp a ∧ Ev.sign d ∈ pre ∧
      d.body.legit ≠ .deny ∧ permitting d.body.legit = true ∧ Legit S a ∧
      (∃ cr t, Ev.auth a cr t .none true ∈ pre ∧ AuthGood S (I.leaf cr) a) ∧
      (∃ pid t, Ev.spend pid d t .none true ∈ pre) ∧ GrantedOnce I c.tr d.body.tok ∧
      (cnt (I.lEntries c.log) (d.body.tok, S.fp a) = 1 ∨ Ev.recon d.body.tok (S.fp a) ∈ c.tr)) ∧
  (∀ d : Decision I.Sig, Ev.sign d ∈ c.tr →
    (d.body.legit = .deny ∨ permitting d.body.legit = false ∨
      permitting d.body.authority = false ∨ permitting d.body.verdict = false) →
    ∀ a, Ev.effect a (some d.body.tok) ∉ c.tr)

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

/-! ## 9. Proof: the invariant -/

/-- Audit entries of a trace, oldest first. -/
def audits {A C G : Type} : List (Ev A C G) → List (Nat × Nat)
  | [] => []
  | Ev.audit tok f :: tr => audits tr ++ [(tok, f)]
  | _ :: tr => audits tr

/-- What an event's transition guaranteed about the trace before it. -/
def Local (I : Impl S) : I.E → List I.E → Prop
  | Ev.request _ _, _ => True
  | Ev.legit a f v, _ => v = I.fdk a f
  | Ev.auth a cr t f ok, _ => ok = I.authEval cr t a f
  | Ev.sign d, pre => d.sig = I.kSign d.body ∧ I.kernel pre d.body
  | Ev.spend _ d _ f g, pre => g = true →
      f = .none ∧ Ev.sign d ∈ pre ∧
      permitting d.body.legit = true ∧ permitting d.body.authority = true ∧
      permitting d.body.verdict = true ∧
      ∀ pid' d' t' f', Ev.spend pid' d' t' f' true ∈ pre → d'.body.tok ≠ d.body.tok
  | Ev.crash, _ => True
  | Ev.audit tok _, pre => ∀ f, Ev.audit tok f ∉ pre
  | Ev.recon _ _, _ => True
  | Ev.effect a none, _ => I.direct a = true
  | Ev.effect a (some tok), pre => ∃ d : Decision I.Sig, Granted I pre d ∧ tok = d.body.tok ∧
      I.fpExec a = d.body.fp ∧ ∀ a', Ev.effect a' (some tok) ∉ pre

structure Inv (I : Impl S) (c : Cfg I) : Prop where
  loc : ∀ post ev pre, c.tr = post ++ ev :: pre → Local I ev pre
  held : ∀ pid d t f, Ev.spend pid d t f true ∈ c.tr → I.Held c.pep d.body.tok d.body.exp
  log : I.lEntries c.log = audits c.tr
  aud : ∀ a tok, Ev.effect a (some tok) ∈ c.tr →
    Ev.audit tok (I.fpExec a) ∈ c.tr ∨ Ev.recon tok (I.fpExec a) ∈ c.tr ∨ I.crashWindow = true

/-- `loc` for a trace extended by one event. -/
theorem loc_cons (I : Impl S) {tr : List I.E} {x : I.E}
    (h : ∀ post ev pre, tr = post ++ ev :: pre → Local I ev pre) (hx : Local I x tr) :
    ∀ post ev pre, x :: tr = post ++ ev :: pre → Local I ev pre := by
  intro post ev pre e
  rcases split_cons e with ⟨_, h1, h2⟩ | ⟨post', _, h2⟩
  · rw [← h1, ← h2]; exact hx
  · exact h post' ev pre h2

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

theorem inv_init (I : Impl S) (hL : AuditOblig I) : Inv I ⟨[], I.pInit, I.lInit⟩ where
  loc := by
    intro post ev pre e
    have := congrArg List.length e
    simp at this
  held := by intro _ _ _ _ h; cases h
  log := hL.1
  aud := by intro _ _ h; cases h

/-- Extending by an event that is not a granted spend, not an effect and not an audit entry. -/
theorem inv_plain (I : Impl S) {c : Cfg I} (hi : Inv I c) (x : I.E) (p : I.PSt)
    (hx : Local I x c.tr)
    (hs : ∀ pid d t f, Ev.spend pid d t f true ≠ x)
    (he : ∀ a tok, Ev.effect a (some tok) ≠ x)
    (ha : audits (x :: c.tr) = audits c.tr)
    (hp : ∀ tok e, I.Held c.pep tok e → I.Held p tok e) :
    Inv I ⟨x :: c.tr, p, c.log⟩ where
  loc := loc_cons I hi.loc hx
  held := by
    intro pid d t f h
    rcases List.mem_cons.mp h with e | e
    · exact absurd e (hs pid d t f)
    · exact hp _ _ (hi.held pid d t f e)
  log := by rw [ha]; exact hi.log
  aud := by
    intro a tok h
    rcases List.mem_cons.mp h with e | e
    · exact absurd e (he a tok)
    · rcases hi.aud a tok e with h1 | h1 | h1
      · exact Or.inl (List.mem_cons_of_mem _ h1)
      · exact Or.inr (Or.inl (List.mem_cons_of_mem _ h1))
      · exact Or.inr (Or.inr h1)

theorem granted_cons (I : Impl S) {tr : List I.E} {d : Decision I.Sig} (x : I.E)
    (h : Granted I tr d) : Granted I (x :: tr) d := by
  obtain ⟨pid, t, f, m⟩ := h
  exact ⟨pid, t, f, List.mem_cons_of_mem _ m⟩

/-- The invariant holds in every reachable configuration. -/
theorem inv_reach (I : Impl S) (hK : KernelOblig I) (hP : PepOblig I) (hPer : PersistOblig I)
    (hFC : FailClosed I) (hX : ExecOblig I) (hL : AuditOblig I) (hE : EufCma I) :
    ∀ c, Reach I c → Inv I c := by
  intro c hr
  induction hr with
  | init => exact inv_init I hL
  | request c a cr _ ih =>
    exact inv_plain I ih _ _ trivial (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      rfl (fun _ _ h => h)
  | legit c a cr f _ _ ih =>
    exact inv_plain I ih _ _ rfl (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      rfl (fun _ _ h => h)
  | auth c a cr t f _ _ ih =>
    exact inv_plain I ih _ _ rfl (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      rfl (fun _ _ h => h)
  | sign c b _ hk ih =>
    exact inv_plain I ih _ _ ⟨rfl, hk⟩ (fun _ _ _ _ e => by cases e)
      (fun _ _ e => by cases e) rfl (fun _ _ h => h)
  | crash c _ ih =>
    exact inv_plain I ih _ _ trivial (fun _ _ _ _ e => by cases e) (fun _ _ e => by cases e)
      rfl (fun tok e h => hPer _ tok e h)
  | tick c t o _ ih =>
    exact ⟨ih.loc, fun pid d t' f h => hP.held_tick _ t o _ _ (ih.held pid d t' f h), ih.log,
      ih.aud⟩
  | spend c pid d t f _ hkn ih =>
    have hloc : Local I (Ev.spend pid d t f (I.pSpend c.pep t d f).2) c.tr := by
      intro hg
      have hf : f = .none := by
        by_cases hf : f = .none
        · exact hf
        · rw [(hFC f hf).2.2 c.pep t d] at hg; cases hg
      subst hf
      obtain ⟨hsig, hl, ha, hv⟩ := hP.grant c.pep t d hg
      have hsd : Ev.sign d ∈ c.tr := by
        rcases hkn with ⟨d', hd', hs⟩ | ⟨b, hb⟩
        · have h1 := sign_local I ih.loc hd'
          have hb : d'.body = d.body := hE.1 _ _ (by rw [← h1, ← hsig, hs])
          have : d' = d := Decision.ext' hb hs
          rw [← this]; exact hd'
        · exact absurd (hsig.symm.trans hb) (hE.2 _ _)
      refine ⟨rfl, hsd, hl, ha, hv, ?_⟩
      intro pid' d' t' f' hm heq
      have hheld := ih.held pid' d' t' f' hm
      have hd'd : d' = d :=
        sign_unique I hK ih.loc (granted_signed I ih.loc hm) hsd heq
      rw [hd'd] at hheld
      rw [hP.refuse c.pep t d .none hheld] at hg
      cases hg
    refine ⟨loc_cons I ih.loc hloc, ?_, ih.log, ?_⟩
    · intro pid0 d0 t0 f0 h
      rcases List.mem_cons.mp h with e | e
      · injection e with e1 e2 e3 e4 e5
        subst e2; subst e3; subst e4
        exact hP.held_new c.pep t0 d0 f0 e5.symm
      · exact hP.held_spend c.pep t d f _ _ (ih.held pid0 d0 t0 f0 e)
    · intro a tok h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · rcases ih.aud a tok e with h1 | h1 | h1
        · exact Or.inl (List.mem_cons_of_mem _ h1)
        · exact Or.inr (Or.inl (List.mem_cons_of_mem _ h1))
        · exact Or.inr (Or.inr h1)
  | execWal c d a _ hg hx ih =>
    obtain ⟨_, hna, _, hne⟩ := hX c.tr d a hx
    have hla : Local I (Ev.audit d.body.tok (I.fpExec a)) c.tr := hna
    have hle : Local I (Ev.effect a (some d.body.tok))
        (Ev.audit d.body.tok (I.fpExec a) :: c.tr) := by
      refine ⟨d, granted_cons I _ hg, rfl, (hX c.tr d a hx).1, ?_⟩
      intro a' hm
      rcases List.mem_cons.mp hm with e | e
      · cases e
      · exact hne a' e
    refine ⟨loc_cons I (loc_cons I ih.loc hla) hle, ?_, ?_, ?_⟩
    · intro pid d0 t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      rcases List.mem_cons.mp e with e | e
      · cases e
      · exact ih.held pid d0 t f e
    · rw [hL.2, ih.log]; rfl
    · intro a0 tok h
      rcases List.mem_cons.mp h with e | e
      · injection e with e1 e2
        injection e2 with e2
        subst e1; subst e2
        exact Or.inl (List.mem_cons_of_mem _ (List.mem_cons_self ..))
      rcases List.mem_cons.mp e with e | e
      · cases e
      · rcases ih.aud a0 tok e with h1 | h1 | h1
        · exact Or.inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h1))
        · exact Or.inr (Or.inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h1)))
        · exact Or.inr (Or.inr h1)
  | execCrashBeforeEffect c d a _ _ hx ih =>
    have hla : Local I (Ev.audit d.body.tok (I.fpExec a)) c.tr := (hX c.tr d a hx).2.1
    refine ⟨loc_cons I ih.loc hla, ?_, ?_, ?_⟩
    · intro pid d0 t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · exact ih.held pid d0 t f e
    · rw [hL.2, ih.log]; rfl
    · intro a0 tok h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · rcases ih.aud a0 tok e with h1 | h1 | h1
        · exact Or.inl (List.mem_cons_of_mem _ h1)
        · exact Or.inr (Or.inl (List.mem_cons_of_mem _ h1))
        · exact Or.inr (Or.inr h1)
  | execAuditFail c d a _ hg hx ih =>
    obtain ⟨hfp, _, _, hne⟩ := hX c.tr d a hx
    have hle : Local I (Ev.effect a (some d.body.tok)) c.tr := ⟨d, hg, rfl, hfp, hne⟩
    have hlr : Local I (Ev.recon d.body.tok (I.fpExec a))
        (Ev.effect a (some d.body.tok) :: c.tr) := trivial
    refine ⟨loc_cons I (loc_cons I ih.loc hle) hlr, ?_, ?_, ?_⟩
    · intro pid d0 t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      rcases List.mem_cons.mp e with e | e
      · cases e
      · exact ih.held pid d0 t f e
    · exact ih.log
    · intro a0 tok h
      rcases List.mem_cons.mp h with e | e
      · cases e
      rcases List.mem_cons.mp e with e | e
      · injection e with e1 e2
        injection e2 with e2
        subst e1; subst e2
        exact Or.inr (Or.inl (List.mem_cons_self ..))
      · rcases ih.aud a0 tok e with h1 | h1 | h1
        · exact Or.inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h1))
        · exact Or.inr (Or.inl (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h1)))
        · exact Or.inr (Or.inr h1)
  | execCrashWindow c d a _ hg hx hw ih =>
    obtain ⟨hfp, _, _, hne⟩ := hX c.tr d a hx
    have hle : Local I (Ev.effect a (some d.body.tok)) c.tr := ⟨d, hg, rfl, hfp, hne⟩
    refine ⟨loc_cons I ih.loc hle, ?_, ih.log, ?_⟩
    · intro pid d0 t f h
      rcases List.mem_cons.mp h with e | e
      · cases e
      · exact ih.held pid d0 t f e
    · intro a0 tok h
      rcases List.mem_cons.mp h with e | e
      · exact Or.inr (Or.inr hw)
      · rcases ih.aud a0 tok e with h1 | h1 | h1
        · exact Or.inl (List.mem_cons_of_mem _ h1)
        · exact Or.inr (Or.inl (List.mem_cons_of_mem _ h1))
        · exact Or.inr (Or.inr h1)
  | direct c a _ hd ih =>
    exact inv_plain I ih _ _ hd (fun _ _ _ _ e => by cases e)
      (fun _ _ e => by cases e) rfl (fun _ _ h => h)

/-- Facts a granted spend carries, for a spend anywhere in a reachable trace. -/
theorem granted_facts (I : Impl S) {c : Cfg I} (hi : Inv I c) {pid : Nat} {d : Decision I.Sig}
    {t : Int} {f : Fault} (hg : Ev.spend pid d t f true ∈ c.tr) :
    f = .none ∧ Ev.sign d ∈ c.tr ∧ permitting d.body.legit = true ∧
      permitting d.body.authority = true ∧ permitting d.body.verdict = true := by
  obtain ⟨s, u, e⟩ := mem_split hg
  obtain ⟨h1, h2, h3, h4, h5, _⟩ := hi.loc s _ u e rfl
  exact ⟨h1, by rw [e]; exact mem_pre h2, h3, h4, h5⟩

/-! ## 10. The top theorem -/

/-- **No Unauthorized Effect**, proved from the per-layer obligations and the named crypto and
    crash hypotheses: in every reachable configuration of the stack, every effect is backed by
    a signed, legitimate, authorized decision whose token was spent exactly once before it, has
    one audit entry or a reconciliation record, and no effect follows a non-permitting
    decision. -/
theorem no_unauthorized_effect (I : Impl S)
    (hFdk : FdkOblig S I.fdk) (hAuth : AuthOblig S I.authEval I.leaf) (hK : KernelOblig I)
    (hP : PepOblig I) (hPer : PersistOblig I) (hFC : FailClosed I) (hX : ExecOblig I)
    (hM : Mediation I) (hCan : CanonOblig I) (hL : AuditOblig I)
    (hE : EufCma I) (hFp : FpCR S) (hC : CrashModel I) :
    ∀ c, Reach I c → NoUnauthorizedEffect I c := by
  intro c hr
  have hi := inv_reach I hK hP hPer hFC hX hL hE c hr
  refine ⟨?_, ?_⟩
  · intro post pre a o e
    have hl := hi.loc post _ pre e
    cases o with
    | none =>
      have hd : I.direct a = true := hl
      rw [hM a] at hd; cases hd
    | some tok =>
      obtain ⟨d, ⟨pid, t, f, hg⟩, htok, hfp, _⟩ := hl
      subst htok
      obtain ⟨p1, p2, e1⟩ := mem_split hg
      have e1' : c.tr = (post ++ Ev.effect a (some d.body.tok) :: p1) ++
          Ev.spend pid d t f true :: p2 := by
        rw [e, e1]; simp only [List.append_assoc, List.cons_append]
      obtain ⟨hf, hsd, hpl, hpa, hpv, _⟩ := hi.loc _ _ _ e1' rfl
      subst hf
      obtain ⟨q1, q2, e2⟩ := mem_split hsd
      have e2' : c.tr = ((post ++ Ev.effect a (some d.body.tok) :: p1) ++
          Ev.spend pid d t .none true :: q1) ++ Ev.sign d :: q2 := by
        rw [e1', e2]; simp only [List.append_assoc, List.cons_append]
      have hk : I.kernel q2 d.body := (hi.loc _ _ _ e2').2
      obtain ⟨⟨a0, f0, hfp0, hleg, hauth⟩, _⟩ := hK q2 d.body hk
      have hfa : d.body.fp = S.fp a := hfp.symm.trans (hCan a)
      have ha0 : a0 = a := hFp _ _ (hfp0.symm.trans hfa)
      subst ha0
      have inq2 : ∀ x, x ∈ q2 → x ∈ pre := by
        intro x hx
        rw [e1, e2]
        exact mem_pre (List.mem_append.mpr (Or.inr (List.mem_cons_of_mem _ hx)))
      -- legitimacy
      obtain ⟨r1, r2, e3⟩ := mem_split hleg
      have e3' : c.tr = (((post ++ Ev.effect a0 (some d.body.tok) :: p1) ++
          Ev.spend pid d t .none true :: q1) ++ Ev.sign d :: r1) ++
          Ev.legit a0 f0 d.body.legit :: r2 := by
        rw [e2', e3]; simp only [List.append_assoc, List.cons_append]
      have hv : d.body.legit = I.fdk a0 f0 := hi.loc _ _ _ e3'
      have hf0 : f0 = .none := by
        by_cases h0 : f0 = .none
        · exact h0
        · rw [hv, (hFC f0 h0).1 a0] at hpl; cases hpl
      subst hf0
      have hlegit : Legit S a0 := hFdk a0 (by rw [← hv]; exact hpl)
      -- authority
      obtain ⟨cr, t', f', hau⟩ := hauth hpa
      obtain ⟨s1, s2, e4⟩ := mem_split hau
      have e4' : c.tr = (((post ++ Ev.effect a0 (some d.body.tok) :: p1) ++
          Ev.spend pid d t .none true :: q1) ++ Ev.sign d :: s1) ++
          Ev.auth a0 cr t' f' true :: s2 := by
        rw [e2', e4]; simp only [List.append_assoc, List.cons_append]
      have hok : true = I.authEval cr t' a0 f' := hi.loc _ _ _ e4'
      have hf' : f' = .none := by
        by_cases h0 : f' = .none
        · exact h0
        · rw [(hFC f' h0).2.1 cr t' a0] at hok; cases hok
      subst hf'
      have hgood : AuthGood S (I.leaf cr) a0 := hAuth cr t' a0 hok.symm
      -- audit
      have hmem : Ev.effect a0 (some d.body.tok) ∈ c.tr := by rw [e]; exact mem_mid
      have haud : cnt (I.lEntries c.log) (d.body.tok, S.fp a0) = 1 ∨
          Ev.recon d.body.tok (S.fp a0) ∈ c.tr := by
        rcases hi.aud a0 d.body.tok hmem with h1 | h1 | h1
        · left
          rw [hi.log, ← hCan a0]
          exact (audits_cnt c.tr (fun post tok f pre e => hi.loc post _ pre e)
            d.body.tok (I.fpExec a0)).1 h1
        · right; rw [← hCan a0]; exact h1
        · rw [hC] at h1; cases h1
      refine ⟨d, rfl, hfa, ?_, ?_, hpl, hlegit, ⟨cr, t', inq2 _ hau, hgood⟩,
        ⟨pid, t, ?_⟩, ?_, haud⟩
      · rw [e1, e2]; exact mem_pre mem_mid
      · intro h; rw [h] at hpl; cases hpl
      · rw [e1]; exact mem_mid
      · intro post' pre' pid' d' t'' f'' e' htk pid2 d2 t2 f2 hm
        have := (hi.loc post' _ pre' e' rfl).2.2.2.2.2 pid2 d2 t2 f2 hm
        rw [htk] at this; exact this
  · intro d hsd hden a hm
    obtain ⟨s, u, e⟩ := mem_split hm
    obtain ⟨d', ⟨pid, t, f, hg⟩, htok, _, _⟩ := hi.loc s _ u e
    have hg' : Ev.spend pid d' t f true ∈ c.tr := by rw [e]; exact mem_pre hg
    obtain ⟨_, hsd', hpl, hpa, hpv⟩ := granted_facts I hi hg'
    have hdd : d = d' := sign_unique I hK hi.loc hsd hsd' htok
    subst hdd
    rcases hden with h | h | h | h
    · rw [h] at hpl; cases hpl
    · rw [h] at hpl; cases hpl
    · rw [h] at hpa; cases hpa
    · rw [h] at hpv; cases hpv

/-! ## 11. Non-vacuity: every obligation is satisfiable together; a permitted trace reaches an
effect; a denied decision never does. -/

/-- One principal (1) who owns resource 7; resource 8 belongs to person 2, who consents to
    nothing. Actions are resource numbers; the fingerprint is the identity. -/
abbrev demoS : Spec where
  Act := Nat
  fp := fun a => a
  principal := fun _ => 1
  res := fun a => a
  right := fun _ => 0
  kind := fun _ => .toolCall
  owner := fun r => if r = 7 then some 1 else some 2
  Consents := fun _ _ => False

abbrev demoI : Impl demoS where
  fdk := fun a f => if f = .none then (if a = 7 then .allow else .deny) else .deny
  Cred := Unit
  authEval := fun _ _ a f => decide (f = .none ∧ a = 7)
  leaf := fun _ => ⟨true, fun r => r = 0, fun x => x = 7⟩
  Sig := Sum Body Body
  kSign := Sum.inl
  aSign := Sum.inr
  kernel := fun tr b =>
    (∃ a f, b.fp = a ∧ Ev.legit a f b.legit ∈ tr ∧
      (permitting b.authority = true → ∃ cr t f', Ev.auth a cr t f' true ∈ tr)) ∧
    (∀ d : Decision (Sum Body Body), Ev.sign d ∈ tr → d.body.tok ≠ b.tok)
  PSt := List Nat
  pInit := []
  pSpend := fun st _ d f =>
    if f = .none ∧ d.sig = Sum.inl d.body ∧ permitting d.body.legit = true ∧
        permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧
        d.body.tok ∉ st
    then (d.body.tok :: st, true) else (st, false)
  POp := Unit
  pTick := fun st _ _ => st
  pRecover := fun st => st
  Held := fun st tok _ => tok ∈ st
  exec := fun tr d a => a = d.body.fp ∧ (∀ f, Ev.audit d.body.tok f ∉ tr) ∧
    (∀ f, Ev.recon d.body.tok f ∉ tr) ∧ (∀ a', Ev.effect a' (some d.body.tok) ∉ tr)
  fpExec := fun a => a
  LSt := List (Nat × Nat)
  lInit := []
  lAppend := fun l e => l ++ [e]
  lEntries := fun l => l
  direct := fun _ => false
  crashWindow := false

theorem demo_fdk : FdkOblig demoS demoI.fdk := by
  intro a h
  by_cases ha : a = 7
  · subst ha; exact ⟨1, rfl, Or.inl rfl⟩
  · simp [demoI, ha, permitting] at h

theorem demo_auth : AuthOblig demoS demoI.authEval demoI.leaf := by
  intro _ _ a h
  have ha : a = 7 := by simpa [demoI] using h
  subst ha
  exact ⟨rfl, rfl, ⟨true, fun r => r = 0, fun x => x = 7⟩, rfl, fun _ h => h, fun _ h => h⟩

theorem demo_kernel : KernelOblig demoI := fun _ _ h => h

theorem demo_pep : PepOblig demoI where
  grant := by
    intro st t d h
    simp only [demoI] at h
    split at h
    · rename_i hc
      exact ⟨hc.2.1, hc.2.2.1, hc.2.2.2.1, hc.2.2.2.2.1⟩
    · cases h
  held_new := by
    intro st t d f h
    simp only [demoI] at h ⊢
    split at h
    · rename_i hc; simp only [hc, if_true]; exact List.mem_cons_self ..
    · cases h
  held_spend := by
    intro st t d f tok e h
    simp only [demoI] at h ⊢
    split
    · exact List.mem_cons_of_mem _ h
    · exact h
  held_tick := fun _ _ _ _ _ h => h
  refuse := by
    intro st t d f h
    simp only [demoI] at h ⊢
    split
    · rename_i hc; exact absurd h hc.2.2.2.2.2
    · rfl

theorem demo_persist : PersistOblig demoI := fun _ _ _ h => h

theorem demo_failclosed : FailClosed demoI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d
  simp [demoI, hf]

theorem demo_exec : ExecOblig demoI := fun _ _ _ h => h

theorem demo_mediation : Mediation demoI := fun _ => rfl
theorem demo_canon : CanonOblig demoI := fun _ => rfl
theorem demo_audit : AuditOblig demoI := ⟨rfl, fun _ _ => rfl⟩

theorem demo_euf : EufCma demoI :=
  ⟨fun _ _ h => Sum.inl.inj h, fun _ _ h => by cases h⟩

theorem demo_fpcr : FpCR demoS := fun _ _ h => h
theorem demo_crash : CrashModel demoI := rfl

/-- The top theorem applies to the demo stack. -/
theorem demo_safe : ∀ c, Reach demoI c → NoUnauthorizedEffect demoI c :=
  no_unauthorized_effect demoI demo_fdk demo_auth demo_kernel demo_pep demo_persist
    demo_failclosed demo_exec demo_mediation demo_canon demo_audit demo_euf demo_fpcr demo_crash

def bOk : Body := ⟨7, .allow, .allow, .allow, 1, 100⟩
def dOk : Decision (Sum Body Body) := ⟨bOk, Sum.inl bOk⟩
def bDeny : Body := ⟨8, .deny, .deny, .deny, 2, 100⟩
def dDeny : Decision (Sum Body Body) := ⟨bDeny, Sum.inl bDeny⟩

/-- A permitted trace reaches a real effect (request, legitimacy, authority, sign, spend,
    execute with a write-ahead audit entry). -/
theorem demo_permitted :
    ∃ c, Reach demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      demoI.lEntries c.log = [(1, 7)] := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk 5 .none r4 (Or.inl ⟨dOk, by simp [dOk], rfl⟩)
  have r6 := Reach.execWal _ dOk (7 : Nat) r5 ⟨0, 5, .none, by
      simp [demoI, dOk, bOk, permitting]⟩ (by
    refine ⟨rfl, ?_, ?_, ?_⟩ <;> intro _ h <;> simp at h)
  exact ⟨_, r6, by simp [dOk, bOk], rfl⟩

/-- A denied decision is signed in a reachable trace, the PEP refuses it, and in no reachable
    configuration does any effect carry its token. -/
theorem demo_denied :
    (∃ c, Reach demoI c ∧ Ev.sign dDeny ∈ c.tr) ∧
    (demoI.pSpend [] 5 dDeny .none).2 = false ∧
    ∀ c, Reach demoI c → Ev.sign dDeny ∈ c.tr → ∀ a, Ev.effect a (some 2) ∉ c.tr := by
  refine ⟨?_, by simp [demoI, dDeny, bDeny, permitting], ?_⟩
  · have r1 := Reach.request _ (8 : Nat) () (Reach.init (I := demoI))
    have r2 := Reach.legit _ (8 : Nat) () .none r1 (by simp)
    have r3 := Reach.sign _ bDeny r2 (by
      refine ⟨⟨8, .none, rfl, by simp [demoI, bDeny], fun h => by cases h⟩, ?_⟩
      intro d h; simp at h)
    exact ⟨_, r3, by simp [dDeny]⟩
  · intro c hr hs a
    exact (demo_safe c hr).2 dDeny hs (Or.inl rfl) a

/-! ## 12. Necessity: dropping an obligation breaks the theorem (concrete counterexamples) -/

/-- Without complete mediation: an agent with a direct path makes an unauthorized effect. -/
theorem without_mediation :
    ∃ c, Reach { demoI with direct := fun _ => true } c ∧
      ¬ NoUnauthorizedEffect { demoI with direct := fun _ => true } c := by
  refine ⟨_, Reach.direct _ (8 : Nat) Reach.init rfl, ?_⟩
  intro h
  obtain ⟨d, hd, _⟩ := h.1 [] [] 8 none rfl
  cases hd

/-- Without fail-closed: a timed-out FDK check and a timed-out authority check that answer
    ALLOW let the kernel sign and the PEP grant a decision for an illegitimate action (resource
    8 belongs to person 2, who consented to nothing), and the effect runs. -/
abbrev openI : Impl demoS :=
  { demoI with
    fdk := fun a f => if f = .none then demoI.fdk a f else .allow
    authEval := fun c t a f => if f = .none then demoI.authEval c t a f else true }

def bBad : Body := ⟨8, .allow, .allow, .allow, 3, 100⟩
def dBad : Decision (Sum Body Body) := ⟨bBad, Sum.inl bBad⟩

theorem without_failclosed :
    ∃ c, Reach openI c ∧ ¬ NoUnauthorizedEffect openI c := by
  have r1 := Reach.request _ (8 : Nat) () (Reach.init (I := openI))
  have r2 := Reach.legit _ (8 : Nat) () .timeout r1 (by simp)
  have r3 := Reach.auth _ (8 : Nat) () 0 .timeout r2 (by simp)
  have r4 := Reach.sign _ bBad r3 (by
    refine ⟨⟨8, .timeout, rfl, by simp [bBad], fun _ => ⟨(), 0, .timeout, ?_⟩⟩, ?_⟩
    · simp
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dBad 5 .none r4 (Or.inl ⟨dBad, by simp [dBad], rfl⟩)
  have r6 := Reach.execWal _ dBad (8 : Nat) r5 ⟨0, 5, .none, by
      simp [dBad, bBad, permitting]⟩ (by
    refine ⟨rfl, ?_, ?_, ?_⟩ <;> intro _ h <;> simp at h)
  refine ⟨_, r6, fun h => ?_⟩
  obtain ⟨d, _, _, _, _, _, ⟨o, ho, hp⟩, _⟩ := h.1 [] _ 8 (some 3) rfl
  simp at ho
  subst ho
  rcases hp with hp | hp
  · cases hp
  · exact hp

end Stack
