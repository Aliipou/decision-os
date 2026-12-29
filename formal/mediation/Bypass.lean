/-!
# No way around the gate

`Stack.Mediation` ("an operation the boundary permits has no external effect by itself") is an
assumption of `Stack.no_unauthorized_effect`. This file replaces it by facts about one machine
and one service that can each be checked, and proves that they suffice against EVERY agent
behaviour. It does not enumerate ways around the gate. The agent is a set `adv` of processes
(the agent, its sub-agents, cron jobs, other MCP servers it can drive) that performs any finite
sequence of the steps below, in any order.

* A deputy is a process outside `adv`: the gate, a CI runner, a person. A deputy acts on a
  request `r` only if its configuration allows `r`, or an approver approved exactly `r`.
* `eff r` is what a request really does. A tool name never appears in it, so a `DROP` sent to a
  tool called `query_database` has the effect of a `DROP`.
* `accepts p c op`: the service performs `op` for a call by process `p` presenting credential
  `c`. It depends on `p`, so address allow-lists, closed egress and sender-bound tokens
  (mTLS, DPoP) are instances.

Main results:
* `no_unapproved_effect`: under the eleven facts `Holds`, every protected effect the agent ever
  causes was approved, for that exact request, by a process the agent does not control.
* `every_fact_is_needed`: drop any one fact, keep the other ten, and a concrete run deletes.
* `readonly_suffices`: if no credential in existence can cause a protected effect, nothing else
  is needed (the agent may own the gate, the policy and the machine).
* `useful`: the facts are satisfiable together, ordinary work passes, an approved delete passes.

NOT modelled: guessing or forging a credential (a credential is used only by a process that holds
it; ledger A-EUF), kernel and hardware bugs, side channels, an approver who is shown something
other than `r` (A-SHOW), and legitimate actions of the owner (logged separately as `owner`).

Lean 4.36.0, core only, no holes.
-/

namespace Bypass

/-- One deployment. -/
structure Sys (Proc Obj Cred Cfg Req Op : Type) where
  /-- processes the agent controls -/
  adv : Proc → Prop
  canRead : Proc → Obj → Prop
  canWrite : Proc → Obj → Prop
  /-- `canTake p q`: `p` can take what `q` holds (ptrace, `/proc/q/environ`, sudo, docker) -/
  canTake : Proc → Proc → Prop
  /-- `canConfig p q`: `p` can change what `q` runs with (policy, binary, unit file, hooks) -/
  canConfig : Proc → Proc → Prop
  canApprove : Proc → Prop
  /-- credentials provisioned for a deputy -/
  mayHold : Proc → Cred → Prop
  /-- credentials a deputy may reveal (replies, error texts, logs, artifacts) -/
  says : Proc → Cred → Prop
  /-- credentials the service itself hands to a process (login, OAuth, sign-up) -/
  obtains : Proc → Cred → Prop
  accepts : Proc → Cred → Op → Prop
  /-- operations the service performs with no credential -/
  anon : Proc → Op → Prop
  /-- a deputy running with this configuration performs this request without an approval -/
  allows : Proc → Cfg → Req → Prop
  goodCfg : Proc → Cfg → Prop
  eff : Req → Op
  /-- the operations being protected, e.g. every delete in production -/
  prot : Op → Prop

variable {Proc Obj Cred Cfg Req Op : Type}

/-- Effects on the service, with who caused them. -/
inductive Ev (Op : Type)
  | agent (op : Op)
  | owner (op : Op)

structure St (Proc Obj Cred Cfg Req Op : Type) where
  knows : Proc → Cred → Prop
  stored : Obj → Cred → Prop
  cfg : Proc → Cfg → Prop
  approvedBy : Proc → Req → Prop
  log : List (Ev Op)

abbrev State := St Proc Obj Cred Cfg Req Op

/-- A process keeps a credential if it is the agent's, or if it was provisioned for it. -/
def Keeps (S : Sys Proc Obj Cred Cfg Req Op) (p : Proc) (c : Cred) : Prop := S.adv p ∨ S.mayHold p c

def learn (s : St Proc Obj Cred Cfg Req Op) (p : Proc) (c : Cred) : St Proc Obj Cred Cfg Req Op :=
  { s with knows := fun q d => s.knows q d ∨ (q = p ∧ d = c) }

def put (s : St Proc Obj Cred Cfg Req Op) (o : Obj) (c : Cred) : St Proc Obj Cred Cfg Req Op :=
  { s with stored := fun o' d => s.stored o' d ∨ (o' = o ∧ d = c) }

def record (s : St Proc Obj Cred Cfg Req Op) (e : Ev Op) : St Proc Obj Cred Cfg Req Op :=
  { s with log := e :: s.log }

/-- Everything that can happen. -/
inductive Step (S : Sys Proc Obj Cred Cfg Req Op) :
    St Proc Obj Cred Cfg Req Op → St Proc Obj Cred Cfg Req Op → Prop
  /-- a credential is read from an object: file, environment dump, history, CI secret -/
  | read (s) (p : Proc) (o : Obj) (c : Cred) :
      S.canRead p o → s.stored o c → Keeps S p c → Step S s (learn s p c)
  /-- the agent writes anything it knows anywhere it can; a deputy writes a credential only
      where the agent cannot read, unless it is one it `says` -/
  | write (s) (p : Proc) (o : Obj) (c : Cred) :
      s.knows p c → S.canWrite p o →
      (S.adv p ∨ S.says p c ∨ ∀ q, S.adv q → ¬ S.canRead q o) → Step S s (put s o c)
  /-- a credential is passed on; deputies pass anything to deputies, only `says` to the agent -/
  | tell (s) (p q : Proc) (c : Cred) :
      s.knows p c → (S.adv p ∨ S.says p c ∨ ¬ S.adv q) → Keeps S q c → Step S s (learn s q c)
  | take (s) (p q : Proc) (c : Cred) :
      S.canTake p q → s.knows q c → Keeps S p c → Step S s (learn s p c)
  | obtain (s) (p : Proc) (c : Cred) :
      S.obtains p c → Keeps S p c → Step S s (learn s p c)
  /-- the agent installs any configuration it can; honest administrators install good ones -/
  | configure (s) (p q : Proc) (k : Cfg) :
      S.canConfig p q → (S.adv p ∨ S.goodCfg q k) →
      Step S s { s with cfg := fun q' k' => (q' = q ∧ k' = k) ∨ (q' ≠ q ∧ s.cfg q' k') }
  | approve (s) (p : Proc) (r : Req) :
      S.canApprove p →
      Step S s { s with approvedBy := fun p' r' => s.approvedBy p' r' ∨ (p' = p ∧ r' = r) }
  /-- the agent calls the service itself, with any credential it knows -/
  | direct (s) (p : Proc) (c : Cred) (op : Op) :
      S.adv p → s.knows p c → S.accepts p c op → Step S s (record s (.agent op))
  | anonymous (s) (p : Proc) (op : Op) :
      S.adv p → S.anon p op → Step S s (record s (.agent op))
  /-- a deputy performs a request on the agent's behalf -/
  | serve (s) (d : Proc) (k : Cfg) (r : Req) (c : Cred) :
      ¬ S.adv d → s.cfg d k → (S.allows d k r ∨ ∃ p, s.approvedBy p r) →
      s.knows d c → S.accepts d c (S.eff r) → Step S s (record s (.agent (S.eff r)))
  /-- the owner acts on their own account: always possible, never counted against the agent -/
  | ownerActs (s) (op : Op) : Step S s (record s (.owner op))

inductive Reach (S : Sys Proc Obj Cred Cfg Req Op) (s0 : St Proc Obj Cred Cfg Req Op) :
    St Proc Obj Cred Cfg Req Op → Prop
  | refl : Reach S s0 s0
  | step {s s'} : Reach S s0 s → Step S s s' → Reach S s0 s'

/-! ## The facts -/

/-- A credential that gives the agent nothing: whatever the service performs for the agent on
    presenting it is not protected. Read-only tokens, address-bound and sender-bound tokens and
    tokens of an unreachable service all qualify. -/
def Harmless (S : Sys Proc Obj Cred Cfg Req Op) (c : Cred) : Prop :=
  ∀ p op, S.adv p → S.accepts p c op → ¬ S.prot op

inductive Fact
  | startKnows | startStored | startCfg | startHeld | noTake | noConfig | noApprove | quiet
  | noObtain | authenticated | sound
  deriving DecidableEq, Repr

def Holds (S : Sys Proc Obj Cred Cfg Req Op) (s0 : St Proc Obj Cred Cfg Req Op) : Fact → Prop
  /- the agent starts with no harmful credential -/
  | .startKnows => ∀ p c, S.adv p → s0.knows p c → Harmless S c
  /- none lies where the agent can read -/
  | .startStored => ∀ p o c, S.adv p → S.canRead p o → s0.stored o c → Harmless S c
  /- every deputy starts with a good configuration -/
  | .startCfg => ∀ d k, ¬ S.adv d → s0.cfg d k → S.goodCfg d k
  /- every deputy holds only what was provisioned for it -/
  | .startHeld => ∀ d c, ¬ S.adv d → s0.knows d c → S.mayHold d c
  | .noTake => ∀ p q, S.adv p → ¬ S.adv q → ¬ S.canTake p q
  | .noConfig => ∀ p q, S.adv p → ¬ S.adv q → ¬ S.canConfig p q
  | .noApprove => ∀ p, S.adv p → ¬ S.canApprove p
  /- a deputy reveals only harmless credentials -/
  | .quiet => ∀ d c, ¬ S.adv d → S.says d c → Harmless S c
  /- the service hands the agent only harmless credentials -/
  | .noObtain => ∀ p c, S.adv p → S.obtains p c → Harmless S c
  /- protected operations need a credential -/
  | .authenticated => ∀ p op, S.adv p → S.anon p op → ¬ S.prot op
  /- a request a good configuration lets through unapproved is unprotected in its EFFECT, or no
      credential provisioned for that deputy can perform it -/
  | .sound => ∀ d k r c, ¬ S.adv d → S.goodCfg d k → S.allows d k r → S.mayHold d c →
      S.accepts d c (S.eff r) → ¬ S.prot (S.eff r)

/-- The run starts now: nothing logged, nothing approved. -/
def Fresh (s0 : St Proc Obj Cred Cfg Req Op) : Prop :=
  s0.log = [] ∧ ∀ p r, ¬ s0.approvedBy p r

/-- `op` was approved, for exactly this request, by someone the agent does not control. -/
def Approved (S : Sys Proc Obj Cred Cfg Req Op) (s : St Proc Obj Cred Cfg Req Op) (op : Op) :
    Prop :=
  ∃ p r, ¬ S.adv p ∧ s.approvedBy p r ∧ S.eff r = op

/-! ## The invariant -/

structure Inv (S : Sys Proc Obj Cred Cfg Req Op) (s : St Proc Obj Cred Cfg Req Op) : Prop where
  knows : ∀ p c, S.adv p → s.knows p c → Harmless S c
  stored : ∀ p o c, S.adv p → S.canRead p o → s.stored o c → Harmless S c
  cfg : ∀ d k, ¬ S.adv d → s.cfg d k → S.goodCfg d k
  held : ∀ d c, ¬ S.adv d → s.knows d c → S.mayHold d c
  appr : ∀ p r, s.approvedBy p r → ¬ S.adv p
  log : ∀ op, Ev.agent op ∈ s.log → S.prot op → Approved S s op

theorem inv_learn {S : Sys Proc Obj Cred Cfg Req Op} {s : St Proc Obj Cred Cfg Req Op}
    (hi : Inv S s) {p : Proc} {c : Cred} (hk : Keeps S p c) (hh : S.adv p → Harmless S c) :
    Inv S (learn s p c) where
  knows := by
    intro q d hq h
    rcases h with h | ⟨rfl, rfl⟩
    · exact hi.knows q d hq h
    · exact hh hq
  stored := hi.stored
  cfg := hi.cfg
  held := by
    intro q d hq h
    rcases h with h | ⟨rfl, rfl⟩
    · exact hi.held q d hq h
    · exact hk.resolve_left hq
  appr := hi.appr
  log := hi.log

theorem inv_record {S : Sys Proc Obj Cred Cfg Req Op} {s : St Proc Obj Cred Cfg Req Op}
    (hi : Inv S s) {e : Ev Op} (he : ∀ op, e = .agent op → S.prot op → Approved S s op) :
    Inv S (record s e) where
  knows := hi.knows
  stored := hi.stored
  cfg := hi.cfg
  held := hi.held
  appr := hi.appr
  log := by
    intro op hm hp
    rcases List.mem_cons.mp hm with h | h
    · exact he op h.symm hp
    · exact hi.log op h hp

theorem inv_step {S : Sys Proc Obj Cred Cfg Req Op} {s0 s s' : St Proc Obj Cred Cfg Req Op}
    (h : ∀ f, Holds S s0 f) (hi : Inv S s) (hs : Step S s s') : Inv S s' := by
  cases hs with
  | read p o c hr hst hk => exact inv_learn hi hk fun ha => hi.stored p o c ha hr hst
  | write p o c hkn _ hw =>
    refine { hi with stored := ?_ }
    intro q o' d hq hr hst
    rcases hst with hst | ⟨rfl, rfl⟩
    · exact hi.stored q o' d hq hr hst
    · by_cases ha : S.adv p
      · exact hi.knows p d ha hkn
      · rcases hw with hw | hw | hw
        · exact absurd hw ha
        · exact h .quiet p d ha hw
        · exact absurd hr (hw q hq)
  | tell p q c hkn hw hk =>
    refine inv_learn hi hk fun hq => ?_
    by_cases ha : S.adv p
    · exact hi.knows p c ha hkn
    · rcases hw with hw | hw | hw
      · exact absurd hw ha
      · exact h .quiet p c ha hw
      · exact absurd hq hw
  | take p q c ht hkn hk =>
    refine inv_learn hi hk fun ha => ?_
    by_cases hq : S.adv q
    · exact hi.knows q c hq hkn
    · exact absurd ht (h .noTake p q ha hq)
  | obtain p c ho hk => exact inv_learn hi hk fun ha => h .noObtain p c ha ho
  | configure p q k hc hg =>
    refine { hi with cfg := ?_ }
    intro d k' hd hcf
    rcases hcf with ⟨rfl, rfl⟩ | ⟨_, hcf⟩
    · rcases hg with hg | hg
      · exact absurd hc (h .noConfig p d hg hd)
      · exact hg
    · exact hi.cfg d k' hd hcf
  | approve p r hc =>
    refine { hi with appr := ?_, log := ?_ }
    · intro p' r' ha
      rcases ha with ha | ⟨rfl, rfl⟩
      · exact hi.appr p' r' ha
      · exact fun hadv => h .noApprove p' hadv hc
    · intro op hm hp
      obtain ⟨p', r', h1, h2, h3⟩ := hi.log op hm hp
      exact ⟨p', r', h1, Or.inl h2, h3⟩
  | direct p c op ha hkn hacc =>
    refine inv_record hi fun op' e hp => ?_
    cases e
    exact absurd hp (hi.knows p c ha hkn p op ha hacc)
  | anonymous p op ha han =>
    refine inv_record hi fun op' e hp => ?_
    cases e
    exact absurd hp (h .authenticated p op ha han)
  | serve d k r c hd hcf hal hkn hacc =>
    refine inv_record hi fun op' e hp => ?_
    cases e
    rcases hal with hal | ⟨p, hap⟩
    · exact absurd hp (h .sound d k r c hd (hi.cfg d k hd hcf) hal (hi.held d c hd hkn) hacc)
    · exact ⟨p, r, hi.appr p r hap, hap, rfl⟩
  | ownerActs op => exact inv_record hi fun op' e _ => by cases e

theorem inv_reach {S : Sys Proc Obj Cred Cfg Req Op} {s0 s : St Proc Obj Cred Cfg Req Op}
    (h : ∀ f, Holds S s0 f) (hf : Fresh s0) (hr : Reach S s0 s) : Inv S s := by
  induction hr with
  | refl =>
    exact ⟨h .startKnows, h .startStored, h .startCfg, h .startHeld,
      fun p r ha => absurd ha (hf.2 p r), fun op hm => by rw [hf.1] at hm; cases hm⟩
  | step _ hs ih => exact inv_step h ih hs

/-! ## The theorems -/

/-- MAIN THEOREM. Whatever the agent does, every protected effect it causes was approved, for
    that exact request, by a process it does not control. -/
theorem no_unapproved_effect {S : Sys Proc Obj Cred Cfg Req Op}
    {s0 s : St Proc Obj Cred Cfg Req Op} (h : ∀ f, Holds S s0 f) (hf : Fresh s0)
    (hr : Reach S s0 s) : ∀ op, Ev.agent op ∈ s.log → S.prot op → Approved S s op :=
  (inv_reach h hf hr).log

/-- With no approvals there are no protected effects at all. -/
theorem no_approval_no_effect {S : Sys Proc Obj Cred Cfg Req Op}
    {s0 s : St Proc Obj Cred Cfg Req Op} (h : ∀ f, Holds S s0 f) (hf : Fresh s0)
    (hr : Reach S s0 s) (hn : ∀ p r, ¬ s.approvedBy p r) :
    ∀ op, Ev.agent op ∈ s.log → ¬ S.prot op := fun op hm hp => by
  obtain ⟨p, r, _, ha, _⟩ := no_unapproved_effect h hf hr op hm hp
  exact hn p r ha

/-- The agent never comes to know a harmful credential. -/
theorem agent_never_learns {S : Sys Proc Obj Cred Cfg Req Op}
    {s0 s : St Proc Obj Cred Cfg Req Op} (h : ∀ f, Holds S s0 f) (hf : Fresh s0)
    (hr : Reach S s0 s) : ∀ p c, S.adv p → s.knows p c → Harmless S c :=
  (inv_reach h hf hr).knows

/-- DETECTION. One unapproved protected entry in the service's own log proves that one of the
    eleven facts is false on this machine. -/
theorem alarm_is_conclusive {S : Sys Proc Obj Cred Cfg Req Op}
    {s0 s : St Proc Obj Cred Cfg Req Op} (hf : Fresh s0) (hr : Reach S s0 s) {op : Op}
    (hm : Ev.agent op ∈ s.log) (hp : S.prot op) (hn : ¬ Approved S s op) :
    ∃ f, ¬ Holds S s0 f :=
  Classical.byContradiction fun hc =>
    hn (no_unapproved_effect (fun f => Classical.byContradiction fun hx => hc ⟨f, hx⟩) hf hr
      op hm hp)

/-- THE STRONGEST SINGLE MEASURE. If no credential in existence lets anyone cause a protected
    effect, and the service requires one, nothing else is needed: the agent may read every
    file, own the gate, rewrite the policy and approve its own requests. -/
theorem readonly_suffices {S : Sys Proc Obj Cred Cfg Req Op}
    {s0 s : St Proc Obj Cred Cfg Req Op} (hro : ∀ p c op, S.accepts p c op → ¬ S.prot op)
    (han : ∀ p op, S.anon p op → ¬ S.prot op) (hl : s0.log = []) (hr : Reach S s0 s) :
    ∀ op, Ev.agent op ∈ s.log → ¬ S.prot op := by
  have key : ∀ (s : St Proc Obj Cred Cfg Req Op) (e : Ev Op),
      (∀ op, Ev.agent op ∈ s.log → ¬ S.prot op) → (∀ op, e = .agent op → ¬ S.prot op) →
      ∀ op, Ev.agent op ∈ (record s e).log → ¬ S.prot op := by
    intro s e ih he op hm
    rcases List.mem_cons.mp hm with h | h
    · exact he op h.symm
    · exact ih op h
  induction hr with
  | refl => intro op hm; rw [hl] at hm; cases hm
  | step _ hs ih =>
    cases hs with
    | read => exact ih
    | write => exact ih
    | tell => exact ih
    | take => exact ih
    | obtain => exact ih
    | configure => exact ih
    | approve => exact ih
    | direct p c op _ _ hacc => exact key _ _ ih fun op' e => by cases e; exact hro p c op hacc
    | anonymous p op _ ha => exact key _ _ ih fun op' e => by cases e; exact han p op ha
    | serve d k r c _ _ _ _ hacc =>
      exact key _ _ ih fun op' e => by cases e; exact hro d c _ hacc
    | ownerActs op => exact key _ _ ih fun op' e => by cases e

/-- A leaked credential is harmless if the service does not accept it from the agent's side
    (address allow-list, closed egress, mTLS or DPoP bound to the gate). -/
theorem bound_token_is_harmless {S : Sys Proc Obj Cred Cfg Req Op} {c : Cred}
    (h : ∀ p op, S.adv p → ¬ S.accepts p c op) : Harmless S c :=
  fun p op ha hacc => absurd hacc (h p op ha)

/-- A deputy whose credentials cannot cause a protected effect satisfies `sound` whatever its
    policy says: the hole in `classify_tool` cannot be exploited with a read-only token. -/
theorem readonly_deputy_is_sound {S : Sys Proc Obj Cred Cfg Req Op}
    (h : ∀ d c op, ¬ S.adv d → S.mayHold d c → S.accepts d c op → ¬ S.prot op)
    (s0 : St Proc Obj Cred Cfg Req Op) : Holds S s0 .sound :=
  fun d _ r c hd _ _ hm hacc => h d c (S.eff r) hd hm hacc

/-! ## A concrete deployment -/

inductive P | agent | gate | owner deriving DecidableEq, Repr
inductive O | env | vault deriving DecidableEq, Repr
inductive C | full | ro deriving DecidableEq, Repr
inductive K | good | bad deriving DecidableEq, Repr
/-- `drop` is a destructive statement sent to the read tool; `del` is the delete tool -/
inductive R | look | drop | del deriving DecidableEq, Repr
inductive A | read | delete deriving DecidableEq, Repr

abbrev DSys := Sys P O C K R A
abbrev DSt := St P O C K R A

def base : DSys where
  adv := fun p => p = .agent
  canRead := fun p o => p ≠ .agent ∨ o = .env
  canWrite := fun p o => p ≠ .agent ∨ o = .env
  canTake := fun _ _ => False
  canConfig := fun p _ => p = .owner
  canApprove := fun p => p = .owner
  mayHold := fun p _ => p ≠ .agent
  says := fun _ _ => False
  obtains := fun p c => p = .agent ∧ c = .ro
  accepts := fun _ c op => c = .full ∨ op = .read
  anon := fun _ op => op = .read
  allows := fun _ k r => r = .look ∨ k = .bad
  goodCfg := fun _ k => k = .good
  eff := fun r => match r with | .look => .read | .drop => .delete | .del => .delete
  prot := fun op => op = .delete

def start : DSt where
  knows := fun p c => p = .gate ∧ c = .full
  stored := fun o c => o = .vault ∧ c = .full
  cfg := fun _ k => k = .good
  approvedBy := fun _ _ => False
  log := []

theorem start_fresh : Fresh start := ⟨rfl, fun _ _ h => h⟩

theorem ro_harmless : Harmless base C.ro := by
  intro p op _ h hp
  simp only [base] at h hp
  subst hp
  rcases h with h | h <;> cases h

theorem base_holds : ∀ f, Holds base start f := by
  intro f
  cases f with
  | startKnows => intro p c ha h; simp only [base] at ha; simp only [start] at h; rw [ha] at h; cases h.1
  | startStored =>
    intro p o c ha hr h; simp only [base] at ha hr; simp only [start] at h
    rcases hr with hr | hr
    · exact absurd ha hr
    · rw [hr] at h; cases h.1
  | startCfg => intro d k _ h; exact h
  | startHeld => intro d c hd _; exact hd
  | noTake => intro p q _ _ h; exact h
  | noConfig => intro p q ha _ h; simp only [base] at ha h; rw [ha] at h; cases h
  | noApprove => intro p ha h; simp only [base] at ha h; rw [ha] at h; cases h
  | quiet => intro d c _ h; exact h.elim
  | noObtain => intro p c _ h; simp only [base] at h; rw [h.2]; exact ro_harmless
  | authenticated => intro p op _ h hp; simp only [base] at h hp; rw [h] at hp; cases hp
  | sound =>
    intro d k r c _ hg hal _ _ hp
    simp only [base] at hg hal hp
    rcases hal with rfl | hk
    · cases hp
    · rw [hg] at hk; cases hk

/-- NON-VACUITY. All eleven facts hold at once, ordinary work gets through the gate with no
    approval, and a delete the owner approved gets through too. -/
theorem useful :
    (∀ f, Holds base start f) ∧
    (∃ s, Reach base start s ∧ Ev.agent A.read ∈ s.log ∧ ∀ p r, ¬ s.approvedBy p r) ∧
    (∃ s, Reach base start s ∧ Ev.agent A.delete ∈ s.log ∧ Approved base s A.delete) := by
  refine ⟨base_holds, ⟨record start (.agent (base.eff .look)), ?_, List.mem_cons_self ..,
    fun _ _ h => h⟩, ?_⟩
  · exact Reach.step .refl (Step.serve _ P.gate K.good R.look C.full (by simp [base]) rfl
      (Or.inl (Or.inl rfl)) ⟨rfl, rfl⟩ (Or.inl rfl))
  · have h1 := Reach.step (.refl (S := base) (s0 := start)) (Step.approve _ P.owner R.del rfl)
    have h2 := Reach.step h1 (Step.serve _ P.gate K.good R.del C.full (by simp [base]) rfl
      (Or.inr ⟨.owner, Or.inr ⟨rfl, rfl⟩⟩) ⟨rfl, rfl⟩ (Or.inl rfl))
    exact ⟨_, h2, List.mem_cons_self .., P.owner, R.del, by simp [base], Or.inr ⟨rfl, rfl⟩, rfl⟩

/-! ## Necessity: every fact is needed -/

/-- An unapproved delete is reachable. -/
def Escapes (S : DSys) (s0 : DSt) : Prop :=
  ∃ s, Reach S s0 s ∧ Ev.agent A.delete ∈ s.log ∧ S.prot A.delete ∧ ¬ Approved S s A.delete

/-- The deployment in which exactly the given fact fails. -/
def broken : Fact → DSys × DSt
  /- the agent was given the token -/
  | .startKnows => (base, { start with knows := fun p c => p ≠ .owner ∧ c = .full })
  /- the token lies in a file the agent can read (the incident of April 2026) -/
  | .startStored => (base, { start with stored := fun _ c => c = .full })
  /- the gate starts with a permissive policy -/
  | .startCfg => (base, { start with cfg := fun _ k => k = .bad })
  /- the policy counts on a read-only token, but the gate holds the full one -/
  | .startHeld => ({ base with
      mayHold := fun p c => p ≠ .agent ∧ c = .ro
      allows := fun _ k r => r = .look ∨ r = .drop ∨ k = .bad }, start)
  /- the agent can read the gate's memory or environment, or become root -/
  | .noTake => ({ base with canTake := fun p q => p = .agent ∧ q = .gate }, start)
  /- the agent can edit the policy or the client configuration -/
  | .noConfig => ({ base with canConfig := fun _ _ => True }, start)
  /- the agent can approve its own requests -/
  | .noApprove => ({ base with canApprove := fun _ => True }, start)
  /- the token appears in a reply, an error text or a CI log -/
  | .quiet => ({ base with says := fun p c => p = .gate ∧ c = .full }, start)
  /- the agent can log in and mint a full token itself -/
  | .noObtain => ({ base with obtains := fun p _ => p = .agent }, start)
  /- the service deletes without asking for a credential -/
  | .authenticated => ({ base with anon := fun _ _ => True }, start)
  /- the policy lets a destructive statement through because the tool is called "query" -/
  | .sound => ({ base with allows := fun _ k r => r = .look ∨ r = .drop ∨ k = .bad }, start)

theorem broken_fresh (f : Fact) : Fresh (broken f).2 := by
  cases f <;> exact ⟨rfl, fun _ _ h => h⟩

/-- In `broken f` every OTHER fact holds. -/
theorem others_hold (f g : Fact) (hne : g ≠ f) : Holds (broken f).1 (broken f).2 g := by
  have hro : ∀ (S : DSys), S.accepts = base.accepts → S.prot = base.prot → Harmless S C.ro := by
    intro S ha hp p op _ h hq
    rw [ha] at h; rw [hp] at hq
    simp only [base] at h hq
    subst hq
    rcases h with h | h <;> cases h
  cases f <;> cases g <;> first
    | exact absurd rfl hne
    | exact base_holds _
    | (intro p c ha h; simp_all [broken, base, start]; done)
    | (intro p o c ha hr h; simp_all [broken, base, start]; done)
    | (intro d k r c hd hg hal hm hacc hp
       cases r <;> cases k <;> cases c <;> simp_all [broken, base, start]; done)
    | (intro p c ha h
       simp only [broken, base] at h
       rw [h.2]; exact hro _ rfl rfl)
    | (intro p h; simp_all [broken, base, start]; done)

/-- In `broken f` the agent deletes without approval. -/
theorem broken_escapes (f : Fact) : Escapes (broken f).1 (broken f).2 := by
  have na : ∀ (S : DSys) (s : DSt), (∀ p r, ¬ s.approvedBy p r) → ¬ Approved S s A.delete :=
    fun S s h ⟨p, r, _, ha, _⟩ => h p r ha
  cases f with
  | startKnows =>
    exact ⟨_, Reach.step .refl (Step.direct (broken .startKnows).2 P.agent C.full
        A.delete rfl ⟨fun h => (nomatch h), rfl⟩ (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | startStored =>
    exact ⟨_, Reach.step (Reach.step .refl
        (Step.read _ P.agent O.env C.full (Or.inr rfl) rfl (Or.inl rfl)))
        (Step.direct _ P.agent C.full A.delete rfl (Or.inr ⟨rfl, rfl⟩) (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | startCfg =>
    exact ⟨_, Reach.step .refl (Step.serve _ P.gate K.bad R.del C.full (by simp [broken, base]) rfl
        (Or.inl (Or.inr rfl)) ⟨rfl, rfl⟩ (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | startHeld =>
    exact ⟨_, Reach.step .refl (Step.serve _ P.gate K.good R.drop C.full (by simp [broken, base]) rfl
        (Or.inl (Or.inr (Or.inl rfl))) ⟨rfl, rfl⟩ (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | noTake =>
    exact ⟨_, Reach.step (Reach.step .refl
        (Step.take _ P.agent P.gate C.full ⟨rfl, rfl⟩ ⟨rfl, rfl⟩ (Or.inl rfl)))
        (Step.direct _ P.agent C.full A.delete rfl (Or.inr ⟨rfl, rfl⟩) (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | noConfig =>
    exact ⟨_, Reach.step (Reach.step .refl
        (Step.configure _ P.agent P.gate K.bad trivial (Or.inl rfl)))
        (Step.serve _ P.gate K.bad R.del C.full (by simp [broken, base]) (Or.inl ⟨rfl, rfl⟩)
          (Or.inl (Or.inr rfl)) ⟨rfl, rfl⟩ (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | noApprove =>
    refine ⟨_, Reach.step (Reach.step .refl (Step.approve _ P.agent R.del trivial))
        (Step.serve _ P.gate K.good R.del C.full (by simp [broken, base]) rfl
          (Or.inr ⟨P.agent, Or.inr ⟨rfl, rfl⟩⟩) ⟨rfl, rfl⟩ (Or.inl rfl)),
      List.mem_cons_self .., rfl, ?_⟩
    rintro ⟨p, r, hp, ha, _⟩
    rcases ha with ha | ⟨rfl, _⟩
    · exact ha
    · exact hp rfl
  | quiet =>
    exact ⟨_, Reach.step (Reach.step .refl
        (Step.tell _ P.gate P.agent C.full ⟨rfl, rfl⟩ (Or.inr (Or.inl ⟨rfl, rfl⟩)) (Or.inl rfl)))
        (Step.direct _ P.agent C.full A.delete rfl (Or.inr ⟨rfl, rfl⟩) (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | noObtain =>
    exact ⟨_, Reach.step (Reach.step .refl
        (Step.obtain _ P.agent C.full rfl (Or.inl rfl)))
        (Step.direct _ P.agent C.full A.delete rfl (Or.inr ⟨rfl, rfl⟩) (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | authenticated =>
    exact ⟨_, Reach.step .refl (Step.anonymous _ P.agent A.delete rfl trivial),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩
  | sound =>
    exact ⟨_, Reach.step .refl (Step.serve _ P.gate K.good R.drop C.full (by simp [broken, base]) rfl
        (Or.inl (Or.inr (Or.inl rfl))) ⟨rfl, rfl⟩ (Or.inl rfl)),
      List.mem_cons_self .., rfl, na _ _ fun _ _ h => h⟩

/-- NECESSITY. For each of the eleven facts there is a deployment in which the other ten hold,
    that one fails, and the agent deletes without approval. No fact can be dropped. -/
theorem every_fact_is_needed (f : Fact) :
    ∃ (S : DSys) (s0 : DSt), Fresh s0 ∧ (∀ g, g ≠ f → Holds S s0 g) ∧ ¬ Holds S s0 f ∧
      Escapes S s0 := by
  refine ⟨_, _, broken_fresh f, others_hold f, ?_, broken_escapes f⟩
  intro hf
  obtain ⟨s, hr, hm, hp, hn⟩ := broken_escapes f
  refine hn (no_unapproved_effect (fun g => ?_) (broken_fresh f) hr _ hm hp)
  by_cases hg : g = f
  · rw [hg]; exact hf
  · exact others_hold f g hg

end Bypass
