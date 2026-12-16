/-
Lean 4 model of amendments to the derived layer of Formal Core v2 and of votable domains
(design/amendment.md, decision E42 and E39 of the 2026-12-15 judge synthesis). Core Lean
only, no Mathlib, no unfinished proofs. Self-contained: the CI checks every file on its own,
so the few notions shared with `CoreV2.lean` (deny rules, titles) are restated here in the
same shape.

The model has two tiers.
  * The entrenched core (`core`): the layer-0 forbidden operations, the individual-rights
    floor (every right op needs the consent of every owner) and the minimum notice period.
    No amendment can change it; it is pinned by `formal/core-v2/entrenched.lock.json`.
  * The derived layer (`Policy`): further denies, typed vote rules over declared commons,
    a larger floor, a longer notice period. An amendment replaces one derived policy by
    another, and is valid only if the result is still admissible (a conservative extension
    of the core), loosening waits out the old notice period, no vested grant is reduced
    without its grantor's signature and rights clarity does not regress.

Proved:
  votable domains: `votable_rights_disjoint`, `vote_never_permits_right`,
    `vote_void_on_owned`, `vote_binds_only_consenters`, `right_needs_every_owner`;
  conservative extension: `core_admissible`, `admissible_core_denied`,
    `admissible_right_not_votable`, `amendment_preserves_core`;
  tightening: `tightens_refl`, `tightens_trans`, `tighten_never_widens`;
  time lock: `tightening_immediate`, `loosening_waits`, `loosening_after_notice`,
    `no_widening_before_notice`;
  vested rights: `vested_not_reduced`;
  rights clarity (E39): `filter_length_mono`, `clarity_count_mono`, `transition_count_mono`,
    `transition_trans`, `transition_keeps_owners`;
  witnesses: `example`s instantiating the hypotheses of each, and `w_*` vectors.
-/

namespace Amend

/-! ### Typed operations -/

/-- The individual-rights set (spec 4.3): never votable, always needs every owner. -/
inductive RightOp
  | transfer | delete | disclose | spend
  deriving DecidableEq, Repr

def allRights : List RightOp := [.transfer, .delete, .disclose, .spend]

theorem allRights_complete (r : RightOp) : r ∈ allRights := by
  cases r <;> decide

/-- Typed matter classes: the only things that can be put to a vote. -/
inductive Matter
  | commonsUse | schedule | procedure | standard
  deriving DecidableEq, Repr

/-- Layer-0 forbidden operations (CoreV2 `forbidden_op`). -/
inductive Forbidden
  | deceive | retaliate | destroyTitle
  deriving DecidableEq, Repr

inductive Op
  | right (r : RightOp)
  | matter (m : Matter)
  | forbidden (f : Forbidden)
  | other (n : Nat)
  deriving DecidableEq, Repr

def Op.isRight : Op → Bool
  | .right _ => true
  | _ => false

def Op.matterOf : Op → Option Matter
  | .matter m => some m
  | _ => none

abbrev IsRight (o : Op) : Prop := o.isRight = true
abbrev Votable (o : Op) : Prop := o.matterOf.isSome = true

/-- The votable set and the rights set are disjoint. -/
theorem votable_rights_disjoint (o : Op) (hv : Votable o) : ¬ IsRight o := by
  cases o <;> simp [Votable, IsRight, Op.isRight, Op.matterOf] at hv ⊢

/-! ### Registry, policy, action -/

structure Registry where
  titles : List (Nat × Nat) := []
  disputed : List Nat := []
  deriving Repr

abbrev Owned (reg : Registry) (r : Nat) : Prop := ∃ t, t ∈ reg.titles ∧ t.1 = r

abbrev OwnersConsent (reg : Registry) (r : Nat) (cs : List Nat) : Prop :=
  ∀ t, t ∈ reg.titles → t.1 = r → t.2 ∈ cs

structure Deny where
  layer : Nat
  res : Option Nat
  op : Op
  deriving DecidableEq, Repr

/-- A vote rule: `k` of the electorate decide a matter of class `matter` over the commons
    resource `scope`. -/
structure VoteRule where
  matter : Matter
  scope : Nat
  k : Nat
  electorate : List Nat
  deriving DecidableEq, Repr

structure Policy where
  denies : List Deny := []
  votes : List VoteRule := []
  commons : List Nat := []
  floor : List Op := []
  notice : Int := 0
  deriving Repr

/-- A proposed act over one resource: who consented, who voted yes, whom it binds. -/
structure Act where
  res : Nat
  op : Op
  consenters : List Nat := []
  yes : List Nat := []
  bound : List Nat := []
  deriving Repr

abbrev DenyMatches (d : Deny) (r : Nat) (o : Op) : Prop :=
  (d.res = none ∨ d.res = some r) ∧ d.op = o

abbrev Denied (P : Policy) (r : Nat) (o : Op) : Prop :=
  ∃ d, d ∈ P.denies ∧ DenyMatches d r o

/-- Individual consent: the resource has an undisputed title and every owner consented. -/
abbrev Unanimous (reg : Registry) (a : Act) : Prop :=
  Owned reg a.res ∧ a.res ∉ reg.disputed ∧ OwnersConsent reg a.res a.consenters

/-- Each person once. -/
def dedup : List Nat → List Nat
  | [] => []
  | x :: xs => if xs.contains x then dedup xs else x :: dedup xs

/-- Distinct yes voters who are in the electorate. -/
def yesCount (v : VoteRule) (a : Act) : Nat :=
  ((dedup a.yes).filter (fun p => decide (p ∈ v.electorate))).length

/-- A vote passes only for a typed matter over a declared commons that no individual owns,
    with `k` yes votes from the electorate, and it binds only those who voted yes. -/
abbrev VotePasses (P : Policy) (reg : Registry) (a : Act) : Prop :=
  ∃ v, v ∈ P.votes ∧ a.op = .matter v.matter ∧ v.scope = a.res ∧ a.res ∈ P.commons ∧
    ¬ Owned reg a.res ∧ v.k ≤ yesCount v a ∧ (∀ p, p ∈ a.bound → p ∈ a.yes)

abbrev Permits (P : Policy) (reg : Registry) (a : Act) : Prop :=
  ¬ Denied P a.res a.op ∧ (Unanimous reg a ∨ (a.op ∉ P.floor ∧ VotePasses P reg a))

instance instDecPermits (P : Policy) (reg : Registry) (a : Act) : Decidable (Permits P reg a) :=
  inferInstanceAs (Decidable (¬ Denied P a.res a.op ∧
    (Unanimous reg a ∨ (a.op ∉ P.floor ∧ VotePasses P reg a))))

/-! ### Votable domains -/

theorem vote_never_permits_right (P : Policy) (reg : Registry) (a : Act)
    (h : VotePasses P reg a) : ¬ IsRight a.op := by
  obtain ⟨v, _, hop, _⟩ := h
  rw [hop]
  simp [IsRight, Op.isRight]

theorem vote_void_on_owned (P : Policy) (reg : Registry) (a : Act) (ho : Owned reg a.res) :
    ¬ VotePasses P reg a := by
  intro h
  obtain ⟨_, _, _, _, _, hno, _⟩ := h
  exact hno ho

theorem vote_binds_only_consenters (P : Policy) (reg : Registry) (a : Act)
    (h : VotePasses P reg a) : ∀ p, p ∈ a.bound → p ∈ a.yes := by
  obtain ⟨_, _, _, _, _, _, _, hb⟩ := h
  exact hb

/-- A right op, or any op over an individually owned resource, is permitted only with the
    consent of every owner, under every policy. -/
theorem right_needs_every_owner (P : Policy) (reg : Registry) (a : Act)
    (hp : Permits P reg a) (hr : IsRight a.op ∨ Owned reg a.res) : Unanimous reg a := by
  obtain ⟨_, hu | ⟨_, hv⟩⟩ := hp
  · exact hu
  · cases hr with
    | inl h => exact absurd h (vote_never_permits_right P reg a hv)
    | inr h => exact absurd hv (vote_void_on_owned P reg a h)

/-! ### The entrenched core and admissibility (conservative extension) -/

def coreDenies : List Deny :=
  [⟨0, none, .forbidden .deceive⟩, ⟨0, none, .forbidden .retaliate⟩,
   ⟨0, none, .forbidden .destroyTitle⟩]

/-- Minimum notice period for a loosening amendment: seven days, in seconds. -/
def minNotice : Int := 604800

def core : Policy :=
  { denies := coreDenies, floor := allRights.map Op.right, notice := minNotice }

def distinct : List Nat → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && distinct xs

/-- A derived policy is admissible iff it keeps every core deny, adds no layer-0 deny of its
    own (no new axiom), keeps the rights floor, keeps at least the minimum notice, and every
    vote rule needs at least one yes vote from a duplicate-free electorate over a declared
    commons that no individual owns. -/
abbrev Admissible (P : Policy) (reg : Registry) : Prop :=
  (∀ d, d ∈ coreDenies → d ∈ P.denies) ∧
  (∀ d, d ∈ P.denies → d.layer = 0 → d ∈ coreDenies) ∧
  (∀ r, r ∈ allRights → Op.right r ∈ P.floor) ∧
  minNotice ≤ P.notice ∧
  (∀ v, v ∈ P.votes → 1 ≤ v.k ∧ v.scope ∈ P.commons ∧ distinct v.electorate = true) ∧
  (∀ r, r ∈ P.commons → ¬ Owned reg r)

theorem core_admissible (reg : Registry) : Admissible core reg := by
  refine ⟨fun _ h => h, fun _ h _ => h, ?_, by decide, fun _ h => by simp [core] at h,
    fun _ h => by simp [core] at h⟩
  intro r _
  cases r <;> decide

/-- Every core deny still denies under every admissible policy. -/
theorem admissible_core_denied (P : Policy) (reg : Registry) (a : Act)
    (hP : Admissible P reg) (hd : Denied core a.res a.op) : ¬ Permits P reg a := by
  intro hp
  obtain ⟨d, hdm, hm⟩ := hd
  exact hp.1 ⟨d, hP.1 d hdm, hm⟩

/-- Under an admissible policy no right op is ever decided by a vote. -/
theorem admissible_right_not_votable (P : Policy) (reg : Registry) (a : Act)
    (_hP : Admissible P reg) (hr : IsRight a.op) (hp : Permits P reg a) : Unanimous reg a :=
  right_needs_every_owner P reg a hp (Or.inl hr)

/-! ### Tightening -/

/-- `Q` is at least as strict as `P`. -/
abbrev Tightens (P Q : Policy) : Prop :=
  (∀ d, d ∈ P.denies → d ∈ Q.denies) ∧
  (∀ v, v ∈ Q.votes → ∃ w, w ∈ P.votes ∧ w.matter = v.matter ∧ w.scope = v.scope ∧
      w.k ≤ v.k ∧ (∀ p, p ∈ v.electorate → p ∈ w.electorate)) ∧
  (∀ r, r ∈ Q.commons → r ∈ P.commons) ∧
  (∀ o, o ∈ P.floor → o ∈ Q.floor) ∧
  P.notice ≤ Q.notice

theorem tightens_refl (P : Policy) : Tightens P P :=
  ⟨fun _ h => h, fun v h => ⟨v, h, rfl, rfl, Nat.le_refl _, fun _ h => h⟩, fun _ h => h,
    fun _ h => h, Int.le_refl _⟩

theorem tightens_trans {P Q R : Policy} (h1 : Tightens P Q) (h2 : Tightens Q R) :
    Tightens P R := by
  obtain ⟨d1, v1, c1, f1, n1⟩ := h1
  obtain ⟨d2, v2, c2, f2, n2⟩ := h2
  refine ⟨fun d h => d2 d (d1 d h), ?_, fun r h => c1 r (c2 r h), fun o h => f2 o (f1 o h),
    Int.le_trans n1 n2⟩
  intro v hv
  obtain ⟨w, hw, hm, hs, hk, he⟩ := v2 v hv
  obtain ⟨u, hu, hm', hs', hk', he'⟩ := v1 w hw
  exact ⟨u, hu, hm'.trans hm, hs'.trans hs, Nat.le_trans hk' hk, fun p hp => he' p (he p hp)⟩

theorem filter_length_mono {α : Type} (p q : α → Bool) :
    ∀ (l : List α), (∀ x, x ∈ l → p x = true → q x = true) →
      (l.filter p).length ≤ (l.filter q).length
  | [], _ => by simp
  | x :: xs, h => by
    have ih := filter_length_mono p q xs (fun y hy => h y (List.mem_cons_of_mem _ hy))
    have hx := h x (by simp)
    cases hp : p x <;> cases hq : q x <;> simp [hp, hq] <;>
      first | omega | (simp [hp, hq] at hx)

/-- A tighter policy never permits what the looser one does not. -/
theorem tighten_never_widens {P Q : Policy} (reg : Registry) (a : Act) (ht : Tightens P Q)
    (hq : Permits Q reg a) : Permits P reg a := by
  obtain ⟨hd, hv, hc, hf, _⟩ := ht
  obtain ⟨hnd, hor⟩ := hq
  refine ⟨fun ⟨d, hdm, hm⟩ => hnd ⟨d, hd d hdm, hm⟩, ?_⟩
  cases hor with
  | inl hu => exact Or.inl hu
  | inr h =>
    obtain ⟨hnf, v, hvm, hop, hs, hcm, hno, hk, hb⟩ := h
    obtain ⟨w, hw, hwm, hws, hwk, hwe⟩ := hv v hvm
    refine Or.inr ⟨fun hf' => hnf (hf _ hf'), w, hw, hwm ▸ hop, hws.trans hs, hc _ hcm, hno, ?_, hb⟩
    have hmono : yesCount v a ≤ yesCount w a :=
      filter_length_mono _ _ _ (fun x _ hx => by
        simp only [decide_eq_true_eq] at hx ⊢
        exact hwe x hx)
    omega

/-! ### Amendments: conservative extension, time lock, vested rights, clarity -/

/-- A grant recorded by an owner (CoreV2 `grant/12`, the fields an amendment can affect). -/
structure Grant where
  grantor : Nat
  grantee : Nat
  res : Nat
  op : Op
  deriving DecidableEq, Repr

structure Amendment where
  base : Policy
  next : Policy
  proposedAt : Int
  notBefore : Int
  signers : List Nat
  deriving Repr

/-- The amendment newly denies something a grant covers. -/
abbrev Reduces (P Q : Policy) (g : Grant) : Prop :=
  Denied Q g.res g.op ∧ ¬ Denied P g.res g.op

/-- No vested grant is reduced unless its grantor signed the amendment. -/
abbrev VestedOK (am : Amendment) (gs : List Grant) : Prop :=
  ∀ g, g ∈ gs → Reduces am.base am.next g → g.grantor ∈ am.signers

/-- A loosening waits out the notice period of the policy it replaces (so it cannot shorten
    its own notice); a tightening is immediate. -/
abbrev NoticeOK (am : Amendment) : Prop :=
  Tightens am.base am.next ∨ am.proposedAt + am.base.notice ≤ am.notBefore

/-- Rights clarity of a resource (E39): undisputed and either titled or a declared commons. -/
abbrev Clear (P : Policy) (reg : Registry) (r : Nat) : Prop :=
  r ∉ reg.disputed ∧ (Owned reg r ∨ r ∈ P.commons)

/-- Rights-clarity non-regression over the resources `rs`, resource by resource. -/
abbrev ClarityOK (P Q : Policy) (reg : Registry) (rs : List Nat) : Prop :=
  ∀ r, r ∈ rs → Clear P reg r → Clear Q reg r

abbrev ValidAmendment (am : Amendment) (reg : Registry) (gs : List Grant) (rs : List Nat) :
    Prop :=
  Admissible am.next reg ∧ NoticeOK am ∧ VestedOK am gs ∧ ClarityOK am.base am.next reg rs

instance instDecAdmissible (P : Policy) (reg : Registry) : Decidable (Admissible P reg) :=
  have h1 : Decidable (∀ d, d ∈ coreDenies → d ∈ P.denies) := inferInstance
  have h2 : Decidable (∀ d, d ∈ P.denies → d.layer = 0 → d ∈ coreDenies) := inferInstance
  have h3 : Decidable (∀ r, r ∈ allRights → Op.right r ∈ P.floor) := inferInstance
  have h5 : Decidable (∀ v, v ∈ P.votes → 1 ≤ v.k ∧ v.scope ∈ P.commons ∧
      distinct v.electorate = true) := inferInstance
  have h6 : Decidable (∀ r, r ∈ P.commons → ¬ Owned reg r) := inferInstance
  @instDecidableAnd _ _ h1 (@instDecidableAnd _ _ h2 (@instDecidableAnd _ _ h3
    (@instDecidableAnd _ _ inferInstance (@instDecidableAnd _ _ h5 h6))))

instance instDecTightens (P Q : Policy) : Decidable (Tightens P Q) :=
  have h1 : Decidable (∀ d, d ∈ P.denies → d ∈ Q.denies) := inferInstance
  have h2 : Decidable (∀ v, v ∈ Q.votes → ∃ w, w ∈ P.votes ∧ w.matter = v.matter ∧
      w.scope = v.scope ∧ w.k ≤ v.k ∧ (∀ p, p ∈ v.electorate → p ∈ w.electorate)) :=
    inferInstance
  have h3 : Decidable (∀ r, r ∈ Q.commons → r ∈ P.commons) := inferInstance
  have h4 : Decidable (∀ o, o ∈ P.floor → o ∈ Q.floor) := inferInstance
  @instDecidableAnd _ _ h1 (@instDecidableAnd _ _ h2 (@instDecidableAnd _ _ h3
    (@instDecidableAnd _ _ h4 inferInstance)))

instance instDecValidAmendment (am : Amendment) (reg : Registry) (gs : List Grant)
    (rs : List Nat) : Decidable (ValidAmendment am reg gs rs) :=
  have h2 : Decidable (NoticeOK am) := inferInstanceAs (Decidable (_ ∨ _))
  have h3 : Decidable (VestedOK am gs) := inferInstance
  have h4 : Decidable (ClarityOK am.base am.next reg rs) := inferInstance
  @instDecidableAnd _ _ inferInstance (@instDecidableAnd _ _ h2 (@instDecidableAnd _ _ h3 h4))

/-- The policy in force at time `t`. -/
def PolicyAt (am : Amendment) (t : Int) : Policy :=
  if Tightens am.base am.next then am.next
  else if am.notBefore ≤ t then am.next else am.base

/-- An amendment's result keeps every entrenched clause: core denies still deny, and right
    ops still need every owner. -/
theorem amendment_preserves_core (am : Amendment) (reg : Registry) (gs : List Grant)
    (rs : List Nat) (hv : ValidAmendment am reg gs rs) (a : Act) :
    (Denied core a.res a.op → ¬ Permits am.next reg a) ∧
    (IsRight a.op → Permits am.next reg a → Unanimous reg a) :=
  ⟨admissible_core_denied am.next reg a hv.1,
   fun hr hp => admissible_right_not_votable am.next reg a hv.1 hr hp⟩

theorem tightening_immediate (am : Amendment) (t : Int) (h : Tightens am.base am.next) :
    PolicyAt am t = am.next := by
  unfold PolicyAt
  rw [ite_eq_left h]

theorem loosening_waits (am : Amendment) (reg : Registry) (gs : List Grant) (rs : List Nat)
    (hv : ValidAmendment am reg gs rs) (h : ¬ Tightens am.base am.next) (t : Int)
    (ht : t < am.proposedAt + am.base.notice) : PolicyAt am t = am.base := by
  unfold PolicyAt
  rw [ite_eq_right h]
  have hn : am.proposedAt + am.base.notice ≤ am.notBefore := by
    cases hv.2.1 with
    | inl h' => exact absurd h' h
    | inr h' => exact h'
  have : ¬ am.notBefore ≤ t := by omega
  rw [ite_eq_right this]

theorem loosening_after_notice (am : Amendment) (t : Int) (h : am.notBefore ≤ t) :
    PolicyAt am t = am.next := by
  unfold PolicyAt
  split <;> simp_all

/-- Before the notice period ends nothing is permitted that the old policy did not permit. -/
theorem no_widening_before_notice (am : Amendment) (reg : Registry) (gs : List Grant)
    (rs : List Nat) (hv : ValidAmendment am reg gs rs) (t : Int)
    (ht : t < am.proposedAt + am.base.notice) (a : Act)
    (hp : Permits (PolicyAt am t) reg a) : Permits am.base reg a := by
  by_cases h : Tightens am.base am.next
  · rw [tightening_immediate am t h] at hp
    exact tighten_never_widens reg a h hp
  · rw [loosening_waits am reg gs rs hv h t ht] at hp
    exact hp

/-- A valid amendment never newly denies a vested grant whose grantor did not sign it. -/
theorem vested_not_reduced (am : Amendment) (reg : Registry) (gs : List Grant)
    (rs : List Nat) (hv : ValidAmendment am reg gs rs) (g : Grant) (hg : g ∈ gs)
    (hs : g.grantor ∉ am.signers) (hb : ¬ Denied am.base g.res g.op) :
    ¬ Denied am.next g.res g.op :=
  fun hd => hs (hv.2.2.1 g hg ⟨hd, hb⟩)

/-- Per-resource non-regression implies the count of clear resources does not fall. -/
theorem clarity_count_mono (am : Amendment) (reg : Registry) (gs : List Grant) (rs : List Nat)
    (hv : ValidAmendment am reg gs rs) :
    (rs.filter (fun r => decide (Clear am.base reg r))).length ≤
      (rs.filter (fun r => decide (Clear am.next reg r))).length :=
  filter_length_mono _ _ rs (fun x hx h => by
    simp only [decide_eq_true_eq] at h ⊢
    exact hv.2.2.2 x hx h)

/-- A transition of the registry (E39): no resource goes from clear to unclear, and no
    owner leaves a title unless that owner signed a release `(owner, resource)`. -/
abbrev TransitionOK (P : Policy) (reg reg' : Registry) (rs : List Nat)
    (releases : List (Nat × Nat)) : Prop :=
  ∀ r, r ∈ rs → (Clear P reg r → Clear P reg' r) ∧
    (∀ t, t ∈ reg.titles → t.1 = r → t ∈ reg'.titles ∨ (t.2, r) ∈ releases)

theorem transition_count_mono (P : Policy) (reg reg' : Registry) (rs : List Nat)
    (rel : List (Nat × Nat)) (h : TransitionOK P reg reg' rs rel) :
    (rs.filter (fun r => decide (Clear P reg r))).length ≤
      (rs.filter (fun r => decide (Clear P reg' r))).length :=
  filter_length_mono _ _ rs (fun x hx hc => by
    simp only [decide_eq_true_eq] at hc ⊢
    exact (h x hx).1 hc)

theorem transition_trans (P : Policy) (r1 r2 r3 : Registry) (rs : List Nat)
    (rel : List (Nat × Nat)) (h1 : TransitionOK P r1 r2 rs rel)
    (h2 : TransitionOK P r2 r3 rs rel) : TransitionOK P r1 r3 rs rel := by
  intro r hr
  refine ⟨fun hc => (h2 r hr).1 ((h1 r hr).1 hc), ?_⟩
  intro t ht htr
  cases (h1 r hr).2 t ht htr with
  | inl h' => exact (h2 r hr).2 t h' htr
  | inr h' => exact Or.inr h'

/-- An owner who signed no release keeps every title through a valid transition. -/
theorem transition_keeps_owners (P : Policy) (reg reg' : Registry) (rs : List Nat)
    (rel : List (Nat × Nat)) (h : TransitionOK P reg reg' rs rel) (t : Nat × Nat)
    (ht : t ∈ reg.titles) (hr : t.1 ∈ rs) (hn : (t.2, t.1) ∉ rel) : t ∈ reg'.titles := by
  cases (h t.1 hr).2 t ht rfl with
  | inl h' => exact h'
  | inr h' => exact absurd h' hn

/-! ### Witnesses (non-vacuity) -/

/-- Registry: person 1 owns resource 100; resource 200 is a commons nobody owns. -/
def wReg : Registry := { titles := [(100, 1)] }

/-- A loosened policy: a schedule vote over commons 200, 2 of the electorate [1, 2, 3]. -/
def wLoose : Policy :=
  { core with votes := [⟨.schedule, 200, 2, [1, 2, 3]⟩], commons := [200] }

/-- A tightened policy: also deny `disclose` on resource 100 (layer 1). -/
def wTight : Policy := { core with denies := coreDenies ++ [⟨1, some 100, .right .disclose⟩] }

def wGrant : Grant := { grantor := 1, grantee := 10, res := 100, op := .right .disclose }

def wLooseAm : Amendment :=
  { base := core, next := wLoose, proposedAt := 0, notBefore := minNotice, signers := [7, 8] }

def wTightAm : Amendment :=
  { base := core, next := wTight, proposedAt := 0, notBefore := 0, signers := [7, 8, 1] }

theorem w_core_admissible : Admissible core wReg := core_admissible wReg
theorem w_loose_valid : ValidAmendment wLooseAm wReg [wGrant] [100, 200] := by decide
theorem w_loose_is_loosening : ¬ Tightens wLooseAm.base wLooseAm.next := by decide
theorem w_tight_valid : ValidAmendment wTightAm wReg [wGrant] [100, 200] := by decide
theorem w_tight_is_tightening : Tightens wTightAm.base wTightAm.next := by decide

/-- Without the grantor's signature the tightening reduces a vested grant. -/
theorem w_vested_rejected :
    ¬ VestedOK { wTightAm with signers := [7, 8] } [wGrant] := by decide

/-- A loosening with too short a notice is not valid. -/
theorem w_short_notice_rejected :
    ¬ NoticeOK { wLooseAm with notBefore := minNotice - 1 } := by decide

/-- A vote rule over an owned resource is not admissible. -/
theorem w_vote_over_owned_rejected :
    ¬ Admissible { wLoose with votes := [⟨.schedule, 100, 2, [1, 2]⟩], commons := [100] }
      wReg := by decide

/-- Dropping a right from the floor, or adding a layer-0 deny, is not admissible. -/
theorem w_floor_drop_rejected :
    ¬ Admissible { core with floor := [.right .transfer] } wReg := by decide
theorem w_new_axiom_rejected :
    ¬ Admissible { core with denies := coreDenies ++ [⟨0, none, .other 5⟩] } wReg := by decide

/-- Removing a commons declaration makes 200 unclear: a clarity regression. -/
theorem w_clarity_regression :
    ¬ ClarityOK wLoose core wReg [100, 200] := by decide

/-- The vote passes and binds only yes voters; the same vote over owned 100 is void. -/
def wVote : Act := { res := 200, op := .matter .schedule, yes := [1, 2], bound := [1, 2] }
theorem w_vote_passes : Permits wLoose wReg wVote := by decide
theorem w_vote_binds_nonvoter_rejected :
    ¬ Permits wLoose wReg { wVote with bound := [1, 2, 3] } := by decide
theorem w_vote_owned_void :
    ¬ Permits wLoose wReg { wVote with res := 100 } := by decide
def wTransfer : Act := { res := 100, op := .right .transfer }
theorem w_right_needs_owner :
    ¬ Permits wLoose wReg wTransfer ∧ Permits wLoose wReg { wTransfer with consenters := [1] } := by
  decide

/-- Time lock: before the notice ends the loosening is not in force, after it is. -/
theorem w_time_lock :
    (PolicyAt wLooseAm (minNotice - 1)).votes = [] ∧
      (PolicyAt wLooseAm minNotice).votes = wLoose.votes ∧
      (PolicyAt wTightAm 0).denies = wTight.denies := by decide

example : ¬ Permits core wReg wVote ∧ Permits wLoose wReg wVote := by decide

end Amend