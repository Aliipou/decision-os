/-
Lean 4 model of federation (design/federation.md, judge-synthesis workstream G). Core Lean
only, no Mathlib, no unfinished proofs, self-contained.

  * Constitution-hash handshake: bilateral, at the start of every interaction; a peer whose
    constitution hash differs from ours is refused, never negotiated with.
  * Nested scopes: a child scope can only add to its parent's rights floor; a local rule can
    never waive a right of any ancestor's floor.
  * Membership by individual signed pledges; authority of a scope is the count of live
    pledges; exit is unilateral (no other party's input can keep a member bound).
  * Exit with data portability: the export of an owner holds every grant, consent and audit
    entry that names the owner, and nothing else.
  * Plural issuers: acceptance needs at least two distinct issuers; no single key decides.

Proved: `proceed_same_constitution`, `mismatch_refuses`, `bilateral_same_transcript`,
`bilateral_same_constitution`, `no_interaction_without_handshake`,
`one_interaction_per_handshake`, `child_floor_contains_ancestor`,
`local_rule_cannot_lower_floor`, `binds_only_members`, `exit_unblockable`,
`exit_never_adds_members`, `authority_needs_live_pledges`, `export_complete_grants`,
`export_complete_consents`, `export_complete_audit`, `export_only_owner`,
`mem_dedup`, `no_single_authority`, and the witnesses `w_*`.
-/

namespace Fed

/-! ### Handshake -/

structure Hello where
  party : Nat
  constitution : Nat
  nonce : Nat
  deriving DecidableEq, Repr

inductive Refusal
  | selfHandshake | badSignature | constitutionMismatch | replay
  deriving DecidableEq, Repr

inductive HS
  | proceed (transcript : Hello × Hello)
  | refuse (r : Refusal)
  deriving DecidableEq, Repr

/-- The transcript orders the two hellos by nonce, so both sides compute the same one. -/
def transcript (a b : Hello) : Hello × Hello :=
  if a.nonce ≤ b.nonce then (a, b) else (b, a)

/-- One side's check of a handshake: `mine` is its own constitution hash, `sigOk` whether
    the peer's hello signature verified, `seen` the nonces it has already accepted. -/
def handshake (mine : Nat) (sigOk : Bool) (seen : List Nat) (me peer : Hello) : HS :=
  if me.party = peer.party then .refuse .selfHandshake
  else if sigOk = false then .refuse .badSignature
  else if peer.constitution ≠ mine ∨ me.constitution ≠ mine then .refuse .constitutionMismatch
  else if peer.nonce ∈ seen ∨ peer.nonce = me.nonce then .refuse .replay
  else .proceed (transcript me peer)

theorem handshake_proceed_iff (mine : Nat) (ok : Bool) (seen : List Nat) (me peer : Hello)
    (t : Hello × Hello) :
    handshake mine ok seen me peer = .proceed t ↔
      me.party ≠ peer.party ∧ ok = true ∧ peer.constitution = mine ∧
        me.constitution = mine ∧ peer.nonce ∉ seen ∧ peer.nonce ≠ me.nonce ∧
        t = transcript me peer := by
  unfold handshake
  split
  · rename_i h1
    simp only [reduceCtorEq, false_iff]
    exact fun h => h.1 h1
  · rename_i h1
    split
    · rename_i h2
      simp only [reduceCtorEq, false_iff]
      intro h; rw [h.2.1] at h2; exact Bool.noConfusion h2
    · rename_i h2
      split
      · rename_i h3
        simp only [reduceCtorEq, false_iff]
        intro ⟨_, _, hp, hm, _⟩
        cases h3 with
        | inl h => exact h hp
        | inr h => exact h hm
      · rename_i h3
        split
        · rename_i h4
          simp only [reduceCtorEq, false_iff]
          intro ⟨_, _, _, _, hs, hn, _⟩
          cases h4 with
          | inl h => exact hs h
          | inr h => exact hn h
        · rename_i h4
          simp only [not_or, Decidable.not_not] at h3 h4
          have hok : ok = true := by cases ok <;> simp_all
          simp only [HS.proceed.injEq]
          constructor
          · intro h; exact ⟨h1, hok, h3.1, h3.2, h4.1, h4.2, h.symm⟩
          · intro ⟨_, _, _, _, _, _, h⟩; exact h.symm
theorem proceed_same_constitution (mine : Nat) (ok : Bool) (seen : List Nat) (me peer : Hello)
    (t : Hello × Hello) (h : handshake mine ok seen me peer = .proceed t) :
    me.constitution = mine ∧ peer.constitution = mine := by
  have := (handshake_proceed_iff mine ok seen me peer t).1 h
  exact ⟨this.2.2.2.1, this.2.2.1⟩

/-- A peer with another constitution hash is refused, whatever else holds. -/
theorem mismatch_refuses (mine : Nat) (ok : Bool) (seen : List Nat) (me peer : Hello)
    (h : peer.constitution ≠ me.constitution) (t : Hello × Hello) :
    handshake mine ok seen me peer ≠ .proceed t := by
  intro hp
  have ⟨hm, hpc⟩ := proceed_same_constitution mine ok seen me peer t hp
  exact h (hpc.trans hm.symm)

/-- Bilateral: when both sides proceed they hold the same transcript. -/
theorem bilateral_same_transcript (mA mB : Nat) (okA okB : Bool) (sA sB : List Nat)
    (a b : Hello) (t t' : Hello × Hello) (hA : handshake mA okA sA a b = .proceed t)
    (hB : handshake mB okB sB b a = .proceed t') : t = t' := by
  have ha := (handshake_proceed_iff _ _ _ _ _ _).1 hA
  have hb := (handshake_proceed_iff _ _ _ _ _ _).1 hB
  rw [ha.2.2.2.2.2.2, hb.2.2.2.2.2.2]
  have hne : b.nonce ≠ a.nonce := ha.2.2.2.2.2.1
  unfold transcript
  by_cases h1 : a.nonce ≤ b.nonce
  · have h2 : ¬ b.nonce ≤ a.nonce := by omega
    simp [h1, h2]
  · have h2 : b.nonce ≤ a.nonce := by omega
    simp [h1, h2]

theorem bilateral_same_constitution (mA mB : Nat) (okA okB : Bool) (sA sB : List Nat)
    (a b : Hello) (t t' : Hello × Hello) (hA : handshake mA okA sA a b = .proceed t)
    (hB : handshake mB okB sB b a = .proceed t') : mA = mB := by
  have ha := proceed_same_constitution _ _ _ _ _ _ hA
  have hb := proceed_same_constitution _ _ _ _ _ _ hB
  exact ha.1.symm.trans hb.2

/-- Every interaction starts with its own completed handshake, used once. -/
def beginInteraction (completed used : List (Hello × Hello)) (t : Hello × Hello) :
    Option (List (Hello × Hello)) :=
  if t ∈ completed ∧ t ∉ used then some (t :: used) else none

theorem no_interaction_without_handshake (completed used : List (Hello × Hello))
    (t : Hello × Hello) (u : List (Hello × Hello))
    (h : beginInteraction completed used t = some u) : t ∈ completed := by
  unfold beginInteraction at h
  by_cases hc : t ∈ completed ∧ t ∉ used
  · exact hc.1
  · rw [ite_eq_right hc] at h; cases h

theorem one_interaction_per_handshake (completed used : List (Hello × Hello))
    (t : Hello × Hello) (u : List (Hello × Hello))
    (h : beginInteraction completed used t = some u) :
    beginInteraction completed u t = none := by
  unfold beginInteraction at h ⊢
  by_cases hc : t ∈ completed ∧ t ∉ used
  · rw [ite_eq_left hc] at h
    cases h
    simp
  · rw [ite_eq_right hc] at h; cases h

/-! ### Nested scopes -/

structure Scope where
  id : Nat
  parent : Option Nat
  floor : List Nat
  members : List Nat
  deriving DecidableEq, Repr

/-- A scope chain, leaf first, root last; every child keeps its parent's floor. -/
def ChainOK : List Scope → Prop
  | [] => False
  | [s] => s.parent = none
  | s :: p :: rest => s.parent = some p.id ∧ (∀ x, x ∈ p.floor → x ∈ s.floor) ∧
      ChainOK (p :: rest)

theorem child_floor_contains_ancestor : ∀ (l : List Scope) (leaf : Scope),
    ChainOK (leaf :: l) → ∀ s, s ∈ l → ∀ x, x ∈ s.floor → x ∈ leaf.floor
  | [], _, _, s, hs, _, _ => by simp at hs
  | p :: rest, leaf, h, s, hs, x, hx => by
    obtain ⟨_, hsub, hrest⟩ := h
    cases List.mem_cons.1 hs with
    | inl he => subst he; exact hsub x hx
    | inr hin => exact hsub x (child_floor_contains_ancestor rest p hrest s hin x hx)

/-- A local rule may waive op `x` in the leaf scope only if `x` is not on its floor. -/
abbrev Waivable (leaf : Scope) (x : Nat) : Prop := x ∉ leaf.floor

theorem local_rule_cannot_lower_floor (l : List Scope) (leaf : Scope)
    (h : ChainOK (leaf :: l)) (s : Scope) (hs : s ∈ leaf :: l) (x : Nat)
    (hx : x ∈ s.floor) : ¬ Waivable leaf x := by
  intro hw
  cases List.mem_cons.1 hs with
  | inl he => subst he; exact hw hx
  | inr hin => exact hw (child_floor_contains_ancestor l leaf h s hin x hx)

/-! ### Pledges, exit, authority -/

structure Pledge where
  person : Nat
  scope : Nat
  constitution : Nat
  since : Int
  upto : Int
  deriving DecidableEq, Repr

structure Exit where
  person : Nat
  scope : Nat
  time : Int
  deriving DecidableEq, Repr

/-- A pledge is live at `t` if it is in its term and no exit of the same person from the
    same scope falls in `[since, t]`. Rejoining takes a newer pledge of the person's own. -/
abbrev Live (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int) (p : Nat) : Prop :=
  ∃ x, x ∈ ps ∧ x.person = p ∧ x.scope = s ∧ x.constitution = c ∧ x.since ≤ t ∧ t < x.upto ∧
    ¬ ∃ e, e ∈ es ∧ e.person = p ∧ e.scope = s ∧ x.since ≤ e.time ∧ e.time ≤ t

def dedup : List Nat → List Nat
  | [] => []
  | x :: xs => if xs.contains x then dedup xs else x :: dedup xs

theorem mem_dedup (x : Nat) : ∀ (l : List Nat), x ∈ dedup l ↔ x ∈ l
  | [] => by simp [dedup]
  | y :: ys => by
    have ih := mem_dedup x ys
    unfold dedup
    by_cases h : ys.contains y = true
    · rw [ite_eq_left h, ih]
      have hy : y ∈ ys := by simpa using h
      constructor
      · intro hx; exact List.mem_cons_of_mem _ hx
      · intro hx
        cases List.mem_cons.1 hx with
        | inl he => subst he; exact hy
        | inr hin => exact hin
    · rw [ite_eq_right h]
      simp [ih]

def members (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int) : List Nat :=
  (dedup (ps.map Pledge.person)).filter (fun p => decide (Live ps es c s t p))

/-- A scope binds a person only if the person is a live pledged member. -/
abbrev Binds (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int) (p : Nat) : Prop :=
  p ∈ members ps es c s t

theorem binds_only_members (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int) (p : Nat)
    (h : Binds ps es c s t p) : Live ps es c s t p := by
  unfold Binds members at h
  exact of_decide_eq_true (List.mem_filter.1 h).2

/-- Exit needs only the member's own record: after it, the member is bound again only by a
    pledge made later than the exit (which, on the wire, only the member can sign). -/
theorem exit_unblockable (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int) (e : Exit)
    (he : e ∈ es) (hs : e.scope = s) (ht : e.time ≤ t) (hb : Binds ps es c s t e.person) :
    ∃ x, x ∈ ps ∧ x.person = e.person ∧ e.time < x.since := by
  obtain ⟨x, hx, hp, hsc, _, _, _, hno⟩ := binds_only_members ps es c s t e.person hb
  refine ⟨x, hx, hp, ?_⟩
  by_cases hlt : e.time < x.since
  · exact hlt
  · exact absurd ⟨e, he, rfl, hs, by omega, ht⟩ hno

theorem exit_never_adds_members (ps : List Pledge) (es es' : List Exit) (c s : Nat) (t : Int)
    (p : Nat) (h : Binds ps (es' ++ es) c s t p) : Binds ps es c s t p := by
  unfold Binds members at h ⊢
  have ⟨hm, hl⟩ := List.mem_filter.1 h
  obtain ⟨x, hx, h1, h2, h3, h4, h5, hno⟩ := of_decide_eq_true hl
  refine List.mem_filter.2 ⟨hm, decide_eq_true ⟨x, hx, h1, h2, h3, h4, h5, ?_⟩⟩
  intro ⟨e, he, e1, e2, e3, e4⟩
  exact hno ⟨e, List.mem_append_right _ he, e1, e2, e3, e4⟩
/-- The authority of a scope root is the count of live pledges. -/
abbrev Authority (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int) (k : Nat) : Prop :=
  1 ≤ k ∧ k ≤ (members ps es c s t).length

theorem authority_needs_live_pledges (ps : List Pledge) (es : List Exit) (c s : Nat) (t : Int)
    (k : Nat) (h : Authority ps es c s t k) : ∃ p, Live ps es c s t p := by
  match hm : members ps es c s t with
  | [] => simp only [Authority, hm, List.length_nil] at h; omega
  | p :: _ =>
    exact ⟨p, binds_only_members ps es c s t p (by unfold Binds; rw [hm]; simp)⟩

/-! ### Exit with data portability -/

structure G where
  grantor : Nat
  grantee : Nat
  res : Nat
  deriving DecidableEq, Repr

structure C where
  person : Nat
  action : Nat
  deriving DecidableEq, Repr

structure Entry where
  seq : Nat
  subjects : List Nat
  deriving DecidableEq, Repr

structure State where
  grants : List G := []
  consents : List C := []
  audit : List Entry := []
  deriving Repr

def exportOf (o : Nat) (st : State) : State :=
  { grants := st.grants.filter (fun g => g.grantor == o || g.grantee == o),
    consents := st.consents.filter (fun c => c.person == o),
    audit := st.audit.filter (fun e => e.subjects.contains o) }

theorem export_complete_grants (o : Nat) (st : State) (g : G) (hg : g ∈ st.grants)
    (ho : g.grantor = o ∨ g.grantee = o) : g ∈ (exportOf o st).grants := by
  unfold exportOf
  simp only [List.mem_filter, Bool.or_eq_true, beq_iff_eq]
  exact ⟨hg, ho⟩

theorem export_complete_consents (o : Nat) (st : State) (c : C) (hc : c ∈ st.consents)
    (ho : c.person = o) : c ∈ (exportOf o st).consents := by
  unfold exportOf
  simp only [List.mem_filter, beq_iff_eq]
  exact ⟨hc, ho⟩

theorem export_complete_audit (o : Nat) (st : State) (e : Entry) (he : e ∈ st.audit)
    (ho : o ∈ e.subjects) : e ∈ (exportOf o st).audit := by
  unfold exportOf
  simp only [List.mem_filter, List.contains_iff_mem]
  exact ⟨he, ho⟩

theorem export_only_owner (o : Nat) (st : State) :
    (∀ g, g ∈ (exportOf o st).grants → g.grantor = o ∨ g.grantee = o) ∧
    (∀ c, c ∈ (exportOf o st).consents → c.person = o) ∧
    (∀ e, e ∈ (exportOf o st).audit → o ∈ e.subjects) := by
  unfold exportOf
  refine ⟨fun g h => ?_, fun c h => ?_, fun e h => ?_⟩
  · simpa using (List.mem_filter.1 h).2
  · simpa using (List.mem_filter.1 h).2
  · simpa using (List.mem_filter.1 h).2

/-! ### Plural issuers -/

def validSigners (issuers sigs : List Nat) : List Nat :=
  dedup (sigs.filter (fun s => decide (s ∈ issuers)))

abbrev Accepted (issuers sigs : List Nat) (k : Nat) : Prop :=
  2 ≤ k ∧ k ≤ (validSigners issuers sigs).length

theorem dedup_cons_not_mem : ∀ (l : List Nat) (x : Nat) (xs : List Nat),
    dedup l = x :: xs → x ∉ xs
  | [], _, _, h => by simp [dedup] at h
  | y :: ys, x, xs, h => by
    unfold dedup at h
    by_cases hc : ys.contains y = true
    · rw [ite_eq_left hc] at h; exact dedup_cons_not_mem ys x xs h
    · rw [ite_eq_right hc] at h
      simp only [List.cons.injEq] at h
      obtain ⟨hx, hxs⟩ := h
      subst hx; subst hxs
      intro hm
      exact hc (by simpa using (mem_dedup _ ys).1 hm)

/-- Acceptance always rests on two distinct issuers' signatures. -/
theorem no_single_authority (issuers sigs : List Nat) (k : Nat) (h : Accepted issuers sigs k) :
    ∃ i j, i ≠ j ∧ i ∈ sigs ∧ j ∈ sigs ∧ i ∈ issuers ∧ j ∈ issuers := by
  obtain ⟨hk, hl⟩ := h
  match hv : validSigners issuers sigs with
  | [] => rw [hv] at hl; simp at hl; omega
  | [_] => rw [hv] at hl; simp at hl; omega
  | i :: j :: rest =>
    have hni := dedup_cons_not_mem _ i (j :: rest) hv
    have mem : ∀ x, x ∈ validSigners issuers sigs → x ∈ sigs ∧ x ∈ issuers := by
      intro x hx
      unfold validSigners at hx
      have := (List.mem_filter.1 ((mem_dedup x _).1 hx))
      exact ⟨this.1, of_decide_eq_true this.2⟩
    have hi := mem i (by rw [hv]; simp)
    have hj := mem j (by rw [hv]; simp)
    exact ⟨i, j, fun he => hni (by rw [he]; simp), hi.1, hj.1, hi.2, hj.2⟩

/-! ### Witnesses -/

def hA : Hello := { party := 1, constitution := 77, nonce := 10 }
def hB : Hello := { party := 2, constitution := 77, nonce := 20 }

theorem w_handshake_proceeds :
    handshake 77 true [] hA hB = .proceed (hA, hB) ∧
      handshake 77 true [] hB hA = .proceed (hA, hB) := by decide
theorem w_handshake_mismatch :
    handshake 77 true [] hA { hB with constitution := 78 } = .refuse .constitutionMismatch := by
  decide
theorem w_handshake_replay :
    handshake 77 true [20] hA hB = .refuse .replay := by decide
theorem w_handshake_badsig : handshake 77 false [] hA hB = .refuse .badSignature := by decide
theorem w_interaction :
    beginInteraction [(hA, hB)] [] (hA, hB) = some [(hA, hB)] ∧
      beginInteraction [(hA, hB)] [(hA, hB)] (hA, hB) = none ∧
      beginInteraction [] [] (hA, hB) = none := by decide

def root : Scope := { id := 1, parent := none, floor := [1, 2], members := [] }
def child : Scope := { id := 2, parent := some 1, floor := [1, 2, 3], members := [] }

example : ChainOK [child, root] := by
  refine ⟨rfl, ?_, rfl⟩
  intro x hx
  simp [root] at hx
  simp [child]
  omega
theorem w_lowering_child_rejected :
    ¬ ChainOK [{ child with floor := [1] }, root] := by
  intro ⟨_, h, _⟩
  have := h 2 (by simp [root])
  simp at this

def ps : List Pledge := [⟨1, 5, 77, 0, 100⟩, ⟨2, 5, 77, 0, 100⟩, ⟨3, 5, 78, 0, 100⟩]

theorem w_members :
    members ps [] 77 5 10 = [1, 2] ∧ members ps [⟨2, 5, 9⟩] 77 5 10 = [1] ∧
      members ps [] 77 5 100 = [] ∧
      members (ps ++ [⟨2, 5, 77, 20, 100⟩]) [⟨2, 5, 9⟩] 77 5 30 = [1, 2] := by decide
example : Authority ps [] 77 5 10 2 := by decide
example : ¬ Authority ps [⟨2, 5, 9⟩] 77 5 10 2 := by decide

theorem w_plural : Accepted [1, 2, 3] [1, 2] 2 ∧ ¬ Accepted [1, 2, 3] [1, 1] 2 ∧
    ¬ Accepted [1, 2, 3] [1] 1 := by decide

def st0 : State :=
  { grants := [⟨1, 10, 100⟩, ⟨2, 10, 101⟩], consents := [⟨1, 5⟩, ⟨2, 6⟩],
    audit := [⟨0, [1, 2]⟩, ⟨1, [2]⟩] }

theorem w_export :
    (exportOf 1 st0).grants = [⟨1, 10, 100⟩] ∧ (exportOf 1 st0).consents = [⟨1, 5⟩] ∧
      (exportOf 1 st0).audit = [⟨0, [1, 2]⟩] := by decide
end Fed
