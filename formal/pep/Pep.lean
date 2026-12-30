/-
Lean 4 model of two parts of crates/dos-pep (design/pep.md, `check.rs` rows 15 and 16,
`lib.rs::execute`): the composition of the final verdict, and the one-time spend of the
token. Core Lean only.

Part 1, composition. Rust: `effective = meet(signed, compose_with(authority, evaluators))`
where `compose_with` folds `meet` over the evaluators starting at the authority verdict. The
lattice is restated from formal/audit/Verdict.lean (each file is checked on its own, so it
cannot import); the proofs of the lattice facts are the same.
  * `final_rank_authority`, `final_rank_evaluator`, `final_rank_signed`: the final verdict is
    at least as restrictive as the authority verdict, every evaluator verdict and the signed
    verdict (no amplification);
  * `final_permitting`: it permits only if all of them permit;
  * `final_allow_needs_authority`, `empty_evaluators_allow_needs_authority`: ALLOW needs the
    authority to say ALLOW, with an empty evaluator set too (the fold starts at the authority).

Part 2, spend. State: the set of spent records `(token id, expiry)`. The PEP clock keeps a
high-water mark (`max`), a store may drop a record only once it is expired, and the PEP
refuses an expired token before it reaches the store. An operation is a spend (with an effect
that may fail), a garbage collection, an unavailable store, or any other step.
  * `second_spend_refused`: after a first spend, a second spend of the same id is refused;
  * `spent_stays_spent`: after a spend, for every later sequence of operations the token is
    spent or expired (the invariant `Held`);
  * `no_second_grant`: on any later trace no operation grants the token again;
  * `effect_failure_irrelevant`: whether the effect fails does not change the state (the spend
    is never rolled back);
  * `store_down_refuses`: an unavailable store grants nothing and changes nothing;
  * `witness_*`: the model is not vacuous (a first spend is granted; the same token later is
    refused), and `reuse_after_expiry_with_new_expiry` shows the assumption below is needed.

Assumptions: a token id is bound to one expiry (the kernel mints unique ids, and the expiry is
signed together with the id). If two validly signed decisions carried the same id with
different expiries, a record garbage-collected after the first expiry would let the second be
spent: `reuse_after_expiry_with_new_expiry` is the concrete trace. Ed25519 and SHA-256 are not
modelled. Not modelled: concurrency (the store's atomic test-and-set is the abstraction
`trySpend`), crashes between audit and spend, the other check rows.
-/

namespace Pep

/-! ### Verdict lattice (restated from formal/audit/Verdict.lean) -/

inductive Verdict
  | allow | limit | contain | defer | deny
  deriving DecidableEq, Repr

open Verdict

def rank : Verdict → Nat
  | allow => 0 | limit => 1 | contain => 2 | defer => 3 | deny => 4

def permitting : Verdict → Bool
  | allow | limit | contain => true
  | defer | deny => false

def meet (a b : Verdict) : Verdict := if rank b ≤ rank a then a else b

def composeWith (authority : Verdict) (evs : List Verdict) : Verdict :=
  evs.foldl meet authority

/-- Rust `check.rs`: `meet(signed, compose_with(req.authority, req.evaluators))`. -/
def final (signed authority : Verdict) (evs : List Verdict) : Verdict :=
  meet signed (composeWith authority evs)

theorem meet_rank_ge (a b : Verdict) :
    rank a ≤ rank (meet a b) ∧ rank b ≤ rank (meet a b) := by
  cases a <;> cases b <;> decide

theorem meet_permitting (a b : Verdict) :
    permitting (meet a b) = (permitting a && permitting b) := by
  cases a <;> cases b <;> decide

theorem composeWith_rank (auth : Verdict) (evs : List Verdict) :
    rank auth ≤ rank (composeWith auth evs) ∧
      ∀ e ∈ evs, rank e ≤ rank (composeWith auth evs) := by
  induction evs generalizing auth with
  | nil => exact ⟨Nat.le_refl _, by simp⟩
  | cons e es ih =>
    have h := ih (meet auth e)
    have hm := meet_rank_ge auth e
    refine ⟨Nat.le_trans hm.1 h.1, ?_⟩
    intro x hx
    cases List.mem_cons.mp hx with
    | inl hxe => rw [hxe]; exact Nat.le_trans hm.2 h.1
    | inr hxs => exact h.2 x hxs

theorem composeWith_permitting (auth : Verdict) (evs : List Verdict) :
    permitting (composeWith auth evs) = true →
      permitting auth = true ∧ ∀ e ∈ evs, permitting e = true := by
  induction evs generalizing auth with
  | nil => intro h; exact ⟨h, by simp⟩
  | cons e es ih =>
    intro h
    have h' := ih (meet auth e) h
    have hm := meet_permitting auth e
    rw [h'.1] at hm
    have hp : (permitting auth && permitting e) = true := hm.symm
    simp at hp
    refine ⟨hp.1, ?_⟩
    intro x hx
    cases List.mem_cons.mp hx with
    | inl hxe => rw [hxe]; exact hp.2
    | inr hxs => exact h'.2 x hxs

/-! ### Composition: no amplification -/

theorem final_rank_authority (s a : Verdict) (evs : List Verdict) :
    rank a ≤ rank (final s a evs) :=
  Nat.le_trans (composeWith_rank a evs).1 (meet_rank_ge s _).2

theorem final_rank_evaluator (s a : Verdict) (evs : List Verdict) (e : Verdict) (he : e ∈ evs) :
    rank e ≤ rank (final s a evs) :=
  Nat.le_trans ((composeWith_rank a evs).2 e he) (meet_rank_ge s _).2

theorem final_rank_signed (s a : Verdict) (evs : List Verdict) :
    rank s ≤ rank (final s a evs) :=
  (meet_rank_ge s _).1

/-- The final verdict permits only if the signed verdict, the authority verdict and every
    evaluator verdict permit. -/
theorem final_permitting (s a : Verdict) (evs : List Verdict)
    (h : permitting (final s a evs) = true) :
    permitting s = true ∧ permitting a = true ∧ ∀ e ∈ evs, permitting e = true := by
  have hm := meet_permitting s (composeWith a evs)
  have h' : permitting (meet s (composeWith a evs)) = true := h
  rw [h'] at hm
  have hp : (permitting s && permitting (composeWith a evs)) = true := hm.symm
  simp only [Bool.and_eq_true] at hp
  have hc := composeWith_permitting a evs hp.2
  exact ⟨hp.1, hc.1, hc.2⟩

/-- ALLOW needs the authority to say ALLOW, whatever the evaluators are. -/
theorem final_allow_needs_authority (s a : Verdict) (evs : List Verdict)
    (h : final s a evs = allow) : a = allow := by
  have := final_rank_authority s a evs
  rw [h] at this
  cases a <;> simp_all [rank]

/-- An empty evaluator set cannot produce ALLOW unless the authority allows (and the signed
    verdict allows): with no evaluators the result is the meet of the two. -/
theorem empty_evaluators_allow_needs_authority (s a : Verdict) (h : final s a [] = allow) :
    a = allow ∧ s = allow := by
  refine ⟨final_allow_needs_authority s a [] h, ?_⟩
  have := final_rank_signed s a []
  rw [h] at this
  cases s <;> simp_all [rank]

/-! ### Spend -/

structure Rec where
  id : Nat
  exp : Int
  deriving DecidableEq

abbrev Spent := List Rec

def present (S : Spent) (id : Nat) : Bool := S.any (fun r => r.id == id)

/-- The store's atomic test-and-set (`SpentStore::try_spend`): `true` for the first spender. -/
def trySpend (S : Spent) (id : Nat) (exp : Int) : Spent × Bool :=
  if present S id then (S, false) else (⟨id, exp⟩ :: S, true)

inductive Op
  | spend (id : Nat) (exp : Int) (effectFails : Bool)
  | gc
  | storeDown
  | other

/-- State: spent records and the PEP's high-water clock. -/
structure State where
  spent : Spent
  clock : Int

/-- One step at caller time `n`. The clock is `max` of what was seen (U-EXPIRY). A spend is
    refused when the token is expired; otherwise the store decides. The effect outcome
    (`effectFails`) is not an input to the spent set: the spend is never rolled back. A store
    may drop a record only when it is expired. Returns the new state and whether the call was
    granted (the effect ran). -/
def step (st : State) (n : Int) : Op → State × Bool
  | .spend id exp _ =>
    let t := max st.clock n
    if exp ≤ t then (⟨st.spent, t⟩, false)
    else
      let r := trySpend st.spent id exp
      (⟨r.1, t⟩, r.2)
  | .gc =>
    let t := max st.clock n
    (⟨st.spent.filter (fun r => decide (t < r.exp)), t⟩, false)
  | .storeDown => (⟨st.spent, max st.clock n⟩, false)
  | .other => (⟨st.spent, max st.clock n⟩, false)

/-- Does any step of the trace grant a spend of token `id` with expiry `exp`? -/
def anyGrant (id : Nat) (exp : Int) : State → List (Int × Op) → Bool
  | _, [] => false
  | st, (n, op) :: rest =>
    let r := step st n op
    (match op with
      | .spend i e _ => decide (i = id ∧ e = exp) && r.2
      | _ => false) || anyGrant id exp r.1 rest

/-- The exact record is held, or the token is already expired at the PEP clock. -/
def Held (id : Nat) (exp : Int) (st : State) : Prop :=
  (⟨id, exp⟩ : Rec) ∈ st.spent ∨ exp ≤ st.clock

theorem present_of_mem {S : Spent} {r : Rec} (h : r ∈ S) : present S r.id = true := by
  simp only [present, List.any_eq_true, beq_iff_eq]
  exact ⟨r, h, rfl⟩

/-- `Held` is preserved by every operation, at any time `n` (the clock only goes up). -/
theorem step_held (id : Nat) (exp : Int) (st : State) (n : Int) (op : Op)
    (h : Held id exp st) : Held id exp (step st n op).1 := by
  have hc : st.clock ≤ max st.clock n := Int.le_max_left _ _
  have keep : ∀ S : Spent, (⟨id, exp⟩ : Rec) ∈ st.spent → S = st.spent →
      Held id exp ⟨S, max st.clock n⟩ := fun S hm he => Or.inl (he ▸ hm)
  have late : exp ≤ st.clock → ∀ S : Spent, Held id exp ⟨S, max st.clock n⟩ :=
    fun he S => Or.inr (Int.le_trans he hc)
  cases op with
  | spend i e f =>
    simp only [step]
    split
    · cases h with
      | inl hm => exact keep _ hm rfl
      | inr he => exact late he _
    · simp only [trySpend]
      split
      · cases h with
        | inl hm => exact keep _ hm rfl
        | inr he => exact late he _
      · cases h with
        | inl hm => exact Or.inl (List.mem_cons_of_mem _ hm)
        | inr he => exact late he _
  | gc =>
    simp only [step]
    cases h with
    | inl hm =>
      by_cases ht : exp ≤ max st.clock n
      · exact Or.inr ht
      · exact Or.inl (List.mem_filter.mpr ⟨hm, by simpa using Int.not_le.mp ht⟩)
    | inr he => exact late he _
  | storeDown =>
    simp only [step]
    cases h with
    | inl hm => exact keep _ hm rfl
    | inr he => exact late he _
  | other =>
    simp only [step]
    cases h with
    | inl hm => exact keep _ hm rfl
    | inr he => exact late he _

/-- A held token is never granted at the next step. -/
theorem held_refuses (id : Nat) (exp : Int) (st : State) (n : Int) (f : Bool)
    (h : Held id exp st) : (step st n (Op.spend id exp f)).2 = false := by
  simp only [step]
  split
  · rfl
  · rename_i hn
    simp only [trySpend]
    split
    · rfl
    · rename_i hp
      cases h with
      | inl hm =>
        have := present_of_mem hm
        simp_all
      | inr he =>
        exact absurd (Int.le_trans he (Int.le_max_left _ _)) hn

theorem held_after_trace (id : Nat) (exp : Int) :
    ∀ (st : State) (tr : List (Int × Op)), Held id exp st → anyGrant id exp st tr = false
  | _, [], _ => rfl
  | st, (n, op) :: rest, h => by
    have ih := held_after_trace id exp (step st n op).1 rest (step_held id exp st n op h)
    simp only [anyGrant, ih, Bool.or_false]
    cases op with
    | spend i e f =>
      simp only [Bool.and_eq_false_imp]
      by_cases hid : i = id ∧ e = exp
      · obtain ⟨rfl, rfl⟩ := hid
        simp [held_refuses i e st n f h]
      · simp [hid]
    | _ => rfl

/-- Second spend refused: after the store grants a first spend, a second spend of the same
    id (with any expiry) is refused. -/
theorem second_spend_refused (S : Spent) (id : Nat) (exp exp' : Int)
    (h : (trySpend S id exp).2 = true) :
    (trySpend (trySpend S id exp).1 id exp').2 = false := by
  by_cases hp : present S id = true
  · simp [trySpend, hp] at h
  · have hp' : present S id = false := by simpa using hp
    have hq : present (⟨id, exp⟩ :: S) id = true := by simp [present]
    simp [trySpend, hp', hq]

/-- Spent stays spent. After a first spend granted at time `n` (token unexpired), for every
    later sequence of operations (garbage collection, failing effects, store errors, any
    clock values) no operation grants the same token again. -/
theorem no_second_grant (st : State) (id : Nat) (exp : Int) (n : Int) (f : Bool)
    (hg : (step st n (Op.spend id exp f)).2 = true) (tr : List (Int × Op)) :
    anyGrant id exp (step st n (Op.spend id exp f)).1 tr = false := by
  apply held_after_trace
  by_cases hn : exp ≤ max st.clock n
  · simp [step, hn] at hg
  · by_cases hp : present st.spent id = true
    · simp [step, hn, trySpend, hp] at hg
    · have hp' : present st.spent id = false := by simpa using hp
      simp only [step, hn, trySpend, hp']
      exact Or.inl (List.mem_cons_self ..)

/-- The effect's success or failure is not an input to the spent set. -/
theorem effect_failure_irrelevant (st : State) (n : Int) (id : Nat) (exp : Int) :
    step st n (Op.spend id exp true) = step st n (Op.spend id exp false) := rfl

/-- An unavailable store grants nothing and changes no record. -/
theorem store_down_refuses (st : State) (n : Int) :
    (step st n Op.storeDown).2 = false ∧ (step st n Op.storeDown).1.spent = st.spent :=
  ⟨rfl, rfl⟩

/-! ### Non-vacuity and the assumption -/

def st0 : State := ⟨[], 0⟩

theorem witness_first_granted : (step st0 5 (Op.spend 1 100 false)).2 = true := by decide

theorem witness_replay_refused :
    anyGrant 1 100 (step st0 5 (Op.spend 1 100 true)).1
      [(6, Op.gc), (7, Op.storeDown), (8, Op.spend 1 100 false), (200, Op.gc),
       (201, Op.spend 1 100 false)] = false := by
  decide

/-- Without one expiry per id, replay is possible: once the first record is expired and
    collected, a second signed decision with the same id and a later expiry is granted. -/
theorem reuse_after_expiry_with_new_expiry :
    anyGrant 1 300 st0 [(5, Op.spend 1 100 false), (150, Op.gc), (151, Op.spend 1 300 false)]
      = true := by
  decide

end Pep
