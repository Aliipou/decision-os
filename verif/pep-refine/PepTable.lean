/-
F3-PEP (design/refine-pep.md). The PEP's decision, rows 15 to 25 of the refusal table in
design/pep.md, over a world whose spent store IS the `formal/pep/Pep.lean` model, and the
theorems that tie it to that model: the grant, the state transition and the refusals are
exactly `Pep.final` + `Pep.step` (both directions), plus the extra rows the model does not
have (they can only refuse).

`Refinement.lean` proves that the Aeneas translation of the shipped
`crates/dos-pep/src/gate.rs::admit`, run against this world, returns exactly `table`. So each
result below is also a result about the shipped code. Core Lean only (Lean 4.36, no Mathlib),
so it is checked locally too, from the repository root:
  lean -o out/Pep.olean formal/pep/Pep.lean
  LEAN_PATH=out lean verif/pep-refine/PepTable.lean

The refusal code type is a parameter `C` with the named codes in `Codes C`; `Refinement.lean`
instantiates it with the extracted `dos_pep.code.Code`. The epoch type is a parameter `E` read
through `ev : E → Nat` (the extracted `U64`).
-/
import Pep

namespace PepTable

open Pep

/-- The codes rows 15 to 25 can return (the others reach `table` inside `Facts`). -/
structure Codes (C : Type) where
  verdictDefer : C
  verdictDeny : C
  notYetValid : C
  expired : C
  revocationUnavailable : C
  revoked : C
  staleEpoch : C
  containNotAllowed : C
  limitWithoutPayload : C
  auditUnavailable : C
  alreadySpent : C
  badTokenId : C
  spentStoreUnavailable : C

/-- `gate::Facts`. An `Option C` row is that row's outcome (`none` passes). -/
structure Facts (C : Type) where
  signed : Verdict
  token : Option C
  issuedAt : Int
  expiresAt : Option Int
  capability : Option C
  epoch : Nat
  containOk : Bool
  hasTransformed : Bool
  payload : Option C

/-- The spent store as the model has it: up (`Pep.trySpend`), down (`Pep.Op.storeDown`), or
    rejecting the token id as outside its contract. -/
inductive Store
  | up | down | invalid
  deriving DecidableEq

/-- The I/O calls `admit` makes, in order (the world's log). -/
inductive Call
  | revoked | minEpoch | intent (v : Verdict) | spend (exp : Int)
  deriving DecidableEq

/-- The world behind `gate::Ports`. The revocation source and the audit sink answer
    arbitrarily (every combination is covered by quantifying over worlds); the spent store is
    the Pep model's spent set for the presented token id `id`. -/
structure World (E : Type) where
  spent : Spent
  id : Nat
  store : Store
  revoked : Option Bool
  minEpoch : Option E
  auditUp : Bool
  log : List Call

/-- `Ports::try_spend` of the model world: `Pep.trySpend` when up (expiry `exp`). The answer
    is `some true` = `Spend::First`, `some false` = `AlreadySpent`, `none` = a store error. -/
def spendWorld {E : Type} (w : World E) (exp : Int) : World E :=
  match w.store with
  | .up => { w with spent := (trySpend w.spent w.id exp).1, log := w.log ++ [.spend exp] }
  | _ => { w with log := w.log ++ [.spend exp] }

/-- `Pep.final` met over the authority and evaluators, and whether any evaluator is LIMIT. -/
def anyLimit (evs : List Verdict) : Bool := evs.any (fun e => decide (e = .limit))

/-- Rows 23 to 25 (`w` is the world after row 21). -/
def tail {C E : Type} (K : Codes C) (w : World E) (f : Facts C) (eff : Verdict) (owed : Bool)
    (exp : Int) : Except C Verdict × World E :=
  if (decide (eff = .limit) || owed) && !f.hasTransformed then (.error K.limitWithoutPayload, w)
  else match f.payload with
  | some c => (.error c, w)
  | none =>
    let w3 := { w with log := w.log ++ [.intent eff] }
    if !w.auditUp then (.error K.auditUnavailable, w3)
    else
      let w4 := spendWorld w3 exp
      match w3.store with
      | .up => if (trySpend w3.spent w3.id exp).2 then (.ok eff, w4) else (.error K.alreadySpent, w4)
      | .invalid => (.error K.badTokenId, w4)
      | .down => (.error K.spentStoreUnavailable, w4)

/-- The refusal table, rows 15 to 25, against the model world. -/
def table {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) : Except C Verdict × World E :=
  let eff := final f.signed auth evs
  let owed := decide (f.signed = .limit) || decide (auth = .limit) || anyLimit evs
  if eff = .defer then (.error K.verdictDefer, w)
  else if permitting eff = false then (.error K.verdictDeny, w)
  else match f.token with
  | some c => (.error c, w)
  | none =>
  if now < f.issuedAt then (.error K.notYetValid, w)
  else match f.expiresAt with
  | none => (.error K.expired, w)
  | some exp =>
  if exp ≤ now then (.error K.expired, w)
  else match f.capability with
  | some c => (.error c, w)
  | none =>
  let w1 := { w with log := w.log ++ [.revoked] }
  match w.revoked with
  | none => (.error K.revocationUnavailable, w1)
  | some true => (.error K.revoked, w1)
  | some false =>
  let w2 := { w1 with log := w1.log ++ [.minEpoch] }
  match w.minEpoch with
  | none => (.error K.revocationUnavailable, w2)
  | some m =>
  if f.epoch < ev m then (.error K.staleEpoch, w2)
  else if eff = .contain ∧ f.containOk = false then (.error K.containNotAllowed, w2)
  else tail K w2 f eff owed exp

/-! ## The rows the model does not have, as one predicate -/

/-- Rows 15 to 24 pass (everything before the spend). -/
def Pre {C E : Type} (ev : E → Nat) (w : World E) (f : Facts C) (auth : Verdict)
    (evs : List Verdict) (now : Int) (exp : Int) : Prop :=
  let eff := final f.signed auth evs
  let owed := decide (f.signed = .limit) || decide (auth = .limit) || anyLimit evs
  permitting eff = true ∧ f.token = none ∧ f.issuedAt ≤ now ∧ f.expiresAt = some exp ∧
  now < exp ∧ f.capability = none ∧ w.revoked = some false ∧
  (∃ m, w.minEpoch = some m ∧ ev m ≤ f.epoch) ∧ ¬ (eff = .contain ∧ f.containOk = false) ∧
  ¬ ((decide (eff = .limit) || owed) && !f.hasTransformed) = true ∧ f.payload = none ∧
  w.auditUp = true

/-- The model operation a call is, at the spend: a spend when the store is up, a store fault
    otherwise (`Pep.Op.storeDown`; an id outside the store's contract also changes nothing). -/
def opOf {E : Type} (w : World E) (exp : Int) : Op :=
  match w.store with
  | .up => .spend w.id exp false
  | _ => .storeDown

/-! ## Main theorems: the table IS the Pep model (both directions) -/

theorem imax_self (a : Int) : max a a = a := by omega

theorem step_clock (st : State) (n : Int) (op : Op) : (step st n op).1.clock = max st.clock n := by
  cases op with
  | spend i e f => simp only [step]; split <;> rfl
  | gc => rfl
  | storeDown => rfl
  | other => rfl

theorem permitting_ne_defer {v : Verdict} (h : permitting v = true) : v ≠ .defer := by
  cases v <;> simp_all [permitting]

/-- Grant, both directions: `table` grants iff every row before the spend passes and the Pep
    model's step (at clock `now`) grants the spend. -/
theorem table_grant_iff {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) (v : Verdict) :
    (table K ev w f auth evs now).1 = .ok v ↔
      v = final f.signed auth evs ∧ ∃ exp, Pre ev w f auth evs now exp ∧
        (step ⟨w.spent, now⟩ now (opOf w exp)).2 = true := by
  constructor
  · intro h
    simp only [table] at h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    rename_i htok
    split at h
    · cases h
    rename_i hiss
    split at h
    · cases h
    rename_i exp hexp
    split at h
    · cases h
    rename_i hlt
    split at h
    · cases h
    rename_i hcap
    split at h
    · cases h
    · cases h
    rename_i hrev
    split at h
    · cases h
    rename_i m hm
    split at h
    · cases h
    rename_i hep
    split at h
    · cases h
    rename_i hcon
    simp only [tail] at h
    split at h
    · cases h
    rename_i hlim
    split at h
    · cases h
    rename_i hpay
    split at h
    · cases h
    rename_i haud
    split at h
    · rename_i hup
      split at h
      · rename_i hts
        cases h
        refine ⟨rfl, exp, ⟨?_, htok, by omega, hexp, by omega, hcap, hrev, ⟨m, hm, by omega⟩, hcon,
          hlim, hpay, by simpa using haud⟩, ?_⟩
        · cases hp : permitting (final f.signed auth evs) <;> simp_all
        · simp only [opOf, hup, step]
          simp only [imax_self] at *
          have : ¬ exp ≤ now := by omega
          simp [this, hts]
      · cases h
    · cases h
    · cases h
  · rintro ⟨rfl, exp, ⟨hperm, htok, hiss, hexp, hlt, hcap, hrev, ⟨m, hm, hep⟩, hcon, hlim, hpay,
      haud⟩, hstep⟩
    have hnd := permitting_ne_defer hperm
    have hnl : ¬ exp ≤ now := by omega
    have hni : ¬ now < f.issuedAt := by omega
    have hne : ¬ f.epoch < ev m := by omega
    cases hst : w.store with
    | up =>
      simp only [opOf, hst, step, imax_self] at hstep
      rw [if_neg hnl] at hstep
      have hts : (trySpend w.spent w.id exp).2 = true := hstep
      simp only [table, tail, hnd, hperm, htok, hni, hexp, hnl, hcap, hrev, hm, hne, hpay,
        haud, hst, ite_false, ite_true, Bool.not_true, Bool.false_eq_true, decide_false]
      have hl : ((decide (final f.signed auth evs = .limit) || (decide (f.signed = .limit) ||
          decide (auth = .limit) || anyLimit evs)) && !f.hasTransformed) = false := by
        simpa using hlim
      have hc : ¬ (final f.signed auth evs = .contain ∧ f.containOk = false) := hcon
      simp [hl, hc, hts]
    | down => simp [opOf, hst, step] at hstep
    | invalid => simp [opOf, hst, step] at hstep

/-- Expiry (the red-team's `t < exp` clause): a grant needs an expiry, a start at or before the
    PEP clock, and the PEP clock strictly before the expiry. At `now = exp` the token is refused
    (`witness_expired`). -/
theorem table_grant_unexpired {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) (v : Verdict)
    (h : (table K ev w f auth evs now).1 = .ok v) :
    ∃ exp, f.expiresAt = some exp ∧ f.issuedAt ≤ now ∧ now < exp := by
  obtain ⟨_, exp, hpre, _⟩ := (table_grant_iff K ev w f auth evs now v).mp h
  exact ⟨exp, hpre.2.2.2.1, hpre.2.2.1, hpre.2.2.2.2.1⟩

/-- The contrapositive: an expired token (`exp ≤ now`) or one with no expiry is never granted. -/
theorem table_expired_refused {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int)
    (hexp : ∀ exp, f.expiresAt = some exp → exp ≤ now) :
    ∀ v, (table K ev w f auth evs now).1 ≠ .ok v := by
  intro v h
  obtain ⟨exp, he, _, hlt⟩ := table_grant_unexpired K ev w f auth evs now v h
  have := hexp exp he
  omega

/-- The grant needs every input to permit: `Pep.final_permitting` on the shipped decision. -/
theorem table_grant_permitting {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E)
    (f : Facts C) (auth : Verdict) (evs : List Verdict) (now : Int) (v : Verdict)
    (h : (table K ev w f auth evs now).1 = .ok v) :
    permitting f.signed = true ∧ permitting auth = true ∧ ∀ e ∈ evs, permitting e = true := by
  obtain ⟨_, exp, hpre, _⟩ := (table_grant_iff K ev w f auth evs now v).mp h
  exact final_permitting _ _ _ hpre.1

/-- State transition when every row before the spend passes: the spent set after the call is
    exactly the Pep model's step (a spend if the store is up, `storeDown` otherwise). -/
theorem table_spent_pre {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) (exp : Int)
    (hpre : Pre ev w f auth evs now exp) :
    (table K ev w f auth evs now).2.spent = (step ⟨w.spent, now⟩ now (opOf w exp)).1.spent := by
  obtain ⟨hperm, htok, hiss, hexp, hlt, hcap, hrev, ⟨m, hm, hep⟩, hcon, hlim, hpay, haud⟩ := hpre
  have hnd := permitting_ne_defer hperm
  have hnl : ¬ exp ≤ now := by omega
  have hni : ¬ now < f.issuedAt := by omega
  have hne : ¬ f.epoch < ev m := by omega
  have hl : ((decide (final f.signed auth evs = .limit) || (decide (f.signed = .limit) ||
      decide (auth = .limit) || anyLimit evs)) && !f.hasTransformed) = false := by
    simpa using hlim
  have hc : ¬ (final f.signed auth evs = .contain ∧ f.containOk = false) := hcon
  simp only [table, tail, hnd, hperm, htok, hni, hexp, hnl, hcap, hrev, hm, hne, hpay, haud,
    ite_false, ite_true, Bool.not_true, Bool.false_eq_true, decide_false]
  cases hst : w.store with
  | up =>
    simp only [opOf, hst, step, imax_self]
    rw [if_neg hnl]
    simp [hl, hc, hst, spendWorld]
    split <;> rfl
  | down => simp [opOf, hst, step, hl, hc, spendWorld]
  | invalid => simp [opOf, hst, step, hl, hc, spendWorld]

/-- State transition when some row before the spend refuses: the spent set is unchanged (the
    store is never called). -/
theorem table_spent_refused {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int)
    (hno : ∀ exp, ¬ Pre ev w f auth evs now exp) :
    (table K ev w f auth evs now).2.spent = w.spent := by
  simp only [table]
  split
  · rfl
  split
  · rfl
  split
  · rfl
  rename_i htok
  split
  · rfl
  rename_i hiss
  split
  · rfl
  rename_i exp hexp
  split
  · rfl
  rename_i hlt
  split
  · rfl
  rename_i hcap
  split
  · rfl
  · rfl
  rename_i hrev
  split
  · rfl
  rename_i m hm
  split
  · rfl
  rename_i hep
  split
  · rfl
  rename_i hcon
  simp only [tail]
  split
  · rfl
  rename_i hlim
  split
  · rfl
  rename_i hpay
  split
  · rfl
  rename_i haud
  exfalso
  apply hno exp
  rename_i hd hp
  refine ⟨?_, htok, by omega, hexp, by omega, hcap, hrev, ⟨m, hm, by omega⟩, hcon, hlim, hpay,
    by simpa using haud⟩
  cases hq : permitting (final f.signed auth evs) <;> simp_all

/-- `Pep.store_down_refuses`, on the shipped decision: a store that cannot answer never grants
    and keeps the spent set. -/
theorem table_store_down {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) (hd : w.store = .down) :
    (∀ v, (table K ev w f auth evs now).1 ≠ .ok v) ∧ (table K ev w f auth evs now).2.spent = w.spent := by
  constructor
  · intro v h
    obtain ⟨_, exp, _, hs⟩ := (table_grant_iff K ev w f auth evs now v).mp h
    simp [opOf, hd, step] at hs
  · by_cases hex : ∃ exp, Pre ev w f auth evs now exp
    · obtain ⟨exp, hpre⟩ := hex
      rw [table_spent_pre K ev w f auth evs now exp hpre]
      simp [opOf, hd, step]
    · exact table_spent_refused K ev w f auth evs now (fun exp h => hex ⟨exp, h⟩)

/-- `Pep.held_refuses`, on the shipped decision: a token whose record is held (or which is
    expired at the PEP clock) is never granted. -/
theorem table_held_refuses {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) (exp : Int) (hexp : f.expiresAt = some exp)
    (hheld : Held w.id exp ⟨w.spent, now⟩) : ∀ v, (table K ev w f auth evs now).1 ≠ .ok v := by
  intro v h
  obtain ⟨_, exp', hpre, hs⟩ := (table_grant_iff K ev w f auth evs now v).mp h
  have he : exp' = exp := by
    have := hpre.2.2.2.1; rw [hexp] at this; cases this; rfl
  subst he
  cases hst : w.store with
  | up =>
    simp only [opOf, hst] at hs
    rw [held_refuses w.id exp' ⟨w.spent, now⟩ now false hheld] at hs
    cases hs
  | down => simp [opOf, hst, step] at hs
  | invalid => simp [opOf, hst, step] at hs

/-- `Pep.step_held`, on the shipped decision: a held record stays held across the call. -/
theorem table_keeps_held {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (auth : Verdict) (evs : List Verdict) (now : Int) (id : Nat) (e : Int)
    (hheld : Held id e ⟨w.spent, now⟩) :
    Held id e ⟨(table K ev w f auth evs now).2.spent, now⟩ := by
  by_cases hex : ∃ exp, Pre ev w f auth evs now exp
  · obtain ⟨exp, hpre⟩ := hex
    rw [table_spent_pre K ev w f auth evs now exp hpre]
    have h := step_held id e ⟨w.spent, now⟩ now (opOf w exp) hheld
    rcases h with h | h
    · exact Or.inl h
    · rw [step_clock, imax_self] at h
      exact Or.inr h
  · rw [table_spent_refused K ev w f auth evs now (fun exp h => hex ⟨exp, h⟩)]
    exact hheld

/-! ## Non-vacuity: concrete permit, replay and deny on the same world -/

/-! ## Symbolic witnesses (used by the witnesses on the extracted code) -/

/-- A live DENY evaluator refuses an ALLOW decision, for every world and every other fact. -/
theorem table_deny_wit {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E) (f : Facts C)
    (now : Int) (hs : f.signed = .allow) :
    (table K ev w f .allow [.deny] now).1 = .error K.verdictDeny := by
  simp [table, hs, final, composeWith, meet, rank, permitting]

/-- First presentation granted, the replay of the same token refused (AlreadySpent), for every
    fact set that passes rows 15 to 24 and a store that has not seen the id. -/
theorem table_permit_then_replay {C E : Type} (K : Codes C) (ev : E → Nat) (w : World E)
    (f : Facts C) (now exp : Int) (m : E)
    (hs : f.signed = .allow) (ht : f.token = none) (hi : f.issuedAt ≤ now)
    (he : f.expiresAt = some exp) (hlt : now < exp) (hc : f.capability = none)
    (hrev : w.revoked = some false) (hm : w.minEpoch = some m) (hep : ev m ≤ f.epoch)
    (hp : f.payload = none) (haud : w.auditUp = true) (hst : w.store = .up)
    (hfresh : present w.spent w.id = false) :
    (table K ev w f .allow [] now).1 = .ok .allow ∧
      (table K ev (table K ev w f .allow [] now).2 f .allow [] now).1 = .error K.alreadySpent := by
  have hni : ¬ now < f.issuedAt := by omega
  have hnl : ¬ exp ≤ now := by omega
  have hne : ¬ f.epoch < ev m := by omega
  have hts : trySpend w.spent w.id exp = (⟨w.id, exp⟩ :: w.spent, true) := by
    simp [trySpend, hfresh]
  have hheld : present (⟨w.id, exp⟩ :: w.spent) w.id = true := by simp [present]
  have hts2 : trySpend (⟨w.id, exp⟩ :: w.spent) w.id exp = (⟨w.id, exp⟩ :: w.spent, false) := by
    simp only [trySpend, hheld, if_true]
  constructor
  · simp [table, tail, spendWorld, hs, ht, hni, he, hnl, hc, hrev, hm, hne, hp, haud, hst, hts,
      final, composeWith, meet, rank, permitting, anyLimit]
  · simp [table, tail, spendWorld, hs, ht, hni, he, hnl, hc, hrev, hm, hne, hp, haud, hst, hts, hts2,
      final, composeWith, meet, rank, permitting, anyLimit]

instance {ε α : Type} [DecidableEq ε] [DecidableEq α] : DecidableEq (Except ε α)
  | .ok a, .ok b => if h : a = b then isTrue (h ▸ rfl) else isFalse (by intro e; cases e; exact h rfl)
  | .error a, .error b => if h : a = b then isTrue (h ▸ rfl) else isFalse (by intro e; cases e; exact h rfl)
  | .ok _, .error _ => isFalse (by intro e; cases e)
  | .error _, .ok _ => isFalse (by intro e; cases e)

def K0 : Codes Nat := ⟨15, 16, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29⟩
def f0 : Facts Nat := ⟨.allow, none, 1000, some 10000, none, 0, false, false, none⟩
def w0 : World Nat := ⟨[], 1, .up, some false, some 0, true, []⟩

theorem witness_permit : (table K0 id w0 f0 .allow [] 5000).1 = .ok .allow := by decide
theorem witness_replay_refused :
    (table K0 id (table K0 id w0 f0 .allow [] 5000).2 f0 .allow [] 5001).1 = .error 27 := by decide
theorem witness_deny : (table K0 id w0 f0 .allow [.deny] 5000).1 = .error 16 := by decide
theorem witness_store_down :
    (table K0 id { w0 with store := .down } f0 .allow [] 5000).1 = .error 29 := by decide
theorem witness_expired : (table K0 id w0 f0 .allow [] 10000).1 = .error 19 := by decide
/-- One tick before the expiry the same token is granted: the boundary is `now < exp`. -/
theorem witness_last_valid_tick : (table K0 id w0 f0 .allow [] 9999).1 = .ok .allow := by decide

end PepTable
