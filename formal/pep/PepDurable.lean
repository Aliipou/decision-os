/-
Lean 4 model of the durable PEP clock: the fix for RT-4 on branch fix/pep-durable-clock
(design/pep-durable-clock.md; `dos-core/src/store.rs` `SpentStore::high_water`,
`try_spend_at`; `dos-pep/src/lib.rs` `Pep::clock`, `execute`; `dos-store` file and sqlite
stores). Core Lean only, standalone (the spend record of formal/pep/Pep.lean is restated).

State. The spent records and the DURABLE high-water mark `mark` live in the store, under one
lock / transaction (file: `.dos-spent.clock`; sqlite: table `clock`). `vol` is this process's
in-memory mark (`Pep.high_water`), lost on restart.

Operations, as the fix specifies them:
  * `spend id exp` at caller time `n` (`try_spend_at`, one transaction): the clock is
    `now = max(n, vol, mark)` (`Pep::clock`); the mark becomes `max(mark, now)`; the call is
    refused if `exp ≤ mark'` (expired, nothing created or extended), or if the id is present
    (already spent); otherwise the record is created and the call is granted.
  * `purge c` (`purge_expired`, one call): raise the mark above every expiry it will delete
    (`max(mark, largest deleted expiry + 1)`), then delete the records with `exp < c`.
  * the crash windows of a purge: `purgeRaise c` is the mark commit without the delete (a crash
    after the commit); `dropBelow keep` deletes any records whose expiry is at or below the
    DURABLE mark (a resumed or partial delete; any subset). So a record is never gone while
    the mark is at or below its expiry.
  * `storeDown`, `other`: nothing changes (an unreadable mark, a wall-clock bound violation and
    an unavailable store all refuse without writing).
  * `restart v` (crash + restart): the store (records and mark) is kept, the in-memory mark is
    reset to `v` (Rust: `i64::MIN`).

Results:
  * `step_held`, `restart_held`: `Held` (record present, or expiry at or below the durable
    mark) survives every operation and every restart: GC only below the durable mark;
  * `held_refuses`, `grant_held`, `grant_unexpired`, `now_ge_mark`, `mark_mono`;
  * `no_second_grant`: after a grant, no sequence of operations and restarts, with any caller
    times, grants the same token again;
  * `rt4_restart_double_grant_refused`: the red-team's RT-4 trace (grant at 0, purge at 11,
    restart with an earlier clock, replay at 0) is refused; `rt4_purge_crash_window_refused`:
    the same with a crash between the purge's mark commit and its delete;
  * `rt4_persist_holds`: `Held` is preserved by restart (refutes, for this model, the premise
    of RedTeam.rt4_persist_fails);
  * `rt4_without_durable_mark`: the necessity counterexample: a restart that also loses the
    mark (the pre-fix Rust) grants the same token twice;
  * `witness_*`: a first spend is granted; after a restart an unexpired fresh token is still
    granted (the model is not vacuous).

Not modelled: the wall-clock bound itself (an over-approximation: any caller time is allowed;
a too-high time can only refuse more), concurrency beyond the one-transaction step (ledger
A-ATOM), a token id signed with two expiries (formal/pep/Pep.lean's assumption, discharged at
stack level by `KernelOblig` token freshness and `EufCma`).
-/

namespace PepDurable

structure Rec where
  id : Nat
  exp : Int
  deriving DecidableEq

structure State where
  spent : List Rec
  mark : Int
  vol : Int

def present (S : List Rec) (id : Nat) : Bool := S.any (fun r => r.id == id)

inductive Op
  | spend (id : Nat) (exp : Int)
  | purge (cutoff : Int)
  | purgeRaise (cutoff : Int)
  | dropBelow (keep : Rec → Bool)
  | storeDown
  | other

/-- `Pep::clock`: the time every check of a call uses. -/
def now (st : State) (n : Int) : Int := max n (max st.vol st.mark)

/-- The mark after raising it above each listed expiry. -/
def raiseOver : List Rec → Int → Int
  | [], m => m
  | r :: rs, m => raiseOver rs (max m (r.exp + 1))

/-- The mark a purge with cutoff `c` commits before deleting. -/
def purgeMark (st : State) (c : Int) : Int :=
  raiseOver (st.spent.filter (fun r => decide (r.exp < c))) st.mark

def step (st : State) (n : Int) : Op → State × Bool
  | .spend id exp =>
    let t := now st n
    let m := max st.mark t
    if exp ≤ m then (⟨st.spent, m, max st.vol t⟩, false)
    else if present st.spent id then (⟨st.spent, m, max st.vol t⟩, false)
    else (⟨⟨id, exp⟩ :: st.spent, m, max st.vol t⟩, true)
  | .purge c => (⟨st.spent.filter (fun r => !decide (r.exp < c)), purgeMark st c, st.vol⟩, false)
  | .purgeRaise c => (⟨st.spent, purgeMark st c, st.vol⟩, false)
  | .dropBelow keep =>
    (⟨st.spent.filter (fun r => keep r || decide (st.mark < r.exp)), st.mark, st.vol⟩, false)
  | .storeDown => (st, false)
  | .other => (st, false)

/-- Crash and restart: the store is durable, the in-memory mark is reset. -/
def restart (v : Int) (st : State) : State := ⟨st.spent, st.mark, v⟩

/-- The record is held, or its expiry is at or below the durable mark. -/
def Held (id : Nat) (exp : Int) (st : State) : Prop :=
  (⟨id, exp⟩ : Rec) ∈ st.spent ∨ exp ≤ st.mark

theorem now_ge_mark (st : State) (n : Int) : st.mark ≤ now st n :=
  Int.le_trans (Int.le_max_right _ _) (Int.le_max_right _ _)

theorem raiseOver_ge : ∀ (l : List Rec) (m : Int), m ≤ raiseOver l m
  | [], _ => Int.le_refl _
  | r :: rs, m => Int.le_trans (Int.le_max_left m (r.exp + 1)) (raiseOver_ge rs _)

theorem raiseOver_gt : ∀ (l : List Rec) (m : Int) (r : Rec), r ∈ l → r.exp < raiseOver l m
  | [], _, _, h => by cases h
  | x :: xs, m, r, h => by
    rcases List.mem_cons.mp h with e | e
    · subst e
      have h1 := raiseOver_ge xs (max m (r.exp + 1))
      have h2 := Int.le_max_right m (r.exp + 1)
      show r.exp < raiseOver xs (max m (r.exp + 1))
      omega
    · exact raiseOver_gt xs _ r e

theorem purgeMark_ge (st : State) (c : Int) : st.mark ≤ purgeMark st c := raiseOver_ge _ _

theorem mark_mono (st : State) (n : Int) (op : Op) : st.mark ≤ (step st n op).1.mark := by
  cases op with
  | spend id exp =>
    simp only [step]
    split
    · exact Int.le_max_left _ _
    · split
      · exact Int.le_max_left _ _
      · exact Int.le_max_left _ _
  | purge c => exact purgeMark_ge st c
  | purgeRaise c => exact purgeMark_ge st c
  | dropBelow k => exact Int.le_refl _
  | storeDown => exact Int.le_refl _
  | other => exact Int.le_refl _

/-- `Held` survives every operation, at any caller time. -/
theorem step_held (id : Nat) (exp : Int) (st : State) (n : Int) (op : Op)
    (h : Held id exp st) : Held id exp (step st n op).1 := by
  have late : exp ≤ st.mark → exp ≤ (step st n op).1.mark :=
    fun he => Int.le_trans he (mark_mono st n op)
  rcases h with hm | he
  · cases op with
    | spend i e =>
      simp only [step]
      split
      · exact Or.inl hm
      · split
        · exact Or.inl hm
        · exact Or.inl (List.mem_cons_of_mem _ hm)
    | purge c =>
      by_cases hc : exp < c
      · right
        exact Int.le_of_lt (raiseOver_gt _ st.mark ⟨id, exp⟩
          (List.mem_filter.mpr ⟨hm, decide_eq_true hc⟩))
      · left
        exact List.mem_filter.mpr ⟨hm, by simp [hc]⟩
    | purgeRaise c => exact Or.inl hm
    | dropBelow k =>
      by_cases hk : (k ⟨id, exp⟩ || decide (st.mark < exp)) = true
      · exact Or.inl (List.mem_filter.mpr ⟨hm, hk⟩)
      · right
        have : ¬ st.mark < exp := by
          intro hlt; apply hk; simp [hlt]
        exact Int.not_lt.mp this
    | storeDown => exact Or.inl hm
    | other => exact Or.inl hm
  · exact Or.inr (late he)

theorem restart_held (v : Int) (id : Nat) (exp : Int) (st : State) (h : Held id exp st) :
    Held id exp (restart v st) := h

theorem present_of_mem {S : List Rec} {r : Rec} (h : r ∈ S) : present S r.id = true := by
  simp only [present, List.any_eq_true, beq_iff_eq]
  exact ⟨r, h, rfl⟩

/-- A held token is never granted. -/
theorem held_refuses (id : Nat) (exp : Int) (st : State) (n : Int) (h : Held id exp st) :
    (step st n (Op.spend id exp)).2 = false := by
  simp only [step]
  split
  · rfl
  · rename_i hn
    split
    · rfl
    · rename_i hp
      rcases h with hm | he
      · exact absurd (present_of_mem hm) hp
      · exact absurd (Int.le_trans he (Int.le_max_left _ _)) hn

theorem grant_cond {st : State} {n : Int} {id : Nat} {exp : Int}
    (h : (step st n (Op.spend id exp)).2 = true) :
    ¬ exp ≤ max st.mark (now st n) ∧ present st.spent id = false := by
  simp only [step] at h
  split at h
  · cases h
  · rename_i hn
    split at h
    · cases h
    · rename_i hp
      exact ⟨hn, by simpa using hp⟩

theorem grant_held (st : State) (n : Int) (id : Nat) (exp : Int)
    (h : (step st n (Op.spend id exp)).2 = true) :
    (⟨id, exp⟩ : Rec) ∈ (step st n (Op.spend id exp)).1.spent := by
  obtain ⟨hn, hp⟩ := grant_cond h
  simp only [step, hn, if_false, hp]
  exact List.mem_cons_self ..

/-- A grant happens only while the token is unexpired at the call's clock (which is at or above
    the durable mark), and the durable mark after the call is still below the expiry. -/
theorem grant_unexpired (st : State) (n : Int) (id : Nat) (exp : Int)
    (h : (step st n (Op.spend id exp)).2 = true) :
    now st n < exp ∧ (step st n (Op.spend id exp)).1.mark < exp := by
  obtain ⟨hn, hp⟩ := grant_cond h
  have hlt : max st.mark (now st n) < exp := Int.not_le.mp hn
  refine ⟨Int.lt_of_le_of_lt (Int.le_max_right _ _) hlt, ?_⟩
  simp only [step, hn, if_false, hp]
  exact hlt

/-! ### Traces with restarts -/

inductive Act
  | op (n : Int) (o : Op)
  | restart (v : Int)

/-- Does any step of the trace grant a spend of token `id` with expiry `exp`? -/
def anyGrant (id : Nat) (exp : Int) : State → List Act → Bool
  | _, [] => false
  | st, Act.op n o :: rest =>
    (match o with
      | .spend i e => decide (i = id ∧ e = exp) && (step st n o).2
      | _ => false) || anyGrant id exp (step st n o).1 rest
  | st, Act.restart v :: rest => anyGrant id exp (restart v st) rest

theorem held_after_trace (id : Nat) (exp : Int) :
    ∀ (st : State) (tr : List Act), Held id exp st → anyGrant id exp st tr = false
  | _, [], _ => rfl
  | st, Act.restart v :: rest, h => held_after_trace id exp _ rest (restart_held v id exp st h)
  | st, Act.op n o :: rest, h => by
    have ih := held_after_trace id exp (step st n o).1 rest (step_held id exp st n o h)
    simp only [anyGrant, ih, Bool.or_false]
    cases o with
    | spend i e =>
      by_cases hid : i = id ∧ e = exp
      · obtain ⟨rfl, rfl⟩ := hid
        simp [held_refuses i e st n h]
      · simp [hid]
    | _ => rfl

/-- After a grant, no sequence of operations and restarts, at any caller times, grants the same
    token again. -/
theorem no_second_grant (st : State) (n : Int) (id : Nat) (exp : Int)
    (hg : (step st n (Op.spend id exp)).2 = true) (tr : List Act) :
    anyGrant id exp (step st n (Op.spend id exp)).1 tr = false :=
  held_after_trace id exp _ tr (Or.inl (grant_held st n id exp hg))

/-! ### RT-4 (red-team rt/f1-stack b1ed8a5), refuted, and the necessity of the durable mark -/

def st0 : State := ⟨[], 0, 0⟩

/-- The red-team's trace (`RedTeam.rt4_restart_double_grant`): grant at 0 (exp 10), purge at 11,
    restart with the clock rolled back to -1000, replay at 0. The replay is now refused. -/
theorem rt4_restart_double_grant_refused :
    let s1 := step st0 0 (Op.spend 1 10)
    let s2 := step s1.1 11 (Op.purge 11)
    let s3 := restart (-1000) s2.1
    let s4 := step s3 0 (Op.spend 1 10)
    s1.2 = true ∧ s4.2 = false ∧ s3.spent = [] := by
  decide

/-- The same with a crash between the purge's mark commit and its delete, the delete resumed
    after the restart. -/
theorem rt4_purge_crash_window_refused :
    let s1 := step st0 0 (Op.spend 1 10)
    let s2 := step s1.1 11 (Op.purgeRaise 11)
    let s3 := restart (-1000) s2.1
    let s4 := step s3 0 (Op.dropBelow (fun _ => false))
    let s5 := step s4.1 0 (Op.spend 1 10)
    s1.2 = true ∧ s4.1.spent = [] ∧ s5.2 = false := by
  decide

/-- `RedTeam.rt4_persist_fails` showed a clock-resetting restart breaks `Held`; the restart of
    this model preserves it. -/
theorem rt4_persist_holds : ∀ v st (id : Nat) (e : Int), Held id e st → Held id e (restart v st) :=
  fun v _ id e h => restart_held v id e _ h

/-- Necessity: the pre-fix restart, which also loses the mark (`high_water` only in memory),
    grants the same token twice on the red-team's trace. -/
def restartOld (v : Int) (st : State) : State := ⟨st.spent, v, v⟩

theorem rt4_without_durable_mark :
    let s1 := step st0 0 (Op.spend 1 10)
    let s2 := step s1.1 11 (Op.purge 11)
    let s3 := restartOld (-1000) s2.1
    let s4 := step s3 0 (Op.spend 1 10)
    s1.2 = true ∧ s4.2 = true := by
  decide

theorem witness_first_granted : (step st0 5 (Op.spend 1 100)).2 = true := by decide

theorem witness_fresh_after_restart :
    let s1 := step st0 0 (Op.spend 1 10)
    let s2 := step s1.1 11 (Op.purge 11)
    let s3 := restart (-1000) s2.1
    (step s3 0 (Op.spend 2 100)).2 = true := by
  decide

end PepDurable
