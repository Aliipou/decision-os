/-
Red-team round 5 of formal/stack/Stack.lean at 0eeb3eb (branch rt/f1-stack). Imports the compiled
Stack module (lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean ;
LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam5.lean).
-/
import Stack
open Stack

namespace RedTeam5

/-! ### RT5-1 (S2) `mark_raise` covers GRANTS only; a refused call's time is ignored.
Rust's `try_spend_at` raises the durable mark on every call that reaches the store (also
`AlreadySpent`), and `clock()` raises the in-memory mark on every call. Here `refMarkI` raises the
mark only when it grants. All obligations hold (including the new `mark_raise`, `mark_spend`,
`mark_tick`, and the new conjunct, which quantifies over earlier GRANTED spends only). A call at
time 2000 is refused (store fault); a later call at time 0 is granted token 1 (expiry 100) and its
effect runs. -/
abbrev refMarkI : Impl demoS :=
  { demoI with
    pSpend := fun st te d av fa f =>
      if passes d av fa f ∧ max st.2 te < d.body.exp ∧ d.body.tok ∉ st.1
      then ((d.body.tok :: st.1, max st.2 te), true) else (st, false) }

theorem ref_pep : PepOblig refMarkI where
  grant := by
    intro st t d av fa h
    simp only [refMarkI] at h
    split at h
    · rename_i hc
      exact ⟨hc.1.2.1, hc.1.2.2.1, hc.1.2.2.2.1, hc.1.2.2.2.2.1, hc.1.2.2.2.2.2.1,
        hc.1.2.2.2.2.2.2, Int.lt_of_le_of_lt (Int.le_max_right _ _) hc.2.1,
        Int.lt_of_le_of_lt (Int.le_max_left _ _) hc.2.1⟩
    · cases h
  clock := fun _ _ => ⟨Int.le_max_right _ _, Int.le_max_left _ _⟩
  held_new := by
    intro st t d av fa f h
    simp only [refMarkI] at h ⊢
    split at h
    · rename_i hc; rw [if_pos hc]; exact List.mem_cons_self ..
    · cases h
  keep_spend := by
    intro st t d av fa f tok e h
    simp only [Held, refMarkI] at h ⊢
    split
    · rcases h with h | h
      · exact Or.inl (List.mem_cons_of_mem _ h)
      · exact Or.inr (Int.le_trans h (Int.le_max_left _ _))
    · exact h
  keep_tick := fun _ _ _ _ _ h => h
  refuse := by
    intro st t d av fa f h
    simp only [refMarkI] at h ⊢
    split
    · rename_i hc; exact absurd h hc.2.2
    · rfl
  mark_raise := by
    intro st t d av fa f h
    simp only [refMarkI] at h ⊢
    split
    · exact Int.le_max_right _ _
    · rw [if_neg ‹_›] at h; cases h
  mark_spend := by
    intro st t d av fa f
    simp only [refMarkI]
    split
    · exact Int.le_max_left _ _
    · exact Int.le_refl _
  mark_tick := fun _ _ _ => Int.le_refl _

theorem ref_failclosed : FailClosed refMarkI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [refMarkI, passes, hf]

theorem ref_safe : ∀ c, Reach refMarkI c → NoUnauthorizedEffect refMarkI c := fun c hr =>
  no_unauthorized_effect refMarkI demo_fdk demo_auth demo_kernel ref_pep demo_persist
    ref_failclosed demo_exec rfl demo_mediation demo_canon demo_audit demo_euf c hr
    (fp_id_nocoll refMarkI c.tr)

theorem rt5_1_refused_call_ignored :
    ∃ c, Reach refMarkI c ∧ NoUnauthorizedEffect refMarkI c ∧
      Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      ∃ post pre, c.tr = post ++ Ev.spend 0 dOk 0 .none true :: pre ∧
        Ev.spend 0 dOk 2000 .timeout false ∈ pre ∧ dOk.body.exp ≤ 2000 := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := refMarkI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 2000 .timeout 2000 false false ([], 0) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.spend _ 0 dOk (7 : Nat) () 0 .none 0 true true ([1], 0) r5
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r7 := Reach.prepare _ dOk (7 : Nat) r6 (by simp) rfl
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  exact ⟨_, r8, ref_safe _ r8, by simp [dOk, bOk],
    [Ev.effect 7 (some 1), Ev.prep 1 7], _, rfl, by simp, by decide⟩

end RedTeam5

#print axioms RedTeam5.rt5_1_refused_call_ignored
