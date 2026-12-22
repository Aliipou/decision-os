/-
Red-team round 2 of formal/stack/Stack.lean at 41578fc (branch rt/f1-stack). Imports the compiled
Stack module (build: lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean ;
LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam2.lean).
-/
import Stack
open Stack

namespace RedTeam2

/-! ### RT2-1 (S1) `PepOblig` does not tie the PEP clock to the caller's time.
`now_mark` only says `pMark ≤ pNow`. Rust (`dos-pep` `clock`, PR #42) uses
`max(request now, in-memory mark, durable mark)`, so `t ≤ pNow st t`. `staleI` ignores `t`
(`pNow = mark`, mark never advances) and satisfies every obligation. Caller time 10^9, token
expiry 100: granted, and the effect runs; the theorem's "te < exp" is about `te = pNow`, which
the hypotheses let lag the caller's clock arbitrarily. -/
abbrev staleI : Impl demoS :=
  { demoI with
    pNow := fun st _ => st.2
    pSpend := fun st _ d av fa f =>
      if f = .none ∧ d.sig = Sum.inl d.body ∧ permitting d.body.legit = true ∧
          permitting d.body.authority = true ∧ permitting d.body.verdict = true ∧ av = true ∧
          fa = d.body.fp ∧ st.2 < d.body.exp ∧ d.body.tok ∉ st.1
      then ((d.body.tok :: st.1, st.2), true) else (st, false) }

theorem stale_pep : PepOblig staleI where
  grant := by
    intro st t d av fa h
    simp only [staleI] at h
    split at h
    · rename_i hc
      exact ⟨hc.2.1, hc.2.2.1, hc.2.2.2.1, hc.2.2.2.2.1, hc.2.2.2.2.2.1, hc.2.2.2.2.2.2.1,
        hc.2.2.2.2.2.2.2.1⟩
    · cases h
  now_mark := fun _ _ => Int.le_refl _
  held_new := by
    intro st t d av fa f h
    simp only [staleI] at h ⊢
    split at h
    · rename_i hc; rw [if_pos hc]; exact List.mem_cons_self ..
    · cases h
  keep_spend := by
    intro st t d av fa f tok e h
    simp only [Held, staleI] at h ⊢
    split
    · rcases h with h | h
      · exact Or.inl (List.mem_cons_of_mem _ h)
      · exact Or.inr h
    · exact h
  keep_tick := fun _ _ _ _ _ h => h
  refuse := by
    intro st t d av fa f h
    simp only [staleI] at h ⊢
    split
    · rename_i hc; exact absurd h hc.2.2.2.2.2.2.2.2
    · rfl

theorem stale_failclosed : FailClosed staleI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [staleI, hf]

theorem stale_safe : ∀ c, Reach staleI c → NoUnauthorizedEffect staleI c := fun c hr =>
  no_unauthorized_effect staleI demo_fdk demo_auth demo_kernel stale_pep demo_persist
    stale_failclosed demo_exec demo_mediation demo_canon demo_audit demo_euf c hr
    (fp_id_nocoll staleI c.tr)

theorem rt2_1_stale_clock_grants_expired :
    (staleI.pSpend ([], 0) 1000000000 dOk true 7 .none).2 = true ∧ dOk.body.exp < 1000000000 ∧
    ∃ c, Reach staleI c ∧ NoUnauthorizedEffect staleI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr := by
  refine ⟨by decide, by decide, ?_⟩
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := staleI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 1000000000 .none 0 true true ([1], 0) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
  have r7 := Reach.auditOk _ (1, 7) .none [(1, 7)] r6 (by simp [dOk, bOk]) (by decide)
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  exact ⟨_, r8, stale_safe _ r8, by simp [dOk, bOk]⟩

/-! ### RT2-2 (S3) the permit never expires: Authorized/SpentOnce are grant-time only.
The grant hands a permit to the executor (`ready`); nothing bounds how long it lives. After the
grant (clock 5, token expiry 100) the durable mark is raised to 200 by a faulty call, and the
effect still runs, with the mark above the token's expiry and all 12 obligations holding. The
revocation analogue (revoke after grant, effect after revoke) is the same gap. Rust runs the
effect synchronously inside `execute`, so this is a looseness of the model, not a Rust bug. -/
theorem rt2_2_effect_after_expiry :
    ∃ c, Reach demoI c ∧ NoUnauthorizedEffect demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      dOk.body.exp ≤ c.pep.2 := by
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
  exact ⟨_, r8, demo_safe _ r8, by simp [dOk, bOk], by decide⟩

end RedTeam2

#print axioms RedTeam2.rt2_1_stale_clock_grants_expired
#print axioms RedTeam2.rt2_2_effect_after_expiry
