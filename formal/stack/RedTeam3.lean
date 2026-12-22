/-
Red-team round 3 of formal/stack/Stack.lean at 3b51c76 (branch rt/f1-stack). Imports the compiled
Stack module (lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean ;
LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam3.lean).
-/
import Stack
open Stack

namespace RedTeam3

/-! ### RT3-1 (S1) dropping `pNow` lets `te` lie below the store's durable mark.
`Reach.spend` only requires `t ≤ te` for an adversary-chosen `te`; `PepOblig.grant` requires
`te < exp` and `pMark < exp`, but nothing ties `te` to the mark (the old `now_mark` is gone, and
`rust_clock_admissible` is a lemma about the Rust clock that no hypothesis of the theorem uses).
`lateI`: the chain is valid only before 50. The store has seen time 60 (mark 60, raised by an
earlier faulty call). A call at caller time 0 with `te = 0` gets its authority check at 0 (valid),
the token (expiry 100 > mark) is granted, and the effect runs, although the store's own clock
says the chain expired. Rust's `clock()` returns max(now, marks) >= mark, so it would check at
>= 60 and refuse. All 11 obligations hold. -/
abbrev lateI : Impl demoS :=
  { demoI with
    authEval := fun _ _ t a f => decide (f = .none ∧ a = 7 ∧ t < 50)
    leaf := fun _ => ⟨true, fun r => r = 0, fun x => x = 7, 50, fun _ => False⟩ }

theorem late_auth : AuthOblig demoS lateI.authEval lateI.leaf := by
  intro _ _ t a h
  have h' : a = 7 ∧ t < 50 := by simpa [lateI] using h
  obtain ⟨ha, ht⟩ := h'
  subst ha
  exact ⟨⟨rfl, rfl, ⟨true, fun r => r = 0, fun x => x = 7, 50, fun _ => False⟩, rfl,
    fun _ h => h, fun _ h => h⟩, ht, fun _ h => h.elim⟩

theorem late_failclosed : FailClosed lateI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [lateI, hf], ?_⟩
  intro st t d av fa
  simp [demoI, hf]

theorem late_pep : PepOblig lateI :=
  ⟨demo_pep.grant, demo_pep.held_new, demo_pep.keep_spend, demo_pep.keep_tick, demo_pep.refuse⟩

theorem late_safe : ∀ c, Reach lateI c → NoUnauthorizedEffect lateI c := fun c hr =>
  no_unauthorized_effect lateI demo_fdk late_auth demo_kernel late_pep demo_persist
    late_failclosed demo_exec demo_mediation demo_canon demo_audit demo_euf c hr
    (fp_id_nocoll lateI c.tr)

theorem rt3_1_te_below_mark :
    ∃ c, Reach lateI c ∧ NoUnauthorizedEffect lateI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      Ev.spend 0 dOk 0 .none true ∈ c.tr ∧ Ev.auth (7 : Nat) () 0 .none true ∈ c.tr ∧
      50 ≤ c.pep.2 := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := lateI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [lateI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk (7 : Nat) () 60 .timeout 60 false false ([], 60) r4
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.spend _ 0 dOk (7 : Nat) () 0 .none 0 true true ([1], 60) r5
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r7 := Reach.prepare _ dOk (7 : Nat) r6 (by simp) rfl
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  exact ⟨_, r8, late_safe _ r8, by simp [dOk, bOk], by simp, by simp, by decide⟩

end RedTeam3

#print axioms RedTeam3.rt3_1_te_below_mark
