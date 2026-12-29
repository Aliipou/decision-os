/-
Red-team round 8 of formal/stack at 42231f0 (branch rt/f1-stack). Imports the compiled Stack module:
  lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean
  LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam8.lean
-/
import Stack
open Stack

namespace RedTeam8

/-! ### RT8-1 (S3) at Stack level `TamperDetectsUpTo` has no strength: `jColl` is a free field.
`lenT` is the broken LENGTH anchor (the old `lenI`, which `without_tamper_detects` uses as the
necessity counterexample), but with `jColl` chosen as "a different journal of the same length"
(= exactly what the length anchor lets through). Then `TamperDetectsUpTo` holds by definition, the
top theorem applies, and a tamper step that turns an alarm into a forged audit entry is
reachable; the theorem excludes it only through `JNoCollision` ("no tamper event in the run").
So the anchor's quality enters the Lean statement only through the label `jColl`; the link
between `jColl` and a real hash collision exists only in `Discharge.lean` (`jCollH`), not as
an obligation of `Impl`. The necessity claim `without_tamper_detects` is a statement about the
choice `jColl := False`. -/
abbrev lenT : Impl demoS :=
  { demoI with
    Anc := Nat
    jAnchor := List.length
    jVerify := fun l n => l.length = n
    jColl := fun l l' => l' ≠ l ∧ l'.length = l.length }

theorem lenT_anchor : TamperDetectsUpTo lenT.jAnchor lenT.jVerify lenT.jColl :=
  fun _ _ hne hv => ⟨hne, hv⟩

theorem rt8_1_tamper_hypothesis_is_a_label :
    TamperDetectsUpTo lenT.jAnchor lenT.jVerify lenT.jColl ∧
    ¬ TamperDetects lenT.jAnchor lenT.jVerify ∧
    ∃ c, Reach lenT c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      (∃ j j', Ev.tamper j j' ∈ c.tr) ∧ lenT.lEntries c.log = [(1, 7)] ∧ c.recon = [] := by
  refine ⟨lenT_anchor, ?_, ?_⟩
  · intro h
    exact h [Sum.inl (1, 7)] [Sum.inr (1, 7)] (by decide) (by decide)
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := lenT))
    have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
    have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
    have r4 := Reach.sign _ bOk r3 (by
      refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
      · simp [demoI]
      · intro d h; simp at h)
    have r5 := Reach.spend _ 0 dOk (7 : Nat) () 5 .none 5 true true ([1], 5) r4
      (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
    have r6 := Reach.prepare _ dOk (7 : Nat) r5 (by simp) rfl
    have r7 := Reach.effect _ dOk (7 : Nat) r6 (by simp [dOk, bOk])
    have r8 := Reach.rewrite _ ([(1, 7)] : List (Nat × Nat)) [] r7 (by decide) (by decide)
      (by decide)
    exact ⟨_, r8, by simp [dOk, bOk], ⟨_, _, List.mem_cons_self ..⟩, rfl, rfl⟩

/-- The top theorem applies to `lenT` (every other hypothesis from the demo, `hD` from
    `lenT_anchor`): a stack with the broken length anchor satisfies the theorem's hypotheses. -/
theorem lenT_pep : PepOblig lenT :=
  ⟨demo_pep.grant, demo_pep.clock, demo_pep.held_new, demo_pep.keep_spend, demo_pep.keep_tick,
    demo_pep.refuse, demo_pep.mark_raise, demo_pep.mark_spend, demo_pep.mark_tick,
    demo_pep.mark_store, demo_pep.vol_raise, demo_pep.vol_spend, demo_pep.vol_tick⟩

theorem lenT_safe : ∀ c, Reach lenT c → JNoCollision lenT c.tr → NoUnauthorizedEffect lenT c :=
  fun c hr hJ =>
    no_unauthorized_effect lenT demo_fdk demo_auth demo_kernel lenT_pep demo_persist
      demo_failclosed demo_exec rfl lenT_anchor demo_mediation demo_canon demo_audit demo_euf
      c hr (fp_id_nocoll lenT c.tr) hJ

end RedTeam8

#print axioms RedTeam8.rt8_1_tamper_hypothesis_is_a_label
#print axioms RedTeam8.lenT_safe
