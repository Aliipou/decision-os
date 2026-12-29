/-
Red-team round 6 of formal/stack/Stack.lean at 8c892bb (branch rt/f1-stack). Imports the compiled
Stack module (lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean ;
LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam6.lean).
-/
import Stack
open Stack

namespace RedTeam6

/-! ### RT6-1 (S3) the length anchor passes a same-length rewrite of the journal.
`AnchorDetects` only speaks about strictly shorter journals, and `Reach.truncate` only allows
those, so the model has no step that rewrites the journal at equal length. The discharge
(`length_anchor_detects`) is satisfied by `demoI`, yet in a reachable configuration with an
effect and its alarm (`recon = [(1,7)]`, `log = []`) the rewritten journal "no alarm, audit entry
(1,7)" has the same length and VERIFIES against the anchor: an alarm is turned into an audit
entry that was never written. A faithful anchor must satisfy `TamperDetects` (any different
journal fails). -/
def TamperDetects {E A : Type} (anchorOf : List E → A) (verify : List E → A → Prop) : Prop :=
  ∀ l l' : List E, l' ≠ l → ¬ verify l' (anchorOf l)

theorem rt6_1_length_anchor_misses_rewrite :
    AnchorDetects demoI.jAnchor demoI.jVerify ∧
    ¬ TamperDetects demoI.jAnchor demoI.jVerify ∧
    ∃ c, Reach demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧ c.recon = [(1, 7)] ∧
      c.log = [] ∧
      demoI.jVerify (journal demoI [(1, 7)] []) (demoI.jAnchor (journal demoI c.log c.recon)) ∧
      journal demoI [(1, 7)] [] ≠ journal demoI c.log c.recon := by
  refine ⟨demo_anchor, ?_, ?_⟩
  · intro h
    exact h [Sum.inl (1, 7)] [Sum.inr (1, 7)] (by decide) (by decide)
  · have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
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
    exact ⟨_, r7, by simp [dOk, bOk], rfl, rfl, by decide, by decide⟩

end RedTeam6

#print axioms RedTeam6.rt6_1_length_anchor_misses_rewrite
