-- NON-GATING probe (refine-pep CI). Prints the extracted definitions the proof is written
-- against, and checks the Aeneas library names it uses. Errors here are information.
import DosPep.Funs
import PepTable

open Aeneas Aeneas.Std Result dos_pep

#print gate.admit
#print gate.meet
#print gate.permits
#print gate.is_limit
#print gate.fold_evaluators
#print gate.fold_evaluators_loop
#print gate.fold_evaluators_loop.body
#print gate.clock_max
#print gate.Facts
#print gate.Ports
#print dos_core.verdict.Verdict
#print dos_core.store.Spend
#print dos_core.store.StoreError
#check @code.Code.VerdictDefer
#check @Aeneas.Std.loop.spec_decr_nat
#check @Aeneas.Std.Usize.add_spec
#check @Aeneas.Std.Slice.index_usize_spec
#check @Aeneas.Std.Slice.len_val
#check @Aeneas.Std.bind_ok
#check @Aeneas.Std.WP.spec_ok
#check @Aeneas.Std.Result.match.isOk
#check @Aeneas.Std.Result.ok_injective
#check @PepTable.table_grant_iff
-- round 3: the Slice constructor (for closed witnesses), the typeclass-bind lemma, and how a
-- tuple pattern `let (a, b) <- ok (x, y)` reduces (simp only vs dsimp only)
#print Aeneas.Std.Slice
#check @Aeneas.Std.bind_tc_ok
example : ∃ s : Slice dos_core.verdict.Verdict, s.val = [] := ⟨⟨[], by simp⟩, rfl⟩
example : ∃ s : Slice dos_core.verdict.Verdict, s.val = [dos_core.verdict.Verdict.Deny] :=
  ⟨⟨[dos_core.verdict.Verdict.Deny], by simp⟩, rfl⟩
example (a : Bool) (b : Nat) :
    (do let (x, y) ← (ok (a, b) : Result (Bool × Nat)); ok (x, y + 1)) = ok (a, b + 1) := by
  simp only [bind_tc_ok, bind_ok]
example (a : Bool) (b : Nat) :
    (do let (x, y) ← (ok (a, b) : Result (Bool × Nat)); ok (x, y + 1)) = ok (a, b + 1) := by
  simp only [bind_tc_ok, bind_ok]; dsimp only

