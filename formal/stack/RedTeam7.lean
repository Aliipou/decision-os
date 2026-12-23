/-
Red-team round 7 of formal/stack at 89f93e7 (branch rt/f1-stack). Imports the compiled Audit and
Stack modules:
  lean +leanprover/lean4:v4.37.0 -o $B/Audit.olean audit/Audit.lean
  lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean
  LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam7.lean
-/
import Audit
import Stack

namespace RedTeam7

/-! ### RT7-1 (S2) `Audit.Model.inj` is TOTAL injectivity of the entry hash: no model exists over a
finite hash type, so the discharge of `TamperDetects` (`hash_tamper_detects`, from `fork_free`)
says nothing about SHA-256. This is the same defect the author removed for the fingerprint
(`FpCR` replaced by the per-trace `FpNoCollision`), left in place for the audit chain. -/

theorem no_inj_nat_fin : ∀ (n : Nat) (f : Nat → Nat), (∀ i, f i < n) →
    (∀ i j, f i = f j → i = j) → False := by
  intro n
  induction n with
  | zero => intro f hb _; exact absurd (hb 0) (Nat.not_lt_zero _)
  | succ n ih =>
    intro f hb hi
    by_cases hex : ∃ m, f m = n
    · obtain ⟨m, hm⟩ := hex
      refine ih (fun i => if i < m then f i else f (i + 1)) ?_ ?_
      · intro i
        by_cases h : i < m
        · simp only [h, if_true]
          have h1 := hb i
          have h2 : f i ≠ n := fun e => by have := hi i m (e.trans hm.symm); omega
          omega
        · simp only [h, if_false]
          have h1 := hb (i + 1)
          have h2 : f (i + 1) ≠ n := fun e => by have := hi (i + 1) m (e.trans hm.symm); omega
          omega
      · intro i j hij
        by_cases hi' : i < m <;> by_cases hj : j < m <;> simp only [hi', hj, if_true, if_false] at hij
        · exact hi _ _ hij
        · have := hi _ _ hij; omega
        · have := hi _ _ hij; omega
        · have := hi _ _ hij; omega
    · refine ih f (fun i => ?_) hi
      have h1 := hb i
      have h2 : f i ≠ n := fun e => hex ⟨i, e⟩
      omega

theorem rt7_1_no_audit_model_over_finite_hash (n : Nat) :
    ¬ Nonempty (Audit.Model (Nat × Nat) (Fin n)) := by
  rintro ⟨M⟩
  exact no_inj_nat_fin n (fun i => (M.h i M.genesis (0, 0)).val)
    (fun i => (M.h i M.genesis (0, 0)).isLt)
    (fun i j h => (M.inj _ _ _ _ _ _ (Fin.ext h)).1)

/-- A 256-bit digest type is a `Fin (2^256)`: so for SHA-256-sized hashes the premise of
    `StackDischarge.hash_tamper_detects` / `model_no_unauthorized_effect` is unsatisfiable. -/
theorem rt7_1_sha256_sized : ¬ Nonempty (Audit.Model (Nat × Nat) (Fin (2 ^ 256))) :=
  rt7_1_no_audit_model_over_finite_hash _

end RedTeam7

#print axioms RedTeam7.rt7_1_no_audit_model_over_finite_hash
#print axioms RedTeam7.rt7_1_sha256_sized
