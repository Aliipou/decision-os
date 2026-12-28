-- Control fixture: the gate must PASS this file (3 theorems, standard axioms only).
namespace Good
theorem one_add_one : 1 + 1 = 2 := rfl
theorem and_intro' (p q : Prop) (hp : p) (hq : q) : p ∧ q := ⟨hp, hq⟩
theorem em' (p : Prop) : p ∨ ¬p := Classical.em p
end Good
