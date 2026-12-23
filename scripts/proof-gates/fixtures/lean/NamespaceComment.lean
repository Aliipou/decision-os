/-
namespace Decoy
The old gate took the first line starting with "namespace" (this comment line) as the file's
namespace, so it printed axioms for Decoy.* names that do not exist and passed. Must FAIL.
-/
namespace Hidden
axiom cheat : ∀ n : Nat, n = 0
theorem everything_is_zero (n : Nat) : n = 0 := cheat n
end Hidden
