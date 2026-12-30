-- Must FAIL: a theorem that depends on a custom axiom.
namespace AxiomFixture
axiom magic : False
theorem one_eq_two : 1 = 2 := magic.elim
end AxiomFixture
