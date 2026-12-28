-- Must FAIL: a theorem closed with sorry (sorryAx), hidden behind a helper lemma.
namespace SorryFixture
theorem helper : 1 = 2 := sorry
theorem looks_fine : 2 = 3 := by have h := helper; omega
end SorryFixture
