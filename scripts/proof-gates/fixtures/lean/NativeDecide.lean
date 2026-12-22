-- Must FAIL: native_decide trusts the compiler (an auxiliary axiom; Lean.ofReduceBool in older Lean).
namespace NativeFixture
theorem small : 10 < 20 := by native_decide
end NativeFixture
