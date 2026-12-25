-- Must FAIL: a file with zero theorems is never a vacuous pass.
namespace Empty
def double (n : Nat) : Nat := 2 * n
end Empty
