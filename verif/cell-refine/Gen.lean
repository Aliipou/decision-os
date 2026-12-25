/-! Appended to `formal/cell/Cell.lean` by `gen.sh`: writes `Cell.allowed` as a table. -/
def main : IO Unit := do
  for used in [0, 1, 2] do for seq in [0, 1, 2, 3] do for now in [0, 1, 2, 3] do
    for exp in [0, 1, 2, 3, 4, 5, 6] do for g in [false, true] do for p in [false, true] do
      let r := Cell.allowed ⟨0, seq, exp⟩ used now 2 g p
      let b := fun (x : Bool) => if x then 1 else 0
      IO.println s!"{used}\t{seq}\t{now}\t{exp}\t{b g}\t{b p}\t{b r}"
