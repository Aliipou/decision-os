import Closed
/-!
Prints tables computed by the DEFINITIONS the theorems are about (`StackClosed.mint`,
`Canon.escC`, `Canon.jcs`), for the Rust tests to compare with the shipped code:

  gen.sh writes  crates/dos-kernel/tests/lean/mint.tsv
                 crates/dos-core/tests/lean/escape.tsv
                 crates/dos-core/tests/lean/jcs.tsv

This is a test generator, not a proof file (it is outside `formal/`).
-/
open Stack

def vs : List Verdict := [.allow, .limit, .contain, .defer, .deny]
def vName : Verdict → String
  | .allow => "ALLOW" | .limit => "LIMIT" | .contain => "CONTAIN" | .defer => "DEFER" | .deny => "DENY"

/-- authority × legitimacy × every list of at most two more verdicts × the time boundaries -/
def mintTable : List String :=
  let extras : List (List Verdict) := [[]] ++ vs.map ([·]) ++ vs.flatMap (fun a => vs.map ([a, ·]))
  let times : List Int := [-1, 0, 1, StackClosed.maxSafe - StackClosed.lifetime,
    StackClosed.maxSafe - StackClosed.lifetime + 1, StackClosed.maxSafe, 9223372036854775807]
  vs.flatMap fun a => vs.flatMap fun l => extras.flatMap fun e => times.map fun t =>
    let out := match StackClosed.mint 7 a l e t 1 with
      | some b => s!"{vName b.verdict}\t{b.exp}"
      | none => "-\t-"
    s!"{vName a}\t{vName l}\t{",".intercalate (e.map vName)}\t{t}\t{out}"

def hex4 (n : Nat) : String := String.ofList (Nat.toDigits 16 n)
def cps (s : Canon.Str) : String := " ".intercalate (s.map (fun c => hex4 c.toNat))

/-- the characters `escC` changes (below U+0080; `Canon.escC_plain` covers the rest) -/
def escTable : List String :=
  (List.range 128).filterMap fun n =>
    let c := Char.ofNat n
    if Canon.escC c = [c] then none else some s!"{hex4 n}\t{cps (Canon.escC c)}"

/-- one-digit numbers -/
def digits : Canon.NumFmt (Fin 10) where
  text := fun n => [Char.ofNat (48 + n.1)]
  ne := by intro n; simp
  chars := by
    intro n c h
    simp only [List.mem_singleton] at h
    subst h
    revert n; decide
  inj := by decide

/-- a small linear congruential generator: the tables are reproducible -/
def next (s : Nat) : Nat := (s * 6364136223846793005 + 1442695040888963407) % 2 ^ 64
def pick (s n : Nat) : Nat := (s / 2 ^ 33) % n

/-- characters around every boundary the encoding and the UTF-16 order care about -/
def pool : Array Nat := #[0x61, 0x62, 0x41, 0x30, 0x22, 0x5C, 0x2F, 0x08, 0x09, 0x0A, 0x0C, 0x0D,
  0x00, 0x1F, 0x20, 0x7F, 0x80, 0xE9, 0x20AC, 0xD7FF, 0xE000, 0xFB33, 0xFFFD, 0x10000, 0x1F600,
  0x10FFFD, 0x2028, 0x3A, 0x2C, 0x7D]

partial def genStr (s len : Nat) : Canon.Str × Nat :=
  if len = 0 then ([], s) else
    let s := next s
    let (r, s') := genStr s (len - 1)
    (Char.ofNat (pool[pick s pool.size]!) :: r, s')

instance : Inhabited (Canon.J (Fin 10)) := ⟨.null⟩
instance : Inhabited (Canon.Js (Fin 10)) := ⟨.nil⟩
instance : Inhabited (Canon.Ms (Fin 10)) := ⟨.nil⟩

mutual
  partial def genJ (s depth : Nat) : Canon.J (Fin 10) × Nat :=
    let s := next s
    match pick s (if depth = 0 then 5 else 8) with
    | 0 => (.null, s)
    | 1 => (.bool (pick (next s) 2 = 0), next s)
    | 2 => (.num (Fin.ofNat 10 (pick (next s) 10)), next s)
    | 3 | 4 => let (x, s) := genStr s (pick (next s) 5); (.str x, s)
    | 5 => let (xs, s) := genT s (depth - 1) (pick (next s) 4); (.arr xs, s)
    | _ => let (ms, s) := genM s (depth - 1) (pick (next s) 5); (.obj ms, s)
  partial def genT (s depth n : Nat) : Canon.Js (Fin 10) × Nat :=
    if n = 0 then (.nil, s) else
      let (x, s) := genJ s depth
      let (xs, s) := genT s depth (n - 1)
      (.cons x xs, s)
  partial def genM (s depth n : Nat) : Canon.Ms (Fin 10) × Nat :=
    if n = 0 then (.nil, s) else
      let (k, s) := genStr s (pick (next s) 4)
      let (v, s) := genJ (next s) depth
      let (ms, s) := genM s depth (n - 1)
      (.cons k v ms, s)
end

mutual
  partial def dupJ : Canon.J (Fin 10) → Bool
    | .arr xs => dupT xs | .obj ms => dupM ms | _ => false
  partial def dupT : Canon.Js (Fin 10) → Bool
    | .nil => false | .cons x xs => dupJ x || dupT xs
  partial def dupM : Canon.Ms (Fin 10) → Bool
    | .nil => false | .cons k v ms => (Canon.names ms).contains k || dupJ v || dupM ms
end

/-- every value: its text with members in the order given, and its canonical text -/
def jcsTable (n : Nat) : List String := Id.run do
  let mut s := 20261225
  let mut out := []
  for _ in [0:n] do
    let (v, s') := genJ s 4
    s := next s'
    let given := cps (Canon.ser digits v)
    out := s!"{if dupJ v then "dup" else "ok"}\t{given}\t{cps (Canon.jcs digits v)}" :: out
  return out.reverse

def main (args : List String) : IO Unit := do
  let table := match args with
    | ["mint"] => mintTable
    | ["escape"] => escTable
    | _ => jcsTable 6000
  for l in table do IO.println l
