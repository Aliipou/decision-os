/-!
# Canonical JSON (RFC 8785) as `crates/dos-core/src/canon.rs` writes it, and the fingerprint

What a decision is bound to is `SHA-256 (to_jcs (view action))`. `Stack.CanonOblig` asks that
the executor's fingerprint is the specification's. That needs two facts about `to_jcs`, proved
here for every value (no bound on size or depth):

* `jcs_respects_order`: two values that differ only in the order of object members have the
  same bytes, so honest parties that build the action in different orders agree;
* `jcs_injective`: equal bytes mean equal values up to member order. No escape, no key order, no
  nesting makes two different actions look the same.

Together: `jcs_eq_iff`. Then `binding_determines_action`: equal fingerprints of two actions mean
the same actor, capability, purpose, labels, reference and payload, OR an explicit SHA-256
collision between two different byte strings. So `Stack.FpNoCollision` (ledger A-CR) rests on
the hash alone and on nothing in the encoding.

Follows the Rust code: `write_value`, `write_string`, `utf16_cmp`, `fingerprint::view`.
Modelled as a parameter: the text of a number (`NumFmt`: non-empty, only number characters,
different numbers have different texts; `write_number`, ledger A-NUM, tested in Rust against
the RFC 8785 vectors). Values the Rust code refuses (duplicate names, noncharacters, nesting
deeper than 128) are outside `Distinct` or simply have no bytes in Rust.

Lean 4.36.0, core only, no holes.
-/

namespace Canon

abbrev Str := List Char

mutual
  /-- a JSON value; `N` is the type of numbers -/
  inductive J (N : Type)
    | null | bool (b : Bool) | num (n : N) | str (s : Str) | arr (xs : Js N) | obj (ms : Ms N)
  inductive Js (N : Type)
    | nil | cons (x : J N) (xs : Js N)
  /-- object members, in the order they were given -/
  inductive Ms (N : Type)
    | nil | cons (k : Str) (v : J N) (ms : Ms N)
end

/-! ## Strings: `write_string` -/

def hexd (n : Nat) : Char := if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def escC (c : Char) : Str :=
  if c = '"' then ['\\', '"'] else if c = '\\' then ['\\', '\\']
  else if c = '\x08' then ['\\', 'b'] else if c = '\t' then ['\\', 't']
  else if c = '\n' then ['\\', 'n'] else if c = '\x0c' then ['\\', 'f']
  else if c = '\r' then ['\\', 'r']
  else if c.toNat < 0x20 then ['\\', 'u', '0', '0', hexd (c.toNat / 16), hexd (c.toNat % 16)]
  else [c]

def esc : Str → Str
  | [] => []
  | c :: s => escC c ++ esc s

def serS (s : Str) : Str := '"' :: (esc s ++ ['"'])

def unhex (c : Char) : Nat := if c.toNat < 58 then c.toNat - 48 else c.toNat - 87

/-- reads back one escaped character -/
def unescC : Str → Option (Char × Str)
  | '\\' :: '"' :: r => some ('"', r)
  | '\\' :: '\\' :: r => some ('\\', r)
  | '\\' :: 'b' :: r => some ('\x08', r)
  | '\\' :: 't' :: r => some ('\t', r)
  | '\\' :: 'n' :: r => some ('\n', r)
  | '\\' :: 'f' :: r => some ('\x0c', r)
  | '\\' :: 'r' :: r => some ('\r', r)
  | '\\' :: 'u' :: '0' :: '0' :: a :: b :: r => some (Char.ofNat (unhex a * 16 + unhex b), r)
  | c :: r => if c = '\\' then none else some (c, r)
  | [] => none

/-- the 32 control characters, by computation -/
theorem ctrl_table : ∀ i : Fin 32,
    (escC (Char.ofNat i.1) = ['\\', 'b'] ∧ Char.ofNat i.1 = '\x08') ∨
    (escC (Char.ofNat i.1) = ['\\', 't'] ∧ Char.ofNat i.1 = '\t') ∨
    (escC (Char.ofNat i.1) = ['\\', 'n'] ∧ Char.ofNat i.1 = '\n') ∨
    (escC (Char.ofNat i.1) = ['\\', 'f'] ∧ Char.ofNat i.1 = '\x0c') ∨
    (escC (Char.ofNat i.1) = ['\\', 'r'] ∧ Char.ofNat i.1 = '\r') ∨
    (escC (Char.ofNat i.1) = ['\\', 'u', '0', '0', hexd (i.1 / 16), hexd (i.1 % 16)] ∧
      Char.ofNat (unhex (hexd (i.1 / 16)) * 16 + unhex (hexd (i.1 % 16))) = Char.ofNat i.1) := by
  decide

theorem unesc_ctrl (i : Fin 32) (r : Str) :
    unescC (escC (Char.ofNat i.1) ++ r) = some (Char.ofNat i.1, r) := by
  rcases ctrl_table i with h | h | h | h | h | h <;> rw [h.1]
  · rw [h.2]; rfl
  · rw [h.2]; rfl
  · rw [h.2]; rfl
  · rw [h.2]; rfl
  · rw [h.2]; rfl
  · show some (Char.ofNat (unhex (hexd (i.1 / 16)) * 16 + unhex (hexd (i.1 % 16))), r) = _
    rw [h.2]

theorem ofNat_toNat (c : Char) : Char.ofNat c.toNat = c := Char.ofNat_toNat c

theorem unesc_escC (c : Char) (r : Str) : unescC (escC c ++ r) = some (c, r) := by
  by_cases hlt : c.toNat < 32
  · have := unesc_ctrl ⟨c.toNat, hlt⟩ r
    simpa only [ofNat_toNat] using this
  · by_cases h1 : c = '"'
    · subst h1; rfl
    · by_cases h2 : c = '\\'
      · subst h2; rfl
      · have e : escC c = [c] := by
          have ne : ∀ d : Char, d.toNat < 32 → c ≠ d := fun d hd h => hlt (h ▸ hd)
          simp only [escC, ite_eq_right h1, ite_eq_right h2, ite_eq_right (ne '\x08' (by decide)),
            ite_eq_right (ne '\t' (by decide)), ite_eq_right (ne '\n' (by decide)),
            ite_eq_right (ne '\x0c' (by decide)), ite_eq_right (ne '\r' (by decide)), ite_eq_right hlt]
        rw [e]
        show unescC (c :: r) = _
        unfold unescC
        split <;> simp_all

/-- outside the quote, the backslash and the control characters nothing is escaped -/
theorem escC_plain {c : Char} (h1 : c ≠ '"') (h2 : c ≠ '\\') (h3 : 32 ≤ c.toNat) : escC c = [c] := by
  have hlt : ¬ c.toNat < 32 := Nat.not_lt.mpr h3
  have ne : ∀ d : Char, d.toNat < 32 → c ≠ d := fun d hd h => hlt (h ▸ hd)
  simp only [escC, ite_eq_right h1, ite_eq_right h2, ite_eq_right (ne '\x08' (by decide)),
    ite_eq_right (ne '\t' (by decide)), ite_eq_right (ne '\n' (by decide)),
    ite_eq_right (ne '\x0c' (by decide)), ite_eq_right (ne '\r' (by decide)), ite_eq_right hlt]

theorem escC_prefix {c d : Char} {x y : Str} (h : escC c ++ x = escC d ++ y) : c = d ∧ x = y := by
  have h1 := unesc_escC c x
  rw [h, unesc_escC d y] at h1
  simp only [Option.some.injEq, Prod.mk.injEq] at h1
  exact ⟨h1.1.symm, h1.2.symm⟩

/-- no escaped character starts with the closing quote -/
theorem escC_not_quote (c : Char) (x r : Str) : escC c ++ x ≠ '"' :: r := by
  intro h
  have h1 := unesc_escC c x
  rw [h] at h1
  have h2 : unescC ('"' :: r) = some ('"', r) := by rfl
  rw [h2] at h1
  simp only [Option.some.injEq, Prod.mk.injEq] at h1
  obtain ⟨rfl, rfl⟩ := h1
  have : escC '"' = ['\\', '"'] := rfl
  rw [this] at h
  simp at h

theorem esc_prefix : ∀ {s t r r' : Str}, esc s ++ '"' :: r = esc t ++ '"' :: r' → s = t ∧ r = r'
  | [], [], _, _, h => ⟨rfl, by simpa [esc] using h⟩
  | [], d :: t, _, _, h => by
    simp only [esc, List.nil_append, List.append_assoc] at h
    exact absurd h.symm (escC_not_quote d _ _)
  | c :: s, [], _, _, h => by
    simp only [esc, List.nil_append, List.append_assoc] at h
    exact absurd h (escC_not_quote c _ _)
  | c :: s, d :: t, _, _, h => by
    simp only [esc, List.append_assoc] at h
    replace h := escC_prefix h; obtain ⟨rfl, h⟩ := h
    replace h := esc_prefix h; obtain ⟨rfl, h⟩ := h
    exact ⟨rfl, h⟩

theorem serS_prefix {s t r r' : Str} (h : serS s ++ r = serS t ++ r') : s = t ∧ r = r' := by
  simp only [serS, List.cons_append, List.append_assoc, List.nil_append, List.cons.injEq,
    true_and] at h
  exact esc_prefix h

/-! ## Values: `write_value` on already sorted members -/

def isNumC (c : Char) : Bool := c.isDigit || c == '-' || c == '+' || c == '.' || c == 'e'

/-- the text of a number -/
structure NumFmt (N : Type) where
  text : N → Str
  ne : ∀ n, text n ≠ []
  chars : ∀ n c, c ∈ text n → isNumC c = true
  inj : ∀ a b, text a = text b → a = b

variable {N : Type} (F : NumFmt N)

mutual
  def ser : J N → Str
    | .null => ['n', 'u', 'l', 'l']
    | .bool true => ['t', 'r', 'u', 'e']
    | .bool false => ['f', 'a', 'l', 's', 'e']
    | .num n => F.text n
    | .str s => serS s
    | .arr .nil => ['[', ']']
    | .arr (.cons x xs) => '[' :: (ser x ++ serT xs)
    | .obj .nil => ['{', '}']
    | .obj (.cons k v ms) => '{' :: (serS k ++ ':' :: (ser v ++ serM ms))
  /-- the rest of an array after an element -/
  def serT : Js N → Str
    | .nil => [']']
    | .cons x xs => ',' :: (ser x ++ serT xs)
  /-- the rest of an object after a member -/
  def serM : Ms N → Str
    | .nil => ['}']
    | .cons k v ms => ',' :: (serS k ++ ':' :: (ser v ++ serM ms))
end

/-- what may follow a value: nothing, or a character that cannot continue a number -/
def Stop : Str → Prop
  | [] => True
  | c :: _ => isNumC c = false

theorem num_prefix : ∀ {a b r r' : Str}, (∀ c, c ∈ a → isNumC c = true) →
    (∀ c, c ∈ b → isNumC c = true) → Stop r → Stop r' → a ++ r = b ++ r' → a = b ∧ r = r'
  | [], [], _, _, _, _, _, _, h => ⟨rfl, by simpa using h⟩
  | [], d :: b, _, _, _, hb, hr, _, h => by
    simp only [List.nil_append, List.cons_append] at h
    rw [h] at hr
    have := hb d (List.mem_cons_self ..)
    simp only [Stop] at hr
    rw [hr] at this; cases this
  | c :: a, [], _, _, ha, _, _, hr, h => by
    simp only [List.nil_append, List.cons_append] at h
    rw [← h] at hr
    have := ha c (List.mem_cons_self ..)
    simp only [Stop] at hr
    rw [hr] at this; cases this
  | c :: a, d :: b, _, _, ha, hb, hr, hr', h => by
    simp only [List.cons_append, List.cons.injEq] at h
    replace h := h; obtain ⟨rfl, h⟩ := h
    have h' := num_prefix (fun x hx => ha x (List.mem_cons_of_mem _ hx))
      (fun x hx => hb x (List.mem_cons_of_mem _ hx)) hr hr' h
    exact ⟨by rw [h'.1], h'.2⟩

/-- the class of the first character of a value -/
inductive Tag | n | t | f | num | quote | sq | cu deriving DecidableEq

def tagOf (c : Char) : Option Tag :=
  if isNumC c then some .num else if c = 'n' then some .n else if c = 't' then some .t
  else if c = 'f' then some .f else if c = '"' then some .quote else if c = '[' then some .sq
  else if c = '{' then some .cu else none

def tag : J N → Tag
  | .null => .n | .bool true => .t | .bool false => .f | .num _ => .num | .str _ => .quote
  | .arr _ => .sq | .obj _ => .cu

theorem ser_head (v : J N) : ∃ c r, ser F v = c :: r ∧ tagOf c = some (tag v) := by
  cases v with
  | null => exact ⟨'n', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩
  | bool b => cases b with
    | true => exact ⟨'t', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩
    | false => exact ⟨'f', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩
  | num n =>
    simp only [ser]
    cases h : F.text n with
    | nil => exact absurd h (F.ne n)
    | cons c r =>
      refine ⟨c, r, rfl, ?_⟩
      have := F.chars n c (by rw [h]; exact List.mem_cons_self ..)
      simp only [tagOf, this, ite_true, tag]
  | str s => exact ⟨'"', _, by simp only [ser, serS]; rfl, by simp only [tag]; decide⟩
  | arr xs => cases xs with
    | nil => exact ⟨'[', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩
    | cons x xs => exact ⟨'[', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩
  | obj ms => cases ms with
    | nil => exact ⟨'{', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩
    | cons k v ms => exact ⟨'{', _, by simp only [ser]; rfl, by simp only [tag]; decide⟩

theorem tag_eq {v w : J N} {r r' : Str} (h : ser F v ++ r = ser F w ++ r') : tag v = tag w := by
  obtain ⟨c, x, h1, t1⟩ := ser_head F v
  obtain ⟨d, y, h2, t2⟩ := ser_head F w
  rw [h1, h2] at h
  simp only [List.cons_append, List.cons.injEq] at h
  rw [h.1, t2] at t1
  exact (Option.some.inj t1).symm

/-- the first character of a value is none of `]`, `}`, `,` -/
theorem ser_ne {c : Char} (hc : tagOf c = none) (v : J N) (r r' : Str) :
    ser F v ++ r ≠ c :: r' := by
  intro h
  obtain ⟨d, x, h1, t1⟩ := ser_head F v
  rw [h1] at h
  simp only [List.cons_append, List.cons.injEq] at h
  rw [h.1, hc] at t1
  cases t1

theorem stop_serT (xs : Js N) (r : Str) : Stop (serT F xs ++ r) := by
  cases xs <;> simp only [serT, List.cons_append, Stop] <;> decide

theorem stop_serM (ms : Ms N) (r : Str) : Stop (serM F ms ++ r) := by
  cases ms <;> simp only [serM, List.cons_append, Stop] <;> decide

mutual
  /-- THE CODE IS PREFIX-FREE: from a text that starts with a value, the value and the rest are
      determined. -/
  theorem ser_prefix : ∀ (v w : J N) {r r' : Str}, Stop r → Stop r' →
      ser F v ++ r = ser F w ++ r' → v = w ∧ r = r'
    | v, w, r, r', hr, hr', h => by
      have ht := tag_eq F h
      cases v with
      | null => cases w with
        | null => simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h; exact ⟨rfl, h⟩
        | bool b => cases b <;> cases ht
        | _ => cases ht
      | bool a => cases w with
        | bool b =>
          cases a <;> cases b
          · simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
            exact ⟨rfl, h⟩
          · cases ht
          · cases ht
          · simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
            exact ⟨rfl, h⟩
        | _ => cases a <;> cases ht
      | num a => cases w with
        | num b =>
          simp only [ser] at h
          obtain ⟨h1, h2⟩ := num_prefix (F.chars a) (F.chars b) hr hr' h
          exact ⟨by rw [F.inj a b h1], h2⟩
        | bool b => cases b <;> cases ht
        | _ => cases ht
      | str a => cases w with
        | str b =>
          simp only [ser] at h
          obtain ⟨rfl, h2⟩ := serS_prefix h
          exact ⟨rfl, h2⟩
        | bool b => cases b <;> cases ht
        | _ => cases ht
      | arr a => cases w with
        | arr b =>
          cases a with
          | nil => cases b with
            | nil => simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h; exact ⟨rfl, h⟩
            | cons y ys =>
              simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and,
                List.append_assoc] at h
              exact absurd h.symm (ser_ne F (by decide) y _ _)
          | cons x xs => cases b with
            | nil =>
              simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and,
                List.append_assoc] at h
              exact absurd h (ser_ne F (by decide) x _ _)
            | cons y ys =>
              simp only [ser, List.cons_append, List.cons.injEq, true_and, List.append_assoc] at h
              replace h := ser_prefix x y (stop_serT F xs r) (stop_serT F ys r') h; obtain ⟨rfl, h⟩ := h
              replace h := serT_prefix xs ys h; obtain ⟨rfl, h⟩ := h
              exact ⟨rfl, h⟩
        | bool b => cases b <;> cases ht
        | _ => cases ht
      | obj a => cases w with
        | obj b =>
          cases a with
          | nil => cases b with
            | nil => simp only [ser, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h; exact ⟨rfl, h⟩
            | cons k' v' ms' =>
              simp only [ser, serS, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
              exact absurd h.1 (by decide)
          | cons k v ms => cases b with
            | nil =>
              simp only [ser, serS, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
              exact absurd h.1 (by decide)
            | cons k' v' ms' =>
              simp only [ser, List.cons_append, List.cons.injEq, true_and, List.append_assoc] at h
              replace h := serS_prefix h; obtain ⟨rfl, h⟩ := h
              simp only [List.cons.injEq, true_and] at h
              replace h := ser_prefix v v' (stop_serM F ms r) (stop_serM F ms' r') h; obtain ⟨rfl, h⟩ := h
              replace h := serM_prefix ms ms' h; obtain ⟨rfl, h⟩ := h
              exact ⟨rfl, h⟩
        | bool b => cases b <;> cases ht
        | _ => cases ht
  theorem serT_prefix : ∀ (xs ys : Js N) {r r' : Str},
      serT F xs ++ r = serT F ys ++ r' → xs = ys ∧ r = r'
    | .nil, .nil, _, _, h => by
      simp only [serT, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
      exact ⟨rfl, h⟩
    | .nil, .cons _ _, _, _, h => by
      simp only [serT, List.cons_append, List.cons.injEq] at h; exact absurd h.1 (by decide)
    | .cons _ _, .nil, _, _, h => by
      simp only [serT, List.cons_append, List.cons.injEq] at h; exact absurd h.1 (by decide)
    | .cons x xs, .cons y ys, r, r', h => by
      simp only [serT, List.cons_append, List.cons.injEq, true_and, List.append_assoc] at h
      replace h := ser_prefix x y (stop_serT F xs r) (stop_serT F ys r') h; obtain ⟨rfl, h⟩ := h
      replace h := serT_prefix xs ys h; obtain ⟨rfl, h⟩ := h
      exact ⟨rfl, h⟩
  theorem serM_prefix : ∀ (ms ms' : Ms N) {r r' : Str},
      serM F ms ++ r = serM F ms' ++ r' → ms = ms' ∧ r = r'
    | .nil, .nil, _, _, h => by
      simp only [serM, List.cons_append, List.nil_append, List.cons.injEq, true_and] at h
      exact ⟨rfl, h⟩
    | .nil, .cons _ _ _, _, _, h => by
      simp only [serM, List.cons_append, List.cons.injEq] at h; exact absurd h.1 (by decide)
    | .cons _ _ _, .nil, _, _, h => by
      simp only [serM, List.cons_append, List.cons.injEq] at h; exact absurd h.1 (by decide)
    | .cons k v ms, .cons k' v' ms', r, r', h => by
      simp only [serM, List.cons_append, List.cons.injEq, true_and, List.append_assoc] at h
      replace h := serS_prefix h; obtain ⟨rfl, h⟩ := h
      simp only [List.cons.injEq, true_and] at h
      replace h := ser_prefix v v' (stop_serM F ms r) (stop_serM F ms' r') h; obtain ⟨rfl, h⟩ := h
      replace h := serM_prefix ms ms' h; obtain ⟨rfl, h⟩ := h
      exact ⟨rfl, h⟩
end

theorem ser_injective {v w : J N} (h : ser F v = ser F w) : v = w :=
  (ser_prefix F v w (r := []) (r' := []) trivial trivial (by rw [h])).1

/-! ## Member order: `utf16_cmp` -/

/-- UTF-16 code units of one scalar value -/
def u16 (c : Char) : List Nat :=
  if c.toNat < 0x10000 then [c.toNat]
  else [0xD800 + (c.toNat - 0x10000) / 0x400, 0xDC00 + (c.toNat - 0x10000) % 0x400]

def key : Str → List Nat
  | [] => []
  | c :: s => u16 c ++ key s

theorem char_range (c : Char) : c.toNat < 0xD800 ∨ (0xDFFF < c.toNat ∧ c.toNat < 0x110000) := c.valid

theorem toNat_inj {c d : Char} (h : c.toNat = d.toNat) : c = d := by
  rw [← ofNat_toNat c, ← ofNat_toNat d, h]

theorem u16_prefix {c d : Char} {x y : List Nat} (h : u16 c ++ x = u16 d ++ y) : c = d ∧ x = y := by
  have hc := char_range c
  have hd := char_range d
  unfold u16 at h
  split at h <;> split at h <;>
    simp only [List.cons_append, List.nil_append, List.cons.injEq] at h
  · exact ⟨toNat_inj h.1, h.2⟩
  · exfalso; omega
  · exfalso; omega
  · exact ⟨toNat_inj (by omega), h.2.2⟩

theorem u16_ne (c : Char) (x : List Nat) : u16 c ++ x ≠ [] := by
  unfold u16; split <;> simp

theorem key_injective : ∀ {s t : Str}, key s = key t → s = t
  | [], [], _ => rfl
  | [], d :: t, h => absurd h.symm (u16_ne d _)
  | c :: s, [], h => absurd h (u16_ne c _)
  | c :: s, d :: t, h => by
    replace h := u16_prefix h; obtain ⟨rfl, h⟩ := h
    rw [key_injective h]

/-- `a` sorts no later than `b` -/
def le (a b : Str) : Bool := decide (key a ≤ key b)

theorem le_total (a b : Str) : le a b = true ∨ le b a = true := by
  simp only [le, decide_eq_true_eq]; exact List.le_total _ _

theorem le_trans {a b c : Str} (h1 : le a b = true) (h2 : le b c = true) : le a c = true := by
  simp only [le, decide_eq_true_eq] at *; exact List.le_trans h1 h2

theorem le_antisymm {a b : Str} (h1 : le a b = true) (h2 : le b a = true) : a = b := by
  simp only [le, decide_eq_true_eq] at *; exact key_injective (List.le_antisymm h1 h2)

/-- insertion before the first member that does not sort earlier -/
def ins (k : Str) (v : J N) : Ms N → Ms N
  | .nil => .cons k v .nil
  | .cons k' v' ms => if le k k' then .cons k v (.cons k' v' ms) else .cons k' v' (ins k v ms)

mutual
  /-- sort the members of every object, at every depth -/
  def norm : J N → J N
    | .null => .null
    | .bool b => .bool b
    | .num n => .num n
    | .str s => .str s
    | .arr xs => .arr (normT xs)
    | .obj ms => .obj (normM ms)
  def normT : Js N → Js N
    | .nil => .nil
    | .cons x xs => .cons (norm x) (normT xs)
  def normM : Ms N → Ms N
    | .nil => .nil
    | .cons k v ms => ins k (norm v) (normM ms)
end

/-- `to_jcs` -/
def jcs (v : J N) : Str := ser F (norm v)

theorem le_asymm {x y : Str} (hn : x ≠ y) (h1 : le x y = true) : le y x = false := by
  cases h2 : le y x with
  | false => rfl
  | true => exact absurd (le_antisymm h1 h2) hn

theorem le_flip {x y : Str} (h : le x y = false) : le y x = true := by
  rcases le_total x y with h' | h'
  · rw [h] at h'; cases h'
  · exact h'

/-- inserting two members with different names commutes, whatever is already there -/
theorem ins_comm {a b : Str} (hne : a ≠ b) (v w : J N) :
    ∀ ms : Ms N, ins a v (ins b w ms) = ins b w (ins a v ms)
  | .nil => by
    simp only [ins]
    cases h : le a b with
    | true => simp [le_asymm hne h]
    | false => simp [le_flip h]
  | .cons k u ms => by
    have ih := ins_comm hne v w ms
    simp only [ins]
    cases hb : le b k with
    | true =>
      cases ha : le a k with
      | true =>
        simp only [ite_true, ins, hb, ha]
        cases h : le a b with
        | true => simp [le_asymm hne h]
        | false => simp [le_flip h]
      | false =>
        have hab : le a b = false := by
          cases h : le a b with
          | false => rfl
          | true => rw [le_trans h hb] at ha; cases ha
        simp [ins, hb, ha, hab]
    | false =>
      cases ha : le a k with
      | true =>
        have hba : le b a = false := by
          cases h : le b a with
          | false => rfl
          | true => rw [le_trans h ha] at hb; cases hb
        simp [ins, hb, ha, hba]
      | false => simp [ins, hb, ha, ih]

/-! ## Equality up to member order -/

mutual
  /-- the same value, up to the order of object members at any depth -/
  inductive Same : J N → J N → Prop
    | refl (v) : Same v v
    | arr {xs ys} : SameT xs ys → Same (.arr xs) (.arr ys)
    | obj {ms ms'} : SameM ms ms' → Same (.obj ms) (.obj ms')
    | symm {v w} : Same v w → Same w v
    | trans {u v w} : Same u v → Same v w → Same u w
  inductive SameT : Js N → Js N → Prop
    | nil : SameT .nil .nil
    | cons {x y xs ys} : Same x y → SameT xs ys → SameT (.cons x xs) (.cons y ys)
  inductive SameM : Ms N → Ms N → Prop
    | nil : SameM .nil .nil
    | cons {k v w ms ms'} : Same v w → SameM ms ms' → SameM (.cons k v ms) (.cons k w ms')
    | swap {k k' v v' ms} : k ≠ k' →
        SameM (.cons k v (.cons k' v' ms)) (.cons k' v' (.cons k v ms))
    | trans {a b c} : SameM a b → SameM b c → SameM a c
end

mutual
  theorem norm_same : ∀ {v w : J N}, Same v w → norm v = norm w
    | _, _, .refl _ => rfl
    | _, _, .arr h => by simp only [norm, normT_same h]
    | _, _, .obj h => by simp only [norm, normM_same h]
    | _, _, .symm h => (norm_same h).symm
    | _, _, .trans h1 h2 => (norm_same h1).trans (norm_same h2)
  theorem normT_same : ∀ {xs ys : Js N}, SameT xs ys → normT xs = normT ys
    | _, _, .nil => rfl
    | _, _, .cons h1 h2 => by simp only [normT, norm_same h1, normT_same h2]
  theorem normM_same : ∀ {ms ms' : Ms N}, SameM ms ms' → normM ms = normM ms'
    | _, _, .nil => rfl
    | _, _, .cons h1 h2 => by simp only [normM, norm_same h1, normM_same h2]
    | _, _, .swap hne => by simp only [normM]; exact ins_comm hne _ _ _
    | _, _, .trans h1 h2 => (normM_same h1).trans (normM_same h2)
end

def names : Ms N → List Str
  | .nil => []
  | .cons k _ ms => k :: names ms

mutual
  /-- no object, at any depth, has the same name twice (`duplicate_key` is refused) -/
  def Distinct : J N → Prop
    | .arr xs => DistinctT xs
    | .obj ms => DistinctM ms
    | _ => True
  def DistinctT : Js N → Prop
    | .nil => True
    | .cons x xs => Distinct x ∧ DistinctT xs
  def DistinctM : Ms N → Prop
    | .nil => True
    | .cons k v ms => k ∉ names ms ∧ Distinct v ∧ DistinctM ms
end

theorem sameM_refl : ∀ ms : Ms N, SameM ms ms
  | .nil => .nil
  | .cons _ _ ms => .cons (.refl _) (sameM_refl ms)

theorem names_ins (k : Str) (v : J N) (x : Str) :
    ∀ ms : Ms N, x ∈ names (ins k v ms) ↔ x = k ∨ x ∈ names ms
  | .nil => by simp [ins, names]
  | .cons k' v' ms => by
    simp only [ins]
    split
    · simp [names]
    · simp only [names, List.mem_cons, names_ins k v x ms]
      constructor
      · rintro (h | h | h)
        · exact Or.inr (Or.inl h)
        · exact Or.inl h
        · exact Or.inr (Or.inr h)
      · rintro (h | h | h)
        · exact Or.inr (Or.inl h)
        · exact Or.inl h
        · exact Or.inr (Or.inr h)

theorem names_normM (x : Str) : ∀ ms : Ms N, x ∈ names (normM ms) ↔ x ∈ names ms
  | .nil => by simp [normM]
  | .cons k v ms => by simp only [normM, names_ins, names_normM x ms, names, List.mem_cons]

theorem ins_same (k : Str) (v : J N) : ∀ ms : Ms N, k ∉ names ms →
    SameM (.cons k v ms) (ins k v ms)
  | .nil, _ => sameM_refl _
  | .cons k' v' ms, h => by
    simp only [names, List.mem_cons, not_or] at h
    simp only [ins]
    split
    · exact sameM_refl _
    · exact .trans (.swap h.1) (.cons (.refl _) (ins_same k v ms h.2))

mutual
  theorem same_norm : ∀ v : J N, Distinct v → Same v (norm v)
    | .null, _ => .refl _
    | .bool _, _ => .refl _
    | .num _, _ => .refl _
    | .str _, _ => .refl _
    | .arr xs, h => .arr (same_normT xs h)
    | .obj ms, h => .obj (same_normM ms h)
  theorem same_normT : ∀ xs : Js N, DistinctT xs → SameT xs (normT xs)
    | .nil, _ => .nil
    | .cons x xs, h => .cons (same_norm x h.1) (same_normT xs h.2)
  theorem same_normM : ∀ ms : Ms N, DistinctM ms → SameM ms (normM ms)
    | .nil, _ => .nil
    | .cons k v ms, h =>
      .trans (.cons (same_norm v h.2.1) (same_normM ms h.2.2))
        (ins_same k (norm v) (normM ms) (fun hm => h.1 ((names_normM k ms).mp hm)))
end

/-! ## The two facts, and the fingerprint -/

/-- Member order never changes the bytes. -/
theorem jcs_respects_order {v w : J N} (h : Same v w) : jcs F v = jcs F w := by
  simp only [jcs, norm_same h]

/-- Equal bytes mean equal values up to member order. -/
theorem jcs_injective {v w : J N} (hv : Distinct v) (hw : Distinct w) (h : jcs F v = jcs F w) :
    Same v w := by
  have e : norm v = norm w := ser_injective F h
  exact .trans (same_norm v hv) (e ▸ .symm (same_norm w hw))

theorem jcs_eq_iff {v w : J N} (hv : Distinct v) (hw : Distinct w) :
    jcs F v = jcs F w ↔ Same v w :=
  ⟨jcs_injective F hv hw, jcs_respects_order F⟩

/-- canonicalizing twice changes nothing -/
theorem jcs_norm (v : J N) (hv : Distinct v) : jcs F (norm v) = jcs F v :=
  (jcs_respects_order F (same_norm v hv)).symm

/-- What `fingerprint::view` binds. `labels` are already sorted, `ref` is the nonce. -/
structure View (N : Type) where
  actor : Str
  capability : Str
  purpose : Str
  labels : List Str
  ref : Str
  payload : Ms N

def strs : List Str → Js N
  | [] => .nil
  | s :: l => .cons (.str s) (strs l)

/-- the normalized object `view` hashes -/
def View.json (a : View N) : J N :=
  .obj (.cons "actor".toList (.str a.actor) (.cons "capability".toList (.str a.capability)
    (.cons "action_purpose".toList (.str a.purpose) (.cons "data_labels".toList (.arr (strs a.labels))
      (.cons "action_ref".toList (.str a.ref) (.cons "payload".toList (.obj a.payload) .nil))))))

/-- the fingerprint, for any hash of bytes -/
def fingerprint {H : Type} (hash : Str → H) (a : View N) : H := hash (jcs F a.json)

theorem normT_strs : ∀ l : List Str, normT (N := N) (strs l) = strs l
  | [] => rfl
  | s :: l => by simp only [strs, normT, norm, normT_strs l]

theorem strs_inj : ∀ {l l' : List Str}, strs (N := N) l = strs l' → l = l'
  | [], [], _ => rfl
  | [], _ :: _, h => by simp [strs] at h
  | _ :: _, [], h => by simp [strs] at h
  | s :: l, s' :: l', h => by
    simp only [strs, Js.cons.injEq, J.str.injEq] at h
    rw [h.1, strs_inj h.2]

/-- the normalized object, with its six names in canonical order -/
theorem norm_view (a : View N) : norm a.json =
    .obj (.cons "action_purpose".toList (.str a.purpose) (.cons "action_ref".toList (.str a.ref)
      (.cons "actor".toList (.str a.actor) (.cons "capability".toList (.str a.capability)
        (.cons "data_labels".toList (.arr (strs a.labels))
          (.cons "payload".toList (.obj (normM a.payload)) .nil)))))) := by
  have h : ∀ x y : String, le x.toList y.toList = decide (key x.toList ≤ key y.toList) := fun _ _ => rfl
  simp only [View.json, norm, normM, normT_strs, ins]
  simp only [show le "action_ref".toList "payload".toList = true by decide,
    show le "data_labels".toList "action_ref".toList = false by decide,
    show le "data_labels".toList "payload".toList = true by decide,
    show le "action_purpose".toList "action_ref".toList = true by decide,
    show le "capability".toList "action_purpose".toList = false by decide,
    show le "capability".toList "action_ref".toList = false by decide,
    show le "capability".toList "data_labels".toList = true by decide,
    show le "actor".toList "action_purpose".toList = false by decide,
    show le "actor".toList "action_ref".toList = false by decide,
    show le "actor".toList "capability".toList = true by decide, ins, ite_true, ite_false,
    Bool.false_eq_true]

/-- Equal bytes of two actions mean the same action, field by field. -/
theorem view_injective {a b : View N} (ha : DistinctM a.payload) (hb : DistinctM b.payload)
    (h : jcs F a.json = jcs F b.json) :
    a.actor = b.actor ∧ a.capability = b.capability ∧ a.purpose = b.purpose ∧
      a.labels = b.labels ∧ a.ref = b.ref ∧ Same (.obj a.payload) (.obj b.payload) := by
  have e : norm a.json = norm b.json := ser_injective F h
  rw [norm_view, norm_view] at e
  simp only [J.obj.injEq, Ms.cons.injEq, J.str.injEq, J.arr.injEq, true_and, and_true] at e
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := e
  have hp : Same (.obj (normM a.payload)) (.obj (normM b.payload)) := by rw [h6]; exact .refl _
  exact ⟨h3, h4, h1, strs_inj h5, h2,
    .trans (.obj (same_normM _ ha)) (.trans hp (.symm (.obj (same_normM _ hb))))⟩

/-- THE BINDING. Equal fingerprints mean the same action, or an explicit collision of the hash
    on two different byte strings. Nothing in the encoding can be confused. -/
theorem binding_determines_action {H : Type} (hash : Str → H) {a b : View N}
    (ha : DistinctM a.payload) (hb : DistinctM b.payload)
    (h : fingerprint F hash a = fingerprint F hash b) :
    (a.actor = b.actor ∧ a.capability = b.capability ∧ a.purpose = b.purpose ∧
      a.labels = b.labels ∧ a.ref = b.ref ∧ Same (.obj a.payload) (.obj b.payload)) ∨
    ∃ x y : Str, x ≠ y ∧ hash x = hash y :=
  (Classical.em (jcs F a.json = jcs F b.json)).imp (view_injective F ha hb)
    fun hne => ⟨_, _, hne, h⟩

/-- The payload may be written with its members in any order: same fingerprint. -/
theorem fingerprint_respects_order {H : Type} (hash : Str → H) (a : View N) {p : Ms N}
    (h : SameM a.payload p) : fingerprint F hash a = fingerprint F hash { a with payload := p } := by
  simp only [fingerprint]
  rw [jcs_respects_order F]
  exact .obj (.cons (.refl _) (.cons (.refl _) (.cons (.refl _) (.cons (.refl _)
    (.cons (.refl _) (.cons (.obj h) .nil))))))

/-! ## Witnesses -/

/-- number formats exist (one digit) -/
def digit : NumFmt Bool where
  text := fun b => if b then ['1'] else ['0']
  ne := by intro b; cases b <;> simp
  chars := by intro b c h; cases b <;> simp at h <;> subst h <;> decide
  inj := by intro a b h; cases a <;> cases b <;> simp_all

/-- `{"b":1,"a":"\n"}` and `{"a":"\n","b":1}` have the same bytes: `{"a":"\n","b":1}` -/
theorem witness_order :
    jcs digit (.obj (.cons ['b'] (.num true) (.cons ['a'] (.str ['\n']) .nil))) =
      "{\"a\":\"\\n\",\"b\":1}".toList ∧
    jcs digit (.obj (.cons ['a'] (.str ['\n']) (.cons ['b'] (.num true) .nil))) =
      "{\"a\":\"\\n\",\"b\":1}".toList := by
  constructor <;> decide

/-- RFC 8785 order is by UTF-16 code units: U+1F600 (surrogates D83D DE00) sorts before U+FB33,
    although its scalar value is larger. -/
theorem witness_utf16 : le [Char.ofNat 0x1F600] [Char.ofNat 0xFB33] = true ∧
    le [Char.ofNat 0xFB33] [Char.ofNat 0x1F600] = false := by
  constructor <;> decide

/-- With duplicate names the bytes do depend on the order given: refusing them is needed. -/
theorem without_distinct :
    jcs digit (.obj (.cons ['a'] (.num true) (.cons ['a'] (.num false) .nil))) ≠
    jcs digit (.obj (.cons ['a'] (.num false) (.cons ['a'] (.num true) .nil))) := by
  decide

end Canon
