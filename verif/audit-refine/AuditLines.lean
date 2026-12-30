/-
F3-AUDIT (design/refine-audit.md): the verifier's chain check, over parsed lines, IS the audit
model formal/audit/Audit.lean. Pure Lean (core only), checked by the `model` job and locally.

`linkM` and `runM` restate `chain::link` and `chain::check_chain` (crates/dos-audit/src/chain.rs)
over abstract lines; Refinement.lean proves the Aeneas translation of the shipped functions equal
to them. Here:

  accepts_iff_valid   the walk accepts a strict log (no anchor) iff the entries it carries form an
                      `Audit.Valid` log, under `HashOK` (each line's computed hash is `M.h seq prev
                      body`: what `chain::hashed` selects, every field except `entry_hash`)
  run_anchor          an accepted anchored log is accepted without the anchor, and carries the
                      anchored hash at the anchored seq
  accepted_fork_free  two accepted logs with the same length and head are equal (no collision)
  accepted_anchor_binds  two logs accepted against the same anchor agree up to it (no collision)

`NoCollision` is Audit.lean's per-log hypothesis (the shape of F1's JNoCollision), not a property
of the code.
-/
import Audit

namespace AuditLines

open Audit

variable {H Body : Type}

/-- One parsed line as the chain check sees it (`chain::Line`). -/
structure LineM (H : Type) where
  seq : Option Nat
  prev : Option H
  stored : Option H
  computed : Option H
  legacyOk : Bool

inductive LinkErr | seqMismatch | prevHashMismatch | malformed | hashMismatch
  deriving DecidableEq, Repr

inductive ChainErr | link (e : LinkErr) | anchorMismatch | truncated
  deriving DecidableEq, Repr

/-- `chain::link`: the verifier's order of refusals. -/
def linkM [DecidableEq H] (i : Nat) (prev : H) (l : LineM H) : Except LinkErr Unit :=
  if l.seq ≠ some i then .error .seqMismatch
  else if l.prev ≠ some prev then .error .prevHashMismatch
  else match l.stored, l.computed with
    | some s, some c => if c = s ∨ l.legacyOk = true then .ok () else .error .hashMismatch
    | _, _ => .error .malformed

/-- `chain::anchor_check`: if line `i` (stored hash `h`) is the anchored entry, its hash is the
    anchored one. `ok hit`: the anchored entry has been seen. -/
def anchorM [DecidableEq H] (anchor : Option (Nat × H)) (i : Nat) (h : H) (hit : Bool) :
    Except ChainErr Bool :=
  match anchor with
  | some (n, a) => if n = i then (if a = h then .ok true else .error .anchorMismatch) else .ok hit
  | none => .ok hit

/-- `chain::finish`: an anchored log must have contained the anchored entry. -/
def finishM (anchor : Option (Nat × H)) (hit : Bool) (n : Nat) : Except ChainErr Nat :=
  match anchor with
  | some _ => if hit then .ok n else .error .truncated
  | none => .ok n

/-- `chain::step`: line `i` extends the chain, then the anchor check. `ok (head, hit)`. -/
def stepM [DecidableEq H] (anchor : Option (Nat × H)) (i : Nat) (prev : H) (l : LineM H)
    (hit : Bool) : Except ChainErr (H × Bool) :=
  match linkM i prev l with
  | .error e => .error (.link e)
  | .ok () =>
    match l.stored with
    | none => .error (.link .malformed)
    | some h =>
      match anchorM anchor i h hit with
      | .ok seen => .ok (h, seen)
      | .error e => .error e

/-- `chain::check_chain` from line `i` with head `prev`; `hit`: the anchored entry was seen.
    The anchor is `(seq, hash)`. -/
def runM [DecidableEq H] (anchor : Option (Nat × H)) : H → Nat → Bool → List (LineM H) →
    Except ChainErr Nat
  | _, i, hit, [] =>
    match anchor with
    | some _ => if hit then .ok i else .error .truncated
    | none => .ok i
  | prev, i, hit, l :: ls =>
    match linkM i prev l with
    | .error e => .error (.link e)
    | .ok () =>
      match l.stored with
      | none => .error (.link .malformed)
      | some h =>
        match anchor with
        | some (n, a) =>
          if n = i then (if a = h then runM anchor h (i + 1) true ls else .error .anchorMismatch)
          else runM anchor h (i + 1) hit ls
        | none => runM anchor h (i + 1) hit ls

/-- `runM` is `stepM` iterated: the shape of `check_chain`'s loop. -/
theorem runM_cons [DecidableEq H] (anchor : Option (Nat × H)) (prev : H) (i : Nat) (hit : Bool)
    (l : LineM H) (ls : List (LineM H)) :
    runM anchor prev i hit (l :: ls) =
      match stepM anchor i prev l hit with
      | .error e => .error e
      | .ok (h, seen) => runM anchor h (i + 1) seen ls := by
  simp only [runM, stepM, anchorM]
  cases linkM i prev l with
  | error e => rfl
  | ok u =>
    cases u
    cases l.stored with
    | none => rfl
    | some h =>
      cases anchor with
      | none => rfl
      | some na =>
        obtain ⟨n, a⟩ := na
        by_cases hn : n = i
        · by_cases ha : a = h <;> simp [hn, ha]
        · simp [hn]

/-- The end of the walk (`check_chain` after its loop). -/
theorem runM_nil [DecidableEq H] (anchor : Option (Nat × H)) (prev : H) (i : Nat) (hit : Bool) :
    runM anchor prev i hit [] = finishM anchor hit i := by
  cases anchor <;> rfl

/-! ## The lines a log carries, as model entries -/

/-- The entries of a log whose lines all carry seq, prev and hash; `bs` are the bodies. -/
def absL : List (LineM H) → List Body → Option (List (Entry Body H))
  | [], [] => some []
  | l :: ls, b :: bs =>
    match l.seq, l.prev, l.stored, absL ls bs with
    | some s, some p, some h, some es => some (⟨s, p, b, h⟩ :: es)
    | _, _, _, _ => none
  | _, _ => none

/-- Strict mode: the oracle's legacy hash is never accepted. -/
def Strict (ls : List (LineM H)) : Prop := ∀ l, l ∈ ls → l.legacyOk = false

/-- The computed hash of a line is the model hash of its position, predecessor and body (the
    hash covers exactly those: `chain::hashed`, every field except `entry_hash`). -/
def HashOK (M : Model Body H) : List (LineM H) → List Body → Prop
  | [], [] => True
  | l :: ls, b :: bs =>
    (∀ s p, l.seq = some s → l.prev = some p → l.computed = some (M.h s p b)) ∧ HashOK M ls bs
  | _, _ => False

/-- Linked from `prev` at index `i`, line by line. -/
def LinkedFrom [DecidableEq H] : H → Nat → List (LineM H) → Prop
  | _, _, [] => True
  | prev, i, l :: ls =>
    l.seq = some i ∧ l.prev = some prev ∧
      ∃ h c, l.stored = some h ∧ l.computed = some c ∧ (c = h ∨ l.legacyOk = true) ∧
        LinkedFrom h (i + 1) ls

theorem linkM_ok [DecidableEq H] (i : Nat) (prev : H) (l : LineM H) :
    linkM i prev l = .ok () ↔
      l.seq = some i ∧ l.prev = some prev ∧
        ∃ h c, l.stored = some h ∧ l.computed = some c ∧ (c = h ∨ l.legacyOk = true) := by
  unfold linkM
  by_cases h1 : l.seq = some i
  · by_cases h2 : l.prev = some prev
    · simp only [h1, h2, ne_eq, not_true_eq_false, ite_false, true_and]
      cases hs : l.stored <;> cases hc : l.computed <;> simp
      rename_i s c
      by_cases hx : c = s <;> simp [hx]
    · simp [h1, h2]
  · simp [h1]

theorem run_none_iff [DecidableEq H] (ls : List (LineM H)) :
    ∀ (prev : H) (i : Nat) (hit : Bool) (n : Nat),
      runM none prev i hit ls = .ok n ↔ LinkedFrom prev i ls ∧ n = i + ls.length := by
  induction ls with
  | nil => intro prev i hit n; simp [runM, LinkedFrom, eq_comm]
  | cons l ls ih =>
    intro prev i hit n
    simp only [LinkedFrom, List.length_cons]
    cases hl : linkM i prev l with
    | error e =>
      have step : runM none prev i hit (l :: ls) = .error (.link e) := by simp only [runM, hl]
      rw [step]
      constructor
      · intro h; cases h
      · rintro ⟨⟨hs, hp, h, c, hh, hc, hok, _⟩, _⟩
        have : linkM i prev l = .ok () := (linkM_ok i prev l).mpr ⟨hs, hp, h, c, hh, hc, hok⟩
        rw [hl] at this; cases this
    | ok u =>
      cases u
      obtain ⟨hs, hp, h, c, hh, hc, hok⟩ := (linkM_ok i prev l).mp hl
      have step : runM none prev i hit (l :: ls) = runM none h (i + 1) hit ls := by
        simp only [runM, hl, hh]
      rw [step, ih h (i + 1) hit n]
      constructor
      · rintro ⟨hL, rfl⟩
        exact ⟨⟨hs, hp, h, c, hh, hc, hok, hL⟩, by omega⟩
      · rintro ⟨⟨_, _, h', c', hh', hc', _, hL⟩, rfl⟩
        rw [hh] at hh'; cases hh'
        exact ⟨hL, by omega⟩

/-! ## Valid logs, appended from a valid prefix -/

theorem valid_snoc_inv {M : Model Body H} {l : List (Entry Body H)} {e : Entry Body H}
    (hv : Valid M (l ++ [e])) :
    Valid M l ∧ e.seq = l.length ∧ e.prev = head M l ∧ e.hash = M.h e.seq e.prev e.body := by
  generalize hx : l ++ [e] = x at hv
  cases hv with
  | nil => simp at hx
  | snoc l' e' hv' hs hp hh =>
    obtain ⟨rfl, h2⟩ := List.append_inj' hx rfl
    cases h2
    exact ⟨hv', hs, hp, hh⟩

theorem absL_length {ls : List (LineM H)} {bs : List Body} {es : List (Entry Body H)}
    (h : absL ls bs = some es) : es.length = ls.length := by
  induction ls generalizing bs es with
  | nil => cases bs <;> simp [absL] at h; subst h; rfl
  | cons l ls ih =>
    cases bs with
    | nil => simp [absL] at h
    | cons b bs =>
      simp only [absL] at h
      split at h
      · cases h; simp [ih (by assumption)]
      · cases h

/-- The bridge, from any valid prefix: the walk's acceptance from there IS validity of the
    prefix extended by the entries the lines carry. -/
theorem linked_iff_valid [DecidableEq H] (M : Model Body H) (ls : List (LineM H)) :
    ∀ (bs : List Body) (pre : List (Entry Body H)),
      Strict ls → HashOK M ls bs → Valid M pre →
      (LinkedFrom (head M pre) pre.length ls ↔
        ∃ es, absL ls bs = some es ∧ Valid M (pre ++ es)) := by
  induction ls with
  | nil =>
    intro bs pre _ hh hv
    cases bs with
    | nil => simp [LinkedFrom, absL, hv]
    | cons _ _ => simp [HashOK] at hh
  | cons l ls ih =>
    intro bs pre hst hh hv
    cases bs with
    | nil => simp [HashOK] at hh
    | cons b bs =>
      obtain ⟨hhl, hhs⟩ := hh
      have hstl : l.legacyOk = false := hst l (by simp)
      have hsts : Strict ls := fun x hx => hst x (by simp [hx])
      constructor
      · rintro ⟨hs, hp, h, c, hstd, hc, hok, hL⟩
        have hc' := hhl _ _ hs hp
        rw [hc] at hc'; cases hc'
        have hcs : M.h pre.length (head M pre) b = h := by
          rcases hok with hok | hok
          · exact hok
          · rw [hstl] at hok; cases hok
        let e : Entry Body H := ⟨pre.length, head M pre, b, h⟩
        have hve : Valid M (pre ++ [e]) := Valid.snoc pre e hv rfl rfl hcs.symm
        have hhead : head M (pre ++ [e]) = h := head_snoc M pre e
        have hlen : (pre ++ [e]).length = pre.length + 1 := by simp
        have := (ih bs (pre ++ [e]) hsts hhs hve).mp (by rw [hhead, hlen]; exact hL)
        obtain ⟨es, habs, hves⟩ := this
        refine ⟨e :: es, ?_, by simpa [List.append_assoc] using hves⟩
        simp [absL, hs, hp, hstd, habs, e]
      · rintro ⟨es0, habs, hves⟩
        simp only [absL] at habs
        split at habs
        · rename_i s p h es hs hp hstd hrest
          cases habs
          have hv1 : Valid M (pre ++ [⟨s, p, b, h⟩]) :=
            valid_prefix M hves (pre ++ [⟨s, p, b, h⟩]) es (by simp [List.append_assoc])
          obtain ⟨_, hseq, hprev, hhash⟩ := valid_snoc_inv hv1
          simp only at hseq hprev hhash
          subst hseq; subst hprev
          have hc := hhl _ _ hs hp
          refine ⟨hs, hp, h, _, hstd, hc, Or.inl hhash.symm, ?_⟩
          have hhead : head M (pre ++ [⟨pre.length, head M pre, b, h⟩]) = h := head_snoc M _ _
          have hlen : (pre ++ [(⟨pre.length, head M pre, b, h⟩ : Entry Body H)]).length =
              pre.length + 1 := by simp
          have := (ih bs _ hsts hhs hv1).mpr ⟨es, hrest, by simpa [List.append_assoc] using hves⟩
          rw [hhead, hlen] at this
          exact this
        · cases habs

/-- The verifier accepts a strict log with no anchor iff its entries form a valid log; it then
    counts every line. -/
theorem accepts_iff_valid [DecidableEq H] (M : Model Body H) (ls : List (LineM H))
    (bs : List Body) (hst : Strict ls) (hh : HashOK M ls bs) (n : Nat) :
    runM none M.genesis 0 false ls = .ok n ↔
      (∃ es, absL ls bs = some es ∧ Valid M es) ∧ n = ls.length := by
  rw [run_none_iff]
  have := linked_iff_valid M ls bs [] hst hh Valid.nil
  simp only [head, List.getLast?_nil, List.length_nil, List.nil_append] at this
  rw [this]
  simp

/-! ## Anchors -/

theorem run_anchor [DecidableEq H] (k : Nat) (a : H) (ls : List (LineM H)) :
    ∀ (prev : H) (i : Nat) (hit : Bool) (n : Nat),
      runM (some (k, a)) prev i hit ls = .ok n →
        runM none prev i hit ls = .ok n ∧
          (hit = false → i ≤ k → ∃ l, ls[k - i]? = some l ∧ l.stored = some a) := by
  induction ls with
  | nil =>
    intro prev i hit n h
    simp only [runM] at h
    cases hit
    · simp at h
    · simp only [if_true, Except.ok.injEq] at h; subst h
      exact ⟨by simp [runM], by simp⟩
  | cons l ls ih =>
    intro prev i hit n h
    simp only [runM] at h ⊢
    cases hl : linkM i prev l with
    | error e => rw [hl] at h; cases h
    | ok u =>
      rw [hl] at h
      cases u
      simp only
      cases hs : l.stored with
      | none => rw [hs] at h; cases h
      | some hv =>
        rw [hs] at h
        simp only at h ⊢
        by_cases hk : k = i
        · subst hk
          rw [if_pos (rfl : k = k)] at h
          by_cases ha : a = hv
          · rw [if_pos ha] at h
            obtain ⟨h1, _⟩ := ih hv (k + 1) true n h
            refine ⟨?_, fun _ _ => ⟨l, by simp, by rw [hs, ha]⟩⟩
            -- the run without anchor does not look at `hit`
            have := (run_none_iff ls hv (k + 1) true n).mp h1
            exact (run_none_iff ls hv (k + 1) hit n).mpr this
          · rw [if_neg ha] at h; cases h
        · rw [if_neg hk] at h
          obtain ⟨h1, h2⟩ := ih hv (i + 1) hit n h
          refine ⟨h1, fun hh hle => ?_⟩
          obtain ⟨l', hl', hs'⟩ := h2 hh (by omega)
          refine ⟨l', ?_, hs'⟩
          have : k - i = (k - (i + 1)) + 1 := by omega
          rw [this]
          simpa using hl'

theorem absL_get {ls : List (LineM H)} {bs : List Body} {es : List (Entry Body H)}
    (h : absL ls bs = some es) :
    ∀ (j : Nat) (l : LineM H), ls[j]? = some l →
      ∃ e : Entry Body H, es[j]? = some e ∧ l.stored = some e.hash := by
  induction ls generalizing bs es with
  | nil => intro j l hj; simp at hj
  | cons x ls ih =>
    cases bs with
    | nil => simp [absL] at h
    | cons b bs =>
      simp only [absL] at h
      split at h
      · rename_i s p hx es' _ _ hst hrest
        cases h
        intro j l hj
        cases j with
        | zero => simp at hj; subst hj; exact ⟨_, rfl, hst⟩
        | succ j => simpa using ih hrest j l (by simpa using hj)
      · cases h

theorem head_take {M : Model Body H} {es : List (Entry Body H)} {k : Nat} {e : Entry Body H}
    (h : es[k]? = some e) : head M (es.take (k + 1)) = e.hash := by
  simp [head, List.getLast?_take, h]

/-- What an anchored, accepted strict log is: valid, and `Matches` the anchor `(k + 1, a)`
    (its entry `k` has hash `a`). -/
theorem accepted_anchor_matches [DecidableEq H] (M : Model Body H) (ls : List (LineM H))
    (bs : List Body) (hst : Strict ls) (hh : HashOK M ls bs) (k : Nat) (a : H) (n : Nat)
    (hr : runM (some (k, a)) M.genesis 0 false ls = .ok n) :
    ∃ es, absL ls bs = some es ∧ Valid M es ∧ Matches M (k + 1) a es := by
  obtain ⟨h1, h2⟩ := run_anchor k a ls M.genesis 0 false n hr
  obtain ⟨⟨es, habs, hv⟩, _⟩ := (accepts_iff_valid M ls bs hst hh n).mp h1
  obtain ⟨l, hl, hs⟩ := h2 rfl (Nat.zero_le k)
  simp only [Nat.sub_zero] at hl
  obtain ⟨e, he, hse⟩ := absL_get habs k l hl
  rw [hs] at hse; cases hse
  have hk : k < es.length := (List.getElem?_eq_some_iff.mp he).1
  refine ⟨es, habs, hv, ?_, head_take he⟩
  simp [List.length_take]; omega

/-! ## fork_free and anchor_binds, for what the verifier accepts -/

/-- Two strict logs the verifier accepts, with the same number of entries and the same head,
    whose entries have no hash collision, carry the same entries. -/
theorem accepted_fork_free [DecidableEq H] (M : Model Body H)
    {l1 l2 : List (LineM H)} {b1 b2 : List Body} {es1 es2 : List (Entry Body H)} {n : Nat}
    (hs1 : Strict l1) (hh1 : HashOK M l1 b1) (ha1 : absL l1 b1 = some es1)
    (hs2 : Strict l2) (hh2 : HashOK M l2 b2) (ha2 : absL l2 b2 = some es2)
    (hr1 : runM none M.genesis 0 false l1 = .ok n) (hr2 : runM none M.genesis 0 false l2 = .ok n)
    (hnc : NoCollision es1 es2) (hhead : head M es1 = head M es2) : es1 = es2 := by
  obtain ⟨⟨e1, he1, hv1⟩, hn1⟩ := (accepts_iff_valid M l1 b1 hs1 hh1 n).mp hr1
  obtain ⟨⟨e2, he2, hv2⟩, hn2⟩ := (accepts_iff_valid M l2 b2 hs2 hh2 n).mp hr2
  rw [ha1] at he1; cases he1
  rw [ha2] at he2; cases he2
  exact fork_free M hv1 hv2 hnc (by rw [absL_length ha1, absL_length ha2, ← hn1, ← hn2]) hhead

/-- Two strict logs the verifier accepts against the same anchor `(k, a)`, whose entries have no
    hash collision, agree on every entry up to the anchored one: no edit, insert, delete or
    reorder before the anchor goes undetected. -/
theorem accepted_anchor_binds [DecidableEq H] (M : Model Body H)
    {l1 l2 : List (LineM H)} {b1 b2 : List Body} {es1 es2 : List (Entry Body H)} {k : Nat}
    {a : H} {n1 n2 : Nat}
    (hs1 : Strict l1) (hh1 : HashOK M l1 b1) (ha1 : absL l1 b1 = some es1)
    (hs2 : Strict l2) (hh2 : HashOK M l2 b2) (ha2 : absL l2 b2 = some es2)
    (hr1 : runM (some (k, a)) M.genesis 0 false l1 = .ok n1)
    (hr2 : runM (some (k, a)) M.genesis 0 false l2 = .ok n2)
    (hnc : NoCollision es1 es2) : es1.take (k + 1) = es2.take (k + 1) := by
  obtain ⟨f1, hf1, hv1, hm1⟩ := accepted_anchor_matches M l1 b1 hs1 hh1 k a n1 hr1
  obtain ⟨f2, hf2, hv2, hm2⟩ := accepted_anchor_matches M l2 b2 hs2 hh2 k a n2 hr2
  rw [ha1] at hf1; cases hf1
  rw [ha2] at hf2; cases hf2
  exact anchor_binds M hv1 hv2 hnc hm1 hm2

/-! ## Non-vacuity: a two-entry log is accepted, and a broken link is refused -/

def Mw : Model Nat Nat := ⟨0, fun s p b => 100 * (s + 1) + p + b⟩

def okLog : List (LineM Nat) :=
  [⟨some 0, some 0, some 101, some 101, false⟩, ⟨some 1, some 101, some 304, some 304, false⟩]

theorem witness_accepted : runM none Mw.genesis 0 false okLog = .ok 2 := by rfl

theorem witness_strict : Strict okLog := by
  intro l hl
  simp only [okLog, List.mem_cons, List.not_mem_nil, or_false] at hl
  rcases hl with rfl | rfl <;> rfl

theorem witness_hashOK : HashOK Mw okLog [1, 3] := by
  simp [HashOK, okLog, Mw]

theorem witness_valid : ∃ es, absL okLog [1, 3] = some es ∧ Valid Mw es :=
  ((accepts_iff_valid Mw okLog [1, 3] witness_strict witness_hashOK 2).mp witness_accepted).1

/-- The second line's prev is not the first line's hash: refused. -/
theorem witness_unlinked_refused :
    runM none Mw.genesis 0 false
      [⟨some 0, some 0, some 101, some 101, false⟩, ⟨some 1, some 7, some 304, some 304, false⟩] =
      .error (.link .prevHashMismatch) := by rfl

/-- The anchored entry is missing: refused as truncated. -/
theorem witness_truncated_refused : runM (some (5, 9)) Mw.genesis 0 false okLog = .error .truncated := by
  rfl

end AuditLines
