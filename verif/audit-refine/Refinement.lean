-- F3-AUDIT (design/refine-audit.md): the Aeneas translation of the SHIPPED
-- crates/dos-audit/src/chain.rs refines the audit model formal/audit/Audit.lean.
--
-- Chain of the argument:
--   (1) here, about the extracted code: `chain.hashed` covers every field but `entry_hash`;
--       `chain.link` and `chain.step` ARE `AuditLines.linkM` / `stepM`; the loop of
--       `chain.check_chain` IS `AuditLines.runM` (never panics, never diverges);
--   (2) AuditLines.lean (pure Lean, also checked locally): `runM` accepts exactly the logs whose
--       entries are `Audit.Valid`, and `fork_free` / `anchor_binds` hold for what it accepts;
--   (3) the theorems at the end restate (2) directly over the extracted `check_chain`.
--
-- Hypotheses: the digest's `same` is equality (`Lawful`; the shipped impl is `==` on the hex
-- string), and the per-log `NoCollision` of Audit.lean for fork_free / anchor_binds.
import DosAudit.Funs
import AuditLines

open Aeneas Aeneas.Std Result

namespace dos_audit.refine
open dos_audit AuditLines

/-! ## Abstraction -/

/-- `same` is equality. -/
def Lawful {H : Type} [DecidableEq H] (D : chain.Digest H) : Prop :=
  ∀ a b, D.same a b = ok (decide (a = b))

def absLine {H : Type} (l : chain.Line H) : LineM H :=
  ⟨l.seq.map (fun s => s.val), l.prev, l.stored, l.computed, l.legacy_ok⟩

def absLE : chain.LinkError → LinkErr
  | .SeqMismatch => .seqMismatch
  | .PrevHashMismatch => .prevHashMismatch
  | .Malformed => .malformed
  | .HashMismatch => .hashMismatch

def toLE : LinkErr → chain.LinkError
  | .seqMismatch => .SeqMismatch
  | .prevHashMismatch => .PrevHashMismatch
  | .malformed => .Malformed
  | .hashMismatch => .HashMismatch

def absCE : chain.ChainError → ChainErr
  | .Link e => .link (absLE e)
  | .AnchorMismatch => .anchorMismatch
  | .Truncated => .truncated

def toCE : ChainErr → chain.ChainError
  | .link e => .Link (toLE e)
  | .anchorMismatch => .AnchorMismatch
  | .truncated => .Truncated

@[simp] theorem absLE_toLE (e : LinkErr) : absLE (toLE e) = e := by cases e <;> rfl
@[simp] theorem absCE_toCE (e : ChainErr) : absCE (toCE e) = e := by
  cases e with
  | link e => cases e <;> rfl
  | _ => rfl

def backLink : Except LinkErr Unit → core.result.Result Unit chain.LinkError
  | .ok () => .Ok ()
  | .error e => .Err (toLE e)

def backStep {H : Type} : Except ChainErr (H × Bool) → core.result.Result (H × Bool) chain.ChainError
  | .ok p => .Ok p
  | .error e => .Err (toCE e)

def absAnchor {H : Type} : Option (chain.Anchor H) → Option (Nat × H)
  | none => none
  | some a => some (a.seq.val, a.hash)

def absChain : core.result.Result Std.Usize chain.ChainError → Except ChainErr Nat
  | .Ok n => .ok n.val
  | .Err e => .error (absCE e)

theorem eq_ok_of_spec {α} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ v, m = ok v ∧ p v := by
  cases m with
  | ok a => exact ⟨a, rfl, h⟩
  | fail e => exact h.elim
  | div => exact h.elim

/-! ## (1a) The hash covers every field except `entry_hash` -/

/-- `chain.hashed`, all six keys: every field is covered except `entry_hash` (in particular `seq`
    and `prev_hash`: the hash binds the entry's position and predecessor, which is what `HashOK`,
    computed = `M.h seq prev body`, takes from the code). -/
theorem hashed_covers :
    chain.hashed .Seq = ok true ∧ chain.hashed .PrevHash = ok true ∧
      chain.hashed .Other = ok true ∧ chain.hashed .Sig = ok true ∧
      chain.hashed .Kid = ok true ∧ chain.hashed .EntryHash = ok false := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp [chain.hashed]

/-! ## (1b) One line, one step -/

section
variable {H : Type} [DecidableEq H] (D : chain.Digest H) (hD : Lawful D)
include hD

theorem link_eq (i : Std.Usize) (prev : H) (l : chain.Line H) :
    chain.link D i prev l = ok (backLink (linkM i.val prev (absLine l))) := by
  have hD' : ∀ a b, D.same a b = ok (decide (a = b)) := hD
  obtain ⟨seq, p, st, c, lg⟩ := l
  unfold chain.link
  rcases seq with _ | s
  · simp [linkM, absLine, backLink, toLE]
  · by_cases hs : s = i
    · subst hs
      rcases p with _ | p
      · simp [linkM, absLine, backLink, toLE, bne_self_eq_false]
      · by_cases hp : p = prev
        · subst hp
          rcases st with _ | st <;> rcases c with _ | c
          · simp [hD', linkM, absLine, backLink, toLE, bne_self_eq_false]
          · simp [hD', linkM, absLine, backLink, toLE, bne_self_eq_false]
          · simp [hD', linkM, absLine, backLink, toLE, bne_self_eq_false]
          · by_cases hc : c = st <;> cases lg <;>
              simp [hD', hc, linkM, absLine, backLink, toLE, bne_self_eq_false]
        · simp [hD', hp, linkM, absLine, backLink, toLE, bne_self_eq_false]
    · have hv : ¬ s.val = i.val := fun h => hs ((UScalar.eq_equiv s i).mpr h)
      have hb : (s != i) = true := bne_iff_ne.mpr hs
      simp [hb, hv, linkM, absLine, backLink, toLE]

def backAnchor : Except ChainErr Bool → core.result.Result Bool chain.ChainError
  | .ok b => .Ok b
  | .error e => .Err (toCE e)

theorem anchor_check_eq (i : Std.Usize) (h : H) (anchor : Option (chain.Anchor H)) (hit : Bool) :
    chain.anchor_check D i h anchor hit = ok (backAnchor (anchorM (absAnchor anchor) i.val h hit)) := by
  have hD' : ∀ a b, D.same a b = ok (decide (a = b)) := hD
  unfold chain.anchor_check
  rcases anchor with _ | ⟨aseq, ahash⟩
  · simp [absAnchor, anchorM, backAnchor]
  · by_cases ha : aseq = i
    · subst ha
      by_cases hh : ahash = h <;> simp [absAnchor, anchorM, backAnchor, hD', hh, toCE]
    · have hv : ¬ aseq.val = i.val := fun h => ha ((UScalar.eq_equiv aseq i).mpr h)
      simp [absAnchor, anchorM, backAnchor, ha, hv]

theorem step_eq (i : Std.Usize) (prev : H) (l : chain.Line H) (anchor : Option (chain.Anchor H))
    (hit : Bool) :
    chain.step D i prev l anchor hit = ok (backStep (stepM (absAnchor anchor) i.val prev (absLine l) hit)) := by
  have hD' : ∀ a b, D.same a b = ok (decide (a = b)) := hD
  unfold chain.step
  rw [link_eq D hD]
  simp only [bind_ok, bind_tc_ok, stepM]
  cases hl : linkM i.val prev (absLine l) with
  | error e => simp [backLink, backStep, toCE]
  | ok u =>
    cases u
    simp only [backLink]
    cases hs : l.stored with
    | none => simp [absLine, hs, backStep, toCE, toLE]
    | some h =>
      have hs' : (absLine l).stored = some h := by simp [absLine, hs]
      simp only [hs', bind_ok, bind_tc_ok]
      rw [anchor_check_eq D hD]
      simp only [bind_ok, bind_tc_ok]
      cases anchorM (absAnchor anchor) i.val h hit <;> simp [backAnchor, backStep]

theorem finish_eq (anchor : Option (chain.Anchor H)) (hit : Bool) (n : Std.Usize) :
    ∃ r, chain.finish anchor hit n = ok r ∧ absChain r = finishM (absAnchor anchor) hit n.val := by
  unfold chain.finish
  rcases anchor with _ | a
  · exact ⟨_, rfl, rfl⟩
  · cases hit
    · exact ⟨_, rfl, rfl⟩
    · exact ⟨_, rfl, rfl⟩

/-! ## (1c) The walk: the loop of `check_chain` IS `runM` -/

end

/-- The loop invariant over the loop state `(prev, hit, i, stopped, failed)`: running, the rest
    of the walk from `i` gives the whole walk's result `R`; stopped, `failed` is that result. -/
def Inv {H : Type} [DecidableEq H] (lines : Slice (chain.Line H)) (anchor : Option (chain.Anchor H))
    (R : Except ChainErr Nat) : H × Bool × Std.Usize × Bool × Option chain.ChainError → Prop
  | (prev, hit, i, stopped, failed) =>
    i.val ≤ lines.val.length ∧
      (stopped = false → failed = none ∧
        runM (absAnchor anchor) prev i.val hit ((lines.val.map absLine).drop i.val) = R) ∧
      (stopped = true → ∃ e, failed = some e ∧ R = .error (absCE e))

def Measure {H : Type} (lines : Slice (chain.Line H)) :
    H × Bool × Std.Usize × Bool × Option chain.ChainError → Nat
  | (_, _, i, stopped, _) => lines.val.length - i.val + (if stopped then 0 else 1)

def Done {H : Type} (lines : Slice (chain.Line H)) :
    H × Bool × Std.Usize × Bool × Option chain.ChainError → Prop
  | (_, _, i, stopped, _) => stopped = true ∨ lines.val.length ≤ i.val

section
variable {H : Type} [DecidableEq H] (D : chain.Digest H) (hD : Lawful D)
include hD

theorem check_chain_eq (genesis : H) (lines : Slice (chain.Line H))
    (anchor : Option (chain.Anchor H)) :
    ∃ r, chain.check_chain D genesis lines anchor = ok r ∧
      absChain r = runM (absAnchor anchor) genesis 0 false (lines.val.map absLine) := by
  -- the result of the whole walk, and the loop state `(prev, hit, i, stopped, failed)`
  generalize hR : runM (absAnchor anchor) genesis 0 false (lines.val.map absLine) = R
  have hlen : (lines.val.map absLine).length = lines.val.length := by simp
  have hloop : WP.spec (chain.check_chain_loop D lines anchor genesis false 0#usize false none)
      (fun y => Inv lines anchor R y ∧ Done lines y) := by
    unfold chain.check_chain_loop
    apply loop.spec_decr_nat (measure := Measure lines) (inv := Inv lines anchor R)
    · rintro ⟨prev, hit, i, stopped, failed⟩ ⟨hle, hrun, hstop⟩
      unfold chain.check_chain_loop.body
      by_cases hlt : i.val < lines.val.length
      · have hc : i < Slice.len lines := by
          show i.val < (Slice.len lines).val
          rw [Slice.len_val]; exact hlt
        cases stopped
        · -- running: line `i` is checked
          obtain ⟨hf, hrun'⟩ := hrun rfl
          simp only [hc, if_true, ite_true, bind_ok, bind_tc_ok, Bool.not_false, decide_true]
          obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec lines i hlt)
          rw [hx]
          simp only [bind_ok, bind_tc_ok]
          rw [step_eq D hD]
          simp only [bind_ok, bind_tc_ok]
          have hdrop : (lines.val.map absLine).drop i.val =
              absLine x :: (lines.val.map absLine).drop (i.val + 1) := by
            rw [← List.map_drop, List.drop_eq_getElem_cons hlt, List.map_cons, List.map_drop, hxv]
          rw [hdrop, runM_cons] at hrun'
          cases hst : stepM (absAnchor anchor) i.val prev (absLine x) hit with
          | error e =>
            rw [hst] at hrun'
            simp only [backStep, WP.spec_ok]
            refine ⟨⟨hle, ⟨(fun h => by cases h), fun _ => ⟨toCE e, rfl, by rw [← hrun']; simp⟩⟩⟩, ?_⟩
            simp [Measure]
          | ok p =>
            obtain ⟨h, seen⟩ := p
            rw [hst] at hrun'
            simp only [backStep, Aeneas.Std.uncurry_apply_pair, bind_ok, bind_tc_ok]
            obtain ⟨i2, hi2, hi2v⟩ :=
              eq_ok_of_spec (Usize.add_spec (x := i) (y := 1#usize) (by scalar_tac))
            have hi2' : i2.val = i.val + 1 := by simpa using hi2v
            simp only [hi2, bind_ok, bind_tc_ok, WP.spec_ok]
            refine ⟨⟨by omega, ⟨fun _ => ⟨hf, by rw [hi2']; exact hrun'⟩, (fun h => by cases h)⟩⟩, ?_⟩
            simp only [Measure, hi2']; simp; omega
        · -- stopped: the loop ends
          simp only [hc, if_true, ite_true, bind_ok, bind_tc_ok, Bool.not_true, Bool.false_eq_true,
            ite_false, if_false, WP.spec_ok]
          exact ⟨⟨hle, ⟨hrun, hstop⟩⟩, Or.inl rfl⟩
      · have hc : ¬ (i < Slice.len lines) := by
          show ¬ (i.val < (Slice.len lines).val)
          rw [Slice.len_val]; exact hlt
        simp only [hc, if_false, ite_false, bind_ok, bind_tc_ok, Bool.false_eq_true, WP.spec_ok]
        exact ⟨⟨hle, ⟨hrun, hstop⟩⟩, Or.inr (show lines.val.length ≤ i.val by omega)⟩
    · exact ⟨by simp, ⟨fun _ => ⟨rfl, by simpa using hR⟩, (fun h => by cases h)⟩⟩
  obtain ⟨y, hy, hinv, hend⟩ := eq_ok_of_spec hloop
  obtain ⟨prev, hit, i, stopped, failed⟩ := y
  obtain ⟨hle, hrun, hstop⟩ := hinv
  simp only [Done] at hend
  unfold chain.check_chain
  rw [hy]
  simp only [bind_ok, bind_tc_ok]
  cases stopped
  · obtain ⟨hf, hrun'⟩ := hrun rfl
    have hi : i.val = lines.val.length := by
      rcases hend with h | h
      · cases h
      · exact Nat.le_antisymm hle h
    subst hf
    have hnil : List.drop i.val (List.map absLine lines.val) = [] :=
      List.drop_eq_nil_of_le (by simp [hi])
    rw [hnil, runM_nil] at hrun'
    simp only
    obtain ⟨r, hr, hre⟩ := finish_eq D hD anchor hit i
    refine ⟨r, hr, ?_⟩
    rw [hre, hrun']
  · obtain ⟨e, he, hRe⟩ := hstop rfl
    subst he
    exact ⟨_, rfl, by simp [absChain, hRe]⟩

end

/-! ## (3) The audit obligations, for the extracted verifier -/

section
variable {H Body : Type} [DecidableEq H] (D : chain.Digest H) (hD : Lawful D) (M : Audit.Model Body H)
include hD

/-- Never panics, never diverges, for every log and anchor. -/
theorem check_chain_total (lines : Slice (chain.Line H)) (anchor : Option (chain.Anchor H)) :
    ∃ r, chain.check_chain D M.genesis lines anchor = ok r := by
  obtain ⟨r, hr, _⟩ := check_chain_eq D hD M.genesis lines anchor
  exact ⟨r, hr⟩

/-- Refinement, both directions: the shipped walk accepts a strict log (no anchor) iff the
    entries its lines carry form a valid audit log, and then counts them all. -/
theorem check_chain_accepts_iff_valid (lines : Slice (chain.Line H)) (bs : List Body)
    (hst : Strict (lines.val.map absLine)) (hh : HashOK M (lines.val.map absLine) bs)
    (r : core.result.Result Std.Usize chain.ChainError)
    (hr : chain.check_chain D M.genesis lines none = ok r) :
    (∃ n, r = .Ok n) ↔ (∃ es, absL (lines.val.map absLine) bs = some es ∧ Audit.Valid M es) := by
  obtain ⟨r', hr', hrr⟩ := check_chain_eq D hD M.genesis lines none
  rw [hr] at hr'
  cases hr'
  simp only [absAnchor] at hrr
  constructor
  · rintro ⟨n, rfl⟩
    exact ((accepts_iff_valid M _ bs hst hh n.val).mp hrr.symm).1
  · intro hv
    cases r with
    | Ok n => exact ⟨n, rfl⟩
    | Err e =>
      exfalso
      have := (accepts_iff_valid M _ bs hst hh (lines.val.map absLine).length).mpr ⟨hv, rfl⟩
      rw [← hrr] at this
      cases this

/-- fork_free for the shipped verifier: two strict logs it accepts with the same number of
    entries and the same head, with no hash collision among their entries, carry equal entries. -/
theorem check_chain_fork_free {l1 l2 : Slice (chain.Line H)} {b1 b2 : List Body}
    {es1 es2 : List (Audit.Entry Body H)} {n : Std.Usize}
    (hs1 : Strict (l1.val.map absLine)) (hh1 : HashOK M (l1.val.map absLine) b1)
    (ha1 : absL (l1.val.map absLine) b1 = some es1)
    (hs2 : Strict (l2.val.map absLine)) (hh2 : HashOK M (l2.val.map absLine) b2)
    (ha2 : absL (l2.val.map absLine) b2 = some es2)
    (hr1 : chain.check_chain D M.genesis l1 none = ok (.Ok n))
    (hr2 : chain.check_chain D M.genesis l2 none = ok (.Ok n))
    (hnc : Audit.NoCollision es1 es2) (hhead : Audit.head M es1 = Audit.head M es2) :
    es1 = es2 := by
  obtain ⟨r1, h1, e1⟩ := check_chain_eq D hD M.genesis l1 none
  obtain ⟨r2, h2, e2⟩ := check_chain_eq D hD M.genesis l2 none
  rw [hr1] at h1; cases h1
  rw [hr2] at h2; cases h2
  simp only [absChain, absAnchor] at e1 e2
  exact accepted_fork_free M hs1 hh1 ha1 hs2 hh2 ha2 e1.symm e2.symm hnc hhead

/-- anchor_binds for the shipped verifier: two strict logs it accepts against the same anchor,
    with no hash collision among their entries, agree on every entry up to the anchored one. -/
theorem check_chain_anchor_binds {l1 l2 : Slice (chain.Line H)} {b1 b2 : List Body}
    {es1 es2 : List (Audit.Entry Body H)} {a : chain.Anchor H} {n1 n2 : Std.Usize}
    (hs1 : Strict (l1.val.map absLine)) (hh1 : HashOK M (l1.val.map absLine) b1)
    (ha1 : absL (l1.val.map absLine) b1 = some es1)
    (hs2 : Strict (l2.val.map absLine)) (hh2 : HashOK M (l2.val.map absLine) b2)
    (ha2 : absL (l2.val.map absLine) b2 = some es2)
    (hr1 : chain.check_chain D M.genesis l1 (some a) = ok (.Ok n1))
    (hr2 : chain.check_chain D M.genesis l2 (some a) = ok (.Ok n2))
    (hnc : Audit.NoCollision es1 es2) :
    es1.take (a.seq.val + 1) = es2.take (a.seq.val + 1) := by
  obtain ⟨r1, h1, e1⟩ := check_chain_eq D hD M.genesis l1 (some a)
  obtain ⟨r2, h2, e2⟩ := check_chain_eq D hD M.genesis l2 (some a)
  rw [hr1] at h1; cases h1
  rw [hr2] at h2; cases h2
  simp only [absChain, absAnchor] at e1 e2
  exact accepted_anchor_binds M hs1 hh1 ha1 hs2 hh2 ha2 e1.symm e2.symm hnc

end

/-! ## Non-vacuity, on the extracted code -/

/-- Digests as naturals; `same` is `decide (=)`, so `Lawful`. -/
def natDigest : chain.Digest Nat := ⟨fun a b => ok (decide (a = b))⟩

theorem natDigest_lawful : Lawful natDigest := fun _ _ => rfl

def ln (s p h : Nat) : chain.Line Nat := ⟨some ⟨s⟩, some p, some h, some h, false⟩

/-- A two-entry log is accepted by the extracted walk (and so, by (3), is `Audit.Valid`) ... -/
theorem witness_accepts :
    ∃ r, chain.check_chain natDigest 0 ⟨[ln 0 0 101, ln 1 101 304]⟩ none = ok r ∧
      absChain r = .ok 2 := by
  obtain ⟨r, hr, he⟩ := check_chain_eq natDigest natDigest_lawful 0 ⟨[ln 0 0 101, ln 1 101 304]⟩ none
  exact ⟨r, hr, by rw [he]; rfl⟩

/-- ... and the same log with its second line's prev_hash broken is refused. -/
theorem witness_refuses_unlinked :
    ∃ r, chain.check_chain natDigest 0 ⟨[ln 0 0 101, ln 1 7 304]⟩ none = ok r ∧
      absChain r = .error (.link .prevHashMismatch) := by
  obtain ⟨r, hr, he⟩ := check_chain_eq natDigest natDigest_lawful 0 ⟨[ln 0 0 101, ln 1 7 304]⟩ none
  exact ⟨r, hr, by rw [he]; rfl⟩

end dos_audit.refine
