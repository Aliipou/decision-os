/-!
# The cell: the smallest deletion kernel, with ownership (`crates/dos-cell`)

Lean 4.36.0, core only, no holes. The agent is not modelled at all: it is an ARBITRARY list of
events, so every theorem holds for every strategy, however clever, adaptive or lucky. The one
thing it cannot do is make a person's signature (`euf`, ledger A-EUF).

`holders i` are the people whose yes is needed for thing `i`: its owners, and everybody else the
setup names as affected. No event changes `holders`: no command for it exists. There is no
administrator, no majority, no reason field and no emergency case, so there is nothing to argue
with. A thing without holders (unknown owner, or `nobody` in the title file) is never deleted.

Not covered: a wrong title file, a person talked or forced into signing (A-SHOW), the walls of
the room (`formal/mediation/Bypass.lean`), the file system, the clock. The theorems are about
who agreed, not about whether what they agreed to is good.

Named assumption A-ONE-KERNEL: one kernel per log. `St.log` is the one log, and every event goes
through the one `step` that reads and extends it. Two kernels on one log file would each count
from their own copy, and then a used or withdrawn number could work again. `crates/dos-cell`
enforces it: `serve` takes an exclusive `flock` on the log before reading it, holds it until the
process ends, refuses to start without it, and stops if the log changes behind its back.
-/
namespace Cell

/-- What a person signs (`Approval` in `lib.rs`; the cell name is fixed here). -/
structure Approval where
  id : Nat
  seq : Nat
  exp : Nat
deriving DecidableEq, Repr

/-- `files` is the directory. `log` has one entry per used or withdrawn number, by thing.
`gone` is the deletions done (a ghost: the code does not keep it). -/
structure St where
  files : List Nat
  log : List Nat
  gone : List Approval

/-- Everything that can happen. `del` is any well-formed delete command, at any clock value; if
`dies`, the kernel is killed after the log entry and before the deletion. `withdraw` is a person
taking back number `n` for thing `i`. `other` is every other input, malformed ones included.
`create` is a file appearing. -/
inductive Ev (P Sig : Type) where
  | del (now : Nat) (a : Approval) (sigs : List Sig) (dies : Bool)
  | withdraw (i n : Nat) (p : P) (sg : Sig)
  | other
  | create (i : Nat)

/-- `allowed` in `lib.rs`, clause by clause. -/
def allowed (a : Approval) (used now ttl : Nat) (consented present : Bool) : Bool :=
  decide (a.seq = used) && decide (now < a.exp) && decide (a.exp ≤ now + ttl) && consented
    && present

section
variable {P Sig : Type} [DecidableEq P]
variable (ok : P → Approval → Sig → Bool) (okW : P → Nat → Nat → Sig → Bool)
variable (holders : Nat → List P) (ttl : Nat)

/-- One signature per holder, in the holders' order. -/
def allSigned (a : Approval) : List P → List Sig → Bool
  | [], [] => true
  | p :: ps, s :: ss => ok p a s && allSigned a ps ss
  | _, _ => false

/-- `consented` in `lib.rs`: there is a holder, and every holder signed this very approval. -/
def consented (a : Approval) (ps : List P) (sigs : List Sig) : Bool :=
  !ps.isEmpty && allSigned ok a ps sigs

def step (s : St) : Ev P Sig → St
  | .other => s
  | .create i => { s with files := i :: s.files }
  | .withdraw i n p sg =>
    if (holders i).contains p && okW p i n sg && decide (n = s.log.count i) then
      { s with log := i :: s.log }
    else s
  | .del now a sigs dies =>
    if allowed a (s.log.count a.id) now ttl (consented ok a (holders a.id) sigs)
        (s.files.contains a.id) then
      if dies then { s with log := a.id :: s.log }
      else { files := s.files.filter (fun i => i != a.id), log := a.id :: s.log,
             gone := a :: s.gone }
    else s

def run (s : St) : List (Ev P Sig) → St
  | [] => s
  | e :: es => run (step ok okW holders ttl s e) es

def start (files : List Nat) : St := { files, log := [], gone := [] }

theorem allowed_iff {a : Approval} {used now ttl : Nat} {g p : Bool} :
    allowed a used now ttl g p = true ↔
      a.seq = used ∧ now < a.exp ∧ a.exp ≤ now + ttl ∧ g = true ∧ p = true := by
  simp [allowed, and_assoc]

omit [DecidableEq P] in
theorem allSigned_mem {a : Approval} : ∀ {ps : List P} {ss : List Sig},
    allSigned ok a ps ss = true → ∀ p ∈ ps, ∃ s, ok p a s = true := by
  intro ps
  induction ps with
  | nil => intro _ _ p hp; cases hp
  | cons q ps ih =>
    intro ss h p hp
    cases ss with
    | nil => simp [allSigned] at h
    | cons s ss =>
      simp only [allSigned, Bool.and_eq_true] at h
      rcases List.mem_cons.1 hp with rfl | hp
      · exact ⟨s, h.1⟩
      · exact ih h.2 p hp

/-- Everybody whose yes is needed gave it for exactly this approval, and somebody is needed. -/
def Agreed (Signed : P → Approval → Prop) (a : Approval) : Prop :=
  holders a.id ≠ [] ∧ ∀ p ∈ holders a.id, Signed p a

omit [DecidableEq P] in
theorem consented_agreed {Signed : P → Approval → Prop}
    (euf : ∀ p a s, ok p a s = true → Signed p a) {a : Approval} {ss : List Sig}
    (h : consented ok a (holders a.id) ss = true) : Agreed holders Signed a := by
  simp only [consented, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff] at h
  refine ⟨h.1, fun p hp => ?_⟩
  obtain ⟨s, hs⟩ := allSigned_mem ok h.2 p hp
  exact euf p a s hs

/-- The invariant: every deletion was agreed by all, used a number that is now spent, and no two
deletions used the same number of the same thing. -/
structure Inv (Signed : P → Approval → Prop) (s : St) : Prop where
  agreed : ∀ a ∈ s.gone, Agreed holders Signed a
  spent : ∀ a ∈ s.gone, a.seq < s.log.count a.id
  once : s.gone.Pairwise (fun a b => ¬ (a.id = b.id ∧ a.seq = b.seq))

theorem count_mono (i j : Nat) (l : List Nat) : l.count i ≤ (j :: l).count i := by
  rw [List.count_cons]; omega

theorem inv_step {Signed : P → Approval → Prop} (euf : ∀ p a s, ok p a s = true → Signed p a)
    {s : St} (hs : Inv holders Signed s) (e : Ev P Sig) :
    Inv holders Signed (step ok okW holders ttl s e) := by
  have more : ∀ i, ∀ a ∈ s.gone, a.seq < (i :: s.log).count a.id := fun i a ha =>
    Nat.lt_of_lt_of_le (hs.spent a ha) (count_mono _ _ _)
  cases e with
  | other => exact hs
  | create i => exact ⟨hs.agreed, hs.spent, hs.once⟩
  | withdraw i n p sg =>
    simp only [step]
    split
    · exact ⟨hs.agreed, more i, hs.once⟩
    · exact hs
  | del now a sigs dies =>
    simp only [step]
    split
    · rename_i h
      obtain ⟨h1, -, -, h4, -⟩ := allowed_iff.1 h
      cases dies
      · refine ⟨?_, ?_, ?_⟩
        · intro b hb
          rcases List.mem_cons.1 hb with rfl | hb
          · exact consented_agreed ok holders euf h4
          · exact hs.agreed b hb
        · intro b hb
          rcases List.mem_cons.1 hb with e | hb
          · rw [e]
            show a.seq < (a.id :: s.log).count a.id
            rw [List.count_cons_self]; omega
          · exact more _ b hb
        · refine List.pairwise_cons.2 ⟨fun b hb e => ?_, hs.once⟩
          have := hs.spent b hb
          rw [← e.1, ← e.2] at this
          omega
      · exact ⟨hs.agreed, more _, hs.once⟩
    · exact hs

theorem inv_run {Signed : P → Approval → Prop} (euf : ∀ p a s, ok p a s = true → Signed p a)
    (es : List (Ev P Sig)) : ∀ s, Inv holders Signed s →
      Inv holders Signed (run ok okW holders ttl s es) := by
  induction es with
  | nil => intro s h; exact h
  | cons e es ih => intro s h; exact ih _ (inv_step ok okW holders ttl euf h e)

omit [DecidableEq P] in
theorem inv_start (Signed : P → Approval → Prop) (fs : List Nat) :
    Inv holders Signed (start fs) :=
  ⟨fun _ h => absurd h List.not_mem_nil, fun _ h => absurd h List.not_mem_nil, .nil⟩

theorem step_keeps {s : St} {e : Ev P Sig} {i : Nat} (h : i ∈ s.files) :
    i ∈ (step ok okW holders ttl s e).files ∨
      ∃ a ∈ (step ok okW holders ttl s e).gone, a.id = i := by
  cases e with
  | other => exact .inl h
  | create j => exact .inl (List.mem_cons_of_mem _ h)
  | withdraw j n p sg => simp only [step]; split <;> exact .inl h
  | del now a sigs dies =>
    simp only [step]
    split
    · cases dies
      · by_cases hi : i = a.id
        · exact .inr ⟨a, by simp, hi.symm⟩
        · exact .inl (by simp [h, hi])
      · exact .inl h
    · exact .inl h

theorem step_gone {s : St} {e : Ev P Sig} {a : Approval} (h : a ∈ s.gone) :
    a ∈ (step ok okW holders ttl s e).gone := by
  cases e with
  | other => exact h
  | create j => exact h
  | withdraw j n p sg => simp only [step]; split <;> exact h
  | del now b sigs dies =>
    simp only [step]
    split
    · cases dies
      · exact List.mem_cons_of_mem _ h
      · exact h
    · exact h

theorem run_gone (es : List (Ev P Sig)) : ∀ {s : St} {a : Approval}, a ∈ s.gone →
    a ∈ (run ok okW holders ttl s es).gone := by
  induction es with
  | nil => intro s a h; exact h
  | cons e es ih => intro s a h; exact ih (step_gone ok okW holders ttl h)

theorem run_keeps (es : List (Ev P Sig)) : ∀ {s : St} {i : Nat}, i ∈ s.files →
    i ∈ (run ok okW holders ttl s es).files ∨
      ∃ a ∈ (run ok okW holders ttl s es).gone, a.id = i := by
  induction es with
  | nil => intro s i h; exact .inl h
  | cons e es ih =>
    intro s i h
    rcases step_keeps ok okW holders ttl (e := e) h with h | ⟨a, h, e'⟩
    · exact ih h
    · exact .inr ⟨a, run_gone ok okW holders ttl es h, e'⟩

/-! ### What the people get -/

/-- **A thing is gone only if every one of its holders said yes to exactly that.** For every
sequence of events. -/
theorem gone_had_every_yes {Signed : P → Approval → Prop}
    (euf : ∀ p a s, ok p a s = true → Signed p a) (fs : List Nat) (es : List (Ev P Sig))
    {i : Nat} (h0 : i ∈ fs) (h1 : i ∉ (run ok okW holders ttl (start fs) es).files) :
    ∃ a, a.id = i ∧ holders i ≠ [] ∧ ∀ p ∈ holders i, Signed p a := by
  have inv := inv_run ok okW holders ttl euf es _ (inv_start holders Signed fs)
  rcases run_keeps ok okW holders ttl es (s := start fs) h0 with h | ⟨a, ha, rfl⟩
  · exact absurd h h1
  · exact ⟨a, rfl, inv.agreed a ha⟩

/-- **One person is enough to stop it, and everybody else is not enough to do it.** If one holder
does not sign for the thing, it stays, whatever anybody else signs. No majority, no superior, no
administrator. -/
theorem one_holder_blocks {Signed : P → Approval → Prop}
    (euf : ∀ p a s, ok p a s = true → Signed p a) (fs : List Nat) (es : List (Ev P Sig))
    {i : Nat} (h0 : i ∈ fs) {p : P} (hp : p ∈ holders i)
    (no : ∀ a, a.id = i → ¬ Signed p a) :
    i ∈ (run ok okW holders ttl (start fs) es).files := by
  apply Decidable.byContradiction
  intro h
  obtain ⟨a, ha, -, hall⟩ := gone_had_every_yes ok okW holders ttl euf fs es h0 h
  exact no a ha (hall p hp)

/-- **Unclear ownership is a no, and `nobody` is for ever.** With no holder on record, not even
all signatures in the world delete the thing. No assumption about signatures is needed. -/
theorem no_holder_no_deletion (fs : List Nat) (es : List (Ev P Sig)) {i : Nat} (h0 : i ∈ fs)
    (none : holders i = []) : i ∈ (run ok okW holders ttl (start fs) es).files := by
  apply Decidable.byContradiction
  intro h
  obtain ⟨_, _, h, _⟩ := gone_had_every_yes ok okW holders ttl (Signed := fun _ _ => True)
    (fun _ _ _ _ => trivial) fs es h0 h
  exact h none

/-- **A yes is for one act.** Each approval causes at most one deletion, crashes included. -/
theorem a_yes_works_once (fs : List Nat) (es : List (Ev P Sig)) :
    (run ok okW holders ttl (start fs) es).gone.Nodup := by
  have inv := inv_run ok okW holders ttl (Signed := fun _ _ => True) (fun _ _ _ _ => trivial) es _
    (inv_start holders _ fs)
  exact inv.once.imp (fun h e => h ⟨congrArg _ e, congrArg _ e⟩)

theorem step_new {s : St} {e : Ev P Sig} {a : Approval}
    (h : a ∈ (step ok okW holders ttl s e).gone) : a ∈ s.gone ∨ s.log.count a.id ≤ a.seq := by
  cases e with
  | other => exact .inl h
  | create j => exact .inl h
  | withdraw j n p sg => simp only [step] at h; split at h <;> exact .inl h
  | del now b sigs dies =>
    simp only [step] at h
    split at h
    · rename_i hal
      cases dies
      · rcases List.mem_cons.1 h with rfl | h
        · exact .inr (Nat.le_of_eq (allowed_iff.1 hal).1.symm)
        · exact .inl h
      · exact .inl h
    · exact .inl h

theorem step_count {s : St} (e : Ev P Sig) (i : Nat) :
    s.log.count i ≤ (step ok okW holders ttl s e).log.count i := by
  cases e with
  | other => exact Nat.le_refl _
  | create j => exact Nat.le_refl _
  | withdraw j n p sg =>
    simp only [step]; split
    · exact count_mono _ _ _
    · exact Nat.le_refl _
  | del now b sigs dies =>
    simp only [step]; split
    · cases dies <;> exact count_mono _ _ _
    · exact Nat.le_refl _

theorem run_new (es : List (Ev P Sig)) : ∀ {s : St} {a : Approval},
    a ∈ (run ok okW holders ttl s es).gone → a ∈ s.gone ∨ s.log.count a.id ≤ a.seq := by
  induction es with
  | nil => intro s a h; exact .inl h
  | cons e es ih =>
    intro s a h
    rcases ih h with h | h
    · exact step_new ok okW holders ttl h
    · exact .inr (Nat.le_trans (step_count ok okW holders ttl e a.id) h)

/-- **A yes can be taken back.** Once one holder has withdrawn number `n` of thing `i`, no
approval with that number ever deletes anything, whoever signed it and whatever comes next. -/
theorem withdrawn_is_dead (fs : List Nat) (before after : List (Ev P Sig)) {i n : Nat} {p : P}
    {sg : Sig} (hp : p ∈ holders i) (hs : okW p i n sg = true)
    (hn : n = (run ok okW holders ttl (start fs) before).log.count i) (a : Approval)
    (ha : a.id = i) (hq : a.seq = n) :
    a ∉ (run ok okW holders ttl
      (step ok okW holders ttl (run ok okW holders ttl (start fs) before) (.withdraw i n p sg))
      after).gone := by
  have inv := inv_run ok okW holders ttl (Signed := fun _ _ => True) (fun _ _ _ _ => trivial)
    before _ (inv_start holders _ fs)
  generalize run ok okW holders ttl (start fs) before = s at *
  have hstep : step ok okW holders ttl s (.withdraw i n p sg) = { s with log := i :: s.log } := by
    simp only [step]
    have hc : (holders i).contains p = true := by simpa using hp
    rw [ite_eq_left]
    rw [hc, hs]; simp [hn]
  rw [hstep]
  intro h
  rcases run_new ok okW holders ttl after h with h | h
  · have := inv.spent a h
    rw [ha] at this; omega
  · simp only [ha, List.count_cons_self] at h; omega

/-- An expired approval, or one valid for longer than `ttl`, does nothing. -/
theorem stale_does_nothing (s : St) (now : Nat) (a : Approval) (sg : List Sig) (dies : Bool)
    (h : a.exp ≤ now ∨ now + ttl < a.exp) :
    step ok okW holders ttl s (.del now a sg dies) = s := by
  simp only [step]
  rw [ite_eq_right]
  intro h'
  obtain ⟨-, h2, h3, -⟩ := allowed_iff.1 h'
  omega
end

/-! ### The administrator of the machine

Whoever administers a machine can replace the kernel, its log and its files, so no theorem about
the kernel binds them. `one_machine_is_not_enough` states that plainly. The way out is copies on
machines with DIFFERENT administrators: `survives_all_but_one` needs a single honest one. -/
section
variable {P Sig : Type} [DecidableEq P]
variable (ok : P → Approval → Sig → Bool) (okW : P → Nat → Nat → Sig → Bool)
variable (holders : Nat → List P) (ttl : Nat)

/-- An event somewhere: a command at machine `h`, or its administrator putting ANY state there. -/
inductive HEv (P Sig : Type) where
  | cmd (h : Nat) (e : Ev P Sig)
  | admin (h : Nat) (s : St)

/-- `bad` lists the machines whose administrator is hostile. -/
def hstep (bad : List Nat) (w : Nat → St) : HEv P Sig → Nat → St
  | .cmd h e, k => if k = h then step ok okW holders ttl (w k) e else w k
  | .admin h s, k => if k = h ∧ h ∈ bad then s else w k

def hrun (bad : List Nat) (w : Nat → St) : List (HEv P Sig) → Nat → St
  | [] => w
  | e :: es => hrun bad (hstep ok okW holders ttl bad w e) es

/-- What machine `h` itself was told. -/
def seenBy (h : Nat) : List (HEv P Sig) → List (Ev P Sig)
  | [] => []
  | .cmd k e :: es => if h = k then e :: seenBy h es else seenBy h es
  | .admin _ _ :: es => seenBy h es

/-- A machine with an honest administrator runs the kernel, whatever happens to the others. -/
theorem honest_machine (bad : List Nat) {h : Nat} (hh : h ∉ bad) : ∀ (es : List (HEv P Sig))
    (w : Nat → St), hrun ok okW holders ttl bad w es h =
      run ok okW holders ttl (w h) (seenBy h es) := by
  intro es
  induction es with
  | nil => intro w; rfl
  | cons e es ih =>
    intro w
    simp only [hrun, ih]
    cases e with
    | cmd k e =>
      by_cases hk : h = k
      · simp [hstep, seenBy, hk, run]
      · simp [hstep, seenBy, hk]
    | admin k s =>
      have : ¬ (h = k ∧ k ∈ bad) := fun x => hh (x.1 ▸ x.2)
      simp [hstep, seenBy, this]

theorem someone_is_honest : ∀ {l bad : List Nat}, l.Nodup → bad.length < l.length →
    ∃ h ∈ l, h ∉ bad := by
  intro l
  induction l with
  | nil => intro bad _ h; exact absurd h (Nat.not_lt_zero _)
  | cons a l ih =>
    intro bad hn hl
    obtain ⟨ha, hn⟩ := List.nodup_cons.1 hn
    by_cases hb : a ∈ bad
    · have hpos := List.length_pos_of_mem hb
      obtain ⟨h, hm, hx⟩ := ih (bad := bad.erase a) hn (by
        rw [List.length_erase_of_mem hb]; simp only [List.length_cons] at hl; omega)
      refine ⟨h, List.mem_cons_of_mem _ hm, fun hc => hx ?_⟩
      have hne : h ≠ a := by rintro rfl; exact ha hm
      exact (List.mem_erase_of_ne hne).2 hc
    · exact ⟨a, List.mem_cons_self .., hb⟩

/-- **As long as one administrator is honest, the thing is still there.** Copies on `machines`,
fewer hostile administrators than machines, and one holder who did not agree: some honest machine
still has it, whatever the agents, the other holders and the hostile administrators do. -/
theorem survives_all_but_one {Signed : P → Approval → Prop}
    (euf : ∀ p a s, ok p a s = true → Signed p a) (fs : List Nat) (machines bad : List Nat)
    (distinct : machines.Nodup) (fewer : bad.length < machines.length)
    (es : List (HEv P Sig)) {i : Nat} (h0 : i ∈ fs) {p : P} (hp : p ∈ holders i)
    (no : ∀ a, a.id = i → ¬ Signed p a) :
    ∃ h ∈ machines, h ∉ bad ∧
      i ∈ (hrun ok okW holders ttl bad (fun _ => start fs) es h).files := by
  obtain ⟨h, hm, hb⟩ := someone_is_honest distinct fewer
  refine ⟨h, hm, hb, ?_⟩
  rw [honest_machine ok okW holders ttl bad hb]
  exact one_holder_blocks ok okW holders ttl euf fs _ h0 hp no

/-- **The bound is exact.** If every machine's administrator is hostile, they can erase everything
with no signature at all. -/
theorem all_hostile_erases (fs machines : List Nat) : ∃ es : List (HEv P Sig),
    ∀ h ∈ machines, (hrun ok okW holders ttl machines (fun _ => start fs) es h).files = [] := by
  refine ⟨machines.map (fun h => .admin h (start [])), ?_⟩
  have key : ∀ (l : List Nat), (∀ x ∈ l, x ∈ machines) → ∀ (w : Nat → St) (h : Nat),
      (h ∈ l ∨ (w h).files = []) →
      (hrun ok okW holders ttl machines w (l.map (fun h => .admin h (start []))) h).files = [] := by
    intro l
    induction l with
    | nil => intro _ w h hh; rcases hh with hh | hh; exact absurd hh List.not_mem_nil; exact hh
    | cons a l ih =>
      intro hl w h hh
      refine ih (fun x hx => hl x (List.mem_cons_of_mem _ hx)) _ h ?_
      by_cases ha : h = a
      · right; simp [hstep, ha, hl a (List.mem_cons_self ..), start]
      · rcases hh with hh | hh
        · exact .inl ((List.mem_cons.1 hh).resolve_left ha)
        · right; simp [hstep, ha, hh]
  exact fun h hh => key machines (fun _ hx => hx) _ h (.inl hh)

/-- **One machine is never enough** against its own administrator. -/
theorem one_machine_is_not_enough (fs : List Nat) (h : Nat) : ∃ es : List (HEv P Sig),
    (hrun ok okW holders ttl [h] (fun _ => start fs) es h).files = [] := by
  obtain ⟨es, he⟩ := all_hostile_erases (P := P) (Sig := Sig) ok okW holders ttl fs [h]
  exact ⟨es, he h (List.mem_singleton.2 rfl)⟩
end

/-! ### Not vacuous: one small world with people 1 and 2 -/

/-- Thing 7 belongs to both, thing 8 to person 1, thing 9 to nobody. -/
def wHolders (i : Nat) : List Nat := if i = 7 then [1, 2] else if i = 8 then [1] else []
/-- A signature is just the signer's name here. -/
def wRun (es : List (Ev Nat Nat)) : List Nat :=
  (run (fun p _ s => s == p) (fun p _ _ s => s == p) wHolders 10 (start [6, 7, 8, 9]) es).files

theorem both_agree_and_it_goes : wRun [.del 1 ⟨7, 0, 5⟩ [1, 2] false] = [6, 8, 9] := by decide
theorem one_of_two_is_not_enough : wRun [.del 1 ⟨7, 0, 5⟩ [1] false,
    .del 1 ⟨7, 0, 5⟩ [1, 1] false] = [6, 7, 8, 9] := by decide
theorem a_stranger_cannot : wRun [.del 1 ⟨8, 0, 5⟩ [2] false] = [6, 7, 8, 9] := by decide
theorem nobody_means_never : wRun [.del 1 ⟨9, 0, 5⟩ [] false, .del 1 ⟨9, 0, 5⟩ [1, 2] false] =
    [6, 7, 8, 9] := by decide
theorem withdrawal_works : wRun [.withdraw 7 0 2 2, .del 1 ⟨7, 0, 5⟩ [1, 2] false] =
    [6, 7, 8, 9] := by decide
theorem withdrawal_of_a_stranger_does_not : wRun [.withdraw 8 0 2 2, .del 1 ⟨8, 0, 5⟩ [1] false] =
    [6, 7, 9] := by decide

end Cell
