/-
Revocation (workstream A, decision E41 "no irrevocable delegation"). Core Lean only, no
Mathlib, no unfinished proofs. Rust: `dos_authority::{SignedRevocation::verify_holder,
RevocationLog, verify_chain_live}`, `dos_core::store::StalenessBound`,
`dos_kernel::RevocationRegistry`, `dos_pep::Pep::execute` (re-check after the spend).
Design: design/revocation.md. The mint/revoke/spend race: formal/revocation/RevocationRace.tla.

Model.
  * A link has a computed id, an issuer key and a subject key. A chain is a list of links,
    root first; the descendants of a chain are its extensions (`c <+: c'`), because a
    descendant's chain contains every ancestor link.
  * The authoritative log is a list of records, oldest first, and only ever grows: the log
    at time `t` is a prefix of the log at any later time (`AppendOnly`).
  * A reader (PEP, minter) answers from a replica synced at `s` and refuses unless
    `t <= s + B` (`StalenessBound`, `fresh_enough`). Every other condition of a grant is an
    opaque `grant : Bool`: the theorems hold whatever it is.

Proved:
  * `revoked_no_allow_after_bound`: a link revoked in the log at `tr` gets no ALLOW for any
    chain containing it at any `t >= tr + B`, whatever replica answered;
  * `disqualified_no_allow_after_bound`: the same for a disqualified principal, as long as no
    later reinstatement is in the log;
  * state form, sequenced determinations (RV-1, RV-2): `lift_needs_newer`,
    `disqualified_no_allow_after_bound_seq` (despite its name, a statement about the
    disqualification state, with no time and no `Allow`), `replayed_history_never_lifts`,
    `replay_is_noop`: only a reinstatement NEWER than every earlier determination of the key
    lifts it, whatever stream (replays included) is fed to the gate;
  * `Allow` form, sequenced determinations: `disqualified_no_allow_after_bound_gated` and
    `replayed_history_no_allow_after_bound` connect the gated determination log to
    `ChainOk`/`Allow` (a log whose disqualification state is that of the gated log, e.g.
    `toLog`, `disq_toLog`); witnessed by `witness_replay_gated`;
  * clock bound (RV2-1): `stepB_far_future_noop`, `stepB_bounded`, `never_immune`: with the
    sequence bounded by the trusted clock plus a skew, a record beyond it changes nothing,
    every sequence stays within the bound, and once the clock moves on a new
    disqualification is always accepted (no key is immune);
  * the clocked gate tied to `Allow` (review round 3): `runB` feeds (clock, determination)
    pairs through `stepB`; `lift_needs_newer_B` and
    `disqualified_no_allow_after_bound_clocked` are the `Allow` result for it;
    `runB_bounded` keeps every sequence within `C + skew` for any history whose clocks are at
    most `C`; `never_immune_no_allow`: after any such history, once the clock is past `C` a
    disqualification at the edge of the bound is accepted and no chain with that key as a
    principal is allowed;
  * `cascade_covers_descendants`, `disqualify_cascades`: revoking a link (disqualifying a
    key) refuses every descendant chain;
  * `revocation_irrevocable` (trivial: list membership survives an append; the content is in
    the model choice that no record type removes a revocation), `reinstate_never_revives`:
    no record appended later lifts a revocation (only a k-of-n reinstatement lifts a
    disqualification, E37);
  * `holder_accept_iff`, `delegate_cannot_revoke_upward`, `bystander_cannot_revoke`: a
    revocation of link `i` is accepted exactly when its signer issued link `i` or a link
    above it; the acceptance takes no input from the delegate, so it cannot block it;
  * `revocation_future_only`: a chain live at `s` is still allowed from `s` within the bound
    although a later log revokes it, and refused everywhere from `s' + B`; witnessed by
    `witness_future_only` (not vacuous);
  * `stale_refuses`: no ALLOW from a replica older than the bound.
-/

namespace Revocation

abbrev Id := Nat
abbrev Kid := Nat

structure Link where
  id : Id
  issuer : Kid
  subject : Kid
deriving DecidableEq

abbrev Chain := List Link

inductive Rec where
  | revoke (target : Id)
  | disqualify (k : Kid)
  | reinstate (k : Kid)
deriving DecidableEq

abbrev Log := List Rec

def Revoked (log : Log) (i : Id) : Prop := Rec.revoke i ∈ log

/-- Disqualification state of `k` after the log, oldest record first. -/
def disqStep (k : Kid) (s : Bool) : Rec → Bool
  | .disqualify k' => if k' = k then true else s
  | .reinstate k' => if k' = k then false else s
  | .revoke _ => s

def disq (log : Log) (k : Kid) : Bool := log.foldl (disqStep k) false

def principals (l : Link) : List Kid := [l.issuer, l.subject]

/-- Chain liveness against a log: no link revoked, no principal disqualified. -/
def ChainOk (log : Log) (c : Chain) : Prop :=
  (∀ l ∈ c, ¬ Revoked log l.id) ∧ (∀ l ∈ c, ∀ k ∈ principals l, disq log k = false)

/-- Append-only authoritative log over time. -/
def AppendOnly (L : Nat → Log) : Prop := ∀ t t', t ≤ t' → L t <+: L t'

/-- A reader at `t` answering from the replica synced at `s` (holding `L s`). -/
def Allow (L : Nat → Log) (B s t : Nat) (c : Chain) (grant : Bool) : Prop :=
  t ≤ s + B ∧ ChainOk (L s) c ∧ grant = true

theorem revoked_mono {a b : Log} (h : a <+: b) {i : Id} (r : Revoked a i) : Revoked b i := by
  obtain ⟨tl, rfl⟩ := h
  exact List.mem_append_left tl r

theorem stale_refuses (L : Nat → Log) (B s t : Nat) (c : Chain) (g : Bool)
    (h : s + B < t) : ¬ Allow L B s t c g := by
  intro ⟨hf, _, _⟩
  omega

theorem revoked_no_allow_after_bound (L : Nat → Log) (hL : AppendOnly L)
    (B tr s t : Nat) (c : Chain) (g : Bool) (x : Link) (hx : x ∈ c)
    (hr : Revoked (L tr) x.id) (ht : tr + B ≤ t) : ¬ Allow L B s t c g := by
  intro ⟨hf, ⟨hrev, _⟩, _⟩
  have hs : tr ≤ s := by omega
  exact hrev x hx (revoked_mono (hL tr s hs) hr)

/-- Cascade: a revoked link refuses every descendant chain (every extension). -/
theorem cascade_covers_descendants (log : Log) (c c' : Chain) (x : Link) (hx : x ∈ c)
    (hr : Revoked log x.id) (hd : c <+: c') : ¬ ChainOk log c' := by
  intro ⟨hrev, _⟩
  obtain ⟨tl, rfl⟩ := hd
  exact hrev x (List.mem_append_left tl hx) hr

/-- Cascade on issuer disqualification (J7-14): every descendant of a link whose issuer or
subject is disqualified is refused. -/
theorem disqualify_cascades (log : Log) (c c' : Chain) (x : Link) (hx : x ∈ c) (k : Kid)
    (hk : k ∈ principals x) (hq : disq log k = true) (hd : c <+: c') : ¬ ChainOk log c' := by
  intro ⟨_, hdis⟩
  obtain ⟨tl, rfl⟩ := hd
  have := hdis x (List.mem_append_left tl hx) k hk
  rw [hq] at this
  exact Bool.noConfusion this

/-- No record appended later lifts a revocation. -/
theorem revocation_irrevocable (log rest : Log) (i : Id) (h : Revoked log i) :
    Revoked (log ++ rest) i :=
  List.mem_append_left rest h

/-- In particular no reinstatement (of any key) revives a revoked link. -/
theorem reinstate_never_revives (log : Log) (ks : List Kid) (c : Chain) (x : Link)
    (hx : x ∈ c) (h : Revoked log x.id) :
    ¬ ChainOk (log ++ ks.map Rec.reinstate) c := by
  intro ⟨hrev, _⟩
  exact hrev x hx (revocation_irrevocable _ _ _ h)

theorem disq_append (k : Kid) (a b : Log) : disq (a ++ b) k = b.foldl (disqStep k) (disq a k) := by
  unfold disq
  rw [List.foldl_append]

/-- A tail without a reinstatement of `k` never clears a disqualification of `k`. -/
theorem foldl_keeps_true (k : Kid) (b : Log) (hb : Rec.reinstate k ∉ b) :
    b.foldl (disqStep k) true = true := by
  induction b with
  | nil => rfl
  | cons r rs ih =>
    have hr : r ≠ Rec.reinstate k := fun h => hb (h ▸ List.mem_cons_self ..)
    have hrs : Rec.reinstate k ∉ rs := fun h => hb (List.mem_cons_of_mem _ h)
    simp only [List.foldl_cons]
    have : disqStep k true r = true := by
      cases r with
      | revoke _ => rfl
      | disqualify k' => simp [disqStep]
      | reinstate k' =>
        have : k' ≠ k := fun e => hr (e ▸ rfl)
        simp [disqStep, this]
    rw [this]
    exact ih hrs

theorem disqualified_no_allow_after_bound (L : Nat → Log) (hL : AppendOnly L)
    (B tq s t : Nat) (c : Chain) (g : Bool) (x : Link) (hx : x ∈ c) (k : Kid)
    (hk : k ∈ principals x) (hq : disq (L tq) k = true)
    (hnr : ∀ t', ∀ tl, L t' = L tq ++ tl → Rec.reinstate k ∉ tl)
    (ht : tq + B ≤ t) : ¬ Allow L B s t c g := by
  intro ⟨hf, ⟨_, hdis⟩, _⟩
  have hs : tq ≤ s := by omega
  obtain ⟨tl, htl⟩ := hL tq s hs
  have hnot := hnr s tl htl.symm
  have := hdis x hx k hk
  rw [← htl, disq_append, hq, foldl_keeps_true k tl hnot] at this
  exact Bool.noConfusion this

/-- Future-only, both halves at once. A chain live in the log at `s` is still ALLOWed by a
reader answering from `s` within the bound, even though a later log (`s' > s`) revokes one of
its links: the revocation does not reach back to decisions taken before it. And from
`s' + B` on, no reader (whatever replica it answers from) ALLOWs that chain again. The
hypotheses are satisfiable (`witness_future_only`), so this is not vacuous. -/
theorem revocation_future_only (L : Nat → Log) (hL : AppendOnly L) (B s s' t : Nat)
    (c : Chain) (x : Link) (hx : x ∈ c) (hok : ChainOk (L s) c)
    (hr : Revoked (L s') x.id) (ht : t ≤ s + B) :
    Allow L B s t c true ∧ ∀ s2 t2 g, s' + B ≤ t2 → ¬ Allow L B s2 t2 c g :=
  ⟨⟨ht, hok, rfl⟩, fun s2 t2 g h2 =>
    revoked_no_allow_after_bound L hL B s' s2 t2 c g x hx hr h2⟩

/-- A concrete run: `w` live at 0, its middle link revoked at 1. -/
def wL (t : Nat) : Log := if t = 0 then [] else [Rec.revoke 2]

theorem wL_append_only : AppendOnly wL := by
  intro t t' h
  unfold wL
  by_cases h0 : t = 0
  · simp only [h0, ite_true]; exact List.nil_prefix
  · have : t' ≠ 0 := by omega
    simp only [h0, this, ite_false]; exact List.prefix_refl _

/-! Sequenced determinations (RV-1, RV-2). A determination about key `k` carries a sequence
number (`at_ms` in Rust) and is accepted only when newer than every earlier determination
about `k` in the log (`RevocationLog::attest`, `StaleDetermination`). `run` feeds an arbitrary
stream, including an attacker replaying any earlier record, through that gate. -/

structure Det where
  k : Kid
  q : Nat
  on : Bool
deriving DecidableEq

def seqOf (k : Kid) (d : Det) : Nat := if d.k = k then d.q else 0

def lastSeq (k : Kid) : List Det → Nat
  | [] => 0
  | d :: ds => max (seqOf k d) (lastSeq k ds)

def step (log : List Det) (d : Det) : List Det :=
  if lastSeq d.k log < d.q then log ++ [d] else log

def run (log : List Det) (ds : List Det) : List Det := ds.foldl step log

/-- Disqualified state of `k`: the last determination about `k` decides. -/
def dstate (k : Kid) (log : List Det) : Bool :=
  log.foldl (fun s d => if d.k = k then d.on else s) false

theorem mem_le_lastSeq (log : List Det) (d : Det) (h : d ∈ log) : d.q ≤ lastSeq d.k log := by
  induction log with
  | nil => cases h
  | cons e es ih =>
    simp only [lastSeq]
    rcases List.mem_cons.mp h with rfl | h'
    · simp only [seqOf]; exact Nat.le_max_left _ _
    · exact Nat.le_trans (ih h') (Nat.le_max_right _ _)

/-- Any record already in the log, replayed, changes nothing. -/
theorem replay_is_noop (log : List Det) (d : Det) (h : d ∈ log) : step log d = log := by
  have := mem_le_lastSeq log d h
  unfold step
  simp only [show ¬ (lastSeq d.k log < d.q) by omega, ite_false]

theorem lastSeq_append (k : Kid) (a b : List Det) :
    lastSeq k (a ++ b) = max (lastSeq k a) (lastSeq k b) := by
  induction a with
  | nil => simp [lastSeq]
  | cons e es ih => simp only [List.cons_append, lastSeq, ih, Nat.max_assoc]

theorem dstate_snoc (k : Kid) (a : List Det) (d : Det) :
    dstate k (a ++ [d]) = if d.k = k then d.on else dstate k a := by
  simp [dstate, List.foldl_append]

/-- Lifting needs a newer reinstatement: if `k` is disqualified in `a` and not after feeding
any stream `ds` through the gate, then `ds` held a reinstatement of `k` whose sequence is
newer than every determination about `k` in `a`. An old reinstatement (RV-1) or an old
disqualification (RV-2) replayed is never one. -/
theorem lift_needs_newer (k : Kid) (ds : List Det) :
    ∀ a, dstate k a = true → dstate k (run a ds) = false →
      ∃ d ∈ ds, d.k = k ∧ d.on = false ∧ lastSeq k a < d.q := by
  induction ds with
  | nil => intro a h1 h2; simp [run] at h2; rw [h1] at h2; cases h2
  | cons d ds ih =>
    intro a h1 h2
    simp only [run, List.foldl_cons] at h2
    by_cases hacc : lastSeq d.k a < d.q
    · have hs : step a d = a ++ [d] := by simp [step, hacc]
      rw [hs] at h2
      by_cases hk : d.k = k
      · cases hon : d.on
        · exact ⟨d, List.mem_cons_self .., hk, hon, hk ▸ hacc⟩
        · have h1' : dstate k (a ++ [d]) = true := by rw [dstate_snoc]; simp [hk, hon]
          obtain ⟨e, he, hek, heon, heq⟩ := ih _ h1' h2
          refine ⟨e, List.mem_cons_of_mem _ he, hek, heon, ?_⟩
          rw [lastSeq_append] at heq; omega
      · have h1' : dstate k (a ++ [d]) = true := by rw [dstate_snoc]; simp [hk, h1]
        obtain ⟨e, he, hek, heon, heq⟩ := ih _ h1' h2
        refine ⟨e, List.mem_cons_of_mem _ he, hek, heon, ?_⟩
        rw [lastSeq_append] at heq; omega
    · have hs : step a d = a := by simp [step, hacc]
      rw [hs] at h2
      obtain ⟨e, he, hek, heon, heq⟩ := ih _ h1 h2
      exact ⟨e, List.mem_cons_of_mem _ he, hek, heon, heq⟩

/-- RV-1 as a statement: whatever is replayed from the log itself (every record of `a`, in
any order, any number of times), a disqualified key stays disqualified. -/
theorem replayed_history_never_lifts (k : Kid) (a ds : List Det) (hd : ∀ d ∈ ds, d ∈ a)
    (h1 : dstate k a = true) : dstate k (run a ds) = true := by
  cases h : dstate k (run a ds)
  · obtain ⟨d, hd', hk, _, hq⟩ := lift_needs_newer k ds a h1 h
    have := mem_le_lastSeq a d (hd d hd')
    rw [hk] at this; omega
  · rfl

/-- State form (no time, no `Allow`): a key disqualified in the determination log `a` stays
disqualified after any stream `ds` is fed through the gate, unless `ds` holds a
reinstatement newer than every determination about it in `a`. The time-bound `Allow`
statement built on it is `disqualified_no_allow_after_bound_gated`. -/
theorem disqualified_no_allow_after_bound_seq (k : Kid) (a ds : List Det)
    (h1 : dstate k a = true)
    (hnone : ¬ ∃ d ∈ ds, d.k = k ∧ d.on = false ∧ lastSeq k a < d.q) :
    dstate k (run a ds) = true := by
  cases h : dstate k (run a ds)
  · exact absurd (lift_needs_newer k ds a h1 h) hnone
  · rfl

/-- Witness: an old reinstatement replayed after a newer disqualification is refused, and a
newer one lifts it. -/
def dd : List Det := [⟨5, 1, true⟩, ⟨5, 2, false⟩, ⟨5, 3, true⟩]

theorem witness_seq_replay : dstate 5 (run dd [⟨5, 2, false⟩]) = true := by decide
theorem witness_seq_newer : dstate 5 (run dd [⟨5, 4, false⟩]) = false := by decide

/-! The sequenced gate connected to `ChainOk` and `Allow` (review round 2). The authoritative
log `L t` carries revocations and determinations; its disqualification state is that of a
determination log `D t` (`hD`), and `D` grows only through the gate `run` (`hrun`).
`toLog` shows `hD` is satisfiable: the plain log of a determination log has its state. -/

def recOf (d : Det) : Rec := if d.on then .disqualify d.k else .reinstate d.k

def toLog (ds : List Det) : Log := ds.map recOf

theorem foldl_toLog (k : Kid) (ds : List Det) (s : Bool) :
    (toLog ds).foldl (disqStep k) s = ds.foldl (fun s d => if d.k = k then d.on else s) s := by
  induction ds generalizing s with
  | nil => rfl
  | cons d ds ih =>
    simp only [toLog, List.map_cons, List.foldl_cons] at ih ⊢
    rw [← ih]
    congr 1
    cases hon : d.on <;> simp [recOf, disqStep, hon]

theorem disq_toLog (k : Kid) (ds : List Det) : disq (toLog ds) k = dstate k ds :=
  foldl_toLog k ds false

/-- The time-bound `Allow` result for sequenced determinations: a key disqualified at `tq`
gets no ALLOW for any chain in which it is a principal, at any reader from `tq + B` on,
unless a reinstatement newer than every determination at `tq` passed the gate. -/
theorem disqualified_no_allow_after_bound_gated (L : Nat → Log) (D : Nat → List Det)
    (hD : ∀ t k, disq (L t) k = dstate k (D t))
    (hrun : ∀ t t', t ≤ t' → ∃ ds, D t' = run (D t) ds)
    (B tq s t : Nat) (c : Chain) (g : Bool) (x : Link) (hx : x ∈ c) (k : Kid)
    (hk : k ∈ principals x) (hq : dstate k (D tq) = true)
    (hnr : ∀ t' ds, tq ≤ t' → D t' = run (D tq) ds →
      ¬ ∃ d ∈ ds, d.k = k ∧ d.on = false ∧ lastSeq k (D tq) < d.q)
    (ht : tq + B ≤ t) : ¬ Allow L B s t c g := by
  intro ⟨hf, ⟨_, hdis⟩, _⟩
  have hs : tq ≤ s := by omega
  obtain ⟨ds, hds⟩ := hrun tq s hs
  have h2 := disqualified_no_allow_after_bound_seq k (D tq) ds hq (hnr s ds hs hds)
  have := hdis x hx k hk
  rw [hD, hds, h2] at this
  exact Bool.noConfusion this

/-- RV-1 as an `Allow` statement: if everything fed to the gate after `tq` is a replay of
records already in the log, a key disqualified at `tq` gets no ALLOW from `tq + B` on. -/
theorem replayed_history_no_allow_after_bound (L : Nat → Log) (D : Nat → List Det)
    (hD : ∀ t k, disq (L t) k = dstate k (D t))
    (hrun : ∀ t t', t ≤ t' → ∃ ds, D t' = run (D t) ds ∧ ∀ d ∈ ds, d ∈ D t)
    (B tq s t : Nat) (c : Chain) (g : Bool) (x : Link) (hx : x ∈ c) (k : Kid)
    (hk : k ∈ principals x) (hq : dstate k (D tq) = true)
    (ht : tq + B ≤ t) : ¬ Allow L B s t c g := by
  intro ⟨hf, ⟨_, hdis⟩, _⟩
  have hs : tq ≤ s := by omega
  obtain ⟨ds, hds, hold⟩ := hrun tq s hs
  have h2 := replayed_history_never_lifts k (D tq) ds hold hq
  have := hdis x hx k hk
  rw [hD, hds, h2] at this
  exact Bool.noConfusion this

/-- Not vacuous: a constant determination log with key 11 disqualified, its plain log, and
the one-link chain `[⟨1, 10, 11⟩]` (key 11 is its subject) satisfy every hypothesis. The
reader is fresh (`s = t`), so the refusal comes from the disqualification, not from
staleness. -/
theorem witness_replay_gated :
    ¬ Allow (fun _ => toLog [⟨11, 1, true⟩]) 5 7 7 [⟨1, 10, 11⟩] true :=
  replayed_history_no_allow_after_bound (fun _ => toLog [⟨11, 1, true⟩])
    (fun _ => [⟨11, 1, true⟩]) (fun _ k => disq_toLog k _)
    (fun _ _ _ => ⟨[], rfl, fun _ h => by cases h⟩) 5 0 7 7 [⟨1, 10, 11⟩] true ⟨1, 10, 11⟩
    (List.mem_singleton_self _) 11 (by simp [principals]) (by decide) (by omega)

/-! The clock bound on the sequence (RV2-1). `stepB c skew` is the gate of
`RevocationLog::attest_at` at trusted time `c`: a determination is taken only if it is newer
than the last one about its key AND its sequence is at most `c + skew`. -/

def stepB (c skew : Nat) (log : List Det) (d : Det) : List Det :=
  if lastSeq d.k log < d.q ∧ d.q ≤ c + skew then log ++ [d] else log

/-- A record beyond the bound changes nothing (in particular not the sequence). -/
theorem stepB_far_future_noop (c skew : Nat) (log : List Det) (d : Det)
    (h : c + skew < d.q) : stepB c skew log d = log := by
  unfold stepB
  simp only [show ¬ (lastSeq d.k log < d.q ∧ d.q ≤ c + skew) by omega, ite_false]

/-- Under a clock that never goes back, every key's sequence stays within the bound. -/
theorem stepB_bounded (c c' skew : Nat) (log : List Det) (d : Det)
    (hb : ∀ k, lastSeq k log ≤ c + skew) (hc : c ≤ c') :
    ∀ k, lastSeq k (stepB c' skew log d) ≤ c' + skew := by
  intro k
  unfold stepB
  by_cases h : lastSeq d.k log < d.q ∧ d.q ≤ c' + skew
  · simp only [h, and_self, ite_true, lastSeq_append, lastSeq]
    have := hb k
    have : seqOf k d ≤ c' + skew := by
      unfold seqOf; split <;> omega
    omega
  · simp only [h, ite_false]
    have := hb k
    omega

/-- No key is immune: once the clock has moved past `c`, a disqualification at the edge of
the bound is accepted, whatever was accepted before under the bound. -/
theorem never_immune (c c' skew : Nat) (log : List Det) (k : Kid)
    (hb : ∀ k, lastSeq k log ≤ c + skew) (hc : c < c') :
    dstate k (stepB c' skew log ⟨k, c' + skew, true⟩) = true := by
  have := hb k
  unfold stepB
  simp only [show lastSeq k log < c' + skew ∧ c' + skew ≤ c' + skew by omega, and_self,
    ite_true, dstate_snoc, ite_true]

/-! The clocked gate connected to `Allow` (review round 3). `runB skew` feeds a stream of
(trusted clock, determination) pairs through `stepB`, the gate the registry applies
(`RevocationRegistry::attest`/`ingest`, `RevocationLog::attest_at`). -/

def runB (skew : Nat) (log : List Det) (ds : List (Nat × Det)) : List Det :=
  ds.foldl (fun l p => stepB p.1 skew l p.2) log

theorem stepB_cases (c skew : Nat) (a : List Det) (d : Det) :
    stepB c skew a d = a ∨ (lastSeq d.k a < d.q ∧ stepB c skew a d = a ++ [d]) := by
  unfold stepB
  by_cases h : lastSeq d.k a < d.q ∧ d.q ≤ c + skew
  · exact Or.inr ⟨h.1, by simp [h]⟩
  · exact Or.inl (by simp [h])

/-- `lift_needs_newer` for the clocked gate: lifting a disqualification needs a newer
reinstatement in the stream. -/
theorem lift_needs_newer_B (k : Kid) (skew : Nat) (ds : List (Nat × Det)) :
    ∀ a, dstate k a = true → dstate k (runB skew a ds) = false →
      ∃ p ∈ ds, p.2.k = k ∧ p.2.on = false ∧ lastSeq k a < p.2.q := by
  induction ds with
  | nil => intro a h1 h2; simp [runB] at h2; rw [h1] at h2; cases h2
  | cons p ds ih =>
    intro a h1 h2
    have h2' : dstate k (runB skew (stepB p.1 skew a p.2) ds) = false := h2
    rcases stepB_cases p.1 skew a p.2 with hs | ⟨hacc, hs⟩
    · rw [hs] at h2'
      obtain ⟨e, he, hek, heon, heq⟩ := ih a h1 h2'
      exact ⟨e, List.mem_cons_of_mem _ he, hek, heon, heq⟩
    · rw [hs] at h2'
      by_cases hk : p.2.k = k
      · cases hon : p.2.on
        · exact ⟨p, List.mem_cons_self .., hk, hon, hk ▸ hacc⟩
        · have h1' : dstate k (a ++ [p.2]) = true := by rw [dstate_snoc]; simp [hk, hon]
          obtain ⟨e, he, hek, heon, heq⟩ := ih _ h1' h2'
          refine ⟨e, List.mem_cons_of_mem _ he, hek, heon, ?_⟩
          rw [lastSeq_append] at heq; omega
      · have h1' : dstate k (a ++ [p.2]) = true := by rw [dstate_snoc]; simp [hk, h1]
        obtain ⟨e, he, hek, heon, heq⟩ := ih _ h1' h2'
        refine ⟨e, List.mem_cons_of_mem _ he, hek, heon, ?_⟩
        rw [lastSeq_append] at heq; omega

/-- The time-bound `Allow` result for the clocked gate: a key disqualified at `tq` gets no
ALLOW from `tq + B` on, unless a newer reinstatement passed the gate. -/
theorem disqualified_no_allow_after_bound_clocked (L : Nat → Log) (D : Nat → List Det)
    (skew : Nat) (hD : ∀ t k, disq (L t) k = dstate k (D t))
    (hrun : ∀ t t', t ≤ t' → ∃ ds, D t' = runB skew (D t) ds)
    (B tq s t : Nat) (c : Chain) (g : Bool) (x : Link) (hx : x ∈ c) (k : Kid)
    (hk : k ∈ principals x) (hq : dstate k (D tq) = true)
    (hnr : ∀ t' ds, tq ≤ t' → D t' = runB skew (D tq) ds →
      ¬ ∃ p ∈ ds, p.2.k = k ∧ p.2.on = false ∧ lastSeq k (D tq) < p.2.q)
    (ht : tq + B ≤ t) : ¬ Allow L B s t c g := by
  intro ⟨hf, ⟨_, hdis⟩, _⟩
  have hs : tq ≤ s := by omega
  obtain ⟨ds, hds⟩ := hrun tq s hs
  have h2 : dstate k (D s) = true := by
    rw [hds]
    cases h : dstate k (runB skew (D tq) ds)
    · exact absurd (lift_needs_newer_B k skew ds (D tq) hq h) (hnr s ds hs hds)
    · rfl
  have := hdis x hx k hk
  rw [hD, h2] at this
  exact Bool.noConfusion this

/-- One step under any clock `c' ≤ C` keeps every sequence within `C + skew`. -/
theorem stepB_bounded_le (C c' skew : Nat) (log : List Det) (d : Det)
    (hb : ∀ k, lastSeq k log ≤ C + skew) (hc : c' ≤ C) :
    ∀ k, lastSeq k (stepB c' skew log d) ≤ C + skew := by
  intro k
  unfold stepB
  by_cases h : lastSeq d.k log < d.q ∧ d.q ≤ c' + skew
  · simp only [h, and_self, ite_true, lastSeq_append, lastSeq]
    have := hb k
    have : seqOf k d ≤ C + skew := by
      unfold seqOf; split <;> omega
    omega
  · simp only [h, ite_false]
    exact hb k

/-- Any history fed through the clocked gate with every clock at most `C` keeps every
sequence within `C + skew`. -/
theorem runB_bounded (C skew : Nat) (ds : List (Nat × Det)) :
    ∀ a, (∀ k, lastSeq k a ≤ C + skew) → (∀ p ∈ ds, p.1 ≤ C) →
      ∀ k, lastSeq k (runB skew a ds) ≤ C + skew := by
  induction ds with
  | nil => intro a hb _ k; exact hb k
  | cons p ds ih =>
    intro a hb hc k
    have hp := hc p (List.mem_cons_self ..)
    have hrest : ∀ q ∈ ds, q.1 ≤ C := fun q hq => hc q (List.mem_cons_of_mem _ hq)
    exact ih (stepB p.1 skew a p.2) (stepB_bounded_le C p.1 skew a p.2 hb hp) hrest k

/-- No key is immune, in `Allow` form: whatever was fed through the clocked gate from the
empty log with clocks at most `C`, once the clock is past `C` a disqualification at the edge
of the bound is accepted, and a reader whose log has that state allows no chain in which the
key is a principal. -/
theorem never_immune_no_allow (L : Nat → Log) (skew C c' : Nat) (ds : List (Nat × Det))
    (hc : ∀ p ∈ ds, p.1 ≤ C) (hC : C < c') (k : Kid)
    (B s t : Nat) (ch : Chain) (g : Bool) (x : Link) (hx : x ∈ ch) (hk : k ∈ principals x)
    (hL : ∀ k', disq (L s) k' =
      dstate k' (stepB c' skew (runB skew [] ds) ⟨k, c' + skew, true⟩)) :
    ¬ Allow L B s t ch g := by
  intro ⟨_, ⟨_, hdis⟩, _⟩
  have hb := runB_bounded C skew ds [] (fun _ => by simp [lastSeq]) hc
  have := hdis x hx k hk
  rw [hL, never_immune C c' skew _ k hb hC] at this
  exact Bool.noConfusion this

/-! Holder-only acceptance. -/

/-- Whether `signer` may revoke link `i` of `c`: it issued link `i` or a link above it. -/
def mayRevoke (c : Chain) (i : Nat) (signer : Kid) : Bool :=
  (c.take (i + 1)).any (fun l => l.issuer = signer)

/-- The acceptance function: the only inputs are the chain, the target and the signer. In
particular nothing from the delegate (it has no veto). -/
def acceptHolder (c : Chain) (i : Nat) (signer : Kid) : Option Rec :=
  match c[i]? with
  | some l => if mayRevoke c i signer then some (Rec.revoke l.id) else none
  | none => none

theorem holder_accept_iff (c : Chain) (i : Nat) (signer : Kid) (l : Link)
    (hl : c[i]? = some l) :
    acceptHolder c i signer = some (Rec.revoke l.id) ↔
      ∃ j, j ≤ i ∧ ∃ lj, c[j]? = some lj ∧ lj.issuer = signer := by
  unfold acceptHolder mayRevoke
  rw [hl]
  constructor
  · intro h
    by_cases hm : (c.take (i + 1)).any (fun l => l.issuer = signer) = true
    · rw [List.any_eq_true] at hm
      obtain ⟨lj, hmem, heq⟩ := hm
      obtain ⟨j, hj, hget⟩ := List.getElem_of_mem hmem
      refine ⟨j, ?_, lj, ?_, by simpa using heq⟩
      · rw [List.length_take] at hj
        omega
      · rw [List.getElem_take] at hget
        exact hget ▸ List.getElem?_eq_getElem _
    · simp [hm] at h
  · intro ⟨j, hj, lj, hget, heq⟩
    have hm : (c.take (i + 1)).any (fun l => l.issuer = signer) = true := by
      rw [List.any_eq_true]
      refine ⟨lj, ?_, by simp [heq]⟩
      rw [List.mem_iff_getElem?]
      refine ⟨j, ?_⟩
      rw [List.getElem?_take]
      simp [show j < i + 1 by omega, hget]
    simp [hm]

/-- A key that issued no link at or above the target (the delegate of the target, any of its
descendants, an operator, a bystander) is refused. -/
theorem bystander_cannot_revoke (c : Chain) (i : Nat) (signer : Kid)
    (h : ∀ j, j ≤ i → ∀ lj, c[j]? = some lj → lj.issuer ≠ signer) :
    acceptHolder c i signer = none := by
  unfold acceptHolder
  cases hl : c[i]? with
  | none => rfl
  | some l =>
    have hm : mayRevoke c i signer = false := by
      unfold mayRevoke
      rw [Bool.eq_false_iff]
      intro hany
      rw [List.any_eq_true] at hany
      obtain ⟨lj, hmem, heq⟩ := hany
      obtain ⟨j, hj, hget⟩ := List.getElem_of_mem hmem
      rw [List.length_take] at hj
      rw [List.getElem_take] at hget
      exact h j (by omega) lj (hget ▸ List.getElem?_eq_getElem _) (by simpa using heq)
    simp [hm]

/-- In a well-formed chain the issuer of link `j+1` is the subject of link `j`. The delegate
of link `i` (its subject) issues only link `i+1`; if it issued nothing at or above `i`, its
revocation of link `i` is refused. -/
theorem delegate_cannot_revoke_upward (c : Chain) (i : Nat) (l : Link) (_hl : c[i]? = some l)
    (h : ∀ j, j ≤ i → ∀ lj, c[j]? = some lj → lj.issuer ≠ l.subject) :
    acceptHolder c i l.subject = none :=
  bystander_cannot_revoke c i l.subject h

/-- Witness that the model is not vacuous: a chain that is allowed, and the same chain
refused after its middle link is revoked. -/
def w : Chain := [⟨1, 10, 11⟩, ⟨2, 11, 12⟩, ⟨3, 12, 99⟩]

theorem witness_ok : ChainOk [] w := by
  refine ⟨?_, ?_⟩
  · intro l _ h; cases h
  · intro l _ k _; rfl

theorem witness_revoked : ¬ ChainOk [Rec.revoke 2] w :=
  cascade_covers_descendants _ [⟨1, 10, 11⟩, ⟨2, 11, 12⟩] w ⟨2, 11, 12⟩
    (by simp) (List.mem_singleton_self _) ⟨[⟨3, 12, 99⟩], rfl⟩

theorem witness_holder : acceptHolder w 1 11 = some (Rec.revoke 2) := by decide

theorem witness_delegate_refused : acceptHolder w 1 12 = none := by decide

/-- `revocation_future_only` is not vacuous: its hypotheses hold for `w` and `wL`. -/
theorem witness_future_only :
    Allow wL 5 0 3 w true ∧ ∀ s2 t2 g, 1 + 5 ≤ t2 → ¬ Allow wL 5 s2 t2 w g :=
  revocation_future_only wL wL_append_only 5 0 1 3 w ⟨2, 11, 12⟩ (by simp [w])
    witness_ok (by simp [wL, Revoked]) (by omega)

/-! The trusted clock itself (review round 4, RV4-1). The theorems above take the clocks as
given and need them bounded (`runB_bounded`: every clock at most `C`). `raiseR` is the rule
`RevocationRegistry::{judge_time, raise}` applies to a holder or anchor revocation: a `now`
is taken only if it is at most `min (hw + elapsed) wall + skew` (relative bound and absolute
wall-clock anchor), and the high-water mark `hw` moves only when a record was APPENDED. -/

structure Tick where
  wall : Nat
  elapsed : Nat
  now : Nat
  appended : Bool

def raiseR (skew : Nat) (hw : Nat) (t : Tick) : Nat :=
  if t.appended = true ∧ t.now ≤ min (hw + t.elapsed) t.wall + skew then max hw t.now else hw

def runR (skew : Nat) (hw : Nat) (ts : List Tick) : Nat :=
  ts.foldl (raiseR skew) hw

/-- A replay (`AlreadyInEffect`, nothing appended) never moves the mark. -/
theorem raiseR_replay_noop (skew hw : Nat) (t : Tick) (h : t.appended = false) :
    raiseR skew hw t = hw := by
  unfold raiseR
  simp [h]

/-- One step keeps the mark within `W + skew` when the wall clock read at most `W`. -/
theorem raiseR_le (skew W hw : Nat) (t : Tick) (hb : hw ≤ W + skew) (hw' : t.wall ≤ W) :
    raiseR skew hw t ≤ W + skew := by
  unfold raiseR
  by_cases h : t.appended = true ∧ t.now ≤ min (hw + t.elapsed) t.wall + skew
  · simp only [h, and_self, ite_true]
    have h2 := h.2
    have : min (hw + t.elapsed) t.wall ≤ t.wall := Nat.min_le_right _ _
    exact Nat.max_le.mpr ⟨hb, by omega⟩
  · simp only [h, ite_false]
    exact hb

/-- No sequence of accepted calls, distinct or replayed, moves the trusted clock past the
wall clock plus the skew (RV4-1). With `runB_bounded` at `C = W + skew`, every sequence the
clocked gate takes under these clocks stays within `W + 2 * skew`. -/
theorem runR_bounded (skew W : Nat) (ts : List Tick) :
    ∀ hw, hw ≤ W + skew → (∀ t ∈ ts, t.wall ≤ W) → runR skew hw ts ≤ W + skew := by
  induction ts with
  | nil => intro hw hb _; exact hb
  | cons t ts ih =>
    intro hw hb hwall
    exact ih (raiseR skew hw t) (raiseR_le skew W hw t hb (hwall t (List.mem_cons_self ..)))
      (fun q hq => hwall q (List.mem_cons_of_mem _ hq))

/-- Without the absolute anchor (the round-3 rule, relative bound only), replays walk the
clock: the bound is not vacuous. Two appended ticks each within `hw + skew` move a mark of
0 to `2 * skew`, past `wall + skew` for a wall clock of 0. -/
def raiseRel (skew : Nat) (hw : Nat) (t : Tick) : Nat :=
  if t.now ≤ hw + t.elapsed + skew then max hw t.now else hw

theorem witness_relative_walks :
    [⟨0, 0, 5, false⟩, ⟨0, 0, 10, false⟩].foldl (raiseRel 5) 0 = 10 ∧
    runR 5 0 [⟨0, 0, 5, true⟩, ⟨0, 0, 10, true⟩] = 5 := by
  decide

end Revocation

#print axioms Revocation.revoked_no_allow_after_bound
#print axioms Revocation.disqualified_no_allow_after_bound
#print axioms Revocation.cascade_covers_descendants
#print axioms Revocation.disqualify_cascades
#print axioms Revocation.revocation_irrevocable
#print axioms Revocation.reinstate_never_revives
#print axioms Revocation.holder_accept_iff
#print axioms Revocation.bystander_cannot_revoke
#print axioms Revocation.delegate_cannot_revoke_upward
#print axioms Revocation.revocation_future_only
#print axioms Revocation.stale_refuses
#print axioms Revocation.witness_ok
#print axioms Revocation.witness_revoked
#print axioms Revocation.witness_holder
#print axioms Revocation.witness_delegate_refused
#print axioms Revocation.witness_future_only
#print axioms Revocation.replay_is_noop
#print axioms Revocation.lift_needs_newer
#print axioms Revocation.replayed_history_never_lifts
#print axioms Revocation.disqualified_no_allow_after_bound_seq
#print axioms Revocation.witness_seq_replay
#print axioms Revocation.witness_seq_newer
#print axioms Revocation.disq_toLog
#print axioms Revocation.disqualified_no_allow_after_bound_gated
#print axioms Revocation.replayed_history_no_allow_after_bound
#print axioms Revocation.witness_replay_gated
#print axioms Revocation.stepB_far_future_noop
#print axioms Revocation.stepB_bounded
#print axioms Revocation.never_immune
#print axioms Revocation.lift_needs_newer_B
#print axioms Revocation.disqualified_no_allow_after_bound_clocked
#print axioms Revocation.runB_bounded
#print axioms Revocation.never_immune_no_allow
#print axioms Revocation.raiseR_replay_noop
#print axioms Revocation.raiseR_le
#print axioms Revocation.runR_bounded
#print axioms Revocation.witness_relative_walks
