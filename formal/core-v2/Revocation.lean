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
  * `cascade_covers_descendants`, `disqualify_cascades`: revoking a link (disqualifying a
    key) refuses every descendant chain;
  * `revocation_irrevocable`, `reinstate_never_revives`: no record appended later lifts a
    revocation (only a k-of-n reinstatement lifts a disqualification, E37);
  * `holder_accept_iff`, `delegate_cannot_revoke_upward`, `bystander_cannot_revoke`: a
    revocation of link `i` is accepted exactly when its signer issued link `i` or a link
    above it; the acceptance takes no input from the delegate, so it cannot block it;
  * `revocation_future_only`: appending records never changes what an earlier log decided
    (past decisions and their audit entries stand);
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

/-- Past decisions stand: what a log decided is not changed by later appends being made
elsewhere; a decision taken on `log` is a function of `log` alone. -/
theorem revocation_future_only (L : Nat → Log) (B s t : Nat) (c : Chain) (g : Bool)
    (h : Allow L B s t c g) (L' : Nat → Log) (hs : L' s = L s) : Allow L' B s t c g := by
  obtain ⟨hf, hok, hg⟩ := h
  exact ⟨hf, hs ▸ hok, hg⟩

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
