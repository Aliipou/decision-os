/-
Lean 4 model of workstream E (audit) of Decision OS: `design/audit-wal.md`, code in
`crates/dos-audit` (`wal.rs`, `remedy.rs`, `judge.rs`, `merkle.rs`, `payload.rs`) and the
write-ahead order of `crates/dos-pep/src/lib.rs::execute`. Core Lean only, no Mathlib.

Formal Core v2 (`formal/core-v2/CoreV2.lean`) has no trace model (it is the decision
function), so this file gives one, standalone (each file is checked on its own).

Part 1, write-ahead. A run is the list of observable events of a sequence of PEP calls. The
sink's answer to the intent append is `ok` or a failure (disk full, read-only log, failed
fsync); the spend may fail. A crash (kill -9, power loss) at any point leaves a prefix of the
run. `WA t` says: every `effect r` in `t` comes after an `intent r` (the intent entry was
durable before the effect was released).
  * `run_wa`: every run keeps the rule;
  * `wa_prefix`, `crash_keeps_wa`: every prefix keeps it, so a crash at any point does too;
  * `failed_append_no_effect`: an intent append that fails (full, read-only, sync) releases no
    effect;
  * `witness_effect_first_breaks_wa`: the opposite order breaks the rule (not vacuous).

Part 2, append-only remedies: `appendE_prefix` (appending never changes an existing entry),
`reversal_links_backward` (a reversal or remedy names an earlier entry, and appending keeps
that true for the whole log).

Part 3, victim-only closure. Signatures are modelled as the identity of the signer
(unforgeability is assumed, not proved): a close entry closes an incident only if signed by
the incident's victim. `operator_cannot_close`: any extension of the log whose close entries
are all signed by someone else than the victim leaves the incident's status unchanged.

Part 4, UNKNOWN is DEFER: `gate_unknown_defers`, `gate_allow_needs_holds`,
`gate_deny_needs_holds`, `redacted_payload_defers` (a payload that is gone gives UNKNOWN, so
DEFER, whatever the question).

Part 5, Merkle inclusion. Digests are a free term algebra (collision resistance assumed, as
the injectivity of constructors): `inclusion_sound` (if an audit path from a leaf reaches the
root, the leaf is in the tree), `inclusion_complete` (every leaf of a tree has such a path).

Not modelled: SHA-256 and Ed25519 themselves, file-system semantics of fsync, concurrency
(the sink's lock serialises appends), the RFC 9162 index arithmetic (tested exhaustively in
`merkle.rs` for trees up to 33 leaves).
-/

namespace AuditWal

/-! ### Part 1: write-ahead -/

inductive Ev
  | intent (r : Nat)
  | effect (r : Nat)
  | outcome (r : Nat)
  | refused (r : Nat)
  deriving DecidableEq, Repr

inductive Append
  | ok | full | readOnly | syncFailed
  deriving DecidableEq, Repr

structure Req where
  id : Nat
  intentAppend : Append
  spendOk : Bool

/-- `Pep::execute`: append the intent; on failure refuse; else spend; on success release the
    effect, then append the outcome. -/
def pep (q : Req) : List Ev :=
  match q.intentAppend with
  | .ok => if q.spendOk then [.intent q.id, .effect q.id, .outcome q.id]
           else [.intent q.id, .outcome q.id]
  | _ => [.refused q.id]

def run : List Req → List Ev
  | [] => []
  | q :: qs => pep q ++ run qs

/-- `seen` are the requests whose intent is durable so far. -/
def WAFrom : List Nat → List Ev → Prop
  | _, [] => True
  | seen, .intent r :: t => WAFrom (r :: seen) t
  | seen, .effect r :: t => r ∈ seen ∧ WAFrom seen t
  | seen, _ :: t => WAFrom seen t

/-- Every released effect has an earlier durable intent entry. -/
def WA (t : List Ev) : Prop := WAFrom [] t

theorem waFrom_mono : ∀ (t : List Ev) (s s' : List Nat), (∀ x, x ∈ s → x ∈ s') →
    WAFrom s t → WAFrom s' t
  | [], _, _, _, _ => trivial
  | .intent r :: t, s, s', h, hw => by
      simp only [WAFrom] at hw ⊢
      exact waFrom_mono t (r :: s) (r :: s')
        (fun x hx => by
          cases hx with
          | head => exact List.Mem.head _
          | tail _ hm => exact List.Mem.tail _ (h x hm)) hw
  | .effect r :: t, s, s', h, hw => by
      simp only [WAFrom] at hw ⊢
      exact ⟨h r hw.1, waFrom_mono t s s' h hw.2⟩
  | .outcome _ :: t, s, s', h, hw => by
      simp only [WAFrom] at hw ⊢
      exact waFrom_mono t s s' h hw
  | .refused _ :: t, s, s', h, hw => by
      simp only [WAFrom] at hw ⊢
      exact waFrom_mono t s s' h hw

theorem run_waFrom : ∀ (qs : List Req) (s : List Nat), WAFrom s (run qs)
  | [], _ => trivial
  | q :: qs, s => by
      have ih := fun s' => run_waFrom qs s'
      unfold run pep
      cases hq : q.intentAppend <;> cases hs : q.spendOk <;>
        simp [WAFrom, ih]

theorem run_wa (qs : List Req) : WA (run qs) := run_waFrom qs []

theorem waFrom_take : ∀ (t : List Ev) (s : List Nat) (k : Nat), WAFrom s t → WAFrom s (t.take k)
  | [], _, k, _ => by simp [WAFrom]
  | _ :: _, _, 0, _ => by simp [WAFrom]
  | .intent r :: t, s, k + 1, hw => by
      simp only [List.take, WAFrom] at hw ⊢
      exact waFrom_take t (r :: s) k hw
  | .effect r :: t, s, k + 1, hw => by
      simp only [List.take, WAFrom] at hw ⊢
      exact ⟨hw.1, waFrom_take t s k hw.2⟩
  | .outcome _ :: t, s, k + 1, hw => by
      simp only [List.take, WAFrom] at hw ⊢
      exact waFrom_take t s k hw
  | .refused _ :: t, s, k + 1, hw => by
      simp only [List.take, WAFrom] at hw ⊢
      exact waFrom_take t s k hw

theorem wa_prefix (t : List Ev) (k : Nat) (h : WA t) : WA (t.take k) := waFrom_take t [] k h

/-- A crash after any number of events leaves a trace that keeps the write-ahead rule. -/
theorem crash_keeps_wa (qs : List Req) (k : Nat) : WA ((run qs).take k) :=
  wa_prefix _ k (run_wa qs)

theorem failed_append_no_effect (q : Req) (h : q.intentAppend ≠ .ok) (r : Nat) :
    Ev.effect r ∉ pep q := by
  unfold pep
  cases hq : q.intentAppend with
  | ok => exact absurd hq h
  | full => simp
  | readOnly => simp
  | syncFailed => simp

theorem witness_effect_first_breaks_wa : ¬ WA [.effect 1, .intent 1] := by
  simp [WA, WAFrom]

theorem witness_run_releases : Ev.effect 7 ∈ run [⟨7, .ok, true⟩] := by decide

/-! ### Part 2: append-only, links point backwards -/

structure Entry where
  /-- `reverses` / `remedies` / `incident`: the index of the entry it names, if any. -/
  link : Option Nat

def appendE (log : List Entry) (e : Entry) : List Entry := log ++ [e]

theorem appendE_prefix (log : List Entry) (e : Entry) (i : Nat) (h : i < log.length) :
    (appendE log e)[i]? = log[i]? := by
  simp [appendE, List.getElem?_append_left h]

def LinksBackward (log : List Entry) : Prop :=
  ∀ (i : Nat) (e : Entry), log[i]? = some e → ∀ t, e.link = some t → t < i

theorem reversal_links_backward (log : List Entry) (h : LinksBackward log) (t : Nat)
    (ht : t < log.length) : LinksBackward (appendE log ⟨some t⟩) := by
  unfold LinksBackward at h ⊢
  intro i e hi u hu
  by_cases hlt : i < log.length
  · rw [appendE_prefix log _ i hlt] at hi
    exact h i e hi u hu
  · have hle : log.length ≤ i := Nat.le_of_not_lt hlt
    simp only [appendE, List.getElem?_append_right hle] at hi
    cases hk : i - log.length with
    | zero =>
        rw [hk] at hi
        simp at hi
        subst hi
        simp at hu
        omega
    | succ n =>
        rw [hk] at hi
        simp at hi

/-! ### Part 3: only the victim closes an incident -/

inductive LEnt
  | openI (inc victim : Nat)
  | close (inc signer : Nat)
  | other
  deriving DecidableEq, Repr

def victimOf : List LEnt → Nat → Option Nat
  | [], _ => none
  | .openI i v :: t, inc => if i = inc then some v else victimOf t inc
  | _ :: t, inc => victimOf t inc

/-- Closed iff some close entry for `inc` is signed by the victim the open entry names. -/
def Closed (log : List LEnt) (inc : Nat) : Prop :=
  ∃ s, LEnt.close inc s ∈ log ∧ victimOf log inc = some s

theorem victimOf_append (log ext : List LEnt) (inc v : Nat) (h : victimOf log inc = some v) :
    victimOf (log ++ ext) inc = some v := by
  induction log with
  | nil => simp [victimOf] at h
  | cons e t ih =>
      cases e with
      | openI i w =>
          by_cases hi : i = inc
          · simp [victimOf, hi] at h ⊢
            exact h
          · simp [victimOf, hi] at h ⊢
            exact ih h
      | close _ _ => simp [victimOf] at h ⊢; exact ih h
      | other => simp [victimOf] at h ⊢; exact ih h

/-- Entries the operator can write: anything, but close entries only with its own signature. -/
def OperatorWritten (op : Nat) (ext : List LEnt) : Prop :=
  ∀ i s, LEnt.close i s ∈ ext → s = op

theorem operator_cannot_close (log ext : List LEnt) (inc v op : Nat)
    (hv : victimOf log inc = some v) (hop : op ≠ v) (hw : OperatorWritten op ext) :
    Closed (log ++ ext) inc ↔ Closed log inc := by
  constructor
  · intro ⟨s, hm, hs⟩
    rw [victimOf_append log ext inc v hv] at hs
    cases hs
    rcases List.mem_append.mp hm with h1 | h2
    · exact ⟨v, h1, hv⟩
    · exact absurd (hw inc v h2) (Ne.symm hop)
  · intro ⟨s, hm, hs⟩
    exact ⟨s, List.mem_append.mpr (Or.inl hm), victimOf_append log ext inc s hs⟩

/-! ### Part 4: UNKNOWN is DEFER -/

inductive Verdict
  | allow | limit | contain | defer | deny
  deriving DecidableEq, Repr

inductive Finding
  | holds | doesNotHold | unknown
  deriving DecidableEq, Repr

inductive Use
  | clear | denyRight
  deriving DecidableEq, Repr

/-- `judge::gate`. -/
def gate : Use → Finding → Verdict
  | _, .unknown => .defer
  | .clear, .holds => .allow
  | .clear, .doesNotHold => .defer
  | .denyRight, .holds => .deny
  | .denyRight, .doesNotHold => .allow

theorem gate_unknown_defers (u : Use) : gate u .unknown = .defer := by
  cases u <;> rfl

theorem gate_allow_needs_holds (f : Finding) (h : gate .clear f = .allow) : f = .holds := by
  cases f <;> simp [gate] at h ⊢

theorem gate_deny_needs_holds (f : Finding) (h : gate .denyRight f = .deny) : f = .holds := by
  cases f <;> simp [gate] at h ⊢

theorem gate_never_allows_unknown (u : Use) : gate u .unknown ≠ .allow := by
  cases u <;> simp [gate]

theorem gate_never_denies_unknown (u : Use) : gate u .unknown ≠ .deny := by
  cases u <;> simp [gate]

/-- Payload store: commitment ↦ bytes. Redaction removes the binding. -/
def Store := Nat → Option Nat

def redact (st : Store) (c : Nat) : Store := fun x => if x = c then none else st x

/-- `judge::about_payload`: a question about the payload under `c`. -/
def aboutPayload (st : Store) (c : Nat) (test : Nat → Bool) : Finding :=
  match st c with
  | none => .unknown
  | some b => if test b then .holds else .doesNotHold

theorem redacted_payload_defers (st : Store) (c : Nat) (test : Nat → Bool) (u : Use) :
    gate u (aboutPayload (redact st c) c test) = .defer := by
  simp [aboutPayload, redact, gate_unknown_defers]

/-- Redaction never touches another payload. -/
theorem redact_other (st : Store) (c d : Nat) (h : d ≠ c) : redact st c d = st d := by
  simp [redact, h]

/-! ### Part 5: Merkle inclusion over a free digest algebra -/

inductive D
  | leaf (x : Nat)
  | node (l r : D)
  deriving DecidableEq, Repr

/-- One step of an audit path: the sibling is on the left or on the right. -/
inductive Step
  | sibL (s : D)
  | sibR (s : D)

def climb : D → List Step → D
  | h, [] => h
  | h, .sibL s :: p => climb (.node s h) p
  | h, .sibR s :: p => climb (.node h s) p

inductive Sub : D → D → Prop
  | refl (d : D) : Sub d d
  | inL {d l : D} (r : D) : Sub d l → Sub d (.node l r)
  | inR {d r : D} (l : D) : Sub d r → Sub d (.node l r)

theorem sub_trans {a b c : D} (h1 : Sub a b) (h2 : Sub b c) : Sub a c := by
  induction h2 with
  | refl => exact h1
  | inL r _ ih => exact Sub.inL r ih
  | inR l _ ih => exact Sub.inR l ih

theorem sub_climb : ∀ (h : D) (p : List Step), Sub h (climb h p)
  | h, [] => Sub.refl h
  | h, .sibL s :: p => sub_trans (Sub.inR s (Sub.refl h)) (sub_climb (.node s h) p)
  | h, .sibR s :: p => sub_trans (Sub.inL s (Sub.refl h)) (sub_climb (.node h s) p)

/-- An audit path that reaches the root places the leaf in the tree. -/
theorem inclusion_sound (x : Nat) (p : List Step) (root : D) (h : climb (.leaf x) p = root) :
    Sub (.leaf x) root := h ▸ sub_climb (.leaf x) p

/-- Every subterm has an audit path to the root. -/
theorem inclusion_complete {d root : D} (h : Sub d root) : ∃ p, climb d p = root := by
  induction h with
  | refl => exact ⟨[], rfl⟩
  | inL r _ ih =>
      obtain ⟨p, hp⟩ := ih
      exact ⟨p ++ [.sibR r], by rw [climb_append, hp]; rfl⟩
  | inR l _ ih =>
      obtain ⟨p, hp⟩ := ih
      exact ⟨p ++ [.sibL l], by rw [climb_append, hp]; rfl⟩
where
  climb_append : ∀ (h : D) (p q : List Step), climb h (p ++ q) = climb (climb h p) q
    | _, [], _ => rfl
    | h, .sibL s :: p, q => climb_append (.node s h) p q
    | h, .sibR s :: p, q => climb_append (.node h s) p q

end AuditWal
