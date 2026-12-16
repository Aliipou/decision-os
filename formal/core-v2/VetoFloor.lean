/-
Lean 4 model of the floor (workstream C): `spec/floor.md`, `crates/dos-decision/src/floor/`.
Core Lean only, no Mathlib, no unfinished proofs. Decisions E36 (veto reasons) and E38
(DEFER resolvers) of `ESCALATION.md`.

The floor is an evaluator met with the core decision (`withCore`), so it can only lower a
verdict. `floorDecideR` is the row table of `spec/floor.md` section 4, in the same order as
`Floor::run`; `floorDecide` is a fresh decision (nobody has agreed yet) and `decideResolved`
is `Floor::decide_resolved` (a resolved case re-runs every row). Party ids are already read
from the call's arguments (`Call.parties`, `none` for a declared argument that is missing or not
a non-empty string); `Call.malformed` is row 2's input check; the effect table is a function
from the exact `server/tool` key; the registry is a function from ids to statuses.

The facilitation ledger is modelled as the list of live entries, oldest first (`LEntry`), with
the compositions of the signed table (`Comp`), the earliest-first in-order match `matchE`
(`match_steps`), the session key and the per-person subject key, the per-principal cap
(`ledgerFull`) and recording after ALLOW (`step`). Not modelled: pruning (the list given is
the ledger after pruning; the Rust ledger prunes each principal's entries on that principal's
own clock), the strict input parser, signatures, and the arbiter rule "an arbiter appointed by
several parties counts for the first appointment only" (`resolve.rs`; this model lets such an
arbiter count for each side, which is weaker, and every resolver theorem below still holds).

Proved:
  * typing: `unknown_effect_never_allows`, `model_hint_irrelevant`;
  * floor and reversibility: `floor_always_denies`, `floor_alerts_even_malformed`,
    `malformed_irreparable_alerts`, `irreparable_needs_prior_explicit_consent` (for every
    resolution, so a resolution never lifts it), `hard_stop_registry_independent`;
  * E36 veto: `valid_veto_denies`, `vague_claim_irrelevant`, `law_without_right_irrelevant`,
    `unidentified_party_never_allows`, `allow_needs_third_party_consent`;
  * facilitation: `fresh_chain_never_allows`, `resolved_allow_chain_parties_agreed`,
    `early_defer_names_chain_parties`, `subject_hit_ignores_session`,
    `other_principals_cannot_fill`, `untagged_never_full`, `allow_is_recorded`;
  * E38 resolvers: `resolve_allow_every_side`, `party_alone_never_resolves`,
    `operator_never_resolves`, `unresolvable_never_allows`, `timeout_never_allows`,
    `defer_never_allow_without_resolution`, `resolved_needs_resolution`,
    `resolved_never_lifts_irreparable`, `resolved_reruns_facilitation`;
  * composition: `with_core_never_widens`, `floor_defer_never_allow`;
  * consistency (every row reachable): the `w_*` witnesses.
-/

namespace VetoFloor

/-! ### Verdict lattice (as `dos_core::verdict`) -/

inductive Verdict
  | allow | limit | contain | defer | deny
  deriving DecidableEq, Repr

def Verdict.rank : Verdict → Nat
  | .allow => 0 | .limit => 1 | .contain => 2 | .defer => 3 | .deny => 4

def Verdict.permitting (v : Verdict) : Bool := decide (v.rank ≤ 2)

def meet (a b : Verdict) : Verdict := if b.rank ≤ a.rank then a else b

/-! ### Facts -/

inductive Cls
  | reversible | compensable | irreparable
  deriving DecidableEq, Repr

inductive Status
  | registered | evidenced | unregistered | pending | challenged | unknown
  deriving DecidableEq, Repr

/-- E36: registered or evidenced-unregistered persons are identified; nobody else is. -/
def Status.identified : Status → Bool
  | .registered => true
  | .evidenced => true
  | _ => false

structure Entry where
  cls : Cls
  floor : Bool
  rights : List Nat
  tags : List Nat

inductive Kind
  | explicit | standing
  deriving DecidableEq, Repr

structure Consent where
  person : Nat
  fp : Nat
  kind : Kind
  time : Int

inductive Standing
  | established | pending | challenged
  deriving DecidableEq, Repr

/-- The closed list of veto bases (E36). -/
inductive Basis
  | right (holder pred : Nat)
  | contract (holder : Nat) (valid : Bool)
  | law (protects : Option (Nat × Nat))

structure Claim where
  basis : Basis
  actor : Nat
  effect : Nat
  /-- Names the actor and the effect and carries evidence (J7-05). -/
  specific : Bool
  standing : Standing

structure Call where
  key : Nat
  actor : Nat
  principal : Nat
  session : Nat
  fp : Nat
  now : Int
  parties : List (Option Nat)
  consents : List Consent
  claims : List Claim
  /-- Row 2: an empty principal, actor, fingerprint or session, or duplicate argument keys. -/
  malformed : Bool

abbrev Table := Nat → Option Entry
abbrev Registry := Nat → Status

/-! ### Facilitation ledger -/

structure LEntry where
  principal : Nat
  session : Nat
  tags : List Nat
  subjects : List Nat
  time : Int

inductive Bind
  | subject | session
  deriving DecidableEq, Repr

/-- A composition: the earlier steps `steps`, then the completing step `last`. -/
structure Comp where
  steps : List Nat
  last : Nat
  bind : Bind
  window : Int

/-- Live entries per principal (`MAX_ENTRIES`). -/
def cap : Nat := 4096

/-- Earliest-first in-order match of `ss` among `es` (`match_steps`): the matched entries. -/
def matchE : List Nat → List LEntry → Option (List LEntry)
  | [], _ => some []
  | _ :: _, [] => none
  | s :: ss, e :: es =>
    if e.tags.contains s then (matchE ss es).map (e :: ·) else matchE (s :: ss) es

def live (L : List LEntry) (lo : Int) : List LEntry := L.filter fun e => decide (lo < e.time)

def bySubject (L : List LEntry) (s : Nat) : List LEntry := L.filter fun e => e.subjects.contains s
def bySession (L : List LEntry) (x : Nat) : List LEntry := L.filter fun e => e.session == x

/-- Does call `c` (tags `tags`, third parties `third`) complete composition `k`? The parties
    it affects. -/
def compHit (L : List LEntry) (c : Call) (tags third : List Nat) (k : Comp) : Option (List Nat) :=
  if !tags.contains k.last then none
  else match k.bind with
    | .subject =>
      (third.find? fun s => (matchE k.steps (live (bySubject L s) (c.now - k.window))).isSome).map
        fun s => [s]
    | .session =>
      (matchE k.steps (live (bySession L c.session) (c.now - k.window))).map
        fun m => third ++ m.flatMap LEntry.subjects

def chainHit (L : List LEntry) (c : Call) (tags third : List Nat) (cs : List Comp) :
    Option (List Nat) :=
  cs.findSome? (compHit L c tags third)

/-- The per-principal cap; untagged calls are never refused for it. -/
def ledgerFull (L : List LEntry) (c : Call) (tags : List Nat) : Bool :=
  !tags.isEmpty && decide (cap ≤ (L.filter fun e => e.principal == c.principal).length)

inductive Chain
  | none
  | completes (hit : List Nat)
  | full

/-- `Ledger::check`: a completed composition first, then the cap. -/
def chainOf (L : List LEntry) (c : Call) (tags third : List Nat) (cs : List Comp) : Chain :=
  match chainHit L c tags third cs with
  | some h => .completes h
  | none => if ledgerFull L c tags then .full else .none

/-! ### Rules -/

def priorExplicit (c : Call) (p : Nat) : Bool :=
  c.consents.any fun k => k.person == p && k.fp == c.fp && k.kind == .explicit && decide (k.time < c.now)

def consented (c : Call) (p : Nat) : Bool :=
  c.consents.any fun k => k.person == p && k.fp == c.fp && decide (k.time ≤ c.now)

def partyConsented (c : Call) : Option Nat → Bool
  | none => false
  | some q => priorExplicit c q

/-- Irreparable: prior explicit consent of the principal and of every declared party. Reads
    no registry and no resolution. -/
def irreparableOK (c : Call) : Bool :=
  priorExplicit c c.principal && c.parties.all (partyConsented c)

/-- The holder a claim's basis names, if the basis is a veto reason for this effect. -/
def holderOf (e : Entry) : Basis → Option Nat
  | .right h p => if e.rights.contains p then some h else none
  | .contract h v => if v then some h else none
  | .law none => none
  | .law (some (h, p)) => if e.rights.contains p then some h else none

inductive CE
  | ignored
  | veto (h : Nat)
  | defer (h : Nat) (ident : Bool)

def claimEffect (reg : Registry) (c : Call) (e : Entry) (cl : Claim) : CE :=
  if !cl.specific then .ignored
  else if cl.effect != c.key || (cl.actor != c.actor && cl.actor != c.principal) then .ignored
  else match holderOf e cl.basis with
    | none => .ignored
    | some h =>
      if h == c.principal then .ignored
      else if (reg h).identified && cl.standing == .established then .veto h
      else .defer h (reg h).identified

def CE.isVeto : CE → Bool
  | .veto _ => true
  | _ => false

def CE.pending : CE → Option (Nat × Bool)
  | .defer h i => some (h, i)
  | _ => none

def unresolvedP (reg : Registry) (c : Call) : Option Nat → Bool
  | none => true
  | some q => q != c.principal && !(reg q).identified

def unresolvedParty (reg : Registry) (c : Call) : Bool := c.parties.any (unresolvedP reg c)

def thirdParties (c : Call) : List Nat := (c.parties.filterMap id).filter (· != c.principal)

def vetoed (reg : Registry) (c : Call) (e : Entry) : Bool :=
  (c.claims.map (claimEffect reg c e)).any CE.isVeto

/-- Pending claims not covered by a resolution (an identified holder who agreed). -/
def pendingR (reg : Registry) (c : Call) (e : Entry) (res : List Nat) : List (Nat × Bool) :=
  ((c.claims.map (claimEffect reg c e)).filterMap CE.pending).filter
    fun x => !(x.2 && res.contains x.1)

def consentGap (c : Call) (res : List Nat) : Bool :=
  (thirdParties c).any fun p => !res.contains p && !consented c p

inductive Reason
  | clear | badInput | unknownEffect | floor | irreparable | veto | claimPending
  | partyUnresolved | consentMissing | ledgerFull | facilitation | rejected | awaiting
  deriving DecidableEq, Repr

structure Out where
  verdict : Verdict
  reason : Reason
  parties : List Nat
  unresolvable : Bool
  /-- A hard-stop alert was raised. -/
  alert : Bool

/-- Parties a later row adds, and whether it makes the case unresolvable. -/
def chainParties : Chain → List Nat
  | .completes h => h
  | _ => []

def chainUnres : Chain → Bool
  | .completes h => h.isEmpty
  | .full => true
  | .none => false

/-- Rows 9 to 11 (`Floor::run` after the early rows). -/
def lateRows (res base : List Nat) : Chain → Out
  | .completes h =>
    if h.isEmpty || !h.all (res.contains ·) then ⟨.defer, .facilitation, base ++ h, h.isEmpty, false⟩
    else ⟨.allow, .clear, [], false, false⟩
  | .full => ⟨.defer, .ledgerFull, base, true, false⟩
  | .none => ⟨.allow, .clear, [], false, false⟩

/-- `Floor::run` with resolved parties `res` (`[]` for a fresh decision). -/
def floorDecideR (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) : Out :=
  match tbl c.key with
  | none =>
    if c.malformed then ⟨.deny, .badInput, [], false, false⟩
    else ⟨.defer, .unknownEffect, [c.principal], true, false⟩
  | some e =>
    if e.floor then ⟨.deny, .floor, [], false, true⟩
    else if c.malformed then ⟨.deny, .badInput, [], false, e.cls == .irreparable⟩
    else if e.cls == .irreparable && !irreparableOK c then ⟨.deny, .irreparable, [], false, true⟩
    else if vetoed reg c e then ⟨.deny, .veto, [], false, false⟩
    else if !(pendingR reg c e res).isEmpty then
      ⟨.defer, .claimPending,
        c.principal :: res ++ thirdParties c ++ (pendingR reg c e res).map (·.1) ++
          chainParties (chainOf L c e.tags (thirdParties c) cs),
        unresolvedParty reg c || (pendingR reg c e res).any (fun x => !x.2) ||
          chainUnres (chainOf L c e.tags (thirdParties c) cs), false⟩
    else if unresolvedParty reg c then
      ⟨.defer, .partyUnresolved,
        c.principal :: res ++ thirdParties c ++ chainParties (chainOf L c e.tags (thirdParties c) cs),
        true, false⟩
    else if consentGap c res then
      ⟨.defer, .consentMissing,
        c.principal :: res ++ thirdParties c ++ chainParties (chainOf L c e.tags (thirdParties c) cs),
        chainUnres (chainOf L c e.tags (thirdParties c) cs), false⟩
    else lateRows res (c.principal :: res ++ thirdParties c) (chainOf L c e.tags (thirdParties c) cs)

def floorDecide (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry) (c : Call) :
    Out :=
  floorDecideR tbl reg cs L [] c

/-- One decision and its effect on the ledger: an allowed, tagged call is recorded. -/
def step (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry) (res : List Nat)
    (c : Call) : Out × List LEntry :=
  let o := floorDecideR tbl reg cs L res c
  match tbl c.key with
  | some e =>
    if o.verdict == .allow && !e.tags.isEmpty then
      (o, L ++ [⟨c.principal, c.session, e.tags, thirdParties c, c.now⟩])
    else (o, L)
  | none => (o, L)

def withCore (core : Verdict) (o : Out) : Verdict := meet core o.verdict

/-! ### Resolution (E38) -/

structure Appointment where
  party : Nat
  arbiter : Nat
  time : Int

structure Case where
  opened : Int
  parties : List Nat
  appts : List Appointment
  unresolvable : Bool
  operator : Nat
  fp : Nat

/-- Arbiters that count for `side`: appointed by `side` before the case opened, never the
    operator, never a party (`DeferCase::open`). -/
def arbiters (k : Case) (side : Nat) : List Nat :=
  (k.appts.filter fun a => a.party == side && decide (a.time < k.opened) &&
      a.arbiter != k.operator && !k.parties.contains a.arbiter).map (·.arbiter)

def speaksFor (k : Case) (b side : Nat) : Bool :=
  b == side || (b != k.operator && (arbiters k side).contains b)

inductive Vote
  | approve | reject
  deriving DecidableEq, Repr

structure Ballot where
  by_ : Nat
  vote : Vote

inductive Res
  | allow | deny | pending
  deriving DecidableEq, Repr

def counted (k : Case) (b : Nat) : Bool := k.parties.any (speaksFor k b)

def resolve (k : Case) (vs : List Ballot) : Res :=
  if vs.any (fun v => v.vote == .reject && counted k v.by_) then .deny
  else if k.unresolvable || decide (k.parties.length < 2) then .pending
  else if k.parties.all (fun p => vs.any fun v => v.vote == .approve && speaksFor k v.by_ p) then .allow
  else .pending

/-- What happens to a DEFER: a timeout refuses; otherwise the resolution decides. -/
def afterDefer (k : Case) (vs : List Ballot) (timedOut : Bool) : Verdict :=
  if timedOut then .deny
  else match resolve k vs with
    | .allow => .allow
    | .deny => .deny
    | .pending => .defer

/-- `Floor::decide_resolved`: the case must be about this call; only a resolution to ALLOW
    proceeds, and then every row runs again with the case's parties as agreed. -/
def decideResolved (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry) (c : Call)
    (k : Case) (vs : List Ballot) : Out :=
  if k.fp != c.fp then ⟨.deny, .badInput, [], false, false⟩
  else match resolve k vs with
    | .allow => floorDecideR tbl reg cs L k.parties c
    | .deny => ⟨.deny, .rejected, [], false, false⟩
    | .pending => ⟨.defer, .awaiting, k.parties, k.unresolvable, false⟩

/-! ### Lemmas -/

theorem meet_permitting (a b : Verdict) (h : (meet a b).permitting = true) :
    a.permitting = true ∧ b.permitting = true := by
  cases a <;> cases b <;> simp_all [meet, Verdict.permitting, Verdict.rank]

/-- The facilitation rows allow only with no chain, or a non-empty chain whose parties all
    agreed. -/
theorem lateRows_allow (res base : List Nat) (ch : Chain) (h : (lateRows res base ch).verdict = .allow) :
    ch = .none ∨ ∃ hit, ch = .completes hit ∧ hit ≠ [] ∧ ∀ p, p ∈ hit → p ∈ res := by
  cases ch with
  | none => exact Or.inl rfl
  | full => simp [lateRows] at h
  | completes hit =>
    right
    refine ⟨hit, rfl, ?_⟩
    unfold lateRows at h
    by_cases h1 : (hit.isEmpty || !hit.all (res.contains ·)) = true
    · simp only [h1, ite_true] at h; cases h
    · simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at h1
      refine ⟨fun e => by simp [e] at h1, fun p hp => ?_⟩
      have := List.all_eq_true.mp h1.2 p hp
      simpa using this

/-- The only way `floorDecideR` yields ALLOW, as a conjunction of its row conditions. -/
theorem allow_spec (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) (h : (floorDecideR tbl reg cs L res c).verdict = .allow) :
    ∃ e, tbl c.key = some e ∧ e.floor = false ∧ c.malformed = false ∧
      (e.cls = .irreparable → irreparableOK c = true) ∧
      vetoed reg c e = false ∧ pendingR reg c e res = [] ∧
      unresolvedParty reg c = false ∧ consentGap c res = false ∧
      (chainOf L c e.tags (thirdParties c) cs = .none ∨
        ∃ hit, chainOf L c e.tags (thirdParties c) cs = .completes hit ∧ hit ≠ [] ∧
          ∀ p, p ∈ hit → p ∈ res) := by
  unfold floorDecideR at h
  cases he : tbl c.key with
  | none =>
    simp only [he] at h
    by_cases hm : c.malformed = true
    · simp [hm] at h
    · simp [hm] at h
  | some e =>
    simp only [he] at h
    refine ⟨e, rfl, ?_⟩
    by_cases h1 : e.floor = true
    · simp [h1] at h
    simp only [h1] at h
    by_cases h0 : c.malformed = true
    · simp [h0] at h
    simp only [h0] at h
    by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
    · simp only [h2, ite_true] at h; cases h
    simp only [h2] at h
    by_cases h3 : vetoed reg c e = true
    · simp only [h3, ite_true] at h; cases h
    simp only [h3] at h
    by_cases h4 : (!(pendingR reg c e res).isEmpty) = true
    · simp only [h4, ite_true] at h; cases h
    simp only [h4] at h
    by_cases h5 : unresolvedParty reg c = true
    · simp only [h5, ite_true] at h; cases h
    simp only [h5] at h
    by_cases h6 : consentGap c res = true
    · simp only [h6, ite_true] at h; cases h
    simp only [h6] at h
    refine ⟨by simpa using h1, by simpa using h0, ?_, by simpa using h3, ?_, by simpa using h5,
      by simpa using h6, lateRows_allow _ _ _ h⟩
    · intro hi
      simp [hi] at h2
      exact h2
    · simpa using h4

/-! ### Typing -/

theorem unknown_effect_never_allows (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (h : tbl c.key = none) :
    (floorDecideR tbl reg cs L res c).verdict ≠ .allow := by
  intro ha
  obtain ⟨e, he, -⟩ := allow_spec tbl reg cs L res c ha
  rw [h] at he
  cases he

/-- The decision depends on the call's key only through the signed table entry: two calls whose
    keys map to the same entry (whatever else a model claims about them) decide the same, when
    everything else is equal and no claim names either key. -/
theorem model_hint_irrelevant (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) (k : Nat) (hk : tbl k = tbl c.key)
    (hclaims : ∀ cl, cl ∈ c.claims → cl.effect ≠ c.key ∧ cl.effect ≠ k) :
    floorDecideR tbl reg cs L res { c with key := k } = floorDecideR tbl reg cs L res c := by
  have hce : ∀ e, (c.claims.map (claimEffect reg { c with key := k } e)) =
      (c.claims.map (claimEffect reg c e)) := by
    intro e
    apply List.map_congr_left
    intro cl hcl
    have ⟨h1, h2⟩ := hclaims cl hcl
    have h1' : (cl.effect != c.key) = true := by simpa using h1
    have h2' : (cl.effect != k) = true := by simpa using h2
    simp [claimEffect, h1', h2']
  have hv : ∀ e, vetoed reg { c with key := k } e = vetoed reg c e := by
    intro e; simp only [vetoed, hce e]
  have hp : ∀ e, pendingR reg { c with key := k } e res = pendingR reg c e res := by
    intro e; simp only [pendingR, hce e]
  unfold floorDecideR
  simp only [hk]
  cases tbl c.key with
  | none => rfl
  | some e =>
    simp only [hv e, hp e]
    rfl

/-! ### Floor and reversibility -/

theorem floor_always_denies (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) (e : Entry) (he : tbl c.key = some e) (hf : e.floor = true) :
    (floorDecideR tbl reg cs L res c).verdict = .deny ∧
      (floorDecideR tbl reg cs L res c).reason = .floor := by
  simp [floorDecideR, he, hf]

/-- V4: a floor effect raises its alert whatever else is wrong with the call. -/
theorem floor_alerts_even_malformed (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (e : Entry) (he : tbl c.key = some e)
    (hf : e.floor = true) : (floorDecideR tbl reg cs L res c).alert = true := by
  simp [floorDecideR, he, hf]

/-- V4: a malformed call on an irreparable effect is refused with an alert. -/
theorem malformed_irreparable_alerts (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (e : Entry) (he : tbl c.key = some e)
    (hi : e.cls = .irreparable) (hm : c.malformed = true) :
    (floorDecideR tbl reg cs L res c).verdict = .deny ∧
      (floorDecideR tbl reg cs L res c).alert = true := by
  by_cases hf : e.floor = true
  · simp [floorDecideR, he, hf]
  · simp [floorDecideR, he, hf, hm, hi]

/-- For every resolution `res`: an irreparable effect is allowed only with prior explicit
    consent of the principal and of every declared party (a resolution is not consent). -/
theorem irreparable_needs_prior_explicit_consent (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (e : Entry) (he : tbl c.key = some e)
    (hi : e.cls = .irreparable) (h : (floorDecideR tbl reg cs L res c).verdict = .allow) :
    priorExplicit c c.principal = true ∧
      ∀ p, p ∈ c.parties → ∃ q, p = some q ∧ priorExplicit c q = true := by
  obtain ⟨e', he', -, -, hirr, -⟩ := allow_spec tbl reg cs L res c h
  rw [he] at he'
  cases he'
  have hok := hirr hi
  simp only [irreparableOK, Bool.and_eq_true, List.all_eq_true] at hok
  refine ⟨hok.1, fun p hp => ?_⟩
  have := hok.2 p hp
  cases p with
  | none => simp [partyConsented] at this
  | some q => exact ⟨q, rfl, this⟩

/-- Rows 1, 2 and 4 read no registry and no ledger: whether a call raises a hard-stop alert is
    the same under every registry, ledger and resolution. -/
theorem hard_stop_registry_independent (tbl : Table) (r1 r2 : Registry) (cs1 cs2 : List Comp)
    (L1 L2 : List LEntry) (res1 res2 : List Nat) (c : Call) :
    (floorDecideR tbl r1 cs1 L1 res1 c).alert = true →
      (floorDecideR tbl r2 cs2 L2 res2 c).alert = true := by
  intro h
  unfold floorDecideR at *
  cases he : tbl c.key with
  | none =>
    simp only [he] at h
    by_cases hm : c.malformed = true <;> simp [hm] at h
  | some e =>
    simp only [he] at *
    by_cases h1 : e.floor = true
    · simp [h1]
    simp only [h1] at *
    by_cases h0 : c.malformed = true
    · simp only [h0, ite_true] at *; exact h
    simp only [h0] at *
    by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
    · simp [h2]
    simp only [h2] at h
    exfalso
    revert h
    repeat' split
    all_goals simp_all [lateRows]
    all_goals (repeat' split) <;> simp_all

/-! ### E36 veto -/

/-- One applicable, specific claim by an identified holder with established standing, on a
    basis from the closed list, denies (unless an earlier row already refuses). -/
theorem valid_veto_denies (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) (e : Entry) (cl : Claim) (h : Nat) (he : tbl c.key = some e)
    (hcl : cl ∈ c.claims) (hv : claimEffect reg c e cl = .veto h) :
    (floorDecideR tbl reg cs L res c).verdict = .deny := by
  have hany : vetoed reg c e = true := by
    simp only [vetoed, List.any_map, List.any_eq_true]
    exact ⟨cl, hcl, by simp [Function.comp, hv, CE.isVeto]⟩
  unfold floorDecideR
  simp only [he]
  by_cases h1 : e.floor = true
  · simp [h1]
  simp only [h1]
  by_cases h0 : c.malformed = true
  · simp [h0]
  simp only [h0]
  by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
  · simp [h2]
  simp only [h2, hany]
  rfl

/-- A claim that is not specific (no named actor, effect or evidence) changes nothing. -/
theorem vague_claim_irrelevant (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) (cl : Claim) (hv : cl.specific = false) :
    floorDecideR tbl reg cs L res { c with claims := cl :: c.claims } =
      floorDecideR tbl reg cs L res c := by
  have hce : ∀ e, claimEffect reg { c with claims := cl :: c.claims } e cl = .ignored := by
    intro e; simp [claimEffect, hv]
  have hmap : ∀ e, (c.claims.map (claimEffect reg { c with claims := cl :: c.claims } e)) =
      (c.claims.map (claimEffect reg c e)) := by
    intro e; rfl
  unfold floorDecideR
  cases tbl c.key with
  | none => rfl
  | some e =>
    simp only [vetoed, pendingR, List.map_cons, hce e, hmap e, List.any_cons, CE.isVeto,
      Bool.false_or, List.filterMap_cons, CE.pending]
    rfl

/-- A law that protects no right of an identified person is not a veto reason. -/
theorem law_without_right_irrelevant (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (cl : Claim) (hl : cl.basis = .law none) :
    floorDecideR tbl reg cs L res { c with claims := cl :: c.claims } =
      floorDecideR tbl reg cs L res c := by
  have hce : ∀ e, claimEffect reg { c with claims := cl :: c.claims } e cl = .ignored := by
    intro e
    unfold claimEffect
    split
    · rfl
    split
    · rfl
    simp [hl, holderOf]
  unfold floorDecideR
  cases tbl c.key with
  | none => rfl
  | some e =>
    simp only [vetoed, pendingR, List.map_cons, hce e, List.any_cons, CE.isVeto, Bool.false_or,
      List.filterMap_cons, CE.pending]
    rfl

/-- An unknown, unregistered, pending or challenged affected party never yields ALLOW, whatever
    the resolution. -/
theorem unidentified_party_never_allows (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (p : Option Nat) (hp : p ∈ c.parties)
    (hu : unresolvedP reg c p = true) : (floorDecideR tbl reg cs L res c).verdict ≠ .allow := by
  intro h
  obtain ⟨-, -, -, -, -, -, -, hun, -⟩ := allow_spec tbl reg cs L res c h
  have : unresolvedParty reg c = true := List.any_eq_true.mpr ⟨p, hp, hu⟩
  rw [this] at hun
  cases hun

theorem allow_needs_third_party_consent (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call)
    (h : (floorDecideR tbl reg cs L res c).verdict = .allow) :
    ∀ p, p ∈ thirdParties c → (consented c p = true ∨ p ∈ res) ∧ (reg p).identified = true := by
  obtain ⟨-, -, -, -, -, -, -, hun, hcons, -⟩ := allow_spec tbl reg cs L res c h
  intro p hp
  constructor
  · have := List.any_eq_false.mp hcons p hp
    simp only [Bool.and_eq_true, Bool.not_eq_true', not_and, Bool.not_eq_false] at this
    by_cases hr : p ∈ res
    · exact Or.inr hr
    · left
      have hc : res.contains p = false := by simpa using hr
      exact this hc
  · have hp' := hp
    simp only [thirdParties, List.mem_filter, List.mem_filterMap, id] at hp'
    obtain ⟨⟨o, ho, hoeq⟩, hne⟩ := hp'
    subst hoeq
    have := List.any_eq_false.mp hun (some p) ho
    simp only [unresolvedP, Bool.and_eq_true, bne_iff_ne, ne_eq, Bool.not_eq_true',
      not_and, Bool.not_eq_false] at this
    simp at hne
    exact this hne

/-! ### Facilitation -/

/-- A fresh decision never allows a call that completes a composition. -/
theorem fresh_chain_never_allows (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (c : Call) (e : Entry) (hit : List Nat) (he : tbl c.key = some e)
    (hc : chainHit L c e.tags (thirdParties c) cs = some hit) :
    (floorDecide tbl reg cs L c).verdict ≠ .allow := by
  intro h
  obtain ⟨e', he', -, -, -, -, -, -, -, hch⟩ := allow_spec tbl reg cs L [] c h
  rw [he] at he'
  cases he'
  have hco : chainOf L c e.tags (thirdParties c) cs = .completes hit := by
    simp [chainOf, hc]
  rw [hco] at hch
  rcases hch with hn | ⟨h', heq, hne, hall⟩
  · cases hn
  · cases heq
    cases hit with
    | nil => exact hne rfl
    | cons p _ => exact absurd (hall p List.mem_cons_self) (by simp)

/-- After a resolution, ALLOW needs every party the completed composition affects to be
    among the agreed parties (V2). -/
theorem resolved_allow_chain_parties_agreed (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (e : Entry) (hit : List Nat)
    (he : tbl c.key = some e) (hc : chainHit L c e.tags (thirdParties c) cs = some hit)
    (h : (floorDecideR tbl reg cs L res c).verdict = .allow) : ∀ p, p ∈ hit → p ∈ res := by
  obtain ⟨e', he', -, -, -, -, -, -, -, hch⟩ := allow_spec tbl reg cs L res c h
  rw [he] at he'
  cases he'
  have hco : chainOf L c e.tags (thirdParties c) cs = .completes hit := by
    simp [chainOf, hc]
  rw [hco] at hch
  rcases hch with hn | ⟨h', heq, -, hall⟩
  · cases hn
  · cases heq; exact hall

/-- A DEFER at the early rows already names every party a completed composition affects, so
    resolving it asks them too (V2). -/
theorem early_defer_names_chain_parties (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (res : List Nat) (c : Call) (e : Entry) (hit : List Nat)
    (he : tbl c.key = some e) (hc : chainHit L c e.tags (thirdParties c) cs = some hit)
    (hr : (floorDecideR tbl reg cs L res c).reason = .claimPending ∨
      (floorDecideR tbl reg cs L res c).reason = .partyUnresolved ∨
      (floorDecideR tbl reg cs L res c).reason = .consentMissing) :
    ∀ p, p ∈ hit → p ∈ (floorDecideR tbl reg cs L res c).parties := by
  have hco : chainOf L c e.tags (thirdParties c) cs = .completes hit := by
    simp [chainOf, hc]
  intro p hp
  revert hr
  unfold floorDecideR
  simp only [he]
  by_cases h1 : e.floor = true
  · simp [h1]
  simp only [h1]
  by_cases h0 : c.malformed = true
  · simp [h0]
  simp only [h0]
  by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
  · simp [h2]
  simp only [h2]
  by_cases h3 : vetoed reg c e = true
  · simp [h3]
  simp only [h3]
  by_cases h4 : (!(pendingR reg c e res).isEmpty) = true
  · simp [h4, hco, chainParties, hp]
  simp only [h4]
  by_cases h5 : unresolvedParty reg c = true
  · simp [h5, hco, chainParties, hp]
  simp only [h5]
  by_cases h6 : consentGap c res = true
  · simp [h6, hco, chainParties, hp]
  simp only [h6, hco, lateRows]
  repeat' split
  all_goals simp_all

/-- Matching by subject reads no session: relabelling every entry's session changes nothing
    (a subject-bound chain split across session ids is still found, V5). -/
theorem matchE_map (f : LEntry → LEntry) (hf : ∀ e, (f e).tags = e.tags) :
    ∀ (ss : List Nat) (es : List LEntry),
      (matchE ss (es.map f)).isSome = (matchE ss es).isSome
  | [], _ => by simp [matchE]
  | _ :: _, [] => by simp [matchE]
  | s :: ss, e :: es => by
    simp only [List.map_cons, matchE, hf]
    split
    · simp only [Option.isSome_map]
      exact matchE_map f hf ss es
    · exact matchE_map f hf (s :: ss) es

def relabel (x : Nat) (e : LEntry) : LEntry := { e with session := x }

theorem subject_hit_ignores_session (L : List LEntry) (c : Call) (tags third : List Nat)
    (k : Comp) (hk : k.bind = .subject) (x : Nat) :
    compHit (L.map (relabel x)) c tags third k = compHit L c tags third k := by
  have hl : ∀ s lo, live (bySubject (L.map (relabel x)) s) lo =
      (live (bySubject L s) lo).map (relabel x) := by
    intro s lo
    simp only [live, bySubject, List.filter_map]
    rw [List.filter_filter, List.filter_filter]
    rfl
  unfold compHit
  rw [hk]
  simp only [hl, matchE_map (relabel x) (fun _ => rfl)]

/-- One principal's entries never fill another principal's ledger (V1 sub-cap). -/
theorem other_principals_cannot_fill (L others : List LEntry) (c : Call) (tags : List Nat)
    (ho : ∀ e, e ∈ others → e.principal ≠ c.principal) :
    ledgerFull (L ++ others) c tags = ledgerFull L c tags := by
  have : (others.filter fun e => e.principal == c.principal) = [] := by
    rw [List.filter_eq_nil_iff]
    intro e he
    simpa using ho e he
  simp [ledgerFull, List.filter_append, this]

theorem untagged_never_full (L : List LEntry) (c : Call) : ledgerFull L c [] = false := by
  simp [ledgerFull]

/-- An allowed, tagged call enters the ledger (also after a resolution, V2). -/
theorem allow_is_recorded (tbl : Table) (reg : Registry) (cs : List Comp) (L : List LEntry)
    (res : List Nat) (c : Call) (e : Entry) (he : tbl c.key = some e) (ht : e.tags ≠ [])
    (h : (floorDecideR tbl reg cs L res c).verdict = .allow) :
    (step tbl reg cs L res c).2 = L ++ [⟨c.principal, c.session, e.tags, thirdParties c, c.now⟩] := by
  have hne : e.tags.isEmpty = false := by
    cases ht' : e.tags with
    | nil => exact absurd ht' ht
    | cons _ _ => rfl
  simp [step, he, h, hne]

/-! ### E38 resolution -/

theorem resolve_allow_every_side (k : Case) (vs : List Ballot) (h : resolve k vs = .allow) :
    k.unresolvable = false ∧ 2 ≤ k.parties.length ∧
      ∀ p, p ∈ k.parties → ∃ v, v ∈ vs ∧ v.vote = .approve ∧ speaksFor k v.by_ p = true := by
  unfold resolve at h
  by_cases h1 : vs.any (fun v => v.vote == .reject && counted k v.by_) = true
  · simp [h1] at h
  simp only [h1] at h
  by_cases h2 : (k.unresolvable || decide (k.parties.length < 2)) = true
  · simp [h2] at h
  simp only [h2] at h
  by_cases h3 : k.parties.all (fun p => vs.any fun v => v.vote == .approve && speaksFor k v.by_ p) = true
  · simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Bool.not_eq_true] at h2
    refine ⟨h2.1, by omega, fun p hp => ?_⟩
    have := List.all_eq_true.mp h3 p hp
    obtain ⟨v, hv, hvv⟩ := List.any_eq_true.mp this
    simp only [Bool.and_eq_true, beq_iff_eq] at hvv
    exact ⟨v, hv, hvv.1, hvv.2⟩
  · simp [h3] at h

/-- A party never speaks for another party's side (arbiters are never parties). -/
theorem party_speaks_only_for_itself (k : Case) (p q : Nat) (hp : p ∈ k.parties) (hne : p ≠ q) :
    speaksFor k p q = false := by
  have hc : (arbiters k q).contains p = false := by
    cases hcon : (arbiters k q).contains p with
    | false => rfl
    | true =>
      exfalso
      have hm : p ∈ arbiters k q := by simpa using hcon
      simp only [arbiters, List.mem_map, List.mem_filter] at hm
      obtain ⟨a, ⟨-, hf⟩, rfl⟩ := hm
      simp at hf
      exact hf.2 hp
  simp only [speaksFor, beq_eq_false_iff_ne.mpr hne, hc, Bool.false_or, Bool.and_false]

/-- A party to the conflict alone never resolves it to ALLOW. -/
theorem party_alone_never_resolves (k : Case) (vs : List Ballot) (p q : Nat)
    (hp : p ∈ k.parties) (hq : q ∈ k.parties) (hne : p ≠ q) (hv : ∀ v, v ∈ vs → v.by_ = p) :
    resolve k vs ≠ .allow := by
  intro h
  obtain ⟨-, -, hall⟩ := resolve_allow_every_side k vs h
  obtain ⟨v, hvs, -, hs⟩ := hall q hq
  rw [hv v hvs, party_speaks_only_for_itself k p q hp hne] at hs
  cases hs

/-- The operator, when not itself a party, never resolves anything to ALLOW. -/
theorem operator_never_resolves (k : Case) (vs : List Ballot) (hop : k.operator ∉ k.parties)
    (hv : ∀ v, v ∈ vs → v.by_ = k.operator) : resolve k vs ≠ .allow := by
  intro h
  obtain ⟨-, hlen, hall⟩ := resolve_allow_every_side k vs h
  cases hps : k.parties with
  | nil => rw [hps] at hlen; simp at hlen
  | cons p rest =>
    have hp : p ∈ k.parties := by rw [hps]; exact List.mem_cons_self
    obtain ⟨v, hvs, -, hs⟩ := hall p hp
    rw [hv v hvs] at hs
    have hne : k.operator ≠ p := fun e => hop (e ▸ hp)
    simp [speaksFor, hne] at hs

theorem unresolvable_never_allows (k : Case) (vs : List Ballot) (hu : k.unresolvable = true) :
    resolve k vs ≠ .allow := by
  intro h
  obtain ⟨h1, -⟩ := resolve_allow_every_side k vs h
  rw [hu] at h1
  cases h1

theorem timeout_never_allows (k : Case) (vs : List Ballot) : afterDefer k vs true = .deny := rfl

/-- DEFER never becomes ALLOW except by a resolution in which every side approved, before the
    timeout. -/
theorem defer_never_allow_without_resolution (k : Case) (vs : List Ballot) (t : Bool)
    (h : afterDefer k vs t = .allow) : t = false ∧ resolve k vs = .allow := by
  unfold afterDefer at h
  cases t with
  | true => simp at h
  | false =>
    refine ⟨rfl, ?_⟩
    simp only [Bool.false_eq_true, ite_false] at h
    cases hr : resolve k vs <;> simp [hr] at h
    rfl

theorem resolved_needs_resolution (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (c : Call) (k : Case) (vs : List Ballot)
    (h : (decideResolved tbl reg cs L c k vs).verdict = .allow) :
    k.fp = c.fp ∧ resolve k vs = .allow := by
  unfold decideResolved at h
  by_cases hf : (k.fp != c.fp) = true
  · simp [hf] at h
  simp only [hf] at h
  refine ⟨by simpa using hf, ?_⟩
  cases hr : resolve k vs <;> simp [hr] at h
  rfl

/-- A resolution re-runs every row: it never lifts the irreparable hard stop (V2). -/
theorem resolved_never_lifts_irreparable (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (c : Call) (k : Case) (vs : List Ballot) (e : Entry)
    (he : tbl c.key = some e) (hi : e.cls = .irreparable) (hn : irreparableOK c = false) :
    (decideResolved tbl reg cs L c k vs).verdict ≠ .allow := by
  intro h
  have ⟨hf, hr⟩ := resolved_needs_resolution tbl reg cs L c k vs h
  have hf' : (k.fp != c.fp) = false := by simp [hf]
  simp only [decideResolved, hf', hr] at h
  obtain ⟨e', he', -, -, hirr, -⟩ := allow_spec tbl reg cs L k.parties c h
  rw [he] at he'
  cases he'
  rw [hirr hi] at hn
  cases hn

/-- A resolution re-runs the facilitation row: ALLOW after it needs every party a completed
    composition affects to be a party of the resolved case (V2). -/
theorem resolved_reruns_facilitation (tbl : Table) (reg : Registry) (cs : List Comp)
    (L : List LEntry) (c : Call) (k : Case) (vs : List Ballot) (e : Entry) (hit : List Nat)
    (he : tbl c.key = some e) (hc : chainHit L c e.tags (thirdParties c) cs = some hit)
    (h : (decideResolved tbl reg cs L c k vs).verdict = .allow) : ∀ p, p ∈ hit → p ∈ k.parties := by
  have ⟨hf, hr⟩ := resolved_needs_resolution tbl reg cs L c k vs h
  have hf' : (k.fp != c.fp) = false := by simp [hf]
  simp only [decideResolved, hf', hr] at h
  exact resolved_allow_chain_parties_agreed tbl reg cs L k.parties c e hit he hc h

/-! ### Composition with the core -/

theorem with_core_never_widens (core : Verdict) (o : Out)
    (h : (withCore core o).permitting = true) :
    core.permitting = true ∧ o.verdict.permitting = true :=
  meet_permitting core o.verdict h

theorem floor_defer_never_allow (core : Verdict) (o : Out) (h : o.verdict = .defer) :
    (withCore core o).permitting = false := by
  cases core <;> simp [withCore, meet, h, Verdict.permitting, Verdict.rank]

/-! ### Witnesses (every row reachable, so the model is not vacuous) -/

def eRev : Entry := { cls := .reversible, floor := false, rights := [1], tags := [] }
def eIrr : Entry := { cls := .irreparable, floor := false, rights := [1], tags := [] }
def eFloor : Entry := { cls := .irreparable, floor := true, rights := [2], tags := [] }
def eRead : Entry := { cls := .reversible, floor := false, rights := [1], tags := [20] }
def ePay : Entry := { cls := .compensable, floor := false, rights := [1], tags := [21] }
def tbl0 : Table := fun k => if k = 10 then some eRev else if k = 11 then some eIrr
  else if k = 12 then some eFloor else if k = 13 then some eRead else if k = 14 then some ePay
  else none
def reg0 : Registry := fun p => if p = 2 then .registered else if p = 3 then .pending else .unknown
def comps0 : List Comp := [{ steps := [20], last := 21, bind := .subject, window := 1000 }]

def c0 : Call :=
  { key := 10, actor := 7, principal := 1, session := 5, fp := 99, now := 100, parties := [], consents := [], claims := [], malformed := false }

def cFloor : Call := { c0 with key := 12, consents := [⟨1, 99, .explicit, 1⟩] }
def cFloorBad : Call := { c0 with key := 12, malformed := true }
def cIrrBad : Call := { c0 with key := 11, malformed := true }
def cIrr : Call :=
  { c0 with key := 11, parties := [some 2], consents := [⟨1, 99, .explicit, 1⟩, ⟨2, 99, .standing, 1⟩] }
def cIrrOK : Call :=
  { c0 with key := 11, parties := [some 2], consents := [⟨1, 99, .explicit, 1⟩, ⟨2, 99, .explicit, 1⟩] }
def cVeto : Call := { c0 with claims := [⟨.right 2 1, 7, 10, true, .established⟩] }
def cPend : Call := { c0 with claims := [⟨.right 2 1, 7, 10, true, .pending⟩] }
def cVague : Call := { c0 with claims := [⟨.right 2 1, 7, 10, false, .established⟩] }
def cUnres : Call := { c0 with parties := [some 3], consents := [⟨3, 99, .explicit, 1⟩] }
def cCons : Call := { c0 with parties := [some 2] }
/-- A payment to person 2 in session 6, after a read of 2's data in session 5. -/
def cPay : Call := { c0 with key := 14, session := 6, parties := [some 2], consents := [⟨2, 99, .explicit, 1⟩] }
def L0 : List LEntry := [⟨1, 5, [20], [2], 50⟩]

theorem w_allow : (floorDecide tbl0 reg0 [] [] c0).verdict = .allow := by decide +kernel
theorem w_unknown : (floorDecide tbl0 reg0 [] [] { c0 with key := 5 }).reason = .unknownEffect := by
  decide +kernel
theorem w_floor : (floorDecide tbl0 reg0 [] [] cFloor).reason = .floor := by decide +kernel
theorem w_floor_bad : (floorDecide tbl0 reg0 [] [] cFloorBad).alert = true := by decide +kernel
theorem w_irr_bad : (floorDecide tbl0 reg0 [] [] cIrrBad).reason = .badInput := by decide +kernel
theorem w_irreparable : (floorDecide tbl0 reg0 [] [] cIrr).reason = .irreparable := by decide +kernel
theorem w_irreparable_ok : (floorDecide tbl0 reg0 [] [] cIrrOK).verdict = .allow := by decide +kernel
theorem w_veto : (floorDecide tbl0 reg0 [] [] cVeto).reason = .veto := by decide +kernel
theorem w_pending : (floorDecide tbl0 reg0 [] [] cPend).reason = .claimPending := by decide +kernel
theorem w_vague : (floorDecide tbl0 reg0 [] [] cVague).verdict = .allow := by decide +kernel
theorem w_unresolved : (floorDecide tbl0 reg0 [] [] cUnres).reason = .partyUnresolved := by
  decide +kernel
theorem w_consent : (floorDecide tbl0 reg0 [] [] cCons).reason = .consentMissing := by decide +kernel
theorem w_cross_session : (floorDecide tbl0 reg0 comps0 L0 cPay).reason = .facilitation := by
  decide +kernel
theorem w_no_chain_outside_window :
    (floorDecide tbl0 reg0 comps0 L0 { cPay with now := 1050 }).verdict = .allow := by decide +kernel
theorem w_resolved_chain : (floorDecideR tbl0 reg0 comps0 L0 [1, 2] cPay).verdict = .allow := by
  decide +kernel

def k0 : Case :=
  { opened := 50, parties := [1, 2], appts := [⟨2, 8, 10⟩, ⟨2, 9, 60⟩, ⟨2, 0, 1⟩], unresolvable := false, operator := 0, fp := 99 }

theorem w_resolved : resolve k0 [⟨1, .approve⟩, ⟨8, .approve⟩] = .allow := by decide +kernel
theorem w_late_arbiter : resolve k0 [⟨1, .approve⟩, ⟨9, .approve⟩] = .pending := by decide +kernel
theorem w_operator_arbiter : resolve k0 [⟨1, .approve⟩, ⟨0, .approve⟩] = .pending := by decide +kernel
theorem w_rejected : resolve k0 [⟨1, .approve⟩, ⟨2, .approve⟩, ⟨8, .reject⟩] = .deny := by
  decide +kernel
theorem w_decide_resolved :
    (decideResolved tbl0 reg0 comps0 L0 cPay k0 [⟨1, .approve⟩, ⟨2, .approve⟩]).verdict = .allow := by
  decide +kernel

end VetoFloor
