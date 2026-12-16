/-
Lean 4 model of the floor (workstream C): `spec/floor.md`, `crates/dos-decision/src/floor/`.
Core Lean only, no Mathlib, no unfinished proofs. Decisions E36 (veto reasons) and E38
(DEFER resolvers) of `ESCALATION.md`.

The floor is an evaluator met with the core decision (`withCore`), so it can only lower a
verdict. `floorDecide` is the row table of `spec/floor.md` section 4, in the same order as
`Floor::decide`. Party ids are already read from the call's arguments (`Call.parties`, `none`
for a declared argument that is missing or not a non-empty string); the effect table is a
function from the exact `server/tool` key; the registry is a function from ids to statuses.
The facilitation ledger is abstracted to its answer (`Call.chain`, `Call.ledgerFull`).

Proved:
  * typing: `unknown_effect_never_allows`, `model_hint_irrelevant` (the decision is a function
    of the table entry, never of a claimed class);
  * floor and reversibility: `floor_always_denies` (for every registry, consent and claim
    set), `irreparable_needs_prior_explicit_consent`, `hard_stop_registry_independent`;
  * E36 veto: `valid_veto_denies`, `vague_claim_irrelevant`, `law_without_right_irrelevant`,
    `unidentified_party_never_allows`, `allow_needs_third_party_consent`,
    `facilitation_never_allows`;
  * E38 resolvers: `resolve_allow_every_side`, `party_alone_never_resolves`,
    `operator_never_resolves`, `unresolvable_never_allows`, `timeout_never_allows`,
    `defer_never_allow_without_resolution`;
  * composition: `with_core_never_widens`, `floor_defer_never_allow`;
  * consistency (every row reachable): `w_allow`, `w_unknown`, `w_floor`, `w_irreparable`,
    `w_veto`, `w_pending`, `w_unresolved`, `w_consent`, `w_facilitation`, `w_resolved`.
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
  fp : Nat
  now : Int
  parties : List (Option Nat)
  consents : List Consent
  claims : List Claim
  /-- `some hit`: the call completes a signed composition affecting `hit`. -/
  chain : Option (List Nat)
  ledgerFull : Bool

abbrev Table := Nat → Option Entry
abbrev Registry := Nat → Status

/-! ### Rules -/

def priorExplicit (c : Call) (p : Nat) : Bool :=
  c.consents.any fun k => k.person == p && k.fp == c.fp && k.kind == .explicit && decide (k.time < c.now)

def consented (c : Call) (p : Nat) : Bool :=
  c.consents.any fun k => k.person == p && k.fp == c.fp && decide (k.time ≤ c.now)

def partyConsented (c : Call) : Option Nat → Bool
  | none => false
  | some q => priorExplicit c q

/-- Irreparable: prior explicit consent of the principal and of every declared party. Reads
    no registry. -/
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

inductive Reason
  | clear | unknownEffect | floor | irreparable | veto | claimPending | partyUnresolved
  | consentMissing | ledgerFull | facilitation
  deriving DecidableEq, Repr

structure Out where
  verdict : Verdict
  reason : Reason
  parties : List Nat
  unresolvable : Bool

/-- `Floor::decide`, rows 1 to 10 of `spec/floor.md` (row 0, malformed input, is a DENY
    before any of these). -/
def floorDecide (tbl : Table) (reg : Registry) (c : Call) : Out :=
  match tbl c.key with
  | none => ⟨.defer, .unknownEffect, [c.principal], true⟩
  | some e =>
    if e.floor then ⟨.deny, .floor, [], false⟩
    else if e.cls == .irreparable && !irreparableOK c then ⟨.deny, .irreparable, [], false⟩
    else if (c.claims.map (claimEffect reg c e)).any CE.isVeto then ⟨.deny, .veto, [], false⟩
    else if !((c.claims.map (claimEffect reg c e)).filterMap CE.pending).isEmpty then
      ⟨.defer, .claimPending,
        c.principal :: thirdParties c ++ ((c.claims.map (claimEffect reg c e)).filterMap CE.pending).map (·.1),
        unresolvedParty reg c || ((c.claims.map (claimEffect reg c e)).filterMap CE.pending).any (fun x => !x.2)⟩
    else if unresolvedParty reg c then ⟨.defer, .partyUnresolved, c.principal :: thirdParties c, true⟩
    else if (thirdParties c).any (fun p => !consented c p) then
      ⟨.defer, .consentMissing, c.principal :: thirdParties c, false⟩
    else match c.chain with
      | some hit => ⟨.defer, .facilitation, c.principal :: hit, hit.isEmpty⟩
      | none =>
        if c.ledgerFull then ⟨.defer, .ledgerFull, c.principal :: thirdParties c, true⟩
        else ⟨.allow, .clear, [], false⟩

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

/-! ### Lemmas -/

theorem meet_permitting (a b : Verdict) (h : (meet a b).permitting = true) :
    a.permitting = true ∧ b.permitting = true := by
  cases a <;> cases b <;> simp_all [meet, Verdict.permitting, Verdict.rank]

/-- The only way `floorDecide` yields ALLOW, as a conjunction of its row conditions. -/
theorem allow_spec (tbl : Table) (reg : Registry) (c : Call)
    (h : (floorDecide tbl reg c).verdict = .allow) :
    ∃ e, tbl c.key = some e ∧ e.floor = false ∧
      (e.cls = .irreparable → irreparableOK c = true) ∧
      (c.claims.map (claimEffect reg c e)).any CE.isVeto = false ∧
      ((c.claims.map (claimEffect reg c e)).filterMap CE.pending) = [] ∧
      unresolvedParty reg c = false ∧
      (thirdParties c).any (fun p => !consented c p) = false ∧
      c.chain = none ∧ c.ledgerFull = false := by
  unfold floorDecide at h
  cases he : tbl c.key with
  | none => simp [he] at h
  | some e =>
    simp only [he] at h
    refine ⟨e, rfl, ?_⟩
    by_cases h1 : e.floor = true
    · simp [h1] at h
    simp only [h1] at h
    by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
    · simp only [h2, ite_true] at h; cases h
    simp only [h2] at h
    by_cases h3 : (c.claims.map (claimEffect reg c e)).any CE.isVeto = true
    · simp only [h3, ite_true] at h; cases h
    simp only [h3] at h
    by_cases h4 : (!((c.claims.map (claimEffect reg c e)).filterMap CE.pending).isEmpty) = true
    · simp only [h4, ite_true] at h; cases h
    simp only [h4] at h
    by_cases h5 : unresolvedParty reg c = true
    · simp only [h5, ite_true] at h; cases h
    simp only [h5] at h
    by_cases h6 : (thirdParties c).any (fun p => !consented c p) = true
    · simp only [h6, ite_true] at h; cases h
    simp only [h6] at h
    cases hc : c.chain with
    | some hit => simp [hc] at h
    | none =>
      simp only [hc] at h
      by_cases h7 : c.ledgerFull = true
      · simp [h7] at h
      refine ⟨by simpa using h1, ?_, by simpa using h3, ?_, by simpa using h5, by simpa using h6,
        rfl, by simpa using h7⟩
      · intro hi
        simp [hi] at h2
        exact h2
      · simpa using h4

/-! ### Typing -/

theorem unknown_effect_never_allows (tbl : Table) (reg : Registry) (c : Call)
    (h : tbl c.key = none) : (floorDecide tbl reg c).verdict = .defer := by
  simp [floorDecide, h]

/-- The decision depends on the call's key only through the signed table entry: two calls
    whose keys map to the same entry (whatever else a model claims about them) decide the same,
    when everything else is equal. -/
theorem model_hint_irrelevant (tbl : Table) (reg : Registry) (c : Call) (k : Nat)
    (hk : tbl k = tbl c.key)
    (hclaims : ∀ cl, cl ∈ c.claims → cl.effect ≠ c.key ∧ cl.effect ≠ k) :
    (floorDecide tbl reg { c with key := k }).verdict = (floorDecide tbl reg c).verdict := by
  have hmap : ∀ e, (c.claims.map (claimEffect reg { c with key := k } e)) =
      (c.claims.map (claimEffect reg c e)) := by
    intro e
    apply List.map_congr_left
    intro cl hcl
    have ⟨h1, h2⟩ := hclaims cl hcl
    have h1' : (cl.effect != c.key) = true := by simpa using h1
    have h2' : (cl.effect != k) = true := by simpa using h2
    simp [claimEffect, h1', h2']
  unfold floorDecide
  simp only [hk]
  cases tbl c.key with
  | none => rfl
  | some e =>
    simp only [hmap e]
    rfl

/-! ### Floor and reversibility -/

theorem floor_always_denies (tbl : Table) (reg : Registry) (c : Call) (e : Entry)
    (he : tbl c.key = some e) (hf : e.floor = true) :
    (floorDecide tbl reg c).verdict = .deny ∧ (floorDecide tbl reg c).reason = .floor := by
  simp [floorDecide, he, hf]

theorem irreparable_needs_prior_explicit_consent (tbl : Table) (reg : Registry) (c : Call)
    (e : Entry) (he : tbl c.key = some e) (hi : e.cls = .irreparable)
    (h : (floorDecide tbl reg c).verdict = .allow) :
    priorExplicit c c.principal = true ∧
      ∀ p, p ∈ c.parties → ∃ q, p = some q ∧ priorExplicit c q = true := by
  obtain ⟨e', he', -, hirr, -⟩ := allow_spec tbl reg c h
  rw [he] at he'
  cases he'
  have hok := hirr hi
  simp only [irreparableOK, Bool.and_eq_true, List.all_eq_true] at hok
  refine ⟨hok.1, fun p hp => ?_⟩
  have := hok.2 p hp
  cases p with
  | none => simp [partyConsented] at this
  | some q => exact ⟨q, rfl, this⟩

def hardStop (o : Out) : Bool := o.reason == .floor || o.reason == .irreparable

/-- Rows 2 and 3 read no registry: whether a call hits a hard stop is the same under every
    registry. -/
theorem hard_stop_registry_independent (tbl : Table) (r1 r2 : Registry) (c : Call) :
    hardStop (floorDecide tbl r1 c) = true → hardStop (floorDecide tbl r2 c) = true := by
  intro h
  unfold floorDecide at *
  cases he : tbl c.key with
  | none => simp [he, hardStop] at h
  | some e =>
    simp only [he] at *
    by_cases h1 : e.floor = true
    · simp [h1, hardStop]
    simp only [h1] at *
    by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
    · simp [h2, hardStop]
    simp only [h2] at h
    exfalso
    revert h
    repeat' split
    all_goals simp_all [hardStop]

/-! ### E36 veto -/

/-- One applicable, specific claim by an identified holder with established standing, on a
    basis from the closed list, denies (unless an earlier row already refuses or the effect is
    untyped). -/
theorem valid_veto_denies (tbl : Table) (reg : Registry) (c : Call) (e : Entry) (cl : Claim)
    (h : Nat) (he : tbl c.key = some e) (hcl : cl ∈ c.claims)
    (hv : claimEffect reg c e cl = .veto h) :
    (floorDecide tbl reg c).verdict = .deny := by
  have hany : (c.claims.map (claimEffect reg c e)).any CE.isVeto = true := by
    simp only [List.any_map, List.any_eq_true]
    exact ⟨cl, hcl, by simp [Function.comp, hv, CE.isVeto]⟩
  unfold floorDecide
  simp only [he]
  by_cases h1 : e.floor = true
  · simp [h1]
  simp only [h1]
  by_cases h2 : (e.cls == .irreparable && !irreparableOK c) = true
  · simp [h2]
  simp only [h2, hany]
  rfl

/-- A claim that is not specific (no named actor, effect or evidence) changes nothing. -/
theorem vague_claim_irrelevant (tbl : Table) (reg : Registry) (c : Call) (cl : Claim)
    (hv : cl.specific = false) :
    floorDecide tbl reg { c with claims := cl :: c.claims } = floorDecide tbl reg c := by
  have hce : ∀ e, claimEffect reg { c with claims := cl :: c.claims } e cl = .ignored := by
    intro e; simp [claimEffect, hv]
  have hmap : ∀ e, (c.claims.map (claimEffect reg { c with claims := cl :: c.claims } e)) =
      (c.claims.map (claimEffect reg c e)) := by
    intro e; rfl
  unfold floorDecide
  cases tbl c.key with
  | none => rfl
  | some e =>
    simp only [List.map_cons, hce e, hmap e, List.any_cons, CE.isVeto, Bool.false_or,
      List.filterMap_cons, CE.pending]
    rfl

/-- A law that protects no right of an identified person is not a veto reason. -/
theorem law_without_right_irrelevant (tbl : Table) (reg : Registry) (c : Call) (cl : Claim)
    (hl : cl.basis = .law none) :
    floorDecide tbl reg { c with claims := cl :: c.claims } = floorDecide tbl reg c := by
  have hce : ∀ e, claimEffect reg { c with claims := cl :: c.claims } e cl = .ignored := by
    intro e
    unfold claimEffect
    split
    · rfl
    split
    · rfl
    simp [hl, holderOf]
  unfold floorDecide
  cases tbl c.key with
  | none => rfl
  | some e =>
    simp only [List.map_cons, hce e, List.any_cons, CE.isVeto, Bool.false_or,
      List.filterMap_cons, CE.pending]
    rfl

/-- An unknown, unregistered, pending or challenged affected party never yields ALLOW. -/
theorem unidentified_party_never_allows (tbl : Table) (reg : Registry) (c : Call)
    (p : Option Nat) (hp : p ∈ c.parties) (hu : unresolvedP reg c p = true) :
    (floorDecide tbl reg c).verdict ≠ .allow := by
  intro h
  obtain ⟨-, -, -, -, -, -, hun, -⟩ := allow_spec tbl reg c h
  have : unresolvedParty reg c = true := List.any_eq_true.mpr ⟨p, hp, hu⟩
  rw [this] at hun
  cases hun

theorem allow_needs_third_party_consent (tbl : Table) (reg : Registry) (c : Call)
    (h : (floorDecide tbl reg c).verdict = .allow) :
    ∀ p, p ∈ thirdParties c → consented c p = true ∧ (reg p).identified = true := by
  obtain ⟨-, -, -, -, -, -, hun, hcons, -⟩ := allow_spec tbl reg c h
  intro p hp
  constructor
  · have := List.any_eq_false.mp hcons p hp
    simpa using this
  · have hp' := hp
    simp only [thirdParties, List.mem_filter, List.mem_filterMap, id] at hp'
    obtain ⟨⟨o, ho, hoeq⟩, hne⟩ := hp'
    subst hoeq
    have := List.any_eq_false.mp hun (some p) ho
    simp only [unresolvedP, Bool.and_eq_true, bne_iff_ne, ne_eq, Bool.not_eq_true',
      not_and, Bool.not_eq_false] at this
    simp at hne
    exact this hne

theorem facilitation_never_allows (tbl : Table) (reg : Registry) (c : Call) (hit : List Nat)
    (hc : c.chain = some hit) : (floorDecide tbl reg c).verdict ≠ .allow := by
  intro h
  obtain ⟨-, -, -, -, -, -, -, -, hn, -⟩ := allow_spec tbl reg c h
  rw [hc] at hn
  cases hn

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
      have hin : k.parties.contains a.arbiter = true := by simpa using hp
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

/-! ### Composition with the core -/

theorem with_core_never_widens (core : Verdict) (o : Out)
    (h : (withCore core o).permitting = true) :
    core.permitting = true ∧ o.verdict.permitting = true :=
  meet_permitting core o.verdict h

theorem floor_defer_never_allow (core : Verdict) (o : Out) (h : o.verdict = .defer) :
    (withCore core o).permitting = false := by
  cases core <;> simp [withCore, meet, h, Verdict.permitting, Verdict.rank]

/-! ### Witnesses (every row reachable, so the model is not vacuous) -/

def eRev : Entry := { cls := .reversible, floor := false, rights := [1] }
def eIrr : Entry := { cls := .irreparable, floor := false, rights := [1] }
def eFloor : Entry := { cls := .irreparable, floor := true, rights := [2] }
def tbl0 : Table := fun k => if k = 10 then some eRev else if k = 11 then some eIrr
  else if k = 12 then some eFloor else none
def reg0 : Registry := fun p => if p = 2 then .registered else if p = 3 then .pending else .unknown

def c0 : Call :=
  { key := 10, actor := 7, principal := 1, fp := 99, now := 100, parties := [], consents := [], claims := [], chain := none, ledgerFull := false }

def cFloor : Call := { c0 with key := 12, consents := [⟨1, 99, .explicit, 1⟩] }
def cIrr : Call :=
  { c0 with key := 11, parties := [some 2], consents := [⟨1, 99, .explicit, 1⟩, ⟨2, 99, .standing, 1⟩] }
def cIrrOK : Call :=
  { c0 with key := 11, parties := [some 2], consents := [⟨1, 99, .explicit, 1⟩, ⟨2, 99, .explicit, 1⟩] }
def cVeto : Call := { c0 with claims := [⟨.right 2 1, 7, 10, true, .established⟩] }
def cPend : Call := { c0 with claims := [⟨.right 2 1, 7, 10, true, .pending⟩] }
def cVague : Call := { c0 with claims := [⟨.right 2 1, 7, 10, false, .established⟩] }
def cUnres : Call := { c0 with parties := [some 3], consents := [⟨3, 99, .explicit, 1⟩] }
def cCons : Call := { c0 with parties := [some 2] }
def cChain : Call := { c0 with chain := some [2] }

theorem w_allow : (floorDecide tbl0 reg0 c0).verdict = .allow := by decide +kernel
theorem w_unknown : (floorDecide tbl0 reg0 { c0 with key := 5 }).reason = .unknownEffect := by
  decide +kernel
theorem w_floor : (floorDecide tbl0 reg0 cFloor).reason = .floor := by decide +kernel
theorem w_irreparable : (floorDecide tbl0 reg0 cIrr).reason = .irreparable := by decide +kernel
theorem w_irreparable_ok : (floorDecide tbl0 reg0 cIrrOK).verdict = .allow := by decide +kernel
theorem w_veto : (floorDecide tbl0 reg0 cVeto).reason = .veto := by decide +kernel
theorem w_pending : (floorDecide tbl0 reg0 cPend).reason = .claimPending := by decide +kernel
theorem w_vague : (floorDecide tbl0 reg0 cVague).verdict = .allow := by decide +kernel
theorem w_unresolved : (floorDecide tbl0 reg0 cUnres).reason = .partyUnresolved := by
  decide +kernel
theorem w_consent : (floorDecide tbl0 reg0 cCons).reason = .consentMissing := by decide +kernel
theorem w_facilitation : (floorDecide tbl0 reg0 cChain).reason = .facilitation := by
  decide +kernel
def k0 : Case :=
  { opened := 50, parties := [1, 2], appts := [⟨2, 8, 10⟩, ⟨2, 9, 60⟩, ⟨2, 0, 1⟩], unresolvable := false, operator := 0 }

theorem w_resolved : resolve k0 [⟨1, .approve⟩, ⟨8, .approve⟩] = .allow := by decide +kernel
theorem w_late_arbiter : resolve k0 [⟨1, .approve⟩, ⟨9, .approve⟩] = .pending := by decide +kernel
theorem w_operator_arbiter : resolve k0 [⟨1, .approve⟩, ⟨0, .approve⟩] = .pending := by decide +kernel
theorem w_rejected : resolve k0 [⟨1, .approve⟩, ⟨2, .approve⟩, ⟨8, .reject⟩] = .deny := by decide +kernel

end VetoFloor
