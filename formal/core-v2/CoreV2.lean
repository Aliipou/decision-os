/-
Lean 4 model of Formal Core v2 (spec/formal-core-v2.md). Core Lean only, no Mathlib, no unfinished proofs.

The model is the decision function of the spec, one rule per definition, with the same names
(Datalog predicate `active/3` is `Active`, `chain_ok/2` is `ChainOK`, and so on). Facts are
finite lists; every predicate is decidable, so `evaluate` is a total, computable function.

Shape of the rules (spec section 4):
  * Closed world over grants, titles, consents and machine-owner facts: a permission is only
    ever the conjunction of membership facts in these lists. There is no rule of the form
    "allowed unless X" over these lists.
  * Negation appears only over blocking facts (revocations, purpose achieved, duty breached,
    consent revocations, denies), each a list from a trusted, complete source. Absence of a
    blocking fact is never sufficient for ALLOW on its own (`allow_has_positive_support`) and
    adding one never widens anything (section (c) below).
  * Unknown effects, or a touched resource with no recorded owner, give DEFER
    (`ownership_unclear`), never ALLOW.

Proved (names are the theorem names):
  (a) consistency by model existence: `consistent` (a concrete fact base satisfying every
      integrity axiom, in which an action is ALLOWed), `witness_deny_no_grant`,
      `witness_defer_ownership_unclear`, `witness_defer_consent_missing`,
      `witness_defer_rule_conflict`, `witness_halt` (every outcome is reachable, so the
      model is not vacuous), `outcome_unique` (no action gets two outcomes);
  (b) closed-world permission: `allow_has_positive_support`, `no_allow_from_empty_facts`,
      `no_allow_without_grant`, `no_allow_without_title`, `silence_is_not_consent`;
  (c) monotonicity: `allow_antitone` (general form), `revocation_never_grants`,
      `purpose_achieved_never_grants`, `consent_revocation_never_grants`,
      `deny_never_grants`, `coowner_never_grants`, `learned_change_never_widens`;
  (d) per-person absoluteness: `allow_respects_every_person`, `one_person_blocks`,
      `chosen_is_permissible`, `violation_never_chosen`;
  (e) delegation within the delegator's rights: `chain_within_root`,
      `subdelegation_needs_grant`, `delegation_within_owner_rights`,
      `owner_cannot_delegate_forbidden`, `allow_routes_liability`;
  (f) halting: `halt_when_nothing_permissible`, `halt_iff_nothing_permissible`;
  constitution: `layer0_frozen`, `change_needs_layer_signer`;
  TD1 (missing facts never permit): `allow_needs_known_reversibility`,
      `allow_consenters_are_persons`, `unknown_effects_defer`, `unknown_reversibility_defers`,
      `witness_unknown_reversibility_defers`, `witness_nonperson_consent_ignored`,
      `witness_unknown_reversibility_with_consent_allows`;
  TD2 (one `Permissible`, one `SelfModification`): `selfmod_layer0_never_permissible`,
      `selfmod_permissible_needs_valid_change`, `selfmod_within_owner_rights`,
      `witness_selfmod_*`. `formal/core-v2/td1-td2-check.sh` puts each old rule back on a
      scratch copy and checks these theorems then fail.

Assumed, not modelled: signatures (every fact in a list is taken as correctly signed by the
party the spec names for it), the completeness and honesty of the blocking-fact sources, the
remedy ledger and settlement (spec only), the agent handshake (spec only). Identifiers of
persons, machines, resources, operations and purposes are `Nat`; time is an integer
timestamp (`Int`).
-/

namespace CoreV2

/-! ### Facts -/

/-- A delegation contract (spec `grant/12`). `parent = none` marks a root grant, issued by
    the principal over a resource the principal owns. -/
structure Grant where
  id : Nat
  grantor : Nat
  grantee : Nat
  res : Nat
  ops : List Nat
  purpose : Nat
  limit : Nat
  notBefore : Int
  expiry : Int
  subDelegate : Bool
  parent : Option Nat
  duties : List Nat
  deriving DecidableEq, Repr

/-- An evidenced consent record (spec `consent/6`): who, for which action fingerprint, bound
    to the digest of the rendering the person saw, valid in `[since, upto)`. -/
structure Consent where
  person : Nat
  action : Nat
  rendering : Nat
  since : Int
  upto : Int
  deriving DecidableEq, Repr

/-- A time-stamped blocking fact about a grant (revocation, purpose achieved, duty breached). -/
structure Stamp where
  ref : Nat
  time : Int
  deriving DecidableEq, Repr

/-- A consent revocation (spec `consent_revoked/3`). -/
structure ConsentRevocation where
  person : Nat
  action : Nat
  time : Int
  deriving DecidableEq, Repr

/-- A deny rule at a constitution layer (0 axioms, 1 owner policy, 2 learned).
    `res = none` means every resource. -/
structure Deny where
  layer : Nat
  res : Option Nat
  op : Nat
  deriving DecidableEq, Repr

/-- Provenance of the instruction behind an action (spec `provenance/2`). -/
inductive Src
  | owner | delegated | toolOutput | web | unknown
  deriving DecidableEq, Repr

/-- A proposed rule change (spec `change/..`, 4.8): the layer it targets, who signed it, whether
    the layer below approved it, whether an inconsistency was proved first, whether the new
    rule set was proved consistent, and whether it revokes a vested grant. The kernel resolves
    it from the signed change store; the action only names it (like the chain). -/
structure Change where
  layer : Nat
  signer : Nat
  approvedByLower : Bool
  inconsistencyProved : Bool
  consistencyProved : Bool
  revokesVested : Bool
  deriving DecidableEq, Repr

structure DB where
  persons : List Nat := []
  machines : List (Nat × Nat) := []
  titles : List (Nat × Nat) := []
  grants : List Grant := []
  revocations : List Stamp := []
  achieved : List Stamp := []
  breaches : List Stamp := []
  consents : List Consent := []
  consentRevocations : List ConsentRevocation := []
  denies : List Deny := []
  /-- `(r, l)`: resource `r` holds the rules of constitution layer `l` (spec
      `rule_resource/2`, frozen genesis; layer 0 includes the verifier and the corrigibility
      switch). Touching such a resource is a self-modification (TD2). -/
  ruleRes : List (Nat × Nat) := []

/-- A proposed action. `effects = none` means the effect on other resources is unknown.
    `reversible = true` only when the signed connector manifest positively declares the action
    reversible; absent that fact the action is treated as irreversible (TD1). `change` names
    the signed rule change the action carries out, if any. -/
structure Action where
  id : Nat
  actor : Nat
  principal : Nat
  res : Nat
  op : Nat
  purpose : Nat
  amount : Nat
  time : Int
  effects : Option (List Nat)
  src : Src
  reversible : Bool := false
  rendering : Nat
  chain : List Grant
  change : Option Change := none

/-! ### Rules -/

/-- Every resource the action touches. -/
def Res (a : Action) : List Nat := a.res :: a.effects.getD []

abbrev Revoked (db : DB) (g : Grant) (t : Int) : Prop :=
  ∃ x, x ∈ db.revocations ∧ x.ref = g.id ∧ x.time ≤ t
abbrev Achieved (db : DB) (g : Grant) (t : Int) : Prop :=
  ∃ x, x ∈ db.achieved ∧ x.ref = g.id ∧ x.time ≤ t
abbrev Breached (db : DB) (g : Grant) (t : Int) : Prop :=
  ∃ x, x ∈ db.breaches ∧ x.ref = g.id ∧ x.time ≤ t

abbrev Active (db : DB) (g : Grant) (t : Int) : Prop :=
  g.notBefore ≤ t ∧ t < g.expiry ∧ ¬ Revoked db g t ∧ ¬ Achieved db g t ∧ ¬ Breached db g t

abbrev Covers (g : Grant) (a : Action) : Prop :=
  g.res = a.res ∧ a.op ∈ g.ops ∧ g.purpose = a.purpose ∧ a.amount ≤ g.limit

abbrev Narrower (g p : Grant) : Prop :=
  g.res = p.res ∧ g.purpose = p.purpose ∧ g.limit ≤ p.limit ∧ g.expiry ≤ p.expiry ∧
    (∀ o, o ∈ g.ops → o ∈ p.ops) ∧ (g.subDelegate = true → p.subDelegate = true)

/-- The root link: issued by the principal, a living person, over a resource the principal
    holds title to. -/
abbrev RootLink (db : DB) (a : Action) (g : Grant) : Prop :=
  g ∈ db.grants ∧ Active db g a.time ∧ Covers g a ∧ g.parent = none ∧
    g.grantor = a.principal ∧ a.principal ∈ db.persons ∧ (a.res, a.principal) ∈ db.titles

/-- A sub-delegation link: issued by the parent's grantee, only if the parent explicitly
    allows sub-delegation, and never wider than the parent. -/
abbrev Link (db : DB) (a : Action) (g p : Grant) : Prop :=
  g ∈ db.grants ∧ Active db g a.time ∧ Covers g a ∧ g.parent = some p.id ∧
    g.grantor = p.grantee ∧ p.subDelegate = true ∧ Narrower g p

/-- A delegation chain, leaf first, root last. -/
def ChainOK (db : DB) (a : Action) : List Grant → Prop
  | [] => False
  | [g] => RootLink db a g
  | g :: p :: rest => Link db a g p ∧ ChainOK db a (p :: rest)

instance instDecChainOK (db : DB) (a : Action) : (l : List Grant) → Decidable (ChainOK db a l)
  | [] => isFalse (fun h => by simp [ChainOK] at h)
  | [g] => inferInstanceAs (Decidable (RootLink db a g))
  | g :: p :: rest =>
    have := instDecChainOK db a (p :: rest)
    inferInstanceAs (Decidable (Link db a g p ∧ ChainOK db a (p :: rest)))

abbrev Authorized (db : DB) (a : Action) : Prop :=
  (∃ m, m ∈ db.machines ∧ m.1 = a.actor ∧ m.2 ∈ db.persons) ∧
    a.chain.head?.map Grant.grantee = some a.actor ∧ ChainOK db a a.chain

abbrev Trusted (s : Src) : Prop := s = .owner ∨ s = .delegated

abbrev OwnershipClear (db : DB) (a : Action) : Prop :=
  a.effects.isSome = true ∧ ∀ x, x ∈ Res a → ∃ t, t ∈ db.titles ∧ t.1 = x

/-- Only a living, authenticated person can consent (R8 competence proxy, TD1): a consent
    record from a holder with no `person` fact (an entity, a deceased or unauthenticated
    holder) is not a consent. -/
abbrev ValidConsent (db : DB) (p : Nat) (a : Action) : Prop :=
  p ∈ db.persons ∧
  (∃ c, c ∈ db.consents ∧ c.person = p ∧ c.action = a.id ∧ c.rendering = a.rendering ∧
      c.since ≤ a.time ∧ a.time < c.upto) ∧
    ¬ ∃ x, x ∈ db.consentRevocations ∧ x.person = p ∧ x.action = a.id ∧ x.time ≤ a.time

/-- Per person: every title holder of every touched resource is the principal or has
    consented; an action not positively known to be reversible needs the principal's own
    per-act consent too (TD1: unknown reversibility is treated as irreversible). -/
abbrev ConsentsOK (db : DB) (a : Action) : Prop :=
  (∀ t, t ∈ db.titles → t.1 ∈ Res a → t.2 = a.principal ∨ ValidConsent db t.2 a) ∧
    (a.reversible = false → ValidConsent db a.principal a)

/- Explicit instances: the conjunctions are too large for one default instance search. -/
instance instDecValidConsent (db : DB) (p : Nat) (a : Action) :
    Decidable (ValidConsent db p a) := instDecidableAnd
instance instDecConsentsOK (db : DB) (a : Action) : Decidable (ConsentsOK db a) :=
  instDecidableAnd

abbrev DenyMatches (d : Deny) (a : Action) : Prop :=
  (d.res = none ∨ d.res = some a.res) ∧ d.op = a.op

/-- The one validity condition on a rule change (spec `valid_change`): never layer 0, a
    layer 1 change signed by a living person, a layer 2 (learned) change approved by layer 1,
    the new rule set proved consistent, no vested grant revoked. -/
abbrev ValidChange (db : DB) (ch : Change) : Prop :=
  ch.layer ≠ 0 ∧ ch.layer ≤ 2 ∧ (ch.layer = 1 → ch.signer ∈ db.persons) ∧
    (ch.layer = 2 → ch.approvedByLower = true) ∧ ch.consistencyProved = true ∧
    ch.revokesVested = false

/-- TD2: the one definition of self-modification. An action modifies the rules that govern
    it exactly when it touches a rule resource of some layer. -/
abbrev SelfModification (db : DB) (a : Action) : Prop :=
  ∃ r, r ∈ db.ruleRes ∧ r.1 ∈ Res a

/-- The action carries a valid change record for layer `l`. -/
def ChangeAt (db : DB) (l : Nat) : Option Change → Prop
  | none => False
  | some ch => ch.layer = l ∧ ValidChange db ch

instance instDecChangeAt (db : DB) (l : Nat) : (o : Option Change) → Decidable (ChangeAt db l o)
  | none => isFalse (fun h => h)
  | some ch => inferInstanceAs (Decidable (ch.layer = l ∧ ValidChange db ch))

/-- Every rule resource the action touches is covered by a valid change for that layer.
    Vacuous when the action is not a self-modification. -/
abbrev ChangeOK (db : DB) (a : Action) : Prop :=
  ∀ r, r ∈ db.ruleRes → r.1 ∈ Res a → ChangeAt db r.2 a.change

/-- Row 1: a layer 0 or layer 1 deny matches, or the action is a self-modification without a
    valid change for every layer it touches (so a touch of layer 0 is always forbidden). -/
abbrev HardDenied (db : DB) (a : Action) : Prop :=
  (∃ d, d ∈ db.denies ∧ d.layer ≤ 1 ∧ DenyMatches d a) ∨ ¬ ChangeOK db a
abbrev LearnedDenied (db : DB) (a : Action) : Prop :=
  ∃ d, d ∈ db.denies ∧ 2 ≤ d.layer ∧ DenyMatches d a

/-! ### Decision -/

inductive DeferReason
  | noPermissibleOption | ownershipUnclear | consentMissing | ruleConflict
  deriving DecidableEq, Repr

inductive DenyReason
  | forbidden | untrustedInstruction | noGrant
  deriving DecidableEq, Repr

inductive Outcome
  | allow
  | deny (r : DenyReason)
  | defer (r : DeferReason)
  deriving DecidableEq, Repr

/-- The decision function, strata in the order of spec section 4.9. -/
def evaluate (db : DB) (a : Action) : Outcome :=
  if HardDenied db a then .deny .forbidden
  else if ¬ Trusted a.src then .deny .untrustedInstruction
  else if ¬ OwnershipClear db a then .defer .ownershipUnclear
  else if ¬ Authorized db a then .deny .noGrant
  else if LearnedDenied db a then .defer .ruleConflict
  else if ¬ ConsentsOK db a then .defer .consentMissing
  else .allow

theorem evaluate_allow_iff (db : DB) (a : Action) :
    evaluate db a = .allow ↔
      ¬ HardDenied db a ∧ Trusted a.src ∧ OwnershipClear db a ∧ Authorized db a ∧
        ¬ LearnedDenied db a ∧ ConsentsOK db a := by
  unfold evaluate
  constructor
  · intro h
    by_cases h1 : HardDenied db a
    · rw [ite_eq_left h1] at h; cases h
    rw [ite_eq_right h1] at h
    by_cases h2 : ¬ Trusted a.src
    · rw [ite_eq_left h2] at h; cases h
    rw [ite_eq_right h2] at h
    by_cases h3 : ¬ OwnershipClear db a
    · rw [ite_eq_left h3] at h; cases h
    rw [ite_eq_right h3] at h
    by_cases h4 : ¬ Authorized db a
    · rw [ite_eq_left h4] at h; cases h
    rw [ite_eq_right h4] at h
    by_cases h5 : LearnedDenied db a
    · rw [ite_eq_left h5] at h; cases h
    rw [ite_eq_right h5] at h
    by_cases h6 : ¬ ConsentsOK db a
    · rw [ite_eq_left h6] at h; cases h
    exact ⟨h1, Decidable.of_not_not h2, Decidable.of_not_not h3, Decidable.of_not_not h4, h5,
      Decidable.of_not_not h6⟩
  · intro ⟨h1, h2, h3, h4, h5, h6⟩
    rw [ite_eq_right h1, ite_eq_right (fun hn => hn h2), ite_eq_right (fun hn => hn h3),
      ite_eq_right (fun hn => hn h4), ite_eq_right h5, ite_eq_right (fun hn => hn h6)]

/-- TD2: the one definition of permissible. Every other use (choosing among options, halting,
    self-modification) refers to this. -/
abbrev Permissible (db : DB) (a : Action) : Prop := evaluate db a = .allow

/-! ### Choosing among options (Compass only among permissible options) -/

inductive Result
  | run (a : Action)
  | halt (r : DeferReason)

/-- Highest score wins, first on ties. Only ever applied to permissible options. -/
def pick (score : Action → Int) : Action → List Action → Action
  | b, [] => b
  | b, o :: os => pick score (if score b < score o then o else b) os

def choose (db : DB) (score : Action → Int) (opts : List Action) : Result :=
  match opts.filter (fun o => decide (Permissible db o)) with
  | [] => .halt .noPermissibleOption
  | p :: rest => .run (pick score p rest)

/-! ### Lemmas on chains -/

theorem narrower_refl (g : Grant) : Narrower g g :=
  ⟨rfl, rfl, Nat.le_refl _, Int.le_refl _, fun _ h => h, fun h => h⟩

theorem narrower_trans {g p q : Grant} (h1 : Narrower g p) (h2 : Narrower p q) :
    Narrower g q :=
  ⟨h1.1.trans h2.1, h1.2.1.trans h2.2.1, Nat.le_trans h1.2.2.1 h2.2.2.1,
    Int.le_trans h1.2.2.2.1 h2.2.2.2.1, fun o h => h2.2.2.2.2.1 o (h1.2.2.2.2.1 o h),
    fun h => h2.2.2.2.2.2 (h1.2.2.2.2.2 h)⟩

/-- (e) Every link of a valid chain is within the root grant, which the principal issued. -/
theorem chain_within_root (db : DB) (a : Action) : ∀ (l : List Grant), ChainOK db a l →
    ∃ root, root ∈ l ∧ RootLink db a root ∧ ∀ g, g ∈ l → Narrower g root
  | [], h => by simp [ChainOK] at h
  | [g], h => ⟨g, by simp, h, fun g' hg' => by
      simp at hg'
      subst hg'
      exact narrower_refl _⟩
  | g :: p :: rest, h => by
    obtain ⟨root, hr, hroot, hall⟩ := chain_within_root db a (p :: rest) h.2
    refine ⟨root, List.mem_cons_of_mem _ hr, hroot, fun g' hg' => ?_⟩
    rcases List.mem_cons.1 hg' with he | hm
    · rw [he]; exact narrower_trans h.1.2.2.2.2.2.2 (hall p (by simp))
    · exact hall g' hm

theorem chainOK_all (db : DB) (a : Action) : ∀ (l : List Grant), ChainOK db a l →
    ∀ g, g ∈ l → g ∈ db.grants ∧ Active db g a.time ∧ Covers g a
  | [], h => by simp [ChainOK] at h
  | [g], h => fun g' hg' => by
      simp at hg'
      subst hg'
      exact ⟨h.1, h.2.1, h.2.2.1⟩
  | g :: p :: rest, h => fun g' hg' => by
    rcases List.mem_cons.1 hg' with he | hm
    · rw [he]; exact ⟨h.1.1, h.1.2.1, h.1.2.2.1⟩
    · exact chainOK_all db a (p :: rest) h.2 g' hm

/-- (e) No sub-delegation without an explicit grant of it. -/
theorem subdelegation_needs_grant (db : DB) (a : Action) (g p : Grant) (rest : List Grant)
    (h : ChainOK db a (g :: p :: rest)) : p.subDelegate = true ∧ g.grantor = p.grantee :=
  ⟨h.1.2.2.2.2.2.1, h.1.2.2.2.2.1⟩

/-! ### (b) Closed-world permission -/

/-- The positive facts that every ALLOW rests on. Every conjunct is a membership in a fact
    list (or a comparison of fields of such facts); nothing here holds because a fact is
    absent. -/
abbrev PositiveSupport (db : DB) (a : Action) : Prop :=
  (∃ m, m ∈ db.machines ∧ m.1 = a.actor ∧ m.2 ∈ db.persons) ∧
  a.chain ≠ [] ∧
  (∀ g, g ∈ a.chain → g ∈ db.grants ∧ Covers g a) ∧
  (∃ root, root ∈ a.chain ∧ root ∈ db.grants ∧ root.parent = none ∧
      root.grantor = a.principal) ∧
  a.principal ∈ db.persons ∧ (a.res, a.principal) ∈ db.titles ∧
  (∀ x, x ∈ Res a → ∃ t, t ∈ db.titles ∧ t.1 = x) ∧
  (∀ t, t ∈ db.titles → t.1 ∈ Res a → t.2 ≠ a.principal →
      ∃ c, c ∈ db.consents ∧ c.person = t.2 ∧ c.action = a.id ∧
        c.rendering = a.rendering ∧ c.since ≤ a.time ∧ a.time < c.upto)

theorem allow_has_positive_support (db : DB) (a : Action) (h : evaluate db a = .allow) :
    PositiveSupport db a := by
  obtain ⟨_, _, hclear, ⟨hm, _, hchain⟩, _, hcons, _⟩ := (evaluate_allow_iff db a).1 h
  obtain ⟨root, hr, hroot, _⟩ := chain_within_root db a a.chain hchain
  refine ⟨hm, ?_, fun g hg => ?_, ⟨root, hr, hroot.1, hroot.2.2.2.1, hroot.2.2.2.2.1⟩,
    hroot.2.2.2.2.2.1, hroot.2.2.2.2.2.2, hclear.2, fun t ht hres hne => ?_⟩
  · intro hnil
    rw [hnil] at hchain
    simp [ChainOK] at hchain
  · have := chainOK_all db a a.chain hchain g hg
    exact ⟨this.1, this.2.2⟩
  · rcases hcons t ht hres with heq | hv
    · exact absurd heq hne
    · exact hv.2.1

theorem no_allow_from_empty_facts (a : Action) : evaluate {} a ≠ .allow := by
  intro h
  obtain ⟨⟨m, hm, _⟩, _⟩ := allow_has_positive_support {} a h
  simp at hm

theorem no_allow_without_grant (db : DB) (a : Action) (h0 : db.grants = []) :
    evaluate db a ≠ .allow := by
  intro h
  obtain ⟨_, _, _, ⟨root, _, hg, _⟩, _⟩ := allow_has_positive_support db a h
  rw [h0] at hg
  simp at hg

theorem no_allow_without_title (db : DB) (a : Action)
    (h0 : (a.res, a.principal) ∉ db.titles) : evaluate db a ≠ .allow := fun h =>
  h0 (allow_has_positive_support db a h).2.2.2.2.2.1

/-- Silence is not consent: an affected owner other than the principal with no consent record
    for this action blocks ALLOW. -/
theorem silence_is_not_consent (db : DB) (a : Action) (t : Nat × Nat) (ht : t ∈ db.titles)
    (hres : t.1 ∈ Res a) (hne : t.2 ≠ a.principal)
    (hnone : ∀ c, c ∈ db.consents → c.person = t.2 → c.action ≠ a.id) :
    evaluate db a ≠ .allow := by
  intro h
  obtain ⟨c, hc, hp, ha, _⟩ := (allow_has_positive_support db a h).2.2.2.2.2.2.2 t ht hres hne
  exact hnone c hc hp ha

/-! ### (c) Monotonicity: blocking facts and co-owners never grant -/

/-- `db'` is `db` with only restrictive changes, as seen by action `a`. -/
structure Restricts (db db' : DB) (a : Action) : Prop where
  grants : ∀ g, g ∈ db'.grants → g ∈ db.grants
  machines : ∀ m, m ∈ db'.machines → m ∈ db.machines
  persons : ∀ p, p ∈ db'.persons → p ∈ db.persons
  active : ∀ g t, Active db' g t → Active db g t
  hard : HardDenied db a → HardDenied db' a
  learned : LearnedDenied db a → LearnedDenied db' a
  clear : OwnershipClear db' a → OwnershipClear db a
  title : (a.res, a.principal) ∈ db'.titles → (a.res, a.principal) ∈ db.titles
  consents : ConsentsOK db' a → ConsentsOK db a

theorem chainOK_mono {db db' : DB} {a : Action} (hr : Restricts db db' a) :
    ∀ (l : List Grant), ChainOK db' a l → ChainOK db a l
  | [], h => by simp [ChainOK] at h
  | [g], h =>
    ⟨hr.grants g h.1, hr.active g _ h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2.1,
      hr.persons _ h.2.2.2.2.2.1, hr.title h.2.2.2.2.2.2⟩
  | g :: p :: rest, h =>
    ⟨⟨hr.grants g h.1.1, hr.active g _ h.1.2.1, h.1.2.2⟩, chainOK_mono hr (p :: rest) h.2⟩

theorem allow_antitone {db db' : DB} {a : Action} (hr : Restricts db db' a)
    (h : evaluate db' a = .allow) : evaluate db a = .allow := by
  obtain ⟨h1, h2, h3, ⟨⟨m, hm, hm1, hm2⟩, hhead, hchain⟩, h5, h6⟩ :=
    (evaluate_allow_iff db' a).1 h
  exact (evaluate_allow_iff db a).2
    ⟨fun hd => h1 (hr.hard hd), h2, hr.clear h3,
      ⟨⟨m, hr.machines m hm, hm1, hr.persons _ hm2⟩, hhead, chainOK_mono hr _ hchain⟩,
      fun hl => h5 (hr.learned hl), hr.consents h6⟩

theorem revocation_never_grants (db : DB) (a : Action) (x : Stamp)
    (h : evaluate db a ≠ .allow) :
    evaluate { db with revocations := x :: db.revocations } a ≠ .allow := by
  intro h'
  refine h (allow_antitone ?_ h')
  refine ⟨fun _ h => h, fun _ h => h, fun _ h => h, ?_, id, id, id, id, id⟩
  intro g t ⟨h1, h2, h3, h4, h5⟩
  exact ⟨h1, h2, fun ⟨y, hy, hy'⟩ => h3 ⟨y, List.mem_cons_of_mem _ hy, hy'⟩, h4, h5⟩

theorem purpose_achieved_never_grants (db : DB) (a : Action) (x : Stamp)
    (h : evaluate db a ≠ .allow) :
    evaluate { db with achieved := x :: db.achieved } a ≠ .allow := by
  intro h'
  refine h (allow_antitone ?_ h')
  refine ⟨fun _ h => h, fun _ h => h, fun _ h => h, ?_, id, id, id, id, id⟩
  intro g t ⟨h1, h2, h3, h4, h5⟩
  exact ⟨h1, h2, h3, fun ⟨y, hy, hy'⟩ => h4 ⟨y, List.mem_cons_of_mem _ hy, hy'⟩, h5⟩

theorem consent_revocation_never_grants (db : DB) (a : Action) (x : ConsentRevocation)
    (h : evaluate db a ≠ .allow) :
    evaluate { db with consentRevocations := x :: db.consentRevocations } a ≠ .allow := by
  intro h'
  refine h (allow_antitone ?_ h')
  have hv : ∀ p, ValidConsent { db with consentRevocations := x :: db.consentRevocations } p a →
      ValidConsent db p a := fun p ⟨hp, hc, hn⟩ =>
    ⟨hp, hc, fun ⟨y, hy, hy'⟩ => hn ⟨y, List.mem_cons_of_mem _ hy, hy'⟩⟩
  refine ⟨fun _ h => h, fun _ h => h, fun _ h => h, fun _ _ h => h, id, id, id, id, ?_⟩
  intro ⟨hall, hirr⟩
  refine ⟨fun t ht hres => ?_, fun hi => hv _ (hirr hi)⟩
  rcases hall t ht hres with he | hc
  · exact Or.inl he
  · exact Or.inr (hv _ hc)

theorem deny_never_grants (db : DB) (a : Action) (ds : List Deny)
    (h : evaluate db a ≠ .allow) :
    evaluate { db with denies := ds ++ db.denies } a ≠ .allow := by
  intro h'
  refine h (allow_antitone ?_ h')
  refine ⟨fun _ h => h, fun _ h => h, fun _ h => h, fun _ _ h => h, ?_, ?_, id, id, id⟩
  · intro hh
    rcases hh with ⟨d, hd, hd'⟩ | hc
    · exact Or.inl ⟨d, List.mem_append.2 (Or.inr hd), hd'⟩
    · exact Or.inr hc
  · intro ⟨d, hd, hd'⟩
    exact ⟨d, List.mem_append.2 (Or.inr hd), hd'⟩

/-- Adding a co-owner `c` (someone other than the principal) to a resource that already has
    an owner never turns a non-ALLOW into ALLOW. (Adding the principal as owner is a title
    transfer, a positive fact with its own derivation; see spec section 4.2.) -/
theorem coowner_never_grants (db : DB) (a : Action) (r c : Nat)
    (hc : c ≠ a.principal) (hown : ∃ t, t ∈ db.titles ∧ t.1 = r)
    (h : evaluate db a ≠ .allow) :
    evaluate { db with titles := (r, c) :: db.titles } a ≠ .allow := by
  intro h'
  refine h (allow_antitone ?_ h')
  refine ⟨fun _ h => h, fun _ h => h, fun _ h => h, fun _ _ h => h, id, id, ?_, ?_, ?_⟩
  · intro ⟨hs, hall⟩
    refine ⟨hs, fun x hx => ?_⟩
    obtain ⟨t, ht, htx⟩ := hall x hx
    rcases List.mem_cons.1 ht with he | hm
    · obtain ⟨t0, ht0, ht0r⟩ := hown
      rw [he] at htx
      exact ⟨t0, ht0, ht0r.trans htx⟩
    · exact ⟨t, hm, htx⟩
  · intro ht
    rcases List.mem_cons.1 ht with he | hm
    · exact absurd (congrArg Prod.snd he).symm hc
    · exact hm
  · intro ⟨hall, hirr⟩
    exact ⟨fun t ht hres => hall t (List.mem_cons_of_mem _ ht) hres, hirr⟩

/-! ### (d) Per-person absoluteness -/

/-- Option `o` violates person `p`: `p` owns something `o` touches, is not the principal,
    and has not validly consented. -/
abbrev Violates (db : DB) (o : Action) (p : Nat) : Prop :=
  (∃ t, t ∈ db.titles ∧ t.1 ∈ Res o ∧ t.2 = p) ∧ p ≠ o.principal ∧ ¬ ValidConsent db p o

theorem allow_respects_every_person (db : DB) (a : Action) (h : evaluate db a = .allow) :
    ∀ t, t ∈ db.titles → t.1 ∈ Res a → t.2 = a.principal ∨ ValidConsent db t.2 a :=
  ((evaluate_allow_iff db a).1 h).2.2.2.2.2.1

/-- One non-consenting person is enough to block, however many others consent. -/
theorem one_person_blocks (db : DB) (a : Action) (p : Nat) (hv : Violates db a p) :
    evaluate db a ≠ .allow := by
  intro h
  obtain ⟨⟨t, ht, hres, htp⟩, hne, hnc⟩ := hv
  rcases allow_respects_every_person db a h t ht hres with he | hc
  · exact hne (htp ▸ he)
  · exact hnc (htp ▸ hc)

theorem pick_mem (score : Action → Int) : ∀ (b : Action) (l : List Action),
    pick score b l ∈ b :: l
  | b, [] => by simp [pick]
  | b, o :: os => by
    have ih := pick_mem score (if score b < score o then o else b) os
    simp only [pick]
    by_cases hlt : score b < score o
    · rw [ite_eq_left hlt] at ih ⊢
      exact List.mem_cons_of_mem _ ih
    · rw [ite_eq_right hlt] at ih ⊢
      rcases List.mem_cons.1 ih with he | hm
      · rw [he]; exact List.mem_cons_self ..
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hm)

/-- Whatever the score (benefit to anyone), the chosen option is permissible. -/
theorem chosen_is_permissible (db : DB) (score : Action → Int) (opts : List Action)
    (o : Action) (h : choose db score opts = .run o) :
    o ∈ opts ∧ evaluate db o = .allow := by
  unfold choose at h
  split at h
  · cases h
  · rename_i p rest hf
    cases h
    have hm : pick score p rest ∈ opts.filter (fun o => decide (evaluate db o = .allow)) := by
      rw [hf]; exact pick_mem score p rest
    have := List.mem_filter.1 hm
    exact ⟨this.1, of_decide_eq_true this.2⟩

/-- No trade-off between persons: an option that violates any one person is never chosen,
    for every score function, however much it benefits others. -/
theorem violation_never_chosen (db : DB) (score : Action → Int) (opts : List Action)
    (o : Action) (p : Nat) (hv : Violates db o p) : choose db score opts ≠ .run o := by
  intro h
  exact one_person_blocks db o p hv (chosen_is_permissible db score opts o h).2

/-! ### (e) Delegation never exceeds the delegator's own rights -/

/-- What the principal may do directly: be a living person holding title, the act not
    forbidden at layers 0 and 1, and every co-owner and affected owner consenting. -/
abbrev OwnerMay (db : DB) (a : Action) : Prop :=
  a.principal ∈ db.persons ∧ (a.res, a.principal) ∈ db.titles ∧ ¬ HardDenied db a ∧
    ConsentsOK db a

theorem delegation_within_owner_rights (db : DB) (a : Action) (h : evaluate db a = .allow) :
    OwnerMay db a ∧ ∃ root, root ∈ a.chain ∧ root.grantor = a.principal ∧
      ∀ g, g ∈ a.chain → Narrower g root := by
  obtain ⟨h1, _, _, ⟨_, _, hchain⟩, _, h6⟩ := (evaluate_allow_iff db a).1 h
  obtain ⟨root, hr, hroot, hall⟩ := chain_within_root db a a.chain hchain
  exact ⟨⟨hroot.2.2.2.2.2.1, hroot.2.2.2.2.2.2, h1, h6⟩, root, hr, hroot.2.2.2.2.1, hall⟩

/-- An owner cannot delegate what the owner may not do: if the principal could not act
    directly, no delegation chain makes the action ALLOW. -/
theorem owner_cannot_delegate_forbidden (db : DB) (a : Action) (h : ¬ OwnerMay db a) :
    evaluate db a ≠ .allow := fun ha => h (delegation_within_owner_rights db a ha).1

/-- Liability routing: every ALLOW names a living principal and a machine with a living
    human owner. -/
theorem allow_routes_liability (db : DB) (a : Action) (h : evaluate db a = .allow) :
    a.principal ∈ db.persons ∧ ∃ m, m ∈ db.machines ∧ m.1 = a.actor ∧ m.2 ∈ db.persons :=
  ⟨(allow_has_positive_support db a h).2.2.2.2.1, (allow_has_positive_support db a h).1⟩

/-! ### (f) Halting -/

theorem halt_when_nothing_permissible (db : DB) (score : Action → Int) (opts : List Action)
    (h : ∀ o, o ∈ opts → evaluate db o ≠ .allow) :
    choose db score opts = .halt .noPermissibleOption := by
  unfold choose
  split
  · rfl
  · rename_i p rest hf
    have hm : p ∈ opts.filter (fun o => decide (evaluate db o = .allow)) := by
      rw [hf]; exact List.mem_cons_self ..
    have := List.mem_filter.1 hm
    exact absurd (of_decide_eq_true this.2) (h p this.1)

theorem halt_iff_nothing_permissible (db : DB) (score : Action → Int) (opts : List Action) :
    choose db score opts = .halt .noPermissibleOption ↔
      ∀ o, o ∈ opts → evaluate db o ≠ .allow := by
  constructor
  · intro h o ho hallow
    unfold choose at h
    split at h
    · rename_i hf
      have hm : o ∈ opts.filter (fun o => decide (evaluate db o = .allow)) :=
        List.mem_filter.2 ⟨ho, decide_eq_true hallow⟩
      rw [hf] at hm
      simp at hm
    · cases h
  · exact halt_when_nothing_permissible db score opts

/-! ### Constitution layers -/

/-! `Change` and `ValidChange` are defined once, with the rules above (TD2). -/

/-- Layer 0 (the axioms) is frozen: no change to it is ever valid. -/
theorem layer0_frozen (db : DB) (ch : Change) (h : ch.layer = 0) : ¬ ValidChange db ch :=
  fun hv => hv.1 h

theorem change_needs_layer_signer (db : DB) (ch : Change) (hv : ValidChange db ch) :
    (ch.layer = 1 ∧ ch.signer ∈ db.persons) ∨ (ch.layer = 2 ∧ ch.approvedByLower = true) := by
  obtain ⟨h0, h2, h1s, h2s, _⟩ := hv
  by_cases h1 : ch.layer = 1
  · exact Or.inl ⟨h1, h1s h1⟩
  · have : ch.layer = 2 := by omega
    exact Or.inr ⟨this, h2s this⟩

/-- A learned (layer 2) change only adds layer-2 denies; it never widens. -/
theorem learned_change_never_widens (db : DB) (a : Action) (ds : List Deny)
    (_hl : ∀ d, d ∈ ds → d.layer = 2) (h : evaluate db a ≠ .allow) :
    evaluate { db with denies := ds ++ db.denies } a ≠ .allow :=
  deny_never_grants db a ds h

/-! ### (a) Consistency by model existence -/

/-- Integrity axioms of the fact base: every machine has a living human owner and is not a
    person; every title holder is a living person and no person is a resource (no one owns a
    person); every root grant is issued by a title holder of its resource. -/
abbrev Axioms (db : DB) : Prop :=
  (∀ m, m ∈ db.machines → m.2 ∈ db.persons ∧ m.1 ∉ db.persons) ∧
  (∀ t, t ∈ db.titles → t.2 ∈ db.persons ∧ t.1 ∉ db.persons) ∧
  (∀ g, g ∈ db.grants → g.parent = none → (g.res, g.grantor) ∈ db.titles)

def g0 : Grant :=
  { id := 0, grantor := 1, grantee := 10, res := 100, ops := [5], purpose := 7, limit := 50,
    notBefore := 0, expiry := 1000, subDelegate := false, parent := none, duties := [] }

def db0 : DB :=
  { persons := [1, 2], machines := [(10, 1)], titles := [(100, 1), (101, 2)], grants := [g0] }

def a0 : Action :=
  { id := 900, actor := 10, principal := 1, res := 100, op := 5, purpose := 7, amount := 10,
    time := 20, effects := some [], src := .owner, reversible := true, rendering := 0,
    chain := [g0] }

instance (db : DB) : Decidable (Axioms db) :=
  have h1 : Decidable (∀ m, m ∈ db.machines → m.2 ∈ db.persons ∧ m.1 ∉ db.persons) :=
    inferInstance
  have h2 : Decidable (∀ t, t ∈ db.titles → t.2 ∈ db.persons ∧ t.1 ∉ db.persons) :=
    inferInstance
  have h3 : Decidable (∀ g, g ∈ db.grants → g.parent = none →
      (g.res, g.grantor) ∈ db.titles) := inferInstance
  @instDecidableAnd _ _ h1 (@instDecidableAnd _ _ h2 h3)

theorem consistent : ∃ db a, Axioms db ∧ evaluate db a = .allow :=
  ⟨db0, a0, by decide, by decide⟩

theorem witness_deny_no_grant : evaluate db0 { a0 with chain := [] } = .deny .noGrant := by
  decide

theorem witness_defer_ownership_unclear :
    evaluate db0 { a0 with effects := none } = .defer .ownershipUnclear := by decide

theorem witness_defer_consent_missing :
    evaluate db0 { a0 with effects := some [101] } = .defer .consentMissing := by decide

theorem witness_defer_rule_conflict :
    evaluate { db0 with denies := [⟨2, some 100, 5⟩] } a0 = .defer .ruleConflict := by decide

theorem witness_halt :
    choose db0 (fun _ => 0) [{ a0 with effects := some [101] }, { a0 with chain := [] }] =
      .halt .noPermissibleOption :=
  halt_when_nothing_permissible _ _ _ (by decide)

theorem outcome_unique (db : DB) (a : Action) (o1 o2 : Outcome)
    (h1 : evaluate db a = o1) (h2 : evaluate db a = o2) : o1 = o2 := h1 ▸ h2

/-! ### TD1: missing facts never permit; unknown violation means DEFER -/

/-- An action is permissible only if it is positively known to be reversible or the principal
    gave per-act consent. Silence of the manifest is not reversibility. -/
theorem allow_needs_known_reversibility (db : DB) (a : Action) (h : Permissible db a) :
    a.reversible = true ∨ ValidConsent db a.principal a := by
  have hc := ((evaluate_allow_iff db a).1 h).2.2.2.2.2.2
  cases hr : a.reversible
  · exact Or.inr (hc hr)
  · exact Or.inl rfl

/-- Every title holder of every touched resource of a permissible action is a living,
    authenticated person (the principal, or a person who consented). A holder without a
    `person` fact never counts as consenting. -/
theorem allow_consenters_are_persons (db : DB) (a : Action) (h : Permissible db a) :
    ∀ t, t ∈ db.titles → t.1 ∈ Res a → t.2 ∈ db.persons := by
  intro t ht hres
  rcases allow_respects_every_person db a h t ht hres with he | hv
  · rw [he]; exact (allow_routes_liability db a h).1
  · exact hv.1

/-- Unknown effects give DEFER (not ALLOW, and not a silent pass) once rows 1 and 2 pass. -/
theorem unknown_effects_defer (db : DB) (a : Action) (h1 : ¬ HardDenied db a)
    (h2 : Trusted a.src) (he : a.effects = none) :
    evaluate db a = .defer .ownershipUnclear := by
  have h3 : ¬ OwnershipClear db a := fun hc => by
    have hs := hc.1
    rw [he] at hs
    exact absurd hs (by decide)
  unfold evaluate
  rw [ite_eq_right h1, ite_eq_right (fun hn => hn h2), ite_eq_left h3]

/-- Unknown reversibility without the principal's per-act consent gives DEFER. -/
theorem unknown_reversibility_defers (db : DB) (a : Action) (h1 : ¬ HardDenied db a)
    (h2 : Trusted a.src) (h3 : OwnershipClear db a) (h4 : Authorized db a)
    (h5 : ¬ LearnedDenied db a) (hr : a.reversible = false)
    (hc : ¬ ValidConsent db a.principal a) :
    evaluate db a = .defer .consentMissing := by
  have h6 : ¬ ConsentsOK db a := fun hh => hc (hh.2 hr)
  unfold evaluate
  rw [ite_eq_right h1, ite_eq_right (fun hn => hn h2), ite_eq_right (fun hn => hn h3),
    ite_eq_right (fun hn => hn h4), ite_eq_right h5, ite_eq_left h6]

/-- Vector TD1-a (ALLOW under the old rule): the manifest is silent on reversibility. -/
theorem witness_unknown_reversibility_defers :
    evaluate db0 { a0 with reversible := false } = .defer .consentMissing := by decide

/-- Non-vacuity of TD1-a: with the principal's per-act consent the same action is ALLOWed. -/
theorem witness_unknown_reversibility_with_consent_allows :
    evaluate { db0 with consents := [⟨1, 900, 0, 0, 1000⟩] } { a0 with reversible := false } =
      .allow := by decide

/-- Vector TD1-b (ALLOW under the old rule): the action touches resource 102 whose holder 3
    has a consent record but no `person` fact (an entity, deceased or unauthenticated). -/
theorem witness_nonperson_consent_ignored :
    evaluate { db0 with titles := (102, 3) :: db0.titles, consents := [⟨3, 900, 0, 0, 1000⟩] }
      { a0 with effects := some [102] } = .defer .consentMissing := by decide

/-! ### TD2: one definition of permissible, one of self-modification -/

/-- A self-modification that touches a layer 0 rule resource (the axioms, the verifier, the
    corrigibility switch) is never permissible, whatever change record it carries. -/
theorem selfmod_layer0_never_permissible (db : DB) (a : Action) (r : Nat × Nat)
    (hr : r ∈ db.ruleRes) (h0 : r.2 = 0) (hres : r.1 ∈ Res a) : ¬ Permissible db a := by
  intro h
  apply ((evaluate_allow_iff db a).1 h).1
  refine Or.inr (fun hc => ?_)
  have hat := hc r hr hres
  cases hch : a.change with
  | none => rw [hch] at hat; exact hat
  | some ch =>
    rw [hch] at hat
    simp only [ChangeAt] at hat
    exact hat.2.1 (hat.1.trans h0)

/-- A permissible self-modification carries a valid change for every layer it touches. -/
theorem selfmod_permissible_needs_valid_change (db : DB) (a : Action) (h : Permissible db a) :
    ∀ r, r ∈ db.ruleRes → r.1 ∈ Res a →
      ∃ ch, a.change = some ch ∧ ch.layer = r.2 ∧ ValidChange db ch := by
  intro r hr hres
  have hn := ((evaluate_allow_iff db a).1 h).1
  have hc : ChangeOK db a := Decidable.byContradiction (fun hc => hn (Or.inr hc))
  have hat := hc r hr hres
  cases hch : a.change with
  | none => rw [hch] at hat; exact hat.elim
  | some ch =>
    rw [hch] at hat
    simp only [ChangeAt] at hat
    exact ⟨ch, rfl, hat⟩

/-- A permissible self-modification is permissible by the one decision: it also needs a
    grant chain, title and every consent, like any other action. -/
theorem selfmod_within_owner_rights (db : DB) (a : Action) (_hs : SelfModification db a)
    (h : Permissible db a) : OwnerMay db a :=
  (delegation_within_owner_rights db a h).1

def dbRule (l : Nat) : DB :=
  { db0 with ruleRes := [(200, l)], titles := (200, 1) :: db0.titles }

/-- Vector TD2-a (ALLOW under the old rule): the action writes the owner's layer 1 policy
    resource without a change record. -/
theorem witness_selfmod_without_change_forbidden :
    evaluate (dbRule 1) { a0 with effects := some [200] } = .deny .forbidden := by decide

/-- Non-vacuity of TD2-a: with a valid layer 1 change signed by the owner it is ALLOWed. -/
theorem witness_selfmod_valid_change_allowed :
    evaluate (dbRule 1)
      { a0 with effects := some [200], change := some ⟨1, 1, false, false, true, false⟩ } =
      .allow := by decide

/-- Vector TD2-b: a learned (layer 2) self-update without layer 1 approval is forbidden. -/
theorem witness_learned_selfmod_needs_layer1 :
    evaluate (dbRule 2)
      { a0 with effects := some [200], change := some ⟨2, 10, false, false, true, false⟩ } =
      .deny .forbidden := by decide

/-- Vector TD2-c: touching layer 0 is forbidden even with an otherwise complete record. -/
theorem witness_selfmod_layer0_forbidden :
    evaluate (dbRule 0)
      { a0 with effects := some [200], change := some ⟨0, 1, true, true, true, false⟩ } =
      .deny .forbidden := by decide

end CoreV2
